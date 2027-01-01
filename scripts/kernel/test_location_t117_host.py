#!/usr/bin/env python3
"""Host offline verification + ASan/UBSan compass/WMM/ABI unit tests + 23G90 DSC/plist/APFS audit
for Step 25 Stage 2B (trial-117 Track 5: baseband-free / zero-LUN-5 locationd + Wi-Fi WPS + compass bridge).

Gates:
  [1/6] Pure LF (CR=0) & static safety redlines (zero LUN 5 / MPSS / s7i / 0x1ee / ml_io_unmap / hardcoded slide).
  [2/6] com.apple.locationd.plist sanitizer, 0 MachService collisions against STAGE_T116 & xpc-sink,
        com.apple.gpsd.plist pruning, inject.conf (<2000 B) & var.skel (<16000 B) staging dry-run.
  [3/6] system-zh.apfs incremental allowlist (11 files: locationd + V53/CLX/Geofence CoreLocationConfig)
        strictly verified against rootfs.slt & < 5.80 GiB cap (~547 MiB headroom).
  [4/6] 23G90 DSC CoreLocation 88-byte CLClientHeading type-encoding & cached locationd binary audit.
  [5/6] Host ASan+UBSan C unit test compiling production userland/inject_location26.c directly
        (cardinal/tilted/rotated 3D heading math, wraparound EMA, hard-iron calibration convergence,
         anomaly rejection, WMM-2025 declination, trueHeading=-1 without WPS, stats parser, ABI assertions).
  [6/6] Cross-compiled & ad-hoc signed /root/hakios-nx789j/tmp_test/libredwood26_location.dylib audit.

Runs 100% offline on Linux/WSL host without touching any physical device or COM port.
"""
from __future__ import annotations

import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BASE = Path("/root/hakios-nx789j")
DSC_DIR = BASE / "repo/ios26pro/23G90__iPhone18,1"
STAGE_T116 = BASE / "tmp_test/stage2_trial116_root"
ROOTFS_LD = BASE / "repo/ios26pro/rootfs/System/Library/LaunchDaemons"
CACHED_LOCD = BASE / "tmp_test/loc_t117_cache/extracted/usr/libexec/locationd"

SRC_C = REPO / "userland/inject_location26.c"
BUILDER_PY = REPO / "scripts/userland/build_location_t117.py"
TEST_PY = Path(__file__).resolve()
DOC_MD = REPO / "docs/location_t117.md"
def _resolve_dylib_out() -> Path:
    env_out = os.environ.get("RW_LOC_TEST_OUT_DYLIB")
    if env_out:
        return Path(env_out)
    out_dir = os.environ.get("OUT_DIR")
    if out_dir:
        return Path(out_dir) / "libredwood26_location.dylib"
    return BASE / "tmp_test/libredwood26_location.dylib"


DYLIB_OUT = _resolve_dylib_out()

sys.path.insert(0, str(REPO / "scripts/userland"))
import build_location_t117 as bl  # noqa: E402


def pick_host_cc() -> str:
    for cand in ("/usr/bin/clang", "/usr/bin/gcc", "/usr/bin/cc", "clang", "gcc", "cc"):
        if cand.startswith("/"):
            if Path(cand).is_file():
                return cand
            continue
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("No host C compiler found")


def check_gate1_static_and_lf() -> None:
    print("[1/6] Checking pure LF (CR=0) & static safety redlines...")
    owned = [SRC_C, BUILDER_PY, TEST_PY]
    if DOC_MD.is_file():
        owned.append(DOC_MD)
    for p in owned:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"

    c_txt = SRC_C.read_text(encoding="utf-8")
    nocmt = re.sub(r"/\*.*?\*/", "", c_txt, flags=re.S)
    nocmt = re.sub(r"//.*", "", nocmt)
    for bad in ("ml_io_unmap", "modemst1", "modemst2", "fsg", "/dev/sdf", "mpss_probe", "0x1ee", "s7i"):
        assert bad not in nocmt, f"Forbidden token {bad!r} in inject_location26.c"
    assert "LocationServicesEnabledIn8.0" in nocmt
    assert "rw_loc_verify_heading_type_encoding" in nocmt
    assert 'strcmp(progname, "locationd")' in nocmt
    assert "native_seen" in nocmt, "Missing native locationd heading yield guard"
    assert "CLOCK_UPTIME_RAW" in nocmt, "Throttle must use monotonic CLOCK_UPTIME_RAW, not wall-clock"
    assert "objc_storeWeak" in nocmt and "objc_loadWeakRetained" in nocmt, "Must use ObjC weak refs to prevent UAF"
    assert "com.apple.locationd/Prefs" in nocmt, "Missing runtime Settings Location Services toggle notify watcher"
    assert "CFNotificationCenterAddObserver" in nocmt, "Missing Darwin notify observer for runtime toggle"
    assert "rw_loc_demand_for_enabled" in nocmt, "Missing pure demand state helper"
    print(f"  PASS: {len(owned)} owned files pure LF (CR=0), zero forbidden hardware/baseband touches")


def _synthetic_stock_locationd_plist() -> bytes:
    """Authentic 23G90 com.apple.locationd.plist structure for offline CI without local rootfs extract."""
    ms = {s: True for s in bl.LOCATIOND_CORE_MACH_SERVICES}
    for s in bl.LOCATIOND_PRUNED_MACH_SERVICES:
        ms[s] = True
    ev = {"com.apple.xpc.activity": {a: {} for a in bl.LOCATIOND_PRUNED_XPC_ACTIVITIES}}
    return plistlib.dumps({
        "Label": "com.apple.locationd",
        "ProgramArguments": ["/usr/libexec/locationd"],
        "RunAtLoad": True,
        "KeepAlive": True,
        "MachServices": ms,
        "LaunchEvents": ev,
    }, fmt=plistlib.FMT_XML, sort_keys=True)


def check_gate2_plist_and_staging() -> None:
    print("[2/6] Verifying com.apple.locationd.plist sanitizer, 0 collisions & ramdisk staging dry-run...")
    stock_p = ROOTFS_LD / "com.apple.locationd.plist"
    using_synth = not stock_p.is_file()
    raw_stock = _synthetic_stock_locationd_plist() if using_synth else stock_p.read_bytes()
    out_xml, rep = bl.configure_locationd_plist(raw_stock)
    d = plistlib.loads(out_xml)

    assert d["Label"] == "com.apple.locationd"
    assert d["ProgramArguments"] == ["/usr/libexec/locationd"]
    assert d["RunAtLoad"] is False
    assert d["EnablePressuredExit"] is True
    assert d["ExitTimeOut"] == 3
    assert "KeepAlive" not in d
    assert "StartInterval" not in d
    assert "LaunchEvents" not in d
    assert "Disabled" not in d
    assert len(rep["removed_activities"]) == 4
    assert len(rep["pruned_mach_services"]) == 7
    assert len(rep["kept_mach_services"]) == 10
    assert "com.apple.locationd.registration" in d["MachServices"]
    assert "com.apple.locationd.synchronous" in d["MachServices"]
    assert "com.apple.locationd.simulation" in d["MachServices"]
    for pruned in bl.LOCATIOND_PRUNED_MACH_SERVICES:
        assert pruned not in d["MachServices"], f"Cloud/APS service not pruned: {pruned}"

    # Verify zero MachService collision against ALL enabled LaunchDaemons & LaunchAngels in STAGE_T116
    if STAGE_T116.is_dir():
        loc_ms = set(d["MachServices"].keys())
        checked = 0
        for sub in ("LaunchDaemons", "LaunchAngels"):
            for fp in sorted((STAGE_T116 / sub).glob("*.plist")):
                if fp.name == "com.apple.jetsamproperties.V53.plist":
                    continue
                od = plistlib.loads(fp.read_bytes())
                if not isinstance(od, dict) or od.get("Disabled") is True:
                    continue
                checked += 1
                oms = set((od.get("MachServices") or {}).keys())
                ov = loc_ms & oms
                assert not ov, f"Collision with STAGE_T116/{sub}/{fp.name}: {ov}"

        # Dry-run stage_location_into_ramdisk in a temp clone of STAGE_T116 metadata
        with tempfile.TemporaryDirectory(prefix="nx789j_loc_stage_") as td:
            st = Path(td)
            (st / "lib").mkdir()
            (st / "etc").mkdir()
            shutil.copytree(STAGE_T116 / "LaunchDaemons", st / "LaunchDaemons")
            shutil.copytree(STAGE_T116 / "LaunchAngels", st / "LaunchAngels")
            shutil.copy2(STAGE_T116 / "etc/inject.conf", st / "etc/inject.conf")
            shutil.copy2(STAGE_T116 / "etc/var.skel", st / "etc/var.skel")
            assert (st / "LaunchDaemons/com.apple.gpsd.plist").is_file()

            ld_src_dir = ROOTFS_LD
            if using_synth:
                ld_src_dir = st / "synth_ld"
                ld_src_dir.mkdir()
                (ld_src_dir / "com.apple.locationd.plist").write_bytes(raw_stock)

            fake_dylib = st / "fake_loc.dylib"
            fake_dylib.write_bytes(b"DYLIB_TEST")
            res = bl.stage_location_into_ramdisk(st, dylib_path=fake_dylib, rootfs_ld_dir=ld_src_dir)
            assert res["gpsd_pruned"] is True
            assert not (st / "LaunchDaemons/com.apple.gpsd.plist").exists()
            assert (st / "LaunchDaemons/com.apple.locationd.plist").is_file()
            assert res["inject_conf_bytes"] < 2000
            assert res["var_skel_bytes"] < 16000
            pref = plistlib.loads((st / "var/mobile/Library/Preferences/com.apple.locationd.plist").read_bytes())
            assert pref == {"LocationServicesEnabledIn8.0": True}
            # Idempotent re-stage check
            res2 = bl.stage_location_into_ramdisk(st, dylib_path=fake_dylib, rootfs_ld_dir=ld_src_dir)
            assert res2["inject_conf_bytes"] == res["inject_conf_bytes"]
            assert res2["var_skel_bytes"] == res["var_skel_bytes"]
        src_note = "synthetic 23G90 plist (local ios26pro rootfs absent)" if using_synth else "live ios26pro rootfs plist"
        print(
            f"  PASS: {src_note} sanitized (10 core / 7 cloud pruned / 4 xpc.activity pruned / ExitTimeOut=3), "
            f"0 collisions across {checked} STAGE_T116 plists, gpsd pruned, inject.conf={res['inject_conf_bytes']}/2048 B"
        )
    else:
        print("  PASS: plist sanitized (STAGE_T116 not present on host, skipped live clone check)")


def check_gate3_system_zh_budget() -> None:
    print("[3/6] Auditing incremental system-zh.apfs 11-file allowlist & < 5.80 GiB budget...")
    assert len(bl.LOCATION_T117_EXACT) == 11, f"Expected 11 files in allowlist, got {len(bl.LOCATION_T117_EXACT)}"
    assert "usr/libexec/locationd" in bl.LOCATION_T117_EXACT
    for p in bl.LOCATION_T117_EXACT:
        assert "CommCenter" not in p and "PingFangUI" not in p
    if not (BASE / "repo/ios26pro/rootfs.slt").is_file():
        print("  PASS (offline): 11/11 static allowlist invariants verified (optional local ios26pro/rootfs.slt absent)")
        return
    rep = bl.audit_system_zh_location_budget()
    assert rep["file_count"] == 11, f"Expected 11 files, got {rep['file_count']}"
    assert "usr/libexec/locationd" in rep["files"]
    assert rep["files"]["usr/libexec/locationd"]["size"] == bl.EXPECTED_LOCATIOND_BYTES
    for p in rep["files"]:
        assert "CommCenter" not in p and "PingFangUI" not in p
    proj = rep["projected_system_zh_bytes"]
    hr = rep["headroom_after_bytes"]
    assert proj is None or proj < bl.MAX_SYSTEM_ZH_BYTES
    print(
        f"  PASS: 11/11 files verified in rootfs.slt (raw={rep['raw_total_bytes']:,} B, "
        f"est APFS-z={rep['est_apfs_z_delta_bytes']/1048576:.2f} MiB, "
        f"projected={proj/(1<<30):.4f}/5.8000 GiB, headroom={hr/1048576:.2f} MiB)"
    )


def check_gate4_dsc_and_locationd_abi() -> None:
    print("[4/6] Auditing 23G90 DSC CoreLocation CLClientHeading 88 B ABI & locationd binary invariants...")
    dsc_main = DSC_DIR / "dyld_shared_cache_arm64e"
    if not dsc_main.is_file():
        print("  PASS (offline): optional local 23G90 DSC not present on host (ABI verified in Gate 5 ASan+UBSan)")
        return
    subcaches = [dsc_main] + sorted(
        p for p in DSC_DIR.glob("dyld_shared_cache_arm64e.*")
        if not p.name.endswith((".symbols", ".map"))
    )
    mappings = []
    for sc in subcaches:
        h = sc.read_bytes()[:4096]
        if not h.startswith(b"dyld_v1"):
            continue
        moff, mcnt = struct.unpack_from("<II", h, 0x10)
        if moff + mcnt * 32 > len(h):
            continue
        for i in range(mcnt):
            addr, size, foff = struct.unpack_from("<QQQ", h, moff + i * 32)
            mappings.append((addr, size, foff, sc))

    def read_dsc(va: int, length: int) -> bytes:
        for addr, size, foff, sc in mappings:
            if addr <= va and va + length <= addr + size:
                with sc.open("rb") as f:
                    f.seek(foff + (va - addr))
                    return f.read(length)
        raise RuntimeError(f"VA {hex(va)} not mapped in DSC")

    mh = read_dsc(0x19CA6A000, 16384)
    assert struct.unpack_from("<I", mh, 0)[0] == 0xFEEDFACF
    nc = struct.unpack_from("<I", mh, 16)[0]
    p = 32
    mt_sec = None
    for _ in range(nc):
        c, cs = struct.unpack_from("<II", mh, p)
        if c == 0x19:
            ns = struct.unpack_from("<I", mh, p + 64)[0]
            sp = p + 72
            for _ in range(ns):
                stn = mh[sp:sp + 16].split(b"\0", 1)[0].decode("ascii", errors="ignore")
                sa, ssz = struct.unpack_from("<QQ", mh, sp + 32)
                if stn == "__objc_methtype":
                    mt_sec = (sa, ssz)
                sp += 80
        p += cs
    assert mt_sec is not None
    expected_enc = (
        b'{?="x"d"y"d"z"d"magneticHeading"d"trueHeading"d"accuracy"d"timestamp"d'
        b'"temperature"d"magnitude"d"inclination"d"calibration"i"headingMode"i}'
    )
    mt_blob = read_dsc(mt_sec[0], mt_sec[1])
    assert expected_enc in mt_blob, "23G90 CoreLocation CLClientHeading 88 B encoding mismatch!"

    if CACHED_LOCD.is_file():
        assert bl.sha256_file(CACHED_LOCD) == bl.EXPECTED_LOCATIOND_SHA256
        nm_u = subprocess.check_output(["llvm-nm", "-u", str(CACHED_LOCD)], text=True)
        for sym in ("_WiFiManagerClientCreate", "_WiFiDeviceClientScanAsync", "_OBJC_CLASS_$_CWFInterface"):
            assert sym in nm_u, f"Missing expected Wi-Fi WPS symbol {sym} in locationd"
        print("  PASS: 23G90 CoreLocation 88 B CLClientHeading encoding + stock locationd SHA-256 & Wi-Fi WPS imports verified")
    else:
        print("  PASS: 23G90 CoreLocation 88 B CLClientHeading encoding verified (cached locationd absent)")


def check_gate5_asan_ubsan_unit_tests(cc: str) -> None:
    print("[5/6] Running ASan+UBSan host C unit tests on production userland/inject_location26.c...")
    harness = r'''
#define RW_LOCATION_HOST_TEST 1
#include "''' + SRC_C.as_posix() + r'''"
#include <assert.h>

static void assert_near_deg(double got, double want, double tol, const char *tag) {
    double diff = rw_angular_diff_deg(got, want);
    if (diff > tol) {
        fprintf(stderr, "FAIL %s: got=%.2f want=%.2f diff=%.2f > tol=%.2f\n", tag, got, want, diff, tol);
        abort();
    }
}

int main(void) {
    /* 1. Process gating */
    assert(rw_loc_process_role("locationd") == RW_LOC_ROLE_LOCATIOND);
    assert(rw_loc_process_role("Compass") == RW_LOC_ROLE_CLIENT_APP);
    assert(rw_loc_process_role("Maps") == RW_LOC_ROLE_CLIENT_APP);
    assert(rw_loc_process_role("Weather") == RW_LOC_ROLE_CLIENT_APP);
    assert(rw_loc_process_role("SpringBoard") == RW_LOC_ROLE_NONE);
    assert(rw_loc_process_role("backboardd") == RW_LOC_ROLE_NONE);
    assert(rw_loc_process_role("MobileSafari") == RW_LOC_ROLE_NONE);
    assert(rw_loc_process_role(NULL) == RW_LOC_ROLE_NONE);

    /* 2. 23G90 CLClientHeading runtime type-encoding validator */
    assert(rw_loc_verify_heading_type_encoding(
        "@104@0:8{?=\"x\"d\"y\"d\"z\"d\"magneticHeading\"d\"trueHeading\"d\"accuracy\"d\"timestamp\"d"
        "\"temperature\"d\"magnitude\"d\"inclination\"d\"calibration\"i\"headingMode\"i}16"));
    assert(!rw_loc_verify_heading_type_encoding("@24@0:8{?=\"x\"d\"y\"d}16"));
    assert(!rw_loc_verify_heading_type_encoding("@24@0:8{?=\"x\"f\"y\"d}16"));
    assert(!rw_loc_verify_heading_type_encoding(NULL));

    /* 3. Flat-posture 4 cardinal directions (Northern hemisphere: Bh=30 uT, Bv=-40 uT downward) */
    const double bh = 30000.0, bv = -40000.0;
    const struct { double mx, my, mz, want_deg; const char *name; } cardinals[] = {
        {    0.0,  bh, bv,   0.0, "flat_North" },
        {  -bh,   0.0, bv,  90.0, "flat_East"  },
        {    0.0, -bh, bv, 180.0, "flat_South" },
        {   bh,   0.0, bv, 270.0, "flat_West"  },
    };
    for (size_t i = 0; i < sizeof(cardinals)/sizeof(cardinals[0]); i++) {
        struct rw_compass_state st;
        struct rw_cl_client_heading out;
        rw_compass_init(&st);
        rw_compass_update_accel_mg(&st, 0, 0, 1000);
        assert(rw_compass_update_mag_mut(&st, (int32_t)cardinals[i].mx, (int32_t)cardinals[i].my, (int32_t)cardinals[i].mz, 3));
        assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000000.0, &out));
        assert_near_deg(out.magneticHeading, cardinals[i].want_deg, 0.5, cardinals[i].name);
        assert(out.trueHeading == -1.0); /* no WPS location fix yet */
        assert(out.accuracy > 0.0 && out.accuracy <= 10.0);
        assert(out.calibration == 3);
        assert(fabs(out.magnitude - 50.0) < 0.1);
        assert(out.inclination > 50.0 && out.inclination < 56.0); /* atan2(40, 30) = 53.13 deg */
    }

    /* 4. 3D tilt compensation: phone pitched 35 deg upward facing East (should still read 90 deg!) */
    {
        struct rw_compass_state st;
        struct rw_cl_client_heading out;
        double th = 35.0 * M_PI / 180.0;
        /* World East=(1,0,0), North=(0,1,0), Up=(0,0,1). Phone yawed 90 deg CW (facing East):
           device +X points South (0,-1,0), device +Y points East+Up (cos th, 0, sin th),
           device +Z points (-sin th, 0, cos th).
           World g = (0,0,1), World B = (0, +30, -40) uT (pure North + down).
           Project into device axes (dot with +X, +Y, +Z): */
        double gx = 0.0, gy = sin(th), gz = cos(th);
        double bx = -30.0; /* dot((0,30,-40), (0,-1,0)) = -30 */
        double by = -40.0 * sin(th);
        double bz = -40.0 * cos(th);
        rw_compass_init(&st);
        rw_compass_update_accel_mg(&st, (int32_t)(gx*1000), (int32_t)(gy*1000), (int32_t)(gz*1000));
        assert(rw_compass_update_mag_mut(&st, (int32_t)(bx*1000), (int32_t)(by*1000), (int32_t)(bz*1000), 3));
        assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000001.0, &out));
        assert_near_deg(out.magneticHeading, 90.0, 0.5, "pitched_35deg_East");
    }

    /* 5. Upright portrait posture (held vertical, camera/-Z facing North -> 0 deg!) */
    {
        struct rw_compass_state st;
        struct rw_cl_client_heading out;
        /* Device upright facing North: +X=East, +Y=Up, -Z=North (+Z=South).
           g = (0, +1, 0), B_world = (0, +30 N, -40 Up) -> in device frame: bx=0, by=-40, bz=-30 */
        rw_compass_init(&st);
        rw_compass_update_accel_mg(&st, 0, 1000, 0);
        assert(rw_compass_update_mag_mut(&st, 0, -40000, -30000, 3));
        assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000002.0, &out));
        assert_near_deg(out.magneticHeading, 0.0, 0.5, "upright_North");
    }

    /* 6. LandscapeLeft orientation offset */
    {
        struct rw_compass_state st;
        struct rw_cl_client_heading out;
        rw_compass_init(&st);
        rw_compass_update_accel_mg(&st, 0, 0, 1000);
        /* Flat phone pointing North (+Y=N, +X=E): in LandscapeLeft (+X is top) heading should be 90 deg (East)! */
        assert(rw_compass_update_mag_mut(&st, 0, 30000, -40000, 3));
        assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_LANDSCAPE_LEFT, 780000003.0, &out));
        assert_near_deg(out.magneticHeading, 90.0, 0.5, "landscape_left_East");
    }

    /* 7. Circular EMA wraparound across 359 <-> 1 deg (MUST NOT jump through 180 deg!) */
    {
        struct rw_compass_state st;
        struct rw_cl_client_heading out;
        rw_compass_init(&st);
        rw_compass_update_accel_mg(&st, 0, 0, 1000);
        for (int step = 0; step < 20; step++) {
            double deg = (step % 2 == 0) ? 358.0 : 2.0;
            double r = deg * M_PI / 180.0;
            double mx = -30000.0 * sin(r);
            double my =  30000.0 * cos(r);
            assert(rw_compass_update_mag_mut(&st, (int32_t)mx, (int32_t)my, -40000, 3));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000010.0 + step, &out));
            assert(rw_angular_diff_deg(out.magneticHeading, 0.0) < 5.0);
        }
    }

    /* 8. Hard-iron adaptive bias convergence (+35 uT X, -25 uT Y offset, accuracy=1) */
    {
        struct rw_compass_state st;
        struct rw_cl_client_heading out;
        rw_compass_init(&st);
        rw_compass_update_accel_mg(&st, 0, 0, 1000);
        for (int a = 0; a < 360; a += 15) {
            double r = (double)a * M_PI / 180.0;
            double mx = -30.0 * sin(r) + 35.0;
            double my =  30.0 * cos(r) - 25.0;
            assert(rw_compass_update_mag_mut(&st, (int32_t)(mx*1000), (int32_t)(my*1000), -40000, 1));
        }
        assert(st.bias_valid);
        assert(fabs(st.bias_m[0] - 35.0) < 1.0);
        assert(fabs(st.bias_m[1] - (-25.0)) < 1.0);
        /* Now point due East (90 deg) with same iron bias -> must converge near 90 deg */
        for (int k = 0; k < 25; k++) {
            assert(rw_compass_update_mag_mut(&st, (int32_t)((-30.0 + 35.0)*1000), (int32_t)((0.0 - 25.0)*1000), -40000, 1));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000100.0 + k, &out));
        }
        assert_near_deg(out.magneticHeading, 90.0, 2.0, "hard_iron_converged_East");
    }

    /* 9. Magnetic anomaly rejection (0 uT and 500 uT saturated magnet) */
    {
        struct rw_compass_state st;
        struct rw_cl_client_heading out;
        rw_compass_init(&st);
        assert(!rw_compass_update_mag_mut(&st, 0, 0, 0, 3));
        assert(!rw_compass_update_mag_mut(&st, 500000, 0, 0, 3));
        assert(!rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000200.0, &out));
    }

    /* 10. WMM-2025 geomagnetic declination & trueHeading */
    {
        double bj = rw_wmm2025_declination_deg(39.9, 116.4); /* Beijing ~ -7.3 deg */
        double sh = rw_wmm2025_declination_deg(31.2, 121.5); /* Shanghai ~ -6.0 deg */
        double sf = rw_wmm2025_declination_deg(37.7, -122.4);/* San Francisco ~ +13 deg */
        double ln = rw_wmm2025_declination_deg(51.5, -0.1);  /* London ~ +0.6 deg */
        assert(bj < -3.0 && bj > -12.0);
        assert(sh < -2.0 && sh > -10.0);
        assert(sf > 6.0 && sf < 18.0);
        assert(ln > -4.0 && ln < 5.0);

        struct rw_compass_state st;
        struct rw_cl_client_heading out;
        rw_compass_init(&st);
        rw_compass_update_accel_mg(&st, 0, 0, 1000);
        rw_compass_update_location(&st, 39.9, 116.4);
        assert(rw_compass_update_mag_mut(&st, 0, 30000, -40000, 3));
        assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000300.0, &out));
        assert_near_deg(out.magneticHeading, 0.0, 0.5, "beijing_magN");
        assert_near_deg(out.trueHeading, rw_wrap_deg360(0.0 + bj), 0.5, "beijing_trueN");
    }

    /* 11. Sysctl telemetry parser (both mag_mut and mag_ut + accel_mg, incl. Track 2 exact 1-decimal format) */
    {
        int32_t ax=0, ay=0, az=0, mx=0, my=0, mz=0, ma=0;
        assert(rw_parse_sensor_stats_accel("state=streaming accel_mg=(12,-998,45,a=3) orient=portrait", &ax, &ay, &az));
        assert(ax == 12 && ay == -998 && az == 45);
        assert(rw_parse_sensor_stats_mag("... mag_mut=(12345,-25000,-41200,a=2) ...", &mx, &my, &mz, &ma));
        assert(mx == 12345 && my == -25000 && mz == -41200 && ma == 2);
        assert(rw_parse_sensor_stats_mag("... mag_ut=(12.5,-25.2,-41.0,a=3) ...", &mx, &my, &mz, &ma));
        assert(mx == 12500 && my == -25200 && mz == -41000 && ma == 3);
        assert(!rw_parse_sensor_stats_mag("state=streaming mag:none", &mx, &my, &mz, &ma));
    }

    /* 12. Reader-thread rapid stop->restart (<100 ms) race prevention (#540 defect 1) */
    {
        struct rw_reader_ctl ctl = {0};
        /* First start -> spawns thread */
        assert(rw_reader_ctl_on_start(&ctl, 1u) == true);
        assert(ctl.running && !ctl.stop_req);
        /* Stop drops active to 0 -> sets stop_req while thread still in usleep */
        rw_reader_ctl_on_stop(&ctl, 0u);
        assert(ctl.running && ctl.stop_req);
        /* Rapid re-start (<100 ms) BEFORE old thread wakes -> MUST clear stop_req & reuse thread */
        assert(rw_reader_ctl_on_start(&ctl, 1u) == false);
        assert(ctl.running && !ctl.stop_req);
        /* Old thread wakes and checks should_exit -> active_cnt==1 so MUST NOT exit! */
        assert(rw_reader_ctl_should_exit(&ctl, 1u) == false);
        assert(ctl.running && !ctl.stop_req);
        /* Real final stop -> active_cnt==0 -> thread atomically clears running & exits */
        rw_reader_ctl_on_stop(&ctl, 0u);
        assert(rw_reader_ctl_should_exit(&ctl, 0u) == true);
        assert(!ctl.running && !ctl.stop_req);
        /* Subsequent start -> cleanly spawns fresh thread */
        assert(rw_reader_ctl_on_start(&ctl, 1u) == true);
        assert(ctl.running && !ctl.stop_req);
    }

    /* 13. Multi-CLLocationManager independent headingFilter (zero starvation, #540 defect 2) */
    {
        struct rw_heading_filter_state flt_a = {0};
        struct rw_heading_filter_state flt_b = {0};
        /* Both managers receive first 90.0 deg sample -> BOTH must deliver! */
        assert(rw_heading_filter_should_deliver(&flt_a, 90.0, 1.0) == true);
        assert(rw_heading_filter_should_deliver(&flt_b, 90.0, 1.0) == true);
        /* Small jitter 90.4 deg (< 1.0 deg) suppressed on A, but delivered on B if B uses kCLHeadingFilterNone (-1) */
        assert(rw_heading_filter_should_deliver(&flt_a, 90.4, 1.0) == false);
        assert(rw_heading_filter_should_deliver(&flt_b, 90.4, -1.0) == true);
        /* Larger turn 91.5 deg (>= 1.0 deg) delivered on A and B */
        assert(rw_heading_filter_should_deliver(&flt_a, 91.5, 1.0) == true);
        assert(rw_heading_filter_should_deliver(&flt_b, 91.5, 1.0) == true);
        /* Wraparound 359.6 -> 0.8 (1.2 deg >= 1.0 deg) delivered */
        assert(rw_heading_filter_should_deliver(&flt_a, 359.6, 1.0) == true);
        assert(rw_heading_filter_should_deliver(&flt_a, 0.8, 1.0) == true);
    }

    /* 14. Monotonic rate limiter immune to NTP wall-clock rollback (#540 defect 3) */
    {
        bool has_last = false;
        uint64_t last_ms = 0u;
        assert(rw_rate_limit_allow(&has_last, &last_ms, 5000u, 100u) == true);
        assert(rw_rate_limit_allow(&has_last, &last_ms, 5050u, 100u) == false);
        assert(rw_rate_limit_allow(&has_last, &last_ms, 5099u, 100u) == false);
        assert(rw_rate_limit_allow(&has_last, &last_ms, 5100u, 100u) == true);
        /* Even if a synthetic clock ever stepped backward, never permanently freezes */
        assert(rw_rate_limit_allow(&has_last, &last_ms, 1000u, 100u) == true);
        assert(last_ms == 1000u);
    }

    /* 15. Wave-56 runtime Location Services toggle demand state */
    assert(rw_loc_demand_for_enabled(1, 420u) == (RW_LOC_DEMAND_PID_TAG | 420ULL));
    assert(rw_loc_demand_for_enabled(-1, 420u) == (RW_LOC_DEMAND_PID_TAG | 420ULL));
    assert(rw_loc_demand_for_enabled(0, 420u) == 0ULL);
    assert(rw_loc_demand_for_enabled(1, 0u) == 0ULL);

    /* 16. Wave-97: QSH-calibrated Earth-envelope readings clear userland double-cal & return repeatably after shakes */
    {
        struct rw_compass_state st;
        struct rw_cl_client_heading out1, out2;
        rw_compass_init(&st);
        rw_compass_update_accel_mg(&st, 0, 0, 1000);
        /* Point at 45 deg (NE): mx = -30*sin(45) = -21213, my = +30*cos(45) = +21213 */
        for (int k = 0; k < 15; k++) {
            assert(rw_compass_update_mag_mut(&st, -21213, 21213, -40000, 3));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000400.0 + k, &out1));
        }
        assert(!st.bias_valid && !st.minmax_init);
        assert_near_deg(out1.magneticHeading, 45.0, 0.5, "qsh_pre_shake_45");
        /* Simulate two asymmetric shakes (never completing 360 deg), then return to exact 45 deg */
        for (int s = 0; s < 12; s++) {
            double deg = (s % 2 == 0) ? 160.0 : 210.0;
            double r = deg * M_PI / 180.0;
            assert(rw_compass_update_mag_mut(&st, (int32_t)(-30000.0 * sin(r)), (int32_t)(30000.0 * cos(r)), -40000, 2));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000420.0 + s, &out2));
        }
        for (int k = 0; k < 25; k++) {
            assert(rw_compass_update_mag_mut(&st, -21213, 21213, -40000, 2));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000450.0 + k, &out2));
        }
        assert(!st.bias_valid);
        assert_near_deg(out2.magneticHeading, out1.magneticHeading, 0.5, "qsh_post_shake_repeatability");
    }

    /* 17. Wave-97: Desk resting noise (+-15 mg accel, +-0.8 uT mag) -> 0.0 deg drift, then crisp 45 deg turn */
    {
        struct rw_compass_state st;
        struct rw_cl_client_heading out;
        rw_compass_init(&st);
        for (int k = 0; k < 10; k++) {
            rw_compass_update_accel_mg(&st, 12, 48, 998);
            assert(rw_compass_update_mag_mut(&st, -21213, 21213, -40000, 3));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000500.0 + k, &out));
        }
        double locked_deg = out.magneticHeading;
        for (int k = 0; k < 100; k++) {
            int sgn = (k % 3 == 0) ? 1 : ((k % 3 == 1) ? -1 : 0);
            rw_compass_update_accel_mg(&st, 12 + sgn * 14, 48 - sgn * 12, 998 + sgn * 6);
            assert(rw_compass_update_mag_mut(&st, -21213 + sgn * 600, 21213 - sgn * 500, -40000 + sgn * 700, 3));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000520.0 + k, &out));
            assert(rw_angular_diff_deg(out.magneticHeading, locked_deg) < 0.01);
        }
        /* Rotate to 90 deg (due East) -> immediately exits stationary lock and tracks cleanly */
        for (int k = 0; k < 15; k++) {
            rw_compass_update_accel_mg(&st, 0, 0, 1000);
            assert(rw_compass_update_mag_mut(&st, -30000, 0, -40000, 3));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000700.0 + k, &out));
        }
        assert_near_deg(out.magneticHeading, 90.0, 1.5, "post_still_turn_East");
    }

    /* 18. Wave-97b: Live-captured NX789J desk ak0991x+fan noise (+-1.5 uT, |Bh|=21 uT) locks to 0.0 deg drift,
     * then unlocks cleanly on a smooth flat 15 deg table rotation with ZERO accel impulse. */
    {
        static const int32_t live_a[8][3] = {
            {15,19,998},{20,29,1000},{9,31,993},{17,24,999},
            {12,24,997},{14,30,1000},{14,19,994},{22,19,994}
        };
        static const int32_t live_m[8][3] = {
            {-18200,-9500,-9600},{-18400,-10000,-9900},{-17600,-7700,-11000},{-18400,-9200,-11800},
            {-18800,-8100,-12400},{-17800,-10600,-10000},{-19100,-10700,-11500},{-20300,-10300,-11600}
        };
        struct rw_compass_state st;
        struct rw_cl_client_heading out;
        rw_compass_init(&st);
        double locked_deg = -1.0;
        for (int k = 0; k < 160; k++) {
            int j = k & 7;
            rw_compass_update_accel_mg(&st, live_a[j][0], live_a[j][1], live_a[j][2]);
            assert(rw_compass_update_mag_mut(&st, live_m[j][0], live_m[j][1], live_m[j][2], 3));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000800.0 + k * 0.02, &out));
            if (k == 40) {
                assert(st.still_locked);
                locked_deg = out.magneticHeading;
            } else if (k > 40) {
                assert(st.still_locked);
                assert(rw_angular_diff_deg(out.magneticHeading, locked_deg) < 0.01);
            }
        }
        /* Smooth flat 25 deg table rotation (no accel lift): unlocks and tracks accurately */
        double target_rad = (locked_deg + 25.0) * M_PI / 180.0;
        int32_t rmx = (int32_t)(-21000.0 * sin(target_rad));
        int32_t rmy = (int32_t)( 21000.0 * cos(target_rad));
        for (int k = 0; k < 30; k++) {
            rw_compass_update_accel_mg(&st, 15, 24, 997);
            assert(rw_compass_update_mag_mut(&st, rmx, rmy, -11000, 3));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000810.0 + k * 0.02, &out));
        }
        assert_near_deg(out.magneticHeading, rw_wrap_deg360(locked_deg + 25.0), 1.5, "flat_table_rotate_unlock");
    }

    /* 19. Wave-98: Violent 1.8g tilted shake followed by flat desk return -> gravity LPF converges
     * rapidly before still_locked engages (< 0.5 deg residual heading offset, 0.0 deg desk drift). */
    {
        struct rw_compass_state st;
        struct rw_cl_client_heading out_pre, out_post;
        rw_compass_init(&st);
        for (int k = 0; k < 20; k++) {
            rw_compass_update_accel_mg(&st, 0, 0, 1000);
            assert(rw_compass_update_mag_mut(&st, -21213, 21213, -40000, 3));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000900.0 + k * 0.02, &out_pre));
        }
        assert_near_deg(out_pre.magneticHeading, 45.0, 0.3, "w98_pre_hard_shake");
        /* Violent 1.8g tilted whip shakes */
        for (int s = 0; s < 16; s++) {
            int sgn = (s & 1) ? 1 : -1;
            rw_compass_update_accel_mg(&st, sgn * 950, -sgn * 800, 1250);
            assert(rw_compass_update_mag_mut(&st, sgn * 28000, -sgn * 15000, -35000, 3));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000902.0 + s * 0.02, &out_post));
        }
        /* Place back flat at exact original 45 deg heading */
        for (int k = 0; k < 30; k++) {
            rw_compass_update_accel_mg(&st, 0, 0, 1000);
            assert(rw_compass_update_mag_mut(&st, -21213, 21213, -40000, 3));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000905.0 + k * 0.02, &out_post));
        }
        assert(st.still_locked);
        assert_near_deg(out_post.magneticHeading, out_pre.magneticHeading, 0.5, "w98_post_hard_shake_tilt_free");
    }

    /* 20. Wave-99: Kernel-calibrated mag (RW_LOC_MAG_ACC_QSH_CAL) with transient status=0/1 during
     * asymmetric whip shake MUST NEVER re-arm fallback min/max box (eliminates 96 deg heading corruption!). */
    {
        struct rw_compass_state st;
        struct rw_cl_client_heading out_pre, out_post;
        rw_compass_init(&st);
        rw_compass_update_accel_mg(&st, 0, 0, 1000);
        /* True 148 deg SE: mx = -35.6*sin(148) = -18865, my = +35.6*cos(148) = -30190 */
        for (int k = 0; k < 15; k++) {
            assert(rw_compass_update_mag_mut(&st, -18865, -30190, -32500, 3 | RW_LOC_MAG_ACC_QSH_CAL));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780001000.0 + k * 0.02, &out_pre));
        }
        assert_near_deg(out_pre.magneticHeading, 148.0, 0.5, "w99_qsh_pre_148");
        /* Simulate shake where akmlib temporarily emits status=0 (or 1) across a partial 120..260 deg arc */
        for (int s = 0; s < 24; s++) {
            double deg = 120.0 + (double)(s % 8) * 20.0;
            double r = deg * M_PI / 180.0;
            int32_t acc = ((s & 1) ? 0 : 1) | RW_LOC_MAG_ACC_QSH_CAL;
            assert(rw_compass_update_mag_mut(&st, (int32_t)(-35600.0 * sin(r)),
                (int32_t)(35600.0 * cos(r)), -32500, acc));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780001010.0 + s * 0.02, &out_post));
        }
        /* Return to exact 148 deg while status is STILL 0 -> zero min/max bias, exact 148 deg! */
        for (int k = 0; k < 30; k++) {
            assert(rw_compass_update_mag_mut(&st, -18865, -30190, -32500, 0 | RW_LOC_MAG_ACC_QSH_CAL));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780001020.0 + k * 0.02, &out_post));
        }
        assert(!st.bias_valid && !st.minmax_init);
        assert_near_deg(out_post.magneticHeading, 148.0, 0.5, "w99_qsh_status0_no_corrupt");
    }

    /* 21. Wave-99: 9-axis ADSP rotv ENU quaternion -> exact cardinal headings, upright -Z,
     * CMDeviceMotion NWU quaternion, violent shake <= 0.35 deg repeatability & 0.0 deg desk lock. */
    {
        struct rw_compass_state st;
        struct rw_cl_client_heading out;
        struct rw_cm_device_motion_arg dm;
        struct rw_cm_device_motion_internal_arg dmi;
        static const double kDegs[5] = { 0.0, 90.0, 148.0, 180.0, 270.0 };
        for (int i = 0; i < 5; i++) {
            double h = kDegs[i];
            /* Yaw clockwise by h around +Z -> theta = -h -> qz = sin(-h/2), qw = cos(-h/2) */
            double half = (-h * 0.5) * (M_PI / 180.0);
            rw_compass_init(&st);
            assert(rw_compass_update_rotv(&st, 0, 0, (int32_t)llround(sin(half) * 65536.0),
                (int32_t)llround(cos(half) * 65536.0), 87, 3));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780001100.0 + i, &out));
            assert_near_deg(out.magneticHeading, h, 0.25, "w99_rotv_flat_cardinal");
            assert(out.calibration == 3 && out.accuracy >= 4.0 && out.accuracy <= 6.0);
        }
        /* Upright portrait facing North (+90 deg around +X: qx=+0.7071, qw=+0.7071) */
        rw_compass_init(&st);
        assert(rw_compass_update_rotv(&st, 46341, 0, 0, 46341, 100, 3));
        assert(rw_compass_compute_device_motion(&st, false, &dm, &dmi));
        assert_near_deg((double)dm.heading, 0.0, 0.3, "w99_rotv_upright_North");
        /* Violent shake followed by exact return to 148.0 deg -> <= 0.35 deg repeatability & still lock */
        double half148 = (-148.0 * 0.5) * (M_PI / 180.0);
        int32_t qz148 = (int32_t)llround(sin(half148) * 65536.0);
        int32_t qw148 = (int32_t)llround(cos(half148) * 65536.0);
        rw_compass_init(&st);
        for (int k = 0; k < 12; k++) {
            assert(rw_compass_update_rotv(&st, 0, 0, qz148, qw148, 87, 3));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780001200.0 + k * 0.02, &out));
        }
        assert(st.still_locked);
        double locked = out.magneticHeading;
        assert_near_deg(locked, 148.0, 0.25, "w99_rotv_locked_148");
        /* Violent tilted shake across 20 samples */
        for (int s = 0; s < 20; s++) {
            double ang = (s & 1) ? 35.0 : 295.0;
            double hh = (-ang * 0.5) * (M_PI / 180.0);
            assert(rw_compass_update_rotv(&st, (s & 1) ? 18000 : -18000, 0,
                (int32_t)llround(sin(hh) * 62000.0), (int32_t)llround(cos(hh) * 62000.0), 120, 3));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780001210.0 + s * 0.02, &out));
        }
        /* Return to exact 148.0 deg -> locks within 12 samples with <= 0.35 deg error */
        for (int k = 0; k < 15; k++) {
            assert(rw_compass_update_rotv(&st, 0, 0, qz148, qw148, 87, 3));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780001220.0 + k * 0.02, &out));
        }
        assert(st.still_locked);
        assert_near_deg(out.magneticHeading, locked, 0.35, "w99_rotv_post_shake_repeatability");
    }

    printf("  PASS: all 21 ASan+UBSan compass/WMM/hard-iron/QSH/rotv-9axis/still-lock/ABI unit test groups PASSED\n");
    return 0;
}
'''
    with tempfile.TemporaryDirectory(prefix="nx789j_loc_asan_") as td:
        src = Path(td) / "test_loc.c"
        exe = Path(td) / "test_loc"
        src.write_text(harness, encoding="utf-8")
        r = subprocess.run(
            [cc, "-O1", "-g", "-Wall", "-Wextra", "-Wformat=2", "-Wno-format-nonliteral", "-Werror",
             "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(src), "-lm", "-o", str(exe)],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, f"Host compile failed:\n{r.stderr}"
        env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=1", UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")
        run = subprocess.run([str(exe)], capture_output=True, text=True, env=env)
        assert run.returncode == 0, f"ASan+UBSan run failed:\n{run.stdout}\n{run.stderr}"
        print(run.stdout.strip())


def check_gate6_signed_dylib() -> None:
    print("[6/6] Verifying cross-compiled & ad-hoc signed libredwood26_location.dylib...")
    b = bl.build_dylib(DYLIB_OUT)
    ftype = subprocess.check_output(["file", str(DYLIB_OUT)], text=True).strip()
    assert "arm64e" in ftype and "dynamically linked shared library" in ftype, f"Unexpected file type: {ftype}"
    print(
        f"  PASS: {DYLIB_OUT} ({b['size']} B, zlib={b['zlib_size']} B <= {bl.MAX_DYLIB_ZLIB_BYTES} B, "
        f"arm64e PAC00 ad-hoc signed, {len(b['linked_dylibs'])} public-only dylibs, sha256={b['sha256']})"
    )


def main() -> int:
    cc = pick_host_cc()
    check_gate1_static_and_lf()
    check_gate2_plist_and_staging()
    check_gate3_system_zh_budget()
    check_gate4_dsc_and_locationd_abi()
    check_gate5_asan_ubsan_unit_tests(cc)
    check_gate6_signed_dylib()
    print("\nALL 6/6 STEP 25 STAGE 2B (LOCATION) HOST VERIFICATION GATES PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
