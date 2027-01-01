#!/usr/bin/env python3
"""Host offline regression suite for M3 baseband userland toolchain:
  1. Hygiene checks (pure LF CR=0, zero forbidden identifiers, zero Apple binaries in repo)
  2. Real 23G90 CommCenter end-to-end patching, entitlements parity, codesign/ldid signing,
     byte-diff invariance, llvm-objdump-18 disassembly, CDHash & TrustCache v1 verification
  3. Fail-closed negative tests (tampered SHA-256, LC_UUID, 1-hit/3-hit signature, bad -0x30 block)
  4. userland/inject_bb26.c:
     - Native Linux clang -Wall -Wextra -Wformat=2 -Werror -fsanitize=address,undefined host unit test
     - arm64e iOS 26 dylib compile (-Wall -Wextra -Wformat=2 -Werror) + codesign -v + Mach-O audit
     - Cross-check real 23G90 libTelephonyCapabilities.dylib prologue words against inject_bb26.c

Runs on xiaoxin (Linux/WSL2) using read-only /root/hakios-nx789j-bb/re/extracted/ inputs and
writes all outputs strictly under /root/hakios-nx789j-bb/userland-bb/.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
sys.path.insert(0, str(SCRIPT_DIR))

import mk_commcenter_bb as mcc  # noqa: E402

DEFAULT_RE_DIR = Path("/root/hakios-nx789j-bb/re/extracted")
DEFAULT_WORK_DIR = Path("/root/hakios-nx789j-bb/userland-bb")
DEFAULT_HOST_BIN = Path("/root/hakios-nx789j/host-bin")
DEFAULT_IOS_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")


def run_cmd(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}"
        )
    return proc


def check_hygiene(repo_root: Path) -> None:
    files = [
        repo_root / "scripts/userland/mk_commcenter_bb.py",
        repo_root / "userland/inject_bb26.c",
        repo_root / "userland/inject_bb26_cxx.cpp",
        repo_root / "scripts/userland/test_mk_commcenter_bb_host.py",
        repo_root / "scripts/userland/verify_bb_userland_live.py",
    ]
    for f in files:
        raw = f.read_bytes()
        if b"\r" in raw:
            raise AssertionError(f"CR byte found in {f} (must be pure LF)")
        # Guard against accidentally committing Mach-O binaries
        if raw[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe"):
            raise AssertionError(f"Mach-O binary detected inside git path: {f}")

    # Ensure no Mach-O binaries were placed in scripts/userland/ or userland/inject_bb26*
    for p in (repo_root / "scripts/userland").iterdir():
        if p.is_file() and p.read_bytes()[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"):
            raise AssertionError(f"Apple Mach-O binary found in git directory: {p}")

    # Static D4-1 & D4-2 hardening assertions
    c_txt = (repo_root / "userland/inject_bb26.c").read_text(encoding="utf-8")
    cxx_txt = (repo_root / "userland/inject_bb26_cxx.cpp").read_text(encoding="utf-8")
    assert "O_NOFOLLOW" in c_txt and "O_CLOEXEC" in c_txt and "0644" in c_txt, (
        "D4-2 violation: /tmp/hakios_bb26.log must use O_NOFOLLOW | O_CLOEXEC, 0644"
    )
    assert "0666" not in c_txt, "D4-2 violation: world-writable 0666 found in inject_bb26.c"
    for removed_hook in (
        "DYLD_INTERPOSE(rw_CFStringCreateWithCString",
        "DYLD_INTERPOSE(rw_CFStringCreateWithBytesNoCopy",
        "DYLD_INTERPOSE(rw_CFDictionarySetValue",
        "DYLD_INTERPOSE(rw_CFDictionaryGetValue",
    ):
        assert removed_hook not in c_txt, f"D4-1 violation: stale DSC-bypassed hook still present: {removed_hook}"
    assert "DYLD_INTERPOSE(rw_CFPropertyListCreateWithData, CFPropertyListCreateWithData)" in c_txt
    assert "DYLD_INTERPOSE(rw_CFPropertyListCreateWithStream, CFPropertyListCreateWithStream)" in c_txt
    assert "DYLD_INTERPOSE(rw_shouldUseAPMediaStack, orig_shouldUseAPMediaStack)" in c_txt
    assert "DYLD_INTERPOSE(rw_os_feature_enabled_impl, orig_os_feature_enabled_impl)" in c_txt
    assert "PSVoiceOnApUseSkywalk" in c_txt and "FEATUREFLAGS_DISABLED" in c_txt
    assert "AllowRTPStackHandover" in c_txt, "Belt #1 missing: AllowRTPStackHandover must be forced false"
    assert "rw_bb26_alias_rtp_controllers_raw" in c_txt, "Belt #2 missing: RTPManager controller alias helper"
    assert "_ZN16IMSClientManager14callOnImsQueueEU13block_pointerFvvE" in c_txt
    assert "_ZN14IMSCallManager21sendCallStatusRequestERKNSt3__112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE13UacCallStatusbb" in c_txt
    assert "~rw_cf_shared_dict()" in cxx_txt, "D4-1 ABI violation: inject_bb26_cxx.cpp missing non-trivial destructor"
    assert mcc.CARRIER_BUNDLE_UTILS_MERGE_SYM in cxx_txt
    assert mcc.CARRIER_BUNDLE_UTILS_VERIFY_SYM in cxx_txt
    assert mcc.CARRIER_BUNDLE_UTILS_VERIFY_TYPE_SYM in cxx_txt
    assert "rw_bb26_verify_enter" in cxx_txt and "rw_bb26_verify_leave" in cxx_txt
    assert "g_cb_verify_depth" in c_txt
    assert mcc.COMMCENTER_BASE_SHOULD_AP_SYM in c_txt
    # Wave 6, Wave 7 & Wave 8 static checks: zero new boot-args, real framed capability symbols & SMS fallback
    assert "_ZN12capabilities5radio25getPacketFilteringVersionEv" in c_txt
    assert "_ZN12capabilities2ct45supportsSimultaneousNRStandaloneInDualSIMModeEv" in c_txt
    assert "_ZN12capabilities2ct24supportedPDPContextCountEv" in c_txt
    assert "_ZN12capabilities2ct30supportsEmergencyQMIExtensionsEv" in c_txt
    assert "HAKIOS_BB_PDP_COUNT" in c_txt
    assert "HAKIOS_BB_EMERG_QMI_EXT" in c_txt
    assert "TransportFallback" in c_txt
    for forbidden_ba in ("\"bb_sms_fallback\"", "\"bb_pkt_filter\"", "\"bb_dsds_dual_sa\"", "\"bb_pdp_count\"", "\"bb_emerg_qmi_ext\""):
        assert forbidden_ba not in c_txt, f"Wave 6/7/8 violation: new boot-arg token forbidden: {forbidden_ba}"
    for doc_rel in (
        "docs/baseband/wave6_23g90_commcenter_re.md",
        "docs/baseband/wave7_23g90_mms_vonr_re.md",
        "docs/baseband/wave8_23g90_ut_emergency_re.md",
        "docs/baseband/wave9_23g90_hotspot_dsds_re.md",
    ):
        doc_path = repo_root / doc_rel
        if doc_path.is_file():
            assert b"\r" not in doc_path.read_bytes(), f"CR byte found in {doc_path}"

    print("[PASS] 1. Hygiene & D4-1/D4-2/Wave6-8 static checks (pure LF CR=0, O_NOFOLLOW|O_CLOEXEC|0644, 7 cold hooks + verify guard + NoSkywalk + Wave6-8)")


def test_real_commcenter_e2e(re_dir: Path, work_dir: Path, host_bin: Path) -> dict:
    cc_in = re_dir / "CommCenter"
    if not cc_in.is_file():
        raise FileNotFoundError(f"Read-only 23G90 CommCenter missing: {cc_in}")

    orig_sha_before = mcc.sha256_bytes(cc_in.read_bytes())
    out_dir = work_dir / "out"
    out_dir.mkdir(parents=True, exist_ok=True)

    # 2a. CLI end-to-end with default codesign signer + Mav25 staging manifest
    run_cmd(
        [
            sys.executable,
            str(SCRIPT_DIR / "mk_commcenter_bb.py"),
            "--input",
            str(cc_in),
            "--out-dir",
            str(out_dir),
            "--host-bin",
            str(host_bin),
            "--signer",
            "codesign",
            "--emit-mav25-manifest",
        ]
    )

    manifest_path = out_dir / "commcenter_bb_manifest.json"
    mav25_path = out_dir / "mav25_staging_manifest.json"
    out_bin = out_dir / "CommCenter"
    tc_path = out_dir / "commcenter_bb.trustcache"
    ent_path = out_dir / "commcenter_entitlements.plist"

    for p in (manifest_path, mav25_path, out_bin, tc_path, ent_path):
        assert p.is_file(), f"Missing output artifact: {p}"

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    mav25 = json.loads(mav25_path.read_text(encoding="utf-8"))

    assert manifest["input"]["sha256"] == mcc.EXPECTED_COMMCENTER_SHA256
    assert manifest["input"]["uuid"] == mcc.EXPECTED_COMMCENTER_UUID
    assert manifest["output"]["identifier"] == mcc.EXPECTED_COMMCENTER_IDENTIFIER
    assert manifest["output"]["page_size"] == 4096
    assert manifest["entitlements"]["lines"] == 568
    assert manifest["entitlements"]["bytes"] == 18030
    assert manifest["entitlements"]["byte_identical_after_resign"] is True
    assert manifest["byte_diff_verification"]["body_diff_bytes"] == 8
    assert len(manifest["patches"]) == 2
    assert [p["patch_offset"] for p in manifest["patches"]] == [0x8C444, 0x8F4D0]
    assert len(manifest["disassembly_verification"]) == 2

    # Independent TrustCache v1 check
    tc_raw = tc_path.read_bytes()
    tc_parsed = mcc.parse_trustcache_v1(tc_raw)
    assert tc_parsed["version"] == 1
    assert tc_parsed["num_entries"] == 1
    assert tc_parsed["entries"][0]["cdhash"] == manifest["output"]["cdhash"]
    assert tc_parsed["entries"][0]["hash_type"] == mcc.CS_HASHTYPE_SHA256

    # Independent patched instruction check
    final_data = out_bin.read_bytes()
    for off in (0x8C444, 0x8F4D0):
        assert final_data[off : off + 4] == mcc.PATCH_INSN_BYTES
        assert final_data[off - 0x30 : off - 0x28] == mcc.EXPECTED_TARGET_8B

    # Independent codesign -v + -dvv + ldid -e parity check
    run_cmd([str(host_bin / "codesign"), "-v", str(out_bin)])
    dvv = run_cmd([str(host_bin / "codesign"), "-dvv", str(out_bin)]).stdout
    assert "identifier=com.apple.coretelephony" in dvv, f"Unexpected codesign -dvv: {dvv}"
    assert "pagesize=4096" in dvv, f"Unexpected pagesize in codesign -dvv: {dvv}"

    orig_ent = subprocess.run([str(host_bin / "ldid"), "-e", str(cc_in)], capture_output=True, check=True).stdout
    new_ent = subprocess.run([str(host_bin / "ldid"), "-e", str(out_bin)], capture_output=True, check=True).stdout
    assert orig_ent == new_ent
    assert plistlib.loads(orig_ent) == plistlib.loads(new_ent)

    assert mav25["zero_system_rebuild"] is True
    assert mav25["baseband_voice_hal_isolation"]["forbidden_hal"] == "BasebandVoice.driver"
    overlay_links = [item["link"] for item in mav25["optional_mav25_preboot_symlinks"]]
    assert "/private/var/wireless/Library/Carrier Bundles/Overlay" in overlay_links, (
        f"Missing corrected _wireless Carrier Bundles Overlay path in mav25 manifest: {overlay_links}"
    )
    assert "/private/var/mobile/Library/Carrier Bundles/Overlay" not in overlay_links

    # 2b. Verify --signer ldid path also succeeds in scratch dir
    with tempfile.TemporaryDirectory(prefix="cc_ldid_", dir=str(work_dir)) as td:
        ldid_out = Path(td)
        m_ldid = mcc.patch_commcenter(
            cc_in,
            ldid_out,
            host_bin=host_bin,
            signer="ldid",
        )
        assert m_ldid["entitlements"]["byte_identical_after_resign"] is True
        assert m_ldid["byte_diff_verification"]["body_diff_bytes"] == 8

    # Verify read-only input untouched
    assert mcc.sha256_bytes(cc_in.read_bytes()) == orig_sha_before
    print(
        f"[PASS] 2. Real 23G90 CommCenter E2E (codesign + ldid, 8B diff, disasm OK, "
        f"568L/18030B entitlements 100% identical, cdhash={manifest['output']['cdhash']})"
    )
    return manifest


def test_negative_fail_closed(re_dir: Path, work_dir: Path, host_bin: Path) -> None:
    cc_in = re_dir / "CommCenter"
    orig = cc_in.read_bytes()
    orig_layout = mcc.parse_macho_64(orig)

    with tempfile.TemporaryDirectory(prefix="cc_neg_", dir=str(work_dir)) as td:
        tdir = Path(td)

        # Case 1: Tampered SHA-256 (flip 1 byte near end of __TEXT)
        bad_sha = bytearray(orig)
        bad_sha[0x100000] ^= 0xFF
        p_sha = tdir / "cc_bad_sha"
        p_sha.write_bytes(bytes(bad_sha))
        try:
            mcc.patch_commcenter(p_sha, tdir / "out1", host_bin=host_bin)
            raise AssertionError("Expected SHA-256 mismatch rejection")
        except ValueError as exc:
            assert "SHA-256 mismatch" in str(exc), f"Unexpected error: {exc}"

        # Case 2: Tampered LC_UUID (with SHA check relaxed to tampered SHA)
        bad_uuid = bytearray(orig)
        # Locate LC_UUID command payload
        cursor = 32
        uuid_off = None
        for _ in range(orig_layout.ncmds):
            cmd, cmdsize = struct.unpack_from("<2I", bad_uuid, cursor)
            if cmd == mcc.LC_UUID:
                uuid_off = cursor + 8
                break
            cursor += cmdsize
        assert uuid_off is not None
        bad_uuid[uuid_off] ^= 0x55
        p_uuid = tdir / "cc_bad_uuid"
        p_uuid.write_bytes(bytes(bad_uuid))
        try:
            mcc.patch_commcenter(
                p_uuid,
                tdir / "out2",
                host_bin=host_bin,
                expected_sha256=mcc.sha256_bytes(bytes(bad_uuid)),
            )
            raise AssertionError("Expected LC_UUID mismatch rejection")
        except ValueError as exc:
            assert "LC_UUID mismatch" in str(exc), f"Unexpected error: {exc}"

        # Case 3: Missing 1 of 2 postponement signature sites (only 1 hit)
        one_hit = bytearray(orig)
        one_hit[0x8F4D0] ^= 0xFF
        p_one = tdir / "cc_one_hit"
        p_one.write_bytes(bytes(one_hit))
        try:
            mcc.patch_commcenter(
                p_one,
                tdir / "out3",
                host_bin=host_bin,
                expected_sha256=None,
                expected_uuid=None,
            )
            raise AssertionError("Expected 1-hit signature rejection")
        except ValueError as exc:
            assert "matched 1 site(s)" in str(exc), f"Unexpected error: {exc}"

        # Case 4: Duplicate 3rd postponement signature injected (3 hits)
        three_hits = bytearray(orig)
        three_hits[0x100000 : 0x100000 + len(mcc.POSTPONE_PATTERN_20B)] = mcc.POSTPONE_PATTERN_20B
        p_three = tdir / "cc_three_hits"
        p_three.write_bytes(bytes(three_hits))
        try:
            mcc.patch_commcenter(
                p_three,
                tdir / "out4",
                host_bin=host_bin,
                expected_sha256=None,
                expected_uuid=None,
            )
            raise AssertionError("Expected 3-hit signature rejection")
        except ValueError as exc:
            assert "matched 3 site(s)" in str(exc), f"Unexpected error: {exc}"

        # Case 5: Corrupted -0x30 target block (mov w0,#0 tampered to mov w0,#1)
        bad_target = bytearray(orig)
        bad_target[0x8C414 : 0x8C418] = bytes.fromhex("20008052")
        p_tgt = tdir / "cc_bad_target"
        p_tgt.write_bytes(bytes(bad_target))
        try:
            mcc.patch_commcenter(
                p_tgt,
                tdir / "out5",
                host_bin=host_bin,
                expected_sha256=None,
                expected_uuid=None,
            )
            raise AssertionError("Expected -0x30 target-block mismatch rejection")
        except ValueError as exc:
            assert "Target block at 0x8c414" in str(exc), f"Unexpected error: {exc}"

    print("[PASS] 3. Fail-closed negative tests (5/5 tampered inputs rejected)")


def test_libtelephony_cap_prologues_match_real_binary(re_dir: Path) -> None:
    """Verify the real 23G90 libTelephonyCapabilities.dylib machine words match inject_bb26.c."""
    cap_path = re_dir / "libTelephonyCapabilities.dylib"
    if not cap_path.is_file():
        raise FileNotFoundError(f"Missing read-only binary: {cap_path}")

    data = cap_path.read_bytes()
    # Find __TEXT vmaddr/fileoff from Mach-O header
    magic, _ct, _cs, _ft, ncmds, sizeofcmds, _fl, _r = struct.unpack_from("<8I", data, 0)
    assert magic == mcc.MH_MAGIC_64
    cursor = 32
    text_vmaddr = None
    text_fileoff = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<2I", data, cursor)
        if cmd == mcc.LC_SEGMENT_64:
            segname = data[cursor + 8 : cursor + 24].split(b"\x00", 1)[0].decode("ascii", "replace")
            if segname == "__TEXT":
                text_vmaddr, _vs, text_fileoff, _fs = struct.unpack_from("<4Q", data, cursor + 24)
                break
        cursor += cmdsize
    assert text_vmaddr is not None and text_fileoff is not None

    expected_bool = {
        "shouldBoot": (
            0x1CDE1BFAC,
            (0xF00F9468, 0x91158108, 0x38BFC108, 0x36000088, 0xF00F9468, 0x39532900, 0xD65F03C0),
        ),
        "shouldBlockResets": (
            0x1CDE1C004,
            (0xD00F9468, 0x9115A108, 0x38BFC108, 0x36000088, 0xD00F9468, 0x39532D00, 0xD65F03C0),
        ),
        "shouldPanicOnBasebandReset": (
            0x1CDE1C300,
            (0xD00F9468, 0x91164108, 0x38BFC108, 0x36000088, 0xD00F9468, 0x39533900, 0xD65F03C0),
        ),
    }
    for name, (va, words) in expected_bool.items():
        off = text_fileoff + (va - text_vmaddr)
        actual = struct.unpack_from("<7I", data, off)
        assert actual == words, f"{name} @ 0x{va:x}: got {[hex(x) for x in actual]}, expected {[hex(x) for x in words]}"

    expected_framed = {
        "getProvisioningProfileSupport": (
            0x1CDE2F210,
            (
                0xD503237F, 0xA9BE4FF4, 0xA9017BFD, 0x910043FD,
                0x900F93E8, 0x91118108, 0x38BFC108, 0x360000C8,
                0xF00F93C8, 0xB94F9500, 0xA9417BFD, 0xA8C24FF4,
                0xD65F0FFF,
            ),
        ),
        "supportedVinylSlotCount": (
            0x1CDE294FC,
            (
                0xD503237F, 0xA9BE4FF4, 0xA9017BFD, 0x910043FD,
                0xD00F9408, 0x9105E108, 0x38BFC108, 0x360000C8,
                0xD00F9408, 0xF940B900, 0xA9417BFD, 0xA8C24FF4,
                0xD65F0FFF,
            ),
        ),
        "getPacketFilteringVersion": (
            0x1CDE144E4,
            (
                0xD503237F, 0xA9BE4FF4, 0xA9017BFD, 0x910043FD,
                0xF00F94A8, 0x91282108, 0x38BFC108, 0x360000C8,
                0xF00F94A8, 0xB9498900, 0xA9417BFD, 0xA8C24FF4,
                0xD65F0FFF,
            ),
        ),
        "supportsSimultaneousNRStandaloneInDualSIMMode": (
            0x1CDE305A4,
            (
                0xD503237F, 0xA9BE4FF4, 0xA9017BFD, 0x910043FD,
                0xF00F93C8, 0x91158108, 0x38BFC108, 0x360000C8,
                0xD00F93C8, 0x397C7500, 0xA9417BFD, 0xA8C24FF4,
                0xD65F0FFF,
            ),
        ),
        "supportedPDPContextCount": (
            0x1CDE14468,
            (
                0xD503237F, 0xA9BE4FF4, 0xA9017BFD, 0x910043FD,
                0xF00F94A8, 0x910A2108, 0x38BFC108, 0x360000C8,
                0xF00F94A8, 0xF9414100, 0xA9417BFD, 0xA8C24FF4,
                0xD65F0FFF,
            ),
        ),
        "supportsEmergencyQMIExtensions": (
            0x1CDE2F738,
            (
                0xD503237F, 0xA9BE4FF4, 0xA9017BFD, 0x910043FD,
                0x900F93E8, 0x91130108, 0x38BFC108, 0x360000C8,
                0xF00F93C8, 0x397C2900, 0xA9417BFD, 0xA8C24FF4,
                0xD65F0FFF,
            ),
        ),
    }
    for name, (va, words) in expected_framed.items():
        off = text_fileoff + (va - text_vmaddr)
        actual = struct.unpack_from("<13I", data, off)
        assert actual == words, f"{name} @ 0x{va:x}: got {[hex(x) for x in actual]}, expected {[hex(x) for x in words]}"

    # Cross-check real 23G90 libsystem_featureflags.dylib!_os_feature_enabled_impl 22-word prologue in DSC if present
    dsc_46 = re_dir.parent / "dsc/dyld_shared_cache_arm64e.46"
    ff_checked = False
    if dsc_46.is_file():
        expected_ff = (
            0xD503237F, 0xD101C3FF, 0xA9035FF8, 0xA90457F6,
            0xA9054FF4, 0xA9067BFD, 0x910183FD, 0xAA0103F4,
            0xAA0003F5, 0xF022A828, 0xF9424108, 0xF9400108,
            0xF90017E8, 0xF026CB08, 0xF9436D08, 0xB100051F,
            0x54003C21, 0x940001E3, 0xB40039A0, 0xF026CB08,
            0x395B4108, 0x37003948,
        )
        ff_va = 0x232F459B8
        with dsc_46.open("rb") as f:
            hdr = f.read(4096)
            map_off, map_cnt = struct.unpack_from("<II", hdr, 16)
            f.seek(map_off)
            for _ in range(map_cnt):
                addr, sz, foff, _maxp, _initp = struct.unpack("<QQQII", f.read(32))
                if addr <= ff_va < addr + sz:
                    f.seek(foff + (ff_va - addr))
                    actual_ff = struct.unpack("<22I", f.read(22 * 4))
                    assert actual_ff == expected_ff, (
                        f"_os_feature_enabled_impl @ 0x{ff_va:x}: got {[hex(x) for x in actual_ff]}"
                    )
                    ff_checked = True
                    break
        assert ff_checked, f"VA 0x{ff_va:x} not found in {dsc_46}"

    # Cross-check real 23G90 libIPTelephony.dylib Belt #2 prologues & structural offsets
    ipt_path = re_dir / "libIPTelephony.dylib"
    ipt_checked = False
    if ipt_path.is_file():
        ipt_data = ipt_path.read_bytes()
        i_magic, _ct, _cs, _ft, i_ncmds, _sc, _fl, _r = struct.unpack_from("<8I", ipt_data, 0)
        assert i_magic == mcc.MH_MAGIC_64
        i_cur = 32
        ipt_vm = ipt_fo = None
        for _ in range(i_ncmds):
            cmd, cmdsize = struct.unpack_from("<2I", ipt_data, i_cur)
            if cmd == mcc.LC_SEGMENT_64:
                segname = ipt_data[i_cur + 8 : i_cur + 24].split(b"\x00", 1)[0].decode("ascii", "replace")
                if segname == "__TEXT":
                    ipt_vm, _vs, ipt_fo, _fs = struct.unpack_from("<4Q", ipt_data, i_cur + 24)
                    break
            i_cur += cmdsize
        assert ipt_vm is not None and ipt_fo is not None

        expected_ipt = {
            "IMSClientManager::callOnImsQueue": (
                0x20DA315E0,
                (
                    0xD503237F, 0xD100C3FF, 0xA9014FF4, 0xA9027BFD,
                    0x910083FD, 0xAA0003F4, 0x910023E8, 0x94000013,
                ),
            ),
            "ims::getQueue": (
                0x20DA31648,
                (
                    0xD503237F, 0xA9BD57F6, 0xA9014FF4, 0xA9027BFD,
                    0x910083FD, 0xAA0803F3, 0xF039A995, 0xF94532B4,
                    0xB4000074, 0xF9000274,
                ),
            ),
            "IMSCallManager::sendCallStatusRequest": (
                0x20DAFB30C,
                (
                    0xD503237F, 0xD10283FF, 0xA90757F6, 0xA9084FF4,
                    0xA9097BFD, 0x910243FD, 0xAA0403F5, 0xAA0303F6,
                    0xAA0203F3, 0xAA0103F4, 0xB81D83A2, 0xD10103A8,
                    0x97FCD964, 0xF85C03A0,
                ),
            ),
            "IPTelephonyManager::instance": (
                0x20DA318CC,
                (
                    0xD503237F, 0xD10103FF, 0xA9024FF4, 0xA9037BFD,
                    0x9100C3FD, 0xAA0803F3, 0xF039A994, 0xF9452288,
                    0xB5000248,
                ),
            ),
            # Pin exact 23G90 object field offsets used by Belt #2:
            #   IPTelephonyManager+0xe8 (BambiClient), BambiClient+0xd8 (RTPManager),
            #   RTPManager+0xc0 (m_controllers.root), node+0x28 (ctrl_ptr), controller+0x40 (m_type)
            "IPTelephonyManager::getBambiClient+0xe8": (0x20DA3A5A0, (0x3CCE8120,)),
            "BambiClient::initializeStack+0xd8": (0x20DEEA9A4, (0xA90DDA97,)),
            "RTPManager::initialize+0xc0": (0x20DF03F64, (0xF84C0F68,)),
            "RTPManager::initialize+node0x28": (0x20DF04394, (0xA902E119,)),
            "RTPManager::stackControllerInitialized+0x40": (0x20DF0C78C, (0xB9404102,)),
        }
        for name, (va, words) in expected_ipt.items():
            off = ipt_fo + (va - ipt_vm)
            actual = struct.unpack_from(f"<{len(words)}I", ipt_data, off)
            assert actual == words, (
                f"{name} @ 0x{va:x}: got {[hex(x) for x in actual]}, expected {[hex(x) for x in words]}"
            )
        ipt_checked = True

    ff_tag = "+ 1 featureflags 22-insn" if ff_checked else "(DSC optional)"
    ipt_tag = "+ 4 libIPTelephony prologues & 5 offsets" if ipt_checked else "(libIPTelephony optional)"
    print(f"[PASS] 4. Real 23G90 prologues match inject_bb26.c (3 bool + 6 framed eSIM/Vinyl/Wave6-8 {ff_tag} {ipt_tag})")


def test_inject_bb26_host_and_arm64e(
    repo_root: Path, work_dir: Path, host_bin: Path, ios_sdk: Path, re_dir: Path = DEFAULT_RE_DIR
) -> dict:
    src = repo_root / "userland/inject_bb26.c"
    src_cxx = repo_root / "userland/inject_bb26_cxx.cpp"
    assert src.is_file(), f"Missing {src}"
    assert src_cxx.is_file(), f"Missing {src_cxx}"
    out_dir = work_dir / "out"
    out_dir.mkdir(parents=True, exist_ok=True)

    # 5a. Host Linux strict ASan + LSan + UBSan (-fno-sanitize-recover=undefined) dual-compiler (clang-18 + gcc) + C++17 TSan
    native_clang = shutil.which("clang-18", path="/usr/bin:/bin") or shutil.which("clang", path="/usr/bin:/bin")
    native_clangxx = shutil.which("clang++-18", path="/usr/bin:/bin") or shutil.which("clang++", path="/usr/bin:/bin")
    native_gcc = shutil.which("gcc", path="/usr/bin:/bin")
    native_gxx = shutil.which("g++", path="/usr/bin:/bin")
    assert native_clang is not None, "Native host clang not found in /usr/bin"
    assert native_clangxx is not None, "Native host clang++ not found in /usr/bin"
    host_env = dict(os.environ)
    host_env["PATH"] = "/usr/bin:/bin"
    host_env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
    host_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    tsan_env = dict(host_env)
    tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"

    strict_san_flags = [
        "-O1",
        "-g",
        "-pthread",
        "-fsanitize=address,undefined",
        "-fno-sanitize-recover=undefined",
        "-fno-omit-frame-pointer",
        "-Wall",
        "-Wextra",
        "-Wformat=2",
        "-Werror",
    ]
    tsan_flags = [
        "-O1",
        "-g",
        "-pthread",
        "-fsanitize=thread",
        "-fno-omit-frame-pointer",
        "-Wall",
        "-Wextra",
        "-Wformat=2",
        "-Werror",
    ]

    compilers_tested: list[str] = []
    tsan_tested: list[str] = []
    setarch_bin = shutil.which("setarch", path="/usr/bin:/bin")
    with tempfile.TemporaryDirectory(prefix="bb26_host_", dir=str(work_dir)) as td:
        toolchains = [("clang", native_clang, native_clangxx)]
        if native_gcc is not None and native_gxx is not None:
            toolchains.append(("gcc", native_gcc, native_gxx))

        for tc_name, cc_bin, cxx_bin in toolchains:
            host_bin_exe = Path(td) / f"test_inject_bb26_host_{tc_name}"
            run_cmd(
                [cc_bin, *strict_san_flags, "-DRW_BB26_HOST_TEST", str(src), "-o", str(host_bin_exe)],
                env=host_env,
            )
            res = run_cmd([str(host_bin_exe)], env=host_env)
            assert "[PASS] inject_bb26 host unit tests (all 19 suites, 100000 fuzz steps" in res.stdout, res.stdout

            c_lib_obj = Path(td) / f"inject_bb26_host_lib_{tc_name}.o"
            cxx_mt_exe = Path(td) / f"test_inject_bb26_cxx_mt_host_{tc_name}"
            run_cmd(
                [cc_bin, *strict_san_flags, "-DRW_BB26_HOST_TEST", "-DRW_BB26_HOST_LIB", "-c", str(src), "-o", str(c_lib_obj)],
                env=host_env,
            )
            run_cmd(
                [
                    cxx_bin,
                    "-std=c++17",
                    "-fno-exceptions",
                    "-fno-rtti",
                    *strict_san_flags,
                    "-DRW_BB26_HOST_TEST",
                    str(src_cxx),
                    str(c_lib_obj),
                    "-o",
                    str(cxx_mt_exe),
                ],
                env=host_env,
            )
            res_cxx = run_cmd([str(cxx_mt_exe)], env=host_env)
            assert (
                "[PASS] inject_bb26_cxx host C++17 MT+RAII+OOM+Chaos+Reentrancy+WideDict+W102Phone stress "
                "(8/8 suites, up to 16 threads, depth 1..16, 150000 concurrent ops"
            ) in res_cxx.stdout, res_cxx.stdout
            compilers_tested.append(tc_name)

            # 5a-3. Dual-compiler ThreadSanitizer (-fsanitize=thread) 16-thread 150,000-op zero-data-race verification
            c_tsan_obj = Path(td) / f"inject_bb26_host_lib_tsan_{tc_name}.o"
            cxx_tsan_exe = Path(td) / f"test_inject_bb26_cxx_mt_tsan_{tc_name}"
            run_cmd(
                [cc_bin, *tsan_flags, "-DRW_BB26_HOST_TEST", "-DRW_BB26_HOST_LIB", "-c", str(src), "-o", str(c_tsan_obj)],
                env=tsan_env,
            )
            run_cmd(
                [
                    cxx_bin,
                    "-std=c++17",
                    "-fno-exceptions",
                    "-fno-rtti",
                    *tsan_flags,
                    "-DRW_BB26_HOST_TEST",
                    str(src_cxx),
                    str(c_tsan_obj),
                    "-o",
                    str(cxx_tsan_exe),
                ],
                env=tsan_env,
            )
            tsan_argv = (
                [setarch_bin, platform.machine(), "-R", str(cxx_tsan_exe)]
                if (tc_name == "gcc" and setarch_bin is not None)
                else [str(cxx_tsan_exe)]
            )
            res_tsan = run_cmd(tsan_argv, env=tsan_env)
            assert (
                "[PASS] inject_bb26_cxx host C++17 MT+RAII+OOM+Chaos+Reentrancy+WideDict+W102Phone stress "
                "(8/8 suites, up to 16 threads, depth 1..16, 150000 concurrent ops"
            ) in res_tsan.stdout, res_tsan.stdout
            tsan_tested.append(tc_name)

    # 5b. Authoritative arm64e dylib build + tapi-tbd v4 stubs + x8 sret disasm + chained-fixups + codesign audit
    dylib_info = mcc.build_inject_bb26(repo_root, out_dir, host_bin=host_bin, ios_sdk=ios_sdk)
    assert dylib_info["x8_sret_verified"] is True
    assert dylib_info["codesign_valid"] is True
    assert dylib_info["interpose_entries"] == 9
    assert dylib_info["interpose_bytes"] == 144
    assert mcc.CARRIER_BUNDLE_UTILS_INSTALL_NAME in dylib_info["linked_dylibs"]
    assert mcc.COMMCENTER_BASE_INSTALL_NAME in dylib_info["linked_dylibs"]

    # 5c. Confirm mk_commcenter_bb.py CLI --build-inject-dylib path works end-to-end
    run_cmd(
        [
            sys.executable,
            str(SCRIPT_DIR / "mk_commcenter_bb.py"),
            "--input", str(re_dir / "CommCenter"),
            "--out-dir", str(out_dir),
            "--host-bin", str(host_bin),
            "--ios-sdk", str(ios_sdk),
            "--repo-root", str(repo_root),
            "--emit-mav25-manifest",
            "--build-inject-dylib",
        ]
    )
    assert mcc.sha256_bytes((out_dir / "libredwood26_bb.dylib").read_bytes()) == dylib_info["sha256"]

    tc_tag = "+".join(compilers_tested)
    tsan_tag = "+".join(tsan_tested)
    print(
        f"[PASS] 5. inject_bb26 [{tc_tag} strict-UBSan + {tsan_tag} TSan] C(19/19, 100k fuzz) + C++17 MT(8/8, 16T d1..16 wide32-128 x 150k ops = 250k/tc, 800k total) + arm64e dylib OK "
        f"({dylib_info['size']} B, 9 interpose / 144 B, x8 sret verified, sha256={dylib_info['sha256'][:16]}...)"
    )
    return dylib_info


def test_verify_bb_userland_live_host(repo_root: Path, work_dir: Path) -> None:
    """Validate zero-write scripts/userland/verify_bb_userland_live.py CLI, readonly guard & fixtures."""
    vscript = repo_root / "scripts/userland/verify_bb_userland_live.py"
    assert vscript.is_file(), f"Missing {vscript}"
    import importlib.util

    spec = importlib.util.spec_from_file_location("verify_bb_userland_live", str(vscript))
    assert spec is not None and spec.loader is not None
    vmod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vmod)

    # 6a. CLI --offline-fixture all (6 healthy profiles incl. live-v58-wave6 + live-v58-wave7-unicom + 8 negative guards)
    out_json = work_dir / "bb_userland_verify_offline.json"
    proc = run_cmd([sys.executable, str(vscript), "--offline-fixture", "all", "--json-out", str(out_json)])
    verdict = json.loads(proc.stdout)
    assert verdict["schema"] == "nx789j.bb_userland.verify.v1"
    assert verdict["verdict"] == "PASS"
    assert verdict["readonly"] is True
    assert verdict["checks_failed"] == 0
    assert len(verdict["profiles"]) == 6
    assert "live-v58-wave6-com7" in verdict["profiles"] and "live-v58-wave7-unicom-com7" in verdict["profiles"]
    assert all(v == "CAUGHT" for v in verdict["negative_guards"].values())
    assert len(verdict["negative_guards"]) == 8
    assert verdict["zero_pii_ok"] is True
    assert json.loads(out_json.read_text(encoding="utf-8")) == verdict

    # Verify desensitized live v58-wave6 COM7 replay fixture (18/18 PASS, pid=30, wave9_readiness)
    p_w6 = run_cmd([sys.executable, str(vscript), "--offline-fixture", "live-v58-wave6-com7"])
    v_w6 = json.loads(p_w6.stdout)
    assert v_w6["verdict"] == "PASS" and v_w6["checks_passed"] == 18 and v_w6["checks_failed"] == 0
    assert v_w6["parsed"]["log"]["init"]["pid"] == 30
    assert v_w6["parsed"]["processes"]["commcenter_pids"] == [30]
    assert v_w6["parsed"]["wave9_readiness"]["all_wave6789_aligned"] is True

    # Verify desensitized live v58-wave7 China Unicom COM7 replay fixture (22/22 PASS, pid=31, volte-active)
    p_w7 = run_cmd([sys.executable, str(vscript), "--offline-fixture", "live-v58-wave7-unicom-com7"])
    v_w7 = json.loads(p_w7.stdout)
    assert v_w7["verdict"] == "PASS" and v_w7["checks_passed"] == 22 and v_w7["checks_failed"] == 0
    assert v_w7["parsed"]["log"]["init"]["pid"] == 31
    assert v_w7["parsed"]["processes"]["commcenter_pids"] == [31]
    assert v_w7["parsed"]["processes"]["abm_helper_alive"] is True
    assert v_w7["parsed"]["log"]["rtp_alias"]["aliased"] is True
    assert v_w7["parsed"]["wave9_readiness"]["all_wave6789_aligned"] is True
    assert v_w7["zero_pii_ok"] is True

    # 6b. CLI --stdin combined bundle (with section headers + headerless)
    log_t, ps_t, crash_t, ba_t, prof = vmod._make_fixture("volte-active")
    combined_hdr = f"[LOG]\n{log_t}\n[PS]\n{ps_t}\n[CRASHES]\n{crash_t}\n[BOOTARGS]\n{ba_t}\n"
    p_stdin = subprocess.run(
        [sys.executable, str(vscript), "--stdin", "--expect-profile", prof],
        input=combined_hdr,
        capture_output=True,
        text=True,
    )
    assert p_stdin.returncode == 0, p_stdin.stdout + p_stdin.stderr
    v_stdin = json.loads(p_stdin.stdout)
    assert v_stdin["verdict"] == "PASS" and v_stdin["parsed"]["log"]["rtp_alias"]["aliased"] is True

    # Headerless raw stream routing + multiple CommCenter restarts (latest PID wins!)
    stale_cc = (
        "hakios-bb: init proc=CommCenter pid=101 fake_boot=1 ap_media=1 block_resets=0 no_reset_panic=1 "
        "no_esim=1 no_skywalk=1 sms_fb=1 no_pkt_flt=1 no_dual_sa=1 pdp_cap=4 no_emerg_ext=1\n"
        "hakios-bb: capabilities::ct::supportedPDPContextCount framed prologue mismatch at 0x0 (refusing unsafe write)\n"
    )
    raw_mix = stale_cc + log_t + ps_t + ba_t
    p_raw = subprocess.run(
        [sys.executable, str(vscript), "--stdin", "--expect-profile", "volte-active"],
        input=raw_mix,
        capture_output=True,
        text=True,
    )
    assert p_raw.returncode == 0, p_raw.stdout + p_raw.stderr
    v_raw = json.loads(p_raw.stdout)
    assert v_raw["parsed"]["log"]["commcenter_init_count"] == 2
    assert v_raw["parsed"]["log"]["init"]["pid"] == 318

    # 6c. Mock --com7 transport: verifies ONLY whitelisted readonly commands execute
    seen_cmds: list[str] = []
    def mock_transport(cmd: str) -> str:
        seen_cmds.append(cmd)
        if cmd == vmod.READONLY_LOG_CMD:
            return log_t
        if cmd == vmod.READONLY_PS_CMD:
            return ps_t
        if cmd == vmod.READONLY_CRASH_CMD:
            return crash_t
        if cmd == vmod.READONLY_BOOTARGS_CMD:
            return ba_t
        raise AssertionError(f"Unexpected COM7 command: {cmd}")

    v_com7 = vmod.run_com7_live("COM7", None, "volte-active", 10, transport_fn=mock_transport)
    assert v_com7["verdict"] == "PASS"
    assert set(seen_cmds) == vmod.ALLOWED_READONLY_COM7_CMDS

    # Verify real scripts/host/hot.py argv contract (`pull`, `ps`, `sysctl`, `run /var/jb/usr/bin/sh -c`)
    fake_hot = work_dir / "hot.py"
    ba_argv = vmod._build_hot_py_argv(fake_hot, "COM7", vmod.READONLY_BOOTARGS_CMD)
    assert ba_argv[4:] == ["sysctl", "kern.bootargs"]
    log_argv = vmod._build_hot_py_argv(fake_hot, "COM7", vmod.READONLY_LOG_CMD)
    assert log_argv[4:7] == ["run", "/var/jb/usr/bin/sh", "-c"] and "export PATH=/var/jb/usr/sbin:/var/jb/usr/bin" in log_argv[7]
    pull_argv = vmod._build_hot_py_pull_argv(fake_hot, "COM7", "/tmp/hakios_bb26.log", work_dir / "pulled.log")
    assert pull_argv[4:6] == ["pull", "/tmp/hakios_bb26.log"]
    ps_argv = vmod._build_hot_py_ps_argv(fake_hot, "COM7")
    assert ps_argv[4:] == ["ps"]
    try:
        vmod._build_hot_py_pull_argv(fake_hot, "COM7", "/etc/passwd", work_dir / "bad.txt")
        raise AssertionError("Expected non-whitelisted pull path rejection")
    except RuntimeError:
        pass
    ba_parsed = vmod.parse_bootargs_audit("status=0: serial=3 debug=0x8 bb_fake_boot=1\x00\n[exit=0]\n")
    assert ba_parsed["present"] is True and ba_parsed["forbidden_tokens"] == []
    ba_err = vmod.parse_bootargs_audit("status=2: sysctl get kern.bootargs: No such file or directory\n")
    assert ba_err["present"] is False and ba_err["token_count"] == 0
    ps_native = vmod.parse_ps_output("1\t0\tlaunchd\n241\t1\tabm-helper\n318\t1\tCommCenter\n")
    assert ps_native["commcenter_alive"] is True and ps_native["commcenter_pids"] == [318] and ps_native["abm_helper_alive"] is True
    assert vmod._strip_hot_run_trailer("hakios-bb: mg HasBaseband=1 cellular-data=1\n[exit=0]\n") == "hakios-bb: mg HasBaseband=1 cellular-data=1\n"
    # Verify real COM6 nanosecond timestamps do NOT trigger false-positive PII hits
    assert vmod.scan_zero_pii("[1765063509123456] hakios_bb: qmux online pdp_max=4") == []
    assert "raw_cn_imsi" in vmod.scan_zero_pii("460001234567890")
    assert "raw_cn_iccid" in vmod.scan_zero_pii("89860012345678901234")

    # End-to-end subprocess test against a realistic mock hot.py (pull + ps fallback + sysctl + run /var/jb/usr/bin/sh -c)
    mock_hot_script = work_dir / "mock_hot_e2e.py"
    mock_log_src = work_dir / "mock_device_bb26.log"
    mock_log_src.write_text(log_t, encoding="utf-8")
    mock_hot_calls = work_dir / "mock_hot_calls.log"
    mock_hot_script.write_text(
        "import pathlib, sys\n"
        f"log_src = pathlib.Path({str(mock_log_src)!r})\n"
        f"calls_f = pathlib.Path({str(mock_hot_calls)!r})\n"
        "args = sys.argv[1:]\n"
        "with calls_f.open('a', encoding='utf-8') as cf:\n"
        "    cf.write(' '.join(args) + '\\n')\n"
        "if '--port' in args:\n"
        "    idx = args.index('--port')\n"
        "    sub = args[idx + 2:]\n"
        "else:\n"
        "    sub = args\n"
        "cmd = sub[0]\n"
        "if cmd == 'pull':\n"
        "    assert sub[1] == '/tmp/hakios_bb26.log'\n"
        "    pathlib.Path(sub[2]).write_text(log_src.read_text(encoding='utf-8'), encoding='utf-8')\n"
        "    print('pulled ok')\n"
        "elif cmd == 'ps':\n"
        "    print('1\\t0\\tlaunchd')\n"
        "    print('241\\t1\\tabm-helper')\n"
        "    print('318\\t1\\tCommCenter')\n"
        "elif cmd == 'sysctl':\n"
        "    assert sub[1] == 'kern.bootargs'\n"
        f"    print('status=0: ' + {ba_t.strip()!r} + '\\x00')\n"
        "elif cmd == 'run':\n"
        "    assert sub[1] == '/var/jb/usr/bin/sh' and sub[2] == '-c'\n"
        "    # Simulate minimal rootfs without `ps` so native `hot.py ps` fallback is exercised\n"
        "    print('[exit=0]')\n"
        "else:\n"
        "    sys.exit(2)\n",
        encoding="utf-8",
    )
    if mock_hot_calls.exists():
        mock_hot_calls.unlink()
    v_hot_e2e = vmod.run_com7_live("COM7", str(mock_hot_script), "volte-active", 10)
    assert v_hot_e2e["verdict"] == "PASS", f"Mock hot.py E2E failed: {v_hot_e2e}"
    recorded_calls = mock_hot_calls.read_text(encoding="utf-8")
    assert " pull /tmp/hakios_bb26.log " in recorded_calls
    assert " ps\n" in recorded_calls or recorded_calls.strip().endswith(" ps")
    assert " sysctl kern.bootargs" in recorded_calls
    assert " run /var/jb/usr/bin/sh -c " in recorded_calls
    assert " exec " not in recorded_calls

    # 6d. Strict readonly guard rejects ANY write/kill/reboot/non-whitelisted command
    for bad_cmd in (
        "sysctl -w kern.bootargs=foo",
        "killall CommCenter",
        "rm -f /tmp/hakios_bb26.log",
        "cat /tmp/hakios_bb26.log > /tmp/out",
        "reboot",
        "cat /etc/passwd",
    ):
        try:
            vmod.assert_readonly_command(bad_cmd, enforce_whitelist=True)
            raise AssertionError(f"Expected readonly rejection for: {bad_cmd}")
        except RuntimeError:
            pass

    # 6e. Negative CLI exit code 1 on fault fixture
    p_fail = subprocess.run(
        [sys.executable, str(vscript), "--offline-fixture", "fault-emerg-ext"],
        capture_output=True,
        text=True,
    )
    assert p_fail.returncode == 1
    assert json.loads(p_fail.stdout)["verdict"] == "FAIL"

    # 6f. Wave 9 CLI --offline-fixture series-all (2 healthy soaks + 4 negative soak guards)
    ser_json = work_dir / "bb_userland_series_offline.json"
    ser_html = work_dir / "bb_userland_series_offline.html"
    ser_md = work_dir / "bb_userland_series_offline.md"
    p_ser = run_cmd([
        sys.executable, str(vscript),
        "--offline-fixture", "series-all",
        "--json-out", str(ser_json),
        "--report-html", str(ser_html),
        "--report-md", str(ser_md),
    ])
    ser_verdict = json.loads(p_ser.stdout)
    assert ser_verdict["schema"] == "nx789j.bb_userland.series.v1"
    assert ser_verdict["verdict"] == "PASS"
    assert ser_verdict["readonly"] is True
    assert ser_verdict["checks_failed"] == 0
    assert ser_verdict["sample_count"] == 7
    assert len(ser_verdict["profiles"]) == 2
    assert len(ser_verdict["negative_guards"]) == 4
    assert all(v == "CAUGHT" for v in ser_verdict["negative_guards"].values())
    assert json.loads(ser_json.read_text(encoding="utf-8")) == ser_verdict

    # Negative series CLI exit code 1 on silent restart fixture
    p_ser_fail = subprocess.run(
        [sys.executable, str(vscript), "--offline-fixture", "series-fault-restart"],
        capture_output=True,
        text=True,
    )
    assert p_ser_fail.returncode == 1
    v_sf = json.loads(p_ser_fail.stdout)
    assert v_sf["schema"] == "nx789j.bb_userland.series.v1" and v_sf["verdict"] == "FAIL"
    assert v_sf["summary"]["pid_stable"] is False

    # 6g. --series (JSON array, NDJSON, delimited text) & --series-stdin + <2 sample rejection
    ims_samples, _ = vmod._make_series_fixture("series-ims-soak")
    f_json_arr = work_dir / "bb_series_arr.json"
    f_json_arr.write_text(json.dumps(ims_samples), encoding="utf-8")
    p_arr = run_cmd([sys.executable, str(vscript), "--series", str(f_json_arr), "--series-mode", "ims-soak"])
    v_arr = json.loads(p_arr.stdout)
    assert v_arr["schema"] == "nx789j.bb_userland.series.v1" and v_arr["verdict"] == "PASS"
    assert v_arr["summary"]["pid_stable"] is True and v_arr["summary"]["ims_patches_max"] == 3

    ndjson_txt = "\n".join(json.dumps(s) for s in ims_samples) + "\n"
    p_nd = subprocess.run(
        [sys.executable, str(vscript), "--series-stdin", "--series-mode", "ims-soak"],
        input=ndjson_txt,
        capture_output=True,
        text=True,
    )
    assert p_nd.returncode == 0, p_nd.stdout + p_nd.stderr
    assert json.loads(p_nd.stdout)["verdict"] == "PASS"

    delim_blocks = "\n".join(
        f"--- SAMPLE {s['label']} ---\n[LOG]\n{s['log']}\n[PS]\n{s['ps']}\n[CRASHES]\n{s['crashes']}\n[BOOTARGS]\n{s['bootargs']}\n"
        for s in ims_samples
    )
    p_del = subprocess.run(
        [sys.executable, str(vscript), "--series-stdin", "--series-mode", "ims-soak"],
        input=delim_blocks,
        capture_output=True,
        text=True,
    )
    assert p_del.returncode == 0, p_del.stdout + p_del.stderr
    v_del = json.loads(p_del.stdout)
    assert v_del["verdict"] == "PASS" and v_del["sample_count"] == 4

    # Single sample (<2) must FAIL series verification
    v_one = vmod.verify_bb_userland_series([ims_samples[0]], series_mode="ims-soak")
    assert v_one["verdict"] == "FAIL" and any("series_min_samples" in f for f in v_one["failures"])

    # 6h. Mock --com7-series 3: verifies strictly whitelisted readonly commands (3x4=12) + zero writes
    ser_cmds: list[str] = []
    sleeps: list[float] = []
    def mock_ser_transport(cmd: str) -> str:
        ser_cmds.append(cmd)
        idx = min((len(ser_cmds) - 1) // 4, len(ims_samples) - 1)
        s = ims_samples[idx]
        if cmd == vmod.READONLY_LOG_CMD:
            return s["log"]
        if cmd == vmod.READONLY_PS_CMD:
            return s["ps"]
        if cmd == vmod.READONLY_CRASH_CMD:
            return s["crashes"]
        if cmd == vmod.READONLY_BOOTARGS_CMD:
            return s["bootargs"]
        raise AssertionError(f"Unexpected COM7 series command: {cmd}")

    v_c7s = vmod.run_com7_series(
        "COM7", None, 3, 250, "ims-soak", 10,
        transport_fn=mock_ser_transport,
        sleep_fn=sleeps.append,
    )
    assert v_c7s["schema"] == "nx789j.bb_userland.series.v1" and v_c7s["verdict"] == "PASS"
    assert len(ser_cmds) == 12 and set(ser_cmds) == vmod.ALLOWED_READONLY_COM7_CMDS
    assert sleeps == [0.25, 0.25]
    for bad_n in (0, 1, 61):
        try:
            vmod.run_com7_series("COM7", None, bad_n, 100, "auto", 10, transport_fn=mock_ser_transport)
            raise AssertionError(f"Expected ValueError for --com7-series {bad_n}")
        except ValueError:
            pass

    # 6i. Offline zero-CDN HTML+SVG & Markdown reports (pure LF, zero JS/URL, strict XSS escaping)
    sgl_html = work_dir / "bb_userland_single.html"
    sgl_md = work_dir / "bb_userland_single.md"
    p_sgl_rep = run_cmd([
        sys.executable, str(vscript),
        "--offline-fixture", "all",
        "--report-html", str(sgl_html),
        "--report-md", str(sgl_md),
    ])
    assert json.loads(p_sgl_rep.stdout)["verdict"] == "PASS"

    for hp in (ser_html, sgl_html):
        raw_h = hp.read_bytes()
        assert b"\r" not in raw_h, f"CR byte in HTML report {hp}"
        txt_h = raw_h.decode("utf-8")
        low_h = txt_h.lower()
        assert txt_h.startswith("<!DOCTYPE html>\n")
        assert "<svg " in txt_h and "</svg>" in txt_h
        assert "<script" not in low_h, f"Forbidden <script> in {hp}"
        assert "http://" not in low_h and "https://" not in low_h, f"External URL in {hp}"

    for mp in (ser_md, sgl_md):
        raw_m = mp.read_bytes()
        assert b"\r" not in raw_m, f"CR byte in MD report {mp}"
        txt_m = raw_m.decode("utf-8")
        assert "## Failures" in txt_m and "PASS" in txt_m

    # Strict XSS payload escaping check on HTML report (title, crash filename, and SVG/table series label)
    xss_payload = '<script>alert("xss")</script><img src=x onerror=alert(1)>'
    xss_crash = 'CommCenter-<img src=x onerror="alert(1)">.ips\n'
    xss_res = vmod.verify_bb_userland_live(log_t, ps_t, xss_crash, ba_t, expect_profile="volte-active")
    assert xss_res["verdict"] == "FAIL"
    xss_html = vmod.render_html_report(xss_res, title=f"Audit {xss_payload}")
    assert "<script" not in xss_html.lower()
    assert "<img " not in xss_html.lower()
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in xss_html
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in xss_html
    # Also verify SVG timeline label escaping on series HTML report
    xss_ser_samples = [dict(ims_samples[0], label=xss_payload), dict(ims_samples[1], label="t1")]
    xss_ser_res = vmod.verify_bb_userland_series(xss_ser_samples, series_mode="ims-soak")
    xss_ser_html = vmod.render_html_report(xss_ser_res)
    assert "<script" not in xss_ser_html.lower() and "<img " not in xss_ser_html.lower()
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in xss_ser_html

    # 6j. COM6 --serial-log replay & --offline-fixture serial-all (nx789j.bb_userland.serial.v1)
    srl_json = work_dir / "bb_userland_serial_offline.json"
    srl_html = work_dir / "bb_userland_serial_offline.html"
    srl_md = work_dir / "bb_userland_serial_offline.md"
    p_srl = run_cmd([
        sys.executable, str(vscript),
        "--offline-fixture", "serial-all",
        "--json-out", str(srl_json),
        "--report-html", str(srl_html),
        "--report-md", str(srl_md),
    ])
    srl_verdict = json.loads(p_srl.stdout)
    assert srl_verdict["schema"] == "nx789j.bb_userland.serial.v1"
    assert srl_verdict["verdict"] == "PASS" and srl_verdict["zero_pii_ok"] is True
    assert len(srl_verdict["scenarios"]) == 5
    assert "serial-v58-wave6-live" in srl_verdict["scenarios"]
    assert "serial-v58-wave7-unicom-live" in srl_verdict["scenarios"]
    assert "serial-v58-wave9-live" in srl_verdict["scenarios"]
    assert len(srl_verdict["negative_guards"]) == 4
    assert all(v == "CAUGHT" for v in srl_verdict["negative_guards"].values())

    for srl_fx in ("serial-v58-wave6-live", "serial-v58-wave7-unicom-live", "serial-v58-wave9-live"):
        f_serial = work_dir / f"{srl_fx}.log"
        f_serial.write_text(vmod._make_serial_fixture(srl_fx), encoding="utf-8")
        p_srl_f = run_cmd([sys.executable, str(vscript), "--serial-log", str(f_serial)])
        v_srl_f = json.loads(p_srl_f.stdout)
        assert v_srl_f["schema"] == "nx789j.bb_userland.serial.v1"
        assert v_srl_f["verdict"] == "PASS" and v_srl_f["zero_pii_ok"] is True

    f_serial_pii = work_dir / "com6_boot_pii.log"
    f_serial_pii.write_text(vmod._make_serial_fixture("serial-fault-pii"), encoding="utf-8")
    p_srl_bad = subprocess.run([sys.executable, str(vscript), "--serial-log", str(f_serial_pii)], capture_output=True, text=True)
    assert p_srl_bad.returncode == 1
    v_srl_bad = json.loads(p_srl_bad.stdout)
    assert v_srl_bad["verdict"] == "FAIL" and v_srl_bad["zero_pii_ok"] is False

    # 6k. Cross-wave --compare BASE_JSON CAND_JSON & --offline-fixture diff-all (rc=2 on regression)
    diff_html = work_dir / "bb_userland_diff_offline.html"
    diff_md = work_dir / "bb_userland_diff_offline.md"
    p_diff = run_cmd([
        sys.executable, str(vscript),
        "--offline-fixture", "diff-all",
        "--report-html", str(diff_html),
        "--report-md", str(diff_md),
    ])
    diff_verdict = json.loads(p_diff.stdout)
    assert diff_verdict["schema"] == "nx789j.bb_userland.diff.v1"
    assert diff_verdict["verdict"] == "PASS" and diff_verdict["regression"] is False
    assert len(diff_verdict["profiles"]) == 3 and "diff-live-v58-w6-to-w7" in diff_verdict["profiles"]
    assert diff_verdict["profiles"]["diff-live-v58-w6-to-w7"]["status"] == "IMPROVED"
    assert len(diff_verdict["negative_guards"]) == 5
    assert all(v == "CAUGHT" for v in diff_verdict["negative_guards"].values())

    # Verify --com7-retries transient recovery (attempt 1 empty -> attempt 2 succeeds) & invalid bounds rejection
    retry_state = {"calls": 0}
    retry_sleeps: list[float] = []
    w6_log, w6_ps, w6_cr, w6_ba, _ = vmod._make_fixture("live-v58-wave6-com7")
    def flaky_transport(cmd: str) -> str:
        retry_state["calls"] += 1
        if retry_state["calls"] <= 4:
            return ""
        if cmd == vmod.READONLY_LOG_CMD:
            return w6_log
        if cmd == vmod.READONLY_PS_CMD:
            return w6_ps
        if cmd == vmod.READONLY_CRASH_CMD:
            return w6_cr
        if cmd == vmod.READONLY_BOOTARGS_CMD:
            return w6_ba
        raise AssertionError(f"Unexpected cmd: {cmd}")
    v_retry = vmod.run_com7_live(
        "COM7", None, "boot-ready", 10,
        transport_fn=flaky_transport, retries=2, sleep_fn=retry_sleeps.append,
    )
    assert v_retry["verdict"] == "PASS" and v_retry["checks_passed"] == 18 and retry_sleeps == [0.25]
    for bad_r in (0, 6):
        try:
            vmod.run_com7_live("COM7", None, "boot-ready", 10, transport_fn=flaky_transport, retries=bad_r)
            raise AssertionError(f"Expected ValueError for retries={bad_r}")
        except ValueError:
            pass

    b_ok, c_imp = vmod._make_diff_fixture("diff-improved")
    f_base = work_dir / "diff_base.json"
    f_cand_ok = work_dir / "diff_cand_ok.json"
    f_base.write_text(json.dumps(b_ok), encoding="utf-8")
    f_cand_ok.write_text(json.dumps(c_imp), encoding="utf-8")
    p_cmp_ok = run_cmd([sys.executable, str(vscript), "--compare", str(f_base), str(f_cand_ok)])
    v_cmp_ok = json.loads(p_cmp_ok.stdout)
    assert v_cmp_ok["schema"] == "nx789j.bb_userland.diff.v1" and v_cmp_ok["verdict"] == "PASS" and v_cmp_ok["status"] == "IMPROVED"

    for reg_fx in ("diff-reg-cap-lost", "diff-reg-crash", "diff-reg-restart", "diff-reg-pii", "diff-reg-hang"):
        rb, rc_obj = vmod._make_diff_fixture(reg_fx)
        f_rb = work_dir / f"{reg_fx}_base.json"
        f_rc = work_dir / f"{reg_fx}_cand.json"
        f_rb.write_text(json.dumps(rb), encoding="utf-8")
        f_rc.write_text(json.dumps(rc_obj), encoding="utf-8")
        p_reg = subprocess.run([sys.executable, str(vscript), "--compare", str(f_rb), str(f_rc)], capture_output=True, text=True)
        assert p_reg.returncode == 2, f"Expected rc=2 for {reg_fx}, got {p_reg.returncode}: {p_reg.stdout}"
        v_reg = json.loads(p_reg.stdout)
        assert v_reg["schema"] == "nx789j.bb_userland.diff.v1" and v_reg["verdict"] == "REGRESSION" and v_reg["regression"] is True

    for hp in (srl_html, diff_html):
        raw_h = hp.read_bytes()
        assert b"\r" not in raw_h, f"CR byte in HTML report {hp}"
        txt_h = raw_h.decode("utf-8")
        low_h = txt_h.lower()
        assert "<svg " in txt_h and "<script" not in low_h and "http://" not in low_h and "https://" not in low_h
    for mp in (srl_md, diff_md):
        assert b"\r" not in mp.read_bytes(), f"CR byte in MD report {mp}"

    # 6m. Wave 11-13 tamper-evident signed archive bundle (--export-bundle & --verify-bundle 7-gate audit + 7 tamper traps)
    for fx, prim_name in (
        ("all", "bb_userland_verdict.json"),
        ("series-all", "bb_userland_series.json"),
        ("serial-all", "bb_userland_serial.json"),
        ("diff-all", "bb_userland_diff.json"),
        ("trend-all", "bb_userland_trend.json"),
    ):
        bdir = work_dir / f"bundle_{fx}"
        if bdir.exists():
            shutil.rmtree(bdir)
        run_cmd([sys.executable, str(vscript), "--offline-fixture", fx, "--export-bundle", str(bdir)])
        assert (bdir / prim_name).is_file()
        assert (bdir / "bb_userland_report.html").is_file()
        assert (bdir / "bb_userland_report.md").is_file()
        assert (bdir / "bundle_manifest.json").is_file()
        assert (bdir / "SHA256SUMS.txt").is_file()
        if fx == "trend-all":
            tcsv = bdir / "bb_userland_trend.csv"
            assert tcsv.is_file() and b"\r" not in tcsv.read_bytes()
            assert tcsv.read_text(encoding="utf-8").splitlines()[0].startswith("wave,schema,verdict,")
        p_vb = run_cmd([sys.executable, str(vscript), "--verify-bundle", str(bdir), "--require-pass"])
        vb = json.loads(p_vb.stdout)
        assert vb["schema"] == "nx789j.bb_userland.bundle_verify.v1"
        assert vb["verdict"] == "PASS" and vb["overall_pass"] is True
        assert vb["checks_passed"] == 7 and vb["checks_failed"] == 0
        assert vb["readonly"] is True and vb["zero_pii_ok"] is True and vb["lun5_touched"] is False

    # 7 negative tamper traps on exported bundle (all MUST fail with exit rc=2!)
    clean_bdir = work_dir / "bundle_all"
    tamper_cases = ("sha256_mismatch", "rogue_file", "crlf_inject", "html_cdn_script", "pii_inject", "path_traversal")
    for tcase in tamper_cases:
        tdir = work_dir / f"bundle_tamper_{tcase}"
        if tdir.exists():
            shutil.rmtree(tdir)
        shutil.copytree(clean_bdir, tdir)
        if tcase == "sha256_mismatch":
            vp = tdir / "bb_userland_verdict.json"
            vp.write_text(vp.read_text(encoding="utf-8") + " \n", encoding="utf-8", newline="\n")
        elif tcase == "rogue_file":
            (tdir / "rogue.txt").write_text("untracked\n", encoding="utf-8", newline="\n")
        elif tcase == "crlf_inject":
            mp = tdir / "bb_userland_report.md"
            mp.write_bytes(mp.read_bytes().replace(b"\n", b"\r\n"))
        elif tcase == "html_cdn_script":
            hp = tdir / "bb_userland_report.html"
            hp.write_text(hp.read_text(encoding="utf-8") + "<script src='https://evil.example/x.js'></script>\n", encoding="utf-8", newline="\n")
        elif tcase == "pii_inject":
            mp = tdir / "bb_userland_report.md"
            mp.write_text(mp.read_text(encoding="utf-8") + "IMSI=460001234567890\n", encoding="utf-8", newline="\n")
        elif tcase == "path_traversal":
            sp = tdir / "SHA256SUMS.txt"
            sp.write_text(sp.read_text(encoding="utf-8") + ("0" * 64) + "  ../escape.txt\n", encoding="utf-8", newline="\n")
        p_bad = subprocess.run([sys.executable, str(vscript), "--verify-bundle", str(tdir)], capture_output=True, text=True)
        assert p_bad.returncode == 2, f"Expected rc=2 for tamper {tcase}, got {p_bad.returncode}: {p_bad.stdout}"
        v_bad = json.loads(p_bad.stdout)
        assert v_bad["schema"] == "nx789j.bb_userland.bundle_verify.v1" and v_bad["verdict"] == "FAIL"

    # Trap 7: --require-pass rejects a FAIL verdict bundle (rc=2) while plain --verify-bundle confirms integrity
    fail_bdir = work_dir / "bundle_fail_verdict"
    if fail_bdir.exists():
        shutil.rmtree(fail_bdir)
    p_fx_fail = subprocess.run(
        [sys.executable, str(vscript), "--offline-fixture", "fault-emerg-ext", "--export-bundle", str(fail_bdir)],
        capture_output=True, text=True,
    )
    assert p_fx_fail.returncode == 1
    p_vb_nopass = run_cmd([sys.executable, str(vscript), "--verify-bundle", str(fail_bdir)])
    assert json.loads(p_vb_nopass.stdout)["verdict"] == "PASS"
    p_vb_req = subprocess.run(
        [sys.executable, str(vscript), "--verify-bundle", str(fail_bdir), "--require-pass"],
        capture_output=True, text=True,
    )
    assert p_vb_req.returncode == 2 and json.loads(p_vb_req.stdout)["verdict"] == "FAIL"

    # 6n. Wave 12-13 single-command signed bundle CI suite (--offline-fixture bundle-all: 6 bundles x 7 gates + 7/7 tamper traps = 49/0 PASS)
    bnd_json = work_dir / "bb_userland_bundle_all.json"
    bnd_html = work_dir / "bb_userland_bundle_all.html"
    bnd_md = work_dir / "bb_userland_bundle_all.md"
    p_ball = run_cmd([
        sys.executable, str(vscript),
        "--offline-fixture", "bundle-all",
        "--json-out", str(bnd_json),
        "--report-html", str(bnd_html),
        "--report-md", str(bnd_md),
    ])
    v_ball = json.loads(p_ball.stdout)
    assert v_ball["schema"] == "nx789j.bb_userland.bundle_verify.v1"
    assert v_ball["verdict"] == "PASS" and v_ball["overall_pass"] is True
    assert v_ball["checks_passed"] == 49 and v_ball["checks_failed"] == 0
    assert set(v_ball["profiles"]) == {
        "bundle-verify-all",
        "bundle-series-all",
        "bundle-serial-all",
        "bundle-diff-all",
        "bundle-trend-all",
        "bundle-fail-verdict-integrity",
    }
    assert len(v_ball["negative_guards"]) == 7 and all(v == "CAUGHT" for v in v_ball["negative_guards"].values())
    assert v_ball["readonly"] is True and v_ball["zero_pii_ok"] is True and v_ball["lun5_touched"] is False
    assert json.loads(bnd_json.read_text(encoding="utf-8")) == v_ball
    raw_bh = bnd_html.read_bytes()
    assert b"\r" not in raw_bh and b"<svg " in raw_bh and b"<script" not in raw_bh.lower()
    assert b"http://" not in raw_bh.lower() and b"https://" not in raw_bh.lower()
    assert b"\r" not in bnd_md.read_bytes()

    # 6o. Wave 13-14 multi-wave evolution trend engine (--offline-fixture trend-all, --trend, --trend-dir, --report-csv, rc=2 on regression)
    tr_json = work_dir / "bb_userland_trend_all.json"
    tr_html = work_dir / "bb_userland_trend_all.html"
    tr_md = work_dir / "bb_userland_trend_all.md"
    tr_csv = work_dir / "bb_userland_trend_all.csv"
    p_tr = run_cmd([
        sys.executable, str(vscript),
        "--offline-fixture", "trend-all",
        "--json-out", str(tr_json),
        "--report-html", str(tr_html),
        "--report-md", str(tr_md),
        "--report-csv", str(tr_csv),
    ])
    v_tr = json.loads(p_tr.stdout)
    assert v_tr["schema"] == "nx789j.bb_userland.trend.v1"
    assert v_tr["verdict"] == "PASS" and v_tr["regression"] is False
    assert v_tr["checks_passed"] == 13 and v_tr["checks_failed"] == 0
    assert set(v_tr["profiles"]) == {
        "trend-v58-w6-to-w7-live",
        "trend-3wave-lifecycle",
        "trend-3wave-steady-volte",
        "trend-dir-natural-order",
        "trend-dir-signed-dedup",
        "trend-verify-signed-inputs-bundle",
    }
    assert len(v_tr["negative_guards"]) == 7 and all(v == "CAUGHT" for v in v_tr["negative_guards"].values())
    assert v_tr["negative_guards"].get("trend-dir-tampered-bundle-rejected") == "CAUGHT"
    assert v_tr["negative_guards"].get("trend-cli-signed-input-tampered") == "CAUGHT"
    assert v_tr["readonly"] is True and v_tr["zero_pii_ok"] is True and v_tr["lun5_touched"] is False
    assert json.loads(tr_json.read_text(encoding="utf-8")) == v_tr
    raw_th = tr_html.read_bytes()
    assert b"\r" not in raw_th and b"<svg " in raw_th and b"<script" not in raw_th.lower()
    assert b"http://" not in raw_th.lower() and b"https://" not in raw_th.lower()
    assert b"\r" not in tr_md.read_bytes()
    raw_tc = tr_csv.read_bytes()
    assert b"\r" not in raw_tc and len(raw_tc.decode("utf-8").splitlines()) == 4

    # CLI --trend & --trend-dir (natural wave order v58-wave6 < v58-wave7 < v58-wave10 + signed CSV bundle + rc=2 on regression)
    f_tw6 = work_dir / "wave6_live.json"
    f_twi = work_dir / "wave7_ims.json"
    f_tw7 = work_dir / "wave7_unicom.json"
    f_tw_bad = work_dir / "wave8_cap_lost.json"
    f_tw6.write_text(json.dumps(v_w6), encoding="utf-8")
    f_twi.write_text(json.dumps(vmod.run_offline_suite("ims-ready")), encoding="utf-8")
    f_tw7.write_text(json.dumps(v_w7), encoding="utf-8")
    f_tw_bad.write_text(json.dumps(vmod.run_offline_suite("fault-emerg-ext")), encoding="utf-8")

    tr_bdir = work_dir / "bundle_cli_trend"
    if tr_bdir.exists():
        shutil.rmtree(tr_bdir)
    p_tr_cli = run_cmd([
        sys.executable, str(vscript),
        "--trend", str(f_tw6), str(f_twi), str(f_tw7),
        "--export-bundle", str(tr_bdir),
    ])
    v_tr_cli = json.loads(p_tr_cli.stdout)
    assert v_tr_cli["schema"] == "nx789j.bb_userland.trend.v1"
    assert v_tr_cli["verdict"] == "PASS" and v_tr_cli["status"] == "IMPROVED" and v_tr_cli["wave_count"] == 3
    assert (tr_bdir / "bb_userland_trend.csv").is_file()
    p_tr_vb = run_cmd([sys.executable, str(vscript), "--verify-bundle", str(tr_bdir), "--require-pass"])
    assert json.loads(p_tr_vb.stdout)["verdict"] == "PASS"

    # CLI --trend-dir with natural numeric wave ordering + same-wave flat+signed dedup + --csv-out alias
    tdir_ok = work_dir / "trend_dir_nat"
    if tdir_ok.exists():
        shutil.rmtree(tdir_ok)
    tdir_ok.mkdir(parents=True)
    (tdir_ok / "v58-wave10.json").write_text(json.dumps(v_w7), encoding="utf-8")
    (tdir_ok / "v58-wave6.json").write_text(json.dumps(v_w6), encoding="utf-8")
    (tdir_ok / "v58-wave7.json").write_text(json.dumps(v_w6), encoding="utf-8")  # flat duplicate (ims=0) must yield to signed bundle!
    vmod.export_bb_userland_bundle(vmod.run_offline_suite("ims-ready"), tdir_ok / "v58-wave7_bundle")
    (tdir_ok / "bundle_manifest.json").write_text(json.dumps({"schema": "nx789j.bb_userland.bundle.v1"}), encoding="utf-8")
    tdir_csv = work_dir / "trend_dir_out.csv"
    tdir_bdir = work_dir / "bundle_trend_dir"
    if tdir_bdir.exists():
        shutil.rmtree(tdir_bdir)
    p_td = run_cmd([
        sys.executable, str(vscript),
        "--trend-dir", str(tdir_ok),
        "--csv-out", str(tdir_csv),
        "--export-bundle", str(tdir_bdir),
    ])
    v_td = json.loads(p_td.stdout)
    assert v_td["schema"] == "nx789j.bb_userland.trend.v1" and v_td["verdict"] == "PASS" and v_td["status"] == "IMPROVED"
    assert [r["wave"] for r in v_td["rows"]] == ["v58-wave6", "v58-wave7_bundle", "v58-wave10"]
    assert int(v_td["rows"][1]["ims_patch_count"]) >= 1, "Signed bundle must supersede flat duplicate JSON"
    assert b"\r" not in tdir_csv.read_bytes() and len(tdir_csv.read_text(encoding="utf-8").splitlines()) == 4
    assert json.loads(run_cmd([sys.executable, str(vscript), "--verify-bundle", str(tdir_bdir), "--require-pass"]).stdout)["verdict"] == "PASS"

    # CLI --trend-dir tampered signed bundle MUST fail closed (rc=2) instead of falling back to flat JSON
    tdir_tamp = work_dir / "trend_dir_tampered_bundle"
    if tdir_tamp.exists():
        shutil.rmtree(tdir_tamp)
    shutil.copytree(tdir_ok, tdir_tamp)
    tb_vp = tdir_tamp / "v58-wave7_bundle" / "bb_userland_verdict.json"
    tb_vp.write_text(tb_vp.read_text(encoding="utf-8") + " \n", encoding="utf-8", newline="\n")
    p_td_tamp = subprocess.run([sys.executable, str(vscript), "--trend-dir", str(tdir_tamp)], capture_output=True, text=True)
    assert p_td_tamp.returncode == 2 and "Tampered signed bundle" in p_td_tamp.stderr, p_td_tamp.stderr

    # Wave 16: CLI --trend with signed bundle dir inputs + --verify-signed-inputs + --export-bundle (and zero partial dir on tamper!)
    sb_w6 = work_dir / "signed_in_w6"
    sb_w7 = work_dir / "signed_in_w7"
    for d in (sb_w6, sb_w7):
        if d.exists():
            shutil.rmtree(d)
    vmod.export_bb_userland_bundle(v_w6, sb_w6)
    vmod.export_bb_userland_bundle(v_w7, sb_w7)
    vsi_out_dir = work_dir / "bundle_vsi_out"
    if vsi_out_dir.exists():
        shutil.rmtree(vsi_out_dir)
    p_vsi = run_cmd([
        sys.executable, str(vscript),
        "--trend", str(sb_w6), str(sb_w7),
        "--verify-signed-inputs",
        "--export-bundle", str(vsi_out_dir),
    ])
    v_vsi = json.loads(p_vsi.stdout)
    assert v_vsi["verdict"] == "PASS" and v_vsi["signed_inputs_verified"] == 2 and v_vsi["input_integrity_errors"] == []
    assert json.loads(run_cmd([sys.executable, str(vscript), "--verify-bundle", str(vsi_out_dir), "--require-pass"]).stdout)["verdict"] == "PASS"

    # Tamper sb_w7 and prove --verify-signed-inputs aborts with rc=2 BEFORE creating target export dir
    sb_w7_vp = sb_w7 / "bb_userland_verdict.json"
    sb_w7_vp.write_text(sb_w7_vp.read_text(encoding="utf-8") + " \n", encoding="utf-8", newline="\n")
    vsi_bad_out = work_dir / "bundle_vsi_should_not_exist"
    if vsi_bad_out.exists():
        shutil.rmtree(vsi_bad_out)
    p_vsi_bad = subprocess.run(
        [sys.executable, str(vscript), "--trend", str(sb_w6), str(sb_w7), "--verify-signed-inputs", "--export-bundle", str(vsi_bad_out)],
        capture_output=True, text=True,
    )
    assert p_vsi_bad.returncode == 2 and "SIGNED_INPUT_TAMPERED" in p_vsi_bad.stderr, p_vsi_bad.stderr
    assert not vsi_bad_out.exists(), "Tampered signed input must fail closed before creating --export-bundle dir"

    # --trend-dir regression (rc=2) and <2 files rejection (rc=2)
    tdir_reg = work_dir / "trend_dir_reg"
    if tdir_reg.exists():
        shutil.rmtree(tdir_reg)
    tdir_reg.mkdir(parents=True)
    (tdir_reg / "v58-wave6.json").write_text(json.dumps(v_w6), encoding="utf-8")
    (tdir_reg / "v58-wave7.json").write_text(json.dumps(v_w7), encoding="utf-8")
    (tdir_reg / "v58-wave8.json").write_text(json.dumps(vmod.run_offline_suite("fault-emerg-ext")), encoding="utf-8")
    p_td_reg = subprocess.run([sys.executable, str(vscript), "--trend-dir", str(tdir_reg)], capture_output=True, text=True)
    assert p_td_reg.returncode == 2 and json.loads(p_td_reg.stdout)["verdict"] == "REGRESSION"

    tdir_one = work_dir / "trend_dir_one"
    if tdir_one.exists():
        shutil.rmtree(tdir_one)
    tdir_one.mkdir(parents=True)
    (tdir_one / "v58-wave6.json").write_text(json.dumps(v_w6), encoding="utf-8")
    p_td_one = subprocess.run([sys.executable, str(vscript), "--trend-dir", str(tdir_one)], capture_output=True, text=True)
    assert p_td_one.returncode == 2

    p_tr_reg = subprocess.run(
        [sys.executable, str(vscript), "--trend", str(f_tw6), str(f_tw7), str(f_tw_bad)],
        capture_output=True, text=True,
    )
    assert p_tr_reg.returncode == 2, f"Expected rc=2 on --trend regression, got {p_tr_reg.returncode}: {p_tr_reg.stdout}"
    v_tr_reg = json.loads(p_tr_reg.stdout)
    assert v_tr_reg["schema"] == "nx789j.bb_userland.trend.v1" and v_tr_reg["verdict"] == "REGRESSION" and v_tr_reg["regression"] is True

    p_tr_one = subprocess.run([sys.executable, str(vscript), "--trend", str(f_tw6)], capture_output=True, text=True)
    assert p_tr_one.returncode != 0

    xss_tr = vmod.compute_bb_userland_trend([(xss_payload, v_w6), ("w7-ok", v_w7)])
    xss_tr_html = vmod.render_html_report(xss_tr)
    assert "<script" not in xss_tr_html.lower() and "<img " not in xss_tr_html.lower()
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in xss_tr_html

    # 6l. fleet_dashboard.py auto-discovery compatibility (--help wrap-safe tokens even at COLUMNS=80)
    env80 = dict(os.environ)
    env80["COLUMNS"] = "80"
    p_help = subprocess.run([sys.executable, str(vscript), "--help"], capture_output=True, text=True, env=env80)
    assert p_help.returncode == 0, p_help.stdout + p_help.stderr
    htxt = p_help.stdout + "\n" + p_help.stderr
    for req_tok in (
        "--offline-fixture", "series-all", "serial-all", "diff-all", "bundle-all", "trend-all",
        "--serial-log", "--compare", "--trend", "--trend-dir", "--com7", "--com7-series", "--com7-retries", "--interval-ms",
        "--hot-py", "--timeout", "--report-html", "--report-md", "--report-csv", "--csv-out",
        "--export-bundle", "--verify-bundle", "--require-pass", "--verify-signed-inputs",
    ):
        assert req_tok in htxt, f"Missing fleet_dashboard discovery token in --help (COLUMNS=80): {req_tok}\n{htxt}"
    assert not any(tok in htxt for tok in (" --port ", " --port,", "[--port")), (
        "--port flag must stay absent so fleet_dashboard uses --com7 PORT --com7-series N"
    )

    print(
        f"[PASS] 6. verify_bb_userland_live.py host gates OK "
        f"(6/2/5/3/6/6 healthy incl. serial-v58-wave9-live + trend-all 13/0 + verify-signed-inputs, 8/4/4/5/7/7 negative + bundle-all 49/0, series/serial/compare-rc2/trend-rc2/bundle-rc2/retries/HTML+SVG+MD+CSV/XSS/fleet-discovery, "
        f"schemas=verify+series+serial+diff+trend+bundle.v1)"
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run full offline M3 userland verification suite.")
    ap.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    ap.add_argument("--re-dir", type=Path, default=DEFAULT_RE_DIR)
    ap.add_argument("--work-dir", type=Path, default=DEFAULT_WORK_DIR)
    ap.add_argument("--host-bin", type=Path, default=DEFAULT_HOST_BIN)
    ap.add_argument("--ios-sdk", type=Path, default=DEFAULT_IOS_SDK)
    args = ap.parse_args(argv)

    check_hygiene(args.repo_root)
    cc_manifest = test_real_commcenter_e2e(args.re_dir, args.work_dir, args.host_bin)
    test_negative_fail_closed(args.re_dir, args.work_dir, args.host_bin)
    test_libtelephony_cap_prologues_match_real_binary(args.re_dir)
    dylib_info = test_inject_bb26_host_and_arm64e(args.repo_root, args.work_dir, args.host_bin, args.ios_sdk, args.re_dir)
    test_verify_bb_userland_live_host(args.repo_root, args.work_dir)

    print(
        "\n=== ALL 6 M3-USERLAND HOST SUITES PASSED ===\n"
        f"  Patched CommCenter: {cc_manifest['output']['path']} ({cc_manifest['output']['size']} B, "
        f"cdhash={cc_manifest['output']['cdhash']})\n"
        f"  TrustCache v1:      {cc_manifest['trustcache_v1']['path']} ({cc_manifest['trustcache_v1']['size']} B)\n"
        f"  Inject Dylib:       {dylib_info['path']} ({dylib_info['size']} B, sha256={dylib_info['sha256'][:16]}...)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
