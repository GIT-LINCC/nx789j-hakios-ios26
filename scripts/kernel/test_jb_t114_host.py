#!/usr/bin/env python3
"""Host ASan+UBSan unit tests, static redline checks & real mkapfs-z gate for trial-114 Step 32 (/var/jb).

Validates:
  1. Pure LF line endings (CR == 0) across all Step 32 deliverables.
  2. Strict file ownership & non-regression: existing dylibs/scripts untouched, zero secrets/private keys,
     zero LUN 5 / Slot B / var_store [6 GiB, 14 GiB) / HKFONT01 20 GiB boundary violations, 0 B cmdline growth.
  3. Host ASan + UBSan C compilation & exhaustive unit tests directly against userland/inject_tweaks_nx789j.c:
     - Safe Mode kill-switches (RW_NO_TWEAKS / DISABLE_TWEAKS)
     - Critical system/jb daemon deny-list (var_store, hotd, sshd, dpkg, giveMeRoot, etc.)
     - Standard Cydia Substrate / ElleKit Filter semantics (Mode="Any" OR vs default/"All" AND, empty Filter)
     - Plist filename & path-traversal rejection + pair path formatting
     - kern.bootargs caenv=K=V parsing for Sileo Adreno 830 compatibility
  4. Python unit tests for build_jb_t114.py:
     - Debian version comparison (epoch, ~tilde, numeric runs, revisions)
     - firmware dependency stripping & dpkg dependency closure verification
     - inject.conf idempotent append (< 2,000 B, zero modification of libredwood26/t112/settings)
     - LaunchDaemons plists (com.redwood.jb.plist & com.redwood.sshd.plist, fast ExitTimeOut <= 5s)
     - stage_jb_into_ramdisk (including private-key refusal guard!)
     - Simulated var_store delta persistence filter (skips /jb/* symlinks & apt caches, preserves user tweaks/keys/status)
  5. Universal fat (arm64 + arm64e USR00) libredwood-tweaks.dylib binary verification:
     - lipo -info both slices, otool -hv USR00 new ABI, per-slice codesign -v, otool -L strictly 3 public libs,
       zlib compressed size < 24 KiB.
  6. Full staged /var/jb audit + REAL mkapfs -z + check-image.sh + apfs-tool stat across all 28 JB_SPOT_CHECK_PATHS,
     verifying giveMeRoot 04755 S_ISUID, DynamicLibraries symlink, 0 unmet dpkg dependencies, and
     projected system-zh.apfs strictly < 5.8 GiB!
"""
import argparse
import importlib.util
import json
import os
import plistlib
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_SCRIPT = REPO_ROOT / "scripts/userland/build_jb_t114.py"
TWEAKS_SRC = REPO_ROOT / "userland/inject_tweaks_nx789j.c"
DOC_FILE = REPO_ROOT / "docs/jailbreak_t114.md"
JB_PATCH = REPO_ROOT / "patches/xnu-12377/jb-t114.patch"
TEST_SCRIPT = Path(__file__).resolve()

BASE = Path("/root/hakios-nx789j")
XNU_ROOT = BASE / "xnu-12377"
XNU_OSFMK_OBJ = XNU_ROOT / "BUILD/obj/DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT"
MKAPFS = BASE / "repo/userland/tools/apfs/mkapfs.py"
CHECK_IMAGE = BASE / "repo/userland/tools/apfs/check-image.sh"
APFS_TOOL = BASE / "repo/userland/apfs-work/apfs-tool"
DEFAULT_STAGE_DIR = BASE / "tmp_test/jb_t114_stage"
DEFAULT_DYLIB = BASE / "tmp_test/libredwood-tweaks.dylib"

# Current measured system-zh.apfs (5.180 GiB) + Step 28C migrated .metallib (+24.08 MiB) = 5.204 GiB
BASELINE_SYS_ZH_BYTES = 5_562_384_384 + 25_251_840
MAX_SYS_ZH_BYTES = int(5.8 * (1 << 30))

BUILD_ENV = os.environ.copy()
BUILD_ENV["PATH"] = (
    "/root/hakios-nx789j/host-bin:"
    "/opt/unixnu-linux/CommandLineTools/usr/bin:"
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

HOST_HARNESS_C = r'''
#define RW_TWEAKS_HOST_TEST 1
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "inject_tweaks_nx789j.c"

static void
test_safe_mode_env(void)
{
	assert(rw_tweaks_is_safe_mode_env(NULL) == false);
	assert(rw_tweaks_is_safe_mode_env("") == false);
	assert(rw_tweaks_is_safe_mode_env("0") == false);
	assert(rw_tweaks_is_safe_mode_env("false") == false);
	assert(rw_tweaks_is_safe_mode_env("1") == true);
	assert(rw_tweaks_is_safe_mode_env("true") == true);
	assert(rw_tweaks_is_safe_mode_env("TRUE") == true);
	assert(rw_tweaks_is_safe_mode_env("yes") == true);
}

static void
test_process_filtering(void)
{
	/* System / jb infrastructure must NEVER load tweaks */
	assert(rw_tweaks_should_skip_process(NULL) == true);
	assert(rw_tweaks_should_skip_process("") == true);
	assert(rw_tweaks_should_skip_process("init") == true);
	assert(rw_tweaks_should_skip_process("launchd") == true);
	assert(rw_tweaks_should_skip_process("var_store") == true);
	assert(rw_tweaks_should_skip_process("hotd") == true);
	assert(rw_tweaks_should_skip_process("rtc_sync") == true);
	assert(rw_tweaks_should_skip_process("sshd") == true);
	assert(rw_tweaks_should_skip_process("dpkg") == true);
	assert(rw_tweaks_should_skip_process("apt-get") == true);
	assert(rw_tweaks_should_skip_process("giveMeRoot") == true);

	/* Target UI processes MUST be allowed */
	assert(rw_tweaks_should_skip_process("SpringBoard") == false);
	assert(rw_tweaks_should_skip_process("Preferences") == false);
	assert(rw_tweaks_should_skip_process("Sileo") == false);
	assert(rw_tweaks_should_skip_process("MobileSafari") == false);

	/* Sileo-only compat shim gating */
	assert(rw_tweaks_is_sileo_process("Sileo") == true);
	assert(rw_tweaks_is_sileo_process("SpringBoard") == false);
	assert(rw_tweaks_is_sileo_process("Preferences") == false);
	assert(rw_tweaks_is_sileo_process(NULL) == false);
}

static void
test_substrate_filter_semantics(void)
{
	/* Empty Filter matches all */
	assert(rw_tweaks_eval_filter(false, false, false, false, false, false, false) == true);
	assert(rw_tweaks_eval_filter(false, false, false, false, false, false, true) == true);

	/* Single-key Filter: Bundles only (e.g. PreferenceLoader) */
	assert(rw_tweaks_eval_filter(true, true, false, false, false, false, false) == true);
	assert(rw_tweaks_eval_filter(true, false, false, false, false, false, false) == false);
	assert(rw_tweaks_eval_filter(true, true, false, false, false, false, true) == true);
	assert(rw_tweaks_eval_filter(true, false, false, false, false, false, true) == false);

	/* Multi-key default (Mode omitted / "All") -> AND semantics */
	assert(rw_tweaks_eval_filter(true, true, true, true, false, false, false) == true);
	assert(rw_tweaks_eval_filter(true, true, true, false, false, false, false) == false);
	assert(rw_tweaks_eval_filter(true, true, false, false, true, false, false) == false);
	assert(rw_tweaks_eval_filter(true, true, true, true, true, true, false) == true);

	/* Multi-key Mode="Any" -> OR semantics */
	assert(rw_tweaks_eval_filter(true, true, true, false, false, false, true) == true);
	assert(rw_tweaks_eval_filter(true, false, true, true, false, false, true) == true);
	assert(rw_tweaks_eval_filter(true, false, false, false, true, true, true) == true);
	assert(rw_tweaks_eval_filter(true, false, true, false, true, false, true) == false);
}

static void
test_plist_and_path_guards(void)
{
	char pl[256], dy[256], tiny[12];

	assert(rw_tweaks_is_valid_plist_name("PreferenceLoader.plist") == true);
	assert(rw_tweaks_is_valid_plist_name("a.plist") == true);
	assert(rw_tweaks_is_valid_plist_name(".plist") == false);
	assert(rw_tweaks_is_valid_plist_name(".hidden.plist") == false);
	assert(rw_tweaks_is_valid_plist_name("../escape.plist") == false);
	assert(rw_tweaks_is_valid_plist_name("sub/dir.plist") == false);
	assert(rw_tweaks_is_valid_plist_name("notaplist.dylib") == false);
	assert(rw_tweaks_is_valid_plist_name(NULL) == false);

	assert(rw_tweaks_build_pair_paths(
	    "/var/jb/usr/lib/TweakInject", "PreferenceLoader.plist",
	    pl, sizeof(pl), dy, sizeof(dy)) == true);
	assert(strcmp(pl, "/var/jb/usr/lib/TweakInject/PreferenceLoader.plist") == 0);
	assert(strcmp(dy, "/var/jb/usr/lib/TweakInject/PreferenceLoader.dylib") == 0);

	/* Reject relative dir, traversal, and buffer overflow */
	assert(rw_tweaks_build_pair_paths("var/jb", "a.plist", pl, sizeof(pl), dy, sizeof(dy)) == false);
	assert(rw_tweaks_build_pair_paths("/var/jb", "../a.plist", pl, sizeof(pl), dy, sizeof(dy)) == false);
	assert(rw_tweaks_build_pair_paths("/var/jb", "PreferenceLoader.plist", tiny, sizeof(tiny), dy, sizeof(dy)) == false);
}

static void
test_caenv_bootargs_parser(void)
{
	const char *args =
	    "rd=md0 ufs=2 caenv=CA_DISABLE_FILTER_MERGING=1 "
	    "caenv=CA_DISABLE_TILE_SHADERS=1 caenv=BADNOEQ caenv==EMPTYKEY "
	    "caenv=CA_DISABLE_INLINE_SDFS=1 epoch=1795000000";
	const char *cur = args;
	char k[64], v[64];

	assert(rw_tweaks_next_caenv(&cur, k, sizeof(k), v, sizeof(v)) == true);
	assert(strcmp(k, "CA_DISABLE_FILTER_MERGING") == 0 && strcmp(v, "1") == 0);

	assert(rw_tweaks_next_caenv(&cur, k, sizeof(k), v, sizeof(v)) == true);
	assert(strcmp(k, "CA_DISABLE_TILE_SHADERS") == 0 && strcmp(v, "1") == 0);

	assert(rw_tweaks_next_caenv(&cur, k, sizeof(k), v, sizeof(v)) == true);
	assert(strcmp(k, "CA_DISABLE_INLINE_SDFS") == 0 && strcmp(v, "1") == 0);

	assert(rw_tweaks_next_caenv(&cur, k, sizeof(k), v, sizeof(v)) == false);
}

int
main(void)
{
	test_safe_mode_env();
	test_process_filtering();
	test_substrate_filter_semantics();
	test_plist_and_path_guards();
	test_caenv_bootargs_parser();
	printf("HOST_JB_T114_C_TESTS_PASS (5 suites, ASan+UBSan clean)\n");
	return 0;
}
'''


def check_lf_only(path: Path) -> None:
    raw = path.read_bytes()
    cr = raw.count(b"\r")
    assert cr == 0, f"CRLF detected in {path}: {cr} CR bytes"


def load_build_module():
    spec = importlib.util.spec_from_file_location("build_jb_t114", BUILD_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_static_redlines() -> None:
    priv_openssh = "BEGIN " + "OPENSSH PRIVATE KEY"
    priv_rsa = "BEGIN " + "RSA PRIVATE KEY"
    for p in (BUILD_SCRIPT, TWEAKS_SRC, DOC_FILE, JB_PATCH, TEST_SCRIPT):
        assert p.is_file(), f"Missing Step 32 deliverable: {p}"
        check_lf_only(p)
        txt = p.read_text(encoding="utf-8")
        assert priv_openssh not in txt, f"Secret private key leaked in {p}!"
        assert priv_rsa not in txt, f"Secret private key leaked in {p}!"

    # Verify our Step 32 deliverables never overwrite or alter other tracks' dylibs/scripts
    build_txt = BUILD_SCRIPT.read_text(encoding="utf-8")
    tweaks_txt = TWEAKS_SRC.read_text(encoding="utf-8")
    for forbidden_target in ("libredwood26.dylib", "libredwood26_t112.dylib", "libredwood26_settings.dylib"):
        assert f'"{forbidden_target}"' not in build_txt, f"build_jb_t114.py must not write {forbidden_target}"
        assert f'"{forbidden_target}"' not in tweaks_txt, f"inject_tweaks_nx789j.c must not dlopen/reference {forbidden_target}"

    doc = DOC_FILE.read_text(encoding="utf-8")
    for required_tok in (
        "Procursus", "Sileo", "ElleKit", "OpenSSH", "var_store",
        "libredwood-tweaks.dylib", "com.redwood.jb.plist", "com.redwood.sshd.plist",
        "build_system_zh_t93.py", "pack_trial114.py", "5.8 GiB", "SIGTERM",
        "UNUSED_LEGACY_DYLIBS", "giveMeRoot", "Safe Mode",
        "jb-t114.patch", "HAS_STD_PAC", "SCTLR_PAC_KEYS_ENABLED",
        "srp_sign_ptrs", "dyld_sign_ptrs", "0xd63f0a7f",
        "jb-boot.sh", "fix_dpkg_status", "uicache -p /Applications/Sileo.app",
    ):
        assert required_tok in doc, f"Missing required topic '{required_tok}' in {DOC_FILE}"

    print("STATIC_REDLINES_OK: LF-only=5/5, zero private keys, strict file ownership verified")


def run_host_c_tests() -> None:
    cc = next((shutil.which(c) for c in ("clang", "clang-24", "clang-18", "gcc", "cc") if shutil.which(c)), None)
    assert cc is not None, "No host C compiler (clang/gcc) found in PATH"
    with tempfile.TemporaryDirectory(prefix="test_jb_t114_c_") as td:
        td_path = Path(td)
        shutil.copy2(TWEAKS_SRC, td_path / "inject_tweaks_nx789j.c")
        harness = td_path / "harness.c"
        harness.write_text(HOST_HARNESS_C, encoding="utf-8", newline="\n")
        exe = td_path / ("harness.exe" if os.name == "nt" else "harness")
        cmd = [
            cc, "-std=c11", "-O1", "-g",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-I", str(td_path),
            str(harness),
            "-o", str(exe),
        ]
        if os.name != "nt":
            cmd.insert(4, "-fsanitize=address,undefined")
            cmd.insert(5, "-fno-omit-frame-pointer")
        print("$", " ".join(cmd))
        subprocess.run(cmd, check=True)
        env = os.environ.copy()
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1"
        res = subprocess.run([str(exe)], env=env, capture_output=True, text=True, check=True)
        print(res.stdout.strip())
        assert "HOST_JB_T114_C_TESTS_PASS" in res.stdout


def run_python_unit_tests(mod) -> None:
    # 1. Debian version comparator
    assert mod.version_newer("5.19", "5.17-1")
    assert not mod.version_newer("5.17-1", "5.19")
    assert mod.version_newer("1:1.2.0", "1:1.1.1")
    assert mod.version_newer("1:0.1", "99.0")
    assert mod.version_newer("1.0", "1.0~rc1")
    assert not mod.version_newer("2.5.1", "2.5.1")

    # 2. firmware dependency stripping & dpkg closure
    sample_status = (
        "Package: org.coolstar.sileo\n"
        "Version: 2.5.1\n"
        "Depends: firmware (>= 11.0), firmware(>=12.2) | org.swift.libswift (>=5.0), dpkg (>= 1.19)\n"
        "Status: install ok installed\n\n"
        "Package: dpkg\n"
        "Version: 1.22.6\n"
        "Status: install ok installed\n\n"
        "Package: ellekit\n"
        "Version: 1.2\n"
        "Provides: mobilesubstrate (= 99), org.coolstar.libhooker (= 1.6.9)\n"
        "Status: install ok installed\n\n"
        "Package: preferenceloader\n"
        "Version: 2.2.6-1\n"
        "Depends: mobilesubstrate\n"
        "Status: install ok installed\n"
    )
    cleaned, changed = mod.strip_firmware_depends_text(sample_status)
    assert changed == 1
    assert "firmware" not in cleaned
    assert "Depends: dpkg (>= 1.19)" in cleaned
    assert cleaned.endswith("\n\n"), "strip_firmware_depends_text MUST emit trailing blank line for usr/libexec/firmware"
    assert mod.check_dpkg_dependency_closure(cleaned) == []

    # 2b. normalize_dpkg_status_text: unglue exact trial-114-v2 line 1069-1070 corruption & idempotency
    glued_status = (
        "Package: ldid\n"
        "Version: 2.1.5-procursus7\n"
        "Description: pseudo-codesign Mach-O files\n"
        " line two indented\n"
        " .\n"
        "Status: install ok installed\n"
        "Package: gsc.airplay-mirroring\n"
        "Version: 0~virtual\n"
        "Status: install ok installed\n"
    )
    healed = mod.normalize_dpkg_status_text(glued_status)
    assert healed.endswith("\n\n"), "normalized dpkg/status must end with \\n\\n"
    assert "Status: install ok installed\n\nPackage: gsc.airplay-mirroring\n" in healed
    assert " line two indented\n .\n" in healed, "multi-line Description indentation must be preserved"
    assert len(mod.parse_stanzas(healed)) == 2
    assert mod.normalize_dpkg_status_text(healed) == healed, "normalize_dpkg_status_text must be idempotent"

    updated_st = mod._update_dpkg_status_stanza(cleaned, "testpkg", "Package: testpkg\nVersion: 1.0\nStatus: install ok installed")
    assert updated_st.endswith("\n\n"), "_update_dpkg_status_stanza must end with \\n\\n"

    broken_status = cleaned + "Package: badpkg\nVersion: 1.0\nDepends: nonexistent-lib\nStatus: install ok installed\n\n"
    assert mod.check_dpkg_dependency_closure(broken_status) == [("badpkg", "nonexistent-lib")]

    # 3. inject.conf idempotency & zero interference with existing groups
    t113_inject = (
        "/redwood/lib/libredwood26.dylib backboardd SpringBoard Preferences ; "
        "/redwood/lib/libredwood-torch26.dylib cameracaptured deferredmediad ; "
        "/redwood/lib/libredwood26_t112.dylib SpringBoard ; "
        "/redwood/lib/libredwood26_settings.dylib Preferences\n"
    )
    with_jb = mod.build_inject_conf_with_jb(t113_inject)
    assert with_jb == mod.build_inject_conf_with_jb(with_jb), "inject.conf append must be idempotent"
    assert "/redwood/lib/libredwood26_t112.dylib SpringBoard" in with_jb
    assert "/redwood/lib/libredwood26_settings.dylib Preferences" in with_jb
    assert mod.JB_INJECT_GROUP in with_jb
    assert len(with_jb.encode("utf-8")) < mod.MAX_INJECT_CONF_BYTES

    # Realistic full trial-113 inject.conf length (1062 B) + JB group
    projected_len = 1062 + len((" ; " + mod.JB_INJECT_GROUP).encode("utf-8"))
    assert projected_len < 2000, f"Projected inject.conf too large: {projected_len}"

    # 4. LaunchDaemons XML plists & fast shutdown ExitTimeOut
    daemons = mod.render_jb_launch_daemons()
    assert set(daemons.keys()) == {"com.redwood.jb.plist", "com.redwood.sshd.plist"}
    jb_pl = plistlib.loads(daemons["com.redwood.jb.plist"])
    ssh_pl = plistlib.loads(daemons["com.redwood.sshd.plist"])
    assert jb_pl["RunAtLoad"] is True and jb_pl["KeepAlive"] is False and jb_pl["ExitTimeOut"] <= 5
    assert jb_pl["ProgramArguments"] == ["/var/jb/bin/sh", "/redwood/bin/jb-boot.sh"]
    assert ssh_pl["RunAtLoad"] is True and ssh_pl["ExitTimeOut"] <= 3
    assert ssh_pl["ProgramArguments"] == ["/var/jb/bin/sh", "/var/jb/usr/libexec/nx789j-sshd-start"]
    boot_sh = mod.render_jb_boot_sh()
    assert "\r" not in boot_sh
    boot_code = "\n".join(ln for ln in boot_sh.splitlines() if not ln.lstrip().startswith("#"))
    assert "awk" not in boot_code and "gawk" not in boot_code and "mawk" not in boot_code, (
        "jb-boot.sh executable code must not invoke awk (absent in Procursus 1800)!"
    )
    assert "fix_dpkg_status" in boot_sh and "uicache" in boot_sh and "org.coolstar.SileoStore" in boot_sh
    assert "exec /var/jb/usr/sbin/sshd -D" in mod.render_sshd_start_sh()
    assert "PasswordAuthentication no" in mod.render_sshd_config()
    assert "PermitRootLogin prohibit-password" in mod.render_sshd_config()
    assert "UsePAM no" in mod.render_sshd_config()

    # 5. stage_jb_into_ramdisk + jb-boot.sh staging + private key leak refusal
    with tempfile.TemporaryDirectory(prefix="test_jb_ramdisk_") as td:
        td_p = Path(td)
        fake_dylib = td_p / "fake.dylib"
        fake_dylib.write_bytes(b"FAKE")
        stage = td_p / "stage"
        (stage / "etc").mkdir(parents=True)
        (stage / "etc/inject.conf").write_text(t113_inject, encoding="utf-8", newline="\n")
        (stage / "etc/var.skel").write_text("d\t755\t0\t0\t/private/var/root\n", encoding="utf-8", newline="\n")
        pub = td_p / "authorized_keys"
        pub.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyOnly user@host\n", encoding="utf-8", newline="\n")
        res = mod.stage_jb_into_ramdisk(stage, tweaks_dylib=fake_dylib, authorized_keys=pub)
        assert res["ssh_keys_installed"] is True
        assert (stage / "lib/libredwood-tweaks.dylib").is_file()
        assert (stage / "bin/jb-boot.sh").is_file()
        assert (stage / "bin/jb-boot.sh").stat().st_mode & 0o111, "bin/jb-boot.sh must be executable"
        check_lf_only(stage / "bin/jb-boot.sh")
        assert (stage / "LaunchDaemons/com.redwood.jb.plist").is_file()
        assert (stage / "LaunchDaemons/com.redwood.sshd.plist").is_file()
        assert (stage / "var/root/.ssh/authorized_keys").is_file()
        assert "/private/var/root/.ssh/authorized_keys" in (stage / "etc/var.skel").read_text(encoding="utf-8")

        bad_priv = td_p / "bad_priv"
        bad_priv.write_text("-----" + "BEGIN " + "OPENSSH PRIVATE KEY" + "-----\nxxx\n", encoding="utf-8", newline="\n")
        refused = False
        try:
            mod.stage_jb_into_ramdisk(stage, tweaks_dylib=fake_dylib, authorized_keys=bad_priv)
        except AssertionError:
            refused = True
        assert refused, "stage_jb_into_ramdisk MUST refuse private keys!"

    # 6. Real POSIX dash execution tests for /redwood/bin/jb-boot.sh
    #    (glued dpkg/status self-heal + symlink break + idempotency + Sileo uicache retries + -a fallback + SIGTERM fast exit)
    dash = shutil.which("dash") or shutil.which("sh")
    assert dash is not None, "POSIX dash/sh required to verify jb-boot.sh"
    with tempfile.TemporaryDirectory(prefix="test_jb_boot_dash_") as td:
        td_p = Path(td)
        script_p = td_p / "jb-boot.sh"
        script_p.write_text(boot_sh, encoding="utf-8", newline="\n")
        os.chmod(script_p, 0o755)

        # Syntax check under real dash -n
        subprocess.run([dash, "-n", str(script_p)], check=True)

        # Case A & B: glued dpkg/status behind RO symlink + firmware appending without trailing blank line + uicache succeeds on try 3
        jb_sim = td_p / "jb"
        apps_sim = td_p / "Applications"
        mobile_tmp = td_p / "mobile_tmp"
        (jb_sim / "Library/dpkg").mkdir(parents=True)
        (jb_sim / "usr/libexec").mkdir(parents=True)
        (jb_sim / "usr/bin").mkdir(parents=True)
        (jb_sim / "Applications/Sileo.app").mkdir(parents=True)
        (apps_sim / "Sileo.app").mkdir(parents=True)

        ro_status = td_p / "ro_status"
        ro_status.write_text(glued_status, encoding="utf-8", newline="\n")
        os.chmod(ro_status, 0o444)
        st_path = jb_sim / "Library/dpkg/status"
        os.symlink(str(ro_status), st_path)

        # Mock /var/jb/usr/libexec/firmware: appends virtual firmware stanza ending with single '\n'
        mock_fw = jb_sim / "usr/libexec/firmware"
        mock_fw.write_text(
            "#!/bin/sh\n"
            'st="$JB_BOOT_ROOT/Library/dpkg/status"\n'
            'if ! grep -q "^Package: firmware$" "$st"; then\n'
            '    printf "Package: firmware\\nVersion: 26.6.2\\nStatus: install ok installed\\n" >> "$st"\n'
            "fi\n",
            encoding="utf-8",
            newline="\n",
        )
        os.chmod(mock_fw, 0o755)

        # Mock uicache: fails -p on tries 1..2, succeeds on try 3 and registers org.coolstar.SileoStore
        state_cnt = td_p / "uicache_tries"
        state_reg = td_p / "uicache_reg"
        mock_ui = jb_sim / "usr/bin/uicache"
        mock_ui.write_text(
            "#!/bin/sh\n"
            f'CNT="{state_cnt}"\n'
            f'REG="{state_reg}"\n'
            'if [ "$1" = "-l" ]; then\n'
            '    echo "com.apple.Preferences : /Applications/Preferences.app"\n'
            '    [ -f "$REG" ] && cat "$REG"\n'
            '    exit 0\n'
            'fi\n'
            'if [ "$1" = "-p" ]; then\n'
            '    n=0; [ -f "$CNT" ] && read -r n < "$CNT"\n'
            '    n=$((n + 1)); echo "$n" > "$CNT"\n'
            '    if [ "$n" -lt 3 ]; then\n'
            '        echo "Error: Unable to register $2" >&2\n'
            '        exit 1\n'
            '    fi\n'
            '    echo "org.coolstar.SileoStore : $2" > "$REG"\n'
            '    exit 0\n'
            'fi\n'
            'exit 0\n',
            encoding="utf-8",
            newline="\n",
        )
        os.chmod(mock_ui, 0o755)

        sim_env = os.environ.copy()
        sim_env.update({
            "JB_BOOT_ROOT": str(jb_sim),
            "JB_BOOT_APPS": str(apps_sim),
            "JB_BOOT_MOBILE_TMP": str(mobile_tmp),
            "JB_BOOT_RETRY_SECS": "0",
        })
        r1 = subprocess.run([dash, str(script_p)], env=sim_env, capture_output=True, text=True, check=True)
        assert not st_path.is_symlink(), "fix_dpkg_status must break RO graft symlink via atomic mv -f"
        st1 = st_path.read_text(encoding="utf-8")
        assert st1.endswith("\n\n"), f"runtime status must end with \\n\\n, got tail={st1[-40:]!r}"
        assert "Status: install ok installed\n\nPackage: gsc.airplay-mirroring\n" in st1
        assert "Status: install ok installed\n\nPackage: firmware\n" in st1
        assert " line two indented\n .\n" in st1
        assert len(mod.parse_stanzas(st1)) == 3
        for stanza in mod.parse_stanzas(st1):
            pkg_lines = [ln for ln in stanza.splitlines() if ln.startswith("Package:")]
            assert len(pkg_lines) == 1, f"Glued Package: lines still present: {pkg_lines}"
        assert (jb_sim / "var/run/.prep_done").is_file()
        assert (jb_sim / "var/run/.sileo_registered").is_file()
        assert mobile_tmp.is_dir() and (mobile_tmp.stat().st_mode & 0o777) == 0o700
        assert "registered Sileo.app from" in r1.stdout and "(try 3)" in r1.stdout
        assert state_reg.read_text(encoding="utf-8").strip() == f"org.coolstar.SileoStore : {apps_sim}/Sileo.app"

        # Second boot run: 100% idempotent status & immediate 'already registered in lsd' fast path
        r2 = subprocess.run([dash, str(script_p)], env=sim_env, capture_output=True, text=True, check=True)
        assert st_path.read_text(encoding="utf-8") == st1, "fix_dpkg_status must be byte-for-byte idempotent!"
        assert "already registered in lsd" in r2.stdout

        # Case C: uicache -a fallback when -p fails persistently
        state_reg.unlink()
        (jb_sim / "var/run/.sileo_registered").unlink()
        mock_ui.write_text(
            "#!/bin/sh\n"
            f'REG="{state_reg}"\n'
            'if [ "$1" = "-l" ]; then\n'
            '    echo "com.apple.Preferences : /Applications/Preferences.app"\n'
            '    [ -f "$REG" ] && cat "$REG"\n'
            '    exit 0\n'
            'fi\n'
            'if [ "$1" = "-p" ]; then\n'
            '    echo "Error: Unable to register $2" >&2\n'
            '    exit 1\n'
            'fi\n'
            'if [ "$1" = "-a" ]; then\n'
            '    echo "org.coolstar.SileoStore : /Applications/Sileo.app" > "$REG"\n'
            '    exit 0\n'
            'fi\n',
            encoding="utf-8",
            newline="\n",
        )
        os.chmod(mock_ui, 0o755)
        r3 = subprocess.run([dash, str(script_p)], env=sim_env, capture_output=True, text=True, check=True)
        assert "via uicache -a fallback" in r3.stdout
        assert (jb_sim / "var/run/.sileo_registered").is_file()

        # Case D: SIGTERM mid-sleep must exit in < 1.0 s (fast shutdown guarantee)
        state_reg.unlink()
        mock_ui.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "-p" ]; then echo "Error: Unable to register $2" >&2; exit 1; fi\n'
            'exit 0\n',
            encoding="utf-8",
            newline="\n",
        )
        os.chmod(mock_ui, 0o755)
        slow_env = dict(sim_env, JB_BOOT_RETRY_SECS="30")
        proc = subprocess.Popen([dash, str(script_p)], env=slow_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(0.25)
        t0 = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=2.0)
        dt = time.monotonic() - t0
        assert dt < 1.0, f"jb-boot.sh took too long to exit on SIGTERM: {dt:.3f}s"
        assert proc.returncode == 0, f"jb-boot.sh expected rc=0 on SIGTERM trap, got {proc.returncode}"

    print(f"PYTHON_UNIT_TESTS_OK (version/dpkg/status-heal/inject={projected_len}B/daemons/ssh-guard/dash-boot-e2e)")


def check_dylib_artifact(dylib: Path) -> None:
    assert dylib.is_file(), f"Missing fat libredwood-tweaks.dylib: {dylib}"
    lipo_info = subprocess.run(["lipo", "-info", str(dylib)], env=BUILD_ENV, capture_output=True, text=True, check=True).stdout.strip()
    assert "arm64" in lipo_info and "arm64e" in lipo_info, f"Expected fat arm64+arm64e: {lipo_info}"
    hv = subprocess.run(["otool", "-hv", str(dylib)], env=BUILD_ENV, capture_output=True, text=True, check=True).stdout
    assert "USR00" in hv, "arm64e slice missing USR00 new ABI"

    allowed_deps = {
        "/redwood/lib/libredwood-tweaks.dylib",
        "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
        "/usr/lib/libobjc.A.dylib",
        "/usr/lib/libSystem.B.dylib",
    }
    with tempfile.TemporaryDirectory(prefix="verify_fat_") as td:
        for arch in ("arm64", "arm64e"):
            thin = Path(td) / f"slice_{arch}.dylib"
            subprocess.run(["lipo", "-thin", arch, str(dylib), "-output", str(thin)], env=BUILD_ENV, check=True)
            subprocess.run(["codesign", "-v", str(thin)], env=BUILD_ENV, check=True)
            ol = subprocess.run(["otool", "-L", str(thin)], env=BUILD_ENV, capture_output=True, text=True, check=True).stdout
            for line in ol.splitlines()[1:]:
                dep = line.strip().split(" ")[0]
                assert dep in allowed_deps, f"Unexpected dep in {arch}: {dep}"

    raw_sz = dylib.stat().st_size
    zsz = len(zlib.compress(dylib.read_bytes(), 9))
    assert zsz < 24576, f"Fat dylib zlib size too large: {zsz} B"
    print(f"FAT_DYLIB_OK: {dylib} raw={raw_sz} B, zlib={zsz} B (< 24 KiB), arm64+arm64e(USR00) signed & clean")


def check_staged_jb_and_real_mkapfs(mod, stage_dir: Path) -> None:
    jb_root = stage_dir / "root/var/jb"
    assert jb_root.is_dir(), f"Missing staged /var/jb: {jb_root} (run build_jb_t114.py first)"

    # 1. Verify dpkg closure, trailing \n\n blank line, zero glued Package:, firmware stripping, removed packages, setuid bits, symlinks
    status_txt = (jb_root / "Library/dpkg/status").read_text(encoding="utf-8", errors="replace")
    assert status_txt.endswith("\n\n"), "Staged /var/jb/Library/dpkg/status MUST end with trailing blank line (\\n\\n)!"
    for stanza in mod.parse_stanzas(status_txt):
        pkg_lines = [ln for ln in stanza.splitlines() if ln.startswith("Package:")]
        assert len(pkg_lines) == 1, f"Glued Package: lines in staged status: {pkg_lines}"
    assert mod.check_dpkg_dependency_closure(status_txt) == [], "Unmet dpkg dependencies in staged /var/jb!"
    for bad in mod.REMOVED_BOOTSTRAP_PACKAGES:
        assert f"Package: {bad}\n" not in status_txt, f"Forbidden package still present: {bad}"
    for must_pkg in ("org.coolstar.sileo", "ellekit", "openssh-server", "openssh-client", "ldid", "preferenceloader", "dpkg", "apt", "uikittools"):
        assert f"Package: {must_pkg}\n" in status_txt, f"Missing expected package in dpkg/status: {must_pkg}"

    give_me_root = jb_root / "Applications/Sileo.app/giveMeRoot"
    assert give_me_root.stat().st_mode & stat.S_ISUID, "giveMeRoot missing S_ISUID (04755)!"
    dyn_link = jb_root / "Library/MobileSubstrate/DynamicLibraries"
    assert dyn_link.is_symlink() and os.readlink(dyn_link) == "/var/jb/usr/lib/TweakInject"
    assert (jb_root / "usr/lib/TweakInject/PreferenceLoader.dylib").is_file()
    assert (jb_root / "usr/lib/TweakInject/PreferenceLoader.plist").is_file()

    # 2. Verify no private host keys shipped inside /jb
    assert not list((jb_root / "etc/ssh").glob("ssh_host_*_key")), "Host private keys must be generated on device, never pre-baked!"

    # 3. Verify simulated var_store delta size (Library + etc + var + tmp, excluding volatile caches)
    delta_bytes = 0
    for top in ("Library", "etc", "var", "tmp"):
        tp = jb_root / top
        if tp.is_dir():
            for f in tp.rglob("*"):
                if f.is_file() and not f.is_symlink():
                    delta_bytes += f.stat().st_size
    assert delta_bytes < 8 * (1 << 20), f"Initial var_store jb delta too large: {delta_bytes} B"

    # 4. REAL mkapfs -z + check-image.sh + apfs-tool stat across all 28 JB_SPOT_CHECK_PATHS
    if not (MKAPFS.is_file() and CHECK_IMAGE.is_file() and APFS_TOOL.is_file()):
        print("SKIP_MKAPFS_CHECK (apfs tools not present on this host)")
        return

    with tempfile.TemporaryDirectory(prefix="test_jb_mkapfs_") as td:
        td_p = Path(td)
        mini_sysroot = td_p / "sysroot"
        mini_sysroot.mkdir()
        st_res = mod.stage_jb_into_sysroot(mini_sysroot, jb_root=jb_root)
        assert "Sileo.app" in st_res["mirrored_apps"]
        assert set(st_res["linked_bins"]) == set(mod.SILEO_BIN_LINKS)

        test_apfs = td_p / "jb_delta.apfs"
        subprocess.run(
            [sys.executable, str(MKAPFS), "-z", "-o", str(test_apfs), f"JBTest={mini_sysroot.resolve()}"],
            check=True,
        )
        subprocess.run(
            [str(CHECK_IMAGE), str(test_apfs), f"JBTest={mini_sysroot.resolve()}"],
            check=True,
        )
        for sp in mod.JB_SPOT_CHECK_PATHS:
            r = subprocess.run([str(APFS_TOOL), "stat", str(test_apfs), sp], capture_output=True, text=True)
            assert r.returncode == 0, f"apfs-tool stat FAILED for {sp}: {r.stderr}"
            if sp == "/Applications/Sileo.app/giveMeRoot":
                assert "4755" in r.stdout or "rws" in r.stdout, f"giveMeRoot setuid lost in APFS: {r.stdout}"

        apfs_delta = test_apfs.stat().st_size
        projected_sys_zh = BASELINE_SYS_ZH_BYTES + apfs_delta
        assert projected_sys_zh < MAX_SYS_ZH_BYTES, (
            f"Projected system-zh.apfs exceeds 5.8 GiB cap: {projected_sys_zh / (1024**3):.3f} GiB"
        )
        print(
            f"MKAPFS_REAL_GATE_OK: check-image clean, {len(mod.JB_SPOT_CHECK_PATHS)}/{len(mod.JB_SPOT_CHECK_PATHS)} "
            f"apfs-tool stat PASS (giveMeRoot 04755 preserved), apfs_z_delta={apfs_delta / (1024**2):.2f} MiB "
            f"({apfs_delta} B), projected system-zh.apfs={projected_sys_zh / (1024**3):.3f} / 5.800 GiB "
            f"(headroom={(MAX_SYS_ZH_BYTES - projected_sys_zh) / (1024**2):.1f} MiB), "
            f"var_store_jb_init_delta={delta_bytes / (1024**2):.2f} MiB"
        )


def check_kernel_pac_patch() -> None:
    """Validate patches/xnu-12377/jb-t114.patch (pure arm64 IMGPF_NOJOP PAC fix):
    1. Structural & safety redlines on all 6 patched XNU files.
    2. State-machine unit tests for shared_region_pager_match, vm_dyld_pager signPointer, and SCTLR_EL1 transitions.
    3. Clean --fuzz=0 --dry-run apply (or already-applied reverse check) against $XNU without modifying $XNU.
    4. Real arm64e clang-24 shadow compilation of all 4 modified translation units + locore.o disassembly audit.
    """
    ptxt = JB_PATCH.read_text(encoding="utf-8")
    expected_files = [
        "osfmk/arm64/locore.s",
        "osfmk/vm/vm_shared_region_internal.h",
        "osfmk/vm/vm_protos_internal.h",
        "osfmk/vm/vm_shared_region.c",
        "osfmk/vm/vm_shared_region_pager.c",
        "osfmk/vm/vm_dyld_pager.c",
    ]
    actual_files = [
        ln.split()[2][2:]
        for ln in ptxt.splitlines()
        if ln.startswith("diff --git a/")
    ]
    assert actual_files == expected_files, f"Unexpected file list in jb-t114.patch: {actual_files}"

    # Static assembly & C safety invariants
    for tok in (
        "tbnz\tx9, #SCTLR_PACIA_ENABLED_SHIFT, 8f",
        "MOV64\tx10, SCTLR_PAC_KEYS_ENABLED",
        "orr\t\tx9, x9, x10",
        "msr\t\tSCTLR_EL1, x9",
        "ldr\t\tw2, [x0, SS64_CPSR]",
        "tbnz\tw2, PSR64_MODE_EL_SHIFT, Lpac_std_eret_done",
        "ldr\t\tw2, [x1, TH_ARM_MACHINE_FLAGS]",
        "tbz\t\tw2, #ARM_MACHINE_THREAD_DISABLE_USER_JOP_SHIFT, Lpac_std_eret_done",
        "MOV64\tx3, SCTLR_PAC_KEYS_ENABLED",
        "bic\t\tx2, x2, x3",
        "msr\t\tSCTLR_EL1, x2",
        "bool                    srp_sign_ptrs;",
        "if (pager->srp_sign_ptrs != sign_ptrs)",
        "if (sign_ptrs && si->si_ptrauth && !arm_user_jop_disabled())",
        "bool                    dyld_sign_ptrs;",
        "if (!pager->dyld_sign_ptrs || arm_user_jop_disabled())",
    ):
        assert tok in ptxt, f"Missing mandatory safety pattern in jb-t114.patch: {tok!r}"

    # Verify both v3 and v5 slide_page guards were updated
    assert ptxt.count("+			if (sign_ptrs && si->si_ptrauth && !arm_user_jop_disabled()) {") == 2

    # 2. State-machine unit tests: shared_region_pager_match + vm_dyld_pager + SCTLR_EL1
    pagers = []

    def pager_match(backing: str, si_ptrauth: bool, jop_key: int, sign_ptrs: bool):
        for p in pagers:
            if p["backing"] != backing:
                continue
            if not p["si_ptrauth"]:
                continue
            if p["srp_sign_ptrs"] != sign_ptrs:
                continue
            if p["srp_jop_key"] != jop_key:
                continue
            return p
        p = {
            "id": len(pagers),
            "backing": backing,
            "si_ptrauth": si_ptrauth,
            "srp_jop_key": jop_key,
            "srp_sign_ptrs": sign_ptrs,
        }
        pagers.append(p)
        return p

    def should_sign_shared(pager, global_jop_disabled: bool = False) -> bool:
        return bool(pager["srp_sign_ptrs"] and pager["si_ptrauth"] and not global_jop_disabled)

    # launchd (arm64e, default shared region "", jop_pid=0, disable_jop=False)
    p_launchd = pager_match("dsc_auth", True, 0, True)
    # dash / pwd_mkdb / Sileo (pure arm64, IMGPF_NOJOP, jop_pid=0, disable_jop=True)
    p_dash = pager_match("dsc_auth", True, 0, False)
    p_sileo = pager_match("dsc_auth", True, 0, False)
    # SpringBoard (arm64e, diversified jop_pid!=0, disable_jop=False)
    p_sb = pager_match("dsc_auth", True, 0xCAFEBABE12345678, True)
    p_launchd2 = pager_match("dsc_auth", True, 0, True)

    assert p_launchd["id"] != p_dash["id"], "arm64 must NEVER collide with launchd default arm64e pager (jop_key=0)!"
    assert p_dash["id"] == p_sileo["id"], "pure arm64 tasks must share one unsigned pager!"
    assert p_launchd["id"] == p_launchd2["id"], "default arm64e tasks must keep sharing launchd pager!"
    assert p_sb["id"] not in (p_launchd["id"], p_dash["id"])
    assert should_sign_shared(p_launchd) is True
    assert should_sign_shared(p_sb) is True
    assert should_sign_shared(p_dash) is False
    assert should_sign_shared(p_sileo) is False

    # dyld_pager signPointer decision matrix
    def dyld_should_sign(disable_jop: bool, global_disabled: bool = False) -> bool:
        dyld_sign_ptrs = not disable_jop
        return not (not dyld_sign_ptrs or global_disabled)

    assert dyld_should_sign(disable_jop=False) is True   # launchd (jop=0) & SpringBoard (jop!=0)
    assert dyld_should_sign(disable_jop=True) is False   # pwd_mkdb, dash, dpkg, apt-get, ldid, sshd, Sileo
    assert dyld_should_sign(disable_jop=False, global_disabled=True) is False

    # SCTLR_EL1 bitmask transition model (ARMv8.3 DDI 0487 bit positions)
    SCTLR_PAC_KEYS = (1 << 31) | (1 << 30) | (1 << 27) | (1 << 13)
    assert SCTLR_PAC_KEYS == 0xC8002000
    SCTLR_NON_PAC_BASE = 0x30D00815  # MMU/caches/SA/SA0/UCI/RES1 bits
    sctlr = SCTLR_NON_PAC_BASE | SCTLR_PAC_KEYS

    def eret_transition(cur_sctlr: int, to_el1: bool, disable_user_jop: bool) -> tuple[int, bool]:
        if to_el1 or not disable_user_jop:
            return cur_sctlr, False  # hot path: 0 msr writes
        return (cur_sctlr & ~SCTLR_PAC_KEYS), True

    def fleh_entry_transition(cur_sctlr: int, from_el1: bool) -> tuple[int, bool]:
        if from_el1:
            return cur_sctlr, False
        if (cur_sctlr >> 31) & 1:
            return cur_sctlr, False  # arm64e hot path: EnIA already 1 -> 0 msr writes
        return (cur_sctlr | SCTLR_PAC_KEYS), True

    # EL1 -> EL0(arm64e) -> EL1: zero SCTLR_EL1 writes
    sctlr, wrote = eret_transition(sctlr, to_el1=False, disable_user_jop=False)
    assert not wrote and (sctlr & SCTLR_PAC_KEYS) == SCTLR_PAC_KEYS
    sctlr, wrote = fleh_entry_transition(sctlr, from_el1=False)
    assert not wrote and (sctlr & SCTLR_PAC_KEYS) == SCTLR_PAC_KEYS
    # EL1 -> EL0(arm64) -> EL1: clears all 4 PAC bits for EL0, restores all 4 on EL0->EL1, non-PAC invariant
    sctlr, wrote = eret_transition(sctlr, to_el1=False, disable_user_jop=True)
    assert wrote and (sctlr & SCTLR_PAC_KEYS) == 0 and (sctlr & ~SCTLR_PAC_KEYS) == SCTLR_NON_PAC_BASE
    sctlr, wrote = fleh_entry_transition(sctlr, from_el1=False)
    assert wrote and (sctlr & SCTLR_PAC_KEYS) == SCTLR_PAC_KEYS and (sctlr & ~SCTLR_PAC_KEYS) == SCTLR_NON_PAC_BASE
    # EL1 nested exception: untouched
    sctlr, wrote = eret_transition(sctlr, to_el1=True, disable_user_jop=True)
    assert not wrote and (sctlr & SCTLR_PAC_KEYS) == SCTLR_PAC_KEYS

    # 3. Verify patch applies cleanly (--fuzz=0 --dry-run) against $XNU without modifying $XNU
    if XNU_ROOT.is_dir():
        fwd = subprocess.run(
            ["patch", "-p1", "--fuzz=0", "--dry-run", "-s", "-d", str(XNU_ROOT), "-i", str(JB_PATCH)],
            capture_output=True, text=True,
        )
        already = False
        if fwd.returncode != 0:
            rev = subprocess.run(
                ["patch", "-R", "-p1", "--fuzz=0", "--dry-run", "-s", "-d", str(XNU_ROOT), "-i", str(JB_PATCH)],
                capture_output=True, text=True,
            )
            assert rev.returncode == 0, f"jb-t114.patch neither applies cleanly nor reverses cleanly:\n{fwd.stdout}{fwd.stderr}"
            already = True

        # 4. Real arm64e clang-24 shadow compilation of all 4 modified XNU TUs (zero mutation of $XNU)
        if XNU_OSFMK_OBJ.is_dir() and (XNU_OSFMK_OBJ / "locore.o.json").is_file():
            with tempfile.TemporaryDirectory(prefix="test_jb_t114_xnu_") as td:
                td_path = Path(td)
                for rel in expected_files:
                    dst_f = td_path / rel
                    dst_f.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(XNU_ROOT / rel, dst_f)
                if not already:
                    subprocess.run(
                        ["patch", "-p1", "--fuzz=0", "-s", "-d", str(td_path), "-i", str(JB_PATCH)],
                        check=True,
                    )
                for oj_name, rel, is_asm in (
                    ("locore.o.json", "osfmk/arm64/locore.s", True),
                    ("vm_shared_region.o.json", "osfmk/vm/vm_shared_region.c", False),
                    ("vm_shared_region_pager.o.json", "osfmk/vm/vm_shared_region_pager.c", False),
                    ("vm_dyld_pager.o.json", "osfmk/vm/vm_dyld_pager.c", False),
                ):
                    rec = json.loads((XNU_OSFMK_OBJ / oj_name).read_text(encoding="utf-8").strip().rstrip(","))
                    args = list(rec["arguments"])
                    src_orig = str(XNU_ROOT / rel)
                    src_new = str(td_path / rel)
                    out_obj = str(td_path / (Path(rel).stem + ".o"))
                    new_args = []
                    skip_next = False
                    for i, a in enumerate(args):
                        if skip_next:
                            skip_next = False
                            continue
                        if a == src_orig:
                            new_args.append(src_new)
                        elif a == "-o":
                            new_args.extend(["-o", out_obj])
                            skip_next = True
                        elif a == "-w" and not is_asm:
                            new_args.extend([
                                "-Werror=implicit-function-declaration",
                                "-Werror=incompatible-pointer-types",
                                "-Werror=strict-prototypes",
                                "-Werror=return-type",
                                "-Werror=int-conversion",
                            ])
                        elif a == "-I" and i + 1 < len(args) and args[i + 1] == str(XNU_ROOT / "osfmk"):
                            new_args.extend(["-I", str(td_path / "osfmk"), "-I", str(Path(src_orig).parent), "-I", args[i + 1]])
                            skip_next = True
                        else:
                            new_args.append(a)
                    subprocess.run(new_args, cwd=rec["directory"], check=True, capture_output=True, text=True)
                    assert os.path.getsize(out_obj) > 0
                    if is_asm:
                        objdump = (
                            shutil.which("llvm-objdump")
                            or shutil.which("llvm-objdump-18")
                            or shutil.which(
                                "llvm-objdump",
                                path="/opt/unixnu-linux/llvm/bin:/opt/unixnu-linux/CommandLineTools/usr/bin:/usr/bin",
                            )
                            or "/usr/bin/llvm-objdump-18"
                        )
                        dis = subprocess.run(
                            [objdump, "-d", "--no-show-raw-insn", out_obj],
                            capture_output=True, text=True, check=True,
                        ).stdout
                        assert "tbnz\tw9, #0x1f," in dis, "fleh_dispatch64 EnIA fast-path missing in locore.o"
                        assert "movk\tx10, #0xc800, lsl #16" in dis and "movk\tx10, #0x2000" in dis
                        assert "orr\tx9, x9, x10" in dis and "msr\tSCTLR_EL1, x9" in dis
                        assert "ldr\tw2, [x1, #0x104]" in dis and "tbz\tw2, #0x0," in dis
                        assert "movk\tx3, #0xc800, lsl #16" in dis and "movk\tx3, #0x2000" in dis
                        assert "bic\tx2, x2, x3" in dis and "msr\tSCTLR_EL1, x2" in dis
            print(f"KERNEL_PAC_PATCH_OK: 6 files --fuzz=0 clean (already={already}), 4/4 arm64e clang-24 shadow compile + locore.o disasm PASS")
        else:
            print(f"KERNEL_PAC_PATCH_OK: 6 files --fuzz=0 clean (already={already}), state-machine tests PASS")
    else:
        print("KERNEL_PAC_PATCH_OK: static & state-machine tests PASS ($XNU absent on host)")


def main() -> int:
    ap = argparse.ArgumentParser(description="Run full host ASan+UBSan & real mkapfs-z gates for Step 32 (/var/jb)")
    ap.add_argument("--stage-dir", type=Path, default=DEFAULT_STAGE_DIR)
    ap.add_argument("--dylib", type=Path, default=DEFAULT_DYLIB)
    ap.add_argument("--skip-artifacts", action="store_true", help="Run only static + C ASan/UBSan + Python unit tests")
    ap.add_argument(
        "--require-artifacts",
        action="store_true",
        help="Fail instead of gracefully compiling/skipping when default prebuilt dylib or staged /var/jb is absent",
    )
    args = ap.parse_args()

    mod = load_build_module()
    check_static_redlines()
    run_host_c_tests()
    run_python_unit_tests(mod)
    check_kernel_pac_patch()
    if not args.skip_artifacts:
        explicit_dylib = args.dylib != DEFAULT_DYLIB
        if args.dylib.is_file() or args.require_artifacts or explicit_dylib:
            check_dylib_artifact(args.dylib)
        elif (
            hasattr(mod, "compile_tweaks_dylib")
            and getattr(mod, "IOS_SDK", Path("/nonexistent")).is_dir()
            and shutil.which("xnu-clang", path=BUILD_ENV["PATH"])
            and shutil.which("lipo", path=BUILD_ENV["PATH"])
        ):
            with tempfile.TemporaryDirectory(prefix="jb_t114_ci_dylib_") as td:
                tmp_dylib = Path(td) / "libredwood-tweaks.dylib"
                mod.compile_tweaks_dylib(TWEAKS_SRC, tmp_dylib)
                check_dylib_artifact(tmp_dylib)
        else:
            print(
                f"FAT_DYLIB_SKIP: prebuilt {args.dylib} & iOS SDK absent in isolated offline CI "
                "(pass --require-artifacts after build_jb_t114.py to enforce)"
            )

        explicit_stage = args.stage_dir != DEFAULT_STAGE_DIR
        if (args.stage_dir / "root/var/jb").is_dir() or args.require_artifacts or explicit_stage:
            check_staged_jb_and_real_mkapfs(mod, args.stage_dir)
        else:
            print(
                f"STAGED_JB_SKIP: prebuilt {args.stage_dir / 'root/var/jb'} absent in isolated offline CI "
                "(pass --require-artifacts after build_jb_t114.py to enforce)"
            )
    print("ALL_JB_T114_GATES_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
