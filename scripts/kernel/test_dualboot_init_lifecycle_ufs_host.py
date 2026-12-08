#!/usr/bin/env python3
"""Host regression suite for DualBoot Wave 26:
  1. Pure-LF hygiene, forbidden-token & existing-contract static audit on userland/init.c.
  2. Dual-compiler (clang-18 + gcc) ASan+UBSan C tests on REAL extracted production logic
     from userland/init.c (INIT_EARLY_LOGIC, PERSONA_INIT_LOGIC, HFS_INIT_LOGIC).
  3. Real arm64e freestanding static `init_perf1` cross-compile (exact pack_t155_full_platform.py
     contract), ad-hoc codesign verification, 0 PrivateFrameworks check, FP_ARITH=0 disassembly
     audit & required runtime binary marker verification.
  4. Cold-boot -> PID-1 init -> UMD_INIT -> launchd -> shutdown lifecycle audit in
     scripts/kernel/verify_dualboot_quiesce_live.py (positive & negative fault matrix).
  5. Joint COM6 + binary DBGC RAMOOPS cross-validation & CLI E2E (including v58-wave17 panic
     repro, hidden RAMOOPS-only/COM6-only faults, cross-source intent mismatch, zero PII, XSS).
  6. Unified runner (`other == 0`) & `--offline-fixture all` (>= 26 negative guards) check.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
INIT_C = REPO / "userland/init.c"
VERIFY_PY = REPO / "scripts/kernel/verify_dualboot_quiesce_live.py"
RUNNER_PY = REPO / "scripts/kernel/run_all_host_tests.py"
SELF_PY = Path(__file__).resolve()


def load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None, f"Failed to load spec for {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def run_cmd(cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def strip_c_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", " ", src, flags=re.S)
    return re.sub(r"//[^\n]*", " ", src)


def extract_block(src: str, start_tok: str, end_tok: str) -> str:
    m = re.search(re.escape(start_tok) + r"(.*?)" + re.escape(end_tok), src, re.S)
    assert m is not None, f"Missing block {start_tok}..{end_tok}"
    return m.group(1)


def gate1_static_and_lf() -> str:
    forbidden_brand = b"anni" + b"bale"
    for p in (INIT_C, VERIFY_PY, SELF_PY):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden_brand not in raw.lower(), f"Forbidden token found in {p}"

    init_txt = INIT_C.read_text(encoding="utf-8")
    assert "sdf" not in init_txt, "userland/init.c must NEVER reference LUN 5 / sdf"
    assert "/dev/rufs_unixnu" not in init_txt, "userland/init.c must NEVER write /dev/rufs_unixnu"
    assert "kern.redwood.var_save" not in init_txt, "userland/init.c must NEVER arm kern.redwood.var_save"

    for req in (
        "/* HFS_INIT_LOGIC_START */",
        "/* HFS_INIT_LOGIC_END */",
        "/* INIT_EARLY_LOGIC_START */",
        "/* INIT_EARLY_LOGIC_END */",
        "/* PERSONA_INIT_LOGIC_START */",
        "/* PERSONA_INIT_LOGIC_END */",
        "static int\ninit_selftest_enabled(",
        "\nint\nmain(",
        "init: cleared MobileGestalt cache",
        'if (stat(from, &fw_st) == 0)',
        '{ "/hal", "/System/Library/Audio/Plug-Ins/HAL" }',
        '{ "/vision", "/System/Library/Frameworks/Vision.framework" }',
        '"/private/var/mobile/tmp"',
        "MINI_SYS_STATFS64",
        "init: phase_ms total=%ld",
        "init: handoff rc_cmds=%d",
    ):
        assert req in init_txt, f"userland/init.c missing required invariant: {req}"

    # Verify test_sysopt_host.py slice between init_selftest_enabled and main remains pure
    i0 = init_txt.index("static int\ninit_selftest_enabled(")
    i1 = init_txt.index("\nint\nmain(", i0)
    selftest_slice = init_txt[i0:i1]
    assert "boot_metrics" not in selftest_slice and "gettimeofday" not in selftest_slice, (
        "Keep init_selftest_enabled..main slice pure for test_sysopt_host.py"
    )

    # Zero FP types or FP literals in extracted pure logic blocks
    for start_tok, end_tok in (
        ("/* HFS_INIT_LOGIC_START */", "/* HFS_INIT_LOGIC_END */"),
        ("/* INIT_EARLY_LOGIC_START */", "/* INIT_EARLY_LOGIC_END */"),
        ("/* PERSONA_INIT_LOGIC_START */", "/* PERSONA_INIT_LOGIC_END */"),
    ):
        blk = strip_c_comments(extract_block(init_txt, start_tok, end_tok))
        assert not re.search(r"\b(float|double)\b", blk), f"FP type in {start_tok}"
        assert not re.search(r"\b\d+\.\d+[fFlL]?\b", blk), f"FP literal in {start_tok}"

    print("  [1/6] Pure-LF hygiene, zero-LUN5 & init.c static contract invariants PASS")
    return init_txt


def gate2_dual_compiler_init_asan(init_txt: str) -> None:
    compilers: list[str] = []
    for cand in ("clang-18", "clang", "gcc"):
        found = shutil.which(cand)
        if found:
            base = Path(found).name
            if base.startswith("clang") and any(Path(c).name.startswith("clang") for c in compilers):
                continue
            compilers.append(found)
    if not compilers:
        print("  [2/6] SKIP host ASan+UBSan (no clang/gcc in PATH)")
        return

    hfs_blk = extract_block(init_txt, "/* HFS_INIT_LOGIC_START */", "/* HFS_INIT_LOGIC_END */")
    early_blk = extract_block(init_txt, "/* INIT_EARLY_LOGIC_START */", "/* INIT_EARLY_LOGIC_END */")
    persona_blk = extract_block(init_txt, "/* PERSONA_INIT_LOGIC_START */", "/* PERSONA_INIT_LOGIC_END */")

    harness = (
        "#include <assert.h>\n"
        "#include <errno.h>\n"
        "#include <fcntl.h>\n"
        "#include <limits.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <sys/stat.h>\n"
        "#include <unistd.h>\n\n"
        + hfs_blk
        + "\n"
        + early_blk
        + "\n"
        + persona_blk
        + r'''

static void write_file(const char *path, size_t nbytes, unsigned char fill)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	assert(fd >= 0);
	unsigned char *buf = calloc(1, nbytes ? nbytes : 1);
	assert(buf != NULL);
	memset(buf, fill, nbytes);
	if (nbytes > 0) {
		assert(write(fd, buf, nbytes) == (ssize_t)nbytes);
	}
	free(buf);
	close(fd);
}

static void put_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v & 0xffu);
}

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)((v >> 16) & 0xffu);
	p[2] = (uint8_t)((v >> 8) & 0xffu);
	p[3] = (uint8_t)(v & 0xffu);
}

int main(int argc, char **argv)
{
	assert(argc == 2);
	const char *root = argv[1];

	/* 1. init_path_join exact fit, overflow & NULL guards */
	{
		char dst[12];
		assert(init_path_join(dst, sizeof(dst), "/a", "/", "bcdefghi") == 1);
		assert(strcmp(dst, "/a/bcdefghi") == 0);
		assert(init_path_join(dst, sizeof(dst), "/a", "/", "bcdefghij") == 0);
		assert(dst[0] == '\0');
		assert(init_path_join(dst, sizeof(dst), NULL, "/", "x") == 0);
		assert(dst[0] == '\0');
		assert(init_path_join(NULL, 12, "a", "b", "c") == 0);
		assert(init_path_join(dst, 0, "a", "b", "c") == 0);
	}

	/* 2. init_parse_u64_clamped octal/decimal/overflow/clamp */
	{
		int ok = -1;
		assert(init_parse_u64_clamped("0755", 8, 07777ULL, &ok) == 0755ULL && ok == 1);
		assert(init_parse_u64_clamped("1796685553", 10, 4102444800ULL, &ok) == 1796685553ULL && ok == 1);
		assert(init_parse_u64_clamped("99999999999999999999999999", 10, 3600ULL, &ok) == 3600ULL && ok == 0);
		assert(init_parse_u64_clamped("4000", 10, 3600ULL, &ok) == 3600ULL && ok == 0);
		assert(init_parse_u64_clamped("", 10, 3600ULL, &ok) == 0ULL && ok == 0);
		assert(init_parse_u64_clamped("abc", 10, 3600ULL, &ok) == 0ULL && ok == 0);
		assert(init_parse_u64_clamped(NULL, 10, 3600ULL, &ok) == 0ULL && ok == 0);
		assert(init_parse_u64_clamped("123", 16, 3600ULL, &ok) == 0ULL && ok == 0);
	}

	/* 3. init_timeval_delta_ms normal, borrow, negative step & 56-year epoch jump */
	{
		assert(init_timeval_delta_ms(100, 200000, 100, 342500) == 142);
		assert(init_timeval_delta_ms(100, 800000, 101, 200000) == 400);
		assert(init_timeval_delta_ms(101, 0, 100, 999999) == 0);
		assert(init_timeval_delta_ms(100, 500000, 100, 400000) == 0);
		/* epoch= settimeofday jump (1970 -> 2026) MUST safely clamp to 0 without UB */
		assert(init_timeval_delta_ms(5, 123000, 1796685553LL, 456000) == 0);
		assert(init_timeval_delta_ms(INT64_MIN, 0, INT64_MAX, 0) == 0);
		assert(init_timeval_delta_ms(10, -1, 11, 0) == 0);
		assert(init_timeval_delta_ms(10, 0, 11, 1000000) == 0);
		assert(init_timeval_delta_ms(10, 0, 610, 0) == 600000);
		assert(init_timeval_delta_ms(10, 0, 611, 0) == 0);
	}

	/* 4. init_validate_var_pack_relpath */
	{
		assert(init_validate_var_pack_relpath("mobile/Library/Caches/a.dat", 27) == 1);
		assert(init_validate_var_pack_relpath("/etc/passwd", 11) == 0);
		assert(init_validate_var_pack_relpath("mobile/dir/", 11) == 0);
		assert(init_validate_var_pack_relpath("mobile//a", 9) == 0);
		assert(init_validate_var_pack_relpath("mobile/../escape", 16) == 0);
		assert(init_validate_var_pack_relpath("..", 2) == 0);
		assert(init_validate_var_pack_relpath("abc", 4) == 0);
		assert(init_validate_var_pack_relpath("", 0) == 0);
		assert(init_validate_var_pack_relpath(NULL, 3) == 0);
	}

	/* 5. init_normalize_inject_conf CRLF, comments, blank lines & semicolon joining */
	{
		char conf[256];
		size_t out_len = 999;
		strcpy(conf, "\r\n# comment line\r\n  /redwood/lib/a.dylib proc1 proc2  \r\n\n\t/redwood/lib/b.dylib proc3\t\r\n");
		assert(init_normalize_inject_conf(conf, strlen(conf), &out_len) == 1);
		assert(strcmp(conf, "/redwood/lib/a.dylib proc1 proc2;/redwood/lib/b.dylib proc3") == 0);
		assert(out_len == strlen(conf));

		strcpy(conf, "   # only comment\r\n   \n");
		assert(init_normalize_inject_conf(conf, strlen(conf), &out_len) == 0);
		assert(out_len == 0 && conf[0] == '\0');
	}

	/* 6. HFSX 18 GiB max-block boundary & argv0 dispatch */
	{
		uint8_t blk0[HFSX_BLOCK_SIZE];
		memset(blk0, 0, sizeof(blk0));
		uint8_t *vh = blk0 + HFSX_VH_OFFSET;
		put_be16(vh + 0, HFSX_SIG_WORD);
		put_be16(vh + 2, HFSX_VERSION);
		put_be32(vh + 4, HFSX_VOL_JOURNALED_MASK);
		put_be32(vh + 12, 16u);
		put_be32(vh + 40, HFSX_BLOCK_SIZE);
		put_be32(vh + 44, HFSX_MAX_UFS_VAR_BLOCKS);
		assert(hfs_header_is_valid(blk0, sizeof(blk0), 1) == 1);
		put_be32(vh + 44, HFSX_MAX_UFS_VAR_BLOCKS + 1u);
		assert(hfs_header_is_valid(blk0, sizeof(blk0), 1) == 0);
		assert(is_var_store_argv0("var_store") == 1);
		assert(is_var_store_argv0("/redwood/bin/var_store") == 1);
		assert(is_var_store_argv0("/redwood/sbin/init") == 0);
	}

	/* 7. ensure_persona_dirs_checked positive + negative fault injection */
	{
		char clean_root[200], fault_root[200], pkb[256], ukb[256], collider[256];
		struct stat st;
		int errs = -1;

		snprintf(clean_root, sizeof(clean_root), "%s/clean", root);
		snprintf(fault_root, sizeof(fault_root), "%s/fault", root);
		assert(mkdir(clean_root, 0755) == 0);
		assert(mkdir(fault_root, 0755) == 0);

		assert(ensure_persona_dirs_checked(clean_root, &errs) == 0 && errs == 0);
		assert(ensure_persona_dirs_checked(clean_root, &errs) == 0 && errs == 0);

		snprintf(pkb, sizeof(pkb), "%s/private/var/keybags/persona.kb", clean_root);
		snprintf(ukb, sizeof(ukb), "%s/private/var/keybags/usersession.kb", clean_root);
		write_file(pkb, 133, 0xA5);
		assert(ensure_persona_dirs_checked(clean_root, &errs) == 1 && errs == 0);
		assert(stat(pkb, &st) != 0);

		write_file(pkb, 133, 0xB2);
		write_file(ukb, 128, 0xC3);
		assert(ensure_persona_dirs_checked(clean_root, &errs) == 0 && errs == 0);
		assert(stat(pkb, &st) == 0);

		/* Fault injection #1: regular file blocking /private/var/keybags MUST report dir_errors >= 2 */
		snprintf(collider, sizeof(collider), "%s/private", fault_root);
		assert(mkdir(collider, 0755) == 0);
		snprintf(collider, sizeof(collider), "%s/private/var", fault_root);
		assert(mkdir(collider, 0755) == 0);
		snprintf(collider, sizeof(collider), "%s/private/var/keybags", fault_root);
		write_file(collider, 16, 0xEE);
		errs = 0;
		assert(ensure_persona_dirs_checked(fault_root, &errs) == 0);
		assert(errs >= 2);

		/* Fault injection #2: overlong prefix MUST fail safely without ASan overflow */
		char long_prefix[250];
		memset(long_prefix, 'x', sizeof(long_prefix) - 1);
		long_prefix[0] = '/';
		long_prefix[sizeof(long_prefix) - 1] = '\0';
		errs = 0;
		assert(ensure_persona_dirs_checked(long_prefix, &errs) == 0);
		assert(errs > 0);
	}

	return 0;
}
'''
    )

    tested: list[str] = []
    with tempfile.TemporaryDirectory(prefix="db_w26_init_asan_") as td:
        tdp = Path(td)
        src = tdp / "test_init_w26.c"
        src.write_text(harness, encoding="utf-8", newline="\n")
        for cc in compilers:
            tag = Path(cc).name.replace(".", "_")
            exe = tdp / f"test_init_w26_{tag}"
            fs_root = tdp / f"fs_{tag}"
            fs_root.mkdir()
            run_cmd([
                cc, "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                str(src), "-o", str(exe),
            ])
            run_cmd([str(exe), str(fs_root)])
            tested.append(Path(cc).name)

    print(f"  [2/6] Dual-compiler ASan+UBSan init.c harness PASS ({', '.join(tested)})")


def gate3_arm64e_init_perf1_build() -> None:
    ro_base = Path(os.environ.get("NX789J_RO_BASE", "/root/hakios-nx789j"))
    xnu_clang = ro_base / "host-bin/xnu-clang"
    codesign = ro_base / "host-bin/codesign"
    libmini = ro_base / "repo/userland/userland/libmini"
    otool = Path("/opt/unixnu-linux/CommandLineTools/usr/bin/otool")
    objdump = shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump") or shutil.which("objdump")

    if not (xnu_clang.is_file() and codesign.is_file() and libmini.is_dir()):
        print("  [3/6] SKIP arm64e init_perf1 cross-compile (xnu-clang/libmini toolchain not present on host)")
        return

    env = os.environ.copy()
    env["PATH"] = f"{ro_base / 'host-bin'}:/opt/unixnu-linux/CommandLineTools/usr/bin:{env.get('PATH', '')}"

    with tempfile.TemporaryDirectory(prefix="db_w26_init_perf1_") as td:
        tdp = Path(td)
        mini_o = tdp / "mini.o"
        start_o = tdp / "start.o"
        out_bin = tdp / "init_perf1"
        base_cc = [
            str(xnu_clang), "-arch", "arm64e", "-Os", "-static", "-nostdlib",
            "-ffreestanding", "-fno-stack-protector", "-fno-builtin", "-Wall", "-Wextra",
        ]
        run_cmd(base_cc + [f"-I{libmini}", "-c", str(libmini / "mini.c"), "-o", str(mini_o)], env=env)
        run_cmd(base_cc + ["-c", str(libmini / "start.S"), "-o", str(start_o)], env=env)
        run_cmd(
            base_cc + [
                f"-I{libmini}", "-Werror", "-Wno-unused-function", "-Wno-unused-parameter",
                "-Wl,-e,_start", "-Wl,-pagezero_size,0x100000000",
                "-o", str(out_bin), str(INIT_C), str(mini_o), str(start_o),
            ],
            env=env,
        )
        run_cmd([str(codesign), "-f", "-s", "-", "-i", "init_perf1", str(out_bin)], env=env)
        run_cmd([str(codesign), "-v", str(out_bin)], env=env)

        file_out = run_cmd(["file", str(out_bin)], env=env).stdout
        assert "arm64e (caps: PAC00)" in file_out, f"Unexpected file output: {file_out}"

        priv_fw_cnt = 0
        dylib_cnt = 0
        if otool.is_file():
            ot_out = run_cmd([str(otool), "-L", str(out_bin)], env=env).stdout
            for ln in ot_out.splitlines()[1:]:
                s = ln.strip()
                if not s:
                    continue
                dylib_cnt += 1
                if "PrivateFrameworks" in s:
                    priv_fw_cnt += 1
            assert dylib_cnt == 0 and priv_fw_cnt == 0, f"init_perf1 must be static with 0 PrivateFrameworks:\n{ot_out}"

        fp_arith = 0
        udivti3 = 0
        if objdump:
            dis = run_cmd([objdump, "-d", str(out_bin)], env=env).stdout
            fp_re = re.compile(
                r"\t(?:fadd|fsub|fmul|fdiv|fmadd|fmsub|fnmadd|fnmsub|fsqrt|fcmp|fcmpe|"
                r"scvtf|ucvtf|fcvtzs|fcvtzu|fcvt|fmax|fmin|fneg|fabs)\b"
            )
            fp_arith = len(fp_re.findall(dis))
            udivti3 = dis.count("___udivti3")
            assert fp_arith == 0, f"FP_ARITH={fp_arith} in init_perf1!"
            assert udivti3 == 0, f"___udivti3={udivti3} in init_perf1!"

        blob = out_bin.read_bytes()
        for marker in (
            b"cleared MobileGestalt cache",
            b"Vision.framework",
            b"init: phase_ms total=",
            b"init: handoff rc_cmds=",
            b"init: persona path ",
        ):
            assert marker in blob, f"Compiled init_perf1 missing marker: {marker!r}"

        print(
            f"  [3/6] arm64e static init_perf1 PASS ({len(blob)} B, PAC00, codesign=OK, "
            f"dylibs={dylib_cnt}, PrivateFrameworks={priv_fw_cnt}, FP_ARITH={fp_arith}, udivti3={udivti3})"
        )


def gate4_boot_lifecycle_suite() -> Any:
    ver = load_module("verify_dualboot_quiesce_live_w26", VERIFY_PY)

    clean_boot = (
        "Darwin Kernel Version 12377.121.6: Mon Dec  7 00:22:59 CST 2026\n"
        "=== stage0dsu: the system volume from the phone's storage (/dev/ufs_dsu) ===\n"
        "=== init: process 1, started as /redwood/sbin/init ===\n"
        "  var_fs=hfs: opt-in native HFSX+Journal /private/var requested\n"
        "[ ok ] mount native HFSX+Journal /dev/ufs_var on /private/var (var_fs=hfs)\n"
        "[ ok ] verify persistent data volume skeleton\n"
        "init: cleared MobileGestalt cache (1 removed)\n"
        "init: fast boot (skipping bring-up self-tests; pass init_selftest=1 to run)\n"
        "=== 11 checks, 0 failed ===\n"
        "init: library insertion: /redwood/lib/libredwood26.dylib backboardd SpringBoard\n"
        "init: up to 32768 vnodes\n"
        "init: phase_ms total=120 mount=35 clean=18 skel=37 persona=10 binds=20 (clean_rm=6 clean_err=0 skel_err=0 persona_err=0 cb_err=0)\n"
        "=== /redwood/etc/rc ===\n"
        "$ /usr/libexec/usermanagerd --init\n"
        "UMD_INIT: setup kernel personas\n"
        "UMD_INIT: DONE EARLYBOOT SETUP\n"
        "init: handoff rc_cmds=6 rc_fail=0 rc_ms=390 -> /sbin/launchd.ios\n"
        "$ exec /sbin/launchd.ios\n"
        "com.apple.xpc.launchd|2026-12-08 07:23:28.083612 <Notice>: boot-args = rd=md0\n"
        "var_store[hfs-standby]: /private/var is native hfs; [6, 14 GiB) archive read-only & untouched\n"
    )
    ok_res = ver.analyze_boot_lifecycle_com6(clean_boot, require_init=True)
    assert ok_res["ok"] and ok_res["boot_stage"] == "launchd_running_clean", ok_res
    assert ok_res["var_fs_mode"] == "hfs" and ok_res["vnodes"] == 32768
    assert ok_res["phase_ms"]["total"] == 120 and ok_res["handoff"]["rc_cmds"] == 6

    neg_cases = [
        ("check_fail", clean_boot.replace("0 failed", "2 failed"), "INIT_CHECK_FAILED"),
        ("truncation", clean_boot + "init: /redwood/etc/var.skel does not fit in 16383 bytes: the rest of it is not used\n", "INIT_CONFIG_TRUNCATED"),
        ("inject_err", clean_boot + "init: kern.exec_inject: error 22\n", "INIT_EXEC_INJECT_ERROR"),
        ("persona_err", clean_boot + "init: persona dir /private/var/keybags: Read-only file system\n", "INIT_PERSONA_DIR_ERROR"),
        ("carrier_err", clean_boot + "  init: carrier bundle dir /private/var/mobile/Library/Carrier Bundles: Permission denied\n", "INIT_CARRIER_DIR_ERROR"),
        ("skel_err", clean_boot + "  var.skel persistent /private/var/db: Input/output error\n", "INIT_SKEL_ERROR"),
        ("rc_exit_fail", clean_boot.replace("$ exec /sbin/launchd.ios", "[exit status 1]\n$ exec /sbin/launchd.ios"), "INIT_RC_COMMAND_FAILED"),
        ("phase_dir_err", clean_boot.replace("persona_err=0", "persona_err=2"), "INIT_PHASE_DIR_ERROR"),
        ("phase_latency", clean_boot.replace("total=120", "total=25000"), "INIT_PHASE_LATENCY_BUDGET_EXCEEDED"),
        ("handoff_rc_fail", clean_boot.replace("rc_fail=0", "rc_fail=1"), "INIT_HANDOFF_RC_FAILED"),
        ("hfs_fallback", clean_boot.replace("[ ok ] mount native HFSX+Journal /dev/ufs_var on /private/var (var_fs=hfs)", "  var_fs=hfs: mount failed -> falling back cleanly to ramfs + var_store\n[ ok ] mount a memory filesystem on /private/var"), "INIT_HFS_FALLBACK_TO_RAMFS"),
        ("missing_init", "Darwin Kernel Version 12377.121.6\n", "INIT_PID1_NOT_OBSERVED"),
    ]
    for name, txt, expected_code in neg_cases:
        rr = ver.analyze_boot_lifecycle_com6(txt, require_init=True)
        assert (not rr["ok"]) and any(expected_code in f for f in rr["failures"]), (
            f"Negative case {name} missed {expected_code}: {rr['failures']}"
        )

    print(f"  [4/6] Cold-boot -> init -> UMD_INIT -> launchd lifecycle suite PASS (1 positive + {len(neg_cases)} negative)")
    return ver


def gate5_joint_com6_ramoops_e2e(ver: Any) -> None:
    clean_com6 = (
        "Darwin Kernel Version 12377.121.6\n"
        "=== init: process 1, started as /redwood/sbin/init ===\n"
        "[ ok ] mount native HFSX+Journal /dev/ufs_var on /private/var (var_fs=hfs)\n"
        "[ ok ] verify persistent data volume skeleton\n"
        "init: cleared MobileGestalt cache (1 removed)\n"
        "=== 11 checks, 0 failed ===\n"
        "init: phase_ms total=130 mount=40 clean=20 skel=40 persona=10 binds=20 (clean_rm=4 clean_err=0 skel_err=0 persona_err=0 cb_err=0)\n"
        "=== /redwood/etc/rc ===\n"
        "UMD_INIT: DONE EARLYBOOT SETUP\n"
        "init: handoff rc_cmds=5 rc_fail=0 rc_ms=320 -> /sbin/launchd.ios\n"
        "$ exec /sbin/launchd.ios\n"
        "com.apple.xpc.launchd|2026-12-08 07:23:28.000000 <Notice>: running\n"
        "GenericARMPE: haltRestart(type=2, restart) at 42150 ms\n"
        "nx789j: loader_return_for(poweroff=0, psci_po=1) entering quiesce\n"
        "--- orderly restart requested by iOS ---\n"
        "nx789j: loader_return_for: quiesce done, jumping to loader (poweroff=0)\n"
    )
    clean_ram_payload = (
        "== XNULOADER v3 ==\n"
        "[XNULOADER] efi_main\n"
        "[XNULOADER] jumping_kernel\n"
        "iOS asked to restart (intent=2)\n"
    ).encode("utf-8")
    rot = 18
    cap = len(clean_ram_payload)
    wrapped_ram = struct.pack("<III", ver.RAMOOPS_DBGC_SIG, rot, cap) + clean_ram_payload[cap - rot :] + clean_ram_payload[: cap - rot]

    with tempfile.TemporaryDirectory(prefix="db_w26_joint_cli_") as td:
        tdp = Path(td)
        f_com6_ok = tdp / "com6_ok.log"
        f_ram_ok = tdp / "ram_ok.bin"
        f_com6_w17 = tdp / "com6_w17_panic.log"
        f_ram_exc = tdp / "ram_uefi_exc.bin"
        f_com6_po = tdp / "com6_poweroff.log"
        f_json = tdp / "out.json"
        f_md = tdp / "out.md"
        f_html = tdp / "out.html"

        f_com6_ok.write_text(clean_com6, encoding="utf-8", newline="\n")
        f_ram_ok.write_bytes(wrapped_ram)
        f_com6_w17.write_text(
            clean_com6 + ver.FIXTURE_FAULT_UFSHC_QUIESCE_PANIC_COM6 + "<script>alert(1)</script>\n",
            encoding="utf-8",
            newline="\n",
        )
        f_ram_exc.write_bytes(b"UEFI EXCEPTION type=0 elr=a1001234 esr=96000004 far=0\nECID: 0000052445730001\n")
        f_com6_po.write_text(
            clean_com6.replace("poweroff=0", "poweroff=1").replace("restart", "poweroff"),
            encoding="utf-8",
            newline="\n",
        )

        # 1. Clean dual-input CLI E2E
        p1 = subprocess.run(
            [
                sys.executable, str(VERIFY_PY),
                "--serial-log", str(f_com6_ok),
                "--ramoops-log", str(f_ram_ok),
                "--profile", "reboot-clean",
                "--require-shutdown", "--require-init",
                "--json", "--json-out", str(f_json), "--md-out", str(f_md), "--html-out", str(f_html),
                "--fail-on-regression",
            ],
            capture_output=True, text=True, check=False,
        )
        assert p1.returncode == 0, f"Clean joint CLI failed: {p1.stdout}\n{p1.stderr}"
        d1 = json.loads(p1.stdout)
        assert d1["ok"] and d1["mode"] == "joint-com6-ramoops-lifecycle"
        assert d1["correlation_verdict"] == "both_clean"
        assert d1["lifecycle_stage"] == "full_lifecycle_orderly_reboot_clean"
        assert d1["ramoops"]["dbgc_meta"]["wrapped"] is True
        for outp in (f_json, f_md, f_html):
            raw_out = outp.read_bytes()
            assert b"\r" not in raw_out, f"CR found in {outp}"
        html_txt = f_html.read_text(encoding="utf-8")
        assert "http://" not in html_txt and "https://" not in html_txt and "<script" not in html_txt.lower()

        # 2. v58-wave17 quiesce panic + XSS/PII scrubbing + rc==2
        p2 = subprocess.run(
            [
                sys.executable, str(VERIFY_PY),
                "--serial-log", str(f_com6_w17),
                "--ramoops-log", str(f_ram_ok),
                "--require-init", "--json", "--html-out", str(f_html), "--fail-on-regression",
            ],
            capture_output=True, text=True, check=False,
        )
        assert p2.returncode == 2, f"Expected rc=2 for v58-wave17 panic, got {p2.returncode}"
        d2 = json.loads(p2.stdout)
        assert (not d2["ok"]) and d2["ufshc_quiesce_preempt_mutex_panic"] is True
        assert d2["correlation_verdict"] == "com6_only_fault"
        assert "0000052445730001" not in p2.stdout, "PII ECID leaked into JSON output!"
        html_w17 = f_html.read_text(encoding="utf-8")
        assert "<script>alert(1)</script>" not in html_w17, "Unescaped script tag in HTML!"

        # 3. Hidden RAMOOPS-only fault (COM6 clean, RAMOOPS UEFI EXCEPTION)
        p3 = subprocess.run(
            [
                sys.executable, str(VERIFY_PY),
                "--serial-log", str(f_com6_ok),
                "--ramoops-log", str(f_ram_exc),
                "--require-init", "--json", "--fail-on-regression",
            ],
            capture_output=True, text=True, check=False,
        )
        assert p3.returncode == 2
        d3 = json.loads(p3.stdout)
        assert (not d3["ok"]) and d3["correlation_verdict"] == "ramoops_only_fault"
        assert d3["ramoops_fault_class"] == "uefi_exception"
        assert "0000052445730001" not in p3.stdout, "PII ECID leaked from RAMOOPS!"

        # 4. Both-fault correlated
        d4 = ver.analyze_joint_lifecycle_and_ramoops(
            f_com6_w17.read_text(encoding="utf-8"),
            f_ram_exc.read_bytes(),
            require_init=True,
        )
        assert (not d4["ok"]) and d4["correlation_verdict"] == "both_fault_correlated"

        # 5. Cross-source shutdown intent mismatch (COM6 poweroff=1 vs RAMOOPS intent=2 restart)
        p5 = subprocess.run(
            [
                sys.executable, str(VERIFY_PY),
                "--serial-log", str(f_com6_po),
                "--ramoops-log", str(f_ram_ok),
                "--profile", "poweroff-clean", "--require-shutdown", "--require-init",
                "--json", "--fail-on-regression",
            ],
            capture_output=True, text=True, check=False,
        )
        assert p5.returncode == 2
        d5 = json.loads(p5.stdout)
        assert (not d5["ok"]) and d5["correlation_verdict"] == "intent_mismatch"
        assert "CROSS_SOURCE_INTENT_MISMATCH" in d5["safety_breaches"]

        # 6. Wave 27 real-silicon #171 repro: USB-CDC COM6 stops right after `apple80211: in this run:`
        #    while `--ramoops-log` proves `quiesce done, jumping to loader (poweroff=0)` & 0 panics -> clean_shutdown=True!
        f_com6_usb_cutoff = tdp / "com6_usb_cdc_cutoff.log"
        f_ram_quiesce = tdp / "ram_quiesce_done.log"
        f_ram_quiesce_panic = tdp / "ram_quiesce_panic.log"
        com6_usb_cutoff_txt = (
            "Darwin Kernel Version 12377.121.6\n"
            "=== init: process 1, started as /redwood/sbin/init ===\n"
            "[ ok ] mount native HFSX+Journal /dev/ufs_var on /private/var (var_fs=hfs)\n"
            "[ ok ] verify persistent data volume skeleton\n"
            "init: cleared MobileGestalt cache (1 removed)\n"
            "=== 11 checks, 0 failed ===\n"
            "=== /redwood/etc/rc ===\n"
            "UMD_INIT: DONE EARLYBOOT SETUP\n"
            "$ exec /sbin/launchd.ios\n"
            "com.apple.xpc.launchd|2026-12-08 07:23:28.000000 <Notice>: running\n"
            "GenericARMPE: haltRestart(type=2, restart) at 88420 ms\n"
            "nx789j: loader_return_for(poweroff=0, psci_po=1) entering quiesce\n"
            "--- orderly restart requested by iOS ---\n"
            "adsp: the audio DSP is off: it had been up and linked\n"
            "dgpu: stop: the GPU block given back (cx fa22f801)\n"
            "apple80211: in this run: 190 ioctls, 0 errors\n"
        )
        ram_quiesce_txt = (
            "== XNULOADER v3 ==\n"
            "[XNULOADER] jumping_kernel\n"
            "apple80211: in this run: 190 ioctls, 0 errors\n"
            "nx789j: loader_return_for: quiesce done, jumping to loader (poweroff=0)\n"
            "iOS asked to restart (intent=2)\n"
        )
        f_com6_usb_cutoff.write_text(com6_usb_cutoff_txt, encoding="utf-8", newline="\n")
        f_ram_quiesce.write_text(ram_quiesce_txt, encoding="utf-8", newline="\n")
        f_ram_quiesce_panic.write_text(
            ram_quiesce_txt + "\n== PANIC: Attempt to take mutex 0xfffffff00841d170 with preemption disabled (2) @lock_mtx.c:184 ==\n",
            encoding="utf-8",
            newline="\n",
        )

        p6 = subprocess.run(
            [
                sys.executable, str(VERIFY_PY),
                "--serial-log", str(f_com6_usb_cutoff),
                "--ramoops-log", str(f_ram_quiesce),
                "--profile", "reboot-clean", "--require-shutdown", "--require-init",
                "--json", "--fail-on-regression",
            ],
            capture_output=True, text=True, check=False,
        )
        assert p6.returncode == 0, f"USB-CDC + RAMOOPS bridged clean shutdown failed: {p6.stdout}\n{p6.stderr}"
        d6 = json.loads(p6.stdout)
        assert d6["ok"] and d6["clean_shutdown"] is True and d6["quiesce_done"] is True
        assert d6["quiesce_done_source"] == "ramoops_bridged_usb_cdc_cutoff"
        assert d6["correlation_verdict"] == "both_clean_ramoops_quiesce_bridged"
        assert d6["lifecycle_stage"] == "full_lifecycle_orderly_reboot_clean"

        # Negative 6b: USB-CDC cutoff + RAMOOPS missing quiesce done -> MUST FAIL
        p6b = subprocess.run(
            [
                sys.executable, str(VERIFY_PY),
                "--serial-log", str(f_com6_usb_cutoff),
                "--ramoops-log", str(f_ram_ok),
                "--profile", "reboot-clean", "--require-shutdown", "--require-init",
                "--json", "--fail-on-regression",
            ],
            capture_output=True, text=True, check=False,
        )
        assert p6b.returncode == 2
        d6b = json.loads(p6b.stdout)
        assert (not d6b["ok"]) and d6b["clean_shutdown"] is False

        # Negative 6c: USB-CDC cutoff + RAMOOPS panic after quiesce -> MUST FAIL
        p6c = subprocess.run(
            [
                sys.executable, str(VERIFY_PY),
                "--serial-log", str(f_com6_usb_cutoff),
                "--ramoops-log", str(f_ram_quiesce_panic),
                "--profile", "reboot-clean", "--require-shutdown", "--require-init",
                "--json", "--fail-on-regression",
            ],
            capture_output=True, text=True, check=False,
        )
        assert p6c.returncode == 2
        d6c = json.loads(p6c.stdout)
        assert (not d6c["ok"]) and d6c["clean_shutdown"] is False and d6c["ufshc_quiesce_preempt_mutex_panic"] is True

        # Negative 6d: COM6 quiesce_enter(poweroff=1) vs RAMOOPS quiesce_done(poweroff=0) -> intent mismatch
        d6d = ver.analyze_joint_lifecycle_and_ramoops(
            com6_usb_cutoff_txt.replace("poweroff=0", "poweroff=1"),
            ram_quiesce_txt,
            profile="reboot-clean",
            require_shutdown=True,
            require_init=True,
        )
        assert (not d6d["ok"]) and d6d["clean_shutdown"] is False and "CROSS_SOURCE_INTENT_MISMATCH" in d6d["safety_breaches"]

    print("  [5/6] Joint COM6 + binary DBGC RAMOOPS CLI E2E, USB-CDC cutoff bridge, XSS & zero-PII PASS")


def gate6_runner_and_offline_all() -> None:
    runner_out = run_cmd([sys.executable, str(RUNNER_PY), "--list"]).stdout
    assert "test_dualboot_init_lifecycle_ufs_host.py" in runner_out, "Runner did not discover Wave 26 test"
    assert "[other" not in runner_out, f"Runner has uncategorized 'other' tests in --list:\n{runner_out}"
    m = re.search(r"by_subsystem=(\{.*\})", runner_out)
    if m:
        counts = eval(m.group(1), {"__builtins__": {}}, {})  # noqa: S307
        assert counts.get("other", 0) == 0, f"Runner has uncategorized 'other' tests: {counts}"

    v_out = run_cmd([sys.executable, str(VERIFY_PY), "--offline-fixture", "all", "--json", "--fail-on-regression"]).stdout
    vd = json.loads(v_out)
    assert vd["ok"] and vd["verdict"] == "PASS" and vd["checks_failed"] == 0, vd
    assert len(vd["negative_guards"]) >= 29, f"Expected >=29 negative guards, got {len(vd['negative_guards'])}"
    assert all(v == "CAUGHT" for v in vd["negative_guards"].values()), vd["negative_guards"]

    print(f"  [6/6] Runner (other==0) & verify_dualboot_quiesce_live all ({len(vd['negative_guards'])} negative guards) PASS")


def main() -> int:
    print(f"=== DualBoot Wave 26 Init & Full-Lifecycle Joint Suite (repo={REPO}) ===")
    init_txt = gate1_static_and_lf()
    gate2_dual_compiler_init_asan(init_txt)
    gate3_arm64e_init_perf1_build()
    ver = gate4_boot_lifecycle_suite()
    gate5_joint_com6_ramoops_e2e(ver)
    gate6_runner_and_offline_all()
    print("DUALBOOT_WAVE26_INIT_LIFECYCLE_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
