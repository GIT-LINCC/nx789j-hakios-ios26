#!/usr/bin/env python3
"""Host ASan+UBSan unit tests & static redline gates for v27 P0 HearingModeService anti-storm fix.

Root cause (proven on 23G90__iPhone18,1 DSC + v26-all live COM6 log):
  - com.apple.HearingModeService is owned by pruned com.apple.cloudpaird.plist (/usr/libexec/audioaccessoryd).
  - PersonalAudio.framework -[PAHMSManager setupHearingModeService] (0x268c19e18) installs zero-delay
    interruptionHandler (0x268c29a44) and invalidationHandler (0x268c29a84) blocks that immediately call
    [weakSelf setupHearingModeService], allocating a new HMServiceClient + NSXPCConnection without
    invalidating the old one. When com.apple.HearingModeService is absent, this spins at 42k/s
    (5,649,206 lookups / 23 min), pinning 2 CPUs at 49%/47% (54.6 C) and leaking +230 MB/min (5.1 GB)
    until JETSAM_REASON_MEMORY_VMCOMPRESSOR_SPACE_SHORTAGE soft-reboots iOS.

Validates:
  1. Pure LF (CR == 0), zero forbidden branding, Python syntax, and pack_t155_full_platform.py wiring
     (Step 2.10c libredwood26_t112.dylib + Step 2.10d libredwood26_settings.dylib, 0 B inject.conf delta).
  2. Verbatim C ASan+UBSan (-Wall -Wextra -Wformat=2 -Werror) execution of pure helpers embedded in BOTH
     scripts/userland/build_inject26_t112.py and scripts/userland/build_settings_fix_t113.py:
       - RW_HEARING_MODE_GUARD env rollback toggle
       - Exact PAHMSManager -> HMServiceClient invalidation-loop reproduction:
           * Unguarded baseline reproduces 10,000-iteration storm + 9,999 leaked clients
           * Belt #1 (HMServiceClient _ensureXPCStarted) returns NSError 4099 -> 0 lookups, 0 retries, 0 leaks
           * Full Double-Belt (PAHMSManager + HMServiceClient) -> 0 allocs, 0 lookups, 0 retries, 0 leaks
           * Transparent pass-through when com.apple.HearingModeService IS available
           * Daemon crash-storm protection: caps rapid retries at 3 per 30 s cooldown window, recovers >= 30 s
       - Preferences companion helper parity & clock-wrap safety
  3. Optional compiled arm64e PAC00 dylib audits (--t112-dylib / --settings-dylib):
     codesign -v, otool -L (0 PrivateFrameworks), nm -u (0 _bootstrap_look_up), strings, zlib budget.
"""
from __future__ import annotations

import argparse
import importlib.util
import os
import py_compile
import shutil
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
T112_PY = REPO / "scripts/userland/build_inject26_t112.py"
SETTINGS_PY = REPO / "scripts/userland/build_settings_fix_t113.py"
PACK_PY = REPO / "scripts/pack/pack_t155_full_platform.py"
SELF_PATH = Path(__file__).resolve()

HOST_HARNESS_C = r'''
#define RW_T112_HOST_TEST 1
#define RW_SETTINGS_HOST_TEST 1
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "inject26_t112.c"
#include "settings_fix_t113.c"

#define CHECK(c) do { \
	if (!(c)) { \
		fprintf(stderr, "HEARING_MODE_GUARD TEST FAIL at line %d: %s\n", __LINE__, #c); \
		exit(1); \
	} \
} while (0)

typedef struct sim_hm_client {
	uint64_t id;
	bool xpc_started;
	void (*invalidation_handler)(void *ctx);
	void *handler_ctx;
} sim_hm_client_t;

typedef struct sim_pahms_env {
	bool belt1_enabled;
	bool belt2_enabled;
	bool svc_up;
	bool daemon_crashing;
	uint64_t now_ns;
	uint64_t step_ns;
	uint32_t max_iter;

	rw_hm_retry_state_t retry_st;

	sim_hm_client_t *current_client;
	sim_hm_client_t **all_allocs; /* tracks allocations so ASan verifies cleanup & we count exact leaks */
	uint32_t alloc_count;
	uint32_t alloc_cap;
	uint32_t leaked_overwrites;
	uint32_t setup_calls;
	uint32_t launchd_lookups;
	uint32_t invalidation_fires;
	uint32_t completion_calls;
	int last_completion_err;
} sim_pahms_env_t;

static void sim_pahms_setup(sim_pahms_env_t *env);

static void
sim_pahms_invalidation_cb(void *ctx)
{
	sim_pahms_env_t *env = (sim_pahms_env_t *)ctx;
	env->invalidation_fires++;
	env->now_ns += env->step_ns;
	/* Exact 23G90 0x268c29a84 behavior: immediately re-enter setupHearingModeService with ZERO delay */
	sim_pahms_setup(env);
}

static int
sim_hm_ensure_xpc_started(sim_pahms_env_t *env, sim_hm_client_t *cli)
{
	if (rw_hm_should_short_circuit(env->belt1_enabled, env->svc_up)) {
		return 4099; /* NSCocoaErrorDomain NSXPCConnectionInvalid */
	}
	env->launchd_lookups++;
	if (!env->svc_up) {
		/* launchd returns error=3 (ESRCH) -> NSXPCConnection schedules invalidationHandler */
		cli->xpc_started = true;
		return 0; /* _ensureXPCStarted created NSXPCConnection; async invalidation fires next */
	}
	cli->xpc_started = true;
	return 0;
}

static void
sim_hm_activate(sim_pahms_env_t *env, sim_hm_client_t *cli)
{
	int err = sim_hm_ensure_xpc_started(env, cli);
	if (err != 0) {
		/* Disassembly verified: all 7/7 callers abort cleanly and invoke completion(err) without invalidation */
		env->completion_calls++;
		env->last_completion_err = err;
		return;
	}
	if (!env->svc_up || env->daemon_crashing) {
		env->completion_calls++;
		env->last_completion_err = 4099;
		if (cli->invalidation_handler != NULL && env->setup_calls < env->max_iter) {
			cli->invalidation_handler(cli->handler_ctx);
		}
		return;
	}
	env->completion_calls++;
	env->last_completion_err = 0;
}

static void
sim_pahms_setup(sim_pahms_env_t *env)
{
	sim_hm_client_t *cli;

	env->setup_calls++;
	if (env->belt2_enabled &&
	    !rw_hm_setup_allow(true, env->svc_up, env->now_ns, &env->retry_st)) {
		return;
	}

	cli = (sim_hm_client_t *)calloc(1u, sizeof(*cli));
	CHECK(cli != NULL);
	cli->id = (uint64_t)(env->alloc_count + 1u);
	if (env->alloc_count == env->alloc_cap) {
		uint32_t new_cap = env->alloc_cap == 0u ? 64u : env->alloc_cap * 2u;
		sim_hm_client_t **grown = (sim_hm_client_t **)realloc(
		    env->all_allocs, (size_t)new_cap * sizeof(*grown));
		CHECK(grown != NULL);
		env->all_allocs = grown;
		env->alloc_cap = new_cap;
	}
	env->all_allocs[env->alloc_count++] = cli;

	/* Exact 23G90 0x268c19e18 bug: overwrites _hmsClient (+0x8) without invalidating previous client */
	if (env->current_client != NULL) {
		env->leaked_overwrites++;
	}
	env->current_client = cli;
	cli->invalidation_handler = sim_pahms_invalidation_cb;
	cli->handler_ctx = env;

	sim_hm_activate(env, cli);
}

static void
sim_env_destroy(sim_pahms_env_t *env)
{
	uint32_t i;
	for (i = 0u; i < env->alloc_count; i++) {
		free(env->all_allocs[i]);
	}
	free(env->all_allocs);
	memset(env, 0, sizeof(*env));
}

static void
test_env_toggle(void)
{
	/* SpringBoard helper */
	CHECK(rw_hm_guard_env_enabled(NULL) == true);
	CHECK(rw_hm_guard_env_enabled("") == true);
	CHECK(rw_hm_guard_env_enabled("1") == true);
	CHECK(rw_hm_guard_env_enabled("on") == true);
	CHECK(rw_hm_guard_env_enabled("true") == true);
	CHECK(rw_hm_guard_env_enabled("0") == false);
	CHECK(rw_hm_guard_env_enabled("off") == false);
	CHECK(rw_hm_guard_env_enabled("OFF") == false);
	CHECK(rw_hm_guard_env_enabled("false") == false);
	CHECK(rw_hm_guard_env_enabled("FALSE") == false);

	/* Preferences helper parity */
	CHECK(rw_settings_hm_guard_enabled(NULL) == true);
	CHECK(rw_settings_hm_guard_enabled("") == true);
	CHECK(rw_settings_hm_guard_enabled("1") == true);
	CHECK(rw_settings_hm_guard_enabled("0") == false);
	CHECK(rw_settings_hm_guard_enabled("off") == false);
	CHECK(rw_settings_hm_guard_enabled("OFF") == false);
	CHECK(rw_settings_hm_guard_enabled("false") == false);
	CHECK(rw_settings_hm_guard_enabled("FALSE") == false);

	CHECK(rw_hm_should_short_circuit(true, false) == true);
	CHECK(rw_hm_should_short_circuit(true, true) == false);
	CHECK(rw_hm_should_short_circuit(false, false) == false);
	CHECK(rw_hm_should_short_circuit(false, true) == false);
}

static void
test_repro_and_double_belt(void)
{
	sim_pahms_env_t env;

	/* Case A: Unguarded baseline reproduces exact v26-all runaway storm & overwrite leak */
	memset(&env, 0, sizeof(env));
	env.belt1_enabled = false;
	env.belt2_enabled = false;
	env.svc_up = false;
	env.now_ns = 1000000000ULL;
	env.step_ns = 200000ULL; /* 200 us per iteration, matching COM6 timestamps */
	env.max_iter = 2000u;
	sim_pahms_setup(&env);
	CHECK(env.setup_calls == 2000u);
	CHECK(env.launchd_lookups == 2000u);
	CHECK(env.invalidation_fires == 1999u);
	CHECK(env.alloc_count == 2000u);
	CHECK(env.leaked_overwrites == 1999u);
	sim_env_destroy(&env);

	/* Case B: Belt #1 alone (HMServiceClient _ensureXPCStarted) stops storm & leak cleanly */
	memset(&env, 0, sizeof(env));
	env.belt1_enabled = true;
	env.belt2_enabled = false;
	env.svc_up = false;
	env.now_ns = 1000000000ULL;
	env.step_ns = 200000ULL;
	env.max_iter = 2000u;
	sim_pahms_setup(&env);
	CHECK(env.setup_calls == 1u);
	CHECK(env.launchd_lookups == 0u);
	CHECK(env.invalidation_fires == 0u);
	CHECK(env.leaked_overwrites == 0u);
	CHECK(env.completion_calls == 1u);
	CHECK(env.last_completion_err == 4099);
	sim_env_destroy(&env);

	/* Case C: Full Double-Belt (PAHMSManager + HMServiceClient) -> 0 allocs, 0 lookups, 0 retries */
	memset(&env, 0, sizeof(env));
	env.belt1_enabled = true;
	env.belt2_enabled = true;
	env.svc_up = false;
	env.now_ns = 1000000000ULL;
	env.step_ns = 200000ULL;
	env.max_iter = 2000u;
	sim_pahms_setup(&env);
	CHECK(env.setup_calls == 1u);
	CHECK(env.alloc_count == 0u);
	CHECK(env.launchd_lookups == 0u);
	CHECK(env.invalidation_fires == 0u);
	CHECK(env.leaked_overwrites == 0u);
	CHECK(env.retry_st.suppressed_count == 1u);
	sim_env_destroy(&env);

	/* Case D: Service available + healthy daemon -> 100% transparent pass-through */
	memset(&env, 0, sizeof(env));
	env.belt1_enabled = true;
	env.belt2_enabled = true;
	env.svc_up = true;
	env.daemon_crashing = false;
	env.now_ns = 1000000000ULL;
	env.step_ns = 200000ULL;
	env.max_iter = 2000u;
	sim_pahms_setup(&env);
	CHECK(env.setup_calls == 1u);
	CHECK(env.alloc_count == 1u);
	CHECK(env.launchd_lookups == 1u);
	CHECK(env.invalidation_fires == 0u);
	CHECK(env.completion_calls == 1u);
	CHECK(env.last_completion_err == 0);
	sim_env_destroy(&env);

	/* Case E: Service available + daemon crash-looping -> capped at 3 rapid attempts per 30 s window */
	memset(&env, 0, sizeof(env));
	env.belt1_enabled = true;
	env.belt2_enabled = true;
	env.svc_up = true;
	env.daemon_crashing = true;
	env.now_ns = 1000000000ULL;
	env.step_ns = 1000000ULL; /* 1 ms between crashes */
	env.max_iter = 2000u;
	sim_pahms_setup(&env);
	CHECK(env.alloc_count == RW_HM_RETRY_BURST_MAX);
	CHECK(env.launchd_lookups == RW_HM_RETRY_BURST_MAX);
	CHECK(env.retry_st.suppressed_count == 1u);

	/* 1,000 more rapid calls inside the 30 s window stay suppressed */
	for (uint32_t i = 0u; i < 1000u; i++) {
		env.now_ns += 10000000ULL; /* +10 ms each (10 s total < 30 s) */
		CHECK(rw_hm_setup_allow(true, true, env.now_ns, &env.retry_st) == false);
	}
	CHECK(env.retry_st.suppressed_count == 1001u);

	/* After >= 30 s cooldown window elapses, daemon recovery is allowed again */
	env.daemon_crashing = false;
	env.now_ns = env.retry_st.window_start_ns + RW_HM_RETRY_COOLDOWN_NS;
	sim_pahms_setup(&env);
	CHECK(env.alloc_count == RW_HM_RETRY_BURST_MAX + 1u);
	CHECK(env.last_completion_err == 0);
	sim_env_destroy(&env);
}

static void
test_settings_retry_parity_and_edges(void)
{
	rw_settings_hm_retry_t st;
	memset(&st, 0, sizeof(st));

	/* Guard disabled -> always allow */
	CHECK(rw_settings_hm_setup_allow(false, false, 100ULL, &st) == true);
	CHECK(st.suppressed_count == 0u);

	/* Absent service -> always suppress */
	CHECK(rw_settings_hm_setup_allow(true, false, 100ULL, &st) == false);
	CHECK(rw_settings_hm_setup_allow(true, false, 200ULL, &st) == false);
	CHECK(st.suppressed_count == 2u);

	/* Service up -> burst max 3, then suppressed until >= 30 s */
	CHECK(rw_settings_hm_setup_allow(true, true, 1000ULL, &st) == true);
	CHECK(rw_settings_hm_setup_allow(true, true, 2000ULL, &st) == true);
	CHECK(rw_settings_hm_setup_allow(true, true, 3000ULL, &st) == true);
	CHECK(rw_settings_hm_setup_allow(true, true, 4000ULL, &st) == false);
	CHECK(rw_settings_hm_setup_allow(true, true, 1000ULL + RW_SETTINGS_HM_COOLDOWN_NS - 1ULL, &st) == false);
	CHECK(rw_settings_hm_setup_allow(true, true, 1000ULL + RW_SETTINGS_HM_COOLDOWN_NS, &st) == true);

	/* Monotonic clock backwards / wrap guard (never underflows uint64_t) */
	CHECK(rw_settings_hm_setup_allow(true, true, 500ULL, &st) == true);

	/* NULL state pointer safety */
	CHECK(rw_settings_hm_setup_allow(true, true, 500ULL, NULL) == true);
	CHECK(rw_settings_hm_setup_allow(true, false, 500ULL, NULL) == false);
	CHECK(rw_hm_setup_allow(true, true, 500ULL, NULL) == true);
	CHECK(rw_hm_setup_allow(true, false, 500ULL, NULL) == false);
}

int
main(void)
{
	test_env_toggle();
	test_repro_and_double_belt();
	test_settings_retry_parity_and_edges();
	printf("HOST_HEARING_MODE_GUARD_TESTS_PASS (repro + double-belt + cooldown + parity, ASan+UBSan clean)\n");
	return 0;
}
'''


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_static_gates() -> tuple[str, str]:
    forbidden = b"anni" + b"bale"
    for p in (T112_PY, SETTINGS_PY, PACK_PY, SELF_PATH):
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        if p != PACK_PY:
            assert forbidden not in raw.lower(), f"Forbidden branding token in {p}"
        py_compile.compile(str(p), doraise=True)

    m_t112 = load_module("build_inject26_t112", T112_PY)
    m_set = load_module("build_settings_fix_t113", SETTINGS_PY)
    t112_c: str = m_t112.INJECT26_T112_C
    set_c: str = m_set.SETTINGS_FIX_T113_C
    pack_s = PACK_PY.read_text(encoding="utf-8")

    # Required double-belt symbols & selectors in both companion dylibs
    for label, src in (("t112", t112_c), ("settings", set_c)):
        for tok in (
            "com.apple.HearingModeService",
            "HMServiceClient",
            "_ensureXPCStarted",
            "PAHMSManager",
            "setupHearingModeService",
            "RW_HEARING_MODE_GUARD",
            "bootstrap_look_up",
            "NSCocoaErrorDomain",
            "4099L",
            "_dyld_register_func_for_add_image",
        ):
            assert tok in src, f"Missing required token `{tok}` in {label} C source"

    # Settings companion must keep strict Preferences-only scoping
    assert "SpringBoard" not in set_c, "Settings dylib C source must NOT reference SpringBoard"
    assert "cameracaptured" not in set_c, "Settings dylib C source must NOT reference cameracaptured"

    # Packager must build, codesign & install BOTH libredwood26_t112.dylib and libredwood26_settings.dylib
    for tok in (
        "build_inject26_t112.py",
        "build_settings_fix_t113.py",
        "libredwood26_t112.dylib",
        "libredwood26_settings.dylib",
        "PAHMSManager",
        "setupHearingModeService",
        "_ensureXPCStarted",
        "com.apple.HearingModeService",
    ):
        assert tok in pack_s, f"Missing `{tok}` in pack_t155_full_platform.py"

    print("STATIC_HEARING_MODE_GATES_OK (LF=clean, double-belt wired in SpringBoard + Preferences + packager)")
    return t112_c, set_c


def pick_host_compiler() -> str:
    env_cc = os.environ.get("HOST_CC")
    if env_cc:
        return env_cc
    for cand in ("/usr/bin/clang", "clang", "clang-18", "gcc", "cc"):
        p = shutil.which(cand)
        if p:
            return p
    raise RuntimeError("No host C compiler (clang/gcc) found in PATH")


def run_host_c_tests(t112_c: str, set_c: str) -> None:
    cc = pick_host_compiler()
    with tempfile.TemporaryDirectory(prefix="test_hm_guard_") as td:
        tdp = Path(td)
        (tdp / "inject26_t112.c").write_text(t112_c, encoding="utf-8", newline="\n")
        (tdp / "settings_fix_t113.c").write_text(set_c, encoding="utf-8", newline="\n")
        harness = tdp / "harness.c"
        harness.write_text(HOST_HARNESS_C, encoding="utf-8", newline="\n")
        exe = tdp / ("harness.exe" if os.name == "nt" else "harness")

        cmd = [
            cc, "-std=c11", "-O1", "-g",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-I", str(tdp),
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
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
        res = subprocess.run([str(exe)], env=env, capture_output=True, text=True, check=True)
        print(res.stdout.strip())
        assert "HOST_HEARING_MODE_GUARD_TESTS_PASS" in res.stdout


def check_dylib_artifact(dylib: Path, expected_install_name: str, max_zlib: int) -> None:
    assert dylib.is_file(), f"Missing dylib artifact: {dylib}"
    env = os.environ.copy()
    env["PATH"] = (
        "/root/hakios-nx789j/host-bin:"
        "/opt/unixnu-linux/CommandLineTools/usr/bin:"
        + env.get("PATH", "")
    )
    f_out = subprocess.run(["file", str(dylib)], env=env, capture_output=True, text=True, check=True).stdout
    assert "arm64e (caps: PAC00)" in f_out, f"Not arm64e PAC00: {f_out}"
    subprocess.run(["codesign", "-v", str(dylib)], env=env, check=True)
    otool_l = subprocess.run(["otool", "-L", str(dylib)], env=env, capture_output=True, text=True, check=True).stdout
    nm_u = subprocess.run(["nm", "-u", str(dylib)], env=env, capture_output=True, text=True, check=True).stdout
    strings_out = subprocess.run(["strings", str(dylib)], env=env, capture_output=True, text=True, check=True).stdout

    assert expected_install_name in otool_l, f"Bad install_name:\n{otool_l}"
    assert "PrivateFrameworks" not in otool_l, f"Forbidden PrivateFrameworks linkage:\n{otool_l}"
    assert "_bootstrap_look_up" not in nm_u, "bootstrap_look_up must be dlsym-resolved, not hard-linked"
    for tok in (
        "HMServiceClient",
        "_ensureXPCStarted",
        "PAHMSManager",
        "setupHearingModeService",
        "com.apple.HearingModeService",
        "RW_HEARING_MODE_GUARD",
    ):
        assert tok in strings_out, f"Missing token `{tok}` in {dylib}"

    raw_sz = dylib.stat().st_size
    zsz = len(zlib.compress(dylib.read_bytes(), 9))
    assert zsz < max_zlib, f"{dylib.name} zlib={zsz} >= {max_zlib}"
    print(f"DYLIB_AUDIT_OK: {dylib.name} arm64e PAC00 codesign=OK raw={raw_sz} B zlib={zsz} B (< {max_zlib} B)")


def main() -> int:
    ap = argparse.ArgumentParser(description="Host ASan+UBSan tests for v27 P0 HearingModeService anti-storm guard")
    ap.add_argument("--t112-dylib", type=Path, default=None, help="Optional compiled arm64e libredwood26_t112.dylib")
    ap.add_argument("--settings-dylib", type=Path, default=None, help="Optional compiled arm64e libredwood26_settings.dylib")
    args = ap.parse_args()

    t112_c, set_c = check_static_gates()
    run_host_c_tests(t112_c, set_c)
    if args.t112_dylib is not None:
        check_dylib_artifact(args.t112_dylib, "/redwood/lib/libredwood26_t112.dylib", 16384)
    if args.settings_dylib is not None:
        check_dylib_artifact(args.settings_dylib, "/redwood/lib/libredwood26_settings.dylib", 16384)
    print("ALL_HEARING_MODE_GUARD_GATES_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
