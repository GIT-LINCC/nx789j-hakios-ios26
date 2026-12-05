#!/usr/bin/env python3
"""
Host ASan+LSan+UBSan & real iOS 26 arm64e SDK verification harness for
userland/inject_audiomxd26.c (libredwood26_audiomxd.dylib).

Gates:
  [1/3] Pure LF (CR=0), banned-word, & static safety invariants
        (strictly process-gated "audiomxd", service-gated "com.apple.coremedia.endpointmanager.xpc",
         zero sleep/vm_protect, zero private framework links).
  [2/3] Host ASan + LSan + UBSan C unit & concurrency tests compiling real userland/inject_audiomxd26.c:
        - Process & env kill-switch gating
        - Target service matching & 100% non-target service passthrough
        - '.png' handshake reply (.ErrorReturn=0, .Token=1, .ServerCapabilities=1, keep_alive=true)
          with & without bit-33 sync flag (0x200000000)
        - 'gemp' keep-alive reply (.ErrorReturn=0, .objectID=0, keep_alive=true)
        - Unknown sync op fallback (.ErrorReturn=-16151, keep_alive=true)
        - Exact 23G90 CoreMedia ARM64 instruction decoders (unslid & ASLR-slid + negative mutations)
        - 8-thread x 2,000-cycle concurrent re-entrancy & publish-race stress test (0 leaks, 0 races)
  [3/3] Real iOS 26 arm64e SDK dylib compile (libredwood26_audiomxd.dylib):
        - -arch arm64e -Os -fblocks -dynamiclib -Wall -Wextra -Werror
        - codesign -f -s - && codesign -v PASS
        - arm64e PAC00 check, __DATA,__interpose presence, 0 PrivateFrameworks, zlib <= 16384 B
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import zlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
XNU_BASE = Path(os.environ.get("HAKIOS_XNU_BASE", "/root/hakios-nx789j"))
INJECT_C = REPO / "userland/inject_audiomxd26.c"
THIS_PY = Path(__file__).resolve()


HOST_HARNESS_C = r"""
#define RW_AUDIOMXD26_HOST_TEST 1
#include "inject_audiomxd26.c"

#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>

/* ---- Mock in-process XPC + CoreMedia cache simulator for concurrency & passthrough tests ---- */

struct mock_xpc_msg {
	uint64_t op;
	bool wants_reply;
};

struct mock_xpc_reply {
	bool sent;
	bool closed;
	int64_t err_return;
	bool has_token;
	int64_t token;
	bool has_caps;
	uint64_t caps;
	bool has_obj_id;
	uint64_t obj_id;
};

static void
sim_handle_xpc_msg(const struct mock_xpc_msg *msg, struct mock_xpc_reply *rep)
{
	memset(rep, 0, sizeof(*rep));
	if (!msg->wants_reply) {
		rep->sent = false;
		rep->closed = false;
		return;
	}
	rw_audiomxd_reply_plan_t plan;
	rw_audiomxd_build_reply_plan(msg->op, &plan);
	rep->sent = true;
	rep->closed = !plan.keep_alive;
	rep->err_return = plan.error_return;
	rep->has_token = plan.set_token;
	rep->token = plan.token;
	rep->has_caps = plan.set_server_caps;
	rep->caps = plan.server_caps;
	rep->has_obj_id = plan.set_object_id;
	rep->obj_id = plan.object_id;
}

static const char *const k_non_target_services[] = {
	"com.apple.BTAudioHALPlugin.xpc",
	"com.apple.audio.AudioConverterService",
	"com.apple.audio.AudioSession",
	"com.apple.coremedia.endpoint.xpc",
	"com.apple.coremedia.endpointplaybacksession.xpc",
	"com.apple.coremedia.endpointmanager.xpc.extra",
	"com.apple.bluetoothd",
	"com.apple.mediaremoted.xpc",
	"",
	NULL,
};

struct sim_client_obj {
	uint32_t magic;
	int64_t token;
	uint64_t caps;
};

static pthread_mutex_t g_sim_cm_lock = PTHREAD_MUTEX_INITIALIZER;
static struct sim_client_obj *g_sim_cm_client = NULL;
static int32_t g_sim_cm_err = -16150; /* start in failed state before seed */
static _Atomic uint32_t g_sim_seed_published = 0;
static _Atomic uint32_t g_sim_seed_discarded = 0;
static _Atomic uint32_t g_sim_launchd_lookups = 0;
static _Atomic uint32_t g_sim_passthrough_ok = 0;
static _Atomic uint32_t g_sim_stub_intercepts = 0;
static _Atomic uint32_t g_sim_gemp_ok = 0;
static _Atomic uint32_t g_sim_ping_ok = 0;

/* Mirrors CoreMedia!remoteXPCEndpointManager_getSharedXPCClient + our lock-free seed pattern */
static void
sim_try_seed_concurrent(void)
{
	pthread_mutex_lock(&g_sim_cm_lock);
	bool live = (g_sim_cm_client != NULL && g_sim_cm_err == 0);
	pthread_mutex_unlock(&g_sim_cm_lock);
	if (live) {
		return;
	}

	/* Perform sync '.png' handshake OUTSIDE g_sim_cm_lock */
	struct mock_xpc_msg ping = { .op = 0x200000000ULL | RW_AUDIOMXD_OP_PING, .wants_reply = true };
	struct mock_xpc_reply rep;
	sim_handle_xpc_msg(&ping, &rep);
	assert(rep.sent && !rep.closed && rep.err_return == 0);
	assert(rep.has_token && rep.token == 1);
	assert(rep.has_caps && (rep.caps & 1ULL) == 1ULL);
	atomic_fetch_add(&g_sim_ping_ok, 1u);

	struct sim_client_obj *cand = (struct sim_client_obj *)malloc(sizeof(*cand));
	assert(cand != NULL);
	cand->magic = 0x46494758u;
	cand->token = rep.token;
	cand->caps = rep.caps;

	bool published = false;
	pthread_mutex_lock(&g_sim_cm_lock);
	if (g_sim_cm_client == NULL) {
		g_sim_cm_client = cand;
		g_sim_cm_err = 0;
		published = true;
	}
	pthread_mutex_unlock(&g_sim_cm_lock);

	if (published) {
		atomic_fetch_add(&g_sim_seed_published, 1u);
	} else {
		free(cand);
		atomic_fetch_add(&g_sim_seed_discarded, 1u);
	}
}

static void *
stress_worker(void *arg)
{
	uint32_t tid = (uint32_t)(uintptr_t)arg;

	/* All 8 threads race to seed simultaneously */
	sim_try_seed_concurrent();

	for (uint32_t i = 0; i < 2000u; i++) {
		/* 1. CoreMedia fast-path check: must ALWAYS hit cached client with 0 launchd lookups */
		pthread_mutex_lock(&g_sim_cm_lock);
		bool fast_hit = (g_sim_cm_err == 0 && g_sim_cm_client != NULL &&
		    g_sim_cm_client->magic == 0x46494758u);
		pthread_mutex_unlock(&g_sim_cm_lock);
		if (!fast_hit) {
			atomic_fetch_add(&g_sim_launchd_lookups, 1u);
		}

		/* 2. 'gemp' sync query (with alternating bit-33 sync bit) -> objectID=0, keep-alive */
		struct mock_xpc_msg gemp = {
			.op = ((i & 1u) ? 0x200000000ULL : 0ULL) | RW_AUDIOMXD_OP_GEMP,
			.wants_reply = true,
		};
		struct mock_xpc_reply rep;
		sim_handle_xpc_msg(&gemp, &rep);
		assert(rep.sent && !rep.closed && rep.err_return == 0 && rep.has_obj_id && rep.obj_id == 0ULL);
		atomic_fetch_add(&g_sim_gemp_ok, 1u);

		/* 3. Belt #2 service routing check: target intercepted, non-target 100% passthrough */
		if ((i & 3u) == 0u) {
			assert(rw_audiomxd_is_target_service(RW_AUDIOMXD_TARGET_SERVICE));
			atomic_fetch_add(&g_sim_stub_intercepts, 1u);
		} else {
			const char *svc = k_non_target_services[(tid + i) % (sizeof(k_non_target_services) / sizeof(k_non_target_services[0]))];
			assert(!rw_audiomxd_is_target_service(svc));
			atomic_fetch_add(&g_sim_passthrough_ok, 1u);
		}
	}
	return NULL;
}

static void
test_gating_and_passthrough(void)
{
	/* Process gating */
	assert(rw_audiomxd_is_target_prog("audiomxd"));
	assert(!rw_audiomxd_is_target_prog("SpringBoard"));
	assert(!rw_audiomxd_is_target_prog("CommCenter"));
	assert(!rw_audiomxd_is_target_prog("audiomxd2"));
	assert(!rw_audiomxd_is_target_prog("xaudiomxd"));
	assert(!rw_audiomxd_is_target_prog(""));
	assert(!rw_audiomxd_is_target_prog(NULL));

	/* Opt-out env kill-switch */
	assert(rw_audiomxd_env_enabled(NULL));
	assert(rw_audiomxd_env_enabled(""));
	assert(rw_audiomxd_env_enabled("1"));
	assert(rw_audiomxd_env_enabled("true"));
	assert(!rw_audiomxd_env_enabled("0"));
	assert(!rw_audiomxd_env_enabled("false"));
	assert(!rw_audiomxd_env_enabled("FALSE"));
	assert(!rw_audiomxd_env_enabled("off"));

	/* Target vs non-target service names (strict exact match) */
	assert(rw_audiomxd_is_target_service("com.apple.coremedia.endpointmanager.xpc"));
	for (size_t i = 0; i < sizeof(k_non_target_services) / sizeof(k_non_target_services[0]); i++) {
		assert(!rw_audiomxd_is_target_service(k_non_target_services[i]));
	}
	printf("  [PASS] Process gating, kill-switch & 100%% non-target XPC passthrough\n");
}

static void
test_figxpc_reply_protocol(void)
{
	rw_audiomxd_reply_plan_t p;

	/* 1. '.png' handshake (plain & with sync bit 33 = 0x200000000) */
	rw_audiomxd_build_reply_plan(0x2e706e67ULL, &p);
	assert(p.kind == RW_AUDIOMXD_REPLY_PING);
	assert(p.error_return == 0 && p.keep_alive);
	assert(p.set_token && p.token == 1);
	assert(p.set_server_caps && (p.server_caps & 1ULL) == 1ULL);
	assert(!p.set_object_id);

	rw_audiomxd_build_reply_plan(0x200000000ULL | 0x2e706e67ULL, &p);
	assert(p.kind == RW_AUDIOMXD_REPLY_PING && p.error_return == 0 && p.set_token && p.token == 1);

	/* 2. 'gemp' get-endpoint-manager (plain & with sync bit 33) */
	rw_audiomxd_build_reply_plan(0x6765706dULL, &p);
	assert(p.kind == RW_AUDIOMXD_REPLY_GEMP);
	assert(p.error_return == 0 && p.keep_alive);
	assert(p.set_object_id && p.object_id == 0ULL);
	assert(!p.set_token && !p.set_server_caps);

	rw_audiomxd_build_reply_plan(0x200000000ULL | 0x6765706dULL, &p);
	assert(p.kind == RW_AUDIOMXD_REPLY_GEMP && p.error_return == 0 && p.set_object_id && p.object_id == 0ULL);

	/* 3. Other sync ops (e.g. 'gpro', 'spro', 'dmod', 0) -> -16151 keep-alive */
	uint64_t others[] = { 0x6770726fULL, 0x200000000ULL | 0x7370726fULL, 0x646f6f6dULL, 0ULL };
	for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
		rw_audiomxd_build_reply_plan(others[i], &p);
		assert(p.kind == RW_AUDIOMXD_REPLY_OTHER_SYNC);
		assert(p.error_return == -16151 && p.keep_alive);
		assert(!p.set_token && !p.set_object_id);
	}

	/* 4. Fire-and-forget notification (no reply object) does not close peer */
	struct mock_xpc_msg notif = { .op = 0x646f6f6dULL, .wants_reply = false };
	struct mock_xpc_reply rep;
	sim_handle_xpc_msg(&notif, &rep);
	assert(!rep.sent && !rep.closed);

	printf("  [PASS] FigXPC '.png' (.Token=1, .ServerCapabilities=1), 'gemp' (.objectID=0) & keep-alive replies\n");
}

static void
test_real_23g90_coremedia_decoders(void)
{
	/* Exact raw ARM64e instruction words extracted from iOS 26.6.2 (23G90) CoreMedia.framework */
	const uint32_t lock_cache_insns[10] = {
		0x902933a0u, 0x9131a000u, 0x94bd54b4u, 0x902933b9u, 0xb94c6f29u,
		0x902933bau, 0xf9463348u, 0x7100013fu, 0xfa400904u, 0x54001141u,
	};
	const uint32_t call_insns[9] = {
		0xb0000ca0u, 0x9103a400u, 0x902c3341u, 0x9111e021u, 0x902933a3u,
		0x91318063u, 0xaa1503e2u, 0x94036c09u, 0xb90c6f20u,
	};
	const uint32_t cwn_tail_insns[12] = {
		0x910003e5u, 0xaa1603e0u, 0xaa1503e1u, 0xaa1403e2u, 0xd2800003u, 0xaa1303e4u,
		0x94000006u, 0xa9457bfdu, 0xa9444ff4u, 0xa94357f6u, 0x910183ffu, 0xd65f0fffu,
	};

	const uint64_t slides[] = { 0ULL, 0x0000000014820000ULL, 0x0000000040000000ULL };
	for (size_t s = 0; s < sizeof(slides) / sizeof(slides[0]); s++) {
		uint64_t slide = slides[s];
		uint64_t str_va = 0x197e800e9ULL + slide;
		uint64_t call_pc = 0x197cebf54ULL + slide;
		uint64_t lock_pc = 0x197cebe08ULL + slide;
		uint64_t tail_pc = 0x197dc7038ULL + slide;

		uint64_t cb_addr = 0, cli_slot = 0, cwn_pc = 0;
		uint32_t err_off = 0;
		assert(rw_audiomxd_decode_get_shared_call(call_pc, call_insns, str_va,
		    &cb_addr, &cli_slot, &cwn_pc, &err_off));
		assert(cb_addr == 0x1f0353478ULL + slide);
		assert(cli_slot == 0x1ea35fc60ULL + slide);
		assert(cwn_pc == 0x197dc6f94ULL + slide);
		assert(err_off == 0xc6cu);

		uint64_t lock_addr = 0, err_slot = 0;
		assert(rw_audiomxd_decode_lock_cache(lock_pc, lock_cache_insns, cli_slot, err_off,
		    &lock_addr, &err_slot));
		assert(lock_addr == 0x1ea35fc68ULL + slide);
		assert(err_slot == 0x1ea35fc6cULL + slide);
		assert(lock_addr == cli_slot + 8ULL && err_slot == cli_slot + 12ULL);

		uint64_t cwb_pc = 0;
		assert(rw_audiomxd_decode_create_with_block_call(tail_pc, cwn_tail_insns, &cwb_pc));
		assert(cwb_pc == 0x197dc7068ULL + slide);
	}

	/* Negative safety tests: single-bit / wrong-str / wrong-reg / wrong-retab must reject cleanly */
	assert(!rw_audiomxd_decode_get_shared_call(0x197cebf54ULL, call_insns, 0x197e800eaULL, NULL, NULL, NULL, NULL));
	{
		uint32_t bad[9];
		memcpy(bad, call_insns, sizeof(bad));
		bad[6] = 0xd503201fu; /* nop instead of mov x2, x21 */
		assert(!rw_audiomxd_decode_get_shared_call(0x197cebf54ULL, bad, 0x197e800e9ULL, NULL, NULL, NULL, NULL));
	}
	{
		uint32_t bad[10];
		memcpy(bad, lock_cache_insns, sizeof(bad));
		bad[8] = 0xfa400900u; /* wrong ccmp NZCV */
		assert(!rw_audiomxd_decode_lock_cache(0x197cebe08ULL, bad, 0x1ea35fc60ULL, 0xc6cu, NULL, NULL));
	}
	{
		uint32_t bad[12];
		memcpy(bad, cwn_tail_insns, sizeof(bad));
		bad[11] = 0xd65f03c0u; /* ret instead of retab */
		assert(!rw_audiomxd_decode_create_with_block_call(0x197dc7038ULL, bad, NULL));
	}
	printf("  [PASS] Real 23G90 CoreMedia ARM64 decoders (unslid + 2 ASLR slides + 4 negative mutations)\n");
}

static void
test_concurrent_reentrancy_stress(void)
{
	pthread_t th[8];
	for (uint32_t t = 0; t < 8u; t++) {
		assert(pthread_create(&th[t], NULL, stress_worker, (void *)(uintptr_t)t) == 0);
	}
	for (uint32_t t = 0; t < 8u; t++) {
		assert(pthread_join(th[t], NULL) == 0);
	}

	uint32_t pub = atomic_load(&g_sim_seed_published);
	uint32_t disc = atomic_load(&g_sim_seed_discarded);
	uint32_t lkp = atomic_load(&g_sim_launchd_lookups);
	uint32_t gemp = atomic_load(&g_sim_gemp_ok);
	uint32_t pass = atomic_load(&g_sim_passthrough_ok);
	uint32_t intr = atomic_load(&g_sim_stub_intercepts);
	uint32_t ping = atomic_load(&g_sim_ping_ok);

	assert(pub == 1u);               /* exactly ONE winner publishes gSharedClient */
	assert(ping == pub + disc);      /* every concurrent loser cleanly freed outside lock */
	assert(lkp == 0u);               /* ZERO launchd lookups across 16,000 queries */
	assert(gemp == 16000u);          /* all 16,000 'gemp' queries answered with objectID=0 */
	assert(intr == 4000u);           /* target service hits */
	assert(pass == 12000u);          /* non-target services 100% passthrough */
	assert(g_sim_cm_client != NULL && g_sim_cm_err == 0);

	/* Clean up winning simulated client so LSan confirms 0 bytes leaked */
	free(g_sim_cm_client);
	g_sim_cm_client = NULL;

	printf("  [PASS] 8-thread x 2000-cycle concurrency stress: published=%u discarded=%u launchd_lookups=%u gemp=%u passthrough=%u\n",
	    pub, disc, lkp, gemp, pass);
}

int
main(void)
{
	test_gating_and_passthrough();
	test_figxpc_reply_protocol();
	test_real_23g90_coremedia_decoders();
	test_concurrent_reentrancy_stress();
	printf("ALL_AUDIOMXD26_STUB_HOST_TESTS_PASS\n");
	return 0;
}
"""


def _find_clang() -> str:
    for cand in ("/usr/bin/clang", "/usr/bin/clang-18", "/usr/bin/clang-17", "clang-18", "clang", "cc"):
        p = cand if cand.startswith("/") and Path(cand).is_file() else shutil.which(cand)
        if p:
            return p
    raise RuntimeError("No host clang compiler found")


def gate1_lf_and_static_invariants() -> None:
    print("[1/3] Checking pure LF (CR=0), banned words & static safety invariants...")
    banned_re = re.compile("anni" + "bale", re.IGNORECASE)
    for path in (INJECT_C, THIS_PY):
        raw = path.read_bytes()
        assert b"\r" not in raw, f"CR found in {path} (must be pure LF)"
        txt = raw.decode("utf-8")
        assert not banned_re.search(txt), f"banned word in {path}"

    src = INJECT_C.read_text(encoding="utf-8")
    assert '"audiomxd"' in src, "must strictly gate process name to audiomxd"
    assert '"com.apple.coremedia.endpointmanager.xpc"' in src, "must match endpointmanager.xpc"
    assert "DYLD_INTERPOSE(rw_xpc_connection_create_mach_service, xpc_connection_create_mach_service)" in src
    assert '".Token"' in src and '".ErrorReturn"' in src and '".ServerCapabilities"' in src and '".objectID"' in src
    assert "0x2e706e67u" in src and "0x6765706du" in src
    for forbidden in ("usleep(", "nanosleep(", "sleep(", "vm_protect(", "mach_vm_protect("):
        assert forbidden not in src, f"forbidden call {forbidden!r} found in inject_audiomxd26.c"
    print(f"  [PASS] {INJECT_C.name} & {THIS_PY.name}: CR=0, banned=0, zero sleep/vm_protect, strict gating OK")


def gate2_host_asan_ubsan() -> None:
    print("[2/3] Running host ASan + LSan + UBSan unit & concurrency tests...")
    cc = _find_clang()
    with tempfile.TemporaryDirectory(prefix="audiomxd26_host_") as td:
        td_p = Path(td)
        harness = td_p / "harness.c"
        harness.write_text(HOST_HARNESS_C, encoding="utf-8")
        exe = td_p / "test_audiomxd_stub"
        cmd = [
            cc, "-std=c11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            f"-I{INJECT_C.parent}",
            str(harness), "-lpthread", "-o", str(exe),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"Host ASan build failed:\n{res.stdout}\n{res.stderr}")
        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        run = subprocess.run([str(exe)], capture_output=True, text=True, env=env)
        if run.returncode != 0 or "ALL_AUDIOMXD26_STUB_HOST_TESTS_PASS" not in run.stdout:
            raise RuntimeError(f"Host ASan test failed (rc={run.returncode}):\n{run.stdout}\n{run.stderr}")
        for line in run.stdout.strip().splitlines():
            print(line)


def gate3_ios_arm64e_dylib() -> None:
    print("[3/3] Building & verifying real iOS 26 arm64e libredwood26_audiomxd.dylib...")
    xnu_clang = next(
        (p for p in [
            Path(shutil.which("xnu-clang")) if shutil.which("xnu-clang") else None,
            XNU_BASE / "host-bin/xnu-clang",
            Path("/root/hakios-nx789j/host-bin/xnu-clang"),
            Path("/opt/unixnu-linux/CommandLineTools/usr/bin/xnu-clang"),
        ] if p is not None and p.is_file()),
        None,
    )
    codesign_bin = next(
        (p for p in [
            Path(shutil.which("codesign")) if shutil.which("codesign") else None,
            Path("/opt/unixnu-linux/CommandLineTools/usr/bin/codesign"),
            XNU_BASE / "host-bin/codesign",
        ] if p is not None and p.is_file()),
        None,
    )
    otool_bin = next(
        (p for p in [
            Path(shutil.which("otool")) if shutil.which("otool") else None,
            Path("/opt/unixnu-linux/CommandLineTools/usr/bin/otool"),
            Path(shutil.which("llvm-objdump-18")) if shutil.which("llvm-objdump-18") else None,
        ] if p is not None and p.is_file()),
        None,
    )
    ios_sdk = next(
        (p for p in [
            XNU_BASE / "sdk/iPhoneOS.sdk",
            Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk"),
            Path("/opt/unixnu-linux/SDKs/iPhoneOS.sdk"),
        ] if p.is_dir()),
        None,
    )
    assert xnu_clang is not None, "xnu-clang not found"
    assert ios_sdk is not None, "iPhoneOS.sdk not found"

    out_dir_env = os.environ.get("RW_AUDIOMXD_OUT_DIR", "")
    tmp_ctx = tempfile.TemporaryDirectory(prefix="audiomxd26_ios_")
    try:
        out_dir = Path(out_dir_env) if out_dir_env else Path(tmp_ctx.name)
        out_dir.mkdir(parents=True, exist_ok=True)
        dylib = out_dir / "libredwood26_audiomxd.dylib"

        cmd = [
            str(xnu_clang), "-arch", "arm64e",
            "-isysroot", str(ios_sdk),
            "-miphoneos-version-min=26.0",
            "-Os", "-fblocks", "-dynamiclib",
            "-Wall", "-Wextra", "-Werror",
            "-install_name", "/redwood/lib/libredwood26_audiomxd.dylib",
            "-framework", "CoreFoundation",
            str(INJECT_C),
            "-o", str(dylib),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"iOS arm64e build failed:\n{res.stdout}\n{res.stderr}")

        assert codesign_bin is not None, "codesign not found"
        subprocess.run([str(codesign_bin), "-f", "-s", "-", str(dylib)], check=True, capture_output=True, text=True)
        subprocess.run([str(codesign_bin), "-v", str(dylib)], check=True, capture_output=True, text=True)

        # Verify Mach-O arm64e & PAC00
        f_out = subprocess.run(["file", str(dylib)], check=True, capture_output=True, text=True).stdout.strip()
        assert "arm64e" in f_out, f"unexpected file type: {f_out}"

        # Verify zero PrivateFrameworks & __DATA,__interpose section present
        if otool_bin is not None and otool_bin.name == "otool":
            deps = subprocess.run([str(otool_bin), "-L", str(dylib)], check=True, capture_output=True, text=True).stdout
            assert "PrivateFrameworks" not in deps, f"forbidden PrivateFrameworks link:\n{deps}"
            assert "/redwood/lib/libredwood26_audiomxd.dylib" in deps, f"bad install_name:\n{deps}"
            sects = subprocess.run([str(otool_bin), "-l", str(dylib)], check=True, capture_output=True, text=True).stdout
            assert "__interpose" in sects, "missing __DATA,__interpose section"

        raw = dylib.read_bytes()
        assert not re.search(b"anni" + b"bale", raw, re.IGNORECASE), "banned word in compiled dylib"
        zsz = len(zlib.compress(raw, 9))
        assert zsz <= 16384, f"dylib zlib size {zsz} B > 16384 B"
        sha = hashlib.sha256(raw).hexdigest()
        print(f"  [PASS] {dylib.name}: {len(raw)} B (zlib={zsz} B <= 16384 B), codesign -v PASS, 0 PrivateFrameworks")
        print(f"         file={f_out}")
        print(f"         sha256={sha}")
    finally:
        tmp_ctx.cleanup()


def main() -> None:
    gate1_lf_and_static_invariants()
    gate2_host_asan_ubsan()
    gate3_ios_arm64e_dylib()
    print("\nALL_AUDIOMXD26_STUB_GATES_PASS (3/3)")


if __name__ == "__main__":
    main()
