#!/usr/bin/env python3
"""Host ASan+strict-UBSan+TSan+Fuzz & arm64e PAC00 audit for Wave 22:
LaunchDaemon-plist-only zero-IPC daemon presence gates across inject_store26.m,
inject_poster26.c, and build_inject26_t112.py (fixing the live v58-wave24 bug where
stock APFS binaries /usr/sbin/fairplayd* & /usr/libexec/{duetexpertd,audioaccessoryd,
cloudpaird} made disk gates return true), plus C-level libxpc FairPlay IPC interception
(bootstrap_look_up / bootstrap_look_up2 / xpc_connection_create_mach_service) with
safe anonymous-endpoint client synthesis and expanded fp_guard_only daemon coverage.

Gates:
  1. Static pure-LF, zero-branding, zero raw opendir(), plist-only presence gates,
     RTLD_LOCAL dlopen, atomic orig_* acquire loads, ARC init-family ABI, and safe
     anonymous client XPC endpoint synthesis invariants.
  2. Dual-compiler (clang + gcc) ASan + strict-UBSan unit tests + mock C-IPC lifecycle
     & fault-injection leak audit + 50,000-iteration fuzz + quantitative v58-wave24
     cold-boot failed-lookup reduction proofs.
  3. Dual-compiler (clang + gcc) 8-thread TSan concurrency stress (0 data races).
  4. Real arm64e (caps: PAC00) cross-compilation & codesign/otool/nm/strings/zlib audit
     of all 6 companion dylibs (t112, poster, store, chrono, fp, ne) when --require-cross
     is passed or xnu-clang is present.
"""
import argparse
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
T112_PY = REPO_ROOT / "scripts/userland/build_inject26_t112.py"
STORE_M = REPO_ROOT / "userland/inject_store26.m"
POSTER_C = REPO_ROOT / "userland/inject_poster26.c"
CHRONO_C = REPO_ROOT / "userland/inject_chrono26.c"
FP_C = REPO_ROOT / "userland/inject_fp26.c"
NE_C = REPO_ROOT / "userland/inject_ne26.c"
SELF_PATH = Path(__file__).resolve()

IOS_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
CROSS_PATH = (
    "/root/hakios-nx789j/host-bin:"
    "/opt/unixnu-linux/CommandLineTools/usr/bin:"
    + os.environ.get("PATH", "")
)


def load_t112_source() -> str:
    spec = importlib.util.spec_from_file_location("build_inject26_t112", T112_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.INJECT26_T112_C


def extract_between(text: str, start_marker: str, end_marker: str) -> str:
    i0 = text.find(start_marker)
    assert i0 >= 0, f"Missing start marker: {start_marker}"
    i1 = text.find(end_marker, i0)
    assert i1 > i0, f"Missing end marker: {end_marker}"
    return text[i0:i1]


def extract_c_function(text: str, func_name: str) -> str:
    m = re.search(rf"\b{re.escape(func_name)}\s*\([^)]*\)\s*\{{", text)
    assert m is not None, f"Missing function definition: {func_name}"
    start = m.start()
    depth = 0
    for idx in range(m.end() - 1, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : idx + 1]
    raise AssertionError(f"Unclosed brace for function: {func_name}")


def gate1_static_audit(t112_c: str) -> None:
    print("[1/4] Static pure-LF, plist-only gate, C-IPC atomic/RTLD_LOCAL/ARC audit...")
    forbidden = b"anni" + b"bale"
    for p in (T112_PY, STORE_M, POSTER_C, CHRONO_C, SELF_PATH):
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden branding token in {p}"
    assert forbidden.decode("ascii") not in t112_c.lower()

    mtxt = STORE_M.read_text(encoding="utf-8")
    ptxt = POSTER_C.read_text(encoding="utf-8")

    # Zero raw opendir() across all touched sources
    for label, txt in (
        ("build_inject26_t112.py", t112_c),
        ("inject_store26.m", mtxt),
        ("inject_poster26.c", ptxt),
    ):
        hits = re.findall(r"(?<![A-Za-z0-9_])opendir\s*\(", txt)
        assert not hits, f"Raw opendir( found in {label}: {hits}"

    # 1A. LaunchDaemon-plist-only disk presence checks (strip C comments so only active code/strings are checked)
    def strip_c_comments(code: str) -> str:
        code = re.sub(r"/\*.*?\*/", "", code, flags=re.DOTALL)
        return re.sub(r"//[^\n]*", "", code)

    fp_fn = strip_c_comments(extract_c_function(mtxt, "rw_fp_daemon_files_present"))
    assert "/System/Library/LaunchDaemons/com.apple.fairplayd.H2.plist" in fp_fn
    assert "/System/Library/LaunchDaemons/com.apple.fairplayd.plist" in fp_fn
    for bad in ("/usr/sbin/fairplayd.H2", "/usr/sbin/fairplayd", "/usr/libexec/fairplayd"):
        assert bad not in fp_fn, f"Stock APFS binary path {bad} must not appear in rw_fp_daemon_files_present"

    poster_fn = strip_c_comments(extract_c_function(ptxt, "rw_poster_face_daemon_files_present"))
    assert "/System/Library/LaunchDaemons/com.apple.duetexpertd.plist" in poster_fn
    assert "/System/Library/LaunchDaemons/com.apple.proactive.FaceSuggestions.plist" in poster_fn
    assert "/usr/libexec/duetexpertd" not in poster_fn, (
        "Stock APFS binary path /usr/libexec/duetexpertd must not appear in rw_poster_face_daemon_files_present"
    )

    hm_fn = strip_c_comments(extract_c_function(t112_c, "rw_hm_daemon_files_present"))
    assert "/System/Library/LaunchDaemons/com.apple.audioaccessoryd.plist" in hm_fn
    assert "/System/Library/LaunchDaemons/com.apple.cloudpaird.plist" in hm_fn
    for bad in ("/usr/libexec/audioaccessoryd", "/usr/libexec/cloudpaird"):
        assert bad not in hm_fn, f"Stock APFS binary path {bad} must not appear in rw_hm_daemon_files_present"

    # 1B. Wave 22 inject_store26.m C-IPC & fp_guard_only invariants
    for tok in (
        "RW_FP_BOOTSTRAP_UNKNOWN_SERVICE",
        "rw_proc_is_fp_guard_only",
        "rw_store_proc_wants_fp_guard_w22",
        "rw_store_should_install_fp_ipc_hooks",
        "rw_store_should_short_circuit_bootstrap",
        "rw_store_image_wants_rehook_w22",
        "rw_store_should_register_late_hooks_w22",
        "rw_resolve_mshook",
        "install_fp_ipc_hooks",
        "hook_fp_bootstrap_look_up",
        "hook_fp_bootstrap_look_up2",
        "hook_fp_xpc_create_mach",
        "amsondevicestoraged",
        "adprivacyd",
        "promotedcontentd",
        "absd",
        "xpc_endpoint_create",
        "xpc_connection_create_from_endpoint",
        "xpc_connection_set_target_queue",
        "xpc_connection_set_event_handler",
        "xpc_connection_cancel",
        "xpc_connection_resume",
        "xpc_release",
    ):
        assert tok in mtxt, f"Missing expected Wave 22 token in inject_store26.m: {tok}"

    # All dlopen() calls in active inject_store26.m code must carry RTLD_LOCAL
    mtxt_nc = strip_c_comments(mtxt)
    dl_calls = list(re.finditer(r"(?<![A-Za-z0-9_])dlopen\s*\([^;)]+\)", mtxt_nc))
    assert len(dl_calls) >= 2, f"Expected >=2 dlopen calls, got {len(dl_calls)}"
    for dm in dl_calls:
        assert "RTLD_LOCAL" in dm.group(0), f"dlopen without RTLD_LOCAL: {dm.group(0)}"

    # Atomic acquire loads for all 3 C-IPC orig_* function pointers (never direct calls)
    for orig_sym in (
        "orig_fp_bootstrap_look_up",
        "orig_fp_bootstrap_look_up2",
        "orig_fp_xpc_create_mach",
    ):
        assert f"__atomic_load_n(&{orig_sym}, __ATOMIC_ACQUIRE)" in mtxt, (
            f"Missing atomic acquire load for {orig_sym}"
        )
        assert re.search(rf"\b{orig_sym}\s*\(", mtxt) is None, (
            f"Direct non-atomic call to {orig_sym}( found in inject_store26.m"
        )

    # install_fp_ipc_hooks() must be invoked in passd, fp_guard_only, and store-proc init paths
    init_fn = extract_c_function(mtxt, "redwood_store26_init")
    assert init_fn.count("install_fp_ipc_hooks();") == 3, (
        f"Expected 3 install_fp_ipc_hooks() calls in redwood_store26_init (passd/fp_guard_only/store), "
        f"got {init_fn.count('install_fp_ipc_hooks();')}"
    )

    # Exhaustive ARC init-family & balanced CFRelease check
    init_hooks = []
    for m in re.finditer(
        r'rw_hook_method\s*\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*(true|false)\s*,\s*\(IMP\)(\w+)',
        mtxt,
    ):
        cls, sel, _is_cls, imp = m.groups()
        if re.match(r"^_*(init|new|alloc|copy|mutableCopy)($|[A-Z:])", sel):
            init_hooks.append((cls, sel, imp))
    assert len(init_hooks) >= 5
    for cls, sel, imp in init_hooks:
        sig_pat = re.compile(
            r"__attribute__\(\(ns_returns_retained\)\)\s*static\s+id\s+"
            + re.escape(imp)
            + r"\s*\(\s*__attribute__\(\(ns_consumed\)\)\s+id\s+self",
            re.MULTILINE,
        )
        assert sig_pat.search(mtxt), f"ARC ABI violation: {cls} -{sel} -> {imp}"
    assert mtxt.count("CFDictionaryCreateMutableCopy") == mtxt.count("CFRelease(")
    print(f"  PASS: static invariants OK (3 plist-only gates, 3 atomic C-IPC hooks, {len(init_hooks)} ARC-safe init hooks)")


def build_pure_headers(tdp: Path, t112_c: str) -> None:
    (tdp / "t112_pure.h").write_text(t112_c, encoding="utf-8", newline="\n")
    store_pure = extract_between(
        STORE_M.read_text(encoding="utf-8"),
        "/* BEGIN RW_V54_AUTH_LOGIC */",
        "/* END RW_V54_AUTH_LOGIC */",
    )
    (tdp / "store_pure.h").write_text(store_pure + "\n", encoding="utf-8", newline="\n")
    (tdp / "poster_pure.h").write_text(POSTER_C.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")


ASAN_HARNESS_C = r'''
#define RW_T112_HOST_TEST 1
#define RW_POSTER_HOST_TEST 1
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "t112_pure.h"
#include "store_pure.h"
#include "poster_pure.h"

static uint64_t g_rng = 0x20261208cafe0022ULL;
static uint64_t xorshift64(void) {
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return x;
}

/* Mock XPC refcounted objects enforcing 23G90 __xpc_connection_dispose invariants
 * (state==cancelled AND suspend_count==0 before listener dispose, fresh client returned). */
typedef struct {
    int kind; /* 1=listener, 2=endpoint, 3=client */
    int refcnt;
    int suspend_count;
    int has_event_handler;
    int cancelled;
    void *targetq;
} mock_xpc_obj_t;

static int g_mock_live_objs = 0;
static int g_mock_orig_bs1_calls = 0;
static int g_mock_orig_bs2_calls = 0;
static int g_mock_orig_xpc_calls = 0;
static int g_mock_fail_mode = 0; /* 0=none, 1=listener NULL, 2=ep NULL, 3=client NULL */

static void *mock_xpc_create(const char *name, void *targetq) {
    assert(name == NULL);
    if (g_mock_fail_mode == 1) return NULL;
    mock_xpc_obj_t *o = (mock_xpc_obj_t *)calloc(1, sizeof(*o));
    assert(o != NULL);
    o->kind = 1; /* listener */
    o->refcnt = 1;
    o->suspend_count = 1;
    o->targetq = targetq;
    g_mock_live_objs++;
    return o;
}

static void *mock_xpc_ep_create(void *listener) {
    mock_xpc_obj_t *l = (mock_xpc_obj_t *)listener;
    assert(l != NULL && l->kind == 1 && l->refcnt > 0 && l->cancelled == 0);
    if (g_mock_fail_mode == 2) return NULL;
    mock_xpc_obj_t *e = (mock_xpc_obj_t *)calloc(1, sizeof(*e));
    assert(e != NULL);
    e->kind = 2; /* endpoint */
    e->refcnt = 1;
    g_mock_live_objs++;
    return e;
}

static void *mock_xpc_create_from_ep(void *ep) {
    mock_xpc_obj_t *e = (mock_xpc_obj_t *)ep;
    assert(e != NULL && e->kind == 2 && e->refcnt > 0);
    if (g_mock_fail_mode == 3) return NULL;
    mock_xpc_obj_t *c = (mock_xpc_obj_t *)calloc(1, sizeof(*c));
    assert(c != NULL);
    c->kind = 3; /* client */
    c->refcnt = 1;
    c->suspend_count = 1;
    g_mock_live_objs++;
    return c;
}

static void mock_xpc_set_tq(void *conn, void *targetq) {
    mock_xpc_obj_t *c = (mock_xpc_obj_t *)conn;
    assert(c != NULL && c->kind == 3 && c->refcnt > 0);
    c->targetq = targetq;
}

static void mock_xpc_set_ev(void *conn, void *handler) {
    mock_xpc_obj_t *o = (mock_xpc_obj_t *)conn;
    assert(o != NULL && (o->kind == 1 || o->kind == 3) && o->refcnt > 0 && handler != NULL);
    o->has_event_handler = 1;
}

static void mock_xpc_cancel(void *obj) {
    mock_xpc_obj_t *o = (mock_xpc_obj_t *)obj;
    assert(o != NULL && (o->kind == 1 || o->kind == 3) && o->refcnt > 0);
    o->cancelled = 1;
}

static void mock_xpc_resume(void *obj) {
    mock_xpc_obj_t *o = (mock_xpc_obj_t *)obj;
    assert(o != NULL && (o->kind == 1 || o->kind == 3) && o->refcnt > 0);
    assert(o->has_event_handler == 1);
    assert(o->suspend_count > 0);
    o->suspend_count--;
}

static void mock_xpc_release(void *obj) {
    mock_xpc_obj_t *o = (mock_xpc_obj_t *)obj;
    assert(o != NULL && o->refcnt > 0);
    /* Mirror 23G90 __xpc_connection_dispose (0x197f88eec): state==cancelled && suspend_count==0 */
    if (o->kind == 1) {
        assert(o->cancelled == 1 && o->suspend_count == 0 && o->has_event_handler == 1);
    }
    o->refcnt--;
    if (o->refcnt == 0) {
        g_mock_live_objs--;
        free(o);
    }
}

static int mock_orig_bs1(uint32_t bp, const char *svc, uint32_t *sp) {
    (void)bp; (void)svc;
    g_mock_orig_bs1_calls++;
    if (sp != NULL) *sp = 0x1234u;
    return 0;
}

static int mock_orig_bs2(uint32_t bp, const char *svc, uint32_t *sp, int32_t pid, uint64_t flags) {
    (void)bp; (void)svc; (void)pid; (void)flags;
    g_mock_orig_bs2_calls++;
    if (sp != NULL) *sp = 0x5678u;
    return 0;
}

static void *mock_orig_xpc_mach(const char *name, void *targetq, uint64_t flags) {
    (void)name; (void)flags;
    g_mock_orig_xpc_calls++;
    mock_xpc_obj_t *c = (mock_xpc_obj_t *)calloc(1, sizeof(*c));
    assert(c != NULL);
    c->kind = 3;
    c->refcnt = 1;
    c->targetq = targetq;
    g_mock_live_objs++;
    return c;
}

static int sim_hook_bs1(bool fp_unavail, uint32_t bp, const char *svc, uint32_t *sp) {
    if (rw_store_should_short_circuit_bootstrap(fp_unavail, svc)) {
        if (sp != NULL) *sp = 0u;
        return RW_FP_BOOTSTRAP_UNKNOWN_SERVICE;
    }
    return mock_orig_bs1(bp, svc, sp);
}

static int sim_hook_bs2(bool fp_unavail, uint32_t bp, const char *svc, uint32_t *sp, int32_t pid, uint64_t flags) {
    if (rw_store_should_short_circuit_bootstrap(fp_unavail, svc)) {
        if (sp != NULL) *sp = 0u;
        return RW_FP_BOOTSTRAP_UNKNOWN_SERVICE;
    }
    return mock_orig_bs2(bp, svc, sp, pid, flags);
}

static void *sim_hook_xpc_mach(bool fp_unavail, const char *name, void *targetq, uint64_t flags) {
    if (rw_store_should_short_circuit_bootstrap(fp_unavail, name)) {
        void *client = NULL;
        void *listener = mock_xpc_create(NULL, NULL);
        if (listener != NULL) {
            void *ep = mock_xpc_ep_create(listener);
            if (ep != NULL) {
                client = mock_xpc_create_from_ep(ep);
                if (client != NULL && targetq != NULL) {
                    mock_xpc_set_tq(client, targetq);
                }
                mock_xpc_release(ep);
            }
            int dummy_blk = 1;
            mock_xpc_set_ev(listener, &dummy_blk);
            mock_xpc_cancel(listener);
            mock_xpc_resume(listener);
            mock_xpc_release(listener);
        }
        if (client != NULL) {
            return client;
        }
    }
    return mock_orig_xpc_mach(name, targetq, flags);
}

static void test_wave22_truth_tables(void) {
    /* 1. Expanded fp_guard_only process roster */
    assert(rw_proc_is_fp_guard_only("itunescloudd"));
    assert(rw_proc_is_fp_guard_only("amsondevicestoraged"));
    assert(rw_proc_is_fp_guard_only("adprivacyd"));
    assert(rw_proc_is_fp_guard_only("promotedcontentd"));
    assert(rw_proc_is_fp_guard_only("absd"));

    assert(!rw_proc_is_fp_guard_only(NULL));
    assert(!rw_proc_is_fp_guard_only(""));
    assert(!rw_proc_is_fp_guard_only("appstored"));
    assert(!rw_proc_is_fp_guard_only("itunesstored"));
    assert(!rw_proc_is_fp_guard_only("passd"));
    assert(!rw_proc_is_fp_guard_only("akd"));
    assert(!rw_proc_is_fp_guard_only("appleaccountd"));
    assert(!rw_proc_is_fp_guard_only("Preferences"));
    assert(!rw_proc_is_fp_guard_only("locationd"));
    assert(!rw_proc_is_fp_guard_only("SpringBoard"));
    assert(!rw_proc_is_fp_guard_only("itunescloudd2"));
    assert(!rw_proc_is_fp_guard_only("absd_extra"));

    /* 2. Exhaustive 32-case truth table for rw_store_should_install_fp_ipc_hooks */
    for (int m = 0; m < 32; m++) {
        bool is_store = (m & 1) != 0;
        bool is_passd = (m & 2) != 0;
        bool is_fpg   = (m & 4) != 0;
        bool plist    = (m & 8) != 0;
        bool force    = (m & 16) != 0;
        bool expected = (is_store || is_passd || is_fpg) && !plist && !force;
        assert(rw_store_should_install_fp_ipc_hooks(is_store, is_passd, is_fpg, plist, force) == expected);
    }

    /* 3. Exact 3-service matching for bootstrap/XPC short-circuit (NEVER fairplaydeviceidentityd!) */
    assert(RW_FP_BOOTSTRAP_UNKNOWN_SERVICE == 1102);
    assert(rw_store_should_short_circuit_bootstrap(true, "com.apple.fairplayd"));
    assert(rw_store_should_short_circuit_bootstrap(true, "com.apple.fairplayd.versioned"));
    assert(rw_store_should_short_circuit_bootstrap(true, "com.apple.fairplayd.xpc"));

    assert(!rw_store_should_short_circuit_bootstrap(false, "com.apple.fairplayd"));
    assert(!rw_store_should_short_circuit_bootstrap(false, "com.apple.fairplayd.versioned"));
    assert(!rw_store_should_short_circuit_bootstrap(false, "com.apple.fairplayd.xpc"));

    const char *must_allow[] = {
        NULL, "", "x", "com.apple.fairplaydeviceidentityd",
        "com.apple.fairplayd.H2", "com.apple.fairplayd.versioned.2",
        "com.apple.fairplayd ", " com.apple.fairplayd",
        "com.apple.SecurityServer", "com.apple.ak.auth.xpc",
        "com.apple.xpc.launchd.domain.system", "com.apple.CoreAuthentication.daemon",
        "com.apple.itunesstored.xpc", "com.apple.appstored.xpc"
    };
    for (size_t i = 0; i < sizeof(must_allow) / sizeof(must_allow[0]); i++) {
        assert(!rw_store_should_short_circuit_bootstrap(true, must_allow[i]));
        assert(!rw_store_should_short_circuit_bootstrap(false, must_allow[i]));
    }

    /* 4. Rehook & late-hook gating for expanded fp_guard_only */
    assert(rw_store_image_wants_rehook_w22(false, false, true, "AppleMediaServices"));
    assert(rw_store_image_wants_rehook_w22(false, false, true, "StoreServices"));
    assert(rw_store_image_wants_rehook_w22(false, false, true, "iTunesStore"));
    assert(!rw_store_image_wants_rehook_w22(false, false, true, "Foundation"));
    assert(!rw_store_image_wants_rehook_w22(false, false, true, "FinanceKit"));
    assert(!rw_store_should_register_late_hooks_w22(false, false, false, true, false, false, false, true));
    assert(rw_store_should_register_late_hooks_w22(false, false, false, true, false, false, false, false));
}

static void test_mock_c_ipc_lifecycle_and_faults(void) {
    /* Bootstrap short-circuit & passthrough */
    uint32_t port = 0xdeadbeefu;
    g_mock_orig_bs1_calls = 0;
    g_mock_orig_bs2_calls = 0;
    assert(sim_hook_bs1(true, 1u, "com.apple.fairplayd.versioned", &port) == 1102);
    assert(port == 0u);
    assert(g_mock_orig_bs1_calls == 0);
    /* NULL sp tolerated without crash */
    assert(sim_hook_bs1(true, 1u, "com.apple.fairplayd", NULL) == 1102);
    assert(sim_hook_bs2(true, 1u, "com.apple.fairplayd.xpc", NULL, 0, 0ULL) == 1102);
    assert(g_mock_orig_bs1_calls == 0 && g_mock_orig_bs2_calls == 0);

    /* Non-FairPlay & active fairplaydeviceidentityd pass straight through */
    assert(sim_hook_bs1(true, 1u, "com.apple.fairplaydeviceidentityd", &port) == 0);
    assert(port == 0x1234u && g_mock_orig_bs1_calls == 1);
    assert(sim_hook_bs2(true, 1u, "com.apple.SecurityServer", &port, 0, 1ULL) == 0);
    assert(port == 0x5678u && g_mock_orig_bs2_calls == 1);

    /* Native FairPlay available -> passes through */
    assert(sim_hook_bs1(false, 1u, "com.apple.fairplayd", &port) == 0);
    assert(port == 0x1234u && g_mock_orig_bs1_calls == 2);

    /* XPC client synthesis: genuine fresh client (kind==3, suspend_count==1, cancelled==0),
     * targetq preserved, listener properly set_ev+cancelled+resumed+released (0 _xpc_api_misuse, 0 leaks) */
    g_mock_live_objs = 0;
    g_mock_orig_xpc_calls = 0;
    g_mock_fail_mode = 0;
    int fake_q = 42;
    mock_xpc_obj_t *c = (mock_xpc_obj_t *)sim_hook_xpc_mach(true, "com.apple.fairplayd.xpc", &fake_q, 0ULL);
    assert(c != NULL && c->kind == 3 && c->suspend_count == 1 && c->cancelled == 0 && c->targetq == &fake_q);
    assert(g_mock_orig_xpc_calls == 0);
    assert(g_mock_live_objs == 1); /* ONLY returned client alive; listener & endpoint freed! */
    int caller_ev = 7;
    mock_xpc_set_ev(c, &caller_ev);
    mock_xpc_resume(c);
    mock_xpc_cancel(c);
    mock_xpc_release(c);
    assert(g_mock_live_objs == 0);

    /* Fault injection at every allocation step: 0 leaked listener/endpoint + clean fallback to orig */
    for (int fm = 1; fm <= 3; fm++) {
        g_mock_fail_mode = fm;
        int before = g_mock_orig_xpc_calls;
        mock_xpc_obj_t *fb = (mock_xpc_obj_t *)sim_hook_xpc_mach(true, "com.apple.fairplayd.xpc", &fake_q, 0ULL);
        assert(fb != NULL && fb->kind == 3);
        assert(g_mock_orig_xpc_calls == before + 1);
        assert(g_mock_live_objs == 1);
        mock_xpc_release(fb);
        assert(g_mock_live_objs == 0);
    }
    g_mock_fail_mode = 0;
}

static void test_v58_wave24_quantitative_proof(void) {
    /* Exact live v58-wave24-diag-usb23e FairPlay lookup breakdown (33 total) */
    typedef struct {
        const char *proc;
        bool in_current_inject_conf;
        bool in_expanded_inject_conf;
        bool is_store;
        bool is_passd;
        const char *svc;
        uint32_t count;
    } trace_t;
    const trace_t w24[] = {
        {"itunescloudd",        true,  true,  false, false, "com.apple.fairplayd.versioned", 6u},
        {"itunescloudd",        true,  true,  false, false, "com.apple.fairplayd",           5u},
        {"appstored",           true,  true,  true,  false, "com.apple.fairplayd.versioned", 4u},
        {"appstored",           true,  true,  true,  false, "com.apple.fairplayd",           3u},
        {"appstored",           true,  true,  true,  false, "com.apple.fairplayd.xpc",       1u},
        {"amsondevicestoraged", false, true,  false, false, "com.apple.fairplayd.versioned", 3u},
        {"amsondevicestoraged", false, true,  false, false, "com.apple.fairplayd",           2u},
        {"itunesstored",        true,  true,  true,  false, "com.apple.fairplayd.versioned", 2u},
        {"itunesstored",        true,  true,  true,  false, "com.apple.fairplayd",           2u},
        {"locationd",           false, false, false, false, "com.apple.fairplayd.versioned", 1u},
        {"locationd",           false, false, false, false, "com.apple.fairplayd",           1u},
        {"promotedcontentd",    false, true,  false, false, "com.apple.fairplayd.versioned", 1u},
        {"promotedcontentd",    false, true,  false, false, "com.apple.fairplayd",           1u},
        {"adprivacyd",          false, true,  false, false, "com.apple.fairplayd",           1u},
    };
    uint32_t total = 0u, rem_now = 0u, rem_expanded = 0u;
    bool fp_plist_present = false;
    bool force_probe = false;
    bool fp_unavail = !rw_fp_should_probe_native(fp_plist_present, force_probe, false);
    assert(fp_unavail);

    for (size_t i = 0; i < sizeof(w24) / sizeof(w24[0]); i++) {
        total += w24[i].count;
        bool fpg = rw_proc_is_fp_guard_only(w24[i].proc);
        bool hooked_now = w24[i].in_current_inject_conf &&
            rw_store_should_install_fp_ipc_hooks(w24[i].is_store, w24[i].is_passd, fpg, fp_plist_present, force_probe);
        bool hooked_exp = w24[i].in_expanded_inject_conf &&
            rw_store_should_install_fp_ipc_hooks(w24[i].is_store, w24[i].is_passd, fpg, fp_plist_present, force_probe);
        if (!(hooked_now && rw_store_should_short_circuit_bootstrap(fp_unavail, w24[i].svc))) {
            rem_now += w24[i].count;
        }
        if (!(hooked_exp && rw_store_should_short_circuit_bootstrap(fp_unavail, w24[i].svc))) {
            rem_expanded += w24[i].count;
        }
    }
    assert(total == 33u);
    assert(rem_now == 10u);      /* -23 / 33 (-69.7%) immediate */
    assert(rem_expanded == 2u);  /* -31 / 33 (-93.9%) with 4-token inject.conf delta */

    /* PosterBoard FaceSuggestions.xpc: plist absent -> 0 bootstrap probes (1 -> 0) */
    assert(!rw_poster_should_probe_face_mach(false, false));
    assert(rw_poster_is_blocked_face_xpc_service(true, true, false, "com.apple.proactive.FaceSuggestions.xpc"));
    assert(!rw_poster_is_blocked_face_xpc_service(true, true, true, "com.apple.proactive.FaceSuggestions.xpc"));

    /* SpringBoard HearingMode: plist absent -> 0 bootstrap probes */
    assert(!rw_hm_should_probe_mach(false, false));
    assert(rw_hm_should_probe_mach(true, false));
}

static void test_fuzz_50000(void) {
    const char *procs[] = {
        NULL, "", "itunescloudd", "amsondevicestoraged", "adprivacyd", "promotedcontentd",
        "absd", "appstored", "itunesstored", "passd", "akd", "locationd", "Preferences"
    };
    const char *svcs[] = {
        NULL, "", "com.apple.fairplayd", "com.apple.fairplayd.versioned",
        "com.apple.fairplayd.xpc", "com.apple.fairplaydeviceidentityd",
        "com.apple.SecurityServer", "com.apple.proactive.FaceSuggestions.xpc",
        "com.apple.HearingModeService"
    };
    for (int i = 0; i < 50000; i++) {
        uint64_t r = xorshift64();
        const char *p = procs[r % (sizeof(procs) / sizeof(procs[0]))];
        const char *s = svcs[(r >> 8) % (sizeof(svcs) / sizeof(svcs[0]))];
        bool is_store = (r >> 16) & 1;
        bool is_passd = (r >> 17) & 1;
        bool fpg = rw_proc_is_fp_guard_only(p);
        bool plist = (r >> 18) & 1;
        bool force = (r >> 19) & 1;
        bool inst = rw_store_should_install_fp_ipc_hooks(is_store, is_passd, fpg, plist, force);
        if (plist || force || (!is_store && !is_passd && !fpg)) {
            assert(!inst);
        }
        bool fp_unavail = !rw_fp_should_probe_native(plist, force, false);
        bool blk = rw_store_should_short_circuit_bootstrap(fp_unavail, s);
        if (s != NULL && strcmp(s, "com.apple.fairplaydeviceidentityd") == 0) {
            assert(!blk);
        }
        if (plist || force) {
            assert(!blk);
        }
    }
}

int main(void) {
    test_wave22_truth_tables();
    test_mock_c_ipc_lifecycle_and_faults();
    test_v58_wave24_quantitative_proof();
    test_fuzz_50000();
    printf("ASAN_UBSAN_W22_PASS (truth_tables=32, mock_ipc_leaks=0, w24_fp=33->10/2, fuzz=50000)\n");
    return 0;
}
'''

TSAN_HARNESS_C = r'''
#define RW_T112_HOST_TEST 1
#define RW_POSTER_HOST_TEST 1
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "t112_pure.h"
#include "store_pure.h"
#include "poster_pure.h"

typedef int (*bs_fn_t)(uint32_t, const char *, uint32_t *);
static int dummy_orig_bs(uint32_t bp, const char *svc, uint32_t *sp) {
    (void)bp; (void)svc;
    if (sp != NULL) *sp = 7u;
    return 0;
}

static volatile int g_fp_disk_cache = 0;
static volatile int g_mshook_tried = 0;
static void *g_mshook_fn = NULL;
static pthread_mutex_t g_mshook_mu = PTHREAD_MUTEX_INITIALIZER;
static bs_fn_t g_orig_bs = NULL;
static volatile uint32_t g_fp_c_ipc_blocked = 0u;
static pthread_mutex_t g_fp_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_backoff_state_t g_fp_cb = { 0u, 0LL };

static void *worker(void *arg) {
    int tid = *(int *)arg;
    if (tid == 0) {
        __atomic_store_n(&g_orig_bs, dummy_orig_bs, __ATOMIC_RELEASE);
        __atomic_store_n(&g_fp_disk_cache, -1, __ATOMIC_RELEASE);
    }
    for (int i = 0; i < 6000; i++) {
        if (__atomic_load_n(&g_mshook_tried, __ATOMIC_ACQUIRE) == 0) {
            pthread_mutex_lock(&g_mshook_mu);
            if (__atomic_load_n(&g_mshook_tried, __ATOMIC_RELAXED) == 0) {
                __atomic_store_n(&g_mshook_fn, (void *)(uintptr_t)0x1, __ATOMIC_RELEASE);
                __atomic_store_n(&g_mshook_tried, 1, __ATOMIC_RELEASE);
            }
            pthread_mutex_unlock(&g_mshook_mu);
        }
        (void)__atomic_load_n(&g_mshook_fn, __ATOMIC_ACQUIRE);

        int cached = __atomic_load_n(&g_fp_disk_cache, __ATOMIC_ACQUIRE);
        bool disk_present = (cached > 0);
        if (cached == 0) {
            __atomic_store_n(&g_fp_disk_cache, -1, __ATOMIC_RELEASE);
            disk_present = false;
        }
        bool unavail = !rw_fp_should_probe_native(disk_present, false, false);
        const char *svc = (i & 3) == 0 ? "com.apple.fairplayd.versioned"
                        : (i & 3) == 1 ? "com.apple.fairplayd"
                        : (i & 3) == 2 ? "com.apple.fairplayd.xpc"
                                       : "com.apple.fairplaydeviceidentityd";
        uint32_t sp = 99u;
        if (rw_store_should_short_circuit_bootstrap(unavail, svc)) {
            sp = 0u;
            __atomic_fetch_add(&g_fp_c_ipc_blocked, 1u, __ATOMIC_RELAXED);
            assert(sp == 0u);
        } else {
            bs_fn_t fn = __atomic_load_n(&g_orig_bs, __ATOMIC_ACQUIRE);
            if (fn != NULL) {
                assert(fn(1u, svc, &sp) == 0 && sp == 7u);
            }
        }
        if ((i & 63) == 0) {
            pthread_mutex_lock(&g_fp_cb_mu);
            (void)rw_backoff_is_open(&g_fp_cb, 1000LL + i);
            if ((tid & 1) == 0) {
                (void)rw_backoff_record_failure(&g_fp_cb, 1000LL + i, 15000LL, 120000LL);
            } else {
                rw_backoff_record_success(&g_fp_cb);
            }
            pthread_mutex_unlock(&g_fp_cb_mu);
        }
    }
    return NULL;
}

int main(void) {
    pthread_t th[8];
    int ids[8];
    for (int i = 0; i < 8; i++) {
        ids[i] = i;
        assert(pthread_create(&th[i], NULL, worker, &ids[i]) == 0);
    }
    for (int i = 0; i < 8; i++) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    assert(__atomic_load_n(&g_fp_c_ipc_blocked, __ATOMIC_ACQUIRE) > 0u);
    printf("TSAN_W22_PASS (threads=8, blocked=%u)\n",
           __atomic_load_n(&g_fp_c_ipc_blocked, __ATOMIC_ACQUIRE));
    return 0;
}
'''


def find_host_compilers() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for name in ("clang", "gcc"):
        for cand in (f"/usr/bin/{name}", shutil.which(name)):
            if cand and Path(cand).is_file():
                found.append((name, cand))
                break
    assert found, "No host C compiler (clang/gcc) found"
    return found


def host_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
    return env


def run_tsan_bin(bin_path: Path) -> subprocess.CompletedProcess[str]:
    cmd = [str(bin_path)]
    if sys.platform.startswith("linux") and shutil.which("setarch"):
        cmd = ["setarch", "x86_64", "-R", str(bin_path)]
    return subprocess.run(cmd, check=True, text=True, capture_output=True, env=host_env())


def gate2_asan_ubsan(tdp: Path, compilers: list[tuple[str, str]]) -> None:
    print("[2/4] Dual-compiler ASan + strict-UBSan + mock C-IPC leak + 50k fuzz...")
    src = tdp / "asan_w22.c"
    src.write_text(ASAN_HARNESS_C, encoding="utf-8", newline="\n")
    henv = host_env()
    for name, cc in compilers:
        out = tdp / f"asan_w22_{name}"
        flags = [
            cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-fno-sanitize-recover=all",
            f"-I{tdp}", str(src), "-o", str(out),
        ]
        subprocess.run(flags, check=True, env=henv)
        res = subprocess.run([str(out)], check=True, text=True, capture_output=True, env=henv)
        assert "ASAN_UBSAN_W22_PASS" in res.stdout, res.stdout
        print(f"  PASS ({name}): {res.stdout.strip()}")


def gate3_tsan(tdp: Path, compilers: list[tuple[str, str]]) -> None:
    print("[3/4] Dual-compiler 8-thread TSan concurrency stress...")
    src = tdp / "tsan_w22.c"
    src.write_text(TSAN_HARNESS_C, encoding="utf-8", newline="\n")
    henv = host_env()
    for name, cc in compilers:
        out = tdp / f"tsan_w22_{name}"
        flags = [
            cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=thread", "-pthread", "-fno-omit-frame-pointer",
            f"-I{tdp}", str(src), "-o", str(out),
        ]
        subprocess.run(flags, check=True, env=henv)
        res = run_tsan_bin(out)
        assert "TSAN_W22_PASS" in res.stdout, res.stdout
        print(f"  PASS ({name}): {res.stdout.strip()}")


def gate4_cross_audit(tdp: Path, require_cross: bool) -> None:
    env = os.environ.copy()
    env["PATH"] = CROSS_PATH
    xnu_clang = shutil.which("xnu-clang", path=CROSS_PATH)
    if not xnu_clang or not IOS_SDK.is_dir():
        if require_cross:
            raise AssertionError("Cross toolchain (xnu-clang / iPhoneOS.sdk) missing under --require-cross")
        print("[4/4] SKIP: cross toolchain not present locally (run on xiaoxin with --require-cross)")
        return

    print("[4/4] Real arm64e (caps: PAC00) cross-compile + codesign/otool/nm/zlib audit (6 dylibs)...")
    t112_out = tdp / "libredwood26_t112.dylib"
    subprocess.run(
        [sys.executable, str(T112_PY), "--out-dylib", str(t112_out)],
        check=True, env=env,
    )

    dylib_specs = [
        ("t112", t112_out, None, 16384),
        (
            "poster",
            tdp / "libredwood26_poster.dylib",
            [
                xnu_clang, "-arch", "arm64e", "-miphoneos-version-min=17.0",
                "-isysroot", str(IOS_SDK), "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
                "-install_name", "/redwood/lib/libredwood26_poster.dylib",
                "-framework", "CoreFoundation", "-lobjc",
                str(POSTER_C), "-o", str(tdp / "libredwood26_poster.dylib"),
            ],
            12288,
        ),
        (
            "store",
            tdp / "libredwood26_store.dylib",
            [
                xnu_clang, "-arch", "arm64e", "-miphoneos-version-min=17.0",
                "-isysroot", str(IOS_SDK), "-Os", "-fobjc-arc", "-fblocks", "-dynamiclib",
                "-Wall", "-Wextra", "-Werror",
                "-I", str(REPO_ROOT / "userland"),
                "-install_name", "/redwood/lib/libredwood26_store.dylib",
                "-framework", "Foundation", "-framework", "Security",
                "-lobjc",
                str(STORE_M), "-o", str(tdp / "libredwood26_store.dylib"),
            ],
            None,
        ),
        (
            "chrono",
            tdp / "libredwood26_chrono.dylib",
            [
                xnu_clang, "-arch", "arm64e", "-miphoneos-version-min=17.0",
                "-isysroot", str(IOS_SDK), "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
                "-install_name", "/redwood/lib/libredwood26_chrono.dylib",
                "-framework", "CoreFoundation", "-framework", "ImageIO",
                "-framework", "VideoToolbox", "-lobjc",
                str(CHRONO_C), "-o", str(tdp / "libredwood26_chrono.dylib"),
            ],
            12288,
        ),
        (
            "fp",
            tdp / "libredwood26_fp.dylib",
            [
                xnu_clang, "-arch", "arm64e", "-miphoneos-version-min=17.0",
                "-isysroot", str(IOS_SDK), "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
                "-install_name", "/redwood/lib/libredwood26_fp.dylib",
                "-framework", "CoreFoundation", "-lobjc",
                str(FP_C), "-o", str(tdp / "libredwood26_fp.dylib"),
            ],
            None,
        ),
        (
            "ne",
            tdp / "libredwood26_ne.dylib",
            [
                xnu_clang, "-arch", "arm64e", "-miphoneos-version-min=17.0",
                "-isysroot", str(IOS_SDK), "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
                "-install_name", "/redwood/lib/libredwood26_ne.dylib",
                "-framework", "CoreFoundation", "-lobjc",
                str(NE_C), "-o", str(tdp / "libredwood26_ne.dylib"),
            ],
            None,
        ),
    ]

    for label, path, cmd, zcap in dylib_specs:
        if cmd is not None:
            subprocess.run(cmd, check=True, env=env)
            subprocess.run(["codesign", "-f", "-s", "-", str(path)], check=True, env=env)
        subprocess.run(["codesign", "-v", str(path)], check=True, env=env)
        f_out = subprocess.check_output(["file", str(path)], text=True, env=env)
        assert "arm64e (caps: PAC00)" in f_out, f"{label}: missing arm64e (caps: PAC00): {f_out}"
        ot_l = subprocess.check_output(["otool", "-L", str(path)], text=True, env=env)
        assert "PrivateFrameworks" not in ot_l, f"{label}: PrivateFrameworks dependency:\n{ot_l}"
        deps = [ln.strip() for ln in ot_l.splitlines()[2:] if ln.strip()]
        if label == "poster":
            assert len(deps) == 3, f"poster expected 3 deps, got {deps}"
        nm_u = subprocess.check_output(["nm", "-u", str(path)], text=True, env=env).splitlines()
        nm_set = {ln.strip() for ln in nm_u}
        assert "_opendir" not in nm_set, f"{label}: unexpected _opendir import"
        if label in ("t112", "poster", "store"):
            assert "_bootstrap_look_up" not in nm_set, f"{label}: unexpected _bootstrap_look_up import"
            assert "_bootstrap_look_up2" not in nm_set, f"{label}: unexpected _bootstrap_look_up2 import"
        if label == "store":
            assert "_xpc_connection_create_mach_service" not in nm_set, (
                "store: must resolve xpc_connection_create_mach_service dynamically via dlsym"
            )
            assert "_xpc_connection_create" not in nm_set
            s_out = subprocess.check_output(["strings", "-", str(path)], text=True, env=env)
            for tok in (
                "xpc_connection_create_mach_service", "xpc_endpoint_create",
                "xpc_connection_create_from_endpoint", "xpc_connection_set_event_handler",
                "xpc_connection_resume", "bootstrap_look_up", "bootstrap_look_up2",
                "com.apple.fairplayd.xpc", "com.apple.fairplayd.versioned",
                "amsondevicestoraged", "adprivacyd", "promotedcontentd", "itunescloudd", "absd",
            ):
                assert tok in s_out, f"store dylib missing expected string {tok}"
        raw = path.read_bytes()
        assert (b"anni" + b"bale") not in raw.lower(), f"{label}: forbidden branding in binary"
        zsz = len(zlib.compress(raw, 9))
        if zcap is not None:
            assert zsz < zcap, f"{label}: zlib size {zsz} >= cap {zcap}"
        print(f"  PASS ({label}): arm64e PAC00 raw={len(raw)}B zlib={zsz}B deps={len(deps)} 0_PrivateFrameworks 0_opendir")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--require-cross", action="store_true")
    args = ap.parse_args()

    t112_c = load_t112_source()
    gate1_static_audit(t112_c)
    compilers = find_host_compilers()
    with tempfile.TemporaryDirectory(prefix="rw_w22_") as td:
        tdp = Path(td)
        build_pure_headers(tdp, t112_c)
        gate2_asan_ubsan(tdp, compilers)
        gate3_tsan(tdp, compilers)
        gate4_cross_audit(tdp, args.require_cross)
    print("ALL_WAVE22_GATES_PASS")


if __name__ == "__main__":
    main()
