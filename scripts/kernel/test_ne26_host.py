#!/usr/bin/env python3
"""Host ASan+UBSan, static guard, and mock-ObjC-runtime verification gate for inject_ne26.c (R3.2)."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
NE_C = REPO / "userland/inject_ne26.c"
PACK_PY = REPO / "scripts/pack/pack_t155_full_platform.py"


def pick_cc() -> str:
    for cand in ("clang", "gcc", "cc"):
        p = shutil.which(cand)
        if p:
            return p
    raise RuntimeError("No host C compiler found")


def gate1_static_no_create_la_context() -> None:
    print("[1/3] Static & LF gate: verify inject_ne26.c never invokes createLAContext selector...")
    raw = NE_C.read_bytes()
    assert b"\r\n" not in raw, "CRLF found in userland/inject_ne26.c"
    txt = raw.decode("utf-8")
    assert "annibale" not in txt.lower(), "Forbidden string in inject_ne26.c"
    # R3.2 hard invariant: +[NEUserNotification createLAContext] is a non-exposed private helper in 23G90
    assert "createLAContext" not in txt, "FORBIDDEN unrecognized selector createLAContext found in inject_ne26.c!"
    assert "LocalAuthentication.framework/LocalAuthentication" in txt
    assert "RTLD_LAZY | RTLD_GLOBAL" in txt
    assert 'objc_getClass("LAContext")' in txt
    assert 'sel_registerName("alloc")' in txt
    assert 'sel_registerName("init")' in txt
    assert 'sel_registerName("canEvaluatePolicy:error:")' in txt
    assert 'sel_registerName("invalidate")' in txt
    assert 'sel_registerName("release")' in txt
    assert "NEUserNotification" in txt and "shouldPromptForLocalAuthentication" in txt
    assert "RW_LA_ERR_INVALID_CTX" in txt and "(-10L)" in txt
    assert "RW_LA_ERR_UNKNOWN" in txt and "(-1000L)" in txt
    assert "RW_LA_ERR_PASSCODE_NOT_SET" in txt and "(-5L)" in txt

    pack_txt = PACK_PY.read_text(encoding="utf-8")
    assert "libredwood26_ne.dylib" in pack_txt and "inject_ne26.c" in pack_txt
    print("  PASS: static & LF gate verified (0 createLAContext references)")


def gate2_asan_mock_objc_runtime(cc: str) -> None:
    print("[2/3] ASan+UBSan mock-ObjC-runtime gate: exercising real hook_should_prompt_local_auth...")
    c_code = r"""
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Minimal mock Objective-C / CoreFoundation / dlfcn runtime ---- */
typedef void *id;
typedef struct mock_class *Class;
typedef const char *SEL;
typedef void (*IMP)(void);
typedef signed char BOOL;
#define YES ((BOOL)1)
#define NO  ((BOOL)0)
#define nil ((id)0)
#define Nil ((Class)0)

typedef const void *CFTypeRef;
typedef const void *CFDictionaryRef;
typedef const char *CFStringRef;
typedef long CFIndex;
#define kCFStringEncodingUTF8 0x08000100U
#define RTLD_LAZY   0x1
#define RTLD_LOCAL  0x4
#define RTLD_GLOBAL 0x8

struct mock_class {
    const char *name;
};

struct mock_la_ctx {
    int magic;
    int refcnt;
    int invalidated;
};

struct mock_err {
    const char *domain;
    long code;
};

static struct mock_class kClsNEUserNotification = { "NEUserNotification" };
static struct mock_class kClsLAContext = { "LAContext" };

static int g_mock_mkb_state = 3;
static BOOL g_mock_orig_ret = YES;
static bool g_mock_flag_on = true;
static bool g_mock_la_preloaded = false;
static bool g_mock_dlopen_succeeds = true;
static bool g_mock_alloc_nil = false;
static bool g_mock_init_nil = false;
static BOOL g_mock_can_eval = NO;
static const char *g_mock_err_dom = "com.apple.LocalAuthentication";
static long g_mock_err_code = -10L;

static int g_dlopen_la_calls = 0;
static int g_alloc_calls = 0;
static int g_init_calls = 0;
static int g_can_eval_calls = 0;
static int g_invalidate_calls = 0;
static int g_release_calls = 0;
static int g_live_la_objects = 0;
static int g_pool_depth = 0;
static struct mock_err g_err_storage;

static int mock_mkb_get_lock_state(CFDictionaryRef opts) {
    (void)opts;
    return g_mock_mkb_state;
}

static unsigned long CFStringGetTypeID(void) { return 0x53545247UL; }
static unsigned long CFGetTypeID(CFTypeRef obj) { return obj != NULL ? 0x53545247UL : 0UL; }
static bool CFStringGetCString(CFStringRef s, char *buf, CFIndex cap, unsigned int enc) {
    (void)enc;
    if (s == NULL || buf == NULL || cap <= 0) return false;
    size_t n = strlen(s);
    if (n + 1 > (size_t)cap) return false;
    memcpy(buf, s, n + 1);
    return true;
}

static void *dlopen(const char *path, int mode) {
    if (path != NULL && strstr(path, "MobileKeyBag") != NULL) {
        return (void *)0x1001;
    }
    if (path != NULL && strcmp(path, "/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication") == 0) {
        assert((mode & (RTLD_LAZY | RTLD_GLOBAL)) == (RTLD_LAZY | RTLD_GLOBAL));
        g_dlopen_la_calls++;
        if (g_mock_dlopen_succeeds) {
            g_mock_la_preloaded = true;
            return (void *)0x2002;
        }
        return NULL;
    }
    return NULL;
}

static void *dlsym(void *h, const char *sym) {
    if (h == (void *)0x1001 && strcmp(sym, "MKBGetDeviceLockState") == 0) {
        return (void *)&mock_mkb_get_lock_state;
    }
    return NULL;
}

static Class objc_getClass(const char *name) {
    if (strcmp(name, "NEUserNotification") == 0) return &kClsNEUserNotification;
    if (strcmp(name, "LAContext") == 0) return g_mock_la_preloaded ? &kClsLAContext : Nil;
    return Nil;
}

static SEL sel_registerName(const char *name) { return name; }

static void *objc_autoreleasePoolPush(void) {
    g_pool_depth++;
    return (void *)(uintptr_t)g_pool_depth;
}
static void objc_autoreleasePoolPop(void *pool) {
    assert(g_pool_depth > 0 && pool == (void *)(uintptr_t)g_pool_depth);
    g_pool_depth--;
}

/* Mock ObjC message dispatcher (C variadic, ABI-compatible for pointer/long args) */
#include <stdarg.h>
static uintptr_t objc_msgSend(id self, SEL sel, ...) {
    /* R3.2 hard fail: calling createLAContext selector must immediately abort! */
    if (sel != NULL && strcmp(sel, "createLAContext") == 0) {
        fprintf(stderr, "FATAL: unrecognized selector createLAContext invoked!\n");
        abort();
    }
    if (self == nil) {
        return 0;
    }
    if (strcmp(sel, "alloc") == 0) {
        assert(self == (id)&kClsLAContext);
        g_alloc_calls++;
        if (g_mock_alloc_nil) return 0;
        struct mock_la_ctx *obj = (struct mock_la_ctx *)calloc(1, sizeof(*obj));
        assert(obj != NULL);
        obj->magic = 0x4C414354;
        obj->refcnt = 1;
        g_live_la_objects++;
        return (uintptr_t)obj;
    }
    if (strcmp(sel, "init") == 0) {
        struct mock_la_ctx *obj = (struct mock_la_ctx *)self;
        assert(obj->magic == 0x4C414354 && obj->refcnt == 1);
        g_init_calls++;
        if (g_mock_init_nil) {
            /* Per ObjC convention, failed init releases self and returns nil */
            obj->refcnt--;
            g_live_la_objects--;
            free(obj);
            return 0;
        }
        return (uintptr_t)obj;
    }
    if (strcmp(sel, "canEvaluatePolicy:error:") == 0) {
        struct mock_la_ctx *obj = (struct mock_la_ctx *)self;
        assert(obj->magic == 0x4C414354 && obj->refcnt > 0 && !obj->invalidated);
        va_list ap;
        va_start(ap, sel);
        long policy = va_arg(ap, long);
        id *err_out = va_arg(ap, id *);
        va_end(ap);
        assert(policy == 2L);
        g_can_eval_calls++;
        if (!g_mock_can_eval && err_out != NULL && g_mock_err_dom != NULL) {
            g_err_storage.domain = g_mock_err_dom;
            g_err_storage.code = g_mock_err_code;
            *err_out = (id)&g_err_storage;
        }
        return (uintptr_t)(g_mock_can_eval ? YES : NO);
    }
    if (strcmp(sel, "domain") == 0) {
        struct mock_err *e = (struct mock_err *)self;
        return (uintptr_t)e->domain;
    }
    if (strcmp(sel, "code") == 0) {
        struct mock_err *e = (struct mock_err *)self;
        return (uintptr_t)e->code;
    }
    if (strcmp(sel, "invalidate") == 0) {
        struct mock_la_ctx *obj = (struct mock_la_ctx *)self;
        assert(obj->magic == 0x4C414354 && obj->refcnt > 0);
        obj->invalidated++;
        g_invalidate_calls++;
        return 0;
    }
    if (strcmp(sel, "release") == 0) {
        struct mock_la_ctx *obj = (struct mock_la_ctx *)self;
        assert(obj->magic == 0x4C414354 && obj->refcnt > 0);
        obj->refcnt--;
        g_release_calls++;
        if (obj->refcnt == 0) {
            g_live_la_objects--;
            free(obj);
        }
        return 0;
    }
    fprintf(stderr, "FATAL: unexpected selector %s\n", sel ? sel : "(null)");
    abort();
}

static bool rw_ne_compat_flag_enabled(void) { return g_mock_flag_on; }

#define RW_NE_HOST_TEST 1
#define RW_NE_MOCK_OBJC_TEST 1
/* Provide minimal unused runtime declarations needed by rw_ne_hook_class_method */
typedef void *Method;
static Method class_getClassMethod(Class c, SEL s) { (void)c; (void)s; return NULL; }
static Class object_getClass(id o) { (void)o; return Nil; }
static Class class_getSuperclass(Class c) { (void)c; return Nil; }
static Method class_getInstanceMethod(Class c, SEL s) { (void)c; (void)s; return NULL; }
static IMP method_getImplementation(Method m) { (void)m; return NULL; }
static const char *method_getTypeEncoding(Method m) { (void)m; return ""; }
static BOOL class_addMethod(Class c, SEL s, IMP i, const char *t) { (void)c; (void)s; (void)i; (void)t; return NO; }
static IMP method_setImplementation(Method m, IMP i) { (void)m; (void)i; return NULL; }
#include "inject_ne26.c"

static BOOL mock_orig_should_prompt(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return g_mock_orig_ret;
}

static void reset_counters(void) {
    g_dlopen_la_calls = 0;
    g_alloc_calls = 0;
    g_init_calls = 0;
    g_can_eval_calls = 0;
    g_invalidate_calls = 0;
    g_release_calls = 0;
}

static void reset_la_cache(void) {
    g_la_ctx_cls = Nil;
    g_la_resolved = 0;
    g_mock_la_preloaded = false;
}

/* Wrapper calling hook with controlled flag state via primary flag file in /tmp */
int main(void) {
    /* Silence unused mock helpers */
    (void)rw_ne_hook_class_method;

    __atomic_store_n(&g_orig_should_prompt, (IMP)mock_orig_should_prompt, __ATOMIC_RELEASE);

    /* Case 1: orig == NO (e.g. Stage 2 ACM returns LAErrorPasscodeNotSet=-5) -> passthrough NO, 0 alloc */
    reset_counters();
    reset_la_cache();
    g_mock_orig_ret = NO;
    assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == NO);
    assert(g_dlopen_la_calls == 0 && g_alloc_calls == 0 && g_live_la_objects == 0 && g_pool_depth == 0);

    /* Case 2: direct rw_ne_alloc_init_la_context when LAContext NOT yet loaded -> dlopen + alloc + init */
    reset_counters();
    reset_la_cache();
    g_mock_dlopen_succeeds = true;
    id ctx = rw_ne_alloc_init_la_context();
    assert(ctx != nil && g_dlopen_la_calls == 1 && g_alloc_calls == 1 && g_init_calls == 1 && g_live_la_objects == 1);
    ((void (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("invalidate"));
    ((void (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("release"));
    assert(g_invalidate_calls == 1 && g_release_calls == 1 && g_live_la_objects == 0);

    /* Case 3: second call reuses cached LAContext class (0 extra dlopen calls) */
    reset_counters();
    ctx = rw_ne_alloc_init_la_context();
    assert(ctx != nil && g_dlopen_la_calls == 0 && g_alloc_calls == 1 && g_init_calls == 1 && g_live_la_objects == 1);
    ((void (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("release"));
    assert(g_live_la_objects == 0);

    /* Case 4: dlopen failure fails closed cleanly (returns nil, does NOT permanently cache Nil) */
    reset_counters();
    reset_la_cache();
    g_mock_dlopen_succeeds = false;
    assert(rw_ne_alloc_init_la_context() == nil);
    assert(g_dlopen_la_calls == 1 && g_alloc_calls == 0 && g_live_la_objects == 0);
    g_mock_dlopen_succeeds = true;
    ctx = rw_ne_alloc_init_la_context();
    assert(ctx != nil && g_dlopen_la_calls == 2 && g_live_la_objects == 1);
    ((void (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("release"));
    assert(g_live_la_objects == 0);

    /* Case 5: alloc returns nil / init returns nil -> 0 leaks, 0 double-free */
    reset_counters();
    g_mock_alloc_nil = true;
    assert(rw_ne_alloc_init_la_context() == nil);
    assert(g_alloc_calls == 1 && g_init_calls == 0 && g_live_la_objects == 0);
    g_mock_alloc_nil = false;
    g_mock_init_nil = true;
    assert(rw_ne_alloc_init_la_context() == nil);
    assert(g_alloc_calls == 2 && g_init_calls == 1 && g_live_la_objects == 0);
    g_mock_init_nil = false;

    /* Case 6: Full end-to-end hook_should_prompt_local_auth (zero host filesystem side effects) */
    /* 6a: flag OFF -> passthrough YES, 0 dlopen/alloc */
    reset_counters();
    reset_la_cache();
    g_mock_orig_ret = YES;
    g_mock_flag_on = false;
    g_mock_mkb_state = 3;
    assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == YES);
    assert(g_dlopen_la_calls == 0 && g_alloc_calls == 0 && g_live_la_objects == 0 && g_pool_depth == 0);

    /* 6b: flag ON + MKB=3 + LA/-10 -> returns NO, dlopen once, invalidate+release balanced */
    reset_counters();
    reset_la_cache();
    g_mock_flag_on = true;
    g_mock_orig_ret = YES;
    g_mock_mkb_state = 3;
    g_mock_can_eval = NO;
    g_mock_err_dom = "com.apple.LocalAuthentication";
    g_mock_err_code = -10L;
    assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == NO);
    assert(g_dlopen_la_calls == 1 && g_alloc_calls == 1 && g_init_calls == 1);
    assert(g_can_eval_calls == 1 && g_invalidate_calls == 1 && g_release_calls == 1);
    assert(g_live_la_objects == 0 && g_pool_depth == 0);

    /* 6c: Repeat call -> 0 extra dlopen, still returns NO with 0 leaks */
    reset_counters();
    assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == NO);
    assert(g_dlopen_la_calls == 0 && g_alloc_calls == 1 && g_invalidate_calls == 1 && g_release_calls == 1 && g_live_la_objects == 0);

    /* 6d: MKB=0 (passcode set) -> fail-closed YES, 0 LAContext alloc */
    reset_counters();
    g_mock_mkb_state = 0;
    assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == YES);
    assert(g_alloc_calls == 0 && g_live_la_objects == 0);

    /* 6e: MKB=3 + LA/-8 (other error) -> fail-closed YES, balanced invalidate+release */
    reset_counters();
    g_mock_mkb_state = 3;
    g_mock_err_code = -8L;
    assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == YES);
    assert(g_alloc_calls == 1 && g_invalidate_calls == 1 && g_release_calls == 1 && g_live_la_objects == 0);

    /* 6f: MKB=3 + canEvaluate=YES -> fail-closed YES, balanced invalidate+release */
    reset_counters();
    g_mock_can_eval = YES;
    assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == YES);
    assert(g_alloc_calls == 1 && g_invalidate_calls == 1 && g_release_calls == 1 && g_live_la_objects == 0);

    /* 6b2: flag ON + MKB=3 + LA/-1000 (Stage 2 MiniACM LAErrorUnknown) -> returns NO, balanced */
    reset_counters();
    g_mock_flag_on = true;
    g_mock_orig_ret = YES;
    g_mock_mkb_state = 3;
    g_mock_can_eval = NO;
    g_mock_err_dom = "com.apple.LocalAuthentication";
    g_mock_err_code = -1000L;
    assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == NO);
    assert(g_alloc_calls == 1 && g_can_eval_calls == 1 && g_invalidate_calls == 1 && g_release_calls == 1 && g_live_la_objects == 0 && g_pool_depth == 0);

    /* 6b3: flag ON + MKB=3 + LA/-5 (LAErrorPasscodeNotSet) -> returns NO, balanced */
    reset_counters();
    g_mock_err_code = -5L;
    assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == NO);
    assert(g_alloc_calls == 1 && g_can_eval_calls == 1 && g_invalidate_calls == 1 && g_release_calls == 1 && g_live_la_objects == 0 && g_pool_depth == 0);

    /* 6b4: MKB=0 (passcode set) + LA/-1000 -> fail-closed YES, 0 LAContext alloc */
    reset_counters();
    g_mock_mkb_state = 0;
    g_mock_err_code = -1000L;
    assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == YES);
    assert(g_alloc_calls == 0 && g_live_la_objects == 0 && g_pool_depth == 0);

    /* 6b5: MKB=3 + wrong domain + code -1000 -> fail-closed YES, balanced */
    reset_counters();
    g_mock_mkb_state = 3;
    g_mock_err_dom = "com.apple.OtherDomain";
    g_mock_err_code = -1000L;
    assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == YES);
    assert(g_alloc_calls == 1 && g_invalidate_calls == 1 && g_release_calls == 1 && g_live_la_objects == 0 && g_pool_depth == 0);
    g_mock_err_dom = "com.apple.LocalAuthentication";

    /* 6b6: MKB=3 + LA/-1 (LAErrorAuthenticationFailed) -> fail-closed YES, balanced */
    reset_counters();
    g_mock_err_code = -1L;
    assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == YES);
    assert(g_alloc_calls == 1 && g_invalidate_calls == 1 && g_release_calls == 1 && g_live_la_objects == 0 && g_pool_depth == 0);

    /* 6g: MKB=3 + LAContext init fails (nil) -> fail-closed YES, 0 release on nil, 0 leaks */
    reset_counters();
    g_mock_can_eval = NO;
    g_mock_err_code = -10L;
    g_mock_init_nil = true;
    assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == YES);
    assert(g_alloc_calls == 1 && g_init_calls == 1 && g_invalidate_calls == 0 && g_release_calls == 0 && g_live_la_objects == 0 && g_pool_depth == 0);
    g_mock_init_nil = false;

    puts("ASAN_NE26_MOCK_OBJC_PASS");
    return 0;
}
"""
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "t_ne26_mock.c"
        exe = Path(td) / "t_ne26_mock"
        src.write_text(c_code, encoding="utf-8")
        flags = ["-O1", "-g", "-Wall", "-Wextra", "-Wformat=2", "-Werror", f"-I{REPO / 'userland'}"]
        if os.name != "nt":
            flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        subprocess.run([cc, *flags, str(src), "-o", str(exe)], check=True)
        r = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
        assert "ASAN_NE26_MOCK_OBJC_PASS" in r.stdout
    print("  PASS: ASan+UBSan mock-ObjC-runtime verified (0 createLAContext, 0 leaks, 100% ownership balance)")


def gate3_optional_arm64e_cross_verify() -> None:
    xnu_clang = Path("/root/hakios-nx789j/host-bin/xnu-clang")
    ios_sdk = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
    codesign = Path("/root/hakios-nx789j/host-bin/codesign")
    otool = Path("/opt/unixnu-linux/CommandLineTools/usr/bin/otool")
    if not (xnu_clang.exists() and ios_sdk.is_dir() and codesign.exists() and otool.exists()):
        print("[3/3] Skipping arm64e cross-build gate (iOS SDK/xnu-clang not present on this host)")
        return
    print("[3/3] Cross-compiling arm64e PAC00 libredwood26_ne.dylib & auditing binary/strings/zlib...")
    import zlib
    with tempfile.TemporaryDirectory() as td:
        out_dylib = Path(td) / "libredwood26_ne.dylib"
        env = dict(os.environ, PATH=f"/root/hakios-nx789j/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:{os.environ.get('PATH', '')}")
        subprocess.run([
            str(xnu_clang), "-arch", "arm64e", "-isysroot", str(ios_sdk),
            "-miphoneos-version-min=26.0", "-Oz", "-dynamiclib",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-install_name", "/redwood/lib/libredwood26_ne.dylib",
            "-framework", "CoreFoundation", "-lobjc",
            str(NE_C), "-o", str(out_dylib),
        ], env=env, check=True)
        subprocess.run(["strip", "-x", str(out_dylib)], env=env, check=True)
        subprocess.run([str(codesign), "-f", "-s", "-", str(out_dylib)], env=env, check=True)
        subprocess.run([str(codesign), "-v", str(out_dylib)], env=env, check=True)
        f_out = subprocess.check_output(["file", str(out_dylib)], text=True)
        assert "arm64e (caps: PAC00)" in f_out, f"Unexpected file output: {f_out}"
        ot_out = subprocess.check_output([str(otool), "-L", str(out_dylib)], text=True)
        assert "/redwood/lib/libredwood26_ne.dylib" in ot_out
        assert "PrivateFrameworks" not in ot_out
        st_out = subprocess.check_output(["strings", str(out_dylib)], text=True)
        assert "createLAContext" not in st_out, "FORBIDDEN createLAContext string found in compiled dylib!"
        assert "LocalAuthentication.framework/LocalAuthentication" in st_out
        assert "LAContext" in st_out
        assert "NEUserNotification" in st_out
        assert "shouldPromptForLocalAuthentication" in st_out
        assert "annibale" not in st_out.lower()
        raw = out_dylib.read_bytes()
        zlen = len(zlib.compress(raw, 9))
        assert zlen <= 12288, f"libredwood26_ne.dylib zlib={zlen} > 12288"
        print(f"  PASS: arm64e PAC00 libredwood26_ne.dylib verified ({len(raw)} B, zlib={zlen} B <= 12288, 0 createLAContext)")


def main() -> int:
    gate1_static_no_create_la_context()
    cc = pick_cc()
    gate2_asan_mock_objc_runtime(cc)
    gate3_optional_arm64e_cross_verify()
    print("TEST_NE26_HOST_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
