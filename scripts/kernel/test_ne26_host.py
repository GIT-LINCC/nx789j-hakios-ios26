#!/usr/bin/env python3
"""Host ASan+UBSan, static guard, and mock-ObjC-runtime verification gate for inject_ne26.c (R3.2)."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path


def run_tsan_exe(exe: Path) -> subprocess.CompletedProcess[str]:
    cmd = [str(exe)]
    if os.name != "nt" and shutil.which("setarch"):
        cmd = ["setarch", platform.machine(), "-R", str(exe)]
    return subprocess.run(cmd, capture_output=True, text=True)

REPO = Path(__file__).resolve().parents[2]
NE_C = REPO / "userland/inject_ne26.c"
PACK_PY = REPO / "scripts/pack/pack_t155_full_platform.py"


def pick_ccs() -> list[str]:
    out: list[str] = []
    for cand in ("clang", "gcc"):
        p = shutil.which(cand)
        if p and p not in out:
            out.append(p)
    if not out:
        p = shutil.which("cc")
        if p:
            out.append(p)
    if not out:
        raise RuntimeError("No host C compiler found")
    return out


def gate1_static_no_create_la_context() -> None:
    print("[1/4] Static & LF gate: verify inject_ne26.c never invokes createLAContext selector...")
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
    # Wave 15+16+18 hardening invariants
    assert "t_in_ne_hook" in txt and "g_mkb_fail_count" in txt and "g_la_fail_count" in txt
    assert "O_CLOEXEC" in txt and "cur_imp == replacement" in txt
    assert "rw_ne_image_wants_probe" in txt and "rw_ne_verbose_enabled" in txt and "rw_ne_should_log_compat" in txt
    assert "g_in_add_image_register" in txt and "g_ne_hook_installed" in txt and "g_hook_lock" in txt
    assert "rw_ne_image_added" in txt and "rw_ne_try_arm_hook" in txt
    assert "RW_NE_COMPAT_LOG_CAP_DEFAULT" in txt and "RW_NE_COMPAT_LOG_CAP_VERBOSE" in txt

    pack_txt = PACK_PY.read_text(encoding="utf-8")
    assert "libredwood26_ne.dylib" in pack_txt and "inject_ne26.c" in pack_txt
    print("  PASS: static & LF gate verified (0 createLAContext references + Wave 15-18 guards)")


def gate2_asan_mock_objc_runtime(cc: str) -> None:
    print(f"[2/4] ASan+UBSan ({Path(cc).name}) mock-ObjC-runtime gate: exercising real hook_should_prompt_local_auth...")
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
static bool g_mock_mkb_dlopen_succeeds = true;
static int g_dlopen_mkb_calls = 0;
static BOOL g_mock_orig_ret = YES;
static bool g_mock_reenter = false;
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
        g_dlopen_mkb_calls++;
        return g_mock_mkb_dlopen_succeeds ? (void *)0x1001 : NULL;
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

/* Mock ObjC message dispatcher (linked via separate TU matching Apple <objc/message.h> void objc_msgSend(void)) */
extern void *const rw_mock_msgsend_addr;
#define objc_msgSend rw_mock_msgsend_addr
uintptr_t rw_mock_objc_dispatch(id self, SEL sel, long a0, id *a1) {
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
        long policy = a0;
        id *err_out = a1;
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
static struct mock_method {
    IMP imp;
} kMockMethod = { NULL };
typedef struct mock_method *Method;
static Method class_getClassMethod(Class c, SEL s) {
    if (c == &kClsNEUserNotification && s != NULL && strcmp(s, "shouldPromptForLocalAuthentication") == 0) {
        return &kMockMethod;
    }
    return NULL;
}
static Class object_getClass(id o) { return (Class)o; }
static Class class_getSuperclass(Class c) { (void)c; return Nil; }
static Method class_getInstanceMethod(Class c, SEL s) { (void)c; (void)s; return NULL; }
static IMP method_getImplementation(Method m) { return m != NULL ? m->imp : NULL; }
static const char *method_getTypeEncoding(Method m) { (void)m; return "c16@0:8"; }
static BOOL class_addMethod(Class c, SEL s, IMP i, const char *t) { (void)c; (void)s; (void)i; (void)t; return YES; }
static IMP method_setImplementation(Method m, IMP i) {
    if (m == NULL) return NULL;
    IMP prev = m->imp;
    m->imp = i;
    return prev;
}
#include "inject_ne26.c"

static BOOL mock_orig_should_prompt(id self, SEL _cmd) {
    if (g_mock_reenter) {
        g_mock_reenter = false;
        /* Nested re-entry inside orig must pass through safely without recursion */
        return hook_should_prompt_local_auth(self, _cmd);
    }
    (void)self;
    (void)_cmd;
    return g_mock_orig_ret;
}

static void reset_counters(void) {
    g_dlopen_la_calls = 0;
    g_dlopen_mkb_calls = 0;
    g_alloc_calls = 0;
    g_init_calls = 0;
    g_can_eval_calls = 0;
    g_invalidate_calls = 0;
    g_release_calls = 0;
}

static void reset_la_cache(void) {
    g_la_ctx_cls = Nil;
    g_la_resolved = 0;
    g_la_fail_count = 0;
    g_mock_la_preloaded = false;
}

static void reset_mkb_cache(void) {
    g_mkb_fn = NULL;
    g_mkb_resolved = 0;
    g_mkb_fail_count = 0;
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

    /* Case 7a: Wave 15 reentrancy guard (nested call inside orig fails closed without infinite recursion) */
    reset_counters();
    g_mock_flag_on = true;
    g_mock_orig_ret = YES;
    g_mock_mkb_state = 3;
    g_mock_can_eval = NO;
    g_mock_err_dom = "com.apple.LocalAuthentication";
    g_mock_err_code = -10L;
    g_mock_reenter = true;
    assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == NO);
    assert(g_alloc_calls == 1 && g_invalidate_calls == 1 && g_release_calls == 1 && g_live_la_objects == 0 && g_pool_depth == 0);

    /* Case 7b: Wave 15 flag parser trailing garbage / embedded NUL / overlong token / 256B padded flag */
    assert(!rw_ne_parse_flag_text("1 trailing", 10));
    assert(!rw_ne_parse_flag_text("on\tgarbage", 10));
    assert(!rw_ne_parse_flag_text("1\0extra", 7));
    assert(!rw_ne_parse_flag_text("true_overlong_123456", 20));
    {
        char pad256[256];
        memset(pad256, ' ', sizeof(pad256));
        pad256[200] = '1';
        pad256[255] = '\n';
        assert(rw_ne_parse_flag_text(pad256, sizeof(pad256)) == true);
        pad256[201] = 'x';
        assert(rw_ne_parse_flag_text(pad256, sizeof(pad256)) == false);
    }

    /* Case 7c: Wave 15 MKB bounded retry (transient dlopen recovery + 3-attempt storm cap) */
    reset_counters();
    reset_mkb_cache();
    g_mock_mkb_dlopen_succeeds = false;
    assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == YES);
    assert(g_dlopen_mkb_calls == 1 && g_alloc_calls == 0);
    assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == YES);
    assert(g_dlopen_mkb_calls == 2 && g_alloc_calls == 0);
    /* Recover on 3rd attempt */
    g_mock_mkb_dlopen_succeeds = true;
    assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == NO);
    assert(g_dlopen_mkb_calls == 3 && g_alloc_calls == 1 && g_live_la_objects == 0);
    /* Exhaust 3 consecutive failures -> storm cap stops further dlopen calls */
    reset_counters();
    reset_mkb_cache();
    g_mock_mkb_dlopen_succeeds = false;
    for (int k = 0; k < 6; k++) {
        assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == YES);
    }
    assert(g_dlopen_mkb_calls == 3 && g_alloc_calls == 0);
    g_mock_mkb_dlopen_succeeds = true;
    reset_mkb_cache();

    /* Case 7d: Wave 15 overlong NSError.domain (>= 96 chars) fails closed cleanly with 0 leaks */
    reset_counters();
    {
        char big_dom[128];
        memset(big_dom, 'A', sizeof(big_dom) - 1);
        big_dom[sizeof(big_dom) - 1] = '\0';
        g_mock_err_dom = big_dom;
        assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == YES);
        assert(g_alloc_calls == 1 && g_invalidate_calls == 1 && g_release_calls == 1 && g_live_la_objects == 0);
        g_mock_err_dom = "com.apple.LocalAuthentication";
    }

    /* Case 7e: Wave 15 rw_ne_hook_class_method null-arg & double-hook safety */
    assert(!rw_ne_hook_class_method(NULL, "sel", (IMP)hook_should_prompt_local_auth, NULL));
    assert(!rw_ne_hook_class_method("NEUserNotification", NULL, (IMP)hook_should_prompt_local_auth, NULL));
    assert(!rw_ne_hook_class_method("NEUserNotification", "shouldPromptForLocalAuthentication", NULL, NULL));
    kMockMethod.imp = (IMP)mock_orig_should_prompt;
    IMP saved_orig = NULL;
    assert(rw_ne_hook_class_method("NEUserNotification", "shouldPromptForLocalAuthentication",
        (IMP)hook_should_prompt_local_auth, &saved_orig) == true);
    assert(saved_orig == (IMP)mock_orig_should_prompt);
    /* Second hook call must NOT overwrite saved_orig with hook_should_prompt_local_auth */
    assert(rw_ne_hook_class_method("NEUserNotification", "shouldPromptForLocalAuthentication",
        (IMP)hook_should_prompt_local_auth, &saved_orig) == true);
    assert(saved_orig == (IMP)mock_orig_should_prompt);

    /* Case 7f: Wave 16 LAContext dlopen bounded 3-attempt retry cap (no dlopen storm) */
    reset_counters();
    reset_la_cache();
    g_mock_dlopen_succeeds = false;
    for (int k = 0; k < 6; k++) {
        assert(rw_ne_alloc_init_la_context() == nil);
    }
    assert(g_dlopen_la_calls == 3 && g_alloc_calls == 0 && g_live_la_objects == 0);
    g_mock_dlopen_succeeds = true;
    reset_la_cache();

    /* Case 8: Wave 18 add_image zero-replay gate, RW_NE_VERBOSE parser & console spam cap */
    assert(!rw_ne_image_wants_probe(true, false, true, "NetworkExtension"));
    assert(!rw_ne_image_wants_probe(false, true, true, "NetworkExtension"));
    assert(!rw_ne_image_wants_probe(false, false, false, "NetworkExtension"));
    assert(!rw_ne_image_wants_probe(false, false, true, NULL));
    assert(!rw_ne_image_wants_probe(false, false, true, ""));
    assert(!rw_ne_image_wants_probe(false, false, true, "UIKitCore"));
    assert(!rw_ne_image_wants_probe(false, false, true, "LocalAuthentication"));
    assert(rw_ne_image_wants_probe(false, false, true, "NetworkExtension"));

    assert(!rw_ne_verbose_enabled(NULL));
    assert(!rw_ne_verbose_enabled(""));
    assert(!rw_ne_verbose_enabled("0"));
    assert(!rw_ne_verbose_enabled("off"));
    assert(!rw_ne_verbose_enabled("false"));
    assert(rw_ne_verbose_enabled("1"));
    assert(rw_ne_verbose_enabled("on"));
    assert(rw_ne_verbose_enabled("ON"));
    assert(rw_ne_verbose_enabled("true"));
    assert(rw_ne_verbose_enabled("TRUE"));
    assert(rw_ne_verbose_enabled("yes"));
    assert(rw_ne_verbose_enabled("YES"));

    assert(rw_ne_should_log_compat(0u, false) && rw_ne_should_log_compat(1u, false));
    assert(!rw_ne_should_log_compat(2u, false) && !rw_ne_should_log_compat(UINT32_MAX, false));
    assert(rw_ne_should_log_compat(0u, true) && rw_ne_should_log_compat(7u, true));
    assert(!rw_ne_should_log_compat(8u, true) && !rw_ne_should_log_compat(UINT32_MAX, true));

    /* Verify live hook enforces default cap (2) then verbose cap (8) with zero extra log increments */
    reset_counters();
    __atomic_store_n(&g_log_count, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ne_verbose, 0, __ATOMIC_RELEASE);
    g_mock_flag_on = true;
    g_mock_orig_ret = YES;
    g_mock_mkb_state = 3;
    g_mock_can_eval = NO;
    g_mock_err_dom = "com.apple.LocalAuthentication";
    g_mock_err_code = -1000L;
    for (int k = 0; k < 10; k++) {
        assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == NO);
    }
    assert(__atomic_load_n(&g_log_count, __ATOMIC_ACQUIRE) == RW_NE_COMPAT_LOG_CAP_DEFAULT);
    assert(g_live_la_objects == 0 && g_pool_depth == 0);
    __atomic_store_n(&g_ne_verbose, 1, __ATOMIC_RELEASE);
    for (int k = 0; k < 12; k++) {
        assert(hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication") == NO);
    }
    assert(__atomic_load_n(&g_log_count, __ATOMIC_ACQUIRE) == RW_NE_COMPAT_LOG_CAP_VERBOSE);
    assert(g_live_la_objects == 0 && g_pool_depth == 0);

    puts("ASAN_NE26_MOCK_OBJC_PASS");
    return 0;
}
"""
    tramp_code = r"""
#include <stdint.h>
extern uintptr_t rw_mock_objc_dispatch(void *self, const char *sel, long a0, void **a1);
static uintptr_t rw_mock_msgsend_fn(void *self, const char *sel, long a0, void **a1) {
    return rw_mock_objc_dispatch(self, sel, a0, a1);
}
void *const rw_mock_msgsend_addr = (void *)&rw_mock_msgsend_fn;
"""
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "t_ne26_mock.c"
        tramp = Path(td) / "t_msgsend.c"
        exe = Path(td) / "t_ne26_mock"
        src.write_text(c_code, encoding="utf-8")
        tramp.write_text(tramp_code, encoding="utf-8")
        flags = ["-O1", "-g", "-Wall", "-Wextra", "-Wformat=2", "-Wno-cast-function-type", "-Werror", f"-I{REPO / 'userland'}"]
        if os.name != "nt":
            flags += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
            if "clang" in Path(cc).name:
                # Apple's objc_msgSend is an assembly ABI trampoline cast per selector; disable only C function-ptr check for mock
                flags += ["-fno-sanitize=function"]
        subprocess.run([cc, *flags, str(src), str(tramp), "-o", str(exe)], check=True)
        r = subprocess.run([str(exe)], capture_output=True, text=True)
        assert r.returncode == 0, f"t_ne26_mock failed ({r.returncode}):\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
        assert "ASAN_NE26_MOCK_OBJC_PASS" in r.stdout
    print(f"  PASS: ASan+UBSan ({Path(cc).name}) mock-ObjC-runtime verified (0 createLAContext, 0 leaks, Wave 15 guards)")


def gate2b_tsan_concurrent_net_switch(cc: str) -> None:
    if os.name == "nt":
        return
    print(f"[3/4] TSan ({Path(cc).name}) 8-thread concurrent en0/pdp_ip0/en1 switch stress gate...")
    c_code = r"""
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include <assert.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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

struct mock_class { const char *name; };
struct mock_la_ctx { int magic; int refcnt; int invalidated; };
struct mock_err { const char *domain; long code; };

static struct mock_class kClsNEUserNotification = { "NEUserNotification" };
static struct mock_class kClsLAContext = { "LAContext" };
static struct mock_err kErrNoPass = { "com.apple.LocalAuthentication", -10L };
static struct mock_err kErrUnknown = { "com.apple.LocalAuthentication", -1000L };

static volatile int g_la_loaded = 0;
static volatile int g_dlopen_la_cnt = 0;
static volatile int g_dlopen_mkb_cnt = 0;
static volatile int g_live_la = 0;
static volatile int g_mkb_state_atomic = 3;
static _Thread_local int t_pool_depth = 0;
static char g_flag_file_path[256];
static uid_t g_test_uid = 0;

static int mock_mkb_get_lock_state(CFDictionaryRef opts) {
    (void)opts;
    return __atomic_load_n(&g_mkb_state_atomic, __ATOMIC_RELAXED);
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
    (void)mode;
    if (path != NULL && strstr(path, "MobileKeyBag") != NULL) {
        __atomic_fetch_add(&g_dlopen_mkb_cnt, 1, __ATOMIC_RELAXED);
        return (void *)0x1001;
    }
    if (path != NULL && strstr(path, "LocalAuthentication") != NULL) {
        __atomic_fetch_add(&g_dlopen_la_cnt, 1, __ATOMIC_RELAXED);
        __atomic_store_n(&g_la_loaded, 1, __ATOMIC_RELEASE);
        return (void *)0x2002;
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
    if (strcmp(name, "LAContext") == 0) return __atomic_load_n(&g_la_loaded, __ATOMIC_ACQUIRE) ? &kClsLAContext : Nil;
    return Nil;
}
static SEL sel_registerName(const char *name) { return name; }
static void *objc_autoreleasePoolPush(void) {
    t_pool_depth++;
    return (void *)(uintptr_t)t_pool_depth;
}
static void objc_autoreleasePoolPop(void *pool) {
    assert(t_pool_depth > 0 && pool == (void *)(uintptr_t)t_pool_depth);
    t_pool_depth--;
}
extern void *const rw_mock_msgsend_addr;
#define objc_msgSend rw_mock_msgsend_addr
uintptr_t rw_mock_objc_dispatch(id self, SEL sel, long a0, id *a1) {
    if (self == nil) return 0;
    if (strcmp(sel, "alloc") == 0) {
        struct mock_la_ctx *obj = (struct mock_la_ctx *)calloc(1, sizeof(*obj));
        assert(obj != NULL);
        obj->magic = 0x4C414354;
        obj->refcnt = 1;
        __atomic_fetch_add(&g_live_la, 1, __ATOMIC_RELAXED);
        return (uintptr_t)obj;
    }
    if (strcmp(sel, "init") == 0) return (uintptr_t)self;
    if (strcmp(sel, "canEvaluatePolicy:error:") == 0) {
        long policy = a0;
        id *err_out = a1;
        assert(policy == 2L);
        if (err_out != NULL) {
            *err_out = ((uintptr_t)self & 16u) ? (id)&kErrUnknown : (id)&kErrNoPass;
        }
        return (uintptr_t)NO;
    }
    if (strcmp(sel, "domain") == 0) return (uintptr_t)((struct mock_err *)self)->domain;
    if (strcmp(sel, "code") == 0) return (uintptr_t)((struct mock_err *)self)->code;
    if (strcmp(sel, "invalidate") == 0) {
        struct mock_la_ctx *obj = (struct mock_la_ctx *)self;
        assert(obj->magic == 0x4C414354 && obj->refcnt > 0);
        obj->invalidated++;
        return 0;
    }
    if (strcmp(sel, "release") == 0) {
        struct mock_la_ctx *obj = (struct mock_la_ctx *)self;
        assert(obj->magic == 0x4C414354 && obj->refcnt > 0);
        obj->refcnt--;
        if (obj->refcnt == 0) {
            __atomic_fetch_sub(&g_live_la, 1, __ATOMIC_RELAXED);
            free(obj);
        }
        return 0;
    }
    abort();
}

static bool rw_ne_read_flag_file_uid(const char *path, uid_t req_uid);
static bool rw_ne_compat_flag_enabled(void) {
    return rw_ne_read_flag_file_uid(g_flag_file_path, g_test_uid);
}

#define RW_NE_HOST_TEST 1
#define RW_NE_MOCK_OBJC_TEST 1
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

static BOOL mock_orig_yes(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return YES;
}

static void *worker_fn(void *arg) {
    int tid = (int)(intptr_t)arg;
    for (int i = 0; i < 600; i++) {
        /* Simulate en0 / pdp_ip0 / en1 handoff churn with passcode state toggle */
        if ((i % 97) == 0 && tid == 0) {
            __atomic_store_n(&g_mkb_state_atomic, ((i / 97) & 1) ? 0 : 3, __ATOMIC_RELAXED);
        }
        BOOL r = hook_should_prompt_local_auth((id)&kClsNEUserNotification, "shouldPromptForLocalAuthentication");
        (void)r;
        assert(!rw_ne_image_wants_probe(true, false, true, "NetworkExtension"));
        assert(rw_ne_image_wants_probe(false, false, true, "NetworkExtension"));
        assert(t_pool_depth == 0);
    }
    return NULL;
}

int main(void) {
    (void)rw_ne_hook_class_method;
    char dir[] = "/tmp/rw_ne26_tsan_XXXXXX";
    assert(mkdtemp(dir) != NULL);
    snprintf(g_flag_file_path, sizeof(g_flag_file_path), "%s/flag", dir);
    g_test_uid = geteuid();
    int fd = open(g_flag_file_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0 && write(fd, "1\n", 2) == 2 && fchmod(fd, 0644) == 0);
    close(fd);

    __atomic_store_n(&g_orig_should_prompt, (IMP)mock_orig_yes, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ne_verbose, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_log_count, 0u, __ATOMIC_RELEASE);

    pthread_t th[8];
    for (int i = 0; i < 8; i++) {
        assert(pthread_create(&th[i], NULL, worker_fn, (void *)(intptr_t)i) == 0);
    }
    for (int i = 0; i < 8; i++) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    assert(__atomic_load_n(&g_live_la, __ATOMIC_ACQUIRE) == 0);
    assert(__atomic_load_n(&g_dlopen_la_cnt, __ATOMIC_ACQUIRE) == 1);
    assert(__atomic_load_n(&g_dlopen_mkb_cnt, __ATOMIC_ACQUIRE) == 1);
    uint32_t lc = __atomic_load_n(&g_log_count, __ATOMIC_ACQUIRE);
    assert(lc >= RW_NE_COMPAT_LOG_CAP_DEFAULT && lc <= RW_NE_COMPAT_LOG_CAP_DEFAULT + 8u);

    unlink(g_flag_file_path);
    rmdir(dir);
    puts("TSAN_NE26_CONCURRENT_PASS");
    return 0;
}
"""
    tramp_code = r"""
#include <stdint.h>
extern uintptr_t rw_mock_objc_dispatch(void *self, const char *sel, long a0, void **a1);
static uintptr_t rw_mock_msgsend_fn(void *self, const char *sel, long a0, void **a1) {
    return rw_mock_objc_dispatch(self, sel, a0, a1);
}
void *const rw_mock_msgsend_addr = (void *)&rw_mock_msgsend_fn;
"""
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "t_ne26_tsan.c"
        tramp = Path(td) / "t_msgsend.c"
        exe = Path(td) / "t_ne26_tsan"
        src.write_text(c_code, encoding="utf-8")
        tramp.write_text(tramp_code, encoding="utf-8")
        flags = [
            "-O1", "-g", "-Wall", "-Wextra", "-Wformat=2", "-Wno-cast-function-type", "-Werror",
            "-pthread", "-fsanitize=thread", "-fno-omit-frame-pointer",
            f"-I{REPO / 'userland'}",
        ]
        subprocess.run([cc, *flags, str(src), str(tramp), "-o", str(exe)], check=True)
        r = run_tsan_exe(exe)
        assert r.returncode == 0, f"t_ne26_tsan failed ({r.returncode}):\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
        assert "TSAN_NE26_CONCURRENT_PASS" in r.stdout
    print(f"  PASS: TSan ({Path(cc).name}) 8-thread concurrent switch stress verified (0 races, 0 leaks)")


def gate3_optional_arm64e_cross_verify() -> None:
    xnu_clang = Path("/root/hakios-nx789j/host-bin/xnu-clang")
    ios_sdk = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
    codesign = Path("/root/hakios-nx789j/host-bin/codesign")
    otool = Path("/opt/unixnu-linux/CommandLineTools/usr/bin/otool")
    if not (xnu_clang.exists() and ios_sdk.is_dir() and codesign.exists() and otool.exists()):
        print("[4/4] Skipping arm64e cross-build gate (iOS SDK/xnu-clang not present on this host)")
        return
    print("[4/4] Cross-compiling arm64e PAC00 libredwood26_ne.dylib & auditing binary/strings/zlib...")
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
        assert "NetworkExtension" in st_out
        assert "RW_NE_VERBOSE" in st_out
        assert "annibale" not in st_out.lower()
        raw = out_dylib.read_bytes()
        zlen = len(zlib.compress(raw, 9))
        assert zlen <= 12288, f"libredwood26_ne.dylib zlib={zlen} > 12288"
        print(f"  PASS: arm64e PAC00 libredwood26_ne.dylib verified ({len(raw)} B, zlib={zlen} B <= 12288, 0 createLAContext)")


def main() -> int:
    gate1_static_no_create_la_context()
    for cc in pick_ccs():
        gate2_asan_mock_objc_runtime(cc)
        gate2b_tsan_concurrent_net_switch(cc)
    gate3_optional_arm64e_cross_verify()
    print("TEST_NE26_HOST_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
