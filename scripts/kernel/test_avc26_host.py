#!/usr/bin/env python3
"""Host ASan+UBSan, mock ObjC runtime, and arm64e PAC00 cross-compile tests for inject_avc26.c
(NX789J iOS 26.6.2 FaceTime / AVConference EncoderUsage=0 + non-RVRA/non-CH1 FLS2 + H.264 lock).

Runs offline on xiaoxin / Linux without touching the device.
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zlib

REPO = Path(__file__).resolve().parents[2]
AVC_C = REPO / "userland/inject_avc26.c"
INIT_C = REPO / "userland/init.c"
PACK_PY = REPO / "scripts/pack/pack_t155_full_platform.py"
SELF_PY = Path(__file__).resolve()


def run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def gate1_static_and_lf() -> None:
    print("=== Gate 1: Pure-LF (CR=0), zero PII & zero PrivateFrameworks/vm_protect ===")
    for p in (AVC_C, INIT_C, PACK_PY, SELF_PY):
        assert p.is_file(), f"Missing {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"

    txt = AVC_C.read_text(encoding="utf-8")
    assert "annibale" not in txt.lower(), "Forbidden PII token"
    assert "PrivateFrameworks" not in txt, "Must not reference PrivateFrameworks"
    assert "vm_protect" not in txt, "Must not call vm_protect"
    assert "VCModeSpecificHardwareSettings" in txt
    assert "encoderUsageTypeWithHardwareSettingsMode:" in txt
    assert "featureListStringFixedPositionH264" in txt
    assert "VCVideoTransmitterConfig" in txt
    assert "VCVideoStreamConfig" in txt
    assert "FLS2;|CR;FA;POS;HTS;EOD;RR;QP;SW;" in txt

    init_txt = INIT_C.read_text(encoding="utf-8")
    assert '"/tunings/AID8021/AU"' in init_txt
    assert '"/Library/Audio/Tunings/AID8021/AU"' in init_txt
    print("  PASS: static invariants & CR=0 verified.")


def gate2_pure_c_asan_ubsan() -> None:
    print("=== Gate 2: Host ASan+UBSan pure-C unit tests on inject_avc26.c helpers ===")
    harness = f"""
#define RW_AVC_HOST_TEST 1
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "{AVC_C.as_posix()}"

int main(void) {{
    char out[512];
    char tiny[8];

    /* 1. Process gating */
    assert(rw_avc_is_target_process("avconferenced") == true);
    assert(rw_avc_is_target_process("FaceTime") == false);
    assert(rw_avc_is_target_process("SpringBoard") == false);
    assert(rw_avc_is_target_process("") == false);
    assert(rw_avc_is_target_process(NULL) == false);

    /* 2. Env opt-out */
    assert(rw_avc_env_enabled(NULL) == true);
    assert(rw_avc_env_enabled("") == true);
    assert(rw_avc_env_enabled("1") == true);
    assert(rw_avc_env_enabled("on") == true);
    assert(rw_avc_env_enabled("0") == false);
    assert(rw_avc_env_enabled("off") == false);
    assert(rw_avc_env_enabled("OFF") == false);
    assert(rw_avc_env_enabled("false") == false);
    assert(rw_avc_env_enabled("FALSE") == false);
    assert(rw_avc_env_enabled("no") == false);
    assert(rw_avc_env_enabled("NO") == false);

    /* 3. Image observer filter */
    assert(rw_avc_image_wants_probe(false, false, true, "AVConference") == true);
    assert(rw_avc_image_wants_probe(true, false, true, "AVConference") == false);
    assert(rw_avc_image_wants_probe(false, true, true, "AVConference") == false);
    assert(rw_avc_image_wants_probe(false, false, false, "AVConference") == false);
    assert(rw_avc_image_wants_probe(false, false, true, "VideoProcessing") == false);
    assert(rw_avc_image_wants_probe(false, false, true, NULL) == false);

    /* 4. EncoderUsage mapping (all modes -> 0, verified table[0]==0 in AVConference) */
    for (uint32_t u = 0; u < 64u; u++) {{
        assert(rw_avc_map_encoder_usage(u) == 0u);
    }}

    /* 5. FLS2 sanitization: stock iPhone 16 Pro (usage=1) and Apple usage=0 native FLS2 */
    assert(rw_avc_sanitize_fls2(
        "FLS2;RVRA1;CH1;CR;FA;|RVRA1;CH1;CR;FA;POS;HTS;EOD;RR;QP;SW;;",
        out, sizeof(out)) == true);
    assert(strcmp(out, "FLS2;|CR;FA;POS;HTS;EOD;RR;QP;SW;") == 0);

    assert(rw_avc_sanitize_fls2(
        "FLS2;|RVRA1;CH1;CR;FA;POS;HTS;EOD;RR;QP;SW;;",
        out, sizeof(out)) == true);
    assert(strcmp(out, "FLS2;|CR;FA;POS;HTS;EOD;RR;QP;SW;") == 0);

    /* VRAE also stripped; AR/XR preserved verbatim */
    assert(rw_avc_sanitize_fls2(
        "FLS2;RVRA1;VRAE;CH1;CR;|RVRA1;VRAE;CH1;CR;FA;AR:812/375,375/812;XR:3/2,2/3;",
        out, sizeof(out)) == true);
    assert(strcmp(out, "FLS2;|CR;FA;AR:812/375,375/812;XR:3/2,2/3;") == 0);

    /* Screen share SW preserved; TX emptied */
    assert(rw_avc_sanitize_fls2("FLS2;SW;|SW;", out, sizeof(out)) == true);
    assert(strcmp(out, "FLS2;|SW;") == 0);

    /* All RX tokens stripped -> NEVER emit empty "FLS2;|" (crashes NegotiationBitField_Create) */
    assert(rw_avc_sanitize_fls2("FLS2;RVRA1;CH1;|RVRA1;VRAE;CH1;", out, sizeof(out)) == true);
    assert(strcmp(out, "FLS2;|FA;") == 0);
    assert(rw_avc_sanitize_fls2("FLS2;|", out, sizeof(out)) == true);
    assert(strcmp(out, "FLS2;|FA;") == 0);

    /* Malformed / NULL -> canonical safe FLS2 */
    assert(rw_avc_sanitize_fls2(NULL, out, sizeof(out)) == true);
    assert(strcmp(out, "FLS2;|CR;FA;POS;HTS;EOD;RR;QP;SW;") == 0);
    assert(rw_avc_sanitize_fls2("FLS;", out, sizeof(out)) == true);
    assert(strcmp(out, "FLS2;|CR;FA;POS;HTS;EOD;RR;QP;SW;") == 0);
    assert(rw_avc_sanitize_fls2("FLS2;RVRA1;CH1;", out, sizeof(out)) == true);
    assert(strcmp(out, "FLS2;|CR;FA;POS;HTS;EOD;RR;QP;SW;") == 0);

    /* Tiny buffer rejection & NULL output safety */
    assert(rw_avc_sanitize_fls2("FLS2;|CR;FA;", tiny, sizeof(tiny)) == false);
    assert(rw_avc_sanitize_fls2("FLS2;|CR;FA;", NULL, 64) == false);
    assert(rw_avc_sanitize_fls2("FLS2;|CR;FA;", out, 0) == false);

    /* 6. FLS1 sanitization */
    assert(rw_avc_sanitize_fls1("FLS;RVRA1;CH1;", out, sizeof(out)) == true);
    assert(strcmp(out, "FLS;") == 0);
    assert(rw_avc_sanitize_fls1(NULL, out, sizeof(out)) == true);
    assert(strcmp(out, "FLS;") == 0);

    printf("AVC26_PURE_C_ASAN_UBSAN_PASS\\n");
    return 0;
}}
"""
    cc = shutil.which("clang") or shutil.which("gcc")
    assert cc, "No host C compiler found"
    with tempfile.TemporaryDirectory(prefix="avc26_host_") as td:
        src = Path(td) / "test_pure.c"
        exe = Path(td) / "test_pure"
        src.write_text(harness, encoding="utf-8")
        run([cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Wformat=2", "-Werror",
             "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(src), "-o", str(exe)])
        res = run([str(exe)])
        assert "AVC26_PURE_C_ASAN_UBSAN_PASS" in res.stdout
        print("  PASS: " + res.stdout.strip())


def gate3_mock_objc_asan_ubsan() -> None:
    print("=== Gate 3: Host ASan+UBSan mock ObjC runtime test (all 13 hooks + opt-out) ===")
    harness = f"""
#define _POSIX_C_SOURCE 200809L
#define RW_AVC_HOST_TEST 1
#define RW_AVC_MOCK_OBJC_TEST 1
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef signed char BOOL;
#define YES ((BOOL)1)
#define NO  ((BOOL)0)
typedef void *id;
typedef const char *SEL;
typedef void (*IMP)(void);
typedef struct mock_class *Class;
typedef struct mock_method *Method;
#define Nil ((Class)0)
#define nil ((id)0)

typedef const void *CFTypeRef;
typedef struct mock_cfstr {{
    int magic;
    char text[512];
}} mock_cfstr_t;
typedef const mock_cfstr_t *CFStringRef;
typedef long CFIndex;
typedef unsigned long CFTypeID;
#define kCFAllocatorDefault ((void *)0)
#define kCFStringEncodingUTF8 0x08000100u
#define MOCK_CFSTR_MAGIC 0x43465354

static CFTypeID CFStringGetTypeID(void) {{ return 42ul; }}
static CFTypeID CFGetTypeID(CFTypeRef r) {{
    if (!r) return 0ul;
    return (((const mock_cfstr_t *)r)->magic == MOCK_CFSTR_MAGIC) ? 42ul : 1ul;
}}
static int CFStringGetCString(CFStringRef s, char *buf, CFIndex cap, unsigned int enc) {{
    (void)enc;
    if (!s || s->magic != MOCK_CFSTR_MAGIC || !buf || cap <= 0) return 0;
    size_t n = strlen(s->text);
    if ((CFIndex)(n + 1u) > cap) return 0;
    memcpy(buf, s->text, n + 1u);
    return 1;
}}
static mock_cfstr_t g_alloc_pool[64];
static size_t g_alloc_used = 0;
static CFStringRef CFStringCreateWithCString(void *alloc, const char *cstr, unsigned int enc) {{
    (void)alloc; (void)enc;
    assert(g_alloc_used < 64u);
    mock_cfstr_t *m = &g_alloc_pool[g_alloc_used++];
    m->magic = MOCK_CFSTR_MAGIC;
    snprintf(m->text, sizeof(m->text), "%s", cstr);
    return m;
}}
static CFStringRef mock_cfstr_lit(const char *s) {{
    for (size_t i = 0; i < g_alloc_used; i++) {{
        if (strcmp(g_alloc_pool[i].text, s) == 0) return &g_alloc_pool[i];
    }}
    return CFStringCreateWithCString(NULL, s, kCFStringEncodingUTF8);
}}
#define CFSTR(s) mock_cfstr_lit(s)

struct mock_method {{
    const char *sel;
    IMP imp;
    const char *types;
}};
struct mock_class {{
    const char *name;
    struct mock_class *super_cls;
    struct mock_class *meta_cls;
    struct mock_method methods[16];
    size_t n_methods;
}};

static struct mock_class g_classes[16];
static size_t g_n_classes = 0;

static Class mock_reg_class(const char *name, Class super_cls) {{
    Class c = &g_classes[g_n_classes++];
    Class m = &g_classes[g_n_classes++];
    memset(c, 0, sizeof(*c));
    memset(m, 0, sizeof(*m));
    c->name = name;
    c->super_cls = super_cls;
    c->meta_cls = m;
    m->name = name;
    m->super_cls = super_cls ? super_cls->meta_cls : NULL;
    return c;
}}
static void mock_add_m(Class c, const char *sel, IMP imp) {{
    c->methods[c->n_methods].sel = sel;
    c->methods[c->n_methods].imp = imp;
    c->methods[c->n_methods].types = "v@:";
    c->n_methods++;
}}

static Class objc_getClass(const char *name) {{
    for (size_t i = 0; i < g_n_classes; i += 2) {{
        if (strcmp(g_classes[i].name, name) == 0) return &g_classes[i];
    }}
    return Nil;
}}
static SEL sel_registerName(const char *name) {{ return name; }}
static Class object_getClass(id obj) {{ return ((Class)obj)->meta_cls; }}
static Class class_getSuperclass(Class c) {{ return c ? c->super_cls : Nil; }}
static Method class_getInstanceMethod(Class c, SEL sel) {{
    while (c) {{
        for (size_t i = 0; i < c->n_methods; i++) {{
            if (strcmp(c->methods[i].sel, sel) == 0) return &c->methods[i];
        }}
        c = c->super_cls;
    }}
    return NULL;
}}
static Method class_getClassMethod(Class c, SEL sel) {{
    return c ? class_getInstanceMethod(c->meta_cls, sel) : NULL;
}}
static IMP method_getImplementation(Method m) {{ return m ? m->imp : NULL; }}
static const char *method_getTypeEncoding(Method m) {{ return m ? m->types : ""; }}
static void method_setImplementation(Method m, IMP imp) {{ m->imp = imp; }}
static BOOL class_addMethod(Class c, SEL sel, IMP imp, const char *types) {{
    (void)types;
    mock_add_m(c, sel, imp);
    return YES;
}}

#include "{AVC_C.as_posix()}"

static uint32_t g_stored_tx_usage = 99u;
static uint32_t g_stored_stream_usage = 99u;

static uint32_t orig_usage_for_mode(id s, SEL c, unsigned char mode) {{
    (void)s; (void)c; return mode == 1 ? 1u : 42u;
}}
static id orig_fls2_h264(id s, SEL c) {{
    (void)s; (void)c; return (id)CFSTR("FLS2;RVRA1;CH1;CR;FA;|RVRA1;CH1;CR;FA;POS;HTS;EOD;RR;QP;SW;;");
}}
static id orig_fls2_hevc(id s, SEL c) {{
    (void)s; (void)c; return (id)CFSTR("FLS2;RVRA1;VRAE;CH1;|RVRA1;VRAE;CH1;FA;SW;");
}}
static id orig_fls1_h264(id s, SEL c) {{ (void)s; (void)c; return (id)CFSTR("FLS;RVRA1;"); }}
static id orig_fls1_hevc(id s, SEL c) {{ (void)s; (void)c; return (id)CFSTR("FLS;RVRA1;"); }}
static BOOL orig_yes(id s, SEL c) {{ (void)s; (void)c; return YES; }}
static uint32_t orig_tx_get(id s, SEL c) {{ (void)s; (void)c; return g_stored_tx_usage; }}
static void orig_tx_set(id s, SEL c, uint32_t u) {{ (void)s; (void)c; g_stored_tx_usage = u; }}
static uint32_t orig_st_get(id s, SEL c) {{ (void)s; (void)c; return g_stored_stream_usage; }}
static void orig_st_set(id s, SEL c, uint32_t u) {{ (void)s; (void)c; g_stored_stream_usage = u; }}

int main(void) {{
    /* Before AVConference classes exist -> 0 hooks armed */
    assert(rw_avc_try_arm_hooks(false) == 0);

    Class mode_cls = mock_reg_class("VCModeSpecificHardwareSettings", Nil);
    mock_add_m(mode_cls->meta_cls, "encoderUsageTypeWithHardwareSettingsMode:", (IMP)orig_usage_for_mode);
    mock_add_m(mode_cls, "featureListStringFixedPositionH264", (IMP)orig_fls2_h264);
    mock_add_m(mode_cls, "featureListStringFixedPositionHEVC", (IMP)orig_fls2_hevc);
    mock_add_m(mode_cls, "featureListStringH264", (IMP)orig_fls1_h264);
    mock_add_m(mode_cls, "featureListStringHEVC", (IMP)orig_fls1_hevc);
    mock_add_m(mode_cls, "vcpSupportsHEVCEncoder", (IMP)orig_yes);
    mock_add_m(mode_cls, "vcpSupportsHEVCDecoder", (IMP)orig_yes);
    mock_add_m(mode_cls, "supportVCPEncoderHEVC", (IMP)orig_yes);
    mock_add_m(mode_cls, "supportVCPDecoderHEVC", (IMP)orig_yes);

    Class tx_cls = mock_reg_class("VCVideoTransmitterConfig", Nil);
    mock_add_m(tx_cls, "encoderUsage", (IMP)orig_tx_get);
    mock_add_m(tx_cls, "setEncoderUsage:", (IMP)orig_tx_set);

    Class st_cls = mock_reg_class("VCVideoStreamConfig", Nil);
    mock_add_m(st_cls, "encoderUsage", (IMP)orig_st_get);
    mock_add_m(st_cls, "setEncoderUsage:", (IMP)orig_st_set);

    assert(rw_avc_try_arm_hooks(true) == 13);
    /* Idempotent second call */
    assert(rw_avc_try_arm_hooks(true) == 13);

    /* Active hooks */
    uint32_t u = ((rw_avc_usage_mode_fn_t)method_getImplementation(
        class_getClassMethod(mode_cls, "encoderUsageTypeWithHardwareSettingsMode:")))(NULL, NULL, 1);
    assert(u == 0u);

    CFStringRef s2 = (CFStringRef)((rw_avc_fls_getter_fn_t)method_getImplementation(
        class_getInstanceMethod(mode_cls, "featureListStringFixedPositionH264")))(NULL, NULL);
    assert(strcmp(s2->text, "FLS2;|CR;FA;POS;HTS;EOD;RR;QP;SW;") == 0);

    CFStringRef s2h = (CFStringRef)((rw_avc_fls_getter_fn_t)method_getImplementation(
        class_getInstanceMethod(mode_cls, "featureListStringFixedPositionHEVC")))(NULL, NULL);
    assert(strcmp(s2h->text, "FLS2;|FA;SW;") == 0);
    /* Second call hits intern cache (same pointer) */
    CFStringRef s2h_again = (CFStringRef)((rw_avc_fls_getter_fn_t)method_getImplementation(
        class_getInstanceMethod(mode_cls, "featureListStringFixedPositionHEVC")))(NULL, NULL);
    assert(s2h_again == s2h);

    CFStringRef s1 = (CFStringRef)((rw_avc_fls_getter_fn_t)method_getImplementation(
        class_getInstanceMethod(mode_cls, "featureListStringH264")))(NULL, NULL);
    assert(strcmp(s1->text, "FLS;") == 0);

    assert(((BOOL (*)(id, SEL))method_getImplementation(
        class_getInstanceMethod(mode_cls, "vcpSupportsHEVCEncoder")))(NULL, NULL) == NO);
    assert(((BOOL (*)(id, SEL))method_getImplementation(
        class_getInstanceMethod(mode_cls, "vcpSupportsHEVCDecoder")))(NULL, NULL) == NO);
    assert(((BOOL (*)(id, SEL))method_getImplementation(
        class_getInstanceMethod(mode_cls, "supportVCPEncoderHEVC")))(NULL, NULL) == NO);
    assert(((BOOL (*)(id, SEL))method_getImplementation(
        class_getInstanceMethod(mode_cls, "supportVCPDecoderHEVC")))(NULL, NULL) == NO);

    ((rw_avc_u32_setter_fn_t)method_getImplementation(
        class_getInstanceMethod(tx_cls, "setEncoderUsage:")))(NULL, NULL, 2u);
    assert(g_stored_tx_usage == 0u);
    g_stored_tx_usage = 2u;
    assert(((rw_avc_u32_getter_fn_t)method_getImplementation(
        class_getInstanceMethod(tx_cls, "encoderUsage")))(NULL, NULL) == 0u);

    ((rw_avc_u32_setter_fn_t)method_getImplementation(
        class_getInstanceMethod(st_cls, "setEncoderUsage:")))(NULL, NULL, 6u);
    assert(g_stored_stream_usage == 0u);
    g_stored_stream_usage = 6u;
    assert(((rw_avc_u32_getter_fn_t)method_getImplementation(
        class_getInstanceMethod(st_cls, "encoderUsage")))(NULL, NULL) == 0u);

    /* Disabled passthrough check */
    __atomic_store_n(&g_avc_enabled, 0, __ATOMIC_RELEASE);
    assert(((rw_avc_usage_mode_fn_t)method_getImplementation(
        class_getClassMethod(mode_cls, "encoderUsageTypeWithHardwareSettingsMode:")))(NULL, NULL, 1) == 1u);
    assert(((BOOL (*)(id, SEL))method_getImplementation(
        class_getInstanceMethod(mode_cls, "vcpSupportsHEVCEncoder")))(NULL, NULL) == YES);
    assert(((rw_avc_u32_getter_fn_t)method_getImplementation(
        class_getInstanceMethod(tx_cls, "encoderUsage")))(NULL, NULL) == 2u);

    printf("AVC26_MOCK_OBJC_ASAN_UBSAN_PASS\\n");
    return 0;
}}
"""
    cc = shutil.which("clang") or shutil.which("gcc")
    assert cc, "No host C compiler found"
    with tempfile.TemporaryDirectory(prefix="avc26_objc_") as td:
        src = Path(td) / "test_objc.c"
        exe = Path(td) / "test_objc"
        src.write_text(harness, encoding="utf-8")
        run([cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Wformat=2", "-Werror",
             "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(src), "-o", str(exe), "-lpthread"])
        res = run([str(exe)])
        assert "AVC26_MOCK_OBJC_ASAN_UBSAN_PASS" in res.stdout
        print("  PASS: " + res.stdout.strip())


def gate4_arm64e_cross_compile() -> None:
    print("=== Gate 4: arm64e PAC00 cross-compile (-Oz -Wall -Wextra -Wformat=2 -Werror) + codesign ===")
    xnu_clang = shutil.which("xnu-clang") or "/root/hakios-nx789j/host-bin/xnu-clang"
    ios_sdk = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
    codesign = "/root/hakios-nx789j/host-bin/codesign"
    otool = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
    strip_bin = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
    if not (Path(xnu_clang).is_file() and ios_sdk.is_dir()):
        print("  SKIP Gate 4 (iOS SDK / xnu-clang not present on this host)")
        return
    with tempfile.TemporaryDirectory(prefix="avc26_arm64e_") as td:
        out = Path(td) / "libredwood26_avc.dylib"
        env = dict(os.environ)
        env["PATH"] = f"/root/hakios-nx789j/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:{env.get('PATH', '')}"
        res = subprocess.run([
            xnu_clang, "-arch", "arm64e", "-isysroot", str(ios_sdk), "-miphoneos-version-min=26.0",
            "-Oz", "-dynamiclib", "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-install_name", "/redwood/lib/libredwood26_avc.dylib",
            "-framework", "CoreFoundation", "-lobjc",
            str(AVC_C), "-o", str(out),
        ], env=env, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"arm64e compile failed:\n{res.stdout}\n{res.stderr}")
        subprocess.run([strip_bin, "-x", str(out)], env=env, check=True)
        subprocess.run([codesign, "-f", "-s", "-", str(out)], env=env, check=True)
        subprocess.run([codesign, "-v", str(out)], env=env, check=True)
        f_out = run(["file", str(out)]).stdout
        assert "arm64e (caps: PAC00)" in f_out, f"Unexpected arch: {f_out}"
        ot_out = run([otool, "-L", str(out)]).stdout
        assert "/redwood/lib/libredwood26_avc.dylib" in ot_out
        assert "PrivateFrameworks" not in ot_out, f"Forbidden PrivateFrameworks dep:\n{ot_out}"
        raw = out.read_bytes()
        zsz = len(zlib.compress(raw, 9))
        assert zsz <= 12288, f"zlib size too large: {zsz} > 12288"
        print(f"  PASS: libredwood26_avc.dylib arm64e PAC00 ({len(raw)} B raw, {zsz} B zlib <= 12288 B, 0 PrivateFrameworks)")


def main() -> int:
    gate1_static_and_lf()
    gate2_pure_c_asan_ubsan()
    gate3_mock_objc_asan_ubsan()
    gate4_arm64e_cross_compile()
    print("ALL_AVC26_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
