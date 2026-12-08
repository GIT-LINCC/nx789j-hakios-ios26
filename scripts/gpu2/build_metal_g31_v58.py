#!/usr/bin/env python3
"""v58 Wave 24 RedwoodMetal_gpu31 builder (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of `RedwoodMetal_gpu30`, preserving the EXACT frozen 6-file `metal2vulkan`
baseline (`NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb` -> ZERO cold `gpu-prime`, ZERO new
boot-args!) and reusing the verified Rust staticlib `libnative_metal_bridge_gpu28.a`:

  - M27-1..M30-3 (preserved): Dynamic compute-barrier TG cap, O(1) dispatch_variant probe,
      two-tier ArgumentBufferLayout cache, lock-free `familyForCaller()` + `supportsFamily:` cache,
      quiet RO system foreign archive, and expected `FailOnBinaryArchiveMiss` fast-path.
  - M31-1 (NEW, `NativeBridgeMetalFrontend.mm` — CoreImage `CIKernelMetalLib.h` & `MTLCompileOptions` Parity):
      * Root cause proven on live silicon (`v58-wave24-diag-usb23e` COM6 L5898-5901) + iOS 26.6.2
        `CoreImage.framework` (`dyld_shared_cache_arm64e.09` @56726995..56823402):
        `CoreImage` prepends its self-contained 1246-line runtime header (`CIKernelMetalLib.h` +
        `CIKernelMetalLibPrivate.h` + runtime stdlib) into `program_source` and calls
        `[options setAdditionalCompilerArguments:@"-w -D_BUILDING_CORE_IMAGE_LIB_ -D__BUILDING_RUNTIME_COMPILE_HEADER__"]`.
        Because `compileArguments()` ignored `options.additionalCompilerArguments`, `MTLCompiler 32023`
        evaluated `#ifndef __BUILDING_RUNTIME_COMPILE_HEADER__` at `program_source:419` and hit
        `program_source:420:10: fatal error: 'CIKernelMetalLib.h' file not found`.
      * Forwards `options.additionalCompilerArguments` (sanitized via pure-C++17
        `m31SanitizeAdditionalCompilerArgs()`, supporting both `NSString` and `NSArray<NSString *>`)
        plus guarded Apple `Metal.framework` selectors (`compileSymbolVisibility`,
        `allowReferencingUndefinedSymbols`, `maxTotalThreadsPerThreadgroup`) and `NSNull`-safe
        `preprocessorMacros`.
      * Adds belt-and-suspenders `m31NeedsCoreImageRuntimeHeaderDefines(source, args)` fallback when
        a caller passes CoreImage's self-contained runtime header (`CIKERNELMETALLIB_H` +
        `CIKERNELMETALLIBPRIVATE_H` + `#ifndef __BUILDING_RUNTIME_COMPILE_HEADER__`) without
        `additionalCompilerArguments` (e.g. `options == nil` or proxied options).
      * Keeps `-fmodules-cache-path=...` LAST and emits byte-identical arguments for all non-CoreImage
        callers (100% shader cache hit retention).
  - M31-2 (NEW, `g1-RedwoodMetalPlugin.mm` — Clean NUL-Terminated `g31-v58` Component ID + Banner `+G31-v58`):
      * Fixes cosmetic `rev=adrenometal-...-nx789j-g28-v58invalid` artifact (caused by non-NUL Rust
        `&str` adjacency in `libnative_metal_bridge_gpu28.a`) by embedding an explicit NUL-terminated
        `__TEXT,__cstring` component ID `adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g31-v58`
        and updating the `backboardd` banner to `+G30-v58+G31-v58` (preserving 129-entry `__primelist`).

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies *_gpu1..gpu30 or Turnip *_gpu1..gpu23).
"""
from __future__ import annotations

import difflib
import hashlib
import shutil
import subprocess
from pathlib import Path

ROOT = Path("/root/hakios-nx789j-gpu")
WORK_ROOT = ROOT / "gpu2-opt"
AM_DIR = WORK_ROOT / "AdrenoMetal"
BP_DIR = WORK_ROOT / "build-plugin-g31-v58"
PRE_G27_DIR = ROOT / ".g27_metal_pre"
PRE_G31_DIR = ROOT / ".g31_metal_pre"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
OUT_DIR = ROOT / "out"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu31"
BRIDGE_A_G28 = OUT_BRIDGE / "libnative_metal_bridge_gpu28.a"
PRIMELIST_G22 = WORK_ROOT / "build-plugin-g22-v58/nx789j_ios26_g22.primelist"

PATCH_G31_FE_OUT = OUT_DIR / "g31-v58-frontend.patch"
PATCH_G31_PLUGIN_OUT = OUT_DIR / "g31-v58-plugin.patch"

RO_T117_ROOT = Path("/root/hakios-nx789j/gpu2-t117")
RO_PM4_O = RO_T117_ROOT / "build-plugin/AdrenoPM4.o"
RO_GEN_DIR = RO_T117_ROOT / "build-plugin/gen"
RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
RO_MESA_INC = Path("/root/hakios-nx789j/mesa-t135/include")

CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"

EXPECTED_GPU17_RID = "f8fcb6abbe64cdd789acdc1de82d16fb"
EXPECTED_G31_COMP = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g31-v58"


def run(cmd: list[str], cwd: Path | None = None, capture: bool = False, timeout: int = 300) -> str:
    print(f"+ {' '.join(cmd)}", flush=True)
    res = subprocess.run(cmd, cwd=str(cwd) if cwd else None, capture_output=capture, text=True, timeout=timeout)
    if res.returncode != 0:
        if capture:
            if res.stdout:
                print(res.stdout, flush=True)
            if res.stderr:
                print(res.stderr, flush=True)
        raise subprocess.CalledProcessError(res.returncode, cmd)
    return res.stdout if capture else ""


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def replace_once(text: str, old: str, new: str, label: str) -> str:
    c = text.count(old)
    assert c == 1, f"{label}: expected 1 match, got {c}"
    return text.replace(old, new, 1)


def write_if_changed(dst: Path, text: str) -> None:
    if dst.exists() and dst.read_text(encoding="utf-8") == text:
        return
    dst.write_text(text, encoding="utf-8", newline="\n")


def patch_frontend_mm(text: str) -> str:
    # 1. M31-1a: Pure-C++17 helpers + upgraded compileArguments(options, source)
    text = replace_once(
        text,
        r"""static NSString *compileArguments(MTLCompileOptions *options) {
 NSMutableArray<NSString *> *arguments=[NSMutableArray arrayWithObjects:@"--driver-mode=metal",@"-x",@"metal",nil];
 const NSUInteger version=options && options.languageVersion?(NSUInteger)options.languageVersion:(NSUInteger)MTLLanguageVersion3_1;
 const unsigned major=(unsigned)(version>>16),minor=(unsigned)(version&0xffff);
 [arguments addObject:[NSString stringWithFormat:major>=3?@"-std=metal%u.%u":@"-std=ios-metal%u.%u",major,minor]];
 const SEL modeSelector=sel_registerName("mathMode"),functionsSelector=sel_registerName("mathFloatingPointFunctions");
 NSString *modeName=nil,*functionsName=nil;
 if([options respondsToSelector:modeSelector] && [options respondsToSelector:functionsSelector]) {
  switch(((NSInteger (*)(id,SEL))objc_msgSend)(options,modeSelector)) {
   case MTLMathModeSafe:modeName=@"safe";break;
   case MTLMathModeRelaxed:modeName=@"relaxed";break;
   case MTLMathModeFast:modeName=@"fast";break;
  }
  switch(((NSInteger (*)(id,SEL))objc_msgSend)(options,functionsSelector)) {
   case MTLMathFloatingPointFunctionsFast:functionsName=@"fast";break;
   case MTLMathFloatingPointFunctionsPrecise:functionsName=@"precise";break;
  }
 }
 if(modeName && functionsName) {
  [arguments addObject:[@"-fmetal-math-mode=" stringByAppendingString:modeName]];
  [arguments addObject:[@"-fmetal-math-fp32-functions=" stringByAppendingString:functionsName]];
 } else {
  const BOOL fast=options?((BOOL (*)(id,SEL))objc_msgSend)(options,sel_registerName("fastMathEnabled")):YES;
  [arguments addObject:fast?@"-ffast-math":@"-fno-fast-math"];
 }
 if(options.preserveInvariance)[arguments addObject:@"-fpreserve-invariance"];
 if(options.optimizationLevel==MTLLibraryOptimizationLevelSize)[arguments addObject:@"-Os"];
 [options.preprocessorMacros enumerateKeysAndObjectsUsingBlock:^(NSString *name,NSObject *value,BOOL *) {
  [arguments addObject:compileArgument([NSString stringWithFormat:@"-D%@=%@",name,value])];
 }];
 [arguments addObject:compileArgument([@"-fmodules-cache-path=" stringByAppendingString:[NSTemporaryDirectory() stringByAppendingPathComponent:@"m2v-msl"]])];
 return [arguments componentsJoinedByString:@" "];
}""",
        r"""static std::string m31SanitizeAdditionalCompilerArgs(const char *raw) {
 if(!raw || !*raw)return {};
 static constexpr size_t kMaxExtraLen=4096;
 std::string out;
 out.reserve(std::min<size_t>(strlen(raw),kMaxExtraLen));
 char quote=0;
 bool escaped=false,pendingSpace=false;
 size_t quoteTokenStart=std::string::npos;
 for(const unsigned char *p=(const unsigned char *)raw;*p && out.size()<kMaxExtraLen;++p) {
  const unsigned char ch=*p;
  if(ch=='\t' || ch=='\n' || ch=='\r') {
   if(!quote){if(!out.empty())pendingSpace=true;}
   else out.push_back(' ');
   continue;
  }
  if(ch<0x20 || ch>=0x7f)continue;
  if(!quote && ch==' ') {
   if(!out.empty())pendingSpace=true;
   continue;
  }
  if(pendingSpace) {
   if(out.size()+1>=kMaxExtraLen)break;
   out.push_back(' ');
   pendingSpace=false;
  }
  if(escaped) {
   out.push_back((char)ch);
   escaped=false;
   continue;
  }
  if(ch=='\\' && quote=='"') {
   out.push_back((char)ch);
   escaped=true;
   continue;
  }
  if(ch=='"' || ch=='\'') {
   if(!quote){quote=(char)ch;quoteTokenStart=out.find_last_of(' ');}
   else if(quote==(char)ch){quote=0;quoteTokenStart=std::string::npos;}
  }
  out.push_back((char)ch);
 }
 // Drop an unmatched trailing quote/backslash if truncation cut inside a quoted token.
 if(escaped && !out.empty())out.pop_back();
 if(quote) {
  if(quoteTokenStart==std::string::npos)out.clear();
  else out.resize(quoteTokenStart);
 }
 while(!out.empty() && out.back()==' ')out.pop_back();
 return out;
}
static bool m31NeedsCoreImageRuntimeHeaderDefines(const char *source,const char *args) {
 if(!source || !*source)return false;
 if(args && strstr(args,"__BUILDING_RUNTIME_COMPILE_HEADER__")!=nullptr)return false;
 // CoreImage prepends CIKernelMetalLib.h + CIKernelMetalLibPrivate.h + runtime stdlib
 // into program_source and guards lines 251 & 420-421 with __BUILDING_RUNTIME_COMPILE_HEADER__.
 return strstr(source,"#define CIKERNELMETALLIB_H")!=nullptr &&
        strstr(source,"#define CIKERNELMETALLIBPRIVATE_H")!=nullptr &&
        strstr(source,"#ifndef __BUILDING_RUNTIME_COMPILE_HEADER__")!=nullptr;
}
static NSString *compileArguments(MTLCompileOptions *options,NSString *source=nil) {
 NSMutableArray<NSString *> *arguments=[NSMutableArray arrayWithObjects:@"--driver-mode=metal",@"-x",@"metal",nil];
 const NSUInteger version=options && options.languageVersion?(NSUInteger)options.languageVersion:(NSUInteger)MTLLanguageVersion3_1;
 const unsigned major=(unsigned)(version>>16),minor=(unsigned)(version&0xffff);
 [arguments addObject:[NSString stringWithFormat:major>=3?@"-std=metal%u.%u":@"-std=ios-metal%u.%u",major,minor]];
 const SEL modeSelector=sel_registerName("mathMode"),functionsSelector=sel_registerName("mathFloatingPointFunctions");
 NSString *modeName=nil,*functionsName=nil;
 if([options respondsToSelector:modeSelector] && [options respondsToSelector:functionsSelector]) {
  switch(((NSInteger (*)(id,SEL))objc_msgSend)(options,modeSelector)) {
   case MTLMathModeSafe:modeName=@"safe";break;
   case MTLMathModeRelaxed:modeName=@"relaxed";break;
   case MTLMathModeFast:modeName=@"fast";break;
  }
  switch(((NSInteger (*)(id,SEL))objc_msgSend)(options,functionsSelector)) {
   case MTLMathFloatingPointFunctionsFast:functionsName=@"fast";break;
   case MTLMathFloatingPointFunctionsPrecise:functionsName=@"precise";break;
  }
 }
 if(modeName && functionsName) {
  [arguments addObject:[@"-fmetal-math-mode=" stringByAppendingString:modeName]];
  [arguments addObject:[@"-fmetal-math-fp32-functions=" stringByAppendingString:functionsName]];
 } else {
  const BOOL fast=options?((BOOL (*)(id,SEL))objc_msgSend)(options,sel_registerName("fastMathEnabled")):YES;
  [arguments addObject:fast?@"-ffast-math":@"-fno-fast-math"];
 }
 if(options.preserveInvariance)[arguments addObject:@"-fpreserve-invariance"];
 if(options.optimizationLevel==MTLLibraryOptimizationLevelSize)[arguments addObject:@"-Os"];
 if(options) {
  const SEL visSel=sel_registerName("compileSymbolVisibility");
  if([options respondsToSelector:visSel] && ((NSInteger (*)(id,SEL))objc_msgSend)(options,visSel)==1)
   [arguments addObject:@"-fvisibility hidden"];
  const SEL undefSel=sel_registerName("allowReferencingUndefinedSymbols");
  if([options respondsToSelector:undefSel] && ((BOOL (*)(id,SEL))objc_msgSend)(options,undefSel))
   [arguments addObject:@"-Wl,-undefined,suppress"];
  const SEL maxTgSel=sel_registerName("maxTotalThreadsPerThreadgroup");
  if([options respondsToSelector:maxTgSel]) {
   const NSUInteger maxTg=((NSUInteger (*)(id,SEL))objc_msgSend)(options,maxTgSel);
   if(maxTg>0)[arguments addObject:[NSString stringWithFormat:@"-fmax-total-threads-per-threadgroup=%lu",(unsigned long)maxTg]];
  }
 }
 [options.preprocessorMacros enumerateKeysAndObjectsUsingBlock:^(NSString *name,NSObject *value,BOOL *) {
  if(!name.length)return;
  if(!value || [value isKindOfClass:[NSNull class]])
   [arguments addObject:compileArgument([NSString stringWithFormat:@"-D%@",name])];
  else
   [arguments addObject:compileArgument([NSString stringWithFormat:@"-D%@=%@",name,value])];
 }];
 // M31-1: Forward CoreImage/Metal private additionalCompilerArguments (e.g.
 // "-w -D_BUILDING_CORE_IMAGE_LIB_ -D__BUILDING_RUNTIME_COMPILE_HEADER__").
 const SEL extraSel=sel_registerName("additionalCompilerArguments");
 if(options && [options respondsToSelector:extraSel]) {
  id extra=((id (*)(id,SEL))objc_msgSend)(options,extraSel);
  if([extra isKindOfClass:[NSString class]]) {
   const std::string clean=m31SanitizeAdditionalCompilerArgs([(NSString *)extra UTF8String]);
   if(!clean.empty())[arguments addObject:[NSString stringWithUTF8String:clean.c_str()]];
  } else if([extra isKindOfClass:[NSArray class]]) {
   for(id item in (NSArray *)extra) {
    if([item isKindOfClass:[NSString class]]) {
     const std::string clean=m31SanitizeAdditionalCompilerArgs([(NSString *)item UTF8String]);
     if(!clean.empty())[arguments addObject:[NSString stringWithUTF8String:clean.c_str()]];
    }
   }
  }
 }
 if(source.length) {
  NSString *soFar=[arguments componentsJoinedByString:@" "];
  if(m31NeedsCoreImageRuntimeHeaderDefines(source.UTF8String,soFar.UTF8String))
   [arguments addObject:@"-w -D_BUILDING_CORE_IMAGE_LIB_ -D__BUILDING_RUNTIME_COMPILE_HEADER__"];
 }
 [arguments addObject:compileArgument([@"-fmodules-cache-path=" stringByAppendingString:[NSTemporaryDirectory() stringByAppendingPathComponent:@"m2v-msl"]])];
 return [arguments componentsJoinedByString:@" "];
}""",
        "M31-1a:compileArguments",
    )

    # 2. M31-1b: Pass source into compileArguments(options, source) in newLibraryWithSource:
    text = replace_once(
        text,
        " NSData *metallib=compileMetalSource(source,compileArguments(options),&warnings,&failure);",
        " NSData *metallib=compileMetalSource(source,compileArguments(options,source),&warnings,&failure);",
        "M31-1b:newLibraryWithSource_pass_source",
    )
    return text


def patch_plugin_mm(text: str) -> str:
    # 1. M31-2a: Explicit NUL-terminated __TEXT,__cstring component ID (never adjacent to Rust &str)
    text = replace_once(
        text,
        "static std::string gCacheDirectory;",
        """static std::string gCacheDirectory;
// M31-2: Explicit NUL-terminated component ID in __TEXT,__cstring so live bundle probes never
// collide with non-NUL Rust &str literals in libnative_metal_bridge_gpu28.a.
__attribute__((used)) static const char kRedwoodMetalComponentId[] =
    "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g31-v58";
__attribute__((used)) static const char *volatile kRedwoodMetalComponentIdRef = kRedwoodMetalComponentId;""",
        "M31-2a:nul_terminated_component_id",
    )
    # 2. M31-2b: Update wave banner to +G31-v58
    text = replace_once(
        text,
        "G24-v58+G25-v58+G26-v58 + m2v",
        "G24-v58+G25-v58+G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58 + m2v",
        "M31-2b:plugin_banner",
    )
    return text


def main() -> int:
    assert BRIDGE_A_G28.is_file(), f"Missing verified gpu28 Rust staticlib: {BRIDGE_A_G28}"
    assert PRE_G27_DIR.is_dir(), f"Missing pre-g27 snapshot dir: {PRE_G27_DIR}"

    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = sha256_file(p)
    for p in sorted(OUT_DIR.glob("libvulkan_freedreno_gpu*.dylib")):
        preserved[p.name] = sha256_file(p)

    # Snapshot clean pre-g31 (g30) NativeBridgeMetalFrontend.mm once, then patch idempotently
    PRE_G31_DIR.mkdir(parents=True, exist_ok=True)
    fe_dst = AM_DIR / "NativeBridgeMetalFrontend.mm"
    fe_snap = PRE_G31_DIR / "NativeBridgeMetalFrontend.mm"
    if not fe_snap.is_file():
        shutil.copy2(fe_dst, fe_snap)
    fe_old = fe_snap.read_text(encoding="utf-8")
    assert "m30IsExpectedArchiveMiss" in fe_old, "Expected g30 M30 baseline in pre-g31 snapshot"
    fe_new = patch_frontend_mm(fe_old)
    assert "\r" not in fe_new
    write_if_changed(fe_dst, fe_new)
    fe_diff = "".join(difflib.unified_diff(
        fe_old.splitlines(keepends=True), fe_new.splitlines(keepends=True),
        fromfile="a/NativeBridgeMetalFrontend.mm", tofile="b/NativeBridgeMetalFrontend.mm", n=3,
    ))
    assert fe_diff.strip() and "\r" not in fe_diff
    PATCH_G31_FE_OUT.write_text(fe_diff, encoding="utf-8", newline="\n")
    print(f"Exported {PATCH_G31_FE_OUT} ({PATCH_G31_FE_OUT.stat().st_size:,} B)", flush=True)

    pl_old = (PRE_G27_DIR / "plugin" / "g1-RedwoodMetalPlugin.mm").read_text(encoding="utf-8")
    pl_new = patch_plugin_mm(pl_old)
    assert "\r" not in pl_new
    write_if_changed(WORK_ROOT / "g1-RedwoodMetalPlugin.mm", pl_new)
    pl_diff = "".join(difflib.unified_diff(
        pl_old.splitlines(keepends=True), pl_new.splitlines(keepends=True),
        fromfile="a/g1-RedwoodMetalPlugin.mm", tofile="b/g1-RedwoodMetalPlugin.mm", n=3,
    ))
    assert pl_diff.strip() and "\r" not in pl_diff
    PATCH_G31_PLUGIN_OUT.write_text(pl_diff, encoding="utf-8", newline="\n")
    print(f"Exported {PATCH_G31_PLUGIN_OUT} ({PATCH_G31_PLUGIN_OUT.stat().st_size:,} B)", flush=True)

    print("=== [BUILD] arm64e PAC00 Cross-Build + Bundle Link + Binary Verification ===", flush=True)
    BP_DIR.mkdir(parents=True, exist_ok=True)
    assert PRIMELIST_G22.is_file(), f"Missing G22 tiered primelist: {PRIMELIST_G22}"
    primelist_path = BP_DIR / "nx789j_ios26_g31.primelist"
    shutil.copy2(PRIMELIST_G22, primelist_path)
    n_prime = len([ln for ln in primelist_path.read_text(encoding="utf-8").splitlines() if ln.strip()])
    assert n_prime == 129, f"Expected 129-entry tiered primelist, got {n_prime}"

    plugin_mm = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    sdk_compat = WORK_ROOT / "metal_sdk_compat.h"
    common_flags = [
        CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(RO_SDK),
        "-std=c++17", "-O2", "-fobjc-arc", "-fstack-protector-strong",
        "-include", str(sdk_compat),
        "-I", str(WORK_ROOT), "-I", str(AM_DIR), "-I", str(AM_DIR / "bridge"), "-I", str(AM_DIR / "ShaderCache"),
        "-I", str(RO_GEN_DIR), "-I", str(RO_MESA_INC),
        "-x", "objective-c++",
    ]
    fe_o = BP_DIR / "NativeBridgeMetalFrontend.o"
    pl_o = BP_DIR / "RedwoodMetalPlugin.o"
    run(common_flags + ["-c", str(fe_dst), "-o", str(fe_o)], timeout=180)
    run(common_flags + ["-c", str(plugin_mm), "-o", str(pl_o)], timeout=180)

    bundle_bin = BP_DIR / "RedwoodMetal"
    run(
        [
            CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(RO_SDK), f"--ld-path={LD64}",
            "-bundle", "-fstack-protector-strong",
            str(RO_PM4_O), str(fe_o), str(pl_o), str(BRIDGE_A_G28),
            "-Wl,-sectcreate,__DATA,__primelist," + str(primelist_path),
            "-Wl,-exported_symbol,_OBJC_CLASS_$_NativeAdrenoMetalDevice",
            "-Wl,-exported_symbol,_OBJC_METACLASS_$_NativeAdrenoMetalDevice",
            "-lobjc", "-lc++", "-lz",
            "-framework", "Foundation", "-framework", "Metal", "-framework", "IOSurface",
            "-framework", "IOKit", "-framework", "CoreFoundation",
            "-o", str(bundle_bin),
        ],
        timeout=180,
    )
    run([STRIP, "-x", str(bundle_bin)], timeout=60)
    run([CODESIGN, "-s", "-", "-f", "--identifier", "com.apple.RedwoodMetal", str(bundle_bin)], timeout=60)
    run([CODESIGN, "-v", str(bundle_bin)], timeout=60)
    shutil.copy2(bundle_bin, OUT_BIN)
    run([CODESIGN, "-v", str(OUT_BIN)], timeout=60)

    ft = run(["file", str(OUT_BIN)], capture=True, timeout=30).strip()
    print(f"  file: {ft}")
    assert "arm64e" in ft
    deps = run([OTOOL, "-L", str(OUT_BIN)], capture=True, timeout=30)
    for line in deps.splitlines()[1:]:
        dep = line.strip().split(" ")[0]
        if dep:
            assert dep.startswith(("/usr/lib/", "/System/Library/")), f"Non-system dep: {dep}"
    sect = run([OTOOL, "-l", str(OUT_BIN)], capture=True, timeout=30)
    assert "__primelist" in sect
    nm_out = run([NM, "-gU", str(OUT_BIN)], capture=True, timeout=30)
    assert "OBJC_CLASS_$_NativeAdrenoMetalDevice" in nm_out

    raw = OUT_BIN.read_bytes()
    for m in (
        b"G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58",
        b"additionalCompilerArguments",
        b"-w -D_BUILDING_CORE_IMAGE_LIB_ -D__BUILDING_RUNTIME_COMPILE_HEADER__",
        b"compute pipeline binary archive miss (expected probe)",
        b"hw.nx789j_fan_stats",
        EXPECTED_GPU17_RID.encode("ascii"),
        (EXPECTED_G31_COMP + "\x00").encode("ascii"),
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu31"
        print(f"  marker OK: {m.rstrip(b'\\x00').decode('ascii')}")

    for k, expected in preserved.items():
        got = sha256_file(OUT_DIR / k)
        assert got == expected, f"{k} modified! {got} != {expected}"
    print(f"  preserved {len(preserved)} historical artifacts intact OK")

    print(f"Runtime ID = {EXPECTED_GPU17_RID} (ZERO cold gpu-prime!)")
    print(f"SHA256 RedwoodMetal_gpu31 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU31_V58_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
