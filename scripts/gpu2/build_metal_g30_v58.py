#!/usr/bin/env python3
"""v58 Wave 23 RedwoodMetal_gpu30 builder (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of `RedwoodMetal_gpu29`, preserving the EXACT frozen 6-file `metal2vulkan`
baseline (`NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb` -> ZERO cold `gpu-prime`, ZERO new
boot-args!) and reusing the verified Rust staticlib `libnative_metal_bridge_gpu28.a`:

  - M27-1..M29-1 (preserved): Dynamic compute-barrier TG cap, O(1) dispatch_variant probe,
      two-tier ArgumentBufferLayout cache, and lock-free `familyForCaller()` + `supportsFamily:` cache.
  - M30-1 (NEW, `NativeBridgeMetalFrontend.mm` — Quiet Allowlisted RO System Foreign Binary Archive):
      * Replaces unconditional `NBLOG` (which spammed `stderr` + incremented `gProblems` on every
        process's first launch opening Apple's read-only `/System/Library/.../archive.metallib`)
        with `GLOG` (silent unless `log-gpu=1` / `SHENG_LOG_GPU` is enabled), while keeping
        `gEmptySystemArchives` telemetry and preserving `NBLOG` + `noteProblem` + refusal for
        untrusted/writable/third-party foreign archives.
  - M30-2 (NEW, `NativeBridgeMetalFrontend.mm` — Expected `FailOnBinaryArchiveMiss` Fast-Path):
      * Adds `m30IsExpectedArchiveMiss(options, err)` (`(options & 4ULL) != 0` and `"binary archive miss"`).
      * Skips the wasted `zeroRestFunction()` retry and second `nmb_compute_pipeline_new_with_descriptor()`
        round-trip when a compute pipeline lookup misses an archive under
        `MTLPipelineOptionFailOnBinaryArchiveMiss`.
      * Suppresses `noteProblem()` and `NBLOG`/`failWith` noise (using `GLOG` capped at 8 per process)
        for both expected compute and render archive misses while returning exact `nil` + `NSError`
        so `ImageIO`, `CoreImage`, `QuartzCore`, and `Espresso` fall back seamlessly.
  - M30-3 (`g1-RedwoodMetalPlugin.mm` Banner `+G27-v58+G28-v58+G29-v58+G30-v58`, 129-entry `__primelist`).

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies *_gpu1..gpu29 or Turnip *_gpu1..gpu23).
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
BP_DIR = WORK_ROOT / "build-plugin-g30-v58"
PRE_G27_DIR = ROOT / ".g27_metal_pre"
PRE_G30_DIR = ROOT / ".g30_metal_pre"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
OUT_DIR = ROOT / "out"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu30"
BRIDGE_A_G28 = OUT_BRIDGE / "libnative_metal_bridge_gpu28.a"
PRIMELIST_G22 = WORK_ROOT / "build-plugin-g22-v58/nx789j_ios26_g22.primelist"

PATCH_G30_FE_OUT = OUT_DIR / "g30-v58-frontend.patch"
PATCH_G30_PLUGIN_OUT = OUT_DIR / "g30-v58-plugin.patch"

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
EXPECTED_G28_COMP = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g28-v58"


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
    # 1. Defense-in-depth in harmlessProblem() + pure C++ M30 archive-miss helpers
    text = replace_once(
        text,
        """static bool harmlessProblem(NSString *what) {
 for(NSString *prefix in @[@"native-metal: no device answer",@"native-metal: setGPUPriority",@"native-metal: setBackgroundGPUPriority",
                           @"native-metal: binary archive refused",@"native-metal: texture layouts are"])
  if([what hasPrefix:prefix])return true;
 return false;
}""",
        """static inline bool m30IsBinaryArchiveMissError(const char *err) {
 return err!=nullptr && strstr(err,"binary archive miss")!=nullptr;
}
static inline bool m30IsExpectedArchiveMiss(uint64_t options,const char *err) {
 // MTLPipelineOptionFailOnBinaryArchiveMiss == (1ULL << 2) == 4
 return ((options & 4ULL)!=0ULL) && m30IsBinaryArchiveMissError(err);
}
static bool harmlessProblem(NSString *what) {
 for(NSString *prefix in @[@"native-metal: no device answer",@"native-metal: setGPUPriority",@"native-metal: setBackgroundGPUPriority",
                           @"native-metal: binary archive refused",@"native-metal: system binary archive",@"native-metal: texture layouts are"])
  if([what hasPrefix:prefix])return true;
 if([what rangeOfString:@"binary archive miss"].location!=NSNotFound)return true;
 return false;
}""",
        "M30:harmlessProblem+helpers",
    )

    # 2. M30-2a: Compute pipeline expected FailOnBinaryArchiveMiss skips zeroRestFunction retry & NBLOG/noteProblem spam
    text = replace_once(
        text,
        """ NmbComputePipeline *handle=nmb_compute_pipeline_new_with_descriptor(gDevice,&p,&creation);
 NBFunction *built=(NBFunction *)d.computeFunction;
 // Metal builds a kernel that reads a constant nobody set; the runtime refuses it: once more with those constants zero.
 if(!handle) {
  NBFunction *rebuilt=zeroRestFunction((NBFunction *)d.computeFunction);
  if(rebuilt){p.function=rebuilt.handle;handle=nmb_compute_pipeline_new_with_descriptor(gDevice,&p,&creation);if(handle)built=rebuilt;}
 }""",
        """ NmbComputePipeline *handle=nmb_compute_pipeline_new_with_descriptor(gDevice,&p,&creation);
 const bool archiveMiss=(!handle && m30IsExpectedArchiveMiss((uint64_t)options,nmb_last_error()));
 NBFunction *built=(NBFunction *)d.computeFunction;
 // Metal builds a kernel that reads a constant nobody set; the runtime refuses it: once more with those constants zero.
 // Skip the retry on expected MTLPipelineOptionFailOnBinaryArchiveMiss probes so zeroRestFunction() isn't wasted.
 if(!handle && !archiveMiss) {
  NBFunction *rebuilt=zeroRestFunction((NBFunction *)d.computeFunction);
  if(rebuilt){p.function=rebuilt.handle;handle=nmb_compute_pipeline_new_with_descriptor(gDevice,&p,&creation);if(handle)built=rebuilt;}
 }""",
        "M30-2a:compute_skip_retry",
    )

    text = replace_once(
        text,
        """ if(!handle) {
  NBFunction *f=(NBFunction *)d.computeFunction;
  noteProblem([NSString stringWithFormat:@"compute %@ k=%s: %@",f.name,f.constantsText.c_str(),lastError()]);
  return failWith<id<MTLComputePipelineState>>(error,@"compute pipeline",nil);
 }""",
        """ if(!handle) {
  NBFunction *f=(NBFunction *)d.computeFunction;
  if(archiveMiss) {
   static std::atomic<int> toldComputeArchiveMiss{0};
   if(toldComputeArchiveMiss.fetch_add(1)<8)GLOG(@"native-metal: compute pipeline binary archive miss (expected probe): %@",f.name);
   if(error)*error=nbError([NSString stringWithFormat:@"compute pipeline: %@",lastError()]);
   return nil;
  }
  noteProblem([NSString stringWithFormat:@"compute %@ k=%s: %@",f.name,f.constantsText.c_str(),lastError()]);
  return failWith<id<MTLComputePipelineState>>(error,@"compute pipeline",nil);
 }""",
        "M30-2a:compute_quiet_miss",
    )

    # 3. M30-2b: Render pipeline expected FailOnBinaryArchiveMiss uses GLOG instead of NBLOG/noteProblem
    text = replace_once(
        text,
        """ if(!handle) {
  // The tail of the text (what a client's problem row keeps) names the fragment function, the linked functions given and the compiler's
  // state: a missing linked function there is RenderBox's stitched custom_blend, which needs the compiler.
  NSString *why=[NSString stringWithFormat:@"%@ | frag %@ linked %lu stitched %u/%u compiler %s",lastError(),d.fragmentFunction.name,
      (unsigned long)d.fragmentLinkedFunctions.functions.count,gStitchMade.load(),gStitchMade.load()+gStitchFailed.load(),gCompilerLoaded];
  static std::atomic<int> told{0};
  if(told.fetch_add(1)<64)NBLOG(@"native-metal: render pipeline refused: %@",why);else noteProblem([@"render pipeline: " stringByAppendingString:why]);
  if(error)*error=nbError([@"render pipeline: " stringByAppendingString:why]);
  return nil;
 }""",
        """ if(!handle) {
  // The tail of the text (what a client's problem row keeps) names the fragment function, the linked functions given and the compiler's
  // state: a missing linked function there is RenderBox's stitched custom_blend, which needs the compiler.
  NSString *why=[NSString stringWithFormat:@"%@ | frag %@ linked %lu stitched %u/%u compiler %s",lastError(),d.fragmentFunction.name,
      (unsigned long)d.fragmentLinkedFunctions.functions.count,gStitchMade.load(),gStitchMade.load()+gStitchFailed.load(),gCompilerLoaded];
  if(m30IsExpectedArchiveMiss((uint64_t)options,nmb_last_error())) {
   static std::atomic<int> toldRenderArchiveMiss{0};
   if(toldRenderArchiveMiss.fetch_add(1)<8)GLOG(@"native-metal: render pipeline binary archive miss (expected probe): %@",why);
  } else {
   static std::atomic<int> told{0};
   if(told.fetch_add(1)<64)NBLOG(@"native-metal: render pipeline refused: %@",why);else noteProblem([@"render pipeline: " stringByAppendingString:why]);
  }
  if(error)*error=nbError([@"render pipeline: " stringByAppendingString:why]);
  return nil;
 }""",
        "M30-2b:render_quiet_miss",
    )

    # 4. M30-1: Quiet allowlisted RO system foreign archive opened empty (GLOG instead of NBLOG)
    text = replace_once(
        text,
        """     static std::atomic<int> toldSysEmpty{0};
     if(toldSysEmpty.fetch_add(1)<8)NBLOG(@"native-metal: system binary archive (foreign Apple format) opened empty: %s",canon);""",
        """     static std::atomic<int> toldSysEmpty{0};
     if(toldSysEmpty.fetch_add(1)<8)GLOG(@"native-metal: system binary archive (foreign Apple format) opened empty: %s",canon);""",
        "M30-1:quiet_system_empty_archive",
    )
    return text


def patch_plugin_mm(text: str) -> str:
    return replace_once(
        text,
        "G24-v58+G25-v58+G26-v58 + m2v",
        "G24-v58+G25-v58+G26-v58+G27-v58+G28-v58+G29-v58+G30-v58 + m2v",
        "M30-3:plugin_banner",
    )


def main() -> int:
    assert BRIDGE_A_G28.is_file(), f"Missing verified gpu28 Rust staticlib: {BRIDGE_A_G28}"
    assert PRE_G27_DIR.is_dir(), f"Missing pre-g27 snapshot dir: {PRE_G27_DIR}"

    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = sha256_file(p)
    for p in sorted(OUT_DIR.glob("libvulkan_freedreno_gpu*.dylib")):
        preserved[p.name] = sha256_file(p)

    # Snapshot clean pre-g30 (g29) NativeBridgeMetalFrontend.mm once, then patch idempotently
    PRE_G30_DIR.mkdir(parents=True, exist_ok=True)
    fe_dst = AM_DIR / "NativeBridgeMetalFrontend.mm"
    fe_snap = PRE_G30_DIR / "NativeBridgeMetalFrontend.mm"
    if not fe_snap.is_file():
        shutil.copy2(fe_dst, fe_snap)
    fe_old = fe_snap.read_text(encoding="utf-8")
    assert "m29IsRenderBoxCallerPC" in fe_old, "Expected g29 M29-1 baseline in pre-g30 snapshot"
    fe_new = patch_frontend_mm(fe_old)
    assert "\r" not in fe_new
    write_if_changed(fe_dst, fe_new)
    fe_diff = "".join(difflib.unified_diff(
        fe_old.splitlines(keepends=True), fe_new.splitlines(keepends=True),
        fromfile="a/NativeBridgeMetalFrontend.mm", tofile="b/NativeBridgeMetalFrontend.mm", n=3,
    ))
    assert fe_diff.strip() and "\r" not in fe_diff
    PATCH_G30_FE_OUT.write_text(fe_diff, encoding="utf-8", newline="\n")
    print(f"Exported {PATCH_G30_FE_OUT} ({PATCH_G30_FE_OUT.stat().st_size:,} B)", flush=True)

    pl_old = (PRE_G27_DIR / "plugin" / "g1-RedwoodMetalPlugin.mm").read_text(encoding="utf-8")
    pl_new = patch_plugin_mm(pl_old)
    assert "\r" not in pl_new
    write_if_changed(WORK_ROOT / "g1-RedwoodMetalPlugin.mm", pl_new)
    pl_diff = "".join(difflib.unified_diff(
        pl_old.splitlines(keepends=True), pl_new.splitlines(keepends=True),
        fromfile="a/g1-RedwoodMetalPlugin.mm", tofile="b/g1-RedwoodMetalPlugin.mm", n=3,
    ))
    assert pl_diff.strip() and "\r" not in pl_diff
    PATCH_G30_PLUGIN_OUT.write_text(pl_diff, encoding="utf-8", newline="\n")
    print(f"Exported {PATCH_G30_PLUGIN_OUT} ({PATCH_G30_PLUGIN_OUT.stat().st_size:,} B)", flush=True)

    print("=== [BUILD] arm64e PAC00 Cross-Build + Bundle Link + Binary Verification ===", flush=True)
    BP_DIR.mkdir(parents=True, exist_ok=True)
    assert PRIMELIST_G22.is_file(), f"Missing G22 tiered primelist: {PRIMELIST_G22}"
    primelist_path = BP_DIR / "nx789j_ios26_g30.primelist"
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
        b"G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58+G27-v58+G28-v58+G29-v58+G30-v58",
        b"NATIVE_METAL_COMPUTE_BARRIER_TG_CAP",
        b"compute pipeline binary archive miss (expected probe)",
        b"render pipeline binary archive miss (expected probe)",
        b"hw.nx789j_fan_stats",
        EXPECTED_GPU17_RID.encode("ascii"),
        EXPECTED_G28_COMP.encode("ascii"),
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu30"
        print(f"  marker OK: {m.decode('ascii')}")

    for k, expected in preserved.items():
        got = sha256_file(OUT_DIR / k)
        assert got == expected, f"{k} modified! {got} != {expected}"
    print(f"  preserved {len(preserved)} historical artifacts intact OK")

    print(f"Runtime ID = {EXPECTED_GPU17_RID} (ZERO cold gpu-prime!)")
    print(f"SHA256 RedwoodMetal_gpu30 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU30_V58_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
