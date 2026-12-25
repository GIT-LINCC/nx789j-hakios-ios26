#!/usr/bin/env python3
"""Wave 11 / G59 (v85) builder for RedwoodMetal_gpu59 on xiaoxin (cleanly layers on G58-v84):
  1. `AdrenoMetal/NativeBridgeMetalFrontend.mm`:
     - Add default-OFF, zero-overhead live presentation/submission trace gated by
       `/tmp/m2v_present_trace` (non-RenderServer processes only, capped at 250 lines/proc).
     - Appends timestamped `PRES`, `COMMIT`, `SCHED`, `FINISH` records with `cb`, `q`, `cq`,
       `passes`, `nativePres`, `hasEventWait`, `sid`, `tid`, `nowUs`, `t`, `dur` to
       `/tmp/m2v_present_trace.log` so AAA 3D game frame-order swaps (`[T2, T1]`) can be
       correlated 1:1 with `RedwoodGPU` `[TR-R1]`/`[TR-R0]` and 30 FPS `redwood_fbcap` video.
  2. `g1-RedwoodMetalPlugin.mm`:
     - Bump component ID to `...-g59-v85` and log tag to `G59-v85`.
  3. Fast incremental link: reuses verified `libnative_metal_bridge_gpu57.a` (zero Rust changes)
     and preserves `_redwood_metal_prime_worker_run` export.
"""
from __future__ import annotations

import difflib
import hashlib
import shutil
import subprocess
from pathlib import Path

GPU_ROOT = Path("/root/hakios-nx789j-gpu")
WORK_ROOT = GPU_ROOT / "gpu2-opt"
AM_DIR = WORK_ROOT / "AdrenoMetal"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
BP_DIR = WORK_ROOT / "build-plugin-g59"
OUT_DIR = GPU_ROOT / "out"
PRE_DIR = GPU_ROOT / ".g59_metal_pre"

OUT_BIN = OUT_DIR / "RedwoodMetal_gpu59"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu57.a"
EXPECTED_G58_COMP = "adrenometal-a4f768f6-pr79-pr80-pr84-pr86-pr88-pr89-nx789j-g58-v84"
COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr80-pr84-pr86-pr88-pr89-nx789j-g59-v85"
OUT_PATCH = OUT_DIR / "g59-v85-present-order-trace.patch"

RO_T117_ROOT = Path("/root/hakios-nx789j/gpu2-t117")
RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
RO_PM4_O = RO_T117_ROOT / "build-plugin/AdrenoPM4.o"
RO_GEN_DIR = RO_T117_ROOT / "build-plugin/gen"
RO_MESA_INC = Path("/root/hakios-nx789j/mesa-t135/include")
PRIMELIST_G53 = WORK_ROOT / "build-plugin-g53/nx789j_ios26_g53.primelist"

CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LLVM_NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], *, timeout: int = 300, capture: bool = False) -> str:
    print(f"$ {' '.join(cmd)}", flush=True)
    p = subprocess.run(cmd, timeout=timeout, check=True, capture_output=capture, text=capture)
    return p.stdout if capture else ""


def snapshot_or_restore(path: Path, key: str) -> str:
    PRE_DIR.mkdir(parents=True, exist_ok=True)
    snap = PRE_DIR / key
    if not snap.exists():
        snap.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, snap)
    else:
        shutil.copy2(snap, path)
    return path.read_text(encoding="utf-8")


def replace_once(text: str, old: str, new: str, label: str) -> str:
    cnt = text.count(old)
    assert cnt == 1, f"{label}: expected 1 match, got {cnt}"
    return text.replace(old, new, 1)


def patch_frontend_mm(src: str) -> str:
    src = replace_once(
        src,
        "@property(nonatomic) BOOL hasEventWait;\n",
        "@property(nonatomic) BOOL hasEventWait;\n"
        "@property(nonatomic) BOOL hadPresent;\n"
        "@property(nonatomic) uint32_t primarySurfaceId;\n",
        "NBCommandBuffer present trace properties",
    )
    src = replace_once(
        src,
        "static bool appPresentWaitScheduledEnabled() {\n"
        " static std::atomic<int> cached{-1};\n"
        " int v=cached.load(std::memory_order_relaxed);\n"
        " if(v<0) {\n"
        "  const char *env=getenv(\"METAL2VULKAN_APP_PRESENT_WAIT_SCHED\");\n"
        "  v=(env && !strcmp(env,\"0\"))?0:1;\n"
        "  cached.store(v,std::memory_order_relaxed);\n"
        " }\n"
        " return v!=0;\n"
        "}\n",
        "static bool appPresentWaitScheduledEnabled() {\n"
        " static std::atomic<int> cached{-1};\n"
        " int v=cached.load(std::memory_order_relaxed);\n"
        " if(v<0) {\n"
        "  const char *env=getenv(\"METAL2VULKAN_APP_PRESENT_WAIT_SCHED\");\n"
        "  v=(env && !strcmp(env,\"0\"))?0:1;\n"
        "  cached.store(v,std::memory_order_relaxed);\n"
        " }\n"
        " return v!=0;\n"
        "}\n"
        "static std::atomic<uint32_t> gPresentTraceCount{0};\n"
        "static std::atomic<uint64_t> gPresentTraceLastCheckUs{0};\n"
        "static std::atomic<bool> gPresentTraceFlag{false};\n"
        "static bool presentTraceActive() {\n"
        " if(nativeIsRenderServer())return false;\n"
        " if(gPresentTraceCount.load(std::memory_order_relaxed)>=250u)return false;\n"
        " const uint64_t now=nowUs();\n"
        " const uint64_t prev=gPresentTraceLastCheckUs.load(std::memory_order_relaxed);\n"
        " if(now-prev>=250000ull) {\n"
        "  gPresentTraceLastCheckUs.store(now,std::memory_order_relaxed);\n"
        "  const bool on=(access(\"/tmp/m2v_present_trace\",F_OK)==0);\n"
        "  if(!on)gPresentTraceCount.store(0,std::memory_order_relaxed);\n"
        "  gPresentTraceFlag.store(on,std::memory_order_relaxed);\n"
        "  return on;\n"
        " }\n"
        " return gPresentTraceFlag.load(std::memory_order_relaxed);\n"
        "}\n"
        "static void presentTraceLine(const char *fmt, ...) __attribute__((format(printf,1,2)));\n"
        "static void presentTraceLine(const char *fmt, ...) {\n"
        " const uint32_t n=gPresentTraceCount.fetch_add(1u,std::memory_order_relaxed);\n"
        " if(n>=250u)return;\n"
        " char buf[320];\n"
        " va_list ap;va_start(ap,fmt);int len=vsnprintf(buf,sizeof(buf),fmt,ap);va_end(ap);\n"
        " if(len<=0)return;\n"
        " if(len>=(int)sizeof(buf))len=(int)sizeof(buf)-1;\n"
        " int fd=open(\"/tmp/m2v_present_trace.log\",O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC,0666);\n"
        " if(fd>=0){(void)write(fd,buf,(size_t)len);close(fd);}\n"
        "}\n"
        "static uint32_t drawableSurfaceId(id<MTLDrawable> drawable) {\n"
        " if(!drawable || ![drawable respondsToSelector:@selector(texture)])return 0;\n"
        " id tex=((id(*)(id,SEL))objc_msgSend)(drawable,@selector(texture));\n"
        " if([tex isKindOfClass:[NBTexture class]]) {\n"
        "  IOSurfaceRef s=((NBTexture *)tex).surface;\n"
        "  if(s)return IOSurfaceGetID(s);\n"
        " }\n"
        " return 0;\n"
        "}\n",
        "presentTrace helpers",
    )
    src = replace_once(
        src,
        " if(texture.surface)self.nativePresentation=YES;\n",
        " if(texture.surface){self.nativePresentation=YES;if(!self.primarySurfaceId)self.primarySurfaceId=IOSurfaceGetID(texture.surface);}\n",
        "record primarySurfaceId",
    )
    src = replace_once(
        src,
        "- (void)presentDrawable:(id<MTLDrawable>)drawable {[self addCompletedHandler:^(id<MTLCommandBuffer>){[drawable present];}];}\n"
        "- (void)presentDrawable:(id<MTLDrawable>)drawable atTime:(CFTimeInterval)time {[self addCompletedHandler:^(id<MTLCommandBuffer>){[drawable presentAtTime:time];}];}\n"
        "- (void)presentDrawable:(id<MTLDrawable>)drawable afterMinimumDuration:(CFTimeInterval)duration {\n"
        " [self addCompletedHandler:^(id<MTLCommandBuffer>){[drawable presentAfterMinimumDuration:duration];}];\n"
        "}\n",
        "- (void)presentDrawable:(id<MTLDrawable>)drawable {\n"
        " self.hadPresent=YES;\n"
        " const uint32_t sid=drawableSurfaceId(drawable);\n"
        " if(sid && !self.primarySurfaceId)self.primarySurfaceId=sid;\n"
        " if(presentTraceActive())presentTraceLine(\"PRES kind=now cb=%u q=%p sid=%u passes=%u nat=%d t=%llu tid=%u\\n\",self.commitIndex,(__bridge void *)_queue,sid,encodedWork.passes,(int)self.nativePresentation,(unsigned long long)nowUs(),threadIdLow());\n"
        " [self addCompletedHandler:^(id<MTLCommandBuffer> done){if(presentTraceActive())presentTraceLine(\"DO_PRES kind=now cb=%u sid=%u t=%llu tid=%u\\n\",((NBCommandBuffer *)done).commitIndex,sid,(unsigned long long)nowUs(),threadIdLow());[drawable present];}];\n"
        "}\n"
        "- (void)presentDrawable:(id<MTLDrawable>)drawable atTime:(CFTimeInterval)time {\n"
        " self.hadPresent=YES;\n"
        " const uint32_t sid=drawableSurfaceId(drawable);\n"
        " if(sid && !self.primarySurfaceId)self.primarySurfaceId=sid;\n"
        " if(presentTraceActive())presentTraceLine(\"PRES kind=atTime cb=%u q=%p sid=%u passes=%u nat=%d at=%.6f t=%llu tid=%u\\n\",self.commitIndex,(__bridge void *)_queue,sid,encodedWork.passes,(int)self.nativePresentation,time,(unsigned long long)nowUs(),threadIdLow());\n"
        " [self addCompletedHandler:^(id<MTLCommandBuffer> done){if(presentTraceActive())presentTraceLine(\"DO_PRES kind=atTime cb=%u sid=%u at=%.6f t=%llu tid=%u\\n\",((NBCommandBuffer *)done).commitIndex,sid,time,(unsigned long long)nowUs(),threadIdLow());[drawable presentAtTime:time];}];\n"
        "}\n"
        "- (void)presentDrawable:(id<MTLDrawable>)drawable afterMinimumDuration:(CFTimeInterval)duration {\n"
        " self.hadPresent=YES;\n"
        " const uint32_t sid=drawableSurfaceId(drawable);\n"
        " if(sid && !self.primarySurfaceId)self.primarySurfaceId=sid;\n"
        " if(presentTraceActive())presentTraceLine(\"PRES kind=afterDur cb=%u q=%p sid=%u passes=%u nat=%d dur=%.6f t=%llu tid=%u\\n\",self.commitIndex,(__bridge void *)_queue,sid,encodedWork.passes,(int)self.nativePresentation,duration,(unsigned long long)nowUs(),threadIdLow());\n"
        " [self addCompletedHandler:^(id<MTLCommandBuffer> done){if(presentTraceActive())presentTraceLine(\"DO_PRES kind=afterDur cb=%u sid=%u dur=%.6f t=%llu tid=%u\\n\",((NBCommandBuffer *)done).commitIndex,sid,duration,(unsigned long long)nowUs(),threadIdLow());[drawable presentAfterMinimumDuration:duration];}];\n"
        "}\n",
        "trace presentDrawable* variants",
    )
    src = replace_once(
        src,
        " if(self.nativePresentation && (nativeIsRenderServer() || (!self.hasEventWait && appPresentWaitScheduledEnabled()))) {\n",
        " if((self.nativePresentation || self.hadPresent || encodedWork.passes==0) && presentTraceActive()) {\n"
        "  presentTraceLine(\"COMMIT cb=%u q=%p cq=%p nat=%d pres=%d evW=%d passes=%u sid=%u t=%llu tid=%u\\n\",\n"
        "   self.commitIndex,(__bridge void *)_queue,(__bridge void *)_queue.completionQueue,\n"
        "   (int)self.nativePresentation,(int)self.hadPresent,(int)self.hasEventWait,\n"
        "   encodedWork.passes,self.primarySurfaceId,(unsigned long long)nowUs(),threadIdLow());\n"
        " }\n"
        " if(self.nativePresentation && (nativeIsRenderServer() || (!self.hasEventWait && appPresentWaitScheduledEnabled()))) {\n",
        "trace commit",
    )
    src = replace_once(
        src,
        " dispatch_queue_t queue=_queue.completionQueue;\n"
        " if(!queue) {\n",
        " if((self.nativePresentation || self.hadPresent || encodedWork.passes==0) && presentTraceActive()) {\n"
        "  presentTraceLine(\"FINISH cb=%u q=%p cq=%p nat=%d pres=%d passes=%u sid=%u nComp=%lu t=%llu tid=%u\\n\",\n"
        "   self.commitIndex,(__bridge void *)_queue,(__bridge void *)_queue.completionQueue,\n"
        "   (int)self.nativePresentation,(int)self.hadPresent,encodedWork.passes,\n"
        "   self.primarySurfaceId,(unsigned long)completedHandlers.count,(unsigned long long)nowUs(),threadIdLow());\n"
        " }\n"
        " dispatch_queue_t queue=_queue.completionQueue;\n"
        " if(!queue) {\n",
        "trace finish",
    )
    return src


def patch_plugin_mm(src: str) -> str:
    src = replace_once(src, EXPECTED_G58_COMP, COMPONENT_ID, "plugin component ID G59-v85")
    src = replace_once(src, "G57-v83+G58-v84", "G57-v83+G58-v84+G59-v85", "plugin log tag G59-v85")
    return src


def main() -> int:
    assert BRIDGE_A.is_file(), f"Missing {BRIDGE_A}!"
    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = sha256_file(p)
    assert "RedwoodMetal_gpu58" in preserved, "Missing RedwoodMetal_gpu58!"

    all_diffs: list[str] = []
    patches = [
        (AM_DIR / "NativeBridgeMetalFrontend.mm", "AdrenoMetal/NativeBridgeMetalFrontend.mm", patch_frontend_mm),
        (WORK_ROOT / "g1-RedwoodMetalPlugin.mm", "g1-RedwoodMetalPlugin.mm", patch_plugin_mm),
    ]
    for path, key, fn in patches:
        old = snapshot_or_restore(path, key)
        new = fn(old)
        path.write_text(new, encoding="utf-8", newline="\n")
        all_diffs.extend(
            difflib.unified_diff(
                old.splitlines(keepends=True),
                new.splitlines(keepends=True),
                f"a/{key}",
                f"b/{key}",
                n=3,
            )
        )

    OUT_PATCH.write_text("".join(all_diffs), encoding="utf-8", newline="\n")
    print(f"Exported {OUT_PATCH} ({OUT_PATCH.stat().st_size:,} B)", flush=True)

    BP_DIR.mkdir(parents=True, exist_ok=True)
    primelist_path = BP_DIR / "nx789j_ios26_g59.primelist"
    shutil.copy2(PRIMELIST_G53, primelist_path)

    fe_mm = AM_DIR / "NativeBridgeMetalFrontend.mm"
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
    run(common_flags + ["-c", str(fe_mm), "-o", str(fe_o)], timeout=180)
    run(common_flags + ["-c", str(plugin_mm), "-o", str(pl_o)], timeout=180)

    bundle_bin = BP_DIR / "RedwoodMetal"
    run(
        [
            CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(RO_SDK), f"--ld-path={LD64}",
            "-bundle", "-fstack-protector-strong",
            str(RO_PM4_O), str(fe_o), str(pl_o), str(BRIDGE_A),
            "-Wl,-sectcreate,__DATA,__primelist," + str(primelist_path),
            "-Wl,-exported_symbol,_OBJC_CLASS_$_NativeAdrenoMetalDevice",
            "-Wl,-exported_symbol,_OBJC_METACLASS_$_NativeAdrenoMetalDevice",
            "-Wl,-exported_symbol,_redwood_metal_prime_worker_run",
            "-lobjc", "-lc++", "-lz",
            "-framework", "Foundation", "-framework", "Metal", "-framework", "IOSurface",
            "-framework", "IOKit", "-framework", "CoreFoundation",
            "-o", str(bundle_bin),
        ],
        timeout=180,
    )
    run([STRIP, "-x", str(bundle_bin)], timeout=60)
    run([CODESIGN, "-s", "-", "-f", str(bundle_bin)], timeout=60)
    run([CODESIGN, "-v", str(bundle_bin)], timeout=60)
    shutil.copy2(bundle_bin, OUT_BIN)

    nm_out = run([LLVM_NM, "-gU", str(OUT_BIN)], capture=True)
    assert "_redwood_metal_prime_worker_run" in nm_out, f"Missing exported prime worker symbol:\n{nm_out}"
    print("  exported symbol OK: _redwood_metal_prime_worker_run", flush=True)

    raw = OUT_BIN.read_bytes()
    for m in [b"G59-v85", b"/tmp/m2v_present_trace", b"DO_PRES", b"wuthering", b"air.thread_execution_width"]:
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu59"
        print(f"  marker OK: {m.decode('ascii')}", flush=True)

    for k, expected in preserved.items():
        p = OUT_DIR / k
        assert sha256_file(p) == expected, f"Historical artifact {k} modified!"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)
    print(f"SHA256 RedwoodMetal_gpu59 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)", flush=True)
    print("REDWOOD_METAL_GPU59_V85_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
