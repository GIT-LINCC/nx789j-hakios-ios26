#!/usr/bin/env python3
"""Wave 12 / G60 (v86) builder for RedwoodMetal_gpu60 on xiaoxin (cleanly layers on G59-v85):
  1. `AdrenoMetal/NativeBridgeMetalFrontend.mm`:
     - Make live present/commit/finish trace Seatbelt-safe for sandboxed iOS apps (RE4, Wuthering Waves):
       trigger file & log file live inside the app's own writable `$TMPDIR` (`m2v_present_trace` /
       `m2v_present_trace.log`) as well as `/tmp/m2v_present_trace`, with `waitUntilScheduled` and
       `waitUntilCompleted` events included so we see the complete Metal presentation sequence.
  2. `g1-RedwoodMetalPlugin.mm`:
     - Bump component ID to `...-g60-v86` and log tag to `G60-v86`.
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
BP_DIR = WORK_ROOT / "build-plugin-g60"
OUT_DIR = GPU_ROOT / "out"
PRE_DIR = GPU_ROOT / ".g60_metal_pre"

OUT_BIN = OUT_DIR / "RedwoodMetal_gpu60"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu57.a"
EXPECTED_G59_COMP = "adrenometal-a4f768f6-pr79-pr80-pr84-pr86-pr88-pr89-nx789j-g59-v85"
COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr80-pr84-pr86-pr88-pr89-nx789j-g60-v86"
OUT_PATCH = OUT_DIR / "g60-v86-sandbox-present-trace.patch"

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
    old_block = (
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
    )
    new_block = (
        "static const std::string &presentTraceDir() {\n"
        " static const std::string dir=[]() -> std::string {\n"
        "  const char *td=getenv(\"TMPDIR\");\n"
        "  if(td && td[0]) {\n"
        "   std::string s(td);\n"
        "   while(s.size()>1 && s.back()=='/')s.pop_back();\n"
        "   return s;\n"
        "  }\n"
        "  return \"/tmp\";\n"
        " }();\n"
        " return dir;\n"
        "}\n"
        "static bool presentTraceActive() {\n"
        " if(nativeIsRenderServer())return false;\n"
        " if(gPresentTraceCount.load(std::memory_order_relaxed)>=300u)return false;\n"
        " const uint64_t now=nowUs();\n"
        " const uint64_t prev=gPresentTraceLastCheckUs.load(std::memory_order_relaxed);\n"
        " if(now-prev>=250000ull) {\n"
        "  gPresentTraceLastCheckUs.store(now,std::memory_order_relaxed);\n"
        "  const std::string localFlag=presentTraceDir()+\"/m2v_present_trace\";\n"
        "  const bool on=(access(localFlag.c_str(),F_OK)==0 || access(\"/tmp/m2v_present_trace\",F_OK)==0);\n"
        "  if(!on)gPresentTraceCount.store(0,std::memory_order_relaxed);\n"
        "  gPresentTraceFlag.store(on,std::memory_order_relaxed);\n"
        "  return on;\n"
        " }\n"
        " return gPresentTraceFlag.load(std::memory_order_relaxed);\n"
        "}\n"
        "static void presentTraceLine(const char *fmt, ...) __attribute__((format(printf,1,2)));\n"
        "static void presentTraceLine(const char *fmt, ...) {\n"
        " const uint32_t n=gPresentTraceCount.fetch_add(1u,std::memory_order_relaxed);\n"
        " if(n>=300u)return;\n"
        " char buf[320];\n"
        " va_list ap;va_start(ap,fmt);int len=vsnprintf(buf,sizeof(buf),fmt,ap);va_end(ap);\n"
        " if(len<=0)return;\n"
        " if(len>=(int)sizeof(buf))len=(int)sizeof(buf)-1;\n"
        " const std::string logPath=presentTraceDir()+\"/m2v_present_trace.log\";\n"
        " int fd=open(logPath.c_str(),O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC,0666);\n"
        " if(fd<0)fd=open(\"/tmp/m2v_present_trace.log\",O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC,0666);\n"
        " if(fd>=0){(void)write(fd,buf,(size_t)len);close(fd);}\n"
        "}\n"
    )
    src = replace_once(src, old_block, new_block, "Seatbelt-safe TMPDIR presentTrace")
    src = replace_once(
        src,
        "- (void)waitUntilCompleted {\n if(!self.committed)return;\n",
        "- (void)waitUntilCompleted {\n if(!self.committed)return;\n"
        " if((self.nativePresentation || self.hadPresent || encodedWork.passes==0) && presentTraceActive())\n"
        "  presentTraceLine(\"WAIT_COMP cb=%u sid=%u passes=%u t=%llu tid=%u\\n\",self.commitIndex,self.primarySurfaceId,encodedWork.passes,(unsigned long long)nowUs(),threadIdLow());\n",
        "trace waitUntilCompleted",
    )
    src = replace_once(
        src,
        "- (void)waitUntilScheduled {\n if(!self.committed)return;\n",
        "- (void)waitUntilScheduled {\n if(!self.committed)return;\n"
        " if((self.nativePresentation || self.hadPresent || encodedWork.passes==0) && presentTraceActive())\n"
        "  presentTraceLine(\"WAIT_SCHED cb=%u sid=%u passes=%u t=%llu tid=%u\\n\",self.commitIndex,self.primarySurfaceId,encodedWork.passes,(unsigned long long)nowUs(),threadIdLow());\n",
        "trace waitUntilScheduled",
    )
    return src


def patch_plugin_mm(src: str) -> str:
    src = replace_once(src, EXPECTED_G59_COMP, COMPONENT_ID, "plugin component ID G60-v86")
    src = replace_once(src, "G58-v84+G59-v85", "G58-v84+G59-v85+G60-v86", "plugin log tag G60-v86")
    return src


def main() -> int:
    assert BRIDGE_A.is_file(), f"Missing {BRIDGE_A}!"
    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = sha256_file(p)
    assert "RedwoodMetal_gpu59" in preserved, "Missing RedwoodMetal_gpu59!"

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
    primelist_path = BP_DIR / "nx789j_ios26_g60.primelist"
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
    for m in [b"G60-v86", b"WAIT_COMP", b"WAIT_SCHED", b"m2v_present_trace.log", b"wuthering"]:
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu60"
        print(f"  marker OK: {m.decode('ascii')}", flush=True)

    for k, expected in preserved.items():
        p = OUT_DIR / k
        assert sha256_file(p) == expected, f"Historical artifact {k} modified!"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)
    print(f"SHA256 RedwoodMetal_gpu60 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)", flush=True)
    print("REDWOOD_METAL_GPU60_V86_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
