#!/usr/bin/env python3
"""Wave 10 / G58 (v84) builder for RedwoodMetal_gpu58 on xiaoxin (cleanly layers on live G57-v83):
  1. `AdrenoMetal/NativeBridgeMetalFrontend.mm`:
     - Eliminate the remaining 10-17% cross-process presentation race in AAA Metal 3D games
       (e.g. Resident Evil 4 at 30-36 FPS): previously only RenderServer (`backboardd`) waited for
       `nmb_command_buffer_wait_scheduled(_handle)` on `self.nativePresentation` commits, so a
       non-RenderServer app committing an IOSurface-writing CB (`cb_4200`) and immediately
       presenting its drawable (or committing an empty present CB `cb_4201`) could hand the
       CAMetalLayer IOSurface to `backboardd` BEFORE `metal2vulkan-runtime`'s async submit thread
       called `vkQueueSubmit2` -> `RedwoodGPU::submit(Ring 1)`. When that race occurred,
       `surface->drawnOn[1]` still held the completed fence from 3 frames earlier (`F_{N-3}`),
       causing `backboardd` to skip waiting and display stale Frame `N-3` (whole-screen back-and-forth
       temporal ping-pong).
     - Now any `self.nativePresentation && !self.hasEventWait` command buffer waits for
       `nmb_command_buffer_wait_scheduled(_handle)` (<1 ms CPU ioctl completion, does NOT wait for
       25 ms GPU execution!) before `[cb commit]` returns, guaranteeing `surface->drawnOn[1] = F_N`
       is stamped in `RedwoodGPU` before `[drawable present]` can reach `backboardd`.
     - Includes live kill-switch `METAL2VULKAN_APP_PRESENT_WAIT_SCHED=0` (default 1) and skips
       wait when `self.hasEventWait == YES` to eliminate any same-thread event-wait deadlock risk.
  2. `g1-RedwoodMetalPlugin.mm`:
     - Add Wuthering Waves / Kuro Games markers (`wuthering`, `kuro`, `mingchao`, `aki`) to
       `matchesHeavyGameMarker` (`AppRenderTier::HeavyGame`).
     - Bump component ID to `...-g58-v84` and log tag to `G58-v84`.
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
BP_DIR = WORK_ROOT / "build-plugin-g58"
OUT_DIR = GPU_ROOT / "out"
PRE_DIR = GPU_ROOT / ".g58_metal_pre"

OUT_BIN = OUT_DIR / "RedwoodMetal_gpu58"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu57.a"
EXPECTED_G57_COMP = "adrenometal-a4f768f6-pr79-pr80-pr84-pr86-pr88-pr89-nx789j-g57-v83"
COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr80-pr84-pr86-pr88-pr89-nx789j-g58-v84"
OUT_PATCH = OUT_DIR / "g58-v84-app-present-wait-scheduled.patch"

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
        "@property(nonatomic) BOOL nativePresentation;\n",
        "@property(nonatomic) BOOL nativePresentation;\n"
        "@property(nonatomic) BOOL hasEventWait;\n",
        "NBCommandBuffer hasEventWait property",
    )
    src = replace_once(
        src,
        "static bool rsSyncWaitEnabled() {\n"
        " static std::atomic<int> cached{-1};\n"
        " int v=cached.load(std::memory_order_relaxed);\n"
        " if(v<0) {\n"
        "  const char *env=getenv(\"NATIVE_METAL_RS_SYNC_WAIT\");\n"
        "  v=(env && !strcmp(env,\"1\"))?1:0;\n"
        "  cached.store(v,std::memory_order_relaxed);\n"
        " }\n"
        " return v!=0;\n"
        "}\n",
        "static bool rsSyncWaitEnabled() {\n"
        " static std::atomic<int> cached{-1};\n"
        " int v=cached.load(std::memory_order_relaxed);\n"
        " if(v<0) {\n"
        "  const char *env=getenv(\"NATIVE_METAL_RS_SYNC_WAIT\");\n"
        "  v=(env && !strcmp(env,\"1\"))?1:0;\n"
        "  cached.store(v,std::memory_order_relaxed);\n"
        " }\n"
        " return v!=0;\n"
        "}\n"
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
        "appPresentWaitScheduledEnabled helper",
    )
    src = replace_once(
        src,
        "- (void)event:(id<MTLEvent>)event value:(uint64_t)value signal:(bool)signal {\n"
        " if(![(id)event isKindOfClass:[NBEvent class]]){[self refuse:@\"foreign event\"];return;}\n"
        " if(self.committed){[self refuse:@\"event encoded after commit\"];return;}\n"
        " [self own:event];\n",
        "- (void)event:(id<MTLEvent>)event value:(uint64_t)value signal:(bool)signal {\n"
        " if(![(id)event isKindOfClass:[NBEvent class]]){[self refuse:@\"foreign event\"];return;}\n"
        " if(self.committed){[self refuse:@\"event encoded after commit\"];return;}\n"
        " if(!signal)self.hasEventWait=YES;\n"
        " [self own:event];\n",
        "mark hasEventWait in event:value:signal:",
    )
    src = replace_once(
        src,
        " if(nativeIsRenderServer() && self.nativePresentation) {\n"
        "  encodeDrain();\n"
        "  if(!self.failedLocally && _handle) {\n"
        "   if(rsSyncWaitEnabled()) nmb_command_buffer_wait(_handle,0);\n"
        "   else nmb_command_buffer_wait_scheduled(_handle);\n"
        "  }\n"
        " }\n",
        " // G58-v84: Wait for vkQueueSubmit2 (wait_scheduled, CPU-only <1ms) on ALL IOSurface-writing\n"
        " // commits (RenderServer AND client games without cross-CB event waits) so RedwoodGPU has\n"
        " // always stamped surface->drawnOn[1]=F_N before [drawable present] reaches backboardd.\n"
        " if(self.nativePresentation && (nativeIsRenderServer() || (!self.hasEventWait && appPresentWaitScheduledEnabled()))) {\n"
        "  encodeDrain();\n"
        "  if(!self.failedLocally && _handle) {\n"
        "   if(nativeIsRenderServer() && rsSyncWaitEnabled()) nmb_command_buffer_wait(_handle,0);\n"
        "   else nmb_command_buffer_wait_scheduled(_handle);\n"
        "  }\n"
        " }\n",
        "commit wait_scheduled for app nativePresentation",
    )
    return src


def patch_plugin_mm(src: str) -> str:
    src = replace_once(src, EXPECTED_G57_COMP, COMPONENT_ID, "plugin component ID G58-v84")
    src = replace_once(src, "G56-v82+G57-v83", "G56-v82+G57-v83+G58-v84", "plugin log tag G58-v84")
    src = replace_once(
        src,
        '        "capcom", "death stranding", "assassin", "warframe", "metal gear", "divinity",\n    };',
        '        "capcom", "death stranding", "assassin", "warframe", "metal gear", "divinity",\n'
        '        "wuthering", "kuro", "mingchao", "aki",\n    };',
        "plugin matchesHeavyGameMarker Wuthering Waves",
    )
    return src


def main() -> int:
    assert BRIDGE_A.is_file(), f"Missing {BRIDGE_A}!"
    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = sha256_file(p)
    assert "RedwoodMetal_gpu57" in preserved, "Missing RedwoodMetal_gpu57!"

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
    primelist_path = BP_DIR / "nx789j_ios26_g58.primelist"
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
    for m in [b"G58-v84", b"METAL2VULKAN_APP_PRESENT_WAIT_SCHED", b"wuthering", b"air.thread_execution_width", b"rotate_turn_fragment"]:
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu58"
        print(f"  marker OK: {m.decode('ascii')}", flush=True)

    for k, expected in preserved.items():
        p = OUT_DIR / k
        assert sha256_file(p) == expected, f"Historical artifact {k} modified!"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)
    print(f"SHA256 RedwoodMetal_gpu58 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)", flush=True)
    print("REDWOOD_METAL_GPU58_V84_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
