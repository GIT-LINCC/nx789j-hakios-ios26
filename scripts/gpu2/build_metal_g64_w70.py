#!/usr/bin/env python3
"""Build RedwoodMetal_gpu64 (Wave-70 shared global m2v/mesa disk-LRU cap floor fix on top of G63-w69).

Root cause fixed (observed live in COM6 on Wave-69):
  - `AppMedium` processes (`AlipayWallet`, `Spotlight`, `AppStore`) that have write access to
    the global shared `/private/var/mobile/Library/Caches/RedwoodMetal/m2v` directory ran
    `scheduleDiskCacheLruPruneOnce(gCacheDirectory, 192)` and set `MESA_SHADER_CACHE_MAX_SIZE=192M`,
    evicting Wuthering Waves's 1024 MiB PSO cache down to ~153 MiB immediately on launch.
  - `Daemon` processes (`backboardd`, `SpringBoard`) ran with default 384 MiB / 256M caps on the
    exact same shared directory.
Fix:
  - Add pure helper `effectiveDiskCacheCapMB(cacheDir, requestedCapMB, explicitBootArg)` enforcing a
    1024 MiB floor whenever `cacheDir` is under `/private/var/mobile/Library/Caches/RedwoodMetal`
    and `m2v-disk-cache-mb=` was not explicitly overridden, while keeping per-container sandbox
    caches (`i > 0`) at their exact tier caps (192M AppMedium / 256M-384M Daemon / 1024M HeavyGame).
  - Keep `MESA_SHADER_CACHE_MAX_SIZE=768M` on the shared `i == 0` directory.
  - Reuses the verified `libnative_metal_bridge_gpu63.a` and `NativeBridgeMetalFrontend.o` unchanged
    (preserving the exact G63 Runtime ID so on-device PSO caches stay 100% warm) and preserves
    `RedwoodMetal_gpu63` untouched.
"""
from __future__ import annotations

import difflib
from pathlib import Path
import shutil
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import build_metal_g62_w68 as g62  # noqa: E402
import build_metal_g63_w69 as g63  # noqa: E402

WORK_ROOT = g63.WORK_ROOT
AM_DIR = g63.AM_DIR
OUT_DIR = g63.OUT_DIR
OUT_BRIDGE = g63.OUT_BRIDGE
BP_DIR = WORK_ROOT / "build-plugin-g64"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu64"
OUT_PATCH = OUT_DIR / "g64-w70-shared-lru-floor.patch"
COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr80-pr84-pr86-pr88-pr89-nx789j-g64-w70"


def patch_plugin_mm_w70(src: str) -> str:
    src = g63.patch_plugin_mm_w69(src)
    src = g62.replace_once(src, g63.COMPONENT_ID, COMPONENT_ID, "plugin component ID g64-w70")
    src = g62.replace_once(src, "G62-w68+G63-w69", "G62-w68+G63-w69+G64-w70", "plugin log tag G64-w70")
    src = g62.replace_once(
        src,
        "static void scheduleDiskCacheLruPruneOnce(const std::string &cacheDir, uint64_t capMB) {",
        """static uint64_t effectiveDiskCacheCapMB(const char *cacheDir, uint64_t requestedCapMB, bool explicitBootArg) {
    if (explicitBootArg || !cacheDir) return requestedCapMB;
    static constexpr const char kSharedPrefix[] = "/private/var/mobile/Library/Caches/RedwoodMetal";
    if (!strncmp(cacheDir, kSharedPrefix, sizeof(kSharedPrefix) - 1) && requestedCapMB < 1024ULL) {
        return 1024ULL;
    }
    return requestedCapMB;
}

static void scheduleDiskCacheLruPruneOnce(const std::string &cacheDir, uint64_t capMB) {""",
        "plugin w70 effectiveDiskCacheCapMB helper",
    )
    src = g62.replace_once(
        src,
        '            const char *mesaCap = (appTier == AppRenderTier::HeavyGame) ? "768M"\n'
        '                                : (appTier == AppRenderTier::AppMedium) ? "192M" : "256M";',
        '            const char *mesaCap = (i == 0 || appTier == AppRenderTier::HeavyGame) ? "768M"\n'
        '                                : (appTier == AppRenderTier::AppMedium) ? "192M" : "256M";',
        "plugin w70 shared mesa 768M floor",
    )
    src = g62.replace_once(
        src,
        '    // G5/M5a: Launch asynchronous bounded-LRU cache pruner once per process on a background thread.\n'
        '    const uint64_t diskLruCapMB = parseDiskCacheCapMB(nullptr, getenv("REDWOOD_DISK_CACHE_MAX_MB"));\n'
        '    if (!gCacheDirectory.empty()) {\n'
        '        scheduleDiskCacheLruPruneOnce(gCacheDirectory, diskLruCapMB);\n'
        '    }',
        '    // G5/M5a + G64/w70: Launch asynchronous bounded-LRU cache pruner once per process.\n'
        '    // Protect global shared RedwoodMetal/m2v with a >=1024 MiB floor unless overridden.\n'
        '    char bootCapVal[32] = {};\n'
        '    const bool explicitDiskCap = bootArgValue("m2v-disk-cache-mb=", bootCapVal, sizeof bootCapVal);\n'
        '    const uint64_t diskLruCapMB = effectiveDiskCacheCapMB(\n'
        '        gCacheDirectory.c_str(),\n'
        '        parseDiskCacheCapMB(nullptr, getenv("REDWOOD_DISK_CACHE_MAX_MB")),\n'
        '        explicitDiskCap);\n'
        '    if (!gCacheDirectory.empty()) {\n'
        '        scheduleDiskCacheLruPruneOnce(gCacheDirectory, diskLruCapMB);\n'
        '    }',
        "plugin w70 shared m2v disk-LRU 1024M floor",
    )
    return src


def main() -> int:
    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = g62.sha256_file(p)
    assert "RedwoodMetal_gpu63" in preserved, "Missing RedwoodMetal_gpu63!"
    assert g63.BRIDGE_A.is_file(), f"Missing {g63.BRIDGE_A}!"
    fe_o = g63.BP_DIR / "NativeBridgeMetalFrontend.o"
    assert fe_o.is_file(), f"Missing {fe_o}!"

    plugin_mm = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    old_base = g62.snapshot_or_restore(plugin_mm, "g1-RedwoodMetalPlugin.mm")
    g63_src = g63.patch_plugin_mm_w69(old_base)
    g64_src = patch_plugin_mm_w70(old_base)

    BP_DIR.mkdir(parents=True, exist_ok=True)
    plugin_g64_mm = BP_DIR / "g1-RedwoodMetalPlugin.mm"
    plugin_g64_mm.write_text(g64_src, encoding="utf-8", newline="\n")

    diff_text = "".join(
        difflib.unified_diff(
            g63_src.splitlines(keepends=True),
            g64_src.splitlines(keepends=True),
            "a/g1-RedwoodMetalPlugin.mm",
            "b/g1-RedwoodMetalPlugin.mm",
            n=3,
        )
    )
    OUT_PATCH.write_text(diff_text, encoding="utf-8", newline="\n")
    print(f"Exported {OUT_PATCH} ({OUT_PATCH.stat().st_size:,} B)", flush=True)

    primelist_path = BP_DIR / "nx789j_ios26_g64.primelist"
    shutil.copy2(g62.PRIMELIST_G60, primelist_path)

    sdk_compat = WORK_ROOT / "metal_sdk_compat.h"
    common_flags = [
        g62.CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(g62.RO_SDK),
        "-std=c++17", "-O2", "-fobjc-arc", "-fstack-protector-strong",
        "-include", str(sdk_compat),
        "-I", str(WORK_ROOT), "-I", str(AM_DIR), "-I", str(AM_DIR / "bridge"), "-I", str(AM_DIR / "ShaderCache"),
        "-I", str(g62.RO_GEN_DIR), "-I", str(g62.RO_MESA_INC),
        "-x", "objective-c++",
    ]
    pl_o = BP_DIR / "RedwoodMetalPlugin.o"
    g62.run(common_flags + ["-c", str(plugin_g64_mm), "-o", str(pl_o)], timeout=180)

    bundle_bin = BP_DIR / "RedwoodMetal"
    g62.run(
        [
            g62.CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(g62.RO_SDK), f"--ld-path={g62.LD64}",
            "-bundle", "-fstack-protector-strong",
            str(g62.RO_PM4_O), str(fe_o), str(pl_o), str(g63.BRIDGE_A),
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
    g62.run([g62.STRIP, "-x", str(bundle_bin)], timeout=60)
    g62.run([g62.CODESIGN, "-s", "-", "-f", str(bundle_bin)], timeout=60)
    g62.run([g62.CODESIGN, "-v", str(bundle_bin)], timeout=60)
    shutil.copy2(bundle_bin, OUT_BIN)

    nm_out = g62.run([g62.LLVM_NM, "-gU", str(OUT_BIN)], capture=True)
    assert "_redwood_metal_prime_worker_run" in nm_out
    raw = OUT_BIN.read_bytes()
    for m in [b"G64-w70", b"G63-w69", b"NBMmappedStorage", b"NATIVE_METAL_ASYNC_PIPELINE_THREADS"]:
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu64"

    for k, expected in preserved.items():
        assert g62.sha256_file(OUT_DIR / k) == expected, f"Historical artifact {k} modified!"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)
    print(f"SHA256 RedwoodMetal_gpu64 = {g62.sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)", flush=True)
    print("REDWOOD_METAL_GPU64_W70_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
