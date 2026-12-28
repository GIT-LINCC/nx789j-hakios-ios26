#!/usr/bin/env python3
"""Build RedwoodMetal_gpu67 (Wave-75 / P2-7i: NativeMetal A830 Default-ON Dual-Backend Dispatcher).

Architecture:
  - Defaults all processes to `libNativeMetalA830.dylib` (`nm_v2_create_device_for_port`)
    with fail-closed automatic fallback to Wave-74c (`RedwoodMetal_gpu66`, Runtime ID
    `g63-b7f25b7df24e`, Turnip `gpu42`) on ANY dlopen / dlsym / device-open failure.
  - Preserves complete zero-reflash escape hatches back to Turnip/m2v:
      1. Env `NX_GPU_BACKEND=m2v|turnip|0` or `native|nativemetal|1` (highest priority)
      2. Boot-arg `nativemetal=0` (global kill-switch -> Turnip)
      3. Runtime config file (`/private/var/mobile/Library/Caches/RedwoodMetal/nx_nativemetal.conf`,
         `/var/jb/usr/lib/nx_nativemetal.conf`, `/var/jb/etc/nx_nativemetal.conf`,
         `/private/var/redwood-hot/nx_nativemetal.conf`, or bundled)
         with per-process `ProcName`, `!ProcName` exclusion, or `*` / `!*` wildcard
      4. Boot-arg `nativemetal=1` (restrict to system UI/compositor only) or `nativemetal=2` (all)
      5. Default fallback: `true` (NativeMetal A830)
  - Library search order:
      1. `/private/var/redwood-hot/libNativeMetalA830.dylib` (zero-reflash dev override)
      2. `/var/jb/usr/lib/libNativeMetalA830.dylib` (sandbox-readable dev override)
      3. Sibling `/redwood/lib/RedwoodMetal.bundle/libNativeMetalA830.dylib` (bundled in image)
  - On ANY dlopen / dlsym / device-open failure, automatically falls back to `redwood::clientDevice(port)`.
  - Reuses `libnative_metal_bridge_gpu66.a` and `NativeBridgeMetalFrontend.o` untouched (no Rust rebuild).
"""
from __future__ import annotations

import argparse
import difflib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import build_metal_g62_w68 as g62  # noqa: E402
import build_metal_g63_w69 as g63  # noqa: E402
import build_metal_g66_w74 as g66  # noqa: E402

WORK_ROOT = g63.WORK_ROOT
AM_DIR = g63.AM_DIR
OUT_DIR = g63.OUT_DIR
OUT_BRIDGE = g63.OUT_BRIDGE

BP_DIR = WORK_ROOT / "build-plugin-g67"
BRIDGE_A = g66.BRIDGE_A  # Reuse verified Wave-74c libnative_metal_bridge_gpu66.a untouched!
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu67"
OUT_PATCH = OUT_DIR / "g67-w75-nativemetal-dual.patch"
NM_DYLIB_SRC = Path("/root/hakios-nx789j-nm/build-ios-a830/libNativeMetalA830.dylib")
NM_DYLIB_OUT = OUT_DIR / "libNativeMetalA830.dylib"

SYNC_ROOT = Path("/root/hakios-nx789j-sysopt/sync")
REPO_PRIMELIST = SYNC_ROOT / "patches/gpu2/nx789j_ios26_g65.primelist"

DISPATCH_HELPER_CODE = r"""
// ---- G67/w75: Fail-Closed Dual-Backend NativeMetal A830 Dispatcher ----
static bool isSystemUiProcessForNativeMetal(const char *progname) {
    if (!progname || !progname[0]) return false;
    static const char *const kSysProcs[] = {
        "backboardd", "SpringBoard", "Preferences", "MobileSafari",
        "MobileSlideShow", "Camera", "Files", "Weather", "Maps",
        nullptr,
    };
    for (unsigned i = 0; kSysProcs[i]; ++i) {
        if (!strcmp(progname, kSysProcs[i])) return true;
    }
    return false;
}

static int parseNativeMetalConfigText(const char *buf, const char *progname) {
    // Returns: 1 = force NativeMetal, -1 = force exclude (m2v), 0 = no match.
    if (!buf || !progname || !progname[0]) return 0;
    int verdict = 0;
    const char *p = buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        if (!*p) break;
        const char *lineStart = p;
        while (*p && *p != '\r' && *p != '\n') ++p;
        const char *lineEnd = p;
        while (lineEnd > lineStart && (lineEnd[-1] == ' ' || lineEnd[-1] == '\t')) --lineEnd;
        if (lineStart >= lineEnd || *lineStart == '#') continue;
        bool neg = (*lineStart == '!');
        if (neg) ++lineStart;
        const size_t len = (size_t)(lineEnd - lineStart);
        if (len == 0) continue;
        if (len == 1 && lineStart[0] == '*') {
            if (verdict == 0) verdict = neg ? -1 : 1;
        } else if (strlen(progname) == len && memcmp(progname, lineStart, len) == 0) {
            return neg ? -1 : 1;
        }
    }
    return verdict;
}

static int checkNativeMetalConfigFiles(const char *progname) {
    static const char *const kPaths[] = {
        "/private/var/mobile/Library/Caches/RedwoodMetal/nx_nativemetal.conf",
        "/var/jb/usr/lib/nx_nativemetal.conf",
        "/var/jb/etc/nx_nativemetal.conf",
        "/private/var/redwood-hot/nx_nativemetal.conf",
        "/redwood/lib/RedwoodMetal.bundle/nx_nativemetal.conf",
        nullptr,
    };
    for (unsigned i = 0; kPaths[i]; ++i) {
        int fd = open(kPaths[i], O_RDONLY);
        if (fd < 0) continue;
        char buf[4096];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        int v = parseNativeMetalConfigText(buf, progname);
        if (v != 0) return v;
    }
    return 0;
}

static bool shouldUseNativeMetal(const char *progname, const char *envBackend, const char *bootVal, int confVerdict) {
    if (envBackend && envBackend[0]) {
        if (!strcmp(envBackend, "m2v") || !strcmp(envBackend, "turnip") || !strcmp(envBackend, "0"))
            return false;
        if (!strcmp(envBackend, "native") || !strcmp(envBackend, "nativemetal") || !strcmp(envBackend, "1"))
            return true;
    }
    if (bootVal && !strcmp(bootVal, "0")) return false;
    if (confVerdict < 0) return false;
    if (confVerdict > 0) return true;
    if (bootVal && !strcmp(bootVal, "2")) return true;
    if (bootVal && !strcmp(bootVal, "1")) return isSystemUiProcessForNativeMetal(progname);
    return true;
}

static bool nativeMetalLibraryPath(char *path, size_t size) {
    static const char *const kOverrides[] = {
        "/private/var/redwood-hot/libNativeMetalA830.dylib",
        "/private/var/mobile/Library/Caches/RedwoodMetal/libNativeMetalA830.dylib",
        "/var/jb/usr/lib/libNativeMetalA830.dylib",
        "/redwood/lib/RedwoodMetal.bundle/libNativeMetalA830.dylib",
        nullptr,
    };
    for (unsigned i = 0; kOverrides[i]; ++i) {
        if (access(kOverrides[i], R_OK) == 0) {
            snprintf(path, size, "%s", kOverrides[i]);
            return true;
        }
    }
    Dl_info info = {};
    if (dladdr(reinterpret_cast<const void *>(&nativeMetalLibraryPath), &info) && info.dli_fname) {
        snprintf(path, size, "%s", info.dli_fname);
        if (char *slash = strrchr(path, '/')) {
            snprintf(slash + 1, size - size_t(slash + 1 - path), "libNativeMetalA830.dylib");
            if (access(path, R_OK) == 0) return true;
        }
    }
    return false;
}

static id tryOpenNativeMetalDevice(unsigned port) {
    const char *me = getprogname() ?: "";
    char bootVal[16] = {};
    const bool hasBoot = bootArgValue("nativemetal=", bootVal, sizeof bootVal);
    const int confVerdict = checkNativeMetalConfigFiles(me);
    if (!shouldUseNativeMetal(me, getenv("NX_GPU_BACKEND"), hasBoot ? bootVal : nullptr, confVerdict)) {
        return nil;
    }

    static std::mutex gNmMu;
    static id gNmDev = nil;
    std::lock_guard<std::mutex> lk(gNmMu);
    if (gNmDev) return gNmDev;

    char dylibPath[1024] = {};
    if (!nativeMetalLibraryPath(dylibPath, sizeof dylibPath)) {
        consoleLog("redwood-metal[%s %d]: nativemetal fallback -> m2v (libNativeMetalA830.dylib not found)\n",
                   me, getpid());
        return nil;
    }
    void *lib = dlopen(dylibPath, RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        consoleLog("redwood-metal[%s %d]: nativemetal fallback -> m2v (dlopen failed: %s)\n",
                   me, getpid(), dlerror() ?: "unknown");
        return nil;
    }
    using CreateFn = id (*)(uint32_t);
    auto createFn = reinterpret_cast<CreateFn>(dlsym(lib, "nm_v2_create_device_for_port"));
    if (!createFn) {
        consoleLog("redwood-metal[%s %d]: nativemetal fallback -> m2v (missing nm_v2_create_device_for_port)\n",
                   me, getpid());
        return nil;
    }
    id dev = createFn(port);
    if (!dev) {
        consoleLog("redwood-metal[%s %d]: nativemetal fallback -> m2v (create returned nil)\n",
                   me, getpid());
        return nil;
    }
    gNmDev = dev;
    consoleLog("redwood-metal[%s %d]: G67-w75 NativeMetal A830 active (path=%s boot=%s conf=%d)\n",
               me, getpid(), dylibPath, hasBoot ? bootVal : "unset", confVerdict);
    return gNmDev;
}
"""


def patch_plugin_mm_w75_nm(src: str) -> str:
    src = g66.patch_plugin_mm_w74(src)
    src = g62.replace_once(
        src,
        "}  // namespace redwood\n\n@implementation NativeAdrenoMetalDevice",
        DISPATCH_HELPER_CODE + "\n}  // namespace redwood\n\n@implementation NativeAdrenoMetalDevice",
        "plugin w75 insert NativeMetal A830 dual-backend dispatcher",
    )
    src = g62.replace_once(
        src,
        "    return redwood::clientDevice(port);\n}\n@end",
        "    if (id nmDev = redwood::tryOpenNativeMetalDevice(port)) {\n"
        "        return nmDev;\n"
        "    }\n"
        "    return redwood::clientDevice(port);\n}\n@end",
        "plugin w75 wire tryOpenNativeMetalDevice with fail-closed fallback",
    )
    return src


def run_host_dispatch_unit_test() -> None:
    test_cpp = r"""
#include <cassert>
#include <cstdio>
#include <cstring>

static bool isSystemUiProcessForNativeMetal(const char *progname) {
    if (!progname || !progname[0]) return false;
    static const char *const kSysProcs[] = {
        "backboardd", "SpringBoard", "Preferences", "MobileSafari",
        "MobileSlideShow", "Camera", "Files", "Weather", "Maps",
        nullptr,
    };
    for (unsigned i = 0; kSysProcs[i]; ++i) {
        if (!strcmp(progname, kSysProcs[i])) return true;
    }
    return false;
}

static int parseNativeMetalConfigText(const char *buf, const char *progname) {
    if (!buf || !progname || !progname[0]) return 0;
    int verdict = 0;
    const char *p = buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        if (!*p) break;
        const char *lineStart = p;
        while (*p && *p != '\r' && *p != '\n') ++p;
        const char *lineEnd = p;
        while (lineEnd > lineStart && (lineEnd[-1] == ' ' || lineEnd[-1] == '\t')) --lineEnd;
        if (lineStart >= lineEnd || *lineStart == '#') continue;
        bool neg = (*lineStart == '!');
        if (neg) ++lineStart;
        const size_t len = (size_t)(lineEnd - lineStart);
        if (len == 0) continue;
        if (len == 1 && lineStart[0] == '*') {
            if (verdict == 0) verdict = neg ? -1 : 1;
        } else if (strlen(progname) == len && memcmp(progname, lineStart, len) == 0) {
            return neg ? -1 : 1;
        }
    }
    return verdict;
}

static bool shouldUseNativeMetal(const char *progname, const char *envBackend, const char *bootVal, int confVerdict) {
    if (envBackend && envBackend[0]) {
        if (!strcmp(envBackend, "m2v") || !strcmp(envBackend, "turnip") || !strcmp(envBackend, "0"))
            return false;
        if (!strcmp(envBackend, "native") || !strcmp(envBackend, "nativemetal") || !strcmp(envBackend, "1"))
            return true;
    }
    if (bootVal && !strcmp(bootVal, "0")) return false;
    if (confVerdict < 0) return false;
    if (confVerdict > 0) return true;
    if (bootVal && !strcmp(bootVal, "2")) return true;
    if (bootVal && !strcmp(bootVal, "1")) return isSystemUiProcessForNativeMetal(progname);
    return true;
}

int main() {
    // 1. Default ON (P2-7i: NativeMetal A830 is the default backend for all processes)
    assert(shouldUseNativeMetal("backboardd", nullptr, nullptr, 0));
    assert(shouldUseNativeMetal("Client-IOS-Shipping", nullptr, nullptr, 0));
    assert(shouldUseNativeMetal("Resident Evil 4", nullptr, nullptr, 0));
    // 2. Kill-switch nativemetal=0 beats conf and default-ON
    assert(!shouldUseNativeMetal("Preferences", nullptr, "0", 1));
    assert(!shouldUseNativeMetal("backboardd", nullptr, "0", 0));
    // 3. Explicit env beats kill-switch and default-ON
    assert(shouldUseNativeMetal("Preferences", "native", "0", -1));
    assert(!shouldUseNativeMetal("Preferences", "m2v", "2", 1));
    assert(!shouldUseNativeMetal("backboardd", "turnip", nullptr, 0));
    assert(!shouldUseNativeMetal("backboardd", "0", nullptr, 0));
    // 4. Config parsing: wildcard + exact exclusion + !* global exclusion + comments + whitespace
    const char *cfg = "# test\n  *  \n!backboardd\n  Client-IOS-Shipping  \n";
    assert(parseNativeMetalConfigText(cfg, "backboardd") == -1);
    assert(parseNativeMetalConfigText(cfg, "Client-IOS-Shipping") == 1);
    assert(parseNativeMetalConfigText(cfg, "Preferences") == 1);
    assert(!shouldUseNativeMetal("backboardd", nullptr, "2", parseNativeMetalConfigText(cfg, "backboardd")));
    assert(!shouldUseNativeMetal("backboardd", nullptr, nullptr, parseNativeMetalConfigText(cfg, "backboardd")));
    const char *cfgAllOff = "!*\nPreferences\n";
    assert(!shouldUseNativeMetal("backboardd", nullptr, nullptr, parseNativeMetalConfigText(cfgAllOff, "backboardd")));
    assert(shouldUseNativeMetal("Preferences", nullptr, nullptr, parseNativeMetalConfigText(cfgAllOff, "Preferences")));
    // 5. Boot-arg nativemetal=1 restricts to system UI only, nativemetal=2 selects all
    assert(shouldUseNativeMetal("backboardd", nullptr, "1", 0));
    assert(shouldUseNativeMetal("Preferences", nullptr, "1", 0));
    assert(!shouldUseNativeMetal("Client-IOS-Shipping", nullptr, "1", 0));
    assert(shouldUseNativeMetal("Client-IOS-Shipping", nullptr, "2", 0));
    std::printf("[PASS] g67_w75_dispatch_unit_test: all 21 assertions passed\n");
    return 0;
}
"""
    with tempfile.TemporaryDirectory(prefix="g67_test_") as td:
        src = Path(td) / "test.cpp"
        exe = Path(td) / "test"
        src.write_text(test_cpp, encoding="utf-8")
        subprocess.run(
            ["g++", "-std=c++20", "-O1", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", str(src), "-o", str(exe)],
            check=True,
        )
        subprocess.run([str(exe)], check=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-tests", action="store_true")
    args = ap.parse_args()

    assert BRIDGE_A.is_file(), f"Missing verified Wave-74c staticlib: {BRIDGE_A}"
    assert NM_DYLIB_SRC.is_file(), f"Missing verified NativeMetal A830 dylib: {NM_DYLIB_SRC}"
    fe_o = g63.BP_DIR / "NativeBridgeMetalFrontend.o"
    assert fe_o.is_file(), f"Missing {fe_o}"
    assert REPO_PRIMELIST.is_file(), f"Missing {REPO_PRIMELIST}"

    if not args.skip_tests:
        run_host_dispatch_unit_test()

    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = g62.sha256_file(p)
    assert "RedwoodMetal_gpu66" in preserved, "Missing RedwoodMetal_gpu66!"

    # Generate isolated g67 plugin source (WITHOUT mutating WORK_ROOT/g1-RedwoodMetalPlugin.mm)
    old_plugin = g62.snapshot_or_restore(WORK_ROOT / "g1-RedwoodMetalPlugin.mm", "g1-RedwoodMetalPlugin.mm")
    g66_plugin = g66.patch_plugin_mm_w74(old_plugin)
    g67_plugin = patch_plugin_mm_w75_nm(old_plugin)

    diff = "".join(
        difflib.unified_diff(
            g66_plugin.splitlines(keepends=True),
            g67_plugin.splitlines(keepends=True),
            "a/g1-RedwoodMetalPlugin.mm",
            "b/g1-RedwoodMetalPlugin.mm",
            n=3,
        )
    )
    OUT_PATCH.write_text(diff, encoding="utf-8", newline="\n")
    print(f"Exported {OUT_PATCH} ({OUT_PATCH.stat().st_size:,} B)", flush=True)

    BP_DIR.mkdir(parents=True, exist_ok=True)
    plugin_g67_mm = BP_DIR / "g1-RedwoodMetalPlugin.mm"
    plugin_g67_mm.write_text(g67_plugin, encoding="utf-8", newline="\n")
    primelist_path = BP_DIR / "nx789j_ios26_g65.primelist"
    shutil.copy2(REPO_PRIMELIST, primelist_path)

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
    g62.run(common_flags + ["-c", str(plugin_g67_mm), "-o", str(pl_o)], timeout=180)

    bundle_bin = BP_DIR / "RedwoodMetal"
    g62.run(
        [
            g62.CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(g62.RO_SDK), f"--ld-path={g62.LD64}",
            "-bundle", "-fstack-protector-strong",
            str(g62.RO_PM4_O), str(fe_o), str(pl_o), str(BRIDGE_A),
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

    shutil.copy2(NM_DYLIB_SRC, NM_DYLIB_OUT)
    g62.run([g62.CODESIGN, "-v", str(NM_DYLIB_OUT)], timeout=30)

    raw = OUT_BIN.read_bytes()
    for marker in (
        b"G67-w75 NativeMetal A830 active",
        b"libNativeMetalA830.dylib",
        b"nm_v2_create_device_for_port",
        b"nx_nativemetal.conf",
        b"NX_GPU_BACKEND",
        b"g63-b7f25b7df24e",
    ):
        assert marker in raw, f"Missing expected marker {marker!r} in RedwoodMetal_gpu67"

    for k, expected in preserved.items():
        assert g62.sha256_file(OUT_DIR / k) == expected, f"Historical artifact {k} modified!"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)
    print(f"SHA256 RedwoodMetal_gpu67       = {g62.sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)", flush=True)
    print(f"SHA256 libNativeMetalA830.dylib = {g62.sha256_file(NM_DYLIB_OUT)} ({NM_DYLIB_OUT.stat().st_size:,} B)", flush=True)
    print("REDWOOD_METAL_GPU67_W75_NM_BUILD_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
