#!/usr/bin/env python3
"""Update RedwoodMetalPlugin.mm to prefer /redwood/lib hot-overlay, rebuild RedwoodMetal, and build /redwood/bin/hotd."""
import hashlib, os, pathlib, subprocess

root = pathlib.Path("/root/hakios-nx789j/gpu2-work")
stage = pathlib.Path("/mnt/l/hakios-artifacts/nx789j/stage2/trial-57-staging")
stage.mkdir(parents=True, exist_ok=True)
scratch = pathlib.Path("/mnt/c/Users/lcc/.gemini/antigravity/brain/34bd6f1f-2b8e-4e03-894c-00c5059df811/scratch")

env = os.environ.copy()
env["PATH"] = "/opt/unixnu-linux/CommandLineTools/usr/bin:" + env.get("PATH", "")

# 1. Patch RedwoodMetalPlugin.mm so /redwood/lib hot-overlay is checked first
plugin_mm = root / "build-plugin/RedwoodMetalPlugin.mm"
s = plugin_mm.read_text()

old_funcs = """static bool turnipLibraryPath(char *path, size_t size) {
    Dl_info info = {};
    if (dladdr(reinterpret_cast<const void *>(&turnipLibraryPath), &info) && info.dli_fname) {
        snprintf(path, size, "%s", info.dli_fname);
        if (char *slash = strrchr(path, '/')) {
            snprintf(slash + 1, size - size_t(slash + 1 - path), "libvulkan_freedreno.dylib");
            if (access(path, R_OK) == 0) return true;
        }
    }
    snprintf(path, size, "%s", "/redwood/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib");
    return access(path, R_OK) == 0;
}

static bool requestedPath(const char *name, char *path, size_t size) {
    Dl_info info = {};
    if (dladdr(reinterpret_cast<const void *>(&requestedPath), &info) && info.dli_fname) {
        snprintf(path, size, "%s", info.dli_fname);
        char *bundle = strstr(path, "/RedwoodMetal.bundle/");
        if (!bundle) bundle = strstr(path, "/NativeAdrenoMetal.bundle/");
        if (bundle) {
            snprintf(bundle + 1, size - size_t(bundle + 1 - path), "%s", name);
            if (access(path, R_OK) == 0) return true;
        }
    }
    snprintf(path, size, "/redwood/lib/%s", name);
    return access(path, R_OK) == 0;
}"""

new_funcs = """static bool turnipLibraryPath(char *path, size_t size) {
    snprintf(path, size, "%s", "/redwood/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib");
    if (access(path, R_OK) == 0) return true;
    Dl_info info = {};
    if (dladdr(reinterpret_cast<const void *>(&turnipLibraryPath), &info) && info.dli_fname) {
        snprintf(path, size, "%s", info.dli_fname);
        if (char *slash = strrchr(path, '/')) {
            snprintf(slash + 1, size - size_t(slash + 1 - path), "libvulkan_freedreno.dylib");
            if (access(path, R_OK) == 0) return true;
        }
    }
    return false;
}

static bool requestedPath(const char *name, char *path, size_t size) {
    snprintf(path, size, "/redwood/lib/%s", name);
    if (access(path, R_OK) == 0) return true;
    Dl_info info = {};
    if (dladdr(reinterpret_cast<const void *>(&requestedPath), &info) && info.dli_fname) {
        snprintf(path, size, "%s", info.dli_fname);
        char *bundle = strstr(path, "/RedwoodMetal.bundle/");
        if (!bundle) bundle = strstr(path, "/NativeAdrenoMetal.bundle/");
        if (bundle) {
            snprintf(bundle + 1, size - size_t(bundle + 1 - path), "%s", name);
            if (access(path, R_OK) == 0) return true;
        }
    }
    return false;
}"""

if old_funcs in s:
    plugin_mm.write_text(s.replace(old_funcs, new_funcs, 1))
    print("PATCHED RedwoodMetalPlugin.mm (prefer /redwood/lib hot-overlay)")
else:
    assert new_funcs in s, "unexpected RedwoodMetalPlugin.mm content"

# 2. Rebuild RedwoodMetal plugin
nm = root / "adrenometal"
fe = nm / "NativeBridgeMetalFrontend.mm"
b = root / "build-plugin"
compat_h = b / "gen/metal_sdk_compat.h"
ios_cxx = str(root / "bin/ios-clang++")
ios_cc = str(root / "bin/ios-clang")
bridge = str(root / "out-bridge/libnative_metal_bridge.a")
out_pl = root / "out-plugin/RedwoodMetal.bundle/RedwoodMetal"

subprocess.run([
    ios_cxx, "-O2", "-g", "-fstack-protector-strong", "-std=c++17", "-fobjc-arc",
    "-Wno-deprecated-declarations", "-bundle",
    "-include", str(compat_h),
    "-I", str(nm), "-I", str(root / "adreno740"), "-I", str(root / "mesa/include"),
    "-x", "objective-c++",
    str(plugin_mm),
    str(fe),
    "-x", "none",
    bridge,
    "-Wl,-dead_strip", "-lobjc", "-lz",
    "-framework", "Foundation", "-framework", "Metal", "-framework", "IOSurface", "-framework", "CoreFoundation",
    "-o", str(out_pl),
], env=env, check=True)
subprocess.run(["strip", "-x", str(out_pl)], env=env, check=True)
subprocess.run(["codesign", "-s", "-", "-f", str(out_pl)], env=env, check=True)
d_pl = out_pl.read_bytes()
print(f"PLUGIN_T57_OK size={len(d_pl)} sha256={hashlib.sha256(d_pl).hexdigest()}")

# 3. Compile /redwood/bin/hotd
hotd_c = scratch / "hotd.c"
hotd_bin = stage / "hotd"
subprocess.run([
    ios_cc, "-O2", "-Wall", "-Wextra", "-Werror",
    "-fstack-protector-strong",
    str(hotd_c),
    "-o", str(hotd_bin),
], env=env, check=True)
subprocess.run(["strip", "-x", str(hotd_bin)], env=env, check=True)
subprocess.run(["codesign", "-s", "-", "-f", str(hotd_bin)], env=env, check=True)
subprocess.run(["codesign", "-v", str(hotd_bin)], env=env, check=True)
os.chmod(hotd_bin, 0o755)
d_hd = hotd_bin.read_bytes()
print(f"HOTD_T57_OK size={len(d_hd)} sha256={hashlib.sha256(d_hd).hexdigest()}")
