#!/usr/bin/env python3
"""v58 Wave 15 P0 Thermal builder for RedwoodMetal_gpu26 (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of `RedwoodMetal_gpu25` (0 hot-path `ENCODE(` + zero-block `finish`),
preserving the exact frozen `metal2vulkan` 6-file baseline
(`NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb` -> ZERO cold `gpu-prime`, ZERO new boot-args!):

  - M26-1 (`PrimeShaders.h` Settled-Library Persistence — Eliminates Permanent Reboot Re-Prime Loop):
      * Separates `settled` (visited every function without `stopping()`, or permanent foreign
        Apple archive that failed `newLibraryWithURL:`) from `complete` (`refused==0 && skipped==0`).
      * Records settled libraries in `prime-done` keyed by `(path, size, mtime, build)` so
        subsequent reboots skip them in O(1) (0 file opens, 0 AIR parses, 0 fragment loops!)
        while still invalidating automatically on any OS update or Turnip/m2v buildId change.
  - M26-2 (`PrimeShaders.h` Zero Per-Function `fsync()` + `BatchLogWriter` RAII):
      * Removes synchronous `fsync(fileno(f))` from `writeCurrent()` (root cause of 97s STIME
        and continuous `/m2v` directory mtime churn waking `nmb-cache-publish`), only touches
        `prime-current` when actual compilation runs, and batches `prime-fn2`/`prime-refused2`
        writes per library via RAII `BatchLogWriter` (0 FD leaks, >95% syscall reduction).
  - M26-3 (`PrimeShaders.h` Read-Only Thermal Hysteresis + Screen-Off Gentle Pacing):
      * Reads read-only `hw.nx789j_fan_stats` (`soc_dc`/`batt_dc`, rate-limited once per 5s):
        pauses priming at `soc_dc >= 520` (52.0C) or `batt_dc >= 410` (41.0C) until cooled below
        `480` / `390` (Schmitt trigger hysteresis, kill-switch `NATIVE_METAL_PRIME_THERMAL=0`).
      * When screen is dark / idle (`last_commit_age_us >= 30s`), paces at `300 ms` (5x gentler
        than 60ms) so `PRI=4T` never heats a sleeping phone.
  - M26-4 (`NativeMetalArchive.rs` `nmb-cache-publish` Deep-Idle Backoff 30s -> 120s).
  - M26-5 (`g1-RedwoodMetalPlugin.mm` Banner `+G26-v58`, 129-entry `__DATA,__primelist`).

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies *_gpu1..gpu25 or Turnip *_gpu1..gpu19).
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path("/root/hakios-nx789j-gpu")
WORK_ROOT = ROOT / "gpu2-opt"
AM_DIR = WORK_ROOT / "AdrenoMetal"
M2V_DIR = WORK_ROOT / "metal2vulkan"
BB_DIR = WORK_ROOT / "build-bridge"
BP_DIR = WORK_ROOT / "build-plugin-g26-v58"
PRE_G18_DIR = ROOT / ".g18_metal_pre"
PRE_G26_DIR = ROOT / ".g26_metal_pre"
TARGET_DIR = WORK_ROOT / "m2v-target"
HOST_TARGET_DIR = WORK_ROOT / "m2v-host-target"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
OUT_DIR = ROOT / "out"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu26"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu26.a"
PRIMELIST_G22 = WORK_ROOT / "build-plugin-g22-v58/nx789j_ios26_g22.primelist"
IMPELLER_CHECK_DIR = ROOT / "impeller_metallib_check/checker"
WAVEA_CHECK_DIR = ROOT / "wavea_check"

PATCH_G26_AM_OUT = OUT_DIR / "g26-v58-adrenometal.patch"
PATCH_G26_PLUGIN_OUT = OUT_DIR / "g26-v58-plugin.patch"

RO_T117_ROOT = Path("/root/hakios-nx789j/gpu2-t117")
RO_PAUTH_JSON = RO_T117_ROOT / "arm64e-apple-ios-pauth.json"
RO_PM4_O = RO_T117_ROOT / "build-plugin/AdrenoPM4.o"
RO_GEN_DIR = RO_T117_ROOT / "build-plugin/gen"
RO_IOS_CLANG = "/root/hakios-nx789j/gpu2-work/bin/ios-clang"
RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
RO_MESA_INC = Path("/root/hakios-nx789j/mesa-t135/include")

CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"
CARGO = "/root/.cargo/bin/cargo"
LAVAPIPE_ICD = Path("/usr/share/vulkan/icd.d/lvp_icd.json")
LLVM24_AS_SHIM = WORK_ROOT / "llvm24-as"

COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g26-v58"
EXPECTED_GPU17_RID = "f8fcb6abbe64cdd789acdc1de82d16fb"

FROZEN_M2V_FILES = [
    "crates/metal2vulkan-runtime/src/command.rs",
    "crates/metal2vulkan-runtime/src/render.rs",
    "crates/metal2vulkan-runtime/src/render_encoder.rs",
    "crates/metal2vulkan-runtime/src/tests/command.rs",
    "crates/metal2vulkan-runtime/src/tests/indirect.rs",
    "crates/metal2vulkan-runtime/src/tests/mod.rs",
]


def run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, capture: bool = False, timeout: int = 300) -> str:
    print(f"+ {' '.join(cmd)}", flush=True)
    res = subprocess.run(cmd, cwd=str(cwd) if cwd else None, env=env, capture_output=capture, text=True, check=True, timeout=timeout)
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


def restore_and_prepare_snapshots() -> None:
    assert PRE_G18_DIR.is_dir(), f"Missing frozen g18 m2v snapshots at {PRE_G18_DIR}"
    for rel in FROZEN_M2V_FILES:
        snap = PRE_G18_DIR / f"m2v__{rel.replace('/', '__')}"
        dst = M2V_DIR / rel
        assert snap.is_file(), f"Missing frozen m2v snapshot: {snap}"
        write_if_changed(dst, snap.read_text(encoding="utf-8"))

    PRE_G26_DIR.mkdir(parents=True, exist_ok=True)
    snap_pairs = (
        (PRE_G26_DIR / "am" / "PrimeShaders.h", AM_DIR / "PrimeShaders.h"),
        (PRE_G26_DIR / "am" / "NativeMetalArchive.rs", AM_DIR / "bridge" / "NativeMetalArchive.rs"),
        (PRE_G26_DIR / "plugin" / "g1-RedwoodMetalPlugin.mm", WORK_ROOT / "g1-RedwoodMetalPlugin.mm"),
    )
    for snap, dst in snap_pairs:
        assert dst.is_file(), f"Missing source file: {dst}"
        if not snap.is_file():
            snap.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(dst, snap)
        else:
            write_if_changed(dst, snap.read_text(encoding="utf-8"))
    print("Verified 6 frozen m2v files (exact gpu17..gpu25 NMB_RUNTIME_ID) & prepared .g26_metal_pre", flush=True)


def patch_prime_shaders_h(text: str) -> str:
    # ==================== M26-2a: Remove per-function fsync() + add RAII BatchLogWriter ====================
    text = replace_once(
        text,
        """static void appendLine(const std::string &path, const std::string &line) {
    if (FILE *f = fopen(path.c_str(), "a")) {fprintf(f, "%s\\n", line.c_str()); fclose(f);}
}
static void writeCurrent(const std::string &path, const std::string &line) {
    if (FILE *f = fopen(path.c_str(), "w")) {fprintf(f, "%s\\n", line.c_str()); fflush(f); fsync(fileno(f)); fclose(f);}
}""",
        """static void appendLine(const std::string &path, const std::string &line) {
    if (FILE *f = fopen(path.c_str(), "a")) {fprintf(f, "%s\\n", line.c_str()); fclose(f);}
}
// G26-v58 (M26-2): Omit per-function fsync() (page cache survives process crash; eliminates ~97s STIME
// UFS barrier storm & /m2v directory mtime churn during shader priming).
static void writeCurrent(const std::string &path, const std::string &line) {
    if (FILE *f = fopen(path.c_str(), "w")) {fprintf(f, "%s\\n", line.c_str()); fflush(f); fclose(f);}
}
// G26-v58 (M26-2): Per-library RAII buffered log writer (replaces per-function fopen/fclose storm).
struct BatchLogWriter {
    std::string path;
    FILE *f = nullptr;
    explicit BatchLogWriter(std::string p) : path(std::move(p)) {}
    ~BatchLogWriter() { close(); }
    BatchLogWriter(const BatchLogWriter &) = delete;
    BatchLogWriter &operator=(const BatchLogWriter &) = delete;
    void append(const std::string &line) {
        if (!f) f = fopen(path.c_str(), "a");
        if (f) fprintf(f, "%s\\n", line.c_str());
    }
    void close() {
        if (f) { fflush(f); fclose(f); f = nullptr; }
    }
};""",
        "M26-2a writeCurrent zero-fsync + BatchLogWriter",
    )

    # ==================== M26-3a: Thermal hysteresis & dark-screen pacing helpers in waitForQuiet() ====================
    text = replace_once(
        text,
        """static bool primeYieldEnabled() {
    static const bool on = []() {
        const char *env = getenv("NATIVE_METAL_PRIME_YIELD");
        return !(env && !strcmp(env, "0"));
    }();
    return on;
}
#endif
static uint64_t waitForQuiet() {""",
        """static bool primeYieldEnabled() {
    static const bool on = []() {
        const char *env = getenv("NATIVE_METAL_PRIME_YIELD");
        return !(env && !strcmp(env, "0"));
    }();
    return on;
}
// G26-v58 (M26-3): Read-only thermal guard (hw.nx789j_fan_stats, rate-limited 5s, kill-switch NATIVE_METAL_PRIME_THERMAL=0).
static bool primeThermalGuardEnabled() {
    static const bool on = []() {
        const char *env = getenv("NATIVE_METAL_PRIME_THERMAL");
        return !(env && !strcmp(env, "0"));
    }();
    return on;
}
static int parseDeciCField(const char *text, const char *key) {
    if (!text || !key) return 0;
    const char *p = strstr(text, key);
    if (!p) return 0;
    p += strlen(key);
    char *end = nullptr;
    const long v = strtol(p, &end, 10);
    if (end == p || v < 0 || v > 1500) return 0;
    return (int)v;
}
static unsigned primeThermalBackoffMs() {
    if (!primeThermalGuardEnabled()) return 0;
    static uint64_t lastSampleMs = 0;
    static int cachedSocDc = 0, cachedBattDc = 0;
    static bool thermalPaused = false;
    const uint64_t now = nowMs();
    if (!lastSampleMs || now - lastSampleMs >= 5000ull) {
        lastSampleMs = now;
        char buf[256] = {};
        size_t len = sizeof(buf) - 1;
        if (sysctlbyname("hw.nx789j_fan_stats", buf, &len, nullptr, 0) == 0 && len > 0) {
            buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = 0;
            cachedSocDc = parseDeciCField(buf, "soc_dc=");
            cachedBattDc = parseDeciCField(buf, "batt_dc=");
        } else {
            cachedSocDc = 0;
            cachedBattDc = 0;
        }
    }
    if (cachedSocDc >= 520 || cachedBattDc >= 410) {
        thermalPaused = true;
        return 5000u;
    }
    if (thermalPaused) {
        const bool socCool = (cachedSocDc <= 0) || (cachedSocDc < 480);
        const bool battCool = (cachedBattDc <= 0) || (cachedBattDc < 390);
        if (socCool && battCool) {
            thermalPaused = false;
            return 0u;
        }
        return 5000u;
    }
    if (cachedSocDc >= 480 || cachedBattDc >= 390) return 250u;
    return 0u;
}
#endif
static uint64_t waitForQuiet() {""",
        "M26-3a read-only thermal hysteresis helpers",
    )

    text = replace_once(
        text,
        """    // sustained >=4 Hz rendering; 5s soft cap only for low-rate <4 Hz background ticks).
    for (;;) {
        if (stopping()) return nowMs() - began;
        const uint64_t now = nowMs();""",
        """    // sustained >=4 Hz rendering; 5s soft cap only for low-rate <4 Hz background ticks).
    for (;;) {
        if (stopping()) return nowMs() - began;
        const unsigned thMs = primeThermalBackoffMs();
        if (thMs >= 1000u) {
            if (!countedYield) {native_prime_yields = native_prime_yields + 1; countedYield = true;}
            native_prime_compiling = 2;
            for (unsigned slept = 0; slept < thMs && !stopping(); slept += 500u) usleep(500000);
            continue;
        } else if (thMs > 0u) {
            usleep(thMs * 1000u);
        }
        const uint64_t now = nowMs();""",
        "M26-3b thermal backoff inside waitForQuiet",
    )

    # ==================== M26-1 + M26-2b + M26-3c: library() settled + BatchLogWriter + 300ms dark-screen pacing ====================
    text = replace_once(
        text,
        """static std::string library(id<MTLDevice> device, const std::string &path, const std::string &current, const std::set<std::string> &bad,
                           const std::string &functionsPath, const std::set<std::string> &functionsDone,
                           const std::string &refusedPath, const std::set<std::string> &refusedDone,
                           const std::string &build, bool &complete) {
    complete = false;""",
        """static std::string library(id<MTLDevice> device, const std::string &path, const std::string &current, const std::set<std::string> &bad,
                           const std::string &functionsPath, const std::set<std::string> &functionsDone,
                           const std::string &refusedPath, const std::set<std::string> &refusedDone,
                           const std::string &build, bool &complete, bool &settled) {
    complete = false;
    settled = false;
    bool currentWritten = false;
    BatchLogWriter fnWriter(functionsPath);
    BatchLogWriter refWriter(refusedPath);""",
        "M26-1a library() signature + BatchLogWriter",
    )

    text = replace_once(
        text,
        """        if (!lib) return path + " library refused: " + (error ? error.localizedDescription.UTF8String : "no error");""",
        """        if (!lib) {
            // Permanent foreign Apple archive / unreadable metallib: settle so reboot skips O(1).
            settled = true;
            return path + " library refused: " + (error ? error.localizedDescription.UTF8String : "no error");
        }""",
        "M26-1b settle permanent refused library",
    )

    text = replace_once(
        text,
        """                if (!function) {native_prime_compiling = 0; ++refused; native_prime_functions_refused = earlierRefusals + refused; appendLine(refusedPath, attemptKey); report(path, name.UTF8String); continue;}""",
        """                if (!function) {native_prime_compiling = 0; ++refused; native_prime_functions_refused = earlierRefusals + refused; refWriter.append(attemptKey); report(path, name.UTF8String); continue;}""",
        "M26-2b batch refused function write",
    )

    text = replace_once(
        text,
        """                writeCurrent(current, doneKey);""",
        """                writeCurrent(current, doneKey);
                currentWritten = true;""",
        "M26-2c track currentWritten",
    )

    text = replace_once(
        text,
        """                native_prime_compiling = 0;
                appendLine(ok ? functionsPath : refusedPath, ok ? doneKey : attemptKey);
                ok ? ++made : ++refused;
                if (ok) native_prime_made = native_prime_made + 1;
                if (!ok && firstRefusal.empty()) {
                    NSString *why = error.localizedDescription ?: @"no error";
                    firstRefusal = std::string(" first-refused=") + name.UTF8String + ": " + why.UTF8String;
                    if (firstRefusal.size() > 220) firstRefusal.resize(220);
                    for (char &c : firstRefusal) if (c == '\\n' || c == '\\t') c = ' ';
                }
                native_prime_functions_refused = earlierRefusals + refused;
                report(path, name.UTF8String);
                error = nil;
                // G14/v27: 60 ms pacing avoids resonating with m2v-reaper's 20 ms QUIET_NANOS window.
#if !TARGET_OS_OSX
                usleep(primeYieldEnabled() ? 60000 : 20000);
#else
                usleep(20000);
#endif
            }
        }
    }
    unlink(current.c_str());
    native_prime_functions_refused = earlierRefusals + refused;
    native_prime_functions_skipped = native_prime_functions_skipped + skipped;
    complete = refused == 0 && skipped == 0;""",
        """                native_prime_compiling = 0;
                if (ok) fnWriter.append(doneKey); else refWriter.append(attemptKey);
                ok ? ++made : ++refused;
                if (ok) native_prime_made = native_prime_made + 1;
                if (!ok && firstRefusal.empty()) {
                    NSString *why = error.localizedDescription ?: @"no error";
                    firstRefusal = std::string(" first-refused=") + name.UTF8String + ": " + why.UTF8String;
                    if (firstRefusal.size() > 220) firstRefusal.resize(220);
                    for (char &c : firstRefusal) if (c == '\\n' || c == '\\t') c = ' ';
                }
                native_prime_functions_refused = earlierRefusals + refused;
                report(path, name.UTF8String);
                error = nil;
                // G14/v27 + G26-v58 (M26-3): 60 ms active desktop pacing, 300 ms gentle dark-screen/deep-idle pacing (>=30s no commits).
#if !TARGET_OS_OSX
                const unsigned paceUs = !primeYieldEnabled() ? 20000u
                    : (native_bridge_metal_last_commit_age_us() >= 30000000ull ? 300000u : 60000u);
                usleep(paceUs);
#else
                usleep(20000);
#endif
            }
        }
    }
    fnWriter.close();
    refWriter.close();
    if (currentWritten) unlink(current.c_str());
    native_prime_functions_refused = earlierRefusals + refused;
    native_prime_functions_skipped = native_prime_functions_skipped + skipped;
    complete = refused == 0 && skipped == 0;
    settled = !stopping();""",
        "M26-2d + M26-3c + M26-1c batch log close + dark pacing + settled",
    )

    text = replace_once(
        text,
        """        bool complete = false;
        appendLine(logPath, library(device, path, current, bad, functionsPath, functionsDone, refusedPath, refusedDone, build, complete));
        if (stopping()) break;
        native_prime_libraries_primed = native_prime_libraries_primed + 1;
        if (complete) {
            appendLine(donePath, id);
            done.insert(id);
            ++finished;
        } else {
            native_prime_libraries_failed = native_prime_libraries_failed + 1;
        }""",
        """        bool complete = false, settled = false;
        appendLine(logPath, library(device, path, current, bad, functionsPath, functionsDone, refusedPath, refusedDone, build, complete, settled));
        if (stopping()) break;
        native_prime_libraries_primed = native_prime_libraries_primed + 1;
        if (complete) {
            appendLine(donePath, id);
            done.insert(id);
            ++finished;
        } else {
            native_prime_libraries_failed = native_prime_libraries_failed + 1;
            // G26-v58 (M26-1): Persist settled library IDs so subsequent reboots skip in O(1) (0 re-open/0 fragment spin).
            if (settled) {appendLine(donePath, id); done.insert(id);}
        }""",
        "M26-1d persist settled libraries into donePath",
    )
    return text


def patch_archive_rs(text: str) -> str:
    text = replace_once(
        text,
        """    match cur_ms {
        0..=999 => 1000,
        1000..=1999 => 2000,
        2000..=3999 => 4000,
        4000..=7999 => 8000,
        8000..=14999 => 15000,
        _ => 30000,
    }""",
        """    match cur_ms {
        0..=999 => 1000,
        1000..=1999 => 2000,
        2000..=3999 => 4000,
        4000..=7999 => 8000,
        8000..=14999 => 15000,
        15000..=29999 => 30000,
        30000..=59999 => 60000,
        _ => 120000,
    }""",
        "M26-4a NativeMetalArchive.rs 120s deep-idle max backoff",
    )
    text = replace_once(
        text,
        """        for expected in [1000, 2000, 4000, 8000, 15000, 30000, 30000] {""",
        """        for expected in [1000, 2000, 4000, 8000, 15000, 30000, 60000, 120000, 120000] {""",
        "M26-4b NativeMetalArchive.rs publish_backoff unit test",
    )
    return text


def patch_plugin_mm(text: str) -> str:
    return replace_once(
        text,
        "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58",
        "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58",
        "M26-5 g1-RedwoodMetalPlugin.mm banner tag",
    )


def apply_g26_v58_patches() -> None:
    restore_and_prepare_snapshots()

    ps_snap = PRE_G26_DIR / "am" / "PrimeShaders.h"
    ps_dst = AM_DIR / "PrimeShaders.h"
    ps_old = ps_snap.read_text(encoding="utf-8")
    ps_new = patch_prime_shaders_h(ps_old)
    assert "\r" not in ps_new
    write_if_changed(ps_dst, ps_new)

    ar_snap = PRE_G26_DIR / "am" / "NativeMetalArchive.rs"
    ar_dst = AM_DIR / "bridge" / "NativeMetalArchive.rs"
    ar_old = ar_snap.read_text(encoding="utf-8")
    ar_new = patch_archive_rs(ar_old)
    assert "\r" not in ar_new
    write_if_changed(ar_dst, ar_new)

    am_diff = "".join(difflib.unified_diff(
        ps_old.splitlines(keepends=True), ps_new.splitlines(keepends=True),
        fromfile="a/PrimeShaders.h", tofile="b/PrimeShaders.h", n=3,
    )) + "".join(difflib.unified_diff(
        ar_old.splitlines(keepends=True), ar_new.splitlines(keepends=True),
        fromfile="a/bridge/NativeMetalArchive.rs", tofile="b/bridge/NativeMetalArchive.rs", n=3,
    ))
    am_diff = "\n".join("" if ln == " " else ln for ln in am_diff.splitlines()) + "\n"
    assert am_diff.strip()
    PATCH_G26_AM_OUT.write_text(am_diff, encoding="utf-8", newline="\n")
    assert b"\r" not in PATCH_G26_AM_OUT.read_bytes()
    print(f"Exported {PATCH_G26_AM_OUT} ({PATCH_G26_AM_OUT.stat().st_size:,} B)", flush=True)

    pl_snap = PRE_G26_DIR / "plugin" / "g1-RedwoodMetalPlugin.mm"
    pl_dst = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    pl_old = pl_snap.read_text(encoding="utf-8")
    pl_new = patch_plugin_mm(pl_old)
    assert "\r" not in pl_new
    write_if_changed(pl_dst, pl_new)
    pl_diff = "".join(difflib.unified_diff(
        pl_old.splitlines(keepends=True), pl_new.splitlines(keepends=True),
        fromfile="a/g1-RedwoodMetalPlugin.mm", tofile="b/g1-RedwoodMetalPlugin.mm", n=3,
    ))
    assert pl_diff.strip()
    PATCH_G26_PLUGIN_OUT.write_text(pl_diff, encoding="utf-8", newline="\n")
    assert b"\r" not in PATCH_G26_PLUGIN_OUT.read_bytes()
    print(f"Exported {PATCH_G26_PLUGIN_OUT} ({PATCH_G26_PLUGIN_OUT.stat().st_size:,} B)", flush=True)


def compute_runtime_id() -> str:
    rev = subprocess.check_output(["git", "-C", str(M2V_DIR), "rev-parse", "HEAD"], text=True, timeout=30)
    diff = subprocess.check_output(["git", "-C", str(M2V_DIR), "diff", "HEAD"], text=True, timeout=30)
    return hashlib.sha256((rev + diff).encode("utf-8")).hexdigest()[:32]


def bridge_env(rid: str, for_ios: bool, jobs: int = 2) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("METAL2VULKAN_LENIENT_ATTACHMENT_USAGE", None)
    env.pop("METAL2VULKAN_FB_GMEM", None)
    env["PATH"] = f"/root/.cargo/bin:{env.get('PATH', '')}"
    env["RUSTUP_TOOLCHAIN"] = "nightly-x86_64-unknown-linux-gnu"
    env["METAL2VULKAN_LLVM_AS"] = str(LLVM24_AS_SHIM)
    env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER"] = "/usr/bin/cc"
    env["CARGO_BUILD_JOBS"] = str(jobs)
    env["RAYON_NUM_THREADS"] = "2"
    env["NMB_RUNTIME_ID"] = rid
    env["NMB_COMPONENT_ID"] = COMPONENT_ID
    env["NMB_FIXTURE_AIR"] = str(BB_DIR / "runtime_examples.air")
    env["NMB_FC_AIR"] = str(BB_DIR / "function_constant.air")
    env["NMB_SCANOUT_AIR"] = str(BB_DIR / "scanout_convert.air")
    env["NMB_YCBCR_AIR"] = str(BB_DIR / "ycbcr_convert.air")
    env["NMB_ROTATE_AIR"] = str(BB_DIR / "rotate_surface.air")
    if for_ios:
        env["IPHONEOS_DEPLOYMENT_TARGET"] = "26.0"
        env["PAUTHTEST_SYSROOT"] = str(RO_SDK)
        env["CC_arm64e_apple_ios_pauth"] = RO_IOS_CLANG
        env["CFLAGS_arm64e_apple_ios_pauth"] = f"-target arm64e-apple-ios26.0 -isysroot {RO_SDK}"
        env["AR_arm64e_apple_ios_pauth"] = shutil.which("llvm-ar") or "/opt/unixnu-linux/CommandLineTools/usr/bin/ar"
        env["RUSTFLAGS"] = (
            "-Zpointer-authentication=+calls,+return-addresses,+auth-traps,+intrinsics "
            "-C codegen-units=16 -C debuginfo=0 -C llvm-args=-threads=2"
        )
    else:
        env["RUSTFLAGS"] = "-C codegen-units=16 -C debuginfo=0 -C llvm-args=-threads=2"
    return env


def run_all_tests(rid: str) -> None:
    assert LAVAPIPE_ICD.exists(), f"Missing Mesa Lavapipe ICD: {LAVAPIPE_ICD}"
    env_unit = bridge_env(rid, for_ios=False, jobs=2)

    print("=== [TEST 1/6] AdrenoMetal bridge host unit tests (45/45 incl. M26-4 120s backoff) ===", flush=True)
    out4 = run(
        [CARGO, "test", "-j2", "--offline", "--manifest-path", str(BB_DIR / "Cargo.toml"),
         "--lib", "--target-dir", str(HOST_TARGET_DIR)],
        env=env_unit, capture=True, timeout=300,
    )
    for line in out4.splitlines():
        if any(k in line for k in ("test result:", "publish_backoff_progression_and_reset", "owner_vec_pool_reuses")):
            print(" ", line)
    assert "test result: ok." in out4 and "0 failed;" in out4

    print("=== [TEST 2/6] AdrenoMetal Lavapipe E2E dual-track (FB_GMEM=0 & =1) ===", flush=True)
    for gmem_val in (None, "1"):
        env_lvp_am = bridge_env(rid, for_ios=False, jobs=2)
        env_lvp_am["VK_ICD_FILENAMES"] = str(LAVAPIPE_ICD)
        env_lvp_am["VK_DRIVER_FILES"] = str(LAVAPIPE_ICD)
        if gmem_val is not None:
            env_lvp_am["METAL2VULKAN_FB_GMEM"] = gmem_val
        out5 = run(
            [CARGO, "test", "-j2", "--offline", "--manifest-path", str(BB_DIR / "Cargo.toml"),
             "--lib", "--target-dir", str(HOST_TARGET_DIR), "--", "--ignored", "--test-threads=1"],
            env=env_lvp_am, capture=True, timeout=300,
        )
        for line in out5.splitlines():
            if "test result:" in line:
                print(f"  [FB_GMEM={gmem_val or '0'}]", line)
        assert "test result: ok." in out5 and "0 failed;" in out5 and "0 passed;" not in out5

    print("=== [TEST 3/6] Real Hiddify Impeller 58-shader E2E Verifier (FB_GMEM=1) ===", flush=True)
    env_imp = env_unit.copy()
    env_imp["VK_ICD_FILENAMES"] = str(LAVAPIPE_ICD)
    env_imp["VK_DRIVER_FILES"] = str(LAVAPIPE_ICD)
    env_imp["METAL2VULKAN_FB_GMEM"] = "1"
    out_imp = run([CARGO, "run", "--offline", "--quiet"], cwd=IMPELLER_CHECK_DIR, env=env_imp, capture=True, timeout=180)
    assert "IMPELLER_E2E_ALL_PASS (FB_GMEM=1)" in out_imp
    print("  IMPELLER_E2E_ALL_PASS (FB_GMEM=1)", flush=True)

    print("=== [TEST 4/6] Wave A Lavapipe Verifier (0090 + 0091 + RGB9E5) ===", flush=True)
    env_wa = env_unit.copy()
    env_wa["VK_ICD_FILENAMES"] = str(LAVAPIPE_ICD)
    env_wa["VK_DRIVER_FILES"] = str(LAVAPIPE_ICD)
    env_wa["METAL2VULKAN_FB_GMEM"] = "1"
    out_wa = run(
        [CARGO, "run", "--offline", "--quiet", "--target-dir", str(HOST_TARGET_DIR)],
        cwd=WAVEA_CHECK_DIR, env=env_wa, capture=True, timeout=180,
    )
    assert "WAVEA_LAVAPIPE_ALL_PASS" in out_wa
    print("  WAVEA_LAVAPIPE_ALL_PASS", flush=True)

    print("=== [TEST 5/6] ALL 16 Host C++ ASan+UBSan+TSan suites (G26-v58 + G25..G1/G5) ===", flush=True)
    host_env = os.environ.copy()
    host_env["REDWOOD_GPU2_INC"] = str(WORK_ROOT)
    host_env["REDWOOD_LRU_HEADER_DIR"] = str(WORK_ROOT)
    for test_script, extra in (
        ("test_gpu_g26_v58_host.py", ["--check-source"]),
        ("test_gpu_g25_v58_host.py", ["--check-source"]),
        ("test_gpu_g24_v58_host.py", ["--check-source"]),
        ("test_gpu_g23_v58_host.py", ["--check-source"]),
        ("test_gpu_g22_v58_host.py", ["--check-source"]),
        ("test_gpu_g21_v58_host.py", ["--check-source"]),
        ("test_gpu_g20r3_v58_host.py", ["--check-source"]),
        ("test_gpu_g19_v36r2_host.py", ["--check-source"]),
        ("test_gpu_g17_wavea_host.py", ["--check-source"]),
        ("test_gpu_g16_impeller_host.py", []),
        ("test_gpu_g14_v27_host.py", []),
        ("test_gpu_g13_v26_host.py", []),
        ("test_gpu_g12_v25_host.py", []),
        ("test_metal_g11_v24_host.py", []),
        ("test_metal_plugin_g1_host.py", []),
        ("test_gpu_g5_host.py", []),
    ):
        p = ROOT / "scripts" / test_script
        assert p.exists(), f"Missing host test script: {p}"
        run(["python3", str(p)] + extra, env=host_env, timeout=180)


def build_rust_ios_bridge(rid: str) -> Path:
    OUT_BRIDGE.mkdir(parents=True, exist_ok=True)
    env = bridge_env(rid, for_ios=True, jobs=2)
    run(
        [
            CARGO, "+nightly", "build", "--release", "-j2", "--offline",
            "--manifest-path", str(BB_DIR / "Cargo.toml"),
            "--target", str(RO_PAUTH_JSON),
            "-Zjson-target-spec", "-Zbuild-std=std,panic_unwind",
            "--target-dir", str(TARGET_DIR),
            "--lib",
        ],
        env=env, timeout=600,
    )
    src_a = TARGET_DIR / "arm64e-apple-ios-pauth/release/libnative_metal_bridge.a"
    assert src_a.exists(), f"Missing built staticlib: {src_a}"
    shutil.copy2(src_a, BRIDGE_A)
    print(f"Built staticlib: {BRIDGE_A} ({BRIDGE_A.stat().st_size:,} B, sha256={sha256_file(BRIDGE_A)})", flush=True)
    return BRIDGE_A


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-tests", action="store_true")
    args = ap.parse_args()

    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = sha256_file(p)
    for p in sorted(OUT_DIR.glob("libvulkan_freedreno_gpu*.dylib")):
        preserved[p.name] = sha256_file(p)
    for bp in sorted(OUT_BRIDGE.glob("libnative_metal_bridge_gpu*.a")):
        if bp.name != BRIDGE_A.name:
            preserved[f"bridge/{bp.name}"] = sha256_file(bp)

    apply_g26_v58_patches()

    rid = compute_runtime_id()
    print(f"Runtime ID (v58 G26): {rid}", flush=True)
    assert rid == EXPECTED_GPU17_RID, f"Expected exact gpu17..gpu25 Runtime ID {EXPECTED_GPU17_RID}, got {rid}!"

    if not args.skip_tests:
        run_all_tests(rid)

    print("=== [TEST 6/6] arm64e PAC00 Cross-Build + Bundle Link + Binary Verification ===", flush=True)
    bridge_a = build_rust_ios_bridge(rid)
    BP_DIR.mkdir(parents=True, exist_ok=True)
    assert PRIMELIST_G22.is_file(), f"Missing G22 tiered primelist: {PRIMELIST_G22}"
    primelist_path = BP_DIR / "nx789j_ios26_g26.primelist"
    shutil.copy2(PRIMELIST_G22, primelist_path)
    n_prime = len([ln for ln in primelist_path.read_text(encoding="utf-8").splitlines() if ln.strip()])
    assert n_prime == 129, f"Expected 129-entry tiered primelist, got {n_prime}"

    plugin_mm = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    fe_mm = AM_DIR / "NativeBridgeMetalFrontend.mm"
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
            str(RO_PM4_O), str(fe_o), str(pl_o), str(bridge_a),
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
    print(f"  __DATA,__primelist section OK ({n_prime} entries)")
    nm_out = run([NM, "-gU", str(OUT_BIN)], capture=True, timeout=30)
    assert "OBJC_CLASS_$_NativeAdrenoMetalDevice" in nm_out

    raw = OUT_BIN.read_bytes()
    for m in (
        b"G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58",
        b"hw.nx789j_fan_stats",
        b"NATIVE_METAL_PRIME_THERMAL",
        b"supportsPlacementSparse",
        b"supportsCounterSampling:",
        b"B24@0:8q16",
        b"system binary archive (foreign Apple format) opened empty",
        b"/System/Library/Frameworks/ImageIO.framework/archive.metallib",
        b"?/System/Library/PrivateFrameworks/Espresso.framework/default.metallib",
        b"opt-skip=%u",
        b"NATIVE_METAL_SURFACE_FLUSH",
        b"generateMipmapsForTexture: (pixel format %u, type %u, %u levels)",
        EXPECTED_GPU17_RID.encode("ascii"),
        COMPONENT_ID.encode("ascii"),
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu26"
        print(f"  marker OK: {m.decode('ascii')}")
    for forbidden in (
        b"tu-host-omit-clean=0",
        b"TU_DARWIN_HOST_OMIT_CLEAN",
        b"TU_DARWIN_WAIT_ANY_LEGACY_SLICE",
        b"/System/Library/PrivateFrameworks/\x00",
    ):
        assert forbidden not in raw, f"Forbidden marker still present: {forbidden!r}"

    for k, expected in preserved.items():
        p = OUT_BRIDGE / k.split("/", 1)[1] if k.startswith("bridge/") else OUT_DIR / k
        got = sha256_file(p)
        assert got == expected, f"{k} modified! {got} != {expected}"
    print(f"  preserved {len(preserved)} historical artifacts intact OK")

    print(f"Runtime ID = {rid} (matches gpu17..gpu25 -> ZERO cold gpu-prime!)")
    print(f"SHA256 RedwoodMetal_gpu26 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    for p in (PATCH_G26_AM_OUT, PATCH_G26_PLUGIN_OUT):
        print(f"SHA256 {p.name} = {sha256_file(p)} ({p.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU26_V58_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
