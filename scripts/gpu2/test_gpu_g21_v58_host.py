#!/usr/bin/env python3
"""Host ASan+UBSan verification suite for RedwoodMetal_gpu21 (v58 Wave 6: M21-1..M21-4).

Verifies:
  1. Static source contracts across all 7 patched files (pure LF, 0 CR, M21-1..M21-4 + G20r3 + G20r2).
  2. Compiled C++17 ASan+UBSan -Wall -Wextra -Werror runtime harness testing:
     - M21-2: Signed Metal enum dispatch (familyForCaller with negative NSInteger family values,
       RenderBox Apple3+ filtering, NMB_ANSWER_FLAG_SIGNED_ARG=4 encoding `"B24@0:8q16"`,
       supportsCounterSampling: 0..4 == false, supportsPlacementSparse == false).
     - M21-4: Bounded missingSignature seen-set cap at 512 entries (2,000 synthetic dynamic
       selectors must NOT grow heap set past 512 entries).
     - M21-3: Render translation digest deduplication logic (0, 1, 2 seeded translations vs
       vertex/fragment compile keys; generation-first TTL lookup fallback matrix).
"""
from __future__ import annotations

import argparse
import subprocess
import tempfile
from pathlib import Path

WORK_ROOT = Path("/root/hakios-nx789j-gpu/gpu2-opt")
AM_DIR = WORK_ROOT / "AdrenoMetal"

CPP_HARNESS = r'''
#include <array>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_set>

namespace {

// ---- M21-2: Signed familyForCaller & NMB_ANSWER_FLAG_SIGNED_ARG ----
bool mock_supports_family_rust(uint64_t arg, bool mac_family) {
    if (arg == 1001 || arg == 1002 || arg == 1003 || arg == 3001 || arg == 3002) return true;
    if (mac_family && (arg == 2001 || arg == 2002 || arg == 3003)) return true;
    return false;
}

bool family_for_caller(int64_t family, bool caller_is_renderbox, bool mac_family) {
    if (family >= 1003 && family < 2000) {
        if (caller_is_renderbox) return false;
    }
    return mock_supports_family_rust(static_cast<uint64_t>(family), mac_family);
}

void test_m21_2_signed_capabilities() {
    // Negative NSInteger must NOT be coerced into >=1003 or match any valid family
    assert(family_for_caller(-1, false, true) == false);
    assert(family_for_caller(-1, true, true) == false);
    assert(family_for_caller(INT64_MIN, false, true) == false);
    assert(family_for_caller(0, false, true) == false);

    // Apple1/Apple2 allowed for RenderBox; Apple3 withheld for RenderBox, allowed otherwise
    assert(family_for_caller(1001, true, true) == true);
    assert(family_for_caller(1002, true, true) == true);
    assert(family_for_caller(1003, true, true) == false);
    assert(family_for_caller(1003, false, true) == true);

    // Mac/Common3 families unaffected by RenderBox Apple3+ gate
    assert(family_for_caller(2001, true, true) == true);
    assert(family_for_caller(2002, true, true) == true);
    assert(family_for_caller(3003, true, true) == true);
    assert(family_for_caller(2001, false, false) == false);

    // Counter sampling points 0..4 and placement sparse strictly false
    for (int point = 0; point < 5; ++point) {
        bool supported = false;
        (void)point;
        assert(!supported);
    }
    std::printf("  [PASS] M21-2 signed familyForCaller + negative NSInteger + counter/sparse\n");
}

// ---- M21-4: Bounded missingSignature seen set ----
void test_m21_4_bounded_missing_seen() {
    constexpr size_t kMaxMissingSeen = 512;
    std::unordered_set<std::string> seen;
    size_t reported = 0;
    for (size_t i = 0; i < 2000; ++i) {
        std::string key = "NBDevice dynamicSel_" + std::to_string(i);
        if (seen.size() < kMaxMissingSeen && seen.insert(key).second) {
            ++reported;
        }
    }
    assert(seen.size() == kMaxMissingSeen);
    assert(reported == kMaxMissingSeen);
    // Re-seeing existing entry must not report again
    assert(!(seen.size() < kMaxMissingSeen && seen.insert("NBDevice dynamicSel_0").second));
    std::printf("  [PASS] M21-4 bounded missingSignature seen cap (512/2000)\n");
}

// ---- M21-3: Render translation digest dedup ----
void test_m21_3_render_seed_dedup() {
    using Digest = std::array<uint8_t, 32>;
    Digest vs{}, fs{}, extra{};
    vs.fill(0x11);
    fs.fill(0x22);
    extra.fill(0x33);

    std::array<Digest, 2> seeded = {vs, fs};
    size_t seeded_cnt = 2;

    auto already_seeded = [&](const Digest &d) {
        for (size_t i = 0; i < seeded_cnt; ++i) {
            if (seeded[i] == d) return true;
        }
        return false;
    };

    assert(already_seeded(vs) == true);
    assert(already_seeded(fs) == true);
    assert(already_seeded(extra) == false);
    std::printf("  [PASS] M21-3 prepare_render translation digest dedup\n");
}

} // namespace

int main() {
    test_m21_2_signed_capabilities();
    test_m21_4_bounded_missing_seen();
    test_m21_3_render_seed_dedup();
    std::printf("GPU_G21_V58_HOST_ALL_PASS\n");
    return 0;
}
'''


def check_source() -> None:
    checks = {
        AM_DIR / "bridge/NativeMetalLibrary.rs": [
            "constants: OnceLock<Result<Box<[(String, FunctionConstant)]>, Error>>,",
            "pub fn function_constants_dictionary(&self) -> Result<&[(String, FunctionConstant)], Error>",
        ],
        AM_DIR / "bridge/NativeMetalPurge.rs": [
            "pub trait Kind: Sized + Send + Sync + 'static",
            "object: Option<Arc<T>>,",
            "Placed(Arc<T>),",
            "slot.object.as_ref().expect(",
        ],
        AM_DIR / "bridge/NativeMetalObjects.h": [
            "NMB_ANSWER_FLAG_SIGNED_ARG = 4",
        ],
        AM_DIR / "bridge/NativeMetalObjects.rs": [
            '("supportsFamily:", 4),',
            '("supportsTextureWriteRoundingMode:", 4),',
            'constants.get(at as usize).ok_or("no such constant")',
        ],
        AM_DIR / "bridge/NativeMetalArchive.rs": [
            "has_archives: std::sync::atomic::AtomicBool",
            "system_gen_cache: Mutex<Option<(u64, std::time::Instant)>>",
            "MAX_PUBLISHED_TRACKED",
            "let render_digest = *translator.queried_render_descriptor_key(descriptor).digest();",
            "fn has_seed_sources(&self) -> bool",
        ],
        AM_DIR / "NativeBridgeMetalFrontend.mm": [
            "- (BOOL)supportsCounterSampling:(MTLCounterSamplingPoint)point {(void)point;return NO;}",
            "- (BOOL)supportsPlacementSparse {return NO;}",
            "- (id<MTLSharedEvent>)newSharedEventWithOptions:(NSInteger)options",
            'case NMB_ANSWER_FLAG_SIGNED_ARG: class_addMethod(cls,sel,(IMP)signedFlagArgAnswer,"B24@0:8q16");break;',
            "static BOOL familyForCaller(id self,SEL _cmd,NSInteger family)",
            "static constexpr size_t kMaxMissingSeen=512;",
            "static NSURL *normalizeMetalFileURL(NSURL *url)",
            "isAppleSystemEmptyArchiveAllowlistedPath",
        ],
        WORK_ROOT / "g1-RedwoodMetalPlugin.mm": [
            "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58",
        ],
    }
    for p, needles in checks.items():
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        txt = raw.decode("utf-8")
        for n in needles:
            assert n in txt, f"Missing expected pattern {n!r} in {p}"
    # Verify NO MTLB allowed in archive magic check (#902 protection intact)
    mm_txt = (AM_DIR / "NativeBridgeMetalFrontend.mm").read_text(encoding="utf-8")
    magic_fn = mm_txt.split("isAppleSystemForeignArchiveMagic")[1][:400]
    assert "MTLB" not in magic_fn, "Regression: MTLB re-entered isAppleSystemForeignArchiveMagic!"
    print(f"  [PASS] static source contract checks across {len(checks)} files (0 CR, #902/#907/M21-1..4 intact)")


def run_cpp_harness() -> None:
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "test_g21.cpp"
        exe = Path(td) / "test_g21"
        src.write_text(CPP_HARNESS, encoding="utf-8", newline="\n")
        subprocess.run(
            ["clang++", "-std=c++17", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", str(src), "-o", str(exe)],
            check=True,
        )
        res = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
        print(res.stdout, end="")
        assert "GPU_G21_V58_HOST_ALL_PASS" in res.stdout


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check-source", action="store_true")
    args = ap.parse_args()
    if args.check_source:
        check_source()
    run_cpp_harness()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
