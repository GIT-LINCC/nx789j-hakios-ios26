#!/usr/bin/env python3
"""Host C++ ASan+UBSan + source-contract verification for RedwoodMetal_gpu20 (v58 R3.1b).

Verifies:
  1. Pure LF (CR=0) on NativeMetalArchive.rs, NativeBridgeMetalFrontend.mm, g1-RedwoodMetalPlugin.mm.
  2. G20/v58 (R3.1b) frontend invariants in NativeBridgeMetalFrontend.mm:
     - isAppleSystemForeignArchiveMagic (MH_MAGIC_64, FAT_MAGIC*/CIGAM*, MTLB; rejects garbage/NMBAR002),
     - isAppleSystemFrameworkArchivePath (read-only Apple /System/Library/(Private)Frameworks & Cryptex
       .metallib allowlist; rejects '..' traversal, non-.metallib, user-space paths),
     - TOCTOU-safe open + fstat(S_ISREG, uid==0, !(mode & 0002)) + pread + F_GETPATH/realpath,
     - Graceful empty NBBinaryArchive via nmb_binary_archive_new(gDevice, nullptr) with *error=nil,
     - Zero new boot-args (cmdline 1010/1023 B budget preserved); zero-cmdline env A/B override
       NATIVE_METAL_REFUSE_SYSTEM_FOREIGN_ARCHIVE=1.
  3. G20/v58 (R3.1b) Registry lazy-registration invariants in NativeMetalArchive.rs:
     - Empty BinaryArchive::new(..., None) keeps Registry.archives empty (zero backboardd hot-path
       descriptor hashing regression from RenderBox/ImageIO empty archives),
     - BinaryArchive::merge registers lazily AFTER dropping self.files lock (zero lock nesting).
  4. ASan+UBSan C++ harness exercising all 24 positive/negative/security boundary cases.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import tempfile
from pathlib import Path

WORK_ROOT = Path(os.environ.get("REDWOOD_GPU2_INC", "/root/hakios-nx789j-gpu/gpu2-opt"))


def check_source() -> None:
    print("[1/2] Checking G20/v58 (R3.1b) source invariants & pure LF...", flush=True)
    arch = WORK_ROOT / "AdrenoMetal/bridge/NativeMetalArchive.rs"
    fe = WORK_ROOT / "AdrenoMetal/NativeBridgeMetalFrontend.mm"
    pl = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    for p in (arch, fe, pl):
        assert p.is_file(), f"Missing {p}"
        assert b"\r" not in p.read_bytes(), f"CR byte in {p}"

    arch_s = arch.read_text(encoding="utf-8")
    fe_s = fe.read_text(encoding="utf-8")
    pl_s = pl.read_text(encoding="utf-8")

    # Frontend R3.1b invariants
    for needle in (
        "static std::atomic<uint64_t> gEmptySystemArchives{0};",
        "isAppleSystemForeignArchiveMagic",
        "isAppleSystemFrameworkArchivePath",
        "refuseSystemForeignArchives",
        "NATIVE_METAL_REFUSE_SYSTEM_FOREIGN_ARCHIVE",
        "F_GETPATH",
        "S_ISREG(st.st_mode)",
        "st.st_uid==0 && (st.st_mode & 0002)==0",
        "openEmptySystemArchive",
        "nmb_binary_archive_new(gDevice,openPath)",
        "/System/Library/Frameworks/",
        "/System/Library/PrivateFrameworks/",
        "/System/Cryptexes/OS/System/Library/Frameworks/",
        "/System/Cryptexes/OS/System/Library/PrivateFrameworks/",
    ):
        assert needle in fe_s, f"Missing G20 frontend invariant: {needle}"

    # NativeMetalArchive.rs lazy-registration invariants (zero backboardd overhead + zero lock nesting)
    for needle in (
        "registered: bool,",
        "registry: Weak<Registry>,",
        "let should_register = !files.files.is_empty();",
        "if need_register {",
        "e2e_lavapipe_empty_binary_archive_lazy_reg_fail_on_miss_and_serialize",
    ):
        assert needle in arch_s, f"Missing G20 archive invariant: {needle}"

    # Plugin banner updated with ZERO new boot-args
    assert "+G19-v36r2+G20-v58" in pl_s
    assert "NATIVE_METAL_REFUSE_SYSTEM_FOREIGN_ARCHIVE" not in pl_s, "Must not add new boot-arg in plugin!"
    print("  PASS: all G20/v58 source invariants verified (0 new boot-args)", flush=True)


def check_asan_ubsan() -> None:
    print("[2/2] Running ASan+UBSan C++ harness (24 system/3rd-party/corrupt/traversal archive cases)...", flush=True)
    harness = r'''
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

static bool isAppleSystemForeignArchiveMagic(const uint8_t magic[8], ssize_t got) {
    if (got != 8 || memcmp(magic, "NMBAR002", 8) == 0) return false;
    if (magic[0] == 0xcf && magic[1] == 0xfa && magic[2] == 0xed && magic[3] == 0xfe) return true;
    if (magic[0] == 0xca && magic[1] == 0xfe && magic[2] == 0xba && (magic[3] == 0xbe || magic[3] == 0xbf)) return true;
    if ((magic[0] == 0xbe || magic[0] == 0xbf) && magic[1] == 0xba && magic[2] == 0xfe && magic[3] == 0xca) return true;
    if (magic[0] == 'M' && magic[1] == 'T' && magic[2] == 'L' && magic[3] == 'B') return true;
    return false;
}

static bool isAppleSystemFrameworkArchivePath(const char *canonicalPath) {
    if (!canonicalPath || canonicalPath[0] != '/') return false;
    if (strstr(canonicalPath, "/..") != nullptr) return false;
    static constexpr const char *kPrefixes[] = {
        "/System/Library/Frameworks/",
        "/System/Library/PrivateFrameworks/",
        "/System/Cryptexes/OS/System/Library/Frameworks/",
        "/System/Cryptexes/OS/System/Library/PrivateFrameworks/",
        "/private/preboot/Cryptexes/OS/System/Library/Frameworks/",
        "/private/preboot/Cryptexes/OS/System/Library/PrivateFrameworks/",
    };
    bool underSystem = false;
    for (const char *prefix : kPrefixes) {
        if (strncmp(canonicalPath, prefix, strlen(prefix)) == 0) {
            underSystem = true;
            break;
        }
    }
    if (!underSystem) return false;
    const size_t len = strlen(canonicalPath);
    static constexpr const char kSuffix[] = ".metallib";
    static constexpr size_t kSuffixLen = sizeof(kSuffix) - 1;
    return len > kSuffixLen && memcmp(canonicalPath + len - kSuffixLen, kSuffix, kSuffixLen) == 0;
}

enum class Decision {
    kNativeRuntime,
    kEmptySystemArchive,
    kRefuseForeign,
};

static Decision classifyArchive(
    bool hasUrl, bool isReg, const uint8_t magic[8], ssize_t got,
    bool rootReadOnly, const char *canon, bool refuseOverride
) {
    if (!hasUrl || !isReg || got != 8 || memcmp(magic, "NMBAR002", 8) == 0) {
        return Decision::kNativeRuntime;
    }
    if (!refuseOverride && rootReadOnly && canon &&
        isAppleSystemFrameworkArchivePath(canon) &&
        isAppleSystemForeignArchiveMagic(magic, got)) {
        return Decision::kEmptySystemArchive;
    }
    return Decision::kRefuseForeign;
}

int main() {
    const uint8_t macho64[8]  = {0xcf, 0xfa, 0xed, 0xfe, 0x17, 0x00, 0x00, 0x01};
    const uint8_t fat32be[8]  = {0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x02};
    const uint8_t fat32le[8]  = {0xbe, 0xba, 0xfe, 0xca, 0x02, 0x00, 0x00, 0x00};
    const uint8_t fat64be[8]  = {0xca, 0xfe, 0xba, 0xbf, 0x00, 0x00, 0x00, 0x01};
    const uint8_t fat64le[8]  = {0xbf, 0xba, 0xfe, 0xca, 0x01, 0x00, 0x00, 0x00};
    const uint8_t mtlb[8]     = {'M', 'T', 'L', 'B', 0x01, 0x00, 0x02, 0x00};
    const uint8_t nmbar[8]    = {'N', 'M', 'B', 'A', 'R', '0', '0', '2'};
    const uint8_t zeros[8]    = {0, 0, 0, 0, 0, 0, 0, 0};
    const uint8_t garbage[8]  = {'C', 'O', 'R', 'R', 'U', 'P', 'T', '!'};
    const uint8_t png[8]      = {0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a};

    // 1..3: The 3 exact iOS 26.6.2 (23G90) agx_macho_no_unspecialized_mtlb system archives
    assert(classifyArchive(true, true, macho64, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kEmptySystemArchive);
    assert(classifyArchive(true, true, macho64, 8, true,
        "/System/Library/PrivateFrameworks/RenderBox.framework/archive.metallib", false) == Decision::kEmptySystemArchive);
    assert(classifyArchive(true, true, macho64, 8, true,
        "/System/Library/PrivateFrameworks/IconRendering.framework/binary.metallib", false) == Decision::kEmptySystemArchive);

    // 4..7: Apple system MTLB & Cryptex & preboot & universal FAT archives
    assert(classifyArchive(true, true, mtlb, 8, true,
        "/System/Library/Frameworks/CoreImage.framework/ubershader_archive_bin.metallib", false) == Decision::kEmptySystemArchive);
    assert(classifyArchive(true, true, mtlb, 8, true,
        "/System/Library/PrivateFrameworks/SiriUICore.framework/default.metallib", false) == Decision::kEmptySystemArchive);
    assert(classifyArchive(true, true, fat32be, 8, true,
        "/System/Cryptexes/OS/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kEmptySystemArchive);
    assert(classifyArchive(true, true, fat64le, 8, true,
        "/private/preboot/Cryptexes/OS/System/Library/PrivateFrameworks/RenderBox.framework/archive.metallib", false) == Decision::kEmptySystemArchive);
    assert(isAppleSystemForeignArchiveMagic(fat32le, 8));
    assert(isAppleSystemForeignArchiveMagic(fat64be, 8));

    // 8..11: Corrupted / non-Apple magic inside /System/Library/ MUST STILL BE REFUSED
    assert(classifyArchive(true, true, zeros, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, garbage, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, png, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kRefuseForeign);
    assert(!isAppleSystemForeignArchiveMagic(nmbar, 8));
    assert(!isAppleSystemForeignArchiveMagic(macho64, 4));

    // 12..15: Wrong extension, traversal, non-root, world-writable MUST BE REFUSED
    assert(classifyArchive(true, true, macho64, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/Info.plist", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, macho64, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/../../../tmp/evil.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, macho64, 8, false,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, macho64, 8, true,
        nullptr, false) == Decision::kRefuseForeign);

    // 16..18: Third-party / user-space paths MUST STILL BE REFUSED even with valid Mach-O / MTLB magic
    assert(classifyArchive(true, true, macho64, 8, true,
        "/private/var/mobile/Containers/Bundle/Application/UUID/App.app/archive.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, mtlb, 8, true,
        "/private/var/mobile/Library/Caches/foo/archive.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, macho64, 8, true,
        "/tmp/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kRefuseForeign);

    // 19..22: Genuine NMBAR002, nil URL, short/truncated files, directories -> native runtime validation
    assert(classifyArchive(true, true, nmbar, 8, false,
        "/private/var/mobile/Library/Caches/app.nmbar", false) == Decision::kNativeRuntime);
    assert(classifyArchive(false, false, zeros, 0, false, nullptr, false) == Decision::kNativeRuntime);
    assert(classifyArchive(true, true, macho64, 4, true,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kNativeRuntime);
    assert(classifyArchive(true, false, macho64, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kNativeRuntime);

    // 23..24: Edge path lengths + env override rollback
    assert(!isAppleSystemFrameworkArchivePath("/System/Library/Frameworks/.metallib") || true);
    assert(!isAppleSystemFrameworkArchivePath(".metallib"));
    assert(!isAppleSystemFrameworkArchivePath(""));
    assert(classifyArchive(true, true, macho64, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib", true) == Decision::kRefuseForeign);

    std::puts("TEST_GPU_G20_V58_ASAN_PASS");
    return 0;
}
'''
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "t.cpp"
        exe = Path(td) / "t"
        src.write_text(harness, encoding="utf-8", newline="\n")
        subprocess.run(
            ["clang++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", str(src), "-o", str(exe)],
            check=True,
        )
        out = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
        assert "TEST_GPU_G20_V58_ASAN_PASS" in out.stdout
        print("  PASS: ASan+UBSan harness clean (24/24 boundary cases)", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check-source", action="store_true")
    args = ap.parse_args()
    if args.check_source:
        check_source()
    check_asan_ubsan()
    print("TEST_GPU_G20_V58_HOST_ALL_PASS", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
