#!/usr/bin/env python3
"""Host C++ ASan+UBSan + source-contract verification for RedwoodMetal_gpu20r3 (v58 R3.1b + #907 Espresso URL).

Verifies:
  1. Pure LF (CR=0) on NativeMetalArchive.rs, NativeBridgeMetalFrontend.mm, g1-RedwoodMetalPlugin.mm.
  2. #907 Espresso/Vision/CoreML schemeless absolute-path NSURL normalization invariants:
     - Single shared helper `normalizeMetalFileURL(NSURL *url)` used at ALL 3 URL entry points:
       `serializeToURL:error:`, `newLibraryWithURL:error:`, and `newBinaryArchiveWithDescriptor:error:`.
     - Checks `url.isFileURL`, `!url.scheme.length`, `!url.host.length` (rejects protocol-relative
       `//host/path`), `path.length > 0`, and `[path hasPrefix:@"/"]`.
  3. All #902 / R3.1b invariants (Mach-O/FAT only, zero `MTLB`, exact ImageIO.framework/archive.metallib
     allowlist, zero new boot-args, lazy Registry registration).
  4. ASan+UBSan C++ harness exercising 42 cases: 30 #902/R3.1b archive cases + 12 #907 URL normalization cases.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import tempfile
from pathlib import Path

WORK_ROOT = Path(os.environ.get("REDWOOD_GPU2_INC", "/root/hakios-nx789j-gpu/gpu2-opt"))


def check_source() -> None:
    print("[1/2] Checking G20r3/v58 (#902 + #907 Espresso URL) source invariants & pure LF...", flush=True)
    arch = WORK_ROOT / "AdrenoMetal/bridge/NativeMetalArchive.rs"
    fe = WORK_ROOT / "AdrenoMetal/NativeBridgeMetalFrontend.mm"
    pl = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    for p in (arch, fe, pl):
        assert p.is_file(), f"Missing {p}"
        assert b"\r" not in p.read_bytes(), f"CR byte in {p}"

    arch_s = arch.read_text(encoding="utf-8")
    fe_s = fe.read_text(encoding="utf-8")
    pl_s = pl.read_text(encoding="utf-8")

    # #907 URL normalization invariants across ALL 3 entry points
    for needle in (
        "static NSURL *normalizeMetalFileURL(NSURL *url)",
        "if(url.scheme.length || url.host.length)return nil;",
        'if(!path.length || ![path hasPrefix:@"/"])return nil;',
        "return [NSURL fileURLWithPath:path];",
        "NSURL *fileURL=normalizeMetalFileURL(url);",
        "NSURL *fileURL=d.url ? normalizeMetalFileURL(d.url) : nil;",
        "if(d.url && !fileURL){if(error)*error=nbError(@\"a file URL is required\");return nil;}",
        "const char *archivePath=fileURL.fileSystemRepresentation;",
        "const char *openPath=(fileURL && !openEmptySystemArchive) ? fileURL.fileSystemRepresentation : nullptr;",
    ):
        assert needle in fe_s, f"Missing #907 URL normalization invariant: {needle}"
    assert fe_s.count("normalizeMetalFileURL(") >= 4, \
        f"Expected definition + 3 call sites for normalizeMetalFileURL, got {fe_s.count('normalizeMetalFileURL(')}"
    # No legacy raw `!url.isFileURL` or `!d.url.isFileURL` rejection left behind
    assert "!url.isFileURL" not in fe_s, "Legacy raw !url.isFileURL check still present!"
    assert "!d.url.isFileURL" not in fe_s, "Legacy raw !d.url.isFileURL check still present!"

    # #902 / R3.1b invariants preserved
    for needle in (
        "static std::atomic<uint64_t> gEmptySystemArchives{0};",
        "isAppleSystemForeignArchiveMagic",
        "isAppleSystemEmptyArchiveAllowlistedPath",
        "refuseSystemForeignArchives",
        "NATIVE_METAL_REFUSE_SYSTEM_FOREIGN_ARCHIVE",
        "F_GETPATH",
        "S_ISREG(st.st_mode)",
        "st.st_uid==0 && (st.st_mode & 0002)==0",
        "openEmptySystemArchive",
        "nmb_binary_archive_new(gDevice,openPath)",
        '"/System/Library/Frameworks/ImageIO.framework/archive.metallib"',
        '"/System/Cryptexes/OS/System/Library/Frameworks/ImageIO.framework/archive.metallib"',
        '"/private/preboot/Cryptexes/OS/System/Library/Frameworks/ImageIO.framework/archive.metallib"',
    ):
        assert needle in fe_s, f"Missing G20r3 archive invariant: {needle}"

    magic_fn_start = fe_s.index("static bool isAppleSystemForeignArchiveMagic")
    magic_fn_end = fe_s.index("\n}\n", magic_fn_start)
    magic_fn_body = fe_s[magic_fn_start:magic_fn_end]
    assert "'M'" not in magic_fn_body and "MTLB" not in magic_fn_body, \
        "#902 regression: isAppleSystemForeignArchiveMagic MUST NOT accept MTLB!"
    assert "isAppleSystemFrameworkArchivePath" not in fe_s

    for needle in (
        "registered: bool,",
        "registry: Weak<Registry>,",
        "let should_register = !files.files.is_empty();",
        "if need_register {",
        "e2e_lavapipe_empty_binary_archive_lazy_reg_fail_on_miss_and_serialize",
    ):
        assert needle in arch_s, f"Missing G20r3 Rust archive invariant: {needle}"

    assert "+G19-v36r2+G20r3-v58" in pl_s
    assert "NATIVE_METAL_REFUSE_SYSTEM_FOREIGN_ARCHIVE" not in pl_s, "Must not add new boot-arg in plugin!"
    print("  PASS: all G20r3/v58 source invariants (#902 + #907) verified (0 new boot-args)", flush=True)


def check_asan_ubsan() -> None:
    print("[2/2] Running ASan+UBSan C++ harness (30 #902 archive + 12 #907 URL normalization cases)...", flush=True)
    harness = r'''
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <string>

struct MockNSURL {
    bool is_nil;
    bool is_file_url;
    std::string scheme;
    std::string host;
    std::string path;
};

static std::optional<std::string> normalizeMetalFileURL(const MockNSURL &u) {
    if (u.is_nil) return std::nullopt;
    if (u.is_file_url) return u.path;
    if (!u.scheme.empty() || !u.host.empty()) return std::nullopt;
    if (u.path.empty() || u.path[0] != '/') return std::nullopt;
    return u.path;
}

static bool isAppleSystemForeignArchiveMagic(const uint8_t magic[8], ssize_t got) {
    if (got != 8 || memcmp(magic, "NMBAR002", 8) == 0) return false;
    if (magic[0] == 0xcf && magic[1] == 0xfa && magic[2] == 0xed && magic[3] == 0xfe) return true;
    if (magic[0] == 0xca && magic[1] == 0xfe && magic[2] == 0xba && (magic[3] == 0xbe || magic[3] == 0xbf)) return true;
    if ((magic[0] == 0xbe || magic[0] == 0xbf) && magic[1] == 0xba && magic[2] == 0xfe && magic[3] == 0xca) return true;
    return false;
}

static bool isAppleSystemEmptyArchiveAllowlistedPath(const char *canonicalPath) {
    if (!canonicalPath || canonicalPath[0] != '/') return false;
    if (strstr(canonicalPath, "/..") != nullptr) return false;
    static constexpr const char *kAllowedPaths[] = {
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib",
        "/System/Cryptexes/OS/System/Library/Frameworks/ImageIO.framework/archive.metallib",
        "/private/preboot/Cryptexes/OS/System/Library/Frameworks/ImageIO.framework/archive.metallib",
    };
    for (const char *allowed : kAllowedPaths) {
        if (strcmp(canonicalPath, allowed) == 0) return true;
    }
    return false;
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
        isAppleSystemEmptyArchiveAllowlistedPath(canon) &&
        isAppleSystemForeignArchiveMagic(magic, got)) {
        return Decision::kEmptySystemArchive;
    }
    return Decision::kRefuseForeign;
}

static void test_url_normalization() {
    // 1. Standard file:// URL -> accepted as-is
    {
        auto r = normalizeMetalFileURL({false, true, "file", "",
            "/System/Library/PrivateFrameworks/Espresso.framework/default.metallib"});
        assert(r.has_value() && *r == "/System/Library/PrivateFrameworks/Espresso.framework/default.metallib");
    }
    // 2. #907 Espresso schemeless absolute path -> normalized to file URL!
    {
        auto r = normalizeMetalFileURL({false, false, "", "",
            "/System/Library/PrivateFrameworks/Espresso.framework/default.metallib"});
        assert(r.has_value() && *r == "/System/Library/PrivateFrameworks/Espresso.framework/default.metallib");
    }
    // 3. Schemeless absolute path for ImageIO archive -> normalized
    {
        auto r = normalizeMetalFileURL({false, false, "", "",
            "/System/Library/Frameworks/ImageIO.framework/archive.metallib"});
        assert(r.has_value() && *r == "/System/Library/Frameworks/ImageIO.framework/archive.metallib");
    }
    // 4. Schemeless single slash "/" -> normalized (subsequent open/fstat handles non-file cleanly)
    {
        auto r = normalizeMetalFileURL({false, false, "", "", "/"});
        assert(r.has_value() && *r == "/");
    }
    // 5. Relative path "default.metallib" -> REJECTED
    assert(!normalizeMetalFileURL({false, false, "", "", "default.metallib"}).has_value());
    // 6. Relative path "foo/bar.metallib" -> REJECTED
    assert(!normalizeMetalFileURL({false, false, "", "", "foo/bar.metallib"}).has_value());
    // 7. Relative path "./default.metallib" -> REJECTED
    assert(!normalizeMetalFileURL({false, false, "", "", "./default.metallib"}).has_value());
    // 8. http:// URL -> REJECTED
    assert(!normalizeMetalFileURL({false, false, "http", "example.com", "/default.metallib"}).has_value());
    // 9. https:// URL -> REJECTED
    assert(!normalizeMetalFileURL({false, false, "https", "example.com", "/default.metallib"}).has_value());
    // 10. data: URI -> REJECTED
    assert(!normalizeMetalFileURL({false, false, "data", "", "/not-a-file"}).has_value());
    // 11. Protocol-relative network URL "//evil.com/System/Library/default.metallib" -> REJECTED!
    assert(!normalizeMetalFileURL({false, false, "", "evil.com", "/System/Library/default.metallib"}).has_value());
    // 12. nil / empty URL -> REJECTED
    assert(!normalizeMetalFileURL({true, false, "", "", ""}).has_value());
    assert(!normalizeMetalFileURL({false, false, "", "", ""}).has_value());
}

int main() {
    test_url_normalization();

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

    // 1..5: Exact allowlisted ImageIO.framework/archive.metallib (Mach-O 64 & Universal FAT)
    assert(classifyArchive(true, true, macho64, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kEmptySystemArchive);
    assert(classifyArchive(true, true, fat32be, 8, true,
        "/System/Cryptexes/OS/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kEmptySystemArchive);
    assert(classifyArchive(true, true, fat64le, 8, true,
        "/private/preboot/Cryptexes/OS/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kEmptySystemArchive);
    assert(isAppleSystemForeignArchiveMagic(fat32le, 8));
    assert(isAppleSystemForeignArchiveMagic(fat64be, 8));

    // 6..13: #902 REGRESSION GUARDS
    assert(!isAppleSystemForeignArchiveMagic(mtlb, 8));
    assert(classifyArchive(true, true, mtlb, 8, true,
        "/System/Library/Frameworks/QuartzCore.framework/default.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, macho64, 8, true,
        "/System/Library/Frameworks/QuartzCore.framework/default.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, mtlb, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, macho64, 8, true,
        "/System/Library/PrivateFrameworks/RenderBox.framework/archive.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, macho64, 8, true,
        "/System/Library/PrivateFrameworks/IconRendering.framework/binary.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, mtlb, 8, true,
        "/System/Library/Frameworks/CoreImage.framework/ubershader_archive_bin.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, macho64, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/default.metallib", false) == Decision::kRefuseForeign);

    // 14..18: Corrupted / non-Apple magic refused
    assert(classifyArchive(true, true, zeros, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, garbage, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, png, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kRefuseForeign);
    assert(!isAppleSystemForeignArchiveMagic(nmbar, 8));
    assert(!isAppleSystemForeignArchiveMagic(macho64, 4));

    // 19..25: Spoof / traversal / permissions / user-space refused
    assert(classifyArchive(true, true, macho64, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib.bak", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, macho64, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/../../../tmp/evil.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, macho64, 8, false,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, macho64, 8, true, nullptr, false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, macho64, 8, true,
        "/tmp/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, macho64, 8, true,
        "/private/var/mobile/Containers/Bundle/Application/UUID/App.app/archive.metallib", false) == Decision::kRefuseForeign);
    assert(classifyArchive(true, true, mtlb, 8, true,
        "/private/var/mobile/Library/Caches/foo/archive.metallib", false) == Decision::kRefuseForeign);

    // 26..30: Genuine NMBAR002 / nil / short / dir / env rollback
    assert(classifyArchive(true, true, nmbar, 8, false,
        "/private/var/mobile/Library/Caches/app.nmbar", false) == Decision::kNativeRuntime);
    assert(classifyArchive(false, false, zeros, 0, false, nullptr, false) == Decision::kNativeRuntime);
    assert(classifyArchive(true, true, macho64, 4, true,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kNativeRuntime);
    assert(classifyArchive(true, false, macho64, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib", false) == Decision::kNativeRuntime);
    assert(!isAppleSystemEmptyArchiveAllowlistedPath(""));
    assert(classifyArchive(true, true, macho64, 8, true,
        "/System/Library/Frameworks/ImageIO.framework/archive.metallib", true) == Decision::kRefuseForeign);

    std::puts("TEST_GPU_G20R3_V58_ASAN_PASS");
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
        assert "TEST_GPU_G20R3_V58_ASAN_PASS" in out.stdout
        print("  PASS: ASan+UBSan harness clean (42/42 cases: 30 #902 archive + 12 #907 URL normalization)", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check-source", action="store_true")
    args = ap.parse_args()
    if args.check_source:
        check_source()
    check_asan_ubsan()
    print("TEST_GPU_G20R3_V58_HOST_ALL_PASS", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
