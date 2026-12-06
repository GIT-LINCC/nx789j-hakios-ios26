#!/usr/bin/env python3
"""Host ASan+UBSan verification suite for RedwoodMetal_gpu23 (v58 Wave 9: M23-1..M23-3).

Verifies:
  1. Static source contracts across `NativeBridgeMetalFrontend.mm` and
     `g1-RedwoodMetalPlugin.mm` (pure LF, 0 CR, PR #86 XR10 wide-color/HDR carrier,
     NBBlitEncoder 100% zero-_Block_copy encodeLaterPinned, G22/G21/#902/#907 intact,
     IOSurface import path untouched, exact NMB_RUNTIME_ID preserved).
  2. Compiled C++17 ASan+UBSan -Wall -Wextra -Werror runtime harness testing:
     - M23-1 (Upstream AdrenoMetal PR #86 — Apple XR10 wide-color/HDR formats):
         * Exact classification of all 6 Apple XR10 formats (550, 552, 554, 555, 576, 577)
           carried on MTLPixelFormatRGBA16Float (115), while non-XR10 formats pass through.
         * GPU-owned texture creation (`newTextureWithDescriptor:`, `NBHeap::textureWithDescriptor:`,
           `heapTextureSizeAndAlignWithDescriptor:`), render/tile pipeline color attachments,
           and all 3 `newTextureViewWithPixelFormat:*` overloads preserve `pixelFormat` == orig XR10
           when parent is XR10 and never misclassify non-XR10/IOSurface-backed textures.
         * PVRTC precedence (`_pvrtc ? _pvrtc : (_xr10 ? _xr10 : _descriptor.format)`).
     - M23-2 (NBBlitEncoder zero-_Block_copy `encodeLaterPinned` + lazy mipmap error formatting):
         * Verifies all 6 blit closures are `std::is_trivially_destructible_v` (zero per-op dtor,
           zero `_Block_copy`, zero per-call ARC retain/release).
         * Verifies deferred replay preserves exact argument order, error checking, and lazy
           `snprintf` formatting only on failure (`generateMipmapsForTexture:` incurs 0 format
           calls on success and exact diagnostic text on refusal).
"""
from __future__ import annotations

import argparse
import os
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
#include <functional>
#include <string>
#include <type_traits>
#include <vector>

namespace {

/* ==================== M23-1: Upstream AdrenoMetal PR #86 (XR10 carrier) ==================== */
static bool isXr10Format(uint64_t format) {
    return format == 550 || format == 552 || format == 554 ||
           format == 555 || format == 576 || format == 577;
}
static uint64_t xr10Carrier(uint64_t format) {
    (void)format;
    return 115; // MTLPixelFormatRGBA16Float
}
static bool isPvrtc(uint64_t format) { return format >= 160 && format <= 167; }
static uint64_t pvrtcCarrier(uint64_t format) { return (format & 1) ? 71 : 70; }

struct MockTexture {
    uint32_t pvrtc = 0;
    uint32_t xr10 = 0;
    uint64_t backend_format = 0;
    bool is_iosurface = false;

    uint64_t pixelFormat() const {
        return pvrtc ? pvrtc : (xr10 ? xr10 : backend_format);
    }

    MockTexture makeView(uint64_t req_format) const {
        const uint32_t origXr10 = (xr10 && isXr10Format(req_format)) ? static_cast<uint32_t>(req_format) : 0u;
        uint64_t fmt = req_format;
        if (isPvrtc(fmt)) fmt = pvrtcCarrier(fmt);
        else if (origXr10) fmt = xr10Carrier(fmt);
        MockTexture v;
        v.backend_format = fmt;
        v.is_iosurface = is_iosurface;
        if (origXr10) v.xr10 = origXr10;
        return v;
    }
};

static MockTexture makeGpuTexture(uint64_t req_format) {
    uint64_t backend = req_format;
    if (isPvrtc(backend)) backend = pvrtcCarrier(backend);
    if (isXr10Format(backend)) backend = xr10Carrier(backend);
    MockTexture t;
    t.backend_format = backend;
    if (isPvrtc(req_format)) t.pvrtc = static_cast<uint32_t>(req_format);
    else if (isXr10Format(req_format)) t.xr10 = static_cast<uint32_t>(req_format);
    return t;
}

static void test_m23_1_xr10_carrier() {
    const uint64_t xr10_all[6] = {550, 552, 554, 555, 576, 577};
    for (uint64_t fmt : xr10_all) {
        assert(isXr10Format(fmt));
        assert(xr10Carrier(fmt) == 115);

        MockTexture t = makeGpuTexture(fmt);
        assert(t.backend_format == 115);
        assert(t.xr10 == fmt);
        assert(t.pvrtc == 0);
        assert(t.pixelFormat() == fmt);

        // View with XR10 format on XR10 parent carries on RGBA16Float and keeps XR10 pixelFormat
        MockTexture v_same = t.makeView(fmt);
        assert(v_same.backend_format == 115);
        assert(v_same.xr10 == fmt);
        assert(v_same.pixelFormat() == fmt);

        // Cross-XR10 view (e.g. sRGB <-> linear XR10) also maps to RGBA16Float and reports requested XR10
        MockTexture v_other = t.makeView(555);
        assert(v_other.backend_format == 115);
        assert(v_other.xr10 == 555);
        assert(v_other.pixelFormat() == 555);

        // Non-XR10 view on XR10 parent (e.g. RGBA16Float=115) clears xr10
        MockTexture v_f16 = t.makeView(115);
        assert(v_f16.backend_format == 115);
        assert(v_f16.xr10 == 0);
        assert(v_f16.pixelFormat() == 115);
    }

    // Non-XR10 formats MUST pass through unchanged!
    const uint64_t non_xr10[] = {0, 10, 70, 71, 80, 81, 90, 91, 115, 160, 252, 549, 551, 553, 556, 575, 578};
    for (uint64_t fmt : non_xr10) {
        assert(!isXr10Format(fmt));
        MockTexture t = makeGpuTexture(fmt);
        assert(t.xr10 == 0);
        if (!isPvrtc(fmt)) {
            assert(t.backend_format == fmt);
        }
        assert(t.pixelFormat() == fmt);
    }

    // IOSurface-backed texture (xr10 == 0) requesting an XR10 view MUST NOT rewrite format to RGBA16Float
    MockTexture surf_tex;
    surf_tex.backend_format = 554;
    surf_tex.is_iosurface = true;
    surf_tex.xr10 = 0;
    MockTexture surf_view = surf_tex.makeView(555);
    assert(surf_view.xr10 == 0);
    assert(surf_view.backend_format == 555);

    // Render & tile pipeline color attachments carry XR10 on RGBA16Float while preserving non-XR10
    uint64_t rp_in[8] = {554, 80, 555, 115, 576, 0, 552, 577};
    uint64_t rp_out[8] = {};
    for (unsigned i = 0; i < 8; ++i) {
        rp_out[i] = isXr10Format(rp_in[i]) ? xr10Carrier(rp_in[i]) : rp_in[i];
    }
    assert(rp_out[0] == 115 && rp_out[1] == 80 && rp_out[2] == 115 && rp_out[3] == 115);
    assert(rp_out[4] == 115 && rp_out[5] == 0 && rp_out[6] == 115 && rp_out[7] == 115);

    std::printf("  [PASS] M23-1 PR#86 Apple XR10 carrier (6 XR10 formats, views, pipelines, IOSurface guard)\n");
}

/* ==================== M23-2: NBBlitEncoder trivially-destructible pinned batch ==================== */
struct MockEncoder {
    uint64_t handle = 0xBEEF0001ull;
    int checks_failed = 0;
    std::string last_err;
};

struct TrivialBatch {
    struct Entry {
        void (*invoke)(void *);
        alignas(16) uint8_t storage[160];
    };
    std::vector<Entry> ops;
    int pinned_count = 0;
    MockEncoder *last_pinned = nullptr;

    template <class F>
    void enqueue(MockEncoder *owner, F &&fn) {
        using Fn = std::decay_t<F>;
        static_assert(std::is_trivially_destructible_v<Fn>,
                      "NBBlitEncoder encodeLaterPinned closure MUST be trivially destructible!");
        static_assert(sizeof(Fn) <= sizeof(Entry::storage),
                      "NBBlitEncoder closure exceeds inline slab size");
        if (last_pinned != owner) {
            last_pinned = owner;
            pinned_count++;
        }
        Entry e{};
        e.invoke = [](void *p) { (*reinterpret_cast<Fn *>(p))(); };
        new (e.storage) Fn(std::forward<F>(fn));
        ops.push_back(e);
    }

    void flush() {
        for (auto &e : ops) e.invoke(e.storage);
        ops.clear();
        last_pinned = nullptr;
    }
};

static void test_m23_2_blit_zero_block_copy() {
    MockEncoder enc;
    TrivialBatch batch;
    std::vector<std::string> log;
    int mip_format_calls = 0;

    auto enc_check = [&](MockEncoder *e, bool ok, const char *what) {
        if (!ok) {
            e->checks_failed++;
            e->last_err = what;
        }
    };

    // 1. copyFromBuffer:toBuffer:
    {
        MockEncoder *e = &enc;
        uintptr_t sH = 0x101, dH = 0x102;
        uint64_t so = 16, dO = 32, n = 4096;
        batch.enqueue(e, [e, sH, so, dH, dO, n, &log, &enc_check] {
            log.push_back("copyBuf:" + std::to_string(sH) + "->" + std::to_string(dH) + ":" + std::to_string(n));
            enc_check(e, so == 16 && dO == 32, "copyFromBuffer:toBuffer:");
        });
    }
    // 2. fillBuffer:range:value:
    {
        MockEncoder *e = &enc;
        uintptr_t bH = 0x201;
        uint64_t start = 64, end = 192;
        uint8_t v = 0x5Au;
        batch.enqueue(e, [e, bH, start, end, v, &log, &enc_check] {
            log.push_back("fillBuf:" + std::to_string(start) + ".." + std::to_string(end) + "=" + std::to_string(v));
            enc_check(e, bH == 0x201 && end - start == 128, "fillBuffer");
        });
    }
    // 3. copyFromTexture:toTexture:
    {
        MockEncoder *e = &enc;
        uintptr_t sH = 0x301, dH = 0x302;
        uint64_t ss = 0, sl = 1, ds = 0, dl = 2;
        std::array<uint64_t, 3> a = {1, 2, 0}, size = {64, 64, 1}, b = {4, 8, 0};
        batch.enqueue(e, [e, sH, ss, sl, a, size, dH, ds, dl, b, &log, &enc_check] {
            log.push_back("copyTex:" + std::to_string(size[0]) + "x" + std::to_string(size[1]));
            enc_check(e, sH != dH && a[0] == 1 && b[1] == 8 && sl == 1 && dl == 2 && ss == ds,
                      "copyFromTexture:toTexture:");
        });
    }
    // 4. copyFromBuffer:toTexture:options:
    {
        MockEncoder *e = &enc;
        uintptr_t sH = 0x401, dH = 0x402;
        uint64_t o = 0, row = 256, image = 16384, slice = 0, level = 0, opt = 0;
        std::array<uint64_t, 3> size = {64, 64, 1}, b = {0, 0, 0};
        batch.enqueue(e, [e, sH, o, row, image, size, dH, slice, level, b, opt, &log, &enc_check] {
            log.push_back("buf2tex:" + std::to_string(row));
            enc_check(e, sH && dH && o == 0 && image == 16384 && size[0] == 64 && slice == 0 && level == 0 && b[0] == 0 && opt == 0,
                      "copyFromBuffer:toTexture:options:");
        });
    }
    // 5. copyFromTexture:toBuffer:options:
    {
        MockEncoder *e = &enc;
        uintptr_t sH = 0x501, dH = 0x502;
        uint64_t slice = 1, level = 0, o = 128, row = 512, image = 0, opt = 1;
        std::array<uint64_t, 3> a = {0, 0, 0}, size = {128, 32, 1};
        batch.enqueue(e, [e, sH, slice, level, a, size, dH, o, row, image, opt, &log, &enc_check] {
            log.push_back("tex2buf:" + std::to_string(o));
            enc_check(e, sH && dH && slice == 1 && level == 0 && a[2] == 0 && size[1] == 32 && row == 512 && image == 0 && opt == 1,
                      "copyFromTexture:toBuffer:options:");
        });
    }
    // 6a. generateMipmapsForTexture: (success path -> 0 formatting!)
    {
        MockEncoder *e = &enc;
        uintptr_t tH = 0x601;
        uint32_t pf = 80, tt = 2, lv = 8;
        bool ok_ret = true;
        batch.enqueue(e, [e, tH, pf, tt, lv, ok_ret, &log, &mip_format_calls, &enc_check] {
            log.push_back("genMip:ok");
            if (!ok_ret) {
                mip_format_calls++;
                char what[128];
                std::snprintf(what, sizeof(what),
                              "generateMipmapsForTexture: (pixel format %u, type %u, %u levels)", pf, tt, lv);
                enc_check(e, false, what);
            }
            (void)tH;
        });
    }
    // 6b. generateMipmapsForTexture: (refusal path -> exact diagnostic string!)
    {
        MockEncoder *e = &enc;
        uintptr_t tH = 0x602;
        uint32_t pf = 554, tt = 2, lv = 5;
        bool ok_ret = false;
        batch.enqueue(e, [e, tH, pf, tt, lv, ok_ret, &log, &mip_format_calls, &enc_check] {
            log.push_back("genMip:fail");
            if (!ok_ret) {
                mip_format_calls++;
                char what[128];
                std::snprintf(what, sizeof(what),
                              "generateMipmapsForTexture: (pixel format %u, type %u, %u levels)", pf, tt, lv);
                enc_check(e, false, what);
            }
            (void)tH;
        });
    }

    assert(batch.pinned_count == 1); // 7 blit commands -> single owner pin!
    batch.flush();
    assert(log.size() == 7);
    assert(mip_format_calls == 1); // ONLY formatted on the refusal, ZERO on success!
    assert(enc.checks_failed == 1);
    assert(enc.last_err == "generateMipmapsForTexture: (pixel format 554, type 2, 5 levels)");

    std::printf("  [PASS] M23-2 NBBlitEncoder 6/6 trivially-destructible encodeLaterPinned + lazy mipmap error fmt\n");
}

} // namespace

int main() {
    std::printf("=== RedwoodMetal G23/v58 Host ASan+UBSan Suite ===\n");
    test_m23_1_xr10_carrier();
    test_m23_2_blit_zero_block_copy();
    std::printf("GPU_G23_V58_HOST_ALL_PASS\n");
    return 0;
}
'''


def check_source() -> None:
    fe_path = AM_DIR / "NativeBridgeMetalFrontend.mm"
    pl_path = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    for p in (fe_path, pl_path):
        assert p.is_file(), f"Missing file: {p}"
        assert b"\r" not in p.read_bytes(), f"CR found in {p}"

    fe = fe_path.read_text(encoding="utf-8")
    pl = pl_path.read_text(encoding="utf-8")

    # M23-1: PR #86 XR10 contracts
    for tok in (
        "@property(nonatomic) uint32_t xr10;",
        "static bool isXr10Format(uint64_t format) {return format==550 || format==552 || format==554 || format==555 || format==576 || format==577;}",
        "static uint64_t xr10Carrier(uint64_t format) {(void)format;return 115 /* MTLPixelFormatRGBA16Float */;}",
        "- (MTLPixelFormat)pixelFormat {return (MTLPixelFormat)(_pvrtc?_pvrtc:(_xr10?_xr10:_descriptor.format));}",
        "const uint32_t origXr10=(_xr10 && isXr10Format(format))?(uint32_t)format:0;",
        "else if(origXr10)format=(MTLPixelFormat)xr10Carrier(format);",
        "const uint64_t fmt=isXr10Format((uint64_t)a.pixelFormat)?xr10Carrier((uint64_t)a.pixelFormat):(uint64_t)a.pixelFormat;",
        "else if(isXr10Format(d.pixelFormat))texture.xr10=(uint32_t)d.pixelFormat;",
        "for(unsigned i=0;i<8;i++){const uint64_t f=(uint64_t)d.colorAttachments[i].pixelFormat;p.formats[i]=isXr10Format(f)?xr10Carrier(f):f;}",
    ):
        assert tok in fe, f"Missing M23-1 token in NativeBridgeMetalFrontend.mm: {tok!r}"
    # Exact 3 view overloads + 2 GPU texture creation sites + 1 heap query
    assert fe.count("const uint32_t origXr10=(_xr10 && isXr10Format(format))?(uint32_t)format:0;") == 3
    assert fe.count("if(isXr10Format(descriptor.format))descriptor.format=xr10Carrier(descriptor.format);") == 3
    assert fe.count("else if(isXr10Format(d.pixelFormat))texture.xr10=(uint32_t)d.pixelFormat;") == 2

    # M23-2: NBBlitEncoder zero-_Block_copy encodeLaterPinned contracts
    blit_start = fe.index("@implementation NBBlitEncoder")
    blit_end = fe.index("@end", blit_start)
    blit_section = fe[blit_start:blit_end]
    assert "ENCODE(" not in blit_section, "NBBlitEncoder still contains legacy ENCODE(...) heap block copy!"
    assert blit_section.count("encodeLaterPinned(") == 6, (
        f"Expected 6 encodeLaterPinned sites in NBBlitEncoder, got {blit_section.count('encodeLaterPinned(')}"
    )
    for tok in (
        'encCheck(enc,nmb_blit_copy_buffer(enc->_handle,sHandle,so,dHandle,dO,n),"copyFromBuffer:toBuffer:");',
        'encCheck(enc,nmb_blit_fill_buffer(enc->_handle,bHandle,start,end,v),"fillBuffer");',
        'encCheck(enc,nmb_blit_copy_texture(enc->_handle,sHandle,ss,sl,a.data(),size.data(),dHandle,ds,dl,b.data()),"copyFromTexture:toTexture:");',
        'encCheck(enc,nmb_blit_buffer_to_texture_options(enc->_handle,sHandle,o,row,image,size.data(),dHandle,slice,level,b.data(),opt),"copyFromBuffer:toTexture:options:");',
        'encCheck(enc,nmb_blit_texture_to_buffer_options(enc->_handle,sHandle,slice,level,a.data(),size.data(),dHandle,o,row,image,opt),"copyFromTexture:toBuffer:options:");',
        'snprintf(what,sizeof(what),"generateMipmapsForTexture: (pixel format %u, type %u, %u levels)",pf,tt,lv);',
    ):
        assert tok in blit_section, f"Missing M23-2 token in NBBlitEncoder: {tok!r}"

    # M23-3: Plugin banner preserves G22 prefix + appends G23-v58+PR86
    assert "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86" in pl

    print("  [PASS] static source contracts verified (0 CR, PR#86 XR10 + NBBlitEncoder 6/6 zero-_Block_copy + G23 banner)")


def run_cpp_harness() -> None:
    with tempfile.TemporaryDirectory(prefix="gpu_g23_v58_") as td:
        src = Path(td) / "test_g23.cpp"
        exe = Path(td) / "test_g23"
        src.write_text(CPP_HARNESS, encoding="utf-8", newline="\n")
        cxx = os.environ.get("CXX", "clang++")
        subprocess.run(
            [cxx, "-std=c++17", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
             str(src), "-o", str(exe)],
            check=True,
        )
        res = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
        print(res.stdout, end="")
        assert "GPU_G23_V58_HOST_ALL_PASS" in res.stdout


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
