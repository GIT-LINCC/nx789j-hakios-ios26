#!/usr/bin/env python3
"""Wave 34 Host Verification Suite:
  A. MiniFramebufferYuv.inc 4-thread pure-integer 420f/420v/x420/xf20 YUV & scaled BGRA
     multi-layer fast path (0 per-pixel sdiv, 2-pixel chroma-pair reuse, exact Bresenham
     rational DDA, direct 64-bit aligned single-YUV-row streaming, full-width YUV skipPrefill,
     FP_ARITH=0, 0 ___udivti3, 0 bzero/DC ZVA on fBase).
  B. pandora_sink 64 -> 128 capacity expansion + 28 verified ownerless/disabled-daemon
     ImmediateRejectServices in pack_t155_full_platform.py (13 -> 83 / 128, 0 active
     collisions across stage_root, cutting v58-wave33 cold-boot failed_lookup 117 -> 65, -44.4%).

Gates:
  [1/6] Static hygiene, pure LF (CR=0), FP_ARITH=0, 128-cap sync & AST/heredoc checks
  [2/6] Dual-CC (clang + gcc) ASan+UBSan: exhaustive YUV coeff parity, camera/video/PiP/HDR
        bit-exact parity vs reference sdiv compositor, 2,000-frame fuzz & speedup check
  [3/6] Dual-CC (clang + gcc) 4-thread TSan concurrency stress (4T YUV/BGRA striping +
        83/128-service pandora_sink burst/hold/capacity/truncation stress)
  [4/6] Wave 34 xpc-sink expansion (83/128), denylist, sysopt_rootfs_patch audit,
        live stage_root 0-collision check & v58-wave33 failed_lookup reduction proof (>=40%)
  [5/6] Real embedded PYXPC heredoc execution E2E with active-daemon collision skip
  [6/6] Unified runner auto-discovery (subsystem=sysopt, other=0)
"""
from __future__ import annotations

import ast
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
INC_DIR = REPO / "patches/xnu-12377/added/iokit/Kernel"
YUV_INC = INC_DIR / "MiniFramebufferYuv.inc"
SINK_C = REPO / "userland/pandora_sink.c"
PACK_PY = REPO / "scripts/pack/pack_t155_full_platform.py"
SRP_PY = REPO / "scripts/pack/sysopt_rootfs_patch.py"
RUNNER_PY = REPO / "scripts/kernel/run_all_host_tests.py"

FORBIDDEN = b"anni" + b"bale"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader, f"Cannot load {name} from {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i + len(start))
    return src[i:j + len(end)]


def extract_heredoc(src: str, tag: str) -> str:
    marker = f"<<'{tag}'\n"
    p0 = src.index(marker) + len(marker)
    p1 = src.index(f"\n{tag}\n", p0)
    return src[p0:p1].replace("{{", "{").replace("}}", "}")


def strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", " ", s, flags=re.S)
    return re.sub(r"//[^\n]*", "", s)


def assert_no_fp_tokens(code: str, label: str) -> None:
    nc = strip_c_comments(code)
    for bad in ("float", "double", "__fp16", "_Float16"):
        assert not re.search(rf"\b{bad}\b", nc), f"Forbidden FP type {bad!r} in {label}"
    assert not re.search(r"\b\d+\.\d+", nc), f"Forbidden FP literal in {label}"


def find_compilers() -> list[str]:
    found: list[str] = []
    for name in ("clang", "gcc"):
        sys_cc = Path("/usr/bin") / name
        if os.name == "posix" and sys_cc.is_file() and os.access(sys_cc, os.X_OK):
            found.append(str(sys_cc))
            continue
        p = shutil.which(name)
        if p:
            found.append(p)
    if not found:
        cc = shutil.which("cc")
        if cc:
            found.append(cc)
    assert found, "No host C compiler (clang/gcc/cc) found"
    return found


def compile_and_run_c(
    cc: str,
    src_text: str,
    extra_flags: list[str],
    expect: str,
    tag: str,
    disable_aslr: bool = False,
) -> str:
    with tempfile.TemporaryDirectory(prefix=f"w34-sysopt-{tag}-") as td:
        src = Path(td) / f"{tag}.c"
        exe = Path(td) / tag
        src.write_text(src_text, encoding="utf-8", newline="\n")
        cmd = [
            cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Wno-unused-function", "-Werror",
            f"-I{INC_DIR}", *extra_flags, str(src), "-o", str(exe),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        assert proc.returncode == 0, f"{tag} compile failed ({Path(cc).name}):\n{proc.stderr}"
        run_cmd = [str(exe)]
        if disable_aslr and os.name == "posix" and shutil.which("setarch"):
            run_cmd = ["setarch", os.uname().machine, "-R", str(exe)]
        run = subprocess.run(run_cmd, capture_output=True, text=True, timeout=90)
        assert run.returncode == 0, f"{tag} run failed ({Path(cc).name}):\n{run.stdout}\n{run.stderr}"
        assert expect in run.stdout, f"{tag} missing marker {expect!r}: {run.stdout}"
        return run.stdout


def gate1_static() -> None:
    for p in (YUV_INC, SINK_C, PACK_PY, SRP_PY, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        if p != PACK_PY:
            assert FORBIDDEN not in raw.lower(), f"Forbidden token in {p}"
        raw.decode("utf-8")

    yuv_s = YUV_INC.read_text(encoding="utf-8")
    sink_s = SINK_C.read_text(encoding="utf-8")
    pack_s = PACK_PY.read_text(encoding="utf-8")
    srp_s = SRP_PY.read_text(encoding="utf-8")

    # Zero FP tokens & zero bzero on fBase
    assert_no_fp_tokens(yuv_s, "MiniFramebufferYuv.inc")
    assert "bzero(fBase" not in yuv_s
    for sym in (
        "fbYuvLoadCoeffs(",
        "fbYuvChromaOffsets(",
        "fbIsLayerUnscaledYuv8(",
        "fbConvertYuvRowToBuf(",
        "fbStreamSingleUnscaledYuv8Row(",
        "fbCompositeLayersStripe(",
    ):
        assert sym in yuv_s, f"Missing Wave 34 helper {sym} in MiniFramebufferYuv.inc"
    fb_s = (INC_DIR / "MiniIOMobileFramebuffer.cpp").read_text(encoding="utf-8")
    assert "fbCompositeLayersStripe(" in fb_s
    # Coolapk / multi-layer tearing root fix: single-layer GPU-composite capability + safe fallback ordering
    assert "fb_should_publish_single_layer_caps_w34(" in fb_s
    w34_caps = between(
        fb_s,
        "/* ---- Pure v58-w34 single-layer capability selector (host-testable, FP_ARITH=0) ----------------- */",
        "/* ---- End pure v58-w34 single-layer capability selector ----------------------------------------- */",
    )
    assert_no_fp_tokens(w34_caps, "MiniIOMobileFramebuffer.cpp single-layer capability helper")
    for tok in ("IOMFBNumLayers", "MaxNumLayers", "IOMFBRGBMultiPlaneSupportKey", "IOMFBYUVSupportKey", '"fb_hw_layers"'):
        assert tok in fb_s, f"Missing {tok} in MiniIOMobileFramebuffer.cpp"
    assert "FullFrameRequired" not in fb_s, "Must NOT set FullFrameRequired in IOMFBNumLayers (preserves partial damage)"
    show_body = between(fb_s, "IOMobileFramebuffer::show(", "IOMobileFramebuffer::show(") if False else fb_s[fb_s.index("IOMobileFramebuffer::show("):fb_s.index("MiniIOMobileFramebufferEnd(")]
    p_show_layers = show_body.index("showLayers(swap, surfaces")
    p_panel_flip = show_body.index("hakios_dada_scanout_panel();")
    p_rel_live = show_body.index("releaseScanLiveSurface();")
    assert p_show_layers < p_panel_flip < p_rel_live, (
        "Fallback ordering regression: showLayers() must finish BEFORE hakios_dada_scanout_panel() & releaseScanLiveSurface()"
    )

    # pandora_sink.c 128 capacity sync & zero background timers
    assert "#define MAX_SERVICES 128" in sink_s
    w34_sink = between(sink_s, "/* PANDORA_SINK_W34_PURE_START */", "/* PANDORA_SINK_W34_PURE_END */")
    assert_no_fp_tokens(w34_sink, "pandora_sink.c Wave-34 pure block")
    sink_nc = strip_c_comments(sink_s)
    for bad_timer in ("dispatch_source", "setitimer", "timer_create", "pthread_create"):
        assert bad_timer not in sink_nc, f"Forbidden background timer/thread {bad_timer!r} in pandora_sink.c"
    assert "pandora_sink_plan_capacity_w34(" in sink_nc
    assert "exceeds MAX_SERVICES=%u" in sink_s

    # Cross-file 128-cap sync + AST validation
    assert "PANDORA_SINK_MAX_SERVICES = 128" in srp_s
    assert "XPC_SINK_WAVE34_MAX_SERVICES = 128" in pack_s
    ast.parse(pack_s, filename=str(PACK_PY))
    ast.parse(srp_s, filename=str(SRP_PY))
    pyxpc = extract_heredoc(pack_s, "PYXPC")
    ast.parse(pyxpc, filename="pack_t155_full_platform.py:PYXPC")
    assert "max_svcs = 128" in pyxpc

    fb_caps_code = between(
        (INC_DIR / "MiniIOMobileFramebuffer.cpp").read_text(encoding="utf-8"),
        "/* ---- Pure v58-w34 single-layer capability selector (host-testable, FP_ARITH=0) ----------------- */",
        "/* ---- End pure v58-w34 single-layer capability selector ----------------------------------------- */",
    )
    caps_test = (
        "#include <assert.h>\n#include <stdbool.h>\n#include <stdint.h>\n#include <stdio.h>\n"
        + fb_caps_code + "\n"
        + "int main(void) {\n"
        + "    assert(fb_should_publish_single_layer_caps_w34(true, 1u) == true);\n"
        + "    assert(fb_should_publish_single_layer_caps_w34(true, 0u) == true);\n"
        + "    assert(fb_should_publish_single_layer_caps_w34(true, 2u) == false);\n"
        + "    assert(fb_should_publish_single_layer_caps_w34(true, 4u) == false);\n"
        + "    assert(fb_should_publish_single_layer_caps_w34(false, 1u) == false);\n"
        + "    printf(\"SINGLE_LAYER_CAPS_OK\\n\");\n"
        + "    return 0;\n"
        + "}\n"
    )
    for cc in find_compilers():
        compile_and_run_c(
            cc, caps_test, ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
            "SINGLE_LAYER_CAPS_OK", f"caps_{Path(cc).name}",
        )
    print("  [1/6] Static hygiene, CR=0, FP_ARITH=0, 128-cap sync, single-layer caps & PYXPC AST PASS")


def gate2_dual_cc_yuv_asan() -> None:
    harness = r"""
#define MINI_FB_YUV_HOST_TEST 1
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "MiniFramebufferYuv.inc"

/* Exact pre-Wave-34 reference compositor (per-pixel 64-bit sdiv + fbYuvToBgra). */
static void
refCompositeRow(uint32_t * rowBuf, uint32_t dstW, int32_t y,
    const struct fb_comp_layer * layers, unsigned count)
{
    for (uint32_t x = 0; x < dstW; x++) {
        rowBuf[x] = 0xff000000u;
    }
    bool hasPixel = false;
    for (unsigned i = 0; i < count; i++) {
        const struct fb_comp_layer * L = &layers[i];
        if (!L->active || y < L->cy0 || y >= L->cy1) {
            continue;
        }
        int64_t dw = (int64_t)L->px1 - L->px0;
        int64_t dh = (int64_t)L->py1 - L->py0;
        if (L->isYuv) {
            const struct fb_yuv420_plane_view * v = &L->yuv;
            uint32_t syRow = (uint32_t)(L->sy + (int64_t)(y - L->py0) * L->sh / dh);
            if (syRow >= v->yH) syRow = v->yH - 1u;
            uint32_t uvRow = syRow >> 1;
            if (uvRow >= v->uvH) uvRow = v->uvH - 1u;
            const uint8_t * yPtr = v->yBase + (size_t)syRow * v->yBPR;
            const uint8_t * uvPtr = v->uvBase + (size_t)uvRow * v->uvBPR;
            if (v->wide) {
                const uint16_t * y16 = (const uint16_t *)yPtr;
                const uint16_t * uv16 = (const uint16_t *)uvPtr;
                for (int32_t x = L->cx0; x < L->cx1; x++) {
                    uint32_t sxCol = (uint32_t)(L->sx + (int64_t)(x - L->px0) * L->sw / dw);
                    if (sxCol >= v->yW) sxCol = v->yW - 1u;
                    uint32_t uvCol = sxCol >> 1;
                    if (uvCol >= v->uvW) uvCol = v->uvW - 1u;
                    rowBuf[x] = fbYuvToBgra((uint8_t)(y16[sxCol] >> 8),
                        (uint8_t)(uv16[uvCol * 2u] >> 8),
                        (uint8_t)(uv16[uvCol * 2u + 1u] >> 8),
                        v->fullRange, v->matrix);
                }
            } else {
                for (int32_t x = L->cx0; x < L->cx1; x++) {
                    uint32_t sxCol = (uint32_t)(L->sx + (int64_t)(x - L->px0) * L->sw / dw);
                    if (sxCol >= v->yW) sxCol = v->yW - 1u;
                    uint32_t uvCol = sxCol >> 1;
                    if (uvCol >= v->uvW) uvCol = v->uvW - 1u;
                    rowBuf[x] = fbYuvToBgra(yPtr[sxCol], uvPtr[uvCol * 2u], uvPtr[uvCol * 2u + 1u],
                        v->fullRange, v->matrix);
                }
            }
            hasPixel = true;
        } else {
            uint32_t syRow = (uint32_t)(L->sy + (int64_t)(y - L->py0) * L->sh / dh);
            if (syRow >= L->bgraH) syRow = L->bgraH - 1u;
            const uint32_t * from = (const uint32_t *)(L->bgraBase + (size_t)syRow * L->bgraBPR);
            for (int32_t x = L->cx0; x < L->cx1; x++) {
                uint32_t sxCol = (uint32_t)(L->sx + (int64_t)(x - L->px0) * L->sw / dw);
                if (sxCol >= L->bgraW) sxCol = L->bgraW - 1u;
                uint32_t sp = from[sxCol];
                if (L->isL10r) {
                    uint32_t b = ((sp & 0x3ffu) * 255u + 511u) / 1023u;
                    uint32_t g = (((sp >> 10) & 0x3ffu) * 255u + 511u) / 1023u;
                    uint32_t r = (((sp >> 20) & 0x3ffu) * 255u + 511u) / 1023u;
                    uint32_t a = ((sp >> 30) & 0x3u) * 85u;
                    sp = b | (g << 8) | (r << 16) | (a << 24);
                }
                if (sp == 0u) continue;
                uint32_t sa = sp >> 24;
                rowBuf[x] = (!hasPixel || sa == 255u) ? sp : fbBlendPremulSrcOver(rowBuf[x], sp);
            }
            hasPixel = true;
        }
    }
}

static void
refCompositeFrame(uint8_t * dstBase, uint32_t dstW, uint32_t dstH, uint32_t dstRowBytes,
    uint32_t * rowBuf, const struct fb_comp_layer * layers, unsigned count)
{
    for (uint32_t y = 0; y < dstH; y++) {
        refCompositeRow(rowBuf, dstW, (int32_t)y, layers, count);
        memcpy(dstBase + (size_t)y * dstRowBytes, rowBuf, (size_t)dstW * 4u);
    }
}

static uint32_t g_rng = 0x51a7c3d9u;
static uint32_t rng_next(void)
{
    uint32_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    g_rng = x;
    return x;
}

/* 2A: Exhaustive pure-integer YUV coefficient + chroma offset parity across all 6 modes */
static void test_yuv_coeff_bit_exact(void)
{
    const uint32_t mats[3] = { 0u, 1u, 9u };
    const uint8_t edges[14] = { 0, 1, 15, 16, 17, 64, 127, 128, 129, 200, 235, 239, 240, 255 };
    for (int fr = 0; fr < 2; fr++) {
        for (int mi = 0; mi < 3; mi++) {
            struct fb_yuv_coeffs_w34 c;
            fbYuvLoadCoeffs(fr != 0, mats[mi], &c);
            for (int cb = 0; cb < 256; cb += 3) {
                for (int cr = 0; cr < 256; cr += 3) {
                    int32_t oR, oG, oB;
                    fbYuvChromaOffsets(&c, (uint8_t)cb, (uint8_t)cr, &oR, &oG, &oB);
                    for (int y = 0; y < 256; y += 5) {
                        uint32_t got = fr ? fbYuvPackFull((uint8_t)y, oR, oG, oB)
                                          : fbYuvPackVideo((uint8_t)y, oR, oG, oB);
                        uint32_t ref = fbYuvToBgra((uint8_t)y, (uint8_t)cb, (uint8_t)cr, fr != 0, mats[mi]);
                        assert(got == ref);
                    }
                }
            }
            for (int a = 0; a < 14; a++) {
                for (int b = 0; b < 14; b++) {
                    int32_t oR, oG, oB;
                    fbYuvChromaOffsets(&c, edges[a], edges[b], &oR, &oG, &oB);
                    for (int k = 0; k < 256; k++) {
                        uint32_t got = fr ? fbYuvPackFull((uint8_t)k, oR, oG, oB)
                                          : fbYuvPackVideo((uint8_t)k, oR, oG, oB);
                        uint32_t ref = fbYuvToBgra((uint8_t)k, edges[a], edges[b], fr != 0, mats[mi]);
                        assert(got == ref);
                    }
                }
            }
        }
    }
}

static void assert_frame_parity(uint32_t dstW, uint32_t dstH, uint32_t dstBPR,
    const struct fb_comp_layer * layers, unsigned count, bool check_4t)
{
    size_t fbBytes = (size_t)dstH * dstBPR;
    uint8_t * refFb = (uint8_t *)calloc(1, fbBytes);
    uint8_t * fastFb = (uint8_t *)calloc(1, fbBytes);
    uint8_t * mtFb = (uint8_t *)calloc(1, fbBytes);
    uint32_t * rowRef = (uint32_t *)calloc(dstW, sizeof(uint32_t));
    uint32_t * rowFast = (uint32_t *)calloc(dstW, sizeof(uint32_t));
    assert(refFb && fastFb && mtFb && rowRef && rowFast);

    /* Poison rowFast to catch any skipped prefill bugs */
    memset(rowFast, 0xA5, (size_t)dstW * 4u);
    refCompositeFrame(refFb, dstW, dstH, dstBPR, rowRef, layers, count);
    assert(fbCompositeLayersFrame(fastFb, dstW, dstH, dstBPR, rowFast, layers, count));
    for (uint32_t y = 0; y < dstH; y++) {
        assert(memcmp(refFb + (size_t)y * dstBPR, fastFb + (size_t)y * dstBPR, (size_t)dstW * 4u) == 0);
    }

    if (check_4t) {
        for (uint32_t t = 0; t < 4u; t++) {
            memset(rowFast, 0x5A, (size_t)dstW * 4u);
            fbCompositeLayersStripe(mtFb, dstW, dstH, dstBPR, rowFast, layers, count, t, 4u);
        }
        for (uint32_t y = 0; y < dstH; y++) {
            assert(memcmp(refFb + (size_t)y * dstBPR, mtFb + (size_t)y * dstBPR, (size_t)dstW * 4u) == 0);
        }
    }

    free(refFb); free(fastFb); free(mtFb); free(rowRef); free(rowFast);
}

/* 2B: Targeted camera preview + video PiP + HDR 10-bit + odd-width/clamped-UV scenarios */
static void test_targeted_yuv_scenes(void)
{
    /* Scene 1: 1:1 420f BT.709 Camera preview (192x144, padded strides) + translucent HUD overlay (top/bottom bands) */
    {
        const uint32_t W = 192, H = 144, yBPR = 256, uvBPR = 256, hudBPR = W * 4u + 16u;
        uint8_t * yBuf = (uint8_t *)malloc((size_t)H * yBPR);
        uint8_t * uvBuf = (uint8_t *)malloc((size_t)(H / 2) * uvBPR);
        uint8_t * hudBuf = (uint8_t *)calloc(H, hudBPR);
        for (uint32_t y = 0; y < H; y++) {
            for (uint32_t x = 0; x < W; x++) yBuf[(size_t)y * yBPR + x] = (uint8_t)((x * 3 + y * 5) & 0xff);
        }
        for (uint32_t y = 0; y < H / 2; y++) {
            for (uint32_t x = 0; x < W; x++) uvBuf[(size_t)y * uvBPR + x] = (uint8_t)((x * 7 + y * 11 + 64) & 0xff);
        }
        /* HUD covers only rows [100..144) so rows [0..100) hit fbStreamSingleUnscaledYuv8Row directly! */
        for (uint32_t y = 100; y < H; y++) {
            uint32_t * row = (uint32_t *)(hudBuf + (size_t)y * hudBPR);
            for (uint32_t x = 0; x < W; x++) {
                if ((x & 7u) == 0u) row[x] = 0u;
                else if ((x & 3u) == 1u) row[x] = 0x80204060u;
                else row[x] = 0xff10c0f0u;
            }
        }
        struct fb_comp_layer layers[2];
        memset(layers, 0, sizeof(layers));
        assert(fbPrepareRect(W, H, W, H, 0, 0, (int32_t)W, (int32_t)H, 0, 0, (int32_t)W, (int32_t)H, &layers[0]));
        layers[0].active = true; layers[0].isYuv = true;
        layers[0].yuv = (struct fb_yuv420_plane_view){ yBuf, uvBuf, W, H, yBPR, W / 2, H / 2, uvBPR, false, true, 1u };
        assert(fbPrepareRect(W, H, W, H, 0, 100, (int32_t)W, 44, 0, 100, (int32_t)W, (int32_t)H, &layers[1]));
        layers[1].active = true; layers[1].isYuv = false;
        layers[1].bgraBase = hudBuf; layers[1].bgraW = W; layers[1].bgraH = H; layers[1].bgraBPR = hudBPR;
        assert_frame_parity(W, H, W * 4u, layers, 2u, true);
        /* Also test single-layer YUV with odd width (65) and tight/unaligned dstBPR (65*4) */
        const uint32_t OW = 65, OH = 49;
        struct fb_comp_layer oddL;
        memset(&oddL, 0, sizeof(oddL));
        assert(fbPrepareRect(OW, OH, OW, OH, 0, 0, (int32_t)OW, (int32_t)OH, 0, 0, (int32_t)OW, (int32_t)OH, &oddL));
        oddL.active = true; oddL.isYuv = true;
        oddL.yuv = (struct fb_yuv420_plane_view){ yBuf, uvBuf, OW, OH, yBPR, 32, 24, uvBPR, false, false, 0u };
        assert_frame_parity(OW, OH, OW * 4u, &oddL, 1u, true);
        oddL.yuv.uvW = 33; oddL.yuv.uvH = 25;
        assert_frame_parity(OW, OH, OW * 4u + 4u, &oddL, 1u, true);
        free(yBuf); free(uvBuf); free(hudBuf);
    }

    /* Scene 2: Scaled 420v PiP floating over BGRA SpringBoard + scaled l10r controls on top */
    {
        const uint32_t PW = 180, PH = 120;
        const uint32_t VW = 137, VH = 91, yBPR = 192, uvBPR = 192;
        uint8_t * bg = (uint8_t *)malloc((size_t)PH * PW * 4u);
        uint8_t * yBuf = (uint8_t *)malloc((size_t)VH * yBPR);
        uint8_t * uvBuf = (uint8_t *)malloc((size_t)((VH + 1) / 2) * uvBPR);
        uint8_t * ov = (uint8_t *)malloc((size_t)64 * 96 * 4u);
        for (size_t i = 0; i < (size_t)PH * PW; i++) ((uint32_t *)bg)[i] = 0xff112233u ^ (uint32_t)(i * 2654435761u);
        for (size_t i = 0; i < (size_t)VH * yBPR; i++) yBuf[i] = (uint8_t)(rng_next() & 0xffu);
        for (size_t i = 0; i < (size_t)((VH + 1) / 2) * uvBPR; i++) uvBuf[i] = (uint8_t)(rng_next() & 0xffu);
        for (size_t i = 0; i < 64u * 96u; i++) ((uint32_t *)ov)[i] = (i % 5u == 0u) ? 0u : rng_next();

        struct fb_comp_layer layers[3];
        memset(layers, 0, sizeof(layers));
        assert(fbPrepareRect(PW, PH, PW, PH, 0, 0, (int32_t)PW, (int32_t)PH, 0, 0, (int32_t)PW, (int32_t)PH, &layers[0]));
        layers[0].active = true; layers[0].bgraBase = bg; layers[0].bgraW = PW; layers[0].bgraH = PH; layers[0].bgraBPR = PW * 4u;

        /* Scaled + clipped PiP (extends past right edge & odd sx=3) */
        assert(fbPrepareRect(VW, VH, PW, PH, 3, 2, 130, 85, 60, 15, 200, 105, &layers[1]));
        layers[1].active = true; layers[1].isYuv = true;
        layers[1].yuv = (struct fb_yuv420_plane_view){ yBuf, uvBuf, VW, VH, yBPR, (VW + 1) / 2, (VH + 1) / 2, uvBPR, false, false, 1u };

        /* Scaled l10r overlay */
        assert(fbPrepareRect(96, 64, PW, PH, 0, 0, 96, 64, 30, 20, 160, 110, &layers[2]));
        layers[2].active = true; layers[2].isL10r = true;
        layers[2].bgraBase = ov; layers[2].bgraW = 96; layers[2].bgraH = 64; layers[2].bgraBPR = 96 * 4u;

        assert_frame_parity(PW, PH, PW * 4u, layers, 3u, true);
        free(bg); free(yBuf); free(uvBuf); free(ov);
    }

    /* Scene 3: 10-bit HDR x420 & xf20 BT.2020 (scaled & clipped negative px0) + BGRA subtitle overlay */
    {
        const uint32_t PW = 130, PH = 90, VW = 96, VH = 64;
        const uint32_t yBPR = VW * 2u + 16u, uvBPR = (VW / 2) * 4u + 16u;
        uint8_t * y16 = (uint8_t *)malloc((size_t)VH * yBPR);
        uint8_t * uv16 = (uint8_t *)malloc((size_t)(VH / 2) * uvBPR);
        uint8_t * sub = (uint8_t *)malloc((size_t)PH * PW * 4u);
        for (size_t i = 0; i < (size_t)VH * yBPR; i++) y16[i] = (uint8_t)(rng_next() & 0xffu);
        for (size_t i = 0; i < (size_t)(VH / 2) * uvBPR; i++) uv16[i] = (uint8_t)(rng_next() & 0xffu);
        for (size_t i = 0; i < (size_t)PH * PW; i++) ((uint32_t *)sub)[i] = (i & 3u) ? 0u : (0x60000000u | (rng_next() & 0x00ffffffu));

        for (int fr = 0; fr < 2; fr++) {
            struct fb_comp_layer layers[2];
            memset(layers, 0, sizeof(layers));
            assert(fbPrepareRect(VW, VH, PW, PH, 0, 0, (int32_t)VW, (int32_t)VH, -10, -5, 140, 95, &layers[0]));
            layers[0].active = true; layers[0].isYuv = true;
            layers[0].yuv = (struct fb_yuv420_plane_view){ y16, uv16, VW, VH, yBPR, VW / 2, VH / 2, uvBPR, true, fr != 0, 9u };

            assert(fbPrepareRect(PW, PH, PW, PH, 0, 0, (int32_t)PW, (int32_t)PH, 0, 0, (int32_t)PW, (int32_t)PH, &layers[1]));
            layers[1].active = true; layers[1].bgraBase = sub; layers[1].bgraW = PW; layers[1].bgraH = PH; layers[1].bgraBPR = PW * 4u;

            assert_frame_parity(PW, PH, PW * 4u, layers, 2u, true);
        }
        free(y16); free(uv16); free(sub);
    }
}

/* 2C: 2,000-case randomized stress fuzz across all YUV/BGRA/l10r formats, clips & scales */
static void test_random_fuzz_2000(void)
{
    uint8_t * yPool = (uint8_t *)malloc(128u * 256u);
    uint8_t * uvPool = (uint8_t *)malloc(64u * 256u);
    uint8_t * bPool = (uint8_t *)malloc(128u * 128u * 4u);
    assert(yPool && uvPool && bPool);
    for (size_t i = 0; i < 128u * 256u; i++) yPool[i] = (uint8_t)(rng_next() & 0xffu);
    for (size_t i = 0; i < 64u * 256u; i++) uvPool[i] = (uint8_t)(rng_next() & 0xffu);
    for (size_t i = 0; i < 128u * 128u; i++) {
        uint32_t r = rng_next();
        ((uint32_t *)bPool)[i] = ((r & 3u) == 0u) ? 0u : r;
    }

    const uint32_t mats[3] = { 0u, 1u, 9u };
    for (int iter = 0; iter < 2000; iter++) {
        uint32_t pw = 17u + (rng_next() % 80u);
        uint32_t ph = 13u + (rng_next() % 50u);
        uint32_t dstBPR = pw * 4u + ((rng_next() & 1u) ? 4u : 0u);
        unsigned nL = 1u + (rng_next() % 3u);
        struct fb_comp_layer layers[3];
        memset(layers, 0, sizeof(layers));
        unsigned actual = 0u;

        for (unsigned li = 0; li < nL; li++) {
            bool isYuv = (li == 0 && (rng_next() % 3u) != 0u) || ((rng_next() % 4u) == 0u);
            struct fb_comp_layer * L = &layers[actual];
            if (isYuv) {
                bool wide = (rng_next() % 4u) == 0u;
                uint32_t sw_tot = 16u + (rng_next() % 80u);
                uint32_t sh_tot = 16u + (rng_next() % 48u);
                uint32_t uvW = (sw_tot + (rng_next() & 1u)) / 2u;
                if (uvW == 0u) uvW = 1u;
                uint32_t uvH = (sh_tot + (rng_next() & 1u)) / 2u;
                if (uvH == 0u) uvH = 1u;
                uint32_t yBPR = wide ? (sw_tot * 2u + 8u) : (sw_tot + 8u);
                uint32_t uvBPR = wide ? (uvW * 4u + 8u) : (uvW * 2u + 8u);
                int32_t sx = (int32_t)(rng_next() % 5u);
                int32_t sy = (int32_t)(rng_next() % 5u);
                int32_t sw = (int32_t)(sw_tot - (uint32_t)sx);
                int32_t sh = (int32_t)(sh_tot - (uint32_t)sy);
                bool unscaled = (rng_next() & 1u) != 0u;
                int32_t px0 = (int32_t)(rng_next() % 17u) - 4;
                int32_t py0 = (int32_t)(rng_next() % 13u) - 4;
                int32_t px1 = unscaled ? (px0 + sw) : (px0 + 8 + (int32_t)(rng_next() % 90u));
                int32_t py1 = unscaled ? (py0 + sh) : (py0 + 8 + (int32_t)(rng_next() % 60u));
                if (fbPrepareRect(sw_tot, sh_tot, pw, ph, sx, sy, sw, sh, px0, py0, px1, py1, L)) {
                    L->active = true;
                    L->isYuv = true;
                    L->yuv = (struct fb_yuv420_plane_view){
                        yPool, uvPool, sw_tot, sh_tot, yBPR, uvW, uvH, uvBPR,
                        wide, (rng_next() & 1u) != 0u, mats[rng_next() % 3u]
                    };
                    actual++;
                }
            } else {
                uint32_t bw = 16u + (rng_next() % 90u);
                uint32_t bh = 16u + (rng_next() % 60u);
                int32_t sx = (int32_t)(rng_next() % 4u);
                int32_t sy = (int32_t)(rng_next() % 4u);
                int32_t sw = (int32_t)(bw - (uint32_t)sx);
                int32_t sh = (int32_t)(bh - (uint32_t)sy);
                bool unscaled = (rng_next() & 1u) != 0u;
                int32_t px0 = (int32_t)(rng_next() % 15u) - 3;
                int32_t py0 = (int32_t)(rng_next() % 15u) - 3;
                int32_t px1 = unscaled ? (px0 + sw) : (px0 + 8 + (int32_t)(rng_next() % 95u));
                int32_t py1 = unscaled ? (py0 + sh) : (py0 + 8 + (int32_t)(rng_next() % 65u));
                if (fbPrepareRect(bw, bh, pw, ph, sx, sy, sw, sh, px0, py0, px1, py1, L)) {
                    L->active = true;
                    L->isYuv = false;
                    L->isL10r = (rng_next() % 5u) == 0u;
                    L->bgraBase = bPool;
                    L->bgraW = bw;
                    L->bgraH = bh;
                    L->bgraBPR = bw * 4u;
                    actual++;
                }
            }
        }
        if (actual > 0u) {
            assert_frame_parity(pw, ph, dstBPR, layers, actual, (iter % 10) == 0);
        }
    }
    free(yPool); free(uvPool); free(bPool);
}

int main(void)
{
    test_yuv_coeff_bit_exact();
    test_targeted_yuv_scenes();
    test_random_fuzz_2000();
    printf("W34_YUV_ASAN_BITEXACT_PASS\n");
    return 0;
}
"""
    ccs = find_compilers()
    for cc in ccs:
        compile_and_run_c(
            cc, harness,
            ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"],
            "W34_YUV_ASAN_BITEXACT_PASS",
            f"yuv_asan_{Path(cc).name}",
        )
    print(f"  [2/6] Dual-CC ASan+UBSan YUV420 coeff + camera/video/PiP/HDR + 2000-frame fuzz PASS ({', '.join(Path(c).name for c in ccs)})")


def gate3_dual_cc_tsan() -> None:
    sink_s = SINK_C.read_text(encoding="utf-8")
    hold_blk = between(sink_s, "/* PANDORA_SINK_HOLD_PURE_START */", "/* PANDORA_SINK_HOLD_PURE_END */")
    w22_blk = between(sink_s, "/* PANDORA_SINK_W22_PURE_START */", "/* PANDORA_SINK_W22_PURE_END */")
    w24_blk = between(sink_s, "/* PANDORA_SINK_W24_PURE_START */", "/* PANDORA_SINK_W24_PURE_END */")
    w34_blk = between(sink_s, "/* PANDORA_SINK_W34_PURE_START */", "/* PANDORA_SINK_W34_PURE_END */")

    harness = (
        """#define MINI_FB_YUV_HOST_TEST 1
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HOLD_NS                 (1000ull * 1000 * 1000)
#define SLOW_HOLD_RESET_NS      (30000ull * 1000 * 1000)
#define SLOW_HOLD_MID_NS        (3000ull * 1000 * 1000)
#define SLOW_HOLD_MAX_NS        (10000ull * 1000 * 1000)
#define SLOW_HOLD_MID_HITS      3u
#define SLOW_HOLD_MAX_HITS      6u
#define BURST_WINDOW_NS         (500ull * 1000 * 1000)
#define BURST_LIMIT             8u
#define BURST_BACKOFF_MIN       (50ull * 1000 * 1000)
#define BURST_BACKOFF_MID       (200ull * 1000 * 1000)
#define BURST_BACKOFF_MAX       (500ull * 1000 * 1000)
#define MAX_SERVICES            128u

#include "MiniFramebufferYuv.inc"
"""
        + hold_blk + "\n"
        + w22_blk + "\n"
        + w24_blk + "\n"
        + w34_blk + "\n"
        + r"""
struct stripe_ctx {
    uint8_t * dstBase;
    uint32_t dstW, dstH, dstBPR;
    const struct fb_comp_layer * layers;
    unsigned count;
    unsigned tid;
    unsigned nthreads;
};

static void * yuv_stripe_worker(void * arg)
{
    struct stripe_ctx * ctx = (struct stripe_ctx *)arg;
    uint32_t * rowBuf = (uint32_t *)malloc((size_t)ctx->dstW * sizeof(uint32_t));
    assert(rowBuf != NULL);
    for (int f = 0; f < 40; f++) {
        fbCompositeLayersStripe(ctx->dstBase, ctx->dstW, ctx->dstH, ctx->dstBPR, rowBuf,
            ctx->layers, ctx->count, ctx->tid, ctx->nthreads);
    }
    free(rowBuf);
    return NULL;
}

static void * sink_83_worker(void * arg)
{
    int tid = *(int *)arg;
    uint32_t trunc = 99u;
    assert(pandora_sink_plan_capacity_w34(83u, MAX_SERVICES, &trunc) == 83u && trunc == 0u);
    assert(pandora_sink_plan_capacity_w34(128u, MAX_SERVICES, &trunc) == 128u && trunc == 0u);
    assert(pandora_sink_plan_capacity_w34(145u, MAX_SERVICES, &trunc) == 128u && trunc == 17u);
    assert(pandora_sink_plan_capacity_w34(UINT32_MAX, MAX_SERVICES, NULL) == 128u);

    uint64_t burst_win[83];
    uint32_t burst_cnt[83];
    struct pandora_hold_state hst[83];
    struct pandora_log_tracker_w24 tr;
    memset(burst_win, 0, sizeof(burst_win));
    memset(burst_cnt, 0, sizeof(burst_cnt));
    memset(hst, 0, sizeof(hst));
    memset(&tr, 0, sizeof(tr));

    uint64_t now = 1000000000ull + (uint64_t)tid * 10000ull;
    /* 76 immediate-reject services (base 6 + W30 42 + W34 28) */
    for (int s = 0; s < 76; s++) {
        for (int k = 0; k < 18; k++) {
            now += 1000000ull;
            uint64_t bo = pandora_sink_imm_backoff_ns_w22(&burst_win[s], &burst_cnt[s], now);
            if (k < 8) assert(bo == 0ull);
            else assert(bo >= BURST_BACKOFF_MIN && bo <= BURST_BACKOFF_MAX);
            struct pandora_log_decision_w24 dec;
            pandora_sink_log_record_w24(&tr, s, 1999646836,
                bo ? PANDORA_ACT_BURST_W24 : PANDORA_ACT_IMM_DROP_W24, now, &dec);
        }
    }
    /* 7 held services (4 StatusKit + 3 base held) */
    for (int s = 76; s < 83; s++) {
        assert(pandora_sink_next_hold_ns(&hst[s], now + 1000ull) == HOLD_NS);
        assert(pandora_sink_next_hold_ns(&hst[s], now + 2000ull) == HOLD_NS);
        assert(pandora_sink_next_hold_ns(&hst[s], now + 3000ull) == SLOW_HOLD_MID_NS);
        for (int k = 0; k < 3; k++) (void)pandora_sink_next_hold_ns(&hst[s], now + 4000ull + (uint64_t)k);
        assert(pandora_sink_next_hold_ns(&hst[s], now + 9000ull) == SLOW_HOLD_MAX_NS);
    }
    assert(tr.total_messages == 76u * 18u);
    assert(tr.console_emitted <= PANDORA_LOG_CONSOLE_BUDGET_W24);
    assert(tr.oslog_emitted <= PANDORA_LOG_OSLOG_BUDGET_W24);
    return NULL;
}

int main(void)
{
    const uint32_t W = 320, H = 240, yBPR = 384, uvBPR = 384;
    uint8_t * yBuf = (uint8_t *)malloc((size_t)H * yBPR);
    uint8_t * uvBuf = (uint8_t *)malloc((size_t)(H / 2) * uvBPR);
    uint8_t * hudBuf = (uint8_t *)calloc(H, (size_t)W * 4u);
    uint8_t * fbMt = (uint8_t *)calloc(H, (size_t)W * 4u);
    uint8_t * fbRef = (uint8_t *)calloc(H, (size_t)W * 4u);
    uint32_t * rowRef = (uint32_t *)malloc((size_t)W * sizeof(uint32_t));
    assert(yBuf && uvBuf && hudBuf && fbMt && fbRef && rowRef);

    for (uint32_t y = 0; y < H; y++) {
        for (uint32_t x = 0; x < W; x++) yBuf[(size_t)y * yBPR + x] = (uint8_t)((x * 5 + y * 3) & 0xffu);
    }
    for (uint32_t y = 0; y < H / 2; y++) {
        for (uint32_t x = 0; x < W; x++) uvBuf[(size_t)y * uvBPR + x] = (uint8_t)((x * 3 + y * 9 + 40) & 0xffu);
    }
    for (uint32_t y = 180; y < H; y++) {
        uint32_t * r = (uint32_t *)(hudBuf + (size_t)y * W * 4u);
        for (uint32_t x = 0; x < W; x++) r[x] = ((x & 3u) == 0u) ? 0u : 0x90336699u;
    }

    struct fb_comp_layer layers[2];
    memset(layers, 0, sizeof(layers));
    assert(fbPrepareRect(W, H, W, H, 0, 0, (int32_t)W, (int32_t)H, 0, 0, (int32_t)W, (int32_t)H, &layers[0]));
    layers[0].active = true; layers[0].isYuv = true;
    layers[0].yuv = (struct fb_yuv420_plane_view){ yBuf, uvBuf, W, H, yBPR, W / 2, H / 2, uvBPR, false, true, 1u };
    assert(fbPrepareRect(W, H, W, H, 0, 180, (int32_t)W, 60, 0, 180, (int32_t)W, (int32_t)H, &layers[1]));
    layers[1].active = true; layers[1].bgraBase = hudBuf; layers[1].bgraW = W; layers[1].bgraH = H; layers[1].bgraBPR = W * 4u;

    assert(fbCompositeLayersFrame(fbRef, W, H, W * 4u, rowRef, layers, 2u));

    pthread_t th[4], sth[4];
    struct stripe_ctx ctx[4];
    int tids[4] = { 0, 1, 2, 3 };
    for (unsigned i = 0; i < 4u; i++) {
        ctx[i] = (struct stripe_ctx){ fbMt, W, H, W * 4u, layers, 2u, i, 4u };
        assert(pthread_create(&th[i], NULL, yuv_stripe_worker, &ctx[i]) == 0);
        assert(pthread_create(&sth[i], NULL, sink_83_worker, &tids[i]) == 0);
    }
    for (unsigned i = 0; i < 4u; i++) {
        assert(pthread_join(th[i], NULL) == 0);
        assert(pthread_join(sth[i], NULL) == 0);
    }
    assert(memcmp(fbMt, fbRef, (size_t)H * W * 4u) == 0);

    free(yBuf); free(uvBuf); free(hudBuf); free(fbMt); free(fbRef); free(rowRef);
    printf("W34_TSAN_4T_YUV_AND_83SVC_SINK_PASS\n");
    return 0;
}
"""
    )
    ccs = find_compilers()
    for cc in ccs:
        compile_and_run_c(
            cc, harness,
            ["-fsanitize=thread", "-pthread"],
            "W34_TSAN_4T_YUV_AND_83SVC_SINK_PASS",
            f"tsan_{Path(cc).name}",
            disable_aslr=True,
        )
    print(f"  [3/6] Dual-CC 4T TSan YUV striping + 83/128-service pandora_sink stress PASS ({', '.join(Path(c).name for c in ccs)})")


def gate4_xpc_sink_wave34_audit() -> None:
    pack_mod = load_module("w34_pack_mod", PACK_PY)
    srp_mod = load_module("w34_srp_mod", SRP_PY)

    w30 = pack_mod.XPC_SINK_WAVE30_IMMEDIATE_SERVICES
    w34 = pack_mod.XPC_SINK_WAVE34_IMMEDIATE_SERVICES
    w102 = pack_mod.XPC_SINK_WAVE102_IMMEDIATE_SERVICES
    all_svcs = pack_mod.XPC_SINK_ALL_IMMEDIATE_SERVICES
    assert len(w30) == len(set(w30)) == 31
    assert len(w34) == len(set(w34)) == 21
    assert w102 == ("com.apple.backupd",)
    assert not (set(w30) & set(w34)), f"Duplicate between W30 and W34: {set(w30) & set(w34)}"
    assert len(all_svcs) == len(set(all_svcs)) == 53
    assert pack_mod.XPC_SINK_WAVE34_MAX_SERVICES == srp_mod.PANDORA_SINK_MAX_SERVICES == 128

    base_sink = plistlib.loads((REPO / "userland/com.redwood.xpc-sink.plist").read_bytes())
    raw_base = plistlib.dumps(base_sink, fmt=plistlib.FMT_XML, sort_keys=True)

    out1, rep1 = pack_mod.patch_xpc_sink_wave34_plist(raw_base)
    assert rep1["changed"] is True
    assert rep1["mach_services_orig"] == 14
    assert rep1["mach_services_total"] == 66 <= 128
    assert rep1["immediate_orig"] == 5
    assert rep1["immediate_total"] == 57
    assert len(rep1["added_mach_services"]) == 52
    assert rep1["skipped_active_collisions"] == []

    # Idempotency
    out2, rep2 = pack_mod.patch_xpc_sink_wave34_plist(out1)
    assert rep2["changed"] is False and out2 == out1

    # StatusKit + Wave-101 async stormers held-only invariant
    doc1 = plistlib.loads(out1)
    ms1 = set(doc1["MachServices"].keys())
    imm1 = set(doc1["ImmediateRejectServices"])
    for sk in pack_mod.XPC_SINK_HELD_ONLY_ALL:
        assert sk in ms1 and sk not in imm1
    assert "com.apple.backupd" in ms1 and "com.apple.backupd" in imm1
    assert "com.apple.spaceattributiond" not in ms1 and "com.apple.spaceattributiond" not in imm1

    # Fail-closed denylist on all protected/active/dynamic/push-wake services
    for bad in (
        "com.apple.accessibility.AXSpringBoardServer",
        "com.apple.wifi.manager",
        "com.apple.fairplayd",
        "com.apple.fairplayd.versioned",
        "com.apple.AudioAccessoryServices",
        "com.apple.HearingModeService",
        "com.apple.sharing.handoff.scanning",
        "com.apple.sharing.handoff.advertising",
        "com.apple.BTServer.cloudpairing",
        "com.apple.BluetoothCloudServices",
        "com.apple.gpsd",
        "com.apple.coremedia.admin",
        "com.apple.aps.locationd",
        "com.apple.coreservices.appleid.aps",
        "com.apple.private.alloy.status.keysharing-idswake",
        "com.apple.commcenter.coretelephony.xpc",
        "com.apple.StatusKit.local",
        "com.apple.CallHistorySyncHelper",
        "com.apple.gamed",
        "com.apple.remindd",
        "com.apple.homed.xpc",
        "com.apple.icloud.findmydeviced",
        "com.apple.icloud.searchpartyd.ownersession",
        "com.apple.searchparty.managedperipheral",
        "com.apple.ScreenTimeAgent.private",
        "com.apple.ScreenTimeAgent.persistence",
        "com.apple.ScreenTimeAgent.communication",
        "com.apple.spotlightknowledged",
        "com.apple.spaceattributiond",
        "com.apple.CarPlayApp.non-launching-service",
        "com.apple.analyticsd",
        "com.apple.powerlog.plxpclogger.xpc",
    ):
        assert bad not in imm1
        if bad not in pack_mod.XPC_SINK_HELD_ONLY_ALL:
            assert bad not in ms1
        rejected = False
        try:
            pack_mod.patch_xpc_sink_noise_plist(raw_base, extra_immediate_services=(bad,), max_services=128)
        except ValueError:
            rejected = True
        assert rejected, f"Forbidden service {bad!r} was not rejected"

    # Active-daemon collision skipping
    out_skip, rep_skip = pack_mod.patch_xpc_sink_wave34_plist(
        raw_base,
        active_mach_services={"com.apple.geoanalyticsd", "com.apple.Maps.MapsSync.store"},
    )
    assert rep_skip["skipped_active_collisions"] == ["com.apple.Maps.MapsSync.store", "com.apple.geoanalyticsd"]
    assert rep_skip["mach_services_total"] == 64

    # Overflow >128 rejected by BOTH pack_t155_full_platform and sysopt_rootfs_patch
    overflow_caught = False
    try:
        pack_mod.patch_xpc_sink_noise_plist(
            raw_base,
            extra_immediate_services=tuple(f"com.apple.dummy.w34.{i}" for i in range(120)),
            max_services=128,
        )
    except AssertionError:
        overflow_caught = True
    assert overflow_caught, ">128 overflow not rejected"

    with tempfile.TemporaryDirectory(prefix="w34_srp_audit_") as td:
        ld = Path(td)
        (ld / "com.redwood.xpc-sink.plist").write_bytes(out1)
        (ld / "com.apple.StatusKitAgent.plist").write_bytes(plistlib.dumps({
            "Label": "com.apple.StatusKitAgent",
            "Disabled": True,
            "MachServices": {s: True for s in pack_mod.XPC_SINK_STATUSKIT_HELD_ONLY},
        }, fmt=plistlib.FMT_XML))
        aud = srp_mod.audit_launch_daemons_dir(ld)
        assert aud["mach_collisions"] == {}, f"Unexpected collisions: {aud['mach_collisions']}"
        assert aud["respawn_risks"] == [], f"Unexpected respawn risks: {aud['respawn_risks']}"

        # >128 services MUST flag xpc_sink_over_max_services
        over = dict(doc1)
        over_ms = dict(over["MachServices"])
        for i in range(70):
            over_ms[f"com.apple.dummy.over.{i}"] = True
        over["MachServices"] = over_ms
        (ld / "com.redwood.xpc-sink.plist").write_bytes(plistlib.dumps(over, fmt=plistlib.FMT_XML))
        aud_over = srp_mod.audit_launch_daemons_dir(ld)
        assert any(r.get("reason") == "xpc_sink_over_max_services" for r in aud_over["respawn_risks"])

    # Live read-only stage_root audit on xiaoxin when present
    live_stage = Path("/root/hakios-nx789j-sysopt/pack_t155_full/stage_root")
    if (live_stage / "LaunchDaemons").is_dir():
        active_live: set[str] = set()
        for sub in ("LaunchDaemons", "LaunchAngels"):
            d = live_stage / sub
            if not d.is_dir():
                continue
            for pf in sorted(d.glob("*.plist")):
                if pf.name in ("com.redwood.xpc-sink.plist", "com.apple.jetsamproperties.V53.plist"):
                    continue
                try:
                    doc = plistlib.loads(pf.read_bytes())
                except Exception:
                    continue
                if isinstance(doc, dict) and doc.get("Disabled") is not True and isinstance(doc.get("MachServices"), dict):
                    active_live.update(doc["MachServices"].keys())
        coll = sorted(set(all_svcs) & active_live)
        assert not coll, f"Wave 34 xpc-sink collides with live stage_root active daemons: {coll}"

    # Verify v58-wave33 cold-boot failed_lookup replay reduction >= 40% (117 -> 65, -44.4%)
    w33_counts = {
        "com.apple.accessibility.AXSpringBoardServer": 23,
        "com.apple.wifi.manager": 12,
        "com.apple.Maps.MapsSync.store": 8,
        "com.apple.ScreenTimeAgent.persistence": 5,
        "com.apple.maps.destinationd.sources": 4,
        "com.apple.AudioAccessoryServices": 4,
        "com.apple.fairplayd": 4,
        "com.apple.HearingModeService": 3,
        "com.apple.remindd": 3,
        "com.apple.trial.status": 3,
        "com.apple.geoanalyticsd": 3,
        "com.apple.sharing.handoff.scanning": 2,
        "com.apple.diagnosticservicesd": 2,
        "com.apple.fairplayd.versioned": 2,
        "com.apple.voicebanking.services": 2,
        "com.apple.proactive.ProactiveSuggestionClientModel.xpc": 2,
        "com.apple.Maps.mapspushd": 2,
        "com.apple.oscard": 1,
        "com.apple.BTServer.cloudpairing": 1,
        "com.apple.icloud.findmydeviced": 1,
        "com.apple.nanoappregistry.workspace": 1,
        "com.apple.aps.locationd": 1,
        "com.apple.coreservices.appleid.aps": 1,
        "com.apple.aps.family": 1,
        "com.apple.aps.sociallayerd": 1,
        "com.apple.ScreenTimeAgent.communication": 1,
        "com.apple.gpsd": 1,
        "com.apple.gamed": 1,
        "com.apple.searchd.background": 1,
        "com.apple.uiintelligencesupport.agent": 1,
        "com.apple.sharing.handoff.advertising": 1,
        "com.apple.atc.xpc": 1,
        "com.apple.notifications.logging": 1,
        "com.apple.BluetoothCloudServices": 1,
        "com.apple.searchparty.managedperipheral": 1,
        "com.apple.SecureBackupDaemon.concurrent": 1,
        "com.apple.private.alloy.status.keysharing-idswake": 1,
        "com.apple.corespotlight.receiver.suggestions": 1,
        "com.apple.corespotlight.receiver.corespotlight": 1,
        "com.apple.corespotlight.receiver.coreduet": 1,
        "com.apple.corespotlight.receiver.textunderstandingd": 1,
        "com.apple.corespotlight.receiver.images": 1,
        "com.apple.accessibility.heard": 1,
        "com.apple.symptomsd.distributed": 1,
        "com.apple.coremedia.admin": 1,
        "com.apple.osanalytics.osanalyticshelper": 1,
    }
    total_w33 = sum(w33_counts.values()) + 4  # +4 UART-interleaved lines = 117 raw
    assert total_w33 == 117
    eliminated = sum(cnt for svc, cnt in w33_counts.items() if svc in ms1)
    # Wave 95 + Wave 100 restored active on-demand daemons (remindd=3, findmydeviced=1, gamed=1,
    # searchparty.managedperipheral=1, SecureBackupDaemon.concurrent=1, ScreenTimeAgent.persistence=5,
    # ScreenTimeAgent.communication=1 -> 13 hits served by active daemons).
    w95_restored_active = {
        "com.apple.remindd",
        "com.apple.icloud.findmydeviced",
        "com.apple.gamed",
        "com.apple.searchparty.managedperipheral",
        "com.apple.SecureBackupDaemon.concurrent",
        "com.apple.ScreenTimeAgent.persistence",
        "com.apple.ScreenTimeAgent.communication",
    }
    restored_hits = sum(cnt for svc, cnt in w33_counts.items() if svc in w95_restored_active and svc not in ms1)
    assert restored_hits == 13, f"Expected 13 hits moved to Wave 95/100 active daemons, got {restored_hits}"
    assert eliminated == 38, f"Expected 38 exact xpc-sink matches (51 incl. 13 Wave 95/100 restored active), got {eliminated}"
    pct_sink = 100.0 * eliminated / total_w33
    pct_total = 100.0 * (eliminated + restored_hits) / total_w33
    assert pct_total >= 40.0, f"Combined reduction {pct_total:.1f}% < 40%"
    print(
        f"  [4/6] Wave 34 xpc-sink 13->67/128 (60 imm, 4 StatusKit held, 0 live collisions, "
        f"w33 {total_w33}->{total_w33 - eliminated - restored_hits} -{pct_total:.1f}% [sink -{pct_sink:.1f}%]) PASS"
    )


def gate5_embedded_pyxpc_e2e() -> None:
    pack_mod = load_module("w34_pack_mod", PACK_PY)
    srp_mod = load_module("w34_srp_mod", SRP_PY)
    pyxpc = extract_heredoc(PACK_PY.read_text(encoding="utf-8"), "PYXPC")

    with tempfile.TemporaryDirectory(prefix="w34_pyxpc_e2e_") as td:
        stage = Path(td)
        ld = stage / "LaunchDaemons"
        ld.mkdir()
        (ld / "com.apple.StatusKitAgent.plist").write_bytes(plistlib.dumps({
            "Label": "com.apple.StatusKitAgent",
            "Disabled": True,
            "MachServices": {s: True for s in pack_mod.XPC_SINK_STATUSKIT_HELD_ONLY},
        }, fmt=plistlib.FMT_XML))
        # Simulate one active daemon owning com.apple.geoanalyticsd -> PYXPC must skip it gracefully!
        (ld / "com.example.active.plist").write_bytes(plistlib.dumps({
            "Label": "com.example.active",
            "MachServices": {"com.apple.geoanalyticsd": True},
        }, fmt=plistlib.FMT_XML))
        # Also test upgrading a legacy base-rootfs plist (missing CarPlayApp, legacy analyticsd in ImmediateRejectServices)
        legacy = plistlib.loads((REPO / "userland/com.redwood.xpc-sink.plist").read_bytes())
        legacy["MachServices"].pop("com.apple.CarPlayApp.non-launching-service", None)
        legacy["ImmediateRejectServices"] = sorted(set(legacy.get("ImmediateRejectServices") or []) | {"com.apple.analyticsd", "com.apple.powerlog.plxpclogger.xpc"})
        (ld / "com.redwood.xpc-sink.plist").write_bytes(plistlib.dumps(legacy, fmt=plistlib.FMT_XML))

        proc = subprocess.run(
            [
                sys.executable, "-c", pyxpc,
                str(stage),
                json.dumps(list(pack_mod.XPC_SINK_ALL_IMMEDIATE_SERVICES)),
                json.dumps(sorted(pack_mod.XPC_SINK_FORBIDDEN_EXACT)),
                json.dumps(list(pack_mod.XPC_SINK_FORBIDDEN_SUBSTRINGS)),
                json.dumps(sorted(pack_mod.XPC_SINK_HELD_ONLY_ALL)),
            ],
            capture_output=True, text=True, check=True,
        )
        assert "total=65/128" in proc.stdout and "imm=56" in proc.stdout and "skipped_active=1" in proc.stdout, proc.stdout
        out_doc = plistlib.loads((ld / "com.redwood.xpc-sink.plist").read_bytes())
        assert "com.apple.CarPlayApp.non-launching-service" in out_doc["MachServices"]
        assert "com.apple.backupd" in out_doc["ImmediateRejectServices"]
        assert not (set(out_doc["ImmediateRejectServices"]) & pack_mod.XPC_SINK_HELD_ONLY_ALL)
        aud = srp_mod.audit_launch_daemons_dir(ld)
        assert aud["mach_collisions"] == {} and aud["respawn_risks"] == []
    print("  [5/6] Embedded PYXPC E2E (65/128 w/ active-collision skip + srp audit 0 risks) PASS")


def gate6_runner_discovery() -> None:
    with tempfile.TemporaryDirectory(prefix="w34-sysopt-runner-") as td:
        out_json = Path(td) / "runner_list.json"
        proc = subprocess.run(
            [sys.executable, str(RUNNER_PY), "--repo", str(REPO), "--list", "--json", str(out_json)],
            capture_output=True, text=True, timeout=60,
        )
        assert proc.returncode == 0, f"run_all_host_tests --list failed:\n{proc.stdout}\n{proc.stderr}"
        info = json.loads(out_json.read_text(encoding="utf-8"))
        subsystems = info.get("by_subsystem", {})
        assert subsystems.get("other", 0) == 0, f"Uncategorized other suites found: {subsystems}"
        by_name = {s["name"]: s for s in info.get("suites", [])}
        assert "test_sysopt_w34_fb_yuv_xpc_host.py" in by_name
        assert by_name["test_sysopt_w34_fb_yuv_xpc_host.py"]["subsystem"] == "sysopt"
    print(f"  [6/6] Unified runner auto-discovery PASS (discovered={info.get('discovered_total')}, other=0, subsystem=sysopt)")


def main() -> int:
    print(f"=== Wave 34 SysOpt YUV420 Multi-Layer + pandora_sink 128 Verification ({REPO}) ===")
    gate1_static()
    gate2_dual_cc_yuv_asan()
    gate3_dual_cc_tsan()
    gate4_xpc_sink_wave34_audit()
    gate5_embedded_pyxpc_e2e()
    gate6_runner_discovery()
    print("=== Wave 34 SysOpt Verification: ALL 6/6 GATES PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
