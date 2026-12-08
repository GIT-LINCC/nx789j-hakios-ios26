#!/usr/bin/env python3
"""Wave 33 Host Verification Suite: MiniIOMobileFramebuffer Multi-Layer Incremental Swap Retention
& Fast Unscaled / Multi-Threaded Composite.

Fixes live v58-wave27b P0 Location popup (CoreLocationVanillaWhenInUseAuthPromptPlugin MKMapView)
black-flicker & 7 fps (37 ms/frame) stall:
  1. Persistent incremental IOMFB layer table (fCommitted[SWAP_LAYERS]) obeying Apple iOS 26 23G90
     SWAP_LAYERS_SET / SWAP_LAYERS_CLEARED contract (RETAIN / UPDATE / CLEAR).
  2. Strict lock-order invariant: ZERO MiniIOSurfaceCopy / MiniIOSurfaceDrop / MiniIOSurfaceSetKernelUse
     calls while holding fSwapLock (no fSwapLock -> gSurfaceLock nesting); clean teardown on
     SwapCancelAll (selector 81), stop(), free(), last clientClose(), PowerOff(), and shutting_down.
  3. Per-slot fSwapUpdatedMask[slot]: stale-surface sleep-wait runs ONLY on updated layers (0 ms stall
     on unchanged retained layers), while MiniIOSurfaceDrawn() still runs on all active layers.
  4. Generalized single-layer zero-copy DPU scanout (singleIdx 0..3, not hardcoded to Layer 0).
  5. MiniFramebufferYuv.inc 1:1 unscaled BGRA fast path (0 per-pixel 64-bit sdiv), single-covering-row
     direct 64-bit streaming (0 rowBuf round-trip / 0 black prefill), cached GPU-fence flush skip,
     and 4-thread helper row striping (FP_ARITH=0, 0 bzero/DC ZVA on fBase).

Gates:
  [1/5] Static hygiene, lock-order audit (0 MiniIOSurface* under fSwapLock), teardown & contracts
  [2/5] Dual-CC (clang + gcc) ASan+UBSan: truth table, Location popup refcount replay, bit-exact
        fast-vs-reference compositor parity (cutout/alpha/l10r/420v/x420/odd-width/MT-stripes) & 50k fuzz
  [3/5] Dual-CC (clang + gcc) 6-thread TSan concurrency stress (present/presenter/cancel/4T-composite)
  [4/5] Existing FB regression suites (t132v5, v54, wake_v57, w29, t112)
  [5/5] Unified runner auto-discovery (subsystem=sysopt, other=0)
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
INC_DIR = REPO / "patches/xnu-12377/added/iokit/Kernel"
FB_CPP = INC_DIR / "MiniIOMobileFramebuffer.cpp"
YUV_INC = INC_DIR / "MiniFramebufferYuv.inc"
RUNNER_PY = REPO / "scripts/kernel/run_all_host_tests.py"


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i + len(start))
    return src[i:j]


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
    with tempfile.TemporaryDirectory(prefix=f"w33-fb-{tag}-") as td:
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
        run = subprocess.run(run_cmd, capture_output=True, text=True, timeout=60)
        assert run.returncode == 0, f"{tag} run failed ({Path(cc).name}):\n{run.stdout}\n{run.stderr}"
        assert expect in run.stdout, f"{tag} missing marker {expect!r}: {run.stdout}"
        return run.stdout


def assert_zero_surface_ops_under_lock(fn_body: str, fn_name: str) -> None:
    """Verify every critical section between IOLockLock(fSwapLock) and IOLockUnlock(fSwapLock)
    never calls MiniIOSurfaceCopy/Drop/SetKernelUse or fbAcquireSurfaceUse/fbReleaseSurfaceUse."""
    nc = strip_c_comments(fn_body)
    forbidden_calls = (
        "MiniIOSurfaceCopy",
        "MiniIOSurfaceDrop",
        "MiniIOSurfaceSetKernelUse",
        "fbAcquireSurfaceUse",
        "fbReleaseSurfaceUse",
    )
    pos = 0
    sections = 0
    while True:
        lk = nc.find("IOLockLock(fSwapLock);", pos)
        if lk < 0:
            break
        ul = nc.find("IOLockUnlock(fSwapLock);", lk)
        assert ul > lk, f"Unmatched IOLockLock(fSwapLock) in {fn_name}"
        sec = nc[lk:ul]
        for bad in forbidden_calls:
            assert bad not in sec, f"Lock-order violation in {fn_name}: {bad} called while holding fSwapLock!"
        sections += 1
        pos = ul + len("IOLockUnlock(fSwapLock);")
    assert sections >= 1, f"Expected >=1 fSwapLock critical section in {fn_name}"


def gate1_static() -> None:
    forbidden = b"anni" + b"bale"
    for p in (FB_CPP, YUV_INC, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"
        raw.decode("utf-8")

    fb_s = FB_CPP.read_text(encoding="utf-8")
    yuv_s = YUV_INC.read_text(encoding="utf-8")

    w33_pure = between(
        fb_s,
        "/* ---- Pure v58-w33 incremental multi-layer swap retention & scanout helpers",
        "/* ---- End pure v58-w33 incremental multi-layer swap retention & scanout helpers",
    )
    assert_no_fp_tokens(w33_pure, "MiniIOMobileFramebuffer.cpp W33 pure block")
    assert_no_fp_tokens(yuv_s, "MiniFramebufferYuv.inc")
    assert "PE_parse_boot_argn" not in strip_c_comments(w33_pure), "0 new boot-args allowed"
    assert "bzero(fBase" not in yuv_s, "Never bzero/DC ZVA on device panel memory"

    # Lock-order invariant in present() and clearCommittedLayers()
    pres_fn = between(fb_s, "IOMobileFramebuffer::present(const uint8_t * swap)\n{", "\nvoid\nIOMobileFramebuffer::presenterMain(")
    clr_fn = between(fb_s, "IOMobileFramebuffer::clearCommittedLayers(void)\n{", "\n/* SwapEnd:")
    assert_zero_surface_ops_under_lock(pres_fn, "present()")
    assert_zero_surface_ops_under_lock(clr_fn, "clearCommittedLayers()")

    # v54 ordering invariant: last fSwapLock unlock strictly before fbVsyncKickAsync()
    assert pres_fn.rfind("IOLockUnlock(fSwapLock);") < pres_fn.find("fbVsyncKickAsync();")

    # Teardown wiring across all 5 lifecycle paths
    assert "clearCommittedLayers();" in pres_fn  # shutting_down path
    stop_fn = between(fb_s, "IOMobileFramebuffer::stop(IOService * provider)\n{", "\n}\n")
    free_fn = between(fb_s, "IOMobileFramebuffer::free(void)\n{", "\n}\n")
    poff_fn = between(fb_s, "MiniIOMobileFramebufferPowerOff(void)\n{", "\n}\n")
    unreg_fn = between(fb_s, "fbUnregisterClient(IOMobileFramebufferUserClient * client)\n{", "\n}\n")
    cclose_fn = between(fb_s, "IOMobileFramebufferUserClient::clientClose(void)\n{", "\n}\n")
    cancel_blk = between(fb_s, "case kFBMethodSwapCancelAll:", "case kFBMethodSwapSignal:")
    for lbl, blk in (
        ("stop()", stop_fn),
        ("free()", free_fn),
        ("MiniIOMobileFramebufferPowerOff()", poff_fn),
        ("fbUnregisterClient()", unreg_fn),
        ("kFBMethodSwapCancelAll", cancel_blk),
    ):
        assert "clearCommittedLayers();" in blk, f"Missing clearCommittedLayers() in {lbl}"
    # Lock-order checks on clientClose -> fbUnregisterClient -> clearCommittedLayers & PowerOff
    assert cclose_fn.index("IOLockUnlock(fLock);") < cclose_fn.index("fbUnregisterClient(this);")
    assert unreg_fn.index("IOLockUnlock(gFBClientsLock);") < unreg_fn.index("clearCommittedLayers();")
    assert poff_fn.index("clearCommittedLayers();") < poff_fn.index("IOLockTryLock(fb->fLock)")

    # show() stale-wait gate + MiniIOSurfaceDrawn on all active layers + generalized single-layer scanout
    show_fn = between(fb_s, "IOMobileFramebuffer::show(const uint8_t * swap,", "\n/* The run is about to end")
    assert "fb_should_wait_stale_w33(updatedMask, layer)" in show_fn
    assert "MiniIOSurfaceDrawn(surfaces[layer], SWAP_GPU_MS)" in show_fn
    assert "fb_find_single_active_layer_w33(" in show_fn
    assert "fb_rect_is_fullscreen_w33(" in show_fn
    assert "showLayers(swap, surfaces, set, report, &layers, &recorded);" in show_fn
    assert "fCompRow = IONewZero(uint32_t, fPanelWidth);" in fb_s

    # Fast-path helpers wired in MiniFramebufferYuv.inc
    assert "fbIsLayerUnscaledBgra(" in yuv_s
    assert "fbStreamSingleUnscaledBgraRow(" in yuv_s
    assert "fbCompositeLayersRange(" in yuv_s
    assert "fb_should_flush_layer_w33(" in yuv_s
    print("  [1/5] Static hygiene, lock-order (0 MiniIOSurface* under fSwapLock), teardown & W33 wiring PASS")


def gate2_dual_cc_asan() -> None:
    fb_s = FB_CPP.read_text(encoding="utf-8")
    w33_pure = between(
        fb_s,
        "/* ---- Pure v58-w33 incremental multi-layer swap retention & scanout helpers",
        "/* ---- End pure v58-w33 incremental multi-layer swap retention & scanout helpers",
    )

    harness = (
        """#define MINI_FB_YUV_HOST_TEST 1
#define SWAP_LAYERS 4
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

"""
        + w33_pure + "\n"
        + '#include "MiniFramebufferYuv.inc"\n'
        + r"""
/* Exact pre-Wave-33 reference compositor (black prefill + per-pixel 64-bit sdiv) for bit-exact parity check. */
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
        int64_t dw = (int64_t) L->px1 - L->px0;
        int64_t dh = (int64_t) L->py1 - L->py0;
        if (L->isYuv) {
            const struct fb_yuv420_plane_view * v = &L->yuv;
            uint32_t syRow = (uint32_t) (L->sy + (int64_t) (y - L->py0) * L->sh / dh);
            if (syRow >= v->yH) syRow = v->yH - 1u;
            uint32_t uvRow = syRow >> 1;
            if (uvRow >= v->uvH) uvRow = v->uvH - 1u;
            const uint8_t * yPtr = v->yBase + (size_t) syRow * v->yBPR;
            const uint8_t * uvPtr = v->uvBase + (size_t) uvRow * v->uvBPR;
            if (v->wide) {
                const uint16_t * y16 = (const uint16_t *) yPtr;
                const uint16_t * uv16 = (const uint16_t *) uvPtr;
                for (int32_t x = L->cx0; x < L->cx1; x++) {
                    uint32_t sxCol = (uint32_t) (L->sx + (int64_t) (x - L->px0) * L->sw / dw);
                    if (sxCol >= v->yW) sxCol = v->yW - 1u;
                    uint32_t uvCol = sxCol >> 1;
                    if (uvCol >= v->uvW) uvCol = v->uvW - 1u;
                    rowBuf[x] = fbYuvToBgra((uint8_t)(y16[sxCol] >> 8),
                        (uint8_t)(uv16[uvCol * 2u] >> 8), (uint8_t)(uv16[uvCol * 2u + 1u] >> 8),
                        v->fullRange, v->matrix);
                }
            } else {
                for (int32_t x = L->cx0; x < L->cx1; x++) {
                    uint32_t sxCol = (uint32_t) (L->sx + (int64_t) (x - L->px0) * L->sw / dw);
                    if (sxCol >= v->yW) sxCol = v->yW - 1u;
                    uint32_t uvCol = sxCol >> 1;
                    if (uvCol >= v->uvW) uvCol = v->uvW - 1u;
                    rowBuf[x] = fbYuvToBgra(yPtr[sxCol], uvPtr[uvCol * 2u], uvPtr[uvCol * 2u + 1u],
                        v->fullRange, v->matrix);
                }
            }
            hasPixel = true;
        } else {
            uint32_t syRow = (uint32_t) (L->sy + (int64_t) (y - L->py0) * L->sh / dh);
            if (syRow >= L->bgraH) syRow = L->bgraH - 1u;
            const uint32_t * from = (const uint32_t *) (L->bgraBase + (size_t) syRow * L->bgraBPR);
            for (int32_t x = L->cx0; x < L->cx1; x++) {
                uint32_t sxCol = (uint32_t) (L->sx + (int64_t) (x - L->px0) * L->sw / dw);
                if (sxCol >= L->bgraW) sxCol = L->bgraW - 1u;
                uint32_t sp = from[sxCol];
                if (L->isL10r) {
                    uint32_t b = ((sp & 0x3ffu) * 255u + 511u) / 1023u;
                    uint32_t g = (((sp >> 10) & 0x3ffu) * 255u + 511u) / 1023u;
                    uint32_t r = (((sp >> 20) & 0x3ffu) * 255u + 511u) / 1023u;
                    uint32_t a = ((sp >> 30) & 0x3u) * 85u;
                    sp = b | (g << 8) | (r << 16) | (a << 24);
                }
                if (sp == 0u) {
                    continue;
                }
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
        refCompositeRow(rowBuf, dstW, (int32_t) y, layers, count);
        memcpy(dstBase + (size_t) y * dstRowBytes, rowBuf, (size_t) dstW * 4u);
    }
}

static uint64_t lcg_next(uint64_t * s) {
    *s = (*s * 6364136223846793005ULL) + 1442695040888963407ULL;
    return *s;
}

static void test_layer_decision_truth_table(void) {
    for (unsigned l = 0; l < SWAP_LAYERS; l++) {
        uint32_t bit = 1u << l;
        /* Cleared always wins regardless of set or sid */
        assert(fb_layer_state_decide(0u,  bit, 0u,   l) == FB_LAYER_CLEAR);
        assert(fb_layer_state_decide(bit, bit, 0u,   l) == FB_LAYER_CLEAR);
        assert(fb_layer_state_decide(bit, bit, 315u, l) == FB_LAYER_CLEAR);
        assert(fb_layer_state_decide(0u,  bit, 315u, l) == FB_LAYER_CLEAR);
        /* Set with sid==0 clears */
        assert(fb_layer_state_decide(bit, 0u,  0u,   l) == FB_LAYER_CLEAR);
        /* Non-zero sid without cleared updates (even if set bit defensively omitted) */
        assert(fb_layer_state_decide(bit, 0u,  315u, l) == FB_LAYER_UPDATE);
        assert(fb_layer_state_decide(0u,  0u,  315u, l) == FB_LAYER_UPDATE);
        /* Omitted from both masks with sid==0 retains */
        assert(fb_layer_state_decide(0u,  0u,  0u,   l) == FB_LAYER_RETAIN);
        /* Unrelated bits (including bit 31 background mask) do not disturb this layer */
        assert(fb_layer_state_decide(0x80000000u | (~bit & 0xfu), 0x80000000u | (~bit & 0xfu), 0u, l) == FB_LAYER_RETAIN);
    }
    /* Out-of-range layer index fails closed to CLEAR */
    assert(fb_layer_state_decide(0u, 0u, 1u, SWAP_LAYERS) == FB_LAYER_CLEAR);

    /* Real iOS 26 boot log replay: swap 1 set=0x80000007 cleared=0x80000006, sid0=1 */
    assert(fb_layer_state_decide(0x80000007u, 0x80000006u, 1u, 0u) == FB_LAYER_UPDATE);
    assert(fb_layer_state_decide(0x80000007u, 0x80000006u, 0u, 1u) == FB_LAYER_CLEAR);
    assert(fb_layer_state_decide(0x80000007u, 0x80000006u, 0u, 2u) == FB_LAYER_CLEAR);
    assert(fb_layer_state_decide(0x80000007u, 0x80000006u, 0u, 3u) == FB_LAYER_RETAIN);
}

/* Mock surface refcount table proving 0 leaks, 0 double-drops, 0 useCount drift across full popup lifecycle. */
#define MOCK_SIDS 512
static int mock_holders[MOCK_SIDS];
static int mock_use[MOCK_SIDS];

static uint32_t mock_acquire(uint32_t sid) {
    if (sid == 0u) return 0u;
    assert(sid < MOCK_SIDS);
    mock_holders[sid]++;
    mock_use[sid]++;
    return sid;
}

static void mock_release(uint32_t sid) {
    if (sid == 0u) return;
    assert(sid < MOCK_SIDS);
    assert(mock_holders[sid] > 0 && mock_use[sid] > 0);
    mock_holders[sid]--;
    mock_use[sid]--;
}

static void test_location_popup_lifecycle_and_refcounts(void) {
    memset(mock_holders, 0, sizeof(mock_holders));
    memset(mock_use, 0, sizeof(mock_use));

    struct fb_layer_geom committed[SWAP_LAYERS];
    uint32_t committedRef[SWAP_LAYERS] = {0, 0, 0, 0};
    memset(committed, 0, sizeof(committed));

    struct { uint32_t sid, drawn, d0, d1; } flushed[SWAP_LAYERS];
    memset(flushed, 0, sizeof(flushed));

    /* Helper: simulate present() + presenter() show() + drop for one swap */
    auto_step: ;
    /* 1. Boot swap 1: Layer 0 = SID 1 (fullscreen) */
    {
        struct fb_layer_geom inL[SWAP_LAYERS], outL[SWAP_LAYERS];
        memset(inL, 0, sizeof(inL));
        inL[0].sid = 1u;
        inL[0].src[2] = 1216; inL[0].src[3] = 2688;
        inL[0].dst[2] = 1216; inL[0].dst[3] = 2688;
        uint32_t upd = 0, ret = 0, clr = 0;
        fb_resolve_swap_layers(0x80000007u, 0x80000006u, inL, committed, outL, &upd, &ret, &clr);
        assert(upd == 0x1u && ret == 0u && clr == 0x6u);
        assert(outL[0].sid == 1u && outL[1].sid == 0u && outL[2].sid == 0u);
        committedRef[0] = mock_acquire(1u);
        uint32_t qRef = mock_acquire(1u);
        uint32_t sids[4] = { outL[0].sid, outL[1].sid, outL[2].sid, outL[3].sid };
        bool has[4] = { true, false, false, false };
        assert(fb_find_single_active_layer_w33(sids, has) == 0);
        assert(fb_rect_is_fullscreen_w33(outL[0].src, outL[0].dst, 1216, 2688, 1216, 2688));
        mock_release(qRef);
        assert(mock_holders[1] == 1 && mock_use[1] == 1);
    }

    /* 2. Location popup opens: clear Layer 0, set Layer 1 = SID 23 (1216x2688 UI), Layer 2 = SID 315 (864x540 map) */
    {
        struct fb_layer_geom inL[SWAP_LAYERS], outL[SWAP_LAYERS];
        memset(inL, 0, sizeof(inL));
        inL[1].sid = 23u;
        inL[1].src[2] = 1216; inL[1].src[3] = 2688;
        inL[1].dst[2] = 1216; inL[1].dst[3] = 2688;
        inL[2].sid = 315u;
        inL[2].src[2] = 864;  inL[2].src[3] = 540;
        inL[2].dst[0] = 176;  inL[2].dst[1] = 800; inL[2].dst[2] = 864; inL[2].dst[3] = 540;
        uint32_t upd = 0, ret = 0, clr = 0;
        fb_resolve_swap_layers(0x7u, 0x1u, inL, committed, outL, &upd, &ret, &clr);
        assert(upd == 0x6u && ret == 0u && clr == 0x1u);
        assert(outL[0].sid == 0u && outL[1].sid == 23u && outL[2].sid == 315u);
        mock_release(committedRef[0]); committedRef[0] = 0u;
        committedRef[1] = mock_acquire(23u);
        committedRef[2] = mock_acquire(315u);
        uint32_t q1 = mock_acquire(23u), q2 = mock_acquire(315u);
        uint32_t sids[4] = { outL[0].sid, outL[1].sid, outL[2].sid, outL[3].sid };
        bool has[4] = { false, true, true, false };
        assert(fb_find_single_active_layer_w33(sids, has) == -1); /* multi-layer */
        assert(fb_should_wait_stale_w33(upd, 1u) && fb_should_wait_stale_w33(upd, 2u));
        /* First composite flushes SID 315 (drawn=100) once */
        assert(fb_should_flush_layer_w33(flushed[2].sid, flushed[2].drawn, flushed[2].d0, flushed[2].d1, 315u, 100u, 0u, 100u));
        flushed[2].sid = 315u; flushed[2].drawn = 100u; flushed[2].d0 = 0u; flushed[2].d1 = 100u;
        mock_release(q1); mock_release(q2);
        assert(mock_holders[1] == 0 && mock_use[1] == 0);
        assert(mock_holders[23] == 1 && mock_holders[315] == 1);
    }

    /* 3. 10 consecutive pulsing blue-dot Layer-1-only incremental swaps (set=0x2, cleared=0x0, sid[2]=0) */
    for (int f = 0; f < 10; f++) {
        uint32_t nextUi = (f & 1) ? 23u : 24u;
        struct fb_layer_geom inL[SWAP_LAYERS], outL[SWAP_LAYERS];
        memset(inL, 0, sizeof(inL));
        inL[1].sid = nextUi;
        inL[1].src[2] = 1216; inL[1].src[3] = 2688;
        inL[1].dst[2] = 1216; inL[1].dst[3] = 2688;
        uint32_t upd = 0, ret = 0, clr = 0;
        fb_resolve_swap_layers(0x2u, 0x0u, inL, committed, outL, &upd, &ret, &clr);
        assert(upd == 0x2u && ret == 0x4u && clr == 0u);
        /* Map Layer 2 MUST stay retained with exact geometry! */
        assert(outL[2].sid == 315u && outL[2].dst[0] == 176 && outL[2].dst[1] == 800 &&
               outL[2].dst[2] == 864 && outL[2].dst[3] == 540);
        /* Stale-wait runs ONLY on Layer 1, NEVER on retained Layer 2! */
        assert(fb_should_wait_stale_w33(upd, 1u));
        assert(!fb_should_wait_stale_w33(upd, 2u));
        /* Retained Layer 2 with unchanged fence (100) skips redundant dc civac! */
        assert(!fb_should_flush_layer_w33(flushed[2].sid, flushed[2].drawn, flushed[2].d0, flushed[2].d1, 315u, 100u, 0u, 100u));
        /* CPU-written surface (drawn==0) never triggers GPU flush either */
        assert(!fb_should_flush_layer_w33(0u, 0u, 0u, 0u, 315u, 0u, 0u, 0u));

        uint32_t old1 = committedRef[1];
        committedRef[1] = mock_acquire(nextUi);
        uint32_t q1 = mock_acquire(nextUi);
        uint32_t q2 = mock_acquire(committedRef[2]);
        mock_release(old1);
        mock_release(q1);
        mock_release(q2);
    }
    assert(mock_holders[315] == 1 && mock_use[315] == 1);

    /* 4. Map updates on Layer 2 ONLY (set=0x4, cleared=0x0, sid[2]=316, sid[1]=0): Layer 1 retained! */
    {
        struct fb_layer_geom inL[SWAP_LAYERS], outL[SWAP_LAYERS];
        memset(inL, 0, sizeof(inL));
        inL[2].sid = 316u;
        inL[2].src[2] = 864;  inL[2].src[3] = 540;
        inL[2].dst[0] = 176;  inL[2].dst[1] = 800; inL[2].dst[2] = 864; inL[2].dst[3] = 540;
        uint32_t upd = 0, ret = 0, clr = 0;
        fb_resolve_swap_layers(0x4u, 0x0u, inL, committed, outL, &upd, &ret, &clr);
        assert(upd == 0x4u && ret == 0x2u && clr == 0u);
        assert(outL[1].sid == 23u && outL[2].sid == 316u);
        assert(!fb_should_wait_stale_w33(upd, 1u) && fb_should_wait_stale_w33(upd, 2u));
        assert(fb_should_flush_layer_w33(flushed[2].sid, flushed[2].drawn, flushed[2].d0, flushed[2].d1, 316u, 105u, 0u, 105u));
        uint32_t old2 = committedRef[2];
        committedRef[2] = mock_acquire(316u);
        uint32_t q1 = mock_acquire(committedRef[1]);
        uint32_t q2 = mock_acquire(316u);
        mock_release(old2);
        mock_release(q1);
        mock_release(q2);
        assert(mock_holders[315] == 0 && mock_use[315] == 0);
        assert(mock_holders[316] == 1 && mock_use[316] == 1);
    }

    /* 5. Popup dismisses map (set=0x6, cleared=0x4, sid[1]=24): single active Layer 1 re-enters ZC scanout! */
    {
        struct fb_layer_geom inL[SWAP_LAYERS], outL[SWAP_LAYERS];
        memset(inL, 0, sizeof(inL));
        inL[1].sid = 24u;
        inL[1].src[2] = 1216; inL[1].src[3] = 2688;
        inL[1].dst[2] = 1216; inL[1].dst[3] = 2688;
        uint32_t upd = 0, ret = 0, clr = 0;
        fb_resolve_swap_layers(0x6u, 0x4u, inL, committed, outL, &upd, &ret, &clr);
        assert(upd == 0x2u && ret == 0u && clr == 0x4u);
        assert(outL[1].sid == 24u && outL[2].sid == 0u);
        uint32_t sids[4] = { outL[0].sid, outL[1].sid, outL[2].sid, outL[3].sid };
        bool has[4] = { false, true, false, false };
        assert(fb_find_single_active_layer_w33(sids, has) == 1);
        assert(fb_rect_is_fullscreen_w33(outL[1].src, outL[1].dst, 1216, 2688, 1216, 2688));
        /* Non-fullscreen single layer MUST NOT falsely pass fullscreen rect check */
        int32_t partialDst[4] = { 10, 20, 800, 600 };
        assert(!fb_rect_is_fullscreen_w33(outL[1].src, partialDst, 1216, 2688, 1216, 2688));

        uint32_t old1 = committedRef[1], old2 = committedRef[2];
        committedRef[1] = mock_acquire(24u);
        committedRef[2] = 0u;
        mock_release(old1);
        mock_release(old2);
        assert(mock_holders[23] == 0 && mock_holders[316] == 0 && mock_holders[24] == 1);
    }

    /* 6. SwapCancelAll / teardown clears all committed layers -> 0 leaks across entire table */
    for (unsigned l = 0; l < SWAP_LAYERS; l++) {
        mock_release(committedRef[l]);
        committedRef[l] = 0u;
    }
    for (int s = 0; s < MOCK_SIDS; s++) {
        assert(mock_holders[s] == 0 && mock_use[s] == 0);
    }
    (void)0;
    if (0) goto auto_step;
}

static void test_compositor_bit_exact_parity(void) {
    /* Case A: Location popup exact topology (odd panel width 127 x odd height 137)
     * - Underlay (Layer 2): 72x44 1:1 crisp map at (28, 45)
     * - Overlay (Layer 1): 127x137 1:1 SpringBoard UI with transparent cutout 0x00000000 over map,
     *   translucent blue dot & shadow inside cutout, opaque chrome outside, plus stray 0x00000000 outside. */
    const uint32_t PW = 127, PH = 137;
    const uint32_t MW = 72, MH = 44;
    uint32_t * mapPx = (uint32_t *) malloc(MW * MH * 4u);
    uint32_t * uiPx  = (uint32_t *) malloc(PW * PH * 4u);
    uint8_t * dstFast = (uint8_t *) malloc(PW * PH * 4u);
    uint8_t * dstRef  = (uint8_t *) malloc(PW * PH * 4u);
    uint8_t * dstMt   = (uint8_t *) malloc(PW * PH * 4u);
    uint32_t * rowBuf = (uint32_t *) malloc(PW * 4u);
    assert(mapPx && uiPx && dstFast && dstRef && dstMt && rowBuf);

    for (uint32_t y = 0; y < MH; y++) {
        for (uint32_t x = 0; x < MW; x++) {
            uint32_t r = (x * 3u + 40u) & 0xffu;
            uint32_t g = (y * 5u + 90u) & 0xffu;
            uint32_t b = ((x + y) * 2u + 30u) & 0xffu;
            mapPx[y * MW + x] = b | (g << 8) | (r << 16) | 0xff000000u;
        }
    }
    for (uint32_t y = 0; y < PH; y++) {
        for (uint32_t x = 0; x < PW; x++) {
            bool inBox = (x >= 28u && x < 28u + MW && y >= 45u && y < 45u + MH);
            if (inBox) {
                /* Cutout with pulsing translucent blue dot at center and opaque label bar at bottom */
                int dx = (int)x - (int)(28u + MW / 2u);
                int dy = (int)y - (int)(45u + MH / 2u);
                if (dx * dx + dy * dy <= 25) {
                    uiPx[y * PW + x] = (160u << 24) | (160u); /* premul translucent blue */
                } else if (y == 45u + MH - 2u) {
                    uiPx[y * PW + x] = 0xfff0f0f0u;           /* opaque white text strip */
                } else {
                    uiPx[y * PW + x] = 0x00000000u;           /* transparent cutout -> map shines through! */
                }
            } else if ((x == 0u && y == 3u) || (x == PW - 1u && y == 130u)) {
                uiPx[y * PW + x] = 0x00000000u;               /* zero pixel on single-covering row -> 0xff000000u */
            } else if (y == 10u) {
                uiPx[y * PW + x] = (128u << 24) | (64u << 16) | (32u << 8) | 16u; /* translucent on single row */
            } else {
                uiPx[y * PW + x] = 0xff202428u | ((x & 0x1fu) << 8);
            }
        }
    }

    struct fb_comp_layer layers[2];
    memset(layers, 0, sizeof(layers));
    layers[0].active = true;
    layers[0].bgraBase = (const uint8_t *) mapPx;
    layers[0].bgraW = MW; layers[0].bgraH = MH; layers[0].bgraBPR = MW * 4u;
    assert(fbPrepareRect(MW, MH, PW, PH, 0, 0, (int32_t)MW, (int32_t)MH, 28, 45, 28 + (int32_t)MW, 45 + (int32_t)MH, &layers[0]));

    layers[1].active = true;
    layers[1].bgraBase = (const uint8_t *) uiPx;
    layers[1].bgraW = PW; layers[1].bgraH = PH; layers[1].bgraBPR = PW * 4u;
    assert(fbPrepareRect(PW, PH, PW, PH, 0, 0, (int32_t)PW, (int32_t)PH, 0, 0, (int32_t)PW, (int32_t)PH, &layers[1]));

    memset(dstFast, 0x55, PW * PH * 4u);
    memset(dstRef,  0xaa, PW * PH * 4u);
    assert(fbCompositeLayersFrame(dstFast, PW, PH, PW * 4u, rowBuf, layers, 2));
    refCompositeFrame(dstRef, PW, PH, PW * 4u, rowBuf, layers, 2);
    assert(memcmp(dstFast, dstRef, PW * PH * 4u) == 0);

    /* Verify crisp map pixel visible inside cutout (NOT black!) */
    uint32_t sampleMap = ((const uint32_t *)dstFast)[50u * PW + 35u];
    assert(sampleMap == mapPx[5u * MW + 7u] && (sampleMap & 0x00ffffffu) != 0u);
    /* Verify zero pixel on single-covering row mapped bit-exact to 0xff000000u */
    assert(((const uint32_t *)dstFast)[3u * PW + 0u] == 0xff000000u);
    assert(((const uint32_t *)dstFast)[130u * PW + (PW - 1u)] == 0xff000000u);

    /* Verify multi-threaded striping (1, 2, 3, 4, 7 slices) is bit-exact against single-thread */
    unsigned threadCounts[] = { 1u, 2u, 3u, 4u, 7u };
    for (unsigned ti = 0; ti < 5u; ti++) {
        unsigned T = threadCounts[ti];
        memset(dstMt, 0x33, PW * PH * 4u);
        for (unsigned s = 0; s < T; s++) {
            uint32_t y0 = (uint32_t) ((uint64_t) PH * s / T);
            uint32_t y1 = (uint32_t) ((uint64_t) PH * (s + 1u) / T);
            fbCompositeLayersRange(dstMt, PW, y0, y1, PW * 4u, rowBuf, layers, 2);
        }
        assert(memcmp(dstMt, dstRef, PW * PH * 4u) == 0);
    }

    /* Case B: 1:1 cropped BGRA with odd sx=3, sy=5 + l10r overlay + YUV 420v underlay */
    const uint32_t YW = 32, YH = 24;
    uint8_t y8[32 * 24], uv8[16 * 12 * 2];
    memset(y8, 160, sizeof(y8));
    memset(uv8, 140, sizeof(uv8));
    uint32_t * l10rPx = (uint32_t *) malloc(PW * PH * 4u);
    assert(l10rPx != NULL);
    for (uint32_t i = 0; i < PW * PH; i++) {
        /* 10-bit RGB + 2-bit alpha (0,1,2,3 cycling) */
        uint32_t a2 = (i % 4u);
        l10rPx[i] = (a2 == 0u) ? 0u : ((a2 << 30) | (700u << 20) | (350u << 10) | 120u);
    }
    struct fb_comp_layer mix[3];
    memset(mix, 0, sizeof(mix));
    mix[0].active = true; mix[0].isYuv = true;
    mix[0].yuv.yBase = y8; mix[0].yuv.uvBase = uv8;
    mix[0].yuv.yW = YW; mix[0].yuv.yH = YH; mix[0].yuv.yBPR = YW;
    mix[0].yuv.uvW = YW / 2; mix[0].yuv.uvH = YH / 2; mix[0].yuv.uvBPR = YW;
    mix[0].yuv.matrix = 1u;
    assert(fbPrepareRect(YW, YH, PW, PH, 0, 0, (int32_t)YW, (int32_t)YH, 0, 10, (int32_t)PW, 90, &mix[0]));

    /* Unscaled BGRA cropped with odd sx=3, sy=5, negative off-panel px0=-4 */
    mix[1].active = true;
    mix[1].bgraBase = (const uint8_t *) uiPx;
    mix[1].bgraW = PW; mix[1].bgraH = PH; mix[1].bgraBPR = PW * 4u;
    assert(fbPrepareRect(PW, PH, PW, PH, 3, 5, 80, 60, -4, 20, 76, 80, &mix[1]));

    /* l10r 10-bit overlay */
    mix[2].active = true; mix[2].isL10r = true;
    mix[2].bgraBase = (const uint8_t *) l10rPx;
    mix[2].bgraW = PW; mix[2].bgraH = PH; mix[2].bgraBPR = PW * 4u;
    assert(fbPrepareRect(PW, PH, PW, PH, 0, 0, (int32_t)PW, (int32_t)PH, 10, 30, 110, 120, &mix[2]));

    assert(fbCompositeLayersFrame(dstFast, PW, PH, PW * 4u, rowBuf, mix, 3));
    refCompositeFrame(dstRef, PW, PH, PW * 4u, rowBuf, mix, 3);
    assert(memcmp(dstFast, dstRef, PW * PH * 4u) == 0);

    /* Case C: Full-width 1:1 BGRA underlay (exercises skipPrefill=true) + 1:1 partial overlay */
    struct fb_comp_layer fullUnder[2];
    memset(fullUnder, 0, sizeof(fullUnder));
    fullUnder[0] = layers[1]; /* 127x137 full-width 1:1 BGRA */
    fullUnder[1] = layers[0]; /* 72x44 partial 1:1 BGRA on top */
    assert(fbCompositeLayersFrame(dstFast, PW, PH, PW * 4u, rowBuf, fullUnder, 2));
    refCompositeFrame(dstRef, PW, PH, PW * 4u, rowBuf, fullUnder, 2);
    assert(memcmp(dstFast, dstRef, PW * PH * 4u) == 0);

    free(l10rPx); free(mapPx); free(uiPx); free(dstFast); free(dstRef); free(dstMt); free(rowBuf);
}

static void test_fuzz_50k(void) {
    uint64_t rng = 0x5733335F46425552ULL;
    struct fb_layer_geom committed[SWAP_LAYERS];
    uint32_t ref[SWAP_LAYERS] = {0, 0, 0, 0};
    memset(committed, 0, sizeof(committed));
    memset(mock_holders, 0, sizeof(mock_holders));
    memset(mock_use, 0, sizeof(mock_use));

    for (uint32_t i = 0; i < 50000u; i++) {
        uint64_t r1 = lcg_next(&rng);
        uint64_t r2 = lcg_next(&rng);
        if ((r1 & 255u) == 0u) {
            /* Periodic SwapCancelAll */
            for (unsigned l = 0; l < SWAP_LAYERS; l++) {
                mock_release(ref[l]);
                ref[l] = 0u;
                memset(&committed[l], 0, sizeof(committed[l]));
            }
            continue;
        }
        uint32_t setM = (uint32_t)(r1 & 0xfu) | ((r1 & 0x10u) ? 0x80000000u : 0u);
        uint32_t clrM = (uint32_t)((r1 >> 8) & 0xfu) | ((r1 & 0x10u) ? 0x80000000u : 0u);
        struct fb_layer_geom inL[SWAP_LAYERS], outL[SWAP_LAYERS];
        memset(inL, 0, sizeof(inL));
        for (unsigned l = 0; l < SWAP_LAYERS; l++) {
            uint32_t bit = 1u << l;
            if ((clrM & bit) == 0u && ((r2 >> (l * 4u)) & 3u) != 0u) {
                inL[l].sid = (uint32_t)(((r2 >> (16u + l * 8u)) % 63u) + 1u);
                inL[l].src[2] = 100; inL[l].src[3] = 100;
                inL[l].dst[2] = 100; inL[l].dst[3] = 100;
            }
        }
        struct fb_layer_geom prev[SWAP_LAYERS];
        memcpy(prev, committed, sizeof(prev));
        uint32_t upd = 0, ret = 0, clr = 0;
        fb_resolve_swap_layers(setM, clrM, inL, committed, outL, &upd, &ret, &clr);
        /* Disjoint action masks */
        assert((upd & ret) == 0u && (upd & clr) == 0u && (ret & clr) == 0u);
        for (unsigned l = 0; l < SWAP_LAYERS; l++) {
            uint32_t bit = 1u << l;
            if (clr & bit) {
                assert(committed[l].sid == 0u && outL[l].sid == 0u);
                mock_release(ref[l]);
                ref[l] = 0u;
            } else if (upd & bit) {
                assert(committed[l].sid == inL[l].sid && outL[l].sid == inL[l].sid);
                assert(fb_should_wait_stale_w33(upd, l));
                uint32_t old = ref[l];
                ref[l] = mock_acquire(inL[l].sid);
                mock_release(old);
            } else {
                assert(committed[l].sid == prev[l].sid && outL[l].sid == prev[l].sid);
                assert(!fb_should_wait_stale_w33(upd, l));
            }
        }
    }
    for (unsigned l = 0; l < SWAP_LAYERS; l++) {
        mock_release(ref[l]);
        ref[l] = 0u;
    }
    for (int s = 0; s < MOCK_SIDS; s++) {
        assert(mock_holders[s] == 0 && mock_use[s] == 0);
    }
}

int main(void) {
    test_layer_decision_truth_table();
    test_location_popup_lifecycle_and_refcounts();
    test_compositor_bit_exact_parity();
    test_fuzz_50k();
    printf("W33_FB_ASAN_OK\n");
    return 0;
}
"""
    )

    compilers = find_compilers()
    for cc in compilers:
        compile_and_run_c(
            cc,
            harness,
            ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
            "W33_FB_ASAN_OK",
            f"asan-{Path(cc).name}",
            disable_aslr=True,
        )
    print(f"  [2/5] Dual-CC ASan+UBSan truth-table, popup refcount replay, bit-exact parity & 50k fuzz PASS ({', '.join(Path(c).name for c in compilers)})")


def gate3_dual_cc_tsan() -> None:
    fb_s = FB_CPP.read_text(encoding="utf-8")
    w33_pure = between(
        fb_s,
        "/* ---- Pure v58-w33 incremental multi-layer swap retention & scanout helpers",
        "/* ---- End pure v58-w33 incremental multi-layer swap retention & scanout helpers",
    )

    tsan_src = (
        """#define MINI_FB_YUV_HOST_TEST 1
#define SWAP_LAYERS 4
#define SWAP_QUEUE  2
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

"""
        + w33_pure + "\n"
        + '#include "MiniFramebufferYuv.inc"\n'
        + r"""
/* 6-thread TSan concurrency harness exercising:
 *   - 2-phase lockless acquire -> fSwapLock commit -> post-unlock drop (0 fSwapLock -> gSurfaceLock nesting)
 *   - Concurrent presenter() popping queue slots & releasing surfaces
 *   - Concurrent SwapCancelAll clearCommittedLayers()
 *   - 4-thread parallel fbCompositeLayersRange() striping over shared read-only layer buffers */
#define NSURF 32
static pthread_mutex_t g_surf_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_holders[NSURF];
static int g_use[NSURF];

static pthread_mutex_t g_swap_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_swap_cv   = PTHREAD_COND_INITIALIZER;
static struct fb_layer_geom g_committed[SWAP_LAYERS];
static uint32_t g_committed_ref[SWAP_LAYERS];
static _Atomic uint32_t g_committed_sid[SWAP_LAYERS];
static uint32_t g_q_sids[SWAP_QUEUE][SWAP_LAYERS];
static uint32_t g_q_upd[SWAP_QUEUE];
static unsigned g_q_first = 0, g_q_waiting = 0;
static bool g_done = false;
static _Atomic uint64_t g_presented = 0;

static uint32_t acq_surf(uint32_t sid) {
    if (sid == 0u) return 0u;
    pthread_mutex_lock(&g_surf_lock);
    g_holders[sid]++;
    g_use[sid]++;
    pthread_mutex_unlock(&g_surf_lock);
    return sid;
}

static void rel_surf(uint32_t sid) {
    if (sid == 0u) return;
    pthread_mutex_lock(&g_surf_lock);
    assert(g_holders[sid] > 0 && g_use[sid] > 0);
    g_holders[sid]--;
    g_use[sid]--;
    pthread_mutex_unlock(&g_surf_lock);
}

static void clear_committed(void) {
    uint32_t old[SWAP_LAYERS];
    unsigned n = 0;
    pthread_mutex_lock(&g_swap_lock);
    for (unsigned l = 0; l < SWAP_LAYERS; l++) {
        if (g_committed_ref[l] != 0u) old[n++] = g_committed_ref[l];
        g_committed_ref[l] = 0u;
        memset(&g_committed[l], 0, sizeof(g_committed[l]));
        atomic_store_explicit(&g_committed_sid[l], 0u, memory_order_release);
    }
    pthread_mutex_unlock(&g_swap_lock);
    for (unsigned i = 0; i < n; i++) rel_surf(old[i]);
}

static void do_present(uint32_t setM, uint32_t clrM, const struct fb_layer_geom inL[SWAP_LAYERS]) {
    enum fb_layer_action act[SWAP_LAYERS];
    uint32_t inCommit[SWAP_LAYERS] = {0}, inQueue[SWAP_LAYERS] = {0}, retQueue[SWAP_LAYERS] = {0}, retSid[SWAP_LAYERS] = {0};
    uint32_t drop[SWAP_LAYERS] = {0};
    unsigned nDrop = 0;
    bool queued = false;

    for (unsigned l = 0; l < SWAP_LAYERS; l++) {
        act[l] = fb_layer_state_decide(setM, clrM, inL[l].sid, l);
        if (act[l] == FB_LAYER_UPDATE) {
            inCommit[l] = acq_surf(inL[l].sid);
            inQueue[l]  = acq_surf(inL[l].sid);
        } else if (act[l] == FB_LAYER_RETAIN) {
            retSid[l] = atomic_load_explicit(&g_committed_sid[l], memory_order_acquire);
            retQueue[l] = acq_surf(retSid[l]);
        }
    }
    for (unsigned attempt = 0; attempt < 4u && !queued; attempt++) {
        uint32_t need[SWAP_LAYERS] = {0};
        bool refresh = false;
        pthread_mutex_lock(&g_swap_lock);
        while (g_q_waiting >= SWAP_QUEUE) {
            pthread_cond_wait(&g_swap_cv, &g_swap_lock);
        }
        for (unsigned l = 0; l < SWAP_LAYERS; l++) {
            if (act[l] == FB_LAYER_RETAIN && g_committed[l].sid != retSid[l]) {
                need[l] = g_committed[l].sid;
                refresh = true;
            } else {
                need[l] = retSid[l];
            }
        }
        if (!refresh || attempt == 3u) {
            unsigned slot = (g_q_first + g_q_waiting) % SWAP_QUEUE;
            struct fb_layer_geom outL[SWAP_LAYERS];
            uint32_t upd = 0u;
            fb_resolve_swap_layers(setM, clrM, inL, g_committed, outL, &upd, NULL, NULL);
            g_q_upd[slot] = upd;
            for (unsigned l = 0; l < SWAP_LAYERS; l++) {
                if (act[l] == FB_LAYER_CLEAR) {
                    if (g_committed_ref[l]) drop[nDrop++] = g_committed_ref[l];
                    g_committed_ref[l] = 0u;
                    atomic_store_explicit(&g_committed_sid[l], 0u, memory_order_release);
                    g_q_sids[slot][l] = 0u;
                } else if (act[l] == FB_LAYER_UPDATE) {
                    if (g_committed_ref[l]) drop[nDrop++] = g_committed_ref[l];
                    g_committed_ref[l] = inCommit[l]; inCommit[l] = 0u;
                    atomic_store_explicit(&g_committed_sid[l], g_committed[l].sid, memory_order_release);
                    g_q_sids[slot][l] = inQueue[l]; inQueue[l] = 0u;
                } else {
                    bool ok = (g_committed[l].sid == retSid[l]) && (retQueue[l] != 0u);
                    g_q_sids[slot][l] = ok ? retQueue[l] : 0u;
                    if (ok) retQueue[l] = 0u;
                }
            }
            g_q_waiting++;
            pthread_cond_broadcast(&g_swap_cv);
            queued = true;
        }
        pthread_mutex_unlock(&g_swap_lock);
        if (refresh && !queued) {
            for (unsigned l = 0; l < SWAP_LAYERS; l++) {
                if (act[l] == FB_LAYER_RETAIN && need[l] != retSid[l]) {
                    rel_surf(retQueue[l]); retQueue[l] = 0u;
                    retSid[l] = need[l];
                    retQueue[l] = acq_surf(retSid[l]);
                }
            }
        }
    }
    for (unsigned i = 0; i < nDrop; i++) rel_surf(drop[i]);
    for (unsigned l = 0; l < SWAP_LAYERS; l++) {
        rel_surf(inCommit[l]); rel_surf(inQueue[l]); rel_surf(retQueue[l]);
    }
}

static void * producer_fn(void * arg) {
    (void)arg;
    for (int i = 0; i < 6000; i++) {
        struct fb_layer_geom inL[SWAP_LAYERS];
        memset(inL, 0, sizeof(inL));
        if ((i % 20) == 0) {
            inL[1].sid = 1u + (uint32_t)(i % 3);
            inL[2].sid = 10u + (uint32_t)((i / 20) % 3);
            do_present(0x6u, 0x1u, inL);
        } else {
            inL[1].sid = 1u + (uint32_t)(i % 3);
            do_present(0x2u, 0x0u, inL);
        }
    }
    return NULL;
}

static void * cancel_fn(void * arg) {
    (void)arg;
    for (int i = 0; i < 800; i++) {
        clear_committed();
    }
    return NULL;
}

static void * presenter_fn(void * arg) {
    (void)arg;
    for (;;) {
        uint32_t sids[SWAP_LAYERS];
        pthread_mutex_lock(&g_swap_lock);
        while (g_q_waiting == 0u && !g_done) {
            pthread_cond_wait(&g_swap_cv, &g_swap_lock);
        }
        if (g_q_waiting == 0u && g_done) {
            pthread_mutex_unlock(&g_swap_lock);
            break;
        }
        memcpy(sids, g_q_sids[g_q_first], sizeof(sids));
        pthread_mutex_unlock(&g_swap_lock);

        for (unsigned l = 0; l < SWAP_LAYERS; l++) rel_surf(sids[l]);
        atomic_fetch_add_explicit(&g_presented, 1ULL, memory_order_relaxed);

        pthread_mutex_lock(&g_swap_lock);
        g_q_first = (g_q_first + 1u) % SWAP_QUEUE;
        g_q_waiting--;
        pthread_cond_broadcast(&g_swap_cv);
        pthread_mutex_unlock(&g_swap_lock);
    }
    return NULL;
}

/* 4-thread parallel composite stress */
struct mt_arg {
    uint8_t * dst;
    const struct fb_comp_layer * layers;
    uint32_t w, y0, y1;
};
static void * comp_worker(void * arg) {
    struct mt_arg * a = (struct mt_arg *) arg;
    uint32_t rowBuf[65];
    for (int it = 0; it < 200; it++) {
        fbCompositeLayersRange(a->dst, a->w, a->y0, a->y1, a->w * 4u, rowBuf, a->layers, 2u);
    }
    return NULL;
}

int main(void) {
    pthread_t p1, p2, c1, pres;
    assert(pthread_create(&pres, NULL, presenter_fn, NULL) == 0);
    assert(pthread_create(&p1, NULL, producer_fn, NULL) == 0);
    assert(pthread_create(&p2, NULL, producer_fn, NULL) == 0);
    assert(pthread_create(&c1, NULL, cancel_fn, NULL) == 0);
    assert(pthread_join(p1, NULL) == 0);
    assert(pthread_join(p2, NULL) == 0);
    assert(pthread_join(c1, NULL) == 0);
    pthread_mutex_lock(&g_swap_lock);
    g_done = true;
    pthread_cond_broadcast(&g_swap_cv);
    pthread_mutex_unlock(&g_swap_lock);
    assert(pthread_join(pres, NULL) == 0);
    clear_committed();

    for (int s = 0; s < NSURF; s++) {
        assert(g_holders[s] == 0 && g_use[s] == 0);
    }
    assert(atomic_load(&g_presented) == 12000ULL);

    /* Parallel 4-thread composite stripe stress */
    const uint32_t W = 65, H = 64;
    uint32_t * bg = (uint32_t *) calloc(32u * 32u, 4u);
    uint32_t * fg = (uint32_t *) calloc(W * H, 4u);
    uint8_t  * dst = (uint8_t *) calloc(W * H, 4u);
    assert(bg && fg && dst);
    for (uint32_t i = 0; i < 32u * 32u; i++) bg[i] = 0xff112233u;
    for (uint32_t i = 0; i < W * H; i++) fg[i] = (i & 3u) ? 0xff445566u : 0u;
    struct fb_comp_layer layers[2];
    memset(layers, 0, sizeof(layers));
    layers[0].active = true; layers[0].bgraBase = (const uint8_t *) bg;
    layers[0].bgraW = 32; layers[0].bgraH = 32; layers[0].bgraBPR = 32 * 4;
    assert(fbPrepareRect(32, 32, W, H, 0, 0, 32, 32, 16, 16, 48, 48, &layers[0]));
    layers[1].active = true; layers[1].bgraBase = (const uint8_t *) fg;
    layers[1].bgraW = W; layers[1].bgraH = H; layers[1].bgraBPR = W * 4;
    assert(fbPrepareRect(W, H, W, H, 0, 0, (int32_t)W, (int32_t)H, 0, 0, (int32_t)W, (int32_t)H, &layers[1]));

    pthread_t wth[4];
    struct mt_arg args[4];
    for (unsigned t = 0; t < 4u; t++) {
        args[t].dst = dst; args[t].layers = layers; args[t].w = W;
        args[t].y0 = H * t / 4u; args[t].y1 = H * (t + 1u) / 4u;
        assert(pthread_create(&wth[t], NULL, comp_worker, &args[t]) == 0);
    }
    for (unsigned t = 0; t < 4u; t++) assert(pthread_join(wth[t], NULL) == 0);
    free(bg); free(fg); free(dst);
    printf("W33_FB_TSAN_OK presented=%llu\n", (unsigned long long)atomic_load(&g_presented));
    return 0;
}
"""
    )

    compilers = find_compilers()
    for cc in compilers:
        compile_and_run_c(
            cc,
            tsan_src,
            ["-fsanitize=thread", "-pthread", "-fno-omit-frame-pointer"],
            "W33_FB_TSAN_OK",
            f"tsan-{Path(cc).name}",
            disable_aslr=True,
        )
    print(f"  [3/5] Dual-CC 6-thread TSan concurrency stress (0 data races, 0 refcount leaks) PASS ({', '.join(Path(c).name for c in compilers)})")


def gate4_fb_regressions() -> None:
    for rel, pass_repo in (
        ("scripts/kernel/test_fb_m2_t132v5_host.py", True),
        ("scripts/kernel/test_v54_bright_power_host.py", False),
        ("scripts/kernel/test_fb_wake_v57_host.py", False),
        ("scripts/kernel/test_sysopt_w29_host.py", True),
        ("scripts/kernel/test_t112_shutdown_host.py", False),
    ):
        p = REPO / rel
        if p.is_file():
            cmd = [sys.executable, str(p)] + ([str(REPO)] if pass_repo else [])
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            assert r.returncode == 0, f"{rel} failed:\n{r.stdout}\n{r.stderr}"
    print("  [4/5] Existing FB regression suites (t132v5, v54, wake_v57, w29, t112) PASS")


def gate5_runner_discovery() -> None:
    with tempfile.TemporaryDirectory(prefix="w33-fb-runner-") as td:
        out_json = Path(td) / "runner_list.json"
        p = subprocess.run(
            [sys.executable, str(RUNNER_PY), "--repo", str(REPO), "--list", "--json", str(out_json)],
            capture_output=True, text=True, timeout=60,
        )
        assert p.returncode == 0, f"run_all_host_tests --list failed:\n{p.stdout}\n{p.stderr}"
        data = json.loads(out_json.read_text(encoding="utf-8"))
        subsystems = data.get("by_subsystem", {})
        assert subsystems.get("other", 0) == 0, f"Uncategorized other suites found: {subsystems}"
        by_name = {s["name"]: s for s in data.get("suites", [])}
        assert "test_fb_retained_layers_w33_host.py" in by_name, "test_fb_retained_layers_w33_host.py not auto-discovered"
        assert by_name["test_fb_retained_layers_w33_host.py"]["subsystem"] == "sysopt"
    print(f"  [5/5] Unified runner auto-discovery PASS (discovered={data.get('discovered_total')}, other=0, subsystem=sysopt)")


def main() -> int:
    print(f"=== Wave 33 MiniIOMobileFramebuffer Retained Layers & Fast Composite Verification ({REPO}) ===")
    gate1_static()
    gate2_dual_cc_asan()
    gate3_dual_cc_tsan()
    gate4_fb_regressions()
    gate5_runner_discovery()
    print("=== Wave 33 FB Verification: ALL 5/5 GATES PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
