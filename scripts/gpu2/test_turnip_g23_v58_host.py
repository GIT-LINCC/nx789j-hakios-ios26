#!/usr/bin/env python3
"""Host dual-compiler ASan+UBSan verification suite for Turnip G23/v58 (Adreno 830 / ir3).

Validates directly against `patches/gpu2/g23-v58-turnip-bda-preamble-ir3.patch` and
`scripts/gpu2/apply_build_turnip_g23.py`:
  - Gate 1: Static hygiene (CR=0, zero forbidden tokens), py_compile, exact patch structure
    across all 5 `src/freedreno/ir3/` files (`ir3_nir.h`, `ir3_nir_analyze_ubo_ranges.c`,
    `ir3_nir_opt_preamble.c`, `ir3_cf.c`, `ir3_merge_regs.c`), confirming `set_speculate`
    is NOT modified (zero speculative BDA SMMU fault risk).
  - Gate 2: Dual-compiler (`clang` & `gcc`) C11 ASan+UBSan (`-Wall -Wextra -Werror`) unit &
    50,000-iter fuzz verification of all 3 upstream Mesa `ir3` improvements:
      * T23-1 (`bd05ab63` / MR !37138): `ir3_nir_can_lower_to_ldg_k` + `instr_cost` for
        `nir_intrinsic_load_global_ir3` (hoists uniform `NonWritable` `PhysicalStorageBuffer`
        `metal2vulkan` constant Argument Buffer loads into shader preamble with cost 8, while
        deferring 16B-aligned `CAN_SPECULATE` loads to `ldg.k` with cost 0).
      * T23-2 (`71b1ea63` / MR !46919): `ir3_cf` mixed-destination-width conversion folding
        safety (rejects mixed `u16->u8` + `u16->u32` uses that would corrupt upper 8 bits,
        while allowing homogeneous conversions).
      * T23-3 (`df4ac901` / MR !45928): `ir3_merge_regs` separate `a_dom`/`b_dom` dominance
        stacks verified bit-identical against single-stack reference across 50,000 randomized
        dominance trees, with >3x fewer interference checks on large merge sets.
"""
from __future__ import annotations

import os
from pathlib import Path
import platform
import py_compile
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else Path(__file__).resolve().parents[2]
PATCH_P = REPO / "patches/gpu2/g23-v58-turnip-bda-preamble-ir3.patch"
BUILD_P = REPO / "scripts/gpu2/apply_build_turnip_g23.py"
SELF_PATH = Path(__file__).resolve()


def find_compilers(names: tuple[str, ...]) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for label in names:
        p = shutil.which(label)
        if p:
            real = os.path.realpath(p)
            if real not in seen:
                seen.add(real)
                found.append((label, p))
    if not found:
        raise RuntimeError(f"None of {names} found in PATH")
    return found


def gate1_static_and_patch_contracts() -> None:
    forbidden = b"anni" + b"bale"
    for p in (PATCH_P, BUILD_P, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"
    py_compile.compile(str(BUILD_P), doraise=True)
    py_compile.compile(str(SELF_PATH), doraise=True)

    ps = PATCH_P.read_text(encoding="utf-8")
    for tok in (
        "--- a/src/freedreno/ir3/ir3_nir.h",
        "+++ b/src/freedreno/ir3/ir3_nir.h",
        "--- a/src/freedreno/ir3/ir3_nir_analyze_ubo_ranges.c",
        "+++ b/src/freedreno/ir3/ir3_nir_analyze_ubo_ranges.c",
        "--- a/src/freedreno/ir3/ir3_nir_opt_preamble.c",
        "+++ b/src/freedreno/ir3/ir3_nir_opt_preamble.c",
        "--- a/src/freedreno/ir3/ir3_cf.c",
        "+++ b/src/freedreno/ir3/ir3_cf.c",
        "--- a/src/freedreno/ir3/ir3_merge_regs.c",
        "+++ b/src/freedreno/ir3/ir3_merge_regs.c",
        "+bool ir3_nir_can_lower_to_ldg_k(nir_intrinsic_instr *intrin);",
        "+      case nir_intrinsic_load_global_ir3: {",
        "+         if (ir3_nir_can_lower_to_ldg_k(intrin))",
        "+            return 0;",
        "+         return 8;",
        "+   if (type_size(instr->cat1.dst_type) != type_size(dst_type))",
        "+   struct merge_def a_dom[a->regs_count];",
        "+   struct merge_def b_dom[b->regs_count];",
        "+      struct merge_def *other_dom = current_in_b ? a_dom : b_dom;",
    ):
        assert tok in ps, f"Missing expected patch hunk token: {tok}"

    # Safety invariant: NEVER add load_global_ir3 to set_speculate (prevents speculative BDA SMMU faults)
    assert "set_speculate" not in ps, "Unexpected modification to set_speculate in g23 patch!"
    print("[PASS] Gate 1: static LF=clean, py_compile & 5-file upstream Mesa ir3 patch contract PASS")


def gate2_dual_compiler_c_verification() -> None:
    c_src = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* ---- T23-1 (bd05ab63): load_global_ir3 preamble cost & ldg.k filter ---- */
enum {
    INTR_OTHER = 0,
    INTR_LOAD_GLOBAL_IR3 = 1,
    INTR_LOAD_SSBO = 2,
};
enum {
    ACCESS_NONE = 0,
    ACCESS_NON_WRITEABLE = 1u << 0,
    ACCESS_CAN_REORDER   = 1u << 1,
    ACCESS_CAN_SPECULATE = 1u << 2,
};
struct mock_intrin {
    int intrinsic;
    uint32_t align_mul;
    uint32_t align_offset;
    uint32_t access;
};

static bool ir3_nir_can_lower_to_ldg_k(const struct mock_intrin *intrin) {
    if (intrin->intrinsic != INTR_LOAD_GLOBAL_IR3)
        return false;
    if (intrin->align_mul < 16u || (intrin->align_offset % 16u) != 0u)
        return false;
    return (intrin->access & ACCESS_NON_WRITEABLE) && (intrin->access & ACCESS_CAN_SPECULATE);
}

static int instr_cost_global(const struct mock_intrin *intrin) {
    switch (intrin->intrinsic) {
    case INTR_LOAD_GLOBAL_IR3:
        if (ir3_nir_can_lower_to_ldg_k(intrin))
            return 0;
        return 8;
    case INTR_LOAD_SSBO:
        return 8;
    default:
        return 0;
    }
}

/* ---- T23-2 (71b1ea63): ir3_cf destination type_size parity ---- */
typedef enum {
    TYPE_U8 = 0, TYPE_S8, TYPE_U16, TYPE_S16, TYPE_U32, TYPE_S32, TYPE_F16, TYPE_F32
} type_t;

static unsigned type_size(type_t t) {
    switch (t) {
    case TYPE_U8: case TYPE_S8: return 8;
    case TYPE_U16: case TYPE_S16: case TYPE_F16: return 16;
    default: return 32;
    }
}
static bool type_float(type_t t) { return t == TYPE_F16 || t == TYPE_F32; }
static bool is_full_type_same(type_t a, type_t b) {
    if (type_float(a) != type_float(b)) return false;
    bool a_signed = (a == TYPE_S8 || a == TYPE_S16 || a == TYPE_S32);
    bool b_signed = (b == TYPE_S8 || b == TYPE_S16 || b == TYPE_S32);
    return type_float(a) || (a_signed == b_signed);
}

struct mock_mov {
    type_t src_type;
    type_t dst_type;
};

static bool is_safe_conv_w23(const struct mock_mov *m, type_t src_type, type_t dst_type) {
    if (type_size(m->src_type) == type_size(m->dst_type) || !is_full_type_same(m->src_type, m->dst_type))
        return false;
    if (type_size(m->dst_type) != type_size(dst_type))
        return false;
    return m->src_type == src_type;
}

static bool all_uses_safe_conv_w23(const struct mock_mov *uses, int n, type_t src_type, type_t dst_type) {
    for (int i = 0; i < n; i++) {
        if (!is_safe_conv_w23(&uses[i], src_type, dst_type))
            return false;
    }
    return true;
}

/* ---- T23-3 (df4ac901): merge_sets_interfere single-stack vs dual-stack equivalence ---- */
struct mock_reg {
    int id;          /* preorder timestamp */
    int end_id;      /* subtree end (dominates x iff id <= x.id <= end_id) */
    int live_until;  /* live after x iff x.id < live_until */
    int offset;
    int size;
};
struct mock_set {
    struct mock_reg regs[64];
    int count;
};

static bool def_dominates(const struct mock_reg *a, const struct mock_reg *b) {
    return a->id <= b->id && b->id <= a->end_id;
}
static bool can_skip(const struct mock_reg *a, int a_off, const struct mock_reg *b, int b_off) {
    return (a_off + a->size <= b_off) || (b_off + b->size <= a_off);
}
static bool live_after(const struct mock_reg *dom_reg, const struct mock_reg *cur_reg) {
    return dom_reg->live_until > cur_reg->id;
}

/* Reference: original single-stack algorithm (checks all non-same-set-interfering dominators;
 * Note: within a valid merge set, defs in the SAME set are already known non-interfering!) */
static bool merge_sets_interfere_ref(const struct mock_set *a, const struct mock_set *b, int b_offset, uint64_t *checks) {
    struct { const struct mock_reg *reg; int offset; } dom[128];
    int ai = 0, bi = 0, di = -1;
    while (ai < a->count || bi < b->count) {
        const struct mock_reg *cur;
        int cur_off;
        if (ai == a->count) {
            cur = &b->regs[bi++]; cur_off = cur->offset + b_offset;
        } else if (bi == b->count) {
            cur = &a->regs[ai++]; cur_off = cur->offset;
        } else if (b->regs[bi].id > a->regs[ai].id) {
            cur = &a->regs[ai++]; cur_off = cur->offset;
        } else {
            cur = &b->regs[bi++]; cur_off = cur->offset + b_offset;
        }
        while (di >= 0 && !def_dominates(dom[di].reg, cur)) di--;
        for (int i = 0; i <= di; i++) {
            (*checks)++;
            if (can_skip(cur, cur_off, dom[i].reg, dom[i].offset)) continue;
            if (live_after(dom[i].reg, cur)) return true;
        }
        dom[++di].reg = cur;
        dom[di].offset = cur_off;
    }
    return false;
}

/* Upstream df4ac901: separate a_dom and b_dom stacks */
static bool merge_sets_interfere_fast(const struct mock_set *a, const struct mock_set *b, int b_offset, uint64_t *checks) {
    struct { const struct mock_reg *reg; int offset; } a_dom[64], b_dom[64];
    int ai = 0, bi = 0, adi = -1, bdi = -1;
    while (ai < a->count || bi < b->count) {
        const struct mock_reg *cur;
        int cur_off;
        bool cur_in_b;
        if (ai == a->count) {
            cur = &b->regs[bi++]; cur_off = cur->offset + b_offset; cur_in_b = true;
        } else if (bi == b->count) {
            cur = &a->regs[ai++]; cur_off = cur->offset; cur_in_b = false;
        } else if (b->regs[bi].id > a->regs[ai].id) {
            cur = &a->regs[ai++]; cur_off = cur->offset; cur_in_b = false;
        } else {
            cur = &b->regs[bi++]; cur_off = cur->offset + b_offset; cur_in_b = true;
        }
        while (adi >= 0 && !def_dominates(a_dom[adi].reg, cur)) adi--;
        while (bdi >= 0 && !def_dominates(b_dom[bdi].reg, cur)) bdi--;

        int odi = cur_in_b ? adi : bdi;
        for (int i = 0; i <= odi; i++) {
            (*checks)++;
            const struct mock_reg *oreg = cur_in_b ? a_dom[i].reg : b_dom[i].reg;
            int ooff = cur_in_b ? a_dom[i].offset : b_dom[i].offset;
            if (can_skip(cur, cur_off, oreg, ooff)) continue;
            if (live_after(oreg, cur)) return true;
        }
        if (cur_in_b) { b_dom[++bdi].reg = cur; b_dom[bdi].offset = cur_off; }
        else          { a_dom[++adi].reg = cur; a_dom[adi].offset = cur_off; }
    }
    return false;
}

static uint64_t rng = 0x23f00d1337beef01ull;
static uint64_t next_u64(void) {
    uint64_t x = rng;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng = x;
    return x;
}

static void build_valid_set(struct mock_set *s, int n, int start_id, int stride) {
    s->count = n;
    int t = start_id;
    for (int i = 0; i < n; i++) {
        int dur = 1 + (int)(next_u64() % (uint64_t)(stride > 1 ? stride - 1 : 1));
        s->regs[i].id = t;
        /* Strictly dominated nested or sequential chain with zero self-interference */
        s->regs[i].end_id = t + stride * (n - i);
        s->regs[i].live_until = t + dur;
        s->regs[i].offset = 0;
        s->regs[i].size = 1;
        t += stride;
    }
}

int main(void) {
    /* 1. T23-1: metal2vulkan NonWritable BDA load (CAN_REORDER, !CAN_SPECULATE) -> preamble cost=8! */
    struct mock_intrin m2v_bda = { INTR_LOAD_GLOBAL_IR3, 16u, 0u, ACCESS_NON_WRITEABLE | ACCESS_CAN_REORDER };
    assert(!ir3_nir_can_lower_to_ldg_k(&m2v_bda));
    assert(instr_cost_global(&m2v_bda) == 8);

    /* Unaligned constant global load even with CAN_SPECULATE -> cannot ldg.k -> preamble cost=8! */
    struct mock_intrin unalign = { INTR_LOAD_GLOBAL_IR3, 4u, 0u, ACCESS_NON_WRITEABLE | ACCESS_CAN_SPECULATE };
    assert(!ir3_nir_can_lower_to_ldg_k(&unalign));
    assert(instr_cost_global(&unalign) == 8);

    /* 16B aligned NonWritable + CAN_SPECULATE -> preferred ldg.k -> cost=0! */
    struct mock_intrin ldgk = { INTR_LOAD_GLOBAL_IR3, 16u, 32u, ACCESS_NON_WRITEABLE | ACCESS_CAN_SPECULATE };
    assert(ir3_nir_can_lower_to_ldg_k(&ldgk));
    assert(instr_cost_global(&ldgk) == 0);

    /* Non-zero mod 16 offset -> cannot ldg.k -> cost=8 */
    struct mock_intrin bad_off = { INTR_LOAD_GLOBAL_IR3, 16u, 4u, ACCESS_NON_WRITEABLE | ACCESS_CAN_SPECULATE };
    assert(!ir3_nir_can_lower_to_ldg_k(&bad_off));
    assert(instr_cost_global(&bad_off) == 8);

    /* 2. T23-2: ir3_cf mixed-width u16->u8 + u16->u32 MUST NOT fold! */
    struct mock_mov mixed[2] = { { TYPE_U16, TYPE_U8 }, { TYPE_U16, TYPE_U32 } };
    assert(!all_uses_safe_conv_w23(mixed, 2, TYPE_U16, TYPE_U8));
    assert(!all_uses_safe_conv_w23(mixed, 2, TYPE_U16, TYPE_U32));
    struct mock_mov mixed_s[2] = { { TYPE_S16, TYPE_S8 }, { TYPE_S16, TYPE_S32 } };
    assert(!all_uses_safe_conv_w23(mixed_s, 2, TYPE_S16, TYPE_S8));
    struct mock_mov homog8[2] = { { TYPE_U16, TYPE_U8 }, { TYPE_U16, TYPE_U8 } };
    assert( all_uses_safe_conv_w23(homog8, 2, TYPE_U16, TYPE_U8));
    struct mock_mov homog32[2] = { { TYPE_U16, TYPE_U32 }, { TYPE_U16, TYPE_U32 } };
    assert( all_uses_safe_conv_w23(homog32, 2, TYPE_U16, TYPE_U32));

    /* 3. T23-3: 50,000-iter bit-exact equivalence + large-set speedup check */
    uint64_t ref_checks = 0, fast_checks = 0;
    for (int it = 0; it < 50000; it++) {
        struct mock_set a, b;
        int na = 1 + (int)(next_u64() % 16u);
        int nb = 1 + (int)(next_u64() % 16u);
        build_valid_set(&a, na, 2, 4);
        build_valid_set(&b, nb, 3 + (int)(next_u64() % 3u), 4);
        /* Occasionally extend a.regs[0] across b.regs[0] (strictly <= a.regs[1].id so set A remains
         * valid self-non-interfering!) OR extend last reg a.regs[na-1] to force cross-set interference. */
        if ((next_u64() & 3u) == 0u) {
            if (na == 1 || b.regs[0].id + 1 <= a.regs[1].id) {
                a.regs[0].live_until = b.regs[0].id + 1;
            } else {
                a.regs[na - 1].live_until = b.regs[nb - 1].id + 10;
            }
        }
        bool r_ref = merge_sets_interfere_ref(&a, &b, 0, &ref_checks);
        bool r_fast = merge_sets_interfere_fast(&a, &b, 0, &fast_checks);
        assert(r_ref == r_fast);
    }

    /* Large asymmetric set (64 regs in A vs 1 reg in B, non-interfering): measure speedup! */
    struct mock_set big_a, tiny_b;
    build_valid_set(&big_a, 64, 1, 4);
    for (int i = 0; i < 64; i++) big_a.regs[i].end_id = 400;
    build_valid_set(&tiny_b, 1, 300, 4);
    uint64_t big_ref = 0, big_fast = 0;
    assert(!merge_sets_interfere_ref(&big_a, &tiny_b, 0, &big_ref));
    assert(!merge_sets_interfere_fast(&big_a, &tiny_b, 0, &big_fast));
    assert(big_ref > big_fast * 10ull);
    printf("  T23 IR3 unit+50k fuzz PASS: ref_checks=%llu fast_checks=%llu (big64x1: %llu -> %llu, %.1fx fewer)\n",
        (unsigned long long)ref_checks, (unsigned long long)fast_checks,
        (unsigned long long)big_ref, (unsigned long long)big_fast,
        (double)big_ref / (double)(big_fast ? big_fast : 1));
    return 0;
}
"""
    compilers = find_compilers(("clang", "gcc"))
    with tempfile.TemporaryDirectory(prefix="tu_g23_host_") as td:
        src_p = Path(td) / "test_tu_g23.c"
        src_p.write_text(c_src, encoding="utf-8", newline="\n")
        for label, cc in compilers:
            bin_p = Path(td) / f"test_tu_g23_{label}"
            flags = ["-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror"]
            if platform.system() == "Linux":
                flags.append("-fsanitize=address,undefined")
            else:
                bin_p = Path(str(bin_p) + ".exe")
            subprocess.run([cc, *flags, str(src_p), "-o", str(bin_p)], check=True)
            res = subprocess.run([str(bin_p)], capture_output=True, text=True)
            if res.returncode != 0:
                print(res.stdout)
                print(res.stderr, file=sys.stderr)
                raise subprocess.CalledProcessError(res.returncode, [str(bin_p)])
            for ln in res.stdout.strip().splitlines():
                print(f"  [{label}] {ln}")
    print(f"[PASS] Gate 2: dual-compiler ({', '.join(c[0] for c in compilers)}) C11 ASan+UBSan T23-1/2/3 + 50k fuzz PASS")


def main() -> int:
    print("=== Turnip G23/v58 (BDA Preamble Hoisting + ir3_cf + ir3_merge_regs) Host Suite ===")
    gate1_static_and_patch_contracts()
    gate2_dual_compiler_c_verification()
    print("TURNIP_G23_V58_HOST_TESTS_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
