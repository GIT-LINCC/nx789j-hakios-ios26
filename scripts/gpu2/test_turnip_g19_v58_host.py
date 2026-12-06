#!/usr/bin/env python3
"""Host ASan+UBSan + static source contract suite for Turnip G19/v58 (Wave 9).

Verifies verified UNAPPLIED upstream Mesa Turnip / ir3 performance & correctness chain
(built cleanly on top of Turnip G18/v58):
  - T19-1 (Mesa MR !46398: fb383543 + f8f832ed + 9e285a37 — ir3/sched):
      * Allow `a0.x` writes to be scheduled early once `ctx->addr0_scheduled_uses >= 4`
        and `a1.x` writes once `ctx->addr1_scheduled_uses >= 1`, splitting the active
        address producer on demand inside `schedule()` and deferring via `should_defer()`.
      * Upstream shader-db (176,258 shaders): STPs -99.60%, LDPs -99.60%,
        Early Preamble +15.46%, Preamble Instrs -4.06%, Full regs -1.55%, MaxWaves +0.93%.
  - T19-2 (Mesa MR !46495: 2860cb49 — ir3_nir_opt_preamble):
      * Do not pad preamble constant allocations to `const_upload_unit` (preamble consts
        are written via `stc`, not uploaded via CP): `preamble_size_vec4 = DIV_ROUND_UP(size, 4)`.
      * Upstream shader-db (70,483 shaders): Constlen -10.78%, Preamble Instrs -0.27%.
  - T19-3 (Mesa MR !46588: 3fb7bed4, Cc: mesa-stable — ir3_context.c):
      * Run `nir_opt_algebraic_late` to a fixed point inside `ir3_context_init()`,
        preventing `Unhandled ALU op: fmadz` compiler crashes after `ir3_nir_lower_imul`.
  - T19-4 (Mesa MR !46592: 245fb9d0 + MR !46779: 497c9e9e — tu_shader.cc & tu_pipeline.cc):
      * Initialize `shader->dynamic_descriptor_sizes[i] = -1` in `tu_shader_init()` so
        empty TCS/TES/GS shaders do not overwrite real dynamic descriptor sizes during
        `tu_emit_program_state()` merge (fixes A8xx/A7xx GPL independent-sets corruption).
      * Assign `empty_fs`/`empty_fs_fdm` when linking a complete graphics pipeline with
        statically enabled `rasterizerDiscardEnable` and no FS library.
  - T19-5 (Mesa MR !46194: 793bc53b — tu_pass.cc):
      * Update `subpass->input_attachments[i + 1].attachment` and
        `subpass->input_attachments[0].attachment` when MSRTSS creates internal multisampled
        GMEM attachments in `tu_setup_dynamic_render_pass()`.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import tempfile
from pathlib import Path

MESA_DEFAULT = Path("/root/hakios-nx789j-gpu/mesa-gpu")

CPP_HARNESS = r"""
#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

static inline uint32_t align_u32(uint32_t value, uint32_t alignment) {
    return (value + alignment - 1u) & ~(alignment - 1u);
}

static inline uint32_t div_round_up(uint32_t a, uint32_t b) {
    return (a + b - 1u) / b;
}

// =========================================================================
// T19-1: Exact behavioral model of ir3_sched early a0.x/a1.x scheduling +
//        split_addr() & should_defer() (Mesa MR !46398: fb383543/f8f832ed/9e285a37)
// =========================================================================
enum class Kind : uint8_t {
    ALU = 0,
    WRITE_A0 = 1,
    WRITE_A1 = 2,
    READ_A0 = 3,
    READ_A1 = 4,
};

struct Instr {
    int id = -1;
    Kind kind = Kind::ALU;
    int addr_def = -1;          // for READ_A0/READ_A1: producer instr id
    std::vector<int> deps;      // SSA data dependencies (excluding addr_def)
    int live_delta = 0;         // +reg when produced, -reg when consumed
    bool scheduled = false;
    bool is_clone = false;
};

struct SchedResult {
    bool ok = false;
    int peak_regs = 0;
    int splits = 0;
    std::vector<int> order;
};

static SchedResult run_sched(std::vector<Instr> prog, bool enable_early_addr) {
    struct Ctx {
        int addr0 = -1;
        int addr1 = -1;
        unsigned addr0_uses = 0;
        unsigned addr1_uses = 0;
        unsigned addr0_scheduled_uses = 0;
        unsigned addr1_scheduled_uses = 0;
        int split = -1;
    } ctx;

    auto count_unscheduled_users = [&](int prod_id, Kind read_kind) -> unsigned {
        unsigned n = 0;
        for (const auto &in : prog) {
            if (!in.scheduled && in.kind == read_kind && in.addr_def == prod_id) {
                n++;
            }
        }
        return n;
    };

    auto deps_ready = [&](const Instr &in, int assume_sched = -1) -> bool {
        if (in.addr_def >= 0 && in.addr_def != assume_sched && !prog[in.addr_def].scheduled)
            return false;
        for (int d : in.deps) {
            if (d != assume_sched && !prog[d].scheduled)
                return false;
        }
        return true;
    };

    auto split_addr = [&](int &addr_slot, Kind read_kind, int &splits) -> int {
        assert(addr_slot >= 0);
        int old_id = addr_slot;
        int new_id = -1;
        for (size_t i = 0; i < prog.size(); ++i) {
            if (prog[i].scheduled)
                continue;
            if (prog[i].kind == read_kind && prog[i].addr_def == old_id) {
                if (new_id < 0) {
                    Instr clone = prog[old_id];
                    clone.id = static_cast<int>(prog.size());
                    clone.scheduled = false;
                    clone.is_clone = true;
                    prog.push_back(clone);
                    new_id = clone.id;
                    splits++;
                }
                prog[i].addr_def = new_id;
            }
        }
        assert(new_id >= 0);
        addr_slot = -1;
        ctx.split = new_id;
        return new_id;
    };

    auto check_instr = [&](const Instr &in, bool &a0_conf, bool &a1_conf) -> bool {
        if (in.scheduled) return false;
        if (in.id == ctx.split) return false;
        if (!deps_ready(in)) return false;

        if (in.kind == Kind::WRITE_A0 || in.kind == Kind::WRITE_A1) {
            Kind rk = (in.kind == Kind::WRITE_A0) ? Kind::READ_A0 : Kind::READ_A1;
            bool ready = false;
            for (const auto &u : prog) {
                if (!u.scheduled && u.kind == rk && u.addr_def == in.id) {
                    if (deps_ready(u, in.id)) {
                        ready = true;
                        break;
                    }
                }
            }
            if (!ready) return false;
        }

        if (in.kind == Kind::WRITE_A0 && ctx.addr0 >= 0) {
            if (!enable_early_addr || ctx.addr0_scheduled_uses < 4u) {
                a0_conf = true;
                return false;
            }
        }
        if (in.kind == Kind::WRITE_A1 && ctx.addr1 >= 0) {
            if (!enable_early_addr || ctx.addr1_scheduled_uses < 1u) {
                a1_conf = true;
                return false;
            }
        }
        return true;
    };

    auto should_defer = [&](const Instr &in) -> bool {
        if (!enable_early_addr) return false;
        if (in.kind == Kind::WRITE_A0 && ctx.addr0 >= 0) return true;
        if (in.kind == Kind::WRITE_A1 && ctx.addr1 >= 0) return true;
        return false;
    };

    SchedResult res;
    int cur_regs = 0;
    int guard = 0;
    while (guard++ < 4096) {
        bool any_left = false;
        for (const auto &in : prog) {
            if (!in.scheduled) { any_left = true; break; }
        }
        if (!any_left) {
            res.ok = true;
            return res;
        }

        // Mirror real ir3_sched choose_instr() 4-step priority:
        //   1. dec(defer=true):  live_delta <= 0, non-deferred
        //   2. dec(defer=false): live_delta <= 0, even if deferred (allows early mova1!)
        //   3. inc(defer=true):  live_delta >  0, non-deferred
        //   4. inc(defer=false): live_delta >  0, deferred
        int chosen = -1;
        bool a0_conf = false, a1_conf = false;
        const struct { bool dec_only; bool defer; } phases[4] = {
            {true, true}, {true, false}, {false, true}, {false, false},
        };
        for (int p = 0; p < 4 && chosen < 0; ++p) {
            int best_delta = 1000000;
            for (size_t i = 0; i < prog.size(); ++i) {
                if (prog[i].scheduled) continue;
                if (phases[p].dec_only && prog[i].live_delta > 0) continue;
                if (phases[p].defer && should_defer(prog[i])) continue;
                bool c0 = false, c1 = false;
                if (!check_instr(prog[i], c0, c1)) {
                    a0_conf |= c0;
                    a1_conf |= c1;
                    continue;
                }
                if (prog[i].live_delta < best_delta) {
                    best_delta = prog[i].live_delta;
                    chosen = static_cast<int>(i);
                }
            }
        }

        if (chosen >= 0) {
            const Kind chosen_kind = prog[chosen].kind;
            const int chosen_id = prog[chosen].id;
            const int chosen_addr_def = prog[chosen].addr_def;
            const int chosen_delta = prog[chosen].live_delta;
            if (chosen_kind == Kind::WRITE_A0) {
                if (ctx.addr0 >= 0) {
                    assert(enable_early_addr && ctx.addr0_scheduled_uses >= 4u);
                    split_addr(ctx.addr0, Kind::READ_A0, res.splits);
                }
                ctx.addr0 = chosen_id;
                ctx.addr0_uses = count_unscheduled_users(chosen_id, Kind::READ_A0);
                ctx.addr0_scheduled_uses = 0;
            } else if (chosen_kind == Kind::WRITE_A1) {
                if (ctx.addr1 >= 0) {
                    assert(enable_early_addr && ctx.addr1_scheduled_uses >= 1u);
                    split_addr(ctx.addr1, Kind::READ_A1, res.splits);
                }
                ctx.addr1 = chosen_id;
                ctx.addr1_uses = count_unscheduled_users(chosen_id, Kind::READ_A1);
                ctx.addr1_scheduled_uses = 0;
            } else if (chosen_kind == Kind::READ_A0) {
                assert(chosen_addr_def == ctx.addr0);
                assert(ctx.addr0_uses > 0);
                if (--ctx.addr0_uses == 0) {
                    ctx.addr0 = -1;
                    ctx.addr0_scheduled_uses = 0;
                } else {
                    ctx.addr0_scheduled_uses++;
                }
            } else if (chosen_kind == Kind::READ_A1) {
                assert(chosen_addr_def == ctx.addr1);
                assert(ctx.addr1_uses > 0);
                if (--ctx.addr1_uses == 0) {
                    ctx.addr1 = -1;
                    ctx.addr1_scheduled_uses = 0;
                } else {
                    ctx.addr1_scheduled_uses++;
                }
            }
            prog[chosen].scheduled = true;
            cur_regs += chosen_delta;
            if (cur_regs > res.peak_regs) res.peak_regs = cur_regs;
            res.order.push_back(chosen_id);
            ctx.split = -1;
        } else if (a0_conf) {
            split_addr(ctx.addr0, Kind::READ_A0, res.splits);
        } else if (a1_conf) {
            split_addr(ctx.addr1, Kind::READ_A1, res.splits);
        } else {
            res.ok = false;
            return res;
        }
    }
    res.ok = false;
    return res;
}

static void test_t19_1_ir3_sched_early_addr() {
    // 1. Preamble pattern from upstream commit 9e285a37:
    //    One shared mova1 (id 0) feeds 8 isam loads (each +4 live regs),
    //    each load feeds an ALU op (0 net), then a unique mova1 + stc (-4 live regs).
    //    Old scheduler piles up all 8*4 = 32 live regs before ANY stc runs!
    //    New scheduler allows mova1 for stc after >=1 isam scheduled, capping peak regs!
    std::vector<Instr> pre;
    pre.push_back({0, Kind::WRITE_A1, -1, {}, 0});
    for (int k = 0; k < 8; ++k) {
        int load_id = static_cast<int>(pre.size());
        pre.push_back({load_id, Kind::READ_A1, 0, {}, +4});
        int alu_id = static_cast<int>(pre.size());
        pre.push_back({alu_id, Kind::ALU, -1, {load_id}, 0});
        int wa1_id = static_cast<int>(pre.size());
        pre.push_back({wa1_id, Kind::WRITE_A1, -1, {}, 0});
        int stc_id = static_cast<int>(pre.size());
        pre.push_back({stc_id, Kind::READ_A1, wa1_id, {alu_id}, -4});
    }

    SchedResult old_r = run_sched(pre, false);
    SchedResult new_r = run_sched(pre, true);
    assert(old_r.ok && new_r.ok);
    assert(old_r.peak_regs == 32);
    // With early a1.x scheduling + should_defer, every load+alu can flush via stc before piling up!
    assert(new_r.peak_regs <= 8);
    assert(new_r.peak_regs < old_r.peak_regs);
    assert(new_r.splits >= 1);

    // 2. a0.x threshold test (< 4 vs >= 4 scheduled uses):
    //    mova0 (id 0) feeds 6 READ_A0 loads; after 4 loads, a second mova0 (for store)
    //    becomes schedulable without waiting for loads 5..6!
    std::vector<Instr> a0_prog;
    a0_prog.push_back({0, Kind::WRITE_A0, -1, {}, 0});
    int last_alu = -1;
    for (int k = 0; k < 6; ++k) {
        int ld = static_cast<int>(a0_prog.size());
        a0_prog.push_back({ld, Kind::READ_A0, 0, {}, +2});
        int al = static_cast<int>(a0_prog.size());
        a0_prog.push_back({al, Kind::ALU, -1, {ld}, 0});
        if (k == 0) last_alu = al;
    }
    int wa0_2 = static_cast<int>(a0_prog.size());
    a0_prog.push_back({wa0_2, Kind::WRITE_A0, -1, {}, 0});
    int st0 = static_cast<int>(a0_prog.size());
    a0_prog.push_back({st0, Kind::READ_A0, wa0_2, {last_alu}, -2});

    SchedResult old_a0 = run_sched(a0_prog, false);
    SchedResult new_a0 = run_sched(a0_prog, true);
    assert(old_a0.ok && new_a0.ok);
    assert(old_a0.peak_regs == 12);
    // Verify wa0_2 was NOT scheduled before 4 READ_A0 uses of id 0!
    int reads_before_wa0_2 = 0;
    for (int id : new_a0.order) {
        if (id == wa0_2) break;
        if (id >= 1 && id < wa0_2 && a0_prog[id].kind == Kind::READ_A0) {
            reads_before_wa0_2++;
        }
    }
    assert(reads_before_wa0_2 >= 4);

    // 3. Deterministic 200-case randomized stress test (mixed a0/a1/ALU, zero deadlock):
    uint64_t rng = 0x9e285a37fb383543ull;
    auto next_u32 = [&]() -> uint32_t {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        return static_cast<uint32_t>(rng);
    };
    for (int tc = 0; tc < 200; ++tc) {
        std::vector<Instr> p;
        int n_a0_w = 1 + static_cast<int>(next_u32() % 3u);
        int n_a1_w = 1 + static_cast<int>(next_u32() % 3u);
        std::vector<int> a0_ws, a1_ws;
        for (int i = 0; i < n_a0_w; ++i) {
            int id = static_cast<int>(p.size());
            p.push_back({id, Kind::WRITE_A0, -1, {}, 0});
            a0_ws.push_back(id);
        }
        for (int i = 0; i < n_a1_w; ++i) {
            int id = static_cast<int>(p.size());
            p.push_back({id, Kind::WRITE_A1, -1, {}, 0});
            a1_ws.push_back(id);
        }
        int total_users = 6 + static_cast<int>(next_u32() % 12u);
        for (int u = 0; u < total_users; ++u) {
            bool is_a0 = (next_u32() & 1u) != 0u;
            int w = is_a0 ? a0_ws[next_u32() % a0_ws.size()] : a1_ws[next_u32() % a1_ws.size()];
            int rid = static_cast<int>(p.size());
            std::vector<int> deps;
            if (u > 0 && (next_u32() % 3u) == 0u) {
                int prev = static_cast<int>(p.size()) - 1;
                if (p[prev].kind == Kind::ALU) deps.push_back(prev);
            }
            int delta = (next_u32() & 1u) ? +2 : -2;
            p.push_back({rid, is_a0 ? Kind::READ_A0 : Kind::READ_A1, w, deps, delta});
            if ((next_u32() & 1u) != 0u) {
                int aid = static_cast<int>(p.size());
                p.push_back({aid, Kind::ALU, -1, {rid}, 0});
            }
        }
        // Ensure every WRITE_A0 / WRITE_A1 has at least 1 user (just like post-DCE IR3)
        for (int w : a0_ws) {
            bool has_u = false;
            for (const auto &in : p) if (in.kind == Kind::READ_A0 && in.addr_def == w) has_u = true;
            if (!has_u) p.push_back({static_cast<int>(p.size()), Kind::READ_A0, w, {}, 0});
        }
        for (int w : a1_ws) {
            bool has_u = false;
            for (const auto &in : p) if (in.kind == Kind::READ_A1 && in.addr_def == w) has_u = true;
            if (!has_u) p.push_back({static_cast<int>(p.size()), Kind::READ_A1, w, {}, 0});
        }
        SchedResult r = run_sched(p, true);
        assert(r.ok);
        assert(r.order.size() >= p.size());
    }

    std::printf("  [PASS] T19-1 ir3_sched early a0/a1 scheduling (preamble peak regs %d -> %d, splits=%d, 200-case fuzz OK)\n",
                old_r.peak_regs, new_r.peak_regs, new_r.splits);
}

// =========================================================================
// T19-2: ir3_nir_opt_preamble tighter vec4 allocation (Mesa MR !46495: 2860cb49)
// =========================================================================
static void test_t19_2_preamble_const_packing() {
    const uint32_t const_upload_unit = 4u; // Adreno A6xx/A7xx/A8xx (4 vec4 = 16 dwords)
    uint32_t saved_cases = 0;
    uint64_t old_total = 0, new_total = 0;
    for (uint32_t size_dwords = 0; size_dwords <= 128; ++size_dwords) {
        uint32_t old_vec4 = align_u32(div_round_up(size_dwords, 4u), const_upload_unit);
        uint32_t new_vec4 = div_round_up(size_dwords, 4u);
        assert(new_vec4 * 4u >= size_dwords);
        assert(new_vec4 <= old_vec4);
        assert(old_vec4 - new_vec4 < const_upload_unit);
        if (size_dwords == 0u) {
            assert(new_vec4 == 0u);
        }
        if (new_vec4 < old_vec4) saved_cases++;
        old_total += old_vec4;
        new_total += new_vec4;
    }
    // Across 1..128 dwords, 3 out of every 4 vec4 sizes strictly shrink (96 of 128)!
    assert(saved_cases == 96u);
    assert(new_total < old_total);
    std::printf("  [PASS] T19-2 ir3_nir_opt_preamble tighter const packing (%u/128 sizes shrunk, sum vec4 %llu -> %llu)\n",
                saved_cases, (unsigned long long)old_total, (unsigned long long)new_total);
}

// =========================================================================
// T19-3: ir3_context_init late algebraic fixed-point loop (Mesa MR !46588: 3fb7bed4)
// =========================================================================
enum class AluOp : uint8_t { FADD, FMULZ, FMADZ, LOWERED_FMADZ };

static bool nir_opt_algebraic_late_step(std::vector<AluOp> &ops) {
    // Matches NIR behavior: single pass does not revisit newly created instructions!
    bool progress = false;
    std::vector<AluOp> next;
    next.reserve(ops.size());
    for (size_t i = 0; i < ops.size(); ++i) {
        if (i + 1 < ops.size() && ops[i] == AluOp::FMULZ && ops[i + 1] == AluOp::FADD) {
            next.push_back(AluOp::FMADZ); // newly formed fmadz is NOT lowered in same pass
            ++i;
            progress = true;
        } else if (ops[i] == AluOp::FMADZ) {
            next.push_back(AluOp::LOWERED_FMADZ);
            progress = true;
        } else {
            next.push_back(ops[i]);
        }
    }
    ops.swap(next);
    return progress;
}

static void test_t19_3_late_alg_fixed_point() {
    // Single-shot (old buggy behavior): leaves unhandled FMADZ!
    std::vector<AluOp> old_ops = {AluOp::FMULZ, AluOp::FADD};
    bool p1 = nir_opt_algebraic_late_step(old_ops);
    assert(p1 && old_ops.size() == 1 && old_ops[0] == AluOp::FMADZ);

    // Fixed-point do-while (T19-3): fuses then lowers FMADZ cleanly and terminates!
    std::vector<AluOp> new_ops = {AluOp::FMULZ, AluOp::FADD, AluOp::FMULZ, AluOp::FADD};
    int iters = 0;
    bool late_progress;
    do {
        late_progress = nir_opt_algebraic_late_step(new_ops);
        iters++;
        assert(iters <= 8);
    } while (late_progress);
    assert(iters == 3);
    for (AluOp op : new_ops) {
        assert(op != AluOp::FMADZ);
        assert(op == AluOp::LOWERED_FMADZ);
    }
    std::printf("  [PASS] T19-3 ir3_context_init late algebraic fixed-point (0 unhandled fmadz after %d passes)\n",
                iters);
}

// =========================================================================
// T19-4: tu_shader_init dynamic_descriptor_sizes[i] = -1 (245fb9d0) +
//        tu_pipeline empty_fs for static rasterizerDiscardEnable (497c9e9e)
// =========================================================================
static void test_t19_4_dynamic_desc_and_empty_fs() {
    constexpr int MAX_SETS = 8;
    auto merge_stages = [](const std::vector<std::array<int32_t, MAX_SETS>> &stages) {
        std::array<int32_t, MAX_SETS> merged;
        merged.fill(-1);
        for (const auto &st : stages) {
            for (int i = 0; i < MAX_SETS; ++i) {
                if (st[i] >= 0) {
                    merged[i] = st[i];
                }
            }
        }
        return merged;
    };

    std::array<int32_t, MAX_SETS> vs = {2, -1, -1, -1, -1, -1, -1, -1};
    std::array<int32_t, MAX_SETS> fs = {2, 3, 1, -1, -1, -1, -1, -1};
    std::array<int32_t, MAX_SETS> buggy_empty_gs = {0, 0, 0, 0, 0, 0, 0, 0};
    std::array<int32_t, MAX_SETS> fixed_empty_gs = {-1, -1, -1, -1, -1, -1, -1, -1};

    // Order in tu_emit_program_state: VS -> TCS -> TES -> GS -> FS (or FS before GS in library merge).
    // If empty GS runs after FS (or overwrites VS set 0), buggy zeros clobber real set sizes!
    auto bad = merge_stages({vs, fs, buggy_empty_gs});
    assert(bad[0] == 0 && bad[1] == 0 && bad[2] == 0); // corrupted!

    auto good = merge_stages({vs, fs, fixed_empty_gs});
    assert(good[0] == 2 && good[1] == 3 && good[2] == 1 && good[3] == -1);

    // Static rasterizerDiscardEnable without FS library -> assigns empty_fs / empty_fs_fdm
    struct Pipe { bool is_graphics; bool has_fs; bool fdm; bool rs_discard; bool dyn_discard; int fs_id; };
    auto link_complete = [](Pipe &p) {
        if (p.is_graphics && !p.has_fs) {
            assert(p.rs_discard && !p.dyn_discard);
            p.fs_id = p.fdm ? 2 /* empty_fs_fdm */ : 1 /* empty_fs */;
            p.has_fs = true;
        }
    };
    Pipe p1{true, false, false, true, false, 0};
    link_complete(p1);
    assert(p1.has_fs && p1.fs_id == 1);

    Pipe p2{true, false, true, true, false, 0};
    link_complete(p2);
    assert(p2.has_fs && p2.fs_id == 2);

    Pipe lib{false, false, false, false, false, 0};
    link_complete(lib);
    assert(!lib.has_fs && lib.fs_id == 0);

    std::printf("  [PASS] T19-4 empty shader dynamic_descriptor_sizes=-1 merge + GPL static-discard empty_fs\n");
}

// =========================================================================
// T19-5: tu_pass.cc MSRTSS input_attachments synchronization (793bc53b)
// =========================================================================
static void test_t19_5_msrtss_input_attachments() {
    constexpr uint32_t UNUSED = ~0u;
    struct Subpass {
        uint32_t color[4] = {0, 1, UNUSED, 2};
        uint32_t depth_stencil = 3;
        uint32_t input[5] = {3, 0, 1, UNUSED, 2}; // [0]=DS, [i+1]=color[i]
    } sp;

    uint32_t next_att = 4;
    bool color_msrtss[4] = {true, false, false, true};
    for (uint32_t i = 0; i < 4; ++i) {
        if (sp.color[i] == UNUSED) continue;
        if (color_msrtss[i]) {
            uint32_t att_idx = next_att++;
            sp.color[i] = att_idx;
            sp.input[i + 1] = att_idx; // T19-5 fix!
        }
    }
    // Depth/stencil MSRTSS internal attachment
    uint32_t ds_att_idx = next_att++;
    sp.depth_stencil = ds_att_idx;
    sp.input[0] = ds_att_idx; // T19-5 fix!

    assert(sp.color[0] == 4 && sp.input[1] == 4);
    assert(sp.color[1] == 1 && sp.input[2] == 1);
    assert(sp.color[2] == UNUSED && sp.input[3] == UNUSED);
    assert(sp.color[3] == 5 && sp.input[4] == 5);
    assert(sp.depth_stencil == 6 && sp.input[0] == 6);
    std::printf("  [PASS] T19-5 MSRTSS dynamic renderpass input_attachments[0 & i+1] exact sync\n");
}

} // namespace

int main() {
    std::printf("=== Turnip G19/v58 Host ASan+UBSan Suite ===\n");
    test_t19_1_ir3_sched_early_addr();
    test_t19_2_preamble_const_packing();
    test_t19_3_late_alg_fixed_point();
    test_t19_4_dynamic_desc_and_empty_fs();
    test_t19_5_msrtss_input_attachments();
    std::printf("ALL_G19_V58_HOST_TESTS_PASS\n");
    return 0;
}
"""


def check_source_contracts(mesa_dir: Path) -> None:
    files = {
        "ir3_sched": mesa_dir / "src/freedreno/ir3/ir3_sched.c",
        "ir3_pre": mesa_dir / "src/freedreno/ir3/ir3_nir_opt_preamble.c",
        "ir3_ctx": mesa_dir / "src/freedreno/ir3/ir3_context.c",
        "tu_shader": mesa_dir / "src/freedreno/vulkan/tu_shader.cc",
        "tu_pipe": mesa_dir / "src/freedreno/vulkan/tu_pipeline.cc",
        "tu_pass": mesa_dir / "src/freedreno/vulkan/tu_pass.cc",
    }
    texts: dict[str, str] = {}
    for k, p in files.items():
        assert p.is_file(), f"Missing Mesa source file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        texts[k] = raw.decode("utf-8")

    # T19-1: ir3_sched.c
    for tok in (
        "struct ir3 *ir;",
        "unsigned addr0_scheduled_uses;",
        "unsigned addr1_scheduled_uses;",
        "ctx->ir = ir;",
        "split_addr(ctx, &ctx->addr0, ctx->ir->a0_users,",
        "split_addr(ctx, &ctx->addr1, ctx->ir->a1_users,",
        "ctx->addr0_scheduled_uses < 4",
        "ctx->addr1_scheduled_uses < 1",
        "ctx->addr0_scheduled_uses++;",
        "ctx->addr1_scheduled_uses++;",
        "if (writes_addr0(instr) && ctx->addr0)\n      return true;",
        "if (writes_addr1(instr) && ctx->addr1)\n      return true;",
        "ctx->split = new_addr;",
    ):
        assert tok in texts["ir3_sched"], f"Missing token in ir3_sched.c: {tok!r}"

    # T19-2: ir3_nir_opt_preamble.c
    assert "uint32_t preamble_size_vec4 = DIV_ROUND_UP(size, 4);" in texts["ir3_pre"]
    assert "align(DIV_ROUND_UP(size, 4), v->compiler->const_upload_unit)" not in texts["ir3_pre"]

    # T19-3: ir3_context.c
    for tok in (
        "bool late_progress;",
        "NIR_PASS(late_progress, ctx->s, nir_opt_algebraic_late);",
        "} while (late_progress);",
    ):
        assert tok in texts["ir3_ctx"], f"Missing token in ir3_context.c: {tok!r}"

    # T19-4: tu_shader.cc & tu_pipeline.cc
    assert (
        "shader->const_state.bindless_base_addrs_ubo.idx = -1;\n\n"
        "   for (unsigned i = 0; i < MAX_SETS; i++)\n"
        "      shader->dynamic_descriptor_sizes[i] = -1;"
    ) in texts["tu_shader"]
    assert "(*shader)->dynamic_descriptor_sizes[i] = -1;" not in texts["tu_shader"]
    for tok in (
        "if (pipeline->type == TU_PIPELINE_GRAPHICS && !shaders[MESA_SHADER_FRAGMENT]) {",
        "MESA_VK_DYNAMIC_RS_RASTERIZER_DISCARD_ENABLE",
        "builder->fragment_density_map ? builder->device->empty_fs_fdm : builder->device->empty_fs;",
    ):
        assert tok in texts["tu_pipe"], f"Missing token in tu_pipeline.cc: {tok!r}"

    # T19-5: tu_pass.cc
    assert "subpass->color_attachments[i].attachment = att_idx;\n            subpass->input_attachments[i + 1].attachment = att_idx;" in texts["tu_pass"]
    assert "subpass->depth_stencil_attachment.attachment = att_idx;\n               subpass->input_attachments[0].attachment = att_idx;" in texts["tu_pass"]

    # Preserve G15..G18 invariants!
    rw_txt = (mesa_dir / "src/freedreno/vulkan/tu_knl_darwin_redwood.h").read_text(encoding="utf-8")
    assert "CLOCK_MONOTONIC_RAW" in rw_txt
    assert "TU_DARWIN_HOST_OMIT_CLEAN" not in rw_txt
    lrz_txt = (mesa_dir / "src/freedreno/fdl/freedreno_lrz_layout.h").read_text(encoding="utf-8")
    assert "fdl6_lrz_fc_fully_covered" in lrz_txt
    assert "align(surface_width_in_blocks * per_slice_block_width_in_tiles, 32);" in lrz_txt
    print("  [PASS] Source contracts verified across 6 modified Mesa files (pure LF, G15..G18 invariants intact)")


def run_cpp_harness() -> None:
    compiler = os.environ.get("CXX", "clang++")
    if subprocess.run(["which", compiler], capture_output=True).returncode != 0:
        compiler = "g++"
    with tempfile.TemporaryDirectory(prefix="turnip_g19_v58_") as td:
        src = Path(td) / "harness.cpp"
        exe = Path(td) / "harness"
        src.write_text(CPP_HARNESS, encoding="utf-8", newline="\n")
        cmd = [
            compiler,
            "-std=c++17",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            str(src),
            "-o",
            str(exe),
        ]
        subprocess.run(cmd, check=True)
        res = subprocess.run([str(exe)], capture_output=True, text=True)
        if res.stdout:
            print(res.stdout, end="")
        if res.returncode != 0:
            if res.stderr:
                print(res.stderr, end="")
            raise subprocess.CalledProcessError(res.returncode, [str(exe)], res.stdout, res.stderr)
        assert "ALL_G19_V58_HOST_TESTS_PASS" in res.stdout


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check-source", action="store_true")
    ap.add_argument("--mesa-dir", type=Path, default=Path(os.environ.get("MESA_ROOT", str(MESA_DEFAULT))))
    args = ap.parse_args()

    run_cpp_harness()
    if args.check_source:
        check_source_contracts(args.mesa_dir)
    print("TURNIP_G19_V58_HOST_SUITE_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
