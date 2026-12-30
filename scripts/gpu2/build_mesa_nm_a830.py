#!/usr/bin/env python3
"""Reproducible isolated Mesa 85fda3b36405 compiler static-archive builder for NativeMetal A830.

Clones pristine `/root/hakios-nx789j/mesa-t135` into `/root/hakios-nx789j-nm/mesa-nm`
(NEVER modifies `mesa-t135`, `build-turnip-t135`, or Turnip `mesa-gpu` / `build-turnip-gpu1`)
and layers ONLY verified, generic, upstream-aligned Adreno 830 compiler optimizations:

  1. Upstream `UniXNU/NativeMetal PR #154` (`patches/gpu2/pr154-mesa-85fda-ir3-opt.patch`):
     - `ir3_compiler_nir.c`, `ir3_context.h`: `ir3_use_salu()` restricts SALU to preambles
     - `ir3_nir.c`, `ir3_nir.h`: `ir3_nir_cap_icache_loop_unroll`
     - `ir3_postsched.c`: repeat-aware step decay, live-out delay seeding, disjoint CONST_W relaxation
     - `ir3_ra.c`: WAR hazard cooldown (`war_cooldown` / `shared_war_cooldown`)
     - `ir3_rpt.c`: `coalesce_adj_rpt` + `coalesce_adj_stc` (with inline-nop preservation)
     - `ir3_sched.c`: `ir3_sched_set_tight_sy_cap`
  2. Verified Upstream Mesa + A830 `ir3` / `nir` compiler fixes:
     - `T16-3` (`ir3.h`): local atomics produce `(ss)` instead of `(sy)`, non-ALU `ldc.u` no `(ss)`
     - `T16-4` + `T26-1` (`ir3.h`, `ir3.c`, `ir3_ra.c`): Adreno 830 true 32-wave occupancy + A8XX FS wave-pair
     - `T26-3` (`ir3_a6xx.c`): unsigned 32-bit const global offset (`16f569e2`)
     - `ir3_legalize.c` jump sync preserve, `ir3_nir_imul.py` `umad24`, `ir3_sched.c` addr0/addr1 unblock
     - Mesa MR `!44144` (`nir_lower_subgroups.c`), MR `!44365` (`nir_lower_idiv.c`/`nir.h`), MR `!44724` (`.lower_quad_vote`)
  3. Verified Generic A830 Compute NIR passes (strictly excluding Turnip BDA hacks, `G35b` double-threadsize, `G38a`):
     - `G29/v66` + `G34/v78` + `G35a`: `ir3_nir_opt_runtime_unroll` (4x unroll + safe RO_SSBO / shared-tile guard flattening + strict FP rejection)
     - `G36a`: >4 KiB shared-memory offset 4 KiB anchor reassociation
     - `G39b`: paired `(idiv, irem)` / `(udiv, umod)` quotient reuse
     - `G41a`: provably non-wrapping narrow-integer loop IV unmasking (`ir3_nir_opt_masked_iv`)

Builds ONLY the 11 static compiler archives linked by `build_nativemetal_a830.py` into
`/root/hakios-nx789j-nm/build-mesa-nm`.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
PR154_PATCH = REPO_ROOT / "patches" / "gpu2" / "pr154-mesa-85fda-ir3-opt.patch"
EXPORTED_PATCH = REPO_ROOT / "patches" / "gpu2" / "nm-a830-mesa-85fda-opt.patch"

MESA_TARGETS = (
    "src/freedreno/ir3/libfreedreno_ir3.a",
    "src/freedreno/isa/libir3encode.a",
    "src/freedreno/isa/libir3decode.a",
    "src/freedreno/common/libfreedreno_common.a",
    "src/compiler/nir/libnir.a",
    "src/compiler/isaspec/libisaspec.a",
    "src/compiler/libcompiler.a",
    "src/util/libmesa_util.a",
    "src/c11/impl/libmesa_util_c11.a",
    "src/util/libmesa_util_simd.a",
    "src/util/blake3/libblake3.a",
)

REMOTE_PATCHER_PY = r'''
import pathlib
import subprocess
import sys

MESA_T135 = pathlib.Path("/root/hakios-nx789j/mesa-t135")
MESA_GPU = pathlib.Path("/root/hakios-nx789j-gpu/mesa-gpu")
MESA_NM = pathlib.Path("/root/hakios-nx789j-nm/mesa-nm")
PR154 = pathlib.Path("/root/hakios-nx789j-nm/pr154-mesa-85fda-ir3-opt.patch")

def replace_once(text: str, old: str, new: str, label: str) -> str:
    n = text.count(old)
    if n != 1:
        raise RuntimeError(f"{label}: expected 1 match, got {n}")
    return text.replace(old, new, 1)

def run(cmd, cwd=None):
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=cwd, check=True)

# 1. Apply upstream PR #154 verbatim first
run(["git", "apply", "--whitespace=nowarn", str(PR154)], cwd=MESA_NM)

# 2. Copy self-contained clean upstream/A830 files verbatim from verified mesa-gpu
for rel in (
    "src/freedreno/ir3/ir3.h",
    "src/freedreno/ir3/ir3.c",
    "src/freedreno/ir3/ir3_a6xx.c",
    "src/freedreno/ir3/ir3_legalize.c",
    "src/freedreno/ir3/ir3_nir_imul.py",
    "src/compiler/nir/nir_lower_subgroups.c",
    "src/compiler/nir/nir_lower_idiv.c",
    "src/compiler/nir/nir.h",
):
    src_data = (MESA_GPU / rel).read_bytes()
    (MESA_NM / rel).write_bytes(src_data)
    print(f"[copy] {rel} ({len(src_data)} B)")

# 2b. Allow NM_IR3_A830_MAX_WAVES as primary env override alongside TU_IR3_A830_MAX_WAVES in ir3.c
ir3_c = (MESA_NM / "src/freedreno/ir3/ir3.c").read_text("utf-8")
ir3_c = replace_once(
    ir3_c,
    '      const char *e = getenv("TU_IR3_A830_MAX_WAVES");',
    '      const char *e = getenv("NM_IR3_A830_MAX_WAVES");\n'
    '      if (!e || !*e) e = getenv("TU_IR3_A830_MAX_WAVES");',
    "ir3.c NM_IR3_A830_MAX_WAVES",
)
(MESA_NM / "src/freedreno/ir3/ir3.c").write_text(ir3_c, "utf-8", newline="\n")

# 3. Layer T16-4 + T26-1 onto PR#154-patched ir3_ra.c (non-overlapping regions)
ir3_ra = (MESA_NM / "src/freedreno/ir3/ir3_ra.c").read_text("utf-8")
ir3_ra = replace_once(
    ir3_ra,
    """   unsigned reg_dependent_max_waves = ir3_get_reg_dependent_max_waves(
      v->compiler, reg_count, double_threadsize);""",
    """   unsigned reg_dependent_max_waves = ir3_get_reg_dependent_max_waves(
      v->compiler, v->type, reg_count, double_threadsize);""",
    "ir3_ra.c stage param 1",
)
ir3_ra = replace_once(
    ir3_ra,
    """          ir3_get_reg_dependent_max_waves(v->compiler, target,
                                          double_threadsize) >= target_waves)""",
    """          ir3_get_reg_dependent_max_waves(v->compiler, v->type, target,
                                          double_threadsize) >= target_waves)""",
    "ir3_ra.c stage param 2",
)
ir3_ra = replace_once(
    ir3_ra,
    """   /* Account for the base register, which needs to be available everywhere. */
   limit->full += 2;

   ralloc_free(ctx);""",
    """   /* Account for the base register, which needs to be available everywhere. */
   limit->full += 2;

   /* Upstream Mesa 93cf589e / T16-4: round full register footprint to vec4 units. */
   limit->full = ALIGN_POT(limit->full, 2 * 4);

   ralloc_free(ctx);""",
    "ir3_ra.c T16-4 align",
)
ir3_ra = replace_once(
    ir3_ra,
    """   ctx->full.size = calc_target_full_pressure(v, max_pressure.full);
   assert(ctx->full.size <= RA_FULL_SIZE);
   d("full size: %u", ctx->full.size);""",
    """   ctx->full.size = calc_target_full_pressure(v, max_pressure.full);
   assert(ctx->full.size <= RA_FULL_SIZE);
   assert(ctx->full.size >= max_pressure.full);
   d("full size: %u", ctx->full.size);""",
    "ir3_ra.c T16-4 assert",
)
(MESA_NM / "src/freedreno/ir3/ir3_ra.c").write_text(ir3_ra, "utf-8", newline="\n")

# 4. Layer upstream ir3_sched.c addr0/addr1 unblock onto PR#154-patched ir3_sched.c
sched_gpu = (MESA_GPU / "src/freedreno/ir3/ir3_sched.c").read_text("utf-8")
sched_gpu = replace_once(
    sched_gpu,
    """#include "ir3.h"
#include "ir3_compiler.h"
""",
    """#include "ir3.h"
#include "ir3_compiler.h"

static _Thread_local int ir3_tight_sy_cap = 0;

void ir3_sched_set_tight_sy_cap(int cap);
void ir3_sched_set_tight_sy_cap(int cap)
{
   ir3_tight_sy_cap = (cap > 0) ? cap : 0;
}
""",
    "ir3_sched.c PR#154 tight_sy_cap decl",
)
sched_gpu = replace_once(
    sched_gpu,
    "   if (ctx->sy_index - ctx->first_outstanding_sy_index >= 8 && is_sy_producer(instr))",
    "   int sy_cap = (ir3_tight_sy_cap > 0) ? ir3_tight_sy_cap : 8;\n"
    "   if (ctx->sy_index - ctx->first_outstanding_sy_index >= sy_cap && is_sy_producer(instr))",
    "ir3_sched.c PR#154 tight_sy_cap use",
)
(MESA_NM / "src/freedreno/ir3/ir3_sched.c").write_text(sched_gpu, "utf-8", newline="\n")

# 5. Layer clean generic A830 Compute NIR passes (G36a, G41a, G39b, MR !44365, MR !44724,
#    G29/v66 + G34/v78 + G35a) onto PR#154-patched ir3_nir.c (EXCLUDING G35b, G38a, lower_draw_id!)
gpu_nir = (MESA_GPU / "src/freedreno/ir3/ir3_nir.c").read_text("utf-8")
nm_nir = (MESA_NM / "src/freedreno/ir3/ir3_nir.c").read_text("utf-8")

# Extract Block A: G36a/G41a/G39b helper functions from mesa-gpu
a_start = gpu_nir.index("/* G36a/v80: Reassociate >4 KiB compute shared-memory offsets")
a_end = gpu_nir.index("\nbool\nir3_optimize_loop(", a_start)
block_a = gpu_nir[a_start:a_end]
# Remove G39a ir3_cs_no_spec_sfu_enabled (unused since we keep expensive_alu_ok=true)
g39a_start = block_a.index("/* G39a: Opt-in compute-shader")
g39a_end = block_a.index("/* G39b: Reuse quotient")
block_a = block_a[:g39a_start] + block_a[g39a_end:]

# Extract Block B: G29/v66 + G34/v78 + G35a ir3_nir_opt_runtime_unroll from mesa-gpu (skip lower_draw_id!)
b_start = gpu_nir.index("/* G29/v66: Runtime 4x loop unrolling")
b_end = gpu_nir.index("\nvoid\nir3_nir_lower_variant(", b_start)
block_b = gpu_nir[b_start:b_end]
# Support NM_RUNTIME_UNROLL kill-switch alongside TU_RUNTIME_UNROLL
block_b = replace_once(
    block_b,
    '      const char *env = getenv("TU_RUNTIME_UNROLL");',
    '      const char *env = getenv("NM_RUNTIME_UNROLL");\n'
    '      if (!env || !*env) env = getenv("TU_RUNTIME_UNROLL");',
    "ir3_nir.c NM_RUNTIME_UNROLL",
)

# Insert Block A right before ir3_optimize_loop (after PR#154's ir3_nir_cap_icache_loop_unroll)
nm_nir = replace_once(
    nm_nir,
    "\nbool\nir3_optimize_loop(",
    "\n" + block_a + "\nbool\nir3_optimize_loop(",
    "ir3_nir.c insert block_a",
)

# Wire G36a shared-offset reassociation inside ir3_optimize_loop
nm_nir = replace_once(
    nm_nir,
    """      /* Remove unused components from IO loads. */
      progress |= OPT(s, nir_opt_shrink_vectors, true);""",
    """      /* Remove unused components from IO loads. */
      progress |= OPT(s, nir_opt_shrink_vectors, true);

      if (mesa_shader_stage_is_compute(s->info.stage) &&
          s->info.shared_size > ((1u << 12) - 1u)) {
         progress |= OPT(s, ir3_nir_reassociate_shared_offsets);
      }""",
    "ir3_nir.c wire G36a",
)

# Wire G41a masked-IV right before PR#154's ir3_nir_cap_icache_loop_unroll
nm_nir = replace_once(
    nm_nir,
    """      OPT(s, ir3_nir_cap_icache_loop_unroll);
      progress |= OPT(s, nir_opt_loop_unroll);""",
    """      if (ir3_opt_masked_iv_enabled()) {
         if (OPT(s, ir3_nir_opt_masked_iv)) {
            progress |= true;
            OPT(s, nir_opt_copy_prop);
            OPT(s, nir_opt_dce);
         }
      }
      OPT(s, ir3_nir_cap_icache_loop_unroll);
      progress |= OPT(s, nir_opt_loop_unroll);""",
    "ir3_nir.c wire G41a",
)

# Wire MR !44365 fp32_udiv_correction + G39b div_rem_pair
nm_nir = replace_once(
    nm_nir,
    """   nir_lower_idiv_options idiv_options = {
      .allow_fp16 = true,
   };
   bool idiv_progress = OPT(s, nir_opt_idiv_const, 8);
   idiv_progress |= OPT(s, nir_lower_idiv, &idiv_options);""",
    """   nir_lower_idiv_options idiv_options = {
      .allow_fp16 = true,
      .fp32_udiv_correction = true,
   };
   bool idiv_progress = OPT(s, nir_opt_idiv_const, 8);
   if (OPT(s, ir3_nir_opt_div_rem_pair)) {
      OPT(s, nir_opt_dce);
      idiv_progress = true;
   }
   idiv_progress |= OPT(s, nir_lower_idiv, &idiv_options);""",
    "ir3_nir.c wire G39b + idiv1",
)
nm_nir = replace_once(
    nm_nir,
    """   const nir_lower_idiv_options lower_idiv_options = {
      .allow_fp16 = true,
   };""",
    """   const nir_lower_idiv_options lower_idiv_options = {
      .allow_fp16 = true,
      .fp32_udiv_correction = true,
   };""",
    "ir3_nir.c wire idiv2",
)

# Wire MR !44724 .lower_quad_vote = true
nm_nir = replace_once(
    nm_nir,
    """            .lower_inverse_ballot = true,
            .lower_reduce = true,""",
    """            .lower_inverse_ballot = true,
            .lower_quad_vote = true,
            .lower_reduce = true,""",
    "ir3_nir.c wire lower_quad_vote",
)

# Insert Block B (G29/G34/G35a) right before ir3_nir_lower_variant & wire call
nm_nir = replace_once(
    nm_nir,
    "\nvoid\nir3_nir_lower_variant(",
    "\n" + block_b + "\nvoid\nir3_nir_lower_variant(",
    "ir3_nir.c insert block_b",
)
nm_nir = replace_once(
    nm_nir,
    """   if (!so->binning_pass) {
      ir3_const_alloc_all_reserved_space(&ir3_const_state_mut(so)->allocs);
   }

   if (progress)""",
    """   if (!so->binning_pass) {
      ir3_const_alloc_all_reserved_space(&ir3_const_state_mut(so)->allocs);
   }

   progress |= OPT(s, ir3_nir_opt_runtime_unroll);

   if (progress)""",
    "ir3_nir.c wire G29 runtime_unroll",
)

(MESA_NM / "src/freedreno/ir3/ir3_nir.c").write_text(nm_nir, "utf-8", newline="\n")
print("PATCH_MESA_NM_OK")
'''


def run_xiaoxin_bash(script: str, *, check: bool = True) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
         "xiaoxin", "wsl -d Ubuntu-24.04 -u root -- bash -s"],
        input=script.replace("\r\n", "\n").encode("utf-8"),
        capture_output=True,
    )
    out = res.stdout.decode("utf-8", "replace")
    err = res.stderr.decode("utf-8", "replace")
    if out:
        sys.stdout.write(out)
    if err:
        sys.stderr.write(err)
    if check and res.returncode != 0:
        raise RuntimeError(f"xiaoxin bash failed ({res.returncode})")
    return subprocess.CompletedProcess(res.args, res.returncode, out, err)


def main() -> int:
    ap = argparse.ArgumentParser(description="Build isolated Mesa 85fda A830 compiler archives for NativeMetal")
    ap.add_argument("--reclone", action="store_true", help="Wipe & re-clone mesa-nm from pristine mesa-t135")
    ap.add_argument("--export-patch", action="store_true", help="Export unified patch to patches/gpu2/")
    args = ap.parse_args()

    if not PR154_PATCH.is_file():
        raise FileNotFoundError(f"Missing {PR154_PATCH}")

    # Stream PR #154 patch and patcher script to xiaoxin (no single quotes in cmd.exe SSH arg!)
    subprocess.run(
        ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
         "xiaoxin", "wsl -d Ubuntu-24.04 -u root -- mkdir -p /root/hakios-nx789j-nm"],
        check=True,
    )
    subprocess.run(
        ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
         "xiaoxin", "wsl -d Ubuntu-24.04 -u root -- tee /root/hakios-nx789j-nm/pr154-mesa-85fda-ir3-opt.patch"],
        input=PR154_PATCH.read_bytes().replace(b"\r\n", b"\n"),
        stdout=subprocess.DEVNULL,
        check=True,
    )
    subprocess.run(
        ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
         "xiaoxin", "wsl -d Ubuntu-24.04 -u root -- tee /root/hakios-nx789j-nm/apply_mesa_nm_patches.py"],
        input=REMOTE_PATCHER_PY.replace("\r\n", "\n").encode("utf-8"),
        stdout=subprocess.DEVNULL,
        check=True,
    )

    targets_str = " ".join(MESA_TARGETS)
    reclone_flag = "1" if args.reclone else "0"
    script = f"""set -euo pipefail
export PATH="/root/hakios-nx789j/mesa-venv/bin:/opt/unixnu-linux/CommandLineTools/usr/bin:/usr/local/bin:/usr/bin:/bin"

MESA_T135=/root/hakios-nx789j/mesa-t135
MESA_NM=/root/hakios-nx789j-nm/mesa-nm
BLD_NM=/root/hakios-nx789j-nm/build-mesa-nm

if [ "{reclone_flag}" = "1" ] || [ ! -d "$MESA_NM/.git" ]; then
  echo "=== [1/4] Cloning pristine mesa-t135 -> $MESA_NM ==="
  rm -rf "$MESA_NM"
  cp -a "$MESA_T135" "$MESA_NM"
  echo "=== [2/4] Applying curated NativeMetal A830 Mesa patches ==="
  python3 /root/hakios-nx789j-nm/apply_mesa_nm_patches.py
fi

echo "=== [3/4] Configuring & building 11 static compiler archives in $BLD_NM ==="
xiaoxin-slot heavy --timeout 600 -- bash -lc "
  set -euo pipefail
  export PATH='/root/hakios-nx789j/mesa-venv/bin:/opt/unixnu-linux/CommandLineTools/usr/bin:/usr/local/bin:/usr/bin:/bin'
  if [ ! -f '$BLD_NM/build.ninja' ]; then
    meson setup '$BLD_NM' '$MESA_NM' \\
      -Dbuildtype=release -Dwrap_mode=nodownload \\
      -Dgallium-drivers= -Dvulkan-drivers=freedreno -Dfreedreno-kmds=darwin \\
      -Dtu-darwin-abi-dir=/root/hakios-nx789j/gpu2-work/adreno740 \\
      -Dplatforms=macos -Dglx=disabled -Degl=disabled -Dgbm=disabled \\
      -Dopengl=false -Dgles1=disabled -Dgles2=disabled -Dllvm=disabled \\
      -Dshared-glapi=disabled -Dxmlconfig=disabled -Dshader-cache=enabled \\
      -Dtools= -Dbuild-tests=false -Dvideo-codecs= -Dvulkan-layers= \\
      -Dlibunwind=disabled -Dlmsensors=disabled -Dvalgrind=disabled \\
      -Dexpat=disabled -Dzstd=disabled -Db_ndebug=true \\
      -Dtu-builtin-source-id=dada -Dtu-builtin-pack-header= \\
      --cross-file=/root/hakios-nx789j/build-turnip-t130/ios.cross
  fi
  ninja -C '$BLD_NM' -j8 {targets_str}
"

echo "=== [4/4] Verifying archives & exporting diff ==="
ls -lh $(for t in {targets_str}; do echo "$BLD_NM/$t"; done)
diff -ruN --exclude=.git --exclude=__pycache__ "$MESA_T135/src/freedreno/ir3" "$MESA_NM/src/freedreno/ir3" > /root/hakios-nx789j-nm/nm-a830-mesa-85fda-opt.patch || true
diff -ruN --exclude=.git --exclude=__pycache__ "$MESA_T135/src/compiler/nir" "$MESA_NM/src/compiler/nir" >> /root/hakios-nx789j-nm/nm-a830-mesa-85fda-opt.patch || true
wc -l /root/hakios-nx789j-nm/nm-a830-mesa-85fda-opt.patch
echo "MESA_NM_BUILD_PASS"
"""
    run_xiaoxin_bash(script)

    if args.export_patch:
        p = subprocess.run(
            ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
             "xiaoxin", "wsl -d Ubuntu-24.04 -u root -- cat /root/hakios-nx789j-nm/nm-a830-mesa-85fda-opt.patch"],
            capture_output=True,
            check=True,
        )
        EXPORTED_PATCH.write_bytes(p.stdout.replace(b"\r\n", b"\n"))
        print(f"Exported {EXPORTED_PATCH} ({len(p.stdout)} B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
