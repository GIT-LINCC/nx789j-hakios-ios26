#!/usr/bin/env python3
"""G42/v83 Turnip patch & build script for NX789J (Adreno 830 / A8XX):
  Cleanly layers on live G41 (preserving G39 + G41 masked-IV optimizations) and backports
  upstream Mesa MR !44144 + MR !44724 verbatim:
  - 0c334c0c (`src/compiler/nir/nir_lower_subgroups.c`): Fix `build_vote()` for vector ballots
    (`ballot_components > 1` on Wave64/Wave128) using `nir_ball_iequal` / `nir_bany_inequal`.
  - d161978a (`src/freedreno/ir3/ir3_nir.c`): Enable `.lower_quad_vote = true` in
    `ir3_nir_post_finalize` subgroup lowering.
  - 24d7df7b (`src/freedreno/vulkan/tu_shader.cc`): Lower `terminate` to `demote` +
    `nir_lower_halt_to_return` + `nir_lower_returns` in fragment shaders so discarded fibers
    behave strictly per `VK_KHR_shader_quad_control` / `VK_KHR_shader_maximal_reconvergence`.
  - 825523d2 + 64adb6a1 (`src/freedreno/vulkan/tu_device.cc`): Advertise
    `VK_KHR_shader_quad_control` and `VK_KHR_shader_maximal_reconvergence` (gated on
    `has_getfiberid`, true on Adreno 830), unlocking `metal2vulkan`'s `RequireFullQuadsKHR`
    fragment subgroup/quad pipelines (e.g. SpeedTreeV8 / Occlusion / Decal shaders in RE4).
"""
from __future__ import annotations

import difflib
import hashlib
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path("/root/hakios-nx789j-gpu")
MESA = ROOT / "mesa-gpu"
BUILD = ROOT / "build-turnip-gpu1"
OUT = ROOT / "out"
PRE_G42 = ROOT / ".g42_turnip_pre"

OUT_NAME = "libvulkan_freedreno_gpu42.dylib"
PATCH_NAME = "g42-v83-turnip-quad-control-reconvergence.patch"

CLT_BIN = "/opt/unixnu-linux/CommandLineTools/usr/bin"
MESON = "/root/hakios-nx789j/mesa-venv/bin/meson"
INT = f"{CLT_BIN}/install_name_tool"
STRIP = f"{CLT_BIN}/strip"
CS = "/root/hakios-nx789j/host-bin/codesign"

FILES = [
    "src/compiler/nir/nir_lower_subgroups.c",
    "src/freedreno/ir3/ir3_nir.c",
    "src/freedreno/vulkan/tu_shader.cc",
    "src/freedreno/vulkan/tu_device.cc",
]

PATCHES: dict[str, list[tuple[str, str, str]]] = {
    "src/compiler/nir/nir_lower_subgroups.c": [
        (
            "0c334c0c build_vote vector ballots",
            "   return all ? nir_ieq_imm(b, ballot, 0) : nir_ine_imm(b, ballot, 0);",
            "   nir_def *zero = nir_imm_zero(b, options->ballot_components,\n"
            "                                options->ballot_bit_size);\n"
            "   return all ? nir_ball_iequal(b, ballot, zero)\n"
            "              : nir_bany_inequal(b, ballot, zero);",
        ),
    ],
    "src/freedreno/ir3/ir3_nir.c": [
        (
            "d161978a ir3 lower_quad_vote",
            "            .lower_inverse_ballot = true,\n"
            "            .lower_reduce = true,",
            "            .lower_inverse_ballot = true,\n"
            "            .lower_quad_vote = true,\n"
            "            .lower_reduce = true,",
        ),
    ],
    "src/freedreno/vulkan/tu_shader.cc": [
        (
            "24d7df7b tu lower terminate to demote in FS",
            "   if (result != VK_SUCCESS)\n"
            "      return NULL;\n"
            "\n"
            "   /* ir3 uses num_ubos and num_ssbos to track the number of *bindful*",
            "   if (result != VK_SUCCESS)\n"
            "      return NULL;\n"
            "\n"
            "   if (stage == MESA_SHADER_FRAGMENT) {\n"
            "      bool progress = false;\n"
            "      NIR_PASS(progress, nir, nir_lower_terminate_to_demote);\n"
            "      if (progress) {\n"
            "         NIR_PASS(_, nir, nir_lower_halt_to_return);\n"
            "         NIR_PASS(_, nir, nir_lower_returns);\n"
            "      }\n"
            "   }\n"
            "\n"
            "   /* ir3 uses num_ubos and num_ssbos to track the number of *bindful*",
        ),
    ],
    "src/freedreno/vulkan/tu_device.cc": [
        (
            "825523d2+64adb6a1 advertise KHR_shader_maximal_reconvergence & KHR_shader_quad_control",
            "      .KHR_shader_integer_dot_product = true,\n"
            "      .KHR_shader_non_semantic_info = true,\n"
            "      .KHR_shader_relaxed_extended_instruction = true,",
            "      .KHR_shader_integer_dot_product = true,\n"
            "      .KHR_shader_maximal_reconvergence = device->info->props.has_getfiberid,\n"
            "      .KHR_shader_non_semantic_info = true,\n"
            "      .KHR_shader_quad_control = device->info->props.has_getfiberid,\n"
            "      .KHR_shader_relaxed_extended_instruction = true,",
        ),
        (
            "825523d2+64adb6a1 expose shaderMaximalReconvergence & shaderQuadControl features",
            "   /* VK_KHR_shader_float_controls2 */\n"
            "   features->shaderFloatControls2 = true;\n"
            "\n"
            "   /* VK_KHR_shader_subgroup_uniform_control_flow */",
            "   /* VK_KHR_shader_float_controls2 */\n"
            "   features->shaderFloatControls2 = true;\n"
            "\n"
            "   /* VK_KHR_shader_maximal_reconvergence */\n"
            "   features->shaderMaximalReconvergence = pdevice->info->props.has_getfiberid;\n"
            "\n"
            "   /* VK_KHR_shader_quad_control */\n"
            "   features->shaderQuadControl = pdevice->info->props.has_getfiberid;\n"
            "\n"
            "   /* VK_KHR_shader_subgroup_uniform_control_flow */",
        ),
    ],
}


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], cwd: Path | None = None, capture: bool = False, use_clt: bool = False) -> str:
    env = os.environ.copy()
    if use_clt:
        env["PATH"] = f"{CLT_BIN}:{env.get('PATH', '')}"
    print(f"$ {' '.join(cmd)}", flush=True)
    p = subprocess.run(cmd, cwd=str(cwd) if cwd else None, env=env, capture_output=capture, text=True, check=True)
    return p.stdout if capture else ""


def snapshot_or_restore(rel: str) -> str:
    src_p = MESA / rel
    bak_p = PRE_G42 / rel
    if not bak_p.exists():
        bak_p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_p, bak_p)
    else:
        shutil.copy2(bak_p, src_p)
    return src_p.read_text(encoding="utf-8")


def main() -> None:
    preserved: dict[str, str] = {}
    for p in sorted(OUT.glob("libvulkan_freedreno_gpu*.dylib")):
        if p.name != OUT_NAME:
            preserved[p.name] = sha256_file(p)
    assert "libvulkan_freedreno_gpu41.dylib" in preserved, "Missing gpu41 baseline!"

    all_diffs: list[str] = []
    for rel in FILES:
        old_txt = snapshot_or_restore(rel)
        new_txt = old_txt
        for label, old, new in PATCHES[rel]:
            cnt = new_txt.count(old)
            assert cnt == 1, f"{rel}: Expected 1 match for {label}, got {cnt}"
            new_txt = new_txt.replace(old, new, 1)
        (MESA / rel).write_text(new_txt, encoding="utf-8", newline="\n")
        all_diffs.extend(difflib.unified_diff(
            old_txt.splitlines(keepends=True),
            new_txt.splitlines(keepends=True),
            fromfile=f"a/{rel}", tofile=f"b/{rel}", n=3,
        ))

    patch_out = OUT / PATCH_NAME
    patch_out.write_text("".join(all_diffs), encoding="utf-8", newline="\n")
    print(f"Exported {patch_out} ({patch_out.stat().st_size:,} B)", flush=True)

    head = run(["git", "rev-parse", "HEAD"], cwd=MESA, capture=True).strip()
    full_diff = run(["git", "diff", "HEAD"], cwd=MESA, capture=True)
    build_id = hashlib.sha256((head + "\n" + full_diff).encode("utf-8")).hexdigest()[:40]
    print(f"Deterministic 40-hex tu-build-id: {build_id}", flush=True)

    run([MESON, "configure", str(BUILD), f"-Dtu-build-id={build_id}"], use_clt=True)
    run(["ninja", "-j8", "-C", str(BUILD), "src/freedreno/vulkan/libvulkan_freedreno.dylib"], use_clt=True)

    built = BUILD / "src/freedreno/vulkan/libvulkan_freedreno.dylib"
    out_dylib = OUT / OUT_NAME
    out_dylib.write_bytes(built.read_bytes())

    run([INT, "-id", "/usr/lib/libvulkan_freedreno.dylib", str(out_dylib)], use_clt=True)
    run([STRIP, "-x", str(out_dylib)], use_clt=True)
    run([CS, "-s", "-", "-f", str(out_dylib)], use_clt=False)
    run([CS, "-v", str(out_dylib)], use_clt=False)

    ft = run(["file", str(out_dylib)], capture=True).strip()
    print(f"  file: {ft}", flush=True)
    assert "arm64e" in ft and "PAC00" in ft

    raw = out_dylib.read_bytes()
    for sym in (
        b"TU_SPLIT_ISAM_V2",
        b"TU_A8XX_DOUBLE_THREADSIZE",
        b"TU_SHARED_ANCHOR",
        b"TU_CS_NO_SPEC_SFU",
        b"TU_OPT_DIV_REM",
        b"TU_OPT_MASKED_IV",
        b"VK_KHR_shader_quad_control",
        b"VK_KHR_shader_maximal_reconvergence",
    ):
        assert sym in raw, f"Missing sentinel {sym!r} in {OUT_NAME}!"

    for name, expected in preserved.items():
        assert sha256_file(OUT / name) == expected, f"Preserved modified: {name}"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)
    print(f"SHA256 {OUT_NAME} = {sha256_file(out_dylib)} ({out_dylib.stat().st_size:,} B)", flush=True)
    print("TURNIP_GPU42_V83_BUILD_ALL_OK", flush=True)


if __name__ == "__main__":
    main()
