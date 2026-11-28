#!/usr/bin/env python3
"""Host ASan+UBSan unit test suite for B1 (trial-119):
  1. Pure LF invariants on build_inject26_t112.py, build_sensors_bridge_t114.py, docs/b1_sileo_anim_t118.md
  2. SpringBoard B1a corner-radius helpers (RW_T112_HOST_TEST):
     - Default 6.0pt for NX789J bezel, env override parsing, native/off/-1 opt-out, NaN/invalid guards
     - Card corner clamp (>28pt -> target, 0..28pt preserved verbatim)
  3. backboardd B1b EDR 1.0x clamp helpers (RW_SENSORS_BRIDGE_HOST_TEST):
     - Default active, RW_ALLOW_EDR opt-out values, float headroom clamping (>1.0f / <=0.0f / NaN -> 1.0f)
     - Verifies exact 1.2x sRGB luminance math: sRGB(1/1.2)*255 == 235.3 -> 235 vs 1.0x -> 255
"""
from __future__ import annotations

import importlib.util
import math
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
T112_PY = REPO / "scripts/userland/build_inject26_t112.py"
SENS_PY = REPO / "scripts/userland/build_sensors_bridge_t114.py"
DOC_B1 = REPO / "docs/b1_sileo_anim_t118.md"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_static_invariants() -> None:
    for p in (T112_PY, SENS_PY, DOC_B1, Path(__file__)):
        assert p.is_file(), f"missing {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p.relative_to(REPO)}"

    # Confirm mathematical exactness of the 1.200000x EDR -> RGB 235.3 phenomenon
    lin = 1.0 / 1.2
    srgb_8 = (1.055 * (lin ** (1.0 / 2.4)) - 0.055) * 255.0
    assert abs(srgb_8 - 235.318) < 0.05, f"unexpected sRGB(1/1.2): {srgb_8}"
    assert round(srgb_8) == 235
    print(f"PASS static invariants + EDR math (sRGB(1/1.2)*255 = {srgb_8:.3f} -> 235)")


def test_c_helpers_asan_ubsan() -> None:
    m_t112 = load_module("build_inject26_t112", T112_PY)
    m_sens = load_module("build_sensors_bridge_t114", SENS_PY)

    harness = r"""
#define RW_T112_HOST_TEST 1
#define RW_SENSORS_BRIDGE_HOST_TEST 1
#include "t112_src.c"
#include "sens_src.c"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "B1 TEST FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

int main(void) {
    bool en = false;

    /* 1. SpringBoard B1a corner-radius env parsing */
    CHECK(fabs(rw_sb_parse_corner_radius_env(NULL, &en) - 6.0) < 1e-9 && en);
    CHECK(fabs(rw_sb_parse_corner_radius_env("", &en) - 6.0) < 1e-9 && en);
    CHECK(fabs(rw_sb_parse_corner_radius_env("0", &en) - 0.0) < 1e-9 && en);
    CHECK(fabs(rw_sb_parse_corner_radius_env("4.5", &en) - 4.5) < 1e-9 && en);
    CHECK(fabs(rw_sb_parse_corner_radius_env("12", &en) - 12.0) < 1e-9 && en);
    CHECK(fabs(rw_sb_parse_corner_radius_env("62", &en) - 62.0) < 1e-9 && en);
    CHECK(fabs(rw_sb_parse_corner_radius_env("native", &en) - 62.0) < 1e-9 && !en);
    CHECK(fabs(rw_sb_parse_corner_radius_env("off", &en) - 62.0) < 1e-9 && !en);
    CHECK(fabs(rw_sb_parse_corner_radius_env("-1", &en) - 62.0) < 1e-9 && !en);
    /* Invalid / out-of-range inputs safely fall back to 6.0pt */
    CHECK(fabs(rw_sb_parse_corner_radius_env("bogus", &en) - 6.0) < 1e-9 && en);
    CHECK(fabs(rw_sb_parse_corner_radius_env("6pt", &en) - 6.0) < 1e-9 && en);
    CHECK(fabs(rw_sb_parse_corner_radius_env("-5", &en) - 6.0) < 1e-9 && en);
    CHECK(fabs(rw_sb_parse_corner_radius_env("63.5", &en) - 6.0) < 1e-9 && en);
    CHECK(fabs(rw_sb_parse_corner_radius_env("nan", &en) - 6.0) < 1e-9 && en);

    /* 2. Full-screen endpoint corner rewrite: V53AP 62pt (>=38pt) -> target, smaller radii & NaN preserved */
    CHECK(fabs(rw_sb_fullscreen_corner_radius(0.0, 6.0) - 0.0) < 1e-9);
    CHECK(fabs(rw_sb_fullscreen_corner_radius(6.0, 6.0) - 6.0) < 1e-9);
    CHECK(fabs(rw_sb_fullscreen_corner_radius(14.0, 6.0) - 14.0) < 1e-9);
    CHECK(fabs(rw_sb_fullscreen_corner_radius(37.9, 6.0) - 37.9) < 1e-9);
    CHECK(fabs(rw_sb_fullscreen_corner_radius(38.0, 6.0) - 6.0) < 1e-9);
    CHECK(fabs(rw_sb_fullscreen_corner_radius(62.0, 6.0) - 6.0) < 1e-9);
    CHECK(fabs(rw_sb_fullscreen_corner_radius(62.0, 62.0) - 62.0) < 1e-9);
    CHECK(fabs(rw_sb_fullscreen_corner_radius(40.0, 50.0) - 40.0) < 1e-9);
    CHECK(isnan(rw_sb_fullscreen_corner_radius((double)NAN, 6.0)));

    rw_corner_radii_t cr = { 62.0, 62.0, 18.0, 62.0 };
    rw_corner_radii_t cl = rw_sb_fullscreen_corner_radii(cr, 6.0);
    CHECK(fabs(cl.topLeft - 6.0) < 1e-9);
    CHECK(fabs(cl.bottomLeft - 6.0) < 1e-9);
    CHECK(fabs(cl.bottomRight - 18.0) < 1e-9);
    CHECK(fabs(cl.topRight - 6.0) < 1e-9);

    /* Deck -> FullScreen flattens ONLY when direction==0 (to FullScreen) and isUpdatingLayout */
    CHECK(!rw_sb_deck_to_fs_should_flatten(0, false));
    CHECK(rw_sb_deck_to_fs_should_flatten(0, true));
    CHECK(!rw_sb_deck_to_fs_should_flatten(1, false));
    CHECK(!rw_sb_deck_to_fs_should_flatten(1, true));

    /* 3. backboardd B1b EDR 1.0x clamp helpers */
    CHECK(!rw_bb_edr_clamp_disabled(NULL));
    CHECK(!rw_bb_edr_clamp_disabled(""));
    CHECK(!rw_bb_edr_clamp_disabled("0"));
    CHECK(!rw_bb_edr_clamp_disabled("false"));
    CHECK(rw_bb_edr_clamp_disabled("1"));
    CHECK(rw_bb_edr_clamp_disabled("true"));
    CHECK(rw_bb_edr_clamp_disabled("TRUE"));
    CHECK(rw_bb_edr_clamp_disabled("yes"));

    CHECK(fabsf(rw_bb_clamp_edr_headroom(1.2f) - 1.0f) < 1e-6f);
    CHECK(fabsf(rw_bb_clamp_edr_headroom(2.25f) - 1.0f) < 1e-6f);
    CHECK(fabsf(rw_bb_clamp_edr_headroom(8.0f) - 1.0f) < 1e-6f);
    CHECK(fabsf(rw_bb_clamp_edr_headroom(1.0f) - 1.0f) < 1e-6f);
    CHECK(fabsf(rw_bb_clamp_edr_headroom(0.75f) - 0.75f) < 1e-6f);
    CHECK(fabsf(rw_bb_clamp_edr_headroom(0.0f) - 1.0f) < 1e-6f);
    CHECK(fabsf(rw_bb_clamp_edr_headroom(-2.0f) - 1.0f) < 1e-6f);
    CHECK(fabsf(rw_bb_clamp_edr_headroom((float)NAN) - 1.0f) < 1e-6f);
    CHECK(fabsf(rw_bb_clamp_edr_headroom((float)INFINITY) - 1.0f) < 1e-6f);

    printf("PASS test_b1_anim_t119_host (6pt corners + 1.0x EDR clamp, ASan+UBSan)\n");
    return 0;
}
"""
    cc = shutil.which("clang") or shutil.which("gcc")
    if platform.system() == "Windows" and cc is None:
        with tempfile.TemporaryDirectory(prefix="b1_t119_host_") as td:
            tdp = Path(td)
            (tdp / "t112_src.c").write_text(m_t112.INJECT26_T112_C, encoding="utf-8", newline="\n")
            (tdp / "sens_src.c").write_text(m_sens.SENSORS_BRIDGE_T114_C, encoding="utf-8", newline="\n")
            (tdp / "harness.c").write_text(harness, encoding="utf-8", newline="\n")
            wtd = "/mnt/" + td[0].lower() + td[2:].replace("\\", "/")
            cmd = (
                "set -euo pipefail; "
                "CC=$(command -v clang || command -v gcc); "
                f"\"$CC\" -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined "
                f"-I'{wtd}' '{wtd}/harness.c' -o /tmp/b1_t119_host_test -lm; "
                "/tmp/b1_t119_host_test; rm -f /tmp/b1_t119_host_test"
            )
            res = subprocess.run(["wsl", "-u", "root", "--", "bash", "-c", cmd], capture_output=True, text=True)
            if res.returncode != 0:
                print("STDOUT:", res.stdout)
                print("STDERR:", res.stderr)
                raise subprocess.CalledProcessError(res.returncode, cmd)
            print(res.stdout.strip())
    else:
        assert cc is not None
        with tempfile.TemporaryDirectory(prefix="b1_t119_host_") as td:
            tdp = Path(td)
            (tdp / "t112_src.c").write_text(m_t112.INJECT26_T112_C, encoding="utf-8", newline="\n")
            (tdp / "sens_src.c").write_text(m_sens.SENSORS_BRIDGE_T114_C, encoding="utf-8", newline="\n")
            (tdp / "harness.c").write_text(harness, encoding="utf-8", newline="\n")
            exe = tdp / "b1_host_test"
            subprocess.run(
                [cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                 "-fsanitize=address,undefined", f"-I{tdp}", str(tdp / "harness.c"),
                 "-o", str(exe), "-lm"],
                check=True,
            )
            res = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
            print(res.stdout.strip())


if __name__ == "__main__":
    test_static_invariants()
    test_c_helpers_asan_ubsan()
