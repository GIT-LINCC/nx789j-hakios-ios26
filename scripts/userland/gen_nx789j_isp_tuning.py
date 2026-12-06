#!/usr/bin/env python3
"""Deterministically extract RWCISP02 per-sensor colour tuning files
(/redwood/fw/camera-{ov50e40,ov16a1q,ov50d40,ov02f10}.isp) from NX789J stock Qualcomm
SM8750 Chromatix V5.0.7.3 tuned binaries (com.zte.tuned.zte_*_aston.bin).

Extracts:
  - cc14_ipe_v2[0]  primary branch -> multi-lux, multi-CCT 3x3 row-normalized CCMs
  - lsc502_tfe_v2[0] primary branch -> multi-lux 4x13x17 [R, Gr, Gb, B] LSC gain meshes
  - refPtV1         -> 10-point AWB illuminant reference line (R/G, B/G, CCT)

Output binary format matches userland/camera_isp.c isp_load_tuning() ("RWCISP02").
"""
import argparse
import hashlib
import pathlib
import struct
import sys

REPO_KERNEL_SCRIPTS = pathlib.Path(__file__).resolve().parents[1] / "kernel"
sys.path.insert(0, str(REPO_KERNEL_SCRIPTS))
from gen_nx789j_cam_tables import V5073Module  # noqa: E402

TUNED_DIR = pathlib.Path(r"L:\hakios-artifacts\nx789j\vendor-periph-dump\camera\tuned")
OUT_DIR = pathlib.Path(r"L:\hakios-artifacts\nx789j\stage2\trial-133-fw")

# Qualcomm AWB refPtV1 standard 10 illuminants (bluest -> reddest)
REFPT_CCTS = (7500.0, 6500.0, 5000.0, 4150.0, 3800.0, 3400.0, 3100.0, 2856.0, 2300.0, 2000.0)
LSC_W = 17
LSC_H = 13
LSC_FLOATS = 4 * LSC_W * LSC_H  # 884 floats


def find_first_module(m: V5073Module, mod_name: str) -> tuple[int, int]:
    sec0_off, sec0_sz = struct.unpack_from("<2I", m.data, 0xA8 + 4)
    for at in range(sec0_off, sec0_off + sec0_sz, 60):
        name = m.data[at + 4:at + 36].split(b"\0", 1)[0].decode("ascii", "replace")
        if name == mod_name:
            fields = struct.unpack_from("<6I", m.data, at + 36)
            return fields[3], fields[4]
    raise KeyError(f"{m.path.name}: module '{mod_name}' not found")


def parse_trigger_nodes(m: V5073Module, sid: int):
    ref, ln, _ = m.numeric[sid]
    if ln == 0 or ln % 24 != 0 or ln > 24 * 16:
        return None
    buf = m.data[m.pool + ref:m.pool + ref + ln]
    n = ln // 24
    nodes = [struct.unpack_from("<ffIIII", buf, i * 24) for i in range(n)]
    if any((ca > 0 and sa in m.numeric) or (cb > 0 and sb in m.numeric) for _, _, ca, sa, cb, sb in nodes):
        return nodes
    return None


def descend_primary_lux_cct(m: V5073Module, root_sid: int) -> list[tuple[float, float, list[tuple[float, float, int]]]]:
    """Descend Chromatix V5 trigger tree picking the primary (non-flash, index-0) outer
    branches until reaching the 2-level (lux -> cct -> leaf) tables."""
    # Walk down outer single/primary branches until children of children are leaves.
    sid = root_sid
    for _ in range(8):
        nodes = parse_trigger_nodes(m, sid)
        assert nodes is not None, f"unexpected non-trigger node {sid:#x}"
        # Check if nodes are LUX level: every node's child A is CCT level whose child B is a leaf.
        first = nodes[0]
        if first[2] > 0 and first[3] in m.numeric:
            sub = parse_trigger_nodes(m, first[3])
            if sub is not None and sub[0][4] > 0 and sub[0][5] in m.numeric:
                if parse_trigger_nodes(m, sub[0][5]) is None:
                    # Found LUX -> CCT -> LEAF!
                    lights = []
                    for lux_from, lux_to, ca, sa, _, _ in nodes:
                        assert ca > 0 and sa in m.numeric
                        cct_nodes = parse_trigger_nodes(m, sa)
                        assert cct_nodes is not None
                        ccts = []
                        for cct_from, cct_to, _, _, cb, sb in cct_nodes:
                            assert cb > 0 and sb in m.numeric
                            ccts.append((cct_from, cct_to, sb))
                        ccts.sort(key=lambda x: (x[0], x[1]))
                        lights.append((lux_from, lux_to, ccts))
                    lights.sort(key=lambda x: (x[0], x[1]))
                    return lights
            # Otherwise descend primary branch (index 0)
            sid = first[3]
        else:
            raise ValueError(f"cannot descend trigger tree at {sid:#x}")
    raise ValueError(f"trigger tree too deep from {root_sid:#x}")


def pack_tune_set(lights: list[tuple[float, float, list[tuple[float, float, tuple[float, ...]]]]], expected_floats: int) -> bytes:
    assert 1 <= len(lights) <= 6, f"TUNE_LIGHTS overflow: {len(lights)}"
    out = bytearray(struct.pack("<I", len(lights)))
    prev_lux = -1e9
    for lux_from, lux_to, ccts in lights:
        assert lux_from >= prev_lux and lux_to >= lux_from, f"non-ascending lux ({lux_from}, {lux_to})"
        prev_lux = lux_from
        assert 1 <= len(ccts) <= 6, f"TUNE_CCTS overflow: {len(ccts)}"
        out += struct.pack("<ffI", lux_from, lux_to, len(ccts))
        prev_cct = -1e9
        for cct_from, cct_to, vals in ccts:
            assert cct_from >= prev_cct and cct_to >= cct_from, f"non-ascending cct ({cct_from}, {cct_to})"
            prev_cct = cct_from
            assert len(vals) == expected_floats
            out += struct.pack(f"<ff{expected_floats}f", cct_from, cct_to, *vals)
    return bytes(out)


def build_isp_blob(sensor_name: str, bin_path: pathlib.Path) -> bytes:
    m = V5073Module(bin_path)

    # 1. CCM from cc14_ipe_v2[0]
    cc_ref, cc_sz = find_first_module(m, "cc14_ipe_v2")
    assert cc_sz == 72, f"{sensor_name}: unexpected cc14_ipe_v2 size {cc_sz}"
    cc_root = struct.unpack_from("<I", m.data, m.pool + cc_ref + 68)[0]
    cc_tree = descend_primary_lux_cct(m, cc_root)
    ccm_lights = []
    for lf, lt, ccts in cc_tree:
        # Clamp to TUNE_CCTS (6)
        packed_ccts = []
        for cf, ct, lsid in ccts[:6]:
            lref, lln, _ = m.numeric[lsid]
            assert lln >= 36
            mat = struct.unpack_from("<9f", m.data, m.pool + lref)
            # Verify row sums ~ 1.0 and re-normalize precisely to 1.000000 for neutral grey fidelity
            norm = []
            for r in range(3):
                row = mat[3 * r:3 * r + 3]
                s = sum(row)
                assert 0.95 <= s <= 1.05, f"{sensor_name}: bad CCM row sum {s} in {row}"
                norm.extend([x / s for x in row])
            packed_ccts.append((cf, ct, tuple(norm)))
        ccm_lights.append((lf, lt, packed_ccts))
    assert 1 <= len(ccm_lights) <= 6

    # 2. LSC from lsc502_tfe_v2[0] (canonical calibrated per-lux 4x13x17 [R, Gr, Gb, B] gains)
    lsc_ref, lsc_sz = find_first_module(m, "lsc502_tfe_v2")
    assert lsc_sz == 396, f"{sensor_name}: unexpected lsc502_tfe_v2 size {lsc_sz}"
    lsc_root = struct.unpack_from("<I", m.data, m.pool + lsc_ref + 392)[0]
    lsc_tree = descend_primary_lux_cct(m, lsc_root)
    lsc_lights = []
    lsc_overall_max = 0.0
    for lf, lt, ccts in lsc_tree[:6]:
        packed_ccts = []
        for cf, ct, lsid in ccts[:6]:
            lref, lln, _ = m.numeric[lsid]
            assert lln >= LSC_FLOATS * 4
            grid = struct.unpack_from(f"<{LSC_FLOATS}f", m.data, m.pool + lref)
            # Sanity verify non-trivial calibrated lens shading: center near 1.0, low-light may taper to 1.0
            ctr_r = grid[110]
            ctr_g = (grid[221 + 110] + grid[442 + 110]) * 0.5
            ctr_b = grid[663 + 110]
            assert 0.90 <= ctr_r <= 1.30 and 0.90 <= ctr_g <= 1.30 and 0.90 <= ctr_b <= 1.30, (
                f"{sensor_name}: bad LSC center ({ctr_r}, {ctr_g}, {ctr_b})"
            )
            gmax = max(grid)
            assert min(grid) >= 0.90 and gmax <= 8.0, (
                f"{sensor_name}: bad LSC range [{min(grid)}, {gmax}] at lux=({lf},{lt})"
            )
            lsc_overall_max = max(lsc_overall_max, gmax)
            packed_ccts.append((cf, ct, grid))
        lsc_lights.append((lf, lt, packed_ccts))
    assert lsc_overall_max > 1.05, f"{sensor_name}: all LSC tables are flat (max={lsc_overall_max})"

    # 3. AWB reference illuminant curve from refPtV1
    rp_ref, rp_sz = find_first_module(m, "refPtV1")
    assert rp_sz >= 24 + 20 * 4
    rp_floats = struct.unpack_from("<20f", m.data, m.pool + rp_ref + 24)
    refs = []
    for i, cct in enumerate(REFPT_CCTS):
        rg, bg = rp_floats[2 * i], rp_floats[2 * i + 1]
        assert 0.05 <= rg <= 3.0 and 0.05 <= bg <= 3.0, f"{sensor_name}: bad refPt[{i}]=({rg},{bg})"
        refs.append((rg, bg, cct))

    blob = bytearray(b"RWCISP02")
    blob += pack_tune_set(ccm_lights, 9)
    blob += pack_tune_set(lsc_lights, LSC_FLOATS)
    blob += struct.pack("<I", len(refs))
    for rg, bg, cct in refs:
        blob += struct.pack("<3f", rg, bg, cct)

    print(
        f"  {sensor_name:8s}: {len(blob):6d} B | CCM={len(ccm_lights)} lights "
        f"({[len(x[2]) for x in ccm_lights]} CCTs) | LSC={len(lsc_lights)} lights "
        f"(corner={lsc_lights[0][2][0][2][0]:.2f}x, ctr={lsc_lights[0][2][0][2][110]:.2f}x) | "
        f"refs={len(refs)} (D65 rg={refs[1][0]:.3f} bg={refs[1][1]:.3f}) | "
        f"sha256={hashlib.sha256(blob).hexdigest()[:16]}..."
    )
    return bytes(blob)


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate RWCISP02 per-sensor colour tuning files for NX789J")
    ap.add_argument("--tuned-dir", type=pathlib.Path, default=TUNED_DIR,
                    help="Directory containing com.zte.tuned.zte_*_aston.bin files")
    ap.add_argument("--out-dir", type=pathlib.Path, default=OUT_DIR,
                    help="Output directory for camera-*.isp files")
    ap.add_argument("--check-only", action="store_true",
                    help="Parse and validate all available tuned .bin files without writing output")
    args = ap.parse_args()

    sensors = [
        ("ov50e40", args.tuned_dir / "com.zte.tuned.zte_ov50e40_aston.bin", True),
        ("ov16a1q", args.tuned_dir / "com.zte.tuned.zte_ov16a1q_aston.bin", True),
        ("ov50d40", args.tuned_dir / "com.zte.tuned.zte_ov50d40_aston.bin", True),
        ("ov02f10", args.tuned_dir / "com.zte.tuned.zte_ov02f10_aston.bin", False),
    ]
    if not args.check_only:
        args.out_dir.mkdir(parents=True, exist_ok=True)
    print(f"Generating RWCISP02 tuning files ({'check-only' if args.check_only else args.out_dir})")
    generated = 0
    for name, src, required in sensors:
        if not src.is_file():
            if required:
                raise FileNotFoundError(f"Missing required stock tuned binary: {src}")
            print(f"  {name:8s}: skipped optional {src.name} (not present in {args.tuned_dir})")
            continue
        blob = build_isp_blob(name, src)
        if not args.check_only:
            (args.out_dir / f"camera-{name}.isp").write_bytes(blob)
        generated += 1
    assert generated >= 3, f"Expected >= 3 generated .isp blobs, got {generated}"
    print(f"GEN_NX789J_ISP_TUNING_OK ({generated} sensors)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
