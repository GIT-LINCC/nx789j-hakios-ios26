#!/usr/bin/env python3
"""Host regression tests for Vision.framework mrcdetector Espresso v200 union-mount bridge."""
from __future__ import annotations

import json
import struct
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "userland"))
import gen_vision_mrc_model as gen  # noqa: E402


def test_generated_model() -> None:
    with tempfile.TemporaryDirectory(prefix="vision_mrc_test_") as td:
        out_dir = Path(td)
        sizes = gen.generate(out_dir)
        assert set(sizes.keys()) == {
            "mrcdetector.espresso.net",
            "mrcdetector.espresso.shape",
            "mrcdetector.espresso.weights_nonane",
        }
        assert sum(sizes.values()) < 8192, f"Unexpected bloat: {sizes}"

        net = json.loads((out_dir / "mrcdetector.espresso.net").read_text(encoding="utf-8"))
        shp = json.loads((out_dir / "mrcdetector.espresso.shape").read_text(encoding="utf-8"))
        wbytes = (out_dir / "mrcdetector.espresso.weights_nonane").read_bytes()

        assert net["format_version"] == 200
        assert net["storage"] == "mrcdetector.espresso.weights_nonane"
        layers = net["layers"]

        # Verify graph connectivity from input_image -> box_cls / detections / rotation
        produced = {"input_image"}
        outputs = {}
        const_blobs = {}
        for l in layers:
            for b in str(l.get("bottom", "")).split(","):
                if b:
                    assert b in produced, f"Disconnected bottom {b!r} in layer {l['name']}"
            top = l["top"]
            produced.add(top)
            if l.get("attributes", {}).get("is_output") == 1:
                outputs[top] = l
            if l["type"] == "load_constant":
                const_blobs[int(l["constant_blob"])] = (l["n"], l["k"], l["h"], l["w"])

        assert set(outputs.keys()) == {"box_cls", "detections", "rotation"}

        ls = shp["layer_shapes"]
        assert ls["input_image"] == {"n": 1, "k": 3, "h": 448, "w": 608, "_rank": 4}
        assert ls["box_cls"] == {"n": 1, "k": 4, "h": 1, "w": 1, "_rank": 4}
        assert ls["detections"] == {"n": 1, "k": 4, "h": 1, "w": 1, "_rank": 4}
        assert ls["rotation"] == {"n": 1, "k": 1, "h": 1, "w": 1, "_rank": 4}
        for name in produced:
            assert name in ls, f"Missing shape for blob {name!r}"

        # Verify binary Espresso v200 weights layout and exact float payloads
        count = struct.unpack_from("<Q", wbytes, 0)[0]
        assert count == 3
        off = 8
        entries = []
        for _ in range(count):
            bid, bsz = struct.unpack_from("<QQ", wbytes, off)
            entries.append((bid, bsz))
            off += 16
        assert off + sum(bsz for _, bsz in entries) == len(wbytes)

        parsed = {}
        for bid, bsz in entries:
            n_floats = bsz // 4
            assert bsz == n_floats * 4
            parsed[bid] = struct.unpack_from(f"<{n_floats}f", wbytes, off)
            off += bsz

        assert set(parsed.keys()) == set(const_blobs.keys()) == {1, 3, 5}
        assert all(v > 0.5 for v in parsed[1]), f"box_cls scores too low: {parsed[1]}"
        assert parsed[3] == (0.0, 0.0, 608.0, 448.0), f"Bad full-frame box: {parsed[3]}"
        assert parsed[5] == (0.0,), f"Bad rotation: {parsed[5]}"


def test_repo_wiring_and_lf() -> None:
    for rel in (
        "scripts/userland/gen_vision_mrc_model.py",
        "scripts/kernel/test_vision_mrc_host.py",
        "userland/init.c",
        "scripts/pack/pack_t155_full_platform.py",
    ):
        raw = (REPO / rel).read_bytes()
        assert b"\r\n" not in raw, f"CRLF detected in {rel}"

    init_txt = (REPO / "userland/init.c").read_text(encoding="utf-8")
    assert '{ "/vision", "/System/Library/Frameworks/Vision.framework" }' in init_txt
    pack_txt = (REPO / "scripts/pack/pack_t155_full_platform.py").read_text(encoding="utf-8")
    assert "gen_vision_mrc_model.py" in pack_txt
    assert 'grep -qa "Vision.framework" "$STAGE/sbin/init"' in pack_txt


def main() -> int:
    test_generated_model()
    test_repo_wiring_and_lf()
    print("TEST_VISION_MRC_HOST_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
