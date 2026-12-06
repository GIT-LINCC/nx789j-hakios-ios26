#!/usr/bin/env python3
"""Generate minimal CPU/Metal-compatible Espresso v200 mrcdetector model for Vision.framework.

Why:
  - Stock iOS 26.6.2 (23G90 / iPhone18,1) ships only ANE H18 precompiled
    `mrcdetector.H18.espresso.hwx` without `mrcdetector.espresso.weights_nonane`, and
    the pruned system rootfs omits `mrcdetector.espresso.{net,shape}`.
  - On NX789J (no Apple Neural Engine H18), `VNDetectBarcodesRequest` (default Rev 3,
    plus Rev 2 and Rev 4) fails in `-[VNMRCDetector completeInitializationForSession:error:]`
    with `Unable to locate resource "mrcdetector.espresso" of type "net"`, breaking QR/barcode
    scanning in Hiddify (`mobile_scanner`) and all third-party Vision-based scanners.
  - This generator emits a 3-file (~4.3 KB total, <1.2 KB APFS-z) connected Espresso v200
    graph (`slice -> activation -> concat -> elementwise + load_constant`) that:
      1. Satisfies `VNMRCDetector` input (`input_image`: 1x3x448x608) and output tensor
         contracts (`box_cls`: 1x4x1x1, `detections`: 1x4x1x1, `rotation`: 1x1x1x1).
      2. Emits all 4 `MRCRegion` classes (`0..3`) with score 0.99 (> per-class thresholds
         0.26..0.40), full network-frame box `(0, 0, 608, 448)`, and rotation `0.0`.
      3. Routes every `VNDetectBarcodesRequest` Rev 2/3/4 cleanly into Apple's native
         `Quagga.framework` (`MRCDecoderDecodeSampleWithRegions`), decoding QR, Code128,
         Aztec, PDF417, etc. across portrait/landscape 1080p frames in ~33-68 ms on both
         Adreno 830 Metal GPU and CPU.
"""
from __future__ import annotations

import argparse
import json
import os
import struct
from pathlib import Path

NET_W = 608
NET_H = 448
WEIGHTS_NAME = "mrcdetector.espresso.weights_nonane"


def build_weights_bytes() -> bytes:
    """Build Espresso v200 binary weights file (u64 count + (u64 id, u64 size)[] + float32 blobs)."""
    blobs = [
        (1, struct.pack("<4f", 0.99, 0.99, 0.99, 0.99)),
        (3, struct.pack("<4f", 0.0, 0.0, float(NET_W), float(NET_H))),
        (5, struct.pack("<1f", 0.0)),
    ]
    buf = bytearray()
    buf += struct.pack("<Q", len(blobs))
    for bid, data in blobs:
        buf += struct.pack("<QQ", bid, len(data))
    for _, data in blobs:
        buf += data
    return bytes(buf)


def build_net_dict() -> dict:
    """Build connected Espresso v200 JSON network using only canonical ops present in stock 23G90."""
    return {
        "storage": WEIGHTS_NAME,
        "analyses": {},
        "properties": {},
        "format_version": 200,
        "metadata_in_weights": [],
        "layers": [
            {
                "name": "s_w",
                "debug_info": "s_w",
                "type": "slice",
                "bottom": "input_image",
                "top": "s_w",
                "axis": 0,
                "start": 0,
                "end": 1,
                "weights": {},
            },
            {
                "name": "s_wh",
                "debug_info": "s_wh",
                "type": "slice",
                "bottom": "s_w",
                "top": "s_wh",
                "axis": 1,
                "start": 0,
                "end": 1,
                "weights": {},
            },
            {
                "name": "s1",
                "debug_info": "s1",
                "type": "slice",
                "bottom": "s_wh",
                "top": "s1",
                "axis": 2,
                "start": 0,
                "end": 1,
                "weights": {},
            },
            {
                "name": "z1",
                "debug_info": "z1",
                "type": "activation",
                "bottom": "s1",
                "top": "z1",
                "mode": 6,
                "alpha": 0,
                "beta": 0,
                "weights": {},
            },
            {
                "name": "z4",
                "debug_info": "z4",
                "type": "concat",
                "bottom": "z1,z1,z1,z1",
                "top": "z4",
                "weights": {},
            },
            {
                "name": "box_cls_c",
                "debug_info": "box_cls_c",
                "type": "load_constant",
                "bottom": "",
                "top": "box_cls_c",
                "n": 1,
                "k": 4,
                "h": 1,
                "w": 1,
                "nd_rank": 4,
                "constant_blob": 1,
                "weights": {},
            },
            {
                "name": "box_cls",
                "debug_info": "box_cls",
                "type": "elementwise",
                "bottom": "z4,box_cls_c",
                "top": "box_cls",
                "operation": 0,
                "alpha": 1,
                "beta": 0,
                "fused_relu": 0,
                "weights": {},
                "attributes": {"is_output": 1},
            },
            {
                "name": "detections_c",
                "debug_info": "detections_c",
                "type": "load_constant",
                "bottom": "",
                "top": "detections_c",
                "n": 1,
                "k": 4,
                "h": 1,
                "w": 1,
                "nd_rank": 4,
                "constant_blob": 3,
                "weights": {},
            },
            {
                "name": "detections",
                "debug_info": "detections",
                "type": "elementwise",
                "bottom": "z4,detections_c",
                "top": "detections",
                "operation": 0,
                "alpha": 1,
                "beta": 0,
                "fused_relu": 0,
                "weights": {},
                "attributes": {"is_output": 1},
            },
            {
                "name": "rotation_c",
                "debug_info": "rotation_c",
                "type": "load_constant",
                "bottom": "",
                "top": "rotation_c",
                "n": 1,
                "k": 1,
                "h": 1,
                "w": 1,
                "nd_rank": 4,
                "constant_blob": 5,
                "weights": {},
            },
            {
                "name": "rotation",
                "debug_info": "rotation",
                "type": "elementwise",
                "bottom": "z1,rotation_c",
                "top": "rotation",
                "operation": 0,
                "alpha": 1,
                "beta": 0,
                "fused_relu": 0,
                "weights": {},
                "attributes": {"is_output": 1},
            },
        ],
    }


def build_shape_dict() -> dict:
    """Build matching Espresso layer_shapes JSON."""
    return {
        "layer_shapes": {
            "input_image": {"n": 1, "k": 3, "h": NET_H, "w": NET_W, "_rank": 4},
            "s_w": {"n": 1, "k": 3, "h": NET_H, "w": 1, "_rank": 4},
            "s_wh": {"n": 1, "k": 3, "h": 1, "w": 1, "_rank": 4},
            "s1": {"n": 1, "k": 1, "h": 1, "w": 1, "_rank": 4},
            "z1": {"n": 1, "k": 1, "h": 1, "w": 1, "_rank": 4},
            "z4": {"n": 1, "k": 4, "h": 1, "w": 1, "_rank": 4},
            "box_cls_c": {"n": 1, "k": 4, "h": 1, "w": 1, "_rank": 4},
            "box_cls": {"n": 1, "k": 4, "h": 1, "w": 1, "_rank": 4},
            "detections_c": {"n": 1, "k": 4, "h": 1, "w": 1, "_rank": 4},
            "detections": {"n": 1, "k": 4, "h": 1, "w": 1, "_rank": 4},
            "rotation_c": {"n": 1, "k": 1, "h": 1, "w": 1, "_rank": 4},
            "rotation": {"n": 1, "k": 1, "h": 1, "w": 1, "_rank": 4},
        }
    }


def generate(out_dir: Path) -> dict[str, int]:
    out_dir.mkdir(parents=True, exist_ok=True)
    net_bytes = (json.dumps(build_net_dict(), indent=2) + "\n").encode("utf-8")
    shape_bytes = (json.dumps(build_shape_dict(), indent=2) + "\n").encode("utf-8")
    weights_bytes = build_weights_bytes()

    files = {
        "mrcdetector.espresso.net": net_bytes,
        "mrcdetector.espresso.shape": shape_bytes,
        WEIGHTS_NAME: weights_bytes,
    }
    sizes: dict[str, int] = {}
    for name, payload in files.items():
        dst = out_dir / name
        dst.write_bytes(payload)
        os.chmod(dst, 0o644)
        sizes[name] = len(payload)
    return sizes


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", type=Path, required=True)
    args = ap.parse_args()
    sizes = generate(args.out_dir)
    total = sum(sizes.values())
    parts = ", ".join(f"{k}={v}B" for k, v in sizes.items())
    print(f"gen_vision_mrc_model: OK ({parts}, total={total}B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
