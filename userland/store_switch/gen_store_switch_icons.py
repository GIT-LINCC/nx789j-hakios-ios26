#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 GIT-LINCC & contributors
"""Generate crisp pure-stdlib PNG icons (120x120 @2x, 180x180 @3x) for RedwoodStoreSwitch.app."""
from __future__ import annotations

import math
import struct
import sys
import zlib
from pathlib import Path


def _chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def _dist_seg(px: float, py: float, x1: float, y1: float, x2: float, y2: float) -> float:
    dx, dy = x2 - x1, y2 - y1
    l2 = dx * dx + dy * dy
    if l2 <= 1e-9:
        return math.hypot(px - x1, py - y1)
    t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / l2))
    return math.hypot(px - (x1 + t * dx), py - (y1 + t * dy))


def _clamp01(x: float) -> float:
    return 0.0 if x < 0.0 else (1.0 if x > 1.0 else x)


def render_icon(size: int) -> bytes:
    rows = bytearray()
    inv = 1.0 / float(size)
    stroke = 0.068
    aa = 1.4 * inv

    for y in range(size):
        rows.append(0)
        v = (y + 0.5) * inv
        for x in range(size):
            u = (x + 0.5) * inv
            # Rich App-Store-inspired cyan-to-indigo diagonal gradient
            t = _clamp01(0.55 * v + 0.45 * u)
            r = 22.0 * (1.0 - t) + 74.0 * t
            g = 178.0 * (1.0 - t) + 64.0 * t
            b = 252.0 * (1.0 - t) + 232.0 * t

            # Subtle dual-ring halo representing multi-region switch
            dist_c = math.hypot(u - 0.5, v - 0.5)
            ring = abs(dist_c - 0.37)
            ring_a = _clamp01((0.022 - ring) / aa) * 0.22
            r = r * (1.0 - ring_a) + 255.0 * ring_a
            g = g * (1.0 - ring_a) + 255.0 * ring_a
            b = b * (1.0 - ring_a) + 255.0 * ring_a

            # Stylized App Store 'A' (left/right legs + crossbar)
            d_left = _dist_seg(u, v, 0.50, 0.21, 0.28, 0.74)
            d_right = _dist_seg(u, v, 0.50, 0.21, 0.72, 0.74)
            d_bar = _dist_seg(u, v, 0.24, 0.58, 0.76, 0.58)
            d_a = min(d_left, d_right, d_bar)
            a_alpha = _clamp01((stroke * 0.5 - d_a) / aa)

            # Bottom-right swap badge (emerald/teal circle + double arrow glyph)
            bx, by, br = 0.75, 0.75, 0.175
            bd = math.hypot(u - bx, v - by)
            badge_border = _clamp01((br + 0.022 - bd) / aa)
            badge_fill = _clamp01((br - bd) / aa)

            # Composite white 'A'
            r = r * (1.0 - a_alpha) + 255.0 * a_alpha
            g = g * (1.0 - a_alpha) + 255.0 * a_alpha
            b = b * (1.0 - a_alpha) + 255.0 * a_alpha

            # Composite badge border (white) then emerald fill
            if badge_border > 0.0:
                r = r * (1.0 - badge_border) + 255.0 * badge_border
                g = g * (1.0 - badge_border) + 255.0 * badge_border
                b = b * (1.0 - badge_border) + 255.0 * badge_border
            if badge_fill > 0.0:
                r = r * (1.0 - badge_fill) + 24.0 * badge_fill
                g = g * (1.0 - badge_fill) + 196.0 * badge_fill
                b = b * (1.0 - badge_fill) + 128.0 * badge_fill
                # Crisp twin horizontal swap arrows inside badge
                s_w = 0.022
                d_top = min(
                    _dist_seg(u, v, bx - 0.085, by - 0.042, bx + 0.085, by - 0.042),
                    _dist_seg(u, v, bx + 0.045, by - 0.082, bx + 0.085, by - 0.042),
                    _dist_seg(u, v, bx + 0.045, by - 0.002, bx + 0.085, by - 0.042),
                )
                d_bot = min(
                    _dist_seg(u, v, bx + 0.085, by + 0.042, bx - 0.085, by + 0.042),
                    _dist_seg(u, v, bx - 0.045, by + 0.002, bx - 0.085, by + 0.042),
                    _dist_seg(u, v, bx - 0.045, by + 0.082, bx - 0.085, by + 0.042),
                )
                arr_a = _clamp01((s_w * 0.5 - min(d_top, d_bot)) / aa) * badge_fill
                r = r * (1.0 - arr_a) + 255.0 * arr_a
                g = g * (1.0 - arr_a) + 255.0 * arr_a
                b = b * (1.0 - arr_a) + 255.0 * arr_a

            rows.append(int(max(0, min(255, round(r)))))
            rows.append(int(max(0, min(255, round(g)))))
            rows.append(int(max(0, min(255, round(b)))))

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(rows), 9)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <out_app_dir>", file=sys.stderr)
        return 2
    out_dir = Path(argv[1])
    out_dir.mkdir(parents=True, exist_ok=True)
    for fname, sz in [("AppIcon60x60@2x.png", 120), ("AppIcon60x60@3x.png", 180)]:
        (out_dir / fname).write_bytes(render_icon(sz))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
