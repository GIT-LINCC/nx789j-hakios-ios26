#!/usr/bin/env python3
"""Host-side 30-60 FPS live gameplay video capture & automated temporal glitch analyzer.

Drives /redwood/bin/redwood_fbcap on the phone over COM7 (hot.py), pulls the
compressed RWV1 clip, deletes the temporary file on device, encodes an H.264
MP4 via local ffmpeg.exe (optional rotation for landscape games), and computes
quantitative temporal metrics:
  - actual unique FPS & DPU fb_seq cadence
  - max freeze span (ms) & black-frame count
  - step-2 (A-B-A) and step-3 (A-B-C-A) temporal ping-pong / frame-reversal ratios
  - optional instant full-res PNG screenshot (--shot-only)
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import statistics
import struct
import subprocess
import sys
import zlib

REPO_ROOT = Path(__file__).resolve().parents[2]
HOT_PY = REPO_ROOT / "scripts" / "host" / "hot.py"
RWV_HDR_FMT = "<4s7I"
RWV_HDR_SIZE = struct.calcsize(RWV_HDR_FMT)
RWV_FRM_FMT = "<2Q2I"
RWV_FRM_SIZE = struct.calcsize(RWV_FRM_FMT)

RWV_FRAME_DUP = 0
RWV_FRAME_KEY_ZLIB = 1
RWV_FRAME_XOR_ZLIB = 2


def find_ffmpeg() -> str:
    found = shutil.which("ffmpeg")
    if found:
        return found
    winget = Path.home() / "AppData/Local/Microsoft/WinGet/Links/ffmpeg.exe"
    if winget.is_file():
        return str(winget)
    raise RuntimeError("ffmpeg not found in PATH or WinGet Links")


def run_hot(args: list[str], timeout: int = 120) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, str(HOT_PY), *args]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(
            f"hot.py {' '.join(args)} failed (rc={r.returncode}):\n"
            f"stdout: {r.stdout}\nstderr: {r.stderr}"
        )
    return r


def decode_rwv(rwv_path: Path) -> tuple[dict, list[dict]]:
    data = rwv_path.read_bytes()
    if len(data) < RWV_HDR_SIZE:
        raise ValueError(f"RWV file too short ({len(data)} B)")
    magic, width, height, scale, target_fps, native_w, native_h, frame_count = struct.unpack_from(
        RWV_HDR_FMT, data, 0
    )
    if magic != b"RWV1":
        raise ValueError(f"Bad RWV magic: {magic!r}")
    frame_bytes = width * height * 3
    meta = {
        "width": width,
        "height": height,
        "scale": scale,
        "target_fps": target_fps,
        "native_w": native_w,
        "native_h": native_h,
        "header_frame_count": frame_count,
        "file_bytes": len(data),
    }

    frames: list[dict] = []
    prev_rgb: bytes | None = None
    off = RWV_HDR_SIZE
    while off + RWV_FRM_SIZE <= len(data):
        ts_ns, fb_seq, flags, plen = struct.unpack_from(RWV_FRM_FMT, data, off)
        off += RWV_FRM_SIZE
        if off + plen > len(data):
            break
        payload = data[off : off + plen]
        off += plen
        if flags == RWV_FRAME_DUP:
            if prev_rgb is None:
                continue
            rgb = prev_rgb
            is_dup = True
        elif flags == RWV_FRAME_KEY_ZLIB:
            rgb = zlib.decompress(payload)
            if len(rgb) != frame_bytes:
                raise ValueError(f"Keyframe size mismatch: {len(rgb)} != {frame_bytes}")
            prev_rgb = rgb
            is_dup = False
        elif flags == RWV_FRAME_XOR_ZLIB:
            if prev_rgb is None:
                raise ValueError("XOR delta before keyframe")
            delta = zlib.decompress(payload)
            if len(delta) != frame_bytes:
                raise ValueError(f"Delta size mismatch: {len(delta)} != {frame_bytes}")
            # Fast integer-chunk XOR in pure Python (100x faster than byte loop)
            a_int = int.from_bytes(prev_rgb, "little")
            d_int = int.from_bytes(delta, "little")
            rgb = (a_int ^ d_int).to_bytes(frame_bytes, "little")
            prev_rgb = rgb
            is_dup = False
        else:
            raise ValueError(f"Unknown RWV frame flags={flags}")
        frames.append(
            {
                "index": len(frames),
                "ts_ns": ts_ns,
                "fb_seq": fb_seq,
                "is_dup": is_dup,
                "rgb": rgb,
            }
        )
    return meta, frames


def frame_mad_sampled(a: bytes, b: bytes, stride_bytes: int = 33) -> float:
    """Fast Mean Absolute Difference on evenly strided bytes (pure Python, 0 extra deps)."""
    sa = a[::stride_bytes]
    sb = b[::stride_bytes]
    if not sa:
        return 0.0
    total = sum(abs(x - y) for x, y in zip(sa, sb))
    return total / len(sa)


def frame_mean_luma(rgb: bytes, stride_bytes: int = 99) -> float:
    s = rgb[::stride_bytes]
    return (sum(s) / len(s)) if s else 0.0


def analyze_temporal(meta: dict, frames: list[dict]) -> dict:
    if not frames:
        return {"error": "no frames decoded"}

    # Unique DPU flips (deduped by !is_dup and distinct content)
    uniq = [f for f in frames if not f["is_dup"]]
    dpu_flips = frames[-1]["fb_seq"] - frames[0]["fb_seq"]

    t0 = frames[0]["ts_ns"]
    t1 = frames[-1]["ts_ns"]
    if len(frames) > 1 and t1 > t0:
        span_ms = max(1.0, (t1 - t0) / 1e6)
    elif len(uniq) > 1 and uniq[-1]["ts_ns"] > uniq[0]["ts_ns"]:
        span_ms = max(1.0, (uniq[-1]["ts_ns"] - uniq[0]["ts_ns"]) / 1e6)
    elif len(frames) > 1 and meta["target_fps"] > 0:
        span_ms = (len(frames) - 1) * 1000.0 / meta["target_fps"]
    else:
        span_ms = 0.0

    # Freeze detection across sampled timeline
    max_freeze_ms = 0.0
    cur_freeze_start = frames[0]["ts_ns"]
    prev_seq = frames[0]["fb_seq"]
    for f in frames[1:]:
        if f["fb_seq"] == prev_seq:
            dur = (f["ts_ns"] - cur_freeze_start) / 1e6
            if dur > max_freeze_ms:
                max_freeze_ms = dur
        else:
            prev_seq = f["fb_seq"]
            cur_freeze_start = f["ts_ns"]

    # Black frame check on unique frames
    lumas = [frame_mean_luma(f["rgb"]) for f in uniq]
    black_unique = sum(1 for v in lumas if v < 3.0)

    # Temporal ping-pong / back-and-forth twitch detection on unique frames:
    # For consecutive unique frames (F_{i-1}, F_i, F_{i+1}) with genuine motion:
    #   smooth forward motion has d(F_{i-1}, F_{i+1}) > min(d(F_{i-1}, F_i), d(F_i, F_{i+1}))
    #   A-B-A ping-pong twitch has d(F_{i-1}, F_{i+1}) < 0.78 * min(d1_prev, d1_next)
    motion_triplets = 0
    ping_pong_2 = 0
    ping_pong_3 = 0
    ratios_2: list[float] = []
    d1_list: list[float] = []
    worst_events: list[dict] = []

    for i in range(1, len(uniq)):
        d1_list.append(frame_mad_sampled(uniq[i - 1]["rgb"], uniq[i]["rgb"]))

    for i in range(1, len(uniq) - 1):
        d_prev = d1_list[i - 1]
        d_next = d1_list[i]
        d_min = min(d_prev, d_next)
        if d_min < 1.2:
            continue
        motion_triplets += 1
        d2 = frame_mad_sampled(uniq[i - 1]["rgb"], uniq[i + 1]["rgb"])
        r2 = d2 / d_min
        ratios_2.append(r2)
        is_pp2 = r2 < 0.78
        if is_pp2:
            ping_pong_2 += 1
            if len(worst_events) < 12:
                worst_events.append(
                    {
                        "type": "A-B-A",
                        "uniq_idx": i,
                        "t_ms": round((uniq[i]["ts_ns"] - t0) / 1e6, 1),
                        "fb_seq": uniq[i]["fb_seq"],
                        "d_prev": round(d_prev, 2),
                        "d_next": round(d_next, 2),
                        "d2": round(d2, 2),
                        "ratio": round(r2, 3),
                    }
                )
        if i >= 2:
            d3 = frame_mad_sampled(uniq[i - 2]["rgb"], uniq[i + 1]["rgb"])
            if d3 < 0.78 * d_next:
                ping_pong_3 += 1

    unique_fps = (len(uniq) - 1) * 1000.0 / span_ms if span_ms > 0 and len(uniq) > 1 else 0.0
    dpu_fps = dpu_flips * 1000.0 / span_ms if span_ms > 0 else 0.0

    return {
        "resolution": f"{meta['width']}x{meta['height']}",
        "native_resolution": f"{meta['native_w']}x{meta['native_h']}",
        "scale": meta["scale"],
        "target_fps": meta["target_fps"],
        "file_bytes": meta["file_bytes"],
        "captured_samples": len(frames),
        "unique_frames": len(uniq),
        "dup_frames": len(frames) - len(uniq),
        "duration_ms": round(span_ms, 1),
        "unique_fps": round(unique_fps, 2),
        "dpu_flips": dpu_flips,
        "dpu_fps": round(dpu_fps, 2),
        "max_freeze_ms": round(max_freeze_ms, 1),
        "black_unique_frames": black_unique,
        "mean_luma": round(statistics.mean(lumas), 2) if lumas else 0.0,
        "mean_step_mad": round(statistics.mean(d1_list), 2) if d1_list else 0.0,
        "motion_triplets": motion_triplets,
        "ping_pong_aba_count": ping_pong_2,
        "ping_pong_aba_ratio": round(ping_pong_2 / motion_triplets, 4) if motion_triplets else 0.0,
        "ping_pong_3step_count": ping_pong_3,
        "ping_pong_3step_ratio": round(ping_pong_3 / motion_triplets, 4) if motion_triplets else 0.0,
        "median_d2_over_d1": round(statistics.median(ratios_2), 3) if ratios_2 else None,
        "sample_events": worst_events[:8],
    }


def encode_media(meta: dict, frames: list[dict], out_path: Path, rotate: int, shot_only: bool) -> None:
    ffmpeg = find_ffmpeg()
    vf_parts = []
    if rotate == 90:
        vf_parts.append("transpose=1")
    elif rotate == 270:
        vf_parts.append("transpose=2")
    elif rotate == 180:
        vf_parts.append("hflip,vflip")
    vf_args = ["-vf", ",".join(vf_parts)] if vf_parts else []

    if shot_only:
        cmd = [
            ffmpeg, "-y", "-loglevel", "error",
            "-f", "rawvideo", "-pix_fmt", "rgb24",
            "-s", f"{meta['width']}x{meta['height']}",
            "-i", "pipe:0",
            *vf_args,
            "-frames:v", "1",
            str(out_path),
        ]
        p = subprocess.run(cmd, input=frames[0]["rgb"], capture_output=True)
        if p.returncode != 0:
            raise RuntimeError(f"ffmpeg PNG failed: {p.stderr.decode('utf-8', 'replace')}")
        return

    cmd = [
        ffmpeg, "-y", "-loglevel", "error",
        "-f", "rawvideo", "-pix_fmt", "rgb24",
        "-s", f"{meta['width']}x{meta['height']}",
        "-r", str(meta["target_fps"]),
        "-i", "pipe:0",
        *vf_args,
        "-c:v", "libx264", "-preset", "veryfast", "-crf", "18",
        "-pix_fmt", "yuv420p", "-movflags", "+faststart",
        str(out_path),
    ]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc.stdin is not None
    try:
        for f in frames:
            proc.stdin.write(f["rgb"])
        proc.stdin.close()
    except BrokenPipeError:
        pass
    err = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
    rc = proc.wait()
    if rc != 0:
        raise RuntimeError(f"ffmpeg MP4 failed (rc={rc}): {err}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Capture live NX789J gameplay video & detect temporal frame twitching.")
    ap.add_argument("--out", required=True, help="Output .mp4 (or .png with --shot-only)")
    ap.add_argument("--duration-ms", type=int, default=3500, help="Capture duration in ms (default 3500)")
    ap.add_argument("--fps", type=int, default=30, help="Target capture FPS (default 30)")
    ap.add_argument("--scale", type=int, default=4, help="Downsample factor 1/2/4/8 (default 4)")
    ap.add_argument("--rotate", type=int, choices=[0, 90, 180, 270], default=0,
                    help="Clockwise rotation degrees for landscape games (default 0)")
    ap.add_argument("--shot-only", action="store_true", help="Grab single frame & save PNG")
    ap.add_argument("--keep-rwv", action="store_true", help="Keep downloaded .rwv next to output")
    ap.add_argument("--from-rwv", help="Offline mode: decode & analyze an existing local .rwv file")
    args = ap.parse_args()

    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    rwv_local = Path(args.from_rwv).resolve() if args.from_rwv else out_path.with_suffix(".rwv")
    remote_tmp = f"/tmp/fbcap_{os.getpid()}.rwv"

    if not args.from_rwv:
        cap_cmd = ["run", "/redwood/bin/redwood_fbcap", "-o", remote_tmp, "-s", str(args.scale)]
        if args.shot_only:
            cap_cmd += ["-n", "1", "-f", "30"]
        else:
            cap_cmd += ["-d", str(args.duration_ms), "-f", str(args.fps)]
        try:
            r_cap = run_hot(cap_cmd, timeout=max(30, args.duration_ms // 1000 + 20))
            if r_cap.stdout.strip():
                print(r_cap.stdout.strip())
            run_hot(["pull", remote_tmp, str(rwv_local)], timeout=120)
        finally:
            try:
                run_hot(["run", "/jb/bin/rm", "-f", remote_tmp], timeout=15)
            except Exception:
                pass

    meta, frames = decode_rwv(rwv_local)
    metrics = analyze_temporal(meta, frames)
    encode_media(meta, frames, out_path, args.rotate, args.shot_only)

    metrics_path = out_path.with_suffix(".metrics.json")
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8", newline="\n")

    if not args.from_rwv and not args.keep_rwv and rwv_local.exists():
        rwv_local.unlink()

    print(json.dumps(metrics, indent=2))
    print(f"SAVED: {out_path} ({out_path.stat().st_size} B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
