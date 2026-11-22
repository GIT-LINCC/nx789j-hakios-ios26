#!/usr/bin/env python3
"""Capture live PNG screenshot from NX789J trial-58 Dual-CDC console (MI_00)."""
import shutil
import sys
import time
from pathlib import Path

SCRATCH = Path(__file__).resolve().parent
sys.path.insert(0, r"H:\nx789j-hakios-ios26\scripts\host")
sys.path.insert(0, str(SCRATCH))

from usb_cdc_terminal_v2 import ControlClient, crc32_ieee, list_serial_ports, open_port  # noqa: E402
from usb_cdc_terminal import decode_screenshot_rgb, encode_png_rgb24  # noqa: E402

OUT_PNG = Path(r"L:\hakios-artifacts\nx789j\stage2\trial-58\shot_desktop.png")
BRAIN_PNG = Path(r"C:\Users\lcc\.gemini\antigravity\brain\34bd6f1f-2b8e-4e03-894c-00c5059df811\t58_desktop.png")

ports = [p for p in list_serial_ports() if p.get("match_qud")]
if not ports:
    raise SystemExit("ERROR: no Dual-CDC console port found")

port_name = ports[0]["port"]
ser = open_port(port_name)
client = ControlClient(ser, quiet_replies=True)
t0 = time.monotonic()
try:
    sess, seq = client.hello()
    info = client.request(sess, seq, "SCREENSHOT", timeout_s=10.0)
    seq += 1
    if info["status"] != "OK" or info["kv"].get("state") != "ready":
        raise RuntimeError(f"SCREENSHOT refused: {info}")
    width = int(info["kv"]["width"])
    height = int(info["kv"]["height"])
    encoding = info["kv"]["encoding"]
    encoded_total = int(info["kv"]["encoded"])
    expected_crc = int(info["kv"]["crc32"], 16)
    print(f"SCREENSHOT ready on {port_name}: {width}x{height} enc={encoding} encoded={encoded_total}", flush=True)

    data = bytearray()
    chunks = 0
    while len(data) < encoded_total:
        part = client.request(sess, seq, "SHOTNEXT", timeout_s=10.0)
        seq += 1
        if part["status"] != "OK" or part["kv"].get("state") != "data":
            if part["kv"].get("state") == "done":
                break
            raise RuntimeError(f"SHOTNEXT failed at chunk {chunks}: {part}")
        offset = int(part["kv"]["offset"])
        if offset != len(data):
            raise RuntimeError(f"offset mismatch: {offset} != {len(data)}")
        data.extend(bytes.fromhex(part["kv"]["data"]))
        chunks += 1

    rgb = decode_screenshot_rgb(bytes(data), width, height, encoding)
    actual_crc = crc32_ieee(rgb)
    if actual_crc != expected_crc:
        raise RuntimeError(f"CRC mismatch: {actual_crc:08x} != {expected_crc:08x}")
    png_bytes = encode_png_rgb24(rgb, width, height)
    OUT_PNG.write_bytes(png_bytes)
    shutil.copy2(OUT_PNG, BRAIN_PNG)
    print(f"SAVED {OUT_PNG} & {BRAIN_PNG} ({width}x{height}, {len(png_bytes)} B, {chunks} chunks, {time.monotonic()-t0:.1f}s)", flush=True)
finally:
    ser.close()
