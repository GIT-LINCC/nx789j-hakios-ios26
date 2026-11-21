#!/usr/bin/env python3
import sys, time
from pathlib import Path

sys.path.insert(0, r'H:\UniXNU-nx789j\scripts')
from usb_cdc_terminal import ControlClient, list_serial_ports, open_port, decode_screenshot_rgb, encode_png_rgb24, crc32_ieee

OUT_PNG = Path(r'C:\Users\lcc\.gemini\antigravity\brain\34bd6f1f-2b8e-4e03-894c-00c5059df811\scratch\t55_kbd.png')

ports = [p for p in list_serial_ports() if p.get('match_qud')]
if not ports:
    raise SystemExit("ERROR: no QUD CDC port")

ser = open_port(ports[0]['port'])
client = ControlClient(ser, quiet_replies=True)
t0 = time.monotonic()
try:
    sess, seq = client.hello()
    info = client.request(sess, seq, 'SCREENSHOT', timeout_s=10.0)
    seq += 1
    if info['status'] != 'OK' or info['kv'].get('state') != 'ready':
        raise RuntimeError(f"SCREENSHOT refused: {info}")
    width = int(info['kv']['width'])
    height = int(info['kv']['height'])
    encoding = info['kv']['encoding']
    encoded_total = int(info['kv']['encoded'])
    expected_crc = int(info['kv']['crc32'], 16)
    print(f"SCREENSHOT ready: {width}x{height} enc={encoding} encoded={encoded_total} (~{encoded_total//1536} chunks)", flush=True)

    data = bytearray()
    chunks = 0
    while len(data) < encoded_total:
        part = client.request(sess, seq, 'SHOTNEXT', timeout_s=10.0)
        seq += 1
        if part['status'] != 'OK':
            raise RuntimeError(f"SHOTNEXT failed at chunk {chunks}: {part}")
        offset = int(part['kv']['offset'])
        if offset != len(data):
            raise RuntimeError(f"offset mismatch: {offset} != {len(data)}")
        data.extend(bytes.fromhex(part['kv']['data']))
        chunks += 1
        if chunks % 500 == 0:
            pct = 100.0 * len(data) / encoded_total
            print(f"  chunks={chunks} {pct:.1f}% elapsed={time.monotonic()-t0:.1f}s", flush=True)

    rgb = decode_screenshot_rgb(bytes(data), width, height, encoding)
    actual_crc = crc32_ieee(rgb)
    if actual_crc != expected_crc:
        raise RuntimeError(f"CRC mismatch: {actual_crc:08x} != {expected_crc:08x}")
    OUT_PNG.write_bytes(encode_png_rgb24(rgb, width, height))
    print(f"SAVED {OUT_PNG} ({width}x{height}, {OUT_PNG.stat().st_size} B, {chunks} chunks, {time.monotonic()-t0:.1f}s)", flush=True)
finally:
    ser.close()
