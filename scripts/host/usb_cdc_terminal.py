#!/usr/bin/env python3
"""Host terminal and screenshot client for SM8750 QcomXnuUsbDebug (CDC ACM + SXNU1).

Works on Windows without third-party packages (uses Win32 kernel32 via ctypes
plus zlib/struct for PNG encoding) and falls back to pyserial on POSIX systems.
"""
import argparse
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time
import zlib

DEFAULT_VID = 0x1209
DEFAULT_PID = 0x316D


def crc32_ieee(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def build_sxnu1_frame(session: int, seq: int, verb: str) -> bytes:
    """Build an SXNU1 control line: SXNU1 <16hex> <8hex> <VERB> <8hex>\\n."""
    body = f'SXNU1 {session:016x} {seq:08x} {verb}'.encode('ascii')
    crc = crc32_ieee(body)
    return body + f' {crc:08x}\n'.encode('ascii')


def parse_sxnu1_reply(line: str) -> dict | None:
    """Parse and CRC-verify an SXNU1R reply line; returns None if not a valid reply."""
    text = line.rstrip('\r\n')
    if not text.startswith('SXNU1R '):
        return None
    idx = text.rfind(' ')
    if idx < 0:
        return None
    body, crc_hex = text[:idx], text[idx + 1:]
    if len(crc_hex) != 8:
        return None
    try:
        expected_crc = int(crc_hex, 16)
    except ValueError:
        return None
    if crc32_ieee(body.encode('ascii', errors='strict')) != expected_crc:
        return None
    parts = body.split()
    if len(parts) < 5:
        return None
    try:
        session = int(parts[1], 16)
        seq = int(parts[2], 16)
    except ValueError:
        return None
    kv = {}
    for item in parts[5:]:
        if '=' in item:
            k, v = item.split('=', 1)
            kv[k] = v
    return {
        'session': session,
        'seq': seq,
        'verb': parts[3],
        'status': parts[4],
        'kv': kv,
    }


def decode_screenshot_rgb(payload: bytes, width: int, height: int, encoding: str) -> bytes:
    """Decode raw rgb or RLE [count, R, G, B] stream into packed RGB888 bytes."""
    expected = width * height * 3
    if encoding == 'rgb':
        if len(payload) != expected:
            raise ValueError(f'rgb payload length {len(payload)} != {expected}')
        return payload
    if encoding == 'rle':
        if len(payload) % 4 != 0:
            raise ValueError(f'rle payload length {len(payload)} is not a multiple of 4')
        out = bytearray()
        mv = memoryview(payload)
        for i in range(0, len(payload), 4):
            count = payload[i]
            if count == 0:
                raise ValueError('invalid zero run-length in rle stream')
            out.extend(mv[i + 1 : i + 4].tobytes() * count)
        if len(out) != expected:
            raise ValueError(f'decoded rle bytes {len(out)} != {expected}')
        return bytes(out)
    raise ValueError(f'unsupported encoding {encoding!r}')


def encode_png_rgb24(rgb: bytes, width: int, height: int) -> bytes:
    """Write a lossless RGB24 PNG image using only stdlib zlib and struct."""
    if len(rgb) != width * height * 3:
        raise ValueError(f'RGB size mismatch: {len(rgb)} != {width * height * 3}')
    stride = width * 3
    raw = bytearray((stride + 1) * height)
    for y in range(height):
        dst = y * (stride + 1)
        src = y * stride
        raw[dst] = 0
        raw[dst + 1 : dst + 1 + stride] = rgb[src : src + stride]

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack('>I', len(data)) + tag + data + struct.pack('>I', zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', ihdr) + chunk(b'IDAT', idat) + chunk(b'IEND', b'')


def list_serial_ports() -> list[dict]:
    """Enumerate available serial ports, prioritizing USB VID_1209&PID_316D matches."""
    ports: list[dict] = []
    if os.name == 'nt':
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'HARDWARE\DEVICEMAP\SERIALCOMM') as key:
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(key, idx)
                        ports.append({'port': val, 'source': name, 'match_qud': False, 'description': ''})
                        idx += 1
                    except OSError:
                        break
        except OSError:
            pass
        try:
            res = subprocess.run(
                [
                    'powershell', '-NoProfile', '-Command',
                    "Get-CimInstance Win32_PnPEntity | Where-Object { $_.Name -match '\\(COM\\d+\\)' } | "
                    "ForEach-Object { \"$($_.Name)|$($_.PNPDeviceID)\" }",
                ],
                capture_output=True, text=True, timeout=5,
            )
            by_port = {p['port']: p for p in ports}
            for line in res.stdout.splitlines():
                m = re.search(r'\((COM\d+)\)', line)
                if not m:
                    continue
                com = m.group(1)
                desc, _, pnp = line.partition('|')
                entry = by_port.setdefault(com, {'port': com, 'source': '', 'match_qud': False, 'description': ''})
                entry['description'] = desc.strip()
                entry['pnp_id'] = pnp.strip()
                if f'VID_{DEFAULT_VID:04X}&PID_{DEFAULT_PID:04X}' in pnp.upper():
                    entry['match_qud'] = True
        except Exception:
            pass
        ports.sort(key=lambda x: (not x.get('match_qud', False), x['port']))
        return ports

    for cand in sorted(Path('/dev').glob('ttyACM*')) + sorted(Path('/dev').glob('tty.usbmodem*')):
        ports.append({'port': str(cand), 'source': 'dev', 'match_qud': True, 'description': ''})
    return ports


class Win32SerialPort:
    """Minimal ctypes kernel32 COM port wrapper with 115200 8N1 and DTR/RTS asserted."""

    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    OPEN_EXISTING = 3
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    SETDTR = 5
    SETRTS = 3
    PURGE_RXCLEAR = 0x0008
    PURGE_TXCLEAR = 0x0004

    class DCB(ctypes.Structure):
        _fields_ = [
            ('DCBlength', wintypes.DWORD),
            ('BaudRate', wintypes.DWORD),
            ('fBits', wintypes.DWORD),
            ('wReserved', wintypes.WORD),
            ('XonLim', wintypes.WORD),
            ('XoffLim', wintypes.WORD),
            ('ByteSize', wintypes.BYTE),
            ('Parity', wintypes.BYTE),
            ('StopBits', wintypes.BYTE),
            ('XonChar', ctypes.c_char),
            ('XoffChar', ctypes.c_char),
            ('ErrorChar', ctypes.c_char),
            ('EofChar', ctypes.c_char),
            ('EvtChar', ctypes.c_char),
            ('wReserved1', wintypes.WORD),
        ]

    class COMMTIMEOUTS(ctypes.Structure):
        _fields_ = [
            ('ReadIntervalTimeout', wintypes.DWORD),
            ('ReadTotalTimeoutMultiplier', wintypes.DWORD),
            ('ReadTotalTimeoutConstant', wintypes.DWORD),
            ('WriteTotalTimeoutMultiplier', wintypes.DWORD),
            ('WriteTotalTimeoutConstant', wintypes.DWORD),
        ]

    def __init__(self, port: str, baud: int = 115200, timeout_ms: int = 25):
        k32 = ctypes.windll.kernel32
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
        k32.WriteFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.GetCommState.argtypes = [wintypes.HANDLE, ctypes.POINTER(self.DCB)]
        k32.SetCommState.argtypes = [wintypes.HANDLE, ctypes.POINTER(self.DCB)]
        k32.SetCommTimeouts.argtypes = [wintypes.HANDLE, ctypes.POINTER(self.COMMTIMEOUTS)]
        k32.EscapeCommFunction.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k32.SetupComm.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
        k32.PurgeComm.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        self._k32 = k32
        dev = port if port.startswith('\\\\.\\') else f'\\\\.\\{port}'
        h = k32.CreateFileW(dev, self.GENERIC_READ | self.GENERIC_WRITE, 0, None, self.OPEN_EXISTING, 0, None)
        if not h or h == self.INVALID_HANDLE_VALUE:
            raise OSError(f'Failed to open {dev}: winerr={ctypes.GetLastError()}')
        self.handle = h
        try:
            k32.SetupComm(h, 65536, 16384)
            dcb = self.DCB()
            dcb.DCBlength = ctypes.sizeof(self.DCB)
            if not k32.GetCommState(h, ctypes.byref(dcb)):
                raise OSError(f'GetCommState failed: winerr={ctypes.GetLastError()}')
            dcb.BaudRate = baud
            dcb.ByteSize = 8
            dcb.Parity = 0
            dcb.StopBits = 0
            # fBinary=1, fDtrControl=1, fRtsControl=1
            dcb.fBits = (dcb.fBits & ~0x3F33) | 0x1011
            if not k32.SetCommState(h, ctypes.byref(dcb)):
                raise OSError(f'SetCommState failed: winerr={ctypes.GetLastError()}')
            to = self.COMMTIMEOUTS(0xFFFFFFFF, 0, timeout_ms, 0, 1000)
            if not k32.SetCommTimeouts(h, ctypes.byref(to)):
                raise OSError(f'SetCommTimeouts failed: winerr={ctypes.GetLastError()}')
            k32.EscapeCommFunction(h, self.SETDTR)
            k32.EscapeCommFunction(h, self.SETRTS)
        except Exception:
            self.close()
            raise

    def read(self, size: int = 4096) -> bytes:
        buf = (ctypes.c_char * size)()
        got = wintypes.DWORD(0)
        if not self._k32.ReadFile(self.handle, buf, size, ctypes.byref(got), None):
            raise OSError(f'ReadFile failed: winerr={ctypes.GetLastError()}')
        return bytes(buf[: got.value])

    def write(self, data: bytes) -> int:
        buf = ctypes.create_string_buffer(data, len(data))
        sent = wintypes.DWORD(0)
        if not self._k32.WriteFile(self.handle, buf, len(data), ctypes.byref(sent), None):
            raise OSError(f'WriteFile failed: winerr={ctypes.GetLastError()}')
        return sent.value

    def close(self) -> None:
        if getattr(self, 'handle', None):
            self._k32.CloseHandle(self.handle)
            self.handle = None


def open_port(port: str):
    if os.name == 'nt':
        return Win32SerialPort(port)
    import serial
    return serial.Serial(port, baudrate=115200, timeout=0.025, dsrdtr=True, rtscts=False)


class ControlClient:
    """Line-demuxing CDC console reader + SXNU1 command/screenshot RPC helper."""

    def __init__(self, ser, log_fp=None, quiet_replies: bool = True):
        self.ser = ser
        self.log_fp = log_fp
        self.quiet_replies = quiet_replies
        self._buf = bytearray()
        self.replies: list[dict] = []

    def pump(self, timeout_s: float = 0.05) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() <= deadline:
            chunk = self.ser.read(4096)
            if not chunk:
                if time.monotonic() >= deadline:
                    break
                continue
            self._buf.extend(chunk)
            while True:
                nl = self._buf.find(b'\n')
                if nl < 0:
                    break
                raw_line = bytes(self._buf[: nl + 1])
                del self._buf[: nl + 1]
                text = raw_line.decode('utf-8', errors='replace')
                reply = parse_sxnu1_reply(text)
                if reply is not None:
                    self.replies.append(reply)
                    if not self.quiet_replies:
                        sys.stdout.write(text)
                        sys.stdout.flush()
                    continue
                sys.stdout.write(text)
                sys.stdout.flush()
                if self.log_fp:
                    self.log_fp.write(text)
                    self.log_fp.flush()

    def request(self, session: int, seq: int, verb: str, timeout_s: float = 5.0) -> dict:
        self.ser.write(build_sxnu1_frame(session, seq, verb))
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            self.pump(0.02)
            for idx, r in enumerate(self.replies):
                if r['verb'] == verb and (verb == 'HELLO' or (r['session'] == session and r['seq'] == seq)):
                    return self.replies.pop(idx)
        raise TimeoutError(f'Timed out waiting for SXNU1R {verb} seq={seq:08x}')

    def hello(self) -> tuple[int, int]:
        r = self.request(0, 0, 'HELLO', timeout_s=5.0)
        if r['status'] != 'OK':
            raise RuntimeError(f'HELLO failed: {r}')
        return r['session'], int(r['kv'].get('last_seq', '0'), 16) + 1

    def screenshot(self, out_png: Path) -> None:
        session, seq = self.hello()
        info = self.request(session, seq, 'SCREENSHOT', timeout_s=10.0)
        seq += 1
        if info['status'] != 'OK' or info['kv'].get('state') != 'ready':
            raise RuntimeError(f'SCREENSHOT refused: {info}')
        width = int(info['kv']['width'])
        height = int(info['kv']['height'])
        expected_encoded = int(info['kv']['encoded'])
        expected_crc = int(info['kv']['crc32'], 16)
        encoding = info['kv'].get('encoding', 'rgb')

        data = bytearray()
        while len(data) < expected_encoded:
            part = self.request(session, seq, 'SHOTNEXT', timeout_s=5.0)
            seq += 1
            if part['status'] != 'OK' or part['kv'].get('state') != 'data':
                if part['kv'].get('state') == 'done':
                    break
                raise RuntimeError(f'SHOTNEXT failed: {part}')
            offset = int(part['kv']['offset'])
            if offset != len(data):
                raise RuntimeError(f'SHOTNEXT offset mismatch: got {offset} expected {len(data)}')
            data.extend(bytes.fromhex(part['kv']['data']))
        rgb = decode_screenshot_rgb(bytes(data), width, height, encoding)
        actual_crc = crc32_ieee(rgb)
        if actual_crc != expected_crc:
            raise RuntimeError(f'Screenshot CRC32 mismatch: {actual_crc:08x} != {expected_crc:08x}')
        out_png.parent.mkdir(parents=True, exist_ok=True)
        out_png.write_bytes(encode_png_rgb24(rgb, width, height))
        print(f'[HOST] Screenshot saved: {out_png} ({width}x{height}, {encoding}, {len(data)} wire B)', file=sys.stderr)


def auto_pick_port(explicit: str | None) -> str:
    if explicit:
        return explicit
    ports = list_serial_ports()
    qud = [p['port'] for p in ports if p.get('match_qud')]
    if len(qud) == 1:
        return qud[0]
    raise SystemExit(f'Cannot uniquely auto-select QUD CDC port; detected={ports}. Pass --port COMx')


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--list', action='store_true', help='List detected serial ports')
    ap.add_argument('--port', help='Serial port (e.g. COM12 or /dev/ttyACM0)')
    ap.add_argument('--seconds', type=float, default=0.0, help='Stream duration in seconds (0 = until Ctrl+C)')
    ap.add_argument('--log', type=Path, help='Save clean console text to file')
    ap.add_argument('--command', choices=('HELLO', 'PING', 'STATUS', 'REBOOT'), help='Send one SXNU1 command')
    ap.add_argument('--screenshot', type=Path, help='Capture live framebuffer screenshot into PNG')
    args = ap.parse_args()

    if args.list:
        for p in list_serial_ports():
            print(p)
        return 0

    port_name = auto_pick_port(args.port)
    log_fp = args.log.open('a', encoding='utf-8') if args.log else None
    ser = open_port(port_name)
    try:
        client = ControlClient(ser, log_fp=log_fp)
        if args.command:
            session, seq = client.hello()
            if args.command == 'HELLO':
                print(f'HELLO OK session={session:016x} next_seq={seq:08x}')
            else:
                r = client.request(session, seq, args.command)
                print(r)
        if args.screenshot:
            client.screenshot(args.screenshot)
        if args.seconds > 0.0 or (not args.command and not args.screenshot):
            end = time.monotonic() + args.seconds if args.seconds > 0.0 else None
            try:
                while end is None or time.monotonic() < end:
                    client.pump(0.1)
            except KeyboardInterrupt:
                pass
    finally:
        ser.close()
        if log_fp:
            log_fp.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
