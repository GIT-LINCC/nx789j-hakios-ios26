#!/usr/bin/env python3
"""Host terminal, screenshot & Dual-CDC discovery helper for SM8750 QcomXnuUsbDebug.

Supports both legacy single-port PID 0x316D and Dual-CDC IAD PID 0x316E:
  - MI_00 -> console / SXNU1 control channel (match_qud=True, role='console')
  - MI_02 -> high-speed binary data channel for /redwood/bin/hotd (match_hotd=True, role='data')
"""
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import re
import struct
import subprocess
import time
import zlib

DEFAULT_VID = 0x1209
LEGACY_PID = 0x316D
DUAL_PID = 0x316E


def crc32_ieee(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def build_sxnu1_frame(session: int, seq: int, verb: str) -> bytes:
    body = f'SXNU1 {session:016x} {seq:08x} {verb}'.encode('ascii')
    crc = crc32_ieee(body)
    return body + f' {crc:08x}\n'.encode('ascii')


def parse_sxnu1_reply(line: str) -> dict | None:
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


def list_serial_ports() -> list[dict]:
    """Enumerate Windows/POSIX serial ports with QUD Console (MI_00 / 316D) and Data (MI_02) tags."""
    ports: list[dict] = []
    if os.name == 'nt':
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'HARDWARE\DEVICEMAP\SERIALCOMM') as key:
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(key, idx)
                        ports.append({
                            'port': val, 'source': name, 'match_qud': False,
                            'match_hotd': False, 'role': '', 'description': '', 'pnp_id': '',
                        })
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
                entry = by_port.setdefault(com, {
                    'port': com, 'source': '', 'match_qud': False,
                    'match_hotd': False, 'role': '', 'description': '', 'pnp_id': '',
                })
                entry['description'] = desc.strip()
                entry['pnp_id'] = pnp.strip()
                up = pnp.upper()
                if f'VID_{DEFAULT_VID:04X}&PID_{LEGACY_PID:04X}' in up:
                    entry['match_qud'] = True
                    entry['role'] = 'console'
                elif f'VID_{DEFAULT_VID:04X}&PID_{DUAL_PID:04X}' in up:
                    if 'MI_02' in up:
                        entry['match_hotd'] = True
                        entry['role'] = 'data'
                    else:
                        entry['match_qud'] = True
                        entry['role'] = 'console'
        except Exception:
            pass
        ports.sort(key=lambda x: (not x.get('match_qud', False), not x.get('match_hotd', False), x['port']))
        return ports

    for cand in sorted(Path('/dev').glob('ttyACM*')) + sorted(Path('/dev').glob('tty.usbmodem*')):
        ports.append({'port': str(cand), 'source': 'dev', 'match_qud': True, 'match_hotd': False, 'role': 'console', 'description': '', 'pnp_id': ''})
    return ports


class Win32SerialPort:
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    OPEN_EXISTING = 3
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    SETDTR = 5
    SETRTS = 3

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

    def __init__(self, port: str, baud: int = 115200, timeout_ms: int = 25, buf_bytes: int = 524288, write_timeout_ms: int = 10000):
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
        self._k32 = k32
        dev = port if port.startswith('\\\\.\\') else f'\\\\.\\{port}'
        h = k32.CreateFileW(dev, self.GENERIC_READ | self.GENERIC_WRITE, 0, None, self.OPEN_EXISTING, 0, None)
        if not h or h == self.INVALID_HANDLE_VALUE:
            raise OSError(f'Failed to open {dev}: winerr={ctypes.GetLastError()}')
        self.handle = h
        try:
            k32.SetupComm(h, buf_bytes, buf_bytes)
            dcb = self.DCB()
            dcb.DCBlength = ctypes.sizeof(self.DCB)
            if not k32.GetCommState(h, ctypes.byref(dcb)):
                raise OSError(f'GetCommState failed: winerr={ctypes.GetLastError()}')
            dcb.BaudRate = baud
            dcb.ByteSize = 8
            dcb.Parity = 0
            dcb.StopBits = 0
            dcb.fBits = (dcb.fBits & ~0x3F33) | 0x1011
            if not k32.SetCommState(h, ctypes.byref(dcb)):
                raise OSError(f'SetCommState failed: winerr={ctypes.GetLastError()}')
            to = self.COMMTIMEOUTS(0xFFFFFFFF, 0, timeout_ms, 0, write_timeout_ms)
            if not k32.SetCommTimeouts(h, ctypes.byref(to)):
                raise OSError(f'SetCommTimeouts failed: winerr={ctypes.GetLastError()}')
            k32.EscapeCommFunction(h, self.SETDTR)
            k32.EscapeCommFunction(h, self.SETRTS)
        except Exception:
            self.close()
            raise

    def read(self, size: int = 65536) -> bytes:
        buf = (ctypes.c_char * size)()
        got = wintypes.DWORD(0)
        if not self._k32.ReadFile(self.handle, buf, size, ctypes.byref(got), None):
            raise OSError(f'ReadFile failed: winerr={ctypes.GetLastError()}')
        return bytes(buf[: got.value])

    def write(self, data: bytes) -> int:
        mv = memoryview(data)
        total = 0
        while total < len(data):
            chunk = mv[total : total + 65536].tobytes()
            buf = ctypes.create_string_buffer(chunk, len(chunk))
            sent = wintypes.DWORD(0)
            if not self._k32.WriteFile(self.handle, buf, len(chunk), ctypes.byref(sent), None):
                raise OSError(f'WriteFile failed: winerr={ctypes.GetLastError()}')
            if sent.value == 0:
                raise OSError('WriteFile timed out (0 bytes sent)')
            total += sent.value
        return total

    def close(self) -> None:
        if getattr(self, 'handle', None):
            self._k32.CloseHandle(self.handle)
            self.handle = None


def open_port(port: str, timeout_ms: int = 25, buf_bytes: int = 524288):
    if os.name == 'nt':
        return Win32SerialPort(port, timeout_ms=timeout_ms, buf_bytes=buf_bytes)
    import serial
    return serial.Serial(port, baudrate=115200, timeout=timeout_ms / 1000.0, dsrdtr=True, rtscts=False)


class ControlClient:
    def __init__(self, ser, log_fp=None, quiet_replies: bool = True):
        self.ser = ser
        self.log_fp = log_fp
        self.quiet_replies = quiet_replies
        self._buf = bytearray()
        self.replies: list[dict] = []

    def pump(self, timeout_s: float = 0.05, stop_on_reply: bool = False) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() <= deadline:
            chunk = self.ser.read(16384)
            if not chunk:
                if stop_on_reply and self.replies:
                    break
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
                    if not self.quiet_replies and self.log_fp:
                        self.log_fp.write(text)
                else:
                    if self.log_fp:
                        self.log_fp.write(text)
            if self.log_fp:
                self.log_fp.flush()
            if stop_on_reply and self.replies:
                break

    def request(self, session: int, seq: int, verb: str, timeout_s: float = 5.0) -> dict:
        self.ser.write(build_sxnu1_frame(session, seq, verb))
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            for idx, r in enumerate(self.replies):
                if r['verb'] == verb and (verb == 'HELLO' or (r['session'] == session and r['seq'] == seq)):
                    return self.replies.pop(idx)
            self.pump(0.05, stop_on_reply=True)
        for idx, r in enumerate(self.replies):
            if r['verb'] == verb and (verb == 'HELLO' or (r['session'] == session and r['seq'] == seq)):
                return self.replies.pop(idx)
        raise TimeoutError(f'SXNU1 {verb} timed out after {timeout_s}s')

    def hello(self, timeout_s: float = 5.0) -> tuple[int, int]:
        r = self.request(0, 0, 'HELLO', timeout_s=timeout_s)
        if r['status'] != 'OK':
            raise RuntimeError(f'SXNU1 HELLO failed: {r}')
        return r['session'], int(r['kv'].get('last_seq', '0'), 16) + 1
