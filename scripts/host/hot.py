#!/usr/bin/env python3
"""High-speed USB hot-update, remote exec, file transfer & respring client for NX789J iOS 26 (hotd)."""
import argparse
from pathlib import Path
import struct
import sys
import time
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from usb_cdc_terminal_v2 import list_serial_ports, open_port  # noqa: E402

OP_PING = 1
OP_PUT_BEGIN = 2
OP_PUT_CHUNK = 3
OP_PUT_FINISH = 4
OP_GET_FILE = 5
OP_SYSCTL = 6
OP_RESPRING = 7
OP_REVERT = 8
OP_PS = 9
OP_RUN = 10
OP_BENCH_RX = 11
OP_BENCH_TX = 12
OP_STAT = 13

CHUNK_SIZE = 262144  # 256 KiB per CRC32-verified chunk


def crc32_ieee(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def find_hotd_port(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    ports = list_serial_ports()
    for p in ports:
        if p.get('match_hotd'):
            return p['port']
    raise RuntimeError(f'No Dual-CDC hotd data port (VID_1209&PID_316E&MI_02) found. Ports={ports}')


class HotClient:
    def __init__(self, port: str):
        self.port = port
        self.ser = open_port(port, timeout_ms=50, buf_bytes=524288)
        self.seq = 1
        self._buf = bytearray()

    def close(self) -> None:
        self.ser.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def _read_exact(self, n: int, timeout_s: float = 15.0) -> bytes:
        deadline = time.monotonic() + timeout_s
        while len(self._buf) < n:
            if time.monotonic() > deadline:
                raise TimeoutError(f'Timed out reading {n} bytes (got {len(self._buf)})')
            chunk = self.ser.read(max(65536, n - len(self._buf)))
            if chunk:
                self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _read_magic(self, timeout_s: float = 15.0) -> None:
        deadline = time.monotonic() + timeout_s
        while True:
            idx = self._buf.find(b'HOTR')
            if idx >= 0:
                del self._buf[: idx + 4]
                return
            if len(self._buf) > 3:
                del self._buf[:-3]
            if time.monotonic() > deadline:
                raise TimeoutError('Timed out waiting for HOTR reply magic')
            chunk = self.ser.read(65536)
            if chunk:
                self._buf.extend(chunk)

    def call(self, op: int, payload: bytes = b'', timeout_s: float = 15.0) -> tuple[int, bytes]:
        seq = self.seq
        self.seq += 1
        hdr = struct.pack('<4sIIII', b'HOT1', op, seq, len(payload), crc32_ieee(payload))
        frame = hdr + payload
        # Ensure short packet if exact multiple of 512B so DWC3 32KiB OUT TRB completes immediately
        if len(frame) % 512 == 0:
            frame += b'\x00'
        self.ser.write(frame)

        while True:
            self._read_magic(timeout_s=timeout_s)
            rest = self._read_exact(16, timeout_s=timeout_s)
            status, rseq, rlen, rcrc = struct.unpack('<IIII', rest)
            rpayload = self._read_exact(rlen, timeout_s=timeout_s) if rlen else b''
            if crc32_ieee(rpayload) != rcrc:
                raise IOError(f'Reply CRC mismatch for seq={rseq}')
            if rseq == seq:
                return status, rpayload


def cmd_ping(c: HotClient, args) -> int:
    t0 = time.monotonic()
    st, data = c.call(OP_PING)
    dt = (time.monotonic() - t0) * 1000.0
    print(f'status={st} rtt={dt:.2f}ms reply={data.decode("utf-8", errors="replace")}')
    return 0 if st == 0 else 1


def cmd_bench(c: HotClient, args) -> int:
    mb = args.mb
    total = mb * 1024 * 1024
    chunk = bytes(i & 0xFF for i in range(CHUNK_SIZE))
    n_chunks = total // CHUNK_SIZE

    t0 = time.monotonic()
    for _ in range(n_chunks):
        st, _ = c.call(OP_BENCH_RX, chunk)
        if st != 0:
            raise RuntimeError(f'BENCH_RX failed: {st}')
    dt_tx = time.monotonic() - t0
    print(f'PC -> iOS (RX): {mb} MiB in {dt_tx:.3f}s = {(total / (1024*1024)) / dt_tx:.2f} MiB/s')

    t0 = time.monotonic()
    req = struct.pack('<I', CHUNK_SIZE)
    for _ in range(n_chunks):
        st, data = c.call(OP_BENCH_TX, req)
        if st != 0 or len(data) != CHUNK_SIZE:
            raise RuntimeError(f'BENCH_TX failed: st={st} len={len(data)}')
    dt_rx = time.monotonic() - t0
    print(f'iOS -> PC (TX): {mb} MiB in {dt_rx:.3f}s = {(total / (1024*1024)) / dt_rx:.2f} MiB/s')
    return 0


def cmd_push(c: HotClient, args) -> int:
    src = Path(args.local)
    data = src.read_bytes()
    mode = int(args.mode, 8)
    remote = args.remote
    full_crc = crc32_ieee(data)

    t0 = time.monotonic()
    begin_payload = struct.pack('<IQ', mode, len(data)) + remote.encode('utf-8') + b'\x00'
    st, msg = c.call(OP_PUT_BEGIN, begin_payload)
    if st != 0:
        print(f'PUT_BEGIN error {st}: {msg.decode("utf-8", errors="replace")}')
        return 1

    off = 0
    while off < len(data):
        part = data[off : off + CHUNK_SIZE]
        st, r = c.call(OP_PUT_CHUNK, part)
        if st != 0:
            print(f'PUT_CHUNK error {st} at {off}: {r.decode("utf-8", errors="replace")}')
            return 1
        off += len(part)

    st, msg = c.call(OP_PUT_FINISH, struct.pack('<I', full_crc))
    dt = time.monotonic() - t0
    mbps = (len(data) / (1024 * 1024)) / max(dt, 1e-6)
    print(f'status={st} {msg.decode("utf-8", errors="replace")} ({dt:.3f}s, {mbps:.2f} MiB/s)')
    if st != 0:
        return 1

    if args.respring:
        st2, r2 = c.call(OP_RESPRING)
        print(f'respring status={st2}: {r2.decode("utf-8", errors="replace")}')
    return 0


def cmd_pull(c: HotClient, args) -> int:
    remote = args.remote.encode('utf-8') + b'\x00'
    out = bytearray()
    off = 0
    t0 = time.monotonic()
    while True:
        req = struct.pack('<QI', off, CHUNK_SIZE) + remote
        st, data = c.call(OP_GET_FILE, req)
        if st != 0:
            print(f'GET_FILE error {st}: {data.decode("utf-8", errors="replace")}')
            return 1
        fsz = struct.unpack_from('<Q', data, 0)[0]
        chunk = data[8:]
        out.extend(chunk)
        off += len(chunk)
        if off >= fsz or not chunk:
            break
    Path(args.local).write_bytes(bytes(out))
    dt = time.monotonic() - t0
    print(f'pulled {len(out)} B -> {args.local} ({dt:.3f}s, {(len(out)/(1024*1024))/max(dt,1e-6):.2f} MiB/s)')
    return 0


def cmd_respring(c: HotClient, args) -> int:
    payload = ' '.join(args.procs).encode('utf-8') if args.procs else b''
    st, data = c.call(OP_RESPRING, payload)
    print(f'status={st}: {data.decode("utf-8", errors="replace")}')
    return 0 if st == 0 else 1


def cmd_revert(c: HotClient, args) -> int:
    st, data = c.call(OP_REVERT, args.remote.encode('utf-8'))
    print(f'status={st}: {data.decode("utf-8", errors="replace")}')
    if st == 0 and args.respring:
        st2, r2 = c.call(OP_RESPRING)
        print(f'respring status={st2}: {r2.decode("utf-8", errors="replace")}')
    return 0 if st == 0 else 1


def cmd_ps(c: HotClient, args) -> int:
    st, data = c.call(OP_PS)
    if st != 0:
        print(f'error {st}: {data.decode("utf-8", errors="replace")}')
        return 1
    sys.stdout.write(data.decode('utf-8', errors='replace'))
    return 0


def cmd_run(c: HotClient, args) -> int:
    payload = b'\x00'.join(a.encode('utf-8') for a in args.cmd) + b'\x00'
    st, data = c.call(OP_RUN, payload, timeout_s=25.0)
    if st != 0:
        print(f'RUN error {st}: {data.decode("utf-8", errors="replace")}')
        return 1
    rc = struct.unpack_from('<i', data, 0)[0]
    out = data[4:].decode('utf-8', errors='replace')
    if out:
        sys.stdout.write(out)
        if not out.endswith('\n'):
            sys.stdout.write('\n')
    print(f'[exit={rc}]')
    return 0 if rc == 0 else 1


def cmd_stat(c: HotClient, args) -> int:
    st, data = c.call(OP_STAT, args.remote.encode('utf-8'))
    print(f'status={st}: {data.decode("utf-8", errors="replace")}')
    return 0 if st == 0 else 1


def cmd_sysctl(c: HotClient, args) -> int:
    arg = args.name if args.value is None else f'{args.name}={args.value}'
    st, data = c.call(OP_SYSCTL, arg.encode('utf-8'))
    print(f'status={st}: {data.decode("utf-8", errors="replace")}')
    return 0 if st == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description='NX789J iOS 26 high-speed USB hot-update client')
    ap.add_argument('--port', help='Explicit COM port (auto-detects VID_1209&PID_316E&MI_02 by default)')
    sub = ap.add_subparsers(dest='sub', required=True)

    sub.add_parser('ping')
    pb = sub.add_parser('bench')
    pb.add_argument('--mb', type=int, default=8)

    pp = sub.add_parser('push')
    pp.add_argument('local')
    pp.add_argument('remote')
    pp.add_argument('--mode', default='0755')
    pp.add_argument('--respring', action='store_true')

    pl = sub.add_parser('pull')
    pl.add_argument('remote')
    pl.add_argument('local')

    pr = sub.add_parser('respring')
    pr.add_argument('procs', nargs='*')

    pv = sub.add_parser('revert')
    pv.add_argument('remote')
    pv.add_argument('--respring', action='store_true')

    sub.add_parser('ps')

    px = sub.add_parser('run')
    px.add_argument('cmd', nargs=argparse.REMAINDER)

    ps = sub.add_parser('stat')
    ps.add_argument('remote')

    py = sub.add_parser('sysctl')
    py.add_argument('name')
    py.add_argument('value', nargs='?')

    args = ap.parse_args()
    port = find_hotd_port(args.port)
    with HotClient(port) as client:
        fn = {
            'ping': cmd_ping,
            'bench': cmd_bench,
            'push': cmd_push,
            'pull': cmd_pull,
            'respring': cmd_respring,
            'revert': cmd_revert,
            'ps': cmd_ps,
            'run': cmd_run,
            'stat': cmd_stat,
            'sysctl': cmd_sysctl,
        }[args.sub]
        return fn(client, args)


if __name__ == '__main__':
    raise SystemExit(main())
