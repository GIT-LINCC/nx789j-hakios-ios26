#!/usr/bin/env python3
"""High-speed USB hot-update, remote exec, file transfer & respring client for NX789J iOS 26 (hotd)."""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import os
from pathlib import Path
import selectors
import socket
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
OP_TUN_OPEN = 14
OP_TUN_CLOSE = 15
OP_TUN_XFER = 16
OP_TUN_RESET = 17

HOT_MAX_TUNNELS = 16
TUN_TX_FLAG_EOF = 1
TUN_CLOSE_SHUT_WR = 1
TUN_XFER_REP_HDR_FMT = '<4I16I'
TUN_XFER_REP_HDR_SIZE = struct.calcsize(TUN_XFER_REP_HDR_FMT)  # 80 B

CHUNK_SIZE = 262144  # 256 KiB per CRC32-verified chunk (push/bench/tunnel)
# Wave 29: Default OP_GET_FILE pull chunk size = 32,736 B so full reply wire frame
# (20 B HOTR hdr + 8 B fsz + 32,736 B data = 32,764 B) fits inside ONE single DWC3
# EP_DATA_IN 32 KiB TRB (DATA_EP_BYTES=32768) and ends on a non-512B-aligned short
# packet (508 B tail), preventing >100 KB tail stalls while staying 100% wire-compatible
# with both old and new hotd.
PULL_CHUNK_SIZE = 32736
PULL_MIN_CHUNK_SIZE = 4096
PULL_MAX_CHUNK_SIZE = 262144
PULL_DEFAULT_RETRIES = 4
PULL_DEFAULT_TIMEOUT_S = 15.0
HOT_MAX_REPLY_LEN = 1048576  # Sanity cap (2x HOT_MAX_PAYLOAD) against corrupt headers


def _choose_safe_pull_chunk(size: int) -> int:
    """Clamp pull chunk size to [PULL_MIN_CHUNK_SIZE, PULL_MAX_CHUNK_SIZE] and avoid 512B-aligned reply frames."""
    n = max(PULL_MIN_CHUNK_SIZE, min(PULL_MAX_CHUNK_SIZE, int(size)))
    # 20 B HOTR header + 8 B fsz = 28 B wire prefix; avoid exact 512 B USB HS packet multiples
    if (28 + n) % 512 == 0:
        n = max(PULL_MIN_CHUNK_SIZE, n - 4)
    return n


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
    def __init__(self, port: str | None = None, transport=None):
        self.port = port or 'custom'
        self.ser = transport if transport is not None else open_port(self.port, timeout_ms=50, buf_bytes=524288)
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
            t_req = time.monotonic()
            chunk = self.ser.read(max(65536, n - len(self._buf)))
            if chunk:
                self._buf.extend(chunk)
            elif time.monotonic() - t_req < 0.0005:
                time.sleep(0.001)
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
            t_req = time.monotonic()
            chunk = self.ser.read(65536)
            if chunk:
                self._buf.extend(chunk)
            elif time.monotonic() - t_req < 0.0005:
                time.sleep(0.001)

    def drain_rx(self, max_wait_s: float = 0.15) -> int:
        """Discard stale buffered/in-flight RX bytes after a timeout or CRC error before retrying."""
        discarded = len(self._buf)
        self._buf.clear()
        deadline = time.monotonic() + max_wait_s
        idle_reads = 0
        while time.monotonic() < deadline and idle_reads < 2:
            t_req = time.monotonic()
            try:
                chunk = self.ser.read(65536)
            except Exception:
                break
            if chunk:
                discarded += len(chunk)
                idle_reads = 0
            else:
                idle_reads += 1
                if time.monotonic() - t_req < 0.0005:
                    time.sleep(0.002)
        return discarded

    def call(self, op: int, payload: bytes = b'', timeout_s: float = 15.0) -> tuple[int, bytes]:
        seq = self.seq
        self.seq += 1
        hdr = struct.pack('<4sIIII', b'HOT1', op, seq, len(payload), crc32_ieee(payload))
        frame = hdr + payload
        # Ensure short packet if exact multiple of 512B so DWC3 32KiB OUT TRB completes immediately
        if len(frame) % 512 == 0:
            frame += b'\x00'
        self.ser.write(frame)

        deadline = time.monotonic() + timeout_s
        while True:
            rem = max(0.05, deadline - time.monotonic())
            self._read_magic(timeout_s=rem)
            rem = max(0.05, deadline - time.monotonic())
            rest = self._read_exact(16, timeout_s=rem)
            status, rseq, rlen, rcrc = struct.unpack('<IIII', rest)
            if rlen > HOT_MAX_REPLY_LEN:
                raise IOError(f'Reply payload_len {rlen} exceeds sanity cap {HOT_MAX_REPLY_LEN}')
            rem = max(0.05, deadline - time.monotonic())
            rpayload = self._read_exact(rlen, timeout_s=rem) if rlen else b''
            if crc32_ieee(rpayload) != rcrc:
                raise IOError(f'Reply CRC mismatch for seq={rseq}')
            if rseq == seq:
                return status, rpayload

    def pull_bytes(
        self,
        remote: str,
        chunk_size: int = PULL_CHUNK_SIZE,
        retries: int = PULL_DEFAULT_RETRIES,
        timeout_s: float = PULL_DEFAULT_TIMEOUT_S,
        progress_cb=None,
    ) -> tuple[bytes, dict]:
        """Pull a remote file via chunked OP_GET_FILE with adaptive shrink, retry & integrity checks.

        100% wire-compatible with both legacy and Wave-29 hotd (unchanged HOT1/HOTR OP_GET_FILE).
        """
        remote_b = remote.encode('utf-8') + b'\x00'
        cur_chunk = _choose_safe_pull_chunk(chunk_size)
        max_retries = max(0, int(retries))
        out = bytearray()
        off = 0
        expected_size: int | None = None
        chunks_ok = 0
        retries_used = 0
        t0 = time.monotonic()

        while True:
            req_len = cur_chunk
            if expected_size is not None:
                remaining = expected_size - off
                if remaining <= 0:
                    break
                if remaining < req_len:
                    req_len = remaining

            attempt = 0
            while True:
                req = struct.pack('<QI', off, req_len) + remote_b
                try:
                    st, data = self.call(OP_GET_FILE, req, timeout_s=timeout_s)
                    if st != 0:
                        msg = data.decode('utf-8', errors='replace')
                        raise RuntimeError(f'GET_FILE error {st} at off={off}: {msg}')
                    if len(data) < 8:
                        raise IOError(f'GET_FILE reply too short ({len(data)} B) at off={off}')
                    fsz = struct.unpack_from('<Q', data, 0)[0]
                    chunk = data[8:]
                    if len(chunk) > req_len:
                        raise IOError(f'GET_FILE reply overlong ({len(chunk)} > {req_len}) at off={off}')
                    break
                except (TimeoutError, IOError) as exc:
                    if attempt >= max_retries:
                        raise IOError(
                            f'GET_FILE failed at off={off}/{expected_size if expected_size is not None else "?"} '
                            f'after {attempt + 1} attempts (chunk={req_len} B): {exc}'
                        ) from exc
                    attempt += 1
                    retries_used += 1
                    self.drain_rx(max_wait_s=0.15)
                    # Adaptive chunk shrink to clear USB IN TRB/ZLP edge stalls
                    cur_chunk = _choose_safe_pull_chunk(max(PULL_MIN_CHUNK_SIZE, req_len // 2))
                    req_len = cur_chunk
                    if expected_size is not None:
                        remaining = expected_size - off
                        if remaining < req_len:
                            req_len = remaining

            if expected_size is None:
                expected_size = fsz
            elif fsz != expected_size and off + len(chunk) > fsz:
                # File shrank concurrently; clamp expected_size only if hotd reports exact new EOF
                expected_size = fsz

            if expected_size == 0:
                break

            if not chunk:
                raise IOError(
                    f'GET_FILE unexpected empty chunk at off={off} before expected_size={expected_size}'
                )

            out.extend(chunk)
            off += len(chunk)
            chunks_ok += 1
            if progress_cb is not None:
                progress_cb(off, expected_size, req_len, retries_used)
            if off >= expected_size:
                break

        if expected_size is None or len(out) != expected_size:
            raise IOError(
                f'GET_FILE incomplete transfer for {remote}: got {len(out)} B, expected {expected_size} B'
            )

        dt = time.monotonic() - t0
        stats = {
            'bytes': len(out),
            'expected_bytes': expected_size,
            'chunks': chunks_ok,
            'retries': retries_used,
            'final_chunk_size': cur_chunk,
            'elapsed_s': dt,
            'crc32': crc32_ieee(out),
        }
        return bytes(out), stats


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
    chunk_size = getattr(args, 'chunk_size', PULL_CHUNK_SIZE)
    retries = getattr(args, 'retries', PULL_DEFAULT_RETRIES)
    timeout_s = getattr(args, 'timeout', PULL_DEFAULT_TIMEOUT_S)
    try:
        data, stats = c.pull_bytes(
            args.remote,
            chunk_size=chunk_size,
            retries=retries,
            timeout_s=timeout_s,
        )
    except Exception as exc:
        print(f'PULL error: {exc}')
        return 1
    dst = Path(args.local)
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(f'.{dst.name}.hotpull.tmp')
    try:
        tmp.write_bytes(data)
        os.replace(tmp, dst)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    dt = stats['elapsed_s']
    mbps = (len(data) / (1024 * 1024)) / max(dt, 1e-6)
    retry_note = f', retries={stats["retries"]}, chunk={stats["final_chunk_size"]}B' if stats['retries'] else ''
    print(f'pulled {len(data)} B -> {args.local} ({dt:.3f}s, {mbps:.2f} MiB/s, chunks={stats["chunks"]}{retry_note}, crc={stats["crc32"]:08x})')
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


def parse_remote_target(spec: str) -> tuple[str, int]:
    """Parse '127.0.0.1:22' or '22' into (ipv4_host, port)."""
    s = spec.strip()
    if ':' in s:
        host, port_s = s.rsplit(':', 1)
        host = host.strip() or '127.0.0.1'
        if host == 'localhost':
            host = '127.0.0.1'
        port = int(port_s)
    else:
        host = '127.0.0.1'
        port = int(s)
    if not (1 <= port <= 65535):
        raise ValueError(f'Invalid remote port: {port}')
    socket.inet_aton(host)
    return host, port


@dataclass
class _LocalTunnel:
    tun_id: int
    sock: socket.socket
    tx_free: int = 65536
    out_buf: bytearray = field(default_factory=bytearray)
    local_eof: bool = False
    remote_eof: bool = False
    peer: str = ''


class HotTunnelBridge:
    """Multiplexed local TCP <-> hotd USB-C TCP tunnel bridge (supports SSH/SCP/SFTP up to 16 streams)."""

    def __init__(
        self,
        client: HotClient,
        listen_host: str,
        listen_port: int,
        remote_host: str,
        remote_port: int,
        verbose: bool = True,
    ):
        self.client = client
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.remote_host = remote_host
        self.remote_port = remote_port
        self.verbose = verbose
        self.sel = selectors.DefaultSelector()
        self.tunnels: dict[int, _LocalTunnel] = {}
        self._stop = False
        self._last_io = 0.0
        self.total_tx_bytes = 0
        self.total_rx_bytes = 0
        self.accepted_count = 0

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((listen_host, listen_port))
        srv.listen(HOT_MAX_TUNNELS)
        srv.setblocking(False)
        self.srv = srv
        self.bound_port = srv.getsockname()[1]
        self.sel.register(srv, selectors.EVENT_READ, data=('listen', -1))

    def stop(self) -> None:
        self._stop = True

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(msg, flush=True)

    def _update_interest(self, t: _LocalTunnel) -> None:
        events = 0
        if not t.local_eof and t.tx_free > 0:
            events |= selectors.EVENT_READ
        if t.out_buf:
            events |= selectors.EVENT_WRITE
        try:
            self.sel.unregister(t.sock)
        except Exception:
            pass
        if events:
            self.sel.register(t.sock, events, data=('client', t.tun_id))

    def _drop_tunnel(self, tid: int, notify_remote: bool = True) -> None:
        t = self.tunnels.pop(tid, None)
        if t is None:
            return
        try:
            self.sel.unregister(t.sock)
        except Exception:
            pass
        try:
            t.sock.close()
        except OSError:
            pass
        if notify_remote:
            try:
                self.client.call(OP_TUN_CLOSE, struct.pack('<II', tid, 0), timeout_s=5.0)
            except Exception:
                pass
        self._log(f'[tunnel] closed id={tid} ({t.peer})')

    def _accept_new(self) -> None:
        while True:
            try:
                csock, addr = self.srv.accept()
            except BlockingIOError:
                break
            except OSError:
                break
            csock.setblocking(False)
            try:
                csock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            req = struct.pack('<HH', self.remote_port, 0) + self.remote_host.encode('ascii') + b'\x00'
            st, rep = self.client.call(OP_TUN_OPEN, req, timeout_s=10.0)
            if st != 0 or len(rep) < 8:
                err_txt = rep.decode('utf-8', errors='replace')
                self._log(f'[tunnel] reject {addr[0]}:{addr[1]} -> {self.remote_host}:{self.remote_port}: status={st} {err_txt}')
                csock.close()
                continue
            tid, tx_cap = struct.unpack_from('<II', rep, 0)
            if tid in self.tunnels:
                self._drop_tunnel(tid, notify_remote=False)
            t = _LocalTunnel(tun_id=tid, sock=csock, tx_free=tx_cap, peer=f'{addr[0]}:{addr[1]}')
            self.tunnels[tid] = t
            self.accepted_count += 1
            self._last_io = time.monotonic()
            self._update_interest(t)
            self._log(f'[tunnel] open id={tid} {t.peer} -> iOS {self.remote_host}:{self.remote_port} (active={len(self.tunnels)})')

    def step(self) -> None:
        has_active = bool(self.tunnels)
        now = time.monotonic()
        hot = has_active and (now - self._last_io < 0.2)
        sel_timeout = 0.001 if hot else (0.005 if has_active else 0.05)

        tx_records: list[tuple[int, int, bytes]] = []
        tx_budget = CHUNK_SIZE

        for key, mask in self.sel.select(timeout=sel_timeout):
            kind, tid = key.data
            if kind == 'listen':
                self._accept_new()
                continue
            t = self.tunnels.get(tid)
            if t is None:
                continue
            if (mask & selectors.EVENT_WRITE) and t.out_buf:
                try:
                    sent = t.sock.send(t.out_buf)
                    if sent > 0:
                        del t.out_buf[:sent]
                        self._last_io = time.monotonic()
                except BlockingIOError:
                    pass
                except OSError:
                    self._drop_tunnel(tid, notify_remote=True)
                    continue
                if not t.out_buf and t.remote_eof:
                    self._drop_tunnel(tid, notify_remote=False)
                    continue
                self._update_interest(t)

            if (mask & selectors.EVENT_READ) and not t.local_eof and t.tx_free > 0 and tx_budget > 0:
                want = min(t.tx_free, tx_budget, 65536)
                try:
                    chunk = t.sock.recv(want)
                except BlockingIOError:
                    chunk = None
                except OSError:
                    self._drop_tunnel(tid, notify_remote=True)
                    continue
                if chunk is not None:
                    if len(chunk) == 0:
                        t.local_eof = True
                        tx_records.append((tid, TUN_TX_FLAG_EOF, b''))
                        self._last_io = time.monotonic()
                        self._update_interest(t)
                    else:
                        t.tx_free -= len(chunk)
                        tx_budget -= len(chunk)
                        self.total_tx_bytes += len(chunk)
                        tx_records.append((tid, 0, chunk))
                        self._last_io = time.monotonic()
                        self._update_interest(t)

        if not self.tunnels and not tx_records:
            return

        # Build OP_TUN_XFER request
        wait_ms = 0 if tx_records else (2 if (time.monotonic() - self._last_io < 0.2) else 15)
        max_rx = CHUNK_SIZE
        parts = [struct.pack('<III', wait_ms, max_rx, len(tx_records))]
        for tid, flags, data in tx_records:
            parts.append(struct.pack('<III', tid, flags, len(data)))
            if data:
                parts.append(data)
        st, rep = self.client.call(OP_TUN_XFER, b''.join(parts), timeout_s=15.0)
        if st != 0 or len(rep) < TUN_XFER_REP_HDR_SIZE:
            raise IOError(f'OP_TUN_XFER failed: status={st} len={len(rep)}')

        unpacked = struct.unpack_from(TUN_XFER_REP_HDR_FMT, rep, 0)
        active_mask, eof_mask, rx_count, _ = unpacked[:4]
        tx_free_arr = unpacked[4:]

        pos = TUN_XFER_REP_HDR_SIZE
        got_rx = False
        for _ in range(rx_count):
            if pos + 8 > len(rep):
                raise IOError('Truncated OP_TUN_XFER RX record header')
            tid, rlen = struct.unpack_from('<II', rep, pos)
            pos += 8
            if pos + rlen > len(rep):
                raise IOError('Truncated OP_TUN_XFER RX record payload')
            payload = rep[pos : pos + rlen]
            pos += rlen
            got_rx = True
            self.total_rx_bytes += rlen
            t = self.tunnels.get(tid)
            if t is None:
                continue
            # Fast-path immediate send if out_buf empty
            if not t.out_buf:
                try:
                    sent = t.sock.send(payload)
                    if sent < rlen:
                        t.out_buf.extend(payload[sent:])
                except BlockingIOError:
                    t.out_buf.extend(payload)
                except OSError:
                    self._drop_tunnel(tid, notify_remote=True)
                    continue
            else:
                t.out_buf.extend(payload)

        if got_rx or eof_mask:
            self._last_io = time.monotonic()

        for tid in list(self.tunnels.keys()):
            t = self.tunnels.get(tid)
            if t is None:
                continue
            t.tx_free = tx_free_arr[tid] if tid < HOT_MAX_TUNNELS else 0
            if (eof_mask & (1 << tid)) or not (active_mask & (1 << tid)):
                t.remote_eof = True
                if not t.out_buf:
                    self._drop_tunnel(tid, notify_remote=False)
                    continue
            self._update_interest(t)

    def serve_forever(self) -> None:
        st, msg = self.client.call(OP_TUN_RESET, timeout_s=5.0)
        if st != 0:
            raise RuntimeError(f'hotd does not support tunnel ops (OP_TUN_RESET status={st}: {msg.decode("utf-8", errors="replace")})')
        self._log(
            f'hotd tunnel ready: {self.listen_host}:{self.bound_port} -> iOS {self.remote_host}:{self.remote_port} '
            f'via {self.client.port} (max {HOT_MAX_TUNNELS} concurrent streams)'
        )
        if self.remote_port == 22:
            self._log(f'Connect with: ssh -p {self.bound_port} root@{self.listen_host}')
        try:
            while not self._stop:
                self.step()
        finally:
            self.close()

    def close(self) -> None:
        for tid in list(self.tunnels.keys()):
            self._drop_tunnel(tid, notify_remote=False)
        try:
            self.sel.unregister(self.srv)
        except Exception:
            pass
        try:
            self.srv.close()
        except OSError:
            pass
        try:
            self.sel.close()
        except Exception:
            pass
        try:
            self.client.call(OP_TUN_RESET, timeout_s=3.0)
        except Exception:
            pass


def cmd_tunnel(c: HotClient, args) -> int:
    remote_host, remote_port = parse_remote_target(args.target)
    bridge = HotTunnelBridge(
        client=c,
        listen_host=args.bind,
        listen_port=args.local_port,
        remote_host=remote_host,
        remote_port=remote_port,
        verbose=True,
    )
    try:
        bridge.serve_forever()
    except KeyboardInterrupt:
        print('\n[tunnel] stopping on Ctrl-C...', flush=True)
    return 0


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
    pl.add_argument('--chunk-size', type=int, default=PULL_CHUNK_SIZE, help=f'Initial OP_GET_FILE chunk bytes (default {PULL_CHUNK_SIZE})')
    pl.add_argument('--retries', type=int, default=PULL_DEFAULT_RETRIES, help=f'Per-chunk retry attempts with adaptive shrink (default {PULL_DEFAULT_RETRIES})')
    pl.add_argument('--timeout', type=float, default=PULL_DEFAULT_TIMEOUT_S, help=f'Per-chunk timeout seconds (default {PULL_DEFAULT_TIMEOUT_S})')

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

    pt = sub.add_parser('tunnel', help='Forward local TCP port to iOS over USB-C (e.g. tunnel 2222 127.0.0.1:22)')
    pt.add_argument('local_port', type=int, help='Local host TCP port to listen on (e.g. 2222)')
    pt.add_argument('target', help='iOS target host:port or port (e.g. 127.0.0.1:22 or 22)')
    pt.add_argument('--bind', default='127.0.0.1', help='Local bind address (default 127.0.0.1)')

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
            'tunnel': cmd_tunnel,
        }[args.sub]
        return fn(client, args)


if __name__ == '__main__':
    raise SystemExit(main())
