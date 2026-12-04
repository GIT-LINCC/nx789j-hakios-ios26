#!/usr/bin/env python3
"""Indoor Wi-Fi acceptance suite for NX789J rootless iOS 26 (hotd over COM7).

Validates:
  1. en0 interface UP/RUNNING/ACTIVE, IPv4/IPv6, default gateway & Apple80211 state
  2. Kernel Apple80211 hygiene (zero 560/470/482/511/571/70 refusals, zero 254/207 ENXIO)
  3. Gateway / target ICMP ping (with automatic TCP RTT fallback) latency & loss gate
  4. Indoor Wi-Fi HTTP/TCP throughput benchmark via built-in ephemeral LAN HTTP server
     and zero-dependency native arm64e probe (`nx789j_wifi_probe`, no `/usr/bin/curl` needed!)
  5. Controlled disconnect -> reconnect recovery cycle (`ifconfig` down/up, Apple80211 `power`,
     or `disassoc`) & recovery timing gate
  6. Optional screen-dark sleep -> wake reconnect soak check

Uses rootless `/var/jb/usr/bin/sh` and binary-safe `OP_SYSCTL` decoding (handles 4B/8B
integer sysctls such as `hw.nx789j_wifi_dark_scan_ms` cleanly).

Use `--self-test` to validate all parsers, binary sysctl decoding, native probe output
parsing, LAN HTTP server transfer, and JSON report gates offline without touching COM6/COM7.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import socket
import struct
import sys
import threading
import time
from typing import Any
from urllib.parse import urlparse

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))


# IOCTLs closed by the 23G90 gap-closure patch (must never report REFUSED)
CLOSED_REFUSAL_IOCTLS = (70, 470, 482, 511, 560, 571)
# Pre-attach channel IOCTLs (must never report boot error 6 / ENXIO)
CLOSED_BOOT_ENXIO_IOCTLS = (27, 207, 254)

ROOTLESS_SHELL = "/var/jb/usr/bin/sh"
ROOTLESS_PATH = "/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/bin:/usr/sbin:/sbin:/usr/bin:/bin:/redwood/bin"
REMOTE_PROBE_PATH = "/private/var/tmp/nx789j_wifi_probe"


@dataclass
class LinkSnapshot:
    iface: str = "en0"
    up: bool = False
    running: bool = False
    active: bool = False
    ipv4: str = ""
    ipv6: str = ""
    gateway: str = ""
    mac: str = ""
    a80211_state: int = -1
    a80211_rssi: int = 0
    a80211_channel: int = 0
    ssid: str = ""
    raw_ifconfig: str = ""


@dataclass
class PingResult:
    target: str
    transmitted: int = 0
    received: int = 0
    loss_pct: float = 100.0
    min_ms: float = 0.0
    avg_ms: float = 0.0
    max_ms: float = 0.0
    passed: bool = False
    raw: str = ""


@dataclass
class ThroughputResult:
    url: str
    bytes_transferred: int = 0
    elapsed_s: float = 0.0
    mbps: float = 0.0
    passed: bool = False
    note: str = ""


@dataclass
class ReconnectResult:
    label: str
    mode: str = "ifconfig"
    down_ok: bool = False
    recovered: bool = False
    recovery_s: float = 0.0
    ipv4_after: str = ""
    active_after: bool = False
    ping_after_ok: bool = False
    passed: bool = False


@dataclass
class LogHygieneResult:
    source: str
    unexpected_refusals: list[str] = field(default_factory=list)
    unexpected_chan_enxio: list[str] = field(default_factory=list)
    passed: bool = True


@dataclass
class WifiAcceptanceReport:
    port: str
    timestamp_utc: str
    snapshot: LinkSnapshot
    hygiene: LogHygieneResult | None = None
    ping: PingResult | None = None
    throughput: ThroughputResult | None = None
    reconnect: ReconnectResult | None = None
    sleep_wake: ReconnectResult | None = None
    sysctl_dark_scan_ms: str = ""
    probe_used: str = ""
    overall_passed: bool = False


def decode_sysctl_reply(raw: bytes, expect_int: bool = False) -> str:
    """Decode hotd OP_SYSCTL reply (handles raw 4B/8B LE integer values as well as ASCII strings)."""
    if not raw:
        return ""
    if expect_int:
        if len(raw) == 4:
            return str(struct.unpack("<i", raw)[0])
        if len(raw) == 8:
            return str(struct.unpack("<q", raw)[0])
    stripped = raw.rstrip(b"\x00")
    if stripped and all(32 <= b < 127 or b in (9, 10, 13) for b in stripped):
        return stripped.decode("ascii").strip()
    if len(raw) == 4:
        return str(struct.unpack("<i", raw)[0])
    if len(raw) == 8:
        return str(struct.unpack("<q", raw)[0])
    return raw.hex()


def parse_ifconfig_en0(text: str) -> LinkSnapshot:
    snap = LinkSnapshot(raw_ifconfig=text)
    m_flags = re.search(r"en0:\s+flags=[0-9a-fx]+<([^>]+)>", text)
    if m_flags:
        flags = set(m_flags.group(1).split(","))
        snap.up = "UP" in flags
        snap.running = "RUNNING" in flags
    m_mac = re.search(r"\bether\s+([0-9a-fA-F:]{17})", text)
    if m_mac:
        snap.mac = m_mac.group(1).lower()
    m_ip = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)\b", text)
    if m_ip and not m_ip.group(1).startswith("169.254."):
        snap.ipv4 = m_ip.group(1)
    for m6 in re.finditer(r"\binet6\s+([0-9a-fA-F:]+)(?:%\S+)?\s+prefixlen", text):
        addr6 = m6.group(1)
        if not addr6.lower().startswith("fe80:"):
            snap.ipv6 = addr6
            break
    m_st = re.search(r"\bstatus:\s*(\S+)", text)
    if m_st:
        snap.active = m_st.group(1).lower() == "active"
    return snap


def merge_probe_status(snap: LinkSnapshot, text: str) -> LinkSnapshot:
    """Enrich LinkSnapshot with nx789j_wifi_probe status output."""
    m_if = re.search(
        r"IFACE=\S+\s+FOUND=(\d+)\s+UP=(\d+)\s+RUNNING=(\d+)\s+ACTIVE=(-?\d+)\s+IPV4=(\S+)\s+IPV6=(\S+)\s+MAC=(\S+)",
        text,
    )
    if m_if:
        if int(m_if.group(1)) == 1:
            snap.up = int(m_if.group(2)) == 1
            snap.running = int(m_if.group(3)) == 1
            if int(m_if.group(4)) >= 0:
                snap.active = int(m_if.group(4)) == 1
            if m_if.group(5) != "-":
                snap.ipv4 = m_if.group(5)
            if m_if.group(6) != "-":
                snap.ipv6 = m_if.group(6)
            if m_if.group(7) != "-":
                snap.mac = m_if.group(7)
    m_a = re.search(
        r"A80211\s+STATE=(-?\d+)\s+POWER=(-?\d+)\s+WOW=(-?\d+)\s+CHAN=(-?\d+)\s+RSSI=(-?\d+)\s+DEAUTH=(-?\d+)\s+BSSID=(\S+)\s+SSID=(.*)",
        text,
    )
    if m_a:
        snap.a80211_state = int(m_a.group(1))
        snap.a80211_channel = int(m_a.group(4))
        snap.a80211_rssi = int(m_a.group(5))
        ssid = m_a.group(8).strip()
        if ssid and ssid != "-":
            snap.ssid = ssid
    return snap


def parse_default_gateway(netstat_text: str) -> str:
    for line in netstat_text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "default" and re.match(r"^\d+\.\d+\.\d+\.\d+$", parts[1]):
            if len(parts) < 4 or parts[-1] == "en0" or "en0" in parts:
                return parts[1]
    for line in netstat_text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "default" and re.match(r"^\d+\.\d+\.\d+\.\d+$", parts[1]):
            return parts[1]
    return ""


def parse_ping_output(target: str, text: str, max_loss_pct: float = 10.0, max_avg_ms: float = 150.0) -> PingResult:
    res = PingResult(target=target, raw=text)
    # 1. Native nx789j_wifi_probe summary format
    m_probe = re.search(
        r"PING_SUMMARY\s+target=\S+\s+tx=(\d+)\s+rx=(\d+)\s+loss=([0-9.]+)%\s+"
        r"min=([0-9.]+)\s+avg=([0-9.]+)\s+max=([0-9.]+)\s*ms",
        text,
    )
    if m_probe:
        res.transmitted = int(m_probe.group(1))
        res.received = int(m_probe.group(2))
        res.loss_pct = float(m_probe.group(3))
        res.min_ms = float(m_probe.group(4))
        res.avg_ms = float(m_probe.group(5))
        res.max_ms = float(m_probe.group(6))
    else:
        # 2. Classic BSD/Linux ping summary format
        m_pkt = re.search(
            r"(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets )?received,\s+([0-9.]+)%\s+packet loss",
            text,
        )
        if m_pkt:
            res.transmitted = int(m_pkt.group(1))
            res.received = int(m_pkt.group(2))
            res.loss_pct = float(m_pkt.group(3))
        m_rtt = re.search(
            r"round-trip\s+min/avg/max/(?:stddev|mdev)\s*=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+)\s*ms",
            text,
        )
        if m_rtt:
            res.min_ms = float(m_rtt.group(1))
            res.avg_ms = float(m_rtt.group(2))
            res.max_ms = float(m_rtt.group(3))
    res.passed = (
        res.transmitted > 0
        and res.received > 0
        and res.loss_pct <= max_loss_pct
        and (res.avg_ms == 0.0 or res.avg_ms <= max_avg_ms)
    )
    return res


def parse_http_throughput_output(url: str, rc: int, out: str, fallback_dt: float, min_mbps: float) -> ThroughputResult:
    res = ThroughputResult(url=url)
    m_b = re.search(r"BYTES=(\d+)", out)
    m_t = re.search(r"TIME=([0-9.]+)", out)
    m_code = re.search(r"HTTP_STATUS=(\d+)", out)
    http_ok = (m_code is None) or (int(m_code.group(1)) == 200)
    if rc == 0 and m_b and http_ok:
        res.bytes_transferred = int(m_b.group(1))
        res.elapsed_s = float(m_t.group(1)) if (m_t and float(m_t.group(1)) > 0.0) else max(fallback_dt, 1e-6)
        res.mbps = (res.bytes_transferred * 8.0) / (max(res.elapsed_s, 1e-6) * 1_000_000.0)
        res.passed = res.bytes_transferred > 0 and res.mbps >= min_mbps
        res.note = out.strip()
    else:
        res.elapsed_s = fallback_dt
        res.note = f"rc={rc}: {out.strip()}"
        res.passed = False
    return res


def audit_apple80211_log(log_text: str, source: str) -> LogHygieneResult:
    res = LogHygieneResult(source=source)
    refused_re = re.compile(r"apple80211:\s+\S+\s+(?:sets|gets)\s+(\d+)\s+\([^)]*\).*:\s+REFUSED")
    enxio_re = re.compile(r"apple80211:\s+\S+\s+gets\s+(\d+)\s+\([^)]*\).*:\s+error\s+6\b")
    for line in log_text.splitlines():
        m_ref = refused_re.search(line)
        if m_ref and int(m_ref.group(1)) in CLOSED_REFUSAL_IOCTLS:
            res.unexpected_refusals.append(line.strip())
        m_nx = enxio_re.search(line)
        if m_nx and int(m_nx.group(1)) in CLOSED_BOOT_ENXIO_IOCTLS:
            res.unexpected_chan_enxio.append(line.strip())
    res.passed = (len(res.unexpected_refusals) == 0) and (len(res.unexpected_chan_enxio) == 0)
    return res


class _PayloadHandler(BaseHTTPRequestHandler):
    payload_bytes: int = 8 * 1024 * 1024

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: D401
        return

    def do_GET(self) -> None:
        chunk = b"W" * 65536
        rem = self.payload_bytes
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(rem))
        self.end_headers()
        while rem > 0:
            n = min(rem, len(chunk))
            self.wfile.write(chunk[:n])
            rem -= n


class EphemeralLanServer:
    """Zero-dependency local HTTP payload server for indoor Wi-Fi throughput measurement."""

    def __init__(self, mb: int = 8, bind_ip: str = "0.0.0.0"):
        self.mb = max(1, mb)
        self.bind_ip = bind_ip
        self.server: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None
        self.port: int = 0

    def __enter__(self) -> "EphemeralLanServer":
        handler_cls = type(
            f"_PayloadHandler_{self.mb}",
            (_PayloadHandler,),
            {"payload_bytes": self.mb * 1024 * 1024},
        )
        self.server = ThreadingHTTPServer((self.bind_ip, 0), handler_cls)
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()


def guess_lan_ipv4(peer_hint: str = "192.168.1.1") -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((peer_hint, 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


class DeviceRunner:
    """Rootless-aware wrapper over hot.py HotClient (exec, rootless sh, binary sysctl, file push)."""

    def __init__(self, client: Any):
        self.client = client
        self.probe_path: str = ""

    def run(self, argv: list[str], timeout_s: float = 25.0) -> tuple[int, str]:
        from hot import OP_RUN  # local import so --self-test needs no pyserial

        payload = b"\x00".join(a.encode("utf-8") for a in argv) + b"\x00"
        st, data = self.client.call(OP_RUN, payload, timeout_s=timeout_s)
        if st != 0 or len(data) < 4:
            return -1, f"OP_RUN transport error status={st}"
        rc = struct.unpack_from("<i", data, 0)[0]
        out = data[4:].decode("utf-8", errors="replace")
        return rc, out

    def sh(self, cmd: str, timeout_s: float = 25.0) -> tuple[int, str]:
        """Run shell command via rootless /var/jb/usr/bin/sh with full rootless PATH."""
        full = f"export PATH={ROOTLESS_PATH}; {cmd}"
        return self.run([ROOTLESS_SHELL, "-c", full], timeout_s=timeout_s)

    def sysctl_get(self, name: str, expect_int: bool = False) -> tuple[int, str]:
        from hot import OP_SYSCTL

        st, data = self.client.call(OP_SYSCTL, name.encode("utf-8"), timeout_s=10.0)
        if st != 0:
            return st, data.decode("utf-8", errors="replace").strip()
        return 0, decode_sysctl_reply(data, expect_int=expect_int)

    def sysctl_set_int(self, name: str, value: int) -> tuple[int, str]:
        return self.sh(f"sysctl -w {name}={int(value)}", timeout_s=10.0)

    def push_file(self, local_path: Path, remote_path: str, mode: int = 0o755) -> tuple[bool, str]:
        from hot import CHUNK_SIZE, OP_PUT_BEGIN, OP_PUT_CHUNK, OP_PUT_FINISH, crc32_ieee

        data = local_path.read_bytes()
        full_crc = crc32_ieee(data)
        begin_payload = struct.pack("<IQ", mode, len(data)) + remote_path.encode("utf-8") + b"\x00"
        st, msg = self.client.call(OP_PUT_BEGIN, begin_payload, timeout_s=15.0)
        if st != 0:
            return False, f"PUT_BEGIN status={st}: {msg.decode('utf-8', errors='replace')}"
        off = 0
        while off < len(data):
            part = data[off : off + CHUNK_SIZE]
            st, r = self.client.call(OP_PUT_CHUNK, part, timeout_s=20.0)
            if st != 0:
                return False, f"PUT_CHUNK status={st}: {r.decode('utf-8', errors='replace')}"
            off += len(part)
        st, msg = self.client.call(OP_PUT_FINISH, struct.pack("<I", full_crc), timeout_s=15.0)
        if st != 0:
            return False, f"PUT_FINISH status={st}: {msg.decode('utf-8', errors='replace')}"
        return True, msg.decode("utf-8", errors="replace").strip()

    def ensure_probe(self, local_probe: Path | None) -> str:
        """Install or locate native arm64e nx789j_wifi_probe on device."""
        if local_probe is not None and local_probe.is_file():
            ok, msg = self.push_file(local_probe, REMOTE_PROBE_PATH, mode=0o755)
            if ok:
                self.probe_path = REMOTE_PROBE_PATH
                return REMOTE_PROBE_PATH
            print(f"[warn] push_file({local_probe}) failed: {msg}", file=sys.stderr)
        # Check if already staged on device
        rc, out = self.sh(f"[ -x {REMOTE_PROBE_PATH} ] && echo PRESENT || echo ABSENT", timeout_s=10.0)
        if rc == 0 and "PRESENT" in out:
            self.probe_path = REMOTE_PROBE_PATH
            return REMOTE_PROBE_PATH
        self.probe_path = ""
        return ""


def snapshot_link(runner: DeviceRunner) -> LinkSnapshot:
    rc_if, if_out = runner.run(["/sbin/ifconfig", "en0"])
    if rc_if != 0 and "OP_RUN transport error" in if_out:
        _, if_out = runner.sh("ifconfig en0 2>&1")
    snap = parse_ifconfig_en0(if_out)
    rc_rt, rt_out = runner.run(["/usr/sbin/netstat", "-rn", "-f", "inet"])
    if rc_rt != 0 and "OP_RUN transport error" in rt_out:
        _, rt_out = runner.sh("netstat -rn -f inet 2>&1")
    snap.gateway = parse_default_gateway(rt_out)
    if runner.probe_path:
        rc_p, p_out = runner.run([runner.probe_path, "status", "en0"], timeout_s=10.0)
        if rc_p == 0:
            merge_probe_status(snap, p_out)
    return snap


def run_ping_gate(
    runner: DeviceRunner,
    target: str,
    count: int = 10,
    max_loss_pct: float = 10.0,
    max_avg_ms: float = 150.0,
    tcp_fallback_port: int = 80,
) -> PingResult:
    if runner.probe_path:
        _, out = runner.run(
            [runner.probe_path, "ping", target, str(count), "200", "1000"],
            timeout_s=max(20.0, count * 2.0),
        )
        res = parse_ping_output(target, out, max_loss_pct=max_loss_pct, max_avg_ms=max_avg_ms)
        if not res.passed and tcp_fallback_port > 0:
            _, tout = runner.run(
                [runner.probe_path, "tcping", target, str(tcp_fallback_port), str(min(count, 5)), "1500"],
                timeout_s=15.0,
            )
            tres = parse_ping_output(target, tout, max_loss_pct=max_loss_pct, max_avg_ms=max_avg_ms)
            if tres.passed:
                return tres
        return res

    # Fallback: try rootless ping in PATH
    _, out = runner.sh(f"ping -c {count} -i 0.2 {target} 2>&1", timeout_s=max(20.0, count * 2.0))
    return parse_ping_output(target, out, max_loss_pct=max_loss_pct, max_avg_ms=max_avg_ms)


def run_http_throughput(runner: DeviceRunner, url: str, min_mbps: float = 5.0, timeout_s: float = 30.0) -> ThroughputResult:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    t0 = time.monotonic()
    if runner.probe_path and parsed.scheme == "http" and host:
        rc, out = runner.run(
            [runner.probe_path, "http-get", host, str(port), path, str(int(timeout_s))],
            timeout_s=timeout_s + 5.0,
        )
        return parse_http_throughput_output(url, rc, out, time.monotonic() - t0, min_mbps)

    # Fallback: rootless curl in PATH
    rc, out = runner.sh(
        f"curl -sS -o /dev/null -w 'HTTP_STATUS=%{{http_code}} BYTES=%{{size_download}} TIME=%{{time_total}}\\n' "
        f"--max-time {int(timeout_s)} '{url}' 2>&1",
        timeout_s=timeout_s + 5.0,
    )
    return parse_http_throughput_output(url, rc, out, time.monotonic() - t0, min_mbps)


def wait_for_recovery(
    runner: DeviceRunner,
    target: str,
    max_wait_s: float = 25.0,
    poll_s: float = 1.0,
    tcp_fallback_port: int = 80,
) -> tuple[bool, float, str, bool, bool]:
    t0 = time.monotonic()
    while (time.monotonic() - t0) < max_wait_s:
        snap = snapshot_link(runner)
        if snap.up and snap.running and snap.active and snap.ipv4:
            ping_target = target or snap.gateway
            if not ping_target:
                return True, time.monotonic() - t0, snap.ipv4, snap.active, True
            p = run_ping_gate(
                runner,
                ping_target,
                count=3,
                max_loss_pct=34.0,
                max_avg_ms=250.0,
                tcp_fallback_port=tcp_fallback_port,
            )
            if p.passed:
                return True, time.monotonic() - t0, snap.ipv4, snap.active, True
        time.sleep(poll_s)
    snap = snapshot_link(runner)
    return False, time.monotonic() - t0, snap.ipv4, snap.active, False


def run_disconnect_reconnect(
    runner: DeviceRunner,
    target: str,
    mode: str = "ifconfig",
    down_s: float = 2.0,
    max_wait_s: float = 25.0,
    tcp_fallback_port: int = 80,
) -> ReconnectResult:
    rec = ReconnectResult(label="disconnect_reconnect", mode=mode)
    if mode == "power" and runner.probe_path:
        rc_down, _ = runner.run([runner.probe_path, "power", "0", "en0"], timeout_s=10.0)
        rec.down_ok = rc_down == 0
        time.sleep(down_s)
        runner.run([runner.probe_path, "power", "1", "en0"], timeout_s=10.0)
    elif mode == "disassoc" and runner.probe_path:
        rc_down, _ = runner.run([runner.probe_path, "disassoc", "en0"], timeout_s=10.0)
        rec.down_ok = rc_down == 0
        time.sleep(down_s)
    else:
        rc_down, _ = runner.run(["/sbin/ifconfig", "en0", "down"], timeout_s=10.0)
        rec.down_ok = rc_down == 0
        time.sleep(down_s)
        runner.run(["/sbin/ifconfig", "en0", "up"], timeout_s=10.0)

    rec.recovered, rec.recovery_s, rec.ipv4_after, rec.active_after, rec.ping_after_ok = wait_for_recovery(
        runner, target, max_wait_s=max_wait_s, tcp_fallback_port=tcp_fallback_port
    )
    rec.passed = rec.down_ok and rec.recovered and rec.active_after and rec.ping_after_ok and rec.recovery_s <= max_wait_s
    return rec


def run_sleep_wake_check(
    runner: DeviceRunner,
    target: str,
    sleep_s: float = 15.0,
    max_wait_s: float = 20.0,
    tcp_fallback_port: int = 80,
) -> ReconnectResult:
    rec = ReconnectResult(label="sleep_wake", mode="backlight")
    rc_off, _ = runner.sysctl_set_int("hw.nx789j_bl", 0)
    rec.down_ok = rc_off == 0
    time.sleep(sleep_s)
    runner.sysctl_set_int("hw.nx789j_bl", 900)
    rec.recovered, rec.recovery_s, rec.ipv4_after, rec.active_after, rec.ping_after_ok = wait_for_recovery(
        runner, target, max_wait_s=max_wait_s, tcp_fallback_port=tcp_fallback_port
    )
    rec.passed = rec.recovered and rec.active_after and rec.ping_after_ok and rec.recovery_s <= max_wait_s
    return rec


def run_self_test() -> int:
    """Offline mock verification covering binary OP_SYSCTL, rootless sh, native probe & LAN HTTP."""

    # 0. Binary OP_SYSCTL decoding check (exact 4B LE bytes captured on v11 live: 0x60 0xea 0x00 0x00 == 60000!)
    assert decode_sysctl_reply(b"\x60\xea\x00\x00", expect_int=True) == "60000"
    assert decode_sysctl_reply(struct.pack("<q", 123456789012), expect_int=True) == "123456789012"
    assert decode_sysctl_reply(b"ready=1\x00", expect_int=False) == "ready=1"

    class _MockHotClient:
        def __init__(self) -> None:
            self.en0_up = True
            self.en0_active = True
            self.bl = 900
            self.calls: list[tuple[int, bytes]] = []

        def call(self, op: int, payload: bytes = b"", timeout_s: float = 15.0) -> tuple[int, bytes]:
            self.calls.append((op, payload))
            if op == 6:  # OP_SYSCTL (returns raw 4B binary int for CTLTYPE_INT!)
                s = payload.decode("utf-8")
                if s == "hw.nx789j_wifi_dark_scan_ms":
                    return 0, struct.pack("<i", 60000)
                return 0, b"0"
            if op == 10:  # OP_RUN
                argv = [x.decode("utf-8") for x in payload.rstrip(b"\x00").split(b"\x00")]
                if argv[:2] == [ROOTLESS_SHELL, "-c"]:
                    cmd = argv[2]
                    if "PRESENT" in cmd:
                        return 0, struct.pack("<i", 0) + b"PRESENT\n"
                    m_bl = re.search(r"sysctl -w hw\.nx789j_bl=(\d+)", cmd)
                    if m_bl:
                        self.bl = int(m_bl.group(1))
                        return 0, struct.pack("<i", 0) + f"hw.nx789j_bl: {self.bl}\n".encode("utf-8")
                    return 0, struct.pack("<i", 0)
                if argv[:2] == ["/sbin/ifconfig", "en0"]:
                    if len(argv) == 3 and argv[2] == "down":
                        self.en0_up = False
                        self.en0_active = False
                        return 0, struct.pack("<i", 0)
                    if len(argv) == 3 and argv[2] == "up":
                        self.en0_up = True
                        self.en0_active = True
                        return 0, struct.pack("<i", 0)
                    txt = (
                        "en0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
                        "\tether 02:da:da:00:00:01\n"
                        "\tinet 192.168.1.109 netmask 0xffffff00 broadcast 192.168.1.255\n"
                        "\tinet6 2409:8a2b:3c71:66f0::1 prefixlen 64 autoconf secured\n"
                        "\tstatus: active\n"
                        if self.en0_up
                        else "en0: flags=8802<BROADCAST,SIMPLEX,MULTICAST> mtu 1500\n\tstatus: inactive\n"
                    )
                    return 0, struct.pack("<i", 0) + txt.encode("utf-8")
                if argv[:1] == ["/usr/sbin/netstat"]:
                    txt = (
                        "Destination        Gateway            Flags               Netif\n"
                        "default            192.168.1.1        UGScg                 en0\n"
                    )
                    return 0, struct.pack("<i", 0) + txt.encode("utf-8")
                if argv[:1] == [REMOTE_PROBE_PATH]:
                    sub = argv[1]
                    if sub == "status":
                        st_txt = (
                            f"IFACE=en0 FOUND=1 UP={int(self.en0_up)} RUNNING={int(self.en0_up)} "
                            f"ACTIVE={int(self.en0_active)} IPV4=192.168.1.109 IPV6=2409:8a2b::1 MAC=02:da:da:00:00:01\n"
                            "A80211 STATE=4 POWER=1 WOW=0 CHAN=36 RSSI=-49 DEAUTH=0 BSSID=aa:bb:cc:dd:ee:ff SSID=HomeWiFi\n"
                        )
                        return 0, struct.pack("<i", 0) + st_txt.encode("utf-8")
                    if sub == "ping":
                        txt = "PING_SUMMARY target=192.168.1.1 tx=10 rx=10 loss=0.0% min=1.210 avg=2.840 max=5.420 ms\n"
                        return 0, struct.pack("<i", 0) + txt.encode("utf-8")
                    if sub == "http-get":
                        import urllib.request

                        host, port, path = argv[2], argv[3], argv[4]
                        t0 = time.monotonic()
                        with urllib.request.urlopen(f"http://{host}:{port}{path}", timeout=5.0) as resp:
                            data = resp.read()
                        dt = max(time.monotonic() - t0, 1e-4)
                        mbps = (len(data) * 8.0) / (dt * 1e6)
                        out = f"HTTP_STATUS=200 BYTES={len(data)} TIME={dt:.4f} MBPS={mbps:.2f}\n"
                        return 0, struct.pack("<i", 0) + out.encode("utf-8")
                    if sub == "power":
                        on = argv[2] == "1"
                        self.en0_active = on
                        return 0, struct.pack("<i", 0) + f"POWER_SET iface=en0 on={int(on)} rc=0\n".encode("utf-8")
                return 0, struct.pack("<i", 1) + f"unknown mock cmd: {argv}".encode("utf-8")
            return 1, b"unsupported"

    # 1. Verify log hygiene catches regressions AND passes clean v11 log
    dirty_log = (
        "apple80211: configd sets 560 (?), value 0, 4 bytes: REFUSED\n"
        "apple80211: wifid gets 254 (HW_SUPPORTED_CHANNELS), value 0, 4824 bytes: error 6\n"
        "apple80211: wifid gets 97 (VIRTUAL_IF_PARENT), value 0, 16 bytes: REFUSED\n"
    )
    bad = audit_apple80211_log(dirty_log, "dirty_mock")
    assert not bad.passed
    assert len(bad.unexpected_refusals) == 1 and len(bad.unexpected_chan_enxio) == 1

    clean_log = (
        "apple80211: configd sets 560 (PROTOCOL_CLEANUP_COMPLETE), value 0, 4 bytes (cleanup=1 #1): answered\n"
        "apple80211: wifid sets 470 (DHCP_RENEWAL_DATA), value 0, 1 bytes (flag=0): answered\n"
        "apple80211: wifid sets 482 (INTERFACE_SETTING), value 0, 1 bytes (flag=1): answered\n"
        "apple80211: wifid sets 511 (TRIGGER_DISCONNECT), value 0, 1 bytes (flag=1): answered\n"
        "apple80211: wifid sets 571 (DEVICE_ORIENTATION), value 0, 8 bytes: answered\n"
        "apple80211: wifid gets 70 (WOW_ENABLED), value 0, 4 bytes: answered\n"
        "apple80211: wifid gets 254 (HW_SUPPORTED_CHANNELS), value 0, 4824 bytes: answered\n"
        "apple80211: wifid gets 97 (VIRTUAL_IF_PARENT), value 0, 16 bytes: REFUSED\n"
    )
    good = audit_apple80211_log(clean_log, "clean_mock")
    assert good.passed, f"clean_log failed: {good}"

    # 2. End-to-end mock pipeline including binary sysctl + native probe + real EphemeralLanServer
    mock = _MockHotClient()
    runner = DeviceRunner(mock)
    assert runner.ensure_probe(None) == REMOTE_PROBE_PATH
    st_sys, dark_ms = runner.sysctl_get("hw.nx789j_wifi_dark_scan_ms", expect_int=True)
    assert st_sys == 0 and dark_ms == "60000"

    snap = snapshot_link(runner)
    assert snap.up and snap.running and snap.active and snap.ipv4 == "192.168.1.109"
    assert snap.gateway == "192.168.1.1" and snap.a80211_state == 4 and snap.ssid == "HomeWiFi"

    ping = run_ping_gate(runner, snap.gateway, count=10)
    assert ping.passed and ping.loss_pct == 0.0 and ping.avg_ms == 2.84

    with EphemeralLanServer(mb=2, bind_ip="127.0.0.1") as srv:
        tp = run_http_throughput(runner, f"http://127.0.0.1:{srv.port}/payload.bin", min_mbps=1.0)
        assert tp.passed and tp.bytes_transferred == 2 * 1024 * 1024 and tp.mbps >= 1.0

    rec_if = run_disconnect_reconnect(runner, snap.gateway, mode="ifconfig", down_s=0.05, max_wait_s=5.0)
    assert rec_if.passed and rec_if.recovered and rec_if.active_after and rec_if.ipv4_after == "192.168.1.109"

    rec_pwr = run_disconnect_reconnect(runner, snap.gateway, mode="power", down_s=0.05, max_wait_s=5.0)
    assert rec_pwr.passed and rec_pwr.mode == "power"

    sw = run_sleep_wake_check(runner, snap.gateway, sleep_s=0.05, max_wait_s=5.0)
    assert sw.passed and mock.bl == 900

    rep = WifiAcceptanceReport(
        port="MOCK_COM7",
        timestamp_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        snapshot=snap,
        hygiene=good,
        ping=ping,
        throughput=tp,
        reconnect=rec_if,
        sleep_wake=sw,
        sysctl_dark_scan_ms=dark_ms,
        probe_used=REMOTE_PROBE_PATH,
        overall_passed=True,
    )
    blob = json.dumps(asdict(rep), ensure_ascii=False, indent=2)
    assert '"overall_passed": true' in blob and '"sysctl_dark_scan_ms": "60000"' in blob
    print(
        f"[PASS] verify_wifi_indoor.py --self-test "
        f"(dark_scan_ms={dark_ms}, throughput={tp.mbps:.1f} Mbps, reconnect_if={rec_if.recovery_s:.2f}s)"
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="NX789J rootless iOS 26 indoor Wi-Fi acceptance suite (over hotd COM7)")
    ap.add_argument("--self-test", action="store_true", help="Run offline mock self-test without touching COM6/COM7")
    ap.add_argument("--port", default=None, help="Explicit hotd serial port (e.g. COM7)")
    ap.add_argument("--probe-bin", default="", help="Path to local arm64e nx789j_wifi_probe binary to push via hotd")
    ap.add_argument("--target", default="", help="Ping target IP (defaults to en0 default gateway)")
    ap.add_argument("--ping-count", type=int, default=10, help="ICMP echo count for latency/loss gate")
    ap.add_argument("--http-url", default="", help="Custom HTTP URL for throughput test")
    ap.add_argument("--serve-lan-mb", type=int, default=16, help="Serve ephemeral N MiB payload from host LAN IP if --http-url unset (0=skip)")
    ap.add_argument("--min-mbps", type=float, default=5.0, help="Minimum throughput pass threshold (Mbps)")
    ap.add_argument("--reconnect-mode", choices=("ifconfig", "power", "disassoc"), default="ifconfig", help="Disconnect/reconnect trigger mechanism")
    ap.add_argument("--skip-reconnect", action="store_true", help="Skip disconnect/reconnect cycle")
    ap.add_argument("--sleep-sec", type=float, default=0.0, help="Optional screen-dark sleep-wake test duration in seconds (0=skip)")
    ap.add_argument("--com6-log", default="", help="Optional COM6 kernel log path to audit Apple80211 hygiene")
    ap.add_argument("--json-out", default="", help="Optional path to write JSON acceptance report")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    from hot import HotClient, find_hotd_port

    probe_local = Path(args.probe_bin) if args.probe_bin else None
    port = find_hotd_port(args.port)
    with HotClient(port) as client:
        runner = DeviceRunner(client)
        probe_used = runner.ensure_probe(probe_local)
        snap = snapshot_link(runner)
        _, dark_val = runner.sysctl_get("hw.nx789j_wifi_dark_scan_ms", expect_int=True)
        hygiene = None
        if args.com6_log:
            p = Path(args.com6_log)
            hygiene = audit_apple80211_log(p.read_text(encoding="utf-8", errors="replace"), str(p))

        target = args.target or snap.gateway
        ping = run_ping_gate(runner, target, count=args.ping_count) if target else PingResult(target="", passed=False)

        throughput = None
        if args.http_url:
            throughput = run_http_throughput(runner, args.http_url, min_mbps=args.min_mbps)
        elif args.serve_lan_mb > 0 and snap.ipv4:
            lan_ip = guess_lan_ipv4(snap.gateway or snap.ipv4)
            with EphemeralLanServer(mb=args.serve_lan_mb, bind_ip="0.0.0.0") as srv:
                throughput = run_http_throughput(
                    runner, f"http://{lan_ip}:{srv.port}/payload.bin", min_mbps=args.min_mbps
                )

        reconnect = None
        if not args.skip_reconnect:
            reconnect = run_disconnect_reconnect(runner, target, mode=args.reconnect_mode)

        sleep_wake = None
        if args.sleep_sec > 0:
            sleep_wake = run_sleep_wake_check(runner, target, sleep_s=args.sleep_sec)

        checks = [
            snap.up and snap.running and snap.active and bool(snap.ipv4),
            ping.passed,
            hygiene.passed if hygiene is not None else True,
            throughput.passed if throughput is not None else True,
            reconnect.passed if reconnect is not None else True,
            sleep_wake.passed if sleep_wake is not None else True,
        ]
        rep = WifiAcceptanceReport(
            port=port,
            timestamp_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            snapshot=snap,
            hygiene=hygiene,
            ping=ping,
            throughput=throughput,
            reconnect=reconnect,
            sleep_wake=sleep_wake,
            sysctl_dark_scan_ms=dark_val,
            probe_used=probe_used,
            overall_passed=all(checks),
        )

    if args.json_out:
        out_p = Path(args.json_out)
        out_p.write_text(json.dumps(asdict(rep), ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")

    print("=== NX789J Wi-Fi 室内验收报告 ===")
    print(
        f"en0: UP={snap.up} RUNNING={snap.running} ACTIVE={snap.active} "
        f"IPv4={snap.ipv4} IPv6={snap.ipv6} GW={snap.gateway} SSID={snap.ssid} RSSI={snap.a80211_rssi}"
    )
    print(f"dark_scan_ms={rep.sysctl_dark_scan_ms} probe={rep.probe_used or 'rootless-fallback'}")
    if rep.hygiene is not None:
        print(
            f"log_hygiene: passed={rep.hygiene.passed} refusals={len(rep.hygiene.unexpected_refusals)} "
            f"chan_enxio={len(rep.hygiene.unexpected_chan_enxio)}"
        )
    if rep.ping is not None:
        print(f"ping({rep.ping.target}): passed={rep.ping.passed} loss={rep.ping.loss_pct:.1f}% avg={rep.ping.avg_ms:.2f}ms")
    if rep.throughput is not None:
        print(
            f"throughput: passed={rep.throughput.passed} {rep.throughput.mbps:.2f} Mbps "
            f"({rep.throughput.bytes_transferred} B / {rep.throughput.elapsed_s:.2f} s)"
        )
    if rep.reconnect is not None:
        print(
            f"reconnect({rep.reconnect.mode}): passed={rep.reconnect.passed} "
            f"active={rep.reconnect.active_after} recovery={rep.reconnect.recovery_s:.2f}s ip={rep.reconnect.ipv4_after}"
        )
    if rep.sleep_wake is not None:
        print(f"sleep_wake: passed={rep.sleep_wake.passed} recovery={rep.sleep_wake.recovery_s:.2f}s")
    print(f"OVERALL: {'PASS' if rep.overall_passed else 'FAIL'}")
    return 0 if rep.overall_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
