#!/usr/bin/env python3
"""Indoor Wi-Fi acceptance suite for NX789J iOS 26 (hotd over COM7).

Validates:
  1. en0 interface UP/RUNNING/ACTIVE, IPv4 address, default gateway & DNS
  2. Kernel Apple80211 hygiene (zero 560/470/482/511/571/70 refusals, zero 254/207 ENXIO)
  3. Gateway / target ping latency & packet-loss gate
  4. Indoor Wi-Fi HTTP/TCP throughput benchmark (supports built-in ephemeral LAN HTTP server!)
  5. Controlled disconnect -> reconnect recovery cycle & timing gate
  6. Optional screen-dark sleep -> wake reconnect soak check

Use `--self-test` to validate all parsers, gates, LAN throughput math, and JSON
report generation completely offline without touching COM6/COM7 hardware.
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

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))


# IOCTLs closed by the 23G90 gap-closure patch (must never report REFUSED)
CLOSED_REFUSAL_IOCTLS = (70, 470, 482, 511, 560, 571)
# Pre-attach channel IOCTLs (must never report boot error 6 / ENXIO)
CLOSED_BOOT_ENXIO_IOCTLS = (27, 207, 254)


@dataclass
class LinkSnapshot:
    iface: str = "en0"
    up: bool = False
    running: bool = False
    active: bool = False
    ipv4: str = ""
    gateway: str = ""
    mac: str = ""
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
    down_ok: bool = False
    recovered: bool = False
    recovery_s: float = 0.0
    ipv4_after: str = ""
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
    overall_passed: bool = False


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
    m_st = re.search(r"\bstatus:\s*(\S+)", text)
    if m_st:
        snap.active = m_st.group(1).lower() == "active"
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
    """Thin wrapper over hot.py HotClient for remote exec & sysctl."""

    def __init__(self, client: Any):
        self.client = client

    def run(self, argv: list[str], timeout_s: float = 25.0) -> tuple[int, str]:
        from hot import OP_RUN  # local import so --self-test needs no pyserial

        payload = b"\x00".join(a.encode("utf-8") for a in argv) + b"\x00"
        st, data = self.client.call(OP_RUN, payload, timeout_s=timeout_s)
        if st != 0 or len(data) < 4:
            return -1, f"OP_RUN transport error status={st}"
        rc = struct.unpack_from("<i", data, 0)[0]
        out = data[4:].decode("utf-8", errors="replace")
        return rc, out

    def sysctl(self, name: str, value: str | None = None) -> tuple[int, str]:
        from hot import OP_SYSCTL

        arg = name if value is None else f"{name}={value}"
        st, data = self.client.call(OP_SYSCTL, arg.encode("utf-8"), timeout_s=10.0)
        return st, data.decode("utf-8", errors="replace").strip()


def snapshot_link(runner: DeviceRunner) -> LinkSnapshot:
    _, if_out = runner.run(["/sbin/ifconfig", "en0"])
    snap = parse_ifconfig_en0(if_out)
    _, rt_out = runner.run(["/usr/sbin/netstat", "-rn", "-f", "inet"])
    snap.gateway = parse_default_gateway(rt_out)
    return snap


def run_ping_gate(
    runner: DeviceRunner, target: str, count: int = 10, max_loss_pct: float = 10.0, max_avg_ms: float = 150.0
) -> PingResult:
    _, out = runner.run(["/sbin/ping", "-c", str(count), "-i", "0.2", target], timeout_s=max(20.0, count * 2.0))
    return parse_ping_output(target, out, max_loss_pct=max_loss_pct, max_avg_ms=max_avg_ms)


def run_http_throughput(runner: DeviceRunner, url: str, min_mbps: float = 5.0, timeout_s: float = 30.0) -> ThroughputResult:
    res = ThroughputResult(url=url)
    t0 = time.monotonic()
    rc, out = runner.run(
        [
            "/usr/bin/curl",
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "BYTES=%{size_download} TIME=%{time_total} SPEED=%{speed_download}\n",
            "--max-time",
            str(int(timeout_s)),
            url,
        ],
        timeout_s=timeout_s + 5.0,
    )
    dt = max(time.monotonic() - t0, 1e-6)
    m_b = re.search(r"BYTES=(\d+)", out)
    m_t = re.search(r"TIME=([0-9.]+)", out)
    if rc == 0 and m_b:
        res.bytes_transferred = int(m_b.group(1))
        res.elapsed_s = float(m_t.group(1)) if (m_t and float(m_t.group(1)) > 0.0) else dt
        res.mbps = (res.bytes_transferred * 8.0) / (max(res.elapsed_s, 1e-6) * 1_000_000.0)
        res.passed = res.bytes_transferred > 0 and res.mbps >= min_mbps
        res.note = out.strip()
    else:
        res.elapsed_s = dt
        res.note = f"curl rc={rc}: {out.strip()}"
        res.passed = False
    return res


def wait_for_recovery(
    runner: DeviceRunner, target: str, max_wait_s: float = 25.0, poll_s: float = 1.0
) -> tuple[bool, float, str, bool]:
    t0 = time.monotonic()
    while (time.monotonic() - t0) < max_wait_s:
        snap = snapshot_link(runner)
        if snap.up and snap.running and snap.active and snap.ipv4:
            ping_target = target or snap.gateway
            if not ping_target:
                return True, time.monotonic() - t0, snap.ipv4, True
            p = run_ping_gate(runner, ping_target, count=3, max_loss_pct=34.0, max_avg_ms=250.0)
            if p.passed:
                return True, time.monotonic() - t0, snap.ipv4, True
        time.sleep(poll_s)
    snap = snapshot_link(runner)
    return False, time.monotonic() - t0, snap.ipv4, False


def run_disconnect_reconnect(
    runner: DeviceRunner, target: str, down_s: float = 2.0, max_wait_s: float = 25.0
) -> ReconnectResult:
    rec = ReconnectResult(label="disconnect_reconnect")
    rc_down, _ = runner.run(["/sbin/ifconfig", "en0", "down"])
    rec.down_ok = rc_down == 0
    time.sleep(down_s)
    runner.run(["/sbin/ifconfig", "en0", "up"])
    rec.recovered, rec.recovery_s, rec.ipv4_after, rec.ping_after_ok = wait_for_recovery(
        runner, target, max_wait_s=max_wait_s
    )
    rec.passed = rec.down_ok and rec.recovered and rec.ping_after_ok and rec.recovery_s <= max_wait_s
    return rec


def run_sleep_wake_check(
    runner: DeviceRunner, target: str, sleep_s: float = 15.0, max_wait_s: float = 20.0
) -> ReconnectResult:
    rec = ReconnectResult(label="sleep_wake")
    # Toggle display dark via safe nx789j backlight/panel sysctl when exposed; never fail if absent
    st_off, _ = runner.sysctl("hw.nx789j_bl", "0")
    rec.down_ok = st_off == 0
    time.sleep(sleep_s)
    runner.sysctl("hw.nx789j_bl", "900")
    rec.recovered, rec.recovery_s, rec.ipv4_after, rec.ping_after_ok = wait_for_recovery(
        runner, target, max_wait_s=max_wait_s
    )
    rec.passed = rec.recovered and rec.ping_after_ok and rec.recovery_s <= max_wait_s
    return rec


def run_self_test() -> int:
    """Offline mock verification covering all parsers, LAN HTTP server, and report gates."""

    class _MockHotClient:
        def __init__(self) -> None:
            self.en0_up = True
            self.bl = "900"
            self.calls: list[tuple[int, bytes]] = []

        def call(self, op: int, payload: bytes = b"", timeout_s: float = 15.0) -> tuple[int, bytes]:
            self.calls.append((op, payload))
            if op == 6:  # OP_SYSCTL
                s = payload.decode("utf-8")
                if "=" in s:
                    k, v = s.split("=", 1)
                    if k == "hw.nx789j_bl":
                        self.bl = v
                    return 0, f"{k}={v}".encode("utf-8")
                if s == "hw.nx789j_wifi_dark_scan_ms":
                    return 0, b"60000"
                return 0, b"0"
            if op == 10:  # OP_RUN
                argv = [x.decode("utf-8") for x in payload.rstrip(b"\x00").split(b"\x00")]
                if argv[:2] == ["/sbin/ifconfig", "en0"]:
                    if len(argv) == 3 and argv[2] == "down":
                        self.en0_up = False
                        return 0, struct.pack("<i", 0)
                    if len(argv) == 3 and argv[2] == "up":
                        self.en0_up = True
                        return 0, struct.pack("<i", 0)
                    txt = (
                        "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
                        "\tether 02:da:da:00:00:01\n"
                        "\tinet 192.168.1.188 netmask 0xffffff00 broadcast 192.168.1.255\n"
                        "\tstatus: active\n"
                        if self.en0_up
                        else "en0: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500\n\tstatus: inactive\n"
                    )
                    return 0, struct.pack("<i", 0) + txt.encode("utf-8")
                if argv[:1] == ["/usr/sbin/netstat"]:
                    txt = (
                        "Destination        Gateway            Flags               Netif\n"
                        "default            192.168.1.1        UGScg                 en0\n"
                    )
                    return 0, struct.pack("<i", 0) + txt.encode("utf-8")
                if argv[:1] == ["/sbin/ping"]:
                    txt = (
                        "PING 192.168.1.1 (192.168.1.1): 56 data bytes\n"
                        "--- 192.168.1.1 ping statistics ---\n"
                        "10 packets transmitted, 10 packets received, 0.0% packet loss\n"
                        "round-trip min/avg/max/stddev = 1.420/3.180/6.910/1.210 ms\n"
                    )
                    return 0, struct.pack("<i", 0) + txt.encode("utf-8")
                if argv[:1] == ["/usr/bin/curl"]:
                    # Perform real loopback fetch against EphemeralLanServer!
                    url = argv[-1]
                    import urllib.request

                    t0 = time.monotonic()
                    with urllib.request.urlopen(url, timeout=5.0) as resp:
                        data = resp.read()
                    dt = max(time.monotonic() - t0, 1e-4)
                    out = f"BYTES={len(data)} TIME={dt:.4f} SPEED={len(data)/dt:.1f}\n"
                    return 0, struct.pack("<i", 0) + out.encode("utf-8")
                return 0, struct.pack("<i", 1) + b"unknown mock cmd"
            return 1, b"unsupported"

    # 1. Verify log hygiene catches regressions AND passes clean v11 log
    dirty_log = (
        "apple80211: configd sets 560 (?), value 0, 4 bytes: REFUSED\n"
        "apple80211: wifid gets 254 (HW_SUPPORTED_CHANNELS), value 0, 4824 bytes: error 6\n"
        "apple80211: wifid gets 97 (VIRTUAL_IF_PARENT), value 0, 16 bytes: REFUSED\n"
    )
    bad = audit_apple80211_log(dirty_log, "dirty_mock")
    assert not bad.passed
    assert len(bad.unexpected_refusals) == 1
    assert len(bad.unexpected_chan_enxio) == 1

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

    # 2. End-to-end mock pipeline including real EphemeralLanServer transfer
    mock = _MockHotClient()
    runner = DeviceRunner(mock)
    snap = snapshot_link(runner)
    assert snap.up and snap.running and snap.active and snap.ipv4 == "192.168.1.188" and snap.gateway == "192.168.1.1"
    ping = run_ping_gate(runner, snap.gateway, count=10)
    assert ping.passed and ping.loss_pct == 0.0 and ping.avg_ms == 3.18

    with EphemeralLanServer(mb=2, bind_ip="127.0.0.1") as srv:
        tp = run_http_throughput(runner, f"http://127.0.0.1:{srv.port}/payload.bin", min_mbps=1.0)
        assert tp.passed and tp.bytes_transferred == 2 * 1024 * 1024 and tp.mbps >= 1.0

    rec = run_disconnect_reconnect(runner, snap.gateway, down_s=0.05, max_wait_s=5.0)
    assert rec.passed and rec.recovered and rec.ipv4_after == "192.168.1.188"

    sw = run_sleep_wake_check(runner, snap.gateway, sleep_s=0.05, max_wait_s=5.0)
    assert sw.passed and mock.bl == "900"

    rep = WifiAcceptanceReport(
        port="MOCK_COM7",
        timestamp_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        snapshot=snap,
        hygiene=good,
        ping=ping,
        throughput=tp,
        reconnect=rec,
        sleep_wake=sw,
        sysctl_dark_scan_ms="60000",
        overall_passed=True,
    )
    blob = json.dumps(asdict(rep), ensure_ascii=False, indent=2)
    assert '"overall_passed": true' in blob
    print(f"[PASS] verify_wifi_indoor.py --self-test (mock throughput={tp.mbps:.1f} Mbps, reconnect={rec.recovery_s:.2f}s)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="NX789J iOS 26 indoor Wi-Fi automated acceptance suite (over hotd COM7)")
    ap.add_argument("--self-test", action="store_true", help="Run offline mock self-test without touching COM6/COM7")
    ap.add_argument("--port", default=None, help="Explicit hotd serial port (e.g. COM7)")
    ap.add_argument("--target", default="", help="Ping target IP (defaults to en0 default gateway)")
    ap.add_argument("--ping-count", type=int, default=10, help="ICMP echo count for latency/loss gate")
    ap.add_argument("--http-url", default="", help="Custom HTTP URL for throughput test")
    ap.add_argument("--serve-lan-mb", type=int, default=16, help="Serve ephemeral N MiB payload from host LAN IP if --http-url unset (0=skip)")
    ap.add_argument("--min-mbps", type=float, default=5.0, help="Minimum throughput pass threshold (Mbps)")
    ap.add_argument("--skip-reconnect", action="store_true", help="Skip ifconfig en0 down/up reconnect test")
    ap.add_argument("--sleep-sec", type=float, default=0.0, help="Optional screen-dark sleep-wake test duration in seconds (0=skip)")
    ap.add_argument("--com6-log", default="", help="Optional COM6 kernel log path to audit Apple80211 hygiene")
    ap.add_argument("--json-out", default="", help="Optional path to write JSON acceptance report")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    from hot import HotClient, find_hotd_port

    port = find_hotd_port(args.port)
    with HotClient(port) as client:
        runner = DeviceRunner(client)
        snap = snapshot_link(runner)
        _, dark_val = runner.sysctl("hw.nx789j_wifi_dark_scan_ms")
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
            reconnect = run_disconnect_reconnect(runner, target)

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
            overall_passed=all(checks),
        )

    if args.json_out:
        out_p = Path(args.json_out)
        out_p.write_text(json.dumps(asdict(rep), ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")

    print("=== NX789J Wi-Fi 室内验收报告 ===")
    print(f"en0: UP={snap.up} RUNNING={snap.running} ACTIVE={snap.active} IPv4={snap.ipv4} GW={snap.gateway}")
    print(f"dark_scan_ms={rep.sysctl_dark_scan_ms}")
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
        print(f"reconnect: passed={rep.reconnect.passed} recovery={rep.reconnect.recovery_s:.2f}s ip={rep.reconnect.ipv4_after}")
    if rep.sleep_wake is not None:
        print(f"sleep_wake: passed={rep.sleep_wake.passed} recovery={rep.sleep_wake.recovery_s:.2f}s")
    print(f"OVERALL: {'PASS' if rep.overall_passed else 'FAIL'}")
    return 0 if rep.overall_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
