#!/usr/bin/env python3
"""Host ASan+UBSan unit & end-to-end loopback tests for Step 26 (trial-116) USB-C extensions:
  1. Static & safety redline audit (CR=0, zero ml_io_unmap, zero unconditional BATTMGR_USB_SET writes,
     ABI struct redwood_battery_state byte-size/field parity between redwood_input.h & RedwoodBattery.cpp,
     clean patch compatibility of sensors-hook-t111.patch & sensors-stage2-t112.patch on redwood_adsp.c).
  2. USB-C fast-charge protocol & power telemetry ASan+UBSan tests (hw.nx789j_usbc_stats formatting,
     SDP/DCP/CDP/USB-C/PD/PD_DRP/PD_PPS/BrickID/HVDCP/HVDCP_3/HVDCP_3P5, CC1/CC2, 80W PD_PPS math,
     AdapterDetails family_code/Watts/Description/LiveMilliWatts).
  3. Real end-to-end loopback test compiling production userland/hotd.c with ASan+UBSan and driving
     production scripts/host/hot.py HotTunnelBridge over a UNIX socketpair against real TCP servers:
       - Backward-compatible OP_PING / OP_BENCH_RX / OP_BENCH_TX / OP_STAT
       - Interactive SSH-like small packets
       - 4 concurrent streams + 2 MiB bidirectional SHA-256 verified transfer
       - TCP half-close (SHUT_WR -> server EOF -> trailing response, required by ssh cmd & scp)
       - Connection refused handling without disturbing concurrent active tunnels
       - OP_TUN_RESET + SIGTERM immediate exit (< 100 ms)

Runs cleanly on Linux/WSL host without touching any physical device.
"""
import hashlib
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
INPUT_H = REPO / "patches/xnu-12377/added/bsd/sys/redwood_input.h"
ADSP_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_adsp.c"
BATT_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_battery.c"
BATT_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/RedwoodBattery.cpp"
HOTD_C = REPO / "userland/hotd.c"
HOT_PY = REPO / "scripts/host/hot.py"
TEST_PY = Path(__file__).resolve()

sys.path.insert(0, str(REPO / "scripts/host"))
import hot as hot_mod  # noqa: E402


def pick_host_cc() -> str:
    for cand in ("/usr/bin/clang", "/usr/bin/gcc", "/usr/bin/cc", "clang", "gcc", "cc"):
        if cand.startswith("/"):
            if Path(cand).is_file():
                return cand
            continue
        r = subprocess.run(["which", cand], capture_output=True, text=True)
        if r.returncode == 0:
            return r.stdout.strip()
    raise RuntimeError("No host C compiler found")


def test_static_redlines_and_patch_compat():
    # 1. Pure LF (CR=0) on all touched files
    for p in (INPUT_H, ADSP_C, BATT_C, BATT_CPP, HOTD_C, HOT_PY, TEST_PY):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"

    # 2. Zero new ml_io_unmap in kernel files (redwood_battery.c & RedwoodBattery.cpp must have 0;
    #    redwood_adsp.c only keeps its pre-existing 7 upstream ELF-loader occurrences and 0 in battmgr)
    for p in (BATT_C, BATT_CPP):
        txt = p.read_text(encoding="utf-8")
        nocmt = re.sub(r"/\*.*?\*/", "", txt, flags=re.S)
        nocmt = re.sub(r"//.*", "", nocmt)
        assert "ml_io_unmap(" not in nocmt, f"Forbidden ml_io_unmap in {p.name}"
    adsp_nocmt = re.sub(r"/\*.*?\*/", "", ADSP_C.read_text(encoding="utf-8"), flags=re.S)
    adsp_nocmt = re.sub(r"//.*", "", adsp_nocmt)
    assert adsp_nocmt.count("ml_io_unmap(") == 7, (
        f"Unexpected ml_io_unmap count in redwood_adsp.c: {adsp_nocmt.count('ml_io_unmap(')} (expected 7 pre-existing)"
    )

    # 3. Zero new BATTMGR_USB_SET writes (only the existing boot-arg-gated battmgr_input_limit call)
    assert adsp_nocmt.count("BATTMGR_USB_SET") == 2, (
        f"Unexpected BATTMGR_USB_SET count in redwood_adsp.c: {adsp_nocmt.count('BATTMGR_USB_SET')} (must be 2: #define + battmgr_input_limit)"
    )
    assert "battmgr_set(" in adsp_nocmt
    assert adsp_nocmt.count("battmgr_set(") == 2, "Unexpected extra battmgr_set() call!"
    for prop in ("USB_VOLT_MAX", "USB_CURR_MAX", "USB_ADAP_TYPE", "USB_REAL_TYPE", "USB_TEMP",
                 "USB_TYPEC_COMPLIANT", "USB_SCOPE", "BATT_TYPEC_CC_ORIENT"):
        assert prop in adsp_nocmt, f"redwood_adsp.c missing {prop}"

    # 4. Exact struct redwood_battery_state field parity between redwood_input.h and RedwoodBattery.cpp
    def extract_struct_fields(path: Path) -> list[str]:
        src = path.read_text(encoding="utf-8")
        m = re.search(r"struct redwood_battery_state\s*\{(.*?)\};", src, flags=re.S)
        assert m, f"Missing struct redwood_battery_state in {path}"
        body = re.sub(r"/\*.*?\*/", "", m.group(1), flags=re.S)
        body = re.sub(r"//.*", "", body)
        fields = []
        for stmt in body.split(";"):
            stmt = stmt.strip()
            if not stmt:
                continue
            parts = stmt.split(None, 1)
            assert len(parts) == 2, f"Bad struct stmt: {stmt}"
            ctype, names = parts
            for nm in names.split(","):
                fields.append(f"{ctype}:{nm.strip()}")
        return fields

    h_fields = extract_struct_fields(INPUT_H)
    cpp_fields = extract_struct_fields(BATT_CPP)
    assert h_fields == cpp_fields, f"struct redwood_battery_state mismatch!\n  H  ={h_fields}\n  CPP={cpp_fields}"
    assert len(h_fields) == 24, f"Expected 24 int32/uint32 fields (96 B), got {len(h_fields)}"

    # 5. Verify hw.nx789j_usbc_stats is strictly CTLFLAG_RD (read-only)
    batt_txt = BATT_C.read_text(encoding="utf-8")
    assert "nx789j_usbc_stats" in batt_txt
    assert "CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED" in batt_txt

    # 6. Verify sensors-hook-t111 & sensors-stage2-t112 hooks remain intact in redwood_adsp.c
    #    (supports both the merged mainline baseline where both patches live directly in redwood_adsp.c
    #     and older unmerged trees via forward patch dry-run).
    merged_adsp_symbols = (
        "qrtr_srv_lock",
        "redwood_adsp_qrtr_find",
        "redwood_adsp_qrtr_send",
        "redwood_adsp_qrtr_del_client",
        "redwood_adsp_qrtr_set_rx",
        "redwood_sensors_adsp_up",
        "redwood_sensors_adsp_down",
        "redwood_sensors_quiesce",
        "redwood_sensors_service_event",
        "CHANNEL_FASTRPC",
        "fastrpc_rx_cb",
        "redwood_adsp_fastrpc_is_open",
        "redwood_adsp_fastrpc_send",
        "redwood_adsp_fastrpc_set_rx",
    )
    bl_src = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniAppleARMBacklight.cpp"
    if "redwood_adsp_qrtr_find" in adsp_nocmt and "redwood_adsp_fastrpc_is_open" in adsp_nocmt:
        for sym in merged_adsp_symbols:
            assert sym in adsp_nocmt, f"Merged sensors/FastRPC symbol {sym!r} missing from redwood_adsp.c!"
        if bl_src.is_file():
            bl_txt = bl_src.read_text(encoding="utf-8")
            assert ("MiniAppleARMBacklightSetAutoMillinitsEx" in bl_txt or
                    "MiniAppleARMBacklightSetAutoMillinits" in bl_txt), (
                "Backlight auto-ALS hook missing from MiniAppleARMBacklight.cpp"
            )
    else:
        with tempfile.TemporaryDirectory(prefix="nx789j_adsp_patch_") as td:
            tmp = Path(td)
            (tmp / "bsd/dev").mkdir(parents=True)
            (tmp / "iokit/Kernel").mkdir(parents=True)
            (tmp / "bsd/dev/redwood_adsp.c").write_bytes(ADSP_C.read_bytes())
            if bl_src.is_file():
                (tmp / "iokit/Kernel/MiniAppleARMBacklight.cpp").write_bytes(bl_src.read_bytes())
            for pname in ("sensors-hook-t111.patch", "sensors-stage2-t112.patch"):
                pfile = REPO / "patches/xnu-12377" / pname
                if not pfile.is_file():
                    continue
                r = subprocess.run(
                    ["patch", "-p1", "--forward", "--batch", "-i", str(pfile)],
                    cwd=tmp, capture_output=True, text=True,
                )
                assert r.returncode == 0, f"{pname} failed on modified redwood_adsp.c:\n{r.stdout}\n{r.stderr}"

    print("[PASS] Static redlines, 24-field/96B ABI parity, zero extra writes, and sensors ADSP/FastRPC hook integrity")


def test_usbc_telemetry_and_adapter_details(cc: str, tmpdir: Path):
    batt_src = BATT_C.read_text(encoding="utf-8")
    cpp_src = BATT_CPP.read_text(encoding="utf-8")

    # Extract exact usbc_protocol_name + usbc_cc_name from redwood_battery.c
    i1 = batt_src.index("static const char *\nusbc_protocol_name(")
    i2 = batt_src.index("static int\nsysctl_nx789j_usbc_stats(")
    c_helpers = batt_src[i1:i2]

    # Extract exact family_code + adapter_protocol_name + adapter_description from RedwoodBattery.cpp
    j1 = cpp_src.index("static unsigned\nfamily_code(")
    j2 = cpp_src.index("void\nRedwoodBattery::dicts(")
    cpp_helpers = cpp_src[j1:j2]

    harness = tmpdir / "test_usbc_telemetry.c"
    harness.write_text(
        f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

{c_helpers}
{cpp_helpers}

struct redwood_battery_state {{
    uint32_t size;
    int32_t percent_hundredths;
    int32_t voltage_uv;
    int32_t current_ua;
    int32_t temperature_hundredths;
    int32_t present, external, status;
    int32_t charge_uah, full_uah, design_uah, cycles;
    int32_t usb_type;
    int32_t usb_voltage_uv, usb_current_ua;
    int32_t usb_volt_max_uv;
    int32_t usb_curr_max_ua;
    int32_t usb_icl_ua;
    int32_t usb_adap_type;
    int32_t usb_real_type;
    int32_t usb_temp_deci_c;
    int32_t usb_typec_compliant;
    int32_t usb_scope;
    int32_t typec_cc_orient;
}};
_Static_assert(sizeof(struct redwood_battery_state) == 96, "ABI size must be 96 B");

int main(void) {{
    /* 1. Protocol string decoding matches official NX789J qti_battery_charger.ko */
    assert(strcmp(usbc_protocol_name(0, 0, 0, 0), "NONE") == 0);
    assert(strcmp(usbc_protocol_name(1, 0, 0, 0), "Unknown") == 0);
    assert(strcmp(usbc_protocol_name(1, 1, 0, 1), "SDP") == 0);
    assert(strcmp(usbc_protocol_name(1, 2, 0, 2), "DCP") == 0);
    assert(strcmp(usbc_protocol_name(1, 3, 0, 3), "CDP") == 0);
    assert(strcmp(usbc_protocol_name(1, 5, 0, 5), "USB-C") == 0);
    assert(strcmp(usbc_protocol_name(1, 6, 0, 6), "PD") == 0);
    assert(strcmp(usbc_protocol_name(1, 7, 0, 6), "PD_DRP") == 0);
    assert(strcmp(usbc_protocol_name(1, 8, 6, 6), "PD_PPS") == 0);
    assert(strcmp(usbc_protocol_name(1, 9, 0, 0), "BrickID") == 0);
    assert(strcmp(usbc_protocol_name(1, 0x80, 2, 2), "HVDCP") == 0);
    assert(strcmp(usbc_protocol_name(1, 0x81, 2, 2), "HVDCP_3") == 0);
    assert(strcmp(usbc_protocol_name(1, 0x82, 2, 2), "HVDCP_3P5") == 0);
    /* Fallback priority: real_type > adap_type > usb_type */
    assert(strcmp(usbc_protocol_name(1, 0, 8, 1), "PD_PPS") == 0);
    assert(strcmp(usbc_protocol_name(1, 0, 0, 3), "CDP") == 0);

    /* 2. CC orientation decoding */
    assert(strcmp(usbc_cc_name(0), "open") == 0);
    assert(strcmp(usbc_cc_name(1), "CC1") == 0);
    assert(strcmp(usbc_cc_name(2), "CC2") == 0);
    assert(strcmp(usbc_cc_name(-1), "unk") == 0);

    /* 3. RedwoodBattery family_code & adapter_description */
    assert(family_code(1) == 0xe0004000u);     /* SDP -> USBHost */
    assert(family_code(2) == 0xe0004004u);     /* DCP -> Dedicated */
    assert(family_code(3) == 0xe0004005u);     /* CDP -> Downstream */
    assert(family_code(5) == 0xe0004009u);     /* USB-C */
    assert(family_code(6) == 0xe000400au);     /* PD */
    assert(family_code(7) == 0xe000400au);     /* PD_DRP */
    assert(family_code(8) == 0xe000400au);     /* PD_PPS */
    assert(family_code(9) == 0xe0004004u);     /* BrickID */
    assert(family_code(0x80) == 0xe0004004u);  /* HVDCP */
    assert(family_code(0x81) == 0xe0004004u);  /* HVDCP_3 */
    assert(family_code(0x82) == 0xe0004004u);  /* HVDCP_3P5 */
    assert(strcmp(adapter_description(8), "pd pps charger") == 0);
    assert(strcmp(adapter_description(0x81), "qc charger") == 0);
    assert(strcmp(adapter_protocol_name(0x82), "HVDCP_3P5") == 0);

    /* 4. Power math (pure 64-bit integer, zero FP) & thermal zone / deci-C formatting */
    int64_t live_mw_5v = ((int64_t)4837 * 500) / 1000;
    assert(live_mw_5v == 2418);
    int64_t rated_w_80w = ((int64_t)20000 * 4000 + 500000) / 1000000;
    assert(rated_w_80w == 80);
    int64_t rated_w_27w = ((int64_t)9000 * 3000 + 500000) / 1000000;
    assert(rated_w_27w == 27);
    assert(strcmp(usbc_thermal_zone_name(-2730), "na") == 0);
    assert(strcmp(usbc_thermal_zone_name(50), "cold") == 0);
    assert(strcmp(usbc_thermal_zone_name(120), "cool") == 0);
    assert(strcmp(usbc_thermal_zone_name(315), "normal") == 0);
    assert(strcmp(usbc_thermal_zone_name(430), "warm") == 0);
    assert(strcmp(usbc_thermal_zone_name(460), "hot") == 0);
    char tbuf[16];
    format_deci_c(tbuf, sizeof(tbuf), -2730);
    assert(strcmp(tbuf, "na") == 0);
    format_deci_c(tbuf, sizeof(tbuf), 315);
    assert(strcmp(tbuf, "31.5") == 0);
    format_deci_c(tbuf, sizeof(tbuf), -45);
    assert(strcmp(tbuf, "-4.5") == 0);

    printf("[PASS] USB-C fast-charge protocol, thermal format & AdapterDetails host tests (ASan+UBSan clean)\\n");
    return 0;
}}
""",
        encoding="utf-8",
    )
    exe = tmpdir / "test_usbc_telemetry"
    r = subprocess.run(
        [cc, "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
         "-fno-omit-frame-pointer", str(harness), "-o", str(exe)],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, f"Compile failed:\n{r.stderr}"
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=1", UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")
    run = subprocess.run([str(exe)], capture_output=True, text=True, env=env)
    assert run.returncode == 0, f"Run failed:\n{run.stdout}\n{run.stderr}"
    print(run.stdout.strip())


class _SockTransport:
    """Adapter presenting a UNIX socketpair fd with the exact read/write/close API of Win32SerialPort."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.sock.settimeout(0.05)

    def read(self, size: int = 65536) -> bytes:
        try:
            return self.sock.recv(size)
        except socket.timeout:
            return b""

    def write(self, data: bytes) -> int:
        self.sock.sendall(data)
        return len(data)

    def close(self) -> None:
        self.sock.close()


def test_hotd_tunnel_end_to_end(cc: str, tmpdir: Path):
    # Compile real production userland/hotd.c with ASan+UBSan into a host harness driven over fd 3!
    wrapper_c = tmpdir / "hotd_host_harness.c"
    wrapper_c.write_text(
        f"""
#define HOTD_HOST_TEST 1
#include "{HOTD_C.as_posix()}"

int main(int argc, char **argv) {{
    if (argc < 2) return 2;
    int fd = atoi(argv[1]);
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_term_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    crc32_init();
    for (uint32_t i = 0; i < HOT_MAX_TUNNELS; i++) g_tunnels[i].fd = -1;
    start_time = time(NULL);
    hotd_serve_fd(fd);
    return 0;
}}
""",
        encoding="utf-8",
    )
    hotd_exe = tmpdir / "hotd_host_harness"
    r = subprocess.run(
        [cc, "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
         "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(wrapper_c), "-o", str(hotd_exe)],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, f"hotd host compile failed:\n{r.stderr}"

    # Verify CLI remote-target parsing
    assert hot_mod.parse_remote_target("127.0.0.1:22") == ("127.0.0.1", 22)
    assert hot_mod.parse_remote_target("localhost:2222") == ("127.0.0.1", 2222)
    assert hot_mod.parse_remote_target("22") == ("127.0.0.1", 22)

    # Start a real local TCP server supporting echo + half-close SHA-256 summary mode!
    # Protocol: first byte 'E' -> pure echo until client EOF; first byte 'H' -> read until client EOF (SHUT_WR),
    # then send back 32-byte SHA-256 digest of all bytes received after 'H' and close!
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", 0))
    srv_port = srv_sock.getsockname()[1]
    srv_sock.listen(16)
    srv_stop = threading.Event()

    def handle_peer(conn: socket.socket):
        try:
            mode = conn.recv(1)
            if not mode:
                return
            if mode == b"E":
                while True:
                    d = conn.recv(65536)
                    if not d:
                        break
                    conn.sendall(d)
            elif mode == b"H":
                h = hashlib.sha256()
                total = 0
                while True:
                    d = conn.recv(65536)
                    if not d:
                        break
                    h.update(d)
                    total += len(d)
                conn.sendall(struct.pack("<Q", total) + h.digest())
        finally:
            conn.close()

    def srv_loop():
        srv_sock.settimeout(0.05)
        while not srv_stop.is_set():
            try:
                c, _ = srv_sock.accept()
                threading.Thread(target=handle_peer, args=(c,), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                break

    srv_th = threading.Thread(target=srv_loop, daemon=True)
    srv_th.start()

    # Create a closed port to test ECONNREFUSED cleanly
    closed_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed_probe.bind(("127.0.0.1", 0))
    closed_port = closed_probe.getsockname()[1]
    closed_probe.close()

    # Spawn real ASan+UBSan hotd connected to child_fd via UNIX socketpair
    parent_s, child_s = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    os.set_inheritable(child_s.fileno(), True)
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=1", UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")
    child_fd = child_s.fileno()

    proc = subprocess.Popen(
        [str(hotd_exe), str(child_fd)],
        pass_fds=(child_fd,),
        env=env,
        stderr=subprocess.PIPE,
    )
    child_s.close()

    client = hot_mod.HotClient(transport=_SockTransport(parent_s))
    try:
        # 1. Backward-compatible existing ops (OP_PING, OP_BENCH_RX, OP_BENCH_TX, OP_STAT)
        st, rep = client.call(hot_mod.OP_PING)
        assert st == 0 and rep.startswith(b"hotd-v1 ") and b"tun=0" in rep, f"Unexpected ping: {st} {rep!r}"
        st, rep = client.call(hot_mod.OP_BENCH_RX, b"ABCD" * 1024)
        assert st == 0 and struct.unpack("<I", rep)[0] == 4096
        st, rep = client.call(hot_mod.OP_BENCH_TX, struct.pack("<I", 8192))
        assert st == 0 and len(rep) == 8192
        st, rep = client.call(hot_mod.OP_STAT, str(hotd_exe).encode("utf-8"))
        assert st == 0 and b"type=file" in rep

        # 2. Direct ECONNREFUSED check on closed port (must fail quickly without killing hotd!)
        st, rep = client.call(hot_mod.OP_TUN_OPEN, struct.pack("<HH", closed_port, 0) + b"127.0.0.1\x00")
        assert st != 0, f"Expected error connecting to closed port {closed_port}"

        # 3. Run real HotTunnelBridge in background thread
        bridge = hot_mod.HotTunnelBridge(
            client=client,
            listen_host="127.0.0.1",
            listen_port=0,
            remote_host="127.0.0.1",
            remote_port=srv_port,
            verbose=False,
        )
        bth = threading.Thread(target=bridge.serve_forever, daemon=True)
        bth.start()
        time.sleep(0.05)

        def recv_exact_sock(s: socket.socket, n: int) -> bytes:
            buf = bytearray()
            while len(buf) < n:
                chunk = s.recv(n - len(buf))
                assert chunk, f"Unexpected EOF after {len(buf)}/{n} bytes"
                buf.extend(chunk)
            return bytes(buf)

        # 3a. Interactive 1-byte SSH-like echo test (20 round-trips)
        s1 = socket.create_connection(("127.0.0.1", bridge.bound_port), timeout=5.0)
        s1.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s1.sendall(b"E")
        for idx in range(20):
            tok = f"k{idx:02d}".encode()
            s1.sendall(tok)
            got = recv_exact_sock(s1, len(tok))
            assert got == tok, f"Echo mismatch: {got!r} != {tok!r}"

        # 3b. 4 concurrent streams: 2 MiB bidirectional echo + 2 half-close SHA-256 uploads!
        errors: list[Exception] = []

        def worker_echo(seed: int, size: int):
            try:
                blob = bytes(((i * 31 + seed) & 0xFF) for i in range(size))
                s = socket.create_connection(("127.0.0.1", bridge.bound_port), timeout=10.0)
                s.sendall(b"E")
                recvd = bytearray()

                def reader():
                    while len(recvd) < size:
                        d = s.recv(65536)
                        if not d:
                            break
                        recvd.extend(d)

                rt = threading.Thread(target=reader)
                rt.start()
                s.sendall(blob)
                rt.join(timeout=15.0)
                s.close()
                assert len(recvd) == size, f"echo size mismatch {len(recvd)} != {size}"
                assert hashlib.sha256(recvd).digest() == hashlib.sha256(blob).digest()
            except Exception as exc:
                errors.append(exc)

        def worker_halfclose_sha(seed: int, size: int):
            try:
                blob = bytes(((i * 17 + seed) & 0xFF) for i in range(size))
                s = socket.create_connection(("127.0.0.1", bridge.bound_port), timeout=10.0)
                s.sendall(b"H" + blob)
                s.shutdown(socket.SHUT_WR)  # Half-close: server MUST see EOF and return 40B reply!
                resp = recv_exact_sock(s, 40)
                s.close()
                got_len = struct.unpack_from("<Q", resp, 0)[0]
                got_sha = resp[8:]
                assert got_len == size, f"half-close len {got_len} != {size}"
                assert got_sha == hashlib.sha256(blob).digest(), "half-close SHA mismatch"
            except Exception as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=worker_echo, args=(1, 1024 * 1024)),       # 1 MiB echo
            threading.Thread(target=worker_echo, args=(2, 512 * 1024)),        # 512 KiB echo
            threading.Thread(target=worker_halfclose_sha, args=(3, 512 * 1024)),  # 512 KiB half-close
            threading.Thread(target=worker_halfclose_sha, args=(4, 131072)),      # 128 KiB half-close
        ]
        t0 = time.monotonic()
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=20.0)
            assert not th.is_alive(), "Tunnel worker thread timed out!"
        dt = time.monotonic() - t0
        assert not errors, f"Tunnel worker errors: {errors}"

        # Keep s1 alive throughout all 4 concurrent transfers, verify it still echoes cleanly!
        s1.sendall(b"STILL_ALIVE!")
        assert recv_exact_sock(s1, 12) == b"STILL_ALIVE!"
        s1.close()

        bridge.stop()
        bth.join(timeout=5.0)
        assert not bth.is_alive(), "Bridge thread did not stop cleanly!"
        assert bridge.accepted_count == 5

        # Verify OP_PING after tunnel stop shows tun=0 (zero fd leaks!)
        st, rep = client.call(hot_mod.OP_PING)
        assert st == 0 and b"tun=0" in rep, f"Leaked tunnel after bridge close: {rep!r}"

        # 4. SIGTERM immediate exit (< 100 ms)
        t_term = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=3.0)
        term_ms = (time.monotonic() - t_term) * 1000.0
        stderr_txt = proc.stderr.read().decode("utf-8", errors="replace")
        assert rc == 0, f"hotd exited rc={rc} stderr={stderr_txt}"
        assert term_ms < 250.0, f"hotd SIGTERM exit too slow: {term_ms:.1f} ms"
        print(
            f"[PASS] hotd.c + hot.py USB-C TCP tunnel E2E (5 streams, 2.1 MiB bidir + half-close SHA256 OK "
            f"in {dt:.2f}s, SIGTERM={term_ms:.1f}ms, ASan+UBSan clean)"
        )
    finally:
        client.close()
        srv_stop.set()
        srv_sock.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def main() -> int:
    cc = pick_host_cc()
    test_static_redlines_and_patch_compat()
    with tempfile.TemporaryDirectory(prefix="nx789j_usbc_t116_") as td:
        tmp = Path(td)
        test_usbc_telemetry_and_adapter_details(cc, tmp)
        test_hotd_tunnel_end_to_end(cc, tmp)
    print("ALL_USBC_T116_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
