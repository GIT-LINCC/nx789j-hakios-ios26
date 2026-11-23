#!/usr/bin/env python3
"""Concurrent Windows host watcher for NX789J trial-69 Dual-CDC console (MI_00) + SXNU1 + MI_02 hotd discovery."""
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from usb_cdc_terminal_v2 import ControlClient, list_serial_ports, open_port  # noqa: E402

OUT_DIR = Path(r'L:\hakios-artifacts\nx789j\stage2\trial-69')
LOG_PATH = OUT_DIR / 'usb-cdc-live.log'
SUMMARY_PATH = OUT_DIR / 'usb-cdc-summary.json'


def write_summary(data: dict) -> None:
    SUMMARY_PATH.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    baseline = [p['port'] for p in list_serial_ports()]
    summary = {
        'baseline_ports': baseline,
        'detected_console': None,
        'detected_hotd': None,
        'hello': None,
        'ping_reply': None,
        'status_reply': None,
        'control_error': None,
        'stream_error': None,
        'uptime_observed_s': 0.0,
        'log_bytes': 0,
    }
    write_summary(summary)
    print(f'[WATCHER-T69] Waiting up to 240s for Dual-CDC Console port (baseline={baseline})...', flush=True)

    detected = None
    hotd_port = None
    wait_deadline = time.monotonic() + 240.0
    while time.monotonic() < wait_deadline:
        ports = list_serial_ports()
        for p in ports:
            if p.get('match_qud') and detected is None:
                detected = p
            if p.get('match_hotd') and hotd_port is None:
                hotd_port = p
        if detected is not None:
            break
        time.sleep(0.5)

    if detected is None:
        summary['stream_error'] = 'timeout waiting for VID_1209&PID_316E/316D console CDC port'
        write_summary(summary)
        print('[WATCHER-T69] Timed out waiting for CDC console port.', flush=True)
        return 1

    summary['detected_console'] = detected
    summary['detected_hotd'] = hotd_port
    write_summary(summary)
    port_name = detected['port']
    print(f'[WATCHER-T69] Console={port_name} ({detected.get("pnp_id")}) | Data/hotd={hotd_port}', flush=True)

    ser = None
    open_err = None
    for _ in range(20):
        try:
            ser = open_port(port_name)
            break
        except OSError as exc:
            open_err = str(exc)
            time.sleep(0.25)
    if ser is None:
        summary['stream_error'] = f'open_port({port_name}) failed: {open_err}'
        write_summary(summary)
        print(f'[WATCHER-T69] {summary["stream_error"]}', flush=True)
        return 1

    t_attach = time.monotonic()
    control_done = False
    last_flush = t_attach
    log_fp = LOG_PATH.open('w', encoding='utf-8', errors='replace')
    client = ControlClient(ser, log_fp=log_fp, quiet_replies=True)
    try:
        stop_at = t_attach + 240.0
        while time.monotonic() < stop_at:
            try:
                client.pump(0.1)
            except OSError as exc:
                summary['stream_error'] = f'disconnect/read ended after {(time.monotonic() - t_attach):.1f}s: {exc}'
                break

            now = time.monotonic()
            if now - last_flush >= 1.0:
                log_fp.flush()
                last_flush = now
            elapsed = now - t_attach
            summary['uptime_observed_s'] = round(elapsed, 2)
            if hotd_port is None and elapsed >= 5.0:
                for p in list_serial_ports():
                    if p.get('match_hotd'):
                        hotd_port = p
                        summary['detected_hotd'] = hotd_port
                        write_summary(summary)
                        print(f'[WATCHER-T69] Discovered hotd data port: {hotd_port}', flush=True)
                        break

            if not control_done and elapsed >= 10.0:
                log_text = LOG_PATH.read_text(encoding='utf-8', errors='replace') if LOG_PATH.is_file() else ''
                if 'QCOM USB CONTROL active' in log_text or elapsed >= 25.0:
                    control_done = True
                    try:
                        session, seq = client.hello()
                        summary['hello'] = {'session': f'{session:016x}', 'next_seq': seq}
                        r_ping = client.request(session, seq, 'PING', timeout_s=5.0)
                        seq += 1
                        summary['ping_reply'] = r_ping
                        r_stat = client.request(session, seq, 'STATUS', timeout_s=5.0)
                        summary['status_reply'] = r_stat
                        write_summary(summary)
                        print(f'[WATCHER-T69] SXNU1 STATUS OK: {r_stat}', flush=True)
                    except Exception as exc:
                        summary['control_error'] = repr(exc)
                        write_summary(summary)
                        print(f'[WATCHER-T69] SXNU1 control error: {exc!r}', flush=True)
    finally:
        summary['uptime_observed_s'] = round(time.monotonic() - t_attach, 2)
        try:
            if client._buf:
                tail = bytes(client._buf).decode('utf-8', errors='replace')
                log_fp.write(tail)
                log_fp.flush()
        except Exception:
            pass
        try:
            log_fp.close()
        except Exception:
            pass
        try:
            ser.close()
        except Exception:
            pass
        summary['log_bytes'] = LOG_PATH.stat().st_size if LOG_PATH.is_file() else 0
        write_summary(summary)
        print(
            f'[WATCHER-T69] Finished cleanly (phone left in iOS, COM released). '
            f'uptime={summary["uptime_observed_s"]}s log_bytes={summary["log_bytes"]}',
            flush=True,
        )

    return 0


if __name__ == '__main__':
    raise SystemExit(main())
