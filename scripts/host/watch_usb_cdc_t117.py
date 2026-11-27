#!/usr/bin/env python3
"""Passive, non-intrusive Windows host watcher for NX789J trial-117 Dual-CDC console (MI_00) + MI_02 hotd discovery.
Saves per-profile logs to L:\\hakios-artifacts\\nx789j\\stage2\\trial-117\\usb-cdc-<profile>.log.
"""
import argparse
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from usb_cdc_terminal_v2 import list_serial_ports, open_port  # noqa: E402

OUT_DIR = Path(r'L:\hakios-artifacts\nx789j\stage2\trial-117')


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--profile', default='cam_live_t117', help='Profile tag for log naming')
    ap.add_argument('--seconds', type=float, default=65.0, help='Capture duration after CDC attach (default 65s)')
    args = ap.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    log_path = OUT_DIR / f'usb-cdc-{args.profile}.log'
    summary_path = OUT_DIR / f'usb-cdc-{args.profile}-summary.json'

    def write_summary(data: dict) -> None:
        summary_path.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')

    baseline = [p['port'] for p in list_serial_ports()]
    summary = {
        'profile': args.profile,
        'baseline_ports': baseline,
        'detected_console': None,
        'detected_hotd': None,
        'stream_error': None,
        'uptime_observed_s': 0.0,
        'log_bytes': 0,
        'target_capture_s': args.seconds,
    }
    write_summary(summary)
    print(f'[WATCHER-T117:{args.profile}] Waiting up to 240s for Dual-CDC Console port (baseline={baseline})...', flush=True)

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
        print(f'[WATCHER-T117:{args.profile}] Timed out waiting for CDC console port.', flush=True)
        return 1

    summary['detected_console'] = detected
    summary['detected_hotd'] = hotd_port
    write_summary(summary)
    port_name = detected['port']
    print(f'[WATCHER-T117:{args.profile}] Console={port_name} ({detected.get("pnp_id")}) | Data/hotd={hotd_port}', flush=True)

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
        print(f'[WATCHER-T117:{args.profile}] {summary["stream_error"]}', flush=True)
        return 1

    t_attach = time.monotonic()
    last_flush = t_attach
    log_fp = log_path.open('wb')
    try:
        stop_at = t_attach + args.seconds
        while time.monotonic() < stop_at:
            now = time.monotonic()
            if hotd_port is None and now - last_flush >= 1.0:
                for p in list_serial_ports():
                    if p.get('match_hotd'):
                        hotd_port = p
                        summary['detected_hotd'] = hotd_port
                        print(f'[WATCHER-T117:{args.profile}] Hotd CDC discovered: {hotd_port["port"]}', flush=True)
                        break
            try:
                data = ser.read(4096)
            except OSError as exc:
                summary['stream_error'] = f'read error after {now - t_attach:.2f}s: {exc}'
                print(f'[WATCHER-T117:{args.profile}] {summary["stream_error"]}', flush=True)
                break
            if data:
                log_fp.write(data)
                summary['log_bytes'] += len(data)
            summary['uptime_observed_s'] = round(now - t_attach, 2)
            if now - last_flush >= 2.0:
                log_fp.flush()
                write_summary(summary)
                last_flush = now
        log_fp.flush()
    finally:
        log_fp.close()
        try:
            ser.close()
        except OSError:
            pass

    summary['uptime_observed_s'] = round(time.monotonic() - t_attach, 2)
    write_summary(summary)
    print(
        f'[WATCHER-T117:{args.profile}] Finished cleanly (phone left in iOS, COM released). '
        f'uptime={summary["uptime_observed_s"]}s log_bytes={summary["log_bytes"]} log={log_path}',
        flush=True,
    )
    return 0 if summary['stream_error'] is None else 2


if __name__ == '__main__':
    raise SystemExit(main())
