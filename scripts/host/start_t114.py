#!/usr/bin/env python3
import argparse
import subprocess
import sys
from pathlib import Path

SCRATCH = Path(__file__).resolve().parent
RUNNER = SCRATCH / "run_stage1_trial.py"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", default="cam_live", help="Profile suffix for run-dir (cam_live|cam5|cam4|mpss4)")
    args = ap.parse_args()
    run_dir = r"L:\hakios-artifacts\nx789j\stage2\trial-114"
    if args.profile:
        run_dir = rf"L:\hakios-artifacts\nx789j\stage2\trial-114\run-{args.profile}"

    cmd = [
        sys.executable,
        str(RUNNER),
        "--trial-dir",
        r"L:\hakios-artifacts\nx789j\stage2\trial-114-input",
        "--run-dir",
        run_dir,
        "--serial",
        "FY243261035B",
    ]
    return subprocess.run(cmd).returncode


if __name__ == "__main__":
    raise SystemExit(main())
