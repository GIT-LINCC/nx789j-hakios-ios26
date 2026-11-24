#!/usr/bin/env python3
import subprocess
import sys
from pathlib import Path

SCRATCH = Path(__file__).resolve().parent
RUNNER = SCRATCH / "run_stage1_trial.py"

cmd = [
    sys.executable,
    str(RUNNER),
    "--trial-dir",
    r"L:\hakios-artifacts\nx789j\stage2\trial-95-input",
    "--run-dir",
    r"L:\hakios-artifacts\nx789j\stage2\trial-95",
    "--serial",
    "FY243261035B",
]
raise SystemExit(subprocess.run(cmd).returncode)
