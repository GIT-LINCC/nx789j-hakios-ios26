# Overnight Automated Live-Photo Capture -> IQ Evaluation Bridge (`/goal` Runbook)

Zero-human-effort end-to-end camera verification pipeline connecting Coordinator's autonomous Slot-A (`retry=1`) live capture loop with `scripts/cam_eval/wave_pipeline.py` and `scripts/cam_eval/eval_iq.py`.

---

## 1. Architecture & Strict Responsibility Split

```mermaid
flowchart LR
    A["Slot-A Trial Boot (Coordinator: COM7/hot.py)"] --> B["Automated Capture (rwtouch: 0.5x / 1x / 2x / UDC)"]
    B --> C["Pull DCIM/100APPLE + cam3ad/dcam Log"]
    C --> D["wave_pipeline.py (Strictly Offline, Read-Only)"]
    D --> E["eval_iq.py 1x Parity vs Android Stock"]
    D --> F["eval_iq.py --multicam (FOV dEV/dAWB/ISZ/UDC)"]
    D --> G["eval_iq.py --compare vs Prev Wave"]
    D --> H["--blind-out Contact Grid + External Sealed Key"]
    E & F & G --> I["wave_verdict.json + Exit 0 (PROMOTE) / Exit 2 (HOLD)"]
```

- **Device Driver (Coordinator-only)**: Owns `COM7` (`hot.py`), `rwtouch`, `DCIM/100APPLE/` pull, and `sysctl hw.nx789j_cam_stats` / `cam3ad` log capture. Never run from worker sandboxes.
- **Evaluation Bridge (`scripts/cam_eval/wave_pipeline.py`)**: 100% offline & read-only on pulled files. Zero device I/O, deterministic exit codes (`0` = PROMOTE, `2` = HOLD/REGRESSION), and automatic anonymized blind-audit package staging.

---

## 2. Coordinator Live Capture Sequence (Per Wave, ~45 s Total)

After Slot-A trial boot reaches SpringBoard and `cam3ad --ping` reports OK:

1. **Snapshot Pre-Shot Watermark**:
   - Record latest filename in `/var/mobile/Media/DCIM/100APPLE/` (e.g., `IMG_0290.HEIC`) and `sysctl hw.nx789j_cam_stats` baseline counters (`live_frames`, `live_err`, `pd_err`).
2. **Automated 4-Lens Capture via `rwtouch`** (`com.apple.camera`, fixed phone stand / repeatable indoor desk target):
   - Launch `Camera` -> wait 2.0 s for AF/AEC settle -> tap shutter -> pull as `1x_<wave>.HEIC`.
   - Tap `0.5x` pill -> wait 1.5 s -> tap shutter -> pull as `0.5x_<wave>.HEIC`.
   - Tap `2x` pill -> wait 1.5 s -> tap shutter -> pull as `2x_<wave>.HEIC`.
   - Tap flip-camera button (Front UDC `sid=2`) -> wait 2.0 s -> tap shutter -> pull as `udc_<wave>.HEIC`.
3. **Pull Post-Shot Telemetry**:
   - Save `sysctl hw.nx789j_cam_stats`, recent `dmesg` (`dcam|icp|smmu|vfe|ois|dw9784`), and recent `cam3ad` / `cameracaptured` log lines into `<wave_dir>/telemetry.log`.
   - Check `/var/mobile/Library/Logs/CrashReporter/` & `/Library/Logs/CrashReporter/` for any new `cameracaptured` / `cam3ad` / `Camera` `.ips` crash files (append marker line to `telemetry.log` if found).

> **Naming & EXIF Auto-Classification**: `wave_pipeline.py` classifies captures automatically via filename tokens (`0.5x`/`uw`, `1x`/`main`, `2x`/`isz`, `udc`/`front`) and falls back to EXIF `LensModel` & `FocalLengthIn35mmFilm` (`<=18mm -> 0.5x`, `20..35mm -> 1x`, `>=42mm -> 2x`, `Front/UDC -> udc`).

---

## 3. One-Command Automated Wave Evaluation & Gating

```sh
python3 scripts/cam_eval/wave_pipeline.py \
  --wave-dir  out/waves/v58-wave6/raw_pulls \
  --wave-name v58-wave6 \
  --out-dir   out/waves/v58-wave6/verdict \
  --ref-1x    refs/android_stock_1x.png \
  --udc-ref   refs/android_stock_udc.png \
  --baseline-json out/waves/v58-wave5/verdict/eval_1x.json \
  --log-file  out/waves/v58-wave6/raw_pulls/telemetry.log \
  --crop-size 640 \
  --fail-on-regression
```

### Generated Artifacts Inside `--out-dir`
| File | Purpose |
| --- | --- |
| `wave_verdict.md` / `wave_verdict.json` | Single-glance `PASS (PROMOTE)` or `FAIL (HOLD)` verdict + all failure reason codes |
| `eval_1x.json` | Full 1x Main objective metrics vs Android Stock (becomes `--baseline-json` for wave `N+1`!) |
| `regression_diff.json` | Automated `--compare` delta vs wave `N-1` (`DEV_ABS`, `SHADOW_WB_DRIFT`, `MTF50_DROP`, `HLCLIP_REG`, `CRUSH_REG`, `NOISE_REG`, `GHOST_REG`, `PARITY_DROP`) |
| `multicam.json` | FOV-matched `0.5x -> 1x -> 2x` ΔEV / ΔAWB (`ΔCb/ΔCr`, `ΔR/G%`, `ΔB/G%`, `ΔCCT/mired`) / ISZ sharpness step + Front UDC haze/purple-fringe audit |
| `video_audit.json` | Optional `--video` audit (auto-runs if `.mov`/`.mp4` present in `--wave-dir`): `dt p95/p99`, dropped/frozen frames, AE/AWB flicker, AF hunting cycles & Magnifier `zoom_step_smoothness_10` |
| `triage.json` | Automated `--triage` root-cause correlation (auto-written whenever >=1 suspect fires, also appended to `wave_verdict.md`): ranked `P0/P1/P2` suspects mapping visual defects to `cam3ad`/`dcam`/`AF` telemetry & likely files |
| `dashboard.html` | Zero-CDN single-file offline HTML5 morning summary dashboard with inline SVG parity trend chart, 6-axis subscore bars, ranked triage table, subsystem tables & optional `nx789j.cam.verify.v1` live daemon contract results |
| `blind_audit/` + `blind_audit_SEALED_KEY.json` | EXIF-stripped anonymized `sample_S*_full.png`, 5 shared-ROI 1:1 crops, and `blind_contact_grid.png` ready to hand to a fresh blind reviewer (key kept strictly outside `blind_audit/`) |

---

## 4. Promotion / Rollback Decision Rules (`--fail-on-regression`)

`wave_pipeline.py --fail-on-regression` exits **`0` (PROMOTE)** only when **ALL** active gates pass, and exits **`2` (HOLD)** immediately if ANY gate triggers:

1. **Telemetry Log Health (`LOG_ERRORS`)**: Zero `dcam` hardware faults (`live_err > 0`, `pd_err > 0`, `icp timeout`, `smmu fault`, `vfe overflow`, `i2c nack`) and zero crash markers (`SIGSEGV`/`SIGBUS`/`SIGABRT`/`panic`).
2. **1x Main Regression Gate (`REGRESSION_DIFF_FAIL`)**:
   - Exposure: `|dEV_lin_mean| <= 0.35 EV` and regression jump `<= 0.20 EV`.
   - Shadow WB (`Y in [6, 64]`): `|dCb|, |dCr| <= 3.0` and cast-norm drift `<= +1.5`.
   - Sharpness: center `MTF50` drop `<= 10%` vs baseline.
   - Tone/Noise/Ghost: `HLClip%` delta `<= +1.0%`, `ShadowCrush%` delta `<= +1.0%`, `NoiseY` delta `<= +0.50`, `DoubleEdge <= 0.10`, `ObjParity/10` drop `<= 0.35`.
3. **MultiCam Cross-Lens Continuity (`MULTICAM_FAIL`)**:
   - Adjacent rear FOV-matched overlap (`0.5x -> 1x`, `1x -> 2x`): `|FOV dEV| <= 0.30 EV`, `AWB chroma norm <= 4.0`, `|d(R/G)%|, |d(B/G)%| <= 7.0%`, `|dCCT| <= 35 mired`.
   - `1x -> 2x` ISZ sharpness step: `step_ratio >= 1.15x` (catches accidental fallback to blurry digital crop).
   - Front UDC health: black-point veil `p5 <= 22.0`, highlight purple-fringe `<= 0.08`, shadow cast norm `<= 6.0`.

---

## 5. Blind Visual Audit Handoff Protocol

Objective gates never replace human/blind visual inspection for aesthetic naturalness (skin tone, micro-contrast, watercolor NR artifacts):
- Whenever `wave_verdict.json` reports `overall_pass == true` (or when investigating a borderline `WARN`), send **ONLY** `out_dir/blind_audit/` (`blind_contact_grid.png` + `sample_S*_crop_*.png`) to a fresh independent blind reviewer without revealing `blind_audit_SEALED_KEY.json`.
- Record the blind reviewer's per-sample ratings alongside `eval_1x.json` and `multicam.json` before promoting a wave to permanent baseline.
- At the end of the overnight run, invoke `python3 scripts/cam_eval/fleet_dashboard.py --fleet-dir out/waves --html-out out/morning_fleet_dashboard.html --md-out out/morning_fleet_summary.md` (or one-shot live read-only serial capture `--run-live-com7 COM7 --hot-py scripts/host/hot.py --include-series 3 --fleet-dir out/waves`) to combine camera waves with all sibling subsystem `nx789j.*.{verify,series}.v1` verdicts into one offline morning executive report.
