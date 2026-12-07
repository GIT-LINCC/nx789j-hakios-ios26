# NX789J Camera IQ Automated Evaluation & Blind-Audit Suite

> **Mandatory Engineering Rules**: Before modifying any NX789J camera kernel, `camera_isp_*`, `cam3ad`, or evaluation code, read and follow [`CAMERA_STOCK_PARITY_RULES.md`](CAMERA_STOCK_PARITY_RULES.md) (Stock-First `USED_STOCK_SO=1`, zero custom-formula fallback drift, OIS/hardware parity, and Golden RAW 5-stage diff + objective parity gates).

Self-contained, reproducible objective Image Quality (IQ) regression harness and anonymized blind-audit crop packager for comparing NX789J iOS 26 captures (`HEIC`/`JPEG`/`PNG`) against same-scene Stock RedMagic 10 Pro Android reference captures.

- **Tooling**: [`scripts/cam_eval/eval_iq.py`](../../scripts/cam_eval/eval_iq.py) (depends only on `numpy` + `Pillow`; HEIC decoded automatically via `pillow_heif` / `ffmpeg` / macOS `sips`), [`scripts/cam_eval/wave_pipeline.py`](../../scripts/cam_eval/wave_pipeline.py) (overnight capture -> eval/multicam/compare/triage/dashboard/blind-audit bridge), [`scripts/cam_eval/verify_cam_live.py`](../../scripts/cam_eval/verify_cam_live.py) (zero-write read-only live daemon/kernel contract verifier, `nx789j.cam.{verify,series}.v1`), & [`scripts/cam_eval/fleet_dashboard.py`](../../scripts/cam_eval/fleet_dashboard.py) (multi-subsystem morning fleet health & camera IQ aggregator, `nx789j.fleet.dashboard.v1`)
- **Host Tests**: [`scripts/cam_eval/test_eval_iq_host.py`](../../scripts/cam_eval/test_eval_iq_host.py) (128 deterministic synthetic + CLI + HEIC + `--compare` + `--compare --exif-audit` + `--compare-batch` + `--multicam` + `--video` + `--portrait` + `--trend` + `--raw-audit` + `--triage` + `--dashboard` + `--exif-audit` + `verify_cam_live` + `v58-wave7-live`/`v58-wave9-live`/`v58-wave9-live-dual-session` silicon replays + `--trend`/`--trend-dir`/`--verify-signed-inputs`/`trend-all` (`nx789j.cam.trend.v1`) & 7-check signed trend bundle (`cam_trend.csv`/`cam_trend.json`) + `--com7`/`--com7-retries`/adaptive `--diag-json` + `--export-bundle`/`--verify-bundle`/`bundle-all` + `nx789j.cam3ad.diag.v1` Wave 9/10 M3 RSS/SVM/NEON16 + lazy-idle 3A/M3 + `--series` + `--serial-log` + `--compare`/`diff-all` + `--report-html/md` + `fleet_dashboard` + `--offline-fixture bundle-all` (`41/0`, 6 tamper guards) + `--run-all-offline-ci`/`--include-diffs`/`--include-bundles`/`--include-trends` + `--run-live-com7`/`--com7-retries`/`--export-subbundles-dir`/KPI/`--live-digest-md` + `nx789j.cam_iq.compare_batch.v1` + `--compare-fleet --verify-signed-inputs` bundle-audit & trend gate + `--fleet-trend`/`--fleet-trend-dir`/`--export-bundle --verify-signed-inputs` Diff/Bundle/Trend 3-series SVG & CSV + `--export-trend-bundle` (`nx789j.fleet.trend_bundle.v1`) + unified `--verify-bundle`/`--verify-bundle-tree` + first-class `*.diff.v1`/`*.bundle_verify.v1`/`*.trend.v1` 15/15 domain readiness + `wave_pipeline --exif-audit` E2E tests)
- **Companion Docs**: [`docs/cam_eval/STOCK_UDC_MATH_SPEC.md`](STOCK_UDC_MATH_SPEC.md) (closed-form zero-HTP Stock UDC algorithms, verified `denoised_{528,608}` `GBRG->RGGB` & `depurple_544` `R4|G4|B4` TFLite contracts, + SM8750 HTP V79 long-term feasibility appendix) & [`docs/cam_eval/OVERNIGHT_CAPTURE_EVAL_BRIDGE.md`](OVERNIGHT_CAPTURE_EVAL_BRIDGE.md) (zero-human-effort overnight `/goal` live capture -> IQ regression runbook)

---

## 1. Quick Start

### Run Host Unit Tests
```sh
python3 scripts/cam_eval/test_eval_iq_host.py
```

### Single-Scene Comparison + Anonymized Blind-Audit Package
```sh
python3 scripts/cam_eval/eval_iq.py \
  --ref AndroidStock=path/to/stock_android.png \
  --cand iOS_v58w5=path/to/IMG_0285.HEIC \
  --cand iOS_v57=path/to/IMG_0280.png \
  --json-out out/report.json \
  --md-out out/report.md \
  --blind-out out/blind_pkg \
  --key-out out/blind_pkg_SEALED_KEY.json \
  --crop-size 640
```
Outputs inside `--blind-out` contain **zero** source labels and **stripped EXIF**:
- `sample_S1..SN_full.png` (EXIF-stripped full frame)
- `sample_S1..SN_crop_{center,detail,shadow,highlight,corner}.png` (shared-ROI 1:1 native crops selected automatically from the reference frame)
- `blind_contact_grid.png` (labeled side-by-side contact sheet for blind visual inspection)
- Mapping key JSON is written **outside** `--blind-out` at `--key-out`.

### Multi-Scene Batch Mode (`--manifest`)
```sh
python3 scripts/cam_eval/eval_iq.py \
  --manifest scenes.json \
  --json-out out/batch.json \
  --md-out out/batch.md
```
Manifest schema (supports optional native 1:1 `crop_center` / `crop_corner` overrides when full images are downsampled previews):
```json
{
  "scenes": [
    {
      "name": "night_indoor_1x",
      "ref": { "label": "AndroidStock", "path": "ref.png", "crop_center": "ref_c.png", "crop_corner": "ref_k.png" },
      "cands": [
        { "label": "iOS_v58w5", "path": "cand.HEIC" }
      ]
    }
  ]
}
```

### Automated Wave-over-Wave Regression Diff Mode (`--compare`)
Compare any two `eval_iq.py --json-out` reports (single-scene or `--manifest` multi-scene) to automatically catch exposure (`|dEV| > 0.35`), shadow WB drift (`|dCb/dCr| > 3.0` or `norm +1.5`), MTF50 sharpness drop (`> 10%`), highlight clip / shadow crush increase (`> +1.0%`), noise increase (`> +0.50`), double-edge ghosting, or parity drop:
```sh
python3 scripts/cam_eval/eval_iq.py \
  --compare baseline_wave.json candidate_wave.json \
  --pair W1_v57=W5_v58_wave5 \
  --exif-audit --require-p3 --expect-lens 1x \
  --fail-on-regression \
  --md-out diff.md \
  --json-out diff.json
python3 scripts/cam_eval/eval_iq.py \
  --compare-batch out/waves/v58-wave5 out/waves/v58-wave6 \
  --require-p3 --html-out batch_diff.html --md-out batch_diff.md --json-out batch_diff.json --fail-on-regression
```
- When baseline and candidate each contain a single non-reference sample with different wave labels, `--compare` auto-pairs them without needing `--pair`.
- Adding `--exif-audit` (optionally with `--require-p3`, `--expect-lens`, or 2 precomputed `BASE_EXIF CAND_EXIF` JSON/photo paths) catches Display P3 loss (`EXIF_P3_LOST`), stripped EXIF fields (`EXIF_FIELDS_LOST`), color-profile drops, and lens focal mismatches alongside pixel IQ metrics.
- Passing `--fail-on-regression` exits with code `2` whenever any pixel IQ or EXIF gate fails (and `0` on clean pass/warn), enabling automated CI/wave gating.

### MultiCam Cross-Lens Consistency Mode (`--multicam` / `--multicam-manifest`)
Audit same-scene cross-lens exposure, AWB continuity, optical/ISZ sharpness step, and Front UDC haze/purple-fringe health across `0.5x UW`, `1x Main`, `2x ISZ`, and `Front UDC`:
```sh
python3 scripts/cam_eval/eval_iq.py --multicam \
  --lens 0.5x=uw.HEIC --lens 1x=main.HEIC --lens 2x=isz.HEIC --lens udc=front.HEIC \
  --udc-ref stock_udc.png --json-out multicam.json --md-out multicam.md --fail-on-regression
```
- Uses **FOV-matched overlap ROIs** (`0.90 / zoom_ratio` center of the wider lens vs `0.90` center of the tighter lens) so peripheral objects entering/leaving `0.5x` never bias `0.5x <-> 1x <-> 2x` ΔEV, BT.601 ΔCb/ΔCr, linear `Δ(R/G)%` / `Δ(B/G)%`, or McCamy `ΔCCT` / `Δmired` checks.
- Grades `1x -> 2x` effective sharpness step (`OPTICAL_OR_ISZ_GAIN >= 1.50x`, `MODERATE_GAIN >= 1.15x`, `DIGITAL_CROP_EQUIV < 1.15x`) and checks Front UDC black-point veil (`p5 <= 22.0`) & highlight purple-fringe (`<= 0.08`).
- For end-to-end automated wave gating (log health + 1x parity + `--compare` + `--multicam` + `--video` + `--blind-out`), see [`scripts/cam_eval/wave_pipeline.py`](../../scripts/cam_eval/wave_pipeline.py) and [`docs/cam_eval/OVERNIGHT_CAPTURE_EVAL_BRIDGE.md`](OVERNIGHT_CAPTURE_EVAL_BRIDGE.md).

### Video Stream Objective Audit Mode (`--video`, 4K60 / 1080p60 / Magnifier Stepless Zoom)
Audit `.mov`/`.mp4` recordings (via `ffprobe` PTS + `ffmpeg` raw decode) or frame image sequences (`*.png` + optional `timestamps.json`):
```sh
python3 scripts/cam_eval/eval_iq.py \
  --video capture_4k60_or_magnifier.mov \
  --video-mode zoom_ramp \
  --json-out video_audit.json \
  --md-out video_audit.md \
  --fail-on-regression
```
- **Timing & Stutter**: Exact per-frame `dt p50/p95/p99/max (ms)`, PTS `dropped_frames`, and motion-gated `frozen_dup_frames` (catches stale duplicate `CVPixelBuffer` holds even when container timestamps tick at 60 Hz!).
- **AE/AWB & AF Stability**: High-pass 2nd-difference `flicker_ev` (p95/max, immune to smooth intentional lighting pans), `awb_jitter_cb_cr`, and contrast-normalized center sharpness `af_hunting_cycles`.
- **Stepless Zoom Smoothness (`zoom_step_smoothness_10`)**: Log-polar radial FFT phase correlation tracks per-frame scale velocity `log(z[t]/z[t-1])` without metadata, flagging quantized/stepped Magnifier zoom (`ZOOM_STEPPED_STALL`, `ZOOM_JERK_HITCH`, `ZOOM_STEP_JUMP`).

### Portrait Bokeh & Edge-Matting Audit Mode (`--portrait`)
Quantitatively grade foreground/background bokeh separation, hair/glasses halo width, foreground sharpness retention, and skin-tone fidelity:
```sh
python3 scripts/cam_eval/eval_iq.py \
  --portrait portrait.HEIC \
  --portrait-sharp unblurred_1x.HEIC \
  --portrait-mask fg_matte.png \
  --json-out portrait.json --md-out portrait.md --fail-on-regression
```
- Supports single-frame auto-segmentation, explicit alpha matte (`--portrait-mask`), and paired sharp 1x comparison (`--portrait-sharp`, which also anchors the skin ROI so severe green/blue portrait skin casts cannot escape detection!).
- Flags `WEAK_BOKEH_SEPARATION`, `FG_SUBJECT_OVERBLURRED`, `MATTE_HALO_BLEED`, `SKIN_TONE_CAST`, and `SKIN_TONE_SHIFT`.

### Multi-Wave Historical Regression Ledger (`--trend` / `--trend-dir`)
Aggregate chronological `eval_iq.py` JSONs or `wave_pipeline.py` `wave_verdict.json` files into a unified Markdown & RFC-4180 LF CSV regression ledger (`v57 -> v58-wave1..waveN`):
```sh
python3 scripts/cam_eval/eval_iq.py \
  --trend-dir out/waves \
  --scene night_1x \
  --csv-out out/trend.csv --md-out out/trend.md --json-out out/trend.json
```

### Bayer RAW10 / RAW16 Sensor Calibration Audit Mode (`--raw-audit`)
Directly unpack MIPI CSI-2 packed RAW10 (`.bin`), unpacked RAW16 (`u16`), or `.npy` Bayer dumps and verify sensor hardware calibration against built-in stock NX789J XML profiles (`ov50e40_1x`, `ov50e40_2x_isz`, `ov50d40_uw`, `ov16a1q_udc`):
```sh
python3 scripts/cam_eval/eval_iq.py \
  --raw-audit r0_mfnr_f0_raw10.bin \
  --sensor ov50e40_1x --raw-iso 800 \
  --json-out raw_audit.json --md-out raw_audit.md --fail-on-regression
```
- **4-Channel Black-Level & Gr/Gb Balance**: Measures `R/Gr/Gb/B` pedestal floors vs `BL=64`, inter-channel spread, and Gr/Gb imbalance (`BLACK_LEVEL_UNDERFLOW`, `BLACK_LEVEL_IMBALANCE`, `GR_GB_IMBALANCE`).
- **Hot/Dead Pixels & 2x2 Defect Clusters**: Same-color 8-neighbor + 5x5 outer-ring detector (`EXCESS_HOT_PIXELS`, `EXCESS_DEAD_PIXELS`, `DEFECT_CLUSTERS`).
- **LSC Vignetting Symmetry**: 4-corner Green-plane falloff ratios & asymmetry % (gated automatically on uniform/flat-field captures via `--raw-flat-field`, `LSC_CORNER_ASYM`).
- **Empirical Poisson-Gaussian Noise Regression**: Detrended 2D-plane MAD variance vs intensity across 10 decile bins (`var = k*mu + sigma^2`, `R^2`), cross-checked against verbatim stock XML `(k1,k2,s1,s2,s3)` (`NOISE_GAIN_MISMATCH`, `READ_NOISE_EXCESS`).

### Automated Root-Cause Triage Mode (`--triage`)
Correlate visual defects from any `eval_iq.py` / `wave_pipeline.py` JSON report (`still`, `--manifest`, `--multicam`, `--video`, `--portrait`, `--raw-audit`, `wave_verdict.json`) with pulled NX789J `cam3ad`/`dcam`/`AF`/`oslog` telemetry into ranked pipeline-stage suspects (`P0_CRITICAL`, `P1_HIGH`, `P2_MEDIUM`):
```sh
python3 scripts/cam_eval/eval_iq.py \
  --triage out/wave_verdict.json \
  --triage-extra out/raw_audit.json \
  --triage-log out/telemetry.log \
  --json-out out/triage.json --md-out out/triage.md --fail-on-regression
```
- **Parsed Telemetry Tokens**: `ISO`, `ADRC`/`raw_adrc`/`drc_gain`, `et_ms`/`exp_ms`/`et=*ms`, `AF`/`dw9784` DAC, `PDLib conf`, `SPG4`/`OFE`/`IPE680` tiers (`T*`), `M3 DeghostHDR`, `SW fallback`, `CCM`/`Tintless232` warnings, `fsbp_Autofocus -12780`/`PF_BGRA`, `OIS`/`dw9784` I2C NACK, `dcam` `live_err`/`pd_err`/`icp timeout`/`smmu fault`/`vfe overflow`, `zoom_isz_blk`, `hdr_drops`, and crash markers.
- **Actionable Output**: Ranks defects by `(severity, -confidence)`, prints exact corroborating log evidence, likely source files, and remediation hints; also auto-runs inside `wave_pipeline.py` (emitting `triage.json` whenever any suspect fires).

### Zero-Write Live Camera Health Verifier (`verify_cam_live.py`)
Strictly read-only runtime contract checker (schemas `nx789j.cam.verify.v1` & `nx789j.cam.series.v1`, exit `0` PASS / `1` FAIL) validating `cam3ad --ping` (`CAM3AD_PING_OK status=0 libs=1 awb=1 aec=1 pdlib=1`), `sysctl -n hw.nx789j_cam_stats` (`live_err=0`, `pd_err=0`, `live_wdog=0`, `live_ovf=0`, `s3a_sf=0`, `q=0`, idle `dma_held=0`/`camcc=0/0`), `cam3ad` + `cameracaptured` process health, zero `fsbp_Autofocus -12780` errors, zero camera `.ips` crashes, plus multi-frame time-series black-screen stall / 3A deadlock / `idle -> streaming -> idle` leak-closure detection:
```sh
python3 scripts/cam_eval/verify_cam_live.py --offline-fixture all
python3 scripts/cam_eval/verify_cam_live.py --offline-fixture series-all
python3 scripts/cam_eval/verify_cam_live.py --offline-fixture serial-all
python3 scripts/cam_eval/verify_cam_live.py --offline-fixture diff-all
python3 scripts/cam_eval/verify_cam_live.py --offline-fixture bundle-all
python3 scripts/cam_eval/verify_cam_live.py --offline-fixture trend-all
python3 scripts/cam_eval/verify_cam_live.py --offline-fixture v58-wave7-live
python3 scripts/cam_eval/verify_cam_live.py --offline-fixture v58-wave9-live
python3 scripts/cam_eval/verify_cam_live.py --trend w6=cam_w6.json w7=cam_w7.json w8=cam_w8.json --report-html out/cam_trend.html --csv-out out/cam_trend.csv --export-bundle out/cam_trend_bundle
python3 scripts/cam_eval/verify_cam_live.py --trend-dir out/cam_waves --verify-signed-inputs --report-html out/cam_trend.html --csv-out out/cam_trend.csv --export-bundle out/cam_trend_bundle
python3 scripts/cam_eval/verify_cam_live.py --compare prev_cam.json cur_cam.json --report-html out/cam_diff.html --report-md out/cam_diff.md
python3 scripts/cam_eval/verify_cam_live.py --serial-log out/com6_boot.log --report-html out/cam_boot.html --report-md out/cam_boot.md
python3 scripts/cam_eval/verify_cam_live.py --com7 COM7 --expect-profile post-capture --json-out cam_live_verify.json --report-html out/cam_live.html
python3 scripts/cam_eval/verify_cam_live.py --com7 COM7 --com7-series 5 --interval-ms 500 --series-mode streaming --report-html out/cam_series.html
```

### EXIF & Display P3 Color-Profile Completeness Audit (`--exif-audit`)
Verify pulled iOS `.HEIC`/`.JPG`/`.PNG` captures carry complete camera metadata (`Make`/`Model`, `LensModel`, `FocalLength` + `FocalLengthIn35mmFilm`, `FNumber`, `ExposureTime`, `ISO`, `DateTimeOriginal`, `Orientation`) and embedded ICC / ISO-BMFF `colr` (`prof`/`rICC`/`nclx`) Display P3 wide-gamut profiles (pure-Python HEIC ISO-BMFF parser works even without `pillow_heif`):
```sh
python3 scripts/cam_eval/eval_iq.py \
  --exif-audit out/waves/v58-wave6/raw_pulls \
  --require-p3 --expect-lens 1x \
  --json-out exif_audit.json --md-out exif_audit.md --fail-on-regression
```

### Single-File Offline HTML Morning Dashboard (`--dashboard`)
Generate a zero-CDN, self-contained HTML5 report with inline SVG multi-wave `ObjParity/10` trend chart, 6-axis subscore bars, ranked `--triage` root-cause table, subsystem metrics (`MultiCam`/`Video`/`Portrait`/`RAW`), and `nx789j.cam.verify.v1` contract table:
```sh
python3 scripts/cam_eval/eval_iq.py \
  --dashboard out/waves \
  --dashboard-extra out/cam_live_verify.json \
  --dashboard-out out/morning_dashboard.html
```
- Also auto-generated as `out_dir/dashboard.html` on every `wave_pipeline.py` invocation.

### Multi-Subsystem Master Fleet Morning Dashboard (`fleet_dashboard.py`)
Unify **all** NX789J overnight readonly verifier contracts (`nx789j.{cam,fan,baseband,mpss,bb_userland,usbnfc,bio_gnss,dualboot}.{verify,series}.v1`) together with `wave_verdict.json` & `--trend` into one zero-CDN offline HTML5 + Markdown executive morning report with pass/warn/fail matrix, safety invariant checks (`readonly`/`zero_pii_ok`/`lun5_touched`/`boot_b_intact`), inline SVG camera trend, and P0/P1/P2 prioritized action items:
```sh
python3 scripts/cam_eval/fleet_dashboard.py --offline-fixture all
python3 scripts/cam_eval/fleet_dashboard.py --offline-fixture bundle-all
python3 scripts/cam_eval/fleet_dashboard.py --run-all-offline-ci --html-out out/ci_fleet.html --md-out out/ci_fleet.md --json-out out/ci_fleet.json --fail-on-regression
python3 scripts/cam_eval/fleet_dashboard.py --compare-fleet out/prev_morning_bundle out/cur_morning_bundle --verify-signed-inputs --html-out out/fleet_diff.html --md-out out/fleet_diff.md --fail-on-regression
python3 scripts/cam_eval/fleet_dashboard.py --fleet-trend-dir out/fleet_waves --verify-signed-inputs --html-out out/fleet_trend.html --md-out out/fleet_trend.md --csv-out out/fleet_trend.csv --json-out out/fleet_trend.json --export-trend-bundle out/fleet_trend_bundle --fail-on-regression
python3 scripts/cam_eval/fleet_dashboard.py --run-all-offline-ci --include-diffs --include-bundles --include-trends --wave-name v58-wave36 --prev-fleet out/prev_morning_bundle --verify-signed-inputs --export-bundle out/morning_bundle --live-digest-md out/live_digest.md --fail-on-regression
python3 scripts/cam_eval/fleet_dashboard.py --verify-bundle out/morning_bundle --require-pass --md-out out/bundle_verify.md
python3 scripts/cam_eval/fleet_dashboard.py --verify-bundle-tree out/signed_archive_root --require-pass --html-out out/bundle_tree.html --md-out out/bundle_tree.md
python3 scripts/cam_eval/fleet_dashboard.py --serial-log out/com6_boot.log --html-out out/boot_fleet.html --md-out out/boot_fleet.md --fail-on-regression
python3 scripts/cam_eval/fleet_dashboard.py --run-live-com7 COM7 --hot-py scripts/host/hot.py --com7-retries 2 --include-series 3 --save-verdicts-dir out/live_verdicts --export-bundle out/signed_live/morning_fleet --export-subbundles-dir out/signed_live/subsystems --live-digest-md out/signed_live/live_digest.md --html-out out/live_fleet.html --md-out out/live_fleet.md
python3 scripts/cam_eval/fleet_dashboard.py \
  --fleet-dir out/overnight \
  --html-out out/morning_fleet_dashboard.html \
  --md-out out/morning_fleet_summary.md \
  --json-out out/morning_fleet.json \
  --fail-on-regression
```
- `fleet_dashboard.py --fleet-dir` also auto-ingests `eval_iq.py --compare-batch` (`nx789j.cam_iq.compare_batch.v1`), first-class per-subsystem `*.diff.v1` contracts (with safety-invariant breach gating), `*.bundle_verify.v1` anti-tamper self-test suites (`--include-bundles`), and `*.trend.v1` multi-wave trend gates (`--include-trends`) into HTML/Markdown executive tables, `--compare-fleet` bundle-audit & trend drop/failure gating (`rc=2`), `--fleet-trend` (`bundle_audits_*` + `trends_*` CSV/ledger, silent-drop regression gating, zero-CDN inline 3-series Diff/Bundle/Trend coverage SVG, `camera_batch_verdict`, and `live_com7` columns), `--live-digest-md`, and `bundle_manifest.json` (with automatic post-export 7/7 integrity self-verification and embedded `live_digest.md`).
- `fleet_dashboard.py --verify-bundle-tree DIR` recursively verifies every morning (`nx789j.fleet.bundle.v1`), fleet trend (`nx789j.fleet.trend_bundle.v1`, exported via `--fleet-trend --export-trend-bundle DIR` with 7-check pure-LF `.csv`/HTML/JSON/SHA-256 verification), and subsystem (`nx789j.*.bundle.v1`, including camera signed trend bundles) under `DIR` (`SHA256SUMS.txt`, zero untracked files, pure LF, zero external URLs/scripts, readonly JSON contracts), emitting `nx789j.fleet.bundle_tree.v1` and exiting `2` on any tamper; `--run-live-com7 --export-subbundles-dir DIR` auto-exports per-subsystem signed bundles and runs `--verify-bundle-tree` sign-off automatically.
- `verify_cam_live.py --com7` supports `--com7-retries 0..3` (transient serial-busy/timeout recovery only, never retrying real contract `FAIL`s), self-contained tamper-evident `--export-bundle DIR` / `--verify-bundle DIR` + `--offline-fixture bundle-all` (`nx789j.cam.bundle.v1` / `nx789j.cam.bundle_verify.v1`, 7-check audit + 6 tamper guards including `cam_trend.csv` pure-LF), `--trend` / `--trend-dir DIR` (natural wave order auto-discovery across raw JSONs & signed camera bundle dirs, exporting `cam_trend.json` + `cam_trend.csv` inside 7-check signed bundles), sanitized live-silicon `--offline-fixture v58-wave7-live` cold-boot lazy-idle replay (`neon_kernels=11, max_workers=7, rss=34259KB, svm_live=0`), gentle adaptive `--diag-json` auto-probing (validates full `nx789j.cam3ad.diag.v1` including Wave 9/10 live M3 RSS/SVM memory watermarks, calibrated `<= 64 MiB` cold-boot lazy-idle M3 cap, `daemon_{mfnr,hdr,udc}_ready`, and `neon_kernels >= 11` / `>= 16` progression), extended telemetry cards in `--report-html`/`--report-md`, and healthy pre-camera-open lazy-idle 3A/M3 state (`libs=1 && sessions=0`).

---

## 2. Measured Objective Metrics & Subscores (`0..10` Parity vs Reference)

| Axis | Primary Measurements | Notes |
| --- | --- | --- |
| **Exposure** | `dEV_lin_mean`, `dEV_lin_p50`, `dEV_gamma_mean` (linearized via exact sRGB EOTF) | `10.0` at `0.0 EV` delta; `-1.40/-2.87 EV` scores `3.82/10` |
| **Dynamic Range & Tone** | `p1/p5/p25/p50/p75/p95/p99`, `dr_stops`, `hl_clip_{luma,any_ch,all_ch}_pct`, `shadow_crush_pct` | Flags lifted gray black-point (`p5`), highlight blowout, and shadow crush (`Y <= 5`) |
| **Color & Shadow WB** | `shadow_dCb`, `shadow_dCr` (strictly over `Y in [6, 64]`), `mid_dCb`, `mid_dCr` | Avoids midtone dilution on bright scenes; isolates blue/green dark casts |
| **Sharpness** | ISO-12233-style slanted-edge `MTF50` (`cy/px`) at Center & Corners (`75th` pct in-focus edges), `Tenengrad`, `LaplacianVar` | Strictly monotonic with optical blur; unaffected by contrast stretch |
| **Noise Control** | Detrended 2D-plane MAD `sigma_Y` (flattest 15% blocks, `Y in [20, 240]`), `sigma_Y_dark` (`Y in [10, 65]`), `sigma_Cb`, `sigma_Cr` | Excludes black-crushed / highlight-clipped blocks; immune to smooth illumination ramps |
| **Ghosting & Alignment** | Monotonic-staircase `double_edge_ratio` (rejects opposing-polarity adjacent text strokes) + FFT phase-correlation tile-NCC (gated on `phase_peak >= 0.08`, reports `N/R` on unregistered handheld pairs) | Separates true multi-frame ghosting from dense text and cross-reboot framing shift |

---

## 3. Verified Baseline Telemetry (NX789J Real Captures vs Stock RedMagic 10 Pro Android)

### 3.1 `W1–W4` Full-Resolution `3024x4032` Night Indoor (`blind_v58_wave3_4way` originals)
| Sample | Res | MeanY | p5 / p50 / p95 | dEV (lin/p50) | Shadow dCb/dCr | MTF50 C/K (cy/px) | Noise Y/Dark/C | HLClip% | Crush% | DoubleEdge / NCC | ObjParity/10 |
| --- | :---: | ---: | :---: | :---: | :---: | :---: | :---: | ---: | ---: | :---: | ---: |
| **W4_AndroidStock** (REF) | 3024x4032 | 85.1 | 12.2 / 90.9 / 162.0 | +0.00 / +0.00 | +0.0 / +0.0 | 0.500 / 0.361 | 1.06 / 1.73 / 0.16 | 2.29% | 0.61% | 0.000 / 1.000 | **10.00** |
| W1_v57 | 3024x4032 | 66.0 | 9.0 / 64.2 / 167.2 | -0.47 / -1.02 | -2.2 / -0.8 | 0.357 / 0.348 | 1.26 / 1.73 / 0.00 | 2.00% | 1.03% | 0.042 / N/R | **8.76** |
| W2_v58_wave1 | 3024x4032 | 105.0 | 14.0 / 113.5 / 196.4 | +0.55 / +0.68 | +2.5 / -1.2 | 0.321 / 0.378 | 1.14 / 1.78 / 0.00 | 3.20% | 0.97% | 0.056 / N/R | **8.51** |
| W3_v58_wave3 | 3024x4032 | 40.8 | 5.8 / 31.7 / 112.2 | -1.40 / -2.87 | -2.4 / -1.1 | 0.404 / 0.337 | 0.26 / 0.15 / 0.00 | 1.07% | 4.17% | 0.087 / N/R | **7.68** |

**Subscore Breakdown (`W1–W4`, `3024x4032`)**:
- `W1_v57`: `exp=7.85`, `dr=9.17`, `color_wb=7.87`, `sharp=7.89`, `noise=9.70`, `ghost=10.00`
- `W2_v58_wave1`: `exp=8.18`, `dr=7.42`, `color_wb=8.12`, `sharp=7.49`, `noise=9.79`, `ghost=10.00`
- `W3_v58_wave3`: `exp=3.82`, `dr=5.73`, `color_wb=8.20`, `sharp=8.45`, `noise=10.00`, `ghost=9.88` (cleanest noise + sharpest iOS center MTF50 `0.404`, penalized strictly by the `-1.40 / -2.87 EV` DeghostHDR underexposure bug fixed in `9036dee`)

### 3.2 Historical Reference Sets (`V1–V4` & `N1–N5`, Native 1:1 Crop Overrides)
| Scene | Reference | Candidates (`dEV_lin`, `Shadow dCb/dCr`, `MTF50 C`, `ObjParity/10`) |
| --- | --- | --- |
| `V1_V4_fair4way` | `V3_AndroidStock_Dec4` (`MeanY=87.8`) | `V1_v9_5F_MFNR` (`-0.40 EV`, `+4.2/-1.0`, `0.440`, **8.63**); `V2_v57` (`-0.73 EV`, `+2.2/-0.8`, `0.349`, **8.55**); `V4_v58_wave1` (`+0.30 EV`, **`+7.0/-1.1` cool cast**, `0.382`, **8.45**) |
| `N1_N5_fair5way` | `N3_AndroidStock_Dec4` (`MeanY=99.9`) | `N5_v9_Flash1F` (**8.51**); `N1_v6_cam` (`+6.2/-2.4`, **8.26**); `N2_v9_MFNR5F_a` (`MTF50=0.500`, **8.16**); `N4_v9_MFNR5F_b` (**8.00**) |

---

## 4. Target Objective Regression Gates (Wave 7+ / `v58-wave5+` & MultiCam `0.5x/1x/2x/UDC`)

| Metric | Target vs Same-Scene Android Stock |
| --- | --- |
| `\|dEV_lin_mean\|` & `\|dEV_lin_p50\|` | `<= 0.35 EV` (no under/over-exposure drift) |
| `\|Shadow dCb\|`, `\|Shadow dCr\|` (`Y in [6, 64]`) | `<= 3.0` units (eliminates blue/green shadow cast) |
| `MTF50_center` (1x wide native `3024x4032`) | `>= 0.38 cy/px` (parity >= 80% of Stock `0.500`) |
| `HLClip%` / `ShadowCrush%` | `<= 2.5%` / `<= 1.5%` (unless scene ref exceeds) |
| `DoubleEdge` (monotonic staircase) | `<= 0.10` (zero multi-frame ghosting) |
| Composite `ObjParity/10` | `>= 9.00 / 10.00` |

## 7. Real-Silicon COM6 Zero-False-Positive Calibration & Multi-Wave Evolution (`fleet_dashboard.py`)

When auditing real captured NX789J COM6 boot logs (`--serial-log`) or comparing chronological silicon trials (`--silicon-trend-dirs`), `fleet_dashboard.py` eliminates known cold-boot-only false positives transparently (recorded under `serial_log_calibrations`, disabled via `--strict-serial`) while keeping 100% of real safety and hardware gates fail-closed:

- **`BLE_ADV_DIGIT_NAME_REDACTED`**: Redacts ONLY external over-the-air BLE scan advertisements (`bt: s3 rx LE adv ... nm="<15-19d>"`) inside a temp copy so passerby room beacons do not trigger spurious `PII_LEAK_DETECTED` across unrelated verifiers (real IMEI/IMSI/ICCID anywhere else remains untouched and triggers `P0_CRITICAL`).
- **`EFSGATE_ZERO_SSR_COLD_BOOT_CALIBRATED`**: Calibrates `serial_verify_clean_present: verify_clean_count=0` on clean zero-SSR resident cold boots (requires 4/4 LUN5 RO snapshot + 2 EFS-RAM shadow opens + 0 tamper/denied/iovec/PII).
- **`STORE_NO_DOWNLOAD_TRIGGERED_CALIBRATED`**: Calibrates `serial_plaintext_ipa_rewrite` on idle cold boots when `redwood_store` is armed with 0 downloads triggered and 0 fatal/crashes/leaks.
- **`GPU_METAL_BANNER_UART_INTERLEAVE_CALIBRATED` & `GPU_BENIGN_STOCK_SHADER_WARN_CALIBRATED`**: Handles UART-interleaved `AdrenoMetal ... + m2v ... (` banners and benign stock iOS 26 `SBRendererService`/`Measure` CoreImage/Tessellation shader warnings when `gpu_faults=0` and `prime_inventory_failed=0` (real GPU prime failures such as `compile_failed=18` remain `P0_CRITICAL`).
- **`STORE_LIVE_COM7_NO_DOWNLOAD_TRIGGERED_CALIBRATED`** (disabled via `--strict-live` / `--strict-serial`): Transparently calibrates idle live-COM7 `nx789j.store.verify.v1` when ALL 12 preconditions hold (`gate1_appstored_path_b_armed=True`, `stage_misses=0`, `anisetted_healthy=True`, `zero_pii_ok=True`, 0 fatal/crashes/leaks, only `gate1_plaintext_ipa_rewrite` failed), enabling clean cold-boot runs to reach `14/14 PASS` while keeping any stage miss, unarmed hook, fatal error, or PII leak 100% `FAIL`.
- **Gate 8 Semantic Parity (`trend_json_csv_semantic_parity`) & `--offline-fixture trend-all`**: Both `verify_morning_bundle()` and `verify_fleet_trend_bundle()` enforce 8-check anti-tamper auditing including row-by-row/column-by-column `fleet_trend.json <-> fleet_trend.csv` semantic parity (catching re-signed CSV drift even if `SHA256SUMS.txt` is forged); `--offline-fixture trend-all` exercises multi-wave fleet growth, 5-wave real-silicon evolution, and 6 regression/tamper guards.

```bash
# Zero-FP COM6 serial audit (add --strict-serial / --strict-live for raw uncalibrated output)
python scripts/cam_eval/fleet_dashboard.py --serial-log com6_v58_wave13.log --fail-on-regression

# Standalone 8-check bundle & trend anti-tamper self-tests
python scripts/cam_eval/fleet_dashboard.py --offline-fixture bundle-all
python scripts/cam_eval/fleet_dashboard.py --offline-fixture trend-all

# Chronological 5-wave real-silicon evolution (cold boot, thermal, prime/CL5, COM7 KPI, COM6 audit) + 8-check signed trend bundle
python scripts/cam_eval/fleet_dashboard.py \
  --silicon-trend-dirs t155-full-platform-v58-wave9 t155-full-platform-v58-wave10 t155-full-platform-v58-wave11 t155-full-platform-v58-wave12 t155-full-platform-v58-wave13 \
  --export-trend-bundle out/silicon_trend_bundle --fail-on-regression
python scripts/cam_eval/fleet_dashboard.py --verify-bundle-tree out/silicon_trend_bundle --require-pass
```
