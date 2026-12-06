# v56 Camera Client M3+M4 Multi-Frame Fusion Auto-Wiring & UDC Stage B Offline Evaluation

- **Base Mainline**: `0968a1d` (`opt/t155-full-platform`, `v55-all`)
- **Worktree / Branch**: `H:\nx789j-hakios-cam-m3` (`cam/v56-mf-udc`; historical `cam/m3-mfnr-dehaze` also synced with `1971fea` at `a59d90b`)
- **Scope**: 100% offline engineering, zero device touch, zero `H:\nx789j-hakios-sysopt` modification, zero `git push`.

---

## Part 1: Client M3+M4 Multi-Frame Auto-Wiring (`CAM3AD_OP_RENDER_STILL_MF`, `op=10`)

### 1.1 Critical Real-Hardware Bugs Caught & Fixed in `v55-all` `op=10` Server/Client Path
1. **`park_m4_warm` vs `out_dst` Dangling Pointer `SIGSEGV` Fix (`userland/cam3ad/cam3ad_main.c`, `cam3ad_m3_m4_fusion.c`)**:
   - In `v55-all`, `cam3ad_handle_render_still_mf()` mapped `st->m4_shm` *before* calling `cam3ad_m3_m4_execute_multiframe()` and captured `out_dst = st->m4_shm`. When `plan.need_park_m4_warm` fired (e.g. warm M4 -> 8F Night or `4N+2S` DeghostHDR), `m3_m4_cb_park_warm()` unmapped and `ftruncate(0)`'d `st->m4_shm`, turning `out_dst` into a dangling pointer for post-M3 M4 ISP!
   - **Fix**: `cam3ad_m3_m4_execute_multiframe()` now accepts `out_buf == NULL` when `!skip_m4`; `cam3ad_handle_render_still_mf()` passes `out_dst = NULL` (also saving 20 MiB during M3 peak), `m3_m4_cb_park_warm()` uses `cam3ad_m4_teardown_all(st, NULL, NULL)`, and `m3_m4_cb_render_still()` lazily calls `ensure_m4_shm(st)` *after* M3 frees all RAW16 frames, wires `sp.sensor_id`, `sp.bayer_order`, `sp.p_tintless_stats`, and updates `st->m4_last_activity_us = mono_us()` so the 10s idle teardown reaper tracks M3+M4 shots too.
2. **Zero-Copy & SIGBUS-Free Client Readback (`cam3ad_client_render_still_mf_m4shm()`)**:
   - Added `CAM3AD_CLIENT_HAS_RENDER_STILL_MF_M4SHM` + `cam3ad_client_render_still_mf_m4shm()` in `userland/cam3ad_client.{h,c}` (100% preserving `cam3ad_client_render_still_mf()` ABI).
   - Unmaps any prior `c->m4_shm` mapping *before* sending `op=10` (preventing stale-page `SIGBUS` across `park_m4_warm -> ftruncate(0)`), then remaps `c->m4_shm` on success for zero-copy NV12 crop without a 20 MiB heap bounce buffer in `cameracaptured`.

### 1.2 Smart Automatic Scene Router & Hardware-Readback `4N+2S` HDR Bracket FSM
Implemented as pure-C host-testable functions in `userland/camera_isp_spectra.{h,c}` and wired into `userland/camera_device_stream.inc`:

| Scene Condition (OV50E40 Wide 1x `4096x3072` RGGB, no flash/redeye) | Decision (`sp_m3_decide_still_route`) | Burst Captured | Pipeline & Fallback Chain |
| --- | --- | --- | --- |
| Daylight / well-lit low-contrast (`ISO <= 640`, `ADRC < 1.45`, `clip < 1.5%`) | `SP_M3_STILL_NONE` | `1F` | Fast `~74 ms` warm 1F M4 (zero extra shutter lag) |
| Indoor low-light (`ISO > 640`, `!night`, low contrast) | `SP_M3_STILL_MFNR_M4` | `5N+0S` | `op=10` M3 MFNR -> M4 -> fallback legacy SPG4 -> 1F M4/SPG3 -> GPU -> CPU |
| Night low-contrast (`is_night`, low contrast) | `SP_M3_STILL_MFNR_M4` | `8N+0S` | `op=10` M3 Night MFNR -> M4 -> fallback legacy SPG4 -> 1F M4/SPG3 -> GPU -> CPU |
| High-contrast Backlit / Sky Clip (`ADRC >= 1.45` or `BHIST clip >= 1.5%`) | `SP_M3_STILL_HDR_DGHDR_M4` | `4N+2S` (`-2EV`) | `op=10` M3 DeghostHDR -> M4 -> fallback Phase N4 dual-exp HDR -> 1F M4/SPG3 -> GPU -> CPU |
| High-contrast Night Neon (`is_night` + HDR) | `SP_M3_STILL_HDR_DGHDR_M4` | `4N+2S` (`-2EV`) | `op=10` Night MFNR + 2S DeghostHDR -> M4 -> fallback Phase N4 HDR -> 1F M4/SPG3 |
| Flash / Redeye / Zoom `>1.01x` / UltraWide `sid=3` | `SP_M3_STILL_NONE` | Unchanged (`v55`) | Preserves flash 1F M4, `>1x..2.55x` SPG4 MFNR, and UW 1F M4 |

- **Gain-First `-2EV` Short Exposure (`sp_m3_calc_short_exposure`)**: Lowers analog gain toward `1x` before reducing exposure lines (cleaner short bracket with lower read/analog noise; blocks HDR bracket automatically if achievable ratio `< 1.8x`).
- **Hardware-Readback Bracket FSM (`sp_m3_hdr_bracket_*`)**: Triggers `-2EV` exposure command after normal frame #2 to overlap OV50E40's 2-frame sensor latency (0 wasted frames in nominal `4N+2S`), skips mid-EV transition frames (`0.55..0.70`), bounds wait to `8` frames (auto-downgrading to `4N+0S` MFNR if sensor doesn't echo short exposure), and ALWAYS restores base exposure on completion, geometry change, mode switch, or stream stop.
- **Zero-Reboot Instant Kill Switches & Independent Breaker**:
  - Master kill switch: `REDWOOD_CAM_M3_MF=0` or `touch /private/var/tmp/redwood_m3_mf_off` (or `'0'` in `/private/var/tmp/redwood_m3_mf`) -> instant revert to `v55-all`.
  - HDR sub-switch: `REDWOOD_CAM_M3_HDR=0` or `touch /private/var/tmp/redwood_m3_hdr_off`.
  - Force A/B toggle: `REDWOOD_CAM_M3_MF_FORCE=auto|off|mfnr|hdr` (or `/private/var/tmp/redwood_m3_mf_force`).
  - Engine selector: `REDWOOD_CAM_M3_MF_ENGINE=ocl|stock` (default `ocl`: deterministic 32-kernel Stock OpenCL C engine, 0 GPU-delegate risk & saves ~20 MiB RSS).
  - Independent M3+M4 circuit breaker (`REDWOOD_M3_MF_DEFAULT_FAIL_THRESH=2`, reset on `isp_spectra_shutdown()`).

---

## Part 2: Stage B UDC Offline Real-Weights Evaluation (`libtflite_model_denoised_528_528.so` + `mfnr_network_denoise_config_underdisplay.xml`)

### 2.1 Binary-Verified Exact Stock Math (Disassembled from `libmfnr_network.so`)
- **Model Graph (`libtflite_model_denoised_528_528.so` @ `0x898` & `_608_608.so` @ `0x898`)**:
  - Standard TFLite FP32 FlatBuffer, `4.13 MB` weights, **113 ops** using only **4 standard operators** (`45 CONV_2D`, `43 DEPTHWISE_CONV_2D`, `21 ADD`, `4 TRANSPOSE_CONV` `2x2 s=2`), input/output `[1, 528, 528, 4]` (or `[1, 608, 608, 4]`).
  - Exact compute: `528x528` = `4.976 GMAC` (`9.953 GFLOPs`) per tile, `68.06 MiB` peak activation arena; `608x608` = `6.599 GMAC` (`13.197 GFLOPs`) per tile, `90.25 MiB` peak activation arena.
  - Because front OV16A1Q runs at `2304x1728` (`1152x864` Bayer quads), `528x528` needs **`3x2 = 6` tiles (`59.72 GFLOPs`)** for full uncropped coverage, whereas `608x608` covers `1216x1216` quads in **`2x2 = 4` tiles (`52.79 GFLOPs`, 11.6% fewer FLOPs!)**.
- **Exact Stock Freeman-Tukey VST Formula (`network_preprocess_tile_cpu_func` @ `0x91ce78..0x91cf68`, `0x91d0bc: mov w6,#0x43800000 [256.0f]`, `0x91d550..0x91d594`)**:
  - `x_dn = max(0, (raw - BL_in) * (WL_net - BL_net) / (WL_in - BL_in))`
  - `u = x_dn / (k_cam * r) + sig2_cam / (k_cam * r)^2` (with OV16A1Q XML `camera_id=1`: `k1=6.1559e-4, k2=6.3297e-3, s1=2.3487e-7, s2=2.0022e-3, s3=0.11683, BL=64, WL=1023, min_net_ratio=0.90`)
  - `z = (sqrt(u) + sqrt(u + 1)) * (256.0 / 959.0)`
  - Residual inference: `z_hat = z + UNet_FP32(z)` (confirmed `+20.06 dB` SNR gain on trained ISO 2000 noise!)
  - Exact inverse: `z_u = z_hat * (959.0 / 256.0)`, `u_hat = 0.25 * (z_u - 1/z_u)^2`, `x_hat = max(0, (u_hat - q) * k_cam * r)`.

### 2.2 Quantitative A/B Measurements (`xiaoxin`, 100% Genuine Weights, `scripts/kernel/bench_udc_stageb_host.py`)

| Test Case (OV16A1Q XML `camera_id=1`, `min_net_ratio=0.90`) | Stage A Only (`v55-all`) | Stage B (`denoised_528_528`) + Stage A | Delta (Stage B+A vs A-only) |
| --- | --- | --- | --- |
| **Pure RAW ISO 200** (Noisy vs Stage B) | `PSNR 45.60 dB / SSIM 0.9908 / sh_std 1.14` | `PSNR 52.16 dB / SSIM 0.9993 / sh_std 0.13` | **`+6.56 dB PSNR`, `+0.0085 SSIM`, `+18.97 dB SNR`, `edge=1.021`** |
| **Pure RAW ISO 800** (Noisy vs Stage B) | `PSNR 39.74 dB / SSIM 0.9658 / sh_std 2.22` | `PSNR 48.57 dB / SSIM 0.9987 / sh_std 0.26` | **`+8.82 dB PSNR`, `+0.0329 SSIM`, `+18.67 dB SNR`, `edge=1.037`** |
| **Pure RAW ISO 1550** (Noisy vs Stage B) | `PSNR 36.88 dB / SSIM 0.9359 / sh_std 3.10` | `PSNR 46.31 dB / SSIM 0.9978 / sh_std 0.36` | **`+9.44 dB PSNR`, `+0.0619 SSIM`, `+18.80 dB SNR`, `edge=1.047`** |
| **UDC Glare + ISO 200** (`B+A` vs `A-only`) | `SSIM 0.9044 / sh_std 1.58` | `SSIM 0.9169 / sh_std 0.18` | `+0.0125 SSIM`, `+19.06 dB SNR` (modest visual gain) |
| **UDC Glare + ISO 800** (`B+A` vs `A-only`) | `SSIM 0.8626 / sh_std 3.09` | `SSIM 0.9159 / sh_std 0.35` | **`+0.0533 SSIM`, `+18.92 dB SNR`** (major indoor gain) |
| **UDC Glare + ISO 1550** (`B+A` vs `A-only`) | `SSIM 0.8169 / sh_std 4.28` | `SSIM 0.9144 / sh_std 0.49` | **`+0.0975 SSIM`, `+18.84 dB SNR`** (eliminates dehaze-amplified grain!) |
| **Real Low-Light RAW10 (`r0_mfnr_f0`, 1056x1056)** | `Laplacian noise 10.24 DN` | `Laplacian noise 3.27 DN (mean drift -0.31 DN)` | **`+9.92 dB` single-frame real-sensor SNR gain** |

- **Note on Stage B + RAW CLAHE (`P3`)**: Adding RAW CLAHE (`0.5f`) on top of Stage B + Stage A slightly degraded SSIM (`-0.003..-0.008`) because Stage A `libdehaze_nvx.so` already restores local contrast; double-CLAHE is unnecessary.

### 2.3 Latency, Peak RSS, Bionic Closure & Honest `v56` GO / NO-GO Recommendation
- **Measured `xiaoxin` 8-thread AVX2 naive C (`bench_udc_stageb_host.py`)**: `528x528` = `449 ms/tile` (`6 tiles = 2.69 s`, `peak_act = 68.06 MiB`); `608x608` = `621 ms/tile` (`4 tiles = 2.48 s`, `peak_act = 90.25 MiB`); Process `VmHWM = 141.54 MiB`.
- **Calibrated SM8750 Oryon 8-Core XNNPACK CPU (`libtensorflowlite_c.so`, `2.70 MiB`, 122 UNDEFs — only 26 standard `<ctype.h>`/`<wctype.h>`/`strtoll`/`ldexpf` shims beyond already-closed `libtensorflowlite_jni.so`)**:
  - `608x608` (`2x2` full `2304x1728`, `52.79 GFLOPs`): **`~1.0 – 1.5 s`** CPU latency, **`~128 MiB`** incremental RSS -> total `cam3ad` RSS **`~195–220 MiB`** (`<< 384 MiB ActiveSoft`, 100% Jetsam-safe since front UDC does not hold rear M4 Dual-ICP!).
  - `528x528` (`3x2` full `2304x1728`, `59.72 GFLOPs`): **`~1.1 – 1.7 s`** CPU latency, **`~105 MiB`** incremental RSS -> total `cam3ad` RSS **`~170–195 MiB`**.
  - Future Adreno 830 Metal Compute FP16 port (`v57+`): **`~20–40 ms`**.
- **Verdict for `v56`**:
  1. **SHIP Part 1 (Client M3+M4 Auto-Wiring + `park_m4_warm` fix + `4N+2S` HDR bracket) in `v56` NOW.**
  2. **DEFER Stage B UDC from default-on daytime `v56` (`ISO <= 400` gain is only `+0.0125 SSIM` for `+1.1-1.5 s` latency); schedule Stage B UDC as `v56-b` / `v57` ISO-gated (`ISO >= 600` low-light front stills only, using `608x608` `2x2` + exact Freeman-Tukey `256/959` via `libtensorflowlite_c.so` XNNPACK CPU or Metal FP16) AFTER live `v55-all` Stage A `libdehaze_nvx.so` front-camera inspection.**
