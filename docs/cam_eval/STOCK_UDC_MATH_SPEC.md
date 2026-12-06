# NX789J Stock UDC (OV16A1Q) Zero-HTP Mathematical & Porting Specification

- **Target Hardware**: RedMagic 10 Pro (NX789J / SM8750), Front Under-Display Camera `OV16A1Q` (`camera_id=1`, `sid=2`, Bayer `GBRG`, 10-bit `BL=64`, `WL=1023`)
- **Audit Scope**: Strictly read-only ARM64 ELF disassembly & embedded asset extraction from Slot B Android 15 EEA vendor libraries (`librmMug-lib.so`, `libdehaze_nvx.so`, `libin_display.so`, `libmfnr_network.so`, `libyuv_udc.so`, `libUDCInterface.so`, `libcamxudceffectenhance.so`, `libcamxrealtimedefog.so`, `libcamxdefog.so`, `defg_data.txt`, `mfnr_network_denoise_config_underdisplay.xml`).
- **Purpose**: Provide exact closed-form equations, constants, and clean C/NEON/Metal porting blueprints for **every zero-Hexagon-HTP UDC stage**, enabling `@cam-multicam-arch` and `@cam-native-arch` to port anti-glare, de-veiling, contrast restoration, color saturation recovery, and optional TFLite RAW denoising cleanly to iOS 26 without `libQnnHtp.so` or `libOpenCL.so`.

---

## 1. Stock UDC Dual-Domain Architecture & HTP Dependency Boundary

| Stage | Stock Library | Domain / Format | Runtime Backend | Portable to iOS 26 (Zero HTP)? |
| --- | --- | --- | --- | --- |
| **Still Stage 1A (RAW MFNR+NN)** | `libin_display.so` -> `libmfnr_network.so` | 16-bit Linear Bayer `GBRG` (`[0..1023]`) | Standard TFLite FP32 (`libtflite_model_denoised_528_528.so`, offset `0x898`) + Halide CPU | **YES** (extract raw `.tflite` FlatBuffer -> native iOS TFLite XNNPACK/Metal or CoreML; do NOT load Android `libmfnr_network.so` directly due to mandatory `TfLiteGpuDelegateV2Create` + `createClContext`) |
| **Still Stage 1B (RAW CLAHE)** | `libin_display.so` (`global_contrast_raw_cpu_func`) | Linear Bayer RAW -> float gain map | Pure Halide AOT ARM64 CPU | **YES** (closed-form spec in §4) |
| **Still Stage 2A (YUV AI De-diffraction)** | `libyuv_udc.so` (`1.0.3-Release`) | NV12 (`4096x3072` tiled `1024x832`, overlap `128`) | **HARD HTP V79**: `dlopen("libQnnHtp.so")` + 111 MB `udc_512_512_12Binary.bin` + OpenCL `sr_tile_merge` | **NO** for HTP binary; **YES** for pre/post BT.601 packing & `sr_tile_merge` (§5) |
| **Still Stage 2B (YUV Dehaze + Chroma)** | `libdehaze_nvx.so` (`dehaze_nvx_cpu_func`) | Tight-packed NV12 / NV21 (symmetric UV!) | **Pure Halide AOT ARM64 CPU** (0 HTP, 0 OpenCL; embedded tiny MobileNet + 16x16 tile LUT) | **YES — LIVE READY** (already callable via `cam3ad` `op=9`; full math spec in §3) |
| **Preview AI De-diffraction** | `libUDCInterface.so` (`1.1-RelWithDebInfo`) | NV12 preview (`kbnet_small_*Binary.bin`, 5 sizes) | **HARD HTP V79**: `dlopen("libQnnHtp.so")` + OpenCL pre/post + `thermal_zone11` | **NO** for HTP binary; **YES** for extracted OpenCL pre/post formulas (§5) |
| **Preview / Fast Anti-Veil Defog** | `librmMug-lib.so` (`defgProcessFrame`) + `defg_data.txt` | NV12 Y-plane in-place | **Pure CPU** (`LUT` + `3x3 CLAHE`, 0 HTP, 0 OpenCL, 0 NN, `< 1 ms`) | **YES — TRIVIAL PORT** (< 80 LOC pure C/NEON; exact closed-form spec in §2) |

> **Clarification on `libtflite_model_depurple_544_544.so` (353 KB)**: Verified **0 references** across all 7 UDC/MFNR libraries (`libyuv_udc.so`, `libin_display.so`, `libUDCInterface.so`, `libmfnr_network.so`, `libcamxudceffectenhance.so`, `libcamxrealtimedefog.so`, `libaicudnativeprocessclient.so`). It is a standalone 88-op standard TFLite FP32 U-Net (`[1, 272, 272, 12] -> [1, 272, 272, 12]`), likely invoked by `libai_tflite.so` / `libNubiaImageAlgorithmVD.so` for chromatic-aberration purple-fringe removal, NOT the Stock UDC primary pipeline.

---

## 2. Stage Spec A: `librmMug-lib.so` — Zero-NN Real-Time Anti-Veil & Contrast Defog (`< 1 ms` CPU)

Verified from full ARM64 disassembly of `librmMug-lib.so` (`loadParms` @ `0x1b850`, `calcHist` @ `0x1c334`, `removeMug` @ `0x1c4c0`, `inferMug` @ `0x1cd30`, `defgProcessFrame` @ `0x1d06c`) and `/vendor/etc/camera/defg_data.txt`.

### 2.1 Why It Matters for UDC Preview & Fast Still
OLED pixel-grid diffraction over `OV16A1Q` adds a diffuse low-frequency **milky veil** (elevating black floor by `3%–8%` and compressing midtone micro-contrast). Before resorting to heavy neural inference, Stock Android strips this veil on the luma (`Y`) plane in `< 1 ms` using Lux-scheduled veil subtraction + `3x3` tile CLAHE.

### 2.2 Parameter Table (`defg_data.txt` -> `mugParm`, 11 floats per Lux knot)
Each camera block contains 4 Lux knots (`outdoor`, `indoor`, `dimIdx`, `darkIdx`), linearly interpolated by current AEC `luxIndex` (`inIdx`) with clamping outside `[outdoor, darkIdx]`:

| Offset in `mugParm` | Column in `defg_data.txt` | Meaning | Front UDC (`camera_id=1`, Block 1) Knots (`Lux = 100 / 280 / 350 / 410`) |
| --- | --- | --- | --- |
| `lux` | col 0 | AEC Lux Index knot | `100` / `280` / `350` / `410` |
| `+0x00` | col 1 | `gamma` (used when `clip_mode == 0`) | `1.13` / `1.13` / `1.13` / `1.00` |
| `+0x04` | col 2 | reserved/legacy NN scale | `1.9` / `1.9` / `1.9` / `1.9` |
| `+0x08` | col 3 | reserved/legacy NN weight | `0.55` / `0.55` / `0.55` / `0.55` |
| `+0x0c` | col 4 | **`clahe_clip_limit`** (clamped `>= 0.25` in bright, decays in dark!) | **`0.81` / `0.81` / `0.50` / `0.20`** |
| `+0x10` | col 5 | reserved threshold (`125.0` / `180.0`) | `125.0` / `125.0` / `125.0` / `125.0` |
| `+0x14` | col 6 | **`low_pct`** (black veil clip fraction) | **`0.04` / `0.05` / `0.03` / `0.01`** |
| `+0x18` | col 7 | **`high_pct`** (white point fraction) | **`0.98` / `0.99` / `0.98` / `0.99`** |
| `+0x1c` | col 8 | **`clip_mode`** (`0`=Gamma, `1`=Fixed Veil Stretch, `2`=Adaptive CDF Stretch) | **`1` / `1` / `1` / `1`** |
| `+0x20` | col 9 | reserved (`0.0`) | `0.0` |
| `+0x24` | col 10 | `bypass_infer` (`0.0`=run, `1.0`=log bypass; still runs `removeMug`) | `0.0` (active) |
| `+0x28` | col 11 | `bypass_all` (`!= 0.0` -> early return, no-op) | `0.0` (active; cam 0 has `1.0` = disabled!) |

> **Stock Block 3 (`Lux = 10 / 290 / 350 / 420`)** provides an alternate softer curve: `gamma = 1.10/1.10/1.10/1.0`, `clahe_clip = 0.61/0.65/0.51/0.30`, `low_pct = 0.02/0.02/0.01/0.02`, `high_pct = 0.99/0.98/0.98/0.99`, `clip_mode = 1`.

### 2.3 Exact Closed-Form Algorithm (`removeMug`, `0x1c4c0..0x1c8a8`)
Operates **in-place on the 8-bit `Y` plane (`uint8_t[H][W]`)**; leaves `UV` untouched (note: UV saturation compensation can optionally follow via §3.4):

1. **Build 256-entry Luma LUT (`uint8_t lut[256]`)**:
   - **`clip_mode == 0` (Power Gamma, `0x1c53c..0x1c588`)**:
     $$\text{lut}[i] = \text{clamp}_{[0,255]}\!\left(\text{rint}\!\left(\left(\frac{i}{255.0}\right)^{\gamma} \cdot 255.0\right)\right)$$
   - **`clip_mode == 1` (Fixed Black-Veil Subtraction + Linear Stretch — Active on NX789J Front UDC!, `0x1c590..0x1c5e8`)**:
     $$\text{lut}[i] = \text{clamp}_{[0,255]}\!\left(\text{rint}\!\left(\frac{i - 255.0 \cdot p_{\text{lo}}}{p_{\text{hi}} - p_{\text{lo}}}\right)\right)$$
     *(Exact ARM64 algebraic form: `offset = (low_pct / (low_pct - high_pct)) * 255.0`; `val = i / (high_pct - low_pct) + offset`.)*
   - **`clip_mode == 2` (Histogram-CDF Adaptive Veil Stretch, `0x1c5f4..0x1c750`)**:
     - Compute normalized 256-bin CDF $C[k] = \frac{1}{W H} \sum_{j=0}^{k} H[j]$.
     - Find smallest $i_{\text{lo}}$ with $C[i_{\text{lo}}] > \text{low\_pct}$, then clamp $p_{\text{lo}} = \text{clamp}(i_{\text{lo}} / 255.0,\; 0.02,\; 0.12)$ (or `0.0` if none).
     - Find smallest $i_{\text{hi}}$ with $C[i_{\text{hi}}] > \text{high\_pct}$; set $x = i_{\text{hi}} / 255.0$; if $x > 0.93$, clamp $p_{\text{hi}} = 0.98$, else $p_{\text{hi}} = x$ (or `1.0` if none).
     - Apply the identical linear stretch formula with $(p_{\text{lo}}, p_{\text{hi}})$.
2. **Apply LUT to Y plane**: `Y[p] = lut[Y[p]]` (`cv::LUT`).
3. **Apply `3x3` Tile CLAHE on Y plane (`0x1c810..0x1c854`)**:
   - `tileGridSize = (3, 3)` (`movi v1.2s, #0x3`), `clipLimit = (double)clahe_clip_limit` (notice low values `0.20..0.81` give gentle local contrast recovery without haloing or shadow-noise explosion; in OpenCV CLAHE `clipLimit < 1.0` behaves gently because `clipLimit = max(1, (int)(clipLimit * tilePixels / 256))`, which smoothly scales to mild contrast gain at `3x3` large tiles!).

### 2.4 iOS Porting Recommendation (Preview & Low-Latency Path)
- Implement in ~60 lines of pure C/NEON or Metal Compute Shader inside `camera_isp.c` / `camera_udc_defog.c` for `sid == 2` (Front UDC preview & video).
- Key physical insight from `defg_data.txt`: **Scale down `low_pct` (`0.05 -> 0.01`) and `clahe_clip_limit` (`0.81 -> 0.20`) smoothly as Lux increases (`280 -> 410`)** so dark rooms do not crush shadows or amplify high-ISO luma noise!

---

## 3. Stage Spec B: `libdehaze_nvx.so` — Multi-Tile Adaptive Dehaze & Symmetric Chroma Recovery

Verified from Halide metadata (`0x1ab760`), wrapper (`dehaze_for_nvx_plane_with_roi` @ `0x1082a4`), orchestrator (`0x109d78..0x122500`), and NEON output closures (`0x131d00..0x13277c`).

### 3.1 Exact C ABI & Stock Invocation (`libcamxudceffectenhance.so`)
```c
int dehaze_for_nvx_plane_with_roi(
    uint8_t *y_in, uint8_t *vu_in, int width, int height,
    const int32_t roi[4],               // [x0, y0, x1, y1] face ROI (all 0 if none)
    uint8_t *y_out, uint8_t *vu_out,    // supports in-place (y_out == y_in, vu_out == vu_in)
    float sat_max_strength,             // Stock Full: 1.00f | Stock Fast: 1.00f
    float roi_reserve_strength,         // Stock Full: 0.85f | Stock Fast: 1.00f
    float manual_add_strength           // Stock Full: 0.00f | Stock Fast: 0.00f
);
```
- **Tight-Stride Constraint**: No stride argument; internal `memcpy` copies exactly `W * H` (Y) and `W * H / 2` (UV). Callers with padded `IOSurface` (`bytesPerRow > W`) MUST pack/unpack rows.
- **NV12 / NV21 Agnostic**: Zero UV swap needed (proven below in §3.4).

### 3.2 Stage 1 — Automatic Haze-Level Estimation (Embedded Tiny MobileNet)
- Inside `dehaze_nvx_cpu_func`, a compact 11-layer depthwise-separable CNN (`conv_0` + `conv_dw1..9` + `conv_10`, weights baked directly into `.data` at `0x1b6f10+`) runs purely on ARM64 NEON over downsampled `y_input / 255.0f` (`128`-channel bottleneck) to predict:
  - `dehaze_strength` (automatic scene haze intensity),
  - `bright_factor_update` (exposure-preservation target),
  - `roi_dehaze_strength` (attenuated inside face `roi[4]` by `roi_reserve_strength` to prevent harsh skin contrast / over-darkened eyes).
- In a clean-room Metal/C re-implementation (if not calling `libdehaze_nvx.so` via `cam3ad` `op=9`), `dehaze_strength` can be estimated analytically from the dark-channel / `p2..p5` black-veil floor:
  $$s_{\text{haze}} = \text{clamp}\!\left(\frac{p_5(Y) - 8.0}{42.0},\; 0.0,\; 1.0\right) \cdot (1 - \alpha_{\text{dark}}(\text{Lux})) + s_{\text{manual}}$$

### 3.3 Stage 2 — `16x16` Tile-Histogram Adaptive Dehaze + 4-Pass Brightness Compensation
Verified from Halide stage names (`.rodata` `dehaze_nvx_cpu_func`) and `halide_do_par_for` loop bounds (`w3=0x10`, `w2=-2/w3=20`, `w2=-7/w3=30`):
1. **16×16 Tile Histograms (`histograph_tile`, `brightness_origin_tile`)**:
   - Partition `Y` into `16 × 16` spatial tiles; accumulate 256-bin histogram and mean brightness $\bar{Y}_{\text{orig}}(t_x, t_y)$ per tile.
2. **Clipped Haze-Removal CDF (`dehaze_try_acc_his_tile` -> `dehaze_histograph_tile` -> `dehaze_acc_his_tile`)**:
   - Redistribute histogram excess above adaptive clip threshold scaled by `dehaze_strength`; compute per-tile highlight/haze gain `gain_tile` from `dehaze_max_tile` and neighbor-averaged `acc_high_his_tile_neighbor`.
   - Smooth `gain_tile` across tiles with a **`5×5` separable blur** (`gain_tile_blur_x` -> `gain_tile_blur`, padded range `[-2, 17]`, extent `20`).
3. **15×15 Separable Tile-LUT Smoothing + 4-Pass Brightness-Preserving Compensation**:
   - Smooth per-tile 256-entry LUT spatially with a **`15×15` separable kernel** (`tile_lut_smoothx` -> `tile_lut_smooth`, padded range `[-7, 22]`, extent `30`) to eliminate any block seams or halo artifacts around bright backlit sources.
   - Run **4 iterative compensation passes** (`compensate_cure` -> `mid_compensate` -> `compensate_cure_smoothx/y`, each using the same `[-7, 22]` smoothing): adjusts midtone gamma curvature so post-dehaze tile brightness $\bar{Y}_{\text{dehaze}}(t_x, t_y)$ preserves $\bar{Y}_{\text{orig}}(t_x, t_y)$ (prevents dehaze from globally darkening faces or shadows!).
4. **Bilinear 4-Tile LUT Pixel Synthesis (`0x131d00..0x132504`)**:
   - Each pixel `(x, y)` bilinearly interpolates `y_out` from the 4 surrounding tile LUTs using normalized tile coordinates `(u, v) in [0, 1]`, clamps to `[0, 255]`, and rounds to `uint8_t`.

### 3.4 Stage 3 — Format-Agnostic Symmetric Chroma Saturation Restoration (`0x1325b0..0x13277c`)
Because subtracting a milky OLED veil increases luma contrast without increasing chroma amplitude, uncompensated dehaze looks desaturated/washed-out. `libdehaze_nvx.so` restores chroma **without any YUV<->RGB round-trip**:
$$C' = \text{clamp}\!\left(\text{round}\!\left((C - 128.0) \cdot g_{\text{sat}}\right),\; -128,\; +127\right) + 128, \qquad C \in \{U, V\}$$
where $g_{\text{sat}} \in [1.0,\; 1.0 + \text{sat\_max\_strength} \cdot k(s_{\text{haze}})]$ is a scalar saturation gain derived from the frame's effective luma contrast stretch (identically applied to both interleaved bytes of `vu_input`, making it 100% identical for NV12 and NV21).

---

## 4. Stage Spec C: `libin_display.so` — RAW-Domain Global Contrast & Stage B TFLite Denoise

Verified from `libin_display.so` (`global_contrast_raw_cpu_func_metadata` @ `0x73148`, `mfnr_network_denoising_hdr_udc_in_raw` @ `0x59f54`) and `mfnr_network_denoise_config_underdisplay.xml`.

### 4.1 `global_contrast_raw_cpu_func` (10-Arg Halide CPU RAW CLAHE)
- **Inputs**: `input[H][W]` (`uint16_t` linear Bayer `GBRG`), `cfa` (`int32`), `wb[4]` (`float32`), `bp_wp_input[2]` (`float32`, OV16A1Q `[64, 1023]`), `lens_shading_map_input` (`float32` 3D), `tone_factor` (`float32` 1D), `roi[4]` (`int32`), `clahe_strength` (`0.5f`), `roi_strength` (`0.0f`).
- **Output**: `output[H][W]` (`float32` tone-mapped / contrast-adjusted linear gain map).
- **Verified Math Constants (`0x5aef0..0x73120`)**:
  - Linearizes `(raw - BL) / (WL - BL)`, applies channel `wb` & `lens_shading_map`, converts to perceptual domain with **`gamma = 2.2`** (`0x400ccccd`) / `log2` (`1.442695`, `0.6931472`),
  - Computes 2-stage smoothed tile CDF LUTs (`tileLut0 -> tileLutSmooth0 -> tileLut -> tileLutSmooth`) blended by `clahe_strength` (`0.5f`) and face-protected via `roi_strength` (`0.0f`), with `min_clip = 0.001f`, `max_clip = 0.99f`.
- **iOS Porting Note**: For `sid == 2` still photos that run on GPU/CPU ISP (non-M4), applying this perceptual-domain (`gamma=2.2`) tile CLAHE in linear RGB/Bayer before sRGB OETF recovers far more midtone clarity than post-gamma 8-bit stretching, with zero quantization banding.

### 4.2 Stage B TFLite RAW Denoiser (`libtflite_model_denoised_{528_528,608_608}.so`) — OV16A1Q Calibration & Verified Bayer Channel Order
- **Zero-HTP Extraction**: Strip the ELF wrapper starting at `fb_start = 0x898` (`TFL3` magic) to obtain a standard 265-tensor, 113-op **TFLite FLOAT32** FlatBuffer using only 4 ops (`45 CONV_2D`, `43 DEPTHWISE_CONV_2D`, `21 ADD`, `4 TRANSPOSE_CONV`, `4,131,744 B` weights; `INPUT 'args_0' [1, 528|608, 528|608, 4]` -> `OUTPUT 'Identity' [1, 528|608, 528|608, 4]`, residual output `z_hat = z_in + net(z_in)` under Freeman-Tukey `256.0/959.0` VST).
- **Exact OV16A1Q (`camera_id=1`) Noise Normalization Calibration (`mfnr_network_denoise_config_underdisplay.xml`)**:
  - `black_level = 64`, `white_level = 1023`, `max_analog_iso = 1550`, `tile_grid = 2x2`, `min_net_ratio = 0.9f`, `target_brightness = 1.0f`
  - **Camera Noise Model**: $k_1 = 6.155880 \times 10^{-4}$, $k_2 = 6.329710 \times 10^{-3}$, $s_1 = 2.348675 \times 10^{-7}$, $s_2 = 2.002198 \times 10^{-3}$, $s_3 = 0.1168303$
  - **Network Reference Noise Model**: $k_{1,\text{net}} = 4.897055 \times 10^{-4}$, $k_{2,\text{net}} = 1.507620 \times 10^{-2}$, $s_{1,\text{net}} = 7.910723 \times 10^{-7}$, $s_{2,\text{net}} = 2.898401 \times 10^{-3}$, $s_{3,\text{net}} = -1.223214$, `iso_a = 2000`.
- **CRITICAL — Mandatory Canonical `RGGB` Channel Reordering (`GBRG -> [2, 3, 0, 1] -> RGGB`)**:
  - **Triple-verified** via: (1) `libmfnr_network.so::network_preprocess_tile_cpu_func` Halide output buffer literally named `rggb_tile` (`0x19cea0`, `0x19ffc0`) alongside `cfa` (`0x19d020`); (2) `conv_last [4,3,3,16]` weight symmetry (`out[1]` & `out[2]` form the sole correlated Green pair at `cos=+0.375`, and `conv0` peak energy sits on `ch[1]/ch[2]`); and (3) genuine-weight FP32 inference across ALL 4 Bayer permutations at OV16A1Q `ISO=1550`:
    - **Color-rich synthetic OV16A1Q GBRG (`1056x1056`, Noisy `34.56 dB`)**:
      - `RGGB_reordered (R, Gr, Gb, B)` (`perm = [2, 3, 0, 1]`): **`41.00 dB (+6.44 dB)`**, `red_RG_err = 0.0083`
      - `BGGR_reordered (B, Gb, Gr, R)`: `40.73 dB (+6.17 dB)`, `red_RG_err = 0.0126`
      - `GBRG_native (Gb, B, R, Gr)` (**NO reorder — BUG!**): **`23.98 dB (-10.57 dB, -17.02 dB vs RGGB!)`**, `red_RG_err = 0.2410` (29x color collapse because the network averages `ch[1]=B` and `ch[2]=R` as if they were `Gr`/`Gb`!)
    - **Real NX789J OV16A1Q UDC capture (`t133_still_front90_IMG_0065.HEIC` re-mosaicked to `GBRG`, `ISO=1550`)**:
      - `denoised_528_528` (Noisy `38.62 dB`): `RGGB` **`47.08 dB (+8.46 dB)`**, `sRGB 44.68 dB`, `dCb/dCr = +0.08/+0.09` vs `GBRG_native` **`35.78 dB (-2.84 dB, -11.30 dB vs RGGB!)`**, `sRGB 31.76 dB`, `dCb=+4.34 / dCr=-3.56`.
      - `denoised_608_608` (Noisy `38.57 dB`): `RGGB` **`47.03 dB (+8.45 dB)`**, `sRGB 44.70 dB`, `dCb/dCr = +0.08/+0.09` vs `GBRG_native` **`35.65 dB (-2.93 dB, -11.38 dB vs RGGB!)`**, `sRGB 31.61 dB`, `dCb=+4.11 / dCr=-3.34`.
  - **Implementation Contract for `cam-multicam-arch`**: Before invoking `denoised_{528,608}`, map OV16A1Q `GBRG` quad `(0,0)=Gb, (0,1)=B, (1,0)=R, (1,1)=Gr` to **`ch[0]=R, ch[1]=Gr, ch[2]=Gb, ch[3]=B`**, then scatter back to `GBRG` after inverse Freeman-Tukey!

### 4.3 Offline Verification of `libtflite_model_depurple_544_544.so` (`[1, 272, 272, 12]`)
- **Graph Architecture (`fb_start = 0x898`)**: Ultra-lightweight 88-op, 5-opcode FP32 CNN (`29 CONV_2D`, `27 DEPTHWISE_CONV_2D`, `15 ADD`, `13 PAD`, `4 TRANSPOSE_CONV`, only **`321,116 B`** weights; `~0.18 GMAC`, `~150 ms` unoptimized NumPy -> `<15 ms` on SM8750 XNNPACK/Metal). Zero Android stock callers exist across vendor libs, so exact tensor contract was recovered via weight symmetry + genuine-weight inference:
- **Verified Tensor Contract (100% Confirmed)**:
  - **Layout**: **Channel-grouped `R4|G4|B4` row-major `(tl, tr, bl, br)`** — identical to §5.1 (`ch[0..3]=R`, `ch[4..7]=G`, `ch[8..11]=B`). Verified by `conv_last [12,3,3,8]` plane clusters (`{0..3}`, `{4..7}`, `{8..11}` at `cos=0.43..0.63`), `conv0 [16,3,3,12]` spatial-phase triplets (`(0,4,8)`, `(1,5,9)`, `(2,6,10)`, `(3,7,11)` at `cos=0.96..0.98`), `+4.75 dB` edge PSNR win over column-major `(tl,bl,tr,br)` (`37.02` vs `32.27 dB`), and `3.4x` lower pure-Red distortion than `B4|G4|R4` (`R_MAE 0.0143` vs `0.0491`).
  - **Normalization & Output Mode**: **`[0.0, 1.0]` FP32 sRGB, DIRECT output `y = clamp(net(x), 0, 1)`** (NOT residual `x + net(x)`, which drops PSNR to `14.84 dB`, and NOT `[0, 255]`, which drops PSNR to `25.51 dB`). Interleaved `tf.nn.space_to_depth` (`RGB_S2D`) fails catastrophically (`cleanPSNR 15.55 dB`, `-15.86 dB` vs `R4|G4|B4`).
- **Measured Objective IQ Delta (`R4|G4|B4` `[0,1]` DIRECT)**:
  - **Synthetic Backlit Purple-Fringe Probe**: Reduces fringe `purple_excess = 0.5*(R+B)-G` by **`-73.6%` to `-75.4%`** (`+0.2402 -> +0.0635`, **`+2.96 dB` PSNR gain** `29.62 -> 32.58 dB`; skin `MAE = 0.0066`).
  - **Real NX789J UDC Clean Stills (`t133_IMG_0065` & `IMG_0071`, `3088x3088`)**: Near-identity pass-through (**`50.80 / 50.81 dB` vs input**, `MeanY +0.4`, `shCb/Cr ±0.1`, zero color shift; vs `RGB_S2D` `31.79 dB`).
  - **Real NX789J UDC Highlight-Magenta Viewfinder (`t139v4_front`, `16,828` highlight-purple px)**: Reduces highlight `purple_excess` by **`-21.1%`** (`+0.0777 -> +0.0613`) and noise (`1.75 -> 1.52`), but softens fine high-contrast edge `MTF50` (`0.500 -> 0.401`) if applied unmasked full-frame.
- **Deployment Guidance**: If enabled for backlit UDC stills, feed `R4|G4|B4` `[0,1]` direct and alpha-blend `depurple` output **only on high-contrast highlight-fringe pixels** (`Y > 140` & `0.5*(R+B)-G > 0.03`) to capture the `-21%..-75%` de-fringing while keeping `100%` native MTF50 on sharp non-fringe edges.

---

## 5. Stage Spec D: Extracted Pre/Post-Processing Kernels from `libUDCInterface.so` & `libyuv_udc.so`

Plain-text OpenCL kernel sources were recovered directly via zlib decompression of `________assets_ns_raw_bin` (confirmed bit-exact against `libyuv_udc.so` Halide ARM64 NEON constants):

### 5.1 BT.601 Full-Range NV12 <-> 12-Channel 2×2 RGB Packing (`[0.0, 1.0]`)
For each 2×2 pixel block `(2*ix, 2*iy)` with shared NV12 chroma `(U, V) = (uv[0], uv[1])`:
```c
float4 y4 = { y00, y01, y10, y11 };
float4 r4 = clamp((y4 + 1.4075f * (V - 128.0f)) * (1.0f / 255.0f), 0.0f, 1.0f);
float4 g4 = clamp((y4 - 0.3455f * (U - 128.0f) - 0.7169f * (V - 128.0f)) * (1.0f / 255.0f), 0.0f, 1.0f);
float4 b4 = clamp((y4 + 1.7790f * (U - 128.0f)) * (1.0f / 255.0f), 0.0f, 1.0f);
// Channel-grouped layout (NOT interleaved TF space_to_depth!):
// dst[pos + 0..3] = r4; dst[pos + 4..7] = g4; dst[pos + 8..11] = b4;
```
Inverse post-processing (exact coefficients from both `nv12_udc_preview_postprocess` and `yuv_udc_postprocess_cpu_func`):
```c
uchar4 y4 = clamp_rint_u8((0.299f * r4 + 0.587f * g4 + 0.114f * b4) * 255.0f);
uchar  u  = clamp_rint_u8((-0.169f * r4.x - 0.331f * g4.x + 0.500f * b4.x) * 255.0f + 128.0f);
uchar  v  = clamp_rint_u8(( 0.500f * r4.x - 0.419f * g4.x - 0.081f * b4.x) * 255.0f + 128.0f);
```

### 5.2 Tiled Feathering Merge (`sr_tile_merge`, `libyuv_udc.so`)
For tiled restoration (`model_w=1024, model_h=832, min_overlap=128`), border overlap pixels blend linearly via separable ramp weights `w = weight_x * weight_y` across `2 * smooth_half_size` transition bands:
```c
float ramp(int coord, int edge, int half_w, bool active) {
    if (!active || coord >= edge + half_w) return 1.0f;
    if (coord < edge - half_w) return 0.0f;
    return (float)(coord - edge + half_w) / (2.0f * (float)half_w);
}
```

---

## 6. Recommended iOS 26 UDC Integration Roadmap (Zero HTP)

1. **Preview (`sid=2`, 30fps, `< 1 ms/frame`)**: Port §2 (`librmMug-lib.so` Lux-scheduled `clip_mode=1` veil subtraction + `3x3` tile CLAHE) + gentle §3.4 chroma boost (`sat_gain ~ 1.08..1.15`) in NEON/Metal, with Lux decay from `defg_data.txt` Block 1 (`Lux 100..410`).
2. **Still Stage A (Already Live in `v55+`)**: Keep `libdehaze_nvx.so` (`cam3ad` `op=9`, tight NV12, `sat=1.00, roi_reserve=0.85, manual=0.00`) as the primary post-ISP still anti-haze & chroma-restoration stage.
3. **Still Stage B (Next Wave)**: Port §4.1 linear RAW CLAHE (`clahe_strength=0.5f, gamma=2.2`, only when Stage A dehaze is disabled to avoid double-CLAHE) + ISO-gated (`ISO >= 600`) §4.2 native iOS TFLite XNNPACK/Metal (`denoised_608_608.tflite` `2x2` tiles, **MUST reorder OV16A1Q `GBRG -> RGGB` `[2,3,0,1]`** before Freeman-Tukey `256/959`!).
4. **Backlight Purple-Fringe / Glare Guard**: §4.3 verified `libtflite_model_depurple_544_544.so` (`321 KB`, `R4|G4|B4` row-major `[0,1]` DIRECT) reduces purple fringe by `-21%..-75%` while staying `50.8 dB` transparent on clean UDC frames; blend strictly via a highlight-magenta mask (`Y > 140`, `0.5*(R+B)-G > 0.03`) to preserve native edge MTF50.

---

## Appendix A: Long-Term Feasibility — SM8750 Hexagon HTP V79 NPU (`ewokos.hardwares` -> Stock UDC QAIRT Contexts)

While Sections 1–6 deliver an immediately deployable **zero-HTP** UDC stack on iOS 26, true OEM-grade de-diffraction (`libyuv_udc.so` + `libUDCInterface.so`) runs pre-compiled **QAIRT HTP V79** context binaries (`udc_512_512_12Binary.bin` at `116,392,104 B`, and `kbnet_small_{240_320,368_640,480_640,544_544,544_960}Binary.bin` at `5.9–7.4 MiB`, all archived in `vendor-periph-dump/camera/etc_camera/`).

The bare-metal non-Linux C reference port in `MisaZhu/ewokos.hardwares` (`qcom/8gen3/docs/npu-mainline.md` & `system/libs/adrenonpu`, verified on SC8280XP / Hexagon V68 with QAIRT 2.51 across 1,018 hardware samples at `<= 1..3 U8 LSB` error) proves that running official opaque QAIRT context binaries does **not** require porting Linux FastRPC or Qualcomm's full userspace AP graph compiler.

### A.1 Layer-by-Layer Mapping (`SC8280XP V68` Reference -> `NX789J SM8750 V79` Target)

| Layer | `ewokos.hardwares` Reference (`SC8280XP / V68`) | `NX789J` Target (`SM8750 / HTP V79`) | Relevance to Stock UDC (`libyuv_udc.so` / `libUDCInterface.so`) |
| --- | --- | --- | --- |
| **1. Firmware Auth & Boot** | Signed `qccdsp8280.mbn` booted via **SCM PAS** | Signed SM8750 CDSP ELF/MBN (`cdsp` PAS ID) + SM8750 `nsp_cx`/`nsp_mx`/HMX power rails & clocks (reuses existing XNU `redwood_scm` PAS pattern from `adsp`/`mpss`) | Brings Hexagon V79 CDSP + HTP V79 tensor accelerator online |
| **2. Readiness & Control IPC** | **SMP2P / IPCC** readiness + **GLINK / QRTR** transport & PAS state-0 shutdown | SM8750 CDSP IPCC + GLINK/SMD `fastrpcglink-apps-dsp` channel + SMP2P state bits | Establishes host<->CDSP FastRPC control channel without Linux RPMsg |
| **3. Execution Session & Loader** | **FastRPC unsigned `USER_PD`** + restricted read-only **reverse file/memory RPC** listener serving `fastrpc_shell_unsigned_3`, `libQnnHtpV68.so`, `libQnnSystem.so` | SM8750 unsigned `USER_PD` + reverse-RPC listener serving stock NX789J `/vendor/dsp/cdsp/` V79 skels (`fastrpc_shell_unsigned_3`, `libQnnHtpV79Skel.so`, `libQnnSystem.so`) | Loads official Qualcomm V79 HTP backend directly on CDSP with zero Android bionic runtime on AP |
| **4. Zero-Copy Buffer DMA** | `apps_smmu` DMA mappings with **kernel DMA pin retention** until DSP access is revoked (fault quarantines transport; leaked DMA storage retained on teardown failure) | XNU `arm_smmu` CDSP FastRPC CB (`cb`/SIDs) mapping IOSurface / contiguous tile buffers with strict pin-until-revoked lifetime & fault quarantine | Feeds `512x512x12` / `1024x832` UDC tiles into HTP V79 without XNU UAF panics on DSP hang |
| **5. Native Graph Execution** | `libadrenonpu` `execution_backend=htp_native` — imports **official opaque QAIRT context binaries** directly via native DSP adapter (no CPU fallback, no online graph builder, 1 context per backend) | Minimal iOS/XNU `htp_native` context-loader shim feeding stock `udc_512_512_12Binary.bin` (still) or `kbnet_small_*Binary.bin` (preview), wrapped by §5.1 BT.601 `R4\|G4\|B4` packing and §5.2 `sr_tile_merge` | Unlocks exact OEM UDC AI de-diffraction with **zero** need to re-implement Qualcomm's proprietary QAIRT graph compiler or AP ABI |

### A.2 Upstream Reliability Constraints & NX789J Mitigations
`ewokos.hardwares/qcom/8gen3/docs/npu-mainline.md` explicitly records two hardware-level caveats that must shape the NX789J XNU driver design from day one:
1. **PAS Restart Watchdog**: Repeated SCM PAS stop/restart cycles can trigger an unresolved NSP watchdog latching the DSP until a full SoC reset. **NX789J Mitigation**: Boot CDSP once (or lazy-boot on first NPU/UDC request) and keep it resident across camera sessions; isolate per-app workloads via FastRPC `USER_PD` contexts rather than cycling PAS power.
2. **Extended Conv FastRPC Timeout & Fault Quarantine**: Heavy sustained convolution stress can trigger a FastRPC response timeout latching `recovery-required`. **NX789J Mitigation**: Enforce per-tile FastRPC deadlines (`<= 500 ms` still / `<= 25 ms` preview), quarantine the transport + retain SMMU DMA pins on timeout without crashing `cameracaptured`, and transparently fall back to the **zero-HTP pipeline** (§2 `librmMug-lib.so` + §3 `libdehaze_nvx.so` + §4 `libin_display.so` / `denoised_528_528.tflite`).
