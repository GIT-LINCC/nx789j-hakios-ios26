/*
 * SM8750 Qualcomm Spectra Titan 980 hardware ISP (OFE on icp1 -> IPE680 on icp0)
 * still-image pipeline for NX789J iOS 26 (libredwood-torch26.dylib).
 *
 * Uses relocatable SPG3 Golden Blob (/redwood/fw/spectra_golden_p3.bin) built directly
 * from stock Android 15 OV50E40 12MP single-frame OFE + IPE680 tuning:
 *   - Direct MIPI_RAW10 (4096x3072, stride 5120) -> OFE -> UBWC/PD10 -> IPE680 -> NV12
 *   - 5 stock ISO presets (100 / 400 / 800 / 1600 / 3200) via compact sparse deltas
 *   - Exact live 3A hardware register patching:
 *       * OFE WB Q10 (0x0d868/6c/70), Q12 (0x0d4d0/d4, 0x0ce78/7c), invQ12 (0x0ce80/84)
 *       * OFE pre-demosaic digital gain Q10 (0x0d270/74)
 *       * IPE680 3x3 CC13 CCM 12-bit signed Q7 (0x15768..0x1577c)
 *   - Persistent dual-ICP session with fast pre-FW CMD[0] restore between shots
 *   - Clean shutdown hook before /dev/redwood-camera collapses titan_top_gdsc / PLL0
 *   - Automatic transparent fallback to Adreno 830 Vulkan GPU ISP on any error or kill-switch
 */
#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "camera_isp_spectra.h"

#ifndef CAMERA_ISP_SPECTRA_HOST_TEST
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <zlib.h>
#include "nx789j_spectra.h"

extern void redwood_camera_say(const char *format, ...) __attribute__((format(printf, 1, 2)));
#endif

_Static_assert(sizeof(struct spg3_header) == 96u, "spg3_header ABI mismatch");
_Static_assert(sizeof(struct spg3_stage_desc) == 32u, "spg3_stage_desc ABI mismatch");
_Static_assert(sizeof(struct spg3_buf_desc) == 32u, "spg3_buf_desc ABI mismatch");
_Static_assert(sizeof(struct spg3_chunk_desc) == 16u, "spg3_chunk_desc ABI mismatch");
_Static_assert(sizeof(struct spg3_reloc_desc) == 24u, "spg3_reloc_desc ABI mismatch");
_Static_assert(sizeof(struct spg3_preset_desc) == 16u, "spg3_preset_desc ABI mismatch");
_Static_assert(sizeof(struct spg3_delta_desc) == 16u, "spg3_delta_desc ABI mismatch");
_Static_assert(sizeof(struct spg3_dyn_patch_desc) == 16u, "spg3_dyn_patch_desc ABI mismatch");

_Static_assert(sizeof(struct spg4_header) == 64u, "spg4_header ABI mismatch");
_Static_assert(sizeof(struct spg4_ctx_desc) == 16u, "spg4_ctx_desc ABI mismatch");
_Static_assert(sizeof(struct spg4_stage_desc) == 32u, "spg4_stage_desc ABI mismatch");
_Static_assert(sizeof(struct spg4_buf_desc) == 20u, "spg4_buf_desc ABI mismatch");
_Static_assert(sizeof(struct spg4_chunk_desc) == 16u, "spg4_chunk_desc ABI mismatch");
_Static_assert(sizeof(struct spg4_reloc_desc) == 20u, "spg4_reloc_desc ABI mismatch");
_Static_assert(sizeof(struct spg4_dyn_patch_desc) == 20u, "spg4_dyn_patch_desc ABI mismatch");
_Static_assert(sizeof(struct spg4_preset_delta_desc) == 20u, "spg4_preset_delta_desc ABI mismatch");
_Static_assert(sizeof(struct spg4_preset_footer) == 24u, "spg4_preset_footer ABI mismatch");

/* ---- Pure SPG3 Parser & Fixed-Point 3A Encoders (host-testable under ASan+UBSan) ------------ */

static bool
range_ok(size_t total, uint64_t off, uint64_t count, uint64_t elem_sz)
{
	if (off > (uint64_t)total) {
		return false;
	}
	if (count > 0 && elem_sz > ((uint64_t)total - off) / count) {
		return false;
	}
	return true;
}

bool
spg3_parse_and_validate(const uint8_t *blob, size_t blob_size, struct spg3_parsed *out)
{
	if (blob == NULL || out == NULL || blob_size < sizeof(struct spg3_header)) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	out->raw_in_buf = -1;
	out->nv12_out_buf = -1;

	const struct spg3_header *h = (const struct spg3_header *)blob;
	if (h->magic != SPG3_MAGIC || h->version != SPG3_VERSION) {
		return false;
	}
	if (h->total_size > blob_size || h->total_size < sizeof(struct spg3_header)) {
		return false;
	}
	if (h->num_stages == 0 || h->num_stages > SPG3_MAX_STAGES ||
	    h->num_bufs == 0 || h->num_bufs > SPG3_MAX_BUFS ||
	    h->num_presets > SPG3_MAX_PRESETS) {
		return false;
	}
	if (h->raw_width == 0 || h->raw_height == 0 || h->raw_stride == 0 || h->nv12_stride == 0) {
		return false;
	}
	if (!range_ok(h->total_size, h->stages_off, h->num_stages, sizeof(struct spg3_stage_desc)) ||
	    !range_ok(h->total_size, h->bufs_off, h->num_bufs, sizeof(struct spg3_buf_desc)) ||
	    !range_ok(h->total_size, h->chunks_off, h->num_chunks, sizeof(struct spg3_chunk_desc)) ||
	    !range_ok(h->total_size, h->relocs_off, h->num_relocs, sizeof(struct spg3_reloc_desc)) ||
	    !range_ok(h->total_size, h->presets_off, h->num_presets, sizeof(struct spg3_preset_desc)) ||
	    !range_ok(h->total_size, h->deltas_off, h->num_deltas, sizeof(struct spg3_delta_desc)) ||
	    !range_ok(h->total_size, h->dyn_patches_off, h->num_dyn_patches, sizeof(struct spg3_dyn_patch_desc))) {
		return false;
	}
	if ((h->stages_off & 3u) != 0 || (h->bufs_off & 3u) != 0 || (h->chunks_off & 3u) != 0 ||
	    (h->relocs_off & 3u) != 0 || (h->presets_off & 3u) != 0 || (h->deltas_off & 3u) != 0 ||
	    (h->dyn_patches_off & 3u) != 0) {
		return false;
	}

	const struct spg3_stage_desc *stages = (const struct spg3_stage_desc *)(blob + h->stages_off);
	const struct spg3_buf_desc *bufs = (const struct spg3_buf_desc *)(blob + h->bufs_off);
	const struct spg3_chunk_desc *chunks = (const struct spg3_chunk_desc *)(blob + h->chunks_off);
	const struct spg3_reloc_desc *relocs = (const struct spg3_reloc_desc *)(blob + h->relocs_off);
	const struct spg3_preset_desc *presets = (const struct spg3_preset_desc *)(blob + h->presets_off);
	const struct spg3_delta_desc *deltas = (const struct spg3_delta_desc *)(blob + h->deltas_off);
	const struct spg3_dyn_patch_desc *dyn = (const struct spg3_dyn_patch_desc *)(blob + h->dyn_patches_off);

	for (uint32_t i = 0; i < h->num_bufs; i++) {
		if (bufs[i].buf_id != i || bufs[i].region >= 3u || bufs[i].alloc_size == 0) {
			return false;
		}
		if ((uint64_t)bufs[i].first_chunk + (uint64_t)bufs[i].num_chunks > h->num_chunks) {
			return false;
		}
		for (uint32_t c = 0; c < bufs[i].num_chunks; c++) {
			const struct spg3_chunk_desc *ch = &chunks[bufs[i].first_chunk + c];
			if ((uint64_t)ch->file_offset + (uint64_t)ch->length > h->total_size ||
			    (uint64_t)ch->dst_offset + (uint64_t)ch->length > bufs[i].alloc_size) {
				return false;
			}
		}
		if (bufs[i].role == SPG3_ROLE_IO_RAW_IN) {
			out->raw_in_buf = (int)i;
		} else if (bufs[i].role == SPG3_ROLE_IO_NV12_OUT) {
			out->nv12_out_buf = (int)i;
		}
	}
	if (out->raw_in_buf < 0 || out->nv12_out_buf < 0) {
		return false;
	}
	/* Verify RAW_IN and NV12_OUT buffers are large enough for declared geometry. */
	uint64_t raw_need = (uint64_t)h->raw_stride * h->raw_height;
	uint64_t nv12_need = (uint64_t)h->nv12_uv_offset + (uint64_t)h->nv12_stride * (h->raw_height / 2u);
	if (raw_need > bufs[out->raw_in_buf].alloc_size ||
	    nv12_need > bufs[out->nv12_out_buf].alloc_size) {
		return false;
	}

	for (uint32_t s = 0; s < h->num_stages; s++) {
		const struct spg3_stage_desc *st = &stages[s];
		if (st->core_id >= 2u || st->config_io_buf_id >= h->num_bufs ||
		    st->frame_cmd_buf_id >= h->num_bufs) {
			return false;
		}
		if (st->frame_cmd_offset >= bufs[st->frame_cmd_buf_id].alloc_size ||
		    st->config_io_size > bufs[st->config_io_buf_id].alloc_size) {
			return false;
		}
		if ((uint64_t)st->first_reloc + (uint64_t)st->num_relocs > h->num_relocs) {
			return false;
		}
	}

	for (uint32_t r = 0; r < h->num_relocs; r++) {
		const struct spg3_reloc_desc *rl = &relocs[r];
		if (rl->dst_buf_id >= h->num_bufs || rl->src_buf_id >= h->num_bufs) {
			return false;
		}
		if ((uint64_t)rl->dst_offset + 4ULL > bufs[rl->dst_buf_id].alloc_size ||
		    rl->src_offset >= bufs[rl->src_buf_id].alloc_size) {
			return false;
		}
	}

	for (uint32_t pr = 0; pr < h->num_presets; pr++) {
		if ((uint64_t)presets[pr].first_delta + (uint64_t)presets[pr].num_deltas > h->num_deltas) {
			return false;
		}
	}
	for (uint32_t d = 0; d < h->num_deltas; d++) {
		const struct spg3_delta_desc *dl = &deltas[d];
		if (dl->buf_id >= h->num_bufs ||
		    (uint64_t)dl->dst_offset + (uint64_t)dl->length > bufs[dl->buf_id].alloc_size ||
		    (uint64_t)dl->file_offset + (uint64_t)dl->length > h->total_size) {
			return false;
		}
	}

	for (uint32_t dp = 0; dp < h->num_dyn_patches; dp++) {
		const struct spg3_dyn_patch_desc *p = &dyn[dp];
		uint64_t sz = 4ULL;
		if (p->kind == SPG3_DYN_IPE_CCM_6REGS) {
			sz = 24ULL;
		} else if (p->kind == SPG3_DYN_IPE_GAMMA_256) {
			sz = 1024ULL;
		}
		if (p->buf_id >= h->num_bufs ||
		    (uint64_t)p->offset + sz > bufs[p->buf_id].alloc_size) {
			return false;
		}
	}

	out->hdr = h;
	out->stages = stages;
	out->bufs = bufs;
	out->chunks = chunks;
	out->relocs = relocs;
	out->presets = presets;
	out->deltas = deltas;
	out->dyn_patches = dyn;
	out->blob = blob;
	out->blob_size = blob_size;
	return true;
}

uint32_t
spg3_select_iso_preset(const struct spg3_parsed *p, float iso)
{
	if (p == NULL || p->hdr == NULL || p->hdr->num_presets == 0) {
		return 0u;
	}
	if (!isfinite(iso) || iso < 50.0f) {
		iso = 100.0f;
	}
	float log_iso = log2f(iso);
	uint32_t best = 0u;
	float best_dist = 1e9f;
	for (uint32_t i = 0; i < p->hdr->num_presets; i++) {
		if (p->presets[i].pad != SPG3_PRESET_KIND_ISO) {
			continue;
		}
		float piso = (float)(p->presets[i].iso > 0 ? p->presets[i].iso : 100u);
		float d = fabsf(log_iso - log2f(piso));
		if (d < best_dist) {
			best_dist = d;
			best = i;
		}
	}
	return best;
}

uint32_t
spg3_select_adrc_preset(const struct spg3_parsed *p, float drc, bool *found_out)
{
	if (found_out != NULL) {
		*found_out = false;
	}
	if (p == NULL || p->hdr == NULL || p->hdr->num_presets == 0) {
		return 0u;
	}
	if (!isfinite(drc) || drc < 1.0f) {
		drc = 1.0f;
	}
	float log_drc = log2f(drc);
	uint32_t best = 0u;
	float best_dist = 1e9f;
	bool found = false;
	for (uint32_t i = 0; i < p->hdr->num_presets; i++) {
		if (p->presets[i].pad != SPG3_PRESET_KIND_OFE_ADRC) {
			continue;
		}
		float pdrc = (p->presets[i].iso >= 500u) ? ((float)p->presets[i].iso / 1000.0f) : 1.0f;
		float d = fabsf(log_drc - log2f(pdrc));
		if (!found || d < best_dist) {
			best_dist = d;
			best = i;
			found = true;
		}
	}
	if (found_out != NULL) {
		*found_out = found;
	}
	return best;
}

static uint32_t
clamp_u32_round(float v, uint32_t lo, uint32_t hi)
{
	if (!isfinite(v) || v <= (float)lo) {
		return lo;
	}
	if (v >= (float)hi) {
		return hi;
	}
	return (uint32_t)lrintf(v);
}

uint32_t
spg3_encode_wb_q10(float gain)
{
	if (!isfinite(gain) || gain < 0.5f) {
		gain = 1.0f;
	}
	return clamp_u32_round(gain * 1024.0f, 512u, 8192u);
}

uint32_t
spg3_encode_wb_q12(float gain)
{
	if (!isfinite(gain) || gain < 0.5f) {
		gain = 1.0f;
	}
	return clamp_u32_round(gain * 4096.0f, 2048u, 32767u);
}

uint32_t
spg3_encode_inv_wb_q12(float gain)
{
	if (!isfinite(gain) || gain < 0.25f) {
		gain = 1.0f;
	}
	return clamp_u32_round(4096.0f / gain, 128u, 16384u);
}

uint32_t
spg3_encode_dg_q10(float digital_gain)
{
	if (!isfinite(digital_gain) || digital_gain < 0.5f) {
		digital_gain = 1.0f;
	}
	/* Stock SM8750 OFE pedestal-normalization + digital gain (0x0d270/0x0d274):
	 *   base 1.0x = 1024 * 16383 / (16383 - 1024) = 1092.26668 -> 0x0444 (1092)
	 *   2.0x = 2184.533 -> 0x0889 (2185), verified bit-exact via Android MANUAL_DG2. */
	const float scale = 1024.0f * (16383.0f / (16383.0f - 1024.0f));
	return clamp_u32_round(digital_gain * scale, 512u, 16383u);
}

static uint32_t
encode_s12_q7(float v)
{
	if (!isfinite(v)) {
		v = 0.0f;
	}
	long q = lrintf(v * 128.0f);
	if (q < -2048L) q = -2048L;
	if (q > 2047L) q = 2047L;
	return (uint32_t)(q & 0xFFFL);
}

void
spg3_encode_ccm_q7(const float ccm[3][3], uint32_t out_regs[6])
{
	/* IPE680 CC13 hardware layout (0x15768..0x1577c), verified bit-exact on all 9 entries:
	 *   0x15768: (B_from_G << 16) | G_from_G
	 *   0x1576c:  R_from_G
	 *   0x15770: (B_from_B << 16) | G_from_B
	 *   0x15774:  R_from_B
	 *   0x15778: (B_from_R << 16) | G_from_R
	 *   0x1577c:  R_from_R */
	out_regs[0] = (encode_s12_q7(ccm[2][1]) << 16) | encode_s12_q7(ccm[1][1]);
	out_regs[1] = encode_s12_q7(ccm[0][1]);
	out_regs[2] = (encode_s12_q7(ccm[2][2]) << 16) | encode_s12_q7(ccm[1][2]);
	out_regs[3] = encode_s12_q7(ccm[0][2]);
	out_regs[4] = (encode_s12_q7(ccm[2][0]) << 16) | encode_s12_q7(ccm[1][0]);
	out_regs[5] = encode_s12_q7(ccm[0][0]);
}

void
spg3_encode_gamma_lut(float drc, uint32_t out_lut[256])
{
	/*
	 * SM8750 IPE680 hardware RGB Gamma LUT (DMI 0x01014e08 / 0x02014e08 / 0x03014e08):
	 *   256 x uint32_t uniform piecewise-linear entries for x = i / 255.0 in [0..1]:
	 *     word[i] = ((delta_10b & 0x3ffu) << 10) | (base_10b & 0x3ffu)
	 *     base[0] = 0, base[255] = 1023, delta[i] = base[i+1] - base[i] (delta[255] = 0)
	 *   Verified bit-exact against Android 15 Camera2 TONEMAP_MODE_CONTRAST_CURVE captures
	 *   (TM_LINEAR, TM_SRGB10, TM_SRGB18). Drives real-time ADRC shadow recovery + smooth
	 *   highlight rolloff directly in Titan 980 silicon without crushing dark-grey textures.
	 */
	if (!isfinite(drc) || drc < 1.0f) {
		drc = 1.0f;
	} else if (drc > 2.2f) {
		drc = 2.2f;
	}
	const double toe = 0.018;
	const double s_k = 0.20;
	uint32_t base[256];
	for (uint32_t i = 0; i < 256u; i++) {
		double x = (double)i / 255.0;
		double vt = (x > 0.0) ? ((x * x / (x + toe)) * (1.0 + toe)) : 0.0;
		double vd = ((double)drc * vt) / (1.0 + ((double)drc - 1.0) * vt);
		double s = (vd <= 0.0031308) ? (12.92 * vd) : (1.055 * pow(vd, 1.0 / 2.4) - 0.055);
		s = s + s_k * (1.0 - s) * (1.0 - s) * s * (2.0 * s - 1.0);
		if (s < 0.0) s = 0.0;
		if (s > 1.0) s = 1.0;
		uint32_t y = (uint32_t)lrint(s * 1023.0);
		if (i == 0u) y = 0u;
		if (i == 255u) y = 1023u;
		if (y > 1023u) y = 1023u;
		if (i > 0u && y < base[i - 1u]) y = base[i - 1u];
		base[i] = y;
	}
	for (uint32_t i = 0; i < 256u; i++) {
		uint32_t delta = (i < 255u) ? (base[i + 1u] - base[i]) : 0u;
		out_lut[i] = ((delta & 0x3ffu) << 10) | (base[i] & 0x3ffu);
	}
}

void
spg3_copy_nv21_to_nv12_crop(const uint8_t *src_nv21, uint32_t src_w, uint32_t src_h,
    uint32_t src_stride, uint32_t src_uv_off,
    uint8_t *dst_y, size_t dst_y_stride, uint8_t *dst_uv, size_t dst_uv_stride,
    uint32_t dst_w, uint32_t dst_h, bool video_range)
{
	uint32_t x0 = ((src_w - dst_w) / 2u) & ~1u;
	uint32_t y0 = ((src_h - dst_h) / 2u) & ~1u;
	const uint8_t *sy_base = src_nv21 + (size_t)y0 * src_stride + x0;
	const uint8_t *su_base = src_nv21 + src_uv_off + (size_t)(y0 / 2u) * src_stride + x0;

	/* Stock Android YUV_420_888 configures SM8750 IPE680 output as NV21 (CrCb / VU);
	 * swap each 2-byte chroma pair into iOS CoreVideo NV12 (CbCr / UV) while cropping. */
	if (!video_range) {
		for (uint32_t y = 0; y < dst_h; y++) {
			memcpy(dst_y + (size_t)y * dst_y_stride, sy_base + (size_t)y * src_stride, dst_w);
		}
		for (uint32_t y = 0; y < dst_h / 2u; y++) {
			const uint8_t *sr = su_base + (size_t)y * src_stride;
			uint8_t *dr = dst_uv + (size_t)y * dst_uv_stride;
			for (uint32_t x = 0; x + 1u < dst_w; x += 2u) {
				dr[x + 0u] = sr[x + 1u]; /* U (Cb) */
				dr[x + 1u] = sr[x + 0u]; /* V (Cr) */
			}
		}
		return;
	}

	/* Full-range [0..255] -> video-range (Y [16..235], UV [16..240]) LUT conversion + VU->UV. */
	static bool lut_ready = false;
	static uint8_t y_lut[256], uv_lut[256];
	if (!lut_ready) {
		for (uint32_t i = 0; i < 256u; i++) {
			y_lut[i] = (uint8_t)(16u + (i * 219u + 127u) / 255u);
			uv_lut[i] = (uint8_t)(16u + (i * 224u + 127u) / 255u);
		}
		lut_ready = true;
	}
	for (uint32_t y = 0; y < dst_h; y++) {
		const uint8_t *sr = sy_base + (size_t)y * src_stride;
		uint8_t *dr = dst_y + (size_t)y * dst_y_stride;
		for (uint32_t x = 0; x < dst_w; x++) {
			dr[x] = y_lut[sr[x]];
		}
	}
	for (uint32_t y = 0; y < dst_h / 2u; y++) {
		const uint8_t *sr = su_base + (size_t)y * src_stride;
		uint8_t *dr = dst_uv + (size_t)y * dst_uv_stride;
		for (uint32_t x = 0; x + 1u < dst_w; x += 2u) {
			dr[x + 0u] = uv_lut[sr[x + 1u]]; /* U (Cb) */
			dr[x + 1u] = uv_lut[sr[x + 0u]]; /* V (Cr) */
		}
	}
}

/* ---- Pure SPG4 Parser, Qualcomm ICA1 Float24 Codec & DS16/DS2 Homography Alignment ---------- */

bool
spg4_parse_and_validate(const uint8_t *blob, size_t blob_size, struct spg4_parsed *out)
{
	if (blob == NULL || out == NULL || blob_size < sizeof(struct spg4_header)) {
		return false;
	}
	memset(out, 0, sizeof(*out));

	const struct spg4_header *h = (const struct spg4_header *)blob;
	if (h->magic != SPG4_MAGIC || (h->version != SPG4_VERSION && h->version != SPG4_VERSION_PRESETS)) {
		return false;
	}
	if (h->num_ctxs == 0u || h->num_ctxs > SPG4_MAX_CTXS ||
	    h->num_stages == 0u || h->num_stages > SPG4_MAX_STAGES ||
	    h->num_bufs == 0u || h->num_bufs > SPG4_MAX_BUFS ||
	    h->num_raw_frames == 0u || h->num_raw_frames > SPG4_MAX_RAW_FRAMES) {
		return false;
	}
	if (h->raw_in_buf >= h->num_bufs || h->nv12_out_buf >= h->num_bufs ||
	    h->raw_width == 0u || h->raw_height == 0u || h->raw_stride == 0u ||
	    h->raw_format != SPG3_RAW_FMT_MIPI_RAW10) {
		return false;
	}

	uint64_t off = sizeof(struct spg4_header);
	if (!range_ok(blob_size, off, h->num_ctxs, sizeof(struct spg4_ctx_desc))) return false;
	const struct spg4_ctx_desc *ctxs = (const struct spg4_ctx_desc *)(blob + off);
	off += (uint64_t)h->num_ctxs * sizeof(struct spg4_ctx_desc);

	if (!range_ok(blob_size, off, h->num_stages, sizeof(struct spg4_stage_desc))) return false;
	const struct spg4_stage_desc *stages = (const struct spg4_stage_desc *)(blob + off);
	off += (uint64_t)h->num_stages * sizeof(struct spg4_stage_desc);

	if (!range_ok(blob_size, off, h->num_bufs, sizeof(struct spg4_buf_desc))) return false;
	const struct spg4_buf_desc *bufs = (const struct spg4_buf_desc *)(blob + off);
	off += (uint64_t)h->num_bufs * sizeof(struct spg4_buf_desc);

	if (!range_ok(blob_size, off, h->num_chunks, sizeof(struct spg4_chunk_desc))) return false;
	const struct spg4_chunk_desc *chunks = (const struct spg4_chunk_desc *)(blob + off);
	off += (uint64_t)h->num_chunks * sizeof(struct spg4_chunk_desc);

	if (!range_ok(blob_size, off, h->num_relocs, sizeof(struct spg4_reloc_desc))) return false;
	const struct spg4_reloc_desc *relocs = (const struct spg4_reloc_desc *)(blob + off);
	off += (uint64_t)h->num_relocs * sizeof(struct spg4_reloc_desc);

	const struct spg4_dyn_patch_desc *dyn = NULL;
	if (h->num_dyn_patches > 0u) {
		if ((h->dyn_patches_off & 3u) != 0u || h->dyn_patches_off < off ||
		    !range_ok(blob_size, h->dyn_patches_off, h->num_dyn_patches, sizeof(struct spg4_dyn_patch_desc))) {
			return false;
		}
		dyn = (const struct spg4_dyn_patch_desc *)(blob + h->dyn_patches_off);
	}

	for (uint32_t i = 0u; i < h->num_bufs; i++) {
		if (bufs[i].region >= 3u || bufs[i].alloc_size == 0u) {
			return false;
		}
		if ((uint64_t)bufs[i].init_first_chunk + (uint64_t)bufs[i].init_num_chunks > h->num_chunks) {
			return false;
		}
	}
	uint64_t raw_need = (uint64_t)h->raw_stride * (uint64_t)h->raw_height;
	uint64_t nv12_need = (uint64_t)h->raw_width * (uint64_t)h->raw_height * 3ULL / 2ULL;
	if (raw_need > bufs[h->raw_in_buf].alloc_size || nv12_need > bufs[h->nv12_out_buf].alloc_size) {
		return false;
	}

	for (uint32_t c = 0u; c < h->num_ctxs; c++) {
		if (ctxs[c].core_id >= 2u || ctxs[c].config_io_buf_id >= h->num_bufs ||
		    ctxs[c].config_io_size > bufs[ctxs[c].config_io_buf_id].alloc_size) {
			return false;
		}
	}
	for (uint32_t s = 0u; s < h->num_stages; s++) {
		const struct spg4_stage_desc *st = &stages[s];
		if (st->ctx_id >= h->num_ctxs || st->frame_cmd_buf_id >= h->num_bufs ||
		    st->frame_cmd_offset >= bufs[st->frame_cmd_buf_id].alloc_size) {
			return false;
		}
		if (st->raw_frame_idx >= (int32_t)h->num_raw_frames || st->raw_frame_idx < -1) {
			return false;
		}
		if ((uint64_t)st->first_chunk + (uint64_t)st->num_chunks > h->num_chunks ||
		    (uint64_t)st->first_reloc + (uint64_t)st->num_relocs > h->num_relocs) {
			return false;
		}
	}
	for (uint32_t k = 0u; k < h->num_chunks; k++) {
		const struct spg4_chunk_desc *ch = &chunks[k];
		if (ch->buf_id >= h->num_bufs ||
		    (uint64_t)ch->file_offset + (uint64_t)ch->length > (uint64_t)blob_size ||
		    (uint64_t)ch->dst_offset + (uint64_t)ch->length > (uint64_t)bufs[ch->buf_id].alloc_size) {
			return false;
		}
	}
	for (uint32_t r = 0u; r < h->num_relocs; r++) {
		const struct spg4_reloc_desc *rl = &relocs[r];
		if (rl->dst_buf_id >= h->num_bufs || rl->src_buf_id >= h->num_bufs ||
		    (uint64_t)rl->dst_offset + 4ULL > bufs[rl->dst_buf_id].alloc_size ||
		    rl->src_offset >= bufs[rl->src_buf_id].alloc_size) {
			return false;
		}
	}
	for (uint32_t d = 0u; d < h->num_dyn_patches; d++) {
		const struct spg4_dyn_patch_desc *dp = &dyn[d];
		uint64_t sz = 4ULL;
		if (dp->kind == SPG3_DYN_IPE_CCM_6REGS) {
			sz = 24ULL;
		} else if (dp->kind == SPG4_DYN_ICA1_MAT9) {
			sz = 36ULL;
			if (dp->aux + 1u >= h->num_raw_frames) {
				return false;
			}
		}
		if (dp->stage_idx >= h->num_stages || dp->buf_id >= h->num_bufs ||
		    (uint64_t)dp->offset + sz > bufs[dp->buf_id].alloc_size) {
			return false;
		}
	}

	uint32_t num_presets = 0u, num_deltas = 0u;
	const struct spg3_preset_desc *presets = NULL;
	const struct spg4_preset_delta_desc *deltas = NULL;
	if (h->version == SPG4_VERSION_PRESETS) {
		if (blob_size < sizeof(struct spg4_header) + sizeof(struct spg4_preset_footer)) {
			return false;
		}
		size_t body_end = blob_size - sizeof(struct spg4_preset_footer);
		struct spg4_preset_footer ftr;
		memcpy(&ftr, blob + body_end, sizeof(ftr));
		if (ftr.magic != SPG4_PRESET_MAGIC || ftr.num_presets > SPG4_MAX_PRESETS) {
			return false;
		}
		if ((ftr.presets_off & 3u) != 0u || (ftr.deltas_off & 3u) != 0u ||
		    !range_ok(body_end, ftr.presets_off, ftr.num_presets, sizeof(struct spg3_preset_desc)) ||
		    !range_ok(body_end, ftr.deltas_off, ftr.num_deltas, sizeof(struct spg4_preset_delta_desc))) {
			return false;
		}
		presets = (ftr.num_presets > 0u) ? (const struct spg3_preset_desc *)(blob + ftr.presets_off) : NULL;
		deltas  = (ftr.num_deltas > 0u)  ? (const struct spg4_preset_delta_desc *)(blob + ftr.deltas_off) : NULL;
		for (uint32_t pi = 0u; pi < ftr.num_presets; pi++) {
			if ((uint64_t)presets[pi].first_delta + (uint64_t)presets[pi].num_deltas > ftr.num_deltas) {
				return false;
			}
		}
		for (uint32_t di = 0u; di < ftr.num_deltas; di++) {
			const struct spg4_preset_delta_desc *dl = &deltas[di];
			if (dl->stage_idx >= h->num_stages || dl->buf_id >= h->num_bufs || dl->length == 0u ||
			    (uint64_t)dl->dst_offset + (uint64_t)dl->length > (uint64_t)bufs[dl->buf_id].alloc_size ||
			    (uint64_t)dl->file_offset + (uint64_t)dl->length > (uint64_t)body_end) {
				return false;
			}
		}
		num_presets = ftr.num_presets;
		num_deltas = ftr.num_deltas;
	}

	out->hdr = h;
	out->ctxs = ctxs;
	out->stages = stages;
	out->bufs = bufs;
	out->chunks = chunks;
	out->relocs = relocs;
	out->dyn_patches = dyn;
	out->num_presets = num_presets;
	out->num_deltas = num_deltas;
	out->presets = presets;
	out->deltas = deltas;
	out->blob = blob;
	out->blob_size = blob_size;
	return true;
}

uint32_t
spg4_select_iso_preset(const struct spg4_parsed *p, float iso, bool *found_out)
{
	if (found_out != NULL) {
		*found_out = false;
	}
	if (p == NULL || p->presets == NULL || p->num_presets == 0u) {
		return 0u;
	}
	if (!isfinite(iso) || iso < 50.0f) {
		iso = 100.0f;
	}
	float log_iso = log2f(iso);
	uint32_t best = 0u;
	float best_dist = 1e9f;
	bool found = false;
	for (uint32_t i = 0u; i < p->num_presets; i++) {
		if (p->presets[i].pad != SPG3_PRESET_KIND_ISO) {
			continue;
		}
		float piso = (float)(p->presets[i].iso > 0u ? p->presets[i].iso : 100u);
		float d = fabsf(log_iso - log2f(piso));
		if (!found || d < best_dist) {
			best_dist = d;
			best = i;
			found = true;
		}
	}
	if (found_out != NULL) {
		*found_out = found;
	}
	return best;
}

uint32_t
spg4_select_adrc_preset(const struct spg4_parsed *p, float drc, bool *found_out)
{
	if (found_out != NULL) {
		*found_out = false;
	}
	if (p == NULL || p->presets == NULL || p->num_presets == 0u) {
		return 0u;
	}
	if (!isfinite(drc) || drc < 1.0f) {
		drc = 1.0f;
	}
	float log_drc = log2f(drc);
	uint32_t best = 0u;
	float best_dist = 1e9f;
	bool found = false;
	for (uint32_t i = 0u; i < p->num_presets; i++) {
		if (p->presets[i].pad != SPG3_PRESET_KIND_OFE_ADRC) {
			continue;
		}
		float pdrc = (p->presets[i].iso >= 500u) ? ((float)p->presets[i].iso / 1000.0f) : 1.0f;
		float d = fabsf(log_drc - log2f(pdrc));
		if (!found || d < best_dist) {
			best_dist = d;
			best = i;
			found = true;
		}
	}
	if (found_out != NULL) {
		*found_out = found;
	}
	return best;
}

uint32_t
spg4_encode_ica1_f24(double val)
{
	/*
	 * Qualcomm SM8750 Titan 980 IPE ICA1 (DMI 0x01004008) 24-bit floating-point format
	 * (verified 9/9 bit-exact against live Android CamX MFNR perspective matrices):
	 *   bits[23:18] = 6-bit two's-complement signed exponent e in [-32, +31]
	 *   bits[17:0]  = 18-bit two's-complement signed mantissa m in [-131072, +131071]
	 *   value       = (m / 2^17) * 2^e   (1.0 = 0x050000, 0.0 = 0x000000)
	 */
	if (!isfinite(val) || fabs(val) < 1.1641532182693481e-10) { /* < 2^-33 */
		return 0u;
	}
	int e = 0;
	double frac = frexp(val, &e); /* |frac| in [0.5, 1.0), val = frac * 2^e */
	long m = lrint(frac * 131072.0);
	if (m == 131072L) {
		m = 65536L;
		e++;
	} else if (m == -131072L) {
		m = -65536L;
		e++;
	}
	if (e < -32) {
		return 0u;
	}
	if (e > 31) {
		e = 31;
		m = (val > 0.0) ? 131071L : -131071L;
	}
	uint32_t eu = (uint32_t)(e & 0x3F);
	uint32_t mu = (uint32_t)(m & 0x3FFFFL);
	return (eu << 18) | mu;
}

double
spg4_decode_ica1_f24(uint32_t word)
{
	word &= 0xFFFFFFu;
	if (word == 0u) {
		return 0.0;
	}
	int32_t e = (int32_t)((word >> 18) & 0x3Fu);
	if (e >= 32) {
		e -= 64;
	}
	int32_t m = (int32_t)(word & 0x3FFFFu);
	if (m >= 131072) {
		m -= 262144;
	}
	return ldexp((double)m / 131072.0, e);
}

void
spg4_encode_ica1_matrix_hw(const double h9_fullres[9], uint32_t out_hw[9])
{
	/*
	 * Live Titan 980 silicon proof (trial-147 synthetic (+12,+16) step-edge test: +0.0 LSB exact!):
	 * Qualcomm SM8750 IPE680 ICA1 (DMI 0x01004008) operates in 2.0x half-pixel centered coordinates
	 * (X = 2*(x - W/2), Y = 2*(y - H/2) matching the 8192x6144 sensor coordinate grid):
	 *   - Linear terms h00, h01, h10, h11: unchanged (1.0x)
	 *   - Translation terms h02 (tx), h12 (ty): 2.0x full-res pixels
	 *   - Perspective terms h20, h21: 0.5x full-res 1/px
	 *   - h22: hardware adds implicit +1.0 (0.0 -> 1.0)
	 */
	if (h9_fullres == NULL || out_hw == NULL) {
		return;
	}
	double hw[9] = {
		h9_fullres[0],       h9_fullres[1],       h9_fullres[2] * 2.0,
		h9_fullres[3],       h9_fullres[4],       h9_fullres[5] * 2.0,
		h9_fullres[6] * 0.5, h9_fullres[7] * 0.5, h9_fullres[8],
	};
	for (int k = 0; k < 9; k++) {
		out_hw[k] = spg4_encode_ica1_f24(hw[k]);
	}
}

uint32_t
spg4_select_sharpest_anchor(const uint8_t *ds16_pool, uint32_t ds_w, uint32_t ds_h,
    uint32_t num_frames, float *scores_out)
{
	/*
	 * Lucky-imaging anchor selector (< 0.15 ms on 5x 256x192 DS16 luma maps):
	 * picks the sharpest steady frame in the burst as MFNR Anchor so shutter-tap
	 * shake on frame 0 never blurs the entire multi-frame merge!
	 */
	if (ds16_pool == NULL || num_frames == 0u || ds_w < 8u || ds_h < 8u) {
		return 0u;
	}
	const size_t stride = (size_t)ds_w;
	const size_t fsz = (size_t)ds_w * (size_t)ds_h;
	uint32_t x0 = ds_w / 8u, x1 = ds_w - x0;
	uint32_t y0 = ds_h / 8u, y1 = ds_h - y0;
	uint32_t cx0 = ds_w / 4u, cx1 = ds_w - cx0;
	uint32_t cy0 = ds_h / 4u, cy1 = ds_h - cy0;
	uint32_t best_idx = 0u;
	float best_score = -1.0f;

	for (uint32_t i = 0u; i < num_frames; i++) {
		const uint8_t *im = ds16_pool + (size_t)i * fsz;
		double energy = 0.0, weight = 0.0;
		for (uint32_t y = y0; y + 1u < y1; y++) {
			const uint8_t *r0 = im + (size_t)(y - 1u) * stride;
			const uint8_t *r1 = im + (size_t)y * stride;
			const uint8_t *r2 = im + (size_t)(y + 1u) * stride;
			bool in_cy = (y >= cy0 && y < cy1);
			for (uint32_t x = x0; x + 1u < x1; x++) {
				int gx = (int)r1[x + 1u] - (int)r1[x - 1u];
				int gy = (int)r2[x] - (int)r0[x];
				int lap = 4 * (int)r1[x] - (int)r1[x - 1u] - (int)r1[x + 1u] - (int)r0[x] - (int)r2[x];
				double w = (in_cy && x >= cx0 && x < cx1) ? 2.0 : 1.0;
				energy += w * (double)(gx * gx + gy * gy + (lap * lap) / 4);
				weight += w;
			}
		}
		float sc = (weight > 0.0) ? (float)(energy / weight) : 0.0f;
		if (scores_out != NULL) {
			scores_out[i] = sc;
		}
		if (sc > best_score) {
			best_score = sc;
			best_idx = i;
		}
	}
	return best_idx;
}

static inline float
raw10_ds2_green_8b(const uint8_t *raw10, uint32_t stride, uint32_t cx, uint32_t cy)
{
	/* RGGB MIPI_RAW10: DS2 cell (cx, cy) -> rows (2*cy, 2*cy+1), group g = cx >> 1, byte off = g * 5 */
	const uint8_t *r0 = raw10 + (size_t)(cy * 2u) * stride;
	const uint8_t *r1 = r0 + stride;
	size_t boff = (size_t)(cx >> 1) * 5u;
	uint32_t gr = r0[boff + ((cx & 1u) ? 3u : 1u)];
	uint32_t gb = r1[boff + ((cx & 1u) ? 2u : 0u)];
	return 0.5f * (float)(gr + gb);
}

void
spg4_raw10_to_ds16_luma(const uint8_t *raw10, uint32_t width, uint32_t height,
    uint32_t stride, uint8_t *out_ds16)
{
	if (raw10 == NULL || out_ds16 == NULL || width < 16u || height < 16u) {
		return;
	}
	uint32_t ds_w = width / 16u;
	uint32_t ds_h = height / 16u;
	for (uint32_t dy = 0u; dy < ds_h; dy++) {
		uint32_t y0 = dy * 16u;
		uint8_t *dst = out_ds16 + (size_t)dy * ds_w;
		for (uint32_t dx = 0u; dx < ds_w; dx++) {
			/* Sample 4x4 grid of Bayer Gr+Gb MSBs inside each 16x16 block (32 green bytes -> anti-aliased) */
			uint32_t sum = 0u;
			size_t gx0 = (size_t)dx * 20u; /* 16 pixels = 4 groups * 5 bytes = 20 bytes */
			for (uint32_t sy = 0u; sy < 16u; sy += 4u) {
				const uint8_t *re = raw10 + (size_t)(y0 + sy) * stride + gx0;
				const uint8_t *ro = re + stride;
				sum += re[1] + ro[0] + re[3] + ro[2] +
				       re[6] + ro[5] + re[8] + ro[7] +
				       re[11] + ro[10] + re[13] + ro[12] +
				       re[16] + ro[15] + re[18] + ro[17];
			}
			dst[dx] = (uint8_t)((sum + 32u) >> 6);
		}
	}
}

static bool
solve_linear_NxN(int n, double A[8][8], double b[8], double x[8])
{
	double M[8][9];
	for (int i = 0; i < n; i++) {
		for (int j = 0; j < n; j++) {
			M[i][j] = A[i][j];
		}
		M[i][n] = b[i];
	}
	for (int col = 0; col < n; col++) {
		int piv = col;
		double best = fabs(M[col][col]);
		for (int row = col + 1; row < n; row++) {
			double v = fabs(M[row][col]);
			if (v > best) {
				best = v;
				piv = row;
			}
		}
		if (best < 1e-18 || !isfinite(best)) {
			return false;
		}
		if (piv != col) {
			for (int j = col; j <= n; j++) {
				double tmp = M[col][j];
				M[col][j] = M[piv][j];
				M[piv][j] = tmp;
			}
		}
		double inv = 1.0 / M[col][col];
		for (int row = col + 1; row < n; row++) {
			double f = M[row][col] * inv;
			if (f == 0.0) continue;
			for (int j = col + 1; j <= n; j++) {
				M[row][j] -= f * M[col][j];
			}
		}
	}
	for (int i = n - 1; i >= 0; i--) {
		double s = M[i][n];
		for (int j = i + 1; j < n; j++) {
			s -= M[i][j] * x[j];
		}
		x[i] = s / M[i][i];
		if (!isfinite(x[i])) {
			return false;
		}
	}
	return true;
}

static float
ds16_patch_sad(const uint8_t *ref, const uint8_t *mov, uint32_t w,
    int rx0, int ry0, int mx0, int my0, int pw, int ph)
{
	/* Zero-mean SAD across pw x ph patch for illumination-invariant matching */
	int32_t sref = 0, smov = 0;
	for (int y = 0; y < ph; y++) {
		const uint8_t *rp = ref + (size_t)(ry0 + y) * w + rx0;
		const uint8_t *mp = mov + (size_t)(my0 + y) * w + mx0;
		for (int x = 0; x < pw; x++) {
			sref += rp[x];
			smov += mp[x];
		}
	}
	int32_t np = pw * ph;
	int32_t dmean = (smov - sref + (smov >= sref ? np / 2 : -np / 2)) / np;
	uint32_t sad = 0u;
	for (int y = 0; y < ph; y++) {
		const uint8_t *rp = ref + (size_t)(ry0 + y) * w + rx0;
		const uint8_t *mp = mov + (size_t)(my0 + y) * w + mx0;
		for (int x = 0; x < pw; x++) {
			int32_t d = (int32_t)mp[x] - (int32_t)rp[x] - dmean;
			sad += (uint32_t)(d < 0 ? -d : d);
		}
	}
	return (float)sad / (float)np;
}

static bool
refine_tile_ds2_lk(const uint8_t *ref_raw10, const uint8_t *mov_raw10,
    uint32_t raw_w, uint32_t raw_h, uint32_t raw_stride,
    int cx_ds2, int cy_ds2, double *dx_full_io, double *dy_full_io)
{
	/*
	 * Subpixel Inverse-Compositional Lucas-Kanade in L1-cached DS2 (2048x1536) green space:
	 *   - Reference patch: 24x24 DS2 px (= 48x48 full-res px)
	 *   - Moving search window: 48x48 DS2 px (= +/-12 DS2 px = +/-24 full-res px headroom!)
	 *   - Resolves sub-tenth-pixel accuracy (< 0.10 full-res px) in < 0.15 ms per tile!
	 */
	enum { P = 24, HALF_P = 12, PAD = 12, W = P + 2 * PAD }; /* W = 48 */
	int ds2_w = (int)(raw_w / 2u);
	int ds2_h = (int)(raw_h / 2u);
	int init_dx = (int)lrint(*dx_full_io * 0.5);
	int init_dy = (int)lrint(*dy_full_io * 0.5);
	int rx0 = cx_ds2 - HALF_P - 1;
	int ry0 = cy_ds2 - HALF_P - 1;
	int mx0 = cx_ds2 + init_dx - HALF_P - PAD;
	int my0 = cy_ds2 + init_dy - HALF_P - PAD;
	if (rx0 < 0 || ry0 < 0 || rx0 + P + 2 > ds2_w || ry0 + P + 2 > ds2_h ||
	    mx0 < 0 || my0 < 0 || mx0 + W > ds2_w || my0 + W > ds2_h) {
		return false;
	}

	float ref_buf[(P + 2) * (P + 2)];
	float mov_buf[W * W];
	float rsum = 0.0f;
	for (int y = 0; y < P + 2; y++) {
		for (int x = 0; x < P + 2; x++) {
			float v = raw10_ds2_green_8b(ref_raw10, raw_stride, (uint32_t)(rx0 + x), (uint32_t)(ry0 + y));
			ref_buf[y * (P + 2) + x] = v;
			if (x >= 1 && x <= P && y >= 1 && y <= P) {
				rsum += v;
			}
		}
	}
	float rmean = rsum / (float)(P * P);

	float gx[P * P], gy[P * P];
	double sxx = 0.0, sxy = 0.0, syy = 0.0;
	for (int y = 0; y < P; y++) {
		for (int x = 0; x < P; x++) {
			int ry = y + 1, rx = x + 1;
			float dxv = 0.5f * (ref_buf[ry * (P + 2) + rx + 1] - ref_buf[ry * (P + 2) + rx - 1]);
			float dyv = 0.5f * (ref_buf[(ry + 1) * (P + 2) + rx] - ref_buf[(ry - 1) * (P + 2) + rx]);
			gx[y * P + x] = dxv;
			gy[y * P + x] = dyv;
			sxx += (double)dxv * dxv;
			sxy += (double)dxv * dyv;
			syy += (double)dyv * dyv;
		}
	}
	double det = sxx * syy - sxy * sxy;
	double tr = sxx + syy;
	/* Reject flat or 1D-aperture-degenerate tiles; scale trace floor in dim indoor scenes so
	 * dark-keyboard/bezel texture tiles remain available for 8-DOF homography fitting. */
	double min_tr = (rmean < 50.0f) ? 140.0 : 400.0;
	if (tr < min_tr || det < 0.03 * tr * tr) {
		return false;
	}
	double inv_det = 1.0 / det;

	for (int y = 0; y < W; y++) {
		for (int x = 0; x < W; x++) {
			mov_buf[y * W + x] = raw10_ds2_green_8b(mov_raw10, raw_stride, (uint32_t)(mx0 + x), (uint32_t)(my0 + y));
		}
	}

	double u = (*dx_full_io * 0.5) - (double)init_dx;
	double v = (*dy_full_io * 0.5) - (double)init_dy;
	if (u < -8.0) u = -8.0; else if (u > 8.0) u = 8.0;
	if (v < -8.0) v = -8.0; else if (v > 8.0) v = 8.0;

	/* Coarse integer search (+/-6 DS2 px = +/-12 full-res px) inside mov_buf before LK so LK starts inside basin! */
	float best_sad = 1e30f;
	int bdu = (int)lrint(u), bdv = (int)lrint(v);
	for (int dv = -6; dv <= 6; dv += 2) {
		for (int du = -6; du <= 6; du += 2) {
			float msum = 0.0f;
			for (int y = 0; y < P; y += 2) {
				for (int x = 0; x < P; x += 2) {
					msum += mov_buf[(y + PAD + dv) * W + (x + PAD + du)];
				}
			}
			float dm = (msum / (float)((P / 2) * (P / 2))) - rmean;
			float sad = 0.0f;
			for (int y = 0; y < P; y += 2) {
				for (int x = 0; x < P; x += 2) {
					float diff = mov_buf[(y + PAD + dv) * W + (x + PAD + du)] - ref_buf[(y + 1) * (P + 2) + (x + 1)] - dm;
					sad += fabsf(diff);
				}
			}
			if (sad < best_sad) {
				best_sad = sad;
				bdu = du;
				bdv = dv;
			}
		}
	}
	u = (double)bdu;
	v = (double)bdv;

	float final_mad = 100.0f;
	for (int iter = 0; iter < 6; iter++) {
		double bx = (double)PAD + u;
		double by = (double)PAD + v;
		int ix = (int)floor(bx);
		int iy = (int)floor(by);
		if (ix < 0 || iy < 0 || ix + P + 1 >= W || iy + P + 1 >= W) {
			return false;
		}
		float fx = (float)(bx - (double)ix);
		float fy = (float)(by - (double)iy);
		float w00 = (1.0f - fx) * (1.0f - fy);
		float w10 = fx * (1.0f - fy);
		float w01 = (1.0f - fx) * fy;
		float w11 = fx * fy;

		/* Pass 1: mean offset for zero-mean residual */
		float msum = 0.0f;
		float warped[P * P];
		for (int y = 0; y < P; y++) {
			const float *m0 = mov_buf + (iy + y) * W + ix;
			const float *m1 = m0 + W;
			for (int x = 0; x < P; x++) {
				float val = w00 * m0[x] + w10 * m0[x + 1] + w01 * m1[x] + w11 * m1[x + 1];
				warped[y * P + x] = val;
				msum += val;
			}
		}
		float dm = (msum / (float)(P * P)) - rmean;
		double rx_sum = 0.0, ry_sum = 0.0;
		float mad_sum = 0.0f;
		for (int y = 0; y < P; y++) {
			for (int x = 0; x < P; x++) {
				float err = (warped[y * P + x] - dm) - ref_buf[(y + 1) * (P + 2) + (x + 1)];
				mad_sum += fabsf(err);
				rx_sum += (double)err * (double)gx[y * P + x];
				ry_sum += (double)err * (double)gy[y * P + x];
			}
		}
		final_mad = mad_sum / (float)(P * P);
		/* Notice: mov(x + u, y + v) ~= ref(x, y) => mov(x+u+du) ~= mov(x+u) + gx*du => gx*du = ref - mov = -err */
		double du = -(syy * rx_sum - sxy * ry_sum) * inv_det;
		double dv = -(-sxy * rx_sum + sxx * ry_sum) * inv_det;
		if (!isfinite(du) || !isfinite(dv)) {
			return false;
		}
		if (du > 2.5) du = 2.5; else if (du < -2.5) du = -2.5;
		if (dv > 2.5) dv = 2.5; else if (dv < -2.5) dv = -2.5;
		u += du;
		v += dv;
		if (fabs(u) > (double)(PAD - 2) || fabs(v) > (double)(PAD - 2)) {
			return false;
		}
		if (fabs(du) < 0.015 && fabs(dv) < 0.015) {
			break;
		}
	}
	if (final_mad > 22.0f) {
		return false;
	}
	*dx_full_io = 2.0 * ((double)init_dx + u);
	*dy_full_io = 2.0 * ((double)init_dy + v);
	return true;
}

bool
spg4_estimate_centered_homography(const uint8_t *ref_raw10, const uint8_t *mov_raw10,
    const uint8_t *ref_ds16, const uint8_t *mov_ds16,
    uint32_t raw_w, uint32_t raw_h, uint32_t raw_stride,
    double out_h9[9], float *mean_shift_px_out, float *inlier_ratio_out)
{
	if (out_h9 == NULL) {
		return false;
	}
	out_h9[0] = 1.0; out_h9[1] = 0.0; out_h9[2] = 0.0;
	out_h9[3] = 0.0; out_h9[4] = 1.0; out_h9[5] = 0.0;
	out_h9[6] = 0.0; out_h9[7] = 0.0; out_h9[8] = 0.0;
	if (mean_shift_px_out != NULL) *mean_shift_px_out = 0.0f;
	if (inlier_ratio_out != NULL) *inlier_ratio_out = 0.0f;

	if (ref_ds16 == NULL || mov_ds16 == NULL || raw_w < 256u || raw_h < 256u) {
		return false;
	}
	uint32_t ds_w = raw_w / 16u;
	uint32_t ds_h = raw_h / 16u;
	if (ds_w < 64u || ds_h < 48u) {
		return false;
	}

	/* 1. Coarse global translation search on DS16 (range +/-8 DS16 px = +/-128 full-res px at 4096x3072) */
	int g_dx = 0, g_dy = 0;
	const int g_sr = (ds_h >= 96u) ? 8 : 4;
	{
		const int pw = (ds_w >= 128u) ? 24 : 12;
		const int ph = (ds_h >= 96u) ? 24 : 12;
		static const float cx_f[5] = { 0.50f, 0.30f, 0.70f, 0.30f, 0.70f };
		static const float cy_f[5] = { 0.50f, 0.32f, 0.32f, 0.68f, 0.68f };
		float best_s = 1e30f;
		for (int dy = -g_sr; dy <= g_sr; dy += 2) {
			for (int dx = -g_sr; dx <= g_sr; dx += 2) {
				float tot = 0.0f;
				for (int k = 0; k < 5; k++) {
					int rx = (int)(cx_f[k] * (float)ds_w) - pw / 2;
					int ry = (int)(cy_f[k] * (float)ds_h) - ph / 2;
					tot += ds16_patch_sad(ref_ds16, mov_ds16, ds_w, rx, ry, rx + dx, ry + dy, pw, ph);
				}
				if (tot < best_s) {
					best_s = tot;
					g_dx = dx;
					g_dy = dy;
				}
			}
		}
		int c_dx = g_dx, c_dy = g_dy;
		for (int dy = c_dy - 1; dy <= c_dy + 1; dy++) {
			for (int dx = c_dx - 1; dx <= c_dx + 1; dx++) {
				if (dx < -g_sr || dx > g_sr || dy < -g_sr || dy > g_sr) continue;
				float tot = 0.0f;
				for (int k = 0; k < 5; k++) {
					int rx = (int)(cx_f[k] * (float)ds_w) - pw / 2;
					int ry = (int)(cy_f[k] * (float)ds_h) - ph / 2;
					tot += ds16_patch_sad(ref_ds16, mov_ds16, ds_w, rx, ry, rx + dx, ry + dy, pw, ph);
				}
				if (tot < best_s) {
					best_s = tot;
					g_dx = dx;
					g_dy = dy;
				}
			}
		}
	}

	/* 2. 8x6 = 48 well-textured tiles: DS16 local block match + DS2 subpixel LK refinement.
	 *    Adaptive dark-scene gradient floor ensures dim indoor scenes retain enough well-spread
	 *    tiles across all 4 quadrants to engage the 8-DOF perspective homography solver. */
	enum { GX = 8, GY = 6, MAX_TILES = GX * GY };
	double tx_c[MAX_TILES], ty_c[MAX_TILES], tdx[MAX_TILES], tdy[MAX_TILES];
	int nvalid = 0;
	const double cx_img = 0.5 * (double)raw_w;
	const double cy_img = 0.5 * (double)raw_h;
	const int tpw = (ds_w >= 128u) ? 16 : 10;
	const int tph = (ds_h >= 96u) ? 16 : 10;
	const int margin = (ds_h >= 96u) ? 12 : 6;
	const int min_cx = margin + tpw / 2;
	const int max_cx = (int)ds_w - margin - tpw / 2;
	const int min_cy = margin + tph / 2;
	const int max_cy = (int)ds_h - margin - tph / 2;

	uint64_t luma_sum = 0u;
	uint32_t luma_cnt = ds_w * ds_h;
	for (uint32_t i = 0; i < luma_cnt; i += 4u) {
		luma_sum += ref_ds16[i];
	}
	float mean_ds16 = (luma_cnt > 0u) ? ((float)luma_sum / (float)((luma_cnt + 3u) / 4u)) : 64.0f;
	const float grad_thr = (mean_ds16 < 50.0f) ? 1.1f : 1.8f;

	for (int gy = 0; gy < GY; gy++) {
		int cy_ds = min_cy + gy * (max_cy - min_cy) / (GY - 1);
		for (int gx = 0; gx < GX; gx++) {
			int cx_ds = min_cx + gx * (max_cx - min_cx) / (GX - 1);
			int rx0 = cx_ds - tpw / 2;
			int ry0 = cy_ds - tph / 2;
			if (rx0 < margin || ry0 < margin || rx0 + tpw + margin > (int)ds_w || ry0 + tph + margin > (int)ds_h) {
				continue;
			}
			/* Check tile texture strength on DS16 */
			uint32_t gsum = 0u;
			for (int y = 1; y < tph - 1; y++) {
				const uint8_t *r = ref_ds16 + (size_t)(ry0 + y) * ds_w + rx0;
				for (int x = 1; x < tpw - 1; x++) {
					int dh = (int)r[x + 1] - (int)r[x - 1];
					int dv = (int)r[x + (int)ds_w] - (int)r[x - (int)ds_w];
					gsum += (uint32_t)(dh < 0 ? -dh : dh) + (uint32_t)(dv < 0 ? -dv : dv);
				}
			}
			float mean_grad = (float)gsum / (float)((tpw - 2) * (tph - 2) * 2);
			if (mean_grad < grad_thr) {
				continue;
			}

			/* Local +/-3 DS16 search around (g_dx, g_dy) */
			float grid[7][7];
			float best_sad = 1e30f;
			int bix = 3, biy = 3;
			for (int iy = 0; iy < 7; iy++) {
				int dy = g_dy + iy - 3;
				for (int ix = 0; ix < 7; ix++) {
					int dx = g_dx + ix - 3;
					int mx0 = rx0 + dx, my0 = ry0 + dy;
					if (mx0 < 0 || my0 < 0 || mx0 + tpw > (int)ds_w || my0 + tph > (int)ds_h) {
						grid[iy][ix] = 1e9f;
						continue;
					}
					float s = ds16_patch_sad(ref_ds16, mov_ds16, ds_w, rx0, ry0, mx0, my0, tpw, tph);
					grid[iy][ix] = s;
					if (s < best_sad) {
						best_sad = s;
						bix = ix;
						biy = iy;
					}
				}
			}
			if (best_sad > 35.0f) {
				continue;
			}
			double dxs = (double)(g_dx + bix - 3);
			double dys = (double)(g_dy + biy - 3);
			if (bix > 0 && bix < 6) {
				double a = grid[biy][bix - 1], b = grid[biy][bix], c = grid[biy][bix + 1];
				double den = a - 2.0 * b + c;
				if (den > 1e-6) {
					double d = 0.5 * (a - c) / den;
					if (d > -0.5 && d < 0.5) dxs += d;
				}
			}
			if (biy > 0 && biy < 6) {
				double a = grid[biy - 1][bix], b = grid[biy][bix], c = grid[biy + 1][bix];
				double den = a - 2.0 * b + c;
				if (den > 1e-6) {
					double d = 0.5 * (a - c) / den;
					if (d > -0.5 && d < 0.5) dys += d;
				}
			}

			double dx_full = dxs * 16.0;
			double dy_full = dys * 16.0;
			if (ref_raw10 != NULL && mov_raw10 != NULL && raw_stride >= (raw_w * 5u) / 4u) {
				/* Refine directly on RAW10 DS2 green channel for < 0.10 px subpixel precision! */
				if (!refine_tile_ds2_lk(ref_raw10, mov_raw10, raw_w, raw_h, raw_stride,
				    cx_ds * 8, cy_ds * 8, &dx_full, &dy_full)) {
					continue;
				}
			}

			tx_c[nvalid] = (double)cx_ds * 16.0 + 8.0 - cx_img;
			ty_c[nvalid] = (double)cy_ds * 16.0 + 8.0 - cy_img;
			tdx[nvalid] = dx_full;
			tdy[nvalid] = dy_full;
			nvalid++;
		}
	}

	if (nvalid < 3) {
		return false;
	}

	/* 3. Deterministic RANSAC 4-DOF similarity prefilter: allow up to 4.5px residual so close-range
	 *    perspective pitch/yaw shear (~3.5px) stays in the inlier set for the 8-DOF IRLS solver! */
	int best_inliers = -1;
	double best_err_sum = 1e30;
	double best_sim[4] = { 1.0, 0.0, 0.0, 0.0 }; /* (a, b, tx, ty): x' = a*x - b*y + tx, y' = b*x + a*y + ty */
	const double inlier_thr = (ref_raw10 != NULL) ? 4.5 : 8.0;
	const double min_pair_d2 = 0.04 * (double)raw_w * (double)raw_w;
	int trials = 0;
	for (int i = 0; i < nvalid && trials < 120; i++) {
		for (int j = i + 1; j < nvalid && trials < 120; j++) {
			double dxx = tx_c[j] - tx_c[i];
			double dyy = ty_c[j] - ty_c[i];
			double d2 = dxx * dxx + dyy * dyy;
			if (d2 < min_pair_d2) continue; /* require well-separated pair (>= 0.2*W apart) */
			trials++;
			double px0 = tx_c[i] + tdx[i], py0 = ty_c[i] + tdy[i];
			double px1 = tx_c[j] + tdx[j], py1 = ty_c[j] + tdy[j];
			double udx = px1 - px0, udy = py1 - py0;
			double a = (dxx * udx + dyy * udy) / d2;
			double b = (dxx * udy - dyy * udx) / d2;
			if (fabs(a - 1.0) > 0.05 || fabs(b) > 0.05) continue;
			double tx = px0 - (a * tx_c[i] - b * ty_c[i]);
			double ty = py0 - (b * tx_c[i] + a * ty_c[i]);

			int cnt = 0;
			double esum = 0.0;
			for (int k = 0; k < nvalid; k++) {
				double ex = (a * tx_c[k] - b * ty_c[k] + tx) - (tx_c[k] + tdx[k]);
				double ey = (b * tx_c[k] + a * ty_c[k] + ty) - (ty_c[k] + tdy[k]);
				double e = hypot(ex, ey);
				if (e <= inlier_thr) {
					cnt++;
					esum += e;
				}
			}
			if (cnt > best_inliers || (cnt == best_inliers && esum < best_err_sum)) {
				best_inliers = cnt;
				best_err_sum = esum;
				best_sim[0] = a; best_sim[1] = b; best_sim[2] = tx; best_sim[3] = ty;
			}
		}
	}

	if (best_inliers < 3) {
		return false;
	}
	float ratio = (float)best_inliers / (float)nvalid;
	if (inlier_ratio_out != NULL) {
		*inlier_ratio_out = ratio;
	}
	if (nvalid >= 6 && ratio < 0.30f) {
		return false;
	}

	/* Collect inlier weights for IRLS refinement */
	double w_in[MAX_TILES];
	int nin = 0;
	for (int k = 0; k < nvalid; k++) {
		double ex = (best_sim[0] * tx_c[k] - best_sim[1] * ty_c[k] + best_sim[2]) - (tx_c[k] + tdx[k]);
		double ey = (best_sim[1] * tx_c[k] + best_sim[0] * ty_c[k] + best_sim[3]) - (ty_c[k] + tdy[k]);
		double e = hypot(ex, ey);
		if (e <= inlier_thr * 1.35) {
			w_in[k] = 1.0;
			nin++;
		} else {
			w_in[k] = 0.0;
		}
	}
	if (nin < 3) {
		return false;
	}

	/* 4. IRLS Centered Homography (8-DOF when >= 8 well-spread inliers, else 4-DOF Similarity) */
	double H[9] = { best_sim[0], -best_sim[1], best_sim[2], best_sim[1], best_sim[0], best_sim[3], 0.0, 0.0, 0.0 };
	if (nin >= 8) {
		/* Solve normalized 8-DOF homography with gentle Tikhonov prior on perspective (h20, h21) */
		const double S = 0.5 * (double)raw_w; /* normalize coords to [-1, +1] for rock-solid condition number! */
		double hn[8] = {
			H[0], H[1], H[2] / S,
			H[3], H[4], H[5] / S,
			H[6] * S, H[7] * S
		};
		for (int it = 0; it < 3; it++) {
			double ATA[8][8];
			double ATb[8];
			memset(ATA, 0, sizeof(ATA));
			memset(ATb, 0, sizeof(ATb));
			for (int k = 0; k < nvalid; k++) {
				if (w_in[k] <= 0.0) continue;
				double x = tx_c[k] / S, y = ty_c[k] / S;
				double xp = (tx_c[k] + tdx[k]) / S, yp = (ty_c[k] + tdy[k]) / S;
				double wt = w_in[k];
				if (it > 0) {
					double den = hn[6] * x + hn[7] * y + 1.0;
					double ex = ((hn[0] * x + hn[1] * y + hn[2]) / den - xp) * S;
					double ey = ((hn[3] * x + hn[4] * y + hn[5]) / den - yp) * S;
					double e = hypot(ex, ey);
					if (e > 1.0) wt /= e; /* Huber M-estimator */
				}
				double row_x[8] = { x, y, 1.0, 0.0, 0.0, 0.0, -x * xp, -y * xp };
				double row_y[8] = { 0.0, 0.0, 0.0, x, y, 1.0, -x * yp, -y * yp };
				for (int r = 0; r < 8; r++) {
					ATb[r] += wt * (row_x[r] * xp + row_y[r] * yp);
					for (int c = 0; c < 8; c++) {
						ATA[r][c] += wt * (row_x[r] * row_x[c] + row_y[r] * row_y[c]);
					}
				}
			}
			/* Gentle Tikhonov damping on perspective terms prevents corner blow-up on planar scenes */
			ATA[6][6] += 1e-3;
			ATA[7][7] += 1e-3;
			double sol[8];
			if (!solve_linear_NxN(8, ATA, ATb, sol)) {
				break;
			}
			memcpy(hn, sol, sizeof(hn));
		}
		H[0] = hn[0]; H[1] = hn[1]; H[2] = hn[2] * S;
		H[3] = hn[3]; H[4] = hn[4]; H[5] = hn[5] * S;
		H[6] = hn[6] / S; H[7] = hn[7] / S; H[8] = 0.0;
	} else {
		/* Clean least-squares 4-DOF Similarity over all inliers */
		double ATA[4][8], ATb[8], sol[8];
		memset(ATA, 0, sizeof(ATA));
		memset(ATb, 0, sizeof(ATb));
		for (int k = 0; k < nvalid; k++) {
			if (w_in[k] <= 0.0) continue;
			double x = tx_c[k], y = ty_c[k];
			double xp = x + tdx[k], yp = y + tdy[k];
			double rx[4] = { x, -y, 1.0, 0.0 };
			double ry[4] = { y,  x, 0.0, 1.0 };
			for (int r = 0; r < 4; r++) {
				ATb[r] += rx[r] * xp + ry[r] * yp;
				for (int c = 0; c < 4; c++) {
					ATA[r][c] += rx[r] * rx[c] + ry[r] * ry[c];
				}
			}
		}
		double A8[8][8];
		memset(A8, 0, sizeof(A8));
		for (int r = 0; r < 4; r++) {
			for (int c = 0; c < 4; c++) A8[r][c] = ATA[r][c];
		}
		if (solve_linear_NxN(4, A8, ATb, sol)) {
			H[0] = sol[0]; H[1] = -sol[1]; H[2] = sol[2];
			H[3] = sol[1]; H[4] =  sol[0]; H[5] = sol[3];
			H[6] = 0.0;    H[7] =  0.0;    H[8] = 0.0;
		}
	}

	/* 5. Strict physical sanity bounds: reject wild distortions / whip-pan blur */
	double shift = hypot(H[2], H[5]);
	if (mean_shift_px_out != NULL) {
		*mean_shift_px_out = (float)shift;
	}
	if (!isfinite(shift) || shift > 80.0 ||
	    fabs(H[0] - 1.0) > 0.04 || fabs(H[4] - 1.0) > 0.04 ||
	    fabs(H[1]) > 0.04 || fabs(H[3]) > 0.04 ||
	    fabs(H[6]) > 2.0e-5 || fabs(H[7]) > 2.0e-5) {
		return false;
	}

	for (int i = 0; i < 8; i++) {
		out_h9[i] = H[i];
	}
	out_h9[8] = 0.0; /* Titan 980 ICA1 adds implicit +1.0 to h22 */
	return true;
}

/* ---- Live iOS /dev/redwood-spectra Execution Engine ----------------------------------------- */

#ifndef CAMERA_ISP_SPECTRA_HOST_TEST

#define SPG3_DEFAULT_PATH      "/redwood/fw/spectra_golden_p3.bin"
#define SPG4_DEFAULT_PATH_Z    "/redwood/fw/spectra_mfnr_p5.spg4.z"
#define SPG4_DEFAULT_PATH_RAW  "/redwood/fw/spectra_mfnr_p5.spg4"
#define SPECTRA_RW_CHUNK       (4u * 1024u * 1024u)

enum sp_hw_mode {
	SP_MODE_NONE = 0,
	SP_MODE_SPG3 = 1,
	SP_MODE_SPG4 = 2,
};

struct spectra_session {
	pthread_mutex_t  lock;
	bool             disabled;
	bool             blob_loaded;
	uint8_t         *blob_mem;
	size_t           blob_size;
	struct spg3_parsed spg3;

	bool             spg4_disabled;
	bool             spg4_loaded;
	uint8_t         *spg4_mem;
	size_t           spg4_size;
	struct spg4_parsed spg4;

	enum sp_hw_mode  hw_mode;
	int              fd;
	uint32_t         kern_buf_id[SPG4_MAX_BUFS];
	uint32_t         kern_iova[SPG4_MAX_BUFS];
	uint32_t         kern_msize[SPG4_MAX_BUFS];
	uint32_t         fw_handles[SPG4_MAX_CTXS];
	uint32_t         fw_handle_core[SPG4_MAX_CTXS];
	uint32_t         fw_handle_type[SPG4_MAX_CTXS];
	uint32_t         active_preset;
	uint32_t         active_adrc_preset;
	uint64_t         frames_done;
	uint8_t         *nv12_bounce;
	size_t           nv12_bounce_sz;
};

static struct spectra_session g_sp = {
	.lock = PTHREAD_MUTEX_INITIALIZER,
	.fd = -1,
};

static bool
spectra_isp_kill_switch_off(void)
{
	const char *env = getenv("REDWOOD_SPECTRA_ISP");
	if (env != NULL && env[0] == '0') {
		return true;
	}
	int kfd = open("/private/var/tmp/redwood_spectra_isp", O_RDONLY);
	if (kfd >= 0) {
		char b[8] = { 0 };
		ssize_t n = read(kfd, b, sizeof(b) - 1);
		close(kfd);
		if (n > 0 && b[0] == '0') {
			return true;
		}
	}
	return false;
}

static bool
spectra_mfnr_kill_switch_off(void)
{
	if (spectra_isp_kill_switch_off()) {
		return true;
	}
	const char *env = getenv("REDWOOD_SPECTRA_MFNR");
	if (env != NULL && env[0] == '0') {
		return true;
	}
	int kfd = open("/private/var/tmp/redwood_spectra_mfnr", O_RDONLY);
	if (kfd >= 0) {
		char b[8] = { 0 };
		ssize_t n = read(kfd, b, sizeof(b) - 1);
		close(kfd);
		if (n > 0 && b[0] == '0') {
			return true;
		}
	}
	return false;
}

static const char *
sp_resolve_spg4_path(void)
{
	const char *env = getenv("REDWOOD_SPECTRA_SPG4");
	if (env != NULL && env[0] != '\0') {
		return env;
	}
	if (access(SPG4_DEFAULT_PATH_Z, R_OK) == 0) {
		return SPG4_DEFAULT_PATH_Z;
	}
	if (access(SPG4_DEFAULT_PATH_RAW, R_OK) == 0) {
		return SPG4_DEFAULT_PATH_RAW;
	}
	return NULL;
}

bool
isp_spectra_mfnr_available(void)
{
	if (spectra_mfnr_kill_switch_off()) {
		return false;
	}
	pthread_mutex_lock(&g_sp.lock);
	bool ok = !g_sp.spg4_disabled && (g_sp.spg4_loaded || sp_resolve_spg4_path() != NULL);
	pthread_mutex_unlock(&g_sp.lock);
	return ok;
}

static int
sp_buf_write(int fd, uint32_t buf_id, uint32_t offset, const void *src, uint32_t len)
{
	const uint8_t *p = (const uint8_t *)src;
	uint32_t done = 0;
	while (done < len) {
		uint32_t chunk = (len - done > SPECTRA_RW_CHUNK) ? SPECTRA_RW_CHUNK : (len - done);
		struct spectra_buf_rw_req rw;
		memset(&rw, 0, sizeof(rw));
		rw.buf_id = buf_id;
		rw.offset = offset + done;
		rw.length = chunk;
		rw.user_ptr = (uint64_t)(uintptr_t)(p + done);
		if (ioctl(fd, SPECTRA_IOC_BUF_WRITE, &rw) != 0) {
			return -1;
		}
		done += chunk;
	}
	return 0;
}

static int
sp_buf_read(int fd, uint32_t buf_id, uint32_t offset, void *dst, uint32_t len)
{
	uint8_t *p = (uint8_t *)dst;
	uint32_t done = 0;
	while (done < len) {
		uint32_t chunk = (len - done > SPECTRA_RW_CHUNK) ? SPECTRA_RW_CHUNK : (len - done);
		struct spectra_buf_rw_req rw;
		memset(&rw, 0, sizeof(rw));
		rw.buf_id = buf_id;
		rw.offset = offset + done;
		rw.length = chunk;
		rw.user_ptr = (uint64_t)(uintptr_t)(p + done);
		if (ioctl(fd, SPECTRA_IOC_BUF_READ, &rw) != 0) {
			return -1;
		}
		done += chunk;
	}
	return 0;
}

static int
sp_write_u32(int fd, uint32_t buf_id, uint32_t offset, uint32_t val)
{
	return sp_buf_write(fd, buf_id, offset, &val, sizeof(val));
}

static bool
sp_load_blob_locked(void)
{
	if (g_sp.blob_loaded) {
		return true;
	}
	const char *path = getenv("REDWOOD_SPECTRA_SPG3");
	if (path == NULL || path[0] == '\0') {
		path = SPG3_DEFAULT_PATH;
	}
	FILE *fp = fopen(path, "rb");
	if (fp == NULL) {
		redwood_camera_say("spectra: cannot open %s (%s); using GPU ISP fallback", path, strerror(errno));
		g_sp.disabled = true;
		return false;
	}
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		g_sp.disabled = true;
		return false;
	}
	long sz = ftell(fp);
	if (sz <= (long)sizeof(struct spg3_header) || sz > 16L * 1024L * 1024L) {
		fclose(fp);
		redwood_camera_say("spectra: invalid SPG3 size %ld at %s", sz, path);
		g_sp.disabled = true;
		return false;
	}
	rewind(fp);
	uint8_t *mem = (uint8_t *)malloc((size_t)sz);
	if (mem == NULL) {
		fclose(fp);
		return false;
	}
	if (fread(mem, 1, (size_t)sz, fp) != (size_t)sz) {
		free(mem);
		fclose(fp);
		g_sp.disabled = true;
		return false;
	}
	fclose(fp);

	if (!spg3_parse_and_validate(mem, (size_t)sz, &g_sp.spg3)) {
		free(mem);
		redwood_camera_say("spectra: SPG3 validation failed for %s", path);
		g_sp.disabled = true;
		return false;
	}
	g_sp.blob_mem = mem;
	g_sp.blob_size = (size_t)sz;
	g_sp.blob_loaded = true;
	redwood_camera_say("spectra: loaded %s (%zu B, bufs=%u relocs=%u presets=%u dyn=%u fmt=%u %ux%u)",
	    path, g_sp.blob_size, g_sp.spg3.hdr->num_bufs, g_sp.spg3.hdr->num_relocs,
	    g_sp.spg3.hdr->num_presets, g_sp.spg3.hdr->num_dyn_patches,
	    g_sp.spg3.hdr->raw_format, g_sp.spg3.hdr->raw_width, g_sp.spg3.hdr->raw_height);
	return true;
}

static void
sp_teardown_hw_locked(void)
{
	if (g_sp.fd >= 0) {
		for (uint32_t s = 0; s < SPG4_MAX_CTXS; s++) {
			if (g_sp.fw_handles[s] != 0) {
				struct spectra_handle_req dh;
				memset(&dh, 0, sizeof(dh));
				dh.core_id = g_sp.fw_handle_core[s];
				dh.handle_type = g_sp.fw_handle_type[s];
				dh.fw_handle = g_sp.fw_handles[s];
				(void)ioctl(g_sp.fd, SPECTRA_IOC_DESTROY_HANDLE, &dh);
				g_sp.fw_handles[s] = 0;
				g_sp.fw_handle_core[s] = 0;
				g_sp.fw_handle_type[s] = 0;
			}
		}
		for (uint32_t i = 0; i < SPG4_MAX_BUFS; i++) {
			if (g_sp.kern_buf_id[i] != 0) {
				uint32_t bid = g_sp.kern_buf_id[i];
				(void)ioctl(g_sp.fd, SPECTRA_IOC_FREE_BUF, &bid);
				g_sp.kern_buf_id[i] = 0;
				g_sp.kern_iova[i] = 0;
				g_sp.kern_msize[i] = 0;
			}
		}
		uint32_t smask = SPECTRA_CORE_MASK_ALL;
		(void)ioctl(g_sp.fd, SPECTRA_IOC_SHUTDOWN, &smask);
		close(g_sp.fd);
		g_sp.fd = -1;
	}
	if (g_sp.nv12_bounce != NULL) {
		free(g_sp.nv12_bounce);
		g_sp.nv12_bounce = NULL;
		g_sp.nv12_bounce_sz = 0;
	}
	g_sp.hw_mode = SP_MODE_NONE;
	g_sp.active_preset = 0;
	g_sp.active_adrc_preset = 0xffffffffu;
	g_sp.frames_done = 0;
}

static bool
sp_load_spg4_locked(void)
{
	if (g_sp.spg4_loaded) {
		return true;
	}
	if (g_sp.spg4_disabled) {
		return false;
	}
	const char *path = sp_resolve_spg4_path();
	if (path == NULL) {
		g_sp.spg4_disabled = true;
		return false;
	}
	FILE *fp = fopen(path, "rb");
	if (fp == NULL) {
		redwood_camera_say("spectra-mfnr: cannot open %s (%s)", path, strerror(errno));
		g_sp.spg4_disabled = true;
		return false;
	}
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		g_sp.spg4_disabled = true;
		return false;
	}
	long sz = ftell(fp);
	if (sz <= 16L || sz > 32L * 1024L * 1024L) {
		fclose(fp);
		redwood_camera_say("spectra-mfnr: invalid SPG4 file size %ld at %s", sz, path);
		g_sp.spg4_disabled = true;
		return false;
	}
	rewind(fp);
	uint8_t *raw = (uint8_t *)malloc((size_t)sz);
	if (raw == NULL) {
		fclose(fp);
		return false;
	}
	if (fread(raw, 1, (size_t)sz, fp) != (size_t)sz) {
		free(raw);
		fclose(fp);
		g_sp.spg4_disabled = true;
		return false;
	}
	fclose(fp);

	uint8_t *mem = raw;
	size_t mem_sz = (size_t)sz;
	uint32_t magic = 0u;
	memcpy(&magic, raw, sizeof(magic));
	if (magic == SP4Z_MAGIC) {
		uint32_t uncomp_len = 0u, want_crc = 0u;
		memcpy(&uncomp_len, raw + 4, 4);
		memcpy(&want_crc, raw + 8, 4);
		if (uncomp_len < sizeof(struct spg4_header) || uncomp_len > 32u * 1024u * 1024u) {
			free(raw);
			redwood_camera_say("spectra-mfnr: invalid SP4Z uncomp_len=%u at %s", uncomp_len, path);
			g_sp.spg4_disabled = true;
			return false;
		}
		uint8_t *dst = (uint8_t *)malloc(uncomp_len);
		if (dst == NULL) {
			free(raw);
			return false;
		}
		uLongf dlen = (uLongf)uncomp_len;
		int zrc = uncompress(dst, &dlen, raw + 12, (uLong)((size_t)sz - 12u));
		free(raw);
		if (zrc != Z_OK || dlen != (uLongf)uncomp_len) {
			free(dst);
			redwood_camera_say("spectra-mfnr: SP4Z inflate failed zrc=%d (%lu/%u)",
			    zrc, (unsigned long)dlen, uncomp_len);
			g_sp.spg4_disabled = true;
			return false;
		}
		uint32_t got_crc = (uint32_t)crc32(0L, dst, (uInt)uncomp_len);
		if (got_crc != want_crc) {
			free(dst);
			redwood_camera_say("spectra-mfnr: SP4Z crc mismatch (%#x != %#x)", got_crc, want_crc);
			g_sp.spg4_disabled = true;
			return false;
		}
		mem = dst;
		mem_sz = uncomp_len;
	}

	if (!spg4_parse_and_validate(mem, mem_sz, &g_sp.spg4)) {
		free(mem);
		redwood_camera_say("spectra-mfnr: SPG4 validation failed for %s", path);
		g_sp.spg4_disabled = true;
		return false;
	}
	g_sp.spg4_mem = mem;
	g_sp.spg4_size = mem_sz;
	g_sp.spg4_loaded = true;
	redwood_camera_say("spectra-mfnr: loaded %s (%ld B -> %zu B, v%u ctxs=%u stages=%u bufs=%u raw_frames=%u dyn=%u presets=%u deltas=%u)",
	    path, sz, mem_sz, g_sp.spg4.hdr->version, g_sp.spg4.hdr->num_ctxs, g_sp.spg4.hdr->num_stages,
	    g_sp.spg4.hdr->num_bufs, g_sp.spg4.hdr->num_raw_frames, g_sp.spg4.hdr->num_dyn_patches,
	    g_sp.spg4.num_presets, g_sp.spg4.num_deltas);
	return true;
}

static bool
sp_ensure_spg4_ready_locked(void)
{
	if (g_sp.hw_mode == SP_MODE_SPG4 && g_sp.fd >= 0) {
		return true;
	}
	if (!sp_load_spg4_locked()) {
		return false;
	}
	if (g_sp.hw_mode != SP_MODE_NONE || g_sp.fd >= 0) {
		sp_teardown_hw_locked();
	}
	const struct spg4_parsed *p = &g_sp.spg4;

	int fd = open(SPECTRA_DEVICE_PATH, O_RDWR);
	if (fd < 0) {
		redwood_camera_say("spectra-mfnr: open(%s) failed (%s)", SPECTRA_DEVICE_PATH, strerror(errno));
		return false;
	}
	g_sp.fd = fd;

	struct spectra_boot_req boot;
	memset(&boot, 0, sizeof(boot));
	boot.core_mask = SPECTRA_CORE_MASK_ALL;
	if (ioctl(fd, SPECTRA_IOC_BOOT, &boot) != 0) {
		redwood_camera_say("spectra-mfnr: SPECTRA_IOC_BOOT failed (%s)", strerror(errno));
		sp_teardown_hw_locked();
		return false;
	}

	for (uint32_t i = 0; i < p->hdr->num_bufs; i++) {
		struct spectra_buf_alloc_req ba;
		memset(&ba, 0, sizeof(ba));
		ba.region = p->bufs[i].region;
		ba.size = p->bufs[i].alloc_size;
		ba.flags = 0u;
		if (ioctl(fd, SPECTRA_IOC_ALLOC_BUF, &ba) != 0) {
			redwood_camera_say("spectra-mfnr: ALLOC_BUF[%u] reg=%u sz=%u failed (%s)",
			    i, ba.region, ba.size, strerror(errno));
			sp_teardown_hw_locked();
			return false;
		}
		g_sp.kern_buf_id[i] = ba.buf_id;
		g_sp.kern_iova[i] = ba.iova;
		g_sp.kern_msize[i] = ba.mapped_size;

		for (uint32_t k = 0; k < p->bufs[i].init_num_chunks; k++) {
			const struct spg4_chunk_desc *ch = &p->chunks[p->bufs[i].init_first_chunk + k];
			if (sp_buf_write(fd, g_sp.kern_buf_id[ch->buf_id], ch->dst_offset,
			    p->blob + ch->file_offset, ch->length) != 0) {
				redwood_camera_say("spectra-mfnr: init chunk write failed on buf[%u]", i);
				sp_teardown_hw_locked();
				return false;
			}
		}
	}

	for (uint32_t c = 0; c < p->hdr->num_ctxs; c++) {
		const struct spg4_ctx_desc *cd = &p->ctxs[c];
		struct spectra_handle_req h;
		memset(&h, 0, sizeof(h));
		h.core_id = cd->core_id;
		h.handle_type = cd->handle_type;
		if (ioctl(fd, SPECTRA_IOC_CREATE_HANDLE, &h) != 0 || h.fw_handle == 0) {
			redwood_camera_say("spectra-mfnr: ctx %u CREATE_HANDLE failed (errno=%d err=%#x)",
			    c, errno, h.err_type);
			sp_teardown_hw_locked();
			return false;
		}
		g_sp.fw_handles[c] = h.fw_handle;
		g_sp.fw_handle_core[c] = cd->core_id;
		g_sp.fw_handle_type[c] = cd->handle_type;

		struct spectra_config_io_req cio;
		memset(&cio, 0, sizeof(cio));
		cio.core_id = cd->core_id;
		cio.fw_handle = h.fw_handle;
		cio.config_iova = g_sp.kern_iova[cd->config_io_buf_id];
		cio.config_size = cd->config_io_size;
		cio.flags = (cd->config_io_size > 0) ? SPECTRA_CFGIO_FLAG_WRAP_MEM_MAP : 0u;
		cio.timeout_ms = 5000u;
		if (ioctl(fd, SPECTRA_IOC_CONFIG_IO, &cio) != 0 || cio.err_type != 0) {
			redwood_camera_say("spectra-mfnr: ctx %u CONFIG_IO failed (errno=%d err=%#x fsr=%#x)",
			    c, errno, cio.err_type, cio.smmu_fsr);
			sp_teardown_hw_locked();
			return false;
		}
	}

	size_t need_nv12 = (size_t)p->hdr->raw_width * (size_t)p->hdr->raw_height * 3u / 2u;
	g_sp.nv12_bounce = (uint8_t *)malloc(need_nv12);
	if (g_sp.nv12_bounce == NULL) {
		sp_teardown_hw_locked();
		return false;
	}
	g_sp.nv12_bounce_sz = need_nv12;
	g_sp.frames_done = 0u;
	g_sp.hw_mode = SP_MODE_SPG4;
	redwood_camera_say("spectra-mfnr: Titan 980 5F-MFNR dual-ICP session READY (icp0=%#x icp1=%#x ctxs=%u bufs=%u)",
	    boot.fw_version[0], boot.fw_version[1], p->hdr->num_ctxs, p->hdr->num_bufs);
	return true;
}

static int
sp_apply_spg4_stage_preset_locked(uint32_t st_i, uint32_t preset_idx)
{
	const struct spg4_parsed *p = &g_sp.spg4;
	if (p->presets == NULL || p->deltas == NULL || preset_idx >= p->num_presets) {
		return 0;
	}
	const struct spg3_preset_desc *pr = &p->presets[preset_idx];
	for (uint32_t i = 0u; i < pr->num_deltas; i++) {
		const struct spg4_preset_delta_desc *dl = &p->deltas[pr->first_delta + i];
		if (dl->stage_idx != st_i) {
			continue;
		}
		if (sp_buf_write(g_sp.fd, g_sp.kern_buf_id[dl->buf_id], dl->dst_offset,
		    p->blob + dl->file_offset, dl->length) != 0) {
			return -1;
		}
	}
	return 0;
}

static int
sp_apply_spg4_stage_dyn_locked(uint32_t st_i, const struct spg3_3a_params *a,
    const uint32_t ica_mats[SPG4_MAX_RAW_FRAMES][9])
{
	const struct spg4_parsed *p = &g_sp.spg4;
	if (p->hdr->num_dyn_patches == 0u || p->dyn_patches == NULL) {
		return 0;
	}
	uint32_t r_q10 = spg3_encode_wb_q10(a->r_gain);
	uint32_t g_q10 = spg3_encode_wb_q10(a->g_gain);
	uint32_t b_q10 = spg3_encode_wb_q10(a->b_gain);
	uint32_t r_q12 = spg3_encode_wb_q12(a->r_gain);
	uint32_t g_q12 = spg3_encode_wb_q12(a->g_gain);
	uint32_t b_q12 = spg3_encode_wb_q12(a->b_gain);
	uint32_t inv_r_q12 = spg3_encode_inv_wb_q12(a->r_gain);
	uint32_t inv_b_q12 = spg3_encode_inv_wb_q12(a->b_gain);
	uint32_t dg_q10 = spg3_encode_dg_q10(a->digital_gain);
	uint32_t dg_packed = (dg_q10 << 16) | dg_q10;
	uint32_t ccm_regs[6];
	if (a->has_ccm) {
		spg3_encode_ccm_q7(a->ccm, ccm_regs);
	}

	for (uint32_t i = 0; i < p->hdr->num_dyn_patches; i++) {
		const struct spg4_dyn_patch_desc *dp = &p->dyn_patches[i];
		if (dp->stage_idx != st_i) {
			continue;
		}
		uint32_t kbid = g_sp.kern_buf_id[dp->buf_id];
		uint32_t val = 0u;
		switch (dp->kind) {
		case SPG3_DYN_OFE_WB_G_Q10:     val = g_q10; break;
		case SPG3_DYN_OFE_WB_B_Q10:     val = b_q10; break;
		case SPG3_DYN_OFE_WB_R_Q10:     val = r_q10; break;
		case SPG3_DYN_OFE_WB_GB_Q12:    val = (g_q12 << 16) | b_q12; break;
		case SPG3_DYN_OFE_WB_R_HI_Q12:  val = (r_q12 << 16); break;
		case SPG3_DYN_OFE_WB_R_Q12:     val = r_q12; break;
		case SPG3_DYN_OFE_WB_B_Q12:     val = b_q12; break;
		case SPG3_DYN_OFE_WB_INV_R_Q12: val = inv_r_q12; break;
		case SPG3_DYN_OFE_WB_INV_B_Q12: val = inv_b_q12; break;
		case SPG3_DYN_OFE_DG_Q10:       val = dg_packed; break;
		case SPG3_DYN_IPE_CCM_6REGS:
			if (a->has_ccm) {
				if (sp_buf_write(g_sp.fd, kbid, dp->offset, ccm_regs, sizeof(ccm_regs)) != 0) {
					return -1;
				}
			}
			continue;
		case SPG4_DYN_ICA1_MAT9:
			if (dp->aux < SPG4_MAX_RAW_FRAMES) {
				if (sp_buf_write(g_sp.fd, kbid, dp->offset, ica_mats[dp->aux], 9u * sizeof(uint32_t)) != 0) {
					return -1;
				}
			}
			continue;
		default:
			continue;
		}
		if (sp_write_u32(g_sp.fd, kbid, dp->offset, val) != 0) {
			return -1;
		}
	}
	return 0;
}

static int
sp_apply_relocs_for_buf_locked(uint32_t target_buf_id, bool all_bufs)
{
	const struct spg3_parsed *p = &g_sp.spg3;
	for (uint32_t r = 0; r < p->hdr->num_relocs; r++) {
		const struct spg3_reloc_desc *rl = &p->relocs[r];
		if (!all_bufs && rl->dst_buf_id != target_buf_id) {
			continue;
		}
		uint64_t addr = (uint64_t)g_sp.kern_iova[rl->src_buf_id] + (uint64_t)rl->src_offset;
		uint32_t val = rl->shift8 ? (uint32_t)(addr >> 8) : (uint32_t)addr;
		if (sp_write_u32(g_sp.fd, g_sp.kern_buf_id[rl->dst_buf_id], rl->dst_offset, val) != 0) {
			return -1;
		}
	}
	return 0;
}

static int
sp_upload_buf_chunks_locked(uint32_t bid)
{
	const struct spg3_parsed *p = &g_sp.spg3;
	const struct spg3_buf_desc *bd = &p->bufs[bid];
	for (uint32_t c = 0; c < bd->num_chunks; c++) {
		const struct spg3_chunk_desc *ch = &p->chunks[bd->first_chunk + c];
		if (sp_buf_write(g_sp.fd, g_sp.kern_buf_id[bid], ch->dst_offset,
		    p->blob + ch->file_offset, ch->length) != 0) {
			return -1;
		}
	}
	return 0;
}

static bool
sp_ensure_hw_ready_locked(void)
{
	if (g_sp.hw_mode == SP_MODE_SPG3 && g_sp.fd >= 0) {
		return true;
	}
	if (!sp_load_blob_locked()) {
		return false;
	}
	if (g_sp.hw_mode != SP_MODE_NONE || g_sp.fd >= 0) {
		sp_teardown_hw_locked();
	}
	const struct spg3_parsed *p = &g_sp.spg3;

	int fd = open(SPECTRA_DEVICE_PATH, O_RDWR);
	if (fd < 0) {
		redwood_camera_say("spectra: open(%s) failed (%s)", SPECTRA_DEVICE_PATH, strerror(errno));
		return false;
	}
	g_sp.fd = fd;

	struct spectra_boot_req boot;
	memset(&boot, 0, sizeof(boot));
	boot.core_mask = SPECTRA_CORE_MASK_ALL;
	if (ioctl(fd, SPECTRA_IOC_BOOT, &boot) != 0) {
		redwood_camera_say("spectra: SPECTRA_IOC_BOOT failed (%s)", strerror(errno));
		sp_teardown_hw_locked();
		return false;
	}

	for (uint32_t i = 0; i < p->hdr->num_bufs; i++) {
		struct spectra_buf_alloc_req ba;
		memset(&ba, 0, sizeof(ba));
		ba.region = p->bufs[i].region;
		ba.size = p->bufs[i].alloc_size;
		ba.flags = 0u;
		if (ioctl(fd, SPECTRA_IOC_ALLOC_BUF, &ba) != 0) {
			redwood_camera_say("spectra: ALLOC_BUF[%u] reg=%u sz=%u failed (%s)",
			    i, ba.region, ba.size, strerror(errno));
			sp_teardown_hw_locked();
			return false;
		}
		g_sp.kern_buf_id[i] = ba.buf_id;
		g_sp.kern_iova[i] = ba.iova;
		g_sp.kern_msize[i] = ba.mapped_size;
	}

	for (uint32_t i = 0; i < p->hdr->num_bufs; i++) {
		if (sp_upload_buf_chunks_locked(i) != 0) {
			redwood_camera_say("spectra: chunk upload failed on buf[%u]", i);
			sp_teardown_hw_locked();
			return false;
		}
	}
	if (sp_apply_relocs_for_buf_locked(0u, true) != 0) {
		redwood_camera_say("spectra: initial reloc apply failed");
		sp_teardown_hw_locked();
		return false;
	}

	/* Create firmware handles & run one-time CONFIG_IO for OFE (icp1) and IPE680 (icp0). */
	for (uint32_t s = 0; s < p->hdr->num_stages; s++) {
		const struct spg3_stage_desc *st = &p->stages[s];
		struct spectra_handle_req h;
		memset(&h, 0, sizeof(h));
		h.core_id = st->core_id;
		h.handle_type = st->handle_type;
		if (ioctl(fd, SPECTRA_IOC_CREATE_HANDLE, &h) != 0 || h.fw_handle == 0) {
			redwood_camera_say("spectra: stage %u CREATE_HANDLE failed (errno=%d err=%#x)",
			    s, errno, h.err_type);
			sp_teardown_hw_locked();
			return false;
		}
		g_sp.fw_handles[s] = h.fw_handle;
		g_sp.fw_handle_core[s] = st->core_id;
		g_sp.fw_handle_type[s] = st->handle_type;

		struct spectra_config_io_req cio;
		memset(&cio, 0, sizeof(cio));
		cio.core_id = st->core_id;
		cio.fw_handle = h.fw_handle;
		cio.config_iova = g_sp.kern_iova[st->config_io_buf_id];
		cio.config_size = st->config_io_size;
		cio.flags = (st->config_io_size > 0) ? SPECTRA_CFGIO_FLAG_WRAP_MEM_MAP : 0u;
		cio.timeout_ms = 5000u;
		if (ioctl(fd, SPECTRA_IOC_CONFIG_IO, &cio) != 0 || cio.err_type != 0) {
			redwood_camera_say("spectra: stage %u CONFIG_IO failed (errno=%d err=%#x fsr=%#x)",
			    s, errno, cio.err_type, cio.smmu_fsr);
			sp_teardown_hw_locked();
			return false;
		}
	}

	size_t need_nv12 = (size_t)p->hdr->nv12_uv_offset +
	    (size_t)p->hdr->nv12_stride * (size_t)(p->hdr->raw_height / 2u);
	g_sp.nv12_bounce = (uint8_t *)malloc(need_nv12);
	if (g_sp.nv12_bounce == NULL) {
		sp_teardown_hw_locked();
		return false;
	}
	g_sp.nv12_bounce_sz = need_nv12;
	g_sp.active_preset = 0u;
	g_sp.active_adrc_preset = 0xffffffffu;
	g_sp.frames_done = 0u;
	g_sp.hw_mode = SP_MODE_SPG3;
	redwood_camera_say("spectra: Titan 980 1F dual-ICP session READY (icp0=%#x icp1=%#x hdl_ofe=%#x hdl_ipe=%#x)",
	    boot.fw_version[0], boot.fw_version[1], g_sp.fw_handles[0], g_sp.fw_handles[1]);
	return true;
}

static int
sp_apply_preset_deltas_locked(uint32_t preset_idx)
{
	const struct spg3_parsed *p = &g_sp.spg3;
	if (preset_idx >= p->hdr->num_presets) {
		return 0;
	}
	const struct spg3_preset_desc *pr = &p->presets[preset_idx];
	for (uint32_t i = 0; i < pr->num_deltas; i++) {
		const struct spg3_delta_desc *dl = &p->deltas[pr->first_delta + i];
		if (sp_buf_write(g_sp.fd, g_sp.kern_buf_id[dl->buf_id], dl->dst_offset,
		    p->blob + dl->file_offset, dl->length) != 0) {
			return -1;
		}
	}
	return 0;
}

static int
sp_apply_dyn_3a_locked(const struct spg3_3a_params *a)
{
	const struct spg3_parsed *p = &g_sp.spg3;
	uint32_t r_q10 = spg3_encode_wb_q10(a->r_gain);
	uint32_t g_q10 = spg3_encode_wb_q10(a->g_gain);
	uint32_t b_q10 = spg3_encode_wb_q10(a->b_gain);
	uint32_t r_q12 = spg3_encode_wb_q12(a->r_gain);
	uint32_t g_q12 = spg3_encode_wb_q12(a->g_gain);
	uint32_t b_q12 = spg3_encode_wb_q12(a->b_gain);
	uint32_t inv_r_q12 = spg3_encode_inv_wb_q12(a->r_gain);
	uint32_t inv_b_q12 = spg3_encode_inv_wb_q12(a->b_gain);
	uint32_t dg_q10 = spg3_encode_dg_q10(a->digital_gain);
	uint32_t dg_packed = (dg_q10 << 16) | dg_q10;
	uint32_t ccm_regs[6];
	if (a->has_ccm) {
		spg3_encode_ccm_q7(a->ccm, ccm_regs);
	}
	uint32_t gamma_lut[256];
	if (a->has_drc) {
		spg3_encode_gamma_lut(a->drc, gamma_lut);
	}

	for (uint32_t i = 0; i < p->hdr->num_dyn_patches; i++) {
		const struct spg3_dyn_patch_desc *dp = &p->dyn_patches[i];
		uint32_t kbid = g_sp.kern_buf_id[dp->buf_id];
		uint32_t val = 0u;
		switch (dp->kind) {
		case SPG3_DYN_OFE_WB_G_Q10:     val = g_q10; break;
		case SPG3_DYN_OFE_WB_B_Q10:     val = b_q10; break;
		case SPG3_DYN_OFE_WB_R_Q10:     val = r_q10; break;
		case SPG3_DYN_OFE_WB_GB_Q12:    val = (g_q12 << 16) | b_q12; break;
		case SPG3_DYN_OFE_WB_R_HI_Q12:  val = (r_q12 << 16); break;
		case SPG3_DYN_OFE_WB_R_Q12:     val = r_q12; break;
		case SPG3_DYN_OFE_WB_B_Q12:     val = b_q12; break;
		case SPG3_DYN_OFE_WB_INV_R_Q12: val = inv_r_q12; break;
		case SPG3_DYN_OFE_WB_INV_B_Q12: val = inv_b_q12; break;
		case SPG3_DYN_OFE_DG_Q10:       val = dg_packed; break;
		case SPG3_DYN_IPE_CCM_6REGS:
			if (a->has_ccm) {
				if (sp_buf_write(g_sp.fd, kbid, dp->offset, ccm_regs, sizeof(ccm_regs)) != 0) {
					return -1;
				}
			}
			continue;
		case SPG3_DYN_IPE_GAMMA_256:
			if (a->has_drc) {
				if (sp_buf_write(g_sp.fd, kbid, dp->offset, gamma_lut, sizeof(gamma_lut)) != 0) {
					return -1;
				}
			}
			continue;
		default:
			continue;
		}
		if (sp_write_u32(g_sp.fd, kbid, dp->offset, val) != 0) {
			return -1;
		}
	}
	return 0;
}

bool
isp_spectra_render_still_mfnr_nv12(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *const *raw_frames, uint32_t num_frames,
    uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, double *spectra_ms_out)
{
	if (isp == NULL || f == NULL || raw_frames == NULL || num_frames < 5u ||
	    num_frames > SPG4_MAX_RAW_FRAMES || y == NULL || uv == NULL) {
		return false;
	}
	if (spectra_mfnr_kill_switch_off()) {
		return false;
	}
	if (f->sensor != 1u || f->width != 4096u || f->height != 3072u ||
	    f->stride != 5120u || (f->bayer & 3u) != 0u) {
		return false;
	}
	if (isp->turned || isp->rotate_deg != 0 || (isp->zoom > 1.02f)) {
		return false;
	}
	if (width < 2048u || height < 1536u || width > 4096u || height > 3072u ||
	    (width & 1u) != 0u || (height & 1u) != 0u ||
	    y_stride < width || uv_stride < width) {
		return false;
	}
	for (uint32_t i = 0; i < num_frames; i++) {
		if (raw_frames[i] == NULL) {
			return false;
		}
	}

	static mach_timebase_info_data_t tb;
	if (tb.denom == 0) {
		mach_timebase_info(&tb);
	}
	uint64_t t0 = mach_absolute_time();

	/* 1. Compute DS16 luma, pick sharpest lucky-imaging anchor, & compute subpixel DS2-LK homographies */
	const size_t ds16_sz = (size_t)SPG4_DS16_W * (size_t)SPG4_DS16_H;
	uint8_t *ds16_pool = (uint8_t *)malloc(ds16_sz * (size_t)num_frames);
	if (ds16_pool == NULL) {
		return false;
	}
	for (uint32_t i = 0; i < num_frames; i++) {
		spg4_raw10_to_ds16_luma(raw_frames[i], f->width, f->height, f->stride, ds16_pool + i * ds16_sz);
	}
	float sharp_scores[SPG4_MAX_RAW_FRAMES] = { 0 };
	uint32_t anchor_idx = spg4_select_sharpest_anchor(ds16_pool, SPG4_DS16_W, SPG4_DS16_H,
	    num_frames, sharp_scores);
	const uint8_t *ordered_raw[SPG4_MAX_RAW_FRAMES];
	const uint8_t *ordered_ds16[SPG4_MAX_RAW_FRAMES];
	float ordered_sharp[SPG4_MAX_RAW_FRAMES];
	ordered_raw[0] = raw_frames[anchor_idx];
	ordered_ds16[0] = ds16_pool + (size_t)anchor_idx * ds16_sz;
	ordered_sharp[0] = sharp_scores[anchor_idx];
	uint32_t oi = 1u;
	for (uint32_t i = 0; i < num_frames; i++) {
		if (i == anchor_idx) {
			continue;
		}
		ordered_raw[oi] = raw_frames[i];
		ordered_ds16[oi] = ds16_pool + (size_t)i * ds16_sz;
		ordered_sharp[oi] = sharp_scores[i];
		oi++;
	}

	uint32_t ica_mats[SPG4_MAX_RAW_FRAMES][9];
	uint32_t align_failed = 0u;
	uint32_t blur_dropped = 0u;
	float max_shift_px = 0.0f;
	for (uint32_t b = 0; b + 1u < num_frames; b++) {
		double h9[9] = { 1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0 };
		float shift_px = 0.0f, inlier_r = 0.0f;
		bool too_blurry = (ordered_sharp[0] > 10.0f && ordered_sharp[b + 1u] < ordered_sharp[0] * 0.65f);
		if (too_blurry) {
			/* Substitute crisp anchor instead of blending a shutter-shake blurry frame! */
			ordered_raw[b + 1u] = ordered_raw[0];
			blur_dropped++;
		} else {
			bool ok = spg4_estimate_centered_homography(ordered_raw[0], ordered_raw[b + 1u],
			    ordered_ds16[0], ordered_ds16[b + 1u],
			    f->width, f->height, f->stride, h9, &shift_px, &inlier_r);
			if (!ok) {
				align_failed++;
				/* Fall back to crisp anchor + Identity so Titan 980 never blends misaligned pixels */
				ordered_raw[b + 1u] = ordered_raw[0];
				h9[0] = 1.0; h9[1] = 0.0; h9[2] = 0.0;
				h9[3] = 0.0; h9[4] = 1.0; h9[5] = 0.0;
				h9[6] = 0.0; h9[7] = 0.0; h9[8] = 0.0;
			} else if (shift_px > max_shift_px) {
				max_shift_px = shift_px;
			}
		}
		spg4_encode_ica1_matrix_hw(h9, ica_mats[b]);
	}
	free(ds16_pool);
	uint64_t t_align = mach_absolute_time();

	/* Extreme whip-pan camera motion (>=3 of 4 frames unalignable) -> fall back to 1-frame strong-ANR SPG3! */
	if (align_failed >= 3u) {
		redwood_camera_say("spectra-mfnr: alignment rejected %u/%u frames (whip-pan); falling back to 1F SPG3",
		    align_failed, num_frames - 1u);
		return false;
	}

	pthread_mutex_lock(&g_sp.lock);
	if (g_sp.spg4_disabled || !sp_ensure_spg4_ready_locked()) {
		pthread_mutex_unlock(&g_sp.lock);
		return false;
	}
	const struct spg4_parsed *p = &g_sp.spg4;
	if (p->hdr->num_raw_frames > num_frames ||
	    p->hdr->raw_width != f->width || p->hdr->raw_height != f->height ||
	    p->hdr->raw_stride != f->stride) {
		pthread_mutex_unlock(&g_sp.lock);
		return false;
	}

	/* 2. Build live 3A params (WB, calibrated OFE DG, live 3x3 CCM) */
	float sensor_gain = (f->gain_unity > 0 && f->gain > 0) ?
	    ((float)f->gain / (float)f->gain_unity) : 1.0f;
	float dig = (isp->digital > 0.5f && isfinite(isp->digital)) ? isp->digital : 1.0f;
	float eff_iso = 100.0f * sensor_gain * dig;
	float r_g = isp->wb[0] > 0.25f ? isp->wb[0] : 1.0f;
	float g_g = isp->wb[1] > 0.25f ? isp->wb[1] : 1.0f;
	float b_g = isp->wb[2] > 0.25f ? isp->wb[2] : 1.0f;

	/* Lock OFE digital gain to true 1.00x (dig * g_g), matching Stock Qualcomm Titan 980.
	 * Tone & dynamic range are handled by Stock OFE ltm203 (0x03/04/06/07_004508) baked into
	 * spectra_mfnr_p5.spg4 + sensor-side 99.9% highlight-protected AE (never crush darks via dg_scale!). */
	float want_drc = (isp->drc >= 1.0f && isfinite(isp->drc)) ? isp->drc : 1.0f;

	struct spg3_3a_params a3;
	memset(&a3, 0, sizeof(a3));
	a3.r_gain = r_g / g_g;
	a3.g_gain = 1.0f;
	a3.b_gain = b_g / g_g;
	a3.digital_gain = dig * g_g;
	a3.iso = eff_iso;
	a3.drc = want_drc;
	memcpy(a3.ccm, isp->ccm, sizeof(a3.ccm));
	a3.has_ccm = true;

	/* 3. Select live per-shot orthogonal Stock OFE ADRC (1.00..2.40x) & IPE ISO (100..6400) presets,
	 *    then execute all 13 hardware MFNR stages (Anchor OFE -> Prefilter -> 4x Non-Anchor OFE -> 4x Blend -> 3x PostFilter)! */
	bool has_iso_pi = false, has_adrc_pi = false;
	uint32_t iso_pi = spg4_select_iso_preset(p, eff_iso, &has_iso_pi);
	uint32_t adrc_pi = spg4_select_adrc_preset(p, want_drc, &has_adrc_pi);
	uint32_t applied_iso_tier = has_iso_pi ? p->presets[iso_pi].iso : 0u;
	float applied_adrc_tier = has_adrc_pi ? ((float)p->presets[adrc_pi].iso / 1000.0f) : 0.0f;

	uint32_t raw_bytes = f->stride * f->height;
	uint64_t total_hw_us = 0u;
	uint64_t req_base = g_sp.frames_done * 32ULL + 1ULL;
	for (uint32_t s = 0; s < p->hdr->num_stages; s++) {
		const struct spg4_stage_desc *st = &p->stages[s];
		if (st->raw_frame_idx >= 0) {
			if (sp_buf_write(g_sp.fd, g_sp.kern_buf_id[p->hdr->raw_in_buf], 0u,
			    ordered_raw[st->raw_frame_idx], raw_bytes) != 0) {
				redwood_camera_say("spectra-mfnr: stage %u RAW[%d] upload failed (%s)",
				    s, st->raw_frame_idx, strerror(errno));
				sp_teardown_hw_locked();
				pthread_mutex_unlock(&g_sp.lock);
				return false;
			}
		}
		for (uint32_t k = 0; k < st->num_chunks; k++) {
			const struct spg4_chunk_desc *ch = &p->chunks[st->first_chunk + k];
			if (sp_buf_write(g_sp.fd, g_sp.kern_buf_id[ch->buf_id], ch->dst_offset,
			    p->blob + ch->file_offset, ch->length) != 0) {
				redwood_camera_say("spectra-mfnr: stage %u chunk %u write failed", s, k);
				sp_teardown_hw_locked();
				pthread_mutex_unlock(&g_sp.lock);
				return false;
			}
		}
		for (uint32_t r = 0; r < st->num_relocs; r++) {
			const struct spg4_reloc_desc *rl = &p->relocs[st->first_reloc + r];
			uint64_t addr = (uint64_t)g_sp.kern_iova[rl->src_buf_id] + (uint64_t)rl->src_offset;
			uint32_t val = rl->shift8 ? (uint32_t)(addr >> 8) : (uint32_t)addr;
			if (sp_write_u32(g_sp.fd, g_sp.kern_buf_id[rl->dst_buf_id], rl->dst_offset, val) != 0) {
				redwood_camera_say("spectra-mfnr: stage %u reloc %u write failed", s, r);
				sp_teardown_hw_locked();
				pthread_mutex_unlock(&g_sp.lock);
				return false;
			}
		}
		if (has_adrc_pi && sp_apply_spg4_stage_preset_locked(s, adrc_pi) != 0) {
			redwood_camera_say("spectra-mfnr: stage %u ADRC preset write failed", s);
			sp_teardown_hw_locked();
			pthread_mutex_unlock(&g_sp.lock);
			return false;
		}
		if (has_iso_pi && sp_apply_spg4_stage_preset_locked(s, iso_pi) != 0) {
			redwood_camera_say("spectra-mfnr: stage %u ISO preset write failed", s);
			sp_teardown_hw_locked();
			pthread_mutex_unlock(&g_sp.lock);
			return false;
		}
		if (sp_apply_spg4_stage_dyn_locked(s, &a3, ica_mats) != 0) {
			redwood_camera_say("spectra-mfnr: stage %u dyn 3A/ICA1 write failed", s);
			sp_teardown_hw_locked();
			pthread_mutex_unlock(&g_sp.lock);
			return false;
		}

		struct spectra_frame_req fr;
		memset(&fr, 0, sizeof(fr));
		fr.core_id = p->ctxs[st->ctx_id].core_id;
		fr.fw_handle = g_sp.fw_handles[st->ctx_id];
		fr.indirect_iova = g_sp.kern_iova[st->frame_cmd_buf_id] + st->frame_cmd_offset;
		fr.timeout_ms = 6000u;
		fr.request_id = req_base + (uint64_t)s;
		if (ioctl(g_sp.fd, SPECTRA_IOC_FRAME_PROCESS, &fr) != 0 ||
		    fr.err_type != 0 || (fr.smmu_fsr & 0x400001feu) != 0) {
			redwood_camera_say("spectra-mfnr: stage %u (ctx=%u core=%u) FRAME_PROCESS failed (errno=%d err=%#x fsr=%#x pf=%#x)",
			    s, st->ctx_id, fr.core_id, errno, fr.err_type, fr.smmu_fsr, fr.pfault_info);
			sp_teardown_hw_locked();
			pthread_mutex_unlock(&g_sp.lock);
			return false;
		}
		total_hw_us += fr.rtt_us;
	}
	g_sp.frames_done++;

	/* 4. Read back genuine 5-frame Titan 980 4096x3072 NV21 -> NV12 crop */
	if (sp_buf_read(g_sp.fd, g_sp.kern_buf_id[p->hdr->nv12_out_buf], 0u,
	    g_sp.nv12_bounce, (uint32_t)g_sp.nv12_bounce_sz) != 0) {
		redwood_camera_say("spectra-mfnr: NV12 readback failed (%s)", strerror(errno));
		sp_teardown_hw_locked();
		pthread_mutex_unlock(&g_sp.lock);
		return false;
	}
	uint64_t shot_no = g_sp.frames_done;
	uint32_t uv_off = p->hdr->raw_width * p->hdr->raw_height;
	spg3_copy_nv21_to_nv12_crop(g_sp.nv12_bounce, p->hdr->raw_width, p->hdr->raw_height,
	    p->hdr->raw_width, uv_off, y, y_stride, uv, uv_stride, width, height, video_range);
	pthread_mutex_unlock(&g_sp.lock);

	double scale_ms = (double)tb.numer / (double)tb.denom / 1e6;
	double align_ms = (double)(t_align - t0) * scale_ms;
	double total_ms = (double)(mach_absolute_time() - t0) * scale_ms;
	if (spectra_ms_out != NULL) {
		*spectra_ms_out = total_ms;
	}
	redwood_camera_say("spectra-mfnr: Titan 980 5F-MFNR shot #%llu %ux%u OK in %.1f ms (align=%.1fms hw=%.1fms, anchor=%u bdrop=%u shift<=%.1fpx fail=%u, iso=%.0f->T%u wb=%.2f/%.2f dg=%.2f drc=%.2f->T%.2f ccm=%.2f/%.2f/%.2f)",
	    (unsigned long long)shot_no, width, height, total_ms, align_ms,
	    (double)total_hw_us / 1000.0, anchor_idx, blur_dropped, max_shift_px, align_failed,
	    eff_iso, applied_iso_tier, a3.r_gain, a3.b_gain, a3.digital_gain, want_drc, applied_adrc_tier,
	    a3.ccm[0][0], a3.ccm[1][1], a3.ccm[2][2]);
	return true;
}

bool
isp_spectra_render_still_nv12(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *raw, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, double *spectra_ms_out)
{
	if (isp == NULL || f == NULL || raw == NULL || y == NULL || uv == NULL) {
		return false;
	}
	if (spectra_isp_kill_switch_off()) {
		return false;
	}
	/* Target OV50E40 Rear Wide 12MP native RGGB MIPI_RAW10 full-FOV still capture. */
	if (f->sensor != 1u || f->width != 4096u || f->height != 3072u ||
	    f->stride != 5120u || (f->bayer & 3u) != 0u) {
		return false;
	}
	if (isp->turned || isp->rotate_deg != 0 || (isp->zoom > 1.02f)) {
		return false;
	}
	if (width < 2048u || height < 1536u || width > 4096u || height > 3072u ||
	    (width & 1u) != 0 || (height & 1u) != 0 ||
	    y_stride < width || uv_stride < width) {
		return false;
	}

	static mach_timebase_info_data_t tb;
	if (tb.denom == 0) {
		mach_timebase_info(&tb);
	}
	uint64_t t0 = mach_absolute_time();

	pthread_mutex_lock(&g_sp.lock);
	if (g_sp.disabled) {
		pthread_mutex_unlock(&g_sp.lock);
		return false;
	}
	if (!sp_ensure_hw_ready_locked()) {
		pthread_mutex_unlock(&g_sp.lock);
		return false;
	}

	const struct spg3_parsed *p = &g_sp.spg3;
	if (p->hdr->raw_format != SPG3_RAW_FMT_MIPI_RAW10 ||
	    p->hdr->raw_width != f->width || p->hdr->raw_height != f->height ||
	    p->hdr->raw_stride != f->stride) {
		pthread_mutex_unlock(&g_sp.lock);
		return false;
	}

	/* 1. Reset firmware-mutated CMD[0] buffers cleanly before every subsequent frame. */
	if (g_sp.frames_done > 0) {
		for (uint32_t s = 0; s < p->hdr->num_stages; s++) {
			uint32_t cmd_bid = p->stages[s].frame_cmd_buf_id;
			if (sp_upload_buf_chunks_locked(cmd_bid) != 0 ||
			    sp_apply_relocs_for_buf_locked(cmd_bid, false) != 0) {
				redwood_camera_say("spectra: CMD[0] reset failed on stage %u", s);
				sp_teardown_hw_locked();
				pthread_mutex_unlock(&g_sp.lock);
				return false;
			}
		}
	}

	/* 2. Compute live ISO + 3A params and switch stock ISO preset if tier changed. */
	float sensor_gain = (f->gain_unity > 0 && f->gain > 0) ?
	    ((float)f->gain / (float)f->gain_unity) : 1.0f;
	float dig = (isp->digital > 0.5f && isfinite(isp->digital)) ? isp->digital : 1.0f;
	float eff_iso = 100.0f * sensor_gain * dig;
	uint32_t want_preset = spg3_select_iso_preset(p, eff_iso);
	if (want_preset != g_sp.active_preset) {
		if (g_sp.active_preset != 0u && sp_apply_preset_deltas_locked(0u) != 0) {
			redwood_camera_say("spectra: restore ISO 100 baseline failed");
			sp_teardown_hw_locked();
			pthread_mutex_unlock(&g_sp.lock);
			return false;
		}
		if (want_preset != 0u && sp_apply_preset_deltas_locked(want_preset) != 0) {
			redwood_camera_say("spectra: apply preset %u failed", want_preset);
			sp_teardown_hw_locked();
			pthread_mutex_unlock(&g_sp.lock);
			return false;
		}
		g_sp.active_preset = want_preset;
	}

	/* 2b. Switch orthogonal Qualcomm hardware OFE ADRC (BGTM + LTM) preset when ADRC changes.
	 *     Under t149 -0.68 EV Spectra sensor AEC (0.078*white), allow 1F fallback ADRC up to
	 *     1.80x so flash/fallback single-frame shots match 5F MFNR midtone brightness cleanly. */
	float want_drc = (isp->drc >= 1.0f && isfinite(isp->drc)) ? isp->drc : 1.0f;
	if (want_drc > 1.80f) want_drc = 1.80f;
	bool has_adrc_preset = false;
	uint32_t want_adrc = spg3_select_adrc_preset(p, want_drc, &has_adrc_preset);
	if (has_adrc_preset && want_adrc != g_sp.active_adrc_preset) {
		if (sp_apply_preset_deltas_locked(want_adrc) != 0) {
			redwood_camera_say("spectra: apply OFE ADRC preset %u failed", want_adrc);
			sp_teardown_hw_locked();
			pthread_mutex_unlock(&g_sp.lock);
			return false;
		}
		g_sp.active_adrc_preset = want_adrc;
	}

	/* 3. Apply live AWB, Digital Gain, and 3x3 CCM on top of the active stock ISO+ADRC presets. */
	struct spg3_3a_params a3;
	memset(&a3, 0, sizeof(a3));
	float r_g = isp->wb[0] > 0.25f ? isp->wb[0] : 1.0f;
	float g_g = isp->wb[1] > 0.25f ? isp->wb[1] : 1.0f;
	float b_g = isp->wb[2] > 0.25f ? isp->wb[2] : 1.0f;
	/* Normalize green gain to 1.0 so OFE inv_R/inv_B (0x0ce80/0x0ce84) stay exact,
	 * folding any non-unity g_gain into OFE digital gain (0x0d270/0x0d274). */
	a3.r_gain = r_g / g_g;
	a3.g_gain = 1.0f;
	a3.b_gain = b_g / g_g;
	a3.digital_gain = dig * g_g;
	a3.iso = eff_iso;
	a3.drc = want_drc;
	/* When native OFE ADRC presets are present, keep IPE680 RGB Gamma 100% stock fixed! */
	a3.has_drc = !has_adrc_preset;
	memcpy(a3.ccm, isp->ccm, sizeof(a3.ccm));
	a3.has_ccm = true;
	if (sp_apply_dyn_3a_locked(&a3) != 0) {
		redwood_camera_say("spectra: dynamic 3A patch write failed");
		sp_teardown_hw_locked();
		pthread_mutex_unlock(&g_sp.lock);
		return false;
	}

	/* 4. Upload native MIPI_RAW10 frame directly into OFE IO_RAW_IN (zero CPU unpack!). */
	uint32_t raw_bytes = f->stride * f->height;
	if (sp_buf_write(g_sp.fd, g_sp.kern_buf_id[p->raw_in_buf], 0u, raw, raw_bytes) != 0) {
		redwood_camera_say("spectra: MIPI_RAW10 upload failed (%s)", strerror(errno));
		sp_teardown_hw_locked();
		pthread_mutex_unlock(&g_sp.lock);
		return false;
	}

	/* 5. Run OFE (icp1) -> IPE680 (icp0) hardware execution! */
	uint32_t stage_us[SPG3_MAX_STAGES] = { 0 };
	for (uint32_t s = 0; s < p->hdr->num_stages; s++) {
		const struct spg3_stage_desc *st = &p->stages[s];
		struct spectra_frame_req fr;
		memset(&fr, 0, sizeof(fr));
		fr.core_id = st->core_id;
		fr.fw_handle = g_sp.fw_handles[s];
		fr.indirect_iova = g_sp.kern_iova[st->frame_cmd_buf_id] + st->frame_cmd_offset;
		fr.timeout_ms = 6000u;
		fr.request_id = g_sp.frames_done * 4ULL + (uint64_t)s + 1ULL;
		if (ioctl(g_sp.fd, SPECTRA_IOC_FRAME_PROCESS, &fr) != 0 ||
		    fr.err_type != 0 || (fr.smmu_fsr & 0x400001feu) != 0) {
			redwood_camera_say("spectra: stage %u FRAME_PROCESS failed (errno=%d err=%#x fsr=%#x pf=%#x)",
			    s, errno, fr.err_type, fr.smmu_fsr, fr.pfault_info);
			sp_teardown_hw_locked();
			pthread_mutex_unlock(&g_sp.lock);
			return false;
		}
		stage_us[s] = fr.rtt_us;
	}
	g_sp.frames_done++;

	/* 6. Read back genuine Titan 980 4096x3072 NV12 & center-crop into destination CVPixelBuffer. */
	if (sp_buf_read(g_sp.fd, g_sp.kern_buf_id[p->nv12_out_buf], 0u,
	    g_sp.nv12_bounce, (uint32_t)g_sp.nv12_bounce_sz) != 0) {
		redwood_camera_say("spectra: NV12 readback failed (%s)", strerror(errno));
		sp_teardown_hw_locked();
		pthread_mutex_unlock(&g_sp.lock);
		return false;
	}
	uint32_t preset_iso = p->hdr->num_presets > want_preset ? p->presets[want_preset].iso : 100u;
	uint32_t preset_adrc = (has_adrc_preset && p->hdr->num_presets > want_adrc) ? p->presets[want_adrc].iso : 0u;
	uint64_t shot_no = g_sp.frames_done;
	spg3_copy_nv21_to_nv12_crop(g_sp.nv12_bounce, p->hdr->raw_width, p->hdr->raw_height,
	    p->hdr->nv12_stride, p->hdr->nv12_uv_offset,
	    y, y_stride, uv, uv_stride, width, height, video_range);
	pthread_mutex_unlock(&g_sp.lock);

	double total_ms = (double)(mach_absolute_time() - t0) * tb.numer / tb.denom / 1e6;
	if (spectra_ms_out != NULL) {
		*spectra_ms_out = total_ms;
	}
	redwood_camera_say("spectra: Titan 980 shot #%llu %ux%u OK in %.1f ms (OFE=%.1fms IPE=%.1fms, iso=%.0f->p%u, wb=%.2f/%.2f dg=%.2f adrc=%.2f->%um)",
	    (unsigned long long)shot_no, width, height, total_ms,
	    (double)stage_us[0] / 1000.0, (double)stage_us[1] / 1000.0,
	    eff_iso, preset_iso, a3.r_gain, a3.b_gain, a3.digital_gain, a3.drc, preset_adrc);
	return true;
}

void
isp_spectra_shutdown(void)
{
	pthread_mutex_lock(&g_sp.lock);
	if (g_sp.hw_mode != SP_MODE_NONE || g_sp.fd >= 0) {
		redwood_camera_say("spectra: shutting down Titan 980 session (mode=%d) after %llu shots",
		    (int)g_sp.hw_mode, (unsigned long long)g_sp.frames_done);
		sp_teardown_hw_locked();
	}
	pthread_mutex_unlock(&g_sp.lock);
}

#endif /* !CAMERA_ISP_SPECTRA_HOST_TEST */
