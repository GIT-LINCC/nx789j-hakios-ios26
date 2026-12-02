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

/* ---- Live iOS /dev/redwood-spectra Execution Engine ----------------------------------------- */

#ifndef CAMERA_ISP_SPECTRA_HOST_TEST

#define SPG3_DEFAULT_PATH "/redwood/fw/spectra_golden_p3.bin"
#define SPECTRA_RW_CHUNK  (4u * 1024u * 1024u)

struct spectra_session {
	pthread_mutex_t  lock;
	bool             disabled;
	bool             blob_loaded;
	uint8_t         *blob_mem;
	size_t           blob_size;
	struct spg3_parsed spg3;

	bool             hw_ready;
	int              fd;
	uint32_t         kern_buf_id[SPG3_MAX_BUFS];
	uint32_t         kern_iova[SPG3_MAX_BUFS];
	uint32_t         kern_msize[SPG3_MAX_BUFS];
	uint32_t         fw_handles[SPG3_MAX_STAGES];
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
		for (uint32_t s = 0; s < SPG3_MAX_STAGES; s++) {
			if (g_sp.fw_handles[s] != 0 && g_sp.blob_loaded && s < g_sp.spg3.hdr->num_stages) {
				struct spectra_handle_req dh;
				memset(&dh, 0, sizeof(dh));
				dh.core_id = g_sp.spg3.stages[s].core_id;
				dh.handle_type = g_sp.spg3.stages[s].handle_type;
				dh.fw_handle = g_sp.fw_handles[s];
				(void)ioctl(g_sp.fd, SPECTRA_IOC_DESTROY_HANDLE, &dh);
				g_sp.fw_handles[s] = 0;
			}
		}
		for (uint32_t i = 0; i < SPG3_MAX_BUFS; i++) {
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
	g_sp.hw_ready = false;
	g_sp.active_preset = 0;
	g_sp.frames_done = 0;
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
	if (g_sp.hw_ready) {
		return true;
	}
	if (!sp_load_blob_locked()) {
		return false;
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
	g_sp.hw_ready = true;
	redwood_camera_say("spectra: Titan 980 dual-ICP session READY (icp0=%#x icp1=%#x hdl_ofe=%#x hdl_ipe=%#x)",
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

	/* 2b. Switch orthogonal Qualcomm hardware OFE ADRC (BGTM + LTM) preset when ADRC changes. */
	float want_drc = (isp->drc >= 1.0f && isfinite(isp->drc)) ? isp->drc : 1.0f;
	if (want_drc > 2.6f) want_drc = 2.6f;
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
	if (g_sp.hw_ready || g_sp.fd >= 0) {
		redwood_camera_say("spectra: shutting down Titan 980 session after %llu shots",
		    (unsigned long long)g_sp.frames_done);
		sp_teardown_hw_locked();
	}
	pthread_mutex_unlock(&g_sp.lock);
}

#endif /* !CAMERA_ISP_SPECTRA_HOST_TEST */
