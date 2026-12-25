// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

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
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>
#include "cam3ad_client.h"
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

static inline int32_t
sign_ext_17(uint32_t v)
{
	v &= 0x1FFFFu;
	return (v & 0x10000u) ? ((int32_t)v - 0x20000) : (int32_t)v;
}

static inline int32_t
sign_ext_12(uint32_t v)
{
	v &= 0xFFFu;
	return (v & 0x800u) ? ((int32_t)v - 0x1000) : (int32_t)v;
}

static inline uint32_t
rd_u32_le(const uint8_t *p)
{
	uint32_t v;
	memcpy(&v, p, sizeof(v));
	return v;
}

static inline uint64_t
rd_u64_le(const uint8_t *p)
{
	uint64_t v;
	memcpy(&v, p, sizeof(v));
	return v;
}

bool
spg3_validate_ltm203_master_scale_512b(const uint8_t *lut512, uint32_t *bad_idx_out)
{
	/*
	 * Exact Titan 980 silicon 0x04004508 Master Scale LUT (64 x u64 = 512 B, verified from
	 * libhwliqinterface2.so @0x24de38..0x24deb8):
	 *   u64[i] = ((uint64_t)(delta17 & 0x1FFFF) << 17) | (base17 & 0x1FFFF)
	 * Enforces: upper 30 bits == 0, non-negative 17-bit base in [0..65535], and every PWL slope
	 * delta17[i] matches base17[i+1] - base17[i] within +/-1 LSB (eliminates RGB(0,0,0) black halo!).
	 */
	if (lut512 == NULL) {
		if (bad_idx_out != NULL) *bad_idx_out = 0u;
		return false;
	}
	int32_t bases[64];
	int32_t deltas[64];
	for (uint32_t i = 0u; i < 64u; i++) {
		uint64_t q = rd_u64_le(lut512 + (size_t)i * 8u);
		if ((q >> 34) != 0ULL) {
			if (bad_idx_out != NULL) *bad_idx_out = i;
			return false;
		}
		int32_t b = sign_ext_17((uint32_t)(q & 0x1FFFFULL));
		int32_t d = sign_ext_17((uint32_t)((q >> 17) & 0x1FFFFULL));
		if (b < 0 || b > 65535) {
			if (bad_idx_out != NULL) *bad_idx_out = i;
			return false;
		}
		bases[i] = b;
		deltas[i] = d;
	}
	for (uint32_t i = 0u; i < 64u; i++) {
		if (i + 1u < 64u) {
			int32_t exp = bases[i + 1u] - bases[i];
			int32_t diff = deltas[i] - exp;
			if (diff < -1 || diff > 1) {
				if (bad_idx_out != NULL) *bad_idx_out = i;
				return false;
			}
		} else {
			if (deltas[i] < -4096 || deltas[i] > 4096 || bases[i] + deltas[i] < 0) {
				if (bad_idx_out != NULL) *bad_idx_out = i;
				return false;
			}
		}
	}
	return true;
}

bool
spg3_validate_ltm203_pwl12_lut(const uint8_t *lut, uint32_t count, uint32_t *bad_idx_out)
{
	if (lut == NULL || count < 2u || count > 256u) {
		if (bad_idx_out != NULL) *bad_idx_out = 0u;
		return false;
	}
	for (uint32_t i = 0u; i < count; i++) {
		uint32_t w = rd_u32_le(lut + (size_t)i * 4u);
		if ((w >> 24) != 0u) {
			if (bad_idx_out != NULL) *bad_idx_out = i;
			return false;
		}
		int32_t b = (int32_t)(w & 0xFFFu);
		int32_t d = sign_ext_12((w >> 12) & 0xFFFu);
		if (i + 1u < count) {
			uint32_t nw = rd_u32_le(lut + (size_t)(i + 1u) * 4u);
			int32_t nb = (int32_t)(nw & 0xFFFu);
			int32_t diff = d - (nb - b);
			if (diff < -1 || diff > 1) {
				if (bad_idx_out != NULL) *bad_idx_out = i;
				return false;
			}
		}
	}
	return true;
}

bool
spg3_validate_live_ltm203_bundle(const uint8_t lut_mc_256[256], const uint8_t lut_ms_512[512],
    const uint8_t lut_sc_64[64], const uint8_t lut_ss_64[64])
{
	if (lut_mc_256 == NULL || lut_ms_512 == NULL || lut_sc_64 == NULL || lut_ss_64 == NULL) {
		return false;
	}
	if (!spg3_validate_ltm203_pwl12_lut(lut_mc_256, 64u, NULL) ||
	    !spg3_validate_ltm203_master_scale_512b(lut_ms_512, NULL) ||
	    !spg3_validate_ltm203_pwl12_lut(lut_sc_64, 16u, NULL) ||
	    !spg3_validate_ltm203_pwl12_lut(lut_ss_64, 16u, NULL)) {
		return false;
	}
	/* Reject uninitialized / all-zero / flat-degenerate / IPE-fullscale curves before writing OFE silicon DMI! */
	uint32_t mc_start = rd_u32_le(lut_mc_256) & 0xFFFu;
	uint32_t mc_end   = rd_u32_le(lut_mc_256 + 63u * 4u) & 0xFFFu;
	/* Stock OFE Master Curve ends in [1579..3314]; reject flat-zero (<512) and IPE 4032 washout (>3700). */
	if (mc_start > 256u || mc_end < 512u || mc_end > 3700u) {
		return false;
	}
	uint32_t prev_mc = mc_start;
	for (uint32_t i = 1u; i < 64u; i++) {
		uint32_t cur = rd_u32_le(lut_mc_256 + (size_t)i * 4u) & 0xFFFu;
		if (cur + 2u < prev_mc) {
			return false; /* Master curve must be non-decreasing */
		}
		prev_mc = cur;
	}
	/* Require genuine non-zero Shift Curve / Shift Scale (0x06004508/0x07004508):
	 * Stock Titan 980 OFE SCURVE/SSCALE is a symmetric trapezoid/bell curve ([31,31,31,46,62,77,85,...,85,77,62,46],
	 * deltas[12..15]=[-8,-15,-16,-15], NOT monotonic!), so rely on the +/-1 LSB PWL continuity check above plus
	 * non-zero count >= 4 and peak base in [16..512] to reject all-zero IPE lut[5..6] without false-killing OFE! */
	uint32_t sc_nz = 0u, ss_nz = 0u;
	uint32_t sc_max = 0u, ss_max = 0u;
	for (uint32_t i = 0u; i < 16u; i++) {
		uint32_t sw  = rd_u32_le(lut_sc_64 + (size_t)i * 4u);
		uint32_t ssw = rd_u32_le(lut_ss_64 + (size_t)i * 4u);
		uint32_t sb  = sw  & 0xFFFu;
		uint32_t ssb = ssw & 0xFFFu;
		if (sw  != 0u) sc_nz++;
		if (ssw != 0u) ss_nz++;
		if (sb  > sc_max) sc_max = sb;
		if (ssb > ss_max) ss_max = ssb;
	}
	if (sc_nz < 4u || ss_nz < 4u ||
	    sc_max < 16u || sc_max > 512u ||
	    ss_max < 16u || ss_max > 512u) {
		return false;
	}
	int32_t ms0 = sign_ext_17((uint32_t)(rd_u64_le(lut_ms_512) & 0x1FFFFULL));
	if (ms0 < 0x20 || ms0 > 0x2000) {
		return false; /* Stock OV50E40 Master Scale starts in [0x5a..0x27a]; reject flat-zero! */
	}
	return true;
}

static bool
spg3_read_base_u32(const uint8_t *blob, const struct spg3_buf_desc *bufs,
    const struct spg3_chunk_desc *chunks, uint32_t bid, uint32_t off, uint32_t *val_out)
{
	const struct spg3_buf_desc *bd = &bufs[bid];
	for (uint32_t c = 0u; c < bd->num_chunks; c++) {
		const struct spg3_chunk_desc *ch = &chunks[bd->first_chunk + c];
		if (off >= ch->dst_offset && ch->length >= 4u && off - ch->dst_offset <= ch->length - 4u) {
			*val_out = rd_u32_le(blob + ch->file_offset + (off - ch->dst_offset));
			return true;
		}
	}
	return false;
}

static bool
spg3_lookup_reloc_dmi(const uint8_t *blob, const struct spg3_buf_desc *bufs,
    const struct spg3_chunk_desc *chunks, const struct spg3_reloc_desc *relocs,
    uint32_t num_relocs, uint32_t sbid, uint32_t soff, uint32_t *dmi_addr_out, uint32_t *dmi_len_out)
{
	for (uint32_t r = 0u; r < num_relocs; r++) {
		const struct spg3_reloc_desc *rl = &relocs[r];
		if (rl->shift8 != 0u || rl->src_buf_id != sbid || rl->src_offset != soff || rl->dst_offset < 4u) {
			continue;
		}
		uint32_t w0 = 0u, w2 = 0u;
		if (spg3_read_base_u32(blob, bufs, chunks, rl->dst_buf_id, rl->dst_offset - 4u, &w0) &&
		    spg3_read_base_u32(blob, bufs, chunks, rl->dst_buf_id, rl->dst_offset + 4u, &w2)) {
			uint32_t op = w0 >> 24;
			if (op == 1u || op == 2u) {
				*dmi_addr_out = w2;
				*dmi_len_out = (w0 & 0xFFFFu) + 1u;
				return true;
			}
		}
	}
	return false;
}

static bool
spg4_read_stage_u32(const uint8_t *blob, const struct spg4_stage_desc *stages,
    const struct spg4_chunk_desc *chunks, uint32_t upto_st, uint32_t bid, uint32_t off, uint32_t *val_out)
{
	for (int32_t s = (int32_t)upto_st; s >= 0; s--) {
		const struct spg4_stage_desc *st = &stages[s];
		for (uint32_t c = 0u; c < st->num_chunks; c++) {
			const struct spg4_chunk_desc *ch = &chunks[st->first_chunk + c];
			if (ch->buf_id == bid && off >= ch->dst_offset && ch->length >= 4u &&
			    off - ch->dst_offset <= ch->length - 4u) {
				*val_out = rd_u32_le(blob + ch->file_offset + (off - ch->dst_offset));
				return true;
			}
		}
	}
	return false;
}

static bool
spg4_lookup_stage_dmi(const uint8_t *blob, const struct spg4_stage_desc *stages,
    const struct spg4_chunk_desc *chunks, const struct spg4_reloc_desc *relocs,
    uint32_t st_i, uint32_t sbid, uint32_t soff, uint32_t *dmi_addr_out, uint32_t *dmi_len_out)
{
	const struct spg4_stage_desc *st = &stages[st_i];
	for (uint32_t r = 0u; r < st->num_relocs; r++) {
		const struct spg4_reloc_desc *rl = &relocs[st->first_reloc + r];
		if (rl->shift8 != 0u || rl->src_buf_id != sbid || rl->src_offset != soff || rl->dst_offset < 4u) {
			continue;
		}
		uint32_t w0 = 0u, w2 = 0u;
		if (spg4_read_stage_u32(blob, stages, chunks, st_i, rl->dst_buf_id, rl->dst_offset - 4u, &w0) &&
		    spg4_read_stage_u32(blob, stages, chunks, st_i, rl->dst_buf_id, rl->dst_offset + 4u, &w2)) {
			uint32_t op = w0 >> 24;
			if (op == 1u || op == 2u) {
				*dmi_addr_out = w2;
				*dmi_len_out = (w0 & 0xFFFFu) + 1u;
				return true;
			}
		}
	}
	return false;
}

static bool
spg_nr_target_exists(const struct spg_nr_target *arr, uint32_t cnt, uint32_t stage_idx,
    uint32_t kind, uint32_t buf_id, uint32_t dst_offset)
{
	for (uint32_t i = 0u; i < cnt; i++) {
		if (arr[i].stage_idx == stage_idx && arr[i].kind == kind &&
		    arr[i].buf_id == buf_id && arr[i].dst_offset == dst_offset) {
			return true;
		}
	}
	return false;
}

/*
 * Bounded Titan 980 CDM stream scanner: finds exact value-word byte offsets of a target MMIO
 * register inside REG_CONT (op=3) / REG_RANDOM (op=4) commands (verified from libcamxcsl.so:
 * op=1/2/10/11 DMI, op=3 REG_CONT, op=4 REG_RANDOM, op=5 INDIRECT, op=6 GEN_IRQ, op=7 WAIT,
 * op=8 CHANGE_BASE, op=9 PERF_CTRL) while safely skipping 0x00000000 alignment padding and
 * non-CDM metadata headers. Never reads past chunk_len.
 */
static void
spg_scan_cdm_chunk_for_reg(const uint8_t *chunk_data, uint32_t chunk_len,
    uint32_t stage_idx, uint32_t buf_id, uint32_t dst_base_off,
    uint32_t target_reg, uint32_t min_val, uint32_t max_val,
    struct spg_nr_target *out_arr, uint32_t *out_cnt, uint32_t max_targets)
{
	if (chunk_data == NULL || chunk_len < 12u || out_arr == NULL || out_cnt == NULL) {
		return;
	}
	uint32_t nwords = chunk_len / 4u;
	uint32_t wi = 0u;
	while (wi < nwords && *out_cnt < max_targets) {
		uint32_t hdr = rd_u32_le(chunk_data + (size_t)wi * 4u);
		if (hdr == 0u) {
			wi += 1u; /* skip alignment zero padding between stripes */
			continue;
		}
		uint32_t op = hdr >> 24;
		if (op == 8u || op == 9u) {
			wi += 1u;
		} else if (op == 6u) {
			wi += 2u;
		} else if (op == 1u || op == 2u || op == 5u || op == 7u || op == 10u || op == 11u) {
			wi += 3u;
		} else if (op == 3u && (hdr & 0x00FF0000u) == 0u) { /* REG_CONT: hdr=(3<<24)|cnt, w1=reg0, w2..=vals */
			uint32_t cnt = hdr & 0xFFFFu;
			if (cnt == 0u || cnt > 1024u || wi + 2u + cnt > nwords) {
				wi += 1u;
				continue;
			}
			uint32_t w1 = rd_u32_le(chunk_data + (size_t)(wi + 1u) * 4u);
			if ((w1 >> 24) != 0u || (w1 & 3u) != 0u) {
				wi += 1u;
				continue;
			}
			uint32_t reg0 = w1 & 0x00FFFFFFu;
			if (target_reg >= reg0 && ((target_reg - reg0) & 3u) == 0u) {
				uint32_t idx = (target_reg - reg0) >> 2;
				if (idx < cnt) {
					uint32_t val = rd_u32_le(chunk_data + (size_t)(wi + 2u + idx) * 4u);
					uint32_t dst_off = dst_base_off + (wi + 2u + idx) * 4u;
					if (val >= min_val && val <= max_val &&
					    !spg_nr_target_exists(out_arr, *out_cnt, stage_idx,
					        SPG_NR_TARGET_ANR_P0_SCALE, buf_id, dst_off)) {
						struct spg_nr_target *t = &out_arr[(*out_cnt)++];
						t->stage_idx = stage_idx;
						t->kind = SPG_NR_TARGET_ANR_P0_SCALE;
						t->buf_id = buf_id;
						t->dst_offset = dst_off;
						t->base_val = val;
						t->length = 4u;
					}
				}
			}
			wi += 2u + cnt;
		} else if (op == 4u && (hdr & 0x00FF0000u) == 0u) { /* REG_RANDOM: hdr=(4<<24)|cnt, pairs of (reg, val) */
			uint32_t cnt = hdr & 0xFFFFu;
			if (cnt == 0u || cnt > 512u || wi + 1u + cnt * 2u > nwords) {
				wi += 1u;
				continue;
			}
			uint32_t w1 = rd_u32_le(chunk_data + (size_t)(wi + 1u) * 4u);
			if ((w1 >> 24) != 0u || (w1 & 3u) != 0u) {
				wi += 1u;
				continue;
			}
			for (uint32_t k = 0u; k < cnt && *out_cnt < max_targets; k++) {
				uint32_t roff_raw = rd_u32_le(chunk_data + (size_t)(wi + 1u + k * 2u) * 4u);
				if ((roff_raw >> 24) == 0u && roff_raw == target_reg) {
					uint32_t val = rd_u32_le(chunk_data + (size_t)(wi + 2u + k * 2u) * 4u);
					uint32_t dst_off = dst_base_off + (wi + 2u + k * 2u) * 4u;
					if (val >= min_val && val <= max_val &&
					    !spg_nr_target_exists(out_arr, *out_cnt, stage_idx,
					        SPG_NR_TARGET_ANR_P0_SCALE, buf_id, dst_off)) {
						struct spg_nr_target *t = &out_arr[(*out_cnt)++];
						t->stage_idx = stage_idx;
						t->kind = SPG_NR_TARGET_ANR_P0_SCALE;
						t->buf_id = buf_id;
						t->dst_offset = dst_off;
						t->base_val = val;
						t->length = 4u;
					}
				}
			}
			wi += 1u + cnt * 2u;
		} else {
			wi += 1u; /* Skip non-CDM header words (HFI packet header / metadata) */
		}
	}
}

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

	/* Hard N3a-2 gate: validate ALL base & ADRC-preset LTM203 PWL LUTs (eliminates RGB(0,0,0) black halo!)
	 * and capture exact OFE LTM203 DMI target descriptors for N3a-1 live libhwliqinterface2.so injection. */
	for (uint32_t r = 0u; r < h->num_relocs; r++) {
		const struct spg3_reloc_desc *rl = &relocs[r];
		if (rl->shift8 != 0u || rl->dst_offset < 4u) {
			continue;
		}
		uint32_t w0 = 0u, w2 = 0u;
		if (!spg3_read_base_u32(blob, bufs, chunks, rl->dst_buf_id, rl->dst_offset - 4u, &w0) ||
		    !spg3_read_base_u32(blob, bufs, chunks, rl->dst_buf_id, rl->dst_offset + 4u, &w2)) {
			continue;
		}
		uint32_t op = w0 >> 24;
		uint32_t dlen = (w0 & 0xFFFFu) + 1u;
		if ((op == 1u || op == 2u) && w2 == SPG3_OFE_DMI_LTM_MSCALE && dlen == 512u) {
			const struct spg3_buf_desc *sbd = &bufs[rl->src_buf_id];
			for (uint32_t c = 0u; c < sbd->num_chunks; c++) {
				const struct spg3_chunk_desc *ch = &chunks[sbd->first_chunk + c];
				if (rl->src_offset >= ch->dst_offset && ch->length >= 512u &&
				    rl->src_offset - ch->dst_offset <= ch->length - 512u) {
					const uint8_t *pay = blob + ch->file_offset + (rl->src_offset - ch->dst_offset);
					if (!spg3_validate_ltm203_master_scale_512b(pay, NULL)) {
						return false;
					}
					break;
				}
			}
		}
	}

	bool captured_ltm = false;
	for (uint32_t pr = 0u; pr < h->num_presets; pr++) {
		if (presets[pr].pad != SPG3_PRESET_KIND_OFE_ADRC) {
			continue;
		}
		for (uint32_t di = 0u; di < presets[pr].num_deltas; di++) {
			const struct spg3_delta_desc *dl = &deltas[presets[pr].first_delta + di];
			uint32_t dmi_addr = 0u, dmi_len = 0u;
			bool has_dmi = spg3_lookup_reloc_dmi(blob, bufs, chunks, relocs, h->num_relocs,
			    dl->buf_id, dl->dst_offset, &dmi_addr, &dmi_len);
			if (dl->length == 512u && (!has_dmi || dmi_addr == SPG3_OFE_DMI_LTM_MSCALE)) {
				if (!spg3_validate_ltm203_master_scale_512b(blob + dl->file_offset, NULL)) {
					return false;
				}
			} else if (has_dmi && dmi_addr == SPG3_OFE_DMI_LTM_MCURVE && dl->length == 256u) {
				if (!spg3_validate_ltm203_pwl12_lut(blob + dl->file_offset, 64u, NULL)) {
					return false;
				}
			} else if (dl->length == 64u &&
			    (!has_dmi || dmi_addr == SPG3_OFE_DMI_LTM_SCURVE || dmi_addr == SPG3_OFE_DMI_LTM_SSCALE)) {
				if (!spg3_validate_ltm203_pwl12_lut(blob + dl->file_offset, 16u, NULL)) {
					return false;
				}
			}
			if (!captured_ltm && has_dmi && dmi_len == dl->length &&
			    (dmi_addr == SPG3_OFE_DMI_LTM_MCURVE || dmi_addr == SPG3_OFE_DMI_LTM_MSCALE ||
			     dmi_addr == SPG3_OFE_DMI_LTM_SCURVE || dmi_addr == SPG3_OFE_DMI_LTM_SSCALE) &&
			    out->num_ltm_targets < SPG3_MAX_LTM_TARGETS) {
				struct spg_ltm_target *t = &out->ltm_targets[out->num_ltm_targets++];
				t->stage_idx = 0u;
				t->dmi_addr = dmi_addr;
				t->buf_id = dl->buf_id;
				t->dst_offset = dl->dst_offset;
				t->length = dl->length;
			}
		}
		if (out->num_ltm_targets > 0u) {
			captured_ltm = true;
		}
	}

	/* Phase N4: capture silicon-verified IPE680 ANR142 (0x04a48) & ASF352 (DMI 0x01011c08 word0) targets */
	for (uint32_t r = 0u; r < h->num_relocs && out->num_nr_targets < SPG3_MAX_NR_TARGETS; r++) {
		const struct spg3_reloc_desc *rl = &relocs[r];
		if (rl->shift8 != 0u || rl->dst_offset < 4u) {
			continue;
		}
		uint32_t w0 = 0u, w2 = 0u;
		if (!spg3_read_base_u32(blob, bufs, chunks, rl->dst_buf_id, rl->dst_offset - 4u, &w0) ||
		    !spg3_read_base_u32(blob, bufs, chunks, rl->dst_buf_id, rl->dst_offset + 4u, &w2)) {
			continue;
		}
		uint32_t op = w0 >> 24;
		if ((op == 1u || op == 2u) && w2 == SPG3_IPE_DMI_ASF_GAIN) {
			uint32_t first_w = 0u;
			if (spg3_read_base_u32(blob, bufs, chunks, rl->src_buf_id, rl->src_offset, &first_w) &&
			    (first_w & 0xFFFFu) == 0xFF00u &&
			    !spg_nr_target_exists(out->nr_targets, out->num_nr_targets, 1u,
			        SPG_NR_TARGET_ASF_GAIN_W0, rl->src_buf_id, rl->src_offset)) {
				struct spg_nr_target *nt = &out->nr_targets[out->num_nr_targets++];
				nt->stage_idx = 1u;
				nt->kind = SPG_NR_TARGET_ASF_GAIN_W0;
				nt->buf_id = rl->src_buf_id;
				nt->dst_offset = rl->src_offset;
				nt->base_val = first_w;
				nt->length = (w0 & 0xFFFFu) + 1u;
			}
		}
	}
	for (uint32_t b = 0u; b < h->num_bufs && out->num_nr_targets < SPG3_MAX_NR_TARGETS; b++) {
		if (bufs[b].role != SPG3_ROLE_CMD_STATIC) {
			continue;
		}
		for (uint32_t c = 0u; c < bufs[b].num_chunks && out->num_nr_targets < SPG3_MAX_NR_TARGETS; c++) {
			const struct spg3_chunk_desc *ch = &chunks[bufs[b].first_chunk + c];
			spg_scan_cdm_chunk_for_reg(blob + ch->file_offset, ch->length,
			    1u, b, ch->dst_offset, SPG3_IPE_REG_ANR_P0_SCALE, 0x0080u, 0x0200u,
			    out->nr_targets, &out->num_nr_targets, SPG3_MAX_NR_TARGETS);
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

void
spg3_copy_nv12_to_nv12_crop(const uint8_t *src_nv12, uint32_t src_w, uint32_t src_h,
    uint32_t src_stride, uint32_t src_uv_off,
    uint8_t *dst_y, size_t dst_y_stride, uint8_t *dst_uv, size_t dst_uv_stride,
    uint32_t dst_w, uint32_t dst_h, bool video_range)
{
	if (src_nv12 == NULL || dst_y == NULL || dst_uv == NULL ||
	    dst_w > src_w || dst_h > src_h || (dst_w & 1u) != 0u || (dst_h & 1u) != 0u) {
		return;
	}
	uint32_t x0 = ((src_w - dst_w) / 2u) & ~1u;
	uint32_t y0 = ((src_h - dst_h) / 2u) & ~1u;
	const uint8_t *sy_base = src_nv12 + (size_t)y0 * src_stride + x0;
	const uint8_t *su_base = src_nv12 + src_uv_off + (size_t)(y0 / 2u) * src_stride + x0;

	/* M4 Dynamic Stock IPE680 produces native NV12 (CbCr / UV); preserve U/V order directly. */
	if (!video_range) {
		for (uint32_t y = 0u; y < dst_h; y++) {
			memcpy(dst_y + (size_t)y * dst_y_stride, sy_base + (size_t)y * src_stride, dst_w);
		}
		for (uint32_t y = 0u; y < dst_h / 2u; y++) {
			memcpy(dst_uv + (size_t)y * dst_uv_stride, su_base + (size_t)y * src_stride, dst_w);
		}
		return;
	}

	static bool lut_ready = false;
	static uint8_t y_lut[256], uv_lut[256];
	if (!lut_ready) {
		for (uint32_t i = 0u; i < 256u; i++) {
			y_lut[i] = (uint8_t)(16u + (i * 219u + 127u) / 255u);
			uv_lut[i] = (uint8_t)(16u + (i * 224u + 127u) / 255u);
		}
		lut_ready = true;
	}
	for (uint32_t y = 0u; y < dst_h; y++) {
		const uint8_t *sr = sy_base + (size_t)y * src_stride;
		uint8_t *dr = dst_y + (size_t)y * dst_y_stride;
		for (uint32_t x = 0u; x < dst_w; x++) {
			dr[x] = y_lut[sr[x]];
		}
	}
	for (uint32_t y = 0u; y < dst_h / 2u; y++) {
		const uint8_t *sr = su_base + (size_t)y * src_stride;
		uint8_t *dr = dst_uv + (size_t)y * dst_uv_stride;
		for (uint32_t x = 0u; x < dst_w; x++) {
			dr[x] = uv_lut[sr[x]];
		}
	}
}

static inline int32_t
spg3_clamp_i32(int32_t v, int32_t lo, int32_t hi)
{
	return v < lo ? lo : (v > hi ? hi : v);
}

static inline void
spg3_catmull_weights(float t, float w[4])
{
	float t2 = t * t;
	float t3 = t2 * t;
	w[0] = -0.5f * t + t2 - 0.5f * t3;
	w[1] = 1.0f - 2.5f * t2 + 1.5f * t3;
	w[2] = 0.5f * t + 2.0f * t2 - 1.5f * t3;
	w[3] = -0.5f * t2 + 0.5f * t3;
}

void
spg3_copy_nv21_to_nv12_zoom_crop(const uint8_t *src_nv21, uint32_t src_w, uint32_t src_h,
    uint32_t src_stride, uint32_t src_uv_off,
    uint8_t *dst_y, size_t dst_y_stride, uint8_t *dst_uv, size_t dst_uv_stride,
    uint32_t dst_w, uint32_t dst_h, bool video_range, float zoom)
{
	if (src_nv21 == NULL || dst_y == NULL || dst_uv == NULL ||
	    src_w < 4u || src_h < 4u || dst_w < 2u || dst_h < 2u) {
		return;
	}
	if (!isfinite(zoom) || zoom <= 1.01f) {
		if (dst_w <= src_w && dst_h <= src_h) {
			spg3_copy_nv21_to_nv12_crop(src_nv21, src_w, src_h, src_stride, src_uv_off,
			    dst_y, dst_y_stride, dst_uv, dst_uv_stride, dst_w, dst_h, video_range);
			return;
		}
		zoom = 1.0f;
	}
	if (zoom > 8.0f) {
		zoom = 8.0f;
	}

	static bool z_lut_ready = false;
	static uint8_t z_y_lut[256], z_uv_lut[256];
	if (!z_lut_ready) {
		for (uint32_t i = 0; i < 256u; i++) {
			z_y_lut[i] = (uint8_t)(16u + (i * 219u + 127u) / 255u);
			z_uv_lut[i] = (uint8_t)(16u + (i * 224u + 127u) / 255u);
		}
		z_lut_ready = true;
	}

	/* Aspect-matched center ROI inside src_w x src_h scaled by 1/zoom (2x ISZ crop) */
	float base_w, base_h;
	if ((uint64_t)src_w * (uint64_t)dst_h >= (uint64_t)dst_w * (uint64_t)src_h) {
		base_h = (float)src_h;
		base_w = base_h * ((float)dst_w / (float)dst_h);
	} else {
		base_w = (float)src_w;
		base_h = base_w * ((float)dst_h / (float)dst_w);
	}
	float roi_w = base_w / zoom;
	float roi_h = base_h / zoom;
	float x0 = 0.5f * ((float)src_w - roi_w);
	float y0 = 0.5f * ((float)src_h - roi_h);
	float sx_step = roi_w / (float)dst_w;
	float sy_step = roi_h / (float)dst_h;
	const int32_t sw_max = (int32_t)src_w - 1;
	const int32_t sh_max = (int32_t)src_h - 1;

	/* Precompute horizontal 4-tap Catmull-Rom taps for crisp 2x ISZ Y resampling */
	int32_t *x_tap = (int32_t *)malloc((size_t)dst_w * 4u * sizeof(int32_t));
	float *x_wt = (float *)malloc((size_t)dst_w * 4u * sizeof(float));
	if (x_tap != NULL && x_wt != NULL) {
		for (uint32_t dx = 0; dx < dst_w; dx++) {
			float sx = x0 + ((float)dx + 0.5f) * sx_step - 0.5f;
			int32_t ix = (int32_t)floorf(sx);
			float fx = sx - (float)ix;
			spg3_catmull_weights(fx, &x_wt[(size_t)dx * 4u]);
			x_tap[(size_t)dx * 4u + 0u] = spg3_clamp_i32(ix - 1, 0, sw_max);
			x_tap[(size_t)dx * 4u + 1u] = spg3_clamp_i32(ix + 0, 0, sw_max);
			x_tap[(size_t)dx * 4u + 2u] = spg3_clamp_i32(ix + 1, 0, sw_max);
			x_tap[(size_t)dx * 4u + 3u] = spg3_clamp_i32(ix + 2, 0, sw_max);
		}
		for (uint32_t dy = 0; dy < dst_h; dy++) {
			float sy = y0 + ((float)dy + 0.5f) * sy_step - 0.5f;
			int32_t iy = (int32_t)floorf(sy);
			float fy = sy - (float)iy;
			float wy[4];
			spg3_catmull_weights(fy, wy);
			const uint8_t *r0 = src_nv21 + (size_t)spg3_clamp_i32(iy - 1, 0, sh_max) * src_stride;
			const uint8_t *r1 = src_nv21 + (size_t)spg3_clamp_i32(iy + 0, 0, sh_max) * src_stride;
			const uint8_t *r2 = src_nv21 + (size_t)spg3_clamp_i32(iy + 1, 0, sh_max) * src_stride;
			const uint8_t *r3 = src_nv21 + (size_t)spg3_clamp_i32(iy + 2, 0, sh_max) * src_stride;
			uint8_t *dr = dst_y + (size_t)dy * dst_y_stride;
			for (uint32_t dx = 0; dx < dst_w; dx++) {
				const int32_t *xt = &x_tap[(size_t)dx * 4u];
				const float *wx = &x_wt[(size_t)dx * 4u];
				float v0 = wx[0] * r0[xt[0]] + wx[1] * r0[xt[1]] + wx[2] * r0[xt[2]] + wx[3] * r0[xt[3]];
				float v1 = wx[0] * r1[xt[0]] + wx[1] * r1[xt[1]] + wx[2] * r1[xt[2]] + wx[3] * r1[xt[3]];
				float v2 = wx[0] * r2[xt[0]] + wx[1] * r2[xt[1]] + wx[2] * r2[xt[2]] + wx[3] * r2[xt[3]];
				float v3 = wx[0] * r3[xt[0]] + wx[1] * r3[xt[1]] + wx[2] * r3[xt[2]] + wx[3] * r3[xt[3]];
				int32_t val = (int32_t)(wy[0] * v0 + wy[1] * v1 + wy[2] * v2 + wy[3] * v3 + 0.5f);
				uint8_t u8 = (uint8_t)spg3_clamp_i32(val, 0, 255);
				dr[dx] = video_range ? z_y_lut[u8] : u8;
			}
		}
	} else {
		/* Low-memory bilinear fallback */
		for (uint32_t dy = 0; dy < dst_h; dy++) {
			float sy = y0 + ((float)dy + 0.5f) * sy_step - 0.5f;
			int32_t iy0 = spg3_clamp_i32((int32_t)floorf(sy), 0, sh_max);
			int32_t iy1 = spg3_clamp_i32(iy0 + 1, 0, sh_max);
			float fy = sy - floorf(sy);
			if (fy < 0.0f) fy = 0.0f; else if (fy > 1.0f) fy = 1.0f;
			const uint8_t *r0 = src_nv21 + (size_t)iy0 * src_stride;
			const uint8_t *r1 = src_nv21 + (size_t)iy1 * src_stride;
			uint8_t *dr = dst_y + (size_t)dy * dst_y_stride;
			for (uint32_t dx = 0; dx < dst_w; dx++) {
				float sx = x0 + ((float)dx + 0.5f) * sx_step - 0.5f;
				int32_t ix0 = spg3_clamp_i32((int32_t)floorf(sx), 0, sw_max);
				int32_t ix1 = spg3_clamp_i32(ix0 + 1, 0, sw_max);
				float fx = sx - floorf(sx);
				if (fx < 0.0f) fx = 0.0f; else if (fx > 1.0f) fx = 1.0f;
				float top = r0[ix0] + fx * ((float)r0[ix1] - (float)r0[ix0]);
				float bot = r1[ix0] + fx * ((float)r1[ix1] - (float)r1[ix0]);
				uint8_t u8 = (uint8_t)spg3_clamp_i32((int32_t)(top + fy * (bot - top) + 0.5f), 0, 255);
				dr[dx] = video_range ? z_y_lut[u8] : u8;
			}
		}
	}
	free(x_tap);
	free(x_wt);

	/* UV plane: bilinear resampling of NV21 (V,U) -> NV12 (U,V) */
	const uint8_t *su_plane = src_nv21 + src_uv_off;
	const int32_t cw_max = (int32_t)(src_w / 2u) - 1;
	const int32_t ch_max = (int32_t)(src_h / 2u) - 1;
	const uint32_t dst_cw = dst_w / 2u;
	const uint32_t dst_ch = dst_h / 2u;
	const float cx0 = x0 * 0.5f;
	const float cy0 = y0 * 0.5f;
	for (uint32_t dy = 0; dy < dst_ch; dy++) {
		float sy = cy0 + ((float)dy + 0.5f) * sy_step - 0.5f;
		int32_t iy = (int32_t)floorf(sy);
		float fy = sy - (float)iy;
		if (fy < 0.0f) fy = 0.0f; else if (fy > 1.0f) fy = 1.0f;
		int32_t iy0 = spg3_clamp_i32(iy, 0, ch_max);
		int32_t iy1 = spg3_clamp_i32(iy + 1, 0, ch_max);
		const uint8_t *r0 = su_plane + (size_t)iy0 * src_stride;
		const uint8_t *r1 = su_plane + (size_t)iy1 * src_stride;
		uint8_t *dr = dst_uv + (size_t)dy * dst_uv_stride;
		for (uint32_t dx = 0; dx < dst_cw; dx++) {
			float sx = cx0 + ((float)dx + 0.5f) * sx_step - 0.5f;
			int32_t ix = (int32_t)floorf(sx);
			float fx = sx - (float)ix;
			if (fx < 0.0f) fx = 0.0f; else if (fx > 1.0f) fx = 1.0f;
			int32_t ix0 = spg3_clamp_i32(ix, 0, cw_max) * 2;
			int32_t ix1 = spg3_clamp_i32(ix + 1, 0, cw_max) * 2;
			/* NV21 byte 0 = V (Cr), byte 1 = U (Cb) */
			float v_top = r0[ix0 + 0] + fx * ((float)r0[ix1 + 0] - (float)r0[ix0 + 0]);
			float v_bot = r1[ix0 + 0] + fx * ((float)r1[ix1 + 0] - (float)r1[ix0 + 0]);
			float u_top = r0[ix0 + 1] + fx * ((float)r0[ix1 + 1] - (float)r0[ix0 + 1]);
			float u_bot = r1[ix0 + 1] + fx * ((float)r1[ix1 + 1] - (float)r1[ix0 + 1]);
			uint8_t u8 = (uint8_t)spg3_clamp_i32((int32_t)(u_top + fy * (u_bot - u_top) + 0.5f), 0, 255);
			uint8_t v8 = (uint8_t)spg3_clamp_i32((int32_t)(v_top + fy * (v_bot - v_top) + 0.5f), 0, 255);
			dr[dx * 2u + 0u] = video_range ? z_uv_lut[u8] : u8;
			dr[dx * 2u + 1u] = video_range ? z_uv_lut[v8] : v8;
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

		/* Hard N3a-2 gate: validate ALL ADRC-preset LTM203 PWL LUTs & capture OFE LTM targets! */
		bool captured_ltm = false;
		for (uint32_t pi = 0u; pi < ftr.num_presets; pi++) {
			if (presets[pi].pad != SPG3_PRESET_KIND_OFE_ADRC) {
				continue;
			}
			for (uint32_t di = 0u; di < presets[pi].num_deltas; di++) {
				const struct spg4_preset_delta_desc *dl = &deltas[presets[pi].first_delta + di];
				uint32_t dmi_addr = 0u, dmi_len = 0u;
				bool has_dmi = spg4_lookup_stage_dmi(blob, stages, chunks, relocs,
				    dl->stage_idx, dl->buf_id, dl->dst_offset, &dmi_addr, &dmi_len);
				if (dl->length == 512u && (!has_dmi || dmi_addr == SPG3_OFE_DMI_LTM_MSCALE)) {
					if (!spg3_validate_ltm203_master_scale_512b(blob + dl->file_offset, NULL)) {
						return false;
					}
				} else if (has_dmi && dmi_addr == SPG3_OFE_DMI_LTM_MCURVE && dl->length == 256u) {
					if (!spg3_validate_ltm203_pwl12_lut(blob + dl->file_offset, 64u, NULL)) {
						return false;
					}
				} else if (dl->length == 64u &&
				    (!has_dmi || dmi_addr == SPG3_OFE_DMI_LTM_SCURVE || dmi_addr == SPG3_OFE_DMI_LTM_SSCALE)) {
					if (!spg3_validate_ltm203_pwl12_lut(blob + dl->file_offset, 16u, NULL)) {
						return false;
					}
				}
				if (!captured_ltm && has_dmi && dmi_len == dl->length &&
				    (dmi_addr == SPG3_OFE_DMI_LTM_MCURVE || dmi_addr == SPG3_OFE_DMI_LTM_MSCALE ||
				     dmi_addr == SPG3_OFE_DMI_LTM_SCURVE || dmi_addr == SPG3_OFE_DMI_LTM_SSCALE) &&
				    out->num_ltm_targets < SPG4_MAX_LTM_TARGETS) {
					struct spg_ltm_target *t = &out->ltm_targets[out->num_ltm_targets++];
					t->stage_idx = dl->stage_idx;
					t->dmi_addr = dmi_addr;
					t->buf_id = dl->buf_id;
					t->dst_offset = dl->dst_offset;
					t->length = dl->length;
				}
			}
			if (out->num_ltm_targets > 0u) {
				captured_ltm = true;
			}
		}
	}

	/* Also enforce 17-bit LTM203 Master Scale integrity on base OFE stage chunks */
	for (uint32_t s = 0u; s < h->num_stages; s++) {
		if (ctxs[stages[s].ctx_id].core_id != 1u) {
			continue;
		}
		const struct spg4_stage_desc *st = &stages[s];
		for (uint32_t r = 0u; r < st->num_relocs; r++) {
			const struct spg4_reloc_desc *rl = &relocs[st->first_reloc + r];
			if (rl->shift8 != 0u || rl->dst_offset < 4u) {
				continue;
			}
			uint32_t w0 = 0u, w2 = 0u;
			if (!spg4_read_stage_u32(blob, stages, chunks, s, rl->dst_buf_id, rl->dst_offset - 4u, &w0) ||
			    !spg4_read_stage_u32(blob, stages, chunks, s, rl->dst_buf_id, rl->dst_offset + 4u, &w2)) {
				continue;
			}
			uint32_t op = w0 >> 24;
			uint32_t dlen = (w0 & 0xFFFFu) + 1u;
			if ((op == 1u || op == 2u) && w2 == SPG3_OFE_DMI_LTM_MSCALE && dlen == 512u) {
				for (int32_t ps = (int32_t)s; ps >= 0; ps--) {
					bool found_chunk = false;
					const struct spg4_stage_desc *pst = &stages[ps];
					for (uint32_t c = 0u; c < pst->num_chunks; c++) {
						const struct spg4_chunk_desc *ch = &chunks[pst->first_chunk + c];
						if (ch->buf_id == rl->src_buf_id && rl->src_offset >= ch->dst_offset &&
						    ch->length >= 512u && rl->src_offset - ch->dst_offset <= ch->length - 512u) {
							const uint8_t *pay = blob + ch->file_offset + (rl->src_offset - ch->dst_offset);
							if (!spg3_validate_ltm203_master_scale_512b(pay, NULL)) {
								return false;
							}
							found_chunk = true;
							break;
						}
					}
					if (found_chunk) break;
				}
			}
		}
	}

	/* Phase N4: capture silicon-verified IPE680 ANR142 (0x04a48) & ASF352 (DMI 0x01011c08 word0) targets */
	for (uint32_t s = 0u; s < h->num_stages && out->num_nr_targets < SPG4_MAX_NR_TARGETS; s++) {
		if (ctxs[stages[s].ctx_id].core_id != 0u) {
			continue;
		}
		const struct spg4_stage_desc *st = &stages[s];
		for (uint32_t r = 0u; r < st->num_relocs && out->num_nr_targets < SPG4_MAX_NR_TARGETS; r++) {
			const struct spg4_reloc_desc *rl = &relocs[st->first_reloc + r];
			if (rl->shift8 != 0u || rl->dst_offset < 4u) {
				continue;
			}
			uint32_t w0 = 0u, w2 = 0u;
			if (!spg4_read_stage_u32(blob, stages, chunks, s, rl->dst_buf_id, rl->dst_offset - 4u, &w0) ||
			    !spg4_read_stage_u32(blob, stages, chunks, s, rl->dst_buf_id, rl->dst_offset + 4u, &w2)) {
				continue;
			}
			uint32_t op = w0 >> 24;
			if ((op == 1u || op == 2u) && w2 == SPG3_IPE_DMI_ASF_GAIN) {
				uint32_t first_w = 0u;
				if (spg4_read_stage_u32(blob, stages, chunks, s, rl->src_buf_id, rl->src_offset, &first_w) &&
				    (first_w & 0xFFFFu) == 0xFF00u &&
				    !spg_nr_target_exists(out->nr_targets, out->num_nr_targets, s,
				        SPG_NR_TARGET_ASF_GAIN_W0, rl->src_buf_id, rl->src_offset)) {
					struct spg_nr_target *nt = &out->nr_targets[out->num_nr_targets++];
					nt->stage_idx = s;
					nt->kind = SPG_NR_TARGET_ASF_GAIN_W0;
					nt->buf_id = rl->src_buf_id;
					nt->dst_offset = rl->src_offset;
					nt->base_val = first_w;
					nt->length = (w0 & 0xFFFFu) + 1u;
				}
			}
		}
		for (uint32_t c = 0u; c < st->num_chunks && out->num_nr_targets < SPG4_MAX_NR_TARGETS; c++) {
			const struct spg4_chunk_desc *ch = &chunks[st->first_chunk + c];
			spg_scan_cdm_chunk_for_reg(blob + ch->file_offset, ch->length,
			    s, ch->buf_id, ch->dst_offset, SPG3_IPE_REG_ANR_P0_SCALE, 0x0080u, 0x0200u,
			    out->nr_targets, &out->num_nr_targets, SPG4_MAX_NR_TARGETS);
		}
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

float
spg4_effective_noise_iso(float sensor_gain, float digital_gain, float drc_gain)
{
	/*
	 * Stock Qualcomm AECXCore effective ISO = 100 * real_gain * adrc_gain.
	 * Under ADRC shadow lift (e.g. G=2.58x, ADRC=2.94 -> noise-equivalent ISO ~780 -> T800),
	 * IPE680 4-pass ANR142 (0x4a28..0x4ad8) and ASF352 (0x1011c08/0xb011c08) must match the
	 * post-ADRC amplified shadow noise floor rather than pre-ADRC sensor gain alone.
	 */
	float sg = (isfinite(sensor_gain) && sensor_gain > 0.0f) ? sensor_gain : 1.0f;
	float dg = (isfinite(digital_gain) && digital_gain > 0.25f) ? digital_gain : 1.0f;
	float dr = (isfinite(drc_gain) && drc_gain >= 1.0f) ? drc_gain : 1.0f;
	float iso = 100.0f * sg * dg * dr;
	if (!isfinite(iso) || iso < 50.0f) {
		return 50.0f;
	}
	if (iso > 12800.0f) {
		return 12800.0f;
	}
	return iso;
}

float
spg4_mfnr_noise_iso(float sensor_gain, float digital_gain, float drc_gain)
{
	/*
	 * 5F-MFNR noise-tier ISO: temporal 5-frame fusion already delivers ~sqrt(5) SNR gain and
	 * OFE ADRC boosts midtone texture by ~sqrt(ADRC) (full ADRC applies only to deep shadow toe).
	 * Scaling by sqrt(ADRC) keeps indoor G=2.8..3.3x shots in sharp T400 instead of over-smoothed
	 * T800 while preserving full T1600..T6400 denoising in true low light.
	 */
	float dr = (isfinite(drc_gain) && drc_gain >= 1.0f) ? drc_gain : 1.0f;
	return spg4_effective_noise_iso(sensor_gain, digital_gain, sqrtf(dr));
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
				double w = (in_cy && x >= cx0 && x < cx1) ? 4.0 : 1.0;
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

void
spg4_raw10_to_ds4_luma(const uint8_t *raw10, uint32_t width, uint32_t height,
    uint32_t stride, uint8_t *out_ds4)
{
	/*
	 * Fast anti-aliased 4x4 box filter + black-level-16 sqrt gamma LUT from RGGB MIPI_RAW10
	 * (4096x3072 -> 1024x768 DS4 8-bit perceptual luma):
	 * averages all 8 Bayer green MSBs (Gr0,Gr1 on even rows + Gb0,Gb1 on odd rows) per 4x4 block,
	 * then maps through lut[v] = (v <= 16) ? 0 : round(255 * sqrt((v - 16) / 239.0)).
	 * Lifts dark indoor keyboard/deskmat texture 4-8x so Stock libswregistrationalgo.so & 4x3 tile
	 * parallax residual verification match Stock YUV gamma contrast while preserving ZNCC scaling!
	 */
	static const uint8_t k_ds4_gamma_lut[256] = {
		  0u,   0u,   0u,   0u,   0u,   0u,   0u,   0u,   0u,   0u,   0u,   0u,   0u,   0u,   0u,   0u,
		  0u,  16u,  23u,  29u,  33u,  37u,  40u,  44u,  47u,  49u,  52u,  55u,  57u,  59u,  62u,  64u,
		 66u,  68u,  70u,  72u,  74u,  76u,  77u,  79u,  81u,  82u,  84u,  86u,  87u,  89u,  90u,  92u,
		 93u,  95u,  96u,  98u,  99u, 100u, 102u, 103u, 104u, 106u, 107u, 108u, 109u, 111u, 112u, 113u,
		114u, 115u, 117u, 118u, 119u, 120u, 121u, 122u, 123u, 125u, 126u, 127u, 128u, 129u, 130u, 131u,
		132u, 133u, 134u, 135u, 136u, 137u, 138u, 139u, 140u, 141u, 142u, 143u, 144u, 145u, 146u, 147u,
		148u, 148u, 149u, 150u, 151u, 152u, 153u, 154u, 155u, 156u, 156u, 157u, 158u, 159u, 160u, 161u,
		162u, 162u, 163u, 164u, 165u, 166u, 167u, 167u, 168u, 169u, 170u, 171u, 171u, 172u, 173u, 174u,
		175u, 175u, 176u, 177u, 178u, 178u, 179u, 180u, 181u, 181u, 182u, 183u, 184u, 184u, 185u, 186u,
		187u, 187u, 188u, 189u, 190u, 190u, 191u, 192u, 192u, 193u, 194u, 194u, 195u, 196u, 197u, 197u,
		198u, 199u, 199u, 200u, 201u, 201u, 202u, 203u, 203u, 204u, 205u, 205u, 206u, 207u, 207u, 208u,
		209u, 209u, 210u, 211u, 211u, 212u, 213u, 213u, 214u, 214u, 215u, 216u, 216u, 217u, 218u, 218u,
		219u, 219u, 220u, 221u, 221u, 222u, 223u, 223u, 224u, 224u, 225u, 226u, 226u, 227u, 227u, 228u,
		229u, 229u, 230u, 230u, 231u, 232u, 232u, 233u, 233u, 234u, 234u, 235u, 236u, 236u, 237u, 237u,
		238u, 238u, 239u, 240u, 240u, 241u, 241u, 242u, 242u, 243u, 244u, 244u, 245u, 245u, 246u, 246u,
		247u, 247u, 248u, 249u, 249u, 250u, 250u, 251u, 251u, 252u, 252u, 253u, 253u, 254u, 254u, 255u,
	};
	if (raw10 == NULL || out_ds4 == NULL || width < 4u || height < 4u) {
		return;
	}
	uint32_t ds_w = width / 4u;
	uint32_t ds_h = height / 4u;
	for (uint32_t dy = 0u; dy < ds_h; dy++) {
		uint32_t y0 = dy * 4u;
		const uint8_t *r0 = raw10 + (size_t)(y0 + 0u) * stride;
		const uint8_t *r1 = r0 + stride;
		const uint8_t *r2 = r1 + stride;
		const uint8_t *r3 = r2 + stride;
		uint8_t *dst = out_ds4 + (size_t)dy * ds_w;
		for (uint32_t dx = 0u; dx < ds_w; dx++) {
			size_t bo = (size_t)dx * 5u;
			uint32_t sum = (uint32_t)r0[bo + 1u] + (uint32_t)r0[bo + 3u] +
			               (uint32_t)r1[bo + 0u] + (uint32_t)r1[bo + 2u] +
			               (uint32_t)r2[bo + 1u] + (uint32_t)r2[bo + 3u] +
			               (uint32_t)r3[bo + 0u] + (uint32_t)r3[bo + 2u];
			dst[dx] = k_ds4_gamma_lut[(sum + 4u) >> 3];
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

	/* 5. Hardened physical, parallax & inlier-residual bounds: prevent diagonal ghosting */
	double shift = hypot(H[2], H[5]);
	if (mean_shift_px_out != NULL) {
		*mean_shift_px_out = (float)shift;
	}
	double det = H[0] * H[4] - H[1] * H[3];
	double persp_corner = fabs(H[6]) * cx_img + fabs(H[7]) * cy_img;
	if (!isfinite(shift) || shift > 80.0 ||
	    !isfinite(det) || det < 0.85 || det > 1.18 ||
	    !isfinite(persp_corner) || persp_corner > 0.08 ||
	    fabs(H[0] - 1.0) > 0.04 || fabs(H[4] - 1.0) > 0.04 ||
	    fabs(H[1]) > 0.04 || fabs(H[3]) > 0.04 ||
	    fabs(H[6]) > 2.0e-5 || fabs(H[7]) > 2.0e-5) {
		return false;
	}

	/* Verify worst-case corner warp displacement <= 96 px and projective denom stays well-conditioned */
	static const double k_csx[4] = { -1.0,  1.0, -1.0,  1.0 };
	static const double k_csy[4] = { -1.0, -1.0,  1.0,  1.0 };
	for (int c = 0; c < 4; c++) {
		double px = k_csx[c] * cx_img;
		double py = k_csy[c] * cy_img;
		double den = H[6] * px + H[7] * py + 1.0;
		if (!isfinite(den) || den <= 0.80) {
			return false;
		}
		double wx = (H[0] * px + H[1] * py + H[2]) / den;
		double wy = (H[3] * px + H[4] * py + H[5]) / den;
		if (hypot(wx - px, wy - py) > 96.0) {
			return false;
		}
	}

	/* Verify mean inlier reprojection residual under final H (rejects non-planar parallax/ghosting) */
	double res_sum = 0.0;
	int res_cnt = 0;
	for (int k = 0; k < nvalid; k++) {
		if (w_in[k] <= 0.0) continue;
		double x = tx_c[k], y = ty_c[k];
		double den = H[6] * x + H[7] * y + 1.0;
		if (!isfinite(den) || fabs(den) < 0.5) continue;
		double wx = (H[0] * x + H[1] * y + H[2]) / den;
		double wy = (H[3] * x + H[4] * y + H[5]) / den;
		res_sum += hypot(wx - (x + tdx[k]), wy - (y + tdy[k]));
		res_cnt++;
	}
	if (res_cnt < 3 || (res_sum / (double)res_cnt) > 2.2) {
		return false;
	}

	for (int i = 0; i < 8; i++) {
		out_h9[i] = H[i];
	}
	out_h9[8] = 0.0; /* Titan 980 ICA1 adds implicit +1.0 to h22 */
	return true;
}

bool
spg4_verify_ds4_warp_residual(const uint8_t *anchor_ds4, const uint8_t *ref_ds4,
    uint32_t ds4_w, uint32_t ds4_h, uint32_t full_w, uint32_t full_h,
    const uint32_t ica1_hw[9], float max_corner_disp_px,
    float *global_err_px_out, float *worst_tile_err_px_out)
{
	if (global_err_px_out != NULL) *global_err_px_out = 0.0f;
	if (worst_tile_err_px_out != NULL) *worst_tile_err_px_out = 0.0f;
	if (anchor_ds4 == NULL || ref_ds4 == NULL || ica1_hw == NULL ||
	    ds4_w < 32u || ds4_h < 24u || full_w < ds4_w || full_h < ds4_h) {
		return false;
	}
	/* Decode exact quantized Titan 980 ICA1 2.0x centered matrix back to full-res homography */
	double h00 = spg4_decode_ica1_f24(ica1_hw[0]);
	double h01 = spg4_decode_ica1_f24(ica1_hw[1]);
	double h02 = spg4_decode_ica1_f24(ica1_hw[2]) * 0.5;
	double h10 = spg4_decode_ica1_f24(ica1_hw[3]);
	double h11 = spg4_decode_ica1_f24(ica1_hw[4]);
	double h12 = spg4_decode_ica1_f24(ica1_hw[5]) * 0.5;
	double h20 = spg4_decode_ica1_f24(ica1_hw[6]) * 2.0;
	double h21 = spg4_decode_ica1_f24(ica1_hw[7]) * 2.0;
	double h22 = spg4_decode_ica1_f24(ica1_hw[8]) + 1.0;
	if (!isfinite(h22) || fabs(h22) < 0.5) {
		return false;
	}
	double inv22 = 1.0 / h22;
	double sx = (double)ds4_w / (double)full_w;
	double sy = (double)ds4_h / (double)full_h;
	double full_per_ds4 = (double)full_w / (double)ds4_w;
	/* Map full-res centered H -> DS4 centered H_d */
	double hd00 = h00 * inv22;
	double hd01 = h01 * inv22;
	double hd02 = (h02 * inv22) * sx;
	double hd10 = h10 * inv22;
	double hd11 = h11 * inv22;
	double hd12 = (h12 * inv22) * sy;
	double hd20 = (h20 * inv22) / sx;
	double hd21 = (h21 * inv22) / sy;

	const double half_w = 0.5 * (double)ds4_w;
	const double half_h = 0.5 * (double)ds4_h;
	const uint32_t x_lo = ds4_w / 12u;
	const uint32_t x_hi = ds4_w - x_lo;
	const uint32_t y_lo = ds4_h / 12u;
	const uint32_t y_hi = ds4_h - y_lo;
	const uint32_t nx = 4u, ny = 3u;
	const uint32_t step = (ds4_w >= 512u) ? 2u : 1u;

	double err_sum = 0.0;
	double worst_err = 0.0;
	double worst_zncc = 1.0;
	uint32_t tex_tiles = 0u;
	uint32_t bad_tiles = 0u;

	for (uint32_t ty = 0u; ty < ny; ty++) {
		uint32_t r0 = y_lo + (ty * (y_hi - y_lo)) / ny;
		uint32_t r1 = y_lo + ((ty + 1u) * (y_hi - y_lo)) / ny;
		if (r0 < 2u) r0 = 2u;
		if (r1 + 2u > ds4_h) r1 = ds4_h - 2u;
		for (uint32_t tx = 0u; tx < nx; tx++) {
			uint32_t c0 = x_lo + (tx * (x_hi - x_lo)) / nx;
			uint32_t c1 = x_lo + ((tx + 1u) * (x_hi - x_lo)) / nx;
			if (c0 < 2u) c0 = 2u;
			if (c1 + 2u > ds4_w) c1 = ds4_w - 2u;

			double sum_a = 0.0, sum_r = 0.0;
			double sum_aa = 0.0, sum_rr = 0.0, sum_ar = 0.0;
			double sum_g2 = 0.0;
			double s_xx = 0.0, s_xy = 0.0, s_yy = 0.0;
			double s_gxa = 0.0, s_gya = 0.0, s_gxr = 0.0, s_gyr = 0.0;
			double s_gx = 0.0, s_gy = 0.0;
			uint32_t cnt = 0u;

			for (uint32_t y = r0; y < r1; y += step) {
				const uint8_t *arow = anchor_ds4 + (size_t)y * ds4_w;
				const uint8_t *arow_m = anchor_ds4 + (size_t)(y - 1u) * ds4_w;
				const uint8_t *arow_p = anchor_ds4 + (size_t)(y + 1u) * ds4_w;
				double cy = (double)y - half_h;
				for (uint32_t x = c0; x < c1; x += step) {
					double cx = (double)x - half_w;
					double den = hd20 * cx + hd21 * cy + 1.0;
					if (den <= 0.5) {
						continue;
					}
					double rx = (hd00 * cx + hd01 * cy + hd02) / den + half_w;
					double ry = (hd10 * cx + hd11 * cy + hd12) / den + half_h;
					if (rx < 1.0 || ry < 1.0 || rx >= (double)(ds4_w - 2u) || ry >= (double)(ds4_h - 2u)) {
						continue;
					}
					uint32_t ix = (uint32_t)rx;
					uint32_t iy = (uint32_t)ry;
					double fx = rx - (double)ix;
					double fy = ry - (double)iy;
					const uint8_t *rp0 = ref_ds4 + (size_t)iy * ds4_w + ix;
					const uint8_t *rp1 = rp0 + ds4_w;
					double top = (double)rp0[0] * (1.0 - fx) + (double)rp0[1] * fx;
					double bot = (double)rp1[0] * (1.0 - fx) + (double)rp1[1] * fx;
					double rv = top * (1.0 - fy) + bot * fy;
					double av = (double)arow[x];
					double gx = 0.5 * ((double)arow[x + 1u] - (double)arow[x - 1u]);
					double gy = 0.5 * ((double)arow_p[x] - (double)arow_m[x]);

					sum_a += av;
					sum_r += rv;
					sum_aa += av * av;
					sum_rr += rv * rv;
					sum_ar += av * rv;
					sum_g2 += gx * gx + gy * gy;
					s_xx += gx * gx;
					s_xy += gx * gy;
					s_yy += gy * gy;
					s_gxa += gx * av;
					s_gya += gy * av;
					s_gxr += gx * rv;
					s_gyr += gy * rv;
					s_gx += gx;
					s_gy += gy;
					cnt++;
				}
			}
			if (cnt < 64u) {
				continue;
			}
			double inv_n = 1.0 / (double)cnt;
			double ma = sum_a * inv_n;
			double mr = sum_r * inv_n;
			double va = sum_aa * inv_n - ma * ma;
			double vr = sum_rr * inv_n - mr * mr;
			double cov = sum_ar * inv_n - ma * mr;
			double rms_grad = sqrt(0.5 * sum_g2 * inv_n);
			if (va < 36.0 || vr < 16.0 || rms_grad < 2.0) {
				continue; /* Skip flat featureless sky/wall tiles */
			}
			double zncc = cov / sqrt(va * vr);
			if (zncc > 1.0) zncc = 1.0;
			if (zncc < -1.0) zncc = -1.0;
			/* Wave 40: 2x2 Lucas-Kanade gradient-projected residual displacement on affine-matched
			 * (rv_n - av). Unlike total L2 residual sqrt(1-zncc^2)*std/grad, projecting onto (gx,gy)
			 * is orthogonal to uncorrelated ISO-445..1600 photon shot noise & display PWM flicker,
			 * while still catching true sub-pixel mis-registration and parallax >= 1.5 px! */
			double gain_r = (vr > 1.0) ? (cov / vr) : 1.0;
			if (gain_r < 0.70) gain_r = 0.70;
			if (gain_r > 1.40) gain_r = 1.40;
			double off_r = ma - gain_r * mr;
			double bx = gain_r * s_gxr + off_r * s_gx - s_gxa;
			double by = gain_r * s_gyr + off_r * s_gy - s_gya;
			double trace_g = s_xx + s_yy;
			double det_g = s_xx * s_yy - s_xy * s_xy;
			double lk_ds4_px = 0.0;
			if (det_g > 1e-3 * trace_g * trace_g && trace_g > 1e-6) {
				double dx = (s_yy * bx - s_xy * by) / det_g;
				double dy = (-s_xy * bx + s_xx * by) / det_g;
				lk_ds4_px = hypot(dx, dy);
			} else if (trace_g > 1e-6) {
				/* 1D-edge aperture tile: project residual along dominant gradient axis */
				lk_ds4_px = hypot(bx, by) / trace_g;
			}
			double tile_err_px = full_per_ds4 * lk_ds4_px;
			/* Gross parallax / ghosting / large shift guard where linear LK saturates */
			if (zncc < 0.0) {
				tile_err_px = 16.0;
			} else if (zncc < 0.72) {
				double omz2 = 1.0 - zncc * zncc;
				double l2_px = full_per_ds4 * (sqrt(omz2 > 0.0 ? omz2 : 0.0) * sqrt(va)) / rms_grad;
				if (l2_px > tile_err_px) tile_err_px = l2_px;
				if (tile_err_px < 4.0) tile_err_px = 4.0;
			} else if (zncc < 0.85 && tile_err_px < 2.2) {
				/* Moderate correlation drop (e.g. >3px shift aliasing out of linear LK basin):
				 * verify whether un-projected residual exceeds 1.8x noise floor before trusting LK. */
				double omz2 = 1.0 - zncc * zncc;
				double l2_px = full_per_ds4 * (sqrt(omz2 > 0.0 ? omz2 : 0.0) * sqrt(va)) / rms_grad;
				if (l2_px > 6.5 && tile_err_px > 0.65) {
					tile_err_px = fmax(tile_err_px, 2.4);
				}
			}
			tex_tiles++;
			err_sum += tile_err_px;
			if (tile_err_px > worst_err) {
				worst_err = tile_err_px;
			}
			if (zncc < worst_zncc) {
				worst_zncc = zncc;
			}
			double tile_lim = (max_corner_disp_px > 8.0f) ? 1.80 : 2.20;
			if (tile_err_px > tile_lim || (zncc < 0.78 && tile_err_px > 1.50)) {
				bad_tiles++;
			}
		}
	}

	if (tex_tiles == 0u) {
		return true; /* Uniform dark/smooth scene: do not falsely reject */
	}
	double global_err = err_sum / (double)tex_tiles;
	if (global_err_px_out != NULL) *global_err_px_out = (float)global_err;
	if (worst_tile_err_px_out != NULL) *worst_tile_err_px_out = (float)worst_err;

	/* Reject global mis-registration OR widespread close-range parallax / rolling-shutter ghosting.
	 * Wave 38/40: Allow isolated local motion (1-2 changing tiles, e.g. live monitor text/cursor or
	 * swaying foliage) when global residual is clean — Spectra IPE680 HW TF/RNR rejects per-pixel
	 * local motion natively without throwing away the entire 5F-MFSR burst! */
	double global_lim = (max_corner_disp_px > 8.0f) ? 1.25 : 1.50;
	uint32_t max_bad_tiles = (tex_tiles >= 8u) ? (tex_tiles / 4u) : 1u;
	if (max_bad_tiles > 3u) max_bad_tiles = 3u;
	if (global_err > global_lim || bad_tiles > max_bad_tiles ||
	    (worst_zncc < 0.72 && (bad_tiles >= 2u || max_corner_disp_px > 6.0f))) {
		return false;
	}
	return true;
}

bool
spg4_align_burst_frames(const uint8_t *const *raw_frames, uint32_t num_frames,
    uint32_t raw_w, uint32_t raw_h, uint32_t raw_stride,
    spg4_swreg_rpc_fn swreg_fn, void *swreg_user,
    struct spg4_burst_align_result *out)
{
	if (raw_frames == NULL || out == NULL || num_frames < 2u || num_frames > SPG4_MAX_RAW_FRAMES ||
	    raw_w < 64u || raw_h < 64u || raw_stride < (raw_w * 5u) / 4u) {
		return false;
	}
	for (uint32_t i = 0u; i < num_frames; i++) {
		if (raw_frames[i] == NULL) {
			return false;
		}
	}
	memset(out, 0, sizeof(*out));
	const double id_h9[9] = { 1.0, 0.0, 0.0,  0.0, 1.0, 0.0,  0.0, 0.0, 0.0 };
	uint32_t id_hw[9];
	spg4_encode_ica1_matrix_hw(id_h9, id_hw);

	/* 1. Primary path: genuine Stock Qualcomm libswregistrationalgo.so via CAM3AD_OP_SWREG (DS4 luma) */
	if (swreg_fn != NULL) {
		uint32_t ds4_w = raw_w / 4u;
		uint32_t ds4_h = raw_h / 4u;
		size_t ds4_sz = (size_t)ds4_w * (size_t)ds4_h;
		uint8_t *ds4_pool = (uint8_t *)malloc(ds4_sz * (size_t)num_frames);
		if (ds4_pool != NULL) {
			const uint8_t *ds4_ptrs[SPG4_MAX_RAW_FRAMES];
			for (uint32_t i = 0u; i < num_frames; i++) {
				uint8_t *dst = ds4_pool + (size_t)i * ds4_sz;
				spg4_raw10_to_ds4_luma(raw_frames[i], raw_w, raw_h, raw_stride, dst);
				ds4_ptrs[i] = dst;
			}
			struct spg4_swreg_burst_out sw;
			memset(&sw, 0, sizeof(sw));
			bool sw_ok = swreg_fn(ds4_ptrs, num_frames, ds4_w, ds4_h, raw_w, raw_h, &sw, swreg_user);
			if (sw_ok && sw.anchor_index < num_frames) {
				out->used_stock_swreg = true;
				out->anchor_index = sw.anchor_index;
				out->ordered_src_idx[0] = sw.anchor_index;
				for (uint32_t i = 0u; i < num_frames && i < SPG4_MAX_RAW_FRAMES; i++) {
					out->sharp_scores[i] = sw.frames[i].sharpness_score;
				}
				float anchor_sharp = sw.frames[sw.anchor_index].sharpness_score;
				/* Rank non-anchor frames so >5F Night bursts place sharpest accepted frames in slots 1..4 */
				struct {
					uint32_t idx;
					bool     good;
					float    sharp;
					float    disp;
					uint32_t ica[9];
				} cand[SPG4_MAX_RAW_FRAMES];
				uint32_t ncand = 0u;
				uint32_t sw_call_or_conf_fails = 0u;
				out->swreg_min_sharp_ratio = 1.0f;
				for (uint32_t i = 0u; i < num_frames; i++) {
					if (i == sw.anchor_index) {
						continue;
					}
					const struct spg4_swreg_frame_info *fi = &sw.frames[i];
					out->swreg_rej_mask |= fi->reject_flags;
					if (!fi->accepted && ((fi->reject_flags & 0x3u) != 0u)) {
						/* CAM3AD_SWREG_REJ_CALL_FAILED (1<<0) | CAM3AD_SWREG_REJ_LOW_CONF (1<<1) */
						sw_call_or_conf_fails++;
					}
					if (anchor_sharp > 10.0f && fi->sharpness_score > 0.0f) {
						float sr = fi->sharpness_score / anchor_sharp;
						if (sr < out->swreg_min_sharp_ratio) {
							out->swreg_min_sharp_ratio = sr;
						}
					}
					bool too_blurry = (anchor_sharp > 10.0f &&
					    fi->sharpness_score > 0.0f &&
					    fi->sharpness_score < anchor_sharp * 0.90f);
					float gerr = 0.0f, werr = 0.0f;
					bool residual_ok = fi->accepted && !too_blurry &&
					    spg4_verify_ds4_warp_residual(ds4_ptrs[sw.anchor_index], ds4_ptrs[i],
					        ds4_w, ds4_h, raw_w, raw_h, fi->ica1_hw, fi->max_corner_disp_px,
					        &gerr, &werr);
					if (fi->accepted && !too_blurry) {
						if (gerr > out->swreg_worst_gerr) out->swreg_worst_gerr = gerr;
						if (werr > out->swreg_worst_werr) out->swreg_worst_werr = werr;
						if (!residual_ok) out->swreg_res_fail++;
					}
					if (too_blurry) {
						cand[ncand].idx = sw.anchor_index;
						cand[ncand].good = false;
						cand[ncand].sharp = -1.0f;
						cand[ncand].disp = 1e9f;
						memcpy(cand[ncand].ica, id_hw, sizeof(id_hw));
						out->blur_dropped++;
					} else if (!fi->accepted || !residual_ok) {
						cand[ncand].idx = sw.anchor_index;
						cand[ncand].good = false;
						cand[ncand].sharp = -2.0f;
						cand[ncand].disp = 1e9f;
						memcpy(cand[ncand].ica, id_hw, sizeof(id_hw));
						out->align_failed++;
					} else {
						cand[ncand].idx = i;
						cand[ncand].good = true;
						cand[ncand].sharp = fi->sharpness_score;
						cand[ncand].disp = fi->max_corner_disp_px;
						memcpy(cand[ncand].ica, fi->ica1_hw, sizeof(id_hw));
						if (fi->max_corner_disp_px > out->max_shift_px) {
							out->max_shift_px = fi->max_corner_disp_px;
						}
					}
					ncand++;
				}
				/* Wave 39: If Stock libswregistrationalgo.so itself returned CALL_FAILED/LOW_CONF
				 * ("Error in registration") on >= 2 frames causing whole-burst rejection, fall through
				 * to Section 2's hardened DS16 + DS2-LK + RANSAC aligner instead of discarding the burst! */
				bool swreg_api_collapsed = (sw_call_or_conf_fails >= 2u &&
				    spg4_should_fallback_to_single_frame(out, num_frames));
				if (!swreg_api_collapsed) {
					if (num_frames > 5u) {
						for (uint32_t a = 0u; a < ncand; a++) {
							for (uint32_t b = a + 1u; b < ncand; b++) {
								bool swap = false;
								if (cand[b].good && !cand[a].good) {
									swap = true;
								} else if (cand[b].good == cand[a].good) {
									if (cand[b].sharp > cand[a].sharp + 1e-3f) {
										swap = true;
									} else if (fabsf(cand[b].sharp - cand[a].sharp) <= 1e-3f &&
									    cand[b].disp < cand[a].disp) {
										swap = true;
									}
								}
								if (swap) {
									__typeof__(cand[0]) tmp = cand[a];
									cand[a] = cand[b];
									cand[b] = tmp;
								}
							}
						}
					}
					for (uint32_t s = 0u; s < ncand; s++) {
						out->ordered_src_idx[s + 1u] = cand[s].idx;
						memcpy(out->ica_mats[s], cand[s].ica, sizeof(id_hw));
					}
					free(ds4_pool);
					return true;
				}
				/* Reset counters before hardened DS16/DS2-LK fallback, retaining swreg diagnostic mask */
				uint32_t saved_rej_mask = out->swreg_rej_mask;
				memset(out, 0, sizeof(*out));
				out->swreg_rej_mask = saved_rej_mask;
			}
			free(ds4_pool);
		}
	}

	/* 2. Fallback path (when cam3ad / libswregistrationalgo.so unavailable): hardened DS16 + DS2-LK */
	const size_t ds16_w = raw_w / 16u;
	const size_t ds16_h = raw_h / 16u;
	const size_t ds16_sz = ds16_w * ds16_h;
	uint8_t *ds16_pool = (uint8_t *)malloc(ds16_sz * (size_t)num_frames);
	if (ds16_pool == NULL) {
		return false;
	}
	for (uint32_t i = 0u; i < num_frames; i++) {
		spg4_raw10_to_ds16_luma(raw_frames[i], raw_w, raw_h, raw_stride, ds16_pool + (size_t)i * ds16_sz);
	}
	float sharp_scores[SPG4_MAX_RAW_FRAMES] = { 0 };
	uint32_t anchor_idx = spg4_select_sharpest_anchor(ds16_pool, (uint32_t)ds16_w, (uint32_t)ds16_h,
	    num_frames, sharp_scores);
	out->used_stock_swreg = false;
	out->anchor_index = anchor_idx;
	out->ordered_src_idx[0] = anchor_idx;
	memcpy(out->sharp_scores, sharp_scores, sizeof(out->sharp_scores));

	const uint8_t *anchor_raw = raw_frames[anchor_idx];
	const uint8_t *anchor_ds16 = ds16_pool + (size_t)anchor_idx * ds16_sz;
	float anchor_sharp = sharp_scores[anchor_idx];

	struct {
		uint32_t idx;
		bool     good;
		float    sharp;
		float    shift;
		uint32_t ica[9];
	} fb_cand[SPG4_MAX_RAW_FRAMES];
	uint32_t fb_ncand = 0u;
	for (uint32_t i = 0u; i < num_frames; i++) {
		if (i == anchor_idx) {
			continue;
		}
		double h9[9] = { 1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0 };
		float shift_px = 0.0f, inlier_r = 0.0f;
		bool too_blurry = (anchor_sharp > 10.0f && sharp_scores[i] < anchor_sharp * 0.65f);
		if (too_blurry) {
			fb_cand[fb_ncand].idx = anchor_idx;
			fb_cand[fb_ncand].good = false;
			fb_cand[fb_ncand].sharp = -1.0f;
			fb_cand[fb_ncand].shift = 1e9f;
			out->blur_dropped++;
		} else {
			bool ok = spg4_estimate_centered_homography(anchor_raw, raw_frames[i],
			    anchor_ds16, ds16_pool + (size_t)i * ds16_sz,
			    raw_w, raw_h, raw_stride, h9, &shift_px, &inlier_r);
			if (!ok) {
				fb_cand[fb_ncand].idx = anchor_idx;
				fb_cand[fb_ncand].good = false;
				fb_cand[fb_ncand].sharp = -2.0f;
				fb_cand[fb_ncand].shift = 1e9f;
				memcpy(h9, id_h9, sizeof(h9));
				out->align_failed++;
			} else {
				fb_cand[fb_ncand].idx = i;
				fb_cand[fb_ncand].good = true;
				fb_cand[fb_ncand].sharp = sharp_scores[i];
				fb_cand[fb_ncand].shift = shift_px;
				if (shift_px > out->max_shift_px) {
					out->max_shift_px = shift_px;
				}
			}
		}
		spg4_encode_ica1_matrix_hw(h9, fb_cand[fb_ncand].ica);
		fb_ncand++;
	}
	if (num_frames > 5u) {
		for (uint32_t a = 0u; a < fb_ncand; a++) {
			for (uint32_t b = a + 1u; b < fb_ncand; b++) {
				bool swap = false;
				if (fb_cand[b].good && !fb_cand[a].good) {
					swap = true;
				} else if (fb_cand[b].good == fb_cand[a].good &&
				    fb_cand[b].sharp > fb_cand[a].sharp + 1e-3f) {
					swap = true;
				}
				if (swap) {
					__typeof__(fb_cand[0]) tmp = fb_cand[a];
					fb_cand[a] = fb_cand[b];
					fb_cand[b] = tmp;
				}
			}
		}
	}
	for (uint32_t s = 0u; s < fb_ncand; s++) {
		out->ordered_src_idx[s + 1u] = fb_cand[s].idx;
		memcpy(out->ica_mats[s], fb_cand[s].ica, sizeof(id_hw));
	}
	free(ds16_pool);
	return true;
}

bool
spg4_should_fallback_to_single_frame(const struct spg4_burst_align_result *res, uint32_t num_frames)
{
	if (res == NULL || num_frames < 2u) {
		return true;
	}
	uint32_t total_dropped = res->align_failed + res->blur_dropped;
	return (total_dropped >= 3u || total_dropped + 1u >= num_frames);
}

/* ---- Phase N4: OV50E40 2-Exp SHDR, Zero-Halo Bayer Fusion & 11-Tier Stock ANR/TF/ASF -------- */

uint16_t
ov50e40_quantize_analog_gain(float gain)
{
	/* Exact 6-band piecewise analog gain quantization (com.zte.sensor.ov50e40_aston.so@0x60dc..0x621c):
	 *   [1,2): step 2; [2,4): 4; [4,8): 8; [8,16): 16; [16,32): 32; [32,63.75]: 64; max 0x3fc0, & 0xfe. */
	float g = (isfinite(gain) && gain >= 1.0f) ? gain : 1.0f;
	if (g > 63.75f) g = 63.75f;
	uint32_t step = 2u;
	if (g >= 32.0f)      step = 64u;
	else if (g >= 16.0f) step = 32u;
	else if (g >= 8.0f)  step = 16u;
	else if (g >= 4.0f)  step = 8u;
	else if (g >= 2.0f)  step = 4u;
	uint32_t raw = (uint32_t)lroundf(g * 256.0f);
	uint32_t q = (raw / step) * step;
	if (q < 0x0100u) q = 0x0100u;
	if (q > 0x3fc0u) q = 0x3fc0u;
	return (uint16_t)(q & 0xFFFEu);
}

bool
ov50e40_shdr_compute_exposure(uint32_t fll_min, uint32_t active_h, uint32_t prev_long_lines,
    uint32_t want_long_lines, float want_long_gain, float want_ratio, bool fast_mode,
    struct ov50e40_shdr_exp_plan *out)
{
	if (out == NULL || active_h < 64u || fll_min <= active_h + OV50E40_SHDR_LINE_BUF_OH + 8u) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	const uint32_t margin = fast_mode ? 16u : 32u;
	const uint32_t min_lines = fast_mode ? 4u : 8u;
	float ratio = (isfinite(want_ratio) && want_ratio >= 1.0f) ? want_ratio : 1.0f;
	if (ratio > 16.0f) ratio = 16.0f;

	/* Quantize Long analog gain & pick dynamic DCG (0x3506: >= 4.0x -> 0xfb else 0xf9) */
	uint16_t lg_reg = ov50e40_quantize_analog_gain(want_long_gain);
	float lg_eff = (float)lg_reg / 256.0f;
	uint16_t sg_reg = lg_reg; /* Start matching analog gain; reduce short gain if exposure hits min_lines */

	uint32_t long_l = (want_long_lines < min_lines) ? min_lines : want_long_lines;
	long_l &= ~1u;
	if (long_l < min_lines) long_l = min_lines;

	uint32_t short_l = (uint32_t)lroundf((float)long_l / ratio);
	if (short_l < min_lines) {
		/* Spill remaining ratio into lower short analog gain (preserving exact exposure ratio) */
		float need_g = lg_eff / (ratio * ((float)min_lines / (float)long_l));
		sg_reg = ov50e40_quantize_analog_gain(need_g);
		short_l = min_lines;
	}
	short_l &= ~1u;
	if (short_l < min_lines) short_l = min_lines;

	/* Ensure FLL accommodates long + short + 3*margin + 1 AND staggered line buffer (active_h + 74 + short) */
	uint32_t fll = fll_min;
	uint32_t fll_need_sum = long_l + short_l + 3u * margin + 2u;
	uint32_t fll_need_buf = active_h + OV50E40_SHDR_LINE_BUF_OH + short_l;
	if (fll < fll_need_sum) fll = fll_need_sum;
	if (fll < fll_need_buf) fll = fll_need_buf;
	if (fll > 0xFFFFFEu) fll = 0xFFFFFEu;

	/* Mandatory OV50E40 anti-tearing FLL guard (com.zte.sensor.ov50e40_aston.so@0x6850..0x68c4):
	 * if (new_fll - prev_long_lines) in {0, 1, 2, 3}, force new_fll = prev_long_lines + 4! */
	bool guard_hit = false;
	if (prev_long_lines > 0u && fll >= prev_long_lines && (fll - prev_long_lines) < 4u) {
		fll = prev_long_lines + 4u;
		guard_hit = true;
	}

	/* Enforce strict staggered hardware line-buffer & interlock ceilings */
	uint32_t max_short_buf = (fll > active_h + OV50E40_SHDR_LINE_BUF_OH)
	    ? (fll - active_h - OV50E40_SHDR_LINE_BUF_OH) : min_lines;
	uint32_t max_short_half = (fll > 2u * margin) ? ((fll - 2u * margin) / 2u) : min_lines;
	uint32_t max_short = (max_short_buf < max_short_half) ? max_short_buf : max_short_half;
	max_short &= ~1u;
	if (max_short < min_lines) max_short = min_lines;
	if (short_l > max_short) short_l = max_short;

	uint32_t max_long = (fll > short_l + 3u * margin + 1u) ? (fll - short_l - 3u * margin - 1u) : min_lines;
	max_long &= ~1u;
	if (max_long < min_lines) max_long = min_lines;
	if (long_l > max_long) long_l = max_long;

	if (short_l >= long_l) {
		if (long_l > min_lines + 2u) {
			short_l = (long_l - 2u) & ~1u;
		} else {
			short_l = min_lines;
			long_l = min_lines + 2u;
		}
	}

	float sg_eff = (float)sg_reg / 256.0f;
	out->fll = fll;
	out->long_lines = long_l;
	out->short_lines = short_l;
	out->long_gain_reg = lg_reg;
	out->short_gain_reg = sg_reg;
	out->long_dgain_reg = 0x0400u;  /* 1.0x Q10 */
	out->short_dgain_reg = 0x0400u; /* 1.0x Q10 */
	out->dcg_r3506 = (lg_reg >= 0x0400u) ? 0xfbu : 0xf9u;
	out->fll_guard_applied = guard_hit;
	out->effective_ratio = ((float)long_l * lg_eff) / ((float)short_l * sg_eff);
	return true;
}

uint32_t
ov50e40_shdr_build_reg_seq(const struct ov50e40_shdr_exp_plan *plan, bool grouphold,
    struct ov50e40_shdr_reg_write *out_regs, uint32_t max_regs)
{
	if (plan == NULL || out_regs == NULL || max_regs < (grouphold ? 23u : 20u)) {
		return 0u;
	}
	uint32_t n = 0u;
	if (grouphold) {
		out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x3208u, 0x00u, 0u };
	}
	/* Dynamic DCG + 24-bit FLL (0x3840/0x380e/0x380f) */
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x3506u, plan->dcg_r3506, 0u };
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x3840u, (uint8_t)((plan->fll >> 16) & 0xffu), 0u };
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x380eu, (uint8_t)((plan->fll >> 8) & 0xffu), 0u };
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x380fu, (uint8_t)(plan->fll & 0xffu), 0u };
	/* Long exposure (0x3500..02), analog gain (0x3508..09), Q10 digital gain (0x350a..0c) */
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x3500u, (uint8_t)((plan->long_lines >> 16) & 0xffu), 0u };
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x3501u, (uint8_t)((plan->long_lines >> 8) & 0xffu), 0u };
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x3502u, (uint8_t)(plan->long_lines & 0xfeu), 0u };
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x3508u, (uint8_t)((plan->long_gain_reg >> 8) & 0xffu), 0u };
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x3509u, (uint8_t)(plan->long_gain_reg & 0xfeu), 0u };
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x350au, (uint8_t)((plan->long_dgain_reg >> 10) & 0x0fu), 0u };
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x350bu, (uint8_t)((plan->long_dgain_reg >> 2) & 0xffu), 0u };
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x350cu, (uint8_t)((plan->long_dgain_reg & 0x03u) << 6), 0u };
	/* Short exposure (0x3540..42), analog gain (0x3548..49), Q10 digital gain (0x354a..4c) */
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x3540u, (uint8_t)((plan->short_lines >> 16) & 0xffu), 0u };
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x3541u, (uint8_t)((plan->short_lines >> 8) & 0xffu), 0u };
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x3542u, (uint8_t)(plan->short_lines & 0xfeu), 0u };
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x3548u, (uint8_t)((plan->short_gain_reg >> 8) & 0xffu), 0u };
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x3549u, (uint8_t)(plan->short_gain_reg & 0xfeu), 0u };
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x354au, (uint8_t)((plan->short_dgain_reg >> 10) & 0x0fu), 0u };
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x354bu, (uint8_t)((plan->short_dgain_reg >> 2) & 0xffu), 0u };
	out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x354cu, (uint8_t)((plan->short_dgain_reg & 0x03u) << 6), 0u };
	if (grouphold) {
		out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x3208u, 0x10u, 0u };
		out_regs[n++] = (struct ov50e40_shdr_reg_write){ 0x3208u, 0xa0u, 0u };
	}
	return n;
}

uint8_t
spg4_shdr_long_weight_u8(uint32_t norm255)
{
	/* Stock shdr10_sw_v2 (sid=0x21a) exact Long-frame weight table:
	 *   0..219 (0..85.9%): 255 (100% Long, zero short-frame shadow noise)
	 *   220..247 (86.0%..96.9%): linear ramp 246 -> 9
	 *   248..255 (>=97.3%): 0 (100% Short * exp_ratio, full highlight recovery) */
	if (norm255 <= 219u) {
		return 255u;
	}
	if (norm255 >= 248u) {
		return 0u;
	}
	uint32_t v = (255u * (248u - norm255) + 14u) / 29u;
	return (uint8_t)(v > 255u ? 255u : v);
}

static inline void
spg4_unpack_raw10_4px(const uint8_t p[5], uint16_t out[4])
{
	uint8_t b4 = p[4];
	out[0] = (uint16_t)(((uint16_t)p[0] << 2) | (b4 & 0x03u));
	out[1] = (uint16_t)(((uint16_t)p[1] << 2) | ((b4 >> 2) & 0x03u));
	out[2] = (uint16_t)(((uint16_t)p[2] << 2) | ((b4 >> 4) & 0x03u));
	out[3] = (uint16_t)(((uint16_t)p[3] << 2) | ((b4 >> 6) & 0x03u));
}

static inline void
spg4_pack_raw10_4px(const uint16_t in[4], uint8_t dst[5])
{
	uint16_t p0 = in[0] & 0x3FFu;
	uint16_t p1 = in[1] & 0x3FFu;
	uint16_t p2 = in[2] & 0x3FFu;
	uint16_t p3 = in[3] & 0x3FFu;
	dst[0] = (uint8_t)(p0 >> 2);
	dst[1] = (uint8_t)(p1 >> 2);
	dst[2] = (uint8_t)(p2 >> 2);
	dst[3] = (uint8_t)(p3 >> 2);
	dst[4] = (uint8_t)((p0 & 3u) | ((p1 & 3u) << 2) | ((p2 & 3u) << 4) | ((p3 & 3u) << 6));
}

bool
spg4_bayer_dual_exp_fuse_raw10(const uint8_t *raw_long, const uint8_t *raw_short,
    uint8_t *raw_out, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t black, float exp_ratio, struct spg4_hdr_fuse_stats *stats_out)
{
	if (raw_long == NULL || raw_short == NULL || raw_out == NULL ||
	    width < 4u || height < 2u || (width & 3u) != 0u || (height & 1u) != 0u ||
	    stride < (width * 5u) / 4u || black > 256u) {
		return false;
	}
	float ratio = (isfinite(exp_ratio) && exp_ratio >= 1.0f) ? exp_ratio : 1.0f;
	if (ratio > 16.0f) ratio = 16.0f;

	const float full = (float)(1023u - black);
	const float inv_full = 255.0f / full;
	const float knee = 0.78f * full; /* C1 shoulder knee below 86% transition -> 0..78% bit-exact 1:1 linear */
	const float max_hdr = full * ratio;
	const float d_in = max_hdr - knee;
	const float d_out = full - knee;
	const float s_slope = (d_out > 1e-3f && d_in > d_out) ? (d_in / d_out) : 1.0f;
	const float mth = 32.0f * (0.5f + 0.5f * ratio); /* Stock rgbhdr512_ofe_v2 motion_th=32 */

	struct spg4_hdr_fuse_stats st;
	memset(&st, 0, sizeof(st));
	st.used_ratio = ratio;

	for (uint32_t y = 0u; y + 1u < height; y += 2u) {
		const uint8_t *l_r0 = raw_long  + (size_t)y * stride;
		const uint8_t *l_r1 = raw_long  + (size_t)(y + 1u) * stride;
		const uint8_t *s_r0 = raw_short + (size_t)y * stride;
		const uint8_t *s_r1 = raw_short + (size_t)(y + 1u) * stride;
		uint8_t *o_r0 = raw_out + (size_t)y * stride;
		uint8_t *o_r1 = raw_out + (size_t)(y + 1u) * stride;

		for (uint32_t x = 0u; x + 3u < width; x += 4u) {
			size_t boff = (size_t)(x >> 2) * 5u;
			uint16_t lp0[4], lp1[4], sp0[4], sp1[4], op0[4], op1[4];
			spg4_unpack_raw10_4px(l_r0 + boff, lp0);
			spg4_unpack_raw10_4px(l_r1 + boff, lp1);
			spg4_unpack_raw10_4px(s_r0 + boff, sp0);
			spg4_unpack_raw10_4px(s_r1 + boff, sp1);

			/* Two 2x2 RGGB Bayer quads per 4-pixel RAW10 pack (q=0: cols 0..1, q=1: cols 2..3) */
			for (uint32_t q = 0u; q < 2u; q++) {
				uint32_t c0 = q * 2u;
				uint32_t c1 = c0 + 1u;
				float lq[4] = {
					(lp0[c0] > black) ? (float)(lp0[c0] - black) : 0.0f,
					(lp0[c1] > black) ? (float)(lp0[c1] - black) : 0.0f,
					(lp1[c0] > black) ? (float)(lp1[c0] - black) : 0.0f,
					(lp1[c1] > black) ? (float)(lp1[c1] - black) : 0.0f,
				};
				float sq[4] = {
					(sp0[c0] > black) ? (float)(sp0[c0] - black) : 0.0f,
					(sp0[c1] > black) ? (float)(sp0[c1] - black) : 0.0f,
					(sp1[c0] > black) ? (float)(sp1[c0] - black) : 0.0f,
					(sp1[c1] > black) ? (float)(sp1[c1] - black) : 0.0f,
				};

				/* Joint 2x2 quad max prevents per-channel clipping mismatch (zero magenta/cyan fringing!) */
				float ml = lq[0];
				if (lq[1] > ml) ml = lq[1];
				if (lq[2] > ml) ml = lq[2];
				if (lq[3] > ml) ml = lq[3];
				uint32_t norm255 = (uint32_t)(ml * inv_full + 0.5f);
				if (norm255 > 255u) norm255 = 255u;

				uint8_t wl_u8 = (ratio > 1.001f) ? spg4_shdr_long_weight_u8(norm255) : 255u;
				float wl = (float)wl_u8 * (1.0f / 255.0f);
				st.total_quads++;

				if (wl_u8 == 255u) {
					st.pure_long_quads++;
				} else if (wl_u8 == 0u) {
					st.pure_short_quads++;
				} else {
					st.blended_quads++;
					/* Anti-ghosting check in unsaturated transition band (rgbhdr512_ofe_v2) */
					float mean_l = 0.25f * (lq[0] + lq[1] + lq[2] + lq[3]);
					float mean_s_eq = 0.25f * (sq[0] + sq[1] + sq[2] + sq[3]) * ratio;
					float diff = fabsf(mean_l - mean_s_eq);
					if (diff > mth) {
						float gt = (diff - mth) / (2.0f * mth);
						if (gt > 1.0f) gt = 1.0f;
						wl = wl + (1.0f - wl) * gt;
						st.ghost_rejected_quads++;
					}
				}

				float hq[4];
				float ws = 1.0f - wl;
				float mh = 0.0f;
				for (int k = 0; k < 4; k++) {
					float v = wl * lq[k] + ws * (sq[k] * ratio);
					hq[k] = v;
					if (v > mh) mh = v;
				}
				if (mh > st.max_hdr_linear) {
					st.max_hdr_linear = mh;
				}

				/* Strictly monotonic C1 tangent-preserving rational shoulder compression (ZERO spatial halo!)
				 * Uniform quad scale (m_out / mh) preserves exact R:Gr:Gb:B chromaticity ratios! */
				float scale = 1.0f;
				if (mh > knee && ratio > 1.001f && d_in > 1e-3f) {
					float u = (mh - knee) / d_in;
					if (u > 1.0f) u = 1.0f;
					float m_out = knee + d_out * ((s_slope * u) / (1.0f + (s_slope - 1.0f) * u));
					scale = m_out / mh;
				} else if (mh > full) {
					scale = full / mh;
				}

				uint16_t oq[4];
				for (int k = 0; k < 4; k++) {
					long pv = lrintf(hq[k] * scale) + (long)black;
					if (pv < 0L) pv = 0L;
					if (pv > 1023L) pv = 1023L;
					oq[k] = (uint16_t)pv;
				}
				op0[c0] = oq[0];
				op0[c1] = oq[1];
				op1[c0] = oq[2];
				op1[c1] = oq[3];
			}
			spg4_pack_raw10_4px(op0, o_r0 + boff);
			spg4_pack_raw10_4px(op1, o_r1 + boff);
		}
	}

	if (stats_out != NULL) {
		*stats_out = st;
	}
	return true;
}

static float
spg4_lerp_f(float a, float b, float t)
{
	return a + (b - a) * t;
}

void
spg4_eval_stock_nr_asf_profile(float eff_iso, float drc_gain, bool is_mfnr,
    struct spg4_nr_asf_profile *out)
{
	/* Exact 11-tier Gain trigger tree from Stock RedMagic 10 Pro com.zte.tuned.zte_ov50e40_aston.bin
	 * (verified bit-exact against Titan 980 IPE680 silicon captures in phase_n4_ov50e40_stock_spec.md):
	 *   T0..T10 = ISO 100, 200, 400, 800, 1600, 2400, 3200, 6400, 8000, 12800, 25600 */
	static const float k_gain[SPG4_STOCK_ISO_TIERS] = {
		1.0f, 2.0f, 4.0f, 8.0f, 16.0f, 24.0f, 32.0f, 64.0f, 80.0f, 128.0f, 256.0f
	};
	/* ANR142 Pass 0 +0x140 == Titan 980 reg 0x04a48 (213..384 = 0x00d5..0x0180) */
	static const float k_anr_p0_single[11] = { 213, 213, 213, 256, 213, 213, 320, 325, 358, 384, 384 };
	static const float k_anr_p0_mfnr[11]   = { 256, 256, 213, 256, 213, 213, 320, 325, 358, 384, 384 };
	static const float k_anr_rad[11]       = {  10,  10,  15,  15,  15,  15,  15,  15,  25,  25,  15 };
	static const float k_anr_edge[11]      = {   6,   6,   8,   8,   8,   8,   8,   8,  13,  13,   8 };
	static const float k_anr_dark_s[11]    = {  64,  64,  68,  72,  76,  80,  90,  90,  90,  90,  90 };
	static const float k_anr_dark_m[11]    = {  64,  64,  64,  68,  70,  70,  70,  72,  76,  74,  76 };
	/* ANR142 Pass 1/2 luma (MFNR 2x lighter!) vs strong chroma NR */
	static const float k_anr_p1y_s[11]     = {   3,   3,   3,   8,   8,   8,  11,  14,  18,  20,  22 };
	static const float k_anr_p1y_m[11]     = {   1,   2,   3,   3,   3,   5,   5,   6,   7,   9,  12 };
	static const float k_anr_p1c[11]       = {   3,   4,   7,   7,  10,  11,  10,  12,  20,  22,  22 };
	static const float k_anr_p2y_s[11]     = {   2,   2,   2,   3,   4,   4,   4,   5,   8,   8,   9 };
	static const float k_anr_p2y_m[11]     = {   0,   0,   2,   1,   2,   3,   3,   4,   4,   6,   6 };
	static const float k_anr_p2c_s[11]     = {   2,   2,   4,   4,   4,   7,   7,   7,   8,  12,  12 };
	static const float k_anr_p2c_m[11]     = {   2,   2,   4,   3,   4,   6,   7,   7,   8,  12,  12 };
	/* TF241 MFNR Blend (0x23b) & Preview TNR (0x06d) */
	static const float k_tf_p0y[11]        = {  68, 127, 129, 169, 276, 369, 288, 313, 435, 432, 522 };
	static const float k_tf_p0c[11]        = {  15,  18,  32,  41,  82,  36,  61,  34,  46,  64,  64 };
	static const float k_tf_p1y[11]        = {  24, 134, 139, 163, 160, 234, 288, 138, 271, 182, 220 };
	static const float k_tf_p2y[11]        = {  26,  62, 124, 106, 124, 136, 220, 127, 124, 163, 201 };
	static const float k_tf_glo[11]        = {  56,  56,  89, 142, 184, 207, 251, 294, 339, 393, 393 };
	static const float k_tf_ghi[11]        = {  98,  98, 155, 248, 322, 363, 440, 515, 593, 687, 687 };
	static const float k_tf_prev_y[11]     = {  28,  32,  40,  52,  56,  57,  68,  88, 104, 160, 172 };
	static const float k_tf_prev_c[11]     = {   9,  11,  12,  15,  16,  18,  20,  24,  28,  43,  49 };
	static const float k_tf_prev_wt[11]    = {  28,  51,  56,  64,  84,  92, 102, 115, 141, 166, 192 };
	static const float k_tf_prev_dec[11]   = { 114,  97,  98,  94,  83,  81,  75,  70,  55,  42,  30 };
	/* ASF352 Full-res MFNR (0x27a) & Preview (0x06d) + Silicon DMI 0x01011c08 bytes */
	static const float k_asf_pos[11]       = { 2.35f, 2.20f, 2.20f, 1.85f, 1.70f, 1.50f, 1.40f, 1.35f, 1.30f, 1.20f, 1.20f };
	static const float k_asf_neg[11]       = { 2.45f, 2.20f, 2.25f, 1.95f, 1.80f, 1.50f, 1.50f, 1.35f, 1.30f, 1.20f, 1.20f };
	static const float k_asf_prev[11]      = { 1.40f, 1.40f, 1.30f, 1.30f, 1.25f, 1.25f, 1.35f, 1.35f, 1.30f, 1.20f, 1.20f };
	static const uint8_t k_asf_clamp[11]   = {  32,  32,  32,  24,  24,  32,  32,  32,  32,  32,  32 };
	static const uint8_t k_asf_corp[11]    = {   0,   0,   0,   1,   2,   2,   2,   2,   2,   2,   2 };
	static const uint8_t k_asf_corn[11]    = {   0,   0,   1,   2,   2,   4,   2,   2,   2,   2,   2 };
	static const float k_asf_dark[11]      = { 0.40f, 0.40f, 0.30f, 0.30f, 0.20f, 0.20f, 0.20f, 0.20f, 0.20f, 0.20f, 0.20f };
	static const uint8_t k_asf_kcls[11]    = {   0,   0,   1,   1,   1,   1,   1,   1,   1,   2,   1 };
	/* Silicon DMI 0x01011c08 top 2 bytes: StockApp MFNR T100..T400 0x34/0x37 -> T800 0x2e/0x30 -> ISO 6400 0x26/0x26 */
	static const float k_dmi_pos_m[11]     = { 52, 52, 52, 46, 42, 41, 40, 38, 37, 36, 36 };
	static const float k_dmi_neg_m[11]     = { 55, 55, 55, 48, 43, 41, 40, 38, 37, 36, 36 };
	static const float k_dmi_pos_s[11]     = { 45, 45, 42, 42, 40, 41, 43, 38, 37, 36, 36 };
	static const float k_dmi_neg_s[11]     = { 46, 46, 43, 42, 40, 41, 43, 38, 37, 36, 36 };

	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	float iso = (isfinite(eff_iso) && eff_iso > 0.0f) ? eff_iso : 100.0f;
	if (iso < 50.0f) iso = 50.0f;
	if (iso > 25600.0f) iso = 25600.0f;
	float g = iso / 100.0f;
	if (g < 1.0f) g = 1.0f; /* ISO 50 clamps to T0 matching Stock ov50e40_aston */
	float drc = (isfinite(drc_gain) && drc_gain >= 1.0f) ? drc_gain : 1.0f;
	if (drc > 16.0f) drc = 16.0f;

	uint32_t i0 = 0u, i1 = 0u;
	float t = 0.0f;
	if (g <= k_gain[0]) {
		i0 = i1 = 0u;
	} else if (g >= k_gain[SPG4_STOCK_ISO_TIERS - 1u]) {
		i0 = i1 = SPG4_STOCK_ISO_TIERS - 1u;
	} else {
		float lg = log2f(g);
		for (uint32_t i = 0u; i + 1u < SPG4_STOCK_ISO_TIERS; i++) {
			if (g <= k_gain[i + 1u]) {
				i0 = i;
				i1 = i + 1u;
				float l0 = log2f(k_gain[i0]);
				float l1 = log2f(k_gain[i1]);
				t = (l1 > l0) ? ((lg - l0) / (l1 - l0)) : 0.0f;
				break;
			}
		}
	}
	uint32_t inear = (t >= 0.5f) ? i1 : i0;

	/* Stock modid=0x250/0x27a high-ADRC (>=1.85) auto-reduces ASF sharpening up to 15% at ADRC>=2.40
	 * while keeping full Stock 0x34/0x37 crispness at the 1.80x ADRC indoor sweet spot */
	float drc_asf_scale = 1.0f;
	if (drc >= 1.85f) {
		float dt = (drc - 1.85f) / 0.55f;
		if (dt > 1.0f) dt = 1.0f;
		drc_asf_scale = 1.0f - 0.15f * dt;
	}

	out->eff_iso = iso;
	out->eff_gain = g;
	out->drc_gain = drc;
	out->is_mfnr = is_mfnr;
	out->anr_p0_scale_end = (uint16_t)lroundf(spg4_lerp_f(
	    is_mfnr ? k_anr_p0_mfnr[i0] : k_anr_p0_single[i0],
	    is_mfnr ? k_anr_p0_mfnr[i1] : k_anr_p0_single[i1], t));
	out->anr_p0_radial_th = (uint8_t)lroundf(spg4_lerp_f(k_anr_rad[i0], k_anr_rad[i1], t));
	out->anr_p0_edge_th   = (uint8_t)lroundf(spg4_lerp_f(k_anr_edge[i0], k_anr_edge[i1], t));
	out->anr_p0_dark_wt   = (uint8_t)lroundf(spg4_lerp_f(
	    is_mfnr ? k_anr_dark_m[i0] : k_anr_dark_s[i0],
	    is_mfnr ? k_anr_dark_m[i1] : k_anr_dark_s[i1], t));
	out->anr_p1_luma_th   = (uint8_t)lroundf(spg4_lerp_f(
	    is_mfnr ? k_anr_p1y_m[i0] : k_anr_p1y_s[i0],
	    is_mfnr ? k_anr_p1y_m[i1] : k_anr_p1y_s[i1], t));
	out->anr_p1_chroma_th = (uint8_t)lroundf(spg4_lerp_f(k_anr_p1c[i0], k_anr_p1c[i1], t));
	out->anr_p2_luma_th   = (uint8_t)lroundf(spg4_lerp_f(
	    is_mfnr ? k_anr_p2y_m[i0] : k_anr_p2y_s[i0],
	    is_mfnr ? k_anr_p2y_m[i1] : k_anr_p2y_s[i1], t));
	out->anr_p2_chroma_th = (uint8_t)lroundf(spg4_lerp_f(
	    is_mfnr ? k_anr_p2c_m[i0] : k_anr_p2c_s[i0],
	    is_mfnr ? k_anr_p2c_m[i1] : k_anr_p2c_s[i1], t));

	out->tf_mfnr_p0_luma_sad   = (uint16_t)lroundf(spg4_lerp_f(k_tf_p0y[i0], k_tf_p0y[i1], t));
	out->tf_mfnr_p0_chroma_sad = (uint16_t)lroundf(spg4_lerp_f(k_tf_p0c[i0], k_tf_p0c[i1], t));
	out->tf_mfnr_p1_luma_sad   = (uint16_t)lroundf(spg4_lerp_f(k_tf_p1y[i0], k_tf_p1y[i1], t));
	out->tf_mfnr_p2_luma_sad   = (uint16_t)lroundf(spg4_lerp_f(k_tf_p2y[i0], k_tf_p2y[i1], t));
	out->tf_ghost_lo           = (uint16_t)lroundf(spg4_lerp_f(k_tf_glo[i0], k_tf_glo[i1], t));
	out->tf_ghost_hi           = (uint16_t)lroundf(spg4_lerp_f(k_tf_ghi[i0], k_tf_ghi[i1], t));
	out->tf_prev_luma_th       = (uint16_t)lroundf(spg4_lerp_f(k_tf_prev_y[i0], k_tf_prev_y[i1], t));
	out->tf_prev_chroma_th     = (uint16_t)lroundf(spg4_lerp_f(k_tf_prev_c[i0], k_tf_prev_c[i1], t));
	out->tf_prev_base_wt       = (uint8_t)lroundf(spg4_lerp_f(k_tf_prev_wt[i0], k_tf_prev_wt[i1], t));
	out->tf_prev_max_decay     = (uint8_t)lroundf(spg4_lerp_f(k_tf_prev_dec[i0], k_tf_prev_dec[i1], t));

	out->asf_pos_gain          = spg4_lerp_f(k_asf_pos[i0], k_asf_pos[i1], t) * drc_asf_scale;
	out->asf_neg_gain          = spg4_lerp_f(k_asf_neg[i0], k_asf_neg[i1], t) * drc_asf_scale;
	out->asf_preview_gain      = spg4_lerp_f(k_asf_prev[i0], k_asf_prev[i1], t) * drc_asf_scale;
	out->asf_clamp             = k_asf_clamp[inear];
	out->asf_coring_pos        = k_asf_corp[inear];
	out->asf_coring_neg        = k_asf_corn[inear];
	out->asf_dark_atten_start  = spg4_lerp_f(k_asf_dark[i0], k_asf_dark[i1], t);
	out->asf_kernel_class      = k_asf_kcls[inear];

	long dpos = lrintf(spg4_lerp_f(
	    is_mfnr ? k_dmi_pos_m[i0] : k_dmi_pos_s[i0],
	    is_mfnr ? k_dmi_pos_m[i1] : k_dmi_pos_s[i1], t) * drc_asf_scale);
	long dneg = lrintf(spg4_lerp_f(
	    is_mfnr ? k_dmi_neg_m[i0] : k_dmi_neg_s[i0],
	    is_mfnr ? k_dmi_neg_m[i1] : k_dmi_neg_s[i1], t) * drc_asf_scale);
	if (dpos < 0x1cL) dpos = 0x1cL;
	if (dpos > 0x3cL) dpos = 0x3cL;
	if (dneg < 0x1cL) dneg = 0x1cL;
	if (dneg > 0x3cL) dneg = 0x3cL;
	out->asf_dmi_pos_byte = (uint8_t)dpos;
	out->asf_dmi_neg_byte = (uint8_t)dneg;
}

bool
spg4_nr_target_applies(const struct spg_nr_target *t, bool filter_stage, uint32_t stage_idx)
{
	if (t == NULL) {
		return false;
	}
	if (filter_stage) {
		if (t->stage_idx != stage_idx) {
			return false;
		}
		/* In 13-stage 5F-MFNR (SPG4), Stage 10 is the pre-blend ANR pass whose Stock 0x04a48
		 * preset (0x016c @ T200/T400) intentionally differs from Stage 12 final postfilter
		 * (0x00d5). Keep Stage 10 bit-exact Stock and only modulate Stage 12 final postfilter. */
		if (t->kind == SPG_NR_TARGET_ANR_P0_SCALE && t->stage_idx != 12u) {
			return false;
		}
	}
	return true;
}

sp_m4_route_decision_t
sp_m4_decide_still_route(const sp_m4_route_input_t *in)
{
	if (in == NULL) {
		return SP_M4_ROUTE_FALLBACK;
	}
	const bool geom_ok = (in->width == 4096u && in->height == 3072u &&
	    in->stride == 5120u && (in->bayer & 3u) == 0u &&
	    !in->turned && in->rotate_deg == 0);
	const bool zoom_1x = (!isfinite(in->zoom) || in->zoom <= 1.01f);
	const bool zoom_mfnr = (!isfinite(in->zoom) || in->zoom <= 2.55f);
	const bool m4_sensor_ok = (in->sensor_id == 1u || in->sensor_id == 3u);
	const bool m4_can_run = in->m4_enabled && !in->m4_breaker_tripped &&
	    m4_sensor_ok && geom_ok && zoom_1x;

	if (in->sensor_id == 3u) {
		/* UltraWide OV50D40 4096x3072: SPG4 MFNR is OV50E40-only, so route native 1x UW
		 * straight to M4 Dynamic Stock OFE+IPE680 (with fail-closed GPU/CPU fallback). */
		return m4_can_run ? SP_M4_ROUTE_M4 : SP_M4_ROUTE_FALLBACK;
	}
	if (in->sensor_id != 1u) {
		return SP_M4_ROUTE_FALLBACK;
	}

	const bool mfnr_can_run = in->mfnr_available && geom_ok && zoom_mfnr && !in->is_flash;
	if (m4_can_run && in->m4_force_all) {
		return SP_M4_ROUTE_M4;
	}
	const float max_iso = (isfinite(in->max_iso) && in->max_iso > 0.0f)
	    ? in->max_iso : REDWOOD_M4_DEFAULT_MAX_ISO;
	const bool m4_sweet_spot = !in->is_night && !in->is_flash &&
	    (!isfinite(in->eff_iso) || in->eff_iso <= max_iso);
	if (m4_can_run && m4_sweet_spot) {
		return SP_M4_ROUTE_M4;
	}
	if (mfnr_can_run) {
		return SP_M4_ROUTE_MFNR;
	}
	if (m4_can_run) {
		return SP_M4_ROUTE_M4;
	}
	return SP_M4_ROUTE_FALLBACK;
}

bool
sp_m4_breaker_record(uint32_t *consec_fails, bool *tripped, uint32_t threshold, bool ok)
{
	if (consec_fails == NULL || tripped == NULL) {
		return false;
	}
	const uint32_t lim = (threshold > 0u) ? threshold : REDWOOD_M4_DEFAULT_FAIL_THRESHOLD;
	if (ok) {
		*consec_fails = 0u;
		return false;
	}
	if (*consec_fails < 0xffffffffu) {
		(*consec_fails)++;
	}
	bool newly_tripped = false;
	if (!*tripped && *consec_fails >= lim) {
		*tripped = true;
		newly_tripped = true;
	}
	return newly_tripped;
}

/* ---- v56 M3+M4 Multi-Frame Fusion Auto-Routing & HDR Bracket State Machine (Host-Testable) ---- */

sp_m3_force_mode_t
sp_m3_parse_force_mode(const char *s)
{
	if (s == NULL || s[0] == '\0') {
		return SP_M3_FORCE_AUTO;
	}
	if (s[0] == '0' || strcmp(s, "off") == 0 || strcmp(s, "OFF") == 0 || strcmp(s, "none") == 0) {
		return SP_M3_FORCE_OFF;
	}
	if (strcmp(s, "mfnr") == 0 || strcmp(s, "MFNR") == 0 || strcmp(s, "night") == 0) {
		return SP_M3_FORCE_MFNR;
	}
	if (strcmp(s, "hdr") == 0 || strcmp(s, "HDR") == 0 || strcmp(s, "dghdr") == 0) {
		return SP_M3_FORCE_HDR;
	}
	return SP_M3_FORCE_AUTO;
}

bool
sp_m3_parse_mf_engine_prefer_stock(const char *s)
{
	if (s == NULL) {
		return true;
	}
	while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') {
		s++;
	}
	size_t len = strlen(s);
	while (len > 0u && (s[len - 1u] == ' ' || s[len - 1u] == '\t' ||
	                    s[len - 1u] == '\r' || s[len - 1u] == '\n')) {
		len--;
	}
	if (len == 0u) {
		return true;
	}
	if ((len == 1u && (s[0] == '0' || s[0] == 'c' || s[0] == 'C')) ||
	    (len == 3u && (strncmp(s, "ocl", 3u) == 0 || strncmp(s, "OCL", 3u) == 0 ||
	                   strncmp(s, "off", 3u) == 0 || strncmp(s, "OFF", 3u) == 0)) ||
	    (len == 8u && (strncmp(s, "fallback", 8u) == 0 || strncmp(s, "FALLBACK", 8u) == 0))) {
		return false;
	}
	return true;
}

float
sp_m3_bhist_highlight_clip_pct(const uint32_t *bhist_y, uint32_t num_bins)
{
	if (bhist_y == NULL || num_bins < 32u) {
		return 0.0f;
	}
	/* Top 1.56% of 10-bit linear range (16 of 1024 bins, i.e. >= 1008 DN) detects true specular /
	 * sky highlight clipping without false-triggering on bright well-exposed diffuse whites. */
	uint32_t top_bins = num_bins / 64u;
	if (top_bins < 2u) {
		top_bins = 2u;
	}
	uint64_t total = 0ULL;
	uint64_t top = 0ULL;
	const uint32_t split = num_bins - top_bins;
	for (uint32_t i = 0u; i < num_bins; i++) {
		total += (uint64_t)bhist_y[i];
		if (i >= split) {
			top += (uint64_t)bhist_y[i];
		}
	}
	if (total == 0ULL) {
		return 0.0f;
	}
	return (float)(100.0 * (double)top / (double)total);
}

float
sp_m3_calc_short_exposure(uint32_t base_lines, uint32_t base_gain, uint32_t gain_unity,
    float target_ratio, uint32_t *short_lines_out, uint32_t *short_gain_out)
{
	if (short_lines_out != NULL) *short_lines_out = base_lines;
	if (short_gain_out != NULL) *short_gain_out = base_gain;
	if (base_lines < 4u || base_gain == 0u) {
		return 1.0f;
	}
	float ratio = (isfinite(target_ratio) && target_ratio > 1.0f) ? target_ratio : 4.0f;
	if (ratio < 1.5f) ratio = 1.5f;
	if (ratio > 8.0f) ratio = 8.0f;

	uint32_t s_gain = base_gain;
	uint32_t s_lines = base_lines;
	float rem = ratio;

	/* Drop analog gain toward 1x first so short bracket enjoys lower read/shot noise. */
	if (gain_unity > 0u && base_gain > gain_unity) {
		float gain_ratio = (float)base_gain / (float)gain_unity;
		float g_drop = (gain_ratio < rem) ? gain_ratio : rem;
		uint32_t ng = (uint32_t)lroundf((float)base_gain / g_drop);
		if (ng < gain_unity) ng = gain_unity;
		if (ng > base_gain) ng = base_gain;
		s_gain = ng;
		float g_actual = (float)base_gain / (float)s_gain;
		if (g_actual > 1.0f) {
			rem = ratio / g_actual;
		}
	}
	if (rem > 1.02f) {
		uint32_t nl = (uint32_t)lroundf((float)base_lines / rem);
		if (nl < 4u) nl = 4u;
		if (nl > base_lines) nl = base_lines;
		s_lines = nl;
	}
	if (short_lines_out != NULL) *short_lines_out = s_lines;
	if (short_gain_out != NULL) *short_gain_out = s_gain;
	double base_ev = (double)base_lines * (double)base_gain;
	double short_ev = (double)s_lines * (double)s_gain;
	return (short_ev > 0.0) ? (float)(base_ev / short_ev) : 1.0f;
}

uint32_t
sp_m3_camera_id_for_sensor(uint32_t sensor_id, bool hw_isz_2x)
{
	if (sensor_id == 3u) {
		return 2u; /* Stock XML camera_id=2: OV50D40 Ultra-Wide */
	}
	if (sensor_id == 1u && hw_isz_2x) {
		return 30u; /* Stock XML camera_id=30: OV50E40 2x ISZ Mode 0 crop */
	}
	return 0u; /* Stock XML camera_id=0: OV50E40 Main Wide */
}

bool
sp_isz2x_parse_kill_switch(const char *env_val, bool off_file_exists, const char *flag_file_val)
{
	if (off_file_exists) {
		return false;
	}
	if (env_val != NULL && env_val[0] != '\0') {
		return (env_val[0] != '0');
	}
	if (flag_file_val != NULL && flag_file_val[0] != '\0') {
		return (flag_file_val[0] != '0');
	}
	/* v58: Graduated default ON (instant kill-switch via REDWOOD_ISZ_2X=0 or redwood_isz_2x_off). */
	return true;
}

bool
sp_isz2x_should_activate(bool want_isz, bool vid_rec, bool hold_mode, float cur_lux,
    bool currently_isz, bool enabled)
{
	/* Never thrash Mode 1 <-> Mode 0 mid-shutter, mid-MFNR/HDR burst, or during flash metering. */
	if (hold_mode) {
		return currently_isz;
	}
	if (!enabled || !want_isz || vid_rec) {
		return false;
	}
	/* Require valid converged lux >= 0.0f; apply 370 / 395 hysteresis to stop boundary chatter. */
	if (!isfinite(cur_lux) || cur_lux < 0.0f) {
		return false;
	}
	if (currently_isz) {
		return cur_lux <= REDWOOD_ISZ_2X_EXIT_LUX;
	}
	return cur_lux < REDWOOD_ISZ_2X_ENTER_LUX;
}

void
sp_m3_measure_preview_luma_nv12(const uint8_t *y_plane, size_t y_stride,
    uint32_t width, uint32_t height, bool video_range, sp_m3_preview_luma_t *out)
{
	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	if (y_plane == NULL || width < 16u || height < 16u || y_stride < width) {
		return;
	}
	const uint32_t step = (width >= 1280u && height >= 720u) ? 16u : 8u;
	uint64_t sum_y = 0ULL;
	uint64_t cnt = 0ULL;
	uint64_t dark_10 = 0ULL;
	uint64_t bright_245 = 0ULL;
	uint64_t bright_240 = 0ULL;
	uint64_t bright_235 = 0ULL;

	for (uint32_t py = step / 2u; py < height; py += step) {
		const uint8_t *row = y_plane + (size_t)py * y_stride;
		for (uint32_t px = step / 2u; px < width; px += step) {
			uint32_t yv = row[px];
			if (video_range) {
				if (yv <= 16u) {
					yv = 0u;
				} else if (yv >= 235u) {
					yv = 255u;
				} else {
					yv = ((yv - 16u) * 255u + 109u) / 219u;
				}
			}
			sum_y += yv;
			if (yv < 10u) dark_10++;
			if (yv > 235u) {
				bright_235++;
				if (yv > 240u) {
					bright_240++;
					if (yv > 245u) {
						bright_245++;
					}
				}
			}
			cnt++;
		}
	}
	if (cnt == 0ULL) {
		return;
	}
	const double inv = 1.0 / (double)cnt;
	out->valid          = true;
	out->mean_y         = (float)((double)sum_y * inv);
	out->dark_pct       = (float)((double)dark_10 * 100.0 * inv);
	out->bright_pct_245 = (float)((double)bright_245 * 100.0 * inv);
	out->bright_pct_240 = (float)((double)bright_240 * 100.0 * inv);
	out->bright_pct_235 = (float)((double)bright_235 * 100.0 * inv);
}

bool
sp_m3_adaptive_shutter_hdr_detect(uint32_t sensor_id, float lux_index,
    const sp_m3_preview_luma_t *luma)
{
	if (luma == NULL || !luma->valid ||
	    !isfinite(luma->dark_pct) || !isfinite(luma->bright_pct_245) ||
	    !isfinite(luma->bright_pct_240) || !isfinite(luma->bright_pct_235)) {
		return false;
	}
	const float lux = (isfinite(lux_index) && lux_index > 0.0f) ? lux_index : 300.0f;
	/* Exact Stock RedMagic 10 Pro adaptive_shutter_config.xml HDRdetectParameter thresholds:
	 *   camera_id=0 (sid=1 OV50E40 Wide/ISZ): lux <= 200/300/350/420, dark<10, bright>245
	 *   camera_id=2 (sid=3 OV50D40 UW):       lux <= 200/290/345/385, dark<10, bright>235/240 */
	if (sensor_id == 1u) {
		if (lux <= 200.0f) {
			return luma->dark_pct >= 5.0f && luma->bright_pct_245 >= 0.3f;
		}
		if (lux <= 350.0f) {
			return luma->dark_pct >= 4.0f && luma->bright_pct_245 >= 0.4f;
		}
		if (lux <= 420.0f) {
			return luma->dark_pct >= 6.0f && luma->bright_pct_245 >= 0.1f;
		}
		return false;
	}
	if (sensor_id == 3u) {
		if (lux <= 200.0f) {
			return luma->dark_pct >= 5.0f && luma->bright_pct_235 >= 0.3f;
		}
		if (lux <= 290.0f) {
			return luma->dark_pct >= 4.0f && luma->bright_pct_235 >= 0.3f;
		}
		if (lux <= 345.0f) {
			return luma->dark_pct >= 4.0f && luma->bright_pct_240 >= 0.3f;
		}
		if (lux <= 385.0f) {
			return luma->dark_pct >= 6.0f && luma->bright_pct_240 >= 0.25f;
		}
		return false;
	}
	return false;
}

void
sp_m3_decide_still_route(const sp_m3_route_input_t *in, sp_m3_route_decision_t *out)
{
	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	out->mode = SP_M3_STILL_NONE;
	out->target_hdr_ratio = 1.0f;
	if (in == NULL) {
		return;
	}
	if (!in->m3_mf_enabled || in->m3_breaker_tripped ||
	    in->force_mode == SP_M3_FORCE_OFF ||
	    !in->m4_enabled || in->m4_breaker_tripped ||
	    in->is_flash || in->is_redeye) {
		return;
	}
	/* M3+M4 multi-frame targets native 1x 4096x3072 RGGB on Rear Wide OV50E40 (sid=1) and
	 * v57 Rear UltraWide OV50D40 (sid=3, when m3_uw_enabled && !m4_uw_tuning_missing).
	 * >1.01x digital zoom stays on legacy SPG4 MFNR up to 2.55x; opt-in 4000x3000 UW Night
	 * long-exp cleanly returns NONE. */
	const bool sensor_ok = (in->sensor_id == 1u) ||
	    (in->sensor_id == 3u && in->m3_uw_enabled && !in->m4_uw_tuning_missing);
	if (!sensor_ok ||
	    in->width != 4096u || in->height != 3072u || in->stride != 5120u ||
	    (in->bayer & 3u) != 0u || in->turned || in->rotate_deg != 0 ||
	    (isfinite(in->zoom) && in->zoom > 1.01f)) {
		return;
	}

	uint32_t sl = 0u, sg = 0u;
	float max_ratio = (in->gain > 0u && in->gain_unity > 0u)
	    ? sp_m3_calc_short_exposure(in->exposure_lines, in->gain, in->gain_unity, 4.0f, &sl, &sg)
	    : ((in->exposure_lines >= REDWOOD_M3_MF_DEFAULT_MIN_HDR_LINES) ? 4.0f : 1.0f);
	const bool hdr_headroom_ok = (max_ratio >= 1.80f);

	if (in->force_mode == SP_M3_FORCE_HDR && hdr_headroom_ok) {
		out->mode = SP_M3_STILL_HDR_DGHDR_M4;
		out->target_normal = REDWOOD_M3_MF_HDR_NORMAL_FRAMES;
		out->target_short = REDWOOD_M3_MF_HDR_SHORT_FRAMES;
		out->total_frames = out->target_normal + out->target_short;
		out->target_hdr_ratio = 4.0f;
		return;
	}
	if (in->force_mode == SP_M3_FORCE_MFNR || in->force_mode == SP_M3_FORCE_HDR) {
		out->mode = SP_M3_STILL_MFNR_M4;
		out->target_normal = in->is_night ? 8u : 5u;
		out->target_short = 0u;
		out->total_frames = out->target_normal;
		out->target_hdr_ratio = 1.0f;
		return;
	}

	float max_iso;
	float adrc_thr;
	if (in->sensor_id == 3u) {
		max_iso = (isfinite(in->uw_max_m4_1f_iso) && in->uw_max_m4_1f_iso > 0.0f)
		    ? in->uw_max_m4_1f_iso : REDWOOD_M3_UW_DEFAULT_MAX_1F_ISO;
		adrc_thr = (isfinite(in->uw_hdr_adrc_thresh) && in->uw_hdr_adrc_thresh > 1.0f)
		    ? in->uw_hdr_adrc_thresh : REDWOOD_M3_UW_DEFAULT_HDR_ADRC;
	} else if (in->sensor_id == 1u && in->hw_isz_2x) {
		max_iso = (isfinite(in->isz_max_m4_1f_iso) && in->isz_max_m4_1f_iso > 0.0f)
		    ? in->isz_max_m4_1f_iso : REDWOOD_M3_ISZ_DEFAULT_MAX_1F_ISO;
		adrc_thr = (isfinite(in->hdr_adrc_thresh) && in->hdr_adrc_thresh > 1.0f)
		    ? in->hdr_adrc_thresh : REDWOOD_M3_MF_DEFAULT_HDR_ADRC;
	} else {
		max_iso = (isfinite(in->max_m4_1f_iso) && in->max_m4_1f_iso > 0.0f)
		    ? in->max_m4_1f_iso : REDWOOD_M4_DEFAULT_MAX_ISO;
		adrc_thr = (isfinite(in->hdr_adrc_thresh) && in->hdr_adrc_thresh > 1.0f)
		    ? in->hdr_adrc_thresh : REDWOOD_M3_MF_DEFAULT_HDR_ADRC;
	}
	const float clip_thr = (isfinite(in->hdr_clip_thresh) && in->hdr_clip_thresh > 0.0f)
	    ? in->hdr_clip_thresh : REDWOOD_M3_MF_DEFAULT_HDR_CLIP_PCT;

	const bool adaptive_hdr = sp_m3_adaptive_shutter_hdr_detect(in->sensor_id, in->lux_index,
	    &in->preview_luma);
	const bool raw_clip_hdr = isfinite(in->hl_clip_pct) && in->hl_clip_pct >= clip_thr;
	const bool lowlight_scene = in->is_night ||
	    (isfinite(in->eff_iso) && in->eff_iso > max_iso);
	const bool is_native_1x_wide = (in->sensor_id == 1u && !in->hw_isz_2x);
	/* Wave 36: Stock RedMagic 10 Pro (stock_camera_logcat.txt IMG_20261209_160629/160632,
	 * SnapLux=329..330, ISO 250..400) runs pure Titan 980 HW 5F-MFSR (MfsrPrefilter + 3..4x
	 * MfsrBlend + MfsrEqualization + MfsrPostFilter, ~285ms, zero AI smoothing) on normal indoor
	 * scenes with zero RAW highlight clip, instead of routing into CPU AI libmfnr_network.so!
	 * Trigger Stock DeghostHDR on 1x Wide ONLY for genuine RAW highlight clipping (>= 1.5%),
	 * bright outdoor backlit (lux <= 260 && dual-end adaptive_hdr), or high-ISO/night backlit
	 * (lowlight_scene && adrc >= 2.20 && adaptive_hdr); let 160..640 indoor fall through to SPG4 HW 5F-MFSR! */
	const bool outdoor_backlit_hdr = adaptive_hdr &&
	    isfinite(in->lux_index) && in->lux_index > 0.0f &&
	    in->lux_index <= (is_native_1x_wide ? 260.0f : 280.0f);
	const bool high_iso_backlit_hdr = lowlight_scene &&
	    isfinite(in->adrc_gain) && in->adrc_gain >= 2.20f && adaptive_hdr;
	const bool non_1x_adrc_hdr = !is_native_1x_wide &&
	    isfinite(in->adrc_gain) && in->adrc_gain >= adrc_thr && adaptive_hdr;
	const bool hdr_scene = in->m3_hdr_enabled && hdr_headroom_ok &&
	    (raw_clip_hdr || outdoor_backlit_hdr || high_iso_backlit_hdr || non_1x_adrc_hdr);

	if (hdr_scene) {
		out->mode = SP_M3_STILL_HDR_DGHDR_M4;
		out->target_normal = REDWOOD_M3_MF_HDR_NORMAL_FRAMES;
		out->target_short = REDWOOD_M3_MF_HDR_SHORT_FRAMES;
		out->total_frames = out->target_normal + out->target_short;
		out->target_hdr_ratio = 4.0f;
		return;
	}
	if (lowlight_scene) {
		/* True low-light (Sensor ISO > 640 / UW > 400 / ISZ > 350) or Night (8F) -> Stock AI MFNR. */
		out->mode = SP_M3_STILL_MFNR_M4;
		out->target_normal = in->is_night ? 8u : 5u;
		out->target_short = 0u;
		out->total_frames = out->target_normal;
		out->target_hdr_ratio = 1.0f;
		return;
	}
	/* Well-lit daylight (<=160 ISO -> 1F M4) or normal indoor (160..640 ISO -> Titan 980 HW 5F-MFSR SPG4). */
}

static void
sp_m3_fill_frame_meta(sp_m3_frame_meta_t *m, uint32_t lines, uint32_t gain, uint32_t gain_unity,
    uint32_t line_ns, float digital_gain, uint32_t is_short)
{
	float sg = (gain_unity > 0u && gain > 0u) ? ((float)gain / (float)gain_unity) : 1.0f;
	float dg = (isfinite(digital_gain) && digital_gain >= 1.0f) ? digital_gain : 1.0f;
	m->exp_time_ns = (uint64_t)lines * (uint64_t)line_ns;
	m->sensor_gain = sg;
	m->digital_gain = dg;
	int32_t iso = (int32_t)lroundf(100.0f * sg * dg);
	m->iso = (iso > 0) ? iso : 100;
	m->is_short = is_short;
}

bool
sp_m3_hdr_bracket_begin(sp_m3_hdr_bracket_state_t *st, uint32_t target_normal, uint32_t target_short,
    uint32_t base_lines, uint32_t base_gain, uint32_t base_vts, uint32_t gain_unity, uint32_t line_ns,
    float digital_gain, float target_ratio)
{
	if (st == NULL || target_normal < 1u || target_normal > SPG4_MAX_RAW_FRAMES ||
	    target_short < 1u || target_short > 2u ||
	    target_normal + target_short > SPG4_MAX_RAW_FRAMES ||
	    base_lines < 4u || base_gain == 0u) {
		return false;
	}
	uint32_t sl = 0u, sg = 0u;
	float expected_ratio = sp_m3_calc_short_exposure(base_lines, base_gain, gain_unity,
	    target_ratio, &sl, &sg);
	if (expected_ratio < 1.80f) {
		return false;
	}
	memset(st, 0, sizeof(*st));
	st->active = true;
	st->target_normal = target_normal;
	st->target_short = target_short;
	st->normal_have = 1u; /* Anchor normal frame 0 is already captured at shutter */
	st->short_have = 0u;
	st->base_lines = base_lines;
	st->base_gain = base_gain;
	st->base_vts = base_vts;
	st->gain_unity = gain_unity;
	st->line_ns = line_ns;
	st->short_lines = sl;
	st->short_gain = sg;
	st->base_ev = (double)base_lines * (double)base_gain;
	st->measured_hdr_ratio = expected_ratio;
	sp_m3_fill_frame_meta(&st->normal_metas[0], base_lines, base_gain, gain_unity,
	    line_ns, digital_gain, 0u);
	return true;
}

uint32_t
sp_m3_hdr_bracket_step(sp_m3_hdr_bracket_state_t *st, uint32_t cur_lines, uint32_t cur_gain,
    uint32_t cur_line_ns, float digital_gain, uint32_t *store_slot_out)
{
	if (store_slot_out != NULL) *store_slot_out = 0u;
	if (st == NULL || !st->active) {
		return SP_M3_BRK_NONE;
	}
	const uint32_t lns = (cur_line_ns > 0u) ? cur_line_ns : st->line_ns;
	const double cur_ev = (double)cur_lines * (double)cur_gain;
	const double ratio_to_base = (st->base_ev > 0.0) ? (cur_ev / st->base_ev) : 1.0;

	/* Trigger short exposure command after 2nd normal frame (or earlier if target_normal<=2)
	 * so the 2-frame OV50E40 pipeline latency overlaps normal frames #3 & #4 cleanly. */
	const uint32_t send_trigger_n = (st->target_normal >= 3u) ? 2u : 1u;
	uint32_t act = SP_M3_BRK_NONE;

	if (ratio_to_base <= 0.55 && st->short_cmd_sent) {
		/* Verified short-exposure frame echoed by sensor hardware! */
		if (st->short_have < st->target_short) {
			uint32_t sslot = st->short_have;
			sp_m3_fill_frame_meta(&st->short_metas[sslot], cur_lines, cur_gain,
			    st->gain_unity, lns, digital_gain, 1u);
			if (cur_ev > 0.0 && st->base_ev > 0.0) {
				float mr = (float)(st->base_ev / cur_ev);
				if (st->short_have == 0u) {
					st->measured_hdr_ratio = mr;
				} else {
					st->measured_hdr_ratio = 0.5f * (st->measured_hdr_ratio + mr);
				}
			}
			st->short_have++;
			if (store_slot_out != NULL) *store_slot_out = sslot;
			act |= SP_M3_BRK_STORE_SHORT;
		}
		if (st->short_have >= st->target_short) {
			st->active = false;
			if (st->need_restore_exp) {
				st->need_restore_exp = false;
				act |= SP_M3_BRK_RESTORE_BASE_EXP;
			}
			act |= SP_M3_BRK_COMPLETE;
		}
		return act;
	}

	if (ratio_to_base >= 0.70 && st->normal_have < st->target_normal && st->short_have == 0u) {
		/* Normal-exposure frame still needed for the N-frame base stack. */
		uint32_t nslot = st->normal_have;
		sp_m3_fill_frame_meta(&st->normal_metas[nslot], cur_lines, cur_gain,
		    st->gain_unity, lns, digital_gain, 0u);
		st->normal_have++;
		if (store_slot_out != NULL) *store_slot_out = nslot;
		act |= SP_M3_BRK_STORE_NORMAL;
		if (!st->short_cmd_sent && st->normal_have >= send_trigger_n) {
			st->short_cmd_sent = true;
			st->need_restore_exp = true;
			act |= SP_M3_BRK_SEND_SHORT_EXP;
		}
		return act;
	}

	/* Otherwise: exposure transition frame or normal frame arriving while waiting for -2EV echo. */
	act |= SP_M3_BRK_SKIP_TRANSITION;
	if (!st->short_cmd_sent) {
		st->short_cmd_sent = true;
		st->need_restore_exp = true;
		act |= SP_M3_BRK_SEND_SHORT_EXP;
	}
	st->wait_frames++;
	if (st->wait_frames >= REDWOOD_M3_MF_HDR_WAIT_MAX_FRAMES) {
		/* Bounded wait expired: cleanly finish with captured frames (downgrades to MFNR if short==0). */
		st->active = false;
		if (st->need_restore_exp) {
			st->need_restore_exp = false;
			act |= SP_M3_BRK_RESTORE_BASE_EXP;
		}
		act |= SP_M3_BRK_COMPLETE;
	}
	return act;
}

bool
sp_m3_hdr_bracket_abort(sp_m3_hdr_bracket_state_t *st)
{
	if (st == NULL) {
		return false;
	}
	bool need_restore = st->active && st->need_restore_exp;
	st->active = false;
	st->need_restore_exp = false;
	return need_restore;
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

static bool
sp_m4_stock_assets_present(void)
{
	if (access("/private/var/hakios/cam3a/libcamxofehwl.so", R_OK) == 0 &&
	    access("/private/var/hakios/cam3a/libcamxhwlipedriver.so", R_OK) == 0) {
		return true;
	}
	if (access("/private/var/tmp/cam3a/libcamxofehwl.so", R_OK) == 0 &&
	    access("/private/var/tmp/cam3a/libcamxhwlipedriver.so", R_OK) == 0) {
		return true;
	}
	return false;
}

bool
isp_spectra_m4_enabled(void)
{
	if (spectra_isp_kill_switch_off()) {
		return false;
	}
	/* Instant zero-reboot kill-switch file: `touch /private/var/tmp/redwood_m4_off` */
	struct stat off_st;
	if (stat("/private/var/tmp/redwood_m4_off", &off_st) == 0) {
		return false;
	}
	const char *env = getenv("REDWOOD_M4_STILL");
	if (env != NULL && env[0] != '\0') {
		return (env[0] != '0');
	}
	int kfd = open("/private/var/tmp/redwood_m4_still", O_RDONLY);
	if (kfd >= 0) {
		char b[8] = { 0 };
		ssize_t n = read(kfd, b, sizeof(b) - 1);
		close(kfd);
		/* Empty file (`touch /private/var/tmp/redwood_m4_still`) or non-'0' content enables M4;
		 * writing '0' disables M4 immediately without reboot. */
		return (n <= 0 || b[0] != '0');
	}
	/* Default ON when genuine Stock OFE+IPE680 vendor libraries are deployed (fail-closed if absent). */
	return sp_m4_stock_assets_present();
}

static float
sp_m4_max_iso(void)
{
	const char *env = getenv("REDWOOD_M4_MAX_ISO");
	if (env != NULL && env[0] != '\0') {
		char *endp = NULL;
		float v = strtof(env, &endp);
		if (endp != env && isfinite(v) && v >= 50.0f && v <= 25600.0f) {
			return v;
		}
	}
	return REDWOOD_M4_DEFAULT_MAX_ISO;
}

static bool
sp_m4_force_all(void)
{
	const char *env = getenv("REDWOOD_M4_FORCE_ALL");
	return (env != NULL && env[0] != '\0' && env[0] != '0');
}

bool
isp_spectra_m3_mf_enabled(void)
{
	if (!isp_spectra_m4_enabled()) {
		return false;
	}
	/* Instant zero-reboot kill-switch file: `touch /private/var/tmp/redwood_m3_mf_off` */
	struct stat off_st;
	if (stat("/private/var/tmp/redwood_m3_mf_off", &off_st) == 0) {
		return false;
	}
	const char *env = getenv("REDWOOD_CAM_M3_MF");
	if (env != NULL && env[0] != '\0') {
		return (env[0] != '0');
	}
	int kfd = open("/private/var/tmp/redwood_m3_mf", O_RDONLY);
	if (kfd >= 0) {
		char b[8] = { 0 };
		ssize_t n = read(kfd, b, sizeof(b) - 1);
		close(kfd);
		return (n <= 0 || b[0] != '0');
	}
	/* Default ON whenever M4 Stock assets + 15-TU cam3ad op=10 are enabled (fail-closed if M4 off). */
	return true;
}

bool
isp_spectra_m3_hdr_enabled(void)
{
	if (!isp_spectra_m3_mf_enabled()) {
		return false;
	}
	struct stat off_st;
	if (stat("/private/var/tmp/redwood_m3_hdr_off", &off_st) == 0) {
		return false;
	}
	const char *env = getenv("REDWOOD_CAM_M3_HDR");
	if (env != NULL && env[0] != '\0') {
		return (env[0] != '0');
	}
	return true;
}

bool
isp_spectra_m3_uw_enabled(void)
{
	if (!isp_spectra_m3_mf_enabled()) {
		return false;
	}
	/* Instant zero-reboot UW-only kill switch: `touch /private/var/tmp/redwood_m3_uw_off` */
	struct stat off_st;
	if (stat("/private/var/tmp/redwood_m3_uw_off", &off_st) == 0) {
		return false;
	}
	const char *env = getenv("REDWOOD_CAM_M3_UW");
	if (env != NULL && env[0] != '\0') {
		return (env[0] != '0');
	}
	return true;
}

static float
sp_m3_uw_max_iso(void)
{
	const char *env = getenv("REDWOOD_M3_UW_MAX_1F_ISO");
	if (env != NULL && env[0] != '\0') {
		char *endp = NULL;
		float v = strtof(env, &endp);
		if (endp != env && isfinite(v) && v >= 50.0f && v <= 25600.0f) {
			return v;
		}
	}
	return REDWOOD_M3_UW_DEFAULT_MAX_1F_ISO;
}

bool
isp_spectra_isz2x_enabled(void)
{
	struct stat off_st;
	bool off_exists = (stat("/private/var/tmp/redwood_isz_2x_off", &off_st) == 0);
	const char *env = getenv("REDWOOD_ISZ_2X");
	char fbuf[8] = { 0 };
	int kfd = open("/private/var/tmp/redwood_isz_2x", O_RDONLY);
	if (kfd >= 0) {
		ssize_t n = read(kfd, fbuf, sizeof(fbuf) - 1);
		close(kfd);
		if (n <= 0) {
			fbuf[0] = '\0';
		}
	}
	return sp_isz2x_parse_kill_switch(env, off_exists, fbuf[0] != '\0' ? fbuf : NULL);
}

static float
sp_m3_isz_max_iso(void)
{
	const char *env = getenv("REDWOOD_M3_ISZ_MAX_1F_ISO");
	if (env != NULL && env[0] != '\0') {
		char *endp = NULL;
		float v = strtof(env, &endp);
		if (endp != env && isfinite(v) && v >= 50.0f && v <= 25600.0f) {
			return v;
		}
	}
	return REDWOOD_M3_ISZ_DEFAULT_MAX_1F_ISO;
}

static sp_m3_force_mode_t
sp_m3_read_force_mode(void)
{
	const char *env = getenv("REDWOOD_CAM_M3_MF_FORCE");
	if (env != NULL && env[0] != '\0') {
		return sp_m3_parse_force_mode(env);
	}
	int kfd = open("/private/var/tmp/redwood_m3_mf_force", O_RDONLY);
	if (kfd >= 0) {
		char b[24] = { 0 };
		ssize_t n = read(kfd, b, sizeof(b) - 1);
		close(kfd);
		if (n > 0) {
			while (n > 0 && (b[n - 1] == '\n' || b[n - 1] == '\r' || b[n - 1] == ' ')) {
				b[--n] = '\0';
			}
			return sp_m3_parse_force_mode(b);
		}
	}
	return SP_M3_FORCE_AUTO;
}

static bool
sp_m3_prefer_stock_so_engine(void)
{
	const char *env = getenv("REDWOOD_CAM_M3_MF_ENGINE");
	if (env != NULL && env[0] != '\0') {
		return sp_m3_parse_mf_engine_prefer_stock(env);
	}
	int kfd = open("/private/var/tmp/redwood_m3_mf_engine", O_RDONLY);
	if (kfd >= 0) {
		char b[24] = { 0 };
		ssize_t n = read(kfd, b, sizeof(b) - 1);
		close(kfd);
		if (n > 0) {
			return sp_m3_parse_mf_engine_prefer_stock(b);
		}
	}
	/* Wave 14 Default: genuine Stock libmfnr_network.so (USED_STOCK_SO=1); override with
	 * REDWOOD_CAM_M3_MF_ENGINE=ocl|c|0|off|fallback (or /private/var/tmp/redwood_m3_mf_engine) for A/B. */
	return true;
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

static pthread_mutex_t g_swreg_lock = PTHREAD_MUTEX_INITIALIZER;
static struct cam3ad_client g_swreg_cli;
static bool g_swreg_cli_inited = false;
static pthread_mutex_t g_udc_bridge_lock = PTHREAD_MUTEX_INITIALIZER;
static struct cam3ad_client g_udc_bridge_cli;
static bool g_udc_bridge_cli_inited = false;
static uint64_t g_udc_bridge_seq = 0ULL;
static bool g_m4_still_active = false;
static uint32_t g_m4_consec_fails = 0u;
static uint32_t g_m4_last_sensor_id = 0u;
static bool g_m4_breaker_tripped = false;
static bool g_m4_uw_tuning_missing = false;
static uint32_t g_m3_mf_consec_fails = 0u;
static uint32_t g_m3_mf_last_sensor_id = 0u;
static bool g_m3_mf_breaker_tripped = false;
static uint64_t g_swreg_seq = 0ULL;

/* Wave 39: Pass raw Stock AECXCore ADRC cleanly up to 3.00f into cam3ad M4 so ONLY
 * cam3ad_m4_build_live_scene() applies the single authoritative soft-knee (1.35 + 0.40*(drc-1.35)
 * <= 2.00f). Wave 38 double-clamped 3.00 -> 1.65 -> 1.47, darkening 1x Auto by -0.5 EV! */
static inline float
sp_clamp_freerun_adrc(float raw_drc)
{
	if (!isfinite(raw_drc) || raw_drc < 1.0f) {
		return 1.0f;
	}
	return (raw_drc > 3.00f) ? 3.00f : raw_drc;
}

void
isp_spectra_plan_m3_still_route_v2(const struct isp *isp, const struct redwood_camera_frame *f,
    float hl_clip_pct, bool is_night, bool is_flash, bool is_redeye, bool hw_isz_2x,
    float lux_index, const sp_m3_preview_luma_t *preview_luma,
    sp_m3_route_decision_t *dec_out)
{
	if (dec_out == NULL) {
		return;
	}
	memset(dec_out, 0, sizeof(*dec_out));
	dec_out->mode = SP_M3_STILL_NONE;
	dec_out->target_hdr_ratio = 1.0f;
	if (isp == NULL || f == NULL) {
		return;
	}
	const bool m4_on = isp_spectra_m4_enabled();
	const bool m3_on = isp_spectra_m3_mf_enabled();
	if (!m4_on || !m3_on) {
		return;
	}
	pthread_mutex_lock(&g_swreg_lock);
	const bool m4_brk = g_m4_breaker_tripped;
	const bool m3_brk = g_m3_mf_breaker_tripped;
	const bool uw_miss = g_m4_uw_tuning_missing;
	pthread_mutex_unlock(&g_swreg_lock);

	float sensor_gain = (f->gain_unity > 0u && f->gain > 0u)
	    ? ((float)f->gain / (float)f->gain_unity) : 1.0f;
	float dig = (isp->digital > 0.5f && isfinite(isp->digital)) ? isp->digital : 1.0f;
	float raw_drc = (isp->drc >= 1.0f && isfinite(isp->drc)) ? isp->drc : 1.0f;
	/* Wave 36: Route M3 AI MFNR by TRUE Sensor ISO (100 * sensor_gain * dig), NOT multiplied
	 * by ADRC! Multiplying by ADRC inflated clean ISO 250 indoor scenes to ISO 657 > 640 and
	 * routed sharp indoor shots into blurry CPU AI libmfnr_network.so instead of Titan 980 HW 5F-MFSR. */
	float eff_iso = 100.0f * sensor_gain * dig;

	sp_m3_route_input_t rin;
	memset(&rin, 0, sizeof(rin));
	rin.sensor_id            = f->sensor;
	rin.width                = f->width;
	rin.height               = f->height;
	rin.stride               = f->stride;
	rin.bayer                = f->bayer & 3u;
	rin.turned               = isp->turned;
	rin.rotate_deg           = isp->rotate_deg;
	rin.zoom                 = isp->zoom;
	rin.eff_iso              = eff_iso;
	rin.max_m4_1f_iso        = sp_m4_max_iso();
	rin.adrc_gain            = raw_drc;
	rin.hl_clip_pct          = isfinite(hl_clip_pct) ? hl_clip_pct : 0.0f;
	rin.exposure_lines       = f->exposure_lines;
	rin.gain                 = f->gain;
	rin.gain_unity           = f->gain_unity;
	rin.is_night             = is_night;
	rin.is_flash             = is_flash;
	rin.is_redeye            = is_redeye;
	rin.m4_enabled           = m4_on;
	rin.m4_breaker_tripped   = m4_brk;
	rin.m3_mf_enabled        = m3_on;
	rin.m3_hdr_enabled       = isp_spectra_m3_hdr_enabled();
	rin.m3_breaker_tripped   = m3_brk;
	rin.force_mode           = sp_m3_read_force_mode();
	rin.m3_uw_enabled        = isp_spectra_m3_uw_enabled();
	rin.m4_uw_tuning_missing = uw_miss;
	rin.uw_max_m4_1f_iso     = sp_m3_uw_max_iso();
	rin.uw_hdr_adrc_thresh   = REDWOOD_M3_UW_DEFAULT_HDR_ADRC;
	rin.hw_isz_2x            = (f->sensor == 1u) && hw_isz_2x;
	rin.isz_max_m4_1f_iso    = sp_m3_isz_max_iso();
	rin.lux_index            = (isfinite(lux_index) && lux_index > 0.0f) ? lux_index : 0.0f;
	if (preview_luma != NULL) {
		rin.preview_luma = *preview_luma;
	}
	sp_m3_decide_still_route(&rin, dec_out);
}

void
isp_spectra_plan_m3_still_route_ex(const struct isp *isp, const struct redwood_camera_frame *f,
    float hl_clip_pct, bool is_night, bool is_flash, bool is_redeye, bool hw_isz_2x,
    sp_m3_route_decision_t *dec_out)
{
	isp_spectra_plan_m3_still_route_v2(isp, f, hl_clip_pct, is_night, is_flash, is_redeye,
	    hw_isz_2x, 0.0f, NULL, dec_out);
}

void
isp_spectra_plan_m3_still_route(const struct isp *isp, const struct redwood_camera_frame *f,
    float hl_clip_pct, bool is_night, bool is_flash, bool is_redeye,
    sp_m3_route_decision_t *dec_out)
{
	isp_spectra_plan_m3_still_route_ex(isp, f, hl_clip_pct, is_night, is_flash, is_redeye,
	    false, dec_out);
}

bool
isp_spectra_should_prefer_m4_still_ex(const struct isp *isp, const struct redwood_camera_frame *f,
    bool is_night, bool is_flash, bool hw_isz_2x)
{
	if (isp == NULL || f == NULL || !isp_spectra_m4_enabled()) {
		return false;
	}
	pthread_mutex_lock(&g_swreg_lock);
	bool breaker = g_m4_breaker_tripped;
	bool uw_miss = g_m4_uw_tuning_missing;
	pthread_mutex_unlock(&g_swreg_lock);
	if (breaker || (f->sensor == 3u && uw_miss)) {
		return false;
	}
	float sensor_gain = (f->gain_unity > 0u && f->gain > 0u)
	    ? ((float)f->gain / (float)f->gain_unity) : 1.0f;
	float dig = (isp->digital > 0.5f && isfinite(isp->digital)) ? isp->digital : 1.0f;
	/* Wave 36: Compare true Sensor ISO against 1F-M4 -> Titan 980 HW 5F-MFSR (SPG4) handoff
	 * (160 ISO on 1x OV50E40 when SPG4 is available, unless REDWOOD_M4_MAX_ISO env overrides). */
	float eff_iso = 100.0f * sensor_gain * dig;

	const bool isz_on = (f->sensor == 1u) && hw_isz_2x;
	sp_m4_route_input_t rin;
	memset(&rin, 0, sizeof(rin));
	rin.sensor_id          = f->sensor;
	rin.width              = f->width;
	rin.height             = f->height;
	rin.stride             = f->stride;
	rin.bayer              = f->bayer & 3u;
	rin.turned             = isp->turned;
	rin.rotate_deg         = isp->rotate_deg;
	rin.zoom               = isp->zoom;
	rin.eff_iso            = eff_iso;
	rin.is_night           = is_night;
	rin.is_flash           = is_flash;
	rin.m4_enabled         = true;
	rin.m4_breaker_tripped = false;
	rin.m4_force_all       = sp_m4_force_all() || isz_on;
	/* Never route 2x ISZ into legacy full-frame SPG4 (which has 1x 3.0x corner LSC baked in). */
	rin.mfnr_available     = isz_on ? false : isp_spectra_mfnr_available();
	if (isz_on) {
		rin.max_iso = sp_m3_isz_max_iso();
	} else if (f->sensor == 1u && rin.mfnr_available && getenv("REDWOOD_M4_MAX_ISO") == NULL) {
		rin.max_iso = REDWOOD_M4_1F_TO_HW_MFSR_ISO;
	} else {
		rin.max_iso = sp_m4_max_iso();
	}
	return (sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_M4);
}

bool
isp_spectra_should_prefer_m4_still(const struct isp *isp, const struct redwood_camera_frame *f,
    bool is_night, bool is_flash)
{
	return isp_spectra_should_prefer_m4_still_ex(isp, f, is_night, is_flash, false);
}

static void
sp_shutdown_m4_still_if_active(void)
{
	pthread_mutex_lock(&g_swreg_lock);
	if (g_m4_still_active && g_swreg_cli_inited) {
		cam3ad_still_shutdown_resp_t sdr;
		bool ok = cam3ad_client_still_shutdown(&g_swreg_cli, &sdr);
		g_m4_still_active = false;
		redwood_camera_say("spectra-m4: shut down cam3ad warm dual-ICP session (ok=%d shots=%u hw_bufs=%u rss=%uKB)",
		    ok ? 1 : 0, sdr.shots_served, sdr.live_hw_bufs, sdr.rss_kb);
	}
	pthread_mutex_unlock(&g_swreg_lock);
}

static bool
sp_render_still_m4_via_cam3ad(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *raw, bool hw_isz_2x, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, uint64_t t0,
    mach_timebase_info_data_t tb, double *spectra_ms_out)
{
	/* Guarantee exclusive /dev/redwood-spectra ownership: tear down any legacy SPG3/SPG4 handle first. */
	pthread_mutex_lock(&g_sp.lock);
	if (g_sp.hw_mode != SP_MODE_NONE || g_sp.fd >= 0) {
		redwood_camera_say("spectra-m4: releasing legacy SPG handle (mode=%d) before M4 handoff",
		    (int)g_sp.hw_mode);
		sp_teardown_hw_locked();
	}
	pthread_mutex_unlock(&g_sp.lock);

	float sensor_gain = (f->gain_unity > 0u && f->gain > 0u)
	    ? ((float)f->gain / (float)f->gain_unity) : 0.0f;
	float dig = (isp->digital >= 1.0f && isfinite(isp->digital)) ? isp->digital : 1.0f;
	float r_g = (isp->wb[0] > 0.25f && isfinite(isp->wb[0])) ? isp->wb[0] : 0.0f;
	float g_g = (isp->wb[1] > 0.25f && isfinite(isp->wb[1])) ? isp->wb[1] : 0.0f;
	float b_g = (isp->wb[2] > 0.25f && isfinite(isp->wb[2])) ? isp->wb[2] : 0.0f;

	cam3ad_render_still_req_t req;
	memset(&req, 0, sizeof(req));
	req.exp_time_ns  = (uint64_t)f->exposure_lines * (uint64_t)f->line_ns;
	req.width        = f->width;
	req.height       = f->height;
	req.stride       = f->stride;
	req.raw_bytes    = f->stride * f->height;
	req.bayer        = f->bayer & 3u;
	req.sensor_id    = f->sensor;
	req.sensor_gain  = sensor_gain;
	req.digital_gain = dig;
	/* Soft-knee freerun LTM203 ADRC ceiling (1:1 up to 1.80x, 0.50x slope up to 2.40x):
	 * restores Stock Android indoor midtone brightness without lifting dark blacks. */
	float m4_drc = (isp->drc >= 1.0f && isfinite(isp->drc)) ? sp_clamp_freerun_adrc(isp->drc) : 0.0f;
	req.drc_gain     = m4_drc;
	if (r_g > 0.25f && b_g > 0.25f) {
		req.wb_r = r_g / g_g;
		req.wb_g = 1.0f;
		req.wb_b = b_g / g_g;
	}
	/* Leave lux_index=0 & cct=0 so cam3ad injects live AECXCore lux/prev_lux & AWB CCT! */
	if (isp->flash_lit || isp->flash_on) {
		req.flags |= CAM3AD_RENDER_STILL_F_FLASH_ON;
		req.led_sensitivity = (isp->led_sensitivity > 0.01f && isfinite(isp->led_sensitivity))
		    ? isp->led_sensitivity : 1.0f;
		req.led_idx = 1u;
	}
	const char *seq_env = getenv("REDWOOD_M4_SEQUENTIAL");
	if (seq_env != NULL && seq_env[0] != '\0' && seq_env[0] != '0') {
		req.flags |= CAM3AD_RENDER_STILL_F_SEQUENTIAL;
	}
	if (hw_isz_2x && f->sensor == 1u) {
		req.flags |= CAM3AD_RENDER_STILL_F_ISZ_2X;
	}

	cam3ad_render_still_resp_t resp;
	memset(&resp, 0, sizeof(resp));
	const uint8_t *nv12_ptr = NULL;

	pthread_mutex_lock(&g_swreg_lock);
	if (!g_swreg_cli_inited) {
		cam3ad_client_init(&g_swreg_cli);
		g_swreg_cli_inited = true;
	}
	req.frame_id = ++g_swreg_seq;
	bool ok = cam3ad_client_render_still_m4(&g_swreg_cli, &req, raw, req.raw_bytes, &resp, &nv12_ptr);
	if (ok && nv12_ptr != NULL &&
	    resp.out_width >= width && resp.out_height >= height) {
		g_m4_still_active = (resp.live_hw_bufs > 0u);
		uint32_t src_stride = (resp.out_stride >= resp.out_width) ? resp.out_stride : resp.out_width;
		uint32_t src_slice  = (resp.out_slice_height >= resp.out_height) ? resp.out_slice_height : resp.out_height;
		uint32_t uv_off     = src_stride * src_slice;
		size_t need_bytes   = (size_t)uv_off + (size_t)src_stride * (size_t)(src_slice / 2u);
		if (need_bytes <= (size_t)resp.out_bytes) {
			if (resp.out_format == 0x04u) {
				spg3_copy_nv21_to_nv12_crop(nv12_ptr, resp.out_width, resp.out_height,
				    src_stride, uv_off, y, y_stride, uv, uv_stride, width, height, video_range);
			} else {
				spg3_copy_nv12_to_nv12_crop(nv12_ptr, resp.out_width, resp.out_height,
				    src_stride, uv_off, y, y_stride, uv, uv_stride, width, height, video_range);
			}
		} else {
			ok = false;
		}
	} else {
		g_m4_still_active = false;
		ok = false;
	}
	bool newly_tripped = false;
	uint32_t fails_after = 0u;
	bool uw_miss_now = false;
	if (ok) {
		(void)sp_m4_breaker_record(&g_m4_consec_fails, &g_m4_breaker_tripped,
		    REDWOOD_M4_DEFAULT_FAIL_THRESHOLD, true);
	} else if (f->sensor == 3u && resp.status == -6) {
		/* UltraWide OV50D40 tuning .bin absent on device: fail-closed for UW without
		 * tripping the main Wide OV50E40 M4 circuit breaker. */
		g_m4_uw_tuning_missing = true;
		uw_miss_now = true;
	} else {
		if (!g_m4_breaker_tripped && g_m4_last_sensor_id != 0u && g_m4_last_sensor_id != f->sensor) {
			g_m4_consec_fails = 0u;
		}
		g_m4_last_sensor_id = f->sensor;
		newly_tripped = sp_m4_breaker_record(&g_m4_consec_fails, &g_m4_breaker_tripped,
		    REDWOOD_M4_DEFAULT_FAIL_THRESHOLD, false);
		fails_after = g_m4_consec_fails;
	}
	pthread_mutex_unlock(&g_swreg_lock);

	if (!ok) {
		if (uw_miss_now) {
			redwood_camera_say("spectra-m4: UltraWide sid=3 tuning absent (status=-6); using GPU/CPU fallback");
		} else {
			redwood_camera_say("spectra-m4: sid=%u fallback to legacy ISP (status=%d err=%#x/%#x fsr=%#x pf=%#x fails=%u%s)",
			    f->sensor, resp.status, resp.ofe_err, resp.ipe_err, resp.smmu_fsr, resp.pfault_info,
			    fails_after, newly_tripped ? " BREAKER_TRIPPED" : "");
		}
		return false;
	}

	double total_ms = (double)(mach_absolute_time() - t0) * tb.numer / tb.denom / 1e6;
	if (spectra_ms_out != NULL) {
		*spectra_ms_out = total_ms;
	}
	redwood_camera_say("spectra-m4: Dynamic Stock OFE+IPE680 shot #%u sid=%u isz=%u %ux%u OK in %.1f ms (warm=%u OFE=%.1fms IPE=%.1fms ipc=%.1fms, 3a[lux=%.1f cct=%.0f g=%.2f drc=%.2f wb=%.3f/%.3f], hw_bufs=%u rss=%uKB)",
	    resp.shot_seq, f->sensor, (hw_isz_2x && f->sensor == 1u) ? 1u : 0u, width, height, total_ms, resp.warm_reused,
	    (double)resp.ofe_rtt_us / 1000.0, (double)resp.ipe_rtt_us / 1000.0,
	    (double)resp.total_us / 1000.0,
	    resp.used_lux, resp.used_cct, resp.used_gain, resp.used_drc,
	    resp.used_wb_r, resp.used_wb_b, resp.live_hw_bufs, resp.rss_kb);
	return true;
}

bool
isp_spectra_render_still_m3_mf_nv12_v2(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *const *raw_frames, uint32_t num_normal, uint32_t num_short,
    const sp_m3_frame_meta_t *frame_metas, float hdr_gain, bool is_night, bool hw_isz_2x,
    float preview_brightness, float lux_index, float cct,
    uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, double *spectra_ms_out)
{
	const uint32_t total_frames = num_normal + num_short;
	if (isp == NULL || f == NULL || raw_frames == NULL || y == NULL || uv == NULL ||
	    num_normal < 1u || num_short > CAM3AD_M3_MAX_SHORT_FRAMES ||
	    total_frames < 1u || total_frames > CAM3AD_M3_MAX_TOTAL_FRAMES) {
		return false;
	}
	if (!isp_spectra_m3_mf_enabled()) {
		return false;
	}
	if (f->sensor != 1u && f->sensor != 3u) {
		return false;
	}
	if (f->sensor == 3u && !isp_spectra_m3_uw_enabled()) {
		return false;
	}
	if (f->width != 4096u || f->height != 3072u ||
	    f->stride != 5120u || (f->bayer & 3u) != 0u) {
		return false;
	}
	if (isp->turned || isp->rotate_deg != 0 || (isfinite(isp->zoom) && isp->zoom > 1.01f)) {
		return false;
	}
	if (width < 2048u || height < 1536u || width > 4096u || height > 3072u ||
	    (width & 1u) != 0u || (height & 1u) != 0u ||
	    y_stride < width || uv_stride < width) {
		return false;
	}
	for (uint32_t i = 0u; i < total_frames; i++) {
		if (raw_frames[i] == NULL) {
			return false;
		}
	}

	pthread_mutex_lock(&g_swreg_lock);
	const bool m3_brk = g_m3_mf_breaker_tripped || g_m4_breaker_tripped ||
	    (f->sensor == 3u && g_m4_uw_tuning_missing);
	pthread_mutex_unlock(&g_swreg_lock);
	if (m3_brk) {
		return false;
	}

	static mach_timebase_info_data_t tb;
	if (tb.denom == 0) {
		mach_timebase_info(&tb);
	}
	uint64_t t0 = mach_absolute_time();

	/* Guarantee exclusive /dev/redwood-spectra ownership: release any legacy SPG handle first. */
	pthread_mutex_lock(&g_sp.lock);
	if (g_sp.hw_mode != SP_MODE_NONE || g_sp.fd >= 0) {
		redwood_camera_say("spectra-m3: releasing legacy SPG handle (mode=%d) before M3+M4 handoff",
		    (int)g_sp.hw_mode);
		sp_teardown_hw_locked();
	}
	pthread_mutex_unlock(&g_sp.lock);

	const uint32_t raw_bytes = f->stride * f->height;
	float sensor_gain = (f->gain_unity > 0u && f->gain > 0u)
	    ? ((float)f->gain / (float)f->gain_unity) : 1.0f;
	float dig = (isp->digital >= 1.0f && isfinite(isp->digital)) ? isp->digital : 1.0f;
	float r_g = (isp->wb[0] > 0.25f && isfinite(isp->wb[0])) ? isp->wb[0] : 0.0f;
	float g_g = (isp->wb[1] > 0.25f && isfinite(isp->wb[1])) ? isp->wb[1] : 1.0f;
	float b_g = (isp->wb[2] > 0.25f && isfinite(isp->wb[2])) ? isp->wb[2] : 0.0f;

	cam3ad_m3_mf_req_t req;
	memset(&req, 0, sizeof(req));
	/* Map runtime sensor_id + hw_isz_2x -> Stock XML camera_id:
	 *   sid=1 (Wide) -> 0, sid=1+ISZ -> 30, sid=3 (OV50D40 UW) -> 2. */
	const bool isz_on   = (f->sensor == 1u) && hw_isz_2x;
	req.camera_id       = (f->sensor == 3u) ? 2u : 0u;
	if (isz_on) {
		req.camera_id = sp_m3_camera_id_for_sensor(f->sensor, true);
	}
	req.route           = (uint32_t)CAM3AD_M3_ROUTE_AUTO;
	req.width           = f->width;
	req.height          = f->height;
	req.stride          = f->stride;
	req.bayer           = f->bayer & 3u;
	req.black_level     = (f->black > 0u) ? f->black : 64u;
	req.white_level     = 1023u;
	req.num_normal      = num_normal;
	req.num_short       = num_short;
	req.total_shm_bytes = total_frames * raw_bytes;
	if (isz_on) {
		req.flags |= CAM3AD_M3_MF_F_ISZ_2X;
	}
	if (is_night) {
		req.flags |= CAM3AD_M3_MF_F_NIGHT_MODE;
	}
	if (isp->flash_lit || isp->flash_on) {
		req.flags |= CAM3AD_M3_MF_F_FLASH_ON;
		req.led_sensitivity = (isp->led_sensitivity > 0.01f && isfinite(isp->led_sensitivity))
		    ? isp->led_sensitivity : 1.0f;
	}
	const bool prefer_stock_so = sp_m3_prefer_stock_so_engine();
	if (!prefer_stock_so) {
		req.flags |= CAM3AD_M3_MF_F_OCL_KERNEL_ONLY;
	}
	if (r_g > 0.25f && b_g > 0.25f) {
		req.wb_r = r_g / g_g;
		req.wb_g = 1.0f;
		req.wb_b = b_g / g_g;
	}
	/* Non-HDR M3+M4 MFNR / Bypass feeds adrc_gain into freerun M4 OFE+IPE680 LTM203:
	 * apply soft-knee ceiling <= 2.40x (matching Stage 3 DeghostHDR & Stock Android),
	 * while preserving full raw ADRC for DeghostHDR (num_short > 0) whose Stage 3 tone-mapper
	 * applies raw_adrc and compresses M4 drc <= 1.35x. */
	float m3_drc = (isp->drc >= 1.0f && isfinite(isp->drc)) ? isp->drc : 1.0f;
	if (num_short == 0u) {
		m3_drc = sp_clamp_freerun_adrc(m3_drc);
	}
	req.adrc_gain  = m3_drc;
	req.hdr_gain   = (num_short > 0u && isfinite(hdr_gain) && hdr_gain > 1.0f) ? hdr_gain : 1.0f;
	req.zoom_ratio = (isfinite(isp->zoom) && isp->zoom >= 1.0f) ? isp->zoom : 1.0f;
	if (isfinite(preview_brightness) && preview_brightness > 0.0f) {
		req.preview_brightness = (preview_brightness > 255.0f) ? 255.0f : preview_brightness;
	}
	if (isfinite(lux_index) && lux_index > 0.0f) {
		req.lux_index = lux_index;
	}
	if (isfinite(cct) && cct >= 1500.0f && cct <= 15000.0f) {
		req.cct = cct;
	}

	for (uint32_t i = 0u; i < total_frames; i++) {
		cam3ad_m3_mf_frame_slot_t *sl = &req.slots[i];
		sl->shm_offset  = i * raw_bytes;
		sl->byte_length = raw_bytes;
		if (frame_metas != NULL) {
			sl->exp_time_ns  = frame_metas[i].exp_time_ns;
			sl->sensor_gain  = frame_metas[i].sensor_gain;
			sl->digital_gain = (frame_metas[i].digital_gain >= 1.0f) ? frame_metas[i].digital_gain : 1.0f;
			sl->iso          = (frame_metas[i].iso > 0) ? frame_metas[i].iso : 100;
			sl->is_short     = (i >= num_normal) ? 1u : frame_metas[i].is_short;
		} else {
			sl->exp_time_ns  = (uint64_t)f->exposure_lines * (uint64_t)f->line_ns;
			sl->sensor_gain  = sensor_gain;
			sl->digital_gain = dig;
			int32_t iso = (int32_t)lroundf(100.0f * sensor_gain * dig);
			sl->iso          = (iso > 0) ? iso : 100;
			sl->is_short     = (i >= num_normal) ? 1u : 0u;
		}
	}

	cam3ad_m3_mf_resp_t resp;
	memset(&resp, 0, sizeof(resp));
	const uint8_t *nv12_ptr = NULL;

	pthread_mutex_lock(&g_swreg_lock);
	if (!g_swreg_cli_inited) {
		cam3ad_client_init(&g_swreg_cli);
		g_swreg_cli_inited = true;
	}
	req.frame_id = ++g_swreg_seq;
	bool ok = cam3ad_client_render_still_mf_m4shm(&g_swreg_cli, &req, raw_frames, total_frames,
	    &resp, &nv12_ptr);
	if (ok && nv12_ptr != NULL &&
	    resp.out_width >= width && resp.out_height >= height) {
		g_m4_still_active = ((resp.resp_flags & CAM3AD_M3_RESP_F_USED_M4_ICP) != 0u);
		uint32_t src_stride = (resp.out_stride >= resp.out_width) ? resp.out_stride : resp.out_width;
		uint32_t src_slice  = resp.out_height;
		if (src_stride > 0u && resp.out_bytes >= src_stride * src_slice * 3u / 2u) {
			uint32_t inferred_slice = (resp.out_bytes * 2u) / (3u * src_stride);
			if (inferred_slice >= resp.out_height &&
			    inferred_slice <= resp.out_height + 128u &&
			    (size_t)src_stride * (size_t)inferred_slice * 3u / 2u == (size_t)resp.out_bytes) {
				src_slice = inferred_slice;
			}
		}
		uint32_t uv_off = src_stride * src_slice;
		size_t need_bytes = (size_t)uv_off + (size_t)src_stride * (size_t)(src_slice / 2u);
		if (need_bytes <= (size_t)resp.out_bytes) {
			if (resp.out_format == 0x04u) {
				spg3_copy_nv21_to_nv12_crop(nv12_ptr, resp.out_width, resp.out_height,
				    src_stride, uv_off, y, y_stride, uv, uv_stride, width, height, video_range);
			} else {
				spg3_copy_nv12_to_nv12_crop(nv12_ptr, resp.out_width, resp.out_height,
				    src_stride, uv_off, y, y_stride, uv, uv_stride, width, height, video_range);
			}
		} else {
			ok = false;
		}
	} else {
		g_m4_still_active = false;
		ok = false;
	}

	bool newly_tripped = false;
	uint32_t fails_after = 0u;
	bool uw_miss_now = false;
	if (ok) {
		(void)sp_m4_breaker_record(&g_m3_mf_consec_fails, &g_m3_mf_breaker_tripped,
		    REDWOOD_M3_MF_DEFAULT_FAIL_THRESH, true);
	} else if (f->sensor == 3u && (resp.status == -6 || resp.status == -36)) {
		/* Missing UltraWide OV50D40 tuning .bin: fail-closed for UW without tripping Wide M3 breaker! */
		g_m4_uw_tuning_missing = true;
		uw_miss_now = true;
	} else {
		if (!g_m3_mf_breaker_tripped && g_m3_mf_last_sensor_id != 0u && g_m3_mf_last_sensor_id != f->sensor) {
			g_m3_mf_consec_fails = 0u;
		}
		g_m3_mf_last_sensor_id = f->sensor;
		newly_tripped = sp_m4_breaker_record(&g_m3_mf_consec_fails, &g_m3_mf_breaker_tripped,
		    REDWOOD_M3_MF_DEFAULT_FAIL_THRESH, false);
		fails_after = g_m3_mf_consec_fails;
	}
	pthread_mutex_unlock(&g_swreg_lock);

	if (!ok) {
		if (uw_miss_now) {
			redwood_camera_say("spectra-m3: UltraWide sid=3 tuning absent (status=%d); using GPU/CPU fallback",
			    resp.status);
		} else {
			redwood_camera_say("spectra-m3: op=10 MF fusion failed (sid=%u cam_id=%u N=%u+%u status=%d route=%u fails=%u%s); falling back",
			    f->sensor, req.camera_id, num_normal, num_short, resp.status, resp.route_used,
			    fails_after, newly_tripped ? " M3_BREAKER_TRIPPED" : "");
		}
		return false;
	}

	double total_ms = (double)(mach_absolute_time() - t0) * tb.numer / tb.denom / 1e6;
	if (spectra_ms_out != NULL) {
		*spectra_ms_out = total_ms;
	}
	const uint32_t used_stock_so = ((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u) ? 1u : 0u;
	const uint32_t used_ocl_fb   = ((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_OCL) != 0u) ? 1u : 0u;
	const uint32_t stock_failed  = ((resp.resp_flags & CAM3AD_M3_RESP_F_STOCK_SO_FAILED) != 0u) ? 1u : 0u;
	redwood_camera_say("spectra-m3: M3+M4 fusion OK sid=%u cam_id=%u route=%u N=%u+%u (used=%u+%u) %ux%u in %.1f ms "
	    "(stock_so=%u ocl=%u ocl_disp=%u m3=%.1fms m4=%.1fms ipc=%.1fms snr=+%.2fdB hl=%.1f%% ghost=%.1f%% "
	    "svm=%uKB rss=%uKB pred=%uMB pb=%.1f adrc=%.2f->%.2f flags=%#x)",
	    f->sensor, req.camera_id, resp.route_used, num_normal, num_short, resp.normal_used, resp.short_used,
	    width, height, total_ms, used_stock_so, used_ocl_fb, resp.ocl_dispatches,
	    (double)(resp.m3_unpack_us + resp.m3_algo_us + resp.m3_pack_us) / 1000.0,
	    (double)resp.m4_isp_us / 1000.0, (double)resp.total_us / 1000.0,
	    resp.m3_snr_gain_db, resp.m3_hl_recovery_pct, resp.m3_ghost_reject_pct,
	    resp.m3_svm_peak_kb, resp.peak_rss_kb, resp.predicted_peak_mb,
	    req.preview_brightness, req.adrc_gain, resp.post_m3_drc_gain, resp.resp_flags);
	if (prefer_stock_so && used_stock_so == 0u &&
	    resp.route_used != (uint32_t)CAM3AD_M3_ROUTE_BYPASS_1F) {
		redwood_camera_say("spectra-m3: WARN stock_so_fallback (prefer_stock=1 used_stock_so=0 "
		    "stock_so_failed=%u ocl=%u sid=%u cam_id=%u route=%u flags=%#x; check cam3ad.log stock_so_init_rc)",
		    stock_failed, used_ocl_fb, f->sensor, req.camera_id, resp.route_used, resp.resp_flags);
	}
	return true;
}

bool
isp_spectra_render_still_m3_mf_nv12_ex(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *const *raw_frames, uint32_t num_normal, uint32_t num_short,
    const sp_m3_frame_meta_t *frame_metas, float hdr_gain, bool is_night, bool hw_isz_2x,
    uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, double *spectra_ms_out)
{
	return isp_spectra_render_still_m3_mf_nv12_v2(isp, f, raw_frames, num_normal, num_short,
	    frame_metas, hdr_gain, is_night, hw_isz_2x, 0.0f, 0.0f, 0.0f,
	    y, y_stride, uv, uv_stride, width, height, video_range, spectra_ms_out);
}

bool
isp_spectra_render_still_m3_mf_nv12(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *const *raw_frames, uint32_t num_normal, uint32_t num_short,
    const sp_m3_frame_meta_t *frame_metas, float hdr_gain, bool is_night,
    uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, double *spectra_ms_out)
{
	return isp_spectra_render_still_m3_mf_nv12_ex(isp, f, raw_frames, num_normal, num_short,
	    frame_metas, hdr_gain, is_night, false, y, y_stride, uv, uv_stride,
	    width, height, video_range, spectra_ms_out);
}

static bool
spectra_swreg_kill_switch_off(void)
{
	const char *env = getenv("REDWOOD_SWREG_OFF");
	if (env != NULL && env[0] != '\0' && strcmp(env, "0") != 0) {
		return true;
	}
	struct stat st;
	return (stat("/private/var/tmp/redwood_swreg_off", &st) == 0);
}

static bool
spectra_native_isp_kill_switch_off(void)
{
	const char *env = getenv("REDWOOD_NATIVE_ISP_OFF");
	if (env != NULL && env[0] != '\0' && strcmp(env, "0") != 0) {
		return true;
	}
	struct stat st;
	return (stat("/private/var/tmp/redwood_native_isp_off", &st) == 0);
}

static bool
sp_query_native_isp_eval(float gain, float drc, uint32_t img_w, uint32_t img_h,
    bool is_mfnr, bool flash_on, float led_sensitivity, float zoom,
    cam3ad_eval_isp_resp_t *out)
{
	if (out == NULL || spectra_native_isp_kill_switch_off()) {
		return false;
	}
	cam3ad_eval_isp_req_t req;
	memset(&req, 0, sizeof(req));
	req.gain = (isfinite(gain) && gain >= 1.0f) ? gain : 1.0f;
	req.drc_gain = (isfinite(drc) && drc >= 1.0f) ? drc : 1.0f;
	req.img_w = img_w;
	req.img_h = img_h;
	req.flags = (is_mfnr ? CAM3AD_EVAL_ISP_F_MFNR : 0u) |
	    (flash_on ? CAM3AD_EVAL_ISP_F_FLASH_ON : 0u);
	req.led_sensitivity = flash_on ?
	    ((isfinite(led_sensitivity) && led_sensitivity > 0.0f) ? led_sensitivity : 1.0f) : 0.0f;
	req.led_idx = flash_on ? 1u : 0u;
	req.total_scale_ratio = (isfinite(zoom) && zoom >= 1.0f) ? zoom : 1.0f;
	/* Leave lux_index=0 & cct=0 so cam3ad uses live AECXCore last_lux & AWB last_cct! */
	pthread_mutex_lock(&g_swreg_lock);
	if (!g_swreg_cli_inited) {
		cam3ad_client_init(&g_swreg_cli);
		g_swreg_cli_inited = true;
	}
	req.frame_id = ++g_swreg_seq;
	bool ok = cam3ad_client_eval_isp(&g_swreg_cli, &req, out);
	pthread_mutex_unlock(&g_swreg_lock);
	return ok && out->status == 0;
}

static int
sp_apply_live_ltm203_targets_locked(const struct spg_ltm_target *targets, uint32_t num_targets,
    bool filter_stage, uint32_t stage_idx, const cam3ad_eval_isp_resp_t *nresp,
    float coupled_adrc_tier, uint32_t *writes_out)
{
	if (targets == NULL || num_targets == 0u || nresp == NULL || nresp->ltm203_luts_valid == 0u) {
		return 0;
	}
	if (!spg3_validate_live_ltm203_bundle(nresp->ltm_mcurve_256, nresp->ltm_mscale_512,
	    nresp->ltm_scurve_64, nresp->ltm_sscale_64)) {
		return 0;
	}
	/* Preserve 3-stage OFE tone-curve coupling (BGTM 0x01004008 + GTM133 0x0100d008 + LTM203):
	 * allow continuous live LTM203 across the {1.00,1.25,1.80,2.40} geometric midpoints (max 20%)
	 * while rejecting gross decoupling (>22%, e.g. 3.00 vs 1.80 = 67%). */
	if (coupled_adrc_tier >= 1.0f &&
	    (!isfinite(nresp->used_drc_gain) || nresp->used_drc_gain < 1.0f ||
	     fabsf(nresp->used_drc_gain - coupled_adrc_tier) > 0.22f * coupled_adrc_tier)) {
		return 0;
	}
	uint32_t written = 0u;
	for (uint32_t i = 0u; i < num_targets; i++) {
		const struct spg_ltm_target *t = &targets[i];
		if (filter_stage && t->stage_idx != stage_idx) {
			continue;
		}
		const uint8_t *src = NULL;
		uint32_t need_len = 0u;
		switch (t->dmi_addr) {
		case SPG3_OFE_DMI_LTM_MCURVE: src = nresp->ltm_mcurve_256; need_len = 256u; break;
		case SPG3_OFE_DMI_LTM_MSCALE: src = nresp->ltm_mscale_512; need_len = 512u; break;
		case SPG3_OFE_DMI_LTM_SCURVE: src = nresp->ltm_scurve_64;  need_len = 64u;  break;
		case SPG3_OFE_DMI_LTM_SSCALE: src = nresp->ltm_sscale_64;  need_len = 64u;  break;
		default: continue;
		}
		if (t->length != need_len) {
			continue;
		}
		if (sp_buf_write(g_sp.fd, g_sp.kern_buf_id[t->buf_id], t->dst_offset, src, need_len) != 0) {
			return -1;
		}
		written++;
	}
	if (writes_out != NULL) {
		*writes_out += written;
	}
	return 0;
}

static bool
spectra_n4_nr_kill_switch_off(void)
{
	const char *env = getenv("REDWOOD_N4_NR_OFF");
	if (env != NULL && env[0] != '\0' && strcmp(env, "0") != 0) {
		return true;
	}
	struct stat st;
	return (stat("/private/var/tmp/redwood_n4_nr_off", &st) == 0);
}

static int
sp_apply_live_n4_nr_asf_targets_locked(const struct spg_nr_target *targets, uint32_t num_targets,
    bool filter_stage, uint32_t stage_idx, const struct spg4_nr_asf_profile *prof, uint32_t *writes_out)
{
	if (targets == NULL || num_targets == 0u || prof == NULL || spectra_n4_nr_kill_switch_off()) {
		return 0;
	}
	uint32_t written = 0u;
	for (uint32_t i = 0u; i < num_targets; i++) {
		const struct spg_nr_target *t = &targets[i];
		if (!spg4_nr_target_applies(t, filter_stage, stage_idx)) {
			continue;
		}
		uint32_t val = 0u;
		if (t->kind == SPG_NR_TARGET_ANR_P0_SCALE) {
			uint32_t sc = prof->anr_p0_scale_end;
			if (sc < 0x00a0u) sc = 0x00a0u;
			if (sc > 0x01c0u) sc = 0x01c0u;
			val = sc;
			if (sp_write_u32(g_sp.fd, g_sp.kern_buf_id[t->buf_id], t->dst_offset, val) != 0) {
				return -1;
			}
		} else if (t->kind == SPG_NR_TARGET_ASF_GAIN_W0) {
			/* Preserve lower 16 bits (0xff00 verified on Titan 980 DMI 0x01011c08) and fill ALL
			 * 256 words (1024 B) of the uniform radial ASF gain LUT (never leave 255/256 words stale!). */
			val = ((uint32_t)prof->asf_dmi_pos_byte << 24) |
			      ((uint32_t)prof->asf_dmi_neg_byte << 16) |
			      (t->base_val & 0xFFFFu);
			uint32_t nbytes = (t->length >= 4u && (t->length & 3u) == 0u && t->length <= 1024u)
			    ? t->length : 1024u;
			uint32_t nwords = nbytes / 4u;
			uint32_t lut[256];
			for (uint32_t wi = 0u; wi < nwords; wi++) {
				lut[wi] = val;
			}
			if (sp_buf_write(g_sp.fd, g_sp.kern_buf_id[t->buf_id], t->dst_offset, lut, nbytes) != 0) {
				return -1;
			}
		} else {
			continue;
		}
		written++;
	}
	if (writes_out != NULL) {
		*writes_out += written;
	}
	return 0;
}

static bool
sp_apply_live_cc141_ccm(const cam3ad_eval_isp_resp_t *nresp, float dst[3][3])
{
	if (nresp == NULL || nresp->cc141_ok == 0u || dst == NULL) {
		return false;
	}
	float tmp[3][3];
	for (int r = 0; r < 3; r++) {
		float row_sum = 0.0f;
		for (int c = 0; c < 3; c++) {
			float v = nresp->cc141_ccm[r * 3 + c];
			if (!isfinite(v) || v < -4.0f || v > 4.0f) {
				return false;
			}
			tmp[r][c] = v;
			row_sum += v;
		}
		if (row_sum < 0.70f || row_sum > 1.30f) {
			return false;
		}
	}
	memcpy(dst, tmp, sizeof(tmp));
	return true;
}

static bool
sp_swreg_ipc_adapter(const uint8_t *const *ds4_frames, uint32_t num_frames,
    uint32_t ds4_w, uint32_t ds4_h, uint32_t full_w, uint32_t full_h,
    struct spg4_swreg_burst_out *out, void *user)
{
	(void)user;
	if (spectra_swreg_kill_switch_off() || out == NULL) {
		return false;
	}
	cam3ad_swreg_resp_t resp;
	memset(&resp, 0, sizeof(resp));
	pthread_mutex_lock(&g_swreg_lock);
	if (!g_swreg_cli_inited) {
		cam3ad_client_init(&g_swreg_cli);
		g_swreg_cli_inited = true;
	}
	uint64_t seq = ++g_swreg_seq;
	bool ok = cam3ad_client_swreg_burst(&g_swreg_cli, seq, ds4_frames, num_frames,
	    ds4_w, ds4_h, ds4_w, full_w, full_h, CAM3AD_SWREG_F_SELECT_ANCHOR, &resp);
	pthread_mutex_unlock(&g_swreg_lock);
	if (!ok || resp.status != 0 || resp.num_frames != num_frames || resp.anchor_index >= num_frames) {
		return false;
	}
	out->anchor_index = resp.anchor_index;
	out->accepted_count = resp.accepted_count;
	out->rejected_count = resp.rejected_count;
	for (uint32_t i = 0u; i < num_frames && i < SPG4_MAX_RAW_FRAMES; i++) {
		out->frames[i].accepted = (resp.frames[i].accepted != 0u);
		out->frames[i].reject_flags = resp.frames[i].reject_flags;
		out->frames[i].confidence = resp.frames[i].confidence;
		out->frames[i].sharpness_score = resp.frames[i].sharpness_score;
		out->frames[i].max_corner_disp_px = resp.frames[i].max_corner_disp_px;
		memcpy(out->frames[i].ica1_hw, resp.frames[i].ica1_hw, sizeof(out->frames[i].ica1_hw));
	}
	return true;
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
	if (isp->turned || isp->rotate_deg != 0 || (isp->zoom > 2.55f)) {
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

	/* 1. Align burst via genuine Stock Qualcomm libswregistrationalgo.so (CAM3AD_OP_SWREG),
	 *    falling back cleanly to hardened DS16/DS2-LK + parallax/residual gating if cam3ad is offline. */
	struct spg4_burst_align_result align_res;
	if (!spg4_align_burst_frames(raw_frames, num_frames, f->width, f->height, f->stride,
	    sp_swreg_ipc_adapter, NULL, &align_res)) {
		return false;
	}
	const uint8_t *ordered_raw[SPG4_MAX_RAW_FRAMES];
	for (uint32_t i = 0u; i < num_frames; i++) {
		ordered_raw[i] = raw_frames[align_res.ordered_src_idx[i]];
	}
	uint32_t ica_mats[SPG4_MAX_RAW_FRAMES][9];
	memcpy(ica_mats, align_res.ica_mats, sizeof(ica_mats));
	uint32_t anchor_idx = align_res.anchor_index;
	uint32_t align_failed = align_res.align_failed;
	uint32_t blur_dropped = align_res.blur_dropped;
	float max_shift_px = align_res.max_shift_px;
	uint64_t t_align = mach_absolute_time();

	/* Extreme handheld shake/blur (>=3 of 4 non-anchor frames rejected or blurry) -> fall back to 1F SPG3! */
	if (spg4_should_fallback_to_single_frame(&align_res, num_frames)) {
		redwood_camera_say("spectra-mfnr: rejected %u/%u frames (align_fail=%u blur_drop=%u swreg=%u rej=%#x res_fail=%u gerr=%.2f werr=%.2f smin=%.3f); falling back to 1F SPG3",
		    align_failed + blur_dropped, num_frames - 1u, align_failed, blur_dropped,
		    align_res.used_stock_swreg ? 1u : 0u, align_res.swreg_rej_mask, align_res.swreg_res_fail,
		    align_res.swreg_worst_gerr, align_res.swreg_worst_werr, align_res.swreg_min_sharp_ratio);
		return false;
	}

	/* 2. Build live 3A params & query Stock libhwliqinterface2.so (CAM3AD_OP_EVAL_ISP) before locking g_sp. */
	float sensor_gain = (f->gain_unity > 0 && f->gain > 0) ?
	    ((float)f->gain / (float)f->gain_unity) : 1.0f;
	float dig = (isp->digital > 0.5f && isfinite(isp->digital)) ? isp->digital : 1.0f;
	float base_iso = 100.0f * sensor_gain * dig;
	float r_g = isp->wb[0] > 0.25f ? isp->wb[0] : 1.0f;
	float g_g = isp->wb[1] > 0.25f ? isp->wb[1] : 1.0f;
	float b_g = isp->wb[2] > 0.25f ? isp->wb[2] : 1.0f;
	float raw_drc = (isp->drc >= 1.0f && isfinite(isp->drc)) ? isp->drc : 1.0f;
	/* Lock 5F-MFNR OFE ADRC strictly to <=1.80x (exact 1800m preset, 0% mismatch with live
	 * ltm203_ofe_v2) with 1.00x OFE digital gain (NO residual DRC gain multiplier!): blind-audit
	 * confirmed T2.40 BGTM=0x15d83 + dg=1.12 lifted black levels (+55%) and shifted mid-gray
	 * R/G by -2.2%, whereas 1800m + dg=1.00 scored 8.6/10 (beating Stock 8.5) and live
	 * ltm203_ofe_v2 (ltm=80) adds a pure +1.0 shadow-contrast / noise win on top! */
	float want_drc = (raw_drc > 1.80f) ? 1.80f : raw_drc;
	float eff_iso = spg4_mfnr_noise_iso(sensor_gain, dig, want_drc);

	cam3ad_eval_isp_resp_t nisp;
	memset(&nisp, 0, sizeof(nisp));
	bool nisp_ok = sp_query_native_isp_eval(sensor_gain * dig, want_drc,
	    f->width, f->height, true, isp->flash_on, isp->led_sensitivity, isp->zoom, &nisp);

	/* If user hot-toggled M4 OFF -> legacy SPG4 without restart, tear down cam3ad Spectra session first. */
	sp_shutdown_m4_still_if_active();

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

	/* Apply OFE WB + exact 1.00x sensor digital gain alongside genuine live ltm203_ofe_v2 + 1800m BGTM. */
	struct spg3_3a_params a3;
	memset(&a3, 0, sizeof(a3));
	a3.r_gain = r_g / g_g;
	a3.g_gain = 1.0f;
	a3.b_gain = b_g / g_g;
	a3.digital_gain = dig * g_g;
	a3.iso = eff_iso;
	a3.drc = want_drc;
	memcpy(a3.ccm, isp->ccm, sizeof(a3.ccm));
	bool used_live_cc141 = nisp_ok && sp_apply_live_cc141_ccm(&nisp, a3.ccm);
	a3.has_ccm = true;

	/* 3. Select live per-shot orthogonal Stock OFE ADRC (1.00..2.40x) & IPE ISO (100..6400) presets,
	 *    then execute all 13 hardware MFNR stages (Anchor OFE -> Prefilter -> 4x Non-Anchor OFE -> 4x Blend -> 3x PostFilter)! */
	bool has_iso_pi = false, has_adrc_pi = false;
	uint32_t iso_pi = spg4_select_iso_preset(p, eff_iso, &has_iso_pi);
	uint32_t adrc_pi = spg4_select_adrc_preset(p, want_drc, &has_adrc_pi);
	uint32_t applied_iso_tier = has_iso_pi ? p->presets[iso_pi].iso : 0u;
	float applied_adrc_tier = has_adrc_pi ? ((float)p->presets[adrc_pi].iso / 1000.0f) : 0.0f;
	uint32_t live_ltm_writes = 0u;
	uint32_t live_nr_writes = 0u;
	struct spg4_nr_asf_profile nr_prof;
	spg4_eval_stock_nr_asf_profile(eff_iso, want_drc, true, &nr_prof);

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
		if (nisp_ok && nisp.ltm203_luts_valid != 0u &&
		    sp_apply_live_ltm203_targets_locked(p->ltm_targets, p->num_ltm_targets,
		        true, s, &nisp, applied_adrc_tier, &live_ltm_writes) != 0) {
			redwood_camera_say("spectra-mfnr: stage %u live ltm203 write failed", s);
			sp_teardown_hw_locked();
			pthread_mutex_unlock(&g_sp.lock);
			return false;
		}
		if (sp_apply_live_n4_nr_asf_targets_locked(p->nr_targets, p->num_nr_targets,
		        true, s, &nr_prof, &live_nr_writes) != 0) {
			redwood_camera_say("spectra-mfnr: stage %u N4 ANR/ASF write failed", s);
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
	spg3_copy_nv21_to_nv12_zoom_crop(g_sp.nv12_bounce, p->hdr->raw_width, p->hdr->raw_height,
	    p->hdr->raw_width, uv_off, y, y_stride, uv, uv_stride, width, height, video_range, isp->zoom);
	pthread_mutex_unlock(&g_sp.lock);

	double scale_ms = (double)tb.numer / (double)tb.denom / 1e6;
	double align_ms = (double)(t_align - t0) * scale_ms;
	double total_ms = (double)(mach_absolute_time() - t0) * scale_ms;
	if (spectra_ms_out != NULL) {
		*spectra_ms_out = total_ms;
	}
	redwood_camera_say("spectra-mfnr: Titan 980 5F-MFNR shot #%llu %ux%u OK in %.1f ms (align=%s/%.1fms hw=%.1fms, anchor=%u asharp=%.0f/%.0f/%.0f/%.0f/%.0f bdrop=%u shift<=%.1fpx fail=%u, iso=%.0f(n%.0f)->T%u wb=%.2f/%.2f dg=%.2f drc=%.2f->T%.2f ccm=%.2f/%.2f/%.2f nisp=%s[cc=%u,ltm=%u,nr=%u,m=%#x,t=%uus])",
	    (unsigned long long)shot_no, width, height, total_ms,
	    align_res.used_stock_swreg ? "stock-swreg" : "fallback-lk", align_ms,
	    (double)total_hw_us / 1000.0, anchor_idx,
	    align_res.sharp_scores[0], align_res.sharp_scores[1], align_res.sharp_scores[2],
	    align_res.sharp_scores[3], align_res.sharp_scores[4],
	    blur_dropped, max_shift_px, align_failed,
	    base_iso, eff_iso, applied_iso_tier, a3.r_gain, a3.b_gain, a3.digital_gain, want_drc, applied_adrc_tier,
	    a3.ccm[0][0], a3.ccm[1][1], a3.ccm[2][2],
	    nisp_ok ? "live" : "off", used_live_cc141 ? 1u : 0u, live_ltm_writes, live_nr_writes,
	    nisp.ok_mask, nisp.proc_us);
	return true;
}

bool
isp_spectra_render_still_nv12_ex(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *raw, bool hw_isz_2x, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, double *spectra_ms_out)
{
	if (isp == NULL || f == NULL || raw == NULL || y == NULL || uv == NULL) {
		return false;
	}
	if (spectra_isp_kill_switch_off()) {
		return false;
	}
	/* Non-Spectra sensors (Front UDC OV16A1Q sid=2, Macro OV02F10 sid=0): tear down any
	 * lingering M4 /dev/redwood-spectra handle so titan_top_gdsc stays clean and use GPU/CPU. */
	if (f->sensor != 1u && f->sensor != 3u) {
		sp_shutdown_m4_still_if_active();
		return false;
	}
	/* Target 12MP native RGGB MIPI_RAW10 full-FOV still capture (OV50E40 Wide sid=1 & OV50D40 UW sid=3). */
	if (f->width != 4096u || f->height != 3072u ||
	    f->stride != 5120u || (f->bayer & 3u) != 0u) {
		return false;
	}
	if (isp->turned || isp->rotate_deg != 0 || (isp->zoom > 2.55f)) {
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

	pthread_mutex_lock(&g_swreg_lock);
	bool m4_breaker = g_m4_breaker_tripped;
	bool m4_uw_miss = g_m4_uw_tuning_missing;
	pthread_mutex_unlock(&g_swreg_lock);

	/* M4 Dynamic Stock OFE+IPE680 production still path (default ON with smart routing,
	 * circuit breaker & instant kill-switch; native 1x FOV on OV50E40 Wide, 2x ISZ Mode 0,
	 * & OV50D40 UltraWide). */
	if (isp_spectra_m4_enabled() && !m4_breaker &&
	    !(f->sensor == 3u && m4_uw_miss) &&
	    (!isfinite(isp->zoom) || isp->zoom <= 1.01f)) {
		if (sp_render_still_m4_via_cam3ad(isp, f, raw, hw_isz_2x, y, y_stride, uv, uv_stride,
		    width, height, video_range, t0, tb, spectra_ms_out)) {
			return true;
		}
	}
	/* Legacy SPG3 golden blob has full-frame 1x OV50E40 LSC (3.0x corner gain) baked in:
	 * never feed OV50D40 UltraWide OR 2x ISZ cropped frames into full-frame SPG3!
	 * Returning false falls back cleanly to GPU/CPU ISP which carries center-50% cropped isp.lsc. */
	if (f->sensor != 1u || hw_isz_2x) {
		return false;
	}
	/* Ensure cam3ad releases /dev/redwood-spectra before legacy SPG3 opens it (hot A/B safe). */
	sp_shutdown_m4_still_if_active();

	/* Compute live gain/ISO/ADRC & query Stock libhwliqinterface2.so (CAM3AD_OP_EVAL_ISP) before locking g_sp. */
	float sensor_gain = (f->gain_unity > 0 && f->gain > 0) ?
	    ((float)f->gain / (float)f->gain_unity) : 1.0f;
	float dig = (isp->digital > 0.5f && isfinite(isp->digital)) ? isp->digital : 1.0f;
	float base_iso = 100.0f * sensor_gain * dig;
	float want_drc = (isp->drc >= 1.0f && isfinite(isp->drc)) ? isp->drc : 1.0f;
	if (want_drc > 1.80f) want_drc = 1.80f;
	float eff_iso = spg4_effective_noise_iso(sensor_gain, dig, want_drc);

	cam3ad_eval_isp_resp_t nisp;
	memset(&nisp, 0, sizeof(nisp));
	bool nisp_ok = sp_query_native_isp_eval(sensor_gain * dig, want_drc,
	    f->width, f->height, false, isp->flash_on, isp->led_sensitivity, isp->zoom, &nisp);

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

	/* 2. Switch stock ISO preset if tier changed. */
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

	/* 2c. Overlay live Stock libhwliqinterface2.so LTM203 LUTs if validated; invalidate ADRC preset cache
	 *     whenever live LUTs overwrite kernel DMI buffers so any later static fallback restores cleanly. */
	float applied_adrc_tier_1f = has_adrc_preset ? ((float)p->presets[want_adrc].iso / 1000.0f) : 0.0f;
	uint32_t live_ltm_writes = 0u;
	uint32_t live_nr_writes = 0u;
	if (nisp_ok && nisp.ltm203_luts_valid != 0u) {
		if (sp_apply_live_ltm203_targets_locked(p->ltm_targets, p->num_ltm_targets,
		    false, 0u, &nisp, applied_adrc_tier_1f, &live_ltm_writes) != 0) {
			redwood_camera_say("spectra: live ltm203 DMI write failed");
			sp_teardown_hw_locked();
			pthread_mutex_unlock(&g_sp.lock);
			return false;
		}
		if (live_ltm_writes > 0u) {
			g_sp.active_adrc_preset = 0xffffffffu;
		}
	}

	/* 2d. Phase N4: overlay continuous Stock 11-tier Chromatix ANR142 (0x04a48) & ASF352 (0x01011c08). */
	struct spg4_nr_asf_profile nr_prof;
	spg4_eval_stock_nr_asf_profile(eff_iso, want_drc, false, &nr_prof);
	if (sp_apply_live_n4_nr_asf_targets_locked(p->nr_targets, p->num_nr_targets,
	    false, 0u, &nr_prof, &live_nr_writes) != 0) {
		redwood_camera_say("spectra: N4 ANR/ASF write failed");
		sp_teardown_hw_locked();
		pthread_mutex_unlock(&g_sp.lock);
		return false;
	}
	if (live_nr_writes > 0u) {
		g_sp.active_preset = 0xffffffffu;
	}

	/* 3. Apply live AWB, Digital Gain, and 3x3 CCM (preferring live Stock cc141) on top of presets. */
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
	bool used_live_cc141 = nisp_ok && sp_apply_live_cc141_ccm(&nisp, a3.ccm);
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
	spg3_copy_nv21_to_nv12_zoom_crop(g_sp.nv12_bounce, p->hdr->raw_width, p->hdr->raw_height,
	    p->hdr->nv12_stride, p->hdr->nv12_uv_offset,
	    y, y_stride, uv, uv_stride, width, height, video_range, isp->zoom);
	pthread_mutex_unlock(&g_sp.lock);

	double total_ms = (double)(mach_absolute_time() - t0) * tb.numer / tb.denom / 1e6;
	if (spectra_ms_out != NULL) {
		*spectra_ms_out = total_ms;
	}
	redwood_camera_say("spectra: Titan 980 shot #%llu %ux%u OK in %.1f ms (OFE=%.1fms IPE=%.1fms, iso=%.0f(n%.0f)->p%u, wb=%.2f/%.2f dg=%.2f adrc=%.2f->%um ccm=%.2f/%.2f/%.2f nisp=%s[cc=%u,ltm=%u,nr=%u,m=%#x,t=%uus])",
	    (unsigned long long)shot_no, width, height, total_ms,
	    (double)stage_us[0] / 1000.0, (double)stage_us[1] / 1000.0,
	    base_iso, eff_iso, preset_iso, a3.r_gain, a3.b_gain, a3.digital_gain, a3.drc, preset_adrc,
	    a3.ccm[0][0], a3.ccm[1][1], a3.ccm[2][2],
	    nisp_ok ? "live" : "off", used_live_cc141 ? 1u : 0u, live_ltm_writes, live_nr_writes,
	    nisp.ok_mask, nisp.proc_us);
	return true;
}

bool
isp_spectra_render_still_nv12(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *raw, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, double *spectra_ms_out)
{
	return isp_spectra_render_still_nv12_ex(isp, f, raw, false, y, y_stride, uv, uv_stride,
	    width, height, video_range, spectra_ms_out);
}

bool
isp_spectra_render_still_hdr_nv12(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *raw_long, const uint8_t *raw_short, float exp_ratio,
    uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, double *spectra_ms_out)
{
	if (isp == NULL || f == NULL || raw_long == NULL || raw_short == NULL ||
	    y == NULL || uv == NULL || f->stride == 0u || f->height == 0u) {
		return false;
	}
	size_t raw_bytes = (size_t)f->stride * (size_t)f->height;
	if (raw_bytes == 0u || raw_bytes > (32u * 1024u * 1024u)) {
		return false;
	}
	uint8_t *fused = (uint8_t *)malloc(raw_bytes);
	if (fused == NULL) {
		return false;
	}
	struct spg4_hdr_fuse_stats hst;
	bool fused_ok = spg4_bayer_dual_exp_fuse_raw10(raw_long, raw_short, fused,
	    f->width, f->height, f->stride, f->black ? f->black : 64u, exp_ratio, &hst);
	if (!fused_ok) {
		free(fused);
		return false;
	}
	bool ok = isp_spectra_render_still_nv12(isp, f, fused, y, y_stride, uv, uv_stride,
	    width, height, video_range, spectra_ms_out);
	free(fused);
	if (ok) {
		redwood_camera_say("spectra-hdr: dual-exp Bayer fusion OK (ratio=%.2fx short_q=%llu blend_q=%llu ghost_q=%llu peak=%.0f)",
		    hst.used_ratio, (unsigned long long)hst.pure_short_quads,
		    (unsigned long long)hst.blended_quads, (unsigned long long)hst.ghost_rejected_quads,
		    hst.max_hdr_linear);
	}
	return ok;
}

static void
sp_udc_stock_bridge_log_cb(void *ctx, const char *msg)
{
	(void)ctx;
	if (msg != NULL && msg[0] != '\0') {
		redwood_camera_say("%s", msg);
	}
}

static int32_t
sp_udc_stock_rpc_bridge_cb(void *ctx,
    uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset, bool use_custom,
    float sat_max, float roi_reserve, float manual_add,
    const int32_t roi4[4], uint32_t *out_backend_flags)
{
	if (out_backend_flags != NULL) {
		*out_backend_flags = 0u;
	}
	if (y == NULL || uv == NULL ||
	    y_stride > (size_t)UINT32_MAX || uv_stride > (size_t)UINT32_MAX) {
		return ISP_UDC_STOCK_ERR_INVALID;
	}
	const bool repacked = (y_stride != (size_t)width || uv_stride != (size_t)width ||
	    uv != y + (size_t)width * (size_t)height);

	/* Release stale 20 MiB Rear M4 SHM from cameracaptured on Rear -> Front UDC switch
	 * (acquire & release g_swreg_lock strictly BEFORE g_udc_bridge_lock: 0 lock nesting). */
	pthread_mutex_lock(&g_swreg_lock);
	if (g_swreg_cli_inited && (g_swreg_cli.m4_shm != NULL || g_m4_still_active)) {
		cam3ad_client_release_m4_shm(&g_swreg_cli);
		g_m4_still_active = false;
	}
	pthread_mutex_unlock(&g_swreg_lock);

	cam3ad_udc_dehaze_resp_t resp;
	memset(&resp, 0, sizeof(resp));

	pthread_mutex_lock(&g_udc_bridge_lock);
	struct cam3ad_client *cli = (struct cam3ad_client *)ctx;
	if (cli == NULL) {
		if (!g_udc_bridge_cli_inited) {
			cam3ad_client_init(&g_udc_bridge_cli);
			g_udc_bridge_cli_inited = true;
		}
		cli = &g_udc_bridge_cli;
	}
	uint64_t seq = ++g_udc_bridge_seq;
	bool ok = cam3ad_client_udc_dehaze_nv12_roi(cli, seq,
	    y, (uint32_t)y_stride, uv, (uint32_t)uv_stride,
	    width, height, preset, use_custom,
	    sat_max, roi_reserve, manual_add, roi4, &resp);
	pthread_mutex_unlock(&g_udc_bridge_lock);

	int32_t eff_status = ok ? resp.status
	    : ((resp.status < 0) ? resp.status : ISP_UDC_STOCK_ERR_RUNTIME);
	uint32_t eff_stock = ok ? resp.used_stock_so : 0u;
	if (!ok && resp.status == 0 && resp.used_stock_so != 1u) {
		/* Preserve explicit Stock-First silent-downgrade rejection -> ERR_ABI_FLAG (-7) */
		eff_status = 0;
		eff_stock = resp.used_stock_so;
	}
	int32_t rc = isp_udc_stock_bridge_map_cam3ad_reply(
	    eff_status, eff_stock, repacked, out_backend_flags);
	if (rc != ISP_UDC_STOCK_OK) {
		redwood_camera_say(
		    "udc-stock-rpc: WARN Stock libdehaze_nvx.so RPC failed "
		    "(rc=%d rpc_status=%d used_stock_so=%u %ux%u preset=%u rss=%uKB)",
		    rc, resp.status, resp.used_stock_so, width, height, preset, resp.rss_kb);
	}
	return rc;
}

bool
isp_spectra_bind_udc_stock_rpc(void)
{
	return isp_udc_stock_bridge_bind_rpc(
	    sp_udc_stock_rpc_bridge_cb, NULL, sp_udc_stock_bridge_log_cb, NULL);
}

__attribute__((constructor))
static void
sp_udc_stock_bridge_auto_bind_ctor(void)
{
	(void)isp_spectra_bind_udc_stock_rpc();
}

void
isp_spectra_shutdown(void)
{
	/* Synchronously tear down cam3ad's warm M4 dual-ICP session BEFORE titan_top_gdsc collapses! */
	sp_shutdown_m4_still_if_active();

	pthread_mutex_lock(&g_sp.lock);
	if (g_sp.hw_mode != SP_MODE_NONE || g_sp.fd >= 0) {
		redwood_camera_say("spectra: shutting down Titan 980 session (mode=%d) after %llu shots",
		    (int)g_sp.hw_mode, (unsigned long long)g_sp.frames_done);
		sp_teardown_hw_locked();
	}
	pthread_mutex_unlock(&g_sp.lock);

	pthread_mutex_lock(&g_swreg_lock);
	g_m4_consec_fails = 0u;
	g_m4_last_sensor_id = 0u;
	g_m4_breaker_tripped = false;
	g_m4_uw_tuning_missing = false;
	g_m3_mf_consec_fails = 0u;
	g_m3_mf_last_sensor_id = 0u;
	g_m3_mf_breaker_tripped = false;
	if (g_swreg_cli_inited) {
		cam3ad_client_close(&g_swreg_cli);
		g_swreg_cli_inited = false;
	}
	pthread_mutex_unlock(&g_swreg_lock);

	pthread_mutex_lock(&g_udc_bridge_lock);
	if (g_udc_bridge_cli_inited) {
		cam3ad_client_close(&g_udc_bridge_cli);
		g_udc_bridge_cli_inited = false;
	}
	pthread_mutex_unlock(&g_udc_bridge_lock);
}

#endif /* !CAMERA_ISP_SPECTRA_HOST_TEST */
