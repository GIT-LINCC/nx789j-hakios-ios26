/*
 * HFI Gen2 hardware encoder path for SM8750 Iris VPU v3.5 (included by nx789j_iris_hfi.c).
 * Buffer sizing formulas follow Linux mainline drivers/media/platform/qcom/iris/iris_vpu_buffer.c
 * (iris_vpu33_buf_size for SM8750 VPU 3.5 with 4 VPP pipes). Strictly integer arithmetic.
 */

static uint32_t
iris_enc_size_bin_bitstream(uint32_t w, uint32_t h)
{
	uint32_t aligned_h = iris_align(h, 32u);
	uint32_t aligned_w = iris_align(w, 32u);
	uint64_t frame_size = (uint64_t)w * (uint64_t)h * 3ULL;
	uint32_t mbs = (iris_align(aligned_h, 16u) * iris_align(aligned_w, 16u)) / 256u;
	const uint32_t num_mbs_720p = (1280u / 16u) * (736u / 16u);
	const uint32_t num_mbs_4k = (4096u / 16u) * (2304u / 16u);

	if (mbs < num_mbs_720p) {
		frame_size <<= 1;
	} else if (mbs <= num_mbs_4k) {
		frame_size >>= 2;
	} else {
		frame_size >>= 3;
	}
	frame_size = (frame_size * 5ULL) / 4ULL;
	return iris_align((uint32_t)frame_size, 4096u);
}

static uint32_t
iris_enc_bin_size(uint32_t w, uint32_t h, uint32_t stage, uint32_t lcu_size)
{
	uint32_t aligned_h = iris_align(h, lcu_size);
	uint32_t aligned_w = iris_align(w, lcu_size);
	uint32_t bs_size = iris_align(iris_enc_size_bin_bitstream(w, h), 256u);
	uint32_t total_bitbin, bitbin_size;

	if (stage == 2u) {
		total_bitbin = 3u;
		bitbin_size = iris_align((uint32_t)(((uint64_t)bs_size * 17ULL) / 10ULL), 256u);
	} else {
		total_bitbin = 1u;
		bitbin_size = iris_align(aligned_w * aligned_h * 3u, 256u);
	}

	uint32_t size_single_pipe = iris_align(bitbin_size / 2u, 256u); /* 4 pipes > 2 */
	uint32_t sao_bin = (64u * (((w + 32u) * (h + 32u)) >> 10)) + 384u;
	size_single_pipe = iris_align(sao_bin + iris_align(size_single_pipe, 256u), 256u);
	uint32_t all_pipes = iris_align(size_single_pipe * IRIS_VPU35_NUM_PIPES, 256u);
	return all_pipes * total_bitbin + 512u;
}

static uint32_t
iris_enc_comv_size(uint32_t w, uint32_t h, uint32_t lcu_size, uint32_t num_recon, bool is_hevc)
{
	uint32_t h_lcu = (h + lcu_size - 1u) / lcu_size;
	uint32_t w_lcu = (w + lcu_size - 1u) / lcu_size;
	uint32_t n_lcu = w_lcu * h_lcu;
	uint32_t mb_h = (h + 15u) >> 4;
	uint32_t mb_w = (w + 15u) >> 4;

	uint32_t mv = is_hevc ? (16u * ((n_lcu << 2) + 32u)) : (48u * (n_lcu + 32u));
	mv = iris_align(mv, 256u) * num_recon;
	uint32_t rc = iris_align((((mb_w + 7u) >> 3) * 32u * mb_h), 256u) * HFI_MAX_COL_FRAME;
	return mv + rc;
}

static uint32_t
iris_enc_non_comv_size(uint32_t w, uint32_t h, uint32_t lcu_size, bool is_hevc)
{
	uint32_t h_lcu = (h + lcu_size - 1u) / lcu_size;
	uint32_t w_lcu = (w + lcu_size - 1u) / lcu_size;
	uint32_t n_lcu = w_lcu * h_lcu;
	uint32_t h_coded = h_lcu * lcu_size;
	uint32_t w_coded = w_lcu * lcu_size;
	uint32_t num_lcumb = (h_coded / lcu_size) * ((w_coded + lcu_size * 8u) / lcu_size);

	uint32_t frame_rc = is_hevc ?
	    (256u + 16u * (14u + (((h_coded >> 5) + 7u) >> 3))) :
	    (256u + 16u * (14u + (((h_coded >> 4) + 7u) >> 3)));
	frame_rc *= 11u;
	frame_rc = iris_align(frame_rc, 256u) * IRIS_VPU35_NUM_PIPES;
	frame_rc = iris_align(frame_rc, 512u) * HFI_MAX_COL_FRAME;

	uint32_t slice_info = iris_align(256u + (n_lcu << 4), 256u);
	uint32_t slice_cmd = iris_align(20480u, 256u);
	uint32_t sps_pps_hdr = 2048u + 4096u;
	uint32_t bitcnt = iris_align(256u + 4u * n_lcu, 256u);
	uint32_t bitmap = iris_align(256u + (n_lcu >> 3), 256u);
	uint32_t bse_slice = ((((8192u << 2) + 7u) & ~7u) * 3u);
	uint32_t lambda_lut = 256u * 11u;
	uint32_t override_sz = iris_align(16u * ((num_lcumb + 7u) >> 3), 256u) * 2u;
	uint32_t ir_sz = iris_align((((n_lcu << 1) + 7u) & ~7u) * 3u, 256u);

	return slice_info + slice_cmd + sps_pps_hdr + frame_rc + bitcnt + bitmap +
	    bse_slice + lambda_lut + override_sz + ir_sz + (is_hevc ? 256u : 0u);
}

static uint32_t
iris_enc_line_vpu33_size(uint32_t w, uint32_t h, uint32_t lcu_size, bool is_hevc, bool ten_bit)
{
	uint32_t w_lcu = (w + lcu_size - 1u) / lcu_size;
	uint32_t h_lcu = (h + lcu_size - 1u) / lcu_size;
	uint32_t w_coded = w_lcu * lcu_size;
	uint32_t h_coded = h_lcu * lcu_size;
	const uint32_t pipes = IRIS_VPU35_NUM_PIPES;
	const uint32_t pipe_align = 256u << (pipes - 1u);
	uint32_t bit_depth = ten_bit ? 10u : 8u;

	uint32_t lb_data = iris_align(bit_depth * w_coded + 1024u, 256u) +
	    iris_align((bit_depth * w_coded + 1024u) >> 1, 256u) * 2u;
	uint32_t left_ctrl = is_hevc ? ((h_coded + 32u) / 32u * 4u * 16u) :
	    ((h_coded + 15u) / 16u * 5u * 16u);
	left_ctrl = iris_align(iris_align(left_ctrl + 512u, 512u) * pipes, 256u);
	uint32_t left_recon_pix = (((ten_bit ? 4u : 2u) * h_coded + 256u) + pipe_align - 1u) & ~(pipe_align - 1u);
	uint32_t top_ctrl_fe = is_hevc ? iris_align(64u * (w_coded >> 5), 256u) :
	    iris_align(256u + 16u * (w_coded >> 4), 256u);
	uint32_t left_ctrl_fe = ((256u + 64u * (h_coded >> 4) + pipe_align - 1u) & ~(pipe_align - 1u)) * pipes;
	uint32_t left_meta_y = iris_align(256u + 64u * (h_coded / (ten_bit ? 32u : 64u)), 256u) * pipes;
	uint32_t left_meta_uv = iris_align(256u + 64u * (h_coded / (ten_bit ? 16u : 32u)), 256u) * pipes;
	uint32_t lb_recon_pix = iris_align((ten_bit ? 3u : 2u) * w_coded, 256u);
	uint32_t lb_ctrl = iris_align(w_coded, 256u);
	uint32_t lb_sde = iris_align(256u + 16u * (w_coded >> 4), 256u);
	uint32_t top_sao = iris_align(16u * (w_coded >> 5), 256u);

	uint32_t base = lb_ctrl + lb_ctrl + lb_data + left_ctrl + left_recon_pix +
	    top_ctrl_fe + left_meta_y + left_meta_uv + lb_recon_pix + left_ctrl_fe +
	    lb_sde + top_sao;

	/* size_vpss_line_buf_vpu33 */
	uint32_t max_wh = w_coded > h_coded ? w_coded : h_coded;
	uint32_t v4_top = ((((max_wh * 2u) + 3u) >> 2) << 4) + 256u;
	uint32_t v4_left = (((8192u + 3u) >> 2) << 5) + 64u;
	uint32_t vd2_top = (((max_wh + 3u) >> 2) << 4) + 256u;
	uint32_t vd2_left = ((((max_wh * 2u) + 3u) >> 2) << 5) + 64u;
	uint32_t v_top = (w_coded + 1u) << 3;
	uint32_t v_left = (h_coded << 3) * pipes;
	uint32_t vpss33 = iris_align((v4_left + vd2_left) * 2u * pipes +
	    (v4_top + vd2_top) * 2u + v_top + v_left, 256u);
	return base + vpss33;
}

static uint32_t
iris_enc_scratch2_size(uint32_t w, uint32_t h, uint32_t num_ref, bool ten_bit)
{
	if (!ten_bit) {
		uint32_t aligned_h = iris_align(h, 32u);
		uint32_t chroma_h = iris_align(h >> 1, 32u);
		uint32_t aligned_w = iris_align(w, 128u);
		uint32_t meta_stride = iris_align((w + 31u) / 32u, 64u);
		uint32_t meta_bh = iris_align((h + 7u) / 8u, 16u);
		uint32_t meta_y = iris_align(meta_stride * meta_bh, 4096u);
		uint32_t one = (aligned_h + chroma_h) * aligned_w + meta_y + meta_y;
		return one * (num_ref + 3u) + 4096u;
	}
	/* Upstream Linux qcom/iris hfi_buffer_scratch2_enc(..., ten_bit=true): TP10_UBWC DPB */
	uint32_t ref_buf_h = iris_align(h, 32u);
	uint32_t ref_luma_w = ((w + 191u) / 192u) * 192u;
	uint32_t ref_stride = iris_align(4u * (ref_luma_w / 3u), 128u);
	uint32_t luma_size = iris_align(ref_buf_h * ref_stride, 4096u);
	uint32_t ref_chrm_h = iris_align((h + 1u) >> 1, 32u);
	uint32_t chroma_size = iris_align(ref_stride * ref_chrm_h, 4096u);
	uint32_t meta_stride = iris_align((w + 47u) / 48u, 64u);
	uint32_t meta_bh = iris_align((h + 3u) / 4u, 16u);
	uint32_t meta_y = iris_align(meta_stride * meta_bh, 4096u);
	uint32_t one = luma_size + chroma_size + meta_y + meta_y;
	return one * (num_ref + 3u) + 4096u;
}

/* Exposed for host unit test verification. */
void iris_enc_internal_sizes_ex(uint32_t codec_type, uint32_t w, uint32_t h, uint32_t stage, bool is_10bit, uint32_t sizes[6]);
void iris_enc_internal_sizes(uint32_t codec_type, uint32_t w, uint32_t h, uint32_t stage, uint32_t sizes[6]);

void
iris_enc_internal_sizes_ex(uint32_t codec_type, uint32_t w, uint32_t h, uint32_t stage, bool is_10bit, uint32_t sizes[6])
{
	bool is_hevc = (codec_type == IRIS_CODEC_HEVC);
	bool ten_bit = is_hevc && is_10bit;
	uint32_t lcu = is_hevc ? 32u : 16u;
	uint32_t num_ref = 1u; /* B_FRAME = 0, LTR = 0 */

	sizes[0] = iris_align(iris_enc_bin_size(w, h, stage, lcu), 65536u);
	sizes[1] = iris_align(iris_enc_comv_size(w, h, lcu, num_ref + 1u, is_hevc), 65536u);
	sizes[2] = iris_align(iris_enc_non_comv_size(w, h, lcu, is_hevc), 65536u);
	sizes[3] = iris_align(iris_enc_line_vpu33_size(w, h, lcu, is_hevc, ten_bit), 65536u);
	sizes[4] = iris_align(HFI_BUFFER_ARP_ENC, 65536u);
	sizes[5] = iris_align(iris_enc_scratch2_size(w, h, num_ref, ten_bit), 65536u);
}

void
iris_enc_internal_sizes(uint32_t codec_type, uint32_t w, uint32_t h, uint32_t stage, uint32_t sizes[6])
{
	iris_enc_internal_sizes_ex(codec_type, w, h, stage, false, sizes);
}

/*
 * Pack HFI_PROP_SIGNAL_COLOR_INFO (0x03000155) matching upstream Linux iris_hfi_gen2_get_color_info():
 *   bits  0.. 7: matrix_coeff
 *   bits  8..15: transfer_char
 *   bits 16..23: primaries
 *   bit  24    : colour_description_present_flag (1)
 *   bit  25    : full_range (0=video, 1=full)
 *   bits 26..28: video_format (5 = unspecified)
 *   bit  29    : video_signal_type_present_flag (1)
 */
static uint32_t
iris_enc_pack_signal_color_info(uint32_t color_flags)
{
	uint32_t full = (color_flags & IRIS_COLOR_RANGE_FULL) ? 1u : 0u;
	uint32_t cs = (color_flags & IRIS_COLOR_SPACE_MASK) >> IRIS_COLOR_SPACE_SHIFT;
	uint32_t primaries = HFI_PRIMARIES_BT709;
	uint32_t transfer = HFI_TRANSFER_BT709;
	uint32_t matrix = HFI_MATRIX_COEFF_BT709;

	if (cs == IRIS_COLOR_SPACE_BT2020_HLG) {
		primaries = HFI_PRIMARIES_BT2020;
		transfer = HFI_TRANSFER_BT2100_2_HLG;
		matrix = HFI_MATRIX_COEFF_BT2020_NCL;
	} else if (cs == IRIS_COLOR_SPACE_BT2020_PQ) {
		primaries = HFI_PRIMARIES_BT2020;
		transfer = HFI_TRANSFER_SMPTE_ST2084_PQ;
		matrix = HFI_MATRIX_COEFF_BT2020_NCL;
	} else if (cs == IRIS_COLOR_SPACE_P3_D65) {
		primaries = HFI_PRIMARIES_SMPTE_EG431_1;
		transfer = HFI_TRANSFER_BT709;
		matrix = HFI_MATRIX_COEFF_BT709;
	} else if (cs == IRIS_COLOR_SPACE_BT601) {
		primaries = HFI_PRIMARIES_BT601_525;
		transfer = HFI_TRANSFER_BT709;
		matrix = HFI_MATRIX_COEFF_BT601;
	}
	if ((color_flags & IRIS_COLOR_FLAG_EXACT_CICP) != 0u) {
		uint32_t p = (color_flags & IRIS_COLOR_PRIMARIES_MASK) >> IRIS_COLOR_PRIMARIES_SHIFT;
		uint32_t t = (color_flags & IRIS_COLOR_TRANSFER_MASK) >> IRIS_COLOR_TRANSFER_SHIFT;
		uint32_t m = (color_flags & IRIS_COLOR_MATRIX_MASK) >> IRIS_COLOR_MATRIX_SHIFT;
		if (iris_h273_primaries_valid(p)) {
			primaries = p;
		}
		if (iris_h273_transfer_valid(t)) {
			transfer = t;
		}
		if (iris_h273_matrix_valid(m)) {
			matrix = m;
		}
	}
	return (matrix & 0xffu) |
	    ((transfer & 0xffu) << 8) |
	    ((primaries & 0xffu) << 16) |
	    (1u << 24) |
	    (full << 25) |
	    (5u << 26) |
	    (1u << 29);
}

/* Compute linear NV12 (8-bit) or P010 (10-bit) raw DMA geometry & HFI pixel stride. */
static void
iris_enc_raw_geometry(uint32_t w, uint32_t h, bool is_10bit, uint32_t page_align,
    uint32_t *y_stride_out, uint32_t *y_scan_out, uint32_t *uv_stride_out,
    uint32_t *uv_scan_out, uint32_t *hfi_stride_out, uint32_t *frame_sz_out)
{
	uint32_t ys = is_10bit ? iris_align(w * 2u, 256u) : iris_align(w, 128u);
	uint32_t ysc = iris_align(h, 32u);
	uint32_t uvs = ys;
	uint32_t uvsc = ysc / 2u;
	uint32_t hfi_s = is_10bit ? (ys / 2u) : ys;
	uint32_t pa = page_align >= 4096u ? page_align : 4096u;
	uint32_t fsz = iris_align(ys * ysc + uvs * uvsc, pa);

	if (y_stride_out != NULL) *y_stride_out = ys;
	if (y_scan_out != NULL) *y_scan_out = ysc;
	if (uv_stride_out != NULL) *uv_stride_out = uvs;
	if (uv_scan_out != NULL) *uv_scan_out = uvsc;
	if (hfi_stride_out != NULL) *hfi_stride_out = hfi_s;
	if (frame_sz_out != NULL) *frame_sz_out = fsz;
}

static uint32_t
iris_enc_auto_level(uint32_t codec_type, uint32_t w, uint32_t h, uint32_t fps)
{
	uint64_t pixels = (uint64_t)w * (uint64_t)h;
	uint64_t px_rate = pixels * (uint64_t)(fps > 0u ? fps : 30u);

	if (codec_type == IRIS_CODEC_HEVC) {
		/* V4L2/HFI HEVC level enum: 6=4.1, 7=5.0, 8=5.1, 9=5.2 */
		if (pixels <= 1920ULL * 1088ULL && fps <= 30u) {
			return 6u; /* 4.1 */
		}
		if (pixels <= 4096ULL * 2176ULL && fps <= 60u) {
			return 8u; /* 5.1 (1080p60 / 4K30 / 4K60) */
		}
		return 9u; /* 5.2 (4K120 / 1080p120 / 1080p240) */
	}
	/* V4L2/HFI H.264 level enum: 12=4.1, 13=4.2, 14=5.0, 15=5.1, 16=5.2.
	 * H.264 Level 5.1 caps macroblock rate at 983,040 MB/s (~251.6M px/s);
	 * 4K60 (497.7M px/s) and 1080p120/240 (248.8M..497.7M px/s) require Level 5.2 (16u). */
	if (pixels <= 1920ULL * 1088ULL && fps <= 30u) {
		return 12u; /* 4.1 */
	}
	if (pixels <= 1920ULL * 1088ULL && fps <= 60u) {
		return 13u; /* 4.2 */
	}
	if (px_rate > 251658240ULL || (pixels >= 1280ULL * 720ULL && fps > 60u)) {
		return 16u; /* 5.2 (4K60 / 1080p120 / 1080p240 / 720p240) */
	}
	return 15u; /* 5.1 (4K30) */
}

static bool
iris_annexb_is_keyframe(uint32_t codec_type, const uint8_t *data, uint32_t len)
{
	for (uint32_t i = 0; i + 4u < len; i++) {
		uint32_t sc = 0;
		if (data[i] == 0 && data[i + 1u] == 0) {
			if (data[i + 2u] == 1u) {
				sc = 3u;
			} else if (data[i + 2u] == 0 && data[i + 3u] == 1u) {
				sc = 4u;
			}
		}
		if (sc == 0 || i + sc >= len) {
			continue;
		}
		uint8_t hdr = data[i + sc];
		if (codec_type == IRIS_CODEC_HEVC) {
			uint8_t nal = (hdr >> 1) & 0x3fu;
			if (nal == 19u || nal == 20u || nal == 21u) {
				return true;
			}
		} else {
			uint8_t nal = hdr & 0x1fu;
			if (nal == 5u) {
				return true;
			}
		}
		i += sc;
	}
	return false;
}

#if !defined(NX789J_IRIS_HOST_TEST) || defined(NX789J_IRIS_HOST_TEST_ENC)

static int
iris_enc_alloc_buffers(struct iris_session *s)
{
	iris_enc_raw_geometry(s->width, s->height, s->is_10bit, (uint32_t)PAGE_SIZE,
	    &s->y_stride, &s->y_scanlines, &s->uv_stride, &s->uv_scanlines, NULL, &s->raw_frame_size);

	uint32_t sizes[6];
	iris_enc_internal_sizes_ex(s->codec_type, s->width, s->height, s->enc_stage, s->is_10bit, sizes);
	uint64_t slab_bytes = 0;
	for (uint32_t i = 0; i < 5u; i++) {
		slab_bytes += sizes[i];
	}
	uint64_t total_intern = slab_bytes + sizes[5];
	uint32_t bs_buf_sz = iris_bitstream_buf_size(s->width, s->height, s->is_10bit);
	if (slab_bytes == 0 || total_intern > IRIS_IOVA_SESSION_STRIDE ||
	    (uint64_t)s->raw_frame_size * IRIS_RAW_POOL_COUNT > IRIS_IOVA_RAW_SESSION_STRIDE ||
	    (uint64_t)bs_buf_sz * IRIS_ENC_BS_POOL_COUNT > IRIS_IOVA_BITSTREAM_STRIDE) {
		iris_say("enc buffer bounds exceeded slot=%u intern=%llu raw=%u\n",
		    s->session_id, (unsigned long long)total_intern, s->raw_frame_size);
		return EOPNOTSUPP;
	}

	struct iris_dma_buf *slices[5] = {
		&s->intern_bin, &s->intern_comv, &s->intern_non_comv,
		&s->intern_line, &s->intern_persist
	};
	uint32_t slot = s->session_id - 1u;
	uint32_t cur = IRIS_IOVA_INTERNAL_BASE + slot * IRIS_IOVA_SESSION_STRIDE;

	iris_dma_batch_begin();
	if (!iris_dma_alloc_map(&s->intern_slab, cur, (uint32_t)slab_bytes, false)) {
		(void)iris_dma_batch_end();
		return ENOMEM;
	}
	for (uint32_t i = 0; i < 5u; i++) {
		slices[i]->kva = 0;
		slices[i]->iova = cur;
		slices[i]->size = sizes[i];
		slices[i]->cached = false;
		cur += sizes[i];
	}
	if (!iris_dma_alloc_map(&s->intern_dpb, cur, sizes[5], false)) {
		(void)iris_dma_batch_end();
		return ENOMEM;
	}

	cur = IRIS_IOVA_BITSTREAM_BASE + slot * IRIS_IOVA_BITSTREAM_STRIDE;
	for (uint32_t i = 0; i < IRIS_ENC_BS_POOL_COUNT; i++) {
		if (!iris_dma_alloc_map(&s->enc_bs[i], cur, bs_buf_sz, true)) {
			(void)iris_dma_batch_end();
			return ENOMEM;
		}
		cur += s->enc_bs[i].size;
		s->enc_bs_state[i] = IRIS_BUF_HOST;
		s->bs_count = i + 1u;
	}

	cur = IRIS_IOVA_RAW_BASE + slot * IRIS_IOVA_RAW_SESSION_STRIDE;
	for (uint32_t i = 0; i < IRIS_RAW_POOL_COUNT; i++) {
		if (!iris_dma_alloc_map(&s->raw[i], cur, s->raw_frame_size, true)) {
			(void)iris_dma_batch_end();
			return ENOMEM;
		}
		cur += s->raw[i].size;
		s->raw_state[i] = IRIS_BUF_HOST;
		s->raw_count = i + 1u;
	}
	if (!iris_dma_batch_end()) {
		return EIO;
	}
	return 0;
}

static int
iris_hfi_enc_session_open(struct iris_session *s)
{
	bool is_hevc = (s->codec_type == IRIS_CODEC_HEVC);
	uint32_t hfi_codec = is_hevc ? HFI_CODEC_ENCODE_HEVC : HFI_CODEC_ENCODE_AVC;
	uint32_t codec_align = is_hevc ? 32u : 16u;
	uint32_t coded_w = iris_align(s->width, codec_align);
	uint32_t coded_h = iris_align(s->height, codec_align);

	if (g_iris.next_wire_session_id == UINT32_MAX) {
		return EBUSY;
	}
	s->wire_session_id = ++g_iris.next_wire_session_id;

	int err = iris_enc_alloc_buffers(s);
	if (err != 0) {
		return err;
	}

	struct iris_pkt_buf b;
	uint32_t cmd_flags = HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESPONSE_REQUIRED;

	/* 1. HFI_CMD_OPEN */
	pkt_begin(&b, 0u);
	if (!pkt_add_u32(&b, HFI_CMD_OPEN, cmd_flags, HFI_PAYLOAD_U32, HFI_PORT_NONE, s->wire_session_id) ||
	    !iris_cmdq_write(&b)) {
		return EIO;
	}
	s->opened = true;

	/* 2. Codec + input port (HFI_PORT_RAW) config params (8-bit NV12 or 10-bit P010) */
	uint32_t in_crop[2] = { 0u, 0u };
	uint32_t hfi_y_stride = s->is_10bit ? (s->y_stride / 2u) : s->y_stride;
	uint32_t hfi_uv_stride = s->is_10bit ? (s->uv_stride / 2u) : s->uv_stride;
	uint32_t stride_scan[2] = {
		(hfi_y_stride << 16) | s->y_scanlines,
		(hfi_uv_stride << 16) | s->uv_scanlines
	};
	uint32_t color_fmt = s->is_10bit ? HFI_COLOR_FMT_P010 : HFI_COLOR_FMT_NV12;
	uint32_t color_info = iris_enc_pack_signal_color_info(s->enc_color_flags);

	pkt_begin(&b, s->wire_session_id);
	if (!pkt_add_u32(&b, HFI_PROP_CODEC, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32_ENUM, HFI_PORT_NONE, hfi_codec) ||
	    !pkt_add_u32(&b, HFI_PROP_COLOR_FORMAT, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32_ENUM, HFI_PORT_RAW, color_fmt) ||
	    !pkt_add_u32(&b, HFI_PROP_RAW_RESOLUTION, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_32_PACKED, HFI_PORT_RAW, (s->width << 16) | s->height) ||
	    !pkt_add(&b, HFI_PROP_CROP_OFFSETS, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_64_PACKED, HFI_PORT_RAW, in_crop, sizeof(in_crop)) ||
	    !pkt_add(&b, HFI_PROP_LINEAR_STRIDE_SCANLINE, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_64_PACKED, HFI_PORT_RAW, stride_scan, sizeof(stride_scan)) ||
	    !pkt_add_u32(&b, HFI_PROP_SIGNAL_COLOR_INFO, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_32_PACKED, HFI_PORT_RAW, color_info) ||
	    !iris_cmdq_write(&b)) {
		return EIO;
	}

	/* 3. Output port (HFI_PORT_BITSTREAM) config params + encoder properties */
	uint32_t out_crop[2] = { 0u, ((coded_w - s->width) << 16) | (coded_h - s->height) };
	uint32_t profile = s->enc_profile ? s->enc_profile : (is_hevc ? (s->is_10bit ? IRIS_HEVC_PROFILE_MAIN10 : IRIS_HEVC_PROFILE_MAIN) : IRIS_H264_PROFILE_HIGH);
	uint32_t level = s->enc_level ? s->enc_level : iris_enc_auto_level(s->codec_type, s->width, s->height, s->enc_fps);
	uint32_t tier = (is_hevc && (s->enc_bitrate > 40000000u || level >= 8u)) ? HFI_TIER_HIGH : HFI_TIER_MAIN;
	uint32_t bit_depth = s->is_10bit ? HFI_BIT_DEPTH_10 : HFI_BIT_DEPTH_8;
	uint32_t rc_hfi = s->enc_rc_mode == IRIS_RC_MODE_CBR ? HFI_RC_CBR_CFR : HFI_RC_VBR_CFR;

	pkt_begin(&b, s->wire_session_id);
	if (!pkt_add_u32(&b, HFI_PROP_BITSTREAM_RESOLUTION, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_32_PACKED, HFI_PORT_BITSTREAM, (coded_w << 16) | coded_h) ||
	    !pkt_add(&b, HFI_PROP_CROP_OFFSETS, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_64_PACKED, HFI_PORT_BITSTREAM, out_crop, sizeof(out_crop)) ||
	    !pkt_add_u32(&b, HFI_PROP_FRAME_RATE, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_Q16, HFI_PORT_BITSTREAM, s->enc_fps << 16) ||
	    !pkt_add_u32(&b, HFI_PROP_PROFILE, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32_ENUM, HFI_PORT_BITSTREAM, profile) ||
	    !pkt_add_u32(&b, HFI_PROP_LEVEL, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32_ENUM, HFI_PORT_BITSTREAM, level) ||
	    (is_hevc &&
	     !pkt_add_u32(&b, HFI_PROP_TIER, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32_ENUM, HFI_PORT_BITSTREAM, tier)) ||
	    !pkt_add_u32(&b, HFI_PROP_LUMA_CHROMA_BIT_DEPTH, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, bit_depth) ||
	    !pkt_add_u32(&b, HFI_PROP_STAGE, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_NONE, s->enc_stage) ||
	    !pkt_add_u32(&b, HFI_PROP_SEQ_HEADER_MODE, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32_ENUM, HFI_PORT_BITSTREAM, HFI_SEQ_HEADER_PREFIX_WITH_SYNC_FRAME) ||
	    !pkt_add_u32(&b, HFI_PROP_RATE_CONTROL, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32_ENUM, HFI_PORT_BITSTREAM, rc_hfi) ||
	    !pkt_add_u32(&b, HFI_PROP_TIME_DELTA_BASED_RATE_CONTROL, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, 0u) ||
	    !iris_cmdq_write(&b)) {
		return EIO;
	}

	pkt_begin(&b, s->wire_session_id);
	if (!pkt_add_u32(&b, HFI_PROP_TOTAL_BITRATE, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_RAW, s->enc_bitrate) ||
	    (rc_hfi == HFI_RC_CBR_CFR &&
	     !pkt_add_u32(&b, HFI_PROP_TOTAL_PEAK_BITRATE, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_RAW, s->enc_bitrate)) ||
	    !pkt_add_u32(&b, HFI_PROP_MAX_GOP_FRAMES, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_RAW, s->enc_gop) ||
	    !pkt_add_u32(&b, HFI_PROP_MAX_B_FRAMES, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, 0u) ||
	    (!is_hevc &&
	     !pkt_add_u32(&b, HFI_PROP_CABAC_SESSION, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, 1u)) ||
	    !pkt_add_u32(&b, HFI_PROP_BUFFER_HOST_MAX_COUNT, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_RAW, 64u) ||
	    !pkt_add_u32(&b, HFI_PROP_BUFFER_HOST_MAX_COUNT, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, 64u) ||
	    !pkt_add_u32(&b, HFI_PROP_COMV_BUFFER_COUNT, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, 4u) ||
	    !iris_cmdq_write(&b)) {
		return EIO;
	}

	/* 4. Queue encoder internal buffers: ARP on NONE; BIN/COMV/NON_COMV/LINE/DPB(SCRATCH_2) on BITSTREAM */
	const struct iris_dma_buf *ibufs[6] = {
		&s->intern_persist, &s->intern_bin, &s->intern_comv,
		&s->intern_non_comv, &s->intern_line, &s->intern_dpb
	};
	const uint32_t itypes[6] = {
		HFI_BUFFER_ARP, HFI_BUFFER_BIN, HFI_BUFFER_COMV,
		HFI_BUFFER_NON_COMV, HFI_BUFFER_LINE, HFI_BUFFER_DPB
	};
	for (uint32_t i = 0; i < 6u; i++) {
		uint32_t port = (itypes[i] == HFI_BUFFER_ARP) ? HFI_PORT_NONE : HFI_PORT_BITSTREAM;
		if (!iris_queue_buffer(s->wire_session_id, port, itypes[i], 0u,
		    ibufs[i]->iova, ibufs[i]->size, 0u, 0u)) {
			return EIO;
		}
	}

	/* 5. START both input (HFI_PORT_RAW) and output (HFI_PORT_BITSTREAM) ports */
	if (!iris_send_command(s, HFI_CMD_START, HFI_PORT_RAW, cmd_flags, 0u, NULL)) {
		return EIO;
	}
	s->started_ports |= 1u << HFI_PORT_RAW;
	if (!iris_send_command(s, HFI_CMD_START, HFI_PORT_BITSTREAM, cmd_flags, 0u, NULL)) {
		return EIO;
	}
	s->started_ports |= 1u << HFI_PORT_BITSTREAM;

	/* 6. Pre-queue output bitstream buffers */
	for (uint32_t i = 0; i < s->bs_count; i++) {
		if (!iris_queue_buffer(s->wire_session_id, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM,
		    i, s->enc_bs[i].iova, s->enc_bs[i].size, 0u, 0u)) {
			return EIO;
		}
		s->enc_bs_state[i] = IRIS_BUF_QUEUED;
	}

	iris_say("enc ready slot=%u wire=%u codec=%s %ux%u@%ufps br=%u gop=%u rc=%u stg=%u 10b=%u raw_sz=%u bs_pool=%u\n",
	    s->session_id, s->wire_session_id, is_hevc ? "HEVC" : "H264",
	    s->width, s->height, s->enc_fps, s->enc_bitrate, s->enc_gop,
	    s->enc_rc_mode, s->enc_stage, s->is_10bit ? 1u : 0u, s->raw_frame_size, s->bs_count);
	return 0;
}

static bool
iris_enc_has_ready_output(const struct iris_session *s)
{
	for (uint32_t pos = s->enc_out_head; pos != s->enc_out_tail; pos++) {
		uint32_t idx = s->enc_out_fifo[pos % IRIS_ENC_BS_POOL_COUNT];
		if (idx < s->bs_count &&
		    s->enc_bs_state[idx] == IRIS_BUF_RETURNED &&
		    s->enc_bs_done[idx].data_size > 0u) {
			return true;
		}
	}
	return false;
}

static int
iris_enc_take_output(struct iris_session *s, struct iris_encode_frame *req)
{
	while (s->enc_out_head != s->enc_out_tail) {
		uint32_t i = s->enc_out_fifo[s->enc_out_head % IRIS_ENC_BS_POOL_COUNT];
		s->enc_out_head++;
		if (i >= s->bs_count ||
		    (s->enc_bs_state[i] != IRIS_BUF_RETURNED &&
		     s->enc_bs_state[i] != IRIS_BUF_RETURNED_CORRUPT)) {
			continue;
		}
		bool corrupt = (s->enc_bs_state[i] == IRIS_BUF_RETURNED_CORRUPT);
		struct hfi_buffer hb = s->enc_bs_done[i];
		uint32_t pic_type = s->enc_bs_pic_type[i];
		bool emitted = false;

		if (!corrupt && hb.data_size > 0 && req != NULL) {
			if (hb.data_size > req->out_capacity || req->out_user_addr == 0) {
				s->enc_bs_state[i] = IRIS_BUF_HOST;
				if (!s->closing && !s->drain_last) {
					(void)iris_queue_buffer(s->wire_session_id, HFI_PORT_BITSTREAM,
					    HFI_BUFFER_BITSTREAM, i, s->enc_bs[i].iova, s->enc_bs[i].size, 0u, 0u);
					s->enc_bs_state[i] = IRIS_BUF_QUEUED;
				}
				return -ENOSPC;
			}
			const uint8_t *src = (const uint8_t *)s->enc_bs[i].kva + hb.data_offset;
			iris_cache_clean_inval(src, hb.data_size);
			int err = copyout(src, (user_addr_t)req->out_user_addr, hb.data_size);
			if (err != 0) {
				s->enc_bs_state[i] = IRIS_BUF_HOST;
				if (!s->closing && !s->drain_last) {
					(void)iris_queue_buffer(s->wire_session_id, HFI_PORT_BITSTREAM,
					    HFI_BUFFER_BITSTREAM, i, s->enc_bs[i].iova, s->enc_bs[i].size, 0u, 0u);
					s->enc_bs_state[i] = IRIS_BUF_QUEUED;
				}
				return -err;
			}
			req->out_len = hb.data_size;
			req->out_tag = hb.timestamp;
			req->picture_type = pic_type;
			req->flags = IRIS_ENC_OUT_ENCODED;
			if ((pic_type & (HFI_GEN2_PICTURE_IDR | HFI_GEN2_PICTURE_I |
			    HFI_GEN2_PICTURE_CRA | HFI_GEN2_PICTURE_BLA)) != 0 ||
			    iris_annexb_is_keyframe(s->codec_type, src, hb.data_size)) {
				req->flags |= IRIS_ENC_OUT_KEYFRAME;
			}
			s->enc_emitted++;
			emitted = true;
		}

		s->enc_bs_state[i] = IRIS_BUF_HOST;
		if (!s->closing && !s->drain_last) {
			if (!iris_queue_buffer(s->wire_session_id, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM,
			    i, s->enc_bs[i].iova, s->enc_bs[i].size, 0u, 0u)) {
				return -EIO;
			}
			s->enc_bs_state[i] = IRIS_BUF_QUEUED;
		}
		if (emitted) {
			if (req != NULL && iris_enc_has_ready_output(s)) {
				req->flags |= IRIS_ENC_OUT_MORE_READY;
			}
			return 1;
		}
	}
	return 0;
}

static uint32_t
iris_enc_queued_raw_count(const struct iris_session *s)
{
	uint32_t n = 0;

	for (uint32_t i = 0; i < s->raw_count; i++) {
		if (s->raw_state[i] == IRIS_BUF_QUEUED) {
			n++;
		}
	}
	return n;
}

static int
iris_enc_finish_drain(struct iris_session *s)
{
	if (!s->draining || !s->drain_last) {
		return EBUSY;
	}
	uint32_t flags = HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESPONSE_REQUIRED;
	for (uint32_t i = 0; i < s->bs_count; i++) {
		if (s->enc_bs_state[i] != IRIS_BUF_HOST) {
			continue;
		}
		if (!iris_queue_buffer(s->wire_session_id, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM,
		    i, s->enc_bs[i].iova, s->enc_bs[i].size, 0u, 0u)) {
			return EIO;
		}
		s->enc_bs_state[i] = IRIS_BUF_QUEUED;
	}
	/* Linux iris_venc_start_cmd sends RESUME to paused ports without blocking on a reply. */
	if (s->drain_ack) {
		(void)iris_send_command(s, HFI_CMD_RESUME, HFI_PORT_RAW, flags, HFI_CMD_DRAIN, NULL);
	}
	(void)iris_send_command(s, HFI_CMD_RESUME, HFI_PORT_BITSTREAM, flags, HFI_CMD_DRAIN, NULL);
	s->draining = false;
	s->drain_ack = false;
	s->drain_last = false;
	return 0;
}

int
iris_hfi_encode_frame(struct iris_session *s, struct iris_encode_frame *req)
{
	uint32_t in_flags = req->flags;
	bool drain = (in_flags & IRIS_ENC_FLAG_DRAIN) != 0;
	bool poll = (in_flags & IRIS_ENC_FLAG_POLL) != 0;
	bool force_kf = (in_flags & IRIS_ENC_FLAG_FORCE_KEYFRAME) != 0;

	req->flags = 0;
	req->out_tag = 0;
	req->out_len = 0;
	req->picture_type = 0;
	req->encode_us = 0;

	if (s->error != 0) {
		return s->error;
	}
	if (s->closing || s->domain != IRIS_DOMAIN_ENCODER ||
	    (s->started_ports & (1u << HFI_PORT_RAW)) == 0 ||
	    (s->started_ports & (1u << HFI_PORT_BITSTREAM)) == 0) {
		return EINVAL;
	}

	uint64_t t0 = iris_now_us();

	if (drain) {
		if (!s->draining) {
			if (s->enc_submitted == 0) {
				req->flags = IRIS_ENC_OUT_EOS;
				return 0;
			}
			if (!iris_send_command(s, HFI_CMD_DRAIN, HFI_PORT_RAW,
			    HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESPONSE_REQUIRED |
			    HFI_HOST_FLAGS_NON_DISCARDABLE, 0u, &s->drain_packet_id)) {
				return EIO;
			}
			s->draining = true;
			s->drain_ack = false;
			s->drain_last = false;
		}
	} else if (!poll) {
		if (s->draining) {
			return EBUSY;
		}
		uint32_t row_bytes = s->is_10bit ? (s->width * 2u) : s->width;
		if (req->in_user_y == 0 || req->in_user_uv == 0 ||
		    !iris_stride_valid(req->in_y_stride, s->width, s->is_10bit) ||
		    !iris_stride_valid(req->in_uv_stride, s->width, s->is_10bit)) {
			return EINVAL;
		}

		/* Drain any already-completed responses before choosing a free raw slot. */
		for (uint32_t k = 0; k < 16u; k++) {
			int r = iris_receive(s, NULL);
			if (r < 0) {
				return -r;
			}
			if (r == 0) {
				break;
			}
		}

		int raw_idx = -1;
		for (uint32_t wait = 0; wait < 2000u && raw_idx < 0; wait++) {
			for (uint32_t i = 0; i < s->raw_count; i++) {
				if (s->raw_state[i] == IRIS_BUF_HOST) {
					raw_idx = (int)i;
					break;
				}
			}
			if (raw_idx >= 0) {
				break;
			}
			int r = iris_receive(s, NULL);
			if (r < 0) {
				return -r;
			}
			if (r == 0) {
				iris_sleep_us(iris_poll_sleep_us(wait, 200u));
			}
		}
		if (raw_idx < 0) {
			return EBUSY;
		}

		/* Copy userland NV12 (8-bit) or P010 (10-bit) Y & UV planes into DMA raw slot. */
		struct iris_dma_buf *rb = &s->raw[raw_idx];
		uint8_t *dst_y = (uint8_t *)rb->kva;
		uint8_t *dst_uv = dst_y + (size_t)s->y_stride * s->y_scanlines;
		uint32_t uv_rows = s->height / 2u;

		if (req->in_y_stride == s->y_stride) {
			/* Copy exact active span so trailing padding on the last row never faults on a guard page. */
			size_t y_copy_bytes = (size_t)(s->height - 1u) * s->y_stride + row_bytes;
			int err = copyin((user_addr_t)req->in_user_y, dst_y, y_copy_bytes);
			if (err != 0) {
				return err;
			}
		} else {
			for (uint32_t row = 0; row < s->height; row++) {
				int err = copyin((user_addr_t)(req->in_user_y + (uint64_t)row * req->in_y_stride),
				    dst_y + (size_t)row * s->y_stride, row_bytes);
				if (err != 0) {
					return err;
				}
			}
		}
		if (req->in_uv_stride == s->uv_stride) {
			size_t uv_copy_bytes = (size_t)(uv_rows - 1u) * s->uv_stride + row_bytes;
			int err = copyin((user_addr_t)req->in_user_uv, dst_uv, uv_copy_bytes);
			if (err != 0) {
				return err;
			}
		} else {
			for (uint32_t row = 0; row < uv_rows; row++) {
				int err = copyin((user_addr_t)(req->in_user_uv + (uint64_t)row * req->in_uv_stride),
				    dst_uv + (size_t)row * s->uv_stride, row_bytes);
				if (err != 0) {
					return err;
				}
			}
		}

		uint32_t data_bytes = s->y_stride * s->y_scanlines + s->uv_stride * s->uv_scanlines;
		iris_cache_clean_inval((const void *)rb->kva, data_bytes);

		if (force_kf) {
			struct iris_pkt_buf kb;
			pkt_begin(&kb, s->wire_session_id);
			if (!pkt_add_u32(&kb, HFI_PROP_REQUEST_SYNC_FRAME, HFI_HOST_FLAGS_NONE,
			    HFI_PAYLOAD_U32_ENUM, HFI_PORT_RAW, HFI_SYNC_FRAME_REQUEST_WITH_PREFIX_SEQ_HDR) ||
			    !iris_cmdq_write(&kb)) {
				return EIO;
			}
		}

		if (!iris_queue_buffer_ts(s->wire_session_id, HFI_PORT_RAW, HFI_BUFFER_RAW,
		    (uint32_t)raw_idx, rb->iova, rb->size, data_bytes, req->in_tag, 0u)) {
			return EIO;
		}
		s->raw_state[raw_idx] = IRIS_BUF_QUEUED;
		s->enc_submitted++;
	}

	/* Collect encoded bitstream output (extended budget for 4K 10-bit P010 ~25 MB frames). */
	uint32_t max_loops = poll ? 8u : iris_4k_p010_timeout_loops(4000u, s->width, s->height, s->is_10bit);
	for (uint32_t i = 0; i < max_loops; i++) {
		int received = 0;
		uint32_t prev_tail = s->enc_out_tail;
		uint32_t prev_qraw = iris_enc_queued_raw_count(s);
		bool prev_dlast = s->drain_last;
		bool prev_dack = s->drain_ack;
		for (uint32_t burst = 0; burst < 32u; burst++) {
			if (drain && s->drain_last && s->drain_ack &&
			    iris_enc_queued_raw_count(s) == 0 && s->enc_out_head == s->enc_out_tail) {
				received = 0;
				break;
			}
			int r = iris_receive(s, NULL);
			if (r < 0) {
				return -r;
			}
			received = r;
			if (r == 0) {
				break;
			}
		}
		bool self_progress = (s->enc_out_tail != prev_tail ||
		    iris_enc_queued_raw_count(s) != prev_qraw ||
		    s->drain_last != prev_dlast || s->drain_ack != prev_dack);
		int out = iris_enc_take_output(s, req);
		if (out < 0) {
			return -out;
		}
		if (out > 0) {
			uint64_t t1 = iris_now_us();
			uint64_t dt = (t1 >= t0) ? (t1 - t0) : 0ULL;
			req->encode_us = dt > UINT32_MAX ? UINT32_MAX : (uint32_t)dt;
			g_iris.enc_frames_total++;
			if (s->is_10bit) {
				g_iris.p010_enc_frames_total++;
			}
			g_iris.enc_us_total += dt;
			if (req->encode_us > g_iris.enc_us_max) {
				g_iris.enc_us_max = req->encode_us;
			}
			return 0;
		}
		uint64_t now = iris_now_us();
		uint64_t elapsed_us = (now >= t0) ? (now - t0) : 0ULL;
		if (drain && received == 0 && s->enc_out_head == s->enc_out_tail &&
		    s->drain_last && iris_enc_queued_raw_count(s) == 0 &&
		    (s->drain_ack || elapsed_us >= 8000ULL)) {
			int err = iris_enc_finish_drain(s);
			if (err != 0) {
				s->error = err;
				return err;
			}
			req->flags = IRIS_ENC_OUT_EOS;
			return 0;
		}
		/* In STAGE_2 pipeline mode, VPU may hold 1 frame before emitting first bitstream. */
		if (!drain && !poll && s->enc_stage == 2u &&
		    iris_enc_queued_raw_count(s) < s->raw_count &&
		    s->enc_emitted + 1u == s->enc_submitted &&
		    elapsed_us >= 12000ULL && (received == 0 || !self_progress)) {
			req->flags = IRIS_ENC_OUT_NEED_MORE;
			return 0;
		}
		if (poll && received == 0) {
			req->flags = IRIS_ENC_OUT_NEED_MORE;
			return 0;
		}
		if (received == 0) {
			iris_sleep_us(iris_poll_sleep_us(i, 100u));
		}
	}
	if (poll) {
		req->flags = IRIS_ENC_OUT_NEED_MORE;
		return 0;
	}
	g_iris.timeout_count++;
	iris_say("enc timeout sid=%u sub=%u emit=%u qraw=%u drain=%u ack=%u last=%u\n",
	    s->wire_session_id, s->enc_submitted, s->enc_emitted, iris_enc_queued_raw_count(s),
	    s->draining, s->drain_ack, s->drain_last);
	iris_drain_dbgq();
	return ETIMEDOUT;
}

int
iris_hfi_enc_set_runtime_params(struct iris_session *s, const struct iris_enc_runtime_params *req)
{
	if (s == NULL || req == NULL || s->domain != IRIS_DOMAIN_ENCODER || !s->opened) {
		return EINVAL;
	}
	if (s->error != 0) {
		return s->error;
	}
	if (s->draining) {
		return EBUSY;
	}
	uint32_t next_br = req->bitrate_bps;
	uint32_t next_gop = req->gop_frames;
	bool set_fps = (req->flags & IRIS_ENC_RT_FLAG_SET_FPS) != 0u;
	bool force_idr = (req->flags & IRIS_ENC_RT_FLAG_FORCE_IDR) != 0u;
	uint32_t next_fps = set_fps ? (req->flags & IRIS_ENC_RT_FPS_MASK) : 0u;
	if (set_fps && next_fps == 0u) {
		return EINVAL;
	}
	if (next_br == 0u && next_gop == 0u && !set_fps && !force_idr) {
		return 0;
	}
	if (next_br != 0u) {
		if (next_br < 200000u) next_br = 200000u;
		if (next_br > 120000000u) next_br = 120000000u;
	}
	if (next_gop > 600u) {
		next_gop = 600u;
	}
	if (set_fps && next_fps > 240u) {
		next_fps = 240u;
	}

	struct iris_pkt_buf b;
	pkt_begin(&b, s->wire_session_id);
	if (next_br != 0u) {
		if (!pkt_add_u32(&b, HFI_PROP_TOTAL_BITRATE, HFI_HOST_FLAGS_NONE,
		    HFI_PAYLOAD_U32, HFI_PORT_RAW, next_br)) {
			return EIO;
		}
		if (s->enc_rc_mode == IRIS_RC_MODE_CBR &&
		    !pkt_add_u32(&b, HFI_PROP_TOTAL_PEAK_BITRATE, HFI_HOST_FLAGS_NONE,
		        HFI_PAYLOAD_U32, HFI_PORT_RAW, next_br)) {
			return EIO;
		}
	}
	if (next_gop != 0u) {
		if (!pkt_add_u32(&b, HFI_PROP_MAX_GOP_FRAMES, HFI_HOST_FLAGS_NONE,
		    HFI_PAYLOAD_U32, HFI_PORT_RAW, next_gop)) {
			return EIO;
		}
	}
	if (set_fps) {
		if (!pkt_add_u32(&b, HFI_PROP_FRAME_RATE, HFI_HOST_FLAGS_NONE,
		    HFI_PAYLOAD_Q16, HFI_PORT_BITSTREAM, next_fps << 16)) {
			return EIO;
		}
	}
	if (force_idr) {
		if (!pkt_add_u32(&b, HFI_PROP_REQUEST_SYNC_FRAME, HFI_HOST_FLAGS_NONE,
		    HFI_PAYLOAD_U32_ENUM, HFI_PORT_RAW, HFI_SYNC_FRAME_REQUEST_WITH_PREFIX_SEQ_HDR)) {
			return EIO;
		}
	}
	if (!iris_cmdq_write(&b)) {
		return EIO;
	}
	if (next_br != 0u) {
		s->enc_bitrate = next_br;
	}
	if (next_gop != 0u) {
		s->enc_gop = next_gop;
	}
	if (set_fps) {
		s->enc_fps = next_fps;
	}
	return 0;
}

#endif /* !NX789J_IRIS_HOST_TEST || NX789J_IRIS_HOST_TEST_ENC */
