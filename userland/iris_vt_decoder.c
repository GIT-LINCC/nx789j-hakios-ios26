// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * iOS 26 (23G90) VideoToolbox hardware video decoder plugin for SM8750 Iris VPU v3.5
 * (/dev/redwood-iris, ABI v2).
 *
 * Registers 'avc1' (H.264/AVC) and 'hvc1'/'hev1' (H.265/HEVC 8-bit NV12 & 10-bit P010)
 * via VTRegisterVideoDecoderWithInfo when /dev/redwood-iris reports firmware present.
 * Hardware VPU bring-up remains lazy (first OPEN_SESSION) so load-time probing never
 * powers PAS 9 or pins RPMh rails. Unsupported profiles/bit-depths/dimensions return
 * kVTVideoDecoderUnsupportedDataFormatErr so VideoToolbox transparently falls back to
 * Apple's software decoders.
 *
 * Opt-out kill switches:
 *   - env REDWOOD_IRIS_DEC=0 or boot-arg iris_dec=0 / iris_hw=0 (disable HW decode)
 *   - env REDWOOD_IRIS_DEC_P010=0 or boot-arg iris_dec_p010=0 (disable 10-bit P010 HW decode)
 *
 * All CMBaseClass (v1) and VTVideoDecoderClass (v2) struct layouts and arm64e PAC
 * discriminators are verified directly against 23G90 VideoToolbox.framework.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#ifdef IRIS_VT_HOST_TEST
#include "nx789j_iris.h"
static const char *iris_dec_proc_name(void) { return "host-test"; }
#else
#include <dlfcn.h>
#include <sys/sysctl.h>
#include <CoreFoundation/CoreFoundation.h>
#include <CoreMedia/CoreMedia.h>
#include <CoreVideo/CoreVideo.h>
#include <VideoToolbox/VideoToolbox.h>
#include "../patches/xnu-12377/added/bsd/sys/nx789j_iris.h"
static const char *iris_dec_proc_name(void) {
	const char *n = getprogname();
	return (n != NULL && n[0] != '\0') ? n : "?";
}

/*
 * VideoToolbox passes a borrowed opaque session context and a pointer-width integer
 * frame token. Neither carries a CF object header; never CFRetain/CFRelease them, and
 * return each frame token verbatim to VTDecoderSessionEmitDecodedFrame.
 */
typedef struct OpaqueVTDecoderSession *VTDecoderSessionRef;
typedef void *VTDecodeFrameRef;

extern const CFStringRef kVTVideoDecoder_IsHardwareAccelerated;
extern const CFStringRef kVTVideoDecoderInfo_Rating;

extern CFTypeID VTVideoDecoderGetClassID(void);
extern OSStatus CMDerivedObjectCreate(CFAllocatorRef allocator, const void *vtable,
    CFTypeID classID, CFTypeRef *outObject);
extern void *CMBaseObjectGetDerivedStorage(CFTypeRef obj);
extern OSStatus VTRegisterVideoDecoderWithInfo(CMVideoCodecType codecType,
    CFDictionaryRef decoderInfo,
    OSStatus (*createInstance)(CMVideoCodecType codecType, CFAllocatorRef allocator, CFTypeRef *outDecoder));
extern OSStatus VTDecoderSessionSetPixelBufferAttributes(VTDecoderSessionRef session,
    CFDictionaryRef attributes);
extern OSStatus VTDecoderSessionCreatePixelBuffer(VTDecoderSessionRef session,
    VTDecodeFrameRef frameRef, CVPixelBufferRef *outPixelBuffer);
extern OSStatus VTDecoderSessionEmitDecodedFrame(VTDecoderSessionRef session,
    VTDecodeFrameRef frameRef, OSStatus status, VTDecodeInfoFlags infoFlags,
    CVImageBufferRef imageBuffer);

static int
iris_dec_sys_open(const char *path, int flags)
{
	return open(path, flags);
}

static int
iris_dec_sys_close(int fd)
{
	return close(fd);
}

static int
iris_dec_sys_ioctl(int fd, unsigned long cmd, void *arg)
{
	return ioctl(fd, cmd, arg);
}
#endif /* IRIS_VT_HOST_TEST */

#ifndef __has_feature
#define __has_feature(x) 0
#endif
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#define IRIS_DEC_PAC_DA(disc) __ptrauth(ptrauth_key_asda, 1, disc)
#define IRIS_DEC_PAC_IA(disc) __ptrauth(ptrauth_key_asia, 1, disc)
#else
#define IRIS_DEC_PAC_DA(disc)
#define IRIS_DEC_PAC_IA(disc)
#endif

#ifndef paramErr
#define paramErr                            ((OSStatus)-50)
#endif
#ifndef memFullErr
#define memFullErr                          ((OSStatus)-108)
#endif
#ifndef kVTVideoDecoderNotAvailableNowErr
#define kVTVideoDecoderNotAvailableNowErr   ((OSStatus)-12913)
#endif
#define IRIS_DEC_CM_PROP_NOT_FOUND          ((OSStatus)-12784)
#define IRIS_DEC_CM_PROP_NOT_SUPPORTED      ((OSStatus)-12787)
#define IRIS_DEC_PENDING_MAX                32u
#define IRIS_DEC_ASYNC_Q_MAX                32u
#define IRIS_DEC_DROPPED_SYNC_MAX           32u
#define IRIS_DEC_ASYNC_ENQUEUE_WAIT_MS      50u
#define IRIS_DEC_FLAG_ASYNC                 (1u << 0) /* kVTDecodeFrame_EnableAsynchronousDecompression */
#define IRIS_DEC_INFO_ASYNC                 (1u << 0) /* kVTDecodeInfo_Asynchronous */
#define IRIS_DEC_PARAM_CAP                  16384u
#define IRIS_DEC_BITSTREAM_CAP              (4u * 1024u * 1024u)
#define IRIS_DEC_MAX_PLANE_STRIDE           65536u
#define IRIS_DEC_DEVICE_PATH                "/dev/redwood-iris"
#define IRIS_DEC_CODEC_HEV1                 ((CMVideoCodecType)0x68657631u) /* 'hev1' */
#ifdef IRIS_VT_HOST_TEST
#define IRIS_DEC_PB_ALIGN_KEY               CFSTR("BytesPerRowAlignment")
#else
#define IRIS_DEC_PB_ALIGN_KEY               kCVPixelBufferBytesPerRowAlignmentKey
#endif

/* 23G90 CMBaseClass (v1, 0x60 bytes = 12 pointers) — PAC discriminators verified in 23G90 DSC */
struct iris_dec_cm_base_class {
	size_t version;
	size_t derived_storage_size;
	OSStatus (* IRIS_DEC_PAC_IA(0x201c) initialize)(CFTypeRef obj);
	OSStatus (* IRIS_DEC_PAC_IA(0x3af8) invalidate)(CFTypeRef obj);
	void (* IRIS_DEC_PAC_IA(0x5680) finalize)(CFTypeRef obj);
	CFStringRef (* IRIS_DEC_PAC_IA(0xf18e) copy_debug_description)(CFTypeRef obj);
	OSStatus (* IRIS_DEC_PAC_IA(0x9725) copy_property)(CFTypeRef obj, CFStringRef key,
	    CFAllocatorRef allocator, void *out_val);
	OSStatus (* IRIS_DEC_PAC_IA(0x2724) set_property)(CFTypeRef obj, CFStringRef key, CFTypeRef val);
	Boolean (* IRIS_DEC_PAC_IA(0xd563) equal)(CFTypeRef a, CFTypeRef b);
	CFHashCode (* IRIS_DEC_PAC_IA(0x06e4) hash)(CFTypeRef obj);
	void *reserved_base[2]; /* slots 10..11 (0x50..0x58) -> total 0x60 bytes */
};
_Static_assert(sizeof(struct iris_dec_cm_base_class) == 0x60u, "CMBaseClass size must be 0x60");

/* 23G90 VTVideoDecoderClass (v2, 0x50 bytes) — PAC discriminators verified in 23G90 VideoToolbox */
struct iris_dec_vt_class {
	size_t version;
	OSStatus (* IRIS_DEC_PAC_IA(0x7be9) start_session)(CFTypeRef decoder,
	    VTDecoderSessionRef session, CMVideoFormatDescriptionRef format_desc);
	OSStatus (* IRIS_DEC_PAC_IA(0xaf83) decode_frame)(CFTypeRef decoder,
	    VTDecodeFrameRef frame_ref, CMSampleBufferRef sample_buf,
	    VTDecodeFrameFlags decode_flags, VTDecodeInfoFlags *info_flags_out);
	OSStatus (* IRIS_DEC_PAC_IA(0x50eb) copy_supported_properties)(CFTypeRef decoder,
	    CFDictionaryRef *out_props);
	void (* IRIS_DEC_PAC_IA(0x2568) slot_20)(void);
	void (* IRIS_DEC_PAC_IA(0xb0f8) slot_28)(void);
	Boolean (* IRIS_DEC_PAC_IA(0x3f3c) can_accept_format)(CFTypeRef decoder,
	    CMFormatDescriptionRef new_format);
	OSStatus (* IRIS_DEC_PAC_IA(0xbfc3) finish_delayed_frames)(CFTypeRef decoder);
	OSStatus (* IRIS_DEC_PAC_IA(0x9605) reset_format)(CFTypeRef decoder,
	    VTDecoderSessionRef session, CMVideoFormatDescriptionRef format_desc);
	void (* IRIS_DEC_PAC_IA(0xba86) slot_48)(void);
};
_Static_assert(sizeof(struct iris_dec_vt_class) == 0x50u, "VTVideoDecoderClass v2 size must be 0x50");

struct iris_dec_cm_vtable {
	uintptr_t reserved;
	const struct iris_dec_cm_base_class * IRIS_DEC_PAC_DA(0xb911) base_class;
	const struct iris_dec_vt_class * IRIS_DEC_PAC_DA(0x2356) derived_class;
};

/* REDWOOD_IRIS_W17_DEC_CORE_BEGIN */
/*
 * Wave 17 Iris VPU Decoder Hardening Core (portable C11, zero heap allocations):
 *   - Colorimetry signature & BT.2020 / HLG / PQ / P3 / HDR10 (mdcv=24B, clli=4B) classifier
 *   - Terminal kernel transport errno classifier (EBADF/ENODEV/ENXIO/EPIPE/ESHUTDOWN force
 *     immediate session close so dma_live=0 & rpmh_active=0; transient EIO stays recoverable)
 *   - B-frame input DTS & decoded display-order PTS monotonicity / reorder guard
 */
#define IRIS_DEC_HDR_MDCV_BYTES     24u
#define IRIS_DEC_HDR_CLLI_BYTES     4u

#define IRIS_DEC_CSIG_PRIM_MASK     0x000fu
#define IRIS_DEC_CSIG_PRIM_2020     0x0001u
#define IRIS_DEC_CSIG_PRIM_P3       0x0002u
#define IRIS_DEC_CSIG_PRIM_709      0x0003u
#define IRIS_DEC_CSIG_PRIM_DCI_P3   0x0004u
#define IRIS_DEC_CSIG_PRIM_601_NTSC 0x0005u
#define IRIS_DEC_CSIG_PRIM_601_PAL  0x0006u

#define IRIS_DEC_CSIG_TF_MASK       0x00f0u
#define IRIS_DEC_CSIG_TF_HLG        0x0010u
#define IRIS_DEC_CSIG_TF_PQ         0x0020u
#define IRIS_DEC_CSIG_TF_709        0x0030u
#define IRIS_DEC_CSIG_TF_SRGB       0x0040u
#define IRIS_DEC_CSIG_TF_LINEAR     0x0050u
#define IRIS_DEC_CSIG_TF_240M       0x0060u

#define IRIS_DEC_CSIG_MAT_MASK      0x0f00u
#define IRIS_DEC_CSIG_MAT_2020      0x0100u
#define IRIS_DEC_CSIG_MAT_709       0x0200u
#define IRIS_DEC_CSIG_MAT_601       0x0300u
#define IRIS_DEC_CSIG_MAT_240M      0x0400u

#define IRIS_DEC_CSIG_HAS_MDCV      0x1000u
#define IRIS_DEC_CSIG_HAS_CLLI      0x2000u

static inline bool
iris_dec_hdr_mdcv_len_valid(size_t len)
{
	return len == IRIS_DEC_HDR_MDCV_BYTES;
}

static inline bool
iris_dec_hdr_clli_len_valid(size_t len)
{
	return len == IRIS_DEC_HDR_CLLI_BYTES;
}

static inline uint32_t
iris_dec_classify_color_space(uint32_t color_sig, uint8_t bit_depth)
{
	uint32_t tf = color_sig & IRIS_DEC_CSIG_TF_MASK;
	uint32_t prim = color_sig & IRIS_DEC_CSIG_PRIM_MASK;
	uint32_t mat = color_sig & IRIS_DEC_CSIG_MAT_MASK;
	bool has_hdr10 = (color_sig & (IRIS_DEC_CSIG_HAS_MDCV | IRIS_DEC_CSIG_HAS_CLLI)) != 0u;

	if (tf == IRIS_DEC_CSIG_TF_PQ) {
		return IRIS_COLOR_SPACE_BT2020_PQ;
	}
	if (tf == IRIS_DEC_CSIG_TF_HLG) {
		return IRIS_COLOR_SPACE_BT2020_HLG;
	}
	if (prim == IRIS_DEC_CSIG_PRIM_2020 || mat == IRIS_DEC_CSIG_MAT_2020) {
		return has_hdr10 ? IRIS_COLOR_SPACE_BT2020_PQ : IRIS_COLOR_SPACE_BT2020_HLG;
	}
	if (prim == IRIS_DEC_CSIG_PRIM_P3 || prim == IRIS_DEC_CSIG_PRIM_DCI_P3) {
		return IRIS_COLOR_SPACE_P3_D65;
	}
	if (prim == IRIS_DEC_CSIG_PRIM_601_NTSC || prim == IRIS_DEC_CSIG_PRIM_601_PAL ||
	    (prim == 0u && mat == IRIS_DEC_CSIG_MAT_601)) {
		return IRIS_COLOR_SPACE_BT601;
	}
	if (bit_depth == 10u && has_hdr10) {
		return IRIS_COLOR_SPACE_BT2020_PQ;
	}
	return IRIS_COLOR_SPACE_BT709;
}

/* REDWOOD_IRIS_W17_VUI_DEC_CORE_BEGIN */
/*
 * Zero-allocation, bounds-checked H.264 & HEVC SPS VUI RBSP parser (ITU-T H.264/H.265 Annex E):
 * Extracts video_full_range_flag and H.273 colour_primaries / transfer_characteristics /
 * matrix_coeffs from avcC/hvcC or in-band SPS NALUs so streams without MP4 colr/nclc atoms
 * never suffer Display P3 / BT.709 / BT.2020 HLG/PQ gamut drift or full-range gray washout.
 */
struct iris_vui_color_info {
	bool    valid;
	bool    full_range_present;
	bool    full_range;
	bool    color_desc_present;
	uint8_t primaries;
	uint8_t transfer;
	uint8_t matrix;
};

struct iris_rbsp_br {
	const uint8_t *buf;
	size_t         len;
	size_t         pos;
	uint32_t       bit_buf;
	uint32_t       bits_left;
	uint8_t        zero_run;
	bool           err;
};

static inline void
iris_rbsp_init(struct iris_rbsp_br *br, const uint8_t *buf, size_t len)
{
	br->buf = buf;
	br->len = len;
	br->pos = 0u;
	br->bit_buf = 0u;
	br->bits_left = 0u;
	br->zero_run = 0u;
	br->err = (buf == NULL || len == 0u);
}

static inline bool
iris_rbsp_next_byte(struct iris_rbsp_br *br, uint8_t *out)
{
	while (br->pos < br->len) {
		uint8_t b = br->buf[br->pos++];
		if (br->zero_run >= 2u && b == 0x03u) {
			br->zero_run = 0u;
			continue;
		}
		br->zero_run = (b == 0x00u) ? (br->zero_run < 2u ? (uint8_t)(br->zero_run + 1u) : 2u) : 0u;
		*out = b;
		return true;
	}
	br->err = true;
	return false;
}

static inline uint32_t
iris_rbsp_read_bits(struct iris_rbsp_br *br, uint32_t n)
{
	if (n == 0u) {
		return 0u;
	}
	if (br->err || n > 24u) {
		br->err = true;
		return 0u;
	}
	while (br->bits_left < n) {
		uint8_t b = 0u;
		if (!iris_rbsp_next_byte(br, &b)) {
			return 0u;
		}
		br->bit_buf = (br->bit_buf << 8) | (uint32_t)b;
		br->bits_left += 8u;
	}
	br->bits_left -= n;
	uint32_t mask = (1u << n) - 1u;
	return (br->bit_buf >> br->bits_left) & mask;
}

static inline void
iris_rbsp_skip_bits(struct iris_rbsp_br *br, uint32_t n)
{
	while (n > 0u && !br->err) {
		uint32_t step = n > 24u ? 24u : n;
		(void)iris_rbsp_read_bits(br, step);
		n -= step;
	}
}

static inline uint32_t
iris_rbsp_read_ue(struct iris_rbsp_br *br)
{
	uint32_t lz = 0u;
	while (!br->err && iris_rbsp_read_bits(br, 1u) == 0u) {
		lz++;
		if (lz >= 31u) {
			br->err = true;
			return 0u;
		}
	}
	if (br->err || lz == 0u) {
		return 0u;
	}
	uint32_t suffix = 0u;
	if (lz <= 24u) {
		suffix = iris_rbsp_read_bits(br, lz);
	} else {
		uint32_t hi = iris_rbsp_read_bits(br, lz - 16u);
		uint32_t lo = iris_rbsp_read_bits(br, 16u);
		suffix = (hi << 16) | lo;
	}
	if (br->err) {
		return 0u;
	}
	return ((1u << lz) - 1u) + suffix;
}

static inline int32_t
iris_rbsp_read_se(struct iris_rbsp_br *br)
{
	uint32_t u = iris_rbsp_read_ue(br);
	if (br->err) {
		return 0;
	}
	if ((u & 1u) != 0u) {
		return (int32_t)((u + 1u) >> 1);
	}
	return -(int32_t)(u >> 1);
}

static inline bool
iris_dec_parse_vui_rbsp(struct iris_rbsp_br *br, struct iris_vui_color_info *out)
{
	if (iris_rbsp_read_bits(br, 1u) != 0u) { /* aspect_ratio_info_present_flag */
		uint32_t aspect_idc = iris_rbsp_read_bits(br, 8u);
		if (aspect_idc == 255u) {
			iris_rbsp_skip_bits(br, 32u); /* sar_width + sar_height */
		}
	}
	if (iris_rbsp_read_bits(br, 1u) != 0u) { /* overscan_info_present_flag */
		iris_rbsp_skip_bits(br, 1u);
	}
	if (iris_rbsp_read_bits(br, 1u) != 0u) { /* video_signal_type_present_flag */
		(void)iris_rbsp_read_bits(br, 3u); /* video_format */
		uint32_t full = iris_rbsp_read_bits(br, 1u);
		uint32_t cdesc = iris_rbsp_read_bits(br, 1u);
		if (br->err) {
			return false;
		}
		out->full_range_present = true;
		out->full_range = (full != 0u);
		out->valid = true;
		if (cdesc != 0u) {
			uint32_t p = iris_rbsp_read_bits(br, 8u);
			uint32_t t = iris_rbsp_read_bits(br, 8u);
			uint32_t m = iris_rbsp_read_bits(br, 8u);
			if (br->err) {
				out->valid = false;
				out->full_range_present = false;
				return false;
			}
			out->color_desc_present = true;
			out->primaries = (uint8_t)p;
			out->transfer = (uint8_t)t;
			out->matrix = (uint8_t)m;
		}
		return true;
	}
	return false;
}

static inline bool
iris_dec_parse_h264_sps_vui(const uint8_t *nal, size_t len, struct iris_vui_color_info *out)
{
	if (nal == NULL || out == NULL || len < 5u || (nal[0] & 0x1fu) != 7u) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	struct iris_rbsp_br br;
	iris_rbsp_init(&br, nal + 1u, len - 1u);

	uint32_t profile_idc = iris_rbsp_read_bits(&br, 8u);
	iris_rbsp_skip_bits(&br, 16u); /* constraint_set_flags + level_idc */
	(void)iris_rbsp_read_ue(&br);  /* seq_parameter_set_id */

	if (profile_idc == 100u || profile_idc == 110u || profile_idc == 122u ||
	    profile_idc == 244u || profile_idc == 44u || profile_idc == 83u ||
	    profile_idc == 86u || profile_idc == 118u || profile_idc == 128u ||
	    profile_idc == 138u || profile_idc == 139u || profile_idc == 134u ||
	    profile_idc == 135u) {
		uint32_t chroma_idc = iris_rbsp_read_ue(&br);
		if (chroma_idc == 3u) {
			iris_rbsp_skip_bits(&br, 1u);
		}
		(void)iris_rbsp_read_ue(&br); /* bit_depth_luma_minus8 */
		(void)iris_rbsp_read_ue(&br); /* bit_depth_chroma_minus8 */
		iris_rbsp_skip_bits(&br, 1u); /* qpprime_y_zero_transform_bypass */
		if (iris_rbsp_read_bits(&br, 1u) != 0u) { /* seq_scaling_matrix_present */
			uint32_t cnt = (chroma_idc != 3u) ? 8u : 12u;
			for (uint32_t i = 0u; i < cnt && !br.err; i++) {
				if (iris_rbsp_read_bits(&br, 1u) != 0u) {
					uint32_t sz = (i < 6u) ? 16u : 64u;
					int32_t last_scale = 8;
					int32_t next_scale = 8;
					for (uint32_t j = 0u; j < sz && !br.err; j++) {
						if (next_scale != 0) {
							int32_t delta = iris_rbsp_read_se(&br);
							next_scale = (last_scale + delta + 256) & 0xff;
						}
						last_scale = (next_scale == 0) ? last_scale : next_scale;
					}
				}
			}
		}
	}
	(void)iris_rbsp_read_ue(&br); /* log2_max_frame_num_minus4 */
	uint32_t poc_type = iris_rbsp_read_ue(&br);
	if (poc_type == 0u) {
		(void)iris_rbsp_read_ue(&br);
	} else if (poc_type == 1u) {
		iris_rbsp_skip_bits(&br, 1u);
		(void)iris_rbsp_read_se(&br);
		(void)iris_rbsp_read_se(&br);
		uint32_t n_ref = iris_rbsp_read_ue(&br);
		if (n_ref > 256u) {
			return false;
		}
		for (uint32_t i = 0u; i < n_ref && !br.err; i++) {
			(void)iris_rbsp_read_se(&br);
		}
	}
	(void)iris_rbsp_read_ue(&br); /* max_num_ref_frames */
	iris_rbsp_skip_bits(&br, 1u); /* gaps_in_frame_num_value_allowed */
	(void)iris_rbsp_read_ue(&br); /* pic_width_in_mbs_minus1 */
	(void)iris_rbsp_read_ue(&br); /* pic_height_in_map_units_minus1 */
	if (iris_rbsp_read_bits(&br, 1u) == 0u) { /* !frame_mbs_only_flag */
		iris_rbsp_skip_bits(&br, 1u);
	}
	iris_rbsp_skip_bits(&br, 1u); /* direct_8x8_inference_flag */
	if (iris_rbsp_read_bits(&br, 1u) != 0u) { /* frame_cropping_flag */
		for (uint32_t i = 0u; i < 4u; i++) {
			(void)iris_rbsp_read_ue(&br);
		}
	}
	if (br.err || iris_rbsp_read_bits(&br, 1u) == 0u) { /* vui_parameters_present_flag */
		return false;
	}
	return iris_dec_parse_vui_rbsp(&br, out);
}

static inline bool
iris_dec_parse_hevc_sps_vui(const uint8_t *nal, size_t len, struct iris_vui_color_info *out)
{
	if (nal == NULL || out == NULL || len < 16u || (((nal[0] >> 1) & 0x3fu) != 33u)) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	struct iris_rbsp_br br;
	iris_rbsp_init(&br, nal + 2u, len - 2u);

	(void)iris_rbsp_read_bits(&br, 4u); /* sps_video_parameter_set_id */
	uint32_t max_sub_m1 = iris_rbsp_read_bits(&br, 3u);
	(void)iris_rbsp_read_bits(&br, 1u); /* sps_temporal_id_nesting_flag */
	if (br.err || max_sub_m1 > 6u) {
		return false;
	}

	/* profile_tier_level(1, max_sub_m1) */
	iris_rbsp_skip_bits(&br, 96u); /* general profile/tier/compat/constraint/level (12 bytes) */
	uint8_t sl_prof[8] = { 0 };
	uint8_t sl_lvl[8] = { 0 };
	for (uint32_t i = 0u; i < max_sub_m1; i++) {
		sl_prof[i] = (uint8_t)iris_rbsp_read_bits(&br, 1u);
		sl_lvl[i] = (uint8_t)iris_rbsp_read_bits(&br, 1u);
	}
	if (max_sub_m1 > 0u) {
		iris_rbsp_skip_bits(&br, (8u - max_sub_m1) * 2u);
	}
	for (uint32_t i = 0u; i < max_sub_m1 && !br.err; i++) {
		if (sl_prof[i] != 0u) iris_rbsp_skip_bits(&br, 88u);
		if (sl_lvl[i] != 0u) iris_rbsp_skip_bits(&br, 8u);
	}

	(void)iris_rbsp_read_ue(&br); /* sps_seq_parameter_set_id */
	uint32_t chroma_idc = iris_rbsp_read_ue(&br);
	if (chroma_idc == 3u) {
		iris_rbsp_skip_bits(&br, 1u);
	}
	(void)iris_rbsp_read_ue(&br); /* pic_width_in_luma_samples */
	(void)iris_rbsp_read_ue(&br); /* pic_height_in_luma_samples */
	if (iris_rbsp_read_bits(&br, 1u) != 0u) { /* conformance_window_flag */
		for (uint32_t i = 0u; i < 4u; i++) {
			(void)iris_rbsp_read_ue(&br);
		}
	}
	(void)iris_rbsp_read_ue(&br); /* bit_depth_luma_minus8 */
	(void)iris_rbsp_read_ue(&br); /* bit_depth_chroma_minus8 */
	uint32_t log2_poc_m4 = iris_rbsp_read_ue(&br);
	if (br.err || log2_poc_m4 > 12u) {
		return false;
	}
	uint32_t sub_ord = iris_rbsp_read_bits(&br, 1u);
	for (uint32_t i = (sub_ord != 0u ? 0u : max_sub_m1); i <= max_sub_m1 && !br.err; i++) {
		(void)iris_rbsp_read_ue(&br);
		(void)iris_rbsp_read_ue(&br);
		(void)iris_rbsp_read_ue(&br);
	}
	for (uint32_t i = 0u; i < 6u; i++) {
		(void)iris_rbsp_read_ue(&br);
	}
	if (iris_rbsp_read_bits(&br, 1u) != 0u) { /* scaling_list_enabled_flag */
		if (iris_rbsp_read_bits(&br, 1u) != 0u) { /* sps_scaling_list_data_present_flag */
			for (uint32_t sid = 0u; sid < 4u && !br.err; sid++) {
				uint32_t mcnt = (sid == 3u) ? 2u : 6u;
				for (uint32_t mid = 0u; mid < mcnt && !br.err; mid++) {
					if (iris_rbsp_read_bits(&br, 1u) == 0u) {
						(void)iris_rbsp_read_ue(&br);
					} else {
						uint32_t cnum = 1u << (4u + (sid << 1));
						if (cnum > 64u) cnum = 64u;
						if (sid > 1u) {
							(void)iris_rbsp_read_se(&br);
						}
						for (uint32_t k = 0u; k < cnum && !br.err; k++) {
							(void)iris_rbsp_read_se(&br);
						}
					}
				}
			}
		}
	}
	iris_rbsp_skip_bits(&br, 2u); /* amp_enabled + sample_adaptive_offset_enabled */
	if (iris_rbsp_read_bits(&br, 1u) != 0u) { /* pcm_enabled_flag */
		iris_rbsp_skip_bits(&br, 8u);
		(void)iris_rbsp_read_ue(&br);
		(void)iris_rbsp_read_ue(&br);
		iris_rbsp_skip_bits(&br, 1u);
	}
	uint32_t num_st_rps = iris_rbsp_read_ue(&br);
	if (br.err || num_st_rps > 64u) {
		return false;
	}
	uint32_t rps_delta_cnt[65];
	memset(rps_delta_cnt, 0, sizeof(rps_delta_cnt));
	for (uint32_t idx = 0u; idx < num_st_rps && !br.err; idx++) {
		uint32_t inter_pred = (idx != 0u) ? iris_rbsp_read_bits(&br, 1u) : 0u;
		if (inter_pred != 0u) {
			iris_rbsp_skip_bits(&br, 1u); /* delta_rps_sign */
			(void)iris_rbsp_read_ue(&br); /* abs_delta_rps_minus1 */
			uint32_t ref_cnt = rps_delta_cnt[idx - 1u];
			if (ref_cnt > 16u) {
				return false;
			}
			uint32_t out_cnt = 0u;
			for (uint32_t j = 0u; j <= ref_cnt && !br.err; j++) {
				uint32_t used = iris_rbsp_read_bits(&br, 1u);
				uint32_t use_delta = (used == 0u) ? iris_rbsp_read_bits(&br, 1u) : 1u;
				if (used != 0u || use_delta != 0u) {
					out_cnt++;
				}
			}
			rps_delta_cnt[idx] = out_cnt;
		} else {
			uint32_t n_neg = iris_rbsp_read_ue(&br);
			uint32_t n_pos = iris_rbsp_read_ue(&br);
			if (br.err || n_neg > 16u || n_pos > 16u || n_neg + n_pos > 16u) {
				return false;
			}
			for (uint32_t j = 0u; j < n_neg && !br.err; j++) {
				(void)iris_rbsp_read_ue(&br);
				iris_rbsp_skip_bits(&br, 1u);
			}
			for (uint32_t j = 0u; j < n_pos && !br.err; j++) {
				(void)iris_rbsp_read_ue(&br);
				iris_rbsp_skip_bits(&br, 1u);
			}
			rps_delta_cnt[idx] = n_neg + n_pos;
		}
	}
	if (iris_rbsp_read_bits(&br, 1u) != 0u) { /* long_term_ref_pics_present_flag */
		uint32_t num_lt = iris_rbsp_read_ue(&br);
		if (br.err || num_lt > 32u) {
			return false;
		}
		for (uint32_t i = 0u; i < num_lt && !br.err; i++) {
			iris_rbsp_skip_bits(&br, log2_poc_m4 + 4u);
			iris_rbsp_skip_bits(&br, 1u);
		}
	}
	iris_rbsp_skip_bits(&br, 2u); /* sps_temporal_mvp + strong_intra_smoothing */
	if (br.err || iris_rbsp_read_bits(&br, 1u) == 0u) { /* vui_parameters_present_flag */
		return false;
	}
	return iris_dec_parse_vui_rbsp(&br, out);
}

static inline bool
iris_dec_extract_annexb_sps_vui(const uint8_t *annexb, size_t len, uint32_t iris_codec,
    struct iris_vui_color_info *out)
{
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
	}
	if (annexb == NULL || len < 6u || out == NULL) {
		return false;
	}
	size_t i = 0u;
	while (i + 4u <= len) {
		size_t sc = 0u;
		if (annexb[i] == 0x00u && annexb[i + 1u] == 0x00u) {
			if (annexb[i + 2u] == 0x01u) {
				sc = 3u;
			} else if (i + 4u <= len && annexb[i + 2u] == 0x00u && annexb[i + 3u] == 0x01u) {
				sc = 4u;
			}
		}
		if (sc == 0u) {
			i++;
			continue;
		}
		size_t nal_start = i + sc;
		size_t j = nal_start;
		while (j + 3u <= len) {
			if (annexb[j] == 0x00u && annexb[j + 1u] == 0x00u &&
			    (annexb[j + 2u] == 0x01u ||
			     (j + 4u <= len && annexb[j + 2u] == 0x00u && annexb[j + 3u] == 0x01u))) {
				break;
			}
			j++;
		}
		size_t nal_end = (j + 3u <= len) ? j : len;
		if (nal_end > nal_start) {
			const uint8_t *nal = annexb + nal_start;
			size_t nlen = nal_end - nal_start;
			if (iris_codec == IRIS_CODEC_H264 && (nal[0] & 0x1fu) == 7u) {
				if (iris_dec_parse_h264_sps_vui(nal, nlen, out)) {
					return true;
				}
			} else if (iris_codec == IRIS_CODEC_HEVC && (((nal[0] >> 1) & 0x3fu) == 33u)) {
				if (iris_dec_parse_hevc_sps_vui(nal, nlen, out)) {
					return true;
				}
			}
		}
		i = nal_end;
	}
	return false;
}

static inline uint32_t
iris_dec_vui_to_color_sig(const struct iris_vui_color_info *vui)
{
	if (vui == NULL || !vui->valid || !vui->color_desc_present) {
		return 0u;
	}
	uint32_t sig = 0u;
	switch (vui->primaries) {
	case 9u:  sig |= IRIS_DEC_CSIG_PRIM_2020; break;
	case 12u: sig |= IRIS_DEC_CSIG_PRIM_P3; break;
	case 11u: sig |= IRIS_DEC_CSIG_PRIM_DCI_P3; break;
	case 1u:  sig |= IRIS_DEC_CSIG_PRIM_709; break;
	case 6u:  sig |= IRIS_DEC_CSIG_PRIM_601_NTSC; break;
	case 5u:  sig |= IRIS_DEC_CSIG_PRIM_601_PAL; break;
	default:  break;
	}
	switch (vui->transfer) {
	case 18u: sig |= IRIS_DEC_CSIG_TF_HLG; break;
	case 16u: sig |= IRIS_DEC_CSIG_TF_PQ; break;
	case 1u:
	case 6u:
	case 14u:
	case 15u: sig |= IRIS_DEC_CSIG_TF_709; break;
	case 13u: sig |= IRIS_DEC_CSIG_TF_SRGB; break;
	case 8u:  sig |= IRIS_DEC_CSIG_TF_LINEAR; break;
	case 7u:  sig |= IRIS_DEC_CSIG_TF_240M; break;
	default:  break;
	}
	switch (vui->matrix) {
	case 9u:  sig |= IRIS_DEC_CSIG_MAT_2020; break;
	case 1u:  sig |= IRIS_DEC_CSIG_MAT_709; break;
	case 5u:
	case 6u:  sig |= IRIS_DEC_CSIG_MAT_601; break;
	case 7u:  sig |= IRIS_DEC_CSIG_MAT_240M; break;
	default:  break;
	}
	return sig;
}

static inline uint32_t
iris_dec_merge_color_sig(uint32_t container_sig, const struct iris_vui_color_info *vui)
{
	uint32_t vui_sig = iris_dec_vui_to_color_sig(vui);
	uint32_t out = container_sig;
	if ((out & IRIS_DEC_CSIG_PRIM_MASK) == 0u) out |= (vui_sig & IRIS_DEC_CSIG_PRIM_MASK);
	if ((out & IRIS_DEC_CSIG_TF_MASK) == 0u)   out |= (vui_sig & IRIS_DEC_CSIG_TF_MASK);
	if ((out & IRIS_DEC_CSIG_MAT_MASK) == 0u)  out |= (vui_sig & IRIS_DEC_CSIG_MAT_MASK);
	return out;
}
/* REDWOOD_IRIS_W17_VUI_DEC_CORE_END */

static inline bool
iris_dec_errno_is_terminal(int err)
{
	return err == EBADF || err == ENODEV || err == ENXIO || err == EPIPE || err == ESHUTDOWN ||
	    err == ETIMEDOUT;
}

static inline bool
iris_dec_time_to_ns_i64(int64_t val, int32_t scale, int64_t *out_ns)
{
	if (out_ns == NULL || scale <= 0) {
		return false;
	}
	int64_t s = (int64_t)scale;
	int64_t q = val / s;
	int64_t r = val % s;
	const int64_t k_ns = 1000000000LL;
	if (q > INT64_MAX / k_ns || q < INT64_MIN / k_ns) {
		return false;
	}
	int64_t base = q * k_ns;
	int64_t frac = (r * k_ns) / s;
	if ((frac > 0 && base > INT64_MAX - frac) || (frac < 0 && base < INT64_MIN - frac)) {
		return false;
	}
	*out_ns = base + frac;
	return true;
}

struct iris_dec_bframe_guard {
	bool     have_in_dts;
	bool     have_in_pts;
	bool     have_out_pts;
	int64_t  last_in_dts_ns;
	int64_t  last_in_pts_ns;
	int64_t  last_out_pts_ns;
	uint32_t pending_depth;
	uint32_t max_pending_depth;
	uint64_t submitted;
	uint64_t emitted;
	uint64_t bframe_inputs;
	uint64_t dts_regressions;
	uint64_t out_pts_regressions;
	uint64_t corrupt_frames;
	uint64_t unmatched_tags;
};

static inline void
iris_dec_bframe_guard_init(struct iris_dec_bframe_guard *g)
{
	if (g != NULL) {
		memset(g, 0, sizeof(*g));
	}
}

static inline void
iris_dec_bframe_guard_on_submit(struct iris_dec_bframe_guard *g,
    bool pts_valid, int64_t pts_ns, bool dts_valid, int64_t dts_ns)
{
	if (g == NULL) {
		return;
	}
	g->submitted++;
	g->pending_depth++;
	if (g->pending_depth > g->max_pending_depth) {
		g->max_pending_depth = g->pending_depth;
	}
	if (dts_valid) {
		if ((pts_valid && dts_ns > pts_ns) ||
		    (g->have_in_dts && dts_ns < g->last_in_dts_ns)) {
			g->dts_regressions++;
		}
		g->last_in_dts_ns = dts_ns;
		g->have_in_dts = true;
	}
	if (pts_valid) {
		if (g->have_in_pts && pts_ns < g->last_in_pts_ns) {
			g->bframe_inputs++;
		}
		g->last_in_pts_ns = pts_ns;
		g->have_in_pts = true;
	}
}

static inline void
iris_dec_bframe_guard_on_emit(struct iris_dec_bframe_guard *g,
    bool pts_valid, int64_t pts_ns, bool corrupt)
{
	if (g == NULL) {
		return;
	}
	if (g->pending_depth > 0u) {
		g->pending_depth--;
	}
	if (corrupt) {
		g->corrupt_frames++;
		return;
	}
	g->emitted++;
	if (pts_valid) {
		if (g->have_out_pts && pts_ns < g->last_out_pts_ns) {
			g->out_pts_regressions++;
		}
		g->last_out_pts_ns = pts_ns;
		g->have_out_pts = true;
	}
}

static inline void
iris_dec_bframe_guard_on_abort(struct iris_dec_bframe_guard *g, uint32_t dropped)
{
	if (g == NULL) {
		return;
	}
	if (dropped >= g->pending_depth) {
		g->pending_depth = 0u;
	} else {
		g->pending_depth -= dropped;
	}
}

static inline void
iris_dec_bframe_guard_on_unmatched(struct iris_dec_bframe_guard *g)
{
	if (g != NULL) {
		g->unmatched_tags++;
	}
}
/* REDWOOD_IRIS_W17_DEC_CORE_END */

struct iris_dec_pending_frame {
	bool in_use;
	uint64_t tag;
	VTDecodeFrameRef frame_ref;
	bool pts_valid;
	int64_t pts_ns;
};

struct iris_dec_async_job {
	VTDecodeFrameRef frame_ref;
	uint8_t *annexb;
	size_t annexb_len;
	bool prepend;
	bool pts_valid;
	int64_t pts_ns;
	bool dts_valid;
	int64_t dts_ns;
};

struct iris_vt_decoder {
	pthread_mutex_t lock;
	pthread_cond_t emit_done_cond;
	bool lock_init;
	bool cond_init;
	bool invalidated;
	uint32_t active_emits;
	pthread_mutex_t async_lock;
	pthread_cond_t async_cond;
	pthread_cond_t async_idle_cond;
	pthread_t async_thread;
	bool async_sync_init;
	bool async_started;
	bool async_joining;
	bool async_stop;
	bool async_busy;
	VTDecodeFrameRef async_inflight_ref;
	uint32_t async_head;
	uint32_t async_tail;
	uint32_t async_count;
	struct iris_dec_async_job async_q[IRIS_DEC_ASYNC_Q_MAX];
	uint64_t dropped_sync_tags[IRIS_DEC_DROPPED_SYNC_MAX];
	uint32_t dropped_sync_head;
	bool sync_drop_logged;
	CMVideoCodecType codec;
	uint32_t iris_codec;
	int fd;
	uint32_t session_id;
	uint32_t width;
	uint32_t height;
	uint8_t bit_depth;
	bool full_range;
	uint32_t open_color_flags;
	bool sync_decode_order;
	uint32_t color_sig;
	struct iris_vui_color_info vui_color;
	uint8_t nal_len_size;
	bool sent_params;
	bool ioctl_error_reported;
	uint32_t consec_eio;
	VTDecoderSessionRef session;
	uint8_t *param_annexb;
	size_t param_annexb_len;
	uint8_t *annexb_buf;
	size_t annexb_cap;
	uint8_t *uv_bounce_buf;
	size_t uv_bounce_cap;
	uint64_t next_tag;
	uint64_t frames_decoded;
	CVPixelBufferRef cached_pixbuf;
	struct iris_dec_bframe_guard bframe_guard;
#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_DEC_W17_HOST_TEST)
	CFStringRef color_primaries;
	CFStringRef transfer_function;
	CFStringRef ycbcr_matrix;
	CFDataRef mastering_display;
	CFDataRef content_light_level;
#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_DEC_W22_HOST_TEST)
	CFDictionaryRef color_attachments;
#endif
#endif
	struct iris_dec_pending_frame pending[IRIS_DEC_PENDING_MAX];
};

static void
iris_dec_log(const char *format, ...)
{
	char line[256];
	va_list ap;

	va_start(ap, format);
	int n = vsnprintf(line, sizeof(line), format, ap);
	va_end(ap);
	if (n > 0) {
		size_t len = (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1u;
		ssize_t nw = write(STDERR_FILENO, line, len);
		(void)nw;
	}
}

static bool
iris_dec_bootarg_has_token(const char *args, const char *tok)
{
	if (args == NULL || tok == NULL || tok[0] == '\0') {
		return false;
	}
	size_t tlen = strlen(tok);
	const char *p = args;
	while ((p = strstr(p, tok)) != NULL) {
		bool left_ok = (p == args || p[-1] == ' ' || p[-1] == '\t');
		char rc = p[tlen];
		bool right_ok = (rc == '\0' || rc == ' ' || rc == '\t' || rc == '\n' || rc == '\r');
		if (left_ok && right_ok) {
			return true;
		}
		p += tlen;
	}
	return false;
}

static bool
iris_dec_env_disabled(const char *env_name, const char *bootarg_tok, const char *bootarg_tok2)
{
	const char *env = getenv(env_name);
	if (env != NULL && strcmp(env, "0") == 0) {
		return true;
	}
#ifndef IRIS_VT_HOST_TEST
	char args[1024];
	size_t sz = sizeof(args) - 1u;
	memset(args, 0, sizeof(args));
	if (sysctlbyname("kern.bootargs", args, &sz, NULL, 0) == 0 && sz > 0) {
		args[sz < sizeof(args) ? sz : sizeof(args) - 1u] = '\0';
		if (iris_dec_bootarg_has_token(args, bootarg_tok) ||
		    (bootarg_tok2 != NULL && iris_dec_bootarg_has_token(args, bootarg_tok2))) {
			return true;
		}
	}
#else
	(void)bootarg_tok;
	(void)bootarg_tok2;
#endif
	return false;
}

static bool
iris_dec_p010_allowed(void)
{
	return !iris_dec_env_disabled("REDWOOD_IRIS_DEC_P010", "iris_dec_p010=0", NULL);
}

/* ---- AVCC / HVCC Parameter Set & Sample-to-Annex-B Conversion -------------------------------- */

static bool
iris_dec_append_annexb_nal(uint8_t *dst, size_t cap, size_t *io_len,
    const uint8_t *nal, size_t nal_len)
{
	if (nal_len == 0 || nal_len > cap || *io_len > cap - 4u || nal_len > cap - 4u - *io_len) {
		return false;
	}
	size_t off = *io_len;
	dst[off + 0u] = 0x00u;
	dst[off + 1u] = 0x00u;
	dst[off + 2u] = 0x00u;
	dst[off + 3u] = 0x01u;
	memcpy(dst + off + 4u, nal, nal_len);
	*io_len = off + 4u + nal_len;
	return true;
}

/*
 * Check H.264 avcC configuration record profile compatibility with SM8750 Iris VPU v3.5.
 * Iris H.264 hardware decoder supports 8-bit 4:2:0 profiles (Baseline=66, Main=77,
 * Extended=88, High=100, Constrained variants). Reject High 10 (110), High 4:2:2 (122),
 * High 4:4:4 (244), and CAVLC 4:4:4 (44) so VideoToolbox uses Apple's software decoder.
 */
static bool
iris_dec_avcc_profile_supported(const uint8_t *data, size_t len)
{
	if (data == NULL || len < 7u) {
		return true;
	}
	if (data[0] != 1u) {
		return false;
	}
	uint8_t profile_idc = data[1];
	if (profile_idc == 44u || profile_idc > 100u) {
		return false;
	}
	return true;
}

/*
 * Check HEVC hvcC v1 configuration record chroma format & bit depth compatibility.
 * Allows 4:2:0 8-bit (Main) and 4:2:0 10-bit (Main 10 when P010 is enabled).
 */
static bool
iris_dec_hvcc_format_supported(const uint8_t *data, size_t len, bool allow_p010, uint8_t *out_depth)
{
	*out_depth = 8u;
	if (data == NULL || len < 23u) {
		return true;
	}
	if (data[0] != 1u) {
		return false;
	}
	uint8_t chroma_fmt = data[16] & 0x03u;
	if (chroma_fmt != 1u) {
		/* Only 4:2:0 (1) is supported by SM8750 Iris VPU35 */
		return false;
	}
	uint8_t luma_m8 = data[17] & 0x07u;
	uint8_t chroma_m8 = data[18] & 0x07u;
	if (luma_m8 == 0u && chroma_m8 == 0u) {
		*out_depth = 8u;
		return true;
	}
	if (luma_m8 == 2u && chroma_m8 == 2u && allow_p010) {
		*out_depth = 10u;
		return true;
	}
	return false;
}

static bool
iris_dec_parse_avcc(const uint8_t *data, size_t len, uint8_t *out_nal_len_size,
    uint8_t *out_annexb, size_t cap, size_t *out_annexb_len)
{
	if (data == NULL || len < 7u || data[0] != 1u) {
		return false;
	}
	uint8_t len_size = (uint8_t)((data[4] & 0x03u) + 1u);
	if (len_size == 3u) {
		return false;
	}
	*out_nal_len_size = len_size;
	size_t off = 5u;
	size_t out_len = 0;
	uint8_t num_sps = data[off++] & 0x1fu;
	for (uint8_t i = 0; i < num_sps; i++) {
		if (off + 2u > len) {
			return false;
		}
		uint16_t nlen = (uint16_t)(((uint16_t)data[off] << 8) | data[off + 1u]);
		off += 2u;
		if (off + nlen > len || !iris_dec_append_annexb_nal(out_annexb, cap, &out_len, data + off, nlen)) {
			return false;
		}
		off += nlen;
	}
	if (off + 1u > len) {
		return false;
	}
	uint8_t num_pps = data[off++];
	for (uint8_t i = 0; i < num_pps; i++) {
		if (off + 2u > len) {
			return false;
		}
		uint16_t nlen = (uint16_t)(((uint16_t)data[off] << 8) | data[off + 1u]);
		off += 2u;
		if (off + nlen > len || !iris_dec_append_annexb_nal(out_annexb, cap, &out_len, data + off, nlen)) {
			return false;
		}
		off += nlen;
	}
	*out_annexb_len = out_len;
	return true;
}

static bool
iris_dec_parse_hvcc(const uint8_t *data, size_t len, uint8_t *out_nal_len_size,
    uint8_t *out_annexb, size_t cap, size_t *out_annexb_len)
{
	if (data == NULL || len < 23u || data[0] != 1u) {
		return false;
	}
	uint8_t len_size = (uint8_t)((data[21] & 0x03u) + 1u);
	if (len_size == 3u) {
		return false;
	}
	*out_nal_len_size = len_size;
	uint8_t num_arrays = data[22];
	size_t off = 23u;
	size_t out_len = 0;
	for (uint8_t a = 0; a < num_arrays; a++) {
		if (off + 3u > len) {
			return false;
		}
		uint16_t num_nalus = (uint16_t)(((uint16_t)data[off + 1u] << 8) | data[off + 2u]);
		off += 3u;
		for (uint16_t i = 0; i < num_nalus; i++) {
			if (off + 2u > len) {
				return false;
			}
			uint16_t nlen = (uint16_t)(((uint16_t)data[off] << 8) | data[off + 1u]);
			off += 2u;
			if (off + nlen > len || !iris_dec_append_annexb_nal(out_annexb, cap, &out_len, data + off, nlen)) {
				return false;
			}
			off += nlen;
		}
	}
	*out_annexb_len = out_len;
	return true;
}

/*
 * Exact first-pass scan of length-prefixed AVCC/HVCC sample:
 * Computes exact Annex-B byte length (critical when nal_len_size is 1 or 2 and many
 * NALUs expand by +2..+3 bytes each) and detects whether an IDR/IRAP NAL is present.
 */
static bool
iris_dec_scan_sample(const uint8_t *src, size_t src_len, uint8_t nal_len_size,
    uint32_t iris_codec, size_t *out_annexb_bytes, bool *out_has_idr)
{
	if (src == NULL || src_len == 0 ||
	    (nal_len_size != 1u && nal_len_size != 2u && nal_len_size != 4u)) {
		return false;
	}
	size_t off = 0;
	size_t total = 0;
	size_t nal_count = 0;
	bool has_idr = false;
	while (off < src_len) {
		if (src_len - off < nal_len_size) {
			return false;
		}
		uint32_t nlen = 0;
		for (uint8_t b = 0; b < nal_len_size; b++) {
			nlen = (nlen << 8) | src[off + b];
		}
		off += nal_len_size;
		if (nlen == 0) {
			continue;
		}
		if (nlen > src_len - off) {
			return false;
		}
		uint8_t hdr0 = src[off];
		if (iris_codec == IRIS_CODEC_H264) {
			if ((hdr0 & 0x1fu) == 5u) {
				has_idr = true;
			}
		} else if (iris_codec == IRIS_CODEC_HEVC) {
			uint8_t ntype = (uint8_t)((hdr0 >> 1) & 0x3fu);
			if (ntype >= 16u && ntype <= 21u) {
				has_idr = true;
			}
		}
		if (total > SIZE_MAX - 4u - nlen) {
			return false;
		}
		total += 4u + (size_t)nlen;
		off += nlen;
		nal_count++;
	}
	if (nal_count == 0) {
		return false;
	}
	if (out_annexb_bytes != NULL) {
		*out_annexb_bytes = total;
	}
	if (out_has_idr != NULL) {
		*out_has_idr = has_idr;
	}
	return true;
}

static bool
iris_dec_convert_sample_to_annexb(const uint8_t *src, size_t src_len, uint8_t nal_len_size,
    const uint8_t *prefix, size_t prefix_len, uint8_t *dst, size_t dst_cap, size_t *out_len)
{
	if (src == NULL || src_len == 0 ||
	    (nal_len_size != 1u && nal_len_size != 2u && nal_len_size != 4u)) {
		return false;
	}
	if (prefix_len > dst_cap) {
		return false;
	}
	size_t w = 0;
	if (prefix != NULL && prefix_len > 0) {
		memcpy(dst, prefix, prefix_len);
		w = prefix_len;
	}
	size_t off = 0;
	size_t nal_count = 0;
	while (off < src_len) {
		if (src_len - off < nal_len_size) {
			return false;
		}
		uint32_t nlen = 0;
		for (uint8_t b = 0; b < nal_len_size; b++) {
			nlen = (nlen << 8) | src[off + b];
		}
		off += nal_len_size;
		if (nlen == 0) {
			continue;
		}
		if (nlen > src_len - off) {
			return false;
		}
		if (!iris_dec_append_annexb_nal(dst, dst_cap, &w, src + off, nlen)) {
			return false;
		}
		off += nlen;
		nal_count++;
	}
	if (nal_count == 0) {
		return false;
	}
	*out_len = w;
	return true;
}

static bool
iris_dec_convert_sample_4b_fast(const uint8_t *src, size_t src_len, uint32_t iris_codec,
    uint8_t *dst, size_t dst_cap, size_t *out_len, bool *out_has_idr)
{
	if (src == NULL || src_len == 0 || dst == NULL || out_len == NULL || out_has_idr == NULL) {
		return false;
	}
	size_t off = 0;
	size_t w = 0;
	size_t nal_count = 0;
	bool has_idr = false;
	while (off < src_len) {
		if (src_len - off < 4u) {
			return false;
		}
		uint32_t nlen = ((uint32_t)src[off] << 24) |
		    ((uint32_t)src[off + 1u] << 16) |
		    ((uint32_t)src[off + 2u] << 8) |
		    (uint32_t)src[off + 3u];
		off += 4u;
		if (nlen == 0u) {
			continue;
		}
		if (nlen > src_len - off || w > dst_cap || (size_t)nlen + 4u > dst_cap - w) {
			return false;
		}
		uint8_t hdr0 = src[off];
		if (iris_codec == IRIS_CODEC_H264) {
			if ((hdr0 & 0x1fu) == 5u) {
				has_idr = true;
			}
		} else if (iris_codec == IRIS_CODEC_HEVC) {
			uint8_t ntype = (uint8_t)((hdr0 >> 1) & 0x3fu);
			if (ntype >= 16u && ntype <= 21u) {
				has_idr = true;
			}
		}
		dst[w + 0u] = 0x00u;
		dst[w + 1u] = 0x00u;
		dst[w + 2u] = 0x00u;
		dst[w + 3u] = 0x01u;
		memcpy(dst + w + 4u, src + off, nlen);
		w += 4u + (size_t)nlen;
		off += nlen;
		nal_count++;
	}
	if (nal_count == 0u) {
		return false;
	}
	*out_len = w;
	*out_has_idr = has_idr;
	return true;
}

/* ---- Pending Frame Token Table & Session Lifecycle ------------------------------------------- */

static bool
iris_dec_pending_push_ex(struct iris_vt_decoder *dec, uint64_t tag, VTDecodeFrameRef frame_ref,
    bool pts_valid, int64_t pts_ns)
{
	for (uint32_t i = 0; i < IRIS_DEC_PENDING_MAX; i++) {
		if (!dec->pending[i].in_use) {
			dec->pending[i].in_use = true;
			dec->pending[i].tag = tag;
			dec->pending[i].frame_ref = frame_ref;
			dec->pending[i].pts_valid = pts_valid;
			dec->pending[i].pts_ns = pts_ns;
			return true;
		}
	}
	return false;
}

static VTDecodeFrameRef
iris_dec_pending_pop_ex(struct iris_vt_decoder *dec, uint64_t tag,
    bool *out_pts_valid, int64_t *out_pts_ns)
{
	if (out_pts_valid != NULL) *out_pts_valid = false;
	if (out_pts_ns != NULL) *out_pts_ns = 0;
	if (tag == 0) {
		return NULL;
	}
	for (uint32_t i = 0; i < IRIS_DEC_PENDING_MAX; i++) {
		if (dec->pending[i].in_use && dec->pending[i].tag == tag) {
			VTDecodeFrameRef ref = dec->pending[i].frame_ref;
			if (out_pts_valid != NULL) *out_pts_valid = dec->pending[i].pts_valid;
			if (out_pts_ns != NULL) *out_pts_ns = dec->pending[i].pts_ns;
			memset(&dec->pending[i], 0, sizeof(dec->pending[i]));
			return ref;
		}
	}
	return NULL;
}

static VTDecodeFrameRef
iris_dec_pending_pop(struct iris_vt_decoder *dec, uint64_t tag)
{
	return iris_dec_pending_pop_ex(dec, tag, NULL, NULL);
}

static bool
iris_dec_pending_any(const struct iris_vt_decoder *dec)
{
	for (uint32_t i = 0; i < IRIS_DEC_PENDING_MAX; i++) {
		if (dec->pending[i].in_use) {
			return true;
		}
	}
	return false;
}

static bool
iris_dec_pending_contains_locked(const struct iris_vt_decoder *dec, uint64_t tag)
{
	if (tag == 0u) {
		return false;
	}
	for (uint32_t i = 0; i < IRIS_DEC_PENDING_MAX; i++) {
		if (dec->pending[i].in_use && dec->pending[i].tag == tag) {
			return true;
		}
	}
	return false;
}

static void
iris_dec_dropped_sync_record_locked(struct iris_vt_decoder *dec, uint64_t tag)
{
	if (tag == 0u) {
		return;
	}
	dec->dropped_sync_tags[dec->dropped_sync_head % IRIS_DEC_DROPPED_SYNC_MAX] = tag;
	dec->dropped_sync_head++;
}

static bool
iris_dec_dropped_sync_consume_locked(struct iris_vt_decoder *dec, uint64_t tag)
{
	if (tag == 0u) {
		return false;
	}
	for (uint32_t i = 0; i < IRIS_DEC_DROPPED_SYNC_MAX; i++) {
		if (dec->dropped_sync_tags[i] == tag) {
			dec->dropped_sync_tags[i] = 0u;
			return true;
		}
	}
	return false;
}

static void
iris_dec_async_drain_unlocked(struct iris_vt_decoder *dec)
{
	if (dec == NULL || !dec->async_sync_init) {
		return;
	}
	pthread_mutex_lock(&dec->async_lock);
	while (!dec->async_stop && (dec->async_count > 0u || dec->async_busy)) {
		pthread_cond_wait(&dec->async_idle_cond, &dec->async_lock);
	}
	pthread_mutex_unlock(&dec->async_lock);
}

static uint32_t
iris_dec_async_stop_and_take_unlocked(struct iris_vt_decoder *dec,
    VTDecodeFrameRef out_refs[IRIS_DEC_ASYNC_Q_MAX + 1u])
{
	uint32_t count = 0u;
	if (dec == NULL || !dec->async_sync_init) {
		return 0u;
	}
	pthread_mutex_lock(&dec->async_lock);
	dec->async_stop = true;
	pthread_cond_broadcast(&dec->async_cond);
	pthread_cond_broadcast(&dec->async_idle_cond);
	if (dec->async_started && !dec->async_joining) {
		dec->async_joining = true;
		pthread_t th = dec->async_thread;
		pthread_mutex_unlock(&dec->async_lock);
		(void)pthread_join(th, NULL);
		pthread_mutex_lock(&dec->async_lock);
		dec->async_started = false;
		dec->async_joining = false;
		pthread_cond_broadcast(&dec->async_idle_cond);
	} else {
		while (dec->async_joining) {
			pthread_cond_wait(&dec->async_idle_cond, &dec->async_lock);
		}
	}
	if (dec->async_inflight_ref != NULL) {
		if (out_refs != NULL && count < IRIS_DEC_ASYNC_Q_MAX + 1u) {
			out_refs[count++] = dec->async_inflight_ref;
		}
		dec->async_inflight_ref = NULL;
	}
	while (dec->async_count > 0u) {
		struct iris_dec_async_job *job = &dec->async_q[dec->async_head];
		if (out_refs != NULL && job->frame_ref != NULL && count < IRIS_DEC_ASYNC_Q_MAX + 1u) {
			out_refs[count++] = job->frame_ref;
		}
		free(job->annexb);
		memset(job, 0, sizeof(*job));
		dec->async_head = (dec->async_head + 1u) % IRIS_DEC_ASYNC_Q_MAX;
		dec->async_count--;
	}
	dec->async_tail = dec->async_head;
	pthread_mutex_unlock(&dec->async_lock);
	return count;
}

/*
 * Return an active non-NULL pending VTDecodeFrameRef for VTDecoderSessionCreatePixelBuffer()
 * during IRIS_FRAME_POLL / IRIS_FRAME_DRAIN (iOS 26 VideoToolbox returns -12911 when passed NULL).
 */
static VTDecodeFrameRef
iris_dec_pending_first_ref_locked(const struct iris_vt_decoder *dec)
{
	for (uint32_t i = 0; i < IRIS_DEC_PENDING_MAX; i++) {
		if (dec->pending[i].in_use && dec->pending[i].frame_ref != NULL) {
			return dec->pending[i].frame_ref;
		}
	}
	return NULL;
}

static uint32_t
iris_dec_pending_take_all_locked(struct iris_vt_decoder *dec,
    VTDecodeFrameRef out_refs[IRIS_DEC_PENDING_MAX])
{
	uint32_t count = 0;

	for (uint32_t i = 0; i < IRIS_DEC_PENDING_MAX; i++) {
		if (dec->pending[i].in_use) {
			VTDecodeFrameRef ref = dec->pending[i].frame_ref;
			memset(&dec->pending[i], 0, sizeof(dec->pending[i]));
			if (ref != NULL) {
				out_refs[count++] = ref;
			}
		}
	}
	iris_dec_bframe_guard_on_abort(&dec->bframe_guard, count);
	return count;
}

static OSStatus
iris_dec_emit_unlocked(struct iris_vt_decoder *dec, VTDecodeFrameRef ref,
    OSStatus emit_status, VTDecodeInfoFlags info_flags, CVImageBufferRef img)
{
	if (dec->invalidated || dec->session == NULL || ref == NULL) {
		return emit_status;
	}
	VTDecoderSessionRef sess = dec->session;
	dec->active_emits++;
	pthread_mutex_unlock(&dec->lock);
	OSStatus st = VTDecoderSessionEmitDecodedFrame(sess, ref, emit_status, info_flags, img);
	pthread_mutex_lock(&dec->lock);
	if (dec->active_emits > 0u) {
		dec->active_emits--;
	}
	if (dec->active_emits == 0u && dec->cond_init) {
		pthread_cond_broadcast(&dec->emit_done_cond);
	}
	return st;
}

static void
iris_dec_pending_abort_all(struct iris_vt_decoder *dec, OSStatus err_status)
{
	VTDecodeFrameRef refs[IRIS_DEC_PENDING_MAX];
	uint32_t count = iris_dec_pending_take_all_locked(dec, refs);
	if (count == 0u || dec->session == NULL) {
		return;
	}
	VTDecoderSessionRef sess = dec->session;
	dec->active_emits++;
	pthread_mutex_unlock(&dec->lock);
	for (uint32_t i = 0; i < count; i++) {
		(void)VTDecoderSessionEmitDecodedFrame(sess, refs[i],
		    err_status, kVTDecodeInfo_FrameDropped, NULL);
	}
	pthread_mutex_lock(&dec->lock);
	if (dec->active_emits > 0u) {
		dec->active_emits--;
	}
	if (dec->active_emits == 0u && dec->cond_init) {
		pthread_cond_broadcast(&dec->emit_done_cond);
	}
}

static void
iris_dec_release_cached_pixbuf_locked(struct iris_vt_decoder *dec)
{
	if (dec->cached_pixbuf != NULL) {
		CFRelease(dec->cached_pixbuf);
		dec->cached_pixbuf = NULL;
	}
}

static void
iris_dec_close_hw_only_locked(struct iris_vt_decoder *dec)
{
	iris_dec_release_cached_pixbuf_locked(dec);
	if (dec->fd >= 0 && dec->session_id != 0) {
		uint32_t sid = dec->session_id;
		(void)iris_dec_sys_ioctl(dec->fd, IRIS_IOC_CLOSE_SESSION, &sid);
		dec->session_id = 0;
	}
	if (dec->fd >= 0) {
		(void)iris_dec_sys_close(dec->fd);
		dec->fd = -1;
	}
	dec->session = NULL;
	dec->sent_params = false;
}

static void
iris_dec_close_hw_session_keep_fd_locked(struct iris_vt_decoder *dec)
{
	iris_dec_pending_abort_all(dec, kVTVideoDecoderMalfunctionErr);
	iris_dec_release_cached_pixbuf_locked(dec);
	if (dec->fd >= 0 && dec->session_id != 0) {
		uint32_t sid = dec->session_id;
		(void)iris_dec_sys_ioctl(dec->fd, IRIS_IOC_CLOSE_SESSION, &sid);
		dec->session_id = 0;
	}
	dec->session = NULL;
	dec->sent_params = false;
}

static void
iris_dec_close_hw_session(struct iris_vt_decoder *dec)
{
	iris_dec_pending_abort_all(dec, kVTVideoDecoderMalfunctionErr);
	iris_dec_close_hw_only_locked(dec);
}

/*
 * Tear down the kernel Iris session (and optionally close /dev/redwood-iris fd) on mid-stream
 * fatal error while preserving dec->session until invalidate()/finalize(), so any follow-up
 * decode_frame() error path still calls VTDecoderSessionEmitDecodedFrame() and never deadlocks
 * VideoToolbox's FigSemaphoreWaitRelative.
 */
static void
iris_dec_teardown_hw_keep_vt_session_locked(struct iris_vt_decoder *dec, bool close_fd)
{
	iris_dec_pending_abort_all(dec, kVTVideoDecoderMalfunctionErr);
	iris_dec_release_cached_pixbuf_locked(dec);
	if (dec->fd >= 0 && dec->session_id != 0) {
		uint32_t sid = dec->session_id;
		(void)iris_dec_sys_ioctl(dec->fd, IRIS_IOC_CLOSE_SESSION, &sid);
		dec->session_id = 0;
	}
	if (close_fd && dec->fd >= 0) {
		(void)iris_dec_sys_close(dec->fd);
		dec->fd = -1;
	}
	dec->sent_params = false;
}

/* ---- CMBaseClass & VTVideoDecoderClass Callbacks --------------------------------------------- */

static OSStatus
iris_dec_vt_invalidate(CFTypeRef obj)
{
	struct iris_vt_decoder *dec = (struct iris_vt_decoder *)CMBaseObjectGetDerivedStorage(obj);
	if (dec == NULL || !dec->lock_init) {
		return noErr;
	}
	pthread_mutex_lock(&dec->lock);
	dec->invalidated = true;
	pthread_mutex_unlock(&dec->lock);

	VTDecodeFrameRef async_refs[IRIS_DEC_ASYNC_Q_MAX + 1u];
	uint32_t async_count = iris_dec_async_stop_and_take_unlocked(dec, async_refs);

	pthread_mutex_lock(&dec->lock);
	VTDecodeFrameRef refs[IRIS_DEC_PENDING_MAX];
	uint32_t count = iris_dec_pending_take_all_locked(dec, refs);
	while (dec->active_emits > 0u && dec->cond_init) {
		pthread_cond_wait(&dec->emit_done_cond, &dec->lock);
	}
	VTDecoderSessionRef sess = dec->session;
	iris_dec_close_hw_only_locked(dec);
	pthread_mutex_unlock(&dec->lock);

	if (sess != NULL) {
		for (uint32_t i = 0; i < count; i++) {
			(void)VTDecoderSessionEmitDecodedFrame(sess, refs[i],
			    kVTVideoDecoderMalfunctionErr, kVTDecodeInfo_FrameDropped, NULL);
		}
		for (uint32_t i = 0; i < async_count; i++) {
			(void)VTDecoderSessionEmitDecodedFrame(sess, async_refs[i],
			    kVTVideoDecoderMalfunctionErr, kVTDecodeInfo_FrameDropped, NULL);
		}
	}
	return noErr;
}

#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_DEC_W17_HOST_TEST)
static void
iris_dec_release_color_meta_locked(struct iris_vt_decoder *dec)
{
	if (dec->color_primaries != NULL) {
		CFRelease(dec->color_primaries);
		dec->color_primaries = NULL;
	}
	if (dec->transfer_function != NULL) {
		CFRelease(dec->transfer_function);
		dec->transfer_function = NULL;
	}
	if (dec->ycbcr_matrix != NULL) {
		CFRelease(dec->ycbcr_matrix);
		dec->ycbcr_matrix = NULL;
	}
	if (dec->mastering_display != NULL) {
		CFRelease(dec->mastering_display);
		dec->mastering_display = NULL;
	}
	if (dec->content_light_level != NULL) {
		CFRelease(dec->content_light_level);
		dec->content_light_level = NULL;
	}
#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_DEC_W22_HOST_TEST)
	if (dec->color_attachments != NULL) {
		CFRelease(dec->color_attachments);
		dec->color_attachments = NULL;
	}
#endif
}

static CFStringRef
iris_dec_cfstr_for_vui_primaries(uint8_t p)
{
	switch (p) {
	case 9u:  return CFSTR("ITU_R_2020");
	case 12u: return CFSTR("P3_D65");
	case 11u: return CFSTR("DCI_P3");
	case 1u:  return CFSTR("ITU_R_709_2");
	case 6u:  return CFSTR("SMPTE_C");
	case 5u:  return CFSTR("EBU_3213");
	default:  return NULL;
	}
}

static CFStringRef
iris_dec_cfstr_for_vui_transfer(uint8_t t)
{
	switch (t) {
	case 16u: return CFSTR("SMPTE_ST_2084_PQ");
	case 18u: return CFSTR("ITU_R_2100_HLG");
	case 13u: return CFSTR("IEC_sRGB");
	case 8u:  return CFSTR("Linear");
	case 7u:  return CFSTR("SMPTE_240M_1995");
	case 1u:
	case 6u:
	case 14u:
	case 15u: return CFSTR("ITU_R_709_2");
	default:  return NULL;
	}
}

static CFStringRef
iris_dec_cfstr_for_vui_matrix(uint8_t m)
{
	switch (m) {
	case 9u: return CFSTR("ITU_R_2020");
	case 1u: return CFSTR("ITU_R_709_2");
	case 5u:
	case 6u: return CFSTR("ITU_R_601_4");
	case 7u: return CFSTR("SMPTE_240M_1995");
	default: return NULL;
	}
}

static void
iris_dec_resolve_color_strings_locked(const struct iris_vt_decoder *dec,
    CFStringRef *out_cp, CFStringRef *out_tf, CFStringRef *out_ym)
{
	uint32_t cs = iris_dec_classify_color_space(dec->color_sig, dec->bit_depth);
	CFStringRef eff_cp = dec->color_primaries;
	CFStringRef eff_tf = dec->transfer_function;
	CFStringRef eff_ym = dec->ycbcr_matrix;

	if (dec->vui_color.valid && dec->vui_color.color_desc_present) {
		if (eff_cp == NULL) eff_cp = iris_dec_cfstr_for_vui_primaries(dec->vui_color.primaries);
		if (eff_tf == NULL) eff_tf = iris_dec_cfstr_for_vui_transfer(dec->vui_color.transfer);
		if (eff_ym == NULL) eff_ym = iris_dec_cfstr_for_vui_matrix(dec->vui_color.matrix);
	}

	if (cs == IRIS_COLOR_SPACE_BT2020_PQ || cs == IRIS_COLOR_SPACE_BT2020_HLG) {
		if (eff_cp == NULL) eff_cp = CFSTR("ITU_R_2020");
		if (eff_tf == NULL) {
			eff_tf = (cs == IRIS_COLOR_SPACE_BT2020_PQ) ?
			    CFSTR("SMPTE_ST_2084_PQ") : CFSTR("ITU_R_2100_HLG");
		}
		if (eff_ym == NULL) eff_ym = CFSTR("ITU_R_2020");
	} else if (cs == IRIS_COLOR_SPACE_P3_D65) {
		if (eff_cp == NULL) {
			eff_cp = ((dec->color_sig & IRIS_DEC_CSIG_PRIM_MASK) == IRIS_DEC_CSIG_PRIM_DCI_P3) ?
			    CFSTR("DCI_P3") : CFSTR("P3_D65");
		}
		if (eff_tf == NULL) eff_tf = CFSTR("ITU_R_709_2");
		if (eff_ym == NULL) eff_ym = CFSTR("ITU_R_709_2");
	} else if (cs == IRIS_COLOR_SPACE_BT601) {
		if (eff_cp == NULL) {
			eff_cp = ((dec->color_sig & IRIS_DEC_CSIG_PRIM_MASK) == IRIS_DEC_CSIG_PRIM_601_PAL) ?
			    CFSTR("EBU_3213") : CFSTR("SMPTE_C");
		}
		if (eff_tf == NULL) eff_tf = CFSTR("ITU_R_709_2");
		if (eff_ym == NULL) eff_ym = CFSTR("ITU_R_601_4");
	} else {
		/* Untagged 8-bit HD (>=720p) -> BT.709; SD -> BT.601 (matches Apple VideoToolbox) */
		bool is_sd = (dec->color_sig == 0u && dec->width > 0u && dec->height > 0u &&
		    dec->width < 1280u && dec->height < 720u);
		if (eff_cp == NULL) eff_cp = is_sd ? CFSTR("SMPTE_C") : CFSTR("ITU_R_709_2");
		if (eff_tf == NULL) eff_tf = CFSTR("ITU_R_709_2");
		if (eff_ym == NULL) eff_ym = is_sd ? CFSTR("ITU_R_601_4") : CFSTR("ITU_R_709_2");
	}

	*out_cp = eff_cp;
	*out_tf = eff_tf;
	*out_ym = eff_ym;
}

#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_DEC_W22_HOST_TEST)
static void
iris_dec_rebuild_color_attachments_locked(struct iris_vt_decoder *dec)
{
	if (dec->color_attachments != NULL) {
		CFRelease(dec->color_attachments);
		dec->color_attachments = NULL;
	}
	CFStringRef eff_cp = NULL, eff_tf = NULL, eff_ym = NULL;
	iris_dec_resolve_color_strings_locked(dec, &eff_cp, &eff_tf, &eff_ym);
	const void *keys[8];
	const void *vals[8];
	CFIndex n = 0;
	if (eff_cp != NULL) {
		keys[n] = CFSTR("CVImageBufferColorPrimaries");
		vals[n++] = eff_cp;
	}
	if (eff_tf != NULL) {
		keys[n] = CFSTR("CVImageBufferTransferFunction");
		vals[n++] = eff_tf;
	}
	if (eff_ym != NULL) {
		keys[n] = CFSTR("CVImageBufferYCbCrMatrix");
		vals[n++] = eff_ym;
	}
	if (dec->mastering_display != NULL) {
		keys[n] = CFSTR("MasteringDisplayColorVolume");
		vals[n++] = dec->mastering_display;
	}
	if (dec->content_light_level != NULL) {
		keys[n] = CFSTR("ContentLightLevelInfo");
		vals[n++] = dec->content_light_level;
	}
	keys[n] = CFSTR("CVImageBufferChromaLocationTopField");
	vals[n++] = CFSTR("Left");
	keys[n] = CFSTR("CVImageBufferChromaLocationBottomField");
	vals[n++] = CFSTR("Left");
	dec->color_attachments = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, n,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
}
#endif

static void
iris_dec_capture_color_meta_locked(struct iris_vt_decoder *dec,
    CMFormatDescriptionRef format_desc)
{
	iris_dec_release_color_meta_locked(dec);
	if (format_desc == NULL) {
		return;
	}
	CFTypeRef cp = CMFormatDescriptionGetExtension(format_desc, CFSTR("CVImageBufferColorPrimaries"));
	if (cp != NULL && CFGetTypeID(cp) == CFStringGetTypeID()) {
		dec->color_primaries = (CFStringRef)CFRetain(cp);
	}
	CFTypeRef tf = CMFormatDescriptionGetExtension(format_desc, CFSTR("CVImageBufferTransferFunction"));
	if (tf != NULL && CFGetTypeID(tf) == CFStringGetTypeID()) {
		dec->transfer_function = (CFStringRef)CFRetain(tf);
	}
	CFTypeRef ym = CMFormatDescriptionGetExtension(format_desc, CFSTR("CVImageBufferYCbCrMatrix"));
	if (ym != NULL && CFGetTypeID(ym) == CFStringGetTypeID()) {
		dec->ycbcr_matrix = (CFStringRef)CFRetain(ym);
	}
	CFTypeRef mdcv = CMFormatDescriptionGetExtension(format_desc, CFSTR("MasteringDisplayColorVolume"));
	if (mdcv != NULL && CFGetTypeID(mdcv) == CFDataGetTypeID() &&
	    iris_dec_hdr_mdcv_len_valid((size_t)CFDataGetLength((CFDataRef)mdcv))) {
		dec->mastering_display = (CFDataRef)CFRetain(mdcv);
	}
	CFTypeRef clli = CMFormatDescriptionGetExtension(format_desc, CFSTR("ContentLightLevelInfo"));
	if (clli != NULL && CFGetTypeID(clli) == CFDataGetTypeID() &&
	    iris_dec_hdr_clli_len_valid((size_t)CFDataGetLength((CFDataRef)clli))) {
		dec->content_light_level = (CFDataRef)CFRetain(clli);
	}
#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_DEC_W22_HOST_TEST)
	iris_dec_rebuild_color_attachments_locked(dec);
#endif
}

#ifndef IRIS_VT_HOST_TEST
typedef void *(*iris_cvpb_get_iosurface_fn)(CVPixelBufferRef);
typedef void (*iris_iosurface_set_value_fn)(void *, CFStringRef, CFTypeRef);
static pthread_once_t g_iris_iosurf_once = PTHREAD_ONCE_INIT;
static iris_cvpb_get_iosurface_fn g_iris_cvpb_get_iosurface = NULL;
static iris_iosurface_set_value_fn g_iris_iosurface_set_value = NULL;

static void
iris_dec_resolve_iosurface_syms(void)
{
	g_iris_cvpb_get_iosurface = (iris_cvpb_get_iosurface_fn)dlsym(RTLD_DEFAULT,
	    "CVPixelBufferGetIOSurface");
	g_iris_iosurface_set_value = (iris_iosurface_set_value_fn)dlsym(RTLD_DEFAULT,
	    "IOSurfaceSetValue");
}

static void
iris_dec_mirror_iosurface_color_locked(const struct iris_vt_decoder *dec, CVPixelBufferRef pixbuf)
{
	pthread_once(&g_iris_iosurf_once, iris_dec_resolve_iosurface_syms);
	if (g_iris_cvpb_get_iosurface == NULL || g_iris_iosurface_set_value == NULL) {
		return;
	}
	void *surf = g_iris_cvpb_get_iosurface(pixbuf);
	if (surf == NULL) {
		return;
	}
	CFStringRef cp = NULL, tf = NULL, ym = NULL;
	iris_dec_resolve_color_strings_locked(dec, &cp, &tf, &ym);
	if (cp != NULL) {
		g_iris_iosurface_set_value(surf, CFSTR("IOSurfaceColorPrimaries"), cp);
	}
	if (tf != NULL) {
		g_iris_iosurface_set_value(surf, CFSTR("IOSurfaceTransferFunction"), tf);
	}
	if (ym != NULL) {
		g_iris_iosurface_set_value(surf, CFSTR("IOSurfaceYCbCrMatrix"), ym);
	}
}
#endif

static void
iris_dec_attach_color_meta_locked(const struct iris_vt_decoder *dec, CVPixelBufferRef pixbuf)
{
	if (dec == NULL || pixbuf == NULL) {
		return;
	}
#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_DEC_W22_HOST_TEST)
	if (dec->color_attachments != NULL) {
		CVBufferSetAttachments(pixbuf, dec->color_attachments,
		    kCVAttachmentMode_ShouldPropagate);
#ifndef IRIS_VT_HOST_TEST
		iris_dec_mirror_iosurface_color_locked(dec, pixbuf);
#endif
		return;
	}
#endif
	CFStringRef cp = NULL, tf = NULL, ym = NULL;
	iris_dec_resolve_color_strings_locked(dec, &cp, &tf, &ym);
	if (cp != NULL) {
		CVBufferSetAttachment(pixbuf, CFSTR("CVImageBufferColorPrimaries"), cp,
		    kCVAttachmentMode_ShouldPropagate);
	}
	if (tf != NULL) {
		CVBufferSetAttachment(pixbuf, CFSTR("CVImageBufferTransferFunction"), tf,
		    kCVAttachmentMode_ShouldPropagate);
	}
	if (ym != NULL) {
		CVBufferSetAttachment(pixbuf, CFSTR("CVImageBufferYCbCrMatrix"), ym,
		    kCVAttachmentMode_ShouldPropagate);
	}
	if (dec->mastering_display != NULL) {
		CVBufferSetAttachment(pixbuf, CFSTR("MasteringDisplayColorVolume"),
		    dec->mastering_display, kCVAttachmentMode_ShouldPropagate);
	}
	if (dec->content_light_level != NULL) {
		CVBufferSetAttachment(pixbuf, CFSTR("ContentLightLevelInfo"),
		    dec->content_light_level, kCVAttachmentMode_ShouldPropagate);
	}
	CVBufferSetAttachment(pixbuf, CFSTR("CVImageBufferChromaLocationTopField"),
	    CFSTR("Left"), kCVAttachmentMode_ShouldPropagate);
	CVBufferSetAttachment(pixbuf, CFSTR("CVImageBufferChromaLocationBottomField"),
	    CFSTR("Left"), kCVAttachmentMode_ShouldPropagate);
#ifndef IRIS_VT_HOST_TEST
	iris_dec_mirror_iosurface_color_locked(dec, pixbuf);
#endif
}
#endif /* !IRIS_VT_HOST_TEST || IRIS_VT_DEC_W17_HOST_TEST */

static void
iris_dec_vt_finalize(CFTypeRef obj)
{
	struct iris_vt_decoder *dec = (struct iris_vt_decoder *)CMBaseObjectGetDerivedStorage(obj);
	if (dec == NULL) {
		return;
	}
	if (dec->lock_init) {
		pthread_mutex_lock(&dec->lock);
		dec->invalidated = true;
		pthread_mutex_unlock(&dec->lock);

		(void)iris_dec_async_stop_and_take_unlocked(dec, NULL);

		pthread_mutex_lock(&dec->lock);
		while (dec->active_emits > 0u && dec->cond_init) {
			pthread_cond_wait(&dec->emit_done_cond, &dec->lock);
		}
		iris_dec_close_hw_only_locked(dec);
#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_DEC_W17_HOST_TEST)
		iris_dec_release_color_meta_locked(dec);
#endif
		free(dec->param_annexb);
		dec->param_annexb = NULL;
		dec->param_annexb_len = 0;
		free(dec->annexb_buf);
		dec->annexb_buf = NULL;
		dec->annexb_cap = 0;
		free(dec->uv_bounce_buf);
		dec->uv_bounce_buf = NULL;
		dec->uv_bounce_cap = 0;
		pthread_mutex_unlock(&dec->lock);
		if (dec->async_sync_init) {
			pthread_cond_destroy(&dec->async_idle_cond);
			pthread_cond_destroy(&dec->async_cond);
			pthread_mutex_destroy(&dec->async_lock);
			dec->async_sync_init = false;
		}
		if (dec->cond_init) {
			pthread_cond_destroy(&dec->emit_done_cond);
			dec->cond_init = false;
		}
		pthread_mutex_destroy(&dec->lock);
		dec->lock_init = false;
	}
}

static CFStringRef
iris_dec_vt_copy_debug_description(CFTypeRef obj)
{
	struct iris_vt_decoder *dec = (struct iris_vt_decoder *)CMBaseObjectGetDerivedStorage(obj);
	return CFStringCreateWithFormat(kCFAllocatorDefault, NULL,
	    CFSTR("<RedwoodIrisDecoder %p sid=%u %ux%u %ubit decoded=%llu>"),
	    dec, dec ? dec->session_id : 0u, dec ? dec->width : 0u,
	    dec ? dec->height : 0u, dec ? (unsigned)dec->bit_depth : 0u,
	    dec ? (unsigned long long)dec->frames_decoded : 0ULL);
}

static OSStatus
iris_dec_vt_copy_property(CFTypeRef obj, CFStringRef key, CFAllocatorRef allocator, void *out_val)
{
	(void)allocator;
	if (key == NULL || out_val == NULL) {
		return paramErr;
	}
	if (CFEqual(key, CFSTR("UsingHardwareAcceleratedVideoDecoder")) ||
	    CFEqual(key, CFSTR("IsHardwareAccelerated"))) {
		*(CFTypeRef *)out_val = CFRetain(kCFBooleanTrue);
		return noErr;
	}
	if (CFEqual(key, CFSTR("DecoderID"))) {
		struct iris_vt_decoder *dec = obj != NULL ?
		    (struct iris_vt_decoder *)CMBaseObjectGetDerivedStorage(obj) : NULL;
		CFStringRef did = (dec != NULL && dec->iris_codec == IRIS_CODEC_HEVC) ?
		    CFSTR("com.redwood.videotoolbox.videodecoder.iris.hevc") :
		    CFSTR("com.redwood.videotoolbox.videodecoder.iris.avc");
		*(CFTypeRef *)out_val = CFRetain(did);
		return noErr;
	}
	if (CFEqual(key, CFSTR("RealTime")) ||
	    CFEqual(key, CFSTR("AllowFrameReordering"))) {
		*(CFTypeRef *)out_val = CFRetain(kCFBooleanTrue);
		return noErr;
	}
	return IRIS_DEC_CM_PROP_NOT_FOUND;
}

static OSStatus
iris_dec_vt_set_property(CFTypeRef obj, CFStringRef key, CFTypeRef val)
{
	(void)obj;
	(void)val;
	if (key == NULL) {
		return paramErr;
	}
	if (CFEqual(key, CFSTR("RealTime")) ||
	    CFEqual(key, CFSTR("MaximizePowerEfficiency")) ||
	    CFEqual(key, CFSTR("AllowFrameReordering")) ||
	    CFEqual(key, CFSTR("ThreadCount")) ||
	    CFEqual(key, CFSTR("ReducedResolutionDecode")) ||
	    CFEqual(key, CFSTR("FieldMode"))) {
		return noErr;
	}
	return IRIS_DEC_CM_PROP_NOT_SUPPORTED;
}

static OSStatus
iris_dec_vt_copy_supported_properties(CFTypeRef decoder, CFDictionaryRef *out_props)
{
	(void)decoder;
	if (out_props == NULL) {
		return paramErr;
	}
	CFDictionaryRef empty = CFDictionaryCreate(kCFAllocatorDefault, NULL, NULL, 0,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	const void *keys[5] = {
		CFSTR("UsingHardwareAcceleratedVideoDecoder"),
		CFSTR("DecoderID"),
		CFSTR("RealTime"),
		CFSTR("MaximizePowerEfficiency"),
		CFSTR("AllowFrameReordering"),
	};
	const void *vals[5] = { empty, empty, empty, empty, empty };
	*out_props = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 5,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (empty != NULL) {
		CFRelease(empty);
	}
	return *out_props != NULL ? noErr : memFullErr;
}

static CFDataRef
iris_dec_codec_config(CMFormatDescriptionRef format, uint32_t iris_codec)
{
	CFDictionaryRef atoms = (CFDictionaryRef)CMFormatDescriptionGetExtension(format,
	    kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms);
	if (atoms == NULL) {
		return NULL;
	}
	return (CFDataRef)CFDictionaryGetValue(atoms,
	    iris_codec == IRIS_CODEC_H264 ? CFSTR("avcC") : CFSTR("hvcC"));
}

static bool
iris_dec_format_full_range_ex(CMFormatDescriptionRef format, bool *explicit_out)
{
	if (explicit_out != NULL) {
		*explicit_out = false;
	}
	CFTypeRef fr = CMFormatDescriptionGetExtension(format,
	    kCMFormatDescriptionExtension_FullRangeVideo);
	if (fr != NULL && CFGetTypeID(fr) == CFBooleanGetTypeID()) {
		if (explicit_out != NULL) {
			*explicit_out = true;
		}
		return CFBooleanGetValue((CFBooleanRef)fr) ? true : false;
	}
	return false;
}

static inline bool
iris_dec_format_full_range(CMFormatDescriptionRef format)
{
	return iris_dec_format_full_range_ex(format, NULL);
}

/*
 * Compact colorimetry signature (SDR BT.709/BT.601 vs Display P3/DCI-P3/sRGB vs
 * HDR BT.2020 HLG/PQ, YCbCr matrix, and HDR10 mdcv/clli presence) so can_accept_format()
 * rejects same-resolution ABR color-space transitions and forces a clean reset_format().
 */
static uint32_t
iris_dec_format_color_sig(CMFormatDescriptionRef format)
{
	uint32_t sig = 0u;
	CFTypeRef cp = CMFormatDescriptionGetExtension(format, CFSTR("CVImageBufferColorPrimaries"));
	CFTypeRef tf = CMFormatDescriptionGetExtension(format, CFSTR("CVImageBufferTransferFunction"));
	CFTypeRef ym = CMFormatDescriptionGetExtension(format, CFSTR("CVImageBufferYCbCrMatrix"));
	CFTypeRef mdcv = CMFormatDescriptionGetExtension(format, CFSTR("MasteringDisplayColorVolume"));
	CFTypeRef clli = CMFormatDescriptionGetExtension(format, CFSTR("ContentLightLevelInfo"));

	if (cp != NULL) {
		if (CFEqual(cp, CFSTR("ITU_R_2020"))) sig |= IRIS_DEC_CSIG_PRIM_2020;
		else if (CFEqual(cp, CFSTR("P3_D65"))) sig |= IRIS_DEC_CSIG_PRIM_P3;
		else if (CFEqual(cp, CFSTR("DCI_P3"))) sig |= IRIS_DEC_CSIG_PRIM_DCI_P3;
		else if (CFEqual(cp, CFSTR("ITU_R_709_2"))) sig |= IRIS_DEC_CSIG_PRIM_709;
		else if (CFEqual(cp, CFSTR("SMPTE_C"))) sig |= IRIS_DEC_CSIG_PRIM_601_NTSC;
		else if (CFEqual(cp, CFSTR("EBU_3213"))) sig |= IRIS_DEC_CSIG_PRIM_601_PAL;
	}
	if (tf != NULL) {
		if (CFEqual(tf, CFSTR("ITU_R_2100_HLG")) || CFEqual(tf, CFSTR("ARIB_STD_B67"))) {
			sig |= IRIS_DEC_CSIG_TF_HLG;
		} else if (CFEqual(tf, CFSTR("SMPTE_ST_2084_PQ"))) {
			sig |= IRIS_DEC_CSIG_TF_PQ;
		} else if (CFEqual(tf, CFSTR("ITU_R_709_2"))) {
			sig |= IRIS_DEC_CSIG_TF_709;
		} else if (CFEqual(tf, CFSTR("IEC_sRGB")) || CFEqual(tf, CFSTR("sRGB"))) {
			sig |= IRIS_DEC_CSIG_TF_SRGB;
		} else if (CFEqual(tf, CFSTR("Linear"))) {
			sig |= IRIS_DEC_CSIG_TF_LINEAR;
		} else if (CFEqual(tf, CFSTR("SMPTE_240M_1995"))) {
			sig |= IRIS_DEC_CSIG_TF_240M;
		}
	}
	if (ym != NULL) {
		if (CFEqual(ym, CFSTR("ITU_R_2020"))) sig |= IRIS_DEC_CSIG_MAT_2020;
		else if (CFEqual(ym, CFSTR("ITU_R_709_2"))) sig |= IRIS_DEC_CSIG_MAT_709;
		else if (CFEqual(ym, CFSTR("ITU_R_601_4"))) sig |= IRIS_DEC_CSIG_MAT_601;
		else if (CFEqual(ym, CFSTR("SMPTE_240M_1995"))) sig |= IRIS_DEC_CSIG_MAT_240M;
	}
	if (mdcv != NULL &&
#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_DEC_W17_HOST_TEST)
	    CFGetTypeID(mdcv) == CFDataGetTypeID() &&
#endif
	    iris_dec_hdr_mdcv_len_valid((size_t)CFDataGetLength((CFDataRef)mdcv))) {
		sig |= IRIS_DEC_CSIG_HAS_MDCV;
	}
	if (clli != NULL &&
#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_DEC_W17_HOST_TEST)
	    CFGetTypeID(clli) == CFDataGetTypeID() &&
#endif
	    iris_dec_hdr_clli_len_valid((size_t)CFDataGetLength((CFDataRef)clli))) {
		sig |= IRIS_DEC_CSIG_HAS_CLLI;
	}
	return sig;
}

static OSStatus
iris_dec_configure_session_locked(struct iris_vt_decoder *dec, VTDecoderSessionRef session,
    CMVideoFormatDescriptionRef format_desc)
{
	if (session == NULL || format_desc == NULL) {
		return paramErr;
	}
	if (dec->invalidated) {
		return kVTVideoDecoderMalfunctionErr;
	}
	CMVideoDimensions dims = CMVideoFormatDescriptionGetDimensions(format_desc);
	/*
	 * SM8750 Iris VPU35 HW minimum is 96x96; additionally decline sub-128 tiny thumbnail /
	 * ambient keepalive loops (e.g. 160x90 AVPlayer loops) so Apple's lightweight SW decoder
	 * handles them at <0.1% CPU without thrashing VPU sessions, SMMU, or MC0 bandwidth.
	 */
	if (dims.width < 128 || dims.height < 128 || dims.width > 4096 || dims.height > 4096 ||
	    (dims.width & 1) != 0 || (dims.height & 1) != 0) {
		return kVTVideoDecoderUnsupportedDataFormatErr;
	}

	CFDataRef cfg = iris_dec_codec_config(format_desc, dec->iris_codec);
	uint8_t bit_depth = 8u;
	if (cfg != NULL) {
		const uint8_t *ptr = CFDataGetBytePtr(cfg);
		size_t len = (size_t)CFDataGetLength(cfg);
		if (dec->iris_codec == IRIS_CODEC_H264) {
			if (!iris_dec_avcc_profile_supported(ptr, len)) {
				return kVTVideoDecoderUnsupportedDataFormatErr;
			}
		} else {
			if (!iris_dec_hvcc_format_supported(ptr, len, iris_dec_p010_allowed(), &bit_depth)) {
				return kVTVideoDecoderUnsupportedDataFormatErr;
			}
		}
	}

	if (dec->param_annexb == NULL) {
		dec->param_annexb = (uint8_t *)malloc(IRIS_DEC_PARAM_CAP);
		if (dec->param_annexb == NULL) {
			return memFullErr;
		}
	}
	dec->param_annexb_len = 0;
	dec->nal_len_size = 4u;

	if (cfg != NULL) {
		const uint8_t *ptr = CFDataGetBytePtr(cfg);
		size_t len = (size_t)CFDataGetLength(cfg);
		bool ok = (dec->iris_codec == IRIS_CODEC_H264) ?
		    iris_dec_parse_avcc(ptr, len, &dec->nal_len_size, dec->param_annexb,
		        IRIS_DEC_PARAM_CAP, &dec->param_annexb_len) :
		    iris_dec_parse_hvcc(ptr, len, &dec->nal_len_size, dec->param_annexb,
		        IRIS_DEC_PARAM_CAP, &dec->param_annexb_len);
		if (!ok) {
			return kVTVideoDecoderBadDataErr;
		}
	}

	if (dec->annexb_buf == NULL) {
		bool is_4k_frame = ((uint64_t)dims.width * (uint64_t)dims.height) >= (3840ULL * 2160ULL);
		dec->annexb_cap = is_4k_frame ? (1024u * 1024u) : (512u * 1024u);
		dec->annexb_buf = (uint8_t *)malloc(dec->annexb_cap);
		if (dec->annexb_buf == NULL) {
			dec->annexb_cap = 0;
			return memFullErr;
		}
	}

	/* Wave 22: preserve open /dev/redwood-iris fd across reset_format so kernel DMA pool hits. */
	iris_dec_close_hw_session_keep_fd_locked(dec);
	if (dec->invalidated) {
		iris_dec_close_hw_only_locked(dec);
		return kVTVideoDecoderMalfunctionErr;
	}
	if (dec->fd < 0) {
		dec->fd = iris_dec_sys_open(IRIS_DEC_DEVICE_PATH, O_RDWR | O_CLOEXEC);
		if (dec->fd < 0) {
			return kVTVideoDecoderMalfunctionErr;
		}
	}

	struct iris_vui_color_info vui;
	memset(&vui, 0, sizeof(vui));
	if (dec->param_annexb != NULL && dec->param_annexb_len > 0u) {
		(void)iris_dec_extract_annexb_sps_vui(dec->param_annexb, dec->param_annexb_len,
		    dec->iris_codec, &vui);
	}

	bool fr_explicit = false;
	bool full_range = iris_dec_format_full_range_ex(format_desc, &fr_explicit);
	if (!fr_explicit && vui.valid && vui.full_range_present) {
		full_range = vui.full_range;
	}
	uint32_t color_sig = iris_dec_merge_color_sig(iris_dec_format_color_sig(format_desc), &vui);
	uint32_t cs = iris_dec_classify_color_space(color_sig, bit_depth);
	bool open_10bit = (dec->iris_codec == IRIS_CODEC_HEVC && bit_depth == 10u);

	struct iris_session_params sp;
	memset(&sp, 0, sizeof(sp));
	sp.codec_type = dec->iris_codec;
	sp.width = (uint32_t)dims.width;
	sp.height = (uint32_t)dims.height;
	sp.domain = IRIS_DOMAIN_DECODER;
	sp.fps = 30u;
	sp.color_full_range = (vui.valid && vui.color_desc_present) ?
	    IRIS_COLOR_PACK_CICP(full_range ? 1u : 0u, cs, open_10bit ? 1u : 0u,
	        vui.primaries, vui.transfer, vui.matrix) :
	    IRIS_COLOR_PACK(full_range ? 1u : 0u, cs, open_10bit ? 1u : 0u);
	if (open_10bit) {
		sp.profile = IRIS_HEVC_PROFILE_MAIN10;
	}
	if (iris_dec_sys_ioctl(dec->fd, IRIS_IOC_OPEN_SESSION, &sp) != 0 || sp.session_id == 0) {
		int err = errno;
		iris_dec_close_hw_session(dec);
		if (err == EOPNOTSUPP) {
			return kVTVideoDecoderUnsupportedDataFormatErr;
		}
		if (err == EBUSY || err == EAGAIN) {
			return kVTVideoDecoderNotAvailableNowErr;
		}
		if (err == ENOMEM) {
			return memFullErr;
		}
		return kVTVideoDecoderMalfunctionErr;
	}

	dec->session_id = sp.session_id;
	dec->width = (uint32_t)dims.width;
	dec->height = (uint32_t)dims.height;
	dec->bit_depth = bit_depth;
	dec->full_range = full_range;
	dec->open_color_flags = sp.color_full_range;
	dec->sync_decode_order = false;
	dec->color_sig = color_sig;
	dec->vui_color = vui;
	dec->sent_params = false;
	dec->session = session;
	dec->ioctl_error_reported = false;
	dec->consec_eio = 0u;
	memset(dec->dropped_sync_tags, 0, sizeof(dec->dropped_sync_tags));
	dec->dropped_sync_head = 0u;
	dec->sync_drop_logged = false;
	iris_dec_bframe_guard_init(&dec->bframe_guard);
#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_DEC_W17_HOST_TEST)
	iris_dec_capture_color_meta_locked(dec, format_desc);
#endif

	int32_t fmt_val;
	if (bit_depth == 10u) {
		fmt_val = full_range ?
		    (int32_t)kCVPixelFormatType_420YpCbCr10BiPlanarFullRange :
		    (int32_t)kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange;
	} else {
		fmt_val = full_range ?
		    (int32_t)kCVPixelFormatType_420YpCbCr8BiPlanarFullRange :
		    (int32_t)kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
	}
	int32_t w_val = dims.width;
	int32_t h_val = dims.height;
	int32_t align_val = (bit_depth == 10u) ? 256 : 128;
	CFNumberRef cf_fmt = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &fmt_val);
	CFNumberRef cf_w = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &w_val);
	CFNumberRef cf_h = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &h_val);
	CFNumberRef cf_align = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &align_val);
	CFDictionaryRef iosurf_props = CFDictionaryCreate(kCFAllocatorDefault, NULL, NULL, 0,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	OSStatus attr_err = memFullErr;
	if (cf_fmt != NULL && cf_w != NULL && cf_h != NULL) {
		const void *pkeys[5];
		const void *pvals[5];
		CFIndex nkeys = 0;
		pkeys[nkeys] = kCVPixelBufferPixelFormatTypeKey; pvals[nkeys++] = cf_fmt;
		pkeys[nkeys] = kCVPixelBufferWidthKey;           pvals[nkeys++] = cf_w;
		pkeys[nkeys] = kCVPixelBufferHeightKey;          pvals[nkeys++] = cf_h;
		if (cf_align != NULL) {
			pkeys[nkeys] = IRIS_DEC_PB_ALIGN_KEY;
			pvals[nkeys++] = cf_align;
		}
		if (iosurf_props != NULL) {
			pkeys[nkeys] = kCVPixelBufferIOSurfacePropertiesKey;
			pvals[nkeys++] = iosurf_props;
		}
		CFDictionaryRef pb_attrs = CFDictionaryCreate(kCFAllocatorDefault, pkeys, pvals, nkeys,
		    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		if (pb_attrs != NULL) {
			attr_err = VTDecoderSessionSetPixelBufferAttributes(session, pb_attrs);
			CFRelease(pb_attrs);
		}
	}
	if (iosurf_props != NULL) CFRelease(iosurf_props);
	if (cf_align != NULL) CFRelease(cf_align);
	if (cf_h != NULL) CFRelease(cf_h);
	if (cf_w != NULL) CFRelease(cf_w);
	if (cf_fmt != NULL) CFRelease(cf_fmt);
	if (attr_err != noErr) {
		iris_dec_close_hw_session(dec);
#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_DEC_W17_HOST_TEST)
		iris_dec_release_color_meta_locked(dec);
#endif
	}
	return attr_err;
}

static OSStatus
iris_dec_vt_start_session(CFTypeRef decoder, VTDecoderSessionRef session,
    CMVideoFormatDescriptionRef format_desc)
{
	struct iris_vt_decoder *dec = (struct iris_vt_decoder *)CMBaseObjectGetDerivedStorage(decoder);
	if (dec == NULL || !dec->lock_init) {
		return paramErr;
	}
	iris_dec_async_drain_unlocked(dec);
	pthread_mutex_lock(&dec->lock);
	OSStatus status = iris_dec_configure_session_locked(dec, session, format_desc);
	if (status == noErr) {
		iris_dec_log("iris_vt_dec[%s:%d]: start ok sid=%u codec=%u %ux%u %ubit full=%u\n",
		    iris_dec_proc_name(), getpid(), dec->session_id, dec->iris_codec,
		    dec->width, dec->height, (unsigned)dec->bit_depth, dec->full_range ? 1u : 0u);
	} else {
		iris_dec_log("iris_vt_dec[%s:%d]: start err=%d codec=%u\n",
		    iris_dec_proc_name(), getpid(), (int)status, dec->iris_codec);
	}
	pthread_mutex_unlock(&dec->lock);
	return status;
}

static OSStatus
iris_dec_vt_reset_format(CFTypeRef decoder, VTDecoderSessionRef session,
    CMVideoFormatDescriptionRef format_desc)
{
	return iris_dec_vt_start_session(decoder, session, format_desc);
}

static Boolean
iris_dec_vt_can_accept_format(CFTypeRef decoder, CMFormatDescriptionRef new_format)
{
	struct iris_vt_decoder *dec = (struct iris_vt_decoder *)CMBaseObjectGetDerivedStorage(decoder);
	if (dec == NULL || !dec->lock_init || new_format == NULL) {
		return false;
	}
	pthread_mutex_lock(&dec->lock);
	bool accept = false;
	if (dec->invalidated || dec->fd < 0 || dec->session_id == 0) {
		goto out;
	}
	if (CMFormatDescriptionGetMediaSubType(new_format) != dec->codec) {
		goto out;
	}
	CMVideoDimensions dims = CMVideoFormatDescriptionGetDimensions((CMVideoFormatDescriptionRef)new_format);
	if ((uint32_t)dims.width != dec->width || (uint32_t)dims.height != dec->height) {
		goto out;
	}
	bool new_fr_explicit = false;
	bool new_full_range = iris_dec_format_full_range_ex(new_format, &new_fr_explicit);
	uint32_t new_cont_sig = iris_dec_format_color_sig(new_format);
	uint8_t new_depth = 8u;
	CFDataRef cfg = iris_dec_codec_config(new_format, dec->iris_codec);
	if (cfg != NULL) {
		const uint8_t *ptr = CFDataGetBytePtr(cfg);
		size_t len = (size_t)CFDataGetLength(cfg);
		if (dec->iris_codec == IRIS_CODEC_H264) {
			if (!iris_dec_avcc_profile_supported(ptr, len)) {
				goto out;
			}
		} else {
			if (!iris_dec_hvcc_format_supported(ptr, len, iris_dec_p010_allowed(), &new_depth) ||
			    new_depth != dec->bit_depth) {
				goto out;
			}
		}
		/*
		 * Reject same-resolution SPS/PPS/VPS or VUI colorimetry changes (e.g. HLS/DASH/ABR
		 * switches) so VideoToolbox calls reset_format() and refreshes dec->param_annexb cleanly.
		 */
		uint8_t *tmp_ps = (uint8_t *)malloc(IRIS_DEC_PARAM_CAP);
		if (tmp_ps == NULL) {
			goto out;
		}
		uint8_t new_nal_sz = 0;
		size_t new_ps_len = 0;
		bool parsed = (dec->iris_codec == IRIS_CODEC_H264) ?
		    iris_dec_parse_avcc(ptr, len, &new_nal_sz, tmp_ps, IRIS_DEC_PARAM_CAP, &new_ps_len) :
		    iris_dec_parse_hvcc(ptr, len, &new_nal_sz, tmp_ps, IRIS_DEC_PARAM_CAP, &new_ps_len);
		if (parsed && new_nal_sz == dec->nal_len_size && new_ps_len == dec->param_annexb_len &&
		    (new_ps_len == 0 ||
		     (dec->param_annexb != NULL && memcmp(tmp_ps, dec->param_annexb, new_ps_len) == 0))) {
			struct iris_vui_color_info new_vui;
			memset(&new_vui, 0, sizeof(new_vui));
			if (new_ps_len > 0u) {
				(void)iris_dec_extract_annexb_sps_vui(tmp_ps, new_ps_len, dec->iris_codec, &new_vui);
			}
			if (!new_fr_explicit && new_vui.valid && new_vui.full_range_present) {
				new_full_range = new_vui.full_range;
			}
			uint32_t new_sig = iris_dec_merge_color_sig(new_cont_sig, &new_vui);
			if (new_full_range == dec->full_range && new_sig == dec->color_sig) {
				accept = true;
			}
		}
		free(tmp_ps);
	} else {
		accept = (dec->param_annexb_len == 0 &&
		    new_full_range == dec->full_range && new_cont_sig == dec->color_sig);
	}
out:
	pthread_mutex_unlock(&dec->lock);
	return accept ? true : false;
}

static OSStatus
iris_dec_run_step_locked(struct iris_vt_decoder *dec, VTDecodeFrameRef alloc_frame_ref,
    const uint8_t *annexb, uint32_t annexb_len, uint64_t in_tag, uint32_t mode_flags,
    bool *out_emitted, bool *out_more_ready, bool *out_discarded)
{
	*out_emitted = false;
	if (out_more_ready != NULL) {
		*out_more_ready = false;
	}
	if (out_discarded != NULL) {
		*out_discarded = false;
	}

	CVPixelBufferRef pixbuf = NULL;
	OSStatus status = noErr;
	if (dec->cached_pixbuf != NULL) {
		pixbuf = dec->cached_pixbuf;
		dec->cached_pixbuf = NULL;
	} else {
		status = VTDecoderSessionCreatePixelBuffer(dec->session, alloc_frame_ref, &pixbuf);
		if (status != noErr || pixbuf == NULL) {
			return status != noErr ? status : kVTVideoDecoderMalfunctionErr;
		}
	}
	if (CVPixelBufferLockBaseAddress(pixbuf, 0) != kCVReturnSuccess) {
		CFRelease(pixbuf);
		return kVTVideoDecoderMalfunctionErr;
	}

	void *y_base = CVPixelBufferGetBaseAddressOfPlane(pixbuf, 0);
	void *uv_base = CVPixelBufferGetBaseAddressOfPlane(pixbuf, 1);
	size_t y_stride = CVPixelBufferGetBytesPerRowOfPlane(pixbuf, 0);
	size_t uv_stride = CVPixelBufferGetBytesPerRowOfPlane(pixbuf, 1);
	uint32_t row_bytes = dec->width * (dec->bit_depth == 10u ? 2u : 1u);
	uint32_t uv_rows = (dec->height + 1u) / 2u;

	bool planes_ok = true;
#ifndef IRIS_VT_HOST_TEST
	if (CVPixelBufferGetPlaneCount(pixbuf) < 2u ||
	    CVPixelBufferGetHeightOfPlane(pixbuf, 0) < (size_t)dec->height ||
	    CVPixelBufferGetHeightOfPlane(pixbuf, 1) < (size_t)uv_rows) {
		planes_ok = false;
	}
#endif
	if (!planes_ok || y_base == NULL || uv_base == NULL || y_base == uv_base ||
	    y_stride < row_bytes || uv_stride < row_bytes ||
	    y_stride > IRIS_DEC_MAX_PLANE_STRIDE || uv_stride > IRIS_DEC_MAX_PLANE_STRIDE ||
	    (dec->bit_depth == 10u && ((y_stride & 1u) != 0u || (uv_stride & 1u) != 0u)) ||
	    uv_rows == 0u || y_stride > SIZE_MAX / (size_t)uv_rows) {
		CVPixelBufferUnlockBaseAddress(pixbuf, 0);
		CFRelease(pixbuf);
		return kVTVideoDecoderMalfunctionErr;
	}

	bool use_uv_bounce = (uv_stride != y_stride);
	uint64_t uv_dst_addr = (uint64_t)(uintptr_t)uv_base;
	if (use_uv_bounce) {
		size_t need_uv = y_stride * (size_t)uv_rows;
		if (need_uv > dec->uv_bounce_cap) {
			uint8_t *grown = (uint8_t *)realloc(dec->uv_bounce_buf, need_uv);
			if (grown == NULL) {
				CVPixelBufferUnlockBaseAddress(pixbuf, 0);
				CFRelease(pixbuf);
				return memFullErr;
			}
			dec->uv_bounce_buf = grown;
			dec->uv_bounce_cap = need_uv;
		}
		uv_dst_addr = (uint64_t)(uintptr_t)dec->uv_bounce_buf;
	}

	struct iris_decode_frame req;
	memset(&req, 0, sizeof(req));
	req.session_id = dec->session_id;
	req.input_user_addr = (uint64_t)(uintptr_t)annexb;
	req.input_len = annexb_len;
	req.in_tag = in_tag;
	req.out_user_y = (uint64_t)(uintptr_t)y_base;
	req.out_user_uv = uv_dst_addr;
	req.out_stride = (uint32_t)y_stride;
	req.flags = mode_flags;

	int rc = iris_dec_sys_ioctl(dec->fd, IRIS_IOC_DECODE_FRAME, &req);
	int ioctl_error = rc != 0 ? errno : 0;

	if (rc == 0 && use_uv_bounce && (req.flags & IRIS_FRAME_DECODED) != 0) {
		uint8_t *dst_uv = (uint8_t *)uv_base;
		for (uint32_t r = 0; r < uv_rows; r++) {
			memcpy(dst_uv + (size_t)r * uv_stride,
			    dec->uv_bounce_buf + (size_t)r * y_stride, row_bytes);
		}
	}

	CVPixelBufferUnlockBaseAddress(pixbuf, 0);
	if (rc != 0) {
		if (!dec->ioctl_error_reported) {
			dec->ioctl_error_reported = true;
			iris_dec_log("iris_vt_dec[%d]: ioctl failed sid=%u mode=0x%x tag=%llu bytes=%u errno=%d\n",
			    getpid(), dec->session_id, mode_flags, (unsigned long long)in_tag,
			    annexb_len, ioctl_error);
		}
		CFRelease(pixbuf);
		if (iris_dec_errno_is_terminal(ioctl_error)) {
			/* Immediately tear down HW session & close fd so dma_live=0 & rpmh_active=0. */
			iris_dec_teardown_hw_keep_vt_session_locked(dec, true);
			return kVTVideoDecoderMalfunctionErr;
		}
		if (ioctl_error == EIO) {
			dec->consec_eio++;
			if (dec->consec_eio >= 2u) {
				/* Persistent kernel session error (e.g. HFI_SESSION_ERROR): release HW slot now. */
				iris_dec_teardown_hw_keep_vt_session_locked(dec, true);
				return kVTVideoDecoderMalfunctionErr;
			}
		} else {
			dec->consec_eio = 0u;
		}
		return ioctl_error == EOPNOTSUPP ?
		    kVTVideoDecoderUnsupportedDataFormatErr : kVTVideoDecoderBadDataErr;
	}
	dec->consec_eio = 0u;

	if (out_more_ready != NULL) {
		*out_more_ready = (req.flags & IRIS_FRAME_MORE_READY) != 0;
	}

	bool decoded = (req.flags & IRIS_FRAME_DECODED) != 0;
	bool corrupt = (req.flags & IRIS_FRAME_CORRUPT) != 0;
	if (decoded || corrupt) {
		if (decoded && corrupt) {
			CFRelease(pixbuf);
			return kVTVideoDecoderMalfunctionErr;
		}
		bool out_pts_valid = false;
		int64_t out_pts_ns = 0;
		VTDecodeFrameRef target_ref = iris_dec_pending_pop_ex(dec, req.out_tag,
		    &out_pts_valid, &out_pts_ns);
		if (target_ref == NULL) {
			if (iris_dec_dropped_sync_consume_locked(dec, req.out_tag)) {
				if (out_discarded != NULL) {
					*out_discarded = true;
				}
				if (!dec->invalidated && dec->cached_pixbuf == NULL) {
					dec->cached_pixbuf = pixbuf;
				} else {
					CFRelease(pixbuf);
				}
				return noErr;
			}
			iris_dec_bframe_guard_on_unmatched(&dec->bframe_guard);
			iris_dec_log("iris_vt_dec[%d]: unmatched out_tag=%llu sid=%u flags=0x%x\n",
			    getpid(), (unsigned long long)req.out_tag, dec->session_id, req.flags);
			CFRelease(pixbuf);
			return kVTVideoDecoderMalfunctionErr;
		}
		iris_dec_bframe_guard_on_emit(&dec->bframe_guard, out_pts_valid, out_pts_ns, corrupt);
		if (decoded) {
			dec->frames_decoded++;
#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_DEC_W17_HOST_TEST)
			iris_dec_attach_color_meta_locked(dec, pixbuf);
#endif
		}
		status = iris_dec_emit_unlocked(dec, target_ref,
		    corrupt ? kVTVideoDecoderBadDataErr : noErr,
		    corrupt ? kVTDecodeInfo_FrameDropped : 0,
		    corrupt ? NULL : pixbuf);
		*out_emitted = true;
		CFRelease(pixbuf);
		return status;
	}
	/* Wave 22: cache unused pixelbuffer (NEED_MORE / empty DRAIN / POLL) to avoid IOSurface churn. */
	if (!dec->invalidated && dec->cached_pixbuf == NULL) {
		dec->cached_pixbuf = pixbuf;
	} else {
		CFRelease(pixbuf);
	}
	return status;
}

static bool
iris_dec_sample_is_sync(CMSampleBufferRef sample_buf)
{
	CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sample_buf, false);
	if (attachments == NULL || CFArrayGetCount(attachments) == 0) {
		return true;
	}
	CFDictionaryRef dict = (CFDictionaryRef)CFArrayGetValueAtIndex(attachments, 0);
	if (dict == NULL) {
		return true;
	}
	CFBooleanRef not_sync = (CFBooleanRef)CFDictionaryGetValue(dict, kCMSampleAttachmentKey_NotSync);
	return not_sync == NULL || !CFBooleanGetValue(not_sync);
}

static bool
iris_dec_reopen_decode_order_locked(struct iris_vt_decoder *dec)
{
	if (dec == NULL || dec->fd < 0 || dec->session_id == 0 || dec->sync_decode_order) {
		return false;
	}
	uint32_t old_sid = dec->session_id;
	(void)iris_dec_sys_ioctl(dec->fd, IRIS_IOC_CLOSE_SESSION, &old_sid);
	dec->session_id = 0;

	struct iris_session_params sp;
	memset(&sp, 0, sizeof(sp));
	sp.codec_type = dec->iris_codec;
	sp.width = dec->width;
	sp.height = dec->height;
	sp.domain = IRIS_DOMAIN_DECODER;
	sp.fps = 30u;
	sp.color_full_range = dec->open_color_flags | IRIS_DEC_FLAG_DECODE_ORDER;
	if (dec->iris_codec == IRIS_CODEC_HEVC && dec->bit_depth == 10u) {
		sp.profile = IRIS_HEVC_PROFILE_MAIN10;
	}
	if (iris_dec_sys_ioctl(dec->fd, IRIS_IOC_OPEN_SESSION, &sp) != 0 || sp.session_id == 0) {
		return false;
	}
	dec->session_id = sp.session_id;
	dec->sync_decode_order = true;
	dec->sent_params = false;
	return true;
}

static OSStatus
iris_dec_execute_prepared_locked(struct iris_vt_decoder *dec, VTDecodeFrameRef frame_ref,
    const uint8_t *submit_buf, size_t annexb_len, bool prepend,
    bool pts_valid, int64_t pts_ns, bool dts_valid, int64_t dts_ns,
    bool is_sync, VTDecodeInfoFlags *info_flags_out)
{
	OSStatus status = noErr;

	if (dec->invalidated || dec->fd < 0 || dec->session_id == 0 || dec->session == NULL) {
		status = kVTVideoDecoderMalfunctionErr;
		(void)iris_dec_emit_unlocked(dec, frame_ref, status, kVTDecodeInfo_FrameDropped, NULL);
		if (info_flags_out != NULL) {
			*info_flags_out |= kVTDecodeInfo_FrameDropped;
		}
		return status;
	}

	/*
	 * Synchronous VideoToolbox callers (decodeFlags & 1 == 0) cannot hold deferred
	 * B-frame reorder frames across calls because Apple 23G90 _dsrxpc_DecodeFrameCommon
	 * removes PendingList entries immediately on return. Before submitting frame 0 on
	 * a sync session, switch the HW session to HFI_PROP_DECODE_ORDER_OUTPUT=1 (preserving
	 * the open fd so kernel Wave-22 DMA pools hit) so frame 0 emits 1-in-1-out with 0 drops,
	 * while async callers keep HFI_PROP_DECODE_ORDER_OUTPUT=0 (exact display/POC order).
	 */
	if (is_sync && !dec->sync_decode_order && !dec->sent_params &&
	    dec->frames_decoded == 0ULL && !iris_dec_pending_any(dec)) {
		if (!iris_dec_reopen_decode_order_locked(dec)) {
			status = kVTVideoDecoderMalfunctionErr;
			(void)iris_dec_emit_unlocked(dec, frame_ref, status, kVTDecodeInfo_FrameDropped, NULL);
			if (info_flags_out != NULL) {
				*info_flags_out |= kVTDecodeInfo_FrameDropped;
			}
			return status;
		}
	}

	uint64_t tag = ++dec->next_tag;
	if (tag == 0u) {
		tag = ++dec->next_tag;
	}
	if (!iris_dec_pending_push_ex(dec, tag, frame_ref, pts_valid, pts_ns)) {
		status = kVTVideoDecoderMalfunctionErr;
		(void)iris_dec_emit_unlocked(dec, frame_ref, status, kVTDecodeInfo_FrameDropped, NULL);
		if (info_flags_out != NULL) {
			*info_flags_out |= kVTDecodeInfo_FrameDropped;
		}
		return status;
	}
	iris_dec_bframe_guard_on_submit(&dec->bframe_guard, pts_valid, pts_ns, dts_valid, dts_ns);

	bool emitted = false;
	bool more_ready = false;
	bool discarded = false;
	status = iris_dec_run_step_locked(dec, frame_ref, submit_buf, (uint32_t)annexb_len,
	    tag, is_sync ? IRIS_FRAME_SYNC : 0u, &emitted, &more_ready, &discarded);
	if (status != noErr) {
		bool fatal = (status == kVTVideoDecoderMalfunctionErr || dec->session_id == 0);
		if (iris_dec_pending_pop(dec, tag) != NULL) {
			iris_dec_bframe_guard_on_abort(&dec->bframe_guard, 1u);
			if (fatal) {
				iris_dec_pending_abort_all(dec, status);
			}
			(void)iris_dec_emit_unlocked(dec, frame_ref, status, kVTDecodeInfo_FrameDropped, NULL);
			if (info_flags_out != NULL) {
				*info_flags_out |= kVTDecodeInfo_FrameDropped;
			}
			return status;
		}
		if (fatal) {
			iris_dec_pending_abort_all(dec, status);
		}
		return status;
	}
	if (prepend) {
		dec->sent_params = true;
	}

	/* Only poll again when the kernel reports additional ready frame(s) in its FIFO. */
	while ((emitted || discarded) && more_ready && !dec->invalidated && dec->fd >= 0 &&
	    dec->session_id != 0 && dec->session != NULL && iris_dec_pending_any(dec)) {
		VTDecodeFrameRef poll_ref = iris_dec_pending_first_ref_locked(dec);
		if (poll_ref == NULL) {
			break;
		}
		emitted = false;
		more_ready = false;
		discarded = false;
		status = iris_dec_run_step_locked(dec, poll_ref, NULL, 0u, 0u, IRIS_FRAME_POLL,
		    &emitted, &more_ready, &discarded);
		if (status != noErr) {
			iris_dec_pending_abort_all(dec, status);
			break;
		}
	}

	/*
	 * 23G90 VideoToolbox synchronous contract guard (decodeFlags & 1 == 0):
	 * _dsrxpc_DecodeFrameCommon removes PendingList entries immediately upon 'decr'
	 * whenever decodeFlags & kVTDecodeFrame_EnableAsynchronousDecompression == 0.
	 * Emitting a deferred frame_ref on a later call triggers client -18004 (skipping
	 * 'ecrv') and deadlocks _DecompressionOutputCallback on FigSemaphoreWaitRelative.
	 * Poll non-destructively first; if still buffered, emit FrameDropped before returning
	 * and record tag in dropped_sync_tags so the late HW output is discarded silently.
	 */
	if (is_sync && status == noErr && !dec->invalidated &&
	    iris_dec_pending_contains_locked(dec, tag)) {
		uint32_t empty_polls = 0u;
		for (uint32_t pstep = 0u; pstep < IRIS_DEC_PENDING_MAX + 8u; pstep++) {
			if (dec->invalidated || dec->fd < 0 || dec->session_id == 0 ||
			    dec->session == NULL || !iris_dec_pending_contains_locked(dec, tag)) {
				break;
			}
			VTDecodeFrameRef poll_ref = iris_dec_pending_first_ref_locked(dec);
			if (poll_ref == NULL) {
				break;
			}
			emitted = false;
			more_ready = false;
			discarded = false;
			OSStatus pst = iris_dec_run_step_locked(dec, poll_ref, NULL, 0u, 0u,
			    IRIS_FRAME_POLL, &emitted, &more_ready, &discarded);
			if (pst != noErr) {
				status = pst;
				iris_dec_pending_abort_all(dec, status);
				break;
			}
			if (!iris_dec_pending_contains_locked(dec, tag)) {
				break;
			}
			if (emitted || discarded) {
				empty_polls = 0u;
				continue;
			}
			if (++empty_polls >= 5u) {
				break;
			}
#ifndef IRIS_VT_HOST_TEST
			usleep(2000u);
#endif
		}
		if (status == noErr && !dec->invalidated &&
		    iris_dec_pending_contains_locked(dec, tag)) {
			VTDecodeFrameRef stale_ref = iris_dec_pending_pop(dec, tag);
			if (stale_ref != NULL) {
				iris_dec_bframe_guard_on_abort(&dec->bframe_guard, 1u);
				iris_dec_dropped_sync_record_locked(dec, tag);
				if (!dec->sync_drop_logged) {
					dec->sync_drop_logged = true;
					iris_dec_log("iris_vt_dec[%s:%d]: sync NEED_MORE drop tag=%llu sid=%u\n",
					    iris_dec_proc_name(), getpid(), (unsigned long long)tag,
					    dec->session_id);
				}
				if (info_flags_out != NULL) {
					*info_flags_out |= kVTDecodeInfo_FrameDropped;
				}
				(void)iris_dec_emit_unlocked(dec, stale_ref, noErr,
				    kVTDecodeInfo_FrameDropped, NULL);
			}
		}
	}

	return status;
}

static void *
iris_dec_worker_main(void *arg)
{
	struct iris_vt_decoder *dec = (struct iris_vt_decoder *)arg;
#ifndef IRIS_VT_HOST_TEST
	(void)pthread_setname_np("redwood.iris.vdec");
#endif
	for (;;) {
		struct iris_dec_async_job job;
		memset(&job, 0, sizeof(job));

		pthread_mutex_lock(&dec->async_lock);
		while (!dec->async_stop && dec->async_count == 0u) {
			pthread_cond_wait(&dec->async_cond, &dec->async_lock);
		}
		if (dec->async_stop) {
			dec->async_busy = false;
			pthread_cond_broadcast(&dec->async_idle_cond);
			pthread_mutex_unlock(&dec->async_lock);
			break;
		}
		job = dec->async_q[dec->async_head];
		memset(&dec->async_q[dec->async_head], 0, sizeof(dec->async_q[dec->async_head]));
		dec->async_head = (dec->async_head + 1u) % IRIS_DEC_ASYNC_Q_MAX;
		dec->async_count--;
		dec->async_busy = true;
		dec->async_inflight_ref = job.frame_ref;
		pthread_cond_broadcast(&dec->async_cond);
		pthread_mutex_unlock(&dec->async_lock);

		bool handled = false;
		pthread_mutex_lock(&dec->lock);
		if (!dec->invalidated) {
			handled = true;
			(void)iris_dec_execute_prepared_locked(dec, job.frame_ref,
			    job.annexb, job.annexb_len, job.prepend,
			    job.pts_valid, job.pts_ns, job.dts_valid, job.dts_ns,
			    false, NULL);
		}
		pthread_mutex_unlock(&dec->lock);
		free(job.annexb);

		pthread_mutex_lock(&dec->async_lock);
		if (handled) {
			dec->async_inflight_ref = NULL;
		}
		dec->async_busy = false;
		if (dec->async_count == 0u || dec->async_stop) {
			pthread_cond_broadcast(&dec->async_idle_cond);
		}
		pthread_mutex_unlock(&dec->async_lock);
	}
	return NULL;
}

static OSStatus
iris_dec_vt_decode_frame(CFTypeRef decoder, VTDecodeFrameRef frame_ref,
    CMSampleBufferRef sample_buf, VTDecodeFrameFlags decode_flags,
    VTDecodeInfoFlags *info_flags_out)
{
	if (info_flags_out != NULL) {
		*info_flags_out = 0;
	}
	struct iris_vt_decoder *dec = (struct iris_vt_decoder *)CMBaseObjectGetDerivedStorage(decoder);
	if (dec == NULL || !dec->lock_init || frame_ref == NULL) {
		return paramErr;
	}

	bool is_async = ((decode_flags & IRIS_DEC_FLAG_ASYNC) != 0u) && dec->async_sync_init;
	if (!is_async) {
		/* Preserve strict FIFO ordering if a synchronous call follows queued async frames. */
		iris_dec_async_drain_unlocked(dec);
	}

	OSStatus status = noErr;
	pthread_mutex_lock(&dec->lock);
	if (sample_buf == NULL) {
		status = paramErr;
		goto failed;
	}
	CMBlockBufferRef block = CMSampleBufferGetDataBuffer(sample_buf);
	size_t sample_len = block != NULL ? CMBlockBufferGetDataLength(block) : 0;
	if (block == NULL || sample_len == 0 || sample_len > IRIS_DEC_BITSTREAM_CAP) {
		status = kVTVideoDecoderBadDataErr;
		goto failed;
	}
	if (dec->invalidated || dec->fd < 0 || dec->session_id == 0 || dec->session == NULL) {
		status = kVTVideoDecoderMalfunctionErr;
		goto failed;
	}

	char *contig_ptr = NULL;
	size_t len_at_off = 0, total_len = 0;
	uint8_t *heap_copy = NULL;
	const uint8_t *raw_src = NULL;
	if (CMBlockBufferGetDataPointer(block, 0, &len_at_off, &total_len, &contig_ptr) == kCMBlockBufferNoErr &&
	    contig_ptr != NULL && len_at_off == sample_len) {
		raw_src = (const uint8_t *)contig_ptr;
	} else {
		heap_copy = (uint8_t *)malloc(sample_len);
		if (heap_copy == NULL) {
			status = memFullErr;
			goto failed;
		}
		if (CMBlockBufferCopyDataBytes(block, 0, sample_len, heap_copy) != kCMBlockBufferNoErr) {
			free(heap_copy);
			status = kVTVideoDecoderBadDataErr;
			goto failed;
		}
		raw_src = heap_copy;
	}

	const uint8_t *submit_buf = NULL;
	size_t annexb_len = 0;
	bool prepend = false;
	if (dec->nal_len_size == 4u && dec->param_annexb_len <= IRIS_DEC_BITSTREAM_CAP &&
	    sample_len <= IRIS_DEC_BITSTREAM_CAP - dec->param_annexb_len) {
		/* Wave 22 fast single-pass path for 4-byte length-prefixed AVCC/HVCC samples. */
		size_t headroom = dec->param_annexb_len;
		size_t needed_fast = headroom + sample_len;
		if (needed_fast > dec->annexb_cap) {
			size_t new_cap = dec->annexb_cap > 0 ? dec->annexb_cap : (512u * 1024u);
			while (new_cap < needed_fast) {
				new_cap = new_cap <= IRIS_DEC_BITSTREAM_CAP / 2u ?
				    (new_cap * 2u) : IRIS_DEC_BITSTREAM_CAP;
			}
			uint8_t *grown = (uint8_t *)realloc(dec->annexb_buf, new_cap);
			if (grown == NULL) {
				free(heap_copy);
				status = memFullErr;
				goto failed;
			}
			dec->annexb_buf = grown;
			dec->annexb_cap = new_cap;
		}
		size_t sample_annexb_bytes = 0;
		bool has_idr = false;
		bool conv_ok = iris_dec_convert_sample_4b_fast(raw_src, sample_len, dec->iris_codec,
		    dec->annexb_buf + headroom, dec->annexb_cap - headroom,
		    &sample_annexb_bytes, &has_idr);
		free(heap_copy);
		if (!conv_ok || sample_annexb_bytes == 0) {
			status = kVTVideoDecoderBadDataErr;
			goto failed;
		}
		prepend = !dec->sent_params || has_idr || iris_dec_sample_is_sync(sample_buf);
		if (prepend && headroom > 0u && dec->param_annexb != NULL) {
			memcpy(dec->annexb_buf, dec->param_annexb, headroom);
			submit_buf = dec->annexb_buf;
			annexb_len = headroom + sample_annexb_bytes;
		} else {
			submit_buf = dec->annexb_buf + headroom;
			annexb_len = sample_annexb_bytes;
		}
		if (annexb_len > IRIS_DEC_BITSTREAM_CAP) {
			status = kVTVideoDecoderBadDataErr;
			goto failed;
		}
	} else {
		size_t sample_annexb_bytes = 0;
		bool has_idr = false;
		if (!iris_dec_scan_sample(raw_src, sample_len, dec->nal_len_size, dec->iris_codec,
		    &sample_annexb_bytes, &has_idr)) {
			free(heap_copy);
			status = kVTVideoDecoderBadDataErr;
			goto failed;
		}

		prepend = !dec->sent_params || has_idr || iris_dec_sample_is_sync(sample_buf);
		size_t prefix_len = prepend ? dec->param_annexb_len : 0u;
		if (sample_annexb_bytes > IRIS_DEC_BITSTREAM_CAP ||
		    prefix_len > IRIS_DEC_BITSTREAM_CAP - sample_annexb_bytes) {
			free(heap_copy);
			status = kVTVideoDecoderBadDataErr;
			goto failed;
		}
		size_t needed = sample_annexb_bytes + prefix_len;
		if (needed > dec->annexb_cap) {
			size_t new_cap = dec->annexb_cap > 0 ? dec->annexb_cap : (512u * 1024u);
			while (new_cap < needed) {
				new_cap = new_cap <= IRIS_DEC_BITSTREAM_CAP / 2u ?
				    (new_cap * 2u) : IRIS_DEC_BITSTREAM_CAP;
			}
			uint8_t *grown = (uint8_t *)realloc(dec->annexb_buf, new_cap);
			if (grown == NULL) {
				free(heap_copy);
				status = memFullErr;
				goto failed;
			}
			dec->annexb_buf = grown;
			dec->annexb_cap = new_cap;
		}

		bool conv_ok = iris_dec_convert_sample_to_annexb(raw_src, sample_len, dec->nal_len_size,
		    prepend ? dec->param_annexb : NULL, prefix_len,
		    dec->annexb_buf, dec->annexb_cap, &annexb_len);
		free(heap_copy);
		if (!conv_ok || annexb_len == 0 || annexb_len > IRIS_DEC_BITSTREAM_CAP) {
			status = kVTVideoDecoderBadDataErr;
			goto failed;
		}
		submit_buf = dec->annexb_buf;
	}

	/* In-band SPS VUI fallback when container avcC/hvcC omitted SPS (e.g. Annex-B / WebRTC). */
	if (dec->param_annexb_len == 0u && !dec->vui_color.valid && submit_buf != NULL && annexb_len >= 6u) {
		struct iris_vui_color_info ib_vui;
		if (iris_dec_extract_annexb_sps_vui(submit_buf, annexb_len, dec->iris_codec, &ib_vui)) {
			dec->vui_color = ib_vui;
			dec->color_sig = iris_dec_merge_color_sig(dec->color_sig, &ib_vui);
#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_DEC_W22_HOST_TEST)
			iris_dec_rebuild_color_attachments_locked(dec);
#endif
		}
	}

	bool pts_valid = false;
	int64_t pts_ns = 0;
	bool dts_valid = false;
	int64_t dts_ns = 0;
#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_DEC_W17_HOST_TEST)
	CMTime cm_pts = CMSampleBufferGetPresentationTimeStamp(sample_buf);
	if (CMTIME_IS_NUMERIC(cm_pts)) {
		pts_valid = iris_dec_time_to_ns_i64(cm_pts.value, cm_pts.timescale, &pts_ns);
	}
	CMTime cm_dts = CMSampleBufferGetDecodeTimeStamp(sample_buf);
	if (CMTIME_IS_NUMERIC(cm_dts)) {
		dts_valid = iris_dec_time_to_ns_i64(cm_dts.value, cm_dts.timescale, &dts_ns);
	}
#endif

	if (is_async) {
		uint8_t *job_buf = (uint8_t *)malloc(annexb_len);
		if (job_buf == NULL) {
			status = memFullErr;
			goto failed;
		}
		memcpy(job_buf, submit_buf, annexb_len);
		pthread_mutex_unlock(&dec->lock);

		pthread_mutex_lock(&dec->async_lock);
		if (dec->async_stop) {
			pthread_mutex_unlock(&dec->async_lock);
			free(job_buf);
			if (info_flags_out != NULL) {
				*info_flags_out |= kVTDecodeInfo_FrameDropped;
			}
			return kVTVideoDecoderMalfunctionErr;
		}
		if (!dec->async_started) {
			if (pthread_create(&dec->async_thread, NULL, iris_dec_worker_main, dec) != 0) {
				pthread_mutex_unlock(&dec->async_lock);
				free(job_buf);
				pthread_mutex_lock(&dec->lock);
				status = memFullErr;
				goto failed;
			}
			dec->async_started = true;
		}
		if (dec->async_count >= IRIS_DEC_ASYNC_Q_MAX) {
			struct timespec ts;
			memset(&ts, 0, sizeof(ts));
			(void)clock_gettime(CLOCK_REALTIME, &ts);
			long add_ns = (long)IRIS_DEC_ASYNC_ENQUEUE_WAIT_MS * 1000000L;
			ts.tv_sec += (ts.tv_nsec + add_ns) / 1000000000L;
			ts.tv_nsec = (ts.tv_nsec + add_ns) % 1000000000L;
			while (!dec->async_stop && dec->async_count >= IRIS_DEC_ASYNC_Q_MAX) {
				if (pthread_cond_timedwait(&dec->async_cond, &dec->async_lock, &ts) == ETIMEDOUT) {
					break;
				}
			}
		}
		if (dec->async_stop) {
			pthread_mutex_unlock(&dec->async_lock);
			free(job_buf);
			if (info_flags_out != NULL) {
				*info_flags_out |= kVTDecodeInfo_FrameDropped;
			}
			return kVTVideoDecoderMalfunctionErr;
		}
		if (dec->async_count >= IRIS_DEC_ASYNC_Q_MAX) {
			/*
			 * Backpressure guard: never call VTDecoderSessionEmitDecodedFrame synchronously
			 * on DecompressionSessionMessageQueue when worker is stalled on client PictQ.
			 * Returning non-zero lets _dsrxpc_DecodeFrameCommon emit the error client-side.
			 */
			pthread_mutex_unlock(&dec->async_lock);
			free(job_buf);
			if (info_flags_out != NULL) {
				*info_flags_out |= kVTDecodeInfo_FrameDropped;
			}
			return kVTVideoDecoderNotAvailableNowErr;
		}
		struct iris_dec_async_job *slot = &dec->async_q[dec->async_tail];
		slot->frame_ref = frame_ref;
		slot->annexb = job_buf;
		slot->annexb_len = annexb_len;
		slot->prepend = prepend;
		slot->pts_valid = pts_valid;
		slot->pts_ns = pts_ns;
		slot->dts_valid = dts_valid;
		slot->dts_ns = dts_ns;
		dec->async_tail = (dec->async_tail + 1u) % IRIS_DEC_ASYNC_Q_MAX;
		dec->async_count++;
		pthread_cond_broadcast(&dec->async_cond);
		pthread_mutex_unlock(&dec->async_lock);
		if (info_flags_out != NULL) {
			*info_flags_out |= IRIS_DEC_INFO_ASYNC;
		}
		return noErr;
	}

	status = iris_dec_execute_prepared_locked(dec, frame_ref, submit_buf, annexb_len, prepend,
	    pts_valid, pts_ns, dts_valid, dts_ns, true, info_flags_out);
	pthread_mutex_unlock(&dec->lock);
	return status;

failed:
	/* iOS 26 VideoToolbox requires EmitDecodedFrame even when decode_frame returns an error. */
	(void)iris_dec_emit_unlocked(dec, frame_ref, status, kVTDecodeInfo_FrameDropped, NULL);
	if (info_flags_out != NULL) {
		*info_flags_out |= kVTDecodeInfo_FrameDropped;
	}
	pthread_mutex_unlock(&dec->lock);
	return status;
}

static OSStatus
iris_dec_vt_finish_delayed_frames(CFTypeRef decoder)
{
	struct iris_vt_decoder *dec = (struct iris_vt_decoder *)CMBaseObjectGetDerivedStorage(decoder);
	if (dec == NULL || !dec->lock_init) {
		return paramErr;
	}
	iris_dec_async_drain_unlocked(dec);
	pthread_mutex_lock(&dec->lock);
	OSStatus status = noErr;
	if (!dec->invalidated && dec->fd >= 0 && dec->session_id != 0 && dec->session != NULL) {
		if (!iris_dec_pending_any(dec)) {
			/* AVPlayer invokes FinishDelayedFrames on idle/empty sessions; keep state intact. */
			pthread_mutex_unlock(&dec->lock);
			return noErr;
		}
		/*
		 * First attempt non-destructive POLL before HFI_CMD_DRAIN: in DECODE_ORDER_OUTPUT
		 * mode, an in-flight IDR/keyframe may still be finishing decode when AVPlayer calls
		 * FinishDelayedFrames() mid-GOP (e.g. Live Photo poster frame before P/B frames).
		 * Draining via POLL keeps the VPU DPB reference pictures intact, whereas HFI_CMD_DRAIN
		 * flushes DPB and causes subsequent P/B frames to error-conceal green.
		 */
		uint32_t empty_polls = 0u;
		for (uint32_t pstep = 0u; pstep < IRIS_DEC_PENDING_MAX + 8u; pstep++) {
			if (dec->invalidated || dec->fd < 0 || dec->session_id == 0 ||
			    dec->session == NULL || !iris_dec_pending_any(dec)) {
				break;
			}
			VTDecodeFrameRef poll_ref = iris_dec_pending_first_ref_locked(dec);
			if (poll_ref == NULL) {
				break;
			}
			bool emitted = false;
			bool more_ready = false;
			bool discarded = false;
			status = iris_dec_run_step_locked(dec, poll_ref, NULL, 0u, 0u,
			    IRIS_FRAME_POLL, &emitted, &more_ready, &discarded);
			if (status != noErr) {
				break;
			}
			if (emitted || discarded) {
				empty_polls = 0u;
				if (!iris_dec_pending_any(dec)) {
					pthread_mutex_unlock(&dec->lock);
					return noErr;
				}
				continue;
			}
			if (++empty_polls >= 5u) {
				break;
			}
#ifndef IRIS_VT_HOST_TEST
			usleep(2000u);
#endif
		}
		if (!dec->invalidated && status == noErr && !iris_dec_pending_any(dec)) {
			pthread_mutex_unlock(&dec->lock);
			return noErr;
		}
		bool drain_completed = false;
		for (uint32_t step = 0; status == noErr && step < IRIS_DEC_PENDING_MAX + IRIS_DEC_DROPPED_SYNC_MAX; step++) {
			if (dec->invalidated || dec->fd < 0 || dec->session_id == 0 || dec->session == NULL) {
				status = kVTVideoDecoderMalfunctionErr;
				break;
			}
			if (!iris_dec_pending_any(dec)) {
				break;
			}
			VTDecodeFrameRef drain_ref = iris_dec_pending_first_ref_locked(dec);
			if (drain_ref == NULL) {
				break;
			}
			bool emitted = false;
			bool discarded = false;
			status = iris_dec_run_step_locked(dec, drain_ref, NULL, 0u, 0u, IRIS_FRAME_DRAIN,
			    &emitted, NULL, &discarded);
			if (status != noErr || (!emitted && !discarded)) {
				if (status == noErr && !emitted && !discarded) {
					drain_completed = true;
				}
				break;
			}
		}
		if (!drain_completed && !dec->invalidated && dec->fd >= 0 && dec->session_id != 0) {
			uint32_t sid = dec->session_id;
			if (iris_dec_sys_ioctl(dec->fd, IRIS_IOC_FLUSH_SESSION, &sid) != 0) {
				int ferr = errno;
				if (status == noErr) {
					status = kVTVideoDecoderMalfunctionErr;
				}
				if (iris_dec_errno_is_terminal(ferr) || ferr == EIO) {
					iris_dec_teardown_hw_keep_vt_session_locked(dec, true);
				}
			}
			memset(dec->dropped_sync_tags, 0, sizeof(dec->dropped_sync_tags));
			dec->dropped_sync_head = 0u;
		}
		if (!dec->invalidated && iris_dec_pending_any(dec) && status == noErr) {
			status = kVTVideoDecoderMalfunctionErr;
		}
		if (!dec->invalidated) {
			iris_dec_pending_abort_all(dec, status);
		}
		dec->sent_params = false;
	} else if (!dec->invalidated && dec->session != NULL && iris_dec_pending_any(dec)) {
		status = kVTVideoDecoderMalfunctionErr;
		iris_dec_pending_abort_all(dec, status);
	}
	pthread_mutex_unlock(&dec->lock);
	return status;
}

static const struct iris_dec_cm_base_class g_iris_dec_cm_base_class = {
	.version = 1,
	.derived_storage_size = sizeof(struct iris_vt_decoder),
	.initialize = NULL,
	.invalidate = iris_dec_vt_invalidate,
	.finalize = iris_dec_vt_finalize,
	.copy_debug_description = iris_dec_vt_copy_debug_description,
	.copy_property = iris_dec_vt_copy_property,
	.set_property = iris_dec_vt_set_property,
	.equal = NULL,
	.hash = NULL,
};

static const struct iris_dec_vt_class g_iris_dec_vt_class = {
	.version = 2,
	.start_session = iris_dec_vt_start_session,
	.decode_frame = iris_dec_vt_decode_frame,
	.copy_supported_properties = iris_dec_vt_copy_supported_properties,
	.slot_20 = NULL,
	.slot_28 = NULL,
	.can_accept_format = iris_dec_vt_can_accept_format,
	.finish_delayed_frames = iris_dec_vt_finish_delayed_frames,
	.reset_format = iris_dec_vt_reset_format,
	.slot_48 = NULL,
};

static const struct iris_dec_cm_vtable g_iris_dec_vt_vtable = {
	.reserved = 0,
	.base_class = &g_iris_dec_cm_base_class,
	.derived_class = &g_iris_dec_vt_class,
};

static OSStatus
iris_dec_create_instance(CMVideoCodecType codec_type, CFAllocatorRef allocator, CFTypeRef *out_decoder)
{
	if (out_decoder == NULL) {
		return paramErr;
	}
	uint32_t iris_codec = 0;
	if (codec_type == kCMVideoCodecType_H264) {
		iris_codec = IRIS_CODEC_H264;
	} else if (codec_type == kCMVideoCodecType_HEVC || codec_type == IRIS_DEC_CODEC_HEV1) {
		iris_codec = IRIS_CODEC_HEVC;
	} else {
		return kVTCouldNotFindVideoDecoderErr;
	}

	CFTypeRef obj = NULL;
	CFTypeID class_id = VTVideoDecoderGetClassID();
	OSStatus status = CMDerivedObjectCreate(allocator, &g_iris_dec_vt_vtable, class_id, &obj);
	if (status != noErr || obj == NULL) {
		return status != noErr ? status : memFullErr;
	}
	struct iris_vt_decoder *dec = (struct iris_vt_decoder *)CMBaseObjectGetDerivedStorage(obj);
	memset(dec, 0, sizeof(*dec));
	pthread_mutex_init(&dec->lock, NULL);
	dec->lock_init = true;
	if (pthread_cond_init(&dec->emit_done_cond, NULL) == 0) {
		dec->cond_init = true;
	}
	if (pthread_mutex_init(&dec->async_lock, NULL) == 0) {
		if (pthread_cond_init(&dec->async_cond, NULL) == 0) {
			if (pthread_cond_init(&dec->async_idle_cond, NULL) == 0) {
				dec->async_sync_init = true;
			} else {
				pthread_cond_destroy(&dec->async_cond);
				pthread_mutex_destroy(&dec->async_lock);
			}
		} else {
			pthread_mutex_destroy(&dec->async_lock);
		}
	}
	dec->codec = codec_type;
	dec->iris_codec = iris_codec;
	dec->fd = -1;
	*out_decoder = obj;
	return noErr;
}

static CFDictionaryRef
iris_dec_build_reg_info(CFNumberRef cf_rating, bool is_hevc, bool allow_p010)
{
	const void *keys[16];
	const void *vals[16];
	CFIndex n = 0;

	keys[n] = kVTVideoDecoder_IsHardwareAccelerated;
	vals[n++] = kCFBooleanTrue;
	keys[n] = kVTVideoDecoderInfo_Rating;
	vals[n++] = cf_rating;
	keys[n] = CFSTR("CMClassImplementationID");
	vals[n++] = is_hevc ?
	    CFSTR("com.redwood.videotoolbox.videodecoder.iris.hevc") :
	    CFSTR("com.redwood.videotoolbox.videodecoder.iris.avc");

#if !defined(IRIS_VT_HOST_TEST) || defined(IRIS_VT_DEC_W21_HOST_TEST)
	int32_t inst_limit = 4;
	CFNumberRef cf_inst_limit = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &inst_limit);
	CFNumberRef prof_nums[4] = { NULL, NULL, NULL, NULL };
	CFArrayRef cf_profs = NULL;
	if (is_hevc) {
		int32_t p1 = 1;
		int32_t p2 = 2;
		prof_nums[0] = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &p1);
		if (allow_p010) {
			prof_nums[1] = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &p2);
		}
		const void *pvals[2] = { prof_nums[0], prof_nums[1] };
		CFIndex pcnt = (allow_p010 && prof_nums[1] != NULL) ? 2 : 1;
		if (prof_nums[0] != NULL) {
			cf_profs = CFArrayCreate(kCFAllocatorDefault, pvals, pcnt, &kCFTypeArrayCallBacks);
		}
	} else {
		int32_t p_avc[4] = { 66, 77, 88, 100 };
		const void *pvals[4] = { NULL, NULL, NULL, NULL };
		bool ok = true;
		for (CFIndex i = 0; i < 4; i++) {
			prof_nums[i] = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &p_avc[i]);
			if (prof_nums[i] == NULL) {
				ok = false;
			}
			pvals[i] = prof_nums[i];
		}
		if (ok) {
			cf_profs = CFArrayCreate(kCFAllocatorDefault, pvals, 4, &kCFTypeArrayCallBacks);
		}
	}

#if !defined(IRIS_VT_HOST_TEST)
	void *vt = dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox",
	    RTLD_LAZY | RTLD_NOLOAD);
	if (vt == NULL) {
		vt = dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox",
		    RTLD_LAZY | RTLD_LOCAL);
	}
	if (vt != NULL) {
#define IRIS_DEC_RESOLVE_SYM(sym) ((CFStringRef *)dlsym(vt, (sym)))
#else
	{
#define IRIS_DEC_RESOLVE_SYM(sym) iris_dec_w21_dlsym(sym)
#endif
		CFStringRef *k_sbx = IRIS_DEC_RESOLVE_SYM("kVTVideoDecoder_AllowSandboxedDecode");
		CFStringRef *k_pv = IRIS_DEC_RESOLVE_SYM("kVTVideoDecoder_IsParavirtualizationAware");
		CFStringRef *k_tiled = IRIS_DEC_RESOLVE_SYM("kVTVideoDecoder_SupportsTiledDecompression");
		CFStringRef *k_lhw = IRIS_DEC_RESOLVE_SYM("kVTVideoDecoderList_IsHardwareAccelerated");
		CFStringRef *k_id = IRIS_DEC_RESOLVE_SYM("kVTVideoDecoderList_DecoderID");
		CFStringRef *k_cname = IRIS_DEC_RESOLVE_SYM("kVTVideoDecoderList_CodecName");
		CFStringRef *k_perf = IRIS_DEC_RESOLVE_SYM("kVTVideoDecoderList_PerformanceRating");
		CFStringRef *k_lim = IRIS_DEC_RESOLVE_SYM("kVTVideoDecoderList_InstanceLimit");
		CFStringRef *k_profs = IRIS_DEC_RESOLVE_SYM("kVTVideoDecoderInfo_SupportedProfileArray");
		CFStringRef id_str = is_hevc ?
		    CFSTR("com.redwood.videotoolbox.videodecoder.iris.hevc") :
		    CFSTR("com.redwood.videotoolbox.videodecoder.iris.avc");
		CFStringRef name_str = is_hevc ?
		    CFSTR("HEVC (Qualcomm Iris VPU 3.5)") :
		    CFSTR("H.264 (Qualcomm Iris VPU 3.5)");
		if (k_sbx != NULL && *k_sbx != NULL) {
			keys[n] = *k_sbx;
			vals[n++] = kCFBooleanTrue;
		}
		if (k_pv != NULL && *k_pv != NULL) {
			keys[n] = *k_pv;
			vals[n++] = kCFBooleanTrue;
		}
		if (k_tiled != NULL && *k_tiled != NULL) {
			keys[n] = *k_tiled;
			vals[n++] = kCFBooleanFalse;
		}
		if (k_lhw != NULL && *k_lhw != NULL) {
			keys[n] = *k_lhw;
			vals[n++] = kCFBooleanTrue;
		}
		if (k_id != NULL && *k_id != NULL) {
			keys[n] = *k_id;
			vals[n++] = id_str;
		}
		if (k_cname != NULL && *k_cname != NULL) {
			keys[n] = *k_cname;
			vals[n++] = name_str;
		}
		if (k_perf != NULL && *k_perf != NULL && cf_rating != NULL) {
			keys[n] = *k_perf;
			vals[n++] = cf_rating;
		}
		if (k_lim != NULL && *k_lim != NULL && cf_inst_limit != NULL) {
			keys[n] = *k_lim;
			vals[n++] = cf_inst_limit;
		}
		if (k_profs != NULL && *k_profs != NULL && cf_profs != NULL) {
			keys[n] = *k_profs;
			vals[n++] = cf_profs;
		}
#undef IRIS_DEC_RESOLVE_SYM
	}
	CFDictionaryRef dict = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, n,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (cf_profs != NULL) CFRelease(cf_profs);
	for (CFIndex i = 0; i < 4; i++) {
		if (prof_nums[i] != NULL) CFRelease(prof_nums[i]);
	}
	if (cf_inst_limit != NULL) CFRelease(cf_inst_limit);
	return dict;
#else
	(void)allow_p010;
	return CFDictionaryCreate(kCFAllocatorDefault, keys, vals, n,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
#endif
}

static void
iris_dec_register_once(void)
{
	if (iris_dec_env_disabled("REDWOOD_IRIS_DEC", "iris_dec=0", "iris_hw=0")) {
		iris_dec_log("iris_vt_dec[%s:%d]: disabled via env/boot-arg\n",
		    iris_dec_proc_name(), getpid());
		return;
	}

	int fd = iris_dec_sys_open(IRIS_DEC_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		return;
	}
	struct iris_device_info info;
	memset(&info, 0, sizeof(info));
	int rc = iris_dec_sys_ioctl(fd, IRIS_IOC_GET_INFO, &info);
	(void)iris_dec_sys_close(fd);
	if (rc != 0 ||
	    (info.flags & (IRIS_INFO_DEV_PRESENT | IRIS_INFO_FW_PRESENT)) !=
	    (IRIS_INFO_DEV_PRESENT | IRIS_INFO_FW_PRESENT)) {
		iris_dec_log("iris_vt_dec[%s:%d]: VPU firmware absent (rc=%d flags=0x%x); keeping SW decoders\n",
		    iris_dec_proc_name(), getpid(), rc, info.flags);
		return;
	}

	int32_t rating = 500;
	bool allow_p010 = iris_dec_p010_allowed();
	CFNumberRef cf_rating = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &rating);
	CFDictionaryRef avc_dict = iris_dec_build_reg_info(cf_rating, false, allow_p010);
	CFDictionaryRef hevc_dict = iris_dec_build_reg_info(cf_rating, true, allow_p010);

	OSStatus s_avc = noErr, s_hvc1 = noErr, s_hev1 = noErr;
	if ((info.codecs_mask & IRIS_CODEC_MASK_H264) != 0 && avc_dict != NULL) {
		s_avc = VTRegisterVideoDecoderWithInfo(kCMVideoCodecType_H264, avc_dict, iris_dec_create_instance);
	}
	if ((info.codecs_mask & IRIS_CODEC_MASK_HEVC) != 0 && hevc_dict != NULL) {
		s_hvc1 = VTRegisterVideoDecoderWithInfo(kCMVideoCodecType_HEVC, hevc_dict, iris_dec_create_instance);
		s_hev1 = VTRegisterVideoDecoderWithInfo(IRIS_DEC_CODEC_HEV1, hevc_dict, iris_dec_create_instance);
	}
	if (hevc_dict != NULL) CFRelease(hevc_dict);
	if (avc_dict != NULL) CFRelease(avc_dict);
	if (cf_rating != NULL) CFRelease(cf_rating);
	iris_dec_log("iris_vt_dec[%s:%d]: registered SM8750 Iris VPU v3.5 decoders (avc1=%d hvc1=%d hev1=%d p010=%u rating=500 lim=4)\n",
	    iris_dec_proc_name(), getpid(), (int)s_avc, (int)s_hvc1, (int)s_hev1,
	    allow_p010 ? 1u : 0u);
}

__attribute__((visibility("default")))
void
nx789j_vt_register_decoders(void)
{
	static pthread_once_t once = PTHREAD_ONCE_INIT;
#ifdef IRIS_VT_HOST_TEST
	(void)once;
	iris_dec_register_once();
#else
	pthread_once(&once, iris_dec_register_once);
#endif
}

#ifndef IRIS_VT_PLUGIN_BUILD
__attribute__((visibility("default")))
void
nx789j_register_iris_video_decoders(void)
{
	nx789j_vt_register_decoders();
}
#endif
