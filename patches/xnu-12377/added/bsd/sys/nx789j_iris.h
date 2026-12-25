/*
 * Public ioctl ABI for SM8750 Iris VPU v3.5 (/dev/redwood-iris).
 * Supports both hardware video encoding (H.265/HEVC, H.264/AVC) and decoding.
 */
#ifndef _SYS_NX789J_IRIS_H_
#define _SYS_NX789J_IRIS_H_

#include <stdint.h>
#include <sys/ioccom.h>

#define IRIS_ABI_VERSION                2u

#define IRIS_DOMAIN_DECODER             0u
#define IRIS_DOMAIN_ENCODER             1u

#define IRIS_CODEC_H264                 1u      /* 'avc1' */
#define IRIS_CODEC_HEVC                 2u      /* 'hvc1' / 'hev1' */

#define IRIS_CODEC_MASK_H264            (1u << IRIS_CODEC_H264)
#define IRIS_CODEC_MASK_HEVC            (1u << IRIS_CODEC_HEVC)

#define IRIS_INFO_DEV_PRESENT           0x01u
#define IRIS_INFO_FW_PRESENT            0x02u
#define IRIS_INFO_HW_READY              0x04u
#define IRIS_INFO_ENCODER               0x08u
#define IRIS_INFO_HEVC_MAIN10           0x10u
#define IRIS_INFO_DECODER               0x20u

/* Rate control modes for encoder sessions */
#define IRIS_RC_MODE_VBR                0u
#define IRIS_RC_MODE_CBR                1u

/* Backward-compatible colorimetry & 10-bit P010 flags packed in iris_session_params.color_full_range */
#define IRIS_COLOR_RANGE_FULL           0x01u   /* bit 0: 0=video range, 1=full range (legacy 0/1 compatible) */
#define IRIS_COLOR_SPACE_SHIFT          1u      /* bits 1..3: color space selector */
#define IRIS_COLOR_SPACE_MASK           0x0Eu
#define IRIS_COLOR_SPACE_BT709          0u      /* SDR BT.709 (default) */
#define IRIS_COLOR_SPACE_BT2020_HLG     1u      /* HDR BT.2020 + ARIB STD-B67 HLG (transfer=18) */
#define IRIS_COLOR_SPACE_BT2020_PQ      2u      /* HDR10 BT.2020 + SMPTE ST 2084 PQ (transfer=16) */
#define IRIS_COLOR_SPACE_P3_D65         3u      /* Display P3 D65 (primaries=12) */
#define IRIS_COLOR_SPACE_BT601          4u      /* SDR BT.601 (SMPTE-C / EBU-3213, matrix=6) */
#define IRIS_COLOR_FLAG_10BIT_P010      0x10u   /* bit 4: 10-bit P010 input + HEVC Main10 profile */
#define IRIS_DEC_FLAG_DECODE_ORDER      0x20u   /* bit 5: Decoder requests HFI_PROP_DECODE_ORDER_OUTPUT=1 (sync/low-latency) */
/* Optional exact ITU-T H.273 CICP triplet in unused bits 8..31 (0 = derive from IRIS_COLOR_SPACE_*) */
#define IRIS_COLOR_MATRIX_SHIFT         8u      /* bits 8..15: matrix_coeffs (H.273) */
#define IRIS_COLOR_MATRIX_MASK          0x0000ff00u
#define IRIS_COLOR_TRANSFER_SHIFT       16u     /* bits 16..23: transfer_characteristics (H.273) */
#define IRIS_COLOR_TRANSFER_MASK        0x00ff0000u
#define IRIS_COLOR_PRIMARIES_SHIFT      24u     /* bits 24..30: colour_primaries (H.273, 0..127) */
#define IRIS_COLOR_PRIMARIES_MASK       0x7f000000u
#define IRIS_COLOR_FLAG_EXACT_CICP      0x80000000u
#define IRIS_COLOR_PACK(full, cs, is10) \
	(((full) ? IRIS_COLOR_RANGE_FULL : 0u) | \
	 (((uint32_t)(cs) & 7u) << IRIS_COLOR_SPACE_SHIFT) | \
	 ((is10) ? IRIS_COLOR_FLAG_10BIT_P010 : 0u))
#define IRIS_COLOR_PACK_CICP(full, cs, is10, prim, xfer, mat) \
	(IRIS_COLOR_PACK((full), (cs), (is10)) | \
	 IRIS_COLOR_FLAG_EXACT_CICP | \
	 (((uint32_t)(mat) & 0xffu) << IRIS_COLOR_MATRIX_SHIFT) | \
	 (((uint32_t)(xfer) & 0xffu) << IRIS_COLOR_TRANSFER_SHIFT) | \
	 (((uint32_t)(prim) & 0x7fu) << IRIS_COLOR_PRIMARIES_SHIFT))

/* Encoder HEVC / H.264 profile selectors (matching V4L2/HFI Gen2 enums) */
#define IRIS_HEVC_PROFILE_MAIN          0u
#define IRIS_HEVC_PROFILE_MAIN10        1u
#define IRIS_H264_PROFILE_HIGH          4u

/* Decoder frame flags */
#define IRIS_FRAME_DECODED              0x01u
#define IRIS_FRAME_CORRUPT              0x02u
#define IRIS_FRAME_NEED_MORE            0x04u
#define IRIS_FRAME_DRAIN                0x08u
#define IRIS_FRAME_POLL                 0x10u
#define IRIS_FRAME_MORE_READY           0x20u   /* Out: additional decoded frame(s) queued in kernel FIFO */
#define IRIS_FRAME_SYNC                 0x40u   /* In: synchronous VT decode (extended bounded wait before NEED_MORE) */

/* Encoder frame input flags */
#define IRIS_ENC_FLAG_FORCE_KEYFRAME    0x01u
#define IRIS_ENC_FLAG_DRAIN             0x02u
#define IRIS_ENC_FLAG_POLL              0x04u

/* Encoder frame output flags */
#define IRIS_ENC_OUT_ENCODED            0x01u
#define IRIS_ENC_OUT_KEYFRAME           0x02u
#define IRIS_ENC_OUT_NEED_MORE          0x04u
#define IRIS_ENC_OUT_EOS                0x08u
#define IRIS_ENC_OUT_MORE_READY         0x10u   /* Out: additional encoded frame(s) queued in kernel FIFO */

/* Runtime parameter flags in iris_enc_runtime_params.flags (0 = legacy bitrate/gop only) */
#define IRIS_ENC_RT_FPS_MASK            0x00ffu /* bits 0..7: target fps (1..240) when SET_FPS set */
#define IRIS_ENC_RT_FLAG_SET_FPS        0x0100u /* bit 8: dynamically update HFI_PROP_FRAME_RATE */
#define IRIS_ENC_RT_FLAG_FORCE_IDR      0x0200u /* bit 9: issue HFI_PROP_REQUEST_SYNC_FRAME */

struct iris_device_info {
	uint32_t version;
	uint32_t flags;
	uint32_t codecs_mask;
	uint32_t max_width;
	uint32_t max_height;
	uint32_t fw_size;
};

struct iris_session_params {
	uint32_t codec_type;        /* IRIS_CODEC_H264 / IRIS_CODEC_HEVC */
	uint32_t width;
	uint32_t height;
	uint32_t session_id;        /* Out: 1..IRIS_MAX_SESSIONS */
	uint32_t domain;            /* IRIS_DOMAIN_DECODER (0) / IRIS_DOMAIN_ENCODER (1) */
	uint32_t fps;               /* Encoder: target frame rate (default 30) */
	uint32_t bitrate_bps;       /* Encoder: target bitrate in bits/sec (0 = auto) */
	uint32_t gop_frames;        /* Encoder: max GOP interval in frames (0 = auto = fps) */
	uint32_t rc_mode;           /* Encoder: IRIS_RC_MODE_VBR (0) / IRIS_RC_MODE_CBR (1) */
	uint32_t color_full_range;  /* Encoder: 0 = BT.709 video range, 1 = BT.709 full range */
	uint32_t profile;           /* Encoder: 0 = auto (HEVC Main / H.264 High) */
	uint32_t level;             /* Encoder: 0 = auto from resolution/fps */
};

struct iris_decode_frame {
	uint32_t session_id;
	uint32_t input_len;
	uint64_t input_user_addr;
	uint64_t in_tag;            /* In: opaque caller frame tag echoed into HFI timestamp */
	uint64_t out_tag;           /* Out: caller frame tag from emitted HFI_BUFFER_RAW */
	uint64_t out_user_y;        /* Userland NV12/P010 plane 0 (Y) */
	uint64_t out_user_uv;       /* Userland NV12/P010 plane 1 (UV) */
	uint32_t out_stride;        /* In: destination bytesPerRow; Out: active row stride */
	uint32_t flags;             /* In: DRAIN / POLL; Out: DECODED / CORRUPT / NEED_MORE */
};

struct iris_encode_frame {
	uint32_t session_id;
	uint32_t flags;             /* In: IRIS_ENC_FLAG_*; Out: IRIS_ENC_OUT_* */
	uint64_t in_user_y;         /* Userland NV12 plane 0 (Y) */
	uint64_t in_user_uv;        /* Userland NV12 plane 1 (UV) */
	uint32_t in_y_stride;       /* In: userland Y plane bytesPerRow */
	uint32_t in_uv_stride;      /* In: userland UV plane bytesPerRow */
	uint64_t in_tag;            /* In: opaque caller frame tag echoed into HFI timestamp */
	uint64_t out_tag;           /* Out: echoed tag from emitted HFI_BUFFER_BITSTREAM */
	uint64_t out_user_addr;     /* Userland Annex-B bitstream destination buffer */
	uint32_t out_capacity;      /* In: destination capacity in bytes */
	uint32_t out_len;           /* Out: encoded Annex-B bytes written */
	uint32_t picture_type;      /* Out: HFI_GEN2_PICTURE_* bitmask */
	uint32_t encode_us;         /* Out: hardware encode round-trip time in microseconds */
};

struct iris_enc_runtime_params {
	uint32_t session_id;
	uint32_t bitrate_bps;       /* 0 = unchanged */
	uint32_t gop_frames;        /* 0 = unchanged */
	uint32_t flags;             /* reserved (0) */
};

#define IRIS_IOC_OPEN_SESSION   _IOWR('V', 1, struct iris_session_params)
#define IRIS_IOC_DECODE_FRAME   _IOWR('V', 2, struct iris_decode_frame)
#define IRIS_IOC_CLOSE_SESSION  _IOW('V', 3, uint32_t)
#define IRIS_IOC_GET_INFO       _IOR('V', 4, struct iris_device_info)
#define IRIS_IOC_FLUSH_SESSION  _IOW('V', 5, uint32_t)
#define IRIS_IOC_ENCODE_FRAME   _IOWR('V', 6, struct iris_encode_frame)
#define IRIS_IOC_SET_ENC_PARAM  _IOW('V', 7, struct iris_enc_runtime_params)

#ifdef KERNEL
void nx789j_iris_init(void);
void nx789j_iris_quiesce(void);
#endif

#endif /* _SYS_NX789J_IRIS_H_ */
