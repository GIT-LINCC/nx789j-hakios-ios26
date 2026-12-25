/* SPDX-License-Identifier: MIT */
/*
 * redwood_fb.h -- Read-only /dev/redwood-fb character device UAPI for live DPU
 * scanout frame capture & high-FPS automated visual debugging.
 *
 * Shared between kernel (hakios_dada_dpu.c) and userspace (userland/redwood_fbcap.c
 * with RWFB_USERSPACE=1), plus host ASan/UBSan tests (RWFB_HOST_TEST=1).
 * Pure integer arithmetic (FP_ARITH=0), zero hardware register writes.
 */
#ifndef _REDWOOD_FB_H_
#define _REDWOOD_FB_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(RWFB_USERSPACE)
#include <sys/ioctl.h>
#elif !defined(RWFB_HOST_TEST)
#include <sys/ioccom.h>
#endif

#define RWFB_FMT_RGB24           1u
#define RWFB_MAX_SCALE           8u
#define RWFB_MAX_DIM             4096u
#define RWFB_MAX_OUT_BYTES       (64u * 1024u * 1024u)

#define RWFB_FLAG_ONLY_IF_NEWER  (1u << 0)

struct redwood_fb_info {
	uint32_t active;        /* 1 if DPU scanout active, 0 otherwise */
	uint32_t width;         /* native scanout width */
	uint32_t height;        /* native scanout height */
	uint32_t stride;        /* native scanout row stride in bytes */
	uint32_t panel_off;     /* 1 if panel powered off */
	uint32_t reserved;
	uint64_t fb_seq;        /* monotonic DPU flip counter (sc.shows) */
	uint64_t timestamp_ns;  /* mach_absolute_time() in nanoseconds */
};

struct redwood_fb_frame_req {
	uint64_t dst_addr;      /* user buffer address */
	uint32_t dst_cap;       /* user buffer capacity in bytes */
	uint32_t scale;         /* integer downsample factor: 1..RWFB_MAX_SCALE */
	uint32_t format;        /* RWFB_FMT_RGB24 */
	uint32_t flags;         /* RWFB_FLAG_ONLY_IF_NEWER */
	uint64_t last_seq;      /* input: last captured fb_seq when ONLY_IF_NEWER set */
	/* outputs filled by kernel */
	uint32_t out_width;
	uint32_t out_height;
	uint32_t out_bytes;
	uint32_t reserved;
	uint64_t fb_seq;
	uint64_t timestamp_ns;
};

#if defined(RWFB_USERSPACE) || !defined(RWFB_HOST_TEST)
#define RWFB_IOC_INFO            _IOR('F', 1, struct redwood_fb_info)
#define RWFB_IOC_CAPTURE         _IOWR('F', 2, struct redwood_fb_frame_req)
#endif

static inline bool
redwood_fb_compute_geom(uint32_t src_w, uint32_t src_h, uint32_t scale,
    uint32_t *out_w, uint32_t *out_h, uint32_t *out_bytes)
{
	if (src_w == 0u || src_h == 0u || src_w > RWFB_MAX_DIM || src_h > RWFB_MAX_DIM ||
	    scale == 0u || scale > RWFB_MAX_SCALE) {
		return false;
	}
	uint32_t w = src_w / scale;
	uint32_t h = src_h / scale;

	/* Keep downscaled dimensions even for H.264 YUV420 encoder compatibility. */
	if (scale > 1u) {
		w &= ~1u;
		h &= ~1u;
	}
	if (w == 0u || h == 0u || w > RWFB_MAX_DIM || h > RWFB_MAX_DIM) {
		return false;
	}
	uint64_t bytes = (uint64_t)w * (uint64_t)h * 3ull;
	if (bytes == 0ull || bytes > (uint64_t)RWFB_MAX_OUT_BYTES) {
		return false;
	}
	if (out_w != NULL) {
		*out_w = w;
	}
	if (out_h != NULL) {
		*out_h = h;
	}
	if (out_bytes != NULL) {
		*out_bytes = (uint32_t)bytes;
	}
	return true;
}

#endif /* _REDWOOD_FB_H_ */
