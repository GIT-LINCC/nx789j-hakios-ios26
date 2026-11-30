/*
 * /dev/redwood-camera: NX789J (SM8750) & legacy Redwood live camera streaming contract.
 *
 *   open()   acquires exclusive session (lightweight on SM8750: ZERO hardware power-up until
 *            streaming starts, keeping active=0 / dma_held=0 during cameracaptured boot probe).
 *            The last close() unconditionally executes full STOP & hardware power-down.
 *   ioctl()  - CAMIOC_G_INFO   : query sensor capabilities & built-in native geometry (no power-up)
 *            - CAMIOC_CAPTURE  : lazily power up & acquire next RAW10 frame into ping-pong slot
 *            - CAMIOC_STOP     : immediately stop stream & power down hardware while fd stays open
 *   read()   - buffer == sizeof(struct redwood_camera_frame): returns header geometry only (no power-up)
 *            - buffer >= sizeof(struct redwood_camera_frame) + stride * height:
 *                if a frame from CAMIOC_CAPTURE is ready, copies it; otherwise captures one frame
 *                directly and copies header + RAW10 payload (both ioctl+read and direct read work).
 *   write()  commands: struct redwood_camera_command (REDWOOD_CAMERA_EXPOSURE applies live via
 *            OV50E40 CCI group-hold 0x3208 in VBI; REDWOOD_CAMERA_SENSOR selects active sensor).
 */
#ifndef _SYS_REDWOOD_CAMERA_H_
#define _SYS_REDWOOD_CAMERA_H_

#include <stdint.h>
#include <sys/ioccom.h>

#define REDWOOD_CAMERA_DEVICE           "/dev/redwood-camera"
#define REDWOOD_CAMERA_MAGIC            "RWFRAME1"

struct redwood_camera_frame {
	char            magic[8];       /* REDWOOD_CAMERA_MAGIC ("RWFRAME1") */
	uint32_t        header_bytes;   /* sizeof(struct redwood_camera_frame) == 120 */
	uint32_t        width, height;  /* pixels (1280 x 720 for NX789J OV50E40 mode 8) */
	uint32_t        stride;         /* bytes from one line to the next (1600) */
	uint32_t        format;         /* 1: MIPI RAW10, four pixels in five bytes */
	uint32_t        bayer;          /* 2x2 cell order: 0 RGGB, 1 GRBG, 2 GBRG, 3 BGGR (OV50E40 = 3) */
	uint32_t        black;          /* black level in 10-bit steps (OV50E40 = 64) */
	uint64_t        sequence;       /* frame number since the stream started, from 1 */
	uint64_t        time;           /* when the frame was done, in mach_absolute_time() units */
	uint32_t        exposure_lines; /* exposure it was taken with, in lines ... */
	uint32_t        line_ns;        /* ... of this many nanoseconds (OV50E40 mode 8 = 2744) */
	uint32_t        gain;           /* sensor's analog gain register (0x0100 = 1.0x) */
	uint32_t        gain_unity;     /* register value for 1x (256) */
	uint32_t        gain_max;       /* maximum analog gain register (0x3fc0 = 16320) */
	uint32_t        frame_lines;    /* frame length in lines (fps = 1e9 / (frame_lines * line_ns)) */
	uint32_t        frame_lines_min;/* shortest allowed frame length (12128 @ ~30.05 fps) */
	uint32_t        frame_lines_max;/* longest allowed frame length (65534) */
	uint32_t        margin;         /* exposure_lines <= frame_lines - margin (16) */
	uint32_t        sensor;         /* 0 macro, 1 rear wide (OV50E40), 2 front, 3 ultra-wide */
	uint32_t        focus;          /* lens position 0..1023, or REDWOOD_CAMERA_NO_FOCUS */
	uint32_t        reserved[5];
};

#define REDWOOD_CAMERA_NO_FOCUS         0xffffffffu

enum {
	REDWOOD_CAMERA_EXPOSURE = 1,    /* a: lines, b: gain, c: frame_lines (0: shortest holding exposure) */
	REDWOOD_CAMERA_KEEP = 2,        /* host debug snapshot: a w, b h, c stride, d fmt; bytes follow */
	REDWOOD_CAMERA_SENSOR = 3,      /* a: sensor id (1 = rear wide OV50E40), b: mode (~0 = default) */
	REDWOOD_CAMERA_FOCUS = 4,       /* a: lens position 0..1023 (ENOTSUP when NO_FOCUS) */
	REDWOOD_CAMERA_PROFILE = 5,     /* optional profile upload (unused when BUILTIN_WIDE is set) */
};

struct redwood_camera_command {
	uint32_t        command;
	uint32_t        bytes;          /* payload bytes following this structure */
	uint32_t        a, b, c, d;
};

#define REDWOOD_CAM_INFO_FLAG_TPG_FALLBACK      (1u << 0)
#define REDWOOD_CAM_INFO_FLAG_SMMU_BYPASS       (1u << 1)
#define REDWOOD_CAM_INFO_FLAG_WIDE_DETECTED     (1u << 2)
#define REDWOOD_CAM_INFO_FLAG_FRONT_DETECTED    (1u << 3)
#define REDWOOD_CAM_INFO_FLAG_HW_DMA_VERIFIED   (1u << 4)
#define REDWOOD_CAM_INFO_FLAG_NATIVE_PROFILE    (1u << 5)
#define REDWOOD_CAM_INFO_FLAG_FRONT_MODE4       (1u << 6)
#define REDWOOD_CAM_INFO_FLAG_BACK_MODE24       (1u << 7)
#define REDWOOD_CAM_INFO_FLAG_BUILTIN_WIDE      (1u << 8) /* Built-in OV50E40 mode 7 (1920x1080); no .tab upload */
#define REDWOOD_CAM_INFO_FLAG_ULTRA_DETECTED    (1u << 9) /* Built-in OV50D40 Rear Ultra-Wide (3840x2160) */
#define REDWOOD_CAM_INFO_FLAG_AF_VCM            (1u << 10) /* DW9784 VCM autofocus active on Rear Wide */

struct redwood_camera_info {
	uint32_t        flags;          /* REDWOOD_CAM_INFO_FLAG_* */
	uint16_t        wide_chip_id;   /* Rear Wide OV50E40 chip ID (0x5045) */
	uint16_t        front_chip_id;  /* Front sensor chip ID or 0 */
	uint8_t         wide_slave;     /* 7-bit I2C slave on CCI0-M1 (0x36) */
	uint8_t         front_slave;    /* 0 if unused */
	uint8_t         active_sensor;  /* 1 = Rear Wide OV50E40 */
	uint8_t         smmu_slot;      /* apps_smmu SMR slot for SID 0x1c00 (0xff if idle) */
	uint32_t        csid_hw_ver;    /* CSID-Lite 0 HW_VERSION (0x30000004) */
	uint32_t        ife_hw_ver;     /* VFE-Lite 0 HW_VERSION (0x20050000) */
	uint32_t        width;          /* Built-in native width (1280) */
	uint32_t        height;         /* Built-in native height (720) */
	uint32_t        stride;         /* Built-in native stride (1600) */
	uint32_t        bayer;          /* Built-in native Bayer order (3 = BGGR) */
	uint32_t        fps_milli;      /* Nominal frame rate * 1000 (30050) */
	uint32_t        black;          /* Black level in 10-bit steps (64) */
};

#define CAMIOC_G_INFO                   _IOR('C', 1, struct redwood_camera_info)

enum {
	REDWOOD_CAM_CAPTURE_NO_PROFILE = 0,
	REDWOOD_CAM_CAPTURE_READY,
	REDWOOD_CAM_CAPTURE_RUNNING,
	REDWOOD_CAM_CAPTURE_STOPPED,
	REDWOOD_CAM_CAPTURE_FAILED,
	REDWOOD_CAM_CAPTURE_HELD,
	REDWOOD_CAM_CAPTURE_STREAMING,  /* frame is ready in ready_slot; next slot queued */
};

#define REDWOOD_CAM_CAPTURE_BUF_DONE    (1u << 0)
#define REDWOOD_CAM_CAPTURE_ADDR_MATCH  (1u << 1)
#define REDWOOD_CAM_CAPTURE_FIFO_EMPTY  (1u << 2)
#define REDWOOD_CAM_CAPTURE_HALTED      (1u << 3)
#define REDWOOD_CAM_CAPTURE_DMA_STOPPED (1u << 4)
#define REDWOOD_CAM_CAPTURE_SMMU_SYNC   (1u << 5)
#define REDWOOD_CAM_CAPTURE_COMPLETE    (REDWOOD_CAM_CAPTURE_BUF_DONE | REDWOOD_CAM_CAPTURE_ADDR_MATCH | \
    REDWOOD_CAM_CAPTURE_FIFO_EMPTY | REDWOOD_CAM_CAPTURE_HALTED | REDWOOD_CAM_CAPTURE_DMA_STOPPED | \
    REDWOOD_CAM_CAPTURE_SMMU_SYNC)

#define REDWOOD_CAM_CAPTURE_HAS_FRAME(c) ((c)->error == 0 && \
    (((c)->state == REDWOOD_CAM_CAPTURE_STOPPED && \
    ((c)->flags & REDWOOD_CAM_CAPTURE_COMPLETE) == REDWOOD_CAM_CAPTURE_COMPLETE) || \
    ((c)->state == REDWOOD_CAM_CAPTURE_STREAMING && \
    ((c)->flags & (REDWOOD_CAM_CAPTURE_BUF_DONE | REDWOOD_CAM_CAPTURE_ADDR_MATCH)) == \
    (REDWOOD_CAM_CAPTURE_BUF_DONE | REDWOOD_CAM_CAPTURE_ADDR_MATCH))))

struct redwood_camera_capture {
	uint32_t        state, error, flags;
	uint32_t        buf_done, top_irq, rx_irq, path_irq;
	uint32_t        consumed_addr, fifo_count, reset_status, wm_cfg;
	uint32_t        width, height, stride, bytes;
	uint64_t        dma_address, sequence, time;
};

#define CAMIOC_CAPTURE                  _IOR('C', 2, struct redwood_camera_capture)
#define CAMIOC_STOP                     _IO('C', 3)

#if !defined(__cplusplus) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct redwood_camera_frame) == 120u, "redwood_camera_frame ABI must be 120 bytes");
_Static_assert(sizeof(struct redwood_camera_command) == 24u, "redwood_camera_command ABI must be 24 bytes");
_Static_assert(sizeof(struct redwood_camera_info) == 44u, "redwood_camera_info ABI must be 44 bytes");
_Static_assert(sizeof(struct redwood_camera_capture) == 88u, "redwood_camera_capture ABI must be 88 bytes");
#endif

#endif /* _SYS_REDWOOD_CAMERA_H_ */
