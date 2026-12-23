/*
 * /dev/nx789j-thp: Goodix GT9916 (Berlin-D) THP raw-frame & SPI bridge for NX789J (SM8750).
 *
 * Shared UAPI between kernel driver (bsd/dev/hakios_nx789j_touch.c) and native arm64e
 * userland host daemon (userland/redwood_thpd).
 *
 * Uses Darwin-native _IO/_IOR/_IOW/_IOWR('T', ...) ioctls (avoiding Linux direction-bit
 * inversion where Linux _IOW=0x40000000 collides with Darwin IOC_OUT=0x40000000).
 */
#ifndef _SYS_NX789J_THP_H_
#define _SYS_NX789J_THP_H_

#include <stdint.h>
#if defined(__APPLE__) || defined(KERNEL)
#include <sys/ioccom.h>
#else
#include <sys/ioctl.h>
#endif

#define NX789J_THP_DEVICE               "/dev/nx789j-thp"

/* Exact stock ring geometry (verified from zte_tpd.ko put_frame_list & libgdix_afeH018AM2900.so) */
#define NX789J_THP_RING_SLOTS           20u
#define NX789J_THP_SLOT_BYTES           0x2800u         /* 10,240 B per slot */
#define NX789J_THP_RING_TOTAL_BYTES     (NX789J_THP_RING_SLOTS * NX789J_THP_SLOT_BYTES) /* 0x32000 */
#define NX789J_THP_SLOT_HDR_BYTES       12u             /* u32 (len+8), u32 seq, u32 type */
#define NX789J_THP_SLOT_MAX_PAYLOAD     (NX789J_THP_SLOT_BYTES - NX789J_THP_SLOT_HDR_BYTES)
#define NX789J_THP_MAX_SPI_LEN          0x20000u        /* 128 KiB max atomic SPI_SYNC */
#define NX789J_THP_MAX_CONTACTS         10u
#define NX789J_THP_CHIP_BERLIN_D        2u

/* Stock ring slot payload types (put_frame_list arg w23) */
#define NX789J_THP_TYPE_RAW_FRAME       1u
#define NX789J_THP_TYPE_MODE_CMD        2u
#define NX789J_THP_TYPE_EVENT           3u

/* Stock TSC message opcodes (SEND_TSC_MSG msg[0]) */
#define NX789J_THP_MSG_ADVANCE_RING     0x1fu
#define NX789J_THP_MSG_LOG_20           0x20u
#define NX789J_THP_MSG_LOG_21           0x21u
#define NX789J_THP_MSG_LOG_22           0x22u

/* Batch flags for NXTHP_IOC_POST_TOUCH */
#define NXTHP_BATCH_KEEPALIVE           (1u << 0)

struct nxthp_get_frame {
	uint64_t ring_base;     /* in: userland 0x32000-byte emulated mmap ring base */
	uint32_t ring_size;     /* in: must be >= NX789J_THP_RING_TOTAL_BYTES */
	uint32_t offset;        /* out: ridx * NX789J_THP_SLOT_BYTES */
	uint32_t copy_len;      /* out: bytes copied to ring_base + offset */
	uint32_t flags;         /* out: reserved (0) */
	uint64_t ts_us;         /* out: monotonic capture timestamp (us) */
};

struct nxthp_spi_sync {
	uint64_t tx_addr;       /* in: userland TX buffer pointer (may be 0 for TX zeros) */
	uint64_t rx_addr;       /* in: userland RX buffer pointer (may be 0 to discard RX) */
	uint32_t len;           /* in: transfer length in bytes (1..NX789J_THP_MAX_SPI_LEN) */
	uint32_t flags;         /* in: reserved (0) */
};

struct nxthp_finish_notify {
	uint32_t frame_addr;    /* Goodix THP raw frame register address (e.g. 0x10400) */
	uint32_t cmd_addr;      /* Goodix command register address */
	uint32_t touch_addr;    /* Goodix touch/gesture register address */
};

struct nxthp_tsc_msg {
	uint32_t msg_type;      /* 0x1f = advance ridx; 0x20..0x22 = info; other = set thp_ready=1 */
	uint32_t data[17];      /* matches 72-byte stock payload (0x48 B) */
};

struct nxthp_contact {
	uint32_t x;             /* raw panel X (0..max_x-1, default 0..19455) */
	uint32_t y;             /* raw panel Y (0..max_y-1, default 0..43007) */
	uint16_t major;         /* touch major width (0..4079) */
	uint8_t  slot;          /* slot ID 0..9 */
	uint8_t  active;        /* 1 = contact down, 0 = inactive */
};

struct nxthp_touch_batch {
	uint32_t flags;         /* NXTHP_BATCH_* */
	uint32_t count;         /* number of valid entries in pts[] (0..10) */
	uint8_t  all_up;        /* 1 = all contacts lifted */
	uint8_t  pad[7];
	struct nxthp_contact pts[NX789J_THP_MAX_CONTACTS];
};

struct nxthp_panel_info {
	uint32_t chip_type;     /* 2 (Berlin-D) */
	uint32_t max_x;         /* 19456 */
	uint32_t max_y;         /* 43008 */
	uint32_t fb_w;          /* 1216 */
	uint32_t fb_h;          /* 2688 */
	uint32_t spi_hz;        /* current effective SPI Hz */
	uint32_t gsi_ready;     /* 1 = SM8750 SE4 GSI DMA active, 0 = fallback */
	uint32_t reserved;
};

#define NXTHP_IOC_GET_FRAME             _IOWR('T', 0x01, struct nxthp_get_frame)
#define NXTHP_IOC_SET_RESET             _IOW('T',  0x02, uint32_t)
#define NXTHP_IOC_SET_TIMEOUT           _IOW('T',  0x03, uint32_t)
#define NXTHP_IOC_SPI_SYNC              _IOW('T',  0x04, struct nxthp_spi_sync)
#define NXTHP_IOC_FINISH_NOTIFY         _IOW('T',  0x05, struct nxthp_finish_notify)
#define NXTHP_IOC_SET_BLOCK             _IOW('T',  0x06, uint32_t)
#define NXTHP_IOC_SET_IRQ               _IOW('T',  0x07, uint32_t)
#define NXTHP_IOC_GET_FRAME_COUNT       _IOR('T',  0x08, uint32_t)
#define NXTHP_IOC_CLEAR_RING            _IO('T',   0x09)
#define NXTHP_IOC_GET_WORK_STATUS       _IOR('T',  0x0a, uint32_t)
#define NXTHP_IOC_SET_SPI_SPEED         _IOW('T',  0x0d, uint32_t)
#define NXTHP_IOC_ENTER_SUSPEND         _IOW('T',  0x0f, uint32_t)
#define NXTHP_IOC_ENTER_RESUME          _IO('T',   0x10)
#define NXTHP_IOC_SEND_TSC_MSG          _IOW('T',  0x11, struct nxthp_tsc_msg)
#define NXTHP_IOC_GET_CHIP_TYPE         _IOR('T',  0x12, uint32_t)
#define NXTHP_IOC_POST_TOUCH            _IOW('T',  0x20, struct nxthp_touch_batch)
#define NXTHP_IOC_GET_PANEL_INFO        _IOR('T',  0x21, struct nxthp_panel_info)

#endif /* _SYS_NX789J_THP_H_ */
