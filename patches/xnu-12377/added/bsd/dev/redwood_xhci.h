/* SPDX-License-Identifier: MIT */
/*
 * redwood_xhci.h -- Clean-room SM8750 DWC3 xHCI 1.10/1.20 Host Controller + USB Class Engine.
 *
 * Targets NX789J (RedMagic 10 Pro, SM8750) DWC3 xHC window at 0x0a600000 (0x0000..0x7FFF),
 * reusing the qualified SMMU SID 0x40 bypass lease coordinated by redwood_usb_drd.
 *
 * Enforces SM8750 XHCI_WRITE_64_HI_LO quirk on every 64-bit pointer register (DCBAAP, CRCR,
 * ERSTBA, ERDP), explicit ARM64 cache sync on all DMA rings/contexts/buffers, and pure integer
 * arithmetic (FP_ARITH=0).
 */
#ifndef _REDWOOD_XHCI_H_
#define _REDWOOD_XHCI_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* SM8750 DWC3 xHC register region (nx789j-stock.dts: dwc3@a600000) */
#define RXHCI_MMIO_BASE             0x0a600000ULL
#define RXHCI_MMIO_SIZE             0x8000u

/* Capability register offsets (relative to MMIO base) */
#define RXHCI_CAP_CAPLENGTH         0x00u   /* [7:0] caplen, [31:16] hciversion */
#define RXHCI_CAP_HCSPARAMS1        0x04u   /* [7:0] MaxSlots, [18:8] MaxIntrs, [31:24] MaxPorts */
#define RXHCI_CAP_HCSPARAMS2        0x08u   /* [31:27] MaxScratchpadBufsLo, [25:21] Hi */
#define RXHCI_CAP_HCSPARAMS3        0x0cu
#define RXHCI_CAP_HCCPARAMS1        0x10u   /* [0] AC64, [2] CSZ (1=64B ctx), [31:16] xECP */
#define RXHCI_CAP_DBOFF             0x14u
#define RXHCI_CAP_RTSOFF            0x18u

/* Operational register offsets (relative to caplength) */
#define RXHCI_OP_USBCMD             0x00u
#define  RXHCI_CMD_RS               (1u << 0)
#define  RXHCI_CMD_HCRST            (1u << 1)
#define  RXHCI_CMD_INTE             (1u << 2)
#define  RXHCI_CMD_HSEE             (1u << 3)
#define RXHCI_OP_USBSTS             0x04u
#define  RXHCI_STS_HCH              (1u << 0)
#define  RXHCI_STS_HSE              (1u << 2)
#define  RXHCI_STS_EINT             (1u << 3)
#define  RXHCI_STS_PCD              (1u << 4)
#define  RXHCI_STS_CNR              (1u << 11)
#define RXHCI_OP_PAGESIZE           0x08u
#define RXHCI_OP_DNCTRL             0x14u
#define RXHCI_OP_CRCR               0x18u   /* 64-bit, HI-LO write! */
#define  RXHCI_CRCR_RCS             (1u << 0)
#define  RXHCI_CRCR_CS              (1u << 1)
#define  RXHCI_CRCR_CA              (1u << 2)
#define  RXHCI_CRCR_CRR             (1u << 3)
#define RXHCI_OP_DCBAAP             0x30u   /* 64-bit, HI-LO write! */
#define RXHCI_OP_CONFIG             0x38u
#define RXHCI_OP_PORTSC(port1)      (0x400u + 0x10u * ((uint32_t)(port1) - 1u))

/* PORTSC bits (note W1C change bits must be masked on RMW!) */
#define RXHCI_PORTSC_CCS            (1u << 0)
#define RXHCI_PORTSC_PED            (1u << 1)
#define RXHCI_PORTSC_OCA            (1u << 3)
#define RXHCI_PORTSC_PR             (1u << 4)
#define RXHCI_PORTSC_PLS_MASK       (0xfu << 5)
#define RXHCI_PORTSC_PP             (1u << 9)
#define RXHCI_PORTSC_SPEED_SHIFT    10u
#define RXHCI_PORTSC_SPEED_MASK     (0xfu << 10)
#define RXHCI_PORTSC_CSC            (1u << 17)
#define RXHCI_PORTSC_PEC            (1u << 18)
#define RXHCI_PORTSC_WRC            (1u << 19)
#define RXHCI_PORTSC_OCC            (1u << 20)
#define RXHCI_PORTSC_PRC            (1u << 21)
#define RXHCI_PORTSC_PLC            (1u << 22)
#define RXHCI_PORTSC_CEC            (1u << 23)
#define RXHCI_PORTSC_WPR            (1u << 31)
#define RXHCI_PORTSC_W1C_MASK       (RXHCI_PORTSC_PED | RXHCI_PORTSC_CSC | RXHCI_PORTSC_PEC | \
                                     RXHCI_PORTSC_WRC | RXHCI_PORTSC_OCC | RXHCI_PORTSC_PRC | \
                                     RXHCI_PORTSC_PLC | RXHCI_PORTSC_CEC)

/* USB speeds (xHCI Table 138 Port Speed ID) */
#define RXHCI_SPEED_NONE            0u
#define RXHCI_SPEED_FULL            1u
#define RXHCI_SPEED_LOW             2u
#define RXHCI_SPEED_HIGH            3u
#define RXHCI_SPEED_SUPER           4u
#define RXHCI_SPEED_SUPER_PLUS      5u

/* Runtime Interrupter 0 register offsets (relative to rtsoff) */
#define RXHCI_RT_IMAN(i)            (0x20u + 0x20u * (uint32_t)(i) + 0x00u)
#define RXHCI_RT_IMOD(i)            (0x20u + 0x20u * (uint32_t)(i) + 0x04u)
#define RXHCI_RT_ERSTSZ(i)          (0x20u + 0x20u * (uint32_t)(i) + 0x08u)
#define RXHCI_RT_ERSTBA(i)          (0x20u + 0x20u * (uint32_t)(i) + 0x10u) /* 64-bit, HI-LO */
#define RXHCI_RT_ERDP(i)            (0x20u + 0x20u * (uint32_t)(i) + 0x18u) /* 64-bit, HI-LO */
#define  RXHCI_IMAN_IP              (1u << 0)
#define  RXHCI_IMAN_IE              (1u << 1)
#define  RXHCI_ERDP_EHB             (1ULL << 3)

/* TRB types (xHCI Table 131) */
#define RXHCI_TRB_NORMAL            1u
#define RXHCI_TRB_SETUP             2u
#define RXHCI_TRB_DATA              3u
#define RXHCI_TRB_STATUS            4u
#define RXHCI_TRB_ISOCH             5u
#define RXHCI_TRB_LINK              6u
#define RXHCI_TRB_ENABLE_SLOT       9u
#define RXHCI_TRB_DISABLE_SLOT      10u
#define RXHCI_TRB_ADDRESS_DEV       11u
#define RXHCI_TRB_CONFIG_EP         12u
#define RXHCI_TRB_EVAL_CTX          13u
#define RXHCI_TRB_NOOP_CMD          23u
#define RXHCI_TRB_TRANSFER_EVT      32u
#define RXHCI_TRB_CMD_COMP_EVT      33u
#define RXHCI_TRB_PORT_STATUS_EVT   34u

/* TRB control flags */
#define RXHCI_TRB_C                 (1u << 0)
#define RXHCI_TRB_TC                (1u << 1)
#define RXHCI_TRB_ISP               (1u << 2)
#define RXHCI_TRB_CH                (1u << 4)
#define RXHCI_TRB_IOC               (1u << 5)
#define RXHCI_TRB_IDT               (1u << 6)
#define RXHCI_TRB_TYPE(t)           (((uint32_t)(t) & 0x3fu) << 10)
#define RXHCI_TRB_GET_TYPE(ctrl)    (((ctrl) >> 10) & 0x3fu)
#define RXHCI_TRB_DIR_IN            (1u << 16)
#define RXHCI_TRB_TRT_NODATA        (0u << 16)
#define RXHCI_TRB_TRT_OUT           (2u << 16)
#define RXHCI_TRB_TRT_IN            (3u << 16)
#define RXHCI_TRB_SLOT(s)           (((uint32_t)(s) & 0xffu) << 24)
#define RXHCI_TRB_GET_SLOT(ctrl)    (((ctrl) >> 24) & 0xffu)
#define RXHCI_TRB_GET_EPID(ctrl)    (((ctrl) >> 16) & 0x1fu)
#define RXHCI_TRB_GET_CC(status)    (((status) >> 24) & 0xffu)
#define RXHCI_TRB_GET_LEN(status)   ((status) & 0xffffffu)

/* Completion codes */
#define RXHCI_CC_SUCCESS            1u
#define RXHCI_CC_STALL              6u
#define RXHCI_CC_SHORT_PACKET       13u

/* DMA arena budget: 256 KiB contiguous, 4 KiB aligned */
#define RXHCI_DMA_BYTES             (256u * 1024u)
#define RXHCI_RING_TRBS             64u
#define RXHCI_MAX_DEV_SLOTS         4u
#define RXHCI_MAX_SCRATCHPADS       16u
#define RXHCI_BOUNCE_BYTES          (64u * 1024u)

/* USB classes supported */
#define RXHCI_CLASS_NONE            0u
#define RXHCI_CLASS_AUDIO           0x01u
#define RXHCI_CLASS_HID             0x03u
#define RXHCI_CLASS_MSC             0x08u

struct rxhci_trb {
	uint64_t param;
	uint32_t status;
	uint32_t control;
};

struct rxhci_erst_entry {
	uint64_t ring_base;
	uint32_t ring_size;
	uint32_t reserved;
};

enum rxhci_sync_dir {
	RXHCI_SYNC_TO_DEV = 0,
	RXHCI_SYNC_FROM_DEV = 1,
};

struct rxhci_ops {
	void *cookie;
	uint32_t (*read32)(void *cookie, uint32_t offset);
	void (*write32)(void *cookie, uint32_t offset, uint32_t value);
	void (*delay_us)(void *cookie, uint32_t usec);
	void (*barrier)(void *cookie);
	void (*dma_sync)(void *cookie, void *cpu, size_t bytes, enum rxhci_sync_dir dir);
};

/* USB device descriptor summary */
struct rxhci_usb_dev_info {
	bool     present;
	uint8_t  slot_id;
	uint8_t  port_id;
	uint8_t  speed;
	uint16_t vid;
	uint16_t pid;
	uint8_t  dev_class;
	uint8_t  dev_subclass;
	uint8_t  dev_proto;
	uint8_t  ep0_mps;
	uint8_t  config_val;

	/* Mass Storage (BOT/SCSI, 64-bit LBA for >2 TiB NVMe USB-C SSDs) */
	bool     has_msc;
	bool     msc_use_16;
	uint8_t  msc_ifnum;
	uint8_t  msc_ep_in;
	uint8_t  msc_ep_out;
	uint16_t msc_mps_in;
	uint16_t msc_mps_out;
	uint64_t msc_blocks;
	uint32_t msc_block_size;
	char     msc_vendor[9];
	char     msc_product[17];

	/* HID (Keyboard / Mouse / Gamepad) */
	bool     has_hid;
	uint8_t  hid_ifnum;
	uint8_t  hid_subclass;
	uint8_t  hid_proto;     /* 1=kbd, 2=mouse, 0=generic/gamepad */
	uint8_t  hid_ep_in;
	uint16_t hid_mps_in;
	uint8_t  hid_interval;

	/* UAC2 (USB-C DAC / Headset) */
	bool     has_uac2;
	uint8_t  uac2_ac_ifnum;
	uint8_t  uac2_as_ifnum;
	uint8_t  uac2_as_alt;
	uint8_t  uac2_ep_out;
	uint8_t  uac2_ep_in;
	uint16_t uac2_mps_out;
	uint16_t uac2_mps_in;
	uint8_t  uac2_channels;
	uint8_t  uac2_bit_res;
	uint8_t  uac2_subslot_bytes;
};

/* Decoded HID event */
#define RXHCI_HID_EVT_KEY_DOWN      1u
#define RXHCI_HID_EVT_KEY_UP        2u
#define RXHCI_HID_EVT_MOUSE_MOVE    3u
#define RXHCI_HID_EVT_MOUSE_BTN     4u

struct rxhci_hid_event {
	uint8_t  type;
	uint8_t  usage;         /* USB HID Keyboard usage ID or button mask */
	uint8_t  modifiers;
	int8_t   dx;
	int8_t   dy;
	int8_t   wheel;
};

struct rxhci_ring {
	struct rxhci_trb *cpu;
	uint64_t          dma;
	uint32_t          enq;
	uint32_t          deq;
	uint32_t          size;
	uint8_t           cycle;
};

struct rxhci_state {
	struct rxhci_ops ops;
	uint8_t  *dma_cpu;
	uint64_t  dma_addr;
	size_t    dma_bytes;

	bool      initialized;
	bool      running;
	bool      halted_clean;
	bool      msc_readonly;

	uint8_t   cap_length;
	uint16_t  hci_version;
	uint8_t   max_slots;
	uint8_t   max_ports;
	uint16_t  max_intrs;
	uint16_t  max_scratchpads;
	uint8_t   ctx_size;     /* 32 or 64 */
	uint32_t  dboff;
	uint32_t  rtsoff;
	uint32_t  pagesize;

	struct rxhci_ring cmd_ring;
	struct rxhci_ring evt_ring;
	struct rxhci_ring ep0_ring[RXHCI_MAX_DEV_SLOTS];
	struct rxhci_ring bulk_in_ring[RXHCI_MAX_DEV_SLOTS];
	struct rxhci_ring bulk_out_ring[RXHCI_MAX_DEV_SLOTS];
	struct rxhci_ring intr_in_ring[RXHCI_MAX_DEV_SLOTS];

	struct rxhci_usb_dev_info devs[RXHCI_MAX_DEV_SLOTS];
	uint32_t  cmd_count;
	uint32_t  evt_count;
	uint32_t  noop_passed;
	uint32_t  cbw_tag;
	uint32_t  last_cc;
	int32_t   last_err;
};

/* Core xHCI lifecycle (all return 0 on success, negative errno on failure) */
int  rxhci_init(struct rxhci_state *hc, const struct rxhci_ops *ops,
                void *dma_cpu, uint64_t dma_addr, size_t dma_bytes);
int  rxhci_halt(struct rxhci_state *hc);
int  rxhci_noop_selftest(struct rxhci_state *hc);
int  rxhci_scan_ports(struct rxhci_state *hc, uint32_t *connected_mask_out);
int  rxhci_port_reset(struct rxhci_state *hc, uint8_t port1, uint8_t *speed_out);
int  rxhci_enumerate_port(struct rxhci_state *hc, uint8_t port1, uint8_t *slot_out);
int  rxhci_release_slot(struct rxhci_state *hc, uint8_t slot);
int  rxhci_control_xfer(struct rxhci_state *hc, uint8_t slot,
                        uint8_t bmReqType, uint8_t bReq, uint16_t wValue,
                        uint16_t wIndex, uint16_t wLength,
                        void *data, uint32_t *actual_out);
int  rxhci_bulk_xfer(struct rxhci_state *hc, uint8_t slot, uint8_t ep_addr,
                     void *buf, uint32_t len, uint32_t *actual_out);

/* Pure descriptor parsers (callable standalone in unit tests) */
void rxhci_parse_config_descriptors(const uint8_t *cfg, size_t cfg_len,
                                    struct rxhci_usb_dev_info *info);

/* USB Mass Storage BOT/SCSI (10-byte & 16-byte >2 TiB + recovery) */
int  rxhci_msc_inquiry(struct rxhci_state *hc, uint8_t slot);
int  rxhci_msc_test_unit_ready(struct rxhci_state *hc, uint8_t slot);
int  rxhci_msc_request_sense(struct rxhci_state *hc, uint8_t slot,
                             uint8_t *sense_key_out, uint8_t *asc_out);
int  rxhci_msc_bot_reset(struct rxhci_state *hc, uint8_t slot);
int  rxhci_msc_ready_wait(struct rxhci_state *hc, uint8_t slot, uint32_t max_retries);
int  rxhci_msc_read_capacity10(struct rxhci_state *hc, uint8_t slot,
                               uint32_t *blocks_out, uint32_t *blk_size_out);
int  rxhci_msc_read_capacity16(struct rxhci_state *hc, uint8_t slot,
                               uint64_t *blocks_out, uint32_t *blk_size_out);
int  rxhci_msc_read10(struct rxhci_state *hc, uint8_t slot,
                      uint32_t lba, uint16_t blocks, void *buf, size_t buf_cap);
int  rxhci_msc_read16(struct rxhci_state *hc, uint8_t slot,
                      uint64_t lba, uint16_t blocks, void *buf, size_t buf_cap);
int  rxhci_msc_write10(struct rxhci_state *hc, uint8_t slot,
                       uint32_t lba, uint16_t blocks, const void *buf, size_t buf_len);

/* USB Audio Class 2.0 (UAC2) safe streaming interface toggle (mute alt 0 on stop) */
int  rxhci_uac2_select_streaming(struct rxhci_state *hc, uint8_t slot, bool enable);

/* USB HID Boot Report Decoders */
uint32_t rxhci_hid_decode_boot_kbd(const uint8_t prev[8], const uint8_t cur[8],
                                   struct rxhci_hid_event *out, uint32_t max_out);
uint32_t rxhci_hid_decode_boot_mouse(const uint8_t *rep, size_t len,
                                     struct rxhci_hid_event *out, uint32_t max_out);

/* Utility: enforced HI-LO 64-bit register write */
void rxhci_write64_hilo(struct rxhci_state *hc, uint32_t offset, uint64_t value);

/* Strictly read-only OTG preflight & xHCI diagnostic formatter (0 HW/PMIC writes) */
struct rxhci_otg_preflight {
	uint32_t gsnpsid_ok;    /* 1 if DWC3 GSNPSID valid (read-only MMIO check) */
	uint32_t usb2_lpm;      /* GUSB2PHYCFG0.ENBLSLPM bit (redline: MUST be 0) */
	uint32_t dma_contig;    /* 1 if static 256 KiB DMA arena physically contiguous */
	uint32_t msc_readonly;  /* 1 if safe read-only USB Mass Storage default active */
	uint32_t drd_ready;     /* 1 if DRD MMIO windows mapped and ready */
	uint32_t host_active;   /* 1 if DRD currently in HOST/xHCI mode */
	uint32_t ready_for_otg; /* 1 if all OTG preflight safety checks pass */
	uint32_t pmic_writes;   /* Invariant: MUST remain 0! */
};

int  rxhci_format_stats(const struct rxhci_state *hc, const struct rxhci_otg_preflight *pf,
                        char *dst, size_t cap);

#ifdef KERNEL
/*
 * Lock hierarchy contract (strictly acyclic DAG, zero AB-BA):
 *   rwdrd_lock -> rxhci_lock  (redwood_xhci.c NEVER acquires rwdrd_lock)
 */
int  redwood_xhci_kernel_start(void *mmio_va);
int  redwood_xhci_kernel_stop(void);
void redwood_xhci_kernel_quiesce(void);
void redwood_xhci_kernel_lock(void);
void redwood_xhci_kernel_unlock(void);
const struct rxhci_state *redwood_xhci_kernel_state(void);
bool redwood_xhci_kernel_dma_contig(void);
#endif

#endif /* _REDWOOD_XHCI_H_ */
