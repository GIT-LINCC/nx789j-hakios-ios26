#!/usr/bin/env python3
"""Upgrade /root/hakios-nx789j/usbcdc-src to Dual-CDC IAD (PID 0x316E) + 32KB high-speed bulk data pipe."""
import shutil
from pathlib import Path

MOD = Path("/root/hakios-nx789j/usbcdc-src")
BAK = Path("/root/hakios-nx789j/usbcdc-src.t56.bak")
XNU_HDR = Path("/root/hakios-nx789j/xnu-12377/pexpert/pexpert/qcom_usb_debug.h")

if not BAK.exists():
    shutil.copytree(MOD, BAK)
    print(f"Backed up {MOD} -> {BAK}")

# 1. Sm8750.h: bump PID to 0x316E for clean Windows Dual-CDC IAD enumeration
sm8750 = MOD / "soc/Sm8750.h"
s = sm8750.read_text()
if "#define QUD_USB_PID 0x316du" in s:
    sm8750.write_text(s.replace("#define QUD_USB_PID 0x316du", "#define QUD_USB_PID 0x316eu", 1))
    print("Patched Sm8750.h: QUD_USB_PID 0x316e")
else:
    assert "#define QUD_USB_PID 0x316eu" in s

# 2. QcomUsbDmaDomain.h & .c: 128 KiB DMA arena (32 pages in L3 table)
dom_h = MOD / "soc/QcomUsbDmaDomain.h"
s = dom_h.read_text()
if "#define QUSB_DOMAIN_DMA_BYTES 32768U" in s:
    dom_h.write_text(s.replace("#define QUSB_DOMAIN_DMA_BYTES 32768U", "#define QUSB_DOMAIN_DMA_BYTES 131072U", 1))
    print("Patched QcomUsbDmaDomain.h: 131072U")
else:
    assert "#define QUSB_DOMAIN_DMA_BYTES 131072U" in s

dom_c = MOD / "soc/QcomUsbDmaDomain.c"
s = dom_c.read_text()
old_loop = "for(i=0;i<8;i++) p[1024+i]=(dma+4096ULL*i)|LEAF_FLAGS;"
new_loop = "for(i=0;i<(QUSB_DOMAIN_DMA_BYTES/4096U);i++) p[1024+i]=(dma+4096ULL*i)|LEAF_FLAGS;"
if old_loop in s:
    dom_c.write_text(s.replace(old_loop, new_loop, 1))
    print("Patched QcomUsbDmaDomain.c: dynamic page loop")
else:
    assert new_loop in s

# 3. Dwc3.h: Dual-CDC IAD + 128 KiB DMA + 256 KiB Port 1 data rings
(MOD / "usb/Dwc3.h").write_text("""/* SPDX-License-Identifier: MIT */
#ifndef DWC3_H
#define DWC3_H
#include <stddef.h>
#include <stdint.h>

/* One caller-owned, contiguous device-DMA mapping. Never assume DMA == PA. */
#define DWC3_DMA_BYTES 131072u
#define DWC3_DMA_ALIGNMENT 4096u
#define DWC3_CONTEXT_ALIGNMENT 8u
#define DWC3_CONTEXT_BYTES 557056u
#define DWC3_TX_BYTES 16384u
#define DWC3_RX_BYTES 512u
#define DWC3_DATA_RX_BYTES 262144u
#define DWC3_DATA_TX_BYTES 262144u

struct dwc3_identity {
    uint16_t vid, pid;
    const char *manufacturer, *product, *serial;
};

enum dwc3_sync_direction {
    DWC3_TO_DEVICE,
    DWC3_FROM_DEVICE
};

enum dwc3_trace {
    DWC3_TRACE_ID = 1,
    DWC3_TRACE_TIMEOUT,
    DWC3_TRACE_COMMAND,
    DWC3_TRACE_DEVICE_EVENT,
    DWC3_TRACE_SETUP,
    DWC3_TRACE_UNSUPPORTED,
    DWC3_TRACE_BAD_EVENT,
    DWC3_TRACE_READY
};

struct dwc3_platform {
    void *cookie;
    uint32_t (*read32)(void *cookie, uint32_t offset);
    void (*write32)(void *cookie, uint32_t offset, uint32_t value);
    void (*delay_us)(void *cookie, uint32_t usec);
    void (*dma_sync)(void *cookie, void *cpu, size_t bytes,
                     enum dwc3_sync_direction direction);
    void (*barrier)(void *cookie);
    void (*trace)(void *cookie, enum dwc3_trace event, uint32_t a, uint32_t b);
};

struct dwc3;
size_t dwc3_context_bytes(void);
int dwc3_init(void *context, size_t context_bytes,
                  const struct dwc3_platform *platform,
                  const struct dwc3_identity *identity,
                  void *dma_cpu, uint64_t dma_device, size_t dma_bytes);
int dwc3_start(struct dwc3 *dev);
int dwc3_poll(struct dwc3 *dev, unsigned int budget);
size_t dwc3_queue(struct dwc3 *dev, const void *bytes, size_t count);
size_t dwc3_read(struct dwc3 *dev, void *bytes, size_t count);
int dwc3_ready(const struct dwc3 *dev);
size_t dwc3_queued(const struct dwc3 *dev);
uint64_t dwc3_dropped(const struct dwc3 *dev);
size_t dwc3_rx_pending(const struct dwc3 *dev);
uint64_t dwc3_rx_overflow(const struct dwc3 *dev);
uint32_t dwc3_rx_generation(const struct dwc3 *dev);

/* Second CDC ACM port (Port 1): high-speed 32 KiB bulk binary data pipe with
 * hardware NAK backpressure on OUT and 256 KiB TX/RX staging rings. */
int dwc3_data_ready(const struct dwc3 *dev);
size_t dwc3_data_write(struct dwc3 *dev, const void *bytes, size_t count);
size_t dwc3_data_read(struct dwc3 *dev, void *bytes, size_t count);
size_t dwc3_data_rx_pending(const struct dwc3 *dev);
size_t dwc3_data_tx_pending(const struct dwc3 *dev);
size_t dwc3_data_tx_free(const struct dwc3 *dev);
uint32_t dwc3_data_rx_generation(const struct dwc3 *dev);

struct dwc3_snapshot {
    uint32_t events, commands, last_event, event_offset;
    uint32_t snpsid, gctl, dcfg, dctl, dsts, event_count, enabled_endpoints;
    uint32_t configured, dtr, queued, active_endpoints;
    uint32_t rx_pending, rx_generation;
    uint64_t rx_overflow;
    int32_t failed;
};
void dwc3_snapshot(struct dwc3 *dev, struct dwc3_snapshot *snapshot);
int dwc3_stop(struct dwc3 *dev);
const void *dwc3_descriptor(const struct dwc3 *dev, unsigned int type, unsigned int index,
                               int full_speed, size_t *length);
#endif
""")
print("Wrote Dwc3.h")

# 4. Dwc3.c: Dual-CDC IAD + 32 KiB Bulk Data Port 1 with hardware NAK backpressure
(MOD / "usb/Dwc3.c").write_text("""/* SPDX-License-Identifier: MIT
 * Derived from Asahi Linux m1n1 v1.4.17 usb_dwc3.c.
 * Extended with Dual-CDC ACM IAD (Port 0 = console/SXNU1, Port 1 = 32 KiB high-speed binary data).
 */
#include "Dwc3.h"
#include "Dwc3Regs.h"

#define EP_COUNT 10u
#define EP_NOTIFY 3u
#define EP_OUT 4u
#define EP_IN 5u
#define EP_DATA_NOTIFY 7u
#define EP_DATA_OUT 8u
#define EP_DATA_IN 9u
#define EVENT_BYTES 4096u
#define TRB_OFFSET 4096u
#define BUFFER_OFFSET 8192u
#define EP_BUFFER_BYTES 4096u
#define DATA_OUT_OFFSET 0x10000u
#define DATA_IN_OFFSET  0x18000u
#define DATA_EP_BYTES   32768u
#define TX_BYTES DWC3_TX_BYTES
#define DATA_RX_MASK (DWC3_DATA_RX_BYTES - 1u)
#define DATA_TX_MASK (DWC3_DATA_TX_BYTES - 1u)
#define COMMAND_POLLS 10000u
#define CONFIG_ACTION_MODIFY (2u << 30)

enum control_state {
    CTRL_SETUP, CTRL_IN_WAIT, CTRL_IN_ACTIVE, CTRL_OUT_WAIT, CTRL_OUT_ACTIVE,
    CTRL_STATUS_IN_WAIT, CTRL_STATUS_IN_ACTIVE, CTRL_STATUS_OUT_WAIT,
    CTRL_STATUS_OUT_ACTIVE
};

struct dwc3 {
    struct dwc3_platform io;
    uint8_t *dma_cpu;
    uint64_t dma_device;
    uint32_t event_offset, tx_head, tx_tail, tx_used, in_length;
    uint32_t rx_head, rx_tail, rx_used, rx_generation;
    uint64_t rx_overflow;
    uint32_t data_rx_head, data_rx_tail, data_rx_used, data_rx_generation;
    uint32_t data_tx_head, data_tx_tail, data_tx_used, data_in_length;
    uint32_t packet_size;
    uint32_t resource[EP_COUNT];
    uint8_t active[EP_COUNT];
    uint8_t tx[TX_BYTES], rx[DWC3_RX_BYTES];
    uint8_t data_rx[DWC3_DATA_RX_BYTES], data_tx[DWC3_DATA_TX_BYTES];
    uint8_t line_coding[7], data_line_coding[7], control_reply[256];
    uint16_t control_length;
    uint8_t control_state, control_three_stage, control_line_port;
    uint8_t configured, dtr, data_dtr;
    uint8_t zlp_pending, data_zlp_pending, running, initialized, full_speed, usb31;
    int failed;
    uint32_t events, commands, last_event;
    uint64_t dropped;
    uint8_t device_descriptor[18], manufacturer[64], product[64], serial[64];
};

_Static_assert(sizeof(struct dwc3) <= DWC3_CONTEXT_BYTES,
               "DWC3 context exceeds the public storage budget");
_Static_assert((DWC3_DATA_RX_BYTES & (DWC3_DATA_RX_BYTES - 1u)) == 0, "DATA_RX must be pow2");
_Static_assert((DWC3_DATA_TX_BYTES & (DWC3_DATA_TX_BYTES - 1u)) == 0, "DATA_TX must be pow2");
_Static_assert(DATA_IN_OFFSET + DATA_EP_BYTES <= DWC3_DMA_BYTES, "DMA arena too small");

/* USB 2.0 IAD composite device (EF/02/01) with two CDC ACM ports. */
static const uint8_t device_descriptor[] = {
    18, 1, 0x00, 0x02, 0xef, 0x02, 0x01, 64, 0, 0, 0, 0,
    0x00, 0x02, 1, 2, 3, 1
};
static const uint8_t qualifier[] = {10, 6, 0x00, 0x02, 0xef, 0x02, 0x01, 64, 1, 0};

#define CDC_FUNC(if_comm, if_data, ep_int, ep_out, ep_in, mpslo, mpshi) \\
    8, 0x0b, if_comm, 2, 0x02, 0x02, 0x01, 0, \\
    9, 4, if_comm, 0, 1, 0x02, 0x02, 0x01, 0, \\
    5, 0x24, 0, 0x10, 1, \\
    5, 0x24, 1, 0, if_data, \\
    4, 0x24, 2, 2, \\
    5, 0x24, 6, if_comm, if_data, \\
    7, 5, ep_int, 3, 16, 0, 10, \\
    9, 4, if_data, 0, 2, 0x0a, 0, 0, 0, \\
    7, 5, ep_out, 2, mpslo, mpshi, 0, \\
    7, 5, ep_in,  2, mpslo, mpshi, 0

/* Total config length = 9 + 66 + 66 = 141 (0x8d) bytes, 4 interfaces. */
#define CONFIG_BYTES(mpslo, mpshi, dtype) \\
    9, dtype, 141, 0, 4, 1, 0, 0x80, 50, \\
    CDC_FUNC(0, 1, 0x81, 0x02, 0x82, mpslo, mpshi), \\
    CDC_FUNC(2, 3, 0x83, 0x04, 0x84, mpslo, mpshi)

static const uint8_t config_hs[] = {CONFIG_BYTES(0, 2, 2)};
static const uint8_t config_fs[] = {CONFIG_BYTES(64, 0, 2)};
static const uint8_t other_hs[] = {CONFIG_BYTES(0, 2, 7)};
static const uint8_t other_fs[] = {CONFIG_BYTES(64, 0, 7)};
static const uint8_t language[] = {4, 3, 9, 4};

_Static_assert(sizeof(config_hs) == 141, "config_hs length mismatch");

static size_t identity_chars(const char *text)
{
    size_t n;
    if (!text) return 0;
    for (n = 0; n < 32u; ++n) {
        unsigned char c = (unsigned char)text[n];
        if (!c) return n;
        if (c < 32u || c > 126u) return 0;
    }
    return 0;
}
static void string_descriptor(uint8_t *out, const char *text, size_t chars)
{
    size_t i;
    out[0] = (uint8_t)(2 + 2 * chars); out[1] = 3;
    for (i = 0; i < chars; ++i) {
        out[2 + 2 * i] = (uint8_t)text[i]; out[3 + 2 * i] = 0;
    }
}
static void zero(void *p, size_t n)
{
    uint8_t *d = p;
    while (n--) *d++ = 0;
}
static void copy(void *to, const void *from, size_t n)
{
    uint8_t *d = to;
    const uint8_t *s = from;
    while (n >= 8u && (((uintptr_t)d | (uintptr_t)s) & 7u) == 0u) {
        *(uint64_t *)(void *)d = *(const uint64_t *)(const void *)s;
        d += 8u; s += 8u; n -= 8u;
    }
    while (n--) *d++ = *s++;
}
static uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t rd(struct dwc3 *d, uint32_t r) { return d->io.read32(d->io.cookie, r); }
static void wr(struct dwc3 *d, uint32_t r, uint32_t v) { d->io.write32(d->io.cookie, r, v); }
static void trace(struct dwc3 *d, enum dwc3_trace e, uint32_t a, uint32_t b)
{
    if (d->io.trace) d->io.trace(d->io.cookie, e, a, b);
}
static void sync(struct dwc3 *d, void *p, size_t n, enum dwc3_sync_direction dir)
{
    d->io.dma_sync(d->io.cookie, p, n, dir);
    d->io.barrier(d->io.cookie);
}
static uint32_t ep_buf_offset(unsigned ep)
{
    if (ep == EP_DATA_OUT) return DATA_OUT_OFFSET;
    if (ep == EP_DATA_IN)  return DATA_IN_OFFSET;
    return BUFFER_OFFSET + ep * EP_BUFFER_BYTES;
}
static uint32_t ep_buf_bytes(unsigned ep)
{
    return (ep == EP_DATA_OUT || ep == EP_DATA_IN) ? DATA_EP_BYTES : EP_BUFFER_BYTES;
}
static uint8_t *buffer(struct dwc3 *d, unsigned ep)
{
    return d->dma_cpu + ep_buf_offset(ep);
}
static struct dwc3_trb *trb(struct dwc3 *d, unsigned ep)
{
    return (struct dwc3_trb *)(void *)(d->dma_cpu + TRB_OFFSET + ep * 64u);
}
static void rx_reset(struct dwc3 *d)
{
    zero(d->rx, sizeof(d->rx));
    d->rx_head = d->rx_tail = d->rx_used = 0;
    d->rx_generation++;
}
static void data_rings_reset(struct dwc3 *d)
{
    d->data_rx_head = d->data_rx_tail = d->data_rx_used = 0;
    d->data_tx_head = d->data_tx_tail = d->data_tx_used = 0;
    d->data_zlp_pending = 0;
    d->data_rx_generation++;
}
static void rx_push(struct dwc3 *d, const uint8_t *bytes, size_t count)
{
    size_t i, accepted = count;
    if (accepted > DWC3_RX_BYTES - d->rx_used)
        accepted = DWC3_RX_BYTES - d->rx_used;
    for (i = 0; i < accepted; i++) {
        d->rx[d->rx_head] = bytes[i];
        d->rx_head = (d->rx_head + 1u) % DWC3_RX_BYTES;
    }
    d->rx_used += (uint32_t)accepted;
    d->rx_overflow += count - accepted;
}
static void data_rx_push(struct dwc3 *d, const uint8_t *bytes, size_t count)
{
    size_t avail = DWC3_DATA_RX_BYTES - d->data_rx_used;
    size_t n = count < avail ? count : avail;
    size_t first = DWC3_DATA_RX_BYTES - d->data_rx_head;
    if (first > n) first = n;
    if (first) copy(d->data_rx + d->data_rx_head, bytes, first);
    if (n > first) copy(d->data_rx, bytes + first, n - first);
    d->data_rx_head = (d->data_rx_head + (uint32_t)n) & DATA_RX_MASK;
    d->data_rx_used += (uint32_t)n;
}
static int wait_mask_limit(struct dwc3 *d, uint32_t reg, uint32_t mask, uint32_t want,
                           unsigned polls)
{
    unsigned i;
    for (i = 0; i < polls; i++) {
        if ((rd(d, reg) & mask) == want) return 0;
        d->io.delay_us(d->io.cookie, 1);
    }
    trace(d, DWC3_TRACE_TIMEOUT, reg, rd(d, reg));
    return -3;
}
static int wait_mask(struct dwc3 *d, uint32_t reg, uint32_t mask, uint32_t want)
{
    return wait_mask_limit(d, reg, mask, want, COMMAND_POLLS);
}
static int ep_command(struct dwc3 *d, unsigned ep, uint32_t cmd,
                      uint32_t p0, uint32_t p1, uint32_t p2)
{
    uint32_t result;
    uint32_t phy = rd(d, DWC3_GUSB2PHYCFG(0));
    uint32_t suspend = DWC3_GUSB2PHYCFG_SUSPHY | (1u << 8);
    int ret = 0;
    d->commands++;
    if (phy & suspend) wr(d, DWC3_GUSB2PHYCFG(0), phy & ~suspend);
    wr(d, DWC3_DEPCMDPAR0(ep), p0);
    wr(d, DWC3_DEPCMDPAR1(ep), p1);
    wr(d, DWC3_DEPCMDPAR2(ep), p2);
    wr(d, DWC3_DEPCMD(ep), cmd | DWC3_DEPCMD_CMDACT);
    if (d->usb31 && (cmd & 15u) == DWC3_DEPCMD_ENDTRANSFER) {
        d->io.delay_us(d->io.cookie, 1000);
        goto out;
    }
    if (wait_mask(d, DWC3_DEPCMD(ep), DWC3_DEPCMD_CMDACT, 0)) { ret = -3; goto out; }
    result = rd(d, DWC3_DEPCMD(ep));
    if ((result >> 12) & 15u) {
        trace(d, DWC3_TRACE_COMMAND, (ep << 16) | cmd, result);
        ret = -4; goto out;
    }
    if ((cmd & 15u) == DWC3_DEPCMD_STARTTRANSFER)
        d->resource[ep] = DWC3_DEPCMD_GET_RSC_IDX(result);
out:
    if (phy & suspend) wr(d, DWC3_GUSB2PHYCFG(0), phy);
    return ret;
}
static int end_transfer(struct dwc3 *d, unsigned ep)
{
    if (!d->active[ep]) return 0;
    if (ep_command(d, ep, DWC3_DEPCMD_ENDTRANSFER | DWC3_DEPCMD_HIPRI_FORCERM |
                   DWC3_DEPCMD_PARAM(d->resource[ep]), 0, 0, 0)) return -4;
    d->active[ep] = 0;
    return 0;
}
static int end_noncontrol(struct dwc3 *d)
{
    unsigned ep;
    for (ep = EP_NOTIFY; ep < EP_COUNT; ep++) {
        if (ep == 6u) continue;
        if (end_transfer(d, ep)) return -4;
    }
    d->zlp_pending = 0;
    d->data_zlp_pending = 0;
    return 0;
}
static int configure_ep(struct dwc3 *d, unsigned ep, unsigned type,
                        unsigned packet, int modify)
{
    uint32_t p0 = DWC3_DEPCFG_EP_TYPE(type) | DWC3_DEPCFG_MAX_PACKET_SIZE(packet);
    uint32_t p1 = DWC3_DEPCFG_XFER_COMPLETE_EN | DWC3_DEPCFG_XFER_NOT_READY_EN |
                  DWC3_DEPCFG_EP_NUMBER(ep);
    if (ep & 1u) p0 |= DWC3_DEPCFG_FIFO_NUMBER(ep >> 1);
    if (type == DWC3_DEPCMD_TYPE_INTR) p1 |= DWC3_DEPCFG_BINTERVAL_M1(9);
    if (modify) p0 |= CONFIG_ACTION_MODIFY;
    if (ep_command(d, ep, DWC3_DEPCMD_SETEPCONFIG, p0, p1, 0)) return -4;
    if (!modify && ep_command(d, ep, DWC3_DEPCMD_SETTRANSFRESOURCE, 1, 0, 0)) return -4;
    return 0;
}
static int transfer(struct dwc3 *d, unsigned ep, uint32_t type, unsigned bytes)
{
    struct dwc3_trb *t = trb(d, ep);
    uint32_t cap = ep_buf_bytes(ep);
    uint64_t data_dma = d->dma_device + ep_buf_offset(ep);
    uint64_t trb_dma = d->dma_device + TRB_OFFSET + ep * 64u;
    size_t sync_bytes;
    if (d->active[ep] || bytes > cap) return -5;
    t->bpl = (uint32_t)data_dma;
    t->bph = (uint32_t)(data_dma >> 32);
    t->size = bytes;
    t->ctrl = type | DWC3_TRB_CTRL_HWO | DWC3_TRB_CTRL_LST |
              DWC3_TRB_CTRL_ISP_IMI | DWC3_TRB_CTRL_IOC;
    sync_bytes = (bytes + 63u) & ~63u;
    if (sync_bytes == 0u) sync_bytes = 64u;
    if (sync_bytes > cap) sync_bytes = cap;
    sync(d, buffer(d, ep), (ep & 1u) ? sync_bytes : cap, DWC3_TO_DEVICE);
    sync(d, t, 64, DWC3_TO_DEVICE);
    if (ep_command(d, ep, DWC3_DEPCMD_STARTTRANSFER,
                   (uint32_t)(trb_dma >> 32), (uint32_t)trb_dma, 0)) return -4;
    d->active[ep] = 1;
    return 0;
}
static int setup_phase(struct dwc3 *d)
{
    d->control_state = CTRL_SETUP;
    return transfer(d, 0, DWC3_TRBCTL_CONTROL_SETUP, 8);
}
static int stall(struct dwc3 *d)
{
    trace(d, DWC3_TRACE_UNSUPPORTED, buffer(d, 0)[0], buffer(d, 0)[1]);
    if (ep_command(d, 0, DWC3_DEPCMD_SETSTALL, 0, 0, 0)) return -4;
    return setup_phase(d);
}

const void *dwc3_descriptor(const struct dwc3 *d, unsigned type, unsigned index, int fs, size_t *length)
{
    const uint8_t *p = 0;
    size_t n = 0;
    if (!d || !d->initialized) { if (length) *length = 0; return 0; }
    if (index == 0) {
        switch (type) {
        case 1: p = d->device_descriptor; n = sizeof(d->device_descriptor); break;
        case 2: p = fs ? config_fs : config_hs; n = sizeof(config_hs); break;
        case 6: p = qualifier; n = sizeof(qualifier); break;
        case 7: p = fs ? other_hs : other_fs; n = sizeof(other_hs); break;
        }
    }
    if (type == 3) {
        switch (index) {
        case 0: p = language; n = sizeof(language); break;
        case 1: p = d->manufacturer; n = p[0]; break;
        case 2: p = d->product; n = p[0]; break;
        case 3: p = d->serial; n = p[0]; break;
        }
    }
    if (length) *length = n;
    return p;
}

static int set_configuration(struct dwc3 *d, unsigned value)
{
    uint32_t eps = (1u << EP_NOTIFY) | (1u << EP_OUT) | (1u << EP_IN) |
                   (1u << EP_DATA_NOTIFY) | (1u << EP_DATA_OUT) | (1u << EP_DATA_IN);
    if (value > 1) return -1;
    if (d->configured && end_noncontrol(d)) return -4;
    d->configured = (uint8_t)value;
    d->dtr = 0;
    d->data_dtr = 0;
    data_rings_reset(d);
    wr(d, DWC3_DALEPENA, 3u | (value ? eps : 0u));
    return 0;
}
static int setup_request(struct dwc3 *d)
{
    const uint8_t *s = buffer(d, 0), *reply = 0;
    uint16_t value = le16(s + 2), index = le16(s + 4), length = le16(s + 6);
    size_t n = 0;
    int ok = 0;
    trace(d, DWC3_TRACE_SETUP, ((uint32_t)s[0] << 24) | ((uint32_t)s[1] << 16) | value,
          ((uint32_t)index << 16) | length);
    d->control_three_stage = length != 0;
    d->control_length = 0;
    if (s[0] == 0x80 && s[1] == 6) {
        reply = dwc3_descriptor(d, value >> 8, value & 255, d->full_speed, &n);
        ok = reply != 0;
    } else if ((s[0] == 0x80 || s[0] == 0x81 || s[0] == 0x82) && s[1] == 0 &&
               value == 0 && length == 2 && ((s[0] == 0x80 && index == 0) ||
               (s[0] == 0x81 && index < 4) ||
               (s[0] == 0x82 && (index == 0 || index == 0x80 || index == 0x81 ||
                                  index == 2 || index == 0x82 || index == 0x83 ||
                                  index == 4 || index == 0x84)))) {
        d->control_reply[0] = 0; d->control_reply[1] = 0;
        reply = d->control_reply; n = 2; ok = 1;
    } else if (s[0] == 0 && s[1] == 5 && value <= 127 && index == 0 && length == 0) {
        wr(d, DWC3_DCFG, (rd(d, DWC3_DCFG) & ~DWC3_DCFG_DEVADDR_MASK) |
                         DWC3_DCFG_DEVADDR(value));
        ok = 1;
    } else if (s[0] == 0 && s[1] == 9 && index == 0 && length == 0 && value <= 1) {
        int ret = set_configuration(d, value);
        if (ret) return ret;
        ok = 1;
    } else if (s[0] == 0x80 && s[1] == 8 && value == 0 && index == 0 && length == 1) {
        d->control_reply[0] = d->configured; reply = d->control_reply; n = 1; ok = 1;
    } else if (s[0] == 0x81 && s[1] == 10 && value == 0 && index < 4 && length == 1) {
        d->control_reply[0] = 0; reply = d->control_reply; n = 1; ok = 1;
    } else if (s[0] == 1 && s[1] == 11 && value == 0 && index < 4 && length == 0) {
        ok = 1;
    } else if (s[0] == 0x21 && s[1] == 0x22 && (index == 0 || index == 2) && length == 0 && value <= 3) {
        uint8_t new_dtr = (uint8_t)(value & 1);
        if (index == 0) {
            d->dtr = new_dtr;
            trace(d, DWC3_TRACE_READY, d->configured, d->dtr);
        } else {
            if (d->data_dtr && !new_dtr) {
                /* Host closed COM data port: discard stale queued TX/RX so next open starts clean. */
                data_rings_reset(d);
            }
            d->data_dtr = new_dtr;
        }
        ok = 1;
    } else if (s[0] == 0xa1 && s[1] == 0x21 && (index == 0 || index == 2) && value == 0 && length == 7) {
        reply = (index == 2) ? d->data_line_coding : d->line_coding; n = 7; ok = 1;
    } else if (s[0] == 0x21 && s[1] == 0x20 && (index == 0 || index == 2) && value == 0 && length == 7) {
        d->control_line_port = (index == 2) ? 1u : 0u;
        d->control_length = 7; d->control_state = CTRL_OUT_WAIT; return 0;
    } else if (s[0] == 2 && s[1] == 1 && value == 0 && length == 0 &&
               (index == 0x81 || index == 2 || index == 0x82 ||
                index == 0x83 || index == 4 || index == 0x84)) {
        unsigned ep = ((index & 15u) << 1) | ((index >> 7) & 1u);
        ok = ep_command(d, ep, DWC3_DEPCMD_CLEARSTALL, 0, 0, 0) == 0;
    }
    if (!ok) return stall(d);
    if (length) {
        if (!(s[0] & 0x80) || !reply) return stall(d);
        if (n > length) n = length;
        if (n > sizeof(d->control_reply)) return stall(d);
        copy(buffer(d, 1), reply, n);
        d->control_length = (uint16_t)n;
        d->control_state = CTRL_IN_WAIT;
    } else d->control_state = CTRL_STATUS_IN_WAIT;
    return 0;
}

static int control_not_ready(struct dwc3 *d, unsigned ep, unsigned status)
{
    uint32_t status_type = d->control_three_stage ? DWC3_TRBCTL_CONTROL_STATUS3 :
                                                  DWC3_TRBCTL_CONTROL_STATUS2;
    switch (d->control_state) {
    case CTRL_IN_WAIT:
        if (ep != 1 || status != DEPEVT_STATUS_CONTROL_DATA) return 0;
        d->control_state = CTRL_IN_ACTIVE;
        return transfer(d, 1, DWC3_TRBCTL_CONTROL_DATA, d->control_length);
    case CTRL_OUT_WAIT:
        if (ep != 0 || status != DEPEVT_STATUS_CONTROL_DATA) return 0;
        d->control_state = CTRL_OUT_ACTIVE;
        return transfer(d, 0, DWC3_TRBCTL_CONTROL_DATA, 64);
    case CTRL_STATUS_IN_WAIT:
        if (ep != 1 || status != DEPEVT_STATUS_CONTROL_STATUS) return 0;
        d->control_state = CTRL_STATUS_IN_ACTIVE;
        return transfer(d, 1, status_type, 0);
    case CTRL_STATUS_OUT_WAIT:
        if (ep != 0 || status != DEPEVT_STATUS_CONTROL_STATUS) return 0;
        d->control_state = CTRL_STATUS_OUT_ACTIVE;
        return transfer(d, 0, status_type, 0);
    default: return 0;
    }
}
static int control_complete(struct dwc3 *d, unsigned ep, uint32_t residual)
{
    switch (d->control_state) {
    case CTRL_SETUP:
        if (ep != 0 || residual) return stall(d);
        sync(d, buffer(d, 0), 64, DWC3_FROM_DEVICE);
        return setup_request(d);
    case CTRL_IN_ACTIVE:
        if (ep != 1 || residual) return stall(d);
        d->control_state = CTRL_STATUS_OUT_WAIT; return 0;
    case CTRL_OUT_ACTIVE:
        if (ep != 0 || residual != 64u - d->control_length) return stall(d);
        sync(d, buffer(d, 0), 64, DWC3_FROM_DEVICE);
        copy(d->control_line_port ? d->data_line_coding : d->line_coding, buffer(d, 0), 7);
        d->control_state = CTRL_STATUS_IN_WAIT; return 0;
    case CTRL_STATUS_IN_ACTIVE:
    case CTRL_STATUS_OUT_ACTIVE: return setup_phase(d);
    default: return stall(d);
    }
}
static int pump(struct dwc3 *d)
{
    uint32_t n, i;
    if (!d->configured) return 0;
    /* Port 0 (Console + SXNU1): unchanged behavior */
    if (!d->active[EP_OUT] && transfer(d, EP_OUT, DWC3_TRBCTL_NORMAL, EP_BUFFER_BYTES)) return -4;
    if (d->dtr && !d->active[EP_IN]) {
        n = d->tx_used < EP_BUFFER_BYTES ? d->tx_used : EP_BUFFER_BYTES;
        if (n || d->zlp_pending) {
            for (i = 0; i < n; i++) buffer(d, EP_IN)[i] = d->tx[(d->tx_tail + i) % TX_BYTES];
            if (transfer(d, EP_IN, DWC3_TRBCTL_NORMAL, n)) return -4;
            d->in_length = n;
        }
    }
    /* Port 1 (High-Speed Data): arm 32 KiB bulk-OUT only when >= 32 KiB ring space free (HW NAK flow control!) */
    if (!d->active[EP_DATA_OUT] && (DWC3_DATA_RX_BYTES - d->data_rx_used) >= DATA_EP_BYTES) {
        if (transfer(d, EP_DATA_OUT, DWC3_TRBCTL_NORMAL, DATA_EP_BYTES)) return -4;
    }
    /* Port 1 bulk-IN: up to 32 KiB per transfer with fast two-segment linear copy */
    if (d->data_dtr && !d->active[EP_DATA_IN]) {
        n = d->data_tx_used < DATA_EP_BYTES ? d->data_tx_used : DATA_EP_BYTES;
        if (n || d->data_zlp_pending) {
            uint8_t *dst = buffer(d, EP_DATA_IN);
            uint32_t first = DWC3_DATA_TX_BYTES - d->data_tx_tail;
            if (first > n) first = n;
            if (first) copy(dst, d->data_tx + d->data_tx_tail, first);
            if (n > first) copy(dst + first, d->data_tx, n - first);
            if (transfer(d, EP_DATA_IN, DWC3_TRBCTL_NORMAL, n)) return -4;
            d->data_in_length = n;
        }
    }
    return 0;
}
static int device_event(struct dwc3 *d, unsigned event)
{
    unsigned i, speed;
    trace(d, DWC3_TRACE_DEVICE_EVENT, event, rd(d, DWC3_DSTS));
    if (event == DWC3_DEVT_USBRST || event == DWC3_DEVT_DISCONN) {
        d->configured = d->dtr = d->data_dtr = d->zlp_pending = d->data_zlp_pending = 0;
        rx_reset(d);
        data_rings_reset(d);
        if (end_noncontrol(d)) return -4;
        if (d->control_state == CTRL_IN_ACTIVE && end_transfer(d, 1)) return -4;
        if (d->control_state == CTRL_OUT_ACTIVE && end_transfer(d, 0)) return -4;
        for (i = 0; i < EP_COUNT; i++) d->active[i] = 0;
        wr(d, DWC3_DALEPENA, 3);
        wr(d, DWC3_DCFG, rd(d, DWC3_DCFG) & ~DWC3_DCFG_DEVADDR_MASK);
        d->control_state = CTRL_SETUP;
        return 0;
    }
    if (event == DWC3_DEVT_CONNECTDONE) {
        speed = rd(d, DWC3_DSTS) & DWC3_DSTS_CONNECTSPD;
        if (speed != DWC3_DSTS_HIGHSPEED && speed != DWC3_DSTS_FULLSPEED1 &&
            speed != DWC3_DSTS_FULLSPEED2) return -6;
        d->full_speed = speed != DWC3_DSTS_HIGHSPEED;
        d->packet_size = d->full_speed ? 64 : 512;
        if (configure_ep(d, 0, DWC3_DEPCMD_TYPE_CONTROL, 64, 1) ||
            configure_ep(d, 1, DWC3_DEPCMD_TYPE_CONTROL, 64, 1) ||
            configure_ep(d, EP_IN, DWC3_DEPCMD_TYPE_BULK, d->packet_size, 1) ||
            configure_ep(d, EP_OUT, DWC3_DEPCMD_TYPE_BULK, d->packet_size, 1) ||
            configure_ep(d, EP_DATA_IN, DWC3_DEPCMD_TYPE_BULK, d->packet_size, 1) ||
            configure_ep(d, EP_DATA_OUT, DWC3_DEPCMD_TYPE_BULK, d->packet_size, 1)) return -4;
        return setup_phase(d);
    }
    if (event == DWC3_DEVT_EVNTOVERFLOW || event == DWC3_DEVT_ERRTICERR) return -7;
    return 0;
}
static int handle_event(struct dwc3 *d, uint32_t event)
{
    unsigned ep, type, status;
    uint32_t residual;
    if (event & 1u) {
        if (((event >> 1) & 127u) == 0) return device_event(d, (event >> 8) & 15u);
        trace(d, DWC3_TRACE_BAD_EVENT, event, 0); return 0;
    }
    ep = (event >> 1) & 31u;
    type = (event >> 6) & 15u;
    status = (event >> 12) & 15u;
    if (ep >= EP_COUNT || ep == 2u || ep == 6u) {
        trace(d, DWC3_TRACE_BAD_EVENT, event, 1); return 0;
    }
    if (type == DWC3_DEPEVT_XFERCOMPLETE) {
        if (!d->active[ep]) return 0;
        sync(d, trb(d, ep), 64, DWC3_FROM_DEVICE);
        residual = trb(d, ep)->size & DWC3_TRB_SIZE_MASK;
        d->active[ep] = 0;
        if (status & DEPEVT_STATUS_BUSERR) return -8;
        if (ep < 2 && DWC3_TRB_SIZE_TRBSTS(trb(d, ep)->size) == DWC3_TRBSTS_SETUP_PENDING)
            return setup_phase(d);
        if (ep < 2) return control_complete(d, ep, residual);
        if (DWC3_TRB_SIZE_TRBSTS(trb(d, ep)->size) != DWC3_TRBSTS_OK) return -8;
        if (ep == EP_OUT) {
            if (residual > EP_BUFFER_BYTES) return -8;
            uint32_t got = EP_BUFFER_BYTES - residual;
            if (got) {
                sync(d, buffer(d, EP_OUT), (got + 63u) & ~63u, DWC3_FROM_DEVICE);
                rx_push(d, buffer(d, EP_OUT), got);
            }
        } else if (ep == EP_IN) {
            if (residual > d->in_length) return -8;
            uint32_t sent = d->in_length - residual;
            d->tx_tail = (d->tx_tail + sent) % TX_BYTES;
            d->tx_used -= sent;
            d->zlp_pending = d->in_length != 0 && residual == 0 &&
                             (d->in_length % d->packet_size) == 0;
        } else if (ep == EP_DATA_OUT) {
            if (residual > DATA_EP_BYTES) return -8;
            uint32_t got = DATA_EP_BYTES - residual;
            if (got) {
                uint32_t sbytes = (got + 63u) & ~63u;
                if (sbytes > DATA_EP_BYTES) sbytes = DATA_EP_BYTES;
                sync(d, buffer(d, EP_DATA_OUT), sbytes, DWC3_FROM_DEVICE);
                data_rx_push(d, buffer(d, EP_DATA_OUT), got);
            }
        } else if (ep == EP_DATA_IN) {
            if (residual > d->data_in_length) return -8;
            uint32_t sent = d->data_in_length - residual;
            d->data_tx_tail = (d->data_tx_tail + sent) & DATA_TX_MASK;
            d->data_tx_used -= sent;
            d->data_zlp_pending = d->data_in_length != 0 && residual == 0 &&
                                  (d->data_in_length % d->packet_size) == 0;
        }
    } else if (type == DWC3_DEPEVT_XFERNOTREADY && !d->active[ep] && ep < 2) {
        return control_not_ready(d, ep, status);
    }
    return 0;
}

size_t dwc3_context_bytes(void) { return sizeof(struct dwc3); }
int dwc3_init(void *context, size_t context_bytes,
                  const struct dwc3_platform *platform,
                  const struct dwc3_identity *identity,
                  void *dma_cpu, uint64_t dma_device, size_t dma_bytes)
{
    struct dwc3 *d = context;
    unsigned ep, interrupts, total_eps, in_eps;
    uint32_t id, params;
    size_t manufacturer_chars, product_chars, serial_chars;
    if (!context || ((uintptr_t)context & 7u) || context_bytes < sizeof(*d) ||
        !platform || !platform->read32 || !platform->write32 || !platform->delay_us ||
        !platform->dma_sync || !platform->barrier || !dma_cpu ||
        ((uintptr_t)dma_cpu & (DWC3_DMA_ALIGNMENT - 1)) ||
        (dma_device & (DWC3_DMA_ALIGNMENT - 1)) ||
        dma_device > UINT64_MAX - DWC3_DMA_BYTES || dma_bytes < DWC3_DMA_BYTES)
        return -1;
    if (!identity || !identity->vid || !identity->pid ||
        !(manufacturer_chars = identity_chars(identity->manufacturer)) ||
        !(product_chars = identity_chars(identity->product)) ||
        !(serial_chars = identity_chars(identity->serial))) return -1;
    zero(d, sizeof(*d)); copy(&d->io, platform, sizeof(*platform));
    copy(d->device_descriptor, device_descriptor, sizeof(device_descriptor));
    d->device_descriptor[8] = (uint8_t)identity->vid;
    d->device_descriptor[9] = (uint8_t)(identity->vid >> 8);
    d->device_descriptor[10] = (uint8_t)identity->pid;
    d->device_descriptor[11] = (uint8_t)(identity->pid >> 8);
    string_descriptor(d->manufacturer, identity->manufacturer, manufacturer_chars);
    string_descriptor(d->product, identity->product, product_chars);
    string_descriptor(d->serial, identity->serial, serial_chars);
    d->dma_cpu = dma_cpu; d->dma_device = dma_device;
    d->packet_size = 512;
    d->line_coding[0] = 0; d->line_coding[1] = 0xc2; d->line_coding[2] = 1; d->line_coding[6] = 8;
    copy(d->data_line_coding, d->line_coding, 7);
    id = rd(d, DWC3_GSNPSID); trace(d, DWC3_TRACE_ID, id, 0);
    if ((id & 0xffff0000u) != 0x55330000u && (id & 0xffff0000u) != 0x33310000u &&
        (id & 0xffff0000u) != 0x33320000u)
        return -2;
    d->usb31 = (id & 0xffff0000u) == 0x33310000u || (id & 0xffff0000u) == 0x33320000u;
    params = rd(d, DWC3_GHWPARAMS3);
    total_eps = (params >> 12) & 63u;
    in_eps = (params >> 18) & 31u;
    if (total_eps < EP_COUNT || in_eps < 5 || in_eps > total_eps || total_eps - in_eps < 5) {
        trace(d, DWC3_TRACE_ID, DWC3_GHWPARAMS3, params);
        return -2;
    }
    params = rd(d, DWC3_GHWPARAMS1);
    interrupts = (params >> 15) & 63u;
    if (!interrupts || interrupts > 32) {
        trace(d, DWC3_TRACE_ID, DWC3_GHWPARAMS1, params);
        return -2;
    }
    wr(d, DWC3_DCTL, rd(d, DWC3_DCTL) & ~DWC3_DCTL_RUN_STOP);
    if (wait_mask(d, DWC3_DSTS, DWC3_DSTS_DEVCTRLHLT, DWC3_DSTS_DEVCTRLHLT)) return -3;
    wr(d, DWC3_GUSB2PHYCFG(0),
       rd(d, DWC3_GUSB2PHYCFG(0)) & ~(DWC3_GUSB2PHYCFG_SUSPHY | (1u << 8)));
    wr(d, DWC3_GUSB3PIPECTL(0),
       rd(d, DWC3_GUSB3PIPECTL(0)) & ~DWC3_GUSB3PIPECTL_SUSPHY);
    d->io.delay_us(d->io.cookie, 1000);
    wr(d, DWC3_DCTL, (rd(d, DWC3_DCTL) & ~(DWC3_DCTL_RUN_STOP | (0xfu << 5))) |
                     DWC3_DCTL_CSFTRST);
    if (wait_mask_limit(d, DWC3_DCTL, DWC3_DCTL_CSFTRST, 0, 200000u)) return -3;
    wr(d, DWC3_GUSB2PHYCFG(0),
       rd(d, DWC3_GUSB2PHYCFG(0)) & ~(DWC3_GUSB2PHYCFG_SUSPHY | (1u << 8)));
    if (d->usb31)
        wr(d, DWC3_GUCTL1, ((rd(d, DWC3_GUCTL1) | 0x81000000u) & ~0xe00000u) | 0x600000u);
    wr(d, DWC3_DEVTEN, 0); wr(d, DWC3_DALEPENA, 0);
    for (ep = 0; ep < interrupts; ep++) {
        wr(d, DWC3_GEVNTSIZ(ep), 1u << 31);
        params = rd(d, DWC3_GEVNTCOUNT(ep)) & DWC3_GEVNTCOUNT_MASK;
        wr(d, DWC3_GEVNTCOUNT(ep), params);
        wr(d, DWC3_GEVNTADRLO(ep), 0); wr(d, DWC3_GEVNTADRHI(ep), 0);
    }
    zero(dma_cpu, DWC3_DMA_BYTES);
    sync(d, dma_cpu, DWC3_DMA_BYTES, DWC3_TO_DEVICE);
    wr(d, DWC3_GCTL, (rd(d, DWC3_GCTL) & ~(DWC3_GCTL_PRTCAPDIR(3) |
         DWC3_GCTL_GBLHIBERNATIONEN)) | DWC3_GCTL_PRTCAPDIR(DWC3_GCTL_PRTCAP_DEVICE));
    wr(d, DWC3_DCFG, (rd(d, DWC3_DCFG) & ~(DWC3_DCFG_SPEED_MASK | DWC3_DCFG_DEVADDR_MASK |
         DWC3_DCFG_LPM_CAP)) | DWC3_DCFG_HIGHSPEED);
    wr(d, DWC3_GEVNTADRLO(0), (uint32_t)dma_device);
    wr(d, DWC3_GEVNTADRHI(0), (uint32_t)(dma_device >> 32));
    wr(d, DWC3_GEVNTSIZ(0), EVENT_BYTES | (1u << 31));
    wr(d, DWC3_GEVNTCOUNT(0), 0);
    wr(d, DWC3_DEVTEN, DWC3_DEVTEN_DISCONNEVTEN | DWC3_DEVTEN_USBRSTEN |
         DWC3_DEVTEN_CONNECTDONEEN | DWC3_DEVTEN_EVNTOVERFLOWEN | DWC3_DEVTEN_ERRTICERREN);
    if (ep_command(d, 0, DWC3_DEPCMD_DEPSTARTCFG, 0, 0, 0)) goto fail;
    for (ep = 0; ep < EP_COUNT; ep++) {
        if (ep == 2u || ep == 6u) continue;
        unsigned type = ep < 2 ? DWC3_DEPCMD_TYPE_CONTROL :
                        (ep == EP_NOTIFY || ep == EP_DATA_NOTIFY) ? DWC3_DEPCMD_TYPE_INTR :
                        DWC3_DEPCMD_TYPE_BULK;
        unsigned mps = ep < 2 ? 64 :
                       (ep == EP_NOTIFY || ep == EP_DATA_NOTIFY) ? 16 : 512;
        if (configure_ep(d, ep, type, mps, 0)) goto fail;
    }
    wr(d, DWC3_DALEPENA, 3);
    d->initialized = 1;
    return 0;
fail:
    wr(d, DWC3_DEVTEN, 0); wr(d, DWC3_DALEPENA, 0); return -4;
}
int dwc3_start(struct dwc3 *d)
{
    if (!d || !d->initialized || d->failed) return -1;
    wr(d, DWC3_DCTL, rd(d, DWC3_DCTL) | DWC3_DCTL_RUN_STOP);
    d->running = 1; return 0;
}
int dwc3_poll(struct dwc3 *d, unsigned budget)
{
    uint32_t bytes, event;
    unsigned done = 0;
    int ret = 0;
    if (!d || !d->running || d->failed) return -1;
    if (budget > 256) budget = 256;
    bytes = rd(d, DWC3_GEVNTCOUNT(0)) & DWC3_GEVNTCOUNT_MASK;
    if (bytes > EVENT_BYTES) { d->failed = -7; return -7; }
    while (bytes >= 4 && done < budget) {
        uint8_t *p = d->dma_cpu + d->event_offset;
        sync(d, p, 4, DWC3_FROM_DEVICE);
        event = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
                ((uint32_t)p[3] << 24);
        d->event_offset = (d->event_offset + 4) % EVENT_BYTES;
        ret = handle_event(d, event);
        d->events++; d->last_event = event;
        wr(d, DWC3_GEVNTCOUNT(0), 4);
        done++; bytes -= 4;
        if (ret) { d->failed = ret; return ret; }
    }
    ret = pump(d);
    if (ret) { d->failed = ret; return ret; }
    return (int)done;
}
size_t dwc3_queue(struct dwc3 *d, const void *bytes, size_t count)
{
    const uint8_t *p = bytes;
    size_t n = count, i;
    if (!d || !d->initialized || !bytes) return 0;
    if (n > TX_BYTES - d->tx_used) n = TX_BYTES - d->tx_used;
    for (i = 0; i < n; i++) { d->tx[d->tx_head] = p[i]; d->tx_head = (d->tx_head + 1) % TX_BYTES; }
    d->tx_used += (uint32_t)n;
    d->dropped += count - n;
    return n;
}
size_t dwc3_read(struct dwc3 *d, void *bytes, size_t count)
{
    uint8_t *to = bytes;
    size_t n, i;
    if (!d || !bytes || !count) return 0;
    n = count < d->rx_used ? count : d->rx_used;
    for (i = 0; i < n; i++) {
        to[i] = d->rx[d->rx_tail];
        d->rx_tail = (d->rx_tail + 1u) % DWC3_RX_BYTES;
    }
    d->rx_used -= (uint32_t)n;
    return n;
}
int dwc3_data_ready(const struct dwc3 *d)
{
    return d && d->running && !d->failed && d->configured && d->data_dtr;
}
size_t dwc3_data_write(struct dwc3 *d, const void *bytes, size_t count)
{
    const uint8_t *p = bytes;
    size_t avail, n, first;
    if (!d || !d->initialized || !bytes || !count) return 0;
    avail = DWC3_DATA_TX_BYTES - d->data_tx_used;
    n = count < avail ? count : avail;
    first = DWC3_DATA_TX_BYTES - d->data_tx_head;
    if (first > n) first = n;
    if (first) copy(d->data_tx + d->data_tx_head, p, first);
    if (n > first) copy(d->data_tx, p + first, n - first);
    d->data_tx_head = (d->data_tx_head + (uint32_t)n) & DATA_TX_MASK;
    d->data_tx_used += (uint32_t)n;
    return n;
}
size_t dwc3_data_read(struct dwc3 *d, void *bytes, size_t count)
{
    uint8_t *to = bytes;
    size_t n, first;
    if (!d || !bytes || !count) return 0;
    n = count < d->data_rx_used ? count : d->data_rx_used;
    first = DWC3_DATA_RX_BYTES - d->data_rx_tail;
    if (first > n) first = n;
    if (first) copy(to, d->data_rx + d->data_rx_tail, first);
    if (n > first) copy(to + first, d->data_rx, n - first);
    d->data_rx_tail = (d->data_rx_tail + (uint32_t)n) & DATA_RX_MASK;
    d->data_rx_used -= (uint32_t)n;
    return n;
}
size_t dwc3_data_rx_pending(const struct dwc3 *d) { return d ? d->data_rx_used : 0; }
size_t dwc3_data_tx_pending(const struct dwc3 *d) { return d ? d->data_tx_used : 0; }
size_t dwc3_data_tx_free(const struct dwc3 *d) { return d ? (DWC3_DATA_TX_BYTES - d->data_tx_used) : 0; }
uint32_t dwc3_data_rx_generation(const struct dwc3 *d) { return d ? d->data_rx_generation : 0; }

int dwc3_ready(const struct dwc3 *d) { return d && d->running && !d->failed && d->configured && d->dtr; }
size_t dwc3_queued(const struct dwc3 *d) { return d ? d->tx_used : 0; }
uint64_t dwc3_dropped(const struct dwc3 *d) { return d ? d->dropped : 0; }
size_t dwc3_rx_pending(const struct dwc3 *d) { return d ? d->rx_used : 0; }
uint64_t dwc3_rx_overflow(const struct dwc3 *d) { return d ? d->rx_overflow : 0; }
uint32_t dwc3_rx_generation(const struct dwc3 *d) { return d ? d->rx_generation : 0; }
void dwc3_snapshot(struct dwc3 *d, struct dwc3_snapshot *s)
{
    unsigned ep;
    if (!d || !s) return;
    zero(s, sizeof(*s));
    s->events = d->events; s->commands = d->commands; s->last_event = d->last_event;
    s->event_offset = d->event_offset; s->failed = d->failed;
    s->snpsid = rd(d, DWC3_GSNPSID); s->gctl = rd(d, DWC3_GCTL);
    s->dcfg = rd(d, DWC3_DCFG); s->dctl = rd(d, DWC3_DCTL); s->dsts = rd(d, DWC3_DSTS);
    s->event_count = rd(d, DWC3_GEVNTCOUNT(0)); s->enabled_endpoints = rd(d, DWC3_DALEPENA);
    s->configured = d->configured; s->dtr = d->dtr; s->queued = d->tx_used;
    s->rx_pending = d->rx_used; s->rx_generation = d->rx_generation;
    s->rx_overflow = d->rx_overflow;
    for (ep = 0; ep < EP_COUNT; ep++) if (d->active[ep]) s->active_endpoints |= 1u << ep;
}
int dwc3_stop(struct dwc3 *d)
{
    unsigned ep;
    if (!d || !d->initialized) return -1;
    d->dtr = d->data_dtr = d->configured = 0;
    rx_reset(d);
    data_rings_reset(d);
    for (ep = 0; ep < EP_COUNT; ep++) {
        if (ep == 2u || ep == 6u) continue;
        if (ep < 2 && d->control_state != CTRL_IN_ACTIVE && d->control_state != CTRL_OUT_ACTIVE)
            continue;
        if (end_transfer(d, ep)) return -4;
    }
    wr(d, DWC3_DEVTEN, 0); wr(d, DWC3_DALEPENA, 0);
    wr(d, DWC3_DCTL, rd(d, DWC3_DCTL) & ~DWC3_DCTL_RUN_STOP);
    if (wait_mask(d, DWC3_DSTS, DWC3_DSTS_DEVCTRLHLT, DWC3_DSTS_DEVCTRLHLT)) return -3;
    d->running = 0; return 0;
}
""")
print("Wrote Dwc3.c")

# 5. Patch QcomXnuUsbDebug.h (both usbcdc-src and xnu pexpert) to declare data pipe APIs
data_api_block = """
/* High-speed Port 1 binary data pipe (lock-free cross-CPU SPSC rings for /dev/redwood-usb). */
typedef void (*qcom_usb_data_callback)(void);
void qcom_usb_data_set_callbacks(qcom_usb_data_callback on_io, qcom_usb_data_callback wake_worker);
size_t qcom_usb_data_read(void *bytes, size_t count);
size_t qcom_usb_data_write(const void *bytes, size_t count);
size_t qcom_usb_data_rx_pending(void);
size_t qcom_usb_data_tx_free(void);
int qcom_usb_data_ready(void);
uint32_t qcom_usb_data_generation(void);
void qcom_usb_data_flush_rx(void);
"""

for hdr in (MOD / "include/QcomXnuUsbDebug.h", XNU_HDR):
    s = hdr.read_text()
    if "qcom_usb_data_read" not in s:
        needle = "void qcom_usb_debug_get_status(struct qcom_usb_debug_status *status);"
        assert needle in s, f"needle missing in {hdr}"
        hdr.write_text(s.replace(needle, needle + "\n" + data_api_block, 1))
        print(f"Patched {hdr}")

# 6. Patch QcomXnuUsbDebug.c: add 512 KiB lock-free cross-CPU SPSC rings + fast burst polling
dbg_c = MOD / "kernel/QcomXnuUsbDebug.c"
s = dbg_c.read_text()

# Update banner
s = s.replace('static const char banner[] = "QCOM XNU USB CDC ACM v1\\n";',
              'static const char banner[] = "QCOM XNU USB CDC ACM v2 (dual-port)\\n";')

# Insert SPSC data pipe state & functions right before qcom_usb_debug_poll
data_impl = """
/* ---- High-speed Port 1 cross-CPU lock-free SPSC rings (512 KiB each) ---- */
#define QUD_DATA_RING_BYTES 524288u
#define QUD_DATA_RING_MASK  (QUD_DATA_RING_BYTES - 1u)

struct qud_spsc {
    uint8_t buf[QUD_DATA_RING_BYTES];
    uint32_t head; /* producer writes */
    uint32_t tail; /* consumer reads */
};

static struct qud_spsc usb_data_rx_spsc;
static struct qud_spsc usb_data_tx_spsc;
static volatile uint32_t usb_data_ready_flag;
static volatile uint32_t usb_data_gen_cached;
static volatile uint64_t usb_data_burst_until;
static qcom_usb_data_callback usb_data_on_io_cb;
static qcom_usb_data_callback usb_data_wake_worker_cb;

static void qud_fast_copy(void *dst, const void *src, size_t n)
{
    uint8_t *d = dst;
    const uint8_t *s = src;
    while (n >= 8u && (((uintptr_t)d | (uintptr_t)s) & 7u) == 0u) {
        *(uint64_t *)(void *)d = *(const uint64_t *)(const void *)s;
        d += 8u; s += 8u; n -= 8u;
    }
    while (n--) *d++ = *s++;
}

static size_t spsc_used(const struct qud_spsc *r)
{
    uint32_t h = __atomic_load_n(&r->head, __ATOMIC_ACQUIRE);
    uint32_t t = __atomic_load_n(&r->tail, __ATOMIC_ACQUIRE);
    return (size_t)(h - t);
}

static size_t spsc_free(const struct qud_spsc *r)
{
    return QUD_DATA_RING_BYTES - spsc_used(r);
}

static size_t spsc_push(struct qud_spsc *r, const uint8_t *src, size_t count)
{
    uint32_t h = __atomic_load_n(&r->head, __ATOMIC_RELAXED);
    uint32_t t = __atomic_load_n(&r->tail, __ATOMIC_ACQUIRE);
    uint32_t avail = QUD_DATA_RING_BYTES - (h - t);
    uint32_t n = count < avail ? (uint32_t)count : avail;
    if (!n) return 0;
    uint32_t pos = h & QUD_DATA_RING_MASK;
    uint32_t first = QUD_DATA_RING_BYTES - pos;
    if (first > n) first = n;
    qud_fast_copy(r->buf + pos, src, first);
    if (n > first) qud_fast_copy(r->buf, src + first, n - first);
    __atomic_store_n(&r->head, h + n, __ATOMIC_RELEASE);
    return n;
}

static size_t spsc_pop(struct qud_spsc *r, uint8_t *dst, size_t count)
{
    uint32_t t = __atomic_load_n(&r->tail, __ATOMIC_RELAXED);
    uint32_t h = __atomic_load_n(&r->head, __ATOMIC_ACQUIRE);
    uint32_t avail = h - t;
    uint32_t n = count < avail ? (uint32_t)count : avail;
    if (!n) return 0;
    uint32_t pos = t & QUD_DATA_RING_MASK;
    uint32_t first = QUD_DATA_RING_BYTES - pos;
    if (first > n) first = n;
    qud_fast_copy(dst, r->buf + pos, first);
    if (n > first) qud_fast_copy(dst + first, r->buf, n - first);
    __atomic_store_n(&r->tail, t + n, __ATOMIC_RELEASE);
    return n;
}

void qcom_usb_data_set_callbacks(qcom_usb_data_callback on_io, qcom_usb_data_callback wake_worker)
{
    __atomic_store_n(&usb_data_on_io_cb, on_io, __ATOMIC_RELEASE);
    __atomic_store_n(&usb_data_wake_worker_cb, wake_worker, __ATOMIC_RELEASE);
}

size_t qcom_usb_data_read(void *bytes, size_t count)
{
    if (!bytes || !count) return 0;
    size_t got = spsc_pop(&usb_data_rx_spsc, (uint8_t *)bytes, count);
    if (got) {
        qcom_usb_data_callback wake = __atomic_load_n(&usb_data_wake_worker_cb, __ATOMIC_ACQUIRE);
        if (wake) wake();
    }
    return got;
}

size_t qcom_usb_data_write(const void *bytes, size_t count)
{
    if (!bytes || !count) return 0;
    size_t put = spsc_push(&usb_data_tx_spsc, (const uint8_t *)bytes, count);
    if (put) {
        qcom_usb_data_callback wake = __atomic_load_n(&usb_data_wake_worker_cb, __ATOMIC_ACQUIRE);
        if (wake) wake();
    }
    return put;
}

size_t qcom_usb_data_rx_pending(void) { return spsc_used(&usb_data_rx_spsc); }
size_t qcom_usb_data_tx_free(void)    { return spsc_free(&usb_data_tx_spsc); }
int qcom_usb_data_ready(void)         { return (int)__atomic_load_n(&usb_data_ready_flag, __ATOMIC_ACQUIRE); }
uint32_t qcom_usb_data_generation(void) { return __atomic_load_n(&usb_data_gen_cached, __ATOMIC_ACQUIRE); }

void qcom_usb_data_flush_rx(void)
{
    uint32_t h = __atomic_load_n(&usb_data_rx_spsc.head, __ATOMIC_ACQUIRE);
    __atomic_store_n(&usb_data_rx_spsc.tail, h, __ATOMIC_RELEASE);
}

/* Service Port 1 SPSC <-> DWC3 inside acquire() on boot CPU. Returns 1 if data moved. */
static unsigned int service_data_pipe_owned(void)
{
    unsigned int moved = 0;
    static uint8_t stage[32768];
    uint32_t gen;
    int rdy;
    if (!native.core_initialized) return 0;
    rdy = dwc3_data_ready(native.core);
    gen = dwc3_data_rx_generation(native.core);
    __atomic_store_n(&usb_data_ready_flag, rdy ? 1u : 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&usb_data_gen_cached, gen, __ATOMIC_RELEASE);

    /* Move RX: dwc3_data_read -> usb_data_rx_spsc */
    for (;;) {
        size_t rx_avail = dwc3_data_rx_pending(native.core);
        size_t spsc_room = spsc_free(&usb_data_rx_spsc);
        size_t chunk = rx_avail < spsc_room ? rx_avail : spsc_room;
        if (chunk > sizeof(stage)) chunk = sizeof(stage);
        if (!chunk) break;
        size_t got = dwc3_data_read(native.core, stage, chunk);
        if (!got) break;
        (void)spsc_push(&usb_data_rx_spsc, stage, got);
        moved = 1u;
    }

    /* Move TX: usb_data_tx_spsc -> dwc3_data_write */
    if (rdy) {
        for (;;) {
            size_t tx_avail = spsc_used(&usb_data_tx_spsc);
            size_t dwc_room = dwc3_data_tx_free(native.core);
            size_t chunk = tx_avail < dwc_room ? tx_avail : dwc_room;
            if (chunk > sizeof(stage)) chunk = sizeof(stage);
            if (!chunk) break;
            size_t got = spsc_pop(&usb_data_tx_spsc, stage, chunk);
            if (!got) break;
            (void)dwc3_data_write(native.core, stage, got);
            moved = 1u;
        }
    }
    return moved;
}
"""

old_poll_fn = """void qcom_usb_debug_poll(void)
{
    uint64_t flags;
    uint8_t control_bytes[SXNU_CONTROL_WORK_BYTES];
    struct qcom_usb_debug_status control_status = {0};
    uint32_t generation = 0;
    size_t control_bytes_count = 0;
    int observed = 0;
    unsigned int saw_control = 0;
    for (unsigned int iter = 0; iter < 16u; iter++) {
        observed = 0;
        control_bytes_count = 0;
        if (native.status.phase != QCOM_USB_DEBUG_ACTIVE || !acquire(&flags)) break;
        (void)poll_owned();
        if (__atomic_load_n(&control_enabled, __ATOMIC_ACQUIRE) &&
            native.status.phase == QCOM_USB_DEBUG_ACTIVE) {
            buffer_status_owned();
            bytes_copy(&control_status, &native.status, sizeof(control_status));
            generation = dwc3_rx_generation(native.core);
            control_bytes_count = dwc3_read(native.core, control_bytes,
                                            sizeof(control_bytes));
            observed = 1;
        }
        release(flags);
        if (observed && control_bytes_count > 0u) {
            saw_control = 1u;
            control_service(control_bytes, control_bytes_count, generation, &control_status);
        } else {
            break;
        }
    }
    if (saw_control && acquire(&flags)) {
        if (native.status.phase == QCOM_USB_DEBUG_ACTIVE) (void)poll_owned();
        release(flags);
    }
    struct qcom_usb_screenshot_info shot_info;
    __atomic_store_n(&control_activity,
        (saw_control || qcom_usb_shot_info(&shot_info)) ? 1u : 0u, __ATOMIC_RELEASE);
}

int qcom_usb_debug_poll_active(void)
{
    return __atomic_load_n(&control_activity, __ATOMIC_ACQUIRE) != 0u;
}"""

new_poll_fn = data_impl + """
void qcom_usb_debug_poll(void)
{
    uint64_t flags;
    uint8_t control_bytes[SXNU_CONTROL_WORK_BYTES];
    struct qcom_usb_debug_status control_status = {0};
    uint32_t generation = 0;
    size_t control_bytes_count = 0;
    int observed = 0;
    unsigned int saw_control = 0;
    unsigned int saw_data = 0;
    for (unsigned int iter = 0; iter < 32u; iter++) {
        unsigned int data_moved = 0;
        observed = 0;
        control_bytes_count = 0;
        if (native.status.phase != QCOM_USB_DEBUG_ACTIVE || !acquire(&flags)) break;
        (void)poll_owned();
        data_moved = service_data_pipe_owned();
        if (data_moved) {
            saw_data = 1u;
            (void)poll_owned();
            data_moved |= service_data_pipe_owned();
        }
        if (__atomic_load_n(&control_enabled, __ATOMIC_ACQUIRE) &&
            native.status.phase == QCOM_USB_DEBUG_ACTIVE) {
            buffer_status_owned();
            bytes_copy(&control_status, &native.status, sizeof(control_status));
            generation = dwc3_rx_generation(native.core);
            control_bytes_count = dwc3_read(native.core, control_bytes,
                                            sizeof(control_bytes));
            observed = 1;
        }
        release(flags);
        if (observed && control_bytes_count > 0u) {
            saw_control = 1u;
            control_service(control_bytes, control_bytes_count, generation, &control_status);
        } else if (!data_moved) {
            break;
        }
    }
    if ((saw_control || saw_data) && acquire(&flags)) {
        if (native.status.phase == QCOM_USB_DEBUG_ACTIVE) {
            (void)poll_owned();
            if (service_data_pipe_owned()) {
                saw_data = 1u;
                (void)poll_owned();
            }
        }
        release(flags);
    }
    if (saw_data) {
        uint64_t freq = native.status.counter_frequency;
        if (freq)
            __atomic_store_n(&usb_data_burst_until, counter() + freq / 20u, __ATOMIC_RELEASE);
        qcom_usb_data_callback cb = __atomic_load_n(&usb_data_on_io_cb, __ATOMIC_ACQUIRE);
        if (cb) cb();
    }
    struct qcom_usb_screenshot_info shot_info;
    __atomic_store_n(&control_activity,
        (saw_control || qcom_usb_shot_info(&shot_info)) ? 1u : 0u, __ATOMIC_RELEASE);
}

int qcom_usb_debug_poll_active(void)
{
    uint64_t until = __atomic_load_n(&usb_data_burst_until, __ATOMIC_ACQUIRE);
    if (until && counter() < until) return 2;
    if (spsc_used(&usb_data_tx_spsc) > 0u) return 2;
    return __atomic_load_n(&control_activity, __ATOMIC_ACQUIRE) != 0u ? 1 : 0;
}"""

if "service_data_pipe_owned" not in s:
    assert old_poll_fn in s, "old_poll_fn not found in QcomXnuUsbDebug.c"
    s = s.replace(old_poll_fn, new_poll_fn, 1)
    dbg_c.write_text(s)
    print("Patched QcomXnuUsbDebug.c")
else:
    print("QcomXnuUsbDebug.c already patched")
print("APPLY_USBCDC_DUAL_T57_OK")
