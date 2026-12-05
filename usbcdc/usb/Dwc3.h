/* SPDX-License-Identifier: MIT */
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
void dwc3_irq_set_mask(struct dwc3 *dev, int mask);
uint32_t dwc3_event_pending_bytes(struct dwc3 *dev);
int dwc3_stop(struct dwc3 *dev);
const void *dwc3_descriptor(const struct dwc3 *dev, unsigned int type, unsigned int index,
                               int full_speed, size_t *length);
#endif
