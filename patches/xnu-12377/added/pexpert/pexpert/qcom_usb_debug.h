/* SPDX-License-Identifier: MIT */
#ifndef _PEXPERT_QCOM_USB_DEBUG_H_
#define _PEXPERT_QCOM_USB_DEBUG_H_

#include <stddef.h>
#include <stdint.h>

#ifndef XNU_QCOM_USB_DEBUG
#define XNU_QCOM_USB_DEBUG 1
#endif

enum qcom_usb_debug_phase {
	QCOM_USB_DEBUG_NOT_INITIALIZED,
	QCOM_USB_DEBUG_DISABLED,
	QCOM_USB_DEBUG_PREPARING,
	QCOM_USB_DEBUG_ACTIVE,
	QCOM_USB_DEBUG_STOPPED,
	QCOM_USB_DEBUG_REFUSED,
	QCOM_USB_DEBUG_IO_FAILED
};

struct qcom_usb_debug_status {
	uint32_t phase, error;
	int32_t core_result;
	uint32_t qcom_result, restore_result, dma_mode, dma_lease_active;
	uint32_t vbus_owned, vbus_saved;
	uint32_t phy_owned, phy_saved, phy_applied, phy_restoring, stop_failed;
	uint32_t dma_address_width, hwparams0;
	uint32_t last_trace, trace_a, trace_b, traces;
	uint32_t poll_calls, last_poll_events, io_failed;
	uint64_t dma_pa, counter_frequency, cache_line, dropped;
	uint32_t domain_result, domain_stage, domain_bank, domain_slot, domain_asid;
	uint64_t tables_pa, dma_iova, domain_last_address, domain_last_expected, domain_last_readback;
	uint32_t diag_enabled, diag_checkpoint;
	uint64_t buffer_capacity, buffer_pending, buffer_high_water, buffer_accepted;
	uint64_t buffer_overflow, buffer_contended, buffer_replayed, transport_pending;
	uint64_t rx_overflow, control_replies;
	uint32_t rx_pending, rx_generation;
	uint32_t control_enabled, control_hook_owned, control_reboot_state, control_rejected;
	uint32_t prepare_result, prepare_stage, prepare_readback;
};

enum qcom_usb_framebuffer_format {
	QCOM_USB_BGRA8888 = 1,
	QCOM_USB_RGBA8888 = 2
};

struct qcom_usb_framebuffer {
	const volatile uint8_t *pixels;
	size_t bytes;
	uint32_t width, height, stride;
	enum qcom_usb_framebuffer_format format;
};

typedef int (*qcom_usb_screenshot_capture)(void *cookie, uint8_t *rgb,
    size_t capacity, uint32_t *width, uint32_t *height);

#ifdef __cplusplus
extern "C" {
#endif

int qcom_usb_debug_init(void);
int qcom_usb_debug_boot_cpu(void);
void qcom_usb_debug_putc(char c);
size_t qcom_usb_debug_write(const void *bytes, size_t count);
void qcom_usb_debug_poll(void);
int qcom_usb_debug_poll_active(void);
int qcom_usb_debug_control_start(void);
int qcom_usb_debug_control_take_reboot(void);
int qcom_usb_debug_control_arm_reboot(void);
void qcom_usb_debug_control_reboot_failed(int result);
int qcom_usb_debug_wait_drained(unsigned int timeout_ms);
void qcom_usb_debug_panic_prepare(void);
void qcom_usb_debug_panic_drain(void);
int qcom_usb_debug_stop(void);
void qcom_usb_debug_get_status(struct qcom_usb_debug_status *status);

/* High-speed Port 1 binary data pipe (lock-free cross-CPU SPSC rings for /dev/redwood-usb). */
struct qcom_usb_data_stats {
    uint32_t ready;
    uint32_t generation;
    uint32_t speed_mbps;
    uint32_t max_packet;
    uint32_t tx_trb_max;
    uint32_t ep_in_active;
    uint32_t ep_out_active;
    uint32_t zlp_pending;
    uint32_t irq_armed;
    uint32_t suspended;
    uint32_t rx_spsc_used;
    uint32_t tx_spsc_used;
    uint32_t tx_spsc_free;
    uint32_t dwc_rx_pending;
    uint32_t dwc_tx_pending;
    uint32_t dwc_tx_free;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t tx_chunks;
    uint64_t tx_zlp;
    uint64_t tx_errors;
    uint64_t rx_errors;
    uint64_t rx_overflow;
};
typedef void (*qcom_usb_data_callback)(void);
void qcom_usb_data_set_callbacks(qcom_usb_data_callback on_io, qcom_usb_data_callback wake_worker);
size_t qcom_usb_data_read(void *bytes, size_t count);
size_t qcom_usb_data_write(const void *bytes, size_t count);
size_t qcom_usb_data_rx_pending(void);
size_t qcom_usb_data_tx_free(void);
int qcom_usb_data_ready(void);
uint32_t qcom_usb_data_generation(void);
void qcom_usb_data_flush_rx(void);
void qcom_usb_data_get_stats(struct qcom_usb_data_stats *out);

/* Phase U1 DRD coordination: pause/resume DWC3 device mode while keeping SID 0x40 bypass lease. */
int qcom_usb_debug_suspend_for_host(void);
int qcom_usb_debug_resume_device(void);
int qcom_usb_debug_is_suspended(void);

/* v23 DWC3 GICv3 SPI interrupt coordination (INTID 165 on SM8750). */
typedef void (*qcom_usb_irq_quiesce_cb)(int quiesce);
void qcom_usb_debug_set_irq_quiesce_cb(qcom_usb_irq_quiesce_cb cb);
int qcom_usb_debug_irq_top_half(void);
int qcom_usb_debug_irq_arm(void);
void qcom_usb_debug_irq_disarm(void);

/* Wave-68 self-healing DWC3 device recovery & enumeration stall watchdog coordination. */
#define QCOM_USB_RECOVER_REASON_NONE    0u
#define QCOM_USB_RECOVER_REASON_IOFAIL  1u
#define QCOM_USB_RECOVER_REASON_STALL   2u
#define QCOM_USB_RECOVER_REASON_MANUAL  3u

struct qcom_usb_recover_stats {
    uint32_t configured;
    uint32_t bus_resets;
    uint32_t ep0_activity;
    uint32_t com6_errors;
    uint32_t recovering;
    uint32_t recoveries;
    uint32_t recover_ok;
    uint32_t recover_err;
    uint32_t iofail_recoveries;
    uint32_t stall_recoveries;
    uint32_t manual_recoveries;
    uint32_t cable_online;
    uint32_t cable_attach_edges;
    uint32_t irq_storm_resets;
};
int qcom_usb_debug_recover_begin(void);
int qcom_usb_debug_recover_finish(void);
int qcom_usb_debug_is_recovering(void);
void qcom_usb_debug_note_recover_reason(uint32_t reason);
void qcom_usb_debug_note_cable_state(int online);
void qcom_usb_debug_note_irq_storm_reset(void);
void qcom_usb_debug_boost_enum_window(uint32_t ms);
void qcom_usb_debug_get_recover_stats(struct qcom_usb_recover_stats *out);

/* Wave 17 3rd IAD: USB-IF CDC-NCM 1.0 high-speed Ethernet (lock-free cross-CPU rings for en1). */
struct qcom_usb_ncm_stats {
    uint32_t enabled;
    uint32_t link_up;
    uint32_t alt_setting;
    uint32_t speed_bps;
    uint32_t ntb_in_max;
    uint32_t pkt_filter;
    uint32_t generation;
    uint32_t txfifo_depth_words;
    uint32_t disable_reason;
    uint32_t setup_reqs;
    uint32_t stalls;
    uint32_t last_setup_req;
    uint32_t notif_stage;
    uint32_t ep11_active;
    uint32_t rx_ring_used;
    uint32_t tx_ring_used;
    uint64_t notif_tx;
    uint64_t rx_ntbs;
    uint64_t rx_frames;
    uint64_t rx_bytes;
    uint64_t rx_drops;
    uint64_t rx_errors;
    uint64_t tx_ntbs;
    uint64_t tx_frames;
    uint64_t tx_bytes;
    uint64_t tx_drops;
    uint64_t tx_errors;
};
typedef void (*qcom_usb_ncm_event_cb)(void);
void qcom_usb_ncm_set_callbacks(qcom_usb_ncm_event_cb on_event, qcom_usb_ncm_event_cb wake_worker);
int qcom_usb_ncm_tx_enqueue(const void *frame, size_t len);
size_t qcom_usb_ncm_rx_dequeue(void *frame_out, size_t cap);
int qcom_usb_ncm_link_up(void);
uint32_t qcom_usb_ncm_speed_bps(void);
void qcom_usb_ncm_refresh_link(void);
void qcom_usb_ncm_get_stats(struct qcom_usb_ncm_stats *out);

/* Wave 18 4th function: USB Still Image / MTP 1.1 (lock-free cross-CPU rings for /dev/redwood-mtp). */
struct qcom_usb_mtp_stats {
    uint32_t enabled;
    uint32_t active;
    uint32_t max_packet;
    uint32_t generation;
    uint32_t cancel_seq;
    uint32_t cancel_txid;
    uint32_t txfifo_depth_words;
    uint32_t rx_ring_used;
    uint32_t tx_ring_used;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t resets;
    uint64_t drops;
};
typedef void (*qcom_usb_mtp_callback)(void);
void qcom_usb_mtp_set_callbacks(qcom_usb_mtp_callback on_io, qcom_usb_mtp_callback wake_worker);
size_t qcom_usb_mtp_read(void *bytes, size_t count);
size_t qcom_usb_mtp_write(const void *bytes, size_t count);
size_t qcom_usb_mtp_rx_pending(void);
size_t qcom_usb_mtp_tx_free(void);
size_t qcom_usb_mtp_tx_pending(void);
int qcom_usb_mtp_tx_idle(void);
int qcom_usb_mtp_enabled(void);
int qcom_usb_mtp_active(void);
uint32_t qcom_usb_mtp_max_packet(void);
uint32_t qcom_usb_mtp_generation(void);
uint32_t qcom_usb_mtp_cancel_seq(void);
uint32_t qcom_usb_mtp_cancel_txid(void);
void qcom_usb_mtp_flush(void);
void qcom_usb_mtp_request_zlp(void);
int qcom_usb_mtp_send_event(const void *bytes, size_t len);
void qcom_usb_mtp_get_stats(struct qcom_usb_mtp_stats *out);

int qcom_usb_debug_register_screenshot(qcom_usb_screenshot_capture capture, void *cookie);
int qcom_usb_debug_register_framebuffer(const struct qcom_usb_framebuffer *framebuffer);

#ifdef __cplusplus
}
#endif

#endif /* _PEXPERT_QCOM_USB_DEBUG_H_ */
