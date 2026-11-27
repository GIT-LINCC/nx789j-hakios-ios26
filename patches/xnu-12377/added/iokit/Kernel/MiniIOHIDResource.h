/*
 * MiniIOHIDResource.h -- Stand-in for Apple's IOHIDResource / IOHIDResourceDeviceUserClient
 * (verified against iOS 26 23G90 IOKit.framework IOHIDUserDevice ABI).
 *
 * Allows stock iOS bluetoothd (Classic HID & BLE HOGP keyboards, mice, media/headset
 * consumer controls, and gamepads) to create virtual HID devices via:
 *   IOServiceMatching("IOHIDResource") -> IOServiceOpen(service, task, 0, &conn)
 *   - Selector 0 (Create):            scalar[0]=options, struct=IOCFSerialize(propsDict)
 *   - Selector 1 (Terminate):         clean teardown + release held buttons
 *   - Selector 2 (HandleReport):      scalar[0]=timestamp, struct=raw HID report (sync & async)
 *   - Selector 3 (PostReportResponse): scalar[0..1], optional struct payload
 *   - Selector 4 (Activate):          queue/notification port ready handshake
 *   - Selector 5 (PostReportResult):  scalar[0]=result
 *   - clientMemoryForType(0):         IOSharedDataQueue backing memory
 *   - registerNotificationPort(p,0,r): queue wake Mach port
 *   - getService():                   created IOHIDUserDevice nub (CopyProperty / RegEntryID)
 *   - setProperties():                IOConnectSetCFProperty updates on IOHIDUserDevice
 *
 * Pure HID report descriptor parser and report decoder are shared with host ASan+UBSan
 * unit tests (scripts/kernel/test_hid_host.py) when compiled without KERNEL defined.
 */
#ifndef _IOKIT_MINIIOHIDRESOURCE_H_
#define _IOKIT_MINIIOHIDRESOURCE_H_

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/* ---- Resource limits (strict kernel safety bounds) ---- */
#define MINI_HID_MAX_DESCRIPTOR_BYTES   4096u
#define MINI_HID_MAX_XML_BYTES          32768u
#define MINI_HID_MAX_REPORT_BYTES       1024u
#define MINI_HID_MAX_DEVICES            16u
#define MINI_HID_MAX_ITEMS              64u
#define MINI_HID_MAX_GLOBAL_STACK       8u
#define MINI_HID_MAX_LOCAL_USAGES       32u
#define MINI_HID_EVENT_RING_CAP         256u
#define MINI_HID_QUEUE_CAPACITY         16384u
#define MINI_HID_MAX_PROPS_COPY         64u

/* ---- IOHIDResourceDeviceUserClient externalMethod selectors (23G90 IOKit ABI) ---- */
enum mini_hid_uc_selector {
	kMiniHIDMethodCreate             = 0,
	kMiniHIDMethodTerminate          = 1,
	kMiniHIDMethodHandleReport       = 2,
	kMiniHIDMethodPostReportResponse = 3,
	kMiniHIDMethodActivate           = 4,
	kMiniHIDMethodPostReportResult   = 5,
	kMiniHIDMethodCount              = 6,
};

/* ---- Standard USB HID 1.11 Usage Pages & Usages ---- */
#define MINI_HID_PAGE_GENERIC_DESKTOP   0x01u
#define MINI_HID_PAGE_KEYBOARD          0x07u
#define MINI_HID_PAGE_BUTTON            0x09u
#define MINI_HID_PAGE_CONSUMER          0x0cu

#define MINI_HID_USAGE_GD_POINTER       0x01u
#define MINI_HID_USAGE_GD_MOUSE         0x02u
#define MINI_HID_USAGE_GD_JOYSTICK      0x04u
#define MINI_HID_USAGE_GD_GAMEPAD       0x05u
#define MINI_HID_USAGE_GD_KEYBOARD      0x06u
#define MINI_HID_USAGE_GD_X             0x30u
#define MINI_HID_USAGE_GD_Y             0x31u
#define MINI_HID_USAGE_GD_Z             0x32u
#define MINI_HID_USAGE_GD_RX            0x33u
#define MINI_HID_USAGE_GD_RY            0x34u
#define MINI_HID_USAGE_GD_RZ            0x35u
#define MINI_HID_USAGE_GD_WHEEL         0x38u
#define MINI_HID_USAGE_GD_HAT           0x39u

#define MINI_HID_USAGE_CONS_POWER       0x30u
#define MINI_HID_USAGE_CONS_MENU        0x40u
#define MINI_HID_USAGE_CONS_NEXT        0xb5u
#define MINI_HID_USAGE_CONS_PREV        0xb6u
#define MINI_HID_USAGE_CONS_STOP        0xb7u
#define MINI_HID_USAGE_CONS_PLAY_PAUSE  0xcdu
#define MINI_HID_USAGE_CONS_MUTE        0xe2u
#define MINI_HID_USAGE_CONS_VOL_UP      0xe9u
#define MINI_HID_USAGE_CONS_VOL_DOWN    0xeau
#define MINI_HID_USAGE_CONS_AC_HOME     0x223u
#define MINI_HID_USAGE_CONS_AC_BACK     0x224u

/* Mirror of bsd/sys/redwood_input.h button constants (not on iokit/ include path) */
#define MINI_HID_RW_BUTTON_DOWN         4u
#define MINI_HID_RW_BUTTON_UP           5u
#define MINI_HID_RW_BTN_LOCK            1u
#define MINI_HID_RW_BTN_VOL_UP          2u
#define MINI_HID_RW_BTN_VOL_DOWN        3u
#define MINI_HID_RW_BTN_HOME            4u

/* Decoded HID event categories */
enum mini_hid_event_kind {
	MINI_HID_EV_NONE     = 0,
	MINI_HID_EV_KEY      = 1,
	MINI_HID_EV_CONSUMER = 2,
	MINI_HID_EV_POINTER  = 3,
	MINI_HID_EV_GAMEPAD  = 4,
};

struct mini_hid_field {
	uint8_t  report_id;
	uint8_t  is_array;
	uint8_t  is_relative;
	uint8_t  is_signed;
	uint16_t usage_page;
	uint16_t bit_offset;
	uint16_t bit_size;
	uint16_t count;
	uint32_t usage_min;
	uint32_t usage_max;
	int32_t  logical_min;
	int32_t  logical_max;
};

struct mini_hid_parsed_desc {
	uint32_t              num_fields;
	bool                  has_report_ids;
	uint16_t              primary_usage_page;
	uint16_t              primary_usage;
	struct mini_hid_field fields[MINI_HID_MAX_ITEMS];
};

struct mini_hid_decoded_event {
	uint64_t timestamp;
	uint32_t device_id;
	uint32_t kind;          /* enum mini_hid_event_kind */
	uint16_t usage_page;
	uint16_t usage;
	int32_t  value;
	int32_t  x;
	int32_t  y;
	int32_t  wheel;
	uint32_t buttons;
	uint8_t  modifiers;
	uint8_t  report_id;
};

struct mini_hid_stats {
	uint32_t active_devices;
	uint32_t total_created;
	uint32_t total_terminated;
	uint32_t total_reports;
	uint32_t total_async_reports;
	uint32_t total_events;
	uint32_t total_button_posts;
	uint32_t ring_dropped;
};

#ifdef __cplusplus
extern "C" {
#endif

/* Pure, allocation-free HID descriptor parser & report decoder (host-testable) */
bool   mini_hid_parse_descriptor(const uint8_t *desc, size_t len,
           struct mini_hid_parsed_desc *out);
size_t mini_hid_decode_report(const struct mini_hid_parsed_desc *desc,
           const uint8_t *report, size_t len, uint64_t timestamp, uint32_t device_id,
           struct mini_hid_decoded_event *out, size_t out_cap);
bool   mini_hid_map_consumer_to_redwood_button(uint16_t usage, uint32_t *button_out);
void   mini_hid_button_mask_edges(uint32_t old_mask, uint32_t new_mask,
           uint32_t *down_mask_out, uint32_t *up_mask_out);

#ifdef KERNEL
void   MiniIOHIDResourceGetStats(struct mini_hid_stats *out);
#endif

#ifdef __cplusplus
}
#endif

#if defined(KERNEL) && defined(__cplusplus)
class IOService;
void MiniIOHIDResourceStart(IOService * provider);
#endif

#endif /* _IOKIT_MINIIOHIDRESOURCE_H_ */
