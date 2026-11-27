/*
 * MiniIOHIDResource.cpp -- Minimal, safe IOHIDResource + IOHIDResourceDeviceUserClient
 * + IOHIDUserDevice stand-in for Apple's closed IOHIDFamily on iOS 26 (23G90).
 *
 * Verified directly against 23G90 IOKit.framework (_IOHIDUserDeviceCreateWithOptions,
 * _IOHIDUserDeviceActivate, _IOHIDUserDeviceCancel, _IOHIDUserDeviceHandleReportWithTimeStamp,
 * _IOHIDUserDeviceHandleReportAsyncWithTimeStamp, _IOHIDUserDeviceCopyProperty,
 * _IOHIDUserDeviceSetProperty).
 *
 * Bridges Bluetooth Classic HID & BLE HOGP reports from bluetoothd into:
 *   1. Immediate Consumer Control hardware button delivery via redwood_touch_post()
 *      (Volume Up/Down, Lock/Power, Home/Menu) with per-device edge tracking and
 *      guaranteed button-release on device termination.
 *   2. Bounded lock-protected decoded HID event ring (Keyboard, Consumer, Pointer,
 *      Gamepad) plus live IORegistry telemetry on IOHIDResource & IOHIDUserDevice.
 *
 * Safety invariants:
 *   - Pure integer logic (FP_ARITH=0), zero ml_io_unmap, zero shared Wi-Fi/BT rail access.
 *   - All descriptor/report/XML inputs strictly bounds-checked.
 *   - redwood_touch_post() is ALWAYS invoked outside all MiniIOHIDResource locks.
 *   - All IOKit object retains/releases and Mach notification ports balanced across
 *     Create, Activate, Terminate, clientClose, stop, and free.
 */
#include "MiniIOHIDResource.h"

#ifdef KERNEL
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOSharedDataQueue.h>
#include <libkern/c++/OSCollectionIterator.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/c++/OSUnserialize.h>
#include <kern/clock.h>
#include <sys/proc.h>
#include <sys/systm.h>
#include "MiniDrivers.h"

extern "C" void redwood_touch_post(uint32_t type, uint32_t finger, uint32_t x, uint32_t y);
extern "C" void redwood_tl(const char * format, ...) __printflike(1, 2);
#define HIDLog(...) redwood_tl(__VA_ARGS__)
#else
#include <string.h>
#endif

/* ========================================================================== */
/* Pure USB HID 1.11 Report Descriptor Parser & Report Decoder                */
/* ========================================================================== */

static uint32_t
hid_item_u32(const uint8_t *p, uint8_t size)
{
	if (size == 1u) {
		return (uint32_t)p[0];
	}
	if (size == 2u) {
		return (uint32_t)p[0] | ((uint32_t)p[1] << 8);
	}
	if (size == 4u) {
		return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
		       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
	}
	return 0u;
}

static int32_t
hid_item_s32(const uint8_t *p, uint8_t size)
{
	if (size == 1u) {
		return (int32_t)(int8_t)p[0];
	}
	if (size == 2u) {
		uint16_t u = (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
		return (int32_t)(int16_t)u;
	}
	if (size == 4u) {
		uint32_t u = hid_item_u32(p, 4u);
		return (int32_t)u;
	}
	return 0;
}

static uint32_t
hid_extract_bits_u32(const uint8_t *buf, size_t buf_len, uint32_t bit_off, uint32_t bit_size)
{
	uint32_t val = 0u;

	if (buf == NULL || bit_size == 0u || bit_size > 32u) {
		return 0u;
	}
	if ((uint64_t)bit_off + (uint64_t)bit_size > (uint64_t)buf_len * 8ULL) {
		return 0u;
	}
	for (uint32_t i = 0u; i < bit_size; i++) {
		uint32_t pos = bit_off + i;
		uint8_t bit = (uint8_t)((buf[pos >> 3] >> (pos & 7u)) & 1u);
		val |= ((uint32_t)bit << i);
	}
	return val;
}

static int32_t
hid_sign_extend(uint32_t raw, uint32_t bit_size)
{
	if (bit_size == 0u || bit_size >= 32u) {
		return (int32_t)raw;
	}
	uint32_t sign_bit = 1u << (bit_size - 1u);
	if ((raw & sign_bit) != 0u) {
		uint32_t mask = ~((1u << bit_size) - 1u);
		return (int32_t)(raw | mask);
	}
	return (int32_t)raw;
}

struct hid_global_state {
	uint16_t usage_page;
	int32_t  logical_min;
	int32_t  logical_max;
	uint32_t report_size;
	uint32_t report_count;
	uint8_t  report_id;
};

struct hid_rid_cursor {
	uint8_t  report_id;
	uint16_t bit_offset;
};

extern "C" bool
mini_hid_parse_descriptor(const uint8_t *desc, size_t len, struct mini_hid_parsed_desc *out)
{
	struct hid_global_state gstack[MINI_HID_MAX_GLOBAL_STACK];
	struct hid_global_state g;
	uint32_t gsp = 0u;
	uint32_t local_usages[MINI_HID_MAX_LOCAL_USAGES];
	uint32_t local_usage_cnt = 0u;
	uint32_t usage_min = 0u;
	uint32_t usage_max = 0u;
	bool has_usage_range = false;
	struct hid_rid_cursor cursors[16];
	uint32_t cursor_cnt = 0u;
	uint32_t collection_depth = 0u;

	if (desc == NULL || out == NULL || len == 0u || len > MINI_HID_MAX_DESCRIPTOR_BYTES) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	memset(&g, 0, sizeof(g));
	memset(cursors, 0, sizeof(cursors));

	size_t pos = 0u;
	while (pos < len) {
		uint8_t b0 = desc[pos];
		if (b0 == 0xfeu) {
			/* USB HID 1.11 Long Item: [0xFE, dataSize, longItemTag, data...] */
			if (pos + 3u > len) {
				return false;
			}
			uint8_t dsz = desc[pos + 1u];
			if (pos + 3u + (size_t)dsz > len) {
				return false;
			}
			pos += 3u + (size_t)dsz;
			continue;
		}
		uint8_t sz_code = b0 & 0x03u;
		uint8_t dsz = (sz_code == 3u) ? 4u : sz_code;
		uint8_t itype = (uint8_t)((b0 >> 2) & 0x03u);
		uint8_t itag = (uint8_t)((b0 >> 4) & 0x0fu);

		if (pos + 1u + (size_t)dsz > len) {
			return false;
		}
		const uint8_t *dp = desc + pos + 1u;
		pos += 1u + (size_t)dsz;

		if (itype == 1u) {
			/* Global item */
			switch (itag) {
			case 0x0u: /* Usage Page */
				g.usage_page = (uint16_t)(hid_item_u32(dp, dsz) & 0xffffu);
				break;
			case 0x1u: /* Logical Minimum */
				g.logical_min = hid_item_s32(dp, dsz);
				break;
			case 0x2u: /* Logical Maximum */
				g.logical_max = hid_item_s32(dp, dsz);
				break;
			case 0x7u: /* Report Size */
				g.report_size = hid_item_u32(dp, dsz);
				break;
			case 0x8u: /* Report ID */ {
				uint32_t rid = hid_item_u32(dp, dsz);
				if (rid == 0u || rid > 255u) {
					return false;
				}
				g.report_id = (uint8_t)rid;
				out->has_report_ids = true;
				break;
			}
			case 0x9u: /* Report Count */
				g.report_count = hid_item_u32(dp, dsz);
				break;
			case 0xau: /* Push */
				if (gsp >= MINI_HID_MAX_GLOBAL_STACK) {
					return false;
				}
				gstack[gsp++] = g;
				break;
			case 0xbu: /* Pop */
				if (gsp == 0u) {
					return false;
				}
				g = gstack[--gsp];
				break;
			default:
				break;
			}
		} else if (itype == 2u) {
			/* Local item */
			uint32_t uval = hid_item_u32(dp, dsz);
			if (dsz < 4u) {
				uval &= 0xffffu;
			} else {
				uval &= 0xffffu;
			}
			switch (itag) {
			case 0x0u: /* Usage */
				if (local_usage_cnt < MINI_HID_MAX_LOCAL_USAGES) {
					local_usages[local_usage_cnt++] = uval;
				}
				break;
			case 0x1u: /* Usage Minimum */
				usage_min = uval;
				has_usage_range = true;
				break;
			case 0x2u: /* Usage Maximum */
				usage_max = uval;
				has_usage_range = true;
				break;
			default:
				break;
			}
		} else if (itype == 0u) {
			/* Main item */
			if (itag == 0xau) {
				/* Collection */
				uint32_t ctype = hid_item_u32(dp, dsz);
				if (collection_depth == 0u && ctype == 1u && out->primary_usage_page == 0u) {
					out->primary_usage_page = g.usage_page;
					out->primary_usage = (local_usage_cnt > 0u) ?
					    (uint16_t)(local_usages[0] & 0xffffu) :
					    (uint16_t)(usage_min & 0xffffu);
				}
				collection_depth++;
			} else if (itag == 0xcu) {
				/* End Collection */
				if (collection_depth > 0u) {
					collection_depth--;
				}
			} else if (itag == 0x8u) {
				/* Input item */
				uint32_t flags = hid_item_u32(dp, dsz);
				bool is_const = (flags & 0x01u) != 0u;
				bool is_var = (flags & 0x02u) != 0u;
				bool is_rel = (flags & 0x04u) != 0u;

				if (g.report_size > 256u || g.report_count > 1024u) {
					return false;
				}
				uint32_t total_bits = g.report_size * g.report_count;

				/* Locate or allocate per-Report-ID bit cursor */
				uint32_t cidx = cursor_cnt;
				for (uint32_t k = 0u; k < cursor_cnt; k++) {
					if (cursors[k].report_id == g.report_id) {
						cidx = k;
						break;
					}
				}
				if (cidx == cursor_cnt) {
					if (cursor_cnt >= 16u) {
						/* Skip tracking extra report IDs beyond 16 safely */
						local_usage_cnt = 0u;
						has_usage_range = false;
						usage_min = usage_max = 0u;
						continue;
					}
					cursors[cidx].report_id = g.report_id;
					cursors[cidx].bit_offset = 0u;
					cursor_cnt++;
				}

				uint16_t start_bit = cursors[cidx].bit_offset;
				if ((uint32_t)start_bit + total_bits > MINI_HID_MAX_REPORT_BYTES * 8u) {
					return false;
				}
				cursors[cidx].bit_offset = (uint16_t)(start_bit + total_bits);

				if (!is_const && g.report_size > 0u && g.report_count > 0u) {
					if (is_var && !has_usage_range && local_usage_cnt > 1u) {
						/* Split per-usage variable fields cleanly (e.g. X, Y, Wheel) */
						for (uint32_t k = 0u; k < g.report_count && out->num_fields < MINI_HID_MAX_ITEMS; k++) {
							uint32_t u = (k < local_usage_cnt) ?
							    local_usages[k] : local_usages[local_usage_cnt - 1u];
							struct mini_hid_field *f = &out->fields[out->num_fields++];
							f->report_id = g.report_id;
							f->is_array = 0u;
							f->is_relative = is_rel ? 1u : 0u;
							f->is_signed = (g.logical_min < 0) ? 1u : 0u;
							f->usage_page = g.usage_page;
							f->bit_offset = (uint16_t)(start_bit + k * g.report_size);
							f->bit_size = (uint16_t)g.report_size;
							f->count = 1u;
							f->usage_min = u;
							f->usage_max = u;
							f->logical_min = g.logical_min;
							f->logical_max = g.logical_max;
						}
					} else if (out->num_fields < MINI_HID_MAX_ITEMS) {
						struct mini_hid_field *f = &out->fields[out->num_fields++];
						f->report_id = g.report_id;
						f->is_array = is_var ? 0u : 1u;
						f->is_relative = is_rel ? 1u : 0u;
						f->is_signed = (g.logical_min < 0) ? 1u : 0u;
						f->usage_page = g.usage_page;
						f->bit_offset = start_bit;
						f->bit_size = (uint16_t)g.report_size;
						f->count = (uint16_t)g.report_count;
						if (has_usage_range) {
							f->usage_min = usage_min;
							f->usage_max = (usage_max >= usage_min) ? usage_max : usage_min;
						} else if (local_usage_cnt > 0u) {
							f->usage_min = local_usages[0];
							f->usage_max = local_usages[local_usage_cnt - 1u];
						} else {
							f->usage_min = 0u;
							f->usage_max = 0u;
						}
						f->logical_min = g.logical_min;
						f->logical_max = g.logical_max;
					}
				}
			}
			/* Every Main item resets all Local items per USB HID 1.11 section 6.2.2.8 */
			local_usage_cnt = 0u;
			has_usage_range = false;
			usage_min = 0u;
			usage_max = 0u;
		}
	}

	return true;
}

extern "C" size_t
mini_hid_decode_report(const struct mini_hid_parsed_desc *desc,
    const uint8_t *report, size_t len, uint64_t timestamp, uint32_t device_id,
    struct mini_hid_decoded_event *out, size_t out_cap)
{
	uint8_t rid = 0u;
	const uint8_t *pay = report;
	size_t pay_len = len;
	size_t emitted = 0u;
	uint8_t kbd_mods = 0u;
	bool have_pointer = false;
	bool have_gamepad = false;
	int32_t ptr_x = 0, ptr_y = 0, ptr_wheel = 0;
	uint32_t ptr_buttons = 0u;
	int32_t gp_x = 0, gp_y = 0, gp_hat = 0;
	uint32_t gp_buttons = 0u;

	if (desc == NULL || report == NULL || len == 0u || len > MINI_HID_MAX_REPORT_BYTES ||
	    out == NULL || out_cap == 0u) {
		return 0u;
	}
	if (desc->has_report_ids) {
		rid = report[0];
		if (len < 2u) {
			return 0u;
		}
		pay = report + 1u;
		pay_len = len - 1u;
	}

	bool is_gamepad_dev = (desc->primary_usage_page == MINI_HID_PAGE_GENERIC_DESKTOP &&
	    (desc->primary_usage == MINI_HID_USAGE_GD_GAMEPAD ||
	     desc->primary_usage == MINI_HID_USAGE_GD_JOYSTICK));

	/* Pass 1: collect keyboard modifier byte if present */
	for (uint32_t i = 0u; i < desc->num_fields; i++) {
		const struct mini_hid_field *f = &desc->fields[i];
		if (f->report_id != rid || f->usage_page != MINI_HID_PAGE_KEYBOARD ||
		    f->is_array != 0u || f->bit_size != 1u) {
			continue;
		}
		if (f->usage_min == 0xe0u && f->count <= 8u) {
			uint32_t bits = hid_extract_bits_u32(pay, pay_len, f->bit_offset, f->count);
			kbd_mods |= (uint8_t)(bits & 0xffu);
		}
	}

	/* Pass 2: decode each matching field */
	for (uint32_t i = 0u; i < desc->num_fields; i++) {
		const struct mini_hid_field *f = &desc->fields[i];
		if (f->report_id != rid) {
			continue;
		}
		if (f->bit_size == 0u || f->bit_size > 32u) {
			continue;
		}

		if (f->usage_page == MINI_HID_PAGE_KEYBOARD) {
			if (f->is_array != 0u) {
				for (uint32_t k = 0u; k < f->count && emitted < out_cap; k++) {
					uint32_t code = hid_extract_bits_u32(pay, pay_len,
					    (uint32_t)f->bit_offset + k * f->bit_size, f->bit_size);
					if (code == 0u || code == 1u) {
						continue; /* 0=none, 1=RollOver */
					}
					struct mini_hid_decoded_event *ev = &out[emitted++];
					memset(ev, 0, sizeof(*ev));
					ev->timestamp = timestamp;
					ev->device_id = device_id;
					ev->kind = MINI_HID_EV_KEY;
					ev->usage_page = MINI_HID_PAGE_KEYBOARD;
					ev->usage = (uint16_t)(code & 0xffffu);
					ev->value = 1;
					ev->modifiers = kbd_mods;
					ev->report_id = rid;
				}
			} else if (f->bit_size == 1u && f->usage_min != 0xe0u) {
				/* NKRO bitmap keyboard */
				for (uint32_t k = 0u; k < f->count && emitted < out_cap; k++) {
					uint32_t pressed = hid_extract_bits_u32(pay, pay_len,
					    (uint32_t)f->bit_offset + k, 1u);
					if (pressed != 0u) {
						struct mini_hid_decoded_event *ev = &out[emitted++];
						memset(ev, 0, sizeof(*ev));
						ev->timestamp = timestamp;
						ev->device_id = device_id;
						ev->kind = MINI_HID_EV_KEY;
						ev->usage_page = MINI_HID_PAGE_KEYBOARD;
						ev->usage = (uint16_t)((f->usage_min + k) & 0xffffu);
						ev->value = 1;
						ev->modifiers = kbd_mods;
						ev->report_id = rid;
					}
				}
			}
		} else if (f->usage_page == MINI_HID_PAGE_CONSUMER) {
			if (f->is_array != 0u) {
				for (uint32_t k = 0u; k < f->count && emitted < out_cap; k++) {
					uint32_t u = hid_extract_bits_u32(pay, pay_len,
					    (uint32_t)f->bit_offset + k * f->bit_size, f->bit_size);
					if (u != 0u) {
						struct mini_hid_decoded_event *ev = &out[emitted++];
						memset(ev, 0, sizeof(*ev));
						ev->timestamp = timestamp;
						ev->device_id = device_id;
						ev->kind = MINI_HID_EV_CONSUMER;
						ev->usage_page = MINI_HID_PAGE_CONSUMER;
						ev->usage = (uint16_t)(u & 0xffffu);
						ev->value = 1;
						ev->report_id = rid;
					}
				}
			} else {
				for (uint32_t k = 0u; k < f->count && emitted < out_cap; k++) {
					uint32_t pressed = hid_extract_bits_u32(pay, pay_len,
					    (uint32_t)f->bit_offset + k * f->bit_size, f->bit_size);
					if (pressed != 0u) {
						uint32_t u = (f->usage_max > f->usage_min) ?
						    (f->usage_min + k) : f->usage_min;
						struct mini_hid_decoded_event *ev = &out[emitted++];
						memset(ev, 0, sizeof(*ev));
						ev->timestamp = timestamp;
						ev->device_id = device_id;
						ev->kind = MINI_HID_EV_CONSUMER;
						ev->usage_page = MINI_HID_PAGE_CONSUMER;
						ev->usage = (uint16_t)(u & 0xffffu);
						ev->value = 1;
						ev->report_id = rid;
					}
				}
			}
		} else if (f->usage_page == MINI_HID_PAGE_BUTTON && f->is_array == 0u && f->bit_size == 1u) {
			uint32_t mask = 0u;
			uint32_t n = f->count > 32u ? 32u : f->count;
			for (uint32_t k = 0u; k < n; k++) {
				if (hid_extract_bits_u32(pay, pay_len, (uint32_t)f->bit_offset + k, 1u) != 0u) {
					uint32_t bnum = (f->usage_min > 0u) ? (f->usage_min - 1u + k) : k;
					if (bnum < 32u) {
						mask |= (1u << bnum);
					}
				}
			}
			if (is_gamepad_dev) {
				gp_buttons |= mask;
				have_gamepad = true;
			} else {
				ptr_buttons |= mask;
				have_pointer = true;
			}
		} else if (f->usage_page == MINI_HID_PAGE_GENERIC_DESKTOP && f->is_array == 0u) {
			for (uint32_t k = 0u; k < f->count; k++) {
				uint32_t u = (f->usage_max > f->usage_min) ?
				    (f->usage_min + k) : f->usage_min;
				uint32_t raw = hid_extract_bits_u32(pay, pay_len,
				    (uint32_t)f->bit_offset + k * f->bit_size, f->bit_size);
				int32_t sval = f->is_signed ? hid_sign_extend(raw, f->bit_size) : (int32_t)raw;

				if (is_gamepad_dev) {
					if (u == MINI_HID_USAGE_GD_X) {
						gp_x = sval;
						have_gamepad = true;
					} else if (u == MINI_HID_USAGE_GD_Y) {
						gp_y = sval;
						have_gamepad = true;
					} else if (u == MINI_HID_USAGE_GD_HAT) {
						gp_hat = sval;
						have_gamepad = true;
					}
				} else {
					if (u == MINI_HID_USAGE_GD_X) {
						ptr_x = sval;
						have_pointer = true;
					} else if (u == MINI_HID_USAGE_GD_Y) {
						ptr_y = sval;
						have_pointer = true;
					} else if (u == MINI_HID_USAGE_GD_WHEEL) {
						ptr_wheel = sval;
						have_pointer = true;
					}
				}
			}
		}
	}

	if (have_pointer && emitted < out_cap) {
		struct mini_hid_decoded_event *ev = &out[emitted++];
		memset(ev, 0, sizeof(*ev));
		ev->timestamp = timestamp;
		ev->device_id = device_id;
		ev->kind = MINI_HID_EV_POINTER;
		ev->usage_page = MINI_HID_PAGE_GENERIC_DESKTOP;
		ev->usage = MINI_HID_USAGE_GD_POINTER;
		ev->x = ptr_x;
		ev->y = ptr_y;
		ev->wheel = ptr_wheel;
		ev->buttons = ptr_buttons;
		ev->report_id = rid;
	}
	if (have_gamepad && emitted < out_cap) {
		struct mini_hid_decoded_event *ev = &out[emitted++];
		memset(ev, 0, sizeof(*ev));
		ev->timestamp = timestamp;
		ev->device_id = device_id;
		ev->kind = MINI_HID_EV_GAMEPAD;
		ev->usage_page = MINI_HID_PAGE_GENERIC_DESKTOP;
		ev->usage = MINI_HID_USAGE_GD_GAMEPAD;
		ev->x = gp_x;
		ev->y = gp_y;
		ev->value = gp_hat;
		ev->buttons = gp_buttons;
		ev->report_id = rid;
	}
	return emitted;
}

extern "C" bool
mini_hid_map_consumer_to_redwood_button(uint16_t usage, uint32_t *button_out)
{
	uint32_t btn = 0u;

	if (button_out == NULL) {
		return false;
	}
	switch (usage) {
	case MINI_HID_USAGE_CONS_VOL_UP:
		btn = MINI_HID_RW_BTN_VOL_UP;
		break;
	case MINI_HID_USAGE_CONS_VOL_DOWN:
		btn = MINI_HID_RW_BTN_VOL_DOWN;
		break;
	case MINI_HID_USAGE_CONS_POWER:
		btn = MINI_HID_RW_BTN_LOCK;
		break;
	case MINI_HID_USAGE_CONS_MENU:
	case MINI_HID_USAGE_CONS_AC_HOME:
		btn = MINI_HID_RW_BTN_HOME;
		break;
	default:
		return false;
	}
	*button_out = btn;
	return true;
}

extern "C" void
mini_hid_button_mask_edges(uint32_t old_mask, uint32_t new_mask,
    uint32_t *down_mask_out, uint32_t *up_mask_out)
{
	if (down_mask_out != NULL) {
		*down_mask_out = new_mask & ~old_mask;
	}
	if (up_mask_out != NULL) {
		*up_mask_out = old_mask & ~new_mask;
	}
}

/* ========================================================================== */
/* Kernel IOKit IOHIDResource / IOHIDUserDevice / IOHIDResourceDeviceUserClient */
/* ========================================================================== */

#ifdef KERNEL

static IOLock *                      gHIDLock;
static struct mini_hid_stats         gHIDStats;
static uint32_t                      gHIDNextDeviceId = 1u;
static struct mini_hid_decoded_event gHIDRing[MINI_HID_EVENT_RING_CAP];
static uint32_t                      gHIDRingHead;
static uint32_t                      gHIDRingTail;

static void
hidPostButtonMask(uint32_t down_mask, uint32_t up_mask)
{
	uint32_t posted = 0u;

	for (uint32_t btn = 1u; btn <= 4u; btn++) {
		uint32_t bit = 1u << btn;
		if ((down_mask & bit) != 0u) {
			redwood_touch_post(MINI_HID_RW_BUTTON_DOWN, btn, 0u, 0u);
			posted++;
		}
		if ((up_mask & bit) != 0u) {
			redwood_touch_post(MINI_HID_RW_BUTTON_UP, btn, 0u, 0u);
			posted++;
		}
	}
	if (posted != 0u && gHIDLock != NULL) {
		IOLockLock(gHIDLock);
		gHIDStats.total_button_posts += posted;
		IOLockUnlock(gHIDLock);
	}
}

static void
hidRingPushBatch(const struct mini_hid_decoded_event *evs, size_t count)
{
	if (evs == NULL || count == 0u || gHIDLock == NULL) {
		return;
	}
	IOLockLock(gHIDLock);
	for (size_t i = 0u; i < count; i++) {
		if (gHIDRingTail - gHIDRingHead == MINI_HID_EVENT_RING_CAP) {
			gHIDRingHead++;
			gHIDStats.ring_dropped++;
		}
		gHIDRing[gHIDRingTail++ % MINI_HID_EVENT_RING_CAP] = evs[i];
		gHIDStats.total_events++;
	}
	IOLockUnlock(gHIDLock);
}

static IOReturn
hidReadStructureInput(IOExternalMethodArguments * args, uint8_t * dst, size_t dst_cap, size_t * len_out)
{
	if (args == NULL || dst == NULL || len_out == NULL) {
		return kIOReturnBadArgument;
	}
	*len_out = 0u;
	if (args->structureInputDescriptor != NULL) {
		IOMemoryDescriptor * md = args->structureInputDescriptor;
		uint64_t mlen = md->getLength();
		if (mlen == 0u || mlen > dst_cap) {
			return kIOReturnBadArgument;
		}
		IOReturn ret = md->prepare(kIODirectionOut);
		if (ret != kIOReturnSuccess) {
			return ret;
		}
		IOByteCount got = md->readBytes(0, dst, (IOByteCount)mlen);
		md->complete(kIODirectionOut);
		if (got != (IOByteCount)mlen) {
			return kIOReturnIOError;
		}
		*len_out = (size_t)mlen;
		return kIOReturnSuccess;
	}
	if (args->structureInput == NULL || args->structureInputSize == 0u ||
	    args->structureInputSize > dst_cap) {
		return kIOReturnBadArgument;
	}
	memcpy(dst, args->structureInput, args->structureInputSize);
	*len_out = args->structureInputSize;
	return kIOReturnSuccess;
}

static void
hidCopyDictProperties(IOService * target, OSDictionary * dict)
{
	if (target == NULL || dict == NULL) {
		return;
	}
	OSCollectionIterator * iter = OSCollectionIterator::withCollection(dict);
	if (iter == NULL) {
		return;
	}
	uint32_t copied = 0u;
	const OSSymbol * key = NULL;
	while (copied < MINI_HID_MAX_PROPS_COPY &&
	    (key = OSDynamicCast(OSSymbol, iter->getNextObject())) != NULL) {
		OSObject * val = dict->getObject(key);
		if (val != NULL) {
			target->setProperty(key, val);
			copied++;
		}
	}
	iter->release();
}

/* ---- IOHIDUserDevice nub published per created virtual HID device ---- */

class IOHIDUserDevice : public IOService
{
	OSDeclareDefaultStructors(IOHIDUserDevice);

public:
	virtual bool start(IOService * provider) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(IOHIDUserDevice, IOService);

bool
IOHIDUserDevice::start(IOService * provider)
{
	if (!IOService::start(provider)) {
		return false;
	}
	registerService();
	return true;
}

/* ---- IOHIDResource parent service ---- */

class IOHIDResource : public IOService
{
	OSDeclareDefaultStructors(IOHIDResource);

public:
	virtual bool start(IOService * provider) APPLE_KEXT_OVERRIDE;
	virtual IOReturn newUserClient(task_t owningTask, void * securityID, UInt32 type,
	    OSDictionary * properties, IOUserClient ** handler) APPLE_KEXT_OVERRIDE;
	void publishTelemetry(void);
};

/* ---- IOHIDResourceDeviceUserClient ---- */

class IOHIDResourceDeviceUserClient : public IOUserClient
{
	OSDeclareDefaultStructors(IOHIDResourceDeviceUserClient);

private:
	IOLock *                    fLock;
	IOHIDResource *             fOwner;
	IOHIDUserDevice *           fDevice;
	IOSharedDataQueue *         fQueue;
	mach_port_t                 fNotifyPort;
	uint32_t                    fDeviceId;
	uint32_t                    fHeldButtons;
	uint32_t                    fReportsRx;
	bool                        fCreated;
	bool                        fActivated;
	struct mini_hid_parsed_desc fDesc;

	void     teardownDevice(void);
	IOReturn handleCreate(IOExternalMethodArguments * args);
	IOReturn handleTerminate(void);
	IOReturn handleReport(IOExternalMethodArguments * args);

public:
	virtual bool     initWithTask(task_t owningTask, void * securityToken, UInt32 type,
	                     OSDictionary * properties) APPLE_KEXT_OVERRIDE;
	virtual bool     start(IOService * provider) APPLE_KEXT_OVERRIDE;
	virtual void     stop(IOService * provider) APPLE_KEXT_OVERRIDE;
	virtual void     free(void) APPLE_KEXT_OVERRIDE;
	virtual IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
	virtual IOService * getService(void) APPLE_KEXT_OVERRIDE;
	virtual IOReturn setProperties(OSObject * properties) APPLE_KEXT_OVERRIDE;
	virtual IOReturn registerNotificationPort(mach_port_t port, UInt32 type,
	                     io_user_reference_t refCon) APPLE_KEXT_OVERRIDE;
	virtual IOReturn clientMemoryForType(UInt32 type, IOOptionBits * options,
	                     IOMemoryDescriptor ** memory) APPLE_KEXT_OVERRIDE;
	virtual IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments * args,
	                     IOExternalMethodDispatch * dispatch, OSObject * target,
	                     void * reference) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(IOHIDResource, IOService);
OSDefineMetaClassAndStructors(IOHIDResourceDeviceUserClient, IOUserClient);

bool
IOHIDResource::start(IOService * provider)
{
	if (!IOService::start(provider)) {
		return false;
	}
	setProperty(kIOUserClientClassKey, "IOHIDResourceDeviceUserClient");
	setName("IOHIDResource");
	publishTelemetry();
	registerService();
	return true;
}

void
IOHIDResource::publishTelemetry(void)
{
	struct mini_hid_stats st;

	MiniIOHIDResourceGetStats(&st);
	setProperty("ActiveDevices", st.active_devices, 32);
	setProperty("TotalCreated", st.total_created, 32);
	setProperty("TotalReports", st.total_reports, 32);
	setProperty("TotalEvents", st.total_events, 32);
	setProperty("TotalButtonPosts", st.total_button_posts, 32);
}

IOReturn
IOHIDResource::newUserClient(task_t owningTask, void * securityID, UInt32 type,
    OSDictionary * properties, IOUserClient ** handler)
{
	if (handler == NULL) {
		return kIOReturnBadArgument;
	}
	IOHIDResourceDeviceUserClient * uc = OSTypeAlloc(IOHIDResourceDeviceUserClient);
	if (uc == NULL) {
		return kIOReturnNoMemory;
	}
	if (!uc->initWithTask(owningTask, securityID, type, properties)) {
		uc->release();
		return kIOReturnBadArgument;
	}
	if (!uc->attach(this)) {
		uc->release();
		return kIOReturnError;
	}
	if (!uc->start(this)) {
		uc->detach(this);
		uc->release();
		return kIOReturnError;
	}
	*handler = uc;
	return kIOReturnSuccess;
}

bool
IOHIDResourceDeviceUserClient::initWithTask(task_t owningTask, void * securityToken,
    UInt32 type, OSDictionary * properties)
{
	if (!IOUserClient::initWithTask(owningTask, securityToken, type, properties)) {
		return false;
	}
	fLock = IOLockAlloc();
	if (fLock == NULL) {
		return false;
	}
	fOwner = NULL;
	fDevice = NULL;
	fQueue = IOSharedDataQueue::withCapacity(MINI_HID_QUEUE_CAPACITY);
	fNotifyPort = MACH_PORT_NULL;
	fDeviceId = 0u;
	fHeldButtons = 0u;
	fReportsRx = 0u;
	fCreated = false;
	fActivated = false;
	memset(&fDesc, 0, sizeof(fDesc));
	if (fQueue == NULL) {
		IOLockFree(fLock);
		fLock = NULL;
		return false;
	}
	return true;
}

bool
IOHIDResourceDeviceUserClient::start(IOService * provider)
{
	if (!IOUserClient::start(provider)) {
		return false;
	}
	fOwner = OSDynamicCast(IOHIDResource, provider);
	return fOwner != NULL;
}

void
IOHIDResourceDeviceUserClient::teardownDevice(void)
{
	IOHIDUserDevice * dev = NULL;
	uint32_t held_to_release = 0u;
	bool was_created = false;

	if (fLock != NULL) {
		IOLockLock(fLock);
		dev = fDevice;
		fDevice = NULL;
		held_to_release = fHeldButtons;
		fHeldButtons = 0u;
		was_created = fCreated;
		fCreated = false;
		fActivated = false;
		IOLockUnlock(fLock);
	}

	/* Release any held virtual consumer buttons OUTSIDE all locks! */
	if (held_to_release != 0u) {
		hidPostButtonMask(0u, held_to_release);
	}

	if (dev != NULL) {
		dev->terminate(kIOServiceRequired);
		dev->release();
	}

	if (was_created && gHIDLock != NULL) {
		IOLockLock(gHIDLock);
		if (gHIDStats.active_devices > 0u) {
			gHIDStats.active_devices--;
		}
		gHIDStats.total_terminated++;
		IOLockUnlock(gHIDLock);
		if (fOwner != NULL) {
			fOwner->publishTelemetry();
		}
	}
}

void
IOHIDResourceDeviceUserClient::stop(IOService * provider)
{
	mach_port_t old_port = MACH_PORT_NULL;

	teardownDevice();
	if (fLock != NULL) {
		IOLockLock(fLock);
		if (fQueue != NULL) {
			fQueue->setNotificationPort(MACH_PORT_NULL);
		}
		old_port = fNotifyPort;
		fNotifyPort = MACH_PORT_NULL;
		IOLockUnlock(fLock);
	}
	if (old_port != MACH_PORT_NULL) {
		releaseNotificationPort(old_port);
	}
	IOUserClient::stop(provider);
}

void
IOHIDResourceDeviceUserClient::free(void)
{
	if (fNotifyPort != MACH_PORT_NULL) {
		releaseNotificationPort(fNotifyPort);
		fNotifyPort = MACH_PORT_NULL;
	}
	OSSafeReleaseNULL(fDevice);
	OSSafeReleaseNULL(fQueue);
	if (fLock != NULL) {
		IOLockFree(fLock);
		fLock = NULL;
	}
	IOUserClient::free();
}

IOReturn
IOHIDResourceDeviceUserClient::clientClose(void)
{
	teardownDevice();
	if (!isInactive()) {
		terminate();
	}
	return kIOReturnSuccess;
}

IOService *
IOHIDResourceDeviceUserClient::getService(void)
{
	IOService * svc = fOwner;

	if (fLock != NULL) {
		IOLockLock(fLock);
		if (fDevice != NULL) {
			svc = fDevice;
		}
		IOLockUnlock(fLock);
	}
	return svc;
}

IOReturn
IOHIDResourceDeviceUserClient::setProperties(OSObject * properties)
{
	OSDictionary * dict = OSDynamicCast(OSDictionary, properties);
	if (dict == NULL) {
		return kIOReturnBadArgument;
	}
	IOHIDUserDevice * dev = NULL;
	if (fLock != NULL) {
		IOLockLock(fLock);
		dev = fDevice;
		if (dev != NULL) {
			dev->retain();
		}
		IOLockUnlock(fLock);
	}
	if (dev != NULL) {
		hidCopyDictProperties(dev, dict);
		dev->release();
	}
	return kIOReturnSuccess;
}

IOReturn
IOHIDResourceDeviceUserClient::registerNotificationPort(mach_port_t port, UInt32 type,
    io_user_reference_t refCon __unused)
{
	if (type != 0u) {
		if (port != MACH_PORT_NULL) {
			releaseNotificationPort(port);
		}
		return kIOReturnUnsupported;
	}
	mach_port_t old_port = MACH_PORT_NULL;
	IOLockLock(fLock);
	old_port = fNotifyPort;
	fNotifyPort = port;
	if (fQueue != NULL) {
		fQueue->setNotificationPort(port);
	}
	IOLockUnlock(fLock);
	if (old_port != MACH_PORT_NULL) {
		releaseNotificationPort(old_port);
	}
	return kIOReturnSuccess;
}

IOReturn
IOHIDResourceDeviceUserClient::clientMemoryForType(UInt32 type, IOOptionBits * options,
    IOMemoryDescriptor ** memory)
{
	if (type != 0u || memory == NULL) {
		return kIOReturnUnsupported;
	}
	if (options != NULL) {
		*options = 0u;
	}
	IOMemoryDescriptor * md = NULL;
	IOLockLock(fLock);
	if (fQueue != NULL) {
		md = fQueue->getMemoryDescriptor();
	}
	IOLockUnlock(fLock);
	if (md == NULL) {
		return kIOReturnNoMemory;
	}
	*memory = md;
	return kIOReturnSuccess;
}

IOReturn
IOHIDResourceDeviceUserClient::handleCreate(IOExternalMethodArguments * args)
{
	if (fOwner == NULL) {
		return kIOReturnNotReady;
	}
	uint8_t * xmlBuf = (uint8_t *)IOMallocData(MINI_HID_MAX_XML_BYTES + 1u);
	if (xmlBuf == NULL) {
		return kIOReturnNoMemory;
	}
	size_t xmlLen = 0u;
	IOReturn ret = hidReadStructureInput(args, xmlBuf, MINI_HID_MAX_XML_BYTES, &xmlLen);
	if (ret != kIOReturnSuccess) {
		IOFreeData(xmlBuf, MINI_HID_MAX_XML_BYTES + 1u);
		return ret;
	}
	xmlBuf[xmlLen] = '\0';

	OSObject * obj = OSUnserializeXML((const char *)xmlBuf, xmlLen, NULL);
	IOFreeData(xmlBuf, MINI_HID_MAX_XML_BYTES + 1u);
	OSDictionary * dict = OSDynamicCast(OSDictionary, obj);
	if (dict == NULL) {
		OSSafeReleaseNULL(obj);
		return kIOReturnBadArgument;
	}

	struct mini_hid_parsed_desc * parsed =
	    (struct mini_hid_parsed_desc *)IOMallocData(sizeof(*parsed));
	if (parsed == NULL) {
		dict->release();
		return kIOReturnNoMemory;
	}
	memset(parsed, 0, sizeof(*parsed));
	OSData * rdesc = OSDynamicCast(OSData, dict->getObject("ReportDescriptor"));
	if (rdesc != NULL && rdesc->getLength() > 0u) {
		if (!mini_hid_parse_descriptor((const uint8_t *)rdesc->getBytesNoCopy(),
		    rdesc->getLength(), parsed)) {
			IOFreeData(parsed, sizeof(*parsed));
			dict->release();
			return kIOReturnBadArgument;
		}
	}

	/* Enforce concurrent device limit atomically */
	uint32_t dev_id = 0u;
	IOLockLock(gHIDLock);
	if (gHIDStats.active_devices >= MINI_HID_MAX_DEVICES) {
		IOLockUnlock(gHIDLock);
		IOFreeData(parsed, sizeof(*parsed));
		dict->release();
		return kIOReturnNoResources;
	}
	gHIDStats.active_devices++;
	gHIDStats.total_created++;
	dev_id = gHIDNextDeviceId++;
	IOLockUnlock(gHIDLock);

	IOHIDUserDevice * dev = OSTypeAlloc(IOHIDUserDevice);
	if (dev == NULL || !dev->init()) {
		OSSafeReleaseNULL(dev);
		IOLockLock(gHIDLock);
		gHIDStats.active_devices--;
		IOLockUnlock(gHIDLock);
		IOFreeData(parsed, sizeof(*parsed));
		dict->release();
		return kIOReturnNoMemory;
	}

	hidCopyDictProperties(dev, dict);
	dev->setProperty("HIDResourceDeviceID", dev_id, 32);
	if (parsed->primary_usage_page != 0u && dev->getProperty("PrimaryUsagePage") == NULL) {
		dev->setProperty("PrimaryUsagePage", parsed->primary_usage_page, 32);
	}
	if (parsed->primary_usage != 0u && dev->getProperty("PrimaryUsage") == NULL) {
		dev->setProperty("PrimaryUsage", parsed->primary_usage, 32);
	}
	if (args->scalarInputCount >= 1u) {
		dev->setProperty("HIDUserDeviceOptions", args->scalarInput[0], 64);
	}

	if (!dev->attach(fOwner) || !dev->start(fOwner)) {
		dev->detach(fOwner);
		dev->release();
		IOLockLock(gHIDLock);
		gHIDStats.active_devices--;
		IOLockUnlock(gHIDLock);
		IOFreeData(parsed, sizeof(*parsed));
		dict->release();
		return kIOReturnError;
	}

	IOHIDUserDevice * old_dev = NULL;
	uint32_t old_held = 0u;
	bool had_prev = false;
	IOLockLock(fLock);
	if (fCreated) {
		old_dev = fDevice;
		old_held = fHeldButtons;
		had_prev = true;
	}
	fDevice = dev;
	fDesc = *parsed;
	fDeviceId = dev_id;
	fHeldButtons = 0u;
	fCreated = true;
	IOLockUnlock(fLock);

	if (old_held != 0u) {
		hidPostButtonMask(0u, old_held);
	}
	if (old_dev != NULL) {
		old_dev->terminate(kIOServiceRequired);
		old_dev->release();
	}
	if (had_prev) {
		IOLockLock(gHIDLock);
		if (gHIDStats.active_devices > 0u) {
			gHIDStats.active_devices--;
		}
		IOLockUnlock(gHIDLock);
	}

	OSString * prod = OSDynamicCast(OSString, dict->getObject("Product"));
	OSNumber * vid = OSDynamicCast(OSNumber, dict->getObject("VendorID"));
	OSNumber * pid = OSDynamicCast(OSNumber, dict->getObject("ProductID"));
	char pname[32] = "?";
	proc_selfname(pname, sizeof(pname));
	HIDLog("MiniIOHIDResource: created device #%u by %s[%d] \"%s\" vid=%#x pid=%#x page=%#x/%#x fields=%u rdesc=%uB\n",
	    dev_id, pname, proc_selfpid(),
	    prod != NULL ? prod->getCStringNoCopy() : "",
	    vid != NULL ? vid->unsigned32BitValue() : 0u,
	    pid != NULL ? pid->unsigned32BitValue() : 0u,
	    (unsigned)parsed->primary_usage_page, (unsigned)parsed->primary_usage,
	    parsed->num_fields,
	    rdesc != NULL ? rdesc->getLength() : 0u);

	IOFreeData(parsed, sizeof(*parsed));
	dict->release();
	fOwner->publishTelemetry();
	return kIOReturnSuccess;
}

IOReturn
IOHIDResourceDeviceUserClient::handleTerminate(void)
{
	teardownDevice();
	return kIOReturnSuccess;
}

IOReturn
IOHIDResourceDeviceUserClient::handleReport(IOExternalMethodArguments * args)
{
	uint8_t report[MINI_HID_MAX_REPORT_BYTES];
	size_t reportLen = 0u;
	IOReturn ret = hidReadStructureInput(args, report, sizeof(report), &reportLen);
	if (ret != kIOReturnSuccess) {
		return ret;
	}

	uint64_t ts = (args->scalarInputCount >= 1u && args->scalarInput[0] != 0ULL) ?
	    args->scalarInput[0] : mach_absolute_time();

	struct mini_hid_decoded_event decoded[16];
	size_t n_ev = 0u;
	uint32_t down_mask = 0u;
	uint32_t up_mask = 0u;
	bool is_consumer_report = false;

	IOLockLock(fLock);
	if (!fCreated) {
		IOLockUnlock(fLock);
		return kIOReturnNotOpen;
	}
	fReportsRx++;
	n_ev = mini_hid_decode_report(&fDesc, report, reportLen, ts, fDeviceId, decoded, 16u);

	/* Determine if this report ID carries Consumer Control usages for edge tracking */
	uint8_t rid = fDesc.has_report_ids ? report[0] : 0u;
	for (uint32_t i = 0u; i < fDesc.num_fields; i++) {
		if (fDesc.fields[i].report_id == rid &&
		    fDesc.fields[i].usage_page == MINI_HID_PAGE_CONSUMER) {
			is_consumer_report = true;
			break;
		}
	}
	if (is_consumer_report) {
		uint32_t new_mask = 0u;
		for (size_t i = 0u; i < n_ev; i++) {
			uint32_t btn = 0u;
			if (decoded[i].kind == MINI_HID_EV_CONSUMER &&
			    mini_hid_map_consumer_to_redwood_button(decoded[i].usage, &btn)) {
				new_mask |= (1u << btn);
			}
		}
		mini_hid_button_mask_edges(fHeldButtons, new_mask, &down_mask, &up_mask);
		fHeldButtons = new_mask;
	}
	IOLockUnlock(fLock);

	IOLockLock(gHIDLock);
	gHIDStats.total_reports++;
	if (args->asyncWakePort != MACH_PORT_NULL) {
		gHIDStats.total_async_reports++;
	}
	IOLockUnlock(gHIDLock);

	if (n_ev > 0u) {
		hidRingPushBatch(decoded, n_ev);
	}
	if (down_mask != 0u || up_mask != 0u) {
		hidPostButtonMask(down_mask, up_mask);
	}

	if (args->asyncWakePort != MACH_PORT_NULL) {
		(void)IOUserClient::sendAsyncResult64(args->asyncReference, kIOReturnSuccess, NULL, 0u);
	}
	return kIOReturnSuccess;
}

IOReturn
IOHIDResourceDeviceUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments * args,
    IOExternalMethodDispatch * dispatch __unused, OSObject * target __unused,
    void * reference __unused)
{
	if (args == NULL) {
		return kIOReturnBadArgument;
	}
	switch (selector) {
	case kMiniHIDMethodCreate:
		return handleCreate(args);
	case kMiniHIDMethodTerminate:
		return handleTerminate();
	case kMiniHIDMethodHandleReport:
		return handleReport(args);
	case kMiniHIDMethodPostReportResponse:
	case kMiniHIDMethodPostReportResult:
		return kIOReturnSuccess;
	case kMiniHIDMethodActivate:
		IOLockLock(fLock);
		fActivated = true;
		IOLockUnlock(fLock);
		return kIOReturnSuccess;
	default:
		return kIOReturnUnsupported;
	}
}

extern "C" void
MiniIOHIDResourceGetStats(struct mini_hid_stats *out)
{
	if (out == NULL) {
		return;
	}
	if (gHIDLock == NULL) {
		memset(out, 0, sizeof(*out));
		return;
	}
	IOLockLock(gHIDLock);
	*out = gHIDStats;
	IOLockUnlock(gHIDLock);
}

void
MiniIOHIDResourceStart(IOService * provider)
{
	if (gHIDLock == NULL) {
		gHIDLock = IOLockAlloc();
	}
	/* Attach under IOResources (matching stock IOHIDFamily IOService:/IOResources/IOHIDResource) */
	IOService * resources = IOService::getResourceService();
	IOService * parent = (resources != NULL) ? resources : provider;
	IOHIDResource * res = OSTypeAlloc(IOHIDResource);
	if (parent == NULL || res == NULL || !res->init() || !res->attach(parent)) {
		OSSafeReleaseNULL(res);
		HIDLog("MiniIOHIDResource: cannot create IOHIDResource service\n");
		return;
	}
	if (!res->start(parent)) {
		res->detach(parent);
	} else {
		HIDLog("MiniIOHIDResource: published IOHIDResource (Bluetooth Classic HID / BLE HOGP ready)\n");
	}
	res->release();
}

#endif /* KERNEL */
