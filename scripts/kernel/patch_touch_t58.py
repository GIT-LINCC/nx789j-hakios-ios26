#!/usr/bin/env python3
"""Apply GT9916 touch reliability fixes (Stage 2) onto hakios_nx789j_touch.c from .t57.bak."""
import shutil
from pathlib import Path

TOUCH_C = Path("/root/hakios-nx789j/xnu-12377/bsd/dev/hakios_nx789j_touch.c")
BAK_C = Path("/root/hakios-nx789j/xnu-12377/bsd/dev/hakios_nx789j_touch.c.t57.bak")


def replace_once(text: str, old: str, new: str, tag: str) -> str:
    cnt = text.count(old)
    assert cnt == 1, f"{tag}: expected 1 match, got {cnt}"
    return text.replace(old, new)


def main() -> None:
    assert BAK_C.is_file(), f"missing backup: {BAK_C}"
    src = BAK_C.read_text(encoding="utf-8")

    # 1. Wrap headers/HW helpers cleanly for HOST_TOUCH_TEST and declare IRQ/priority externs
    src = replace_once(
        src,
        """#include <kern/clock.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <pexpert/pexpert.h>
#include <sys/redwood_input.h>
#include <sys/systm.h>

extern void redwood_tl(const char *format, ...) __printflike(1, 2);

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern vm_offset_t ml_io_map_wcomb(vm_offset_t phys_addr, vm_size_t size);
extern kern_return_t thread_terminate(thread_t thread);

#define say(...) redwood_tl("nxtouch: " __VA_ARGS__)""",
        """#ifndef HOST_TOUCH_TEST
#include <kern/clock.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <pexpert/pexpert.h>
#include <sys/redwood_input.h>
#include <sys/systm.h>

extern void redwood_tl(const char *format, ...) __printflike(1, 2);
extern boolean_t ml_set_interrupts_enabled(boolean_t enable);
extern kern_return_t kernel_thread_start_priority(thread_continue_t continuation,
    void *parameter, integer_t priority, thread_t *new_thread);

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern vm_offset_t ml_io_map_wcomb(vm_offset_t phys_addr, vm_size_t size);
extern kern_return_t thread_terminate(thread_t thread);

#define say(...) redwood_tl("nxtouch: " __VA_ARGS__)
#define TOUCH_STATIC static
#else
#define TOUCH_STATIC
#endif

#ifndef HOST_TOUCH_TEST""",
        "headers",
    )

    # 2. Wrap bitbang_transfer IRQs per 16-byte chunk & end hardware block after spi_transfer
    src = replace_once(
        src,
        """static bool
bitbang_transfer(const uint8_t *tx, uint8_t *rx, uint32_t length)
{
	gpio_set(PIN_CS, false);
	(void)gpio_get(PIN_CS);
	bitbang_wait();
	for (uint32_t i = 0; i < length; i++) {
		uint8_t out = tx ? tx[i] : 0, in = 0;

		for (int bit = 7; bit >= 0; bit--) {
			gpio_set(bitbang_out, (out >> bit) & 1);
			(void)gpio_get(bitbang_in);
			bitbang_wait();
			gpio_set(PIN_CLK, true);
			(void)gpio_get(PIN_CLK);
			bitbang_wait();
			in = (uint8_t)((in << 1) | gpio_get(bitbang_in));
			gpio_set(PIN_CLK, false);
		}
		if (rx) {
			rx[i] = in;
		}
	}
	(void)gpio_get(bitbang_in);
	bitbang_wait();
	gpio_set(PIN_CS, true);
	(void)gpio_get(PIN_CS);
	bitbang_wait();
	return true;
}

static bool (*spi_transfer)(const uint8_t *tx, uint8_t *rx, uint32_t length) = geni_transfer;""",
        """static bool
bitbang_transfer(const uint8_t *tx, uint8_t *rx, uint32_t length)
{
	/*
	 * Chunk IRQ masking to 16 bytes (< 50 us per window with CS held low) so GIC/timer/GPU
	 * interrupts cannot stretch SPI bitbang clock edges and corrupt touch checksums.
	 */
	gpio_set(PIN_CS, false);
	(void)gpio_get(PIN_CS);
	bitbang_wait();
	for (uint32_t off = 0; off < length; off += 16U) {
		uint32_t chunk = (length - off) > 16U ? 16U : (length - off);
		boolean_t intr = ml_set_interrupts_enabled(FALSE);

		for (uint32_t k = 0; k < chunk; k++) {
			uint32_t i = off + k;
			uint8_t out = tx ? tx[i] : 0, in = 0;

			for (int bit = 7; bit >= 0; bit--) {
				gpio_set(bitbang_out, (out >> bit) & 1);
				(void)gpio_get(bitbang_in);
				bitbang_wait();
				gpio_set(PIN_CLK, true);
				(void)gpio_get(PIN_CLK);
				bitbang_wait();
				in = (uint8_t)((in << 1) | gpio_get(bitbang_in));
				gpio_set(PIN_CLK, false);
			}
			if (rx) {
				rx[i] = in;
			}
		}
		(void)ml_set_interrupts_enabled(intr);
	}
	(void)gpio_get(bitbang_in);
	bitbang_wait();
	gpio_set(PIN_CS, true);
	(void)gpio_get(PIN_CS);
	bitbang_wait();
	return true;
}

static bool (*spi_transfer)(const uint8_t *tx, uint8_t *rx, uint32_t length) = geni_transfer;
#endif /* !HOST_TOUCH_TEST */""",
        "bitbang_irq",
    )

    # 3. Extend seen + contact + micros helper forward decl for protocol code
    src = replace_once(
        src,
        """static struct {
	uint32_t polls, reports, touches, bad, last_x, last_y;
} seen;

static struct {
	bool down, seen;
	uint32_t x, y;
} contact[GOODIX_MAX_TOUCHES];""",
        """TOUCH_STATIC struct {
	uint32_t polls, reports, touches, bad, healed_ups, last_x, last_y;
} seen;

TOUCH_STATIC struct {
	bool down, seen;
	uint32_t x, y;
	uint64_t last_seen_us;
	uint8_t miss_frames;
} contact[GOODIX_MAX_TOUCHES];

#ifndef HOST_TOUCH_TEST
static uint64_t micros_now(void);
#endif

static bool
any_contact_down(void)
{
	for (uint32_t i = 0; i < GOODIX_MAX_TOUCHES; i++) {
		if (contact[i].down) {
			return true;
		}
	}
	return false;
}""",
        "contact_struct",
    )

    # 4. Guard touch_reset / dev_confirm / probe for HOST_TOUCH_TEST (host provides mock touch_reset)
    src = replace_once(
        src,
        """static void
touch_reset(void)
{
	gpio_set(PIN_RESET, false);
	sleep_ms(10);
	gpio_set(PIN_RESET, true);
	sleep_ms(200);
}

static bool
goodix_dev_confirm(void)""",
        """#ifndef HOST_TOUCH_TEST
static void
touch_reset(void)
{
	gpio_set(PIN_RESET, false);
	sleep_ms(10);
	gpio_set(PIN_RESET, true);
	sleep_ms(200);
}
#endif

static bool
goodix_dev_confirm(void)""",
        "touch_reset_guard",
    )

    # 5. Add quiet_frames to thp struct
    src = replace_once(
        src,
        """static struct {
	int16_t baseline[GOODIX_THP_MUTUAL_CELLS];
	bool baseline_ready;
	bool touch_down;
	uint32_t frames;
} thp;""",
        """TOUCH_STATIC struct {
	int16_t baseline[GOODIX_THP_MUTUAL_CELLS];
	bool baseline_ready;
	bool touch_down;
	uint32_t frames;
	uint32_t quiet_frames;
} thp;""",
        "thp_struct",
    )

    # 6. Upgrade goodix_report: stuck-contact UP+DOWN healing & UniXNU 897ea4f partial dropout retention
    src = replace_once(
        src,
        r"""static void
goodix_report(const uint8_t *touches, uint32_t count)
{
	static unsigned shown;

	for (int i = 0; i < GOODIX_MAX_TOUCHES; i++) {
		contact[i].seen = false;
	}
	for (uint32_t i = 0; i < count; i++) {
		const uint8_t *t = touches + 8 * i;
		uint32_t id = (t[0] >> 4) & 0xf, kind = t[0] & 0xf;
		uint32_t raw_x = le16(t + 2), raw_y = le16(t + 4);
		uint32_t px_x, px_y, x, y;

		if (id >= GOODIX_MAX_TOUCHES || kind == 1 || kind == 3 || kind == 5) {
			continue;
		}
		seen.touches++;
		seen.last_x = raw_x;
		seen.last_y = raw_y;
		/* Scale raw panel coords via fb_w x fb_h into /dev/redwood-touch 0..65535 */
		px_x = raw_x >= max_x ? fb_w - 1 : (uint32_t)((uint64_t)raw_x * fb_w / max_x);
		px_y = raw_y >= max_y ? fb_h - 1 : (uint32_t)((uint64_t)raw_y * fb_h / max_y);
		x = raw_x >= max_x ? 65535u : (uint32_t)((uint64_t)raw_x * 65535u / max_x);
		y = raw_y >= max_y ? 65535u : (uint32_t)((uint64_t)raw_y * 65535u / max_y);
		if (flip & 1) {
			x = 65535u - x;
			px_x = (fb_w - 1) - px_x;
		}
		if (flip & 2) {
			y = 65535u - y;
			px_y = (fb_h - 1) - px_y;
		}
		if (shown < 20) {
			shown++;
			say("finger %u at %u,%u (raw %u,%u norm %u,%u)\n", id, px_x, px_y, raw_x, raw_y, x, y);
		}
		contact[id].seen = true;
		if (!contact[id].down) {
			redwood_touch_post(REDWOOD_TOUCH_DOWN, id, x, y);
		} else if (contact[id].x != x || contact[id].y != y) {
			redwood_touch_post(REDWOOD_TOUCH_MOVE, id, x, y);
		}
		contact[id].down = true;
		contact[id].x = x;
		contact[id].y = y;
	}
	for (uint32_t id = 0; id < GOODIX_MAX_TOUCHES; id++) {
		if (contact[id].down && !contact[id].seen) {
			contact[id].down = false;
			redwood_touch_post(REDWOOD_TOUCH_UP, id, contact[id].x, contact[id].y);
		}
	}
}""",
        r"""TOUCH_STATIC void
goodix_report(const uint8_t *touches, uint32_t count)
{
	static unsigned shown;
	uint64_t now_us = micros_now();
	uint32_t active_seen = 0;

	for (int i = 0; i < GOODIX_MAX_TOUCHES; i++) {
		contact[i].seen = false;
	}
	for (uint32_t i = 0; i < count; i++) {
		const uint8_t *t = touches + 8 * i;
		uint32_t id = (t[0] >> 4) & 0xf, kind = t[0] & 0xf;
		uint32_t raw_x = le16(t + 2), raw_y = le16(t + 4);
		uint32_t px_x, px_y, x, y;

		if (id >= GOODIX_MAX_TOUCHES || kind == 1 || kind == 3 || kind == 5) {
			continue;
		}
		seen.touches++;
		seen.last_x = raw_x;
		seen.last_y = raw_y;
		/* Scale raw panel coords via fb_w x fb_h into /dev/redwood-touch 0..65535 */
		px_x = raw_x >= max_x ? fb_w - 1 : (uint32_t)((uint64_t)raw_x * fb_w / max_x);
		px_y = raw_y >= max_y ? fb_h - 1 : (uint32_t)((uint64_t)raw_y * fb_h / max_y);
		x = raw_x >= max_x ? 65535u : (uint32_t)((uint64_t)raw_x * 65535u / max_x);
		y = raw_y >= max_y ? 65535u : (uint32_t)((uint64_t)raw_y * 65535u / max_y);
		if (flip & 1) {
			x = 65535u - x;
			px_x = (fb_w - 1) - px_x;
		}
		if (flip & 2) {
			y = 65535u - y;
			px_y = (fb_h - 1) - px_y;
		}
		if (shown < 20) {
			shown++;
			say("finger %u at %u,%u (raw %u,%u norm %u,%u)\n", id, px_x, px_y, raw_x, raw_y, x, y);
		}
		/*
		 * Self-heal missed UP packet: if a contact stayed marked down with >= 80 ms silence
		 * and suddenly reappears > ~16% of the panel away, close the stale stroke first so
		 * the next swipe starts with a clean TOUCH_DOWN instead of a dead JUMP+MOVE.
		 */
		if (contact[id].down) {
			uint64_t dt_us = now_us >= contact[id].last_seen_us ? now_us - contact[id].last_seen_us : 0;
			uint32_t dx = x > contact[id].x ? x - contact[id].x : contact[id].x - x;
			uint32_t dy = y > contact[id].y ? y - contact[id].y : contact[id].y - y;

			if (dt_us >= 80000ULL && (dx > 10500U || dy > 10500U)) {
				redwood_touch_post(REDWOOD_TOUCH_UP, id, contact[id].x, contact[id].y);
				contact[id].down = false;
				contact[id].miss_frames = 0;
				seen.healed_ups++;
				if (seen.healed_ups <= 8) {
					say("healed stuck finger %u (gap %llu ms jump %u,%u)\n",
					    id, dt_us / 1000ULL, dx, dy);
				}
			}
		}
		contact[id].seen = true;
		contact[id].miss_frames = 0;
		contact[id].last_seen_us = now_us;
		active_seen++;
		if (!contact[id].down) {
			redwood_touch_post(REDWOOD_TOUCH_DOWN, id, x, y);
		} else if (contact[id].x != x || contact[id].y != y) {
			redwood_touch_post(REDWOOD_TOUCH_MOVE, id, x, y);
		}
		contact[id].down = true;
		contact[id].x = x;
		contact[id].y = y;
	}
	for (uint32_t id = 0; id < GOODIX_MAX_TOUCHES; id++) {
		if (contact[id].down && !contact[id].seen) {
			if (count == 0 || active_seen == 0) {
				contact[id].down = false;
				contact[id].miss_frames = 0;
				redwood_touch_post(REDWOOD_TOUCH_UP, id, contact[id].x, contact[id].y);
			} else {
				/* Partial multi-touch dropout retention (UniXNU 897ea4f): tolerate up to 2 short misses */
				uint64_t gap = now_us >= contact[id].last_seen_us ? now_us - contact[id].last_seen_us : 0;

				contact[id].miss_frames++;
				if (contact[id].miss_frames > 2 || gap > 16000ULL) {
					contact[id].down = false;
					contact[id].miss_frames = 0;
					redwood_touch_post(REDWOOD_TOUCH_UP, id, contact[id].x, contact[id].y);
				}
			}
		}
	}
}""",
        "goodix_report",
    )

    # 7. Fix release_all_contacts miss_frames reset
    src = replace_once(
        src,
        """		if (contact[id].down) {
			contact[id].down = false;
			redwood_touch_post(REDWOOD_TOUCH_UP, id, contact[id].x, contact[id].y);
		}""",
        """		if (contact[id].down) {
			contact[id].down = false;
			contact[id].miss_frames = 0;
			redwood_touch_post(REDWOOD_TOUCH_UP, id, contact[id].x, contact[id].y);
		}""",
        "release_all",
    )

    # 8. THP 8-frame quiet baseline guard (UniXNU 897ea4f)
    src = replace_once(
        src,
        """	was_down = thp.touch_down;
	now_down = max_abs >= (was_down ? GOODIX_THP_OFF_THRESH : GOODIX_THP_ON_THRESH);
	if (!now_down) {
		for (uint32_t i = 0; i < GOODIX_THP_MUTUAL_CELLS; i++) {
			int32_t diff = (int32_t)(int16_t)le16(mutual + 2U * i) - (int32_t)thp.baseline[i];
			int32_t step = diff / 16;

			if (step == 0 && diff != 0 && (thp.frames & 7U) == 0) {
				step = diff > 0 ? 1 : -1;
			}
			thp.baseline[i] = (int16_t)((int32_t)thp.baseline[i] + step);
		}
		thp.touch_down = false;
		if (was_down) {
			goodix_report(NULL, 0);
		}
		return;
	}""",
        """	was_down = thp.touch_down;
	now_down = max_abs >= (was_down ? GOODIX_THP_OFF_THRESH : GOODIX_THP_ON_THRESH);
	if (!now_down) {
		thp.quiet_frames++;
		/* Wait 8 consecutive quiet scans before adapting panel baseline (UniXNU 897ea4f) */
		if (thp.quiet_frames >= 8U) {
			for (uint32_t i = 0; i < GOODIX_THP_MUTUAL_CELLS; i++) {
				int32_t diff = (int32_t)(int16_t)le16(mutual + 2U * i) - (int32_t)thp.baseline[i];
				int32_t step = diff / 16;

				if (step == 0 && diff != 0 && (thp.frames & 7U) == 0) {
					step = diff > 0 ? 1 : -1;
				}
				thp.baseline[i] = (int16_t)((int32_t)thp.baseline[i] + step);
			}
		}
		thp.touch_down = false;
		if (was_down) {
			goodix_report(NULL, 0);
		}
		return;
	}
	thp.quiet_frames = 0;""",
        "thp_quiet_8",
    )

    # 9. Checksum-before-ACK + retry in goodix_poll() + extract nx789j_touch_poll_tick()
    src = replace_once(
        src,
        """static void
goodix_poll(void)
{
	static uint8_t report[8 + 8 * GOODIX_MAX_TOUCHES + 2];
	static unsigned bad;
	const uint8_t zero = 0;
	const uint32_t first = 8 + 8 * 2 + 2;
	uint32_t count;

	seen.polls++;
	if (!goodix_read(touch_address, report, first) || report[0] == 0) {
		if (!sram_table_switched) {
			thp_poll_fallback();
		} else if (frame_address != 0 && !gpio_get(PIN_INT)) {
			uint8_t fh[GOODIX_THP_HEADER_LEN];

			if (goodix_read(frame_address, fh, sizeof(fh)) && (fh[0] & GOODIX_STATUS_TOUCH)) {
				(void)goodix_write(frame_address, &zero, 1);
			}
		}
		return;
	}
	seen.reports++;
	count = report[2] & 0xf;
	if ((report[0] & GOODIX_STATUS_TOUCH) && count > 2 && count <= GOODIX_MAX_TOUCHES &&
	    !goodix_read(touch_address + 8, report + 8, 8 * count + 2)) {
		(void)goodix_write(touch_address, &zero, 1);
		return;
	}
	(void)goodix_write(touch_address, &zero, 1);
	if (!goodix_checksum_ok(report, 8)) {
		seen.bad++;
		if (bad++ < 8) {
			say("bad hdr: %02x %02x %02x %02x %02x %02x %02x %02x\\n", report[0], report[1],
			    report[2], report[3], report[4], report[5], report[6], report[7]);
		}
		return;
	}
	if (report[0] & GOODIX_STATUS_REQUEST) {
		if ((report[2] & 0xf) == GOODIX_REQUEST_RESET || report[2] == GOODIX_REQUEST_RESET) {
			say("chip requested reset\\n");
			release_all_contacts();
			touch_reset();
			goodix_enter_touch_mode();
		}
		return;
	}
	if (!(report[0] & GOODIX_STATUS_TOUCH)) {
		return;
	}
	if (count > GOODIX_MAX_TOUCHES || (count && !goodix_checksum_ok(report + 8, count * 8 + 2))) {
		seen.bad++;
		if (bad++ < 8) {
			say("bad payload (%u touches)\\n", count);
		}
		return;
	}
	goodix_report(report + 8, count);
}""",
        """TOUCH_STATIC bool
goodix_poll(void)
{
	static uint8_t report[8 + 8 * GOODIX_MAX_TOUCHES + 2];
	static unsigned bad;
	const uint8_t zero = 0;
	const uint32_t first = 8 + 8 * 2 + 2;

	seen.polls++;
	for (int attempt = 0; attempt < 3; attempt++) {
		uint32_t count;

		if (attempt > 0) {
			sleep_us(120);
		}
		if (!goodix_read(touch_address, report, first)) {
			continue;
		}
		if (report[0] == 0) {
			if (!sram_table_switched) {
				thp_poll_fallback();
			} else if (frame_address != 0 && !gpio_get(PIN_INT)) {
				uint8_t fh[GOODIX_THP_HEADER_LEN];

				if (goodix_read(frame_address, fh, sizeof(fh)) && (fh[0] & GOODIX_STATUS_TOUCH)) {
					(void)goodix_write(frame_address, &zero, 1);
				}
			}
			return true;
		}
		if (!goodix_checksum_ok(report, 8)) {
			if (attempt < 2) {
				continue;
			}
			(void)goodix_write(touch_address, &zero, 1);
			seen.bad++;
			if (bad++ < 8) {
				say("bad hdr: %02x %02x %02x %02x %02x %02x %02x %02x\\n", report[0], report[1],
				    report[2], report[3], report[4], report[5], report[6], report[7]);
			}
			return false;
		}
		if (report[0] & GOODIX_STATUS_REQUEST) {
			(void)goodix_write(touch_address, &zero, 1);
			if ((report[2] & 0xf) == GOODIX_REQUEST_RESET || report[2] == GOODIX_REQUEST_RESET) {
				say("chip requested reset\\n");
				release_all_contacts();
				touch_reset();
				goodix_enter_touch_mode();
			}
			return true;
		}
		if (!(report[0] & GOODIX_STATUS_TOUCH)) {
			(void)goodix_write(touch_address, &zero, 1);
			return true;
		}
		count = report[2] & 0xf;
		if (count > GOODIX_MAX_TOUCHES) {
			if (attempt < 2) {
				continue;
			}
			(void)goodix_write(touch_address, &zero, 1);
			seen.bad++;
			if (bad++ < 8) {
				say("bad count (%u)\\n", count);
			}
			return false;
		}
		if (count > 2 && !goodix_read(touch_address + 8, report + 8, 8 * count + 2)) {
			if (attempt < 2) {
				continue;
			}
			(void)goodix_write(touch_address, &zero, 1);
			seen.bad++;
			return false;
		}
		if (count > 0 && !goodix_checksum_ok(report + 8, count * 8 + 2)) {
			if (attempt < 2) {
				continue;
			}
			(void)goodix_write(touch_address, &zero, 1);
			seen.bad++;
			if (bad++ < 8) {
				say("bad payload (%u touches)\\n", count);
			}
			return false;
		}
		/* Acknowledge touch_address ONLY after header & payload checksums verify */
		(void)goodix_write(touch_address, &zero, 1);
		seen.reports++;
		goodix_report(report + 8, count);
		return true;
	}
	seen.bad++;
	return false;
}

TOUCH_STATIC void
nx789j_touch_poll_tick(uint32_t idle_looks, uint32_t active_looks, uint32_t *idle,
    uint64_t *before, uint64_t *reading, uint32_t *reads, uint32_t latency)
{
	uint64_t looked = micros_now(), read_at;

	if (!gpio_get(PIN_INT)) {
		bool ok = goodix_poll();

		read_at = micros_now();
		*reads += 1;
		*reading += read_at - looked;
		*idle = (!ok && any_contact_down()) ? active_looks : 0;
		if (latency) {
			redwood_tl("tl: c before %llu seen %llu read %llu\\n", *before, looked, read_at);
		}
	} else {
		uint32_t limit = any_contact_down() ? active_looks : idle_looks;

		if (++(*idle) >= limit) {
			bool ok = goodix_poll();

			*reads += 1;
			*reading += micros_now() - looked;
			*idle = (!ok && any_contact_down()) ? active_looks : 0;
		}
	}
	*before = looked;
}""",
        "goodix_poll",
    )

    # 10. Guard bring_up()..init for HOST_TOUCH_TEST, update loop to use nx789j_touch_poll_tick + priority
    src = replace_once(
        src,
        """/* ---- bring-up & polling thread ----------------------------------------------------------------- */""",
        """#ifndef HOST_TOUCH_TEST
/* ---- bring-up & polling thread ----------------------------------------------------------------- */""",
        "bringup_guard_open",
    )

    src = replace_once(
        src,
        """	uint32_t poll_us = 4000, latency = 0, start_s = 0, rate = 0;
	uint32_t stop = 99, idle = 0, idle_looks, reads = 0;
	uint64_t before = 0, reading = 0;""",
        """	uint32_t poll_us = 4000, latency = 0, start_s = 0, rate = 0;
	uint32_t stop = 99, idle = 0, idle_looks, active_looks, reads = 0;
	uint64_t before = 0, reading = 0;""",
        "thread_vars",
    )

    src = replace_once(
        src,
        """	idle_looks = 80000 / poll_us;
	if (idle_looks == 0) {
		idle_looks = 1;
	}""",
        """	idle_looks = 80000 / poll_us;
	if (idle_looks == 0) {
		idle_looks = 1;
	}
	active_looks = 16000 / poll_us;
	if (active_looks == 0) {
		active_looks = 1;
	}""",
        "active_looks",
    )

    src = replace_once(
        src,
        """	for (unsigned tick = 1;; tick++) {
		uint64_t looked = micros_now(), read_at;

		if (!gpio_get(PIN_INT)) {
			idle = 0;
			goodix_poll();
			read_at = micros_now();
			reads++;
			reading += read_at - looked;
			if (latency) {
				redwood_tl("tl: c before %llu seen %llu read %llu\\n", before, looked, read_at);
			}
		} else if (++idle >= idle_looks) {
			idle = 0;
			goodix_poll();
			reads++;
			reading += micros_now() - looked;
		}
		before = looked;
		if (tick % (30 * (1000000 / poll_us)) == 0) {
			say("30s: %u rep in %u polls (%u bad), %u pts (last %u,%u), int %s, avg %llu us\\n",
			    seen.reports, seen.polls, seen.bad, seen.touches, seen.last_x, seen.last_y,
			    gpio_get(PIN_INT) ? "hi" : "lo", reads ? reading / reads : 0);
		}
		sleep_us(poll_us);
	}""",
        """	for (unsigned tick = 1;; tick++) {
		nx789j_touch_poll_tick(idle_looks, active_looks, &idle, &before, &reading, &reads, latency);
		if (tick % (30 * (1000000 / poll_us)) == 0) {
			say("30s: %u rep in %u polls (%u bad, %u heal), %u pts (last %u,%u), int %s, avg %llu us\\n",
			    seen.reports, seen.polls, seen.bad, seen.healed_ups, seen.touches, seen.last_x, seen.last_y,
			    gpio_get(PIN_INT) ? "hi" : "lo", reads ? reading / reads : 0);
		}
		sleep_us(poll_us);
	}""",
        "poll_loop",
    )

    src = replace_once(
        src,
        """	if (kernel_thread_start(nx789j_touch_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}""",
        """	if (kernel_thread_start_priority((thread_continue_t)nx789j_touch_thread, NULL,
	    92 /* BASEPRI_PREEMPT */, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}
#endif /* !HOST_TOUCH_TEST */""",
        "thread_prio",
    )

    TOUCH_C.write_text(src, encoding="utf-8")
    print(f"PATCH_TOUCH_T58_OK: wrote {TOUCH_C} ({len(src.splitlines())} lines)")


if __name__ == "__main__":
    main()
