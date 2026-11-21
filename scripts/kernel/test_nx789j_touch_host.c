/*
 * Host C unit test suite for hakios_nx789j_touch.c state machine & Goodix Berlin-D protocol.
 * Compiles directly against the kernel driver's Goodix protocol/report/poll/THP functions.
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HOST_TOUCH_TEST 1

#define REDWOOD_TOUCH_DOWN 1
#define REDWOOD_TOUCH_MOVE 2
#define REDWOOD_TOUCH_UP   3
#define PIN_RESET 161
#define PIN_INT   162
#define __unused __attribute__((unused))

typedef int kern_return_t;

struct mock_event {
    uint32_t type;
    uint32_t finger;
    uint32_t x;
    uint32_t y;
};

static struct mock_event g_events[256];
static int g_event_count = 0;
static uint64_t g_now_us = 1000000ULL;
static bool g_int_high = true;
static uint32_t g_touch_ack_count = 0;
static uint32_t g_frame_ack_count = 0;

/* Mock SPI script queue for reads */
#define MAX_MOCK_READS 32
static struct {
    uint32_t addr;
    uint32_t len;
    uint8_t data[2048];
    bool fail;
} g_read_q[MAX_MOCK_READS];
static int g_read_head = 0, g_read_tail = 0;

static uint32_t mock_touch_addr = 0x10308;
static uint32_t mock_frame_addr = 0x10400;

#define say(...) ((void)0)
static void redwood_tl(const char *fmt, ...) { (void)fmt; }
static bool PE_parse_boot_argn(const char *arg, void *var, int len) { (void)arg; (void)var; (void)len; return false; }
static void sleep_us(uint32_t us) { g_now_us += us; }
static void sleep_ms(uint32_t ms) { g_now_us += (uint64_t)ms * 1000ULL; }
static uint64_t micros_now(void) { return g_now_us; }
static bool gpio_get(unsigned pin) { return pin == PIN_INT ? g_int_high : true; }
static void gpio_set(unsigned pin, bool high) { (void)pin; (void)high; }
static void touch_reset(void) { }

static void redwood_touch_post(uint32_t type, uint32_t finger, uint32_t x, uint32_t y) {
    assert(g_event_count < 256);
    g_events[g_event_count++] = (struct mock_event){type, finger, x, y};
}

static bool mock_spi_transfer(const uint8_t *tx, uint8_t *rx, uint32_t length) {
    assert(length >= 5);
    uint8_t op = tx[0];
    uint32_t addr = ((uint32_t)tx[1] << 24) | ((uint32_t)tx[2] << 16) | ((uint32_t)tx[3] << 8) | tx[4];
    if (op == 0xf1) {
        assert(rx != NULL && length >= 8);
        assert(g_read_head < g_read_tail);
        if (g_read_q[g_read_head].fail) {
            g_read_head++;
            return false;
        }
        assert(g_read_q[g_read_head].addr == addr);
        uint32_t pay_len = length - 8;
        memset(rx, 0, length);
        memcpy(rx + 8, g_read_q[g_read_head].data, pay_len);
        g_read_head++;
        return true;
    } else if (op == 0xf0) {
        if (addr == mock_touch_addr && length == 6 && tx[5] == 0) {
            g_touch_ack_count++;
        } else if (addr == mock_frame_addr && length == 6 && tx[5] == 0) {
            g_frame_ack_count++;
        }
        return true;
    }
    return false;
}
static bool (*spi_transfer)(const uint8_t *tx, uint8_t *rx, uint32_t length) = mock_spi_transfer;

#include "/root/hakios-nx789j/xnu-12377/bsd/dev/hakios_nx789j_touch.c"

static void set_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)(v >> 8);
}

static void add_checksum(uint8_t *buf, uint32_t len) {
    uint32_t sum = 0;
    for (uint32_t i = 0; i < len - 2; i++) sum += buf[i];
    set_u16_le(buf + len - 2, (uint16_t)sum);
}

static void build_touch_pkt(uint8_t *out, uint32_t *out_len, int count,
                            const uint8_t *ids, const uint16_t *rxs, const uint16_t *rys) {
    memset(out, 0, 8 + 8 * GOODIX_MAX_TOUCHES + 2);
    out[0] = GOODIX_STATUS_TOUCH;
    out[1] = 0x01;
    out[2] = (uint8_t)count;
    add_checksum(out, 8);
    if (count > 0) {
        for (int i = 0; i < count; i++) {
            uint8_t *t = out + 8 + 8 * i;
            t[0] = (uint8_t)((ids[i] & 0xf) << 4); /* kind=0 (finger) */
            set_u16_le(t + 2, rxs[i]);
            set_u16_le(t + 4, rys[i]);
            set_u16_le(t + 6, 10);
        }
        add_checksum(out + 8, (uint32_t)count * 8U + 2U);
    }
    *out_len = 8 + (count > 2 ? (uint32_t)count * 8U + 2U : 18U);
}

static void push_mock_read(uint32_t addr, const uint8_t *data, uint32_t len) {
    assert(g_read_tail < MAX_MOCK_READS);
    g_read_q[g_read_tail].addr = addr;
    g_read_q[g_read_tail].len = len;
    g_read_q[g_read_tail].fail = false;
    memcpy(g_read_q[g_read_tail].data, data, len);
    g_read_tail++;
}

static void reset_state(void) {
    memset(&seen, 0, sizeof(seen));
    memset(contact, 0, sizeof(contact));
    thp_reset();
    touch_address = mock_touch_addr;
    frame_address = mock_frame_addr;
    sram_table_switched = true;
    max_x = 19456;
    max_y = 43008;
    fb_w = 1216;
    fb_h = 2688;
    flip = 0;
    g_event_count = 0;
    g_now_us = 1000000ULL;
    g_int_high = true;
    g_touch_ack_count = 0;
    g_frame_ack_count = 0;
    g_read_head = 0;
    g_read_tail = 0;
}

static void test_clean_tap_swipe(void) {
    reset_state();
    uint8_t pkt[128];
    uint32_t plen;
    uint8_t ids1[1] = {0};
    uint16_t rx1[1] = {4864}, ry1[1] = {10752};
    uint16_t rx2[1] = {9728}, ry2[1] = {21504};

    build_touch_pkt(pkt, &plen, 1, ids1, rx1, ry1);
    push_mock_read(touch_address, pkt, 26);
    assert(goodix_poll() == true);

    g_now_us += 4000;
    build_touch_pkt(pkt, &plen, 1, ids1, rx2, ry2);
    push_mock_read(touch_address, pkt, 26);
    assert(goodix_poll() == true);

    g_now_us += 4000;
    build_touch_pkt(pkt, &plen, 0, NULL, NULL, NULL);
    push_mock_read(touch_address, pkt, 26);
    assert(goodix_poll() == true);

    assert(g_event_count == 3);
    assert(g_events[0].type == REDWOOD_TOUCH_DOWN && g_events[0].finger == 0);
    assert(g_events[1].type == REDWOOD_TOUCH_MOVE && g_events[1].finger == 0);
    assert(g_events[2].type == REDWOOD_TOUCH_UP && g_events[2].finger == 0);
    assert(g_touch_ack_count == 3);
    assert(seen.bad == 0);
    printf("PASS: test_clean_tap_swipe\n");
}

static void test_checksum_before_ack_and_retry(void) {
    reset_state();
    uint8_t bad_pkt[32], good_pkt[128];
    uint32_t plen;
    uint8_t ids[1] = {0};
    uint16_t rx[1] = {5000}, ry[1] = {10000};
    build_touch_pkt(good_pkt, &plen, 1, ids, rx, ry);
    memcpy(bad_pkt, good_pkt, 26);
    bad_pkt[6] ^= 0x55; /* corrupt header checksum */

    /* Attempt 1 corrupted -> should NOT ACK touch_address; Attempt 2 clean -> recovers + ACKs */
    push_mock_read(touch_address, bad_pkt, 26);
    push_mock_read(touch_address, good_pkt, 26);
    g_int_high = false;
    assert(goodix_poll() == true);
    assert(g_touch_ack_count == 1); /* only ACKed once after valid frame */
    assert(g_event_count == 1 && g_events[0].type == REDWOOD_TOUCH_DOWN);
    assert(seen.bad == 0 && seen.reports == 1);

    /* Now test 3 consecutive corruptions on UP while finger is down -> ACK on final fail, idle=active_looks */
    uint8_t bad_pay[128];
    memcpy(bad_pay, good_pkt, 26);
    bad_pay[16] ^= 0xff; /* corrupt payload checksum */
    push_mock_read(touch_address, bad_pay, 26);
    push_mock_read(touch_address, bad_pay, 26);
    push_mock_read(touch_address, bad_pay, 26);
    uint32_t idle = 0, reads = 0;
    uint64_t before = 0, reading = 0;
    nx789j_touch_poll_tick(40, 8, &idle, &before, &reading, &reads, 0);
    assert(seen.bad == 1);
    assert(g_touch_ack_count == 2); /* ACKed on 3rd failure to unstick INT */
    assert(idle == 8); /* armed for immediate re-poll at active_looks since finger is down */
    printf("PASS: test_checksum_before_ack_and_retry\n");
}

static void test_stuck_contact_self_healing_and_long_press_safety(void) {
    reset_state();
    uint8_t pkt[128];
    uint32_t plen;
    uint8_t ids[1] = {0};
    uint16_t rx0[1] = {3000}, ry0[1] = {6000};
    uint16_t rx_jitter[1] = {3010}, ry_jitter[1] = {6020};
    uint16_t rx_far[1] = {15000}, ry_far[1] = {32000};

    /* Finger 0 down */
    build_touch_pkt(pkt, &plen, 1, ids, rx0, ry0);
    push_mock_read(touch_address, pkt, 26);
    assert(goodix_poll() == true);
    assert(g_event_count == 1 && g_events[0].type == REDWOOD_TOUCH_DOWN);

    /* Stationary hold for 200 ms with tiny jitter -> MUST NOT self-heal UP */
    g_now_us += 200000ULL;
    build_touch_pkt(pkt, &plen, 1, ids, rx_jitter, ry_jitter);
    push_mock_read(touch_address, pkt, 26);
    assert(goodix_poll() == true);
    assert(g_event_count == 2 && g_events[1].type == REDWOOD_TOUCH_MOVE);
    assert(seen.healed_ups == 0);

    /* Now simulate silent missed UP + 120 ms gap + far away new touch -> heals UP(old) then DOWN(new) */
    g_now_us += 120000ULL;
    build_touch_pkt(pkt, &plen, 1, ids, rx_far, ry_far);
    push_mock_read(touch_address, pkt, 26);
    assert(goodix_poll() == true);
    assert(g_event_count == 4);
    assert(g_events[2].type == REDWOOD_TOUCH_UP && g_events[2].finger == 0);
    assert(g_events[3].type == REDWOOD_TOUCH_DOWN && g_events[3].finger == 0);
    assert(seen.healed_ups == 1);
    printf("PASS: test_stuck_contact_self_healing_and_long_press_safety\n");
}

static void test_multitouch_dropout_retention(void) {
    reset_state();
    uint8_t pkt[128];
    uint32_t plen;
    uint8_t ids2[2] = {0, 1};
    uint16_t rx2[2] = {4000, 12000}, ry2[2] = {10000, 20000};
    uint8_t ids1[1] = {0};
    uint16_t rx1[1] = {4100}, ry1[1] = {10100};

    /* Frame 0: both down */
    build_touch_pkt(pkt, &plen, 2, ids2, rx2, ry2);
    push_mock_read(touch_address, pkt, 26);
    assert(goodix_poll() == true);
    assert(contact[0].down && contact[1].down);
    assert(g_event_count == 2);

    /* Frame 1 (+4 ms): Finger 1 briefly drops out while Finger 0 moves -> Finger 1 retained! */
    g_now_us += 4000;
    build_touch_pkt(pkt, &plen, 1, ids1, rx1, ry1);
    push_mock_read(touch_address, pkt, 26);
    assert(goodix_poll() == true);
    assert(contact[1].down == true && contact[1].miss_frames == 1);
    assert(g_event_count == 3); /* only MOVE for finger 0, NO UP for finger 1 */

    /* Frame 2 (+4 ms): Finger 1 drops out 2nd frame -> still retained! */
    g_now_us += 4000;
    push_mock_read(touch_address, pkt, 26);
    assert(goodix_poll() == true);
    assert(contact[1].down == true && contact[1].miss_frames == 2);
    assert(g_event_count == 3);

    /* Frame 3 (+4 ms): Finger 1 returns -> stays alive without spurious UP+DOWN */
    g_now_us += 4000;
    build_touch_pkt(pkt, &plen, 2, ids2, rx2, ry2);
    push_mock_read(touch_address, pkt, 26);
    assert(goodix_poll() == true);
    assert(contact[1].down == true && contact[1].miss_frames == 0);

    /* Frame 4 (+4 ms): Clean count==0 quiet frame -> BOTH fingers release immediately (0 delay) */
    g_now_us += 4000;
    build_touch_pkt(pkt, &plen, 0, NULL, NULL, NULL);
    push_mock_read(touch_address, pkt, 26);
    assert(goodix_poll() == true);
    assert(!contact[0].down && !contact[1].down);
    printf("PASS: test_multitouch_dropout_retention\n");
}

static void push_thp_frame(int16_t cell0_val) {
    static uint8_t fhdr[GOODIX_THP_HEADER_LEN];
    static uint8_t fbuf[GOODIX_THP_FRAME_LEN];
    memset(fhdr, 0, sizeof(fhdr));
    fhdr[0] = GOODIX_STATUS_TOUCH;
    memset(fbuf, 0, sizeof(fbuf));
    fbuf[0] = GOODIX_STATUS_TOUCH;
    fbuf[1] = 0x02;
    fbuf[2] = 0x07;
    set_u16_le(fbuf + 6, GOODIX_THP_FRAME_LEN);
    for (uint32_t i = 0; i < GOODIX_THP_MUTUAL_CELLS; i++) {
        set_u16_le(fbuf + GOODIX_THP_MUTUAL_OFFSET + 2U * i, (uint16_t)(i == 0 ? cell0_val : 1000));
    }
    add_checksum(fbuf, GOODIX_THP_HEADER_LEN);
    push_mock_read(frame_address, fhdr, sizeof(fhdr));
    push_mock_read(frame_address, fbuf, sizeof(fbuf));
}

static void test_thp_8_quiet_frames_baseline(void) {
    reset_state();
    sram_table_switched = false;
    uint8_t zero_td[26] = {0};

    /* Frame 0 initializes baseline = 1000 */
    push_mock_read(touch_address, zero_td, 26);
    push_thp_frame(1000);
    assert(goodix_poll() == true);
    assert(thp.baseline_ready && thp.baseline[0] == 1000);

    /* Frames 1..7 quiet (+48 < ON_THRESH 80): baseline MUST remain frozen at 1000 */
    for (int f = 1; f <= 7; f++) {
        push_mock_read(touch_address, zero_td, 26);
        push_thp_frame(1048);
        assert(goodix_poll() == true);
        assert(thp.baseline[0] == 1000);
        assert(thp.quiet_frames == (uint32_t)f);
    }

    /* Frame 8 quiet: baseline adapts (+48 / 16 = +3 -> 1003) */
    push_mock_read(touch_address, zero_td, 26);
    push_thp_frame(1048);
    assert(goodix_poll() == true);
    assert(thp.quiet_frames == 8);
    assert(thp.baseline[0] == 1003);
    printf("PASS: test_thp_8_quiet_frames_baseline\n");
}

int main(void) {
    test_clean_tap_swipe();
    test_checksum_before_ack_and_retry();
    test_stuck_contact_self_healing_and_long_press_safety();
    test_multitouch_dropout_retention();
    test_thp_8_quiet_frames_baseline();
    printf("ALL_5_TOUCH_HOST_TESTS_PASS\n");
    return 0;
}
