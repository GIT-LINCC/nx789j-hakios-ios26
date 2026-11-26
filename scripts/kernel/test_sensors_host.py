#!/usr/bin/env python3
"""
Host unit test suite for NX789J SM8750 ADSP SSC sensor driver (redwood_sensors.{c,h}).

Compiles the real C implementation (patches/xnu-12377/added/bsd/dev/redwood_sensors.c)
in non-KERNEL host mode with -Wall -Wextra -Werror -fsanitize=address,undefined and
verifies:
  1. Pure-integer IEEE-754 float32 <-> milli conversion against Python struct '<f'
  2. QMI SNS_CLIENT_SVC (400) 0x0020 REQ/RESP and 0x0021/0x0022 IND wire codec
  3. SSC Protobuf2 request encoders (SUID 512, ATTR 1, CONT 513, ONCHANGE 514, DISABLE 10)
     cross-verified byte-for-byte with an independent Python Protobuf2 parser
  4. SSC Protobuf2 response decoders (ClientResponse, SUID 768, ATTR 128, STD 1025
     packed + unpacked including real SM8750 vector 0a04000000001003, PROX 769)
  5. Mount matrix + mg conversion + accel sample rate selection (10..25/26 Hz)
  6. 4-way gravity orientation hysteresis FSM (deadband, flat-z, shake, 300 ms / 4-sample debounce)
  7. ALS EMA + hysteresis + 500 ms rate-limit + monotonic lux->millinits curve
  8. Exhaustive malformed length/truncation/wire-type boundary checks + 1,000-case fuzzing
     under AddressSanitizer + UndefinedBehaviorSanitizer
"""

from __future__ import annotations

import os
import platform
import random
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SENSORS_DIR = REPO_ROOT / "patches" / "xnu-12377" / "added" / "bsd" / "dev"
SENSORS_C = SENSORS_DIR / "redwood_sensors.c"
SENSORS_H = SENSORS_DIR / "redwood_sensors.h"


# ---- Independent Python QMI & Protobuf2 wire helpers for cross-verification ----

def pb_varint(v: int) -> bytes:
    if v < 0:
        v &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def pb_tag(field: int, wt: int) -> bytes:
    return pb_varint((field << 3) | wt)


def pb_bytes(field: int, data: bytes) -> bytes:
    return pb_tag(field, 2) + pb_varint(len(data)) + data


def pb_fixed32(field: int, val: int) -> bytes:
    return pb_tag(field, 5) + struct.pack("<I", val & 0xFFFFFFFF)


def pb_float(field: int, val: float) -> bytes:
    return pb_tag(field, 5) + struct.pack("<f", val)


def pb_fixed64(field: int, val: int) -> bytes:
    return pb_tag(field, 1) + struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF)


def pb_int(field: int, val: int) -> bytes:
    return pb_tag(field, 0) + pb_varint(val)


def pb_parse_fields(buf: bytes) -> list[tuple[int, int, object]]:
    """Minimal independent Protobuf2 wire decoder returning [(field, wt, val), ...]."""
    pos = 0
    n = len(buf)
    fields: list[tuple[int, int, object]] = []

    def read_varint() -> int:
        nonlocal pos
        shift = 0
        res = 0
        while True:
            assert pos < n, "truncated varint"
            b = buf[pos]
            pos += 1
            res |= (b & 0x7F) << shift
            if not (b & 0x80):
                return res
            shift += 7
            assert shift < 70, "varint too long"

    while pos < n:
        tag = read_varint()
        field = tag >> 3
        wt = tag & 7
        if wt == 0:
            val: object = read_varint()
        elif wt == 1:
            assert pos + 8 <= n
            val = struct.unpack_from("<Q", buf, pos)[0]
            pos += 8
        elif wt == 2:
            ln = read_varint()
            assert pos + ln <= n
            val = buf[pos : pos + ln]
            pos += ln
        elif wt == 5:
            assert pos + 4 <= n
            val = struct.unpack_from("<I", buf, pos)[0]
            pos += 4
        else:
            raise AssertionError(f"unsupported wire type {wt}")
        fields.append((field, wt, val))
    return fields


def qmi_pack_tlv(tlv_type: int, payload: bytes) -> bytes:
    return struct.pack("<BH", tlv_type, len(payload)) + payload


def qmi_pack_msg(msg_type: int, txn_id: int, msg_id: int, tlvs: bytes) -> bytes:
    return struct.pack("<BHHH", msg_type, txn_id, msg_id, len(tlvs)) + tlvs


def build_ssc_suid(low: int, high: int) -> bytes:
    return pb_fixed64(1, low) + pb_fixed64(2, high)


def build_ssc_event_msg(uid_low: int, uid_high: int, events: list[tuple[int, int, bytes]]) -> bytes:
    out = pb_bytes(1, build_ssc_suid(uid_low, uid_high))
    for msg_id, ts, payload in events:
        ev = pb_fixed32(1, msg_id) + pb_fixed64(2, ts)
        if payload:
            ev += pb_bytes(3, payload)
        out += pb_bytes(2, ev)
    return out


def build_attr_val(*, s: str | None = None, f: float | None = None, i: int | None = None, b: bool | None = None) -> bytes:
    out = b""
    if s is not None:
        out += pb_bytes(2, s.encode("latin1"))
    if f is not None:
        out += pb_float(3, f)
    if i is not None:
        out += pb_fixed64(4, i & 0xFFFFFFFFFFFFFFFF)
    if b is not None:
        out += pb_int(5, 1 if b else 0)
    return out


def build_attr_item(attr_id: int, vals: list[bytes]) -> bytes:
    arr = b"".join(pb_bytes(1, v) for v in vals)
    return pb_int(1, attr_id) + pb_bytes(2, arr)


# ---- Embedded C test driver compiled against the real redwood_sensors.c ----

C_HARNESS = r"""
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "redwood_sensors.h"

static void
fail_msg(const char *msg, int line)
{
	fprintf(stderr, "FAIL line %d: %s\n", line, msg);
	exit(1);
}

#define CHECK(cond) do { if (!(cond)) { fail_msg(#cond, __LINE__); } } while (0)

static void
hex_print(const char *label, const uint8_t *buf, size_t len)
{
	printf("HEX %s ", label);
	for (size_t i = 0; i < len; i++) {
		printf("%02x", buf[i]);
	}
	printf("\n");
}

static size_t
hex_parse(const char *hex, uint8_t *out, size_t cap)
{
	size_t n = strlen(hex);
	CHECK((n & 1u) == 0u);
	CHECK(n / 2u <= cap);
	for (size_t i = 0; i < n / 2u; i++) {
		unsigned hi = 0, lo = 0;
		char c1 = hex[i * 2], c2 = hex[i * 2 + 1];
		hi = (c1 >= '0' && c1 <= '9') ? (unsigned)(c1 - '0') :
		     (c1 >= 'a' && c1 <= 'f') ? (unsigned)(c1 - 'a' + 10) :
		     (unsigned)(c1 - 'A' + 10);
		lo = (c2 >= '0' && c2 <= '9') ? (unsigned)(c2 - '0') :
		     (c2 >= 'a' && c2 <= 'f') ? (unsigned)(c2 - 'a' + 10) :
		     (unsigned)(c2 - 'A' + 10);
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return n / 2u;
}

static void
test_ieee754(void)
{
	/* Reference float32 -> milli tests */
	static const struct { float f; int64_t expected; int64_t tol; } vecs[] = {
		{ 0.0f, 0, 0 },
		{ -0.0f, 0, 0 },
		{ 0.001f, 1, 0 },
		{ -0.001f, -1, 0 },
		{ 0.5f, 500, 0 },
		{ -0.5f, -500, 0 },
		{ 1.0f, 1000, 0 },
		{ -1.0f, -1000, 0 },
		{ 9.80665f, 9807, 1 },
		{ -9.80665f, -9807, 1 },
		{ 10.0f, 10000, 0 },
		{ 12.5f, 12500, 0 },
		{ 20.0f, 20000, 0 },
		{ 25.0f, 25000, 0 },
		{ 26.0f, 26000, 0 },
		{ 100.25f, 100250, 0 },
		{ 350.5f, 350500, 0 },
		{ 12345.678f, 12345678, 2 },
		{ 100000.0f, 100000000, 0 },
		{ 1e-40f, 0, 0 }, /* subnormal -> 0 */
	};
	for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
		uint32_t bits = 0;
		int64_t mv = 0;
		memcpy(&bits, &vecs[i].f, 4);
		CHECK(rw_f32_bits_to_milli(bits, &mv));
		int64_t diff = mv - vecs[i].expected;
		if (diff < 0) diff = -diff;
		CHECK(diff <= vecs[i].tol);
	}
	/* Reject NaN / +Inf / -Inf / overflow */
	int64_t mv = 0;
	CHECK(!rw_f32_bits_to_milli(0x7F800000u, &mv)); /* +Inf */
	CHECK(!rw_f32_bits_to_milli(0xFF800000u, &mv)); /* -Inf */
	CHECK(!rw_f32_bits_to_milli(0x7FC00001u, &mv)); /* qNaN */
	CHECK(!rw_f32_bits_to_milli(0x7F800001u, &mv)); /* sNaN */
	CHECK(!rw_f32_bits_to_milli(0x60000000u, &mv)); /* huge finite overflow */
	CHECK(!rw_f32_bits_to_milli(0x3F800000u, NULL));

	/* milli -> float32 bits exact & roundtrip tests */
	CHECK(rw_milli_to_f32_bits(0u) == 0x00000000u);
	CHECK(rw_milli_to_f32_bits(1000u) == 0x3F800000u);   /* 1.0f */
	CHECK(rw_milli_to_f32_bits(10000u) == 0x41200000u);  /* 10.0f */
	CHECK(rw_milli_to_f32_bits(12500u) == 0x41480000u);  /* 12.5f */
	CHECK(rw_milli_to_f32_bits(20000u) == 0x41A00000u);  /* 20.0f */
	CHECK(rw_milli_to_f32_bits(25000u) == 0x41C80000u);  /* 25.0f */
	CHECK(rw_milli_to_f32_bits(26000u) == 0x41D00000u);  /* 26.0f */
	CHECK(rw_milli_to_f32_bits(500u) == 0x3F000000u);    /* 0.5f */

	static const uint32_t roundtrips[] = {
		1u, 10u, 125u, 500u, 999u, 1000u, 5250u, 10000u, 15000u,
		20000u, 25000u, 26000u, 52000u, 104000u, 416000u, 1000000u
	};
	for (size_t i = 0; i < sizeof(roundtrips) / sizeof(roundtrips[0]); i++) {
		uint32_t bits = rw_milli_to_f32_bits(roundtrips[i]);
		int64_t back = 0;
		CHECK(rw_f32_bits_to_milli(bits, &back));
		int64_t diff = back - (int64_t)roundtrips[i];
		if (diff < 0) diff = -diff;
		CHECK(diff <= 1);
	}
	printf("PASS test_ieee754\n");
}

static void
emit_encoded_vectors_for_python(void)
{
	uint8_t pb[256];
	uint8_t qmi[320];
	struct rw_ssc_suid uid = { 0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL };
	int n;

	n = rw_ssc_pb_encode_suid_req("accel", false, true, pb, sizeof(pb));
	CHECK(n > 0);
	hex_print("PB_SUID_ACCEL", pb, (size_t)n);

	int qn = rw_ssc_qmi_encode_req(0x1234u, pb, (uint16_t)n, RW_SSC_QMI_REPORT_TYPE_LARGE, qmi, sizeof(qmi));
	CHECK(qn > 0);
	hex_print("QMI_SUID_ACCEL", qmi, (size_t)qn);

	/* Ensure insufficient buffer capacity fails cleanly without OOB */
	for (int c = 0; c < n; c++) {
		CHECK(rw_ssc_pb_encode_suid_req("accel", false, true, pb, (size_t)c) < 0);
	}
	for (int c = 0; c < qn; c++) {
		CHECK(rw_ssc_qmi_encode_req(0x1234u, pb, (uint16_t)n, RW_SSC_QMI_REPORT_TYPE_LARGE, qmi, (size_t)c) < 0);
	}

	n = rw_ssc_pb_encode_suid_req("ambient_light", true, false, pb, sizeof(pb));
	CHECK(n > 0);
	hex_print("PB_SUID_ALS", pb, (size_t)n);

	n = rw_ssc_pb_encode_attr_req(uid, pb, sizeof(pb));
	CHECK(n > 0);
	hex_print("PB_ATTR_REQ", pb, (size_t)n);

	n = rw_ssc_pb_encode_enable_continuous(uid, 20000u, pb, sizeof(pb));
	CHECK(n > 0);
	hex_print("PB_ENABLE_CONT_20HZ", pb, (size_t)n);

	n = rw_ssc_pb_encode_enable_onchange(uid, pb, sizeof(pb));
	CHECK(n > 0);
	hex_print("PB_ENABLE_ONCHANGE", pb, (size_t)n);

	n = rw_ssc_pb_encode_disable(uid, pb, sizeof(pb));
	CHECK(n > 0);
	hex_print("PB_DISABLE", pb, (size_t)n);

	/* Invalid inputs */
	CHECK(rw_ssc_pb_encode_suid_req("", false, true, pb, sizeof(pb)) < 0);
	CHECK(rw_ssc_pb_encode_suid_req(NULL, false, true, pb, sizeof(pb)) < 0);
	CHECK(rw_ssc_pb_encode_enable_continuous(uid, 0u, pb, sizeof(pb)) < 0);
	CHECK(rw_ssc_qmi_encode_req(1u, NULL, 10u, 1u, qmi, sizeof(qmi)) < 0);
	CHECK(rw_ssc_qmi_encode_req(1u, pb, 0u, 1u, qmi, sizeof(qmi)) < 0);

	printf("PASS emit_encoded_vectors\n");
}

struct ev_capture {
	uint32_t count;
	struct rw_ssc_suid suid;
	uint32_t msg_ids[70];
	uint64_t timestamps[70];
	size_t   lens[70];
	uint8_t  first_payload[1024];
	size_t   first_len;
};

static void
capture_cb(void *ctx, struct rw_ssc_suid suid, uint32_t msg_id, uint64_t ts,
    const uint8_t *payload, size_t payload_len)
{
	struct ev_capture *cap = (struct ev_capture *)ctx;
	cap->suid = suid;
	if (cap->count < 70u) {
		cap->msg_ids[cap->count] = msg_id;
		cap->timestamps[cap->count] = ts;
		cap->lens[cap->count] = payload_len;
	}
	if (cap->count == 0u && payload != NULL && payload_len <= sizeof(cap->first_payload)) {
		memcpy(cap->first_payload, payload, payload_len);
		cap->first_len = payload_len;
	}
	cap->count++;
}

static void
test_mount_and_rate(void)
{
	int32_t ident[9];
	int32_t ox = 0, oy = 0, oz = 0;

	rw_ssc_mount_matrix_identity(ident);
	rw_ssc_apply_mount_matrix_mg(ident, 0, 9807, 0, &ox, &oy, &oz);
	CHECK(ox == 0 && oy >= 999 && oy <= 1001 && oz == 0);

	/* NULL matrix defaults to identity */
	rw_ssc_apply_mount_matrix_mg(NULL, -9807, 0, 4903, &ox, &oy, &oz);
	CHECK(ox <= -999 && ox >= -1001 && oy == 0 && oz >= 499 && oz <= 501);

	/* 90 deg Z rotation: x' = -y, y' = x, z' = z */
	int32_t rot90[9] = { 0, -65536, 0,  65536, 0, 0,  0, 0, 65536 };
	rw_ssc_apply_mount_matrix_mg(rot90, 9807, 0, 0, &ox, &oy, &oz);
	CHECK(ox == 0 && oy >= 999 && oy <= 1001 && oz == 0);

	/* Rate selection */
	struct rw_ssc_attr_info attr;
	memset(&attr, 0, sizeof(attr));
	CHECK(rw_ssc_pick_accel_rate_milli_hz(&attr, 20u) == 20000u);
	CHECK(rw_ssc_pick_accel_rate_milli_hz(&attr, 5u) == 10000u);  /* clamped min */
	CHECK(rw_ssc_pick_accel_rate_milli_hz(&attr, 100u) == 25000u); /* clamped max */

	attr.rate_count = 4u;
	attr.rates_milli_hz[0] = 12500u;
	attr.rates_milli_hz[1] = 26000u;
	attr.rates_milli_hz[2] = 52000u;
	attr.rates_milli_hz[3] = 104000u;
	CHECK(rw_ssc_pick_accel_rate_milli_hz(&attr, 20u) == 26000u); /* |26-20|=6 < |12.5-20|=7.5 */
	CHECK(rw_ssc_pick_accel_rate_milli_hz(&attr, 15u) == 12500u); /* |12.5-15|=2.5 < |26-15|=11 */
	printf("PASS test_mount_and_rate\n");
}

static void
test_orient_fsm(void)
{
	struct rw_orient_fsm fsm;
	uint32_t o = 0;

	rw_orient_fsm_init(&fsm);
	CHECK(fsm.current == RW_ORIENT_UNKNOWN);
	CHECK(strcmp(rw_orient_name(RW_ORIENT_PORTRAIT), "portrait") == 0);
	CHECK(strcmp(rw_orient_name(RW_ORIENT_PORTRAIT_UPSIDE_DOWN), "upside_down") == 0);
	CHECK(strcmp(rw_orient_name(RW_ORIENT_LANDSCAPE_LEFT), "land_left") == 0);
	CHECK(strcmp(rw_orient_name(RW_ORIENT_LANDSCAPE_RIGHT), "land_right") == 0);
	CHECK(strcmp(rw_orient_name(99u), "unknown") == 0);

	/* 1. Portrait debounce: < 300 ms or < 4 samples must NOT trigger */
	CHECK(!rw_orient_fsm_update(&fsm, 0, 990, 100, 1000, &o)); /* s1 t=0 */
	CHECK(!rw_orient_fsm_update(&fsm, 0, 990, 100, 1100, &o)); /* s2 t=100 */
	CHECK(!rw_orient_fsm_update(&fsm, 0, 990, 100, 1200, &o)); /* s3 t=200 */
	CHECK(!rw_orient_fsm_update(&fsm, 0, 990, 100, 1299, &o)); /* s4 t=299 -> <300ms */
	CHECK(fsm.current == RW_ORIENT_UNKNOWN);
	CHECK(rw_orient_fsm_update(&fsm, 0, 990, 100, 1300, &o));  /* s5 t=300 -> SWITCH */
	CHECK(o == RW_ORIENT_PORTRAIT && fsm.current == RW_ORIENT_PORTRAIT && fsm.transitions == 1u);

	/* 2. Diagonal 45 deg deadband: must hold Portrait and NOT chatter */
	for (uint64_t t = 1400; t <= 2400; t += 100) {
		CHECK(!rw_orient_fsm_update(&fsm, 707, 707, 0, t, &o));
		CHECK(!rw_orient_fsm_update(&fsm, 680, 500, 0, t + 50, &o));
	}
	CHECK(fsm.current == RW_ORIENT_PORTRAIT);

	/* 3. Flat on table (|az| > 820 mg): rejected */
	for (uint64_t t = 2500; t <= 3500; t += 100) {
		CHECK(!rw_orient_fsm_update(&fsm, 500, 100, 860, t, &o));
	}
	CHECK(fsm.current == RW_ORIENT_PORTRAIT && fsm.rejected_flat >= 10u);

	/* 4. Free-fall & vigorous shake: rejected and clears pending switch */
	CHECK(!rw_orient_fsm_update(&fsm, 990, 0, 100, 4000, &o)); /* start LandLeft */
	CHECK(!rw_orient_fsm_update(&fsm, 990, 0, 100, 4150, &o));
	CHECK(!rw_orient_fsm_update(&fsm, 100, 100, 100, 4200, &o)); /* free-fall resets pending */
	CHECK(!rw_orient_fsm_update(&fsm, 1500, 1500, 0, 4250, &o)); /* shake */
	CHECK(fsm.rejected_mag == 2u);
	CHECK(!rw_orient_fsm_update(&fsm, 990, 0, 100, 4350, &o)); /* must restart from s1! */
	CHECK(fsm.current == RW_ORIENT_PORTRAIT);

	/* 5. Clean transitions to LandLeft -> UpsideDown -> LandRight */
	CHECK(!rw_orient_fsm_update(&fsm, 990, 0, 100, 4450, &o)); /* s2 */
	CHECK(!rw_orient_fsm_update(&fsm, 990, 0, 100, 4550, &o)); /* s3 */
	CHECK(rw_orient_fsm_update(&fsm, 990, 0, 100, 4650, &o));  /* s4 dt=300 */
	CHECK(o == RW_ORIENT_LANDSCAPE_LEFT);

	CHECK(!rw_orient_fsm_update(&fsm, 0, -980, 150, 5000, &o));
	CHECK(!rw_orient_fsm_update(&fsm, 0, -980, 150, 5100, &o));
	CHECK(!rw_orient_fsm_update(&fsm, 0, -980, 150, 5200, &o));
	CHECK(rw_orient_fsm_update(&fsm, 0, -980, 150, 5300, &o));
	CHECK(o == RW_ORIENT_PORTRAIT_UPSIDE_DOWN);

	CHECK(!rw_orient_fsm_update(&fsm, -980, 0, 100, 6000, &o));
	CHECK(!rw_orient_fsm_update(&fsm, -980, 0, 100, 6100, &o));
	CHECK(!rw_orient_fsm_update(&fsm, -980, 0, 100, 6200, &o));
	CHECK(rw_orient_fsm_update(&fsm, -980, 0, 100, 6300, &o));
	CHECK(o == RW_ORIENT_LANDSCAPE_RIGHT && fsm.transitions == 4u);

	/* 6. Require >= 4 samples even when dt >= 300 ms */
	CHECK(!rw_orient_fsm_update(&fsm, 0, 990, 0, 7000, &o));
	CHECK(!rw_orient_fsm_update(&fsm, 0, 990, 0, 7500, &o));
	CHECK(!rw_orient_fsm_update(&fsm, 0, 990, 0, 8000, &o)); /* only 3 samples! */
	CHECK(fsm.current == RW_ORIENT_LANDSCAPE_RIGHT);
	CHECK(rw_orient_fsm_update(&fsm, 0, 990, 0, 8100, &o));  /* 4th sample */
	CHECK(o == RW_ORIENT_PORTRAIT);

	CHECK(!rw_orient_fsm_update(NULL, 0, 990, 0, 9000, &o));
	printf("PASS test_orient_fsm\n");
}

static void
test_als_filter(void)
{
	struct rw_als_filter f;
	uint32_t mn = 0, prev_mn = 0;

	/* Curve monotonicity & bounds */
	for (uint32_t lx = 0; lx <= 12000000u; lx += 50000u) {
		uint32_t v = rw_sensors_lux_to_millinits(lx);
		CHECK(v >= 25000u && v <= 400000u);
		CHECK(v >= prev_mn);
		prev_mn = v;
	}
	CHECK(rw_sensors_lux_to_millinits(0u) == 25000u);
	CHECK(rw_sensors_lux_to_millinits(10000000u) == 400000u);

	rw_als_filter_init(&f);
	/* First sample applies immediately */
	CHECK(rw_als_filter_update(&f, 50000u, 1000ULL, &mn));
	CHECK(mn == 110000u && f.apply_count == 1u);

	/* Within 500 ms rate limit: suppressed even for big jump */
	CHECK(!rw_als_filter_update(&f, 500000u, 1200ULL, &mn));

	/* Small jitter (<10 lux or <15%) after 500 ms: suppressed */
	rw_als_filter_init(&f);
	CHECK(rw_als_filter_update(&f, 100000u, 1000ULL, &mn));
	CHECK(!rw_als_filter_update(&f, 105000u, 2000ULL, &mn));
	CHECK(!rw_als_filter_update(&f, 108000u, 3000ULL, &mn));

	/* Sustained step from 50 lux -> 500 lux triggers smooth update >= 500 ms */
	rw_als_filter_init(&f);
	CHECK(rw_als_filter_update(&f, 50000u, 1000ULL, &mn));
	bool fired = false;
	for (uint64_t t = 1600; t <= 4000; t += 600) {
		if (rw_als_filter_update(&f, 500000u, t, &mn)) {
			CHECK(mn > 110000u && mn <= 230000u);
			fired = true;
		}
	}
	CHECK(fired);
	CHECK(!rw_als_filter_update(NULL, 50000u, 5000ULL, &mn));
	printf("PASS test_als_filter\n");
}

static void
test_wire_cases_from_args(int argc, char **argv)
{
	uint8_t buf[8192];

	for (int i = 1; i + 1 < argc; i += 2) {
		const char *name = argv[i];
		size_t len = hex_parse(argv[i + 1], buf, sizeof(buf));

		if (strcmp(name, "qmi_resp_ok") == 0) {
			struct rw_ssc_qmi_resp r;
			CHECK(rw_ssc_qmi_decode_resp(buf, len, &r));
			CHECK(r.txn_id == 0x1234u && r.msg_id == 0x0020u);
			CHECK(r.result == 0u && r.error == 0u);
			CHECK(r.has_client_id && r.client_id == 0x0102030405060708ULL);
			CHECK(r.has_sns_result && r.sns_result == 0u);
			/* Truncations must all fail cleanly (except trailing optional TLVs if intact) */
			for (size_t cut = 0; cut < 14; cut++) {
				CHECK(!rw_ssc_qmi_decode_resp(buf, cut, &r));
			}
		} else if (strcmp(name, "qmi_resp_err") == 0) {
			struct rw_ssc_qmi_resp r;
			CHECK(rw_ssc_qmi_decode_resp(buf, len, &r));
			CHECK(r.result == 1u && r.error == 0x0047u);
			CHECK(r.has_sns_result && r.sns_result == 5u);
		} else if (strcmp(name, "qmi_ind_small") == 0 || strcmp(name, "qmi_ind_large") == 0) {
			struct rw_ssc_qmi_ind ind;
			CHECK(rw_ssc_qmi_decode_ind(buf, len, &ind));
			CHECK(ind.has_client_id && ind.client_id == 0xAABBCCDDEEFF0011ULL);
			CHECK(ind.pb_data != NULL && ind.pb_len > 0u);
			if (strcmp(name, "qmi_ind_large") == 0) {
				CHECK(ind.msg_id == 0x0022u && ind.pb_len == 4096u);
			} else {
				CHECK(ind.msg_id == 0x0021u);
			}
			for (size_t cut = 0; cut < len; cut++) {
				struct rw_ssc_qmi_ind tmp;
				(void)rw_ssc_qmi_decode_ind(buf, cut, &tmp);
			}
		} else if (strcmp(name, "pb_suid_ind") == 0) {
			struct ev_capture cap;
			memset(&cap, 0, sizeof(cap));
			int rc = rw_ssc_pb_decode_event_msg(buf, len, capture_cb, &cap);
			CHECK(rc == 1 && cap.count == 1u);
			CHECK(cap.suid.low == RW_SSC_SUID_LOOKUP_LOW && cap.suid.high == RW_SSC_SUID_LOOKUP_HIGH);
			CHECK(cap.msg_ids[0] == RW_SSC_MSG_SUID_EVENT);
			struct rw_ssc_suid_event sev;
			CHECK(rw_ssc_pb_decode_suid_event(cap.first_payload, cap.first_len, &sev));
			CHECK(strcmp(sev.data_type, "accel") == 0);
			CHECK(sev.suid_count == 2u);
			CHECK(sev.suids[0].low == 0x1020304050607080ULL && sev.suids[0].high == 0x8070605040302010ULL);
			CHECK(sev.suids[1].low == 0x1111111111111111ULL && sev.suids[1].high == 0x2222222222222222ULL);
		} else if (strcmp(name, "pb_attr_rot") == 0) {
			struct rw_ssc_attr_info a;
			CHECK(rw_ssc_pb_decode_attr_event(buf, len, &a));
			CHECK(strcmp(a.name, "lsm6dsv_accel__") == 0);
			CHECK(strcmp(a.vendor, "ST_Micro") == 0);
			CHECK(a.has_available && a.available);
			CHECK(a.has_stream_type && a.stream_type == RW_SSC_STREAM_CONTINUOUS);
			CHECK(a.rate_count == 3u);
			CHECK(a.rates_milli_hz[0] == 12500u && a.rates_milli_hz[1] == 26000u && a.rates_milli_hz[2] == 52000u);
			CHECK(a.has_mount_matrix);
			CHECK(a.mount_q16[1] == -65536 && a.mount_q16[3] == 65536 && a.mount_q16[8] == 65536);
		} else if (strcmp(name, "pb_attr_zero_mat") == 0) {
			struct rw_ssc_attr_info a;
			CHECK(rw_ssc_pb_decode_attr_event(buf, len, &a));
			CHECK(!a.has_mount_matrix); /* all-zero fell back to identity */
			CHECK(a.mount_q16[0] == 65536 && a.mount_q16[4] == 65536 && a.mount_q16[8] == 65536);
			CHECK(a.mount_q16[1] == 0 && a.mount_q16[3] == 0);
			CHECK(a.has_stream_type && a.stream_type == RW_SSC_STREAM_ON_CHANGE);
		} else if (strcmp(name, "pb_std_sm8750_real") == 0) {
			/* Real SM8750 capture: 0a04000000001003 */
			struct rw_ssc_std_event ev;
			CHECK(rw_ssc_pb_decode_std_sensor_event(buf, len, &ev));
			CHECK(ev.count == 1u && ev.val_valid[0] && ev.val_milli[0] == 0);
			CHECK(ev.has_accuracy && ev.accuracy == 3);
		} else if (strcmp(name, "pb_std_packed_accel") == 0) {
			struct rw_ssc_std_event ev;
			CHECK(rw_ssc_pb_decode_std_sensor_event(buf, len, &ev));
			CHECK(ev.count == 3u && ev.has_accuracy && ev.accuracy == 3);
			CHECK(ev.val_milli[0] == 0 && ev.val_milli[1] >= 9806 && ev.val_milli[1] <= 9807 && ev.val_milli[2] == 0);
		} else if (strcmp(name, "pb_std_unpacked_accel") == 0) {
			struct rw_ssc_std_event ev;
			CHECK(rw_ssc_pb_decode_std_sensor_event(buf, len, &ev));
			CHECK(ev.count == 3u && ev.has_accuracy && ev.accuracy == 2);
			CHECK(ev.val_milli[0] <= -9806 && ev.val_milli[0] >= -9807 && ev.val_milli[1] == 0 && ev.val_milli[2] == 0);
		} else if (strcmp(name, "pb_std_als") == 0) {
			struct rw_ssc_std_event ev;
			CHECK(rw_ssc_pb_decode_std_sensor_event(buf, len, &ev));
			CHECK(ev.count == 6u && ev.val_valid[0] && ev.val_milli[0] == 350500);
		} else if (strcmp(name, "pb_prox") == 0) {
			struct rw_ssc_prox_event p;
			CHECK(rw_ssc_pb_decode_prox_event(buf, len, &p));
			CHECK(p.has_near && p.near == 1 && p.distance == 5 && p.accuracy == 3);
		} else if (strcmp(name, "pb_batch_70") == 0) {
			struct ev_capture cap;
			memset(&cap, 0, sizeof(cap));
			int rc = rw_ssc_pb_decode_event_msg(buf, len, capture_cb, &cap);
			CHECK(rc == (int)RW_SSC_MAX_IND_EVENTS && cap.count == RW_SSC_MAX_IND_EVENTS);
		} else if (strncmp(name, "bad_", 4) == 0) {
			/* Every bad_* vector MUST be rejected cleanly with zero ASan/UBSan violations */
			if (strcmp(name, "bad_qmi_resp_trunc") == 0 || strcmp(name, "bad_qmi_resp_tlv_oob") == 0) {
				struct rw_ssc_qmi_resp r;
				CHECK(!rw_ssc_qmi_decode_resp(buf, len, &r));
			} else if (strcmp(name, "bad_qmi_ind_arr_oob") == 0 || strcmp(name, "bad_qmi_ind_tiny_tlv") == 0) {
				struct rw_ssc_qmi_ind ind;
				CHECK(!rw_ssc_qmi_decode_ind(buf, len, &ind));
			} else if (strcmp(name, "bad_pb_packed_misaligned") == 0 ||
			           strcmp(name, "bad_pb_varint_unterm") == 0 ||
			           strcmp(name, "bad_pb_bad_wt") == 0) {
				struct rw_ssc_std_event ev;
				CHECK(!rw_ssc_pb_decode_std_sensor_event(buf, len, &ev));
			}
		} else {
			fail_msg(name, __LINE__);
		}
	}
	printf("PASS test_wire_cases\n");
}

static void
test_fuzz_boundaries(void)
{
	/* Deterministic xorshift64 fuzzing of all 7 decoders across 1,200 malformed buffers */
	uint64_t rng = 0x5EED1234CAFEBABEULL;
	uint8_t buf[512];

	/* NULL / zero-len sanity */
	struct rw_ssc_qmi_resp r;
	struct rw_ssc_qmi_ind ind;
	struct rw_ssc_suid_event sev;
	struct rw_ssc_attr_info attr;
	struct rw_ssc_std_event stdev;
	struct rw_ssc_prox_event pev;
	CHECK(!rw_ssc_qmi_decode_resp(NULL, 0, &r));
	CHECK(!rw_ssc_qmi_decode_ind(NULL, 0, &ind));
	CHECK(rw_ssc_pb_decode_event_msg(NULL, 0, capture_cb, NULL) < 0);
	CHECK(!rw_ssc_pb_decode_suid_event(NULL, 0, &sev));
	CHECK(!rw_ssc_pb_decode_attr_event(NULL, 0, &attr));
	CHECK(!rw_ssc_pb_decode_std_sensor_event(NULL, 0, &stdev));
	CHECK(!rw_ssc_pb_decode_prox_event(NULL, 0, &pev));

	for (unsigned iter = 0; iter < 1200u; iter++) {
		rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
		size_t len = (size_t)(rng % sizeof(buf));
		for (size_t j = 0; j < len; j++) {
			rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
			buf[j] = (uint8_t)rng;
		}
		/* Bias some cases with valid QMI headers to reach deep TLV/PB paths */
		if ((iter & 3u) == 0u && len >= 7u) {
			buf[0] = (iter & 4u) ? RW_SSC_QMI_TYPE_IND : RW_SSC_QMI_TYPE_RESP;
			uint16_t mid = (iter & 4u) ? RW_SSC_QMI_MSG_REPORT_LARGE : RW_SSC_QMI_MSG_CONTROL;
			uint16_t blen = (uint16_t)(len - 7u);
			buf[3] = (uint8_t)mid; buf[4] = (uint8_t)(mid >> 8);
			buf[5] = (uint8_t)blen; buf[6] = (uint8_t)(blen >> 8);
		}
		struct ev_capture cap;
		memset(&cap, 0, sizeof(cap));
		(void)rw_ssc_qmi_decode_resp(buf, len, &r);
		(void)rw_ssc_qmi_decode_ind(buf, len, &ind);
		(void)rw_ssc_pb_decode_event_msg(buf, len, capture_cb, &cap);
		(void)rw_ssc_pb_decode_suid_event(buf, len, &sev);
		(void)rw_ssc_pb_decode_attr_event(buf, len, &attr);
		(void)rw_ssc_pb_decode_std_sensor_event(buf, len, &stdev);
		(void)rw_ssc_pb_decode_prox_event(buf, len, &pev);
	}
	printf("PASS test_fuzz_boundaries (1200 cases, ASan+UBSan clean)\n");
}

int
main(int argc, char **argv)
{
	test_ieee754();
	emit_encoded_vectors_for_python();
	test_mount_and_rate();
	test_orient_fsm();
	test_als_filter();
	test_wire_cases_from_args(argc, argv);
	test_fuzz_boundaries();
	printf("ALL C HOST TESTS PASSED\n");
	return 0;
}
"""


def build_wire_test_args() -> list[str]:
    args: list[str] = []

    def add(name: str, data: bytes) -> None:
        args.extend([name, data.hex()])

    # 1. QMI 0x0020 RESP OK + unknown TLV 0x77 skipped
    resp_ok = qmi_pack_msg(
        0x02, 0x1234, 0x0020,
        qmi_pack_tlv(0x02, struct.pack("<HH", 0, 0))
        + qmi_pack_tlv(0x77, b"\xde\xad\xbe\xef")
        + qmi_pack_tlv(0x10, struct.pack("<Q", 0x0102030405060708))
        + qmi_pack_tlv(0x11, struct.pack("<I", 0)),
    )
    add("qmi_resp_ok", resp_ok)

    # 2. QMI 0x0020 RESP ERROR
    resp_err = qmi_pack_msg(
        0x02, 0x0009, 0x0020,
        qmi_pack_tlv(0x02, struct.pack("<HH", 1, 0x0047))
        + qmi_pack_tlv(0x11, struct.pack("<I", 5)),
    )
    add("qmi_resp_err", resp_err)

    # 3. QMI 0x0021 SMALL IND & 0x0022 LARGE IND (4096-byte payload)
    small_pb = b"\x0a\x02\x00\x00"
    ind_small = qmi_pack_msg(
        0x04, 0x0001, 0x0021,
        qmi_pack_tlv(0x01, struct.pack("<Q", 0xAABBCCDDEEFF0011))
        + qmi_pack_tlv(0x02, struct.pack("<H", len(small_pb)) + small_pb),
    )
    add("qmi_ind_small", ind_small)

    big_pb = bytes(range(256)) * 16  # 4096 bytes
    ind_large = qmi_pack_msg(
        0x04, 0x0002, 0x0022,
        qmi_pack_tlv(0x01, struct.pack("<Q", 0xAABBCCDDEEFF0011))
        + qmi_pack_tlv(0x02, struct.pack("<H", len(big_pb)) + big_pb),
    )
    add("qmi_ind_large", ind_large)

    # 4. SUID_EVENT (768) inside SscClientResponse (include trailing NUL as real QCOM ADSP sends)
    suid_payload = (
        pb_bytes(1, b"accel\x00")
        + pb_bytes(2, build_ssc_suid(0x1020304050607080, 0x8070605040302010))
        + pb_bytes(2, build_ssc_suid(0x1111111111111111, 0x2222222222222222))
    )
    suid_ind = build_ssc_event_msg(
        0xABABABABABABABAB, 0xABABABABABABABAB, [(768, 123456789, suid_payload)]
    )
    add("pb_suid_ind", suid_ind)

    # 5. ATTR_EVENT (128) with 90-deg mount matrix + control char sanitization
    attr_rot = (
        pb_bytes(1, build_attr_item(0, [build_attr_val(s="lsm6dsv_accel\n\x01")]))
        + pb_bytes(1, build_attr_item(1, [build_attr_val(s="ST_Micro")]))
        + pb_bytes(1, build_attr_item(3, [build_attr_val(b=True)]))
        + pb_bytes(1, build_attr_item(6, [build_attr_val(f=12.5), build_attr_val(f=26.0), build_attr_val(f=52.0)]))
        + pb_bytes(1, build_attr_item(16, [build_attr_val(i=0)]))
        + pb_bytes(1, build_attr_item(20, [
            build_attr_val(f=0.0), build_attr_val(f=-1.0), build_attr_val(f=0.0),
            build_attr_val(f=1.0), build_attr_val(f=0.0), build_attr_val(f=0.0),
            build_attr_val(f=0.0), build_attr_val(f=0.0), build_attr_val(f=1.0),
        ]))
    )
    add("pb_attr_rot", attr_rot)

    # 6. ATTR_EVENT (128) with all-zero mount matrix (must fallback to identity) & ON_CHANGE
    attr_zero = (
        pb_bytes(1, build_attr_item(16, [build_attr_val(i=1)]))
        + pb_bytes(1, build_attr_item(20, [build_attr_val(f=0.0)] * 9))
    )
    add("pb_attr_zero_mat", attr_zero)

    # 7. Real SM8750 captured vector from Project-SunUEFI ssc-vector.md
    add("pb_std_sm8750_real", bytes.fromhex("0a04000000001003"))

    # 8. Packed 3-axis accel + accuracy 3
    packed_accel = pb_bytes(1, struct.pack("<fff", 0.0, 9.80665, 0.0)) + pb_int(2, 3)
    add("pb_std_packed_accel", packed_accel)

    # 9. Unpacked (legacy proto2) 3-axis accel + accuracy 2
    unpacked_accel = pb_float(1, -9.80665) + pb_float(1, 0.0) + pb_float(1, 0.0) + pb_int(2, 2)
    add("pb_std_unpacked_accel", unpacked_accel)

    # 10. Packed 6-float ALS (350.5 lux)
    packed_als = pb_bytes(1, struct.pack("<ffffff", 350.5, 1.0, 2.0, 3.0, 4.0, 5.0)) + pb_int(2, 3)
    add("pb_std_als", packed_als)

    # 11. PROX_EVENT (769)
    add("pb_prox", pb_int(1, 1) + pb_int(2, 5) + pb_int(3, 3))

    # 12. Batch of 70 events (must stop cleanly at RW_SSC_MAX_IND_EVENTS = 64)
    ev70 = [(1025, 1000 + k, packed_accel) for k in range(70)]
    add("pb_batch_70", build_ssc_event_msg(1, 2, ev70))

    # 13. Adversarial / malformed vectors
    add("bad_qmi_resp_trunc", resp_ok[:-2])
    # TLV claims length 50 inside 8-byte body
    add("bad_qmi_resp_tlv_oob", struct.pack("<BHHHBH", 0x02, 1, 0x0020, 8, 0x02, 50) + b"\x00" * 5)
    # IND TLV 0x02 claims arr_len=100 inside tlv_len=6
    add("bad_qmi_ind_arr_oob", qmi_pack_msg(0x04, 1, 0x0021, qmi_pack_tlv(0x02, struct.pack("<H", 100) + b"abcd")))
    # IND TLV 0x02 has tlv_len=1 (< 2 byte length prefix)
    add("bad_qmi_ind_tiny_tlv", qmi_pack_msg(0x04, 1, 0x0021, qmi_pack_tlv(0x02, b"\x01")))
    # Packed float length = 5 (not multiple of 4)
    add("bad_pb_packed_misaligned", pb_bytes(1, b"\x00\x00\x00\x00\x00"))
    # Unterminated 12-byte varint
    add("bad_pb_varint_unterm", b"\x08" + b"\x80" * 12)
    # Invalid wire type 3 (start group)
    add("bad_pb_bad_wt", bytes([(1 << 3) | 3, 0x00]))

    return args


def verify_c_encoded_vectors(hex_map: dict[str, bytes]) -> None:
    """Independently parse C encoder outputs in Python and verify exact wire compliance."""
    # 1. Verify PB_SUID_ACCEL
    f_top = pb_parse_fields(hex_map["PB_SUID_ACCEL"])
    assert [f[0] for f in f_top] == [1, 2, 3, 4], f"unexpected top fields: {f_top}"
    assert f_top[0][1] == 2  # uid submsg
    uid_f = pb_parse_fields(f_top[0][2])  # type: ignore[arg-type]
    assert uid_f == [(1, 1, 0xABABABABABABABAB), (2, 1, 0xABABABABABABABAB)], f"bad SUID wire: {uid_f}"
    assert f_top[1] == (2, 5, 512), f"msg_id must be fixed32(512), got {f_top[1]}"
    cfg_f = pb_parse_fields(f_top[2][2])  # type: ignore[arg-type]
    assert cfg_f == [(1, 0, 1), (2, 0, 0)], f"bad client config: {cfg_f}"
    req_f = pb_parse_fields(f_top[3][2])  # type: ignore[arg-type]
    assert len(req_f) == 1 and req_f[0][0] == 2 and req_f[0][1] == 2
    suid_req = pb_parse_fields(req_f[0][2])  # type: ignore[arg-type]
    assert suid_req == [(1, 2, b"accel"), (2, 0, 0), (3, 0, 1)], f"bad suid_req: {suid_req}"

    # 2. Verify QMI_SUID_ACCEL envelope wraps PB_SUID_ACCEL with guint16 prefix + report_type=1
    q = hex_map["QMI_SUID_ACCEL"]
    mtype, txn, mid, blen = struct.unpack_from("<BHHH", q, 0)
    assert (mtype, txn, mid, blen) == (0x00, 0x1234, 0x0020, len(q) - 7)
    off = 7
    t1, l1 = struct.unpack_from("<BH", q, off)
    assert t1 == 0x01
    pb_len = struct.unpack_from("<H", q, off + 3)[0]
    assert l1 == 2 + pb_len
    assert q[off + 5 : off + 5 + pb_len] == hex_map["PB_SUID_ACCEL"]
    off += 3 + l1
    t2, l2 = struct.unpack_from("<BH", q, off)
    assert (t2, l2, q[off + 3]) == (0x10, 1, 0x01)
    assert off + 4 == len(q)

    # 3. Verify PB_SUID_ALS flags (register_updates=1, default_only=0)
    als_top = pb_parse_fields(hex_map["PB_SUID_ALS"])
    als_req = pb_parse_fields(pb_parse_fields(als_top[3][2])[0][2])  # type: ignore[arg-type]
    assert als_req == [(1, 2, b"ambient_light"), (2, 0, 1), (3, 0, 0)]

    # 4. Verify PB_ATTR_REQ (msg_id=1, fixed64 uid, inner field 2 = 0)
    attr_top = pb_parse_fields(hex_map["PB_ATTR_REQ"])
    assert pb_parse_fields(attr_top[0][2]) == [  # type: ignore[arg-type]
        (1, 1, 0x1122334455667788),
        (2, 1, 0x99AABBCCDDEEFF00),
    ]
    assert attr_top[1] == (2, 5, 1)
    assert pb_parse_fields(pb_parse_fields(attr_top[3][2])[0][2]) == [(2, 0, 0)]  # type: ignore[arg-type]

    # 5. Verify PB_ENABLE_CONT_20HZ (msg_id=513, float sample_rate == 20.0f == 0x41a00000)
    cont_top = pb_parse_fields(hex_map["PB_ENABLE_CONT_20HZ"])
    assert cont_top[1] == (2, 5, 513)
    cont_inner = pb_parse_fields(pb_parse_fields(cont_top[3][2])[0][2])  # type: ignore[arg-type]
    assert cont_inner == [(1, 5, struct.unpack("<I", struct.pack("<f", 20.0))[0])]

    # 6. Verify PB_ENABLE_ONCHANGE (msg_id=514) & PB_DISABLE (msg_id=10) emit empty field 4 (22 00)
    for key, expected_mid in [("PB_ENABLE_ONCHANGE", 514), ("PB_DISABLE", 10)]:
        top = pb_parse_fields(hex_map[key])
        assert top[1] == (2, 5, expected_mid), f"{key} msg_id mismatch: {top}"
        assert top[3] == (4, 2, b""), f"{key} must emit empty SscRequest field 4: {top}"

    print("PASS verify_c_encoded_vectors (independent Python Protobuf2 + QMI cross-check)")


def win_to_wsl(p: Path) -> str:
    s = str(p.resolve())
    if len(s) >= 2 and s[1] == ":":
        return f"/mnt/{s[0].lower()}/{s[2:].lstrip('\\/').replace('\\', '/')}"
    return s.replace("\\", "/")


def run_compiled_suite(wire_args: list[str]) -> str:
    use_wsl = platform.system() == "Windows" and shutil.which("clang") is None and shutil.which("gcc") is None

    if use_wsl:
        wsl_src = win_to_wsl(SENSORS_C)
        wsl_inc = win_to_wsl(SENSORS_DIR)
        tmp_sh = (
            "set -euo pipefail; "
            "TD=$(mktemp -d /tmp/nx789j_sensors_test.XXXXXX); "
            "trap 'rm -rf \"$TD\"' EXIT; "
            "cat > \"$TD/harness.c\"; "
            "CC=$(command -v clang || command -v gcc); "
            "\"$CC\" -std=c11 -O1 -g -Wall -Wextra -Werror "
            "-fsanitize=address,undefined -fno-omit-frame-pointer "
            f"-I'{wsl_inc}' '{wsl_src}' \"$TD/harness.c\" -o \"$TD/test_sensors\" -lm; "
            "\"$TD/test_sensors\" " + " ".join(wire_args)
        )
        proc = subprocess.run(
            ["wsl", "-e", "bash", "-c", tmp_sh],
            input=C_HARNESS,
            text=True,
            capture_output=True,
            check=False,
        )
    else:
        cc = shutil.which("clang") or shutil.which("gcc")
        if not cc:
            raise RuntimeError("No C compiler (clang/gcc) or WSL available to run host unit tests")
        with tempfile.TemporaryDirectory(prefix="nx789j_sensors_test_") as td:
            harness_c = Path(td) / "harness.c"
            out_bin = Path(td) / "test_sensors"
            harness_c.write_text(C_HARNESS, encoding="utf-8", newline="\n")
            compile_cmd = [
                cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                f"-I{SENSORS_DIR}", str(SENSORS_C), str(harness_c),
                "-o", str(out_bin), "-lm",
            ]
            cproc = subprocess.run(compile_cmd, text=True, capture_output=True, check=False)
            if cproc.returncode != 0:
                sys.stderr.write(cproc.stdout + cproc.stderr)
                raise SystemExit(cproc.returncode)
            proc = subprocess.run([str(out_bin), *wire_args], text=True, capture_output=True, check=False)

    if proc.returncode != 0:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        raise SystemExit(proc.returncode)
    return proc.stdout


def main() -> int:
    assert SENSORS_C.is_file(), f"missing {SENSORS_C}"
    assert SENSORS_H.is_file(), f"missing {SENSORS_H}"
    wire_args = build_wire_test_args()
    out = run_compiled_suite(wire_args)
    hex_map: dict[str, bytes] = {}
    for line in out.splitlines():
        if line.startswith("HEX "):
            _, label, hx = line.split(" ", 2)
            hex_map[label] = bytes.fromhex(hx)
        else:
            print(line)
    verify_c_encoded_vectors(hex_map)
    print("OK: redwood_sensors host unit test suite passed 100%")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
