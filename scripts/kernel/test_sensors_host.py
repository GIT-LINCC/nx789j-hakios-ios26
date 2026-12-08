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

	n = rw_ssc_pb_encode_enable_continuous_ex(uid, 20000u,
	    RW_SENSOR_ACCEL_IDLE_BATCH_US, RW_SENSOR_ACCEL_IDLE_BATCH_US * 2u,
	    true, RW_SSC_RESAMPLER_RATE_FIXED, true, pb, sizeof(pb));
	CHECK(n > 0);
	hex_print("PB_ENABLE_ACCEL_RSMP_BATCH", pb, (size_t)n);

	n = rw_ssc_pb_encode_enable_onchange(uid, pb, sizeof(pb));
	CHECK(n > 0);
	hex_print("PB_ENABLE_ONCHANGE", pb, (size_t)n);

	n = rw_ssc_pb_encode_enable_onchange_ex(uid,
	    RW_SENSOR_ALS_IDLE_BATCH_US, RW_SENSOR_ALS_IDLE_BATCH_US * 2u, pb, sizeof(pb));
	CHECK(n > 0);
	hex_print("PB_ENABLE_ALS_BATCH", pb, (size_t)n);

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
	CHECK(rw_ssc_mount_matrix_is_valid(ident));
	CHECK(rw_ssc_mount_matrix_is_valid(rot90));
	CHECK(!rw_ssc_mount_matrix_is_valid(NULL));
	rw_ssc_apply_mount_matrix_mg(rot90, 9807, 0, 0, &ox, &oy, &oz);
	CHECK(ox == 0 && oy >= 999 && oy <= 1001 && oz == 0);

	/* Regression for trial-113 accel_mg=(102,0,0): non-orthogonal placement [0,0,0.102,0...] MUST be rejected */
	int32_t bad_plc_102[9] = { 0, 0, 6684,  0, 0, 0,  0, 0, 0 };
	int32_t bad_3x4_misaligned[9] = { 65536, 0, 0,  0, 0, 65536,  0, 0, 0 };
	int32_t bad_scaled[9] = { 131072, 0, 0,  0, 131072, 0,  0, 0, 131072 };
	int32_t all_zero[9] = { 0 };
	CHECK(!rw_ssc_mount_matrix_is_valid(bad_plc_102));
	CHECK(!rw_ssc_mount_matrix_is_valid(bad_3x4_misaligned));
	CHECK(!rw_ssc_mount_matrix_is_valid(bad_scaled));
	CHECK(!rw_ssc_mount_matrix_is_valid(all_zero));
	/* Flat on desk (0, 0, +9.80665 m/s^2) must yield (0, 0, +1000) mg, never (102, 0, 0)! */
	rw_ssc_apply_mount_matrix_mg(bad_plc_102, 0, 0, 9807, &ox, &oy, &oz);
	CHECK(ox == 0 && oy == 0 && oz >= 999 && oz <= 1001);

	/* Stage 2 default auto-enable policy (0 B cmdline, boot_mode & user_override gating) */
	CHECK(RW_SENSOR_EN_DEFAULT_STAGE2 == (RW_SENSOR_EN_ACCEL | RW_SENSOR_EN_ALS));
	CHECK((RW_SENSOR_EN_DEFAULT_STAGE2 & (RW_SENSOR_EN_AUTO_BL | RW_SENSOR_EN_MAG | RW_SENSOR_EN_PROX)) == 0u);
	CHECK(RW_SENSOR_EN_MAG == 0x10u && RW_SENSOR_EN_PROX == 0x20u && RW_SENSOR_EN_MASK == 0x3Fu);
	CHECK(REDWOOD_SENSOR_EVT_MAG == 5u && sizeof(struct redwood_sensor_event) == 32u);
	CHECK(sizeof(struct rw_prox_ctl) == 16u);
	CHECK(RW_SENSOR_EN_AUTO_BL_OPTIN == 0x07u);
	CHECK(rw_sensors_default_enable_mask(2u, 0u, false, 0u) == 0u);  /* wait until >=1 sensor discovered */
	CHECK(rw_sensors_default_enable_mask(2u, 1u, false, 0u) == RW_SENSOR_EN_DEFAULT_STAGE2);
	CHECK(rw_sensors_default_enable_mask(2u, 5u, false, 0u) == 0x03u); /* default: ACCEL+ALS only, AUTO_BL OFF */
	CHECK(rw_sensors_default_enable_mask(3u, 5u, false, 0u) == 0x07u); /* nx789j_sensors=3 opt-in AUTO_BL */
	CHECK(rw_sensors_default_enable_mask(2u, 5u, true,  0u) == 0u);  /* explicit sysctl=0 respected */
	CHECK(rw_sensors_default_enable_mask(2u, 5u, true,  7u) == 7u);  /* explicit sysctl=7 respected */
	CHECK(rw_sensors_default_enable_mask(1u, 5u, false, 0u) == 0u);  /* nx789j_sensors=1 stays RO */
	CHECK(rw_sensors_default_enable_mask(0u, 5u, false, 0u) == 0u);  /* nx789j_sensors=0 stays off */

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

	/* 30 s manual backlight yield recovery: revert applied baseline & backoff 2 s */
	rw_als_filter_init(&f);
	CHECK(rw_als_filter_update(&f, 50000u, 1000ULL, &mn));
	rw_als_filter_on_yield(&f, 1000ULL);
	CHECK(!f.initialized && f.yield_count == 1u);
	CHECK(!rw_als_filter_update(&f, 50000u, 2500ULL, &mn)); /* inside 2 s backoff */
	CHECK(rw_als_filter_update(&f, 50000u, 3000ULL, &mn));  /* backoff elapsed -> retries cleanly */
	CHECK(mn == 110000u);

	/* Steady-state step yielded by manual slider: baseline stays 50 lux and converges after backoff */
	bool yielded_once = false, recovered = false;
	for (uint64_t t = 4000; t <= 12000; t += 600) {
		if (rw_als_filter_update(&f, 500000u, t, &mn)) {
			if (!yielded_once) {
				yielded_once = true;
				rw_als_filter_on_yield(&f, t);
				CHECK(f.last_applied_lux_milli == 50000u);
				CHECK(!rw_als_filter_update(&f, 500000u, t + 1000ULL, &mn)); /* backoff */
			} else {
				CHECK(mn > 110000u);
				recovered = true;
				break;
			}
		}
	}
	CHECK(yielded_once && recovered && f.yield_count == 2u);
	rw_als_filter_on_yield(NULL, 0ULL);

	/* ---- trial-117 P0 regression tests: BOE NT37801 + stk_stk3a7x under-display OLED crosstalk ---- */
	/* 1. White-page crosstalk envelope monotonicity & empirical bounds */
	uint32_t prev_xt = 0u;
	CHECK(rw_als_white_crosstalk_mlux(0u) == 0u);
	for (uint32_t d = 0u; d <= 4000u; d += 25u) {
		uint32_t xt = rw_als_white_crosstalk_mlux(d);
		CHECK(xt >= prev_xt && xt <= 225000u);
		prev_xt = xt;
	}
	CHECK(rw_als_white_crosstalk_mlux(50u)   >= 3730u);
	CHECK(rw_als_white_crosstalk_mlux(500u)  >= 7300u);
	CHECK(rw_als_white_crosstalk_mlux(1200u) >= 26090u);
	CHECK(rw_als_white_crosstalk_mlux(1710u) >= 51010u);
	CHECK(rw_als_white_crosstalk_mlux(2200u) >= 81420u);
	CHECK(rw_als_white_crosstalk_mlux(3500u) >= 223320u);
	CHECK(rw_als_white_crosstalk_mlux(9999u) == 225000u);

	/* 2. Exact trial-116 live replay at DBV=1710: dark Calculator (48.85 lux) <-> white Notes (99.86 lux) */
	rw_als_filter_init(&f);
	/* First UD-ALS sample latches baseline silently without slamming CoreBrightness DBV */
	CHECK(!rw_als_filter_update_ex(&f, 48850u, 1710u, 1000ULL, &mn));
	CHECK(f.initialized && f.apply_count == 0u && f.last_eff_hyst_mlux >= 62000u);
	uint64_t t_ud = 1100ULL;
	for (int cyc = 0; cyc < 5; cyc++) {
		/* White page for 5 s (+51.01 lux OLED leakage) -> MUST NOT fire */
		for (int s = 0; s < 25; s++, t_ud += 200ULL) {
			CHECK(!rw_als_filter_update_ex(&f, 99860u, 1710u, t_ud, &mn));
		}
		/* Dark page for 5 s (returns to 48.85 lux) -> MUST NOT fire */
		for (int s = 0; s < 25; s++, t_ud += 200ULL) {
			CHECK(!rw_als_filter_update_ex(&f, 48850u, 1710u, t_ud, &mn));
		}
	}
	CHECK(f.apply_count == 0u);

	/* 3. Max-brightness DBV=3500 anti-runaway: 48.85 -> 272.18 lux (+223.32 lux white leakage) MUST NOT fire */
	rw_als_filter_init(&f);
	CHECK(!rw_als_filter_update_ex(&f, 48850u, 3500u, 1000ULL, &mn));
	for (uint64_t t = 1200ULL; t <= 12000ULL; t += 200ULL) {
		CHECK(!rw_als_filter_update_ex(&f, 272180u, 3500u, t, &mn));
	}
	CHECK(f.apply_count == 0u);

	/* 4. Real outdoor transition (48.85 -> 1500 lux at DBV=1710): requires >= 1500 ms sustained dwell */
	rw_als_filter_init(&f);
	CHECK(!rw_als_filter_update_ex(&f, 48850u, 1710u, 1000ULL, &mn));
	/* Brief 800 ms flash must NOT trigger */
	for (uint64_t t = 1200ULL; t <= 1800ULL; t += 200ULL) {
		CHECK(!rw_als_filter_update_ex(&f, 1500000u, 1710u, t, &mn));
	}
	/* Drops back inside deadband -> resets dwell timer */
	for (uint64_t t = 2000ULL; t <= 3400ULL; t += 200ULL) {
		CHECK(!rw_als_filter_update_ex(&f, 48850u, 1710u, t, &mn));
	}
	CHECK(f.apply_count == 0u && f.dwell_dir == 0);
	/* Sustained outdoor 1500 lux -> fires cleanly once dwell >= 1500 ms */
	bool ud_fired = false;
	uint64_t ud_fire_t = 0ULL;
	for (uint64_t t = 4000ULL; t <= 10000ULL; t += 200ULL) {
		if (rw_als_filter_update_ex(&f, 1500000u, 1710u, t, &mn)) {
			ud_fired = true;
			ud_fire_t = t;
			CHECK(mn > 170000u && mn <= 310000u);
			break;
		}
	}
	CHECK(ud_fired && ud_fire_t >= 5500ULL && f.apply_count == 1u);

	/* 5. Full-wake-cycle manual hold: once manual slider/CoreBrightness writes, stays silent forever until re-init */
	rw_als_filter_on_manual_hold(&f);
	CHECK(f.manual_hold && f.yield_count == 1u);
	for (uint64_t t = 11000ULL; t <= 120000ULL; t += 500ULL) {
		CHECK(!rw_als_filter_update_ex(&f, 10000000u, 1710u, t, &mn));
	}
	CHECK(f.apply_count == 1u);
	rw_als_filter_on_manual_hold(NULL);
	/* Panel-off / sysctl re-arm calls rw_als_filter_init() -> clears manual_hold */
	rw_als_filter_init(&f);
	CHECK(!f.manual_hold);

	/* 6. Wave 10 dark-room (lux=6.92) dimming at DBV=1710 (previously blocked by 62.4 lux xtalk guard) */
	rw_als_filter_init(&f);
	CHECK(!rw_als_filter_update_ex(&f, 48850u, 1710u, 1000ULL, &mn));
	/* Brief 1400 ms shadow (6.92 lux < 2500 ms asymmetric dim dwell) -> MUST NOT dim */
	for (uint64_t t = 1200ULL; t <= 2400ULL; t += 200ULL) {
		CHECK(!rw_als_filter_update_ex(&f, 6920u, 1710u, t, &mn));
	}
	CHECK(f.apply_count == 0u && f.dwell_dir == -1);
	/* Light returns to 48.85 lux -> cancels dim dwell */
	CHECK(!rw_als_filter_update_ex(&f, 48850u, 1710u, 2600ULL, &mn));
	CHECK(f.apply_count == 0u && f.dwell_dir == 0);
	/* White page (99.86 lux) followed by lights-out single ON-CHANGE 6.92 lux + 250 ms poll_dwell */
	for (uint64_t t = 2800ULL; t <= 3600ULL; t += 200ULL) {
		CHECK(!rw_als_filter_update_ex(&f, 99860u, 1710u, t, &mn));
	}
	CHECK(!rw_als_filter_update_ex(&f, 6920u, 1710u, 4000ULL, &mn));
	CHECK(f.dwell_dir == -1 && f.apply_count == 0u);
	bool dark_fired = false;
	uint64_t dark_fire_t = 0ULL;
	for (uint64_t t = 4250ULL; t <= 8000ULL; t += 250ULL) {
		if (rw_als_filter_poll_dwell(&f, 1710u, t, &mn)) {
			dark_fired = true;
			dark_fire_t = t;
			CHECK(mn >= 35000u && mn <= 55000u);
			break;
		}
	}
	CHECK(dark_fired && dark_fire_t >= 6500ULL && f.apply_count == 1u && f.dwell_dir == 0);
	/* Equilibrium after dimming to DBV=500: white page (+7.3 lux -> 14.22 lux) MUST NOT bounce back */
	for (uint64_t t = 7000ULL; t <= 14000ULL; t += 250ULL) {
		CHECK(!rw_als_filter_update_ex(&f, 14220u, 500u, t, &mn));
	}
	CHECK(f.apply_count == 1u);

	/* 7. Wave 10 ON-CHANGE single-event fast brighten (6.92 -> 5000 lux at DBV=500) via poll_dwell */
	CHECK(!rw_als_filter_update_ex(&f, 5000000u, 500u, 15000ULL, &mn));
	CHECK(f.dwell_dir == 1);
	bool bright_fired = false;
	uint64_t bright_fire_t = 0ULL;
	for (uint64_t t = 15250ULL; t <= 19000ULL; t += 250ULL) {
		if (rw_als_filter_poll_dwell(&f, 500u, t, &mn)) {
			bright_fired = true;
			bright_fire_t = t;
			CHECK(mn >= 320000u && mn <= 360000u);
			break;
		}
	}
	CHECK(bright_fired && bright_fire_t >= 16500ULL && f.apply_count == 2u && f.dwell_dir == 0);

	/* 8. Wave 10 poll_dwell safety guards (idle / stale ts / manual_hold / NULL) */
	CHECK(!rw_als_filter_poll_dwell(&f, 500u, 20000ULL, &mn)); /* dwell_dir == 0 */
	CHECK(!rw_als_filter_update_ex(&f, 6920u, 500u, 21000ULL, &mn));
	CHECK(!rw_als_filter_poll_dwell(&f, 500u, 21000ULL, &mn)); /* now_ms <= last_sample_ms */
	rw_als_filter_on_manual_hold(&f);
	CHECK(!rw_als_filter_poll_dwell(&f, 500u, 30000ULL, &mn)); /* manual_hold blocks forever */
	CHECK(!rw_als_filter_poll_dwell(NULL, 500u, 30000ULL, &mn));

	printf("PASS test_als_filter\n");
}

static void
test_qtimer_sync_and_batch_window(void)
{
	struct rw_qtimer_sync qs;
	uint64_t accel_last = 0ULL, gyro_last = 0ULL;
	const uint64_t dt_208 = 92308ULL; /* 4.8077 ms @ 19.2 MHz */
	const uint64_t base_q = 0x0000010000000000ULL;
	const uint64_t true_off = 500000000ULL;

	rw_qtimer_sync_init(&qs);
	CHECK(!qs.initialized && qs.mapped_count == 0u);

	/* 1. 4-sample 208 Hz batched QMI indications: batch 1 locks floor, batches 2..10 preserve 4.807 ms spacing */
	for (uint64_t b = 0; b < 10ULL; b++) {
		uint64_t q_end = base_q + (b * 4ULL + 3ULL) * dt_208;
		uint64_t t_arr = q_end + true_off + 9600ULL; /* 0.5 ms min transport latency */
		uint64_t mapped[4];
		for (unsigned k = 0u; k < 4u; k++) {
			uint64_t qk = base_q + (b * 4ULL + k) * dt_208;
			mapped[k] = rw_qtimer_sync_map(&qs, qk, t_arr, &gyro_last);
			CHECK(mapped[k] > 0ULL);
			if (b >= 1ULL) {
				CHECK(mapped[k] <= t_arr);
			}
		}
		if (b >= 1ULL) {
			for (unsigned k = 1u; k < 4u; k++) {
				uint64_t d = mapped[k] - mapped[k - 1u];
				CHECK(d >= dt_208 - 100ULL && d <= dt_208 + 100ULL);
			}
		}
	}
	CHECK(qs.initialized && qs.resync_count == 0u && qs.fallback_count == 0u);

	/* 2. 20 ms GLINK jitter spike rejected (< 20 ticks drift), next clean packet snaps to floor */
	uint64_t q_jit = base_q + 40ULL * dt_208;
	uint64_t off_before = qs.offset_abs;
	uint64_t t_jit = rw_qtimer_sync_map(&qs, q_jit, q_jit + true_off + 9600ULL + 384000ULL, &gyro_last);
	CHECK(qs.offset_abs - off_before <= RW_QT_DRIFT_CAP_TICKS);
	uint64_t q_clean = base_q + 41ULL * dt_208;
	uint64_t t_clean = rw_qtimer_sync_map(&qs, q_clean, q_clean + true_off + 9600ULL, &gyro_last);
	CHECK(t_clean > t_jit && qs.offset_abs == true_off + 9600ULL);

	/* 3. Cross-sensor accel/gyro phase lock via shared rw_qtimer_sync */
	uint64_t q_sync = base_q + 42ULL * dt_208;
	uint64_t t_g = rw_qtimer_sync_map(&qs, q_sync, q_sync + true_off + 9600ULL, &gyro_last);
	uint64_t t_a = rw_qtimer_sync_map(&qs, q_sync + 12ULL, q_sync + true_off + 14000ULL, &accel_last);
	CHECK(t_a > t_g && (t_a - t_g) <= 40ULL);

	/* 4. ADSP SSR / sleep > 500 ms step resync + reset_offset monotonic preservation */
	uint64_t q_ssr = q_sync + dt_208;
	uint64_t t_ssr = q_ssr + true_off + 38400000ULL; /* +2.0 s step */
	uint64_t m_ssr = rw_qtimer_sync_map(&qs, q_ssr, t_ssr, &gyro_last);
	CHECK(m_ssr == t_ssr && qs.resync_count == 1u);
	rw_qtimer_sync_reset_offset(&qs);
	CHECK(!qs.initialized);
	uint64_t m_post = rw_qtimer_sync_map(&qs, q_ssr + dt_208, t_ssr + dt_208, &gyro_last);
	CHECK(m_post == t_ssr + dt_208 && qs.initialized);

	/* 5. qtimer_ts == 0 fallback, stale lag clamp (> 250 ms), duplicate/backward strict monotonicity */
	uint64_t m_fb = rw_qtimer_sync_map(&qs, 0ULL, t_ssr + 2ULL * dt_208, &gyro_last);
	CHECK(m_fb == t_ssr + 2ULL * dt_208 && qs.fallback_count == 1u);
	uint32_t cl_before = qs.clamp_count;
	uint64_t m_dup = rw_qtimer_sync_map(&qs, q_ssr, t_ssr + 2ULL * dt_208, &gyro_last);
	CHECK(m_dup == m_fb + 1ULL && qs.clamp_count > cl_before);
	uint64_t stale_last = 0ULL;
	uint64_t now_stale = t_ssr + 7000000ULL; /* +364 ms behind with old qtimer -> > 250 ms lag */
	uint64_t m_stale = rw_qtimer_sync_map(&qs, q_ssr, now_stale, &stale_last);
	CHECK(m_stale == now_stale - RW_QT_MAX_LAG_TICKS);

	/* 6. Edge-case early-boot now_abs == 0/1 & 10,000-step 64-bit fuzz (strict monotonicity, 0 UB) */
	rw_qtimer_sync_init(&qs);
	uint64_t f_last = 0ULL;
	CHECK(rw_qtimer_sync_map(&qs, 12345ULL, 0ULL, &f_last) == 1ULL);
	CHECK(rw_qtimer_sync_map(NULL, 12345ULL, 0ULL, &f_last) == 2ULL);
	uint64_t rng = 0xD1B54A32D192ED03ULL;
	rw_qtimer_sync_init(&qs);
	f_last = 0ULL;
	for (unsigned step = 0u; step < 10000u; step++) {
		rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
		uint64_t qv = (step % 37u == 0u) ? 0ULL : rng;
		uint64_t nv = (step % 41u == 0u) ? (uint64_t)(step & 3u) : (1000000000ULL + (uint64_t)step * 10000ULL + (rng & 0xFFFFULL));
		uint64_t prev = f_last;
		uint64_t out = rw_qtimer_sync_map(&qs, qv, nv, &f_last);
		CHECK(out > prev || prev == ~0ULL);
		CHECK(f_last == out);
	}

	/* 7. Zero-drop rw_sensors_batch_window() tests */
	uint32_t dropped = 0u;
	uint64_t start = 0ULL, next = 0ULL;
	/* Fresh client since == 0 -> latest 32 */
	CHECK(rw_sensors_batch_window(0ULL, 50ULL, 128u, 32u, &dropped, &start, &next) == 32u);
	CHECK(start == 18ULL && next == 50ULL && dropped == 0u);
	/* 50 queued samples inside 128-slot ring -> 32 + 18 with ZERO silent drops! */
	CHECK(rw_sensors_batch_window(10ULL, 60ULL, 128u, 32u, &dropped, &start, &next) == 32u);
	CHECK(start == 10ULL && next == 42ULL && dropped == 0u);
	CHECK(rw_sensors_batch_window(next, 60ULL, 128u, 32u, &dropped, &start, &next) == 18u);
	CHECK(start == 42ULL && next == 60ULL && dropped == 0u);
	CHECK(rw_sensors_batch_window(next, 60ULL, 128u, 32u, &dropped, &start, &next) == 0u);
	CHECK(next == 60ULL && dropped == 0u);
	/* Genuine ring overwrite (since=50 < oldest=72) -> exact 22 dropped, then 128 drained in 4x32 */
	CHECK(rw_sensors_batch_window(50ULL, 200ULL, 128u, 32u, &dropped, &start, &next) == 32u);
	CHECK(dropped == 22u && start == 72ULL && next == 104ULL);
	for (unsigned k = 0u; k < 3u; k++) {
		CHECK(rw_sensors_batch_window(next, 200ULL, 128u, 32u, &dropped, &start, &next) == 32u);
	}
	CHECK(next == 200ULL && dropped == 22u);
	/* since > head reset & degenerate zero bounds */
	CHECK(rw_sensors_batch_window(999ULL, 20ULL, 128u, 32u, &dropped, &start, &next) == 20u);
	CHECK(start == 0ULL && next == 20ULL && dropped == 22u);
	CHECK(rw_sensors_batch_window(0ULL, 20ULL, 0u, 32u, NULL, NULL, NULL) == 0u);
	CHECK(rw_sensors_batch_window(0ULL, 20ULL, 128u, 0u, NULL, NULL, NULL) == 0u);

	/* 8. Wave 12 Stage 1 accel lost-wakeup race & bounded attr retry convergence */
	{
		bool disc[RW_SENSOR_COUNT] = { false, true, true, true, true };
		bool done[RW_SENSOR_COUNT] = { false, false, true, true, true };
		uint8_t tries[RW_SENSOR_COUNT] = { 0u, 0u, 1u, 1u, 1u };
		/* Pass 1: gyro (idx=1) needs attrs; accel (idx=0) has not arrived yet */
		CHECK(rw_sensors_missing_attr_mask(disc, done, tries, RW_SENSOR_ATTR_MAX_TRIES) == (1u << RW_SENSOR_GYRO));
		/* While probing gyro, accel SUID arrives asynchronously & gyro finishes */
		tries[RW_SENSOR_GYRO]++;
		done[RW_SENSOR_GYRO] = true;
		disc[RW_SENSOR_ACCEL] = true;
		/* Pass 2 MUST immediately catch accel (idx=0) instead of clearing need_attr_probe! */
		CHECK(rw_sensors_missing_attr_mask(disc, done, tries, RW_SENSOR_ATTR_MAX_TRIES) == (1u << RW_SENSOR_ACCEL));
		tries[RW_SENSOR_ACCEL]++;
		done[RW_SENSOR_ACCEL] = true;
		CHECK(rw_sensors_missing_attr_mask(disc, done, tries, RW_SENSOR_ATTR_MAX_TRIES) == 0u);
		/* Bounded retry cap: silent sensor stops probing after RW_SENSOR_ATTR_MAX_TRIES (0 infinite wakeup) */
		done[RW_SENSOR_ACCEL] = false;
		tries[RW_SENSOR_ACCEL] = 0u;
		for (uint8_t tr = 0u; tr < RW_SENSOR_ATTR_MAX_TRIES; tr++) {
			CHECK(rw_sensors_missing_attr_mask(disc, done, tries, RW_SENSOR_ATTR_MAX_TRIES) == (1u << RW_SENSOR_ACCEL));
			tries[RW_SENSOR_ACCEL]++;
		}
		CHECK(rw_sensors_missing_attr_mask(disc, done, tries, RW_SENSOR_ATTR_MAX_TRIES) == 0u);
		/* Defensive NULL / max_tries==0 guards */
		CHECK(rw_sensors_missing_attr_mask(NULL, done, tries, RW_SENSOR_ATTR_MAX_TRIES) == 0u);
		CHECK(rw_sensors_missing_attr_mask(disc, NULL, tries, RW_SENSOR_ATTR_MAX_TRIES) == 0u);
		CHECK(rw_sensors_missing_attr_mask(disc, done, NULL, RW_SENSOR_ATTR_MAX_TRIES) == 0u);
		CHECK(rw_sensors_missing_attr_mask(disc, done, tries, 0u) == 0u);
	}

	/* Wave 13: Fresh-subscribe batch window suppresses stale Run-1 gyro/mag replay on since==0 */
	{
		uint32_t drop = 0u;
		uint64_t start = 0ULL, next = 0ULL;
		/* Session 1 ended at seq=5000; Session 2 freshly subscribed at fresh_seq=5000:
		 * initial poll (since=0) BEFORE any fresh sample arrives MUST return 0 (zero stale replay!) */
		CHECK(rw_sensors_batch_window_fresh(0ULL, 5000ULL, 5000ULL, 128u, 32u, &drop, &start, &next) == 0u);
		CHECK(start == 5000ULL && next == 5000ULL && drop == 0u);
		/* 5 fresh samples arrive (head=5005): since=0 returns ONLY the 5 fresh samples [5000..5005) */
		CHECK(rw_sensors_batch_window_fresh(0ULL, 5005ULL, 5000ULL, 128u, 32u, &drop, &start, &next) == 5u);
		CHECK(start == 5000ULL && next == 5005ULL && drop == 0u);
		/* 50 fresh samples arrive (head=5050): since=0 returns latest 32 [5018..5050), next=5050 */
		CHECK(rw_sensors_batch_window_fresh(0ULL, 5050ULL, 5000ULL, 128u, 32u, &drop, &start, &next) == 32u);
		CHECK(start == 5018ULL && next == 5050ULL && drop == 0u);
		/* Non-zero since (5005) drains strictly in order with zero drops (same as rw_sensors_batch_window) */
		CHECK(rw_sensors_batch_window_fresh(5005ULL, 5050ULL, 5000ULL, 128u, 32u, &drop, &start, &next) == 32u);
		CHECK(start == 5005ULL && next == 5037ULL && drop == 0u);
		CHECK(rw_sensors_batch_window_fresh(5037ULL, 5050ULL, 5000ULL, 128u, 32u, &drop, &start, &next) == 13u);
		CHECK(start == 5037ULL && next == 5050ULL && drop == 0u);
		/* Defensive: fresh_seq > head or ring_sz == 0 -> safe 0 */
		CHECK(rw_sensors_batch_window_fresh(0ULL, 5000ULL, 6000ULL, 128u, 32u, &drop, &start, &next) == 0u);
		CHECK(start == 5000ULL && next == 5000ULL);
		CHECK(rw_sensors_batch_window_fresh(0ULL, 5000ULL, 0ULL, 0u, 32u, &drop, &start, &next) == 0u);
	}

	/* Wave 15: mach_continuous_time() sleep bridging — 3x 10-minute sleeps with ZERO resyncs */
	{
		struct rw_qtimer_sync qsc;
		uint64_t g_last = 0ULL, a_last = 0ULL;
		const uint64_t q0 = 0x0000050000000000ULL;
		const uint64_t cont_off = 800000000ULL;
		const uint64_t sleep_10m = 600ULL * 19200000ULL; /* 10 min @ 19.2 MHz */
		uint64_t asleep = 0ULL;
		uint64_t cur_q = q0;

		rw_qtimer_sync_init(&qsc);
		/* Pre-sleep 208 Hz lock */
		for (uint64_t s = 0; s < 8ULL; s++) {
			cur_q = q0 + s * dt_208;
			uint64_t now_cont = cur_q + cont_off + 9600ULL;
			uint64_t now_abs = now_cont - asleep;
			uint64_t tg = rw_qtimer_sync_map_cont(&qsc, cur_q, now_cont, now_abs, &g_last);
			uint64_t ta = rw_qtimer_sync_map_cont(&qsc, cur_q + 10ULL, now_cont + 4000ULL, now_abs + 4000ULL, &a_last);
			CHECK(tg <= now_abs && ta > tg && (ta - tg) <= 40ULL);
		}
		CHECK(qsc.initialized && qsc.resync_count == 0u && qsc.sleep_bridge_count == 0u);

		/* 3 consecutive 10-minute deep sleeps: QTimer & mach_continuous_time advance together,
		 * mach_absolute_time pauses -> ZERO resyncs, sleep_bridge_count == 3, strict monotonic! */
		for (uint32_t slp = 1u; slp <= 3u; slp++) {
			uint64_t pre_g = g_last;
			asleep += sleep_10m;
			cur_q += sleep_10m + 96000ULL; /* 10 min sleep + 5 ms awake */
			for (uint64_t s = 0; s < 4ULL; s++) {
				uint64_t qsamp = cur_q + s * dt_208;
				uint64_t now_cont = qsamp + cont_off + 9600ULL + (3ULL - s) * dt_208;
				uint64_t now_abs = now_cont - asleep;
				uint64_t tg = rw_qtimer_sync_map_cont(&qsc, qsamp, now_cont, now_abs, &g_last);
				CHECK(tg > pre_g && tg <= now_abs);
				pre_g = tg;
			}
			CHECK(qsc.resync_count == 0u && qsc.fallback_count == 0u && qsc.sleep_bridge_count == slp);
		}
		/* Genuine ADSP SSR hardware jump (>500 ms shift in cont domain) STILL triggers step resync */
		cur_q += dt_208;
		uint64_t ssr_cont = cur_q + cont_off + 38400000ULL;
		uint64_t ssr_abs = ssr_cont - asleep;
		uint64_t m_ssr = rw_qtimer_sync_map_cont(&qsc, cur_q, ssr_cont, ssr_abs, &g_last);
		CHECK(m_ssr == ssr_abs && qsc.resync_count == 1u);
		/* Defensive now_cont < now_abs clamp */
		uint64_t m_def = rw_qtimer_sync_map_cont(&qsc, cur_q + dt_208, ssr_abs - 100ULL, ssr_abs + dt_208, &g_last);
		CHECK(m_def > m_ssr);
	}

	printf("PASS test_qtimer_sync_and_batch_window\n");
}

static void
test_wave15_mag_cal_hard_soft_iron_and_spikes(void)
{
	/* 16-point unit circle in milli-units (R = 45000 mUT = 45 uT) — zero libm dependency */
	static const int32_t kCos16[16] = {
		 45000,  41575,  31820,  17221,      0, -17221, -31820, -41575,
		-45000, -41575, -31820, -17221,      0,  17221,  31820,  41575
	};
	static const int32_t kSin16[16] = {
		     0,  17221,  31820,  41575,  45000,  41575,  31820,  17221,
		     0, -17221, -31820, -41575, -45000, -41575, -31820, -17221
	};

	struct rw_mag_cal cal;
	int32_t ox = 0, oy = 0, oz = 0, acc = 0;

	/* 1. 3D rotation with NX789J hard-iron (-20.5, +32.9, +168.7 uT) + diagonal soft-iron (1.35x, 0.80x, 1.00x) */
	rw_mag_cal_init(&cal);
	const int32_t bx = -20500, by = 32900, bz = 168700;
	for (int rep = 0; rep < 3; rep++) {
		for (int i = 0; i < 16; i++) {
			/* XY plane */
			int32_t rx = bx + (kCos16[i] * 135) / 100;
			int32_t ry = by + (kSin16[i] * 80) / 100;
			int32_t rz = bz;
			CHECK(rw_mag_cal_update(&cal, rx, ry, rz, &ox, &oy, &oz, &acc));
		}
		for (int i = 0; i < 16; i++) {
			/* XZ plane */
			int32_t rx = bx + (kCos16[i] * 135) / 100;
			int32_t ry = by;
			int32_t rz = bz + kSin16[i];
			CHECK(rw_mag_cal_update(&cal, rx, ry, rz, &ox, &oy, &oz, &acc));
		}
		for (int i = 0; i < 16; i++) {
			/* YZ plane */
			int32_t rx = bx;
			int32_t ry = by + (kCos16[i] * 80) / 100;
			int32_t rz = bz + kSin16[i];
			CHECK(rw_mag_cal_update(&cal, rx, ry, rz, &ox, &oy, &oz, &acc));
		}
	}
	CHECK(cal.level == 3u && acc == 3);
	CHECK(cal.spike_rejects == 0u && cal.env_resets == 0u);
	/* Hard-iron convergence within 2.5 uT on all 3 axes (including +168.7 uT Z!) */
	CHECK(cal.bias_mut[0] >= bx - 2500 && cal.bias_mut[0] <= bx + 2500);
	CHECK(cal.bias_mut[1] >= by - 2500 && cal.bias_mut[1] <= by + 2500);
	CHECK(cal.bias_mut[2] >= bz - 2500 && cal.bias_mut[2] <= bz + 2500);
	/* Diagonal soft-iron scales invert the 1.35 / 0.80 ellipsoid distortion */
	CHECK(cal.scale_q12[0] < 3600 && cal.scale_q12[0] >= RW_MAG_CAL_SCALE_MIN);
	CHECK(cal.scale_q12[1] > 4800 && cal.scale_q12[1] <= RW_MAG_CAL_SCALE_MAX);
	/* Cardinal points after compensation have near-isotropic radii (within 10% of each other) */
	CHECK(rw_mag_cal_update(&cal, bx + (45000 * 135) / 100, by, bz, &ox, &oy, &oz, &acc));
	int32_t rad_x = ox;
	CHECK(rw_mag_cal_update(&cal, bx, by + (45000 * 80) / 100, bz, &ox, &oy, &oz, &acc));
	int32_t rad_y = oy;
	CHECK(rad_x > 35000 && rad_y > 35000);
	int32_t diff_xy = rad_x > rad_y ? (rad_x - rad_y) : (rad_y - rad_x);
	CHECK(diff_xy * 10 <= rad_x);

	/* 2. Transient spike immunity: 500 uT saturation + 3x 120 uT fan/speaker jumps MUST NOT poison bias/scale */
	int32_t saved_bias[3] = { cal.bias_mut[0], cal.bias_mut[1], cal.bias_mut[2] };
	int32_t saved_scale[3] = { cal.scale_q12[0], cal.scale_q12[1], cal.scale_q12[2] };
	int32_t hold_x = ox, hold_y = oy, hold_z = oz;
	CHECK(!rw_mag_cal_update(&cal, 500000, -10000, 168700, &ox, &oy, &oz, &acc));
	CHECK(ox == hold_x && oy == hold_y && oz == hold_z); /* holds clean output, zero needle whip! */
	for (int sp = 0; sp < 3; sp++) {
		CHECK(!rw_mag_cal_update(&cal, bx + 115000, by + 20000, bz, &ox, &oy, &oz, &acc));
		CHECK(ox == hold_x && oy == hold_y && oz == hold_z);
	}
	CHECK(cal.spike_rejects == 4u && cal.env_resets == 0u);
	for (unsigned a = 0u; a < 3u; a++) {
		CHECK(cal.bias_mut[a] == saved_bias[a] && cal.scale_q12[a] == saved_scale[a]);
	}
	/* Normal sample resumes after transient burst -> clears jump_streak cleanly */
	CHECK(rw_mag_cal_update(&cal, bx, by + (45000 * 80) / 100, bz, &ox, &oy, &oz, &acc));
	CHECK(cal.jump_streak == 0u && cal.env_resets == 0u);

	/* 3. Genuine magnetic environment shift (4 consecutive clustered samples) triggers controlled reset */
	for (int s = 0; s < 3; s++) {
		CHECK(!rw_mag_cal_update(&cal, bx + 110000, by, bz, &ox, &oy, &oz, &acc));
	}
	CHECK(rw_mag_cal_update(&cal, bx + 110000, by, bz, &ox, &oy, &oz, &acc));
	CHECK(cal.env_resets == 1u && cal.level == 0u);

	/* 4. 2D flat rotation automatically cancels NX789J's static +168.7 uT chassis Z bias */
	rw_mag_cal_init(&cal);
	for (int rep = 0; rep < 3; rep++) {
		for (int i = 0; i < 16; i++) {
			int32_t rx = bx + (kCos16[i] * 125) / 100;
			int32_t ry = by + (kSin16[i] * 85) / 100;
			CHECK(rw_mag_cal_update(&cal, rx, ry, bz, &ox, &oy, &oz, &acc));
		}
	}
	CHECK(cal.level == 2u && acc == 2);
	CHECK(oz >= -5000 && oz <= 5000); /* +168.7 uT static chassis Z offset cleanly cancelled */

	/* 5. Self-healing slow envelope decay recovers from a minor 20 uT temporary bump */
	CHECK(rw_mag_cal_update(&cal, bx + (45000 * 125) / 100 + 20000, by, bz, &ox, &oy, &oz, &acc));
	int32_t bumped_max_x = cal.max_mut[0];
	for (int rep = 0; rep < 18; rep++) {
		for (int i = 0; i < 16; i++) {
			int32_t rx = bx + (kCos16[i] * 125) / 100;
			int32_t ry = by + (kSin16[i] * 85) / 100;
			(void)rw_mag_cal_update(&cal, rx, ry, bz, &ox, &oy, &oz, &acc);
		}
	}
	CHECK(cal.max_mut[0] < bumped_max_x - 300);

	/* 6. 10,000-step extreme INT32 boundary Fuzz (INT32_MIN/MAX/0/random, 0 UB) */
	rw_mag_cal_init(&cal);
	CHECK(rw_mag_cal_update(NULL, 1000, 2000, 3000, &ox, &oy, &oz, &acc));
	CHECK(ox == 1000 && oy == 2000 && oz == 3000);
	uint64_t rng = 0x517CC1B727220A95ULL;
	for (unsigned step = 0u; step < 10000u; step++) {
		rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
		int32_t rx, ry, rz;
		if (step == 0u) {
			rx = INT32_MIN; ry = INT32_MAX; rz = 0;
		} else if (step % 53u == 0u) {
			rx = 0; ry = 0; rz = 0;
		} else if (step % 17u == 0u) {
			rx = (int32_t)(rng & 0xFFFFFFFFu);
			ry = (int32_t)((rng >> 16) & 0xFFFFFFFFu);
			rz = (int32_t)((rng >> 32) & 0xFFFFFFFFu);
		} else {
			rx = (int32_t)(rng % 400000ULL) - 200000;
			ry = (int32_t)((rng >> 11) % 400000ULL) - 200000;
			rz = (int32_t)((rng >> 22) % 400000ULL) - 200000;
		}
		(void)rw_mag_cal_update(&cal, rx, ry, rz, &ox, &oy, &oz, &acc);
		CHECK(cal.level <= 3u);
		for (unsigned a = 0u; a < 3u; a++) {
			CHECK(cal.scale_q12[a] >= RW_MAG_CAL_SCALE_MIN && cal.scale_q12[a] <= RW_MAG_CAL_SCALE_MAX);
		}
	}
	printf("PASS test_wave15_mag_cal_hard_soft_iron_and_spikes (3D/2D hard+soft, +169uT Z, spike immunity, self-heal, 10k fuzz)\n");
}

static void
test_wave16_coldboot_als_idle_power_and_mag_spins(void)
{
	/* 1. Cold-boot & wake ALS auto-BL first-jump eliminator */
	{
		struct rw_als_filter f;
		/* panel_dbv == 0 MUST NEVER arm (prevents legacy first-sample slam!) */
		CHECK(!rw_als_cold_boot_ready(0u, 1u, true, 20000ULL, 1000ULL, 1000ULL));
		/* manual_seq invalid -> not ready */
		CHECK(!rw_als_cold_boot_ready(900u, 1u, false, 20000ULL, 1000ULL, 1000ULL));
		/* Cold-boot / dark->bright 3000 ms settle window -> not ready */
		CHECK(!rw_als_cold_boot_ready(900u, 1u, true, 3999ULL, 1000ULL, 1000ULL));
		CHECK(rw_als_cold_boot_ready(900u, 1u, true, 4000ULL, 1000ULL, 1000ULL));
		/* Cold-boot CoreBrightness handoff grace: manual_seq==0 waits up to 12 s for CB initial commit */
		CHECK(!rw_als_cold_boot_ready(900u, 0u, true, 5000ULL, 1000ULL, 1000ULL));
		CHECK(!rw_als_cold_boot_ready(900u, 0u, true, 12999ULL, 1000ULL, 1000ULL));
		CHECK(rw_als_cold_boot_ready(900u, 0u, true, 13000ULL, 1000ULL, 1000ULL));
		/* Silent baseline warm-up: tracks EMA & crosstalk with 0 applies & 0 dwell excursions */
		rw_als_filter_init(&f);
		rw_als_filter_seed_baseline(&f, 120000u, 1200u, 1000ULL);
		rw_als_filter_seed_baseline(&f, 140000u, 1200u, 1500ULL);
		CHECK(f.initialized && f.apply_count == 0u && f.dwell_dir == 0);
		CHECK(f.smooth_lux_milli == 125000u && f.last_applied_lux_milli == 125000u);
		CHECK(f.last_crosstalk_mlux == rw_als_white_crosstalk_mlux(1200u));
		/* After settle, same-level sample stays inside deadband -> 0 first-jump! */
		uint32_t mn_out = 0u;
		CHECK(!rw_als_filter_update_ex(&f, 130000u, 1200u, 4500ULL, &mn_out));
		CHECK(f.apply_count == 0u);
	}

	/* 2. Bright-idle worker sleep widening (-75% wakeups), ALS dev push throttle (-97% wakeups), LP rate picker */
	{
		/* Default bright steady-idle (en=0x3, sub=0x3, 0 refs, no ramp/dwell/reprobe) -> 1000 ms! */
		CHECK(rw_sensors_worker_sleep_ms_w16(false, 0x3u, 0x3u, 0u, false, false, false, false, true) == 1000u);
		/* Any active client/gyro/ramp/dwell/reprobe stays fast 250 ms */
		CHECK(rw_sensors_worker_sleep_ms_w16(false, 0x3u, 0x3u, 1u, false, false, false, false, true) == 250u);
		CHECK(rw_sensors_worker_sleep_ms_w16(false, 0x3u, 0x3u, 0u, true,  false, false, false, true) == 250u);
		CHECK(rw_sensors_worker_sleep_ms_w16(false, 0x3u, 0x3u, 0u, false, true,  false, false, true) == 250u);
		CHECK(rw_sensors_worker_sleep_ms_w16(false, 0x3u, 0x3u, 0u, false, false, true,  false, true) == 250u);
		CHECK(rw_sensors_worker_sleep_ms_w16(false, 0x3u, 0x3u, 0u, false, false, false, true,  true) == 250u);
		/* Dark-screen standby strictly preserves v26 5000 ms (coalesce=1) / 1000 ms (coalesce=0) */
		CHECK(rw_sensors_worker_sleep_ms_w16(true, 0x0u, 0x3u, 0u, false, false, false, false, true) == 5000u);
		CHECK(rw_sensors_worker_sleep_ms_w16(true, 0x0u, 0x3u, 0u, false, false, false, false, false) == 1000u);

		/* /dev/redwood-sensors ALS micro-jitter throttle: 60 s OLED scroll (300 samples, +-1..4 lux) <= 7 pushes */
		bool pv = false;
		uint32_t plux = 0u, pushes = 0u;
		uint64_t pms = 0ULL;
		for (uint32_t i = 0u; i < 300u; i++) {
			uint64_t t = 1000ULL + (uint64_t)i * 200ULL;
			uint32_t lux = 50000u + (i % 4u) * 1000u; /* 50..53 lux OLED micro-jitter */
			if (rw_sensors_als_should_push_dev(pv, plux, pms, lux, t)) {
				pv = true; plux = lux; pms = t; pushes++;
			}
		}
		CHECK(pushes >= 1u && pushes <= 7u);
		/* Genuine ambient jump (50 -> 200 lux) pushes immediately once >= 1000 ms elapsed */
		CHECK(rw_sensors_als_should_push_dev(true, 50000u, 10000ULL, 200000u, 11000ULL));
		CHECK(!rw_sensors_als_should_push_dev(true, 50000u, 10000ULL, 200000u, 10500ULL));
		CHECK(!rw_sensors_als_should_push_dev(true, 50000u, 10000ULL, 50000u,  30000ULL));

		/* Low-power continuous fallback rate picker (never picks 10 Hz for ALS/Prox) */
		struct rw_ssc_attr_info als_attr;
		memset(&als_attr, 0, sizeof(als_attr));
		als_attr.rate_count = 4u;
		als_attr.rates_milli_hz[0] = 10000u;
		als_attr.rates_milli_hz[1] = 5000u;
		als_attr.rates_milli_hz[2] = 1000u;
		als_attr.rates_milli_hz[3] = 500u;
		CHECK(rw_ssc_pick_low_power_rate_milli_hz(&als_attr, 1000u, 1000u) == 500u);
		als_attr.rate_count = 2u; /* only 10 Hz & 5 Hz -> clamp to 1000 mHz fallback */
		CHECK(rw_ssc_pick_low_power_rate_milli_hz(&als_attr, 1000u, 1000u) == 1000u);
		CHECK(rw_ssc_pick_low_power_rate_milli_hz(&als_attr, 2000u, 2000u) == 2000u);
		CHECK(rw_ssc_pick_low_power_rate_milli_hz(NULL, 1000u, 1000u) == 1000u);
	}

	/* 3. mcal rapid 90-deg & 180-deg spin convergence accuracy & anti-needle-whip verification */
	{
		static const int32_t kCos16[16] = {
			 45000,  41575,  31820,  17221,      0, -17221, -31820, -41575,
			-45000, -41575, -31820, -17221,      0,  17221,  31820,  41575
		};
		static const int32_t kSin16[16] = {
			     0,  17221,  31820,  41575,  45000,  41575,  31820,  17221,
			     0, -17221, -31820, -41575, -45000, -41575, -31820, -17221
		};
		const int32_t bx = -20500, by = 32900, bz = 168700;
		struct rw_mag_cal cal;
		int32_t ox = 0, oy = 0, oz = 0, acc = 0;

		/* 3a. Partial 90-deg back-and-forth sway (40 samples) MUST NOT prematurely lock (quad_mask != 0x0F) */
		rw_mag_cal_init(&cal);
		for (int rep = 0; rep < 5; rep++) {
			for (int i = 0; i <= 4; i++) {
				CHECK(rw_mag_cal_update(&cal, bx + kCos16[i], by + kSin16[i], bz, &ox, &oy, &oz, &acc));
			}
			for (int i = 3; i >= 1; i--) {
				CHECK(rw_mag_cal_update(&cal, bx + kCos16[i], by + kSin16[i], bz, &ox, &oy, &oz, &acc));
			}
		}
		CHECK(cal.accepted_samples == 40u);
		CHECK(cal.quad_mask[0] != 0x0Fu);
		CHECK(cal.level < 2u); /* zero 22.5 uT false hard-iron collapse! */

		/* 3b. Partial 180-deg half-arc only (40 samples, span_x=90uT vs span_y=45uT -> 2.0x > 1.85x)
		 *     MUST NOT lock as a bogus 2:1 soft-iron ellipsoid! */
		rw_mag_cal_init(&cal);
		for (int rep = 0; rep < 3; rep++) {
			for (int i = 0; i <= 8; i++) {
				CHECK(rw_mag_cal_update(&cal, bx + kCos16[i], by + kSin16[i], bz, &ox, &oy, &oz, &acc));
			}
			for (int i = 7; i >= 1; i--) {
				CHECK(rw_mag_cal_update(&cal, bx + kCos16[i], by + kSin16[i], bz, &ox, &oy, &oz, &acc));
			}
		}
		CHECK(cal.accepted_samples >= 40u && cal.level < 2u);

		/* 3c. Full 360-deg lock engages 4-sample smooth blend_q8 (64->128->192->256, anti-step whip) */
		rw_mag_cal_init(&cal);
		uint16_t seen_blends[5] = { 0u, 0u, 0u, 0u, 0u };
		unsigned bcnt = 0u;
		for (int rep = 0; rep < 3; rep++) {
			for (int i = 0; i < 16; i++) {
				int32_t rx = bx + (kCos16[i] * 135) / 100;
				int32_t ry = by + (kSin16[i] * 80) / 100;
				CHECK(rw_mag_cal_update(&cal, rx, ry, bz, &ox, &oy, &oz, &acc));
				if (cal.level >= 2u && bcnt < 5u) {
					seen_blends[bcnt++] = cal.blend_q8;
				}
			}
		}
		CHECK(cal.level == 2u && bcnt == 5u);
		CHECK(seen_blends[0] == 64u && seen_blends[1] == 128u && seen_blends[2] == 192u &&
		      seen_blends[3] == 256u && seen_blends[4] == 256u);

		/* 3d. Calibrated rapid 90-deg & 180-deg instant flips (up to 121.5 uT/sample jump!) MUST pass
		 *     shell-radius consistency with 0 spike_rejects, 0 env_resets & accurate orthogonal/antipodal heading! */
		const int flip_idx[8] = { 0, 4, 12, 8, 0, 8, 4, 12 }; /* +90, 180, -90, +90, 180, -90, 180 */
		int32_t px = 0, py = 0;
		for (int f = 0; f < 8; f++) {
			int idx = flip_idx[f];
			int32_t rx = bx + (kCos16[idx] * 135) / 100;
			int32_t ry = by + (kSin16[idx] * 80) / 100;
			CHECK(rw_mag_cal_update(&cal, rx, ry, bz, &ox, &oy, &oz, &acc));
			CHECK(cal.spike_rejects == 0u && cal.env_resets == 0u && cal.level == 2u);
			CHECK(oz >= -5000 && oz <= 5000);
			if (f == 1) { /* 0 -> 4: exact 90-deg turn -> dot product near 0 (< 8% of |v1|*|v2|) */
				int64_t dot = (int64_t)px * ox + (int64_t)py * oy;
				int64_t ad = dot < 0 ? -dot : dot;
				int64_t mag2 = ((int64_t)px * px + (int64_t)py * py);
				CHECK(mag2 > 0 && ad * 12LL <= mag2);
			} else if (f == 2 || f == 5 || f == 7) { /* 180-deg flip -> strictly antipodal! */
				int64_t sx = (int64_t)px + ox;
				int64_t sy = (int64_t)py + oy;
				int64_t err2 = sx * sx + sy * sy;
				int64_t mag2 = (int64_t)px * px + (int64_t)py * py;
				CHECK(mag2 > 0 && err2 * 100LL <= mag2); /* < 10% antipodal residual */
			}
			px = ox; py = oy;
		}
		/* Genuine off-shell 140 uT external magnetic spike STILL rejected cleanly (holds clean output!) */
		int32_t hx = ox, hy = oy, hz = oz;
		CHECK(!rw_mag_cal_update(&cal, bx + 140000, by, bz, &ox, &oy, &oz, &acc));
		CHECK(cal.spike_rejects == 1u && cal.env_resets == 0u);
		CHECK(ox == hx && oy == hy && oz == hz);
	}
	printf("PASS test_wave16_coldboot_als_idle_power_and_mag_spins (0 first-jump, -75%% bright-idle, -97%% ALS dev wake, 90/180 spin)\n");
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
			/* attr_id=20 (PLACEMENT) is decoded diagnostically without mutating mount_q16 away from identity */
			CHECK(!a.has_mount_matrix);
			CHECK(a.mount_q16[0] == 65536 && a.mount_q16[4] == 65536 && a.mount_q16[8] == 65536);
			CHECK(a.placement_count == 9u && a.placement_milli[1] == -1000 && a.placement_milli[3] == 1000 && a.placement_milli[8] == 1000);
		} else if (strcmp(name, "pb_attr_nx789j_placement_102") == 0) {
			/* Regression for trial-113 NX789J accel_mg=(102,0,0): 12-float placement metadata */
			struct rw_ssc_attr_info a;
			int32_t ox = 0, oy = 0, oz = 0;
			CHECK(rw_ssc_pb_decode_attr_event(buf, len, &a));
			CHECK(strcmp(a.name, "bmi26x") == 0 && strcmp(a.vendor, "BOSCH") == 0);
			CHECK(!a.has_mount_matrix);
			CHECK(a.placement_count == 12u);
			CHECK(a.placement_milli[2] == 102 && a.placement_milli[9] == 30 && a.placement_milli[10] == 100 && a.placement_milli[11] == 5);
			rw_ssc_apply_mount_matrix_mg(a.mount_q16, 0, 0, 9807, &ox, &oy, &oz);
			CHECK(ox == 0 && oy == 0 && oz >= 999 && oz <= 1001);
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

/* ---- Stage 2 tests: real ext4 image + virtual regfs + FastRPC wire & reverse-RPC ---- */

struct mem_blk_dev {
	const uint8_t *data;
	size_t         size;
};

static int
mem_blk_read(void *ctx, uint64_t off, void *buf, uint64_t len)
{
	struct mem_blk_dev *d = (struct mem_blk_dev *)ctx;
	if (off > (uint64_t)d->size || len > (uint64_t)d->size - off) {
		return -1;
	}
	memcpy(buf, d->data + (size_t)off, (size_t)len);
	return 0;
}

static uint8_t *
load_file_bytes(const char *path, size_t *sz_out)
{
	FILE *fp = fopen(path, "rb");
	CHECK(fp != NULL);
	CHECK(fseek(fp, 0, SEEK_END) == 0);
	long sz = ftell(fp);
	CHECK(sz > 0);
	rewind(fp);
	uint8_t *buf = (uint8_t *)malloc((size_t)sz);
	CHECK(buf != NULL);
	CHECK(fread(buf, 1, (size_t)sz, fp) == (size_t)sz);
	fclose(fp);
	*sz_out = (size_t)sz;
	return buf;
}

/* Independent sbuf encoder matching qualcomm/fastrpc listener_buf.h */
static size_t
sbuf_pack_req(uint8_t *dst, size_t cap,
    const void *const *in_ptrs, const uint32_t *in_lens, uint32_t nin,
    const uint32_t *out_lens, uint32_t nout)
{
	size_t pos = 0;
	for (uint32_t i = 0; i < nin; i++) {
		CHECK(pos + 4 <= cap);
		uint32_t l = in_lens[i];
		dst[pos + 0] = (uint8_t)(l & 0xFFu);
		dst[pos + 1] = (uint8_t)((l >> 8) & 0xFFu);
		dst[pos + 2] = (uint8_t)((l >> 16) & 0xFFu);
		dst[pos + 3] = (uint8_t)(l >> 24);
		pos += 4;
		if (l != 0) {
			size_t al = (pos + 7u) & ~7u;
			CHECK(al + l <= cap);
			while (pos < al) {
				dst[pos++] = 0;
			}
			memcpy(dst + pos, in_ptrs[i], l);
			pos += l;
		}
	}
	for (uint32_t i = 0; i < nout; i++) {
		CHECK(pos + 4 <= cap);
		uint32_t l = out_lens[i];
		dst[pos + 0] = (uint8_t)(l & 0xFFu);
		dst[pos + 1] = (uint8_t)((l >> 8) & 0xFFu);
		dst[pos + 2] = (uint8_t)((l >> 16) & 0xFFu);
		dst[pos + 3] = (uint8_t)(l >> 24);
		pos += 4;
	}
	return pos;
}

static void
sbuf_unpack_resp(const uint8_t *src, size_t len, uint32_t nout,
    const uint8_t **out_ptrs, uint32_t *out_lens)
{
	size_t pos = 0;
	for (uint32_t i = 0; i < nout; i++) {
		CHECK(pos + 4 <= len);
		uint32_t l = (uint32_t)src[pos] | ((uint32_t)src[pos + 1] << 8) |
		             ((uint32_t)src[pos + 2] << 16) | ((uint32_t)src[pos + 3] << 24);
		pos += 4;
		out_lens[i] = l;
		if (l != 0) {
			pos = (pos + 7u) & ~7u;
			CHECK(pos + l <= len);
			out_ptrs[i] = src + pos;
			pos += l;
		} else {
			out_ptrs[i] = NULL;
		}
	}
}

static uint32_t
u32_le(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t
u64_le(const uint8_t *p)
{
	return (uint64_t)u32_le(p) | ((uint64_t)u32_le(p + 4) << 32);
}

static void
test_ext4_and_regfs_and_fastrpc(const char *ext4_img_path, const char *ext4_legacy_path)
{
	/* 1. Mount real mkfs.ext4 (4 KiB blocks, extents) image */
	size_t img_sz = 0;
	uint8_t *img = load_file_bytes(ext4_img_path, &img_sz);
	struct mem_blk_dev dev = { .data = img, .size = img_sz };
	struct rw_ext4_fs *fs = (struct rw_ext4_fs *)calloc(1, sizeof(*fs));
	CHECK(fs != NULL);
	CHECK(rw_ext4_mount(fs, mem_blk_read, &dev));
	CHECK(fs->block_size == 4096u);

	struct rw_ext4_stat st;
	CHECK(rw_ext4_lookup(fs, "sensors/registry/parsed_file_list.csv", &st));
	CHECK(st.is_reg && st.size > 40u);

	/* Multi-block (24 KiB) file read across block boundaries & unaligned offsets */
	CHECK(rw_ext4_lookup(fs, "sensors/registry/registry/large_cal.bin", &st));
	CHECK(st.is_reg && st.size == 24576u);
	uint8_t *big = (uint8_t *)malloc(24576u);
	CHECK(big != NULL);
	size_t got = 0;
	CHECK(rw_ext4_read_file(fs, st.ino, 0, big, 24576u, &got) == 0 && got == 24576u);
	for (size_t i = 0; i < 24576u; i++) {
		CHECK(big[i] == (uint8_t)((i * 37u + 11u) & 0xFFu));
	}
	/* Unaligned slice crossing 4 KiB boundary */
	uint8_t slice[500];
	CHECK(rw_ext4_read_file(fs, st.ino, 4000u, slice, sizeof(slice), &got) == 0 && got == sizeof(slice));
	CHECK(memcmp(slice, big + 4000u, sizeof(slice)) == 0);
	free(big);

	/* Multi-block directory (>150 entries) enumeration */
	struct rw_ext4_dir_cursor dcur;
	struct rw_ext4_dirent ent;
	bool eof = false;
	unsigned entry_cnt = 0;
	bool saw_bmi = false, saw_stk = false, saw_last = false;
	CHECK(rw_ext4_opendir(fs, "sensors/registry/registry", &dcur));
	CHECK(dcur.dir_size >= 8192u); /* proved multi-block dir */
	while (rw_ext4_readdir(fs, &dcur, &ent, &eof) == 0 && !eof) {
		entry_cnt++;
		if (strcmp(ent.name, "pakala_bmi26x_0.json.bmi26x_0") == 0) saw_bmi = true;
		if (strcmp(ent.name, "pakala_stk3a7x_0.json.stk3a7x_0") == 0) saw_stk = true;
		if (strcmp(ent.name, "pakala_synth_149.json.item_149") == 0) saw_last = true;
	}
	CHECK(entry_cnt >= 155u && saw_bmi && saw_stk && saw_last);

	/* Verify 16-slot block + inode cache eliminates repeated UFS reads on multi-block dir */
	{
		uint32_t io_before = fs->io_reads;
		for (unsigned rep = 0; rep < 50u; rep++) {
			CHECK(rw_ext4_lookup(fs, "sensors/registry/registry/pakala_synth_149.json.item_149", &st));
			CHECK(st.is_reg && st.size > 0u);
		}
		uint32_t io_delta = fs->io_reads - io_before;
		/* Without block+inode cache, 50 lookups across 155+ entries take >15,000 block reads;
		 * with 16-slot dir block cache + inode/grp cache, delta must be <= 60 (<= 2 per lookup). */
		CHECK(io_delta <= 60u);
		printf("PASS test_ext4_cache_efficiency (50 multi-block dir lookups -> %u raw io_reads)\n", io_delta);
	}

	/* Corrupt superblock & corrupt directory entry bounds tests */
	{
		uint8_t *bad_img = (uint8_t *)malloc(img_sz);
		CHECK(bad_img != NULL);
		memcpy(bad_img, img, img_sz);
		bad_img[1024 + 0x38] ^= 0xFFu; /* break magic */
		struct mem_blk_dev bdev = { .data = bad_img, .size = img_sz };
		struct rw_ext4_fs *bfs = (struct rw_ext4_fs *)calloc(1, sizeof(*bfs));
		CHECK(bfs != NULL);
		CHECK(!rw_ext4_mount(bfs, mem_blk_read, &bdev));
		/* Restore magic, break log_block_size = 9 */
		memcpy(bad_img, img, img_sz);
		bad_img[1024 + 0x18] = 9u;
		CHECK(!rw_ext4_mount(bfs, mem_blk_read, &bdev));
		free(bfs);
		free(bad_img);
	}
	printf("PASS test_ext4_real_4k_extents (entries=%u, dir_size=%" PRIu64 ")\n", entry_cnt, dcur.dir_size);

	/* 2. Mount real legacy 1 KiB block indirect-mapped ext4 image (-O ^extent) */
	if (ext4_legacy_path != NULL && ext4_legacy_path[0] != '\0') {
		size_t lsz = 0;
		uint8_t *limg = load_file_bytes(ext4_legacy_path, &lsz);
		struct mem_blk_dev ldev = { .data = limg, .size = lsz };
		struct rw_ext4_fs *lfs = (struct rw_ext4_fs *)calloc(1, sizeof(*lfs));
		CHECK(lfs != NULL);
		CHECK(rw_ext4_mount(lfs, mem_blk_read, &ldev));
		CHECK(lfs->block_size == 1024u);
		CHECK(rw_ext4_lookup(lfs, "sensors/registry/registry/large_cal.bin", &st));
		CHECK(st.is_reg && st.size == 24576u);
		uint8_t *lbig = (uint8_t *)malloc(24576u);
		CHECK(lbig != NULL);
		CHECK(rw_ext4_read_file(lfs, st.ino, 0, lbig, 24576u, &got) == 0 && got == 24576u);
		for (size_t i = 0; i < 24576u; i++) {
			CHECK(lbig[i] == (uint8_t)((i * 37u + 11u) & 0xFFu));
		}
		free(lbig);
		free(lfs);
		free(limg);
		printf("PASS test_ext4_real_1k_indirect (24 KiB indirect blocks verified)\n");
	}

	/* 3. Virtual Registry VFS tests */
	struct rw_regfs *vfs = (struct rw_regfs *)calloc(1, sizeof(*vfs));
	CHECK(vfs != NULL);
	rw_regfs_init(vfs, fs);
	CHECK(vfs->persist_ok && vfs->json_count == 5u && vfs->persist_reg_files >= 153u);
	CHECK(strstr(vfs->json_lst, "pakala_bmi26x_0.json\n") != NULL);
	CHECK(strstr(vfs->json_lst, "pakala_stk3a7x_0.json\n") != NULL);
	CHECK(strstr(vfs->json_lst, "pakala_ak991x_0.json\n") != NULL);
	CHECK(strstr(vfs->json_lst, "pakala_default_sensors.json\n") != NULL);
	CHECK(strstr(vfs->json_lst, "sns_gyro_cal.json\n") != NULL);

	/* Verify stat on virtual .json matches parsed_file_list.csv mtime & size */
	struct rw_apps_std_stat vst;
	CHECK(rw_regfs_stat(vfs, "/vendor/etc/sensors/config/pakala_bmi26x_0.json", &vst) == 0);
	CHECK(vst.mtime == 1230768000LL && vst.size == 4321ULL);
	CHECK(rw_regfs_stat(vfs, "/vendor/etc/sensors/config/sns_gyro_cal.json", &vst) == 0);
	CHECK(vst.mtime == 1230768000LL);
	CHECK(rw_regfs_stat(vfs, "/mnt/vendor/persist/sensors/registry/registry/pakala_bmi26x_0.json.bmi26x_0", &vst) == 0);
	CHECK(vst.size > 50ULL);

	/* Verify RAM write overlay isolation including >15 KiB file (parsed_file_list.csv = 14931 B) */
	int32_t wfd = -1;
	uint32_t nwr = 0, nrd = 0;
	int32_t weof = 0;
	const char *ov_msg = "overlay_test_line\n";
	CHECK(rw_regfs_fopen(vfs, "/mnt/vendor/persist/sensors/registry/corrupted_file_list.csv", "w", &wfd) == 0);
	CHECK(rw_regfs_fwrite(vfs, wfd, (const uint8_t *)ov_msg, (uint32_t)strlen(ov_msg), &nwr, &weof) == 0);
	CHECK(nwr == strlen(ov_msg));
	CHECK(rw_regfs_fclose(vfs, wfd) == 0);
	uint8_t rbuf[64];
	memset(rbuf, 0, sizeof(rbuf));
	CHECK(rw_regfs_fopen(vfs, "/mnt/vendor/persist/sensors/registry/corrupted_file_list.csv", "r", &wfd) == 0);
	CHECK(rw_regfs_fread(vfs, wfd, rbuf, sizeof(rbuf), &nrd, &weof) == 0);
	CHECK(nrd == strlen(ov_msg) && weof == 1 && memcmp(rbuf, ov_msg, nrd) == 0);
	CHECK(rw_regfs_fclose(vfs, wfd) == 0);

	{
		static uint8_t ov_big[16384];
		static uint8_t ov_rd[16384];
		for (size_t i = 0; i < sizeof(ov_big); i++) ov_big[i] = (uint8_t)((i * 13u + 7u) & 0xFFu);
		CHECK(rw_regfs_fopen(vfs, "/mnt/vendor/persist/sensors/registry/parsed_file_list.csv", "w", &wfd) == 0);
		CHECK(rw_regfs_fwrite(vfs, wfd, ov_big, (uint32_t)sizeof(ov_big), &nwr, &weof) == 0);
		CHECK(nwr == sizeof(ov_big));
		CHECK(rw_regfs_fclose(vfs, wfd) == 0);
		CHECK(rw_regfs_fopen(vfs, "/mnt/vendor/persist/sensors/registry/parsed_file_list.csv", "r", &wfd) == 0);
		CHECK(rw_regfs_fread(vfs, wfd, ov_rd, (uint32_t)sizeof(ov_rd), &nrd, &weof) == 0);
		CHECK(nrd == sizeof(ov_big) && memcmp(ov_rd, ov_big, sizeof(ov_big)) == 0);
		CHECK(rw_regfs_fclose(vfs, wfd) == 0);
	}
	printf("PASS test_regfs_vfs (json=%u, reg_files=%u, 16 KiB RAM overlay isolated)\n",
	    vfs->json_count, vfs->persist_reg_files);

	/* 3b. Wave 9: Path normalization, fstempfile 120x rename stress (0 ENOSPC), LRU & open-fd protection */
	{
		char nbuf[192];
		rw_regfs_normalize_path("//mnt/vendor/persist//sensors/./registry/../registry/registry/foo", nbuf, sizeof(nbuf));
		CHECK(strcmp(nbuf, "/mnt/vendor/persist/sensors/registry/registry/foo") == 0);
		rw_regfs_normalize_path("/mnt/vendor/persist/sensors/registry/registry/registry/sns_node", nbuf, sizeof(nbuf));
		CHECK(strcmp(nbuf, "/mnt/vendor/persist/sensors/registry/registry/sns_node") == 0);
		rw_regfs_normalize_path("/mnt/vendor/persist/sensors/registry/registry/pakala_bmi26x_0.json.bmi26x_0", nbuf, sizeof(nbuf));
		CHECK(strcmp(nbuf, "/mnt/vendor/persist/sensors/registry/registry/pakala_bmi26x_0.json.bmi26x_0") == 0);
		rw_regfs_normalize_path("./sns_reg_config", nbuf, sizeof(nbuf));
		CHECK(strcmp(nbuf, "sns_reg_config") == 0);
		rw_regfs_normalize_path("/a/b/../../../etc/sensors/", nbuf, sizeof(nbuf));
		CHECK(strcmp(nbuf, "/etc/sensors") == 0);
		rw_regfs_normalize_path("/", nbuf, sizeof(nbuf));
		CHECK(strcmp(nbuf, "/") == 0);
		rw_regfs_normalize_path("", nbuf, sizeof(nbuf));
		CHECK(strcmp(nbuf, "") == 0);

		/* Hold an open overlay fd across 100+ fstempfile->target atomic renames to prove 0 ENOSPC & 0 corruption */
		int32_t hold_fd = -1;
		const char *hold_payload = "OPEN_FD_PINNED_PAYLOAD_WAVE9";
		CHECK(rw_regfs_fopen(vfs, "/mnt/vendor/persist/sensors/registry/hold_open.cal", "w", &hold_fd) == 0);
		CHECK(rw_regfs_fwrite(vfs, hold_fd, (const uint8_t *)hold_payload, (uint32_t)strlen(hold_payload), &nwr, &weof) == 0);
		CHECK(nwr == strlen(hold_payload));

		for (unsigned it = 0u; it < 120u; it++) {
			char dst[160];
			char body[64];
			int32_t tfd = -1;
			unsigned target_id = (it < 100u) ? it : (80u + (it - 100u)); /* 100 unique (in-place + LRU) + 20 resident overwrites (reclaim) */
			snprintf(dst, sizeof(dst), "/mnt/vendor/persist/sensors/registry/registry/cal_wave9_%u", target_id);
			snprintf(body, sizeof(body), "cal_payload_iter_%u\n", it);
			CHECK(rw_regfs_fopen(vfs, "/mnt/vendor/persist/sensors/registry/fstempfile", "w", &tfd) == 0);
			CHECK(rw_regfs_fwrite(vfs, tfd, (const uint8_t *)body, (uint32_t)strlen(body), &nwr, &weof) == 0);
			CHECK(nwr == strlen(body));
			CHECK(rw_regfs_fclose(vfs, tfd) == 0);
			CHECK(rw_regfs_rename(vfs, "/mnt/vendor/persist/sensors/registry/fstempfile", dst) == 0);

			/* Immediately verify renamed target reads back verbatim */
			uint8_t chk[64];
			memset(chk, 0, sizeof(chk));
			CHECK(rw_regfs_fopen(vfs, dst, "r", &tfd) == 0);
			CHECK(rw_regfs_fread(vfs, tfd, chk, sizeof(chk), &nrd, &weof) == 0);
			CHECK(nrd == strlen(body) && memcmp(chk, body, nrd) == 0);
			CHECK(rw_regfs_fclose(vfs, tfd) == 0);
		}
		CHECK(vfs->overlay_evicts > 0u);
		CHECK(vfs->overlay_reclaims > 0u);

		/* Verify open fd was never evicted or corrupted */
		uint8_t hold_rd[64];
		memset(hold_rd, 0, sizeof(hold_rd));
		CHECK(rw_regfs_fseek(vfs, hold_fd, 0, 0) == 0);
		CHECK(rw_regfs_fread(vfs, hold_fd, hold_rd, sizeof(hold_rd), &nrd, &weof) == 0);
		CHECK(nrd == strlen(hold_payload) && memcmp(hold_rd, hold_payload, nrd) == 0);
		CHECK(rw_regfs_fclose(vfs, hold_fd) == 0);

		/* Verify pinned parsed_file_list.csv survived 120-cycle LRU churn intact */
		CHECK(rw_regfs_stat(vfs, "/mnt/vendor/persist/sensors/registry/parsed_file_list.csv", &vst) == 0);
		CHECK(vst.size == 16384ULL);

		/* Verify remove on RAM-only file reclaims slot without tombstone leak */
		uint32_t reclaims_before = vfs->overlay_reclaims;
		CHECK(rw_regfs_remove(vfs, "/mnt/vendor/persist/sensors/registry/hold_open.cal") == 0);
		CHECK(vfs->overlay_reclaims == reclaims_before + 1u);
		CHECK(rw_regfs_stat(vfs, "/mnt/vendor/persist/sensors/registry/hold_open.cal", &vst) == RW_LIN_ENOENT);

		/* Verify remove on nonexistent path allocates zero tombstones */
		CHECK(rw_regfs_remove(vfs, "/mnt/vendor/persist/sensors/registry/never_existed.tmp") == 0);

		printf("PASS test_regfs_wave9_overlay (120x fstempfile->rename 0 ENOSPC, evicts=%u, reclaims=%u, path-norm OK)\n",
		    vfs->overlay_evicts, vfs->overlay_reclaims);
	}

	/* 4. FastRPC wire invoke buffer packing & unpacking */
	{
		uint8_t slot[16384];
		uint32_t arg_offs[4] = { 0 };
		size_t pkt_sz = 0;
		int32_t cid = 1;
		struct rw_frpc_arg a1[1] = { { .ptr = &cid, .len = sizeof(cid) } };
		uint64_t dma_base = (3ULL << 32) | 0xB9800000ULL;
		CHECK(rw_frpc_pack_invoke_buf(RW_FRPC_SCALARS(RW_FRPC_RMID_INIT_ATTACH, 1u, 0u),
		    a1, 1u, slot, sizeof(slot), dma_base, arg_offs, &pkt_sz) == 0);
		CHECK(pkt_sz == 4096u);
		CHECK(arg_offs[0] == 512u); /* align128(1*40 + 388 = 428) == 512 */
		CHECK((u64_le(slot + 0) & 0xFFFULL) == (arg_offs[0] & 0xFFFULL)); /* pv low12 == off low12 */
		CHECK(u64_le(slot + 8) == 4ULL); /* rpra[0].len */
		CHECK(u32_le(slot + 16) == 1u && u32_le(slot + 20) == 0u); /* list[0] = {1, 0} */
		CHECK(u64_le(slot + 24) == ((3ULL << 32) | 0xB9800000ULL)); /* pages[0].addr */
		CHECK(u64_le(slot + 32) == 4096ULL); /* pages[0].size */
		CHECK(u32_le(slot + arg_offs[0]) == 1u);

		/* Multi-arg (2 in, 2 out) pack + simulated DSP write + unpack */
		uint8_t in0[16] = { 1, 2, 3, 4 };
		uint8_t out0[16] = { 0 }, out1[256] = { 0 };
		struct rw_frpc_arg a4[4] = {
			{ in0, sizeof(in0) },
			{ NULL, 0u },
			{ out0, sizeof(out0) },
			{ out1, sizeof(out1) },
		};
		CHECK(rw_frpc_pack_invoke_buf(RW_FRPC_SCALARS(6u, 2u, 2u),
		    a4, 4u, slot, sizeof(slot), dma_base, arg_offs, &pkt_sz) == 0);
		CHECK(arg_offs[1] == 0u && arg_offs[2] > arg_offs[0] && arg_offs[3] > arg_offs[2]);
		/* Simulate DSP writing into out0 and out1 inside slot */
		slot[arg_offs[2] + 0] = 0xAAu;
		slot[arg_offs[3] + 255] = 0x55u;
		CHECK(rw_frpc_unpack_invoke_buf(RW_FRPC_SCALARS(6u, 2u, 2u), a4, 4u, slot, sizeof(slot), arg_offs));
		CHECK(out0[0] == 0xAAu && out1[255] == 0x55u);

		/* Misaligned dma_base and undersized slot must fail */
		CHECK(rw_frpc_pack_invoke_buf(RW_FRPC_SCALARS(0u, 1u, 0u), a1, 1u, slot, sizeof(slot),
		    dma_base + 128u, arg_offs, &pkt_sz) < 0);
		CHECK(rw_frpc_pack_invoke_buf(RW_FRPC_SCALARS(0u, 1u, 0u), a1, 1u, slot, 512u,
		    dma_base, arg_offs, &pkt_sz) < 0);
		printf("PASS test_fastrpc_wire_pack_unpack\n");
	}

	/* 5. Reverse-RPC Dispatcher end-to-end simulation (apps_remotectl + apps_std 0..36 + apps_mem + adspmsgd) */
	{
		struct rw_frpc_rev_stats rstats;
		memset(&rstats, 0, sizeof(rstats));
		uint8_t sbuf_in[2048], sbuf_out[4096];
		const uint8_t *optrs[8];
		uint32_t olens[8];
		size_t out_len = 0;

		/* 5a. apps_remotectl_open("apps_std") -> handle 0x10 */
		const char *mod_std = "apps_std";
		uint32_t pin_open[2] = { (uint32_t)strlen(mod_std) + 1u, 64u };
		const void *iptrs2[2] = { pin_open, mod_std };
		uint32_t ilens2[2] = { 8u, pin_open[0] };
		uint32_t olens2[2] = { 8u, 64u };
		size_t slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), iptrs2, ilens2, 2u, olens2, 2u);
		CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_REMOTECTL, RW_FRPC_SCALARS(0u, 2u, 2u),
		    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == 0);
		sbuf_unpack_resp(sbuf_out, out_len, 2u, optrs, olens);
		CHECK(u32_le(optrs[0]) == RW_FRPC_H_APPS_STD && u32_le(optrs[0] + 4) == 0u);

		/* 5b. apps_remotectl_open("libsns_registry_skel.so") -> dl_err = AEE_ENOSUCHMOD */
		const char *mod_unk = "libsns_registry_skel.so";
		pin_open[0] = (uint32_t)strlen(mod_unk) + 1u;
		iptrs2[1] = mod_unk; ilens2[1] = pin_open[0];
		slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), iptrs2, ilens2, 2u, olens2, 2u);
		CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_REMOTECTL, RW_FRPC_SCALARS(0u, 2u, 2u),
		    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == 0);
		sbuf_unpack_resp(sbuf_out, out_len, 2u, optrs, olens);
		CHECK(u32_le(optrs[0]) == 0u && u32_le(optrs[0] + 4) == RW_AEE_ENOSUCHMOD);
		CHECK(strcmp(rstats.last_unknown_mod, mod_unk) == 0);

		/* 5c. apps_std_fopen_with_env("ADSP_LIBRARY_PATH", ";", "sns_reg_config", "r") -> fread -> fclose */
		const char *s_env = "ADSP_LIBRARY_PATH", *s_del = ";", *s_cfg = "sns_reg_config", *s_mode = "r";
		uint32_t pin_fenv[4] = {
			(uint32_t)strlen(s_env) + 1u, (uint32_t)strlen(s_del) + 1u,
			(uint32_t)strlen(s_cfg) + 1u, (uint32_t)strlen(s_mode) + 1u
		};
		const void *iptrs5[5] = { pin_fenv, s_env, s_del, s_cfg, s_mode };
		uint32_t ilens5[5] = { 16u, pin_fenv[0], pin_fenv[1], pin_fenv[2], pin_fenv[3] };
		uint32_t olens1[1] = { 4u };
		slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), iptrs5, ilens5, 5u, olens1, 1u);
		CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(19u, 5u, 1u),
		    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == 0);
		sbuf_unpack_resp(sbuf_out, out_len, 1u, optrs, olens);
		uint32_t cfg_fd = u32_le(optrs[0]);
		CHECK(cfg_fd >= (uint32_t)RW_REGFS_FD_BASE);

		/* fread(cfg_fd, 256) */
		uint32_t pin_rd[2] = { cfg_fd, 256u };
		const void *iptrs1[1] = { pin_rd };
		uint32_t ilens1[1] = { 8u };
		uint32_t olens_rd[2] = { 8u, 256u };
		slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), iptrs1, ilens1, 1u, olens_rd, 2u);
		CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(4u, 1u, 2u),
		    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == 0);
		sbuf_unpack_resp(sbuf_out, out_len, 2u, optrs, olens);
		uint32_t got_cfg = u32_le(optrs[0]);
		CHECK(got_cfg > 20u && u32_le(optrs[0] + 4) == 1u);
		CHECK(strstr((const char *)optrs[1], "file=input=json.lst") != NULL);

		/* fclose(cfg_fd) */
		uint32_t pin_cl[1] = { cfg_fd };
		iptrs1[0] = pin_cl; ilens1[0] = 4u;
		slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), iptrs1, ilens1, 1u, NULL, 0u);
		CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(3u, 1u, 0u),
		    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == 0);

		/* 5d. apps_std_stat via extended method-31 trampoline (SC_METHOD == 31, primIn[0] == 31) */
		const char *s_bmi = "pakala_bmi26x_0.json";
		uint32_t pin_stat[2] = { 31u, (uint32_t)strlen(s_bmi) + 1u };
		const void *iptrs_st[2] = { pin_stat, s_bmi };
		uint32_t ilens_st[2] = { 8u, pin_stat[1] };
		uint32_t olens_st[1] = { 96u };
		slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), iptrs_st, ilens_st, 2u, olens_st, 1u);
		CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(31u, 2u, 1u),
		    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == 0);
		sbuf_unpack_resp(sbuf_out, out_len, 1u, optrs, olens);
		CHECK(olens[0] == 96u);
		CHECK(u64_le(optrs[0] + 40) == 4321ULL);        /* size */
		CHECK(u64_le(optrs[0] + 64) == 1230768000ULL);  /* mtime */

		/* 5e. apps_std_fileExists -> 1 for existing, 0 for missing */
		const char *s_ex = "/mnt/vendor/persist/sensors/registry/registry/pakala_bmi26x_0.json.bmi26x_0";
		uint32_t pin_ex[1] = { (uint32_t)strlen(s_ex) + 1u };
		const void *iptrs_ex[2] = { pin_ex, s_ex };
		uint32_t ilens_ex[2] = { 4u, pin_ex[0] };
		uint32_t olens_ex[1] = { 1u };
		slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), iptrs_ex, ilens_ex, 2u, olens_ex, 1u);
		CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(22u, 2u, 1u),
		    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == 0);
		sbuf_unpack_resp(sbuf_out, out_len, 1u, optrs, olens);
		CHECK(optrs[0][0] == 1u);

		/* 5f. apps_std_opendir / readdir / closedir on /mnt/vendor/persist/sensors/registry/registry */
		const char *s_dir = "/mnt/vendor/persist/sensors/registry/registry";
		uint32_t pin_od[1] = { (uint32_t)strlen(s_dir) + 1u };
		const void *iptrs_od[2] = { pin_od, s_dir };
		uint32_t ilens_od[2] = { 4u, pin_od[0] };
		uint32_t olens_od[1] = { 8u };
		slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), iptrs_od, ilens_od, 2u, olens_od, 1u);
		CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(26u, 2u, 1u),
		    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == 0);
		sbuf_unpack_resp(sbuf_out, out_len, 1u, optrs, olens);
		uint64_t dh = u64_le(optrs[0]);
		CHECK(dh != 0ULL);

		unsigned rpc_dir_cnt = 0;
		for (;;) {
			uint8_t pin_dh[8];
			for (int b = 0; b < 8; b++) pin_dh[b] = (uint8_t)(dh >> (b * 8));
			const void *iptrs_rd[1] = { pin_dh };
			uint32_t ilens_rd[1] = { 8u };
			uint32_t olens_re[1] = { 264u };
			slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), iptrs_rd, ilens_rd, 1u, olens_re, 1u);
			CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(28u, 1u, 1u),
			    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == 0);
			sbuf_unpack_resp(sbuf_out, out_len, 1u, optrs, olens);
			if (u32_le(optrs[0] + 260) != 0u) {
				break;
			}
			rpc_dir_cnt++;
			CHECK(rpc_dir_cnt < 500u);
		}
		CHECK(rpc_dir_cnt >= 155u);
		{
			uint8_t pin_dh[8];
			for (int b = 0; b < 8; b++) pin_dh[b] = (uint8_t)(dh >> (b * 8));
			const void *iptrs_cd[1] = { pin_dh };
			uint32_t ilens_cd[1] = { 8u };
			slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), iptrs_cd, ilens_cd, 1u, NULL, 0u);
			CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(27u, 1u, 0u),
			    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == 0);
		}

		/* 5g. apps_std_getenv + apps_mem (EUNSUPPORTED) + adspmsgd (0) */
		const char *s_gn = "ADSP_LIBRARY_PATH";
		uint32_t pin_gn[2] = { (uint32_t)strlen(s_gn) + 1u, 256u };
		const void *iptrs_gn[2] = { pin_gn, s_gn };
		uint32_t ilens_gn[2] = { 8u, pin_gn[0] };
		uint32_t olens_gn[2] = { 4u, 256u };
		slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), iptrs_gn, ilens_gn, 2u, olens_gn, 2u);
		CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(16u, 2u, 2u),
		    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == 0);
		sbuf_unpack_resp(sbuf_out, out_len, 2u, optrs, olens);
		CHECK(strstr((const char *)optrs[1], "/vendor/etc/sensors") != NULL);

		/* Wave-18: optional DSP .so probe misses (e.g. sns_tppe.so) return exact ENOENT, keep rev_err_cnt == 0,
		 * record the clean requested name in last_miss, and increment so_miss instead of registry open_err;
		 * genuine non-.so registry misses still increment open_err ONCE (not 5x). */
		CHECK(rstats.rev_err_cnt == 0u);
		{
			uint32_t oerr_before = vfs->open_err;
			uint32_t som_before = vfs->so_miss;
			const char *s_tppe = "sns_tppe.so";
			pin_fenv[2] = (uint32_t)strlen(s_tppe) + 1u;
			iptrs5[3] = s_tppe; ilens5[3] = pin_fenv[2];
			slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), iptrs5, ilens5, 5u, olens1, 1u);
			CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(19u, 5u, 1u),
			    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == RW_LIN_ENOENT);
			CHECK(rstats.rev_err_cnt == 0u);
			CHECK(vfs->open_err == oerr_before);
			CHECK(vfs->so_miss == som_before + 1u);
			CHECK(strcmp(vfs->last_miss, "sns_tppe.so") == 0);

			/* Absolute persist .so miss via fopen (mid=0) also classifies into so_miss, not open_err */
			const char *s_abs_so = "/mnt/vendor/persist/sensors/registry/sns_tppe.so";
			const char *s_rmode = "r";
			uint32_t pin_so0[2] = { (uint32_t)strlen(s_abs_so) + 1u, (uint32_t)strlen(s_rmode) + 1u };
			const void *ip_so0[3] = { pin_so0, s_abs_so, s_rmode };
			uint32_t il_so0[3] = { 8u, pin_so0[0], pin_so0[1] };
			slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), ip_so0, il_so0, 3u, olens1, 1u);
			CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(0u, 3u, 1u),
			    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == RW_LIN_ENOENT);
			CHECK(vfs->open_err == oerr_before);
			CHECK(vfs->so_miss == som_before + 2u);

			/* Genuine non-.so missing registry file MUST still increment open_err ONCE (fail-visible) */
			const char *s_miss_reg = "missing_reg_node_w18";
			pin_fenv[2] = (uint32_t)strlen(s_miss_reg) + 1u;
			iptrs5[3] = s_miss_reg; ilens5[3] = pin_fenv[2];
			slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), iptrs5, ilens5, 5u, olens1, 1u);
			CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(19u, 5u, 1u),
			    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == RW_LIN_ENOENT);
			CHECK(vfs->open_err == oerr_before + 1u);
			CHECK(vfs->so_miss == som_before + 2u);
			CHECK(strcmp(vfs->last_miss, "missing_reg_node_w18") == 0);

			/* /vendor/etc/sensors/config/sns_reg_config virtual alias succeeds with 0 open_err,
			 * while /mnt/vendor/persist/sensors/registry/sns_reg_config is NEVER aliased to vendor cfg */
			oerr_before = vfs->open_err;
			int32_t vcfg_fd = -1;
			CHECK(rw_regfs_fopen(vfs, "/vendor/etc/sensors/config/sns_reg_config", "r", &vcfg_fd) == 0);
			CHECK(vcfg_fd >= RW_REGFS_FD_BASE && vfs->open_err == oerr_before);
			CHECK(rw_regfs_fclose(vfs, vcfg_fd) == 0);
			CHECK(rw_regfs_fopen(vfs, "/mnt/vendor/persist/sensors/registry/sns_reg_config", "r", &vcfg_fd) == RW_LIN_ENOENT);
			CHECK(vfs->open_err == oerr_before + 1u);

			/* Bare registry node found in kRegSearchDirs[3] must incur ZERO open_err inflation */
			oerr_before = vfs->open_err;
			const char *s_regnode = "pakala_bmi26x_0.json.bmi26x_0";
			pin_fenv[2] = (uint32_t)strlen(s_regnode) + 1u;
			iptrs5[3] = s_regnode; ilens5[3] = pin_fenv[2];
			slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), iptrs5, ilens5, 5u, olens1, 1u);
			CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(19u, 5u, 1u),
			    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == 0);
			sbuf_unpack_resp(sbuf_out, out_len, 1u, optrs, olens);
			uint32_t reg_fd = u32_le(optrs[0]);
			CHECK(reg_fd >= (uint32_t)RW_REGFS_FD_BASE);
			CHECK(vfs->open_err == oerr_before);
			uint32_t pin_cl2[1] = { reg_fd };
			iptrs1[0] = pin_cl2; ilens1[0] = 4u;
			slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), iptrs1, ilens1, 1u, NULL, 0u);
			CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(3u, 1u, 0u),
			    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == 0);

			/* 64x apps_std_frename (ext_mid=33) over reverse-RPC on fstempfile -> 0 ENOSPC, 0 rerr */
			const char *s_tmp = "/mnt/vendor/persist/sensors/registry/fstempfile";
			const char *s_wmode = "w";
			for (unsigned r = 0u; r < 64u; r++) {
				char rdst[160];
				snprintf(rdst, sizeof(rdst), "/mnt/vendor/persist/sensors/registry/registry/rpc_cal_%u", r);
				uint32_t pin_fo[2] = { (uint32_t)strlen(s_tmp) + 1u, (uint32_t)strlen(s_wmode) + 1u };
				const void *ip_fo[3] = { pin_fo, s_tmp, s_wmode };
				uint32_t il_fo[3] = { 8u, pin_fo[0], pin_fo[1] };
				slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), ip_fo, il_fo, 3u, olens1, 1u);
				CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(0u, 3u, 1u),
				    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == 0);
				sbuf_unpack_resp(sbuf_out, out_len, 1u, optrs, olens);
				uint32_t tfd = u32_le(optrs[0]);
				uint32_t pin_tc[1] = { tfd };
				iptrs1[0] = pin_tc; ilens1[0] = 4u;
				slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), iptrs1, ilens1, 1u, NULL, 0u);
				CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(3u, 1u, 0u),
				    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == 0);

				uint32_t pin_rn[3] = { 33u, (uint32_t)strlen(s_tmp) + 1u, (uint32_t)strlen(rdst) + 1u };
				const void *ip_rn[3] = { pin_rn, s_tmp, rdst };
				uint32_t il_rn[3] = { 12u, pin_rn[1], pin_rn[2] };
				slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), ip_rn, il_rn, 3u, NULL, 0u);
				CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(31u, 3u, 0u),
				    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == 0);
			}
			CHECK(rstats.rev_err_cnt == 0u);
		}
		const char *s_oem = "oemconfig.so";
		pin_fenv[2] = (uint32_t)strlen(s_oem) + 1u;
		iptrs5[3] = s_oem; ilens5[3] = pin_fenv[2];
		slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), iptrs5, ilens5, 5u, olens1, 1u);
		CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(19u, 5u, 1u),
		    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == RW_LIN_ENOENT);
		CHECK(rstats.rev_err_cnt == 0u);

		/* Wave-17: apps_std ext_mid 34/35/36 (0x24 fopen_with_env_fd):
		 *   - Missing RO .so -> ENOENT immediately (0 rerr, 0 stat_err/open_err inflation)
		 *   - Existing file  -> AEE_EUNSUPPORTED fallback to fopen/fread (0 rerr, fd_fallback_cnt++)
		 *   - Malformed / unknown ext_mid 37 -> fail-closed rev_err_cnt++ */
		{
			uint32_t st_err_before = vfs->stat_err;
			uint32_t op_err_before = vfs->open_err;
			uint32_t fb_before = rstats.fd_fallback_cnt;
			uint32_t olens_fd[1] = { 8u };
			const char *s_env = "ADSP_LIBRARY_PATH";
			const char *s_del = ";";
			const char *s_rmode = "r";
			const char *s_miss = "sns_tppe.so";
			const char *s_hit = "pakala_bmi26x_0.json.bmi26x_0";

			/* 1. ext_mid=36 (0x24) missing RO .so -> ENOENT, rerr=0 */
			uint32_t pin_e36[5] = {
				36u, (uint32_t)strlen(s_env) + 1u, (uint32_t)strlen(s_del) + 1u,
				(uint32_t)strlen(s_miss) + 1u, (uint32_t)strlen(s_rmode) + 1u
			};
			const void *ip_e36[5] = { pin_e36, s_env, s_del, s_miss, s_rmode };
			uint32_t il_e36[5] = { 20u, pin_e36[1], pin_e36[2], pin_e36[3], pin_e36[4] };
			slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), ip_e36, il_e36, 5u, olens_fd, 1u);
			CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(31u, 5u, 1u),
			    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == RW_LIN_ENOENT);
			CHECK(rstats.rev_err_cnt == 0u && vfs->stat_err == st_err_before && vfs->open_err == op_err_before);

			/* 2. ext_mid=36 (0x24) existing persist node -> AEE_EUNSUPPORTED fallback, rerr=0, fd_fallback++ */
			pin_e36[3] = (uint32_t)strlen(s_hit) + 1u;
			ip_e36[3] = s_hit; il_e36[3] = pin_e36[3];
			slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), ip_e36, il_e36, 5u, olens_fd, 1u);
			CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(31u, 5u, 1u),
			    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == RW_AEE_EUNSUPPORTED);
			CHECK(rstats.rev_err_cnt == 0u && rstats.fd_fallback_cnt == fb_before + 1u);

			/* 3. ext_mid=34 (fopen_fd) missing vs existing -> ENOENT vs AEE_EUNSUPPORTED, rerr=0 */
			uint32_t pin_e34[3] = { 34u, (uint32_t)strlen(s_miss) + 1u, (uint32_t)strlen(s_rmode) + 1u };
			const void *ip_e34[3] = { pin_e34, s_miss, s_rmode };
			uint32_t il_e34[3] = { 12u, pin_e34[1], pin_e34[2] };
			slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), ip_e34, il_e34, 3u, olens_fd, 1u);
			CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(31u, 3u, 1u),
			    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == RW_LIN_ENOENT);
			CHECK(rstats.rev_err_cnt == 0u);

			const char *s_abs = "/mnt/vendor/persist/sensors/registry/registry/pakala_bmi26x_0.json.bmi26x_0";
			pin_e34[1] = (uint32_t)strlen(s_abs) + 1u;
			ip_e34[1] = s_abs; il_e34[1] = pin_e34[1];
			slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), ip_e34, il_e34, 3u, olens_fd, 1u);
			CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(31u, 3u, 1u),
			    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == RW_AEE_EUNSUPPORTED);
			CHECK(rstats.rev_err_cnt == 0u && rstats.fd_fallback_cnt == fb_before + 2u);

			/* 4. Malformed ext_mid=36 (short primIn) & unknown ext_mid=37 -> fail-closed rerr++ */
			uint32_t pin_bad36[2] = { 36u, 0u };
			const void *ip_b36[5] = { pin_bad36, s_env, s_del, s_hit, s_rmode };
			uint32_t il_b36[5] = { 8u, pin_e36[1], pin_e36[2], pin_e36[3], pin_e36[4] };
			slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), ip_b36, il_b36, 5u, olens_fd, 1u);
			CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(31u, 5u, 1u),
			    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == RW_AEE_EBADPARM);
			CHECK(rstats.rev_err_cnt == 1u && rstats.last_err_mid == 36u && rstats.last_err_rc == RW_AEE_EBADPARM);

			uint32_t pin_e37[1] = { 37u };
			const void *ip_e37[1] = { pin_e37 };
			uint32_t il_e37[1] = { 4u };
			slen = sbuf_pack_req(sbuf_in, sizeof(sbuf_in), ip_e37, il_e37, 1u, NULL, 0u);
			CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_STD, RW_FRPC_SCALARS(31u, 1u, 0u),
			    sbuf_in, slen, sbuf_out, sizeof(sbuf_out), &out_len) == RW_AEE_EUNSUPPORTED);
			CHECK(rstats.rev_err_cnt == 2u && rstats.last_err_mid == 37u);
			/* Reset rev_err_cnt back to 0 for existing apps_mem check below */
			rstats.rev_err_cnt = 0u;
		}

		CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_APPS_MEM, 0u,
		    sbuf_in, 0u, sbuf_out, sizeof(sbuf_out), &out_len) == RW_AEE_EUNSUPPORTED);
		CHECK(rstats.rev_err_cnt == 1u && rstats.last_err_handle == RW_FRPC_H_APPS_MEM &&
		    rstats.last_err_rc == RW_AEE_EUNSUPPORTED);
		CHECK(rw_frpc_dispatch_rev(vfs, &rstats, RW_FRPC_H_ADSPMSGD, 0u,
		    sbuf_in, 0u, sbuf_out, sizeof(sbuf_out), &out_len) == 0);

		/* 5h. Adversarial reverse-RPC fuzzing (600 malformed buffers across all handles & methods 0..36) */
		uint64_t rng = 0xCAFEFACE12345678ULL;
		uint8_t fbuf[384];
		static const uint32_t kHandles[5] = {
			RW_FRPC_H_REMOTECTL, RW_FRPC_H_APPS_STD, RW_FRPC_H_APPS_MEM, RW_FRPC_H_ADSPMSGD, 0x99u
		};
		for (unsigned it = 0; it < 600u; it++) {
			rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
			size_t flen = (size_t)(rng % sizeof(fbuf));
			for (size_t j = 0; j < flen; j++) {
				rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
				fbuf[j] = (uint8_t)rng;
			}
			uint32_t fh = kHandles[it % 5u];
			uint32_t fmid = it % 32u;
			uint32_t fin = (uint32_t)((rng >> 8) % 6u);
			uint32_t fout = (uint32_t)((rng >> 16) % 4u);
			uint32_t fsc = RW_FRPC_SCALARS(fmid, fin, fout);
			(void)rw_frpc_dispatch_rev(vfs, &rstats, fh, fsc, fbuf, flen, sbuf_out, sizeof(sbuf_out), &out_len);
		}
		printf("PASS test_fastrpc_rev_dispatch (rpc_dir=%u, rev=%u, +600 fuzz cases ASan+UBSan clean)\n",
		    rpc_dir_cnt, rstats.rev_total);
	}

	free(vfs);
	free(fs);
	free(img);
}

static void
test_wave14_als_ramp_and_prox_fsm(void)
{
	/* 1. Exact DBV <-> millinits consistency & strict monotonicity across low..high brightness */
	CHECK(rw_als_dbv_to_millinits(0u) == 0u);
	CHECK(rw_als_dbv_to_millinits(16u) == 5000u);
	CHECK(rw_als_dbv_to_millinits(3515u) == 400000u);
	uint32_t prev_mn = rw_als_dbv_to_millinits(16u);
	for (uint32_t dbv = 17u; dbv <= 3515u; dbv++) {
		uint32_t mn = rw_als_dbv_to_millinits(dbv);
		CHECK(mn > prev_mn);
		CHECK((mn - prev_mn) == 112u || (mn - prev_mn) == 113u);
		prev_mn = mn;
	}

	/* 2. Smooth perceptual ALS auto-BL ramp: brighten 25k -> 310k, dim 230k -> 25k & 25k -> 5k */
	CHECK(rw_als_ramp_step_millinits(0u, 110000u) == 110000u);
	CHECK(rw_als_ramp_step_millinits(50000u, 50000u) == 50000u);
	CHECK(rw_als_ramp_step_millinits(50000u, 51200u) == 51200u); /* <= 1.5 nit snap */

	uint32_t cur = 25000u;
	unsigned up_steps = 0u;
	while (cur != 310000u && up_steps < 32u) {
		uint32_t next = rw_als_ramp_step_millinits(cur, 310000u);
		CHECK(next > cur && next <= 310000u);
		CHECK((next - cur) <= 60000u);
		cur = next;
		up_steps++;
	}
	CHECK(cur == 310000u && up_steps >= 6u && up_steps <= 12u);

	cur = 230000u;
	unsigned dn_steps = 0u;
	while (cur != 25000u && dn_steps < 32u) {
		uint32_t next = rw_als_ramp_step_millinits(cur, 25000u);
		CHECK(next < cur && next >= 25000u);
		CHECK((cur - next) <= 60000u);
		cur = next;
		dn_steps++;
	}
	CHECK(cur == 25000u && dn_steps >= 4u && dn_steps <= 10u);

	/* Low-brightness dim 25k -> 5k strictly monotonic, zero overshoot */
	cur = 25000u;
	unsigned low_steps = 0u;
	while (cur != 5000u && low_steps < 16u) {
		uint32_t next = rw_als_ramp_step_millinits(cur, 5000u);
		CHECK(next < cur && next >= 5000u);
		cur = next;
		low_steps++;
	}
	CHECK(cur == 5000u && low_steps >= 3u && low_steps <= 6u);

	/* 3. Atomic 23G90 proximity refcount & dark-wake FSM (active <-> pocket <-> dark standby) */
	uint32_t refs = 0u;
	bool wd = false;
	uint64_t lp = 0ULL;
	/* Dark screen + bright-only pocket acquire -> MUST stay 0 refs (0 wakeups, dark sub=0x0) */
	CHECK(!rw_sensors_prox_ctl_apply(1u, 0u, true, &refs, &wd, &lp, 1000ULL));
	CHECK(refs == 0u && !wd);
	CHECK(!rw_sensors_prox_ctl_apply(2u, 0u, true, &refs, &wd, &lp, 1100ULL));
	CHECK(refs == 0u && !wd);

	/* Bright screen: acquire active call (wd=1) -> atomic switch to pocket (wd=0) in ONE enable=2! */
	CHECK(rw_sensors_prox_ctl_apply(1u, 1u, false, &refs, &wd, &lp, 2000ULL));
	CHECK(refs == 1u && wd && lp == 2000ULL);
	CHECK(rw_sensors_prox_ctl_apply(2u, 0u, false, &refs, &wd, &lp, 2100ULL));
	CHECK(refs == 1u && !wd && lp == 2100ULL);
	/* Switch back pocket (wd=0) -> active (wd=1) atomically */
	CHECK(rw_sensors_prox_ctl_apply(2u, 1u, false, &refs, &wd, &lp, 2200ULL));
	CHECK(refs == 1u && wd && lp == 2200ULL);
	/* Active call survives panel_dark=true so ear-away wakes display! */
	CHECK(!rw_sensors_prox_ctl_apply(2u, 1u, true, &refs, &wd, &lp, 2500ULL));
	CHECK(refs == 1u && wd && rw_sensors_want_prox(true, true, false, refs, wd));
	/* Call ends while panel_dark=true (switches to pocket wd=0) -> cleanly releases to 0 refs! */
	CHECK(rw_sensors_prox_ctl_apply(2u, 0u, true, &refs, &wd, &lp, 2600ULL));
	CHECK(refs == 0u && !wd && !rw_sensors_want_prox(true, true, false, refs, wd));

	/* Multi-client protection: 2 concurrent clients, pocket keepalive does NOT clobber active call's wd=1 */
	CHECK(rw_sensors_prox_ctl_apply(1u, 1u, false, &refs, &wd, &lp, 3000ULL));
	CHECK(rw_sensors_prox_ctl_apply(1u, 0u, false, &refs, &wd, &lp, 3050ULL));
	CHECK(refs == 2u && wd);
	CHECK(!rw_sensors_prox_ctl_apply(2u, 0u, false, &refs, &wd, &lp, 3100ULL));
	CHECK(refs == 2u && wd);
	CHECK(rw_sensors_prox_ctl_apply(0u, 0u, false, &refs, &wd, &lp, 3200ULL));
	CHECK(refs == 1u && wd);
	CHECK(rw_sensors_prox_ctl_apply(0u, 0u, false, &refs, &wd, &lp, 3300ULL));
	CHECK(refs == 0u && !wd);

	/* 4. ON-CHANGE proximity deduplicator: first post-subscribe always emits, duplicates dropped, edges immediate */
	CHECK(rw_sensors_prox_should_emit(false, 0, 0) == true);
	CHECK(rw_sensors_prox_should_emit(false, 0, 1) == true);
	CHECK(rw_sensors_prox_should_emit(false, 1, 1) == true);
	CHECK(rw_sensors_prox_should_emit(true,  0, 0) == false);
	CHECK(rw_sensors_prox_should_emit(true,  1, 1) == false);
	CHECK(rw_sensors_prox_should_emit(true,  0, 1) == true);
	CHECK(rw_sensors_prox_should_emit(true,  1, 0) == true);
	printf("PASS test_wave14_als_ramp_and_prox_fsm (DBV bijection, smooth ALS ramp, atomic prox FSM, dedup)\n");
}

static void
test_wave17_qsh_resampler_and_batching(void)
{
	/* 1. NX789J bmi26x (3 high ODRs: 100/200/400 Hz) triggers inline QSH resampler for 20..25 Hz,
	 *    and bypasses resampler for native 100..200 Hz ARKit/Camera VIO streams */
	struct rw_ssc_attr_info bmi_nx;
	memset(&bmi_nx, 0, sizeof(bmi_nx));
	bmi_nx.rate_count = 3u;
	bmi_nx.rates_milli_hz[0] = 100000u;
	bmi_nx.rates_milli_hz[1] = 200000u;
	bmi_nx.rates_milli_hz[2] = 400000u;
	CHECK(rw_ssc_pick_accel_high_rate_milli_hz(&bmi_nx, 20u) == 20000u);
	CHECK(rw_ssc_accel_needs_resampler(&bmi_nx, 20000u) == true);
	CHECK(rw_ssc_accel_needs_resampler(&bmi_nx, 25000u) == true);
	CHECK(rw_ssc_accel_needs_resampler(&bmi_nx, 94999u) == true);
	CHECK(rw_ssc_accel_needs_resampler(&bmi_nx, 95000u) == false);
	CHECK(rw_ssc_accel_needs_resampler(&bmi_nx, 100000u) == false);
	CHECK(rw_ssc_accel_needs_resampler(&bmi_nx, 200000u) == false);

	/* Multi-ODR IMU (13/26/52/104/208 Hz) runs natively without resampler */
	struct rw_ssc_attr_info imu_low;
	memset(&imu_low, 0, sizeof(imu_low));
	imu_low.rate_count = 5u;
	imu_low.rates_milli_hz[0] = 13000u;
	imu_low.rates_milli_hz[1] = 26000u;
	imu_low.rates_milli_hz[2] = 52000u;
	imu_low.rates_milli_hz[3] = 104000u;
	imu_low.rates_milli_hz[4] = 208000u;
	CHECK(rw_ssc_accel_needs_resampler(&imu_low, 26000u) == false);
	CHECK(rw_ssc_accel_needs_resampler(&imu_low, 20000u) == false);
	CHECK(rw_ssc_accel_needs_resampler(NULL, 20000u) == false);
	struct rw_ssc_attr_info empty_attr;
	memset(&empty_attr, 0, sizeof(empty_attr));
	CHECK(rw_ssc_accel_needs_resampler(&empty_attr, 20000u) == false);

	/* 2. Batching policy: 250 ms bright-idle accel (4 Hz AP wakeups), 0 us with any IMU client / raw_dev / >25 Hz;
	 *    1000 ms ON_CHANGE ALS (<=1 Hz AP wakeups); 0 us for real-time gyro/mag/prox */
	CHECK(rw_sensors_pick_batch_period_us(RW_SENSOR_ACCEL, 20u, RW_SENSOR_EN_DEFAULT_STAGE2, 0u) == 250000u);
	CHECK(rw_sensors_pick_batch_period_us(RW_SENSOR_ACCEL, 25u, RW_SENSOR_EN_DEFAULT_STAGE2, 0u) == 250000u);
	CHECK(rw_sensors_pick_batch_period_us(RW_SENSOR_ACCEL, 20u, RW_SENSOR_EN_DEFAULT_STAGE2, 1u) == 0u);
	CHECK(rw_sensors_pick_batch_period_us(RW_SENSOR_ACCEL, 100u, RW_SENSOR_EN_DEFAULT_STAGE2, 1u) == 0u);
	CHECK(rw_sensors_pick_batch_period_us(RW_SENSOR_ACCEL, 200u, RW_SENSOR_EN_DEFAULT_STAGE2, 0u) == 0u);
	CHECK(rw_sensors_pick_batch_period_us(RW_SENSOR_ACCEL, 20u,
	    RW_SENSOR_EN_DEFAULT_STAGE2 | RW_SENSOR_EN_RAW_ACCEL_DEV, 0u) == 0u);
	CHECK(rw_sensors_pick_batch_period_us(RW_SENSOR_ALS, 0u, RW_SENSOR_EN_DEFAULT_STAGE2, 0u) == 1000000u);
	CHECK(rw_sensors_pick_batch_period_us(RW_SENSOR_ALS, 0u, RW_SENSOR_EN_AUTO_BL_OPTIN, 0u) == 1000000u);
	CHECK(rw_sensors_pick_batch_period_us(RW_SENSOR_GYRO, 200u, RW_SENSOR_EN_DEFAULT_STAGE2, 1u) == 0u);
	CHECK(rw_sensors_pick_batch_period_us(RW_SENSOR_MAG, 50u, RW_SENSOR_EN_DEFAULT_STAGE2, 1u) == 0u);
	CHECK(rw_sensors_pick_batch_period_us(RW_SENSOR_PROX, 0u, RW_SENSOR_EN_DEFAULT_STAGE2, 1u) == 0u);

	/* 3. SNS_STD_MSGID_SNS_STD_RESAMPLER_CONFIG_EVENT (133) decoder + boundary fuzz */
	uint8_t cfg_ok[5] = { 0x0du, 0x00u, 0x00u, 0xa0u, 0x41u }; /* field 1 fixed32 = 20.0f */
	uint32_t rmhz = 0u;
	CHECK(rw_ssc_pb_decode_resampler_cfg_event(cfg_ok, sizeof(cfg_ok), &rmhz) && rmhz == 20000u);
	uint8_t cfg_nan[5] = { 0x0du, 0x00u, 0x00u, 0xc0u, 0x7fu }; /* NaN */
	CHECK(!rw_ssc_pb_decode_resampler_cfg_event(cfg_nan, sizeof(cfg_nan), &rmhz));
	uint8_t cfg_trunc[3] = { 0x0du, 0x00u, 0x00u };
	CHECK(!rw_ssc_pb_decode_resampler_cfg_event(cfg_trunc, sizeof(cfg_trunc), &rmhz));
	CHECK(!rw_ssc_pb_decode_resampler_cfg_event(NULL, 5u, &rmhz));
	CHECK(!rw_ssc_pb_decode_resampler_cfg_event(cfg_ok, 0u, &rmhz));
	uint64_t rng = 0x1717A5A5F00DBABEuLL;
	uint8_t fz[48];
	for (unsigned i = 0u; i < 5000u; i++) {
		rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
		size_t flen = (size_t)(rng % sizeof(fz));
		for (size_t k = 0u; k < flen; k++) {
			rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
			fz[k] = (uint8_t)rng;
		}
		(void)rw_ssc_pb_decode_resampler_cfg_event(fz, flen, &rmhz);
	}

	/* 4. Buffer overflow boundary checks on _ex encoders */
	struct rw_ssc_suid uid = { 0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL };
	uint8_t tiny[16];
	CHECK(rw_ssc_pb_encode_enable_continuous_ex(uid, 20000u, 250000u, 500000u, true, 0u, true, tiny, sizeof(tiny)) < 0);
	CHECK(rw_ssc_pb_encode_enable_onchange_ex(uid, 1000000u, 2000000u, tiny, sizeof(tiny)) < 0);
	printf("PASS test_wave17_qsh_resampler_and_batching (bmi26x 100->20Hz resampler, 250ms/1000ms batching, 5k cfg fuzz)\n");
}

static void
test_wave18_orient_flat_arkit_jitter(void)
{
	/* 1. Cold-boot flat posture initialization (exact v58-wave24 live accel_mg=(-19,36,-1009)) */
	struct rw_orient_fsm fsm;
	uint32_t o = 0u;
	rw_orient_fsm_init(&fsm);
	CHECK(fsm.current == RW_ORIENT_UNKNOWN && fsm.flat_posture == RW_ORIENT_FLAT_NONE);
	/* Must debounce across >= 4 samples AND >= 300 ms even when flat */
	CHECK(!rw_orient_fsm_update(&fsm, -19, 36, -1009, 1000ULL, &o));
	CHECK(fsm.current == RW_ORIENT_UNKNOWN && fsm.flat_posture == RW_ORIENT_FLAT_NEG_Z);
	CHECK(!rw_orient_fsm_update(&fsm, -19, 36, -1009, 1100ULL, &o));
	CHECK(!rw_orient_fsm_update(&fsm, -19, 36, -1009, 1200ULL, &o));
	CHECK(!rw_orient_fsm_update(&fsm, -19, 36, -1009, 1299ULL, &o)); /* < 300 ms */
	CHECK(fsm.current == RW_ORIENT_UNKNOWN);
	CHECK(rw_orient_fsm_update(&fsm, -19, 36, -1009, 1300ULL, &o));  /* >= 300 ms & >= 4 samples */
	CHECK(o == RW_ORIENT_PORTRAIT && fsm.current == RW_ORIENT_PORTRAIT && fsm.transitions == 1u);
	CHECK(fsm.flat_posture == RW_ORIENT_FLAT_NEG_Z);

	/* 2. Cold-boot flat face-up (+Z) also bootstraps cleanly to Portrait */
	rw_orient_fsm_init(&fsm);
	CHECK(!rw_orient_fsm_update(&fsm, 12, 45, 998, 2000ULL, &o));
	CHECK(fsm.flat_posture == RW_ORIENT_FLAT_POS_Z);
	CHECK(!rw_orient_fsm_update(&fsm, 12, 45, 998, 2100ULL, &o));
	CHECK(!rw_orient_fsm_update(&fsm, 12, 45, 998, 2200ULL, &o));
	CHECK(rw_orient_fsm_update(&fsm, 12, 45, 998, 2300ULL, &o));
	CHECK(o == RW_ORIENT_PORTRAIT && fsm.current == RW_ORIENT_PORTRAIT && fsm.transitions == 1u);

	/* 3. Cold-boot flat interrupted by pickup into LandscapeLeft -> zero Portrait flash */
	rw_orient_fsm_init(&fsm);
	CHECK(!rw_orient_fsm_update(&fsm, -19, 36, -1009, 3000ULL, &o));
	CHECK(!rw_orient_fsm_update(&fsm, -19, 36, -1009, 3100ULL, &o));
	CHECK(!rw_orient_fsm_update(&fsm, 990, 0, 100, 3150ULL, &o)); /* cancels flat pending */
	CHECK(fsm.current == RW_ORIENT_UNKNOWN && fsm.flat_posture == RW_ORIENT_FLAT_NONE);
	CHECK(!rw_orient_fsm_update(&fsm, 990, 0, 100, 3250ULL, &o));
	CHECK(!rw_orient_fsm_update(&fsm, 990, 0, 100, 3350ULL, &o));
	CHECK(rw_orient_fsm_update(&fsm, 990, 0, 100, 3450ULL, &o));
	CHECK(o == RW_ORIENT_LANDSCAPE_LEFT && fsm.current == RW_ORIENT_LANDSCAPE_LEFT && fsm.transitions == 1u);

	/* 4. Once oriented in LandscapeLeft, laying flat on table MUST hold LandscapeLeft (never snap to Portrait) */
	uint32_t rf_before = fsm.rejected_flat;
	for (uint64_t t = 4000ULL; t <= 5000ULL; t += 100ULL) {
		CHECK(!rw_orient_fsm_update(&fsm, -19, 36, -1009, t, &o));
		CHECK(!rw_orient_fsm_update(&fsm, 12, 45, 998, t + 50ULL, &o));
	}
	CHECK(fsm.current == RW_ORIENT_LANDSCAPE_LEFT && fsm.transitions == 1u && fsm.rejected_flat >= rf_before + 20u);

	/* 5. Cold-boot free-fall / shake never prematurely locks flat orientation */
	rw_orient_fsm_init(&fsm);
	CHECK(!rw_orient_fsm_update(&fsm, -19, 36, -1009, 6000ULL, &o));
	CHECK(!rw_orient_fsm_update(&fsm, -19, 36, -1009, 6150ULL, &o));
	CHECK(!rw_orient_fsm_update(&fsm, 0, 0, 200, 6200ULL, &o));  /* free-fall */
	CHECK(!rw_orient_fsm_update(&fsm, 0, 0, 1900, 6250ULL, &o)); /* shock */
	CHECK(!rw_orient_fsm_update(&fsm, -19, 36, -1009, 6350ULL, &o));
	CHECK(fsm.current == RW_ORIENT_UNKNOWN && fsm.rejected_mag == 2u);

	/* 6. Batched 20 Hz (250 ms QSH batch, 5 samples/ind) using hardware QTimer timestamps:
	 *    - Zero lag clamps with 250 ms batch + 15 ms GLINK latency (265 ms < 320 ms RW_QT_MAX_LAG_TICKS)
	 *    - Rotation Portrait -> LandscapeRight resolves at exact 300 ms (Batch 2, not 750 ms!) */
	struct rw_qtimer_sync qs;
	rw_qtimer_sync_init(&qs);
	uint64_t a_last = 0ULL, g_last = 0ULL;
	const uint64_t q0 = 500000000ULL;
	const uint64_t off = 123456789ULL;
	const uint64_t dt_20hz = 960000ULL; /* 50 ms @ 19.2 MHz */
	rw_orient_fsm_init(&fsm);
	bool switched_lr = false;
	uint64_t switch_ms = 0ULL;
	for (unsigned b = 0u; b < 6u; b++) {
		uint64_t batch_end_q = q0 + ((uint64_t)b * 5ULL + 4ULL) * dt_20hz;
		uint64_t lat_ms = (b == 3u) ? 3ULL : 15ULL; /* also exercise mid-run lower-latency batch arrival */
		uint64_t arr_cont = batch_end_q + off + lat_ms * RW_QT_TICKS_PER_MS;
		rw_qtimer_sync_prime_cont(&qs, batch_end_q, arr_cont, arr_cont);
		for (unsigned k = 0u; k < 5u; k++) {
			uint64_t idx = (uint64_t)b * 5ULL + k;
			uint64_t qts = q0 + idx * dt_20hz;
			uint64_t ts_abs = rw_qtimer_sync_map_cont(&qs, qts, arr_cont, arr_cont, &a_last);
			uint64_t ts_ms = ts_abs / RW_QT_TICKS_PER_MS;
			int32_t ax = (b < 2u) ? -19 : -990;
			int32_t ay = (b < 2u) ? 36 : 0;
			int32_t az = (b < 2u) ? -1009 : 100;
			if (rw_orient_fsm_update(&fsm, ax, ay, az, ts_ms, &o)) {
				if (o == RW_ORIENT_LANDSCAPE_RIGHT) {
					switched_lr = true;
					switch_ms = ts_ms;
				}
			}
		}
	}
	CHECK(qs.clamp_count == 0u && qs.resync_count == 0u);
	CHECK(fsm.current == RW_ORIENT_LANDSCAPE_RIGHT && switched_lr);
	/* Batch 2 starts at idx=10 (500 ms from q0); 300 ms debounce finishes at idx=16 (800 ms, inside Batch 3) */
	uint64_t start_lr_ms = (q0 + 10ULL * dt_20hz + off) / RW_QT_TICKS_PER_MS;
	CHECK(switch_ms >= start_lr_ms + 295ULL && switch_ms <= start_lr_ms + 360ULL);

	/* 7. QSH topology transition guard rw_sensors_reconfig_needs_disable truth table */
	CHECK(!rw_sensors_reconfig_needs_disable(false, false, true, 0u, 250000u));    /* fresh subscribe */
	CHECK(!rw_sensors_reconfig_needs_disable(false, true, false, 250000u, 0u));    /* not yet sub */
	CHECK(rw_sensors_reconfig_needs_disable(true, true, false, 250000u, 0u));      /* idle 20Hz rsmp -> ARKit 100Hz */
	CHECK(rw_sensors_reconfig_needs_disable(true, false, true, 0u, 250000u));      /* ARKit 100Hz -> idle 20Hz rsmp */
	CHECK(rw_sensors_reconfig_needs_disable(true, true, true, 250000u, 0u));       /* idle 20Hz batched -> active 20Hz RT */
	CHECK(!rw_sensors_reconfig_needs_disable(true, true, true, 0u, 250000u));      /* active 20Hz -> idle 20Hz batched */
	CHECK(!rw_sensors_reconfig_needs_disable(true, false, false, 0u, 0u));         /* ARKit 100Hz -> 200Hz seamless */
	CHECK(!rw_sensors_reconfig_needs_disable(true, true, true, 250000u, 250000u)); /* idle 20Hz -> 15Hz seamless */

	/* 8. Bright-active hz=20..100..200 ARKit IMU jitter + accel_fresh_seq zero-stale replay */
	uint32_t adrop = 0u;
	uint64_t astart = 0ULL, anext = 0ULL;
	/* Pre-ARKit ring already has 80 idle batched 20 Hz samples; accel_fresh_seq = 80 suppresses stale replay */
	CHECK(rw_sensors_batch_window_fresh(0ULL, 80ULL, 80ULL, RW_ACCEL_RING_SIZE, RW_ACCEL_BATCH_MAX,
	    &adrop, &astart, &anext) == 0u && anext == 80ULL && adrop == 0u);
	/* First 4 fresh 100 Hz ARKit samples arrive (head=84): exact 4 returned, 0 stale 20 Hz samples */
	CHECK(rw_sensors_batch_window_fresh(0ULL, 84ULL, 80ULL, RW_ACCEL_RING_SIZE, RW_ACCEL_BATCH_MAX,
	    &adrop, &astart, &anext) == 4u && astart == 80ULL && anext == 84ULL && adrop == 0u);

	/* Simulate bright-active 20 Hz, 50 Hz, 100 Hz, 200 Hz accel + 100 Hz gyro concurrent QTimer sync */
	const uint32_t rates_hz[4] = { 20u, 50u, 100u, 200u };
	uint64_t cur_q = q0 + 100ULL * dt_20hz;
	uint64_t max_spacing_err_ticks = 0ULL;
	uint64_t max_phase_skew_ticks = 0ULL;
	uint32_t cl_pre = qs.clamp_count;
	for (unsigned ri = 0u; ri < 4u; ri++) {
		uint64_t dt_q = 19200000ULL / rates_hz[ri];
		uint64_t prev_ta = 0ULL;
		for (unsigned s = 0u; s < 250u; s++) {
			cur_q += dt_q;
			uint64_t jitter_a = (uint64_t)((s * 37u) % 120u) * 192ULL; /* 0..1.2 ms AP wakeup jitter */
			uint64_t jitter_g = (uint64_t)((s * 53u) % 150u) * 192ULL; /* 0..1.5 ms AP wakeup jitter */
			uint64_t ta = rw_qtimer_sync_map_cont(&qs, cur_q, cur_q + off + 9600ULL + jitter_a,
			    cur_q + off + 9600ULL + jitter_a, &a_last);
			uint64_t tg = rw_qtimer_sync_map_cont(&qs, cur_q + 5ULL, cur_q + off + 9600ULL + jitter_g,
			    cur_q + off + 9600ULL + jitter_g, &g_last);
			if (prev_ta != 0ULL) {
				uint64_t sp = ta - prev_ta;
				uint64_t err = (sp > dt_q) ? (sp - dt_q) : (dt_q - sp);
				if (err > max_spacing_err_ticks) {
					max_spacing_err_ticks = err;
				}
			}
			prev_ta = ta;
			uint64_t pskew = (tg > ta + 5ULL) ? (tg - (ta + 5ULL)) : ((ta + 5ULL) - tg);
			if (pskew > max_phase_skew_ticks) {
				max_phase_skew_ticks = pskew;
			}
		}
	}
	CHECK(qs.clamp_count == cl_pre && qs.resync_count == 0u);
	/* < 50 us spacing jitter (< 960 ticks) & < 50 us accel/gyro phase skew across all 20..200 Hz */
	CHECK(max_spacing_err_ticks < 960ULL);
	CHECK(max_phase_skew_ticks < 960ULL);
	printf("PASS test_wave18_orient_flat_arkit_jitter (flat-boot->portrait, batch-300ms-orient, hz=20..200 jitter=%lluticks skew=%lluticks)\n",
	    (unsigned long long)max_spacing_err_ticks, (unsigned long long)max_phase_skew_ticks);
}

int
main(int argc, char **argv)
{
	const char *ext4_img = getenv("RW_TEST_EXT4_IMG");
	const char *ext4_legacy = getenv("RW_TEST_EXT4_LEGACY_IMG");

	test_ieee754();
	emit_encoded_vectors_for_python();
	test_mount_and_rate();
	test_orient_fsm();
	test_als_filter();
	test_qtimer_sync_and_batch_window();
	test_wave15_mag_cal_hard_soft_iron_and_spikes();
	test_wave16_coldboot_als_idle_power_and_mag_spins();
	test_wave14_als_ramp_and_prox_fsm();
	test_wave17_qsh_resampler_and_batching();
	test_wave18_orient_flat_arkit_jitter();
	test_wire_cases_from_args(argc, argv);
	test_fuzz_boundaries();
	CHECK(ext4_img != NULL && ext4_img[0] != '\0');
	test_ext4_and_regfs_and_fastrpc(ext4_img, ext4_legacy);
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

    # 5b. Regression for trial-113 NX789J 12-float placement metadata (0.102 in idx 2)
    attr_nx789j_102 = (
        pb_bytes(1, build_attr_item(0, [build_attr_val(s="bmi26x")]))
        + pb_bytes(1, build_attr_item(1, [build_attr_val(s="BOSCH")]))
        + pb_bytes(1, build_attr_item(3, [build_attr_val(b=True)]))
        + pb_bytes(1, build_attr_item(16, [build_attr_val(i=0)]))
        + pb_bytes(1, build_attr_item(20, [
            build_attr_val(f=0.0), build_attr_val(f=0.0), build_attr_val(f=0.102), build_attr_val(f=0.0),
            build_attr_val(f=0.0), build_attr_val(f=0.0), build_attr_val(f=0.0), build_attr_val(f=0.0),
            build_attr_val(f=0.0), build_attr_val(f=0.03), build_attr_val(f=0.10), build_attr_val(f=0.005),
        ]))
    )
    add("pb_attr_nx789j_placement_102", attr_nx789j_102)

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

    # 7. Wave-17: Verify PB_ENABLE_ACCEL_RSMP_BATCH (batch_spec=250ms/500ms + resampler_config=FIXED/filter=true)
    rsmp_top = pb_parse_fields(hex_map["PB_ENABLE_ACCEL_RSMP_BATCH"])
    assert [f[0] for f in rsmp_top] == [1, 2, 3, 4, 5], f"unexpected resampler top fields: {rsmp_top}"
    assert rsmp_top[1] == (2, 5, 513)
    rsmp_body = pb_parse_fields(rsmp_top[3][2])  # type: ignore[arg-type]
    assert [f[0] for f in rsmp_body] == [1, 2], f"expected batching(1)+payload(2): {rsmp_body}"
    bspec = pb_parse_fields(rsmp_body[0][2])  # type: ignore[arg-type]
    assert bspec == [(1, 0, 250000), (2, 0, 500000)], f"bad accel batch_spec: {bspec}"
    rpayload = pb_parse_fields(rsmp_body[1][2])  # type: ignore[arg-type]
    assert rpayload == [(1, 5, struct.unpack("<I", struct.pack("<f", 20.0))[0])]
    rcfg = pb_parse_fields(rsmp_top[4][2])  # type: ignore[arg-type]
    assert rcfg == [(1, 0, 0), (2, 0, 1)], f"bad resampler_config (want FIXED=0, filter=1): {rcfg}"

    # 8. Wave-17: Verify PB_ENABLE_ALS_BATCH (msg_id=514, batch_spec=1000ms/2000ms, no payload, no resampler)
    alsb_top = pb_parse_fields(hex_map["PB_ENABLE_ALS_BATCH"])
    assert [f[0] for f in alsb_top] == [1, 2, 3, 4], f"unexpected ALS batch top fields: {alsb_top}"
    assert alsb_top[1] == (2, 5, 514)
    alsb_body = pb_parse_fields(alsb_top[3][2])  # type: ignore[arg-type]
    assert len(alsb_body) == 1 and alsb_body[0][0] == 1 and alsb_body[0][1] == 2
    assert pb_parse_fields(alsb_body[0][2]) == [(1, 0, 1000000), (2, 0, 2000000)]  # type: ignore[arg-type]

    print("PASS verify_c_encoded_vectors (independent Python Protobuf2 + QMI + Wave-17 resampler/batching cross-check)")


def win_to_wsl(p: Path) -> str:
    s = str(p.resolve())
    if len(s) >= 2 and s[1] == ":":
        rest = s[2:].lstrip("\\/").replace("\\", "/")
        return f"/mnt/{s[0].lower()}/{rest}"
    return s.replace("\\", "/")


def build_ext4_test_tree(root: Path) -> None:
    """Populate a realistic NX789J persist/sensors tree for real mke2fs ext4 image testing."""
    reg_root = root / "sensors" / "registry"
    reg_dir = reg_root / "registry"
    reg_dir.mkdir(parents=True, exist_ok=True)

    csv_content = (
        "pakala_bmi26x_0.json,1230768000,4321\n"
        "pakala_stk3a7x_0.json,1230768000,2910\n"
        "pakala_ak991x_0.json,1230768000,1850\n"
        "pakala_default_sensors.json.default_sensors.accel.attr_0\n"
        "sns_gyro_cal.json.sns_gyro_cal_config\n"
        "sns_reg_config\n"
        "sns_gyro_cal_persist_s0\n"
    )
    (reg_root / "parsed_file_list.csv").write_text(csv_content, encoding="utf-8", newline="\n")
    (reg_root / "corrupted_file_list.csv").write_text("", encoding="utf-8", newline="\n")
    (reg_dir / "DIR").write_text("DIR", encoding="utf-8", newline="\n")
    (reg_dir / "pakala_bmi26x_0.json.bmi26x_0").write_text(
        '{"bmi26x_0":{"owner":"bmi26x","accel":{"type":"grp","ver":"0","data":""},'
        '"gyro":{"type":"grp","ver":"0","data":""}}}\n',
        encoding="utf-8",
        newline="\n",
    )
    (reg_dir / "pakala_stk3a7x_0.json.stk3a7x_0").write_text(
        '{"stk3a7x_0":{"owner":"sns_stk3a7x","ambient_light":{"type":"grp","ver":"0","data":""}}}\n',
        encoding="utf-8",
        newline="\n",
    )
    (reg_dir / "pakala_ak991x_0.json.ak0991x_0").write_text(
        '{"ak0991x_0":{"owner":"ak0991x","mag":{"type":"grp","ver":"0","data":""}}}\n',
        encoding="utf-8",
        newline="\n",
    )
    # 150 synthetic files to guarantee a multi-block ext4 directory (>= 8 KiB)
    for idx in range(150):
        (reg_dir / f"pakala_synth_{idx:03d}.json.item_{idx:03d}").write_text(
            f'{{"item_{idx}":{{"ver":"0"}}}}\n',
            encoding="utf-8",
            newline="\n",
        )
    # 24 KiB deterministic binary file to verify multi-block extent & legacy indirect reads
    (reg_dir / "large_cal.bin").write_bytes(bytes((i * 37 + 11) & 0xFF for i in range(24576)))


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
            "python3 - \"$TD/tree\" <<'PYEOF'\n"
            "import pathlib, sys\n"
            "root = pathlib.Path(sys.argv[1])\n"
            "rr = root / 'sensors' / 'registry'\n"
            "rd = rr / 'registry'\n"
            "rd.mkdir(parents=True, exist_ok=True)\n"
            "(rr / 'parsed_file_list.csv').write_text("
            "'pakala_bmi26x_0.json,1230768000,4321\\n"
            "pakala_stk3a7x_0.json,1230768000,2910\\n"
            "pakala_ak991x_0.json,1230768000,1850\\n"
            "pakala_default_sensors.json.default_sensors.accel.attr_0\\n"
            "sns_gyro_cal.json.sns_gyro_cal_config\\n"
            "sns_reg_config\\n"
            "sns_gyro_cal_persist_s0\\n')\n"
            "(rr / 'corrupted_file_list.csv').write_text('')\n"
            "(rd / 'DIR').write_text('DIR')\n"
            "(rd / 'pakala_bmi26x_0.json.bmi26x_0').write_text("
            "'{\"bmi26x_0\":{\"owner\":\"bmi26x\",\"accel\":{\"type\":\"grp\",\"ver\":\"0\",\"data\":\"\"}}}\\n')\n"
            "(rd / 'pakala_stk3a7x_0.json.stk3a7x_0').write_text("
            "'{\"stk3a7x_0\":{\"owner\":\"sns_stk3a7x\"}}\\n')\n"
            "(rd / 'pakala_ak991x_0.json.ak0991x_0').write_text("
            "'{\"ak0991x_0\":{\"owner\":\"ak0991x\"}}\\n')\n"
            "for i in range(150):\n"
            "    (rd / f'pakala_synth_{i:03d}.json.item_{i:03d}').write_text(f'{{\"i\":{i}}}\\n')\n"
            "(rd / 'large_cal.bin').write_bytes(bytes((i * 37 + 11) & 0xFF for i in range(24576)))\n"
            "PYEOF\n"
            "truncate -s 4M \"$TD/persist_4k.img\"; "
            "/usr/sbin/mke2fs -q -t ext4 -b 4096 -d \"$TD/tree\" \"$TD/persist_4k.img\"; "
            "truncate -s 4M \"$TD/persist_1k.img\"; "
            "/usr/sbin/mke2fs -q -t ext4 -b 1024 -O ^extent,^64bit -d \"$TD/tree\" \"$TD/persist_1k.img\"; "
            "SHA_BEFORE=$(sha256sum \"$TD/persist_4k.img\" \"$TD/persist_1k.img\"); "
            "CC=$(command -v clang || command -v gcc); "
            "\"$CC\" -std=c11 -O1 -g -Wall -Wextra -Werror "
            "-fsanitize=address,undefined -fno-omit-frame-pointer "
            f"-I'{wsl_inc}' '{wsl_src}' \"$TD/harness.c\" -o \"$TD/test_sensors\" -lm; "
            "RW_TEST_EXT4_IMG=\"$TD/persist_4k.img\" RW_TEST_EXT4_LEGACY_IMG=\"$TD/persist_1k.img\" "
            "\"$TD/test_sensors\" " + " ".join(wire_args) + "; "
            "SHA_AFTER=$(sha256sum \"$TD/persist_4k.img\" \"$TD/persist_1k.img\"); "
            "test \"$SHA_BEFORE\" = \"$SHA_AFTER\"; "
            "echo 'PASS ext4_images_strictly_readonly (SHA-256 unchanged)'"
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
        mke2fs = shutil.which("mke2fs") or "/usr/sbin/mke2fs"
        if not os.path.isfile(mke2fs):
            raise RuntimeError("mke2fs not found for ext4 image host tests")
        with tempfile.TemporaryDirectory(prefix="nx789j_sensors_test_") as td:
            td_path = Path(td)
            tree_dir = td_path / "tree"
            build_ext4_test_tree(tree_dir)
            img_4k = td_path / "persist_4k.img"
            img_1k = td_path / "persist_1k.img"
            with open(img_4k, "wb") as fp:
                fp.truncate(4 * 1024 * 1024)
            with open(img_1k, "wb") as fp:
                fp.truncate(4 * 1024 * 1024)
            subprocess.run([mke2fs, "-q", "-t", "ext4", "-b", "4096", "-d", str(tree_dir), str(img_4k)], check=True)
            subprocess.run([mke2fs, "-q", "-t", "ext4", "-b", "1024", "-O", "^extent,^64bit", "-d", str(tree_dir), str(img_1k)], check=True)
            import hashlib
            sha_before = (
                hashlib.sha256(img_4k.read_bytes()).hexdigest(),
                hashlib.sha256(img_1k.read_bytes()).hexdigest(),
            )
            harness_c = td_path / "harness.c"
            out_bin = td_path / "test_sensors"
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
            env = dict(os.environ)
            env["RW_TEST_EXT4_IMG"] = str(img_4k)
            env["RW_TEST_EXT4_LEGACY_IMG"] = str(img_1k)
            proc = subprocess.run([str(out_bin), *wire_args], text=True, capture_output=True, env=env, check=False)
            sha_after = (
                hashlib.sha256(img_4k.read_bytes()).hexdigest(),
                hashlib.sha256(img_1k.read_bytes()).hexdigest(),
            )
            assert sha_before == sha_after, "ext4 test image was mutated!"

    if proc.returncode != 0:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        raise SystemExit(proc.returncode)
    return proc.stdout


def run_bridge_host_tests() -> None:
    """Compile & run pure C decision helpers of build_sensors_bridge_t114.py under ASan+UBSan."""
    bridge_script = REPO_ROOT / "scripts" / "userland" / "build_sensors_bridge_t114.py"
    assert bridge_script.is_file(), f"missing {bridge_script}"
    import importlib.util
    spec = importlib.util.spec_from_file_location("build_sensors_bridge_t114", bridge_script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    bridge_c = mod.SENSORS_BRIDGE_T114_C

    bridge_harness = r"""
#define RW_SENSORS_BRIDGE_HOST_TEST 1
#include "bridge_src.c"
#include "redwood_sensors.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

#define BCHECK(c) do { if (!(c)) { fprintf(stderr, "BRIDGE FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

int main(void) {
    /* Exact 32-byte ABI match between kernel header & userland companion dylib */
    BCHECK(sizeof(struct rw_sensor_dev_event) == sizeof(struct redwood_sensor_event));
    BCHECK(offsetof(struct rw_sensor_dev_event, timestamp_abs) == offsetof(struct redwood_sensor_event, timestamp_abs));
    BCHECK(offsetof(struct rw_sensor_dev_event, type) == offsetof(struct redwood_sensor_event, type));
    BCHECK(offsetof(struct rw_sensor_dev_event, flags) == offsetof(struct redwood_sensor_event, flags));
    BCHECK(offsetof(struct rw_sensor_dev_event, v0) == offsetof(struct redwood_sensor_event, v0));
    BCHECK(offsetof(struct rw_sensor_dev_event, v1) == offsetof(struct redwood_sensor_event, v1));
    BCHECK(offsetof(struct rw_sensor_dev_event, v2) == offsetof(struct redwood_sensor_event, v2));
    BCHECK(RW_SENSOR_EVT_ORIENTATION == REDWOOD_SENSOR_EVT_ORIENTATION);
    BCHECK(RW_SENSOR_EVT_ACCEL == REDWOOD_SENSOR_EVT_ACCEL);
    BCHECK(RW_SENSOR_FLAG_TEST == REDWOOD_SENSOR_FLAG_TEST);

    /* Strict process scoping: backboardd + SpringBoard ONLY */
    BCHECK(rw_sensors_process_role("backboardd") == RW_SENSORS_ROLE_BACKBOARDD);
    BCHECK(rw_sensors_process_role("SpringBoard") == RW_SENSORS_ROLE_SPRINGBOARD);
    BCHECK(rw_sensors_process_role("Preferences") == RW_SENSORS_ROLE_NONE);
    BCHECK(rw_sensors_process_role("MobileSafari") == RW_SENSORS_ROLE_NONE);
    BCHECK(rw_sensors_process_role("launchd") == RW_SENSORS_ROLE_NONE);
    BCHECK(rw_sensors_process_role("") == RW_SENSORS_ROLE_NONE);
    BCHECK(rw_sensors_process_role(NULL) == RW_SENSORS_ROLE_NONE);
    BCHECK(rw_sensors_is_target_process("backboardd"));
    BCHECK(rw_sensors_is_target_process("SpringBoard"));
    BCHECK(!rw_sensors_is_target_process("Preferences"));
    BCHECK(!rw_sensors_is_target_process("MobileSafari"));
    BCHECK(!rw_sensors_is_target_process("launchd"));
    BCHECK(!rw_sensors_is_target_process(""));
    BCHECK(!rw_sensors_is_target_process(NULL));

    /* SpringBoard SBTraitsEmbeddedDisplayPipelineManager sync decision state machine */
    /* 1. SBBacklightController not yet instantiated -> wait, take no action */
    BCHECK(rw_sb_orient_sync_actions(-1, 0, 0, 1, 0, 3u) == 0u);
    /* 2. Exact 23G90 boot ordering bug (0x2246b4a74 vs 0x2246b4b98): screenOn=1, ivar=1, accEn=0 -> update state */
    BCHECK(rw_sb_orient_sync_actions(1, 1, 0, 0, 0, 0u) == RW_SB_ACT_UPDATE_STATE);
    /* 3. Late SBBacklightController init: screenOn=1, ivar=0, accEn=0, stale defer=1, sys_defer=0, raw=3 -> sync+update+forward */
    BCHECK(rw_sb_orient_sync_actions(1, 0, 0, 1, 0, 3u) ==
        (RW_SB_ACT_SYNC_IVAR | RW_SB_ACT_UPDATE_STATE | RW_SB_ACT_FORWARD_RAW));
    /* 4. Already synchronized & screen ON -> no-op */
    BCHECK(rw_sb_orient_sync_actions(1, 1, 1, 0, 0, 3u) == 0u);
    /* 5. Real active system deferral while screen ON -> val_defer=1 matches want_defer=1 -> no-op (honors deferral) */
    BCHECK(rw_sb_orient_sync_actions(1, 1, 1, 1, 1, 3u) == 0u);
    /* 6. Stale deferral left over after boot while sys_defer=0 -> refresh state only */
    BCHECK(rw_sb_orient_sync_actions(1, 1, 1, 1, 0, 3u) == RW_SB_ACT_UPDATE_STATE);
    /* 7. Screen OFF (panel-off zero-power): never forces enabled or forwards raw orientation */
    BCHECK(rw_sb_orient_sync_actions(0, 0, 0, 1, 0, 3u) == 0u);
    BCHECK(rw_sb_orient_sync_actions(0, 1, 1, 0, 0, 3u) == (RW_SB_ACT_SYNC_IVAR | RW_SB_ACT_UPDATE_STATE));
    /* 8. Screen ON with accEn=0 and invalid raw=0/7 -> updates state, never forwards invalid raw */
    BCHECK(rw_sb_orient_sync_actions(1, 1, 0, 0, 0, 0u) == RW_SB_ACT_UPDATE_STATE);
    BCHECK(rw_sb_orient_sync_actions(1, 1, 0, 0, 0, 7u) == RW_SB_ACT_UPDATE_STATE);

    /* Orientation validation & exact 23G90 backboardd 0x1000685d0 HID usage mapping */
    BCHECK(!rw_sensors_is_valid_orient(0u));
    BCHECK(rw_sensors_is_valid_orient(1u));
    BCHECK(rw_sensors_is_valid_orient(2u));
    BCHECK(rw_sensors_is_valid_orient(3u));
    BCHECK(rw_sensors_is_valid_orient(4u));
    BCHECK(!rw_sensors_is_valid_orient(5u));
    BCHECK(!rw_sensors_is_valid_orient(99u));

    BCHECK(rw_sensors_orient_to_hid_usage(0u) == 0x64u);
    BCHECK(rw_sensors_orient_to_hid_usage(1u) == 0x65u);
    BCHECK(rw_sensors_orient_to_hid_usage(2u) == 0x66u);
    BCHECK(rw_sensors_orient_to_hid_usage(3u) == 0x67u);
    BCHECK(rw_sensors_orient_to_hid_usage(4u) == 0x68u);
    BCHECK(rw_sensors_orient_to_hid_usage(5u) == 0x69u);
    BCHECK(rw_sensors_orient_to_hid_usage(6u) == 0x6Au);
    BCHECK(rw_sensors_orient_to_hid_usage(7u) == 0x64u);

    /* Android/QSH mg -> Apple CoreMotion/IOHID g sign convention */
    BCHECK(fabs(rw_sensors_mg_to_apple_g(1000) - (-1.0)) < 1e-9);
    BCHECK(fabs(rw_sensors_mg_to_apple_g(-1000) - 1.0) < 1e-9);
    BCHECK(fabs(rw_sensors_mg_to_apple_g(0)) < 1e-9);

    /* Labels match kernel rw_orient_name */
    BCHECK(strcmp(rw_sensors_orient_label(1u), "portrait") == 0);
    BCHECK(strcmp(rw_sensors_orient_label(2u), "upside_down") == 0);
    BCHECK(strcmp(rw_sensors_orient_label(3u), "land_left") == 0);
    BCHECK(strcmp(rw_sensors_orient_label(4u), "land_right") == 0);
    BCHECK(strcmp(rw_sensors_orient_label(0u), "unknown") == 0);

    /* Wave 11 P0 regression: exact 23G90 0x1000c67c4 proximityDetectionMode -> DetectionMode table */
    {
        static const uint32_t kExpDMode[15] = {
            0u, /* 0: off */
            1u, /* 1: passive */
            4u, /* 2: monitoring */
            2u, /* 3: active (call ear-blanking) */
            0u, /* 4: off */
            0u, /* 5: off */
            2u, /* 6: active */
            0u, /* 7: off */
            0u, /* 8: off */
            0u, /* 9: off */
            0u, /* 10: off */
            0u, /* 11: off */
            4u, /* 12: monitoring */
            5u, /* 13: passivePocket */
            0u, /* 14+: out-of-range -> off */
        };
        for (uint32_t m = 0u; m < 15u; m++) {
            BCHECK(rw_sensors_bks_prox_mode_to_detection_mode(m, false) == kExpDMode[m]);
            BCHECK(rw_sensors_bks_prox_mode_to_detection_mode(m, true) == RW_PROX_DMODE_POCKET);
        }
        /* Idle / passive / monitoring / passivePocket MUST stay 0 refs (zero dark standby power!) */
        BCHECK(rw_sensors_prox_mode_to_want(RW_PROX_DMODE_OFF) == RW_PROX_WANT_NONE);
        BCHECK(rw_sensors_prox_mode_to_want(RW_PROX_DMODE_PASSIVE) == RW_PROX_WANT_NONE);
        BCHECK(rw_sensors_prox_mode_to_want(RW_PROX_DMODE_MONITORING) == RW_PROX_WANT_NONE);
        BCHECK(rw_sensors_prox_mode_to_want(RW_PROX_DMODE_PASSIVE_POCKET) == RW_PROX_WANT_NONE);
        BCHECK(rw_sensors_prox_mode_to_want(99u) == RW_PROX_WANT_NONE);
        /* Active call ear-blanking (2) -> wake_dark=1; pocket (3) -> bright-only wake_dark=0 */
        BCHECK(rw_sensors_prox_mode_to_want(RW_PROX_DMODE_ACTIVE) == RW_PROX_WANT_ACTIVE_DARK);
        BCHECK(rw_sensors_prox_mode_to_want(RW_PROX_DMODE_POCKET) == RW_PROX_WANT_BRIGHT);
        BCHECK(rw_sensors_prox_ctl_wake_dark(RW_PROX_WANT_NONE) == 0u);
        BCHECK(rw_sensors_prox_ctl_wake_dark(RW_PROX_WANT_BRIGHT) == 0u);
        BCHECK(rw_sensors_prox_ctl_wake_dark(RW_PROX_WANT_ACTIVE_DARK) == 1u);
        /* Slot gating obeys DetectionMode + reporting_enabled + power_enabled */
        BCHECK(rw_sensors_slot_desired_hz(0u, 1u, 2u, true,  true,  true, RW_PROX_DMODE_OFF) == 0u);
        BCHECK(rw_sensors_slot_desired_hz(0u, 1u, 2u, true,  true,  true, RW_PROX_DMODE_PASSIVE) == 0u);
        BCHECK(rw_sensors_slot_desired_hz(0u, 1u, 2u, true,  true,  true, RW_PROX_DMODE_MONITORING) == 0u);
        BCHECK(rw_sensors_slot_desired_hz(0u, 1u, 2u, true,  true,  true, RW_PROX_DMODE_PASSIVE_POCKET) == 0u);
        BCHECK(rw_sensors_slot_desired_hz(0u, 1u, 2u, true,  true,  true, RW_PROX_DMODE_POCKET) == RW_PROX_WANT_BRIGHT);
        BCHECK(rw_sensors_slot_desired_hz(0u, 1u, 2u, true,  true,  true, RW_PROX_DMODE_ACTIVE) == RW_PROX_WANT_ACTIVE_DARK);
        BCHECK(rw_sensors_slot_desired_hz(0u, 1u, 2u, false, true,  true, RW_PROX_DMODE_ACTIVE) == 0u);
        BCHECK(rw_sensors_slot_desired_hz(0u, 1u, 2u, true,  false, true, RW_PROX_DMODE_ACTIVE) == 0u);
    }

    printf("PASS test_sensors_bridge_host (ABI + scoping + 23G90 HID usage & prox DetectionMode mapping)\n");
    return 0;
}
"""
    # Static regression assertions for 23G90 sub_10006b864 Placement=1 + NeedsHostState=false
    assert '"Placement"' in bridge_c, "Missing Placement property in build_sensors_bridge_t114.py (causes 23G90 backboardd SIGABRT x3)"
    assert "rw_cf_int(1)" in bridge_c, "Placement must be CFNumber(1) (top placement) for 23G90 sub_10006b864"
    assert '"NeedsHostState"' in bridge_c and "kCFBooleanFalse" in bridge_c, "Missing NeedsHostState=kCFBooleanFalse for BKHIDUIDiscreteProximityServiceWrapper"
    assert '"DetectionMode"' in bridge_c, "Missing DetectionMode handler for BKHIDUIDiscreteProximityServiceWrapper"
    use_wsl = platform.system() == "Windows" and shutil.which("clang") is None and shutil.which("gcc") is None
    if use_wsl:
        wsl_inc = win_to_wsl(SENSORS_DIR)
        wsl_bridge = win_to_wsl(bridge_script)
        tmp_sh = (
            "set -euo pipefail; "
            "TD=$(mktemp -d /tmp/nx789j_sensors_bridge_test.XXXXXX); "
            "trap 'rm -rf \"$TD\"' EXIT; "
            "cat > \"$TD/test_bridge.c\"; "
            f"python3 '{wsl_bridge}' --emit-c \"$TD/bridge_src.c\" --out-dylib \"$TD/dummy.dylib\" >/dev/null 2>&1 || "
            f"python3 -c \"import importlib.util, pathlib; s=importlib.util.spec_from_file_location('m','{wsl_bridge}'); "
            "m=importlib.util.module_from_spec(s); s.loader.exec_module(m); "
            "pathlib.Path('$TD/bridge_src.c').write_text(m.SENSORS_BRIDGE_T114_C)\"; "
            "CC=$(command -v clang || command -v gcc); "
            "\"$CC\" -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined "
            f"-I\"$TD\" -I'{wsl_inc}' \"$TD/test_bridge.c\" -o \"$TD/test_bridge\" -lm; "
            "\"$TD/test_bridge\""
        )
        proc = subprocess.run(["wsl", "-e", "bash", "-c", tmp_sh], input=bridge_harness, text=True, capture_output=True, check=False)
    else:
        ccs = []
        for cand in ("clang-18", "clang", "gcc"):
            p = shutil.which(cand)
            if p and str(Path(p).resolve()) not in {str(Path(x).resolve()) for x in ccs}:
                ccs.append(p)
        assert ccs, "No host C compiler (clang/gcc) found"
        out_txt = ""
        with tempfile.TemporaryDirectory(prefix="nx789j_sensors_bridge_test_") as td:
            tdp = Path(td)
            (tdp / "bridge_src.c").write_text(bridge_c, encoding="utf-8", newline="\n")
            (tdp / "test_bridge.c").write_text(bridge_harness, encoding="utf-8", newline="\n")
            for idx, cc in enumerate(ccs):
                out_bin = tdp / f"test_bridge_{idx}"
                cproc = subprocess.run(
                    [cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                     "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                     f"-I{tdp}", f"-I{SENSORS_DIR}",
                     str(tdp / "test_bridge.c"), "-o", str(out_bin), "-lm"],
                    text=True, capture_output=True, check=False,
                )
                if cproc.returncode != 0:
                    sys.stderr.write(cproc.stdout + cproc.stderr)
                    raise SystemExit(cproc.returncode)
                proc = subprocess.run([str(out_bin)], text=True, capture_output=True, check=False)
                if proc.returncode != 0:
                    sys.stderr.write(proc.stdout + proc.stderr)
                    raise SystemExit(proc.returncode)
                out_txt = proc.stdout.strip()
        print(f"{out_txt} [compilers={'+'.join(Path(c).name for c in ccs)}]")
        return

    if proc.returncode != 0:
        sys.stderr.write(proc.stdout + proc.stderr)
        raise SystemExit(proc.returncode)
    print(proc.stdout.strip())


def run_t117_static_patch_and_xnu_gates() -> None:
    """Verify LF-only, patch compatibility with sensors-hook-t111.patch, and real XNU arm64e clang-24 builds."""
    bl_cpp = REPO_ROOT / "patches" / "xnu-12377" / "added" / "iokit" / "Kernel" / "MiniAppleARMBacklight.cpp"
    adsp_c = REPO_ROOT / "patches" / "xnu-12377" / "added" / "bsd" / "dev" / "redwood_adsp.c"
    hook_patch = REPO_ROOT / "patches" / "xnu-12377" / "sensors-hook-t111.patch"
    stage2_patch = REPO_ROOT / "patches" / "xnu-12377" / "sensors-stage2-t112.patch"
    this_py = Path(__file__).resolve()

    # 1. Pure LF (CR=0) across all owned files
    btn_c = REPO_ROOT / "patches" / "xnu-12377" / "added" / "bsd" / "dev" / "redwood_buttons.c"
    dpu_c = REPO_ROOT / "patches" / "xnu-12377" / "added" / "bsd" / "dev" / "hakios_dada_dpu.c"
    for fp in (SENSORS_H, SENSORS_C, bl_cpp, btn_c, dpu_c, this_py):
        raw = fp.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {fp}"

    # 2. Static redlines: default Stage 2 mask must NOT enable AUTO_BL; zero float/double in kernel C/C++
    h_txt = SENSORS_H.read_text(encoding="utf-8")
    assert "#define RW_SENSOR_EN_DEFAULT_STAGE2     (RW_SENSOR_EN_ACCEL | RW_SENSOR_EN_ALS)" in h_txt
    bl_txt = bl_cpp.read_text(encoding="utf-8")
    for sym in (
        "MiniAppleARMBacklightGetManualSeq",
        "MiniAppleARMBacklightGetCurrentDBV",
        "MiniAppleARMBacklightSetAutoMillinitsEx",
        "kBLQuietLogMS",
        "char tmp_line[320];",
        "dbv_span / 2ULL",
        "mn_span / 2ULL",
    ):
        assert sym in bl_txt, f"missing {sym} in MiniAppleARMBacklight.cpp"
    assert '"; ignored"' not in bl_txt, "Routine ignored metadata must not spam COM6"
    sns_c_txt = SENSORS_C.read_text(encoding="utf-8")
    for sym in (
        "logged_suid_mask",
        "logged_attr_mask",
        "rw_sensors_prox_ctl_apply(",
        "rw_sensors_prox_should_emit(",
        "rw_als_ramp_step_millinits(",
        "rw_als_cold_boot_ready(",
        "rw_als_filter_seed_baseline(",
        "rw_sensors_worker_sleep_ms_w16(",
        "rw_sensors_als_should_push_dev(",
        "rw_ssc_pick_low_power_rate_milli_hz(",
        "rw_ssc_pb_encode_enable_continuous_ex(",
        "rw_ssc_pb_encode_enable_onchange_ex(",
        "rw_ssc_pb_decode_resampler_cfg_event(",
        "rw_ssc_accel_needs_resampler(",
        "rw_sensors_pick_batch_period_us(",
        "fd_fallback_cnt",
        "stage1_summary_logged",
    ):
        assert sym in sns_c_txt, f"missing {sym} in redwood_sensors.c"
    assert "bl_auto_clamp_step_mn_w16(" in bl_txt, "missing Wave-16 auto_bl slew clamp in MiniAppleARMBacklight.cpp"
    btn_txt = btn_c.read_text(encoding="utf-8")
    assert "buttons_verbose" in btn_txt and "buttons: ready (arb" in btn_txt, "missing Wave-17 concise buttons boot summary"
    dpu_txt = dpu_c.read_text(encoding="utf-8")
    assert "(clks ok)" in dpu_txt, "missing Wave-17 concise ddpu boot summary"

    # 2b. Exhaustive 3500-step DBV <-> millinits bijection & 16.16 rounding test extracted from MiniAppleARMBacklight.cpp
    def _extract_fn(txt: str, sig: str) -> str:
        i0 = txt.index(sig)
        b0 = txt.index("{", i0)
        depth = 0
        for i in range(b0, len(txt)):
            if txt[i] == "{":
                depth += 1
            elif txt[i] == "}":
                depth -= 1
                if depth == 0:
                    return txt[i0:i + 1]
        raise RuntimeError(f"unterminated {sig}")

    bl_math_c = (
        "#include <assert.h>\n#include <stdbool.h>\n#include <stdint.h>\n#include <stdio.h>\n"
        "#define kBLValueMin 16u\n#define kBLValueMax 0xdbbu\n"
        "#define kBLMilliNitsMin 5000u\n#define kBLMilliNitsMax 400000u\n"
        + _extract_fn(bl_txt, "static inline uint64_t\nfixed_nits(") + "\n"
        + _extract_fn(bl_txt, "static uint64_t\ndbv_to_millinits(") + "\n"
        + _extract_fn(bl_txt, "static uint64_t\nmillinits_to_dbv(") + "\n"
        + _extract_fn(bl_txt, "static inline uint64_t __attribute__((unused))\nbl_auto_clamp_step_mn_w16(") + "\n"
        + r"""
int main(void) {
    /* 1. Exact 1-to-1 bijection across ALL 3500 DBV steps 16..3515 (zero low-brightness truncation drift!) */
    uint64_t prev_mn = 0;
    for (uint64_t v = kBLValueMin; v <= kBLValueMax; v++) {
        uint64_t mn = dbv_to_millinits(v);
        assert(mn >= kBLMilliNitsMin && mn <= kBLMilliNitsMax);
        if (v > kBLValueMin) assert(mn > prev_mn);
        assert(millinits_to_dbv(mn) == v);
        /* 16.16 fixed_nits roundtrip into nearest-integer millinits must also recover exact DBV */
        uint64_t fn = fixed_nits(mn);
        uint64_t rt_mn = (fn * 1000ULL + 32768ULL) >> 16;
        assert(millinits_to_dbv(rt_mn) == v);
        prev_mn = mn;
    }
    /* 2. Strict monotonicity across [0..500000] mNits */
    uint64_t prev_v = 0;
    for (uint64_t mn = 0; mn <= 500000; mn += 17) {
        uint64_t v = millinits_to_dbv(mn);
        assert(v >= kBLValueMin && v <= kBLValueMax);
        assert(v >= prev_v);
        prev_v = v;
    }
    /* 3. Wave-16 auto_bl single-step slew clamp prevents cold-boot brightness slams */
    assert(bl_auto_clamp_step_mn_w16(100000ULL, 400000ULL) == 135000ULL); /* +35% */
    assert(bl_auto_clamp_step_mn_w16(250000ULL, 400000ULL) == 310000ULL); /* +60 nit cap */
    assert(bl_auto_clamp_step_mn_w16(250000ULL, 25000ULL)  == 190000ULL); /* -60 nit cap */
    assert(bl_auto_clamp_step_mn_w16(10000ULL,  400000ULL) == 18000ULL);  /* +8 nit min brighten */
    assert(bl_auto_clamp_step_mn_w16(10000ULL,  5000ULL)   == 5000ULL);   /* -5 nit min dim snap */
    assert(bl_auto_clamp_step_mn_w16(100000ULL, 101400ULL) == 101400ULL); /* 1.5 nit exact snap */
    assert(bl_auto_clamp_step_mn_w16(100000ULL, 0ULL)      == 65000ULL);  /* clamps target to 5 nits & slews */
    printf("PASS gate_bl_dbv_bijection (3500/3500 exact DBV<->mNits<->16.16 bijection + Wave-16 auto_bl slew clamp)\n");
    return 0;
}
"""
    )
    if platform.system() != "Windows":
        cc_bl = shutil.which("clang") or shutil.which("gcc")
        assert cc_bl, "no host compiler for BL DBV bijection check"
        with tempfile.TemporaryDirectory(prefix="nx789j_bl_bijection_") as btd:
            bsrc = Path(btd) / "bl_bijection.c"
            bexe = Path(btd) / "bl_bijection"
            bsrc.write_text(bl_math_c, encoding="utf-8", newline="\n")
            subprocess.run(
                [cc_bl, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                 str(bsrc), "-o", str(bexe)],
                check=True,
            )
            br = subprocess.run([str(bexe)], check=True, capture_output=True, text=True)
            print(br.stdout.strip())

    # 3. Verify sensors-hook-t111.patch & sensors-stage2-t112.patch still apply with --fuzz=0
    #    and run real XNU-12377 arm64e clang-24 -Werror shadow compilation in WSL when available.
    wsl_code = f"""
import json, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path

REPO = Path({win_to_wsl(REPO_ROOT)!r})
BASE = Path(os.environ.get("HAKIOS_XNU_BASE", "/root/hakios-nx789j"))
OBJ  = BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"
SNS_JSON = OBJ / "bsd/DEVELOPMENT/redwood_sensors.o.json"
BL_JSON  = OBJ / "iokit/DEVELOPMENT/MiniAppleARMBacklight.cpo.json"
MACH_K   = OBJ / "mach.development.bcm2837"
LLVM_NM  = shutil.which("llvm-nm") or shutil.which("llvm-nm-18") or "/usr/local/bin/llvm-nm"
OBJDUMP  = shutil.which("llvm-objdump") or shutil.which("llvm-objdump-18") or "/usr/local/bin/llvm-objdump"

FP_RE = re.compile(r"\\t(?:fadd|fsub|fmul|fdiv|fmadd|fmsub|fnmadd|fnmsub|fcvt|scvtf|ucvtf|fcmp|fcmpe|fsqrt|fneg|fabs)\\b")

with tempfile.TemporaryDirectory(prefix="nx789j_t117_als_bl_") as td:
    tdp = Path(td)
    (tdp / "bsd/dev").mkdir(parents=True)
    (tdp / "iokit/Kernel").mkdir(parents=True)
    shutil.copy2(REPO / "patches/xnu-12377/added/bsd/dev/redwood_adsp.c", tdp / "bsd/dev/redwood_adsp.c")
    shutil.copy2(REPO / "patches/xnu-12377/added/iokit/Kernel/MiniAppleARMBacklight.cpp", tdp / "iokit/Kernel/MiniAppleARMBacklight.cpp")
    shutil.copy2(REPO / "patches/xnu-12377/added/bsd/dev/redwood_sensors.h", tdp / "bsd/dev/redwood_sensors.h")
    shutil.copy2(REPO / "patches/xnu-12377/added/bsd/dev/redwood_sensors.c", tdp / "bsd/dev/redwood_sensors.c")

    adsp_txt = (tdp / "bsd/dev/redwood_adsp.c").read_text(encoding="utf-8")
    if "redwood_sensors_adsp_up" in adsp_txt:
        for sym in (
            "CHANNEL_FASTRPC",
            "fastrpcglink-apps-dsp",
            "redwood_adsp_fastrpc_is_open",
            "redwood_adsp_fastrpc_send",
            "redwood_adsp_fastrpc_set_rx",
            "redwood_sensors_adsp_up",
            "redwood_sensors_adsp_down",
            "redwood_sensors_quiesce",
            "redwood_sensors_service_event",
        ):
            assert sym in adsp_txt, f"Missing inlined sensors hook {{sym}} in redwood_adsp.c"
        # Extract & apply MiniAppleARMBacklight.cpp hunk with --fuzz=0
        lines = (REPO / "patches/xnu-12377/sensors-hook-t111.patch").read_text(encoding="utf-8").splitlines(keepends=True)
        out_h, cur_h, cur_f = [], [], None
        for ln in lines:
            if ln.startswith("diff --git ") or (ln.startswith("--- ") and not (cur_h and cur_h[0].startswith("diff --git "))):
                if cur_h and cur_f == "iokit/Kernel/MiniAppleARMBacklight.cpp":
                    out_h.extend(cur_h)
                cur_h, cur_f = [ln], None
            else:
                cur_h.append(ln)
                if ln.startswith("+++ b/"):
                    cur_f = ln[6:].strip().split("\\t", 1)[0]
        if cur_h and cur_f == "iokit/Kernel/MiniAppleARMBacklight.cpp":
            out_h.extend(cur_h)
        bl_patch = tdp / "sensors_bl.patch"
        bl_patch.write_text("".join(out_h), encoding="utf-8")
        r = subprocess.run(["patch", "-p1", "--fuzz=0", "--batch", "-i", str(bl_patch)], cwd=tdp, capture_output=True, text=True)
        assert r.returncode == 0, f"sensors-hook-t111.patch (MiniAppleARMBacklight.cpp) --fuzz=0 failed:\\n{{r.stdout}}\\n{{r.stderr}}"
        print("PASS gate_patch_fuzz0 (redwood_adsp.c 9/9 inlined hooks + MiniAppleARMBacklight.cpp --fuzz=0)")
    else:
        for pname in ("sensors-hook-t111.patch", "sensors-stage2-t112.patch"):
            pfile = REPO / "patches/xnu-12377" / pname
            r = subprocess.run(["patch", "-p1", "--fuzz=0", "--batch", "-i", str(pfile)], cwd=tdp, capture_output=True, text=True)
            assert r.returncode == 0, f"{{pname}} --fuzz=0 failed:\\n{{r.stdout}}\\n{{r.stderr}}"
        print("PASS gate_patch_fuzz0 (sensors-hook-t111.patch + sensors-stage2-t112.patch)")

    if not (SNS_JSON.is_file() and BL_JSON.is_file() and MACH_K.is_file()):
        print("SKIP gate_xnu_shadow_compile (XNU BUILD/obj not present in this environment)")
        sys.exit(0)

    def compile_from_json(json_path: Path, src_file: Path, out_obj: Path, extra_flags: list[str], extra_inc: Path) -> None:
        raw_j = json_path.read_text().strip().rstrip(",")
        entry = json.loads(raw_j)
        if isinstance(entry, list):
            entry = entry[0]
        args = list(entry["arguments"])
        new_args = []
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-o" and i + 1 < len(args):
                new_args.extend(["-o", str(out_obj)])
                i += 2
                continue
            if a in ("-MJ", "-MF", "-MT", "-MQ") and i + 1 < len(args):
                i += 2
                continue
            if a in ("-MMD", "-MD", "-flto=thin", "-flto", "-w") or a.startswith("--ld-path="):
                i += 1
                continue
            if a.endswith(src_file.name):
                new_args.append(str(src_file))
                i += 1
                continue
            new_args.append(a)
            i += 1
        new_args.extend(["-fno-lto", f"-I{{extra_inc}}"] + extra_flags)
        r = subprocess.run(new_args, cwd=entry["directory"], capture_output=True, text=True)
        assert r.returncode == 0, f"XNU compile {{src_file.name}} failed:\\n{{r.stdout}}\\n{{r.stderr}}"
        # Check FP_ARITH=0
        d = subprocess.run([OBJDUMP, "-d", str(out_obj)], capture_output=True, text=True, check=True)
        fp_hits = FP_RE.findall(d.stdout)
        assert not fp_hits, f"FP instructions found in {{out_obj.name}}: {{fp_hits[:10]}}"

    sns_o = tdp / "redwood_sensors.o"
    bl_o  = tdp / "MiniAppleARMBacklight.o"
    compile_from_json(SNS_JSON, tdp / "bsd/dev/redwood_sensors.c", sns_o,
                      [f"-I{{BASE}}/xnu-12377/bsd/dev", "-Wall", "-Wextra", "-Wformat=2", "-Werror", "-Wframe-larger-than=2048"], tdp / "bsd/dev")
    compile_from_json(BL_JSON, tdp / "iokit/Kernel/MiniAppleARMBacklight.cpp", bl_o,
                      [f"-I{{BASE}}/xnu-12377/iokit/Kernel", "-Wall", "-Wextra", "-Werror",
                       "-Wno-reorder-init-list", "-Wno-missing-designated-field-initializers"], tdp / "iokit/Kernel")

    # Verify symbol closure across redwood_sensors.o + MiniAppleARMBacklight.o + mach.development.bcm2837
    def nm_set(path: Path, flag: str) -> set[str]:
        r = subprocess.run([LLVM_NM, flag, str(path)], capture_output=True, text=True, check=True)
        out = set()
        for ln in r.stdout.splitlines():
            parts = ln.split()
            if parts:
                out.add(parts[-1])
        return out

    kern_defs = nm_set(MACH_K, "--defined-only")
    sns_defs  = nm_set(sns_o, "--defined-only")
    bl_defs   = nm_set(bl_o, "--defined-only")
    sns_und   = nm_set(sns_o, "--undefined-only")
    bl_und    = nm_set(bl_o, "--undefined-only")
    all_defs  = kern_defs | sns_defs | bl_defs

    for must in (
        "_MiniAppleARMBacklightSetAutoMillinits",
        "_MiniAppleARMBacklightSetAutoMillinitsEx",
        "_MiniAppleARMBacklightGetManualSeq",
        "_MiniAppleARMBacklightGetCurrentDBV",
    ):
        assert must in bl_defs, f"missing defined symbol {{must}} in MiniAppleARMBacklight.o"
    for must in (
        "_rw_als_white_crosstalk_mlux",
        "_rw_als_dbv_to_millinits",
        "_rw_als_ramp_step_millinits",
        "_rw_als_filter_update_ex",
        "_rw_als_filter_poll_dwell",
        "_rw_als_filter_on_manual_hold",
        "_rw_sensors_prox_ctl_apply",
        "_rw_sensors_prox_should_emit",
        "_rw_qtimer_sync_map",
        "_rw_qtimer_sync_map_cont",
        "_rw_qtimer_sync_prime_cont",
        "_rw_mag_cal_init",
        "_rw_mag_cal_update",
        "_rw_als_cold_boot_ready",
        "_rw_als_filter_seed_baseline",
        "_rw_sensors_worker_sleep_ms_w16",
        "_rw_sensors_als_should_push_dev",
        "_rw_ssc_pick_low_power_rate_milli_hz",
        "_rw_ssc_pb_encode_enable_continuous_ex",
        "_rw_ssc_pb_encode_enable_onchange_ex",
        "_rw_ssc_pb_decode_resampler_cfg_event",
        "_rw_ssc_accel_needs_resampler",
        "_rw_sensors_pick_batch_period_us",
        "_rw_sensors_reconfig_needs_disable",
        "_rw_sensors_batch_window",
        "_rw_sensors_batch_window_fresh",
        "_rw_sensors_missing_attr_mask",
    ):
        assert must in sns_defs, f"missing defined symbol {{must}} in redwood_sensors.o"

    miss_sns = sorted(sns_und - all_defs)
    miss_bl  = sorted(bl_und - all_defs)
    assert not miss_sns, f"Unresolved symbols in redwood_sensors.o: {{miss_sns}}"
    assert not miss_bl,  f"Unresolved symbols in MiniAppleARMBacklight.o: {{miss_bl}}"
    assert "___udivti3" not in sns_und and "___udivti3" not in bl_und
    print(f"PASS gate_xnu_shadow_compile (redwood_sensors.o={{sns_o.stat().st_size}}B {{len(sns_und)}}/{{len(sns_und)}} syms FP=0; MiniAppleARMBacklight.o={{bl_o.stat().st_size}}B {{len(bl_und)}}/{{len(bl_und)}} syms FP=0)")
"""
    if platform.system() == "Windows":
        proc = subprocess.run(["wsl.exe", "-u", "root", "--", "python3", "-"], input=wsl_code, text=True, capture_output=True)
    else:
        proc = subprocess.run([sys.executable, "-"], input=wsl_code, text=True, capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout + proc.stderr)
        raise SystemExit(proc.returncode)
    print(proc.stdout.strip())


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
    run_bridge_host_tests()
    run_t117_static_patch_and_xnu_gates()
    print("OK: redwood_sensors host unit test suite passed 100%")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
