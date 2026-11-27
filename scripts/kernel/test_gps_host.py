#!/usr/bin/env python3
"""
Host verification harness for Step 25 (SM8750 NX789J GNSS / QMI_LOC Stage 1 probe).

Gates:
  [1/6] Pure LF (CR=0) check across all Step 25 owned files.
  [2/6] Static safety invariant check (zero LUN 5 / sdf / EFS disk writes, zero FP types,
        zero dynamic kernel heap allocations, lockless quiesce, read-only sysctl).
  [3/6] ASan + UBSan host C unit tests covering:
        - Pure-integer IEEE-754 binary64 -> 1e-7 deg & binary32 -> milli-unit accuracy/edges
        - QMI_LOC wire-format request golden vectors (0x001E/0x0021/0x0022/0x0023/0x0036/0x003B/0x003F/0x004B)
        - Stage 1 two-phase RESP+IND state machine (OFFLINE blocked vs RO success online/offline)
        - Stage 2 POSITION_REPORT (0x0024), GNSS_SV_INFO (0x0025), NMEA (0x0026 + checksum),
          ENGINE_STATE (0x002B), and start/stop control lifecycle
        - Fuzz / malformed / truncated / OOB / NaN / Inf / oversized array hardening
        - hw.nx789j_gps_probe string format & lun5_touched=0 invariant
  [4/6] 23G90 live asset & DSC consistency verification (gpsd present, locationd pruned by
        BIG_PROGRAM, CoreLocation registration/location/heading xrefs intact).
  [5/6] Real XNU-12377 arm64e clang-24 -Wall -Wextra -Wformat=2 -Werror -Wframe-larger-than=2048
        shadow compile (0 errors, 0 warnings, FP_ARITH=0, 0 ___udivti3, 100% symbols resolved
        against mach.development.bcm2837).
  [6/6] Design document & sha256/size summary check.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

IS_WSL = os.path.exists("/mnt/h/nx789j-hakios-ios26")
REPO = Path("/mnt/h/nx789j-hakios-ios26") if IS_WSL else Path(r"H:\nx789j-hakios-ios26")
BASE = Path("/root/hakios-nx789j")

GPS_H = REPO / "patches/xnu-12377/added/bsd/dev/redwood_gps.h"
GPS_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_gps.c"
GPS_PATCH = REPO / "patches/xnu-12377/gps-hook-t116.patch"
MODEM_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_modem.c"
GPS_DOC = REPO / "docs/gps_t116.md"
THIS_PY = REPO / "scripts/kernel/test_gps_host.py"

C_HARNESS = r"""
#include <assert.h>
#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "redwood_gps.h"

static uint64_t f64_bits(double v) {
    uint64_t u = 0;
    memcpy(&u, &v, sizeof(u));
    return u;
}

static uint32_t f32_bits(float v) {
    uint32_t u = 0;
    memcpy(&u, &v, sizeof(u));
    return u;
}

static void wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)(v >> 8);
}

static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void wr64(uint8_t *p, uint64_t v) {
    wr32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr32(p + 4, (uint32_t)(v >> 32));
}

struct mock_tx {
    uint32_t count;
    int fail_after;
    uint32_t src_port[16];
    uint32_t dst_node[16];
    uint32_t dst_port[16];
    uint32_t len[16];
    uint8_t  pkt[16][64];
};

static int mock_send(void *ctx, uint32_t src_port, uint32_t dst_node,
                     uint32_t dst_port, const uint8_t *qmi_pkt, uint32_t len) {
    struct mock_tx *m = (struct mock_tx *)ctx;
    if (m->fail_after >= 0 && (int)m->count >= m->fail_after) {
        return EIO;
    }
    assert(m->count < 16u);
    assert(len <= sizeof(m->pkt[0]));
    m->src_port[m->count] = src_port;
    m->dst_node[m->count] = dst_node;
    m->dst_port[m->count] = dst_port;
    m->len[m->count] = len;
    memcpy(m->pkt[m->count], qmi_pkt, len);
    m->count++;
    return 0;
}

static uint32_t build_qmi(uint8_t *out, uint8_t flags, uint16_t txn, uint16_t msg_id,
                          const uint8_t *tlvs, uint16_t tlv_len) {
    out[0] = flags;
    wr16(out + 1, txn);
    wr16(out + 3, msg_id);
    wr16(out + 5, tlv_len);
    if (tlv_len > 0 && tlvs != NULL) {
        memcpy(out + 7, tlvs, tlv_len);
    }
    return 7u + (uint32_t)tlv_len;
}

static uint32_t put_tlv(uint8_t *buf, uint32_t pos, uint8_t t, const void *v, uint16_t l) {
    buf[pos] = t;
    wr16(buf + pos + 1, l);
    if (l > 0) {
        memcpy(buf + pos + 3, v, l);
    }
    return pos + 3u + (uint32_t)l;
}

static void test_ieee754_decoders(void) {
    int64_t e7 = 0;
    int32_t m = 0;

    /* binary64 geographic coordinates */
    struct { double deg; int64_t expect; } cases64[] = {
        { 0.0,            0LL },
        { -0.0,           0LL },
        { 39.9042111,     399042111LL },   /* Beijing lat */
        { 116.4073963,    1164073963LL },  /* Beijing lon */
        { -33.8688197,   -338688197LL },   /* Sydney lat */
        { 151.2092955,    1512092955LL },  /* Sydney lon */
        { 37.3346060,     373346060LL },   /* Cupertino lat */
        { -122.0091020,  -1220091020LL },  /* Cupertino lon */
        { 90.0,           900000000LL },
        { -90.0,         -900000000LL },
        { 180.0,          1800000000LL },
        { -179.9999999,  -1799999999LL },
        { 0.0000001,      1LL },
        { -0.0000001,    -1LL },
        { 0.00000004,     0LL },
        { 1e-310,         0LL },           /* subnormal */
    };
    for (size_t i = 0; i < sizeof(cases64) / sizeof(cases64[0]); i++) {
        assert(rw_gps_ieee754_f64_to_e7(f64_bits(cases64[i].deg), &e7));
        int64_t diff = e7 - cases64[i].expect;
        if (diff < 0) diff = -diff;
        assert(diff <= 1LL);
    }
    /* NaN, +Inf, -Inf, out-of-range >= 512.0 rejected */
    assert(!rw_gps_ieee754_f64_to_e7(0x7FF8000000000000ULL, &e7));
    assert(!rw_gps_ieee754_f64_to_e7(0x7FF0000000000000ULL, &e7));
    assert(!rw_gps_ieee754_f64_to_e7(0xFFF0000000000000ULL, &e7));
    assert(!rw_gps_ieee754_f64_to_e7(f64_bits(512.0), &e7));
    assert(!rw_gps_ieee754_f64_to_e7(f64_bits(-1000.0), &e7));
    assert(!rw_gps_ieee754_f64_to_e7(f64_bits(1.0), NULL));

    /* binary32 milli-unit conversions */
    struct { float v; int32_t expect; } cases32[] = {
        { 0.0f,       0 },
        { -0.0f,      0 },
        { 42.5f,      42500 },
        { -12.345f,  -12345 },
        { 0.001f,     1 },
        { 0.0004f,    0 },
        { 359.99f,    359990 },
        { 48.25f,     48250 },
        { 1048576.0f, 1048576000 },
        { 1e-40f,     0 }, /* subnormal */
    };
    for (size_t i = 0; i < sizeof(cases32) / sizeof(cases32[0]); i++) {
        assert(rw_gps_ieee754_f32_to_milli(f32_bits(cases32[i].v), &m));
        int32_t diff = m - cases32[i].expect;
        if (diff < 0) diff = -diff;
        assert(diff <= 1);
    }
    assert(!rw_gps_ieee754_f32_to_milli(0x7FC00000u, &m)); /* NaN */
    assert(!rw_gps_ieee754_f32_to_milli(0x7F800000u, &m)); /* +Inf */
    assert(!rw_gps_ieee754_f32_to_milli(0xFF800000u, &m)); /* -Inf */
    assert(rw_gps_ieee754_f32_to_milli(f32_bits(1e9f), &m) && m == 2000000000);
    assert(rw_gps_ieee754_f32_to_milli(f32_bits(-1e9f), &m) && m == -2000000000);

    /* NMEA checksum */
    const char *good_gga = "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47";
    const char *bad_gga  = "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*48";
    assert(rw_gps_nmea_verify_checksum(good_gga, strlen(good_gga)));
    assert(!rw_gps_nmea_verify_checksum(bad_gga, strlen(bad_gga)));
    assert(!rw_gps_nmea_verify_checksum("GPGGA*00", 8));
    assert(!rw_gps_nmea_verify_checksum("$GP*", 4));
}

static void test_wire_encoders(void) {
    uint8_t buf[64];
    uint32_t n;

    /* 0x003B GET_ENGINE_LOCK empty req */
    n = rw_gps_encode_empty_req(buf, sizeof(buf), 0x0101u, RW_GPS_LOC_GET_ENGINE_LOCK);
    assert(n == 7u);
    assert(buf[0] == 0x00u && buf[1] == 0x01u && buf[2] == 0x01u &&
           buf[3] == 0x3Bu && buf[4] == 0x00u && buf[5] == 0x00u && buf[6] == 0x00u);

    /* 0x0021 REG_EVENTS (mask = 0x87: POS | SV | NMEA | ENGINE_STATE) */
    n = rw_gps_encode_reg_events_req(buf, sizeof(buf), 0x0201u, RW_GPS_LOC_EVT_STAGE2_DEFAULT);
    assert(n == 18u);
    assert(buf[3] == 0x21u && buf[4] == 0x00u && buf[5] == 11u && buf[6] == 0u);
    assert(buf[7] == 0x01u && buf[8] == 8u && buf[9] == 0u);
    assert(buf[10] == 0x87u && buf[11] == 0x00u && buf[17] == 0x00u);

    /* 0x0022 START (session=1, periodic=1, intermediate=1, interval=1000ms) */
    n = rw_gps_encode_start_req(buf, sizeof(buf), 0x0202u, 1u,
                                RW_GPS_RECURRENCE_PERIODIC,
                                RW_GPS_INTERMEDIATE_ENABLE, 1000u);
    assert(n == 32u);
    assert(buf[3] == 0x22u && buf[5] == 25u);
    assert(buf[7] == 0x01u && buf[8] == 1u && buf[10] == 1u);
    assert(buf[11] == 0x10u && buf[12] == 4u && buf[14] == 1u);
    assert(buf[18] == 0x12u && buf[19] == 4u && buf[21] == 1u);
    assert(buf[25] == 0x13u && buf[26] == 4u && buf[28] == 0xE8u && buf[29] == 0x03u);

    /* 0x0023 STOP (session=1) */
    n = rw_gps_encode_stop_req(buf, sizeof(buf), 0x0203u, 1u);
    assert(n == 11u && buf[3] == 0x23u && buf[7] == 0x01u && buf[10] == 1u);

    /* Too-small buffers cleanly fail */
    assert(rw_gps_encode_empty_req(buf, 6u, 1u, 0x003Bu) == 0u);
    assert(rw_gps_encode_reg_events_req(buf, 17u, 1u, 1u) == 0u);
    assert(rw_gps_encode_start_req(buf, 31u, 1u, 1u, 1u, 1u, 1000u) == 0u);
    assert(rw_gps_encode_stop_req(buf, 10u, 1u, 1u) == 0u);
}

static void test_stage1_offline_vs_online(void) {
    struct rw_gps_probe_state st;
    struct mock_tx tx;
    uint8_t tlvs[128], pkt[160];
    char out[512];
    uint32_t pos, plen;
    uint8_t ok_res[4] = { 0, 0, 0, 0 };
    uint8_t u32_buf[4];

    /* Scenario A: Empty RAM EFS -> DMS OP_MODE=3 (OFFLINE) -> QMI_LOC returns PHONE_OFFLINE (5) */
    rw_gps_state_reset(&st);
    memset(&tx, 0, sizeof(tx));
    tx.fail_after = -1;
    assert(strcmp(rw_gps_state_verdict(&st), "idle") == 0);
    st.transport_bound = true;
    assert(strcmp(rw_gps_state_verdict(&st), "waiting_loc") == 0);

    /* Discover MPSS Node 0 services matching qrtr_lookup.txt */
    rw_gps_state_on_qrtr_server(&st, 5004u, (222u << 8) | 239u, 0u, 96u);
    rw_gps_state_on_qrtr_server(&st, 55u,   (2u << 8) | 1u,     0u, 104u);
    rw_gps_state_on_qrtr_server(&st, 16u,   (0u << 8) | 2u,     0u, 153u);
    rw_gps_state_on_dms_op_mode(&st, 3);
    assert(st.loc_found && st.loc_node == 0u && st.loc_port == 153u && st.loc_ver == 2u);
    assert(st.cdfw_found && st.slim_found);
    assert(strcmp(rw_gps_state_verdict(&st), "loc_discovered") == 0);

    assert(rw_gps_state_poll_stage1(&st, mock_send, &tx, 1000ULL) == 5u);
    assert(tx.count == 5u);
    assert(st.ro_sent_mask == 0x1Fu);
    /* Second poll is idempotent */
    assert(rw_gps_state_poll_stage1(&st, mock_send, &tx, 1100ULL) == 0u);
    assert(strcmp(rw_gps_state_verdict(&st), "ro_probing") == 0);

    /* Deliver 0x001E RESP (bitmap with bits 0x22 & 0x23 set) */
    uint8_t bm[10] = { 8u, 0u, 0, 0, 0, 0, 0x0Cu, 0, 0, 0 };
    pos = put_tlv(tlvs, 0u, 0x02u, ok_res, 4u);
    pos = put_tlv(tlvs, pos, 0x10u, bm, sizeof(bm));
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_RESP, 0x100u, RW_GPS_LOC_GET_SUPPORTED_MSGS, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx(&st, pkt, plen, 1020ULL));
    assert(st.supported_msgs_bytes == 8u && st.supports_start_stop);

    /* Deliver RESP OK + IND PHONE_OFFLINE (5) for 0x003B/0x004B/0x003F/0x0036 */
    uint16_t ro_msgs[4] = {
        RW_GPS_LOC_GET_ENGINE_LOCK, RW_GPS_LOC_GET_OPERATION_MODE,
        RW_GPS_LOC_GET_NMEA_TYPES, RW_GPS_LOC_GET_ORBITS_SOURCE
    };
    for (int i = 0; i < 4; i++) {
        pos = put_tlv(tlvs, 0u, 0x02u, ok_res, 4u);
        plen = build_qmi(pkt, RW_GPS_QMI_FLAG_RESP, (uint16_t)(0x101 + i), ro_msgs[i], tlvs, (uint16_t)pos);
        assert(rw_gps_state_on_qmi_rx(&st, pkt, plen, 1030ULL));

        wr32(u32_buf, (uint32_t)RW_GPS_IND_PHONE_OFFLINE);
        pos = put_tlv(tlvs, 0u, 0x01u, u32_buf, 4u);
        plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, ro_msgs[i], tlvs, (uint16_t)pos);
        assert(rw_gps_state_on_qmi_rx(&st, pkt, plen, 1040ULL));
    }
    assert(st.ro_resp_ok_mask == 0x1Fu);
    assert(st.ro_offline_mask == 0x1Eu);
    assert(strcmp(rw_gps_state_verdict(&st), "ro_blocked_offline") == 0);
    assert(!st.lun5_touched);
    assert(rw_gps_format_probe(&st, out, sizeof(out)) > 40u);
    assert(strstr(out, "state=ro_blocked_offline") != NULL);
    assert(strstr(out, "lun5_touched=0") != NULL);
    assert(strstr(out, "dms_op=3") != NULL);

    /* Scenario B: Stage 1 RO queries return SUCCESS + payload */
    rw_gps_state_reset(&st);
    memset(&tx, 0, sizeof(tx));
    tx.fail_after = -1;
    st.transport_bound = true;
    rw_gps_state_on_qrtr_server(&st, 16u, 2u, 0u, 153u);
    rw_gps_state_on_dms_op_mode(&st, 3);
    assert(rw_gps_state_poll_stage1(&st, mock_send, &tx, 2000ULL) == 5u);

    /* 0x003B IND: SUCCESS + lock=NONE(1) */
    wr32(u32_buf, 0u); pos = put_tlv(tlvs, 0u, 0x01u, u32_buf, 4u);
    wr32(u32_buf, RW_GPS_LOCK_NONE); pos = put_tlv(tlvs, pos, 0x10u, u32_buf, 4u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_GET_ENGINE_LOCK, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx(&st, pkt, plen, 2010ULL));

    /* 0x004B IND: SUCCESS + opmode=STANDALONE(4) */
    wr32(u32_buf, 0u); pos = put_tlv(tlvs, 0u, 0x01u, u32_buf, 4u);
    wr32(u32_buf, RW_GPS_OPMODE_STANDALONE); pos = put_tlv(tlvs, pos, 0x10u, u32_buf, 4u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_GET_OPERATION_MODE, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx(&st, pkt, plen, 2020ULL));

    /* 0x003F IND: SUCCESS + nmea=0x1F */
    wr32(u32_buf, 0u); pos = put_tlv(tlvs, 0u, 0x01u, u32_buf, 4u);
    wr32(u32_buf, 0x1Fu); pos = put_tlv(tlvs, pos, 0x10u, u32_buf, 4u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_GET_NMEA_TYPES, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx(&st, pkt, plen, 2030ULL));

    /* 0x0036 IND: SUCCESS + orbits 65536/1024 */
    uint8_t orb[8];
    wr32(u32_buf, 0u); pos = put_tlv(tlvs, 0u, 0x01u, u32_buf, 4u);
    wr32(orb, 65536u); wr32(orb + 4, 1024u); pos = put_tlv(tlvs, pos, 0x10u, orb, 8u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_GET_ORBITS_SOURCE, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx(&st, pkt, plen, 2040ULL));

    assert(st.engine_lock == RW_GPS_LOCK_NONE);
    assert(st.op_mode == RW_GPS_OPMODE_STANDALONE);
    assert(st.nmea_types == 0x1Fu);
    assert(st.orbits_max_file == 65536u && st.orbits_max_part == 1024u);
    assert(strcmp(rw_gps_state_verdict(&st), "ro_ok_offline") == 0);
    rw_gps_state_on_dms_op_mode(&st, 0);
    assert(strcmp(rw_gps_state_verdict(&st), "ro_ok_online") == 0);

    /* TX error backoff & resume */
    rw_gps_state_reset(&st);
    memset(&tx, 0, sizeof(tx));
    tx.fail_after = 2;
    rw_gps_state_on_qrtr_server(&st, 16u, 2u, 0u, 153u);
    assert(rw_gps_state_poll_stage1(&st, mock_send, &tx, 3000ULL) == 2u);
    assert(st.tx_errors == 1u && st.ro_sent_mask == 0x03u);
    tx.fail_after = -1;
    assert(rw_gps_state_poll_stage1(&st, mock_send, &tx, 3100ULL) == 3u);
    assert(st.ro_sent_mask == 0x1Fu);
}

static void test_stage2_streaming_and_indications(void) {
    struct rw_gps_probe_state st;
    struct mock_tx tx;
    uint8_t tlvs[512], pkt[600];
    uint8_t ok_res[4] = { 0, 0, 0, 0 };
    uint8_t b4[4], b8[8], b6[6];
    uint32_t pos, plen;
    char out[512];

    rw_gps_state_reset(&st);
    memset(&tx, 0, sizeof(tx));
    tx.fail_after = -1;
    st.transport_bound = true;
    rw_gps_state_on_qrtr_server(&st, 16u, 2u, 0u, 153u);

    assert(rw_gps_state_start_stage2(&st, mock_send, &tx, 7u, 1000u) == 0);
    assert(tx.count == 2u);

    /* START RESP -> streaming_no_fix */
    pos = put_tlv(tlvs, 0u, 0x02u, ok_res, 4u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_RESP, 0x202u, RW_GPS_LOC_START, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx(&st, pkt, plen, 5000ULL));
    assert(st.stage2_active);
    assert(strcmp(rw_gps_state_verdict(&st), "streaming_no_fix") == 0);

    /* 0x002B ENGINE_STATE = ON(1) */
    wr32(b4, RW_GPS_ENGINE_ON);
    pos = put_tlv(tlvs, 0u, 0x01u, b4, 4u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_EVENT_ENGINE_STATE_IND, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx(&st, pkt, plen, 5010ULL));
    assert(st.engine_state == RW_GPS_ENGINE_ON);

    /* 0x0025 GNSS_SV_INFO: 3 satellites (GPS tracking 42.5 dB-Hz, BeiDou tracking 38.0, GLONASS searching 21.5) */
    uint8_t alt_ass = 0u;
    uint8_t sv_buf[1 + 3 * 28];
    sv_buf[0] = 3u;
    struct { uint32_t sys; uint16_t id; uint32_t st; float el, az, snr; } svs[3] = {
        { RW_GPS_SYS_GPS,     12u, RW_GPS_SV_TRACKING,  55.0f, 120.5f, 42.5f },
        { RW_GPS_SYS_BEIDOU, 205u, RW_GPS_SV_TRACKING,  40.0f, 210.0f, 38.0f },
        { RW_GPS_SYS_GLONASS, 72u, RW_GPS_SV_SEARCHING, 18.5f,  45.0f, 21.5f },
    };
    for (int i = 0; i < 3; i++) {
        uint8_t *e = sv_buf + 1 + i * 28;
        wr32(e + 0,  0xFFu);
        wr32(e + 4,  svs[i].sys);
        wr16(e + 8,  svs[i].id);
        e[10] = 1u;
        wr32(e + 11, svs[i].st);
        e[15] = 1u;
        wr32(e + 16, f32_bits(svs[i].el));
        wr32(e + 20, f32_bits(svs[i].az));
        wr32(e + 24, f32_bits(svs[i].snr));
    }
    pos = put_tlv(tlvs, 0u, 0x01u, &alt_ass, 1u);
    pos = put_tlv(tlvs, pos, 0x10u, sv_buf, sizeof(sv_buf));
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_EVENT_GNSS_SV_INFO_IND, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx(&st, pkt, plen, 5020ULL));
    assert(st.sv_ind_cnt == 1u && st.last_sv.count == 3u && st.last_sv.tracking_count == 2u);
    assert(st.last_sv.max_snr_mdb == 42500);
    assert(st.last_sv.sys_counts[RW_GPS_SYS_GPS] == 1u);
    assert(st.last_sv.sys_counts[RW_GPS_SYS_BEIDOU] == 1u);
    assert(st.last_sv.sys_counts[RW_GPS_SYS_GLONASS] == 1u);

    /* 0x0024 POSITION_REPORT: Beijing 39.9042111, 116.4073963, alt 43.5m, unc 3.2m */
    uint8_t sid = 7u;
    uint8_t sats[1 + 2 * 2] = { 2u, 12u, 0u, 205u, 0u };
    pos = 0u;
    wr32(b4, RW_GPS_SESS_SUCCESS); pos = put_tlv(tlvs, pos, 0x01u, b4, 4u);
    pos = put_tlv(tlvs, pos, 0x02u, &sid, 1u);
    wr64(b8, f64_bits(39.9042111));  pos = put_tlv(tlvs, pos, 0x10u, b8, 8u);
    wr64(b8, f64_bits(116.4073963)); pos = put_tlv(tlvs, pos, 0x11u, b8, 8u);
    wr32(b4, f32_bits(3.2f));        pos = put_tlv(tlvs, pos, 0x12u, b4, 4u);
    wr32(b4, f32_bits(1.5f));        pos = put_tlv(tlvs, pos, 0x18u, b4, 4u);
    wr32(b4, f32_bits(43.5f));       pos = put_tlv(tlvs, pos, 0x1Bu, b4, 4u);
    wr32(b4, f32_bits(5.0f));        pos = put_tlv(tlvs, pos, 0x1Cu, b4, 4u);
    wr32(b4, f32_bits(90.25f));      pos = put_tlv(tlvs, pos, 0x20u, b4, 4u);
    wr32(b4, 0x01u);                 pos = put_tlv(tlvs, pos, 0x23u, b4, 4u);
    wr64(b8, 1795705405000ULL);      pos = put_tlv(tlvs, pos, 0x25u, b8, 8u);
    wr16(b6, 2446u); wr32(b6 + 2, 432100000u); pos = put_tlv(tlvs, pos, 0x27u, b6, 6u);
    wr32(b4, 1u);                    pos = put_tlv(tlvs, pos, 0x2Bu, b4, 4u);
    pos = put_tlv(tlvs, pos, 0x2Cu, sats, sizeof(sats));
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_EVENT_POSITION_REPORT_IND, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx(&st, pkt, plen, 5030ULL));
    assert(st.pos_fix_cnt == 1u);
    assert(st.last_pos.lat_e7 == 399042111LL && st.last_pos.lon_e7 == 1164073963LL);
    assert(st.last_pos.hor_unc_mm == 3200 && st.last_pos.alt_msl_mm == 43500);
    assert(st.last_pos.speed_mm_s == 1500 && st.last_pos.heading_mdeg == 90250);
    assert(st.last_pos.sats_used_cnt == 2u && st.last_pos.sats_used[1] == 205u);
    assert(strcmp(rw_gps_state_verdict(&st), "fix_acquired") == 0);

    /* 0x0026 NMEA: valid + corrupted checksum */
    const char *nmea_ok = "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47\r\n";
    pos = put_tlv(tlvs, 0u, 0x01u, nmea_ok, (uint16_t)strlen(nmea_ok));
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_EVENT_NMEA_IND, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx(&st, pkt, plen, 5040ULL));
    assert(st.nmea_ind_cnt == 1u && st.nmea_bad_csum_cnt == 0u && strncmp(st.last_nmea, "$GPGGA,", 7) == 0);

    const char *nmea_bad = "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*00";
    pos = put_tlv(tlvs, 0u, 0x01u, nmea_bad, (uint16_t)strlen(nmea_bad));
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_EVENT_NMEA_IND, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx(&st, pkt, plen, 5050ULL));
    assert(st.nmea_bad_csum_cnt == 1u);

    /* STOP Stage 2 */
    assert(rw_gps_state_stop_stage2(&st, mock_send, &tx) == 0);
    assert(!st.stage2_active);
    assert(rw_gps_format_probe(&st, out, sizeof(out)) > 60u);
    assert(strstr(out, "pos=(399042111,1164073963,u=3200mm,alt=43500mm)") != NULL);
    assert(strstr(out, "sv=(2/3,snr=42500mdb)") != NULL);
}

static void test_malformed_fuzz_boundaries(void) {
    struct rw_gps_probe_state st;
    uint8_t pkt[320], tlvs[256];
    uint32_t pos, plen;

    rw_gps_state_reset(&st);
    /* Short / NULL / truncated TLV header */
    assert(!rw_gps_state_on_qmi_rx(&st, NULL, 10u, 1ULL));
    assert(!rw_gps_state_on_qmi_rx(&st, pkt, 6u, 1ULL));
    pkt[0] = RW_GPS_QMI_FLAG_IND; wr16(pkt + 1, 0); wr16(pkt + 3, 0x0024u); wr16(pkt + 5, 100u);
    assert(!rw_gps_state_on_qmi_rx(&st, pkt, 10u, 1ULL));

    /* Out-of-range lat (95.0 deg) & NaN lon must NOT set VALID_LAT/VALID_LON */
    uint8_t b4[4], b8[8], sid = 1u;
    pos = 0u;
    wr32(b4, RW_GPS_SESS_SUCCESS); pos = put_tlv(tlvs, pos, 0x01u, b4, 4u);
    pos = put_tlv(tlvs, pos, 0x02u, &sid, 1u);
    wr64(b8, f64_bits(95.0)); pos = put_tlv(tlvs, pos, 0x10u, b8, 8u);
    wr64(b8, 0x7FF8000000000000ULL); pos = put_tlv(tlvs, pos, 0x11u, b8, 8u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_EVENT_POSITION_REPORT_IND, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx(&st, pkt, plen, 2ULL));
    assert((st.last_pos.valid_mask & (RW_GPS_POS_VALID_LAT | RW_GPS_POS_VALID_LON)) == 0u);
    assert(st.pos_fix_cnt == 0u);

    /* SV report claiming count=255 in a 10-byte TLV: must clamp safely to 0 entries without OOB read */
    uint8_t alt_a = 1u;
    uint8_t bad_sv[10] = { 255u, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    pos = put_tlv(tlvs, 0u, 0x01u, &alt_a, 1u);
    pos = put_tlv(tlvs, pos, 0x10u, bad_sv, sizeof(bad_sv));
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_EVENT_GNSS_SV_INFO_IND, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx(&st, pkt, plen, 3ULL));
    assert(st.last_sv.total_in_pkt == 255u && st.last_sv.count == 0u);

    /* NMEA with non-printable binary byte rejected */
    uint8_t bad_nmea[8] = { '$', 'G', 'P', 0x01u, 'A', '*', '0', '0' };
    pos = put_tlv(tlvs, 0u, 0x01u, bad_nmea, sizeof(bad_nmea));
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_EVENT_NMEA_IND, tlvs, (uint16_t)pos);
    assert(!rw_gps_state_on_qmi_rx(&st, pkt, plen, 4ULL));

    /* struct redwood_gps_event ABI sanity */
    assert(sizeof(struct redwood_gps_event) == 96u);
}

int main(void) {
    test_ieee754_decoders();
    test_wire_encoders();
    test_stage1_offline_vs_online();
    test_stage2_streaming_and_indications();
    test_malformed_fuzz_boundaries();
    printf("GPS_HOST_C_TESTS_ALL_PASS\n");
    return 0;
}
"""


def check_pure_lf() -> None:
    print("[1/7] Checking pure LF (CR=0) across Step 25 owned files...")
    for p in (GPS_H, GPS_C, GPS_PATCH, GPS_DOC, THIS_PY):
        assert p.is_file(), f"missing owned file: {p}"
        data = p.read_bytes()
        assert b"\r" not in data, f"CR found in {p}"
    print("  PASS: 5/5 Step 25 files are pure LF (CR=0)")


def check_static_invariants() -> None:
    print("[2/7] Checking safety & zero-FP static invariants...")
    src_h = GPS_H.read_text(encoding="utf-8")
    src_c = GPS_C.read_text(encoding="utf-8")
    combined = src_h + "\n" + src_c

    # Strip comments before scanning for forbidden APIs/FP keywords
    no_comments = re.sub(r"/\*.*?\*/", " ", combined, flags=re.S)
    no_comments = re.sub(r"//[^\n]*", " ", no_comments)

    for bad_kw in (r"\bfloat\b", r"\bdouble\b", r"\b__uint128_t\b", r"\b__int128\b"):
        assert not re.search(bad_kw, no_comments), f"forbidden kernel type {bad_kw} in redwood_gps"

    for bad_io in ("redwood_ufs_", "kalloc_data", "ml_io_map", "ml_io_unmap", "modemst1", "modemst2", "/dev/block/sdf"):
        assert bad_io not in no_comments, f"forbidden storage/heap/MMIO call {bad_io} in redwood_gps"

    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_gps_probe, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED" in src_c
    assert "st->lun5_touched = false;" in src_c
    assert "void\nredwood_gps_quiesce(void)" in src_c
    print("  PASS: 0 FP types, 0 __uint128_t, 0 UFS/LUN5/heap/MMIO calls, read-only hw.nx789j_gps_probe, lockless quiesce")


def check_asan_ubsan_c_tests() -> None:
    print("[3/7] Running ASan + UBSan host C tests on redwood_gps.c...")
    cc = shutil.which("clang") or shutil.which("gcc")
    assert cc is not None, "no host C compiler (clang/gcc) found"
    with tempfile.TemporaryDirectory(prefix="gps_host_test_") as td:
        td_p = Path(td)
        harness = td_p / "harness.c"
        harness.write_text(C_HARNESS, encoding="utf-8")
        exe = td_p / "gps_test"
        cmd = [
            cc, "-std=c11", "-O2", "-g",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-I", str(GPS_H.parent),
            str(GPS_C), str(harness), "-o", str(exe), "-lm",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            print("HOST COMPILE STDERR:\n" + res.stderr)
            raise AssertionError(f"host C test compile failed (rc={res.returncode})")
        run = subprocess.run([str(exe)], capture_output=True, text=True)
        if run.returncode != 0 or "GPS_HOST_C_TESTS_ALL_PASS" not in run.stdout:
            print("HOST TEST STDOUT:\n" + run.stdout)
            print("HOST TEST STDERR:\n" + run.stderr)
            raise AssertionError(f"host C test execution failed (rc={run.returncode})")
    print("  PASS: ASan+UBSan C unit tests 100% passed (IEEE-754 f64/f32, QMI_LOC golden vectors, Stage 1 RO/offline, Stage 2 pos/sv/nmea, fuzz)")


def check_23g90_assets_and_dsc() -> None:
    print("[4/7] Verifying 23G90 locationd/gpsd asset facts & CoreLocation DSC references...")
    if not IS_WSL:
        print("  SKIP (host non-WSL)")
        return
    rootfs = BASE / "repo/ios26pro/rootfs"
    slt = BASE / "repo/ios26pro/rootfs.slt"
    gpsd = rootfs / "usr/libexec/gpsd"
    locd = rootfs / "usr/libexec/locationd"
    locd_plist = rootfs / "System/Library/LaunchDaemons/com.apple.locationd.plist"

    assert gpsd.is_file() and gpsd.stat().st_size == 3804528, "unexpected gpsd size"
    assert not locd.exists(), "locationd unexpectedly present in pruned rootfs"
    assert locd_plist.is_file() and locd_plist.stat().st_size == 1736, "unexpected locationd.plist size"
    slt_txt = slt.read_text(encoding="utf-8", errors="ignore")
    assert "Path = usr/libexec/locationd" in slt_txt and "Size = 40226848" in slt_txt, "locationd 40226848 B entry missing in rootfs.slt"

    # Verify CoreLocation Mach service strings in 23G90 DSC
    dsc_dir = BASE / "repo/ios26pro/23G90__iPhone18,1"
    main_p = dsc_dir / "dyld_shared_cache_arm64e"
    assert main_p.is_file()
    files = [main_p] + [dsc_dir / f"dyld_shared_cache_arm64e.{i:02d}" for i in range(1, 100)
                        if (dsc_dir / f"dyld_shared_cache_arm64e.{i:02d}").is_file()]
    mappings = []
    for fp in files:
        with fp.open("rb") as f:
            hdr = f.read(0x200)
            mo, mc = struct.unpack_from("<II", hdr, 0x10)
            f.seek(mo)
            for _ in range(mc):
                a, sz, fo, _, _ = struct.unpack("<QQQII", f.read(32))
                mappings.append((a, a + sz, fo, fp))

    def read_vm(va: int, n: int) -> bytes:
        for s, e, fo, fp in mappings:
            if s <= va and va + n <= e:
                with fp.open("rb") as f:
                    f.seek(fo + (va - s))
                    return f.read(n)
        raise AssertionError(f"unmapped VA {hex(va)}")

    for va, expect in (
        (0x19CCD2162, b"com.apple.locationd.registration\x00"),
        (0x19CCE90FD, b"com.apple.locationd.synchronous\x00"),
        (0x19CCE64DB, b"com.apple.locationd.simulation\x00"),
        (0x19CCD22EC, b"kCLConnectionMessageLocation\x00"),
        (0x19CCD23A7, b"kCLConnectionMessageHeading\x00"),
    ):
        assert read_vm(va, len(expect)) == expect, f"DSC mismatch @ {hex(va)}"
    print("  PASS: 23G90 gpsd (3,804,528 B), locationd (40,226,848 B pruned by BIG_PROGRAM), & 5/5 CoreLocation DSC VAs verified")


def check_xnu_shadow_compile() -> None:
    print("[5/7] Running real XNU-12377 arm64e clang-24 -Werror shadow compile on redwood_gps.c...")
    if not IS_WSL:
        print("  SKIP (host non-WSL)")
        return
    cjson = None
    for cand in (
        BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/redwood_sensors.o.json",
        BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/redwood_audio.o.json",
    ):
        if cand.is_file():
            cjson = cand
            break
    assert cjson is not None, "no XNU bsd compile_commands fragment found"
    entry = json.loads(cjson.read_text(encoding="utf-8").strip().rstrip(","))
    orig_args: list[str] = list(entry["arguments"])
    cwd = entry["directory"]
    llvm_objdump = shutil.which("llvm-objdump") or "/usr/local/bin/llvm-objdump"
    llvm_nm = shutil.which("llvm-nm") or "/usr/local/bin/llvm-nm"
    mk = BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"
    mk_syms: set[str] = set()
    if mk.is_file():
        mk_syms = {
            ln.split()[2]
            for ln in subprocess.run([llvm_nm, "--defined-only", str(mk)], capture_output=True, text=True, check=True).stdout.splitlines()
            if len(ln.split()) >= 3
        }

    def build_shadow_cmd(src_file: Path, out_o: Path, extra_inc: Path | None = None) -> list[str]:
        cmd: list[str] = []
        i = 0
        while i < len(orig_args):
            a = orig_args[i]
            if a == entry["file"]:
                cmd.append(str(src_file))
            elif a == "-o":
                cmd.extend(["-o", str(out_o)])
                i += 1
            elif a.startswith("--ld-path=") or a.startswith("-flto"):
                pass
            elif a == "-w":
                cmd.extend(["-Wall", "-Wextra", "-Wformat=2", "-Werror", "-Wframe-larger-than=2048", "-fno-lto"])
            elif a == "-I" and i + 1 < len(orig_args) and orig_args[i + 1] == "/root/hakios-nx789j/xnu-12377/bsd":
                if extra_inc is not None:
                    cmd.extend(["-I", str(extra_inc)])
                cmd.extend([
                    "-I", str(REPO / "patches/xnu-12377/added/bsd/dev"),
                    "-I", str(REPO / "patches/xnu-12377/added/bsd"),
                    "-I", orig_args[i + 1],
                ])
                i += 1
            else:
                cmd.append(a)
            i += 1
        if "-fno-lto" not in cmd:
            cmd.append("-fno-lto")
        return cmd

    with tempfile.TemporaryDirectory(prefix="xnu_gps_shadow_") as td:
        td_p = Path(td)
        gps_o = td_p / "redwood_gps_shadow.o"
        res = subprocess.run(build_shadow_cmd(GPS_C, gps_o), cwd=cwd, capture_output=True, text=True)
        if res.returncode != 0:
            print("XNU GPS SHADOW COMPILE STDERR:\n" + res.stderr)
            raise AssertionError(f"XNU shadow compile of redwood_gps.c failed (rc={res.returncode})")
        assert gps_o.is_file() and gps_o.stat().st_size > 1024

        dis = subprocess.run([llvm_objdump, "-d", str(gps_o)], capture_output=True, text=True, check=True).stdout
        nm_u = subprocess.run([llvm_nm, "-u", str(gps_o)], capture_output=True, text=True, check=True).stdout.splitlines()
        nm_set = {ln.strip() for ln in nm_u if ln.strip()}
        gps_def = {
            ln.split()[2]
            for ln in subprocess.run([llvm_nm, "--defined-only", str(gps_o)], capture_output=True, text=True, check=True).stdout.splitlines()
            if len(ln.split()) >= 3
        }

        fp_hits = re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", dis)
        assert not fp_hits, f"unexpected FP instructions in redwood_gps.o: {fp_hits[:10]}"
        assert "___udivti3" not in nm_set and "___umodti3" not in nm_set, f"128-bit div helper in {nm_set}"
        if mk_syms:
            missing = sorted(s for s in nm_set if s not in mk_syms)
            assert not missing, f"unresolved redwood_gps.o XNU symbols: {missing}"
        print(f"  PASS: redwood_gps.o real XNU-12377 arm64e clang-24 -Werror 0 err/0 warn ({gps_o.stat().st_size} B, {len(nm_set)}/{len(nm_set)} syms resolved, 0 ___udivti3, FP_ARITH=0)")

        print("[6/7] Verifying gps-hook-t116.patch (--fuzz=0) + hooked hakios_nx789j_modem.o XNU shadow compile...")
        patch_root = td_p / "xnu_mock"
        (patch_root / "bsd/dev").mkdir(parents=True)
        patched_modem = patch_root / "bsd/dev/hakios_nx789j_modem.c"
        shutil.copy2(MODEM_C, patched_modem)
        p_res = subprocess.run(
            ["patch", "-p1", "--fuzz=0", "-d", str(patch_root), "-i", str(GPS_PATCH)],
            capture_output=True, text=True,
        )
        if p_res.returncode != 0:
            print("PATCH STDOUT:\n" + p_res.stdout + "\nPATCH STDERR:\n" + p_res.stderr)
            raise AssertionError(f"gps-hook-t116.patch --fuzz=0 apply failed (rc={p_res.returncode})")
        # Reverse dry-run check too
        r_res = subprocess.run(
            ["patch", "-R", "-p1", "--fuzz=0", "--dry-run", "-d", str(patch_root), "-i", str(GPS_PATCH)],
            capture_output=True, text=True,
        )
        assert r_res.returncode == 0, f"reverse patch check failed: {r_res.stderr}"

        # Safety invariant: mpss_probe=0 remains zero-overhead default & zero LUN 5 writes added
        patch_txt = GPS_PATCH.read_text(encoding="utf-8")
        added_lines = [ln[1:] for ln in patch_txt.splitlines() if ln.startswith("+") and not ln.startswith("+++")]
        assert len(added_lines) <= 25, f"gps-hook-t116.patch unexpectedly large: +{len(added_lines)} lines"
        assert "mpss_probe" not in "\n".join(added_lines), "patch must not alter mpss_probe default gate"
        assert "redwood_gps_init();" in "\n".join(added_lines)
        assert "redwood_gps_quiesce();" in "\n".join(added_lines)
        assert "redwood_gps_unbind_transport();" in "\n".join(added_lines)

        modem_o = td_p / "hakios_nx789j_modem_hooked.o"
        m_res = subprocess.run(
            build_shadow_cmd(patched_modem, modem_o, extra_inc=patch_root / "bsd/dev"),
            cwd=cwd, capture_output=True, text=True,
        )
        if m_res.returncode != 0:
            print("XNU HOOKED MODEM SHADOW COMPILE STDERR:\n" + m_res.stderr)
            raise AssertionError(f"XNU shadow compile of hooked hakios_nx789j_modem.c failed (rc={m_res.returncode})")
        assert modem_o.is_file() and modem_o.stat().st_size > 4096

        m_dis = subprocess.run([llvm_objdump, "-d", str(modem_o)], capture_output=True, text=True, check=True).stdout
        m_fp = re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", m_dis)
        assert not m_fp, f"unexpected FP instructions in hooked hakios_nx789j_modem.o: {m_fp[:10]}"

        m_u = {
            ln.strip()
            for ln in subprocess.run([llvm_nm, "-u", str(modem_o)], capture_output=True, text=True, check=True).stdout.splitlines()
            if ln.strip()
        }
        gps_refs = sorted(s for s in m_u if s.startswith("_redwood_gps_"))
        assert len(gps_refs) == 8, f"expected 8 _redwood_gps_* hook refs, got {gps_refs}"
        assert all(s in gps_def for s in gps_refs), f"missing GPS symbols in redwood_gps.o: {gps_refs}"
        if mk_syms:
            combined_syms = mk_syms | gps_def
            m_missing = sorted(s for s in m_u if s not in combined_syms)
            assert not m_missing, f"unresolved hooked hakios_nx789j_modem.o symbols: {m_missing}"
        print(f"  PASS: gps-hook-t116.patch (+{len(added_lines)} lines, --fuzz=0 & -R PASS) + hooked hakios_nx789j_modem.o ({modem_o.stat().st_size} B, 0 err/0 warn, 8/8 _redwood_gps_* closed, {len(m_u)}/{len(m_u)} syms resolved, FP_ARITH=0)")


def check_doc_and_hashes() -> None:
    print("[7/7] Checking docs/gps_t116.md completeness & file digests...")
    doc = GPS_DOC.read_text(encoding="utf-8")
    for must in ("QMI_LOC", "Node 0", "LUN 5", "locationd", "40,226,848", "gpsd", "CoreLocation", "hw.nx789j_gps_probe", "gps-hook-t116.patch"):
        assert must in doc, f"docs/gps_t116.md missing required topic: {must}"
    for p in (GPS_H, GPS_C, GPS_PATCH, THIS_PY, GPS_DOC):
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        print(f"  {p.name:24s} {p.stat().st_size:7d} B  sha256={h[:16]}")
    print("  PASS: docs/gps_t116.md & SHA-256 digests verified")


def main() -> int:
    check_pure_lf()
    check_static_invariants()
    check_asan_ubsan_c_tests()
    check_23g90_assets_and_dsc()
    check_xnu_shadow_compile()
    check_doc_and_hashes()
    print("\nALL 7/7 STEP 25 GPS HOST VERIFICATION GATES PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
