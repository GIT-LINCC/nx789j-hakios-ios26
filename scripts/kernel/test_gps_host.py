#!/usr/bin/env python3
"""
Host verification harness for P1 #6 (SM8750 NX789J GNSS / QMI_LOC full positioning & hybrid fusion).

Gates:
  [1/7] Pure LF (CR=0) check across all GNSS & location owned files.
  [2/7] Static safety invariant check (zero LUN 5 / sdf / EFS disk writes, zero FP types,
        zero dynamic kernel heap allocations, lockless quiesce, read-only hw.nx789j_gps_probe).
  [3/7] ASan + UBSan host C unit tests covering:
        - Bidirectional pure-integer IEEE-754 binary64 <-> 1e-7 deg & binary32 <-> milli-units
        - All QMI_LOC wire-format golden vectors (0x001E/0x0021/0x0022/0x0023/0x0035/0x0036/
          0x0037/0x0038/0x0039/0x003B/0x003E/0x003F/0x004A/0x004B)
        - Stage 1 two-phase RESP+IND state machine (OFFLINE blocked vs RO success)
        - Stage 2 configured start/stop, XTRA stop-and-wait chunked injection, UTC & coarse pos assist
        - 64-slot 96 B event ring & 32-slot 144 B NMEA ring overflow/pop tests
        - Fuzz / malformed / truncated / OOB / NaN / Inf / oversized array hardening
        - Userland inject_location26.c GNSS+Wi-Fi hybrid fusion & outlier spike rejection
        - Userland redwood_gnssd.c CLSimulationManager FSM (1 Hz push + 8 s indoor Wi-Fi WPS fallback)
          and XTRA chunk preparation
  [4/7] 23G90 live asset & DSC consistency verification (when available on host).
  [5/7] Real XNU-12377 arm64e clang -Wall -Wextra -Wformat=2 -Werror -Wframe-larger-than=2048
        shadow compile on redwood_gps.c (0 err/0 warn, FP_ARITH=0, 0 ___udivti3, syms closed).
  [6/7] gps-hook-t116.patch (--fuzz=0 & -R) + hooked hakios_nx789j_modem.o XNU shadow compile.
  [7/7] SHA-256 & size digest summary.
"""
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BASE = Path("/root/hakios-nx789j")
ON_LINUX = sys.platform.startswith("linux")

GPS_H = REPO / "patches/xnu-12377/added/bsd/dev/redwood_gps.h"
GPS_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_gps.c"
GPS_PATCH = REPO / "patches/xnu-12377/gps-hook-t116.patch"
MODEM_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_modem.c"
GPS_DOC = REPO / "docs/gps_t116.md"
INJECT_LOC_C = REPO / "userland/inject_location26.c"
GNSSD_C = REPO / "userland/redwood_gnssd.c"
GNSSD_PLIST = REPO / "userland/com.redwood.gnssd.plist"
GNSS_EKF_H = REPO / "userland/redwood_gnss_ekf.h"
VERIFY_LIVE_PY = REPO / "scripts/userland/verify_bio_gnss_live.py"
THIS_PY = Path(__file__).resolve()

C_HARNESS_KERNEL = r"""
#include <assert.h>
#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "redwood_gps.h"

extern void rw_gps_state_on_transport_unbind(struct rw_gps_probe_state *st);
struct rw_gps_ro_retry_ctx {
    uint8_t  retries[RW_GPS_RO_QUERY_COUNT];
    uint64_t last_retry_ms;
    uint32_t retry_sent_cnt;
    uint32_t unhandled_ind_cnt;
    uint16_t last_unhandled_ind_msg;
    bool     post_set_nmea_reprobed;
};
extern void rw_gps_ro_retry_reset(struct rw_gps_ro_retry_ctx *rc);
extern bool rw_gps_ro_slot_needs_serial_retry(const struct rw_gps_probe_state *st,
    const struct rw_gps_ro_retry_ctx *rc, unsigned idx);
extern uint32_t rw_gps_state_poll_stage1_recovery(struct rw_gps_probe_state *st,
    struct rw_gps_ro_retry_ctx *rc, rw_gps_tx_fn tx_fn, void *tx_ctx, uint64_t now_ms);
extern void rw_gps_note_unhandled_ind(struct rw_gps_ro_retry_ctx *rc,
    const uint8_t *qmi_pkt, uint32_t len);
extern size_t rw_gps_format_gnss_stats(const struct rw_gps_probe_state *st,
    const struct rw_gps_ring *ring, uint32_t writer_opens, uint32_t quiesced,
    char *buf, size_t cap);
extern size_t rw_gps_format_gnss_stats_ex(const struct rw_gps_probe_state *st,
    const struct rw_gps_ring *ring, uint32_t writer_opens, uint32_t quiesced,
    const struct rw_gps_ro_retry_ctx *rc, char *buf, size_t cap);

static uint64_t f64_bits(double v) {
    uint64_t u = 0;
    memcpy(&u, &v, sizeof(u));
    return u;
}

static double bits_f64(uint64_t u) {
    double v = 0.0;
    memcpy(&v, &u, sizeof(v));
    return v;
}

static uint32_t f32_bits(float v) {
    uint32_t u = 0;
    memcpy(&u, &v, sizeof(u));
    return u;
}

static float bits_f32(uint32_t u) {
    float v = 0.0f;
    memcpy(&v, &u, sizeof(v));
    return v;
}

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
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
    uint32_t src_port[32];
    uint32_t dst_node[32];
    uint32_t dst_port[32];
    uint32_t len[32];
    uint8_t  pkt[32][RW_GPS_MAX_XTRA_QMI_REQ];
};

static int mock_send(void *ctx, uint32_t src_port, uint32_t dst_node,
                     uint32_t dst_port, const uint8_t *qmi_pkt, uint32_t len) {
    struct mock_tx *m = (struct mock_tx *)ctx;
    if (m->fail_after >= 0 && (int)m->count >= m->fail_after) {
        return EIO;
    }
    assert(m->count < 32u);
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

static void test_bidirectional_ieee754(void) {
    int64_t e7 = 0;
    int32_t m = 0;
    uint64_t b64 = 0;
    uint32_t b32 = 0;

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
    };
    for (size_t i = 0; i < sizeof(cases64) / sizeof(cases64[0]); i++) {
        assert(rw_gps_ieee754_f64_to_e7(f64_bits(cases64[i].deg), &e7));
        int64_t diff = e7 - cases64[i].expect;
        if (diff < 0) diff = -diff;
        assert(diff <= 1LL);

        /* Reverse pure-integer encode -> bit-exact within 1 ULP of (double)expect / 1e7 */
        assert(rw_gps_e7_to_ieee754_f64(cases64[i].expect, &b64));
        double got_d = bits_f64(b64);
        double want_d = (double)cases64[i].expect / 1e7;
        assert(fabs(got_d - want_d) <= 1e-13);
        int64_t rt = 0;
        assert(rw_gps_ieee754_f64_to_e7(b64, &rt));
        assert(rt == cases64[i].expect);
    }
    assert(!rw_gps_e7_to_ieee754_f64(1800000001LL, &b64));
    assert(!rw_gps_e7_to_ieee754_f64(-1800000001LL, &b64));
    assert(!rw_gps_e7_to_ieee754_f64(0LL, NULL));
    assert(!rw_gps_ieee754_f64_to_e7(0x7FF8000000000000ULL, &e7));
    assert(!rw_gps_ieee754_f64_to_e7(0x7FF0000000000000ULL, &e7));

    struct { float v; int32_t expect; } cases32[] = {
        { 0.0f,       0 },
        { 42.5f,      42500 },
        { -12.345f,  -12345 },
        { 0.001f,     1 },
        { 359.99f,    359990 },
        { 48.25f,     48250 },
        { 25000.0f,   25000000 },
    };
    for (size_t i = 0; i < sizeof(cases32) / sizeof(cases32[0]); i++) {
        assert(rw_gps_ieee754_f32_to_milli(f32_bits(cases32[i].v), &m));
        int32_t diff = m - cases32[i].expect;
        if (diff < 0) diff = -diff;
        assert(diff <= 1);

        assert(rw_gps_milli_to_ieee754_f32(cases32[i].expect, &b32));
        float got_f = bits_f32(b32);
        float want_f = (float)((double)cases32[i].expect / 1000.0);
        assert(fabsf(got_f - want_f) <= 1e-3f);
        int32_t rt32 = 0;
        assert(rw_gps_ieee754_f32_to_milli(b32, &rt32));
        assert(abs(rt32 - cases32[i].expect) <= 1);
    }
    assert(!rw_gps_milli_to_ieee754_f32(2000000001, &b32));
    assert(!rw_gps_milli_to_ieee754_f32(0, NULL));

    const char *good_gga = "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47";
    const char *bad_gga  = "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*48";
    assert(rw_gps_nmea_verify_checksum(good_gga, strlen(good_gga)));
    assert(!rw_gps_nmea_verify_checksum(bad_gga, strlen(bad_gga)));
}

static void test_all_qmi_loc_wire_encoders(void) {
    uint8_t buf[RW_GPS_MAX_XTRA_QMI_REQ];
    uint32_t n;

    /* 0x004A SET_OPERATION_MODE (STANDALONE=4) */
    n = rw_gps_encode_set_op_mode_req(buf, sizeof(buf), 0x0210u, RW_GPS_OPMODE_STANDALONE);
    assert(n == 14u && rd16(buf + 3) == 0x004Au && rd16(buf + 5) == 7u);
    assert(buf[7] == 0x01u && rd16(buf + 8) == 4u && rd32(buf + 10) == 4u);
    assert(rw_gps_encode_set_op_mode_req(buf, sizeof(buf), 1u, 0u) == 0u);
    assert(rw_gps_encode_set_op_mode_req(buf, sizeof(buf), 1u, 99u) == 0u);

    /* 0x003E SET_NMEA_TYPES */
    n = rw_gps_encode_set_nmea_types_req(buf, sizeof(buf), 0x0211u, RW_GPS_NMEA_DEFAULT_MASK);
    assert(n == 14u && rd16(buf + 3) == 0x003Eu && rd32(buf + 10) == RW_GPS_NMEA_DEFAULT_MASK);

    /* 0x0038 INJECT_UTC_TIME (TLV 0x01 u64 + 0x02 u32 + 0x10 s32) */
    n = rw_gps_encode_inject_utc_req(buf, sizeof(buf), 0x0212u, 1795705405000ULL, 1500u, RW_GPS_TIME_SRC_NTP);
    assert(n == 32u && rd16(buf + 3) == 0x0038u && rd16(buf + 5) == 25u);
    assert(buf[7] == 0x01u && rd16(buf + 8) == 8u && rd64(buf + 10) == 1795705405000ULL);
    assert(buf[18] == 0x02u && rd16(buf + 19) == 4u && rd32(buf + 21) == 1500u);
    assert(buf[25] == 0x10u && rd16(buf + 26) == 4u && rd32(buf + 28) == (uint32_t)RW_GPS_TIME_SRC_NTP);
    assert(rw_gps_encode_inject_utc_req(buf, sizeof(buf), 1u, 0ULL, 1000u, 1) == 0u);

    /* 0x0039 INJECT_POSITION (Beijing Wi-Fi coarse seed) */
    struct redwood_gps_ioctl_pos p = {
        .lat_e7 = 399042111LL,
        .lon_e7 = 1164073963LL,
        .hor_unc_mm = 35000,
        .pos_source = RW_GPS_POS_SRC_WIFI,
        .utc_ms = 1795705405000ULL,
        .hor_conf = 68u,
        .hor_rel = RW_GPS_REL_MEDIUM,
    };
    n = rw_gps_encode_inject_pos_req(buf, sizeof(buf), 0x0213u, &p);
    assert(n == 65u && rd16(buf + 3) == 0x0039u);
    assert(buf[7] == 0x10u && rd16(buf + 8) == 8u);
    assert(fabs(bits_f64(rd64(buf + 10)) - 39.9042111) < 1e-12);
    assert(buf[18] == 0x11u && rd16(buf + 19) == 8u);
    assert(fabs(bits_f64(rd64(buf + 21)) - 116.4073963) < 1e-12);
    assert(buf[29] == 0x12u && rd16(buf + 30) == 4u && fabsf(bits_f32(rd32(buf + 32)) - 35.0f) < 1e-3f);

    /* 0x0035 INJECT_PREDICTED_ORBITS_DATA (XTRA chunk) */
    struct redwood_gps_ioctl_xtra_part xp;
    memset(&xp, 0, sizeof(xp));
    xp.total_size = 2048u;
    xp.total_parts = 2u;
    xp.part_num = 1u;
    xp.data_len = 1024u;
    xp.format_type = RW_GPS_ORBITS_FMT_XTRA;
    for (uint32_t i = 0; i < 1024u; i++) xp.data[i] = (uint8_t)(i & 0xFFu);
    n = rw_gps_encode_inject_orbits_req(buf, sizeof(buf), 0x0214u, &xp);
    assert(n == RW_GPS_QMI_HDR_LEN + 29u + 1024u);
    assert(rd16(buf + 3) == 0x0035u);
    assert(buf[7] == 0x01u && rd32(buf + 10) == 2048u);
    assert(buf[14] == 0x02u && rd16(buf + 17) == 2u);
    assert(buf[19] == 0x03u && rd16(buf + 22) == 1u);
    assert(buf[24] == 0x04u && rd16(buf + 25) == 1026u && rd16(buf + 27) == 1024u);
    assert(buf[29] == 0u && buf[29 + 255] == 255u);
    assert(buf[29 + 1024] == 0x10u && rd32(buf + 29 + 1024 + 3) == 0u);
}

static void test_stage2_full_flow_xtra_and_rings(void) {
    struct rw_gps_probe_state st;
    struct rw_gps_ring ring;
    struct mock_tx tx;
    uint8_t scratch[RW_GPS_MAX_XTRA_QMI_REQ];
    uint8_t tlvs[512], pkt[600];
    uint8_t ok_res[4] = { 0, 0, 0, 0 };
    uint8_t b4[4], b8[8], b2[2];
    uint32_t pos, plen;

    rw_gps_state_reset(&st);
    rw_gps_ring_reset(&ring);
    memset(&tx, 0, sizeof(tx));
    tx.fail_after = -1;

    /* Deferred start before transport bound -> queues pending commands */
    struct redwood_gps_ioctl_start cfg = {
        .session_id = 3u,
        .op_mode = RW_GPS_OPMODE_MSB,
        .nmea_mask = RW_GPS_NMEA_DEFAULT_MASK,
        .min_interval_ms = 1000u,
    };
    assert(rw_gps_state_start_configured(&st, NULL, NULL, &cfg) == ENOTCONN);
    assert((st.pending_cmd_mask & RW_GPS_CMD_START_SESSION) != 0u);

    /* Bind transport & discover QMI_LOC svc=16 on MPSS Node 0 */
    st.transport_bound = true;
    rw_gps_state_on_qrtr_server(&st, 16u, 2u, 0u, 153u);
    rw_gps_state_on_dms_op_mode(&st, 0);

    /* poll_runtime sends 5 Stage1 RO + SET_NMEA + SET_OPMODE + REG_EVENTS + START = 9 pkts */
    uint32_t sent = rw_gps_state_poll_runtime(&st, mock_send, &tx, 1000ULL);
    assert(sent == 9u && tx.count == 9u && st.pending_cmd_mask == 0u);

    /* Deliver 0x0036 ORBITS_SOURCE (max_file=65536, max_part=1024) */
    uint8_t orb[8];
    wr32(b4, 0u); pos = put_tlv(tlvs, 0u, 0x01u, b4, 4u);
    wr32(orb, 65536u); wr32(orb + 4, 1024u); pos = put_tlv(tlvs, pos, 0x10u, orb, 8u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_GET_ORBITS_SOURCE, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1010ULL, 1010ULL));
    assert(st.orbits_max_file == 65536u && st.orbits_max_part == 1024u);

    /* Deliver 0x0037 ORBITS_VALIDITY IND */
    uint8_t val10[10];
    wr64(val10, 1795700000ULL); wr16(val10 + 8, 72u);
    wr32(b4, 0u); pos = put_tlv(tlvs, 0u, 0x01u, b4, 4u);
    pos = put_tlv(tlvs, pos, 0x10u, val10, 10u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_GET_ORBITS_VALIDITY, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1020ULL, 1020ULL));
    assert(st.orbits_valid_start_utc == 1795700000ULL && st.orbits_valid_hours == 72u);

    /* Inject UTC (0x0038) + Coarse Pos (0x0039) + receive IND OK */
    struct redwood_gps_ioctl_utc utc = { 1795705405000ULL, 2000u, RW_GPS_TIME_SRC_NTP };
    assert(rw_gps_state_inject_utc(&st, mock_send, &tx, &utc) == 0);
    wr32(b4, 0u); pos = put_tlv(tlvs, 0u, 0x01u, b4, 4u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_INJECT_UTC_TIME, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1030ULL, 1030ULL));
    assert(st.utc_inject_ok_cnt == 1u);

    struct redwood_gps_ioctl_pos cpos = { 399042111LL, 1164073963LL, 40000, RW_GPS_POS_SRC_WIFI, 1795705405000ULL, 68u, RW_GPS_REL_MEDIUM, 0u };
    assert(rw_gps_state_inject_pos(&st, mock_send, &tx, &cpos) == 0);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_INJECT_POSITION, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1040ULL, 1040ULL));
    assert(st.pos_inject_ok_cnt == 1u);

    /* Stop-and-wait XTRA 2-part injection test */
    struct redwood_gps_ioctl_xtra_part xp;
    memset(&xp, 0, sizeof(xp));
    xp.total_size = 1500u; xp.total_parts = 2u; xp.part_num = 1u; xp.data_len = 1024u;
    assert(rw_gps_state_inject_xtra_part(&st, mock_send, &tx, &xp, scratch, sizeof(scratch)) == 0);
    assert(st.xtra_inflight);
    /* Second send while inflight must return EBUSY */
    xp.part_num = 2u; xp.data_len = 476u;
    assert(rw_gps_state_inject_xtra_part(&st, mock_send, &tx, &xp, scratch, sizeof(scratch)) == EBUSY);
    /* Deliver part 1 IND ack */
    wr32(b4, 0u); pos = put_tlv(tlvs, 0u, 0x01u, b4, 4u);
    wr16(b2, 1u); pos = put_tlv(tlvs, pos, 0x10u, b2, 2u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_INJECT_PREDICTED_ORBITS, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1050ULL, 1050ULL));
    assert(!st.xtra_inflight && st.xtra_parts_acked == 1u);
    /* Now send part 2 & ack */
    assert(rw_gps_state_inject_xtra_part(&st, mock_send, &tx, &xp, scratch, sizeof(scratch)) == 0);
    wr32(b4, 0u); pos = put_tlv(tlvs, 0u, 0x01u, b4, 4u);
    wr16(b2, 2u); pos = put_tlv(tlvs, pos, 0x10u, b2, 2u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_INJECT_PREDICTED_ORBITS, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1060ULL, 1060ULL));
    assert(!st.xtra_inflight && st.xtra_parts_acked == 2u);

    /* Position + NMEA indications populate /dev/redwood-gps rings */
    pos = put_tlv(tlvs, 0u, 0x02u, ok_res, 4u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_RESP, 0x200u, RW_GPS_LOC_START, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1070ULL, 1070ULL));

    uint8_t sid = 3u;
    pos = 0u;
    wr32(b4, RW_GPS_SESS_SUCCESS); pos = put_tlv(tlvs, pos, 0x01u, b4, 4u);
    pos = put_tlv(tlvs, pos, 0x02u, &sid, 1u);
    wr64(b8, f64_bits(39.9042111)); pos = put_tlv(tlvs, pos, 0x10u, b8, 8u);
    wr64(b8, f64_bits(116.4073963)); pos = put_tlv(tlvs, pos, 0x11u, b8, 8u);
    wr32(b4, f32_bits(4.5f)); pos = put_tlv(tlvs, pos, 0x12u, b4, 4u);
    wr32(b4, f32_bits(45.0f)); pos = put_tlv(tlvs, pos, 0x1Bu, b4, 4u);
    wr64(b8, 1795705405000ULL); pos = put_tlv(tlvs, pos, 0x25u, b8, 8u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_EVENT_POSITION_REPORT_IND, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1080ULL, 99999ULL));

    struct redwood_gps_event ev;
    assert(rw_gps_ring_pop_event(&ring, &ev));
    assert(ev.magic == RW_GPS_EVENT_MAGIC && ev.type == RW_GPS_EVENT_TYPE_POSITION);
    assert(ev.lat_e7 == 399042111LL && ev.lon_e7 == 1164073963LL && ev.hor_unc_mm == 4500);

    const char *nmea = "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47\r\n";
    pos = put_tlv(tlvs, 0u, 0x01u, nmea, (uint16_t)strlen(nmea));
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_EVENT_NMEA_IND, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1090ULL, 100000ULL));

    struct redwood_gps_nmea_record nr;
    assert(rw_gps_ring_pop_nmea(&ring, &nr));
    assert(nr.flags == 1u && strncmp(nr.sentence, "$GPGGA,", 7) == 0);
    assert(!rw_gps_ring_pop_nmea(&ring, &nr));

    /* Ring overflow safety */
    for (uint32_t i = 0; i < RW_GPS_EVT_RING_CAP + 10u; i++) {
        ev.utc_ms = i;
        rw_gps_ring_push_event(&ring, &ev);
    }
    assert(ring.evt_drops == 10u);
    assert(rw_gps_ring_pop_event(&ring, &ev) && ev.utc_ms == 10u);

    /* Status ioctl & probe string invariants */
    struct redwood_gps_ioctl_status gst;
    rw_gps_state_fill_status(&st, &gst);
    assert(gst.lun5_touched == 0u && gst.xtra_parts_acked == 2u && gst.pos_fix_cnt == 1u);
    char out[512];
    assert(rw_gps_format_probe(&st, out, sizeof(out)) > 60u);
    assert(strstr(out, "lun5_touched=0") != NULL && strstr(out, "xtra=2/2") != NULL);
}

static void test_wave6_ttff_agnss_watchdog_and_per_pid_ring(void) {
    struct rw_gps_probe_state st;
    struct rw_gps_ring ring;
    struct mock_tx tx;
    uint8_t scratch[RW_GPS_MAX_XTRA_QMI_REQ];
    uint8_t tlvs[256], pkt[320], b4[4], b8[8];
    uint32_t pos, plen;

    rw_gps_state_reset(&st);
    rw_gps_ring_reset(&ring);
    memset(&tx, 0, sizeof(tx));
    tx.fail_after = -1;

    /* 1. Verify LOC_START TLV 0x11 horizontalAccuracyLevel (LOW=1, HIGH=3) */
    uint8_t sbuf[64];
    uint32_t slen = rw_gps_encode_start_req_ex(sbuf, sizeof(sbuf), 0x0250u, 1u,
        RW_GPS_RECURRENCE_PERIODIC, RW_GPS_ACCURACY_LOW, RW_GPS_INTERMEDIATE_ENABLE, 5000u);
    assert(slen == RW_GPS_QMI_HDR_LEN + 32u && rd16(sbuf + 3) == RW_GPS_LOC_START);
    assert(sbuf[7 + 4 + 7] == 0x11u && rd32(sbuf + 7 + 4 + 7 + 3) == RW_GPS_ACCURACY_LOW);

    /* 2. Deferred UTC + Coarse Position queued before MPSS LOC appears -> flushed BEFORE START */
    struct redwood_gps_ioctl_utc utc = { 1795705500000ULL, 1500u, RW_GPS_TIME_SRC_NTP };
    struct redwood_gps_ioctl_pos cpos = { 399042111LL, 1164073963LL, 30000, RW_GPS_POS_SRC_WIFI, 1795705500000ULL, 68u, RW_GPS_REL_MEDIUM, 0u };
    struct redwood_gps_ioctl_start cfg = { .session_id = 2u, .op_mode = RW_GPS_OPMODE_STANDALONE, .nmea_mask = RW_GPS_NMEA_DEFAULT_MASK, .min_interval_ms = 1000u };
    assert(rw_gps_state_inject_utc(&st, NULL, NULL, &utc) == ENOTCONN);
    assert(rw_gps_state_inject_pos(&st, NULL, NULL, &cpos) == ENOTCONN);
    assert(rw_gps_state_start_configured(&st, NULL, NULL, &cfg) == ENOTCONN);
    assert((st.pending_cmd_mask & (RW_GPS_CMD_INJECT_UTC | RW_GPS_CMD_INJECT_POS | RW_GPS_CMD_START_SESSION)) ==
           (RW_GPS_CMD_INJECT_UTC | RW_GPS_CMD_INJECT_POS | RW_GPS_CMD_START_SESSION));

    /* Late MPSS discovery -> poll_runtime sends 5 RO + UTC(0x38) + POS(0x39) + NMEA + OPMODE + REG + START = 11 pkts */
    st.transport_bound = true;
    rw_gps_state_on_qrtr_server(&st, 16u, 2u, 0u, 153u);
    uint32_t sent = rw_gps_state_poll_runtime(&st, mock_send, &tx, 5000ULL);
    assert(sent == 11u && tx.count == 11u && st.pending_cmd_mask == 0u);
    assert(rd16(tx.pkt[5] + 3) == RW_GPS_LOC_INJECT_UTC_TIME);
    assert(rd16(tx.pkt[6] + 3) == RW_GPS_LOC_INJECT_POSITION);
    assert(rd16(tx.pkt[9] + 3) == RW_GPS_LOC_REG_EVENTS);
    assert(rd16(tx.pkt[10] + 3) == RW_GPS_LOC_START);
    /* Verify REG_EVENTS includes upstream A-GNSS request masks (1<<4, 1<<5, 1<<6, 1<<8) */
    uint64_t reg_mask = rd64(tx.pkt[9] + 10);
    assert((reg_mask & RW_GPS_LOC_EVT_INJECT_TIME_REQ) != 0ULL);
    assert((reg_mask & RW_GPS_LOC_EVT_INJECT_ORBITS_REQ) != 0ULL);
    assert((reg_mask & RW_GPS_LOC_EVT_INJECT_POS_REQ) != 0ULL);
    assert((reg_mask & RW_GPS_LOC_EVT_FIX_SESSION_STATE) != 0ULL);

    /* 3. Stage 1 RO auto-retry on DMS OFFLINE (5) -> ONLINE (0) transition */
    rw_gps_state_on_dms_op_mode(&st, 5); /* SHUTTING_DOWN */
    wr32(b4, RW_GPS_IND_PHONE_OFFLINE); pos = put_tlv(tlvs, 0u, 0x01u, b4, 4u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_GET_ENGINE_LOCK, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 5100ULL, 5100ULL));
    assert((st.ro_offline_mask & (1u << RW_GPS_ROQ_ENGINE_LOCK)) != 0u);
    rw_gps_state_on_dms_op_mode(&st, 0); /* ONLINE -> clears offline slot for automatic retry */
    assert(st.ro_offline_mask == 0u && !st.ro[RW_GPS_ROQ_ENGINE_LOCK].sent);
    assert(rw_gps_state_poll_stage1(&st, mock_send, &tx, 5200ULL) == 1u);

    /* 4. XTRA 3000 ms watchdog timeout clears permanent EBUSY wedge */
    struct redwood_gps_ioctl_xtra_part xp;
    memset(&xp, 0, sizeof(xp));
    xp.total_size = 1024u; xp.total_parts = 1u; xp.part_num = 1u; xp.data_len = 1024u;
    assert(rw_gps_state_inject_xtra_part(&st, mock_send, &tx, &xp, scratch, sizeof(scratch)) == 0);
    assert(st.xtra_inflight);
    (void)rw_gps_state_poll_runtime(&st, mock_send, &tx, 6000ULL); /* stamps xtra_sent_ms=6000 */
    assert(st.xtra_inflight);
    (void)rw_gps_state_poll_runtime(&st, mock_send, &tx, 9001ULL); /* >= 3000ms -> watchdog timeout! */
    assert(!st.xtra_inflight && st.xtra_last_ind_status == RW_GPS_IND_TIMEOUT && st.xtra_timeout_cnt == 1u);

    /* 5. Upstream A-GNSS IND (0x0028/0x0029/0x002A/0x002C) + TTFF + non-destructive GET_LAST_FIX */
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_EVENT_INJECT_TIME_REQ_IND, NULL, 0u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 9100ULL, 9100ULL));
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_EVENT_INJECT_ORBITS_REQ_IND, NULL, 0u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 9110ULL, 9110ULL));
    wr32(b4, 1u); pos = put_tlv(tlvs, 0u, 0x01u, b4, 4u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_EVENT_FIX_SESSION_STATE_IND, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 9120ULL, 9120ULL));
    assert(st.assist_req_cnt == 2u && st.fix_session_state == 1u);

    /* Deliver first valid fix at t=9500ms (started at t=5000ms -> TTFF=4500ms) */
    uint8_t sid = 2u;
    pos = 0u;
    wr32(b4, RW_GPS_SESS_SUCCESS); pos = put_tlv(tlvs, pos, 0x01u, b4, 4u);
    pos = put_tlv(tlvs, pos, 0x02u, &sid, 1u);
    wr64(b8, f64_bits(39.9042111)); pos = put_tlv(tlvs, pos, 0x10u, b8, 8u);
    wr64(b8, f64_bits(116.4073963)); pos = put_tlv(tlvs, pos, 0x11u, b8, 8u);
    wr32(b4, f32_bits(3.0f)); pos = put_tlv(tlvs, pos, 0x12u, b4, 4u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_EVENT_POSITION_REPORT_IND, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 9500ULL, 9500ULL));
    assert(st.last_ttff_ms == 4500u && st.has_last_valid_fix);

    struct redwood_gps_event snap;
    assert(rw_gps_state_fill_last_fix(&st, &snap) && snap.lat_e7 == 399042111LL && snap.hor_unc_mm == 3000);

    /* 6. Per-PID non-stealing /dev/redwood-gps ring cursors (gnssd=101 + Maps=202 both see all 4 events!) */
    struct redwood_gps_event ev;
    assert(rw_gps_ring_has_event_for_pid(&ring, 101) && rw_gps_ring_has_event_for_pid(&ring, 202));
    uint32_t c101 = 0u, c202 = 0u;
    while (rw_gps_ring_pop_event_for_pid(&ring, 101, &ev)) c101++;
    while (rw_gps_ring_pop_event_for_pid(&ring, 202, &ev)) c202++;
    assert(c101 == 4u && c202 == 4u);
    assert(ev.type == RW_GPS_EVENT_TYPE_POSITION && ev.lat_e7 == 399042111LL);

    /* 7. Wave 7-8: rw_gps_format_probe_ex exposes duty=(interval,acc) + per-PID ring(r=act/4,drop=N) */
    st.stage2_active = true;
    char pbuf[640];
    assert(rw_gps_format_probe_ex(&st, &ring, pbuf, sizeof(pbuf)) > 120u);
    assert(strstr(pbuf, "lun5_touched=0") != NULL);
    assert(strstr(pbuf, "duty=(1000ms,acc=3)") != NULL);
    assert(strstr(pbuf, "ring(r=2/4,drop=0)") != NULL);
    printf("E2E_GPS_PROBE_FIX: %s\n", pbuf);

    /* Wave 8: Monotonic outdoor follow-up fix sample (t2: fix=2/2, rx/tx advancing) */
    struct rw_gps_probe_state st_fix2 = st;
    st_fix2.pos_fix_cnt = st.pos_fix_cnt + 1u;
    st_fix2.pos_ind_cnt = st.pos_ind_cnt + 1u;
    st_fix2.rx_packets = st.rx_packets + 4u;
    st_fix2.tx_packets = st.tx_packets + 1u;
    assert(rw_gps_format_probe_ex(&st_fix2, &ring, pbuf, sizeof(pbuf)) > 120u);
    printf("E2E_GPS_PROBE_FIX2: %s\n", pbuf);

    /* Indoor low-power duty-cycle snapshot (t0: 5000ms, LOW=1, streaming_no_fix, 1 reader) */
    rw_gps_ring_release_pid(&ring, 202);
    struct rw_gps_probe_state st_lp = st;
    st_lp.pos_fix_cnt = 0u;
    st_lp.pos_ind_cnt = 1u;
    st_lp.rx_packets = (st.rx_packets > 2u) ? (st.rx_packets - 2u) : st.rx_packets;
    st_lp.tx_packets = (st.tx_packets > 1u) ? (st.tx_packets - 1u) : st.tx_packets;
    st_lp.last_ttff_ms = 0u;
    st_lp.desired_min_interval_ms = 5000u;
    st_lp.desired_accuracy_level = (uint8_t)RW_GPS_ACCURACY_LOW;
    assert(rw_gps_format_probe_ex(&st_lp, &ring, pbuf, sizeof(pbuf)) > 120u);
    assert(strstr(pbuf, "state=streaming_no_fix") != NULL);
    assert(strstr(pbuf, "duty=(5000ms,acc=1)") != NULL);
    assert(strstr(pbuf, "ring(r=1/4,drop=0)") != NULL);
    printf("E2E_GPS_PROBE_LP: %s\n", pbuf);

    rw_gps_ring_release_pid(&ring, 101);
}

struct fuzz_gps_tx {
    uint32_t sent;
    uint32_t fails;
    bool     inject_fail;
};

static int fuzz_gps_send(void *ctx, uint32_t src_port, uint32_t dst_node,
    uint32_t dst_port, const uint8_t *qmi_pkt, uint32_t len) {
    struct fuzz_gps_tx *ft = (struct fuzz_gps_tx *)ctx;
    (void)src_port; (void)dst_node; (void)dst_port;
    assert(qmi_pkt != NULL && len >= RW_GPS_QMI_HDR_LEN && len <= RW_GPS_MAX_XTRA_QMI_REQ);
    if (ft->inject_fail) {
        ft->fails++;
        return EIO;
    }
    ft->sent++;
    return 0;
}

static uint64_t gps_kfuzz_rng(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static void test_wave13_qmi_loc_50k_wire_fuzz(void) {
    struct rw_gps_probe_state st;
    struct rw_gps_ring ring;
    struct fuzz_gps_tx ftx;
    struct redwood_gps_event ev;
    struct redwood_gps_nmea_record nrec;
    struct redwood_gps_ioctl_status gst;
    uint8_t scratch[RW_GPS_MAX_XTRA_QMI_REQ];
    uint8_t pkt[320], tlvs[256], b4[4], b8[8];
    char pbuf[640];

    rw_gps_state_reset(&st);
    rw_gps_ring_reset(&ring);
    memset(&ftx, 0, sizeof(ftx));

    st.transport_bound = true;
    rw_gps_state_on_qrtr_server(&st, 16u, 2u, 0u, 153u);

    uint64_t rng = 0x6955F00D2026ULL;
    uint64_t now_ms = 1000ULL;
    uint32_t malformed_rx = 0u, valid_pos_rx = 0u, sv_rx = 0u, nmea_rx = 0u;
    uint32_t ssr_cycles = 0u, xtra_sent = 0u, ev_popped = 0u, nmea_popped = 0u;

    /*
     * 50,000-step deterministic kernel QMI LOC + 4-PID ring + XTRA + MPSS reconnect ASan+UBSan fuzz:
     *   - Truncated / zero-length / garbage / overflow-length TLV QMI packets
     *   - Valid & adversarial POSITION_REPORT / SV_INFO / NMEA / ASSIST_REQ / XTRA_IND packets
     *   - Random MPSS transport unbind/rebind & DMS OFFLINE<->ONLINE transitions mid-XTRA
     *   - Dynamic duty-cycle START (1000ms HIGH <-> 5000ms LOW) / STOP / UTC / POS / XTRA watchdog
     *   - 6 concurrent PIDs reading 4-slot LRU event ring + NMEA ring drain
     */
    for (uint32_t step = 0u; step < 50000u; step++) {
        uint64_t r = gps_kfuzz_rng(&rng);
        now_ms += 10ULL + (r % 400ULL);
        ftx.inject_fail = ((r & 0x3Fu) == 0u);
        uint32_t op = (uint32_t)((r >> 8) % 16u);

        switch (op) {
        case 0u: case 1u: case 2u: { /* Fully random & adversarial truncated/malformed QMI wire packets */
            uint32_t len = (uint32_t)((r >> 16) % 260u);
            for (uint32_t i = 0u; i < len; i++) {
                pkt[i] = (uint8_t)(gps_kfuzz_rng(&rng) & 0xFFu);
            }
            /* Bias 50% toward known LOC msg_ids with corrupted/overflowing TLV headers */
            if (len >= RW_GPS_QMI_HDR_LEN && ((r >> 24) & 1u) != 0u) {
                static const uint16_t k_mids[8] = {
                    RW_GPS_LOC_EVENT_POSITION_REPORT_IND,
                    RW_GPS_LOC_EVENT_GNSS_SV_INFO_IND,
                    RW_GPS_LOC_EVENT_NMEA_IND,
                    RW_GPS_LOC_EVENT_ENGINE_STATE_IND,
                    RW_GPS_LOC_EVENT_INJECT_TIME_REQ_IND,
                    RW_GPS_LOC_INJECT_PREDICTED_ORBITS,
                    RW_GPS_LOC_GET_ENGINE_LOCK,
                    RW_GPS_LOC_START,
                };
                pkt[0] = (uint8_t)((r >> 25) & 0x07u);
                wr16(pkt + 3, k_mids[(r >> 28) & 7u]);
                uint16_t claimed = (uint16_t)((r >> 32) & 0x3FFu);
                wr16(pkt + 5, claimed);
                if (len >= RW_GPS_QMI_HDR_LEN + 3u) {
                    pkt[7] = (uint8_t)((r >> 42) & 0x3Fu);
                    wr16(pkt + 8, (uint16_t)((r >> 48) & 0xFFFFu)); /* intentional huge TLV length */
                }
            }
            (void)rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, len, now_ms, now_ms);
            malformed_rx++;
            break;
        }
        case 3u: case 4u: { /* Valid QMI_LOC POSITION_REPORT_IND with varied coords & session status */
            uint32_t pos = 0u;
            uint32_t sess = ((r >> 16) % 3u == 0u) ? RW_GPS_SESS_IN_PROGRESS : RW_GPS_SESS_SUCCESS;
            uint8_t sid = (uint8_t)(1u + ((r >> 18) & 3u));
            double lat = -85.0 + (double)((r >> 20) % 17000u) * 0.01;
            double lon = -175.0 + (double)((r >> 34) % 35000u) * 0.01;
            wr32(b4, sess); pos = put_tlv(tlvs, pos, 0x01u, b4, 4u);
            pos = put_tlv(tlvs, pos, 0x02u, &sid, 1u);
            wr64(b8, f64_bits(lat)); pos = put_tlv(tlvs, pos, 0x10u, b8, 8u);
            wr64(b8, f64_bits(lon)); pos = put_tlv(tlvs, pos, 0x11u, b8, 8u);
            wr32(b4, f32_bits(2.5f + (float)((r >> 48) % 20u))); pos = put_tlv(tlvs, pos, 0x12u, b4, 4u);
            uint32_t plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u,
                RW_GPS_LOC_EVENT_POSITION_REPORT_IND, tlvs, (uint16_t)pos);
            assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, now_ms, now_ms));
            valid_pos_rx++;
            break;
        }
        case 5u: { /* Valid SV_INFO_IND with 0..6 SVs + extreme SNR */
            uint8_t sv_buf[200];
            uint8_t cnt = (uint8_t)((r >> 16) % 5u);
            sv_buf[0] = cnt;
            uint32_t off = 1u;
            for (uint8_t k = 0u; k < cnt; k++) {
                wr32(sv_buf + off, 0x3Fu); off += 4u;
                wr32(sv_buf + off, 1u); off += 4u;
                wr16(sv_buf + off, (uint16_t)(1u + k)); off += 2u;
                wr32(sv_buf + off, (k & 1u) ? 2u : 1u); off += 4u;
                wr32(sv_buf + off, f32_bits(22.0f + (float)(k * 5u))); off += 4u;
                wr32(sv_buf + off, f32_bits(40.0f)); off += 4u;
                wr32(sv_buf + off, f32_bits(120.0f)); off += 4u;
            }
            uint32_t pos = put_tlv(tlvs, 0u, 0x10u, sv_buf, (uint16_t)off);
            uint32_t plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u,
                RW_GPS_LOC_EVENT_GNSS_SV_INFO_IND, tlvs, (uint16_t)pos);
            (void)rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, now_ms, now_ms);
            sv_rx++;
            break;
        }
        case 6u: { /* Valid & corrupted-checksum NMEA_IND */
            const char *ns = ((r >> 16) & 1u) ?
                "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47" :
                "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*FF";
            uint32_t pos = put_tlv(tlvs, 0u, 0x01u, (const uint8_t *)ns, (uint16_t)strlen(ns));
            uint32_t plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u,
                RW_GPS_LOC_EVENT_NMEA_IND, tlvs, (uint16_t)pos);
            (void)rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, now_ms, now_ms);
            nmea_rx++;
            break;
        }
        case 7u: { /* Dynamic duty-cycle START / STOP */
            if (((r >> 16) % 4u) == 0u) {
                (void)rw_gps_state_stop_stage2(&st, fuzz_gps_send, &ftx);
            } else {
                struct redwood_gps_ioctl_start cfg;
                memset(&cfg, 0, sizeof(cfg));
                cfg.session_id = 1u;
                cfg.reserved[0] = ((r >> 18) & 1u) ? (uint8_t)RW_GPS_ACCURACY_LOW : (uint8_t)RW_GPS_ACCURACY_HIGH;
                cfg.op_mode = RW_GPS_OPMODE_STANDALONE;
                cfg.nmea_mask = RW_GPS_NMEA_DEFAULT_MASK;
                cfg.min_interval_ms = ((r >> 18) & 1u) ? 5000u : 1000u;
                (void)rw_gps_state_start_configured(&st, fuzz_gps_send, &ftx, &cfg);
            }
            break;
        }
        case 8u: { /* XTRA part injection (valid + invalid data_len/part_num) + ack IND */
            if (((r >> 16) & 1u) == 0u) {
                struct redwood_gps_ioctl_xtra_part xp;
                memset(&xp, 0, sizeof(xp));
                xp.total_size = 2048u;
                xp.total_parts = 2u;
                xp.part_num = (uint16_t)((r >> 18) % 4u); /* includes invalid 0 and 3 */
                xp.data_len = (uint16_t)(((r >> 22) % 3u == 0u) ? 1200u : 512u); /* includes >1024 invalid */
                if (rw_gps_state_inject_xtra_part(&st, fuzz_gps_send, &ftx, &xp, scratch, sizeof(scratch)) == 0) {
                    xtra_sent++;
                }
            } else {
                wr32(b4, ((r >> 18) & 1u) ? 0u : 1u);
                uint32_t pos = put_tlv(tlvs, 0u, 0x01u, b4, 4u);
                uint32_t plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u,
                    RW_GPS_LOC_INJECT_PREDICTED_ORBITS, tlvs, (uint16_t)pos);
                (void)rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, now_ms, now_ms);
            }
            break;
        }
        case 9u: { /* Runtime poll + XTRA 3000ms watchdog advancement */
            if (((r >> 16) & 3u) == 0u) {
                now_ms += 3200ULL;
            }
            (void)rw_gps_state_poll_runtime(&st, fuzz_gps_send, &ftx, now_ms);
            break;
        }
        case 10u: { /* MPSS SSR disconnect/reconnect + DMS OFFLINE<->ONLINE churn */
            if (((r >> 16) & 1u) == 0u) {
                rw_gps_state_on_dms_op_mode(&st, ((r >> 17) & 1u) ? 5 : 0);
            } else {
                rw_gps_state_reset(&st);
                st.transport_bound = ((r >> 18) & 1u) != 0u;
                if (st.transport_bound) {
                    rw_gps_state_on_qrtr_server(&st, 16u, 2u, 0u, 153u + (uint32_t)((r >> 20) & 7u));
                }
                ssr_cycles++;
            }
            break;
        }
        case 11u: { /* UTC + Coarse Position assistance injection */
            if (((r >> 16) & 1u) == 0u) {
                struct redwood_gps_ioctl_utc utc = { 1795705500000ULL + now_ms, 1500u, RW_GPS_TIME_SRC_NTP };
                (void)rw_gps_state_inject_utc(&st, fuzz_gps_send, &ftx, &utc);
            } else {
                struct redwood_gps_ioctl_pos cpos = {
                    312304160LL, 1214737010LL, 25000, RW_GPS_POS_SRC_WIFI, 1795705500000ULL, 68u, RW_GPS_REL_MEDIUM, 0u
                };
                (void)rw_gps_state_inject_pos(&st, fuzz_gps_send, &ftx, &cpos);
            }
            break;
        }
        case 12u: case 13u: { /* 6-PID concurrent event ring consumption (4-slot LRU) + NMEA drain */
            int32_t pid = (int32_t)(200 + ((r >> 16) % 6u));
            if (((r >> 20) & 7u) == 0u) {
                rw_gps_ring_release_pid(&ring, pid);
            } else {
                for (int k = 0; k < 4 && rw_gps_ring_pop_event_for_pid(&ring, pid, &ev); k++) {
                    assert(ev.magic == RW_GPS_EVENT_MAGIC && ev.version == RW_GPS_EVENT_VERSION);
                    ev_popped++;
                }
            }
            while (rw_gps_ring_pop_nmea(&ring, &nrec)) {
                assert(nrec.len < RW_GPS_MAX_NMEA_LEN);
                nmea_popped++;
            }
            break;
        }
        case 14u: { /* Pure-integer bidirectional IEEE-754 boundary fuzz (subnormals, NaN, Inf, +-180) */
            uint64_t f64b = gps_kfuzz_rng(&rng);
            uint32_t f32b = (uint32_t)(f64b >> 32);
            int64_t e7 = 0;
            int32_t mm = 0;
            (void)rw_gps_ieee754_f64_to_e7(f64b, &e7);
            (void)rw_gps_ieee754_f32_to_milli(f32b, &mm);
            break;
        }
        default: { /* Status & sysctl formatting invariants */
            rw_gps_state_fill_status(&st, &gst);
            assert(gst.lun5_touched == 0u);
            size_t n = rw_gps_format_probe_ex(&st, &ring, pbuf, sizeof(pbuf));
            assert(n > 80u && n < sizeof(pbuf));
            assert(strstr(pbuf, "lun5_touched=0 efs=ram_shadow_ro") != NULL);
            break;
        }
        }

        /* Per-step hard hardware safety & counter invariants */
        assert(!st.lun5_touched);
        assert(st.pos_fix_cnt <= st.pos_ind_cnt);
        assert(st.last_sv.tracking_count <= st.last_sv.count && st.last_sv.count <= RW_GPS_MAX_SV_ENTRIES);
        assert(st.xtra_parts_acked <= st.xtra_total_parts);
        uint32_t act_r = 0u;
        for (uint32_t i = 0u; i < RW_GPS_MAX_READERS; i++) {
            if (ring.readers[i].active) act_r++;
        }
        assert(act_r <= RW_GPS_MAX_READERS);
    }

    assert(malformed_rx >= 6000u && valid_pos_rx >= 3000u && sv_rx >= 1500u && nmea_rx >= 1500u);
    assert(ssr_cycles >= 500u && ev_popped >= 1000u && nmea_popped >= 500u);
    (void)xtra_sent;
    printf("WAVE13_GPS_50K_FUZZ_PASS: steps=50000 malformed=%u pos=%u sv=%u nmea=%u ssr=%u ev_pop=%u lun5=0\n",
           malformed_rx, valid_pos_rx, sv_rx, nmea_rx, ssr_cycles, ev_popped);
}

static uint32_t w16_build_result_resp(uint8_t *out, uint16_t txn, uint16_t msg_id, uint16_t res, uint16_t err) {
    uint8_t tlvs[16], rval[4];
    wr16(rval, res);
    wr16(rval + 2, err);
    uint32_t tl = put_tlv(tlvs, 0u, 0x02u, rval, 4u);
    return build_qmi(out, RW_GPS_QMI_FLAG_RESP, txn, msg_id, tlvs, (uint16_t)tl);
}

static uint32_t w16_build_ind(uint8_t *out, uint16_t txn, uint16_t msg_id, uint32_t ind_st,
                              uint8_t extra_t, const void *extra_v, uint16_t extra_l) {
    uint8_t tlvs[32], stv[4];
    wr32(stv, ind_st);
    uint32_t tl = put_tlv(tlvs, 0u, 0x01u, stv, 4u);
    if (extra_v != NULL && extra_l > 0u) {
        tl = put_tlv(tlvs, tl, extra_t, extra_v, extra_l);
    }
    return build_qmi(out, RW_GPS_QMI_FLAG_IND, txn, msg_id, tlvs, (uint16_t)tl);
}

static void test_wave16_v58w7_live_online_promotion_and_ro_diag(void) {
    struct rw_gps_probe_state st;
    struct rw_gps_ring ring;
    struct mock_tx tx;
    uint8_t pkt[128], tlvs[64];
    char pbuf[640];

    rw_gps_state_reset(&st);
    rw_gps_ring_reset(&ring);
    memset(&tx, 0, sizeof(tx));
    tx.fail_after = -1;
    st.transport_bound = true;
    rw_gps_state_on_qrtr_server(&st, RW_GPS_QRTR_SVC_LOC, (0u << 8) | 2u, 0u, 135u);
    rw_gps_state_on_qrtr_server(&st, RW_GPS_QRTR_SVC_GNSS_CDFW, 1u, 0u, 136u);
    rw_gps_state_on_qrtr_server(&st, RW_GPS_QRTR_SVC_SLIM, 1u, 0u, 137u);
    assert(rw_gps_state_poll_stage1(&st, mock_send, &tx, 1000ULL) == 5u);
    assert(st.ro_sent_mask == 0x1fu && st.tx_packets == 5u);

    /* Replay exact #1158 live SM8750 v58-wave7 RX sequence (dms_op=-1, off=0x0, rx=8/0, tx=5/0):
     *   1) 0x001E GET_SUPPORTED_MSGS RESP (22B bitmap: bits 0x001E, 0x0022, 0x0023, 0x003B, 0x004B, 0x0036 + stage2 bits; NO 0x003F)
     */
    uint8_t supp_tlv[24];
    memset(supp_tlv, 0, sizeof(supp_tlv));
    supp_tlv[0] = 22u;
    supp_tlv[1] = 0u;
    const uint16_t supp_ids[] = {
        RW_GPS_LOC_GET_SUPPORTED_MSGS, RW_GPS_LOC_START, RW_GPS_LOC_STOP,
        RW_GPS_LOC_GET_ENGINE_LOCK, RW_GPS_LOC_GET_OPERATION_MODE, RW_GPS_LOC_GET_ORBITS_SOURCE,
        RW_GPS_LOC_SET_NMEA_TYPES, RW_GPS_LOC_SET_OPERATION_MODE,
        RW_GPS_LOC_INJECT_PREDICTED_ORBITS, RW_GPS_LOC_GET_ORBITS_VALIDITY,
        RW_GPS_LOC_INJECT_UTC_TIME, RW_GPS_LOC_INJECT_POSITION,
    };
    for (unsigned i = 0u; i < sizeof(supp_ids) / sizeof(supp_ids[0]); i++) {
        uint16_t mid = supp_ids[i];
        supp_tlv[2u + (mid >> 3)] |= (uint8_t)(1u << (mid & 7u));
    }
    uint8_t ok_res[4] = {0, 0, 0, 0};
    uint32_t tl = put_tlv(tlvs, 0u, 0x02u, ok_res, 4u);
    tl = put_tlv(tlvs, tl, 0x10u, supp_tlv, 24u);
    uint32_t plen = build_qmi(pkt, RW_GPS_QMI_FLAG_RESP, 0x0100u, RW_GPS_LOC_GET_SUPPORTED_MSGS, tlvs, (uint16_t)tl);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1010ULL, 1010000ULL));

    /* 2) 0x003B GET_ENGINE_LOCK RESP(ok) + IND(SUCCESS, lock=NONE=1) */
    uint32_t l_resp = w16_build_result_resp(pkt, 0x0101u, RW_GPS_LOC_GET_ENGINE_LOCK, 0u, 0u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, l_resp, 1020ULL, 1020000ULL));
    uint8_t u32_1[4] = {1, 0, 0, 0};
    uint32_t l_ind = w16_build_ind(pkt, 0x0101u, RW_GPS_LOC_GET_ENGINE_LOCK, 0u, 0x10u, u32_1, 4u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, l_ind, 1025ULL, 1025000ULL));

    /* 3) 0x004B GET_OPERATION_MODE RESP(ok) + IND(SUCCESS, STANDALONE=4) */
    l_resp = w16_build_result_resp(pkt, 0x0102u, RW_GPS_LOC_GET_OPERATION_MODE, 0u, 0u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, l_resp, 1030ULL, 1030000ULL));
    uint8_t u32_4[4] = {4, 0, 0, 0};
    l_ind = w16_build_ind(pkt, 0x0102u, RW_GPS_LOC_GET_OPERATION_MODE, 0u, 0x10u, u32_4, 4u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, l_ind, 1035ULL, 1035000ULL));

    /* 4) 0x003F GET_NMEA_TYPES RESP(FAILURE, QMI_ERR_NOT_SUPPORTED=94) -> bit 3 missing in ro_resp_ok_mask! */
    l_resp = w16_build_result_resp(pkt, 0x0103u, RW_GPS_LOC_GET_NMEA_TYPES, 1u, 94u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, l_resp, 1040ULL, 1040000ULL));

    /* 5) 0x0036 GET_ORBITS_SOURCE RESP(ok) + IND(UNSUPPORTED=3) -> bit 4 missing in ro_ind_ok_mask! */
    l_resp = w16_build_result_resp(pkt, 0x0104u, RW_GPS_LOC_GET_ORBITS_SOURCE, 0u, 0u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, l_resp, 1050ULL, 1050000ULL));
    l_ind = w16_build_ind(pkt, 0x0104u, RW_GPS_LOC_GET_ORBITS_SOURCE, 3u, 0u, NULL, 0u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, l_ind, 1055ULL, 1055000ULL));

    /* Verify exact #1158 counters + Wave 16 ro_ok_online promotion + ro_diag telemetry! */
    assert(st.rx_packets == 8u && st.rx_bad_packets == 0u && st.tx_packets == 5u && st.tx_errors == 0u);
    assert(st.ro_sent_mask == 0x1fu && st.ro_resp_ok_mask == 0x17u && st.ro_ind_ok_mask == 0x07u && st.ro_offline_mask == 0u);
    assert(st.ro_supp_mask == 0x17u && st.stage2_supp_mask == 0x3fu);
    assert(st.dms_op_mode == -1);
    assert(strcmp(rw_gps_state_verdict(&st), "ro_ok_online") == 0);
    assert(rw_gps_format_probe_ex(&st, &ring, pbuf, sizeof(pbuf)) > 120u);
    assert(strstr(pbuf, "state=ro_ok_online") != NULL);
    assert(strstr(pbuf, "ro_diag(supp=0x17,s2=0x3f,e3=94,i3=-1,e4=0,i4=3)") != NULL);
    printf("E2E_W16_GPS_PROBE: %s\n", pbuf);

    /* Explicit DMS offline (3 or 5) MUST still fail-closed to ro_ok_offline! */
    rw_gps_state_on_dms_op_mode(&st, 3);
    assert(strcmp(rw_gps_state_verdict(&st), "ro_ok_offline") == 0);
    rw_gps_state_on_dms_op_mode(&st, 0);
    assert(strcmp(rw_gps_state_verdict(&st), "ro_ok_online") == 0);
    /* Any PHONE_OFFLINE indication MUST also drop to ro_ok_offline even with dms_op == -1! */
    rw_gps_state_on_dms_op_mode(&st, -1);
    st.ro_offline_mask = (1u << 4);
    assert(strcmp(rw_gps_state_verdict(&st), "ro_ok_offline") == 0);
    assert(!st.lun5_touched);
    printf("WAVE16_GPS_ONLINE_PROMOTE_PASS\n");
}

static void test_wave21_mpss_ssr_qrtr_rebind(void) {
    struct rw_gps_probe_state st;
    rw_gps_state_reset(&st);
    rw_gps_state_on_qrtr_server(&st, RW_GPS_QRTR_SVC_LOC, 0x0002u, 0u, 120u);
    assert(st.loc_found && st.loc_node == 0u && st.loc_port == 120u);
    st.stage2_active = true;
    st.xtra_inflight = true;
    st.xtra_sent_ms = 5000ULL;

    /* Identical duplicate announcement must stay 100% idempotent */
    rw_gps_state_on_qrtr_server(&st, RW_GPS_QRTR_SVC_LOC, 0x0002u, 0u, 120u);
    assert(st.loc_port == 120u && st.stage2_active && st.xtra_inflight);

    /* MPSS SSR re-announcement on a new port must rebind & clear stale inflight/stage2 */
    rw_gps_state_on_qrtr_server(&st, RW_GPS_QRTR_SVC_LOC, 0x0002u, 0u, 148u);
    assert(st.loc_found && st.loc_node == 0u && st.loc_port == 148u);
    assert(!st.stage2_active && !st.xtra_inflight && st.xtra_sent_ms == 0ULL);
    assert((st.pending_cmd_mask & RW_GPS_CMD_START_SESSION) != 0u);
    assert(!st.lun5_touched);
    printf("WAVE21_GPS_SSR_REBIND_PASS\n");
}

static void test_wave24_gnss_live_online_hardening(void) {
    struct rw_gps_probe_state st;
    struct rw_gps_ring ring;
    struct mock_tx tx;
    uint8_t pkt[256], tlvs[192];

    rw_gps_state_reset(&st);
    rw_gps_ring_reset(&ring);
    memset(&tx, 0, sizeof(tx));
    st.transport_bound = true;
    rw_gps_state_on_qrtr_server(&st, RW_GPS_QRTR_SVC_LOC, 0x0002u, 0u, 140u);

    /* 1. Transient QRTR TX failures latch into pending_cmd_mask & drain on next poll_runtime */
    tx.fail_after = 0; /* force every TX to fail with EAGAIN */
    struct redwood_gps_ioctl_start cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.session_id = 3u;
    cfg.reserved[0] = (uint8_t)RW_GPS_ACCURACY_HIGH;
    cfg.min_interval_ms = 1000u;
    cfg.op_mode = RW_GPS_OPMODE_STANDALONE;
    cfg.nmea_mask = RW_GPS_NMEA_DEFAULT_MASK;
    assert(rw_gps_state_start_configured(&st, mock_send, &tx, &cfg) != 0);
    assert((st.pending_cmd_mask & RW_GPS_CMD_START_SESSION) != 0u && !st.stage2_active);
    struct redwood_gps_ioctl_utc utc = { 1796600000000ULL, 1000u, RW_GPS_TIME_SRC_NTP };
    assert(rw_gps_state_inject_utc(&st, mock_send, &tx, &utc) != 0);
    assert((st.pending_cmd_mask & RW_GPS_CMD_INJECT_UTC) != 0u);
    struct redwood_gps_ioctl_pos pos;
    memset(&pos, 0, sizeof(pos));
    pos.lat_e7 = 399042111LL; pos.lon_e7 = 1164073963LL;
    pos.hor_unc_mm = 50000; pos.pos_source = RW_GPS_POS_SRC_WIFI; pos.hor_conf = 68u;
    assert(rw_gps_state_inject_pos(&st, mock_send, &tx, &pos) != 0);
    assert((st.pending_cmd_mask & RW_GPS_CMD_INJECT_POS) != 0u);
    assert(rw_gps_state_query_orbits_validity(&st, mock_send, &tx) != 0);
    assert((st.pending_cmd_mask & RW_GPS_CMD_QUERY_VALIDITY) != 0u);

    /* Restore TX -> poll_runtime drains queued UTC/POS/VALIDITY/START in order! */
    tx.fail_after = -1;
    tx.count = 0u;
    assert(rw_gps_state_poll_runtime(&st, mock_send, &tx, 5000ULL) > 0);
    assert((st.pending_cmd_mask & (RW_GPS_CMD_INJECT_UTC | RW_GPS_CMD_INJECT_POS |
                                   RW_GPS_CMD_QUERY_VALIDITY | RW_GPS_CMD_START_SESSION)) == 0u);
    assert(st.session_id == 3u && st.stage2_start_ms == 5000ULL && !st.stage2_active);
    /* Modem ACK (QMI_LOC_START_RESP res=0) activates stage2_active */
    uint32_t plen = w16_build_result_resp(pkt, 0x0200u, RW_GPS_LOC_START, 0u, 0u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 5050ULL, 5050000ULL));
    assert(st.stage2_active && st.last_start_qmi_err == 0);

    /* 2. REG_EVENTS non-zero QMI RESP triggers STAGE2_CORE fallback + re-queues START */
    plen = w16_build_result_resp(pkt, 0x0201u, RW_GPS_LOC_REG_EVENTS, 1u, 48u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 5100ULL, 5100000ULL));
    assert(st.reg_events_fallback && st.last_reg_qmi_err == 48 &&
           (st.pending_cmd_mask & RW_GPS_CMD_START_SESSION) != 0u);
    tx.count = 0u;
    assert(rw_gps_state_poll_runtime(&st, mock_send, &tx, 5200ULL) > 0);
    assert(tx.count >= 2u);
    /* Confirm REG_EVENTS fallback mask == RW_GPS_LOC_EVT_STAGE2_CORE */
    bool saw_core_reg = false;
    for (uint32_t i = 0u; i < tx.count && i < 32u; i++) {
        uint16_t mid = rd16(tx.pkt[i] + 3u);
        if (mid == RW_GPS_LOC_REG_EVENTS && tx.len[i] >= 18u) {
            uint64_t mask = rd64(tx.pkt[i] + 10u);
            if (mask == RW_GPS_LOC_EVT_STAGE2_CORE) saw_core_reg = true;
        }
    }
    assert(saw_core_reg);

    /* 3. START non-zero QMI RESP clears stage2_active & records last_start_qmi_err */
    assert(st.stage2_active);
    plen = w16_build_result_resp(pkt, 0x0202u, RW_GPS_LOC_START, 1u, 71u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 5300ULL, 5300000ULL));
    assert(!st.stage2_active && st.last_start_qmi_err == 71);

    /* 4. FIX_SESSION_STATE_IND STARTED -> active, STOPPED -> clears stage2_active */
    uint8_t u32_started[4] = { 1, 0, 0, 0 };
    uint8_t u32_stopped[4] = { 2, 0, 0, 0 };
    size_t tl = put_tlv(tlvs, 0u, 0x01u, u32_started, 4u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0x0203u, RW_GPS_LOC_EVENT_FIX_SESSION_STATE_IND, tlvs, (uint16_t)tl);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 5400ULL, 5400000ULL));
    assert(st.stage2_active);
    tl = put_tlv(tlvs, 0u, 0x01u, u32_stopped, 4u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0x0204u, RW_GPS_LOC_EVENT_FIX_SESSION_STATE_IND, tlvs, (uint16_t)tl);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 5500ULL, 5500000ULL));
    assert(!st.stage2_active);

    /* 5. Separate last_valid_pos: IN_PROGRESS & TIMEOUT NEVER clobber last_fix to (0,0)! */
    st.stage2_active = true;
    uint8_t sess_ok[4] = { 0, 0, 0, 0 };
    uint8_t sid[1] = { 3u };
    uint8_t lat_b[8], lon_b[8], unc_b[4];
    wr64(lat_b, f64_bits(39.9042111));
    wr64(lon_b, f64_bits(116.4073963));
    wr32(unc_b, f32_bits(4.0f));
    tl = 0u;
    tl = put_tlv(tlvs, tl, 0x01u, sess_ok, 4u);
    tl = put_tlv(tlvs, tl, 0x02u, sid, 1u);
    tl = put_tlv(tlvs, tl, 0x10u, lat_b, 8u);
    tl = put_tlv(tlvs, tl, 0x11u, lon_b, 8u);
    tl = put_tlv(tlvs, tl, 0x12u, unc_b, 4u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0x0205u, RW_GPS_LOC_EVENT_POSITION_REPORT_IND, tlvs, (uint16_t)tl);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 6000ULL, 6000000ULL));
    struct redwood_gps_event last_ev;
    assert(rw_gps_state_fill_last_fix(&st, &last_ev));
    assert(llabs(last_ev.lat_e7 - 399042111LL) <= 2LL && llabs(last_ev.lon_e7 - 1164073963LL) <= 2LL);

    /* Now feed IN_PROGRESS with zero lat/lon -> last_valid_pos MUST remain Beijing! */
    uint8_t sess_inprog[4] = { 1, 0, 0, 0 };
    tl = 0u;
    tl = put_tlv(tlvs, tl, 0x01u, sess_inprog, 4u);
    tl = put_tlv(tlvs, tl, 0x02u, sid, 1u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0x0206u, RW_GPS_LOC_EVENT_POSITION_REPORT_IND, tlvs, (uint16_t)tl);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 7000ULL, 7000000ULL));
    assert(rw_gps_state_fill_last_fix(&st, &last_ev));
    assert(llabs(last_ev.lat_e7 - 399042111LL) <= 2LL && llabs(last_ev.lon_e7 - 1164073963LL) <= 2LL);

    /* Terminal POSITION_REPORT_IND (USER_ENDED=4) clears stage2_active while preserving last_valid_pos */
    uint8_t sess_ended[4] = { 4, 0, 0, 0 };
    tl = 0u;
    tl = put_tlv(tlvs, tl, 0x01u, sess_ended, 4u);
    tl = put_tlv(tlvs, tl, 0x02u, sid, 1u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0x0207u, RW_GPS_LOC_EVENT_POSITION_REPORT_IND, tlvs, (uint16_t)tl);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 8000ULL, 8000000ULL));
    assert(!st.stage2_active);
    assert(rw_gps_state_fill_last_fix(&st, &last_ev));
    assert(llabs(last_ev.lat_e7 - 399042111LL) <= 2LL);

    /* 6. Switching active session_id sends STOP for old session_id before starting new */
    st.stage2_active = true;
    st.session_id = 3u;
    cfg.session_id = 7u;
    tx.count = 0u;
    assert(rw_gps_state_start_configured(&st, mock_send, &tx, &cfg) == 0);
    bool saw_stop_old = false;
    for (uint32_t i = 0u; i < tx.count && i < 32u; i++) {
        if (rd16(tx.pkt[i] + 3u) == RW_GPS_LOC_STOP && tx.len[i] >= 11u && tx.pkt[i][10] == 3u) {
            saw_stop_old = true;
        }
    }
    assert(saw_stop_old && st.session_id == 7u);

    /* 7. XTRA part 1 invalid capacity or TX failure does NOT corrupt prior XTRA metadata */
    st.xtra_total_bytes = 4096u;
    st.xtra_total_parts = 4u;
    struct redwood_gps_ioctl_xtra_part bad_xp;
    memset(&bad_xp, 0, sizeof(bad_xp));
    bad_xp.total_size = 50000u; bad_xp.total_parts = 2u; bad_xp.part_num = 1u; bad_xp.data_len = 1024u;
    uint8_t xscratch[RW_GPS_MAX_XTRA_QMI_REQ];
    assert(rw_gps_state_inject_xtra_part(&st, mock_send, &tx, &bad_xp, xscratch, sizeof(xscratch)) == EINVAL);
    assert(st.xtra_total_bytes == 4096u && st.xtra_total_parts == 4u);
    tx.fail_after = 0;
    struct redwood_gps_ioctl_xtra_part ok_xp;
    memset(&ok_xp, 0, sizeof(ok_xp));
    ok_xp.total_size = 1024u; ok_xp.total_parts = 1u; ok_xp.part_num = 1u; ok_xp.data_len = 1024u;
    assert(rw_gps_state_inject_xtra_part(&st, mock_send, &tx, &ok_xp, xscratch, sizeof(xscratch)) != 0);
    assert(st.xtra_total_bytes == 4096u && st.xtra_total_parts == 4u && !st.xtra_inflight);
    assert(!st.lun5_touched);
    printf("WAVE24_GPS_LIVE_ONLINE_HARDENING_PASS\n");
}

static void test_wave27_gps_kernel_hardening(void) {
    struct rw_gps_probe_state st;
    struct rw_gps_ring ring;
    struct mock_tx tx;
    uint8_t scratch[RW_GPS_MAX_XTRA_QMI_REQ];
    uint8_t pkt[256], tlvs[192], b2[2], b4[4], val10[10];
    uint32_t pos, plen;

    rw_gps_state_reset(&st);
    rw_gps_ring_reset(&ring);
    memset(&tx, 0, sizeof(tx));
    tx.fail_after = -1;
    st.transport_bound = true;
    rw_gps_state_on_qrtr_server(&st, RW_GPS_QRTR_SVC_LOC, 0x0002u, 0u, 129u);

    /* 1. XTRA late/out-of-order part-1 IND MUST NOT falsely ack inflight part-2; duplicate IND ignored */
    struct redwood_gps_ioctl_xtra_part xp;
    memset(&xp, 0, sizeof(xp));
    xp.total_size = 2048u; xp.total_parts = 2u; xp.part_num = 1u; xp.data_len = 1024u;
    assert(rw_gps_state_inject_xtra_part(&st, mock_send, &tx, &xp, scratch, sizeof(scratch)) == 0);
    assert(st.xtra_inflight && st.xtra_last_part_sent == 1u);
    /* Ack part 1 */
    wr32(b4, 0u); pos = put_tlv(tlvs, 0u, 0x01u, b4, 4u);
    wr16(b2, 1u); pos = put_tlv(tlvs, pos, 0x10u, b2, 2u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_INJECT_PREDICTED_ORBITS, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 2000ULL, 2000ULL));
    assert(!st.xtra_inflight && st.xtra_parts_acked == 1u);
    /* Duplicate part-1 IND while !xtra_inflight MUST NOT increment xtra_parts_acked */
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 2010ULL, 2010ULL));
    assert(!st.xtra_inflight && st.xtra_parts_acked == 1u);
    /* Send part 2, then deliver stale late part-1 IND -> MUST stay inflight! */
    xp.part_num = 2u; xp.data_len = 1024u;
    assert(rw_gps_state_inject_xtra_part(&st, mock_send, &tx, &xp, scratch, sizeof(scratch)) == 0);
    assert(st.xtra_inflight && st.xtra_last_part_sent == 2u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 2020ULL, 2020ULL));
    assert(st.xtra_inflight && st.xtra_parts_acked == 1u);
    /* Deliver genuine part-2 IND -> completes cleanly */
    wr32(b4, 0u); pos = put_tlv(tlvs, 0u, 0x01u, b4, 4u);
    wr16(b2, 2u); pos = put_tlv(tlvs, pos, 0x10u, b2, 2u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_INJECT_PREDICTED_ORBITS, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 2030ULL, 2030ULL));
    assert(!st.xtra_inflight && st.xtra_parts_acked == 2u);

    /* 2. GET_ORBITS_VALIDITY expiry (GENERAL_FAILURE) clears stale valid_hours; PHONE_OFFLINE preserves */
    wr64(val10, 1796600000ULL); wr16(val10 + 8, 48u);
    wr32(b4, 0u); pos = put_tlv(tlvs, 0u, 0x01u, b4, 4u);
    pos = put_tlv(tlvs, pos, 0x10u, val10, 10u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_GET_ORBITS_VALIDITY, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 2100ULL, 2100ULL));
    assert(st.orbits_valid_hours == 48u);
    /* PHONE_OFFLINE keeps cached validity */
    wr32(b4, RW_GPS_IND_PHONE_OFFLINE); pos = put_tlv(tlvs, 0u, 0x01u, b4, 4u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_GET_ORBITS_VALIDITY, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 2110ULL, 2110ULL));
    assert(st.orbits_valid_hours == 48u);
    /* GENERAL_FAILURE clears stale cached validity so daemon re-uploads XTRA */
    wr32(b4, RW_GPS_IND_GENERAL_FAILURE); pos = put_tlv(tlvs, 0u, 0x01u, b4, 4u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_GET_ORBITS_VALIDITY, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 2120ULL, 2120ULL));
    assert(st.orbits_valid_hours == 0u && st.orbits_valid_start_utc == 0ULL);

    /* 3. rw_gps_state_stop_stage2 when session_id==0 falls back to desired_session_id (or 1) */
    st.session_id = 0u;
    st.desired_session_id = 5u;
    tx.count = 0u;
    assert(rw_gps_state_stop_stage2(&st, mock_send, &tx) == 0);
    assert(tx.count == 1u && rd16(tx.pkt[0] + 3u) == RW_GPS_LOC_STOP && tx.pkt[0][10] == 5u);
    assert(!st.lun5_touched);
    printf("WAVE27_GPS_KERNEL_HARDENING_PASS\n");
}

static void test_wave29_gps_ttff_and_xtra_refresh(void) {
    struct rw_gps_probe_state st;
    struct rw_gps_ring ring;
    struct mock_tx tx;
    uint8_t scratch[RW_GPS_MAX_XTRA_QMI_REQ];
    uint8_t pkt[256], tlvs[192], b2[2], b4[4];
    uint32_t pos, plen;

    rw_gps_state_reset(&st);
    rw_gps_ring_reset(&ring);
    memset(&tx, 0, sizeof(tx));
    tx.fail_after = -1;
    st.transport_bound = true;
    rw_gps_state_on_qrtr_server(&st, RW_GPS_QRTR_SVC_LOC, 0x0002u, 0u, 131u);
    (void)rw_gps_state_poll_stage1(&st, mock_send, &tx, 1000ULL);

    /* 1. XTRA 2-part upload with transient chunk-2 timeout -> retry chunk 2 -> auto-queue 0x0037 validity refresh! */
    struct redwood_gps_ioctl_xtra_part xp;
    memset(&xp, 0, sizeof(xp));
    xp.total_size = 2048u; xp.total_parts = 2u; xp.part_num = 1u; xp.data_len = 1024u;
    assert(rw_gps_state_inject_xtra_part(&st, mock_send, &tx, &xp, scratch, sizeof(scratch)) == 0);
    wr32(b4, 0u); pos = put_tlv(tlvs, 0u, 0x01u, b4, 4u);
    wr16(b2, 1u); pos = put_tlv(tlvs, pos, 0x10u, b2, 2u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_INJECT_PREDICTED_ORBITS, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1100ULL, 1100ULL));
    assert(st.xtra_parts_acked == 1u && (st.pending_cmd_mask & RW_GPS_CMD_QUERY_VALIDITY) == 0u);

    /* Chunk 2 times out after 3000ms watchdog -> kernel keeps xtra_parts_acked=1 so chunk 2 can retry cleanly */
    xp.part_num = 2u; xp.data_len = 1024u;
    assert(rw_gps_state_inject_xtra_part(&st, mock_send, &tx, &xp, scratch, sizeof(scratch)) == 0);
    (void)rw_gps_state_poll_runtime(&st, mock_send, &tx, 1200ULL);
    (void)rw_gps_state_poll_runtime(&st, mock_send, &tx, 4300ULL);
    assert(!st.xtra_inflight && st.xtra_last_ind_status == RW_GPS_IND_TIMEOUT && st.xtra_parts_acked == 1u);
    assert((st.pending_cmd_mask & RW_GPS_CMD_QUERY_VALIDITY) == 0u);

    /* Retry exact chunk 2 -> ACK succeeds -> kernel auto-queues RW_GPS_CMD_QUERY_VALIDITY! */
    assert(rw_gps_state_inject_xtra_part(&st, mock_send, &tx, &xp, scratch, sizeof(scratch)) == 0);
    wr32(b4, 0u); pos = put_tlv(tlvs, 0u, 0x01u, b4, 4u);
    wr16(b2, 2u); pos = put_tlv(tlvs, pos, 0x10u, b2, 2u);
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_INJECT_PREDICTED_ORBITS, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 4400ULL, 4400ULL));
    assert(!st.xtra_inflight && st.xtra_parts_acked == 2u);
    assert((st.pending_cmd_mask & RW_GPS_CMD_QUERY_VALIDITY) != 0u);

    /* poll_runtime drains auto-queued 0x0037 GET_ORBITS_VALIDITY immediately */
    tx.count = 0u;
    assert(rw_gps_state_poll_runtime(&st, mock_send, &tx, 4500ULL) == 1u);
    assert(tx.count == 1u && rd16(tx.pkt[0] + 3u) == RW_GPS_LOC_GET_ORBITS_VALIDITY);
    assert((st.pending_cmd_mask & RW_GPS_CMD_QUERY_VALIDITY) == 0u);

    /* 2. In-session duty-cycle re-config (same session_id) preserves TTFF anchor; new session resets it */
    struct redwood_gps_ioctl_start cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.session_id = 1u;
    cfg.reserved[0] = (uint8_t)RW_GPS_ACCURACY_HIGH;
    cfg.op_mode = RW_GPS_OPMODE_STANDALONE;
    cfg.nmea_mask = RW_GPS_NMEA_DEFAULT_MASK;
    cfg.min_interval_ms = 1000u;
    assert(rw_gps_state_start_configured(&st, mock_send, &tx, &cfg) == 0);
    st.stage2_active = true;
    st.stage2_start_ms = 5000ULL;
    st.first_fix_ms = 8200ULL;
    /* Duty-cycle drop to 5000ms LOW on same active session_id=1 MUST preserve stage2_start_ms & first_fix_ms */
    cfg.min_interval_ms = 5000u;
    cfg.reserved[0] = (uint8_t)RW_GPS_ACCURACY_LOW;
    assert(rw_gps_state_start_configured(&st, mock_send, &tx, &cfg) == 0);
    assert(st.stage2_start_ms == 5000ULL && st.first_fix_ms == 8200ULL);
    /* Switching to a different session_id=2 resets TTFF anchor cleanly */
    cfg.session_id = 2u;
    assert(rw_gps_state_start_configured(&st, mock_send, &tx, &cfg) == 0);
    assert(st.stage2_start_ms == 0ULL && st.first_fix_ms == 0ULL);
    assert(!st.lun5_touched);
    printf("WAVE29_GPS_KERNEL_TTFF_XTRA_PASS\n");
}

static void test_wave30_gps_ssr_unbind_and_gnss_stats(void) {
    struct rw_gps_probe_state st;
    struct rw_gps_ring ring;
    struct mock_tx tx;
    char sbuf[384];

    rw_gps_state_reset(&st);
    rw_gps_ring_reset(&ring);
    memset(&tx, 0, sizeof(tx));
    tx.fail_after = -1;
    st.transport_bound = true;
    rw_gps_state_on_qrtr_server(&st, RW_GPS_QRTR_SVC_LOC, 0x0002u, 0u, 155u);
    st.stage2_active = true;
    st.session_id = 1u;
    st.desired_session_id = 1u;
    st.desired_op_mode = RW_GPS_OPMODE_STANDALONE;
    st.desired_nmea_mask = RW_GPS_NMEA_DEFAULT_MASK;
    st.desired_min_interval_ms = 1000u;
    st.orbits_valid_hours = 72u;
    st.orbits_valid_start_utc = 1796600000ULL;
    st.xtra_inflight = true;
    st.xtra_sent_ms = 2000ULL;

    /* 1. Transport unbind (MPSS SSR) clears loc_found + stale orbits & preserves active Stage 2 re-arm intent */
    rw_gps_state_on_transport_unbind(&st);
    assert(!st.transport_bound && !st.loc_found && !st.stage2_active && !st.xtra_inflight);
    assert(st.orbits_valid_hours == 0u && st.orbits_valid_start_utc == 0ULL);
    assert((st.pending_cmd_mask & (RW_GPS_CMD_SET_NMEA | RW_GPS_CMD_SET_OPMODE | RW_GPS_CMD_START_SESSION)) ==
           (RW_GPS_CMD_SET_NMEA | RW_GPS_CMD_SET_OPMODE | RW_GPS_CMD_START_SESSION));
    assert((st.pending_cmd_mask & RW_GPS_CMD_STOP_SESSION) == 0u);

    /* Rebind on new QRTR port + poll_runtime automatically flushes Stage 1 + re-arms Stage 2! */
    st.transport_bound = true;
    rw_gps_state_on_qrtr_server(&st, RW_GPS_QRTR_SVC_LOC, 0x0002u, 0u, 162u);
    assert(st.loc_found && st.loc_port == 162u);
    assert(rw_gps_state_poll_runtime(&st, mock_send, &tx, 6000ULL) > 0);
    assert((st.pending_cmd_mask & RW_GPS_CMD_START_SESSION) == 0u && st.stage2_start_ms == 6000ULL);

    /* 2. Unified hw.nx789j_gnss_stats formatter exposes writers, quiesced & lun5_touched=0 safely */
    size_t n = rw_gps_format_gnss_stats(&st, &ring, 1u, 0u, sbuf, sizeof(sbuf));
    assert(n > 60u && n < sizeof(sbuf));
    assert(strstr(sbuf, "loc=1(n=0,p=162)") != NULL);
    assert(strstr(sbuf, "writers=1") != NULL);
    assert(strstr(sbuf, "quiesced=0") != NULL);
    assert(strstr(sbuf, "lun5_touched=0") != NULL);
    /* Short buffer truncation guard */
    char tiny[24];
    assert(rw_gps_format_gnss_stats(&st, &ring, 0u, 1u, tiny, sizeof(tiny)) == sizeof(tiny) - 1u);
    assert(rw_gps_format_gnss_stats(NULL, NULL, 0u, 0u, sbuf, sizeof(sbuf)) > 0u);
    assert(strstr(sbuf, "state=uninit lun5_touched=0") != NULL);
    assert(!st.lun5_touched);
    printf("WAVE30_GPS_KERNEL_SSR_STATS_PASS\n");
}

static void test_wave31_ro_serial_retry_and_unhandled_ind(void) {
    struct rw_gps_probe_state st;
    struct rw_gps_ring ring;
    struct rw_gps_ro_retry_ctx rc;
    struct mock_tx tx;
    uint8_t pkt[256], tlvs[128], b4[4], b8[8];
    uint32_t plen;
    char sbuf[448];

    rw_gps_state_reset(&st);
    rw_gps_ring_reset(&ring);
    rw_gps_ro_retry_reset(&rc);
    memset(&tx, 0, sizeof(tx));
    tx.fail_after = -1;
    st.transport_bound = true;
    rw_gps_state_on_qrtr_server(&st, RW_GPS_QRTR_SVC_LOC, 0x0002u, 0u, 134u);

    /* 1. Reproduce exact v58-wave24 live state: supp=0x1f, e3=3 (QMI_ERR_INTERNAL), i3=-1, e4=0, i4=-1 */
    assert(rw_gps_state_poll_stage1(&st, mock_send, &tx, 1000ULL) == 5u);
    assert(st.ro_sent_mask == 0x1fu);
    /* 0x001E RESP with all 5 RO queries supported */
    uint8_t bm[24];
    memset(bm, 0, sizeof(bm));
    const uint16_t supp_ids[] = {
        RW_GPS_LOC_GET_SUPPORTED_MSGS, RW_GPS_LOC_GET_ENGINE_LOCK,
        RW_GPS_LOC_GET_OPERATION_MODE, RW_GPS_LOC_GET_NMEA_TYPES,
        RW_GPS_LOC_GET_ORBITS_SOURCE, RW_GPS_LOC_START, RW_GPS_LOC_STOP,
        RW_GPS_LOC_SET_NMEA_TYPES, RW_GPS_LOC_SET_OPERATION_MODE,
        RW_GPS_LOC_INJECT_PREDICTED_ORBITS, RW_GPS_LOC_GET_ORBITS_VALIDITY,
        RW_GPS_LOC_INJECT_UTC_TIME, RW_GPS_LOC_INJECT_POSITION
    };
    for (size_t k = 0; k < sizeof(supp_ids) / sizeof(supp_ids[0]); k++) {
        bm[supp_ids[k] >> 3] |= (uint8_t)(1u << (supp_ids[k] & 7u));
    }
    uint8_t bm_tlv[2 + sizeof(bm)];
    wr16(bm_tlv, (uint16_t)sizeof(bm));
    memcpy(bm_tlv + 2, bm, sizeof(bm));
    uint32_t pos = 0u;
    uint8_t ok_res[4] = {0, 0, 0, 0};
    pos = put_tlv(tlvs, pos, RW_GPS_QMI_TLV_RESULT, ok_res, 4u);
    pos = put_tlv(tlvs, pos, 0x10u, bm_tlv, (uint16_t)sizeof(bm_tlv));
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_RESP, 0x0100u, RW_GPS_LOC_GET_SUPPORTED_MSGS, tlvs, (uint16_t)pos);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1010ULL, 1010ULL));
    assert(st.ro_supp_mask == 0x1fu);

    /* ro[1] & ro[2] succeed cleanly */
    wr32(b4, RW_GPS_LOCK_MT);
    plen = w16_build_result_resp(pkt, 0x0101u, RW_GPS_LOC_GET_ENGINE_LOCK, 0u, 0u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1020ULL, 1020ULL));
    plen = w16_build_ind(pkt, 0x0101u, RW_GPS_LOC_GET_ENGINE_LOCK, 0u, 0x10u, b4, 4u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1025ULL, 1025ULL));
    wr32(b4, RW_GPS_OPMODE_STANDALONE);
    plen = w16_build_result_resp(pkt, 0x0102u, RW_GPS_LOC_GET_OPERATION_MODE, 0u, 0u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1030ULL, 1030ULL));
    plen = w16_build_ind(pkt, 0x0102u, RW_GPS_LOC_GET_OPERATION_MODE, 0u, 0x10u, b4, 4u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1035ULL, 1035ULL));

    /* ro[3] (0x003F GET_NMEA_TYPES) returns QMI_ERR_INTERNAL=3; ro[4] (0x0036) returns RESP OK, no IND */
    plen = w16_build_result_resp(pkt, 0x0103u, RW_GPS_LOC_GET_NMEA_TYPES, 1u, 3u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1040ULL, 1040ULL));
    plen = w16_build_result_resp(pkt, 0x0104u, RW_GPS_LOC_GET_ORBITS_SOURCE, 0u, 0u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 1045ULL, 1045ULL));
    assert(st.ro[3].qmi_error == 3u && st.ro[3].ind_status == -1 && st.ro[4].qmi_error == 0u && st.ro[4].ind_status == -1);

    /* Before 2000 ms elapsed -> zero retries */
    assert(rw_gps_state_poll_stage1_recovery(&st, &rc, mock_send, &tx, 2500ULL) == 0u);

    /* At t=3100 ms -> serially retries ONLY ro[3] (0x003F) */
    uint32_t pre_tx = tx.count;
    assert(rw_gps_state_poll_stage1_recovery(&st, &rc, mock_send, &tx, 3100ULL) == 1u);
    assert(tx.count == pre_tx + 1u && rd16(tx.pkt[pre_tx] + 3) == RW_GPS_LOC_GET_NMEA_TYPES);
    assert(rc.retries[3] == 1u && rc.retries[4] == 0u && rc.retry_sent_cnt == 1u);
    /* Simulate clean RESP + IND recovery for 0x003F */
    wr32(b4, RW_GPS_NMEA_DEFAULT_MASK);
    plen = w16_build_result_resp(pkt, rd16(tx.pkt[pre_tx] + 1), RW_GPS_LOC_GET_NMEA_TYPES, 0u, 0u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 3120ULL, 3120ULL));
    plen = w16_build_ind(pkt, 0u, RW_GPS_LOC_GET_NMEA_TYPES, 0u, 0x10u, b4, 4u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 3130ULL, 3130ULL));
    assert((st.ro_ind_ok_mask & (1u << 3)) != 0u && st.nmea_types == RW_GPS_NMEA_DEFAULT_MASK);

    /* Must respect 2000 ms spacing before retrying ro[4] */
    assert(rw_gps_state_poll_stage1_recovery(&st, &rc, mock_send, &tx, 4500ULL) == 0u);
    pre_tx = tx.count;
    assert(rw_gps_state_poll_stage1_recovery(&st, &rc, mock_send, &tx, 5200ULL) == 1u);
    assert(tx.count == pre_tx + 1u && rd16(tx.pkt[pre_tx] + 3) == RW_GPS_LOC_GET_ORBITS_SOURCE);
    wr32(b8, 65536u); wr32(b8 + 4, 1024u);
    plen = w16_build_result_resp(pkt, rd16(tx.pkt[pre_tx] + 1), RW_GPS_LOC_GET_ORBITS_SOURCE, 0u, 0u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 5210ULL, 5210ULL));
    plen = w16_build_ind(pkt, 0u, RW_GPS_LOC_GET_ORBITS_SOURCE, 0u, 0x10u, b8, 8u);
    assert(rw_gps_state_on_qmi_rx_ring(&st, &ring, pkt, plen, 5220ULL, 5220ULL));
    assert(st.ro_ind_ok_mask == 0x1fu && st.orbits_max_file == 65536u && st.orbits_max_part == 1024u);
    assert(rw_gps_state_poll_stage1_recovery(&st, &rc, mock_send, &tx, 8000ULL) == 0u);

    /* 2. Permanent QMI_ERR_NOT_SUPPORTED (94) must NEVER retry; retry cap <= 2 enforced */
    struct rw_gps_probe_state st2;
    struct rw_gps_ro_retry_ctx rc2;
    rw_gps_state_reset(&st2);
    rw_gps_ro_retry_reset(&rc2);
    st2.transport_bound = true;
    rw_gps_state_on_qrtr_server(&st2, RW_GPS_QRTR_SVC_LOC, 0x0002u, 0u, 134u);
    assert(rw_gps_state_poll_stage1(&st2, mock_send, &tx, 1000ULL) == 5u);
    st2.ro_supp_mask = 0x1fu;
    st2.ro_ind_ok_mask = 0x07u;
    plen = w16_build_result_resp(pkt, 0x0103u, RW_GPS_LOC_GET_NMEA_TYPES, 1u, 94u);
    assert(rw_gps_state_on_qmi_rx_ring(&st2, &ring, pkt, plen, 1010ULL, 1010ULL));
    assert(!rw_gps_ro_slot_needs_serial_retry(&st2, &rc2, RW_GPS_ROQ_NMEA_TYPES));
    /* Transient e4=0,i4=-1 stops strictly after 2 retries */
    plen = w16_build_result_resp(pkt, 0x0104u, RW_GPS_LOC_GET_ORBITS_SOURCE, 0u, 0u);
    assert(rw_gps_state_on_qmi_rx_ring(&st2, &ring, pkt, plen, 1020ULL, 1020ULL));
    assert(rw_gps_state_poll_stage1_recovery(&st2, &rc2, mock_send, &tx, 3500ULL) == 1u);
    plen = w16_build_result_resp(pkt, 0x0104u, RW_GPS_LOC_GET_ORBITS_SOURCE, 0u, 0u);
    assert(rw_gps_state_on_qmi_rx_ring(&st2, &ring, pkt, plen, 3520ULL, 3520ULL));
    assert(rw_gps_state_poll_stage1_recovery(&st2, &rc2, mock_send, &tx, 6000ULL) == 1u);
    plen = w16_build_result_resp(pkt, 0x0104u, RW_GPS_LOC_GET_ORBITS_SOURCE, 0u, 0u);
    assert(rw_gps_state_on_qmi_rx_ring(&st2, &ring, pkt, plen, 6020ULL, 6020ULL));
    assert(rw_gps_state_poll_stage1_recovery(&st2, &rc2, mock_send, &tx, 9000ULL) == 0u);
    assert(rc2.retries[4] == 2u);

    /* 3. Unhandled QMI_LOC IND tracking + gnss_stats_ex formatting (lun5_touched=0) */
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, 0x005Bu, NULL, 0u);
    rw_gps_note_unhandled_ind(&rc, pkt, plen);
    /* Known IND (0x002B) must NOT count as unhandled */
    plen = build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u, RW_GPS_LOC_EVENT_ENGINE_STATE_IND, NULL, 0u);
    rw_gps_note_unhandled_ind(&rc, pkt, plen);
    assert(rc.unhandled_ind_cnt == 1u && rc.last_unhandled_ind_msg == 0x005Bu);
    size_t n = rw_gps_format_gnss_stats_ex(&st, &ring, 1u, 0u, &rc, sbuf, sizeof(sbuf));
    assert(n > 80u && n < sizeof(sbuf));
    assert(strstr(sbuf, "ro_retry=2") != NULL);
    assert(strstr(sbuf, "unh_ind=1(0x005b)") != NULL);
    assert(strstr(sbuf, "lun5_touched=0") != NULL);
    assert(!st.lun5_touched && !st2.lun5_touched);
    printf("WAVE31_GPS_RO_RECOVERY_UNHANDLED_IND_PASS\n");
}

int main(void) {
    test_bidirectional_ieee754();
    test_all_qmi_loc_wire_encoders();
    test_stage2_full_flow_xtra_and_rings();
    test_wave6_ttff_agnss_watchdog_and_per_pid_ring();
    test_wave13_qmi_loc_50k_wire_fuzz();
    test_wave16_v58w7_live_online_promotion_and_ro_diag();
    test_wave21_mpss_ssr_qrtr_rebind();
    test_wave24_gnss_live_online_hardening();
    test_wave27_gps_kernel_hardening();
    test_wave29_gps_ttff_and_xtra_refresh();
    test_wave30_gps_ssr_unbind_and_gnss_stats();
    test_wave31_ro_serial_retry_and_unhandled_ind();
    printf("GPS_KERNEL_HOST_TESTS_PASS\n");
    return 0;
}
"""

C_HARNESS_USERLAND = r"""
#define RW_LOCATION_HOST_TEST 1
#define RW_GNSSD_HOST_TEST 1
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "inject_location26.c"
#include "redwood_gnssd.c"

static void test_hybrid_fusion_and_gnssd(void) {
    struct rw_loc_fusion_state fs;
    struct rw_loc_fix best;
    struct rw_loc_gps_event gev;

    rw_loc_fusion_init(&fs);
    /* Start indoors with Wi-Fi WPS only */
    assert(rw_loc_fusion_ingest_wifi(&fs, 39.9042, 116.4074, 45.0, 1000ULL));
    assert(rw_loc_fusion_select(&fs, 1500ULL, &best) == RW_LOC_SRC_WIFI_WPS);
    assert(fabs(best.lat_deg - 39.9042) < 1e-6);

    /* Step outdoors: hardware GNSS fix arrives -> overrides Wi-Fi WPS with pure WGS-84 */
    memset(&gev, 0, sizeof(gev));
    gev.magic = RW_LOC_GPS_EVT_MAGIC;
    gev.version = RW_LOC_GPS_EVT_VERSION;
    gev.type = RW_LOC_GPS_EVT_POSITION;
    gev.session_status = 0u;
    gev.valid_mask = RW_LOC_GPS_VALID_LAT | RW_LOC_GPS_VALID_LON | RW_LOC_GPS_VALID_HOR_UNC |
                     RW_LOC_GPS_VALID_ALT_MSL | RW_LOC_GPS_VALID_SPEED | RW_LOC_GPS_VALID_HEADING;
    gev.lat_e7 = 399042111LL;
    gev.lon_e7 = 1164073963LL;
    gev.hor_unc_mm = 3200;
    gev.alt_msl_mm = 43500;
    gev.speed_mm_s = 12500;
    gev.heading_mdeg = 90000;
    gev.utc_ms = 1795705405000ULL;
    assert(rw_loc_fusion_ingest_gnss(&fs, &gev, 2000ULL));
    assert(rw_loc_fusion_select(&fs, 3000ULL, &best) == RW_LOC_SRC_GNSS);
    assert(fabs(best.lat_deg - 39.9042111) < 1e-7 && fabs(best.speed_m_s - 12.5) < 1e-3);

    /* Single-frame cold-start teleport spike (Tokyo 2000 km away in 1 s) must be rejected */
    gev.lat_e7 = 356762000LL;
    gev.lon_e7 = 1396503000LL;
    assert(!rw_loc_fusion_ingest_gnss(&fs, &gev, 3000ULL));
    assert(fs.gnss_rejected_outliers == 1u);

    /* 3 consistent frames at new location accepted as genuine relocation */
    assert(!rw_loc_fusion_ingest_gnss(&fs, &gev, 4000ULL));
    assert(rw_loc_fusion_ingest_gnss(&fs, &gev, 5000ULL));
    assert(rw_loc_fusion_select(&fs, 5500ULL, &best) == RW_LOC_SRC_GNSS);
    assert(fabs(best.lat_deg - 35.6762) < 1e-4);

    /* Enter tunnel/indoors: after >5 s GNSS stale -> seamlessly yields back to Wi-Fi WPS */
    assert(rw_loc_fusion_select(&fs, 12000ULL, &best) == RW_LOC_SRC_WIFI_WPS);

    /* Test redwood_gnssd CLSimulationManager FSM + 8 s indoor Wi-Fi WPS fallback */
    struct rw_gnssd_sim_fsm fsm;
    struct rw_gnssd_location gloc;
    struct redwood_gps_event kev;
    rw_gnssd_sim_fsm_init(&fsm);
    memset(&kev, 0, sizeof(kev));
    kev.magic = RW_GPS_EVENT_MAGIC;
    kev.version = RW_GPS_EVENT_VERSION;
    kev.type = RW_GPS_EVENT_TYPE_POSITION;
    kev.session_status = RW_GPS_SESS_SUCCESS;
    kev.valid_mask = RW_GPS_POS_VALID_LAT | RW_GPS_POS_VALID_LON | RW_GPS_POS_VALID_HOR_UNC | RW_GPS_POS_VALID_UTC;
    kev.lat_e7 = 399042111LL;
    kev.lon_e7 = 1164073963LL;
    kev.hor_unc_mm = 4000;
    kev.utc_ms = 1795705405000ULL;

    assert(rw_gnssd_sim_fsm_on_event(&fsm, &kev, 10000ULL, 1795705405.0, &gloc) == RW_GNSSD_ACT_START_AND_PUSH);
    assert(fsm.sim_active && fabs(gloc.lat_deg - 39.9042111) < 1e-7);
    assert(rw_gnssd_sim_fsm_on_event(&fsm, &kev, 11000ULL, 1795705406.0, &gloc) == RW_GNSSD_ACT_PUSH);
    assert(rw_gnssd_sim_fsm_on_tick(&fsm, 18000ULL) == RW_GNSSD_ACT_NONE);
    assert(rw_gnssd_sim_fsm_on_tick(&fsm, 19500ULL) == RW_GNSSD_ACT_STOP_WIFI_FALLBACK);
    assert(!fsm.sim_active && fsm.fallback_count == 1u);

    /* UTC validation & XTRA chunk planner */
    assert(!rw_gnssd_validate_utc_ms(1000ULL));
    assert(rw_gnssd_validate_utc_ms(1795705405000ULL));
    uint8_t xbuf[2500];
    for (size_t i = 0; i < sizeof(xbuf); i++) xbuf[i] = (uint8_t)(i * 7u);
    struct redwood_gps_ioctl_xtra_part part;
    assert(rw_gnssd_xtra_prepare_chunk(xbuf, sizeof(xbuf), 1024u, 1u, &part) == 3u);
    assert(part.total_parts == 3u && part.data_len == 1024u && part.data[10] == (uint8_t)70u);
    assert(rw_gnssd_xtra_prepare_chunk(xbuf, sizeof(xbuf), 1024u, 3u, &part) == 3u);
    assert(part.data_len == 452u && part.data[0] == xbuf[2048]);
    assert(rw_gnssd_xtra_prepare_chunk(xbuf, sizeof(xbuf), 1024u, 4u, &part) == 0u);
}

static void make_nmea(char *dst, size_t cap, const char *body) {
    uint8_t acc = 0u;
    for (const char *p = body; *p != '\0'; p++) {
        acc ^= (uint8_t)(*p);
    }
    snprintf(dst, cap, "$%s*%02X", body, (unsigned)acc);
}

static void test_wave2_dual_freq_multiconst_and_imu_baro_ekf(void) {
    struct rw_gnssd_sim_fsm fsm;
    struct rw_gnss_band_summary band;
    struct rw_gnssd_location loc;
    struct redwood_gps_event kev;
    char sbuf[160];

    rw_gnssd_sim_fsm_init(&fsm);

    /* 1. Ingest NMEA 4.11 GSV/GSA covering GPS L1+L5, BDS B1C+B2a, Galileo E1+E5a, GLONASS G1 */
    make_nmea(sbuf, sizeof(sbuf), "GPGSV,1,1,04,01,55,120,42,03,40,210,39,06,65,045,44,11,30,300,36,1");
    assert(rw_gnssd_sim_fsm_on_nmea(&fsm, sbuf, 1000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GPGSV,1,1,02,01,55,120,40,06,65,045,43,7"); /* GPS L5 */
    assert(rw_gnssd_sim_fsm_on_nmea(&fsm, sbuf, 1000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GBGSV,1,1,03,19,60,150,41,20,48,240,38,21,35,080,37,3"); /* BDS B1C */
    assert(rw_gnssd_sim_fsm_on_nmea(&fsm, sbuf, 1000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GBGSV,1,1,02,19,60,150,42,20,48,240,39,5"); /* BDS B2a */
    assert(rw_gnssd_sim_fsm_on_nmea(&fsm, sbuf, 1000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GAGSV,1,1,02,04,50,180,38,09,42,260,35,7"); /* Galileo E1 */
    assert(rw_gnssd_sim_fsm_on_nmea(&fsm, sbuf, 1000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GAGSV,1,1,02,04,50,180,40,09,42,260,37,1"); /* Galileo E5a */
    assert(rw_gnssd_sim_fsm_on_nmea(&fsm, sbuf, 1000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GLGSV,1,1,02,65,44,090,34,66,38,200,33,1"); /* GLONASS G1 */
    assert(rw_gnssd_sim_fsm_on_nmea(&fsm, sbuf, 1000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GNGSA,A,3,01,03,06,11,19,20,04,09,65,66,,,1.3,0.8,1.0,1");
    assert(rw_gnssd_sim_fsm_on_nmea(&fsm, sbuf, 1000ULL));

    /* Corrupt checksum must be rejected */
    assert(!rw_gnssd_sim_fsm_on_nmea(&fsm, "$GPGSV,1,1,01,01,55,120,42,7*FF", 1000ULL));
    assert(fsm.mb.nmea_bad == 1u);

    rw_gnss_multiband_summarize(&fsm.mb, 1500ULL, &band);
    assert(band.dual_freq_lock);
    assert(band.constellation_count == 4u);
    assert(band.l5_tracked == 6u);           /* 2 GPS L5 + 2 BDS B2a + 2 GAL E5a */
    assert(band.bds_b1c_tracked == 3u && band.bds_b2a_tracked == 2u);
    assert(band.total_tracked == 17u);
    assert(band.hdop > 0.7 && band.hdop < 0.9);
    assert(band.eff_hacc_scale < 0.70);      /* L1+L5 + 4 constellations tightens observation noise */

    /* Verify stale SVs expire after TTL (> 4500 ms) */
    struct rw_gnss_band_summary expired;
    rw_gnss_multiband_summarize(&fsm.mb, 10000ULL, &expired);
    assert(expired.total_tracked == 0u && !expired.dual_freq_lock && expired.eff_hacc_scale == 1.0);

    /* 2. Stationary ZUPT + Barometer QNH calibration & altitude tracking */
    memset(&kev, 0, sizeof(kev));
    kev.magic = RW_GPS_EVENT_MAGIC;
    kev.version = RW_GPS_EVENT_VERSION;
    kev.type = RW_GPS_EVENT_TYPE_POSITION;
    kev.session_status = RW_GPS_SESS_SUCCESS;
    kev.valid_mask = RW_GPS_POS_VALID_LAT | RW_GPS_POS_VALID_LON | RW_GPS_POS_VALID_HOR_UNC |
                     RW_GPS_POS_VALID_ALT_MSL | RW_GPS_POS_VALID_VERT_UNC |
                     RW_GPS_POS_VALID_SPEED | RW_GPS_POS_VALID_HEADING | RW_GPS_POS_VALID_UTC;
    kev.lat_e7 = 399042111LL;
    kev.lon_e7 = 1164073963LL;
    kev.hor_unc_mm = 3000;
    kev.alt_msl_mm = 50000;   /* 50.0 m MSL */
    kev.vert_unc_mm = 6000;
    kev.speed_mm_s = 0;
    kev.heading_mdeg = 0;
    kev.utc_ms = 1795705405000ULL;

    /* Feed initial sea-level-ish pressure (100725 Pa ~ 50 m ISA) before first fix */
    assert(rw_gnssd_sim_fsm_on_baro(&fsm, 100725.0, 1000ULL));
    assert(!rw_gnssd_sim_fsm_on_baro(&fsm, 5000.0, 1000ULL)); /* out-of-range rejected */

    assert(rw_gnssd_sim_fsm_on_event(&fsm, &kev, 1500ULL, 1795705405.0, &loc) == RW_GNSSD_ACT_START_AND_PUSH);
    assert(loc.dual_freq_lock && loc.constellation_count == 4u && loc.l5_tracked == 6u);
    assert(fabs(loc.alt_m - 50.0) < 0.5);

    /* Feed 10 stationary IMU samples (50 ms apart -> 500 ms -> ZUPT locks velocity near 0) */
    for (int i = 1; i <= 10; i++) {
        assert(rw_gnssd_sim_fsm_on_imu(&fsm, 0.02, -0.01, RW_EKF_GRAVITY_MPS2 + 0.03,
            true, 0.002, -0.001, 0.015, 1500ULL + (uint64_t)(i * 50)));
    }
    assert(fsm.ekf.zupt_active);
    assert(fabs(fsm.ekf.x[3]) < 0.05 && fabs(fsm.ekf.x[4]) < 0.05);

    /* Barometer detects +12 m climb (pressure drops ~144 Pa -> 100581 Pa); door-slam spike rejected */
    assert(!rw_gnssd_sim_fsm_on_baro(&fsm, 96000.0, 2050ULL)); /* ~400 m spike gated */
    for (int i = 0; i < 6; i++) {
        assert(rw_gnssd_sim_fsm_on_baro(&fsm, 100581.0, 2100ULL + (uint64_t)(i * 100)));
    }
    struct rw_gnss_ekf_output eo;
    assert(rw_gnss_ekf_get_output(&fsm.ekf, &band, 2600ULL, &eo));
    assert(eo.baro_fused && eo.alt_m > 58.0 && eo.alt_m < 66.0);

    /* 3. Moving vehicle heading East (90 deg) at 15 m/s -> enters short tunnel (GNSS outage 4 s) */
    rw_gnssd_sim_fsm_init(&fsm);
    make_nmea(sbuf, sizeof(sbuf), "GPGSV,1,1,04,01,55,120,42,03,40,210,39,06,65,045,44,11,30,300,36,1");
    assert(rw_gnssd_sim_fsm_on_nmea(&fsm, sbuf, 10000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GBGSV,1,1,02,19,60,150,42,20,48,240,39,5");
    assert(rw_gnssd_sim_fsm_on_nmea(&fsm, sbuf, 10000ULL));
    kev.speed_mm_s = 15000;     /* 15 m/s East */
    kev.heading_mdeg = 90000;   /* 90 deg East */
    kev.alt_msl_mm = 40000;
    assert(rw_gnssd_sim_fsm_on_event(&fsm, &kev, 10000ULL, 1795705410.0, &loc) == RW_GNSSD_ACT_START_AND_PUSH);
    rw_gnssd_sim_fsm_on_heading(&fsm, 90.0);

    /* Single-frame 1000 km teleport glitch rejected via Mahalanobis NIS + speed gate */
    struct redwood_gps_event bad_ev = kev;
    bad_ev.lat_e7 = 312304000LL;
    bad_ev.lon_e7 = 1214737000LL;
    assert(rw_gnssd_sim_fsm_on_event(&fsm, &bad_ev, 11000ULL, 1795705411.0, &loc) == RW_GNSSD_ACT_NONE);
    assert(fsm.ekf.nis_rejections == 1u);

    /* Inside tunnel: 3 seconds of zero-accel IMU coasting -> dead-reckoning pushes eastward progress */
    double start_lon = loc.lon_deg;
    for (int t = 1; t <= 30; t++) {
        uint64_t now = 10000ULL + (uint64_t)(t * 100);
        assert(rw_gnssd_sim_fsm_on_imu(&fsm, 0.0, 0.0, RW_EKF_GRAVITY_MPS2,
            true, 0.0, 0.0, 0.0, now));
        enum rw_gnssd_action act = rw_gnssd_sim_fsm_on_tick_dr(&fsm, now, 1795705410.0 + t * 0.1, &loc);
        if (act == RW_GNSSD_ACT_PUSH) {
            assert(loc.dead_reckoning && loc.lon_deg > start_lon && loc.hacc_m <= RW_EKF_DR_MAX_HACC_M);
        }
    }
    assert(fsm.dr_pushed_count >= 1u);

    /* Prolonged indoor silence > 8 s -> unconditionally releases CLSimulationManager to Wi-Fi WPS */
    assert(rw_gnssd_sim_fsm_on_tick_dr(&fsm, 18500ULL, 1795705418.5, &loc) == RW_GNSSD_ACT_STOP_WIFI_FALLBACK);
    assert(!fsm.sim_active && fsm.fallback_count == 1u);

    /* 4. Verify inject_location26.c Wave-2 EKF + multi-band NMEA + DR + Wi-Fi WPS handoff */
    struct rw_loc_fusion_state lfs;
    struct rw_loc_fix best;
    struct rw_loc_gps_event lgev;
    rw_loc_fusion_init(&lfs);
    assert(rw_loc_fusion_ingest_wifi(&lfs, 39.9042, 116.4074, 40.0, 1000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GPGSV,1,1,04,01,55,120,42,03,40,210,39,06,65,045,44,11,30,300,36,1");
    assert(rw_loc_fusion_ingest_nmea(&lfs, sbuf, 2000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GBGSV,1,1,02,19,60,150,42,20,48,240,39,5");
    assert(rw_loc_fusion_ingest_nmea(&lfs, sbuf, 2000ULL));
    assert(lfs.ekf_enabled);
    memset(&lgev, 0, sizeof(lgev));
    lgev.magic = RW_LOC_GPS_EVT_MAGIC;
    lgev.version = RW_LOC_GPS_EVT_VERSION;
    lgev.type = RW_LOC_GPS_EVT_POSITION;
    lgev.session_status = 0u;
    lgev.valid_mask = RW_LOC_GPS_VALID_LAT | RW_LOC_GPS_VALID_LON | RW_LOC_GPS_VALID_HOR_UNC |
                      RW_LOC_GPS_VALID_ALT_MSL | RW_LOC_GPS_VALID_SPEED | RW_LOC_GPS_VALID_HEADING;
    lgev.lat_e7 = 399042111LL;
    lgev.lon_e7 = 1164073963LL;
    lgev.hor_unc_mm = 3500;
    lgev.alt_msl_mm = 45000;
    lgev.speed_mm_s = 10000;
    lgev.heading_mdeg = 0;
    assert(rw_loc_fusion_ingest_gnss(&lfs, &lgev, 2000ULL));
    assert(rw_loc_fusion_ingest_baro(&lfs, 100780.0, 2200ULL));
    assert(rw_loc_fusion_ingest_imu(&lfs, 0.0, 0.0, RW_EKF_GRAVITY_MPS2, true, 0.0, 0.0, 0.0, 2500ULL));
    assert(rw_loc_fusion_select(&lfs, 3000ULL, &best) == RW_LOC_SRC_GNSS);
    assert(best.dual_freq_lock && best.l5_tracked == 2u && !best.dead_reckoning);
    /* Short 5.5 s tunnel outage -> EKF DR bridges seamlessly */
    assert(rw_loc_fusion_select(&lfs, 7500ULL, &best) == RW_LOC_SRC_GNSS && best.dead_reckoning);
    /* > 6 s outage -> yields cleanly back to Wi-Fi WPS */
    assert(rw_loc_fusion_select(&lfs, 9500ULL, &best) == RW_LOC_SRC_WIFI_WPS);
}

static void test_wave6_ekf_drift_suppression_and_gnssd_power(void) {
    struct rw_gnssd_sim_fsm fsm;
    struct rw_gnssd_location loc;
    struct redwood_gps_event kev;
    char sbuf[160];

    rw_gnssd_sim_fsm_init(&fsm);

    /* 1. $GNGGA fallback HDOP/fix-mode parsing when GSA is absent */
    make_nmea(sbuf, sizeof(sbuf), "GNGGA,123519,3954.252,N,11624.444,E,1,10,0.9,50.0,M,0.0,M,,");
    assert(rw_gnssd_sim_fsm_on_nmea(&fsm, sbuf, 1000ULL));
    struct rw_gnss_band_summary bgga;
    rw_gnss_multiband_summarize(&fsm.mb, 1500ULL, &bgga);
    assert(bgga.fix_mode_gsa == 3u && bgga.hdop > 0.85 && bgga.hdop < 0.95);

    /* 2. Stationary ZUPT multipath damping + covariance collapse floor + monotonic UTC */
    memset(&kev, 0, sizeof(kev));
    kev.magic = RW_GPS_EVENT_MAGIC;
    kev.version = RW_GPS_EVENT_VERSION;
    kev.type = RW_GPS_EVENT_TYPE_POSITION;
    kev.session_status = RW_GPS_SESS_SUCCESS;
    kev.valid_mask = RW_GPS_POS_VALID_LAT | RW_GPS_POS_VALID_LON | RW_GPS_POS_VALID_HOR_UNC |
                     RW_GPS_POS_VALID_SPEED | RW_GPS_POS_VALID_HEADING | RW_GPS_POS_VALID_UTC;
    kev.lat_e7 = 399042111LL;
    kev.lon_e7 = 1164073963LL;
    kev.hor_unc_mm = 4000;
    kev.speed_mm_s = 400;     /* 0.4 m/s noisy walking/stationary crawl */
    kev.heading_mdeg = 270000;
    kev.utc_ms = 1795705405000ULL;
    assert(rw_gnssd_sim_fsm_on_event(&fsm, &kev, 2000ULL, 1795705405.0, &loc) == RW_GNSSD_ACT_START_AND_PUSH);
    double prev_utc = loc.utc_sec;

    /* Establish ZUPT (500 ms stationary IMU) */
    for (int i = 1; i <= 10; i++) {
        assert(rw_gnssd_sim_fsm_on_imu(&fsm, 0.0, 0.0, RW_EKF_GRAVITY_MPS2,
            true, 0.0, 0.0, 0.0, 2000ULL + (uint64_t)(i * 50)));
    }
    assert(fsm.ekf.zupt_active);

    /* Inject 10 epochs of +-4m multipath jitter & backward/duplicate UTC timestamps */
    for (int k = 0; k < 10; k++) {
        struct redwood_gps_event jev = kev;
        jev.lat_e7 += (k % 2 == 0) ? 350LL : -350LL; /* ~3.9 m N/S multipath */
        jev.lon_e7 += (k % 2 == 0) ? 400LL : -400LL; /* ~3.4 m E/W multipath */
        jev.utc_ms = 1795705405000ULL;               /* duplicate timestamp */
        assert(rw_gnssd_sim_fsm_on_event(&fsm, &jev, 3000ULL + (uint64_t)(k * 1000), 1795705405.0, &loc) == RW_GNSSD_ACT_PUSH);
        assert(loc.utc_sec > prev_utc);              /* strictly monotonic! */
        prev_utc = loc.utc_sec;
        assert(loc.speed_m_s == 0.0 && loc.course_deg < 0.0); /* ZUPT zeroes noisy velocity/course */
        assert(fsm.ekf.P[0][0] >= 0.64 && fsm.ekf.P[1][1] >= 0.64); /* zero covariance collapse! */
        double drift = rw_gnssd_haversine_m(39.9042111, 116.4073963, loc.lat_deg, loc.lon_deg);
        assert(drift < 3.0); /* multipath strongly damped */
    }

    /* 3. Adaptive low-power polling cadence & MPSS RF duty-cycling */
    assert(rw_gnssd_compute_poll_sleep_ms(false, false, false, false, 0ULL) == 1000u);
    assert(rw_gnssd_compute_poll_sleep_ms(true, true, true, false, 0ULL) == 200u);
    assert(rw_gnssd_compute_poll_sleep_ms(true, true, true, true, 0ULL) == 500u);
    assert(rw_gnssd_compute_poll_sleep_ms(true, true, false, false, 10000ULL) == 250u);
    assert(rw_gnssd_compute_poll_sleep_ms(true, true, false, false, 40000ULL) == 1000u);

    uint32_t d_intv = 0u;
    uint8_t d_acc = 0u;
    rw_gnssd_compute_mpss_duty(1000u, false, 45000ULL, &d_intv, &d_acc);
    assert(d_intv == 5000u && d_acc == RW_GPS_ACCURACY_LOW);
    rw_gnssd_compute_mpss_duty(1000u, true, 0ULL, &d_intv, &d_acc);
    assert(d_intv == 1000u && d_acc == RW_GPS_ACCURACY_HIGH);

    /* XTRA freshness & cooldown guard */
    assert(!rw_gnssd_should_inject_xtra(48u, 0ULL, 10000ULL));         /* valid > 6h -> skip */
    assert(rw_gnssd_should_inject_xtra(2u, 0ULL, 10000ULL));           /* expiring -> inject */
    assert(!rw_gnssd_should_inject_xtra(0u, 10000ULL, 120000ULL));     /* < 5m cooldown -> skip */
    assert(rw_gnssd_should_inject_xtra(0u, 10000ULL, 320000ULL));      /* >= 5m -> allow */

    /* 4. Wave 7+11: zero-write GNSSD_RO_DIAG self-check (ZUPT + cov floor + canyon + tunnel) */
    struct redwood_gps_ioctl_status gst_ro;
    memset(&gst_ro, 0, sizeof(gst_ro));
    gst_ro.loc_found = 1u;
    gst_ro.stage2_active = 1u;
    gst_ro.pos_fix_cnt = 1u;
    gst_ro.lun5_touched = 0u;
    char diag_line[512];
    assert(rw_gnssd_format_ro_diag(&gst_ro, diag_line, sizeof(diag_line)) > 110u);
    assert(strstr(diag_line, "lun5_touched=0") != NULL);
    assert(strstr(diag_line, "duty_indoor_lp=(5000ms,acc=1)") != NULL);
    assert(strstr(diag_line, "ekf_zupt_ok=1 ekf_cov_floor_ok=1") != NULL);
    assert(strstr(diag_line, "ekf_canyon_ok=1 ekf_tunnel_ok=1") != NULL);
    assert(strstr(diag_line, "canyon_scale=") != NULL && strstr(diag_line, "tunnel_max_step=") != NULL);
    assert(strstr(diag_line, "ekf_mp_ok=1 ondemand_zero_wake=1") != NULL);
    printf("E2E_GNSSD_DIAG: %s\n", diag_line);
}

static void test_wave10_urban_canyon_cn0_and_tunnel_exit_ekf(void) {
    struct rw_gnss_multiband mb_open, mb_canyon, mb_l5_canyon;
    struct rw_gnss_band_summary b_open, b_canyon, b_l5_canyon;
    char sbuf[160];

    /* 1. Urban-canyon L1+L5 C/N0 & elevation adaptive measurement weighting */
    /* Scenario A: Open sky high-elevation L1 + L5 (elev 40..70 deg, C/N0 38..42 dB-Hz, HDOP 0.9) */
    rw_gnss_multiband_init(&mb_open);
    make_nmea(sbuf, sizeof(sbuf), "GPGSV,1,1,04,01,55,120,40,02,62,210,41,03,48,300,39,04,45,045,40,1");
    assert(rw_gnss_multiband_ingest_nmea(&mb_open, sbuf, 1000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GPGSV,1,1,03,01,55,120,38,02,62,210,39,03,48,300,37,8");
    assert(rw_gnss_multiband_ingest_nmea(&mb_open, sbuf, 1000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GBGSV,1,1,04,19,50,150,40,20,60,240,41,21,45,310,38,22,52,030,39,3");
    assert(rw_gnss_multiband_ingest_nmea(&mb_open, sbuf, 1000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GAGSV,1,1,02,05,65,180,38,07,58,090,37,1");
    assert(rw_gnss_multiband_ingest_nmea(&mb_open, sbuf, 1000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GNGSA,A,3,01,02,03,04,,,,,,,,,1.4,0.9,1.1");
    assert(rw_gnss_multiband_ingest_nmea(&mb_open, sbuf, 1000ULL));
    rw_gnss_multiband_summarize(&mb_open, 1200ULL, &b_open);
    assert(b_open.dual_freq_lock && b_open.high_elev_l5_tracked >= 3u);
    assert(b_open.canyon_multipath_risk < 0.05 && b_open.eff_hacc_scale <= 0.65);

    /* Scenario B: Severe urban canyon (L1-only, low elevation 10..15 deg, weak C/N0 17..20, HDOP 3.8) */
    rw_gnss_multiband_init(&mb_canyon);
    make_nmea(sbuf, sizeof(sbuf), "GPGSV,1,1,04,05,12,080,18,06,14,190,19,07,11,260,17,08,15,340,20,1");
    assert(rw_gnss_multiband_ingest_nmea(&mb_canyon, sbuf, 1000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GNGSA,A,3,05,06,07,08,,,,,,,,,5.2,3.8,3.6");
    assert(rw_gnss_multiband_ingest_nmea(&mb_canyon, sbuf, 1000ULL));
    rw_gnss_multiband_summarize(&mb_canyon, 1200ULL, &b_canyon);
    assert(!b_canyon.dual_freq_lock && b_canyon.low_elev_tracked == 4u);
    assert(b_canyon.canyon_multipath_risk >= 0.70 && b_canyon.eff_hacc_scale >= 1.85);

    /* Scenario C: Urban canyon rescued by strong high-elev L5 (L1 weak 22 dB-Hz vs L5 strong 34 dB-Hz) */
    rw_gnss_multiband_init(&mb_l5_canyon);
    make_nmea(sbuf, sizeof(sbuf), "GPGSV,1,1,04,10,30,100,22,11,35,200,22,12,28,280,23,13,32,020,21,1");
    assert(rw_gnss_multiband_ingest_nmea(&mb_l5_canyon, sbuf, 1000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GPGSV,1,1,03,10,42,100,34,11,48,200,35,12,38,280,33,8");
    assert(rw_gnss_multiband_ingest_nmea(&mb_l5_canyon, sbuf, 1000ULL));
    rw_gnss_multiband_summarize(&mb_l5_canyon, 1200ULL, &b_l5_canyon);
    assert(b_l5_canyon.dual_freq_lock && b_l5_canyon.eff_hacc_scale < 0.85);
    assert(b_open.eff_hacc_scale < b_l5_canyon.eff_hacc_scale && b_l5_canyon.eff_hacc_scale < b_canyon.eff_hacc_scale);

    /* Canyon multipath damping check: a 12 m cross-street reflection is strongly damped under b_canyon */
    struct rw_gnss_ekf ekf_c;
    struct rw_gnss_ekf_output out_c;
    rw_gnss_ekf_init(&ekf_c);
    assert(rw_gnss_ekf_update_gnss(&ekf_c, &b_open, 31.230416, 121.473701, true, 12.0, 2.5, 4.0, 5.0, 0.0, 1000ULL));
    assert(rw_gnss_ekf_update_gnss(&ekf_c, &b_open, 31.230461, 121.473701, true, 12.0, 2.5, 4.0, 5.0, 0.0, 2000ULL));
    /* Single 12 m East cross-street canyon reflection at t=3000ms (approx +0.000126 deg lon at 31N) */
    assert(rw_gnss_ekf_update_gnss(&ekf_c, &b_canyon, 31.230506, 121.473827, true, 12.0, 4.0, 8.0, 5.0, 0.0, 3000ULL));
    assert(rw_gnss_ekf_get_output(&ekf_c, &b_canyon, 3000ULL, &out_c));
    double lateral_err = rw_gnssd_haversine_m(31.230506, 121.473701, 31.230506, out_c.lon_deg);
    assert(lateral_err < 5.0); /* canyon weighting absorbed > 58% of 12 m reflection! */

    /* 2. Smooth Tunnel-Exit DR -> GNSS Covariance Re-Convergence (zero jarring 15 m jump!) */
    struct rw_gnss_ekf ekf_t;
    struct rw_gnss_ekf_output o_prev, o_cur;
    rw_gnss_ekf_init(&ekf_t);
    const double lat0 = 31.230000, lon0 = 121.473701;
    const double dlat_per_m = 1.0 / 111132.0;
    const double dlon_per_m = 1.0 / (111320.0 * cos(lat0 * M_PI / 180.0));

    /* Drive North at 12 m/s on open highway (t=1..4s) */
    for (int s = 0; s < 4; s++) {
        double lat_true = lat0 + (12.0 * (double)s) * dlat_per_m;
        assert(rw_gnss_ekf_update_gnss(&ekf_t, &b_open, lat_true, lon0, true, 15.0, 2.5, 4.0,
            12.0, 0.0, 1000ULL + (uint64_t)(s * 1000)));
    }
    /* Lock level attitude while moving (gx=0.09 keeps moving state, yaw unaffected) */
    assert(rw_gnss_ekf_predict_imu(&ekf_t, 0.0, 0.0, RW_EKF_GRAVITY_MPS2, true, 0.09, 0.0, 0.0, 4000ULL));
    /* Enter 5-second tunnel (t=4..9s): brief uncompensated lateral impulse + 4.5s DR coast -> ~16 m East drift */
    for (uint64_t t = 4050ULL; t <= 9000ULL; t += 50ULL) {
        double ax_bias = (t <= 4450ULL) ? 7.6 : 0.0;
        assert(rw_gnss_ekf_predict_imu(&ekf_t, ax_bias, 0.0, RW_EKF_GRAVITY_MPS2, true, 0.09, 0.0, 0.0, t));
    }
    assert(rw_gnss_ekf_get_output(&ekf_t, &b_open, 9000ULL, &o_prev));
    assert(o_prev.dead_reckoning);
    double true_lat_exit = lat0 + (12.0 * 8.0) * dlat_per_m;
    double pre_exit_err = rw_gnssd_haversine_m(true_lat_exit, lon0, o_prev.lat_deg, o_prev.lon_deg);
    assert(pre_exit_err > 10.0 && pre_exit_err < 60.0);

    /* Exit tunnel at t=9s..13s with clean highway GNSS fixes: verify smooth ramp & convergence */
    double prev_p00 = ekf_t.P[0][0];
    double max_single_jump = 0.0;
    for (int k = 0; k < 5; k++) {
        uint64_t ts = 9000ULL + (uint64_t)(k * 1000);
        double t_lat = lat0 + (12.0 * (double)(8 + k)) * dlat_per_m;
        double prev_e = ekf_t.x[0], prev_n = ekf_t.x[1];
        /* Predict 1 s forward between exit fixes */
        if (k > 0) {
            for (uint64_t ti = ts - 950ULL; ti <= ts; ti += 50ULL) {
                (void)rw_gnss_ekf_predict_imu(&ekf_t, 0.0, 0.0, RW_EKF_GRAVITY_MPS2, true, 0.09, 0.0, 0.0, ti);
            }
            prev_e = ekf_t.x[0];
            prev_n = ekf_t.x[1];
        }
        assert(rw_gnss_ekf_update_gnss(&ekf_t, &b_open, t_lat, lon0, true, 15.0, 2.5, 4.0, 12.0, 0.0, ts));
        double pull_step = sqrt((ekf_t.x[0] - prev_e) * (ekf_t.x[0] - prev_e) +
                                (ekf_t.x[1] - prev_n) * (ekf_t.x[1] - prev_n));
        if (pull_step > max_single_jump) max_single_jump = pull_step;
        assert(ekf_t.P[0][0] >= 0.64 && ekf_t.P[0][0] <= prev_p00 + 2.5);
        prev_p00 = ekf_t.P[0][0];
        assert(rw_gnss_ekf_get_output(&ekf_t, &b_open, ts, &o_cur));
    }
    assert(ekf_t.tunnel_exit_count == 1u && ekf_t.tunnel_exit_epochs == 0u);
    assert(max_single_jump <= 6.8); /* smooth bounded pull-in, zero jarring 15 m snap! */
    double final_err = rw_gnssd_haversine_m(lat0 + (12.0 * 12.0) * dlat_per_m, lon0, o_cur.lat_deg, o_cur.lon_deg);
    assert(final_err < 3.0);

    /* 3. Tunnel-portal multipath lip spike immunity: 18 m sideways spike on first exit fix absorbed */
    struct rw_gnss_ekf ekf_p;
    rw_gnss_ekf_init(&ekf_p);
    assert(rw_gnss_ekf_update_gnss(&ekf_p, &b_open, lat0, lon0, true, 15.0, 2.5, 4.0, 10.0, 0.0, 1000ULL));
    for (uint64_t t = 1050ULL; t <= 5000ULL; t += 50ULL) {
        (void)rw_gnss_ekf_predict_imu(&ekf_p, 0.0, 0.0, RW_EKF_GRAVITY_MPS2, true, 0.09, 0.0, 0.0, t);
    }
    double before_e = ekf_p.x[0];
    double portal_lat = lat0 + 40.0 * dlat_per_m;
    double portal_lon_spike = lon0 + 18.0 * dlon_per_m;
    assert(rw_gnss_ekf_update_gnss(&ekf_p, &b_canyon, portal_lat, portal_lon_spike, true, 15.0, 4.0, 8.0, 10.0, 0.0, 5000ULL));
    double portal_pull = fabs(ekf_p.x[0] - before_e);
    assert(portal_pull <= 6.8); /* portal reflection bounded <= 6.8 m! */
    printf("WAVE10_EKF_METRICS: scale(open=%.2f,l5cyn=%.2f,cyn=%.2f) cyn_lat_err=%.2fm "
           "tunnel(pre=%.2fm,max_step=%.2fm,final=%.2fm) portal_pull=%.2fm\n",
           b_open.eff_hacc_scale, b_l5_canyon.eff_hacc_scale, b_canyon.eff_hacc_scale,
           lateral_err, pre_exit_err, max_single_jump, final_err, portal_pull);
}

static bool rw_test_cov_is_spd(const double P[6][6]) {
    double L[6][6];
    memset(L, 0, sizeof(L));
    for (int i = 0; i < 6; i++) {
        for (int j = 0; j < 6; j++) {
            if (!isfinite(P[i][j])) {
                return false;
            }
            if (fabs(P[i][j] - P[j][i]) > 1e-5) {
                return false;
            }
        }
        if (P[i][i] < 1e-5 || P[i][i] > 1e7) {
            return false;
        }
    }
    /* Full 6x6 Cholesky factorization P = L * L^T proves strict positive definiteness */
    for (int i = 0; i < 6; i++) {
        for (int j = 0; j <= i; j++) {
            double sum = P[i][j];
            for (int k = 0; k < j; k++) {
                sum -= L[i][k] * L[j][k];
            }
            if (i == j) {
                if (!isfinite(sum) || sum <= 1e-8) {
                    return false;
                }
                L[i][j] = sqrt(sum);
            } else {
                L[i][j] = sum / L[j][j];
            }
        }
    }
    return true;
}

static uint64_t rw_fuzz_xorshift64(uint64_t *st) {
    uint64_t x = *st;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *st = x;
    return x;
}

static double rw_fuzz_unit(uint64_t *st) {
    /* Uniform in [-1.0, +1.0] */
    uint64_t v = rw_fuzz_xorshift64(st) >> 11;
    return ((double)v / (double)(1ULL << 52)) - 1.0;
}

static void test_wave11_ekf_50k_spd_fuzz(void) {
    struct rw_gnss_ekf ekf;
    struct rw_gnss_ekf_output out;
    struct rw_gnss_band_summary b_open, b_cyn, b_l5;
    rw_gnss_ekf_init(&ekf);

    memset(&b_open, 0, sizeof(b_open));
    b_open.dual_freq_lock = true;
    b_open.l5_tracked = 4u;
    b_open.total_tracked = 14u;
    b_open.constellation_count = 3u;
    b_open.hdop = 0.9;
    b_open.eff_hacc_scale = 0.60;

    memset(&b_cyn, 0, sizeof(b_cyn));
    b_cyn.dual_freq_lock = false;
    b_cyn.l5_tracked = 0u;
    b_cyn.total_tracked = 5u;
    b_cyn.constellation_count = 1u;
    b_cyn.hdop = 3.6;
    b_cyn.canyon_multipath_risk = 0.85;
    b_cyn.eff_hacc_scale = 2.15;

    memset(&b_l5, 0, sizeof(b_l5));
    b_l5.dual_freq_lock = true;
    b_l5.l5_tracked = 3u;
    b_l5.total_tracked = 9u;
    b_l5.constellation_count = 2u;
    b_l5.hdop = 1.6;
    b_l5.canyon_multipath_risk = 0.25;
    b_l5.eff_hacc_scale = 0.80;

    double true_lat = 31.230416;
    double true_lon = 121.473701;
    double true_alt = 18.0;
    const double dlat_m = 1.0 / 111132.0;
    const double dlon_m = 1.0 / (111320.0 * cos(true_lat * M_PI / 180.0));
    uint64_t now_ms = 1000ULL;
    uint64_t rng = 0x51A7F00D2026ULL;
    uint32_t zupt_hits = 0u, baro_steps = 0u, spoof_injected = 0u, gnss_ok = 0u;
    double base_pa = 101120.0;

    /* Seed initial lock */
    assert(rw_gnss_ekf_update_gnss(&ekf, &b_open, true_lat, true_lon, true, true_alt, 2.5, 4.0, 10.0, 0.0, now_ms));
    assert(rw_test_cov_is_spd(ekf.P));

    /*
     * 50,000-step deterministic long-haul stress fuzz (~45 min mixed driving & walking):
     * Cycles through 5 realistic regimes every 500 steps:
     *   0: Open highway L1+L5 dual-freq (14 m/s North-East)
     *   1: Deep tunnel GNSS blackout (4..10 s IMU DR coast with bias + exit convergence)
     *   2: Severe L1 urban canyon (12..35 m multipath scatter + periodic L5 rescue)
     *   3: Stationary ZUPT traffic stop (zero speed + +-4 m multipath jitter + +-400 Pa door-slam baro spikes)
     *   4: Adversarial spoof/glitches (500 m single-epoch jumps + NaN/Inf/out-of-range API calls)
     */
    for (uint32_t step = 0u; step < 50000u; step++) {
        uint32_t regime = (step / 250u) % 5u;
        uint32_t sub = step % 250u;
        uint64_t dt_ms = 50ULL;
        now_ms += dt_ms;

        if (regime == 3u) {
            /* Stationary ZUPT regime */
            assert(rw_gnss_ekf_predict_imu(&ekf, 0.02 * rw_fuzz_unit(&rng), 0.02 * rw_fuzz_unit(&rng),
                RW_EKF_GRAVITY_MPS2 + 0.03 * rw_fuzz_unit(&rng), true, 0.01, 0.01, 0.01, now_ms));
            if (ekf.zupt_active) {
                zupt_hits++;
            }
        } else {
            double spd = (regime == 2u) ? 6.0 : 14.0;
            true_lat += (spd * 0.05) * dlat_m;
            true_lon += (0.25 * spd * 0.05) * dlon_m;
            double ax = (regime == 1u && sub < 10u) ? 5.5 : (0.3 * rw_fuzz_unit(&rng));
            double ay = 0.3 * rw_fuzz_unit(&rng);
            double az = RW_EKF_GRAVITY_MPS2 + 0.4 * rw_fuzz_unit(&rng);
            double gz = 0.04 * rw_fuzz_unit(&rng);
            assert(rw_gnss_ekf_predict_imu(&ekf, ax, ay, az, true, 0.12, 0.02, gz, now_ms));
        }

        /* Barometer update every 10 steps, including +-450 Pa cabin-pressure / door-slam transients */
        if ((step % 10u) == 0u) {
            double dp = ((step % 130u) == 0u) ? (450.0 * (rw_fuzz_unit(&rng) >= 0.0 ? 1.0 : -1.0)) : (4.0 * rw_fuzz_unit(&rng));
            if ((step % 130u) == 0u) {
                baro_steps++;
            }
            (void)rw_gnss_ekf_update_baro(&ekf, base_pa + dp, now_ms);
        }

        /* GNSS measurement update at 1 Hz (every 20 steps), suppressed during tunnel interior */
        if ((step % 20u) == 0u) {
            bool in_tunnel_blackout = (regime == 1u && sub >= 20u && sub < 140u);
            if (!in_tunnel_blackout) {
                const struct rw_gnss_band_summary *bs = &b_open;
                double lat_m = true_lat, lon_m = true_lon, hacc = 2.5, spd = 14.0, hdg = 14.0;
                if (regime == 2u) {
                    bs = ((sub % 60u) < 40u) ? &b_cyn : &b_l5;
                    double mp = (bs == &b_cyn) ? 24.0 : 4.5;
                    lat_m += (mp * rw_fuzz_unit(&rng)) * dlat_m;
                    lon_m += (mp * rw_fuzz_unit(&rng)) * dlon_m;
                    hacc = (bs == &b_cyn) ? 6.0 : 3.0;
                    spd = 6.0;
                } else if (regime == 3u) {
                    lat_m += (3.5 * rw_fuzz_unit(&rng)) * dlat_m;
                    lon_m += (3.5 * rw_fuzz_unit(&rng)) * dlon_m;
                    hacc = 3.5;
                    spd = 0.2;
                    hdg = -1.0;
                } else if (regime == 4u && (sub == 40u || sub == 120u || sub == 200u)) {
                    /* Inject single-frame 500 m spoof spike -> must be NIS-rejected without breaking SPD */
                    lon_m += 500.0 * dlon_m;
                    spoof_injected++;
                }
                if (rw_gnss_ekf_update_gnss(&ekf, bs, lat_m, lon_m, true, true_alt + 1.5 * rw_fuzz_unit(&rng),
                        hacc, 4.5, spd, hdg, now_ms)) {
                    gnss_ok++;
                    assert(ekf.P[0][0] >= 0.64 && ekf.P[1][1] >= 0.64);
                }
            }
        }

        /* Adversarial non-finite / out-of-range inputs every 500 steps must safely return false */
        if ((step % 500u) == 250u) {
            assert(!rw_gnss_ekf_update_gnss(&ekf, &b_open, NAN, true_lon, true, 10.0, 2.0, 4.0, 5.0, 0.0, now_ms));
            assert(!rw_gnss_ekf_update_baro(&ekf, 100.0, now_ms));
            assert(!rw_gnss_ekf_predict_imu(&ekf, INFINITY, 0.0, 9.8, false, 0.0, 0.0, 0.0, now_ms));
        }

        /* Strict per-step state finiteness & full 6x6 Cholesky positive-definiteness proof */
        for (int k = 0; k < 6; k++) {
            assert(isfinite(ekf.x[k]));
        }
        assert(rw_test_cov_is_spd(ekf.P));

        if ((step % 50u) == 0u) {
            assert(rw_gnss_ekf_get_output(&ekf, &b_open, now_ms, &out));
            assert(isfinite(out.lat_deg) && out.lat_deg >= -90.0 && out.lat_deg <= 90.0);
            assert(isfinite(out.lon_deg) && out.lon_deg >= -180.0 && out.lon_deg <= 180.0);
            assert(isfinite(out.hacc_m) && out.hacc_m > 0.0 && out.hacc_m < 10000.0);
            assert(isfinite(out.vacc_m) && out.vacc_m > 0.0 && out.vacc_m < 10000.0);
        }
    }

    assert(gnss_ok >= 1500u);
    assert(ekf.tunnel_exit_count >= 25u);
    assert(ekf.nis_rejections >= 25u);
    assert(zupt_hits >= 5000u && baro_steps >= 200u && spoof_injected >= 50u);
    printf("WAVE11_50K_FUZZ_PASS: steps=50000 gnss_ok=%u tunnels=%u nis_rej=%u zupt=%u baro_steps=%u reanchors=%u\n",
           gnss_ok, ekf.tunnel_exit_count, ekf.nis_rejections, zupt_hits, baro_steps, ekf.reanchor_count);
}

static void test_wave21_gnssd_outdoor_readiness(void) {
    /* 1. Exact SM8750 19.2 MHz (numer=625, denom=12) & Apple 24 MHz (125, 3) IMU tick delta conversion */
    assert(rw_gnssd_ticks_to_ms(384000ULL, 625u, 12u) == 20ULL);   /* 20 ms @ 19.2 MHz */
    assert(rw_gnssd_ticks_to_ms(1920000ULL, 625u, 12u) == 100ULL); /* 100 ms @ 19.2 MHz */
    assert(rw_gnssd_ticks_to_ms(480000ULL, 125u, 3u) == 20ULL);    /* 20 ms @ 24 MHz */
    assert(rw_gnssd_ticks_to_ms(2400000ULL, 125u, 3u) == 100ULL);  /* 100 ms @ 24 MHz */
    assert(rw_gnssd_ticks_to_ms(50000ULL, 625u, 12u) == 10ULL);    /* min clamp 10 ms */
    assert(rw_gnssd_ticks_to_ms(9600000ULL, 625u, 12u) == 200ULL); /* max clamp 200 ms */
    assert(rw_gnssd_ticks_to_ms(0ULL, 625u, 12u) == 20ULL);        /* zero safe fallback */
    assert(rw_gnssd_ticks_to_ms(1000ULL, 0u, 0u) == 20ULL);        /* zero denom safe fallback */

    /* 2. Cold-boot & MPSS SSR outdoor session re-arm policy (rate-limited >= 5 s) */
    assert(!rw_gnssd_should_rearm_session(false, false, false, 0ULL, 1000ULL));
    assert(rw_gnssd_should_rearm_session(true, false, false, 1000ULL, 2000ULL));   /* late MPSS bind */
    assert(!rw_gnssd_should_rearm_session(true, true, true, 2000ULL, 10000ULL));   /* steady active */
    assert(!rw_gnssd_should_rearm_session(true, true, false, 10000ULL, 12000ULL)); /* <5s cooldown */
    assert(rw_gnssd_should_rearm_session(true, true, false, 10000ULL, 15000ULL));  /* SSR re-arm */

    /* 3. Pre-NTP cold-boot tunnel DR monotonic 1 Hz timestamp progression */
    struct rw_gnssd_sim_fsm fsm;
    struct rw_gnssd_location gloc, dr1, dr2;
    struct redwood_gps_event kev;
    rw_gnssd_sim_fsm_init(&fsm);
    memset(&kev, 0, sizeof(kev));
    kev.magic = RW_GPS_EVENT_MAGIC;
    kev.version = RW_GPS_EVENT_VERSION;
    kev.type = RW_GPS_EVENT_TYPE_POSITION;
    kev.session_status = RW_GPS_SESS_SUCCESS;
    kev.valid_mask = RW_GPS_POS_VALID_LAT | RW_GPS_POS_VALID_LON | RW_GPS_POS_VALID_HOR_UNC | RW_GPS_POS_VALID_UTC;
    kev.lat_e7 = 312304160LL;
    kev.lon_e7 = 1214737010LL;
    kev.hor_unc_mm = 3000;
    kev.utc_ms = 1796600000000ULL; /* satellite UTC (2026) while wall clock is pre-NTP (1970) */
    assert(rw_gnssd_sim_fsm_on_event(&fsm, &kev, 10000ULL, 100.0, &gloc) == RW_GNSSD_ACT_START_AND_PUSH);
    assert(fabs(gloc.utc_sec - 1796600000.0) < 0.01);
    assert(rw_gnssd_sim_fsm_on_imu(&fsm, 0.0, 0.0, RW_EKF_GRAVITY_MPS2, true, 0.0, 0.0, 0.0, 12000ULL));
    assert(rw_gnssd_sim_fsm_on_tick_dr(&fsm, 12000ULL, 102.0, &dr1) == RW_GNSSD_ACT_PUSH);
    assert(fabs(dr1.utc_sec - 1796600002.0) < 0.05);
    assert(rw_gnssd_sim_fsm_on_tick_dr(&fsm, 13000ULL, 103.0, &dr2) == RW_GNSSD_ACT_PUSH);
    assert(fabs(dr2.utc_sec - 1796600003.0) < 0.05 && dr2.utc_sec > dr1.utc_sec + 0.9);
    printf("WAVE21_GNSSD_OUTDOOR_READINESS_PASS\n");
}

static void test_wave24_gnssd_hardening(void) {
    /* 1. XTRA / seed path security isolation (zero LUN 5 / modemst / goodix / traversal) */
    assert(rw_gnssd_validate_xtra_path("/private/var/hakios/xtra3grc.bin"));
    assert(rw_gnssd_validate_xtra_path(RW_GNSSD_COARSE_SEED_PATH));
    assert(!rw_gnssd_validate_xtra_path(NULL));
    assert(!rw_gnssd_validate_xtra_path("relative/xtra.bin"));
    assert(!rw_gnssd_validate_xtra_path("/private/var/hakios/../dev/sdf"));
    assert(!rw_gnssd_validate_xtra_path("/dev/block/sdf"));
    assert(!rw_gnssd_validate_xtra_path("/data/vendor/goodix/xtra.bin"));
    assert(!rw_gnssd_validate_xtra_path("/private/var/hakios/modemst1.bin"));
    assert(!rw_gnssd_validate_xtra_path("/private/var/hakios/fsg"));
    assert(!rw_gnssd_validate_xtra_path("/private/var/hakios/fsc"));

    /* 2. XTRA payload sanity validation */
    uint8_t xbad[256];
    memset(xbad, 0x00, sizeof(xbad));
    assert(!rw_gnssd_validate_xtra_payload(xbad, sizeof(xbad)));
    memset(xbad, 0xFF, sizeof(xbad));
    assert(!rw_gnssd_validate_xtra_payload(xbad, sizeof(xbad)));
    memcpy(xbad, "<!DOCTYPE html><html>404</html>", 31u);
    assert(!rw_gnssd_validate_xtra_payload(xbad, sizeof(xbad)));
    memcpy(xbad, "HTTP/1.1 502 Bad Gateway", 24u);
    assert(!rw_gnssd_validate_xtra_payload(xbad, sizeof(xbad)));
    for (size_t i = 0u; i < sizeof(xbad); i++) xbad[i] = (uint8_t)(0x31u + (i * 13u));
    assert(rw_gnssd_validate_xtra_payload(xbad, sizeof(xbad)));
    assert(!rw_gnssd_validate_xtra_payload(xbad, 16u)); /* too small */

    /* 3. XTRA retry backoff (15s -> 30s -> 60s) separate from 5-min success cooldown */
    assert(rw_gnssd_xtra_retry_backoff_ms(1u) == 15000ULL);
    assert(rw_gnssd_xtra_retry_backoff_ms(2u) == 30000ULL);
    assert(rw_gnssd_xtra_retry_backoff_ms(3u) == 60000ULL);
    assert(rw_gnssd_xtra_retry_backoff_ms(9u) == 60000ULL);
    assert(!rw_gnssd_xtra_can_attempt(24u, 0ULL, 0ULL, 10000ULL));          /* fresh orbits */
    assert(!rw_gnssd_xtra_can_attempt(0u, 10000ULL, 0ULL, 100000ULL));      /* 5m ok cooldown */
    assert(!rw_gnssd_xtra_can_attempt(0u, 0ULL, 25000ULL, 20000ULL));       /* retry backoff active */
    assert(rw_gnssd_xtra_can_attempt(0u, 0ULL, 25000ULL, 25000ULL));        /* retry backoff expired */

    /* 4. Coarse position seed builder & text parser (rejects Null Island / NaN / Inf) */
    struct redwood_gps_ioctl_pos cpos;
    assert(rw_gnssd_build_coarse_pos(39.9042111, 116.4073963, 250.0, RW_GPS_POS_SRC_WIFI,
                                     1796600000000ULL, &cpos));
    assert(cpos.lat_e7 == 399042111LL && cpos.lon_e7 == 1164073963LL && cpos.hor_unc_mm == 250000);
    assert(rw_gnssd_build_coarse_pos(39.9042, 116.4074, 2.0, 0u, 0ULL, &cpos) && cpos.hor_unc_mm == 10000);
    assert(rw_gnssd_build_coarse_pos(39.9042, 116.4074, 999999.0, 0u, 0ULL, &cpos) && cpos.hor_unc_mm == 50000000);
    assert(!rw_gnssd_build_coarse_pos(0.0, 0.0, 100.0, 0u, 0ULL, &cpos));   /* Null Island */
    assert(!rw_gnssd_build_coarse_pos(91.0, 116.0, 100.0, 0u, 0ULL, &cpos));
    assert(!rw_gnssd_build_coarse_pos(39.9, 116.4, -5.0, 0u, 0ULL, &cpos));
    assert(!rw_gnssd_build_coarse_pos(NAN, 116.4, 100.0, 0u, 0ULL, &cpos));
    assert(!rw_gnssd_build_coarse_pos(39.9, INFINITY, 100.0, 0u, 0ULL, &cpos));
    assert(rw_gnssd_parse_coarse_pos_text("31.230416,121.473701,300,1796600000000", 0ULL, &cpos) &&
           cpos.lat_e7 == 312304160LL && cpos.lon_e7 == 1214737010LL && cpos.utc_ms == 1796600000000ULL);
    assert(rw_gnssd_parse_coarse_pos_text("31.230416 121.473701 500", 1796600005000ULL, &cpos) &&
           cpos.utc_ms == 1796600005000ULL);
    assert(!rw_gnssd_parse_coarse_pos_text("0,0,100", 0ULL, &cpos));

    /* 5. Opt-in --on-demand session FSM (0 idle RF + 15s grace hold before STOP) */
    struct rw_gnssd_demand_fsm df;
    rw_gnssd_demand_init(&df, false, 15000ULL);
    assert(df.session_wanted && rw_gnssd_demand_step(&df, 0ULL, 1000ULL) == RW_GNSSD_DEMAND_NOOP && df.session_wanted);
    rw_gnssd_demand_init(&df, true, 15000ULL);
    assert(!df.session_wanted);
    assert(rw_gnssd_demand_step(&df, 0ULL, 1000ULL) == RW_GNSSD_DEMAND_NOOP && !df.session_wanted);
    assert(rw_gnssd_demand_step(&df, 1ULL, 2000ULL) == RW_GNSSD_DEMAND_START && df.session_wanted);
    assert(rw_gnssd_demand_step(&df, 1ULL, 5000ULL) == RW_GNSSD_DEMAND_NOOP && df.session_wanted);
    assert(rw_gnssd_demand_step(&df, 0ULL, 19000ULL) == RW_GNSSD_DEMAND_NOOP && df.session_wanted);
    assert(rw_gnssd_demand_step(&df, 0ULL, 20000ULL) == RW_GNSSD_DEMAND_STOP && !df.session_wanted);
    printf("WAVE24_GNSSD_HARDENING_PASS\n");
}

static void test_wave27_ekf_multipath_and_ondemand_lifecycle(void) {
    const double lat0 = 31.230416, lon0 = 121.473701;
    const double dlat_m = 1.0 / 111132.0;
    const double dlon_m = 1.0 / (111320.0 * cos(lat0 * M_PI / 180.0));
    struct rw_gnss_multiband mb_open, mb_cyn;
    struct rw_gnss_band_summary b_open, b_cyn;
    char sbuf[160];

    /* 1. $GNGGA qual=0 clears stale 3D fix_mode_gsa to 1 (no fix) */
    rw_gnss_multiband_init(&mb_open);
    make_nmea(sbuf, sizeof(sbuf), "GNGGA,123519,3954.252,N,11624.444,E,1,10,0.9,50.0,M,0.0,M,,");
    assert(rw_gnss_multiband_ingest_nmea(&mb_open, sbuf, 1000ULL));
    assert(mb_open.fix_mode_gsa == 3u);
    make_nmea(sbuf, sizeof(sbuf), "GNGGA,123520,3954.252,N,11624.444,E,0,00,99.9,50.0,M,0.0,M,,");
    assert(rw_gnss_multiband_ingest_nmea(&mb_open, sbuf, 2000ULL));
    assert(mb_open.fix_mode_gsa == 1u);

    /* Build open-sky and severe urban-canyon band summaries */
    rw_gnss_multiband_init(&mb_open);
    make_nmea(sbuf, sizeof(sbuf), "GPGSV,1,1,04,01,55,120,40,02,62,210,41,03,48,300,39,04,45,045,40,1");
    assert(rw_gnss_multiband_ingest_nmea(&mb_open, sbuf, 1000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GPGSV,1,1,03,01,55,120,38,02,62,210,39,03,48,300,37,8");
    assert(rw_gnss_multiband_ingest_nmea(&mb_open, sbuf, 1000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GNGSA,A,3,01,02,03,04,,,,,,,,,1.4,0.9,1.1");
    assert(rw_gnss_multiband_ingest_nmea(&mb_open, sbuf, 1000ULL));
    rw_gnss_multiband_summarize(&mb_open, 1200ULL, &b_open);

    rw_gnss_multiband_init(&mb_cyn);
    make_nmea(sbuf, sizeof(sbuf), "GPGSV,1,1,04,05,12,080,18,06,14,190,19,07,11,260,17,08,15,340,20,1");
    assert(rw_gnss_multiband_ingest_nmea(&mb_cyn, sbuf, 1000ULL));
    make_nmea(sbuf, sizeof(sbuf), "GNGSA,A,3,05,06,07,08,,,,,,,,,5.2,3.8,3.6");
    assert(rw_gnss_multiband_ingest_nmea(&mb_cyn, sbuf, 1000ULL));
    rw_gnss_multiband_summarize(&mb_cyn, 1200ULL, &b_cyn);

    /* 2. Huber/IGG-III 45 m urban-canyon reflection damping while moving + Doppler yaw protection */
    struct rw_gnss_ekf ekf;
    struct rw_gnss_ekf_output eo;
    rw_gnss_ekf_init(&ekf);
    assert(rw_gnss_ekf_update_gnss(&ekf, &b_open, lat0, lon0, true, 12.0, 2.5, 4.0, 5.0, 0.0, 1000ULL));
    assert(rw_gnss_ekf_update_gnss(&ekf, &b_open, lat0 + 5.0 * dlat_m, lon0, true, 12.0, 2.5, 4.0, 5.0, 0.0, 2000ULL));
    double yaw_before = ekf.yaw_rad;
    /* Inject 45 m cross-street canyon reflection with corrupted 90 deg East Doppler course */
    assert(rw_gnss_ekf_update_gnss(&ekf, &b_cyn, lat0 + 10.0 * dlat_m, lon0 + 45.0 * dlon_m,
        true, 12.0, 4.0, 8.0, 5.0, 90.0, 3000ULL));
    assert(ekf.multipath_damped >= 1u);
    assert(rw_test_cov_is_spd(ekf.P));
    assert(rw_gnss_ekf_get_output(&ekf, &b_cyn, 3000ULL, &eo));
    double lat_pull = rw_gnssd_haversine_m(lat0 + 10.0 * dlat_m, lon0, lat0 + 10.0 * dlat_m, eo.lon_deg);
    assert(lat_pull < 8.0);            /* absorbed >82% of 45 m canyon reflection! */
    assert(fabs(ekf.yaw_rad - yaw_before) < 1e-6); /* corrupted multipath course suppressed! */

    /* 3. Stationary ZUPT 45 m single-epoch canyon reflection rejected; 3 consistent frames re-anchor */
    rw_gnss_ekf_init(&ekf);
    assert(rw_gnss_ekf_update_gnss(&ekf, &b_open, lat0, lon0, true, 12.0, 2.5, 4.0, 0.0, -1.0, 1000ULL));
    for (int i = 1; i <= 12; i++) {
        assert(rw_gnss_ekf_predict_imu(&ekf, 0.0, 0.0, RW_EKF_GRAVITY_MPS2, true, 0.0, 0.0, 0.0,
            1000ULL + (uint64_t)(i * 50)));
    }
    assert(ekf.zupt_active);
    double e_before = ekf.x[0], n_before = ekf.x[1];
    assert(!rw_gnss_ekf_update_gnss(&ekf, &b_open, lat0, lon0 + 45.0 * dlon_m, true, 12.0, 2.5, 4.0, 0.0, -1.0, 2000ULL));
    assert(ekf.nis_rejections == 1u && fabs(ekf.x[0] - e_before) < 1e-9 && fabs(ekf.x[1] - n_before) < 1e-9);
    /* 2nd and 3rd mutually consistent frames re-anchor cleanly */
    assert(!rw_gnss_ekf_update_gnss(&ekf, &b_open, lat0, lon0 + 45.0 * dlon_m, true, 12.0, 2.5, 4.0, 0.0, -1.0, 3000ULL));
    assert(rw_gnss_ekf_update_gnss(&ekf, &b_open, lat0, lon0 + 45.0 * dlon_m, true, 12.0, 2.5, 4.0, 0.0, -1.0, 4000ULL));
    assert(ekf.reanchor_count == 1u && rw_test_cov_is_spd(ekf.P));

    /* 4. On-demand session reset + post-idle outage_ms anchor (no instant 5s LOW downgrade after 2h idle!) */
    struct rw_gnssd_sim_fsm fsm;
    struct rw_gnssd_location gloc;
    struct redwood_gps_event kev;
    rw_gnssd_sim_fsm_init(&fsm);
    memset(&kev, 0, sizeof(kev));
    kev.magic = RW_GPS_EVENT_MAGIC;
    kev.version = RW_GPS_EVENT_VERSION;
    kev.type = RW_GPS_EVENT_TYPE_POSITION;
    kev.session_status = RW_GPS_SESS_SUCCESS;
    kev.valid_mask = RW_GPS_POS_VALID_LAT | RW_GPS_POS_VALID_LON | RW_GPS_POS_VALID_HOR_UNC | RW_GPS_POS_VALID_UTC;
    kev.lat_e7 = 312304160LL;
    kev.lon_e7 = 1214737010LL;
    kev.hor_unc_mm = 3000;
    kev.utc_ms = 1796600000000ULL;
    assert(rw_gnssd_sim_fsm_on_event(&fsm, &kev, 5000ULL, 1796600000.0, &gloc) == RW_GNSSD_ACT_START_AND_PUSH);
    assert(fsm.has_last_fix && fsm.ekf.initialized && fsm.pushed_count == 1u);

    /* Session stops, device stays idle for 2 hours, moves to Beijing -> session resets cleanly */
    rw_gnssd_sim_fsm_reset_session(&fsm);
    assert(!fsm.sim_active && !fsm.has_last_fix && !fsm.ekf.initialized);
    assert(fsm.last_utc_sec >= 1796600000.0 && fsm.pushed_count == 1u);
    uint64_t new_sess_ms = 7200000ULL;
    uint64_t out_ms = rw_gnssd_compute_outage_ms(fsm.has_last_fix, fsm.last_fix_mono_ms, new_sess_ms, new_sess_ms + 500ULL);
    assert(out_ms == 500ULL);
    uint32_t d_intv = 0u;
    uint8_t d_acc = 0u;
    rw_gnssd_compute_mpss_duty(1000u, fsm.sim_active, out_ms, &d_intv, &d_acc);
    assert(d_intv == 1000u && d_acc == RW_GPS_ACCURACY_HIGH); /* NOT downgraded to 5000ms LOW! */
    /* First Beijing fix immediately accepted (no 3-frame stale Shanghai gross_jump rejection!) */
    kev.lat_e7 = 399042111LL;
    kev.lon_e7 = 1164073963LL;
    kev.utc_ms = 1796600000000ULL; /* duplicate UTC still advanced monotonically */
    assert(rw_gnssd_sim_fsm_on_event(&fsm, &kev, new_sess_ms + 1000ULL, 1796607200.0, &gloc) == RW_GNSSD_ACT_START_AND_PUSH);
    assert(gloc.utc_sec > 1796600000.0 && fabs(gloc.lat_deg - 39.9042111) < 1e-6);

    /* 5. locationd <-> redwood_gnssd PID-tagged & plain-count demand token ABI */
    bool is_pid = false;
    uint32_t pid_out = 0u;
    uint64_t enc = rw_loc_demand_encode_pid(412u);
    assert(enc == (RW_GNSSD_DEMAND_PID_TAG | 412ULL));
    assert(rw_gnssd_demand_decode(enc, &is_pid, &pid_out) == 1ULL && is_pid && pid_out == 412u);
    assert(rw_gnssd_demand_decode(0ULL, &is_pid, &pid_out) == 0ULL && !is_pid && pid_out == 0u);
    assert(rw_gnssd_demand_decode(3ULL, &is_pid, &pid_out) == 3ULL && !is_pid && pid_out == 0u);
    assert(rw_gnssd_demand_decode(RW_GNSSD_DEMAND_PID_TAG, &is_pid, &pid_out) == 0ULL && is_pid && pid_out == 0u);
    assert(rw_loc_demand_encode_pid(0u) == 0ULL);
    printf("WAVE27_EKF_MULTIPATH_ONDEMAND_PASS\n");
}

static void test_wave29_gnssd_xtra_renewal_and_coarse_seed(void) {
    /* 1. XTRA remaining validity hours & multi-day renewal math */
    const uint64_t start_s = 1796600000ULL;
    const uint64_t start_ms = start_s * 1000ULL;
    /* 1 hour into 72h XTRA -> 71h remaining -> skip upload */
    assert(rw_gnssd_xtra_remaining_hours(start_s, 72u, start_ms + 3600ULL * 1000ULL) == 71u);
    assert(!rw_gnssd_xtra_can_attempt_ex(start_s, 72u, start_ms + 3600ULL * 1000ULL, 0ULL, 0ULL, 10000ULL));
    /* 67 hours into 72h XTRA -> 5h remaining (<= 6h threshold) -> MUST trigger renewal! */
    assert(rw_gnssd_xtra_remaining_hours(start_s, 72u, start_ms + 67ULL * 3600ULL * 1000ULL) == 5u);
    assert(rw_gnssd_xtra_can_attempt_ex(start_s, 72u, start_ms + 67ULL * 3600ULL * 1000ULL, 0ULL, 0ULL, 10000ULL));
    /* 75 hours into 72h XTRA -> expired (0h remaining) -> MUST trigger renewal! */
    assert(rw_gnssd_xtra_remaining_hours(start_s, 72u, start_ms + 75ULL * 3600ULL * 1000ULL) == 0u);
    assert(rw_gnssd_xtra_can_attempt_ex(start_s, 72u, start_ms + 75ULL * 3600ULL * 1000ULL, 0ULL, 0ULL, 10000ULL));
    /* Millisecond timestamp normalization + cooldown/backoff guards still enforced */
    assert(rw_gnssd_xtra_remaining_hours(start_ms, 72u, start_ms + 70ULL * 3600ULL * 1000ULL) == 2u);
    assert(!rw_gnssd_xtra_can_attempt_ex(start_s, 72u, start_ms + 75ULL * 3600ULL * 1000ULL,
        10000ULL, 0ULL, 10000ULL + 60000ULL)); /* inside 5m cooldown */
    assert(rw_gnssd_xtra_can_attempt_ex(start_s, 72u, start_ms + 75ULL * 3600ULL * 1000ULL,
        10000ULL, 0ULL, 10000ULL + RW_GNSSD_XTRA_COOLDOWN_MS));
    /* Zero start UTC or invalid wall clock falls back conservatively to valid_hours */
    assert(rw_gnssd_xtra_remaining_hours(0ULL, 48u, start_ms) == 48u);
    assert(rw_gnssd_xtra_remaining_hours(start_s, 48u, 0ULL) == 48u);
    assert(rw_gnssd_xtra_remaining_hours(start_s, 0u, start_ms) == 0u);
    /* Clock lagging > 1h behind start_s clamps cleanly to valid_hours */
    assert(rw_gnssd_xtra_remaining_hours(start_s + 7200ULL, 48u, start_ms) == 48u);

    /* 2. Stale >7d XTRA cache file & coarse seed freshness filtering */
    assert(rw_gnssd_xtra_file_is_fresh((int64_t)(start_s - 2ULL * 86400ULL), start_ms));
    assert(!rw_gnssd_xtra_file_is_fresh((int64_t)(start_s - 8ULL * 86400ULL), start_ms));
    assert(rw_gnssd_xtra_file_is_fresh((int64_t)(start_s - 8ULL * 86400ULL), 0ULL)); /* no wall clock -> allow */

    assert(rw_gnssd_coarse_seed_is_fresh(start_ms - 3ULL * 86400ULL * 1000ULL, start_ms));
    assert(!rw_gnssd_coarse_seed_is_fresh(start_ms - 8ULL * 86400ULL * 1000ULL, start_ms));
    assert(!rw_gnssd_coarse_seed_is_fresh(start_ms + 2ULL * 86400ULL * 1000ULL, start_ms)); /* bogus future >24h */
    assert(rw_gnssd_coarse_seed_is_fresh(0ULL, start_ms)); /* legacy 3-field compatibility */

    /* 3. Warm coarse seed format <-> parse roundtrip with >= 250m inflated uncertainty */
    char sbuf[160];
    size_t slen = rw_gnssd_format_coarse_seed(39.9042111, 116.4073963, 3.5, start_ms, sbuf, sizeof(sbuf));
    assert(slen > 20u && slen < sizeof(sbuf));
    struct redwood_gps_ioctl_pos parsed;
    assert(rw_gnssd_parse_coarse_pos_text(sbuf, 0ULL, &parsed));
    assert(llabs(parsed.lat_e7 - 399042111LL) <= 2LL && llabs(parsed.lon_e7 - 1164073963LL) <= 2LL);
    assert(parsed.hor_unc_mm == 250000); /* 3.5m * 4 -> clamped up to safe 250m coarse hint */
    assert(parsed.utc_ms == start_ms);
    /* Reject Null Island / NaN / out-of-range */
    assert(rw_gnssd_format_coarse_seed(0.0, 0.0, 5.0, start_ms, sbuf, sizeof(sbuf)) == 0u);
    assert(rw_gnssd_format_coarse_seed(NAN, 116.4, 5.0, start_ms, sbuf, sizeof(sbuf)) == 0u);
    assert(rw_gnssd_format_coarse_seed(95.0, 116.4, 5.0, start_ms, sbuf, sizeof(sbuf)) == 0u);

    /* 4. Throttled persistence policy (anti flash wear + high-quality fixes only) */
    assert(rw_gnssd_should_persist_coarse_seed(false, 0.0, 0.0, 0ULL, 39.9042, 116.4074, 4.0, 1000ULL, false));
    assert(!rw_gnssd_should_persist_coarse_seed(false, 0.0, 0.0, 0ULL, 39.9042, 116.4074, 80.0, 1000ULL, false));
    /* Same spot within 60s -> skip; after 60s with 100m move -> skip; after 60s with ~1.1km move -> persist */
    assert(!rw_gnssd_should_persist_coarse_seed(true, 39.9042, 116.4074, 1000ULL, 39.9042, 116.4074, 4.0, 15000ULL, false));
    assert(!rw_gnssd_should_persist_coarse_seed(true, 39.9042, 116.4074, 1000ULL, 39.9051, 116.4074, 4.0, 70000ULL, false));
    assert(rw_gnssd_should_persist_coarse_seed(true, 39.9042, 116.4074, 1000ULL, 39.9142, 116.4074, 4.0, 70000ULL, false));
    /* Clean-stop force_flush allows persisting >= 50m shift immediately */
    assert(rw_gnssd_should_persist_coarse_seed(true, 39.9042, 116.4074, 1000ULL, 39.9051, 116.4074, 4.0, 5000ULL, true));
    printf("WAVE29_GNSSD_XTRA_RENEWAL_SEED_PASS\n");
}

static void test_wave30_gnssd_reconnect_xtra_and_deep_lp(void) {
    /* 1. MPSS 0 -> 1 reconnect edge clears stale prior-lifecycle XTRA cooldown & retry backoff */
    uint64_t last_ok = 50000ULL;
    uint64_t next_retry = 90000ULL;
    uint32_t streak = 3u;
    /* Steady online (1 -> 1) or offline (0 -> 0 / 1 -> 0) MUST NOT clear cooldown */
    assert(!rw_gnssd_on_mpss_reconnect(true, true, &last_ok, &next_retry, &streak));
    assert(last_ok == 50000ULL && next_retry == 90000ULL && streak == 3u);
    assert(!rw_gnssd_on_mpss_reconnect(false, true, &last_ok, &next_retry, &streak));
    assert(last_ok == 50000ULL);
    /* Rising edge (0 -> 1) clears cooldown so post-SSR cold-start XTRA runs immediately! */
    assert(rw_gnssd_on_mpss_reconnect(true, false, &last_ok, &next_retry, &streak));
    assert(last_ok == 0ULL && next_retry == 0ULL && streak == 0u);
    assert(rw_gnssd_xtra_can_attempt_ex(0ULL, 0u, 1796600000000ULL, last_ok, next_retry, 55000ULL));

    /* 2. Three-tier adaptive indoor RF duty-cycle: 1s HIGH -> 5s LOW (>30s) -> 15s LOW (>5m) -> 1s HIGH on lock */
    uint32_t intv = 0u;
    uint8_t acc = 0u;
    rw_gnssd_compute_mpss_duty(1000u, false, 10000ULL, &intv, &acc);
    assert(intv == 1000u && acc == RW_GPS_ACCURACY_HIGH);
    rw_gnssd_compute_mpss_duty(1000u, false, 45000ULL, &intv, &acc);
    assert(intv == 5000u && acc == RW_GPS_ACCURACY_LOW);
    rw_gnssd_compute_mpss_duty(1000u, false, RW_GNSSD_INDOOR_DEEP_LP_MS + 1000ULL, &intv, &acc);
    assert(intv == RW_GNSSD_DEEP_LP_INTERVAL_MS && acc == RW_GPS_ACCURACY_LOW);
    /* Outdoor re-lock immediately restores 1000ms HIGH */
    rw_gnssd_compute_mpss_duty(1000u, true, RW_GNSSD_INDOOR_DEEP_LP_MS + 60000ULL, &intv, &acc);
    assert(intv == 1000u && acc == RW_GPS_ACCURACY_HIGH);
    printf("WAVE30_GNSSD_RECONNECT_DEEP_LP_PASS\n");
}

static void test_wave31_gnssd_notify_retry_and_xtra_freshness(void) {
    /* 1. Cold-boot notifyd race backoff (500 -> 1000 -> 2000 -> 5000 ms) & 0 Hz steady stop */
    assert(rw_gnssd_notify_retry_backoff_ms(0u) == 500ULL);
    assert(rw_gnssd_notify_retry_backoff_ms(1u) == 500ULL);
    assert(rw_gnssd_notify_retry_backoff_ms(2u) == 1000ULL);
    assert(rw_gnssd_notify_retry_backoff_ms(3u) == 2000ULL);
    assert(rw_gnssd_notify_retry_backoff_ms(4u) == 5000ULL);
    assert(rw_gnssd_notify_retry_backoff_ms(99u) == 5000ULL);
    assert(!rw_gnssd_should_retry_notify_reg(false, false, false, 0ULL, 1000ULL));
    assert(!rw_gnssd_should_retry_notify_reg(true, true, true, 0ULL, 1000ULL)); /* steady 0.00 Hz */
    assert(rw_gnssd_should_retry_notify_reg(true, false, false, 0ULL, 1000ULL));
    assert(!rw_gnssd_should_retry_notify_reg(true, true, false, 2000ULL, 1500ULL));
    assert(rw_gnssd_should_retry_notify_reg(true, true, false, 2000ULL, 2000ULL));

    /* 2. Adaptive XTRA/orbit check cadence eliminates 6h blind spot when file absent at early boot */
    assert(rw_gnssd_xtra_next_check_period_ms(72u, true) == RW_GNSSD_XTRA_CHECK_PERIOD_MS);
    assert(rw_gnssd_xtra_next_check_period_ms(24u, false) == RW_GNSSD_XTRA_CHECK_PERIOD_MS);
    assert(rw_gnssd_xtra_next_check_period_ms(0u, false) == RW_GNSSD_XTRA_MISSING_CHECK_MS);
    assert(rw_gnssd_xtra_next_check_period_ms(12u, false) == RW_GNSSD_XTRA_MISSING_CHECK_MS);
    assert(rw_gnssd_xtra_next_check_period_ms(0u, true) == RW_GNSSD_XTRA_COOLDOWN_MS);
    assert(rw_gnssd_xtra_next_check_period_ms(6u, true) == RW_GNSSD_XTRA_COOLDOWN_MS);

    /* 3. Multi-path read-only XTRA selector honors CLI priority & rejects LUN5 / traversal paths */
    const char *p = rw_gnssd_select_xtra_path("/private/var/db/locationd/xtra3grc.bin", true, true, true);
    assert(p != NULL && strcmp(p, "/private/var/db/locationd/xtra3grc.bin") == 0);
    p = rw_gnssd_select_xtra_path("/private/var/db/locationd/xtra3grc.bin", false, true, true);
    assert(p != NULL && strcmp(p, RW_GNSSD_XTRA_FALLBACK_PATH1) == 0);
    p = rw_gnssd_select_xtra_path("/private/var/db/locationd/xtra3grc.bin", false, false, true);
    assert(p != NULL && strcmp(p, RW_GNSSD_XTRA_FALLBACK_PATH2) == 0);
    p = rw_gnssd_select_xtra_path("/dev/block/sdf", true, false, false);
    assert(p == NULL);
    p = rw_gnssd_select_xtra_path("/private/var/../dev/sdf", true, false, false);
    assert(p == NULL);
    printf("WAVE31_GNSSD_NOTIFY_XTRA_FRESHNESS_PASS\n");
}

int main(void) {
    test_hybrid_fusion_and_gnssd();
    test_wave2_dual_freq_multiconst_and_imu_baro_ekf();
    test_wave6_ekf_drift_suppression_and_gnssd_power();
    test_wave10_urban_canyon_cn0_and_tunnel_exit_ekf();
    test_wave11_ekf_50k_spd_fuzz();
    test_wave21_gnssd_outdoor_readiness();
    test_wave24_gnssd_hardening();
    test_wave27_ekf_multipath_and_ondemand_lifecycle();
    test_wave29_gnssd_xtra_renewal_and_coarse_seed();
    test_wave30_gnssd_reconnect_xtra_and_deep_lp();
    test_wave31_gnssd_notify_retry_and_xtra_freshness();
    printf("GPS_USERLAND_HOST_TESTS_PASS\n");
    return 0;
}
"""

C_TSAN_GPS_HARNESS = r"""
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "redwood_gps.h"

static uint64_t ts_f64_bits(double v) {
    uint64_t u = 0;
    memcpy(&u, &v, sizeof(u));
    return u;
}

static uint32_t ts_f32_bits(float v) {
    uint32_t u = 0;
    memcpy(&u, &v, sizeof(u));
    return u;
}

static void ts_wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)(v >> 8);
}

static void ts_wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void ts_wr64(uint8_t *p, uint64_t v) {
    ts_wr32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    ts_wr32(p + 4, (uint32_t)(v >> 32));
}

static uint32_t ts_put_tlv(uint8_t *buf, uint32_t pos, uint8_t t, const void *v, uint16_t l) {
    buf[pos] = t;
    ts_wr16(buf + pos + 1, l);
    if (l > 0) {
        memcpy(buf + pos + 3, v, l);
    }
    return pos + 3u + (uint32_t)l;
}

static uint32_t ts_build_qmi(uint8_t *out, uint8_t flags, uint16_t txn, uint16_t msg_id,
    const uint8_t *tlvs, uint16_t tlv_len) {
    out[0] = flags;
    ts_wr16(out + 1, txn);
    ts_wr16(out + 3, msg_id);
    ts_wr16(out + 5, tlv_len);
    if (tlv_len > 0 && tlvs != NULL) {
        memcpy(out + 7, tlvs, tlv_len);
    }
    return 7u + (uint32_t)tlv_len;
}

struct tsan_gps_tx {
    uint32_t sent;
    uint32_t fails;
    bool     inject_fail;
};

static int tsan_gps_send(void *ctx, uint32_t src_port, uint32_t dst_node,
    uint32_t dst_port, const uint8_t *qmi_pkt, uint32_t len) {
    struct tsan_gps_tx *tx = (struct tsan_gps_tx *)ctx;
    (void)src_port; (void)dst_node; (void)dst_port;
    assert(qmi_pkt != NULL && len >= RW_GPS_QMI_HDR_LEN && len <= RW_GPS_MAX_XTRA_QMI_REQ);
    if (tx->inject_fail) {
        tx->fails++;
        return EIO;
    }
    tx->sent++;
    return 0;
}

static uint64_t tsan_gps_rng(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

struct tsan_gps_shared {
    pthread_mutex_t          gps_mtx;
    uint32_t                 quiesced; /* lockless atomic mirroring XNU g_gps_quiesced */
    struct rw_gps_probe_state st;
    struct rw_gps_ring       ring;
    struct tsan_gps_tx       tx;
    uint8_t                  xtra_scratch[RW_GPS_MAX_XTRA_QMI_REQ];
    uint64_t                 mono_ms;
    uint32_t                 ops_done[8];
    uint32_t                 rx_fed;
    uint32_t                 ev_popped;
    uint32_t                 nmea_popped;
    uint32_t                 probes_fmt;
};

struct tsan_gps_worker_arg {
    struct tsan_gps_shared *sh;
    uint32_t                tid;
    uint32_t                iters;
};

static void *tsan_gps_worker(void *arg) {
    struct tsan_gps_worker_arg *wa = (struct tsan_gps_worker_arg *)arg;
    struct tsan_gps_shared *sh = wa->sh;
    uint64_t rng = 0x695575A020260000ULL ^ ((uint64_t)(wa->tid + 1u) * 0x9E3779B97F4A7C15ULL);
    uint8_t pkt[320], tlvs[256], b4[4], b8[8];
    uint32_t local_rx = 0u, local_ev = 0u, local_nmea = 0u, local_fmt = 0u;

    for (uint32_t step = 0u; step < wa->iters; step++) {
        uint64_t r = tsan_gps_rng(&rng);
        uint32_t q = __atomic_load_n(&sh->quiesced, __ATOMIC_ACQUIRE);

        uint32_t role = wa->tid & 3u;
        if (role == 0u) {
            /* Producer: MPSS QRTR/QMI LOC RX (valid POSITION/SV/NMEA/XTRA + adversarial wire packets) */
            uint32_t act = (uint32_t)((r >> 8) % 5u);
            uint32_t plen = 0u;
            if (act == 0u || act == 1u) {
                uint32_t pos = 0u;
                uint32_t sess = ((r >> 16) & 1u) ? RW_GPS_SESS_SUCCESS : RW_GPS_SESS_IN_PROGRESS;
                uint8_t sid = (uint8_t)(1u + ((r >> 18) & 3u));
                double lat = 31.2304 + (double)((r >> 20) % 100u) * 0.0001;
                double lon = 121.4737 + (double)((r >> 28) % 100u) * 0.0001;
                ts_wr32(b4, sess); pos = ts_put_tlv(tlvs, pos, 0x01u, b4, 4u);
                pos = ts_put_tlv(tlvs, pos, 0x02u, &sid, 1u);
                ts_wr64(b8, ts_f64_bits(lat)); pos = ts_put_tlv(tlvs, pos, 0x10u, b8, 8u);
                ts_wr64(b8, ts_f64_bits(lon)); pos = ts_put_tlv(tlvs, pos, 0x11u, b8, 8u);
                ts_wr32(b4, ts_f32_bits(3.5f)); pos = ts_put_tlv(tlvs, pos, 0x12u, b4, 4u);
                plen = ts_build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u,
                    RW_GPS_LOC_EVENT_POSITION_REPORT_IND, tlvs, (uint16_t)pos);
            } else if (act == 2u) {
                const char *ns = ((r >> 16) & 1u) ?
                    "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47" :
                    "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*00";
                uint32_t pos = ts_put_tlv(tlvs, 0u, 0x01u, (const uint8_t *)ns, (uint16_t)strlen(ns));
                plen = ts_build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u,
                    RW_GPS_LOC_EVENT_NMEA_IND, tlvs, (uint16_t)pos);
            } else if (act == 3u) {
                ts_wr32(b4, 0u);
                uint32_t pos = ts_put_tlv(tlvs, 0u, 0x01u, b4, 4u);
                plen = ts_build_qmi(pkt, RW_GPS_QMI_FLAG_IND, 0u,
                    RW_GPS_LOC_INJECT_PREDICTED_ORBITS, tlvs, (uint16_t)pos);
            } else {
                plen = (uint32_t)((r >> 16) % 96u);
                for (uint32_t i = 0u; i < plen; i++) {
                    pkt[i] = (uint8_t)(tsan_gps_rng(&rng) & 0xFFu);
                }
            }
            pthread_mutex_lock(&sh->gps_mtx);
            sh->mono_ms += 10ULL + (r % 90ULL);
            if (q == 0u) {
                (void)rw_gps_state_on_qmi_rx_ring(&sh->st, &sh->ring, pkt, plen, sh->mono_ms, sh->mono_ms);
                local_rx++;
            }
            assert(!sh->st.lun5_touched);
            pthread_mutex_unlock(&sh->gps_mtx);
        } else if (role == 1u) {
            /* Control: runtime poll, duty-cycle START/STOP, UTC/POS/XTRA & DMS/SSR churn */
            pthread_mutex_lock(&sh->gps_mtx);
            sh->mono_ms += 25ULL + (r % 500ULL);
            sh->tx.inject_fail = ((r & 0x1Fu) == 0u);
            if (q == 0u) {
                uint32_t act = (uint32_t)((r >> 8) % 6u);
                if (act == 0u) {
                    (void)rw_gps_state_poll_runtime(&sh->st, tsan_gps_send, &sh->tx, sh->mono_ms);
                } else if (act == 1u) {
                    struct redwood_gps_ioctl_start cfg;
                    memset(&cfg, 0, sizeof(cfg));
                    cfg.session_id = 1u;
                    cfg.reserved[0] = ((r >> 16) & 1u) ? (uint8_t)RW_GPS_ACCURACY_LOW : (uint8_t)RW_GPS_ACCURACY_HIGH;
                    cfg.op_mode = RW_GPS_OPMODE_STANDALONE;
                    cfg.nmea_mask = RW_GPS_NMEA_DEFAULT_MASK;
                    cfg.min_interval_ms = ((r >> 16) & 1u) ? 5000u : 1000u;
                    (void)rw_gps_state_start_configured(&sh->st, tsan_gps_send, &sh->tx, &cfg);
                } else if (act == 2u) {
                    (void)rw_gps_state_stop_stage2(&sh->st, tsan_gps_send, &sh->tx);
                } else if (act == 3u) {
                    struct redwood_gps_ioctl_utc utc = { 1795705500000ULL + sh->mono_ms, 1500u, RW_GPS_TIME_SRC_NTP };
                    (void)rw_gps_state_inject_utc(&sh->st, tsan_gps_send, &sh->tx, &utc);
                } else if (act == 4u) {
                    struct redwood_gps_ioctl_xtra_part xp;
                    memset(&xp, 0, sizeof(xp));
                    xp.total_size = 1024u; xp.total_parts = 1u; xp.part_num = 1u; xp.data_len = 512u;
                    (void)rw_gps_state_inject_xtra_part(&sh->st, tsan_gps_send, &sh->tx, &xp,
                        sh->xtra_scratch, sizeof(sh->xtra_scratch));
                } else {
                    rw_gps_state_on_dms_op_mode(&sh->st, ((r >> 16) & 3u) == 0u ? 5 : 0);
                    rw_gps_state_on_qrtr_server(&sh->st, 16u, 2u, 0u, 135u);
                }
            }
            assert(!sh->st.lun5_touched);
            pthread_mutex_unlock(&sh->gps_mtx);
        } else if (role == 2u) {
            /* Multi-PID /dev/redwood-gps event + NMEA ring consumer (6 PIDs -> 4-slot LRU) */
            struct redwood_gps_event ev;
            struct redwood_gps_nmea_record nr;
            int32_t pid = (int32_t)(200 + ((r >> 8) % 6u));
            pthread_mutex_lock(&sh->gps_mtx);
            if (((r >> 16) & 7u) == 0u) {
                rw_gps_ring_release_pid(&sh->ring, pid);
            } else if (rw_gps_ring_has_event_for_pid(&sh->ring, pid)) {
                for (int k = 0; k < 4 && rw_gps_ring_pop_event_for_pid(&sh->ring, pid, &ev); k++) {
                    assert(ev.magic == RW_GPS_EVENT_MAGIC && ev.version == RW_GPS_EVENT_VERSION);
                    local_ev++;
                }
            }
            while (rw_gps_ring_pop_nmea(&sh->ring, &nr)) {
                assert(nr.len < RW_GPS_MAX_NMEA_LEN);
                local_nmea++;
            }
            (void)rw_gps_state_fill_last_fix(&sh->st, &ev);
            pthread_mutex_unlock(&sh->gps_mtx);
        } else {
            /* Read-only hw.nx789j_gps_probe + status ioctl + lockless quiesce pulse */
            char pbuf[640];
            struct redwood_gps_ioctl_status gst;
            if ((step % 500u) == 250u) {
                __atomic_store_n(&sh->quiesced, 1u, __ATOMIC_RELEASE);
            } else if ((step % 500u) == 260u) {
                __atomic_store_n(&sh->quiesced, 0u, __ATOMIC_RELEASE);
            }
            pthread_mutex_lock(&sh->gps_mtx);
            size_t n = rw_gps_format_probe_ex(&sh->st, &sh->ring, pbuf, sizeof(pbuf));
            rw_gps_state_fill_status(&sh->st, &gst);
            assert(n > 60u && n < sizeof(pbuf));
            assert(strstr(pbuf, "lun5_touched=0") != NULL);
            assert(strstr(pbuf, "efs=ram_shadow_ro") != NULL);
            assert(gst.lun5_touched == 0u);
            pthread_mutex_unlock(&sh->gps_mtx);
            local_fmt++;
        }
    }

    pthread_mutex_lock(&sh->gps_mtx);
    sh->ops_done[wa->tid] = wa->iters;
    sh->rx_fed += local_rx;
    sh->ev_popped += local_ev;
    sh->nmea_popped += local_nmea;
    sh->probes_fmt += local_fmt;
    pthread_mutex_unlock(&sh->gps_mtx);
    return NULL;
}

int main(void) {
    struct tsan_gps_shared sh;
    memset(&sh, 0, sizeof(sh));
    assert(pthread_mutex_init(&sh.gps_mtx, NULL) == 0);
    rw_gps_state_reset(&sh.st);
    rw_gps_ring_reset(&sh.ring);
    sh.st.transport_bound = true;
    rw_gps_state_on_qrtr_server(&sh.st, 16u, 2u, 0u, 135u);
    sh.mono_ms = 1000ULL;

    pthread_t th[8];
    struct tsan_gps_worker_arg args[8];
    for (uint32_t i = 0u; i < 8u; i++) {
        args[i].sh = &sh;
        args[i].tid = i;
        args[i].iters = 6250u; /* 8 threads x 6,250 = 50,000 concurrent TSan steps */
        assert(pthread_create(&th[i], NULL, tsan_gps_worker, &args[i]) == 0);
    }
    for (uint32_t i = 0u; i < 8u; i++) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    __atomic_store_n(&sh.quiesced, 0u, __ATOMIC_RELEASE);
    assert(!sh.st.lun5_touched);
    uint32_t total_ops = 0u;
    for (uint32_t i = 0u; i < 8u; i++) total_ops += sh.ops_done[i];
    assert(total_ops == 50000u);
    assert(sh.rx_fed >= 8000u && sh.probes_fmt == 12500u);
    pthread_mutex_destroy(&sh.gps_mtx);
    printf("WAVE18_GPS_TSAN_8T_50K_PASS: steps=50000 threads=8 rx_fed=%u ev_pop=%u nmea_pop=%u probes=%u\n",
           sh.rx_fed, sh.ev_popped, sh.nmea_popped, sh.probes_fmt);
    return 0;
}
"""


def check_pure_lf() -> None:
    print("[1/7] Checking pure LF (CR=0) across GNSS/location owned files...")
    for p in (GPS_H, GPS_C, GPS_PATCH, GPS_DOC, INJECT_LOC_C, GNSSD_C, GNSSD_PLIST, GNSS_EKF_H, VERIFY_LIVE_PY, THIS_PY):
        assert p.is_file(), f"missing owned file: {p}"
        data = p.read_bytes()
        assert b"\r" not in data, f"CR found in {p}"
    print("  PASS: 10/10 GNSS/location files are pure LF (CR=0)")


def check_static_invariants() -> None:
    print("[2/7] Checking safety & zero-FP static invariants...")
    src_h = GPS_H.read_text(encoding="utf-8")
    src_c = GPS_C.read_text(encoding="utf-8")
    combined = src_h + "\n" + src_c

    no_comments = re.sub(r"/\*.*?\*/", " ", combined, flags=re.S)
    no_comments = re.sub(r"//[^\n]*", " ", no_comments)

    for bad_kw in (r"\bfloat\b", r"\bdouble\b", r"\b__uint128_t\b", r"\b__int128\b"):
        assert not re.search(bad_kw, no_comments), f"forbidden kernel type {bad_kw} in redwood_gps"

    for bad_io in ("redwood_ufs_", "kalloc_data", "ml_io_map", "ml_io_unmap", "modemst1", "modemst2", "/dev/block/sdf"):
        assert bad_io not in no_comments, f"forbidden storage/heap/MMIO call {bad_io} in redwood_gps"

    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_gps_probe, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED" in src_c
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_gnss_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED" in src_c
    assert "rw_gps_state_on_transport_unbind(" in src_c and "rw_gps_format_gnss_stats(" in src_c
    assert "st->lun5_touched = false;" in src_c
    assert "void\nredwood_gps_quiesce(void)" in src_c
    assert '"redwood-gps"' in src_c
    assert "(fflag & FWRITE) == 0" in src_c, "mutating gps_dev_ioctl commands must enforce FWRITE permission"
    assert "lck_mtx_lock(&gps_lock);\n\tval = g_gps_ctrl_mode;\n\tlck_mtx_unlock(&gps_lock);" in src_c
    assert "g_gps_writer_opens = 0u;" in src_c, "Wave 27: XNU spec_close d_close resets g_gps_writer_opens to 0"
    gnssd_src = GNSSD_C.read_text(encoding="utf-8")
    assert "SNSIOC_G_ACCEL_BATCH" in gnssd_src and "SNSIOC_G_GYRO_BATCH" in gnssd_src, (
        "Wave 24: redwood_gnssd must read IMU via non-destructive batch ioctls (zero backboardd contention)"
    )
    assert "read(sfd," not in gnssd_src, "Wave 24: destructive read(sfd, ...) on /dev/redwood-sensors must be removed"
    assert "O_NOFOLLOW" in gnssd_src and "S_ISREG" in gnssd_src, "Wave 24: XTRA/seed reads must reject symlinks & non-regular files"
    assert "notify_register_file_descriptor(" in gnssd_src and "poll(&pfd, 1, -1)" in gnssd_src, (
        "Wave 27: --on-demand idle must block in poll(-1) on notify fd for strictly 0.00 Hz idle wakeups"
    )
    assert "rw_gnssd_sim_fsm_reset_session(" in gnssd_src and "rw_gnssd_compute_outage_ms(" in gnssd_src, (
        "Wave 27: on-demand sessions must reset stale EKF/anchor and anchor outage_ms to session_start_ms"
    )
    assert "st->pending_cmd_mask |= RW_GPS_CMD_QUERY_VALIDITY;" in src_c and "same_active_session" in src_c, (
        "Wave 29: kernel must auto-refresh 0x0037 validity on final XTRA ACK and preserve TTFF across duty-cycle"
    )
    assert "rw_gnssd_xtra_remaining_hours(" in gnssd_src and "rw_gnssd_xtra_can_attempt_ex(" in gnssd_src, (
        "Wave 29: XTRA renewal must compute remaining hours from orbits_valid_start_utc + orbits_valid_hours"
    )
    assert "rw_gnssd_xtra_file_is_fresh(" in gnssd_src and "RW_GNSSD_XTRA_CHECK_PERIOD_MS" in gnssd_src
    assert gnssd_src.count("gnssd_prepare_cold_start_assist(") >= 4, (
        "Wave 29: startup, RW_GNSSD_DEMAND_START, and MPSS rearm must all run unified cold-start XTRA assist"
    )
    assert "gnssd_persist_coarse_seed(" in gnssd_src and "fsync(tfd)" in gnssd_src and "rename(tmp_path," in gnssd_src, (
        "Wave 29: warm coarse seed persistence must use O_NOFOLLOW + fsync + atomic rename"
    )
    assert "rw_gnssd_on_mpss_reconnect(" in gnssd_src and "RW_GNSSD_INDOOR_DEEP_LP_MS" in gnssd_src, (
        "Wave 30: redwood_gnssd must reset stale XTRA cooldown on MPSS reconnect & support 15s deep indoor LP"
    )
    assert "rw_gps_state_poll_stage1_recovery(" in src_c and "rw_gps_note_unhandled_ind(" in src_c, (
        "Wave 31: redwood_gps must run bounded serial Stage 1 RO recovery & track unhandled QMI_LOC INDs"
    )
    assert "gnssd_ensure_demand_notify(" in gnssd_src and "rw_gnssd_xtra_next_check_period_ms(" in gnssd_src, (
        "Wave 31: redwood_gnssd must self-heal cold-boot notifyd race & adapt XTRA freshness check period"
    )
    # Wave 30: validate com.redwood.gnssd.plist on-demand LaunchDaemon contract
    gpl = plistlib.loads(GNSSD_PLIST.read_bytes())
    assert gpl["Label"] == "com.redwood.gnssd"
    assert gpl["ProgramArguments"] == ["/redwood/bin/redwood_gnssd", "--on-demand"]
    assert gpl["EnablePressuredExit"] is True and gpl["ExitTimeOut"] == 3
    assert gpl["StandardOutPath"] == "/dev/null" and gpl["StandardErrorPath"] == "/private/var/tmp/redwood_gnssd.log"
    assert gpl["JetsamProperties"]["JetsamMemoryLimit"] <= 24
    loc_src = INJECT_LOC_C.read_text(encoding="utf-8")
    assert "!g_mgrs[i].native_seen" in loc_src, "compass reader must stop polling once native locationd heading arrives"
    assert "rw_loc_demand_encode_pid" in loc_src and "RW_LOC_DEMAND_NOTIFY_NAME" in loc_src, (
        "Wave 27: inject_location26 locationd role must signal com.redwood.location.demand"
    )
    print("  PASS: 0 FP types, 0 __uint128_t, 0 UFS/LUN5/heap/MMIO calls, FWRITE gate, /dev/redwood-gps + 0-wake on-demand + Huber EKF")


def pick_host_cc() -> str | None:
    for cand in ("/usr/bin/clang", "/usr/bin/gcc", "/usr/bin/cc", "clang", "gcc"):
        if cand.startswith("/"):
            if Path(cand).is_file():
                return cand
            continue
        found = shutil.which(cand)
        if found:
            return found
    return None


def pick_host_compilers() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for tag, cands in (
        ("clang", ("/usr/bin/clang-18", "/usr/bin/clang", "clang")),
        ("gcc", ("/usr/bin/gcc-13", "/usr/bin/gcc", "gcc")),
    ):
        for c in cands:
            p = c if c.startswith("/") else shutil.which(c)
            if p and Path(p).is_file():
                found.append((tag, p))
                break
    if not found:
        cc = pick_host_cc()
        if cc:
            found.append(("cc", cc))
    return found


def run_tsan_binary(exe: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    run = subprocess.run([str(exe)], capture_output=True, text=True, env=env)
    comb = (run.stderr or "") + (run.stdout or "")
    if run.returncode != 0 and (
        "FATAL: ThreadSanitizer: unexpected memory mapping" in comb
        or (run.returncode == -11 and not comb.strip())
    ):
        setarch = shutil.which("setarch")
        if setarch:
            arch = os.uname().machine if hasattr(os, "uname") else "x86_64"
            run = subprocess.run([setarch, arch, "-R", str(exe)], capture_output=True, text=True, env=env)
    return run


def check_asan_ubsan_c_tests() -> None:
    print("[3/7] Running ASan + UBSan + Dual-Compiler 8-thread TSan+UBSan host C tests on redwood_gps.c, inject_location26.c & redwood_gnssd.c...")
    cc = pick_host_cc()
    if cc is None:
        print("  SKIP (no host C compiler on this OS; run on xiaoxin)")
        return
    with tempfile.TemporaryDirectory(prefix="gps_host_test_") as td:
        td_p = Path(td)
        # 3a. Kernel protocol/ring engine
        h1 = td_p / "harness_kernel.c"
        h1.write_text(C_HARNESS_KERNEL, encoding="utf-8")
        e1 = td_p / "gps_ktest"
        cmd1 = [
            cc, "-std=c11", "-O2", "-g",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
            "-I", str(GPS_H.parent),
            str(GPS_C), str(h1), "-o", str(e1), "-lm",
        ]
        res1 = subprocess.run(cmd1, capture_output=True, text=True)
        if res1.returncode != 0:
            print("HOST KERNEL TEST COMPILE STDERR:\n" + res1.stderr)
            raise AssertionError(f"kernel host C test compile failed (rc={res1.returncode})")
        run1 = subprocess.run([str(e1)], capture_output=True, text=True)
        if run1.returncode != 0 or "GPS_KERNEL_HOST_TESTS_PASS" not in run1.stdout:
            print("STDOUT:\n" + run1.stdout + "\nSTDERR:\n" + run1.stderr)
            raise AssertionError(f"kernel host C test execution failed (rc={run1.returncode})")

        # 3b. Userland fusion + gnssd FSM
        h2 = td_p / "harness_userland.c"
        h2.write_text(C_HARNESS_USERLAND, encoding="utf-8")
        e2 = td_p / "gps_utest"
        cmd2 = [
            cc, "-std=c11", "-O2", "-g",
            "-Wall", "-Wextra", "-Wformat=2", "-Wno-unused-function", "-Werror",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
            "-I", str(REPO / "userland"),
            str(h2), "-o", str(e2), "-lm",
        ]
        res2 = subprocess.run(cmd2, capture_output=True, text=True)
        if res2.returncode != 0:
            print("HOST USERLAND TEST COMPILE STDERR:\n" + res2.stderr)
            raise AssertionError(f"userland host C test compile failed (rc={res2.returncode})")
        run2 = subprocess.run([str(e2)], capture_output=True, text=True)
        if run2.returncode != 0 or "GPS_USERLAND_HOST_TESTS_PASS" not in run2.stdout:
            print("STDOUT:\n" + run2.stdout + "\nSTDERR:\n" + run2.stderr)
            raise AssertionError(f"userland host C test execution failed (rc={run2.returncode})")

        # 3b2. Wave 18: Dual-Compiler (clang + gcc) 8-thread ThreadSanitizer (-fsanitize=thread,undefined) 50,000-step concurrency stress
        h_tsan = td_p / "harness_gps_tsan.c"
        h_tsan.write_text(C_TSAN_GPS_HARNESS, encoding="utf-8")
        ts_env = dict(os.environ)
        ts_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        compilers = pick_host_compilers()
        ran_tags: list[str] = []
        for tag, comp in compilers:
            e_tsan = td_p / f"gps_tsan_test_{tag}"
            cmd_tsan = [
                comp, "-std=c11", "-O2", "-g",
                "-Wall", "-Wextra", "-Wformat=2", "-Werror",
                "-fsanitize=thread,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
                "-pthread",
                "-I", str(GPS_H.parent),
                str(GPS_C), str(h_tsan), "-o", str(e_tsan), "-lm",
            ]
            res_ts = subprocess.run(cmd_tsan, capture_output=True, text=True)
            if res_ts.returncode != 0:
                print(f"GPS TSAN ({tag}={comp}) COMPILE STDERR:\n" + res_ts.stderr)
                raise AssertionError(f"gps TSan ({tag}) compile failed (rc={res_ts.returncode})")
            run_ts = run_tsan_binary(e_tsan, ts_env)
            if run_ts.returncode != 0 or "WAVE18_GPS_TSAN_8T_50K_PASS" not in run_ts.stdout:
                print(f"GPS TSAN ({tag}) STDOUT:\n" + run_ts.stdout + f"\nGPS TSAN ({tag}) STDERR:\n" + run_ts.stderr)
                raise AssertionError(f"gps 8-thread TSan ({tag}) stress failed (rc={run_ts.returncode})")
            ran_tags.append(tag)
            for line in run_ts.stdout.splitlines():
                if line.startswith("WAVE18_"):
                    print(f"  [{tag}] {line}")
        assert len(ran_tags) >= 1

        # 3c. Wave 7-8 C -> Python E2E verification (single + multi-sample indoor->outdoor soak + HTML/MD)
        gps_fix_line = next(
            (ln.split("E2E_GPS_PROBE_FIX: ", 1)[1].strip() for ln in run1.stdout.splitlines() if ln.startswith("E2E_GPS_PROBE_FIX: ")),
            None,
        )
        gps_fix2_line = next(
            (ln.split("E2E_GPS_PROBE_FIX2: ", 1)[1].strip() for ln in run1.stdout.splitlines() if ln.startswith("E2E_GPS_PROBE_FIX2: ")),
            None,
        )
        gps_lp_line = next(
            (ln.split("E2E_GPS_PROBE_LP: ", 1)[1].strip() for ln in run1.stdout.splitlines() if ln.startswith("E2E_GPS_PROBE_LP: ")),
            None,
        )
        gnssd_diag_line = next(
            (ln.split("E2E_GNSSD_DIAG: ", 1)[1].strip() for ln in run2.stdout.splitlines() if ln.startswith("E2E_GNSSD_DIAG: ")),
            None,
        )
        assert gps_fix_line and gps_fix2_line and gps_lp_line and gnssd_diag_line, "missing Wave 7-8 C->Py E2E lines"
        if VERIFY_LIVE_PY.is_file():
            bio_hdr = "\n".join([
                "QTEE_CAPS: probed=1 smcinvoke(0x32000600)=1 shm_bridge(0x02000c1e)=1 "
                "apploader_uid=0x7a dma_max=0xffffffff spi_clk(ref=0,en=0,dis=0) sep_apple_pay=0",
                "fp_f2_optin: off (boot-default OFF; store=/private/var/hakios/goodix/ isolated; /data/vendor/goodix/ FORBIDDEN)",
                "ufp_lockout: strikes=0/5 locked=0 verifies=0 hbm_timeouts=0",
            ])
            for prof, gline in (("gps-fix", gps_fix_line), ("gps-indoor-lp", gps_lp_line)):
                vr = subprocess.run(
                    [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--expect-profile", prof],
                    input=f"{bio_hdr}\n{gline}\n{gnssd_diag_line}\n",
                    capture_output=True,
                    text=True,
                )
                assert vr.returncode == 0, f"verify_bio_gnss_live E2E ({prof}) failed:\n{vr.stdout}\n{vr.stderr}"
                vd = json.loads(vr.stdout)
                assert vd["verdict"] == "PASS" and vd["checks_failed"] == 0 and vd["summary"]["lun5_safe"] is True

            # Multi-sample C->Py indoor->outdoor adaptive duty recovery soak via `--- SAMPLE ---`
            soak_html = td_p / "gps_soak.html"
            soak_md = td_p / "gps_soak.md"
            soak_stream = "\n--- SAMPLE ---\n".join([
                f"{bio_hdr}\n{gps_lp_line}\n{gnssd_diag_line}",
                f"{bio_hdr}\n{gps_fix_line}\n{gnssd_diag_line}",
                f"{bio_hdr}\n{gps_fix2_line}\n{gnssd_diag_line}",
            ])
            vsr = subprocess.run(
                [
                    sys.executable, str(VERIFY_LIVE_PY),
                    "--series-stdin",
                    "--expect-series", "series-indoor-outdoor",
                    "--interval-ms", "1000",
                    "--report-html", str(soak_html),
                    "--report-md", str(soak_md),
                ],
                input=soak_stream,
                capture_output=True,
                text=True,
            )
            assert vsr.returncode == 0, f"C->Py indoor->outdoor soak failed:\n{vsr.stdout}\n{vsr.stderr}"
            vsd = json.loads(vsr.stdout)
            assert vsd["schema"] == "nx789j.bio_gnss.series.v1" and vsd["verdict"] == "PASS"
            assert vsd["summary"]["duty_transitions"] == 1 and vsd["summary"]["fix_delta"] == 2
            assert vsd["summary"]["lun5_safe"] is True
            assert b"\r" not in soak_html.read_bytes() and b"\r" not in soak_md.read_bytes()
            assert "<svg " in soak_html.read_text(encoding="utf-8")

            # Negative C->Py counter-regression soak MUST FAIL cleanly (rc=1)
            bad_soak = "\n--- SAMPLE ---\n".join([
                f"{bio_hdr}\n{gps_fix2_line}\n{gnssd_diag_line}",
                f"{bio_hdr}\n{gps_fix_line}\n{gnssd_diag_line}",
            ])
            vneg = subprocess.run(
                [sys.executable, str(VERIFY_LIVE_PY), "--series-stdin", "--expect-series", "series-outdoor-nav"],
                input=bad_soak,
                capture_output=True,
                text=True,
            )
            assert vneg.returncode == 1 and json.loads(vneg.stdout)["verdict"] == "FAIL"

            # Wave 9: C->Py COM6 boot + redwood_gnssd serial-log replay audit (PASS + negative SError FAIL)
            serial_ok = "\n".join([
                "[0.880] mpss-m1:   rmtfs OPEN \"/boot/modem_fs1\" -> caller=2 (RAM shadow, zero LUN5)",
                "[1.120] mpss-m1:   EFS LUN5 verify (post-boot): OK (rc=0)",
                "[2.010] /dev/redwood-fp ready",
                "[2.012] /dev/redwood-gps ready",
                "[4.100] [redwood-gnssd] running (op_mode=4, interval=1000ms, sim=1, imu_fd=4, loc=1)",
                "[12.400] [redwood-gnssd] GNSS indoor timeout -> yielded to native Wi-Fi WPS",
                "[35.100] [redwood-gnssd] duty-cycle -> interval=5000ms acc=1",
                "[68.200] [redwood-gnssd] duty-cycle -> interval=1000ms acc=3",
                gps_fix2_line,
                gnssd_diag_line,
            ]) + "\n"
            vser = subprocess.run(
                [sys.executable, str(VERIFY_LIVE_PY), "--serial-log-stdin", "--expect-serial", "serial-indoor-outdoor"],
                input=serial_ok,
                capture_output=True,
                text=True,
            )
            assert vser.returncode == 0, f"C->Py serial-log indoor->outdoor failed:\n{vser.stdout}\n{vser.stderr}"
            vser_d = json.loads(vser.stdout)
            assert vser_d["schema"] == "nx789j.bio_gnss.serial.v1" and vser_d["verdict"] == "PASS"
            assert vser_d["summary"]["outdoor_recovered"] is True and vser_d["summary"]["lun5_safe"] is True

            vser_bad = subprocess.run(
                [sys.executable, str(VERIFY_LIVE_PY), "--serial-log-stdin", "--expect-serial", "serial-indoor-outdoor"],
                input=serial_ok + "[70.001] XPU fault SError @ 0x0088c000\n",
                capture_output=True,
                text=True,
            )
            assert vser_bad.returncode == 1 and json.loads(vser_bad.stdout)["verdict"] == "FAIL"
    print("  PASS: ASan+UBSan kernel + userland C unit tests + verify_bio_gnss_live.py single/series/serial C->Py E2E 100% passed")


def check_23g90_assets_and_dsc() -> None:
    print("[4/7] Verifying 23G90 locationd/gpsd asset facts & CoreLocation DSC references...")
    rootfs = BASE / "repo/ios26pro/rootfs"
    if not ON_LINUX or not rootfs.is_dir():
        print("  SKIP (23G90 rootfs/DSC not staged at /root/hakios-nx789j/repo/ios26pro)")
        return
    slt = BASE / "repo/ios26pro/rootfs.slt"
    gpsd = rootfs / "usr/libexec/gpsd"
    locd_plist = rootfs / "System/Library/LaunchDaemons/com.apple.locationd.plist"
    assert gpsd.is_file() and gpsd.stat().st_size == 3804528
    assert locd_plist.is_file() and locd_plist.stat().st_size == 1736
    assert "Path = usr/libexec/locationd" in slt.read_text(encoding="utf-8", errors="ignore")
    print("  PASS: 23G90 gpsd/locationd assets verified")


def check_xnu_shadow_compile() -> None:
    print("[5/7] Running real XNU-12377 arm64e clang -Werror shadow compile on redwood_gps.c...")
    if not ON_LINUX:
        print("  SKIP (host non-Linux)")
        return
    cjson = None
    for cand in (
        BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/redwood_gps.o.json",
        BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/redwood_sensors.o.json",
    ):
        if cand.is_file():
            cjson = cand
            break
    if cjson is None:
        print("  SKIP (no XNU bsd compile_commands fragment found)")
        return
    entry = json.loads(cjson.read_text(encoding="utf-8").strip().rstrip(","))
    orig_args: list[str] = list(entry["arguments"])
    cwd = entry["directory"]
    objdump = shutil.which("llvm-objdump") or "/usr/bin/llvm-objdump-18"
    if not Path(objdump).is_file():
        objdump = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
    nm_bin = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
    mk = BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"
    mk_syms: set[str] = set()
    if mk.is_file():
        mk_syms = {
            ln.split()[2]
            for ln in subprocess.run([nm_bin, str(mk)], capture_output=True, text=True, check=True).stdout.splitlines()
            if len(ln.split()) >= 3 and ln.split()[1] != "U"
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
            elif a == "-I" and i + 1 < len(orig_args) and orig_args[i + 1].endswith("/xnu-12377/bsd"):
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

    def disasm(obj: Path) -> str:
        if objdump.endswith("otool"):
            return subprocess.run([objdump, "-tV", str(obj)], capture_output=True, text=True, check=True).stdout
        return subprocess.run([objdump, "-d", str(obj)], capture_output=True, text=True, check=True).stdout

    with tempfile.TemporaryDirectory(prefix="xnu_gps_shadow_") as td:
        td_p = Path(td)
        gps_o = td_p / "redwood_gps_shadow.o"
        res = subprocess.run(build_shadow_cmd(GPS_C, gps_o), cwd=cwd, capture_output=True, text=True)
        if res.returncode != 0:
            print("XNU GPS SHADOW COMPILE STDERR:\n" + res.stderr)
            raise AssertionError(f"XNU shadow compile of redwood_gps.c failed (rc={res.returncode})")
        assert gps_o.is_file() and gps_o.stat().st_size > 1024

        dis = disasm(gps_o)
        nm_u = subprocess.run([nm_bin, "-u", str(gps_o)], capture_output=True, text=True, check=True).stdout.splitlines()
        nm_set = {ln.strip() for ln in nm_u if ln.strip()}
        gps_def = {
            ln.split()[2]
            for ln in subprocess.run([nm_bin, "-g", str(gps_o)], capture_output=True, text=True, check=True).stdout.splitlines()
            if len(ln.split()) >= 3 and ln.split()[1] != "U"
        }

        fp_hits = re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", dis)
        assert not fp_hits, f"unexpected FP instructions in redwood_gps.o: {fp_hits[:10]}"
        assert "___udivti3" not in nm_set and "___umodti3" not in nm_set, f"128-bit div helper in {nm_set}"
        if mk_syms:
            missing = sorted(s for s in nm_set if s not in mk_syms)
            assert not missing, f"unresolved redwood_gps.o XNU symbols: {missing}"
        print(f"  PASS: redwood_gps.o XNU-12377 arm64e -Werror 0 err/0 warn ({gps_o.stat().st_size} B, {len(nm_set)}/{len(nm_set)} syms resolved, 0 ___udivti3, FP_ARITH=0)")

        print("[6/7] Verifying GNSS hooks in hakios_nx789j_modem.c + hooked hakios_nx789j_modem.o XNU shadow compile...")
        patch_root = td_p / "xnu_mock"
        (patch_root / "bsd/dev").mkdir(parents=True)
        patched_modem = patch_root / "bsd/dev/hakios_nx789j_modem.c"
        shutil.copy2(MODEM_C, patched_modem)
        modem_txt = patched_modem.read_text(encoding="utf-8")
        if "redwood_gps_init(" in modem_txt:
            for req_hook in (
                "redwood_gps_init(",
                "redwood_gps_quiesce(",
                "redwood_gps_bind_transport(",
                "redwood_gps_unbind_transport(",
                "redwood_gps_on_qrtr_server(",
                "redwood_gps_on_dms_op_mode(",
                "redwood_gps_poll_stage1(",
                "redwood_gps_on_qmi_rx(",
            ):
                assert req_hook in modem_txt, f"Missing inlined GNSS hook {req_hook} in hakios_nx789j_modem.c"
            hook_mode = "native-inlined 8/8 GNSS hooks"
        else:
            p_res = subprocess.run(
                ["patch", "-p1", "--fuzz=0", "-d", str(patch_root), "-i", str(GPS_PATCH)],
                capture_output=True, text=True,
            )
            assert p_res.returncode == 0, f"patch apply failed: {p_res.stdout}\n{p_res.stderr}"
            r_res = subprocess.run(
                ["patch", "-R", "-p1", "--fuzz=0", "--dry-run", "-d", str(patch_root), "-i", str(GPS_PATCH)],
                capture_output=True, text=True,
            )
            assert r_res.returncode == 0, f"reverse patch check failed: {r_res.stderr}"
            hook_mode = "gps-hook-t116.patch (--fuzz=0 & -R PASS)"

        modem_o = td_p / "hakios_nx789j_modem_hooked.o"
        m_res = subprocess.run(
            build_shadow_cmd(patched_modem, modem_o, extra_inc=patch_root / "bsd/dev"),
            cwd=cwd, capture_output=True, text=True,
        )
        if m_res.returncode != 0:
            print("XNU HOOKED MODEM SHADOW COMPILE STDERR:\n" + m_res.stderr)
            raise AssertionError(f"XNU shadow compile of hooked hakios_nx789j_modem.c failed (rc={m_res.returncode})")

        m_dis = disasm(modem_o)
        m_fp = re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", m_dis)
        assert not m_fp, f"unexpected FP instructions in hooked hakios_nx789j_modem.o: {m_fp[:10]}"
        m_u = {
            ln.strip()
            for ln in subprocess.run([nm_bin, "-u", str(modem_o)], capture_output=True, text=True, check=True).stdout.splitlines()
            if ln.strip()
        }
        gps_refs = sorted(s for s in m_u if s.startswith("_redwood_gps_"))
        assert len(gps_refs) == 8 and all(s in gps_def for s in gps_refs), f"GPS hooks mismatch: {gps_refs}"
        print(f"  PASS: {hook_mode} + hooked hakios_nx789j_modem.o ({modem_o.stat().st_size} B, 8/8 _redwood_gps_* closed, FP_ARITH=0)")


def check_doc_and_hashes() -> None:
    print("[7/7] Checking file SHA-256 digests...")
    for p in (GPS_H, GPS_C, GPS_PATCH, INJECT_LOC_C, GNSSD_C, THIS_PY):
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        print(f"  {p.name:24s} {p.stat().st_size:7d} B  sha256={h[:16]}")
    print("  PASS: digests recorded")


def main() -> int:
    check_pure_lf()
    check_static_invariants()
    check_asan_ubsan_c_tests()
    check_23g90_assets_and_dsc()
    check_xnu_shadow_compile()
    check_doc_and_hashes()
    print("ALL_GPS_HOST_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
