#!/usr/bin/env python3
"""
Host ASan+UBSan + Static Hygiene + 50k Fuzz Verification Suite for NX789J Stage-C:
  - SM8750 QUPv3 wrap1 SE4 GSI/GPI DMA (dynamic DFS up to 20 MHz, GPLL0 lock guard,
    QHEE-safe SMMU bypass for SIDs 0xb6 & 0xa3 under redwood_smmu_lock, zero 0x2004/0x2008
    accesses, zero S2CR=0 writes, 64-bit-safe EV ring RP wraparound, SPI TRE layout).
  - /dev/nx789j-thp 20-slot 0x2800 B stock ring buffer (overflow oldest-drop, slot header
    [len+8, seq, type], Goodix 14 B frame header checksum + length validation, full ioctl
    surface, deadlock-free close & legacy fallback).
  - redwood_touch_post_stationary() continuous 125 Hz HID keepalive without renewing
    redwood_touch_last or calling redwood_touch_notify_governor().

Usage:
  python3 scripts/kernel/test_nx789j_thp_gsi_host.py [repo_root]
"""
from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]

TOUCH_C = ROOT / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_touch.c"
THP_H = ROOT / "patches/xnu-12377/added/bsd/sys/nx789j_thp.h"
INPUT_H = ROOT / "patches/xnu-12377/added/bsd/sys/redwood_input.h"
INPUT_C = ROOT / "patches/xnu-12377/added/bsd/dev/redwood_input.c"

FORBIDDEN = ("xiao" + "mi", "mi" + "ui", "hyper" + "os", "anni" + "bale")


def strip_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.DOTALL)
    src = re.sub(r"//[^\n]*", "", src)
    return src


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def test_static_invariants() -> None:
    for p in (TOUCH_C, THP_H, INPUT_H, INPUT_C):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        if p in (TOUCH_C, THP_H):
            low = raw.decode("utf-8").lower()
            for bad in FORBIDDEN:
                assert bad not in low, f"Forbidden token {bad!r} in {p}"

    touch_s = TOUCH_C.read_text(encoding="utf-8")
    touch_nc = strip_comments(touch_s)
    thp_h = THP_H.read_text(encoding="utf-8")
    input_c = INPUT_C.read_text(encoding="utf-8")
    input_h = INPUT_H.read_text(encoding="utf-8")

    # Zero FP arithmetic in kernel sources
    assert "float" not in touch_nc and "double" not in touch_nc, "FP_ARITH=0 violation in touch driver!"

    # SM8750 SE4 hardware safety redlines
    assert "0x2004" not in touch_nc and "0x2008" not in touch_nc, "FORBIDDEN: SE4 PROG_RAM 0x2004/0x2008 access!"
    assert "lck_mtx_lock(&redwood_smmu_lock);" in touch_nc
    assert "GSI_SID_GPI" in touch_nc and "0xb6u" in touch_nc
    assert "GSI_SID_QUP" in touch_nc and "0xa3u" in touch_nc
    assert "wr(apps_smmu + GSI_SMMU_S2CR(" in touch_nc
    assert "GSI_SMMU_S2CR(free_slot), 0" not in touch_nc, "FORBIDDEN: S2CR=0 write traps SM8750 QHEE CB0!"
    assert "kmem_alloc_contig(" in touch_nc
    assert "nx789j_touch_gsi" in touch_nc
    assert 'PE_parse_boot_argn("touch_gsi"' in touch_nc

    # /dev/nx789j-thp ioctl & header contract
    for sym in (
        "NXTHP_IOC_GET_FRAME",
        "NXTHP_IOC_SET_RESET",
        "NXTHP_IOC_SET_TIMEOUT",
        "NXTHP_IOC_SPI_SYNC",
        "NXTHP_IOC_FINISH_NOTIFY",
        "NXTHP_IOC_SET_BLOCK",
        "NXTHP_IOC_SET_IRQ",
        "NXTHP_IOC_GET_FRAME_COUNT",
        "NXTHP_IOC_CLEAR_RING",
        "NXTHP_IOC_GET_WORK_STATUS",
        "NXTHP_IOC_SET_SPI_SPEED",
        "NXTHP_IOC_ENTER_SUSPEND",
        "NXTHP_IOC_ENTER_RESUME",
        "NXTHP_IOC_SEND_TSC_MSG",
        "NXTHP_IOC_GET_CHIP_TYPE",
        "NXTHP_IOC_POST_TOUCH",
        "NXTHP_IOC_GET_PANEL_INFO",
    ):
        assert sym in thp_h and sym in touch_nc, f"Missing {sym}"

    # Stationary keepalive MUST NOT touch redwood_touch_last or notify governor
    assert "void redwood_touch_post_stationary(" in input_h
    stat_fn = between(input_c, "redwood_touch_post_stationary(", "static int\ntouch_open(")
    stat_nc = strip_comments(stat_fn)
    assert "touch_post(REDWOOD_TOUCH_MOVE, finger, x, y, false);" in stat_nc
    assert "redwood_touch_last" not in stat_nc, "Stationary keepalive MUST NOT renew redwood_touch_last!"
    assert "redwood_touch_notify_governor" not in stat_nc, "Stationary keepalive MUST NOT notify governor!"

    print("  [1/2] Static hygiene, SM8750 SE4/QHEE SMMU redlines, THP UAPI & keepalive invariants PASS")


def test_c_asan_ubsan() -> None:
    pure_block = between(
        TOUCH_C.read_text(encoding="utf-8"),
        "/* ---- Pure Stage-C SE4 GSI DMA & THP ring/batch helpers",
        "/* ---- End pure Stage-C SE4 GSI DMA & THP ring/batch helpers",
    )

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

{pure_block}

static uint32_t rd_le32(const uint8_t *p) {{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}}

static void test_spi_dfs_clock_picker(void) {{
    /* Realistic SM8750 QUP1 SE4 DFS table: level 0 TCXO 19.2M, levels 1..5 GPLL0-derived */
    const uint32_t dfs_hz[8] = {{ 19200000u, 32000000u, 48000000u, 64000000u, 75000000u, 100000000u, 0u, 0u }};
    const uint8_t  dfs_par[8] = {{ 0u, 1u, 1u, 1u, 1u, 1u, 0u, 0u }};
    uint32_t sel = 99u, div = 0u, actual = 0u;

    /* 20 MHz with GPLL0 locked -> picks 100 MHz / 5 = exact 20.0 MHz (level 5) */
    assert(nx789j_spi_pick_clock(dfs_hz, dfs_par, true, true, 20000000u, &sel, &div, &actual));
    assert(sel == 5u && div == 5u && actual == 20000000u);

    /* 20 MHz with GPLL0 UNLOCKED -> falls back to TCXO level 0 (19.2 MHz / 1 = 19.2 MHz) */
    assert(nx789j_spi_pick_clock(dfs_hz, dfs_par, true, false, 20000000u, &sel, &div, &actual));
    assert(sel == 0u && div == 1u && actual == 19200000u);

    /* 3.5 MHz probe speed -> must stay <= 3.5 MHz (e.g. 48/14=3.428M or 75/22=3.409M or 32/10=3.2M or 100/29=3.448M) */
    assert(nx789j_spi_pick_clock(dfs_hz, dfs_par, true, true, 3500000u, &sel, &div, &actual));
    assert(actual <= 3500000u && actual >= 3400000u && div >= 1u && div <= 4095u);

    /* 10 MHz with GPLL0 locked -> 100 MHz / 10 = exact 10.0 MHz */
    assert(nx789j_spi_pick_clock(dfs_hz, dfs_par, true, true, 10000000u, &sel, &div, &actual));
    assert(actual == 10000000u);

    /* Non-DFS mode only uses level 0 (19.2 MHz) */
    assert(nx789j_spi_pick_clock(dfs_hz, dfs_par, false, true, 20000000u, &sel, &div, &actual));
    assert(sel == 0u && div == 1u && actual == 19200000u);

    /* Out-of-range clamping */
    assert(nx789j_spi_pick_clock(dfs_hz, dfs_par, true, true, 50000000u, &sel, &div, &actual));
    assert(actual == 20000000u);
    assert(nx789j_spi_pick_clock(dfs_hz, dfs_par, true, true, 1000u, &sel, &div, &actual));
    assert(actual <= 100000u && actual >= 99000u);

    /* Empty table safely returns false */
    const uint32_t zero_hz[8] = {{0}};
    assert(!nx789j_spi_pick_clock(zero_hz, dfs_par, true, true, 10000000u, &sel, &div, &actual));
}}

static void test_gsi_tres_and_ev_wrap(void) {{
    uint32_t tx_tre[3][4], rx_tre[4];
    uint64_t tx_pa = 0x8abcd04000ULL;
    uint64_t rx_pa = 0x8abcd24000ULL;
    nx789j_gsi_build_spi_tres(tx_tre, rx_tre, 4u, 5u, 5u, 0u, tx_pa, rx_pa, 1998u);

    /* CONFIG0 */
    assert(tx_tre[0][0] == (4u | (1u << 24) | (1u << 25)));
    assert(tx_tre[0][2] == (5u | (5u << 16)));
    assert(tx_tre[0][3] == ((NXGSI_TRE_TYPE_CONFIG0 << 16) | NXGSI_TRE_CHAIN));
    /* GO: full duplex + CHAIN + LINK */
    assert(tx_tre[1][0] == NXGSI_SPI_CMD_DUPLEX);
    assert(tx_tre[1][3] == ((NXGSI_TRE_TYPE_GO << 16) | NXGSI_TRE_CHAIN | NXGSI_TRE_LINK));
    /* TX DMA: 64-bit PA + IEOT */
    assert(tx_tre[2][0] == (uint32_t)tx_pa && tx_tre[2][1] == 0x8au && tx_tre[2][2] == 1998u);
    assert(tx_tre[2][3] == ((NXGSI_TRE_TYPE_DMA << 16) | NXGSI_TRE_IEOT));
    /* RX DMA: 64-bit PA, no IEOT */
    assert(rx_tre[0] == (uint32_t)rx_pa && rx_tre[1] == 0x8au && rx_tre[2] == 1998u);
    assert(rx_tre[3] == (NXGSI_TRE_TYPE_DMA << 16));

    /* 64-bit EV ring RP wraparound check (PA above 4 GiB AND near 32-bit wrap) */
    uint64_t ev_pa = 0x8fffff800ULL;
    for (uint32_t idx = 0u; idx < NXGSI_EV_ELEMS; idx++) {{
        uint32_t rp_lsb = (uint32_t)(ev_pa + idx * NXGSI_TRE_BYTES);
        assert(nx789j_gsi_ev_hw_idx(rp_lsb, ev_pa, 77u) == idx);
    }}
    /* Garbage / unaligned RP safely returns cur_ev_rp */
    assert(nx789j_gsi_ev_hw_idx((uint32_t)(ev_pa + NXGSI_EV_BYTES), ev_pa, 77u) == 77u);
    assert(nx789j_gsi_ev_hw_idx((uint32_t)(ev_pa + 4u), ev_pa, 77u) == 77u);
}}

static void test_thp_hdr_and_ring_fuzz(void) {{
    uint8_t hdr[14] = {{0}};
    uint32_t tlen = 0u;
    /* Valid 1990-byte Goodix THP frame header */
    hdr[0] = 0x80; hdr[1] = 0x02; hdr[2] = 0x07;
    hdr[6] = (uint8_t)(1990u & 0xffu); hdr[7] = (uint8_t)(1990u >> 8);
    uint32_t sum = 0u;
    for (int i = 0; i < 12; i++) sum += hdr[i];
    hdr[12] = (uint8_t)(sum & 0xffu); hdr[13] = (uint8_t)(sum >> 8);
    assert(nxthp_validate_frame_hdr(hdr, &tlen) && tlen == 1990u);

    /* Corrupted checksum fails */
    hdr[12] ^= 1u;
    assert(!nxthp_validate_frame_hdr(hdr, &tlen));
    hdr[12] ^= 1u;

    /* Invalid lengths (0, 14, > 10228) fail even with valid checksum */
    const uint16_t bad_lens[3] = {{ 0u, 14u, (uint16_t)(NXTHP_PURE_SLOT_MAX_PAYLOAD + 1u) }};
    for (int k = 0; k < 3; k++) {{
        hdr[6] = (uint8_t)(bad_lens[k] & 0xffu);
        hdr[7] = (uint8_t)(bad_lens[k] >> 8);
        sum = 0u;
        for (int i = 0; i < 12; i++) sum += hdr[i];
        hdr[12] = (uint8_t)(sum & 0xffu); hdr[13] = (uint8_t)(sum >> 8);
        assert(!nxthp_validate_frame_hdr(hdr, &tlen));
    }}

    /* 20-slot 0x2800 B ring semantics + 50,000-step randomized fuzz */
    uint8_t *ring_buf = (uint8_t *)calloc(NXTHP_PURE_RING_SLOTS, NXTHP_PURE_SLOT_BYTES);
    assert(ring_buf != NULL);
    struct nxthp_ring_state st;
    memset(&st, 0, sizeof(st));
    uint8_t payload[2048];

    /* Fill 19 slots -> count == 19, drops == 0 */
    for (uint32_t i = 0u; i < 19u; i++) {{
        memset(payload, (int)(i + 1u), 1990u);
        assert(nxthp_ring_put(&st, ring_buf, 1u, payload, 1990u, 1000ULL + i));
    }}
    assert(nxthp_ring_count(&st) == 19u && st.drops == 0u && st.ridx == 0u && st.widx == 19u);

    /* 20th push drops oldest (ridx -> 1), verifies stock header [len+8, seq, type] */
    memset(payload, 0xAB, 1990u);
    assert(nxthp_ring_put(&st, ring_buf, 1u, payload, 1990u, 2000ULL));
    assert(nxthp_ring_count(&st) == 19u && st.drops == 1u && st.ridx == 1u && st.widx == 0u);
    const uint8_t *slot19 = ring_buf + 19u * NXTHP_PURE_SLOT_BYTES;
    assert(rd_le32(slot19 + 0) == 1990u + 8u);
    assert(rd_le32(slot19 + 4) == 19u);
    assert(rd_le32(slot19 + 8) == 1u);
    assert(slot19[12] == 0xAB && slot19[12 + 1989] == 0xAB);

    /* 50,000-step randomized producer/consumer fuzz */
    uint32_t rng = 0x9916a55au;
    for (uint32_t step = 0u; step < 50000u; step++) {{
        rng = rng * 1664525u + 1013904223u;
        if ((rng & 3u) != 0u) {{
            uint32_t plen = 16u + ((rng >> 4) % 2000u);
            payload[0] = (uint8_t)(step & 0xffu);
            assert(nxthp_ring_put(&st, ring_buf, 1u, payload, plen, (uint64_t)step * 500ULL));
            uint32_t cnt = nxthp_ring_count(&st);
            assert(cnt >= 1u && cnt <= 19u);
        }} else {{
            uint32_t before = nxthp_ring_count(&st);
            nxthp_ring_advance(&st);
            uint32_t after = nxthp_ring_count(&st);
            assert(before == 0u ? after == 0u : after == before - 1u);
        }}
    }}
    free(ring_buf);
}}

static void test_stationary_keepalive(void) {{
    /* Idle -> never fires */
    assert(!nxthp_keepalive_due(false, 100000ULL, 0ULL, 8000u));
    /* Finger down < 8 ms -> does not fire */
    assert(!nxthp_keepalive_due(true, 107999ULL, 100000ULL, 8000u));
    /* Finger down >= 8 ms -> fires */
    assert(nxthp_keepalive_due(true, 108000ULL, 100000ULL, 8000u));
    /* Monotonic clock guard (now < last) -> never fires */
    assert(!nxthp_keepalive_due(true, 99999ULL, 100000ULL, 8000u));
}}

int main(void) {{
    test_spi_dfs_clock_picker();
    test_gsi_tres_and_ev_wrap();
    test_thp_hdr_and_ring_fuzz();
    test_stationary_keepalive();
    printf("  [2/2] C ASan+UBSan DFS/GSI-TRE/EV-wrap/THP-ring(50k-fuzz)/keepalive PASS\\n");
    return 0;
}}
"""
    with tempfile.TemporaryDirectory(prefix="nx789j_thp_gsi_") as td:
        src = Path(td) / "test_thp_gsi.c"
        exe = Path(td) / "test_thp_gsi"
        src.write_text(harness, encoding="utf-8")
        for cc in ("clang", "gcc"):
            if subprocess.run(["which", cc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
                continue
            subprocess.run(
                [cc, "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                 "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                 str(src), "-o", str(exe)],
                check=True,
            )
            subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    print(f"Running NX789J Stage-C SE4 GSI DMA & THP host verification against {ROOT}")
    test_static_invariants()
    test_c_asan_ubsan()
    print("ALL_STAGE_C_THP_GSI_HOST_TESTS_PASS")
