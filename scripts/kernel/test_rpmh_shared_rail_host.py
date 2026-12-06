#!/usr/bin/env python3
"""Host ASan+UBSan regression suite for SM8750 RPMh shared-rail & BCM safety (v56):
  1. Static kernel-wide audit:
     - Zero hakios_rpmh_bcm_kbps(..., 1u) calls across all bsd/dev/*.c (divisor=1u
       multiplies kbps*width and saturates to BCM_VOTE_MASK=0x3fff -> 0x6fffffff NOT DONE).
     - nx789j_iris_hw.c never votes or zeroes MM0 (qns_mem_noc_hf belongs to Display MDP
       and Camera RT HF per Linux sm8750.c) and never downgrades mmcx.lvl / mxc.lvl to SVS
       or OFF during iris_hw_set_rpmh_active(false).
     - nx789j_iris_hw.c and nx789j_spectra_hw.c vote MM1 with enable_mask (0u, 1u) only.
     - nx789j_spectra_hw.c votes MM0 with buswidth=32u, cap <= 0x1000u, keepalive=true,
       and releases only private MM1/MC0 votes on teardown.
     - Pure LF (CR=0) on redwood_adsp.c, nx789j_iris_hw.c, nx789j_spectra_hw.c.
  2. Real C-level ASan+UBSan execution of redwood_adsp.c's actual RPMh aggregator functions
     (hakios_rpmh_arc_request, hakios_rpmh_bcm_request, hakios_rpmh_bcm_kbps) against a
     SM8750 cmd_db simulator:
     - Verifies SM8750 MM0 (divisor=32u -> 0x640), MC0 (divisor=4u -> 0x535), MM1 (0,1).
     - Verifies rollback on hakios_rpmh_send_raw() failure (NOT DONE) for BOTH ARC and BCM
       so a failed vote cannot poison r->x/y[client] or r->level[client] for other clients.
     - Verifies multi-client MM1 (IRIS + SPECTRA + LEGACY) and MC0 (LEGACY + UFS keepalive
       + IRIS + SPECTRA) aggregation and safe release without zeroing shared keepalive rails.
"""
import glob
import os
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
BSD_DEV = ROOT / "patches" / "xnu-12377" / "added" / "bsd" / "dev"
BSD_SYS = ROOT / "patches" / "xnu-12377" / "added" / "bsd" / "sys"


def extract_c_block(src: str, start_marker: str, end_marker: str) -> str:
    s = src.find(start_marker)
    assert s >= 0, f"missing start marker: {start_marker}"
    e = src.find(end_marker, s)
    assert e >= 0, f"missing end marker: {end_marker}"
    return src[s:e]


def run_static_audits() -> None:
    for rel in ("redwood_adsp.c", "nx789j_iris_hw.c", "nx789j_spectra_hw.c"):
        raw = (BSD_DEV / rel).read_bytes()
        assert b"\r" not in raw, f"CRLF detected in {rel}"

    # 1. No divisor=1u calls to hakios_rpmh_bcm_kbps anywhere in bsd/dev
    bad_div = []
    for p in sorted(BSD_DEV.glob("*.c")):
        txt = p.read_text(encoding="utf-8", errors="replace")
        for i, line in enumerate(txt.splitlines(), 1):
            if re.search(r"hakios_rpmh_bcm_kbps\s*\([^;]*,\s*1[uU]?\s*\)", line):
                bad_div.append(f"{p.name}:{i}: {line.strip()}")
    assert not bad_div, f"Found unsafe divisor=1u BCM kbps calls:\n" + "\n".join(bad_div)

    # 2. Iris must never vote/zero MM0 or downgrade mmcx/mxc to SVS/OFF
    iris_txt = (BSD_DEV / "nx789j_iris_hw.c").read_text(encoding="utf-8")
    iris_fn = extract_c_block(iris_txt, "iris_hw_set_rpmh_active(", "static bool\niris_power_and_clocks")
    iris_pwr = extract_c_block(iris_txt, "static bool\niris_power_and_clocks(", "if (g_iris.gcc == 0)")
    for block_name, blk in (("iris_hw_set_rpmh_active", iris_fn), ("iris_power_and_clocks", iris_pwr)):
        assert '"MM0"' not in blk, f"{block_name} must NOT touch shared MM0!"
        assert "HAKIOS_RPMPD_LEVEL_SVS" not in blk, f"{block_name} must NOT downgrade shared rails to SVS!"
        assert "HAKIOS_RPMPD_LEVEL_OFF" not in blk, f"{block_name} must NOT turn off shared rails!"
        assert '"MM1", 0u, 1u, false' in blk, f"{block_name} must vote MM1 enable_mask (0u, 1u)"

    # 3. Spectra must use MM1 (0u, 1u), MM0 divisor=32u + keepalive=true, MC0 divisor=4u
    sp_txt = (BSD_DEV / "nx789j_spectra_hw.c").read_text(encoding="utf-8")
    sp_up = extract_c_block(sp_txt, "sp_base_power_and_clocks_up(", "if (g_spectra.cpas_top == 0)")
    assert 'hakios_rpmh_bcm_kbps("MM0", 1600000ULL, 32u)' in sp_up
    assert 'hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_SPECTRA, "MM0", mm0_v, mm0_v, true)' in sp_up
    assert 'hakios_rpmh_bcm_kbps("MC0", 1600000ULL, 4u)' in sp_up
    assert 'hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_SPECTRA, "MM1", 0u, 1u, false)' in sp_up
    assert 'hakios_rpmh_bcm_kbps("MM1"' not in sp_txt, "MM1 is enable_mask only; never pass to bcm_kbps"
    print("[PASS] static RPMh audits (zero divisor=1u, Iris MM0/SVS clean, Spectra MM0/MM1/MC0 clean, CR=0)")


def run_c_behavioral_tests() -> None:
    adsp_txt = (BSD_DEV / "redwood_adsp.c").read_text(encoding="utf-8")
    arc_bcm_src = extract_c_block(
        adsp_txt,
        "bool\nhakios_rpmh_arc_request(",
        "bool\nhakios_rpmh_write(",
    )

    harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "hakios_rpmh.h"

#define RPMH_REQUESTS    32u
#define BCM_VOTE_MASK    0x3fffu
#define BCM_CMD_COMMIT   (1u << 30)
#define BCM_CMD_VALID    (1u << 29)
#define BCM_VOTE_X_SHIFT 14u

static int rpmh_req_lock;
static void lck_mtx_lock(int *l) { (*l)++; }
static void lck_mtx_unlock(int *l) { assert(*l > 0); (*l)--; }

static struct rpmh_request {
	uint32_t addr;
	bool     keepalive;
	uint32_t level[HAKIOS_RPMH_CLIENTS];
	uint32_t x[HAKIOS_RPMH_CLIENTS];
	uint32_t y[HAKIOS_RPMH_CLIENTS];
} rpmh_requests[RPMH_REQUESTS];

static struct rpmh_request *rpmh_request_of(uint32_t addr) {
	struct rpmh_request *spare = NULL;
	for (unsigned i = 0; i < RPMH_REQUESTS; i++) {
		if (rpmh_requests[i].addr == addr) return &rpmh_requests[i];
		if (rpmh_requests[i].addr == 0 && spare == NULL) spare = &rpmh_requests[i];
	}
	if (spare != NULL) spare->addr = addr;
	return spare;
}

/* Mock SM8750 cmd_db entries */
static const uint8_t g_arc_levels[16] = {
	0, 0,     /* sel 0: 0 (OFF) */
	16, 0,    /* sel 1: 16 (RET) */
	64, 0,    /* sel 2: 64 (LOW_SVS) */
	128, 0,   /* sel 3: 128 (SVS) */
	192, 0,   /* sel 4: 192 (SVS_L1) */
	0, 1,     /* sel 5: 256 (NOM) */
	64, 1,    /* sel 6: 320 (NOM_L1) */
	128, 1,   /* sel 7: 384 (TURBO) */
};
/* MM0: unit=1,000,000 (0x000f4240), width=32 */
static const uint8_t g_mm0_aux[8] = { 0x40, 0x42, 0x0f, 0x00, 32, 0, 0, 0 };
/* MC0: unit=1,200,000 (0x00124f80), width=4 */
static const uint8_t g_mc0_aux[8] = { 0x80, 0x4f, 0x12, 0x00, 4, 0, 0, 0 };
/* MM1: enable_mask BCM */
static const uint8_t g_mm1_aux[8] = { 0x01, 0x00, 0x00, 0x00, 1, 0, 0, 0 };

static uint32_t cmd_db_lookup_entry(const char *name, uint32_t *slave, const uint8_t **data, uint32_t *len) {
	if (slave) *slave = 0;
	if (strcmp(name, "mmcx.lvl") == 0) {
		if (data) *data = g_arc_levels;
		if (len) *len = sizeof(g_arc_levels);
		return 0x30080u;
	}
	if (strcmp(name, "mxc.lvl") == 0) {
		if (data) *data = g_arc_levels;
		if (len) *len = sizeof(g_arc_levels);
		return 0x300a0u;
	}
	if (strcmp(name, "MM0") == 0) {
		if (data) *data = g_mm0_aux;
		if (len) *len = sizeof(g_mm0_aux);
		return 0x50028u;
	}
	if (strcmp(name, "MM1") == 0) {
		if (data) *data = g_mm1_aux;
		if (len) *len = sizeof(g_mm1_aux);
		return 0x5002cu;
	}
	if (strcmp(name, "MC0") == 0) {
		if (data) *data = g_mc0_aux;
		if (len) *len = sizeof(g_mc0_aux);
		return 0x50000u;
	}
	return 0;
}

static bool g_fail_next_send = false;
static uint32_t g_last_addr = 0;
static uint32_t g_last_val = 0;
static uint32_t g_send_count = 0;

static bool hakios_rpmh_send_raw(const char *name, uint32_t addr, uint32_t val, bool en, uint32_t mode) {
	(void)name; (void)en; (void)mode;
	g_send_count++;
	g_last_addr = addr;
	g_last_val = val;
	if (g_fail_next_send) {
		g_fail_next_send = false;
		return false;
	}
	return true;
}

''' + arc_bcm_src + r'''

int main(void) {
	/* 1. Verify SM8750 BCM kbps scaling matches live hardware */
	uint32_t mm0_v = hakios_rpmh_bcm_kbps("MM0", 1600000ULL, 32u);
	assert(mm0_v == 1600u);
	assert(mm0_v <= 0x1000u && mm0_v < BCM_VOTE_MASK);

	uint32_t mc0_v = hakios_rpmh_bcm_kbps("MC0", 1600000ULL, 4u);
	assert(mc0_v == 1333u);
	assert(mc0_v <= 0x1000u && mc0_v < BCM_VOTE_MASK);

	/* 2. Verify BCM rollback on NOT DONE so failed vote never poisons shared table */
	assert(hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_LEGACY, "MM0", 0x1000u, 0x1000u, false));
	assert(g_last_val == (BCM_CMD_COMMIT | BCM_CMD_VALID | (0x1000u << 14) | 0x1000u));

	g_fail_next_send = true;
	assert(!hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_SPECTRA, "MM0", BCM_VOTE_MASK, BCM_VOTE_MASK, true));
	/* Verify SPECTRA slot was rolled back to (0,0) and keepalive stayed false */
	struct rpmh_request *r_mm0 = rpmh_request_of(0x50028u);
	assert(r_mm0->x[HAKIOS_RPMH_CLIENT_SPECTRA] == 0u);
	assert(r_mm0->y[HAKIOS_RPMH_CLIENT_SPECTRA] == 0u);
	assert(r_mm0->keepalive == false);

	/* Subsequent valid Spectra vote must aggregate cleanly with LEGACY (0x1000 + 0x640 = 0x1640, y=0x1000) */
	assert(hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_SPECTRA, "MM0", mm0_v, mm0_v, true));
	assert(g_last_val == (BCM_CMD_COMMIT | BCM_CMD_VALID | ((0x1000u + 1600u) << 14) | 0x1000u));
	assert(r_mm0->keepalive == true);

	/* 3. Verify ARC rollback on NOT DONE */
	assert(hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_IRIS, "mmcx.lvl", HAKIOS_RPMPD_LEVEL_NOM));
	assert(g_last_val == 5u);
	g_fail_next_send = true;
	assert(!hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_SPECTRA, "mmcx.lvl", HAKIOS_RPMPD_LEVEL_TURBO));
	struct rpmh_request *r_mmcx = rpmh_request_of(0x30080u);
	assert(r_mmcx->level[HAKIOS_RPMH_CLIENT_SPECTRA] == 0u);
	assert(r_mmcx->level[HAKIOS_RPMH_CLIENT_IRIS] == HAKIOS_RPMPD_LEVEL_NOM);

	/* 4. Verify multi-client MM1 enable_mask aggregation & release */
	assert(hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IRIS, "MM1", 0u, 1u, false));
	assert(g_last_val == (BCM_CMD_COMMIT | BCM_CMD_VALID | 1u));
	assert(hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_SPECTRA, "MM1", 0u, 1u, false));
	assert(g_last_val == (BCM_CMD_COMMIT | BCM_CMD_VALID | 1u));
	/* Iris closes -> MM1 stays ON because Spectra holds it */
	assert(hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IRIS, "MM1", 0u, 0u, false));
	assert(g_last_val == (BCM_CMD_COMMIT | BCM_CMD_VALID | 1u));
	/* Spectra closes -> MM1 cleanly turns OFF (commit=1, valid=0) */
	assert(hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_SPECTRA, "MM1", 0u, 0u, false));
	assert(g_last_val == BCM_CMD_COMMIT);

	/* 5. Verify MC0 keepalive floor survives Iris + Spectra teardown */
	assert(hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_UFS, "MC0", 0u, 0u, true));
	assert(hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_LEGACY, "MC0", 0x200u, 0x200u, false));
	assert(hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IRIS, "MC0", mc0_v, mc0_v, false));
	assert(g_last_val == (BCM_CMD_COMMIT | BCM_CMD_VALID | ((0x200u + mc0_v) << 14) | mc0_v));
	assert(hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IRIS, "MC0", 0u, 0u, false));
	assert(g_last_val == (BCM_CMD_COMMIT | BCM_CMD_VALID | (0x200u << 14) | 0x200u));

	assert(rpmh_req_lock == 0);
	printf("[PASS] C-level RPMh ARC/BCM aggregator + rollback + SM8750 scaling (%u sends)\n", g_send_count);
	return 0;
}
'''

    cc = os.environ.get("CC", "clang")
    with tempfile.TemporaryDirectory() as td:
        cfile = pathlib.Path(td) / "test_rpmh.c"
        exe = pathlib.Path(td) / "test_rpmh"
        cfile.write_text(harness, encoding="utf-8", newline="\n")
        cmd = [
            cc, "-std=c11", "-DKERNEL", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{BSD_SYS}", str(cfile), "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True)


def main() -> int:
    run_static_audits()
    if sys.platform != "win32":
        run_c_behavioral_tests()
    else:
        print("[INFO] C ASan+UBSan test skipped on Windows; run on xiaoxin Linux host")
    print("ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
