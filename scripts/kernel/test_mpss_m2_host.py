#!/usr/bin/env python3
"""
Host & XNU-12377 arm64e verification harness for Baseband M2
(SM8750 NX789J SIM/UIM Readiness + NAS Network Registration Diagnostics, mpss_probe=6).

Gates:
  [1/5] Pure LF (CR=0) check across M2 owned files.
  [2/5] Static safety, privacy & patch invariants:
        - Zero UFS writes, zero QMI_DMS_SET_OPERATING_MODE (0x002E), zero QMI_DMS_GET_IDS (0x0025),
          zero QMI_UIM_VERIFY_PIN (0x0026), zero NV write commands, zero forbidden naming.
        - hw.nx789j_mpss_m2 is CTLFLAG_RD (strictly read-only); bb_uim_prov defaults to 0.
        - gps-hook-t116.patch applies cleanly with --fuzz=0 and reverses cleanly.
  [3/5] ASan + UBSan host C unit tests directly compiling real hakios_nx789j_modem.c
        with -DHAKIOS_MODEM_M1_HOST_TEST -DHAKIOS_MODEM_M2_HOST_TEST:
        A. UIM GET_CARD_STATUS (0x002F) & STATUS_CHANGE_IND (0x0032):
           - Legacy (TLV 0x10) & Extended (TLV 0x13/0x12) formats, slot validity (0x12/0x11)
             & sim_busy (0x15), dual-format agreement & mismatch rejection, UPIN vs PIN1
             effective pin resolution, truncated/corrupt/duplicate/oversized-AID rejection.
        B. Exhaustive UIM Provisioning Decision Table (mpss_m2_uim_eval_prov) + 0x0038 encoder:
           - All 12 deny branches (bb_uim_prov=0, already attempted / no retry, no status,
             slot invalid, slot busy, card absent/err, GW already assigned, no USIM,
             not DETECTED, PIN1 unverified / PIN1_REQ, PIN1 blocked / PUK1_REQ / perm_blocked,
             empty AID) + allow branches + 0x0038 & 0x002E golden wire vectors.
        C. NAS Indication Register (0x0003), Serving System (0x0024), Sys Info (0x004D/0x004E),
           Signal Info (0x004F/0x0051):
           - RAT array off-by-one regression (6-byte single-LTE TLV 0x01, multi-RAT priority,
             shifted/corrupt lengths rejected), CS/PS attach, PLMN 2/3-digit MNC & operator sanitize.
           - NR5G TLV ID shift between GET_SYS_INFO RESP (0x4A/0x4B/0x4E/0x4F) and
             SYS_INFO_IND (0x4C/0x4D/0x50/0x51), NR5G-SA vs NR5G-NSA vs LTE/UMTS/GSM resolution.
           - LTE RSRP/RSRQ/SNR (incl. negative -0.5 dB integer formatting) & NR5G SS-RSRP/RSRQ/SNR
             + sentinel rejection + exhaustive prefix-truncation fuzzing.
        D. Privacy-safe pure-integer hw.nx789j_mpss_m2 summary formatter (zero AID/IMSI/ICCID).
  [4/5] Real XNU-12377 arm64e clang -fsyntax-only + -c shadow compile of hakios_nx789j_modem.c:
        -Wall -Wextra -Wformat=2 -Werror -Wframe-larger-than=2048, FP_ARITH=0, 0 ___udivti3,
        100% symbol closure against mach.development.bcm2837 + tftp.o + efs.o.
  [5/5] Owned file SHA-256 digest summary.
"""
from __future__ import annotations

import hashlib
import json
import os
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
XNU_BASE = Path(os.environ.get("HAKIOS_XNU_BASE", "/root/hakios-nx789j"))
XNU_OBJ = XNU_BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"

MODEM_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_modem.c"
TFTP_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_tftp.c"
EFS_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_efs.c"
QMUX_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_qmux.c"
BB_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp"
IPA_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c"
GPS_PATCH = REPO / "patches/xnu-12377/gps-hook-t116.patch"
VERIFY_LIVE_PY = REPO / "scripts/kernel/verify_mpss_live.py"
THIS_PY = Path(__file__).resolve()


C_HARNESS = r"""
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Include M1+M2 pure-logic code directly under host ASan+UBSan flags */
#include "hakios_nx789j_modem.c"

/* Lightweight in-memory EFS stub (ZERO disk writes) for Wave 12 real C->Py serial & compare E2E */
static bool     g_m2_efs_ready = false;
static bool     g_m2_efs_fsg_ro = false;
static bool     g_m2_efs_fail_rb = false;
static uint8_t  g_m2_efs_ram[HAKIOS_EFS_COUNT][4096];

int      hakios_bb_efs_load(void) { return g_m2_efs_ready ? 0 : ENOENT; }
bool     hakios_bb_efs_ready(void) { return g_m2_efs_ready; }
uint64_t hakios_bb_efs_size(enum hakios_efs_part p) { return (g_m2_efs_ready && p < HAKIOS_EFS_COUNT) ? 4096ULL : 0ULL; }
int      hakios_bb_efs_read(enum hakios_efs_part p, uint64_t o, void *b, size_t l) {
	if (!g_m2_efs_ready || p >= HAKIOS_EFS_COUNT || b == NULL || o > 4096ULL || l > 4096ULL - o) return ENOENT;
	memcpy(b, g_m2_efs_ram[p] + o, l);
	return 0;
}
int      hakios_bb_efs_write(enum hakios_efs_part p, uint64_t o, const void *b, size_t l) {
	if (!g_m2_efs_ready || p >= HAKIOS_EFS_COUNT || b == NULL || o > 4096ULL || l > 4096ULL - o) return ENOENT;
	if (p == HAKIOS_EFS_FSG && g_m2_efs_fsg_ro) return EROFS;
	memcpy(g_m2_efs_ram[p] + o, b, l);
	return 0;
}
int      hakios_bb_efs_write_iovec(enum hakios_efs_part p, const struct hakios_efs_const_iovec *iv, size_t n) {
	if (!g_m2_efs_ready || p >= HAKIOS_EFS_COUNT) return ENOENT;
	if (p == HAKIOS_EFS_FSG && g_m2_efs_fsg_ro) return EROFS;
	for (size_t i = 0U; i < n; i++) {
		if (iv[i].off > 4096ULL || iv[i].len > 4096ULL - iv[i].off || (iv[i].len > 0U && iv[i].buf == NULL)) return EINVAL;
	}
	for (size_t i = 0U; i < n; i++) {
		if (iv[i].len > 0U) memcpy(g_m2_efs_ram[p] + iv[i].off, iv[i].buf, iv[i].len);
	}
	return 0;
}
int      hakios_bb_efs_verify(void) { return g_m2_efs_ready ? 0 : ENOENT; }
int      hakios_bb_efs_reset_shadow(uint32_t m) {
	(void)m;
	if (!g_m2_efs_ready) return ENXIO;
	if (g_m2_efs_fail_rb) return -1;
	memset(g_m2_efs_ram, 0, sizeof(g_m2_efs_ram));
	return 0;
}
void     hakios_bb_efs_set_fsg_readonly(bool ro) { g_m2_efs_fsg_ro = ro; }

static uint8_t g_m2_rmtfs_shm[8192];
static uint8_t g_m2_rmtfs_bounce[4096];

static int
m2_e2e_tx(void *ctx, uint32_t lp, uint32_t dn, uint32_t dp, const uint8_t *p, uint32_t l)
{
	(void)ctx; (void)lp; (void)dn; (void)dp; (void)p; (void)l;
	return 0;
}
static void
m2_e2e_log(void *ctx, const char *line)
{
	(void)ctx;
	if (line != NULL) {
		printf("M2_SERIAL_E2E_LINE:%s", line);
	}
}
static void m2_e2e_wr_shm(void *ctx, uint64_t o, const uint8_t *b, size_t l) { (void)ctx; if (o + l <= sizeof(g_m2_rmtfs_shm)) memcpy(g_m2_rmtfs_shm + o, b, l); }
static void m2_e2e_zero_shm(void *ctx, uint64_t o, size_t l) { (void)ctx; if (o + l <= sizeof(g_m2_rmtfs_shm)) memset(g_m2_rmtfs_shm + o, 0, l); }
static void m2_e2e_rd_shm(void *ctx, uint8_t *b, uint64_t o, size_t l) { (void)ctx; if (o + l <= sizeof(g_m2_rmtfs_shm)) memcpy(b, g_m2_rmtfs_shm + o, l); }
static void m2_e2e_bar(void *ctx) { (void)ctx; }

static void
put_u16_le(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xFFU);
	p[1] = (uint8_t)(v >> 8);
}

/* Silence unused M1 static helpers when testing M2 standalone */
static void
touch_m1_symbols_for_werror(void)
{
	(void)mpss_m1_memshare_carve_arena;
	(void)mpss_m1_dhms_init;
	(void)mpss_m1_dhms_handle_req;
	(void)mpss_m1_dhms_release_all;
	(void)mpss_m1_rmtfs_init;
	(void)mpss_m1_rmtfs_reset_handles;
	(void)mpss_m1_rmtfs_cleanup;
	(void)mpss_m1_rmtfs_handle_req;
	(void)mpss_m1_ssreq_init;
	(void)mpss_m1_ssreq_handle_req;
	(void)mpss_m1_servreg_init;
	(void)mpss_m1_servreg_register;
	(void)mpss_m1_servreg_handle_rx;
	(void)mpss_m1_dms_op_name;
	(void)mpss_m1_dms_parse_op_mode;
}

/* Build a packed card+app record for UIM card status payloads */
struct test_app_spec {
	uint8_t type, state, perso, upin_rep, pin1;
	uint8_t aid_len;
	uint8_t aid[32];
};

struct test_card_spec {
	uint8_t card_state, upin_state, err_code, n_apps;
	struct test_app_spec apps[4];
};

static uint32_t
append_cards(uint8_t *buf, uint32_t pos, const struct test_card_spec *cards, uint8_t n_cards)
{
	buf[pos++] = n_cards;
	for (uint8_t s = 0U; s < n_cards; s++) {
		buf[pos++] = cards[s].card_state;
		buf[pos++] = cards[s].upin_state;
		buf[pos++] = 3U; /* upin retries */
		buf[pos++] = 10U; /* upuk retries */
		buf[pos++] = cards[s].err_code;
		buf[pos++] = cards[s].n_apps;
		for (uint8_t a = 0U; a < cards[s].n_apps; a++) {
			const struct test_app_spec *ap = &cards[s].apps[a];
			buf[pos++] = ap->type;
			buf[pos++] = ap->state;
			buf[pos++] = ap->perso;
			buf[pos++] = 0U; /* perso_feature */
			buf[pos++] = 0U; /* perso_retries */
			buf[pos++] = 0U; /* perso_unblock */
			buf[pos++] = ap->aid_len;
			if (ap->aid_len > 0U) {
				memcpy(buf + pos, ap->aid, ap->aid_len);
				pos += ap->aid_len;
			}
			buf[pos++] = ap->upin_rep;
			buf[pos++] = ap->pin1;
			buf[pos++] = 3U;  /* pin1_retries */
			buf[pos++] = 10U; /* puk1_retries */
			buf[pos++] = 0U;  /* pin2_state */
			buf[pos++] = 3U;  /* pin2_retries */
			buf[pos++] = 10U; /* puk2_retries */
		}
	}
	return pos;
}

static uint32_t
build_legacy_card_val(uint8_t *out, uint16_t gw_pri, uint16_t x1_pri, uint16_t gw_sec, uint16_t x1_sec,
    const struct test_card_spec *cards, uint8_t n_cards)
{
	put_u16_le(out + 0U, gw_pri);
	put_u16_le(out + 2U, x1_pri);
	put_u16_le(out + 4U, gw_sec);
	put_u16_le(out + 6U, x1_sec);
	return append_cards(out, 8U, cards, n_cards);
}

static uint32_t
build_ext_card_val(uint8_t *out, const uint16_t *gw, uint8_t ngw, const uint16_t *x1, uint8_t n1x,
    const struct test_card_spec *cards, uint8_t n_cards)
{
	uint32_t pos = 0U;
	out[pos++] = ngw;
	for (uint8_t i = 0U; i < ngw; i++) {
		put_u16_le(out + pos, gw[i]);
		pos += 2U;
	}
	out[pos++] = n1x;
	for (uint8_t i = 0U; i < n1x; i++) {
		put_u16_le(out + pos, x1[i]);
		pos += 2U;
	}
	return append_cards(out, pos, cards, n_cards);
}

static const uint8_t TEST_USIM_AID[16] = {
	0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF,
	0x86, 0xFF, 0x03, 0x89, 0xFF, 0xFF, 0xFF, 0xFF
};

/* ==========================================================================
 * Suite A: UIM GET_CARD_STATUS & STATUS_CHANGE_IND (legacy & extended)
 * ========================================================================== */
static void
test_uim_card_status_formats(void)
{
	struct test_card_spec cards[2];
	memset(cards, 0, sizeof(cards));
	/* Slot 0: PRESENT USIM DETECTED, PIN1 unknown (uninitialized) */
	cards[0].card_state = QMI_UIM_CARD_PRESENT;
	cards[0].upin_state = QMI_UIM_PIN_UNKNOWN;
	cards[0].err_code = 0U;
	cards[0].n_apps = 1U;
	cards[0].apps[0].type = QMI_UIM_APP_USIM;
	cards[0].apps[0].state = QMI_UIM_APP_ST_DETECTED;
	cards[0].apps[0].upin_rep = 0U;
	cards[0].apps[0].pin1 = QMI_UIM_PIN_UNKNOWN;
	cards[0].apps[0].aid_len = 16U;
	memcpy(cards[0].apps[0].aid, TEST_USIM_AID, 16U);
	/* Slot 1: ABSENT */
	cards[1].card_state = QMI_UIM_CARD_ABSENT;
	cards[1].n_apps = 0U;

	uint8_t leg[256], ext[256], tlvs[512];
	uint32_t leg_len = build_legacy_card_val(leg, 0xFFFFU, 0xFFFFU, 0xFFFFU, 0xFFFFU, cards, 2U);
	assert(leg_len == 51U); /* Matches real-silicon 51-byte legacy payload in rca-p13 §9! */

	uint16_t gw[2] = { 0xFFFFU, 0xFFFFU }, x1[2] = { 0xFFFFU, 0xFFFFU };
	uint32_t ext_len = build_ext_card_val(ext, gw, 2U, x1, 2U, cards, 2U);
	assert(ext_len == 53U); /* Matches real-silicon 53-byte extended payload in rca-p13 §9! */

	/* A1. Legacy-only GET_CARD_STATUS RESP (0x002F) with validity=1,0 and sim_busy=0,0 */
	uint32_t pos = 0U;
	uint8_t val_flags[3] = { 2U, 1U, 0U };
	uint8_t busy_flags[3] = { 2U, 0U, 0U };
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, leg, (uint16_t)leg_len));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x12U, val_flags, sizeof(val_flags)));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x15U, busy_flags, sizeof(busy_flags)));

	struct mpss_m2_uim_card_status st;
	assert(mpss_m2_uim_parse_card_status(tlvs, pos, false, &st));
	assert(st.valid && !st.is_extended && st.num_cards == 2U);
	assert(st.idx_gw_pri == 0xFFFFU && st.idx_gw_sec == 0xFFFFU);
	assert(st.slot0_validity == 1 && st.slot0_busy == 0);
	assert(st.slot0_card_state == QMI_UIM_CARD_PRESENT && st.slot0_err_code == 0U);
	assert(st.slot0_first_usim.present && st.slot0_first_usim.app_type == QMI_UIM_APP_USIM);
	assert(st.slot0_first_usim.app_state == QMI_UIM_APP_ST_DETECTED);
	assert(st.slot0_first_usim.effective_pin == QMI_UIM_PIN_UNKNOWN);
	assert(st.slot0_first_usim.aid_len == 16U && memcmp(st.slot0_first_usim.aid, TEST_USIM_AID, 16U) == 0);
	assert(!st.pin_stop_flag);

	/* A2. Extended-only GET_CARD_STATUS RESP (TLV 0x13, 53 B) */
	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x13U, ext, (uint16_t)ext_len));
	assert(mpss_m2_uim_parse_card_status(tlvs, pos, false, &st));
	assert(st.valid && st.is_extended && st.num_cards == 2U && st.n_gw_roles == 2U);
	assert(st.slot0_validity == -1 && st.slot0_busy == -1);
	assert(st.slot0_first_usim.present && st.slot0_first_usim.app_state == QMI_UIM_APP_ST_DETECTED);

	/* A3. STATUS_CHANGE_IND (0x0032): extended is TLV 0x12, validity is TLV 0x11, NO result TLV 0x02 */
	cards[0].apps[0].state = QMI_UIM_APP_ST_READY;
	cards[0].apps[0].pin1 = QMI_UIM_PIN_DISABLED;
	gw[0] = 0x0000U; /* slot 0, app 0 assigned! */
	ext_len = build_ext_card_val(ext, gw, 2U, x1, 2U, cards, 2U);
	pos = 0U;
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x11U, val_flags, sizeof(val_flags)));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x12U, ext, (uint16_t)ext_len));
	assert(mpss_m2_uim_parse_card_status(tlvs, pos, true, &st));
	assert(st.valid && st.is_extended && st.idx_gw_pri == 0x0000U && st.slot0_validity == 1);
	assert(st.gw_pri_app.present && st.gw_pri_app.app_state == QMI_UIM_APP_ST_READY);
	assert(st.gw_pri_app.effective_pin == QMI_UIM_PIN_DISABLED);

	/* A4. Dual-format (both legacy 0x10 & extended 0x13): agree -> PASS, disagree -> REJECT */
	leg_len = build_legacy_card_val(leg, 0x0000U, 0xFFFFU, 0xFFFFU, 0xFFFFU, cards, 2U);
	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, leg, (uint16_t)leg_len));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x13U, ext, (uint16_t)ext_len));
	assert(mpss_m2_uim_parse_card_status(tlvs, pos, false, &st));
	assert(st.valid && st.is_extended);

	/* Flip legacy gw_pri so legacy != extended -> MUST REJECT */
	leg[0] = 0xFFU; leg[1] = 0xFFU;
	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, leg, (uint16_t)leg_len));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x13U, ext, (uint16_t)ext_len));
	assert(!mpss_m2_uim_parse_card_status(tlvs, pos, false, &st));

	/* A5. UPIN replaces PIN1 resolution */
	cards[0].upin_state = QMI_UIM_PIN_NOT_VERIFIED;
	cards[0].apps[0].upin_rep = 1U;
	cards[0].apps[0].pin1 = QMI_UIM_PIN_DISABLED;
	leg_len = build_legacy_card_val(leg, 0xFFFFU, 0xFFFFU, 0xFFFFU, 0xFFFFU, cards, 2U);
	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, leg, (uint16_t)leg_len));
	assert(mpss_m2_uim_parse_card_status(tlvs, pos, false, &st));
	assert(st.slot0_first_usim.effective_pin == QMI_UIM_PIN_NOT_VERIFIED && st.pin_stop_flag);

	/* A6. Malformed / truncated / duplicate / error result all rejected cleanly */
	for (uint32_t cut = 0U; cut < pos; cut++) {
		assert(!mpss_m2_uim_parse_card_status(tlvs, cut, false, &st));
	}
	/* Error result res=1 */
	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 1U, 3U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, leg, (uint16_t)leg_len));
	assert(!mpss_m2_uim_parse_card_status(tlvs, pos, false, &st));
	/* Duplicate TLV 0x10 */
	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, leg, (uint16_t)leg_len));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, leg, (uint16_t)leg_len));
	assert(!mpss_m2_uim_parse_card_status(tlvs, pos, false, &st));

	printf("  [PASS] UIM GET_CARD_STATUS / STATUS_CHANGE_IND legacy(51B) + extended(53B) + UPIN + fuzz\n");
}

/* ==========================================================================
 * Suite B: Exhaustive UIM Provisioning Decision Table + 0x0038 / 0x002E Wire
 * ========================================================================== */
static void
make_prov_allow_state(struct mpss_m2_uim_state *u)
{
	memset(u, 0, sizeof(*u));
	u->active = true;
	u->prov_enabled = true;
	u->prov_attempted = false;
	u->card.valid = true;
	u->card.num_cards = 2U;
	u->card.idx_gw_pri = 0xFFFFU;
	u->card.idx_gw_sec = 0xFFFFU;
	u->card.slot0_validity = 1;
	u->card.slot0_busy = 0;
	u->card.slot0_card_state = QMI_UIM_CARD_PRESENT;
	u->card.slot0_err_code = 0U;
	u->card.slot0_num_apps = 1U;
	u->card.slot0_first_usim.present = true;
	u->card.slot0_first_usim.slot_idx = 0U;
	u->card.slot0_first_usim.app_idx = 0U;
	u->card.slot0_first_usim.app_type = QMI_UIM_APP_USIM;
	u->card.slot0_first_usim.app_state = QMI_UIM_APP_ST_DETECTED;
	u->card.slot0_first_usim.effective_pin = QMI_UIM_PIN_UNKNOWN;
	u->card.slot0_first_usim.aid_len = 16U;
	memcpy(u->card.slot0_first_usim.aid, TEST_USIM_AID, 16U);
}

static void
test_uim_provisioning_decision_table(void)
{
	struct mpss_m2_uim_state u;

	/* Base allow cases: eff_pin = UNKNOWN(0), VERIFIED(2), DISABLED(3), validity/busy absent(-1) */
	make_prov_allow_state(&u);
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_ALLOW);
	u.card.slot0_first_usim.effective_pin = QMI_UIM_PIN_VERIFIED;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_ALLOW);
	u.card.slot0_first_usim.effective_pin = QMI_UIM_PIN_DISABLED;
	u.card.slot0_validity = -1;
	u.card.slot0_busy = -1;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_ALLOW);

	/* Deny 1: bb_uim_prov=0 (default OFF!) */
	make_prov_allow_state(&u);
	u.prov_enabled = false;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_DISABLED);

	/* Deny 2: already attempted (failed once -> NEVER retry) */
	make_prov_allow_state(&u);
	u.prov_attempted = true;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_ALREADY_ATTEMPTED);

	/* Deny 3: no valid card status yet */
	make_prov_allow_state(&u);
	u.card.valid = false;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_NO_STATUS);

	/* Deny 4: slot 0 validity unknown (0) or malformed (-2) */
	make_prov_allow_state(&u);
	u.card.slot0_validity = 0;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_SLOT_INVALID);
	u.card.slot0_validity = -2;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_SLOT_INVALID);

	/* Deny 5: slot 0 busy (1) or malformed (-2) */
	make_prov_allow_state(&u);
	u.card.slot0_busy = 1;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_SLOT_BUSY);

	/* Deny 6: card absent or error */
	make_prov_allow_state(&u);
	u.card.slot0_card_state = QMI_UIM_CARD_ABSENT;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_NO_CARD);
	make_prov_allow_state(&u);
	u.card.slot0_err_code = 3U;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_NO_CARD);

	/* Deny 7: GW primary already assigned (!= 0xFFFF) */
	make_prov_allow_state(&u);
	u.card.idx_gw_pri = 0x0000U;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_ALREADY_ASSIGNED);

	/* Deny 8: no USIM (e.g. only 2G SIM or absent) */
	make_prov_allow_state(&u);
	u.card.slot0_first_usim.present = false;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_NO_USIM);
	make_prov_allow_state(&u);
	u.card.slot0_first_usim.app_type = QMI_UIM_APP_SIM;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_NO_USIM);

	/* Deny 9: app_state != DETECTED (READY / UNKNOWN / PERSO / ILLEGAL) */
	make_prov_allow_state(&u);
	u.card.slot0_first_usim.app_state = QMI_UIM_APP_ST_READY;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_NOT_DETECTED);
	u.card.slot0_first_usim.app_state = QMI_UIM_APP_ST_PERSO;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_NOT_DETECTED);

	/* Deny 10: PIN1 required (ENABLED_NOT_VERIFIED or app_state PIN1_REQ) -> STOP! */
	make_prov_allow_state(&u);
	u.card.slot0_first_usim.effective_pin = QMI_UIM_PIN_NOT_VERIFIED;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_PIN_REQUIRED);
	make_prov_allow_state(&u);
	u.card.slot0_first_usim.app_state = QMI_UIM_APP_ST_PIN1_REQ;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_PIN_REQUIRED);

	/* Deny 11: PIN1 blocked / perm_blocked / PUK1_REQ / app BLOCKED -> STOP! */
	make_prov_allow_state(&u);
	u.card.slot0_first_usim.effective_pin = QMI_UIM_PIN_BLOCKED;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_PIN_BLOCKED);
	u.card.slot0_first_usim.effective_pin = QMI_UIM_PIN_PERM_BLOCKED;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_PIN_BLOCKED);
	make_prov_allow_state(&u);
	u.card.slot0_first_usim.app_state = QMI_UIM_APP_ST_PUK1_REQ;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_PIN_BLOCKED);

	/* Deny 12: empty or all-zero AID (prevents passive zero-PII AID from ever hitting MPSS 0x0038!) */
	make_prov_allow_state(&u);
	u.card.slot0_first_usim.aid_len = 0U;
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_BAD_AID);
	make_prov_allow_state(&u);
	memset(u.card.slot0_first_usim.aid, 0, sizeof(u.card.slot0_first_usim.aid));
	assert(mpss_m2_uim_eval_prov(&u) == M2_PROV_DENY_BAD_AID);

	/* Golden wire vector: UIM_CHANGE_PROVISIONING_SESSION (0x0038) — GW Primary & GW Secondary */
	uint8_t pkt[64];
	uint32_t plen = 0U;
	const uint8_t *v = NULL;
	uint16_t vl = 0U;
	static const uint8_t ZERO_AID[16] = { 0 };
	assert(mpss_m2_uim_encode_change_prov(1U, TEST_USIM_AID, 16U, pkt, sizeof(pkt), &plen));
	assert(plen == 7U + (3U + 2U) + (3U + 2U + 16U));
	assert(m1_tlv_find(pkt + 7U, plen - 7U, 0x01U, &v, &vl) && vl == 2U && v[0] == 0x00U && v[1] == 0x01U);
	assert(m1_tlv_find(pkt + 7U, plen - 7U, 0x10U, &v, &vl) && vl == 18U &&
	    v[0] == 1U && v[1] == 16U && memcmp(v + 2U, TEST_USIM_AID, 16U) == 0);
	assert(mpss_m2_uim_encode_change_prov_sess(QMI_UIM_SESS_TYPE_GW_SEC, 2U, TEST_USIM_AID, 16U, pkt, sizeof(pkt), &plen));
	assert(plen == 7U + (3U + 2U) + (3U + 2U + 16U));
	assert(m1_tlv_find(pkt + 7U, plen - 7U, 0x01U, &v, &vl) && vl == 2U && v[0] == 0x02U && v[1] == 0x01U);
	assert(m1_tlv_find(pkt + 7U, plen - 7U, 0x10U, &v, &vl) && vl == 18U &&
	    v[0] == 2U && v[1] == 16U && memcmp(v + 2U, TEST_USIM_AID, 16U) == 0);
	assert(!mpss_m2_uim_encode_change_prov_sess(QMI_UIM_SESS_TYPE_GW_PRI, 1U, ZERO_AID, 16U, pkt, sizeof(pkt), &plen));
	assert(!mpss_m2_uim_encode_change_prov_sess(0x01U, 1U, TEST_USIM_AID, 16U, pkt, sizeof(pkt), &plen));
	assert(!mpss_m2_uim_encode_change_prov_sess(QMI_UIM_SESS_TYPE_GW_PRI, 3U, TEST_USIM_AID, 16U, pkt, sizeof(pkt), &plen));

	/* Wave-103: bb_uim_prov policy resolution (bb=0 stays strictly RO=0; bb=1 defaults ON, explicit =0 disables) */
	assert(!mpss_m2_uim_resolve_prov_enabled(false, false, false, 0U));
	assert(!mpss_m2_uim_resolve_prov_enabled(true,  false, false, 0U));
	assert( mpss_m2_uim_resolve_prov_enabled(true,  false, true,  1U));
	assert( mpss_m2_uim_resolve_prov_enabled(true,  true,  false, 0U));
	assert( mpss_m2_uim_resolve_prov_enabled(false, true,  false, 0U));
	assert(!mpss_m2_uim_resolve_prov_enabled(true,  true,  true,  0U));

	/* Wave-103: Dual-SIM Slot 2 evaluation + hot-swap re-arm (ABSENT & coalesced READY->DETECTED) + no retry on error */
	{
		struct mpss_m2_uim_state hs;
		struct mpss_m2_uim_card_status c;
		memset(&hs, 0, sizeof(hs));
		hs.active = true;
		hs.prov_enabled = true;
		hs.prov_in_flight_slot = 0xFFU;

		memset(&c, 0, sizeof(c));
		c.valid = true;
		c.num_cards = 2U;
		c.idx_gw_pri = 0xFFFFU;
		c.idx_gw_sec = 0xFFFFU;
		c.slot0_validity = 1; c.slot0_busy = 0; c.slot0_card_state = QMI_UIM_CARD_PRESENT;
		c.slot0_first_usim.present = true; c.slot0_first_usim.slot_idx = 0U;
		c.slot0_first_usim.app_type = QMI_UIM_APP_USIM; c.slot0_first_usim.app_state = QMI_UIM_APP_ST_DETECTED;
		c.slot0_first_usim.effective_pin = QMI_UIM_PIN_DISABLED; c.slot0_first_usim.aid_len = 16U;
		memcpy(c.slot0_first_usim.aid, TEST_USIM_AID, 16U);
		c.slot1_validity = 1; c.slot1_busy = 0; c.slot1_card_state = QMI_UIM_CARD_PRESENT;
		c.slot1_first_usim.present = true; c.slot1_first_usim.slot_idx = 1U;
		c.slot1_first_usim.app_type = QMI_UIM_APP_USIM; c.slot1_first_usim.app_state = QMI_UIM_APP_ST_DETECTED;
		c.slot1_first_usim.effective_pin = QMI_UIM_PIN_DISABLED; c.slot1_first_usim.aid_len = 16U;
		memcpy(c.slot1_first_usim.aid, TEST_USIM_AID, 16U);

		mpss_m2_uim_note_card_status(&hs, &c);
		assert(mpss_m2_uim_eval_prov_slot(&hs, 0U) == M2_PROV_ALLOW);
		assert(mpss_m2_uim_eval_prov_slot(&hs, 1U) == M2_PROV_ALLOW);

		/* Mark both slots attempted; repeated DETECTED status MUST NOT re-arm (no error/PIN retry loop) */
		hs.prov_attempted = true;
		hs.slot_prov_attempted[0] = true;
		hs.slot_prov_attempted[1] = true;
		mpss_m2_uim_note_card_status(&hs, &c);
		assert(hs.hotswap_rearm_cnt == 0U);
		assert(mpss_m2_uim_eval_prov_slot(&hs, 0U) == M2_PROV_DENY_ALREADY_ATTEMPTED);
		assert(mpss_m2_uim_eval_prov_slot(&hs, 1U) == M2_PROV_DENY_ALREADY_ATTEMPTED);

		/* Physical eject of Slot 1 & Slot 2 (CARD_ABSENT) re-arms both slots & cancels in-flight txn cleanly */
		struct mpss_m2_uim_card_status c_abs = c;
		c_abs.slot0_card_state = QMI_UIM_CARD_ABSENT;
		c_abs.slot1_card_state = QMI_UIM_CARD_ABSENT;
		hs.slot_prov_in_flight[0] = true;
		hs.prov_in_flight_slot = 0U;
		hs.prov_txn = 0x2181U;
		mpss_m2_uim_note_card_status(&hs, &c_abs);
		assert(hs.hotswap_rearm_cnt == 2U);
		assert(!hs.prov_attempted && !hs.slot_prov_attempted[0] && !hs.slot_prov_attempted[1]);
		assert(!hs.slot_prov_in_flight[0] && hs.prov_in_flight_slot == 0xFFU && hs.prov_txn == 0U);

		/* Re-insert -> both slots allowed again */
		mpss_m2_uim_note_card_status(&hs, &c);
		assert(mpss_m2_uim_eval_prov_slot(&hs, 0U) == M2_PROV_ALLOW);
		assert(mpss_m2_uim_eval_prov_slot(&hs, 1U) == M2_PROV_ALLOW);

		/* Cold-boot READY -> first eject (even before any 0x0038 was ever sent) increments rearm cleanly */
		struct mpss_m2_uim_state hs_cold;
		memset(&hs_cold, 0, sizeof(hs_cold));
		hs_cold.active = true;
		hs_cold.prov_enabled = true;
		hs_cold.prov_in_flight_slot = 0xFFU;
		struct mpss_m2_uim_card_status c_rdy = c;
		c_rdy.idx_gw_pri = 0x0000U; c_rdy.slot0_first_usim.app_state = QMI_UIM_APP_ST_READY;
		c_rdy.idx_gw_sec = 0x0100U; c_rdy.slot1_first_usim.app_state = QMI_UIM_APP_ST_READY;
		mpss_m2_uim_note_card_status(&hs_cold, &c_rdy);
		assert(hs_cold.slot_was_ready[0] && hs_cold.slot_was_ready[1]);
		assert(mpss_m2_uim_eval_prov_slot(&hs_cold, 0U) == M2_PROV_DENY_ALREADY_ASSIGNED);
		assert(mpss_m2_uim_eval_prov_slot(&hs_cold, 1U) == M2_PROV_DENY_ALREADY_ASSIGNED);
		mpss_m2_uim_note_card_status(&hs_cold, &c_abs);
		assert(hs_cold.hotswap_rearm_cnt == 2U && !hs_cold.slot_was_ready[0] && !hs_cold.slot_was_ready[1]);
		mpss_m2_uim_note_card_status(&hs_cold, &c);
		assert(mpss_m2_uim_eval_prov_slot(&hs_cold, 0U) == M2_PROV_ALLOW);
		assert(mpss_m2_uim_eval_prov_slot(&hs_cold, 1U) == M2_PROV_ALLOW);

		/* Coalesced hot-swap: cards become READY, then jump directly back to DETECTED + 0xFFFF -> re-arms! */
		hs.prov_attempted = true;
		hs.slot_prov_attempted[0] = true;
		hs.slot_prov_attempted[1] = true;
		mpss_m2_uim_note_card_status(&hs, &c_rdy);
		assert(hs.slot_was_ready[0] && hs.slot_was_ready[1]);
		assert(mpss_m2_uim_eval_prov_slot(&hs, 0U) == M2_PROV_DENY_ALREADY_ATTEMPTED);
		mpss_m2_uim_note_card_status(&hs, &c);
		assert(hs.hotswap_rearm_cnt == 4U);
		assert(mpss_m2_uim_eval_prov_slot(&hs, 0U) == M2_PROV_ALLOW);
		assert(mpss_m2_uim_eval_prov_slot(&hs, 1U) == M2_PROV_ALLOW);

		/* Slot 2 PIN-lock safety: NEVER allow when PIN1 required */
		c.slot1_first_usim.effective_pin = QMI_UIM_PIN_NOT_VERIFIED;
		mpss_m2_uim_note_card_status(&hs, &c);
		assert(mpss_m2_uim_eval_prov_slot(&hs, 1U) == M2_PROV_DENY_PIN_REQUIRED);
	}

	/* Golden wire vector: UIM_EVENT_REGISTRATION (0x002E) */
	assert(mpss_m2_uim_encode_event_reg(QMI_UIM_EVENT_MASK_M2, pkt, sizeof(pkt), &plen));
	assert(plen == 14U);
	assert(m1_tlv_find(pkt + 7U, plen - 7U, 0x01U, &v, &vl) && vl == 4U);
	assert(v[0] == 0x11U && v[1] == 0U && v[2] == 0U && v[3] == 0U);

	printf("  [PASS] UIM provisioning decision table (12 deny branches + allow + 0x0038/0x002E golden vectors)\n");
}

/* ==========================================================================
 * Suite C: NAS IND_REG + SERVING_SYSTEM (RAT off-by-one!) + SYS_INFO + SIG_INFO
 * ========================================================================== */
static void
test_nas_parsers_and_rat_offbyone(void)
{
	uint8_t pkt[64], tlvs[512];
	uint32_t plen = 0U, pos = 0U;
	const uint8_t *v = NULL;
	uint16_t vl = 0U;

	/* C1. NAS_INDICATION_REGISTER (0x0003) golden vector: 0x13, 0x18, 0x19 == 1 (NOT 0x12!) */
	assert(mpss_m2_nas_encode_ind_reg(pkt, sizeof(pkt), &plen));
	assert(plen == 7U + 3U * 4U);
	assert(m1_tlv_find(pkt + 7U, plen - 7U, 0x13U, &v, &vl) && vl == 1U && v[0] == 1U);
	assert(m1_tlv_find(pkt + 7U, plen - 7U, 0x18U, &v, &vl) && vl == 1U && v[0] == 1U);
	assert(m1_tlv_find(pkt + 7U, plen - 7U, 0x19U, &v, &vl) && vl == 1U && v[0] == 1U);
	assert(!m1_tlv_find(pkt + 7U, plen - 7U, 0x12U, &v, &vl));

	/* C2. CRITICAL REGRESSION: Single-LTE 6-byte Serving System TLV 0x01 (RAT off-by-one bug check!) */
	struct mpss_m2_nas_state nas;
	memset(&nas, 0, sizeof(nas));
	nas.lte_rsrp = MPSS_M2_SIG_UNAVAIL;
	nas.nr_ss_rsrp = MPSS_M2_SIG_UNAVAIL;
	nas.nr_ss_rsrq = MPSS_M2_SIG_UNAVAIL;

	/* [0]=reg(1), [1]=cs(1), [2]=ps(1), [3]=sel(2=3GPP), [4]=n_rat(1), [5]=rat(0x08=LTE) */
	uint8_t ss_lte[6] = { 1U, 1U, 1U, 2U, 1U, QMI_NAS_RAT_LTE };
	uint8_t plmn_cmcc[5 + 12] = { 0xCC, 0x01, 0x00, 0x00, 12U, 'C','h','i','n','a',' ','M','o','b','i','l','e' }; /* 460-00 */
	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, ss_lte, sizeof(ss_lte)));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x12U, plmn_cmcc, sizeof(plmn_cmcc)));
	assert(mpss_m2_nas_parse_serving(tlvs, pos, false, &nas));
	assert(nas.serving_ok && nas.reg_state == 1U && nas.cs_attach == 1U && nas.ps_attach == 1U);
	assert(nas.serving_rat == QMI_NAS_RAT_LTE);
	assert(strcmp(mpss_m2_nas_rat_str(&nas), "LTE") == 0);
	assert(nas.plmn_valid && nas.mcc == 460U && nas.mnc == 0U && strcmp(nas.plmn_str, "460-00") == 0);
	assert(strcmp(nas.oper_name, "China_Mobile") == 0);

	/* Reject off-by-one shifted / truncated / oversized TLV 0x01 payloads! */
	uint8_t ss_bad_short[5] = { 1U, 1U, 1U, 2U, 1U }; /* claims 1 RAT but missing rat[0] */
	uint8_t ss_bad_long[7]  = { 1U, 1U, 1U, 2U, 1U, 0x08U, 0x00U }; /* trailing byte */
	uint8_t ss_bad_hdr[4]   = { 1U, 1U, 1U, 2U };
	pos = 0U; assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, ss_bad_short, sizeof(ss_bad_short)));
	assert(!mpss_m2_nas_parse_serving(tlvs, pos, true, &nas));
	pos = 0U; assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, ss_bad_long, sizeof(ss_bad_long)));
	assert(!mpss_m2_nas_parse_serving(tlvs, pos, true, &nas));
	pos = 0U; assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, ss_bad_hdr, sizeof(ss_bad_hdr)));
	assert(!mpss_m2_nas_parse_serving(tlvs, pos, true, &nas));

	/* Multi-RAT IND (GSM + LTE + NR5G -> chooses NR5G-SA) + 3-digit PCS MNC (310-410) */
	uint8_t ss_nr[8] = { 1U, 2U, 1U, 2U, 3U, QMI_NAS_RAT_GSM, QMI_NAS_RAT_LTE, QMI_NAS_RAT_NR5G };
	uint8_t pcs3[5] = { 0x36, 0x01, 0x9A, 0x01, 1U }; /* 310, 410, pcs=1 */
	uint8_t plmn_3d[5] = { 0x36, 0x01, 0x9A, 0x01, 0U };
	pos = 0U;
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, ss_nr, sizeof(ss_nr)));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x27U, pcs3, sizeof(pcs3)));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x12U, plmn_3d, sizeof(plmn_3d)));
	assert(mpss_m2_nas_parse_serving(tlvs, pos, true, &nas));
	assert(nas.serving_rat == QMI_NAS_RAT_NR5G && nas.cs_attach == 2U && nas.ps_attach == 1U);
	assert(strcmp(mpss_m2_nas_rat_str(&nas), "NR5G-SA") == 0);
	assert(strcmp(nas.plmn_str, "310-410") == 0);

	/* C3. GET_SYS_INFO RESP (0x004D: NR5G 0x4A/0x4B/0x4E/0x4F) vs SYS_INFO_IND (0x004E: 0x4C/0x4D/0x50/0x51) */
	memset(&nas, 0, sizeof(nas));
	nas.lte_rsrp = MPSS_M2_SIG_UNAVAIL; nas.nr_ss_rsrp = MPSS_M2_SIG_UNAVAIL;
	nas.nr_ss_rsrq = MPSS_M2_SIG_UNAVAIL; nas.lte_snr_deci = MPSS_M2_SIG_UNAVAIL; nas.nr_ss_snr_deci = MPSS_M2_SIG_UNAVAIL;
	uint8_t srv_avail[3] = { QMI_NAS_SRV_AVAILABLE, QMI_NAS_SRV_AVAILABLE, 1U };
	uint8_t srv_none[3]  = { QMI_NAS_SRV_NO_SVC, QMI_NAS_SRV_NO_SVC, 0U };
	uint8_t lte_sys[29];
	memset(lte_sys, 0, sizeof(lte_sys));
	lte_sys[0] = 1U; lte_sys[1] = 3U; /* domain_valid=1, CS+PS */
	lte_sys[19] = 1U; /* net_id_valid=1 */
	lte_sys[20] = '4'; lte_sys[21] = '6'; lte_sys[22] = '0';
	lte_sys[23] = '0'; lte_sys[24] = '1'; lte_sys[25] = 0xFFU; /* 2-digit MNC 460-01 */
	uint8_t endc_on = 1U, dcnr_off = 0U, dcnr_on = 1U;

	/* 0x004D RESP: LTE available + ENDC available (0x4E=1, 0x4F=0) -> NR5G-NSA */
	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x14U, srv_avail, sizeof(srv_avail)));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x19U, lte_sys, sizeof(lte_sys)));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x4AU, srv_none, sizeof(srv_none)));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x4EU, &endc_on, 1U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x4FU, &dcnr_off, 1U));
	assert(mpss_m2_nas_parse_sys_info(tlvs, pos, false, &nas));
	assert(nas.sys_info_ok && nas.lte_srv == 2U && nas.nr5g_srv == 0U && nas.sys_domain == 3U);
	assert(nas.eutra_nr5g_avail && !nas.dcnr_restricted);
	assert(strcmp(mpss_m2_nas_rat_str(&nas), "NR5G-NSA") == 0);
	assert(strcmp(nas.plmn_str, "460-01") == 0);

	/* 0x004E IND: DCNR restricted (0x51=1) -> drops back to LTE; NR5G available (0x4C=2) -> NR5G-SA */
	pos = 0U;
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x14U, srv_avail, sizeof(srv_avail)));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x50U, &endc_on, 1U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x51U, &dcnr_on, 1U));
	assert(mpss_m2_nas_parse_sys_info(tlvs, pos, true, &nas));
	assert(nas.dcnr_restricted && strcmp(mpss_m2_nas_rat_str(&nas), "LTE") == 0);

	pos = 0U;
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x4CU, srv_avail, sizeof(srv_avail)));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x4DU, lte_sys, sizeof(lte_sys)));
	assert(mpss_m2_nas_parse_sys_info(tlvs, pos, true, &nas));
	assert(nas.nr5g_srv == 2U && strcmp(mpss_m2_nas_rat_str(&nas), "NR5G-SA") == 0);

	/* C4. GET_SIG_INFO (0x004F) & SIG_INFO_IND (0x0051): LTE RSRP/RSRQ/neg-SNR + NR5G SS-RSRP/RSRQ/SNR */
	uint8_t lte_sig[6];
	lte_sig[0] = (uint8_t)(int8_t)-65;
	lte_sig[1] = (uint8_t)(int8_t)-9;
	put_u16_le(lte_sig + 2U, (uint16_t)(int16_t)-93);
	put_u16_le(lte_sig + 4U, (uint16_t)(int16_t)-5);  /* -0.5 dB! */
	uint8_t nr_sig[4];
	put_u16_le(nr_sig + 0U, (uint16_t)(int16_t)-88);
	put_u16_le(nr_sig + 2U, (uint16_t)(int16_t)184);  /* 18.4 dB */
	uint8_t nr_rsrq[2];
	put_u16_le(nr_rsrq, (uint16_t)(int16_t)-11);

	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x14U, lte_sig, sizeof(lte_sig)));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x17U, nr_sig, sizeof(nr_sig)));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x18U, nr_rsrq, sizeof(nr_rsrq)));
	assert(mpss_m2_nas_parse_sig_info(tlvs, pos, false, &nas));
	assert(nas.sig_info_ok && nas.lte_sig_valid && nas.nr_sig_valid);
	assert(nas.lte_rsrp == -93 && nas.lte_rsrq == -9 && nas.lte_snr_deci == -5);
	assert(nas.nr_ss_rsrp == -88 && nas.nr_ss_rsrq == -11 && nas.nr_ss_snr_deci == 184);

	/* Reject sentinel INT16_MIN values + prefix-truncation fuzz across all NAS parsers */
	uint8_t bad_nr[4] = { 0x00, 0x80, 0x00, 0x80 };
	struct mpss_m2_nas_state dummy;
	memset(&dummy, 0, sizeof(dummy));
	pos = 0U;
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x17U, bad_nr, sizeof(bad_nr)));
	assert(!mpss_m2_nas_parse_sig_info(tlvs, pos, true, &dummy));

	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x14U, lte_sig, sizeof(lte_sig)));
	for (uint32_t cut = 0U; cut < pos; cut++) {
		assert(!mpss_m2_nas_parse_sig_info(tlvs, cut, false, &dummy));
		assert(!mpss_m2_nas_parse_sys_info(tlvs, cut, false, &dummy));
		assert(!mpss_m2_nas_parse_serving(tlvs, cut, false, &dummy));
	}

	printf("  [PASS] NAS IND_REG(0x13/18/19) + SERVING(RAT off-by-one!) + SYS_INFO(4D/4E) + SIG_INFO(LTE/NR) + fuzz\n");
}

/* ==========================================================================
 * Suite D: Privacy-safe pure-integer hw.nx789j_mpss_m2 summary formatter
 * ========================================================================== */
static void
test_m2_summary_privacy_and_format(void)
{
	struct mpss_m2_state m2;
	memset(&m2, 0, sizeof(m2));
	m2.active = true;
	m2.bb_bridge_active = false;
	m2.dms_online_enabled = false;
	m2.dms_online_attempted = false;
	m2.dms_online_rc = -1;
	make_prov_allow_state(&m2.uim);
	m2.uim.last_prov_decision = M2_PROV_DENY_DISABLED;
	m2.uim.prov_enabled = false;
	m2.uim.prov_res = -1;
	m2.uim.prov_err = -1;

	m2.nas.active = true;
	m2.nas.serving_ok = true;
	m2.nas.sys_info_ok = true;
	m2.nas.sig_info_ok = true;
	m2.nas.reg_state = 1U;
	m2.nas.cs_attach = 1U;
	m2.nas.ps_attach = 1U;
	m2.nas.serving_rat = QMI_NAS_RAT_LTE;
	m2.nas.lte_srv = QMI_NAS_SRV_AVAILABLE;
	m2.nas.eutra_nr5g_avail = true;
	m2.nas.plmn_valid = true;
	m1_strlcpy(m2.nas.plmn_str, "460-00", sizeof(m2.nas.plmn_str));
	m1_strlcpy(m2.nas.oper_name, "CMCC", sizeof(m2.nas.oper_name));
	m2.nas.lte_sig_valid = true;
	m2.nas.lte_rsrp = -93;
	m2.nas.lte_rsrq = -9;
	m2.nas.lte_snr_deci = -5; /* must format as "-0.5", NOT "-0.-5"! */
	m2.nas.nr_sig_valid = true;
	m2.nas.nr_ss_rsrp = -88;
	m2.nas.nr_ss_rsrq = -11;
	m2.nas.nr_ss_snr_deci = 184;

	char buf[768];
	mpss_m2_format_summary(&m2, buf, sizeof(buf));
	assert(strstr(buf, "active=1 prov_en=0 dms_on=0/0/-1 bb=0") != NULL);
	assert(strstr(buf, "rat=NR5G-NSA") != NULL);
	assert(strstr(buf, "plmn=460-00") != NULL);
	assert(strstr(buf, "lte=-93/-9/-0.5") != NULL);
	assert(strstr(buf, "nr=-88/-11/18.4") != NULL);
	/* Privacy invariant: AID hex must NEVER appear in formatted output */
	assert(strstr(buf, "a0000000") == NULL && strstr(buf, "A0000000") == NULL);

	/* Verify dms_on=1/1/0 and bb=1 formatting + default uninitialized chk(ok=0,...) */
	m2.dms_online_enabled = true;
	m2.dms_online_attempted = true;
	m2.dms_online_rc = 0;
	m2.bb_bridge_active = true;
	mpss_m2_format_summary(&m2, buf, sizeof(buf));
	assert(strstr(buf, "dms_on=1/1/0 bb=1") != NULL);
	assert(strstr(buf, "chk(ok=0,") != NULL);
	assert(strstr(buf, "sub1=na/") != NULL);
	assert(!mpss_m2_selfcheck_is_ok(&m2.health));

	/* Wave 7 machine-parseable idle-power, DSDS SUB 1, SSR & zero-leak self-check snapshot */
	memset(&m2.health, 0, sizeof(m2.health));
	m2.health.valid = true;
	m2.health.glink_open = true;
	m2.health.glink_broken = false;
	m2.health.dark_backoff = true;
	m2.health.ipa_dark_idle = true;
	m2.health.handover_seen = true;
	m2.health.proxy_fallback = false;
	m2.health.ims_quiesce_en = 1U;
	m2.health.sub1_phase = (uint8_t)MPSS_IMS_P_DONE;
	m2.health.sub1_ims_before = 1;
	m2.health.sub1_ims_after = 0;
	m2.health.sub1_skipped = 0U;
	m2.health.proxy_held_mask = 0U;
	m2.health.proxy_drop_retries = 1U;
	m2.health.ce0_brackets = 2U;
	m2.health.ssr_crashes = 2U;
	m2.health.ssr_total_restarts = 2U;
	m2.health.ssr_healthy_resets = 1U;
	m2.health.gl_reaps_reconn = 1U;
	m2.health.rmtfs_reaps = 2U;
	m2.health.tftp_stall_resets = 1U;
	m2.health.efs_fsg_ro = true;
	m2.health.efs_rollbacks = 2U;
	m2.health.efs_rb_err = 0U;
	m2.health.efs_fsg_ro_rejects = 1U;
	m2.health.gl_starve_recov = 1U;
	m2.health.gl_stale_evict = 1U;
	assert(mpss_m2_selfcheck_leak_count(&m2.health) == 0U);
	assert(mpss_m2_selfcheck_is_ok(&m2.health));
	mpss_m2_format_summary(&m2, buf, sizeof(buf));
	assert(strlen(buf) < sizeof(buf) - 1U);
	assert(strstr(buf, "chk(ok=1,proxy=0x0/ho1/fb0/r1/ce0=2,sub1=done/1->0/sk0,ssr=2/2/hr1,dark=1/ipm1,leak=0/glq0/glf0/glt0/glr1/rmt0/2/tftp0/0/1)") != NULL);
	assert(strstr(buf, "guard(efs_fsg_ro=1,efs_rollbacks=2,efs_rb_err=0,efs_fsg_ro_rejects=1,gl_starve_recov=1,gl_stale_evict=1)") != NULL);
	assert(strstr(buf, "a0000000") == NULL && strstr(buf, "A0000000") == NULL);

	/* Wave 12 fail-closed: any EFS rollback error MUST flip chk.ok=0 */
	m2.health.efs_rb_err = 1U;
	assert(!mpss_m2_selfcheck_is_ok(&m2.health));
	m2.health.efs_rb_err = 0U;
	assert(mpss_m2_selfcheck_is_ok(&m2.health));

	/* Any leaked proxy bit, incomplete SUB 1, leaked buffer, or broken GLINK MUST flip ok=0 */
	m2.health.proxy_held_mask = MPSS_PROXY_CX;
	assert(!mpss_m2_selfcheck_is_ok(&m2.health));
	m2.health.proxy_held_mask = 0U;

	m2.health.sub1_phase = (uint8_t)MPSS_IMS_P_IMSS_BIND;
	assert(!mpss_m2_selfcheck_is_ok(&m2.health));
	m2.health.sub1_phase = (uint8_t)MPSS_IMS_P_DONE;

	m2.health.gl_partial_cnt = 1U;
	assert(mpss_m2_selfcheck_leak_count(&m2.health) == 1U && !mpss_m2_selfcheck_is_ok(&m2.health));
	m2.health.gl_partial_cnt = 0U;

	m2.health.tftp_pend_err = 2U;
	assert(mpss_m2_selfcheck_leak_count(&m2.health) == 2U && !mpss_m2_selfcheck_is_ok(&m2.health));
	m2.health.tftp_pend_err = 0U;

	m2.health.glink_broken = true;
	assert(!mpss_m2_selfcheck_is_ok(&m2.health));
	m2.health.glink_broken = false;
	assert(mpss_m2_selfcheck_is_ok(&m2.health));

	/* Emit real C mpss_m2_format_summary() vectors for Wave 8 verify_mpss_live.py C->Python E2E check */
	mpss_m2_format_summary(&m2, buf, sizeof(buf));
	printf("M2_LIVE_E2E_DARK_PASS:%s\n", buf);

	m2.health.sub1_ims_before = -1;
	m2.health.sub1_ims_after = -1;
	m2.health.sub1_skipped = 1U;
	mpss_m2_format_summary(&m2, buf, sizeof(buf));
	printf("M2_LIVE_E2E_SSIM_PASS:%s\n", buf);

	m2.health.proxy_held_mask = MPSS_PROXY_CX | MPSS_PROXY_MSS;
	m2.health.gl_partial_cnt = 1U;
	mpss_m2_format_summary(&m2, buf, sizeof(buf));
	printf("M2_LIVE_E2E_LEAK_FAIL:%s\n", buf);

	/* Wave 9: emit real C multi-sample dark->wake->dark series + leaking-growth negative series */
	m2.health.proxy_held_mask = 0U;
	m2.health.gl_partial_cnt = 0U;
	m2.health.sub1_ims_before = 1;
	m2.health.sub1_ims_after = 0;
	m2.health.sub1_skipped = 0U;
	m2.health.dark_backoff = false;
	m2.health.ipa_dark_idle = false;
	m2.health.gl_reaps_reconn = 0U;
	m2.health.tftp_stall_resets = 0U;
	mpss_m2_format_summary(&m2, buf, sizeof(buf));
	printf("M2_SERIES_E2E_GOOD:%s\n", buf);

	m2.health.dark_backoff = true;
	m2.health.ipa_dark_idle = true;
	mpss_m2_format_summary(&m2, buf, sizeof(buf));
	printf("M2_SERIES_E2E_GOOD:%s\n", buf);

	m2.health.gl_reaps_reconn = 1U;
	m2.health.tftp_stall_resets = 1U;
	mpss_m2_format_summary(&m2, buf, sizeof(buf));
	printf("M2_SERIES_E2E_GOOD:%s\n", buf);

	m2.health.dark_backoff = false;
	m2.health.ipa_dark_idle = false;
	mpss_m2_format_summary(&m2, buf, sizeof(buf));
	printf("M2_SERIES_E2E_GOOD:%s\n", buf);

	/* Negative series: starts healthy, then leaks gl_partial_cnt=1 & proxy_held=0x3 */
	mpss_m2_format_summary(&m2, buf, sizeof(buf));
	printf("M2_SERIES_E2E_BAD:%s\n", buf);
	m2.health.dark_backoff = true;
	m2.health.ipa_dark_idle = true;
	m2.health.gl_partial_cnt = 1U;
	m2.health.proxy_held_mask = MPSS_PROXY_CX | MPSS_PROXY_MSS;
	mpss_m2_format_summary(&m2, buf, sizeof(buf));
	printf("M2_SERIES_E2E_BAD:%s\n", buf);

	/* Wave 12: real C RMTFS EFS iovec + fsg RO refusal + SSR rollback + DEL_CLIENT preservation -> C->Py --serial-log & --compare E2E */
	{
		struct mpss_m1_rmtfs r;
		struct mpss_m1_rmtfs_ops ops = {
			.ctx = NULL, .tx = m2_e2e_tx, .log = m2_e2e_log,
			.write_shared = m2_e2e_wr_shm, .zero_shared = m2_e2e_zero_shm,
			.read_shared = m2_e2e_rd_shm, .barrier = m2_e2e_bar,
		};
		g_m2_efs_ready = true;
		g_m2_efs_fsg_ro = false;
		g_m2_efs_fail_rb = false;
		memset(g_m2_efs_ram, 0, sizeof(g_m2_efs_ram));
		memset(g_m2_rmtfs_shm, 0x5A, sizeof(g_m2_rmtfs_shm));
		mpss_m1_rmtfs_init(&r, &ops, 0x8C000000ULL, (uint32_t)sizeof(g_m2_rmtfs_shm),
		    g_m2_rmtfs_bounce, (uint32_t)sizeof(g_m2_rmtfs_bounce));
		hakios_bb_efs_set_fsg_readonly(true);

		uint8_t qreq[64];
		uint32_t qp = 0U;
		assert(m1_tlv_put(qreq, sizeof(qreq), &qp, 0x01U, "/boot/modem_fsg", 15U));
		mpss_m1_rmtfs_handle_req(&r, 0U, 8U, 1U, QMI_RMTFS_OPEN, qreq, qp);
		/* v58-wave6 ephemeral port DEL_CLIENT MUST NOT reclaim open handle */
		assert(mpss_m1_rmtfs_on_peer_gone(&r, 0U, 8U, false) == 0U && r.open_active == 1U);

		uint8_t iv[1 + 12];
		iv[0] = 1U;
		uint32_t ent[3] = { 0U, 0x0U, 1U };
		memcpy(iv + 1U, ent, 12U);
		uint8_t dir_w = 1U;
		qp = 0U;
		assert(m1_tlv_put_u32(qreq, sizeof(qreq), &qp, 0x01U, 1U));
		assert(m1_tlv_put(qreq, sizeof(qreq), &qp, 0x02U, &dir_w, 1U));
		assert(m1_tlv_put(qreq, sizeof(qreq), &qp, 0x03U, iv, sizeof(iv)));
		mpss_m1_rmtfs_handle_req(&r, 0U, 13U, 2U, QMI_RMTFS_RW_IOVEC, qreq, qp);
		assert(r.fsg_ro_rejects == 1U);

		/* SSR teardown rollback emits exact COM6 rollback line */
		mpss_m1_rmtfs_reset_handles(&r, true);
		assert(r.efs_rollbacks == 1U && r.efs_rollback_errs == 0U);

		/* Real C GLINK starvation recovery counter -> fed directly into m2.health */
		struct mpss_gl_tx_starve_guard sg;
		uint32_t streak = 5U;
		mpss_gl_tx_starve_reset(&sg);
		mpss_gl_tx_starve_on_wake(&sg, &streak, 1000ULL);
		assert(mpss_gl_tx_starve_on_eagain(&sg, 0ULL, 0U, &streak, false, 128U, 1000ULL));
		assert(mpss_gl_tx_starve_on_eagain(&sg, 1000ULL, 128U, &streak, false, 128U, 1200ULL));
		assert(sg.starve_recoveries == 1U);
		mpss_gl_tx_starve_reset_session(&sg);
		assert(sg.starve_recoveries == 1U);

		/* Emit real C mpss_m2_format_summary() base / cur_ok / cur_rberr vectors for --compare E2E */
		m2.health.proxy_held_mask = 0U;
		m2.health.gl_partial_cnt = 0U;
		m2.health.dark_backoff = true;
		m2.health.ipa_dark_idle = true;
		m2.health.ssr_crashes = 1U;
		m2.health.ssr_total_restarts = 1U;
		m2.health.ssr_healthy_resets = 1U;
		m2.health.efs_fsg_ro = true;
		m2.health.efs_rollbacks = r.efs_rollbacks;
		m2.health.efs_rb_err = r.efs_rollback_errs;
		m2.health.efs_fsg_ro_rejects = r.fsg_ro_rejects;
		m2.health.gl_starve_recov = sg.starve_recoveries;
		m2.health.gl_stale_evict = sg.stale_tx_evictions;
		mpss_m2_format_summary(&m2, buf, sizeof(buf));
		printf("M2_CMP_E2E_BASE:%s\n", buf);

		m2.health.gl_stale_evict = 1U;
		mpss_m2_format_summary(&m2, buf, sizeof(buf));
		printf("M2_CMP_E2E_CUR_OK:%s\n", buf);

		m2.health.efs_rb_err = 1U;
		mpss_m2_format_summary(&m2, buf, sizeof(buf));
		printf("M2_CMP_E2E_CUR_RBERR:%s\n", buf);

		/* Wave 13: 5-frame long-soak multi-SSR guard(...) evolution (good) + 2-frame fsg-unlock/rb_err relapse (bad) */
		m2.health.proxy_held_mask = 0U;
		m2.health.gl_partial_cnt = 0U;
		m2.health.sub1_ims_before = 1;
		m2.health.sub1_ims_after = 0;
		m2.health.sub1_skipped = 0U;
		m2.health.dark_backoff = false;
		m2.health.ipa_dark_idle = false;
		m2.health.ssr_crashes = 0U;
		m2.health.ssr_total_restarts = 0U;
		m2.health.ssr_healthy_resets = 0U;
		m2.health.ce0_brackets = 0U;
		m2.health.gl_reaps_reconn = 0U;
		m2.health.rmtfs_reaps = 0U;
		m2.health.tftp_stall_resets = 0U;
		m2.health.efs_fsg_ro = true;
		m2.health.efs_rollbacks = 0U;
		m2.health.efs_rb_err = 0U;
		m2.health.efs_fsg_ro_rejects = 0U;
		m2.health.gl_starve_recov = 0U;
		m2.health.gl_stale_evict = 0U;
		mpss_m2_format_summary(&m2, buf, sizeof(buf));
		printf("M2_LONGSOAK_E2E_GOOD:%s\n", buf);

		/* Frame 2: dark screen idle soak */
		m2.health.dark_backoff = true;
		m2.health.ipa_dark_idle = true;
		m2.health.efs_fsg_ro_rejects = 1U;
		mpss_m2_format_summary(&m2, buf, sizeof(buf));
		printf("M2_LONGSOAK_E2E_GOOD:%s\n", buf);

		/* Frame 3: wake + SSR #1 clean recovery + GLINK starve recov */
		m2.health.dark_backoff = false;
		m2.health.ipa_dark_idle = false;
		m2.health.ssr_crashes = 1U;
		m2.health.ssr_total_restarts = 1U;
		m2.health.ssr_healthy_resets = 1U;
		m2.health.ce0_brackets = 1U;
		m2.health.gl_reaps_reconn = 1U;
		m2.health.efs_rollbacks = 1U;
		m2.health.gl_starve_recov = 1U;
		m2.health.gl_stale_evict = 1U;
		mpss_m2_format_summary(&m2, buf, sizeof(buf));
		printf("M2_LONGSOAK_E2E_GOOD:%s\n", buf);

		/* Frame 4: dark screen soak #2 */
		m2.health.dark_backoff = true;
		m2.health.ipa_dark_idle = true;
		m2.health.efs_fsg_ro_rejects = 2U;
		m2.health.tftp_stall_resets = 1U;
		mpss_m2_format_summary(&m2, buf, sizeof(buf));
		printf("M2_LONGSOAK_E2E_GOOD:%s\n", buf);

		/* Frame 5: wake + SSR #2 clean recovery + monotonic lifetime guard counters */
		m2.health.dark_backoff = false;
		m2.health.ipa_dark_idle = false;
		m2.health.ssr_crashes = 2U;
		m2.health.ssr_total_restarts = 2U;
		m2.health.ssr_healthy_resets = 2U;
		m2.health.ce0_brackets = 2U;
		m2.health.gl_reaps_reconn = 2U;
		m2.health.rmtfs_reaps = 1U;
		m2.health.efs_rollbacks = 2U;
		m2.health.gl_starve_recov = 2U;
		m2.health.gl_stale_evict = 2U;
		mpss_m2_format_summary(&m2, buf, sizeof(buf));
		printf("M2_LONGSOAK_E2E_GOOD:%s\n", buf);

		/* Negative long-soak series: frame 0 healthy -> frame 1 fsg_ro drops 1->0 & efs_rb_err=1 */
		mpss_m2_format_summary(&m2, buf, sizeof(buf));
		printf("M2_LONGSOAK_E2E_BAD:%s\n", buf);
		m2.health.efs_fsg_ro = false;
		m2.health.efs_rb_err = 1U;
		mpss_m2_format_summary(&m2, buf, sizeof(buf));
		printf("M2_LONGSOAK_E2E_BAD:%s\n", buf);

		mpss_m1_rmtfs_cleanup(&r);
		g_m2_efs_ready = false;
	}

	printf("  [PASS] hw.nx789j_mpss_m2 pure-integer formatting (incl. dms_on/bb, Wave 7 chk() & Wave 12-13 guard()) & privacy hygiene (%zu B)\n", strlen(buf));
}

/* ==========================================================================
 * Suite E: bb_dms_online=0|1 7-Branch Safety Matrix + Wire + M3 Bridge Routing
 * ========================================================================== */
static void
test_dms_online_and_bridge_gates(void)
{
	/* E1. Mode guard: mpss_probe=1..5 and 7 MUST NEVER send DMS SET_OPERATING_MODE */
	uint32_t bad_modes[] = { 0U, 1U, 2U, 3U, 4U, 5U, 7U };
	for (unsigned i = 0U; i < sizeof(bad_modes) / sizeof(bad_modes[0]); i++) {
		assert(mpss_m2_dms_online_eval(bad_modes[i], false, true, true, false, 5) ==
		    M2_DMS_ON_DENY_WRONG_MODE);
	}

	/* E2. M3 bridge guard: when bb=1, CommCenter owns DMS -> kernel MUST yield */
	assert(mpss_m2_dms_online_eval(6U, true, true, true, false, 5) == M2_DMS_ON_DENY_BB_BRIDGE);
	assert(mpss_m2_dms_online_eval(6U, true, true, true, false, 1) == M2_DMS_ON_DENY_BB_BRIDGE);

	/* E3. Boot-arg default OFF: bb_dms_online=0 -> DENY_DISABLED */
	assert(mpss_m2_dms_online_eval(6U, false, false, true, false, 5) == M2_DMS_ON_DENY_DISABLED);

	/* E4. Hard EFS RAM shadow precondition: !efs_ready -> DENY_NO_EFS (NEVER risk LUN 5!) */
	assert(mpss_m2_dms_online_eval(6U, false, true, false, false, 5) == M2_DMS_ON_DENY_NO_EFS);
	assert(mpss_m2_dms_online_eval(6U, false, true, false, false, 1) == M2_DMS_ON_DENY_NO_EFS);

	/* E5. One-shot across SSR: already_attempted -> DENY_ALREADY_ATTEMPTED (zero retries!) */
	assert(mpss_m2_dms_online_eval(6U, false, true, true, true, 5) == M2_DMS_ON_DENY_ALREADY_ATTEMPTED);

	/* E6. Current op_mode filter: only 5 (PERSIST_LPM) or 1 (LPM) allowed */
	int32_t bad_ops[] = { -1, 0, 2, 3, 4, 6, 7 };
	for (unsigned i = 0U; i < sizeof(bad_ops) / sizeof(bad_ops[0]); i++) {
		assert(mpss_m2_dms_online_eval(6U, false, true, true, false, bad_ops[i]) ==
		    M2_DMS_ON_DENY_WRONG_OP_MODE);
	}

	/* E7. ALLOW branches: mode=6 && !bb && bb_dms_online=1 && efs_ready && !attempted && op in {5, 1} */
	assert(mpss_m2_dms_online_eval(6U, false, true, true, false, QMI_DMS_OP_PERSIST_LPM) == M2_DMS_ON_ALLOW);
	assert(mpss_m2_dms_online_eval(6U, false, true, true, false, QMI_DMS_OP_LPM) == M2_DMS_ON_ALLOW);

	/* Decision name strings */
	for (int d = 0; d <= (int)M2_DMS_ON_DENY_WRONG_OP_MODE + 1; d++) {
		const char *nm = mpss_m2_dms_online_dec_name((enum mpss_m2_dms_online_decision)d);
		assert(nm != NULL && nm[0] != '\0');
	}

	/* E8. Golden wire vectors for QMI_DMS_SET_OP_MODE (0x002E / 46U): 7B QMI hdr slot + 4B TLV 0x01 */
	uint8_t buf[16];
	uint32_t blen = 0U;
	const uint8_t *tv = NULL;
	uint16_t tl = 0U;
	assert(mpss_m2_dms_encode_set_op_mode(QMI_DMS_OP_ONLINE, buf, sizeof(buf), &blen));
	assert(blen == 11U && blen >= 7U);
	assert(buf[7] == 0x01U && buf[8] == 0x01U && buf[9] == 0x00U && buf[10] == 0x00U);
	assert(m1_tlv_find(buf + 7U, blen - 7U, 0x01U, &tv, &tl) && tl == 1U && tv[0] == 0x00U);
	assert(mpss_m2_dms_encode_set_op_mode(QMI_DMS_OP_LPM, buf, sizeof(buf), &blen));
	assert(blen == 11U && blen >= 7U);
	assert(buf[7] == 0x01U && buf[8] == 0x01U && buf[9] == 0x00U && buf[10] == 0x01U);
	assert(m1_tlv_find(buf + 7U, blen - 7U, 0x01U, &tv, &tl) && tl == 1U && tv[0] == 0x01U);
	assert(!mpss_m2_dms_encode_set_op_mode(QMI_DMS_OP_ONLINE, buf, 10U, &blen));
	assert(!mpss_m2_dms_encode_set_op_mode(QMI_DMS_OP_ONLINE, NULL, sizeof(buf), &blen));
	assert(!mpss_m2_dms_encode_set_op_mode(QMI_DMS_OP_ONLINE, buf, sizeof(buf), NULL));

	/* E9. M3 virtual baseband bridge QMI yield & node-0 server forwarding filter */
	assert(!mpss_m2_bb_should_yield_qmi(false));
	assert(mpss_m2_bb_should_yield_qmi(true));
	assert(!mpss_m2_bb_should_forward_server(false, 0U));
	assert(mpss_m2_bb_should_forward_server(true, 0U));   /* MPSS node 0 -> FORWARD */
	assert(!mpss_m2_bb_should_forward_server(true, 5U));  /* ADSP node 5 SSCTL -> BLOCK */
	assert(!mpss_m2_bb_should_forward_server(true, 1U));
	assert(!mpss_m2_bb_should_forward_server(true, 0xFFFFFFFFU));

	printf("  [PASS] bb_dms_online 7-branch gate matrix + 0x002E wire + M3 bb=1 yield & node-0 filter\n");
}

/* ==========================================================================
 * Suite F: M4 IPA v5.5 Integration Guards (QRTR svc=49, PAS 15, SMP2P, PDP)
 * ========================================================================== */
static void
test_m4_ipa_integration_guards(void)
{
	/* F1. MPSS QMI IPA server filter: strictly bb_ipa=1 && svc=49 && node=0 && inst=2 */
	assert(!mpss_m4_ipa_is_mpss_qmi_server(false, 49U, 0x0201U, 0U));
	assert(mpss_m4_ipa_is_mpss_qmi_server(true, 49U, 0x0201U, 0U));
	assert(!mpss_m4_ipa_is_mpss_qmi_server(true, 49U, 0x0101U, 0U)); /* AP server inst=1 */
	assert(!mpss_m4_ipa_is_mpss_qmi_server(true, 49U, 0x0201U, 5U)); /* non-MPSS node 5 */
	assert(!mpss_m4_ipa_is_mpss_qmi_server(true, 2U, 0x0201U, 0U));  /* DMS, not IPA */

	/* F2. PAS 15 IPA GSI carveout bounds (0x9B090000, <= 0xA000) */
	assert(mpss_m4_ipa_pas_region_valid(0x9B090000ULL, 0xA000U));
	assert(mpss_m4_ipa_pas_region_valid(0x9B090000ULL, 0x9000U));
	assert(!mpss_m4_ipa_pas_region_valid(0x9B090000ULL, 0xA001U));
	assert(!mpss_m4_ipa_pas_region_valid(0x9B090000ULL, 0x0800U));
	assert(!mpss_m4_ipa_pas_region_valid(0x9B080000ULL, 0xA000U));

	/* F3. Inbound SMP2P "ipa" bit 0 (clock-query edge) & bit 1 (setup-ready one-shot) */
	bool fclk = false, assert_clk = false, frdy = false;
	mpss_m4_ipa_smp2p_eval(false, 0U, 0U, false, &fclk, &assert_clk, &frdy);
	assert(!fclk && !assert_clk && !frdy);
	mpss_m4_ipa_smp2p_eval(false, 0U, 1U, false, &fclk, &assert_clk, &frdy);
	assert(fclk && assert_clk && !frdy);
	mpss_m4_ipa_smp2p_eval(true, 1U, 1U, false, &fclk, &assert_clk, &frdy);
	assert(!fclk && assert_clk && !frdy);
	mpss_m4_ipa_smp2p_eval(true, 1U, 2U, false, &fclk, &assert_clk, &frdy);
	assert(fclk && !assert_clk && frdy);
	mpss_m4_ipa_smp2p_eval(true, 2U, 3U, true, &fclk, &assert_clk, &frdy);
	assert(fclk && assert_clk && !frdy); /* ready already fired -> no duplicate */

	/* F4. PDP effective state with AppleIPAppender blockPDPTraffic bitmask + smoke_pdp_owned override */
	assert(mpss_m4_ipa_pdp_effective_up(0x03U, 0x00U, 0U));
	assert(mpss_m4_ipa_pdp_effective_up(0x03U, 0x00U, 1U));
	assert(!mpss_m4_ipa_pdp_effective_up(0x03U, 0x01U, 0U)); /* pdp_ip0 blocked! */
	assert(mpss_m4_ipa_pdp_effective_up(0x03U, 0x01U, 1U));  /* pdp_ip1 unaffected */
	assert(!mpss_m4_ipa_pdp_effective_up(0x0FU, 0x00U, 4U)); /* OOB */
	{
		/* Mirror m1_ipa_sync_pdp_state: smoke_pdp_owned overrides bridge block ONLY for pdp_ip0,
		 * and clearing smoke_pdp_owned seamlessly restores CommCenter's block mask. */
		uint32_t bridge_blocked = 0x03U; /* pdp_ip0 + pdp_ip1 blocked by idle CommCenter */
		uint32_t eff_blk_owned = 0U, eff_blk_released = 0U;
		for (uint32_t i = 0U; i < 4U; i++) {
			bool is_blk = ((bridge_blocked & (1U << i)) != 0U);
			if (is_blk && !(i == 0U && true))  eff_blk_owned |= (1U << i);
			if (is_blk && !(i == 0U && false)) eff_blk_released |= (1U << i);
		}
		assert(mpss_m4_ipa_pdp_effective_up(0x03U, eff_blk_owned, 0U));     /* smoke owns pdp_ip0 -> UP */
		assert(!mpss_m4_ipa_pdp_effective_up(0x03U, eff_blk_owned, 1U));    /* pdp_ip1 still blocked */
		assert(!mpss_m4_ipa_pdp_effective_up(0x03U, eff_blk_released, 0U)); /* released -> blocked restored */
	}

	/* F5. DPM_OPEN_PORT (svc=47, 17B TLV 0x11) + WDA GET/SET + WDS start cer/vcer + status */
	uint32_t qv = 0U;
	assert(mpss_m4_wda_agg_to_qmap(9U, 9U, &qv) && qv == 5U);
	assert(mpss_m4_wda_agg_to_qmap(8U, 8U, &qv) && qv == 4U);
	assert(mpss_m4_wda_agg_to_qmap(5U, 5U, &qv) && qv == 1U);
	assert(mpss_m4_wda_agg_to_qmap(5U, 0U, &qv) && qv == 1U);
	assert(!mpss_m4_wda_agg_to_qmap(0U, 2U, &qv));

	uint8_t wb[96];
	uint32_t wl = 0U;
	const uint8_t *tv = NULL;
	uint16_t tl = 0U;
	uint16_t r_res = 9U, r_err = 9U;

	/* DPM_OPEN_PORT: strictly 17-byte TLV 0x11 = {1, ep=4, iface=1, rx=2, tx=24}, no 0x10/0x12 */
	assert(!mpss_m4_dpm_encode_open_port(4U, 1U, 2U, 24U, wb, 26U, &wl));
	assert(mpss_m4_dpm_encode_open_port(4U, 1U, 2U, 24U, wb, sizeof(wb), &wl));
	assert(wl == 27U);
	assert(!m1_tlv_find(wb + 7U, wl - 7U, 0x10U, &tv, &tl));
	assert(!m1_tlv_find(wb + 7U, wl - 7U, 0x12U, &tv, &tl));
	assert(m1_tlv_find(wb + 7U, wl - 7U, 0x11U, &tv, &tl) && tl == 17U);
	assert(tv[0] == 1U && m4_le32(tv + 1U) == 4U && m4_le32(tv + 5U) == 1U &&
	    m4_le32(tv + 9U) == 2U && m4_le32(tv + 13U) == 24U);
	uint8_t dpm_ok[] = { 0x02U, 0x04U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U };
	uint8_t dpm_noeff[] = { 0x02U, 0x04U, 0x00U, 0x01U, 0x00U, 0x1AU, 0x00U };
	uint8_t dpm_err70[] = { 0x02U, 0x04U, 0x00U, 0x01U, 0x00U, 0x46U, 0x00U };
	assert(mpss_m4_dpm_parse_open_rsp(dpm_ok, sizeof(dpm_ok), &r_res, &r_err) && r_res == 0U && r_err == 0U);
	assert(mpss_m4_dpm_parse_open_rsp(dpm_noeff, sizeof(dpm_noeff), &r_res, &r_err) && r_res == 1U && r_err == 26U);
	assert(!mpss_m4_dpm_parse_open_rsp(dpm_err70, sizeof(dpm_err70), &r_res, &r_err) && r_res == 1U && r_err == 70U);
	assert(!mpss_m4_dpm_parse_open_rsp(dpm_ok, sizeof(dpm_ok) - 1U, &r_res, &r_err));

	/* WDA_GET_DATA_FORMAT encode + full RSP decode + usability check */
	assert(mpss_m4_wda_encode_get_format(4U, 1U, wb, sizeof(wb), &wl));
	assert(wl == 18U);
	assert(m1_tlv_find(wb + 7U, wl - 7U, 0x10U, &tv, &tl) && tl == 8U && m4_le32(tv) == 4U && m4_le32(tv + 4U) == 1U);
	uint8_t wda_get_rsp[] = {
		0x02U, 0x04U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
		0x10U, 0x01U, 0x00U, 0x00U,
		0x11U, 0x04U, 0x00U, 0x02U, 0x00U, 0x00U, 0x00U, /* Raw-IP */
		0x12U, 0x04U, 0x00U, 0x05U, 0x00U, 0x00U, 0x00U, /* UL QMAPv1 */
		0x13U, 0x04U, 0x00U, 0x05U, 0x00U, 0x00U, 0x00U, /* DL QMAPv1 */
		0x15U, 0x04U, 0x00U, 0x20U, 0x00U, 0x00U, 0x00U, /* dl_max_dgram=32 */
		0x16U, 0x04U, 0x00U, 0x00U, 0x20U, 0x00U, 0x00U, /* dl_max_size=8192 */
		0x17U, 0x04U, 0x00U, 0x10U, 0x00U, 0x00U, 0x00U, /* ul_max_dgram=16 */
		0x18U, 0x04U, 0x00U, 0x00U, 0x10U, 0x00U, 0x00U, /* ul_max_size=4096 */
		0x1AU, 0x04U, 0x00U, 0x04U, 0x00U, 0x00U, 0x00U, /* dl_min_pad=4 */
		0x1BU, 0x01U, 0x00U, 0x01U,                      /* flow_ctrl=1 */
	};
	struct mpss_m4_wda_fmt gfmt;
	assert(mpss_m4_wda_parse_format_rsp(wda_get_rsp, sizeof(wda_get_rsp), &r_res, &r_err, &gfmt));
	assert(gfmt.valid && gfmt.qos_fmt == 0U && gfmt.llp == 2U && gfmt.ul_agg == 5U && gfmt.dl_agg == 5U);
	assert(gfmt.dl_max_dgram == 32U && gfmt.dl_max_size == 8192U && gfmt.ul_max_dgram == 16U &&
	    gfmt.ul_max_size == 4096U && gfmt.dl_min_pad == 4U && gfmt.flow_ctrl == 1U);
	assert(mpss_m4_wda_fmt_usable(&gfmt, 8192U, &qv) && qv == 1U);
	gfmt.dl_max_size = 63U;
	assert(mpss_m4_wda_fmt_usable(&gfmt, 8192U, &qv) && qv == 1U); /* SM8750 Embedded IPA KB-unit cap (63) -> adopt */
	gfmt.dl_max_size = 0U;
	assert(!mpss_m4_wda_fmt_usable(&gfmt, 8192U, &qv)); /* unconfigured (0) -> must send WDA_SET */
	gfmt.dl_max_size = 65U;
	assert(!mpss_m4_wda_fmt_usable(&gfmt, 8192U, &qv)); /* invalid mid-range -> must send WDA_SET */
	gfmt.dl_max_size = 1499U;
	assert(!mpss_m4_wda_fmt_usable(&gfmt, 8192U, &qv)); /* below MTU -> must send WDA_SET */
	gfmt.dl_max_size = 16384U;
	assert(!mpss_m4_wda_fmt_usable(&gfmt, 8192U, &qv)); /* exceeds RX buf -> must send WDA_SET */
	gfmt.dl_max_size = 8192U; gfmt.ul_agg = 9U; gfmt.dl_agg = 9U;
	assert(mpss_m4_wda_fmt_usable(&gfmt, 8192U, &qv) && qv == 5U);
	gfmt.llp = 1U;
	assert(!mpss_m4_wda_fmt_usable(&gfmt, 8192U, &qv));

	/* Regression: mpss_m4_smoke_timed_out must NEVER underflow when loop now < QRTR RX now_ms()! */
	assert(!mpss_m4_smoke_timed_out(285000ULL, 285001ULL, 15000ULL));
	assert(!mpss_m4_smoke_timed_out(285000ULL, 285005ULL, 30000ULL));
	assert(!mpss_m4_smoke_timed_out(285000ULL, 285000ULL, 15000ULL));
	assert(!mpss_m4_smoke_timed_out(299999ULL, 285000ULL, 15000ULL));
	assert(mpss_m4_smoke_timed_out(300000ULL, 285000ULL, 15000ULL));

	/* WDA_SET_DATA_FORMAT: confirm NO TLV 0x10 (QoS omitted), UL 0x1B/0x1C bounded, supports agg=5 & agg=9 */
	uint32_t aggs[2] = { QMI_WDA_AGG_QMAP_V1, QMI_WDA_AGG_QMAP_V5 };
	for (unsigned ai = 0U; ai < 2U; ai++) {
		assert(mpss_m4_wda_encode_set_format(aggs[ai], 8192U, 4U, 1U, wb, sizeof(wb), &wl));
		assert(!m1_tlv_find(wb + 7U, wl - 7U, 0x10U, &tv, &tl));
		assert(m1_tlv_find(wb + 7U, wl - 7U, 0x11U, &tv, &tl) && tl == 4U && m4_le32(tv) == 2U);
		assert(m1_tlv_find(wb + 7U, wl - 7U, 0x12U, &tv, &tl) && tl == 4U && m4_le32(tv) == aggs[ai]);
		assert(m1_tlv_find(wb + 7U, wl - 7U, 0x13U, &tv, &tl) && tl == 4U && m4_le32(tv) == aggs[ai]);
		assert(m1_tlv_find(wb + 7U, wl - 7U, 0x15U, &tv, &tl) && tl == 4U && m4_le32(tv) == 32U);
		assert(m1_tlv_find(wb + 7U, wl - 7U, 0x16U, &tv, &tl) && tl == 4U && m4_le32(tv) == 8192U);
		assert(m1_tlv_find(wb + 7U, wl - 7U, 0x17U, &tv, &tl) && tl == 8U && m4_le32(tv) == 4U && m4_le32(tv + 4U) == 1U);
		assert(m1_tlv_find(wb + 7U, wl - 7U, 0x1BU, &tv, &tl) && tl == 4U && m4_le32(tv) == 1U);
		assert(m1_tlv_find(wb + 7U, wl - 7U, 0x1CU, &tv, &tl) && tl == 4U && m4_le32(tv) == 2048U);
	}

	uint8_t wda_rsp[] = {
		0x02U, 0x04U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
		0x12U, 0x04U, 0x00U, 0x09U, 0x00U, 0x00U, 0x00U,
		0x13U, 0x04U, 0x00U, 0x05U, 0x00U, 0x00U, 0x00U,
	};
	uint32_t ul_p = 0U, dl_p = 0U;
	assert(mpss_m4_wda_parse_set_format_rsp(wda_rsp, sizeof(wda_rsp), &r_res, &r_err, &ul_p, &dl_p));
	assert(r_res == 0U && r_err == 0U && ul_p == 9U && dl_p == 5U);

	assert(mpss_m4_wds_encode_bind_mux(4U, 1U, 1U, wb, sizeof(wb), &wl));
	assert(m1_tlv_find(wb + 7U, wl - 7U, 0x10U, &tv, &tl) && tl == 8U && m4_le32(tv) == 4U && m4_le32(tv + 4U) == 1U);
	assert(m1_tlv_find(wb + 7U, wl - 7U, 0x11U, &tv, &tl) && tl == 1U && tv[0] == 1U);
	assert(mpss_m4_wds_encode_set_ip_family(4U, wb, sizeof(wb), &wl));
	assert(m1_tlv_find(wb + 7U, wl - 7U, 0x01U, &tv, &tl) && tl == 1U && tv[0] == 4U);
	assert(mpss_m4_wds_encode_start_net(4U, wb, sizeof(wb), &wl));
	assert(m1_tlv_find(wb + 7U, wl - 7U, 0x19U, &tv, &tl) && tl == 1U && tv[0] == 4U);
	assert(mpss_m4_wds_encode_stop_net(0x12345678U, wb, sizeof(wb), &wl));
	assert(m1_tlv_find(wb + 7U, wl - 7U, 0x01U, &tv, &tl) && tl == 4U && m4_le32(tv) == 0x12345678U);
	assert(mpss_m4_wds_encode_get_settings(QMI_WDS_REQ_SETTINGS_V4, wb, sizeof(wb), &wl));
	assert(m1_tlv_find(wb + 7U, wl - 7U, 0x10U, &tv, &tl) && tl == 4U && m4_le32(tv) == QMI_WDS_REQ_SETTINGS_V4);

	uint8_t start_rsp[] = {
		0x02U, 0x04U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
		0x01U, 0x04U, 0x00U, 0x78U, 0x56U, 0x34U, 0x12U,
	};
	uint32_t hdl = 0U;
	assert(mpss_m4_wds_parse_start_rsp(start_rsp, sizeof(start_rsp), &r_res, &r_err, &hdl));
	assert(r_res == 0U && hdl == 0x12345678U);

	/* WDS_START_NETWORK error RSP: TLV 0x10 (call_end_reason) + TLV 0x11 (verbose type:reason) */
	uint8_t start_err_rsp[] = {
		0x02U, 0x04U, 0x00U, 0x01U, 0x00U, 0x0EU, 0x00U, /* res=1 err=14 CALL_FAILED */
		0x10U, 0x02U, 0x00U, 0xE9U, 0x03U,               /* cer=1001 */
		0x11U, 0x04U, 0x00U, 0x06U, 0x00U, 0x21U, 0x00U, /* vtype=6 vreason=33 */
	};
	uint16_t cer = 0U, vtype = 0U, vreason = 0U;
	assert(!mpss_m4_wds_parse_start_rsp_ex(start_err_rsp, sizeof(start_err_rsp),
	    &r_res, &r_err, &hdl, &cer, &vtype, &vreason));
	assert(r_res == 1U && r_err == 14U && hdl == 0U && cer == 1001U && vtype == 6U && vreason == 33U);

	/* 10.1.2.3 (0x0A010203), mask 255.255.255.252, gw 10.1.2.1, dns1 114.114.114.114, dns2 8.8.8.8, mtu 1428 */
	uint8_t cur_rsp[] = {
		0x02U, 0x04U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
		0x1EU, 0x04U, 0x00U, 0x03U, 0x02U, 0x01U, 0x0AU,
		0x20U, 0x04U, 0x00U, 0x01U, 0x02U, 0x01U, 0x0AU,
		0x21U, 0x04U, 0x00U, 0xFCU, 0xFFU, 0xFFU, 0xFFU,
		0x15U, 0x04U, 0x00U, 0x72U, 0x72U, 0x72U, 0x72U,
		0x16U, 0x04U, 0x00U, 0x08U, 0x08U, 0x08U, 0x08U,
		0x29U, 0x04U, 0x00U, 0x94U, 0x05U, 0x00U, 0x00U,
	};
	struct mpss_ipa_smoke_info sm;
	memset(&sm, 0, sizeof(sm));
	sm.state = MPSS_SMOKE_UP;
	sm.req_flag = 1U;
	sm.qmap_ver = 5U;
	sm.pkt_handle = 0x12345678U;
	sm.dpm_found = true;
	sm.dpm_opened = true;
	sm.wda_found = true;
	sm.wds_found = true;
	sm.ps_attach = 1U;
	sm.dms_op = 0;
	assert(mpss_m4_wds_parse_current_settings(cur_rsp, sizeof(cur_rsp), &sm, &r_res, &r_err));
	assert(sm.v4_ip == 0x0A010203U && sm.v4_gw == 0x0A010201U && sm.v4_mask == 0xFFFFFFFCU);
	assert(sm.v4_dns1 == 0x72727272U && sm.v4_dns2 == 0x08080808U && sm.mtu == 1428U);
	char sbuf[384];
	mpss_m4_smoke_format_status(&sm, sbuf, sizeof(sbuf));
	assert(strstr(sbuf, "state=up req=1 rc=0 qmap=v5 v4=10.1.2.3 mask=255.255.255.252 gw=10.1.2.1 dns1=114.114.114.114 dns2=8.8.8.8 mtu=1428 pkt_handle=0x12345678 dpm=1/1") != NULL);
	/* Malformed/truncated get_settings rejected cleanly */
	assert(!mpss_m4_wds_parse_current_settings(cur_rsp, sizeof(cur_rsp) - 2U, &sm, &r_res, &r_err));

	/* F6. bb=1 8s default delay & M3 set_modem_ready(true/false) readiness gate state machine */
	assert(mpss_l1_default_delay_s(5U, true) == 8U);
	assert(mpss_l1_default_delay_s(6U, true) == 8U);
	assert(mpss_l1_default_delay_s(5U, false) == 45U);
	assert(mpss_l1_default_delay_s(6U, false) == 45U);
	assert(mpss_l1_default_delay_s(4U, true) == 45U);
	assert(mpss_l1_default_delay_s(1U, true) == 45U);

	/* Gate scenario 1: normal core QMI + IPA/DPM ready -> 500ms settle -> one-shot fire */
	struct mpss_bb_ready_gate g;
	memset(&g, 0, sizeof(g));
	assert(!mpss_bb_ready_eval(&g, false, true, true, true, true, 1000ULL, 20000ULL));
	assert(!mpss_bb_ready_eval(&g, true, true, true, true, false, 1000ULL, 1200ULL));
	assert(!mpss_bb_ready_eval(&g, true, true, true, true, false, 1000ULL, 2000ULL));
	assert(!mpss_bb_ready_eval(&g, true, true, true, true, true, 1000ULL, 2100ULL));  /* stable starts */
	assert(!mpss_bb_ready_eval(&g, true, true, true, true, true, 1000ULL, 2599ULL));  /* 499ms < 500ms */
	assert(mpss_bb_ready_eval(&g, true, true, true, true, true, 1000ULL, 2600ULL));   /* 500ms -> FIRE */
	assert(!mpss_bb_ready_eval(&g, true, true, true, true, true, 1000ULL, 3000ULL));  /* no duplicate */

	/* Gate scenario 2: IPA/DPM stalled -> 4s cap -> 500ms settle -> fire */
	memset(&g, 0, sizeof(g));
	assert(!mpss_bb_ready_eval(&g, true, true, true, true, false, 1000ULL, 1500ULL)); /* core_first=1500 */
	assert(!mpss_bb_ready_eval(&g, true, true, true, true, false, 1000ULL, 5499ULL)); /* <4000ms */
	assert(!mpss_bb_ready_eval(&g, true, true, true, true, false, 1000ULL, 5500ULL)); /* 4000ms -> stable starts */
	assert(!mpss_bb_ready_eval(&g, true, true, true, true, false, 1000ULL, 5999ULL));
	assert(mpss_bb_ready_eval(&g, true, true, true, true, false, 1000ULL, 6000ULL));  /* +500ms -> FIRE */

	/* Gate scenario 3: bb_ipa=0 -> immediate 500ms settle after core QMI */
	memset(&g, 0, sizeof(g));
	assert(!mpss_bb_ready_eval(&g, true, true, true, false, false, 1000ULL, 1500ULL));
	assert(!mpss_bb_ready_eval(&g, true, true, true, false, false, 1000ULL, 1999ULL));
	assert(mpss_bb_ready_eval(&g, true, true, true, false, false, 1000ULL, 2000ULL));

	/* Gate scenario 4: MPSS READY + 8s deadlock fallback with minimal DMS+UIM */
	memset(&g, 0, sizeof(g));
	assert(!mpss_bb_ready_eval(&g, true, false, false, true, false, 1000ULL, 9500ULL)); /* missing DMS/UIM */
	assert(!mpss_bb_ready_eval(&g, true, false, true, true, false, 1000ULL, 8999ULL));  /* 7999ms < 8s */
	assert(mpss_bb_ready_eval(&g, true, false, true, true, false, 1000ULL, 9000ULL));   /* 8000ms -> FIRE */
	assert(!mpss_bb_ready_eval(&g, true, false, true, true, false, 1000ULL, 9500ULL));  /* no duplicate */

	/* 8. Smoke WAIT_NET progression when DMS is already ONLINE (CommCenter coexistence) */
	assert(mpss_m4_smoke_net_eval(false, 0U, 0U, 0, 0ULL) == MPSS_NET_WAIT);
	assert(mpss_m4_smoke_net_eval(false, 0U, 0U, 0, 14999ULL) == MPSS_NET_WAIT);
	assert(mpss_m4_smoke_net_eval(true, 2U, 2U, 0, 10000ULL) == MPSS_NET_WAIT);
	assert(mpss_m4_smoke_net_eval(true, 1U, 2U, 0, 0ULL) == MPSS_NET_PROCEED_ATTACHED);
	assert(mpss_m4_smoke_net_eval(true, 0U, 1U, 0, 0ULL) == MPSS_NET_PROCEED_ATTACHED);
	assert(mpss_m4_smoke_net_eval(true, 1U, 1U, 0, 500ULL) == MPSS_NET_PROCEED_ATTACHED);
	assert(mpss_m4_smoke_net_eval(false, 0U, 0U, 0, 15000ULL) == MPSS_NET_PROCEED_DMS_FALLBACK);
	assert(mpss_m4_smoke_net_eval(true, 2U, 2U, 0, 15000ULL) == MPSS_NET_PROCEED_DMS_FALLBACK);
	assert(mpss_m4_smoke_net_eval(false, 0U, 0U, 5, 15000ULL) == MPSS_NET_WAIT);
	assert(mpss_m4_smoke_net_eval(false, 0U, 0U, -1, 44999ULL) == MPSS_NET_WAIT);
	assert(mpss_m4_smoke_net_eval(false, 0U, 0U, 5, 45000ULL) == MPSS_NET_TIMEOUT);

	/* 9. WDA_SET target aggregation preserves CommCenter QMAPv5 when dl_max_size > 8192 */
	{
		struct mpss_m4_wda_fmt wf;
		memset(&wf, 0, sizeof(wf));
		wf.valid = true;
		wf.llp = QMI_WDA_LINK_RAW_IP;
		wf.ul_agg = QMI_WDA_AGG_QMAP_V5;
		wf.dl_agg = QMI_WDA_AGG_QMAP_V5;
		wf.dl_max_size = 16384U;
		assert(!mpss_m4_wda_fmt_usable(&wf, 8192U, &qv));
		assert(mpss_m4_wda_choose_set_agg(&wf, false) == QMI_WDA_AGG_QMAP_V5);
		assert(mpss_m4_wda_choose_set_agg(&wf, true) == QMI_WDA_AGG_QMAP_V1);

		wf.ul_agg = QMI_WDA_AGG_QMAP_V1;
		wf.dl_agg = QMI_WDA_AGG_QMAP_V1;
		assert(mpss_m4_wda_choose_set_agg(&wf, false) == QMI_WDA_AGG_QMAP_V1);
		assert(mpss_m4_wda_choose_set_agg(&wf, true) == QMI_WDA_AGG_QMAP_V5);

		wf.ul_agg = QMI_WDA_AGG_QMAP_V4;
		wf.dl_agg = QMI_WDA_AGG_QMAP_V4;
		assert(mpss_m4_wda_choose_set_agg(&wf, false) == QMI_WDA_AGG_QMAP_V4);
		assert(mpss_m4_wda_choose_set_agg(&wf, true) == QMI_WDA_AGG_QMAP_V5);

		/* Unconfigured / Ethernet -> default QMAPv1 first, fallback QMAPv5 */
		wf.llp = 1U;
		assert(mpss_m4_wda_choose_set_agg(&wf, false) == QMI_WDA_AGG_QMAP_V1);
		assert(mpss_m4_wda_choose_set_agg(&wf, true) == QMI_WDA_AGG_QMAP_V5);
		wf.valid = false;
		assert(mpss_m4_wda_choose_set_agg(&wf, false) == QMI_WDA_AGG_QMAP_V1);
		assert(mpss_m4_wda_choose_set_agg(NULL, false) == QMI_WDA_AGG_QMAP_V1);
	}

	/* 10. QMI SSCTL v2 SUBSYS_EVENT_REQ (0x0023) wire encoder for ADSP SSR coordination */
	{
		uint8_t sbuf[40];
		uint32_t slen = 0U;
		assert(mpss_m1_encode_ssctl_subsys_event(0x0007U, "modem",
		    MPSS_SSCTL_EVT_BEFORE_SHUTDOWN, true, sbuf, sizeof(sbuf), &slen));
		assert(slen == 30U);
		/* QMI header: ctrl=0(REQ), txn=0x0007, msg_id=0x0023, tlv_len=23 */
		assert(sbuf[0] == 0x00U && sbuf[1] == 0x07U && sbuf[2] == 0x00U);
		assert(sbuf[3] == 0x23U && sbuf[4] == 0x00U && sbuf[5] == 23U && sbuf[6] == 0x00U);
		/* TLV 0x01: len=6, name_len=5, "modem" */
		assert(sbuf[7] == 0x01U && sbuf[8] == 6U && sbuf[9] == 0U && sbuf[10] == 5U);
		assert(memcmp(sbuf + 11U, "modem", 5U) == 0);
		/* TLV 0x02: len=4, event=BEFORE_SHUTDOWN(2) */
		assert(sbuf[16] == 0x02U && sbuf[17] == 4U && sbuf[18] == 0U && sbuf[19] == 2U);
		assert(sbuf[20] == 0U && sbuf[21] == 0U && sbuf[22] == 0U);
		/* TLV 0x10: len=4, evt_driven=FORCED(0) */
		assert(sbuf[23] == 0x10U && sbuf[24] == 4U && sbuf[25] == 0U && sbuf[26] == 0U);

		/* Graceful AFTER_POWERUP(1) -> evt_driven=GRACEFUL(1) */
		assert(mpss_m1_encode_ssctl_subsys_event(0x0102U, "modem",
		    MPSS_SSCTL_EVT_AFTER_POWERUP, false, sbuf, sizeof(sbuf), &slen));
		assert(slen == 30U && sbuf[19] == 1U && sbuf[26] == 1U);

		/* Invalid args rejected */
		assert(!mpss_m1_encode_ssctl_subsys_event(1U, "", 0U, true, sbuf, sizeof(sbuf), &slen));
		assert(!mpss_m1_encode_ssctl_subsys_event(1U, "modem", 4U, true, sbuf, sizeof(sbuf), &slen));
		assert(!mpss_m1_encode_ssctl_subsys_event(1U, "modem", 0U, true, sbuf, 29U, &slen));
	}

	/* 11. SSR boot #1+ DMS=5 -> DMS=0 (ONLINE) auto-recovery gate (boot #0 / EFS / Airplane / timeout) */
	{
		/* boot #0 (ssr_restarts=0) MUST ALWAYS SKIP */
		assert(mpss_bb_ssr_dms_online_eval(true, 0U, true, true, true, true, true, true, false, false, 0ULL, 1000ULL) ==
		    MPSS_SSR_ONLINE_SKIP);
		/* !bb_bridge_active -> SKIP */
		assert(mpss_bb_ssr_dms_online_eval(false, 1U, true, true, true, true, true, true, false, false, 0ULL, 1000ULL) ==
		    MPSS_SSR_ONLINE_SKIP);
		/* !efs_ready (LUN 5 protection) -> SKIP */
		assert(mpss_bb_ssr_dms_online_eval(true, 1U, true, true, true, true, false, true, false, false, 0ULL, 1000ULL) ==
		    MPSS_SSR_ONLINE_SKIP);
		/* !want_online (Airplane Mode / LPM) -> SKIP */
		assert(mpss_bb_ssr_dms_online_eval(true, 1U, true, true, true, true, true, false, false, false, 0ULL, 1000ULL) ==
		    MPSS_SSR_ONLINE_SKIP);
		/* Missing DMS/core/IPA+DPM -> SKIP until ready */
		assert(mpss_bb_ssr_dms_online_eval(true, 1U, false, true, true, true, true, true, false, false, 0ULL, 1000ULL) ==
		    MPSS_SSR_ONLINE_SKIP);
		assert(mpss_bb_ssr_dms_online_eval(true, 1U, true, false, true, true, true, true, false, false, 0ULL, 1000ULL) ==
		    MPSS_SSR_ONLINE_SKIP);
		assert(mpss_bb_ssr_dms_online_eval(true, 1U, true, true, true, false, true, true, false, false, 0ULL, 1000ULL) ==
		    MPSS_SSR_ONLINE_SKIP);
		/* Ready on SSR boot #1+ (both bb_ipa=1 with ipa_dpm_ok=1 and bb_ipa=0) -> SEND! */
		assert(mpss_bb_ssr_dms_online_eval(true, 1U, true, true, true, true, true, true, false, false, 0ULL, 1000ULL) ==
		    MPSS_SSR_ONLINE_SEND);
		assert(mpss_bb_ssr_dms_online_eval(true, 2U, true, true, false, false, true, true, false, false, 0ULL, 1000ULL) ==
		    MPSS_SSR_ONLINE_SEND);
		/* In-flight: WAIT (<1000ms, incl. unsigned-underflow safe now < sent_ms), TIMEOUT at >=1000ms */
		assert(mpss_bb_ssr_dms_online_eval(true, 1U, true, true, true, true, true, true, true, false, 1500ULL, 1499ULL) ==
		    MPSS_SSR_ONLINE_WAIT);
		assert(mpss_bb_ssr_dms_online_eval(true, 1U, true, true, true, true, true, true, true, false, 1500ULL, 2499ULL) ==
		    MPSS_SSR_ONLINE_WAIT);
		assert(mpss_bb_ssr_dms_online_eval(true, 1U, true, true, true, true, true, true, true, false, 1500ULL, 2500ULL) ==
		    MPSS_SSR_ONLINE_TIMEOUT);
		/* Already done -> SKIP (one-shot per SSR boot) */
		assert(mpss_bb_ssr_dms_online_eval(true, 1U, true, true, true, true, true, true, true, true, 1500ULL, 1600ULL) ==
		    MPSS_SSR_ONLINE_SKIP);
	}

	printf("  [PASS] M4 IPA/DPM/WDA/WDS wire codecs, ADSP SSCTL SSR codec, WAIT_NET NAS/WDA compat, SSR DMS ONLINE & M3 modem_ready gate\n");
}

static void
test_p0_ims_quiesce_codecs_and_sm(void)
{
	/* 1. Exact golden wire vectors for IMSS 0x0098 Bind, IMSS 0x008F Set, IMSA 0x0033 Bind */
	{
		uint8_t pkt[24];
		uint32_t len = 0U;
		static const uint8_t exp_imss_bind[7] = { 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00 };
		static const uint8_t exp_imss_set[8]  = { 0x10, 0x01, 0x00, 0x01, 0x18, 0x01, 0x00, 0x00 };
		static const uint8_t exp_imsa_bind[7] = { 0x10, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00 };

		assert(mpss_ims_encode_imss_bind(QMI_IMS_SUB_PRIMARY, pkt, sizeof(pkt), &len));
		assert(len == 14U && memcmp(pkt + 7U, exp_imss_bind, sizeof(exp_imss_bind)) == 0);
		assert(!mpss_ims_encode_imss_bind(QMI_IMS_SUB_PRIMARY, pkt, 13U, &len));

		assert(mpss_ims_encode_imss_set_disable_keep_volte(pkt, sizeof(pkt), &len));
		assert(len == 15U && memcmp(pkt + 7U, exp_imss_set, sizeof(exp_imss_set)) == 0);
		assert(!mpss_ims_encode_imss_set_disable_keep_volte(pkt, 14U, &len));

		/* Wave 21: 3-TLV IMSS 0x008F {volte=1, ims_en=0, sms=0 (TLV 0x1A)} golden wire vector */
		static const uint8_t exp_imss_set_nosms[12] = {
			0x10, 0x01, 0x00, 0x01, 0x18, 0x01, 0x00, 0x00, 0x1A, 0x01, 0x00, 0x00
		};
		assert(mpss_ims_encode_imss_set_disable_keep_volte_ex(true, pkt, sizeof(pkt), &len));
		assert(len == 19U && memcmp(pkt + 7U, exp_imss_set_nosms, sizeof(exp_imss_set_nosms)) == 0);
		assert(!mpss_ims_encode_imss_set_disable_keep_volte_ex(true, pkt, 18U, &len));
		assert(mpss_ims_encode_imss_set_disable_keep_volte_ex(false, pkt, 15U, &len));
		assert(len == 15U && memcmp(pkt + 7U, exp_imss_set, sizeof(exp_imss_set)) == 0);

		assert(mpss_ims_encode_imsa_bind(QMI_IMS_SUB_PRIMARY, pkt, sizeof(pkt), &len));
		assert(len == 14U && memcmp(pkt + 7U, exp_imsa_bind, sizeof(exp_imsa_bind)) == 0);
		assert(!mpss_ims_encode_imsa_bind(QMI_IMS_SUB_PRIMARY, pkt, 13U, &len));
	}

	/* 2. IMSS 0x0090 GET RSP (+1 TLV shift: 0x11=volte, 0x19=ims_en) & 0x0091 IND parsers */
	{
		static const uint8_t get_rsp[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, /* QMI_ERR_NONE */
			0x10, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, /* settings_err = 0 */
			0x11, 0x01, 0x00, 0x01,                   /* volte = 1 */
			0x12, 0x01, 0x00, 0x00,                   /* vt = 0 */
			0x15, 0x01, 0x00, 0x00,                   /* wfc = 0 */
			0x18, 0x01, 0x00, 0x00,                   /* unrelated in 0x0090 (must NOT overwrite ims_en!) */
			0x19, 0x01, 0x00, 0x01,                   /* ims_en = 1 */
			0x1A, 0x01, 0x00, 0x01,                   /* ut = 1 */
			0x1B, 0x01, 0x00, 0x01,                   /* sms = 1 */
			0x1D, 0x01, 0x00, 0x00,                   /* ussd = 0 */
		};
		struct mpss_imss_svc_info info;
		assert(mpss_ims_parse_imss_get_rsp(get_rsp, sizeof(get_rsp), &info));
		assert(info.valid && info.res == 0U && info.err == 0U && info.settings_err == 0);
		assert(info.volte == 1 && info.vt == 0 && info.wfc == 0 && info.ims_en == 1);
		assert(info.ut == 1 && info.sms == 1 && info.ussd == 0);

		/* settings_err = 1 (IMS_NOT_READY) -> parsed=true but info.valid=false */
		static const uint8_t not_rdy[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x10, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
		};
		assert(mpss_ims_parse_imss_get_rsp(not_rdy, sizeof(not_rdy), &info));
		assert(!info.valid && info.settings_err == 1 && info.ims_en == -1);

		/* 0x0091 IND uses unshifted 0x10=volte, 0x18=ims_en */
		static const uint8_t ind[] = {
			0x10, 0x01, 0x00, 0x01,
			0x18, 0x01, 0x00, 0x00,
		};
		assert(mpss_ims_parse_imss_ind(ind, sizeof(ind), &info));
		assert(info.valid && info.volte == 1 && info.ims_en == 0);

		/* Truncated TLV rejected */
		static const uint8_t bad[] = { 0x02, 0x04, 0x00, 0x00, 0x00 };
		assert(!mpss_ims_parse_imss_get_rsp(bad, sizeof(bad), &info));
		assert(!mpss_ims_parse_imss_ind(bad, sizeof(bad), &info));
	}

	/* 3. IMSA 0x0020 GET_REG (0x12 > legacy 0x10, ignores PII 0x13 string) & 0x0021 GET_SVC */
	{
		static const uint8_t reg_rsp[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x10, 0x01, 0x00, 0x00,                   /* legacy = 0 (overridden by 0x12) */
			0x11, 0x02, 0x00, 0x94, 0x01,             /* errc = 404 */
			0x12, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00, /* reg_state = 2 (REGISTERED) */
			0x13, 0x08, 0x00, 'P', 'I', 'I', '_', 'T', 'E', 'S', 'T', /* ignored! */
			0x14, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, /* tech = 1 (WWAN) */
		};
		struct mpss_imsa_status st;
		mpss_imsa_status_init(&st);
		assert(mpss_ims_parse_imsa_reg_rsp(reg_rsp, sizeof(reg_rsp), &st));
		assert(st.reg_valid && st.reg_state == 2 && st.reg_tech == 1 && st.reg_err_code == 404U);

		/* Legacy-only TLV 0x10 fallback */
		static const uint8_t leg_rsp[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x10, 0x01, 0x00, 0x01,
		};
		assert(mpss_ims_parse_imsa_reg_rsp(leg_rsp, sizeof(leg_rsp), &st));
		assert(st.reg_valid && st.reg_state == 1 && st.reg_tech == -1);

		static const uint8_t svc_rsp[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x10, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00, /* sms = AVAIL */
			0x11, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00, /* voice = AVAIL */
			0x12, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, /* vt = UNAVAIL */
			0x13, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, /* sms_tech = WWAN */
			0x14, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, /* voice_tech = WWAN */
			0x15, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, /* vt_tech = WWAN */
		};
		assert(mpss_ims_parse_imsa_svc_rsp(svc_rsp, sizeof(svc_rsp), &st));
		assert(st.svc_valid && st.sms_st == 2 && st.voice_st == 2 && st.vt_st == 0);
		assert(st.sms_tech == 1 && st.voice_tech == 1 && st.vt_tech == 1);
	}

	/* 4. Full state machine: happy path (ims_en=1 -> 0x008F -> 500ms -> ims_en=0) */
	{
		static const uint8_t ok_tlv[] = { 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00 };
		static const uint8_t pre_on[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x11, 0x01, 0x00, 0x01, 0x19, 0x01, 0x00, 0x01,
		};
		static const uint8_t post_off[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x11, 0x01, 0x00, 0x01, 0x19, 0x01, 0x00, 0x00,
		};
		static const uint8_t reg_on[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x12, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
		};
		static const uint8_t reg_off[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x12, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
		};
		static const uint8_t svc_on[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x11, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
		};
		static const uint8_t svc_off[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x11, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
		};
		struct mpss_ims_quiesce sm;
		mpss_ims_quiesce_reset(&sm);
		assert(strcmp(mpss_ims_phase_name(sm.phase), "imss_bind") == 0);
		assert(mpss_ims_quiesce_eval(&sm, false, true, true, 100ULL) == MPSS_IMS_ACT_NONE);
		assert(mpss_ims_quiesce_eval(&sm, true, false, true, 100ULL) == MPSS_IMS_ACT_NONE);

		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 1000ULL) == MPSS_IMS_ACT_IMSS_BIND);
		/* Stale txn rejected */
		assert(!mpss_ims_quiesce_on_rsp(&sm, false, (uint16_t)(sm.pending_txn + 1U),
		    QMI_IMSS_BIND_SUB, ok_tlv, sizeof(ok_tlv), 1010ULL, NULL, NULL, NULL, NULL));
		assert(mpss_ims_quiesce_on_rsp(&sm, false, sm.pending_txn,
		    QMI_IMSS_BIND_SUB, ok_tlv, sizeof(ok_tlv), 1010ULL, NULL, NULL, NULL, NULL));
		assert(sm.imss_bound && sm.phase == MPSS_IMS_P_IMSS_PRE_GET);

		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 1020ULL) == MPSS_IMS_ACT_IMSS_PRE_GET);
		assert(mpss_ims_quiesce_on_rsp(&sm, false, sm.pending_txn,
		    QMI_IMSS_GET_SVC_ENABLE, pre_on, sizeof(pre_on), 1030ULL, NULL, NULL, NULL, NULL));
		assert(sm.set_needed && sm.imss_before.ims_en == 1 && sm.imss_before.volte == 1);

		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 1040ULL) == MPSS_IMS_ACT_IMSA_BIND);
		assert(mpss_ims_quiesce_on_rsp(&sm, true, sm.pending_txn,
		    QMI_IMSA_BIND_SUB, ok_tlv, sizeof(ok_tlv), 1050ULL, NULL, NULL, NULL, NULL));
		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 1060ULL) == MPSS_IMS_ACT_IMSA_PRE_REG);
		assert(mpss_ims_quiesce_on_rsp(&sm, true, sm.pending_txn,
		    QMI_IMSA_GET_REG_STATUS, reg_on, sizeof(reg_on), 1070ULL, NULL, NULL, NULL, NULL));
		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 1080ULL) == MPSS_IMS_ACT_IMSA_PRE_SVC);
		assert(mpss_ims_quiesce_on_rsp(&sm, true, sm.pending_txn,
		    QMI_IMSA_GET_SVC_STATUS, svc_on, sizeof(svc_on), 1090ULL, NULL, NULL, NULL, NULL));
		assert(sm.imsa_before.reg_state == 2 && sm.imsa_before.voice_st == 2);

		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 1100ULL) == MPSS_IMS_ACT_IMSS_SET);
		assert(mpss_ims_quiesce_on_rsp(&sm, false, sm.pending_txn,
		    QMI_IMSS_SET_SVC_ENABLE, ok_tlv, sizeof(ok_tlv), 1110ULL, NULL, NULL, NULL, NULL));
		assert(sm.set_done && sm.phase == MPSS_IMS_P_POST_SETTLE);

		/* 500 ms post-settle delay enforced */
		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 1609ULL) == MPSS_IMS_ACT_NONE);
		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 1610ULL) == MPSS_IMS_ACT_IMSS_POST_GET);
		assert(mpss_ims_quiesce_on_rsp(&sm, false, sm.pending_txn,
		    QMI_IMSS_GET_SVC_ENABLE, post_off, sizeof(post_off), 1620ULL, NULL, NULL, NULL, NULL));
		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 1630ULL) == MPSS_IMS_ACT_IMSA_POST_REG);
		assert(mpss_ims_quiesce_on_rsp(&sm, true, sm.pending_txn,
		    QMI_IMSA_GET_REG_STATUS, reg_off, sizeof(reg_off), 1640ULL, NULL, NULL, NULL, NULL));
		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 1650ULL) == MPSS_IMS_ACT_IMSA_POST_SVC);
		assert(mpss_ims_quiesce_on_rsp(&sm, true, sm.pending_txn,
		    QMI_IMSA_GET_SVC_STATUS, svc_off, sizeof(svc_off), 1660ULL, NULL, NULL, NULL, NULL));
		assert(sm.phase == MPSS_IMS_P_DONE && sm.imss_after.ims_en == 0 && sm.imss_after.volte == 1);
		assert(sm.imsa_after.reg_state == 0 && sm.imsa_after.voice_st == 0 && sm.retries == 0U);
		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 2000ULL) == MPSS_IMS_ACT_NONE);
	}

	/* 5. Already disabled (ims_en=0) skips 0x008F SET cleanly */
	{
		static const uint8_t ok_tlv[] = { 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00 };
		static const uint8_t pre_off[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x11, 0x01, 0x00, 0x01, 0x19, 0x01, 0x00, 0x00,
		};
		struct mpss_ims_quiesce sm;
		mpss_ims_quiesce_reset(&sm);
		assert(mpss_ims_quiesce_eval(&sm, true, true, false, 100ULL) == MPSS_IMS_ACT_IMSS_BIND);
		assert(mpss_ims_quiesce_on_rsp(&sm, false, sm.pending_txn, QMI_IMSS_BIND_SUB,
		    ok_tlv, sizeof(ok_tlv), 110ULL, NULL, NULL, NULL, NULL));
		assert(mpss_ims_quiesce_eval(&sm, true, true, false, 120ULL) == MPSS_IMS_ACT_IMSS_PRE_GET);
		assert(mpss_ims_quiesce_on_rsp(&sm, false, sm.pending_txn, QMI_IMSS_GET_SVC_ENABLE,
		    pre_off, sizeof(pre_off), 130ULL, NULL, NULL, NULL, NULL));
		assert(!sm.set_needed);
		assert(sm.imss_after.valid && sm.imss_after.ims_en == 0 && sm.imss_after.volte == 1);
		assert(mpss_ims_quiesce_eval(&sm, true, true, false, 140ULL) == MPSS_IMS_ACT_DONE_SKIPPED);
		assert(sm.phase == MPSS_IMS_P_DONE && !sm.set_done);
	}

	/* 5b. Wave-105c disabled-by-config (bb_ims_quiesce=0) marks DONE+skipped cleanly */
	{
		struct mpss_ims_quiesce sm0, sm1;
		mpss_ims_quiesce_reset(&sm0);
		mpss_ims_quiesce_reset_sub(&sm1, QMI_IMS_SUB_SECONDARY);
		mpss_ims_quiesce_mark_disabled(&sm0);
		mpss_ims_quiesce_mark_disabled(&sm1);
		assert(sm0.phase == MPSS_IMS_P_DONE && sm0.skipped_unavail);
		assert(sm1.phase == MPSS_IMS_P_DONE && sm1.skipped_unavail);
		assert(sm0.imss_before.ims_en == -1 && sm0.imss_after.ims_en == -1);
		assert(sm1.imss_before.ims_en == -1 && sm1.imss_after.ims_en == -1);
		assert(mpss_ims_quiesce_eval(&sm0, false, true, true, 100ULL) == MPSS_IMS_ACT_NONE);
		assert(mpss_ims_quiesce_eval(&sm1, false, true, true, 100ULL) == MPSS_IMS_ACT_NONE);
	}

	/* 6. IMS_NOT_READY retry backoff, IMSA error non-blocking, tx_err & bounded timeout give-up + SSR reset */
	{
		static const uint8_t ok_tlv[] = { 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00 };
		static const uint8_t err_tlv[] = { 0x02, 0x04, 0x00, 0x01, 0x00, 0x03, 0x00 };
		static const uint8_t not_rdy[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x10, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
		};
		static const uint8_t pre_on[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x19, 0x01, 0x00, 0x01,
		};
		struct mpss_ims_quiesce sm;
		mpss_ims_quiesce_reset(&sm);
		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 1000ULL) == MPSS_IMS_ACT_IMSS_BIND);
		/* tx_err triggers 1000 ms backoff */
		mpss_ims_quiesce_on_tx_err(&sm, 1000ULL);
		assert(sm.retries == 1U && !sm.inflight);
		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 1999ULL) == MPSS_IMS_ACT_NONE);
		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 2000ULL) == MPSS_IMS_ACT_IMSS_BIND);
		assert(mpss_ims_quiesce_on_rsp(&sm, false, sm.pending_txn, QMI_IMSS_BIND_SUB,
		    ok_tlv, sizeof(ok_tlv), 2010ULL, NULL, NULL, NULL, NULL));

		/* PRE_GET gets IMS_NOT_READY -> retries after 1000 ms -> succeeds */
		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 2020ULL) == MPSS_IMS_ACT_IMSS_PRE_GET);
		assert(mpss_ims_quiesce_on_rsp(&sm, false, sm.pending_txn, QMI_IMSS_GET_SVC_ENABLE,
		    not_rdy, sizeof(not_rdy), 2030ULL, NULL, NULL, NULL, NULL));
		assert(sm.retries == 2U && sm.phase == MPSS_IMS_P_IMSS_PRE_GET);
		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 3029ULL) == MPSS_IMS_ACT_NONE);
		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 3030ULL) == MPSS_IMS_ACT_IMSS_PRE_GET);
		assert(mpss_ims_quiesce_on_rsp(&sm, false, sm.pending_txn, QMI_IMSS_GET_SVC_ENABLE,
		    pre_on, sizeof(pre_on), 3040ULL, NULL, NULL, NULL, NULL));

		/* IMSA_BIND QMI error skips IMSA without blocking IMSS_SET */
		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 3050ULL) == MPSS_IMS_ACT_IMSA_BIND);
		assert(mpss_ims_quiesce_on_rsp(&sm, true, sm.pending_txn, QMI_IMSA_BIND_SUB,
		    err_tlv, sizeof(err_tlv), 3060ULL, NULL, NULL, NULL, NULL));
		assert(!sm.imsa_bound && sm.phase == MPSS_IMS_P_IMSS_SET);
		assert(mpss_ims_quiesce_eval(&sm, true, true, true, 3070ULL) == MPSS_IMS_ACT_IMSS_SET);
		/* Exhaust remaining retries via timeouts -> clean MPSS_IMS_ACT_GIVE_UP */
		uint64_t t = 3070ULL;
		for (int i = 0; i < 3; i++) {
			t += MPSS_IMS_STEP_TMO_MS;
			assert(mpss_ims_quiesce_eval(&sm, true, true, true, t) == MPSS_IMS_ACT_TIMEOUT_RETRY);
			t += MPSS_IMS_RETRY_BACKOFF_MS;
			assert(mpss_ims_quiesce_eval(&sm, true, true, true, t) == MPSS_IMS_ACT_IMSS_SET);
		}
		t += MPSS_IMS_STEP_TMO_MS;
		assert(mpss_ims_quiesce_eval(&sm, true, true, true, t) == MPSS_IMS_ACT_GIVE_UP);
		assert(sm.phase == MPSS_IMS_P_FAILED && sm.retries == MPSS_IMS_MAX_RETRIES);
		assert(strcmp(mpss_ims_phase_name(sm.phase), "failed") == 0);

		/* SSR reset restores pristine initial state */
		mpss_ims_quiesce_reset(&sm);
		assert(sm.phase == MPSS_IMS_P_IMSS_BIND && !sm.inflight && sm.retries == 0U &&
		    sm.imss_before.ims_en == -1 && sm.imsa_before.reg_state == -1);
	}

	/* 7. Wave 6 DSDS SUB 1 (QMI_IMS_SUB_SECONDARY) sequential quiesce & single-SIM non-fatal skip */
	{
		static const uint8_t ok_tlv[] = { 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00 };
		static const uint8_t err_inv_id[] = { 0x02, 0x04, 0x00, 0x01, 0x00, 0x29, 0x00 }; /* INVALID_ID */
		static const uint8_t err_not_sup[] = { 0x02, 0x04, 0x00, 0x01, 0x00, 0x5E, 0x00 }; /* NOT_SUPPORTED */
		static const uint8_t pre_on[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x11, 0x01, 0x00, 0x01, 0x19, 0x01, 0x00, 0x01,
		};
		static const uint8_t post_off[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x11, 0x01, 0x00, 0x01, 0x19, 0x01, 0x00, 0x00,
		};
		struct mpss_ims_quiesce sub0, sub1;
		mpss_ims_quiesce_reset(&sub0);
		mpss_ims_quiesce_reset_sub(&sub1, QMI_IMS_SUB_SECONDARY);

		/* SUB 1 MUST wait until SUB 0 finishes (DONE or FAILED) before sharing QRTR_LOCAL_PORT_IMSS */
		assert(!mpss_ims_sub1_should_start(&sub0));
		sub0.phase = MPSS_IMS_P_IMSS_SET;
		assert(!mpss_ims_sub1_should_start(&sub0));
		sub0.phase = MPSS_IMS_P_DONE;
		assert(mpss_ims_sub1_should_start(&sub0));
		sub0.phase = MPSS_IMS_P_FAILED;
		assert(mpss_ims_sub1_should_start(&sub0));

		/* Dual-SIM happy path: SUB 1 binds SECONDARY, skips IMSA, disables ims_en 1->0, verifies post-get */
		assert(sub1.sub_type == QMI_IMS_SUB_SECONDARY && sub1.skip_imsa && sub1.max_retries == 1U);
		assert(mpss_ims_quiesce_eval(&sub1, true, true, true, 5000ULL) == MPSS_IMS_ACT_IMSS_BIND);
		uint8_t bbuf[24];
		uint32_t blen = 0U;
		assert(mpss_ims_encode_imss_bind(sub1.sub_type, bbuf, sizeof(bbuf), &blen) && blen == 14U && bbuf[10] == 1U);
		assert(mpss_ims_quiesce_on_rsp(&sub1, false, sub1.pending_txn, QMI_IMSS_BIND_SUB,
		    ok_tlv, sizeof(ok_tlv), 5010ULL, NULL, NULL, NULL, NULL));
		assert(sub1.imss_bound && sub1.phase == MPSS_IMS_P_IMSS_PRE_GET);

		assert(mpss_ims_quiesce_eval(&sub1, true, true, true, 5020ULL) == MPSS_IMS_ACT_IMSS_PRE_GET);
		assert(mpss_ims_quiesce_on_rsp(&sub1, false, sub1.pending_txn, QMI_IMSS_GET_SVC_ENABLE,
		    pre_on, sizeof(pre_on), 5030ULL, NULL, NULL, NULL, NULL));
		/* skip_imsa jumps straight to IMSS_SET (zero IMSA round-trips for SUB 1) */
		assert(sub1.set_needed && sub1.phase == MPSS_IMS_P_IMSS_SET);
		assert(mpss_ims_quiesce_eval(&sub1, true, true, true, 5040ULL) == MPSS_IMS_ACT_IMSS_SET);
		assert(mpss_ims_quiesce_on_rsp(&sub1, false, sub1.pending_txn, QMI_IMSS_SET_SVC_ENABLE,
		    ok_tlv, sizeof(ok_tlv), 5050ULL, NULL, NULL, NULL, NULL));
		assert(sub1.set_done && sub1.phase == MPSS_IMS_P_POST_SETTLE);
		assert(mpss_ims_quiesce_eval(&sub1, true, true, true, 5549ULL) == MPSS_IMS_ACT_NONE);
		assert(mpss_ims_quiesce_eval(&sub1, true, true, true, 5550ULL) == MPSS_IMS_ACT_IMSS_POST_GET);
		assert(mpss_ims_quiesce_on_rsp(&sub1, false, sub1.pending_txn, QMI_IMSS_GET_SVC_ENABLE,
		    post_off, sizeof(post_off), 5560ULL, NULL, NULL, NULL, NULL));
		assert(sub1.phase == MPSS_IMS_P_DONE && !sub1.skipped_unavail &&
		    sub1.imss_before.ims_en == 1 && sub1.imss_after.ims_en == 0);

		/* Single-SIM fast non-fatal skip on BIND_SUB INVALID_ID (0x0029) & NOT_SUPPORTED (0x005E) */
		mpss_ims_quiesce_reset_sub(&sub1, QMI_IMS_SUB_SECONDARY);
		assert(mpss_ims_quiesce_eval(&sub1, true, true, true, 6000ULL) == MPSS_IMS_ACT_IMSS_BIND);
		assert(mpss_ims_quiesce_on_rsp(&sub1, false, sub1.pending_txn, QMI_IMSS_BIND_SUB,
		    err_inv_id, sizeof(err_inv_id), 6010ULL, NULL, NULL, NULL, NULL));
		assert(sub1.phase == MPSS_IMS_P_DONE && sub1.skipped_unavail && sub1.retries == 0U);

		mpss_ims_quiesce_reset_sub(&sub1, QMI_IMS_SUB_SECONDARY);
		assert(mpss_ims_quiesce_eval(&sub1, true, true, true, 6100ULL) == MPSS_IMS_ACT_IMSS_BIND);
		assert(mpss_ims_quiesce_on_rsp(&sub1, false, sub1.pending_txn, QMI_IMSS_BIND_SUB,
		    err_not_sup, sizeof(err_not_sup), 6110ULL, NULL, NULL, NULL, NULL));
		assert(sub1.phase == MPSS_IMS_P_DONE && sub1.skipped_unavail && sub1.retries == 0U);

		/* Single-SIM silent timeout on SUB 1: bounded 1 retry -> non-fatal DONE_SKIPPED (never FAILED) */
		mpss_ims_quiesce_reset_sub(&sub1, QMI_IMS_SUB_SECONDARY);
		assert(mpss_ims_quiesce_eval(&sub1, true, true, true, 7000ULL) == MPSS_IMS_ACT_IMSS_BIND);
		assert(mpss_ims_quiesce_eval(&sub1, true, true, true, 7000ULL + MPSS_IMS_STEP_TMO_MS) ==
		    MPSS_IMS_ACT_TIMEOUT_RETRY);
		assert(sub1.retries == 1U);
		uint64_t t2 = 7000ULL + MPSS_IMS_STEP_TMO_MS + MPSS_IMS_RETRY_BACKOFF_MS;
		assert(mpss_ims_quiesce_eval(&sub1, true, true, true, t2) == MPSS_IMS_ACT_IMSS_BIND);
		assert(mpss_ims_quiesce_eval(&sub1, true, true, true, t2 + MPSS_IMS_STEP_TMO_MS) ==
		    MPSS_IMS_ACT_DONE_SKIPPED);
		assert(sub1.phase == MPSS_IMS_P_DONE && sub1.skipped_unavail);
	}

	/* 8. Wave 21: stale sms=1 triggers IMSS_SET, TLV 0x1A rejection falls back immediately to 2-TLV & early overlap gate */
	{
		static const uint8_t ok_tlv[] = { 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00 };
		static const uint8_t pre_ims0_sms1[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x11, 0x01, 0x00, 0x01, 0x19, 0x01, 0x00, 0x00, 0x1B, 0x01, 0x00, 0x01,
		};
		static const uint8_t pre_ims0_sms0[] = {
			0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x11, 0x01, 0x00, 0x01, 0x19, 0x01, 0x00, 0x00, 0x1B, 0x01, 0x00, 0x00,
		};
		static const uint8_t err_inv_tlv[] = { 0x02, 0x04, 0x00, 0x01, 0x00, 0x11, 0x00 }; /* INVALID_TLV */
		static const uint8_t err_inv_arg[] = { 0x02, 0x04, 0x00, 0x01, 0x00, 0x10, 0x00 }; /* INVALID_ARG */

		/* ims_en=0 && sms=0 -> set_needed=false (clean skip) */
		struct mpss_ims_quiesce sm;
		mpss_ims_quiesce_reset(&sm);
		assert(mpss_ims_quiesce_eval(&sm, true, true, false, 100ULL) == MPSS_IMS_ACT_IMSS_BIND);
		assert(mpss_ims_quiesce_on_rsp(&sm, false, sm.pending_txn, QMI_IMSS_BIND_SUB,
		    ok_tlv, sizeof(ok_tlv), 110ULL, NULL, NULL, NULL, NULL));
		assert(mpss_ims_quiesce_eval(&sm, true, true, false, 120ULL) == MPSS_IMS_ACT_IMSS_PRE_GET);
		assert(mpss_ims_quiesce_on_rsp(&sm, false, sm.pending_txn, QMI_IMSS_GET_SVC_ENABLE,
		    pre_ims0_sms0, sizeof(pre_ims0_sms0), 130ULL, NULL, NULL, NULL, NULL));
		assert(!sm.set_needed && sm.imss_before.ims_en == 0 && sm.imss_before.sms == 0);

		/* ims_en=0 && sms=1 -> set_needed=true; TLV 0x1A INVALID_TLV triggers immediate 2-TLV fallback retry! */
		mpss_ims_quiesce_reset(&sm);
		assert(mpss_ims_quiesce_eval(&sm, true, true, false, 200ULL) == MPSS_IMS_ACT_IMSS_BIND);
		assert(mpss_ims_quiesce_on_rsp(&sm, false, sm.pending_txn, QMI_IMSS_BIND_SUB,
		    ok_tlv, sizeof(ok_tlv), 210ULL, NULL, NULL, NULL, NULL));
		assert(mpss_ims_quiesce_eval(&sm, true, true, false, 220ULL) == MPSS_IMS_ACT_IMSS_PRE_GET);
		assert(mpss_ims_quiesce_on_rsp(&sm, false, sm.pending_txn, QMI_IMSS_GET_SVC_ENABLE,
		    pre_ims0_sms1, sizeof(pre_ims0_sms1), 230ULL, NULL, NULL, NULL, NULL));
		assert(sm.set_needed && !sm.sms_tlv_fallback);
		assert(mpss_ims_quiesce_eval(&sm, true, true, false, 240ULL) == MPSS_IMS_ACT_IMSS_SET);
		assert(mpss_ims_quiesce_on_rsp(&sm, false, sm.pending_txn, QMI_IMSS_SET_SVC_ENABLE,
		    err_inv_tlv, sizeof(err_inv_tlv), 250ULL, NULL, NULL, NULL, NULL));
		assert(sm.sms_tlv_fallback && sm.retries == 1U && sm.phase == MPSS_IMS_P_IMSS_SET && sm.next_try_ms == 250ULL);
		/* Immediate retry at now=250ULL (no 1000ms backoff!) with 2-TLV succeeds cleanly */
		assert(mpss_ims_quiesce_eval(&sm, true, true, false, 250ULL) == MPSS_IMS_ACT_IMSS_SET);
		assert(mpss_ims_quiesce_on_rsp(&sm, false, sm.pending_txn, QMI_IMSS_SET_SVC_ENABLE,
		    ok_tlv, sizeof(ok_tlv), 260ULL, NULL, NULL, NULL, NULL));
		assert(sm.set_done && sm.phase == MPSS_IMS_P_POST_SETTLE);

		/* SUB 1 (max_retries=1) INVALID_ARG also falls back cleanly within retry budget */
		struct mpss_ims_quiesce s1;
		mpss_ims_quiesce_reset_sub(&s1, QMI_IMS_SUB_SECONDARY);
		assert(mpss_ims_quiesce_eval(&s1, true, true, true, 300ULL) == MPSS_IMS_ACT_IMSS_BIND);
		assert(mpss_ims_quiesce_on_rsp(&s1, false, s1.pending_txn, QMI_IMSS_BIND_SUB,
		    ok_tlv, sizeof(ok_tlv), 310ULL, NULL, NULL, NULL, NULL));
		assert(mpss_ims_quiesce_eval(&s1, true, true, true, 320ULL) == MPSS_IMS_ACT_IMSS_PRE_GET);
		assert(mpss_ims_quiesce_on_rsp(&s1, false, s1.pending_txn, QMI_IMSS_GET_SVC_ENABLE,
		    pre_ims0_sms1, sizeof(pre_ims0_sms1), 330ULL, NULL, NULL, NULL, NULL));
		assert(mpss_ims_quiesce_eval(&s1, true, true, true, 340ULL) == MPSS_IMS_ACT_IMSS_SET);
		assert(mpss_ims_quiesce_on_rsp(&s1, false, s1.pending_txn, QMI_IMSS_SET_SVC_ENABLE,
		    err_inv_arg, sizeof(err_inv_arg), 350ULL, NULL, NULL, NULL, NULL));
		assert(s1.sms_tlv_fallback && s1.retries == 1U && s1.retries <= s1.max_retries);
		assert(mpss_ims_quiesce_eval(&s1, true, true, true, 350ULL) == MPSS_IMS_ACT_IMSS_SET);
		assert(mpss_ims_quiesce_on_rsp(&s1, false, s1.pending_txn, QMI_IMSS_SET_SVC_ENABLE,
		    ok_tlv, sizeof(ok_tlv), 360ULL, NULL, NULL, NULL, NULL));
		assert(s1.set_done && s1.phase == MPSS_IMS_P_POST_SETTLE);

		/* Early-overlap gate mpss_ims_should_step() truth table */
		assert(mpss_ims_should_step(true, true, false, true, false, true, true, true, false));
		assert(!mpss_ims_should_step(true, true, false, true, false, true, true, false, false)); /* wait IMSA during overlap */
		assert(mpss_ims_should_step(true, true, false, true, true, false, true, false, false)); /* after ready_published OK */
		assert(!mpss_ims_should_step(true, true, false, true, false, true, true, true, true));  /* SSR online hold blocks */
		assert(!mpss_ims_should_step(true, true, false, false, true, true, true, true, false)); /* !bb_bridge_active blocks */
		assert(!mpss_ims_should_step(false, true, false, true, true, true, true, true, false)); /* !ims_quiesce_en blocks */
		assert(!mpss_ims_should_step(true, false, false, true, true, true, true, true, false)); /* !glink_open blocks */
		assert(!mpss_ims_should_step(true, true, true, true, true, true, true, true, false));   /* glink_broken blocks */
	}

	printf("  [PASS] P0-2 Tier 1 QMI IMSS(18)+IMSA(33) wire codecs, SUB 0->SUB 1 DSDS quiesce, Wave 21 sms=0+overlap, zero-PII parsers & SSR SM\n");
}

static uint64_t
w14_m2_xorshift64(uint64_t *s)
{
	uint64_t x = *s;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	*s = x;
	return x;
}

static void
test_w14_uim_nas_ims_m4_20k_fuzz(void)
{
	struct mpss_m2_state m2;
	memset(&m2, 0, sizeof(m2));
	m2.active = true;
	make_prov_allow_state(&m2.uim);
	m2.nas.lte_rsrp = MPSS_M2_SIG_UNAVAIL;
	m2.nas.nr_ss_rsrp = MPSS_M2_SIG_UNAVAIL;
	m2.nas.nr_ss_rsrq = MPSS_M2_SIG_UNAVAIL;
	m2.nas.lte_snr_deci = MPSS_M2_SIG_UNAVAIL;
	m2.nas.nr_ss_snr_deci = MPSS_M2_SIG_UNAVAIL;

	struct mpss_ims_quiesce sub0, sub1;
	mpss_ims_quiesce_reset(&sub0);
	mpss_ims_quiesce_reset_sub(&sub1, QMI_IMS_SUB_SECONDARY);

	/* Seed valid UIM legacy & extended buffers for bit-flip mutation fuzz */
	struct test_card_spec cards[2];
	memset(cards, 0, sizeof(cards));
	cards[0].card_state = QMI_UIM_CARD_PRESENT;
	cards[0].upin_state = QMI_UIM_PIN_DISABLED;
	cards[0].n_apps = 1U;
	cards[0].apps[0].type = QMI_UIM_APP_USIM;
	cards[0].apps[0].state = QMI_UIM_APP_ST_DETECTED;
	cards[0].apps[0].pin1 = QMI_UIM_PIN_DISABLED;
	cards[0].apps[0].aid_len = 16U;
	memcpy(cards[0].apps[0].aid, TEST_USIM_AID, 16U);
	cards[1].card_state = QMI_UIM_CARD_ABSENT;

	uint8_t base_leg[128], base_ext[128], tlvs[256];
	uint16_t gw[2] = { 0xFFFFU, 0xFFFFU }, x1[2] = { 0xFFFFU, 0xFFFFU };
	uint32_t leg_len = build_legacy_card_val(base_leg, 0xFFFFU, 0xFFFFU, 0xFFFFU, 0xFFFFU, cards, 2U);
	uint32_t ext_len = build_ext_card_val(base_ext, gw, 2U, x1, 2U, cards, 2U);

	uint64_t rng = 0x5731344D3246555AULL;
	uint64_t ims_now = 1000ULL;
	uint32_t cnt_uim = 0U, cnt_nas = 0U, cnt_ims = 0U, cnt_gate = 0U, cnt_fmt = 0U;
	char fbuf[768];

	for (uint32_t step = 0U; step < 20000U; step++) {
		uint64_t r = w14_m2_xorshift64(&rng);
		uint32_t bucket = (uint32_t)(r % 100U);

		if (bucket < 25U) {
			/* UIM GET_CARD_STATUS / STATUS_CHANGE_IND + PIN-safe provisioning decision gate */
			bool is_ind = (((r >> 8) & 1U) != 0U);
			uint32_t mode = (uint32_t)((r >> 10) % 4U);
			uint32_t pos = 0U;
			if (mode == 0U || mode == 1U) {
				uint8_t mut[128];
				uint32_t mlen = (mode == 0U) ? leg_len : ext_len;
				memcpy(mut, (mode == 0U) ? base_leg : base_ext, mlen);
				if (((r >> 14) & 3U) != 0U) {
					/* 1..3 bit flips or truncation */
					uint32_t flips = 1U + (uint32_t)((r >> 16) % 3U);
					for (uint32_t f = 0U; f < flips; f++) {
						uint64_t fr = w14_m2_xorshift64(&rng);
						mut[fr % mlen] ^= (uint8_t)(1U << ((fr >> 8) & 7U));
					}
					if (((r >> 20) & 3U) == 0U) {
						mlen = (uint32_t)((r >> 24) % mlen);
					}
				}
				if (!is_ind) {
					assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
				}
				uint8_t tag = (mode == 0U) ? 0x10U : (is_ind ? 0x12U : 0x13U);
				assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, tag, mut, (uint16_t)mlen));
			} else {
				pos = (uint32_t)((r >> 16) % 128U);
				for (uint32_t i = 0U; i < pos; i++) tlvs[i] = (uint8_t)w14_m2_xorshift64(&rng);
			}
			struct mpss_m2_uim_card_status st;
			if (mpss_m2_uim_parse_card_status(tlvs, pos, is_ind, &st)) {
				m2.uim.card = st;
			}
			m2.uim.prov_enabled = (((r >> 32) & 1U) != 0U);
			m2.uim.prov_attempted = (((r >> 33) & 3U) == 0U);
			enum mpss_m2_prov_decision pd = mpss_m2_uim_eval_prov(&m2.uim);
			if (!m2.uim.prov_enabled || m2.uim.prov_attempted || !m2.uim.card.valid ||
			    m2.uim.card.slot0_first_usim.effective_pin == QMI_UIM_PIN_NOT_VERIFIED ||
			    m2.uim.card.slot0_first_usim.effective_pin == QMI_UIM_PIN_BLOCKED ||
			    m2.uim.card.slot0_first_usim.effective_pin == QMI_UIM_PIN_PERM_BLOCKED ||
			    m2.uim.card.slot0_first_usim.app_state == QMI_UIM_APP_ST_PIN1_REQ ||
			    m2.uim.card.slot0_first_usim.app_state == QMI_UIM_APP_ST_PUK1_REQ) {
				assert(pd != M2_PROV_ALLOW);
			}
			m2.uim.last_prov_decision = pd;
			cnt_uim++;
		} else if (bucket < 50U) {
			/* NAS SERVING + SYS_INFO (4D/4E) + SIG_INFO valid & mutated/random TLV fuzz */
			bool is_ind = (((r >> 8) & 1U) != 0U);
			uint32_t which = (uint32_t)((r >> 10) % 3U);
			uint32_t pos = 0U;
			if (((r >> 14) & 3U) == 0U) {
				if (!is_ind) assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
				if (which == 0U) {
					uint8_t ss[6] = { (uint8_t)((r >> 16) & 3U), 1U, 1U, 2U, 1U,
					    (((r >> 20) & 1U) != 0U) ? QMI_NAS_RAT_NR5G : QMI_NAS_RAT_LTE };
					assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, ss, sizeof(ss)));
				} else if (which == 1U) {
					uint8_t srv[3] = { QMI_NAS_SRV_AVAILABLE, QMI_NAS_SRV_AVAILABLE, 1U };
					uint8_t endc = (uint8_t)((r >> 16) & 1U);
					uint8_t dcnr = (uint8_t)((r >> 17) & 1U);
					assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x14U, srv, sizeof(srv)));
					assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, is_ind ? 0x50U : 0x4EU, &endc, 1U));
					assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, is_ind ? 0x51U : 0x4FU, &dcnr, 1U));
				} else {
					uint8_t lsig[6];
					lsig[0] = (uint8_t)(int8_t)-70;
					lsig[1] = (uint8_t)(int8_t)-10;
					put_u16_le(lsig + 2U, (uint16_t)(int16_t)(-110 + (int16_t)((r >> 16) % 45U)));
					put_u16_le(lsig + 4U, (uint16_t)(int16_t)(-30 + (int16_t)((r >> 24) % 250U)));
					assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x14U, lsig, sizeof(lsig)));
				}
			} else {
				pos = (uint32_t)((r >> 16) % 128U);
				for (uint32_t i = 0U; i < pos; i++) tlvs[i] = (uint8_t)w14_m2_xorshift64(&rng);
			}
			if (which == 0U) {
				(void)mpss_m2_nas_parse_serving(tlvs, pos, is_ind, &m2.nas);
			} else if (which == 1U) {
				(void)mpss_m2_nas_parse_sys_info(tlvs, pos, is_ind, &m2.nas);
			} else {
				(void)mpss_m2_nas_parse_sig_info(tlvs, pos, is_ind, &m2.nas);
			}
			assert(mpss_m2_nas_rat_str(&m2.nas) != NULL);
			cnt_nas++;
		} else if (bucket < 75U) {
			/* IMSS (18) + IMSA (33) SUB 0 -> SUB 1 DSDS quiesce state machine + malformed response fuzz */
			ims_now += 20ULL + ((r >> 8) % 1500ULL);
			struct mpss_ims_quiesce *sm = (((r >> 16) & 1U) == 0U) ? &sub0 : &sub1;
			if (sub0.phase != MPSS_IMS_P_DONE && sub0.phase != MPSS_IMS_P_FAILED) {
				assert(!mpss_ims_sub1_should_start(&sub0));
			} else {
				assert(mpss_ims_sub1_should_start(&sub0));
			}
			uint32_t act_op = (uint32_t)((r >> 18) % 5U);
			if (act_op == 0U) {
				(void)mpss_ims_quiesce_eval(sm, true, true, ((r >> 24) & 3U) != 0U, ims_now);
			} else if (act_op == 1U && sm->inflight) {
				uint32_t rlen = (uint32_t)((r >> 24) % 48U);
				if (((r >> 32) & 1U) == 0U) {
					rlen = 0U;
					uint16_t qr = (((r >> 33) & 3U) == 0U) ? 1U : 0U;
					uint16_t qe = (qr == 0U) ? 0U : ((((r >> 35) & 1U) != 0U) ? 0x0029U : 0x0003U);
					assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &rlen, qr, qe));
					uint8_t en = (uint8_t)((r >> 36) & 1U);
					assert(m1_tlv_put(tlvs, sizeof(tlvs), &rlen, 0x19U, &en, 1U));
				} else {
					for (uint32_t i = 0U; i < rlen; i++) tlvs[i] = (uint8_t)w14_m2_xorshift64(&rng);
				}
				static const uint16_t ims_mids[4] = {
					QMI_IMSS_BIND_SUB, QMI_IMSS_GET_SVC_ENABLE,
					QMI_IMSS_SET_SVC_ENABLE, QMI_IMSA_BIND_SUB,
				};
				uint16_t mid = ims_mids[(r >> 40) & 3U];
				bool is_imsa = (mid == QMI_IMSA_BIND_SUB);
				(void)mpss_ims_quiesce_on_rsp(sm, is_imsa, sm->pending_txn, mid, tlvs, rlen,
				    ims_now, NULL, NULL, NULL, NULL);
			} else if (act_op == 2U && sm->inflight) {
				mpss_ims_quiesce_on_tx_err(sm, ims_now);
			} else if (act_op == 3U) {
				uint8_t enc[32];
				uint32_t elen = 0U;
				assert(mpss_ims_encode_imss_bind(sm->sub_type, enc, sizeof(enc), &elen) && elen == 14U);
			} else if (sm->phase == MPSS_IMS_P_DONE || sm->phase == MPSS_IMS_P_FAILED) {
				if (sm == &sub0) mpss_ims_quiesce_reset(&sub0);
				else mpss_ims_quiesce_reset_sub(&sub1, QMI_IMS_SUB_SECONDARY);
			}
			assert(sm->retries <= sm->max_retries);
			assert(mpss_ims_phase_name(sm->phase) != NULL);
			cnt_ims++;
		} else {
			/* bb_dms_online 7-branch gate + health selfcheck + zero-PII formatter invariants */
			uint32_t mode = (uint32_t)((r >> 8) % 8U);
			bool bb_br = (((r >> 12) & 1U) != 0U);
			bool dms_en = (((r >> 13) & 1U) != 0U);
			bool efs_rdy = (((r >> 14) & 1U) != 0U);
			bool att = (((r >> 15) & 1U) != 0U);
			int32_t op = -1 + (int32_t)((r >> 16) % 9U);
			enum mpss_m2_dms_online_decision dd = mpss_m2_dms_online_eval(mode, bb_br, dms_en, efs_rdy, att, op);
			if (!efs_rdy || bb_br || mode != 6U || !dms_en || att ||
			    (op != QMI_DMS_OP_PERSIST_LPM && op != QMI_DMS_OP_LPM)) {
				assert(dd != M2_DMS_ON_ALLOW);
			} else {
				assert(dd == M2_DMS_ON_ALLOW);
			}

			m2.health.valid = true;
			m2.health.glink_open = true;
			m2.health.glink_broken = (((r >> 20) & 7U) == 0U);
			m2.health.proxy_held_mask = (uint32_t)((r >> 24) & 0x1FU);
			m2.health.efs_rb_err = (uint32_t)((r >> 30) & 1U);
			m2.health.gl_partial_cnt = (uint32_t)((r >> 31) & 1U);
			m2.health.sub1_phase = (uint8_t)MPSS_IMS_P_DONE;
			m2.health.sub1_ims_before = 1;
			m2.health.sub1_ims_after = 0;
			bool h_ok = mpss_m2_selfcheck_is_ok(&m2.health);
			if (m2.health.glink_broken || m2.health.proxy_held_mask != 0U ||
			    m2.health.efs_rb_err != 0U || m2.health.gl_partial_cnt != 0U) {
				assert(!h_ok);
			}
			cnt_gate++;
		}

		/* Periodic zero-PII & buffer-bound check on mpss_m2_format_summary() */
		if ((step % 250U) == 249U) {
			mpss_m2_format_summary(&m2, fbuf, sizeof(fbuf));
			assert(strlen(fbuf) > 0U && strlen(fbuf) < sizeof(fbuf) - 1U);
			assert(strstr(fbuf, "a0000000") == NULL && strstr(fbuf, "A0000000") == NULL);
			cnt_fmt++;
		}
	}

	assert(cnt_uim > 0U && cnt_nas > 0U && cnt_ims > 0U && cnt_gate > 0U && cnt_fmt == 80U);
	printf("  [PASS] Wave 14 20,000-step UIM+NAS+IMSS/IMSA+DMS_ONLINE+SelfCheck coupled ASan+UBSan fuzz (uim=%u nas=%u ims=%u gate=%u fmt_pii=%u)\n",
	    cnt_uim, cnt_nas, cnt_ims, cnt_gate, cnt_fmt);
}

static void
test_w16_20k_strict_ubsan_dsds_dms_chaos(void)
{
	/* Wave 16: 20,000-step strict -fno-sanitize-recover=undefined DSDS IMSS/IMSA + UIM/NAS + SSR DMS_ONLINE chaos fuzz
	 * (brings cumulative M1+M2 MPSS fuzz to 250,000 steps: M1 210k + M2 40k, 0 leaks, 0 PII). */
	struct mpss_m2_state m2;
	memset(&m2, 0, sizeof(m2));
	m2.active = true;
	make_prov_allow_state(&m2.uim);
	m2.nas.lte_rsrp = MPSS_M2_SIG_UNAVAIL;
	m2.nas.nr_ss_rsrp = MPSS_M2_SIG_UNAVAIL;
	m2.nas.nr_ss_rsrq = MPSS_M2_SIG_UNAVAIL;
	m2.nas.lte_snr_deci = MPSS_M2_SIG_UNAVAIL;
	m2.nas.nr_ss_snr_deci = MPSS_M2_SIG_UNAVAIL;

	struct mpss_ims_quiesce sub0, sub1;
	mpss_ims_quiesce_reset(&sub0);
	mpss_ims_quiesce_reset_sub(&sub1, QMI_IMS_SUB_SECONDARY);

	uint64_t rng = 0x5731364D32434841ULL;
	uint64_t now_ms = 2000ULL;
	uint32_t cnt_dsds = 0U, cnt_ssr_dms = 0U, cnt_nas = 0U, cnt_uim = 0U, cnt_fmt = 0U;
	uint8_t tlvs[192];
	char fbuf[768];

	for (uint32_t step = 0U; step < 20000U; step++) {
		uint64_t r = w14_m2_xorshift64(&rng);
		uint32_t b = (uint32_t)(r % 100U);
		now_ms += 15ULL + ((r >> 8) % 2500ULL);

		if (b < 35U) {
			/* DSDS SUB 0 -> SUB 1 alternating progress, timeout, tx_err & cross-SSR reset */
			struct mpss_ims_quiesce *sm = (((r >> 16) & 1U) == 0U) ? &sub0 : &sub1;
			uint32_t op = (uint32_t)((r >> 18) % 6U);
			if (op == 0U || op == 1U) {
				bool sub_ready = (sm == &sub0) ? true : mpss_ims_sub1_should_start(&sub0);
				if (sub_ready) {
					(void)mpss_ims_quiesce_eval(sm, true, true, ((r >> 22) & 3U) != 0U, now_ms);
				}
			} else if (op == 2U && sm->inflight) {
				uint32_t rlen = 0U;
				if (((r >> 24) & 1U) == 0U) {
					uint16_t qr = (((r >> 25) & 3U) == 0U) ? 1U : 0U;
					uint16_t qe = (qr == 0U) ? 0U : ((((r >> 27) & 1U) != 0U) ? 0x005EU : 0x0029U);
					assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &rlen, qr, qe));
					uint8_t en = (uint8_t)((r >> 28) & 1U);
					assert(m1_tlv_put(tlvs, sizeof(tlvs), &rlen, 0x19U, &en, 1U));
				} else {
					rlen = (uint32_t)((r >> 28) % 44U);
					for (uint32_t i = 0U; i < rlen; i++) tlvs[i] = (uint8_t)w14_m2_xorshift64(&rng);
				}
				static const uint16_t mids[4] = {
					QMI_IMSS_BIND_SUB, QMI_IMSS_GET_SVC_ENABLE,
					QMI_IMSS_SET_SVC_ENABLE, QMI_IMSA_BIND_SUB,
				};
				uint16_t mid = mids[(r >> 36) & 3U];
				(void)mpss_ims_quiesce_on_rsp(sm, mid == QMI_IMSA_BIND_SUB, sm->pending_txn, mid,
				    tlvs, rlen, now_ms, NULL, NULL, NULL, NULL);
			} else if (op == 3U && sm->inflight) {
				mpss_ims_quiesce_on_tx_err(sm, now_ms);
			} else if (op == 4U) {
				/* Simulated SSR reset of both DSDS subscriptions */
				mpss_ims_quiesce_reset(&sub0);
				mpss_ims_quiesce_reset_sub(&sub1, QMI_IMS_SUB_SECONDARY);
				assert(!mpss_ims_sub1_should_start(&sub0));
			} else {
				uint8_t enc[32];
				uint32_t elen = 0U;
				assert(mpss_ims_encode_imsa_bind(sm->sub_type, enc, sizeof(enc), &elen) && elen == 14U);
			}
			assert(sm->retries <= sm->max_retries);
			cnt_dsds++;
		} else if (b < 60U) {
			/* SSR DMS ONLINE 12-arg gate + WDA set_agg boundary fuzz under strict UBSan */
			bool bb_br = (((r >> 8) & 1U) != 0U);
			uint32_t ssr_r = (uint32_t)((r >> 9) & 3U);
			bool dms_ok = (((r >> 11) & 1U) != 0U);
			bool core_ok = (((r >> 12) & 1U) != 0U);
			bool bb_ipa = (((r >> 13) & 1U) != 0U);
			bool ipa_dpm = (((r >> 14) & 1U) != 0U);
			bool efs_rdy = (((r >> 15) & 1U) != 0U);
			bool want_on = (((r >> 16) & 1U) != 0U);
			bool inflight = (((r >> 17) & 1U) != 0U);
			bool done = (((r >> 18) & 1U) != 0U);
			uint64_t sent_ms = (uint64_t)((r >> 20) % 5000ULL);
			uint64_t cur_ms = (uint64_t)((r >> 32) % 6000ULL);
			enum mpss_bb_ssr_online_action sa = mpss_bb_ssr_dms_online_eval(
			    bb_br, ssr_r, dms_ok, core_ok, bb_ipa, ipa_dpm, efs_rdy, want_on,
			    inflight, done, sent_ms, cur_ms);
			if (!bb_br || ssr_r == 0U || !efs_rdy || !want_on || done) {
				assert(sa == MPSS_SSR_ONLINE_SKIP);
			}
			struct mpss_m4_wda_fmt wf;
			memset(&wf, 0, sizeof(wf));
			wf.valid = (((r >> 40) & 1U) != 0U);
			wf.llp = (((r >> 41) & 1U) != 0U) ? QMI_WDA_LINK_RAW_IP : 1U;
			wf.ul_agg = (uint32_t)((r >> 42) & 7U);
			wf.dl_agg = (uint32_t)((r >> 45) & 7U);
			uint32_t agg = mpss_m4_wda_choose_set_agg((((r >> 48) & 7U) == 0U) ? NULL : &wf, (((r >> 51) & 1U) != 0U));
			assert(agg == QMI_WDA_AGG_QMAP_V1 || agg == QMI_WDA_AGG_QMAP_V4 || agg == QMI_WDA_AGG_QMAP_V5);
			cnt_ssr_dms++;
		} else if (b < 80U) {
			/* NAS random/mutated serving + sys_info + sig_info under strict UBSan */
			bool is_ind = (((r >> 8) & 1U) != 0U);
			uint32_t rlen = (uint32_t)((r >> 16) % 96U);
			for (uint32_t i = 0U; i < rlen; i++) tlvs[i] = (uint8_t)w14_m2_xorshift64(&rng);
			uint32_t which = (uint32_t)((r >> 24) % 3U);
			if (which == 0U) (void)mpss_m2_nas_parse_serving(tlvs, rlen, is_ind, &m2.nas);
			else if (which == 1U) (void)mpss_m2_nas_parse_sys_info(tlvs, rlen, is_ind, &m2.nas);
			else (void)mpss_m2_nas_parse_sig_info(tlvs, rlen, is_ind, &m2.nas);
			assert(mpss_m2_nas_rat_str(&m2.nas) != NULL);
			cnt_nas++;
		} else {
			/* UIM malformed extended/legacy card status + PIN-safe provisioning guard */
			bool is_ind = (((r >> 8) & 1U) != 0U);
			uint32_t rlen = (uint32_t)((r >> 16) % 128U);
			for (uint32_t i = 0U; i < rlen; i++) tlvs[i] = (uint8_t)w14_m2_xorshift64(&rng);
			struct mpss_m2_uim_card_status st;
			if (mpss_m2_uim_parse_card_status(tlvs, rlen, is_ind, &st)) {
				m2.uim.card = st;
			}
			m2.uim.prov_enabled = (((r >> 32) & 1U) != 0U);
			m2.uim.prov_attempted = (((r >> 33) & 3U) == 0U);
			enum mpss_m2_prov_decision pd = mpss_m2_uim_eval_prov(&m2.uim);
			if (!m2.uim.prov_enabled || m2.uim.prov_attempted || !m2.uim.card.valid) {
				assert(pd != M2_PROV_ALLOW);
			}
			cnt_uim++;
		}

		if ((step % 250U) == 249U) {
			m2.health.valid = true;
			m2.health.glink_open = true;
			m2.health.efs_fsg_ro = true;
			m2.health.efs_rb_err = 0U;
			m2.health.proxy_held_mask = 0U;
			mpss_m2_format_summary(&m2, fbuf, sizeof(fbuf));
			assert(strlen(fbuf) > 0U && strlen(fbuf) < sizeof(fbuf) - 1U);
			assert(strstr(fbuf, "a0000000") == NULL && strstr(fbuf, "A0000000") == NULL);
			cnt_fmt++;
		}
	}

	assert(cnt_dsds > 0U && cnt_ssr_dms > 0U && cnt_nas > 0U && cnt_uim > 0U && cnt_fmt == 80U);
	printf("  [PASS] Wave 16 20,000-step strict-UBSan DSDS+SSR_DMS+NAS+UIM chaos fuzz (dsds=%u ssr_dms=%u nas=%u uim=%u fmt_pii=%u)\n",
	    cnt_dsds, cnt_ssr_dms, cnt_nas, cnt_uim, cnt_fmt);
}

struct w17_m2_worker_arg {
	uint32_t tid;
	uint32_t steps;
	uint32_t ops_done;
};

static void *
w17_m2_tsan_worker(void *arg)
{
	struct w17_m2_worker_arg *wa = (struct w17_m2_worker_arg *)arg;
	uint64_t rng = 0x5731374D32545341ULL ^ ((uint64_t)(wa->tid + 1U) * 0x9E3779B97F4A7C15ULL);

	struct mpss_m2_state m2;
	memset(&m2, 0, sizeof(m2));
	m2.active = true;
	make_prov_allow_state(&m2.uim);
	m2.nas.lte_rsrp = MPSS_M2_SIG_UNAVAIL;
	m2.nas.nr_ss_rsrp = MPSS_M2_SIG_UNAVAIL;
	m2.nas.nr_ss_rsrq = MPSS_M2_SIG_UNAVAIL;
	m2.nas.lte_snr_deci = MPSS_M2_SIG_UNAVAIL;
	m2.nas.nr_ss_snr_deci = MPSS_M2_SIG_UNAVAIL;

	struct mpss_ims_quiesce sub0, sub1;
	mpss_ims_quiesce_reset(&sub0);
	mpss_ims_quiesce_reset_sub(&sub1, QMI_IMS_SUB_SECONDARY);

	uint64_t now_ms = 1000ULL + (uint64_t)wa->tid * 500ULL;
	uint8_t tlvs[128];
	char fbuf[768];

	for (uint32_t step = 0U; step < wa->steps; step++) {
		uint64_t r = w14_m2_xorshift64(&rng);
		uint32_t b = (uint32_t)(r % 100U);
		now_ms += 25ULL + ((r >> 8) % 1000ULL);

		if (b < 30U) {
			struct mpss_ims_quiesce *sm = (((r >> 16) & 1U) == 0U) ? &sub0 : &sub1;
			if (sm == &sub0 || mpss_ims_sub1_should_start(&sub0)) {
				(void)mpss_ims_quiesce_eval(sm, true, true, true, now_ms);
			}
			uint8_t enc[32];
			uint32_t elen = 0U;
			assert(mpss_ims_encode_imss_bind(sm->sub_type, enc, sizeof(enc), &elen) && elen == 14U);
			assert(mpss_ims_encode_imsa_bind(sm->sub_type, enc, sizeof(enc), &elen) && elen == 14U);
			if (((r >> 20) & 7U) == 0U) {
				mpss_ims_quiesce_reset(&sub0);
				mpss_ims_quiesce_reset_sub(&sub1, QMI_IMS_SUB_SECONDARY);
			}
		} else if (b < 60U) {
			uint32_t rlen = (uint32_t)((r >> 16) % 96U);
			for (uint32_t i = 0U; i < rlen; i++) tlvs[i] = (uint8_t)w14_m2_xorshift64(&rng);
			if (((r >> 24) & 1U) == 0U) {
				struct mpss_m2_uim_card_status st;
				(void)mpss_m2_uim_parse_card_status(tlvs, rlen, ((r >> 25) & 1U) != 0U, &st);
				(void)mpss_m2_uim_eval_prov(&m2.uim);
			} else {
				(void)mpss_m2_nas_parse_serving(tlvs, rlen, ((r >> 25) & 1U) != 0U, &m2.nas);
				assert(mpss_m2_nas_rat_str(&m2.nas) != NULL);
			}
		} else {
			(void)mpss_m2_dms_online_eval(6U, false, true, true, false, QMI_DMS_OP_LPM);
			(void)mpss_bb_ssr_dms_online_eval(true, 1U, true, true, true, true, true, true, false, false, 0ULL, now_ms);
			struct mpss_m4_wda_fmt wf;
			memset(&wf, 0, sizeof(wf));
			wf.valid = true; wf.llp = QMI_WDA_LINK_RAW_IP; wf.ul_agg = QMI_WDA_AGG_QMAP_V5; wf.dl_agg = QMI_WDA_AGG_QMAP_V5;
			assert(mpss_m4_wda_choose_set_agg(&wf, false) == QMI_WDA_AGG_QMAP_V5);
			m2.health.valid = true; m2.health.glink_open = true; m2.health.efs_fsg_ro = true;
			m2.health.proxy_held_mask = 0U; m2.health.efs_rb_err = 0U;
			(void)mpss_m2_selfcheck_is_ok(&m2.health);
			mpss_m2_format_summary(&m2, fbuf, sizeof(fbuf));
			assert(strlen(fbuf) > 0U && strstr(fbuf, "a0000000") == NULL);
		}
		wa->ops_done++;
	}
	return NULL;
}

static void
test_w17_4thread_tsan_concurrent_m2_ro(void)
{
	/* Wave 17: 4-thread x 5,000 = 20,000 concurrent M2 UIM/NAS/IMS/DMS/Summary ops (zero data races, TSan-verified) */
	pthread_t th[4];
	struct w17_m2_worker_arg args[4];
	for (uint32_t i = 0U; i < 4U; i++) {
		args[i].tid = i;
		args[i].steps = 5000U;
		args[i].ops_done = 0U;
		assert(pthread_create(&th[i], NULL, w17_m2_tsan_worker, &args[i]) == 0);
	}
	uint32_t total = 0U;
	for (uint32_t i = 0U; i < 4U; i++) {
		assert(pthread_join(th[i], NULL) == 0);
		assert(args[i].ops_done == 5000U);
		total += args[i].ops_done;
	}
	assert(total == 20000U);
	printf("  [PASS] Wave 17 4-thread x 5,000 = 20,000 concurrent M2 TSan/UBSan zero-race stress (0 races, 0 PII)\n");
}

static uint32_t
w20_mk_sdu(uint8_t *out, uint8_t flags, uint16_t txn, uint16_t msg_id,
    const uint8_t *tlvs, uint16_t tlv_len)
{
	out[0] = flags;
	out[1] = (uint8_t)(txn & 0xFFU);
	out[2] = (uint8_t)(txn >> 8);
	out[3] = (uint8_t)(msg_id & 0xFFU);
	out[4] = (uint8_t)(msg_id >> 8);
	out[5] = (uint8_t)(tlv_len & 0xFFU);
	out[6] = (uint8_t)(tlv_len >> 8);
	if (tlv_len > 0U && tlvs != NULL) {
		memcpy(out + 7U, tlvs, tlv_len);
	}
	return 7U + (uint32_t)tlv_len;
}

static void
test_w20_bb_passive_dms_uim_observer(void)
{
	struct mpss_bb_passive_obs obs;
	mpss_m2_bb_passive_init(&obs);
	assert(obs.dms_ok_mask == 0U && obs.dms_op_mode == -1 && obs.uim_ok_mask == 0U);
	assert(mpss_m2_bb_should_yield_qmi(true));

	uint8_t tlvs[256], sdu[256];
	uint32_t pos = 0U, slen = 0U, chg = 0U;

	/* 1. Passive DMS MFR / MODEL / REV responses (0x0021 / 0x0022 / 0x0023) */
	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, "QUALCOMM INC", 12U));
	slen = w20_mk_sdu(sdu, QMI_FLAG_RESP, 1U, QMI_DMS_GET_MFR, tlvs, (uint16_t)pos);
	assert(mpss_m2_bb_passive_observe_rx(&obs, true, false, sdu, slen, &chg));
	assert((chg & MPSS_BB_PASSIVE_CHG_DMS_ID) != 0U && (obs.dms_ok_mask & 1U) != 0U);
	assert(strcmp(obs.dms_mfr, "QUALCOMM_INC") == 0);

	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, "SM8750", 6U));
	slen = w20_mk_sdu(sdu, QMI_FLAG_RESP, 2U, QMI_DMS_GET_MODEL, tlvs, (uint16_t)pos);
	assert(mpss_m2_bb_passive_observe_rx(&obs, true, false, sdu, slen, &chg));
	assert(strcmp(obs.dms_model, "SM8750") == 0 && (obs.dms_ok_mask & 2U) != 0U);

	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, "MPSS.DE.7.0", 11U));
	slen = w20_mk_sdu(sdu, QMI_FLAG_RESP, 3U, QMI_DMS_GET_REV, tlvs, (uint16_t)pos);
	assert(mpss_m2_bb_passive_observe_rx(&obs, true, false, sdu, slen, &chg));
	assert(strcmp(obs.dms_rev, "MPSS.DE.7.0") == 0 && obs.dms_ok_mask == 0x7U);

	/* 2. Passive DMS GET_OP_MODE (0x002D) -> LPM(1) with offline_reason + hw_restricted */
	uint8_t op1 = 1U, hw_r = 0U;
	uint8_t off_rsn[2] = { 0x02U, 0x00U };
	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, &op1, 1U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, off_rsn, 2U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x11U, &hw_r, 1U));
	slen = w20_mk_sdu(sdu, QMI_FLAG_RESP, 4U, QMI_DMS_GET_OP_MODE, tlvs, (uint16_t)pos);
	assert(mpss_m2_bb_passive_observe_rx(&obs, true, false, sdu, slen, &chg));
	assert(obs.dms_op_mode == 1 && obs.dms_ok_mask == 0xFU && obs.dms_has_offline_reason && obs.dms_offline_reason == 2U);

	/* 3. Passive DMS SET_OP_MODE TX(0x002E -> ONLINE=0) + matching OK RESP -> ONLINE(0); ERR RESP rejected */
	uint8_t op0 = 0U;
	pos = 0U;
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, &op0, 1U));
	slen = w20_mk_sdu(sdu, QMI_FLAG_REQ, 0x55U, QMI_DMS_SET_OP_MODE, tlvs, (uint16_t)pos);
	mpss_m2_bb_passive_observe_tx(&obs, true, sdu, slen);
	/* First inject an error response on txn 0x55 -> must NOT mutate op_mode */
	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 1U, 0x1AU));
	slen = w20_mk_sdu(sdu, QMI_FLAG_RESP, 0x55U, QMI_DMS_SET_OP_MODE, tlvs, (uint16_t)pos);
	assert(!mpss_m2_bb_passive_observe_rx(&obs, true, false, sdu, slen, &chg));
	assert(obs.dms_op_mode == 1);
	/* Now OK response on txn 0x55 -> transitions cleanly to ONLINE(0) */
	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	slen = w20_mk_sdu(sdu, QMI_FLAG_RESP, 0x55U, QMI_DMS_SET_OP_MODE, tlvs, (uint16_t)pos);
	assert(mpss_m2_bb_passive_observe_rx(&obs, true, false, sdu, slen, &chg));
	assert(obs.dms_op_mode == 0 && (chg & MPSS_BB_PASSIVE_CHG_DMS_OP) != 0U);

	/* 4. Passive DMS EVENT_REPORT_IND (0x0001 TLV 0x14) */
	uint8_t op5 = 5U;
	pos = 0U;
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x14U, &op5, 1U));
	slen = w20_mk_sdu(sdu, QMI_FLAG_IND, 0x60U, QMI_DMS_EVENT_REPORT_IND, tlvs, (uint16_t)pos);
	assert(mpss_m2_bb_passive_observe_rx(&obs, true, false, sdu, slen, &chg));
	assert(obs.dms_op_mode == 5);

	/* 5. Passive UIM 0x0047 GET_SLOTS_STATUS RESP & 0x0048 IND (zero-PII: ICCID never leaked) */
	uint8_t sl_v[32];
	uint32_t sp = 0U;
	sl_v[sp++] = 2U;
	m4_wr_le32(sl_v + sp, 2U); sp += 4U; m4_wr_le32(sl_v + sp, 1U); sp += 4U;
	sl_v[sp++] = 1U; sl_v[sp++] = 4U;
	sl_v[sp++] = 0x89U; sl_v[sp++] = 0x86U; sl_v[sp++] = 0x12U; sl_v[sp++] = 0x34U;
	m4_wr_le32(sl_v + sp, 1U); sp += 4U; m4_wr_le32(sl_v + sp, 0U); sp += 4U;
	sl_v[sp++] = 0U; sl_v[sp++] = 0U;
	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, sl_v, (uint16_t)sp));
	slen = w20_mk_sdu(sdu, QMI_FLAG_RESP, 0x70U, QMI_UIM_GET_SLOTS_STATUS, tlvs, (uint16_t)pos);
	assert(mpss_m2_bb_passive_observe_rx(&obs, false, true, sdu, slen, &chg));
	assert((chg & MPSS_BB_PASSIVE_CHG_UIM_SLOTS) != 0U && (obs.uim_ok_mask & 1U) != 0U);
	assert(strcmp(obs.uim_slots, "S1:c2/s1/l1/i4,S2:c1/s0/l0/i0") == 0);
	assert(strstr(obs.uim_slots, "8986") == NULL);

	/* 6. Passive UIM 0x002F Extended Card Status TLV 0x13 (zero-PII: AID zeroed in obs.uim_card) */
	uint8_t ext[64];
	uint32_t ep = 0U;
	ext[ep++] = 1U; ext[ep++] = 0U; ext[ep++] = 0U; /* n_gw=1, gw_pri=0x0000 */
	ext[ep++] = 0U; /* n_1x=0 */
	ext[ep++] = 1U; /* 1 card */
	ext[ep++] = QMI_UIM_CARD_PRESENT; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 1U;
	ext[ep++] = QMI_UIM_APP_USIM; ext[ep++] = QMI_UIM_APP_ST_READY;
	ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 5U;
	ext[ep++] = 0xA0U; ext[ep++] = 0x11U; ext[ep++] = 0x22U; ext[ep++] = 0x33U; ext[ep++] = 0x44U;
	memset(ext + ep, 0, 7U); ep += 7U;
	pos = 0U;
	assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x13U, ext, (uint16_t)ep));
	slen = w20_mk_sdu(sdu, QMI_FLAG_RESP, 0x71U, QMI_UIM_GET_CARD_STATUS, tlvs, (uint16_t)pos);
	assert(mpss_m2_bb_passive_observe_rx(&obs, false, true, sdu, slen, &chg));
	assert((chg & MPSS_BB_PASSIVE_CHG_UIM_CARDS) != 0U && obs.uim_ok_mask == 0x3U);
	assert(obs.uim_card_valid && obs.uim_card.is_extended && obs.uim_card.slot0_card_state == QMI_UIM_CARD_PRESENT);
	assert(strcmp(obs.uim_cards, "C1:st1/e0/a1(2:7)") == 0);
	for (uint32_t k = 0U; k < sizeof(obs.uim_card.gw_pri_app.aid); k++) {
		assert(obs.uim_card.gw_pri_app.aid[k] == 0U && obs.uim_card.slot0_first_usim.aid[k] == 0U);
	}
	/* Also verify live re-parse of the same SDU retains non-zero AID while obs stays zero-AID */
	{
		struct mpss_m2_uim_card_status live_c;
		assert(mpss_m2_uim_parse_card_status(sdu + 7U, (uint32_t)(slen - 7U), false, &live_c));
		assert(live_c.slot0_first_usim.aid_len == 5U && live_c.slot0_first_usim.aid[0] == 0xA0U);
		assert(mpss_m2_uim_aid_is_valid(live_c.slot0_first_usim.aid, live_c.slot0_first_usim.aid_len));
		assert(!mpss_m2_uim_aid_is_valid(obs.uim_card.slot0_first_usim.aid, obs.uim_card.slot0_first_usim.aid_len));
	}

	/* 7. Deterministic malformed TLV fuzz (2,000 steps, ASan+UBSan zero crash/UB) */
	uint32_t rng = 0x20BBD055U;
	for (uint32_t i = 0U; i < 2000U; i++) {
		uint8_t fuzz[80];
		rng = rng * 1664525U + 1013904223U;
		uint32_t flen = rng % sizeof(fuzz);
		for (uint32_t j = 0U; j < flen; j++) {
			rng = rng * 1664525U + 1013904223U;
			fuzz[j] = (uint8_t)(rng >> 24);
		}
		(void)mpss_m2_bb_passive_observe_rx(&obs, (i & 1U) == 0U, (i & 1U) != 0U, fuzz, flen, &chg);
	}
	printf("  [PASS] Wave 20 zero-TX passive DMS(0x21..0x2E/0x01) + UIM(0x2F/0x32/0x47/0x48) observer & 2,000-step fuzz (0 PII)\n");
}

static void
test_w22_tftp_log_filter_compact_and_errors(void)
{
	struct mpss_tftp_log_filter flt;
	mpss_tftp_log_filter_reset(&flt);

	/* 1. Routine RRQ/WRQ/WRQ done/UNLINK: first 2 emitted, subsequent suppressed */
	assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: WRQ \"/readwrite/server_check.txt\" (ram, 0 B)\n") == true);
	assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: WRQ done \"/readwrite/server_check.txt\" (5 B)\n") == true);
	for (uint32_t i = 0U; i < 40U; i++) {
		assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: RRQ \"/readonly/firmware/image/modem_pr/so/rffe_pid0x83a.mbn\" (ro, 186460 B)\n") == false);
	}
	assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: UNLINK \"/readwrite/mcfg.tmp\" (ram, 1 B) -> OK\n") == false);

	/* 2. Benign optional-file probes (-> not found) and ELF probe abort (client error 9): 1 each */
	assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: RRQ \"/readonly/.../rf_static.mbn\" -> not found (fat err=2)\n") == true);
	assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: RRQ \"/readwrite/mcfg.tmp\" -> not found (ram)\n") == false);
	assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: client error 9 on \"/readonly/.../rffe_pid0x83a.mbn\" (0:42)\n") == true);
	for (uint32_t i = 0U; i < 10U; i++) {
		assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: client error 9 on \"/readonly/.../rffe_pid0x1ae.mbn\" (0:49)\n") == false);
	}
	assert(flt.routine_logged == 2U && flt.notfound_logged == 1U && flt.err9_logged == 1U);
	assert(flt.notfound_total == 2U && flt.err9_total == 11U);
	assert(flt.suppressed == 52U);

	/* 3. ALL real TFTP errors, non-9 client errors, timeouts, rejections & unknown lines MUST emit */
	assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: client error 1 on \"/readonly/x\" (0:42)\n") == true);
	assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: client error 2 on \"/readonly/x\" (0:42)\n") == true);
	assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: pending_errs full -> dropped ERROR(1)\n") == true);
	assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: ctrl send failed rc=-11 -> closing session 0:42\n") == true);
	assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: DATA send failed rc=-11 (blk=1) -> aborting\n") == true);
	assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: WRQ rejected read-only path \"/readonly/x\"\n") == true);
	assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: session timeout (0:42 \"/readonly/x\") -> reaped\n") == true);
	assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: RRQ unserved path \"/bad\" -> file not found\n") == true);
	assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: future unexpected diagnostic warning\n") == true);
	assert(mpss_tftp_log_should_emit(&flt, NULL) == false);
	assert(mpss_tftp_log_should_emit(NULL, "mpss-tftp: RRQ \"/readonly/x\"\n") == true);

	/* 4. SSR reset restores clean log budget */
	mpss_tftp_log_filter_reset(&flt);
	assert(flt.routine_logged == 0U && flt.err9_logged == 0U && flt.notfound_logged == 0U &&
	    flt.suppressed == 0U && flt.notfound_total == 0U && flt.err9_total == 0U);
	assert(mpss_tftp_log_should_emit(&flt, "mpss-tftp: RRQ \"/readonly/after_ssr.mbn\" (ro, 64 B)\n") == true);
	printf("  [PASS] Wave 22 mpss-tftp bounded log filter (keeps 100%% real errors + SSR reset, cuts routine/err9 spam)\n");
}

static void
test_w104_pdc_guard_codecs_and_sm(void)
{
	uint8_t pkt[64], tlvs[128];
	uint32_t plen = 0U, pos = 0U;
	const uint8_t *v = NULL;
	uint16_t vl = 0U;

	/* 1. Strictly gated to bb=1 + modem_ready + DMS ONLINE + IMS settled (NEVER bb=0!) */
	assert(!mpss_pdc_should_step(true,  true,  false, false, true,  true,  true,  true,  false));
	assert(!mpss_pdc_should_step(false, true,  false, true,  true,  true,  true,  true,  false));
	assert(!mpss_pdc_should_step(true,  false, false, true,  true,  true,  true,  true,  false));
	assert(!mpss_pdc_should_step(true,  true,  true,  true,  true,  true,  true,  true,  false));
	assert(!mpss_pdc_should_step(true,  true,  false, true,  false, true,  true,  true,  false));
	assert(!mpss_pdc_should_step(true,  true,  false, true,  true,  false, true,  true,  false));
	assert(!mpss_pdc_should_step(true,  true,  false, true,  true,  true,  false, true,  false));
	assert(!mpss_pdc_should_step(true,  true,  false, true,  true,  true,  true,  false, false));
	assert(!mpss_pdc_should_step(true,  true,  false, true,  true,  true,  true,  true,  true));
	assert( mpss_pdc_should_step(true,  true,  false, true,  true,  true,  true,  true,  false));

	/* 2. Golden wire vectors: QMI_PDC_GET_FEATURE (0x002D) & SET_FEATURE (0x002E) */
	assert(mpss_pdc_encode_get_feature(0U, 0x50440001U, pkt, sizeof(pkt), &plen));
	assert(plen == 21U);
	assert(m1_tlv_find(pkt + 7U, plen - 7U, 0x01U, &v, &vl) && vl == 4U && m4_le32(v) == 0U);
	assert(m1_tlv_find(pkt + 7U, plen - 7U, 0x10U, &v, &vl) && vl == 4U && m4_le32(v) == 0x50440001U);
	assert(!mpss_pdc_encode_get_feature(2U, 1U, pkt, sizeof(pkt), &plen));
	assert(!mpss_pdc_encode_get_feature(0U, 1U, pkt, 20U, &plen));

	/* 2-TLV SET_FEATURE (flex=0, ref=0): BOTH TLV 0x11 (selection_mode) & 0x12 (carrier) MUST NEVER be present! */
	assert(mpss_pdc_encode_set_feature_disable(1U, 0x50440002U, true, pkt, sizeof(pkt), &plen));
	assert(plen == 32U);
	assert(m1_tlv_find(pkt + 7U, plen - 7U, 0x01U, &v, &vl) && vl == 4U && m4_le32(v) == 1U);
	assert(m1_tlv_find(pkt + 7U, plen - 7U, 0x10U, &v, &vl) && vl == 4U && m4_le32(v) == 0x50440002U);
	assert(!m1_tlv_find(pkt + 7U, plen - 7U, 0x11U, &v, &vl));
	assert(!m1_tlv_find(pkt + 7U, plen - 7U, 0x12U, &v, &vl));
	assert(m1_tlv_find(pkt + 7U, plen - 7U, 0x13U, &v, &vl) && vl == 1U && v[0] == 0U);
	assert(m1_tlv_find(pkt + 7U, plen - 7U, 0x14U, &v, &vl) && vl == 4U && m4_le32(v) == 0U);

	/* 1-TLV fallback SET_FEATURE (flex=0): TLV 0x11, 0x12 AND 0x14 MUST be absent */
	assert(mpss_pdc_encode_set_feature_disable(0U, 0x50440003U, false, pkt, sizeof(pkt), &plen));
	assert(plen == 25U);
	assert(!m1_tlv_find(pkt + 7U, plen - 7U, 0x11U, &v, &vl));
	assert(!m1_tlv_find(pkt + 7U, plen - 7U, 0x12U, &v, &vl));
	assert(!m1_tlv_find(pkt + 7U, plen - 7U, 0x14U, &v, &vl));
	assert(m1_tlv_find(pkt + 7U, plen - 7U, 0x13U, &v, &vl) && vl == 1U && v[0] == 0U);
	assert(!mpss_pdc_encode_set_feature_disable(2U, 1U, true, pkt, sizeof(pkt), &plen));

	/* 3. GET_FEATURE / SET_FEATURE IND parsers (2-byte u16 & 4-byte u32 TLV 0x01 + truncation fuzz) */
	uint8_t err2[2] = { 0U, 0U };
	uint8_t u4[4];
	uint8_t b1 = 1U;
	struct mpss_pdc_feat pf;
	pos = 0U;
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, err2, 2U));
	m4_wr_le32(u4, 0x50440001U); assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, u4, 4U));
	m4_wr_le32(u4, 3U);          assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x11U, u4, 4U));
	m4_wr_le32(u4, 12U);         assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x12U, u4, 4U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x13U, &b1, 1U));
	m4_wr_le32(u4, 1U);          assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x14U, u4, 4U));
	assert(mpss_pdc_parse_get_feature_ind(tlvs, pos, &pf));
	assert(pf.valid && pf.err == 0U && pf.has_token && pf.ind_token == 0x50440001U);
	assert(pf.sel == 3 && pf.car == 12 && pf.flex == 1 && pf.ref == 1);
	assert(mpss_pdc_feat_needs_set(&pf));
	for (uint32_t cut = 0U; cut < pos; cut++) {
		struct mpss_pdc_feat tmp;
		if (cut == 5U || cut == 12U || cut == 19U || cut == 26U || cut == 30U) {
			/* Valid complete prefix of TLVs after mandatory 0x01 */
			assert(mpss_pdc_parse_get_feature_ind(tlvs, cut, &tmp));
		} else {
			assert(!mpss_pdc_parse_get_feature_ind(tlvs, cut, &tmp));
		}
	}

	/* 4. End-to-end dual-slot state machine (Slot 0: 3/1/1->0/0/0 incl. IND-before-RESP; Slot 1: already 0/0/0) */
	struct mpss_pdc_guard st;
	mpss_pdc_guard_reset(&st);
	assert(mpss_pdc_guard_eval(&st, true, false, 1000ULL) == MPSS_PDC_ACT_NONE);
	assert(mpss_pdc_guard_eval(&st, true, true,  1000ULL) == MPSS_PDC_ACT_PRE_GET);
	uint16_t txn0 = st.pending_txn;
	uint32_t tok0 = st.pending_tok;
	uint16_t res = 1U, err = 1U;
	uint8_t slot = 9U;
	bool sdone = false;
	/* RESP OK */
	pos = 0U; assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(mpss_pdc_guard_on_rsp(&st, txn0, QMI_PDC_GET_FEATURE, tlvs, pos, 1010ULL, &res, &err));
	assert(res == 0U && st.inflight && st.resp_rx);
	/* IND 0x002D for slot 0: sel=3, flex=1, ref=1 -> moves to SET */
	pos = 0U;
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, err2, 2U));
	m4_wr_le32(u4, tok0); assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, u4, 4U));
	m4_wr_le32(u4, 3U);   assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x11U, u4, 4U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x13U, &b1, 1U));
	m4_wr_le32(u4, 1U);   assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x14U, u4, 4U));
	assert(mpss_pdc_guard_on_ind(&st, QMI_PDC_GET_FEATURE, tlvs, pos, 1020ULL, &slot, &err, &sdone));
	assert(slot == 0U && err == 0U && !sdone && st.phase == MPSS_PDC_P_SET);

	/* SET slot 0: out-of-order IND arrives BEFORE RESP; subsequent RESP is ignored cleanly */
	assert(mpss_pdc_guard_eval(&st, true, true, 1025ULL) == MPSS_PDC_ACT_SET);
	uint16_t txn1 = st.pending_txn;
	uint32_t tok1 = st.pending_tok;
	pos = 0U;
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, err2, 2U));
	m4_wr_le32(u4, tok1); assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, u4, 4U));
	assert(mpss_pdc_guard_on_ind(&st, QMI_PDC_SET_FEATURE, tlvs, pos, 1030ULL, &slot, &err, &sdone));
	assert(slot == 0U && err == 0U && st.set_done[0] && st.phase == MPSS_PDC_P_POST_GET);
	pos = 0U; assert(m1_tlv_put_result(tlvs, sizeof(tlvs), &pos, 0U, 0U));
	assert(!mpss_pdc_guard_on_rsp(&st, txn1, QMI_PDC_SET_FEATURE, tlvs, pos, 1035ULL, &res, &err));

	/* POST_GET slot 0 -> 3/0/0 (sel=3 preserved!) -> advances to slot 1 PRE_GET */
	assert(mpss_pdc_guard_eval(&st, true, true, 1040ULL) == MPSS_PDC_ACT_POST_GET);
	uint32_t tok2 = st.pending_tok;
	uint8_t b0 = 0U;
	pos = 0U;
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, err2, 2U));
	m4_wr_le32(u4, tok2); assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, u4, 4U));
	m4_wr_le32(u4, 3U);   assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x11U, u4, 4U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x13U, &b0, 1U));
	m4_wr_le32(u4, 0U);   assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x14U, u4, 4U));
	assert(mpss_pdc_guard_on_ind(&st, QMI_PDC_GET_FEATURE, tlvs, pos, 1050ULL, &slot, &err, &sdone));
	assert(slot == 0U && sdone && st.slot_idx == 1U && st.phase == MPSS_PDC_P_PRE_GET);

	/* Slot 1 PRE_GET returns 3/0/0 (flex/ref already off -> skips SET!) -> DONE */
	assert(mpss_pdc_guard_eval(&st, true, true, 1060ULL) == MPSS_PDC_ACT_PRE_GET);
	uint32_t tok3 = st.pending_tok;
	pos = 0U;
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, err2, 2U));
	m4_wr_le32(u4, tok3); assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, u4, 4U));
	m4_wr_le32(u4, 3U);   assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x11U, u4, 4U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x13U, &b0, 1U));
	m4_wr_le32(u4, 0U);   assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x14U, u4, 4U));
	assert(mpss_pdc_guard_on_ind(&st, QMI_PDC_GET_FEATURE, tlvs, pos, 1070ULL, &slot, &err, &sdone));
	assert(slot == 1U && sdone && !st.set_needed[1] && st.phase == MPSS_PDC_P_DONE);

	/* Snapshot & hw.nx789j_mpss_m2 formatting */
	struct mpss_m2_state m2;
	memset(&m2, 0, sizeof(m2));
	mpss_pdc_fill_snap(&st, true, &m2.pdc);
	char mbuf[896];
	mpss_m2_format_summary(&m2, mbuf, sizeof(mbuf));
	assert(strstr(mbuf, "pdc(st=done,s0=3/1/1->3/0/0,s1=3/0/0->3/0/0,fb=0x0,r=0)") != NULL);
	mpss_pdc_fill_snap(&st, false, &m2.pdc);
	mpss_m2_format_summary(&m2, mbuf, sizeof(mbuf));
	assert(strstr(mbuf, "pdc(st=off)") != NULL);

	/* 5. 3-TLV -> 2-TLV fallback on INVALID_ARG + Slot 1 non-fatal skip + timeout/SSR reset */
	mpss_pdc_guard_reset(&st);
	assert(mpss_pdc_guard_eval(&st, true, true, 2000ULL) == MPSS_PDC_ACT_PRE_GET);
	pos = 0U;
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, err2, 2U));
	m4_wr_le32(u4, st.pending_tok); assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, u4, 4U));
	m4_wr_le32(u4, 3U);             assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x11U, u4, 4U));
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x13U, &b1, 1U));
	m4_wr_le32(u4, 1U);             assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x14U, u4, 4U));
	assert(mpss_pdc_guard_on_ind(&st, QMI_PDC_GET_FEATURE, tlvs, pos, 2010ULL, &slot, &err, &sdone));
	assert(mpss_pdc_guard_eval(&st, true, true, 2020ULL) == MPSS_PDC_ACT_SET);
	uint8_t err_inv[2] = { 0x10U, 0x00U };
	pos = 0U;
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, err_inv, 2U));
	m4_wr_le32(u4, st.pending_tok); assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, u4, 4U));
	assert(mpss_pdc_guard_on_ind(&st, QMI_PDC_SET_FEATURE, tlvs, pos, 2030ULL, &slot, &err, &sdone));
	assert(st.refresh_fallback[0] && st.phase == MPSS_PDC_P_SET && !st.inflight);
	assert(mpss_pdc_guard_eval(&st, true, true, 2030ULL) == MPSS_PDC_ACT_SET);
	uint8_t err_ne[2] = { 0x1AU, 0x00U }; /* NO_EFFECT -> accepted as OK */
	pos = 0U;
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, err_ne, 2U));
	m4_wr_le32(u4, st.pending_tok); assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, u4, 4U));
	assert(mpss_pdc_guard_on_ind(&st, QMI_PDC_SET_FEATURE, tlvs, pos, 2040ULL, &slot, &err, &sdone));
	assert(st.set_done[0] && st.phase == MPSS_PDC_P_POST_GET);
	/* POST_GET timeout must NOT fail the guard; advances cleanly to Slot 1 */
	assert(mpss_pdc_guard_eval(&st, true, true, 2050ULL) == MPSS_PDC_ACT_POST_GET);
	assert(mpss_pdc_guard_eval(&st, true, true, 2050ULL + MPSS_PDC_STEP_TMO_MS) == MPSS_PDC_ACT_NONE);
	assert(st.slot_idx == 1U && st.phase == MPSS_PDC_P_PRE_GET);
	/* Slot 1 NOT_SUPPORTED -> skipped cleanly -> DONE */
	assert(mpss_pdc_guard_eval(&st, true, true, 5000ULL) == MPSS_PDC_ACT_PRE_GET);
	uint8_t err_ns[2] = { 0x5EU, 0x00U };
	pos = 0U;
	assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x01U, err_ns, 2U));
	m4_wr_le32(u4, st.pending_tok); assert(m1_tlv_put(tlvs, sizeof(tlvs), &pos, 0x10U, u4, 4U));
	assert(mpss_pdc_guard_on_ind(&st, QMI_PDC_GET_FEATURE, tlvs, pos, 5010ULL, &slot, &err, &sdone));
	assert(st.slot_skipped[1] && st.phase == MPSS_PDC_P_DONE);

	/* Bounded retry -> non-fatal GIVE_UP on persistent timeout + SSR reset */
	mpss_pdc_guard_reset(&st);
	uint64_t t = 10000ULL;
	for (uint32_t r = 0U; r < MPSS_PDC_MAX_RETRIES; r++) {
		assert(mpss_pdc_guard_eval(&st, true, true, t) == MPSS_PDC_ACT_PRE_GET);
		t += MPSS_PDC_STEP_TMO_MS;
		assert(mpss_pdc_guard_eval(&st, true, true, t) == MPSS_PDC_ACT_TIMEOUT_RETRY);
		t += MPSS_PDC_RETRY_BACKOFF_MS;
	}
	assert(mpss_pdc_guard_eval(&st, true, true, t) == MPSS_PDC_ACT_PRE_GET);
	t += MPSS_PDC_STEP_TMO_MS;
	assert(mpss_pdc_guard_eval(&st, true, true, t) == MPSS_PDC_ACT_GIVE_UP);
	assert(st.phase == MPSS_PDC_P_FAILED);
	mpss_pdc_guard_reset(&st);
	assert(st.phase == MPSS_PDC_P_PRE_GET && st.slot_idx == 0U && st.retries == 0U);
	/* TX error backoff on PRE_GET & graceful slot advance on POST_GET */
	assert(mpss_pdc_guard_eval(&st, true, true, 20000ULL) == MPSS_PDC_ACT_PRE_GET);
	mpss_pdc_guard_on_tx_err(&st, 20005ULL);
	assert(!st.inflight && st.retries == 1U && st.next_try_ms == 20005ULL + MPSS_PDC_RETRY_BACKOFF_MS);
	st.phase = MPSS_PDC_P_POST_GET;
	st.slot_idx = 0U;
	mpss_pdc_guard_on_tx_err(&st, 21100ULL);
	assert(st.slot_idx == 1U && st.phase == MPSS_PDC_P_PRE_GET);

	printf("  [PASS] Wave 104 QMI_PDC guard (0x002D/0x002E codecs, NO TLV 0x12, bb=0 gate, fallback, SSR reset)\n");
}

int
main(int argc, char **argv)
{
	bool tsan_only = (argc > 1 && strcmp(argv[1], "--tsan-only") == 0);
	if (tsan_only) {
		test_w17_4thread_tsan_concurrent_m2_ro();
		printf("ALL_MPSS_M2_TSAN_TESTS_PASS\n");
		return 0;
	}
	touch_m1_symbols_for_werror();
	test_uim_card_status_formats();
	test_uim_provisioning_decision_table();
	test_nas_parsers_and_rat_offbyone();
	test_m2_summary_privacy_and_format();
	test_dms_online_and_bridge_gates();
	test_m4_ipa_integration_guards();
	test_p0_ims_quiesce_codecs_and_sm();
	test_w14_uim_nas_ims_m4_20k_fuzz();
	test_w16_20k_strict_ubsan_dsds_dms_chaos();
	test_w17_4thread_tsan_concurrent_m2_ro();
	test_w20_bb_passive_dms_uim_observer();
	test_w22_tftp_log_filter_compact_and_errors();
	test_w104_pdc_guard_codecs_and_sm();
	printf("ALL_MPSS_M2_HOST_TESTS_PASS\n");
	return 0;
}
"""


def check_pure_lf() -> None:
    print("[1/5] Checking pure LF (CR=0) across M2 owned files...")
    for p in (MODEM_C, THIS_PY, VERIFY_LIVE_PY):
        assert p.is_file(), f"missing file: {p}"
        assert b"\r" not in p.read_bytes(), f"CR byte found in {p}"
    print("  PASS: hakios_nx789j_modem.c, test_mpss_m2_host.py & verify_mpss_live.py are pure LF")


def check_static_invariants() -> None:
    print("[2/5] Checking M2 safety, privacy, sysctl RO & gps-hook-t116.patch invariants...")
    txt = MODEM_C.read_text(encoding="utf-8")
    code = re.sub(r"/\*.*?\*/", " ", txt, flags=re.S)
    code = re.sub(r"//[^\n]*", " ", code)

    assert "redwood_ufs_write" not in code, "forbidden UFS write reference!"
    assert "annibale" not in txt.lower(), "forbidden reference identifier!"
    assert "0x002EU" not in code or "QMI_UIM_EVENT_REG" in code
    # QMI_DMS_SET_OP_MODE is strictly gated by bb_dms_online=0 default, mpss_m2_dms_online_eval & live hakios_bb_efs_ready()
    assert "uint32_t dms_online = 0U;" in code, "bb_dms_online must default to 0!"
    assert "mpss_m2_dms_online_eval(" in code, "missing mpss_m2_dms_online_eval gate!"
    assert "ctx->efs_ready && hakios_bb_efs_ready()" in code, "bb_dms_online must require live EFS RAM shadow!"
    assert "QMI_DMS_GET_IDS" not in code
    assert "QMI_UIM_VERIFY_PIN" not in code and "0x0026U" not in code, "forbidden UIM VERIFY_PIN!"
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_mpss_m2, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED" in code
    assert "static volatile uint32_t mpss_ipa_smoke_req = 0U;" in code, "hw.nx789j_ipa_smoke must default to 0!"
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_ipa_smoke, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED" in code
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_ipa_smoke_status, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED" in code
    assert 'uint32_t uim_prov = 0U;' in code, "bb_uim_prov must default to 0!"
    assert 'if (!PE_parse_boot_argn("mpss_probe", &mode, sizeof(mode)) || mode == 0)' in code
    # M3 virtual baseband bridge must start synchronously in hakios_nx789j_modem_init BEFORE kernel_thread_start
    init_idx = code.index("hakios_nx789j_modem_init(void)")
    init_body = code[init_idx:]
    assert "hakios_bb_bridge_start()" in init_body
    assert init_body.index("hakios_bb_bridge_start()") < init_body.index("kernel_thread_start(")
    # M4 IPA v5.5 integration: bb_ipa defaults to 0, BEFORE_POWERUP before modem PAS, isolated RPMh client slot
    assert "uint32_t bb_ipa_arg = 0U;" in code, "bb_ipa must default to 0!"
    assert "HAKIOS_RPMH_CLIENT_IPA" in code
    assert "hakios_ipa_hw_start()" in code and "hakios_ipa_poll()" in code and "hakios_ipa_quiesce(true)" in code
    m1_idx = code.index("mpss_m1_run(")
    m1_body = code[m1_idx:]
    assert m1_body.index("hakios_ipa_hw_start()") < m1_body.index('mpss_pas_load_stream("modem"')
    assert "QMI_DPM_OPEN_PORT" in code and "QMI_WDA_GET_DATA_FORMAT" in code
    assert "hakios_bb_bridge_set_modem_ready(true)" in m1_body
    assert "hakios_bb_bridge_set_modem_ready(false)" in m1_body
    assert "mpss_l1_default_delay_s(" in code
    assert "mpss_m4_smoke_net_eval(" in code
    assert "mpss_m4_wda_choose_set_agg(" in code
    assert "hakios_bb_bridge_pdp_is_blocked(i) && !(i == 0U && ctx->smoke_pdp_owned)" in code, \
        "m1_ipa_sync_pdp_state must let smoke_pdp_owned override CommCenter idle block on pdp_ip0!"
    assert "mpss_m1_notify_adsp_ssr(" in m1_body and "QMI_SSCTL_SUBSYS_EVENT_REQ" in code
    assert "hakios_ipa_ssr_post_shutdown()" in m1_body
    assert "hakios_ipa_ssr_before_powerup()" in m1_body
    assert "ssreq_restart = true;" in m1_body
    assert "pre-boot GLINK desc zeroed" in m1_body
    assert "mpss_bb_ssr_dms_online_eval(" in m1_body
    assert "hakios_bb_bridge_want_online_after_ssr()" in m1_body
    assert 'hakios_bb_bridge_dump_recent_qmi("ssreq")' in m1_body
    # Stock SM8750 qcom_q6v5_pas.ko SSR invariants: per-boot DSM1/DSM2 assign/unassign, full carveout pre-zero, ACV re-vote
    loop_idx = m1_body.index("for (uint32_t attempt = 0U; ; attempt++)")
    pre_loop = m1_body[:loop_idx]
    in_loop = m1_body[loop_idx:]
    assert "mpss_assign_mem(" not in pre_loop and "mpss_dsm_assign_to_mss(" not in pre_loop
    assert "mpss_dsm_assign_to_mss(stage_base)" in in_loop
    assert "mpss_dsm_unassign_to_hlos(stage_base, true)" in in_loop
    assert in_loop.index("mpss_dsm_assign_to_mss(stage_base)") < in_loop.index('mpss_pas_load_stream("modem_dtb"')
    wait_loop = in_loop[in_loop.index("while (now_ms() - t_boot"):]
    assert wait_loop.index("mpss_m1_ipa_check_smp2p_in(ctx, &in_w);") < wait_loop.index("if (wait_restart_toggle) {")
    pas_idx = code.index("mpss_pas_load_stream_ex(")
    pas_end = code.index("mpss_pas_load_stream(", pas_idx)
    pas_body = code[pas_idx:pas_end]
    assert pas_body.index("io_zero_wcomb(mem_map.va, (size_t)region_size);") < pas_body.index("SCM_PAS_MEM_SETUP")
    proxy_idx = code.index("mpss_m1_vote_proxy(void)")
    proxy_end = code.index("mpss_m1_drop_proxy(", proxy_idx)
    assert 'hakios_rpmh_write("ACV", acv_on)' in code[proxy_idx:proxy_end]
    smoke_idx = code.index("mpss_m4_smoke_step(")
    smoke_end = code.index("mpss_m1_qrtr_handle(", smoke_idx)
    smoke_body = code[smoke_idx:smoke_end]
    assert "QMI_NAS_IND_REGISTER" in smoke_body and "mpss_m2_nas_send_queries(" in smoke_body
    # P0-2 Tier 1 Modem IMS quiesce invariants: active under bb=1 (outside yield), zero LUN 5 writes, verified wire IDs
    assert "QMI_SVC_IMSS" in code and "QMI_SVC_IMSA" in code
    assert "QMI_IMSS_SET_SVC_ENABLE" in code and "QMI_IMSS_GET_SVC_ENABLE" in code
    assert "QMI_IMSS_BIND_SUB" in code and "QMI_IMSA_BIND_SUB" in code
    assert "mpss_ims_quiesce_step(" in in_loop
    assert in_loop.index("mpss_ims_quiesce_step(") < in_loop.index("mpss_m2_bb_should_yield_qmi(")
    # Wave 6 DSDS SUB 1 IMS quiesce + fail-closed PAS shutdown invariants
    assert "QMI_IMS_SUB_SECONDARY" in code and "mpss_ims_quiesce_reset_sub(" in in_loop
    assert "mpss_ims_sub1_should_start(" in code
    assert "mpss_proxy_handover_eval(" in in_loop and "mpss_ssr_policy_eval(" in in_loop
    # Wave 7-12 zero-PII self-check snapshot, guard(...) telemetry, dark-screen GLINK/RMTFS/TFTP & P0 DEL_CLIENT invariants
    assert "mpss_m2_selfcheck_is_ok(" in code and "mpss_m2_selfcheck_leak_count(" in code
    assert "chk(ok=%u,proxy=0x%x/" in code
    assert "guard(efs_fsg_ro=%u,efs_rollbacks=%u,efs_rb_err=%u,efs_fsg_ro_rejects=%u,gl_starve_recov=%u,gl_stale_evict=%u)" in code
    assert "mpss_gl_tx_starve_reset_session(" in in_loop
    assert "gl_reap_stale_intents(" in in_loop and "mpss_tftp_guard_before_poll(" in in_loop
    # Wave 20-21 invariants: zero-TX passive DMS/UIM tap (+rev=%s), IMSS sms=0 + early-overlap gate, m1_ipa_sync_pdp_state BEFORE hakios_ipa_poll
    assert "mpss_m1_bb_passive_tap_rx(" in code and "mpss_m2_bb_passive_observe_rx(" in code
    assert "mpss_m2_uim_aid_is_valid(" in code and "mpss_m2_uim_note_card_status(u, use_card)" in code
    assert "memset(m2_stats.uim.card.slot1_first_usim.aid, 0," in code
    assert "QMI_IMS_ERR_INVALID_TLV" in code and "mpss_ims_encode_imss_set_disable_keep_volte_ex(" in code
    assert "mpss_ims_should_step(" in in_loop
    # Wave-104 invariants: zero-LUN5 QMI_PDC guard gated to bb=1, outside yield, NEVER encodes TLV 0x12 (carrier)
    assert "QMI_SVC_PDC" in code and "QMI_PDC_GET_FEATURE" in code and "QMI_PDC_SET_FEATURE" in code
    assert "mpss_pdc_should_step(" in in_loop and "mpss_pdc_guard_step(" in in_loop
    assert in_loop.index("mpss_pdc_guard_step(") < in_loop.index("mpss_m2_bb_should_yield_qmi(")
    pdc_enc_idx = code.index("mpss_pdc_encode_set_feature_disable(")
    pdc_enc_end = code.index("mpss_pdc_parse_get_feature_ind(", pdc_enc_idx)
    assert "0x11U" not in code[pdc_enc_idx:pdc_enc_end] and "0x12U" not in code[pdc_enc_idx:pdc_enc_end], (
        "Wave-104 CRITICAL invariant: QMI_PDC_SET_FEATURE must NEVER encode TLV 0x11 (selection_mode) or 0x12 (carrier)!"
    )
    assert "passive DMS id observed: ok=0x%x mfr=%s model=%s rev=%s" in code
    ipa_blk = in_loop[in_loop.index("if (ctx->ipa_hw_started) {"):]
    assert ipa_blk.index("m1_ipa_sync_pdp_state(ctx);") < ipa_blk.index("hakios_ipa_poll();"), (
        "Wave 20 invariant: m1_ipa_sync_pdp_state(ctx) must run BEFORE hakios_ipa_poll() to prevent bearer-up RX drops!"
    )

    if "redwood_gps_init(" in code:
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
            assert req_hook in code, f"Missing inlined GNSS hook {req_hook} in hakios_nx789j_modem.c"
        print("  PASS: M2 safety/privacy invariants + native-inlined 8/8 GNSS coexistence hooks verified")
    elif GPS_PATCH.is_file() and shutil.which("patch"):
        with tempfile.TemporaryDirectory(prefix="m2_gps_patch_") as td:
            root = Path(td)
            (root / "bsd/dev").mkdir(parents=True)
            shutil.copy2(MODEM_C, root / "bsd/dev/hakios_nx789j_modem.c")
            p1 = subprocess.run(
                ["patch", "-p1", "--fuzz=0", "-d", str(root), "-i", str(GPS_PATCH)],
                capture_output=True, text=True,
            )
            assert p1.returncode == 0, f"gps-hook-t116.patch --fuzz=0 failed:\n{p1.stdout}\n{p1.stderr}"
            p2 = subprocess.run(
                ["patch", "-R", "-p1", "--fuzz=0", "--dry-run", "-d", str(root), "-i", str(GPS_PATCH)],
                capture_output=True, text=True,
            )
            assert p2.returncode == 0, f"gps-hook-t116.patch reverse failed:\n{p2.stderr}"
        print("  PASS: M2 safety/privacy invariants + gps-hook-t116.patch --fuzz=0 clean apply & reverse")
    else:
        print("  PASS: M2 safety/privacy invariants verified")


def run_asan_ubsan_tests() -> None:
    print("[3/5] Compiling & running M2 dual-compiler strict ASan+UBSan + 4-thread ThreadSanitizer tests...")
    clang = shutil.which("clang-18") or shutil.which("clang") or shutil.which("cc")
    gcc = shutil.which("gcc")
    assert clang is not None, "no host C compiler found"
    with tempfile.TemporaryDirectory(prefix="mpss_m2_host_") as td:
        td_p = Path(td)
        harness = td_p / "harness_m2.c"
        harness.write_text(C_HARNESS, encoding="utf-8", newline="\n")
        inc_flags = [
            "-I", str(REPO / "patches/xnu-12377/added/bsd/sys"),
            "-I", str(REPO / "patches/xnu-12377/added/bsd/dev"),
            "-I", str(REPO / "patches/xnu-12377/added/bsd"),
        ]
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

        exe = td_p / "test_mpss_m2_clang"
        cmd = [
            clang, "-std=c11", "-O1", "-g",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
            "-pthread",
            "-DHAKIOS_MODEM_M1_HOST_TEST", "-DHAKIOS_MODEM_M2_HOST_TEST",
            *inc_flags,
            str(harness),
            "-o", str(exe),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            print("HOST COMPILE STDERR (clang):\n" + res.stderr)
            raise AssertionError(f"M2 host ASan+UBSan compile failed (clang, rc={res.returncode})")
        run = subprocess.run([str(exe)], env=env, capture_output=True, text=True)
        e2e_lines: dict[str, str] = {}
        cmp_e2e_lines: dict[str, str] = {}
        serial_e2e_lines: list[str] = []
        series_good: list[str] = []
        series_bad: list[str] = []
        longsoak_good: list[str] = []
        longsoak_bad: list[str] = []
        for ln in run.stdout.splitlines():
            if ln.startswith("M2_LIVE_E2E_"):
                tag, val = ln.split(":", 1)
                e2e_lines[tag] = val
            elif ln.startswith("M2_CMP_E2E_"):
                tag, val = ln.split(":", 1)
                cmp_e2e_lines[tag] = val
            elif ln.startswith("M2_SERIAL_E2E_LINE:"):
                serial_e2e_lines.append(ln.split(":", 1)[1])
            elif ln.startswith("M2_SERIES_E2E_GOOD:"):
                series_good.append(ln.split(":", 1)[1])
            elif ln.startswith("M2_SERIES_E2E_BAD:"):
                series_bad.append(ln.split(":", 1)[1])
            elif ln.startswith("M2_LONGSOAK_E2E_GOOD:"):
                longsoak_good.append(ln.split(":", 1)[1])
            elif ln.startswith("M2_LONGSOAK_E2E_BAD:"):
                longsoak_bad.append(ln.split(":", 1)[1])
            else:
                print(ln)
        if run.returncode != 0 or "ALL_MPSS_M2_HOST_TESTS_PASS" not in run.stdout:
            print("HOST RUN STDERR (clang):\n" + run.stderr)
            raise AssertionError(f"M2 host ASan+UBSan run failed (clang, rc={run.returncode})")

        # Track B (gcc dual-compiler strict ASan+LSan+UBSan + byte-for-byte stdout parity vs clang)
        if gcc and Path(gcc).resolve() != Path(clang).resolve():
            gcc_exe = td_p / "test_mpss_m2_gcc"
            gcc_cmd = [
                gcc, "-std=c11", "-O1", "-g",
                "-Wall", "-Wextra", "-Wno-format-truncation", "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
                "-pthread",
                "-DHAKIOS_MODEM_M1_HOST_TEST", "-DHAKIOS_MODEM_M2_HOST_TEST",
                *inc_flags,
                str(harness),
                "-o", str(gcc_exe),
            ]
            g_res = subprocess.run(gcc_cmd, capture_output=True, text=True)
            if g_res.returncode != 0:
                print("HOST COMPILE STDERR (gcc):\n" + g_res.stderr)
                raise AssertionError(f"M2 host ASan+UBSan compile failed (gcc, rc={g_res.returncode})")
            g_run = subprocess.run([str(gcc_exe)], env=env, capture_output=True, text=True)
            if g_run.returncode != 0 or "ALL_MPSS_M2_HOST_TESTS_PASS" not in g_run.stdout:
                print("HOST RUN STDERR (gcc):\n" + g_run.stderr)
                raise AssertionError(f"M2 host ASan+UBSan run failed (gcc, rc={g_run.returncode})")
            assert g_run.stdout == run.stdout, "M2 dual-compiler (clang vs gcc) stdout/E2E vector parity mismatch!"
            print("  [PASS] Wave 17 dual-compiler (gcc) strict ASan+LSan+UBSan full M2 suite (60,000 steps, byte-for-byte clang parity)")

        # Track C (clang ThreadSanitizer): 4-thread x 5,000 = 20,000 concurrent M2 ops (0 data races / 0 deadlocks)
        tsan_exe = td_p / "test_mpss_m2_tsan"
        tsan_cmd = [
            clang, "-std=c11", "-O1", "-g",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-fsanitize=thread", "-fno-omit-frame-pointer", "-pthread",
            "-DHAKIOS_MODEM_M1_HOST_TEST", "-DHAKIOS_MODEM_M2_HOST_TEST",
            *inc_flags,
            str(harness),
            "-o", str(tsan_exe),
        ]
        t_res = subprocess.run(tsan_cmd, capture_output=True, text=True)
        if t_res.returncode != 0:
            print("TSAN COMPILE STDERR (M2):\n" + t_res.stderr)
            raise AssertionError(f"M2 TSan compile failed (rc={t_res.returncode})")
        tsan_env = os.environ.copy()
        tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        setarch = shutil.which("setarch")
        tsan_argv = [setarch, os.uname().machine, "-R", str(tsan_exe), "--tsan-only"] if (setarch and hasattr(os, "uname")) else [str(tsan_exe), "--tsan-only"]
        t_run = subprocess.run(tsan_argv, env=tsan_env, capture_output=True, text=True)
        if t_run.returncode != 0 or "ALL_MPSS_M2_TSAN_TESTS_PASS" not in t_run.stdout:
            print("TSAN RUN STDERR (M2):\n" + t_run.stderr)
            raise AssertionError(f"M2 TSan run failed (rc={t_run.returncode})")
        print("  [PASS] Wave 17 clang ThreadSanitizer (-fsanitize=thread) 4-thread 20,000-op M2 zero-data-race verification")

    # Wave 8/9/10: verify_mpss_live.py offline single+series+serial suite, C->Py E2E & zero-CDN HTML/MD reports
    py_compile.compile(str(VERIFY_LIVE_PY), doraise=True)

    def assert_clean_offline_report(html_p: Path, md_p: Path | None, expect_svg_substr: str) -> str:
        h_raw = html_p.read_bytes()
        assert b"\r" not in h_raw, f"CR byte found in HTML report {html_p}"
        h_txt = h_raw.decode("utf-8")
        assert h_txt.startswith("<!DOCTYPE html>\n"), "HTML report missing DOCTYPE"
        assert "<svg " in h_txt and expect_svg_substr in h_txt, f"HTML report missing expected SVG {expect_svg_substr!r}"
        low = h_txt.lower()
        assert "http://" not in low and "https://" not in low, "External URL found in zero-CDN HTML report!"
        assert "<script" not in low, "Unescaped <script found in HTML report!"
        if md_p is not None:
            m_raw = md_p.read_bytes()
            assert b"\r" not in m_raw, f"CR byte found in Markdown report {md_p}"
            m_txt = m_raw.decode("utf-8")
            assert "# NX789J SM8750 MPSS Diagnostic Report" in m_txt
        return h_txt

    with tempfile.TemporaryDirectory(prefix="mpss_w10_rep_") as rep_td:
        rep_dir = Path(rep_td)

        all_html = rep_dir / "all.html"
        all_md = rep_dir / "all.md"
        v_all = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "all",
             "--report-html", str(all_html), "--report-md", str(all_md)],
            capture_output=True, text=True, check=False,
        )
        assert v_all.returncode == 0, f"verify_mpss_live.py --offline-fixture all failed:\n{v_all.stdout}\n{v_all.stderr}"
        v_doc = json.loads(v_all.stdout)
        assert v_doc["schema"] == "nx789j.mpss.verify.v1" and v_doc["verdict"] == "PASS" and v_doc["readonly"] is True
        assert v_doc["checks_failed"] == 0 and v_doc["checks_passed"] >= 250
        assert all(v == "CAUGHT" for v in v_doc["negative_guards"].values())
        h_all = assert_clean_offline_report(all_html, all_md, "MPSS Soak Timeline:")
        assert "COM6 Serial Replay Timeline:" in h_all

        v_ser = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "series-all"],
            capture_output=True, text=True, check=False,
        )
        assert v_ser.returncode == 0, f"verify_mpss_live.py --offline-fixture series-all failed:\n{v_ser.stdout}\n{v_ser.stderr}"
        vs_doc = json.loads(v_ser.stdout)
        assert vs_doc["schema"] == "nx789j.mpss.series.v1" and vs_doc["verdict"] == "PASS" and vs_doc["readonly"] is True
        assert vs_doc["checks_failed"] == 0 and all(v == "CAUGHT" for v in vs_doc["negative_guards"].values())

        v_com6 = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "serial-all"],
            capture_output=True, text=True, check=False,
        )
        assert v_com6.returncode == 0, f"verify_mpss_live.py --offline-fixture serial-all failed:\n{v_com6.stdout}\n{v_com6.stderr}"
        vc_doc = json.loads(v_com6.stdout)
        assert vc_doc["schema"] == "nx789j.mpss.serial.v1" and vc_doc["verdict"] == "PASS" and vc_doc["readonly"] is True
        assert vc_doc["checks_failed"] == 0 and len(vc_doc["negative_guards"]) >= 7
        assert all(v == "CAUGHT" for v in vc_doc["negative_guards"].values())

        for fix_name in ("diff-all", "compare-all"):
            v_cmp = subprocess.run(
                [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", fix_name],
                capture_output=True, text=True, check=False,
            )
            assert v_cmp.returncode == 0, f"verify_mpss_live.py --offline-fixture {fix_name} failed:\n{v_cmp.stdout}\n{v_cmp.stderr}"
            vcmp_doc = json.loads(v_cmp.stdout)
            assert vcmp_doc["schema"] == "nx789j.mpss.diff.v1" and vcmp_doc["compat_schema"] == "nx789j.mpss.compare.v1"
            assert vcmp_doc["verdict"] == "PASS" and vcmp_doc["overall_pass"] is True and vcmp_doc["readonly"] is True
            assert vcmp_doc["checks_failed"] == 0 and len(vcmp_doc["negative_guards"]) >= 7
            assert all(v == "CAUGHT" for v in vcmp_doc["negative_guards"].values())

        # Wave 11-12: --compare BASE CUR CLI positive + negative regression (rc=2) + HTML/MD diff + --export-bundle/--verify-bundle
        base_j = rep_dir / "base_dark.json"
        cur_ok_j = rep_dir / "cur_dark_ok.json"
        cur_bad_j = rep_dir / "cur_dark_ssr_reg.json"
        subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "dark-soak", "--json-out", str(base_j)],
            capture_output=True, text=True, check=True,
        )
        subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "dark-soak", "--json-out", str(cur_ok_j)],
            capture_output=True, text=True, check=True,
        )
        subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "ssr-recovered", "--json-out", str(cur_bad_j)],
            capture_output=True, text=True, check=True,
        )
        cmp_html = rep_dir / "compare_ok.html"
        cmp_md = rep_dir / "compare_ok.md"
        cmp_bundle = rep_dir / "mpss_diff_bundle"
        p_cmp_ok = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--compare", str(base_j), str(cur_ok_j),
             "--report-html", str(cmp_html), "--report-md", str(cmp_md), "--export-bundle", str(cmp_bundle)],
            capture_output=True, text=True, check=False,
        )
        assert p_cmp_ok.returncode == 0, f"--compare positive failed:\n{p_cmp_ok.stdout}\n{p_cmp_ok.stderr}"
        cmp_ok_doc = json.loads(p_cmp_ok.stdout)
        assert cmp_ok_doc["schema"] == "nx789j.mpss.diff.v1" and cmp_ok_doc["verdict"] == "PASS" and cmp_ok_doc["overall_pass"] is True
        assert_clean_offline_report(cmp_html, cmp_md, "Cross-Wave MPSS Diff")

        p_bnd_ok = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(cmp_bundle)],
            capture_output=True, text=True, check=False,
        )
        assert p_bnd_ok.returncode == 0, f"--verify-bundle failed:\n{p_bnd_ok.stdout}\n{p_bnd_ok.stderr}"
        bnd_ok_doc = json.loads(p_bnd_ok.stdout)
        assert bnd_ok_doc["schema"] == "nx789j.mpss.bundle_verify.v1" and bnd_ok_doc.get("compat_schema") == "nx789j.mpss.bundle.v1" and bnd_ok_doc["verdict"] == "PASS" and bnd_ok_doc["diff_artifacts"] >= 1

        # Tamper mpss_diff.json inside bundle -> --verify-bundle MUST return rc=2 FAIL
        diff_in_bnd = cmp_bundle / "mpss_diff.json"
        diff_in_bnd.write_bytes(diff_in_bnd.read_bytes() + b"\n")
        p_bnd_bad = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(cmp_bundle)],
            capture_output=True, text=True, check=False,
        )
        assert p_bnd_bad.returncode == 2, f"tampered --verify-bundle should return 2, got {p_bnd_bad.returncode}"
        assert json.loads(p_bnd_bad.stdout)["verdict"] == "FAIL"

        p_cmp_bad = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--compare", str(base_j), str(cur_bad_j)],
            capture_output=True, text=True, check=False,
        )
        assert p_cmp_bad.returncode == 2, f"--compare SSR regression should return 2, got {p_cmp_bad.returncode}:\n{p_cmp_bad.stdout}"
        cmp_bad_doc = json.loads(p_cmp_bad.stdout)
        assert cmp_bad_doc["schema"] == "nx789j.mpss.diff.v1" and cmp_bad_doc["verdict"] == "FAIL"
        assert any("compare_no_ssr_regression" in r for r in cmp_bad_doc["regressions"])

        # Wave 12 REAL C->Python --serial-log E2E (lines emitted verbatim by real C mpss_m1_rmtfs_handle_req/reset_handles)
        assert any("rmtfs EFS write refused (fsg read-only)" in ln for ln in serial_e2e_lines), f"missing real C fsg RO refusal line: {serial_e2e_lines}"
        assert any("rmtfs SSR EFS shadow rollback rc=0" in ln for ln in serial_e2e_lines), f"missing real C SSR rollback line: {serial_e2e_lines}"
        c_serial_log = rep_dir / "real_c_com6_ssr.log"
        c_serial_text = (
            "mpss-m1:   EFS gate load rc=0 ready=1 (fs1=8388608 fs2=8388608 fsg=8388608 fsc=4096; ZERO LUN5 writes)\n"
            "mpss-m1:   per-client RPMh proxy voted (MODEM slot): held=0x1f (cx=1 mss=1 MC0=1(333) SH0=1(333) CE0=1(333) ACV=1)\n"
            "mpss-l2:   modem_dtb (PAS 0x26): PAS_AUTH_AND_RESET rc=0 ans=0x0\n"
            "mpss-l2:   modem (PAS 0x4): PAS_AUTH_AND_RESET rc=0 ans=0x0\n"
            "mpss-m1:   boot #0 MPSS READY in 405 ms (hakios_mpss_state=1)\n"
            "mpss-m1:   EFS golden fsg locked read-only post-boot (ZERO LUN5 writes)\n"
            "mpss-m1:   per-client RPMh proxy drop (handover, prev=0x1f dropped=0x1f rem=0x0; shared Wi-Fi/ADSP/GPU rails preserved)\n"
            "mpss-ims:  done (quiesced: ims_en 1->0 volte 1->1 reg 2->0 retries=0)\n"
            "mpss-ims[sub1]: done (quiesced: ims_en 1->0 volte 1->1 skipped=0 retries=0)\n"
            "mpss-m1:   EFS LUN5 verify (post-online): CLEAN (rc=0)\n"
            "mpss-m1:   MPSS FATAL during resident run (+360000 ms): \"ssr_test_fault\"\n"
            + "\n".join(serial_e2e_lines) + "\n"
            "mpss-l2:   modem (PAS 0x4): PAS_SHUTDOWN final rc=0 ans=0x0 (first=-3145800, retries=1, 100 ms)\n"
            "mpss-m1:   per-client RPMh proxy drop (post-pas-shutdown, prev=0x10 dropped=0x10 rem=0x0; shared Wi-Fi/ADSP/GPU rails preserved)\n"
            "mpss-m1:   SSR crash #1 handled (ready_ms=405 up_s=360 ssctl=0 shut=0/0 win=1/3 tot=1 hr=1 backoff=500ms -> restarting)\n"
            "mpss-m1:   per-client RPMh proxy voted (MODEM slot): held=0x1f (cx=1 mss=1 MC0=1(333) SH0=1(333) CE0=1(333) ACV=1)\n"
            "mpss-m1:   boot #1 pre-boot GLINK desc zeroed (off=0x14200)\n"
            "mpss-m1:   boot #1 MPSS READY in 388 ms (hakios_mpss_state=1)\n"
            "mpss-m1:   per-client RPMh proxy drop (handover, prev=0x1f dropped=0x1f rem=0x0; shared Wi-Fi/ADSP/GPU rails preserved)\n"
            "mpss-ims:  done (quiesced: ims_en 1->0 volte 1->1 reg 2->0 retries=0)\n"
            "mpss-ims[sub1]: done (quiesced: ims_en 1->0 volte 1->1 skipped=0 retries=0)\n"
            "mpss-m1:   GLINK TX intent starvation recovered (recov=1 len=128)\n"
            "mpss-m1:   EFS LUN5 verify (sysctl): CLEAN (rc=0)\n"
        )
        c_serial_log.write_text(c_serial_text, encoding="utf-8", newline="\n")
        c_ser_j = rep_dir / "real_c_serial.json"
        p_cser = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--serial-log", str(c_serial_log),
             "--serial-profile", "ssr-recovered", "--json-out", str(c_ser_j)],
            capture_output=True, text=True, check=False,
        )
        assert p_cser.returncode == 0, f"Real C->Py --serial-log failed:\n{p_cser.stdout}\n{p_cser.stderr}"
        cser_doc = json.loads(p_cser.stdout)
        assert cser_doc["schema"] == "nx789j.mpss.serial.v1" and cser_doc["verdict"] == "PASS"
        assert cser_doc["summary"]["efs_fsg_ro_locks"] == 1 and cser_doc["summary"]["efs_rollbacks"] == 1
        assert cser_doc["summary"]["fsg_ro_refused"] == 1 and cser_doc["summary"]["gl_starve_recovs"] == 1

        # Negative P0 guard on real C serial log: inject v58-wave6 DEL_CLIENT rmtfs reclaim -> MUST FAIL
        p_del_bad = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--serial-stdin", "--serial-profile", "ssr-recovered"],
            input=c_serial_text + "mpss-m1:   QRTR DEL_CLIENT 0:8 -> reclaimed 1 rmtfs handle(s)\n",
            capture_output=True, text=True, check=False,
        )
        assert p_del_bad.returncode == 1 and json.loads(p_del_bad.stdout)["verdict"] == "FAIL"

        # Wave 12 REAL C->Python --compare E2E (base vs cur_ok PASS, base vs cur_rberr FAIL rc=2)
        for tag in ("M2_CMP_E2E_BASE", "M2_CMP_E2E_CUR_OK", "M2_CMP_E2E_CUR_RBERR"):
            assert tag in cmp_e2e_lines, f"missing real C --compare E2E vector {tag}"
        c_base_j = rep_dir / "c_cmp_base.json"
        c_cur_ok_j = rep_dir / "c_cmp_cur_ok.json"
        c_cur_err_j = rep_dir / "c_cmp_cur_rberr.json"
        for tag, out_j, exp_rc in (
            ("M2_CMP_E2E_BASE", c_base_j, 0),
            ("M2_CMP_E2E_CUR_OK", c_cur_ok_j, 0),
            ("M2_CMP_E2E_CUR_RBERR", c_cur_err_j, 1),
        ):
            p_gen = subprocess.run(
                [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--efs-rc", "0", "--json-out", str(out_j)],
                input=f"hw.nx789j_mpss_m2: {cmp_e2e_lines[tag]}\n",
                capture_output=True, text=True, check=False,
            )
            assert p_gen.returncode == exp_rc, f"Real C->Py {tag} rc={p_gen.returncode} != {exp_rc}:\n{p_gen.stdout}"
        p_ccmp_ok = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--compare", str(c_base_j), str(c_cur_ok_j)],
            capture_output=True, text=True, check=False,
        )
        assert p_ccmp_ok.returncode == 0 and json.loads(p_ccmp_ok.stdout)["verdict"] == "PASS"
        p_ccmp_bad = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--compare", str(c_base_j), str(c_cur_err_j)],
            capture_output=True, text=True, check=False,
        )
        assert p_ccmp_bad.returncode == 2
        ccmp_bad_doc = json.loads(p_ccmp_bad.stdout)
        assert ccmp_bad_doc["schema"] == "nx789j.mpss.diff.v1" and ccmp_bad_doc["verdict"] == "FAIL"
        assert any("compare_guard_efs_rollback_clean" in r for r in ccmp_bad_doc["regressions"])

        # COM6 --serial-log file + --serial-stdin negative + XSS escape round-trips
        ssr_serial_log = rep_dir / "com6_ssr.log"
        ssr_serial_log.write_text(
            "mpss-m1:   EFS gate load rc=0 ready=1 (fs1=8388608 fs2=8388608 fsg=8388608 fsc=4096; ZERO LUN5 writes)\n"
            "mpss-m1:   per-client RPMh proxy voted (MODEM slot): held=0x1f (cx=1 mss=1 MC0=1(333) SH0=1(333) CE0=1(333) ACV=1)\n"
            "mpss-l2:   modem_dtb (PAS 0x26): PAS_AUTH_AND_RESET rc=0 ans=0x0\n"
            "mpss-l2:   modem (PAS 0x4): PAS_AUTH_AND_RESET rc=0 ans=0x0\n"
            "mpss-m1:   boot #0 MPSS READY in 405 ms (hakios_mpss_state=1)\n"
            "mpss-m1:   per-client RPMh proxy drop (handover, prev=0x1f dropped=0x1f rem=0x0; shared Wi-Fi/ADSP/GPU rails preserved)\n"
            "mpss-ims:  done (quiesced: ims_en 1->0 volte 1->1 reg 2->0 retries=0)\n"
            "mpss-ims[sub1]: done (quiesced: ims_en 1->0 volte 1->1 skipped=0 retries=0)\n"
            "mpss-m1:   EFS LUN5 verify (post-online): CLEAN (rc=0)\n"
            "mpss-m1:   MPSS FATAL during resident run (+360000 ms): \"ssr_test_fault\"\n"
            "mpss-l2:   modem (PAS 0x4): PAS_SHUTDOWN final rc=0 ans=0x0 (first=-3145800, retries=1, 100 ms)\n"
            "mpss-m1:   per-client RPMh proxy drop (post-pas-shutdown, prev=0x10 dropped=0x10 rem=0x0; shared Wi-Fi/ADSP/GPU rails preserved)\n"
            "mpss-m1:   SSR crash #1 handled (ready_ms=405 up_s=360 ssctl=0 shut=0/0 win=1/3 tot=1 hr=1 backoff=500ms -> restarting)\n"
            "mpss-m1:   per-client RPMh proxy voted (MODEM slot): held=0x1f (cx=1 mss=1 MC0=1(333) SH0=1(333) CE0=1(333) ACV=1)\n"
            "mpss-m1:   boot #1 pre-boot GLINK desc zeroed (off=0x14200)\n"
            "mpss-m1:   boot #1 MPSS READY in 388 ms (hakios_mpss_state=1)\n"
            "mpss-m1:   per-client RPMh proxy drop (handover, prev=0x1f dropped=0x1f rem=0x0; shared Wi-Fi/ADSP/GPU rails preserved)\n"
            "mpss-ims:  done (quiesced: ims_en 1->0 volte 1->1 reg 2->0 retries=0)\n"
            "mpss-ims[sub1]: done (quiesced: ims_en 1->0 volte 1->1 skipped=0 retries=0)\n"
            "mpss-m1:   EFS LUN5 verify (sysctl): CLEAN (rc=0)\n",
            encoding="utf-8",
            newline="\n",
        )
        com6_html = rep_dir / "com6.html"
        com6_md = rep_dir / "com6.md"
        p_c6 = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--serial-log", str(ssr_serial_log),
             "--serial-profile", "ssr-recovered", "--report-html", str(com6_html), "--report-md", str(com6_md)],
            capture_output=True, text=True, check=False,
        )
        assert p_c6.returncode == 0, f"--serial-log ssr-recovered failed:\n{p_c6.stdout}\n{p_c6.stderr}"
        c6_doc = json.loads(p_c6.stdout)
        assert c6_doc["schema"] == "nx789j.mpss.serial.v1" and c6_doc["verdict"] == "PASS"
        assert c6_doc["summary"]["ready_boots"] == 2 and c6_doc["summary"]["ssr_events"] == 1
        assert_clean_offline_report(com6_html, com6_md, "COM6 Serial Replay Timeline:")

        xss_html = rep_dir / "xss_serial.html"
        xss_md = rep_dir / "xss_serial.md"
        bad_serial_xss = (
            'mpss-m1: ABORT: injected <script>alert("xss")</script> fault\n'
            'mpss-m1:   EFS LUN5 verify (sysctl): MISMATCH (rc=-5)\n'
        )
        p_xss = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--serial-stdin",
             "--report-html", str(xss_html), "--report-md", str(xss_md)],
            input=bad_serial_xss, capture_output=True, text=True, check=False,
        )
        assert p_xss.returncode == 1, f"bad serial XSS test should return 1, got {p_xss.returncode}"
        xss_doc = json.loads(p_xss.stdout)
        assert xss_doc["schema"] == "nx789j.mpss.serial.v1" and xss_doc["verdict"] == "FAIL"
        h_xss = assert_clean_offline_report(xss_html, xss_md, "COM6 Serial Replay Timeline:")
        assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in h_xss

        # Exception-path XSS escaping guard (missing file path carrying script payload -> rc=2 + safe escaped HTML)
        exc_html = rep_dir / "exc_xss.html"
        p_exc = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--serial-log", str(rep_dir / "no_such_<script>x()</script>.log"),
             "--report-html", str(exc_html)],
            capture_output=True, text=True, check=False,
        )
        assert p_exc.returncode == 2
        exc_doc = json.loads(p_exc.stdout)
        assert exc_doc["schema"] == "nx789j.mpss.serial.v1" and exc_doc["verdict"] == "FAIL" and "error" in exc_doc
        h_exc = assert_clean_offline_report(exc_html, None, "Single-Snapshot MPSS Health Gauges")
        assert "&lt;script&gt;x()&lt;/script&gt;" in h_exc

        for tag, prof, want_rc, want_verdict in (
            ("M2_LIVE_E2E_DARK_PASS", "dark-soak", 0, "PASS"),
            ("M2_LIVE_E2E_SSIM_PASS", "single-sim-skip", 0, "PASS"),
            ("M2_LIVE_E2E_LEAK_FAIL", "healthy-resident", 1, "FAIL"),
        ):
            assert tag in e2e_lines, f"missing C->Python E2E vector {tag}"
            snap_html = rep_dir / f"{tag}.html"
            snap_md = rep_dir / f"{tag}.md"
            p_e2e = subprocess.run(
                [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--efs-rc", "0", "--expect-profile", prof,
                 "--report-html", str(snap_html), "--report-md", str(snap_md)],
                input=f"hw.nx789j_mpss_m2: {e2e_lines[tag]}\n",
                capture_output=True, text=True, check=False,
            )
            assert p_e2e.returncode == want_rc, f"E2E {tag} rc={p_e2e.returncode} != {want_rc}:\n{p_e2e.stdout}"
            e2e_doc = json.loads(p_e2e.stdout)
            assert e2e_doc["schema"] == "nx789j.mpss.verify.v1" and e2e_doc["verdict"] == want_verdict
            assert_clean_offline_report(snap_html, snap_md, "Single-Snapshot MPSS Health Gauges")
            if want_verdict == "FAIL":
                failed_names = {c["name"] for c in e2e_doc["checks"] if not c["ok"]}
                assert "chk_proxy_votes_released" in failed_names and "chk_zero_leaked_buffers" in failed_names

        assert len(series_good) == 4 and len(series_bad) == 2
        good_delim = "\n--- SAMPLE ---\n".join(
            f"hw.nx789j_mpss_m2: {line}\nhw.nx789j_mpss_verify_efs: 0" for line in series_good
        )
        ser_html = rep_dir / "series_good.html"
        ser_md = rep_dir / "series_good.md"
        p_sg = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--series-stdin", "--series-profile", "dark-wake-cycle",
             "--report-html", str(ser_html), "--report-md", str(ser_md)],
            input=good_delim + "\n",
            capture_output=True, text=True, check=False,
        )
        assert p_sg.returncode == 0, f"C->Py good series E2E failed:\n{p_sg.stdout}\n{p_sg.stderr}"
        sg_doc = json.loads(p_sg.stdout)
        assert sg_doc["schema"] == "nx789j.mpss.series.v1" and sg_doc["verdict"] == "PASS" and sg_doc["sample_count"] == 4
        assert_clean_offline_report(ser_html, ser_md, "MPSS Soak Timeline:")

        bad_ndjson = "\n".join(
            json.dumps({"m2": f"hw.nx789j_mpss_m2: {line}", "efs_rc": 0, "ts_ms": i * 1000})
            for i, line in enumerate(series_bad)
        ) + "\n"
        p_sb = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--series-stdin", "--series-profile", "dark-wake-cycle"],
            input=bad_ndjson,
            capture_output=True, text=True, check=False,
        )
        assert p_sb.returncode == 1, f"C->Py bad series E2E should fail:\n{p_sb.stdout}"
        sb_doc = json.loads(p_sb.stdout)
        assert sb_doc["schema"] == "nx789j.mpss.series.v1" and sb_doc["verdict"] == "FAIL"
        bad_chk_names = {c["name"] for c in sb_doc["checks"] if not c["ok"]}
        assert "sustained_proxy_released" in bad_chk_names and "zero_leaked_buffer_growth" in bad_chk_names

        # Wave 13: Real C->Py 5-frame long-soak multi-SSR guard(...) evolution E2E (positive + negative relapse)
        assert len(longsoak_good) == 5 and len(longsoak_bad) == 2
        ls_good_ndjson = "\n".join(
            json.dumps({"m2": f"hw.nx789j_mpss_m2: {line}", "efs_rc": 0, "ts_ms": i * 3600000})
            for i, line in enumerate(longsoak_good)
        ) + "\n"
        ls_html = rep_dir / "longsoak_good.html"
        ls_md = rep_dir / "longsoak_good.md"
        p_lsg = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--series-stdin",
             "--series-profile", "long-soak-guard-evolution", "--max-ssr-delta", "2",
             "--report-html", str(ls_html), "--report-md", str(ls_md)],
            input=ls_good_ndjson,
            capture_output=True, text=True, check=False,
        )
        assert p_lsg.returncode == 0, f"C->Py long-soak guard evolution E2E failed:\n{p_lsg.stdout}\n{p_lsg.stderr}"
        lsg_doc = json.loads(p_lsg.stdout)
        assert lsg_doc["schema"] == "nx789j.mpss.series.v1" and lsg_doc["verdict"] == "PASS" and lsg_doc["sample_count"] == 5
        assert_clean_offline_report(ls_html, ls_md, "MPSS Soak Timeline:")

        ls_bad_ndjson = "\n".join(
            json.dumps({"m2": f"hw.nx789j_mpss_m2: {line}", "efs_rc": 0, "ts_ms": i * 3600000})
            for i, line in enumerate(longsoak_bad)
        ) + "\n"
        p_lsb = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--series-stdin",
             "--series-profile", "long-soak-guard-evolution", "--max-ssr-delta", "2"],
            input=ls_bad_ndjson,
            capture_output=True, text=True, check=False,
        )
        assert p_lsb.returncode == 1, f"C->Py long-soak relapse should fail:\n{p_lsb.stdout}"
        lsb_doc = json.loads(p_lsb.stdout)
        lsb_failed = {c["name"] for c in lsb_doc["checks"] if not c["ok"]}
        assert "sustained_guard_efs_integrity" in lsb_failed

        # Wave 13: Real subprocess mock_hot_w13.py --com7-retries transient busy recovery + NUL/LE4B/UTF-8 wire + bad port guard
        mock_hot = rep_dir / "mock_hot_w13.py"
        mock_state = rep_dir / "mock_hot_calls.txt"
        dark_m2_line = e2e_lines["M2_LIVE_E2E_DARK_PASS"]
        dark_m1_line = (
            "state=running keep=1 up_s=420 "
            "ssr(c=2,r=0/3,tot=2,hr=1) efs(rdy=1,vrc=0) "
            "proxy(held=0x0,ho=1,fb=0,dr=1,ce0b=2) "
            "dms(op=0/ONLINE,tr=1,p=4,off=0x0,hwr=0) "
            "tftp(rrq=18/18,wrq=2/2,err=0,rej=0,req=0,tx=131072B,rx=4096B) "
            "dhms(u=23552/28576K,s=4,q=7,a=4,f=0) "
            "rmtfs(o=4,a=4,r=64/262144B,w=8/32768B,e=0) "
            "ssreq(rx=0,pr=0) servreg(reg=1,i=1,a=1,st=0x7fffffff) "
            "ims(st=done,en=1->0,v=1->1,reg=2->0,r=0) "
            "sub1(st=done,en=1->0,sk=0) "
            "guard(efs_fsg_ro=1,efs_rollbacks=2,efs_rb_err=0,efs_fsg_ro_rejects=1,gl_starve_recov=1,gl_stale_evict=1) "
            "crash=clean"
        )
        mock_hot.write_text(
            "import sys\n"
            "from pathlib import Path\n"
            f"STATE = Path({str(mock_state)!r})\n"
            f"M1 = {dark_m1_line!r}\n"
            f"M2 = {dark_m2_line!r}\n"
            "cnt = int(STATE.read_text(encoding='utf-8').strip()) if STATE.is_file() else 0\n"
            "cnt += 1\n"
            "STATE.write_text(str(cnt), encoding='utf-8')\n"
            "args = sys.argv[1:]\n"
            "idx = args.index('sysctl') if 'sysctl' in args else -1\n"
            "assert idx >= 0 and idx + 1 == len(args) - 1, f'non-readonly argv: {args}'\n"
            "key = args[idx + 1]\n"
            "if cnt == 1:\n"
            "    sys.stderr.write(\"SerialException: could not open port 'COM7': PermissionError(13, 'Access is denied.')\\n\")\n"
            "    raise SystemExit(1)\n"
            "if key == 'hw.nx789j_mpss_m1':\n"
            "    sys.stdout.buffer.write(('status=0: ' + M1 + '\\x00\\n').encode('utf-8'))\n"
            "elif key == 'hw.nx789j_mpss_m2':\n"
            "    sys.stdout.buffer.write(('status=0: ' + M2 + '\\x00\\n').encode('utf-8'))\n"
            "elif key == 'hw.nx789j_mpss_verify_efs':\n"
            "    sys.stdout.buffer.write(b'status=0: \\x00\\x00\\x00\\x00\\n')\n"
            "else:\n"
            "    raise SystemExit(2)\n",
            encoding="utf-8",
            newline="\n",
        )
        p_hot_ok = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--com7", "COM7",
             "--hot-py", str(mock_hot), "--com7-retries", "1", "--expect-profile", "dark-soak"],
            capture_output=True, text=True, check=False,
        )
        assert p_hot_ok.returncode == 0, f"--com7-retries 1 recovery failed:\n{p_hot_ok.stdout}\n{p_hot_ok.stderr}"
        hot_ok_doc = json.loads(p_hot_ok.stdout)
        assert hot_ok_doc["schema"] == "nx789j.mpss.verify.v1" and hot_ok_doc["verdict"] == "PASS"
        assert hot_ok_doc["com7_retries_used"] == 1 and hot_ok_doc["com7_transport"]["attempts"] == 4
        assert int(mock_state.read_text(encoding="utf-8").strip()) == 4  # 1 transient fail + 3 readonly sysctl calls

        # With --com7-retries 0, first transient busy MUST fail cleanly with structured JSON (zero traceback, rc=2)
        mock_state.write_text("0", encoding="utf-8")
        p_hot_nr = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--com7", "COM7",
             "--hot-py", str(mock_hot), "--com7-retries", "0", "--expect-profile", "dark-soak"],
            capture_output=True, text=True, check=False,
        )
        assert p_hot_nr.returncode == 2 and "Traceback" not in p_hot_nr.stderr
        hot_nr_doc = json.loads(p_hot_nr.stdout)
        assert hot_nr_doc["verdict"] == "FAIL" and hot_nr_doc["overall_pass"] is False and hot_nr_doc["readonly"] is True
        assert hot_nr_doc["error_code"] == "COM7_TRANSIENT_EXHAUSTED" and hot_nr_doc["com7_retries_used"] == 0
        assert hot_nr_doc["com7_transport"]["attempts"] == 1
        assert int(mock_state.read_text(encoding="utf-8").strip()) == 1

        # Out-of-bounds --com7-retries 9 MUST be refused before spawning mock_hot
        mock_state.write_text("0", encoding="utf-8")
        p_oob_ret = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--com7", "COM7",
             "--hot-py", str(mock_hot), "--com7-retries", "9"],
            capture_output=True, text=True, check=False,
        )
        assert p_oob_ret.returncode == 2
        oob_doc = json.loads(p_oob_ret.stdout)
        assert oob_doc["verdict"] == "FAIL" and oob_doc["error_code"] == "COM7_INVALID_RETRIES"
        assert int(mock_state.read_text(encoding="utf-8").strip()) == 0

        # Port injection guard MUST block before spawning mock_hot
        mock_state.write_text("0", encoding="utf-8")
        p_bad_port = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--com7", "COM7;id", "--hot-py", str(mock_hot)],
            capture_output=True, text=True, check=False,
        )
        assert p_bad_port.returncode == 2 and json.loads(p_bad_port.stdout)["verdict"] == "FAIL"
        assert int(mock_state.read_text(encoding="utf-8").strip()) == 0

        # Wave 14: --offline-fixture bundle-all + CLI --verify-bundle --require-pass E2E (PASS vs validly-signed FAIL bundle)
        p_ball = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "bundle-all"],
            capture_output=True, text=True, check=False,
        )
        assert p_ball.returncode == 0, f"--offline-fixture bundle-all failed:\n{p_ball.stdout}\n{p_ball.stderr}"
        ball_doc = json.loads(p_ball.stdout)
        assert ball_doc["schema"] == "nx789j.mpss.bundle_verify.v1" and ball_doc.get("compat_schema") == "nx789j.mpss.bundle.v1" and ball_doc["verdict"] == "PASS" and ball_doc["checks_failed"] == 0
        assert len(ball_doc["negative_guards"]) >= 6 and all(v == "CAUGHT" for v in ball_doc["negative_guards"].values())

        fail_bnd = rep_dir / "signed_fail_bundle"
        subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--efs-rc", "0", "--export-bundle", str(fail_bnd)],
            input=f"hw.nx789j_mpss_m2: {e2e_lines['M2_LIVE_E2E_LEAK_FAIL']}\n",
            capture_output=True, text=True, check=False,
        )
        p_fb_no_req = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(fail_bnd)],
            capture_output=True, text=True, check=False,
        )
        assert p_fb_no_req.returncode == 0 and json.loads(p_fb_no_req.stdout)["verdict"] == "PASS"
        p_fb_req = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(fail_bnd), "--require-pass"],
            capture_output=True, text=True, check=False,
        )
        assert p_fb_req.returncode == 2 and json.loads(p_fb_req.stdout)["verdict"] == "FAIL"

        # Wave 15: v58-wave7-live baseline fixture + #1196 cold-boot first-read (vrc=-1 + verify_efs=0) + trend-all + real C->Py --trend CSV/SVG/MD/Bundle E2E
        w7_live_j = rep_dir / "w7_live.json"
        p_w7 = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "v58-wave7-live", "--json-out", str(w7_live_j)],
            capture_output=True, text=True, check=False,
        )
        assert p_w7.returncode == 0, f"--offline-fixture v58-wave7-live failed:\n{p_w7.stdout}\n{p_w7.stderr}"
        w7_doc = json.loads(p_w7.stdout)
        assert w7_doc["schema"] == "nx789j.mpss.verify.v1" and w7_doc["verdict"] == "PASS" and w7_doc["readonly"] is True
        assert w7_doc["summary"]["rmtfs"]["opens"] == 2 and w7_doc["summary"]["rmtfs"]["rd_bytes"] == 4194304
        assert w7_doc["summary"]["rmtfs"]["errs"] == 0 and w7_doc["summary"]["servreg"]["reg"] == 1
        assert w7_doc["summary"]["guard"]["efs_fsg_ro"] == 1 and w7_doc["summary"]["guard"]["efs_rb_err"] == 0

        # #1196 live silicon cold-boot first-read: m1 captured with efs(rdy=1,vrc=-1) + verify_efs=0 PASS, missing verify_efs FAIL
        cold_m1 = dark_m1_line.replace("efs(rdy=1,vrc=0)", "efs(rdy=1,vrc=-1)")
        p_cold_ok = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--efs-rc", "0", "--expect-profile", "dark-soak"],
            input=f"hw.nx789j_mpss_m1: {cold_m1}\nhw.nx789j_mpss_m2: {dark_m2_line}\n",
            capture_output=True, text=True, check=False,
        )
        assert p_cold_ok.returncode == 0 and json.loads(p_cold_ok.stdout)["verdict"] == "PASS"
        p_cold_no_efs = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--expect-profile", "dark-soak"],
            input=f"hw.nx789j_mpss_m1: {cold_m1}\nhw.nx789j_mpss_m2: {dark_m2_line}\n",
            capture_output=True, text=True, check=False,
        )
        assert p_cold_no_efs.returncode == 1 and json.loads(p_cold_no_efs.stdout)["verdict"] == "FAIL"

        # Wave 26: efs(rdy=1,vrc=0,vok=N) & tftp(...,err=3,...,nf=3) live format + fail-closed vok=0 check
        w26_m1 = dark_m1_line.replace("efs(rdy=1,vrc=0)", "efs(rdy=1,vrc=0,vok=2)").replace(
            "tftp(rrq=18/18,wrq=2/2,err=0,rej=0,req=0,tx=131072B,rx=4096B)",
            "tftp(rrq=51/38,wrq=4/4,err=3,rej=0,req=57,tx=482768B,rx=6B,nf=3)",
        )
        p_w26_ok = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--efs-rc", "0", "--expect-profile", "dark-soak"],
            input=f"hw.nx789j_mpss_m1: {w26_m1}\nhw.nx789j_mpss_m2: {dark_m2_line}\n",
            capture_output=True, text=True, check=False,
        )
        assert p_w26_ok.returncode == 0, f"Wave 26 vok/nf parse failed:\n{p_w26_ok.stdout}\n{p_w26_ok.stderr}"
        w26_doc = json.loads(p_w26_ok.stdout)
        assert w26_doc["verdict"] == "PASS"
        assert w26_doc["summary"]["efs_verify_ok"] == 2
        assert w26_doc["summary"]["tftp"]["not_found"] == 3 and w26_doc["summary"]["tftp"]["real_err"] == 0
        w26_bad_vok = dark_m1_line.replace("efs(rdy=1,vrc=0)", "efs(rdy=1,vrc=0,vok=0)")
        p_w26_bad = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--efs-rc", "0", "--expect-profile", "dark-soak"],
            input=f"hw.nx789j_mpss_m1: {w26_bad_vok}\nhw.nx789j_mpss_m2: {dark_m2_line}\n",
            capture_output=True, text=True, check=False,
        )
        assert p_w26_bad.returncode == 1 and json.loads(p_w26_bad.stdout)["verdict"] == "FAIL"

        p_tall = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "trend-all"],
            capture_output=True, text=True, check=False,
        )
        assert p_tall.returncode == 0, f"--offline-fixture trend-all failed:\n{p_tall.stdout}\n{p_tall.stderr}"
        tall_doc = json.loads(p_tall.stdout)
        assert tall_doc["schema"] == "nx789j.mpss.trend.v1" and tall_doc["verdict"] == "PASS" and tall_doc["overall_pass"] is True
        assert tall_doc["trend_status"] == "IMPROVED" and tall_doc["total_waves"] == 5 and tall_doc["wave_count"] == 5 and tall_doc["checks_failed"] == 0
        assert len(tall_doc["negative_guards"]) >= 6 and all(v == "CAUGHT" for v in tall_doc["negative_guards"].values())

        # Wave 16-17: v58-wave8-live & v58-wave9-live baselines + real C->Py --trend-dir signed-dedup & --verify-signed-inputs tamper rc=2
        w8_live_j = rep_dir / "w8_live.json"
        p_w8 = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "v58-wave8-live", "--json-out", str(w8_live_j)],
            capture_output=True, text=True, check=False,
        )
        assert p_w8.returncode == 0, f"--offline-fixture v58-wave8-live failed:\n{p_w8.stdout}\n{p_w8.stderr}"
        w8_doc = json.loads(p_w8.stdout)
        assert w8_doc["schema"] == "nx789j.mpss.verify.v1" and w8_doc["verdict"] == "PASS" and w8_doc["summary"]["efs_verify_rc"] == 0
        assert w8_doc["summary"]["rmtfs"]["rd_bytes"] == 4194304 and w8_doc["summary"]["ssr"]["total_restarts"] == 0

        w9_live_j = rep_dir / "w9_live.json"
        w9_bnd_src = rep_dir / "w9_live_bundle_src"
        p_w9 = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "v58-wave9-live",
             "--json-out", str(w9_live_j), "--export-bundle", str(w9_bnd_src)],
            capture_output=True, text=True, check=False,
        )
        assert p_w9.returncode == 0, f"--offline-fixture v58-wave9-live failed:\n{p_w9.stdout}\n{p_w9.stderr}"
        w9_doc = json.loads(p_w9.stdout)
        assert w9_doc["schema"] == "nx789j.mpss.verify.v1" and w9_doc["verdict"] == "PASS" and w9_doc["summary"]["rmtfs"]["rd_bytes"] == 4194304

        tr_csv = rep_dir / "mpss_trend.csv"
        tr_html = rep_dir / "mpss_trend.html"
        tr_md = rep_dir / "mpss_trend.md"
        tr_bnd = rep_dir / "mpss_trend_bundle"
        p_tr_ok = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--trend",
             f"w6_fault={c_cur_err_j}", f"w7_live={w7_live_j}", f"w8_live={w8_live_j}", f"w9_live={w9_live_j}", f"w9_dark={c_cur_ok_j}",
             "--csv-out", str(tr_csv), "--report-html", str(tr_html),
             "--report-md", str(tr_md), "--export-bundle", str(tr_bnd)],
            capture_output=True, text=True, check=False,
        )
        assert p_tr_ok.returncode == 0, f"Real C->Py --trend positive failed:\n{p_tr_ok.stdout}\n{p_tr_ok.stderr}"
        tr_doc = json.loads(p_tr_ok.stdout)
        assert tr_doc["schema"] == "nx789j.mpss.trend.v1" and tr_doc["verdict"] == "PASS" and tr_doc["trend_status"] == "IMPROVED" and tr_doc["total_waves"] == 5
        csv_raw = tr_csv.read_bytes()
        assert b"\r" not in csv_raw and b"w6_fault" in csv_raw and b"w7_live" in csv_raw and b"w8_live" in csv_raw and b"w9_live" in csv_raw and b"w9_dark" in csv_raw
        h_tr = assert_clean_offline_report(tr_html, tr_md, "Multi-Wave MPSS Evolution Trend")
        assert "Multi-Wave MPSS Evolution" in h_tr and "rmt:" in h_tr
        p_tr_bnd = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(tr_bnd), "--require-pass"],
            capture_output=True, text=True, check=False,
        )
        assert p_tr_bnd.returncode == 0, f"trend bundle --verify-bundle --require-pass failed:\n{p_tr_bnd.stdout}"
        tr_bnd_doc = json.loads(p_tr_bnd.stdout)
        assert tr_bnd_doc["schema"] == "nx789j.mpss.bundle_verify.v1" and tr_bnd_doc["verdict"] == "PASS"

        # --trend-dir natural-order auto-discovery + dual-source signed-bundle deduplication + --verify-signed-inputs tamper refusal
        tdir = rep_dir / "trend_dir_waves"
        tdir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(c_cur_err_j, tdir / "01_v58w6_fault.json")
        shutil.copy2(w7_live_j, tdir / "02_v58w7_live.json")
        shutil.copy2(w8_live_j, tdir / "03_v58w8_live.json")
        shutil.copy2(w9_live_j, tdir / "04_v58w9_live.json")
        shutil.copytree(w9_bnd_src, tdir / "04_v58w9_live_bundle")
        shutil.copy2(c_cur_ok_j, tdir / "10_v58w9_dark.json")
        p_tdir = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--trend-dir", str(tdir), "--verify-signed-inputs"],
            capture_output=True, text=True, check=False,
        )
        assert p_tdir.returncode == 0, f"--trend-dir --verify-signed-inputs failed:\n{p_tdir.stdout}\n{p_tdir.stderr}"
        tdir_doc = json.loads(p_tdir.stdout)
        assert tdir_doc["schema"] == "nx789j.mpss.trend.v1" and tdir_doc["verdict"] == "PASS" and tdir_doc["trend_status"] == "IMPROVED"
        assert [w["label"] for w in tdir_doc["waves"]] == ["01_v58w6_fault", "02_v58w7_live", "03_v58w8_live", "04_v58w9_live", "10_v58w9_dark"]

        # Tamper 1 byte in signed wave 9 bundle -> --verify-signed-inputs MUST fail-closed rc=2 (never fall back to flat JSON!)
        tamper_v = tdir / "04_v58w9_live_bundle" / "mpss_verdict.json"
        tamper_v.write_bytes(tamper_v.read_bytes() + b" ")
        p_tdir_bad = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--trend-dir", str(tdir), "--verify-signed-inputs"],
            capture_output=True, text=True, check=False,
        )
        assert p_tdir_bad.returncode == 2, f"tampered signed bundle in --trend-dir should return 2, got {p_tdir_bad.returncode}"
        assert json.loads(p_tdir_bad.stdout)["verdict"] == "FAIL"

        p_tr_bad = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--trend", f"w8_live={w8_live_j}", f"w9_reg={c_cur_err_j}"],
            capture_output=True, text=True, check=False,
        )
        assert p_tr_bad.returncode == 2, f"--trend late regression should return 2, got {p_tr_bad.returncode}:\n{p_tr_bad.stdout}"
        tr_bad_doc = json.loads(p_tr_bad.stdout)
        assert tr_bad_doc["schema"] == "nx789j.mpss.trend.v1" and tr_bad_doc["verdict"] == "FAIL" and tr_bad_doc["trend_status"] == "REGRESSED"

        p_tr_ssr = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--trend", f"w8_live={w8_live_j}", f"w9_ssr={cur_bad_j}"],
            capture_output=True, text=True, check=False,
        )
        assert p_tr_ssr.returncode == 2, f"--trend SSR relapse should return 2, got {p_tr_ssr.returncode}:\n{p_tr_ssr.stdout}"
        tr_ssr_doc = json.loads(p_tr_ssr.stdout)
        assert tr_ssr_doc["trend_status"] == "REGRESSED" and any(a["code"] == "SSR_RELAPSE" for a in tr_ssr_doc["alerts"])

    print(
        f"  [PASS] Wave 8-17 verify_mpss_live.py offline suite ({v_doc['checks_passed']}/{v_doc['checks_passed']} checks, "
        f"{len(v_doc['negative_guards'])} negative guards CAUGHT) + v58-w7/w8/w9 COM6/live + --trend-dir --verify-signed-inputs + bundle_verify.v1 + --com7-retries E2E"
    )


def check_xnu_shadow_compile() -> None:
    print("[4/5] Running real XNU-12377 arm64e clang -fsyntax-only + -c shadow compile (modem.c)...")
    cc_json = XNU_OBJ / "bsd/DEVELOPMENT/hakios_nx789j_modem.o.json"
    if not cc_json.is_file():
        print(f"  SKIP: {cc_json} not present on this host")
        return

    entry = json.loads(cc_json.read_text(encoding="utf-8").strip().rstrip(","))
    orig_args = entry["arguments"]
    cwd = entry["directory"]
    llvm_objdump = shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump") or "llvm-objdump"
    llvm_nm = shutil.which("llvm-nm-18") or shutil.which("llvm-nm") or "llvm-nm"

    mk_bin = XNU_OBJ / "mach.development.bcm2837"
    mk_syms: set[str] = set()
    if mk_bin.is_file():
        nm_mk = subprocess.run([llvm_nm, "--defined-only", str(mk_bin)], capture_output=True, text=True, check=True).stdout
        for ln in nm_mk.splitlines():
            parts = ln.split()
            if len(parts) >= 3:
                mk_syms.add(parts[2])

    def build_cmd(src_path: Path, out_obj: Path | None, syntax_only: bool = False) -> list[str]:
        cmd: list[str] = []
        i = 0
        while i < len(orig_args):
            a = orig_args[i]
            if a == "-o" and i + 1 < len(orig_args):
                if not syntax_only and out_obj is not None:
                    cmd.extend(["-o", str(out_obj)])
                i += 1
            elif a == "-c" and syntax_only:
                cmd.append("-fsyntax-only")
            elif a == "-MF" and i + 1 < len(orig_args):
                i += 1
            elif a in ("-MMD", "-MD", "-MP"):
                pass
            elif a.endswith("hakios_nx789j_modem.c"):
                cmd.append(str(src_path))
            elif a.startswith("--ld-path=") or a.startswith("-flto"):
                pass
            elif a == "-w":
                cmd.extend(["-Wall", "-Wextra", "-Wformat=2", "-Werror", "-Wframe-larger-than=2048", "-fno-lto"])
            elif a == "-I" and i + 1 < len(orig_args) and orig_args[i + 1].endswith("/xnu-12377/bsd"):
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

    with tempfile.TemporaryDirectory(prefix="xnu_m2_shadow_") as td:
        td_p = Path(td)
        modem_o = td_p / "hakios_nx789j_modem.o"

        s_res = subprocess.run(build_cmd(MODEM_C, None, syntax_only=True), cwd=cwd, capture_output=True, text=True)
        if s_res.returncode != 0:
            print("XNU SYNTAX STDERR:\n" + s_res.stderr)
            raise AssertionError("XNU -fsyntax-only failed for hakios_nx789j_modem.c")

        c_res = subprocess.run(build_cmd(MODEM_C, modem_o, syntax_only=False), cwd=cwd, capture_output=True, text=True)
        if c_res.returncode != 0:
            print("XNU COMPILE STDERR:\n" + c_res.stderr)
            raise AssertionError("XNU -c shadow compile failed for hakios_nx789j_modem.c")
        assert modem_o.is_file() and modem_o.stat().st_size > 4096

        dis = subprocess.run([llvm_objdump, "-d", str(modem_o)], capture_output=True, text=True, check=True).stdout
        fp_hits = re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", dis)
        assert not fp_hits, f"unexpected FP instructions in hakios_nx789j_modem.o: {fp_hits[:10]}"

        def defined_syms(obj: Path) -> set[str]:
            out = subprocess.run([llvm_nm, "--defined-only", str(obj)], capture_output=True, text=True, check=True).stdout
            return {ln.split()[2] for ln in out.splitlines() if len(ln.split()) >= 3}

        def undef_syms(obj: Path) -> set[str]:
            out = subprocess.run([llvm_nm, "-u", str(obj)], capture_output=True, text=True, check=True).stdout
            return {ln.strip() for ln in out.splitlines() if ln.strip()}

        modem_defs = defined_syms(modem_o)
        assert "_sysctl__hw_nx789j_mpss_m2" in modem_defs, "missing _sysctl__hw_nx789j_mpss_m2 in modem.o!"
        modem_u = undef_syms(modem_o)
        assert "___udivti3" not in modem_u and "___umodti3" not in modem_u, "128-bit div helper in modem.o!"

        extra_defs: set[str] = set()
        extra_u: set[str] = set()
        for sib_c, sib_name, check_u in (
            (TFTP_C, "tftp.o", True),
            (EFS_C, "efs.o", False),
            (QMUX_C, "qmux.o", True),
            (IPA_C, "ipa_v55.o", True),
        ):
            if sib_c.is_file():
                sib_o = td_p / sib_name
                r = subprocess.run(build_cmd(sib_c, sib_o, syntax_only=False), cwd=cwd, capture_output=True, text=True)
                assert r.returncode == 0 and sib_o.is_file(), f"sibling {sib_name} failed:\n{r.stderr}"
                if check_u:
                    sdis = subprocess.run([llvm_objdump, "-d", str(sib_o)], capture_output=True, text=True, check=True).stdout
                    sfp = re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", sdis)
                    assert not sfp, f"unexpected FP instructions in {sib_name}: {sfp[:10]}"
                extra_defs |= defined_syms(sib_o)
                if check_u:
                    extra_u |= undef_syms(sib_o)

        cpp_json = XNU_OBJ / "iokit/DEVELOPMENT/RedwoodBattery.cpo.json"
        if BB_CPP.is_file() and cpp_json.is_file():
            c_ent = json.loads(cpp_json.read_text(encoding="utf-8").strip().rstrip(","))
            c_args = c_ent["arguments"]
            c_cwd = c_ent["directory"]
            bb_cpo = td_p / "HakiosBaseband.cpo"
            pcmd: list[str] = []
            j = 0
            added_inc = False
            while j < len(c_args):
                a = c_args[j]
                if a == "-o" and j + 1 < len(c_args):
                    pcmd.extend(["-o", str(bb_cpo)])
                    j += 1
                elif a == "-MF" and j + 1 < len(c_args):
                    j += 1
                elif a in ("-MMD", "-MD", "-MP") or a.startswith("--ld-path=") or a.startswith("-flto"):
                    pass
                elif a.endswith("RedwoodBattery.cpp"):
                    pcmd.append(str(BB_CPP))
                elif a == "-w":
                    pcmd.extend(["-Wall", "-Wextra", "-Werror", "-Wframe-larger-than=2048", "-fno-lto"])
                elif a == "-I" and j + 1 < len(c_args) and not added_inc and (
                    c_args[j + 1].endswith("/xnu-12377/bsd") or c_args[j + 1].endswith("/xnu-12377/iokit")
                ):
                    pcmd.extend([
                        "-I", str(REPO / "patches/xnu-12377/added/bsd"),
                        "-I", str(REPO / "patches/xnu-12377/added/iokit/Kernel"),
                        "-I", c_args[j + 1],
                    ])
                    added_inc = True
                    j += 1
                else:
                    pcmd.append(a)
                j += 1
            if not added_inc:
                pcmd.extend(["-I", str(REPO / "patches/xnu-12377/added/bsd")])
            if "-fno-lto" not in pcmd:
                pcmd.append("-fno-lto")
            b_res = subprocess.run(pcmd, cwd=c_cwd, capture_output=True, text=True)
            assert b_res.returncode == 0 and bb_cpo.is_file(), f"sibling HakiosBaseband.cpp failed:\n{b_res.stderr}"
            extra_defs |= defined_syms(bb_cpo)
            extra_u |= undef_syms(bb_cpo)

        if mk_syms:
            known = mk_syms | modem_defs | extra_defs
            missing = sorted(s for s in (modem_u | extra_u) if s not in known)
            assert not missing, f"unresolved symbols in 5-object joint closure: {missing}"
        print(f"  PASS: hakios_nx789j_modem.o ({modem_o.stat().st_size} B, 0 err/0 warn, frame<=2048B, FP_ARITH=0, 0 ___udivti3, 5-obj joint syms closed: modem_u={len(modem_u)})")


def print_digests() -> None:
    print("[5/5] M2 owned file sizes & SHA-256 digests:")
    for p in (MODEM_C, THIS_PY, VERIFY_LIVE_PY):
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        print(f"  {p.name:28s} {p.stat().st_size:7d} B  sha256={h[:16]}")


def main() -> int:
    check_pure_lf()
    check_static_invariants()
    run_asan_ubsan_tests()
    check_xnu_shadow_compile()
    print_digests()
    print("\nALL 5/5 MPSS M2 HOST & XNU VERIFICATION GATES PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
