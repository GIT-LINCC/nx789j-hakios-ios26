#!/usr/bin/env python3
"""Host ASan+LSan+UBSan unit tests for Phase N1 NXP SN300 & ST ST21NFC NCI 2.0 Driver + Bridge.

Covers:
  1. Static redlines: pure LF (CR=0), zero ml_io_unmap(), zero FP types, exact NX789J DTS pins
     (QUP1 SE0 0xa80000, SDA=GPIO32, SCL=GPIO33, VEN/RESET=GPIO34, CLKREQ=GPIO35, IRQ=GPIO75,
     SN300=0x28, ST21NFC=0x08).
  2. Real production C compilation of redwood_nfc.c & userland/redwood_nfcd_bridge.c under
     -Wall -Wextra -Werror -fsanitize=address,undefined with leak detection:
     - Mock NXP SN300 (0x28): VEN cold-reset sequence, CORE_RESET_NTF (MFR 0x04 NXP + FW info),
       NCI 2.0 CORE_INIT, RF_DISCOVER_MAP, RF_DISCOVER, ISO-14443A NTAG213 7B UID & ISO-DEP ATS
     - Mock ST ST21NFC (0x08): auto-fallback when 0x28 NACKs, 0x7E idle padding filter,
       MFR 0x02 ST, FeliCa NFC-F & ISO-15693 NFC-V tag activation parsing
     - Malformed/oversized/truncated/dead-bus NCI frame rejection & 16-slot RX ring wrap
     - Userspace redwood_nfcd_bridge.c Type-2 NDEF TLV URI & Text record parser + JSON formatter.
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
NFC_H = REPO / "patches/xnu-12377/added/bsd/dev/redwood_nfc.h"
NFC_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_nfc.c"
BRIDGE_C = REPO / "userland/redwood_nfcd_bridge.c"
TEST_PY = Path(__file__).resolve()


def pick_host_cc() -> str:
    for cand in ("/usr/bin/clang", "/usr/bin/gcc", "/usr/bin/cc", "clang", "gcc", "cc"):
        if cand.startswith("/"):
            if Path(cand).is_file():
                return cand
            continue
        r = subprocess.run(["which", cand], capture_output=True, text=True)
        if r.returncode == 0:
            return r.stdout.strip()
    raise RuntimeError("No host C compiler found")


def test_static_redlines():
    VERIFY_PY = REPO / "scripts/kernel/verify_usb_nfc_live.py"
    for p in (NFC_H, NFC_C, BRIDGE_C, TEST_PY, VERIFY_PY):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"

    for p in (NFC_H, NFC_C):
        txt = p.read_text(encoding="utf-8")
        nocmt = re.sub(r"/\*.*?\*/", "", txt, flags=re.S)
        nocmt = re.sub(r"//.*", "", nocmt)
        assert "ml_io_unmap(" not in nocmt, f"Forbidden ml_io_unmap in {p.name}"
        assert not re.search(r"\b(float|double)\b", nocmt), f"FP type found in {p.name}"

    h_txt = NFC_H.read_text(encoding="utf-8")
    for expected in (
        "RWNFC_QUP1_SE0_PHYS         0x00a80000ULL",
        "RWNFC_PIN_SDA               32u",
        "RWNFC_PIN_SCL               33u",
        "RWNFC_PIN_VEN               34u",
        "RWNFC_PIN_CLKREQ            35u",
        "RWNFC_PIN_IRQ               75u",
        "RWNFC_I2C_ADDR_SN300        0x28u",
        "RWNFC_I2C_ADDR_ST21NFC      0x08u",
    ):
        assert expected in h_txt, f"Missing exact NX789J DTS constant: {expected}"
    # Verify strict default nfc_ctl=0, kernel close auto-cleanup & zero-signal O_NONBLOCK timeout
    nfc_txt = NFC_C.read_text(encoding="utf-8")
    bridge_txt = BRIDGE_C.read_text(encoding="utf-8")
    bridge_nc = re.sub(r"/\*.*?\*/", "", bridge_txt, flags=re.S)
    bridge_nc = re.sub(r"//.*", "", bridge_nc)
    assert "rwnfc_ctl_mode" in nfc_txt or "nx789j_nfc_ctl" in nfc_txt
    assert "RWNFC_OID_RF_DISCOVER_SELECT" in h_txt and "RWNFC_OID_RF_DISCOVER_SELECT" in nfc_txt
    assert "rwnfc_release_cleanup(&rwnfc_kern);" in nfc_txt and "rwnfc_fd_owned" in nfc_txt
    assert "O_RDWR | O_NONBLOCK" in bridge_nc and "CLOCK_MONOTONIC" in bridge_nc
    assert "--timeout" in bridge_nc
    assert "nx789j_nfc_probe" in nfc_txt and "RWNFC_IOC_PROBE_RO" in h_txt
    m_pr = re.search(r"SYSCTL_PROC\(_hw,\s*OID_AUTO,\s*nx789j_nfc_probe,\s*([^,]+),", nfc_txt)
    assert m_pr is not None and "CTLFLAG_RD" in m_pr.group(1) and "CTLFLAG_RW" not in m_pr.group(1)
    assert "if (i2c_level(RWNFC_PIN_SDA) && i2c_level(RWNFC_PIN_SCL))" in nfc_txt
    assert "egpio_bit(RWNFC_PIN_CLKREQ)" in nfc_txt
    for kfn in ("k_nfc_get_irq", "k_nfc_get_clkreq"):
        mk = re.search(rf"{kfn}\([^)]*\)\s*\{{(.+?)\n\}}", nfc_txt, flags=re.S)
        assert mk is not None, f"Missing {kfn}() in redwood_nfc.c"
        kb = mk.group(1)
        assert "if (rwnfc_kern.powered)" in kb and kb.index("if (rwnfc_kern.powered)") < kb.index("tlmm_wr("), (
            f"{kfn}() MUST guard tlmm_wr() behind if (rwnfc_kern.powered) for 0 standby TLMM writes"
        )
    assert "out->sda_level != 0u && out->scl_level != 0u" in nfc_txt
    assert "rwnfc_format_probe_ro(" in nfc_txt and "rwnfc_serve_housekeep(" in bridge_nc
    # Wave 24: strictly read-only NFC bus/TLMM diagnostic & frozen RWNFC_IOC_PROBE_RO ABI
    assert "RWNFC_PIN_ESE_NRESET" in h_txt and "struct rwnfc_bus_diag_ro {" in h_txt
    assert "rwnfc_probe_ro_diag(" in nfc_txt and "rwnfc_format_probe_ro_diag(" in nfc_txt
    m_diag = re.search(r"k_nfc_get_bus_diag\([^)]*\)\s*\{(.+?)\n\}", nfc_txt, flags=re.S)
    assert m_diag is not None and "tlmm_wr(" not in m_diag.group(1), (
        "k_nfc_get_bus_diag() MUST be 100% read-only (zero tlmm_wr calls)"
    )
    # Wave 25: session-scoped eGPIO->APSS handover + Quick-Boot double-pulse guard
    assert "rwnfc_tlmm_claim_apss_cfg(" in h_txt and "rwnfc_tlmm_i2c_line_cfg(" in h_txt
    assert "k_nfc_bus_claim_active(" in nfc_txt and "k_nfc_bus_restore_standby(" in nfc_txt
    assert "rwnfc_bus_claimed" in nfc_txt
    for i2c_fn in ("k_nfc_i2c_write", "k_nfc_i2c_read"):
        mi = re.search(rf"{i2c_fn}\([^)]*\)\s*\{{(.+?)\n\}}", nfc_txt, flags=re.S)
        assert mi is not None and "bool temp_claim = !rwnfc_bus_claimed;" in mi.group(1), (
            f"{i2c_fn}() MUST preserve session-owned APSS I2C pull-ups while rwnfc_bus_claimed"
        )
    assert "--idle-timeout" in bridge_nc
    # Wave 28: NFC mode/probes telemetry + degraded 0 Hz standby IPC / HWMANAGER contract
    assert "rwnfc_mode_name(" in h_txt and "probe_attempts" in h_txt
    assert "mode=%s probes=%u" in nfc_txt
    assert '"HWMANAGER"' in bridge_nc and "--serve-standby" in bridge_nc and "--allow-standby" in bridge_nc
    assert "rwnfc_standby_poll_timeout_ms(" in bridge_nc
    for forbidden_sig in ("alarm(", "SIGALRM", "sigaction(", "signal("):
        assert forbidden_sig not in bridge_nc, f"Forbidden signal API {forbidden_sig} in redwood_nfcd_bridge.c (arm64e PAC safety)"
    print("[PASS] Static redlines: CR=0, zero ml_io_unmap, zero FP, rwnfc_close cleanup, RO probe, --serve & zero-signal")


HARNESS_C = r"""
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "redwood_nfc.h"

/* Bridge prototypes (compiled from production userland/redwood_nfcd_bridge.c with -DNFCD_BRIDGE_HOST_TEST) */
#define RWNFC_MAX_APDU_BUF 4096u
struct rwnfc_ndef_parsed {
	bool     valid;
	uint8_t  tnf;
	char     type[16];
	char     text[256];
};
struct rwnfc_tag_info_u {
	uint8_t  valid, rf_disc_id, rf_interface, rf_protocol, rf_tech_mode, uid_len;
	uint8_t  uid[10], atqa[2], sak, ats_len, ats[32];
	uint32_t seq;
};
struct rwnfc_info_u {
	uint32_t chip_type, i2c_addr, powered, nci_ready, polling;
	uint8_t  nci_version, mfr_id, mfr_info_len, mfr_info[16];
	uint8_t  max_ctrl_payload, irq_level, clkreq_level, reserved0;
	uint32_t nfcc_features, tx_frames, rx_frames, i2c_errors, tags_seen;
	int32_t  last_err;
};
struct rwnfc_bridge_ops {
	void *cookie;
	int (*nci_xchg)(void *cookie, const uint8_t *tx, uint16_t tx_len,
	                uint8_t *rx, uint16_t rx_cap, uint16_t *rx_len, uint32_t timeout_ms);
	int (*nci_recv)(void *cookie, uint8_t *rx, uint16_t rx_cap, uint16_t *rx_len, uint32_t timeout_ms);
};
struct rwnfc_bridge_ctx {
	struct rwnfc_bridge_ops ops;
	uint8_t  max_data_payload;
	uint8_t  rf_credits;
	uint32_t data_tx_pkts;
	uint32_t data_rx_pkts;
	uint32_t apdu_count;
	uint32_t blocked_aid_hits;
};
struct rwnfc_apdu_rsp {
	uint8_t  data[RWNFC_MAX_APDU_BUF];
	uint32_t data_len;
	uint8_t  sw1;
	uint8_t  sw2;
};
struct rwnfc_t3t_aib {
	uint8_t  ver, nbr, nbw;
	uint16_t nmaxb;
	uint8_t  writef, rwflag;
	uint32_t ln;
	uint16_t checksum;
};
#define RWNFC_IPC_MAX_CLIENTS       4u
#define RWNFC_IPC_LINE_MAX          512u
struct rwnfc_ipc_client {
	bool     active;
	int      fd;
	uint64_t last_rx_ms;
	size_t   len;
	char     buf[RWNFC_IPC_LINE_MAX + 2u];
};
struct rwnfc_serve_state {
	struct rwnfc_ipc_client  clients[RWNFC_IPC_MAX_CLIENTS];
	struct rwnfc_tag_info_u  last_tag;
	struct rwnfc_ndef_parsed last_ndef;
	uint64_t last_tag_ms;
	uint64_t last_activity_ms;
	uint64_t client_idle_ms;
	uint64_t tag_stale_ms;
	uint64_t daemon_idle_ms;
	uint32_t active_clients;
	uint32_t busy_rejects;
	uint32_t client_timeouts;
	uint32_t oversize_drops;
	uint32_t tag_transitions;
	uint32_t stale_evictions;
	uint32_t tag_cleanups;
};
extern void rwnfc_serve_init(struct rwnfc_serve_state *sv, uint64_t now_ms,
                             uint64_t client_idle_ms, uint64_t tag_stale_ms, uint64_t daemon_idle_ms);
extern int  rwnfc_serve_accept_slot(struct rwnfc_serve_state *sv, int fd, uint64_t now_ms);
extern void rwnfc_serve_release_slot(struct rwnfc_serve_state *sv, uint32_t idx);
extern void rwnfc_serve_on_deactivate(struct rwnfc_serve_state *sv, uint64_t now_ms);
extern void rwnfc_serve_on_tag_activated(struct rwnfc_serve_state *sv, const struct rwnfc_tag_info_u *tag,
                                         const struct rwnfc_ndef_parsed *ndef, uint64_t now_ms);
extern bool rwnfc_serve_housekeep(struct rwnfc_serve_state *sv, uint64_t now_ms,
                                  int *evicted_fds, uint32_t max_evict, uint32_t *evicted_cnt_out);
extern int  rwnfc_serve_feed_client(struct rwnfc_serve_state *sv, uint32_t idx,
                                    const uint8_t *chunk, size_t chunk_len, uint64_t now_ms,
                                    struct rwnfc_bridge_ctx *b, const struct rwnfc_info_u *info,
                                    char *resp, size_t resp_cap);
extern int  rwnfc_ipc_handle_line_ex(struct rwnfc_bridge_ctx *b, const struct rwnfc_info_u *info,
                                     const struct rwnfc_tag_info_u *last_tag, const struct rwnfc_ndef_parsed *last_ndef,
                                     struct rwnfc_serve_state *sv, uint64_t now_ms,
                                     const char *line, char *resp, size_t resp_cap);
extern int  rwnfc_standby_poll_timeout_ms(const struct rwnfc_serve_state *sv,
                                          uint64_t now_ms, uint64_t deadline_ms);

extern bool     rwnfc_aid_is_blocked(const uint8_t *aid, size_t aid_len);
extern void     rwnfc_bridge_init(struct rwnfc_bridge_ctx *b, const struct rwnfc_bridge_ops *ops, uint8_t max_data_payload);
extern int      rwnfc_nci_data_transceive(struct rwnfc_bridge_ctx *b, const uint8_t *tx_payload, uint32_t tx_len,
                                          uint8_t *rx_payload, uint32_t rx_cap, uint32_t *rx_len_out, uint32_t timeout_ms);
extern int      rwnfc_apdu_build(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                                 const uint8_t *data, uint32_t data_len, int32_t le,
                                 uint8_t *out, uint32_t cap, uint32_t *out_len);
extern int      rwnfc_apdu_transceive(struct rwnfc_bridge_ctx *b, const uint8_t *cmd, uint32_t cmd_len,
                                      struct rwnfc_apdu_rsp *rsp, uint32_t timeout_ms);
extern uint16_t rwnfc_t3t_calc_checksum(const uint8_t aib14[14]);
extern void     rwnfc_t3t_build_aib(const struct rwnfc_t3t_aib *aib, uint8_t blk0[16]);
extern int      rwnfc_tag_read_ndef(struct rwnfc_bridge_ctx *b, const struct rwnfc_tag_info_u *tag,
                                    uint8_t *ndef_out, uint32_t cap, uint32_t *len_out, uint32_t timeout_ms);
extern int      rwnfc_tag_write_ndef(struct rwnfc_bridge_ctx *b, const struct rwnfc_tag_info_u *tag,
                                     const uint8_t *ndef, uint32_t ndef_len, uint32_t timeout_ms);
extern int      rwnfc_t5t_read_ndef(struct rwnfc_bridge_ctx *b, uint8_t *ndef_out, uint32_t cap,
                                    uint32_t *len_out, uint32_t timeout_ms);
extern int      rwnfc_t5t_write_ndef(struct rwnfc_bridge_ctx *b, const uint8_t *ndef, uint32_t ndef_len,
                                     uint32_t timeout_ms);
extern int      rwnfc_ipc_handle_line(struct rwnfc_bridge_ctx *b, const struct rwnfc_info_u *info,
                                      const struct rwnfc_tag_info_u *last_tag,
                                      const struct rwnfc_ndef_parsed *last_ndef,
                                      const char *line, char *resp, size_t resp_cap);
extern int      rwnfc_encode_ndef_uri(const char *uri, uint8_t *out, size_t cap, uint32_t *len_out);
extern int      rwnfc_encode_ndef_text(const char *lang, const char *text, uint8_t *out, size_t cap, uint32_t *len_out);
extern bool     rwnfc_parse_ndef_tlv(const uint8_t *raw, size_t raw_len, struct rwnfc_ndef_parsed *out);
extern int      rwnfc_format_tag_json(const struct rwnfc_tag_info_u *tag, const struct rwnfc_ndef_parsed *ndef,
                                      char *dst, size_t cap);

/* ======================== Mock I2C NCI 2.0 Chip (SN300 or ST21NFC) ======================== */

struct mock_nfc {
	uint8_t  active_addr;      /* 0x28 = SN300, 0x08 = ST21NFC */
	uint8_t  mfr_id;           /* 0x04 = NXP, 0x02 = ST */
	bool     ven_high;
	int      ven_low_cnt;
	int      ven_high_cnt;
	bool     inject_st_idle;   /* Emit 0x7E 0x7E 0x7E before first real response */
	int      st_idle_left;
	int      busy_nack_left;   /* Simulate SN300 post-reset I2C read NACKs before ready */
	int      busy_ff_left;     /* Simulate 0xFF 0xFF 0xFF bus idle reads before ready */
	bool     force_irq_high;   /* Simulate stuck/early IRQ=1 during read settle */
	bool     reject_nfcv_disc; /* Reject RF_DISCOVER containing NFC-V (0x06) with STATUS 0x09 */
	int      quickboot_pulses; /* Wave 25: ST54J Quick-Boot wake requires ven_high_cnt >= quickboot_pulses */
	int      disc_cmd_cnt;
	uint8_t  last_disc_n;
	int      sel_cmd_cnt;
	uint8_t  sel_id, sel_proto, sel_iface;

	/* Queued response frames + two-phase I2C read offset */
	uint8_t  q[16][RWNFC_NCI_MAX_FRAME];
	uint32_t q_len[16];
	uint32_t q_head, q_tail, q_count;
	uint32_t cur_off;
};

static void
mock_push(struct mock_nfc *m, const uint8_t *data, uint32_t len)
{
	assert(m->q_count < 16u && len <= RWNFC_NCI_MAX_FRAME);
	memcpy(m->q[m->q_head], data, len);
	m->q_len[m->q_head] = len;
	m->q_head = (m->q_head + 1u) % 16u;
	m->q_count++;
}

static void
mock_set_ven(void *c, bool high)
{
	struct mock_nfc *m = (struct mock_nfc *)c;
	m->ven_high = high;
	if (!high) {
		m->ven_low_cnt++;
		m->q_head = m->q_tail = m->q_count = 0u;
		m->cur_off = 0u;
	} else {
		m->ven_high_cnt++;
		if (m->quickboot_pulses > 0 && m->ven_high_cnt < m->quickboot_pulses) {
			return;
		}
		if (m->inject_st_idle) {
			m->st_idle_left = 2;
		}
		/* Power-on spontaneous CORE_RESET_NTF */
		uint8_t ntf[12] = {
			0x60u, 0x00u, 9u,
			0x01u, 0x00u, 0x20u, m->mfr_id, 4u,
			0x11u, 0x22u, 0x33u, 0x44u
		};
		mock_push(m, ntf, sizeof(ntf));
	}
}

static bool
mock_get_irq(void *c)
{
	struct mock_nfc *m = (struct mock_nfc *)c;
	if (m->force_irq_high) {
		return true;
	}
	return m->ven_high && (m->q_count > 0u || m->st_idle_left > 0);
}

static bool
mock_get_clkreq(void *c)
{
	return ((struct mock_nfc *)c)->ven_high;
}

static void mock_delay_ms(void *c, uint32_t ms) { (void)c; (void)ms; }

static int
mock_i2c_write(void *c, uint8_t addr, const uint8_t *buf, uint32_t len)
{
	struct mock_nfc *m = (struct mock_nfc *)c;
	if (!m->ven_high || addr != m->active_addr ||
	    (m->quickboot_pulses > 0 && m->ven_high_cnt < m->quickboot_pulses)) {
		return -EIO;
	}
	assert(len >= 3u);
	uint8_t b0 = buf[0], b1 = buf[1];
	if (b0 == 0x20u && b1 == RWNFC_OID_CORE_RESET) {
		static const uint8_t rsp[4] = { 0x40u, 0x00u, 1u, 0x00u };
		mock_push(m, rsp, sizeof(rsp));
		uint8_t ntf[12] = {
			0x60u, 0x00u, 9u,
			0x02u, 0x00u, 0x20u, m->mfr_id, 4u,
			0x53u, 0x30u, 0x01u, 0x0au
		};
		mock_push(m, ntf, sizeof(ntf));
		return 0;
	}
	if (b0 == 0x20u && b1 == RWNFC_OID_CORE_INIT) {
		assert(len == 5u && buf[2] == 2u); /* NCI 2.0 2-byte Feature Enable */
		static const uint8_t rsp[] = {
			0x40u, 0x01u, 16u,
			0x00u,                    /* STATUS_OK */
			0x03u, 0x1eu, 0x03u, 0x00u, /* NFCC features */
			0x04u,                    /* max logical connections */
			0x00u, 0x01u,             /* routing table size */
			0xffu,                    /* max ctrl packet payload = 255 */
			0xffu, 0x02u, 0x00u, 0x00u, 0x02u, 0x01u, 0x02u
		};
		mock_push(m, rsp, sizeof(rsp));
		return 0;
	}
	if (b0 == 0x21u && (b1 == RWNFC_OID_RF_DISCOVER_MAP || b1 == RWNFC_OID_RF_DISCOVER || b1 == RWNFC_OID_RF_DEACTIVATE)) {
		uint8_t status = 0x00u;
		if (b1 == RWNFC_OID_RF_DISCOVER) {
			m->disc_cmd_cnt++;
			m->last_disc_n = (len >= 4u) ? buf[3] : 0u;
			if (m->reject_nfcv_disc && m->last_disc_n > 2u) {
				status = 0x09u; /* STATUS_INVALID_PARAM when NFC-V unsupported */
			}
		}
		uint8_t rsp[4] = { 0x41u, b1, 1u, status };
		mock_push(m, rsp, sizeof(rsp));
		return 0;
	}
	if (b0 == 0x21u && b1 == RWNFC_OID_RF_DISCOVER_SELECT && len >= 6u) {
		m->sel_cmd_cnt++;
		m->sel_id = buf[3];
		m->sel_proto = buf[4];
		m->sel_iface = buf[5];
		static const uint8_t rsp[4] = { 0x41u, RWNFC_OID_RF_DISCOVER_SELECT, 1u, 0x00u };
		mock_push(m, rsp, sizeof(rsp));
		/* Emit activated ISO-14443-4A tag for selected disc_id */
		uint8_t act_ntf[] = {
			0x61u, 0x05u, 20u,
			m->sel_id, m->sel_iface, m->sel_proto, RWNFC_TECH_A_PASSIVE_POLL,
			0xffu, 1u,
			9u, 0x00u, 0x04u, 4u, 0xcau, 0xfeu, 0xbau, 0xbeu, 1u, 0x20u,
			0x00u, 0x00u, 0x00u, 0u
		};
		mock_push(m, act_ntf, sizeof(act_ntf));
		return 0;
	}
	if ((b0 >> 5) == RWNFC_NCI_MT_DATA) {
		/* NCI 2.0: PBF=1 intermediate TX only gets CORE_CONN_CREDITS_NTF (60 06); PBF=0 gets 60 06 + DATA */
		static const uint8_t cred[6] = { 0x60u, 0x06u, 3u, 1u, 0u, 1u };
		mock_push(m, cred, sizeof(cred));
		if ((b0 & 0x10u) == 0u) {
			static const uint8_t reply[5] = { 0x00u, 0x00u, 2u, 0x90u, 0x00u };
			mock_push(m, reply, sizeof(reply));
		}
		return 0;
	}
	return 0;
}

static int
mock_i2c_read(void *c, uint8_t addr, uint8_t *buf, uint32_t len)
{
	struct mock_nfc *m = (struct mock_nfc *)c;
	if (!m->ven_high || addr != m->active_addr) {
		return -EIO;
	}
	if (m->cur_off == 0u && m->busy_nack_left > 0) {
		m->busy_nack_left--;
		return -EIO;
	}
	if (m->cur_off == 0u && m->busy_ff_left > 0) {
		m->busy_ff_left--;
		memset(buf, 0xff, len);
		return 0;
	}
	if (m->cur_off == 0u && m->st_idle_left > 0) {
		m->st_idle_left--;
		memset(buf, RWNFC_ST21_IDLE_BYTE, len);
		return 0;
	}
	if (m->q_count == 0u) {
		return -EIO;
	}
	uint32_t flen = m->q_len[m->q_tail];
	assert(m->cur_off + len <= flen);
	memcpy(buf, m->q[m->q_tail] + m->cur_off, len);
	m->cur_off += len;
	if (m->cur_off == flen) {
		m->cur_off = 0u;
		m->q_tail = (m->q_tail + 1u) % 16u;
		m->q_count--;
	}
	return 0;
}

static void
test_sn300_primary_flow(void)
{
	struct mock_nfc m;
	memset(&m, 0, sizeof(m));
	m.active_addr = RWNFC_I2C_ADDR_SN300;
	m.mfr_id = RWNFC_MFR_NXP;

	struct rwnfc_ops ops = {
		.cookie = &m, .i2c_write = mock_i2c_write, .i2c_read = mock_i2c_read,
		.set_ven = mock_set_ven, .get_irq = mock_get_irq, .get_clkreq = mock_get_clkreq,
		.delay_ms = mock_delay_ms,
	};
	struct rwnfc_ctx ctx;
	rwnfc_ctx_init(&ctx, &ops);

	assert(rwnfc_auto_probe_and_init(&ctx) == 0);
	assert(ctx.chip_type == RWNFC_CHIP_NXP_SN300 && ctx.i2c_addr == 0x28u);
	assert(ctx.nci_version == 0x20u && ctx.mfr_id == RWNFC_MFR_NXP && ctx.nci_ready);
	assert(ctx.mfr_info_len == 4u && ctx.mfr_info[0] == 0x53u && ctx.max_ctrl_payload == 255u);
	assert(m.ven_low_cnt == 1 && m.ven_high_cnt == 1);

	assert(rwnfc_start_discovery(&ctx) == 0 && ctx.polling);

	/* Simulate NTAG213 (NFC-A Type 2, 7-byte UID) RF_INTF_ACTIVATED_NTF */
	static const uint8_t ntag_ntf[] = {
		0x61u, 0x05u, 23u,
		1u,                          /* RF_Disc_ID */
		RWNFC_IFACE_FRAME,
		RWNFC_PROTO_T2T,
		RWNFC_TECH_A_PASSIVE_POLL,
		0xffu, 1u,
		12u,                         /* Tech params len: ATQA(2)+ULEN(1)+UID(7)+SLEN(1)+SAK(1) */
		0x44u, 0x00u,                /* ATQA */
		7u, 0x04u, 0xa1u, 0xb2u, 0xc3u, 0xd4u, 0xe5u, 0xf6u, /* 7B UID */
		1u, 0x00u,                   /* SAK = 0x00 (Type 2) */
		0x00u, 0x00u, 0x00u,         /* DataXchgTech, TxRate, RxRate */
		0u                           /* ActParamsLen */
	};
	mock_push(&m, ntag_ntf, sizeof(ntag_ntf));
	assert(rwnfc_poll_once(&ctx, 50u) == 0);
	assert(ctx.tags_seen == 1u && ctx.last_tag.valid);
	assert(ctx.last_tag.uid_len == 7u && ctx.last_tag.uid[0] == 0x04u && ctx.last_tag.uid[6] == 0xf6u);
	assert(ctx.last_tag.atqa[0] == 0x44u && ctx.last_tag.sak == 0x00u);

	struct rwnfc_nci_frame fr;
	assert(rwnfc_rxq_pop(&ctx, &fr) && fr.len == sizeof(ntag_ntf));

	assert(rwnfc_stop_discovery(&ctx) == 0 && !ctx.polling);
	assert(rwnfc_power_down(&ctx) == 0 && !ctx.powered && !m.ven_high);
	printf("[PASS] NXP SN300 (0x28) cold reset, NCI 2.0 init, RF discovery & NTAG213 tag verified\n");
}

static void
test_st21nfc_fallback_and_multi_tech(void)
{
	struct mock_nfc m;
	memset(&m, 0, sizeof(m));
	m.active_addr = RWNFC_I2C_ADDR_ST21NFC; /* 0x28 will NACK! */
	m.mfr_id = RWNFC_MFR_ST;
	m.inject_st_idle = true;                /* Inject 0x7E ST idle bytes */

	struct rwnfc_ops ops = {
		.cookie = &m, .i2c_write = mock_i2c_write, .i2c_read = mock_i2c_read,
		.set_ven = mock_set_ven, .get_irq = mock_get_irq, .get_clkreq = mock_get_clkreq,
		.delay_ms = mock_delay_ms,
	};
	struct rwnfc_ctx ctx;
	rwnfc_ctx_init(&ctx, &ops);

	assert(rwnfc_auto_probe_and_init(&ctx) == 0);
	assert(ctx.chip_type == RWNFC_CHIP_ST_ST21 && ctx.i2c_addr == 0x08u);
	assert(ctx.nci_version == 0x20u && ctx.mfr_id == RWNFC_MFR_ST && ctx.nci_ready);

	/* Verify FeliCa (NFC-F) 8-byte NFCID2 parsing */
	static const uint8_t felica_ntf[] = {
		0x61u, 0x05u, 23u,
		2u, RWNFC_IFACE_FRAME, RWNFC_PROTO_T3T, RWNFC_TECH_F_PASSIVE_POLL,
		0xffu, 1u,
		12u, 0x01u, 10u, 0x01u, 0x01u, 0x2eu, 0x45u, 0x67u, 0x89u, 0xabu, 0xcdu, 0xefu, 0x00u,
		0x02u, 0x01u, 0x01u, 0u
	};
	struct rwnfc_tag_info tag;
	assert(rwnfc_parse_rf_activated_ntf(felica_ntf, sizeof(felica_ntf), &tag));
	assert(tag.uid_len == 8u && tag.uid[0] == 0x01u && tag.uid[1] == 0x2eu && tag.uid[7] == 0xefu);

	/* Verify ISO-15693 (NFC-V) 8-byte UID parsing */
	static const uint8_t nfcv_ntf[] = {
		0x61u, 0x05u, 21u,
		3u, RWNFC_IFACE_FRAME, RWNFC_PROTO_T5T, RWNFC_TECH_V_PASSIVE_POLL,
		0xffu, 1u,
		10u, 0x00u, 0x00u, 0xe0u, 0x04u, 0x01u, 0x00u, 0x11u, 0x22u, 0x33u, 0x44u,
		0x06u, 0x00u, 0x00u, 0u
	};
	assert(rwnfc_parse_rf_activated_ntf(nfcv_ntf, sizeof(nfcv_ntf), &tag));
	assert(tag.uid_len == 8u && tag.uid[0] == 0xe0u && tag.uid[7] == 0x44u);

	/* Malformed frame validation & 16-slot RX ring wrap */
	uint8_t bad1[2] = { 0x20u, 0x00u };
	uint8_t bad2[5] = { 0x20u, 0x00u, 0x09u, 0x00u, 0x00u };
	assert(!rwnfc_validate_frame(bad1, sizeof(bad1)));
	assert(!rwnfc_validate_frame(bad2, sizeof(bad2)));
	assert(!rwnfc_validate_frame(NULL, 4u));
	for (int i = 0; i < 20; i++) {
		uint8_t f[4] = { 0x60u, 0x06u, 1u, (uint8_t)i };
		assert(rwnfc_rxq_push(&ctx, f, sizeof(f)));
	}
	assert(ctx.rx_count == RWNFC_RX_QUEUE_SLOTS);
	struct rwnfc_nci_frame fr;
	assert(rwnfc_rxq_pop(&ctx, &fr) && fr.data[3] == 4u); /* Oldest 0..3 evicted cleanly */
	printf("[PASS] ST21NFC (0x08) fallback, 0x7E idle filter, FeliCa/NFC-V & ring wrap verified\n");
}

static void
test_ndef_bridge_parser(void)
{
	/* Type-2 Tag TLV with Well-Known URI Record: https://unixnu.com/nx789j */
	static const uint8_t t2_uri[] = {
		0x00u, 0x03u, 22u,
		0xd1u, 0x01u, 18u, 'U', 0x04u,
		'u','n','i','x','n','u','.','c','o','m','/','n','x','7','8','9','j',
		0xfeu
	};
	struct rwnfc_ndef_parsed nd;
	assert(rwnfc_parse_ndef_tlv(t2_uri, sizeof(t2_uri), &nd));
	assert(nd.valid && nd.tnf == 1u && strcmp(nd.type, "U") == 0);
	assert(strcmp(nd.text, "https://unixnu.com/nx789j") == 0);

	/* Well-Known Text Record ("en", "RedMagic NFC OK") */
	static const uint8_t t_rec[] = {
		0xd1u, 0x01u, 18u, 'T', 0x02u, 'e', 'n',
		'R','e','d','M','a','g','i','c',' ','N','F','C',' ','O','K'
	};
	assert(rwnfc_parse_ndef_tlv(t_rec, sizeof(t_rec), &nd));
	assert(nd.valid && strcmp(nd.type, "T") == 0 && strcmp(nd.text, "RedMagic NFC OK") == 0);

	/* Truncated / malformed TLV safely rejected (use separate struct so nd stays valid) */
	static const uint8_t bad_tlv[] = { 0x03u, 0x50u, 0xd1u, 0x01u };
	struct rwnfc_ndef_parsed bad_nd;
	assert(!rwnfc_parse_ndef_tlv(bad_tlv, sizeof(bad_tlv), &bad_nd));
	assert(!bad_nd.valid);

	/* JSON formatting check */
	struct rwnfc_tag_info_u tu;
	memset(&tu, 0, sizeof(tu));
	tu.valid = 1u; tu.seq = 7u; tu.rf_tech_mode = 0u; tu.rf_protocol = 2u; tu.uid_len = 4u;
	tu.uid[0] = 0xde; tu.uid[1] = 0xad; tu.uid[2] = 0xbe; tu.uid[3] = 0xef;
	char json[512];
	assert(rwnfc_format_tag_json(&tu, &nd, json, sizeof(json)) > 0);
	assert(strstr(json, "\"uid\":\"DEADBEEF\"") != NULL);
	assert(strstr(json, "\"text\":\"RedMagic NFC OK\"") != NULL);
	printf("[PASS] redwood_nfcd_bridge NDEF URI/Text TLV parser & JSON formatter verified\n");
}

/* ============ Wave-2: ISO-DEP (Type-A/B), T2T, T3T FeliCa & NCI PBF Tests ============ */

struct mock_rf_card {
	/* Mode: 0=T4T ISO-DEP, 1=T2T NTAG213, 2=T3T FeliCa */
	int      mode;
	uint8_t  rx_seg_max;

	/* NCI TX reassembly & RX queue */
	uint8_t  tx_acc[1024];
	uint32_t tx_acc_len;
	uint8_t  rx_q[32][RWNFC_NCI_MAX_FRAME];
	uint16_t rx_q_len[32];
	uint32_t rx_head, rx_tail, rx_cnt;

	/* T4T ISO-DEP card state */
	bool     t4t_v1_only;
	bool     t4t_ro;
	uint16_t t4t_sel_fid;
	uint8_t  t4t_cc[15];
	uint8_t  t4t_ndef_file[512];
	bool     saw_zero_nlen_before_data;
	bool     saw_data_write;
	bool     test_sw61_sw6c;

	/* T2T NTAG213 memory (45 pages * 4 B = 180 B) */
	uint8_t  t2t_mem[180];

	/* T3T FeliCa memory (17 blocks * 16 B = 272 B) */
	uint8_t  t3t_idm[8];
	uint8_t  t3t_blks[17][16];
	bool     saw_t3t_writef_0f;
};

static void
card_push_rx(struct mock_rf_card *c, const uint8_t *frame, uint16_t len)
{
	assert(c->rx_cnt < 32u && len <= RWNFC_NCI_MAX_FRAME);
	memcpy(c->rx_q[c->rx_head], frame, len);
	c->rx_q_len[c->rx_head] = len;
	c->rx_head = (c->rx_head + 1u) % 32u;
	c->rx_cnt++;
}

static void
card_queue_rf_reply(struct mock_rf_card *c, const uint8_t *pay, uint32_t len)
{
	/* Optionally prepend CORE_CONN_CREDITS_NTF (60 06) + segment with PBF */
	uint8_t cred[6] = { 0x60u, 0x06u, 3u, 1u, 0u, 1u };
	card_push_rx(c, cred, sizeof(cred));

	uint8_t maxp = c->rx_seg_max ? c->rx_seg_max : 255u;
	uint32_t off = 0u;
	while (off < len || (len == 0u && off == 0u)) {
		uint32_t rem = len - off;
		bool more = rem > maxp;
		uint8_t chunk = more ? maxp : (uint8_t)rem;
		uint8_t fr[RWNFC_NCI_MAX_FRAME];
		fr[0] = more ? 0x10u : 0x00u; /* MT=0 DATA, ConnID=0 */
		fr[1] = 0x00u;
		fr[2] = chunk;
		if (chunk > 0u) memcpy(fr + 3u, pay + off, chunk);
		card_push_rx(c, fr, (uint16_t)(3u + chunk));
		off += chunk;
		if (len == 0u) break;
	}
}

static void
card_process_rf_cmd(struct mock_rf_card *c, const uint8_t *cmd, uint32_t len)
{
	if (c->mode == 0) {
		/* T4T ISO-DEP APDU Simulator */
		uint8_t ins = cmd[1], p1 = cmd[2], p2 = cmd[3];
		if (c->test_sw61_sw6c && ins == 0xcau) {
			/* Test SW1=0x6C (wrong Le) -> retry with Le=0x06 -> SW1=0x61 (GET RESPONSE chaining) */
			uint8_t le = (len >= 5u) ? cmd[4] : 0u;
			if (le != 0x06u) {
				uint8_t sw6c[2] = { 0x6cu, 0x06u };
				card_queue_rf_reply(c, sw6c, 2u);
			} else {
				uint8_t part1[6] = { 'H','E','L','L', 0x61u, 0x02u };
				card_queue_rf_reply(c, part1, 6u);
			}
			return;
		}
		if (ins == 0xc0u) { /* GET RESPONSE */
			uint8_t part2[4] = { 'O','!', 0x90u, 0x00u };
			card_queue_rf_reply(c, part2, 4u);
			return;
		}
		if (ins == 0xa4u && p1 == 0x04u) { /* SELECT AID */
			static const uint8_t aid_v2[7] = { 0xd2u, 0x76u, 0x00u, 0x00u, 0x85u, 0x01u, 0x01u };
			static const uint8_t aid_v1[7] = { 0xd2u, 0x76u, 0x00u, 0x00u, 0x85u, 0x01u, 0x00u };
			bool ok = (len >= 12u && cmd[4] == 7u &&
			          ((!c->t4t_v1_only && memcmp(cmd + 5u, aid_v2, 7u) == 0) ||
			           (c->t4t_v1_only && memcmp(cmd + 5u, aid_v1, 7u) == 0)));
			uint8_t sw[2] = { ok ? 0x90u : 0x6au, ok ? 0x00u : 0x82u };
			card_queue_rf_reply(c, sw, 2u);
			return;
		}
		if (ins == 0xa4u && p1 == 0x00u && len >= 7u) { /* SELECT FILE */
			c->t4t_sel_fid = ((uint16_t)cmd[5] << 8) | cmd[6];
			uint8_t sw[2] = { 0x90u, 0x00u };
			card_queue_rf_reply(c, sw, 2u);
			return;
		}
		if (ins == 0xb0u && len >= 5u) { /* READ BINARY */
			uint16_t off = ((uint16_t)p1 << 8) | p2;
			uint8_t rlen = cmd[4];
			const uint8_t *src = (c->t4t_sel_fid == 0xe103u) ? c->t4t_cc : c->t4t_ndef_file;
			uint32_t maxsz = (c->t4t_sel_fid == 0xe103u) ? sizeof(c->t4t_cc) : sizeof(c->t4t_ndef_file);
			assert(off + rlen <= maxsz);
			uint8_t out[260];
			memcpy(out, src + off, rlen);
			out[rlen] = 0x90u; out[rlen + 1u] = 0x00u;
			card_queue_rf_reply(c, out, (uint32_t)rlen + 2u);
			return;
		}
		if (ins == 0xd6u && len >= 5u) { /* UPDATE BINARY */
			uint16_t off = ((uint16_t)p1 << 8) | p2;
			uint8_t wlen = cmd[4];
			assert(c->t4t_sel_fid == 0xe104u && off + wlen <= sizeof(c->t4t_ndef_file));
			if (off == 0u && wlen == 2u && cmd[5] == 0u && cmd[6] == 0u && !c->saw_data_write) {
				c->saw_zero_nlen_before_data = true;
			}
			if (off >= 2u) {
				c->saw_data_write = true;
			}
			memcpy(c->t4t_ndef_file + off, cmd + 5u, wlen);
			uint8_t sw[2] = { 0x90u, 0x00u };
			card_queue_rf_reply(c, sw, 2u);
			return;
		}
	} else if (c->mode == 1) {
		/* T2T NTAG213 Simulator */
		if (cmd[0] == 0x30u && len == 2u) { /* READ 4 pages */
			uint8_t page = cmd[1];
			uint8_t out[17];
			memset(out, 0, sizeof(out));
			for (int i = 0; i < 16; i++) {
				uint32_t idx = (uint32_t)page * 4u + (uint32_t)i;
				out[i] = (idx < sizeof(c->t2t_mem)) ? c->t2t_mem[idx] : 0u;
			}
			out[16] = 0x00u; /* NCI Frame RF status OK */
			card_queue_rf_reply(c, out, 17u);
			return;
		}
		if (cmd[0] == 0xa2u && len == 6u) { /* WRITE 1 page */
			uint8_t page = cmd[1];
			assert((uint32_t)page * 4u + 4u <= sizeof(c->t2t_mem));
			memcpy(c->t2t_mem + (uint32_t)page * 4u, cmd + 2u, 4u);
			uint8_t ack[1] = { 0x0au };
			card_queue_rf_reply(c, ack, 1u);
			return;
		}
	} else if (c->mode == 2) {
		/* T3T FeliCa Simulator */
		if (len >= 14u && cmd[1] == 0x06u) { /* CHECK (Read) */
			uint8_t nblk = cmd[13];
			uint8_t out[256];
			out[0] = (uint8_t)(13u + nblk * 16u);
			out[1] = 0x07u;
			memcpy(out + 2u, c->t3t_idm, 8u);
			out[10] = 0x00u; out[11] = 0x00u; out[12] = nblk;
			uint32_t pos = 14u;
			for (uint8_t i = 0u; i < nblk; i++) {
				uint16_t bn = (cmd[pos] == 0x80u) ? cmd[pos + 1u] : (uint16_t)(cmd[pos + 1u] | (cmd[pos + 2u] << 8));
				pos += (cmd[pos] == 0x80u) ? 2u : 3u;
				assert(bn < 17u);
				memcpy(out + 13u + (uint32_t)i * 16u, c->t3t_blks[bn], 16u);
			}
			card_queue_rf_reply(c, out, out[0]);
			return;
		}
		if (len >= 14u && cmd[1] == 0x08u) { /* UPDATE (Write) */
			uint8_t nblk = cmd[13];
			uint32_t pos = 14u;
			uint16_t bns[8];
			for (uint8_t i = 0u; i < nblk; i++) {
				bns[i] = (cmd[pos] == 0x80u) ? cmd[pos + 1u] : (uint16_t)(cmd[pos + 1u] | (cmd[pos + 2u] << 8));
				pos += (cmd[pos] == 0x80u) ? 2u : 3u;
			}
			for (uint8_t i = 0u; i < nblk; i++) {
				assert(bns[i] < 17u);
				memcpy(c->t3t_blks[bns[i]], cmd + pos + (uint32_t)i * 16u, 16u);
				if (bns[i] == 0u && c->t3t_blks[0][9] == 0x0fu) {
					c->saw_t3t_writef_0f = true;
				}
			}
			uint8_t out[12];
			out[0] = 12u; out[1] = 0x09u;
			memcpy(out + 2u, c->t3t_idm, 8u);
			out[10] = 0x00u; out[11] = 0x00u;
			card_queue_rf_reply(c, out, 12u);
			return;
		}
	}
	assert(0 && "Unhandled mock RF command");
}

static int
card_nci_recv(void *cookie, uint8_t *rx, uint16_t rx_cap, uint16_t *rx_len, uint32_t timeout_ms)
{
	(void)timeout_ms;
	struct mock_rf_card *c = (struct mock_rf_card *)cookie;
	if (c->rx_cnt == 0u) return -EAGAIN;
	uint16_t l = c->rx_q_len[c->rx_tail];
	assert(l <= rx_cap);
	memcpy(rx, c->rx_q[c->rx_tail], l);
	c->rx_tail = (c->rx_tail + 1u) % 32u;
	c->rx_cnt--;
	*rx_len = l;
	return 0;
}

static int
card_nci_xchg(void *cookie, const uint8_t *tx, uint16_t tx_len,
              uint8_t *rx, uint16_t rx_cap, uint16_t *rx_len, uint32_t timeout_ms)
{
	struct mock_rf_card *c = (struct mock_rf_card *)cookie;
	assert(tx_len >= 3u && (tx[0] >> 5) == 0u);
	bool pbf = (tx[0] & 0x10u) != 0u;
	uint8_t plen = tx[2];
	assert(c->tx_acc_len + plen <= sizeof(c->tx_acc));
	memcpy(c->tx_acc + c->tx_acc_len, tx + 3u, plen);
	c->tx_acc_len += plen;
	if (pbf) {
		/* Return CORE_CONN_CREDITS_NTF for intermediate TX segment */
		uint8_t cred[6] = { 0x60u, 0x06u, 3u, 1u, 0u, 1u };
		memcpy(rx, cred, sizeof(cred));
		*rx_len = sizeof(cred);
		return 0;
	}
	card_process_rf_cmd(c, c->tx_acc, c->tx_acc_len);
	c->tx_acc_len = 0u;
	return card_nci_recv(cookie, rx, rx_cap, rx_len, timeout_ms);
}

static void
test_isodep_t4t_t2t_felica_rw_state_machines(void)
{
	/* 1. Apple Pay / EMV / VAS AID security guard */
	static const uint8_t visa_aid[] = { 0xa0u, 0x00u, 0x00u, 0x00u, 0x03u, 0x10u, 0x10u };
	static const uint8_t ppse_aid[] = { '2','P','A','Y','.','S','Y','S','.','D','D','F','0','1' };
	static const uint8_t vas_aid[]  = { 'O','S','E','.','V','A','S','.','0','1' };
	static const uint8_t ndef_aid[] = { 0xd2u, 0x76u, 0x00u, 0x00u, 0x85u, 0x01u, 0x01u };
	assert(rwnfc_aid_is_blocked(visa_aid, sizeof(visa_aid)));
	assert(rwnfc_aid_is_blocked(ppse_aid, sizeof(ppse_aid)));
	assert(rwnfc_aid_is_blocked(vas_aid, sizeof(vas_aid)));
	assert(!rwnfc_aid_is_blocked(ndef_aid, sizeof(ndef_aid)));

	/* 2. ISO-DEP APDU SW1=0x6C retry + SW1=0x61 GET RESPONSE + PBF segmentation + Type-A & Type-B T4T R/W */
	struct mock_rf_card card;
	memset(&card, 0, sizeof(card));
	card.mode = 0;
	card.rx_seg_max = 18u; /* Force NCI Data PBF RX reassembly! */
	card.test_sw61_sw6c = true;
	/* CC file: cclen=15, ver=0x20, MLe=32, MLc=20, TLV 0x04 len=6 fid=E104 max=256 ro=00 rw=00 */
	static const uint8_t init_cc[15] = {
		0x00u, 0x0fu, 0x20u, 0x00u, 0x20u, 0x00u, 0x14u,
		0x04u, 0x06u, 0xe1u, 0x04u, 0x01u, 0x00u, 0x00u, 0x00u
	};
	memcpy(card.t4t_cc, init_cc, sizeof(init_cc));

	struct rwnfc_bridge_ops bops = { .cookie = &card, .nci_xchg = card_nci_xchg, .nci_recv = card_nci_recv };
	struct rwnfc_bridge_ctx b;
	rwnfc_bridge_init(&b, &bops, 20u); /* Force NCI Data PBF TX segmentation! */

	/* Block Apple Pay PPSE SELECT at APDU layer */
	uint8_t bad_apdu[32];
	uint32_t bad_len = 0u;
	struct rwnfc_apdu_rsp arsp;
	assert(rwnfc_apdu_build(0x00u, 0xa4u, 0x04u, 0x00u, ppse_aid, sizeof(ppse_aid), 0, bad_apdu, sizeof(bad_apdu), &bad_len) == 0);
	assert(rwnfc_apdu_transceive(&b, bad_apdu, bad_len, &arsp, 500u) == -EPERM && b.blocked_aid_hits == 1u);

	/* SW1=0x6C -> retry Le=6 -> SW1=0x61 -> GET RESPONSE => "HELLO!" + 9000 */
	uint8_t chain_cmd[5] = { 0x00u, 0xcau, 0x00u, 0x00u, 0x01u };
	assert(rwnfc_apdu_transceive(&b, chain_cmd, sizeof(chain_cmd), &arsp, 500u) == 0);
	assert(arsp.sw1 == 0x90u && arsp.sw2 == 0x00u && arsp.data_len == 6u && memcmp(arsp.data, "HELLO!", 6u) == 0);

	/* T4T NDEF Write + Read roundtrip on Type-B ISO-DEP (verifies multi-chunk MLc=20 & tear-safe NLEN=0!) */
	uint8_t enc_uri[128];
	uint32_t enc_len = 0u;
	assert(rwnfc_encode_ndef_uri("https://unixnu.com/nx789j/wave2/isodep-type-b-ok", enc_uri, sizeof(enc_uri), &enc_len) == 0);
	struct rwnfc_tag_info_u tag_b;
	memset(&tag_b, 0, sizeof(tag_b));
	tag_b.valid = 1u; tag_b.rf_tech_mode = 0x01u; /* NFC-B */ tag_b.rf_protocol = 0x04u; /* ISO-DEP */
	tag_b.uid_len = 4u; tag_b.uid[0] = 0x11u; tag_b.uid[1] = 0x22u; tag_b.uid[2] = 0x33u; tag_b.uid[3] = 0x44u;
	assert(rwnfc_tag_write_ndef(&b, &tag_b, enc_uri, enc_len, 500u) == 0);
	assert(card.saw_zero_nlen_before_data && card.saw_data_write);

	uint8_t rd_buf[256];
	uint32_t rd_len = 0u;
	assert(rwnfc_tag_read_ndef(&b, &tag_b, rd_buf, sizeof(rd_buf), &rd_len, 500u) == 0);
	assert(rd_len == enc_len && memcmp(rd_buf, enc_uri, enc_len) == 0);
	struct rwnfc_ndef_parsed nd;
	assert(rwnfc_parse_ndef_tlv(rd_buf, rd_len, &nd) &&
	       strcmp(nd.text, "https://unixnu.com/nx789j/wave2/isodep-type-b-ok") == 0);

	/* T4T v1.0 fallback & Read-Only (-EROFS) enforcement */
	card.t4t_v1_only = true;
	card.t4t_cc[14] = 0xffu; /* write_access = RO */
	assert(rwnfc_tag_write_ndef(&b, &tag_b, enc_uri, enc_len, 500u) == -EROFS);
	assert(rwnfc_tag_read_ndef(&b, &tag_b, rd_buf, sizeof(rd_buf), &rd_len, 500u) == 0);

	/* 3. Type-A T2T (NTAG213) NDEF Write + Read + Read-Only Guard */
	memset(&card, 0, sizeof(card));
	card.mode = 1;
	card.t2t_mem[12] = 0xe1u; card.t2t_mem[13] = 0x10u; card.t2t_mem[14] = 0x12u; card.t2t_mem[15] = 0x00u; /* 144B RW */
	struct rwnfc_tag_info_u tag_a;
	memset(&tag_a, 0, sizeof(tag_a));
	tag_a.valid = 1u; tag_a.rf_tech_mode = 0x00u; /* NFC-A */ tag_a.rf_protocol = 0x02u; /* T2T */
	uint8_t enc_txt[128];
	uint32_t txt_len = 0u;
	assert(rwnfc_encode_ndef_text("zh", "RedMagic 10 Pro T2T RW OK", enc_txt, sizeof(enc_txt), &txt_len) == 0);
	assert(rwnfc_tag_write_ndef(&b, &tag_a, enc_txt, txt_len, 500u) == 0);
	assert(rwnfc_tag_read_ndef(&b, &tag_a, rd_buf, sizeof(rd_buf), &rd_len, 500u) == 0);
	assert(rwnfc_parse_ndef_tlv(rd_buf, rd_len, &nd) && strcmp(nd.text, "RedMagic 10 Pro T2T RW OK") == 0);
	card.t2t_mem[15] = 0x0fu; /* Locked RO */
	assert(rwnfc_tag_write_ndef(&b, &tag_a, enc_txt, txt_len, 500u) == -EROFS);

	/* 4. Type-F FeliCa T3T NDEF Write (WriteF=0x0F -> commit + checksum) + Read + Corrupt/RO Guards */
	memset(&card, 0, sizeof(card));
	card.mode = 2;
	static const uint8_t fidm[8] = { 0x01u, 0x2eu, 0x45u, 0x67u, 0x89u, 0xabu, 0xcdu, 0xefu };
	memcpy(card.t3t_idm, fidm, 8u);
	struct rwnfc_t3t_aib aib = { .ver = 0x10u, .nbr = 4u, .nbw = 2u, .nmaxb = 16u, .writef = 0x00u, .rwflag = 0x01u, .ln = 0u };
	rwnfc_t3t_build_aib(&aib, card.t3t_blks[0]);

	struct rwnfc_tag_info_u tag_f;
	memset(&tag_f, 0, sizeof(tag_f));
	tag_f.valid = 1u; tag_f.rf_tech_mode = 0x02u; /* NFC-F */ tag_f.rf_protocol = 0x03u; /* T3T */
	tag_f.uid_len = 8u; memcpy(tag_f.uid, fidm, 8u);
	assert(rwnfc_tag_write_ndef(&b, &tag_f, enc_uri, enc_len, 500u) == 0);
	assert(card.saw_t3t_writef_0f && card.t3t_blks[0][9] == 0x00u); /* Tear-safe WriteF=0x0F -> 0x00! */
	assert(rwnfc_tag_read_ndef(&b, &tag_f, rd_buf, sizeof(rd_buf), &rd_len, 500u) == 0);
	assert(rd_len == enc_len && memcmp(rd_buf, enc_uri, enc_len) == 0);

	/* Read-only FeliCa rejected with -EROFS; corrupted AIB checksum rejected with -EILSEQ */
	aib.rwflag = 0x00u; aib.ln = enc_len;
	rwnfc_t3t_build_aib(&aib, card.t3t_blks[0]);
	assert(rwnfc_tag_write_ndef(&b, &tag_f, enc_uri, enc_len, 500u) == -EROFS);
	card.t3t_blks[0][15] ^= 0xffu; /* Corrupt checksum */
	assert(rwnfc_tag_read_ndef(&b, &tag_f, rd_buf, sizeof(rd_buf), &rd_len, 500u) == -EILSEQ);

	printf("[PASS] NFC ISO-DEP (Type-A/B APDU 61/6C), T2T, T3T FeliCa NDEF R/W & Apple Pay AID guard verified\n");
}

static void
test_dead_bus_auto_power_down(void)
{
	struct mock_nfc m;
	memset(&m, 0, sizeof(m));
	m.active_addr = 0x7fu;     /* Neither 0x28 nor 0x08 answers */
	m.force_irq_high = true;   /* Even with IRQ stuck high, probe must fail cleanly & power down */

	struct rwnfc_ops ops = {
		.cookie = &m, .i2c_write = mock_i2c_write, .i2c_read = mock_i2c_read,
		.set_ven = mock_set_ven, .get_irq = mock_get_irq, .get_clkreq = mock_get_clkreq,
		.delay_ms = mock_delay_ms,
	};
	struct rwnfc_ctx ctx;
	rwnfc_ctx_init(&ctx, &ops);

	assert(rwnfc_auto_probe_and_init(&ctx) == -ENODEV);
	assert(!ctx.powered && !m.ven_high);
	assert(ctx.chip_type == RWNFC_CHIP_NONE && ctx.i2c_addr == 0u);
	assert(!ctx.nci_ready && ctx.last_err == -ENODEV);
	printf("[PASS] Dead-bus auto-probe failure drives VEN low (pwr=0) cleanly\n");
}

static void
test_sn300_transient_read_busy_retry(void)
{
	struct mock_nfc m;
	memset(&m, 0, sizeof(m));
	m.active_addr = RWNFC_I2C_ADDR_SN300;
	m.mfr_id = RWNFC_MFR_NXP;
	m.busy_nack_left = 2;      /* 2 transient read NACKs while SN300 settles */
	m.busy_ff_left = 1;        /* 1 transient 0xFF idle header */
	m.force_irq_high = true;

	struct rwnfc_ops ops = {
		.cookie = &m, .i2c_write = mock_i2c_write, .i2c_read = mock_i2c_read,
		.set_ven = mock_set_ven, .get_irq = mock_get_irq, .get_clkreq = mock_get_clkreq,
		.delay_ms = mock_delay_ms,
	};
	struct rwnfc_ctx ctx;
	rwnfc_ctx_init(&ctx, &ops);

	assert(rwnfc_auto_probe_and_init(&ctx) == 0);
	assert(ctx.chip_type == RWNFC_CHIP_NXP_SN300 && ctx.i2c_addr == 0x28u);
	assert(ctx.mfr_id == RWNFC_MFR_NXP && ctx.nci_ready && ctx.i2c_errors == 0u);
	assert(rwnfc_power_down(&ctx) == 0 && !ctx.powered && !m.ven_high);
	printf("[PASS] SN300 transient post-reset I2C read NACK/0xFF retry succeeds cleanly\n");
}

static void
test_st21nfc_fallback_discover_and_host_select(void)
{
	struct mock_nfc m;
	memset(&m, 0, sizeof(m));
	m.active_addr = RWNFC_I2C_ADDR_ST21NFC;
	m.mfr_id = RWNFC_MFR_ST;
	m.inject_st_idle = true;
	m.reject_nfcv_disc = true; /* Reject 4-tech NFC-V discovery -> must fall back to [NFC-A, NFC-B] */

	struct rwnfc_ops ops = {
		.cookie = &m, .i2c_write = mock_i2c_write, .i2c_read = mock_i2c_read,
		.set_ven = mock_set_ven, .get_irq = mock_get_irq, .get_clkreq = mock_get_clkreq,
		.delay_ms = mock_delay_ms,
	};
	struct rwnfc_ctx ctx;
	rwnfc_ctx_init(&ctx, &ops);

	assert(rwnfc_auto_probe_and_init(&ctx) == 0);
	assert(rwnfc_start_discovery(&ctx) == 0 && ctx.polling);
	assert(m.disc_cmd_cnt == 2 && m.last_disc_n == 2u);

	/* Multi-protocol card: first MIFARE (0x80, More=0x02), then ISO-DEP (0x04, Last=0x00) */
	static const uint8_t disc_ntf1[] = {
		0x61u, 0x04u, 14u,
		1u, 0x80u, RWNFC_TECH_A_PASSIVE_POLL,
		9u, 0x00u, 0x04u, 4u, 0xcau, 0xfeu, 0xbau, 0xbeu, 1u, 0x28u,
		0x02u /* More Notification to follow */
	};
	static const uint8_t disc_ntf2[] = {
		0x61u, 0x04u, 14u,
		2u, RWNFC_PROTO_ISO_DEP, RWNFC_TECH_A_PASSIVE_POLL,
		9u, 0x00u, 0x04u, 4u, 0xcau, 0xfeu, 0xbau, 0xbeu, 1u, 0x20u,
		0x00u /* Last Notification -> must trigger RF_DISCOVER_SELECT(id=2, ISO-DEP) */
	};
	mock_push(&m, disc_ntf1, sizeof(disc_ntf1));
	mock_push(&m, disc_ntf2, sizeof(disc_ntf2));

	assert(rwnfc_poll_once(&ctx, 50u) == 0);
	assert(m.sel_cmd_cnt == 0 && ctx.disc_pending); /* Still waiting for last NTF */
	assert(rwnfc_poll_once(&ctx, 50u) == 0);
	assert(m.sel_cmd_cnt == 1 && !ctx.disc_pending);
	assert(m.sel_id == 2u && m.sel_proto == RWNFC_PROTO_ISO_DEP && m.sel_iface == RWNFC_IFACE_ISO_DEP);

	/* Next poll picks up RF_INTF_ACTIVATED_NTF (61 05) from RF_DISCOVER_SELECT */
	assert(rwnfc_poll_once(&ctx, 50u) == 0);
	assert(ctx.tags_seen == 1u && ctx.last_tag.valid);
	assert(ctx.last_tag.rf_protocol == RWNFC_PROTO_ISO_DEP && ctx.last_tag.uid_len == 4u);
	assert(ctx.last_tag.uid[0] == 0xcau && ctx.last_tag.uid[3] == 0xbeu);

	/* PBF=1 segmented TX must match CORE_CONN_CREDITS_NTF (60 06); PBF=0 skips 60 06 and returns DATA */
	static const uint8_t tx_seg1[] = { 0x10u, 0x00u, 4u, 'A', 'B', 'C', 'D' };
	static const uint8_t tx_seg2[] = { 0x00u, 0x00u, 2u, 'E', 'F' };
	uint8_t rx[32];
	uint32_t rlen = 0u;
	assert(rwnfc_xchg_cmd(&ctx, tx_seg1, sizeof(tx_seg1), rx, sizeof(rx), &rlen, 100u) == 0);
	assert(rlen == 6u && rx[0] == 0x60u && rx[1] == 0x06u && rx[5] == 1u);
	assert(rwnfc_xchg_cmd(&ctx, tx_seg2, sizeof(tx_seg2), rx, sizeof(rx), &rlen, 100u) == 0);
	assert(rlen == 5u && rx[0] == 0x00u && rx[3] == 0x90u && rx[4] == 0x00u);

	assert(rwnfc_power_down(&ctx) == 0 && !ctx.powered && !m.ven_high);
	printf("[PASS] ST21NFC NFC-V->A/B discover fallback, multi-proto 61 04->21 04 select & PBF=1 credits verified\n");
}

static void
test_close_release_cleanup_on_sigkill(void)
{
	struct mock_nfc m;
	memset(&m, 0, sizeof(m));
	m.active_addr = RWNFC_I2C_ADDR_ST21NFC;
	m.mfr_id = RWNFC_MFR_ST;

	struct rwnfc_ops ops = {
		.cookie = &m, .i2c_write = mock_i2c_write, .i2c_read = mock_i2c_read,
		.set_ven = mock_set_ven, .get_irq = mock_get_irq, .get_clkreq = mock_get_clkreq,
		.delay_ms = mock_delay_ms,
	};
	struct rwnfc_ctx ctx;
	rwnfc_ctx_init(&ctx, &ops);

	/* 1. Active RF polling abruptly closed (simulates SIGKILL): must stop discovery AND drive VEN low */
	assert(rwnfc_auto_probe_and_init(&ctx) == 0);
	assert(rwnfc_start_discovery(&ctx) == 0 && ctx.powered && ctx.nci_ready && ctx.polling);
	uint32_t tx_before = ctx.tx_frames;
	int ven_low_before = m.ven_low_cnt;
	rwnfc_release_cleanup(&ctx);
	assert(!ctx.polling && !ctx.powered && !ctx.nci_ready && !m.ven_high);
	assert(ctx.tx_frames == tx_before + 1u); /* Sent RF_DEACTIVATE_CMD before dropping VEN */
	assert(m.ven_low_cnt == ven_low_before + 1);

	/* 2. Already powered down: release cleanup must be a 100% no-op (zero extra I2C/VEN traffic) */
	tx_before = ctx.tx_frames;
	ven_low_before = m.ven_low_cnt;
	rwnfc_release_cleanup(&ctx);
	assert(ctx.tx_frames == tx_before && m.ven_low_cnt == ven_low_before);

	/* 3. Powered + NCI ready (no discovery): drops VEN directly without sending RF_DEACTIVATE */
	assert(rwnfc_auto_probe_and_init(&ctx) == 0 && ctx.powered && !ctx.polling);
	tx_before = ctx.tx_frames;
	ven_low_before = m.ven_low_cnt;
	rwnfc_release_cleanup(&ctx);
	assert(!ctx.powered && !m.ven_high && ctx.tx_frames == tx_before && m.ven_low_cnt == ven_low_before + 1);
	printf("[PASS] Kernel rwnfc_close() release cleanup (active poll / powered / standby no-op) verified\n");
}

/* ======================== Wave-6: RO Probe, RF_DEACTIVATE, T5T & CoreNFC IPC ======================= */

struct mock_ro_bus {
	bool ven_high;
	bool sda_high;
	bool scl_high;
	bool irq_high;
	bool clkreq_high;
	uint32_t egpio_mask;
	uint8_t present_addr;
	int probe_calls;
	int write_calls;
	int ven_toggles;
};

static int mro_write(void *c, uint8_t a, const uint8_t *b, uint32_t l) {
	(void)a; (void)b; (void)l;
	((struct mock_ro_bus *)c)->write_calls++;
	return -EIO;
}
static int mro_read(void *c, uint8_t a, uint8_t *b, uint32_t l) {
	(void)c; (void)a; (void)b; (void)l;
	return -EIO;
}
static void mro_set_ven(void *c, bool h) {
	struct mock_ro_bus *m = (struct mock_ro_bus *)c;
	m->ven_toggles++;
	m->ven_high = h;
}
static bool mro_get_ven(void *c)    { return ((struct mock_ro_bus *)c)->ven_high; }
static bool mro_get_irq(void *c)    { return ((struct mock_ro_bus *)c)->irq_high; }
static bool mro_get_clkreq(void *c) { return ((struct mock_ro_bus *)c)->clkreq_high; }
static void mro_get_lines(void *c, bool *sda, bool *scl, uint32_t *em) {
	struct mock_ro_bus *m = (struct mock_ro_bus *)c;
	*sda = m->sda_high; *scl = m->scl_high; *em = m->egpio_mask;
}
static int mro_probe_ro(void *c, uint8_t addr) {
	struct mock_ro_bus *m = (struct mock_ro_bus *)c;
	m->probe_calls++;
	return (m->ven_high && addr == m->present_addr) ? 0 : -ENODEV;
}

static void
test_ro_probe_and_rf_deactivate_ntf(void)
{
	/* 1. Strictly read-only hardware probe when standby (VEN=0): zero I2C probes, zero VEN toggles */
	struct mock_ro_bus mb;
	memset(&mb, 0, sizeof(mb));
	mb.sda_high = true; mb.scl_high = true; mb.egpio_mask = 0x1fu;
	mb.present_addr = RWNFC_I2C_ADDR_SN300;
	struct rwnfc_ops ro_ops = {
		.cookie = &mb, .i2c_write = mro_write, .i2c_read = mro_read,
		.set_ven = mro_set_ven, .get_irq = mro_get_irq, .get_clkreq = mro_get_clkreq,
		.i2c_probe_ro = mro_probe_ro, .get_ven = mro_get_ven, .get_bus_lines = mro_get_lines,
	};
	struct rwnfc_ctx ctx;
	rwnfc_ctx_init(&ctx, &ro_ops);
	struct rwnfc_probe_ro pr;
	assert(rwnfc_probe_ro(&ctx, &pr) == 0);
	assert(pr.sda_level == 1u && pr.scl_level == 1u && pr.ven_level == 0u && pr.egpio_mask == 0x1fu);
	assert(pr.sn300_ack == 0u && pr.st21_ack == 0u && pr.i2c_writes == 0u);
	assert(mb.probe_calls == 0 && mb.write_calls == 0 && mb.ven_toggles == 0);

	/* 2. Already powered (VEN=1): read-address ACK detects SN300 (0x28) then ST21NFC (0x08), 0 writes */
	mb.ven_high = true; mb.clkreq_high = true;
	assert(rwnfc_probe_ro(&ctx, &pr) == 0);
	assert(pr.sn300_ack == 1u && pr.st21_ack == 0u && pr.chip_hint == RWNFC_CHIP_NXP_SN300);
	assert(pr.clkreq_level == 1u && pr.i2c_writes == 0u && mb.write_calls == 0 && mb.ven_toggles == 0);

	mb.present_addr = RWNFC_I2C_ADDR_ST21NFC;
	assert(rwnfc_probe_ro(&ctx, &pr) == 0);
	assert(pr.sn300_ack == 0u && pr.st21_ack == 1u && pr.chip_hint == RWNFC_CHIP_ST_ST21);
	assert(pr.i2c_writes == 0u && mb.write_calls == 0 && mb.ven_toggles == 0);

	/* 3. RF_DEACTIVATE_NTF (61 06) clears stale last_tag.valid & tracks polling state accurately */
	struct mock_nfc m;
	memset(&m, 0, sizeof(m));
	m.active_addr = RWNFC_I2C_ADDR_SN300;
	m.mfr_id = RWNFC_MFR_NXP;
	struct rwnfc_ops ops = {
		.cookie = &m, .i2c_write = mock_i2c_write, .i2c_read = mock_i2c_read,
		.set_ven = mock_set_ven, .get_irq = mock_get_irq, .get_clkreq = mock_get_clkreq,
		.delay_ms = mock_delay_ms,
	};
	rwnfc_ctx_init(&ctx, &ops);
	assert(rwnfc_auto_probe_and_init(&ctx) == 0);
	assert(rwnfc_start_discovery(&ctx) == 0 && ctx.polling);

	const uint8_t tag_act[] = {
		0x61u, 0x05u, 22u,
		1u, RWNFC_IFACE_FRAME, RWNFC_PROTO_T5T, RWNFC_TECH_V_PASSIVE_POLL,
		252u, 2u, 10u,
		0x00u, 0x00u, 0xe0u, 0x04u, 0x01u, 0x00u, 0x11u, 0x22u, 0x33u, 0x44u,
		RWNFC_TECH_V_PASSIVE_POLL, 0x00u, 0x00u, 0x00u, 0x00u
	};
	mock_push(&m, tag_act, sizeof(tag_act));
	assert(rwnfc_poll_once(&ctx, 50u) == 0);
	assert(ctx.last_tag.valid == 1u && ctx.last_tag.rf_protocol == RWNFC_PROTO_T5T);
	assert(ctx.max_data_payload == 252u && ctx.init_credits == 2u);

	/* Deactivate -> Discovery (0x03): clears tag, keeps polling=true */
	const uint8_t deact_disc[] = { 0x61u, 0x06u, 0x02u, RWNFC_DEACT_TYPE_DISCOVERY, 0x03u };
	mock_push(&m, deact_disc, sizeof(deact_disc));
	assert(rwnfc_poll_once(&ctx, 50u) == 0);
	assert(ctx.last_tag.valid == 0u && ctx.polling && ctx.deact_count == 1u);

	/* Deactivate -> Idle (0x00): clears tag, polling=false */
	const uint8_t deact_idle[] = { 0x61u, 0x06u, 0x02u, RWNFC_DEACT_TYPE_IDLE, 0x00u };
	mock_push(&m, deact_idle, sizeof(deact_idle));
	assert(rwnfc_poll_once(&ctx, 50u) == 0);
	assert(ctx.last_tag.valid == 0u && !ctx.polling && ctx.deact_count == 2u);
	assert(rwnfc_power_down(&ctx) == 0);
	printf("[PASS] Read-only hardware probe (0 writes/toggles) & RF_DEACTIVATE_NTF state verified\n");
}

struct mock_t5t_card {
	uint8_t blocks[64][4];
	bool    ro_locked;
};

static int
mock_t5t_xchg(void *c, const uint8_t *tx, uint16_t tx_len,
              uint8_t *rx, uint16_t rx_cap, uint16_t *rx_len, uint32_t timeout_ms)
{
	(void)timeout_ms;
	struct mock_t5t_card *card = (struct mock_t5t_card *)c;
	if (tx_len < 6u || tx[0] != 0x00u) return -EINVAL;
	const uint8_t *p = tx + 3u;
	uint8_t plen = tx[2];
	uint8_t out[16];
	uint32_t olen = 0u;

	if (plen == 3u && p[0] == 0x02u && p[1] == 0x20u && p[2] < 64u) {
		/* READ_SINGLE_BLOCK */
		out[0] = 0x00u;
		memcpy(out + 1u, card->blocks[p[2]], 4u);
		out[5] = 0x00u; /* NCI Frame RF status OK */
		olen = 6u;
	} else if (plen == 7u && p[0] == 0x02u && p[1] == 0x21u && p[2] > 0u && p[2] < 64u) {
		/* WRITE_SINGLE_BLOCK */
		if (card->ro_locked) {
			out[0] = 0x01u;
			olen = 1u;
		} else {
			memcpy(card->blocks[p[2]], p + 3u, 4u);
			out[0] = 0x00u;
			olen = 1u;
		}
	} else {
		return -EIO;
	}
	if (3u + olen > rx_cap) return -EMSGSIZE;
	rx[0] = 0x00u; rx[1] = 0x00u; rx[2] = (uint8_t)olen;
	memcpy(rx + 3u, out, olen);
	*rx_len = (uint16_t)(3u + olen);
	return 0;
}

static void
test_t5t_iso15693_uri_rtd_and_corenfc_ipc(void)
{
	struct mock_t5t_card card;
	memset(&card, 0, sizeof(card));
	/* Block 0 CC: E1 40 (v1.0 RW) 20 (32*8=256 B) 01 */
	card.blocks[0][0] = 0xe1u; card.blocks[0][1] = 0x40u;
	card.blocks[0][2] = 0x20u; card.blocks[0][3] = 0x01u;

	struct rwnfc_bridge_ops bops = { .cookie = &card, .nci_xchg = mock_t5t_xchg, .nci_recv = NULL };
	struct rwnfc_bridge_ctx bctx;
	rwnfc_bridge_init(&bctx, &bops, 255u);

	struct rwnfc_tag_info_u tag5;
	memset(&tag5, 0, sizeof(tag5));
	tag5.valid = 1u; tag5.rf_protocol = RWNFC_PROTO_T5T; tag5.rf_tech_mode = RWNFC_TECH_V_PASSIVE_POLL;
	tag5.uid_len = 8u; tag5.seq = 7u;
	const uint8_t uid5[8] = { 0xe0u, 0x04u, 0x01u, 0x00u, 0xaau, 0xbbu, 0xccu, 0xddu };
	memcpy(tag5.uid, uid5, 8u);

	/* 1. Encode extended NFC Forum URI RTD prefix 0x23 ("urn:nfc:") and write/read via T5T */
	uint8_t ndef_enc[128], ndef_got[128];
	uint32_t enc_len = 0u, got_len = 0u;
	assert(rwnfc_encode_ndef_uri("urn:nfc:nx789j-iso15693", ndef_enc, sizeof(ndef_enc), &enc_len) == 0);
	assert(ndef_enc[4] == 0x23u); /* prefix 0x23 = "urn:nfc:" */
	assert(rwnfc_tag_write_ndef(&bctx, &tag5, ndef_enc, enc_len, 500u) == 0);
	assert(rwnfc_tag_read_ndef(&bctx, &tag5, ndef_got, sizeof(ndef_got), &got_len, 500u) == 0);
	assert(got_len == enc_len && memcmp(ndef_got, ndef_enc, enc_len) == 0);
	struct rwnfc_ndef_parsed np;
	assert(rwnfc_parse_ndef_tlv(ndef_got, got_len, &np) && np.valid);
	assert(strcmp(np.text, "urn:nfc:nx789j-iso15693") == 0);

	/* 2. T5T read-only CC lock (cc[1] = 0x43) must reject writes with -EROFS */
	card.blocks[0][1] = 0x43u;
	assert(rwnfc_tag_write_ndef(&bctx, &tag5, ndef_enc, enc_len, 500u) == -EROFS);
	card.blocks[0][1] = 0x40u;

	/* 3. 23G90 CoreNFC-aligned IPC line dispatcher (/var/run/redwood_nfc.sock) */
	struct rwnfc_info_u info;
	memset(&info, 0, sizeof(info));
	info.chip_type = RWNFC_CHIP_NXP_SN300; info.i2c_addr = 0x28u;
	info.nci_ready = 1u; info.nci_version = 0x20u; info.mfr_id = 0x04u;
	char resp[512];
	assert(rwnfc_ipc_handle_line(&bctx, &info, &tag5, &np, "PING\n", resp, sizeof(resp)) > 0);
	assert(strstr(resp, "com.apple.nfcd.service.corenfc") != NULL);
	assert(rwnfc_ipc_handle_line(&bctx, &info, &tag5, &np, "STATUS\n", resp, sizeof(resp)) > 0);
	assert(strstr(resp, "\"readingAvailable\":true") != NULL &&
	       strstr(resp, "ISO15693") != NULL &&
	       strstr(resp, "\"applePayBlocked\":true") != NULL);
	assert(rwnfc_ipc_handle_line(&bctx, &info, &tag5, &np, "TAG\n", resp, sizeof(resp)) > 0);
	assert(strstr(resp, "NFC-V") != NULL && strstr(resp, "urn:nfc:nx789j-iso15693") != NULL);

	/* Security redline via IPC: Apple Pay / Visa SELECT AID MUST return blocked_aid */
	assert(rwnfc_ipc_handle_line(&bctx, &info, &tag5, &np,
	    "APDU 00A4040007A0000000031010\n", resp, sizeof(resp)) > 0);
	assert(strstr(resp, "blocked_aid") != NULL && bctx.blocked_aid_hits == 1u);

	/* Write via IPC onto T5T tag */
	assert(rwnfc_ipc_handle_line(&bctx, &info, &tag5, &np,
	    "WRITE_URI sftp://nx789j.local/tag\n", resp, sizeof(resp)) > 0);
	assert(strstr(resp, "\"ok\":true") != NULL);
	assert(rwnfc_tag_read_ndef(&bctx, &tag5, ndef_got, sizeof(ndef_got), &got_len, 500u) == 0);
	assert(rwnfc_parse_ndef_tlv(ndef_got, got_len, &np) && strcmp(np.text, "sftp://nx789j.local/tag") == 0);
	printf("[PASS] Type-5 ISO15693 NDEF R/W, full URI RTD (0x00..0x23) & 23G90 CoreNFC IPC verified\n");
}

static void
test_serve_backpressure_idle_and_multitag_cleanup(void)
{
	/* 1. Verify kernel-shared rwnfc_format_probe_ro() verbatim format */
	struct rwnfc_probe_ro pr;
	memset(&pr, 0, sizeof(pr));
	pr.sda_level = 1u; pr.scl_level = 1u; pr.ven_level = 1u; pr.clkreq_level = 1u;
	pr.egpio_mask = 0x1fu; pr.sn300_ack = 1u; pr.chip_hint = RWNFC_CHIP_NXP_SN300; pr.i2c_writes = 0u;
	char pbuf[256];
	assert(rwnfc_format_probe_ro(&pr, pbuf, sizeof(pbuf)) > 0);
	assert(strstr(pbuf, "sda=1 scl=1 ven=1 clkreq=1 irq=0 egpio=0x1f sn300_ack=1 st21_ack=0 hint=nxp-sn300 i2c_wr=0") != NULL);

	/* 2. --serve bounded client slot backpressure (max 4 concurrent, 5th -> -EBUSY) */
	struct rwnfc_serve_state sv;
	rwnfc_serve_init(&sv, 1000ULL, 5000ULL, 3000ULL, 10000ULL);
	assert(rwnfc_serve_accept_slot(&sv, 10, 1000ULL) == 0);
	assert(rwnfc_serve_accept_slot(&sv, 11, 1000ULL) == 1);
	assert(rwnfc_serve_accept_slot(&sv, 12, 1000ULL) == 2);
	assert(rwnfc_serve_accept_slot(&sv, 13, 1000ULL) == 3);
	assert(rwnfc_serve_accept_slot(&sv, 14, 1000ULL) == -EBUSY);
	assert(sv.active_clients == 4u && sv.busy_rejects == 1u);

	/* 3. Partial-line buffering across chunks & STATUS telemetry reporting */
	struct rwnfc_info_u info;
	memset(&info, 0, sizeof(info));
	info.chip_type = RWNFC_CHIP_NXP_SN300; info.i2c_addr = 0x28u;
	info.nci_ready = 1u; info.nci_version = 0x20u; info.mfr_id = 0x04u;
	char resp[768];
	assert(rwnfc_serve_feed_client(&sv, 0u, (const uint8_t *)"ST", 2u, 1100ULL, NULL, &info, resp, sizeof(resp)) == 0);
	int rlen = rwnfc_serve_feed_client(&sv, 0u, (const uint8_t *)"ATUS\n", 5u, 1200ULL, NULL, &info, resp, sizeof(resp));
	assert(rlen > 0 && strstr(resp, "\"clients\":4") != NULL &&
	       strstr(resp, "\"busyRejects\":1") != NULL && strstr(resp, "\"applePayBlocked\":true") != NULL);
	rwnfc_serve_release_slot(&sv, 0u);
	assert(sv.active_clients == 3u);

	/* 4. Oversized (>512 B) & NUL-injected client flood -> -EMSGSIZE drop */
	uint8_t big[520];
	memset(big, 'A', sizeof(big));
	assert(rwnfc_serve_feed_client(&sv, 1u, big, sizeof(big), 1300ULL, NULL, &info, resp, sizeof(resp)) == -EMSGSIZE);
	rwnfc_serve_release_slot(&sv, 1u);
	const uint8_t nul_pkt[4] = { 'P', 0u, 'I', '\n' };
	assert(rwnfc_serve_feed_client(&sv, 2u, nul_pkt, sizeof(nul_pkt), 1350ULL, NULL, &info, resp, sizeof(resp)) == -EMSGSIZE);
	rwnfc_serve_release_slot(&sv, 2u);
	assert(sv.oversize_drops == 2u && sv.active_clients == 1u);

	/* 5. Per-client 5000 ms idle timeout eviction (slot 3 fd=13 idle since t=1000) */
	int ev_fds[4] = { -1, -1, -1, -1 };
	uint32_t ev_cnt = 0u;
	assert(!rwnfc_serve_housekeep(&sv, 5999ULL, ev_fds, 4u, &ev_cnt));
	assert(ev_cnt == 0u && sv.active_clients == 1u);
	assert(!rwnfc_serve_housekeep(&sv, 6000ULL, ev_fds, 4u, &ev_cnt));
	assert(ev_cnt == 1u && ev_fds[0] == 13 && sv.active_clients == 0u && sv.client_timeouts == 1u);

	/* 6. Multi-tag transition wipes prior NDEF & stale tag auto-evicts after 3000 ms */
	struct rwnfc_tag_info_u t1, t2;
	memset(&t1, 0, sizeof(t1)); memset(&t2, 0, sizeof(t2));
	t1.valid = 1u; t1.seq = 1u; t1.rf_protocol = RWNFC_PROTO_T2T; t1.uid_len = 4u; t1.uid[0] = 0x11u;
	t2.valid = 1u; t2.seq = 2u; t2.rf_protocol = RWNFC_PROTO_T5T; t2.uid_len = 8u; t2.uid[0] = 0xe0u;
	struct rwnfc_ndef_parsed nd1;
	memset(&nd1, 0, sizeof(nd1));
	nd1.valid = true; nd1.tnf = 1u; strcpy(nd1.type, "U"); strcpy(nd1.text, "https://tag1.local");

	rwnfc_serve_on_tag_activated(&sv, &t1, &nd1, 7000ULL);
	assert(sv.last_tag.valid && sv.last_ndef.valid && sv.tag_transitions == 1u);
	rwnfc_serve_on_tag_activated(&sv, &t2, NULL, 7500ULL);
	assert(sv.last_tag.valid && sv.last_tag.seq == 2u && !sv.last_ndef.valid);
	assert(sv.tag_transitions == 2u && sv.tag_cleanups == 1u);

	/* 3000 ms later (t=10500): stale Tag 2 evicted automatically */
	assert(!rwnfc_serve_housekeep(&sv, 10500ULL, ev_fds, 4u, &ev_cnt));
	assert(!sv.last_tag.valid && sv.stale_evictions == 1u && sv.tag_cleanups == 2u);

	/* 7. Explicit DEACTIVATE IPC clears active tag & daemon_idle_ms cleanly triggers exit */
	rwnfc_serve_on_tag_activated(&sv, &t2, NULL, 11000ULL);
	assert(sv.last_tag.valid);
	assert(rwnfc_serve_accept_slot(&sv, 20, 11100ULL) == 0);
	rlen = rwnfc_serve_feed_client(&sv, 0u, (const uint8_t *)"DEACTIVATE\n", 11u, 11100ULL, NULL, &info, resp, sizeof(resp));
	assert(rlen > 0 && strstr(resp, "\"deactivated\":true") != NULL && !sv.last_tag.valid);
	rwnfc_serve_release_slot(&sv, 0u);
	assert(!rwnfc_serve_housekeep(&sv, 21099ULL, ev_fds, 4u, &ev_cnt));
	assert(rwnfc_serve_housekeep(&sv, 21100ULL, ev_fds, 4u, &ev_cnt)); /* 10000ms daemon idle exit! */
	printf("[PASS] Wave-7 --serve 4-slot backpressure, client/daemon idle timeout & multi-tag cleanup verified\n");
}

/* ====== Wave-10: 50,000-Step Deterministic NCI 2.0 / RO-Probe / --serve Fuzz ====== */

static uint64_t
nfc_fuzz_u64(uint64_t *st)
{
	uint64_t x = *st;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	*st = x;
	return x;
}

static void
test_wave10_50k_nfc_nci_state_machine_fuzz(void)
{
	uint64_t rng = 0x4e4643534e333030ULL;

	/* Part A: 25,000 steps kernel NCI 2.0 + I2C retry/0x7E/RF_DEACTIVATE/release_cleanup + RO probe */
	struct mock_nfc m;
	memset(&m, 0, sizeof(m));
	m.active_addr = RWNFC_I2C_ADDR_SN300;
	m.mfr_id = RWNFC_MFR_NXP;
	struct rwnfc_ops ops = {
		.cookie = &m, .i2c_write = mock_i2c_write, .i2c_read = mock_i2c_read,
		.set_ven = mock_set_ven, .get_irq = mock_get_irq, .get_clkreq = mock_get_clkreq,
		.delay_ms = mock_delay_ms,
	};
	struct rwnfc_ctx ctx;
	rwnfc_ctx_init(&ctx, &ops);

	struct mock_ro_bus mb;
	memset(&mb, 0, sizeof(mb));
	mb.sda_high = true; mb.scl_high = true; mb.egpio_mask = 0x1fu;
	mb.present_addr = RWNFC_I2C_ADDR_SN300;
	struct rwnfc_ops ro_ops = {
		.cookie = &mb, .i2c_write = mro_write, .i2c_read = mro_read,
		.set_ven = mro_set_ven, .get_irq = mro_get_irq, .get_clkreq = mro_get_clkreq,
		.i2c_probe_ro = mro_probe_ro, .get_ven = mro_get_ven, .get_bus_lines = mro_get_lines,
	};
	struct rwnfc_ctx ro_ctx;
	rwnfc_ctx_init(&ro_ctx, &ro_ops);

	uint32_t probes_ok = 0u, deacts_seen = 0u, ro_checks = 0u;
	for (uint32_t step = 0u; step < 25000u; step++) {
		uint64_t r = nfc_fuzz_u64(&rng);
		uint32_t act = (uint32_t)(r % 8u);
		if (act == 0u) {
			/* Switch chip variant (SN300 / ST21NFC / dead bus) with transient NACK / 0xFF / 0x7E */
			uint32_t sel = (uint32_t)((r >> 8) % 3u);
			m.active_addr = (sel == 0u) ? RWNFC_I2C_ADDR_SN300 : ((sel == 1u) ? RWNFC_I2C_ADDR_ST21NFC : 0x7fu);
			m.mfr_id = (sel == 1u) ? RWNFC_MFR_ST : RWNFC_MFR_NXP;
			m.inject_st_idle = (sel == 1u);
			m.busy_nack_left = (int)((r >> 12) % 3u);
			m.busy_ff_left = (int)((r >> 15) % 2u);
			m.reject_nfcv_disc = ((r >> 17) & 1u) != 0u;
			int rc = rwnfc_auto_probe_and_init(&ctx);
			if (sel == 2u) {
				assert(rc == -ENODEV && !ctx.powered && !m.ven_high && !ctx.nci_ready);
			} else {
				assert(rc == 0 && ctx.powered && ctx.nci_ready && m.ven_high);
				probes_ok++;
			}
		} else if (act == 1u && ctx.nci_ready) {
			(void)rwnfc_start_discovery(&ctx);
		} else if (act == 2u && ctx.nci_ready && m.q_count < 12u) {
			/* Push RF_INTF_ACTIVATED_NTF (T2T / ISO-DEP / T5T) */
			uint8_t proto = ((r >> 8) % 3u == 0u) ? RWNFC_PROTO_T2T : (((r >> 8) % 3u == 1u) ? RWNFC_PROTO_ISO_DEP : RWNFC_PROTO_T5T);
			uint8_t tech = (proto == RWNFC_PROTO_T5T) ? RWNFC_TECH_V_PASSIVE_POLL : RWNFC_TECH_A_PASSIVE_POLL;
			uint8_t ntf[25] = {
				0x61u, 0x05u, 22u,
				1u, (proto == RWNFC_PROTO_ISO_DEP) ? RWNFC_IFACE_ISO_DEP : RWNFC_IFACE_FRAME, proto, tech,
				252u, 2u, 10u,
				0x00u, 0x04u, 0x04u, (uint8_t)(r >> 16), (uint8_t)(r >> 24), (uint8_t)(r >> 32), (uint8_t)(r >> 40),
				0x01u, 0x00u, 0x00u,
				tech, 0x00u, 0x00u, 0x00u, 0x00u
			};
			mock_push(&m, ntf, sizeof(ntf));
			assert(rwnfc_poll_once(&ctx, 50u) == 0);
			assert(ctx.last_tag.valid == 1u);
		} else if (act == 3u && ctx.nci_ready && m.q_count < 12u) {
			/* Push RF_DEACTIVATE_NTF (Idle/Sleep/Sleep_AF/Discovery): MUST clear last_tag.valid! */
			uint8_t dtype = (uint8_t)((r >> 8) & 3u);
			uint8_t dntf[5] = { 0x61u, 0x06u, 0x02u, dtype, (uint8_t)((r >> 12) & 3u) };
			mock_push(&m, dntf, sizeof(dntf));
			uint32_t prev_d = ctx.deact_count;
			assert(rwnfc_poll_once(&ctx, 50u) == 0);
			assert(ctx.last_tag.valid == 0u && ctx.deact_count == prev_d + 1u);
			if (dtype == RWNFC_DEACT_TYPE_IDLE) assert(!ctx.polling);
			deacts_seen++;
		} else if (act == 4u && ctx.nci_ready && m.q_count < 12u) {
			/* Push CORE_RESET_NTF or CORE_CONN_CREDITS_NTF */
			if ((r >> 8) & 1u) {
				uint8_t cr[6] = { 0x60u, 0x00u, 0x03u, 0x02u, 0x00u, 0x01u };
				mock_push(&m, cr, sizeof(cr));
			} else {
				uint8_t cc[6] = { 0x60u, 0x06u, 0x03u, 0x01u, 0x00u, 0x01u };
				mock_push(&m, cc, sizeof(cc));
			}
			(void)rwnfc_poll_once(&ctx, 20u);
		} else if (act == 5u) {
			/* Abrupt SIGKILL release cleanup -> MUST always leave VEN low & standby */
			rwnfc_release_cleanup(&ctx);
			assert(!ctx.powered && !ctx.polling && !ctx.nci_ready && !m.ven_high);
		} else if (act == 6u) {
			/* Strictly read-only probe: 0 I2C writes, 0 VEN toggles across all states! */
			mb.ven_high = ((r >> 8) & 1u) != 0u;
			mb.present_addr = ((r >> 9) & 1u) ? RWNFC_I2C_ADDR_SN300 : RWNFC_I2C_ADDR_ST21NFC;
			struct rwnfc_probe_ro pr;
			assert(rwnfc_probe_ro(&ro_ctx, &pr) == 0);
			assert(pr.i2c_writes == 0u && mb.write_calls == 0 && mb.ven_toggles == 0);
			ro_checks++;
		} else {
			/* Drain RX ring safely */
			struct rwnfc_nci_frame fr;
			(void)rwnfc_rxq_pop(&ctx, &fr);
			assert(ctx.rx_head < RWNFC_RX_QUEUE_SLOTS && ctx.rx_tail < RWNFC_RX_QUEUE_SLOTS);
		}
	}
	rwnfc_release_cleanup(&ctx);
	assert(!ctx.powered && !m.ven_high && probes_ok > 500u && deacts_seen > 500u && ro_checks > 2000u);

	/* Part B: 25,000 steps NDEF TLV/URI/Text parser + Apple Pay AID guard + --serve 4-slot IPC fuzz */
	struct rwnfc_serve_state sv;
	uint64_t now_ms = 1000ULL;
	rwnfc_serve_init(&sv, now_ms, 5000ULL, 3000ULL, 60000ULL);
	struct rwnfc_info_u info;
	memset(&info, 0, sizeof(info));
	info.chip_type = RWNFC_CHIP_NXP_SN300; info.i2c_addr = 0x28u;
	info.nci_ready = 1u; info.nci_version = 0x20u; info.mfr_id = 0x04u;
	static const uint8_t blocked_aids[4][14] = {
		{ 0xa0u, 0x00u, 0x00u, 0x00u, 0x03u, 0x10u, 0x10u },                         /* Visa */
		{ 0xa0u, 0x00u, 0x00u, 0x00u, 0x04u, 0x10u, 0x10u },                         /* Mastercard */
		{ '2','P','A','Y','.','S','Y','S','.','D','D','F','0','1' },                 /* PPSE */
		{ 'O','S','E','.','V','A','S','.','0','1' },                                 /* Apple VAS */
	};
	static const size_t blocked_lens[4] = { 7u, 7u, 14u, 10u };

	for (uint32_t step = 0u; step < 25000u; step++) {
		uint64_t r = nfc_fuzz_u64(&rng);
		now_ms += (r % 400u);
		uint32_t act = (uint32_t)((r >> 10) % 5u);
		if (act == 0u) {
			/* Fuzz NDEF TLV parser with arbitrary/malformed bytes */
			uint8_t raw[96];
			uint32_t rlen = (uint32_t)((r >> 14) % sizeof(raw));
			for (uint32_t j = 0u; j < rlen; j++) raw[j] = (uint8_t)(nfc_fuzz_u64(&rng) & 0xffu);
			struct rwnfc_ndef_parsed np;
			(void)rwnfc_parse_ndef_tlv(raw, rlen, &np);
		} else if (act == 1u) {
			/* Apple Pay / EMV / VAS AID guard MUST never fail open */
			uint32_t idx = (uint32_t)((r >> 14) & 3u);
			assert(rwnfc_aid_is_blocked(blocked_aids[idx], blocked_lens[idx]));
		} else if (act == 2u) {
			/* Bounded 4-client --serve accept & release churn */
			int slot = rwnfc_serve_accept_slot(&sv, (int)(20u + (step & 63u)), now_ms);
			assert(sv.active_clients <= RWNFC_IPC_MAX_CLIENTS);
			if (slot >= 0) {
				char resp[768];
				static const char *cmds[4] = { "PING\n", "STATUS\n", "TAG\n", "DEACTIVATE\n" };
				const char *c = cmds[(r >> 16) & 3u];
				int rl = rwnfc_serve_feed_client(&sv, (uint32_t)slot, (const uint8_t *)c, strlen(c),
				    now_ms, NULL, &info, resp, sizeof(resp));
				assert(rl > 0);
				if ((r >> 20) & 1u) rwnfc_serve_release_slot(&sv, (uint32_t)slot);
			} else {
				assert(slot == -EBUSY);
			}
		} else if (act == 3u) {
			/* Multi-tag activation & deactivation transitions */
			struct rwnfc_tag_info_u t;
			memset(&t, 0, sizeof(t));
			t.valid = 1u; t.seq = step + 1u; t.rf_protocol = RWNFC_PROTO_T2T; t.uid_len = 4u;
			t.uid[0] = (uint8_t)(r & 0xffu);
			rwnfc_serve_on_tag_activated(&sv, &t, NULL, now_ms);
			if ((r >> 16) & 1u) {
				rwnfc_serve_on_deactivate(&sv, now_ms);
				assert(!sv.last_tag.valid);
			}
		} else {
			/* Housekeeping idle client eviction + stale tag eviction */
			int ev_fds[4] = { -1, -1, -1, -1 };
			uint32_t ev_cnt = 0u;
			(void)rwnfc_serve_housekeep(&sv, now_ms, ev_fds, 4u, &ev_cnt);
			assert(ev_cnt <= RWNFC_IPC_MAX_CLIENTS && sv.active_clients <= RWNFC_IPC_MAX_CLIENTS);
		}
	}
	printf("[PASS] Wave-10 50,000-step deterministic NFC NCI 2.0 / RO-probe / --serve fuzz (%u probes, %u deacts, %u RO) ASan+UBSan clean\n",
	    probes_ok, deacts_seen, ro_checks);
}

/* ====== Wave-13: 50,000-Step Strict UBSan --serve / Long NDEF TLV / Extended-Lc AID Fuzz ====== */

struct mock_w13_apdu_card {
	uint32_t tx_calls;
	uint32_t blocked_leaks;
};

static int
mock_w13_nci_xchg(void *cookie, const uint8_t *tx, uint16_t tx_len,
                  uint8_t *rx, uint16_t rx_cap, uint16_t *rx_len, uint32_t timeout_ms)
{
	(void)timeout_ms;
	struct mock_w13_apdu_card *c = (struct mock_w13_apdu_card *)cookie;
	c->tx_calls++;
	/* Verify NO blocked AID ever leaked onto the RF wire */
	if (tx_len >= 9u && tx[3] == 0x00u && tx[4] == 0xa4u && tx[5] == 0x04u) {
		uint32_t aoff = 8u, alen = tx[7];
		if (tx[7] == 0x00u && tx_len >= 11u) {
			aoff = 10u;
			alen = ((uint32_t)tx[8] << 8) | tx[9];
		}
		if (alen <= (uint32_t)tx_len - aoff && rwnfc_aid_is_blocked(tx + aoff, alen)) {
			c->blocked_leaks++;
		}
	}
	if (rx_cap < 5u) return -EMSGSIZE;
	rx[0] = 0x00u; rx[1] = 0x00u; rx[2] = 0x02u; rx[3] = 0x90u; rx[4] = 0x00u;
	*rx_len = 5u;
	return 0;
}

static void
test_wave13_50k_nfcd_bridge_serve_malformed_aid_fuzz(void)
{
	struct mock_w13_apdu_card card;
	memset(&card, 0, sizeof(card));
	struct rwnfc_bridge_ops bops = { .cookie = &card, .nci_xchg = mock_w13_nci_xchg, .nci_recv = NULL };
	struct rwnfc_bridge_ctx bctx;
	rwnfc_bridge_init(&bctx, &bops, 255u);

	struct rwnfc_info_u info;
	memset(&info, 0, sizeof(info));
	info.chip_type = RWNFC_CHIP_NXP_SN300; info.i2c_addr = 0x28u;
	info.nci_ready = 1u; info.nci_version = 0x20u; info.mfr_id = 0x04u;

	struct rwnfc_tag_info_u tag;
	memset(&tag, 0, sizeof(tag));
	tag.valid = 1u; tag.seq = 1u; tag.rf_protocol = RWNFC_PROTO_ISO_DEP;
	tag.rf_tech_mode = RWNFC_TECH_A_PASSIVE_POLL; tag.uid_len = 4u;
	tag.uid[0] = 0x04u; tag.uid[1] = 0x13u; tag.uid[2] = 0x26u; tag.uid[3] = 0x90u;

	/* 1. Explicit regression checks for all 4 Wave-13 security & robustness hardenings */
	char resp[768];
	/* 1a. Extended-Lc SELECT Apple Pay Visa AID MUST be hard-blocked with 0 wire TX! */
	uint32_t tx0 = card.tx_calls;
	assert(rwnfc_ipc_handle_line(&bctx, &info, &tag, NULL,
	    "APDU 00A40400000007A0000000031010\n", resp, sizeof(resp)) > 0);
	assert(strstr(resp, "blocked_aid") != NULL && card.tx_calls == tx0 && bctx.blocked_aid_hits == 1u);

	/* 1b. Expanded blocklist (Amex, Discover, GP eSE ISD, Apple HomeKey, EMV PSE) */
	static const char *const extra_blocked_apdus[] = {
		"APDU 00A4040006A00000002501\n",                     /* Amex short Lc */
		"APDU 00A40400000007A0000001523010\n",               /* Discover ext Lc */
		"APDU 00A4040008A000000151000000\n",                 /* GlobalPlatform ISD eSE */
		"APDU 00A40400000008A000000858010101\n",             /* Apple HomeKey ext Lc */
		"APDU 00A404000E315041592E5359532E4444463031\n",     /* 1PAY.SYS.DDF01 PSE */
	};
	for (size_t i = 0u; i < sizeof(extra_blocked_apdus) / sizeof(extra_blocked_apdus[0]); i++) {
		uint32_t prev_tx = card.tx_calls;
		uint32_t prev_blk = bctx.blocked_aid_hits;
		assert(rwnfc_ipc_handle_line(&bctx, &info, &tag, NULL, extra_blocked_apdus[i], resp, sizeof(resp)) > 0);
		assert(strstr(resp, "blocked_aid") != NULL && card.tx_calls == prev_tx && bctx.blocked_aid_hits == prev_blk + 1u);
	}

	/* 1c. Strict ASCII hex parser rejects whitespace / sign / non-hex injection */
	static const char *const bad_hex_cmds[] = {
		"APDU  0A40400\n", "APDU +0A40400\n", "APDU 00A4\t400\n", "APDU 00A4GG00\n", "APDU 00A40\n"
	};
	for (size_t i = 0u; i < sizeof(bad_hex_cmds) / sizeof(bad_hex_cmds[0]); i++) {
		assert(rwnfc_ipc_handle_line(&bctx, &info, &tag, NULL, bad_hex_cmds[i], resp, sizeof(resp)) > 0);
		assert(strstr(resp, "bad_hex") != NULL);
	}

	/* 1d. JSON escaping in rwnfc_format_tag_json() prevents JSON injection from untrusted NDEF */
	struct rwnfc_ndef_parsed nasty;
	memset(&nasty, 0, sizeof(nasty));
	nasty.valid = true; nasty.tnf = 1u;
	strcpy(nasty.type, "T\"\\");
	strcpy(nasty.text, "hi \"quote\" \\slash\n\x01" "end");
	assert(rwnfc_format_tag_json(&tag, &nasty, resp, sizeof(resp)) > 0);
	assert(strstr(resp, "\\\"quote\\\"") != NULL && strstr(resp, "\\\\slash") != NULL &&
	       strstr(resp, "\\u000a") != NULL && strstr(resp, "\\u0001") != NULL);
	/* Ensure zero raw control bytes inside JSON line (only trailing \n allowed) */
	size_t rlen0 = strlen(resp);
	assert(rlen0 > 2u && resp[rlen0 - 1u] == '\n');
	for (size_t i = 0u; i + 1u < rlen0; i++) {
		assert((unsigned char)resp[i] >= 0x20u);
	}

	/* 2. 50,000-step deterministic multi-client --serve / long NDEF TLV / APDU AID joint fuzz */
	struct rwnfc_serve_state sv;
	uint64_t now_ms = 5000ULL;
	rwnfc_serve_init(&sv, now_ms, 4000ULL, 2500ULL, 60000ULL);
	uint64_t rng = 0x5741564531334e46ULL;

	static const char *const fuzz_blocked_hex[6] = {
		"00A4040007A0000000031010",
		"00A40400000007A0000000031010",
		"00A4040007A0000000041010",
		"00A40400000008A000000151000000",
		"00A404000E325041592E5359532E4444463031",
		"00A40400000008A000000858010101",
	};

	uint32_t ndef_ok = 0u, ipc_ok = 0u, drops = 0u;
	uint32_t blk_start = bctx.blocked_aid_hits;

	for (uint32_t step = 0u; step < 50000u; step++) {
		uint64_t r = nfc_fuzz_u64(&rng);
		now_ms += (r % 250u);
		uint32_t act = (uint32_t)((r >> 8) % 6u);

		if (act == 0u) {
			/* Long/exotic NDEF TLV (0..1024 B, 3-byte 0xFF len, SR=0 4B len, IL=1, URI/Text/ctrl chars) */
			uint8_t raw[1024];
			size_t len = (size_t)((r >> 12) % sizeof(raw));
			uint32_t mode = (uint32_t)((r >> 24) & 3u);
			if (mode == 0u) {
				for (size_t j = 0u; j < len; j++) raw[j] = (uint8_t)(nfc_fuzz_u64(&rng) & 0xffu);
			} else if (mode == 1u && len >= 16u) {
				/* Valid 3-byte 0xFF TLV wrapping SR=0 (4-byte payload len) Well-Known URI/Text */
				size_t pay = (len > 20u) ? (len - 16u) : 4u;
				if (pay > 500u) pay = 500u;
				size_t nlen = 7u + pay;
				size_t p = 0u;
				raw[p++] = 0x03u; raw[p++] = 0xffu;
				raw[p++] = (uint8_t)((nlen >> 8) & 0xffu); raw[p++] = (uint8_t)(nlen & 0xffu);
				raw[p++] = 0xc1u; raw[p++] = 0x01u;
				raw[p++] = 0u; raw[p++] = 0u;
				raw[p++] = (uint8_t)((pay >> 8) & 0xffu); raw[p++] = (uint8_t)(pay & 0xffu);
				raw[p++] = ((r >> 28) & 1u) ? 'U' : 'T';
				raw[p++] = ((r >> 28) & 1u) ? (uint8_t)((r >> 32) % 40u) : (uint8_t)((r >> 32) % 8u);
				for (size_t j = 1u; j < pay; j++) {
					uint8_t b = (uint8_t)(nfc_fuzz_u64(&rng) & 0x7fu);
					raw[p++] = (b == 0u) ? '"' : b;
				}
				raw[p++] = 0xfeu;
				len = p;
			} else {
				/* Round-trip encode_ndef_uri / encode_ndef_text with tricky chars */
				char txt[128];
				size_t tl = 4u + (size_t)((r >> 28) % 96u);
				for (size_t j = 0u; j < tl; j++) {
					static const char alph[] = "abcXYZ012\"\\\n\t/:._-";
					txt[j] = alph[nfc_fuzz_u64(&rng) % (sizeof(alph) - 1u)];
				}
				txt[tl] = '\0';
				uint32_t elen = 0u;
				int erc = ((r >> 36) & 1u)
				    ? rwnfc_encode_ndef_uri("https://nx789j.local/\"x\"", raw, sizeof(raw), &elen)
				    : rwnfc_encode_ndef_text("en", txt, raw, sizeof(raw), &elen);
				assert(erc == 0 && elen > 4u);
				len = elen;
			}
			struct rwnfc_ndef_parsed np;
			if (rwnfc_parse_ndef_tlv(raw, len, &np) && np.valid) {
				ndef_ok++;
				size_t jcap = 64u + (size_t)((r >> 40) % (sizeof(resp) - 64u));
				int jr = rwnfc_format_tag_json(&tag, &np, resp, jcap);
				assert(jr > 0 && strlen(resp) < jcap);
				rwnfc_serve_on_tag_activated(&sv, &tag, &np, now_ms);
			}
		} else if (act == 1u) {
			/* Blocked Apple Pay / EMV / eSE AID attack over --serve IPC (short & extended Lc) */
			int slot = rwnfc_serve_accept_slot(&sv, (int)(30u + (step & 31u)), now_ms);
			if (slot >= 0) {
				char cmdline[128];
				snprintf(cmdline, sizeof(cmdline), "APDU %s\n", fuzz_blocked_hex[(r >> 16) % 6u]);
				uint32_t prev_tx = card.tx_calls;
				uint32_t prev_blk = bctx.blocked_aid_hits;
				int rl = rwnfc_serve_feed_client(&sv, (uint32_t)slot, (const uint8_t *)cmdline,
				    strlen(cmdline), now_ms, &bctx, &info, resp, sizeof(resp));
				assert(rl > 0 && strstr(resp, "blocked_aid") != NULL);
				assert(card.tx_calls == prev_tx && bctx.blocked_aid_hits == prev_blk + 1u);
				rwnfc_serve_release_slot(&sv, (uint32_t)slot);
			}
		} else if (act == 2u) {
			/* Multi-client partial chunk / NUL / oversize flood */
			int slot = rwnfc_serve_accept_slot(&sv, (int)(64u + (step & 31u)), now_ms);
			if (slot >= 0) {
				uint8_t chunk[600];
				uint32_t kind = (uint32_t)((r >> 16) & 3u);
				if (kind == 0u) {
					/* Split valid command across 2 chunks */
					assert(rwnfc_serve_feed_client(&sv, (uint32_t)slot, (const uint8_t *)"PI", 2u,
					    now_ms, &bctx, &info, resp, sizeof(resp)) == 0);
					int rl = rwnfc_serve_feed_client(&sv, (uint32_t)slot, (const uint8_t *)"NG\n", 3u,
					    now_ms + 1u, &bctx, &info, resp, sizeof(resp));
					assert(rl > 0 && strstr(resp, "\"ok\":true") != NULL);
					ipc_ok++;
				} else if (kind == 1u) {
					/* Oversized flood (>512 B) -> -EMSGSIZE */
					memset(chunk, 'Z', 530u);
					assert(rwnfc_serve_feed_client(&sv, (uint32_t)slot, chunk, 530u,
					    now_ms, &bctx, &info, resp, sizeof(resp)) == -EMSGSIZE);
					drops++;
				} else if (kind == 2u) {
					/* NUL-byte injection -> -EMSGSIZE */
					chunk[0] = 'T'; chunk[1] = 0u; chunk[2] = 'G'; chunk[3] = '\n';
					assert(rwnfc_serve_feed_client(&sv, (uint32_t)slot, chunk, 4u,
					    now_ms, &bctx, &info, resp, sizeof(resp)) == -EMSGSIZE);
					drops++;
				} else {
					/* Random malformed line with bad hex or unknown command */
					const char *bad = ((r >> 20) & 1u) ? "APDU +0A40400\n" : "NOPE_CMD 123\n";
					int rl = rwnfc_serve_feed_client(&sv, (uint32_t)slot, (const uint8_t *)bad,
					    strlen(bad), now_ms, &bctx, &info, resp, sizeof(resp));
					assert(rl > 0 && strstr(resp, "\"ok\":false") != NULL);
					ipc_ok++;
				}
				rwnfc_serve_release_slot(&sv, (uint32_t)slot);
			} else {
				assert(slot == -EBUSY);
			}
		} else if (act == 3u) {
			/* Legitimate non-payment APDU (T4T NDEF AID D2760000850101) */
			int slot = rwnfc_serve_accept_slot(&sv, (int)(96u + (step & 15u)), now_ms);
			if (slot >= 0) {
				const char *ok_apdu = "APDU 00A4040007D276000085010100\n";
				int rl = rwnfc_serve_feed_client(&sv, (uint32_t)slot, (const uint8_t *)ok_apdu,
				    strlen(ok_apdu), now_ms, &bctx, &info, resp, sizeof(resp));
				assert(rl > 0 && strstr(resp, "\"sw\":\"9000\"") != NULL);
				ipc_ok++;
				if ((r >> 20) & 1u) rwnfc_serve_release_slot(&sv, (uint32_t)slot);
			}
		} else if (act == 4u) {
			/* STATUS / TAG / DEACTIVATE with tight resp_cap */
			size_t cap = 64u + (size_t)((r >> 16) % (sizeof(resp) - 64u));
			static const char *const qcmds[3] = { "STATUS\n", "TAG\n", "DEACTIVATE\n" };
			int rl = rwnfc_ipc_handle_line_ex(&bctx, &info, &sv.last_tag, &sv.last_ndef,
			    &sv, now_ms, qcmds[(r >> 24) % 3u], resp, cap);
			assert(rl > 0 && strlen(resp) < cap);
			ipc_ok++;
		} else {
			/* Housekeeping idle client & stale tag eviction */
			int ev_fds[4] = { -1, -1, -1, -1 };
			uint32_t ev_cnt = 0u;
			(void)rwnfc_serve_housekeep(&sv, now_ms, ev_fds, 4u, &ev_cnt);
			assert(ev_cnt <= RWNFC_IPC_MAX_CLIENTS && sv.active_clients <= RWNFC_IPC_MAX_CLIENTS);
		}
		assert(card.blocked_leaks == 0u);
		assert(sv.active_clients <= RWNFC_IPC_MAX_CLIENTS);
	}
	uint32_t blk_total = bctx.blocked_aid_hits - blk_start;
	assert(card.blocked_leaks == 0u && blk_total > 4000u && ndef_ok > 2000u && ipc_ok > 5000u && drops > 1000u);
	printf("[PASS] Wave-13 50,000-step strict UBSan/ASan --serve/NDEF/AID fuzz (blk_aid=%u [0 leaks], ndef=%u, ipc=%u, drops=%u) clean\n",
	    blk_total, ndef_ok, ipc_ok, drops);
}

/* ====== Wave-16: 4-Thread 50,000-Step Concurrent NFC Kernel RO-Probe + --serve/AID/NDEF Stress ====== */

struct w16_nfc_shared {
	pthread_mutex_t nfc_lock;     /* Mirrors XNU rwnfc_lock */
	pthread_mutex_t serve_lock;   /* Mirrors redwood_nfcd_bridge --serve event-loop state */
	struct mock_nfc m;
	struct rwnfc_ctx ctx;
	struct mock_ro_bus ro_mb;
	struct rwnfc_ctx ro_ctx;
	struct mock_w13_apdu_card card;
	struct rwnfc_bridge_ctx bctx;
	struct rwnfc_serve_state sv;
	struct rwnfc_info_u info;
	uint64_t now_ms;
	uint32_t t0_ops, t1_ops, t2_ops, t3_ops;
	uint32_t probes_ok, ro_probes, aid_blocks, ndef_stateless_ok;
};

static void *
w16_nfc_t0_kern_lifecycle(void *arg)
{
	struct w16_nfc_shared *sh = (struct w16_nfc_shared *)arg;
	uint64_t rng = 0x5731364e46435430ULL;
	for (uint32_t i = 0u; i < 12500u; i++) {
		uint64_t r = nfc_fuzz_u64(&rng);
		uint32_t act = (uint32_t)(r % 6u);
		pthread_mutex_lock(&sh->nfc_lock);
		if (act == 0u) {
			uint32_t sel = (uint32_t)((r >> 8) % 3u);
			sh->m.active_addr = (sel == 0u) ? RWNFC_I2C_ADDR_SN300 : ((sel == 1u) ? RWNFC_I2C_ADDR_ST21NFC : 0x7fu);
			sh->m.mfr_id = (sel == 1u) ? RWNFC_MFR_ST : RWNFC_MFR_NXP;
			sh->m.inject_st_idle = (sel == 1u);
			sh->m.busy_nack_left = (int)((r >> 12) & 1u);
			sh->m.busy_ff_left = (int)((r >> 14) & 1u);
			int rc = rwnfc_auto_probe_and_init(&sh->ctx);
			if (sel == 2u) {
				assert(rc == -ENODEV && !sh->ctx.powered && !sh->m.ven_high);
			} else {
				assert(rc == 0 && sh->ctx.powered && sh->ctx.nci_ready && sh->m.ven_high);
				sh->probes_ok++;
			}
		} else if (act == 1u && sh->ctx.nci_ready) {
			(void)rwnfc_start_discovery(&sh->ctx);
		} else if (act == 2u && sh->ctx.nci_ready && sh->m.q_count < 12u) {
			uint8_t ntf[25] = {
				0x61u, 0x05u, 22u,
				1u, RWNFC_IFACE_ISO_DEP, RWNFC_PROTO_ISO_DEP, RWNFC_TECH_A_PASSIVE_POLL,
				252u, 2u, 10u,
				0x00u, 0x04u, 0x04u, (uint8_t)(r >> 16), (uint8_t)(r >> 24), 0x26u, 0x90u,
				0x01u, 0x00u, 0x00u,
				RWNFC_TECH_A_PASSIVE_POLL, 0x00u, 0x00u, 0x00u, 0x00u
			};
			mock_push(&sh->m, ntf, sizeof(ntf));
			assert(rwnfc_poll_once(&sh->ctx, 50u) == 0 && sh->ctx.last_tag.valid == 1u);
		} else if (act == 3u && sh->ctx.nci_ready && sh->m.q_count < 12u) {
			uint8_t dntf[5] = { 0x61u, 0x06u, 0x02u, RWNFC_DEACT_TYPE_IDLE, 0x00u };
			mock_push(&sh->m, dntf, sizeof(dntf));
			assert(rwnfc_poll_once(&sh->ctx, 50u) == 0 && sh->ctx.last_tag.valid == 0u && !sh->ctx.polling);
		} else if (act == 4u) {
			rwnfc_release_cleanup(&sh->ctx);
			assert(!sh->ctx.powered && !sh->ctx.polling && !sh->m.ven_high);
		} else {
			struct rwnfc_nci_frame fr;
			(void)rwnfc_rxq_pop(&sh->ctx, &fr);
			assert(sh->ctx.rx_head < RWNFC_RX_QUEUE_SLOTS && sh->ctx.rx_tail < RWNFC_RX_QUEUE_SLOTS);
		}
		sh->t0_ops++;
		pthread_mutex_unlock(&sh->nfc_lock);
	}
	return NULL;
}

static void *
w16_nfc_t1_ro_probe_and_stats(void *arg)
{
	struct w16_nfc_shared *sh = (struct w16_nfc_shared *)arg;
	uint64_t rng = 0x5731364e46435431ULL;
	char pbuf[256];
	for (uint32_t i = 0u; i < 12500u; i++) {
		uint64_t r = nfc_fuzz_u64(&rng);
		struct rwnfc_probe_ro pr;
		struct rwnfc_info snap;

		pthread_mutex_lock(&sh->nfc_lock);
		sh->ro_mb.ven_high = ((r >> 4) & 1u) != 0u;
		sh->ro_mb.present_addr = ((r >> 5) & 1u) ? RWNFC_I2C_ADDR_SN300 : RWNFC_I2C_ADDR_ST21NFC;
		int w0 = sh->ro_mb.write_calls;
		int v0 = sh->ro_mb.ven_toggles;
		assert(rwnfc_probe_ro(&sh->ro_ctx, &pr) == 0);
		assert(pr.i2c_writes == 0u && sh->ro_mb.write_calls == w0 && sh->ro_mb.ven_toggles == v0);
		rwnfc_snapshot_info(&sh->ctx, &snap);
		sh->ro_probes++;
		sh->t1_ops++;
		pthread_mutex_unlock(&sh->nfc_lock);

		/* Lock-free formatting outside mutex mirrors sysctl_nx789j_nfc_probe() */
		int n = rwnfc_format_probe_ro(&pr, pbuf, sizeof(pbuf));
		assert(n > 0 && strlen(pbuf) < sizeof(pbuf) && strstr(pbuf, "i2c_wr=0") != NULL);
		assert(snap.mfr_info_len <= sizeof(snap.mfr_info));
	}
	return NULL;
}

static void *
w16_nfc_t2_serve_clients_and_aid_guard(void *arg)
{
	struct w16_nfc_shared *sh = (struct w16_nfc_shared *)arg;
	uint64_t rng = 0x5731364e46435432ULL;
	static const char *const blocked_hex[6] = {
		"00A4040007A0000000031010",
		"00A40400000007A0000000031010",
		"00A4040007A0000000041010",
		"00A40400000008A000000151000000",
		"00A404000E325041592E5359532E4444463031",
		"00A40400000008A000000858010101",
	};
	char resp[768];
	for (uint32_t i = 0u; i < 12500u; i++) {
		uint64_t r = nfc_fuzz_u64(&rng);
		uint32_t act = (uint32_t)(r & 3u);
		pthread_mutex_lock(&sh->serve_lock);
		sh->now_ms += (r % 80u) + 1u;
		uint64_t now = sh->now_ms;
		int slot = rwnfc_serve_accept_slot(&sh->sv, (int)(30u + (i & 31u)), now);
		if (slot >= 0) {
			if (act == 0u) {
				char cmdline[128];
				snprintf(cmdline, sizeof(cmdline), "APDU %s\n", blocked_hex[(r >> 8) % 6u]);
				uint32_t prev_tx = sh->card.tx_calls;
				uint32_t prev_blk = sh->bctx.blocked_aid_hits;
				int rl = rwnfc_serve_feed_client(&sh->sv, (uint32_t)slot, (const uint8_t *)cmdline,
				    strlen(cmdline), now, &sh->bctx, &sh->info, resp, sizeof(resp));
				assert(rl > 0 && strstr(resp, "blocked_aid") != NULL);
				assert(sh->card.tx_calls == prev_tx && sh->bctx.blocked_aid_hits == prev_blk + 1u);
				sh->aid_blocks++;
			} else if (act == 1u) {
				const char *ok_apdu = "APDU 00A4040007D276000085010100\n";
				int rl = rwnfc_serve_feed_client(&sh->sv, (uint32_t)slot, (const uint8_t *)ok_apdu,
				    strlen(ok_apdu), now, &sh->bctx, &sh->info, resp, sizeof(resp));
				assert(rl > 0 && strstr(resp, "\"sw\":\"9000\"") != NULL);
			} else if (act == 2u) {
				const uint8_t nul_cmd[4] = { 'P', 0u, 'G', '\n' };
				assert(rwnfc_serve_feed_client(&sh->sv, (uint32_t)slot, nul_cmd, sizeof(nul_cmd),
				    now, &sh->bctx, &sh->info, resp, sizeof(resp)) == -EMSGSIZE);
			} else {
				const char *ping = "PING\n";
				int rl = rwnfc_serve_feed_client(&sh->sv, (uint32_t)slot, (const uint8_t *)ping,
				    strlen(ping), now, &sh->bctx, &sh->info, resp, sizeof(resp));
				assert(rl > 0 && strstr(resp, "\"ok\":true") != NULL);
			}
			rwnfc_serve_release_slot(&sh->sv, (uint32_t)slot);
		} else {
			assert(slot == -EBUSY);
		}
		assert(sh->card.blocked_leaks == 0u && sh->sv.active_clients <= RWNFC_IPC_MAX_CLIENTS);
		sh->t2_ops++;
		pthread_mutex_unlock(&sh->serve_lock);
	}
	return NULL;
}

static void *
w16_nfc_t3_stateless_ndef_and_housekeep(void *arg)
{
	struct w16_nfc_shared *sh = (struct w16_nfc_shared *)arg;
	uint64_t rng = 0x5731364e46435433ULL;
	static const uint8_t visa_aid[7] = { 0xa0u, 0x00u, 0x00u, 0x00u, 0x03u, 0x10u, 0x10u };
	char jbuf[512];
	uint8_t raw[256];

	for (uint32_t i = 0u; i < 12500u; i++) {
		uint64_t r = nfc_fuzz_u64(&rng);
		/* Lock-free stateless verification under TSan: proves 0 mutable globals in NDEF/AID/JSON codecs! */
		assert(rwnfc_aid_is_blocked(visa_aid, sizeof(visa_aid)));
		uint32_t elen = 0u;
		struct rwnfc_ndef_parsed np;
		memset(&np, 0, sizeof(np));
		if ((r & 1u) == 0u) {
			assert(rwnfc_encode_ndef_uri("https://nx789j.local/\"w16\"", raw, sizeof(raw), &elen) == 0);
		} else {
			assert(rwnfc_encode_ndef_text("en", "wave16\\concurrent\nndef", raw, sizeof(raw), &elen) == 0);
		}
		assert(rwnfc_parse_ndef_tlv(raw, elen, &np) && np.valid);

		struct rwnfc_tag_info_u tag;
		memset(&tag, 0, sizeof(tag));
		tag.valid = 1u; tag.seq = i + 1u; tag.rf_protocol = RWNFC_PROTO_ISO_DEP;
		tag.rf_tech_mode = RWNFC_TECH_A_PASSIVE_POLL; tag.uid_len = 4u;
		tag.uid[0] = (uint8_t)(r & 0xffu); tag.uid[1] = 0x16u; tag.uid[2] = 0x26u; tag.uid[3] = 0x90u;
		int jr = rwnfc_format_tag_json(&tag, &np, jbuf, sizeof(jbuf));
		assert(jr > 0 && strlen(jbuf) < sizeof(jbuf));

		pthread_mutex_lock(&sh->serve_lock);
		sh->now_ms += (r % 120u) + 1u;
		uint64_t now = sh->now_ms;
		if ((r & 3u) == 0u) {
			rwnfc_serve_on_tag_activated(&sh->sv, &tag, &np, now);
		} else if ((r & 3u) == 1u) {
			rwnfc_serve_on_deactivate(&sh->sv, now);
		} else if ((r & 3u) == 2u) {
			int rl = rwnfc_ipc_handle_line_ex(&sh->bctx, &sh->info, &sh->sv.last_tag,
			    &sh->sv.last_ndef, &sh->sv, now, "STATUS\n", jbuf, sizeof(jbuf));
			assert(rl > 0 && strstr(jbuf, "\"applePayBlocked\":true") != NULL);
		} else {
			int ev_fds[4] = { -1, -1, -1, -1 };
			uint32_t ev_cnt = 0u;
			(void)rwnfc_serve_housekeep(&sh->sv, now, ev_fds, 4u, &ev_cnt);
			assert(ev_cnt <= RWNFC_IPC_MAX_CLIENTS);
		}
		sh->ndef_stateless_ok++;
		sh->t3_ops++;
		pthread_mutex_unlock(&sh->serve_lock);
	}
	return NULL;
}

static void
test_wave16_50k_4thread_concurrent_nfc_serve_and_ro_probe_stress(void)
{
	struct w16_nfc_shared sh;
	memset(&sh, 0, sizeof(sh));
	assert(pthread_mutex_init(&sh.nfc_lock, NULL) == 0);
	assert(pthread_mutex_init(&sh.serve_lock, NULL) == 0);

	sh.m.active_addr = RWNFC_I2C_ADDR_SN300;
	sh.m.mfr_id = RWNFC_MFR_NXP;
	struct rwnfc_ops ops = {
		.cookie = &sh.m, .i2c_write = mock_i2c_write, .i2c_read = mock_i2c_read,
		.set_ven = mock_set_ven, .get_irq = mock_get_irq, .get_clkreq = mock_get_clkreq,
		.delay_ms = mock_delay_ms,
	};
	rwnfc_ctx_init(&sh.ctx, &ops);

	sh.ro_mb.sda_high = true; sh.ro_mb.scl_high = true; sh.ro_mb.egpio_mask = 0x1fu;
	sh.ro_mb.present_addr = RWNFC_I2C_ADDR_SN300;
	struct rwnfc_ops ro_ops = {
		.cookie = &sh.ro_mb, .i2c_write = mro_write, .i2c_read = mro_read,
		.set_ven = mro_set_ven, .get_irq = mro_get_irq, .get_clkreq = mro_get_clkreq,
		.i2c_probe_ro = mro_probe_ro, .get_ven = mro_get_ven, .get_bus_lines = mro_get_lines,
	};
	rwnfc_ctx_init(&sh.ro_ctx, &ro_ops);

	struct rwnfc_bridge_ops bops = { .cookie = &sh.card, .nci_xchg = mock_w13_nci_xchg, .nci_recv = NULL };
	rwnfc_bridge_init(&sh.bctx, &bops, 255u);
	sh.now_ms = 1000ULL;
	rwnfc_serve_init(&sh.sv, sh.now_ms, 4000ULL, 2500ULL, 60000ULL);
	sh.info.chip_type = RWNFC_CHIP_NXP_SN300; sh.info.i2c_addr = 0x28u;
	sh.info.nci_ready = 1u; sh.info.nci_version = 0x20u; sh.info.mfr_id = 0x04u;

	pthread_t th[4];
	assert(pthread_create(&th[0], NULL, w16_nfc_t0_kern_lifecycle, &sh) == 0);
	assert(pthread_create(&th[1], NULL, w16_nfc_t1_ro_probe_and_stats, &sh) == 0);
	assert(pthread_create(&th[2], NULL, w16_nfc_t2_serve_clients_and_aid_guard, &sh) == 0);
	assert(pthread_create(&th[3], NULL, w16_nfc_t3_stateless_ndef_and_housekeep, &sh) == 0);
	for (int k = 0; k < 4; k++) {
		assert(pthread_join(th[k], NULL) == 0);
	}

	rwnfc_release_cleanup(&sh.ctx);
	assert(!sh.ctx.powered && !sh.m.ven_high);
	assert(sh.t0_ops == 12500u && sh.t1_ops == 12500u && sh.t2_ops == 12500u && sh.t3_ops == 12500u);
	assert(sh.ro_mb.write_calls == 0 && sh.ro_mb.ven_toggles == 0 && sh.card.blocked_leaks == 0u);
	assert(sh.probes_ok > 500u && sh.ro_probes == 12500u && sh.aid_blocks > 2000u && sh.ndef_stateless_ok == 12500u);
	assert(pthread_mutex_destroy(&sh.serve_lock) == 0);
	assert(pthread_mutex_destroy(&sh.nfc_lock) == 0);
	printf("[PASS] Wave-16 50,000-step 4-thread concurrent NFC RO-probe + --serve/AID/NDEF stress (probes=%u, ro=%u, blk_aid=%u [0 leaks], ndef=%u, 0 race/UB) clean\n",
	    sh.probes_ok, sh.ro_probes, sh.aid_blocks, sh.ndef_stateless_ok);
}

static void
test_wave20_nfc_ro_probe_unpowered_bus_and_bounds(void)
{
	/* 1. Unpowered 0V I2C rails (SDA=0 or SCL=0) MUST skip i2c_probe_ro even if VEN reads high */
	struct mock_ro_bus mb;
	memset(&mb, 0, sizeof(mb));
	mb.ven_high = true;
	mb.sda_high = false;
	mb.scl_high = false;
	mb.present_addr = RWNFC_I2C_ADDR_SN300;
	struct rwnfc_ops ro_ops = {
		.cookie = &mb, .i2c_write = mro_write, .i2c_read = mro_read,
		.set_ven = mro_set_ven, .get_irq = mro_get_irq, .get_clkreq = mro_get_clkreq,
		.i2c_probe_ro = mro_probe_ro, .get_ven = mro_get_ven, .get_bus_lines = mro_get_lines,
	};
	struct rwnfc_ctx ctx;
	rwnfc_ctx_init(&ctx, &ro_ops);
	struct rwnfc_probe_ro pr;
	assert(rwnfc_probe_ro(&ctx, &pr) == 0);
	assert(mb.probe_calls == 0 && mb.write_calls == 0 && mb.ven_toggles == 0);
	assert(pr.sn300_ack == 0u && pr.st21_ack == 0u && pr.i2c_writes == 0u && pr.chip_hint == RWNFC_CHIP_NONE);

	mb.sda_high = true;
	mb.scl_high = false;
	assert(rwnfc_probe_ro(&ctx, &pr) == 0);
	assert(mb.probe_calls == 0 && pr.sn300_ack == 0u && pr.i2c_writes == 0u);

	/* 2. rwnfc_snapshot_info() clamps out-of-bounds mfr_info_len safely (zero ASan OOB) */
	ctx.mfr_info_len = 250u;
	struct rwnfc_info snap;
	rwnfc_snapshot_info(&ctx, &snap);
	assert(snap.mfr_info_len == sizeof(snap.mfr_info));
	printf("[PASS] Wave-20 NFC RO-probe unpowered-rail guard (0 clock-banging) & mfr_info bounds clamp verified\n");
}

struct mock_w24_diag {
	struct mock_ro_bus base;
	uint32_t egpio_ap_mask;
	uint32_t i2c_pull_mask;
	uint32_t ese_nreset_level;
};

static void
mw24_get_diag(void *c, struct rwnfc_bus_diag_ro *out)
{
	struct mock_w24_diag *d = (struct mock_w24_diag *)c;
	out->valid = 1u;
	out->egpio_ap_mask = d->egpio_ap_mask;
	out->i2c_pull_mask = d->i2c_pull_mask;
	out->ese_nreset_level = d->ese_nreset_level;
}

static void
test_wave24_nfc_ro_bus_diag_and_state_matrix(void)
{
	/* Verify RWNFC_IOC_PROBE_RO binary ABI size stays frozen at 40 bytes (10 x uint32_t) */
	assert(sizeof(struct rwnfc_probe_ro) == 40u);

	struct mock_w24_diag md;
	memset(&md, 0, sizeof(md));
	md.base.sda_high = false;
	md.base.scl_high = false;
	md.base.ven_high = false;
	md.base.egpio_mask = 0x0fu; /* Live NX789J: GPIO32..35 eGPIO present, GPIO75 non-eGPIO */
	md.egpio_ap_mask = 0x1fu;   /* Deliberate bit4 noise: MUST be masked against egpio_mask (0x0f)! */
	md.i2c_pull_mask = 0x00u;
	md.ese_nreset_level = 0u;

	struct rwnfc_ops ops = {
		.cookie = &md, .i2c_write = mro_write, .i2c_read = mro_read,
		.set_ven = mro_set_ven, .get_irq = mro_get_irq, .get_clkreq = mro_get_clkreq,
		.i2c_probe_ro = mro_probe_ro, .get_ven = mro_get_ven, .get_bus_lines = mro_get_lines,
		.get_bus_diag = mw24_get_diag,
	};
	struct rwnfc_ctx ctx;
	rwnfc_ctx_init(&ctx, &ops);
	struct rwnfc_probe_ro pr;
	struct rwnfc_bus_diag_ro diag;
	char buf[256];

	/* 1. Exact v58-wave17b cold-boot Island/eGPIO standby (egpio=0xf, egpio_ap=0x0, i2c_pull=0x0) */
	md.egpio_ap_mask = 0x00u;
	assert(rwnfc_probe_ro_diag(&ctx, &pr, &diag) == 0);
	assert(pr.i2c_writes == 0u && md.base.write_calls == 0 && md.base.ven_toggles == 0 && md.base.probe_calls == 0);
	assert(diag.valid == 1u && diag.egpio_ap_mask == 0x00u && diag.i2c_pull_mask == 0x00u);
	assert(strcmp(rwnfc_probe_ro_state(&pr, &diag), "standby_egpio_island") == 0);
	assert(rwnfc_format_probe_ro_diag(&pr, &diag, buf, sizeof(buf)) > 0);
	assert(strstr(buf, "egpio=0xf") != NULL && strstr(buf, "egpio_ap=0") != NULL &&
	       strstr(buf, "i2c_pull=0") != NULL && strstr(buf, "ese_rst=0") != NULL &&
	       strstr(buf, "state=standby_egpio_island") != NULL && strstr(buf, "i2c_wr=0") != NULL);

	/* 2. APSS-owned but qupv3_se0_i2c_sleep unpulled (egpio_ap=0x1f masked -> 0xf, i2c_pull=0x0) */
	md.egpio_ap_mask = 0x1fu;
	md.i2c_pull_mask = 0x00u;
	assert(rwnfc_probe_ro_diag(&ctx, &pr, &diag) == 0);
	assert(diag.egpio_ap_mask == 0x0fu); /* bit4 clamped because GPIO75 has no EGPIO_PRESENT */
	assert(strcmp(rwnfc_probe_ro_state(&pr, &diag), "standby_unpulled") == 0);

	/* 3. APSS-owned with pull-ups enabled yet bus low -> standby_rail_gated */
	md.i2c_pull_mask = 0x03u;
	assert(rwnfc_probe_ro_diag(&ctx, &pr, &diag) == 0);
	assert(strcmp(rwnfc_probe_ro_state(&pr, &diag), "standby_rail_gated") == 0);

	/* 4. Standby idle-high & asymmetric stuck line */
	md.base.sda_high = true; md.base.scl_high = true;
	assert(rwnfc_probe_ro_diag(&ctx, &pr, &diag) == 0);
	assert(strcmp(rwnfc_probe_ro_state(&pr, &diag), "standby_idle") == 0);
	md.base.sda_high = false; md.base.scl_high = true;
	assert(rwnfc_probe_ro_diag(&ctx, &pr, &diag) == 0);
	assert(strcmp(rwnfc_probe_ro_state(&pr, &diag), "standby_bus_asym") == 0);
	assert(md.base.probe_calls == 0 && md.base.write_calls == 0 && md.base.ven_toggles == 0);

	/* 5. Powered ST21NFC/ST54J (0x08) ACK vs SN300 (0x28) ACK vs no-ACK vs bus-low */
	md.base.ven_high = true; md.base.sda_high = true; md.base.scl_high = true;
	md.base.present_addr = RWNFC_I2C_ADDR_ST21NFC;
	md.ese_nreset_level = 1u;
	assert(rwnfc_probe_ro_diag(&ctx, &pr, &diag) == 0);
	assert(pr.st21_ack == 1u && pr.sn300_ack == 0u && pr.chip_hint == RWNFC_CHIP_ST_ST21 && pr.i2c_writes == 0u);
	assert(diag.ese_nreset_level == 1u && strcmp(rwnfc_probe_ro_state(&pr, &diag), "active_st21") == 0);

	md.base.present_addr = RWNFC_I2C_ADDR_SN300;
	assert(rwnfc_probe_ro_diag(&ctx, &pr, &diag) == 0);
	assert(pr.sn300_ack == 1u && strcmp(rwnfc_probe_ro_state(&pr, &diag), "active_sn300") == 0);

	md.base.present_addr = 0u;
	assert(rwnfc_probe_ro_diag(&ctx, &pr, &diag) == 0);
	assert(strcmp(rwnfc_probe_ro_state(&pr, &diag), "powered_no_ack") == 0);

	md.base.sda_high = false;
	assert(rwnfc_probe_ro_diag(&ctx, &pr, &diag) == 0);
	assert(strcmp(rwnfc_probe_ro_state(&pr, &diag), "powered_bus_low") == 0);
	assert(md.base.write_calls == 0 && md.base.ven_toggles == 0);
	printf("[PASS] Wave-24 NFC RO TLMM eGPIO/pull-up/ST54J-eSE diagnostic & 9-state matrix (0 writes) verified\n");
}

static void
test_wave25_nfc_egpio_apss_handover_and_st21_quickboot(void)
{
	/* 1. Exhaustive SM8750 TLMM eGPIO->APSS handover truth table (pinctrl-msm.c bit11/bit12 semantics) */
	const uint32_t island_sleep = RWNFC_TLMM_CFG_EGPIO_PRESENT | RWNFC_TLMM_CFG_PULL_DOWN; /* bit11=1, bit12=0 */
	const uint32_t apss_alt1    = RWNFC_TLMM_CFG_EGPIO_PRESENT | RWNFC_TLMM_CFG_EGPIO_ENABLE | (1u << 2);
	const uint32_t non_egpio    = RWNFC_TLMM_CFG_PULL_DOWN; /* GPIO75: bit11=0 */

	uint32_t sda_hi = rwnfc_tlmm_i2c_line_cfg(island_sleep, true);
	uint32_t sda_lo = rwnfc_tlmm_i2c_line_cfg(island_sleep, false);
	assert(sda_hi == (RWNFC_TLMM_CFG_PULL_UP | RWNFC_TLMM_CFG_I2C_PULL |
	                  RWNFC_TLMM_CFG_EGPIO_PRESENT | RWNFC_TLMM_CFG_EGPIO_ENABLE));
	assert((sda_hi & RWNFC_TLMM_CFG_OE) == 0u);
	assert(sda_lo == (sda_hi | RWNFC_TLMM_CFG_OE));
	assert(rwnfc_tlmm_i2c_line_cfg(apss_alt1, true) == sda_hi);

	uint32_t ven_out = rwnfc_tlmm_claim_apss_cfg(island_sleep, RWNFC_TLMM_CFG_PULL_NONE | RWNFC_TLMM_CFG_OE);
	assert(ven_out == (RWNFC_TLMM_CFG_OE | RWNFC_TLMM_CFG_EGPIO_PRESENT | RWNFC_TLMM_CFG_EGPIO_ENABLE));
	uint32_t clk_in = rwnfc_tlmm_claim_apss_cfg(island_sleep, RWNFC_TLMM_CFG_PULL_NONE);
	assert(clk_in == (RWNFC_TLMM_CFG_EGPIO_PRESENT | RWNFC_TLMM_CFG_EGPIO_ENABLE));

	/* Non-eGPIO pad (GPIO75): MUST NEVER set bit11 or bit12 even if caller passes noisy desired bits */
	uint32_t irq_in = rwnfc_tlmm_claim_apss_cfg(
	    non_egpio, RWNFC_TLMM_CFG_PULL_DOWN | RWNFC_TLMM_CFG_EGPIO_PRESENT | RWNFC_TLMM_CFG_EGPIO_ENABLE);
	assert(irq_in == RWNFC_TLMM_CFG_PULL_DOWN);
	assert((irq_in & (RWNFC_TLMM_CFG_EGPIO_PRESENT | RWNFC_TLMM_CFG_EGPIO_ENABLE)) == 0u);

	/* 2. ST54J (ST21NFC @ 0x08) Quick-Boot hibernation: ignores 1st ST21 pulse, wakes on 2nd pulse! */
	struct mock_nfc m;
	memset(&m, 0, sizeof(m));
	m.active_addr = RWNFC_I2C_ADDR_ST21NFC;
	m.mfr_id = RWNFC_MFR_ST;
	m.inject_st_idle = true;
	m.quickboot_pulses = 3; /* pulse 1 = SN300 attempt, pulse 2 = ST21 #1 (hibernated), pulse 3 = ST21 #2 (awake!) */

	struct rwnfc_ops ops = {
		.cookie = &m, .i2c_write = mock_i2c_write, .i2c_read = mock_i2c_read,
		.set_ven = mock_set_ven, .get_irq = mock_get_irq, .get_clkreq = mock_get_clkreq,
		.delay_ms = mock_delay_ms,
	};
	struct rwnfc_ctx ctx;
	rwnfc_ctx_init(&ctx, &ops);

	assert(rwnfc_auto_probe_and_init(&ctx) == 0);
	assert(ctx.chip_type == RWNFC_CHIP_ST_ST21 && ctx.i2c_addr == 0x08u);
	assert(ctx.nci_version == 0x20u && ctx.mfr_id == RWNFC_MFR_ST && ctx.nci_ready && ctx.powered);
	assert(m.ven_high_cnt == 3);
	assert(rwnfc_power_down(&ctx) == 0 && !ctx.powered && !m.ven_high);

	/* 3. Permanently absent chip still bounds retries cleanly and powers down VEN=0 */
	memset(&m, 0, sizeof(m));
	m.active_addr = RWNFC_I2C_ADDR_ST21NFC;
	m.quickboot_pulses = 99;
	rwnfc_ctx_init(&ctx, &ops);
	assert(rwnfc_auto_probe_and_init(&ctx) == -ENODEV);
	assert(!ctx.powered && !m.ven_high && ctx.chip_type == RWNFC_CHIP_NONE && m.ven_high_cnt == 3);
	printf("[PASS] Wave-25 SM8750 eGPIO->APSS handover truth table & ST54J Quick-Boot double-pulse wake verified\n");
}

static void
test_wave28_nfc_mode_hwmanager_and_standby_zero_hz(void)
{
	/* 1. rwnfc_mode_name() & probe_attempts lifecycle (standby -> probed_none -> active) */
	struct mock_nfc m;
	memset(&m, 0, sizeof(m));
	m.active_addr = 0u; /* absent chip first */
	struct rwnfc_ops ops = {
		.cookie = &m, .i2c_write = mock_i2c_write, .i2c_read = mock_i2c_read,
		.set_ven = mock_set_ven, .get_irq = mock_get_irq, .get_clkreq = mock_get_clkreq,
		.delay_ms = mock_delay_ms,
	};
	struct rwnfc_ctx ctx;
	rwnfc_ctx_init(&ctx, &ops);
	assert(ctx.probe_attempts == 0u && strcmp(rwnfc_mode_name(&ctx), "standby") == 0);
	assert(rwnfc_auto_probe_and_init(&ctx) == -ENODEV);
	assert(ctx.probe_attempts == 1u && strcmp(rwnfc_mode_name(&ctx), "probed_none") == 0);
	m.active_addr = RWNFC_I2C_ADDR_SN300;
	m.mfr_id = RWNFC_MFR_NXP;
	assert(rwnfc_auto_probe_and_init(&ctx) == 0);
	assert(ctx.probe_attempts == 2u && strcmp(rwnfc_mode_name(&ctx), "active") == 0);
	assert(rwnfc_power_down(&ctx) == 0 && strcmp(rwnfc_mode_name(&ctx), "probed_none") == 0);

	/* 2. HWMANAGER IPC command contract across standby / absent / active (applePayBlocked=true) */
	struct rwnfc_info_u info;
	memset(&info, 0, sizeof(info));
	char resp[512];
	int rlen = rwnfc_ipc_handle_line_ex(NULL, &info, NULL, NULL, NULL, 1000ULL, "HWMANAGER\n", resp, sizeof(resp));
	assert(rlen > 0 && strstr(resp, "\"service\":\"com.apple.nfcd.hwmanager\"") != NULL);
	assert(strstr(resp, "\"hwPresent\":false") != NULL && strstr(resp, "\"state\":\"standby\"") != NULL);
	assert(strstr(resp, "\"applePayBlocked\":true") != NULL);

	info.last_err = -ENODEV;
	rlen = rwnfc_ipc_handle_line_ex(NULL, &info, NULL, NULL, NULL, 1000ULL, "HWMANAGER\n", resp, sizeof(resp));
	assert(rlen > 0 && strstr(resp, "\"hwPresent\":false") != NULL && strstr(resp, "\"state\":\"absent\"") != NULL);

	info.chip_type = RWNFC_CHIP_NXP_SN300;
	info.i2c_addr = 0x28u;
	info.nci_ready = 1u;
	info.last_err = 0;
	rlen = rwnfc_ipc_handle_line_ex(NULL, &info, NULL, NULL, NULL, 1000ULL, "HWMANAGER\n", resp, sizeof(resp));
	assert(rlen > 0 && strstr(resp, "\"hwPresent\":true") != NULL && strstr(resp, "\"state\":\"active\"") != NULL);
	assert(strstr(resp, "\"readingAvailable\":true") != NULL && strstr(resp, "\"applePayBlocked\":true") != NULL);

	/* 3. --serve-standby 0.00 Hz poll timeout calculator (-1 infinite idle when quiet) */
	struct rwnfc_serve_state sv;
	rwnfc_serve_init(&sv, 1000ULL, 4000ULL, 2500ULL, 0ULL);
	assert(rwnfc_standby_poll_timeout_ms(&sv, 1000ULL, 0ULL) == -1);
	assert(rwnfc_standby_poll_timeout_ms(&sv, 1000ULL, 5500ULL) == 4500);
	assert(rwnfc_standby_poll_timeout_ms(&sv, 1000ULL, 900000ULL) == 60000);
	assert(rwnfc_serve_accept_slot(&sv, 10, 1200ULL) == 0);
	assert(rwnfc_standby_poll_timeout_ms(&sv, 2000ULL, 0ULL) == 3200);
	rwnfc_serve_release_slot(&sv, 0u);
	assert(rwnfc_standby_poll_timeout_ms(&sv, 2000ULL, 0ULL) == -1);
	printf("[PASS] Wave-28 NFC mode/probes telemetry + HWMANAGER IPC + 0.00 Hz standby poll(-1) verified\n");
}

int main(int argc, char **argv)
{
	if (argc > 1 && strcmp(argv[1], "--tsan-only") == 0) {
		test_wave16_50k_4thread_concurrent_nfc_serve_and_ro_probe_stress();
		printf("ALL_NFC_NCI_TSAN_TESTS_PASSED\n");
		return 0;
	}
	test_sn300_primary_flow();
	test_st21nfc_fallback_and_multi_tech();
	test_dead_bus_auto_power_down();
	test_sn300_transient_read_busy_retry();
	test_st21nfc_fallback_discover_and_host_select();
	test_close_release_cleanup_on_sigkill();
	test_ro_probe_and_rf_deactivate_ntf();
	test_ndef_bridge_parser();
	test_isodep_t4t_t2t_felica_rw_state_machines();
	test_t5t_iso15693_uri_rtd_and_corenfc_ipc();
	test_serve_backpressure_idle_and_multitag_cleanup();
	test_wave10_50k_nfc_nci_state_machine_fuzz();
	test_wave13_50k_nfcd_bridge_serve_malformed_aid_fuzz();
	test_wave16_50k_4thread_concurrent_nfc_serve_and_ro_probe_stress();
	test_wave20_nfc_ro_probe_unpowered_bus_and_bounds();
	test_wave24_nfc_ro_bus_diag_and_state_matrix();
	test_wave25_nfc_egpio_apss_handover_and_st21_quickboot();
	test_wave28_nfc_mode_hwmanager_and_standby_zero_hz();
	printf("ALL_NFC_NCI_HOST_TESTS_PASSED\n");
	return 0;
}
"""


def _find_compiler(names: tuple[str, ...]) -> str | None:
    for cand in names:
        if cand.startswith("/"):
            if Path(cand).is_file():
                return cand
            continue
        r = subprocess.run(["which", cand], capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    return None


def _run_bin(exe: Path, args: list[str], env: dict[str, str], *, allow_setarch_fallback: bool = False) -> tuple[str, str]:
    cmd = [str(exe), *args]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False, timeout=120)
    mode = "direct"
    if (
        allow_setarch_fallback
        and res.returncode != 0
        and "unexpected memory mapping" in (res.stderr or "")
    ):
        import platform as _plat, shutil as _shutil
        sa = _shutil.which("setarch")
        if sa:
            res = subprocess.run([sa, _plat.machine(), "-R", *cmd], env=env, capture_output=True, text=True, check=False, timeout=120)
            mode = "setarch-R"
    if res.returncode != 0:
        sys.stdout.write(res.stdout)
        sys.stderr.write(res.stderr)
        raise subprocess.CalledProcessError(res.returncode, res.args, res.stdout, res.stderr)
    return res.stdout, mode


def main() -> int:
    test_static_redlines()
    cc = pick_host_cc()
    clang_cc = _find_compiler(("/usr/bin/clang-18", "/usr/bin/clang", "clang-18", "clang"))
    gcc_cc = _find_compiler(("/usr/bin/gcc", "gcc"))
    with tempfile.TemporaryDirectory(prefix="nx789j_nfc_nci_") as td:
        tmp = Path(td)
        harness = tmp / "harness.c"
        harness.write_text(HARNESS_C, encoding="utf-8")
        common_flags = ["-std=gnu11", "-O1", "-g", "-pthread", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-DNFCD_BRIDGE_HOST_TEST", "-I", str(NFC_H.parent)]
        srcs = [str(NFC_C), str(BRIDGE_C), str(harness)]

        # Track 1: Primary compiler (clang) strict ASan+LSan+UBSan (-fno-sanitize-recover=undefined)
        exe = tmp / "test_nfc_nci"
        subprocess.run([cc, *common_flags, "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer", *srcs, "-o", str(exe)], check=True)
        asan_env = os.environ.copy()
        asan_env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
        asan_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        out1, _ = _run_bin(exe, [], asan_env)
        sys.stdout.write(out1)

        # Track 2: Dual-compiler strict ASan+LSan+UBSan verification under GCC
        if gcc_cc and Path(gcc_cc).resolve() != Path(cc).resolve():
            exe_gcc = tmp / "test_nfc_nci_gcc"
            subprocess.run([gcc_cc, *common_flags, "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer", *srcs, "-o", str(exe_gcc)], check=True)
            out_gcc, _ = _run_bin(exe_gcc, [], asan_env)
            assert "ALL_NFC_NCI_HOST_TESTS_PASSED" in out_gcc
            print(f"[PASS] Dual-compiler NFC strict ASan+LSan+UBSan verified under {gcc_cc} (0 warnings, 0 UB, 0 leaks)")

        # Track 3: Dual-compiler 4-thread 50,000-step ThreadSanitizer (-fsanitize=thread) zero data-race proof
        tsan_env = os.environ.copy()
        tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        tsan_compilers: list[tuple[str, str]] = []
        if clang_cc:
            tsan_compilers.append(("clang", clang_cc))
        if gcc_cc:
            tsan_compilers.append(("gcc", gcc_cc))
        for tag, tcc in tsan_compilers:
            exe_tsan = tmp / f"test_nfc_nci_tsan_{tag}"
            subprocess.run([tcc, *common_flags, "-fsanitize=thread", "-fno-omit-frame-pointer", *srcs, "-o", str(exe_tsan)], check=True)
            out_tsan, tmode = _run_bin(exe_tsan, ["--tsan-only"], tsan_env, allow_setarch_fallback=True)
            assert "ALL_NFC_NCI_TSAN_TESTS_PASSED" in out_tsan
            print(f"[PASS] Wave-16 NFC 4-thread 50k ThreadSanitizer ({tag}/{tmode}: {tcc}) 0 data-race / 0 lock-inversion clean")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
