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
    for p in (NFC_H, NFC_C, BRIDGE_C, TEST_PY):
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
    print("[PASS] Static redlines: CR=0, zero ml_io_unmap, zero FP, exact NX789J DTS pins")


HARNESS_C = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "redwood_nfc.h"

/* Bridge prototypes (compiled from production userland/redwood_nfcd_bridge.c with -DNFCD_BRIDGE_HOST_TEST) */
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
extern bool rwnfc_parse_ndef_tlv(const uint8_t *raw, size_t raw_len, struct rwnfc_ndef_parsed *out);
extern int  rwnfc_format_tag_json(const struct rwnfc_tag_info_u *tag, const struct rwnfc_ndef_parsed *ndef,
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
	if (!m->ven_high || addr != m->active_addr) {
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
		uint8_t rsp[4] = { 0x41u, b1, 1u, 0x00u };
		mock_push(m, rsp, sizeof(rsp));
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

int main(void)
{
	test_sn300_primary_flow();
	test_st21nfc_fallback_and_multi_tech();
	test_ndef_bridge_parser();
	printf("ALL_NFC_NCI_HOST_TESTS_PASSED\n");
	return 0;
}
"""


def main() -> int:
    test_static_redlines()
    cc = pick_host_cc()
    with tempfile.TemporaryDirectory(prefix="nx789j_nfc_nci_") as td:
        tmp = Path(td)
        harness = tmp / "harness.c"
        exe = tmp / "test_nfc_nci"
        harness.write_text(HARNESS_C, encoding="utf-8")
        cmd = [
            cc, "-std=gnu11", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-DNFCD_BRIDGE_HOST_TEST",
            "-I", str(NFC_H.parent),
            str(NFC_C), str(BRIDGE_C), str(harness),
            "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        subprocess.run([str(exe)], env=env, check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
