/* SPDX-License-Identifier: MIT */
/*
 * redwood_nfcd_bridge.c -- Userspace NCI 2.0 / ISO-DEP / FeliCa / NDEF Read-Write Bridge
 * for NX789J (SM8750, NXP SN300 0x28 / ST ST21NFC 0x08) on iOS 26.
 *
 * Implements:
 *   1. NCI 2.0 Static RF Connection (ConnID=0) Data Packet PBF segmentation/reassembly
 *      + CORE_CONN_CREDITS_NTF credit tracking over /dev/redwood-nfc.
 *   2. ISO-DEP (ISO 14443-4) & ISO/IEC 7816-4 APDU state machine (short & extended Lc/Le,
 *      SW1=0x61 GET RESPONSE chaining, SW1=0x6C Le auto-retry).
 *   3. NFC Forum Type 4 Tag (T4T — Type-A & Type-B ISO-DEP) NDEF Read & tear-safe Write.
 *   4. NFC Forum Type 2 Tag (T2T — Type-A NTAG21x/Ultralight) NDEF Read & Write.
 *   5. NFC Forum Type 3 Tag (T3T — Type-F FeliCa, Service 0x000B/0x0009, Attribute
 *      Information Block checksum & WriteF=0x0F tear-safe commit) NDEF Read & Write.
 *   6. Complete NDEF URI/Text encoder & decoder + CoreNFC JSON formatting.
 *
 * Safety & security redlines:
 *   - Kernel default stays nfc_ctl=0 (zero GPIO/I2C touches until explicitly opted in).
 *   - Strictly blocks Apple Pay / SEP / Stockholm eSE / EMV payment AIDs; never emulates
 *     or bypasses Apple Pay or Secure Enclave.
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define RWNFC_DEV_PATH              "/dev/redwood-nfc"
#define RWNFC_SOCK_PATH             "/var/run/redwood_nfc.sock"
#define RWNFC_NCI_HDR_LEN           3u
#define RWNFC_NCI_MAX_PAYLOAD       255u
#define RWNFC_NCI_MAX_FRAME         (RWNFC_NCI_HDR_LEN + RWNFC_NCI_MAX_PAYLOAD)
#define RWNFC_MAX_APDU_BUF          4096u
#define RWNFC_MAX_NDEF_BUF          2048u
#define RWNFC_IPC_MAX_CLIENTS       4u
#define RWNFC_IPC_LINE_MAX          512u
#define RWNFC_IPC_CLIENT_IDLE_MS    5000ULL
#define RWNFC_TAG_STALE_MS          3000ULL

/* RF Tech & Protocol constants (aligned with redwood_nfc.h) */
#define RWNFC_U_TECH_A              0x00u
#define RWNFC_U_TECH_B              0x01u
#define RWNFC_U_TECH_F              0x02u
#define RWNFC_U_TECH_V              0x06u

#define RWNFC_U_PROTO_T2T           0x02u
#define RWNFC_U_PROTO_T3T           0x03u
#define RWNFC_U_PROTO_ISO_DEP       0x04u
#define RWNFC_U_PROTO_T5T           0x06u

/* NCI Data Packet header flags */
#define RWNFC_NCI_PBF_BIT           0x10u

/* T2T Commands & ACK */
#define RWNFC_T2T_CMD_READ          0x30u
#define RWNFC_T2T_CMD_WRITE         0xa2u
#define RWNFC_T2T_ACK               0x0au

/* T3T (FeliCa) Commands & NDEF Services */
#define RWNFC_T3T_CMD_CHECK         0x06u
#define RWNFC_T3T_RSP_CHECK         0x07u
#define RWNFC_T3T_CMD_UPDATE        0x08u
#define RWNFC_T3T_RSP_UPDATE        0x09u
#define RWNFC_T3T_SVC_NDEF_RO       0x000bu
#define RWNFC_T3T_SVC_NDEF_RW       0x0009u

/* T5T (NFC-V / ISO 15693-3) Request Flags & Commands */
#define RWNFC_T5T_FLAG_HIGH_RATE    0x02u
#define RWNFC_T5T_CMD_READ_SINGLE   0x20u
#define RWNFC_T5T_CMD_WRITE_SINGLE  0x21u

/* Mirror of kernel ioctl ABI from redwood_nfc.h */
struct rwnfc_tag_info_u {
	uint8_t  valid;
	uint8_t  rf_disc_id;
	uint8_t  rf_interface;
	uint8_t  rf_protocol;
	uint8_t  rf_tech_mode;
	uint8_t  uid_len;
	uint8_t  uid[10];
	uint8_t  atqa[2];
	uint8_t  sak;
	uint8_t  ats_len;
	uint8_t  ats[32];
	uint32_t seq;
};

struct rwnfc_info_u {
	uint32_t chip_type;
	uint32_t i2c_addr;
	uint32_t powered;
	uint32_t nci_ready;
	uint32_t polling;
	uint8_t  nci_version;
	uint8_t  mfr_id;
	uint8_t  mfr_info_len;
	uint8_t  mfr_info[16];
	uint8_t  max_ctrl_payload;
	uint8_t  irq_level;
	uint8_t  clkreq_level;
	uint8_t  reserved0;
	uint32_t nfcc_features;
	uint32_t tx_frames;
	uint32_t rx_frames;
	uint32_t i2c_errors;
	uint32_t tags_seen;
	int32_t  last_err;
};

struct rwnfc_xchg_u {
	uint16_t tx_len;
	uint16_t rx_len;
	uint32_t timeout_ms;
	uint8_t  tx[RWNFC_NCI_MAX_FRAME];
	uint8_t  rx[RWNFC_NCI_MAX_FRAME];
};

struct rwnfc_probe_ro_u {
	uint32_t sda_level;
	uint32_t scl_level;
	uint32_t ven_level;
	uint32_t clkreq_level;
	uint32_t irq_level;
	uint32_t egpio_mask;
	uint32_t sn300_ack;
	uint32_t st21_ack;
	uint32_t chip_hint;
	uint32_t i2c_writes;
};

#define RWNFC_IOC_GET_INFO          _IOR('N', 1, struct rwnfc_info_u)
#define RWNFC_IOC_POWER             _IOW('N', 2, uint32_t)
#define RWNFC_IOC_NCI_INIT          _IOR('N', 3, struct rwnfc_info_u)
#define RWNFC_IOC_DISCOVER          _IOW('N', 4, uint32_t)
#define RWNFC_IOC_XCHG_NCI          _IOWR('N', 5, struct rwnfc_xchg_u)
#define RWNFC_IOC_GET_TAG           _IOR('N', 6, struct rwnfc_tag_info_u)
#define RWNFC_IOC_PROBE_RO          _IOR('N', 7, struct rwnfc_probe_ro_u)

/* Transport vtable (binds to /dev/redwood-nfc or host ASan+UBSan mock cards) */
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

struct rwnfc_t4t_cc {
	uint16_t cclen;
	uint8_t  mapping_ver;       /* 0x20 = v2.0, 0x30 = v3.0 */
	uint16_t mle;               /* Max READ BINARY chunk */
	uint16_t mlc;               /* Max UPDATE BINARY chunk */
	uint16_t ndef_file_id;      /* Typically 0xE104 */
	uint32_t max_ndef_size;
	uint8_t  read_access;       /* 0x00 = unrestricted */
	uint8_t  write_access;      /* 0x00 = unrestricted, 0xFF = RO */
};

struct rwnfc_t3t_aib {
	uint8_t  ver;               /* e.g. 0x10 */
	uint8_t  nbr;               /* Max blocks per Check (read) */
	uint8_t  nbw;               /* Max blocks per Update (write) */
	uint16_t nmaxb;             /* Max NDEF blocks (16 B each) */
	uint8_t  writef;            /* 0x00 = complete, 0x0F = write in progress */
	uint8_t  rwflag;            /* 0x00 = RO, 0x01 = RW */
	uint32_t ln;                /* 24-bit actual NDEF byte length */
	uint16_t checksum;
};

/* Complete NFC Forum URI RTD Identifier Code table (0x00..0x23, 36 prefixes) */
static const char *const ndef_uri_prefixes[] = {
	"",                             /* 0x00 */
	"http://www.",                  /* 0x01 */
	"https://www.",                 /* 0x02 */
	"http://",                      /* 0x03 */
	"https://",                     /* 0x04 */
	"tel:",                         /* 0x05 */
	"mailto:",                      /* 0x06 */
	"ftp://anonymous:anonymous@",   /* 0x07 */
	"ftp://ftp.",                   /* 0x08 */
	"ftps://",                      /* 0x09 */
	"sftp://",                      /* 0x0A */
	"smb://",                       /* 0x0B */
	"nfs://",                       /* 0x0C */
	"ftp://",                       /* 0x0D */
	"dav://",                       /* 0x0E */
	"news:",                        /* 0x0F */
	"telnet://",                    /* 0x10 */
	"imap:",                        /* 0x11 */
	"rtsp://",                      /* 0x12 */
	"urn:",                         /* 0x13 */
	"pop:",                         /* 0x14 */
	"sip:",                         /* 0x15 */
	"sips:",                        /* 0x16 */
	"tftp:",                        /* 0x17 */
	"btspp://",                     /* 0x18 */
	"btl2cap://",                   /* 0x19 */
	"btgoep://",                    /* 0x1A */
	"tcpobex://",                   /* 0x1B */
	"irdaobex://",                  /* 0x1C */
	"file://",                      /* 0x1D */
	"urn:epc:id:",                  /* 0x1E */
	"urn:epc:tag:",                 /* 0x1F */
	"urn:epc:pat:",                 /* 0x20 */
	"urn:epc:raw:",                 /* 0x21 */
	"urn:epc:",                     /* 0x22 */
	"urn:nfc:",                     /* 0x23 */
};

struct rwnfc_ndef_parsed {
	bool     valid;
	uint8_t  tnf;
	char     type[16];
	char     text[256];
};

static inline uint16_t
u_rd_be16(const uint8_t *p)
{
	return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static inline void
u_wr_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)((v >> 8) & 0xffu);
	p[1] = (uint8_t)(v & 0xffu);
}

/* ========================================================================== */
/* Security Guard: Block Apple Pay / SEP / Stockholm eSE / EMV Payment AIDs   */
/* ========================================================================== */

bool
rwnfc_aid_is_blocked(const uint8_t *aid, size_t aid_len)
{
	if (aid == NULL || aid_len < 5u) {
		return false;
	}
	/* Block EMV / Apple Pay PPSE+PSE / Visa / MC / Amex / Discover / CUP / JCB / GP ISD / Apple VAS+Access */
	static const uint8_t pfx_visa[]     = { 0xa0u, 0x00u, 0x00u, 0x00u, 0x03u };
	static const uint8_t pfx_mc[]       = { 0xa0u, 0x00u, 0x00u, 0x00u, 0x04u };
	static const uint8_t pfx_amex[]     = { 0xa0u, 0x00u, 0x00u, 0x00u, 0x25u };
	static const uint8_t pfx_jcb[]      = { 0xa0u, 0x00u, 0x00u, 0x00u, 0x65u };
	static const uint8_t pfx_gp_isd[]   = { 0xa0u, 0x00u, 0x00u, 0x01u, 0x51u };
	static const uint8_t pfx_disc[]     = { 0xa0u, 0x00u, 0x00u, 0x01u, 0x52u };
	static const uint8_t pfx_cup[]      = { 0xa0u, 0x00u, 0x00u, 0x03u, 0x33u };
	static const uint8_t pfx_homekey[]  = { 0xa0u, 0x00u, 0x00u, 0x08u, 0x58u };
	static const uint8_t pfx_ppse[]     = { '2', 'P', 'A', 'Y', '.', 'S', 'Y', 'S' };
	static const uint8_t pfx_pse[]      = { '1', 'P', 'A', 'Y', '.', 'S', 'Y', 'S' };
	static const uint8_t pfx_vas[]      = { 'O', 'S', 'E', '.', 'V', 'A', 'S' };

	if (memcmp(aid, pfx_visa, sizeof(pfx_visa)) == 0 ||
	    memcmp(aid, pfx_mc, sizeof(pfx_mc)) == 0 ||
	    memcmp(aid, pfx_amex, sizeof(pfx_amex)) == 0 ||
	    memcmp(aid, pfx_jcb, sizeof(pfx_jcb)) == 0 ||
	    memcmp(aid, pfx_gp_isd, sizeof(pfx_gp_isd)) == 0 ||
	    memcmp(aid, pfx_disc, sizeof(pfx_disc)) == 0 ||
	    memcmp(aid, pfx_cup, sizeof(pfx_cup)) == 0 ||
	    memcmp(aid, pfx_homekey, sizeof(pfx_homekey)) == 0) {
		return true;
	}
	if (aid_len >= sizeof(pfx_ppse) &&
	    (memcmp(aid, pfx_ppse, sizeof(pfx_ppse)) == 0 ||
	     memcmp(aid, pfx_pse, sizeof(pfx_pse)) == 0)) {
		return true;
	}
	if (aid_len >= sizeof(pfx_vas) && memcmp(aid, pfx_vas, sizeof(pfx_vas)) == 0) {
		return true;
	}
	return false;
}

/* ========================================================================== */
/* NCI 2.0 Static RF Connection (ConnID=0) Data Framing & Credit Control      */
/* ========================================================================== */

void
rwnfc_bridge_init(struct rwnfc_bridge_ctx *b, const struct rwnfc_bridge_ops *ops,
                  uint8_t max_data_payload)
{
	if (b == NULL) {
		return;
	}
	memset(b, 0, sizeof(*b));
	if (ops != NULL) {
		b->ops = *ops;
	}
	b->max_data_payload = (max_data_payload >= 16u) ? max_data_payload : RWNFC_NCI_MAX_PAYLOAD;
	b->rf_credits = 1u;
}

/*
 * Transceive an arbitrary RF payload over NCI 2.0 ConnID=0 with automatic PBF
 * segmentation (TX) and PBF reassembly (RX) + CORE_CONN_CREDITS_NTF accounting.
 */
int
rwnfc_nci_data_transceive(struct rwnfc_bridge_ctx *b,
                          const uint8_t *tx_payload, uint32_t tx_len,
                          uint8_t *rx_payload, uint32_t rx_cap, uint32_t *rx_len_out,
                          uint32_t timeout_ms)
{
	if (b == NULL || b->ops.nci_xchg == NULL || tx_payload == NULL || tx_len == 0u ||
	    rx_payload == NULL || rx_cap == 0u || rx_len_out == NULL) {
		return -EINVAL;
	}
	*rx_len_out = 0u;

	uint8_t seg_max = b->max_data_payload;
	if (seg_max == 0u) {
		seg_max = RWNFC_NCI_MAX_PAYLOAD;
	}

	uint8_t tx_frame[RWNFC_NCI_MAX_FRAME];
	uint8_t rx_frame[RWNFC_NCI_MAX_FRAME];
	uint16_t got = 0u;
	uint32_t sent = 0u;

	/* 1. Segment & transmit TX payload across one or more NCI Data packets */
	while (sent < tx_len) {
		uint32_t rem = tx_len - sent;
		bool more = rem > seg_max;
		uint8_t chunk = more ? seg_max : (uint8_t)rem;

		tx_frame[0] = more ? RWNFC_NCI_PBF_BIT : 0x00u; /* MT=0 (DATA), ConnID=0 */
		tx_frame[1] = 0x00u;
		tx_frame[2] = chunk;
		memcpy(tx_frame + 3u, tx_payload + sent, chunk);

		got = 0u;
		int rc = b->ops.nci_xchg(b->ops.cookie, tx_frame, (uint16_t)(3u + chunk),
		                         rx_frame, sizeof(rx_frame), &got, timeout_ms);
		if (rc != 0) {
			return rc;
		}
		b->data_tx_pkts++;
		sent += chunk;

		/* Intermediate TX segments receive CORE_CONN_CREDITS_NTF (60 06) instead of RF data */
		if (more) {
			if (got >= 6u && rx_frame[0] == 0x60u && rx_frame[1] == 0x06u) {
				b->rf_credits = (uint8_t)(b->rf_credits + rx_frame[5]);
			}
			continue;
		}

		/* Final segment: handle optional interleaved CORE_CONN_CREDITS_NTF then reassemble RX */
		uint32_t rx_pos = 0u;
		for (uint32_t iter = 0u; iter < 32u; iter++) {
			if (got < 3u) {
				return -EIO;
			}
			uint8_t mt = (uint8_t)(rx_frame[0] >> 5);
			if (mt == 3u && (rx_frame[0] & 0x0fu) == 0x00u && rx_frame[1] == 0x06u) {
				/* CORE_CONN_CREDITS_NTF: add credits and fetch actual RF data packet */
				if (got >= 6u) {
					b->rf_credits = (uint8_t)(b->rf_credits + rx_frame[5]);
				}
				if (b->ops.nci_recv == NULL) {
					return -EIO;
				}
				got = 0u;
				rc = b->ops.nci_recv(b->ops.cookie, rx_frame, sizeof(rx_frame), &got, timeout_ms);
				if (rc != 0) {
					return rc;
				}
				continue;
			}
			if (mt != 0u || (rx_frame[0] & 0x0fu) != 0u) {
				return -EIO;
			}
			uint8_t plen = rx_frame[2];
			if ((uint16_t)(3u + plen) > got || rx_pos + plen > rx_cap) {
				return -EMSGSIZE;
			}
			memcpy(rx_payload + rx_pos, rx_frame + 3u, plen);
			rx_pos += plen;
			b->data_rx_pkts++;

			bool rx_more = (rx_frame[0] & RWNFC_NCI_PBF_BIT) != 0u;
			if (!rx_more) {
				*rx_len_out = rx_pos;
				return 0;
			}
			if (b->ops.nci_recv == NULL) {
				return -EIO;
			}
			got = 0u;
			rc = b->ops.nci_recv(b->ops.cookie, rx_frame, sizeof(rx_frame), &got, timeout_ms);
			if (rc != 0) {
				return rc;
			}
		}
		return -EIO;
	}
	return -EIO;
}

/* ========================================================================== */
/* ISO-DEP (ISO 14443-4) & ISO/IEC 7816-4 APDU Engine                         */
/* ========================================================================== */

int
rwnfc_apdu_build(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                 const uint8_t *data, uint32_t data_len, int32_t le,
                 uint8_t *out, uint32_t cap, uint32_t *out_len)
{
	if (out == NULL || out_len == NULL || cap < 4u || data_len > 65535u) {
		return -EINVAL;
	}
	if (data_len > 0u && data == NULL) {
		return -EINVAL;
	}
	bool extended = (data_len > 255u) || (le > 256);
	uint32_t pos = 0u;
	out[pos++] = cla;
	out[pos++] = ins;
	out[pos++] = p1;
	out[pos++] = p2;

	if (data_len > 0u) {
		if (extended) {
			if (pos + 3u + data_len > cap) {
				return -EMSGSIZE;
			}
			out[pos++] = 0x00u;
			out[pos++] = (uint8_t)((data_len >> 8) & 0xffu);
			out[pos++] = (uint8_t)(data_len & 0xffu);
		} else {
			if (pos + 1u + data_len > cap) {
				return -EMSGSIZE;
			}
			out[pos++] = (uint8_t)data_len;
		}
		memcpy(out + pos, data, data_len);
		pos += data_len;
	}

	if (le >= 0) {
		if (extended) {
			uint32_t need = (data_len == 0u) ? 3u : 2u;
			if (pos + need > cap) {
				return -EMSGSIZE;
			}
			if (data_len == 0u) {
				out[pos++] = 0x00u;
			}
			uint16_t enc = (le >= 65536) ? 0u : (uint16_t)le;
			out[pos++] = (uint8_t)((enc >> 8) & 0xffu);
			out[pos++] = (uint8_t)(enc & 0xffu);
		} else {
			if (pos + 1u > cap) {
				return -EMSGSIZE;
			}
			out[pos++] = (le == 256) ? 0x00u : (uint8_t)(le & 0xffu);
		}
	}
	*out_len = pos;
	return 0;
}

/*
 * Transceive an ISO 7816-4 Command APDU over ISO-DEP with:
 *   - Apple Pay / EMV SELECT AID hard-block;
 *   - Automatic SW1=0x6C Le retry;
 *   - Automatic SW1=0x61 GET RESPONSE (00 C0 00 00 SW2) chaining.
 */
int
rwnfc_apdu_transceive(struct rwnfc_bridge_ctx *b,
                      const uint8_t *cmd, uint32_t cmd_len,
                      struct rwnfc_apdu_rsp *rsp, uint32_t timeout_ms)
{
	if (b == NULL || cmd == NULL || cmd_len < 4u || rsp == NULL) {
		return -EINVAL;
	}
	memset(rsp, 0, sizeof(*rsp));

	/* Security redline: block SELECT by DF Name (INS=0xA4, P1=0x04) on Apple Pay / EMV / eSE AIDs (Short & Extended Lc) */
	if (cmd[1] == 0xa4u && cmd[2] == 0x04u && cmd_len >= 6u) {
		uint32_t aid_off = 5u;
		uint32_t aid_len = cmd[4];
		if (cmd[4] == 0x00u && cmd_len >= 8u) {
			aid_off = 7u;
			aid_len = ((uint32_t)cmd[5] << 8) | (uint32_t)cmd[6];
		}
		if (aid_len <= cmd_len - aid_off && rwnfc_aid_is_blocked(cmd + aid_off, aid_len)) {
			b->blocked_aid_hits++;
			return -EPERM;
		}
	}

	uint8_t cur_cmd[RWNFC_MAX_APDU_BUF];
	if (cmd_len > sizeof(cur_cmd)) {
		return -EMSGSIZE;
	}
	memcpy(cur_cmd, cmd, cmd_len);
	uint32_t cur_len = cmd_len;

	uint8_t raw_rx[RWNFC_MAX_APDU_BUF];
	uint32_t raw_len = 0u;
	int rc = rwnfc_nci_data_transceive(b, cur_cmd, cur_len, raw_rx, sizeof(raw_rx), &raw_len, timeout_ms);
	if (rc != 0 || raw_len < 2u) {
		return rc != 0 ? rc : -EIO;
	}
	b->apdu_count++;

	/* Handle SW1=0x6C (Wrong Le): re-issue once with exact Le = SW2 */
	if (raw_len == 2u && raw_rx[0] == 0x6cu) {
		uint8_t retry_le = raw_rx[1];
		if (cur_len == 4u && cur_len + 1u <= sizeof(cur_cmd)) {
			cur_cmd[cur_len++] = retry_le;
		} else {
			cur_cmd[cur_len - 1u] = retry_le;
		}
		raw_len = 0u;
		rc = rwnfc_nci_data_transceive(b, cur_cmd, cur_len, raw_rx, sizeof(raw_rx), &raw_len, timeout_ms);
		if (rc != 0 || raw_len < 2u) {
			return rc != 0 ? rc : -EIO;
		}
		b->apdu_count++;
	}

	uint32_t body = raw_len - 2u;
	if (body > sizeof(rsp->data)) {
		return -EMSGSIZE;
	}
	if (body > 0u) {
		memcpy(rsp->data, raw_rx, body);
		rsp->data_len = body;
	}
	rsp->sw1 = raw_rx[raw_len - 2u];
	rsp->sw2 = raw_rx[raw_len - 1u];

	/* Handle SW1=0x61 (More Response Bytes): chain GET RESPONSE (00 C0 00 00 SW2) */
	for (uint32_t chain = 0u; chain < 16u && rsp->sw1 == 0x61u; chain++) {
		uint8_t get_rsp[5] = { 0x00u, 0xc0u, 0x00u, 0x00u, rsp->sw2 };
		raw_len = 0u;
		rc = rwnfc_nci_data_transceive(b, get_rsp, sizeof(get_rsp), raw_rx, sizeof(raw_rx), &raw_len, timeout_ms);
		if (rc != 0 || raw_len < 2u) {
			return rc != 0 ? rc : -EIO;
		}
		b->apdu_count++;
		body = raw_len - 2u;
		if (rsp->data_len + body > sizeof(rsp->data)) {
			return -EMSGSIZE;
		}
		if (body > 0u) {
			memcpy(rsp->data + rsp->data_len, raw_rx, body);
			rsp->data_len += body;
		}
		rsp->sw1 = raw_rx[raw_len - 2u];
		rsp->sw2 = raw_rx[raw_len - 1u];
	}
	return 0;
}

static bool
apdu_sw_ok(const struct rwnfc_apdu_rsp *r)
{
	return r != NULL && r->sw1 == 0x90u && r->sw2 == 0x00u;
}

/* ========================================================================== */
/* NFC Forum Type 4 Tag (T4T — Type-A & Type-B ISO-DEP) NDEF Read & Write     */
/* ========================================================================== */

int
rwnfc_t4t_select_ndef_app(struct rwnfc_bridge_ctx *b, uint8_t *ver_hint_out, uint32_t timeout_ms)
{
	static const uint8_t aid_v2[7] = { 0xd2u, 0x76u, 0x00u, 0x00u, 0x85u, 0x01u, 0x01u };
	static const uint8_t aid_v1[7] = { 0xd2u, 0x76u, 0x00u, 0x00u, 0x85u, 0x01u, 0x00u };
	uint8_t cmd[32];
	uint32_t clen = 0u;
	struct rwnfc_apdu_rsp rsp;

	/* Try T4T v2.0/v3.0 NDEF AID first */
	(void)rwnfc_apdu_build(0x00u, 0xa4u, 0x04u, 0x00u, aid_v2, sizeof(aid_v2), 0, cmd, sizeof(cmd), &clen);
	if (rwnfc_apdu_transceive(b, cmd, clen, &rsp, timeout_ms) == 0 && apdu_sw_ok(&rsp)) {
		if (ver_hint_out != NULL) *ver_hint_out = 0x20u;
		return 0;
	}
	/* Fallback to T4T v1.0 NDEF AID */
	(void)rwnfc_apdu_build(0x00u, 0xa4u, 0x04u, 0x00u, aid_v1, sizeof(aid_v1), -1, cmd, sizeof(cmd), &clen);
	if (rwnfc_apdu_transceive(b, cmd, clen, &rsp, timeout_ms) == 0 && apdu_sw_ok(&rsp)) {
		if (ver_hint_out != NULL) *ver_hint_out = 0x10u;
		return 0;
	}
	return -ENOENT;
}

static int
t4t_select_file(struct rwnfc_bridge_ctx *b, uint16_t fid, uint32_t timeout_ms)
{
	uint8_t fid_be[2];
	u_wr_be16(fid_be, fid);
	uint8_t cmd[16];
	uint32_t clen = 0u;
	struct rwnfc_apdu_rsp rsp;
	(void)rwnfc_apdu_build(0x00u, 0xa4u, 0x00u, 0x0cu, fid_be, 2u, -1, cmd, sizeof(cmd), &clen);
	int rc = rwnfc_apdu_transceive(b, cmd, clen, &rsp, timeout_ms);
	if (rc != 0 || !apdu_sw_ok(&rsp)) {
		return rc != 0 ? rc : -EIO;
	}
	return 0;
}

static int
t4t_read_binary(struct rwnfc_bridge_ctx *b, uint16_t off, uint8_t len,
                uint8_t *out, uint32_t *got_out, uint32_t timeout_ms)
{
	uint8_t cmd[8];
	uint32_t clen = 0u;
	struct rwnfc_apdu_rsp rsp;
	(void)rwnfc_apdu_build(0x00u, 0xb0u, (uint8_t)(off >> 8), (uint8_t)(off & 0xffu),
	                       NULL, 0u, (int32_t)len, cmd, sizeof(cmd), &clen);
	int rc = rwnfc_apdu_transceive(b, cmd, clen, &rsp, timeout_ms);
	if (rc != 0 || !apdu_sw_ok(&rsp)) {
		return rc != 0 ? rc : -EIO;
	}
	if (rsp.data_len > len) {
		return -EIO;
	}
	memcpy(out, rsp.data, rsp.data_len);
	if (got_out != NULL) {
		*got_out = rsp.data_len;
	}
	return 0;
}

static int
t4t_update_binary(struct rwnfc_bridge_ctx *b, uint16_t off, const uint8_t *data,
                  uint8_t len, uint32_t timeout_ms)
{
	uint8_t cmd[270];
	uint32_t clen = 0u;
	struct rwnfc_apdu_rsp rsp;
	int rc = rwnfc_apdu_build(0x00u, 0xd6u, (uint8_t)(off >> 8), (uint8_t)(off & 0xffu),
	                          data, len, -1, cmd, sizeof(cmd), &clen);
	if (rc != 0) {
		return rc;
	}
	rc = rwnfc_apdu_transceive(b, cmd, clen, &rsp, timeout_ms);
	if (rc != 0 || !apdu_sw_ok(&rsp)) {
		return rc != 0 ? rc : -EIO;
	}
	return 0;
}

int
rwnfc_t4t_read_cc(struct rwnfc_bridge_ctx *b, struct rwnfc_t4t_cc *cc, uint32_t timeout_ms)
{
	if (b == NULL || cc == NULL) {
		return -EINVAL;
	}
	memset(cc, 0, sizeof(*cc));
	int rc = t4t_select_file(b, 0xe103u, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	uint8_t buf[32];
	uint32_t got = 0u;
	rc = t4t_read_binary(b, 0u, 15u, buf, &got, timeout_ms);
	if (rc != 0 || got < 15u) {
		return rc != 0 ? rc : -EIO;
	}
	cc->cclen = u_rd_be16(buf + 0u);
	cc->mapping_ver = buf[2];
	cc->mle = u_rd_be16(buf + 3u);
	cc->mlc = u_rd_be16(buf + 5u);
	if (cc->mle < 0x0fu) cc->mle = 0x0fu;
	if (cc->mlc < 0x01u) cc->mlc = 0x01u;
	if (buf[7] != 0x04u || buf[8] < 6u) {
		return -EINVAL; /* Missing NDEF File Control TLV (0x04) */
	}
	cc->ndef_file_id = u_rd_be16(buf + 9u);
	cc->max_ndef_size = u_rd_be16(buf + 11u);
	cc->read_access = buf[13];
	cc->write_access = buf[14];
	return 0;
}

int
rwnfc_t4t_read_ndef(struct rwnfc_bridge_ctx *b, uint8_t *ndef_out, uint32_t cap,
                    uint32_t *len_out, uint32_t timeout_ms)
{
	if (b == NULL || ndef_out == NULL || len_out == NULL) {
		return -EINVAL;
	}
	*len_out = 0u;
	int rc = rwnfc_t4t_select_ndef_app(b, NULL, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	struct rwnfc_t4t_cc cc;
	rc = rwnfc_t4t_read_cc(b, &cc, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	if (cc.read_access != 0x00u) {
		return -EACCES;
	}
	rc = t4t_select_file(b, cc.ndef_file_id, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	uint8_t nlen_be[2];
	uint32_t got = 0u;
	rc = t4t_read_binary(b, 0u, 2u, nlen_be, &got, timeout_ms);
	if (rc != 0 || got != 2u) {
		return rc != 0 ? rc : -EIO;
	}
	uint32_t nlen = u_rd_be16(nlen_be);
	if (nlen == 0u || nlen > cap || nlen + 2u > cc.max_ndef_size) {
		return nlen == 0u ? -ENODATA : -EMSGSIZE;
	}
	uint32_t done = 0u;
	uint16_t max_chunk = (cc.mle <= 240u) ? cc.mle : 240u;
	while (done < nlen) {
		uint32_t rem = nlen - done;
		uint8_t chunk = (rem > max_chunk) ? (uint8_t)max_chunk : (uint8_t)rem;
		got = 0u;
		rc = t4t_read_binary(b, (uint16_t)(2u + done), chunk, ndef_out + done, &got, timeout_ms);
		if (rc != 0 || got == 0u) {
			return rc != 0 ? rc : -EIO;
		}
		done += got;
	}
	*len_out = nlen;
	return 0;
}

int
rwnfc_t4t_write_ndef(struct rwnfc_bridge_ctx *b, const uint8_t *ndef, uint32_t ndef_len,
                     uint32_t timeout_ms)
{
	if (b == NULL || ndef == NULL || ndef_len == 0u || ndef_len > RWNFC_MAX_NDEF_BUF) {
		return -EINVAL;
	}
	int rc = rwnfc_t4t_select_ndef_app(b, NULL, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	struct rwnfc_t4t_cc cc;
	rc = rwnfc_t4t_read_cc(b, &cc, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	if (cc.write_access != 0x00u) {
		return -EROFS;
	}
	if (ndef_len + 2u > cc.max_ndef_size) {
		return -ENOSPC;
	}
	rc = t4t_select_file(b, cc.ndef_file_id, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	/* Step 1: NFC Forum T4T tear-safe write -- zero NLEN first */
	uint8_t zero_nlen[2] = { 0x00u, 0x00u };
	rc = t4t_update_binary(b, 0u, zero_nlen, 2u, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	/* Step 2: Chunked UPDATE BINARY starting at offset 2 */
	uint32_t done = 0u;
	uint16_t max_chunk = (cc.mlc <= 240u) ? cc.mlc : 240u;
	while (done < ndef_len) {
		uint32_t rem = ndef_len - done;
		uint8_t chunk = (rem > max_chunk) ? (uint8_t)max_chunk : (uint8_t)rem;
		rc = t4t_update_binary(b, (uint16_t)(2u + done), ndef + done, chunk, timeout_ms);
		if (rc != 0) {
			return rc;
		}
		done += chunk;
	}
	/* Step 3: Commit final 2-byte big-endian NLEN */
	uint8_t final_nlen[2];
	u_wr_be16(final_nlen, (uint16_t)ndef_len);
	return t4t_update_binary(b, 0u, final_nlen, 2u, timeout_ms);
}

/* ========================================================================== */
/* NFC Forum Type 2 Tag (T2T — Type-A NTAG21x / Ultralight) NDEF Read & Write */
/* ========================================================================== */

static int
t2t_read_4pages(struct rwnfc_bridge_ctx *b, uint8_t start_page, uint8_t out16[16], uint32_t timeout_ms)
{
	uint8_t cmd[2] = { RWNFC_T2T_CMD_READ, start_page };
	uint8_t rsp[32];
	uint32_t rlen = 0u;
	int rc = rwnfc_nci_data_transceive(b, cmd, sizeof(cmd), rsp, sizeof(rsp), &rlen, timeout_ms);
	if (rc != 0 || rlen < 16u) {
		return rc != 0 ? rc : -EIO;
	}
	/* NCI Frame RF Interface appends 1-byte status (0x00) when rlen == 17 */
	if (rlen >= 17u && rsp[16] != 0x00u) {
		return -EIO;
	}
	memcpy(out16, rsp, 16u);
	return 0;
}

static int
t2t_write_page(struct rwnfc_bridge_ctx *b, uint8_t page, const uint8_t data4[4], uint32_t timeout_ms)
{
	uint8_t cmd[6] = { RWNFC_T2T_CMD_WRITE, page, data4[0], data4[1], data4[2], data4[3] };
	uint8_t rsp[8];
	uint32_t rlen = 0u;
	int rc = rwnfc_nci_data_transceive(b, cmd, sizeof(cmd), rsp, sizeof(rsp), &rlen, timeout_ms);
	if (rc != 0 || rlen < 1u) {
		return rc != 0 ? rc : -EIO;
	}
	if ((rsp[0] & 0x0fu) != RWNFC_T2T_ACK) {
		return -EIO;
	}
	return 0;
}

int
rwnfc_t2t_read_ndef(struct rwnfc_bridge_ctx *b, uint8_t *ndef_out, uint32_t cap,
                    uint32_t *len_out, uint32_t timeout_ms)
{
	if (b == NULL || ndef_out == NULL || len_out == NULL) {
		return -EINVAL;
	}
	*len_out = 0u;
	uint8_t blk0[16];
	int rc = t2t_read_4pages(b, 0u, blk0, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	/* Page 3 (bytes 12..15) is Capability Container (CC): [0xE1, ver, size/8, access] */
	const uint8_t *cc = blk0 + 12u;
	if (cc[0] != 0xe1u) {
		return -ENODATA;
	}
	uint32_t data_bytes = (uint32_t)cc[2] * 8u;
	if (data_bytes < 16u || data_bytes > RWNFC_MAX_NDEF_BUF) {
		data_bytes = (data_bytes > RWNFC_MAX_NDEF_BUF) ? RWNFC_MAX_NDEF_BUF : 48u;
	}

	uint8_t raw[RWNFC_MAX_NDEF_BUF];
	uint32_t pos = 0u;
	uint8_t page = 4u;
	while (pos < data_bytes) {
		uint8_t tmp[16];
		rc = t2t_read_4pages(b, page, tmp, timeout_ms);
		if (rc != 0) {
			break;
		}
		uint32_t cpy = (data_bytes - pos < 16u) ? (data_bytes - pos) : 16u;
		memcpy(raw + pos, tmp, cpy);
		pos += cpy;
		page = (uint8_t)(page + 4u);
	}
	if (pos < 4u) {
		return -EIO;
	}
	/* Extract TLV 0x03 payload */
	uint32_t i = 0u;
	while (i < pos) {
		uint8_t t = raw[i++];
		if (t == 0x00u) continue;
		if (t == 0xfeu) break;
		if (i >= pos) return -EIO;
		uint32_t l = raw[i++];
		if (l == 0xffu) {
			if (i + 2u > pos) return -EIO;
			l = u_rd_be16(raw + i);
			i += 2u;
		}
		if (i + l > pos) return -EIO;
		if (t == 0x03u) {
			if (l > cap) return -EMSGSIZE;
			memcpy(ndef_out, raw + i, l);
			*len_out = l;
			return 0;
		}
		i += l;
	}
	return -ENODATA;
}

int
rwnfc_t2t_write_ndef(struct rwnfc_bridge_ctx *b, const uint8_t *ndef, uint32_t ndef_len,
                     uint32_t timeout_ms)
{
	if (b == NULL || ndef == NULL || ndef_len == 0u || ndef_len > RWNFC_MAX_NDEF_BUF - 8u) {
		return -EINVAL;
	}
	uint8_t blk0[16];
	int rc = t2t_read_4pages(b, 0u, blk0, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	const uint8_t *cc = blk0 + 12u;
	if (cc[0] != 0xe1u) {
		return -ENODEV;
	}
	if ((cc[3] & 0x0fu) != 0x00u) {
		return -EROFS; /* Tag locked / read-only */
	}
	uint32_t capacity = (uint32_t)cc[2] * 8u;
	uint32_t hdr_len = (ndef_len < 0xffu) ? 2u : 4u;
	uint32_t total = hdr_len + ndef_len + 1u; /* + 0xFE terminator */
	if (total > capacity || total > RWNFC_MAX_NDEF_BUF) {
		return -ENOSPC;
	}

	uint8_t tlv[RWNFC_MAX_NDEF_BUF + 4u];
	memset(tlv, 0, sizeof(tlv));
	uint32_t p = 0u;
	tlv[p++] = 0x03u;
	if (ndef_len < 0xffu) {
		tlv[p++] = (uint8_t)ndef_len;
	} else {
		tlv[p++] = 0xffu;
		tlv[p++] = (uint8_t)((ndef_len >> 8) & 0xffu);
		tlv[p++] = (uint8_t)(ndef_len & 0xffu);
	}
	memcpy(tlv + p, ndef, ndef_len);
	p += ndef_len;
	tlv[p++] = 0xfeu;

	uint32_t padded = (p + 3u) & ~3u;
	uint8_t page = 4u;
	for (uint32_t off = 0u; off < padded; off += 4u) {
		rc = t2t_write_page(b, page, tlv + off, timeout_ms);
		if (rc != 0) {
			return rc;
		}
		page++;
	}
	return 0;
}

/* ========================================================================== */
/* NFC Forum Type 3 Tag (T3T — Type-F FeliCa) NDEF Read & Write               */
/* ========================================================================== */

uint16_t
rwnfc_t3t_calc_checksum(const uint8_t aib14[14])
{
	uint32_t sum = 0u;
	for (uint32_t i = 0u; i < 14u; i++) {
		sum += aib14[i];
	}
	return (uint16_t)(sum & 0xffffu);
}

bool
rwnfc_t3t_parse_aib(const uint8_t blk0[16], struct rwnfc_t3t_aib *out)
{
	if (blk0 == NULL || out == NULL) {
		return false;
	}
	uint16_t expected = rwnfc_t3t_calc_checksum(blk0);
	uint16_t stored = u_rd_be16(blk0 + 14u);
	if (expected != stored) {
		return false;
	}
	out->ver = blk0[0];
	out->nbr = blk0[1];
	out->nbw = blk0[2];
	out->nmaxb = u_rd_be16(blk0 + 3u);
	out->writef = blk0[9];
	out->rwflag = blk0[10];
	out->ln = ((uint32_t)blk0[11] << 16) | ((uint32_t)blk0[12] << 8) | (uint32_t)blk0[13];
	out->checksum = stored;
	return (out->nbr > 0u && out->nmaxb > 0u);
}

void
rwnfc_t3t_build_aib(const struct rwnfc_t3t_aib *aib, uint8_t blk0[16])
{
	memset(blk0, 0, 16u);
	blk0[0] = aib->ver;
	blk0[1] = aib->nbr;
	blk0[2] = aib->nbw;
	u_wr_be16(blk0 + 3u, aib->nmaxb);
	blk0[9] = aib->writef;
	blk0[10] = aib->rwflag;
	blk0[11] = (uint8_t)((aib->ln >> 16) & 0xffu);
	blk0[12] = (uint8_t)((aib->ln >> 8) & 0xffu);
	blk0[13] = (uint8_t)(aib->ln & 0xffu);
	uint16_t csum = rwnfc_t3t_calc_checksum(blk0);
	u_wr_be16(blk0 + 14u, csum);
}

static int
t3t_check_blocks(struct rwnfc_bridge_ctx *b, const uint8_t idm[8],
                 uint16_t first_blk, uint8_t num_blks, uint8_t *out, uint32_t timeout_ms)
{
	if (num_blks == 0u || num_blks > 12u) {
		return -EINVAL;
	}
	uint8_t cmd[64];
	uint32_t pos = 0u;
	cmd[pos++] = 0u; /* length byte patched below */
	cmd[pos++] = RWNFC_T3T_CMD_CHECK;
	memcpy(cmd + pos, idm, 8u);
	pos += 8u;
	cmd[pos++] = 1u; /* 1 service */
	cmd[pos++] = (uint8_t)(RWNFC_T3T_SVC_NDEF_RO & 0xffu);
	cmd[pos++] = (uint8_t)((RWNFC_T3T_SVC_NDEF_RO >> 8) & 0xffu);
	cmd[pos++] = num_blks;
	for (uint8_t i = 0u; i < num_blks; i++) {
		uint16_t bn = (uint16_t)(first_blk + i);
		if (bn <= 0xffu) {
			cmd[pos++] = 0x80u; /* 2-byte block list element, service idx 0 */
			cmd[pos++] = (uint8_t)bn;
		} else {
			cmd[pos++] = 0x00u; /* 3-byte block list element */
			cmd[pos++] = (uint8_t)(bn & 0xffu);
			cmd[pos++] = (uint8_t)((bn >> 8) & 0xffu);
		}
	}
	cmd[0] = (uint8_t)pos;

	uint8_t rsp[256];
	uint32_t rlen = 0u;
	int rc = rwnfc_nci_data_transceive(b, cmd, pos, rsp, sizeof(rsp), &rlen, timeout_ms);
	if (rc != 0 || rlen < 13u + (uint32_t)num_blks * 16u) {
		return rc != 0 ? rc : -EIO;
	}
	/* FeliCa Check response: [len][0x07][IDm(8)][SF1][SF2][num_blks][data(num_blks*16)] */
	if (rsp[1] != RWNFC_T3T_RSP_CHECK || memcmp(rsp + 2u, idm, 8u) != 0 ||
	    rsp[10] != 0x00u || rsp[11] != 0x00u || rsp[12] != num_blks) {
		return -EIO;
	}
	memcpy(out, rsp + 13u, (size_t)num_blks * 16u);
	return 0;
}

static int
t3t_update_blocks(struct rwnfc_bridge_ctx *b, const uint8_t idm[8],
                  uint16_t first_blk, uint8_t num_blks, const uint8_t *data, uint32_t timeout_ms)
{
	if (num_blks == 0u || num_blks > 8u) {
		return -EINVAL;
	}
	uint8_t cmd[256];
	uint32_t pos = 0u;
	cmd[pos++] = 0u;
	cmd[pos++] = RWNFC_T3T_CMD_UPDATE;
	memcpy(cmd + pos, idm, 8u);
	pos += 8u;
	cmd[pos++] = 1u; /* 1 service */
	cmd[pos++] = (uint8_t)(RWNFC_T3T_SVC_NDEF_RW & 0xffu);
	cmd[pos++] = (uint8_t)((RWNFC_T3T_SVC_NDEF_RW >> 8) & 0xffu);
	cmd[pos++] = num_blks;
	for (uint8_t i = 0u; i < num_blks; i++) {
		uint16_t bn = (uint16_t)(first_blk + i);
		if (bn <= 0xffu) {
			cmd[pos++] = 0x80u;
			cmd[pos++] = (uint8_t)bn;
		} else {
			cmd[pos++] = 0x00u;
			cmd[pos++] = (uint8_t)(bn & 0xffu);
			cmd[pos++] = (uint8_t)((bn >> 8) & 0xffu);
		}
	}
	memcpy(cmd + pos, data, (size_t)num_blks * 16u);
	pos += (uint32_t)num_blks * 16u;
	cmd[0] = (uint8_t)pos;

	uint8_t rsp[32];
	uint32_t rlen = 0u;
	int rc = rwnfc_nci_data_transceive(b, cmd, pos, rsp, sizeof(rsp), &rlen, timeout_ms);
	if (rc != 0 || rlen < 12u) {
		return rc != 0 ? rc : -EIO;
	}
	if (rsp[1] != RWNFC_T3T_RSP_UPDATE || memcmp(rsp + 2u, idm, 8u) != 0 ||
	    rsp[10] != 0x00u || rsp[11] != 0x00u) {
		return -EIO;
	}
	return 0;
}

int
rwnfc_t3t_read_ndef(struct rwnfc_bridge_ctx *b, const uint8_t idm[8],
                    uint8_t *ndef_out, uint32_t cap, uint32_t *len_out, uint32_t timeout_ms)
{
	if (b == NULL || idm == NULL || ndef_out == NULL || len_out == NULL) {
		return -EINVAL;
	}
	*len_out = 0u;
	uint8_t blk0[16];
	int rc = t3t_check_blocks(b, idm, 0u, 1u, blk0, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	struct rwnfc_t3t_aib aib;
	if (!rwnfc_t3t_parse_aib(blk0, &aib)) {
		return -EILSEQ; /* Corrupt Attribute Information Block checksum */
	}
	if (aib.writef != 0x00u) {
		return -EAGAIN; /* Previous write was torn/incomplete */
	}
	if (aib.ln == 0u) {
		return -ENODATA;
	}
	if (aib.ln > cap || aib.ln > (uint32_t)aib.nmaxb * 16u) {
		return -EMSGSIZE;
	}

	uint32_t total_blks = (aib.ln + 15u) / 16u;
	uint8_t batch = (aib.nbr <= 12u) ? aib.nbr : 12u;
	uint32_t done_bytes = 0u;
	uint16_t cur_blk = 1u;
	while (total_blks > 0u) {
		uint8_t n = (total_blks > batch) ? batch : (uint8_t)total_blks;
		uint8_t tmp[12u * 16u];
		rc = t3t_check_blocks(b, idm, cur_blk, n, tmp, timeout_ms);
		if (rc != 0) {
			return rc;
		}
		uint32_t rem = aib.ln - done_bytes;
		uint32_t cpy = ((uint32_t)n * 16u < rem) ? ((uint32_t)n * 16u) : rem;
		memcpy(ndef_out + done_bytes, tmp, cpy);
		done_bytes += cpy;
		cur_blk = (uint16_t)(cur_blk + n);
		total_blks -= n;
	}
	*len_out = aib.ln;
	return 0;
}

int
rwnfc_t3t_write_ndef(struct rwnfc_bridge_ctx *b, const uint8_t idm[8],
                     const uint8_t *ndef, uint32_t ndef_len, uint32_t timeout_ms)
{
	if (b == NULL || idm == NULL || ndef == NULL || ndef_len == 0u || ndef_len > RWNFC_MAX_NDEF_BUF) {
		return -EINVAL;
	}
	uint8_t blk0[16];
	int rc = t3t_check_blocks(b, idm, 0u, 1u, blk0, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	struct rwnfc_t3t_aib aib;
	if (!rwnfc_t3t_parse_aib(blk0, &aib)) {
		return -EILSEQ;
	}
	if (aib.rwflag != 0x01u || aib.nbw == 0u) {
		return -EROFS;
	}
	uint32_t total_blks = (ndef_len + 15u) / 16u;
	if (total_blks > aib.nmaxb) {
		return -ENOSPC;
	}

	/* Step 1: Set WriteF = 0x0F (NFC Forum T3T write-in-progress guard) */
	aib.writef = 0x0fu;
	rwnfc_t3t_build_aib(&aib, blk0);
	rc = t3t_update_blocks(b, idm, 0u, 1u, blk0, timeout_ms);
	if (rc != 0) {
		return rc;
	}

	/* Step 2: Write padded 16-byte data blocks starting at block 1 */
	uint8_t batch = (aib.nbw <= 8u) ? aib.nbw : 8u;
	uint32_t offset = 0u;
	uint16_t cur_blk = 1u;
	uint32_t rem_blks = total_blks;
	while (rem_blks > 0u) {
		uint8_t n = (rem_blks > batch) ? batch : (uint8_t)rem_blks;
		uint8_t tmp[8u * 16u];
		memset(tmp, 0, sizeof(tmp));
		uint32_t rem_bytes = (offset < ndef_len) ? (ndef_len - offset) : 0u;
		uint32_t cpy = ((uint32_t)n * 16u < rem_bytes) ? ((uint32_t)n * 16u) : rem_bytes;
		if (cpy > 0u) {
			memcpy(tmp, ndef + offset, cpy);
			offset += cpy;
		}
		rc = t3t_update_blocks(b, idm, cur_blk, n, tmp, timeout_ms);
		if (rc != 0) {
			return rc;
		}
		cur_blk = (uint16_t)(cur_blk + n);
		rem_blks -= n;
	}

	/* Step 3: Commit WriteF = 0x00, final 24-bit Ln, and updated 16-bit checksum */
	aib.writef = 0x00u;
	aib.ln = ndef_len;
	rwnfc_t3t_build_aib(&aib, blk0);
	return t3t_update_blocks(b, idm, 0u, 1u, blk0, timeout_ms);
}

/* ========================================================================== */
/* NFC Forum Type 5 Tag (T5T — ISO/IEC 15693-3 / NFC-V) NDEF Read & Write     */
/* ========================================================================== */

static int
t5t_read_block(struct rwnfc_bridge_ctx *b, uint8_t block, uint8_t out4[4], uint32_t timeout_ms)
{
	uint8_t cmd[3] = { RWNFC_T5T_FLAG_HIGH_RATE, RWNFC_T5T_CMD_READ_SINGLE, block };
	uint8_t rsp[16];
	uint32_t rlen = 0u;
	int rc = rwnfc_nci_data_transceive(b, cmd, sizeof(cmd), rsp, sizeof(rsp), &rlen, timeout_ms);
	if (rc != 0 || rlen < 5u) {
		return rc != 0 ? rc : -EIO;
	}
	/* ISO 15693 response flags byte 0: bit 0 = error flag (must be 0). */
	if ((rsp[0] & 0x01u) != 0u) {
		return -EIO;
	}
	/* Optional trailing NCI Frame RF status byte at rsp[5] when rlen >= 6. */
	if (rlen >= 6u && rsp[5] != 0x00u) {
		return -EIO;
	}
	memcpy(out4, rsp + 1u, 4u);
	return 0;
}

static int
t5t_write_block(struct rwnfc_bridge_ctx *b, uint8_t block, const uint8_t data4[4], uint32_t timeout_ms)
{
	uint8_t cmd[7] = {
		RWNFC_T5T_FLAG_HIGH_RATE, RWNFC_T5T_CMD_WRITE_SINGLE, block,
		data4[0], data4[1], data4[2], data4[3]
	};
	uint8_t rsp[8];
	uint32_t rlen = 0u;
	int rc = rwnfc_nci_data_transceive(b, cmd, sizeof(cmd), rsp, sizeof(rsp), &rlen, timeout_ms);
	if (rc != 0 || rlen < 1u) {
		return rc != 0 ? rc : -EIO;
	}
	if ((rsp[0] & 0x01u) != 0u) {
		return -EIO;
	}
	return 0;
}

int
rwnfc_t5t_read_ndef(struct rwnfc_bridge_ctx *b, uint8_t *ndef_out, uint32_t cap,
                    uint32_t *len_out, uint32_t timeout_ms)
{
	if (b == NULL || ndef_out == NULL || len_out == NULL) {
		return -EINVAL;
	}
	*len_out = 0u;
	uint8_t cc[4];
	int rc = t5t_read_block(b, 0u, cc, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	/* NFC Forum T5T CC Block 0: [0]=0xE1 (1-byte addr), [1]=ver+access, [2]=MLEN (x8 B), [3]=feat */
	if (cc[0] != 0xe1u) {
		return -ENODATA;
	}
	if (((cc[1] >> 2) & 0x03u) != 0x00u) {
		return -EACCES;
	}
	uint32_t data_bytes = (uint32_t)cc[2] * 8u;
	if (data_bytes < 4u) {
		return -ENODATA;
	}
	if (data_bytes > RWNFC_MAX_NDEF_BUF) {
		data_bytes = RWNFC_MAX_NDEF_BUF;
	}
	uint32_t max_blks = (data_bytes + 3u) / 4u;
	if (max_blks > 254u) {
		max_blks = 254u;
	}
	uint8_t raw[RWNFC_MAX_NDEF_BUF];
	uint32_t pos = 0u;
	for (uint32_t blk = 1u; blk <= max_blks && pos < data_bytes; blk++) {
		uint8_t tmp[4];
		rc = t5t_read_block(b, (uint8_t)blk, tmp, timeout_ms);
		if (rc != 0) {
			break;
		}
		uint32_t cpy = (data_bytes - pos < 4u) ? (data_bytes - pos) : 4u;
		memcpy(raw + pos, tmp, cpy);
		pos += cpy;
	}
	if (pos < 3u) {
		return -EIO;
	}
	uint32_t i = 0u;
	while (i < pos) {
		uint8_t t = raw[i++];
		if (t == 0x00u) continue;
		if (t == 0xfeu) break;
		if (i >= pos) return -EIO;
		uint32_t l = raw[i++];
		if (l == 0xffu) {
			if (i + 2u > pos) return -EIO;
			l = u_rd_be16(raw + i);
			i += 2u;
		}
		if (i + l > pos) return -EIO;
		if (t == 0x03u) {
			if (l > cap) return -EMSGSIZE;
			memcpy(ndef_out, raw + i, l);
			*len_out = l;
			return 0;
		}
		i += l;
	}
	return -ENODATA;
}

int
rwnfc_t5t_write_ndef(struct rwnfc_bridge_ctx *b, const uint8_t *ndef, uint32_t ndef_len,
                     uint32_t timeout_ms)
{
	if (b == NULL || ndef == NULL || ndef_len == 0u || ndef_len > RWNFC_MAX_NDEF_BUF - 8u) {
		return -EINVAL;
	}
	uint8_t cc[4];
	int rc = t5t_read_block(b, 0u, cc, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	if (cc[0] != 0xe1u) {
		return -ENODEV;
	}
	if ((cc[1] & 0x03u) != 0x00u) {
		return -EROFS; /* T5T write-locked / read-only */
	}
	uint32_t capacity = (uint32_t)cc[2] * 8u;
	uint32_t hdr_len = (ndef_len < 0xffu) ? 2u : 4u;
	uint32_t total = hdr_len + ndef_len + 1u;
	if (total > capacity || total > RWNFC_MAX_NDEF_BUF) {
		return -ENOSPC;
	}

	uint8_t tlv[RWNFC_MAX_NDEF_BUF + 4u];
	memset(tlv, 0, sizeof(tlv));
	uint32_t p = 0u;
	tlv[p++] = 0x03u;
	if (ndef_len < 0xffu) {
		tlv[p++] = (uint8_t)ndef_len;
	} else {
		tlv[p++] = 0xffu;
		tlv[p++] = (uint8_t)((ndef_len >> 8) & 0xffu);
		tlv[p++] = (uint8_t)(ndef_len & 0xffu);
	}
	memcpy(tlv + p, ndef, ndef_len);
	p += ndef_len;
	tlv[p++] = 0xfeu;

	uint32_t padded = (p + 3u) & ~3u;
	if ((padded / 4u) > 254u) {
		return -ENOSPC;
	}
	uint8_t blk = 1u;
	for (uint32_t off = 0u; off < padded; off += 4u) {
		rc = t5t_write_block(b, blk, tlv + off, timeout_ms);
		if (rc != 0) {
			return rc;
		}
		blk++;
	}
	return 0;
}

/* ========================================================================== */
/* Unified Tag NDEF Read / Write Dispatcher (Type-A / Type-B / Type-F / T5T)  */
/* ========================================================================== */

int
rwnfc_tag_read_ndef(struct rwnfc_bridge_ctx *b, const struct rwnfc_tag_info_u *tag,
                    uint8_t *ndef_out, uint32_t cap, uint32_t *len_out, uint32_t timeout_ms)
{
	if (b == NULL || tag == NULL || !tag->valid) {
		return -EINVAL;
	}
	if (tag->rf_protocol == RWNFC_U_PROTO_ISO_DEP &&
	    (tag->rf_tech_mode == RWNFC_U_TECH_A || tag->rf_tech_mode == RWNFC_U_TECH_B)) {
		return rwnfc_t4t_read_ndef(b, ndef_out, cap, len_out, timeout_ms);
	}
	if (tag->rf_protocol == RWNFC_U_PROTO_T2T && tag->rf_tech_mode == RWNFC_U_TECH_A) {
		return rwnfc_t2t_read_ndef(b, ndef_out, cap, len_out, timeout_ms);
	}
	if (tag->rf_protocol == RWNFC_U_PROTO_T3T && tag->rf_tech_mode == RWNFC_U_TECH_F && tag->uid_len >= 8u) {
		return rwnfc_t3t_read_ndef(b, tag->uid, ndef_out, cap, len_out, timeout_ms);
	}
	if (tag->rf_protocol == RWNFC_U_PROTO_T5T && tag->rf_tech_mode == RWNFC_U_TECH_V) {
		return rwnfc_t5t_read_ndef(b, ndef_out, cap, len_out, timeout_ms);
	}
	return -ENOTSUP;
}

int
rwnfc_tag_write_ndef(struct rwnfc_bridge_ctx *b, const struct rwnfc_tag_info_u *tag,
                     const uint8_t *ndef, uint32_t ndef_len, uint32_t timeout_ms)
{
	if (b == NULL || tag == NULL || !tag->valid) {
		return -EINVAL;
	}
	if (tag->rf_protocol == RWNFC_U_PROTO_ISO_DEP &&
	    (tag->rf_tech_mode == RWNFC_U_TECH_A || tag->rf_tech_mode == RWNFC_U_TECH_B)) {
		return rwnfc_t4t_write_ndef(b, ndef, ndef_len, timeout_ms);
	}
	if (tag->rf_protocol == RWNFC_U_PROTO_T2T && tag->rf_tech_mode == RWNFC_U_TECH_A) {
		return rwnfc_t2t_write_ndef(b, ndef, ndef_len, timeout_ms);
	}
	if (tag->rf_protocol == RWNFC_U_PROTO_T3T && tag->rf_tech_mode == RWNFC_U_TECH_F && tag->uid_len >= 8u) {
		return rwnfc_t3t_write_ndef(b, tag->uid, ndef, ndef_len, timeout_ms);
	}
	if (tag->rf_protocol == RWNFC_U_PROTO_T5T && tag->rf_tech_mode == RWNFC_U_TECH_V) {
		return rwnfc_t5t_write_ndef(b, ndef, ndef_len, timeout_ms);
	}
	return -ENOTSUP;
}

/* ========================================================================== */
/* NDEF Record Encoder & Decoder + CoreNFC JSON Formatter                     */
/* ========================================================================== */

int
rwnfc_encode_ndef_uri(const char *uri, uint8_t *out, size_t cap, uint32_t *len_out)
{
	if (uri == NULL || out == NULL || len_out == NULL || uri[0] == '\0') {
		return -EINVAL;
	}
	uint8_t pfx_id = 0u;
	size_t pfx_len = 0u;
	/* Match longest URI prefix (indices 1..6) */
	for (uint8_t i = 1u; i < (uint8_t)(sizeof(ndef_uri_prefixes) / sizeof(ndef_uri_prefixes[0])); i++) {
		size_t pl = strlen(ndef_uri_prefixes[i]);
		if (pl > pfx_len && strncmp(uri, ndef_uri_prefixes[i], pl) == 0) {
			pfx_id = i;
			pfx_len = pl;
		}
	}
	const char *body = uri + pfx_len;
	size_t body_len = strlen(body);
	size_t pay_len = 1u + body_len;
	bool sr = pay_len <= 255u;
	size_t hdr_len = sr ? 4u : 7u; /* flags, tlen, plen(1|4), 'U' */
	if (hdr_len + pay_len > cap) {
		return -EMSGSIZE;
	}
	size_t pos = 0u;
	out[pos++] = sr ? 0xd1u : 0xc1u; /* MB=1, ME=1, SR=(1|0), TNF=1 (Well-Known) */
	out[pos++] = 1u;                 /* Type length */
	if (sr) {
		out[pos++] = (uint8_t)pay_len;
	} else {
		out[pos++] = (uint8_t)((pay_len >> 24) & 0xffu);
		out[pos++] = (uint8_t)((pay_len >> 16) & 0xffu);
		out[pos++] = (uint8_t)((pay_len >> 8) & 0xffu);
		out[pos++] = (uint8_t)(pay_len & 0xffu);
	}
	out[pos++] = 'U';
	out[pos++] = pfx_id;
	memcpy(out + pos, body, body_len);
	pos += body_len;
	*len_out = (uint32_t)pos;
	return 0;
}

int
rwnfc_encode_ndef_text(const char *lang, const char *text, uint8_t *out, size_t cap, uint32_t *len_out)
{
	if (text == NULL || out == NULL || len_out == NULL) {
		return -EINVAL;
	}
	const char *lg = (lang != NULL && lang[0] != '\0') ? lang : "en";
	size_t lg_len = strlen(lg);
	if (lg_len > 63u) {
		return -EINVAL;
	}
	size_t txt_len = strlen(text);
	size_t pay_len = 1u + lg_len + txt_len;
	bool sr = pay_len <= 255u;
	size_t hdr_len = sr ? 4u : 7u;
	if (hdr_len + pay_len > cap) {
		return -EMSGSIZE;
	}
	size_t pos = 0u;
	out[pos++] = sr ? 0xd1u : 0xc1u;
	out[pos++] = 1u;
	if (sr) {
		out[pos++] = (uint8_t)pay_len;
	} else {
		out[pos++] = (uint8_t)((pay_len >> 24) & 0xffu);
		out[pos++] = (uint8_t)((pay_len >> 16) & 0xffu);
		out[pos++] = (uint8_t)((pay_len >> 8) & 0xffu);
		out[pos++] = (uint8_t)(pay_len & 0xffu);
	}
	out[pos++] = 'T';
	out[pos++] = (uint8_t)(lg_len & 0x3fu); /* UTF-8 + lang length */
	memcpy(out + pos, lg, lg_len);
	pos += lg_len;
	memcpy(out + pos, text, txt_len);
	pos += txt_len;
	*len_out = (uint32_t)pos;
	return 0;
}

bool
rwnfc_parse_ndef_tlv(const uint8_t *raw, size_t raw_len, struct rwnfc_ndef_parsed *out)
{
	if (raw == NULL || out == NULL || raw_len < 3u) {
		return false;
	}
	memset(out, 0, sizeof(*out));

	const uint8_t *ndef = raw;
	size_t ndef_len = raw_len;

	/* Scan Type-2 TLV wrapper if present */
	if (raw[0] == 0x00u || raw[0] == 0x01u || raw[0] == 0x02u || raw[0] == 0x03u) {
		size_t pos = 0u;
		bool found = false;
		while (pos < raw_len) {
			uint8_t t = raw[pos++];
			if (t == 0x00u) {
				continue;
			}
			if (t == 0xfeu) {
				break;
			}
			if (pos >= raw_len) {
				return false;
			}
			size_t l = raw[pos++];
			if (l == 0xffu) {
				if (pos + 2u > raw_len) {
					return false;
				}
				l = ((size_t)raw[pos] << 8) | (size_t)raw[pos + 1u];
				pos += 2u;
			}
			if (pos + l > raw_len) {
				return false;
			}
			if (t == 0x03u && l >= 3u) {
				ndef = raw + pos;
				ndef_len = l;
				found = true;
				break;
			}
			pos += l;
		}
		if (!found) {
			return false;
		}
	}

	if (ndef_len < 3u) {
		return false;
	}
	uint8_t flags = ndef[0];
	uint8_t tnf = flags & 0x07u;
	bool sr = (flags & 0x10u) != 0u;
	bool il = (flags & 0x08u) != 0u;
	uint8_t type_len = ndef[1];
	size_t idx = 2u;
	uint32_t payload_len = 0u;

	if (sr) {
		if (idx >= ndef_len) {
			return false;
		}
		payload_len = ndef[idx++];
	} else {
		if (idx + 4u > ndef_len) {
			return false;
		}
		payload_len = ((uint32_t)ndef[idx] << 24) | ((uint32_t)ndef[idx + 1u] << 16) |
		              ((uint32_t)ndef[idx + 2u] << 8) | (uint32_t)ndef[idx + 3u];
		idx += 4u;
	}
	uint8_t id_len = 0u;
	if (il) {
		if (idx >= ndef_len) {
			return false;
		}
		id_len = ndef[idx++];
	}
	if ((size_t)type_len + (size_t)id_len > ndef_len - idx ||
	    (size_t)payload_len > ndef_len - idx - (size_t)type_len - (size_t)id_len) {
		return false;
	}

	const uint8_t *type_ptr = ndef + idx;
	const uint8_t *pay_ptr = ndef + idx + type_len + id_len;
	out->tnf = tnf;
	size_t tcpy = type_len < sizeof(out->type) - 1u ? type_len : sizeof(out->type) - 1u;
	memcpy(out->type, type_ptr, tcpy);
	out->type[tcpy] = '\0';

	if (tnf == 0x01u && type_len == 1u && type_ptr[0] == 'U' && payload_len >= 1u) {
		uint8_t pfx_id = pay_ptr[0];
		const char *pfx = (pfx_id < (sizeof(ndef_uri_prefixes) / sizeof(ndef_uri_prefixes[0]))) ?
		                  ndef_uri_prefixes[pfx_id] : "";
		size_t plen = strlen(pfx);
		size_t body_len = (size_t)(payload_len - 1u);
		if (plen >= sizeof(out->text) - 1u) {
			plen = sizeof(out->text) - 1u;
		}
		memcpy(out->text, pfx, plen);
		size_t rem = sizeof(out->text) - 1u - plen;
		if (body_len > rem) {
			body_len = rem;
		}
		memcpy(out->text + plen, pay_ptr + 1u, body_len);
		out->text[plen + body_len] = '\0';
		out->valid = true;
		return true;
	}
	if (tnf == 0x01u && type_len == 1u && type_ptr[0] == 'T' && payload_len >= 1u) {
		uint8_t lang_len = pay_ptr[0] & 0x3fu;
		if ((uint32_t)(1u + lang_len) <= payload_len) {
			size_t body_len = (size_t)(payload_len - 1u - lang_len);
			if (body_len >= sizeof(out->text)) {
				body_len = sizeof(out->text) - 1u;
			}
			memcpy(out->text, pay_ptr + 1u + lang_len, body_len);
			out->text[body_len] = '\0';
			out->valid = true;
			return true;
		}
	}

	size_t cpy = payload_len < sizeof(out->text) - 1u ? payload_len : sizeof(out->text) - 1u;
	memcpy(out->text, pay_ptr, cpy);
	out->text[cpy] = '\0';
	out->valid = true;
	return true;
}

static void
json_escape_copy(const char *src, char *dst, size_t cap)
{
	if (dst == NULL || cap == 0u) {
		return;
	}
	if (src == NULL) {
		dst[0] = '\0';
		return;
	}
	size_t out = 0u;
	for (size_t i = 0u; src[i] != '\0' && out + 1u < cap; i++) {
		unsigned char ch = (unsigned char)src[i];
		if (ch == '"' || ch == '\\') {
			if (out + 2u >= cap) {
				break;
			}
			dst[out++] = '\\';
			dst[out++] = (char)ch;
		} else if (ch < 0x20u || ch == 0x7fu) {
			if (out + 6u >= cap) {
				break;
			}
			int w = snprintf(dst + out, cap - out, "\\u%04x", (unsigned)ch);
			if (w != 6) {
				break;
			}
			out += 6u;
		} else {
			dst[out++] = (char)ch;
		}
	}
	dst[out] = '\0';
}

int
rwnfc_format_tag_json(const struct rwnfc_tag_info_u *tag, const struct rwnfc_ndef_parsed *ndef,
                      char *dst, size_t cap)
{
	if (tag == NULL || dst == NULL || cap < 64u) {
		return -1;
	}
	char uid_hex[24];
	size_t ulen = tag->uid_len <= 10u ? tag->uid_len : 10u;
	for (size_t i = 0u; i < ulen; i++) {
		snprintf(uid_hex + i * 2u, sizeof(uid_hex) - i * 2u, "%02X", tag->uid[i]);
	}
	uid_hex[ulen * 2u] = '\0';

	const char *tech = "UNKNOWN";
	switch (tag->rf_tech_mode) {
	case RWNFC_U_TECH_A: tech = "NFC-A"; break;
	case RWNFC_U_TECH_B: tech = "NFC-B"; break;
	case RWNFC_U_TECH_F: tech = "NFC-F"; break;
	case RWNFC_U_TECH_V: tech = "NFC-V"; break;
	default: break;
	}

	if (ndef != NULL && ndef->valid) {
		char type_esc[64];
		char text_esc[512];
		json_escape_copy(ndef->type, type_esc, sizeof(type_esc));
		json_escape_copy(ndef->text, text_esc, sizeof(text_esc));
		return snprintf(dst, cap,
		    "{\"seq\":%u,\"uid\":\"%s\",\"tech\":\"%s\",\"proto\":%u,\"sak\":%u,"
		    "\"ndef\":{\"tnf\":%u,\"type\":\"%s\",\"text\":\"%s\"}}\n",
		    tag->seq, uid_hex, tech, tag->rf_protocol, tag->sak,
		    ndef->tnf, type_esc, text_esc);
	}
	return snprintf(dst, cap,
	    "{\"seq\":%u,\"uid\":\"%s\",\"tech\":\"%s\",\"proto\":%u,\"sak\":%u}\n",
	    tag->seq, uid_hex, tech, tag->rf_protocol, tag->sak);
}

static int
hex_nibble_u(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
	return -1;
}

static int
parse_hex_bytes_u(const char *hex, uint8_t *out, size_t cap, uint32_t *len_out)
{
	if (hex == NULL || out == NULL || len_out == NULL) {
		return -EINVAL;
	}
	size_t hlen = strlen(hex);
	if (hlen < 8u || (hlen & 1u) != 0u || (hlen / 2u) > cap) {
		return -EINVAL;
	}
	for (size_t i = 0u; i < hlen; i += 2u) {
		int hi = hex_nibble_u(hex[i]);
		int lo = hex_nibble_u(hex[i + 1u]);
		if (hi < 0 || lo < 0) {
			return -EINVAL;
		}
		out[i / 2u] = (uint8_t)((hi << 4) | lo);
	}
	*len_out = (uint32_t)(hlen / 2u);
	return 0;
}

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

void
rwnfc_serve_init(struct rwnfc_serve_state *sv, uint64_t now_ms,
                 uint64_t client_idle_ms, uint64_t tag_stale_ms, uint64_t daemon_idle_ms)
{
	if (sv == NULL) {
		return;
	}
	memset(sv, 0, sizeof(*sv));
	for (uint32_t i = 0u; i < RWNFC_IPC_MAX_CLIENTS; i++) {
		sv->clients[i].fd = -1;
	}
	sv->last_activity_ms = now_ms;
	sv->client_idle_ms = client_idle_ms ? client_idle_ms : RWNFC_IPC_CLIENT_IDLE_MS;
	sv->tag_stale_ms = tag_stale_ms ? tag_stale_ms : RWNFC_TAG_STALE_MS;
	sv->daemon_idle_ms = daemon_idle_ms;
}

int
rwnfc_serve_accept_slot(struct rwnfc_serve_state *sv, int fd, uint64_t now_ms)
{
	if (sv == NULL) {
		return -EINVAL;
	}
	for (uint32_t i = 0u; i < RWNFC_IPC_MAX_CLIENTS; i++) {
		if (!sv->clients[i].active) {
			sv->clients[i].active = true;
			sv->clients[i].fd = fd;
			sv->clients[i].last_rx_ms = now_ms;
			sv->clients[i].len = 0u;
			sv->clients[i].buf[0] = '\0';
			sv->active_clients++;
			sv->last_activity_ms = now_ms;
			return (int)i;
		}
	}
	sv->busy_rejects++;
	return -EBUSY;
}

void
rwnfc_serve_release_slot(struct rwnfc_serve_state *sv, uint32_t idx)
{
	if (sv == NULL || idx >= RWNFC_IPC_MAX_CLIENTS || !sv->clients[idx].active) {
		return;
	}
	sv->clients[idx].active = false;
	sv->clients[idx].fd = -1;
	sv->clients[idx].len = 0u;
	sv->clients[idx].buf[0] = '\0';
	if (sv->active_clients > 0u) {
		sv->active_clients--;
	}
}

void
rwnfc_serve_on_deactivate(struct rwnfc_serve_state *sv, uint64_t now_ms)
{
	if (sv == NULL) {
		return;
	}
	if (sv->last_tag.valid || sv->last_ndef.valid) {
		sv->tag_cleanups++;
	}
	memset(&sv->last_tag, 0, sizeof(sv->last_tag));
	memset(&sv->last_ndef, 0, sizeof(sv->last_ndef));
	sv->last_tag_ms = 0ULL;
	sv->last_activity_ms = now_ms;
}

void
rwnfc_serve_on_tag_activated(struct rwnfc_serve_state *sv, const struct rwnfc_tag_info_u *tag,
                             const struct rwnfc_ndef_parsed *ndef, uint64_t now_ms)
{
	if (sv == NULL || tag == NULL || !tag->valid) {
		return;
	}
	bool same_uid = sv->last_tag.valid &&
	    sv->last_tag.uid_len == tag->uid_len &&
	    sv->last_tag.rf_protocol == tag->rf_protocol &&
	    memcmp(sv->last_tag.uid, tag->uid, tag->uid_len <= 10u ? tag->uid_len : 10u) == 0;
	if (!same_uid || sv->last_tag.seq != tag->seq) {
		if (sv->last_tag.valid) {
			sv->tag_cleanups++;
		}
		sv->tag_transitions++;
		memset(&sv->last_ndef, 0, sizeof(sv->last_ndef));
	}
	sv->last_tag = *tag;
	if (ndef != NULL && ndef->valid) {
		sv->last_ndef = *ndef;
	}
	sv->last_tag_ms = now_ms;
	sv->last_activity_ms = now_ms;
}

/*
 * Periodic zero-signal housekeeping for --serve:
 *   1. Evicts idle IPC client slots exceeding client_idle_ms (stores closed fds in evicted_fds[]);
 *   2. Evicts stale last_tag/last_ndef exceeding tag_stale_ms so departed cards never linger;
 *   3. Returns true when daemon_idle_ms > 0 and no tag/client activity occurred for daemon_idle_ms.
 */
bool
rwnfc_serve_housekeep(struct rwnfc_serve_state *sv, uint64_t now_ms,
                      int *evicted_fds, uint32_t max_evict, uint32_t *evicted_cnt_out)
{
	if (evicted_cnt_out != NULL) {
		*evicted_cnt_out = 0u;
	}
	if (sv == NULL) {
		return false;
	}
	uint32_t ev = 0u;
	for (uint32_t i = 0u; i < RWNFC_IPC_MAX_CLIENTS; i++) {
		if (!sv->clients[i].active) {
			continue;
		}
		if (now_ms >= sv->clients[i].last_rx_ms &&
		    (now_ms - sv->clients[i].last_rx_ms) >= sv->client_idle_ms) {
			int old_fd = sv->clients[i].fd;
			rwnfc_serve_release_slot(sv, i);
			sv->client_timeouts++;
			if (evicted_fds != NULL && ev < max_evict) {
				evicted_fds[ev++] = old_fd;
			}
		}
	}
	if (evicted_cnt_out != NULL) {
		*evicted_cnt_out = ev;
	}
	if (sv->last_tag.valid && sv->tag_stale_ms > 0ULL &&
	    now_ms >= sv->last_tag_ms && (now_ms - sv->last_tag_ms) >= sv->tag_stale_ms) {
		memset(&sv->last_tag, 0, sizeof(sv->last_tag));
		memset(&sv->last_ndef, 0, sizeof(sv->last_ndef));
		sv->last_tag_ms = 0ULL;
		sv->stale_evictions++;
		sv->tag_cleanups++;
	}
	if (sv->daemon_idle_ms > 0ULL && sv->active_clients == 0u && !sv->last_tag.valid &&
	    now_ms >= sv->last_activity_ms && (now_ms - sv->last_activity_ms) >= sv->daemon_idle_ms) {
		return true;
	}
	return false;
}

/*
 * 23G90 CoreNFC-aligned line-oriented IPC handler (/var/run/redwood_nfc.sock):
 * Bridges CoreNFC Reader Session capabilities (com.apple.nfcd.service.corenfc)
 * while strictly blocking Apple Pay / SEP / Stockholm eSE / EMV AIDs.
 */
int
rwnfc_ipc_handle_line_ex(struct rwnfc_bridge_ctx *b,
                         const struct rwnfc_info_u *info,
                         const struct rwnfc_tag_info_u *last_tag,
                         const struct rwnfc_ndef_parsed *last_ndef,
                         struct rwnfc_serve_state *sv,
                         uint64_t now_ms,
                         const char *line, char *resp, size_t resp_cap)
{
	if (line == NULL || resp == NULL || resp_cap < 64u) {
		return -EINVAL;
	}
	char cmd[640];
	size_t n = strlen(line);
	while (n > 0u && (line[n - 1u] == '\n' || line[n - 1u] == '\r' || line[n - 1u] == ' ')) {
		n--;
	}
	if (n == 0u || n >= sizeof(cmd)) {
		return snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"bad_request\"}\n");
	}
	memcpy(cmd, line, n);
	cmd[n] = '\0';

	if (strcmp(cmd, "PING") == 0) {
		return snprintf(resp, resp_cap,
		    "{\"ok\":true,\"service\":\"com.apple.nfcd.service.corenfc\",\"bridge\":\"redwood-nfcd-bridge\"}\n");
	}
	if (strcmp(cmd, "HWMANAGER") == 0) {
		uint32_t chip = info ? info->chip_type : 0u;
		uint32_t addr = info ? info->i2c_addr : 0u;
		bool avail = (info != NULL && info->nci_ready != 0u);
		const char *state = avail ? "active" :
		    ((info != NULL && info->last_err != 0) ? "absent" : "standby");
		return snprintf(resp, resp_cap,
		    "{\"ok\":true,\"service\":\"com.apple.nfcd.hwmanager\","
		    "\"hwPresent\":%s,\"state\":\"%s\",\"readingAvailable\":%s,"
		    "\"chip\":%u,\"addr\":\"%#x\",\"applePayBlocked\":true}\n",
		    avail ? "true" : "false", state, avail ? "true" : "false", chip, addr);
	}
	if (strcmp(cmd, "STATUS") == 0) {
		uint32_t chip = info ? info->chip_type : 0u;
		uint32_t addr = info ? info->i2c_addr : 0u;
		uint32_t nci  = info ? info->nci_version : 0u;
		uint32_t mfr  = info ? info->mfr_id : 0u;
		bool avail = (info != NULL && info->nci_ready != 0u);
		if (sv != NULL) {
			return snprintf(resp, resp_cap,
			    "{\"ok\":true,\"readingAvailable\":%s,\"chip\":%u,\"addr\":\"%#x\","
			    "\"nci\":\"%#x\",\"mfr\":\"%#x\","
			    "\"techs\":[\"ISO14443A\",\"ISO14443B\",\"FeliCa\",\"ISO15693\"],"
			    "\"applePayBlocked\":true,"
			    "\"clients\":%u,\"busyRejects\":%u,\"clientTimeouts\":%u,"
			    "\"staleEvictions\":%u,\"tagCleanups\":%u}\n",
			    avail ? "true" : "false", chip, addr, nci, mfr,
			    sv->active_clients, sv->busy_rejects, sv->client_timeouts,
			    sv->stale_evictions, sv->tag_cleanups);
		}
		return snprintf(resp, resp_cap,
		    "{\"ok\":true,\"readingAvailable\":%s,\"chip\":%u,\"addr\":\"%#x\","
		    "\"nci\":\"%#x\",\"mfr\":\"%#x\","
		    "\"techs\":[\"ISO14443A\",\"ISO14443B\",\"FeliCa\",\"ISO15693\"],"
		    "\"applePayBlocked\":true}\n",
		    avail ? "true" : "false", chip, addr, nci, mfr);
	}
	if (strcmp(cmd, "DEACTIVATE") == 0) {
		if (sv != NULL) {
			rwnfc_serve_on_deactivate(sv, now_ms);
		}
		return snprintf(resp, resp_cap, "{\"ok\":true,\"deactivated\":true}\n");
	}
	if (strcmp(cmd, "TAG") == 0) {
		if (last_tag == NULL || !last_tag->valid) {
			return snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"no_tag\"}\n");
		}
		return rwnfc_format_tag_json(last_tag, (last_ndef && last_ndef->valid) ? last_ndef : NULL,
		                             resp, resp_cap);
	}
	if (strncmp(cmd, "APDU ", 5u) == 0) {
		if (b == NULL) {
			return snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"no_bridge\"}\n");
		}
		uint8_t abuf[512];
		uint32_t alen = 0u;
		if (parse_hex_bytes_u(cmd + 5u, abuf, sizeof(abuf), &alen) != 0) {
			return snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"bad_hex\"}\n");
		}
		struct rwnfc_apdu_rsp arsp;
		int rc = rwnfc_apdu_transceive(b, abuf, alen, &arsp, 500u);
		if (rc == -EPERM) {
			return snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"blocked_aid\"}\n");
		}
		if (rc != 0) {
			return snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"apdu_err\",\"rc\":%d}\n", rc);
		}
		return snprintf(resp, resp_cap, "{\"ok\":true,\"sw\":\"%02X%02X\",\"len\":%u}\n",
		    arsp.sw1, arsp.sw2, arsp.data_len);
	}
	if (strncmp(cmd, "WRITE_URI ", 10u) == 0 || strncmp(cmd, "WRITE_TEXT ", 11u) == 0) {
		if (b == NULL || last_tag == NULL || !last_tag->valid) {
			return snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"no_tag\"}\n");
		}
		uint8_t enc[RWNFC_MAX_NDEF_BUF];
		uint32_t enc_len = 0u;
		int rc = (cmd[6] == 'U') ?
		    rwnfc_encode_ndef_uri(cmd + 10u, enc, sizeof(enc), &enc_len) :
		    rwnfc_encode_ndef_text("en", cmd + 11u, enc, sizeof(enc), &enc_len);
		if (rc == 0) {
			rc = rwnfc_tag_write_ndef(b, last_tag, enc, enc_len, 500u);
		}
		if (rc != 0) {
			return snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"write_err\",\"rc\":%d}\n", rc);
		}
		return snprintf(resp, resp_cap, "{\"ok\":true,\"written\":%u}\n", enc_len);
	}
	return snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"unknown_cmd\"}\n");
}

int
rwnfc_ipc_handle_line(struct rwnfc_bridge_ctx *b,
                      const struct rwnfc_info_u *info,
                      const struct rwnfc_tag_info_u *last_tag,
                      const struct rwnfc_ndef_parsed *last_ndef,
                      const char *line, char *resp, size_t resp_cap)
{
	return rwnfc_ipc_handle_line_ex(b, info, last_tag, last_ndef, NULL, 0ULL, line, resp, resp_cap);
}

/*
 * Feed raw bytes from a non-blocking IPC client slot into its bounded line buffer.
 * Returns:
 *   0  -> partial line buffered, wait for more bytes;
 *  >0  -> complete line processed, response written into resp (return value = bytes);
 *  -EMSGSIZE -> oversized or NUL-injected flood, caller MUST close & release slot;
 *  -EINVAL   -> invalid slot.
 */
int
rwnfc_serve_feed_client(struct rwnfc_serve_state *sv, uint32_t idx,
                        const uint8_t *chunk, size_t chunk_len, uint64_t now_ms,
                        struct rwnfc_bridge_ctx *b, const struct rwnfc_info_u *info,
                        char *resp, size_t resp_cap)
{
	if (sv == NULL || idx >= RWNFC_IPC_MAX_CLIENTS || !sv->clients[idx].active ||
	    (chunk_len > 0u && chunk == NULL) || resp == NULL || resp_cap < 64u) {
		return -EINVAL;
	}
	struct rwnfc_ipc_client *cl = &sv->clients[idx];
	cl->last_rx_ms = now_ms;
	sv->last_activity_ms = now_ms;

	for (size_t i = 0u; i < chunk_len; i++) {
		if (chunk[i] == 0u) {
			sv->oversize_drops++;
			return -EMSGSIZE;
		}
		if (cl->len >= RWNFC_IPC_LINE_MAX) {
			sv->oversize_drops++;
			return -EMSGSIZE;
		}
		cl->buf[cl->len++] = (char)chunk[i];
		if (chunk[i] == '\n') {
			cl->buf[cl->len] = '\0';
			int rlen = rwnfc_ipc_handle_line_ex(b, info, &sv->last_tag, &sv->last_ndef,
			    sv, now_ms, cl->buf, resp, resp_cap);
			cl->len = 0u;
			cl->buf[0] = '\0';
			return rlen;
		}
	}
	return 0;
}

/*
 * Pure 0.00 Hz idle poll() timeout calculator for --serve-standby / degraded IPC mode
 * (host-testable, FP_ARITH=0): returns -1 (true zero-wake sleep) when no clients,
 * no overall deadline, and no daemon idle-exit timer are armed.
 */
int
rwnfc_standby_poll_timeout_ms(const struct rwnfc_serve_state *sv,
                              uint64_t now_ms, uint64_t deadline_ms)
{
	uint64_t wait_ms = UINT64_MAX;
	if (deadline_ms != 0ULL) {
		uint64_t rem = (deadline_ms > now_ms) ? (deadline_ms - now_ms) : 0ULL;
		if (rem < wait_ms) {
			wait_ms = rem;
		}
	}
	if (sv != NULL) {
		if (sv->active_clients > 0u && sv->client_idle_ms > 0ULL) {
			for (uint32_t i = 0u; i < RWNFC_IPC_MAX_CLIENTS; i++) {
				if (!sv->clients[i].active) {
					continue;
				}
				uint64_t exp = sv->clients[i].last_rx_ms + sv->client_idle_ms;
				uint64_t rem = (exp > now_ms) ? (exp - now_ms) : 0ULL;
				if (rem < wait_ms) {
					wait_ms = rem;
				}
			}
		} else if (sv->daemon_idle_ms > 0ULL) {
			uint64_t exp = sv->last_activity_ms + sv->daemon_idle_ms;
			uint64_t rem = (exp > now_ms) ? (exp - now_ms) : 0ULL;
			if (rem < wait_ms) {
				wait_ms = rem;
			}
		}
	}
	if (wait_ms == UINT64_MAX) {
		return -1;
	}
	if (wait_ms > 60000ULL) {
		wait_ms = 60000ULL;
	}
	return (int)wait_ms;
}

/* ========================================================================== */
/* Production /dev/redwood-nfc CLI & Daemon Entrypoint                        */
/* ========================================================================== */

#ifndef NFCD_BRIDGE_HOST_TEST
static uint64_t
mono_now_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		return 0ULL;
	}
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int
fd_nci_xchg(void *cookie, const uint8_t *tx, uint16_t tx_len,
            uint8_t *rx, uint16_t rx_cap, uint16_t *rx_len, uint32_t timeout_ms)
{
	int fd = *(int *)cookie;
	if (tx_len > RWNFC_NCI_MAX_FRAME) {
		return -EMSGSIZE;
	}
	struct rwnfc_xchg_u x;
	memset(&x, 0, sizeof(x));
	x.tx_len = tx_len;
	x.timeout_ms = timeout_ms;
	memcpy(x.tx, tx, tx_len);
	if (ioctl(fd, RWNFC_IOC_XCHG_NCI, &x) < 0) {
		return -errno;
	}
	if (x.rx_len > rx_cap) {
		return -EMSGSIZE;
	}
	memcpy(rx, x.rx, x.rx_len);
	*rx_len = x.rx_len;
	return 0;
}

static int
fd_nci_recv(void *cookie, uint8_t *rx, uint16_t rx_cap, uint16_t *rx_len, uint32_t timeout_ms)
{
	int fd = *(int *)cookie;
	uint64_t deadline = mono_now_ms() + (timeout_ms ? (uint64_t)timeout_ms : 200ULL);
	for (;;) {
		ssize_t r = read(fd, rx, rx_cap);
		if (r > 0) {
			*rx_len = (uint16_t)r;
			return 0;
		}
		if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
			return -errno;
		}
		if (mono_now_ms() >= deadline) {
			return -ETIMEDOUT;
		}
		usleep(5000);
	}
}

static int
open_ipc_server(const char *path)
{
	int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (sfd < 0) {
		return -1;
	}
	int fl = fcntl(sfd, F_GETFL, 0);
	if (fl >= 0) {
		(void)fcntl(sfd, F_SETFL, fl | O_NONBLOCK);
	}
	(void)unlink(path);
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
	if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(sfd, 4) < 0) {
		close(sfd);
		return -1;
	}
	return sfd;
}

int
main(int argc, char **argv)
{
	bool one_shot_probe = false;
	bool one_shot_probe_ro = false;
	bool do_ndef_read = false;
	bool serve_ipc = false;
	bool serve_standby = false;
	bool allow_standby = false;
	unsigned int timeout_sec = 0u;
	unsigned int idle_timeout_sec = 0u;
	const char *write_uri = NULL;
	const char *write_text = NULL;
	const char *raw_apdu_hex = NULL;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--probe") == 0) {
			one_shot_probe = true;
		} else if (strcmp(argv[i], "--probe-ro") == 0) {
			one_shot_probe_ro = true;
		} else if (strcmp(argv[i], "--read") == 0) {
			do_ndef_read = true;
		} else if (strcmp(argv[i], "--serve") == 0) {
			serve_ipc = true;
		} else if (strcmp(argv[i], "--serve-standby") == 0) {
			serve_ipc = true;
			serve_standby = true;
		} else if (strcmp(argv[i], "--allow-standby") == 0) {
			allow_standby = true;
		} else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
			char *endp = NULL;
			unsigned long v = strtoul(argv[++i], &endp, 10);
			if (endp == NULL || *endp != '\0' || v == 0ul || v > 3600ul) {
				fprintf(stderr, "redwood-nfcd-bridge: invalid --timeout (expect 1..3600 sec)\n");
				return 1;
			}
			timeout_sec = (unsigned int)v;
		} else if (strcmp(argv[i], "--idle-timeout") == 0 && i + 1 < argc) {
			char *endp = NULL;
			unsigned long v = strtoul(argv[++i], &endp, 10);
			if (endp == NULL || *endp != '\0' || v == 0ul || v > 3600ul) {
				fprintf(stderr, "redwood-nfcd-bridge: invalid --idle-timeout (expect 1..3600 sec)\n");
				return 1;
			}
			idle_timeout_sec = (unsigned int)v;
		} else if (strcmp(argv[i], "--write-uri") == 0 && i + 1 < argc) {
			write_uri = argv[++i];
		} else if (strcmp(argv[i], "--write-text") == 0 && i + 1 < argc) {
			write_text = argv[++i];
		} else if (strcmp(argv[i], "--apdu") == 0 && i + 1 < argc) {
			raw_apdu_hex = argv[++i];
		}
	}

	/*
	 * Open non-blocking and drive --timeout with CLOCK_MONOTONIC + usleep():
	 * avoids user-mode signal handlers (immune to arm64e signal trampoline PAC traps),
	 * while default SIG_DFL + kernel rwnfc_close() guarantees RF shutoff & pwr=0 even on SIGKILL.
	 */
	int fd = open(RWNFC_DEV_PATH, O_RDWR | O_NONBLOCK);
	if (fd < 0) {
		fprintf(stderr, "redwood-nfcd-bridge: open %s failed: %s\n", RWNFC_DEV_PATH, strerror(errno));
		return 1;
	}

	if (one_shot_probe_ro) {
		struct rwnfc_probe_ro_u pr;
		memset(&pr, 0, sizeof(pr));
		if (ioctl(fd, RWNFC_IOC_PROBE_RO, &pr) < 0) {
			fprintf(stderr, "redwood-nfcd-bridge: RO probe failed: %s\n", strerror(errno));
			close(fd);
			return 2;
		}
		printf("redwood-nfcd-bridge: ro_probe sda=%u scl=%u ven=%u clkreq=%u irq=%u "
		       "egpio=%#x sn300_ack=%u st21_ack=%u hint=%u i2c_wr=%u\n",
		    pr.sda_level, pr.scl_level, pr.ven_level, pr.clkreq_level, pr.irq_level,
		    pr.egpio_mask, pr.sn300_ack, pr.st21_ack, pr.chip_hint, pr.i2c_writes);
		close(fd);
		return 0;
	}

	struct rwnfc_info_u info;
	memset(&info, 0, sizeof(info));
	bool hw_active = false;
	if (serve_standby) {
		/* Strictly zero GPIO/I2C touches: snapshot standby driver state read-only. */
		(void)ioctl(fd, RWNFC_IOC_GET_INFO, &info);
		hw_active = (info.nci_ready != 0u);
		printf("redwood-nfcd-bridge: standby-ipc mode state=%s chip=%u addr=%#x (0 GPIO/I2C writes)\n",
		    hw_active ? "active" : (info.last_err ? "absent" : "standby"),
		    info.chip_type, info.i2c_addr);
	} else if (ioctl(fd, RWNFC_IOC_NCI_INIT, &info) < 0) {
		int init_err = errno;
		uint32_t off = 0u;
		(void)ioctl(fd, RWNFC_IOC_POWER, &off);
		if (serve_ipc && allow_standby) {
			info.powered = 0u;
			info.nci_ready = 0u;
			info.polling = 0u;
			info.last_err = -init_err;
			serve_standby = true;
			hw_active = false;
			fprintf(stderr, "redwood-nfcd-bridge: NCI init failed (%s); degrading to 0 Hz standby IPC\n",
			    strerror(init_err));
		} else {
			fprintf(stderr, "redwood-nfcd-bridge: NCI init failed: %s (chip=%u addr=%#x)\n",
			    strerror(init_err), info.chip_type, info.i2c_addr);
			close(fd);
			return 2;
		}
	} else {
		hw_active = true;
		printf("redwood-nfcd-bridge: online chip=%u addr=%#x nci=%#x mfr=%#x max_ctrl=%u\n",
		    info.chip_type, info.i2c_addr, info.nci_version, info.mfr_id, info.max_ctrl_payload);
	}
	if (one_shot_probe) {
		uint32_t off = 0u;
		(void)ioctl(fd, RWNFC_IOC_POWER, &off);
		close(fd);
		return 0;
	}

	struct rwnfc_bridge_ops bops = {
		.cookie   = &fd,
		.nci_xchg = fd_nci_xchg,
		.nci_recv = fd_nci_recv,
	};
	struct rwnfc_bridge_ctx bctx;
	rwnfc_bridge_init(&bctx, &bops, info.max_ctrl_payload ? info.max_ctrl_payload : 255u);

	uint32_t en = 1u;
	if (!serve_standby) {
		if (ioctl(fd, RWNFC_IOC_DISCOVER, &en) < 0) {
			fprintf(stderr, "redwood-nfcd-bridge: RF discover failed: %s\n", strerror(errno));
			uint32_t off = 0u;
			(void)ioctl(fd, RWNFC_IOC_POWER, &off);
			close(fd);
			return 3;
		}
	}

	int sfd = serve_ipc ? open_ipc_server(RWNFC_SOCK_PATH) : -1;
	if (serve_standby && sfd < 0) {
		fprintf(stderr, "redwood-nfcd-bridge: failed to bind %s: %s\n", RWNFC_SOCK_PATH, strerror(errno));
		close(fd);
		return 1;
	}
	uint64_t start_ms = mono_now_ms();
	uint64_t deadline_ms = (timeout_sec > 0u) ?
	    (start_ms + (uint64_t)timeout_sec * 1000ULL) : 0ULL;
	bool timed_out = false;
	uint32_t last_seq = 0u;
	struct rwnfc_serve_state sv;
	rwnfc_serve_init(&sv, start_ms, RWNFC_IPC_CLIENT_IDLE_MS, RWNFC_TAG_STALE_MS,
	    (uint64_t)idle_timeout_sec * 1000ULL);

	for (;;) {
		uint64_t now_ms = mono_now_ms();
		if (deadline_ms != 0ULL && now_ms >= deadline_ms) {
			timed_out = true;
			break;
		}
		int evicted[RWNFC_IPC_MAX_CLIENTS];
		uint32_t ev_cnt = 0u;
		bool idle_exit = rwnfc_serve_housekeep(&sv, now_ms, evicted, RWNFC_IPC_MAX_CLIENTS, &ev_cnt);
		for (uint32_t i = 0u; i < ev_cnt; i++) {
			if (evicted[i] >= 0) {
				close(evicted[i]);
			}
		}
		if (idle_exit) {
			break;
		}
		if (sfd >= 0) {
			/* Non-blocking accept with bounded slot backpressure */
			for (uint32_t acc = 0u; acc < 8u; acc++) {
				int cfd = accept(sfd, NULL, NULL);
				if (cfd < 0) {
					break;
				}
				int cfl = fcntl(cfd, F_GETFL, 0);
				if (cfl >= 0) {
					(void)fcntl(cfd, F_SETFL, cfl | O_NONBLOCK);
				}
				int slot = rwnfc_serve_accept_slot(&sv, cfd, now_ms);
				if (slot < 0) {
					static const char busy_msg[] = "{\"ok\":false,\"error\":\"busy\"}\n";
					(void)write(cfd, busy_msg, sizeof(busy_msg) - 1u);
					close(cfd);
				}
			}
			/* Service active non-blocking IPC clients */
			for (uint32_t i = 0u; i < RWNFC_IPC_MAX_CLIENTS; i++) {
				if (!sv.clients[i].active || sv.clients[i].fd < 0) {
					continue;
				}
				uint8_t chunk[256];
				ssize_t n = read(sv.clients[i].fd, chunk, sizeof(chunk));
				if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
					int cfd = sv.clients[i].fd;
					rwnfc_serve_release_slot(&sv, i);
					close(cfd);
					continue;
				}
				if (n > 0) {
					char resp[768];
					int rlen = rwnfc_serve_feed_client(&sv, i, chunk, (size_t)n, now_ms,
					    hw_active ? &bctx : NULL, &info, resp, sizeof(resp));
					if (rlen == -EMSGSIZE) {
						static const char oob_msg[] = "{\"ok\":false,\"error\":\"line_too_long\"}\n";
						int cfd = sv.clients[i].fd;
						(void)write(cfd, oob_msg, sizeof(oob_msg) - 1u);
						rwnfc_serve_release_slot(&sv, i);
						close(cfd);
					} else if (rlen > 0) {
						int cfd = sv.clients[i].fd;
						(void)write(cfd, resp, (size_t)rlen);
						rwnfc_serve_release_slot(&sv, i);
						close(cfd);
					}
				}
			}
		}
		if (serve_standby) {
			/* Strictly 0.00 Hz event-driven sleep on IPC socket only (never touch RF/I2C). */
			struct pollfd pfds[1u + RWNFC_IPC_MAX_CLIENTS];
			nfds_t nf = 0u;
			pfds[nf].fd = sfd;
			pfds[nf].events = POLLIN;
			pfds[nf].revents = 0;
			nf++;
			for (uint32_t i = 0u; i < RWNFC_IPC_MAX_CLIENTS; i++) {
				if (sv.clients[i].active && sv.clients[i].fd >= 0) {
					pfds[nf].fd = sv.clients[i].fd;
					pfds[nf].events = POLLIN;
					pfds[nf].revents = 0;
					nf++;
				}
			}
			int tmo = rwnfc_standby_poll_timeout_ms(&sv, mono_now_ms(), deadline_ms);
			(void)poll(pfds, nf, tmo);
			continue;
		}
		uint8_t frame[RWNFC_NCI_MAX_FRAME];
		ssize_t r = read(fd, frame, sizeof(frame));
		if (r <= 0) {
			if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
				break;
			}
			struct pollfd pfds[2u + RWNFC_IPC_MAX_CLIENTS];
			nfds_t nf = 0u;
			pfds[nf].fd = fd;
			pfds[nf].events = POLLIN;
			pfds[nf].revents = 0;
			nf++;
			if (sfd >= 0) {
				pfds[nf].fd = sfd;
				pfds[nf].events = POLLIN;
				pfds[nf].revents = 0;
				nf++;
				for (uint32_t i = 0u; i < RWNFC_IPC_MAX_CLIENTS; i++) {
					if (sv.clients[i].active && sv.clients[i].fd >= 0) {
						pfds[nf].fd = sv.clients[i].fd;
						pfds[nf].events = POLLIN;
						pfds[nf].revents = 0;
						nf++;
					}
				}
			}
			(void)poll(pfds, nf, 25);
			continue;
		}
		/* Handle RF_DEACTIVATE_NTF (61 06) cleanly so departed tags never linger in IPC cache */
		if (r >= 5 && frame[0] == 0x61u && frame[1] == 0x06u) {
			rwnfc_serve_on_deactivate(&sv, mono_now_ms());
			continue;
		}
		struct rwnfc_tag_info_u tag;
		memset(&tag, 0, sizeof(tag));
		if (ioctl(fd, RWNFC_IOC_GET_TAG, &tag) == 0 && tag.valid && tag.seq != last_seq) {
			last_seq = tag.seq;
			struct rwnfc_ndef_parsed nd;
			memset(&nd, 0, sizeof(nd));

			if (raw_apdu_hex != NULL) {
				uint8_t apdu_buf[512];
				uint32_t apdu_len = 0u;
				struct rwnfc_apdu_rsp arsp;
				if (parse_hex_bytes_u(raw_apdu_hex, apdu_buf, sizeof(apdu_buf), &apdu_len) == 0 &&
				    rwnfc_apdu_transceive(&bctx, apdu_buf, apdu_len, &arsp, 500u) == 0) {
					printf("apdu_sw=%02X%02X len=%u\n", arsp.sw1, arsp.sw2, arsp.data_len);
				}
				break;
			}
			if (write_uri != NULL || write_text != NULL) {
				uint8_t enc[RWNFC_MAX_NDEF_BUF];
				uint32_t enc_len = 0u;
				int wrc = (write_uri != NULL) ?
				          rwnfc_encode_ndef_uri(write_uri, enc, sizeof(enc), &enc_len) :
				          rwnfc_encode_ndef_text("en", write_text, enc, sizeof(enc), &enc_len);
				if (wrc == 0) {
					wrc = rwnfc_tag_write_ndef(&bctx, &tag, enc, enc_len, 500u);
				}
				printf("ndef_write rc=%d len=%u\n", wrc, enc_len);
				break;
			}
			if (do_ndef_read || tag.rf_protocol == RWNFC_U_PROTO_ISO_DEP ||
			    tag.rf_protocol == RWNFC_U_PROTO_T2T || tag.rf_protocol == RWNFC_U_PROTO_T3T ||
			    tag.rf_protocol == RWNFC_U_PROTO_T5T) {
				uint8_t ndef_raw[RWNFC_MAX_NDEF_BUF];
				uint32_t ndef_len = 0u;
				if (rwnfc_tag_read_ndef(&bctx, &tag, ndef_raw, sizeof(ndef_raw), &ndef_len, 500u) == 0) {
					(void)rwnfc_parse_ndef_tlv(ndef_raw, ndef_len, &nd);
				}
			}
			rwnfc_serve_on_tag_activated(&sv, &tag, nd.valid ? &nd : NULL, mono_now_ms());
			char json[512];
			if (rwnfc_format_tag_json(&tag, nd.valid ? &nd : NULL, json, sizeof(json)) > 0) {
				fputs(json, stdout);
				fflush(stdout);
			}
			if (do_ndef_read) {
				break;
			}
		}
	}

	for (uint32_t i = 0u; i < RWNFC_IPC_MAX_CLIENTS; i++) {
		if (sv.clients[i].active && sv.clients[i].fd >= 0) {
			close(sv.clients[i].fd);
			rwnfc_serve_release_slot(&sv, i);
		}
	}
	if (sfd >= 0) {
		close(sfd);
		(void)unlink(RWNFC_SOCK_PATH);
	}
	if (!serve_standby) {
		en = 0u;
		(void)ioctl(fd, RWNFC_IOC_DISCOVER, &en);
		(void)ioctl(fd, RWNFC_IOC_POWER, &en);
	}
	close(fd);
	if (!serve_standby && timed_out && last_seq == 0u) {
		fprintf(stderr, "redwood-nfcd-bridge: timed out after %u s (no tag detected)\n", timeout_sec);
		return 4;
	}
	return 0;
}
#endif /* NFCD_BRIDGE_HOST_TEST */
