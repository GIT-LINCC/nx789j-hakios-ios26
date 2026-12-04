/* SPDX-License-Identifier: MIT */
/*
 * redwood_nfcd_bridge.c -- Userspace NCI 2.0 / CoreNFC Tag Reader Bridge for NX789J iOS 26.
 *
 * Talks to /dev/redwood-nfc (NXP SN300 0x28 / ST ST21NFC 0x08), decodes ISO-14443A/B/F/V
 * tags and NDEF Type-2 / Type-4 records (URI & Text), and publishes structured JSON tag
 * notifications over /var/run/redwood_nfc.sock for CoreNFC reader-session shims.
 *
 * Scope & security boundary: strictly for legitimate CoreNFC tag reading / NDEF / ISO-7816
 * APDU exchange. Never touches, emulates, or bypasses Apple Pay / SEP / Stockholm eSE.
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define RWNFC_DEV_PATH          "/dev/redwood-nfc"
#define RWNFC_SOCK_PATH         "/var/run/redwood_nfc.sock"
#define RWNFC_NCI_MAX_FRAME     258u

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

#define RWNFC_IOC_GET_INFO      _IOR('N', 1, struct rwnfc_info_u)
#define RWNFC_IOC_POWER         _IOW('N', 2, uint32_t)
#define RWNFC_IOC_NCI_INIT      _IOR('N', 3, struct rwnfc_info_u)
#define RWNFC_IOC_DISCOVER      _IOW('N', 4, uint32_t)
#define RWNFC_IOC_XCHG_NCI      _IOWR('N', 5, struct rwnfc_xchg_u)
#define RWNFC_IOC_GET_TAG       _IOR('N', 6, struct rwnfc_tag_info_u)

/* NDEF Well-Known URI Identifier Code prefixes (NFC Forum URI RTD) */
static const char *const ndef_uri_prefixes[] = {
	"",
	"http://www.",
	"https://www.",
	"http://",
	"https://",
	"tel:",
	"mailto:",
};

struct rwnfc_ndef_parsed {
	bool     valid;
	uint8_t  tnf;
	char     type[16];
	char     text[256];
};

/*
 * Parse a single NDEF message from either raw NDEF bytes or Type-2 Tag TLV memory
 * (TLV 0x03 <len> <ndef...> 0xFE).
 */
bool
rwnfc_parse_ndef_tlv(const uint8_t *raw, size_t raw_len, struct rwnfc_ndef_parsed *out)
{
	if (raw == NULL || out == NULL || raw_len < 3u) {
		return false;
	}
	memset(out, 0, sizeof(*out));

	const uint8_t *ndef = raw;
	size_t ndef_len = raw_len;

	/* Scan Type-2 TLV wrapper if present (starts with 0x00 NULL or 0x01 Lock or 0x03 NDEF) */
	if (raw[0] == 0x00u || raw[0] == 0x01u || raw[0] == 0x02u || raw[0] == 0x03u) {
		size_t pos = 0u;
		bool found = false;
		while (pos < raw_len) {
			uint8_t t = raw[pos++];
			if (t == 0x00u) {
				continue; /* NULL TLV */
			}
			if (t == 0xfeu) {
				break; /* Terminator TLV */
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

	/* Decode first NDEF Record */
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
	if (idx + type_len + id_len + payload_len > ndef_len) {
		return false;
	}

	const uint8_t *type_ptr = ndef + idx;
	const uint8_t *pay_ptr = ndef + idx + type_len + id_len;
	out->tnf = tnf;
	size_t tcpy = type_len < sizeof(out->type) - 1u ? type_len : sizeof(out->type) - 1u;
	memcpy(out->type, type_ptr, tcpy);
	out->type[tcpy] = '\0';

	if (tnf == 0x01u && type_len == 1u && type_ptr[0] == 'U' && payload_len >= 1u) {
		/* Well-Known URI Record */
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
		/* Well-Known Text Record: status[0] = (utf16<<7) | lang_len */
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

	/* Generic payload preview */
	size_t cpy = payload_len < sizeof(out->text) - 1u ? payload_len : sizeof(out->text) - 1u;
	memcpy(out->text, pay_ptr, cpy);
	out->text[cpy] = '\0';
	out->valid = true;
	return true;
}

/* Format JSON tag payload for CoreNFC reader shim clients */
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
	case 0x00u: tech = "NFC-A"; break;
	case 0x01u: tech = "NFC-B"; break;
	case 0x02u: tech = "NFC-F"; break;
	case 0x06u: tech = "NFC-V"; break;
	default: break;
	}

	if (ndef != NULL && ndef->valid) {
		return snprintf(dst, cap,
		    "{\"seq\":%u,\"uid\":\"%s\",\"tech\":\"%s\",\"proto\":%u,\"sak\":%u,"
		    "\"ndef\":{\"tnf\":%u,\"type\":\"%s\",\"text\":\"%s\"}}\n",
		    tag->seq, uid_hex, tech, tag->rf_protocol, tag->sak,
		    ndef->tnf, ndef->type, ndef->text);
	}
	return snprintf(dst, cap,
	    "{\"seq\":%u,\"uid\":\"%s\",\"tech\":\"%s\",\"proto\":%u,\"sak\":%u}\n",
	    tag->seq, uid_hex, tech, tag->rf_protocol, tag->sak);
}

#ifndef NFCD_BRIDGE_HOST_TEST
static volatile sig_atomic_t g_quit;

static void
on_sig(int sig)
{
	(void)sig;
	g_quit = 1;
}

int
main(int argc, char **argv)
{
	bool one_shot = (argc > 1 && strcmp(argv[1], "--probe") == 0);
	signal(SIGTERM, on_sig);
	signal(SIGINT, on_sig);

	int fd = open(RWNFC_DEV_PATH, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "redwood-nfcd-bridge: open %s failed: %s\n", RWNFC_DEV_PATH, strerror(errno));
		return 1;
	}

	struct rwnfc_info_u info;
	memset(&info, 0, sizeof(info));
	if (ioctl(fd, RWNFC_IOC_NCI_INIT, &info) < 0) {
		fprintf(stderr, "redwood-nfcd-bridge: NCI init failed: %s (chip=%u addr=%#x)\n",
		    strerror(errno), info.chip_type, info.i2c_addr);
		close(fd);
		return 2;
	}
	printf("redwood-nfcd-bridge: online chip=%u addr=%#x nci=%#x mfr=%#x max_ctrl=%u\n",
	    info.chip_type, info.i2c_addr, info.nci_version, info.mfr_id, info.max_ctrl_payload);
	if (one_shot) {
		close(fd);
		return 0;
	}

	uint32_t en = 1u;
	if (ioctl(fd, RWNFC_IOC_DISCOVER, &en) < 0) {
		fprintf(stderr, "redwood-nfcd-bridge: RF discover failed: %s\n", strerror(errno));
		close(fd);
		return 3;
	}

	uint32_t last_seq = 0u;
	while (!g_quit) {
		uint8_t frame[RWNFC_NCI_MAX_FRAME];
		ssize_t r = read(fd, frame, sizeof(frame));
		if (r <= 0) {
			usleep(50000);
			continue;
		}
		struct rwnfc_tag_info_u tag;
		memset(&tag, 0, sizeof(tag));
		if (ioctl(fd, RWNFC_IOC_GET_TAG, &tag) == 0 && tag.valid && tag.seq != last_seq) {
			last_seq = tag.seq;
			char json[512];
			if (rwnfc_format_tag_json(&tag, NULL, json, sizeof(json)) > 0) {
				fputs(json, stdout);
				fflush(stdout);
			}
		}
	}

	en = 0u;
	(void)ioctl(fd, RWNFC_IOC_DISCOVER, &en);
	close(fd);
	return 0;
}
#endif /* NFCD_BRIDGE_HOST_TEST */
