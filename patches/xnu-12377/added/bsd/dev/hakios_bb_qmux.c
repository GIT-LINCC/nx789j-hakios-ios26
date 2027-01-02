/*
 * hakios_bb_qmux.c — Pure-C iOS 26.6.2 (23G90) CommCenter / Mav25 virtual baseband protocol engine
 *
 * Implements (with zero IOKit dependencies, zero dynamic allocations, zero floating point):
 *   1. AppleBasebandPCIInterface 18-channel metadata table (libPCITransport parity).
 *   2. AppleBaseband control selector state machine (selectors 0..50, 23G90 parity).
 *   3. PBL BHI register emulation (unfused 48B zero PK hash, Mav25 HW ID, pseudo serial) +
 *      Sahara device-end state machine (mode=0/1 bypassing Maverick 0x100, command mode=3).
 *   4. QMUX <-> QRTR protocol bridge:
 *      - CTL (svc 0x00): GetVersionInfo, GetClientId (>=64 slots), ReleaseClientId,
 *        RevokeClientId IND, SetDataFormat, Sync REQ/IND, Set/ConfigPowerSaveMode.
 *      - Apple private services: BSP (0xe2), AUDIO (0xe1), MAVIMS (0xe6), and
 *        NOT_SUPPORTED guards for 0xe3..0xe5, 0xe7..0xed, MS (0x52).
 *      - Factory modem protection: PDC 0x0027 ActivateConfig blocked; MFSE/COEX guarded.
 *      - Standard-service Apple Msg ID interception (NAS, WDS incl. 0x00cd & 0x00c7->0x0028,
 *        UIM incl. 0x006e -> M2 0x0038 hook, DSD, VOICE).
 *      - Outbound Apple >=0x80 TLV whitelist stripping with SDU length recalculation.
 *      - Outbound WDS BindMuxDataPort (0x00a2) & BindDataPort (0x0089) IPA endpoint rewrite.
 *      - Passive reading-order BCD EF_ICCID / EF_IMSI capture for BSP 0xb00c (zero plaintext logs).
 */

#include <string.h>
#include <sys/hakios_bb_bridge.h>
#ifdef KERNEL
#include <libkern/libkern.h>
#include <sys/sysctl.h>
#else
#include <stdio.h>
#endif

/* ---- Little-endian helpers ---- */

static inline uint16_t
bb_rd16(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t
bb_rd32(const uint8_t *p)
{
	return (uint32_t)p[0] |
	    ((uint32_t)p[1] << 8) |
	    ((uint32_t)p[2] << 16) |
	    ((uint32_t)p[3] << 24);
}

static inline void
bb_wr16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xFFU);
	p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline void
bb_wr32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xFFU);
	p[1] = (uint8_t)((v >> 8) & 0xFFU);
	p[2] = (uint8_t)((v >> 16) & 0xFFU);
	p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/* =========================================================================
 * 1. 18-channel AppleBasebandPCIInterface descriptor table
 * ========================================================================= */

static const struct hakios_bb_channel_desc k_bb_channels[HAKIOS_BB_CH_COUNT] = {
	[HAKIOS_BB_CH_PBL]              = {  0U, "pbl" },
	[HAKIOS_BB_CH_SAHARA]           = {  1U, "sahara" },
	[HAKIOS_BB_CH_DIAG]             = {  2U, "diag" },
	[HAKIOS_BB_CH_REFS]             = {  3U, "refs" },
	[HAKIOS_BB_CH_QMUX1]            = {  4U, "qmux1" },
	[HAKIOS_BB_CH_QMUX2]            = {  5U, "qmux2" },
	[HAKIOS_BB_CH_ROM]              = {  6U, "rom" },
	[HAKIOS_BB_CH_BOOT]             = {  7U, "boot" },
	[HAKIOS_BB_CH_ARI]              = {  8U, "ari" },
	[HAKIOS_BB_CH_TRACE]            = {  9U, "trace" },
	[HAKIOS_BB_CH_AT]               = { 10U, "at" },
	[HAKIOS_BB_CH_DPL]              = { 11U, "dpl" },
	[HAKIOS_BB_CH_MEDIACTL]         = { 12U, "mediactl" },
	[HAKIOS_BB_CH_VCOM]             = { 13U, "vcom" },
	[HAKIOS_BB_CH_GNSS]             = { 14U, "gnss" },
	[HAKIOS_BB_CH_QDSS]             = { 15U, "qdss" },
	[HAKIOS_BB_CH_VIRTUAL_TIMESYNC] = { 17U, "virtual_timesync" },
	[HAKIOS_BB_CH_BOOT_LOGGER]      = { 20U, "boot_logger" },
};

const struct hakios_bb_channel_desc *
hakios_bb_channel_info(uint32_t ch_idx)
{
	if (ch_idx >= (uint32_t)HAKIOS_BB_CH_COUNT) {
		return NULL;
	}
	return &k_bb_channels[ch_idx];
}

int
hakios_bb_channel_find_by_name(const char *protocol)
{
	if (protocol == NULL) {
		return -1;
	}
	for (uint32_t i = 0U; i < (uint32_t)HAKIOS_BB_CH_COUNT; i++) {
		if (strcmp(k_bb_channels[i].protocol, protocol) == 0) {
			return (int)i;
		}
	}
	return -1;
}

/* =========================================================================
 * 2. AppleBaseband control selector state machine (selectors 0..50)
 * ========================================================================= */

void
hakios_bb_ctrl_init(struct hakios_bb_ctrl_state *st)
{
	if (st == NULL) {
		return;
	}
	memset(st, 0, sizeof(*st));
	st->powered = 1U;
	st->in_reset = 0U;
}

int
hakios_bb_ctrl_call(struct hakios_bb_ctrl_state *st, uint32_t selector,
    const uint64_t *in, uint32_t nin, uint64_t *out, uint32_t *nout)
{
	uint32_t room;

	if (st == NULL || nout == NULL) {
		return HAKIOS_BB_CTRL_BAD_ARG;
	}
	room = *nout;
	*nout = 0U;
	st->calls++;

	if ((nin > 0U && in == NULL) || (room > 0U && out == NULL)) {
		return HAKIOS_BB_CTRL_BAD_ARG;
	}

#define CTRL_NEED(req_in, req_out) \
	do { \
		if (nin < (req_in) || room < (req_out)) { \
			return HAKIOS_BB_CTRL_BAD_ARG; \
		} \
	} while (0)
#define CTRL_PUT(val) \
	do { \
		out[(*nout)++] = (uint64_t)(val); \
	} while (0)

	switch (selector) {
	case HAKIOS_BB_SEL_RESET_MODEM:
		CTRL_NEED(1U, 0U);
		st->resets++;
		return HAKIOS_BB_CTRL_OK;

	case HAKIOS_BB_SEL_POWER:
		CTRL_NEED(1U, 0U);
		st->powered = (in[0] != 0ULL) ? 1U : 0U;
		return HAKIOS_BB_CTRL_OK;

	case HAKIOS_BB_SEL_MUX:
		CTRL_NEED(1U, 0U);
		st->mux = (in[0] != 0ULL) ? 1U : 0U;
		return HAKIOS_BB_CTRL_OK;

	case HAKIOS_BB_SEL_GET_RESET:
		CTRL_NEED(0U, 1U);
		CTRL_PUT(st->in_reset ? 1ULL : 0ULL);
		return HAKIOS_BB_CTRL_OK;

	case HAKIOS_BB_SEL_POWERCYCLE:
		st->resets++;
		st->powered = 1U;
		return HAKIOS_BB_CTRL_OK;

	case HAKIOS_BB_SEL_VBUS:
		CTRL_NEED(1U, 0U);
		st->vbus = (in[0] != 0ULL) ? 1U : 0U;
		return HAKIOS_BB_CTRL_OK;

	case HAKIOS_BB_SEL_GET_PMU_EXTON:
		CTRL_NEED(0U, 1U);
		CTRL_PUT(st->powered);
		return HAKIOS_BB_CTRL_OK;

	case HAKIOS_BB_SEL_SELF_IDENTIFY:
	case HAKIOS_BB_SEL_POWER_UNBLOCK:
	case HAKIOS_BB_SEL_THERMAL_DATA:
	case HAKIOS_BB_SEL_ADD_FREQ_LIST:
	case HAKIOS_BB_SEL_ADD_FREQ_LIST_EXT:
	case HAKIOS_BB_SEL_CLEAR_FREQ_LIST:
	case HAKIOS_BB_SEL_REMOVE_FREQ_LIST:
	case HAKIOS_BB_SEL_REMOVE_FREQ_EXT:
	case HAKIOS_BB_SEL_RESET_SPMI:
	case HAKIOS_BB_SEL_GNSS_TRIGGER:
		return HAKIOS_BB_CTRL_OK;

	case HAKIOS_BB_SEL_GET_DIAG_READY:
	case HAKIOS_BB_SEL_GET_EFS_ERASE_DONE:
	case HAKIOS_BB_SEL_GET_RESET_REQ:
	case HAKIOS_BB_SEL_GET_COREDUMP_READY:
		CTRL_NEED(0U, 1U);
		CTRL_PUT(0ULL);
		return HAKIOS_BB_CTRL_OK;

	case HAKIOS_BB_SEL_COREDUMP_GPIO:
		CTRL_NEED(1U, 0U);
		st->coredump_gpio = (in[0] != 0ULL) ? 1U : 0U;
		return HAKIOS_BB_CTRL_OK;

	case HAKIOS_BB_SEL_TIMESYNC:
	case HAKIOS_BB_SEL_GET_PPM_REPORT:
		if (room >= 1U) {
			CTRL_PUT(0ULL);
		}
		return HAKIOS_BB_CTRL_OK;

	case HAKIOS_BB_SEL_SET_MGR_STATE:
		CTRL_NEED(1U, 0U);
		st->manager_state = in[0];
		return HAKIOS_BB_CTRL_OK;

	case HAKIOS_BB_SEL_GET_MGR_STATE:
		CTRL_NEED(0U, 1U);
		CTRL_PUT(st->manager_state);
		return HAKIOS_BB_CTRL_OK;

	case HAKIOS_BB_SEL_CHARGER_DESENSE:
		CTRL_NEED(1U, 0U);
		st->desense = (in[0] != 0ULL) ? 1U : 0U;
		return HAKIOS_BB_CTRL_OK;

	case HAKIOS_BB_SEL_GET_BB_STATE:
		CTRL_NEED(0U, 1U);
		CTRL_PUT(st->baseband_state);
		return HAKIOS_BB_CTRL_OK;

	case HAKIOS_BB_SEL_SET_BB_STATE:
		CTRL_NEED(1U, 0U);
		st->baseband_state = in[0];
		return HAKIOS_BB_CTRL_OK;

	case HAKIOS_BB_SEL_GET_PROPERTY: {
		CTRL_NEED(1U, 1U);
		uint64_t val = 0ULL;
		for (uint32_t i = 0U; i < st->prop_count; i++) {
			if (st->prop_key[i] == in[0]) {
				val = st->prop_val[i];
				break;
			}
		}
		CTRL_PUT(val);
		return HAKIOS_BB_CTRL_OK;
	}

	case HAKIOS_BB_SEL_SET_PROPERTY: {
		CTRL_NEED(2U, 0U);
		for (uint32_t i = 0U; i < st->prop_count; i++) {
			if (st->prop_key[i] == in[0]) {
				st->prop_val[i] = in[1];
				return HAKIOS_BB_CTRL_OK;
			}
		}
		if (st->prop_count >= HAKIOS_BB_CTRL_MAX_PROPS) {
			return HAKIOS_BB_CTRL_BAD_ARG;
		}
		st->prop_key[st->prop_count] = in[0];
		st->prop_val[st->prop_count] = in[1];
		st->prop_count++;
		return HAKIOS_BB_CTRL_OK;
	}

	case HAKIOS_BB_SEL_SET_CPMS_POLICY:
		CTRL_NEED(1U, 0U);
		st->cpms_budget_policy = in[0];
		return HAKIOS_BB_CTRL_OK;

	case HAKIOS_BB_SEL_GET_CPMS_POLICY:
		CTRL_NEED(0U, 1U);
		CTRL_PUT(st->cpms_budget_policy);
		return HAKIOS_BB_CTRL_OK;

	default:
		st->unsupported++;
		st->last_unsupported = selector;
		return HAKIOS_BB_CTRL_UNSUPPORTED;
	}

#undef CTRL_NEED
#undef CTRL_PUT
}

/* =========================================================================
 * 3. PBL BHI registers & Sahara device-end state machine (Route B)
 * ========================================================================= */

void
hakios_bb_bhi_read_reg(uint32_t reg, uint8_t *out, uint32_t size)
{
	if (out == NULL || size == 0U) {
		return;
	}
	/* All bytes default to zero (including reg 4: 48-byte all-zero unfused PK hash). */
	memset(out, 0, size);
	if (reg == 0U) {
		/* reg 0: 4-byte synthetic serial number */
		if (size >= 4U) {
			bb_wr32(out, HAKIOS_BB_MAV25_PSEUDO_SERIAL);
		}
	} else if (reg == 3U) {
		/* reg 3: 24-byte MSM HW ID with Mav25 chip ID 0x001F30E1 at offset 4 */
		if (size >= 8U) {
			bb_wr32(out + 4U, HAKIOS_BB_MAV25_CHIP_ID);
		}
	}
	/* reg 4 (48B unfused PK hash) and all other registers stay all-zero */
}

static uint8_t *
sahara_emit(struct hakios_bb_sahara_out *out, uint32_t cmd, uint32_t len)
{
	if (out == NULL || out->count >= HAKIOS_BB_SAHARA_MAX_OUT || len > HAKIOS_BB_SAHARA_PKT_MAX) {
		return NULL;
	}
	uint8_t *p = out->pkt[out->count];
	memset(p, 0, HAKIOS_BB_SAHARA_PKT_MAX);
	bb_wr32(p, cmd);
	bb_wr32(p + 4U, len);
	out->len[out->count++] = len;
	return p;
}

static void
sahara_emit_hello(struct hakios_bb_sahara_out *out, uint32_t mode)
{
	uint8_t *p = sahara_emit(out, HAKIOS_BB_SAHARA_CMD_HELLO, 0x30U);
	if (p == NULL) {
		return;
	}
	bb_wr32(p + 8U,  2U);      /* Sahara protocol version 2 */
	bb_wr32(p + 12U, 1U);      /* compatible version 1 */
	bb_wr32(p + 16U, 0x400U);  /* max command packet size */
	bb_wr32(p + 20U, mode);    /* 0 = IMAGE_TX_PENDING (bypasses Maverick 0x100) */
}

void
hakios_bb_sahara_init(struct hakios_bb_sahara_state *st, uint32_t image_id)
{
	if (st == NULL) {
		return;
	}
	memset(st, 0, sizeof(*st));
	st->phase = HAKIOS_BB_SAHARA_IDLE;
	st->image_id = (image_id != 0U) ? image_id : 0x15U;
	st->bootstage = HAKIOS_BB_EXEC_PBL;
}

void
hakios_bb_sahara_start(struct hakios_bb_sahara_state *st, struct hakios_bb_sahara_out *out)
{
	if (out != NULL) {
		out->count = 0U;
	}
	if (st == NULL) {
		return;
	}
	st->phase = HAKIOS_BB_SAHARA_WAIT_HELLO_RESP;
	st->bootstage = HAKIOS_BB_EXEC_SBL;
	sahara_emit_hello(out, HAKIOS_BB_SAHARA_MODE_IMG_PENDING);
}

static uint32_t
sahara_exec_len(uint32_t arg)
{
	if (arg == HAKIOS_BB_SAHARA_EXEC_HW_ID) {
		return 8U;
	}
	if (arg == HAKIOS_BB_SAHARA_EXEC_SERIAL) {
		return 4U;
	}
	return 0U;
}

uint32_t
hakios_bb_sahara_rx(struct hakios_bb_sahara_state *st, const uint8_t *in, uint32_t len,
    struct hakios_bb_sahara_out *out)
{
	if (out != NULL) {
		out->count = 0U;
	}
	if (st == NULL || in == NULL || len < 8U) {
		if (st != NULL) {
			st->phase = HAKIOS_BB_SAHARA_FAILED;
		}
		return len;
	}
	uint32_t cmd = bb_rd32(in);
	uint32_t pkt_len = bb_rd32(in + 4U);
	st->last_cmd = cmd;
	if (pkt_len < 8U || pkt_len > len) {
		st->phase = HAKIOS_BB_SAHARA_FAILED;
		return len;
	}

	if (cmd == HAKIOS_BB_SAHARA_CMD_RESET) {
		(void)sahara_emit(out, HAKIOS_BB_SAHARA_CMD_RESET_RESP, 8U);
		st->phase = HAKIOS_BB_SAHARA_IDLE;
		st->bootstage = HAKIOS_BB_EXEC_PBL;
		return pkt_len;
	}

	if (st->phase == HAKIOS_BB_SAHARA_WAIT_HELLO_RESP &&
	    cmd == HAKIOS_BB_SAHARA_CMD_HELLO_RESP && pkt_len >= 0x18U) {
		st->host_status = bb_rd32(in + 16U);
		st->host_mode = bb_rd32(in + 20U);
		if (st->host_status != 0U) {
			st->phase = HAKIOS_BB_SAHARA_FAILED;
			return pkt_len;
		}
		if (st->host_mode == HAKIOS_BB_SAHARA_MODE_COMMAND) {
			(void)sahara_emit(out, HAKIOS_BB_SAHARA_CMD_READY, 8U);
			st->phase = HAKIOS_BB_SAHARA_COMMAND;
			return pkt_len;
		}
		if (st->host_mode == HAKIOS_BB_SAHARA_MODE_IMG_PENDING ||
		    st->host_mode == HAKIOS_BB_SAHARA_MODE_IMG_COMPLETE) {
			uint8_t *p = sahara_emit(out, HAKIOS_BB_SAHARA_CMD_END_IMAGE_TX, 0x10U);
			if (p != NULL) {
				bb_wr32(p + 8U, st->image_id);
				bb_wr32(p + 12U, 0U); /* status = SAHARA_STATUS_SUCCESS */
			}
			st->phase = HAKIOS_BB_SAHARA_WAIT_DONE;
			return pkt_len;
		}
		st->phase = HAKIOS_BB_SAHARA_FAILED;
		return pkt_len;
	}

	if (st->phase == HAKIOS_BB_SAHARA_COMMAND && pkt_len >= 0x0CU) {
		uint32_t arg = bb_rd32(in + 8U);
		if (cmd == HAKIOS_BB_SAHARA_CMD_EXECUTE) {
			uint8_t *p = sahara_emit(out, HAKIOS_BB_SAHARA_CMD_EXECUTE_RESP, 0x10U);
			if (p != NULL) {
				bb_wr32(p + 8U, arg);
				bb_wr32(p + 12U, sahara_exec_len(arg));
			}
			st->executes++;
			return pkt_len;
		}
		if (cmd == HAKIOS_BB_SAHARA_CMD_EXECUTE_DATA) {
			uint32_t dlen = sahara_exec_len(arg);
			if (dlen > 0U && out != NULL && out->count < HAKIOS_BB_SAHARA_MAX_OUT) {
				uint8_t *p = out->pkt[out->count];
				memset(p, 0, HAKIOS_BB_SAHARA_PKT_MAX);
				if (arg == HAKIOS_BB_SAHARA_EXEC_HW_ID) {
					bb_wr32(p + 4U, HAKIOS_BB_MAV25_CHIP_ID);
				} else if (arg == HAKIOS_BB_SAHARA_EXEC_SERIAL) {
					bb_wr32(p, HAKIOS_BB_MAV25_PSEUDO_SERIAL);
				}
				out->len[out->count++] = dlen;
			}
			return pkt_len;
		}
		if (cmd == HAKIOS_BB_SAHARA_CMD_SWITCH_MODE) {
			/* Never enter Maverick 0x100 mode; advertise mode=0 image pending. */
			uint32_t next_mode = (arg == HAKIOS_BB_SAHARA_MODE_COMMAND) ?
			    HAKIOS_BB_SAHARA_MODE_COMMAND : HAKIOS_BB_SAHARA_MODE_IMG_PENDING;
			sahara_emit_hello(out, next_mode);
			st->phase = HAKIOS_BB_SAHARA_WAIT_HELLO_RESP;
			return pkt_len;
		}
	}

	if (st->phase == HAKIOS_BB_SAHARA_WAIT_DONE && cmd == HAKIOS_BB_SAHARA_CMD_DONE) {
		uint8_t *p = sahara_emit(out, HAKIOS_BB_SAHARA_CMD_DONE_RESP, 0x0CU);
		if (p != NULL) {
			/* Sahara DONE_RESP status=1 (ETLSAHModeComplete: all images complete) */
			bb_wr32(p + 8U, HAKIOS_BB_SAHARA_MODE_IMG_COMPLETE);
		}
		st->phase = HAKIOS_BB_SAHARA_FINISHED;
		st->bootstage = HAKIOS_BB_EXEC_AMSS;
		st->completed_sessions++;
		return pkt_len;
	}

	st->phase = HAKIOS_BB_SAHARA_FAILED;
	return pkt_len;
}

/* =========================================================================
 * 4. QMUX <-> QRTR protocol engine, Apple private & vendor filtering
 * ========================================================================= */

bool
hakios_bb_is_local_service(uint32_t service)
{
	if (service >= 0xE1U && service <= 0xEDU) {
		return true;
	}
	if (service == HAKIOS_BB_SVC_MS ||
	    service == HAKIOS_BB_SVC_COEX ||
	    service == HAKIOS_BB_SVC_MFSE) {
		return true;
	}
	return false;
}

static bool
qmi_tlv_stream_valid(const uint8_t *tlvs, uint32_t len)
{
	uint32_t pos = 0U;
	while (pos < len) {
		if (len - pos < 3U) {
			return false;
		}
		uint16_t vlen = bb_rd16(tlvs + pos + 1U);
		if ((uint32_t)vlen > len - pos - 3U) {
			return false;
		}
		pos += 3U + (uint32_t)vlen;
	}
	return true;
}

static const uint8_t *
qmi_tlv_find(const uint8_t *tlvs, uint32_t len, uint8_t type, uint16_t *out_len)
{
	uint32_t pos = 0U;
	while (pos + 3U <= len) {
		uint8_t t = tlvs[pos];
		uint16_t l = bb_rd16(tlvs + pos + 1U);
		if ((uint32_t)l > len - pos - 3U) {
			return NULL;
		}
		if (t == type) {
			if (out_len != NULL) {
				*out_len = l;
			}
			return tlvs + pos + 3U;
		}
		pos += 3U + (uint32_t)l;
	}
	return NULL;
}

static uint32_t
qmi_tlv_put(uint8_t *dst, uint32_t room, uint8_t type, const void *val, uint16_t len)
{
	if (room < 3U + (uint32_t)len) {
		return 0U;
	}
	dst[0] = type;
	bb_wr16(dst + 1U, len);
	if (len > 0U && val != NULL) {
		memcpy(dst + 3U, val, len);
	}
	return 3U + (uint32_t)len;
}

static uint32_t
qmi_tlv_put_result(uint8_t *dst, uint32_t room, uint16_t qmi_err)
{
	uint8_t v[4];
	bb_wr16(v, (qmi_err != 0U) ? 1U : 0U);
	bb_wr16(v + 2U, qmi_err);
	return qmi_tlv_put(dst, room, 0x02U, v, 4U);
}

static void
qmux_write_hdr(uint8_t *out, uint32_t sdu_len, uint8_t service, uint8_t cid)
{
	out[0] = HAKIOS_BB_QMUX_IF_TYPE;
	bb_wr16(out + 1U, (uint16_t)((HAKIOS_BB_QMUX_HDR_LEN - 1U) + sdu_len));
	out[3] = HAKIOS_BB_QMUX_FLAG_SVC;
	out[4] = service;
	out[5] = cid;
}

static uint32_t
qmux_build_sdu_frame(uint8_t qmi_flag, uint16_t txn, uint16_t msg_id,
    uint8_t service, uint8_t cid, uint16_t qmi_err,
    const uint8_t *extra_tlvs, uint32_t extra_len, uint8_t *out, uint32_t room)
{
	uint32_t res_len = (qmi_flag == HAKIOS_BB_QMI_FLAG_RESP) ? 7U : 0U;
	uint32_t tlv_len = res_len + extra_len;
	uint32_t sdu_len = HAKIOS_BB_QMI_SDU_HDR_LEN + tlv_len;
	uint32_t total = HAKIOS_BB_QMUX_HDR_LEN + sdu_len;

	if (out == NULL || total > room || total > 0xFFFFU) {
		return 0U;
	}
	qmux_write_hdr(out, sdu_len, service, cid);
	uint8_t *s = out + HAKIOS_BB_QMUX_HDR_LEN;
	s[0] = qmi_flag;
	bb_wr16(s + 1U, txn);
	bb_wr16(s + 3U, msg_id);
	bb_wr16(s + 5U, (uint16_t)tlv_len);
	uint8_t *t = s + HAKIOS_BB_QMI_SDU_HDR_LEN;
	if (res_len > 0U) {
		t += qmi_tlv_put_result(t, room - (uint32_t)(t - out), qmi_err);
	}
	if (extra_len > 0U && extra_tlvs != NULL) {
		memcpy(t, extra_tlvs, extra_len);
	}
	return total;
}

static uint32_t
qmux_build_ctl_resp(uint8_t txn, uint16_t msg_id, uint16_t qmi_err,
    const uint8_t *tlv1_val, uint16_t tlv1_len, uint8_t *out, uint32_t room)
{
	uint32_t tlv_len = 7U + ((tlv1_val != NULL) ? (3U + (uint32_t)tlv1_len) : 0U);
	uint32_t sdu_len = HAKIOS_BB_CTL_HDR_LEN + tlv_len;
	uint32_t total = HAKIOS_BB_QMUX_HDR_LEN + sdu_len;

	if (out == NULL || total > room || total > 0xFFFFU) {
		return 0U;
	}
	qmux_write_hdr(out, sdu_len, HAKIOS_BB_SVC_CTL, 0U);
	uint8_t *s = out + HAKIOS_BB_QMUX_HDR_LEN;
	s[0] = HAKIOS_BB_CTL_FLAG_RESP;
	s[1] = txn;
	bb_wr16(s + 2U, msg_id);
	bb_wr16(s + 4U, (uint16_t)tlv_len);
	uint8_t *t = s + HAKIOS_BB_CTL_HDR_LEN;
	t += qmi_tlv_put_result(t, room - (uint32_t)(t - out), qmi_err);
	if (tlv1_val != NULL) {
		(void)qmi_tlv_put(t, room - (uint32_t)(t - out), 0x01U, tlv1_val, tlv1_len);
	}
	return total;
}

uint32_t
hakios_bb_qmux_build_ctl_sync_ind(uint8_t *out, uint32_t room)
{
	uint32_t total = HAKIOS_BB_QMUX_HDR_LEN + HAKIOS_BB_CTL_HDR_LEN;
	if (out == NULL || room < total) {
		return 0U;
	}
	qmux_write_hdr(out, HAKIOS_BB_CTL_HDR_LEN, HAKIOS_BB_SVC_CTL, 0U);
	uint8_t *s = out + HAKIOS_BB_QMUX_HDR_LEN;
	s[0] = HAKIOS_BB_CTL_FLAG_IND;
	s[1] = 0U;
	bb_wr16(s + 2U, HAKIOS_BB_CTL_SYNC);
	bb_wr16(s + 4U, 0U);
	return total;
}

uint32_t
hakios_bb_qmux_build_ctl_revoke_ind(uint8_t service, uint8_t cid, uint8_t *out, uint32_t room)
{
	uint8_t pair[2] = { service, cid };
	uint32_t tlv_len = 5U; /* TLV 0x01 + len(2) + 2B */
	uint32_t sdu_len = HAKIOS_BB_CTL_HDR_LEN + tlv_len;
	uint32_t total = HAKIOS_BB_QMUX_HDR_LEN + sdu_len;

	if (out == NULL || room < total) {
		return 0U;
	}
	qmux_write_hdr(out, sdu_len, HAKIOS_BB_SVC_CTL, 0U);
	uint8_t *s = out + HAKIOS_BB_QMUX_HDR_LEN;
	s[0] = HAKIOS_BB_CTL_FLAG_IND;
	s[1] = 0U;
	bb_wr16(s + 2U, HAKIOS_BB_CTL_REVOKE_CLIENT_ID);
	bb_wr16(s + 4U, (uint16_t)tlv_len);
	(void)qmi_tlv_put(s + HAKIOS_BB_CTL_HDR_LEN, tlv_len, 0x01U, pair, 2U);
	return total;
}

/* ---- Reading-order BCD helpers for EF_ICCID / EF_IMSI (never logged; stack scrubbed) ---- */

static void
qmux_secure_zero(void *ptr, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;

	if (p == NULL) {
		return;
	}
	for (size_t i = 0U; i < len; i++) {
		p[i] = 0U;
	}
}

bool
hakios_bb_iccid_from_ef(const uint8_t *ef, uint32_t len, uint8_t out[HAKIOS_BB_ICCID_BCD_LEN])
{
	if (ef == NULL || out == NULL || len != HAKIOS_BB_ICCID_BCD_LEN) {
		return false;
	}
	for (uint32_t i = 0U; i < HAKIOS_BB_ICCID_BCD_LEN; i++) {
		out[i] = (uint8_t)(((uint32_t)(ef[i] & 0x0FU) << 4) | ((uint32_t)ef[i] >> 4));
	}
	return true;
}

bool
hakios_bb_imsi_from_ef(const uint8_t *ef, uint32_t len, uint8_t out[HAKIOS_BB_IMSI_BCD_LEN])
{
	uint8_t digits[16];
	uint32_t count = 0U;

	if (ef == NULL || out == NULL || len < 2U || ef[0] == 0U || ef[0] > 8U ||
	    len < 1U + (uint32_t)ef[0]) {
		return false;
	}
	for (uint32_t i = 1U; i <= (uint32_t)ef[0]; i++) {
		uint8_t lo = ef[i] & 0x0FU;
		uint8_t hi = (uint8_t)(ef[i] >> 4);
		if (i > 1U) {
			if (lo > 9U) {
				break;
			}
			if (count < 16U) {
				digits[count++] = lo;
			}
		}
		if (hi > 9U) {
			break;
		}
		if (count < 16U) {
			digits[count++] = hi;
		}
	}
	if (count < 6U || count > 15U) {
		qmux_secure_zero(digits, sizeof(digits));
		return false;
	}
	for (uint32_t i = 0U; i < HAKIOS_BB_IMSI_BCD_LEN; i++) {
		uint8_t a = (2U * i < count) ? digits[2U * i] : 0x0FU;
		uint8_t b = (2U * i + 1U < count) ? digits[2U * i + 1U] : 0x0FU;
		out[i] = (uint8_t)(((uint32_t)a << 4) | (uint32_t)b);
	}
	qmux_secure_zero(digits, sizeof(digits));
	return true;
}

/* ---- Server & client table management ---- */

/* ---- WDS <-> IPA PDP state tracking & callback (M4 integration) ---- */

#define QMUX_WDS_PDP_MAX         4U   /* mux_id 1..4 <-> pdp_ip0..3 */
#define QMUX_WDS_INST_MAX        4U
#define QMUX_WDS_MSGID_MAP_CAP   16U  /* D3-1: in-flight WDS 0x00C7 -> 0x0028 response restore table */
#define QMUX_WDS_PROF_CACHE_CAP  16U  /* Wave-104e: per-profile 128-bit idempotent WDS 0x00C7 cache (zero PII) */
#define QMUX_WDS_MIN_MTU         576U
#define QMUX_WDS_MIN_IPV6_MTU    1280U /* RFC 8200 IPv6 mandatory minimum link MTU */
#define QMUX_WDS_MAX_MTU         2048U

#define QMUX_WDS_MSG_START_NET   0x0020U
#define QMUX_WDS_MSG_STOP_NET    0x0021U
#define QMUX_WDS_MSG_PKT_STATUS  0x0022U
#define QMUX_WDS_MSG_CREATE_PROF 0x0027U
#define QMUX_WDS_MSG_MODIFY_PROF 0x0028U
#define QMUX_WDS_MSG_DELETE_PROF 0x0029U
#define QMUX_WDS_MSG_GET_CUR_SET 0x002DU
#define QMUX_WDS_MSG_SET_IP_FAM  0x004DU
#define QMUX_WDS_MSG_BIND_MUX    0x00A2U
#define QMUX_WDA_MSG_SET_DATA_FMT 0x0020U

#define QMUX_WDA_AGG_QMAP_V1     5U
#define QMUX_WDA_AGG_QMAP_V4     8U
#define QMUX_WDA_AGG_QMAP_V5     9U

typedef void (*hakios_bb_pdp_cb_fn)(void *ctx, uint8_t mux_id, uint8_t ip_ver, bool up, uint32_t mtu);
typedef void (*hakios_bb_qmap_cb_fn)(void *ctx, uint32_t ul_proto, uint32_t dl_proto);

void hakios_bb_qmux_set_pdp_cb(struct hakios_bb_qmux *q, hakios_bb_pdp_cb_fn cb, void *ctx);
void hakios_bb_qmux_set_default_pdp_cb(hakios_bb_pdp_cb_fn cb, void *ctx);
void hakios_bb_qmux_set_qmap_cb(struct hakios_bb_qmux *q, hakios_bb_qmap_cb_fn cb, void *ctx);
void hakios_bb_qmux_set_default_qmap_cb(hakios_bb_qmap_cb_fn cb, void *ctx);
void hakios_bb_qmux_set_pdp_block_mask(struct hakios_bb_qmux *q, uint32_t blocked_mask);
void hakios_bb_qmux_set_voice_dial_tlv_strip(struct hakios_bb_qmux *q, bool enable);
bool hakios_bb_qmux_get_voice_dial_tlv_strip(const struct hakios_bb_qmux *q);

struct qmux_wds_client_track {
	uint8_t  mux_id;
	uint8_t  pending_mux_id;
	uint16_t bind_txn;
	uint8_t  bind_pending;
	uint8_t  ip_ver;
	uint8_t  pending_ip_ver;
	uint16_t ipfam_txn;
	uint8_t  ipfam_pending;
	uint8_t  start_ip_ver;
	uint16_t start_txn;
	uint8_t  start_pending;
	uint16_t stop_txn;
	uint8_t  stop_pending;
	uint8_t  up;
	uint32_t mtu;
};

struct qmux_wds_msgid_map {
	uint8_t  used;
	uint8_t  slot;
	uint8_t  cid;
	uint8_t  prof_valid;
	uint8_t  prof_type;
	uint8_t  prof_idx;
	uint16_t txn;
	uint16_t orig_msg_id;
	uint16_t mapped_msg_id;
	uint16_t clean_tlv_len;
	uint64_t hash_a;
	uint64_t hash_b;
	uint32_t seq;
};

struct qmux_wds_prof_cache_entry {
	uint8_t  valid;
	uint8_t  prof_type;
	uint8_t  prof_idx;
	uint16_t clean_tlv_len;
	uint64_t hash_a;
	uint64_t hash_b;
	uint32_t seq;
};

struct qmux_wds_dad_cache {
	uint8_t addrs[HAKIOS_BB_DAD_IND_MAX_FRAMES][16];
	uint8_t count;
	uint8_t next;
};

#define QMUX_NAS_TXN_MAP_CAP    64U
#define QMUX_NAS_MSG_IND_REG    0x0003U
#define QMUX_NAS_MSG_SERVING    0x0024U
#define QMUX_NAS_MSG_SET_SYS_SEL 0x0033U
#define QMUX_NAS_MSG_GET_SYS_SEL 0x0034U
#define QMUX_NAS_MSG_BIND_SUB   0x0045U
#define QMUX_NAS_TLV_CHANGE_DUR 0x17U
#define QMUX_NAS_TLV_GET_USAGE  0x1FU
#define QMUX_NAS_TLV_USAGE_PREF 0x21U
#define QMUX_NAS_CHANGE_POWER_CYCLE 0x00U
#define QMUX_NAS_USAGE_VOICE_CENTRIC 1U
#define QMUX_NAS_USAGE_DATA_CENTRIC  2U
#define QMUX_NAS_DC_MAX_RETRIES 2U
#define QMUX_NAS_DC_MAX_REAPPLY 3U
#define QMUX_NAS_MSG_SYS_INFO   0x004DU
#define QMUX_NAS_MSG_SYS_IND    0x004EU
#define QMUX_NAS_MSG_GET_IMSP   0x0073U
#define QMUX_NAS_MSG_IMSP_IND   0x0074U
#define QMUX_NAS_MSG_GET_SIG    0x004FU
#define QMUX_NAS_MSG_SIG_IND    0x0051U
#define QMUX_UIM_MSG_CARD_STAT  0x002FU
#define QMUX_UIM_MSG_CARD_IND   0x0032U
#define QMUX_UIM_MSG_SLOTS_STAT 0x0047U
#define QMUX_UIM_MSG_SLOTS_IND  0x0048U
#define QMUX_PBM_MSG_ALL_INIT_DONE 0x000DU
#define QMUX_DMS_MSG_EVENT_IND  0x0001U
#define QMUX_DMS_MSG_GET_OP     0x002DU
#define QMUX_WMS_MSG_RAW_SEND   0x0020U
#define QMUX_WMS_MSG_GET_SMSC_ADDR      0x0034U /* QMI_WMS_GET_SMSC_ADDRESS (23G90 getSmsc) */
#define QMUX_WMS_MSG_SET_BC_ACTIVATION  0x003CU /* QMI_WMS_SET_BROADCAST_ACTIVATION */
#define QMUX_WMS_MSG_GET_MSG_WAITING    0x0043U /* QMI_WMS_GET_MESSAGE_WAITING (23G90 MWI query) */
#define QMUX_QMI_ERR_DEVICE_UNSUPPORTED 0x0019U /* QMI_ERR_DEVICE_UNSUPPORTED */
#define QMUX_QMI_ERR_DEVICE_NOT_READY   0x0034U /* QMI_ERR_DEVICE_NOT_READY */
#define QMUX_QMI_ERR_WMS_DELIVERY_FAIL  0x0038U /* QMI_ERR_WMS_MESSAGE_DELIVERY_FAILURE */
#define QMUX_QMI_ERR_INVALID_OPERATION  0x0046U /* QMI_ERR_INVALID_OPERATION */
#define QMUX_NAS_SYS_MODE_GSM   0x04U
#define QMUX_NAS_SYS_MODE_WCDMA 0x05U
#define QMUX_NAS_SYS_MODE_LTE   0x08U
#define QMUX_NAS_SYS_MODE_NR5G  0x0CU
#define QMUX_RADIO_SIG_UNAVAIL  ((int32_t)32767)

enum qmux_drop_reason {
	QMUX_DROP_NONE          = 0,
	QMUX_DROP_HOST_BAD_HDR  = 1,
	QMUX_DROP_HOST_NO_CLI   = 2,
	QMUX_DROP_HOST_BAD_SDU  = 3,
	QMUX_DROP_HOST_NO_SRV   = 4,
	QMUX_DROP_HOST_BUF      = 5,
	QMUX_DROP_MODEM_BAD_PRT = 6,
	QMUX_DROP_MODEM_STALE   = 7,
	QMUX_DROP_NAS_TXN_MISS  = 8,
	QMUX_DROP_NAS_STALE_CLI = 9,
	QMUX_DROP_NAS_NO_SUB    = 10,
	QMUX_DROP_MODEM_OTHER   = 11,
};

enum qmux_radio_rat_code {
	QMUX_RAT_NONE     = 0,
	QMUX_RAT_GSM      = 1,
	QMUX_RAT_WCDMA    = 2,
	QMUX_RAT_LTE      = 3,
	QMUX_RAT_NR5G_NSA = 4,
	QMUX_RAT_NR5G_SA  = 5,
};

/* Lockless atomic zero-PII passive UIM/DMS/NAS/signal & drop-cause observer (FP_ARITH=0, ZERO PII) */
struct qmux_radio_obs {
	uint32_t uim_slots;
	uint32_t uim_pres_mask;
	uint32_t uim_ready_mask;
	uint32_t uim_obs_cnt;
	int32_t  dms_op_mode;
	uint32_t dms_obs_cnt;
	uint32_t reg_state[HAKIOS_BB_NAS_POOL_SUBS];
	uint32_t srv_status[HAKIOS_BB_NAS_POOL_SUBS];
	uint32_t rat_code[HAKIOS_BB_NAS_POOL_SUBS];
	uint32_t endc_avail[HAKIOS_BB_NAS_POOL_SUBS];
	uint32_t dcnr_restrict[HAKIOS_BB_NAS_POOL_SUBS];
	uint32_t srv_domain[HAKIOS_BB_NAS_POOL_SUBS]; /* 0=NONE, 1=CS_ONLY, 2=PS_ONLY, 3=CS_PS */
	uint32_t nas_obs_cnt[HAKIOS_BB_NAS_POOL_SUBS];
	uint32_t sig_obs_cnt[HAKIOS_BB_NAS_POOL_SUBS];
	uint32_t lte_sig_valid[HAKIOS_BB_NAS_POOL_SUBS];
	int32_t  lte_rsrp[HAKIOS_BB_NAS_POOL_SUBS];
	int32_t  lte_rsrq[HAKIOS_BB_NAS_POOL_SUBS];
	int32_t  lte_snr_deci[HAKIOS_BB_NAS_POOL_SUBS];
	uint32_t nr_sig_valid[HAKIOS_BB_NAS_POOL_SUBS];
	int32_t  nr_rsrp[HAKIOS_BB_NAS_POOL_SUBS];
	int32_t  nr_rsrq[HAKIOS_BB_NAS_POOL_SUBS];
	int32_t  nr_snr_deci[HAKIOS_BB_NAS_POOL_SUBS];
	uint32_t sig_bars[HAKIOS_BB_NAS_POOL_SUBS];
	/* Wave 20 zero-PII QMUX drop diagnostics (numeric bucket + last reason/svc/msg_id) */
	uint32_t drop_host;
	uint32_t drop_stale_cli;
	uint32_t drop_nas_txn;
	uint32_t drop_nas_ind;
	uint32_t drop_other;
	uint32_t drop_last_rsn;
	uint32_t drop_last_svc;
	uint32_t drop_last_msg;
	/* Wave 21 zero-PII QMI WMS 0x0020 (RawSend) TLV13-inject & numeric delivery-cause observer */
	uint32_t wms_tx_cnt;
	uint32_t wms_tlv13_inj_cnt;
	uint32_t wms_ok_cnt;
	uint32_t wms_err_cnt;
	uint32_t wms_defer_cnt;
	uint32_t wms_last_err;
	uint32_t wms_last_ftype;  /* TLV 0x13 u8 failure type, or 0xFF absent */
	uint32_t wms_last_fcause; /* TLV 0x14 u8 failure cause, or 0xFF absent */
	uint32_t wms_last_rp;     /* TLV 0x12 u16 GSM/WCDMA RP cause, or 0 absent */
	uint32_t wms_last_tp;     /* TLV 0x12 u8 GSM/WCDMA TP cause, or 0 absent */
	uint32_t wms_last_fmt;    /* TLV 0x01 u8 QmiWmsMessageFormat (numeric only), or 0xFF absent */
	uint32_t wms_last_pdp1_up;/* 1 if pdp_ip1 IMS PDN was UP on 0x0020 RSP, 0 if pre-IMS boot */
	uint32_t wms_last_reg0;   /* Snapshot of sub0 reg_state on 0x0020 RSP (zero TOCTOU) */
	uint32_t wms_last_dom0;   /* Snapshot of sub0 srv_domain on 0x0020 RSP (zero TOCTOU) */
	/* Wave 24: 5G NR SA/NSA switching anti-jitter state (reset on SSR/reset) */
	uint32_t endc_drop_streak[HAKIOS_BB_NAS_POOL_SUBS];
	uint32_t rat_jitter_suppressed;
};

static struct qmux_radio_obs g_bb_radio_obs = {
	.dms_op_mode = -1,
	.wms_last_ftype = 0xFFU,
	.wms_last_fcause = 0xFFU,
	.wms_last_fmt = 0xFFU,
};

static inline void
qmux_note_drop(struct hakios_bb_qmux *q, enum qmux_drop_reason rsn, uint8_t svc, uint16_t msg_id)
{
	if (q != NULL) {
		q->dropped++;
	}
	switch (rsn) {
	case QMUX_DROP_HOST_BAD_HDR:
	case QMUX_DROP_HOST_NO_CLI:
	case QMUX_DROP_HOST_BAD_SDU:
	case QMUX_DROP_HOST_NO_SRV:
	case QMUX_DROP_HOST_BUF:
		__atomic_fetch_add(&g_bb_radio_obs.drop_host, 1U, __ATOMIC_RELAXED);
		break;
	case QMUX_DROP_MODEM_STALE:
	case QMUX_DROP_NAS_STALE_CLI:
		__atomic_fetch_add(&g_bb_radio_obs.drop_stale_cli, 1U, __ATOMIC_RELAXED);
		break;
	case QMUX_DROP_NAS_TXN_MISS:
		__atomic_fetch_add(&g_bb_radio_obs.drop_nas_txn, 1U, __ATOMIC_RELAXED);
		break;
	case QMUX_DROP_NAS_NO_SUB:
		__atomic_fetch_add(&g_bb_radio_obs.drop_nas_ind, 1U, __ATOMIC_RELAXED);
		break;
	default:
		__atomic_fetch_add(&g_bb_radio_obs.drop_other, 1U, __ATOMIC_RELAXED);
		break;
	}
	__atomic_store_n(&g_bb_radio_obs.drop_last_rsn, (uint32_t)rsn, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.drop_last_svc, (uint32_t)svc, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.drop_last_msg, (uint32_t)msg_id, __ATOMIC_RELEASE);
}

void   hakios_bb_qmux_reset_radio_stats(void);
size_t hakios_bb_qmux_format_radio_stats(char *buf, size_t cap);

#define QMUX_RADIO_BAR_HYST_DBM 2

static uint32_t
qmux_radio_rsrp_to_bars(int32_t rsrp)
{
	if (rsrp == QMUX_RADIO_SIG_UNAVAIL || rsrp < -140) {
		return 0U;
	}
	if (rsrp >= -85) {
		return 4U;
	}
	if (rsrp >= -95) {
		return 3U;
	}
	if (rsrp >= -105) {
		return 2U;
	}
	if (rsrp >= -115) {
		return 1U;
	}
	return 0U;
}

static uint32_t
qmux_radio_rsrp_to_bars_hyst(int32_t rsrp, uint32_t prev_bars)
{
	uint32_t raw = qmux_radio_rsrp_to_bars(rsrp);
	if (prev_bars == 0U || prev_bars > 4U ||
	    rsrp == QMUX_RADIO_SIG_UNAVAIL || rsrp < -140 ||
	    raw >= prev_bars || (prev_bars - raw) >= 2U) {
		return raw;
	}
	/* Single-step downgrade: 2 dBm deadband below boundary suppresses 5G/LTE edge bar flutter */
	int32_t hold_min = -140;
	if (prev_bars == 4U) {
		hold_min = -85 - QMUX_RADIO_BAR_HYST_DBM;
	} else if (prev_bars == 3U) {
		hold_min = -95 - QMUX_RADIO_BAR_HYST_DBM;
	} else if (prev_bars == 2U) {
		hold_min = -105 - QMUX_RADIO_BAR_HYST_DBM;
	} else if (prev_bars == 1U) {
		hold_min = -115 - QMUX_RADIO_BAR_HYST_DBM;
	}
	return (rsrp >= hold_min) ? prev_bars : raw;
}

static const char *
qmux_radio_rat_name(uint32_t code)
{
	switch (code) {
	case QMUX_RAT_GSM:      return "GSM";
	case QMUX_RAT_WCDMA:    return "WCDMA";
	case QMUX_RAT_LTE:      return "LTE";
	case QMUX_RAT_NR5G_NSA: return "NR5G_NSA";
	case QMUX_RAT_NR5G_SA:  return "NR5G_SA";
	default:                return "NONE";
	}
}

static void
qmux_radio_fmt_deci(char *dst, size_t cap, int32_t deci)
{
	if (dst == NULL || cap == 0U) {
		return;
	}
	if (deci == QMUX_RADIO_SIG_UNAVAIL || deci < -500 || deci > 500) {
		(void)snprintf(dst, cap, "na");
		return;
	}
	bool neg = (deci < 0);
	uint32_t mag = (uint32_t)(neg ? -deci : deci);
	(void)snprintf(dst, cap, "%s%u.%u", neg ? "-" : "", mag / 10U, mag % 10U);
}

#ifdef KERNEL
static volatile uint32_t g_wds_00c7_log_cnt;
static volatile uint32_t g_nas_lte_log_cnt;
static volatile uint32_t g_nas_lte_prev[HAKIOS_BB_NAS_POOL_SUBS] = { 0xFFFFFFFFU, 0xFFFFFFFFU };
static volatile uint32_t g_nas_34_log_cnt;
static volatile uint32_t g_nas_34_prev[HAKIOS_BB_NAS_POOL_SUBS] = { 0xFFFFFFFFU, 0xFFFFFFFFU };
static volatile uint32_t g_wds_20_err_log_cnt;
#endif

void
hakios_bb_qmux_reset_radio_stats(void)
{
	__atomic_store_n(&g_bb_radio_obs.uim_slots, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.uim_pres_mask, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.uim_ready_mask, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.uim_obs_cnt, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.dms_op_mode, -1, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.dms_obs_cnt, 0U, __ATOMIC_RELEASE);
	for (uint32_t s = 0U; s < HAKIOS_BB_NAS_POOL_SUBS; s++) {
		__atomic_store_n(&g_bb_radio_obs.reg_state[s], 0U, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.srv_status[s], 0U, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.rat_code[s], (uint32_t)QMUX_RAT_NONE, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.endc_avail[s], 0U, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.dcnr_restrict[s], 0U, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.srv_domain[s], 0U, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.nas_obs_cnt[s], 0U, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.sig_obs_cnt[s], 0U, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.lte_sig_valid[s], 0U, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.lte_rsrp[s], QMUX_RADIO_SIG_UNAVAIL, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.lte_rsrq[s], QMUX_RADIO_SIG_UNAVAIL, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.lte_snr_deci[s], QMUX_RADIO_SIG_UNAVAIL, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.nr_sig_valid[s], 0U, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.nr_rsrp[s], QMUX_RADIO_SIG_UNAVAIL, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.nr_rsrq[s], QMUX_RADIO_SIG_UNAVAIL, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.nr_snr_deci[s], QMUX_RADIO_SIG_UNAVAIL, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.sig_bars[s], 0U, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.endc_drop_streak[s], 0U, __ATOMIC_RELEASE);
#ifdef KERNEL
		__atomic_store_n(&g_nas_lte_prev[s], 0xFFFFFFFFU, __ATOMIC_RELEASE);
		__atomic_store_n(&g_nas_34_prev[s], 0xFFFFFFFFU, __ATOMIC_RELEASE);
#endif
	}
#ifdef KERNEL
	__atomic_store_n(&g_nas_lte_log_cnt, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_nas_34_log_cnt, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_wds_20_err_log_cnt, 0U, __ATOMIC_RELEASE);
#endif
	__atomic_store_n(&g_bb_radio_obs.rat_jitter_suppressed, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.drop_host, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.drop_stale_cli, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.drop_nas_txn, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.drop_nas_ind, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.drop_other, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.drop_last_rsn, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.drop_last_svc, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.drop_last_msg, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_tx_cnt, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_tlv13_inj_cnt, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_ok_cnt, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_err_cnt, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_defer_cnt, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_last_err, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_last_ftype, 0xFFU, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_last_fcause, 0xFFU, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_last_rp, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_last_tp, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_last_fmt, 0xFFU, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_last_pdp1_up, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_last_reg0, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_last_dom0, 0U, __ATOMIC_RELEASE);
}

enum qmux_nas_bind_state {
	QMUX_NAS_UNBOUND = 0,
	QMUX_NAS_BINDING = 1,
	QMUX_NAS_BOUND   = 2,
};

enum qmux_nas_dc_state {
	QMUX_NAS_DC_IDLE        = 0,
	QMUX_NAS_DC_INFLIGHT    = 1,
	QMUX_NAS_DC_APPLIED     = 2,
	QMUX_NAS_DC_WAIT_ONLINE = 3,
	QMUX_NAS_DC_GIVEUP      = 4,
};

struct qmux_nas_client_track {
	uint8_t sub;    /* 0=Primary (default for unbound clients), 1=Secondary */
	uint8_t bound;  /* 1 after host sent NAS 0x0045 BindSubscription */
};

struct qmux_nas_pool_port {
	uint8_t  bound_state;      /* enum qmux_nas_bind_state */
	uint8_t  used_on_modem;    /* 1 once any TX went to MPSS on this shared port */
	uint8_t  release_pending;  /* 1 when refcount drops to 0 and MPSS needs DEL_CLIENT */
	uint8_t  last_sys_mode;    /* cached registered RAT: 0x08=LTE, 0x0C=NR5G, 0=none */
	uint8_t  native_00e4_seen; /* 1 once MPSS sent native NAS 0x00E4 IND since last 0x00A1 Start */
	uint8_t  dc_state;         /* enum qmux_nas_dc_state (Wave-105 RAM-only DATA_CENTRIC) */
	uint8_t  dc_retries;       /* bounded retries per epoch/hot-swap cycle */
	uint8_t  dc_reapply_cnt;   /* bounded re-applies if NAS 0x0034 TLV 0x1F reverts to VOICE_CENTRIC */
	uint8_t  dc_rearm_pending; /* 1 after UIM physical removal; re-arms once USIM READY returns */
	uint32_t ind_reg_mask[4];  /* 128-bit OR-union of enabled standard 1B TLV flags (<0x80) in NAS 0x0003 */
};

struct qmux_nas_txn_entry {
	uint8_t  used;
	uint8_t  sub;
	uint8_t  slot;
	uint8_t  channel;
	uint8_t  cid;
	uint8_t  is_bind;
	uint8_t  is_internal;      /* 1 for bridge-originated boot-idle NAS 0x004B (consume RESP cleanly) */
	uint8_t  a1_is_start;      /* 1 for passthrough NAS 0x00A1 Start with valid 8B TLV 0x10 */
	uint8_t  a1_has_v11;       /* 1 if NAS 0x00A1 Start included TLV 0x11 sys_mode */
	uint8_t  a1_v11;
	uint8_t  a1_v10[8];        /* echoed into synthesized NAS 0x00E4 IND TLV 0x02 if needed */
	uint16_t host_txn;
	uint16_t mux_txn;
	uint16_t msg_id;
	uint32_t seq;
};

struct qmux_wds_state {
	const struct hakios_bb_qmux *owner;
	uint32_t                     use_seq;
	hakios_bb_pdp_cb_fn          pdp_cb;
	void                        *pdp_ctx;
	hakios_bb_qmap_cb_fn         qmap_cb;
	void                        *qmap_ctx;
	uint32_t                     pdp_block_mask;
	uint8_t                      voice_dial_strip_disable; /* 0 = strip VOICE 0x0020 TLVs 0x60/0x61 (default ON) */
	uint8_t                      notified_v4;
	uint8_t                      notified_v6;
	uint32_t                     notified_mtu[QMUX_WDS_PDP_MAX];
	struct qmux_wds_client_track wds[HAKIOS_BB_MAX_CLIENTS];
	struct qmux_wds_msgid_map    msgid_map[QMUX_WDS_MSGID_MAP_CAP];
	uint32_t                     msgid_seq;
	struct qmux_wds_prof_cache_entry prof_cache[QMUX_WDS_PROF_CACHE_CAP];
	uint32_t                     prof_seq;
	struct qmux_wds_dad_cache    dad[QMUX_WDS_PDP_MAX];
	struct qmux_nas_client_track nas_cli[HAKIOS_BB_MAX_CLIENTS];
	struct qmux_nas_pool_port    nas_pool[HAKIOS_BB_NAS_POOL_SUBS];
	struct qmux_nas_txn_entry    nas_txn[QMUX_NAS_TXN_MAP_CAP];
	uint16_t                     nas_next_txn;
	uint32_t                     nas_txn_seq;
};

static struct qmux_wds_state g_wds_states[QMUX_WDS_INST_MAX];
static uint32_t              g_wds_use_seq;
static hakios_bb_pdp_cb_fn   g_default_pdp_cb;
static void                 *g_default_pdp_ctx;
static hakios_bb_qmap_cb_fn  g_default_qmap_cb;
static void                 *g_default_qmap_ctx;

static struct qmux_wds_state *
qmux_wds_state_of(const struct hakios_bb_qmux *q, bool create, bool reset)
{
	if (q == NULL) {
		return NULL;
	}
	struct qmux_wds_state *free_slot = NULL;
	struct qmux_wds_state *oldest = &g_wds_states[0];
	for (uint32_t i = 0U; i < QMUX_WDS_INST_MAX; i++) {
		if (g_wds_states[i].owner == q) {
			if (reset) {
				memset(&g_wds_states[i], 0, sizeof(g_wds_states[i]));
				g_wds_states[i].owner = q;
			}
			g_wds_states[i].use_seq = ++g_wds_use_seq;
			return &g_wds_states[i];
		}
		if (g_wds_states[i].owner == NULL && free_slot == NULL) {
			free_slot = &g_wds_states[i];
		}
		if (g_wds_states[i].use_seq < oldest->use_seq) {
			oldest = &g_wds_states[i];
		}
	}
	if (!create) {
		return NULL;
	}
	struct qmux_wds_state *st = (free_slot != NULL) ? free_slot : oldest;
	memset(st, 0, sizeof(*st));
	st->owner = q;
	st->use_seq = ++g_wds_use_seq;
	return st;
}

static void
qmux_wds_prune_dad_cache(const struct hakios_bb_qmux *q, struct qmux_wds_state *st)
{
	if (q == NULL || st == NULL) {
		return;
	}
	for (uint32_t pdp_idx = 0U; pdp_idx < QMUX_WDS_PDP_MAX; pdp_idx++) {
		if (st->dad[pdp_idx].count == 0U) {
			continue;
		}
		uint8_t mux_id = (uint8_t)(pdp_idx + 1U);
		bool has_v6 = false;
		for (uint32_t s = 0U; s < HAKIOS_BB_MAX_CLIENTS; s++) {
			if (q->clients[s].used == 0U || q->clients[s].service != HAKIOS_BB_SVC_WDS) {
				continue;
			}
			const struct qmux_wds_client_track *w = &st->wds[s];
			if (w->up != 0U && w->mux_id == mux_id && w->ip_ver == 6U) {
				has_v6 = true;
				break;
			}
		}
		if (!has_v6) {
			memset(&st->dad[pdp_idx], 0, sizeof(st->dad[pdp_idx]));
		}
	}
}

static void
qmux_wds_reconcile(const struct hakios_bb_qmux *q, struct qmux_wds_state *st)
{
	if (q == NULL || st == NULL) {
		return;
	}
	qmux_wds_prune_dad_cache(q, st);
	hakios_bb_pdp_cb_fn cb = st->pdp_cb;
	void *cb_ctx = st->pdp_ctx;
	if (cb == NULL) {
		cb = __atomic_load_n(&g_default_pdp_cb, __ATOMIC_ACQUIRE);
		cb_ctx = __atomic_load_n(&g_default_pdp_ctx, __ATOMIC_ACQUIRE);
	}
	if (cb == NULL) {
		return;
	}

	for (uint32_t pdp_idx = 0U; pdp_idx < QMUX_WDS_PDP_MAX; pdp_idx++) {
		uint8_t mux_id = (uint8_t)(pdp_idx + 1U);
		bool want_v4 = false, want_v6 = false;
		uint32_t want_mtu = 0U;

		for (uint32_t s = 0U; s < HAKIOS_BB_MAX_CLIENTS; s++) {
			if (q->clients[s].used == 0U || q->clients[s].service != HAKIOS_BB_SVC_WDS) {
				continue;
			}
			const struct qmux_wds_client_track *w = &st->wds[s];
			if (w->up == 0U || w->mux_id != mux_id) {
				continue;
			}
			if (w->ip_ver == 6U) {
				want_v6 = true;
			} else {
				want_v4 = true;
			}
			if (w->mtu >= QMUX_WDS_MIN_MTU && w->mtu <= QMUX_WDS_MAX_MTU) {
				if (want_mtu == 0U || w->mtu < want_mtu) {
					want_mtu = w->mtu;
				}
			}
		}

		bool blocked = (st->pdp_block_mask & (1U << pdp_idx)) != 0U;
		bool eff_v4 = want_v4 && !blocked;
		bool eff_v6 = want_v6 && !blocked;
		if (eff_v6) {
			if (want_mtu != 0U && want_mtu < QMUX_WDS_MIN_IPV6_MTU) {
				want_mtu = QMUX_WDS_MIN_IPV6_MTU;
			} else if (want_mtu == 0U && st->notified_mtu[pdp_idx] != 0U &&
			    st->notified_mtu[pdp_idx] < QMUX_WDS_MIN_IPV6_MTU) {
				want_mtu = QMUX_WDS_MIN_IPV6_MTU;
			}
		}
		uint8_t bit = (uint8_t)(1U << pdp_idx);
		bool prev_v4 = (st->notified_v4 & bit) != 0U;
		bool prev_v6 = (st->notified_v6 & bit) != 0U;

		if (eff_v4 != prev_v4 || (eff_v4 && want_mtu != 0U && want_mtu != st->notified_mtu[pdp_idx])) {
			if (eff_v4) {
				st->notified_v4 |= bit;
				if (want_mtu != 0U) {
					st->notified_mtu[pdp_idx] = want_mtu;
				}
			} else {
				st->notified_v4 &= (uint8_t)~bit;
				if (!eff_v6) {
					st->notified_mtu[pdp_idx] = 0U;
				}
			}
			cb(cb_ctx, mux_id, 4U, eff_v4, eff_v4 ? want_mtu : 0U);
		}
		if (eff_v6 != prev_v6 || (eff_v6 && want_mtu != 0U && want_mtu != st->notified_mtu[pdp_idx])) {
			if (eff_v6) {
				st->notified_v6 |= bit;
				if (want_mtu != 0U) {
					st->notified_mtu[pdp_idx] = want_mtu;
				}
			} else {
				st->notified_v6 &= (uint8_t)~bit;
				if (!eff_v4) {
					st->notified_mtu[pdp_idx] = 0U;
				}
			}
			cb(cb_ctx, mux_id, 6U, eff_v6, eff_v6 ? want_mtu : 0U);
		}
	}
}

void
hakios_bb_qmux_set_pdp_cb(struct hakios_bb_qmux *q, hakios_bb_pdp_cb_fn cb, void *ctx)
{
	struct qmux_wds_state *st = qmux_wds_state_of(q, true, false);
	if (st == NULL) {
		return;
	}
	st->pdp_cb = cb;
	st->pdp_ctx = ctx;
	if (cb != NULL) {
		st->notified_v4 = 0U;
		st->notified_v6 = 0U;
		memset(st->notified_mtu, 0, sizeof(st->notified_mtu));
		qmux_wds_reconcile(q, st);
	}
}

void
hakios_bb_qmux_set_default_pdp_cb(hakios_bb_pdp_cb_fn cb, void *ctx)
{
	__atomic_store_n(&g_default_pdp_ctx, ctx, __ATOMIC_RELEASE);
	__atomic_store_n(&g_default_pdp_cb, cb, __ATOMIC_RELEASE);
}

void
hakios_bb_qmux_set_qmap_cb(struct hakios_bb_qmux *q, hakios_bb_qmap_cb_fn cb, void *ctx)
{
	struct qmux_wds_state *st = qmux_wds_state_of(q, true, false);
	if (st == NULL) {
		return;
	}
	st->qmap_cb = cb;
	st->qmap_ctx = ctx;
}

void
hakios_bb_qmux_set_default_qmap_cb(hakios_bb_qmap_cb_fn cb, void *ctx)
{
	__atomic_store_n(&g_default_qmap_ctx, ctx, __ATOMIC_RELEASE);
	__atomic_store_n(&g_default_qmap_cb, cb, __ATOMIC_RELEASE);
}

void
hakios_bb_qmux_set_pdp_block_mask(struct hakios_bb_qmux *q, uint32_t blocked_mask)
{
	struct qmux_wds_state *st = qmux_wds_state_of(q, true, false);
	if (st == NULL) {
		return;
	}
	st->pdp_block_mask = blocked_mask & ((1U << QMUX_WDS_PDP_MAX) - 1U);
	qmux_wds_reconcile(q, st);
}

void
hakios_bb_qmux_set_voice_dial_tlv_strip(struct hakios_bb_qmux *q, bool enable)
{
	struct qmux_wds_state *st = qmux_wds_state_of(q, !enable, false);
	if (st != NULL) {
		st->voice_dial_strip_disable = enable ? 0U : 1U;
	}
}

bool
hakios_bb_qmux_get_voice_dial_tlv_strip(const struct hakios_bb_qmux *q)
{
	const struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	return (st == NULL || st->voice_dial_strip_disable == 0U);
}

static void
qmux_wds_prof_fingerprint(const uint8_t *tlvs, uint16_t tlv_len,
    uint64_t *hash_a_out, uint64_t *hash_b_out)
{
	uint64_t ha = 0xcbf29ce484222325ULL;
	uint64_t hb = 0x9e3779b97f4a7c15ULL ^ (uint64_t)tlv_len;

	if (tlvs != NULL) {
		for (uint32_t i = 0U; i < (uint32_t)tlv_len; i++) {
			uint64_t b = (uint64_t)tlvs[i];
			ha ^= b;
			ha *= 0x100000001b3ULL;
			hb ^= b + (uint64_t)i * 0x9e37U;
			hb *= 0xbf58476d1ce4e5b9ULL;
			hb ^= (hb >> 27);
		}
	}
	hb ^= (hb >> 31);
	*hash_a_out = ha;
	*hash_b_out = hb;
}

static bool
qmux_wds_prof_cache_match(struct hakios_bb_qmux *q, uint8_t prof_type, uint8_t prof_idx,
    uint16_t clean_tlv_len, uint64_t hash_a, uint64_t hash_b)
{
	struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	if (st == NULL) {
		return false;
	}
	for (uint32_t i = 0U; i < QMUX_WDS_PROF_CACHE_CAP; i++) {
		struct qmux_wds_prof_cache_entry *e = &st->prof_cache[i];
		if (e->valid != 0U && e->prof_type == prof_type && e->prof_idx == prof_idx) {
			if (e->clean_tlv_len == clean_tlv_len &&
			    e->hash_a == hash_a && e->hash_b == hash_b) {
				e->seq = ++st->prof_seq;
				return true;
			}
			return false;
		}
	}
	return false;
}

static void
qmux_wds_prof_cache_store(struct hakios_bb_qmux *q, uint8_t prof_type, uint8_t prof_idx,
    uint16_t clean_tlv_len, uint64_t hash_a, uint64_t hash_b)
{
	struct qmux_wds_state *st = qmux_wds_state_of(q, true, false);
	if (st == NULL) {
		return;
	}
	struct qmux_wds_prof_cache_entry *free_e = NULL;
	struct qmux_wds_prof_cache_entry *oldest = &st->prof_cache[0];
	for (uint32_t i = 0U; i < QMUX_WDS_PROF_CACHE_CAP; i++) {
		struct qmux_wds_prof_cache_entry *e = &st->prof_cache[i];
		if (e->valid != 0U && e->prof_type == prof_type && e->prof_idx == prof_idx) {
			e->clean_tlv_len = clean_tlv_len;
			e->hash_a = hash_a;
			e->hash_b = hash_b;
			e->seq = ++st->prof_seq;
			return;
		}
		if (e->valid == 0U && free_e == NULL) {
			free_e = e;
		}
		if (e->seq < oldest->seq) {
			oldest = e;
		}
	}
	struct qmux_wds_prof_cache_entry *dst = (free_e != NULL) ? free_e : oldest;
	dst->valid = 1U;
	dst->prof_type = prof_type;
	dst->prof_idx = prof_idx;
	dst->clean_tlv_len = clean_tlv_len;
	dst->hash_a = hash_a;
	dst->hash_b = hash_b;
	dst->seq = ++st->prof_seq;
}

static void
qmux_wds_prof_cache_invalidate(struct hakios_bb_qmux *q, uint8_t prof_type, uint8_t prof_idx)
{
	struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	if (st == NULL) {
		return;
	}
	for (uint32_t i = 0U; i < QMUX_WDS_PROF_CACHE_CAP; i++) {
		struct qmux_wds_prof_cache_entry *e = &st->prof_cache[i];
		if (e->valid != 0U && e->prof_type == prof_type && e->prof_idx == prof_idx) {
			memset(e, 0, sizeof(*e));
			return;
		}
	}
}

static void
qmux_wds_msgid_map_record_prof(struct hakios_bb_qmux *q, uint32_t slot, uint8_t cid, uint16_t txn,
    uint16_t orig_msg_id, uint16_t mapped_msg_id, bool prof_valid, uint8_t prof_type,
    uint8_t prof_idx, uint16_t clean_tlv_len, uint64_t hash_a, uint64_t hash_b)
{
	struct qmux_wds_state *st = qmux_wds_state_of(q, true, false);
	if (st == NULL || slot >= HAKIOS_BB_MAX_CLIENTS) {
		return;
	}
	struct qmux_wds_msgid_map *free_e = NULL;
	struct qmux_wds_msgid_map *oldest = &st->msgid_map[0];
	for (uint32_t i = 0U; i < QMUX_WDS_MSGID_MAP_CAP; i++) {
		struct qmux_wds_msgid_map *e = &st->msgid_map[i];
		if (e->used != 0U && e->slot == (uint8_t)slot && e->cid == cid && e->txn == txn) {
			e->orig_msg_id = orig_msg_id;
			e->mapped_msg_id = mapped_msg_id;
			e->prof_valid = prof_valid ? 1U : 0U;
			e->prof_type = prof_type;
			e->prof_idx = prof_idx;
			e->clean_tlv_len = clean_tlv_len;
			e->hash_a = hash_a;
			e->hash_b = hash_b;
			e->seq = ++st->msgid_seq;
			return;
		}
		if (e->used == 0U && free_e == NULL) {
			free_e = e;
		}
		if (e->seq < oldest->seq) {
			oldest = e;
		}
	}
	struct qmux_wds_msgid_map *dst = (free_e != NULL) ? free_e : oldest;
	dst->used = 1U;
	dst->slot = (uint8_t)slot;
	dst->cid = cid;
	dst->txn = txn;
	dst->orig_msg_id = orig_msg_id;
	dst->mapped_msg_id = mapped_msg_id;
	dst->prof_valid = prof_valid ? 1U : 0U;
	dst->prof_type = prof_type;
	dst->prof_idx = prof_idx;
	dst->clean_tlv_len = clean_tlv_len;
	dst->hash_a = hash_a;
	dst->hash_b = hash_b;
	dst->seq = ++st->msgid_seq;
}

static uint16_t
qmux_wds_msgid_map_take_prof(struct hakios_bb_qmux *q, uint32_t slot, uint8_t cid, uint16_t txn,
    uint16_t mapped_msg_id, struct qmux_wds_msgid_map *taken_out)
{
	struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	if (st == NULL || slot >= HAKIOS_BB_MAX_CLIENTS) {
		return 0U;
	}
	for (uint32_t i = 0U; i < QMUX_WDS_MSGID_MAP_CAP; i++) {
		struct qmux_wds_msgid_map *e = &st->msgid_map[i];
		if (e->used != 0U && e->slot == (uint8_t)slot && e->cid == cid &&
		    e->txn == txn && e->mapped_msg_id == mapped_msg_id) {
			uint16_t orig = e->orig_msg_id;
			if (taken_out != NULL) {
				*taken_out = *e;
			}
			memset(e, 0, sizeof(*e));
			return orig;
		}
	}
	return 0U;
}

static void
qmux_wds_msgid_map_clear_slot(struct qmux_wds_state *st, uint32_t slot)
{
	if (st == NULL || slot >= HAKIOS_BB_MAX_CLIENTS) {
		return;
	}
	for (uint32_t i = 0U; i < QMUX_WDS_MSGID_MAP_CAP; i++) {
		if (st->msgid_map[i].used != 0U && st->msgid_map[i].slot == (uint8_t)slot) {
			memset(&st->msgid_map[i], 0, sizeof(st->msgid_map[i]));
		}
	}
}

static void
qmux_wds_note_host_req(struct hakios_bb_qmux *q, uint32_t slot, uint16_t txn, uint16_t msg_id,
    const uint8_t *tlvs, uint32_t tlv_len)
{
	if (slot >= HAKIOS_BB_MAX_CLIENTS) {
		return;
	}
	struct qmux_wds_state *st = qmux_wds_state_of(q, true, false);
	if (st == NULL) {
		return;
	}
	struct qmux_wds_client_track *w = &st->wds[slot];
	uint16_t vl = 0U;
	const uint8_t *v = NULL;

	if (msg_id == QMUX_WDS_MSG_BIND_MUX) {
		v = qmi_tlv_find(tlvs, tlv_len, 0x11U, &vl);
		if (v != NULL && vl >= 1U && v[0] >= 1U && v[0] <= QMUX_WDS_PDP_MAX) {
			w->pending_mux_id = v[0];
			w->bind_txn = txn;
			w->bind_pending = 1U;
			if (w->mux_id == 0U) {
				w->mux_id = v[0];
			}
		}
	} else if (msg_id == QMUX_WDS_MSG_SET_IP_FAM) {
		v = qmi_tlv_find(tlvs, tlv_len, 0x01U, &vl);
		if (v != NULL && vl >= 1U && (v[0] == 4U || v[0] == 6U)) {
			w->pending_ip_ver = v[0];
			w->ipfam_txn = txn;
			w->ipfam_pending = 1U;
			w->ip_ver = v[0];
		}
	} else if (msg_id == QMUX_WDS_MSG_START_NET) {
		w->start_txn = txn;
		w->start_pending = 1U;
		w->start_ip_ver = w->ip_ver;
		v = qmi_tlv_find(tlvs, tlv_len, 0x19U, &vl);
		if (v != NULL && vl >= 1U && (v[0] == 4U || v[0] == 6U)) {
			w->start_ip_ver = v[0];
		}
	} else if (msg_id == QMUX_WDS_MSG_STOP_NET) {
		w->stop_txn = txn;
		w->stop_pending = 1U;
	}
}

static void
qmux_wds_handle_modem_sdu(struct hakios_bb_qmux *q, uint32_t slot,
    const uint8_t *sdu, uint32_t sdu_len)
{
	if (slot >= HAKIOS_BB_MAX_CLIENTS || sdu_len < HAKIOS_BB_QMI_SDU_HDR_LEN) {
		return;
	}
	uint8_t flags = sdu[0];
	uint16_t txn = bb_rd16(sdu + 1U);
	uint16_t msg_id = bb_rd16(sdu + 3U);
	uint16_t tlv_len = bb_rd16(sdu + 5U);
	if (HAKIOS_BB_QMI_SDU_HDR_LEN + (uint32_t)tlv_len > sdu_len) {
		return;
	}
	const uint8_t *tlvs = sdu + HAKIOS_BB_QMI_SDU_HDR_LEN;
	if (!qmi_tlv_stream_valid(tlvs, tlv_len)) {
		return;
	}
	struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	if (st == NULL) {
		return;
	}
	struct qmux_wds_client_track *w = &st->wds[slot];
	uint16_t vl = 0U;
	const uint8_t *v = NULL;

	if (flags == HAKIOS_BB_QMI_FLAG_IND && msg_id == QMUX_WDS_MSG_PKT_STATUS) {
		v = qmi_tlv_find(tlvs, tlv_len, 0x01U, &vl);
		if (v == NULL || vl < 1U) {
			return;
		}
		uint8_t conn_st = v[0];
		const uint8_t *fv = qmi_tlv_find(tlvs, tlv_len, 0x12U, &vl);
		if (fv != NULL && vl >= 1U && (fv[0] == 4U || fv[0] == 6U)) {
			w->ip_ver = fv[0];
		}
		if (conn_st == 2U) { /* QMI_WDS_CONNECTION_STATUS_CONNECTED */
			w->up = 1U;
			qmux_wds_reconcile(q, st);
		} else if (conn_st == 1U) { /* QMI_WDS_CONNECTION_STATUS_DISCONNECTED */
			w->up = 0U;
			w->mtu = 0U;
			qmux_wds_reconcile(q, st);
		}
		return;
	}

	if (flags != HAKIOS_BB_QMI_FLAG_RESP) {
		return;
	}
	v = qmi_tlv_find(tlvs, tlv_len, 0x02U, &vl);
	if (v == NULL || vl < 4U) {
		return;
	}
	uint16_t res = bb_rd16(v);
	uint16_t err = bb_rd16(v + 2U);

	if (msg_id == QMUX_WDS_MSG_BIND_MUX && w->bind_pending != 0U && w->bind_txn == txn) {
		w->bind_pending = 0U;
		if (res == 0U) {
			uint8_t old_mux = w->mux_id;
			w->mux_id = w->pending_mux_id;
			if (w->up != 0U && old_mux != w->mux_id) {
				qmux_wds_reconcile(q, st);
			}
		} else {
			w->mux_id = 0U;
			if (w->up != 0U) {
				w->up = 0U;
				qmux_wds_reconcile(q, st);
			}
		}
	} else if (msg_id == QMUX_WDS_MSG_SET_IP_FAM && w->ipfam_pending != 0U && w->ipfam_txn == txn) {
		w->ipfam_pending = 0U;
		if (res == 0U) {
			w->ip_ver = w->pending_ip_ver;
		}
	} else if (msg_id == QMUX_WDS_MSG_START_NET) {
		if (w->start_pending != 0U && w->start_txn == txn) {
			w->start_pending = 0U;
			if ((res == 0U || (res == 1U && err == 0x001AU)) &&
			    (w->start_ip_ver == 4U || w->start_ip_ver == 6U)) {
				w->ip_ver = w->start_ip_ver;
			}
		}
		if (res == 0U || (res == 1U && err == 0x001AU)) {
			w->up = 1U;
			qmux_wds_reconcile(q, st);
		}
	} else if (msg_id == QMUX_WDS_MSG_STOP_NET) {
		if (w->stop_pending != 0U && w->stop_txn == txn) {
			w->stop_pending = 0U;
		}
		/* Wave-56: treat QMI_ERR_NO_EFFECT (0x001A) / INVALID_HANDLE (0x0009) as stopped so w->up & IPv6 DAD cache never go stale. */
		if (res == 0U || (res == 1U && (err == 0x001AU || err == 0x0009U))) {
			w->up = 0U;
			w->mtu = 0U;
			qmux_wds_reconcile(q, st);
		}
	} else if (msg_id == QMUX_WDS_MSG_GET_CUR_SET && res == 0U) {
		const uint8_t *fv = qmi_tlv_find(tlvs, tlv_len, 0x2BU, &vl);
		if (fv != NULL && vl >= 1U && (fv[0] == 4U || fv[0] == 6U)) {
			w->ip_ver = fv[0];
		}
		const uint8_t *mv = qmi_tlv_find(tlvs, tlv_len, 0x29U, &vl);
		if (mv != NULL && vl >= 4U) {
			uint32_t m = bb_rd32(mv);
			if (m >= QMUX_WDS_MIN_MTU && m <= QMUX_WDS_MAX_MTU) {
				if (w->ip_ver == 6U && m < QMUX_WDS_MIN_IPV6_MTU) {
					m = QMUX_WDS_MIN_IPV6_MTU;
				}
				w->mtu = m;
			}
		}
		if (w->up != 0U) {
			qmux_wds_reconcile(q, st);
		}
	}
}

static bool
qmux_wda_is_supported_qmap(uint32_t proto)
{
	return proto == QMUX_WDA_AGG_QMAP_V1 ||
	    proto == QMUX_WDA_AGG_QMAP_V4 ||
	    proto == QMUX_WDA_AGG_QMAP_V5;
}

static void
qmux_wda_handle_modem_sdu(struct hakios_bb_qmux *q, const uint8_t *sdu, uint32_t sdu_len)
{
	if (q == NULL || sdu == NULL || sdu_len < HAKIOS_BB_QMI_SDU_HDR_LEN) {
		return;
	}
	if (sdu[0] != HAKIOS_BB_QMI_FLAG_RESP) {
		return;
	}
	uint16_t msg_id = bb_rd16(sdu + 3U);
	uint16_t tlv_len = bb_rd16(sdu + 5U);
	if (msg_id != QMUX_WDA_MSG_SET_DATA_FMT ||
	    HAKIOS_BB_QMI_SDU_HDR_LEN + (uint32_t)tlv_len > sdu_len) {
		return;
	}
	const uint8_t *tlvs = sdu + HAKIOS_BB_QMI_SDU_HDR_LEN;
	if (!qmi_tlv_stream_valid(tlvs, tlv_len)) {
		return;
	}
	uint16_t vl = 0U;
	const uint8_t *rv = qmi_tlv_find(tlvs, tlv_len, 0x02U, &vl);
	if (rv == NULL || vl < 4U || bb_rd16(rv) != 0U) {
		return;
	}
	uint32_t ul_proto = 0U, dl_proto = 0U;
	const uint8_t *uv = qmi_tlv_find(tlvs, tlv_len, 0x12U, &vl);
	if (uv != NULL && vl >= 4U) {
		ul_proto = bb_rd32(uv);
	}
	const uint8_t *dv = qmi_tlv_find(tlvs, tlv_len, 0x13U, &vl);
	if (dv != NULL && vl >= 4U) {
		dl_proto = bb_rd32(dv);
	}
	if (!qmux_wda_is_supported_qmap(ul_proto) && !qmux_wda_is_supported_qmap(dl_proto)) {
		return;
	}
	struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	hakios_bb_qmap_cb_fn cb = (st != NULL) ? st->qmap_cb : NULL;
	void *cb_ctx = (st != NULL) ? st->qmap_ctx : NULL;
	if (cb == NULL) {
		cb = __atomic_load_n(&g_default_qmap_cb, __ATOMIC_ACQUIRE);
		cb_ctx = __atomic_load_n(&g_default_qmap_ctx, __ATOMIC_ACQUIRE);
	}
	if (cb != NULL) {
		cb(cb_ctx, ul_proto, dl_proto);
	}
}

static const struct hakios_bb_qmi_server *
qmux_server_find(const struct hakios_bb_qmux *q, uint32_t service)
{
	const struct hakios_bb_qmi_server *best = NULL;
	for (uint32_t i = 0U; i < HAKIOS_BB_MAX_SERVERS; i++) {
		const struct hakios_bb_qmi_server *s = &q->servers[i];
		if (s->present != 0U && s->service == service) {
			if (best == NULL || s->instance < best->instance) {
				best = s;
			}
		}
	}
	return best;
}

static int
qmux_client_find(const struct hakios_bb_qmux *q, uint32_t channel, uint32_t service, uint32_t cid)
{
	for (uint32_t i = 0U; i < HAKIOS_BB_MAX_CLIENTS; i++) {
		const struct hakios_bb_qmi_client *c = &q->clients[i];
		if (c->used != 0U && c->channel == channel && c->service == service && c->cid == cid) {
			return (int)i;
		}
	}
	return -1;
}

static bool
qmux_nas_txn_in_use(const struct qmux_wds_state *st, uint8_t sub, uint16_t mux_txn)
{
	for (uint32_t i = 0U; i < QMUX_NAS_TXN_MAP_CAP; i++) {
		if (st->nas_txn[i].used != 0U && st->nas_txn[i].sub == sub &&
		    st->nas_txn[i].mux_txn == mux_txn) {
			return true;
		}
	}
	return false;
}

static uint16_t
qmux_nas_txn_alloc(struct qmux_wds_state *st, uint8_t sub, uint8_t slot, uint8_t channel,
    uint8_t cid, uint16_t host_txn, uint16_t msg_id, uint8_t is_bind,
    struct qmux_nas_txn_entry **out_ent)
{
	/* Preserve host_txn verbatim whenever it does not collide with an in-flight txn on this sub */
	uint16_t mux_txn = host_txn;
	if (mux_txn == 0U || qmux_nas_txn_in_use(st, sub, mux_txn)) {
		for (uint32_t tries = 0U; tries < 0x10000U; tries++) {
			uint16_t cand = ++st->nas_next_txn;
			if (cand == 0U) {
				cand = ++st->nas_next_txn;
			}
			if (!qmux_nas_txn_in_use(st, sub, cand)) {
				mux_txn = cand;
				break;
			}
		}
	}

	struct qmux_nas_txn_entry *free_e = NULL;
	struct qmux_nas_txn_entry *oldest = &st->nas_txn[0];
	for (uint32_t i = 0U; i < QMUX_NAS_TXN_MAP_CAP; i++) {
		struct qmux_nas_txn_entry *e = &st->nas_txn[i];
		if (e->used == 0U) {
			free_e = e;
			break;
		}
		if (e->seq < oldest->seq) {
			oldest = e;
		}
	}
	struct qmux_nas_txn_entry *dst = (free_e != NULL) ? free_e : oldest;
	memset(dst, 0, sizeof(*dst));
	dst->used = 1U;
	dst->sub = sub;
	dst->slot = slot;
	dst->channel = channel;
	dst->cid = cid;
	dst->is_bind = is_bind;
	dst->host_txn = host_txn;
	dst->mux_txn = mux_txn;
	dst->msg_id = msg_id;
	dst->seq = ++st->nas_txn_seq;
	if (out_ent != NULL) {
		*out_ent = dst;
	}
	return mux_txn;
}

static bool
qmux_nas_txn_take(struct qmux_wds_state *st, uint8_t sub, uint16_t mux_txn,
    struct qmux_nas_txn_entry *out)
{
	if (st == NULL || out == NULL) {
		return false;
	}
	for (uint32_t i = 0U; i < QMUX_NAS_TXN_MAP_CAP; i++) {
		struct qmux_nas_txn_entry *e = &st->nas_txn[i];
		if (e->used != 0U && e->sub == sub && e->mux_txn == mux_txn) {
			*out = *e;
			memset(e, 0, sizeof(*e));
			return true;
		}
	}
	return false;
}

static void
qmux_nas_reap_unused_pools(struct hakios_bb_qmux *q, struct qmux_wds_state *st)
{
	if (q == NULL || st == NULL) {
		return;
	}
	bool any_nas_client = false;
	for (uint8_t sub = 0U; sub < HAKIOS_BB_NAS_POOL_SUBS; sub++) {
		bool any_ref = false;
		for (uint32_t i = 0U; i < HAKIOS_BB_NAS_POOL_SLOT_BASE; i++) {
			if (q->clients[i].used != 0U &&
			    q->clients[i].service == HAKIOS_BB_SVC_NAS &&
			    st->nas_cli[i].sub == sub) {
				any_ref = true;
				any_nas_client = true;
				break;
			}
		}
		if (st->nas_pool[sub].used_on_modem == 0U) {
			continue;
		}
		if (!any_ref) {
			st->nas_pool[sub].bound_state = QMUX_NAS_UNBOUND;
			st->nas_pool[sub].used_on_modem = 0U;
			st->nas_pool[sub].release_pending = 1U;
			st->nas_pool[sub].last_sys_mode = 0U;
			st->nas_pool[sub].native_00e4_seen = 0U;
			st->nas_pool[sub].dc_state = QMUX_NAS_DC_IDLE;
			st->nas_pool[sub].dc_retries = 0U;
			st->nas_pool[sub].dc_reapply_cnt = 0U;
			st->nas_pool[sub].dc_rearm_pending = 0U;
			memset(st->nas_pool[sub].ind_reg_mask, 0, sizeof(st->nas_pool[sub].ind_reg_mask));
			for (uint32_t t = 0U; t < QMUX_NAS_TXN_MAP_CAP; t++) {
				if (st->nas_txn[t].used != 0U && st->nas_txn[t].sub == sub) {
					memset(&st->nas_txn[t], 0, sizeof(st->nas_txn[t]));
				}
			}
		}
	}
	if (!any_nas_client) {
		q->active_call_depth = 0U;
	}
}

/*
 * Passive zero-PII QMI UIM (0x002F/0x0032 legacy TLV 0x10 & extended TLV 0x13/0x12,
 * 0x0047/0x0048 slots TLV 0x10, 0x0020 EF readiness), DMS (0x002D/0x0001 op_mode), &
 * NAS (0x0024/0x004D/0x004E/0x004F/0x0051) observer: captures strictly numeric slot
 * presence, SIM/USIM readiness, registration/RAT/ENDC, and integer RSRP/RSRQ/SNR/bars.
 * NEVER reads AID, ICCID, IMSI, IMEI, MSISDN, PLMN, or CellID.
 */
static bool
qmux_radio_parse_uim_cards_block(const uint8_t *v, uint16_t vl, uint32_t start_off,
    uint8_t ncards, uint32_t *slots_out, uint32_t *pres_out, uint32_t *ready_out)
{
	if (v == NULL || ncards > 5U || start_off > (uint32_t)vl) {
		return false;
	}
	uint32_t off = start_off;
	uint32_t pres_mask = 0U;
	uint32_t ready_mask = 0U;
	for (uint8_t c = 0U; c < ncards; c++) {
		if (off + 6U > (uint32_t)vl) {
			return false;
		}
		uint8_t cstate = v[off + 0U];
		uint8_t napps = v[off + 5U];
		if (napps > 20U) {
			return false;
		}
		off += 6U;
		if (c < HAKIOS_BB_SIM_SLOTS && cstate == 1U) {
			pres_mask |= (1U << c);
		}
		for (uint8_t a = 0U; a < napps; a++) {
			if (off + 14U > (uint32_t)vl) {
				return false;
			}
			uint8_t app_type = v[off + 0U];
			uint8_t app_st = v[off + 1U];
			uint8_t aid_len = v[off + 6U];
			uint32_t step = 7U + (uint32_t)aid_len + 7U;
			if (aid_len > 32U || off + step > (uint32_t)vl) {
				return false;
			}
			if (c < HAKIOS_BB_SIM_SLOTS && cstate == 1U &&
			    (app_type == 1U || app_type == 2U) && app_st == 7U) {
				ready_mask |= (1U << c);
			}
			off += step;
		}
	}
	if (off != (uint32_t)vl) {
		return false;
	}
	*slots_out = (ncards > 4U) ? 4U : (uint32_t)ncards;
	*pres_out = pres_mask;
	*ready_out = ready_mask;
	return true;
}

static void
qmux_clear_absent_sim_identities(struct hakios_bb_qmux *q, uint32_t num_slots, uint32_t pres_mask)
{
	if (q == NULL) {
		return;
	}
	uint32_t limit = (num_slots < HAKIOS_BB_SIM_SLOTS) ? num_slots : HAKIOS_BB_SIM_SLOTS;
	for (uint32_t s = 0U; s < limit; s++) {
		uint32_t bit = (1U << s);
		if ((pres_mask & bit) == 0U) {
			if ((q->iccid_valid_mask & bit) != 0U) {
				q->iccid_valid_mask &= ~bit;
				qmux_secure_zero(q->iccid_bcd[s], HAKIOS_BB_ICCID_BCD_LEN);
			}
			if ((q->imsi_valid_mask & bit) != 0U) {
				q->imsi_valid_mask &= ~bit;
				qmux_secure_zero(q->imsi_bcd[s], HAKIOS_BB_IMSI_BCD_LEN);
			}
		}
	}
}

static void
qmux_nas_dc_on_uim(struct hakios_bb_qmux *q, uint8_t prev_pres, uint32_t new_pres,
    uint32_t new_ready, bool has_ready)
{
	if (q == NULL) {
		return;
	}
	struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	if (st == NULL) {
		return;
	}
	for (uint8_t sub = 0U; sub < HAKIOS_BB_NAS_POOL_SUBS; sub++) {
		uint32_t bit = (1U << sub);
		if (((uint32_t)prev_pres & bit) != 0U && (new_pres & bit) == 0U) {
			/* Physical SIM removed: arm DATA_CENTRIC re-apply once USIM READY returns */
			st->nas_pool[sub].dc_rearm_pending = 1U;
		}
		if (has_ready && st->nas_pool[sub].dc_rearm_pending != 0U && (new_ready & bit) != 0U) {
			st->nas_pool[sub].dc_rearm_pending = 0U;
			st->nas_pool[sub].dc_retries = 0U;
			st->nas_pool[sub].dc_reapply_cnt = 0U;
			if (st->nas_pool[sub].dc_state != QMUX_NAS_DC_INFLIGHT) {
				st->nas_pool[sub].dc_state = QMUX_NAS_DC_IDLE;
			}
		}
	}
}

static void
qmux_radio_observe_uim(struct hakios_bb_qmux *q, uint8_t flags, uint16_t msg_id,
    const uint8_t *tlvs, uint32_t tlv_len)
{
	if (tlvs == NULL || !qmi_tlv_stream_valid(tlvs, tlv_len)) {
		return;
	}
	bool is_resp = (flags == HAKIOS_BB_QMI_FLAG_RESP);
	bool is_ind = (flags == HAKIOS_BB_QMI_FLAG_IND);
	if (!is_resp && !is_ind) {
		return;
	}
	if (is_resp) {
		uint16_t rvl = 0U;
		const uint8_t *rv = qmi_tlv_find(tlvs, tlv_len, 0x02U, &rvl);
		if (rv != NULL && (rvl < 4U || bb_rd16(rv) != 0U)) {
			return;
		}
	}

	if ((is_resp && msg_id == QMUX_UIM_MSG_SLOTS_STAT) ||
	    (is_ind && msg_id == QMUX_UIM_MSG_SLOTS_IND)) {
		uint16_t vl = 0U;
		const uint8_t *v = qmi_tlv_find(tlvs, tlv_len, 0x10U, &vl);
		if (v == NULL || vl < 1U) {
			return;
		}
		uint8_t nslots = v[0];
		if (nslots > 4U) {
			return;
		}
		uint32_t off = 1U;
		uint32_t pres_mask = 0U;
		for (uint8_t s = 0U; s < nslots; s++) {
			if (off + 10U > (uint32_t)vl) {
				return;
			}
			uint32_t card_st = bb_rd32(v + off);
			uint8_t iccid_len = v[off + 9U];
			off += 10U;
			if (off + (uint32_t)iccid_len > (uint32_t)vl) {
				return;
			}
			/* Strictly skip ICCID bytes without inspecting content (zero PII) */
			off += (uint32_t)iccid_len;
			if (s < HAKIOS_BB_SIM_SLOTS && card_st == 2U) {
				pres_mask |= (1U << s);
			}
		}
		uint32_t cur_ready = __atomic_load_n(&g_bb_radio_obs.uim_ready_mask, __ATOMIC_ACQUIRE);
		__atomic_store_n(&g_bb_radio_obs.uim_slots, (uint32_t)nslots, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.uim_pres_mask, pres_mask, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.uim_ready_mask, cur_ready & pres_mask, __ATOMIC_RELEASE);
		__atomic_fetch_add(&g_bb_radio_obs.uim_obs_cnt, 1U, __ATOMIC_RELAXED);
		if (q != NULL) {
			uint8_t prev_pres = q->uim_pres_mask;
			q->uim_pres_mask = (uint8_t)(pres_mask & 0x03U);
			qmux_nas_dc_on_uim(q, prev_pres, pres_mask, cur_ready & pres_mask, false);
		}
		qmux_clear_absent_sim_identities(q, (uint32_t)nslots, pres_mask);
		return;
	}

	if ((is_resp && msg_id == QMUX_UIM_MSG_CARD_STAT) ||
	    (is_ind && msg_id == QMUX_UIM_MSG_CARD_IND)) {
		uint32_t slots = 0U, pres_mask = 0U, ready_mask = 0U;
		bool parsed = false;
		/* Extended Card Status first: TLV 0x13 in 0x002F RESP, TLV 0x12 in 0x0032 IND */
		uint8_t ext_tlv = is_ind ? 0x12U : 0x13U;
		uint16_t vl = 0U;
		const uint8_t *v = qmi_tlv_find(tlvs, tlv_len, ext_tlv, &vl);
		if (v != NULL && vl >= 3U) {
			uint8_t n_gw = v[0];
			uint32_t off = 1U + 2U * (uint32_t)n_gw;
			if (n_gw <= 5U && off < (uint32_t)vl) {
				uint8_t n_1x = v[off++];
				if (n_1x <= 5U && off + 2U * (uint32_t)n_1x < (uint32_t)vl) {
					off += 2U * (uint32_t)n_1x;
					uint8_t ncards = v[off++];
					parsed = qmux_radio_parse_uim_cards_block(v, vl, off, ncards,
					    &slots, &pres_mask, &ready_mask);
				}
			}
		}
		/* Legacy Card Status fallback: TLV 0x10 */
		if (!parsed) {
			v = qmi_tlv_find(tlvs, tlv_len, 0x10U, &vl);
			if (v != NULL && vl >= 9U) {
				parsed = qmux_radio_parse_uim_cards_block(v, vl, 9U, v[8],
				    &slots, &pres_mask, &ready_mask);
			}
		}
		if (!parsed) {
			return;
		}
		__atomic_store_n(&g_bb_radio_obs.uim_slots, slots, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.uim_pres_mask, pres_mask, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.uim_ready_mask, ready_mask, __ATOMIC_RELEASE);
		__atomic_fetch_add(&g_bb_radio_obs.uim_obs_cnt, 1U, __ATOMIC_RELAXED);
		if (q != NULL) {
			uint8_t prev_pres = q->uim_pres_mask;
			q->uim_pres_mask = (uint8_t)(pres_mask & 0x03U);
			qmux_nas_dc_on_uim(q, prev_pres, pres_mask, ready_mask, true);
		}
		qmux_clear_absent_sim_identities(q, slots, pres_mask);
	}
}

static void
qmux_radio_observe_uim_ef_ready(struct hakios_bb_qmux *q, uint8_t sim_slot, bool is_imsi)
{
	if (sim_slot >= HAKIOS_BB_SIM_SLOTS) {
		return;
	}
	uint32_t bit = (1U << sim_slot);
	uint32_t min_slots = (uint32_t)sim_slot + 1U;
	uint32_t cur_slots = __atomic_load_n(&g_bb_radio_obs.uim_slots, __ATOMIC_ACQUIRE);
	if (cur_slots < min_slots) {
		__atomic_store_n(&g_bb_radio_obs.uim_slots, min_slots, __ATOMIC_RELEASE);
	}
	__atomic_fetch_or(&g_bb_radio_obs.uim_pres_mask, bit, __ATOMIC_RELEASE);
	if (is_imsi) {
		uint32_t rdy = __atomic_fetch_or(&g_bb_radio_obs.uim_ready_mask, bit, __ATOMIC_RELEASE) | bit;
		if (q != NULL) {
			uint8_t prev_pres = q->uim_pres_mask;
			q->uim_pres_mask |= (uint8_t)bit;
			qmux_nas_dc_on_uim(q, prev_pres, (uint32_t)q->uim_pres_mask, rdy, true);
		}
	}
	__atomic_fetch_add(&g_bb_radio_obs.uim_obs_cnt, 1U, __ATOMIC_RELAXED);
}

static void
qmux_radio_observe_dms(struct hakios_bb_qmux *q, uint8_t flags, uint16_t msg_id,
    const uint8_t *tlvs, uint32_t tlv_len)
{
	if (tlvs == NULL || !qmi_tlv_stream_valid(tlvs, tlv_len)) {
		return;
	}
	uint8_t op = 0U;
	bool got_op = false;
	if (flags == HAKIOS_BB_QMI_FLAG_RESP && msg_id == QMUX_DMS_MSG_GET_OP) {
		uint16_t rvl = 0U, ovl = 0U;
		const uint8_t *rv = qmi_tlv_find(tlvs, tlv_len, 0x02U, &rvl);
		if (rv != NULL && (rvl < 4U || bb_rd16(rv) != 0U)) {
			return;
		}
		const uint8_t *ov = qmi_tlv_find(tlvs, tlv_len, 0x01U, &ovl);
		if (ov != NULL && ovl >= 1U) {
			op = ov[0];
			got_op = true;
		}
	} else if (flags == HAKIOS_BB_QMI_FLAG_IND && msg_id == QMUX_DMS_MSG_EVENT_IND) {
		uint16_t ovl = 0U;
		const uint8_t *ov = qmi_tlv_find(tlvs, tlv_len, 0x14U, &ovl);
		if (ov != NULL && ovl >= 1U) {
			op = ov[0];
			got_op = true;
		}
	}
	if (!got_op) {
		return;
	}
	if (q != NULL) {
		q->last_dms_op_mode = op;
		q->dms_op_mode_valid = 1U;
		if (q->host_dms_op_valid == 0U && op == 0U) {
			q->host_dms_op_mode = 0U;
			q->host_dms_op_valid = 1U;
		}
	}
	__atomic_store_n(&g_bb_radio_obs.dms_op_mode, (int32_t)op, __ATOMIC_RELEASE);
	__atomic_fetch_add(&g_bb_radio_obs.dms_obs_cnt, 1U, __ATOMIC_RELAXED);
}

/*
 * Wave 22 / Wave 27: Classify expected modem-side benign WMS probe responses versus real SMS errors.
 *
 * Verified against upstream libqmi (qmi-service-wms.json), oFono (drivers/qmimodem/wms.h),
 * and 23G90 libCommCenterMCommandDrivers.dylib disassembly:
 *   1. QMI_WMS_SET_BROADCAST_ACTIVATION (0x003C): QMISMSCommandDriver::sendSetBroadcastActivation()
 *      configures both 3GPP2/CDMA (mode=0) and 3GPP/GW (mode=1) cell broadcast per SIM.
 *      SM8750 MPSS legitimately returns QMI_ERR_DEVICE_UNSUPPORTED (0x0019) on 3GPP-only
 *      carrier profiles, QMI_ERR_INVALID_OPERATION (0x0046) when CB is inactive/unprovisioned,
 *      and QMI_ERR_DEVICE_NOT_READY (0x0034) during early cold-boot / unregistered secondary slot
 *      (v58-wave17 L3556 cid=1, v58-wave25 L4139 cid=2).
 *   2. QMI_WMS_GET_SMSC_ADDRESS (0x0034): QMISMSCommandDriver::getSmsc() sends a zero-TLV query
 *      during early boot before DMS ONLINE / secondary SIM EF_SMSP readiness; MPSS returns
 *      QMI_ERR_DEVICE_NOT_READY (0x0034) and CommCenter refreshes via 0x0046 SMSC_ADDRESS_IND.
 *   3. QMI_WMS_GET_MESSAGE_WAITING (0x0043): zero-TLV MWI/voicemail query sent during early boot /
 *      on unregistered secondary SIM slot before EF_MWIS readiness (v58-wave17 L3555 cid=1,
 *      v58-wave25 L4141 cid=2); MPSS returns QMI_ERR_DEVICE_NOT_READY (0x0034) and CommCenter
 *      receives asynchronous MWI updates via 0x0001 EVENT_REPORT_IND (ReportMwiMessage TLV 0x12).
 *
 * All real P2P SMS / storage / routing failures (0x0020 RAW_SEND, 0x0021..0x0024, 0x0031..0x0033,
 * 0x0035, 0x0037, 0x0042, 0x0047), any locally synthesized error (local_err != 0), and any
 * unexpected error code on 0x0034/0x003C/0x0043 return false so 100% of real errors stay visible.
 */
bool hakios_bb_qmux_wms_err_is_benign_probe(uint16_t msg_id, uint16_t qmi_err, uint8_t local_err);

bool
hakios_bb_qmux_wms_err_is_benign_probe(uint16_t msg_id, uint16_t qmi_err, uint8_t local_err)
{
	if (local_err != 0U) {
		return false;
	}
	if (msg_id == QMUX_WMS_MSG_SET_BC_ACTIVATION &&
	    (qmi_err == QMUX_QMI_ERR_DEVICE_UNSUPPORTED ||
	     qmi_err == QMUX_QMI_ERR_INVALID_OPERATION ||
	     qmi_err == QMUX_QMI_ERR_DEVICE_NOT_READY)) {
		return true;
	}
	if ((msg_id == QMUX_WMS_MSG_GET_SMSC_ADDR ||
	     msg_id == QMUX_WMS_MSG_GET_MSG_WAITING) &&
	    qmi_err == QMUX_QMI_ERR_DEVICE_NOT_READY) {
		return true;
	}
	return false;
}

bool hakios_bb_qmux_wms_err_is_pre_ims_defer(uint16_t msg_id, uint16_t qmi_err,
    uint8_t local_err, uint32_t *out_dom, uint32_t *out_pdp1, uint32_t *out_fmt);
void hakios_bb_qmux_wms_last_diag(uint32_t *out_ft, uint32_t *out_fc,
    uint32_t *out_rp, uint32_t *out_tp);

/*
 * Wave 23 / Wave 26 / Wave 27: Classify pre-camp / pre-IMS boot-window WMS 0x0020 err=0x0038
 * deferrals versus real SMS errors.
 *
 * Verified on v58-wave18..wave25 live silicon + 23G90 QMISMSCommandDriver::sendSegment
 * disassembly (0x23e1d2d6c->0x23e1d2df0: err=0x38 always schedules retry status=5):
 *   - Strictly requires pdp1_up == 0, qmi_err == 0x0038, rp == 0, tp == 0, local_err == 0.
 *   - Tier 1 (pre-camp cold boot: reg0 == 0 && dom0 == 0, e.g. v58-wave25 L4137 at +1.31s after
 *     DMS ONLINE alongside 0x0034 DEVICE_NOT_READY): zero cellular registration exists so zero
 *     OTA TX is possible; MPSS rejects locally before SIM/NAS ready and may omit TLV 0x13
 *     (ftype=0xFF), attach a local TLV 0x14 cause, or tag local pre-ready failure_type without
 *     any 3GPP RP/TP cause.
 *   - Tier 2 (registered PS-only pre-IMS window: reg0 != 0 || dom0 != 0, pdp1_up == 0, e.g.
 *     v58-wave19..24 & v58-wave25 L5116): defer only TEMPORARY (ftype==0) or omitted TLV 0x13
 *     (ftype==0xFF) with zero RP/TP cause; explicit PERMANENT (ftype==1) once registered MUST
 *     fail closed as P1 wms err.
 *   - Fail-closed: ANY post-IMS failure (pdp1_up!=0), ANY air-interface RP/TP cause (rp!=0||tp!=0),
 *     ANY non-0x0038 error (0x0036/0x003A/0x003B/0x0003/etc.), ANY local bridge error, or ANY
 *     registered PERMANENT failure returns false so 100% of real SMS faults remain P1-visible.
 */
static inline bool
qmux_wms_err_is_pre_ims_defer_fields(uint32_t pdp1_up, uint32_t reg0, uint32_t dom0,
    uint16_t qmi_err, uint32_t ftype, uint32_t rp, uint32_t tp)
{
	if (pdp1_up != 0U || qmi_err != QMUX_QMI_ERR_WMS_DELIVERY_FAIL ||
	    rp != 0U || tp != 0U) {
		return false;
	}
	if (reg0 == 0U && dom0 == 0U) {
		return true;
	}
	return (ftype == 0U || ftype == 0xFFU);
}

bool
hakios_bb_qmux_wms_err_is_pre_ims_defer(uint16_t msg_id, uint16_t qmi_err,
    uint8_t local_err, uint32_t *out_dom, uint32_t *out_pdp1, uint32_t *out_fmt)
{
	uint32_t dom = (msg_id == QMUX_WMS_MSG_RAW_SEND)
	    ? __atomic_load_n(&g_bb_radio_obs.wms_last_dom0, __ATOMIC_ACQUIRE)
	    : __atomic_load_n(&g_bb_radio_obs.srv_domain[0], __ATOMIC_ACQUIRE);
	uint32_t pdp1 = __atomic_load_n(&g_bb_radio_obs.wms_last_pdp1_up, __ATOMIC_ACQUIRE);
	uint32_t fmt = __atomic_load_n(&g_bb_radio_obs.wms_last_fmt, __ATOMIC_ACQUIRE);
	if (out_dom != NULL) {
		*out_dom = dom;
	}
	if (out_pdp1 != NULL) {
		*out_pdp1 = pdp1;
	}
	if (out_fmt != NULL) {
		*out_fmt = fmt;
	}
	if (local_err != 0U || msg_id != QMUX_WMS_MSG_RAW_SEND) {
		return false;
	}
	uint32_t reg0 = __atomic_load_n(&g_bb_radio_obs.wms_last_reg0, __ATOMIC_ACQUIRE);
	uint32_t ftype = __atomic_load_n(&g_bb_radio_obs.wms_last_ftype, __ATOMIC_ACQUIRE);
	uint32_t rp = __atomic_load_n(&g_bb_radio_obs.wms_last_rp, __ATOMIC_ACQUIRE);
	uint32_t tp = __atomic_load_n(&g_bb_radio_obs.wms_last_tp, __ATOMIC_ACQUIRE);
	return qmux_wms_err_is_pre_ims_defer_fields(pdp1, reg0, dom, qmi_err, ftype, rp, tp);
}

void
hakios_bb_qmux_wms_last_diag(uint32_t *out_ft, uint32_t *out_fc,
    uint32_t *out_rp, uint32_t *out_tp)
{
	if (out_ft != NULL) {
		*out_ft = __atomic_load_n(&g_bb_radio_obs.wms_last_ftype, __ATOMIC_ACQUIRE);
	}
	if (out_fc != NULL) {
		*out_fc = __atomic_load_n(&g_bb_radio_obs.wms_last_fcause, __ATOMIC_ACQUIRE);
	}
	if (out_rp != NULL) {
		*out_rp = __atomic_load_n(&g_bb_radio_obs.wms_last_rp, __ATOMIC_ACQUIRE);
	}
	if (out_tp != NULL) {
		*out_tp = __atomic_load_n(&g_bb_radio_obs.wms_last_tp, __ATOMIC_ACQUIRE);
	}
}

bool hakios_bb_qmux_qmi_err_is_benign_probe(uint8_t svc, uint16_t msg_id, uint16_t qmi_err);

/*
 * Wave 24: Classify expected 23G90 CommCenter cold-boot optional QMI probes vs unexpected errors
 * so COM6 serial telemetry drops routine boot chatter without ever hiding real QMI/WMS/Voice/PDN faults.
 */
bool
hakios_bb_qmux_qmi_err_is_benign_probe(uint8_t svc, uint16_t msg_id, uint16_t qmi_err)
{
	if (svc == HAKIOS_BB_SVC_UIM) {
		/* Optional SIM EF probes (READ_TRANSPARENT 0x0020 / GET_FILE_ATTR 0x0024): missing/unprovisioned EF */
		return (msg_id == 0x0020U || msg_id == 0x0024U) &&
		    (qmi_err == 0x0010U || qmi_err == 0x0050U);
	}
	if (svc == HAKIOS_BB_SVC_DMS) {
		return (msg_id == 0x0053U && qmi_err == QMUX_QMI_ERR_DEVICE_UNSUPPORTED) ||
		    (msg_id == 0x0024U && qmi_err == 0x0010U) ||
		    (msg_id == 0x555CU && qmi_err == 0x0039U);
	}
	if (svc == HAKIOS_BB_SVC_NAS) {
		/* Early pre-camp probes before radio settles (GET_SIG_INFO / GET_IMS_PREF / GET_OP_NAME) */
		return (msg_id == QMUX_NAS_MSG_GET_SIG && qmi_err == 0x004AU) ||
		    (msg_id == QMUX_NAS_MSG_GET_IMSP && qmi_err == 0x0003U) ||
		    (msg_id == 0x003BU && qmi_err == 0x0050U);
	}
	if (svc == HAKIOS_BB_SVC_WDS) {
		/* Optional profile/dormancy/attach capability probes (never suppresses START_NET 0x0020 / BIND_MUX 0x00A2) */
		return (msg_id == 0x0030U && qmi_err == 0x000FU) ||
		    (msg_id == 0x003EU && qmi_err == QMUX_QMI_ERR_DEVICE_UNSUPPORTED) ||
		    (msg_id == 0x0085U && qmi_err == 0x004AU);
	}
	if (svc == 0x0AU) { /* QMI CAT optional SIM toolkit event report probe */
		return (msg_id == 0x0001U && qmi_err == 0x0046U);
	}
	if (svc == HAKIOS_BB_SVC_WDA) {
		/* Optional WDA loopback/admin probe (never suppresses SET_DATA_FORMAT 0x0020) */
		return (msg_id == 0x002BU && qmi_err == 0x0003U);
	}
	return false;
}

/*
 * Wave 21 zero-PII passive QMI WMS 0x0020 (RawSend) observer: records strictly numeric
 * TX/TLV13-inject/OK/ERR counts, numeric message format enum (TLV 0x01 byte 0), pdp_ip1
 * readiness, and optional delivery failure TLVs 0x12 (RP/TP), 0x13 (type), 0x14 (cause).
 * NEVER inspects TLV 0x01 PDU payload bytes or phone numbers.
 */
static void
qmux_radio_observe_wms_tx(bool injected_tlv13, uint32_t msg_fmt)
{
	__atomic_store_n(&g_bb_radio_obs.wms_last_fmt, msg_fmt, __ATOMIC_RELEASE);
	__atomic_fetch_add(&g_bb_radio_obs.wms_tx_cnt, 1U, __ATOMIC_RELAXED);
	if (injected_tlv13) {
		__atomic_fetch_add(&g_bb_radio_obs.wms_tlv13_inj_cnt, 1U, __ATOMIC_RELAXED);
	}
}

static void
qmux_radio_observe_wms_rsp(const struct hakios_bb_qmux *q, const uint8_t *tlvs, uint32_t tlv_len)
{
	if (tlvs == NULL || !qmi_tlv_stream_valid(tlvs, tlv_len)) {
		return;
	}
	uint16_t rvl = 0U;
	const uint8_t *rv = qmi_tlv_find(tlvs, tlv_len, 0x02U, &rvl);
	if (rv == NULL || rvl < 4U) {
		return;
	}
	const struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	uint32_t pdp1_up = 0U;
	if (st != NULL) {
		if ((((uint32_t)st->notified_v4 | (uint32_t)st->notified_v6) & (1U << 1)) != 0U) {
			pdp1_up = 1U;
		} else {
			for (uint32_t i = 0U; i < HAKIOS_BB_MAX_CLIENTS; i++) {
				if (st->wds[i].up != 0U && st->wds[i].mux_id == 2U) {
					pdp1_up = 1U;
					break;
				}
			}
		}
	}
	uint32_t reg0 = __atomic_load_n(&g_bb_radio_obs.reg_state[0], __ATOMIC_ACQUIRE);
	uint32_t dom0 = __atomic_load_n(&g_bb_radio_obs.srv_domain[0], __ATOMIC_ACQUIRE);
	__atomic_store_n(&g_bb_radio_obs.wms_last_pdp1_up, pdp1_up, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_last_reg0, reg0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_last_dom0, dom0, __ATOMIC_RELEASE);
	uint16_t res = bb_rd16(rv);
	uint16_t err = bb_rd16(rv + 2U);
	if (res == 0U) {
		__atomic_fetch_add(&g_bb_radio_obs.wms_ok_cnt, 1U, __ATOMIC_RELAXED);
		return;
	}
	uint16_t eff_err = (err != 0U) ? err : res;
	uint32_t ftype = 0xFFU;
	uint32_t fcause = 0xFFU;
	uint32_t rp = 0U;
	uint32_t tp = 0U;
	uint16_t vl = 0U;
	const uint8_t *v;
	if ((v = qmi_tlv_find(tlvs, tlv_len, 0x13U, &vl)) != NULL && vl >= 1U) {
		ftype = (uint32_t)v[0];
	}
	if ((v = qmi_tlv_find(tlvs, tlv_len, 0x14U, &vl)) != NULL && vl >= 1U) {
		fcause = (uint32_t)v[0];
	}
	if ((v = qmi_tlv_find(tlvs, tlv_len, 0x12U, &vl)) != NULL && vl >= 3U) {
		rp = (uint32_t)bb_rd16(v);
		tp = (uint32_t)v[2];
	}
	__atomic_store_n(&g_bb_radio_obs.wms_last_err, (uint32_t)eff_err, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_last_ftype, ftype, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_last_fcause, fcause, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_last_rp, rp, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bb_radio_obs.wms_last_tp, tp, __ATOMIC_RELEASE);
	/* Wave 26 / Wave 27: Stratify pre-camp/pre-IMS 0x0038 deferrals (def=N) from real SMS failures (err=N) */
	if (qmux_wms_err_is_pre_ims_defer_fields(pdp1_up, reg0, dom0, eff_err, ftype, rp, tp)) {
		__atomic_fetch_add(&g_bb_radio_obs.wms_defer_cnt, 1U, __ATOMIC_RELAXED);
	} else {
		__atomic_fetch_add(&g_bb_radio_obs.wms_err_cnt, 1U, __ATOMIC_RELAXED);
	}
}

static void
qmux_radio_clear_sig(uint8_t sub, bool clear_lte, bool clear_nr)
{
	if (sub >= HAKIOS_BB_NAS_POOL_SUBS) {
		return;
	}
	if (clear_lte) {
		__atomic_store_n(&g_bb_radio_obs.lte_sig_valid[sub], 0U, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.lte_rsrp[sub], QMUX_RADIO_SIG_UNAVAIL, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.lte_rsrq[sub], QMUX_RADIO_SIG_UNAVAIL, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.lte_snr_deci[sub], QMUX_RADIO_SIG_UNAVAIL, __ATOMIC_RELEASE);
	}
	if (clear_nr) {
		__atomic_store_n(&g_bb_radio_obs.nr_sig_valid[sub], 0U, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.nr_rsrp[sub], QMUX_RADIO_SIG_UNAVAIL, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.nr_rsrq[sub], QMUX_RADIO_SIG_UNAVAIL, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_radio_obs.nr_snr_deci[sub], QMUX_RADIO_SIG_UNAVAIL, __ATOMIC_RELEASE);
	}
}

static void
qmux_radio_recompute_bars(uint8_t sub, bool allow_hyst)
{
	if (sub >= HAKIOS_BB_NAS_POOL_SUBS) {
		return;
	}
	uint32_t nr_ok = __atomic_load_n(&g_bb_radio_obs.nr_sig_valid[sub], __ATOMIC_ACQUIRE);
	uint32_t lte_ok = __atomic_load_n(&g_bb_radio_obs.lte_sig_valid[sub], __ATOMIC_ACQUIRE);
	uint32_t rat = __atomic_load_n(&g_bb_radio_obs.rat_code[sub], __ATOMIC_ACQUIRE);
	int32_t best_rsrp = QMUX_RADIO_SIG_UNAVAIL;
	if (nr_ok != 0U && lte_ok != 0U) {
		int32_t nr_r = __atomic_load_n(&g_bb_radio_obs.nr_rsrp[sub], __ATOMIC_ACQUIRE);
		int32_t lte_r = __atomic_load_n(&g_bb_radio_obs.lte_rsrp[sub], __ATOMIC_ACQUIRE);
		if (rat == (uint32_t)QMUX_RAT_NR5G_SA) {
			best_rsrp = nr_r;
		} else if (rat == (uint32_t)QMUX_RAT_LTE) {
			best_rsrp = lte_r;
		} else if (nr_r < -115 && lte_r > nr_r) {
			/* EN-DC weak-signal edge: anchor LTE RSRP carries control/VoLTE when NR leg fades */
			best_rsrp = lte_r;
		} else {
			best_rsrp = nr_r;
		}
	} else if (nr_ok != 0U) {
		best_rsrp = __atomic_load_n(&g_bb_radio_obs.nr_rsrp[sub], __ATOMIC_ACQUIRE);
	} else if (lte_ok != 0U) {
		best_rsrp = __atomic_load_n(&g_bb_radio_obs.lte_rsrp[sub], __ATOMIC_ACQUIRE);
	}
	uint32_t prev_bars = __atomic_load_n(&g_bb_radio_obs.sig_bars[sub], __ATOMIC_ACQUIRE);
	uint32_t bars = allow_hyst ? qmux_radio_rsrp_to_bars_hyst(best_rsrp, prev_bars)
	    : qmux_radio_rsrp_to_bars(best_rsrp);
	__atomic_store_n(&g_bb_radio_obs.sig_bars[sub], bars, __ATOMIC_RELEASE);
}

static void
qmux_radio_observe_nas(uint8_t sub, uint8_t flags, uint16_t msg_id,
    const uint8_t *tlvs, uint32_t tlv_len)
{
	if (sub >= HAKIOS_BB_NAS_POOL_SUBS || tlvs == NULL || !qmi_tlv_stream_valid(tlvs, tlv_len)) {
		return;
	}
	if (msg_id == QMUX_NAS_MSG_SYS_INFO || msg_id == QMUX_NAS_MSG_SYS_IND) {
		bool is_ind = (flags == HAKIOS_BB_QMI_FLAG_IND);
		uint16_t vl = 0U;
		uint8_t g_srv = 0xFFU, w_srv = 0xFFU, l_srv = 0xFFU, n_srv = 0xFFU;
		uint8_t l_true_srv = 0xFFU, l_pref_data = 0xFFU;
		uint32_t endc = __atomic_load_n(&g_bb_radio_obs.endc_avail[sub], __ATOMIC_ACQUIRE);
		uint32_t dcnr = __atomic_load_n(&g_bb_radio_obs.dcnr_restrict[sub], __ATOMIC_ACQUIRE);
		bool saw_endc_tlv = false;
		bool saw_dcnr_tlv = false;
		const uint8_t *v;
		if ((v = qmi_tlv_find(tlvs, tlv_len, 0x12U, &vl)) != NULL && vl >= 1U) {
			g_srv = v[0];
		}
		if ((v = qmi_tlv_find(tlvs, tlv_len, 0x13U, &vl)) != NULL && vl >= 1U) {
			w_srv = v[0];
		}
		if ((v = qmi_tlv_find(tlvs, tlv_len, 0x14U, &vl)) != NULL && vl >= 1U) {
			l_srv = v[0];
			if (vl >= 2U) {
				l_true_srv = v[1];
			}
			if (vl >= 3U) {
				l_pref_data = v[2];
			}
		}
		uint8_t nr_tlv = is_ind ? 0x4CU : 0x4AU;
		v = qmi_tlv_find(tlvs, tlv_len, nr_tlv, &vl);
		if (v == NULL && msg_id == QMUX_NAS_MSG_SYS_INFO && is_ind) {
			v = qmi_tlv_find(tlvs, tlv_len, 0x4AU, &vl);
		}
		if (v != NULL && vl >= 1U) {
			n_srv = v[0];
		}
		uint8_t endc_tlv = is_ind ? 0x50U : 0x4EU;
		uint8_t dcnr_tlv = is_ind ? 0x51U : 0x4FU;
		if ((v = qmi_tlv_find(tlvs, tlv_len, endc_tlv, &vl)) != NULL && vl >= 1U) {
			endc = (v[0] != 0U) ? 1U : 0U;
			saw_endc_tlv = true;
		}
		if ((v = qmi_tlv_find(tlvs, tlv_len, dcnr_tlv, &vl)) != NULL && vl >= 1U) {
			dcnr = (v[0] != 0U) ? 1U : 0U;
			saw_dcnr_tlv = true;
		}
		if (l_srv != 2U && n_srv != 2U) {
			if (!saw_endc_tlv) {
				endc = 0U;
			}
			if (!saw_dcnr_tlv) {
				dcnr = 0U;
			}
		}
		uint32_t rat = (uint32_t)QMUX_RAT_NONE;
		uint32_t srv = 0U;
		if (n_srv == 2U) {
			rat = (uint32_t)QMUX_RAT_NR5G_SA;
			srv = 2U;
		} else if (l_srv == 2U) {
			rat = (endc != 0U && dcnr == 0U) ? (uint32_t)QMUX_RAT_NR5G_NSA : (uint32_t)QMUX_RAT_LTE;
			srv = 2U;
		} else if (w_srv == 2U) {
			rat = (uint32_t)QMUX_RAT_WCDMA;
			srv = 2U;
		} else if (g_srv == 2U) {
			rat = (uint32_t)QMUX_RAT_GSM;
			srv = 2U;
		} else if (n_srv == 1U || l_srv == 1U || w_srv == 1U || g_srv == 1U) {
			srv = 1U;
		}
		if (g_srv != 0xFFU || w_srv != 0xFFU || l_srv != 0xFFU || n_srv != 0xFFU) {
			uint32_t prev_rat = __atomic_load_n(&g_bb_radio_obs.rat_code[sub], __ATOMIC_ACQUIRE);
			/*
			 * Wave 24 5G NR NSA/LTE anti-jitter: hold NR5G_NSA across a single transient
			 * RRC-idle EN-DC SCG-release IND (endc=0, dcnr=0) while NR RSRP >= -110 dBm.
			 * Explicit DCNR restriction (dcnr=1), authoritative 0x004D RESP, weak/absent NR,
			 * OOS, or 2nd consecutive endc=0 IND transitions immediately with zero stale lag.
			 */
			if (is_ind && l_srv == 2U && n_srv != 2U &&
			    rat == (uint32_t)QMUX_RAT_LTE &&
			    prev_rat == (uint32_t)QMUX_RAT_NR5G_NSA &&
			    dcnr == 0U &&
			    __atomic_load_n(&g_bb_radio_obs.nr_sig_valid[sub], __ATOMIC_ACQUIRE) != 0U &&
			    __atomic_load_n(&g_bb_radio_obs.nr_rsrp[sub], __ATOMIC_ACQUIRE) >= -110) {
				uint32_t streak = __atomic_add_fetch(&g_bb_radio_obs.endc_drop_streak[sub], 1U, __ATOMIC_ACQ_REL);
				if (streak < 2U) {
					rat = (uint32_t)QMUX_RAT_NR5G_NSA;
					endc = 1U;
					__atomic_fetch_add(&g_bb_radio_obs.rat_jitter_suppressed, 1U, __ATOMIC_RELAXED);
				} else {
					__atomic_store_n(&g_bb_radio_obs.endc_drop_streak[sub], 0U, __ATOMIC_RELEASE);
				}
			} else {
				__atomic_store_n(&g_bb_radio_obs.endc_drop_streak[sub], 0U, __ATOMIC_RELEASE);
			}
			/* Optional LTE/NR5G System Info srv_domain (0=NONE, 1=CS, 2=PS, 3=CS_PS); LTE=0x19, WCDMA=0x18 */
			int l_dom = -1, l_cap = -1, l_roam = -1, l_forb = -1;
			const uint8_t *lv19 = qmi_tlv_find(tlvs, tlv_len, 0x19U, &vl);
			if (lv19 != NULL) {
				if (vl >= 2U && lv19[0] != 0U) {
					l_dom = (int)lv19[1];
				}
				if (vl >= 4U && lv19[2] != 0U) {
					l_cap = (int)lv19[3];
				}
				if (vl >= 6U && lv19[4] != 0U) {
					l_roam = (int)lv19[5];
				}
				if (vl >= 8U && lv19[6] != 0U) {
					l_forb = (int)lv19[7];
				}
			}
			const uint8_t *dv = NULL;
			if (n_srv == 2U) {
				dv = qmi_tlv_find(tlvs, tlv_len, is_ind ? 0x4DU : 0x4BU, &vl);
			} else if (lv19 != NULL && l_dom >= 0 && l_dom <= 4) {
				dv = lv19;
				vl = 2U;
			} else {
				dv = qmi_tlv_find(tlvs, tlv_len, 0x18U, &vl);
			}
			if (dv != NULL && vl >= 2U && dv[0] != 0U && dv[1] <= 4U) {
				__atomic_store_n(&g_bb_radio_obs.srv_domain[sub],
				    (dv[1] <= 3U) ? (uint32_t)dv[1] : 0U, __ATOMIC_RELEASE);
			}
#ifdef KERNEL
			/* Wave-104e: edge-triggered, bounded (<=16), zero-PII LTE SYS_INFO transition diagnostic */
			if (sub == 0U && l_srv != 0xFFU) {
				uint32_t sig_state = ((uint32_t)l_srv) |
				    ((uint32_t)l_true_srv << 8) |
				    ((uint32_t)((l_dom >= 0) ? (l_dom & 0xFF) : 0xFF) << 16) |
				    ((uint32_t)n_srv << 24);
				uint32_t prev_sig = __atomic_exchange_n(&g_nas_lte_prev[sub], sig_state,
				    __ATOMIC_ACQ_REL);
				if (prev_sig != sig_state &&
				    __atomic_fetch_add(&g_nas_lte_log_cnt, 1U, __ATOMIC_RELAXED) < 16U) {
					int t26 = -1, t28 = -1;
					uint16_t ivl = 0U;
					const uint8_t *iv = qmi_tlv_find(tlvs, tlv_len, 0x26U, &ivl);
					if (iv != NULL && ivl >= 1U) {
						t26 = (int)iv[0];
					}
					iv = qmi_tlv_find(tlvs, tlv_len, 0x28U, &ivl);
					if (iv != NULL && ivl >= 1U) {
						t28 = (int)iv[0];
					}
					printf("HakiosBaseband: nas_%04x sub=%u lte(srv=%u,true=%u,pref=%u,dom=%d,cap=%d,roam=%d,forb=%d) t26=%d t28=%d gw=%u/%u nr=%u endc=%u/%u\n",
					    (unsigned)msg_id, (unsigned)sub,
					    (unsigned)l_srv, (unsigned)l_true_srv, (unsigned)l_pref_data,
					    l_dom, l_cap, l_roam, l_forb, t26, t28,
					    (unsigned)g_srv, (unsigned)w_srv, (unsigned)n_srv,
					    (unsigned)endc, (unsigned)dcnr);
				}
			}
#else
			(void)l_true_srv;
			(void)l_pref_data;
			(void)l_cap;
			(void)l_roam;
			(void)l_forb;
#endif
			__atomic_store_n(&g_bb_radio_obs.srv_status[sub], srv, __ATOMIC_RELEASE);
			__atomic_store_n(&g_bb_radio_obs.rat_code[sub], rat, __ATOMIC_RELEASE);
			__atomic_store_n(&g_bb_radio_obs.endc_avail[sub], endc, __ATOMIC_RELEASE);
			__atomic_store_n(&g_bb_radio_obs.dcnr_restrict[sub], dcnr, __ATOMIC_RELEASE);
			if (srv == 2U) {
				__atomic_store_n(&g_bb_radio_obs.reg_state[sub], 1U, __ATOMIC_RELEASE);
				if (rat == (uint32_t)QMUX_RAT_LTE) {
					qmux_radio_clear_sig(sub, false, true);
					qmux_radio_recompute_bars(sub, false);
				} else if (rat == (uint32_t)QMUX_RAT_WCDMA || rat == (uint32_t)QMUX_RAT_GSM) {
					qmux_radio_clear_sig(sub, true, true);
					qmux_radio_recompute_bars(sub, false);
				} else if (rat == (uint32_t)QMUX_RAT_NR5G_SA && l_srv != 2U) {
					qmux_radio_clear_sig(sub, true, false);
					qmux_radio_recompute_bars(sub, false);
				} else if (rat != prev_rat) {
					qmux_radio_recompute_bars(sub, false);
				}
			} else if (srv == 0U) {
				__atomic_store_n(&g_bb_radio_obs.reg_state[sub], 0U, __ATOMIC_RELEASE);
				__atomic_store_n(&g_bb_radio_obs.srv_domain[sub], 0U, __ATOMIC_RELEASE);
				qmux_radio_clear_sig(sub, true, true);
				__atomic_store_n(&g_bb_radio_obs.sig_bars[sub], 0U, __ATOMIC_RELEASE);
			} else {
				__atomic_store_n(&g_bb_radio_obs.reg_state[sub], 0U, __ATOMIC_RELEASE);
				if (n_srv != 1U && n_srv != 2U) {
					qmux_radio_clear_sig(sub, false, true);
					qmux_radio_recompute_bars(sub, false);
				}
			}
			__atomic_fetch_add(&g_bb_radio_obs.nas_obs_cnt[sub], 1U, __ATOMIC_RELAXED);
		}
	} else if (msg_id == QMUX_NAS_MSG_SERVING) {
		uint16_t vl = 0U;
		const uint8_t *v = qmi_tlv_find(tlvs, tlv_len, 0x01U, &vl);
		if (v != NULL && vl >= 5U && (uint32_t)vl == 5U + (uint32_t)v[4]) {
			uint32_t reg = (uint32_t)v[0];
			__atomic_store_n(&g_bb_radio_obs.reg_state[sub], reg, __ATOMIC_RELEASE);
			if (reg == 1U) {
				uint32_t dom = ((v[1] == 1U) ? 1U : 0U) | ((v[2] == 1U) ? 2U : 0U);
				__atomic_store_n(&g_bb_radio_obs.srv_domain[sub], dom, __ATOMIC_RELEASE);
				uint32_t best = (uint32_t)QMUX_RAT_NONE;
				for (uint8_t i = 0U; i < v[4]; i++) {
					uint8_t rcode = v[5U + i];
					if (rcode == QMUX_NAS_SYS_MODE_NR5G) {
						best = (uint32_t)QMUX_RAT_NR5G_SA;
						break;
					}
					if (rcode == QMUX_NAS_SYS_MODE_LTE && best < (uint32_t)QMUX_RAT_LTE) {
						uint32_t endc = __atomic_load_n(&g_bb_radio_obs.endc_avail[sub], __ATOMIC_ACQUIRE);
						uint32_t dcnr = __atomic_load_n(&g_bb_radio_obs.dcnr_restrict[sub], __ATOMIC_ACQUIRE);
						best = (endc != 0U && dcnr == 0U) ? (uint32_t)QMUX_RAT_NR5G_NSA : (uint32_t)QMUX_RAT_LTE;
					} else if (rcode == QMUX_NAS_SYS_MODE_WCDMA && best < (uint32_t)QMUX_RAT_WCDMA) {
						best = (uint32_t)QMUX_RAT_WCDMA;
					} else if (rcode == QMUX_NAS_SYS_MODE_GSM && best < (uint32_t)QMUX_RAT_GSM) {
						best = (uint32_t)QMUX_RAT_GSM;
					}
				}
				/* Guard authoritative 0x004D/0x004E NR5G_SA against legacy 0x0024 LTE-only reports */
				uint32_t prev_rat = __atomic_load_n(&g_bb_radio_obs.rat_code[sub], __ATOMIC_ACQUIRE);
				if (best == (uint32_t)QMUX_RAT_LTE &&
				    prev_rat == (uint32_t)QMUX_RAT_NR5G_SA &&
				    __atomic_load_n(&g_bb_radio_obs.nr_sig_valid[sub], __ATOMIC_ACQUIRE) != 0U) {
					best = prev_rat;
					__atomic_fetch_add(&g_bb_radio_obs.rat_jitter_suppressed, 1U, __ATOMIC_RELAXED);
				}
				__atomic_store_n(&g_bb_radio_obs.srv_status[sub], 2U, __ATOMIC_RELEASE);
				if (best != (uint32_t)QMUX_RAT_NONE) {
					__atomic_store_n(&g_bb_radio_obs.rat_code[sub], best, __ATOMIC_RELEASE);
				}
			} else if (reg == 0U) {
				__atomic_store_n(&g_bb_radio_obs.srv_status[sub], 0U, __ATOMIC_RELEASE);
				__atomic_store_n(&g_bb_radio_obs.srv_domain[sub], 0U, __ATOMIC_RELEASE);
				__atomic_store_n(&g_bb_radio_obs.rat_code[sub], (uint32_t)QMUX_RAT_NONE, __ATOMIC_RELEASE);
				__atomic_store_n(&g_bb_radio_obs.endc_avail[sub], 0U, __ATOMIC_RELEASE);
				__atomic_store_n(&g_bb_radio_obs.dcnr_restrict[sub], 0U, __ATOMIC_RELEASE);
				__atomic_store_n(&g_bb_radio_obs.endc_drop_streak[sub], 0U, __ATOMIC_RELEASE);
				qmux_radio_clear_sig(sub, true, true);
				__atomic_store_n(&g_bb_radio_obs.sig_bars[sub], 0U, __ATOMIC_RELEASE);
			}
			__atomic_fetch_add(&g_bb_radio_obs.nas_obs_cnt[sub], 1U, __ATOMIC_RELAXED);
		}
	} else if (msg_id == QMUX_NAS_MSG_GET_SIG || msg_id == QMUX_NAS_MSG_SIG_IND) {
		if (flags == HAKIOS_BB_QMI_FLAG_RESP) {
			uint16_t rvl = 0U;
			const uint8_t *rv = qmi_tlv_find(tlvs, tlv_len, 0x02U, &rvl);
			if (rv != NULL && (rvl < 4U || bb_rd16(rv) != 0U)) {
				return;
			}
		}
		uint16_t vl = 0U;
		const uint8_t *v;
		bool saw_lte_tlv = false;
		bool saw_nr_tlv = false;
		bool valid_lte = false;
		bool valid_nr = false;
		bool cleared_any = false;
		if ((v = qmi_tlv_find(tlvs, tlv_len, 0x14U, &vl)) != NULL && vl >= 6U) {
			saw_lte_tlv = true;
			int32_t rsrq = (int32_t)(int8_t)v[1];
			int32_t rsrp = (int32_t)(int16_t)bb_rd16(v + 2U);
			int32_t snr = (int32_t)(int16_t)bb_rd16(v + 4U);
			if (rsrp >= -140 && rsrp <= -40) {
				__atomic_store_n(&g_bb_radio_obs.lte_rsrp[sub], rsrp, __ATOMIC_RELEASE);
				__atomic_store_n(&g_bb_radio_obs.lte_rsrq[sub],
				    (rsrq >= -40 && rsrq <= 20) ? rsrq : QMUX_RADIO_SIG_UNAVAIL, __ATOMIC_RELEASE);
				__atomic_store_n(&g_bb_radio_obs.lte_snr_deci[sub],
				    (snr >= -200 && snr <= 400) ? snr : QMUX_RADIO_SIG_UNAVAIL, __ATOMIC_RELEASE);
				__atomic_store_n(&g_bb_radio_obs.lte_sig_valid[sub], 1U, __ATOMIC_RELEASE);
				valid_lte = true;
			} else {
				qmux_radio_clear_sig(sub, true, false);
				cleared_any = true;
			}
		}
		if ((v = qmi_tlv_find(tlvs, tlv_len, 0x17U, &vl)) != NULL && vl >= 4U) {
			saw_nr_tlv = true;
			int32_t rsrp = (int32_t)(int16_t)bb_rd16(v + 0U);
			int32_t snr = (int32_t)(int16_t)bb_rd16(v + 2U);
			int32_t rsrq = QMUX_RADIO_SIG_UNAVAIL;
			if (vl >= 6U) {
				rsrq = (int32_t)(int16_t)bb_rd16(v + 4U);
			} else {
				uint16_t vl18 = 0U;
				const uint8_t *v18 = qmi_tlv_find(tlvs, tlv_len, 0x18U, &vl18);
				if (v18 != NULL && vl18 >= 2U) {
					rsrq = (int32_t)(int16_t)bb_rd16(v18);
				}
			}
			if (rsrp >= -156 && rsrp <= -31) {
				__atomic_store_n(&g_bb_radio_obs.nr_rsrp[sub], rsrp, __ATOMIC_RELEASE);
				__atomic_store_n(&g_bb_radio_obs.nr_snr_deci[sub],
				    (snr >= -230 && snr <= 400) ? snr : QMUX_RADIO_SIG_UNAVAIL, __ATOMIC_RELEASE);
				__atomic_store_n(&g_bb_radio_obs.nr_rsrq[sub],
				    (rsrq >= -43 && rsrq <= 20) ? rsrq : QMUX_RADIO_SIG_UNAVAIL, __ATOMIC_RELEASE);
				__atomic_store_n(&g_bb_radio_obs.nr_sig_valid[sub], 1U, __ATOMIC_RELEASE);
				valid_nr = true;
			} else {
				qmux_radio_clear_sig(sub, false, true);
				cleared_any = true;
			}
		}
		/*
		 * Full GET_SIG_INFO (0x004F RESP) reports every active RAT simultaneously, so an
		 * omitted leg clears stale readings; delta SIG_INFO_IND (0x0051) only clears an
		 * omitted leg when observed RAT already dropped off that leg.
		 */
		uint32_t cur_rat = __atomic_load_n(&g_bb_radio_obs.rat_code[sub], __ATOMIC_ACQUIRE);
		if (flags == HAKIOS_BB_QMI_FLAG_RESP) {
			if (valid_lte && !saw_nr_tlv) {
				qmux_radio_clear_sig(sub, false, true);
			} else if (valid_nr && !saw_lte_tlv) {
				qmux_radio_clear_sig(sub, true, false);
			}
		} else if (flags == HAKIOS_BB_QMI_FLAG_IND) {
			if (valid_lte && !saw_nr_tlv && cur_rat == (uint32_t)QMUX_RAT_LTE) {
				qmux_radio_clear_sig(sub, false, true);
			} else if (valid_nr && !saw_lte_tlv && cur_rat == (uint32_t)QMUX_RAT_NR5G_SA) {
				qmux_radio_clear_sig(sub, true, false);
			}
		}
		if (valid_lte || valid_nr || cleared_any) {
			qmux_radio_recompute_bars(sub, true);
			__atomic_fetch_add(&g_bb_radio_obs.sig_obs_cnt[sub], 1U, __ATOMIC_RELAXED);
		}
	} else if (msg_id == QMUX_NAS_MSG_GET_SYS_SEL) {
#ifdef KERNEL
		if (sub < HAKIOS_BB_NAS_POOL_SUBS) {
			if (flags == HAKIOS_BB_QMI_FLAG_RESP) {
				uint16_t rvl = 0U;
				const uint8_t *rv = qmi_tlv_find(tlvs, tlv_len, 0x02U, &rvl);
				if (rv != NULL && (rvl < 4U || bb_rd16(rv) != 0U)) {
					return;
				}
			}
			int t18 = -1, t1f = -1, t20 = -1, t2e = -1;
			uint16_t vl = 0U;
			const uint8_t *v;
			if ((v = qmi_tlv_find(tlvs, tlv_len, 0x18U, &vl)) != NULL && vl >= 4U) {
				t18 = (int)bb_rd32(v);
			}
			if ((v = qmi_tlv_find(tlvs, tlv_len, QMUX_NAS_TLV_GET_USAGE, &vl)) != NULL && vl >= 4U) {
				t1f = (int)bb_rd32(v);
			}
			if ((v = qmi_tlv_find(tlvs, tlv_len, 0x20U, &vl)) != NULL && vl >= 4U) {
				t20 = (int)bb_rd32(v);
			}
			if ((v = qmi_tlv_find(tlvs, tlv_len, 0x2EU, &vl)) != NULL && vl >= 4U) {
				t2e = (int)bb_rd32(v);
			}
			if (t18 >= 0 || t1f >= 0 || t20 >= 0 || t2e >= 0) {
				uint32_t sig = ((uint32_t)(t18 & 0xFF) << 24) |
				    ((uint32_t)(t1f & 0xFF) << 16) |
				    ((uint32_t)(t20 & 0xFF) << 8) |
				    (uint32_t)(t2e & 0xFF);
				uint32_t prev = __atomic_exchange_n(&g_nas_34_prev[sub], sig, __ATOMIC_ACQ_REL);
				if (prev != sig &&
				    __atomic_fetch_add(&g_nas_34_log_cnt, 1U, __ATOMIC_RELAXED) < 16U) {
					printf("HakiosBaseband: nas_0034 sub=%u usage=%d dom=%d vdom=%d nrdis=%d\n",
					    (unsigned)sub, t1f, t18, t20, t2e);
				}
			}
		}
#endif
	}
}

size_t
hakios_bb_qmux_format_radio_stats(char *buf, size_t cap)
{
	if (buf == NULL || cap == 0U) {
		return 0U;
	}
	uint32_t slots = __atomic_load_n(&g_bb_radio_obs.uim_slots, __ATOMIC_ACQUIRE);
	uint32_t pres = __atomic_load_n(&g_bb_radio_obs.uim_pres_mask, __ATOMIC_ACQUIRE);
	uint32_t rdy = __atomic_load_n(&g_bb_radio_obs.uim_ready_mask, __ATOMIC_ACQUIRE);
	uint32_t uobs = __atomic_load_n(&g_bb_radio_obs.uim_obs_cnt, __ATOMIC_ACQUIRE);
	uint32_t reg0 = __atomic_load_n(&g_bb_radio_obs.reg_state[0], __ATOMIC_ACQUIRE);
	uint32_t srv0 = __atomic_load_n(&g_bb_radio_obs.srv_status[0], __ATOMIC_ACQUIRE);
	uint32_t rat0 = __atomic_load_n(&g_bb_radio_obs.rat_code[0], __ATOMIC_ACQUIRE);
	uint32_t endc0 = __atomic_load_n(&g_bb_radio_obs.endc_avail[0], __ATOMIC_ACQUIRE);
	uint32_t dcnr0 = __atomic_load_n(&g_bb_radio_obs.dcnr_restrict[0], __ATOMIC_ACQUIRE);
	uint32_t nobs0 = __atomic_load_n(&g_bb_radio_obs.nas_obs_cnt[0], __ATOMIC_ACQUIRE);
	uint32_t reg1 = __atomic_load_n(&g_bb_radio_obs.reg_state[1], __ATOMIC_ACQUIRE);
	uint32_t srv1 = __atomic_load_n(&g_bb_radio_obs.srv_status[1], __ATOMIC_ACQUIRE);
	uint32_t rat1 = __atomic_load_n(&g_bb_radio_obs.rat_code[1], __ATOMIC_ACQUIRE);
	/* DSDS active signal selector: show primary sub0 when registered; seamlessly follow sub1 on switch */
	uint32_t act_sub = 0U;
	if (srv0 != 2U && srv1 == 2U) {
		act_sub = 1U;
	} else if (srv0 == 0U && srv1 == 0U &&
	    __atomic_load_n(&g_bb_radio_obs.sig_obs_cnt[0], __ATOMIC_ACQUIRE) == 0U &&
	    __atomic_load_n(&g_bb_radio_obs.sig_obs_cnt[1], __ATOMIC_ACQUIRE) > 0U) {
		act_sub = 1U;
	}
	uint32_t sobs = __atomic_load_n(&g_bb_radio_obs.sig_obs_cnt[act_sub], __ATOMIC_ACQUIRE);
	uint32_t lv = __atomic_load_n(&g_bb_radio_obs.lte_sig_valid[act_sub], __ATOMIC_ACQUIRE);
	uint32_t nv = __atomic_load_n(&g_bb_radio_obs.nr_sig_valid[act_sub], __ATOMIC_ACQUIRE);
	uint32_t bars = __atomic_load_n(&g_bb_radio_obs.sig_bars[act_sub], __ATOMIC_ACQUIRE);

	char lte_s[36];
	char nr_s[36];
	if (lv != 0U) {
		int32_t rsrp = __atomic_load_n(&g_bb_radio_obs.lte_rsrp[act_sub], __ATOMIC_ACQUIRE);
		int32_t rsrq = __atomic_load_n(&g_bb_radio_obs.lte_rsrq[act_sub], __ATOMIC_ACQUIRE);
		int32_t snr = __atomic_load_n(&g_bb_radio_obs.lte_snr_deci[act_sub], __ATOMIC_ACQUIRE);
		char snr_s[12];
		qmux_radio_fmt_deci(snr_s, sizeof(snr_s), snr);
		if (rsrq != QMUX_RADIO_SIG_UNAVAIL) {
			(void)snprintf(lte_s, sizeof(lte_s), "1:%d/%d/%s", (int)rsrp, (int)rsrq, snr_s);
		} else {
			(void)snprintf(lte_s, sizeof(lte_s), "1:%d/na/%s", (int)rsrp, snr_s);
		}
	} else {
		(void)snprintf(lte_s, sizeof(lte_s), "0:na");
	}
	if (nv != 0U) {
		int32_t rsrp = __atomic_load_n(&g_bb_radio_obs.nr_rsrp[act_sub], __ATOMIC_ACQUIRE);
		int32_t rsrq = __atomic_load_n(&g_bb_radio_obs.nr_rsrq[act_sub], __ATOMIC_ACQUIRE);
		int32_t snr = __atomic_load_n(&g_bb_radio_obs.nr_snr_deci[act_sub], __ATOMIC_ACQUIRE);
		char snr_s[12];
		qmux_radio_fmt_deci(snr_s, sizeof(snr_s), snr);
		if (rsrq != QMUX_RADIO_SIG_UNAVAIL) {
			(void)snprintf(nr_s, sizeof(nr_s), "1:%d/%d/%s", (int)rsrp, (int)rsrq, snr_s);
		} else {
			(void)snprintf(nr_s, sizeof(nr_s), "1:%d/na/%s", (int)rsrp, snr_s);
		}
	} else {
		(void)snprintf(nr_s, sizeof(nr_s), "0:na");
	}

	uint32_t dh = __atomic_load_n(&g_bb_radio_obs.drop_host, __ATOMIC_ACQUIRE);
	uint32_t dsc = __atomic_load_n(&g_bb_radio_obs.drop_stale_cli, __ATOMIC_ACQUIRE);
	uint32_t dnt = __atomic_load_n(&g_bb_radio_obs.drop_nas_txn, __ATOMIC_ACQUIRE);
	uint32_t dni = __atomic_load_n(&g_bb_radio_obs.drop_nas_ind, __ATOMIC_ACQUIRE);
	uint32_t do_ = __atomic_load_n(&g_bb_radio_obs.drop_other, __ATOMIC_ACQUIRE);
	uint32_t drsn = __atomic_load_n(&g_bb_radio_obs.drop_last_rsn, __ATOMIC_ACQUIRE);
	uint32_t dsvc = __atomic_load_n(&g_bb_radio_obs.drop_last_svc, __ATOMIC_ACQUIRE);
	uint32_t dmsg = __atomic_load_n(&g_bb_radio_obs.drop_last_msg, __ATOMIC_ACQUIRE);
	int32_t dop = __atomic_load_n(&g_bb_radio_obs.dms_op_mode, __ATOMIC_ACQUIRE);
	uint32_t dobs = __atomic_load_n(&g_bb_radio_obs.dms_obs_cnt, __ATOMIC_ACQUIRE);

	char drp_s[64];
	if (dh != 0U || dsc != 0U || dnt != 0U || dni != 0U || do_ != 0U) {
		(void)snprintf(drp_s, sizeof(drp_s), " drp(%u/%u/%u/%u/%u,l=%u:%u:0x%x)",
		    dh, dsc, dnt, dni, do_, drsn, dsvc, dmsg);
	} else {
		drp_s[0] = '\0';
	}

	uint32_t wtx = __atomic_load_n(&g_bb_radio_obs.wms_tx_cnt, __ATOMIC_ACQUIRE);
	uint32_t wi13 = __atomic_load_n(&g_bb_radio_obs.wms_tlv13_inj_cnt, __ATOMIC_ACQUIRE);
	uint32_t wok = __atomic_load_n(&g_bb_radio_obs.wms_ok_cnt, __ATOMIC_ACQUIRE);
	uint32_t werr = __atomic_load_n(&g_bb_radio_obs.wms_err_cnt, __ATOMIC_ACQUIRE);
	uint32_t wdef = __atomic_load_n(&g_bb_radio_obs.wms_defer_cnt, __ATOMIC_ACQUIRE);
	char wms_s[88];
	if (wtx != 0U || wok != 0U || werr != 0U || wdef != 0U) {
		uint32_t wlerr = __atomic_load_n(&g_bb_radio_obs.wms_last_err, __ATOMIC_ACQUIRE);
		uint32_t wft = __atomic_load_n(&g_bb_radio_obs.wms_last_ftype, __ATOMIC_ACQUIRE);
		uint32_t wfc = __atomic_load_n(&g_bb_radio_obs.wms_last_fcause, __ATOMIC_ACQUIRE);
		uint32_t wrp = __atomic_load_n(&g_bb_radio_obs.wms_last_rp, __ATOMIC_ACQUIRE);
		uint32_t wtp = __atomic_load_n(&g_bb_radio_obs.wms_last_tp, __ATOMIC_ACQUIRE);
		if (wdef != 0U) {
			(void)snprintf(wms_s, sizeof(wms_s), " wms(tx=%u,i13=%u,ok=%u,err=%u,l=0x%x/%u/%u/%u/%u,def=%u)",
			    wtx, wi13, wok, werr, wlerr, wft, wfc, wrp, wtp, wdef);
		} else {
			(void)snprintf(wms_s, sizeof(wms_s), " wms(tx=%u,i13=%u,ok=%u,err=%u,l=0x%x/%u/%u/%u/%u)",
			    wtx, wi13, wok, werr, wlerr, wft, wfc, wrp, wtp);
		}
	} else {
		wms_s[0] = '\0';
	}

	uint32_t rjit = __atomic_load_n(&g_bb_radio_obs.rat_jitter_suppressed, __ATOMIC_ACQUIRE);
	char jit_s[24];
	if (rjit != 0U) {
		(void)snprintf(jit_s, sizeof(jit_s), " jit=%u", rjit);
	} else {
		jit_s[0] = '\0';
	}

	int n = snprintf(buf, cap,
	    "uim(slots=%u,pres=0x%x,ready=0x%x,obs=%u) "
	    "sub0(reg=%u,srv=%u,rat=%s,endc=%u/%u,obs=%u) "
	    "sub1(reg=%u,srv=%u,rat=%s) "
	    "sig(obs=%u,lte=%s,nr=%s,bars=%u) dms(op=%d,obs=%u)%s%s%s",
	    slots, pres, rdy, uobs,
	    reg0, srv0, qmux_radio_rat_name(rat0), endc0, dcnr0, nobs0,
	    reg1, srv1, qmux_radio_rat_name(rat1),
	    sobs, lte_s, nr_s, bars, (int)dop, dobs, drp_s, wms_s, jit_s);
	if (n < 0) {
		buf[0] = '\0';
		return 0U;
	}
	return ((size_t)n >= cap) ? (cap - 1U) : (size_t)n;
}

#ifdef KERNEL
static int
sysctl_nx789j_bb_radio_stats SYSCTL_HANDLER_ARGS
{
	char out[384];
	size_t len = hakios_bb_qmux_format_radio_stats(out, sizeof(out));

	(void)oidp;
	(void)arg1;
	(void)arg2;
	return SYSCTL_OUT(req, out, len + 1U);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_bb_radio_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_bb_radio_stats, "A",
    "SM8750 NX789J passive zero-PII UIM/NAS RAT and signal telemetry");
#endif

static void
qmux_nas_cache_sys_mode(struct qmux_nas_pool_port *pool, uint8_t flags, uint16_t msg_id,
    const uint8_t *tlvs, uint32_t tlv_len)
{
	if (pool == NULL || tlvs == NULL || !qmi_tlv_stream_valid(tlvs, tlv_len)) {
		return;
	}
	if (msg_id == QMUX_NAS_MSG_SYS_INFO || msg_id == QMUX_NAS_MSG_SYS_IND) {
		bool is_ind = (flags == HAKIOS_BB_QMI_FLAG_IND);
		uint16_t vl = 0U;
		uint8_t lte_srv = 0xFFU, nr_srv = 0xFFU;
		const uint8_t *v = qmi_tlv_find(tlvs, tlv_len, 0x14U, &vl);
		if (v != NULL && vl >= 1U) {
			lte_srv = v[0];
		}
		uint8_t nr_tlv = is_ind ? 0x4CU : 0x4AU;
		v = qmi_tlv_find(tlvs, tlv_len, nr_tlv, &vl);
		if (v == NULL && msg_id == QMUX_NAS_MSG_SYS_INFO && is_ind) {
			v = qmi_tlv_find(tlvs, tlv_len, 0x4AU, &vl);
		}
		if (v != NULL && vl >= 1U) {
			nr_srv = v[0];
		}
		if (nr_srv == 2U) {
			pool->last_sys_mode = QMUX_NAS_SYS_MODE_NR5G;
		} else if (lte_srv == 2U) {
			pool->last_sys_mode = QMUX_NAS_SYS_MODE_LTE;
		} else if (lte_srv != 0xFFU || nr_srv != 0xFFU) {
			pool->last_sys_mode = 0U;
		}
	} else if (msg_id == QMUX_NAS_MSG_SERVING) {
		uint16_t vl = 0U;
		const uint8_t *v = qmi_tlv_find(tlvs, tlv_len, 0x01U, &vl);
		if (v != NULL && vl >= 5U && (uint32_t)vl == 5U + (uint32_t)v[4]) {
			if (v[0] == 1U) { /* REGISTERED */
				uint8_t best = 0U;
				for (uint8_t i = 0U; i < v[4]; i++) {
					uint8_t rat = v[5U + i];
					if (rat == QMUX_NAS_SYS_MODE_NR5G) {
						best = QMUX_NAS_SYS_MODE_NR5G;
						break;
					}
					if (rat == QMUX_NAS_SYS_MODE_LTE) {
						best = QMUX_NAS_SYS_MODE_LTE;
					}
				}
				if (best == QMUX_NAS_SYS_MODE_LTE &&
				    pool->last_sys_mode == QMUX_NAS_SYS_MODE_NR5G) {
					best = QMUX_NAS_SYS_MODE_NR5G;
				}
				pool->last_sys_mode = best;
			} else if (v[0] == 0U) { /* NOT_REGISTERED */
				pool->last_sys_mode = 0U;
			}
		}
	}
}

/*
 * Fix-B (#532): Restore Voice bit (0x01ULL) in 9-byte nas::tlv::IpPrefInfo
 * (NAS 0x0074 IND TLV 0x01 / NAS 0x0073 RESP TLV 0x10) when sys_mode is LTE (0x08)
 * or NR5G (0x0C) and MPSS reports non-zero IMS support with Voice cleared (e.g. 0x02 Sms-only).
 */
static bool
qmux_nas_patch_ims_pref_tlv(struct qmux_nas_pool_port *pool, uint8_t *tlvs, uint32_t tlv_len,
    uint8_t target_tlv, uint8_t *out_sys_mode, uint8_t *out_mask_lo)
{
	uint32_t pos = 0U;
	while (pos + 3U <= tlv_len) {
		uint8_t t = tlvs[pos];
		uint16_t l = bb_rd16(tlvs + pos + 1U);
		if (pos + 3U + (uint32_t)l > tlv_len) {
			break;
		}
		if (t == target_tlv && l == 9U) {
			uint8_t *v = tlvs + pos + 3U;
			uint8_t sm = v[0];
			if (sm == QMUX_NAS_SYS_MODE_LTE || sm == QMUX_NAS_SYS_MODE_NR5G) {
				if (pool != NULL) {
					pool->last_sys_mode = sm;
				}
				uint64_t m64 = (uint64_t)bb_rd32(v + 1U) |
				    ((uint64_t)bb_rd32(v + 5U) << 32);
				if (m64 != 0ULL && (m64 & 0x01ULL) == 0ULL) {
					v[1] |= 0x01U;
					if (out_sys_mode != NULL) {
						*out_sys_mode = sm;
					}
					if (out_mask_lo != NULL) {
						*out_mask_lo = (uint8_t)(v[1] & 0x7FU);
					}
					return true;
				}
			}
			return false;
		}
		pos += 3U + (uint32_t)l;
	}
	return false;
}

uint32_t
hakios_bb_qmux_nas_ind_targets(const struct hakios_bb_qmux *q,
    uint8_t sub, uint8_t skip_channel, uint8_t skip_cid,
    struct hakios_bb_nas_target *out, uint32_t max_out)
{
	if (q == NULL || sub >= HAKIOS_BB_NAS_POOL_SUBS || out == NULL || max_out == 0U) {
		return 0U;
	}
	const struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	if (st == NULL) {
		return 0U;
	}
	uint32_t n = 0U;
	for (uint32_t i = 0U; i < HAKIOS_BB_NAS_POOL_SLOT_BASE && n < max_out; i++) {
		const struct hakios_bb_qmi_client *c = &q->clients[i];
		if (c->used == 0U || c->service != HAKIOS_BB_SVC_NAS ||
		    c->channel >= HAKIOS_BB_QMUX_CHANNELS) {
			continue;
		}
		if (st->nas_cli[i].sub != sub) {
			continue;
		}
		if (c->channel == skip_channel && c->cid == skip_cid) {
			continue;
		}
		out[n].channel = c->channel;
		out[n].cid = c->cid;
		n++;
	}
	return n;
}

/*
 * Wave-104c: SM8750 MPSS QMI_PBM (svc 0x0C) delivers ALL_PB_INIT_DONE_IND (0x000D)
 * only to the last-registered PBM client (typically pb.qmi.2). Return every other
 * active non-local svc=0x0C client so HakiosBaseband fans out 0x000D to pb.qmi.1
 * as well, allowing pb.1 to finish MSISDN evaluation and unblock 5wi.mdl.1.1 VoLTE.
 */
uint32_t
hakios_bb_qmux_pbm_ind_targets(const struct hakios_bb_qmux *q,
    uint8_t skip_channel, uint8_t skip_cid,
    struct hakios_bb_nas_target *out, uint32_t max_out)
{
	if (q == NULL || out == NULL || max_out == 0U) {
		return 0U;
	}
	uint32_t n = 0U;
	for (uint32_t i = 0U; i < HAKIOS_BB_NAS_POOL_SLOT_BASE && n < max_out; i++) {
		const struct hakios_bb_qmi_client *c = &q->clients[i];
		if (c->used == 0U || c->local_only != 0U ||
		    c->service != HAKIOS_BB_SVC_PBM ||
		    c->channel >= HAKIOS_BB_QMUX_CHANNELS) {
			continue;
		}
		if (c->channel == skip_channel && c->cid == skip_cid) {
			continue;
		}
		out[n].channel = c->channel;
		out[n].cid = c->cid;
		n++;
	}
	return n;
}

static int
qmux_client_alloc(struct hakios_bb_qmux *q, uint32_t channel, uint32_t service)
{
	int slot = -1;
	if (channel > HAKIOS_BB_QMUX_INTERNAL || service == 0U || service > 0xFFU) {
		return -1;
	}
	for (uint32_t i = 0U; i < HAKIOS_BB_NAS_POOL_SLOT_BASE; i++) {
		if (q->clients[i].used == 0U && q->clients[i].release_pending == 0U) {
			slot = (int)i;
			break;
		}
	}
	if (slot < 0) {
		return -1;
	}
	uint32_t cid = q->last_cid[channel][service];
	for (uint32_t tries = 0U; tries < 254U; tries++) {
		cid = (cid % 254U) + 1U;
		if (qmux_client_find(q, channel, service, cid) < 0) {
			q->last_cid[channel][service] = (uint8_t)cid;
			q->clients[slot].used = 1U;
			q->clients[slot].channel = (uint8_t)channel;
			q->clients[slot].service = (uint8_t)service;
			q->clients[slot].cid = (uint8_t)cid;
			q->clients[slot].local_only = hakios_bb_is_local_service(service) ? 1U : 0U;
			q->clients[slot].release_pending = 0U;
			if (service == HAKIOS_BB_SVC_NAS) {
				struct qmux_wds_state *st = qmux_wds_state_of(q, true, false);
				if (st != NULL) {
					st->nas_cli[(uint32_t)slot].sub = 0U;
					st->nas_cli[(uint32_t)slot].bound = 0U;
				}
			}
			return slot;
		}
	}
	return -1;
}

static void
qmux_client_free(struct hakios_bb_qmux *q, uint32_t slot)
{
	struct hakios_bb_qmi_client *c = &q->clients[slot];
	if (c->used == 0U) {
		return;
	}
	bool is_wds = (c->service == HAKIOS_BB_SVC_WDS);
	bool is_nas = (c->service == HAKIOS_BB_SVC_NAS);
	bool is_uim = (c->service == HAKIOS_BB_SVC_UIM);
	bool is_voice = (c->service == HAKIOS_BB_SVC_VOICE);
	uint8_t freed_cid = c->cid;
	if (q->act_registered != 0U && c->service == HAKIOS_BB_SVC_BSP &&
	    c->channel == q->act_channel && c->cid == q->act_cid) {
		q->act_registered = 0U;
	}
	/* Host NAS slots multiplex over shared pool ports (0x41BE/0x41BF) and never own a per-slot MPSS port */
	c->release_pending = (c->local_only == 0U && !is_nas) ? 1U : 0U;
	c->used = 0U;
	if (is_uim) {
		/* Wave 25: purge pending UIM EF tracking on CID release/CTL_SYNC (CommCenter restart safety) */
		for (uint32_t k = 0U; k < 8U; k++) {
			if (q->uim_pending_cid[k] == freed_cid) {
				q->uim_pending_txn[k] = 0U;
				q->uim_pending_ef[k] = 0U;
				q->uim_pending_cid[k] = 0U;
				q->uim_pending_slot[k] = 0U;
			}
		}
	} else if (is_voice) {
		bool any_voice = false;
		for (uint32_t k = 0U; k < HAKIOS_BB_MAX_CLIENTS; k++) {
			if (q->clients[k].used != 0U && q->clients[k].service == HAKIOS_BB_SVC_VOICE) {
				any_voice = true;
				break;
			}
		}
		if (!any_voice) {
			q->active_call_depth = 0U;
		}
	}
	if (is_wds) {
		struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
		if (st != NULL) {
			bool was_up = (st->wds[slot].up != 0U);
			memset(&st->wds[slot], 0, sizeof(st->wds[slot]));
			qmux_wds_msgid_map_clear_slot(st, slot);
			if (was_up) {
				qmux_wds_reconcile(q, st);
			}
		}
	} else if (is_nas) {
		struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
		if (st != NULL) {
			memset(&st->nas_cli[slot], 0, sizeof(st->nas_cli[slot]));
			for (uint32_t t = 0U; t < QMUX_NAS_TXN_MAP_CAP; t++) {
				if (st->nas_txn[t].used != 0U && st->nas_txn[t].slot == (uint8_t)slot) {
					memset(&st->nas_txn[t], 0, sizeof(st->nas_txn[t]));
				}
			}
			qmux_nas_reap_unused_pools(q, st);
		}
	}
}

uint32_t
hakios_bb_qmux_svc_bucket(uint8_t service)
{
	switch (service) {
	case HAKIOS_BB_SVC_WDS:   return HAKIOS_BB_BKT_WDS;
	case HAKIOS_BB_SVC_DMS:   return HAKIOS_BB_BKT_DMS;
	case HAKIOS_BB_SVC_NAS:   return HAKIOS_BB_BKT_NAS;
	case HAKIOS_BB_SVC_QOS:   return HAKIOS_BB_BKT_QOS;
	case HAKIOS_BB_SVC_WMS:   return HAKIOS_BB_BKT_WMS;
	case HAKIOS_BB_SVC_VOICE: return HAKIOS_BB_BKT_VOICE;
	case HAKIOS_BB_SVC_UIM:   return HAKIOS_BB_BKT_UIM;
	case HAKIOS_BB_SVC_WDA:   return HAKIOS_BB_BKT_WDA;
	case HAKIOS_BB_SVC_PDC:   return HAKIOS_BB_BKT_PDC;
	case HAKIOS_BB_SVC_DSD:   return HAKIOS_BB_BKT_DSD;
	case HAKIOS_BB_SVC_BSP:   return HAKIOS_BB_BKT_BSP;
	case HAKIOS_BB_SVC_VINYL: return HAKIOS_BB_BKT_VINYL;
	default:                  return HAKIOS_BB_BKT_OTHER;
	}
}

void
hakios_bb_qmux_init(struct hakios_bb_qmux *q)
{
	if (q == NULL) {
		return;
	}
	memset(q, 0, sizeof(*q));
	q->ipa_ep_type = HAKIOS_BB_IPA_EP_EMBEDDED;
	q->ipa_iface_id = HAKIOS_BB_IPA_IFACE_DEFAULT;
	q->wds_translate_00c7 = 1U;
	q->nas_callstate_pt = 1U;
	q->nas_data_centric_en = 1U;
	q->active_subs_mask = 0U;
	(void)qmux_wds_state_of(q, true, true);
}

void
hakios_bb_qmux_set_ipa_ep(struct hakios_bb_qmux *q, uint32_t ep_type, uint32_t iface_id)
{
	if (q == NULL) {
		return;
	}
	q->ipa_ep_type = ep_type;
	q->ipa_iface_id = iface_id;
}

void
hakios_bb_qmux_set_nas_callstate_pt(struct hakios_bb_qmux *q, bool enable)
{
	if (q == NULL) {
		return;
	}
	q->nas_callstate_pt = enable ? 1U : 0U;
}

void
hakios_bb_qmux_set_nas_data_centric(struct hakios_bb_qmux *q, bool enable)
{
	if (q == NULL) {
		return;
	}
	q->nas_data_centric_en = enable ? 1U : 0U;
}

uint32_t
hakios_bb_qmux_build_nas_dc_sdu(uint16_t txn, uint8_t *out, uint32_t room)
{
	/*
	 * Wave-105 (3GPP TS 24.301 / QMI NAS 0x0033 SetSystemSelectionPreference):
	 *   TLV 0x17 (change_duration, 1B) = 0x00 (POWER_CYCLE: strictly RAM-only, zero EFS/LUN 5 writes)
	 *   TLV 0x21 (usage_preference, 4B LE) = 0x00000002 (DATA_CENTRIC)
	 * Prevents SM8750 cmsds.c from downgrading LTE to LIMITED_REGIONAL (srv=3) / rejecting IMS PDN
	 * (CM 1110 emm-invalid-state) when Modem IMS is quiesced (ims_en=0) and network reports CS cause #18.
	 * Total: 7B SDU header + 4B TLV 0x17 + 7B TLV 0x21 = 18B.
	 */
	uint8_t dur = QMUX_NAS_CHANGE_POWER_CYCLE;
	uint8_t usage[4];

	if (out == NULL || room < 18U) {
		return 0U;
	}
	bb_wr32(usage, QMUX_NAS_USAGE_DATA_CENTRIC);
	out[0] = HAKIOS_BB_QMI_FLAG_REQ;
	bb_wr16(out + 1U, txn);
	bb_wr16(out + 3U, QMUX_NAS_MSG_SET_SYS_SEL);
	bb_wr16(out + 5U, 11U);
	uint32_t w = HAKIOS_BB_QMI_SDU_HDR_LEN;
	uint32_t n1 = qmi_tlv_put(out + w, room - w, QMUX_NAS_TLV_CHANGE_DUR, &dur, 1U);
	if (n1 != 4U) {
		return 0U;
	}
	w += n1;
	uint32_t n2 = qmi_tlv_put(out + w, room - w, QMUX_NAS_TLV_USAGE_PREF, usage, 4U);
	if (n2 != 7U) {
		return 0U;
	}
	w += n2;
	return w;
}

static bool
qmux_nas_sub_dc_due(const struct hakios_bb_qmux *q, const struct qmux_nas_pool_port *pool)
{
	if (pool->bound_state != QMUX_NAS_BOUND) {
		return false;
	}
	/* Wave-105b: wait for DMS ONLINE (0) so pre-ONLINE load_online_pref never overwrites DATA_CENTRIC */
	if (q->dms_op_mode_valid == 0U || q->last_dms_op_mode != 0U) {
		return false;
	}
	if (pool->dc_state == QMUX_NAS_DC_IDLE || pool->dc_state == QMUX_NAS_DC_WAIT_ONLINE) {
		return true;
	}
	return false;
}

bool
hakios_bb_qmux_has_pending_nas_dc(const struct hakios_bb_qmux *q)
{
	if (q == NULL || q->nas_data_centric_en == 0U || q->active_call_depth != 0U) {
		return false;
	}
	if (qmux_server_find(q, HAKIOS_BB_SVC_NAS) == NULL) {
		return false;
	}
	const struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	if (st == NULL) {
		return false;
	}
	for (uint8_t sub = 0U; sub < HAKIOS_BB_NAS_POOL_SUBS; sub++) {
		if (qmux_nas_sub_dc_due(q, &st->nas_pool[sub])) {
			return true;
		}
	}
	return false;
}

bool
hakios_bb_qmux_poll_nas_dc_req(struct hakios_bb_qmux *q,
    uint8_t *sub_out, uint32_t *local_port_out, uint32_t *node_out, uint32_t *port_out,
    uint16_t *mux_txn_out, uint8_t *sdu_out, uint32_t sdu_room, uint32_t *sdu_len_out)
{
	if (q == NULL || q->nas_data_centric_en == 0U || q->active_call_depth != 0U ||
	    sub_out == NULL || local_port_out == NULL || node_out == NULL || port_out == NULL ||
	    mux_txn_out == NULL || sdu_out == NULL || sdu_len_out == NULL || sdu_room < 18U) {
		return false;
	}
	const struct hakios_bb_qmi_server *srv = qmux_server_find(q, HAKIOS_BB_SVC_NAS);
	struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	if (srv == NULL || st == NULL) {
		return false;
	}
	for (uint8_t sub = 0U; sub < HAKIOS_BB_NAS_POOL_SUBS; sub++) {
		struct qmux_nas_pool_port *pool = &st->nas_pool[sub];
		if (!qmux_nas_sub_dc_due(q, pool)) {
			continue;
		}
		struct qmux_nas_txn_entry *ent = NULL;
		uint16_t mux_txn = qmux_nas_txn_alloc(st, sub, 0xFFU, 0xFFU, 0U, 0U,
		    QMUX_NAS_MSG_SET_SYS_SEL, 0U, &ent);
		if (ent == NULL) {
			return false;
		}
		uint32_t len = hakios_bb_qmux_build_nas_dc_sdu(mux_txn, sdu_out, sdu_room);
		if (len != 18U) {
			memset(ent, 0, sizeof(*ent));
			return false;
		}
		ent->is_internal = 1U;
		pool->dc_state = QMUX_NAS_DC_INFLIGHT;
		pool->used_on_modem = 1U;
		q->nas_dc_tx++;
		*sub_out = sub;
		*local_port_out = HAKIOS_BB_NAS_POOL_PORT(sub);
		*node_out = srv->node;
		*port_out = srv->port;
		*mux_txn_out = mux_txn;
		*sdu_len_out = len;
		return true;
	}
	return false;
}

void
hakios_bb_qmux_retry_nas_dc(struct hakios_bb_qmux *q, uint8_t sub, uint16_t mux_txn)
{
	if (q == NULL || sub >= HAKIOS_BB_NAS_POOL_SUBS) {
		return;
	}
	struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	if (st != NULL) {
		for (uint32_t i = 0U; i < QMUX_NAS_TXN_MAP_CAP; i++) {
			struct qmux_nas_txn_entry *e = &st->nas_txn[i];
			if (e->used != 0U && e->is_internal != 0U && e->sub == sub &&
			    e->mux_txn == mux_txn && e->msg_id == QMUX_NAS_MSG_SET_SYS_SEL) {
				memset(e, 0, sizeof(*e));
				break;
			}
		}
		if (st->nas_pool[sub].dc_state == QMUX_NAS_DC_INFLIGHT) {
			st->nas_pool[sub].dc_state = QMUX_NAS_DC_IDLE;
			if (q->nas_dc_tx > 0U) {
				q->nas_dc_tx--;
			}
		}
	}
}

void
hakios_bb_qmux_set_active_subs(struct hakios_bb_qmux *q, uint8_t mask)
{
	if (q == NULL) {
		return;
	}
	q->active_subs_mask = (mask <= 3U) ? mask : 3U;
	if (q->active_subs_mask == 0U) {
		q->active_subs_sent = 0U;
	}
}

uint32_t
hakios_bb_qmux_build_nas_004b_sdu(uint16_t txn, uint8_t active_mask, uint8_t *out, uint32_t room)
{
	/*
	 * SM8750 MPSS QDB (#657): QMI_NAS_SET_DUAL_STANDBY_PREF_REQ (0x004B)
	 * TLV 0x14 (ActiveSubs) MUST be 8-byte LE uint64_t:
	 *   14 08 00 <mask> 00 00 00 00 00 00 00  (11B TLV + 7B SDU hdr = 18B total).
	 * Sending 1 byte triggers QMI_ERR_MALFORMED_MSG on MPSS.
	 */
	uint8_t mask64[8];
	if (out == NULL || room < 18U || active_mask < 1U || active_mask > 3U) {
		return 0U;
	}
	memset(mask64, 0, sizeof(mask64));
	mask64[0] = active_mask;
	out[0] = HAKIOS_BB_QMI_FLAG_REQ;
	bb_wr16(out + 1U, txn);
	bb_wr16(out + 3U, 0x004BU);
	bb_wr16(out + 5U, 11U);
	if (qmi_tlv_put(out + HAKIOS_BB_QMI_SDU_HDR_LEN, room - HAKIOS_BB_QMI_SDU_HDR_LEN,
	    0x14U, mask64, 8U) != 11U) {
		return 0U;
	}
	return 18U;
}

bool
hakios_bb_qmux_has_pending_active_subs(const struct hakios_bb_qmux *q)
{
	if (q == NULL || q->active_subs_mask < 1U || q->active_subs_mask > 3U ||
	    q->active_subs_sent != 0U || q->active_call_depth != 0U) {
		return false;
	}
	if (q->dms_op_mode_valid == 0U || q->last_dms_op_mode != 0U) {
		return false;
	}
	if (qmux_server_find(q, HAKIOS_BB_SVC_NAS) == NULL) {
		return false;
	}
	const struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	if (st == NULL || st->nas_pool[0].used_on_modem == 0U) {
		return false;
	}
	return true;
}

bool
hakios_bb_qmux_poll_active_subs_req(struct hakios_bb_qmux *q,
    uint32_t *local_port_out, uint32_t *node_out, uint32_t *port_out, uint16_t *mux_txn_out,
    uint8_t *sdu_out, uint32_t sdu_room, uint32_t *sdu_len_out)
{
	if (!hakios_bb_qmux_has_pending_active_subs(q) ||
	    local_port_out == NULL || node_out == NULL || port_out == NULL ||
	    mux_txn_out == NULL || sdu_out == NULL || sdu_len_out == NULL || sdu_room < 18U) {
		return false;
	}
	const struct hakios_bb_qmi_server *srv = qmux_server_find(q, HAKIOS_BB_SVC_NAS);
	struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	if (srv == NULL || st == NULL) {
		return false;
	}
	struct qmux_nas_txn_entry *ent = NULL;
	uint16_t mux_txn = qmux_nas_txn_alloc(st, 0U, 0xFFU, 0xFFU, 0U, 0U, 0x004BU, 0U, &ent);
	if (ent == NULL) {
		return false;
	}
	uint32_t len = hakios_bb_qmux_build_nas_004b_sdu(mux_txn, q->active_subs_mask, sdu_out, sdu_room);
	if (len != 18U) {
		memset(ent, 0, sizeof(*ent));
		return false;
	}
	ent->is_internal = 1U;
	q->active_subs_sent = 1U;
	q->nas_004b_tx++;
	*local_port_out = HAKIOS_BB_NAS_POOL_PORT(0U);
	*node_out = srv->node;
	*port_out = srv->port;
	*mux_txn_out = mux_txn;
	*sdu_len_out = len;
	return true;
}

void
hakios_bb_qmux_retry_active_subs(struct hakios_bb_qmux *q, uint16_t mux_txn)
{
	if (q == NULL) {
		return;
	}
	struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	if (st != NULL) {
		for (uint32_t i = 0U; i < QMUX_NAS_TXN_MAP_CAP; i++) {
			struct qmux_nas_txn_entry *e = &st->nas_txn[i];
			if (e->used != 0U && e->is_internal != 0U && e->sub == 0U &&
			    e->mux_txn == mux_txn && e->msg_id == 0x004BU) {
				memset(e, 0, sizeof(*e));
				break;
			}
		}
	}
	if (q->active_subs_sent != 0U) {
		q->active_subs_sent = 0U;
		if (q->nas_004b_tx > 0U) {
			q->nas_004b_tx--;
		}
	}
}

void
hakios_bb_qmux_set_sim_identity_slot(struct hakios_bb_qmux *q, uint8_t sim_slot,
    const uint8_t *iccid_bcd10, const uint8_t *imsi_bcd8)
{
	if (q == NULL || sim_slot >= HAKIOS_BB_SIM_SLOTS) {
		return;
	}
	uint8_t bit = (uint8_t)(1U << sim_slot);
	if (iccid_bcd10 != NULL) {
		memcpy(q->iccid_bcd[sim_slot], iccid_bcd10, HAKIOS_BB_ICCID_BCD_LEN);
		q->iccid_valid_mask |= bit;
	}
	if (imsi_bcd8 != NULL) {
		memcpy(q->imsi_bcd[sim_slot], imsi_bcd8, HAKIOS_BB_IMSI_BCD_LEN);
		q->imsi_valid_mask |= bit;
	}
}

void
hakios_bb_qmux_set_sim_identity(struct hakios_bb_qmux *q,
    const uint8_t *iccid_bcd10, const uint8_t *imsi_bcd8)
{
	hakios_bb_qmux_set_sim_identity_slot(q, 0U, iccid_bcd10, imsi_bcd8);
}

void
hakios_bb_qmux_set_uim_prov_cb(struct hakios_bb_qmux *q, hakios_bb_uim_prov_cb_fn cb, void *ctx)
{
	if (q == NULL) {
		return;
	}
	q->uim_prov_cb = cb;
	q->uim_prov_ctx = ctx;
}

bool
hakios_bb_qmux_server_new(struct hakios_bb_qmux *q, uint32_t service,
    uint32_t ver_inst, uint32_t node, uint32_t port)
{
	struct hakios_bb_qmi_server *free_slot = NULL;
	if (q == NULL || service == 0U || service > 0xFFU) {
		return false;
	}
	for (uint32_t i = 0U; i < HAKIOS_BB_MAX_SERVERS; i++) {
		struct hakios_bb_qmi_server *s = &q->servers[i];
		if (s->present != 0U && s->service == service && s->node == node && s->port == port) {
			s->version = ver_inst & 0xFFU;
			s->instance = ver_inst >> 8;
			return true;
		}
		if (s->present == 0U && free_slot == NULL) {
			free_slot = s;
		}
	}
	if (free_slot == NULL) {
		return false;
	}
	free_slot->service = service;
	free_slot->version = ver_inst & 0xFFU;
	free_slot->instance = ver_inst >> 8;
	free_slot->node = node;
	free_slot->port = port;
	free_slot->present = 1U;
	return true;
}

uint32_t
hakios_bb_qmux_server_del(struct hakios_bb_qmux *q, uint32_t service,
    uint32_t node, uint32_t port,
    uint8_t (*revoke_bufs)[64], uint32_t *revoke_lens, uint8_t *revoke_chs, uint32_t max_revokes)
{
	uint32_t emitted = 0U;
	if (q == NULL) {
		return 0U;
	}
	for (uint32_t i = 0U; i < HAKIOS_BB_MAX_SERVERS; i++) {
		struct hakios_bb_qmi_server *s = &q->servers[i];
		if (s->present != 0U && s->service == service && s->node == node && s->port == port) {
			s->present = 0U;
		}
	}
	/* If another instance of this service still exists, keep clients alive. */
	if (qmux_server_find(q, service) != NULL) {
		return 0U;
	}
	/* No server remains for this non-local service: revoke active host clients.
	 * D3-5: When a bounded revoke buffer is supplied, only free clients whose
	 * CTL_REVOKE_CLIENT_ID IND fits in this batch so repeated calls drain 100%
	 * of active clients (up to HAKIOS_BB_MAX_CLIENTS) without silent truncation. */
	bool want_revokes = (revoke_bufs != NULL && revoke_lens != NULL &&
	    revoke_chs != NULL && max_revokes > 0U);
	for (uint32_t i = 0U; i < HAKIOS_BB_MAX_CLIENTS; i++) {
		struct hakios_bb_qmi_client *c = &q->clients[i];
		if (c->used != 0U && c->local_only == 0U && c->service == service) {
			uint8_t ch = c->channel;
			uint8_t cid = c->cid;
			if (want_revokes && ch < HAKIOS_BB_QMUX_CHANNELS) {
				if (emitted >= max_revokes) {
					break;
				}
				uint32_t rlen = hakios_bb_qmux_build_ctl_revoke_ind(
				    (uint8_t)service, cid, revoke_bufs[emitted], 64U);
				if (rlen > 0U) {
					revoke_lens[emitted] = rlen;
					revoke_chs[emitted] = ch;
					emitted++;
				}
			}
			qmux_client_free(q, i);
		}
	}
	return emitted;
}

uint32_t
hakios_bb_qmux_ssr_reset(struct hakios_bb_qmux *q,
    uint8_t sync_bufs[HAKIOS_BB_QMUX_CHANNELS][32], uint32_t sync_lens[HAKIOS_BB_QMUX_CHANNELS])
{
	uint32_t emitted = 0U;
	if (q == NULL) {
		return 0U;
	}
	for (uint32_t i = 0U; i < HAKIOS_BB_MAX_SERVERS; i++) {
		q->servers[i].present = 0U;
	}
	for (uint32_t i = 0U; i < HAKIOS_BB_MAX_CLIENTS; i++) {
		if (q->clients[i].used != 0U) {
			qmux_client_free(q, i);
		}
		/* Dead MPSS session cannot receive stale QRTR DEL_CLIENT; never leak into boot #1+ */
		q->clients[i].release_pending = 0U;
	}
	{
		struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
		if (st != NULL) {
			memset(st->msgid_map, 0, sizeof(st->msgid_map));
			memset(st->prof_cache, 0, sizeof(st->prof_cache));
			st->prof_seq = 0U;
			memset(st->dad, 0, sizeof(st->dad));
			memset(st->nas_cli, 0, sizeof(st->nas_cli));
			memset(st->nas_pool, 0, sizeof(st->nas_pool));
			memset(st->nas_txn, 0, sizeof(st->nas_txn));
			st->nas_next_txn = 0U;
			st->nas_txn_seq = 0U;
		}
	}
	memset(q->uim_pending_txn, 0, sizeof(q->uim_pending_txn));
	memset(q->uim_pending_ef, 0, sizeof(q->uim_pending_ef));
	memset(q->uim_pending_cid, 0, sizeof(q->uim_pending_cid));
	memset(q->uim_pending_slot, 0, sizeof(q->uim_pending_slot));
	q->uim_pending_head = 0U;
	q->act_registered = 0U;
	q->uim_pres_mask = 0U;
	q->active_subs_sent = 0U;
	q->active_call_depth = 0U;
	hakios_bb_qmux_reset_radio_stats();
#ifdef KERNEL
	__atomic_store_n(&g_wds_00c7_log_cnt, 0U, __ATOMIC_RELEASE);
#endif
	/* Intentionally preserve host_dms_op_mode / host_dms_op_valid / last_dms_op_mode / dms_op_mode_valid / nas_callstate_pt / active_subs_mask across SSR. */
	if (sync_bufs != NULL && sync_lens != NULL) {
		for (uint32_t ch = 0U; ch < HAKIOS_BB_QMUX_CHANNELS; ch++) {
			sync_lens[ch] = hakios_bb_qmux_build_ctl_sync_ind(sync_bufs[ch], 32U);
			if (sync_lens[ch] > 0U) {
				emitted++;
			}
		}
	}
	return emitted;
}

bool
hakios_bb_qmux_want_online_after_ssr(const struct hakios_bb_qmux *q)
{
	return q != NULL && q->host_dms_op_valid != 0U && q->host_dms_op_mode == 0U;
}

uint32_t
hakios_bb_qmux_next_release(struct hakios_bb_qmux *q)
{
	if (q == NULL) {
		return 0U;
	}
	for (uint32_t i = 0U; i < HAKIOS_BB_NAS_POOL_SLOT_BASE; i++) {
		if (q->clients[i].release_pending != 0U) {
			q->clients[i].release_pending = 0U;
			return HAKIOS_BB_QRTR_PORT_BASE + i;
		}
	}
	struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	if (st != NULL) {
		for (uint8_t sub = 0U; sub < HAKIOS_BB_NAS_POOL_SUBS; sub++) {
			if (st->nas_pool[sub].release_pending != 0U) {
				st->nas_pool[sub].release_pending = 0U;
				return HAKIOS_BB_NAS_POOL_PORT(sub);
			}
		}
	}
	return 0U;
}

uint32_t
hakios_bb_qmux_peek_releases(const struct hakios_bb_qmux *q,
    uint32_t *ports_out, uint32_t max_ports)
{
	uint32_t n = 0U;

	if (q == NULL || ports_out == NULL || max_ports == 0U) {
		return 0U;
	}
	for (uint32_t i = 0U; i < HAKIOS_BB_NAS_POOL_SLOT_BASE && n < max_ports; i++) {
		if (q->clients[i].release_pending != 0U) {
			ports_out[n++] = HAKIOS_BB_QRTR_PORT_BASE + i;
		}
	}
	const struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	if (st != NULL) {
		for (uint8_t sub = 0U; sub < HAKIOS_BB_NAS_POOL_SUBS && n < max_ports; sub++) {
			if (st->nas_pool[sub].release_pending != 0U) {
				ports_out[n++] = HAKIOS_BB_NAS_POOL_PORT(sub);
			}
		}
	}
	return n;
}

void
hakios_bb_qmux_ack_release(struct hakios_bb_qmux *q, uint32_t local_port)
{
	if (q == NULL || local_port < HAKIOS_BB_QRTR_PORT_BASE) {
		return;
	}
	uint32_t slot = local_port - HAKIOS_BB_QRTR_PORT_BASE;
	if (slot < HAKIOS_BB_NAS_POOL_SLOT_BASE) {
		q->clients[slot].release_pending = 0U;
	} else if (slot < HAKIOS_BB_MAX_CLIENTS) {
		struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
		if (st != NULL) {
			st->nas_pool[slot - HAKIOS_BB_NAS_POOL_SLOT_BASE].release_pending = 0U;
		}
	}
}

/* ---- BSP 0xb00c ActivationRegister indication builder ---- */

uint32_t
hakios_bb_qmux_build_activation_ind(const struct hakios_bb_qmux *q, uint8_t *out, uint32_t room)
{
	uint8_t tlvs[128];
	uint32_t w = 0U;
	uint8_t activated = 0U;     /* bsp::ActivationState::kActivated */
	uint8_t legacy_prov = 2U;   /* TLV 0x4F: legacy OTASP kProvisioned */
	uint8_t card_prov = 3U;     /* TLV 0x50/0x51: Mav13 lookup 0x0402010300 maps wire 3 -> 2 (kProvisioned) */
	uint8_t yes = 1U;           /* DsdsAllowed / NrAllowed / SlotIsAccepted */
	uint8_t no = 0U;            /* SlotIsEmbedded / SlotIsBootstrap */

	if (q == NULL || q->act_registered == 0U || out == NULL) {
		return 0U;
	}
	w += qmi_tlv_put(tlvs + w, (uint32_t)sizeof(tlvs) - w, 0x01U, &activated, 1U);
	w += qmi_tlv_put(tlvs + w, (uint32_t)sizeof(tlvs) - w, 0x4FU, &legacy_prov, 1U);
	w += qmi_tlv_put(tlvs + w, (uint32_t)sizeof(tlvs) - w, 0x50U, &card_prov, 1U);
	if (((q->iccid_valid_mask | q->imsi_valid_mask | q->uim_pres_mask) & 0x02U) != 0U) {
		w += qmi_tlv_put(tlvs + w, (uint32_t)sizeof(tlvs) - w, 0x51U, &card_prov, 1U);
	}
	w += qmi_tlv_put(tlvs + w, (uint32_t)sizeof(tlvs) - w, 0x53U, &yes, 1U);
	w += qmi_tlv_put(tlvs + w, (uint32_t)sizeof(tlvs) - w, 0x54U, &yes, 1U);
	w += qmi_tlv_put(tlvs + w, (uint32_t)sizeof(tlvs) - w, 0x56U, &yes, 1U);
	w += qmi_tlv_put(tlvs + w, (uint32_t)sizeof(tlvs) - w, 0x57U, &yes, 1U);
	w += qmi_tlv_put(tlvs + w, (uint32_t)sizeof(tlvs) - w, 0x58U, &no, 1U);
	w += qmi_tlv_put(tlvs + w, (uint32_t)sizeof(tlvs) - w, 0x59U, &no, 1U);
	w += qmi_tlv_put(tlvs + w, (uint32_t)sizeof(tlvs) - w, 0x63U, &no, 1U);
	w += qmi_tlv_put(tlvs + w, (uint32_t)sizeof(tlvs) - w, 0x64U, &no, 1U);
	if ((q->iccid_valid_mask & 0x01U) != 0U) {
		w += qmi_tlv_put(tlvs + w, (uint32_t)sizeof(tlvs) - w, 0x42U,
		    q->iccid_bcd[0], HAKIOS_BB_ICCID_BCD_LEN);
	}
	if ((q->imsi_valid_mask & 0x01U) != 0U) {
		w += qmi_tlv_put(tlvs + w, (uint32_t)sizeof(tlvs) - w, 0x43U,
		    q->imsi_bcd[0], HAKIOS_BB_IMSI_BCD_LEN);
	}
	if ((q->iccid_valid_mask & 0x02U) != 0U) {
		w += qmi_tlv_put(tlvs + w, (uint32_t)sizeof(tlvs) - w, 0x46U,
		    q->iccid_bcd[1], HAKIOS_BB_ICCID_BCD_LEN);
	}
	if ((q->imsi_valid_mask & 0x02U) != 0U) {
		w += qmi_tlv_put(tlvs + w, (uint32_t)sizeof(tlvs) - w, 0x47U,
		    q->imsi_bcd[1], HAKIOS_BB_IMSI_BCD_LEN);
	}
	uint32_t built = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_IND, 0U, 0xB00CU,
	    HAKIOS_BB_SVC_BSP, q->act_cid, 0U, tlvs, w, out, room);
	qmux_secure_zero(tlvs, sizeof(tlvs));
	return built;
}

/* ---- Proxy-DAD Apple private WDS 0x5561 (wds::DadComplete::Indication) ---- */

static bool
qmux_ipv6_is_global_unicast(const uint8_t addr[16])
{
	if (addr == NULL) {
		return false;
	}
	if (addr[0] == 0xFFU || (addr[0] == 0xFEU && (addr[1] & 0xC0U) == 0x80U)) {
		return false;
	}
	uint8_t hi15 = 0U;
	for (uint32_t i = 0U; i < 15U; i++) {
		hi15 |= addr[i];
	}
	if (hi15 == 0U && addr[15] <= 1U) {
		return false;
	}
	return true;
}

static uint32_t
qmux_build_wds_dad_complete_ind(uint8_t cid, const uint8_t target_ipv6[16],
    uint8_t *out, uint32_t room)
{
	uint8_t tlv[20];
	uint8_t val[17];

	memcpy(val, target_ipv6, 16U);
	val[16] = 64U; /* /64 SLAAC prefix length */
	uint32_t w = qmi_tlv_put(tlv, (uint32_t)sizeof(tlv), 0x01U, val, 17U);
	return qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_IND, 0U,
	    HAKIOS_BB_WDS_DAD_COMPLETE_IND, HAKIOS_BB_SVC_WDS, cid, 0U,
	    tlv, w, out, room);
}

static void
qmux_dad_cache_record(struct qmux_wds_dad_cache *c, const uint8_t target_ipv6[16])
{
	for (uint32_t i = 0U; i < c->count && i < HAKIOS_BB_DAD_IND_MAX_FRAMES; i++) {
		if (memcmp(c->addrs[i], target_ipv6, 16U) == 0) {
			return;
		}
	}
	uint32_t slot = (c->count < HAKIOS_BB_DAD_IND_MAX_FRAMES) ?
	    (uint32_t)c->count++ : ((uint32_t)c->next % HAKIOS_BB_DAD_IND_MAX_FRAMES);
	memcpy(c->addrs[slot], target_ipv6, 16U);
	c->next = (uint8_t)((slot + 1U) % HAKIOS_BB_DAD_IND_MAX_FRAMES);
}

uint32_t
hakios_bb_qmux_on_ipv6_dad(struct hakios_bb_qmux *q, uint8_t mux_id,
    const uint8_t target_ipv6[16],
    uint8_t (*out_bufs)[HAKIOS_BB_DAD_IND_FRAME_CAP], uint32_t *out_lens,
    uint8_t *out_chs, uint32_t max_out)
{
	if (q == NULL || mux_id < 1U || mux_id > QMUX_WDS_PDP_MAX ||
	    !qmux_ipv6_is_global_unicast(target_ipv6)) {
		return 0U;
	}
	struct qmux_wds_state *st = qmux_wds_state_of(q, true, false);
	if (st == NULL) {
		return 0U;
	}
	qmux_dad_cache_record(&st->dad[mux_id - 1U], target_ipv6);
	if (out_bufs == NULL || out_lens == NULL || out_chs == NULL || max_out == 0U) {
		return 0U;
	}
	uint32_t emitted = 0U;
	for (uint32_t s = 0U; s < HAKIOS_BB_MAX_CLIENTS && emitted < max_out; s++) {
		const struct hakios_bb_qmi_client *c = &q->clients[s];
		if (c->used == 0U || c->service != HAKIOS_BB_SVC_WDS ||
		    c->channel >= HAKIOS_BB_QMUX_CHANNELS) {
			continue;
		}
		const struct qmux_wds_client_track *w = &st->wds[s];
		if (w->up == 0U || w->mux_id != mux_id || w->ip_ver != 6U) {
			continue;
		}
		uint32_t flen = qmux_build_wds_dad_complete_ind(c->cid, target_ipv6,
		    out_bufs[emitted], HAKIOS_BB_DAD_IND_FRAME_CAP);
		if (flen > 0U) {
			out_lens[emitted] = flen;
			out_chs[emitted] = c->channel;
			emitted++;
			q->wds_5561_tx++;
		}
	}
	return emitted;
}

uint32_t
hakios_bb_qmux_replay_ipv6_dad(struct hakios_bb_qmux *q,
    uint8_t channel, uint8_t cid,
    uint8_t (*out_bufs)[HAKIOS_BB_DAD_IND_FRAME_CAP], uint32_t *out_lens,
    uint8_t *out_chs, uint32_t max_out)
{
	if (q == NULL || channel >= HAKIOS_BB_QMUX_CHANNELS ||
	    out_bufs == NULL || out_lens == NULL || out_chs == NULL || max_out == 0U) {
		return 0U;
	}
	int slot = qmux_client_find(q, channel, HAKIOS_BB_SVC_WDS, cid);
	if (slot < 0) {
		return 0U;
	}
	struct qmux_wds_state *st = qmux_wds_state_of(q, false, false);
	if (st == NULL) {
		return 0U;
	}
	const struct qmux_wds_client_track *w = &st->wds[(uint32_t)slot];
	if (w->up == 0U || w->ip_ver != 6U || w->mux_id < 1U || w->mux_id > QMUX_WDS_PDP_MAX) {
		return 0U;
	}
	const struct qmux_wds_dad_cache *dad = &st->dad[w->mux_id - 1U];
	uint32_t emitted = 0U;
	for (uint32_t i = 0U; i < dad->count && i < HAKIOS_BB_DAD_IND_MAX_FRAMES && emitted < max_out; i++) {
		uint32_t flen = qmux_build_wds_dad_complete_ind(cid, dad->addrs[i],
		    out_bufs[emitted], HAKIOS_BB_DAD_IND_FRAME_CAP);
		if (flen > 0U) {
			out_lens[emitted] = flen;
			out_chs[emitted] = channel;
			emitted++;
			q->wds_5561_tx++;
		}
	}
	return emitted;
}

/* ---- CTL (service 0x00) request handler ---- */

static struct hakios_bb_qmux_result
qmux_handle_ctl(struct hakios_bb_qmux *q, uint32_t channel,
    const uint8_t *sdu, uint32_t sdu_len, uint8_t *host_buf0, uint32_t host_room)
{
	struct hakios_bb_qmux_result r;
	memset(&r, 0, sizeof(r));
	r.action = HAKIOS_BB_ACT_DROP;
	r.channel = (uint8_t)channel;
	r.service = HAKIOS_BB_SVC_CTL;

	if (sdu_len < HAKIOS_BB_CTL_HDR_LEN) {
		qmux_note_drop(q, QMUX_DROP_HOST_BAD_HDR, HAKIOS_BB_SVC_CTL, 0U);
		return r;
	}
	uint8_t flags = sdu[0];
	uint8_t txn = sdu[1];
	uint16_t msg_id = bb_rd16(sdu + 2U);
	uint16_t tlv_len = bb_rd16(sdu + 4U);
	if (flags != HAKIOS_BB_CTL_FLAG_REQ || HAKIOS_BB_CTL_HDR_LEN + (uint32_t)tlv_len > sdu_len) {
		qmux_note_drop(q, QMUX_DROP_HOST_BAD_SDU, HAKIOS_BB_SVC_CTL, msg_id);
		return r;
	}
	const uint8_t *tlvs = sdu + HAKIOS_BB_CTL_HDR_LEN;
	if (!qmi_tlv_stream_valid(tlvs, tlv_len)) {
		qmux_note_drop(q, QMUX_DROP_HOST_BAD_SDU, HAKIOS_BB_SVC_CTL, msg_id);
		return r;
	}

	q->ctl_reqs++;
	uint32_t out_len = 0U;
	uint16_t vl = 0U;
	const uint8_t *v = NULL;

	switch (msg_id) {
	case HAKIOS_BB_CTL_GET_CLIENT_ID: {
		v = qmi_tlv_find(tlvs, tlv_len, 0x01U, &vl);
		if (v == NULL || vl < 1U) {
			out_len = qmux_build_ctl_resp(txn, msg_id, HAKIOS_BB_QMI_ERR_MISSING_ARG,
			    NULL, 0U, host_buf0, host_room);
			break;
		}
		uint8_t svc = v[0];
		if (svc == 0U || (!hakios_bb_is_local_service(svc) && qmux_server_find(q, svc) == NULL)) {
			out_len = qmux_build_ctl_resp(txn, msg_id, HAKIOS_BB_QMI_ERR_BAD_SVC,
			    NULL, 0U, host_buf0, host_room);
			break;
		}
		int slot = qmux_client_alloc(q, channel, svc);
		if (slot < 0) {
			out_len = qmux_build_ctl_resp(txn, msg_id, HAKIOS_BB_QMI_ERR_NO_CLIENTS,
			    NULL, 0U, host_buf0, host_room);
			break;
		}
		uint8_t info[2] = { svc, q->clients[slot].cid };
		r.service = svc;
		r.cid = info[1];
		r.local_port = (svc == HAKIOS_BB_SVC_NAS) ?
		    HAKIOS_BB_NAS_POOL_PORT(0U) : (HAKIOS_BB_QRTR_PORT_BASE + (uint32_t)slot);
		out_len = qmux_build_ctl_resp(txn, msg_id, HAKIOS_BB_QMI_ERR_NONE,
		    info, 2U, host_buf0, host_room);
		break;
	}

	case HAKIOS_BB_CTL_RELEASE_CLIENT_ID: {
		v = qmi_tlv_find(tlvs, tlv_len, 0x01U, &vl);
		if (v == NULL || vl < 2U) {
			out_len = qmux_build_ctl_resp(txn, msg_id, HAKIOS_BB_QMI_ERR_MISSING_ARG,
			    NULL, 0U, host_buf0, host_room);
			break;
		}
		int slot = qmux_client_find(q, channel, v[0], v[1]);
		if (slot < 0) {
			out_len = qmux_build_ctl_resp(txn, msg_id, HAKIOS_BB_QMI_ERR_BAD_CID,
			    NULL, 0U, host_buf0, host_room);
			break;
		}
		uint8_t rel_sub = 0U;
		if (v[0] == HAKIOS_BB_SVC_NAS) {
			const struct qmux_wds_state *st_rel = qmux_wds_state_of(q, false, false);
			if (st_rel != NULL && st_rel->nas_cli[(uint32_t)slot].sub < HAKIOS_BB_NAS_POOL_SUBS) {
				rel_sub = st_rel->nas_cli[(uint32_t)slot].sub;
			}
		}
		qmux_client_free(q, (uint32_t)slot);
		r.service = v[0];
		r.cid = v[1];
		r.local_port = (v[0] == HAKIOS_BB_SVC_NAS) ?
		    HAKIOS_BB_NAS_POOL_PORT(rel_sub) : (HAKIOS_BB_QRTR_PORT_BASE + (uint32_t)slot);
		out_len = qmux_build_ctl_resp(txn, msg_id, HAKIOS_BB_QMI_ERR_NONE,
		    v, 2U, host_buf0, host_room);
		break;
	}

	case HAKIOS_BB_CTL_SYNC:
		for (uint32_t i = 0U; i < HAKIOS_BB_MAX_CLIENTS; i++) {
			if (q->clients[i].used != 0U && q->clients[i].channel == channel) {
				qmux_client_free(q, i);
			}
		}
		out_len = qmux_build_ctl_resp(txn, msg_id, HAKIOS_BB_QMI_ERR_NONE,
		    NULL, 0U, host_buf0, host_room);
		break;

	case HAKIOS_BB_CTL_GET_VERSION_INFO: {
		uint8_t list[1U + 5U * 64U];
		uint32_t count = 0U;
		/* First add CTL (0x00) + locally emulated essential Apple services (AUDIO/BSP/MAVIMS). */
		static const uint8_t k_local_adv[4][2] = {
			{ HAKIOS_BB_SVC_CTL,    1U },
			{ HAKIOS_BB_SVC_AUDIO,  1U },
			{ HAKIOS_BB_SVC_BSP,    1U },
			{ HAKIOS_BB_SVC_MAVIMS, 1U },
		};
		for (uint32_t i = 0U; i < 4U && count < 64U; i++) {
			uint8_t *e = list + 1U + 5U * count++;
			e[0] = k_local_adv[i][0];
			bb_wr16(e + 1U, k_local_adv[i][1]);
			bb_wr16(e + 3U, 0U);
		}
		for (uint32_t i = 0U; i < HAKIOS_BB_MAX_SERVERS && count < 64U; i++) {
			const struct hakios_bb_qmi_server *s = &q->servers[i];
			if (s->present == 0U || qmux_server_find(q, s->service) != s) {
				continue;
			}
			if (hakios_bb_is_local_service(s->service)) {
				continue;
			}
			uint8_t *e = list + 1U + 5U * count++;
			e[0] = (uint8_t)s->service;
			bb_wr16(e + 1U, (uint16_t)s->version);
			bb_wr16(e + 3U, 0U);
		}
		list[0] = (uint8_t)count;
		out_len = qmux_build_ctl_resp(txn, msg_id, HAKIOS_BB_QMI_ERR_NONE,
		    list, (uint16_t)(1U + 5U * count), host_buf0, host_room);
		break;
	}

	case HAKIOS_BB_CTL_SET_DATA_FORMAT: {
		uint8_t prot[2] = { 0x01U, 0x00U }; /* 802.3 / raw default echo */
		v = qmi_tlv_find(tlvs, tlv_len, 0x10U, &vl);
		if (v != NULL && vl >= 2U) {
			prot[0] = v[0];
			prot[1] = v[1];
		}
		out_len = qmux_build_ctl_resp(txn, msg_id, HAKIOS_BB_QMI_ERR_NONE,
		    prot, 2U, host_buf0, host_room);
		break;
	}

	case HAKIOS_BB_CTL_SET_PWR_SAVE:
	case HAKIOS_BB_CTL_CFG_PWR_SAVE:
	default:
		out_len = qmux_build_ctl_resp(txn, msg_id, HAKIOS_BB_QMI_ERR_NONE,
		    NULL, 0U, host_buf0, host_room);
		break;
	}

	if (out_len == 0U) {
		qmux_note_drop(q, QMUX_DROP_HOST_BUF, HAKIOS_BB_SVC_CTL, msg_id);
		return r;
	}
	r.action = HAKIOS_BB_ACT_TO_HOST;
	r.host_count = 1U;
	r.host_len[0] = out_len;
	r.host_ch[0] = (uint8_t)channel;
	return r;
}

/* ---- Local Apple private & protected service handlers (Q3) ---- */

static struct hakios_bb_qmux_result
qmux_handle_local_service(struct hakios_bb_qmux *q, uint32_t channel,
    uint8_t service, uint8_t cid, uint16_t txn, uint16_t msg_id,
    const uint8_t *tlvs, uint32_t tlv_len,
    uint8_t *host_buf0, uint8_t *host_buf1, uint32_t host_room)
{
	struct hakios_bb_qmux_result r;
	memset(&r, 0, sizeof(r));
	r.action = HAKIOS_BB_ACT_DROP;
	r.channel = (uint8_t)channel;
	r.service = service;
	r.cid = cid;
	q->local_handled++;

	uint32_t l0 = 0U, l1 = 0U;
	uint16_t resp_err = HAKIOS_BB_QMI_ERR_NONE;
	uint32_t bkt = hakios_bb_qmux_svc_bucket(service);

	if (service == HAKIOS_BB_SVC_BSP) {
		switch (msg_id) {
		case 0xB001U: { /* GetChipIdSerialNumber */
			uint8_t v[8];
			uint8_t sn64[8];
			uint8_t tlv[24];
			uint32_t tl = 0U;
			bb_wr32(v, HAKIOS_BB_MAV25_CHIP_ID);
			bb_wr32(v + 4U, HAKIOS_BB_MAV25_PSEUDO_SERIAL);
			bb_wr32(sn64, (uint32_t)(HAKIOS_BB_MAV25_PSEUDO_SERIAL64 & 0xFFFFFFFFULL));
			bb_wr32(sn64 + 4U, (uint32_t)(HAKIOS_BB_MAV25_PSEUDO_SERIAL64 >> 32));
			tl += qmi_tlv_put(tlv + tl, (uint32_t)sizeof(tlv) - tl, 0x01U, v, 8U);
			tl += qmi_tlv_put(tlv + tl, (uint32_t)sizeof(tlv) - tl, 0x10U, sn64, 8U);
			q->bsp_b001++;
			l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
			    service, cid, HAKIOS_BB_QMI_ERR_NONE, tlv, tl, host_buf0, host_room);
			break;
		}
		case 0xB00CU: { /* ActivationRegister: RESP SUCCESS + immediate Activated IND */
			q->act_registered = 1U;
			q->act_channel = (uint8_t)channel;
			q->act_cid = cid;
			l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
			    service, cid, HAKIOS_BB_QMI_ERR_NONE, NULL, 0U, host_buf0, host_room);
			if (host_buf1 != NULL) {
				l1 = hakios_bb_qmux_build_activation_ind(q, host_buf1, host_room);
				if (l1 > 0U) {
					q->bsp_b00c_ind++;
					r.evt_ms_kind = HAKIOS_BB_MS_BSP_ACT_IND;
					r.evt_msg_id = 0xB00CU;
					r.evt_ms_a = q->iccid_valid_mask;
					r.evt_ms_b = q->imsi_valid_mask;
				}
			}
			break;
		}
		case 0xA000U: { /* SendFile: accept PRI/GRI segment, return next seg, emit 0xa001 on last */
			uint16_t vl = 0U;
			const uint8_t *v = qmi_tlv_find(tlvs, tlv_len, 0x01U, &vl);
			if (v == NULL || vl < 6U) {
				resp_err = HAKIOS_BB_QMI_ERR_MALFORMED;
				l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
				    service, cid, resp_err, NULL, 0U, host_buf0, host_room);
				break;
			}
			uint16_t ftype = bb_rd16(v);
			uint16_t seg = bb_rd16(v + 2U);
			uint16_t cnt = bb_rd16(v + 4U);
			if (cnt == 0U || seg >= cnt) {
				resp_err = HAKIOS_BB_QMI_ERR_MALFORMED;
				l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
				    service, cid, resp_err, NULL, 0U, host_buf0, host_room);
				break;
			}
			uint16_t sub_vl = 0U;
			const uint8_t *sub_v = qmi_tlv_find(tlvs, tlv_len, 0x10U, &sub_vl);
			uint8_t sub_id = (sub_v != NULL && sub_vl >= 1U) ? sub_v[0] : 1U;
			uint8_t nxt[2];
			uint8_t tlv[8];
			bb_wr16(nxt, (uint16_t)(seg + 1U));
			uint32_t tl = qmi_tlv_put(tlv, sizeof(tlv), 0x40U, nxt, 2U);
			l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
			    service, cid, HAKIOS_BB_QMI_ERR_NONE, tlv, tl, host_buf0, host_room);
			if ((uint32_t)seg + 1U == (uint32_t)cnt) {
				q->bsp_files_acked++;
				if (host_buf1 != NULL) {
					uint8_t itlvs[16];
					uint8_t st_val[2] = { (uint8_t)(ftype & 0xFFU), 0U };
					uint32_t iw = 0U;
					iw += qmi_tlv_put(itlvs + iw, sizeof(itlvs) - iw, 0x01U, st_val, 2U);
					iw += qmi_tlv_put(itlvs + iw, sizeof(itlvs) - iw, 0x10U, &sub_id, 1U);
					l1 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_IND, 0U, 0xA001U,
					    service, cid, 0U, itlvs, iw, host_buf1, host_room);
				}
			}
			break;
		}
		case 0xE009U: /* GetRFCalibrationStatus */
		case 0xE014U: /* GetBasebandStatus */
		case 0xE018U: /* GetFactoryCalibrationStatus */
		case 0x8801U: /* ResetProperties */
		case 0x8802U: /* ReleaseResetDetect */
		case 0xE00FU: /* SendAPStatus */
		case 0xE00DU: /* EnableIMSISwitch / AllowMultiplePDNToSameAPN */
		case 0xE029U: /* SendBatteryInfo */
			l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
			    service, cid, HAKIOS_BB_QMI_ERR_NONE, NULL, 0U, host_buf0, host_room);
			break;
		default:
			resp_err = HAKIOS_BB_QMI_ERR_NOT_SUPPORTED;
			l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
			    service, cid, resp_err, NULL, 0U, host_buf0, host_room);
			break;
		}
	} else if (service == HAKIOS_BB_SVC_AUDIO) {
		switch (msg_id) {
		case 0x0038U: /* NotifyIpVersion */
		case 0x0033U: /* SendCallEvent */
		case 0x0034U: /* CodecChangeCbRegister */
		case 0x003BU: /* SetVoiceMute */
		case 0x0023U: /* SetSourceGain */
		case 0x002FU: /* GetVocoderType */
			l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
			    service, cid, HAKIOS_BB_QMI_ERR_NONE, NULL, 0U, host_buf0, host_room);
			break;
		default:
			resp_err = HAKIOS_BB_QMI_ERR_NOT_SUPPORTED;
			l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
			    service, cid, resp_err, NULL, 0U, host_buf0, host_room);
			break;
		}
	} else if (service == HAKIOS_BB_SVC_MAVIMS) {
		if (msg_id == 0x0001U) { /* SendSipPacketInfo */
			l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
			    service, cid, HAKIOS_BB_QMI_ERR_NONE, NULL, 0U, host_buf0, host_room);
		} else {
			resp_err = HAKIOS_BB_QMI_ERR_NOT_SUPPORTED;
			l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
			    service, cid, resp_err, NULL, 0U, host_buf0, host_room);
		}
	} else if (service == HAKIOS_BB_SVC_VINYL) {
		resp_err = (msg_id == 0x1000U) ?
		    HAKIOS_BB_QMI_ERR_VINYL_NOCAPABLE_UICC : HAKIOS_BB_QMI_ERR_NOT_SUPPORTED;
		l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
		    service, cid, resp_err, NULL, 0U, host_buf0, host_room);
	} else if (service == HAKIOS_BB_SVC_MFSE) {
		if (msg_id == 0x0020U) {
			/*
			 * Wave-101: MFSE SyncNoWait (0x0020).
			 * SM8750 MPSS persists EFS via kernel QRTR RMTFS + RAM-shadow RO guard,
			 * not Apple's MFSE service. Returning NOT_SUPPORTED without TLV 0x10/0x11
			 * leaves QMIRFSCommandDriver's kKeyDirty=true and triggers ABM's 9s
			 * watchdog HardReset every 7200s (desyncing CommCenter/IMS under fake_boot).
			 * Replying QMI_ERR_NONE + TLV 0x10 (Token=0, matching driver's initial
			 * last_token=0) yields {kKeySuccess=true, kKeyDirty=false} -> FSModule
			 * logs "No new data to sync; skipping rfs sync", releases its power
			 * assertion, clears the 9s watchdog cleanly, and rearms the 7200s timer.
			 */
			uint8_t tok[4] = { 0U, 0U, 0U, 0U };
			uint8_t tlv[8];
			uint32_t tl = qmi_tlv_put(tlv, (uint32_t)sizeof(tlv), 0x10U, tok, 4U);
			resp_err = HAKIOS_BB_QMI_ERR_NONE;
			l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
			    service, cid, resp_err, tlv, tl, host_buf0, host_room);
		} else {
			resp_err = (msg_id == 0x0800U) ? HAKIOS_BB_QMI_ERR_NONE : HAKIOS_BB_QMI_ERR_NOT_SUPPORTED;
			l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
			    service, cid, resp_err, NULL, 0U, host_buf0, host_room);
		}
	} else {
		/* 0xe3..0xe4, 0xe7..0xed, MS (0x52), COEX (0x22): strictly NOT_SUPPORTED */
		resp_err = HAKIOS_BB_QMI_ERR_NOT_SUPPORTED;
		l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
		    service, cid, resp_err, NULL, 0U, host_buf0, host_room);
	}

	if (l0 == 0U) {
		qmux_note_drop(q, QMUX_DROP_HOST_BUF, service, msg_id);
		return r;
	}
	q->svc_rx[bkt]++;
	if (resp_err != HAKIOS_BB_QMI_ERR_NONE) {
		q->svc_err[bkt]++;
	}
	r.action = HAKIOS_BB_ACT_TO_HOST;
	r.host_count = 1U;
	r.host_len[0] = l0;
	r.host_ch[0] = (uint8_t)channel;
	if (l1 > 0U) {
		r.host_count = 2U;
		r.host_len[1] = l1;
		r.host_ch[1] = (uint8_t)channel;
	}
	return r;
}

/* ---- Standard-service Apple Msg ID interception (Q4.1) ---- */

enum apple_msg_policy {
	APPLE_MSG_PASSTHROUGH = 0,
	APPLE_MSG_REPLY_OK,
	APPLE_MSG_REPLY_UNSUPP,
	APPLE_MSG_UIM_006E,
	APPLE_MSG_WDS_00C7,
	APPLE_MSG_NAS_1007,
	APPLE_MSG_NAS_00A1,
	APPLE_MSG_NAS_00E6,
};

static enum apple_msg_policy
classify_std_msg(uint8_t service, uint16_t msg_id)
{
	switch (service) {
	case HAKIOS_BB_SVC_PDC:
		if (msg_id == 0x0027U) { /* ActivateConfig: protect factory MBN */
			return APPLE_MSG_REPLY_UNSUPP;
		}
		return APPLE_MSG_PASSTHROUGH;

	case HAKIOS_BB_SVC_NAS:
		if (msg_id == 0x00A1U) { /* CallStateNotification: passthrough to MPSS (default) or local rollback */
			return APPLE_MSG_NAS_00A1;
		}
		if (msg_id == 0x00E6U) { /* SetImsProcType: passthrough to MPSS (default) or local rollback */
			return APPLE_MSG_NAS_00E6;
		}
		if (msg_id == 0x1007U) { /* StartImsRegistrationUacCheck -> OK + TLV 0x11=u32(1) */
			return APPLE_MSG_NAS_1007;
		}
		if (msg_id == 0x00E2U || msg_id == 0x010BU ||
		    msg_id == 0x1008U || msg_id == 0x555BU || msg_id == 0x5562U ||
		    msg_id == 0x556AU || msg_id == 0x5576U || msg_id == 0x5577U ||
		    msg_id == 0x5578U) {
			return APPLE_MSG_REPLY_OK;
		}
		if ((msg_id >= 0x5556U && msg_id <= 0x557CU) ||
		    msg_id == 0x00EBU || msg_id == 0x00ECU ||
		    (msg_id >= 0x1002U && msg_id <= 0x1006U)) {
			return APPLE_MSG_REPLY_UNSUPP;
		}
		return APPLE_MSG_PASSTHROUGH;

	case HAKIOS_BB_SVC_WDS:
		if (msg_id == 0x00CDU) {
			/*
			 * DeleteAllProfiles: protect factory APN table AND return NOT_SUPPORTED (0x005e) so
			 * iOS 26.6.2 QMIProfileManager takes its built-in best-effort fallback and immediately
			 * sets mav16_data_profile_creation_ready=true instead of waiting forever for IND 0x00CD.
			 */
			return APPLE_MSG_REPLY_UNSUPP;
		}
		if (msg_id == 0x00C7U) { /* ResetAndModifyProfileSettings -> hook to 0x0028 */
			return APPLE_MSG_WDS_00C7;
		}
		if (msg_id == 0x555BU || msg_id == 0x5566U || msg_id == 0x5568U ||
		    msg_id == 0x5569U || msg_id == 0x5570U) {
			return APPLE_MSG_REPLY_OK;
		}
		if ((msg_id >= 0x5556U && msg_id <= 0x5572U) ||
		    msg_id == 0x00B1U || msg_id == 0x00E1U ||
		    (msg_id >= 0x00E5U && msg_id <= 0x00E8U) ||
		    msg_id == 0x0128U || msg_id == 0x0129U) {
			return APPLE_MSG_REPLY_UNSUPP;
		}
		return APPLE_MSG_PASSTHROUGH;

	case HAKIOS_BB_SVC_UIM:
		if (msg_id == 0x006EU) { /* MapProvisioningSessionToSlot (Q7) */
			return APPLE_MSG_UIM_006E;
		}
		if (msg_id >= 0x5558U && msg_id <= 0x555FU) {
			return APPLE_MSG_REPLY_UNSUPP;
		}
		return APPLE_MSG_PASSTHROUGH;

	case HAKIOS_BB_SVC_DSD:
		if (msg_id >= 0x5550U && msg_id <= 0x5553U) {
			return APPLE_MSG_REPLY_UNSUPP;
		}
		return APPLE_MSG_PASSTHROUGH;

	case HAKIOS_BB_SVC_VOICE:
		if (msg_id == 0x5562U) {
			return APPLE_MSG_REPLY_OK;
		}
		return APPLE_MSG_PASSTHROUGH;

	default:
		return APPLE_MSG_PASSTHROUGH;
	}
}

/* ---- Outbound Apple >= 0x80 TLV whitelist & VOICE 0x0020 0x60/0x61 stripping (Q4.2 / M6) ---- */

static bool
should_strip_outbound_tlv(const struct hakios_bb_qmux *q, uint8_t service, uint16_t msg_id, uint8_t tlv_type)
{
	/* M6 P0: VOICE_DIAL_CALL (0x0020) carries high-numbered optional TLVs 0x60/0x61 (< 0x80). */
	if (service == HAKIOS_BB_SVC_VOICE && msg_id == 0x0020U &&
	    (tlv_type == 0x60U || tlv_type == 0x61U)) {
		return hakios_bb_qmux_get_voice_dial_tlv_strip(q);
	}
	if (tlv_type < 0x80U) {
		return false;
	}
	if (service == HAKIOS_BB_SVC_NAS) {
		switch (tlv_type) {
		case 0xA0U: case 0xA1U: case 0xA2U: case 0xA3U:
		case 0xA4U: case 0xA6U: case 0xAFU: case 0xB0U:
		case 0xB2U: case 0xC0U: case 0xD1U: case 0xE0U:
			return true;
		default:
			return false;
		}
	}
	if (service == HAKIOS_BB_SVC_WDS) {
		switch (tlv_type) {
		case 0x90U: case 0x91U: case 0x9BU: case 0x9CU:
		case 0xA1U: case 0xA2U: case 0xAAU: case 0xAEU:
		case 0xAFU: case 0xBDU: case 0xC1U: case 0xC2U:
		case 0xD0U: case 0xD1U: case 0xDDU:
			return true;
		default:
			return false;
		}
	}
	return false;
}

static bool
endpoint_tlv_for_msg(uint8_t service, uint16_t msg_id, uint8_t *out_tlv, bool *insert_if_mux)
{
	*out_tlv = 0U;
	*insert_if_mux = false;
	if (service == HAKIOS_BB_SVC_WDS && msg_id == 0x00A2U) { /* BindMuxDataPort */
		*out_tlv = 0x10U;
		*insert_if_mux = true;
		return true;
	}
	if (service == HAKIOS_BB_SVC_WDS && msg_id == 0x0089U) { /* BindDataPort */
		*out_tlv = 0x10U;
		*insert_if_mux = false;
		return true;
	}
	if (service == HAKIOS_BB_SVC_QOS && msg_id == 0x002BU) { /* QOS BindDataPort */
		*out_tlv = 0x10U;
		*insert_if_mux = true;
		return true;
	}
	if (service == HAKIOS_BB_SVC_WDA && msg_id == 0x0020U) { /* WDA SetDataFormat */
		*out_tlv = 0x17U;
		*insert_if_mux = false;
		return true;
	}
	if (service == HAKIOS_BB_SVC_WDA && msg_id == 0x0021U) { /* WDA GetDataFormat */
		*out_tlv = 0x10U;
		*insert_if_mux = false;
		return true;
	}
	if (service == HAKIOS_BB_SVC_WDA && msg_id == 0x0030U) { /* WDA SetCapability (libqmi TLV 0x01) */
		*out_tlv = 0x01U;
		*insert_if_mux = false;
		return true;
	}
	return false;
}

/*
 * Clean and rewrite an outbound QMI SDU (host -> MPSS):
 *   - Rewrites msg_id when override_msg_id != 0 (e.g. WDS 0x00c7 -> 0x0028).
 *   - Strips whitelisted Apple >=0x80 TLVs (NAS / WDS).
 *   - Rewrites (or inserts beside TLV 0x11 mux_id) Apple PCIe endpoint TLVs to configured SM8750 IPA endpoint.
 *   - Recalculates SDU TLV length cleanly.
 */
static uint32_t
qmux_clean_outbound_sdu(struct hakios_bb_qmux *q, uint8_t service,
    const uint8_t *sdu, uint32_t sdu_len, uint16_t override_msg_id,
    uint8_t *out, uint32_t out_room)
{
	if (out == NULL || sdu_len < HAKIOS_BB_QMI_SDU_HDR_LEN || out_room < HAKIOS_BB_QMI_SDU_HDR_LEN) {
		return 0U;
	}
	uint16_t msg_id = (override_msg_id != 0U) ? override_msg_id : bb_rd16(sdu + 3U);
	uint16_t in_tlv_len = bb_rd16(sdu + 5U);
	if (HAKIOS_BB_QMI_SDU_HDR_LEN + (uint32_t)in_tlv_len > sdu_len) {
		return 0U;
	}
	const uint8_t *in_tlvs = sdu + HAKIOS_BB_QMI_SDU_HDR_LEN;
	if (!qmi_tlv_stream_valid(in_tlvs, in_tlv_len)) {
		return 0U;
	}

	uint8_t ep_tlv = 0U;
	bool insert_if_mux = false;
	bool check_ep = endpoint_tlv_for_msg(service, msg_id, &ep_tlv, &insert_if_mux);
	bool saw_ep = false;
	bool saw_mux = false;
	bool saw_wms_ims = false;

	/* Write header (TLV length patched at the end) */
	out[0] = sdu[0];
	out[1] = sdu[1];
	out[2] = sdu[2];
	bb_wr16(out + 3U, msg_id);
	bb_wr16(out + 5U, 0U);

	uint32_t w = HAKIOS_BB_QMI_SDU_HDR_LEN;
	uint32_t pos = 0U;
	while (pos < (uint32_t)in_tlv_len) {
		uint8_t t = in_tlvs[pos];
		uint16_t l = bb_rd16(in_tlvs + pos + 1U);
		const uint8_t *v = in_tlvs + pos + 3U;
		pos += 3U + (uint32_t)l;

		if (should_strip_outbound_tlv(q, service, msg_id, t)) {
			q->tlvs_stripped++;
			continue;
		}
		if (t == 0x11U) {
			saw_mux = true;
		}
		if (t == 0x13U) {
			saw_wms_ims = true;
		}
		if (service == HAKIOS_BB_SVC_NAS && msg_id == QMUX_NAS_MSG_SET_SYS_SEL &&
		    q->nas_data_centric_en != 0U &&
		    t == QMUX_NAS_TLV_USAGE_PREF && l == 4U &&
		    bb_rd32(v) == QMUX_NAS_USAGE_VOICE_CENTRIC) {
			uint8_t dc_val[4];
			bb_wr32(dc_val, QMUX_NAS_USAGE_DATA_CENTRIC);
			uint32_t added = qmi_tlv_put(out + w, out_room - w, t, dc_val, 4U);
			if (added == 0U) {
				return 0U;
			}
			w += added;
			q->nas_dc_host_rewritten++;
			continue;
		}
		if (check_ep && t == ep_tlv && l == 8U) {
			saw_ep = true;
			uint32_t cur_type = bb_rd32(v);
			uint32_t cur_iface = bb_rd32(v + 4U);
			if (cur_type != q->ipa_ep_type || cur_iface != q->ipa_iface_id) {
				uint8_t ep_val[8];
				bb_wr32(ep_val, q->ipa_ep_type);
				bb_wr32(ep_val + 4U, q->ipa_iface_id);
				uint32_t added = qmi_tlv_put(out + w, out_room - w, t, ep_val, 8U);
				if (added == 0U) {
					return 0U;
				}
				w += added;
				q->ep_rewrites++;
				continue;
			}
		}
		uint32_t added = qmi_tlv_put(out + w, out_room - w, t, v, l);
		if (added == 0U) {
			return 0U;
		}
		w += added;
	}

	if (check_ep && !saw_ep && insert_if_mux && saw_mux) {
		uint8_t ep_val[8];
		bb_wr32(ep_val, q->ipa_ep_type);
		bb_wr32(ep_val + 4U, q->ipa_iface_id);
		uint32_t added = qmi_tlv_put(out + w, out_room - w, ep_tlv, ep_val, 8U);
		if (added == 0U) {
			return 0U;
		}
		w += added;
		q->ep_rewrites++;
	}

	/*
	 * Wave 21: 23G90 CommCenter QMISMSCommandDriver::sendSegment() omits TLV 0x13 (SMS on IMS)
	 * on single-segment 3GPP NAS SMS (while multi-segment NAS sends explicit TLV 0x13=0).
	 * SM8750 MPSS treats omitted TLV 0x13 under stock EFS as IMS-SMS and rejects with err=0x0038
	 * because Modem IMS is quiesced (AP libIPTelephony owns IMS). Append standard TLV 0x13=0x00
	 * (non-IMS NAS) when omitted; preserve explicit host TLV 0x13 (0 or 1) verbatim.
	 */
	if (service == HAKIOS_BB_SVC_WMS && msg_id == QMUX_WMS_MSG_RAW_SEND && !saw_wms_ims) {
		uint8_t sms_on_ims_off = 0U;
		uint32_t added = qmi_tlv_put(out + w, out_room - w, 0x13U, &sms_on_ims_off, 1U);
		if (added == 0U) {
			return 0U;
		}
		w += added;
	}

	if (w - HAKIOS_BB_QMI_SDU_HDR_LEN > 0xFFFFU) {
		return 0U;
	}
	bb_wr16(out + 5U, (uint16_t)(w - HAKIOS_BB_QMI_SDU_HDR_LEN));
	return w;
}

/* ---- Track UIM ReadTransparent (0x0020) for EF_ICCID (0x2FE2) / EF_IMSI (0x6F07) per slot ---- */

static uint8_t
uim_session_type_to_slot(uint8_t session_type)
{
	/* QMI UIM Session Type: 0=PRI_GW, 6=CARD_SLOT_1 -> slot 0; 2=SEC_GW, 7=CARD_SLOT_2 -> slot 1 */
	if (session_type == 2U || session_type == 7U) {
		return 1U;
	}
	return 0U;
}

static void
uim_note_read_transparent(struct hakios_bb_qmux *q, uint8_t cid, uint16_t txn,
    const uint8_t *tlvs, uint32_t tlv_len)
{
	uint16_t svl = 0U;
	const uint8_t *sv = qmi_tlv_find(tlvs, tlv_len, 0x01U, &svl);
	uint8_t sim_slot = (sv != NULL && svl >= 1U) ? uim_session_type_to_slot(sv[0]) : 0U;
	if (sim_slot == 1U) {
		q->uim_0020_s2++;
	} else {
		q->uim_0020_s1++;
	}

	uint16_t vl = 0U;
	const uint8_t *v = qmi_tlv_find(tlvs, tlv_len, 0x02U, &vl);
	if (v == NULL || vl < 3U) {
		return;
	}
	uint16_t ef_id = bb_rd16(v);
	if (ef_id != 0x2FE2U && ef_id != 0x6F07U) {
		return;
	}
	uint32_t idx = (uint32_t)q->uim_pending_head & 7U;
	q->uim_pending_head = (uint8_t)((idx + 1U) & 7U);
	q->uim_pending_txn[idx] = txn;
	q->uim_pending_ef[idx] = ef_id;
	q->uim_pending_cid[idx] = cid;
	q->uim_pending_slot[idx] = sim_slot;
}

static bool
uim_capture_read_resp(struct hakios_bb_qmux *q, uint8_t cid, const uint8_t *sdu, uint32_t sdu_len)
{
	if (sdu_len < HAKIOS_BB_QMI_SDU_HDR_LEN || sdu[0] != HAKIOS_BB_QMI_FLAG_RESP) {
		return false;
	}
	uint16_t txn = bb_rd16(sdu + 1U);
	uint16_t msg_id = bb_rd16(sdu + 3U);
	uint16_t tlv_len = bb_rd16(sdu + 5U);
	if (msg_id != 0x0020U || HAKIOS_BB_QMI_SDU_HDR_LEN + (uint32_t)tlv_len > sdu_len) {
		return false;
	}
	uint16_t ef_id = 0U;
	uint8_t sim_slot = 0U;
	for (uint32_t i = 0U; i < 8U; i++) {
		if (q->uim_pending_ef[i] != 0U && q->uim_pending_cid[i] == cid &&
		    q->uim_pending_txn[i] == txn) {
			ef_id = q->uim_pending_ef[i];
			sim_slot = q->uim_pending_slot[i];
			q->uim_pending_ef[i] = 0U;
			break;
		}
	}
	if (ef_id == 0U || sim_slot >= HAKIOS_BB_SIM_SLOTS) {
		return false;
	}
	const uint8_t *tlvs = sdu + HAKIOS_BB_QMI_SDU_HDR_LEN;
	uint16_t rl = 0U, cl = 0U;
	const uint8_t *rv = qmi_tlv_find(tlvs, tlv_len, 0x02U, &rl);
	if (rv == NULL || rl < 4U || bb_rd16(rv) != 0U) {
		return false;
	}
	const uint8_t *cv = qmi_tlv_find(tlvs, tlv_len, 0x11U, &cl);
	if (cv == NULL || cl < 2U) {
		return false;
	}
	uint16_t content_len = bb_rd16(cv);
	if ((uint32_t)content_len != (uint32_t)cl - 2U) {
		return false;
	}
	uint8_t bit = (uint8_t)(1U << sim_slot);
	if (ef_id == 0x2FE2U) {
		uint8_t bcd[HAKIOS_BB_ICCID_BCD_LEN];
		bool ok = hakios_bb_iccid_from_ef(cv + 2U, content_len, bcd);
		bool changed = false;
		if (ok) {
			changed = ((q->iccid_valid_mask & bit) == 0U) ||
			    (memcmp(q->iccid_bcd[sim_slot], bcd, sizeof(bcd)) != 0);
			memcpy(q->iccid_bcd[sim_slot], bcd, sizeof(bcd));
			q->iccid_valid_mask |= bit;
			qmux_radio_observe_uim_ef_ready(q, sim_slot, false);
		}
		qmux_secure_zero(bcd, sizeof(bcd));
		return changed;
	} else if (ef_id == 0x6F07U) {
		uint8_t bcd[HAKIOS_BB_IMSI_BCD_LEN];
		bool ok = hakios_bb_imsi_from_ef(cv + 2U, content_len, bcd);
		bool changed = false;
		if (ok) {
			changed = ((q->imsi_valid_mask & bit) == 0U) ||
			    (memcmp(q->imsi_bcd[sim_slot], bcd, sizeof(bcd)) != 0);
			memcpy(q->imsi_bcd[sim_slot], bcd, sizeof(bcd));
			q->imsi_valid_mask |= bit;
			qmux_radio_observe_uim_ef_ready(q, sim_slot, true);
		}
		qmux_secure_zero(bcd, sizeof(bcd));
		return changed;
	}
	return false;
}

/* Build paired NAS 0x00E4 MMTEL_RESPONSE_IND (TLV 0x01=u32(1), TLV 0x02=8B call_type, opt TLV 0x03=1B sys_mode) */
static uint32_t
qmux_build_nas_00e4_ind(uint8_t cid, const uint8_t v10[8], bool has_v11, uint8_t v11,
    uint8_t *out, uint32_t room)
{
	uint8_t resp_ok[4];
	uint8_t ind_tlvs[32];
	uint32_t iw = 0U;

	if (out == NULL || v10 == NULL) {
		return 0U;
	}
	bb_wr32(resp_ok, 1U); /* nas::tlv::Response = Success; 0 underflows to Error(2)! */
	iw += qmi_tlv_put(ind_tlvs + iw, (uint32_t)sizeof(ind_tlvs) - iw, 0x01U, resp_ok, 4U);
	iw += qmi_tlv_put(ind_tlvs + iw, (uint32_t)sizeof(ind_tlvs) - iw, 0x02U, v10, 8U);
	if (has_v11) {
		iw += qmi_tlv_put(ind_tlvs + iw, (uint32_t)sizeof(ind_tlvs) - iw, 0x03U, &v11, 1U);
	}
	return qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_IND, 0U, 0x00E4U,
	    HAKIOS_BB_SVC_NAS, cid, HAKIOS_BB_QMI_ERR_NONE, ind_tlvs, iw, out, room);
}

/* ---- Main host -> modem QMUX ingress ---- */

struct hakios_bb_qmux_result
hakios_bb_qmux_from_host(struct hakios_bb_qmux *q,
    uint32_t qmux_ch, const uint8_t *frame, uint32_t frame_len,
    uint8_t *host_buf0, uint8_t *host_buf1, uint32_t host_room,
    uint8_t *modem_sdu, uint32_t modem_room)
{
	struct hakios_bb_qmux_result r;
	memset(&r, 0, sizeof(r));
	r.action = HAKIOS_BB_ACT_DROP;
	r.channel = (uint8_t)qmux_ch;

	if (q == NULL || frame == NULL || qmux_ch >= HAKIOS_BB_QMUX_CHANNELS ||
	    frame_len < HAKIOS_BB_QMUX_HDR_LEN + HAKIOS_BB_CTL_HDR_LEN) {
		if (q != NULL) {
			qmux_note_drop(q, QMUX_DROP_HOST_BAD_HDR, 0U, 0U);
		}
		return r;
	}
	/* Validate standard QMUX header: I/F=0x01, len == frame_len-1, ctrl_flags == 0x00 (from host) */
	if (frame[0] != HAKIOS_BB_QMUX_IF_TYPE ||
	    (uint32_t)bb_rd16(frame + 1U) + 1U != frame_len ||
	    frame[3] != 0x00U) {
		qmux_note_drop(q, QMUX_DROP_HOST_BAD_HDR, frame[4], 0U);
		return r;
	}

	uint8_t service = frame[4];
	uint8_t cid = frame[5];
	const uint8_t *sdu = frame + HAKIOS_BB_QMUX_HDR_LEN;
	uint32_t sdu_len = frame_len - HAKIOS_BB_QMUX_HDR_LEN;

	if (service == HAKIOS_BB_SVC_CTL) {
		return qmux_handle_ctl(q, qmux_ch, sdu, sdu_len, host_buf0, host_room);
	}

	int slot = qmux_client_find(q, qmux_ch, service, cid);
	if (slot < 0 || sdu_len < HAKIOS_BB_QMI_SDU_HDR_LEN) {
		uint16_t dmsg = (sdu_len >= HAKIOS_BB_QMI_SDU_HDR_LEN) ? bb_rd16(sdu + 3U) : 0U;
		qmux_note_drop(q, (slot < 0) ? QMUX_DROP_HOST_NO_CLI : QMUX_DROP_HOST_BAD_SDU, service, dmsg);
		return r;
	}
	uint8_t qmi_flags = sdu[0];
	uint16_t txn = bb_rd16(sdu + 1U);
	uint16_t msg_id = bb_rd16(sdu + 3U);
	uint16_t tlv_len = bb_rd16(sdu + 5U);
	if (qmi_flags != HAKIOS_BB_QMI_FLAG_REQ ||
	    HAKIOS_BB_QMI_SDU_HDR_LEN + (uint32_t)tlv_len > sdu_len) {
		qmux_note_drop(q, QMUX_DROP_HOST_BAD_SDU, service, msg_id);
		return r;
	}
	const uint8_t *tlvs = sdu + HAKIOS_BB_QMI_SDU_HDR_LEN;
	if (!qmi_tlv_stream_valid(tlvs, tlv_len)) {
		qmux_note_drop(q, QMUX_DROP_HOST_BAD_SDU, service, msg_id);
		return r;
	}

	r.service = service;
	r.cid = cid;
	r.local_port = HAKIOS_BB_QRTR_PORT_BASE + (uint32_t)slot;

	uint32_t bkt = hakios_bb_qmux_svc_bucket(service);
	q->svc_tx[bkt]++;

	/* Apple private or locally-terminated services (never forwarded to MPSS) */
	if (q->clients[slot].local_only != 0U) {
		return qmux_handle_local_service(q, qmux_ch, service, cid, txn, msg_id,
		    tlvs, tlv_len, host_buf0, host_buf1, host_room);
	}

	/* Standard-service Apple extension Msg ID interception & special hooks */
	enum apple_msg_policy pol = classify_std_msg(service, msg_id);
	uint16_t override_msg = 0U;
	bool nas_a1_pt = false;
	bool nas_a1_is_start = false;
	bool nas_a1_has_v11 = false;
	uint8_t nas_a1_v11 = 0U;
	uint8_t nas_a1_v10[8] = { 0U };
	if (pol == APPLE_MSG_REPLY_OK || pol == APPLE_MSG_REPLY_UNSUPP ||
	    (pol == APPLE_MSG_NAS_00E6 &&
	     (q->nas_callstate_pt == 0U || qmux_server_find(q, HAKIOS_BB_SVC_NAS) == NULL))) {
		q->apple_msgid_blocked++;
		uint16_t err = (pol == APPLE_MSG_REPLY_UNSUPP) ?
		    HAKIOS_BB_QMI_ERR_NOT_SUPPORTED : HAKIOS_BB_QMI_ERR_NONE;
		uint32_t l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
		    service, cid, err, NULL, 0U, host_buf0, host_room);
		if (l0 == 0U) {
			q->dropped++;
			return r;
		}
		q->svc_rx[bkt]++;
		if (err != HAKIOS_BB_QMI_ERR_NONE) {
			q->svc_err[bkt]++;
			r.evt_has_err = 1U;
			r.evt_local_err = 1U;
			r.evt_msg_id = msg_id;
			r.evt_qmi_err = err;
		}
		r.action = HAKIOS_BB_ACT_TO_HOST;
		r.host_count = 1U;
		r.host_len[0] = l0;
		r.host_ch[0] = (uint8_t)qmux_ch;
		return r;
	}
	if (pol == APPLE_MSG_NAS_1007) {
		/*
		 * 23G90 libIPTelephony StartImsRegistrationUacCheck (NAS 0x1007):
		 * requires QMI_ERR_NONE + TLV 0x11 (nas::tlv::Status, 4B LE uint32_t = 1 = kSuccess).
		 */
		uint8_t st_val[4];
		uint8_t extra[8];
		bb_wr32(st_val, 1U);
		uint32_t elen = qmi_tlv_put(extra, (uint32_t)sizeof(extra), 0x11U, st_val, 4U);
		uint32_t l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
		    service, cid, HAKIOS_BB_QMI_ERR_NONE, extra, elen, host_buf0, host_room);
		if (l0 == 0U) {
			q->dropped++;
			return r;
		}
		q->apple_msgid_blocked++;
		q->nas_1007_tx++;
		q->svc_rx[bkt]++;
		r.action = HAKIOS_BB_ACT_TO_HOST;
		r.host_count = 1U;
		r.host_len[0] = l0;
		r.host_ch[0] = (uint8_t)qmux_ch;
		r.evt_ms_kind = HAKIOS_BB_MS_NAS_IMS_CTL;
		r.evt_msg_id = msg_id;
		r.evt_ms_a = 1U;
		r.evt_ms_b = cid;
		return r;
	}
	if (pol == APPLE_MSG_NAS_00A1) {
		/*
		 * 23G90 libIPTelephony CallStateNotification (NAS 0x00A1):
		 * - Track active_call_depth (TLV 0x01: 0=Start, 2=End, 4=Cancel) to strictly guard NAS 0x004B.
		 * - Default (nas_callstate_pt=1 & NAS server online): passthrough verbatim to SM8750 MPSS
		 *   so Call Manager / TRM suppresses DSDS SUB 1 RF tuneaway during active VoLTE/VoNR calls (#657).
		 *   Zero-regression fallback on MPSS RESP handles non-zero errors and paired 0x00E4 IND synthesis.
		 * - Rollback (nas_callstate_pt=0 or NAS server absent): legacy local OK + paired 0x00E4 IND.
		 */
		uint16_t v1l = 0U, v10l = 0U, v11l = 0U;
		const uint8_t *v1 = qmi_tlv_find(tlvs, tlv_len, 0x01U, &v1l);
		const uint8_t *v10 = qmi_tlv_find(tlvs, tlv_len, 0x10U, &v10l);
		const uint8_t *v11 = qmi_tlv_find(tlvs, tlv_len, 0x11U, &v11l);
		if (v1 != NULL && v1l == 4U) {
			uint32_t cst = bb_rd32(v1);
			if (cst == 0U) {
				if (q->active_call_depth < 0xFFU) {
					q->active_call_depth++;
				}
			} else if (cst == 2U || cst == 4U) {
				if (q->active_call_depth > 0U) {
					q->active_call_depth--;
				}
			}
		}
		nas_a1_is_start = (v1 != NULL && v1l == 4U && bb_rd32(v1) == 0U &&
		    v10 != NULL && v10l == 8U);
		if (nas_a1_is_start) {
			memcpy(nas_a1_v10, v10, 8U);
			if (v11 != NULL && v11l >= 1U) {
				nas_a1_has_v11 = true;
				nas_a1_v11 = v11[0];
			}
		}
		if (q->nas_callstate_pt != 0U && qmux_server_find(q, HAKIOS_BB_SVC_NAS) != NULL) {
			nas_a1_pt = true;
		} else {
			uint32_t l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
			    service, cid, HAKIOS_BB_QMI_ERR_NONE, NULL, 0U, host_buf0, host_room);
			if (l0 == 0U) {
				q->dropped++;
				return r;
			}
			q->apple_msgid_blocked++;
			q->nas_00a1_tx++;
			q->svc_rx[bkt]++;
			r.action = HAKIOS_BB_ACT_TO_HOST;
			r.host_count = 1U;
			r.host_len[0] = l0;
			r.host_ch[0] = (uint8_t)qmux_ch;

			if (host_buf1 != NULL && nas_a1_is_start) {
				uint32_t l1 = qmux_build_nas_00e4_ind(cid, nas_a1_v10,
				    nas_a1_has_v11, nas_a1_v11, host_buf1, host_room);
				if (l1 > 0U) {
					q->nas_00e4_ind++;
					q->nas_00e4_synth++;
					q->svc_rx[bkt]++;
					r.host_count = 2U;
					r.host_len[1] = l1;
					r.host_ch[1] = (uint8_t)qmux_ch;
				}
			}
			r.evt_ms_kind = HAKIOS_BB_MS_NAS_IMS_CTL;
			r.evt_msg_id = msg_id;
			r.evt_ms_a = (r.host_count == 2U) ? 2U : 1U;
			r.evt_ms_b = cid;
			return r;
		}
	}
	if (pol == APPLE_MSG_UIM_006E) {
		/* UIM 0x006e MapProvisioningSessionToSlot: record mapping + invoke M2 0x0038 hook */
		uint16_t vl = 0U;
		const uint8_t *v = qmi_tlv_find(tlvs, tlv_len, 0x01U, &vl);
		uint8_t sess_type = (v != NULL && vl >= 1U) ? v[0] : 0U;
		uint8_t uim_slot = 1U;
		if (v != NULL && vl >= 2U) {
			uim_slot = v[1];
		} else {
			v = qmi_tlv_find(tlvs, tlv_len, 0x10U, &vl);
			if (v != NULL && vl >= 1U) {
				uim_slot = v[0];
			}
		}
		q->uim_map_seen = 1U;
		q->uim_map_session = sess_type;
		q->uim_map_slot = uim_slot;
		q->uim_006e_mapped++;
		r.uim_prov_fired = 1U;
		r.uim_prov_slot = uim_slot;
		r.uim_prov_session = sess_type;
		if (q->uim_prov_cb != NULL) {
			q->uim_prov_cb(q->uim_prov_ctx, uim_slot, sess_type);
		}
		uint32_t l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
		    service, cid, HAKIOS_BB_QMI_ERR_NONE, NULL, 0U, host_buf0, host_room);
		if (l0 == 0U) {
			q->dropped++;
			return r;
		}
		q->svc_rx[bkt]++;
		r.action = HAKIOS_BB_ACT_TO_HOST;
		r.host_count = 1U;
		r.host_len[0] = l0;
		r.host_ch[0] = (uint8_t)qmux_ch;
		return r;
	}
	if (pol == APPLE_MSG_WDS_00C7) {
		if (q->wds_translate_00c7 != 0U) {
			override_msg = QMUX_WDS_MSG_MODIFY_PROF; /* WDS_MODIFY_PROFILE_SETTINGS */
		} else {
			q->apple_msgid_blocked++;
			uint32_t l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
			    service, cid, HAKIOS_BB_QMI_ERR_NOT_SUPPORTED, NULL, 0U, host_buf0, host_room);
			if (l0 == 0U) {
				q->dropped++;
				return r;
			}
			q->svc_rx[bkt]++;
			q->svc_err[bkt]++;
			r.evt_has_err = 1U;
			r.evt_local_err = 1U;
			r.evt_msg_id = msg_id;
			r.evt_qmi_err = HAKIOS_BB_QMI_ERR_NOT_SUPPORTED;
			r.action = HAKIOS_BB_ACT_TO_HOST;
			r.host_count = 1U;
			r.host_len[0] = l0;
			r.host_ch[0] = (uint8_t)qmux_ch;
			return r;
		}
	}

	const struct hakios_bb_qmi_server *srv = qmux_server_find(q, service);
	if (srv == NULL) {
		qmux_note_drop(q, QMUX_DROP_HOST_NO_SRV, service, msg_id);
		return r;
	}

	/*
	 * Fix-A (#532): QMI NAS (svc 0x03) BindSubscription (0x0045) shared-port routing.
	 * Maps all host NAS CIDs onto 2 shared MPSS QRTR ports (sub 0 -> 0x41BE, sub 1 -> 0x41BF)
	 * so SM8750 MPSS QCSI never exhausts qmi_nasi client slots (QMI_ERR_CLIENT_IDS_EXHAUSTED).
	 */
	struct qmux_wds_state *nas_st = NULL;
	uint8_t nas_sub = 0U;
	uint8_t nas_is_bind = 0U;
	if (service == HAKIOS_BB_SVC_NAS) {
		nas_st = qmux_wds_state_of(q, true, false);
		if (nas_st == NULL) {
			q->dropped++;
			return r;
		}
		if (msg_id == QMUX_NAS_MSG_BIND_SUB) {
			uint16_t bvl = 0U;
			const uint8_t *bv = qmi_tlv_find(tlvs, tlv_len, 0x01U, &bvl);
			if (bv == NULL || (bvl != 4U && bvl != 1U)) {
				uint32_t l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
				    service, cid, HAKIOS_BB_QMI_ERR_MISSING_ARG, NULL, 0U, host_buf0, host_room);
				if (l0 == 0U) {
					q->dropped++;
					return r;
				}
				q->svc_rx[bkt]++;
				q->svc_err[bkt]++;
				r.action = HAKIOS_BB_ACT_TO_HOST;
				r.host_count = 1U;
				r.host_len[0] = l0;
				r.host_ch[0] = (uint8_t)qmux_ch;
				r.evt_has_err = 1U;
				r.evt_local_err = 1U;
				r.evt_msg_id = msg_id;
				r.evt_qmi_err = HAKIOS_BB_QMI_ERR_MISSING_ARG;
				return r;
			}
			uint32_t req_sub = (bvl == 4U) ? bb_rd32(bv) : (uint32_t)bv[0];
			if (req_sub >= HAKIOS_BB_NAS_POOL_SUBS) {
				uint32_t l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
				    service, cid, HAKIOS_BB_QMI_ERR_NOT_SUPPORTED, NULL, 0U, host_buf0, host_room);
				if (l0 == 0U) {
					q->dropped++;
					return r;
				}
				q->svc_rx[bkt]++;
				q->svc_err[bkt]++;
				r.action = HAKIOS_BB_ACT_TO_HOST;
				r.host_count = 1U;
				r.host_len[0] = l0;
				r.host_ch[0] = (uint8_t)qmux_ch;
				r.evt_has_err = 1U;
				r.evt_local_err = 1U;
				r.evt_msg_id = msg_id;
				r.evt_qmi_err = HAKIOS_BB_QMI_ERR_NOT_SUPPORTED;
				return r;
			}
			nas_st->nas_cli[(uint32_t)slot].sub = (uint8_t)req_sub;
			nas_st->nas_cli[(uint32_t)slot].bound = 1U;
			if (nas_st->nas_pool[req_sub].bound_state == QMUX_NAS_BOUND) {
				uint32_t l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
				    service, cid, HAKIOS_BB_QMI_ERR_NONE, NULL, 0U, host_buf0, host_room);
				if (l0 == 0U) {
					q->dropped++;
					return r;
				}
				q->nas_mux_bind_cached++;
				q->svc_rx[bkt]++;
				r.action = HAKIOS_BB_ACT_TO_HOST;
				r.local_port = HAKIOS_BB_NAS_POOL_PORT(req_sub);
				r.host_count = 1U;
				r.host_len[0] = l0;
				r.host_ch[0] = (uint8_t)qmux_ch;
				return r;
			}
			nas_st->nas_pool[req_sub].bound_state = QMUX_NAS_BINDING;
			nas_is_bind = 1U;
		}
		nas_sub = (nas_st->nas_cli[(uint32_t)slot].sub < HAKIOS_BB_NAS_POOL_SUBS) ?
		    nas_st->nas_cli[(uint32_t)slot].sub : 0U;
	}

	/* Track UIM ReadTransparent (0x0020) passively for EF_ICCID / EF_IMSI per slot */
	if (service == HAKIOS_BB_SVC_UIM && msg_id == 0x0020U) {
		uim_note_read_transparent(q, cid, txn, tlvs, tlv_len);
	}
	/* Track DMS SetOperatingMode (0x002e, or legacy 0x002d with TLV 0x01) milestone (numeric mode only, zero PII) */
	bool has_dms_op = false;
	uint8_t dms_op_val = 0U;
	if (service == HAKIOS_BB_SVC_DMS && (msg_id == 0x002EU || msg_id == 0x002DU)) {
		uint16_t ovl = 0U;
		const uint8_t *ov = qmi_tlv_find(tlvs, tlv_len, 0x01U, &ovl);
		if (msg_id == 0x002EU || (ov != NULL && ovl >= 1U)) {
			q->dms_002d_tx++;
			r.evt_ms_kind = HAKIOS_BB_MS_DMS_SET_OP_MODE;
			r.evt_msg_id = msg_id;
			if (ov != NULL && ovl >= 1U) {
				has_dms_op = true;
				dms_op_val = ov[0];
				r.evt_ms_a = ov[0];
			} else {
				r.evt_ms_a = 0xFFU;
			}
		}
	}
	/* Track WMS RawSend (0x0020) SMS-on-IMS flag & numeric format enum (ZERO PDU / phone number!) */
	bool wms_0020_req = false;
	bool wms_0020_missing_tlv13 = false;
	uint32_t wms_0020_fmt = 0xFFU;
	if (service == HAKIOS_BB_SVC_WMS && msg_id == QMUX_WMS_MSG_RAW_SEND) {
		uint16_t imsl = 0U, rawl = 0U;
		const uint8_t *imsv = qmi_tlv_find(tlvs, tlv_len, 0x13U, &imsl);
		const uint8_t *rawv = qmi_tlv_find(tlvs, tlv_len, 0x01U, &rawl);
		wms_0020_req = true;
		wms_0020_missing_tlv13 = (imsv == NULL);
		if (rawv != NULL && rawl >= 1U) {
			wms_0020_fmt = (uint32_t)rawv[0];
		}
		q->wms_0020_tx++;
		r.evt_ms_kind = HAKIOS_BB_MS_WMS_RAW_SEND;
		r.evt_msg_id = msg_id;
		r.evt_ms_a = (imsv != NULL && imsl >= 1U) ? imsv[0] : 0xFFU;
		r.evt_ms_b = cid;
	}

	uint32_t clean_len = qmux_clean_outbound_sdu(q, service, sdu, sdu_len,
	    override_msg, modem_sdu, modem_room);
	if (clean_len == 0U) {
		qmux_note_drop(q, QMUX_DROP_HOST_BUF, service, msg_id);
		return r;
	}
	if (wms_0020_req) {
		qmux_radio_observe_wms_tx(wms_0020_missing_tlv13, wms_0020_fmt);
	}
	if (service == HAKIOS_BB_SVC_NAS && nas_st != NULL) {
		if (msg_id == QMUX_NAS_MSG_IND_REG) {
			uint16_t ctlen = bb_rd16(modem_sdu + 5U);
			if (ctlen == 0U) {
				/* Apple-only 0x0003 emptied after >=0x80 TLV strip: return OK (fixes MPSS 0x0011) */
				uint32_t l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP, txn, msg_id,
				    service, cid, HAKIOS_BB_QMI_ERR_NONE, NULL, 0U, host_buf0, host_room);
				if (l0 == 0U) {
					q->dropped++;
					return r;
				}
				q->nas_0003_empty_ok++;
				q->svc_rx[bkt]++;
				r.action = HAKIOS_BB_ACT_TO_HOST;
				r.local_port = HAKIOS_BB_NAS_POOL_PORT(nas_sub);
				r.host_count = 1U;
				r.host_len[0] = l0;
				r.host_ch[0] = (uint8_t)qmux_ch;
				return r;
			}
			/* Per-sub monotonic OR-merge of standard 1B boolean flag TLVs (<0x80) */
			uint8_t *mtlvs = modem_sdu + HAKIOS_BB_QMI_SDU_HDR_LEN;
			uint32_t pos = 0U;
			while (pos + 3U <= (uint32_t)ctlen) {
				uint8_t t = mtlvs[pos];
				uint16_t l = bb_rd16(mtlvs + pos + 1U);
				if (pos + 3U + (uint32_t)l > (uint32_t)ctlen) {
					break;
				}
				if (t < 0x80U && l == 1U) {
					uint32_t wi = (uint32_t)t >> 5;
					uint32_t bit = 1U << ((uint32_t)t & 31U);
					if (mtlvs[pos + 3U] != 0U) {
						nas_st->nas_pool[nas_sub].ind_reg_mask[wi] |= bit;
					} else if ((nas_st->nas_pool[nas_sub].ind_reg_mask[wi] & bit) != 0U) {
						mtlvs[pos + 3U] = 1U;
					}
				}
				pos += 3U + (uint32_t)l;
			}
		}
		struct qmux_nas_txn_entry *nas_ent = NULL;
		uint16_t mux_txn = qmux_nas_txn_alloc(nas_st, nas_sub, (uint8_t)slot, (uint8_t)qmux_ch,
		    cid, txn, msg_id, nas_is_bind, &nas_ent);
		if (nas_a1_pt) {
			if (nas_a1_is_start) {
				nas_st->nas_pool[nas_sub].native_00e4_seen = 0U;
				if (nas_ent != NULL) {
					nas_ent->a1_is_start = 1U;
					memcpy(nas_ent->a1_v10, nas_a1_v10, 8U);
					nas_ent->a1_has_v11 = nas_a1_has_v11 ? 1U : 0U;
					nas_ent->a1_v11 = nas_a1_v11;
				}
			}
			q->nas_00a1_tx++;
			q->nas_00a1_pt_tx++;
			r.evt_ms_kind = HAKIOS_BB_MS_NAS_IMS_CTL;
			r.evt_msg_id = msg_id;
			r.evt_ms_a = nas_a1_is_start ? 12U : 11U;
			r.evt_ms_b = cid;
		} else if (pol == APPLE_MSG_NAS_00E6) {
			q->nas_00e6_pt_tx++;
		}
		bb_wr16(modem_sdu + 1U, mux_txn);
		nas_st->nas_pool[nas_sub].used_on_modem = 1U;
		nas_st->nas_pool[nas_sub].release_pending = 0U;
		r.local_port = HAKIOS_BB_NAS_POOL_PORT(nas_sub);
	}
	if (has_dms_op) {
		q->last_dms_op_mode = dms_op_val;
		q->dms_op_mode_valid = 1U;
		q->host_dms_op_mode = dms_op_val;
		q->host_dms_op_valid = 1U;
	}
	/* Track WDS BindMuxDataPort (0x00a2), SetClientIpFamilyPref (0x004d), Start/Stop Net, 0x00c7->0x0028 */
	if (service == HAKIOS_BB_SVC_WDS) {
		qmux_wds_note_host_req(q, (uint32_t)slot, txn, msg_id, tlvs, tlv_len);
		if (pol == APPLE_MSG_WDS_00C7 && override_msg != 0U) {
			/*
			 * Wave-104e: Idempotent WDS 0x00C7 -> 0x0028 profile cache.
			 * SM8750 MPSS triggers QMI_SSREQ_PERIPHERAL_RESTART (+13.022 s) when
			 * redundant identical WDS 0x0028 MODIFY_PROFILE_SETTINGS writes hit already
			 * configured profiles during physical SIM hot-swap. Hash the cleaned TLV
			 * stream (128-bit dual digest, zero PII) per (prof_type, prof_idx):
			 *   - HIT (already committed by MPSS res==0): reply local QMI_ERR_NONE OK
			 *   - MISS (cold boot, carrier swap, APN edit, post-SSR): forward 0x0028
			 */
			uint16_t clean_tlv_len = bb_rd16(modem_sdu + 5U);
			const uint8_t *clean_tlvs = modem_sdu + HAKIOS_BB_QMI_SDU_HDR_LEN;
			uint16_t pvl = 0U;
			const uint8_t *pv = qmi_tlv_find(clean_tlvs, clean_tlv_len, 0x01U, &pvl);
			bool has_prof = (pv != NULL && pvl >= 2U);
			uint8_t prof_type = has_prof ? pv[0] : 0U;
			uint8_t prof_idx = has_prof ? pv[1] : 0U;
			uint64_t ha = 0ULL, hb = 0ULL;
			if (has_prof) {
				qmux_wds_prof_fingerprint(clean_tlvs, clean_tlv_len, &ha, &hb);
				if (qmux_wds_prof_cache_match(q, prof_type, prof_idx,
				    clean_tlv_len, ha, hb)) {
					uint32_t l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP,
					    txn, msg_id, service, cid, HAKIOS_BB_QMI_ERR_NONE,
					    NULL, 0U, host_buf0, host_room);
					if (l0 == 0U) {
						q->dropped++;
						return r;
					}
					q->wds_00c7_idemp++;
					q->svc_rx[bkt]++;
#ifdef KERNEL
					if (__atomic_fetch_add(&g_wds_00c7_log_cnt, 1U, __ATOMIC_RELAXED) < 16U) {
						printf("HakiosBaseband: wds_00c7 idemp hit prof=%u/%u len=%u h=%08x -> local OK\n",
						    (unsigned)prof_type, (unsigned)prof_idx,
						    (unsigned)clean_tlv_len, (unsigned)(ha & 0xFFFFFFFFULL));
					}
#endif
					r.action = HAKIOS_BB_ACT_TO_HOST;
					r.host_count = 1U;
					r.host_len[0] = l0;
					r.host_ch[0] = (uint8_t)qmux_ch;
					return r;
				}
#ifdef KERNEL
				if (__atomic_fetch_add(&g_wds_00c7_log_cnt, 1U, __ATOMIC_RELAXED) < 16U) {
					printf("HakiosBaseband: wds_00c7 miss prof=%u/%u len=%u h=%08x -> fwd 0x0028\n",
					    (unsigned)prof_type, (unsigned)prof_idx,
					    (unsigned)clean_tlv_len, (unsigned)(ha & 0xFFFFFFFFULL));
				}
#endif
			}
			q->wds_00c7_translated++;
			qmux_wds_msgid_map_record_prof(q, (uint32_t)slot, cid, txn, msg_id,
			    override_msg, has_prof, prof_type, prof_idx, clean_tlv_len, ha, hb);
		} else if (msg_id == QMUX_WDS_MSG_MODIFY_PROF || msg_id == QMUX_WDS_MSG_DELETE_PROF) {
			uint16_t pvl = 0U;
			const uint8_t *pv = qmi_tlv_find(tlvs, tlv_len, 0x01U, &pvl);
			if (pv != NULL && pvl >= 2U) {
				qmux_wds_prof_cache_invalidate(q, pv[0], pv[1]);
			}
		}
	}
	r.action = HAKIOS_BB_ACT_TO_MODEM;
	r.node = srv->node;
	r.port = srv->port;
	r.modem_len = clean_len;
	return r;
}

/* ---- Main modem -> host QRTR ingress ---- */

struct hakios_bb_qmux_result
hakios_bb_qmux_from_modem(struct hakios_bb_qmux *q,
    uint32_t local_port, uint32_t src_node, const uint8_t *sdu, uint32_t sdu_len,
    uint8_t *host_buf0, uint8_t *host_buf1, uint32_t host_room)
{
	struct hakios_bb_qmux_result r;
	memset(&r, 0, sizeof(r));
	r.action = HAKIOS_BB_ACT_DROP;
	r.local_port = local_port;
	r.node = src_node;

	if (q == NULL || sdu == NULL || host_buf0 == NULL ||
	    local_port < HAKIOS_BB_QRTR_PORT_BASE) {
		if (q != NULL) {
			qmux_note_drop(q, QMUX_DROP_MODEM_BAD_PRT, 0U, 0U);
		}
		return r;
	}
	uint32_t slot = local_port - HAKIOS_BB_QRTR_PORT_BASE;
	if (slot >= HAKIOS_BB_MAX_CLIENTS) {
		qmux_note_drop(q, QMUX_DROP_MODEM_BAD_PRT, 0U, 0U);
		return r;
	}

	/*
	 * Fix-A + Fix-B (#532): Shared NAS QRTR pool port ingress (0x41BE=sub 0, 0x41BF=sub 1).
	 * - RESP: demuxes via nas_txn[] back to exact originating (ch, cid, host_txn),
	 *         completes BindSubscription (0x0045) state, and patches NAS 0x0073 Voice bit.
	 * - IND:  caches registered LTE/NR5G sys_mode, patches NAS 0x0074 Voice bit in-place,
	 *         delivers first client in host_buf0 and sets evt_nas_fanout_sub for fan-out.
	 */
	if (slot >= HAKIOS_BB_NAS_POOL_SLOT_BASE) {
		uint8_t nas_sub = (uint8_t)(slot - HAKIOS_BB_NAS_POOL_SLOT_BASE);
		if (nas_sub >= HAKIOS_BB_NAS_POOL_SUBS ||
		    sdu_len < HAKIOS_BB_QMI_SDU_HDR_LEN ||
		    HAKIOS_BB_QMI_SDU_HDR_LEN + (uint32_t)bb_rd16(sdu + 5U) > sdu_len ||
		    HAKIOS_BB_QMUX_HDR_LEN + sdu_len > host_room ||
		    HAKIOS_BB_QMUX_HDR_LEN + sdu_len > 0xFFFFU) {
			q->dropped++;
			return r;
		}
		const struct hakios_bb_qmi_server *nsrv = qmux_server_find(q, HAKIOS_BB_SVC_NAS);
		if (nsrv == NULL || nsrv->node != src_node) {
			q->dropped++;
			return r;
		}
		struct qmux_wds_state *nst = qmux_wds_state_of(q, false, false);
		if (nst == NULL) {
			q->dropped++;
			return r;
		}
		struct qmux_nas_pool_port *pool = &nst->nas_pool[nas_sub];
		uint8_t sdu_flags = sdu[0];
		uint16_t sdu_txn = bb_rd16(sdu + 1U);
		uint16_t sdu_msg = bb_rd16(sdu + 3U);
		uint16_t sdu_tlen = bb_rd16(sdu + 5U);
		const uint8_t *sdu_tlvs = sdu + HAKIOS_BB_QMI_SDU_HDR_LEN;
		bool tlvs_ok = qmi_tlv_stream_valid(sdu_tlvs, sdu_tlen);

		if (tlvs_ok) {
			qmux_nas_cache_sys_mode(pool, sdu_flags, sdu_msg, sdu_tlvs, sdu_tlen);
			qmux_radio_observe_nas(nas_sub, sdu_flags, sdu_msg, sdu_tlvs, sdu_tlen);
			/*
			 * Wave-105b: If MPSS NAS 0x0034 RESP/IND reports TLV 0x1F (Usage Preference)
			 * reverted to VOICE_CENTRIC (1) after DATA_CENTRIC was applied (e.g. PolicyMan /
			 * MCFG reload), boundedly re-arm DATA_CENTRIC (<= QMUX_NAS_DC_MAX_REAPPLY).
			 */
			if (sdu_msg == QMUX_NAS_MSG_GET_SYS_SEL && q->nas_data_centric_en != 0U &&
			    pool->dc_state == QMUX_NAS_DC_APPLIED &&
			    pool->dc_reapply_cnt < QMUX_NAS_DC_MAX_REAPPLY) {
				bool ok34 = (sdu_flags == HAKIOS_BB_QMI_FLAG_IND);
				if (sdu_flags == HAKIOS_BB_QMI_FLAG_RESP) {
					uint16_t rvl34 = 0U;
					const uint8_t *rv34 = qmi_tlv_find(sdu_tlvs, sdu_tlen, 0x02U, &rvl34);
					ok34 = (rv34 != NULL && rvl34 >= 4U && bb_rd16(rv34) == 0U);
				}
				if (ok34) {
					uint16_t uvl = 0U;
					const uint8_t *uv = qmi_tlv_find(sdu_tlvs, sdu_tlen,
					    QMUX_NAS_TLV_GET_USAGE, &uvl);
					if (uv != NULL && uvl >= 4U &&
					    bb_rd32(uv) == QMUX_NAS_USAGE_VOICE_CENTRIC) {
						pool->dc_reapply_cnt++;
						pool->dc_state = QMUX_NAS_DC_IDLE;
					}
				}
			}
		}

		if (sdu_flags == HAKIOS_BB_QMI_FLAG_RESP) {
			struct qmux_nas_txn_entry ent;
			if (!qmux_nas_txn_take(nst, nas_sub, sdu_txn, &ent)) {
				qmux_note_drop(q, QMUX_DROP_NAS_TXN_MISS, HAKIOS_BB_SVC_NAS, sdu_msg);
				return r;
			}
			if (ent.is_internal != 0U) {
				/* Bridge-originated internal NAS RESP (0x004B ActiveSubs or 0x0033 DATA_CENTRIC) */
				uint16_t raw_err = 0U;
				if (tlvs_ok) {
					uint16_t rvl = 0U;
					const uint8_t *rv = qmi_tlv_find(sdu_tlvs, sdu_tlen, 0x02U, &rvl);
					if (rv != NULL && rvl >= 4U) {
						uint16_t res = bb_rd16(rv);
						uint16_t err = bb_rd16(rv + 2U);
						raw_err = (res == 0U) ? 0U : ((err != 0U) ? err : res);
					}
				}
				r.action = HAKIOS_BB_ACT_DROP;
				r.service = HAKIOS_BB_SVC_NAS;
				r.evt_msg_id = sdu_msg;
				r.evt_qmi_err = raw_err;
				if (ent.msg_id == QMUX_NAS_MSG_SET_SYS_SEL) {
					if (raw_err == 0U || raw_err == 0x001AU) {
						q->nas_dc_rsp_ok++;
						pool->dc_state = QMUX_NAS_DC_APPLIED;
					} else {
						q->nas_dc_rsp_err++;
						if (pool->dc_retries < QMUX_NAS_DC_MAX_RETRIES &&
						    (q->dms_op_mode_valid == 0U || q->last_dms_op_mode != 0U)) {
							pool->dc_retries++;
							pool->dc_state = QMUX_NAS_DC_WAIT_ONLINE;
						} else {
							pool->dc_state = QMUX_NAS_DC_GIVEUP;
						}
					}
					r.evt_ms_kind = HAKIOS_BB_MS_NAS_DC_RSP;
					r.evt_ms_a = nas_sub;
					r.evt_ms_b = pool->dc_state;
				} else {
					if (raw_err == 0U) {
						q->nas_004b_rsp_ok++;
					} else {
						q->nas_004b_rsp_err++;
					}
					r.evt_ms_kind = HAKIOS_BB_MS_NAS_004B_RSP;
					r.evt_ms_a = q->active_subs_mask;
				}
				return r;
			}
			if (ent.slot >= HAKIOS_BB_NAS_POOL_SLOT_BASE) {
				qmux_note_drop(q, QMUX_DROP_NAS_STALE_CLI, HAKIOS_BB_SVC_NAS, sdu_msg);
				return r;
			}
			const struct hakios_bb_qmi_client *hc = &q->clients[ent.slot];
			if (hc->used == 0U || hc->service != HAKIOS_BB_SVC_NAS ||
			    hc->channel != ent.channel || hc->cid != ent.cid) {
				qmux_note_drop(q, QMUX_DROP_NAS_STALE_CLI, HAKIOS_BB_SVC_NAS, sdu_msg);
				return r;
			}

			qmux_write_hdr(host_buf0, sdu_len, HAKIOS_BB_SVC_NAS, ent.cid);
			memcpy(host_buf0 + HAKIOS_BB_QMUX_HDR_LEN, sdu, sdu_len);
			bb_wr16(host_buf0 + HAKIOS_BB_QMUX_HDR_LEN + 1U, ent.host_txn);

			r.action = HAKIOS_BB_ACT_TO_HOST;
			r.channel = ent.channel;
			r.service = HAKIOS_BB_SVC_NAS;
			r.cid = ent.cid;
			r.host_count = 1U;
			r.host_len[0] = HAKIOS_BB_QMUX_HDR_LEN + sdu_len;
			r.host_ch[0] = ent.channel;

			q->svc_rx[HAKIOS_BB_BKT_NAS]++;
			if (sdu_msg == QMUX_NAS_MSG_SERVING) {
				q->nas_0024_rx++;
			} else if (sdu_msg == QMUX_NAS_MSG_SYS_INFO || sdu_msg == QMUX_NAS_MSG_SYS_IND) {
				q->nas_004d_rx++;
			}

			if (tlvs_ok) {
				uint16_t rvl = 0U;
				const uint8_t *rv = qmi_tlv_find(sdu_tlvs, sdu_tlen, 0x02U, &rvl);
				if (rv != NULL && rvl >= 4U) {
					uint16_t res = bb_rd16(rv);
					uint16_t err = bb_rd16(rv + 2U);
					if (ent.is_bind != 0U) {
						if (res == 0U) {
							pool->bound_state = QMUX_NAS_BOUND;
						} else if (pool->bound_state != QMUX_NAS_BOUND) {
							pool->bound_state = QMUX_NAS_UNBOUND;
						}
					}
					bool synth_ok = false;
					if (sdu_msg == 0x00A1U) {
						uint16_t raw_err = (res == 0U) ? 0U : ((err != 0U) ? err : res);
						if (res == 0U) {
							q->nas_00a1_rsp_ok++;
						} else {
							q->nas_00a1_rsp_err++;
							uint32_t l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP,
							    ent.host_txn, sdu_msg, HAKIOS_BB_SVC_NAS, ent.cid,
							    HAKIOS_BB_QMI_ERR_NONE, NULL, 0U, host_buf0, host_room);
							if (l0 > 0U) {
								r.host_len[0] = l0;
								synth_ok = true;
							}
						}
						uint8_t e4_synth = 0U;
						if (ent.a1_is_start != 0U && pool->native_00e4_seen == 0U &&
						    host_buf1 != NULL) {
							uint32_t l1 = qmux_build_nas_00e4_ind(ent.cid, ent.a1_v10,
							    ent.a1_has_v11 != 0U, ent.a1_v11, host_buf1, host_room);
							if (l1 > 0U) {
								q->nas_00e4_ind++;
								q->nas_00e4_synth++;
								q->svc_rx[HAKIOS_BB_BKT_NAS]++;
								r.host_count = 2U;
								r.host_len[1] = l1;
								r.host_ch[1] = ent.channel;
								e4_synth = 1U;
							}
						}
						r.evt_ms_kind = HAKIOS_BB_MS_NAS_00A1_RSP;
						r.evt_msg_id = sdu_msg;
						r.evt_qmi_err = raw_err;
						r.evt_ms_a = (uint8_t)((pool->native_00e4_seen != 0U ? 4U : 0U) |
						    (e4_synth != 0U ? 2U : 0U) | (synth_ok ? 1U : 0U));
						r.evt_ms_b = ent.cid;
					} else if (sdu_msg == 0x00E6U) {
						if (res == 0U) {
							q->nas_00e6_rsp_ok++;
						} else {
							q->nas_00e6_rsp_err++;
							uint32_t l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP,
							    ent.host_txn, sdu_msg, HAKIOS_BB_SVC_NAS, ent.cid,
							    HAKIOS_BB_QMI_ERR_NONE, NULL, 0U, host_buf0, host_room);
							if (l0 > 0U) {
								r.host_len[0] = l0;
								synth_ok = true;
							}
						}
					} else if (sdu_msg == QMUX_NAS_MSG_GET_IMSP) {
						if (res == 0U) {
							uint8_t psm = 0U, pmask = 0U;
							if (qmux_nas_patch_ims_pref_tlv(pool,
							    host_buf0 + HAKIOS_BB_QMUX_HDR_LEN + HAKIOS_BB_QMI_SDU_HDR_LEN,
							    sdu_tlen, 0x10U, &psm, &pmask)) {
								q->nas_ims_voice_patched++;
								r.evt_ms_kind = HAKIOS_BB_MS_NAS_IMS_PREF;
								r.evt_msg_id = sdu_msg;
								r.evt_ms_a = psm;
								r.evt_ms_b = pmask;
							}
						} else if (err == 0x0003U &&
						    (pool->last_sys_mode == QMUX_NAS_SYS_MODE_LTE ||
						     pool->last_sys_mode == QMUX_NAS_SYS_MODE_NR5G)) {
							uint8_t pref9[9];
							uint8_t extra[16];
							memset(pref9, 0, sizeof(pref9));
							pref9[0] = pool->last_sys_mode;
							pref9[1] = 0x03U; /* Voice | Sms */
							uint32_t elen = qmi_tlv_put(extra, (uint32_t)sizeof(extra),
							    0x10U, pref9, 9U);
							uint32_t l0 = qmux_build_sdu_frame(HAKIOS_BB_QMI_FLAG_RESP,
							    ent.host_txn, sdu_msg, HAKIOS_BB_SVC_NAS, ent.cid,
							    HAKIOS_BB_QMI_ERR_NONE, extra, elen, host_buf0, host_room);
							if (l0 > 0U) {
								r.host_len[0] = l0;
								synth_ok = true;
								q->nas_ims_voice_patched++;
								r.evt_ms_kind = HAKIOS_BB_MS_NAS_IMS_PREF;
								r.evt_msg_id = sdu_msg;
								r.evt_ms_a = pool->last_sys_mode;
								r.evt_ms_b = 0x83U; /* bit7=synthesized from 0x0003 */
							}
						}
					}
					if (res != 0U && !synth_ok) {
						q->svc_err[HAKIOS_BB_BKT_NAS]++;
						r.evt_has_err = 1U;
						r.evt_msg_id = sdu_msg;
						r.evt_qmi_err = (err != 0U) ? err : res;
					}
				}
			}
			return r;
		}

		if (sdu_flags == HAKIOS_BB_QMI_FLAG_IND) {
			int first_slot = -1;
			for (uint32_t i = 0U; i < HAKIOS_BB_NAS_POOL_SLOT_BASE; i++) {
				const struct hakios_bb_qmi_client *hc = &q->clients[i];
				if (hc->used != 0U && hc->service == HAKIOS_BB_SVC_NAS &&
				    hc->channel < HAKIOS_BB_QMUX_CHANNELS &&
				    nst->nas_cli[i].sub == nas_sub) {
					first_slot = (int)i;
					break;
				}
			}
			if (first_slot < 0) {
				qmux_note_drop(q, QMUX_DROP_NAS_NO_SUB, HAKIOS_BB_SVC_NAS, sdu_msg);
				return r;
			}
			const struct hakios_bb_qmi_client *fc = &q->clients[(uint32_t)first_slot];
			qmux_write_hdr(host_buf0, sdu_len, HAKIOS_BB_SVC_NAS, fc->cid);
			memcpy(host_buf0 + HAKIOS_BB_QMUX_HDR_LEN, sdu, sdu_len);

			if (sdu_msg == 0x00E4U) {
				pool->native_00e4_seen = 1U;
				q->nas_00e4_ind++;
				q->nas_00e4_native++;
			} else if (tlvs_ok && sdu_msg == QMUX_NAS_MSG_IMSP_IND) {
				uint8_t psm = 0U, pmask = 0U;
				if (qmux_nas_patch_ims_pref_tlv(pool,
				    host_buf0 + HAKIOS_BB_QMUX_HDR_LEN + HAKIOS_BB_QMI_SDU_HDR_LEN,
				    sdu_tlen, 0x01U, &psm, &pmask)) {
					q->nas_ims_voice_patched++;
					r.evt_ms_kind = HAKIOS_BB_MS_NAS_IMS_PREF;
					r.evt_msg_id = sdu_msg;
					r.evt_ms_a = psm;
					r.evt_ms_b = pmask;
				}
			}

			r.action = HAKIOS_BB_ACT_TO_HOST;
			r.channel = fc->channel;
			r.service = HAKIOS_BB_SVC_NAS;
			r.cid = fc->cid;
			r.host_count = 1U;
			r.host_len[0] = HAKIOS_BB_QMUX_HDR_LEN + sdu_len;
			r.host_ch[0] = fc->channel;
			r.evt_nas_fanout_sub = (uint8_t)(nas_sub + 1U);

			q->svc_rx[HAKIOS_BB_BKT_NAS]++;
			if (sdu_msg == QMUX_NAS_MSG_SERVING) {
				q->nas_0024_rx++;
			} else if (sdu_msg == QMUX_NAS_MSG_SYS_INFO || sdu_msg == QMUX_NAS_MSG_SYS_IND) {
				q->nas_004d_rx++;
			}
			return r;
		}

		qmux_note_drop(q, QMUX_DROP_MODEM_OTHER, HAKIOS_BB_SVC_NAS, sdu_msg);
		return r;
	}

	const struct hakios_bb_qmi_client *c = &q->clients[slot];
	if (c->used == 0U || c->local_only != 0U ||
	    sdu_len < HAKIOS_BB_QMI_SDU_HDR_LEN ||
	    HAKIOS_BB_QMI_SDU_HDR_LEN + (uint32_t)bb_rd16(sdu + 5U) > sdu_len ||
	    HAKIOS_BB_QMUX_HDR_LEN + sdu_len > host_room ||
	    HAKIOS_BB_QMUX_HDR_LEN + sdu_len > 0xFFFFU) {
		uint16_t dmsg = (sdu_len >= HAKIOS_BB_QMI_SDU_HDR_LEN) ? bb_rd16(sdu + 3U) : 0U;
		qmux_note_drop(q, (c->used == 0U) ? QMUX_DROP_MODEM_STALE : QMUX_DROP_MODEM_OTHER,
		    c->service, dmsg);
		return r;
	}
	const struct hakios_bb_qmi_server *srv = qmux_server_find(q, c->service);
	if (srv == NULL || srv->node != src_node) {
		uint16_t dmsg = (sdu_len >= HAKIOS_BB_QMI_SDU_HDR_LEN) ? bb_rd16(sdu + 3U) : 0U;
		qmux_note_drop(q, QMUX_DROP_MODEM_OTHER, c->service, dmsg);
		return r;
	}

	qmux_write_hdr(host_buf0, sdu_len, c->service, c->cid);
	memcpy(host_buf0 + HAKIOS_BB_QMUX_HDR_LEN, sdu, sdu_len);

	if (c->service == HAKIOS_BB_SVC_WDS && sdu[0] == HAKIOS_BB_QMI_FLAG_RESP) {
		uint16_t resp_txn = bb_rd16(sdu + 1U);
		uint16_t resp_msg = bb_rd16(sdu + 3U);
		uint16_t resp_tlen = bb_rd16(sdu + 5U);
		const uint8_t *resp_tlvs = sdu + HAKIOS_BB_QMI_SDU_HDR_LEN;
		bool resp_ok = false;
		if (qmi_tlv_stream_valid(resp_tlvs, resp_tlen)) {
			uint16_t rvl = 0U;
			const uint8_t *rv = qmi_tlv_find(resp_tlvs, resp_tlen, 0x02U, &rvl);
			if (rv != NULL && rvl >= 4U && bb_rd16(rv) == 0U) {
				resp_ok = true;
			}
		}
		struct qmux_wds_msgid_map taken;
		memset(&taken, 0, sizeof(taken));
		uint16_t orig_msg = qmux_wds_msgid_map_take_prof(q, slot, c->cid, resp_txn,
		    resp_msg, &taken);
		if (orig_msg != 0U) {
			bb_wr16(host_buf0 + HAKIOS_BB_QMUX_HDR_LEN + 3U, orig_msg);
			if (resp_ok && taken.prof_valid != 0U) {
				qmux_wds_prof_cache_store(q, taken.prof_type, taken.prof_idx,
				    taken.clean_tlv_len, taken.hash_a, taken.hash_b);
			}
		} else if (resp_msg == QMUX_WDS_MSG_CREATE_PROF && resp_ok &&
		    qmi_tlv_stream_valid(resp_tlvs, resp_tlen)) {
			uint16_t pvl = 0U;
			const uint8_t *pv = qmi_tlv_find(resp_tlvs, resp_tlen, 0x01U, &pvl);
			if (pv != NULL && pvl >= 2U) {
				qmux_wds_prof_cache_invalidate(q, pv[0], pv[1]);
			}
		}
	}

	r.action = HAKIOS_BB_ACT_TO_HOST;
	r.channel = c->channel;
	r.service = c->service;
	r.cid = c->cid;
	r.host_count = 1U;
	r.host_len[0] = HAKIOS_BB_QMUX_HDR_LEN + sdu_len;
	r.host_ch[0] = c->channel;

	/* Privacy-safe per-service RX/ERR counters & milestone telemetry (numeric IDs only) */
	uint32_t bkt = hakios_bb_qmux_svc_bucket(c->service);
	uint8_t sdu_flags = sdu[0];
	uint16_t sdu_msg = bb_rd16(sdu + 3U);
	uint16_t sdu_tlen = bb_rd16(sdu + 5U);
	const uint8_t *sdu_tlvs = sdu + HAKIOS_BB_QMI_SDU_HDR_LEN;
	uint8_t wds_mux_snap = 0U;
	uint8_t wds_ip_snap = 0U;
	q->svc_rx[bkt]++;

	if (c->service == HAKIOS_BB_SVC_WDS) {
		struct qmux_wds_state *wst = qmux_wds_state_of(q, false, false);
		if (wst != NULL && slot < HAKIOS_BB_MAX_CLIENTS) {
			wds_mux_snap = (wst->wds[slot].pending_mux_id != 0U) ?
			    wst->wds[slot].pending_mux_id : wst->wds[slot].mux_id;
			wds_ip_snap = (wst->wds[slot].start_ip_ver != 0U) ?
			    wst->wds[slot].start_ip_ver :
			    ((wst->wds[slot].ip_ver != 0U) ? wst->wds[slot].ip_ver : 4U);
		}
	}

	if (sdu_flags == HAKIOS_BB_QMI_FLAG_RESP && qmi_tlv_stream_valid(sdu_tlvs, sdu_tlen)) {
		uint16_t rvl = 0U;
		const uint8_t *rv = qmi_tlv_find(sdu_tlvs, sdu_tlen, 0x02U, &rvl);
		if (rv != NULL && rvl >= 4U) {
			uint16_t res = bb_rd16(rv);
			uint16_t err = bb_rd16(rv + 2U);
			if (res != 0U) {
				q->svc_err[bkt]++;
				r.evt_has_err = 1U;
				r.evt_msg_id = sdu_msg;
				r.evt_qmi_err = (err != 0U) ? err : res;
			}
			if (c->service == HAKIOS_BB_SVC_WDA && sdu_msg == QMUX_WDA_MSG_SET_DATA_FMT) {
				if (res == 0U) {
					q->wda_0020_ok++;
				} else {
					q->wda_0020_err++;
				}
			} else if (c->service == HAKIOS_BB_SVC_WDS) {
				if (sdu_msg == QMUX_WDS_MSG_BIND_MUX) {
					if (res == 0U) {
						q->wds_00a2_ok++;
					} else {
						q->wds_00a2_err++;
					}
					r.evt_ms_kind = HAKIOS_BB_MS_WDS_BIND_MUX;
					r.evt_msg_id = sdu_msg;
					r.evt_qmi_err = (res == 0U) ? 0U : ((err != 0U) ? err : res);
					r.evt_ms_a = wds_mux_snap;
				} else if (sdu_msg == QMUX_WDS_MSG_START_NET) {
					if (res == 0U || (res == 1U && err == 0x001AU)) {
						q->wds_0020_ok++;
					} else {
						q->wds_0020_err++;
#ifdef KERNEL
						if (__atomic_fetch_add(&g_wds_20_err_log_cnt, 1U, __ATOMIC_RELAXED) < 12U) {
							int cer = -1, vt = -1, vr = -1;
							uint16_t evl = 0U;
							const uint8_t *ev = qmi_tlv_find(sdu_tlvs, sdu_tlen, 0x10U, &evl);
							if (ev != NULL && evl >= 2U) {
								cer = (int)bb_rd16(ev);
							}
							ev = qmi_tlv_find(sdu_tlvs, sdu_tlen, 0x11U, &evl);
							if (ev != NULL && evl >= 4U) {
								vt = (int)bb_rd16(ev);
								vr = (int)bb_rd16(ev + 2U);
							}
							printf("HakiosBaseband: wds_20_fail mux=%u ip=%u err=0x%x cer=%d v=%d/%d\n",
							    (unsigned)wds_mux_snap, (unsigned)wds_ip_snap,
							    (unsigned)((err != 0U) ? err : res), cer, vt, vr);
						}
#endif
					}
					r.evt_ms_kind = HAKIOS_BB_MS_WDS_START_NET;
					r.evt_msg_id = sdu_msg;
					r.evt_qmi_err = (res == 0U) ? 0U : ((err != 0U) ? err : res);
					r.evt_ms_a = wds_mux_snap;
					r.evt_ms_b = wds_ip_snap;
				} else if (sdu_msg == QMUX_WDS_MSG_GET_CUR_SET) {
					if (res == 0U) {
						q->wds_002d_ok++;
					} else {
						q->wds_002d_err++;
					}
				}
			}
		}
	}

	if (c->service == HAKIOS_BB_SVC_NAS) {
		if (sdu_msg == 0x0024U) {
			q->nas_0024_rx++;
		} else if (sdu_msg == 0x004DU) {
			q->nas_004d_rx++;
		}
		if (qmi_tlv_stream_valid(sdu_tlvs, sdu_tlen)) {
			qmux_radio_observe_nas(0U, sdu_flags, sdu_msg, sdu_tlvs, sdu_tlen);
		}
	} else if (c->service == HAKIOS_BB_SVC_UIM &&
	    ((sdu_flags == HAKIOS_BB_QMI_FLAG_RESP &&
	      (sdu_msg == QMUX_UIM_MSG_CARD_STAT || sdu_msg == QMUX_UIM_MSG_SLOTS_STAT)) ||
	     (sdu_flags == HAKIOS_BB_QMI_FLAG_IND &&
	      (sdu_msg == QMUX_UIM_MSG_CARD_IND || sdu_msg == QMUX_UIM_MSG_SLOTS_IND))) &&
	    qmi_tlv_stream_valid(sdu_tlvs, sdu_tlen)) {
		qmux_radio_observe_uim(q, sdu_flags, sdu_msg, sdu_tlvs, sdu_tlen);
	} else if (c->service == HAKIOS_BB_SVC_DMS &&
	    ((sdu_flags == HAKIOS_BB_QMI_FLAG_RESP && sdu_msg == QMUX_DMS_MSG_GET_OP) ||
	     (sdu_flags == HAKIOS_BB_QMI_FLAG_IND && sdu_msg == QMUX_DMS_MSG_EVENT_IND)) &&
	    qmi_tlv_stream_valid(sdu_tlvs, sdu_tlen)) {
		qmux_radio_observe_dms(q, sdu_flags, sdu_msg, sdu_tlvs, sdu_tlen);
	} else if (c->service == HAKIOS_BB_SVC_WMS &&
	    sdu_flags == HAKIOS_BB_QMI_FLAG_RESP && sdu_msg == QMUX_WMS_MSG_RAW_SEND &&
	    qmi_tlv_stream_valid(sdu_tlvs, sdu_tlen)) {
		qmux_radio_observe_wms_rsp(q, sdu_tlvs, sdu_tlen);
	} else if (c->service == HAKIOS_BB_SVC_PBM &&
	    sdu_flags == HAKIOS_BB_QMI_FLAG_IND && sdu_msg == QMUX_PBM_MSG_ALL_INIT_DONE) {
		r.evt_pbm_fanout = 1U;
	}

	if (c->service == HAKIOS_BB_SVC_WDS) {
		qmux_wds_handle_modem_sdu(q, slot, sdu, sdu_len);
	} else if (c->service == HAKIOS_BB_SVC_WDA) {
		qmux_wda_handle_modem_sdu(q, sdu, sdu_len);
	}
	if (c->service == HAKIOS_BB_SVC_UIM &&
	    uim_capture_read_resp(q, c->cid, sdu, sdu_len) &&
	    q->act_registered != 0U && host_buf1 != NULL) {
		uint32_t l1 = hakios_bb_qmux_build_activation_ind(q, host_buf1, host_room);
		if (l1 > 0U) {
			q->bsp_b00c_ind++;
			r.host_count = 2U;
			r.host_len[1] = l1;
			r.host_ch[1] = q->act_channel;
			r.evt_ms_kind = HAKIOS_BB_MS_BSP_ACT_IND;
			r.evt_msg_id = 0xB00CU;
			r.evt_ms_a = q->iccid_valid_mask;
			r.evt_ms_b = q->imsi_valid_mask;
		}
	}
	return r;
}
