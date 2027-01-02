/*
 * hakios_bb_bridge.h — iOS 26.6.2 (23G90) CommCenter / Mav25 virtual baseband bridge interface
 *
 * Shared between:
 *   - bsd/dev/hakios_bb_qmux.c       (pure C QMUX <-> QRTR, CTL, Apple private/vendor QMI, Sahara/BHI, control)
 *   - iokit/Kernel/HakiosBaseband.cpp (IOKit services, UserClients, /baseband DT node, async queues)
 *   - scripts/kernel/test_bb_m3_host.py (host ASan+LSan+UBSan protocol test harness)
 *
 * Design references:
 *   - docs/baseband/m0_commcenter_re.md (23G90 static analysis Q1-Q8)
 *   - UniXNU/QcomBaseband (BSD-2-Clause) clean-room protocol layout
 *
 * Privacy & safety invariants:
 *   - Zero real hardware identifiers (no IMEI / ICCID / IMSI / factory serial logged or hardcoded).
 *   - Disabled by default unless boot-arg bb=1 is explicitly present.
 */

#ifndef _HAKIOS_BB_BRIDGE_H_
#define _HAKIOS_BB_BRIDGE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Bootstage (abpMAVDeviceExecEnv / AppleBasebandPCIControl "bootstage" SInt32) ---- */

#define HAKIOS_BB_EXEC_INVALID          ((int32_t)-1)
#define HAKIOS_BB_EXEC_PBL              ((int32_t)0)
#define HAKIOS_BB_EXEC_SBL              ((int32_t)1)
#define HAKIOS_BB_EXEC_AMSS             ((int32_t)2)

/* IOGeneralInterest notification codes and 24-byte ABP event payload */
#define HAKIOS_BB_MSG_BB_RESET          0xe3ff8000U
#define HAKIOS_BB_MSG_BB_ALIVE          0xe3ff8001U
#define HAKIOS_BB_MSG_CTRL_EVENT        0xe3ff8100U
#define HAKIOS_BB_MSG_IFACE_EVENT       0xe3ff8101U

struct hakios_bb_abp_event {
	uint32_t error_type;
	uint32_t pad;
	uint64_t arg1;
	uint64_t arg2;
};

/* ---- AppleBasebandPCIInterface channels (18 channels matching libPCITransport) ---- */

enum hakios_bb_channel_id {
	HAKIOS_BB_CH_PBL = 0,
	HAKIOS_BB_CH_SAHARA,
	HAKIOS_BB_CH_DIAG,
	HAKIOS_BB_CH_REFS,
	HAKIOS_BB_CH_QMUX1,
	HAKIOS_BB_CH_QMUX2,
	HAKIOS_BB_CH_ROM,
	HAKIOS_BB_CH_BOOT,
	HAKIOS_BB_CH_ARI,
	HAKIOS_BB_CH_TRACE,
	HAKIOS_BB_CH_AT,
	HAKIOS_BB_CH_DPL,
	HAKIOS_BB_CH_MEDIACTL,
	HAKIOS_BB_CH_VCOM,
	HAKIOS_BB_CH_GNSS,
	HAKIOS_BB_CH_QDSS,
	HAKIOS_BB_CH_VIRTUAL_TIMESYNC,
	HAKIOS_BB_CH_BOOT_LOGGER,
	HAKIOS_BB_CH_COUNT
};

struct hakios_bb_channel_desc {
	uint32_t    wire_id;
	const char *protocol;
};

const struct hakios_bb_channel_desc *hakios_bb_channel_info(uint32_t ch_idx);
int hakios_bb_channel_find_by_name(const char *protocol);

/* ---- Synthetic Mav25 identifiers (never real device serial/IMEI/ICCID/IMSI) ---- */

#define HAKIOS_BB_MAV25_CHIP_ID         0x001F30E1U
#define HAKIOS_BB_MAV25_PSEUDO_SERIAL   0x5A17C0DEU
#define HAKIOS_BB_MAV25_PSEUDO_SERIAL64 0x5A17C0DE20260025ULL
#define HAKIOS_BB_MAV25_CHIP_REV        0x00000001U

/* ---- AppleBaseband control user-client state (selectors 0..50) ---- */

#define HAKIOS_BB_CTRL_OK               0
#define HAKIOS_BB_CTRL_BAD_ARG          ((int)0xe00002c2) /* kIOReturnBadArgument */
#define HAKIOS_BB_CTRL_UNSUPPORTED      ((int)0xe00002c7) /* kIOReturnUnsupported */
#define HAKIOS_BB_CTRL_MAX_PROPS        24U

enum hakios_bb_ctrl_sel {
	HAKIOS_BB_SEL_RESET_MODEM        = 0,
	HAKIOS_BB_SEL_POWER              = 1,
	HAKIOS_BB_SEL_MUX                = 2,
	HAKIOS_BB_SEL_GET_RESET          = 3,
	HAKIOS_BB_SEL_POWERCYCLE         = 6,
	HAKIOS_BB_SEL_VBUS               = 8,
	HAKIOS_BB_SEL_GET_PMU_EXTON      = 11,
	HAKIOS_BB_SEL_SELF_IDENTIFY      = 15,
	HAKIOS_BB_SEL_GET_DIAG_READY     = 16,
	HAKIOS_BB_SEL_GET_EFS_ERASE_DONE = 17,
	HAKIOS_BB_SEL_GET_RESET_REQ      = 18,
	HAKIOS_BB_SEL_COREDUMP_GPIO      = 19,
	HAKIOS_BB_SEL_TIMESYNC           = 20,
	HAKIOS_BB_SEL_POWER_UNBLOCK      = 21,
	HAKIOS_BB_SEL_SET_MGR_STATE      = 22,
	HAKIOS_BB_SEL_GET_MGR_STATE      = 23,
	HAKIOS_BB_SEL_THERMAL_DATA       = 24,
	HAKIOS_BB_SEL_CHARGER_DESENSE    = 25,
	HAKIOS_BB_SEL_GET_BB_STATE       = 26,
	HAKIOS_BB_SEL_SET_BB_STATE       = 27,
	HAKIOS_BB_SEL_GET_PROPERTY       = 28,
	HAKIOS_BB_SEL_SET_PROPERTY       = 29,
	HAKIOS_BB_SEL_ADD_FREQ_LIST      = 30,
	HAKIOS_BB_SEL_ADD_FREQ_LIST_EXT  = 31,
	HAKIOS_BB_SEL_CLEAR_FREQ_LIST    = 32,
	HAKIOS_BB_SEL_REMOVE_FREQ_LIST   = 33,
	HAKIOS_BB_SEL_REMOVE_FREQ_EXT    = 34,
	HAKIOS_BB_SEL_RESET_SPMI         = 35,
	HAKIOS_BB_SEL_GET_COREDUMP_READY = 42,
	HAKIOS_BB_SEL_GET_PPM_REPORT     = 43,
	HAKIOS_BB_SEL_GNSS_TRIGGER       = 45,
	HAKIOS_BB_SEL_SET_CPMS_POLICY    = 49,
	HAKIOS_BB_SEL_GET_CPMS_POLICY    = 50,
};

struct hakios_bb_ctrl_state {
	uint64_t manager_state;
	uint64_t baseband_state;
	uint64_t cpms_budget_policy;
	uint64_t prop_key[HAKIOS_BB_CTRL_MAX_PROPS];
	uint64_t prop_val[HAKIOS_BB_CTRL_MAX_PROPS];
	uint32_t prop_count;
	uint32_t resets;
	uint32_t calls;
	uint32_t unsupported;
	uint32_t last_unsupported;
	uint8_t  powered;
	uint8_t  in_reset;
	uint8_t  mux;
	uint8_t  vbus;
	uint8_t  coredump_gpio;
	uint8_t  desense;
};

void hakios_bb_ctrl_init(struct hakios_bb_ctrl_state *st);
int  hakios_bb_ctrl_call(struct hakios_bb_ctrl_state *st, uint32_t selector,
    const uint64_t *in, uint32_t nin, uint64_t *out, uint32_t *nout);

/* ---- PBL BHI registers & Sahara device-end state machine (Route B) ---- */

#define HAKIOS_BB_SAHARA_CMD_HELLO           1U
#define HAKIOS_BB_SAHARA_CMD_HELLO_RESP      2U
#define HAKIOS_BB_SAHARA_CMD_READ_DATA       3U
#define HAKIOS_BB_SAHARA_CMD_END_IMAGE_TX    4U
#define HAKIOS_BB_SAHARA_CMD_DONE            5U
#define HAKIOS_BB_SAHARA_CMD_DONE_RESP       6U
#define HAKIOS_BB_SAHARA_CMD_RESET           7U
#define HAKIOS_BB_SAHARA_CMD_RESET_RESP      8U
#define HAKIOS_BB_SAHARA_CMD_READY           0x0BU
#define HAKIOS_BB_SAHARA_CMD_SWITCH_MODE     0x0CU
#define HAKIOS_BB_SAHARA_CMD_EXECUTE         0x0DU
#define HAKIOS_BB_SAHARA_CMD_EXECUTE_RESP    0x0EU
#define HAKIOS_BB_SAHARA_CMD_EXECUTE_DATA    0x0FU

#define HAKIOS_BB_SAHARA_MODE_IMG_PENDING    0U
#define HAKIOS_BB_SAHARA_MODE_IMG_COMPLETE   1U
#define HAKIOS_BB_SAHARA_MODE_COMMAND        3U

#define HAKIOS_BB_SAHARA_EXEC_SERIAL         1U
#define HAKIOS_BB_SAHARA_EXEC_HW_ID          2U

#define HAKIOS_BB_SAHARA_PKT_MAX             48U
#define HAKIOS_BB_SAHARA_MAX_OUT             2U

enum hakios_bb_sahara_phase {
	HAKIOS_BB_SAHARA_IDLE = 0,
	HAKIOS_BB_SAHARA_WAIT_HELLO_RESP,
	HAKIOS_BB_SAHARA_COMMAND,
	HAKIOS_BB_SAHARA_WAIT_DONE,
	HAKIOS_BB_SAHARA_FINISHED,
	HAKIOS_BB_SAHARA_FAILED,
};

struct hakios_bb_sahara_out {
	uint32_t count;
	uint32_t len[HAKIOS_BB_SAHARA_MAX_OUT];
	uint8_t  pkt[HAKIOS_BB_SAHARA_MAX_OUT][HAKIOS_BB_SAHARA_PKT_MAX];
};

struct hakios_bb_sahara_state {
	enum hakios_bb_sahara_phase phase;
	uint32_t image_id;
	uint32_t host_mode;
	uint32_t host_status;
	uint32_t last_cmd;
	uint32_t executes;
	uint32_t completed_sessions;
	int32_t  bootstage;
};

void     hakios_bb_bhi_read_reg(uint32_t reg, uint8_t *out, uint32_t size);
void     hakios_bb_sahara_init(struct hakios_bb_sahara_state *st, uint32_t image_id);
void     hakios_bb_sahara_start(struct hakios_bb_sahara_state *st, struct hakios_bb_sahara_out *out);
uint32_t hakios_bb_sahara_rx(struct hakios_bb_sahara_state *st, const uint8_t *in, uint32_t len,
    struct hakios_bb_sahara_out *out);

/* ---- QMUX <-> QRTR protocol bridge (pure C) ---- */

#define HAKIOS_BB_QMUX_IF_TYPE          0x01U
#define HAKIOS_BB_QMUX_HDR_LEN          6U
#define HAKIOS_BB_QMUX_FLAG_SVC         0x80U
#define HAKIOS_BB_CTL_HDR_LEN           6U
#define HAKIOS_BB_QMI_SDU_HDR_LEN       7U

#define HAKIOS_BB_CTL_FLAG_REQ          0x00U
#define HAKIOS_BB_CTL_FLAG_RESP         0x01U
#define HAKIOS_BB_CTL_FLAG_IND          0x02U

#define HAKIOS_BB_QMI_FLAG_REQ          0x00U
#define HAKIOS_BB_QMI_FLAG_RESP         0x02U
#define HAKIOS_BB_QMI_FLAG_IND          0x04U

/* CTL (svc 0x00) message IDs */
#define HAKIOS_BB_CTL_GET_VERSION_INFO  0x0021U
#define HAKIOS_BB_CTL_GET_CLIENT_ID     0x0022U
#define HAKIOS_BB_CTL_RELEASE_CLIENT_ID 0x0023U
#define HAKIOS_BB_CTL_REVOKE_CLIENT_ID  0x0024U
#define HAKIOS_BB_CTL_SET_DATA_FORMAT   0x0026U
#define HAKIOS_BB_CTL_SYNC              0x0027U
#define HAKIOS_BB_CTL_SET_PWR_SAVE      0x0028U
#define HAKIOS_BB_CTL_CFG_PWR_SAVE      0x0029U

/* QMI Service IDs */
#define HAKIOS_BB_SVC_CTL               0x00U
#define HAKIOS_BB_SVC_WDS               0x01U
#define HAKIOS_BB_SVC_DMS               0x02U
#define HAKIOS_BB_SVC_NAS               0x03U
#define HAKIOS_BB_SVC_QOS               0x04U
#define HAKIOS_BB_SVC_WMS               0x05U
#define HAKIOS_BB_SVC_VOICE             0x09U
#define HAKIOS_BB_SVC_UIM               0x0BU
#define HAKIOS_BB_SVC_PBM               0x0CU
#define HAKIOS_BB_SVC_WDA               0x1AU
#define HAKIOS_BB_SVC_COEX              0x22U
#define HAKIOS_BB_SVC_PDC               0x24U
#define HAKIOS_BB_SVC_DSD               0x2AU
#define HAKIOS_BB_SVC_MFSE              0x2CU
#define HAKIOS_BB_SVC_MS                0x52U
#define HAKIOS_BB_SVC_AUDIO             0xE1U
#define HAKIOS_BB_SVC_BSP               0xE2U
#define HAKIOS_BB_SVC_CIQ               0xE3U
#define HAKIOS_BB_SVC_AWD               0xE4U
#define HAKIOS_BB_SVC_VINYL             0xE5U
#define HAKIOS_BB_SVC_MAVIMS            0xE6U
#define HAKIOS_BB_SVC_ELQM              0xE7U
#define HAKIOS_BB_SVC_P2P               0xE8U
#define HAKIOS_BB_SVC_APPS              0xE9U
#define HAKIOS_BB_SVC_SFT               0xEAU
#define HAKIOS_BB_SVC_MAVL1             0xEDU

/* QMI Error Codes */
#define HAKIOS_BB_QMI_ERR_NONE          0x0000U
#define HAKIOS_BB_QMI_ERR_MALFORMED     0x0001U
#define HAKIOS_BB_QMI_ERR_NO_CLIENTS    0x0005U
#define HAKIOS_BB_QMI_ERR_BAD_CID       0x0007U
#define HAKIOS_BB_QMI_ERR_MISSING_ARG   0x0011U
#define HAKIOS_BB_QMI_ERR_BAD_SVC       0x001FU
#define HAKIOS_BB_QMI_ERR_NOT_SUPPORTED 0x005EU
#define HAKIOS_BB_QMI_ERR_VINYL_NOCAPABLE_UICC 0x0204U

/* Capacity & QRTR port range (non-overlapping with M1/M2 ports 0x4001..0x4015) */
#define HAKIOS_BB_QMUX_CHANNELS         2U
#define HAKIOS_BB_QMUX_INTERNAL         2U
#define HAKIOS_BB_MAX_SERVERS           64U
#define HAKIOS_BB_MAX_CLIENTS           192U
#define HAKIOS_BB_QRTR_PORT_BASE        0x4100U
#define HAKIOS_BB_FRAME_MAX             4096U

/* Shared QRTR port pool for QMI NAS (svc 0x03): multiplexes all host NAS CIDs onto 2 MPSS ports */
#define HAKIOS_BB_NAS_POOL_SUBS         2U
#define HAKIOS_BB_NAS_POOL_SLOT_BASE    (HAKIOS_BB_MAX_CLIENTS - HAKIOS_BB_NAS_POOL_SUBS)
#define HAKIOS_BB_NAS_POOL_PORT(sub)    (HAKIOS_BB_QRTR_PORT_BASE + HAKIOS_BB_NAS_POOL_SLOT_BASE + (uint32_t)(sub))
#define HAKIOS_BB_NAS_FANOUT_MAX        32U
#define HAKIOS_BB_PBM_FANOUT_MAX        8U

#define HAKIOS_BB_SIM_SLOTS             2U
#define HAKIOS_BB_ICCID_BCD_LEN         10U
#define HAKIOS_BB_IMSI_BCD_LEN          8U

/* Privacy-safe 13-bucket per-service QMI counters (numeric IDs only) */
enum hakios_bb_qmi_bucket {
	HAKIOS_BB_BKT_WDS = 0,
	HAKIOS_BB_BKT_DMS,
	HAKIOS_BB_BKT_NAS,
	HAKIOS_BB_BKT_QOS,
	HAKIOS_BB_BKT_WMS,
	HAKIOS_BB_BKT_VOICE,
	HAKIOS_BB_BKT_UIM,
	HAKIOS_BB_BKT_WDA,
	HAKIOS_BB_BKT_PDC,
	HAKIOS_BB_BKT_DSD,
	HAKIOS_BB_BKT_BSP,
	HAKIOS_BB_BKT_VINYL,
	HAKIOS_BB_BKT_OTHER,
	HAKIOS_BB_BKT_COUNT
};

/* Privacy-safe numeric milestone event tags for rate-limited IOLog outside lock */
enum hakios_bb_ms_event {
	HAKIOS_BB_MS_NONE = 0,
	HAKIOS_BB_MS_WDS_BIND_MUX,
	HAKIOS_BB_MS_WDS_START_NET,
	HAKIOS_BB_MS_BSP_ACT_IND,
	HAKIOS_BB_MS_DMS_SET_OP_MODE,
	HAKIOS_BB_MS_NAS_IMS_CTL,    /* NAS 0x1007 UAC / NAS 0x00A1 CallState TX/local */
	HAKIOS_BB_MS_WMS_RAW_SEND,   /* WMS 0x0020 RawSend (TLV 0x13 SMS-on-IMS flag only, zero PII) */
	HAKIOS_BB_MS_NAS_IMS_PREF,   /* NAS 0x0074/0x0073 Voice bit restored or 0x0003 synthesized */
	HAKIOS_BB_MS_NAS_00A1_RSP,   /* MPSS NAS 0x00A1 RESP (raw err + synth/0x00E4 flags, zero PII) */
	HAKIOS_BB_MS_NAS_004B_RSP,   /* MPSS NAS 0x004B SetDualStandbyPref RESP (zero PII) */
	HAKIOS_BB_MS_NAS_DC_RSP,     /* MPSS NAS 0x0033 DATA_CENTRIC RESP (zero PII) */
};

/* Default SM8750 embedded IPA endpoint parameters (runtime configurable) */
#define HAKIOS_BB_IPA_EP_EMBEDDED       4U
#define HAKIOS_BB_IPA_IFACE_DEFAULT     1U

/* Apple private WDS IPv6 DAD completion indication (synthesized by Proxy-DAD on PDP TX) */
#define HAKIOS_BB_WDS_DAD_COMPLETE_IND  0x5561U
#define HAKIOS_BB_DAD_IND_FRAME_CAP     40U
#define HAKIOS_BB_DAD_IND_MAX_FRAMES    4U

typedef void (*hakios_bb_uim_prov_cb_fn)(void *ctx, uint8_t slot, uint8_t session_type);

struct hakios_bb_qmi_server {
	uint32_t service;
	uint32_t version;
	uint32_t instance;
	uint32_t node;
	uint32_t port;
	uint8_t  present;
};

struct hakios_bb_qmi_client {
	uint8_t used;
	uint8_t channel;          /* 0=qmux1, 1=qmux2, 2=internal */
	uint8_t service;
	uint8_t cid;
	uint8_t local_only;       /* 1 if Apple private/intercepted-only service */
	uint8_t release_pending;  /* 1 if QRTR DEL_CLIENT must be emitted */
};

struct hakios_bb_qmux {
	struct hakios_bb_qmi_server servers[HAKIOS_BB_MAX_SERVERS];
	struct hakios_bb_qmi_client clients[HAKIOS_BB_MAX_CLIENTS];
	uint8_t  last_cid[HAKIOS_BB_QMUX_CHANNELS + 1U][256];

	/* Configurable SM8750 IPA endpoint for WDS BindMuxDataPort / BindDataPort rewrite */
	uint32_t ipa_ep_type;
	uint32_t ipa_iface_id;

	/* Policy switches */
	uint8_t  wds_translate_00c7;  /* 1 = rewrite WDS 0x00c7 -> 0x0028 + strip TLVs; 0 = NOT_SUPPORTED */
	uint8_t  nas_callstate_pt;    /* 1 (default) = passthrough NAS 0x00A1/0x00E6 to MPSS; 0 = local rollback */
	uint8_t  nas_data_centric_en; /* 1 (default) = apply RAM-only NAS 0x0033 DATA_CENTRIC per bound sub */
	uint8_t  active_subs_mask;    /* 0 (default) = untouched; 1..3 = boot-idle NAS 0x004B ActiveSubs mask */
	uint8_t  active_subs_sent;    /* 1 once boot-idle NAS 0x004B sent in current MPSS epoch (reset on SSR) */
	uint8_t  active_call_depth;   /* count of active NAS 0x00A1 calls (guards 0x004B against active call) */

	/* Cached BSP 0xb00c ActivationRegister subscriber & dual-slot reading-order BCD identity (never logged) */
	uint8_t  act_registered;
	uint8_t  act_channel;
	uint8_t  act_cid;
	uint8_t  iccid_valid_mask; /* bit0=Slot1, bit1=Slot2 */
	uint8_t  imsi_valid_mask;  /* bit0=Slot1, bit1=Slot2 */
	uint8_t  uim_pres_mask;    /* passive 2-slot physical presence bitmask (zero PII) */
	uint8_t  iccid_bcd[HAKIOS_BB_SIM_SLOTS][HAKIOS_BB_ICCID_BCD_LEN];
	uint8_t  imsi_bcd[HAKIOS_BB_SIM_SLOTS][HAKIOS_BB_IMSI_BCD_LEN];

	/* Track pending UIM ReadTransparent (0x0020) requests to cache EF_ICCID / EF_IMSI passively per slot */
	uint16_t uim_pending_txn[8];
	uint16_t uim_pending_ef[8];
	uint8_t  uim_pending_cid[8];
	uint8_t  uim_pending_slot[8]; /* 0=Slot1, 1=Slot2 */
	uint8_t  uim_pending_head;

	/* Track last UIM 0x006e MapProvisioningSessionToSlot request & optional M2 provisioning hook */
	uint8_t  uim_map_seen;
	uint8_t  uim_map_slot;
	uint8_t  uim_map_session;
	hakios_bb_uim_prov_cb_fn uim_prov_cb;
	void    *uim_prov_ctx;

	/* Diagnostic counters (privacy-safe) */
	uint32_t ctl_reqs;
	uint32_t local_handled;
	uint32_t apple_msgid_blocked;
	uint32_t tlvs_stripped;
	uint32_t ep_rewrites;
	uint32_t wds_00c7_translated;
	uint32_t wds_00c7_idemp;
	uint32_t bsp_files_acked;
	uint32_t uim_006e_mapped;
	uint32_t dropped;

	/* Per-service 13-bucket QMI counters (privacy-safe numeric IDs only) */
	uint32_t svc_tx[HAKIOS_BB_BKT_COUNT];
	uint32_t svc_rx[HAKIOS_BB_BKT_COUNT];
	uint32_t svc_err[HAKIOS_BB_BKT_COUNT];

	/* Privacy-safe milestone counters */
	uint32_t bsp_b001;
	uint32_t bsp_b00c_ind;
	uint32_t uim_0020_s1;
	uint32_t uim_0020_s2;
	uint32_t wda_0020_ok;
	uint32_t wda_0020_err;
	uint32_t wds_00a2_ok;
	uint32_t wds_00a2_err;
	uint32_t wds_0020_ok;
	uint32_t wds_0020_err;
	uint32_t wds_002d_ok;
	uint32_t wds_002d_err;
	uint32_t nas_0024_rx;
	uint32_t nas_004d_rx;
	uint32_t nas_1007_tx;
	uint32_t nas_00a1_tx;
	uint32_t nas_00a1_pt_tx;
	uint32_t nas_00a1_rsp_ok;
	uint32_t nas_00a1_rsp_err;
	uint32_t nas_00e4_ind;
	uint32_t nas_00e4_native;
	uint32_t nas_00e4_synth;
	uint32_t nas_00e6_pt_tx;
	uint32_t nas_00e6_rsp_ok;
	uint32_t nas_00e6_rsp_err;
	uint32_t nas_004b_tx;
	uint32_t nas_004b_rsp_ok;
	uint32_t nas_004b_rsp_err;
	uint32_t nas_dc_tx;
	uint32_t nas_dc_rsp_ok;
	uint32_t nas_dc_rsp_err;
	uint32_t nas_dc_host_rewritten;
	uint32_t nas_mux_bind_cached;
	uint32_t nas_0003_empty_ok;
	uint32_t nas_ims_voice_patched;
	uint32_t wms_0020_tx;
	uint32_t dms_002d_tx;
	uint32_t wds_5561_tx;
	uint32_t pbm_000d_fanout;

	/* Live observed modem DMS operating mode (host 0x002E TX + modem 0x002D/0x0001 RX) */
	uint8_t  last_dms_op_mode;
	uint8_t  dms_op_mode_valid;

	/* Preserved across SSR reset: last CommCenter DMS SetOperatingMode target (0=ONLINE, 1/6/7=LPM/Airplane).
	 * Immune to modem-initiated SHUTTING_DOWN(5)/OFFLINE(3)/RESETTING(4) indications before SSREQ SSR. */
	uint8_t  host_dms_op_mode;
	uint8_t  host_dms_op_valid;
};

enum hakios_bb_qmux_action {
	HAKIOS_BB_ACT_DROP = 0,
	HAKIOS_BB_ACT_TO_HOST,
	HAKIOS_BB_ACT_TO_MODEM,
};

struct hakios_bb_qmux_result {
	enum hakios_bb_qmux_action action;
	uint8_t  channel;       /* 0=qmux1, 1=qmux2, 2=internal */
	uint8_t  service;
	uint8_t  cid;
	uint32_t local_port;
	uint32_t node;
	uint32_t port;
	uint32_t modem_len;     /* bytes written into caller's modem_sdu buffer (ACT_TO_MODEM) */
	uint32_t host_count;    /* 1 or 2 frames written into host_out[] (ACT_TO_HOST) */
	uint32_t host_len[2];
	uint8_t  host_ch[2];    /* target QMUX channel (0=qmux1, 1=qmux2) per host_out frame */
	uint8_t  uim_prov_fired;
	uint8_t  uim_prov_slot;
	uint8_t  uim_prov_session;
	/* Privacy-safe numeric event telemetry for rate-limited IOLog outside lock */
	uint16_t evt_msg_id;
	uint16_t evt_qmi_err;
	uint8_t  evt_has_err;
	uint8_t  evt_local_err; /* 1=bridge-synthesized error, 0=modem-returned error */
	uint8_t  evt_nas_fanout_sub; /* 0=none, 1=fanout NAS IND to sub=0, 2=fanout to sub=1 */
	uint8_t  evt_pbm_fanout;     /* 1=fanout PBM ALL_PB_INIT_DONE_IND (0x000D) to all svc=0x0C clients */
	uint8_t  evt_ms_kind;   /* enum hakios_bb_ms_event */
	uint8_t  evt_ms_a;      /* mux_id / iccid_valid_mask / dms_op_mode / nas_ims_act / wms_tlv13 / sys_mode */
	uint8_t  evt_ms_b;      /* ip_ver / imsi_valid_mask / cid / ims_pref_mask */
};

struct hakios_bb_nas_target {
	uint8_t channel;
	uint8_t cid;
};

bool     hakios_bb_is_local_service(uint32_t service);
uint32_t hakios_bb_qmux_svc_bucket(uint8_t service);
void     hakios_bb_qmux_init(struct hakios_bb_qmux *q);
void     hakios_bb_qmux_set_ipa_ep(struct hakios_bb_qmux *q, uint32_t ep_type, uint32_t iface_id);
void     hakios_bb_qmux_set_nas_callstate_pt(struct hakios_bb_qmux *q, bool enable);
void     hakios_bb_qmux_set_nas_data_centric(struct hakios_bb_qmux *q, bool enable);
uint32_t hakios_bb_qmux_build_nas_dc_sdu(uint16_t txn, uint8_t *out, uint32_t room);
bool     hakios_bb_qmux_has_pending_nas_dc(const struct hakios_bb_qmux *q);
bool     hakios_bb_qmux_poll_nas_dc_req(struct hakios_bb_qmux *q,
    uint8_t *sub_out, uint32_t *local_port_out, uint32_t *node_out, uint32_t *port_out,
    uint16_t *mux_txn_out, uint8_t *sdu_out, uint32_t sdu_room, uint32_t *sdu_len_out);
void     hakios_bb_qmux_retry_nas_dc(struct hakios_bb_qmux *q, uint8_t sub, uint16_t mux_txn);
void     hakios_bb_qmux_set_active_subs(struct hakios_bb_qmux *q, uint8_t mask);
uint32_t hakios_bb_qmux_build_nas_004b_sdu(uint16_t txn, uint8_t active_mask,
    uint8_t *out, uint32_t room);
bool     hakios_bb_qmux_has_pending_active_subs(const struct hakios_bb_qmux *q);
bool     hakios_bb_qmux_poll_active_subs_req(struct hakios_bb_qmux *q,
    uint32_t *local_port_out, uint32_t *node_out, uint32_t *port_out, uint16_t *mux_txn_out,
    uint8_t *sdu_out, uint32_t sdu_room, uint32_t *sdu_len_out);
void     hakios_bb_qmux_retry_active_subs(struct hakios_bb_qmux *q, uint16_t mux_txn);
void     hakios_bb_qmux_set_sim_identity(struct hakios_bb_qmux *q,
    const uint8_t *iccid_bcd10, const uint8_t *imsi_bcd8);
void     hakios_bb_qmux_set_sim_identity_slot(struct hakios_bb_qmux *q, uint8_t sim_slot,
    const uint8_t *iccid_bcd10, const uint8_t *imsi_bcd8);
void     hakios_bb_qmux_set_uim_prov_cb(struct hakios_bb_qmux *q,
    hakios_bb_uim_prov_cb_fn cb, void *ctx);

bool     hakios_bb_qmux_server_new(struct hakios_bb_qmux *q, uint32_t service,
    uint32_t ver_inst, uint32_t node, uint32_t port);
/*
 * Removes a modem QRTR server. If revoke_bufs != NULL, emits CTL RevokeClientId (0x0024)
 * indications for every active host client of that service when no other instance remains.
 * Returns number of RevokeClientId indications written (up to max_revokes).
 */
uint32_t hakios_bb_qmux_server_del(struct hakios_bb_qmux *q, uint32_t service,
    uint32_t node, uint32_t port,
    uint8_t (*revoke_bufs)[64], uint32_t *revoke_lens, uint8_t *revoke_chs, uint32_t max_revokes);

/*
 * SSR / modem reset: marks all modem servers absent, frees non-local clients (queueing
 * QRTR DEL_CLIENT), and optionally writes CTL Sync indications (1 per QMUX channel).
 */
uint32_t hakios_bb_qmux_ssr_reset(struct hakios_bb_qmux *q,
    uint8_t sync_bufs[HAKIOS_BB_QMUX_CHANNELS][32], uint32_t sync_lens[HAKIOS_BB_QMUX_CHANNELS]);
bool     hakios_bb_qmux_want_online_after_ssr(const struct hakios_bb_qmux *q);

uint32_t hakios_bb_qmux_next_release(struct hakios_bb_qmux *q);
uint32_t hakios_bb_qmux_peek_releases(const struct hakios_bb_qmux *q,
    uint32_t *ports_out, uint32_t max_ports);
void     hakios_bb_qmux_ack_release(struct hakios_bb_qmux *q, uint32_t local_port);

/*
 * Process one QMUX frame written by CommCenter/ABM on qmux_ch (0=qmux1, 1=qmux2).
 * - host_buf0/1 (capacity host_room each) receive up to 2 local QMUX reply/IND frames (ACT_TO_HOST).
 * - modem_sdu (capacity modem_room) receives cleaned/rewritten QMI SDU for QRTR TX (ACT_TO_MODEM).
 */
struct hakios_bb_qmux_result hakios_bb_qmux_from_host(struct hakios_bb_qmux *q,
    uint32_t qmux_ch, const uint8_t *frame, uint32_t frame_len,
    uint8_t *host_buf0, uint8_t *host_buf1, uint32_t host_room,
    uint8_t *modem_sdu, uint32_t modem_room);

/*
 * Process one QMI SDU received from MPSS over QRTR for local_port.
 * Writes wrapped QMUX frame into host_buf0 (capacity host_room).
 * If passive EF_ICCID/EF_IMSI discovery updates activation identity while BSP 0xb00c is registered,
 * optionally writes a refreshed BSP 0xb00c activation IND into host_buf1 (host_count == 2).
 */
struct hakios_bb_qmux_result hakios_bb_qmux_from_modem(struct hakios_bb_qmux *q,
    uint32_t local_port, uint32_t src_node, const uint8_t *sdu, uint32_t sdu_len,
    uint8_t *host_buf0, uint8_t *host_buf1, uint32_t host_room);

/* Helper converters from TS 31.102 EF_ICCID / EF_IMSI raw bytes to reading-order BCD */
bool     hakios_bb_iccid_from_ef(const uint8_t *ef, uint32_t len, uint8_t out[HAKIOS_BB_ICCID_BCD_LEN]);
bool     hakios_bb_imsi_from_ef(const uint8_t *ef, uint32_t len, uint8_t out[HAKIOS_BB_IMSI_BCD_LEN]);

/* Build standalone CTL / BSP frames */
uint32_t hakios_bb_qmux_build_ctl_sync_ind(uint8_t *out, uint32_t room);
uint32_t hakios_bb_qmux_build_ctl_revoke_ind(uint8_t service, uint8_t cid, uint8_t *out, uint32_t room);
uint32_t hakios_bb_qmux_build_activation_ind(const struct hakios_bb_qmux *q, uint8_t *out, uint32_t room);
uint32_t hakios_bb_qmux_on_ipv6_dad(struct hakios_bb_qmux *q, uint8_t mux_id,
    const uint8_t target_ipv6[16],
    uint8_t (*out_bufs)[HAKIOS_BB_DAD_IND_FRAME_CAP], uint32_t *out_lens,
    uint8_t *out_chs, uint32_t max_out);
uint32_t hakios_bb_qmux_replay_ipv6_dad(struct hakios_bb_qmux *q,
    uint8_t channel, uint8_t cid,
    uint8_t (*out_bufs)[HAKIOS_BB_DAD_IND_FRAME_CAP], uint32_t *out_lens,
    uint8_t *out_chs, uint32_t max_out);
uint32_t hakios_bb_qmux_nas_ind_targets(const struct hakios_bb_qmux *q,
    uint8_t sub, uint8_t skip_channel, uint8_t skip_cid,
    struct hakios_bb_nas_target *out, uint32_t max_out);
uint32_t hakios_bb_qmux_pbm_ind_targets(const struct hakios_bb_qmux *q,
    uint8_t skip_channel, uint8_t skip_cid,
    struct hakios_bb_nas_target *out, uint32_t max_out);

/* ---- Kernel IOKit bridge entry points (implemented in iokit/Kernel/HakiosBaseband.cpp) ---- */

typedef int  (*hakios_bb_qrtr_tx_fn)(void *ctx, uint32_t local_port, uint32_t dst_node,
    uint32_t dst_port, const void *sdu, uint32_t len);
typedef int  (*hakios_bb_qrtr_del_fn)(void *ctx, uint32_t local_port);
typedef void (*hakios_bb_wake_fn)(void *ctx);

bool hakios_bb_bridge_enabled(void);
bool hakios_bb_bridge_start(void);
void hakios_bb_bridge_bind_transport(hakios_bb_qrtr_tx_fn tx_fn, hakios_bb_qrtr_del_fn del_fn, void *ctx);
void hakios_bb_bridge_server_new(uint32_t service, uint32_t ver_inst, uint32_t node, uint32_t port);
void hakios_bb_bridge_server_del(uint32_t service, uint32_t node, uint32_t port);
int  hakios_bb_bridge_qrtr_rx(uint32_t dst_port, uint32_t src_node, uint32_t src_port,
    const void *sdu, uint32_t len);
void hakios_bb_bridge_poll(void);
void hakios_bb_bridge_ssr_notify(void);
void hakios_bb_bridge_set_modem_ready(bool ready);
void hakios_bb_bridge_set_bootstage(int32_t stage);
void hakios_bb_bridge_set_sim_identity(const uint8_t *iccid_bcd10, const uint8_t *imsi_bcd8);
void hakios_bb_bridge_set_uim_prov_cb(hakios_bb_uim_prov_cb_fn cb, void *ctx);
void hakios_bb_bridge_set_tx_wake_cb(hakios_bb_wake_fn cb, void *ctx);
bool hakios_bb_bridge_pdp_is_blocked(uint32_t pdp_idx);
bool hakios_bb_bridge_want_online_after_ssr(void);
void hakios_bb_bridge_dump_recent_qmi(const char *tag);
void hakios_bb_bridge_notify_ipv6_dad(uint8_t mux_id, const uint8_t target_ipv6[16]);

#ifdef __cplusplus
}
#endif

#endif /* _HAKIOS_BB_BRIDGE_H_ */
