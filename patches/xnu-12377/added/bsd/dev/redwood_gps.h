/*
 * redwood_gps.h -- SM8750 (NX789J) GNSS / QMI_LOC (QRTR service 16) probe & protocol engine.
 *
 * Hardware & protocol verification basis:
 *   - NX789J Android _b live capture (vendor-periph-dump/modem/qrtr_lookup.txt & modemr.jsn):
 *       QMI_LOC_SVC (service 16, v2.0) runs on MPSS (QRTR Node 0, port 153), NOT ADSP (Node 5).
 *       GNSS CDFW (service 5004, v239.222 @ Node 0:96) & SLIM (service 55, v1.2 @ Node 0:104).
 *       modemr.jsn maps "gps/gps_service" -> "msm/modem/root_pd" (qmi_instance_id=180).
 *   - Upstream Freedesktop libqmi (data/qmi-service-loc.json, qmi-enums-loc.h, qmi-flags64-loc.h)
 *     and Qualcomm location_service_v02.h:
 *       QMI_LOC uses a two-phase asynchronous pattern for GET_* queries (0x0036/0x0037/0x003B/
 *       0x003F/0x004B): REQ (0x00) -> RESP (0x02, TLV 0x02 Operation Result) -> IND (0x04,
 *       TLV 0x01 QmiLocIndicationStatus + TLV 0x10.. payload).
 *
 * ABSOLUTE SAFETY BOUNDARIES:
 *   - ZERO access to UFS LUN 5 (/dev/block/sdf: modemst1, modemst2, fsg, fsc, ztecfg) or any
 *     persistent EFS/NV write. Operates strictly on read-only QRTR/QMI queries under RAM-only
 *     ephemeral EFS (hakios_nx789j_modem.c L3a) or passive observation.
 *   - ZERO kernel floating-point / NEON instructions (all IEEE-754 double/float fields decoded
 *     using pure uint64_t integer bit arithmetic).
 *   - ZERO dynamic heap allocations, fixed stack/static buffers, 0 B boot-arg cmdline growth,
 *     zero boot delay.
 *
 * Dual-compiled: KERNEL (XNU bsd/dev/) and host unit tests (!KERNEL).
 */
#ifndef _BSD_DEV_REDWOOD_GPS_H_
#define _BSD_DEV_REDWOOD_GPS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ---- QRTR & QMI_LOC service constants (qrtr_lookup.txt & libqmi) ---- */

#define RW_GPS_QRTR_NODE_MPSS                   0u
#define RW_GPS_QRTR_NODE_APPS                   1u
#define RW_GPS_QRTR_NODE_ADSP                   5u

#define RW_GPS_QRTR_SVC_LOC                     16u     /* QMI_LOC_SVC (PDS v2), MPSS Node 0 */
#define RW_GPS_QRTR_SVC_SLIM                    55u     /* Sensor Location Interface Manager */
#define RW_GPS_QRTR_SVC_GNSS_CDFW               5004u   /* GNSS CDFW service */

#define RW_GPS_QRTR_LOCAL_PORT                  0x4004u /* non-overlapping with modem 0x4001..0x4003 */

#define RW_GPS_QMI_HDR_LEN                      7u
#define RW_GPS_QMI_FLAG_REQ                     0x00u
#define RW_GPS_QMI_FLAG_RESP                    0x02u
#define RW_GPS_QMI_FLAG_IND                     0x04u

/* Standard QMI result TLV (common-ref: Operation Result) */
#define RW_GPS_QMI_TLV_RESULT                   0x02u   /* u16 result + u16 error */

/* QMI_LOC v02 Message / Indication IDs (libqmi qmi-service-loc.json & location_service_v02.h) */
#define RW_GPS_LOC_GET_SUPPORTED_MSGS           0x001Eu /* standard QMI framework read-only query */
#define RW_GPS_LOC_REG_EVENTS                   0x0021u /* REQ/RESP: TLV 0x01 u64 event mask */
#define RW_GPS_LOC_START                        0x0022u /* REQ/RESP: start positioning session */
#define RW_GPS_LOC_STOP                         0x0023u /* REQ/RESP: stop positioning session */
#define RW_GPS_LOC_EVENT_POSITION_REPORT_IND    0x0024u /* IND: position report */
#define RW_GPS_LOC_EVENT_GNSS_SV_INFO_IND       0x0025u /* IND: satellite vehicle info */
#define RW_GPS_LOC_EVENT_NMEA_IND               0x0026u /* IND: NMEA-0183 sentence */
#define RW_GPS_LOC_EVENT_ENGINE_STATE_IND       0x002Bu /* IND: engine ON/OFF state */
#define RW_GPS_LOC_GET_SERVICE_REVISION         0x0032u /* REQ/RESP/IND: service revision (ro) */
#define RW_GPS_LOC_GET_ORBITS_SOURCE            0x0036u /* REQ/RESP/IND: predicted orbits source (ro) */
#define RW_GPS_LOC_GET_ORBITS_VALIDITY          0x0037u /* REQ/RESP/IND: predicted orbits validity (ro) */
#define RW_GPS_LOC_GET_ENGINE_LOCK              0x003Bu /* REQ/RESP/IND: engine lock state (ro) */
#define RW_GPS_LOC_GET_NMEA_TYPES               0x003Fu /* REQ/RESP/IND: enabled NMEA mask (ro) */
#define RW_GPS_LOC_GET_OPERATION_MODE           0x004Bu /* REQ/RESP/IND: GNSS operation mode (ro) */

/* QMI_LOC 64-bit event registration flags (libqmi qmi-flags64-loc.h) */
#define RW_GPS_LOC_EVT_POSITION_REPORT          (1ULL << 0)
#define RW_GPS_LOC_EVT_GNSS_SV_INFO             (1ULL << 1)
#define RW_GPS_LOC_EVT_NMEA                     (1ULL << 2)
#define RW_GPS_LOC_EVT_ENGINE_STATE             (1ULL << 7)
#define RW_GPS_LOC_EVT_FIX_SESSION_STATE        (1ULL << 8)
#define RW_GPS_LOC_EVT_STAGE2_DEFAULT           (RW_GPS_LOC_EVT_POSITION_REPORT | \
                                                 RW_GPS_LOC_EVT_GNSS_SV_INFO | \
                                                 RW_GPS_LOC_EVT_NMEA | \
                                                 RW_GPS_LOC_EVT_ENGINE_STATE)

/* QMI_LOC enums (libqmi qmi-enums-loc.h) */
enum rw_gps_ind_status {
	RW_GPS_IND_SUCCESS           = 0,
	RW_GPS_IND_GENERAL_FAILURE   = 1,
	RW_GPS_IND_UNSUPPORTED       = 2,
	RW_GPS_IND_INVALID_PARAMETER = 3,
	RW_GPS_IND_ENGINE_BUSY       = 4,
	RW_GPS_IND_PHONE_OFFLINE     = 5,
	RW_GPS_IND_TIMEOUT           = 6,
};

enum rw_gps_session_status {
	RW_GPS_SESS_SUCCESS          = 0,
	RW_GPS_SESS_IN_PROGRESS      = 1,
	RW_GPS_SESS_GENERAL_FAILURE  = 2,
	RW_GPS_SESS_TIMEOUT          = 3,
	RW_GPS_SESS_USER_ENDED       = 4,
	RW_GPS_SESS_BAD_PARAMETER    = 5,
	RW_GPS_SESS_PHONE_OFFLINE    = 6,
};

enum rw_gps_fix_recurrence {
	RW_GPS_RECURRENCE_PERIODIC   = 1,
	RW_GPS_RECURRENCE_SINGLE     = 2,
};

enum rw_gps_intermediate_state {
	RW_GPS_INTERMEDIATE_ENABLE   = 1,
	RW_GPS_INTERMEDIATE_DISABLE  = 2,
};

enum rw_gps_lock_type {
	RW_GPS_LOCK_UNKNOWN          = 0,
	RW_GPS_LOCK_NONE             = 1,
	RW_GPS_LOCK_MI               = 2,
	RW_GPS_LOCK_MT               = 3,
	RW_GPS_LOCK_ALL              = 4,
};

enum rw_gps_op_mode {
	RW_GPS_OPMODE_UNKNOWN        = 0,
	RW_GPS_OPMODE_DEFAULT        = 1,
	RW_GPS_OPMODE_MSB            = 2,
	RW_GPS_OPMODE_MSA            = 3,
	RW_GPS_OPMODE_STANDALONE     = 4,
	RW_GPS_OPMODE_CELLID         = 5,
	RW_GPS_OPMODE_WWAN           = 6,
};

enum rw_gps_engine_state {
	RW_GPS_ENGINE_UNKNOWN        = 0,
	RW_GPS_ENGINE_ON             = 1,
	RW_GPS_ENGINE_OFF            = 2,
};

enum rw_gps_constellation {
	RW_GPS_SYS_UNKNOWN           = 0,
	RW_GPS_SYS_GPS               = 1,
	RW_GPS_SYS_GALILEO           = 2,
	RW_GPS_SYS_SBAS              = 3,
	RW_GPS_SYS_BEIDOU            = 4,       /* QMI_LOC_SYSTEM_COMPASS */
	RW_GPS_SYS_GLONASS           = 5,
};

enum rw_gps_sv_status {
	RW_GPS_SV_IDLE               = 0,
	RW_GPS_SV_SEARCHING          = 1,
	RW_GPS_SV_TRACKING           = 2,
};

/* Valid-field bitmask inside struct rw_gps_pos_report */
#define RW_GPS_POS_VALID_LAT         (1u << 0)
#define RW_GPS_POS_VALID_LON         (1u << 1)
#define RW_GPS_POS_VALID_HOR_UNC     (1u << 2)
#define RW_GPS_POS_VALID_ALT_MSL     (1u << 3)
#define RW_GPS_POS_VALID_VERT_UNC    (1u << 4)
#define RW_GPS_POS_VALID_SPEED       (1u << 5)
#define RW_GPS_POS_VALID_HEADING     (1u << 6)
#define RW_GPS_POS_VALID_TECH        (1u << 7)
#define RW_GPS_POS_VALID_UTC         (1u << 8)
#define RW_GPS_POS_VALID_GPS_TIME    (1u << 9)
#define RW_GPS_POS_VALID_FIX_COUNT   (1u << 10)
#define RW_GPS_POS_VALID_SATS_USED   (1u << 11)

/* Fixed-size protocol & telemetry bounds (zero dynamic heap allocations) */
#define RW_GPS_MAX_QMI_REQ           64u
#define RW_GPS_MAX_SATS_USED         32u
#define RW_GPS_MAX_SV_ENTRIES        48u
#define RW_GPS_MAX_NMEA_LEN          128u
#define RW_GPS_RO_QUERY_COUNT        5u

/* Stage 1 read-only query indices */
enum rw_gps_ro_query_idx {
	RW_GPS_ROQ_SUPPORTED_MSGS    = 0,       /* 0x001E (RESP-only) */
	RW_GPS_ROQ_ENGINE_LOCK       = 1,       /* 0x003B (RESP + IND) */
	RW_GPS_ROQ_OP_MODE           = 2,       /* 0x004B (RESP + IND) */
	RW_GPS_ROQ_NMEA_TYPES        = 3,       /* 0x003F (RESP + IND) */
	RW_GPS_ROQ_ORBITS_SOURCE     = 4,       /* 0x0036 (RESP + IND) */
};

/* Decoded QMI_LOC 0x0024 Position Report (pure integer fixed-point, zero FP) */
struct rw_gps_pos_report {
	uint32_t session_status;                /* enum rw_gps_session_status */
	uint8_t  session_id;
	uint8_t  reserved[3];
	uint32_t valid_mask;                    /* RW_GPS_POS_VALID_* */
	int64_t  lat_e7;                        /* latitude  * 1e7 deg (-900000000..+900000000) */
	int64_t  lon_e7;                        /* longitude * 1e7 deg (-1800000000..+1800000000) */
	int32_t  hor_unc_mm;                    /* horizontal circular uncertainty (mm) */
	int32_t  alt_msl_mm;                    /* altitude above mean sea level (mm) */
	int32_t  vert_unc_mm;                   /* vertical uncertainty (mm) */
	int32_t  speed_mm_s;                    /* horizontal speed (mm/s) */
	int32_t  heading_mdeg;                  /* heading (milli-degrees 0..360000) */
	uint32_t tech_mask;                     /* QmiLocTechnologyUsed */
	uint64_t utc_ms;                        /* ms since 1970-01-01T00:00:00Z */
	uint16_t gps_week;
	uint16_t sats_used_cnt;
	uint32_t gps_tow_ms;
	uint32_t fix_count;
	uint16_t sats_used[RW_GPS_MAX_SATS_USED];
};

/* Single decoded satellite entry from QMI_LOC 0x0025 GNSS Sv Info */
struct rw_gps_sv_entry {
	uint32_t valid_mask;                    /* QmiLocSatelliteValidInformation */
	uint32_t system;                        /* enum rw_gps_constellation */
	uint16_t sv_id;
	uint8_t  health;
	uint8_t  nav_data;
	uint32_t status;                        /* enum rw_gps_sv_status */
	int32_t  elev_mdeg;                     /* elevation * 1000 deg */
	int32_t  azim_mdeg;                     /* azimuth * 1000 deg */
	int32_t  snr_mdb;                       /* C/N0 * 1000 dB-Hz */
};

struct rw_gps_sv_report {
	bool     altitude_assumed;
	uint8_t  total_in_pkt;                  /* raw count reported by modem */
	uint8_t  count;                         /* stored entries <= RW_GPS_MAX_SV_ENTRIES */
	uint8_t  tracking_count;                /* entries with status == TRACKING */
	uint8_t  sys_counts[6];                 /* indexed by enum rw_gps_constellation 0..5 */
	int32_t  max_snr_mdb;                   /* highest valid C/N0 * 1000 dB-Hz */
	struct rw_gps_sv_entry entries[RW_GPS_MAX_SV_ENTRIES];
};

/* Stage 1 read-only query tracking slot */
struct rw_gps_ro_slot {
	bool     sent;
	bool     resp_rx;
	bool     ind_rx;
	uint16_t txn;
	uint16_t qmi_result;                    /* TLV 0x02 result (0=SUCCESS) */
	uint16_t qmi_error;                     /* TLV 0x02 error */
	int32_t  ind_status;                    /* TLV 0x01 QmiLocIndicationStatus (-1=none) */
};

/* Complete Stage 1 read-only probe + Stage 2 telemetry snapshot */
struct rw_gps_probe_state {
	/* Invariant safety & architecture metadata */
	bool     initialized;
	bool     lun5_touched;                  /* MUST ALWAYS REMAIN false */
	bool     transport_bound;

	/* Observed QRTR services on MPSS / ADSP */
	bool     loc_found;
	uint32_t loc_node;
	uint32_t loc_port;
	uint32_t loc_ver;
	uint32_t loc_inst;
	bool     cdfw_found;
	bool     slim_found;
	int32_t  dms_op_mode;                   /* -1=unknown, 0=online, 1=lpm, 3=offline */

	/* Stage 1 read-only QMI_LOC probe results */
	uint32_t ro_sent_mask;
	uint32_t ro_resp_ok_mask;
	uint32_t ro_ind_ok_mask;
	uint32_t ro_offline_mask;               /* queries that returned PHONE_OFFLINE (5) */
	uint64_t ro_first_sent_ms;
	struct rw_gps_ro_slot ro[RW_GPS_RO_QUERY_COUNT];

	uint16_t supported_msgs_bytes;          /* 0x001E bitmap length */
	bool     supports_start_stop;           /* bits 0x0022 & 0x0023 present in 0x001E */
	uint32_t engine_lock;                   /* enum rw_gps_lock_type */
	uint32_t op_mode;                       /* enum rw_gps_op_mode */
	uint32_t nmea_types;                    /* QmiLocNmeaType mask */
	uint32_t orbits_max_file;               /* 0x0036 TLV 0x10 max_file_size */
	uint32_t orbits_max_part;               /* 0x0036 TLV 0x10 max_part_size */

	/* Stage 2 architecture-ready telemetry (opt-in only; idle during Stage 1) */
	bool     stage2_active;
	uint8_t  session_id;
	uint32_t engine_state;                  /* enum rw_gps_engine_state */
	uint32_t rx_packets;
	uint32_t rx_bad_packets;
	uint32_t tx_packets;
	uint32_t tx_errors;
	uint32_t pos_ind_cnt;
	uint32_t pos_fix_cnt;
	uint32_t sv_ind_cnt;
	uint32_t nmea_ind_cnt;
	uint32_t nmea_bad_csum_cnt;
	uint64_t last_rx_ms;
	struct rw_gps_pos_report last_pos;
	struct rw_gps_sv_report  last_sv;
	char     last_nmea[RW_GPS_MAX_NMEA_LEN];
};

/*
 * Stage 2 userspace bridge ABI record (future /dev/redwood-gps -> locationd / CLSimulation).
 * Fixed 96-byte packed-free aligned structure, pure integer fixed-point, zero FP in kernel.
 */
#define RW_GPS_EVENT_MAGIC              0x52574750u     /* "RWGP" */
#define RW_GPS_EVENT_VERSION            1u
#define RW_GPS_EVENT_TYPE_POSITION      1u
#define RW_GPS_EVENT_TYPE_SV_SUMMARY    2u
#define RW_GPS_EVENT_TYPE_ENGINE_STATE  3u

struct redwood_gps_event {
	uint32_t magic;
	uint16_t version;
	uint16_t type;
	uint64_t timestamp_abs;                 /* mach_absolute_time() */
	uint64_t utc_ms;
	int64_t  lat_e7;
	int64_t  lon_e7;
	int32_t  alt_msl_mm;
	int32_t  hor_unc_mm;
	int32_t  vert_unc_mm;
	int32_t  speed_mm_s;
	int32_t  heading_mdeg;
	uint32_t valid_mask;
	uint32_t tech_mask;
	uint32_t session_status;
	uint16_t sv_visible;
	uint16_t sv_tracking;
	int32_t  max_snr_mdb;
	uint32_t engine_state;
	uint32_t reserved[3];
};
_Static_assert(sizeof(struct redwood_gps_event) == 96u, "redwood_gps_event ABI must be 96 bytes");

/* Decoupled QRTR/QMI transmit callback (provided by MPSS GLINK/QRTR transport) */
typedef int (*rw_gps_tx_fn)(void *ctx, uint32_t src_port, uint32_t dst_node,
    uint32_t dst_port, const uint8_t *qmi_pkt, uint32_t len);

/* ---- Pure-integer IEEE-754 decoders (zero FP/NEON instructions) ---- */

bool rw_gps_ieee754_f64_to_e7(uint64_t bits, int64_t *out_e7);
bool rw_gps_ieee754_f32_to_milli(uint32_t bits, int32_t *out_milli);
bool rw_gps_nmea_verify_checksum(const char *s, size_t len);

/* ---- QMI_LOC wire-format encoders & decoders ---- */

uint32_t rw_gps_encode_empty_req(uint8_t *out, uint32_t cap, uint16_t txn, uint16_t msg_id);
uint32_t rw_gps_encode_reg_events_req(uint8_t *out, uint32_t cap, uint16_t txn, uint64_t event_mask);
uint32_t rw_gps_encode_start_req(uint8_t *out, uint32_t cap, uint16_t txn, uint8_t session_id,
    uint32_t recurrence, uint32_t intermediate_state, uint32_t min_interval_ms);
uint32_t rw_gps_encode_stop_req(uint8_t *out, uint32_t cap, uint16_t txn, uint8_t session_id);

bool rw_gps_parse_qmi_result(const uint8_t *tlvs, uint32_t tlv_len,
    uint16_t *result_out, uint16_t *error_out);
bool rw_gps_parse_ind_status(const uint8_t *tlvs, uint32_t tlv_len, int32_t *status_out);
bool rw_gps_parse_position_ind(const uint8_t *tlvs, uint32_t tlv_len, struct rw_gps_pos_report *out);
bool rw_gps_parse_sv_info_ind(const uint8_t *tlvs, uint32_t tlv_len, struct rw_gps_sv_report *out);
bool rw_gps_parse_nmea_ind(const uint8_t *tlvs, uint32_t tlv_len, char *out, size_t cap, bool *csum_ok);

/* ---- Stateful protocol engine API (used by both kernel & host tests) ---- */

void rw_gps_state_reset(struct rw_gps_probe_state *st);
void rw_gps_state_on_qrtr_server(struct rw_gps_probe_state *st, uint32_t svc,
    uint32_t inst_word, uint32_t node, uint32_t port);
void rw_gps_state_on_dms_op_mode(struct rw_gps_probe_state *st, int32_t op_mode);
uint32_t rw_gps_state_poll_stage1(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn,
    void *tx_ctx, uint64_t now_ms);
bool rw_gps_state_on_qmi_rx(struct rw_gps_probe_state *st, const uint8_t *qmi_pkt,
    uint32_t len, uint64_t now_ms);
int rw_gps_state_start_stage2(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn,
    void *tx_ctx, uint8_t session_id, uint32_t min_interval_ms);
int rw_gps_state_stop_stage2(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn, void *tx_ctx);
const char *rw_gps_state_verdict(const struct rw_gps_probe_state *st);
size_t rw_gps_format_probe(const struct rw_gps_probe_state *st, char *buf, size_t cap);

/* ---- XNU kernel integration entry points ---- */

#ifdef KERNEL
void redwood_gps_init(void);
void redwood_gps_quiesce(void);
void redwood_gps_bind_transport(rw_gps_tx_fn tx_fn, void *tx_ctx);
void redwood_gps_unbind_transport(void);
void redwood_gps_on_qrtr_server(uint32_t svc, uint32_t inst_word, uint32_t node, uint32_t port);
void redwood_gps_on_dms_op_mode(int32_t op_mode);
void redwood_gps_poll_stage1(uint64_t now_ms);
void redwood_gps_on_qmi_rx(uint32_t src_node, uint32_t src_port, const uint8_t *qmi_pkt,
    uint32_t len, uint64_t now_ms);
#endif

#endif /* _BSD_DEV_REDWOOD_GPS_H_ */
