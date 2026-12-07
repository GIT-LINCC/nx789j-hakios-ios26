/*
 * redwood_gps.h -- SM8750 (NX789J) GNSS / QMI_LOC (QRTR service 16) full positioning engine.
 *
 * Hardware & protocol verification basis:
 *   - NX789J Android _b live capture (vendor-periph-dump/modem/qrtr_lookup.txt & modemr.jsn):
 *       QMI_LOC_SVC (service 16, v2.0) runs on MPSS (QRTR Node 0, port 153), NOT ADSP (Node 5).
 *       GNSS CDFW (service 5004, v239.222 @ Node 0:96) & SLIM (service 55, v1.2 @ Node 0:104).
 *       modemr.jsn maps "gps/gps_service" -> "msm/modem/root_pd" (qmi_instance_id=180).
 *   - Upstream Freedesktop libqmi (data/qmi-service-loc.json, qmi-enums-loc.h, qmi-flags64-loc.h)
 *     and Qualcomm location_service_v02.h:
 *       * Stage 1 read-only queries: 0x001E, 0x003B, 0x004B, 0x003F, 0x0036, 0x0037
 *       * Stage 2 live positioning control & assistance:
 *           0x0021 REG_EVENTS, 0x0022 START, 0x0023 STOP,
 *           0x0035 INJECT_PREDICTED_ORBITS_DATA (XTRA chunked <= 1024 B),
 *           0x0038 INJECT_UTC_TIME, 0x0039 INJECT_POSITION (Wi-Fi coarse assist),
 *           0x003E SET_NMEA_TYPES, 0x004A SET_OPERATION_MODE
 *       * Unsolicited indications:
 *           0x0024 POSITION_REPORT_IND, 0x0025 GNSS_SV_INFO_IND,
 *           0x0026 NMEA_IND, 0x002B ENGINE_STATE_IND
 *
 * ABSOLUTE SAFETY BOUNDARIES:
 *   - ZERO access to UFS LUN 5 (/dev/block/sdf: modemst1, modemst2, fsg, fsc, ztecfg) or any
 *     persistent EFS/NV write. Compatible with RAM-only / bb_efs RAM-shadow MPSS transport;
 *     lun5_touched MUST ALWAYS remain false.
 *   - ZERO kernel floating-point / NEON instructions (all IEEE-754 binary64/binary32 fields
 *     both decoded AND encoded using pure uint64_t integer bit arithmetic).
 *   - ZERO dynamic heap allocations, fixed stack/static buffers, 0 B boot-arg cmdline growth,
 *     zero boot delay, lockless sleep-free quiesce.
 *
 * Dual-compiled: KERNEL (XNU bsd/dev/) and host unit tests / userspace (!KERNEL).
 */
#ifndef _BSD_DEV_REDWOOD_GPS_H_
#define _BSD_DEV_REDWOOD_GPS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#if defined(KERNEL) || defined(__APPLE__) || defined(__linux__)
#include <sys/ioctl.h>
#endif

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
#define RW_GPS_LOC_EVENT_INJECT_TIME_REQ_IND    0x0028u /* IND: modem requests UTC time inject */
#define RW_GPS_LOC_EVENT_INJECT_ORBITS_REQ_IND  0x0029u /* IND: modem requests XTRA orbits inject */
#define RW_GPS_LOC_EVENT_INJECT_POS_REQ_IND     0x002Au /* IND: modem requests coarse pos inject */
#define RW_GPS_LOC_EVENT_ENGINE_STATE_IND       0x002Bu /* IND: engine ON/OFF state */
#define RW_GPS_LOC_EVENT_FIX_SESSION_STATE_IND  0x002Cu /* IND: fix session STARTED/STOPPED */
#define RW_GPS_LOC_GET_SERVICE_REVISION         0x0032u /* REQ/RESP/IND: service revision (ro) */
#define RW_GPS_LOC_INJECT_PREDICTED_ORBITS      0x0035u /* REQ/RESP/IND: inject XTRA ephemeris chunk */
#define RW_GPS_LOC_GET_ORBITS_SOURCE            0x0036u /* REQ/RESP/IND: predicted orbits source (ro) */
#define RW_GPS_LOC_GET_ORBITS_VALIDITY          0x0037u /* REQ/RESP/IND: predicted orbits validity (ro) */
#define RW_GPS_LOC_INJECT_UTC_TIME              0x0038u /* REQ/RESP/IND: inject UTC time ms + unc */
#define RW_GPS_LOC_INJECT_POSITION              0x0039u /* REQ/RESP/IND: inject coarse assist position */
#define RW_GPS_LOC_GET_ENGINE_LOCK              0x003Bu /* REQ/RESP/IND: engine lock state (ro) */
#define RW_GPS_LOC_SET_NMEA_TYPES               0x003Eu /* REQ/RESP/IND: configure NMEA output mask */
#define RW_GPS_LOC_GET_NMEA_TYPES               0x003Fu /* REQ/RESP/IND: enabled NMEA mask (ro) */
#define RW_GPS_LOC_SET_OPERATION_MODE           0x004Au /* REQ/RESP/IND: set GNSS operation mode */
#define RW_GPS_LOC_GET_OPERATION_MODE           0x004Bu /* REQ/RESP/IND: GNSS operation mode (ro) */

/* QMI_LOC 64-bit event registration flags (libqmi qmi-flags64-loc.h / location_service_v02.h) */
#define RW_GPS_LOC_EVT_POSITION_REPORT          (1ULL << 0)
#define RW_GPS_LOC_EVT_GNSS_SV_INFO             (1ULL << 1)
#define RW_GPS_LOC_EVT_NMEA                     (1ULL << 2)
#define RW_GPS_LOC_EVT_INJECT_TIME_REQ          (1ULL << 4)
#define RW_GPS_LOC_EVT_INJECT_ORBITS_REQ        (1ULL << 5)
#define RW_GPS_LOC_EVT_INJECT_POS_REQ           (1ULL << 6)
#define RW_GPS_LOC_EVT_ENGINE_STATE             (1ULL << 7)
#define RW_GPS_LOC_EVT_FIX_SESSION_STATE        (1ULL << 8)
#define RW_GPS_LOC_EVT_STAGE2_CORE              (RW_GPS_LOC_EVT_POSITION_REPORT | \
                                                 RW_GPS_LOC_EVT_GNSS_SV_INFO | \
                                                 RW_GPS_LOC_EVT_NMEA | \
                                                 RW_GPS_LOC_EVT_ENGINE_STATE | \
                                                 RW_GPS_LOC_EVT_FIX_SESSION_STATE)
#define RW_GPS_LOC_EVT_STAGE2_DEFAULT           (RW_GPS_LOC_EVT_STAGE2_CORE | \
                                                 RW_GPS_LOC_EVT_INJECT_TIME_REQ | \
                                                 RW_GPS_LOC_EVT_INJECT_ORBITS_REQ | \
                                                 RW_GPS_LOC_EVT_INJECT_POS_REQ)

/* QMI_LOC NMEA type bitmask (libqmi QmiLocNmeaType) */
#define RW_GPS_NMEA_GGA                         (1u << 0)
#define RW_GPS_NMEA_RMC                         (1u << 1)
#define RW_GPS_NMEA_GSV                         (1u << 2)
#define RW_GPS_NMEA_GSA                         (1u << 3)
#define RW_GPS_NMEA_VTG                         (1u << 4)
#define RW_GPS_NMEA_GNGSA                       (1u << 8)
#define RW_GPS_NMEA_GNGGA                       (1u << 19)
#define RW_GPS_NMEA_GNRMC                       (1u << 20)
#define RW_GPS_NMEA_GBGSV                       (1u << 25)
#define RW_GPS_NMEA_DEFAULT_MASK                (RW_GPS_NMEA_GGA | RW_GPS_NMEA_RMC | \
                                                 RW_GPS_NMEA_GSV | RW_GPS_NMEA_GSA | \
                                                 RW_GPS_NMEA_VTG | RW_GPS_NMEA_GNGSA | \
                                                 RW_GPS_NMEA_GNGGA | RW_GPS_NMEA_GNRMC | \
                                                 RW_GPS_NMEA_GBGSV)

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

enum rw_gps_accuracy_level {
	RW_GPS_ACCURACY_LOW          = 1,       /* QMI_LOC_START TLV 0x11 LOW (power-save) */
	RW_GPS_ACCURACY_MED          = 2,       /* QMI_LOC_START TLV 0x11 MED */
	RW_GPS_ACCURACY_HIGH         = 3,       /* QMI_LOC_START TLV 0x11 HIGH (nav default) */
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

enum rw_gps_fix_session_state {
	RW_GPS_FIX_SESS_STARTED      = 1,
	RW_GPS_FIX_SESS_STOPPED      = 2,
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

enum rw_gps_time_source {
	RW_GPS_TIME_SRC_UNKNOWN      = 0,
	RW_GPS_TIME_SRC_AP           = 1,
	RW_GPS_TIME_SRC_NTP          = 2,
	RW_GPS_TIME_SRC_NTS          = 3,
};

enum rw_gps_pos_source {
	RW_GPS_POS_SRC_GNSS          = 0,
	RW_GPS_POS_SRC_CELL_ID       = 1,
	RW_GPS_POS_SRC_ECID          = 2,
	RW_GPS_POS_SRC_WIFI          = 3,
	RW_GPS_POS_SRC_TERRESTRIAL   = 4,
	RW_GPS_POS_SRC_HYBRID        = 5,
	RW_GPS_POS_SRC_OTHER         = 6,
};

enum rw_gps_reliability {
	RW_GPS_REL_NOT_SET           = 0,
	RW_GPS_REL_VERY_LOW          = 1,
	RW_GPS_REL_LOW               = 2,
	RW_GPS_REL_MEDIUM            = 3,
	RW_GPS_REL_HIGH              = 4,
};

enum rw_gps_orbits_format {
	RW_GPS_ORBITS_FMT_XTRA       = 0,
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
#define RW_GPS_MAX_QMI_REQ           128u
#define RW_GPS_XTRA_MAX_PART_BYTES   1024u
#define RW_GPS_MAX_XTRA_QMI_REQ      1088u
#define RW_GPS_MAX_SATS_USED         32u
#define RW_GPS_MAX_SV_ENTRIES        48u
#define RW_GPS_MAX_NMEA_LEN          128u
#define RW_GPS_RO_QUERY_COUNT        5u
#define RW_GPS_EVT_RING_CAP          64u
#define RW_GPS_NMEA_RING_CAP         32u
#define RW_GPS_MAX_READERS           4u         /* per-PID non-stealing /dev/redwood-gps cursors */
#define RW_GPS_XTRA_TIMEOUT_MS       3000ULL    /* watchdog ceiling for stop-and-wait XTRA IND */
#define RW_GPS_DEV_PATH              "/dev/redwood-gps"

/* Pending runtime command bitmask (drained by poll_runtime on QRTR transport) */
#define RW_GPS_CMD_SET_NMEA          (1u << 0)
#define RW_GPS_CMD_SET_OPMODE        (1u << 1)
#define RW_GPS_CMD_START_SESSION     (1u << 2)
#define RW_GPS_CMD_STOP_SESSION      (1u << 3)
#define RW_GPS_CMD_QUERY_VALIDITY    (1u << 4)
#define RW_GPS_CMD_INJECT_UTC        (1u << 5)  /* deferred UTC inject flushed before START */
#define RW_GPS_CMD_INJECT_POS        (1u << 6)  /* deferred coarse pos flushed before START */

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

/* Complete Stage 1 read-only probe + Stage 2 live positioning & assistance state */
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
	uint8_t  ro_supp_mask;                  /* 5-bit support mask of RO queries 0..4 from 0x001E */
	uint8_t  stage2_supp_mask;              /* 6-bit support mask: 3E/4A/35/37/38/39 from 0x001E */
	uint32_t engine_lock;                   /* enum rw_gps_lock_type */
	uint32_t op_mode;                       /* enum rw_gps_op_mode */
	uint32_t nmea_types;                    /* QmiLocNmeaType mask */
	uint32_t orbits_max_file;               /* 0x0036 TLV 0x10 max_file_size */
	uint32_t orbits_max_part;               /* 0x0036 TLV 0x10 max_part_size */

	/* Orbits (XTRA) validity & chunked injection state (0x0037 / 0x0035) */
	uint64_t orbits_valid_start_utc;        /* seconds since 1970-01-01 */
	uint16_t orbits_valid_hours;
	bool     xtra_inflight;
	uint8_t  reserved_xtra;
	uint32_t xtra_total_bytes;
	uint16_t xtra_total_parts;
	uint16_t xtra_last_part_sent;
	uint16_t xtra_parts_acked;
	int16_t  xtra_last_ind_status;          /* -1=none, 0=SUCCESS, >0=QmiLocIndicationStatus */

	/* Assistance & runtime config counters (0x0038 / 0x0039 / 0x003E / 0x004A) */
	uint32_t utc_inject_ok_cnt;
	uint32_t utc_inject_err_cnt;
	uint32_t pos_inject_ok_cnt;
	uint32_t pos_inject_err_cnt;
	uint32_t opmode_set_ok_cnt;
	uint32_t nmea_set_ok_cnt;
	uint16_t next_txn;
	uint16_t reserved_txn;

	/* Deferred runtime command queue drained when transport is bound */
	uint32_t pending_cmd_mask;              /* RW_GPS_CMD_* */
	uint32_t desired_op_mode;
	uint32_t desired_nmea_mask;
	uint32_t desired_min_interval_ms;
	uint8_t  desired_session_id;
	uint8_t  desired_accuracy_level;        /* enum rw_gps_accuracy_level (default HIGH=3) */
	uint8_t  reserved_cfg[2];

	/* Deferred UTC & coarse position assistance (flushed before START when loc_found) */
	uint64_t pending_utc_ms;
	uint32_t pending_utc_unc_ms;
	int32_t  pending_utc_src;
	int64_t  pending_pos_lat_e7;
	int64_t  pending_pos_lon_e7;
	int32_t  pending_pos_hor_unc_mm;
	uint32_t pending_pos_src;
	uint64_t pending_pos_utc_ms;
	uint8_t  pending_pos_conf;
	uint8_t  pending_pos_rel;
	uint16_t reserved_assist_pad;

	/* XTRA inflight watchdog & cold-start TTFF / A-GNSS telemetry */
	uint64_t xtra_sent_ms;
	uint32_t xtra_timeout_cnt;
	uint32_t assist_req_cnt;
	uint32_t fix_session_state;             /* 0=unknown, 1=STARTED, 2=STOPPED (0x002C) */
	uint32_t last_ttff_ms;
	uint64_t stage2_start_ms;
	uint64_t first_fix_ms;
	uint64_t last_valid_fix_ts_abs;
	bool     has_last_valid_fix;
	bool     reg_events_fallback;           /* true if modem rejected extended REG_EVENTS mask -> retry CORE */
	uint16_t last_start_qmi_err;            /* last non-zero QMI error from 0x0022 START_RESP */
	uint16_t last_reg_qmi_err;              /* last non-zero QMI error from 0x0021 REG_EVENTS_RESP */

	/* Stage 2 live positioning telemetry (opt-in only; idle during Stage 1) */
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
	struct rw_gps_pos_report last_valid_pos; /* never clobbered by IN_PROGRESS/TIMEOUT reports */
	struct rw_gps_sv_report  last_sv;
	char     last_nmea[RW_GPS_MAX_NMEA_LEN];
};

/*
 * Stage 2 userspace bridge ABI record (/dev/redwood-gps -> redwood_gnssd / locationd).
 * Fixed 96-byte packed-free aligned structure, pure integer fixed-point, zero FP in kernel.
 */
#define RW_GPS_EVENT_MAGIC              0x52574750u     /* "RWGP" */
#define RW_GPS_EVENT_VERSION            1u
#define RW_GPS_EVENT_TYPE_POSITION      1u
#define RW_GPS_EVENT_TYPE_SV_SUMMARY    2u
#define RW_GPS_EVENT_TYPE_ENGINE_STATE  3u
#define RW_GPS_EVENT_TYPE_ASSIST_REQ    4u              /* valid_mask = RW_GPS_ASSIST_REQ_* */
#define RW_GPS_EVENT_TYPE_SESSION_STATE 5u              /* session_status = 1:STARTED 2:STOPPED */

#define RW_GPS_ASSIST_REQ_TIME          (1u << 0)       /* QMI_LOC 0x0028 */
#define RW_GPS_ASSIST_REQ_ORBITS        (1u << 1)       /* QMI_LOC 0x0029 */
#define RW_GPS_ASSIST_REQ_POSITION      (1u << 2)       /* QMI_LOC 0x002A */

struct redwood_gps_event {
	uint32_t magic;
	uint16_t version;
	uint16_t type;
	uint64_t timestamp_abs;                 /* mach_absolute_time() or host monotonic ns */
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

/* NMEA sentence record returned by RW_GPS_IOC_READ_NMEA */
struct redwood_gps_nmea_record {
	uint64_t timestamp_abs;
	uint16_t len;
	uint16_t flags;                         /* bit 0: checksum verified */
	uint32_t seq;
	char     sentence[RW_GPS_MAX_NMEA_LEN];
};
_Static_assert(sizeof(struct redwood_gps_nmea_record) == 144u, "redwood_gps_nmea_record ABI must be 144 bytes");

/* /dev/redwood-gps ioctl parameter payloads (pure integer fixed-point, zero FP) */
struct redwood_gps_ioctl_start {
	uint8_t  session_id;
	uint8_t  reserved[3];
	uint32_t op_mode;                       /* enum rw_gps_op_mode (0 -> STANDALONE) */
	uint32_t nmea_mask;                     /* QmiLocNmeaType (0 -> RW_GPS_NMEA_DEFAULT_MASK) */
	uint32_t min_interval_ms;               /* clamped to [200, 60000] */
};

struct redwood_gps_ioctl_utc {
	uint64_t utc_time_ms;                   /* ms since 1970-01-01T00:00:00Z */
	uint32_t time_unc_ms;                   /* uncertainty in ms (e.g. 2000) */
	int32_t  time_source;                   /* enum rw_gps_time_source */
};

struct redwood_gps_ioctl_pos {
	int64_t  lat_e7;                        /* WGS-84 latitude * 1e7 deg */
	int64_t  lon_e7;                        /* WGS-84 longitude * 1e7 deg */
	int32_t  hor_unc_mm;                    /* circular uncertainty in mm (>0) */
	uint32_t pos_source;                    /* enum rw_gps_pos_source (e.g. WIFI=3) */
	uint64_t utc_ms;                        /* ms since epoch (0=omit) */
	uint8_t  hor_conf;                      /* confidence 0..99 (default 68) */
	uint8_t  hor_rel;                       /* enum rw_gps_reliability (default MEDIUM=3) */
	uint16_t reserved;
};

struct redwood_gps_ioctl_xtra_part {
	uint32_t total_size;                    /* total XTRA file size in bytes */
	uint16_t total_parts;                   /* total chunks */
	uint16_t part_num;                      /* 1-based chunk index */
	uint16_t data_len;                      /* <= RW_GPS_XTRA_MAX_PART_BYTES (1024) */
	uint16_t format_type;                   /* RW_GPS_ORBITS_FMT_XTRA (0) */
	uint8_t  data[RW_GPS_XTRA_MAX_PART_BYTES];
};

struct redwood_gps_ioctl_status {
	uint32_t transport_bound;
	uint32_t loc_found;
	int32_t  dms_op_mode;
	uint32_t stage2_active;
	uint32_t engine_state;
	uint32_t op_mode;
	uint32_t engine_lock;
	uint32_t nmea_types;
	uint32_t orbits_max_file;
	uint32_t orbits_max_part;
	uint64_t orbits_valid_start_utc;
	uint16_t orbits_valid_hours;
	uint16_t xtra_parts_acked;
	uint32_t xtra_inflight;
	int32_t  xtra_last_ind_status;
	uint32_t pos_fix_cnt;
	uint32_t pos_ind_cnt;
	uint32_t sv_ind_cnt;
	uint32_t nmea_ind_cnt;
	uint32_t utc_inject_ok_cnt;
	uint32_t pos_inject_ok_cnt;
	uint32_t lun5_touched;                  /* MUST ALWAYS BE 0 */
};

#if defined(_IO) && defined(_IOR) && defined(_IOW)
#define RW_GPS_IOC_GET_STATUS           _IOR('G', 1, struct redwood_gps_ioctl_status)
#define RW_GPS_IOC_START                _IOW('G', 2, struct redwood_gps_ioctl_start)
#define RW_GPS_IOC_STOP                 _IO('G', 3)
#define RW_GPS_IOC_INJECT_UTC           _IOW('G', 4, struct redwood_gps_ioctl_utc)
#define RW_GPS_IOC_INJECT_POS           _IOW('G', 5, struct redwood_gps_ioctl_pos)
#define RW_GPS_IOC_INJECT_XTRA_PART     _IOW('G', 6, struct redwood_gps_ioctl_xtra_part)
#define RW_GPS_IOC_READ_NMEA            _IOR('G', 7, struct redwood_gps_nmea_record)
#define RW_GPS_IOC_QUERY_ORBITS_VALID   _IO('G', 8)
#define RW_GPS_IOC_GET_LAST_FIX         _IOR('G', 9, struct redwood_gps_event)
#endif

struct rw_gps_reader_slot {
	bool     active;
	int32_t  pid;
	uint32_t head;
	uint32_t last_use_seq;
};

/* Zero-heap fixed-capacity event & NMEA ring buffers (shared by kernel & host tests) */
struct rw_gps_ring {
	uint32_t evt_head;
	uint32_t evt_tail;
	uint32_t evt_drops;
	uint32_t reader_use_seq;
	struct rw_gps_reader_slot readers[RW_GPS_MAX_READERS];
	struct redwood_gps_event evts[RW_GPS_EVT_RING_CAP];

	uint32_t nmea_head;
	uint32_t nmea_tail;
	uint32_t nmea_seq;
	uint32_t nmea_drops;
	struct redwood_gps_nmea_record nmeas[RW_GPS_NMEA_RING_CAP];
};

/* Decoupled QRTR/QMI transmit callback (provided by MPSS GLINK/QRTR transport) */
typedef int (*rw_gps_tx_fn)(void *ctx, uint32_t src_port, uint32_t dst_node,
    uint32_t dst_port, const uint8_t *qmi_pkt, uint32_t len);

/* ---- Pure-integer bidirectional IEEE-754 codecs (zero FP/NEON instructions) ---- */

bool rw_gps_ieee754_f64_to_e7(uint64_t bits, int64_t *out_e7);
bool rw_gps_ieee754_f32_to_milli(uint32_t bits, int32_t *out_milli);
bool rw_gps_e7_to_ieee754_f64(int64_t deg_e7, uint64_t *out_bits);
bool rw_gps_milli_to_ieee754_f32(int32_t milli, uint32_t *out_bits);
bool rw_gps_nmea_verify_checksum(const char *s, size_t len);

/* ---- QMI_LOC wire-format encoders & decoders ---- */

uint32_t rw_gps_encode_empty_req(uint8_t *out, uint32_t cap, uint16_t txn, uint16_t msg_id);
uint32_t rw_gps_encode_reg_events_req(uint8_t *out, uint32_t cap, uint16_t txn, uint64_t event_mask);
uint32_t rw_gps_encode_start_req(uint8_t *out, uint32_t cap, uint16_t txn, uint8_t session_id,
    uint32_t recurrence, uint32_t intermediate_state, uint32_t min_interval_ms);
uint32_t rw_gps_encode_start_req_ex(uint8_t *out, uint32_t cap, uint16_t txn, uint8_t session_id,
    uint32_t recurrence, uint32_t accuracy_level, uint32_t intermediate_state, uint32_t min_interval_ms);
uint32_t rw_gps_encode_stop_req(uint8_t *out, uint32_t cap, uint16_t txn, uint8_t session_id);
uint32_t rw_gps_encode_set_op_mode_req(uint8_t *out, uint32_t cap, uint16_t txn, uint32_t op_mode);
uint32_t rw_gps_encode_set_nmea_types_req(uint8_t *out, uint32_t cap, uint16_t txn, uint32_t nmea_mask);
uint32_t rw_gps_encode_inject_utc_req(uint8_t *out, uint32_t cap, uint16_t txn,
    uint64_t utc_time_ms, uint32_t time_unc_ms, int32_t time_source);
uint32_t rw_gps_encode_inject_pos_req(uint8_t *out, uint32_t cap, uint16_t txn,
    const struct redwood_gps_ioctl_pos *pos);
uint32_t rw_gps_encode_inject_orbits_req(uint8_t *out, uint32_t cap, uint16_t txn,
    const struct redwood_gps_ioctl_xtra_part *part);

bool rw_gps_parse_qmi_result(const uint8_t *tlvs, uint32_t tlv_len,
    uint16_t *result_out, uint16_t *error_out);
bool rw_gps_parse_ind_status(const uint8_t *tlvs, uint32_t tlv_len, int32_t *status_out);
bool rw_gps_parse_position_ind(const uint8_t *tlvs, uint32_t tlv_len, struct rw_gps_pos_report *out);
bool rw_gps_parse_sv_info_ind(const uint8_t *tlvs, uint32_t tlv_len, struct rw_gps_sv_report *out);
bool rw_gps_parse_nmea_ind(const uint8_t *tlvs, uint32_t tlv_len, char *out, size_t cap, bool *csum_ok);

/* ---- Ring buffer helpers (zero-heap, host-tested) ---- */

void rw_gps_ring_reset(struct rw_gps_ring *r);
void rw_gps_ring_push_event(struct rw_gps_ring *r, const struct redwood_gps_event *ev);
bool rw_gps_ring_pop_event(struct rw_gps_ring *r, struct redwood_gps_event *out);
bool rw_gps_ring_has_event_for_pid(struct rw_gps_ring *r, int32_t pid);
bool rw_gps_ring_pop_event_for_pid(struct rw_gps_ring *r, int32_t pid, struct redwood_gps_event *out);
void rw_gps_ring_release_pid(struct rw_gps_ring *r, int32_t pid);
void rw_gps_ring_push_nmea(struct rw_gps_ring *r, uint64_t ts_abs, const char *sentence, bool csum_ok);
bool rw_gps_ring_pop_nmea(struct rw_gps_ring *r, struct redwood_gps_nmea_record *out);

/* ---- Stateful protocol engine API (used by both kernel & host tests) ---- */

void rw_gps_state_reset(struct rw_gps_probe_state *st);
void rw_gps_state_on_qrtr_server(struct rw_gps_probe_state *st, uint32_t svc,
    uint32_t inst_word, uint32_t node, uint32_t port);
void rw_gps_state_on_dms_op_mode(struct rw_gps_probe_state *st, int32_t op_mode);
uint32_t rw_gps_state_poll_stage1(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn,
    void *tx_ctx, uint64_t now_ms);
uint32_t rw_gps_state_poll_runtime(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn,
    void *tx_ctx, uint64_t now_ms);
bool rw_gps_state_on_qmi_rx(struct rw_gps_probe_state *st, const uint8_t *qmi_pkt,
    uint32_t len, uint64_t now_ms);
bool rw_gps_state_on_qmi_rx_ring(struct rw_gps_probe_state *st, struct rw_gps_ring *ring,
    const uint8_t *qmi_pkt, uint32_t len, uint64_t now_ms, uint64_t ts_abs);
int rw_gps_state_start_stage2(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn,
    void *tx_ctx, uint8_t session_id, uint32_t min_interval_ms);
int rw_gps_state_start_configured(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn,
    void *tx_ctx, const struct redwood_gps_ioctl_start *cfg);
int rw_gps_state_stop_stage2(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn, void *tx_ctx);
int rw_gps_state_inject_utc(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn,
    void *tx_ctx, const struct redwood_gps_ioctl_utc *utc);
int rw_gps_state_inject_pos(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn,
    void *tx_ctx, const struct redwood_gps_ioctl_pos *pos);
int rw_gps_state_inject_xtra_part(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn,
    void *tx_ctx, const struct redwood_gps_ioctl_xtra_part *part,
    uint8_t *scratch_pkt, uint32_t scratch_cap);
int rw_gps_state_query_orbits_validity(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn,
    void *tx_ctx);
void rw_gps_state_fill_status(const struct rw_gps_probe_state *st, struct redwood_gps_ioctl_status *out);
bool rw_gps_state_fill_last_fix(const struct rw_gps_probe_state *st, struct redwood_gps_event *out);
const char *rw_gps_state_verdict(const struct rw_gps_probe_state *st);
size_t rw_gps_format_probe_ex(const struct rw_gps_probe_state *st, const struct rw_gps_ring *ring,
    char *buf, size_t cap);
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
void redwood_gps_poll_runtime(uint64_t now_ms);
void redwood_gps_on_qmi_rx(uint32_t src_node, uint32_t src_port, const uint8_t *qmi_pkt,
    uint32_t len, uint64_t now_ms);
#endif

#endif /* _BSD_DEV_REDWOOD_GPS_H_ */
