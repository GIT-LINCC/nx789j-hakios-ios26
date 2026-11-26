/*
 * redwood_sensors.h -- SM8750 (NX789J) ADSP SSC (Qualcomm Sensing Hub) sensor driver.
 *
 * Wire protocol verified against upstream:
 *   - libqmi data/qmi-service-ssc.json & qmi-enums-ssc.h (QRTR service 400 / SNS_CLIENT_SVC)
 *   - Codeberg DylanVanAssche/libssc (ssc-common.proto, ssc-sensor-suid.proto,
 *     ssc-sensor-{accelerometer,light,proximity,gyroscope,magnetometer}.proto,
 *     libssc-common-private.h, libssc-client.c, libssc-sensor.c)
 *   - Project-SunUEFI docs/devel/hardware/{sensors.md,ssc-vector.md} (SM8750 packed float 1025)
 *
 * Stages:
 *   - Stage 1 (default ON on adsp=1, 0 B cmdline, strictly read-only, zero boot delay):
 *       Enumerates "registry", "accel", "gyro", "ambient_light", "proximity", "mag" via
 *       QMI SNS_CLIENT_REQ (0x0020) SUID_LOOKUP (msg_id=512) + GET_ATTRIBUTES (msg_id=1)
 *       and reports all discovered SUIDs, metadata, sample counts and latest readings through
 *       sysctl hw.nx789j_sensor_stats.
 *   - Stage 2 (opt-in via RW sysctl hw.nx789j_sensor_enable, auto-unsubscribes on panel-off
 *       and shutdown for zero idle power draw):
 *       bit 0 (0x01): Subscribe "accel" (10..25 Hz, hw.nx789j_sensor_accel_hz) + gravity
 *                     4-way orientation hysteresis FSM (Portrait/UpsideDown/LandLeft/LandRight).
 *       bit 1 (0x02): Subscribe "ambient_light" (on-change or low-rate fallback) -> lux telemetry.
 *       bit 2 (0x04): Couple EMA+hysteresis filtered ALS lux to MiniAppleARMBacklight
 *                     (requires bit 1; yields to manual brightness slider).
 *       bit 3 (0x08): Also emit raw accel stream records to /dev/redwood-sensors
 *                     (orientation transitions & ALS updates are emitted whenever subscribed).
 *
 * Dual-compiled: KERNEL (XNU bsd/dev/) and host unit tests (!KERNEL).
 */
#ifndef _BSD_DEV_REDWOOD_SENSORS_H_
#define _BSD_DEV_REDWOOD_SENSORS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ---- QRTR & QMI SSC service constants (libqmi data/qmi-service-ssc.json) ---- */

#define RW_SSC_QRTR_SERVICE             400u            /* 0x0190: SNS_CLIENT_SVC */
#define RW_SSC_QRTR_LOCAL_PORT          0x101u          /* dedicated local QRTR client port */

#define RW_SSC_QMI_HDR_LEN              7u
#define RW_SSC_QMI_TYPE_REQ             0x00u
#define RW_SSC_QMI_TYPE_RESP            0x02u
#define RW_SSC_QMI_TYPE_IND             0x04u

#define RW_SSC_QMI_MSG_CONTROL          0x0020u         /* SNS_CLIENT_REQ / SNS_CLIENT_RESP */
#define RW_SSC_QMI_MSG_REPORT_SMALL     0x0021u         /* SNS_CLIENT_REPORT_IND */
#define RW_SSC_QMI_MSG_REPORT_LARGE     0x0022u         /* SNS_CLIENT_JUMBO_REPORT_IND */

#define RW_SSC_QMI_REPORT_TYPE_SMALL    0x00u           /* QMI_SSC_REPORT_TYPE_SMALL */
#define RW_SSC_QMI_REPORT_TYPE_LARGE    0x01u           /* QMI_SSC_REPORT_TYPE_LARGE */

#define RW_SSC_TLV_REQ_DATA             0x01u           /* u16 len + protobuf bytes */
#define RW_SSC_TLV_REQ_REPORT_TYPE      0x10u           /* u8 QmiSscReportType */

#define RW_SSC_TLV_RESP_RESULT          0x02u           /* u16 result + u16 error */
#define RW_SSC_TLV_RESP_CLIENT_ID       0x10u           /* u64 client_id */
#define RW_SSC_TLV_RESP_SNS_RESULT      0x11u           /* u32 sns_std_error */

#define RW_SSC_TLV_IND_CLIENT_ID        0x01u           /* u64 client_id */
#define RW_SSC_TLV_IND_DATA             0x02u           /* u16 len + protobuf bytes */

/* ---- SSC Protobuf constants (libssc libssc-common-private.h & libssc-client-private.h) ---- */

#define RW_SSC_SUID_LOOKUP_LOW          0xABABABABABABABABULL
#define RW_SSC_SUID_LOOKUP_HIGH         0xABABABABABABABABULL

#define RW_SSC_PROC_APSS                1u              /* SNS_STD_CLIENT_PROCESSOR_APSS */
#define RW_SSC_SUSPEND_WAKEUP           0u              /* SNS_CLIENT_DELIVERY_WAKEUP */
#define RW_SSC_SUSPEND_NO_WAKEUP        1u              /* SNS_CLIENT_DELIVERY_NO_WAKEUP */

#define RW_SSC_MSG_ATTR_REQ             1u              /* SNS_STD_MSGID_SNS_STD_ATTR_REQ */
#define RW_SSC_MSG_DISABLE_REQ          10u             /* SNS_CLIENT_MSGID_SNS_CLIENT_DISABLE_REQ */
#define RW_SSC_MSG_ATTR_EVENT           128u            /* SNS_STD_MSGID_SNS_STD_ATTR_EVENT */
#define RW_SSC_MSG_SUID_REQ             512u            /* SNS_SUID_MSGID_SNS_SUID_REQ */
#define RW_SSC_MSG_ENABLE_CONT          513u            /* SNS_STD_SENSOR_MSGID_SNS_STD_SENSOR_CONFIG */
#define RW_SSC_MSG_ENABLE_ONCHANGE      514u            /* SNS_STD_SENSOR_MSGID_SNS_STD_ON_CHANGE_CONFIG */
#define RW_SSC_MSG_SUID_EVENT           768u            /* SNS_SUID_MSGID_SNS_SUID_EVENT (on SUID_LOOKUP) */
#define RW_SSC_MSG_PHYS_CONFIG_EVENT    768u            /* SNS_STD_SENSOR_MSGID_SNS_STD_SENSOR_PHYSICAL_CONFIG_EVENT */
#define RW_SSC_MSG_PROX_EVENT           769u            /* SNS_PROXIMITY_MSGID_SNS_PROXIMITY_EVENT */
#define RW_SSC_MSG_STD_EVENT            1025u           /* SNS_STD_SENSOR_MSGID_SNS_STD_SENSOR_EVENT */

#define RW_SSC_ATTR_NAME                0u
#define RW_SSC_ATTR_VENDOR              1u
#define RW_SSC_ATTR_TYPE                2u
#define RW_SSC_ATTR_AVAILABLE           3u
#define RW_SSC_ATTR_SAMPLE_RATE         6u
#define RW_SSC_ATTR_STREAM_TYPE         16u
#define RW_SSC_ATTR_MOUNT_MATRIX        20u

#define RW_SSC_STREAM_CONTINUOUS        0u
#define RW_SSC_STREAM_ON_CHANGE         1u

/* Fixed stack/buffer limits (zero dynamic heap allocations) */
#define RW_SSC_MAX_REQ_PB               256u
#define RW_SSC_MAX_QMI_REQ              320u
#define RW_SSC_MAX_IND_EVENTS           64u
#define RW_SSC_MAX_SUIDS_PER_EVENT      8u
#define RW_SSC_MAX_STD_FLOATS           8u
#define RW_SSC_MAX_ATTR_RATES           8u

/* Stage 2 enable bitmask (sysctl hw.nx789j_sensor_enable) */
#define RW_SENSOR_EN_ACCEL              (1u << 0)       /* subscribe "accel" + orientation FSM */
#define RW_SENSOR_EN_ALS                (1u << 1)       /* subscribe "ambient_light" lux telemetry */
#define RW_SENSOR_EN_AUTO_BL            (1u << 2)       /* couple ALS -> MiniAppleARMBacklight (requires EN_ALS) */
#define RW_SENSOR_EN_RAW_ACCEL_DEV      (1u << 3)       /* also push raw accel stream to /dev/redwood-sensors */
#define RW_SENSOR_EN_MASK               0x0Fu

#define RW_SENSOR_ACCEL_HZ_MIN          10u
#define RW_SENSOR_ACCEL_HZ_MAX          25u
#define RW_SENSOR_ACCEL_HZ_DEFAULT      20u

/* ---- Sensor kinds ---- */

enum rw_sensor_kind {
	RW_SENSOR_ACCEL = 0,
	RW_SENSOR_GYRO  = 1,
	RW_SENSOR_ALS   = 2,
	RW_SENSOR_PROX  = 3,
	RW_SENSOR_MAG   = 4,
	RW_SENSOR_COUNT = 5,
};

/* ---- Device orientation enum (matches Apple UIDeviceOrientation 0..4) ---- */

enum rw_device_orientation {
	RW_ORIENT_UNKNOWN              = 0,
	RW_ORIENT_PORTRAIT             = 1,     /* UIDeviceOrientationPortrait (+Y up) */
	RW_ORIENT_PORTRAIT_UPSIDE_DOWN = 2,     /* UIDeviceOrientationPortraitUpsideDown (-Y up) */
	RW_ORIENT_LANDSCAPE_LEFT       = 3,     /* UIDeviceOrientationLandscapeLeft (+X up, top on left) */
	RW_ORIENT_LANDSCAPE_RIGHT      = 4,     /* UIDeviceOrientationLandscapeRight (-X up, top on right) */
};

/*
 * /dev/redwood-sensors: blocking character device ABI for iOS 26 userland HID bridge.
 *
 * Integration path into iOS 26 backboardd (libredwood26.dylib, matching inject.c):
 *   1. Create virtual HID services via IOHIDVirtualServiceClientCreateWithCallbacks():
 *      - Orientation / Accelerometer service:
 *          PrimaryUsagePage = 0xFF00 (kHIDPage_AppleVendor)
 *          PrimaryUsage     = 0x0003 (Accelerometer) / 0x0009 (DeviceOrientation)
 *          Built-In         = true
 *      - Optional ALS service (for future native CoreBrightness intake):
 *          PrimaryUsagePage = 0xFF00 (kHIDPage_AppleVendor)
 *          PrimaryUsage     = 0x0004 (ALS)
 *          Built-In         = true
 *   2. Read fixed-size struct redwood_sensor_event records from /dev/redwood-sensors:
 *      - REDWOOD_SENSOR_EVT_ORIENTATION:
 *          flags & 0xFF = enum rw_device_orientation (1..4 == UIDeviceOrientation)
 *          v0/v1/v2     = gravity (ax, ay, az) in mg
 *          Dispatch IOHIDEventCreateOrientationEvent(kCFAllocatorDefault, timestamp_abs,
 *              (double)orient, 0.0, 0.0, 0) (or set orientation integer field & dispatch via
 *              IOHIDVirtualServiceClientDispatchEvent).
 *      - REDWOOD_SENSOR_EVT_ACCEL (when RW_SENSOR_EN_RAW_ACCEL_DEV is set):
 *          v0/v1/v2     = accel (ax, ay, az) in mg (divide by 1000.0 for g)
 *          flags & 0xFF = accuracy (0..3)
 *          Dispatch IOHIDEventCreateAccelerometerEvent(kCFAllocatorDefault, timestamp_abs,
 *              v0 / 1000.0, v1 / 1000.0, v2 / 1000.0, 0).
 *      - REDWOOD_SENSOR_EVT_ALS:
 *          v0           = illuminance in milli-lux (divide by 1000.0 for lux)
 *          flags & 0xFF = accuracy (0..3)
 *          Dispatch IOHIDEventCreateAmbientLightSensorEvent(kCFAllocatorDefault, timestamp_abs,
 *              v0 / 1000.0, 0).
 */
#define REDWOOD_SENSORS_DEVICE          "/dev/redwood-sensors"

#define REDWOOD_SENSOR_EVT_ORIENTATION  1u
#define REDWOOD_SENSOR_EVT_ACCEL        2u
#define REDWOOD_SENSOR_EVT_ALS          3u
#define REDWOOD_SENSOR_EVT_PROX         4u

struct redwood_sensor_event {
	uint64_t timestamp_abs;                 /* mach_absolute_time() when event was queued */
	uint32_t type;                          /* REDWOOD_SENSOR_EVT_* */
	uint32_t flags;                         /* ORIENTATION: enum 1..4; ACCEL/ALS: accuracy; PROX: near | (acc<<8) */
	int32_t  v0;                            /* accel/orient: ax_mg; ALS: lux_milli; PROX: distance */
	int32_t  v1;                            /* accel/orient: ay_mg */
	int32_t  v2;                            /* accel/orient: az_mg */
};

/* ---- Decoded QMI & Protobuf structures (fixed size, zero heap) ---- */

struct rw_ssc_suid {
	uint64_t low;
	uint64_t high;
};

struct rw_ssc_qmi_resp {
	uint16_t txn_id;
	uint16_t msg_id;
	uint16_t result;                        /* 0 = QMI_RESULT_SUCCESS */
	uint16_t error;
	bool     has_client_id;
	uint64_t client_id;
	bool     has_sns_result;
	uint32_t sns_result;
};

struct rw_ssc_qmi_ind {
	uint16_t       txn_id;
	uint16_t       msg_id;                  /* 0x0021 (small) or 0x0022 (large) */
	bool           has_client_id;
	uint64_t       client_id;
	const uint8_t *pb_data;                 /* points inside caller's packet buffer */
	uint16_t       pb_len;
};

struct rw_ssc_suid_event {
	char               data_type[32];
	uint32_t           suid_count;
	struct rw_ssc_suid suids[RW_SSC_MAX_SUIDS_PER_EVENT];
};

struct rw_ssc_attr_info {
	char     name[40];
	char     vendor[32];
	bool     has_available;
	bool     available;
	bool     has_stream_type;
	uint32_t stream_type;                   /* RW_SSC_STREAM_CONTINUOUS or ON_CHANGE */
	uint32_t rate_count;
	uint32_t rates_milli_hz[RW_SSC_MAX_ATTR_RATES];
	bool     has_mount_matrix;
	int32_t  mount_q16[9];                  /* 3x3 Q16.16 fixed-point (65536 = 1.0) */
};

struct rw_ssc_std_event {
	uint32_t count;                         /* number of decoded floats (<= RW_SSC_MAX_STD_FLOATS) */
	uint32_t total_count;                   /* total floats seen on wire */
	uint32_t raw_f32[RW_SSC_MAX_STD_FLOATS];
	int64_t  val_milli[RW_SSC_MAX_STD_FLOATS];
	bool     val_valid[RW_SSC_MAX_STD_FLOATS];
	bool     has_accuracy;
	int32_t  accuracy;
};

struct rw_ssc_prox_event {
	int32_t near;                           /* 0 = FAR, 1 = NEAR */
	int32_t distance;
	int32_t accuracy;
	bool    has_near;
};

typedef void (*rw_ssc_event_cb_t)(void *ctx, struct rw_ssc_suid suid, uint32_t msg_id,
    uint64_t timestamp, const uint8_t *payload, size_t payload_len);

/* ---- Orientation Hysteresis FSM & ALS Filter state ---- */

struct rw_orient_fsm {
	uint32_t current;                       /* enum rw_device_orientation */
	uint32_t pending;                       /* candidate orientation awaiting debounce */
	uint32_t pending_samples;
	uint64_t pending_since_ms;
	uint32_t transitions;
	uint32_t rejected_mag;
	uint32_t rejected_flat;
};

struct rw_als_filter {
	bool     initialized;
	uint32_t smooth_lux_milli;
	uint32_t last_applied_lux_milli;
	uint32_t last_applied_millinits;
	uint64_t last_apply_ms;
	uint32_t apply_count;
};

/* ---- Pure-C protocol, math & state-machine API (tested on host & linked in kernel) ---- */

bool     rw_f32_bits_to_milli(uint32_t bits, int64_t *out_milli);
uint32_t rw_milli_to_f32_bits(uint32_t milli_pos);

int  rw_ssc_qmi_encode_req(uint16_t txn_id, const uint8_t *pb, uint16_t pb_len,
         uint8_t report_type, uint8_t *out, size_t cap);
bool rw_ssc_qmi_decode_resp(const uint8_t *pkt, size_t len, struct rw_ssc_qmi_resp *out);
bool rw_ssc_qmi_decode_ind(const uint8_t *pkt, size_t len, struct rw_ssc_qmi_ind *out);

int  rw_ssc_pb_encode_suid_req(const char *data_type, bool register_updates, bool default_only,
         uint8_t *out, size_t cap);
int  rw_ssc_pb_encode_attr_req(struct rw_ssc_suid suid, uint8_t *out, size_t cap);
int  rw_ssc_pb_encode_enable_continuous(struct rw_ssc_suid suid, uint32_t rate_milli_hz,
         uint8_t *out, size_t cap);
int  rw_ssc_pb_encode_enable_onchange(struct rw_ssc_suid suid, uint8_t *out, size_t cap);
int  rw_ssc_pb_encode_disable(struct rw_ssc_suid suid, uint8_t *out, size_t cap);

int  rw_ssc_pb_decode_event_msg(const uint8_t *pb, size_t pb_len, rw_ssc_event_cb_t cb, void *ctx);
bool rw_ssc_pb_decode_suid_event(const uint8_t *payload, size_t len, struct rw_ssc_suid_event *out);
bool rw_ssc_pb_decode_attr_event(const uint8_t *payload, size_t len, struct rw_ssc_attr_info *out);
bool rw_ssc_pb_decode_std_sensor_event(const uint8_t *payload, size_t len, struct rw_ssc_std_event *out);
bool rw_ssc_pb_decode_prox_event(const uint8_t *payload, size_t len, struct rw_ssc_prox_event *out);

void rw_ssc_mount_matrix_identity(int32_t mat_q16[9]);
void rw_ssc_apply_mount_matrix_mg(const int32_t mat_q16[9],
         int32_t x_mps2_milli, int32_t y_mps2_milli, int32_t z_mps2_milli,
         int32_t *ox_mg, int32_t *oy_mg, int32_t *oz_mg);
uint32_t rw_ssc_pick_accel_rate_milli_hz(const struct rw_ssc_attr_info *attr, uint32_t target_hz);

void rw_orient_fsm_init(struct rw_orient_fsm *fsm);
bool rw_orient_fsm_update(struct rw_orient_fsm *fsm, int32_t ax_mg, int32_t ay_mg, int32_t az_mg,
         uint64_t now_ms, uint32_t *new_orient_out);
const char *rw_orient_name(uint32_t orient);

void     rw_als_filter_init(struct rw_als_filter *f);
uint32_t rw_sensors_lux_to_millinits(uint32_t lux_milli);
bool     rw_als_filter_update(struct rw_als_filter *f, uint32_t lux_milli, uint64_t now_ms,
             uint32_t *millinits_out);

#ifdef KERNEL
/* ---- Kernel lifecycle hooks (called by bsd/dev/redwood_adsp.c) ---- */
typedef void (*redwood_adsp_qrtr_rx_t)(uint32_t from_node, uint32_t from_port, uint32_t to_port,
    const uint8_t *data, uint32_t length);

extern bool redwood_adsp_qrtr_find(uint32_t service, uint32_t *node_out, uint32_t *port_out);
extern int  redwood_adsp_qrtr_send(uint32_t from_port, uint32_t to_node, uint32_t to_port,
    const void *data, uint32_t length);
extern int  redwood_adsp_qrtr_del_client(uint32_t local_port);
extern void redwood_adsp_qrtr_set_rx(uint32_t local_port, redwood_adsp_qrtr_rx_t cb);

void redwood_sensors_adsp_up(void);
void redwood_sensors_adsp_down(void);
void redwood_sensors_quiesce(void);
void redwood_sensors_service_event(bool arrived, uint32_t node, uint32_t port);
#endif

#endif /* _BSD_DEV_REDWOOD_SENSORS_H_ */
