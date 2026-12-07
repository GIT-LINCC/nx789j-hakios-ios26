/*
 * redwood_bt.h -- NX789J (SM8750) QCC2072 / WCN7851 Bluetooth Stage 2 + Stage 3 driver
 *
 * Stage 1 (boot safety, 0 B cmdline cost, ZERO hardware writes in redwood_bt_init):
 *   - Registers hw.nx789j_bt_ctl (RW int) and hw.nx789j_bt_stats (RO string),
 *     plus software-only Stage 3 plumbing (/dev/cu.bluetooth, /dev/uart.bluetooth,
 *     IOKit "bluetooth" via RedwoodBTStart, Skywalk kpipe nexus via hakios_btsk_start,
 *     and PF_SYSTEM kernel control "com.apple.uart.sk.bluetooth").
 *   - Read-only boot survey remains in redwood_rtc.c (hw.nx789j_bt_probe).
 *   - Escape hatch: boot-arg nx789j_bt=0 disables automatic Stage 3 bring-up.
 *
 * Stage 2 (QCC2072 hardware bring-up, auto-started after Wi-Fi stage >= 6 or via ctl=1):
 *   - Power-on BT_EN (PM8550VE@5 GPIO3, PPID 0x58a) under redwood_spmi_lock()
 *     while preserving DIG_VIN_CTL (0x41=0x02) and NEVER touching s7i or any of
 *     the 7 shared Wi-Fi/BT power rails.
 *   - Configure TLMM gpio24..27 (4-wire HSUART0) and GCC wrap2_s6 + GENI se14@0x898000
 *     at 115200 8N1 with hardware RTS/CTS flow control.
 *   - Issue QCA EDL_PATCH_VER_REQ (0xFC00/0x19); on Peach/Ganges silicon
 *     (soc=0x40210200, rom=0x0200, prod=0x21), switch UART to 3.2 Mbps via
 *     PERI generic set-baud (0x31 00 f1 ff 02 02 <baud>) with automatic clean
 *     BT_EN-only 115200 bps fallback; on non-Peach silicon use 0xFC48 with
 *     automatic 115200 fallback.
 *   - Stream matched rampatch (gngbtfw*.tlv / gngbtfw*.mbn) + board NVM
 *     (gngbtnv*.bXX / .bin) directly from LUN 4 /dev/rufs_bluetooth_b /image/
 *     (0 B ramdisk overhead), disable SoC logging, issue HCI_RESET +
 *     EDL_GET_BUILD_INFO + HCI_Read_Local_Version_Info + HCI_Read_BD_ADDR
 *     (deriving & programming a deterministic unicast MAC via QCA 0xFC14 only if
 *     the chip reports a placeholder address).
 *   - Clean power-down (hw.nx789j_bt_ctl=0) & orderly/panic shutdown hooks
 *     (redwood_bt_stop / redwood_bt_quiesce) lower ONLY BT_EN, never s7i.
 *
 * Stage 3 (iOS 26 23G90 bluetoothd integration):
 *   - Publishes real BD_ADDR via RedwoodBTSetAddress() so bluetoothd passes
 *     FindLocalMacAddress, runs /redwood/bin/bluetool (com.apple.BlueTool XPC
 *     returning result=0, manufacturer=15), and opens com.apple.uart.sk.bluetooth
 *     -> Skywalk kpipe H4 rings (hakios_dada_btsk.c -> redwood_bt_sk_put/take).
 *   - Intercepts Broadcom/Apple OGF 0x3f VSCs (16 B Command Complete echoing
 *     param[0] + 8 zero bytes), 0x0c5a (8 B CC), and {0x0c5b, 0x2074, 0x207d,
 *     0x2031, 0x2024, 0x204a} (7 B status=0 CC), and patches Read Local Supported
 *     Commands (0x1002) octet 18 |= 0x0c across arbitrary RX stream chunk splits.
 *   - Adaptive-sleep bt-uart-pump drains SE14 RX FIFO under g_bt_lock -> g_h4_lock
 *     and wakes Skywalk RX rings immediately via hakios_btsk_kick().
 */
#ifndef _BSD_DEV_REDWOOD_BT_H_
#define _BSD_DEV_REDWOOD_BT_H_

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/* ---- Hardware addresses & identities verified on NX789J (trial-108/111 + stock DTS) ---- */

#define REDWOOD_BT_ARB_CORE_PHYS        0x0c400000UL
#define REDWOOD_BT_ARB_CORE_SIZE        0x3000UL
#define REDWOOD_BT_ARB_CNFG_PHYS        0x0c42d000UL
#define REDWOOD_BT_ARB_CNFG_SIZE        0x4000UL
#define REDWOOD_BT_ARB_OBSERVER_PHYS    0x0c440000UL
#define REDWOOD_BT_ARB_OBSERVER_SIZE    0x8000UL
#define REDWOOD_BT_ARB_CHNLS_PHYS       0x0c500000UL
#define REDWOOD_BT_ARB_CHNL_STRIDE      0x1000UL
#define REDWOOD_BT_ARB_SYSTEM           0u

#define REDWOOD_BT_PPID_BT_EN           0x58au  /* PM8550VE@5 GPIO3 (a=629, o=0, r41=0x02) */
#define REDWOOD_BT_PPID_BT_FMD          0x58du  /* PM8550VE@5 GPIO6 (read-only) */
#define REDWOOD_BT_PPID_FLASH_FORBIDDEN 0x1eeu  /* PM8550@1 flash LED -- NEVER touch */
#define REDWOOD_BT_PPID_RTC_FORBIDDEN   0x061u  /* PMK8550@0 RTC -- NEVER touch */
#define REDWOOD_BT_PPID_SDAM_FORBIDDEN  0x071u  /* PMK8550@0 SDAM -- NEVER touch */

#define REDWOOD_BT_PMIC_GPIO_TYPE       0x10u
#define REDWOOD_BT_PMIC_GPIO_SUB_MIN    0x10u
#define REDWOOD_BT_PMIC_GPIO_SUB_MAX    0x13u
#define REDWOOD_BT_PMIC_REG_MODE        0x40u
#define REDWOOD_BT_PMIC_REG_VIN_RO      0x41u   /* READ-ONLY: preserve 0x02 on NX789J! */
#define REDWOOD_BT_PMIC_REG_PULL        0x42u
#define REDWOOD_BT_PMIC_REG_OUT_SRC     0x44u
#define REDWOOD_BT_PMIC_REG_ENABLE      0x46u

#define REDWOOD_BT_TLMM_PHYS            0x0f100000UL
#define REDWOOD_BT_TLMM_SIZE            0x102000UL
#define REDWOOD_BT_GPIO_SW_CTRL         18u     /* READ-ONLY (shared with Wi-Fi CNSS) */
#define REDWOOD_BT_GPIO_CTS             24u     /* qup2_se6_l0 (func 1) */
#define REDWOOD_BT_GPIO_RFR             25u     /* qup2_se6_l1 (func 1) */
#define REDWOOD_BT_GPIO_TX              26u     /* qup2_se6_l2 (func 1) */
#define REDWOOD_BT_GPIO_RX              27u     /* qup2_se6_l3 (func 1) */

#define REDWOOD_BT_GCC_PHYS             0x00100000UL
#define REDWOOD_BT_GCC_SIZE             0x60000UL
#define REDWOOD_BT_GCC_QUP2_S6_CBCR     0x1e76cUL
#define REDWOOD_BT_GCC_QUP2_S6_RCG      0x1e77cUL
#define REDWOOD_BT_GCC_QUP2_M_AHB_CBCR  0x23298UL
#define REDWOOD_BT_GCC_QUP2_S_AHB_CBCR  0x2329cUL
#define REDWOOD_BT_GCC_QUP2_CORE_CBCR   0x232a0UL
#define REDWOOD_BT_GCC_QUP_VOTE         0x52010UL

#define REDWOOD_BT_SE14_PHYS            0x00898000UL
#define REDWOOD_BT_SE14_SIZE            0x4000UL

/* ---- QCA HCI / EDL protocol constants (aligned with Linux btqca.h / hci_qca.c) ---- */

#define QCA_HCI_PKT_CMD                 0x01u
#define QCA_HCI_PKT_ACL                 0x02u
#define QCA_HCI_PKT_SCO                 0x03u
#define QCA_HCI_PKT_EVT                 0x04u
#define QCA_HCI_PKT_ISO                 0x05u

/* QCA Peach/Ganges PERI subsystem UART packets (Linux/SunUEFI QCA_WCN7861) */
#define QCA_PERI_PKT_CMD                0x31u
#define QCA_PERI_PKT_EVT                0x34u
#define QCA_PERI_OP_GENERIC             0xfff1u
#define QCA_PERI_SUB_SET_BAUD           0x02u

#define QCA_HCI_EVT_INQ_COMPLETE        0x01u
#define QCA_HCI_EVT_INQ_RESULT          0x02u
#define QCA_HCI_EVT_CONN_COMPLETE       0x03u
#define QCA_HCI_EVT_DISCONN_COMPLETE    0x05u
#define QCA_HCI_EVT_CMD_COMPLETE        0x0eu
#define QCA_HCI_EVT_CMD_STATUS          0x0fu
#define QCA_HCI_EVT_HW_ERROR            0x10u
#define QCA_HCI_EVT_INQ_RSSI            0x22u
#define QCA_HCI_EVT_SYNC_CONN_COMPLETE  0x2cu
#define QCA_HCI_EVT_EXT_INQ_RESULT      0x2fu
#define QCA_HCI_EVT_LE_META             0x3eu
#define QCA_HCI_EVT_VENDOR              0xffu

#define QCA_HCI_LE_SUB_CONN_COMPLETE    0x01u
#define QCA_HCI_LE_SUB_ADV_REPORT       0x02u
#define QCA_HCI_LE_SUB_ENH_CONN_COMP    0x0au
#define QCA_HCI_LE_SUB_EXT_ADV_REPORT   0x0du
#define QCA_HCI_LE_SUB_CIS_ESTABLISHED  0x19u

#define QCA_IBS_SLEEP_IND               0xfeu
#define QCA_IBS_WAKE_IND                0xfdu
#define QCA_IBS_WAKE_ACK                0xfcu

#define QCA_HCI_OP_INQUIRY              0x0401u
#define QCA_HCI_OP_INQUIRY_CANCEL       0x0402u
#define QCA_HCI_OP_CREATE_CONN          0x0405u
#define QCA_HCI_OP_DISCONNECT           0x0406u
#define QCA_HCI_OP_SETUP_SYNC_CONN      0x0428u
#define QCA_HCI_OP_ACCEPT_SYNC_CONN     0x0429u
#define QCA_HCI_OP_ENH_SETUP_SYNC       0x043du
#define QCA_HCI_OP_ENH_ACCEPT_SYNC      0x043eu
#define QCA_HCI_OP_SNIFF_MODE           0x0803u
#define QCA_HCI_OP_WR_LINK_POLICY       0x080du
#define QCA_HCI_OP_WR_DEF_LINK_POLICY   0x080fu
#define QCA_HCI_OP_SET_EVENT_MASK       0x0c01u
#define QCA_HCI_OP_RESET                0x0c03u
#define QCA_HCI_OP_WRITE_LOCAL_NAME     0x0c13u
#define QCA_HCI_OP_WRITE_SCAN_ENABLE    0x0c1au
#define QCA_HCI_OP_WR_CLASS_OF_DEV      0x0c24u
#define QCA_HCI_OP_WR_SCO_FLOW_CTL      0x0c2fu
#define QCA_HCI_OP_WRITE_INQ_MODE       0x0c45u
#define QCA_HCI_OP_RD_DEF_ERR_DATA_RPT  0x0c5au
#define QCA_HCI_OP_WR_DEF_ERR_DATA_RPT  0x0c5bu
#define QCA_HCI_OP_READ_LOCAL_VER       0x1001u
#define QCA_HCI_OP_READ_LOCAL_CMDS      0x1002u
#define QCA_HCI_OP_READ_BD_ADDR         0x1009u
#define QCA_HCI_OP_LE_SET_SCAN_PARAM    0x200bu
#define QCA_HCI_OP_LE_SET_SCAN_ENABLE   0x200cu
#define QCA_HCI_OP_LE_CREATE_CONN       0x200du
#define QCA_HCI_OP_LE_SET_EXT_SCAN_PRM  0x2041u
#define QCA_HCI_OP_LE_SET_EXT_SCAN_ENA  0x2042u
#define QCA_HCI_OP_LE_EXT_CREATE_CONN   0x2043u
#define QCA_HCI_OP_LE_RD_PER_ADV_SZ     0x204au
#define QCA_HCI_OP_LE_CREATE_CIS        0x2064u

#define QCA_EDL_PATCH_CMD_OPCODE        0xfc00u
#define QCA_PRE_SHUTDOWN_CMD_OPCODE     0xfc08u
#define QCA_WRITE_BD_ADDR_OPCODE        0xfc14u
#define QCA_DISABLE_LOGGING_OPCODE      0xfc17u
#define QCA_SET_BAUDRATE_OPCODE         0xfc48u

#define QCA_EDL_PATCH_VER_REQ_CMD       0x19u
#define QCA_EDL_PATCH_TLV_REQ_CMD       0x1eu
#define QCA_EDL_GET_BUILD_INFO_CMD      0x20u
#define QCA_EDL_GET_BID_REQ_CMD         0x23u
#define QCA_EDL_PATCH_CONFIG_CMD        0x28u
#define QCA_DISABLE_LOGGING_SUB_OP      0x14u

#define QCA_EDL_CMD_REQ_RES_EVT         0x00u
#define QCA_MAX_TLV_SEG_SIZE            243u

#define QCA_TLV_TYPE_PATCH              1u
#define QCA_TLV_TYPE_NVM                2u
#define QCA_ELF_TYPE_PATCH              3u
#define QCA_TLV_TYPE_NVM_WRAP           4u

#define QCA_SKIP_EVT_NONE               0u
#define QCA_SKIP_EVT_VSE                1u
#define QCA_SKIP_EVT_CC                 2u
#define QCA_SKIP_EVT_VSE_CC             3u

#define QCA_EDL_TAG_ID_BD_ADDR          2u
#define QCA_EDL_TAG_ID_HCI              17u
#define QCA_EDL_TAG_ID_DEEP_SLEEP       27u
#define QCA_EDL_TAG_ID_RF_CFG           85u
#define QCA_EDL_TAG_ID_ELNA_ANT         86u
#define QCA_EDL_TAG_ID_RFFE_CTL         222u
#define QCA_EDL_TAG_ID_RFFE_SEQ         267u

/*
 * Production SM8750 QCC2072/WCN7851 (Peach/Ganges 2.0) consensus board NVM ext:
 * Verified on NX789J /dev/rufs_bluetooth_b /image/: 18/21 gngbtnv20.bXX files
 * (b11, b24..b2c, b2f..b33, b3a..b3d) AND brhbtnv20.bin share the identical
 * production smartphone RF/eLNA/RFFE configuration (Tag 86=03 01...,
 * Tag 222[44]=0x01, Tag 267=440a 8523 8635...), whereas gngbtnv20.bin alone
 * is a QRD eval-board outlier (Tag 222[44]=0x00, Tag 86=01 02..., Tag 267=42af...)
 * that attenuates RX/TX by ~35-45 dB when OTP board_id reads 0x0000.
 */
#define REDWOOD_BT_PEACH_PROD_NVM_EXT   "b24"

#define QCA_BAUDRATE_115200             0x00u
#define QCA_BAUDRATE_921600             0x0au
#define QCA_BAUDRATE_2000000            0x0du
#define QCA_BAUDRATE_3000000            0x0eu
#define QCA_BAUDRATE_3200000            0x11u

/* ---- Sysctl hw.nx789j_bt_ctl modes & driver state ---- */

enum redwood_bt_ctl_mode {
	REDWOOD_BT_CTL_OFF          = 0,  /* Clean power-down (BT_EN LOW only, zero s7i touch) */
	REDWOOD_BT_CTL_UP_FAST      = 1,  /* Stage 2+3 bring-up (Peach skips 0xFC48; non-Peach 3.2M+fallback) */
	REDWOOD_BT_CTL_UP_115200    = 2,  /* Stage 2+3 bring-up staying at 115200 bps */
	REDWOOD_BT_CTL_UP_AND_SCAN  = 3,  /* Stage 2 bring-up + 3 s kernel LE scan + Stage 3 handoff */
	REDWOOD_BT_CTL_RO_REFRESH   = 4,  /* Read-only hardware/FAT snapshot refresh (0 writes) */
	REDWOOD_BT_CTL_FORCE_3200K  = 5,  /* Diagnostic: force 3.2 Mbps 0xFC48 probe even on Peach */
};

enum redwood_bt_state {
	REDWOOD_BT_STATE_IDLE       = 0,  /* Boot Stage 1: zero hardware writes */
	REDWOOD_BT_STATE_PROBING    = 1,  /* Stage 2 worker thread running */
	REDWOOD_BT_STATE_READY      = 2,  /* Firmware downloaded & HCI verified (Stage 3 serving) */
	REDWOOD_BT_STATE_OFF        = 3,  /* Cleanly powered down */
	REDWOOD_BT_STATE_ERROR      = 4,  /* Stage 2 failed (see err & phase in stats) */
};

struct redwood_bt_uart_clk_cfg {
	uint32_t baud;
	uint32_t src_hz;
	uint32_t oversampling;
	uint32_t divider;
	uint8_t  src_sel;       /* gcc_parent_map_5: 0=TCXO, 1=GPLL0_MAIN, 6=GPLL0_EVEN */
	uint8_t  pre_div;       /* 1 -> hid_div=1 */
	uint16_t m;
	uint16_t n;
	uint16_t d;
	uint8_t  qca_baud_code; /* QCA_BAUDRATE_* */
};

struct redwood_bt_edl_version {
	uint32_t product_id;
	uint16_t patch_ver;
	uint16_t rom_ver;
	uint32_t soc_id;
	uint32_t soc_ver;
	uint8_t  rom_ver_byte;
	bool     peach_no_fc48;
};

struct redwood_bt_hci_local_ver {
	uint8_t  hci_ver;
	uint16_t hci_rev;
	uint8_t  lmp_ver;
	uint16_t manufacturer;
	uint16_t lmp_subver;
};

struct redwood_bt_nvm_info {
	uint32_t total_tags;
	bool     patched_hci_tag;
	bool     patched_ds_tag;
	bool     patched_bdaddr_tag;
	bool     has_bdaddr_tag;
	bool     has_tag86;
	bool     has_tag222;
	bool     has_tag267;
	uint8_t  nvm_bdaddr_le[6];
	uint8_t  old_hci_flags;
	uint8_t  new_hci_flags;
	uint8_t  old_hci_baud;
	uint8_t  new_hci_baud;
	uint8_t  old_ds_flags;
	uint8_t  new_ds_flags;
	uint8_t  tag86_b0;
	uint8_t  tag86_b1;
	uint8_t  tag222_en;
	uint16_t tag267_len;
	uint16_t tag267_op0;
};

#define REDWOOD_BT_H4_MAX_FRAME         2060u

/*
 * Stage 3 UART -> H4 frame assembler (protected by g_h4_lock):
 * Buffers partial UART RX bytes (supporting full A2DP/HID ACL up to 2055 B
 * and 115200..3.2 Mbps links) and commits ONLY complete H4 packets into
 * g_h4_ring[], preventing synchronous synthetic VSC replies
 * (bt_h4_push_synthetic) from ever splicing into the middle of an in-flight chip frame.
 */
struct redwood_bt_h4_rx_asm {
	uint8_t  buf[REDWOOD_BT_H4_MAX_FRAME];
	uint16_t have;
	uint16_t expect;        /* 0 while idle or waiting for length header */
	uint8_t  hdr_len;       /* 3=EVT, 4=SCO, 5=ACL/ISO */
	uint32_t frames_ok;     /* complete H4 frames committed atomically */
	uint32_t ibs_dropped;   /* QCA 0xFC/0xFD/0xFE dropped between frames */
	uint32_t resync_drops;  /* unexpected non-H4 bytes or oversized frames dropped */
};

/*
 * Stateful H4 TX framer (protected by g_h4_lock):
 * Tracks exact boundaries of all 4 TX H4 packet types (0x01 CMD, 0x02 ACL,
 * 0x03 SCO, 0x05 ISO) so coalesced [ACL][VSC] writes still intercept the VSC
 * while multi-chunk split A2DP/HID ACL payloads starting with 0x01 are NEVER
 * falsely intercepted as HCI commands.
 */
struct redwood_bt_h4_tx_state {
	uint32_t rem_bytes;     /* remaining continuation bytes of active split frame */
	uint8_t  rem_type;      /* active continuation H4 packet type */
	uint8_t  a2dp_codec;    /* REDWOOD_BT_A2DP_CODEC_* last detected on TX ACL */
	uint8_t  hdr_buf[5];    /* buffered partial H4 header across split TX writes */
	uint8_t  hdr_got;       /* partial header bytes buffered in hdr_buf (0..4) */
	uint8_t  hdr_need;      /* total header bytes required (4=CMD/SCO, 5=ACL/ISO) */
	uint8_t  has_a2dp_handle; /* 1 when a2dp_acl_handle tracks active A2DP ACL handle */
	uint16_t a2dp_acl_handle; /* 12-bit HCI ACL handle carrying A2DP media */
	uint32_t acl_pkts;      /* TX ACL packets (A2DP/HID/L2CAP/SDP) */
	uint32_t acl_bytes;     /* TX ACL bytes */
	uint32_t a2dp_pkts;     /* TX ACL packets carrying A2DP RTP media (SBC/AAC) */
	uint32_t sco_pkts;      /* TX SCO/eSCO packets (HFP voice) */
	uint32_t sco_bytes;     /* TX SCO/eSCO bytes */
	uint32_t iso_pkts;      /* TX ISO packets (LE Audio) */
};

#define REDWOOD_BT_MAX_ACL_HANDLES      8u
#define REDWOOD_BT_MAX_SCO_HANDLES      2u
#define REDWOOD_BT_MAX_ISO_HANDLES      2u
#define REDWOOD_BT_HANDLE_NONE          0xffffu

#define REDWOOD_BT_A2DP_CODEC_NONE      0u
#define REDWOOD_BT_A2DP_CODEC_SBC       1u
#define REDWOOD_BT_A2DP_CODEC_AAC       2u
#define REDWOOD_BT_A2DP_CODEC_OTHER     3u

#define REDWOOD_BT_HFP_CODEC_NONE       0u
#define REDWOOD_BT_HFP_CODEC_CVSD       1u
#define REDWOOD_BT_HFP_CODEC_MSBC       2u

/* Matches REDWOOD_AUDIO_ROUTE_* values without creating a cross-header dependency. */
#define REDWOOD_BT_ROUTE_HINT_LOCAL     0u
#define REDWOOD_BT_ROUTE_HINT_A2DP      2u
#define REDWOOD_BT_ROUTE_HINT_HFP       3u

/* Snapshot of live Bluetooth A2DP/HFP/LE-Audio transport links for audio routing coordination. */
struct redwood_bt_audio_link {
	uint8_t  serving;       /* 1 when QCC2072 is ready & serving bluetoothd */
	uint8_t  acl_active_cnt;/* active Classic/LE ACL connections (A2DP / HID / GATT) */
	uint8_t  sco_active_cnt;/* active HFP SCO/eSCO voice connections */
	uint8_t  iso_active_cnt;/* active LE Audio CIS/ISO connections */
	uint16_t sco_handle;    /* primary active SCO/eSCO handle (REDWOOD_BT_HANDLE_NONE if none) */
	uint8_t  sco_air_mode;  /* 0=u-law, 1=A-law, 2=CVSD, 3=transparent/mSBC */
	uint8_t  sco_link_type; /* 0=SCO, 2=eSCO */
	uint8_t  a2dp_active;   /* 1 when A2DP SBC/AAC media stream is actively flowing */
	uint8_t  a2dp_codec;    /* REDWOOD_BT_A2DP_CODEC_* */
	uint8_t  hfp_codec;     /* REDWOOD_BT_HFP_CODEC_* */
	uint8_t  route_hint;    /* REDWOOD_BT_ROUTE_HINT_* (0=local, 2=A2DP, 3=HFP) */
	uint32_t acl_tx_pkts;
	uint32_t acl_rx_pkts;
	uint32_t a2dp_tx_pkts;
	uint32_t sco_tx_pkts;
	uint32_t sco_rx_pkts;
	uint32_t iso_tx_pkts;
	uint32_t iso_rx_pkts;
};

/* Stateful H4-frame-aware RX stream filter (0x1002 octet 18 patcher + telemetry observer) */
struct redwood_bt_rx_filter_state {
	uint8_t  supp_matched;
	uint8_t  supp_after;
	uint32_t supp_patched;
	uint8_t  h4_type;       /* active H4 packet type (0=idle, 0x02/0x03/0x04/0x05) */
	uint8_t  h4_hdr_need;   /* header bytes required after type byte */
	uint8_t  h4_hdr_got;
	uint8_t  h4_hdr[4];
	uint16_t h4_pay_rem;    /* remaining payload bytes in active H4 frame */
	uint8_t  evt_code;
	uint8_t  evt_plen;
	uint8_t  evt_idx;
	uint8_t  evt_hdr[18];
	uint8_t  evt_b14;       /* HCI event param[14] (RSSI for 0x22/0x2f when Num_Responses==1) */
	uint8_t  evt_last;      /* last payload byte of active HCI event (RSSI for 0x3e/0x02) */
	uint32_t refused_cnt;
	uint16_t last_refused_op;
	uint8_t  last_refused_st;
	uint32_t le_adv_evts;   /* LE Advertising / Extended Advertising Report events */
	uint32_t inq_evts;      /* Classic Inquiry Result events (0x02/0x22/0x2f) */
	uint32_t inq_comp_evts; /* Classic Inquiry Complete events (0x01) */
	uint32_t conn_comp_evts;/* Connection Complete / LE Conn Complete events */
	uint32_t sync_conn_evts;/* Synchronous Connection Complete events (0x2c, HFP SCO/eSCO) */
	uint32_t disconn_evts;  /* Disconnection Complete events (0x05) */
	uint16_t last_disconn_handle; /* most recently disconnected 12-bit HCI handle */
	uint32_t acl_rx_pkts;   /* RX ACL frames (0x02, A2DP/HID/L2CAP/SDP) */
	uint32_t sco_rx_pkts;   /* RX SCO/eSCO frames (0x03, HFP voice) */
	uint32_t iso_rx_pkts;   /* RX ISO frames (0x05, LE Audio) */
	uint32_t hw_err_evts;   /* HCI Hardware Error events (0x10) */
	uint8_t  last_hw_err;   /* last HCI Hardware Error code */
	uint16_t acl_handles[REDWOOD_BT_MAX_ACL_HANDLES];
	uint8_t  acl_handle_cnt;
	uint16_t sco_handles[REDWOOD_BT_MAX_SCO_HANDLES];
	uint8_t  sco_handle_cnt;
	uint8_t  sco_air_mode;
	uint8_t  sco_link_type;
	uint16_t iso_handles[REDWOOD_BT_MAX_ISO_HANDLES];
	uint8_t  iso_handle_cnt;
	bool     has_adv_rssi;
	bool     has_inq_rssi;
	int8_t   last_adv_rssi; /* last LE Advertising Report RSSI (dBm) */
	int8_t   best_adv_rssi; /* strongest LE Advertising Report RSSI seen (dBm) */
	int8_t   last_inq_rssi; /* last Classic Inquiry Result RSSI (dBm) */
	int8_t   best_inq_rssi; /* strongest Classic Inquiry Result RSSI seen (dBm) */
};

/* ---- Kernel lifecycle hooks (wired by bt-hook-t111.patch + bt-stage3-t112.patch) ---- */

void redwood_bt_init(void);
void redwood_bt_stop(void);     /* Orderly shutdown (interrupts enabled, holds redwood_spmi_lock) */
void redwood_bt_quiesce(void);  /* Panic / single-CPU IRQ-off shutdown (no sleep, no blocking lock) */

/* ---- Stage 3 bluetoothd / kern_exec / Skywalk kpipe bridge boundary ---- */

bool     redwood_bt_stage3_enabled(void);  /* true on SM8750 unless nx789j_bt=0 or dadabt!=0 */
bool     redwood_bt_sk_active(void);       /* true when redwood_bt owns com.apple.uart.sk.bluetooth */
bool     redwood_bt_sk_is_serving(void);   /* true when QCC2072 is ready & actively serving H4 */
void     redwood_bt_sk_put(const uint8_t *p, uint32_t n);
uint32_t redwood_bt_sk_take(uint8_t *p, uint32_t most);
void     redwood_bt_get_audio_link(struct redwood_bt_audio_link *out);
size_t   redwood_bt_format_stats(char *buf, size_t cap);
size_t   redwood_bt_format_audio_link(const struct redwood_bt_audio_link *lnk, char *buf, size_t cap);

bool     redwood_bt_is_ready(void);
bool     redwood_bt_get_bdaddr(uint8_t out_display[6]);
int      redwood_bt_hci_send_raw(const uint8_t *pkt, uint32_t len);
uint32_t redwood_bt_hci_recv_raw(uint8_t *dst, uint32_t max_len);

#endif /* _BSD_DEV_REDWOOD_BT_H_ */
