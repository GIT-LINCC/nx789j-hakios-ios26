/*
 * Per-client RPMh ARC/BCM aggregation and ADSP battmgr telemetry interfaces
 * for SM8750 / NX789J (bsd/dev/redwood_adsp.c).
 */
#ifndef _SYS_HAKIOS_RPMH_H_
#define _SYS_HAKIOS_RPMH_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef KERNEL

/* SM8750 RPMhPD corner levels (vdd-level.h) */
#define HAKIOS_RPMPD_LEVEL_OFF          0u
#define HAKIOS_RPMPD_LEVEL_RETENTION    16u
#define HAKIOS_RPMPD_LEVEL_LOW_SVS      64u
#define HAKIOS_RPMPD_LEVEL_SVS          128u
#define HAKIOS_RPMPD_LEVEL_NOM          256u
#define HAKIOS_RPMPD_LEVEL_NOM_L1       320u
#define HAKIOS_RPMPD_LEVEL_TURBO        384u

/* Per-client APPS DRV2 aggregation slots */
#define HAKIOS_RPMH_CLIENT_LEGACY       0u
#define HAKIOS_RPMH_CLIENT_MODEM        1u
#define HAKIOS_RPMH_CLIENT_UFS          2u
#define HAKIOS_RPMH_CLIENT_IRIS         3u
#define HAKIOS_RPMH_CLIENT_SPECTRA      4u
#define HAKIOS_RPMH_CLIENT_IPA          5u
#define HAKIOS_RPMH_CLIENTS             6u

bool hakios_rpmh_regulator(const char *name, uint32_t mv, bool enable, uint32_t mode);
bool hakios_rpmh_write(const char *name, uint32_t value);
bool hakios_rpmh_level(const char *name, uint32_t level);

bool hakios_rpmh_arc_request(uint32_t client, const char *name, uint32_t min_level);
bool hakios_rpmh_bcm_request(uint32_t client, const char *name, uint32_t vote_x, uint32_t vote_y, bool keepalive);
uint32_t hakios_rpmh_bcm_kbps(const char *name, uint64_t kbps, uint32_t divisor);

/* Read-only ADSP battmgr event-driven wake & uncapped thermal telemetry */
struct hakios_battmgr_telem {
	int32_t  raw_batt_deci_c;       /* uncapped battery temp in 0.1 C (-2730 if unknown) */
	int32_t  chgr_state;            /* PMIH010X CHGR_STATUS_1 & 0x7, or -1 if unavailable */
	uint32_t notices;               /* ADSP pmic_glink BATTMGR_NOTICE packets since boot */
	uint32_t wakes;                 /* early wakeups triggered by DSP notice */
	uint32_t chgr_wakes;            /* early wakeups triggered by CHGR status edge */
	uint32_t last_notice_op;
	uint32_t last_notice_id;
	uint32_t event_driven;          /* 1 once event-driven wait loop is active */
	int32_t  batt_health;           /* POWER_SUPPLY_HEALTH_*: 0=unknown, 1=good, 2=overheat, ... */
};

void hakios_battmgr_telemetry(struct hakios_battmgr_telem *out);

/* Wave-62: NX789J stock PD/PPS thermal FCC, RedMagic bypass charging & charge-limit control */
#define HAKIOS_CHG_BYPASS_OFF           0u
#define HAKIOS_CHG_BYPASS_MANUAL        1u
#define HAKIOS_CHG_BYPASS_AUTO_GAME     2u

#define HAKIOS_CHG_BYPASS_RSN_NONE      0u
#define HAKIOS_CHG_BYPASS_RSN_MANUAL    1u
#define HAKIOS_CHG_BYPASS_RSN_AUTO_GAME 2u
#define HAKIOS_CHG_BYPASS_RSN_LOW_SOC   3u
#define HAKIOS_CHG_BYPASS_RSN_UNPLUGGED 4u
#define HAKIOS_CHG_BYPASS_RSN_DARK      5u
#define HAKIOS_CHG_BYPASS_RSN_LOW_PWR   6u
#define HAKIOS_CHG_BYPASS_RSN_IDLE      7u

struct hakios_chg_ctrl_telem {
	uint32_t bypass_mode;           /* 0=off, 1=manual, 2=auto_game */
	uint32_t bypass_active;         /* 1 while BATT_CHARGING_ENABLED=0 (VSYS bypass active) */
	uint32_t bypass_reason;         /* HAKIOS_CHG_BYPASS_RSN_* */
	uint32_t bypass_floor;          /* SOC floor % (15..95, default 20) */
	uint32_t limit_soc;             /* 0=off, 50..100 (charge health limit %) */
	uint32_t thermal_ctrl_en;       /* 1=stock NX789J 2S 20-tier FCC + screen_is_on sync */
	uint32_t thermal_level;         /* 0..9 stock battery_type=2 thermal level */
	uint32_t fcc_target_ma;         /* target FCC written to ADSP BATT_CHG_CTRL_LIM (mA) */
	uint32_t fcc_live_ma;           /* live ADSP BATT_CHG_CTRL_LIM readback (mA) */
	uint32_t fcc_max_ma;            /* ADSP BATT_CHG_CTRL_LIM_MAX (mA, 10000 on NX789J) */
	uint32_t smb139x_state;         /* ADSP BATT_SMB139X_STATE (dual charge-pump active) */
	uint32_t charge_mode;           /* ADSP BATT_CHARGE_MODE (prop 36) */
	int32_t  usb_suspend;           /* ADSP USB_SUSPEND (prop 14): 0=VBUS active, 1=suspended, -1=unk */
	uint32_t screen_is_on;          /* last synced BATT_SCREEN_IS_ON (prop 37) */
	uint32_t battery_type;          /* ADSP BATT_BATTERY_TYPE (prop 29: 2=dual-cell 2S) */
	uint32_t writes_ok;             /* accepted BATTMGR_BATTERY_SET / CHARGE_CTRL_SET writes */
	uint32_t writes_err;            /* failed/timed-out writes */
	uint32_t bypass_entries;        /* count of bypass engagements */
	uint32_t bypass_exits;          /* count of bypass releases */
};

void hakios_chg_ctrl_telemetry(struct hakios_chg_ctrl_telem *out);
bool hakios_chg_ctrl_bypass_active(void);
int  hakios_chg_ctrl_set_bypass_mode(uint32_t mode);
int  hakios_chg_ctrl_set_bypass_floor(uint32_t floor_pct);
int  hakios_chg_ctrl_set_limit_soc(uint32_t limit_soc);
int  hakios_chg_ctrl_set_thermal_ctrl(uint32_t en);

#endif /* KERNEL */

#endif /* _SYS_HAKIOS_RPMH_H_ */
