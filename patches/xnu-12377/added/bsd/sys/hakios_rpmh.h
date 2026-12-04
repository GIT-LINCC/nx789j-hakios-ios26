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

#endif /* KERNEL */

#endif /* _SYS_HAKIOS_RPMH_H_ */
