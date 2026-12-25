// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * rw_fan_core.h -- Pure C state machine, hw.nx789j_fan_stats parser, UI formatter,
 * and strict rw-fanctl argument validator for NX789J RedMagic active cooling fan.
 *
 * Shared verbatim between:
 *   - RedwoodFanModule.bundle (ControlCenterUIKit native iOS 26.6.2 module)
 *   - rw-fanctl (optional setuid-root EPERM fallback for v26-all hot-test)
 *   - scripts/kernel/test_cc_fan_host.py (host ASan+UBSan unit tests)
 */
#ifndef RW_FAN_CORE_H
#define RW_FAN_CORE_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RW_FAN_DUTY_LOW     45
#define RW_FAN_DUTY_MID     75
#define RW_FAN_DUTY_MAX     100
#define RW_FAN_RPM_MAX_SANE 60000u

typedef enum {
	RW_FAN_MODE_OFF    = 0, /* auto=0, duty=0 */
	RW_FAN_MODE_QUIET  = 1, /* auto=1, duty=0 (legacy quiet auto thermal curve) */
	RW_FAN_MODE_PERF   = 2, /* auto=2, duty=0 (smart auto thermal curve, screen on/off) */
	RW_FAN_MODE_MAX    = 3, /* auto=0, duty=100 (manual constant 100%, ignores thermal curve) */
	RW_FAN_MODE_MANUAL = 4, /* auto=0, custom 1..99% manual duty (other than 45/75) */
	RW_FAN_MODE_LOW    = 5, /* auto=0, duty=45 (manual constant 45%, ignores thermal curve) */
	RW_FAN_MODE_MID    = 6, /* auto=0, duty=75 (manual constant 75%, ignores thermal curve) */
} rw_fan_mode_t;

typedef struct {
	bool     valid;
	bool     ready;
	bool     broken;
	bool     stalled;       /* Wave-7: active 0-RPM blockage protection latched (power cut) */
	bool     degraded;      /* Wave-8: non-fatal high-duty low-RPM degradation warning */
	bool     running;
	bool     dark_pause;
	bool     ramping;       /* true while acoustic ramp is transitioning active -> want */
	bool     fast_charging; /* true when PMIH010X CHGR_STATUS_1 is in fast/taper charge */
	bool     low_batt_cap;  /* Wave-9: true when unplugged SOC <= 15% auto cap (<=65%) active */
	int      duty;          /* active applied duty 0..100 */
	int      want_duty;     /* target effective duty before acoustic ramp 0..100 */
	int      target_duty;   /* requested manual duty 0..100 */
	int      auto_mode;    /* 0=manual/off, 1=quiet, 2=perf */
	int      auto_duty;    /* thermal-curve computed duty 0..100 */
	uint32_t rpm;          /* Hall tachometer RPM */
	int      batt_c;       /* legacy battery temp C (-1 if unavailable) */
	int      batt_dc;      /* battery temp deci-C (<= -2000 if unavailable) */
	int      soc_dc;       /* SoC TSENS temp deci-C (<= -2000 if unavailable) */
	int      batt_soc;     /* Wave-9: battery SOC 0..100, or -1 if unknown */
	uint32_t starts;            /* cumulative motor cold starts since boot */
	uint32_t stops;             /* cumulative motor stops since boot */
	uint32_t spmi_errors;
	uint32_t stall_kicks;       /* Wave-7: lifetime bounded kick-retry count */
	uint32_t stall_recov;       /* Wave-7: lifetime stall recovery count */
	uint32_t spin_minutes;      /* Wave-8: cumulative spinning minutes (RAM-only) */
	uint32_t thrash_suppressed; /* Wave-8: lifetime toggle-thrash holdoffs */
} rw_fan_telemetry_t;

static inline bool
rw_fan_parse_i32_token(const char *s, int *out)
{
	char *endp = NULL;
	long v;

	if (s == NULL || *s == '\0' || out == NULL) {
		return false;
	}
	if (*s == ' ' || *s == '\t' || *s == '+') {
		return false;
	}
	v = strtol(s, &endp, 10);
	if (endp == s || *endp != '\0' || v < INT_MIN || v > INT_MAX) {
		return false;
	}
	*out = (int)v;
	return true;
}

static inline bool
rw_fan_parse_u32_token(const char *s, uint32_t *out)
{
	char *endp = NULL;
	unsigned long v;

	if (s == NULL || *s == '\0' || out == NULL) {
		return false;
	}
	if (*s < '0' || *s > '9') {
		return false;
	}
	v = strtoul(s, &endp, 10);
	if (endp == s || *endp != '\0' || v > UINT32_MAX) {
		return false;
	}
	*out = (uint32_t)v;
	return true;
}

/*
 * Parse hw.nx789j_fan_stats:
 *   "ready=1 broken=0 duty=50 target=0 auto=1 auto_duty=50 running=1 dark_pause=0 rpm=12400 ..."
 * Returns true if at least one canonical field (ready/duty/auto/rpm) was parsed cleanly.
 */
static inline bool
rw_fan_parse_stats(const char *stats, rw_fan_telemetry_t *out)
{
	const char *p;
	int matched = 0;
	bool saw_want = false;
	bool saw_ramp = false;

	if (out == NULL) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	out->batt_c = -273;
	out->batt_dc = -2730;
	out->soc_dc = -2730;
	out->batt_soc = -1;

	if (stats == NULL || stats[0] == '\0') {
		return false;
	}

	p = stats;
	while (*p != '\0') {
		char key[32];
		char val[64];
		const char *tok_start, *tok_end, *eq;
		size_t klen, vlen;
		int iv;
		uint32_t uv;

		while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
			p++;
		}
		if (*p == '\0') {
			break;
		}
		tok_start = p;
		while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
			p++;
		}
		tok_end = p;
		eq = (const char *)memchr(tok_start, '=', (size_t)(tok_end - tok_start));
		if (eq == NULL || eq == tok_start || eq + 1 >= tok_end) {
			continue;
		}
		klen = (size_t)(eq - tok_start);
		vlen = (size_t)(tok_end - (eq + 1));
		if (klen >= sizeof(key) || vlen >= sizeof(val)) {
			continue;
		}
		memcpy(key, tok_start, klen);
		key[klen] = '\0';
		memcpy(val, eq + 1, vlen);
		val[vlen] = '\0';

		if (strcmp(key, "ready") == 0 && rw_fan_parse_u32_token(val, &uv)) {
			out->ready = (uv != 0u);
			matched++;
		} else if (strcmp(key, "broken") == 0 && rw_fan_parse_u32_token(val, &uv)) {
			out->broken = (uv != 0u);
			matched++;
		} else if (strcmp(key, "duty") == 0 && rw_fan_parse_i32_token(val, &iv)) {
			out->duty = (iv < 0) ? 0 : (iv > 100 ? 100 : iv);
			matched++;
		} else if (strcmp(key, "target") == 0 && rw_fan_parse_i32_token(val, &iv)) {
			out->target_duty = (iv < 0) ? 0 : (iv > 100 ? 100 : iv);
			matched++;
		} else if (strcmp(key, "auto") == 0 && rw_fan_parse_i32_token(val, &iv)) {
			out->auto_mode = (iv >= 0 && iv <= 2) ? iv : 0;
			matched++;
		} else if (strcmp(key, "auto_duty") == 0 && rw_fan_parse_i32_token(val, &iv)) {
			out->auto_duty = (iv < 0) ? 0 : (iv > 100 ? 100 : iv);
			matched++;
		} else if (strcmp(key, "running") == 0 && rw_fan_parse_u32_token(val, &uv)) {
			out->running = (uv != 0u);
			matched++;
		} else if (strcmp(key, "dark_pause") == 0 && rw_fan_parse_u32_token(val, &uv)) {
			out->dark_pause = (uv != 0u);
			matched++;
		} else if (strcmp(key, "rpm") == 0 && rw_fan_parse_u32_token(val, &uv)) {
			out->rpm = (uv > RW_FAN_RPM_MAX_SANE) ? RW_FAN_RPM_MAX_SANE : uv;
			matched++;
		} else if (strcmp(key, "want") == 0 && rw_fan_parse_i32_token(val, &iv)) {
			out->want_duty = (iv < 0) ? 0 : (iv > 100 ? 100 : iv);
			saw_want = true;
		} else if (strcmp(key, "ramp") == 0 && rw_fan_parse_u32_token(val, &uv)) {
			out->ramping = (uv != 0u);
			saw_ramp = true;
		} else if (strcmp(key, "chgr") == 0 && rw_fan_parse_i32_token(val, &iv)) {
			out->fast_charging = (iv > 0);
		} else if (strcmp(key, "batt_c") == 0 && rw_fan_parse_i32_token(val, &iv)) {
			out->batt_c = iv;
		} else if (strcmp(key, "batt_dc") == 0 && rw_fan_parse_i32_token(val, &iv)) {
			out->batt_dc = iv;
		} else if (strcmp(key, "soc_dc") == 0 && rw_fan_parse_i32_token(val, &iv)) {
			out->soc_dc = iv;
		} else if (strcmp(key, "starts") == 0 && rw_fan_parse_u32_token(val, &uv)) {
			out->starts = uv;
		} else if (strcmp(key, "stops") == 0 && rw_fan_parse_u32_token(val, &uv)) {
			out->stops = uv;
		} else if (strcmp(key, "err") == 0 && rw_fan_parse_u32_token(val, &uv)) {
			out->spmi_errors = uv;
		} else if (strcmp(key, "stall") == 0 && rw_fan_parse_u32_token(val, &uv)) {
			out->stalled = (uv != 0u);
		} else if (strcmp(key, "kicks") == 0 && rw_fan_parse_u32_token(val, &uv)) {
			out->stall_kicks = uv;
		} else if (strcmp(key, "recov") == 0 && rw_fan_parse_u32_token(val, &uv)) {
			out->stall_recov = uv;
		} else if (strcmp(key, "degraded") == 0 && rw_fan_parse_u32_token(val, &uv)) {
			out->degraded = (uv != 0u);
		} else if (strcmp(key, "spin_min") == 0 && rw_fan_parse_u32_token(val, &uv)) {
			out->spin_minutes = uv;
		} else if (strcmp(key, "thrash") == 0 && rw_fan_parse_u32_token(val, &uv)) {
			out->thrash_suppressed = uv;
		} else if (strcmp(key, "lowbatt") == 0 && rw_fan_parse_u32_token(val, &uv)) {
			out->low_batt_cap = (uv != 0u);
		} else if (strcmp(key, "batt_soc") == 0 && rw_fan_parse_i32_token(val, &iv)) {
			out->batt_soc = (iv >= 0 && iv <= 100) ? iv : -1;
		}
	}

	if (!saw_want) {
		out->want_duty = out->duty;
	}
	if (!saw_ramp) {
		out->ramping = (out->want_duty != out->duty) && !out->broken && !out->stalled;
	}
	out->valid = (matched >= 3);
	return out->valid;
}

static inline const char *
rw_fan_health_label(const rw_fan_telemetry_t *t)
{
	if (t == NULL || !t->valid || !t->ready) {
		return "UNAVAILABLE";
	}
	if (t->broken) {
		return "FAULT";
	}
	if (t->stalled) {
		return "STALLED";
	}
	if (t->degraded) {
		return "DEGRADED";
	}
	return "OK";
}

static inline const char *
rw_fan_health_advice(const rw_fan_telemetry_t *t)
{
	if (t == NULL || !t->valid || !t->ready) {
		return "driver_not_ready";
	}
	if (t->broken) {
		return "spmi_hardware_fault_fail_closed";
	}
	if (t->stalled) {
		return "rotor_blocked_cut_power_run_off_to_reset";
	}
	if (t->degraded) {
		return "low_rpm_at_high_duty_inspect_intake_dust";
	}
	if (t->thrash_suppressed > 0u) {
		return "healthy_toggle_thrash_guarded";
	}
	return "healthy";
}

static inline rw_fan_mode_t
rw_fan_classify_mode(const rw_fan_telemetry_t *t)
{
	if (t == NULL || !t->valid) {
		return RW_FAN_MODE_OFF;
	}
	/*
	 * v54 kernel policy: manual constant duty (target_duty > 0) ALWAYS overrides
	 * thermal curves and screen on/off state.
	 */
	if (t->target_duty >= RW_FAN_DUTY_MAX) {
		return RW_FAN_MODE_MAX;
	}
	if (t->target_duty == RW_FAN_DUTY_MID) {
		return RW_FAN_MODE_MID;
	}
	if (t->target_duty == RW_FAN_DUTY_LOW) {
		return RW_FAN_MODE_LOW;
	}
	if (t->target_duty > 0) {
		return RW_FAN_MODE_MANUAL;
	}
	if (t->auto_mode == 2) {
		return RW_FAN_MODE_PERF;
	}
	if (t->auto_mode == 1) {
		return RW_FAN_MODE_QUIET;
	}
	return RW_FAN_MODE_OFF;
}

static inline bool
rw_fan_is_manual_mode(rw_fan_mode_t mode)
{
	return mode == RW_FAN_MODE_LOW || mode == RW_FAN_MODE_MID ||
	    mode == RW_FAN_MODE_MAX || mode == RW_FAN_MODE_MANUAL;
}

static inline bool
rw_fan_is_active(const rw_fan_telemetry_t *t)
{
	return rw_fan_classify_mode(t) != RW_FAN_MODE_OFF;
}

static inline bool
rw_fan_is_valid_on_mode(rw_fan_mode_t mode)
{
	return mode == RW_FAN_MODE_QUIET || mode == RW_FAN_MODE_PERF ||
	    mode == RW_FAN_MODE_LOW || mode == RW_FAN_MODE_MID || mode == RW_FAN_MODE_MAX;
}

static inline rw_fan_mode_t
rw_fan_normalize_saved_on_mode(rw_fan_mode_t mode)
{
	if (mode == RW_FAN_MODE_PERF || mode == RW_FAN_MODE_LOW ||
	    mode == RW_FAN_MODE_MID || mode == RW_FAN_MODE_MAX) {
		return mode;
	}
	/* Upgrade legacy QUIET (1) or invalid values to Smart Auto (PERF, auto=2). */
	return RW_FAN_MODE_PERF;
}

static inline rw_fan_mode_t
rw_fan_remember_on_mode(rw_fan_mode_t selected, rw_fan_mode_t prev_saved)
{
	if (rw_fan_is_valid_on_mode(selected)) {
		return rw_fan_normalize_saved_on_mode(selected);
	}
	return rw_fan_normalize_saved_on_mode(prev_saved);
}

static inline rw_fan_mode_t
rw_fan_next_toggle_mode(rw_fan_mode_t current, rw_fan_mode_t last_on_mode)
{
	if (current != RW_FAN_MODE_OFF) {
		return RW_FAN_MODE_OFF;
	}
	return rw_fan_normalize_saved_on_mode(last_on_mode);
}

/*
 * Translate a mode into glitch-free sysctl write order for redwood_rm_fan.c:
 * Always write the non-zero target FIRST so Auto <-> Manual transitions never pass through
 * a transient (auto=0, duty=0) state that would trigger immediate_stop + 500 ms thrash holdoff:
 *   - OFF:   auto=0 first, then duty=0 (duty_first=false)
 *   - QUIET: auto=1 first, then duty=0 (duty_first=false; manual stays active until duty=0)
 *   - PERF:  auto=2 first, then duty=0 (duty_first=false; Smart Auto thermal curve)
 *   - LOW:   duty=45 first, then auto=0 (duty_first=true; manual overrides auto seamlessly)
 *   - MID:   duty=75 first, then auto=0 (duty_first=true; manual overrides auto seamlessly)
 *   - MAX:   duty=100 first, then auto=0 (duty_first=true; manual overrides auto seamlessly)
 */
static inline bool
rw_fan_mode_to_sysctls(rw_fan_mode_t mode, int *auto_out, int *duty_out, bool *duty_first_out)
{
	if (auto_out == NULL || duty_out == NULL || duty_first_out == NULL) {
		return false;
	}
	switch (mode) {
	case RW_FAN_MODE_OFF:
		*auto_out = 0;
		*duty_out = 0;
		*duty_first_out = false;
		return true;
	case RW_FAN_MODE_QUIET:
		*auto_out = 1;
		*duty_out = 0;
		*duty_first_out = false;
		return true;
	case RW_FAN_MODE_PERF:
		*auto_out = 2;
		*duty_out = 0;
		*duty_first_out = false;
		return true;
	case RW_FAN_MODE_LOW:
		*auto_out = 0;
		*duty_out = RW_FAN_DUTY_LOW;
		*duty_first_out = true;
		return true;
	case RW_FAN_MODE_MID:
		*auto_out = 0;
		*duty_out = RW_FAN_DUTY_MID;
		*duty_first_out = true;
		return true;
	case RW_FAN_MODE_MAX:
		*auto_out = 0;
		*duty_out = RW_FAN_DUTY_MAX;
		*duty_first_out = true;
		return true;
	default:
		return false;
	}
}

static inline const char *
rw_fan_mode_cli_name(rw_fan_mode_t mode)
{
	switch (mode) {
	case RW_FAN_MODE_OFF:   return "off";
	case RW_FAN_MODE_QUIET: return "quiet";
	case RW_FAN_MODE_PERF:  return "auto";
	case RW_FAN_MODE_LOW:   return "low";
	case RW_FAN_MODE_MID:   return "mid";
	case RW_FAN_MODE_MAX:   return "max";
	default:                return NULL;
	}
}

/* Strict CLI arg validator for rw-fanctl (setuid-root fallback). */
static inline bool
rw_fanctl_parse_args(int argc, const char *const *argv, int *auto_out, int *duty_out, bool *duty_first_out)
{
	if (argc < 2 || argv == NULL || argv[1] == NULL ||
	    auto_out == NULL || duty_out == NULL || duty_first_out == NULL) {
		return false;
	}
	if (argc == 2) {
		if (strcmp(argv[1], "off") == 0) {
			return rw_fan_mode_to_sysctls(RW_FAN_MODE_OFF, auto_out, duty_out, duty_first_out);
		}
		if (strcmp(argv[1], "quiet") == 0) {
			return rw_fan_mode_to_sysctls(RW_FAN_MODE_QUIET, auto_out, duty_out, duty_first_out);
		}
		if (strcmp(argv[1], "perf") == 0 || strcmp(argv[1], "auto") == 0) {
			return rw_fan_mode_to_sysctls(RW_FAN_MODE_PERF, auto_out, duty_out, duty_first_out);
		}
		if (strcmp(argv[1], "low") == 0) {
			return rw_fan_mode_to_sysctls(RW_FAN_MODE_LOW, auto_out, duty_out, duty_first_out);
		}
		if (strcmp(argv[1], "mid") == 0) {
			return rw_fan_mode_to_sysctls(RW_FAN_MODE_MID, auto_out, duty_out, duty_first_out);
		}
		if (strcmp(argv[1], "max") == 0) {
			return rw_fan_mode_to_sysctls(RW_FAN_MODE_MAX, auto_out, duty_out, duty_first_out);
		}
		return false;
	}
	if (argc == 3 && strcmp(argv[1], "duty") == 0 && argv[2] != NULL) {
		int d = -1;
		if (!rw_fan_parse_i32_token(argv[2], &d) || d < 0 || d > 100) {
			return false;
		}
		*auto_out = 0;
		*duty_out = d;
		*duty_first_out = (d > 0);
		return true;
	}
	return false;
}

#define RW_FAN_BURST_MIN_COUNT        2
#define RW_FAN_BURST_MAX_COUNT        30
#define RW_FAN_BURST_DEFAULT_MS       500
#define RW_FAN_BURST_MIN_INTERVAL_MS  20
#define RW_FAN_BURST_MAX_INTERVAL_MS  5000

/*
 * Wave-16 strictly read-only burst capture arg validator:
 *   rw-fanctl json-burst <2..30> [20..5000]
 * Never triggers setuid escalation or any sysctl write.
 */
static inline bool
rw_fanctl_parse_burst_args(int argc, const char *const *argv, int *count_out, int *interval_ms_out)
{
	int cnt = 0;
	int iv = RW_FAN_BURST_DEFAULT_MS;

	if ((argc != 3 && argc != 4) || argv == NULL || argv[1] == NULL || argv[2] == NULL ||
	    count_out == NULL || interval_ms_out == NULL) {
		return false;
	}
	if (strcmp(argv[1], "json-burst") != 0) {
		return false;
	}
	if (!rw_fan_parse_i32_token(argv[2], &cnt) ||
	    cnt < RW_FAN_BURST_MIN_COUNT || cnt > RW_FAN_BURST_MAX_COUNT) {
		return false;
	}
	if (argc == 4) {
		if (argv[3] == NULL || !rw_fan_parse_i32_token(argv[3], &iv) ||
		    iv < RW_FAN_BURST_MIN_INTERVAL_MS || iv > RW_FAN_BURST_MAX_INTERVAL_MS) {
			return false;
		}
	}
	*count_out = cnt;
	*interval_ms_out = iv;
	return true;
}

static inline bool
rw_fan_temp_dc_valid(int dc)
{
	return dc > -200 && dc <= 1300;
}

static inline void
rw_fan_format_temp_dc(int dc, char *buf, size_t cap)
{
	int neg = (dc < 0);
	int abs_dc = neg ? -dc : dc;
	int whole = abs_dc / 10;
	int frac = abs_dc % 10;

	if (buf == NULL || cap == 0) {
		return;
	}
	(void)snprintf(buf, cap, "%s%d.%d°C", neg ? "-" : "", whole, frac);
}

/* Format compact tile valueText / selectedValueText for 2x1 / 2x2 Control Center sizes. */
static inline void
rw_fan_format_compact_value(const rw_fan_telemetry_t *t, bool zh, char *buf, size_t cap)
{
	rw_fan_mode_t mode;

	if (buf == NULL || cap == 0) {
		return;
	}
	if (t == NULL || !t->valid) {
		(void)snprintf(buf, cap, "%s", zh ? "关闭" : "Off");
		return;
	}
	if (t->broken) {
		(void)snprintf(buf, cap, "%s", zh ? "硬件保护" : "Fault");
		return;
	}
	if (!t->ready) {
		(void)snprintf(buf, cap, "%s", zh ? "未就绪" : "Unavailable");
		return;
	}
	if (t->stalled) {
		(void)snprintf(buf, cap, "%s", zh ? "堵转保护" : "Stall Prot");
		return;
	}
	mode = rw_fan_classify_mode(t);
	switch (mode) {
	case RW_FAN_MODE_OFF:
		(void)snprintf(buf, cap, "%s", zh ? "关闭" : "Off");
		break;
	case RW_FAN_MODE_QUIET:
		if (t->running && t->rpm > 0u) {
			(void)snprintf(buf, cap, zh ? "静音温控 · %u RPM" : "Quiet · %u RPM", t->rpm);
		} else if (t->running) {
			(void)snprintf(buf, cap, zh ? "静音温控 · %d%%" : "Quiet · %d%%", t->duty);
		} else {
			(void)snprintf(buf, cap, "%s", zh ? "静音待命" : "Quiet Standby");
		}
		break;
	case RW_FAN_MODE_PERF:
		if (t->running && t->rpm > 0u) {
			(void)snprintf(buf, cap, zh ? "温控 · %u RPM" : "Auto · %u RPM", t->rpm);
		} else if (t->running) {
			(void)snprintf(buf, cap, zh ? "温控 · %d%%" : "Auto · %d%%", t->duty);
		} else {
			(void)snprintf(buf, cap, "%s", zh ? "温控待命" : "Auto Standby");
		}
		break;
	case RW_FAN_MODE_LOW:
		if (t->rpm > 0u) {
			(void)snprintf(buf, cap, zh ? "低速 · %u RPM" : "Low · %u RPM", t->rpm);
		} else {
			(void)snprintf(buf, cap, "%s", zh ? "低速 45%" : "Low 45%");
		}
		break;
	case RW_FAN_MODE_MID:
		if (t->rpm > 0u) {
			(void)snprintf(buf, cap, zh ? "中速 · %u RPM" : "Mid · %u RPM", t->rpm);
		} else {
			(void)snprintf(buf, cap, "%s", zh ? "中速 75%" : "Mid 75%");
		}
		break;
	case RW_FAN_MODE_MAX:
		if (t->rpm > 0u) {
			(void)snprintf(buf, cap, zh ? "满速 · %u RPM" : "Max · %u RPM", t->rpm);
		} else {
			(void)snprintf(buf, cap, "%s", zh ? "满速 100%" : "Max 100%");
		}
		break;
	case RW_FAN_MODE_MANUAL:
		if (t->rpm > 0u) {
			(void)snprintf(buf, cap, zh ? "手动 %d%% · %u RPM" : "Manual %d%% · %u RPM",
			    t->target_duty, t->rpm);
		} else {
			(void)snprintf(buf, cap, zh ? "手动 %d%%" : "Manual %d%%", t->target_duty);
		}
		break;
	}
}

/* Format expanded header subtitle with live RPM, duty cycle, SoC and battery temperatures. */
static inline void
rw_fan_format_expanded_subtitle(const rw_fan_telemetry_t *t, bool zh, char *buf, size_t cap)
{
	char head[128];
	char temps[96];
	char soc_str[24];
	char batt_str[24];
	int batt_dc;
	bool has_soc, has_batt;
	rw_fan_mode_t mode;

	if (buf == NULL || cap == 0) {
		return;
	}
	if (t == NULL || !t->valid) {
		(void)snprintf(buf, cap, "%s", zh ? "正在读取风扇状态…" : "Reading fan telemetry…");
		return;
	}
	if (t->broken) {
		(void)snprintf(buf, cap, "%s", zh ? "安全熔断 · 风扇已停转" : "Fail-closed · Fan disabled");
		return;
	}
	if (!t->ready) {
		(void)snprintf(buf, cap, "%s", zh ? "风扇驱动未就绪" : "Fan driver not ready");
		return;
	}

	mode = rw_fan_classify_mode(t);
	if (t->stalled) {
		(void)snprintf(head, sizeof(head), "%s",
		    zh ? "堵转断电(点关闭重置)" : "Stall cut (Off to reset)");
	} else if (t->running) {
		const char *tag = rw_fan_is_manual_mode(mode)
		    ? (zh ? "恒速" : "Const")
		    : (zh ? "温控" : "Auto");
		bool show_ramp = t->ramping && (t->want_duty != t->duty);
		if (t->rpm > 0u) {
			if (show_ramp) {
				(void)snprintf(head, sizeof(head), "%u RPM · %d%%→%d%% %s",
				    t->rpm, t->duty, t->want_duty, tag);
			} else {
				(void)snprintf(head, sizeof(head), "%u RPM · %d%% %s",
				    t->rpm, t->duty, tag);
			}
		} else if (show_ramp) {
			(void)snprintf(head, sizeof(head),
			    zh ? "调速中 · %d%%→%d%% %s" : "Ramping · %d%%→%d%% %s",
			    t->duty, t->want_duty, tag);
		} else {
			(void)snprintf(head, sizeof(head), zh ? "启动中 · %d%% %s" : "Spinning up · %d%% %s",
			    t->duty, tag);
		}
	} else if (mode == RW_FAN_MODE_QUIET || mode == RW_FAN_MODE_PERF) {
		(void)snprintf(head, sizeof(head), "%s", zh ? "温控待命" : "Auto Standby");
	} else if (rw_fan_is_manual_mode(mode)) {
		(void)snprintf(head, sizeof(head), zh ? "启动中 · %d%% 恒速" : "Starting · %d%% Const",
		    t->target_duty);
	} else {
		(void)snprintf(head, sizeof(head), "%s", zh ? "已关闭" : "Off");
	}
	if (t->degraded && !t->stalled && !t->broken) {
		size_t hlen = strlen(head);
		if (hlen + 1u < sizeof(head)) {
			(void)snprintf(head + hlen, sizeof(head) - hlen, "%s",
			    zh ? " · 建议清灰" : " · Check duct");
		}
	} else if (t->low_batt_cap && t->running && !t->stalled && !t->broken) {
		size_t hlen = strlen(head);
		if (hlen + 1u < sizeof(head)) {
			(void)snprintf(head + hlen, sizeof(head) - hlen, "%s",
			    zh ? " · 低电限幅" : " · Low-batt cap");
		}
	}

	batt_dc = t->batt_dc;
	if (!rw_fan_temp_dc_valid(batt_dc) && t->batt_c > -20 && t->batt_c <= 120) {
		batt_dc = t->batt_c * 10;
	}
	has_soc = rw_fan_temp_dc_valid(t->soc_dc);
	has_batt = rw_fan_temp_dc_valid(batt_dc);

	temps[0] = '\0';
	if (has_soc && has_batt) {
		rw_fan_format_temp_dc(t->soc_dc, soc_str, sizeof(soc_str));
		rw_fan_format_temp_dc(batt_dc, batt_str, sizeof(batt_str));
		(void)snprintf(temps, sizeof(temps), zh ? "SoC %s · 电池 %s" : "SoC %s · Batt %s",
		    soc_str, batt_str);
	} else if (has_soc) {
		rw_fan_format_temp_dc(t->soc_dc, soc_str, sizeof(soc_str));
		(void)snprintf(temps, sizeof(temps), "SoC %s", soc_str);
	} else if (has_batt) {
		rw_fan_format_temp_dc(batt_dc, batt_str, sizeof(batt_str));
		(void)snprintf(temps, sizeof(temps), zh ? "电池 %s" : "Batt %s", batt_str);
	}

	if (temps[0] != '\0') {
		(void)snprintf(buf, cap, "%s · %s", head, temps);
	} else {
		(void)snprintf(buf, cap, "%s", head);
	}
}

/* Format structured single-command health diagnostic report for `rw-fanctl diag`. */
static inline void
rw_fan_format_diag_report(const rw_fan_telemetry_t *t, char *buf, size_t cap)
{
	char soc_str[24];
	char batt_str[24];
	int batt_dc;
	const char *status;
	const char *advice;
	const char *mode_name;

	if (buf == NULL || cap == 0) {
		return;
	}
	status = rw_fan_health_label(t);
	advice = rw_fan_health_advice(t);
	if (t == NULL || !t->valid) {
		(void)snprintf(buf, cap,
		    "NX789J Cooling Fan Diagnostics\n"
		    "status=%s advice=%s\n",
		    status, advice);
		return;
	}
	mode_name = rw_fan_mode_cli_name(rw_fan_classify_mode(t));
	if (mode_name == NULL) {
		mode_name = "manual";
	}
	batt_dc = t->batt_dc;
	if (!rw_fan_temp_dc_valid(batt_dc) && t->batt_c > -20 && t->batt_c <= 120) {
		batt_dc = t->batt_c * 10;
	}
	if (rw_fan_temp_dc_valid(t->soc_dc)) {
		rw_fan_format_temp_dc(t->soc_dc, soc_str, sizeof(soc_str));
	} else {
		(void)snprintf(soc_str, sizeof(soc_str), "n/a");
	}
	if (rw_fan_temp_dc_valid(batt_dc)) {
		rw_fan_format_temp_dc(batt_dc, batt_str, sizeof(batt_str));
	} else {
		(void)snprintf(batt_str, sizeof(batt_str), "n/a");
	}
	(void)snprintf(buf, cap,
	    "NX789J Cooling Fan Diagnostics\n"
	    "status=%s mode=%s ready=%u broken=%u stalled=%u degraded=%u low_batt_cap=%u\n"
	    "pwm: active=%d%% want=%d%% target=%d%% auto=%d auto_duty=%d%% ramp=%u chgr_fast=%u\n"
	    "tach: rpm=%u running=%u dark_pause=%u\n"
	    "thermal: soc=%s batt=%s batt_soc=%d\n"
	    "wear: starts=%u stops=%u spin_min=%u kicks=%u recov=%u thrash=%u spmi_err=%u\n"
	    "advice=%s\n",
	    status, mode_name,
	    t->ready ? 1u : 0u, t->broken ? 1u : 0u,
	    t->stalled ? 1u : 0u, t->degraded ? 1u : 0u,
	    t->low_batt_cap ? 1u : 0u,
	    t->duty, t->want_duty, t->target_duty, t->auto_mode, t->auto_duty,
	    t->ramping ? 1u : 0u, t->fast_charging ? 1u : 0u,
	    t->rpm, t->running ? 1u : 0u, t->dark_pause ? 1u : 0u,
	    soc_str, batt_str, t->batt_soc,
	    t->starts, t->stops, t->spin_minutes,
	    t->stall_kicks, t->stall_recov, t->thrash_suppressed, t->spmi_errors,
	    advice);
}

/*
 * Wave-24 pure-integer cooling efficiency helpers (zero floating point):
 *   rw_fan_rpm_per_pct_x10(): rounded tenths of (RPM / duty%) when ready && duty > 0, else -1.
 *   rw_fan_efficiency_grade(): UNAVAILABLE | FAULT | STALLED | IDLE | ZERO_RPM | DEGRADED | NOMINAL | OPTIMAL.
 */
static inline int
rw_fan_rpm_per_pct_x10(const rw_fan_telemetry_t *t)
{
	uint64_t num;

	if (t == NULL || !t->valid || !t->ready || t->duty <= 0) {
		return -1;
	}
	num = (uint64_t)t->rpm * 10ULL + ((uint64_t)t->duty / 2ULL);
	return (int)(num / (uint64_t)t->duty);
}

static inline const char *
rw_fan_efficiency_grade(const rw_fan_telemetry_t *t)
{
	int x10;

	if (t == NULL || !t->valid || !t->ready) {
		return "UNAVAILABLE";
	}
	if (t->broken) {
		return "FAULT";
	}
	if (t->stalled) {
		return "STALLED";
	}
	if (t->duty <= 0 || !t->running) {
		return "IDLE";
	}
	if (t->rpm == 0u) {
		return "ZERO_RPM";
	}
	x10 = rw_fan_rpm_per_pct_x10(t);
	if (t->degraded || (t->duty >= 70 && x10 < 1500)) {
		return "DEGRADED";
	}
	if (x10 >= 1900) {
		return "OPTIMAL";
	}
	return "NOMINAL";
}

/* Format concise single-line read-only cooling efficiency summary for `rw-fanctl efficiency`. */
static inline void
rw_fan_format_efficiency_report(const rw_fan_telemetry_t *t, char *buf, size_t cap)
{
	char eff_tok[16];
	char soc_str[24];
	char batt_str[24];
	int batt_dc;
	int x10;
	const char *grade;
	const char *status;
	const char *advice;
	const char *mode_name;

	if (buf == NULL || cap == 0) {
		return;
	}
	grade = rw_fan_efficiency_grade(t);
	status = rw_fan_health_label(t);
	advice = rw_fan_health_advice(t);
	if (t == NULL || !t->valid) {
		(void)snprintf(buf, cap,
		    "grade=%s status=%s mode=off duty=0%% rpm=0 rpm_per_pct=n/a spin_min=0 advice=%s\n",
		    grade, status, advice);
		return;
	}
	mode_name = rw_fan_mode_cli_name(rw_fan_classify_mode(t));
	if (mode_name == NULL) {
		mode_name = "manual";
	}
	x10 = rw_fan_rpm_per_pct_x10(t);
	if (x10 >= 0) {
		(void)snprintf(eff_tok, sizeof(eff_tok), "%d.%d", x10 / 10, x10 % 10);
	} else {
		(void)snprintf(eff_tok, sizeof(eff_tok), "n/a");
	}
	batt_dc = t->batt_dc;
	if (!rw_fan_temp_dc_valid(batt_dc) && t->batt_c > -20 && t->batt_c <= 120) {
		batt_dc = t->batt_c * 10;
	}
	if (rw_fan_temp_dc_valid(t->soc_dc)) {
		rw_fan_format_temp_dc(t->soc_dc, soc_str, sizeof(soc_str));
	} else {
		(void)snprintf(soc_str, sizeof(soc_str), "n/a");
	}
	if (rw_fan_temp_dc_valid(batt_dc)) {
		rw_fan_format_temp_dc(batt_dc, batt_str, sizeof(batt_str));
	} else {
		(void)snprintf(batt_str, sizeof(batt_str), "n/a");
	}
	(void)snprintf(buf, cap,
	    "grade=%s status=%s mode=%s duty=%d%% rpm=%u rpm_per_pct=%s spin_min=%u soc=%s batt=%s advice=%s\n",
	    grade, status, mode_name, t->duty, t->rpm, eff_tok, t->spin_minutes, soc_str, batt_str, advice);
}

/* Format strict RFC 8259 JSON diagnostic payload for `rw-fanctl json` automated scripts. */
static inline void
rw_fan_format_json_report(const rw_fan_telemetry_t *t, char *buf, size_t cap)
{
	char soc_tok[16];
	char batt_tok[16];
	char bsoc_tok[16];
	char eff_tok[16];
	int batt_dc;
	int eff_x10;
	const char *status;
	const char *advice;
	const char *mode_name;

	if (buf == NULL || cap == 0) {
		return;
	}
	status = rw_fan_health_label(t);
	advice = rw_fan_health_advice(t);
	if (t == NULL || !t->valid) {
		(void)snprintf(buf, cap,
		    "{\"schema\":\"nx789j.fan.v1\",\"valid\":false,\"status\":\"%s\",\"advice\":\"%s\"}\n",
		    status, advice);
		return;
	}
	mode_name = rw_fan_mode_cli_name(rw_fan_classify_mode(t));
	if (mode_name == NULL) {
		mode_name = "manual";
	}
	batt_dc = t->batt_dc;
	if (!rw_fan_temp_dc_valid(batt_dc) && t->batt_c > -20 && t->batt_c <= 120) {
		batt_dc = t->batt_c * 10;
	}
	if (rw_fan_temp_dc_valid(t->soc_dc)) {
		(void)snprintf(soc_tok, sizeof(soc_tok), "%d", t->soc_dc);
	} else {
		(void)snprintf(soc_tok, sizeof(soc_tok), "null");
	}
	if (rw_fan_temp_dc_valid(batt_dc)) {
		(void)snprintf(batt_tok, sizeof(batt_tok), "%d", batt_dc);
	} else {
		(void)snprintf(batt_tok, sizeof(batt_tok), "null");
	}
	if (t->batt_soc >= 0 && t->batt_soc <= 100) {
		(void)snprintf(bsoc_tok, sizeof(bsoc_tok), "%d", t->batt_soc);
	} else {
		(void)snprintf(bsoc_tok, sizeof(bsoc_tok), "null");
	}
	eff_x10 = rw_fan_rpm_per_pct_x10(t);
	if (eff_x10 >= 0) {
		(void)snprintf(eff_tok, sizeof(eff_tok), "%d.%d", eff_x10 / 10, eff_x10 % 10);
	} else {
		(void)snprintf(eff_tok, sizeof(eff_tok), "null");
	}
	(void)snprintf(buf, cap,
	    "{"
	    "\"schema\":\"nx789j.fan.v1\","
	    "\"valid\":true,"
	    "\"status\":\"%s\","
	    "\"advice\":\"%s\","
	    "\"mode\":\"%s\","
	    "\"ready\":%s,"
	    "\"broken\":%s,"
	    "\"stalled\":%s,"
	    "\"degraded\":%s,"
	    "\"running\":%s,"
	    "\"dark_pause\":%s,"
	    "\"ramping\":%s,"
	    "\"fast_charging\":%s,"
	    "\"low_batt_cap\":%s,"
	    "\"duty\":%d,"
	    "\"want_duty\":%d,"
	    "\"target_duty\":%d,"
	    "\"auto_mode\":%d,"
	    "\"auto_duty\":%d,"
	    "\"rpm\":%u,"
	    "\"soc_dc\":%s,"
	    "\"batt_dc\":%s,"
	    "\"batt_soc\":%s,"
	    "\"starts\":%u,"
	    "\"stops\":%u,"
	    "\"spin_min\":%u,"
	    "\"stall_kicks\":%u,"
	    "\"stall_recov\":%u,"
	    "\"thrash_suppressed\":%u,"
	    "\"spmi_errors\":%u,"
	    "\"rpm_per_pct\":%s"
	    "}\n",
	    status, advice, mode_name,
	    t->ready ? "true" : "false",
	    t->broken ? "true" : "false",
	    t->stalled ? "true" : "false",
	    t->degraded ? "true" : "false",
	    t->running ? "true" : "false",
	    t->dark_pause ? "true" : "false",
	    t->ramping ? "true" : "false",
	    t->fast_charging ? "true" : "false",
	    t->low_batt_cap ? "true" : "false",
	    t->duty, t->want_duty, t->target_duty, t->auto_mode, t->auto_duty,
	    t->rpm, soc_tok, batt_tok, bsoc_tok,
	    t->starts, t->stops, t->spin_minutes,
	    t->stall_kicks, t->stall_recov, t->thrash_suppressed, t->spmi_errors,
	    eff_tok);
}

#ifdef __cplusplus
}
#endif

#endif /* RW_FAN_CORE_H */
