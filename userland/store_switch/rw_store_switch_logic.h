/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 GIT-LINCC & contributors */
/* Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26 */
/*
 * Pure-C, zero-SDK core logic for the NX789J App Store Multi-Account Hot Switcher.
 * Shared by redwood_store_switch CLI, RedwoodStoreSwitch.app, and host ASan/UBSan tests.
 */
#ifndef RW_STORE_SWITCH_LOGIC_H
#define RW_STORE_SWITCH_LOGIC_H

#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RW_SW_STATE_DIR        "/private/var/mobile/Library/Preferences/com.redwood.storeswitch"
#define RW_SW_STOREFRONT_FILE  RW_SW_STATE_DIR "/storefront.txt"
#define RW_SW_PARK_GUARD_FILE  RW_SW_STATE_DIR "/park_guard.json"
#define RW_SW_HOOK_READY_FILE  RW_SW_STATE_DIR "/.hook_ready"
#define RW_SW_CONFIG_FILE      RW_SW_STATE_DIR "/config.json"
#define RW_SW_LEGACY_SF_FILE   "/private/var/hakios_sapd/storefront.txt"
#define RW_SW_PARK_MAX_TTL_SEC 30LL

typedef struct {
	const char *prefix;
	const char *code;
	const char *zh_name;
	const char *flag;
} rw_sw_region_t;

static const rw_sw_region_t kRwSwRegions[] = {
	{ "143465", "CN", "\xe4\xb8\xad\xe5\x9b\xbd\xe5\xa4\xa7\xe9\x99\x86", "\xf0\x9f\x87\xa8\xf0\x9f\x87\xb3" },
	{ "143441", "US", "\xe7\xbe\x8e\xe5\x9b\xbd",                         "\xf0\x9f\x87\xba\xf0\x9f\x87\xb8" },
	{ "143470", "TW", "\xe4\xb8\xad\xe5\x9b\xbd\xe5\x8f\xb0\xe6\xb9\xbe", "\xf0\x9f\x87\xb9\xf0\x9f\x87\xbc" },
	{ "143463", "HK", "\xe4\xb8\xad\xe5\x9b\xbd\xe9\xa6\x99\xe6\xb8\xaf", "\xf0\x9f\x87\xad\xf0\x9f\x87\xb0" },
	{ "143462", "JP", "\xe6\x97\xa5\xe6\x9c\xac",                         "\xf0\x9f\x87\xaf\xf0\x9f\x87\xb5" },
	{ "143464", "SG", "\xe6\x96\xb0\xe5\x8a\xa0\xe5\x9d\xa1",             "\xf0\x9f\x87\xb8\xf0\x9f\x87\xac" },
	{ "143444", "GB", "\xe8\x8b\xb1\xe5\x9b\xbd",                         "\xf0\x9f\x87\xac\xf0\x9f\x87\xa7" },
	{ "143466", "KR", "\xe9\x9f\xa9\xe5\x9b\xbd",                         "\xf0\x9f\x87\xb0\xf0\x9f\x87\xb7" },
	{ "143460", "AU", "\xe6\xbe\xb3\xe5\xa4\xa7\xe5\x88\xa9\xe4\xba\x9a", "\xf0\x9f\x87\xa6\xf0\x9f\x87\xba" },
	{ "143455", "CA", "\xe5\x8a\xa0\xe6\x8b\xbf\xe5\xa4\xa7",             "\xf0\x9f\x87\xa8\xf0\x9f\x87\xa6" },
	{ "143443", "DE", "\xe5\xbe\xb7\xe5\x9b\xbd",                         "\xf0\x9f\x87\xa9\xf0\x9f\x87\xaa" },
	{ "143442", "FR", "\xe6\xb3\x95\xe5\x9b\xbd",                         "\xf0\x9f\x87\xab\xf0\x9f\x87\xb7" },
	{ "143515", "MO", "\xe4\xb8\xad\xe5\x9b\xbd\xe6\xbe\xb3\xe9\x97\xa8", "\xf0\x9f\x87\xb2\xf0\x9f\x87\xb4" },
	{ "143473", "MY", "\xe9\xa9\xac\xe6\x9d\xa5\xe8\xa5\xbf\xe4\xba\x9a", "\xf0\x9f\x87\xb2\xf0\x9f\x87\xbe" },
	{ "143475", "TH", "\xe6\xb3\xb0\xe5\x9b\xbd",                         "\xf0\x9f\x87\xb9\xf0\x9f\x87\xad" },
	{ "143474", "PH", "\xe8\x8f\xb2\xe5\xbe\x8b\xe5\xae\xbe",             "\xf0\x9f\x87\xb5\xf0\x9f\x87\xad" },
	{ "143467", "IN", "\xe5\x8d\xb0\xe5\xba\xa6",                         "\xf0\x9f\x87\xae\xf0\x9f\x87\xb3" },
	{ "143480", "TR", "\xe5\x9c\x9f\xe8\x80\xb3\xe5\x85\xb6",             "\xf0\x9f\x87\xb9\xf0\x9f\x87\xb7" },
	{ "143469", "RU", "\xe4\xbf\x84\xe7\xbd\x97\xe6\x96\xaf",             "\xf0\x9f\x87\xb7\xf0\x9f\x87\xba" },
	{ "143476", "ID", "\xe5\x8d\xb0\xe5\xb0\xbc",                         "\xf0\x9f\x87\xae\xf0\x9f\x87\xa9" },
	{ "143505", "AR", "\xe9\x98\xbf\xe6\xa0\xb9\xe5\xbb\xb7",             "\xf0\x9f\x87\xa6\xf0\x9f\x87\xb7" },
	{ "143471", "VN", "\xe8\xb6\x8a\xe5\x8d\x97",                         "\xf0\x9f\x87\xbb\xf0\x9f\x87\xb3" },
	{ "143461", "NZ", "\xe6\x96\xb0\xe8\xa5\xbf\xe5\x85\xb0",             "\xf0\x9f\x87\xb3\xf0\x9f\x87\xbf" },
};

static inline bool
rw_sw_str_eq_ci(const char *a, const char *b)
{
	if (a == NULL || b == NULL) return false;
	while (*a != '\0' && *b != '\0') {
		if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

/*
 * Hard safety invariant: ONLY real production App Store (iTunesStore) accounts
 * are eligible. Primary iCloud (AppleAccount), AuthKit (idms), local storefront
 * placeholder accounts, and sandbox accounts are strictly excluded.
 */
static inline bool
rw_sw_is_eligible_store_account(const char *account_type_id, bool is_local, bool is_sandbox)
{
	if (account_type_id == NULL || is_local || is_sandbox) {
		return false;
	}
	return strcmp(account_type_id, "com.apple.account.iTunesStore") == 0;
}

static inline bool
rw_sw_valid_uuid_id(const char *id_str)
{
	if (id_str == NULL) return false;
	size_t n = strlen(id_str);
	if (n < 8u || n > 64u) return false;
	for (size_t i = 0u; i < n; i++) {
		unsigned char c = (unsigned char)id_str[i];
		if (!(isalnum(c) || c == '-')) return false;
	}
	return true;
}

static inline bool
rw_sw_valid_storefront(const char *sf)
{
	if (sf == NULL) return false;
	size_t n = strlen(sf);
	if (n < 6u || n > 32u) return false;
	size_t digits = 0u;
	for (size_t i = 0u; i < n; i++) {
		unsigned char c = (unsigned char)sf[i];
		if (isdigit(c)) {
			digits++;
		} else if (c != '-' && c != ',') {
			return false;
		}
	}
	return digits >= 6u && isdigit((unsigned char)sf[0]);
}

static inline bool
rw_sw_extract_storefront_prefix(const char *sf, char out[16])
{
	if (out == NULL) return false;
	out[0] = '\0';
	if (!rw_sw_valid_storefront(sf)) return false;
	size_t len = 0u;
	while (sf[len] != '\0' && isdigit((unsigned char)sf[len]) && len < 15u) {
		out[len] = sf[len];
		len++;
	}
	out[len] = '\0';
	return len >= 6u;
}

static inline const rw_sw_region_t *
rw_sw_lookup_region(const char *storefront)
{
	char pfx[16];
	if (!rw_sw_extract_storefront_prefix(storefront, pfx)) {
		return NULL;
	}
	size_t count = sizeof(kRwSwRegions) / sizeof(kRwSwRegions[0]);
	for (size_t i = 0u; i < count; i++) {
		if (strcmp(kRwSwRegions[i].prefix, pfx) == 0) {
			return &kRwSwRegions[i];
		}
	}
	return NULL;
}

/*
 * Redact an Apple ID username for safe display/logging (e.g., "alice@gmail.com" -> "a***e@g***.com").
 */
static inline void
rw_sw_mask_username(const char *username, char *out, size_t cap)
{
	if (out == NULL || cap == 0u) return;
	out[0] = '\0';
	if (username == NULL || username[0] == '\0') {
		snprintf(out, cap, "unknown");
		return;
	}
	const char *at = strchr(username, '@');
	if (at == NULL) {
		size_t n = strlen(username);
		if (n <= 2u) {
			snprintf(out, cap, "***");
		} else {
			snprintf(out, cap, "%c***%c", username[0], username[n - 1u]);
		}
		return;
	}
	size_t ulen = (size_t)(at - username);
	const char *dom = at + 1;
	const char *dot = strrchr(dom, '.');
	char ubuf[16];
	if (ulen == 0u) {
		snprintf(ubuf, sizeof(ubuf), "***");
	} else if (ulen == 1u) {
		snprintf(ubuf, sizeof(ubuf), "%c***", username[0]);
	} else if (ulen <= 3u) {
		snprintf(ubuf, sizeof(ubuf), "%c***", username[0]);
	} else {
		snprintf(ubuf, sizeof(ubuf), "%c%c***%c", username[0], username[1], username[ulen - 1u]);
	}
	if (dot != NULL && dot > dom && dot[1] != '\0') {
		snprintf(out, cap, "%s@%c***%s", ubuf, dom[0], dot);
	} else if (dom[0] != '\0') {
		snprintf(out, cap, "%s@%c***", ubuf, dom[0]);
	} else {
		snprintf(out, cap, "%s@***", ubuf);
	}
}

static inline bool
rw_sw_sanitize_alias(const char *raw, char *out, size_t cap)
{
	if (out == NULL || cap < 2u) return false;
	out[0] = '\0';
	if (raw == NULL) return false;
	while (*raw == ' ' || *raw == '\t' || *raw == '\r' || *raw == '\n') raw++;
	size_t w = 0u;
	for (const unsigned char *p = (const unsigned char *)raw; *p != '\0' && w + 1u < cap; p++) {
		if (*p < 0x20u || *p == 0x7fu || *p == '"' || *p == '\\') {
			continue;
		}
		out[w++] = (char)*p;
	}
	while (w > 0u && (out[w - 1u] == ' ' || out[w - 1u] == '\t')) {
		w--;
	}
	out[w] = '\0';
	return w > 0u;
}

/*
 * Strictly allowlist ONLY stateless App Store UI/cache daemons for bounce on switch.
 * NEVER bounce accountsd, akd, apsd, SpringBoard, dataaccessd, cloudd, or redwood_anisetted.
 */
static inline bool
rw_sw_is_bounceable_store_proc(const char *proc_name)
{
	if (proc_name == NULL || proc_name[0] == '\0') return false;
	const char *base = strrchr(proc_name, '/');
	base = base != NULL ? base + 1 : proc_name;
	return strcmp(base, "AppStore") == 0 ||
	       strcmp(base, "appstored") == 0 ||
	       strcmp(base, "amsaccountsd") == 0 ||
	       strcmp(base, "itunesstored") == 0 ||
	       strcmp(base, "amsengagementd") == 0 ||
	       strcmp(base, "appstorecomponentsd") == 0;
}

static inline bool
rw_sw_format_park_guard(const char *acct_id, int64_t expires_unix, char *out, size_t cap)
{
	if (out == NULL || cap < 48u || !rw_sw_valid_uuid_id(acct_id) || expires_unix <= 0LL) {
		return false;
	}
	int n = snprintf(out, cap, "{\"id\":\"%s\",\"expires\":%lld}\n",
	    acct_id, (long long)expires_unix);
	return n > 0 && (size_t)n < cap;
}

/*
 * Validate short-lived park guard JSON against target account UUID and current unix time.
 * Shared semantics with inject_store26.m's accountsd AMSAccountNotificationPlugin guard.
 */
static inline bool
rw_sw_validate_park_guard(const char *json, size_t json_len, const char *acct_id, int64_t now_unix)
{
	if (json == NULL || json_len < 20u || json_len > 512u ||
	    !rw_sw_valid_uuid_id(acct_id) || now_unix <= 0LL) {
		return false;
	}
	char buf[520];
	memcpy(buf, json, json_len);
	buf[json_len] = '\0';

	const char *id_key = strstr(buf, "\"id\":\"");
	if (id_key == NULL) return false;
	const char *id_val = id_key + 6;
	const char *id_end = strchr(id_val, '"');
	if (id_end == NULL) return false;
	size_t id_len = (size_t)(id_end - id_val);
	if (id_len != strlen(acct_id) || memcmp(id_val, acct_id, id_len) != 0) {
		return false;
	}

	const char *exp_key = strstr(buf, "\"expires\":");
	if (exp_key == NULL) return false;
	const char *p = exp_key + 10;
	while (*p == ' ' || *p == '\t') p++;
	if (!isdigit((unsigned char)*p)) return false;
	char *endp = NULL;
	long long exp_val = strtoll(p, &endp, 10);
	if (endp == p || exp_val <= 0LL) return false;
	if (now_unix > (int64_t)exp_val) return false;
	if (((int64_t)exp_val - now_unix) > RW_SW_PARK_MAX_TTL_SEC) return false;
	return true;
}

typedef struct {
	const char *identifier;
	const char *alias;
	const char *storefront;
	const char *region_code;
	bool active;
	bool authenticated;
	bool has_token;
} rw_sw_slot_view_t;

/*
 * Resolve user selector (1-based index, exact UUID, unique UUID prefix >= 4,
 * alias, region code like "CN"/"TW"/"US", or storefront prefix like "143480").
 * Returns matched index [0..count-1], -1 if not found, -2 if ambiguous.
 */
static inline int
rw_sw_match_selector(const rw_sw_slot_view_t *slots, size_t count, const char *selector)
{
	if (slots == NULL || count == 0u || selector == NULL || selector[0] == '\0') {
		return -1;
	}

	/* 1. Exact UUID match */
	for (size_t i = 0u; i < count; i++) {
		if (slots[i].identifier != NULL && rw_sw_str_eq_ci(slots[i].identifier, selector)) {
			return (int)i;
		}
	}

	/* 2. Pure positive integer 1..count (short index; 6+ digits treated as storefront prefix) */
	size_t slen = strlen(selector);
	bool all_digits = true;
	for (size_t i = 0u; i < slen; i++) {
		if (!isdigit((unsigned char)selector[i])) {
			all_digits = false;
			break;
		}
	}
	if (all_digits && slen <= 3u) {
		long idx = strtol(selector, NULL, 10);
		if (idx >= 1L && (size_t)idx <= count) {
			return (int)(idx - 1L);
		}
		return -1;
	}

	/* 3. Exact alias match (case-insensitive) */
	int match = -1;
	int hits = 0;
	for (size_t i = 0u; i < count; i++) {
		if (slots[i].alias != NULL && slots[i].alias[0] != '\0' &&
		    rw_sw_str_eq_ci(slots[i].alias, selector)) {
			match = (int)i;
			hits++;
		}
	}
	if (hits == 1) return match;
	if (hits > 1) return -2;

	/* 4. Region code (e.g. CN, US, TW, JP) or storefront prefix (e.g. 143480) */
	match = -1;
	hits = 0;
	for (size_t i = 0u; i < count; i++) {
		bool ok = false;
		if (slots[i].region_code != NULL && rw_sw_str_eq_ci(slots[i].region_code, selector)) {
			ok = true;
		} else if (slots[i].storefront != NULL) {
			char pfx[16];
			if (rw_sw_extract_storefront_prefix(slots[i].storefront, pfx) &&
			    (strcmp(pfx, selector) == 0 || strcmp(slots[i].storefront, selector) == 0)) {
				ok = true;
			}
		}
		if (ok) {
			match = (int)i;
			hits++;
		}
	}
	if (hits == 1) return match;
	if (hits > 1) return -2;

	/* 5. Unique UUID prefix (>= 4 chars) */
	if (slen >= 4u) {
		match = -1;
		hits = 0;
		for (size_t i = 0u; i < count; i++) {
			if (slots[i].identifier != NULL && strlen(slots[i].identifier) >= slen) {
				bool pfx_ok = true;
				for (size_t j = 0u; j < slen; j++) {
					if (tolower((unsigned char)slots[i].identifier[j]) !=
					    tolower((unsigned char)selector[j])) {
						pfx_ok = false;
						break;
					}
				}
				if (pfx_ok) {
					match = (int)i;
					hits++;
				}
			}
		}
		if (hits == 1) return match;
		if (hits > 1) return -2;
	}

	return -1;
}

/*
 * Pick the next non-active account for 1-tap "flip" mode.
 * Prefers inactive accounts that have a valid token & authenticated state.
 * Returns target index or -1 if fewer than 2 accounts exist.
 */
static inline int
rw_sw_pick_quick_flip_target(const rw_sw_slot_view_t *slots, size_t count)
{
	if (slots == NULL || count < 2u) {
		return -1;
	}
	int active_idx = -1;
	for (size_t i = 0u; i < count; i++) {
		if (slots[i].active) {
			active_idx = (int)i;
			break;
		}
	}
	size_t start = (active_idx >= 0) ? ((size_t)active_idx + 1u) : 0u;
	/* Pass 1: next inactive account with token + authenticated */
	for (size_t step = 0u; step < count; step++) {
		size_t idx = (start + step) % count;
		if ((int)idx == active_idx) continue;
		if (slots[idx].authenticated && slots[idx].has_token) {
			return (int)idx;
		}
	}
	/* Pass 2: any inactive account */
	for (size_t step = 0u; step < count; step++) {
		size_t idx = (start + step) % count;
		if ((int)idx == active_idx) continue;
		return (int)idx;
	}
	return -1;
}

#ifdef __cplusplus
}
#endif

#endif /* RW_STORE_SWITCH_LOGIC_H */
