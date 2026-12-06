/*
 * redwood_anisette_util.h -- Pure-C11 helpers for opt-in Anisette-v3 HTTP relay
 * configuration (URL validation and routingInfo parsing).
 *
 * Shared by userland/inject_store26.m, userland/redwood_bio_ctl.c, and host ASan+UBSan tests.
 */
#ifndef REDWOOD_ANISETTE_UTIL_H
#define REDWOOD_ANISETTE_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define RW_ANISETTE_URL_PATH      "/private/var/hakios_sapd/anisette_url.txt"
#define RW_ANISETTE_DEFAULT_RINFO 17106176ULL

static inline bool
rw_anisette_sanitize_url(const char *raw, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) out[0] = '\0';
	if (raw == NULL || out == NULL || cap < 16u) return false;

	const char *s = raw;
	while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
	if (*s == '\0' || *s == '#') return false;

	size_t len = 0u;
	while (s[len] != '\0' && s[len] != '\r' && s[len] != '\n') len++;
	while (len > 0u && (s[len - 1u] == ' ' || s[len - 1u] == '\t')) len--;
	if (len == 0u || len >= cap) return false;

	if (len == 3u && (s[0] == 'o' || s[0] == 'O') &&
	    (s[1] == 'f' || s[1] == 'F') && (s[2] == 'f' || s[2] == 'F')) {
		return false;
	}

	bool is_http = (len >= 10u && strncmp(s, "http://", 7u) == 0);
	bool is_https = (len >= 11u && strncmp(s, "https://", 8u) == 0);
	if (!is_http && !is_https) return false;

	size_t host_off = is_https ? 8u : 7u;
	if (host_off >= len || s[host_off] == '/' || s[host_off] == ' ') return false;

	for (size_t i = 0u; i < len; i++) {
		unsigned char ch = (unsigned char)s[i];
		if (ch <= 0x20u || ch >= 0x7fu) return false;
	}

	memcpy(out, s, len);
	out[len] = '\0';
	return true;
}

static inline uint64_t
rw_anisette_parse_rinfo(const char *s)
{
	if (s == NULL || *s == '\0') return RW_ANISETTE_DEFAULT_RINFO;
	while (*s == ' ' || *s == '\t') s++;
	if (*s < '0' || *s > '9') return RW_ANISETTE_DEFAULT_RINFO;
	uint64_t val = 0ULL;
	while (*s >= '0' && *s <= '9') {
		uint64_t d = (uint64_t)(*s - '0');
		if (val > (UINT64_MAX - d) / 10ULL) return RW_ANISETTE_DEFAULT_RINFO;
		val = val * 10ULL + d;
		s++;
	}
	return val > 0ULL ? val : RW_ANISETTE_DEFAULT_RINFO;
}

#endif /* REDWOOD_ANISETTE_UTIL_H */
