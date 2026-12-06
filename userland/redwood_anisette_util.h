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

/* Parse http://<host>[:<port>][/<path>] for direct POSIX TCP probing (https:// returns false). */
static inline bool
rw_anisette_parse_http_endpoint(const char *url, char *host_out, size_t host_cap,
    uint16_t *port_out, char *path_out, size_t path_cap)
{
	if (host_out != NULL && host_cap > 0u) host_out[0] = '\0';
	if (path_out != NULL && path_cap > 0u) path_out[0] = '\0';
	if (port_out != NULL) *port_out = 0u;
	if (url == NULL || host_out == NULL || host_cap < 4u || port_out == NULL ||
	    path_out == NULL || path_cap < 2u) {
		return false;
	}
	if (strncmp(url, "http://", 7u) != 0) return false;
	const char *p = url + 7u;
	if (*p == '\0' || *p == '/' || *p == ':' || *p == '[') return false;

	const char *slash = strchr(p, '/');
	const char *auth_end = slash != NULL ? slash : (p + strlen(p));
	const char *colon = NULL;
	for (const char *c = p; c < auth_end; c++) {
		unsigned char ch = (unsigned char)*c;
		if (ch <= 0x20u || ch >= 0x7fu || ch == '@') return false;
		if (*c == ':') {
			if (colon != NULL) return false;
			colon = c;
		}
	}

	const char *host_end = colon != NULL ? colon : auth_end;
	size_t hlen = (size_t)(host_end - p);
	if (hlen == 0u || hlen >= host_cap) return false;

	uint32_t port = 80u;
	if (colon != NULL) {
		const char *pp = colon + 1u;
		if (pp >= auth_end) return false;
		port = 0u;
		for (; pp < auth_end; pp++) {
			if (*pp < '0' || *pp > '9') return false;
			port = port * 10u + (uint32_t)(*pp - '0');
			if (port > 65535u) return false;
		}
		if (port == 0u) return false;
	}

	const char *path = slash != NULL ? slash : "/";
	size_t plen = strlen(path);
	if (plen == 0u || plen >= path_cap) return false;
	for (size_t i = 0u; i < plen; i++) {
		unsigned char ch = (unsigned char)path[i];
		if (ch <= 0x20u || ch >= 0x7fu) return false;
	}

	memcpy(host_out, p, hlen);
	host_out[hlen] = '\0';
	*port_out = (uint16_t)port;
	memcpy(path_out, path, plen + 1u);
	return true;
}

static inline bool
rw_anisette_find_json_value(const char *body, size_t body_len, const char *key,
    char *val_out, size_t val_cap)
{
	if (val_out != NULL && val_cap > 0u) val_out[0] = '\0';
	if (body == NULL || body_len == 0u || key == NULL || key[0] == '\0') return false;
	size_t klen = strlen(key);
	if (klen + 3u >= body_len) return false;

	for (size_t i = 0u; i + klen + 2u < body_len; i++) {
		if (body[i] != '"') continue;
		if (memcmp(body + i + 1u, key, klen) != 0) continue;
		if (body[i + 1u + klen] != '"') continue;

		size_t pos = i + 2u + klen;
		while (pos < body_len && (body[pos] == ' ' || body[pos] == '\t' || body[pos] == '\r' || body[pos] == '\n')) pos++;
		if (pos >= body_len || body[pos] != ':') continue;
		pos++;
		while (pos < body_len && (body[pos] == ' ' || body[pos] == '\t' || body[pos] == '\r' || body[pos] == '\n')) pos++;
		if (pos >= body_len) return false;

		if (body[pos] == '"') {
			pos++;
			size_t start = pos;
			while (pos < body_len && body[pos] != '"') {
				if (body[pos] == '\\' && pos + 1u < body_len) pos += 2u;
				else pos++;
			}
			if (pos >= body_len || pos == start) return false;
			size_t vlen = pos - start;
			if (val_out != NULL && val_cap > 1u) {
				size_t cp = vlen < val_cap - 1u ? vlen : val_cap - 1u;
				memcpy(val_out, body + start, cp);
				val_out[cp] = '\0';
			}
			return true;
		}
		if (body[pos] >= '0' && body[pos] <= '9') {
			size_t start = pos;
			while (pos < body_len && body[pos] >= '0' && body[pos] <= '9') pos++;
			size_t vlen = pos - start;
			if (val_out != NULL && val_cap > 1u) {
				size_t cp = vlen < val_cap - 1u ? vlen : val_cap - 1u;
				memcpy(val_out, body + start, cp);
				val_out[cp] = '\0';
			}
			return true;
		}
		return false;
	}
	return false;
}

static inline bool
rw_anisette_check_json_body(const char *body, size_t body_len,
    bool *has_mid_out, bool *has_otp_out, bool *has_lu_out, uint64_t *rinfo_out)
{
	char tmp[64];
	bool mid = rw_anisette_find_json_value(body, body_len, "X-Apple-I-MD-M", tmp, sizeof(tmp));
	bool otp = rw_anisette_find_json_value(body, body_len, "X-Apple-I-MD", tmp, sizeof(tmp));
	bool lu = rw_anisette_find_json_value(body, body_len, "X-Apple-I-MD-LU", tmp, sizeof(tmp));
	uint64_t rinfo = RW_ANISETTE_DEFAULT_RINFO;
	if (rw_anisette_find_json_value(body, body_len, "X-Apple-I-MD-RINFO", tmp, sizeof(tmp))) {
		rinfo = rw_anisette_parse_rinfo(tmp);
	}
	if (has_mid_out != NULL) *has_mid_out = mid;
	if (has_otp_out != NULL) *has_otp_out = otp;
	if (has_lu_out != NULL) *has_lu_out = lu;
	if (rinfo_out != NULL) *rinfo_out = rinfo;
	return mid && otp;
}

static inline bool
rw_anisette_is_loopback_url(const char *url)
{
	if (url == NULL) return false;
	return (strncmp(url, "http://127.0.0.1:", 17u) == 0 ||
	        strncmp(url, "http://localhost:", 17u) == 0);
}

static inline bool
rw_anisette_parse_u64_strict(const char *s, uint64_t *out)
{
	if (out != NULL) *out = 0ULL;
	if (s == NULL || *s < '0' || *s > '9') return false;
	uint64_t val = 0ULL;
	while (*s >= '0' && *s <= '9') {
		uint64_t d = (uint64_t)(*s - '0');
		if (val > (UINT64_MAX - d) / 10ULL) return false;
		val = val * 10ULL + d;
		s++;
	}
	if (*s != '\0' || val == 0ULL) return false;
	if (out != NULL) *out = val;
	return true;
}

static inline bool
rw_anisette_check_store_json_body(const char *body, size_t body_len,
    bool *has_amd_m_out, bool *has_amd_out)
{
	char tmp[96];
	bool mid = rw_anisette_find_json_value(body, body_len, "X-Apple-AMD-M", tmp, sizeof(tmp));
	bool otp = rw_anisette_find_json_value(body, body_len, "X-Apple-AMD", tmp, sizeof(tmp));
	if (has_amd_m_out != NULL) *has_amd_m_out = mid;
	if (has_amd_out != NULL) *has_amd_out = otp;
	return mid && otp;
}

static inline bool
rw_anisette_check_kbsync_json_body(const char *body, size_t body_len,
    bool *has_kbsync_out, uint64_t *bytes_out)
{
	char kb[384], bstr[32];
	bool has_kb = rw_anisette_find_json_value(body, body_len, "kbsync", kb, sizeof(kb)) && strlen(kb) >= 64u;
	uint64_t nbytes = 0ULL;
	if (rw_anisette_find_json_value(body, body_len, "bytes", bstr, sizeof(bstr))) {
		(void)rw_anisette_parse_u64_strict(bstr, &nbytes);
	}
	if (has_kbsync_out != NULL) *has_kbsync_out = has_kb;
	if (bytes_out != NULL) *bytes_out = nbytes;
	return has_kb && nbytes >= 64ULL;
}

#endif /* REDWOOD_ANISETTE_UTIL_H */
