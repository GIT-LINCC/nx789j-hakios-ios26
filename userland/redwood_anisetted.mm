/*
 * redwood_anisetted.mm -- NX789J native on-device loopback Anisette HTTP daemon.
 *
 * Uses clean-room MIT apple-auth (C++20 ADI provisioning/OTP) + MbedTLS crypto,
 * zero proprietary Apple binaries, zero CPU emulation, zero external PC/server.
 *
 * Design & Safety Guarantees:
 *   - Binds STRICTLY to 127.0.0.1:<port> (default 6969, INADDR_LOOPBACK only).
 *   - ZERO boot-time network I/O: provisions lazily on the first GET / request,
 *     persists encrypted ADI state under /private/var/hakios_sapd/adi/ (0600,
 *     atomic tmp+fsync+rename), and serves all subsequent OTPs offline (<0.2 ms).
 *   - Resilient multi-IPv4 TLS client (reads active SCDynamicStore IPv4 DNS +
 *     router first, supplements with getaddrinfo/public DNS, non-blocking 3s
 *     per-IP connect skips blackholed carrier edge IPs automatically, verifies
 *     certificates via iOS Security.framework built-in Apple Root CA trust).
 *   - Provisions with Mac OS X 26.6 identity (required by Apple Nov 2026 GSA
 *     edge/ADI policy) and intentionally OMITS X-MMe-Client-Info from GET /
 *     JSON so iOS akd preserves its authentic native iPhone OS 26.6.2 header
 *     (proven to pass GsService2 and avoid -22410 Device-Id mismatch).
 */
#import <Foundation/Foundation.h>
#include <Security/Security.h>
#include <apple_auth/core.hpp>
#include <apple_auth/store_core.hpp>

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <memory>
#include <string>
#include <vector>

#define RW_ANI_DEFAULT_PORT      6969u
#define RW_ANI_DEFAULT_STATE_DIR "/private/var/hakios_sapd/adi"
#define RW_ANI_PROFILE_NAME      "adi.pb"
#define RW_ANI_STORE_PROF_NAME   "adi.pb"
#define RW_ANI_PROV_CLIENT_INFO  "<MacBookPro13,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
#define RW_ANI_PROV_USER_AGENT   "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0"
#define RW_ANI_PROV_APP_NAME     "Setup"
#define RW_ANI_STORE_USER_AGENT  "Configurator/2.17 (Macintosh; OS X 15.2; 24C101) AppleWebKit/0620.1.16.11.6"
#define RW_ANI_STORE_FINISH_URL  "https://auth.itunes.apple.com/auth/v1/otp/1.5/finish"
#define RW_ANI_DEFAULT_RINFO     "17106176"

static volatile sig_atomic_t g_stop = 0;

static void
handle_signal(int sig)
{
	(void)sig;
	g_stop = 1;
}

static std::string
iso_utc_now(void)
{
	time_t t = time(NULL);
	struct tm g;
	gmtime_r(&t, &g);
	char buf[32];
	strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &g);
	return std::string(buf);
}

static std::string
bytes_to_hex(const uint8_t *data, size_t len, bool upper)
{
	const char *hd = upper ? "0123456789ABCDEF" : "0123456789abcdef";
	std::string out;
	out.reserve(len * 2u);
	for (size_t i = 0; i < len; i++) {
		out.push_back(hd[data[i] >> 4]);
		out.push_back(hd[data[i] & 0x0fu]);
	}
	return out;
}

static bool
hex_to_bytes(const char *hex, uint8_t *out, size_t want_len)
{
	if (!hex || strlen(hex) != want_len * 2u) {
		return false;
	}
	for (size_t i = 0; i < want_len; i++) {
		unsigned v = 0;
		char pair[3] = { hex[i * 2u], hex[i * 2u + 1u], '\0' };
		char *end = NULL;
		v = (unsigned)strtoul(pair, &end, 16);
		if (end != pair + 2) {
			return false;
		}
		out[i] = (uint8_t)v;
	}
	return true;
}

static bool
atomic_write_file(const std::string &path, const void *data, size_t len, mode_t mode)
{
	std::string tmp = path + ".tmp";
	int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, mode);
	if (fd < 0) {
		return false;
	}
	const uint8_t *p = (const uint8_t *)data;
	size_t written = 0;
	while (written < len) {
		ssize_t n = write(fd, p + written, len - written);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) {
			close(fd);
			unlink(tmp.c_str());
			return false;
		}
		written += (size_t)n;
	}
	(void)fchmod(fd, mode);
	(void)fsync(fd);
	close(fd);
	if (rename(tmp.c_str(), path.c_str()) != 0) {
		unlink(tmp.c_str());
		return false;
	}
	return true;
}

static bool
read_whole_file(const std::string &path, std::vector<uint8_t> &out, size_t max_bytes)
{
	int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW);
	if (fd < 0) {
		return false;
	}
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || (size_t)st.st_size > max_bytes) {
		close(fd);
		return false;
	}
	out.resize((size_t)st.st_size);
	size_t got = 0;
	while (got < out.size()) {
		ssize_t n = read(fd, out.data() + got, out.size() - got);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) {
			close(fd);
			out.clear();
			return false;
		}
		got += (size_t)n;
	}
	close(fd);
	return true;
}

/* ============================================================================
 * Multi-IPv4 Resilient DNS + SecureTransport HTTPS Client (Apple Root CA G3)
 * ============================================================================ */

static void
push_unique_ip(std::vector<struct in_addr> &out, struct in_addr a)
{
	if (a.s_addr == 0u || a.s_addr == htonl(INADDR_LOOPBACK)) {
		return;
	}
	for (const auto &ex : out) {
		if (ex.s_addr == a.s_addr) {
			return;
		}
	}
	out.push_back(a);
}

static void
udp_dns_a_all(const char *server_ip, const char *host, std::vector<struct in_addr> &out)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return;
	struct timeval tv = { 2, 0 };
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(53);
	if (inet_pton(AF_INET, server_ip, &sa.sin_addr) != 1) {
		close(fd);
		return;
	}

	uint8_t pkt[256];
	memset(pkt, 0, sizeof(pkt));
	uint16_t qid = (uint16_t)(arc4random() & 0xffffu);
	pkt[0] = (uint8_t)(qid >> 8);
	pkt[1] = (uint8_t)(qid & 0xffu);
	pkt[2] = 0x01;
	pkt[5] = 0x01;
	size_t pos = 12;
	const char *p = host;
	while (*p && pos + 64 < sizeof(pkt)) {
		const char *dot = strchr(p, '.');
		size_t l = dot ? (size_t)(dot - p) : strlen(p);
		if (l == 0 || l > 63) {
			close(fd);
			return;
		}
		pkt[pos++] = (uint8_t)l;
		memcpy(pkt + pos, p, l);
		pos += l;
		if (!dot) break;
		p = dot + 1;
	}
	pkt[pos++] = 0;
	pkt[pos++] = 0; pkt[pos++] = 1;
	pkt[pos++] = 0; pkt[pos++] = 1;

	if (sendto(fd, pkt, pos, 0, (struct sockaddr *)&sa, sizeof(sa)) != (ssize_t)pos) {
		close(fd);
		return;
	}
	uint8_t resp[512];
	ssize_t n = recvfrom(fd, resp, sizeof(resp), 0, NULL, NULL);
	close(fd);
	if (n < 12 || resp[0] != pkt[0] || resp[1] != pkt[1]) return;

	uint16_t ancount = (uint16_t)((resp[6] << 8) | resp[7]);
	size_t off = pos;
	for (uint16_t i = 0; i < ancount && off + 12 <= (size_t)n; i++) {
		while (off < (size_t)n) {
			if ((resp[off] & 0xc0u) == 0xc0u) { off += 2; break; }
			if (resp[off] == 0u) { off += 1; break; }
			off += 1u + resp[off];
		}
		if (off + 10 > (size_t)n) break;
		uint16_t rtype = (uint16_t)((resp[off] << 8) | resp[off + 1]);
		uint16_t rlen = (uint16_t)((resp[off + 8] << 8) | resp[off + 9]);
		off += 10;
		if (off + rlen > (size_t)n) break;
		if (rtype == 1u && rlen == 4u) {
			struct in_addr a;
			memcpy(&a.s_addr, resp + off, 4);
			push_unique_ip(out, a);
		}
		off += rlen;
	}
}

typedef const void *(*rw_sc_create_t)(CFAllocatorRef, CFStringRef, void *, void *);
typedef CFPropertyListRef (*rw_sc_copy_t)(const void *, CFStringRef);

static std::vector<std::string>
discover_ipv4_dns_servers(void)
{
	std::vector<std::string> servers;
	auto add_v4 = [&](const char *s) {
		struct in_addr tmp;
		if (!s || inet_pton(AF_INET, s, &tmp) != 1) return;
		std::string ss(s);
		for (const auto &e : servers) if (e == ss) return;
		servers.push_back(ss);
	};

	void *sc = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", RTLD_LAZY);
	if (sc) {
		rw_sc_create_t fnCreate = (rw_sc_create_t)dlsym(sc, "SCDynamicStoreCreate");
		rw_sc_copy_t fnCopy = (rw_sc_copy_t)dlsym(sc, "SCDynamicStoreCopyValue");
		if (fnCreate && fnCopy) {
			const void *store = fnCreate(NULL, CFSTR("redwood_anisetted"), NULL, NULL);
			if (store) {
				CFPropertyListRef g4 = fnCopy(store, CFSTR("State:/Network/Global/IPv4"));
				if (g4 && CFGetTypeID(g4) == CFDictionaryGetTypeID()) {
					NSDictionary *d = (__bridge NSDictionary *)g4;
					NSString *router = d[@"Router"];
					if ([router isKindOfClass:[NSString class]]) add_v4(router.UTF8String);
				}
				if (g4) CFRelease(g4);

				CFPropertyListRef gd = fnCopy(store, CFSTR("State:/Network/Global/DNS"));
				if (gd && CFGetTypeID(gd) == CFDictionaryGetTypeID()) {
					NSDictionary *d = (__bridge NSDictionary *)gd;
					NSArray *addrs = d[@"ServerAddresses"];
					if ([addrs isKindOfClass:[NSArray class]]) {
						for (id item in addrs) {
							if ([item isKindOfClass:[NSString class]]) add_v4([(NSString *)item UTF8String]);
						}
					}
				}
				if (gd) CFRelease(gd);
				CFRelease(store);
			}
		}
	}
	/* Multi-carrier / multi-edge public DNS supplements (mitigates dead ISP Apple edge IPs) */
	add_v4("223.5.5.5");
	add_v4("119.29.29.29");
	add_v4("1.1.1.1");
	return servers;
}

struct BadIpEntry {
	uint32_t addr;
	time_t   until;
};
static BadIpEntry g_bad_ips[16];
static pthread_mutex_t g_bad_ip_mu = PTHREAD_MUTEX_INITIALIZER;

static bool
is_bad_ip(struct in_addr a)
{
	time_t now = time(NULL);
	bool bad = false;
	pthread_mutex_lock(&g_bad_ip_mu);
	for (size_t i = 0; i < sizeof(g_bad_ips) / sizeof(g_bad_ips[0]); i++) {
		if (g_bad_ips[i].addr == a.s_addr && g_bad_ips[i].until > now) {
			bad = true;
			break;
		}
	}
	pthread_mutex_unlock(&g_bad_ip_mu);
	return bad;
}

static void
mark_bad_ip(struct in_addr a)
{
	time_t now = time(NULL);
	pthread_mutex_lock(&g_bad_ip_mu);
	size_t slot = 0;
	for (size_t i = 0; i < sizeof(g_bad_ips) / sizeof(g_bad_ips[0]); i++) {
		if (g_bad_ips[i].addr == a.s_addr || g_bad_ips[i].until <= now) {
			slot = i;
			break;
		}
	}
	g_bad_ips[slot].addr = a.s_addr;
	g_bad_ips[slot].until = now + 600;
	pthread_mutex_unlock(&g_bad_ip_mu);
}

static int
connect_nonblock_ms(struct in_addr addr, uint16_t port, int timeout_ms)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return -1;
	int fl = fcntl(fd, F_GETFL, 0);
	if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) {
		close(fd);
		return -1;
	}
	struct sockaddr_in sin;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons(port);
	sin.sin_addr = addr;

	int rc = connect(fd, (struct sockaddr *)&sin, sizeof(sin));
	if (rc != 0 && errno != EINPROGRESS) {
		close(fd);
		return -1;
	}
	if (rc != 0) {
		struct pollfd pfd;
		pfd.fd = fd;
		pfd.events = POLLOUT;
		pfd.revents = 0;
		if (poll(&pfd, 1, timeout_ms) <= 0) {
			close(fd);
			return -1;
		}
		int so_err = 0;
		socklen_t elen = sizeof(so_err);
		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0 || so_err != 0) {
			close(fd);
			return -1;
		}
	}
	(void)fcntl(fd, F_SETFL, fl);
	struct timeval tv = { 10, 0 };
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	return fd;
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static OSStatus
st_read(SSLConnectionRef conn, void *data, size_t *len)
{
	int fd = *(const int *)conn;
	size_t want = *len, got = 0;
	while (got < want) {
		ssize_t n = recv(fd, (uint8_t *)data + got, want - got, 0);
		if (n > 0) got += (size_t)n;
		else if (n == 0) { *len = got; return errSSLClosedGraceful; }
		else if (errno == EINTR) continue;
		else if (errno == EAGAIN || errno == EWOULDBLOCK) { *len = got; return got > 0 ? noErr : errSSLWouldBlock; }
		else { *len = got; return errSSLClosedAbort; }
	}
	*len = got;
	return noErr;
}

static OSStatus
st_write(SSLConnectionRef conn, const void *data, size_t *len)
{
	int fd = *(const int *)conn;
	size_t want = *len, sent = 0;
	while (sent < want) {
		ssize_t n = send(fd, (const uint8_t *)data + sent, want - sent, 0);
		if (n > 0) sent += (size_t)n;
		else if (n < 0 && errno == EINTR) continue;
		else { *len = sent; return errSSLClosedAbort; }
	}
	*len = sent;
	return noErr;
}

static NSData *
https_apple_ipv4(NSString *method, NSString *urlStr, NSDictionary *hdrs, NSData *body, long *statusOut)
{
	if (statusOut) *statusOut = 0;
	NSURL *u = [NSURL URLWithString:urlStr];
	NSString *host = u.host;
	if (!host.length) return nil;
	/* Strict Apple-only endpoint guard */
	if (![host.lowercaseString hasSuffix:@".apple.com"]) {
		fprintf(stderr, "[redwood_anisetted] REFUSE non-apple host: %s\n", host.UTF8String);
		return nil;
	}
	NSString *path = u.path.length ? u.path : @"/";
	if (u.query.length) path = [path stringByAppendingFormat:@"?%@", u.query];

	std::vector<struct in_addr> ips;
	auto servers = discover_ipv4_dns_servers();
	for (const auto &srv : servers) {
		udp_dns_a_all(srv.c_str(), host.UTF8String, ips);
		size_t good = 0;
		for (const auto &ip : ips) {
			if (!is_bad_ip(ip)) good++;
		}
		if (good >= 2u) break;
	}
	if (ips.empty()) {
		struct addrinfo hints, *res = NULL;
		memset(&hints, 0, sizeof(hints));
		hints.ai_family = AF_INET;
		hints.ai_socktype = SOCK_STREAM;
		if (getaddrinfo(host.UTF8String, "443", &hints, &res) == 0 && res) {
			for (struct addrinfo *p = res; p; p = p->ai_next) {
				push_unique_ip(ips, ((struct sockaddr_in *)p->ai_addr)->sin_addr);
			}
			freeaddrinfo(res);
		}
	}

	int fd = -1;
	char ipbuf[64] = "";
	/* Pass 1: try non-blacklisted IPs first (1.8s fast failover); Pass 2: fallback to blacklisted IPs if all failed */
	for (int pass = 0; pass < 2 && fd < 0; pass++) {
		for (const auto &ip : ips) {
			bool bad = is_bad_ip(ip);
			if ((pass == 0 && bad) || (pass == 1 && !bad)) continue;
			inet_ntop(AF_INET, &ip, ipbuf, sizeof(ipbuf));
			fd = connect_nonblock_ms(ip, 443, 1800);
			if (fd >= 0) break;
			if (pass == 0) mark_bad_ip(ip);
		}
	}
	if (fd < 0) {
		fprintf(stderr, "[redwood_anisetted] connect failed for %s (%zu candidates)\n", host.UTF8String, ips.size());
		return nil;
	}

	SSLContextRef ssl = SSLCreateContext(NULL, kSSLClientSide, kSSLStreamType);
	if (!ssl) { close(fd); return nil; }
	SSLSetIOFuncs(ssl, st_read, st_write);
	SSLSetConnection(ssl, &fd);
	SSLSetPeerDomainName(ssl, host.UTF8String, strlen(host.UTF8String));
	OSStatus hs = SSLHandshake(ssl);
	if (hs != noErr) {
		fprintf(stderr, "[redwood_anisetted] TLS handshake %s (%s) err=%d\n", host.UTF8String, ipbuf, (int)hs);
		CFRelease(ssl);
		close(fd);
		return nil;
	}

	NSMutableString *req = [NSMutableString stringWithFormat:@"%@ %@ HTTP/1.1\r\nHost: %@\r\nConnection: close\r\n", method, path, host];
	for (NSString *k in hdrs) {
		[req appendFormat:@"%@: %@\r\n", k, hdrs[k]];
	}
	if (body) {
		[req appendFormat:@"Content-Length: %lu\r\n", (unsigned long)body.length];
	}
	[req appendString:@"\r\n"];

	NSData *reqHdr = [req dataUsingEncoding:NSUTF8StringEncoding];
	size_t processed = 0;
	if (SSLWrite(ssl, reqHdr.bytes, reqHdr.length, &processed) != noErr) {
		SSLClose(ssl); CFRelease(ssl); close(fd); return nil;
	}
	if (body.length > 0 && SSLWrite(ssl, body.bytes, body.length, &processed) != noErr) {
		SSLClose(ssl); CFRelease(ssl); close(fd); return nil;
	}

	NSMutableData *raw = [NSMutableData data];
	uint8_t buf[4096];
	for (;;) {
		size_t n = 0;
		OSStatus r = SSLRead(ssl, buf, sizeof(buf), &n);
		if (n > 0) {
			if (raw.length + n > 1048576u) break;
			[raw appendBytes:buf length:n];
		}
		if (r == errSSLClosedGraceful || r == errSSLClosedNoNotify || (r != noErr && r != errSSLWouldBlock)) {
			break;
		}
	}
	SSLClose(ssl);
	CFRelease(ssl);
	close(fd);

	const char *bytes = (const char *)raw.bytes;
	size_t len = raw.length;
	const char *sep = NULL;
	for (size_t i = 0; i + 3 < len; i++) {
		if (bytes[i] == '\r' && bytes[i + 1] == '\n' && bytes[i + 2] == '\r' && bytes[i + 3] == '\n') {
			sep = bytes + i;
			break;
		}
	}
	if (!sep) return nil;
	long code = 0;
	sscanf(bytes, "HTTP/%*s %ld", &code);
	if (statusOut) *statusOut = code;
	NSString *hdrStr = [[NSString alloc] initWithBytes:bytes length:(size_t)(sep - bytes) encoding:NSISOLatin1StringEncoding];
	const uint8_t *bptr = (const uint8_t *)(sep + 4);
	size_t blen = len - (size_t)(bptr - (const uint8_t *)bytes);
	if ([hdrStr.lowercaseString containsString:@"transfer-encoding: chunked"]) {
		NSMutableData *unchunked = [NSMutableData data];
		size_t pos = 0;
		while (pos < blen) {
			size_t crlf = pos;
			while (crlf + 1 < blen && !(bptr[crlf] == '\r' && bptr[crlf + 1] == '\n')) crlf++;
			char hex[32] = "";
			size_t hl = crlf - pos < 31 ? crlf - pos : 31;
			memcpy(hex, bptr + pos, hl);
			unsigned long csz = strtoul(hex, NULL, 16);
			pos = crlf + 2;
			if (csz == 0 || pos + csz > blen) break;
			[unchunked appendBytes:bptr + pos length:csz];
			pos += csz + 2;
		}
		return unchunked;
	}
	return [NSData dataWithBytes:bptr length:blen];
}
#pragma clang diagnostic pop

/* ============================================================================
 * Persistent Clean-Room ADI State Manager
 * ============================================================================ */

struct AnisetteState {
	pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
	std::string state_dir = RW_ANI_DEFAULT_STATE_DIR;
	apple_auth::HardwareId hw{};
	std::string device_id;
	std::string local_user_hash;
	std::string store_guid;
	std::string routing_info = RW_ANI_DEFAULT_RINFO;
	std::unique_ptr<apple_auth::Profile> profile;
	std::unique_ptr<apple_auth::Profile> store_profile;

	std::string meta_path(void) const { return state_dir + "/state.json"; }
	std::string prof_path(void) const { return state_dir + "/profile.bin"; }
	std::string store_prof_path(void) const { return state_dir + "/store_profile.bin"; }

	void ensure_identity_locked(void) {
		if (device_id.empty() || local_user_hash.empty()) {
			arc4random_buf(hw.data(), hw.size());
			uint8_t lu_raw[32];
			arc4random_buf(lu_raw, sizeof(lu_raw));
			local_user_hash = bytes_to_hex(lu_raw, sizeof(lu_raw), true);
			device_id = [[[NSUUID UUID] UUIDString] UTF8String];
			routing_info = RW_ANI_DEFAULT_RINFO;
		}
		if (store_guid.empty()) {
			uint8_t g_raw[6];
			arc4random_buf(g_raw, sizeof(g_raw));
			store_guid = bytes_to_hex(g_raw, sizeof(g_raw), true);
		}
	}

	bool save_meta_locked(void) const {
		NSDictionary *d = @{
			@"hw_hex": [NSString stringWithUTF8String:bytes_to_hex(hw.data(), hw.size(), false).c_str()],
			@"device_id": [NSString stringWithUTF8String:device_id.c_str()],
			@"local_user_hash": [NSString stringWithUTF8String:local_user_hash.c_str()],
			@"store_guid": [NSString stringWithUTF8String:store_guid.c_str()],
			@"rinfo": [NSString stringWithUTF8String:routing_info.c_str()],
		};
		NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
		if (!json.length) return false;
		return atomic_write_file(meta_path(), json.bytes, json.length, 0600);
	}

	void load_from_disk_locked(void) {
		std::vector<uint8_t> mb;
		if (!read_whole_file(meta_path(), mb, 16384u)) {
			return;
		}
		id obj = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:mb.data() length:mb.size()] options:0 error:nil];
		if (![obj isKindOfClass:[NSDictionary class]]) return;
		NSDictionary *d = (NSDictionary *)obj;
		NSString *hwHex = d[@"hw_hex"];
		NSString *devId = d[@"device_id"];
		NSString *lu = d[@"local_user_hash"];
		NSString *sg = d[@"store_guid"];
		NSString *ri = d[@"rinfo"];
		if (![hwHex isKindOfClass:[NSString class]] || ![devId isKindOfClass:[NSString class]] ||
		    ![lu isKindOfClass:[NSString class]]) {
			return;
		}
		apple_auth::HardwareId parsed_hw{};
		if (!hex_to_bytes(hwHex.UTF8String, parsed_hw.data(), parsed_hw.size())) return;
		hw = parsed_hw;
		device_id = devId.UTF8String;
		local_user_hash = lu.UTF8String;
		if ([sg isKindOfClass:[NSString class]] && sg.length > 0) {
			store_guid = sg.UTF8String;
		}
		if ([ri isKindOfClass:[NSString class]] && ri.length > 0) {
			routing_info = ri.UTF8String;
		}

		std::vector<uint8_t> pb;
		if (read_whole_file(prof_path(), pb, 65536u)) {
			try {
				auto p = apple_auth::Profile::import_file(
				    apple_auth::ByteView(pb.data(), pb.size()), hw, RW_ANI_PROFILE_NAME);
				profile = std::make_unique<apple_auth::Profile>(std::move(p));
				fprintf(stderr, "[redwood_anisetted] loaded persisted ADI profile (%zu B, rinfo=%s)\n",
				    pb.size(), routing_info.c_str());
			} catch (const std::exception &e) {
				fprintf(stderr, "[redwood_anisetted] persisted profile invalid (%s), will re-provision on demand\n", e.what());
				profile.reset();
			}
		}

		std::vector<uint8_t> spb;
		if (read_whole_file(store_prof_path(), spb, 65536u)) {
			try {
				auto sp = apple_auth::Profile::import_file(
				    apple_auth::ByteView(spb.data(), spb.size()), hw, RW_ANI_STORE_PROF_NAME);
				store_profile = std::make_unique<apple_auth::Profile>(std::move(sp));
				fprintf(stderr, "[redwood_anisetted] loaded persisted Store AMD profile (%zu B)\n", spb.size());
			} catch (const std::exception &e) {
				fprintf(stderr, "[redwood_anisetted] persisted Store profile invalid (%s), will re-provision on demand\n", e.what());
				store_profile.reset();
			}
		}
	}

	bool provision_locked(bool force_reset) {
		if (force_reset) {
			profile.reset();
			unlink(prof_path().c_str());
		}
		if (profile) return true;

		(void)mkdir("/private/var/hakios_sapd", 0755);
		(void)mkdir(state_dir.c_str(), 0700);
		(void)chmod(state_dir.c_str(), 0700);
		ensure_identity_locked();

		NSMutableDictionary *hdrs = [@{
			@"User-Agent": @RW_ANI_PROV_USER_AGENT,
			@"Content-Type": @"application/x-www-form-urlencoded",
			@"X-Mme-Device-Id": [NSString stringWithUTF8String:device_id.c_str()],
			@"X-Apple-I-MD-LU": [NSString stringWithUTF8String:local_user_hash.c_str()],
			@"X-MMe-Client-Info": @RW_ANI_PROV_CLIENT_INFO,
			@"X-Apple-Client-App-Name": @RW_ANI_PROV_APP_NAME,
			@"X-Apple-I-Client-Time": [NSString stringWithUTF8String:iso_utc_now().c_str()],
			@"X-Apple-I-TimeZone": @"UTC",
			@"X-Apple-Locale": @"en_US",
		} mutableCopy];

		long st = 0;
		NSData *bagData = https_apple_ipv4(@"GET", @"https://gsa.apple.com/grandslam/GsService2/lookup", hdrs, nil, &st);
		if (st != 200 || !bagData.length) {
			fprintf(stderr, "[redwood_anisetted] lookup failed http=%ld\n", st);
			return false;
		}
		NSDictionary *bagPl = [NSPropertyListSerialization propertyListWithData:bagData options:0 format:NULL error:nil];
		NSDictionary *urls = [bagPl isKindOfClass:[NSDictionary class]] ? bagPl[@"urls"] : nil;
		NSString *startUrl = [urls isKindOfClass:[NSDictionary class]] ? urls[@"midStartProvisioning"] : nil;
		NSString *endUrl = [urls isKindOfClass:[NSDictionary class]] ? urls[@"midFinishProvisioning"] : nil;
		if (!startUrl.length || !endUrl.length) {
			fprintf(stderr, "[redwood_anisetted] lookup missing provisioning URLs\n");
			return false;
		}

		hdrs[@"X-Apple-I-Client-Time"] = [NSString stringWithUTF8String:iso_utc_now().c_str()];
		NSString *startXml = @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
		    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
		    "<plist version=\"1.0\"><dict><key>Header</key><dict/><key>Request</key><dict/></dict></plist>";
		NSData *spimResp = https_apple_ipv4(@"POST", startUrl, hdrs, [startXml dataUsingEncoding:NSUTF8StringEncoding], &st);
		if (st != 200 || !spimResp.length) {
			fprintf(stderr, "[redwood_anisetted] midStartProvisioning failed http=%ld\n", st);
			return false;
		}
		NSDictionary *spimPl = [NSPropertyListSerialization propertyListWithData:spimResp options:0 format:NULL error:nil];
		NSString *spimB64 = [spimPl isKindOfClass:[NSDictionary class]] ? spimPl[@"Response"][@"spim"] : nil;
		NSData *spim = [spimB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:spimB64 options:0] : nil;
		if (!spim.length) {
			fprintf(stderr, "[redwood_anisetted] missing spim\n");
			return false;
		}

		try {
			apple_auth::ProvisioningSession ps(
			    apple_auth::ByteView((const uint8_t *)spim.bytes, spim.length),
			    hw, (uint32_t)time(NULL), apple_auth::ProfilePlatform::mac);
			std::string cpimB64 = apple_auth::base64(ps.request());

			hdrs[@"X-Apple-I-Client-Time"] = [NSString stringWithUTF8String:iso_utc_now().c_str()];
			NSString *endXml = [NSString stringWithFormat:
			    @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
			    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
			    "<plist version=\"1.0\"><dict><key>Header</key><dict/><key>Request</key><dict>"
			    "<key>cpim</key><string>%s</string></dict></dict></plist>", cpimB64.c_str()];
			NSData *endResp = https_apple_ipv4(@"POST", endUrl, hdrs, [endXml dataUsingEncoding:NSUTF8StringEncoding], &st);
			if (st != 200 || !endResp.length) {
				fprintf(stderr, "[redwood_anisetted] midFinishProvisioning failed http=%ld\n", st);
				return false;
			}
			NSDictionary *endPl = [NSPropertyListSerialization propertyListWithData:endResp options:0 format:NULL error:nil];
			NSDictionary *er = [endPl isKindOfClass:[NSDictionary class]] ? endPl[@"Response"] : nil;
			NSString *ptmB64 = [er isKindOfClass:[NSDictionary class]] ? er[@"ptm"] : nil;
			NSString *tkB64 = [er isKindOfClass:[NSDictionary class]] ? er[@"tk"] : nil;
			NSString *ri = [er isKindOfClass:[NSDictionary class]] ? er[@"X-Apple-I-MD-RINFO"] : nil;
			NSData *ptm = [ptmB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:ptmB64 options:0] : nil;
			NSData *tk = [tkB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:tkB64 options:0] : nil;
			if (!ptm.length || tk.length != 16) {
				fprintf(stderr, "[redwood_anisetted] invalid ptm/tk\n");
				return false;
			}

			apple_auth::Block tkBlk{};
			memcpy(tkBlk.data(), tk.bytes, 16);
			auto p = ps.finish(apple_auth::ByteView((const uint8_t *)ptm.bytes, ptm.length), tkBlk);
			auto blob = p.export_file(hw, RW_ANI_PROFILE_NAME);

			if ([ri isKindOfClass:[NSString class]] && ri.length > 0) {
				routing_info = ri.UTF8String;
			} else {
				routing_info = RW_ANI_DEFAULT_RINFO;
			}
			(void)save_meta_locked();
			(void)atomic_write_file(prof_path(), blob.data(), blob.size(), 0600);
			profile = std::make_unique<apple_auth::Profile>(std::move(p));
			fprintf(stderr, "[redwood_anisetted] provisioned OK (blob=%zu B, rinfo=%s)\n",
			    blob.size(), routing_info.c_str());
			return true;
		} catch (const std::exception &e) {
			fprintf(stderr, "[redwood_anisetted] provision exception: %s\n", e.what());
			return false;
		}
	}

	std::string build_headers_json(bool force_reprovision) {
		pthread_mutex_lock(&mu);
		bool ok = provision_locked(force_reprovision);
		std::string out;
		if (ok && profile) {
			try {
				std::string mid = profile->machine_id_header();
				std::string otp = profile->otp_header(apple_auth::time_counter(time(NULL)));
				std::string now = iso_utc_now();
				NSDictionary *d = @{
					@"X-Apple-I-MD": [NSString stringWithUTF8String:otp.c_str()],
					@"X-Apple-I-MD-M": [NSString stringWithUTF8String:mid.c_str()],
					@"X-Apple-I-MD-RINFO": [NSString stringWithUTF8String:routing_info.c_str()],
					@"X-Apple-I-MD-LU": [NSString stringWithUTF8String:local_user_hash.c_str()],
					@"X-Apple-I-Client-Time": [NSString stringWithUTF8String:now.c_str()],
					@"X-Apple-I-TimeZone": @"UTC",
					@"X-Apple-Locale": @"en_US",
				};
				NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
				if (json.length) {
					out.assign((const char *)json.bytes, json.length);
				}
			} catch (const std::exception &e) {
				fprintf(stderr, "[redwood_anisetted] otp error: %s\n", e.what());
			}
		}
		pthread_mutex_unlock(&mu);
		return out;
	}

	bool provision_store_locked(bool force_reset) {
		if (force_reset) {
			store_profile.reset();
			unlink(store_prof_path().c_str());
		}
		if (store_profile) return true;

		(void)mkdir("/private/var/hakios_sapd", 0755);
		(void)mkdir(state_dir.c_str(), 0700);
		(void)chmod(state_dir.c_str(), 0700);
		ensure_identity_locked();

		NSMutableDictionary *hdrs = [@{
			@"User-Agent": @RW_ANI_PROV_USER_AGENT,
			@"Content-Type": @"application/x-www-form-urlencoded",
			@"X-Mme-Device-Id": [NSString stringWithUTF8String:device_id.c_str()],
			@"X-Apple-I-MD-LU": [NSString stringWithUTF8String:local_user_hash.c_str()],
			@"X-MMe-Client-Info": @RW_ANI_PROV_CLIENT_INFO,
			@"X-Apple-Client-App-Name": @RW_ANI_PROV_APP_NAME,
			@"X-Apple-I-Client-Time": [NSString stringWithUTF8String:iso_utc_now().c_str()],
			@"X-Apple-I-TimeZone": @"UTC",
			@"X-Apple-Locale": @"en_US",
		} mutableCopy];

		long st = 0;
		NSData *bagData = https_apple_ipv4(@"GET", @"https://gsa.apple.com/grandslam/GsService2/lookup", hdrs, nil, &st);
		if (st != 200 || !bagData.length) {
			fprintf(stderr, "[redwood_anisetted] store lookup failed http=%ld\n", st);
			return false;
		}
		NSDictionary *bagPl = [NSPropertyListSerialization propertyListWithData:bagData options:0 format:NULL error:nil];
		NSDictionary *urls = [bagPl isKindOfClass:[NSDictionary class]] ? bagPl[@"urls"] : nil;
		NSString *startUrl = [urls isKindOfClass:[NSDictionary class]] ? urls[@"midStartProvisioning"] : nil;
		if (!startUrl.length) {
			return false;
		}

		hdrs[@"X-Apple-I-Client-Time"] = [NSString stringWithUTF8String:iso_utc_now().c_str()];
		NSString *startXml = @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
		    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
		    "<plist version=\"1.0\"><dict><key>Header</key><dict/><key>Request</key><dict/></dict></plist>";
		NSData *spimResp = https_apple_ipv4(@"POST", startUrl, hdrs, [startXml dataUsingEncoding:NSUTF8StringEncoding], &st);
		if (st != 200 || !spimResp.length) {
			fprintf(stderr, "[redwood_anisetted] store midStartProvisioning failed http=%ld\n", st);
			return false;
		}
		NSDictionary *spimPl = [NSPropertyListSerialization propertyListWithData:spimResp options:0 format:NULL error:nil];
		NSString *spimB64 = [spimPl isKindOfClass:[NSDictionary class]] ? spimPl[@"Response"][@"spim"] : nil;
		NSData *spim = [spimB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:spimB64 options:0] : nil;
		if (!spim.length) return false;

		try {
			apple_auth::ProvisioningSession ps(
			    apple_auth::ByteView((const uint8_t *)spim.bytes, spim.length),
			    hw, (uint32_t)time(NULL), apple_auth::ProfileKind::store);
			std::string cpimB64 = apple_auth::base64(ps.request());

			NSDictionary *storeHdrs = @{
				@"User-Agent": @RW_ANI_STORE_USER_AGENT,
				@"Content-Type": @"application/x-apple-plist",
				@"Accept-Language": @"en-US",
			};
			NSString *endXml = [NSString stringWithFormat:
			    @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
			    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
			    "<plist version=\"1.0\"><dict>"
			    "<key>clientData</key><string>%s</string>"
			    "<key>guid</key><string>%s</string>"
			    "</dict></plist>", cpimB64.c_str(), store_guid.c_str()];
			NSData *endResp = https_apple_ipv4(@"POST", @RW_ANI_STORE_FINISH_URL, storeHdrs,
			    [endXml dataUsingEncoding:NSUTF8StringEncoding], &st);
			if (st != 200 || !endResp.length) {
				fprintf(stderr, "[redwood_anisetted] store amd-finish-provisioning failed http=%ld\n", st);
				return false;
			}
			NSDictionary *endPl = [NSPropertyListSerialization propertyListWithData:endResp options:0 format:NULL error:nil];
			NSString *siB64 = [endPl isKindOfClass:[NSDictionary class]] ? endPl[@"settingInfo"] : nil;
			NSString *tkB64 = [endPl isKindOfClass:[NSDictionary class]] ? endPl[@"transportKey"] : nil;
			NSData *si = [siB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:siB64 options:0] : nil;
			NSData *tk = [tkB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:tkB64 options:0] : nil;
			if (!si.length || tk.length != 16) {
				fprintf(stderr, "[redwood_anisetted] store invalid settingInfo/transportKey\n");
				return false;
			}

			apple_auth::Block tkBlk{};
			memcpy(tkBlk.data(), tk.bytes, 16);
			auto p = ps.finish(apple_auth::ByteView((const uint8_t *)si.bytes, si.length), tkBlk);
			auto blob = p.export_file(hw, RW_ANI_STORE_PROF_NAME);
			(void)save_meta_locked();
			(void)atomic_write_file(store_prof_path(), blob.data(), blob.size(), 0600);
			store_profile = std::make_unique<apple_auth::Profile>(std::move(p));
			fprintf(stderr, "[redwood_anisetted] provisioned Store AMD OK (blob=%zu B)\n", blob.size());
			return true;
		} catch (const std::exception &e) {
			fprintf(stderr, "[redwood_anisetted] store provision exception: %s\n", e.what());
			return false;
		}
	}

	std::string build_store_headers_json(bool force_reprovision) {
		pthread_mutex_lock(&mu);
		bool ok = provision_store_locked(force_reprovision);
		std::string out;
		if (ok && store_profile) {
			try {
				std::string mid = store_profile->machine_id_header();
				std::string otp = store_profile->otp_header(apple_auth::time_counter(time(NULL)));
				NSDictionary *d = @{
					@"X-Apple-AMD": [NSString stringWithUTF8String:otp.c_str()],
					@"X-Apple-AMD-M": [NSString stringWithUTF8String:mid.c_str()],
					@"X-Apple-AMD-RINFO": [NSString stringWithUTF8String:routing_info.c_str()],
				};
				NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
				if (json.length) {
					out.assign((const char *)json.bytes, json.length);
				}
			} catch (const std::exception &e) {
				fprintf(stderr, "[redwood_anisetted] store otp error: %s\n", e.what());
			}
		}
		pthread_mutex_unlock(&mu);
		return out;
	}

	std::string build_kbsync_json(uint64_t dsid, const std::string &hw_hex_opt) {
		if (dsid == 0ULL) return "";
		std::string guid_hex;
		pthread_mutex_lock(&mu);
		bool had_guid = !store_guid.empty();
		ensure_identity_locked();
		if (!had_guid) {
			(void)mkdir("/private/var/hakios_sapd", 0755);
			(void)mkdir(state_dir.c_str(), 0700);
			(void)chmod(state_dir.c_str(), 0700);
			(void)save_meta_locked();
		}
		guid_hex = store_guid;
		pthread_mutex_unlock(&mu);

		std::vector<uint8_t> hw_bytes;
		std::string used_hex;
		if (hw_hex_opt.size() == 12u || hw_hex_opt.size() == 40u) {
			hw_bytes.resize(hw_hex_opt.size() / 2u);
			if (hex_to_bytes(hw_hex_opt.c_str(), hw_bytes.data(), hw_bytes.size())) {
				used_hex = hw_hex_opt;
			} else {
				hw_bytes.clear();
			}
		}
		if (hw_bytes.empty()) {
			hw_bytes.resize(6u);
			if (!hex_to_bytes(guid_hex.c_str(), hw_bytes.data(), 6u)) {
				return "";
			}
			used_hex = guid_hex;
		}
		try {
			auto pkt = apple_auth::generate_kbsync(dsid, apple_auth::ByteView(hw_bytes.data(), hw_bytes.size()));
			std::string b64 = apple_auth::base64(pkt);
			NSDictionary *d = @{
				@"kbsync": [NSString stringWithUTF8String:b64.c_str()],
				@"bytes": @(pkt.size()),
				@"dsid": [NSString stringWithFormat:@"%llu", (unsigned long long)dsid],
				@"guid": [NSString stringWithUTF8String:used_hex.c_str()],
			};
			NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
			if (json.length) {
				return std::string((const char *)json.bytes, json.length);
			}
		} catch (const std::exception &e) {
			fprintf(stderr, "[redwood_anisetted] kbsync error: %s\n", e.what());
		}
		return "";
	}

	std::string build_health_json(void) {
		pthread_mutex_lock(&mu);
		bool prov = (profile != nullptr);
		bool sprov = (store_profile != nullptr);
		std::string ri = routing_info;
		pthread_mutex_unlock(&mu);
		char buf[256];
		snprintf(buf, sizeof(buf),
		    "{\"status\":\"ok\",\"provisioned\":%s,\"store_provisioned\":%s,\"kbsync\":true,\"rinfo\":\"%s\",\"version\":\"%s\"}",
		    prov ? "true" : "false", sprov ? "true" : "false", ri.c_str(), apple_auth::version());
		return std::string(buf);
	}
};

static AnisetteState g_state;

static void
send_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t sent = 0;
	while (sent < len) {
		ssize_t n = send(fd, p + sent, len - sent, 0);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) break;
		sent += (size_t)n;
	}
}

static void
send_http_json(int cfd, int status, const char *reason, const std::string &body)
{
	char hdr[256];
	int n = snprintf(hdr, sizeof(hdr),
	    "HTTP/1.1 %d %s\r\n"
	    "Content-Type: application/json\r\n"
	    "Content-Length: %zu\r\n"
	    "Cache-Control: no-store\r\n"
	    "Connection: close\r\n\r\n",
	    status, reason, body.size());
	if (n > 0) {
		send_all(cfd, hdr, (size_t)n);
	}
	if (!body.empty()) {
		send_all(cfd, body.data(), body.size());
	}
}

static void
handle_client(int cfd)
{
	@autoreleasepool {
		struct timeval tv = { 3, 0 };
		(void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		(void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

		char req[2048];
		ssize_t n = recv(cfd, req, sizeof(req) - 1u, 0);
		if (n <= 0) {
			close(cfd);
			return;
		}
		req[n] = '\0';

		char method[16] = "", path[256] = "";
		if (sscanf(req, "%15s %255s", method, path) != 2) {
			send_http_json(cfd, 400, "Bad Request", "{\"error\":\"bad_request\"}");
			close(cfd);
			return;
		}
		if (strcmp(path, "/health") == 0) {
			send_http_json(cfd, 200, "OK", g_state.build_health_json());
			close(cfd);
			return;
		}
		if (strcmp(path, "/shutdown") == 0) {
			/* Security gate: only honor loopback /shutdown after anisette_url.txt has been removed */
			if (g_state.state_dir == RW_ANI_DEFAULT_STATE_DIR &&
			    access("/private/var/hakios_sapd/anisette_url.txt", F_OK) != 0) {
				send_http_json(cfd, 200, "OK", "{\"status\":\"stopping\"}");
				g_stop = 1;
			} else {
				send_http_json(cfd, 403, "Forbidden", "{\"error\":\"still_enabled\"}");
			}
			close(cfd);
			return;
		}
		if (strncmp(path, "/kbsync", 7) == 0 && (path[7] == '\0' || path[7] == '?')) {
			uint64_t dsid = 0ULL;
			std::string hw_opt;
			const char *q = strchr(path, '?');
			if (q != NULL) {
				q++;
				while (*q != '\0') {
					const char *amp = strchr(q, '&');
					size_t plen = amp != NULL ? (size_t)(amp - q) : strlen(q);
					if (plen > 5u && strncmp(q, "dsid=", 5u) == 0) {
						char dbuf[32];
						size_t vlen = plen - 5u;
						if (vlen > 0u && vlen < sizeof(dbuf)) {
							memcpy(dbuf, q + 5u, vlen);
							dbuf[vlen] = '\0';
							uint64_t val = 0ULL;
							bool ok_num = true;
							for (size_t i = 0u; i < vlen; i++) {
								if (dbuf[i] < '0' || dbuf[i] > '9') { ok_num = false; break; }
								uint64_t d = (uint64_t)(dbuf[i] - '0');
								if (val > (UINT64_MAX - d) / 10ULL) { ok_num = false; break; }
								val = val * 10ULL + d;
							}
							if (ok_num) dsid = val;
						}
					} else if (plen > 3u && strncmp(q, "hw=", 3u) == 0) {
						size_t vlen = plen - 3u;
						if (vlen == 12u || vlen == 40u) {
							hw_opt.assign(q + 3u, vlen);
						}
					}
					if (!amp) break;
					q = amp + 1;
				}
			}
			if (dsid == 0ULL) {
				send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_dsid\"}");
				close(cfd);
				return;
			}
			std::string body = g_state.build_kbsync_json(dsid, hw_opt);
			if (!body.empty()) {
				send_http_json(cfd, 200, "OK", body);
			} else {
				send_http_json(cfd, 500, "Internal Server Error", "{\"error\":\"kbsync_failed\"}");
			}
			close(cfd);
			return;
		}
		bool reprov = (strcmp(path, "/reprovision") == 0 || strstr(path, "reprovision=1") != NULL);
		if (strncmp(path, "/store", 6) == 0 && (path[6] == '\0' || path[6] == '?')) {
			std::string body = g_state.build_store_headers_json(reprov);
			if (!body.empty()) {
				send_http_json(cfd, 200, "OK", body);
			} else {
				send_http_json(cfd, 503, "Service Unavailable", "{\"error\":\"store_provision_failed\"}");
			}
			close(cfd);
			return;
		}
		if (strcmp(path, "/") == 0 || strcmp(path, "/v1/headers") == 0 || reprov) {
			std::string body = g_state.build_headers_json(reprov);
			if (!body.empty()) {
				send_http_json(cfd, 200, "OK", body);
			} else {
				send_http_json(cfd, 503, "Service Unavailable", "{\"error\":\"provision_failed\"}");
			}
			close(cfd);
			return;
		}
		send_http_json(cfd, 404, "Not Found", "{\"error\":\"not_found\"}");
		close(cfd);
	}
}

int
main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	setvbuf(stderr, NULL, _IONBF, 0);
	signal(SIGPIPE, SIG_IGN);
	/* Use sigaction without SA_RESTART so SIGTERM/SIGINT immediately wakes infinite poll(-1) */
	struct sigaction sa_term;
	memset(&sa_term, 0, sizeof(sa_term));
	sa_term.sa_handler = handle_signal;
	sa_term.sa_flags = 0;
	(void)sigaction(SIGTERM, &sa_term, NULL);
	(void)sigaction(SIGINT, &sa_term, NULL);

	uint16_t port = RW_ANI_DEFAULT_PORT;
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
			unsigned long p = strtoul(argv[++i], NULL, 10);
			if (p > 0 && p <= 65535) port = (uint16_t)p;
		} else if (strcmp(argv[i], "--state-dir") == 0 && i + 1 < argc) {
			g_state.state_dir = argv[++i];
		}
	}

	@autoreleasepool {
		pthread_mutex_lock(&g_state.mu);
		g_state.load_from_disk_locked();
		pthread_mutex_unlock(&g_state.mu);
	}

	int lfd = socket(AF_INET, SOCK_STREAM, 0);
	if (lfd < 0) {
		perror("socket");
		return 1;
	}
	int one = 1;
	(void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
		fprintf(stderr, "[redwood_anisetted] bind 127.0.0.1:%u failed: %s\n", (unsigned)port, strerror(errno));
		close(lfd);
		return 2;
	}
	if (listen(lfd, 16) != 0) {
		perror("listen");
		close(lfd);
		return 3;
	}
	fprintf(stderr, "[redwood_anisetted] listening on 127.0.0.1:%u state_dir=%s (apple-auth %s)\n",
	    (unsigned)port, g_state.state_dir.c_str(), apple_auth::version());

	while (!g_stop) {
		struct pollfd pfd;
		pfd.fd = lfd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		/* Zero idle dark-standby timer wakeups (0.000/s): sleep indefinitely until request or SIGTERM */
		int pr = poll(&pfd, 1, -1);
		if (pr <= 0) continue;
		int cfd = accept(lfd, NULL, NULL);
		if (cfd < 0) continue;
		handle_client(cfd);
	}

	close(lfd);
	fprintf(stderr, "[redwood_anisetted] clean shutdown\n");
	return 0;
}
