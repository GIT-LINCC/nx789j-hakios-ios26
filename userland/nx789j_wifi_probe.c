// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * nx789j_wifi_probe.c -- Zero-dependency native Wi-Fi / BSD-socket acceptance probe
 * for rootless iOS 26 (NX789J) and host ASan+UBSan verification.
 *
 * Subcommands:
 *   status                                         -- en0 flags/IPs/media + Apple80211 state
 *   ping <ipv4> [count] [interval_ms] [timeout_ms] -- ICMP echo over SOCK_DGRAM/IPPROTO_ICMP
 *   tcping <ipv4> <port> [count] [timeout_ms]      -- TCP connect RTT probe (fallback if ICMP blocked)
 *   http-get <host> <port> <path> [timeout_s]      -- Wire-speed HTTP/1.1 GET throughput benchmark
 *   power <0|1>                                    -- Apple80211 SIOCSA80211 POWER (19)
 *   disassoc                                       -- Apple80211 SIOCSA80211 DISASSOCIATE (22)
 *   stats                                          -- Read-only sysctl hw.nx789j_wifi_stats telemetry
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifdef __APPLE__
#include <net/if_dl.h>
#include <sys/sockio.h>
#include <sys/sysctl.h>
#ifndef IFM_ACTIVE
#define IFM_ACTIVE 0x00000002
#endif
#ifndef SIOCGIFMEDIA
#define SIOCGIFMEDIA 0xc02c6938UL
#endif
#endif

#define SIOCSA80211 0x802869c8UL
#define SIOCGA80211 0xc02869c9UL

struct apple80211req {
	char     req_if_name[16];
	int32_t  req_type;
	int32_t  req_val;
	uint32_t req_len;
	uint64_t req_data __attribute__((aligned(8)));
};

static double
now_monotonic_s(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		return 0.0;
	}
	return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static uint16_t
icmp_checksum(const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	uint32_t sum = 0;

	while (len >= 2) {
		sum += (uint32_t)((uint16_t)p[0] << 8 | (uint16_t)p[1]);
		p += 2;
		len -= 2;
	}
	if (len == 1) {
		sum += (uint32_t)((uint16_t)p[0] << 8);
	}
	while (sum >> 16) {
		sum = (sum & 0xffffu) + (sum >> 16);
	}
	return (uint16_t)(~sum & 0xffffu);
}

#ifdef __APPLE__
static int
a80211_ioctl(int fd, bool is_set, const char *ifname, int32_t type, int32_t *val, void *buf, uint32_t *len)
{
	struct apple80211req req;

	memset(&req, 0, sizeof(req));
	strncpy(req.req_if_name, ifname, sizeof(req.req_if_name) - 1);
	req.req_type = type;
	req.req_val = val != NULL ? *val : 0;
	req.req_len = len != NULL ? *len : 0;
	req.req_data = (uint64_t)(uintptr_t)buf;
	if (ioctl(fd, is_set ? SIOCSA80211 : SIOCGA80211, &req) < 0) {
		return -errno;
	}
	if (val != NULL) {
		*val = req.req_val;
	}
	if (len != NULL) {
		*len = req.req_len;
	}
	return 0;
}
#endif

static int
cmd_status(const char *ifname)
{
	struct ifaddrs *ifa = NULL, *cur;
	bool found = false, up = false, running = false;
	char ipv4[INET_ADDRSTRLEN] = "";
	char ipv6[INET6_ADDRSTRLEN] = "";
	char mac[32] = "";

	if (getifaddrs(&ifa) == 0) {
		for (cur = ifa; cur != NULL; cur = cur->ifa_next) {
			if (cur->ifa_name == NULL || strcmp(cur->ifa_name, ifname) != 0) {
				continue;
			}
			found = true;
			up = (cur->ifa_flags & IFF_UP) != 0;
			running = (cur->ifa_flags & IFF_RUNNING) != 0;
			if (cur->ifa_addr == NULL) {
				continue;
			}
			if (cur->ifa_addr->sa_family == AF_INET && ipv4[0] == '\0') {
				const struct sockaddr_in *sin = (const struct sockaddr_in *)cur->ifa_addr;
				char tmp[INET_ADDRSTRLEN];
				if (((ntohl(sin->sin_addr.s_addr) >> 16) != 0xa9feu) &&
				    inet_ntop(AF_INET, &sin->sin_addr, tmp, sizeof(tmp)) != NULL) {
					strncpy(ipv4, tmp, sizeof(ipv4) - 1);
					ipv4[sizeof(ipv4) - 1] = '\0';
				}
			} else if (cur->ifa_addr->sa_family == AF_INET6 && ipv6[0] == '\0') {
				const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)cur->ifa_addr;
				char tmp[INET6_ADDRSTRLEN];
				if (!IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr) &&
				    inet_ntop(AF_INET6, &sin6->sin6_addr, tmp, sizeof(tmp)) != NULL) {
					strncpy(ipv6, tmp, sizeof(ipv6) - 1);
					ipv6[sizeof(ipv6) - 1] = '\0';
				}
			}
#ifdef __APPLE__
			else if (cur->ifa_addr->sa_family == AF_LINK && mac[0] == '\0') {
				const struct sockaddr_dl *sdl = (const struct sockaddr_dl *)cur->ifa_addr;
				if (sdl->sdl_alen == 6) {
					const uint8_t *m = (const uint8_t *)LLADDR(sdl);
					snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
					    m[0], m[1], m[2], m[3], m[4], m[5]);
				}
			}
#endif
		}
		freeifaddrs(ifa);
	}

	int active = -1;
	int a_state = -1, a_power = -1, a_rssi = 0, a_chan = 0, a_deauth = -1, a_wow = -1;
	char ssid[33] = "";
	char bssid[32] = "";

#ifdef __APPLE__
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd >= 0) {
		struct ifmediareq ifm;
		memset(&ifm, 0, sizeof(ifm));
		strncpy(ifm.ifm_name, ifname, sizeof(ifm.ifm_name) - 1);
		if (ioctl(fd, SIOCGIFMEDIA, &ifm) == 0) {
			active = (ifm.ifm_status & IFM_ACTIVE) != 0 ? 1 : 0;
		}
		int32_t v = 0;
		uint32_t l = 0;
		if (a80211_ioctl(fd, false, ifname, 13, &v, NULL, &l) == 0) {
			a_state = v;
		}
		struct {
			uint32_t version, radios, state[4];
		} pwr;
		memset(&pwr, 0, sizeof(pwr));
		l = sizeof(pwr);
		if (a80211_ioctl(fd, false, ifname, 19, NULL, &pwr, &l) == 0) {
			a_power = (int)pwr.state[0];
		}
		v = 0;
		l = 0;
		if (a80211_ioctl(fd, false, ifname, 70, &v, NULL, &l) == 0) {
			a_wow = v;
		}
		uint8_t sbuf[33];
		memset(sbuf, 0, sizeof(sbuf));
		l = 32;
		if (a80211_ioctl(fd, false, ifname, 1, NULL, sbuf, &l) == 0 && l <= 32) {
			memcpy(ssid, sbuf, l);
			ssid[l] = '\0';
		}
		uint8_t bbuf[6];
		memset(bbuf, 0, sizeof(bbuf));
		l = 6;
		if (a80211_ioctl(fd, false, ifname, 9, NULL, bbuf, &l) == 0) {
			snprintf(bssid, sizeof(bssid), "%02x:%02x:%02x:%02x:%02x:%02x",
			    bbuf[0], bbuf[1], bbuf[2], bbuf[3], bbuf[4], bbuf[5]);
		}
		struct {
			uint32_t version, ch_ver, channel, flags;
		} ch;
		memset(&ch, 0, sizeof(ch));
		l = sizeof(ch);
		if (a80211_ioctl(fd, false, ifname, 4, NULL, &ch, &l) == 0) {
			a_chan = (int)ch.channel;
		}
		struct {
			uint32_t version, radios, unit;
			int32_t each[4], all, each_ext[4], all_ext;
		} rssi;
		memset(&rssi, 0, sizeof(rssi));
		l = sizeof(rssi);
		if (a80211_ioctl(fd, false, ifname, 16, NULL, &rssi, &l) == 0) {
			a_rssi = rssi.all;
		}
		struct {
			uint32_t version;
			uint16_t reason;
			uint8_t addr[6];
		} deauth;
		memset(&deauth, 0, sizeof(deauth));
		l = sizeof(deauth);
		if (a80211_ioctl(fd, false, ifname, 29, NULL, &deauth, &l) == 0) {
			a_deauth = (int)deauth.reason;
		}
		close(fd);
	}
#endif

	printf("IFACE=%s FOUND=%d UP=%d RUNNING=%d ACTIVE=%d IPV4=%s IPV6=%s MAC=%s\n",
	    ifname, found ? 1 : 0, up ? 1 : 0, running ? 1 : 0, active,
	    ipv4[0] ? ipv4 : "-", ipv6[0] ? ipv6 : "-", mac[0] ? mac : "-");
	printf("A80211 STATE=%d POWER=%d WOW=%d CHAN=%d RSSI=%d DEAUTH=%d BSSID=%s SSID=%s\n",
	    a_state, a_power, a_wow, a_chan, a_rssi, a_deauth,
	    bssid[0] ? bssid : "-", ssid[0] ? ssid : "-");
#ifdef __APPLE__
	{
		char kstats[1024];
		size_t klen = sizeof(kstats) - 1;
		if (sysctlbyname("hw.nx789j_wifi_stats", kstats, &klen, NULL, 0) == 0 && klen > 0) {
			if (klen >= sizeof(kstats)) {
				klen = sizeof(kstats) - 1;
			}
			kstats[klen] = '\0';
			printf("WIFI_STATS %s\n", kstats);
		}
	}
#endif
	return found ? 0 : 1;
}

static int
cmd_ping(const char *ip, int count, int interval_ms, int timeout_ms)
{
	struct sockaddr_in dst;
	memset(&dst, 0, sizeof(dst));
	dst.sin_family = AF_INET;
	if (inet_pton(AF_INET, ip, &dst.sin_addr) != 1) {
		fprintf(stderr, "PING_ERR invalid ipv4: %s\n", ip);
		return 2;
	}
	if (count < 1) count = 1;
	if (count > 50) count = 50;
	if (timeout_ms < 100) timeout_ms = 100;
	if (timeout_ms > 30000) timeout_ms = 30000;
	if (interval_ms < 20) interval_ms = 20;
	if (interval_ms > 10000) interval_ms = 10000;

	bool is_raw = false;
	int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
	if (fd < 0) {
		fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
		is_raw = true;
	}
	if (fd < 0) {
		fprintf(stderr, "PING_ERR socket(ICMP): %s (errno=%d)\n", strerror(errno), errno);
		return 2;
	}

	uint16_t ident = (uint16_t)(getpid() & 0xffff);
	int rx = 0;
	double min_ms = 1e9, max_ms = 0.0, sum_ms = 0.0;

	for (int seq = 1; seq <= count; seq++) {
		uint8_t pkt[64];
		memset(pkt, 0, sizeof(pkt));
		pkt[0] = 8; /* ICMP Echo Request */
		pkt[1] = 0;
		pkt[4] = (uint8_t)(ident >> 8);
		pkt[5] = (uint8_t)(ident & 0xff);
		pkt[6] = (uint8_t)((seq >> 8) & 0xff);
		pkt[7] = (uint8_t)(seq & 0xff);
		for (size_t i = 8; i < sizeof(pkt); i++) {
			pkt[i] = (uint8_t)(i & 0xff);
		}
		uint16_t csum = icmp_checksum(pkt, sizeof(pkt));
		pkt[2] = (uint8_t)(csum >> 8);
		pkt[3] = (uint8_t)(csum & 0xff);

		double t0 = now_monotonic_s();
		if (sendto(fd, pkt, sizeof(pkt), 0, (const struct sockaddr *)&dst, sizeof(dst)) < 0) {
			fprintf(stderr, "PING_WARN seq=%d sendto: %s\n", seq, strerror(errno));
		} else {
			double deadline = t0 + (double)timeout_ms * 1e-3;
			for (;;) {
				double rem = deadline - now_monotonic_s();
				if (rem <= 0.0) {
					break;
				}
				struct pollfd pfd = { .fd = fd, .events = POLLIN };
				int pr = poll(&pfd, 1, (int)(rem * 1000.0) + 1);
				if (pr < 0 && errno == EINTR) {
					continue;
				}
				if (pr <= 0) {
					break;
				}
				uint8_t rbuf[512];
				struct sockaddr_in from;
				socklen_t flen = sizeof(from);
				ssize_t n = recvfrom(fd, rbuf, sizeof(rbuf), 0, (struct sockaddr *)&from, &flen);
				if (n < 8 || from.sin_addr.s_addr != dst.sin_addr.s_addr) {
					continue;
				}
				size_t off = 0;
				/* Darwin SOCK_DGRAM/ICMP and SOCK_RAW include IPv4 header (version 4) */
				if (is_raw || ((rbuf[0] >> 4) == 4 && n >= 28)) {
					if ((rbuf[0] >> 4) != 4) {
						continue;
					}
					size_t ihl = (size_t)(rbuf[0] & 0x0f) * 4;
					if (ihl < 20 || (size_t)n < ihl + 8) {
						continue;
					}
					off = ihl;
				}
				if (rbuf[off] == 0 && rbuf[off + 1] == 0) {
					uint16_t rident = (uint16_t)((uint16_t)rbuf[off + 4] << 8 | rbuf[off + 5]);
					uint16_t rseq = (uint16_t)((uint16_t)rbuf[off + 6] << 8 | rbuf[off + 7]);
					if ((!is_raw || rident == ident) && rseq == (uint16_t)seq) {
						double rtt_ms = (now_monotonic_s() - t0) * 1000.0;
						rx++;
						sum_ms += rtt_ms;
						if (rtt_ms < min_ms) min_ms = rtt_ms;
						if (rtt_ms > max_ms) max_ms = rtt_ms;
						break;
					}
				}
			}
		}
		if (seq < count) {
			usleep((useconds_t)(interval_ms * 1000));
		}
	}
	close(fd);

	double loss = count > 0 ? ((double)(count - rx) * 100.0) / (double)count : 100.0;
	double avg = rx > 0 ? sum_ms / (double)rx : 0.0;
	if (rx == 0) {
		min_ms = 0.0;
	}
	printf("PING_SUMMARY target=%s tx=%d rx=%d loss=%.1f%% min=%.3f avg=%.3f max=%.3f ms\n",
	    ip, count, rx, loss, min_ms, avg, max_ms);
	return rx > 0 ? 0 : 1;
}

static int
cmd_tcping(const char *ip, int port, int count, int timeout_ms)
{
	struct sockaddr_storage dst;
	socklen_t dst_len = 0;
	int family = AF_INET;

	memset(&dst, 0, sizeof(dst));
	if (port <= 0 || port > 65535) {
		fprintf(stderr, "TCPING_ERR invalid target %s:%d\n", ip, port);
		return 2;
	}
	{
		struct sockaddr_in *sin = (struct sockaddr_in *)&dst;
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&dst;
		if (inet_pton(AF_INET, ip, &sin->sin_addr) == 1) {
			family = AF_INET;
			sin->sin_family = AF_INET;
			sin->sin_port = htons((uint16_t)port);
			dst_len = sizeof(*sin);
		} else if (inet_pton(AF_INET6, ip, &sin6->sin6_addr) == 1) {
			family = AF_INET6;
			sin6->sin6_family = AF_INET6;
			sin6->sin6_port = htons((uint16_t)port);
			dst_len = sizeof(*sin6);
		} else {
			fprintf(stderr, "TCPING_ERR invalid target %s:%d\n", ip, port);
			return 2;
		}
	}
	if (count < 1) count = 1;
	if (count > 20) count = 20;
	if (timeout_ms < 100) timeout_ms = 100;
	if (timeout_ms > 30000) timeout_ms = 30000;

	int ok = 0;
	double min_ms = 1e9, max_ms = 0.0, sum_ms = 0.0;
	for (int i = 0; i < count; i++) {
		int fd = socket(family, SOCK_STREAM, 0);
		if (fd < 0) continue;
		int fl = fcntl(fd, F_GETFL, 0);
		if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
		double t0 = now_monotonic_s();
		int rc = connect(fd, (const struct sockaddr *)&dst, dst_len);
		bool connected = false;
		if (rc == 0) {
			connected = true;
		} else if (errno == EINPROGRESS) {
			double deadline = t0 + (double)timeout_ms * 1e-3;
			for (;;) {
				double rem = deadline - now_monotonic_s();
				if (rem <= 0.0) {
					break;
				}
				struct pollfd pfd = { .fd = fd, .events = POLLOUT };
				int pr = poll(&pfd, 1, (int)(rem * 1000.0) + 1);
				if (pr < 0 && errno == EINTR) {
					continue;
				}
				if (pr > 0) {
					int soerr = 0;
					socklen_t sl = sizeof(soerr);
					if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) == 0 && soerr == 0) {
						connected = true;
					}
				}
				break;
			}
		}
		if (connected) {
			double rtt_ms = (now_monotonic_s() - t0) * 1000.0;
			ok++;
			sum_ms += rtt_ms;
			if (rtt_ms < min_ms) min_ms = rtt_ms;
			if (rtt_ms > max_ms) max_ms = rtt_ms;
		}
		close(fd);
		if (i + 1 < count) usleep(100000);
	}
	double loss = ((double)(count - ok) * 100.0) / (double)count;
	double avg = ok > 0 ? sum_ms / (double)ok : 0.0;
	if (ok == 0) min_ms = 0.0;
	printf("PING_SUMMARY target=%s:%d tx=%d rx=%d loss=%.1f%% min=%.3f avg=%.3f max=%.3f ms\n",
	    ip, port, count, ok, loss, min_ms, avg, max_ms);
	return ok > 0 ? 0 : 1;
}

static int
cmd_http_get(const char *host, int port, const char *path, int timeout_s)
{
	struct addrinfo hints, *res = NULL, *ai;
	char port_str[16];
	int fd = -1, last_err = 0;

	if (host == NULL || host[0] == '\0' || path == NULL || port <= 0 || port > 65535 ||
	    strpbrk(host, "\r\n") != NULL || strpbrk(path, "\r\n") != NULL) {
		fprintf(stderr, "HTTP_ERR invalid request arguments\n");
		return 2;
	}
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	snprintf(port_str, sizeof(port_str), "%d", port);

	if (getaddrinfo(host, port_str, &hints, &res) != 0 || res == NULL) {
		fprintf(stderr, "HTTP_ERR resolve %s:%d failed\n", host, port);
		return 2;
	}
	int rcvbuf = 262144;
	struct timeval tv = { .tv_sec = timeout_s > 0 ? (timeout_s > 300 ? 300 : timeout_s) : 20, .tv_usec = 0 };
	double t0 = now_monotonic_s();
	for (ai = res; ai != NULL; ai = ai->ai_next) {
		fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		if (fd < 0) {
			last_err = errno;
			continue;
		}
		(void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
		(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
		t0 = now_monotonic_s();
		if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
			break;
		}
		last_err = errno;
		close(fd);
		fd = -1;
	}
	freeaddrinfo(res);
	if (fd < 0) {
		fprintf(stderr, "HTTP_ERR connect %s:%d: %s\n", host, port, strerror(last_err));
		return 1;
	}

	char req[512];
	bool is_v6 = strchr(host, ':') != NULL;
	int req_len = snprintf(req, sizeof(req),
	    is_v6
	        ? "GET %s HTTP/1.1\r\nHost: [%s]:%d\r\nConnection: close\r\nUser-Agent: nx789j-wifi-probe/1\r\n\r\n"
	        : "GET %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\nUser-Agent: nx789j-wifi-probe/1\r\n\r\n",
	    path[0] ? path : "/", host, port);
	if (req_len <= 0 || (size_t)req_len >= sizeof(req)) {
		close(fd);
		return 2;
	}
	ssize_t sent = 0;
	while (sent < req_len) {
		ssize_t w = send(fd, req + sent, (size_t)(req_len - sent), 0);
		if (w < 0 && errno == EINTR) {
			continue;
		}
		if (w <= 0) {
			close(fd);
			fprintf(stderr, "HTTP_ERR send: %s\n", strerror(errno));
			return 1;
		}
		sent += w;
	}

	uint8_t *buf = (uint8_t *)malloc(65536);
	if (buf == NULL) {
		close(fd);
		return 2;
	}
	char hdr[4096];
	size_t hdr_len = 0;
	bool hdr_done = false;
	int http_code = 0;
	uint64_t body_bytes = 0;

	for (;;) {
		ssize_t n = recv(fd, buf, 65536, 0);
		if (n < 0) {
			if (errno == EINTR) continue;
			fprintf(stderr, "HTTP_ERR recv: %s\n", strerror(errno));
			free(buf);
			close(fd);
			return 1;
		}
		if (n == 0) {
			break;
		}
		if (!hdr_done) {
			size_t take = (size_t)n;
			if (hdr_len + take >= sizeof(hdr)) {
				take = sizeof(hdr) - 1 - hdr_len;
			}
			memcpy(hdr + hdr_len, buf, take);
			hdr_len += take;
			hdr[hdr_len] = '\0';
			char *sep = strstr(hdr, "\r\n\r\n");
			if (sep != NULL) {
				hdr_done = true;
				(void)sscanf(hdr, "HTTP/%*d.%*d %d", &http_code);
				size_t hdr_total = (size_t)(sep - hdr) + 4;
				size_t extra_in_hdr = hdr_len - hdr_total;
				size_t rem_in_buf = (size_t)n - take;
				body_bytes += extra_in_hdr + rem_in_buf;
			} else if (hdr_len >= sizeof(hdr) - 1) {
				fprintf(stderr, "HTTP_ERR response header exceeds %zu bytes\n", sizeof(hdr) - 1);
				free(buf);
				close(fd);
				return 1;
			}
		} else {
			body_bytes += (uint64_t)n;
		}
	}
	double elapsed = now_monotonic_s() - t0;
	if (elapsed < 1e-6) elapsed = 1e-6;
	double mbps = ((double)body_bytes * 8.0) / (elapsed * 1e6);
	free(buf);
	close(fd);

	printf("HTTP_STATUS=%d BYTES=%llu TIME=%.4f MBPS=%.2f\n",
	    http_code, (unsigned long long)body_bytes, elapsed, mbps);
	return (http_code == 200 && body_bytes > 0) ? 0 : 1;
}

static int
cmd_power(const char *ifname, int on)
{
#ifdef __APPLE__
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return 2;
	struct {
		uint32_t version, radios, state[4];
	} pwr;
	memset(&pwr, 0, sizeof(pwr));
	pwr.version = 1;
	pwr.radios = 1;
	pwr.state[0] = on ? 1u : 0u;
	uint32_t l = sizeof(pwr);
	int rc = a80211_ioctl(fd, true, ifname, 19, NULL, &pwr, &l);
	close(fd);
	printf("POWER_SET iface=%s on=%d rc=%d\n", ifname, on ? 1 : 0, rc);
	return rc == 0 ? 0 : 1;
#else
	(void)ifname; (void)on;
	printf("POWER_SET unsupported_on_non_darwin\n");
	return 1;
#endif
}

static int
cmd_disassoc(const char *ifname)
{
#ifdef __APPLE__
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return 2;
	uint32_t l = 0;
	int rc = a80211_ioctl(fd, true, ifname, 22, NULL, NULL, &l);
	close(fd);
	printf("DISASSOC iface=%s rc=%d\n", ifname, rc);
	return rc == 0 ? 0 : 1;
#else
	(void)ifname;
	printf("DISASSOC unsupported_on_non_darwin\n");
	return 1;
#endif
}

static int
cmd_stats(void)
{
#ifdef __APPLE__
	char buf[1024];
	size_t len = sizeof(buf) - 1;

	memset(buf, 0, sizeof(buf));
	if (sysctlbyname("hw.nx789j_wifi_stats", buf, &len, NULL, 0) != 0) {
		fprintf(stderr, "sysctl hw.nx789j_wifi_stats failed: %s\n", strerror(errno));
		return 1;
	}
	if (len >= sizeof(buf)) {
		len = sizeof(buf) - 1;
	}
	buf[len] = '\0';
	printf("WIFI_STATS %s\n", buf);
	return 0;
#else
	printf("WIFI_STATS unsupported_on_non_darwin\n");
	return 1;
#endif
}

int
main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "usage: %s status [iface] | stats | ping <ip> [cnt] [ival_ms] [to_ms] | "
		    "tcping <ip> <port> [cnt] [to_ms] | http-get <host> <port> <path> [to_s] | "
		    "power <0|1> [iface] | disassoc [iface]\n", argv[0]);
		return 2;
	}
	if (strcmp(argv[1], "status") == 0) {
		return cmd_status(argc >= 3 ? argv[2] : "en0");
	}
	if (strcmp(argv[1], "stats") == 0) {
		return cmd_stats();
	}
	if (strcmp(argv[1], "ping") == 0 && argc >= 3) {
		int cnt = argc >= 4 ? atoi(argv[3]) : 10;
		int ival = argc >= 5 ? atoi(argv[4]) : 200;
		int to = argc >= 6 ? atoi(argv[5]) : 1000;
		return cmd_ping(argv[2], cnt, ival, to);
	}
	if (strcmp(argv[1], "tcping") == 0 && argc >= 4) {
		int cnt = argc >= 5 ? atoi(argv[4]) : 5;
		int to = argc >= 6 ? atoi(argv[5]) : 1500;
		return cmd_tcping(argv[2], atoi(argv[3]), cnt, to);
	}
	if (strcmp(argv[1], "http-get") == 0 && argc >= 5) {
		int to = argc >= 6 ? atoi(argv[5]) : 25;
		return cmd_http_get(argv[2], atoi(argv[3]), argv[4], to);
	}
	if (strcmp(argv[1], "power") == 0 && argc >= 3) {
		return cmd_power(argc >= 4 ? argv[3] : "en0", atoi(argv[2]));
	}
	if (strcmp(argv[1], "disassoc") == 0) {
		return cmd_disassoc(argc >= 3 ? argv[2] : "en0");
	}
	fprintf(stderr, "unknown or incomplete command: %s\n", argv[1]);
	return 2;
}
