/* SPDX-License-Identifier: MIT */
/*
 * redwood_usb_ncm.h -- XNU BSD Ethernet ifnet driver (en1) for DWC3 3rd-IAD CDC-NCM 1.0.
 *
 * Design:
 *   - Registers standard Ethernet interface en1 (IFNET_FAMILY_ETHERNET / IFNET_SUBFAMILY_USB)
 *     using XNU's proven ifnet_allocate_extended() + ether_* framing KPI (matching redwood_net.c).
 *   - Distinct locally-administered unicast MAC pair:
 *       Host NIC (iMACAddress in USB descriptor): 02:78:9A:00:00:01
 *       Device en1 ifnet (XNU BSD stack):         02:78:9A:00:00:02
 *   - Strictly event-driven RX/link thread (0 wakeups/sec when idle or link down): blocks
 *     indefinitely on rwncm_wait_chan via race-free atomic sequence guard; wakes ONLY on
 *     USB NCM RX frames or SET_INTERFACE alt=0/1 / hotplug / DRD link transitions.
 *   - Fires KEV_DL_LINK_ON / KEV_DL_LINK_OFF so iOS configd / IPConfiguration automatically
 *     brings up IPv4LL (169.254.x.x/16), DHCP, and IPv6 link-local (fe80::), while standard
 *     static IPv4 / tethering config via SIOCSIFADDR / ifconfig en1 works unmodified.
 *   - Read-only telemetry sysctl hw.nx789j_usb_ncm_stats (CTLFLAG_RD | CTLFLAG_LOCKED).
 *   - Zero floating-point arithmetic (FP_ARITH=0), zero MMIO unmap calls, zero new boot-args.
 */
#ifndef _REDWOOD_USB_NCM_H_
#define _REDWOOD_USB_NCM_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RWNCM_ETH_HDR_LEN        14u
#define RWNCM_ETH_MTU_DEFAULT    1500u
#define RWNCM_ETH_MTU_MIN        576u
#define RWNCM_FRAME_MAX          1518u
#define RWNCM_RX_BATCH_MAX       128u
/* Wave 19 conflict-free point-to-point /30 subnet (avoids en0 169.254/16 & PC Tailscale conflicts).
 * Zero default gateway (no Option 3) and zero DNS (no Option 6): never hijacks Wi-Fi/Cellular/PC LAN. */
#define RWNCM_NET_IPV4_HOST      0xAC144E00u /* 172.20.78.0/30 */
#define RWNCM_PEER_IPV4_HOST     0xAC144E01u /* 172.20.78.1 (host PC via DHCPv4) */
#define RWNCM_DEV_IPV4_HOST      0xAC144E02u /* 172.20.78.2 (iOS en1) */
#define RWNCM_MASK_IPV4_HOST     0xFFFFFFFCu /* 255.255.255.252 (/30) */
#define RWNCM_BCAST_IPV4_HOST    0xAC144E03u /* 172.20.78.3 */
#define RWNCM_DHCP_LEASE_SEC     3600u
#define RWNCM_DHCP_T1_SEC        1800u
#define RWNCM_DHCP_T2_SEC        3150u
#define RWNCM_DHCP_PAYLOAD_BYTES 300u
#define RWNCM_DHCP_FRAME_BYTES   (14u + 20u + 8u + RWNCM_DHCP_PAYLOAD_BYTES)
#define RWNCM_LL_IPV4_HOST       0xA9FE4E02u /* legacy 169.254.78.2 constant for compatibility */

enum rwncm_dhcp_result {
	RWNCM_DHCP_NOT_DHCP          = 0,
	RWNCM_DHCP_CONSUMED_NO_REPLY = 1,
	RWNCM_DHCP_REPLY_READY       = 2
};

/* ---- Pure Wave 17/19 USB CDC-NCM ifnet & RFC 2131 DHCPv4 helpers (host-testable, FP_ARITH=0) ---- */
static inline bool
rwncm_should_auto_assign_ipv4(bool link_up, bool has_ipv4)
{
	return link_up && !has_ipv4;
}

static inline bool
rwncm_is_linklocal_ipv4(uint32_t ipv4_host_order)
{
	return (ipv4_host_order & 0xFFFF0000u) == 0xA9FE0000u;
}

static inline bool
rwncm_is_p2p_subnet_ipv4(uint32_t ipv4_host_order)
{
	return (ipv4_host_order & RWNCM_MASK_IPV4_HOST) == RWNCM_NET_IPV4_HOST;
}

static inline uint16_t
rwncm_rd_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t
rwncm_rd_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void
rwncm_wr_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)((v >> 8) & 0xFFu);
	p[1] = (uint8_t)(v & 0xFFu);
}

static inline void
rwncm_wr_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)((v >> 24) & 0xFFu);
	p[1] = (uint8_t)((v >> 16) & 0xFFu);
	p[2] = (uint8_t)((v >> 8) & 0xFFu);
	p[3] = (uint8_t)(v & 0xFFu);
}

static inline uint32_t
rwncm_cksum_add(uint32_t sum, const uint8_t *buf, size_t len)
{
	size_t i = 0u;
	while (i + 1u < len) {
		sum += ((uint32_t)buf[i] << 8) | (uint32_t)buf[i + 1u];
		i += 2u;
	}
	if (i < len) {
		sum += ((uint32_t)buf[i] << 8);
	}
	return sum;
}

static inline uint16_t
rwncm_cksum_finish(uint32_t sum)
{
	while (sum >> 16) {
		sum = (sum & 0xFFFFu) + (sum >> 16);
	}
	return (uint16_t)(~sum & 0xFFFFu);
}

static inline uint16_t
rwncm_udp_ipv4_cksum(uint32_t src_ip_host, uint32_t dst_ip_host,
                     const uint8_t *udp, size_t udp_len)
{
	uint32_t sum = 0u;
	uint16_t res;

	sum += (src_ip_host >> 16) & 0xFFFFu;
	sum += src_ip_host & 0xFFFFu;
	sum += (dst_ip_host >> 16) & 0xFFFFu;
	sum += dst_ip_host & 0xFFFFu;
	sum += 17u; /* IPPROTO_UDP */
	sum += (uint32_t)(udp_len & 0xFFFFu);
	sum = rwncm_cksum_add(sum, udp, udp_len);
	res = rwncm_cksum_finish(sum);
	return (res == 0u) ? 0xFFFFu : res;
}

/* Zero-power, event-driven in-kernel RFC 2131 DHCPv4 responder for en1 (/30 p2p).
 * Intercepts ONLY Ethernet/IPv4/UDP 68->67 requests on en1:
 *   - DISCOVER -> OFFER (172.20.78.1/30, lease 3600s, server 172.20.78.2)
 *   - REQUEST  -> ACK (172.20.78.1/30) or broadcast NAK if stale foreign IP requested
 *   - INFORM   -> ACK (mask/bcast/server-id only, no lease time)
 *   - NEVER emits Option 3 (Router/Gateway) or Option 6 (DNS) so PC/iOS internet routes stay untouched.
 * Non-DHCP traffic returns RWNCM_DHCP_NOT_DHCP in O(1) and flows straight to ifnet_input(). */
static inline int
rwncm_dhcp_handle_frame(const uint8_t *frame, size_t frame_len,
                        const uint8_t server_mac[6], uint16_t ip_id,
                        uint8_t *reply_out, size_t reply_cap, size_t *reply_len_out)
{
	const uint8_t *ip, *udp, *dhcp;
	uint8_t ver, ihl_words, proto;
	uint16_t eth_type, ip_total_len, frag_off, src_port, dst_port, udp_len, flags;
	uint32_t ihl_bytes, dhcp_len, xid, ciaddr, giaddr;
	uint32_t req_ip = 0u, srv_id = 0u;
	uint8_t msg_type = 0u, reply_msg = 0u;
	bool has_req_ip = false, has_srv_id = false;
	size_t opt_pos, opt_end;
	bool self_mac = true;
	uint32_t dst_ip_host, yiaddr_host = 0u, siaddr_host = 0u, ciaddr_reply = 0u;
	bool send_bcast = false;
	uint8_t *rip, *rudp, *rdhcp, *op;
	size_t i;

	if (reply_len_out != NULL) {
		*reply_len_out = 0u;
	}
	if (frame == NULL || server_mac == NULL || frame_len < (14u + 20u + 8u) ||
	    frame_len > RWNCM_FRAME_MAX) {
		return RWNCM_DHCP_NOT_DHCP;
	}

	/* Fast O(1) filter: Ethernet IPv4 (0x0800) + unfragmented UDP 68->67 */
	eth_type = rwncm_rd_be16(frame + 12u);
	if (eth_type != 0x0800u) {
		return RWNCM_DHCP_NOT_DHCP;
	}
	ip = frame + 14u;
	ver = (uint8_t)(ip[0] >> 4);
	ihl_words = (uint8_t)(ip[0] & 0x0Fu);
	ihl_bytes = (uint32_t)ihl_words * 4u;
	proto = ip[9];
	if (ver != 4u || ihl_words < 5u || proto != 17u) {
		return RWNCM_DHCP_NOT_DHCP;
	}
	frag_off = rwncm_rd_be16(ip + 6u);
	if ((frag_off & 0x3FFFu) != 0u) {
		return RWNCM_DHCP_NOT_DHCP;
	}
	ip_total_len = rwncm_rd_be16(ip + 2u);
	if (ip_total_len < ihl_bytes + 8u || (size_t)ip_total_len > frame_len - 14u) {
		return RWNCM_DHCP_NOT_DHCP;
	}
	udp = ip + ihl_bytes;
	src_port = rwncm_rd_be16(udp + 0u);
	dst_port = rwncm_rd_be16(udp + 2u);
	udp_len = rwncm_rd_be16(udp + 4u);
	if (src_port != 68u || dst_port != 67u) {
		return RWNCM_DHCP_NOT_DHCP;
	}

	/* Reject multicast/broadcast or self-looped source MAC */
	if ((frame[6] & 0x01u) != 0u) {
		return RWNCM_DHCP_CONSUMED_NO_REPLY;
	}
	for (i = 0u; i < 6u; i++) {
		if (frame[6u + i] != server_mac[i]) {
			self_mac = false;
			break;
		}
	}
	if (self_mac) {
		return RWNCM_DHCP_CONSUMED_NO_REPLY;
	}

	/* Validate UDP payload holds minimum BOOTP header (236B) + 4B DHCP magic cookie */
	if (udp_len < 8u + 240u || (uint32_t)ihl_bytes + (uint32_t)udp_len > (uint32_t)ip_total_len) {
		return RWNCM_DHCP_CONSUMED_NO_REPLY;
	}
	dhcp = udp + 8u;
	dhcp_len = (uint32_t)udp_len - 8u;
	if (dhcp[0] != 1u || dhcp[1] != 1u || dhcp[2] != 6u) { /* BOOTREQUEST / Ethernet / hlen=6 */
		return RWNCM_DHCP_CONSUMED_NO_REPLY;
	}
	if (rwncm_rd_be32(dhcp + 236u) != 0x63825363u) { /* RFC 2131 magic cookie */
		return RWNCM_DHCP_CONSUMED_NO_REPLY;
	}

	xid = rwncm_rd_be32(dhcp + 4u);
	flags = rwncm_rd_be16(dhcp + 10u);
	ciaddr = rwncm_rd_be32(dhcp + 12u);
	giaddr = rwncm_rd_be32(dhcp + 24u);

	/* Bounded RFC 2131 TLV option walk */
	opt_pos = 240u;
	opt_end = (size_t)dhcp_len;
	while (opt_pos < opt_end) {
		uint8_t code = dhcp[opt_pos++];
		uint8_t olen;
		if (code == 0u) {
			continue; /* PAD */
		}
		if (code == 255u) {
			break; /* END */
		}
		if (opt_pos >= opt_end) {
			return RWNCM_DHCP_CONSUMED_NO_REPLY; /* truncated length byte */
		}
		olen = dhcp[opt_pos++];
		if ((size_t)olen > opt_end - opt_pos) {
			return RWNCM_DHCP_CONSUMED_NO_REPLY; /* truncated option value */
		}
		if (code == 53u && olen == 1u) {
			msg_type = dhcp[opt_pos];
		} else if (code == 50u && olen == 4u) {
			req_ip = rwncm_rd_be32(dhcp + opt_pos);
			has_req_ip = true;
		} else if (code == 54u && olen == 4u) {
			srv_id = rwncm_rd_be32(dhcp + opt_pos);
			has_srv_id = true;
		}
		opt_pos += (size_t)olen;
	}

	if (msg_type == 1u) { /* DHCPDISCOVER -> DHCPOFFER */
		reply_msg = 2u;
		yiaddr_host = RWNCM_PEER_IPV4_HOST;
		siaddr_host = RWNCM_DEV_IPV4_HOST;
	} else if (msg_type == 3u) { /* DHCPREQUEST -> DHCPACK or DHCPNAK */
		uint32_t wanted_ip;
		if (has_srv_id && srv_id != RWNCM_DEV_IPV4_HOST) {
			return RWNCM_DHCP_CONSUMED_NO_REPLY;
		}
		wanted_ip = has_req_ip ? req_ip : ciaddr;
		if (wanted_ip == RWNCM_PEER_IPV4_HOST ||
		    (wanted_ip == 0u && has_srv_id && srv_id == RWNCM_DEV_IPV4_HOST)) {
			reply_msg = 5u; /* DHCPACK */
			yiaddr_host = RWNCM_PEER_IPV4_HOST;
			siaddr_host = RWNCM_DEV_IPV4_HOST;
			ciaddr_reply = (ciaddr == RWNCM_PEER_IPV4_HOST) ? ciaddr : 0u;
		} else {
			reply_msg = 6u; /* DHCPNAK: force immediate DISCOVER on stale foreign lease */
			yiaddr_host = 0u;
			siaddr_host = 0u;
			ciaddr_reply = 0u;
			send_bcast = true;
		}
	} else if (msg_type == 8u) { /* DHCPINFORM -> DHCPACK (no yiaddr, no lease time) */
		reply_msg = 5u;
		yiaddr_host = 0u;
		siaddr_host = RWNCM_DEV_IPV4_HOST;
		ciaddr_reply = ciaddr;
	} else {
		/* DECLINE (4), RELEASE (7), or unknown/missing msg_type */
		return RWNCM_DHCP_CONSUMED_NO_REPLY;
	}

	if (reply_out == NULL || reply_cap < RWNCM_DHCP_FRAME_BYTES) {
		return RWNCM_DHCP_CONSUMED_NO_REPLY;
	}

	for (i = 0u; i < RWNCM_DHCP_FRAME_BYTES; i++) {
		reply_out[i] = 0u;
	}

	/* Destination L2/L3 per RFC 2131 §4.1 */
	if (send_bcast) {
		dst_ip_host = 0xFFFFFFFFu;
	} else if (ciaddr != 0u) {
		dst_ip_host = ciaddr;
	} else if ((flags & 0x8000u) != 0u) {
		send_bcast = true;
		dst_ip_host = 0xFFFFFFFFu;
	} else {
		dst_ip_host = yiaddr_host ? yiaddr_host : 0xFFFFFFFFu;
		if (dst_ip_host == 0xFFFFFFFFu) {
			send_bcast = true;
		}
	}

	/* Ethernet header (14B) */
	for (i = 0u; i < 6u; i++) {
		reply_out[i] = send_bcast ? 0xFFu : frame[6u + i];
		reply_out[6u + i] = server_mac[i];
	}
	rwncm_wr_be16(reply_out + 12u, 0x0800u);

	/* IPv4 header (20B) */
	rip = reply_out + 14u;
	rip[0] = 0x45u;
	rip[1] = 0x00u;
	rwncm_wr_be16(rip + 2u, (uint16_t)(20u + 8u + RWNCM_DHCP_PAYLOAD_BYTES));
	rwncm_wr_be16(rip + 4u, ip_id);
	rwncm_wr_be16(rip + 6u, 0u);
	rip[8] = 64u;
	rip[9] = 17u; /* UDP */
	rwncm_wr_be32(rip + 12u, RWNCM_DEV_IPV4_HOST);
	rwncm_wr_be32(rip + 16u, dst_ip_host);
	rwncm_wr_be16(rip + 10u, rwncm_cksum_finish(rwncm_cksum_add(0u, rip, 20u)));

	/* BOOTP / DHCP payload (300B fixed minimum) */
	rudp = rip + 20u;
	rdhcp = rudp + 8u;
	rdhcp[0] = 2u; /* BOOTREPLY */
	rdhcp[1] = 1u; /* Ethernet */
	rdhcp[2] = 6u; /* MAC len */
	rdhcp[3] = 0u; /* hops */
	rwncm_wr_be32(rdhcp + 4u, xid);
	rwncm_wr_be16(rdhcp + 8u, 0u);
	rwncm_wr_be16(rdhcp + 10u, flags);
	rwncm_wr_be32(rdhcp + 12u, ciaddr_reply);
	rwncm_wr_be32(rdhcp + 16u, yiaddr_host);
	rwncm_wr_be32(rdhcp + 20u, siaddr_host);
	rwncm_wr_be32(rdhcp + 24u, giaddr);
	for (i = 0u; i < 16u; i++) {
		rdhcp[28u + i] = dhcp[28u + i]; /* chaddr */
	}
	rwncm_wr_be32(rdhcp + 236u, 0x63825363u);

	/* DHCP Options: STRICTLY NO Option 3 (Router) and NO Option 6 (DNS)! */
	op = rdhcp + 240u;
	*op++ = 53u; *op++ = 1u; *op++ = reply_msg;
	*op++ = 54u; *op++ = 4u; rwncm_wr_be32(op, RWNCM_DEV_IPV4_HOST); op += 4u;
	if (reply_msg != 6u) {
		if (msg_type != 8u) { /* Omit Lease/T1/T2 on DHCPINFORM per RFC 2131 §4.3.5 */
			*op++ = 51u; *op++ = 4u; rwncm_wr_be32(op, RWNCM_DHCP_LEASE_SEC); op += 4u;
			*op++ = 58u; *op++ = 4u; rwncm_wr_be32(op, RWNCM_DHCP_T1_SEC); op += 4u;
			*op++ = 59u; *op++ = 4u; rwncm_wr_be32(op, RWNCM_DHCP_T2_SEC); op += 4u;
		}
		*op++ = 1u;  *op++ = 4u; rwncm_wr_be32(op, RWNCM_MASK_IPV4_HOST); op += 4u;
		*op++ = 28u; *op++ = 4u; rwncm_wr_be32(op, RWNCM_BCAST_IPV4_HOST); op += 4u;
	}
	*op++ = 255u; /* END */

	/* UDP header (8B) + exact RFC 768 checksum */
	rwncm_wr_be16(rudp + 0u, 67u);
	rwncm_wr_be16(rudp + 2u, 68u);
	rwncm_wr_be16(rudp + 4u, (uint16_t)(8u + RWNCM_DHCP_PAYLOAD_BYTES));
	rwncm_wr_be16(rudp + 6u, 0u);
	rwncm_wr_be16(rudp + 6u,
	    rwncm_udp_ipv4_cksum(RWNCM_DEV_IPV4_HOST, dst_ip_host, rudp, 8u + RWNCM_DHCP_PAYLOAD_BYTES));

	if (reply_len_out != NULL) {
		*reply_len_out = RWNCM_DHCP_FRAME_BYTES;
	}
	return RWNCM_DHCP_REPLY_READY;
}
static inline bool
rwncm_should_skip_wait(uint32_t seq_now, uint32_t seq_before, bool link_now, bool link_applied,
                       uint32_t speed_now, uint32_t speed_applied, uint32_t rx_ring_used)
{
	return (seq_now != seq_before) || (link_now != link_applied) ||
	       (speed_now != speed_applied) || (rx_ring_used > 0u);
}

static inline uint64_t
rwncm_select_baudrate(bool link_up, uint64_t speed_bps)
{
	if (!link_up) {
		return 0ULL;
	}
	if (speed_bps >= 5000000000ULL) {
		return 5000000000ULL;
	}
	if (speed_bps >= 480000000ULL) {
		return 480000000ULL;
	}
	if (speed_bps >= 12000000ULL) {
		return 12000000ULL;
	}
	return 480000000ULL;
}

static inline bool
rwncm_validate_mtu(uint32_t mtu)
{
	return (mtu >= RWNCM_ETH_MTU_MIN) && (mtu <= RWNCM_ETH_MTU_DEFAULT);
}

static inline bool
rwncm_frame_len_valid(size_t len)
{
	return (len >= RWNCM_ETH_HDR_LEN) && (len <= RWNCM_FRAME_MAX);
}

/* Wave 23 zero-copy eligibility helpers (host-testable, FP_ARITH=0):
 *   - TX: single contiguous mbuf segment covering the whole frame avoids rwncm_tx_bounce copy.
 *   - RX: pre-allocated single-segment mbuf with >= RWNCM_FRAME_MAX capacity receives
 *         qcom_usb_ncm_rx_dequeue() directly without rwncm_rx_bounce or mbuf_copyback(). */
static inline bool
rwncm_tx_can_zero_copy(size_t pkt_len, size_t seg0_len)
{
	return rwncm_frame_len_valid(pkt_len) && (seg0_len >= pkt_len);
}

static inline bool
rwncm_rx_mbuf_usable(size_t maxlen, bool has_next)
{
	return !has_next && (maxlen >= RWNCM_FRAME_MAX);
}
/* ---- End pure Wave 17/23 USB CDC-NCM ifnet policy helpers ---- */

#ifndef RWNCM_HOST_TEST

#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <net/bpf.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_ether.h>
#include <net/if_media.h>
#include <net/if_types.h>
#include <net/kpi_interface.h>
#include <netinet/in.h>
#include <pexpert/qcom_usb_debug.h>
#include <sys/errno.h>
#include <sys/kern_event.h>
#include <sys/kpi_mbuf.h>
#include <sys/kpi_socket.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

extern void qcom_usb_wake_worker(void);

static LCK_GRP_DECLARE(rwncm_lck_grp, "redwood-usb-ncm");
static LCK_MTX_DECLARE(rwncm_tx_lock, &rwncm_lck_grp);

static const uint8_t rwncm_dev_mac[ETHER_ADDR_LEN] = {
	0x02u, 0x78u, 0x9Au, 0x00u, 0x00u, 0x02u
};

static ifnet_t rwncm_ifp;
static volatile uint32_t rwncm_event_seq;
static volatile uint32_t rwncm_link_up;
static volatile uint32_t rwncm_speed_bps;
static int rwncm_wait_chan;
static uint8_t rwncm_tx_bounce[1536];
static uint8_t rwncm_rx_bounce[1536];
static uint8_t rwncm_dhcp_reply[512];
static volatile uint64_t rwncm_if_tx_ok;
static volatile uint64_t rwncm_if_tx_drop;
static volatile uint64_t rwncm_if_rx_ok;
static volatile uint64_t rwncm_if_rx_drop;
static volatile uint64_t rwncm_tx_zcopy;
static volatile uint64_t rwncm_rx_zcopy;
static volatile uint64_t rwncm_dhcp_rx;
static volatile uint64_t rwncm_dhcp_tx;
static volatile uint64_t rwncm_link_transitions;
static volatile uint32_t rwncm_auto_ip_state; /* 0=none 1=assigned 2=existing 3=err */

static void
rwncm_on_usb_event(void)
{
	__atomic_add_fetch(&rwncm_event_seq, 1u, __ATOMIC_RELEASE);
	thread_wakeup((event_t)&rwncm_wait_chan);
}

static void
rwncm_bring_up_and_configure_ipv4(ifnet_t ifp)
{
	static const struct sockaddr_in blank_sin = {
		.sin_len = sizeof(struct sockaddr_in),
		.sin_family = AF_INET,
		.sin_port = 0,
		.sin_addr = { .s_addr = 0 },
		.sin_zero = { 0, 0, 0, 0, 0, 0, 0, 0 },
	};
	socket_t so = NULL;
	struct ifreq ifr;
	struct ifaliasreq ifra;
	errno_t err;
	bool has_ipv4 = false;

	if (ifp == NULL) {
		return;
	}
	/* Raise IFF_UP | IFF_RUNNING immediately so ARP/IPv4/IPv6 start without manual ifconfig. */
	ifnet_set_flags(ifp, IFF_UP | IFF_RUNNING, IFF_UP | IFF_RUNNING);

	err = sock_socket(PF_INET, SOCK_DGRAM, 0, NULL, NULL, &so);
	if (err != 0 || so == NULL) {
		__atomic_store_n(&rwncm_auto_ip_state, 3u, __ATOMIC_RELEASE);
		printf("redwood-usb-ncm: en1 auto-up sock_socket failed: %d\n", err);
		return;
	}

	bzero(&ifr, sizeof(ifr));
	strlcpy(ifr.ifr_name, "en1", sizeof(ifr.ifr_name));
	err = sock_ioctl(so, SIOCPROTOATTACH, &ifr);
	if (err != 0 && err != EEXIST) {
		printf("redwood-usb-ncm: en1 SIOCPROTOATTACH err=%d\n", err);
	}

	bzero(&ifr, sizeof(ifr));
	strlcpy(ifr.ifr_name, "en1", sizeof(ifr.ifr_name));
	if (sock_ioctl(so, SIOCGIFFLAGS, &ifr) == 0) {
		ifr.ifr_flags |= (short)IFF_UP;
		(void)sock_ioctl(so, SIOCSIFFLAGS, &ifr);
	}

	bzero(&ifr, sizeof(ifr));
	strlcpy(ifr.ifr_name, "en1", sizeof(ifr.ifr_name));
	if (sock_ioctl(so, SIOCGIFADDR, &ifr) == 0) {
		struct sockaddr_in sin;
		bcopy(&ifr.ifr_addr, &sin, sizeof(sin));
		if (sin.sin_family == AF_INET && sin.sin_addr.s_addr != 0u) {
			has_ipv4 = true;
		}
	}

	if (rwncm_should_auto_assign_ipv4(true, has_ipv4)) {
		bzero(&ifra, sizeof(ifra));
		strlcpy(ifra.ifra_name, "en1", sizeof(ifra.ifra_name));
		*((struct sockaddr_in *)(void *)&ifra.ifra_addr) = blank_sin;
		((struct sockaddr_in *)(void *)&ifra.ifra_addr)->sin_addr.s_addr = htonl(RWNCM_DEV_IPV4_HOST);
		*((struct sockaddr_in *)(void *)&ifra.ifra_mask) = blank_sin;
		((struct sockaddr_in *)(void *)&ifra.ifra_mask)->sin_addr.s_addr = htonl(RWNCM_MASK_IPV4_HOST);
		*((struct sockaddr_in *)(void *)&ifra.ifra_broadaddr) = blank_sin;
		((struct sockaddr_in *)(void *)&ifra.ifra_broadaddr)->sin_addr.s_addr = htonl(RWNCM_BCAST_IPV4_HOST);
		/* Assign conflict-free /30 p2p subnet ONLY (zero default gateway; en0/pdp_ip0 untouched). */
		err = sock_ioctl(so, SIOCAIFADDR, &ifra);
		__atomic_store_n(&rwncm_auto_ip_state, (err == 0) ? 1u : 3u, __ATOMIC_RELEASE);
		printf("redwood-usb-ncm: en1 auto-up ipv4=172.20.78.2/30 peer=172.20.78.1 (err=%d)\n", err);
	} else {
		__atomic_store_n(&rwncm_auto_ip_state, 2u, __ATOMIC_RELEASE);
	}

	sock_close(so);
}

static void
rwncm_post_link_event(ifnet_t ifp, uint32_t code)
{
	_Alignas(struct kern_event_msg) char msg[sizeof(struct kern_event_msg) + sizeof(struct net_event_data)] = { 0 };
	struct kern_event_msg *hdr = (struct kern_event_msg *)(void *)msg;
	struct net_event_data *about = (struct net_event_data *)(void *)(hdr + 1);

	hdr->total_size = sizeof(msg);
	hdr->vendor_code = KEV_VENDOR_APPLE;
	hdr->kev_class = KEV_NETWORK_CLASS;
	hdr->kev_subclass = KEV_DL_SUBCLASS;
	hdr->event_code = code;
	about->if_family = ifnet_family(ifp);
	about->if_unit = ifnet_unit(ifp);
	strlcpy(about->if_name, ifnet_name(ifp), IFNAMSIZ);
	ifnet_event(ifp, hdr);
}

static errno_t
rwncm_output(ifnet_t ifp, mbuf_t packet)
{
	size_t length = mbuf_pkthdr_len(packet);
	int queued = 0;

	if (rwncm_frame_len_valid(length) &&
	    __atomic_load_n(&rwncm_link_up, __ATOMIC_ACQUIRE) != 0u) {
		const uint8_t *direct = (const uint8_t *)mbuf_data(packet);
		bpf_tap_out(ifp, DLT_EN10MB, packet, NULL, 0);
		if (direct != NULL && rwncm_tx_can_zero_copy(length, mbuf_len(packet))) {
			/* Zero-copy TX fast path: enqueue contiguous mbuf payload directly
			 * without intermediate rwncm_tx_bounce copy (halves lock hold time). */
			lck_mtx_lock(&rwncm_tx_lock);
			queued = qcom_usb_ncm_tx_enqueue(direct, length);
			lck_mtx_unlock(&rwncm_tx_lock);
			if (queued) {
				(void)__atomic_add_fetch(&rwncm_tx_zcopy, 1u, __ATOMIC_RELAXED);
			}
		} else {
			/* Scatter-gather fallback: linearize multi-segment mbuf chain. */
			lck_mtx_lock(&rwncm_tx_lock);
			if (mbuf_copydata(packet, 0, length, rwncm_tx_bounce) == 0) {
				queued = qcom_usb_ncm_tx_enqueue(rwncm_tx_bounce, length);
			}
			lck_mtx_unlock(&rwncm_tx_lock);
		}
	}
	if (queued) {
		(void)__atomic_add_fetch(&rwncm_if_tx_ok, 1u, __ATOMIC_RELAXED);
		ifnet_stat_increment_out(ifp, 1, (uint32_t)length, 0);
	} else {
		(void)__atomic_add_fetch(&rwncm_if_tx_drop, 1u, __ATOMIC_RELAXED);
		ifnet_stat_increment_out(ifp, 0, 0, 1);
	}
	mbuf_freem(packet);
	return 0;
}

static errno_t
rwncm_ioctl(ifnet_t ifp, u_long command, void *data)
{
	const int media[] = { IFM_ETHER | IFM_AUTO };
	struct ifreq *req = (struct ifreq *)data;
	struct ifmediareq *mreq = (struct ifmediareq *)data;
	user_addr_t list;
	errno_t error = 0;

	switch (command) {
	case SIOCSIFADDR:
		ifnet_set_flags(ifp, IFF_UP | IFF_RUNNING, IFF_UP | IFF_RUNNING);
		break;
	case SIOCSIFFLAGS: {
		bool is_up = (ifnet_flags(ifp) & IFF_UP) != 0;
		ifnet_set_flags(ifp, is_up ? IFF_RUNNING : 0, IFF_RUNNING);
		break;
	}
	case SIOCGIFMEDIA32:
	case SIOCGIFMEDIA64:
		list = (command == SIOCGIFMEDIA64) ?
		    ((struct ifmediareq64 *)mreq)->ifmu_ulist :
		    CAST_USER_ADDR_T(((struct ifmediareq32 *)mreq)->ifmu_ulist);
		mreq->ifm_active = mreq->ifm_current = media[0];
		mreq->ifm_mask = 0;
		mreq->ifm_status = IFM_AVALID |
		    (__atomic_load_n(&rwncm_link_up, __ATOMIC_ACQUIRE) ? IFM_ACTIVE : 0);
		if (list != USER_ADDR_NULL && mreq->ifm_count > 0) {
			error = copyout(media, list, sizeof(media));
		}
		mreq->ifm_count = 1;
		break;
	case SIOCGIFDEVMTU:
		req->ifr_devmtu.ifdm_current = ifnet_mtu(ifp);
		req->ifr_devmtu.ifdm_max = ETHERMTU;
		req->ifr_devmtu.ifdm_min = RWNCM_ETH_MTU_MIN;
		break;
	case SIOCSIFMTU:
		error = !rwncm_validate_mtu((uint32_t)req->ifr_mtu) ?
		    EINVAL : ifnet_set_mtu(ifp, req->ifr_mtu);
		break;
	case SIOCADDMULTI:
	case SIOCDELMULTI:
		break;
	default:
		error = EOPNOTSUPP;
		break;
	}
	return error;
}

static mbuf_t
rwncm_finalize_rx_mbuf(ifnet_t ifp, mbuf_t packet, size_t length)
{
	char *header;

	if (ifp == NULL || packet == NULL || !rwncm_frame_len_valid(length)) {
		if (packet != NULL) {
			mbuf_freem(packet);
		}
		(void)__atomic_add_fetch(&rwncm_if_rx_drop, 1u, __ATOMIC_RELAXED);
		return NULL;
	}
	mbuf_setlen(packet, length);
	mbuf_pkthdr_setlen(packet, length);
	header = mbuf_data(packet);
	mbuf_pkthdr_setrcvif(packet, ifp);
	mbuf_pkthdr_setheader(packet, header);
	mbuf_pkthdr_adjustlen(packet, -(int)ETHER_HDR_LEN);
	mbuf_setdata(packet, header + ETHER_HDR_LEN, length - ETHER_HDR_LEN);
	mbuf_setnextpkt(packet, NULL);
	bpf_tap_in(ifp, DLT_EN10MB, packet, header, ETHER_HDR_LEN);
	(void)__atomic_add_fetch(&rwncm_if_rx_ok, 1u, __ATOMIC_RELAXED);
	(void)__atomic_add_fetch(&rwncm_rx_zcopy, 1u, __ATOMIC_RELAXED);
	return packet;
}

static mbuf_t
rwncm_build_rx_mbuf(ifnet_t ifp, const uint8_t *frame, size_t length)
{
	unsigned int chunks = 1;
	mbuf_t packet = NULL;
	char *header;

	if (ifp == NULL || !rwncm_frame_len_valid(length) ||
	    mbuf_allocpacket(MBUF_DONTWAIT, length, &chunks, &packet) != 0) {
		(void)__atomic_add_fetch(&rwncm_if_rx_drop, 1u, __ATOMIC_RELAXED);
		return NULL;
	}
	if (mbuf_copyback(packet, 0, length, frame, MBUF_DONTWAIT) != 0) {
		mbuf_freem(packet);
		(void)__atomic_add_fetch(&rwncm_if_rx_drop, 1u, __ATOMIC_RELAXED);
		return NULL;
	}
	header = mbuf_data(packet);
	mbuf_pkthdr_setrcvif(packet, ifp);
	mbuf_pkthdr_setheader(packet, header);
	mbuf_pkthdr_adjustlen(packet, -(int)ETHER_HDR_LEN);
	mbuf_setdata(packet, header + ETHER_HDR_LEN, length - ETHER_HDR_LEN);
	mbuf_setnextpkt(packet, NULL);
	bpf_tap_in(ifp, DLT_EN10MB, packet, header, ETHER_HDR_LEN);
	(void)__atomic_add_fetch(&rwncm_if_rx_ok, 1u, __ATOMIC_RELAXED);
	return packet;
}

static void
rwncm_rx_thread(__unused void *parameter, __unused wait_result_t result)
{
	bool applied_link = false;
	uint32_t applied_speed = 0u;
	uint16_t dhcp_ip_id = 0x7800u;
	mbuf_t rx_spare = NULL;

	for (;;) {
		ifnet_t ifp = rwncm_ifp;
		uint32_t seq_before = __atomic_load_n(&rwncm_event_seq, __ATOMIC_ACQUIRE);
		bool cur_link = qcom_usb_ncm_link_up() != 0;
		uint32_t cur_speed = qcom_usb_ncm_speed_bps();
		bool did_work = false;

		if (ifp != NULL && (cur_link != applied_link || cur_speed != applied_speed)) {
			uint64_t baud = rwncm_select_baudrate(cur_link, cur_speed);
			__atomic_store_n(&rwncm_link_up, cur_link ? 1u : 0u, __ATOMIC_RELEASE);
			__atomic_store_n(&rwncm_speed_bps, cur_speed, __ATOMIC_RELEASE);
			if (baud > 0ULL) {
				ifnet_set_baudrate(ifp, baud);
			}
			if (cur_link != applied_link) {
				(void)__atomic_add_fetch(&rwncm_link_transitions, 1u, __ATOMIC_RELAXED);
				printf("redwood-usb-ncm: en1 link %s (%u Mbps)\n",
				    cur_link ? "up" : "down", cur_speed / 1000000u);
				if (cur_link) {
					rwncm_bring_up_and_configure_ipv4(ifp);
				}
				rwncm_post_link_event(ifp, cur_link ? KEV_DL_LINK_ON : KEV_DL_LINK_OFF);
				if (cur_link) {
					/* Re-emit 1-shot SPEED_CHANGE + NETWORK_CONNECTION(1) once en1
					 * is UP & addressed so Win11 UsbNcm.sys always transitions Connected. */
					qcom_usb_ncm_refresh_link();
				}
			}
			applied_link = cur_link;
			applied_speed = cur_speed;
			did_work = true;
		}

		/* Drain up to RWNCM_RX_BATCH_MAX frames directly into mbufs (zero-bounce fast path)
		 * and deliver one batched ifnet_input() call. */
		if (ifp != NULL) {
			struct qcom_usb_ncm_stats pre_st;
			mbuf_t head = NULL, tail = NULL;
			struct ifnet_stat_increment_param stats;
			uint32_t batch = 0u;

			bzero(&stats, sizeof(stats));
			qcom_usb_ncm_get_stats(&pre_st);
			while (batch < RWNCM_RX_BATCH_MAX && (batch > 0u || pre_st.rx_ring_used > 0u)) {
				if (rx_spare == NULL) {
					unsigned int chunks = 1u;
					mbuf_t cand = NULL;
					if (mbuf_allocpacket(MBUF_DONTWAIT, RWNCM_FRAME_MAX, &chunks, &cand) == 0 &&
					    cand != NULL) {
						if (rwncm_rx_mbuf_usable(mbuf_maxlen(cand), mbuf_next(cand) != NULL)) {
							rx_spare = cand;
						} else {
							mbuf_freem(cand);
						}
					}
				}
				uint8_t *rx_dst = (rx_spare != NULL) ? (uint8_t *)mbuf_data(rx_spare) : rwncm_rx_bounce;
				size_t rx_cap = (rx_spare != NULL) ? RWNCM_FRAME_MAX : sizeof(rwncm_rx_bounce);
				size_t len = qcom_usb_ncm_rx_dequeue(rx_dst, rx_cap);
				size_t dhcp_rlen = 0u;
				int dhcp_rc;
				if (len == 0u) {
					break;
				}
				did_work = true;
				/* Intercept UDP 68->67 DHCPv4 directly in-kernel (zero wakeups, zero ICMP Unreach).
				 * Reuses rx_spare in-place without extra mbuf alloc/free! */
				dhcp_rc = rwncm_dhcp_handle_frame(rx_dst, len, rwncm_dev_mac,
				    ++dhcp_ip_id, rwncm_dhcp_reply, sizeof(rwncm_dhcp_reply), &dhcp_rlen);
				if (dhcp_rc != RWNCM_DHCP_NOT_DHCP) {
					(void)__atomic_add_fetch(&rwncm_dhcp_rx, 1u, __ATOMIC_RELAXED);
					(void)__atomic_add_fetch(&rwncm_if_rx_ok, 1u, __ATOMIC_RELAXED);
					stats.packets_in++;
					stats.bytes_in += (uint32_t)len;
					if (dhcp_rc == RWNCM_DHCP_REPLY_READY && dhcp_rlen > 0u) {
						int sent;
						lck_mtx_lock(&rwncm_tx_lock);
						sent = qcom_usb_ncm_tx_enqueue(rwncm_dhcp_reply, dhcp_rlen);
						lck_mtx_unlock(&rwncm_tx_lock);
						if (sent) {
							(void)__atomic_add_fetch(&rwncm_dhcp_tx, 1u, __ATOMIC_RELAXED);
							(void)__atomic_add_fetch(&rwncm_if_tx_ok, 1u, __ATOMIC_RELAXED);
							ifnet_stat_increment_out(ifp, 1, (uint32_t)dhcp_rlen, 0);
						} else {
							(void)__atomic_add_fetch(&rwncm_if_tx_drop, 1u, __ATOMIC_RELAXED);
							ifnet_stat_increment_out(ifp, 0, 0, 1);
						}
					}
					batch++;
					continue;
				}
				mbuf_t m;
				if (rx_spare != NULL) {
					m = rwncm_finalize_rx_mbuf(ifp, rx_spare, len);
					rx_spare = NULL;
				} else {
					m = rwncm_build_rx_mbuf(ifp, rwncm_rx_bounce, len);
				}
				if (m == NULL) {
					stats.errors_in++;
					continue;
				}
				if (tail != NULL) {
					mbuf_setnextpkt(tail, m);
				} else {
					head = m;
				}
				tail = m;
				stats.packets_in++;
				stats.bytes_in += (uint32_t)len;
				batch++;
			}
			if (head != NULL) {
				ifnet_input(ifp, head, &stats);
			} else if (stats.packets_in > 0u || stats.errors_in > 0u) {
				ifnet_stat_increment_in(ifp, stats.packets_in, stats.bytes_in, stats.errors_in);
			}
		}

		if (did_work) {
			continue;
		}
		if (rx_spare != NULL) {
			/* Never hold idle mbuf clusters across sleep. */
			mbuf_freem(rx_spare);
			rx_spare = NULL;
		}

		/* Strictly event-driven sleep: 0 wakeups/sec while cable idle or link down! */
		wait_result_t wr = assert_wait((event_t)&rwncm_wait_chan, THREAD_UNINT);
		if (wr == THREAD_WAITING) {
			struct qcom_usb_ncm_stats st;
			qcom_usb_ncm_get_stats(&st);
			if (rwncm_should_skip_wait(
			    __atomic_load_n(&rwncm_event_seq, __ATOMIC_ACQUIRE), seq_before,
			    st.link_up != 0u, applied_link,
			    st.speed_bps, applied_speed, st.rx_ring_used)) {
				clear_wait(current_thread(), THREAD_AWAKENED);
				continue;
			}
			(void)thread_block(THREAD_CONTINUE_NULL);
		}
	}
}

static int
sysctl_nx789j_usb_ncm_stats(__unused struct sysctl_oid *oidp, __unused void *arg1,
                            __unused int arg2, struct sysctl_req *req)
{
	struct qcom_usb_ncm_stats st;
	char buf[512];
	int len;

	qcom_usb_ncm_get_stats(&st);
	len = snprintf(buf, sizeof(buf),
	    "if=%s en=%u rsn=%u link=%u alt=%u speed_mbps=%u ntb_max=%u filt=0x%x txf=%u gen=%u "
	    "reqs=%u stalls=%u last_req=0x%08x notif_tx=%llu notif_st=%u ep11=%u "
	    "rx_ntb=%llu rx_pkt=%llu rx_bytes=%llu rx_drop=%llu rx_err=%llu "
	    "tx_ntb=%llu tx_pkt=%llu tx_bytes=%llu tx_drop=%llu tx_err=%llu "
	    "ip_st=%u dhcp_rx=%llu dhcp_tx=%llu link_ev=%llu mac=%02x:%02x:%02x:%02x:%02x:%02x "
	    "tx_zc=%llu rx_zc=%llu",
	    rwncm_ifp != NULL ? "en1" : "none",
	    st.enabled, st.disable_reason, st.link_up, st.alt_setting, st.speed_bps / 1000000u,
	    st.ntb_in_max, st.pkt_filter, st.txfifo_depth_words, st.generation,
	    st.setup_reqs, st.stalls, st.last_setup_req,
	    (unsigned long long)st.notif_tx, st.notif_stage, st.ep11_active,
	    (unsigned long long)st.rx_ntbs,
	    (unsigned long long)__atomic_load_n(&rwncm_if_rx_ok, __ATOMIC_RELAXED),
	    (unsigned long long)st.rx_bytes,
	    (unsigned long long)(st.rx_drops + __atomic_load_n(&rwncm_if_rx_drop, __ATOMIC_RELAXED)),
	    (unsigned long long)st.rx_errors,
	    (unsigned long long)st.tx_ntbs,
	    (unsigned long long)__atomic_load_n(&rwncm_if_tx_ok, __ATOMIC_RELAXED),
	    (unsigned long long)st.tx_bytes,
	    (unsigned long long)(st.tx_drops + __atomic_load_n(&rwncm_if_tx_drop, __ATOMIC_RELAXED)),
	    (unsigned long long)st.tx_errors,
	    __atomic_load_n(&rwncm_auto_ip_state, __ATOMIC_ACQUIRE),
	    (unsigned long long)__atomic_load_n(&rwncm_dhcp_rx, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&rwncm_dhcp_tx, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&rwncm_link_transitions, __ATOMIC_RELAXED),
	    rwncm_dev_mac[0], rwncm_dev_mac[1], rwncm_dev_mac[2],
	    rwncm_dev_mac[3], rwncm_dev_mac[4], rwncm_dev_mac[5],
	    (unsigned long long)__atomic_load_n(&rwncm_tx_zcopy, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&rwncm_rx_zcopy, __ATOMIC_RELAXED));
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)(sizeof(buf) - 1u);
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_usb_ncm_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_usb_ncm_stats, "A",
    "NX789J read-only USB CDC-NCM 1.0 Ethernet (en1) telemetry");

static void
redwood_usb_ncm_init(void)
{
	struct ifnet_init_eparams init = {
		.ver = IFNET_INIT_CURRENT_VERSION,
		.len = sizeof(init),
		.flags = IFNET_INIT_LEGACY | IFNET_INIT_NX_NOAUTO,
		.uniqueid = "redwood-usb-en1",
		.uniqueid_len = 15,
		.name = "en",
		.unit = 1,
		.family = IFNET_FAMILY_ETHERNET,
		.subfamily = IFNET_SUBFAMILY_USB,
		.type = IFT_ETHER,
		.output = rwncm_output,
		.demux = ether_demux,
		.add_proto = ether_add_proto,
		.del_proto = ether_del_proto,
		.check_multi = ether_check_multi,
		.framer_extended = ether_frameout_extended,
		.ioctl = rwncm_ioctl,
		.broadcast_addr = etherbroadcastaddr,
		.broadcast_len = ETHER_ADDR_LEN,
	};
	ifnet_t ifp = NULL;
	thread_t th;
	errno_t error;

	error = ifnet_allocate_extended(&init, &ifp);
	if (error != 0 || ifp == NULL) {
		printf("redwood-usb-ncm: ifnet_allocate_extended(en1) failed: %d\n", error);
		return;
	}
	ifnet_set_capabilities_enabled(ifp, 0, -1);
	ifnet_set_addrlen(ifp, ETHER_ADDR_LEN);
	ifnet_set_baudrate(ifp, 480ULL * 1000 * 1000);
	ifnet_set_mtu(ifp, ETHERMTU);
	ifnet_set_flags(ifp, IFF_BROADCAST | IFF_MULTICAST | IFF_SIMPLEX, 0xffff);
	ifnet_set_hdrlen(ifp, ETHER_HDR_LEN);
	ifnet_set_offload(ifp, 0);
	error = ifnet_attach(ifp, NULL);
	if (error != 0) {
		printf("redwood-usb-ncm: ifnet_attach(en1) failed: %d\n", error);
		ifnet_release(ifp);
		return;
	}
	ifnet_set_lladdr(ifp, rwncm_dev_mac, ETHER_ADDR_LEN);
	bpfattach(ifp, DLT_EN10MB, ETHER_HDR_LEN);
	rwncm_ifp = ifp;
	qcom_usb_ncm_set_callbacks(rwncm_on_usb_event, qcom_usb_wake_worker);
	if (kernel_thread_start(rwncm_rx_thread, NULL, &th) == KERN_SUCCESS) {
		thread_deallocate(th);
	}
	printf("redwood-usb-ncm: en1 attached (CDC-NCM 1.0, 16K NTB16, mac %02x:%02x:%02x:%02x:%02x:%02x)\n",
	    rwncm_dev_mac[0], rwncm_dev_mac[1], rwncm_dev_mac[2],
	    rwncm_dev_mac[3], rwncm_dev_mac[4], rwncm_dev_mac[5]);
}

#endif /* !RWNCM_HOST_TEST */
#endif /* _REDWOOD_USB_NCM_H_ */
