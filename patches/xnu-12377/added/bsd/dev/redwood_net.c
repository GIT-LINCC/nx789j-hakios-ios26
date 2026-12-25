/*
 * en0: a network interface that is Ethernet as far as the rest of the kernel and iOS can tell.
 *
 * iOS expects its interfaces from IONetworkingFamily, which this kernel does not have; the BSD
 * half of the kernel does not need it. The interface is made with the kernel's own interface
 * KPI, the way bsd/net/if_fake.c makes its "feth": family Ethernet, the stock Ethernet framing
 * and demultiplexing, one function that is given a frame to send and one call to hand a frame
 * that has arrived to the stack. What iOS's user space makes of an interface that has no
 * IOKit object behind it is another matter: see userland/src/net_test.m.
 *
 * What carries the frames is a link driver's business; sys/redwood_net.h is all that the two
 * know of each other. The first link is QEMU's virtio network device (redwood_virtio_net.c).
 */
#include <kern/clock.h>
#include <kern/locks.h>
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
#include <pexpert/pexpert.h>
#include <sys/kern_event.h>
#include <sys/kpi_mbuf.h>
#include <sys/proc.h>
#include <sys/redwood_net.h>
#include <sys/redwood_sta.h>
#include <sys/sockio.h>
#include <sys/systm.h>

extern void RedwoodWLANStart(const char *interface, const uint8_t *address);  /* iokit/Kernel/RedwoodWLAN.cpp */
extern int hakios_dada_wifi_verbose(void) __attribute__((weak));              /* bsd/dev/hakios_dada_wifi.c */

static inline bool
net_wifi_verbose(void)
{
	int (*fn)(void) = &hakios_dada_wifi_verbose;

	return fn != NULL && fn() != 0;
}

/* ---- Pure redwood_net console noise filter (host-testable) ---- */
static inline bool
redwood_net_should_log_ioctl(bool wireless, bool verbose, unsigned cur_said)
{
	return wireless && verbose && cur_said < 80u;
}

static inline bool
redwood_net_should_log_periodic_stats(bool verbose, uint64_t total, uint64_t said,
    uint64_t dropped, uint64_t dropped_said)
{
	if (total == said) {
		return false;
	}
	if (verbose) {
		return true;
	}
	return dropped > dropped_said;
}

/* Wave-17: 2-byte Ethernet head alignment so IPv4/IPv6/TCP headers at +14 land on 4-byte boundary. */
static inline size_t
redwood_net_rx_align_pad(size_t maxlen, size_t length)
{
	return maxlen >= length + 2u ? 2u : 0u;
}

/*
 * Wave-60 pure RX hardware checksum classifier (host-testable, FP_ARITH=0):
 * Translates ath12k CHECKSUM_UNNECESSARY (ip_csum_fail==0 && l4_csum_fail==0) into
 * XNU mbuf_set_csum_performed() flags strictly for non-fragmented IPv4 (IHL=20) and
 * extension-free IPv6 TCP/UDP frames. Non-TCP/UDP, IP fragments, IPv4 options, IPv6
 * extension headers, truncated frames, and UDPv4/v6 uh_sum==0 stay software-checked.
 */
#define REDWOOD_CSUM_DID_IP      0x0100u
#define REDWOOD_CSUM_IP_GOOD     0x0200u
#define REDWOOD_CSUM_DID_DATA    0x0400u
#define REDWOOD_CSUM_PSEUDO_HDR  0x0800u

static inline bool
redwood_net_classify_rx_csum(const uint8_t *eth, size_t len, bool hw_csum_ok,
    bool offload_en, uint32_t *flags_out, uint32_t *val_out)
{
	uint16_t etype;

	if (flags_out != NULL) {
		*flags_out = 0u;
	}
	if (val_out != NULL) {
		*val_out = 0u;
	}
	if (!hw_csum_ok || !offload_en || eth == NULL || len < 14u) {
		return false;
	}
	etype = (uint16_t)((uint16_t)eth[12] << 8 | eth[13]);
	if (etype == 0x0800u) {
		if (len < 14u + 20u) {
			return false;
		}
		const uint8_t *ip = eth + 14u;
		uint8_t ver = ip[0] >> 4;
		size_t ihl = (size_t)(ip[0] & 0x0fu) * 4u;
		uint16_t ip_len = (uint16_t)((uint16_t)ip[2] << 8 | ip[3]);
		bool is_frag = ((ip[6] & 0x3fu) != 0u) || (ip[7] != 0u);
		uint8_t proto = ip[9];

		if (ver != 4u || ihl != 20u || is_frag || ip_len < 20u || (size_t)ip_len > len - 14u) {
			return false;
		}
		if (proto == 6u && ip_len >= 40u) {
			if (flags_out != NULL) {
				*flags_out = REDWOOD_CSUM_DID_IP | REDWOOD_CSUM_IP_GOOD |
				    REDWOOD_CSUM_DID_DATA | REDWOOD_CSUM_PSEUDO_HDR;
			}
			if (val_out != NULL) {
				*val_out = 0xffffu;
			}
			return true;
		}
		if (proto == 17u && ip_len >= 28u) {
			const uint8_t *udp = ip + 20u;
			uint16_t uh_sum = (uint16_t)((uint16_t)udp[6] << 8 | udp[7]);

			if (uh_sum != 0u) {
				if (flags_out != NULL) {
					*flags_out = REDWOOD_CSUM_DID_IP | REDWOOD_CSUM_IP_GOOD |
					    REDWOOD_CSUM_DID_DATA | REDWOOD_CSUM_PSEUDO_HDR;
				}
				if (val_out != NULL) {
					*val_out = 0xffffu;
				}
				return true;
			}
		}
		if (flags_out != NULL) {
			*flags_out = REDWOOD_CSUM_DID_IP | REDWOOD_CSUM_IP_GOOD;
		}
		return true;
	}
	if (etype == 0x86ddu) {
		if (len < 14u + 40u) {
			return false;
		}
		const uint8_t *ip6 = eth + 14u;
		uint8_t ver = ip6[0] >> 4;
		uint16_t plen = (uint16_t)((uint16_t)ip6[4] << 8 | ip6[5]);
		uint8_t nh = ip6[6];

		if (ver != 6u || (size_t)plen > len - (14u + 40u)) {
			return false;
		}
		if (nh == 6u && plen >= 20u) {
			if (flags_out != NULL) {
				*flags_out = REDWOOD_CSUM_DID_DATA | REDWOOD_CSUM_PSEUDO_HDR;
			}
			if (val_out != NULL) {
				*val_out = 0xffffu;
			}
			return true;
		}
		if (nh == 17u && plen >= 8u) {
			const uint8_t *udp = ip6 + 40u;
			uint16_t uh_sum = (uint16_t)((uint16_t)udp[6] << 8 | udp[7]);

			if (uh_sum != 0u) {
				if (flags_out != NULL) {
					*flags_out = REDWOOD_CSUM_DID_DATA | REDWOOD_CSUM_PSEUDO_HDR;
				}
				if (val_out != NULL) {
					*val_out = 0xffffu;
				}
				return true;
			}
		}
		return false;
	}
	return false;
}
/* ---- End redwood_net console noise filter ---- */

#if !defined(_STUB_KPI_MBUF_NET_H_) && !defined(_V17_FULL_MBUF_H_)
_Static_assert(REDWOOD_CSUM_DID_IP == (uint32_t)MBUF_CSUM_DID_IP, "MBUF_CSUM_DID_IP mismatch");
_Static_assert(REDWOOD_CSUM_IP_GOOD == (uint32_t)MBUF_CSUM_IP_GOOD, "MBUF_CSUM_IP_GOOD mismatch");
_Static_assert(REDWOOD_CSUM_DID_DATA == (uint32_t)MBUF_CSUM_DID_DATA, "MBUF_CSUM_DID_DATA mismatch");
_Static_assert(REDWOOD_CSUM_PSEUDO_HDR == (uint32_t)MBUF_CSUM_PSEUDO_HDR, "MBUF_CSUM_PSEUDO_HDR mismatch");
#endif

static LCK_GRP_DECLARE(net_lck_grp, "redwood-net");
static LCK_MTX_DECLARE(net_tx_lock, &net_lck_grp);
static LCK_MTX_DECLARE(net_rx_batch_lock, &net_lck_grp);
static const struct redwood_net_link *net_link;
static bool net_link_up;
static bool net_if_up;
static ifnet_t net_ifp;
static mbuf_t net_rx_batch_head, net_rx_batch_tail;
static uint32_t net_rx_batch_pkts, net_rx_batch_bytes;
#define REDWOOD_NET_RX_BATCH_MAX 64u
/* Wave-60b runtime HW checksum offload mode: 0=off, 1=RX HW csum, 2=RX+TX HW csum (default, live-verified 0 bad csum). */
static volatile uint32_t net_csum_offload_mode = 2u;
static uint64_t net_rx_csum_hw_ok, net_rx_csum_sw_fb, net_tx_csum_hw_req;

static uint32_t
net_tx_offload_mask(uint32_t mode)
{
#if !defined(_STUB_KPI_MBUF_NET_H_) && !defined(_V17_FULL_MBUF_H_)
	if (mode >= 2u && net_link != NULL && net_link->wireless) {
		return IFNET_CSUM_IP | IFNET_CSUM_TCP | IFNET_CSUM_UDP |
		    IFNET_CSUM_TCPIPV6 | IFNET_CSUM_UDPIPV6;
	}
#else
	(void)mode;
#endif
	return 0u;
}

void
redwood_net_set_csum_offload(uint32_t mode)
{
	if (mode > 2u) {
		mode = 2u;
	}
	__atomic_store_n(&net_csum_offload_mode, mode, __ATOMIC_RELEASE);
	if (net_ifp != NULL) {
		ifnet_set_offload(net_ifp, net_tx_offload_mask(mode));
	}
}

uint32_t
redwood_net_get_csum_offload(void)
{
	return __atomic_load_n(&net_csum_offload_mode, __ATOMIC_ACQUIRE);
}

void
redwood_net_get_csum_stats(uint64_t *rx_hw_ok, uint64_t *rx_sw_fb, uint64_t *tx_hw_req)
{
	if (rx_hw_ok != NULL) {
		*rx_hw_ok = __atomic_load_n(&net_rx_csum_hw_ok, __ATOMIC_RELAXED);
	}
	if (rx_sw_fb != NULL) {
		*rx_sw_fb = __atomic_load_n(&net_rx_csum_sw_fb, __ATOMIC_RELAXED);
	}
	if (tx_hw_req != NULL) {
		*tx_hw_req = __atomic_load_n(&net_tx_csum_hw_req, __ATOMIC_RELAXED);
	}
}

/* What has gone through: said once a minute while anything moves. */
static struct {
	uint64_t sent, received, sent_bytes, received_bytes, dropped_out, dropped_in;
} net_count;

/*
 * Boot-arg net_trace=N: a line in the log for each of the first N frames, either way.
 * Boot-arg net_names=1: a line for every name asked of a DNS server and for every TCP connection
 * begun from here -- which is how to see what a system that has just been given a network does
 * with it (up to NAMES_MAX lines).
 */
#define NAMES_MAX       3000
static uint32_t net_trace, net_names;

static void
trace_frame(const char *way, const uint8_t *frame, size_t length, size_t whole)
{
	static uint32_t said, names;
	const uint8_t *end = frame + length, *ip = frame + ETHER_HDR_LEN, *l4;
	uint16_t type;
	bool ports;

	if (length < ETHER_HDR_LEN + 28 || (said >= net_trace && (!net_names || names >= NAMES_MAX))) {
		return;
	}
	type = (uint16_t)(frame[12] << 8 | frame[13]);
	l4 = ip + 4 * (ip[0] & 0xf);
	ports = type == ETHERTYPE_IP && (ip[9] == IPPROTO_TCP || ip[9] == IPPROTO_UDP) && l4 + 4 <= end;
	if (net_names && names < NAMES_MAX && ports && way[0] == 'o') {
		if (ip[9] == IPPROTO_UDP && (l4[2] << 8 | l4[3]) == 53 && l4 + 8 + 12 < end) {
			char name[128];
			const uint8_t *label = l4 + 8 + 12;
			size_t n = 0;

			/* the question: lengths and labels, up to a zero */
			while (label < end && *label != 0 && *label < 64 && label + 1 + *label < end && n + *label + 2 < sizeof(name)) {
				memcpy(name + n, label + 1, *label);
				n += *label;
				name[n++] = '.';
				label += 1 + *label;
			}
			name[n ? n - 1 : 0] = 0;
			names++;
			printf("net: asks for the name %s (type %u)\n", name, label + 2 < end ? label[1] << 8 | label[2] : 0);
		} else if (ip[9] == IPPROTO_TCP && l4 + 14 <= end && (l4[13] & 0x12) == 0x02) {
			names++;
			printf("net: connects to %u.%u.%u.%u port %u\n", ip[16], ip[17], ip[18], ip[19], l4[2] << 8 | l4[3]);
		}
	}
	if (said >= net_trace) {
		return;
	}
	said++;
	if (type == ETHERTYPE_IP) {
		printf("net: %s %zu bytes: IPv4 %s %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u%s\n", way, whole, ip[9] == IPPROTO_TCP ? "TCP" :
		    ip[9] == IPPROTO_UDP ? "UDP" : ip[9] == IPPROTO_ICMP ? "ICMP" : "protocol?", ip[12], ip[13], ip[14], ip[15],
		    ports ? l4[0] << 8 | l4[1] : 0, ip[16], ip[17], ip[18], ip[19], ports ? l4[2] << 8 | l4[3] : 0,
		    ip[9] == IPPROTO_TCP && ports && l4 + 14 <= end ? (l4[13] & 2 ? " SYN" : l4[13] & 1 ? " FIN" : l4[13] & 4 ? " RST" : "") : "");
	} else {
		printf("net: %s %zu bytes: %s (type %#x) to %02x:%02x:%02x:%02x:%02x:%02x\n", way, whole, type == ETHERTYPE_ARP ? "ARP" :
		    type == ETHERTYPE_IPV6 ? "IPv6" : "?", type, frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]);
	}
}

/* ... of a frame on its way out: the start of it is enough */
static void
trace_packet(mbuf_t packet, size_t length)
{
	uint8_t start[192];
	size_t have = length < sizeof(start) ? length : sizeof(start);

	if ((net_trace || net_names) && mbuf_copydata(packet, 0, have, start) == 0) {
		trace_frame("out", start, have, length);
	}
}

/* ---- the interface -------------------------------------------------------------------------------- */

/* The stack has a frame to send (a chain of mbufs that starts with the Ethernet header). */
static errno_t
net_output(ifnet_t ifp, mbuf_t packet)
{
	size_t length = mbuf_pkthdr_len(packet);
	bool sent = false;

	if (length <= REDWOOD_NET_FRAME_MAX && __atomic_load_n(&net_link_up, __ATOMIC_ACQUIRE)) {
		bpf_tap_out(ifp, DLT_EN10MB, packet, NULL, 0);
		trace_packet(packet, length);
		if (net_link->wireless) {
#if !defined(_STUB_KPI_MBUF_NET_H_) && !defined(_V17_FULL_MBUF_H_)
			mbuf_csum_request_flags_t csum_req = 0;
			if (__atomic_load_n(&net_csum_offload_mode, __ATOMIC_RELAXED) >= 2u &&
			    mbuf_get_csum_requested(packet, &csum_req, NULL) == 0 && csum_req != 0) {
				__atomic_fetch_add(&net_tx_csum_hw_req, 1ULL, __ATOMIC_RELAXED);
			}
#endif
			/* Wave-17: wireless link_transmit() is thread-safe & lock-free on single-mbuf TX;
			 * bypass net_tx_lock so TX backpressure yields never head-of-line block TCP ACKs/DNS/EAPOL. */
			sent = net_link->transmit(packet, length);
		} else {
			lck_mtx_lock(&net_tx_lock);
			sent = net_link->transmit(packet, length);
			lck_mtx_unlock(&net_tx_lock);
		}
	}
	if (sent) {
		__atomic_fetch_add(&net_count.sent, 1ULL, __ATOMIC_RELAXED);
		__atomic_fetch_add(&net_count.sent_bytes, (uint64_t)length, __ATOMIC_RELAXED);
		ifnet_stat_increment_out(ifp, 1, (uint32_t)length, 0);
	} else {
		__atomic_fetch_add(&net_count.dropped_out, 1ULL, __ATOMIC_RELAXED);
		ifnet_stat_increment_out(ifp, 0, 0, 1);
	}
	mbuf_freem(packet);
	return 0;
}

/* Build an Ethernet RX mbuf ready for ifnet_input(). */
static mbuf_t
net_build_rx_mbuf(const uint8_t *frame, size_t length, bool hw_csum_ok)
{
	unsigned int chunks = 1;
	mbuf_t packet = NULL;
	char *header;
	uint32_t csum_flags = 0u, csum_val = 0u;
	bool csum_en = __atomic_load_n(&net_csum_offload_mode, __ATOMIC_RELAXED) >= 1u;

	trace_frame("in ", frame, length, length);
	if (net_ifp == NULL || length < ETHER_HDR_LEN || length > REDWOOD_NET_FRAME_MAX ||
	    mbuf_allocpacket(MBUF_DONTWAIT, length, &chunks, &packet) != 0) {
		__atomic_fetch_add(&net_count.dropped_in, 1ULL, __ATOMIC_RELAXED);
		return NULL;
	}
#if !defined(_STUB_KPI_MBUF_NET_H_)
	/* Wave-17 contiguous single-cluster RX fast-path: direct memcpy + 2-byte IP alignment, 0 mbuf_copyback(). */
	if (mbuf_next(packet) == NULL && mbuf_maxlen(packet) >= length) {
		size_t pad = redwood_net_rx_align_pad(mbuf_maxlen(packet), length);

		header = (char *)mbuf_datastart(packet) + pad;
		memcpy(header, frame, length);
		mbuf_pkthdr_setrcvif(packet, net_ifp);
		mbuf_pkthdr_setheader(packet, header);
		mbuf_pkthdr_setlen(packet, length - ETHER_HDR_LEN);
		if (mbuf_setdata(packet, header + ETHER_HDR_LEN, length - ETHER_HDR_LEN) != 0) {
			mbuf_freem(packet);
			__atomic_fetch_add(&net_count.dropped_in, 1ULL, __ATOMIC_RELAXED);
			return NULL;
		}
		if (redwood_net_classify_rx_csum((const uint8_t *)header, length, hw_csum_ok, csum_en,
		    &csum_flags, &csum_val)) {
#if !defined(_V17_FULL_MBUF_H_)
			(void)mbuf_set_csum_performed(packet, (mbuf_csum_performed_flags_t)csum_flags, csum_val);
#endif
			__atomic_fetch_add(&net_rx_csum_hw_ok, 1ULL, __ATOMIC_RELAXED);
		} else {
			__atomic_fetch_add(&net_rx_csum_sw_fb, 1ULL, __ATOMIC_RELAXED);
		}
		mbuf_setnextpkt(packet, NULL);
		bpf_tap_in(net_ifp, DLT_EN10MB, packet, header, ETHER_HDR_LEN);
		__atomic_fetch_add(&net_count.received, 1ULL, __ATOMIC_RELAXED);
		__atomic_fetch_add(&net_count.received_bytes, (uint64_t)length, __ATOMIC_RELAXED);
		return packet;
	}
#endif
	if (mbuf_copyback(packet, 0, length, frame, MBUF_DONTWAIT) != 0) {
		mbuf_freem(packet);
		__atomic_fetch_add(&net_count.dropped_in, 1ULL, __ATOMIC_RELAXED);
		return NULL;
	}
	/* as every Ethernet driver hands a frame up: the header noted and stepped over */
	header = mbuf_data(packet);
	mbuf_pkthdr_setrcvif(packet, net_ifp);
	mbuf_pkthdr_setheader(packet, header);
	mbuf_pkthdr_adjustlen(packet, -ETHER_HDR_LEN);
	mbuf_setdata(packet, header + ETHER_HDR_LEN, length - ETHER_HDR_LEN);
	if (redwood_net_classify_rx_csum(frame, length, hw_csum_ok, csum_en, &csum_flags, &csum_val)) {
#if !defined(_STUB_KPI_MBUF_NET_H_) && !defined(_V17_FULL_MBUF_H_)
		(void)mbuf_set_csum_performed(packet, (mbuf_csum_performed_flags_t)csum_flags, csum_val);
#endif
		__atomic_fetch_add(&net_rx_csum_hw_ok, 1ULL, __ATOMIC_RELAXED);
	} else {
		__atomic_fetch_add(&net_rx_csum_sw_fb, 1ULL, __ATOMIC_RELAXED);
	}
	mbuf_setnextpkt(packet, NULL);
	bpf_tap_in(net_ifp, DLT_EN10MB, packet, header, ETHER_HDR_LEN);
	__atomic_fetch_add(&net_count.received, 1ULL, __ATOMIC_RELAXED);
	__atomic_fetch_add(&net_count.received_bytes, (uint64_t)length, __ATOMIC_RELAXED);
	return packet;
}

static void
net_free_rx_chain(mbuf_t head)
{
	while (head != NULL) {
		mbuf_t next = mbuf_nextpkt(head);
		mbuf_setnextpkt(head, NULL);
		mbuf_freem(head);
		head = next;
	}
}

/* A frame has arrived. */
void
redwood_net_input(const uint8_t *frame, size_t length)
{
	struct ifnet_stat_increment_param stats = { .packets_in = 1, .bytes_in = (uint32_t)length };
	mbuf_t packet = net_build_rx_mbuf(frame, length, false);

	if (packet != NULL) {
		ifnet_input(net_ifp, packet, &stats);
	}
}

void
redwood_net_input_flush(void)
{
	mbuf_t head;
	struct ifnet_stat_increment_param stats;

	lck_mtx_lock(&net_rx_batch_lock);
	head = net_rx_batch_head;
	if (head == NULL) {
		lck_mtx_unlock(&net_rx_batch_lock);
		return;
	}
	bzero(&stats, sizeof(stats));
	stats.packets_in = net_rx_batch_pkts;
	stats.bytes_in = net_rx_batch_bytes;
	net_rx_batch_head = NULL;
	net_rx_batch_tail = NULL;
	net_rx_batch_pkts = 0;
	net_rx_batch_bytes = 0;
	lck_mtx_unlock(&net_rx_batch_lock);

	if (net_ifp != NULL) {
		ifnet_input(net_ifp, head, &stats);
	} else {
		net_free_rx_chain(head);
	}
}

void
redwood_net_input_queue_csum(const uint8_t *frame, size_t length, bool hw_csum_ok)
{
	mbuf_t packet = net_build_rx_mbuf(frame, length, hw_csum_ok);
	mbuf_t flush_head = NULL;
	struct ifnet_stat_increment_param stats;

	if (packet == NULL) {
		return;
	}
	lck_mtx_lock(&net_rx_batch_lock);
	if (net_rx_batch_tail != NULL) {
		mbuf_setnextpkt(net_rx_batch_tail, packet);
	} else {
		net_rx_batch_head = packet;
	}
	net_rx_batch_tail = packet;
	net_rx_batch_pkts++;
	net_rx_batch_bytes += (uint32_t)length;
	if (net_rx_batch_pkts >= REDWOOD_NET_RX_BATCH_MAX) {
		flush_head = net_rx_batch_head;
		bzero(&stats, sizeof(stats));
		stats.packets_in = net_rx_batch_pkts;
		stats.bytes_in = net_rx_batch_bytes;
		net_rx_batch_head = NULL;
		net_rx_batch_tail = NULL;
		net_rx_batch_pkts = 0;
		net_rx_batch_bytes = 0;
	}
	lck_mtx_unlock(&net_rx_batch_lock);

	if (flush_head != NULL) {
		if (net_ifp != NULL) {
			ifnet_input(net_ifp, flush_head, &stats);
		} else {
			net_free_rx_chain(flush_head);
		}
	}
}

void
redwood_net_input_queue(const uint8_t *frame, size_t length)
{
	redwood_net_input_queue_csum(frame, length, false);
}

static unsigned net_ioctls_said;

static errno_t
net_ioctl(ifnet_t ifp, u_long command, void *data)
{
	/* (a radio says it is one here too: IO80211.framework lists the interfaces whose media is 802.11) */
	const int media[] = { (net_link->wireless ? IFM_IEEE80211 : IFM_ETHER) | IFM_AUTO };
	struct ifreq *request = data;
	struct ifmediareq *media_request = data;
	user_addr_t list;
	errno_t error = 0;

	if (redwood_net_should_log_ioctl(net_link->wireless, net_wifi_verbose(),
	    __atomic_load_n(&net_ioctls_said, __ATOMIC_RELAXED))) {
		char who[32] = "?";

		/* (while iOS's Wi-Fi side is being got to talk to this: who asks the interface what) */
		proc_selfname(who, sizeof(who));
		if (strcmp(who, "configd") != 0) {
			unsigned prev = __atomic_fetch_add(&net_ioctls_said, 1u, __ATOMIC_RELAXED);
			if (prev < 80u) {
				printf("net: en0 is asked %#lx by %s\n", command, who);
			}
		}
	}
	switch (command) {
	case SIOCSIFADDR:
		ifnet_set_flags(ifp, IFF_UP, IFF_UP);
		if (net_link->wireless && !net_if_up) {
			net_if_up = true;
			redwood_sta_if_flags(true);
		}
		break;
	case SIOCSIFFLAGS: {
		bool is_up = (ifnet_flags(ifp) & IFF_UP) != 0;

		/* running whenever it is up: notify the station boundary when wireless IFF_UP toggles */
		ifnet_set_flags(ifp, is_up ? IFF_RUNNING : 0, IFF_RUNNING);
		if (net_link->wireless && is_up != net_if_up) {
			printf("net: en0 IFF_UP %d -> %d\n", net_if_up ? 1 : 0, is_up ? 1 : 0);
			net_if_up = is_up;
			redwood_sta_if_flags(is_up);
		}
		break;
	}
	case SIOCGIFMEDIA32:
	case SIOCGIFMEDIA64:
		/* what configd asks to learn whether the cable is in */
		list = command == SIOCGIFMEDIA64 ? ((struct ifmediareq64 *)media_request)->ifmu_ulist :
		    CAST_USER_ADDR_T(((struct ifmediareq32 *)media_request)->ifmu_ulist);
		media_request->ifm_active = media_request->ifm_current = media[0];
		media_request->ifm_mask = 0;
		media_request->ifm_status = IFM_AVALID | (net_link_up ? IFM_ACTIVE : 0);
		if (list != USER_ADDR_NULL && media_request->ifm_count > 0) {
			error = copyout(media, list, sizeof(media));
		}
		media_request->ifm_count = 1;
		break;
	case SIOCGIFDEVMTU:
		request->ifr_devmtu.ifdm_current = ifnet_mtu(ifp);
		request->ifr_devmtu.ifdm_max = ETHERMTU;
		request->ifr_devmtu.ifdm_min = IF_MINMTU;
		break;
	case SIOCSIFMTU:
		error = request->ifr_mtu > ETHERMTU || request->ifr_mtu < IF_MINMTU ? EINVAL : ifnet_set_mtu(ifp, request->ifr_mtu);
		break;
	case SIOCADDMULTI:
	case SIOCDELMULTI:
		break;                          /* the link hands us everything anyway */
	default:
		/* what iOS's Wi-Fi side asks of a radio's interface: bsd/dev/redwood_apple80211.c */
		error = net_link->wireless ? redwood_apple80211_ioctl(command, data) : EOPNOTSUPP;
		break;
	}
	return error;
}

/* Tell whoever listens for kernel events (configd does) that the link is up, or down. */
static void
net_link_event(ifnet_t ifp, uint32_t code)
{
	_Alignas(struct kern_event_msg) char message[sizeof(struct kern_event_msg) + sizeof(struct net_event_data)] = { 0 };
	struct kern_event_msg *header = (struct kern_event_msg *)message;
	struct net_event_data *about = (struct net_event_data *)(header + 1);

	header->total_size = sizeof(message);
	header->vendor_code = KEV_VENDOR_APPLE;
	header->kev_class = KEV_NETWORK_CLASS;
	header->kev_subclass = KEV_DL_SUBCLASS;
	header->event_code = code;
	about->if_family = ifnet_family(ifp);
	about->if_unit = ifnet_unit(ifp);
	strlcpy(about->if_name, ifnet_name(ifp), IFNAMSIZ);
	ifnet_event(ifp, header);
}

void
redwood_net_link_state(bool up)
{
	if (net_ifp == NULL || up == net_link_up) {
		return;
	}
	if (!up) {
		redwood_net_input_flush();
	}
	__atomic_store_n(&net_link_up, up, __ATOMIC_RELEASE);
	printf("net: the link (%s) is %s\n", net_link->name, up ? "up" : "down");
	net_link_event(net_ifp, up ? KEV_DL_LINK_ON : KEV_DL_LINK_OFF);
}

/* The interface's own thread: for a link that wants to be asked, and for the minute's line in the log. */
static void
net_thread(__unused void *parameter, __unused wait_result_t result)
{
	uint64_t said = 0, dropped_said = 0, total, dropped;
	unsigned quiet = 0;

	for (unsigned tick = 1;; tick++) {
		if (net_link->poll == NULL) {
			delay_for_interval(10000, NSEC_PER_MSEC);
			dropped = net_count.dropped_out + net_count.dropped_in;
			total = net_count.sent + net_count.received + dropped;
			if (tick % 6 == 0 && total != said) {
				if (redwood_net_should_log_periodic_stats(net_wifi_verbose(),
				    total, said, dropped, dropped_said)) {
					said = total;
					dropped_said = dropped;
					printf("net: so far %llu frames sent (%llu bytes), %llu received (%llu bytes); dropped: %llu out, %llu in\n",
					    net_count.sent, net_count.sent_bytes, net_count.received, net_count.received_bytes,
					    net_count.dropped_out, net_count.dropped_in);
				}
			}
			continue;
		}
		quiet = net_link->poll() ? 0 : quiet + 1;
		/* about once a minute, if drops increased or verbose is enabled */
		dropped = net_count.dropped_out + net_count.dropped_in;
		total = net_count.sent + net_count.received + dropped;
		if (tick % 8192 == 0 && total != said) {
			if (redwood_net_should_log_periodic_stats(net_wifi_verbose(),
			    total, said, dropped, dropped_said)) {
				said = total;
				dropped_said = dropped;
				printf("net: so far %llu frames sent (%llu bytes), %llu received (%llu bytes); dropped: %llu out, %llu in\n",
				    net_count.sent, net_count.sent_bytes, net_count.received, net_count.received_bytes,
				    net_count.dropped_out, net_count.dropped_in);
			}
		}
		delay_for_interval(quiet < 100 ? 2 : 10, NSEC_PER_MSEC);
	}
}

bool
redwood_net_attach(const struct redwood_net_link *link)
{
	struct ifnet_init_eparams init = {
		.ver = IFNET_INIT_CURRENT_VERSION,
		.len = sizeof(init),
		/*
		 * The simple model: every frame straight to net_output(). And no Skywalk "nexus" made for
		 * the interface by itself: sockets are all that is asked of it so far.
		 */
		.flags = IFNET_INIT_LEGACY | IFNET_INIT_NX_NOAUTO,
		.uniqueid = "redwood-en0",
		.uniqueid_len = 11,
		.name = "en",
		.unit = 0,
		.family = IFNET_FAMILY_ETHERNET,
		.subfamily = link->wireless ? IFNET_SUBFAMILY_WIFI : IFNET_SUBFAMILY_ANY,
		.type = IFT_ETHER,
		.output = net_output,
		.demux = ether_demux,
		.add_proto = ether_add_proto,
		.del_proto = ether_del_proto,
		.check_multi = ether_check_multi,
		.framer_extended = ether_frameout_extended,
		.ioctl = net_ioctl,
		.broadcast_addr = etherbroadcastaddr,
		.broadcast_len = ETHER_ADDR_LEN,
	};
	const uint8_t *address = link->address;
	ifnet_t ifp = NULL;
	thread_t thread;
	errno_t error;

	if (net_link != NULL) {
		printf("net: en0 is on %s already; %s is not attached\n", net_link->name, link->name);
		return false;
	}
	net_link = link;
	net_link_up = link->up;
	net_if_up = false;
	error = ifnet_allocate_extended(&init, &ifp);
	if (error != 0) {
		printf("net: the interface cannot be made: error %d\n", error);
		net_link = NULL;
		return false;
	}
	ifnet_set_capabilities_enabled(ifp, 0, -1);
	ifnet_set_addrlen(ifp, ETHER_ADDR_LEN);
	ifnet_set_baudrate(ifp, link->wireless ? 866ULL * 1000 * 1000 : 100ULL * 1000 * 1000);
	ifnet_set_mtu(ifp, ETHERMTU);
	ifnet_set_flags(ifp, IFF_BROADCAST | IFF_MULTICAST | IFF_SIMPLEX, 0xffff);
	ifnet_set_hdrlen(ifp, ETHER_HDR_LEN);
	ifnet_set_offload(ifp, net_tx_offload_mask(__atomic_load_n(&net_csum_offload_mode, __ATOMIC_ACQUIRE)));
	error = ifnet_attach(ifp, NULL);
	if (error != 0) {
		printf("net: the interface cannot be attached: error %d\n", error);
		ifnet_release(ifp);
		net_link = NULL;
		return false;
	}
	ifnet_set_lladdr(ifp, address, ETHER_ADDR_LEN);
	bpfattach(ifp, DLT_EN10MB, ETHER_HDR_LEN);
	net_ifp = ifp;
	if (net_link_up) {
		net_link_event(ifp, KEV_DL_LINK_ON);
	}
	if (link->wireless) {
		/* (a radio's address is the phone's own: not for the log; and iOS's Wi-Fi side finds the interface by a service) */
		printf("net: en0 attached on %s (a radio), link %s\n", link->name, net_link_up ? "up" : "down");
		RedwoodWLANStart("en0", address);
	} else {
		printf("net: en0 attached on %s, address %02x:%02x:%02x:%02x:%02x:%02x, link %s\n", link->name, address[0],
		    address[1], address[2], address[3], address[4], address[5], net_link_up ? "up" : "down");
	}
	if (kernel_thread_start(net_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
	return true;
}

void
redwood_net_init(void)
{
	PE_parse_boot_argn("net_trace", &net_trace, sizeof(net_trace));
	PE_parse_boot_argn("net_names", &net_names, sizeof(net_names));
	redwood_virtio_net_init();
}
