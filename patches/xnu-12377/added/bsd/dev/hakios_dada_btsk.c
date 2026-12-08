/*
 * dada / nx789j: the Skywalk side of iOS 26's Bluetooth UART, com.apple.uart.sk.bluetooth.
 *
 * bluetoothd's serial driver ("POSIX", transport H4) connects the kernel control of that name
 * (redwood_bt.c Stage 3 or legacy hakios_dada_wifi.c bt_kctl_*), sets the line through socket
 * options, reads a 16-byte nexus UUID from option 0x40105412 and opens a Skywalk channel on it
 * (os_channel_create): the H4 stream then goes through that channel's rings. This is that nexus:
 * a kernel pipe (like bsd/skywalk/nexus/kpipe/nx_kpipe_loopback.c) whose TX ring empties into the
 * chip's UART and whose RX ring fills from what the chip said.
 */
#ifndef HAKIOS_BTSK_HOST_TEST
#include <skywalk/os_skywalk_private.h>
#include <skywalk/nexus/kpipe/nx_kernel_pipe.h>
#else
#include "btsk_host_shim.h"
#endif

#define BTSK_MAX_H4_FRAME       2060u /* Aligned with REDWOOD_BT_H4_MAX_FRAME (A2DP 3-DH5 / HID ACL) */

extern void hakios_bt_put(const uint8_t *p, uint32_t n);     /* legacy dadabt=4 (hakios_dada_wifi.c) */
extern uint32_t hakios_bt_take(uint8_t *p, uint32_t most);   /* legacy dadabt=4 */
extern bool redwood_bt_sk_active(void);                      /* Stage 3 NX789J (redwood_bt.c) */
extern void redwood_bt_sk_put(const uint8_t *p, uint32_t n);
extern uint32_t redwood_bt_sk_take(uint8_t *p, uint32_t most);

void hakios_btsk_start(void);
bool hakios_btsk_uuid(uint8_t uuid[16]);
void hakios_btsk_kick(void);
uint32_t hakios_btsk_rx_slot_cap(uint64_t bufsz);

static uuid_t btsk_dom_uuid, btsk_prov_uuid, btsk_nx_uuid;
static nexus_controller_t btsk_ncd;
static kern_pbufpool_t btsk_rx_pp;
static kern_channel_ring_t btsk_txring, btsk_rxring;
static uint64_t btsk_bufsz;
static volatile int btsk_up;
static volatile uint32_t btsk_kick_inflight;
static volatile uint32_t btsk_kick_missed;
static volatile uint64_t btsk_conn_gen;
static volatile uint32_t btsk_rx_alloc_fail;
static volatile uint32_t btsk_rx_attach_fail;
static uint32_t btsk_said;

#define SAY(...) do { if (btsk_said++ < 12) printf("btsk: " __VA_ARGS__); } while (0)

static inline void
btsk_cpu_relax(void)
{
#if defined(__aarch64__) || defined(__arm64__)
	__asm__ volatile("yield" ::: "memory");
#elif defined(__x86_64__)
	__asm__ volatile("pause" ::: "memory");
#else
	__asm__ volatile("" ::: "memory");
#endif
}

/*
 * Wave 18: Dekker-ordered drain barrier between hakios_btsk_kick() and
 * btsk_pre_disconnect() / btsk_ring_fini(), eliminating UAF on rapid H4BC OFF<->ON
 * toggles where a concurrent RX thread could call kern_channel_notify() on a ring
 * being torn down by Skywalk.
 */
static void
btsk_drain_kicks_bounded(void)
{
	for (uint32_t spin = 0; spin < 100000u; spin++) {
		if (__atomic_load_n(&btsk_kick_inflight, __ATOMIC_ACQUIRE) == 0u) {
			break;
		}
		btsk_cpu_relax();
	}
}

uint32_t
hakios_btsk_rx_slot_cap(uint64_t bufsz)
{
	if (bufsz == 0) {
		return 0;
	}
	return (uint32_t)(bufsz < (uint64_t)BTSK_MAX_H4_FRAME ? bufsz : (uint64_t)BTSK_MAX_H4_FRAME);
}

static errno_t
btsk_dom_init(kern_nexus_domain_provider_t domprov __unused)
{
	return 0;
}

static void
btsk_dom_fini(kern_nexus_domain_provider_t domprov __unused)
{
}

static errno_t
btsk_pre_connect(kern_nexus_provider_t nxprov __unused, proc_t p __unused, kern_nexus_t nexus,
    nexus_port_t port, kern_channel_t channel __unused, void **ch_ctx)
{
	kern_pbufpool_t tx_pp = NULL, rx_pp = NULL;
	errno_t error = kern_nexus_get_pbufpool(nexus, &tx_pp, &rx_pp);

	if (error == 0) {
		uint64_t gen = __atomic_add_fetch(&btsk_conn_gen, 1u, __ATOMIC_ACQ_REL);
		__atomic_store_n(&btsk_kick_missed, 0u, __ATOMIC_RELEASE);
		__atomic_store_n(&btsk_rx_pp, rx_pp, __ATOMIC_RELEASE);
		*ch_ctx = (void *)(uintptr_t)gen;
	} else {
		*ch_ctx = NULL;
	}
	SAY("bluetoothd opens a channel (port %u): pools %d\n", port, error);
	return error;
}

static errno_t
btsk_connected(kern_nexus_provider_t nxprov __unused, kern_nexus_t nexus __unused, kern_channel_t channel __unused)
{
	__atomic_store_n(&btsk_up, 1, __ATOMIC_SEQ_CST);
	/* Wave-20: replay any RX kick that arrived during pre_connect -> connected reconnect window */
	if (__atomic_exchange_n(&btsk_kick_missed, 0u, __ATOMIC_ACQ_REL) != 0u) {
		hakios_btsk_kick();
	}
	SAY("the channel is connected: the H4 stream runs through it\n");
	return 0;
}

static void
btsk_pre_disconnect(kern_nexus_provider_t nxprov __unused, kern_nexus_t nexus __unused, kern_channel_t channel)
{
	uint64_t gen = channel != NULL ? (uint64_t)(uintptr_t)kern_channel_get_context(channel) : 0u;

	if (gen == 0u || gen == __atomic_load_n(&btsk_conn_gen, __ATOMIC_ACQUIRE)) {
		__atomic_store_n(&btsk_up, 0, __ATOMIC_SEQ_CST);
		btsk_drain_kicks_bounded();
	}
}

static void
btsk_disconnected(kern_nexus_provider_t nxprov __unused, kern_nexus_t nexus __unused, kern_channel_t channel)
{
	uint64_t gen = channel != NULL ? (uint64_t)(uintptr_t)kern_channel_get_context(channel) : 0u;

	if (gen == 0u || gen == __atomic_load_n(&btsk_conn_gen, __ATOMIC_ACQUIRE)) {
		__atomic_store_n(&btsk_up, 0, __ATOMIC_SEQ_CST);
		btsk_drain_kicks_bounded();
		__atomic_store_n(&btsk_rx_pp, NULL, __ATOMIC_RELEASE);
	}
	SAY("the channel is closed\n");
}

static errno_t
btsk_ring_init(kern_nexus_provider_t nxprov __unused, kern_nexus_t nexus __unused, kern_channel_t channel __unused,
    kern_channel_ring_t ring, boolean_t is_tx_ring, void **ring_ctx)
{
	if (is_tx_ring) {
		__atomic_store_n(&btsk_txring, ring, __ATOMIC_RELEASE);
	} else {
		__atomic_store_n(&btsk_rxring, ring, __ATOMIC_RELEASE);
	}
	*ring_ctx = NULL;
	return 0;
}

static void
btsk_ring_fini(kern_nexus_provider_t nxprov __unused, kern_nexus_t nexus __unused, kern_channel_ring_t ring)
{
	if (ring == __atomic_load_n(&btsk_txring, __ATOMIC_ACQUIRE)) {
		__atomic_store_n(&btsk_txring, NULL, __ATOMIC_RELEASE);
	} else if (ring == __atomic_load_n(&btsk_rxring, __ATOMIC_ACQUIRE)) {
		__atomic_store_n(&btsk_rxring, NULL, __ATOMIC_SEQ_CST);
		btsk_drain_kicks_bounded();
	}
}

static errno_t
btsk_slot_init(kern_nexus_provider_t nxprov __unused, kern_nexus_t nexus __unused, kern_channel_ring_t ring __unused,
    channel_slot_t slot __unused, uint32_t slot_id __unused, struct kern_slot_prop **slot_prop_addr, void **pslot_ctx)
{
	*slot_prop_addr = NULL;
	*pslot_ctx = NULL;
	return 0;
}

static void
btsk_slot_fini(kern_nexus_provider_t nxprov __unused, kern_nexus_t nexus __unused, kern_channel_ring_t ring __unused,
    channel_slot_t slot __unused, uint32_t slot_id __unused)
{
}

/* bluetoothd sent: each TX slot's bytes to the chip, the slots handed back */
static errno_t
btsk_sync_tx(kern_nexus_provider_t nxprov __unused, kern_nexus_t nexus __unused, kern_channel_ring_t ring,
    uint32_t flags __unused)
{
	kern_channel_slot_t ts, last = NULL;
	bool use_redwood = redwood_bt_sk_active();

	for (ts = kern_channel_get_next_slot(ring, NULL, NULL); ts != NULL; ts = kern_channel_get_next_slot(ring, ts, NULL)) {
		kern_packet_t ph = kern_channel_slot_get_packet(ring, ts);
		kern_buflet_t buf = ph != 0 ? kern_packet_get_next_buflet(ph, NULL) : NULL;

		if (buf != NULL) {
			uint8_t *base = kern_buflet_get_data_address(buf);
			uint32_t len = kern_buflet_get_data_length(buf), off = kern_buflet_get_data_offset(buf);
			uint64_t bufsz = btsk_bufsz;

			if (base != NULL && len != 0 && (bufsz == 0 || ((uint64_t)off + (uint64_t)len) <= bufsz)) {
				if (use_redwood) {
					redwood_bt_sk_put(base + off, len);
				} else {
					hakios_bt_put(base + off, len);
				}
			}
		}
		last = ts;
	}
	if (last != NULL) {
		kern_channel_advance_slot(ring, last);
	}
	return 0;
}

/* bluetoothd reads: what the chip said, in fresh packets on the RX slots */
static errno_t
btsk_sync_rx(kern_nexus_provider_t nxprov __unused, kern_nexus_t nexus __unused, kern_channel_ring_t ring,
    uint32_t flags __unused)
{
	kern_channel_slot_t rs, last = NULL;
	bool use_redwood = redwood_bt_sk_active();
	kern_pbufpool_t rx_pp = __atomic_load_n(&btsk_rx_pp, __ATOMIC_ACQUIRE);
	uint32_t room = hakios_btsk_rx_slot_cap(btsk_bufsz);

	(void)kern_channel_reclaim(ring);
	if (rx_pp == NULL || room == 0 || !__atomic_load_n(&btsk_up, __ATOMIC_ACQUIRE)) {
		return 0;
	}
	for (rs = kern_channel_get_next_slot(ring, NULL, NULL); rs != NULL; rs = kern_channel_get_next_slot(ring, rs, NULL)) {
		kern_packet_t ph = 0;
		kern_buflet_t buf;
		uint8_t *base;
		uint32_t n;

		if (kern_pbufpool_alloc_nosleep(rx_pp, 1, &ph) != 0 || ph == 0) {
			__atomic_add_fetch(&btsk_rx_alloc_fail, 1u, __ATOMIC_RELAXED);
			break;
		}
		buf = kern_packet_get_next_buflet(ph, NULL);
		base = buf != NULL ? kern_buflet_get_data_address(buf) : NULL;
		if (base != NULL) {
			n = use_redwood ? redwood_bt_sk_take(base, room) : hakios_bt_take(base, room);
		} else {
			n = 0;
		}
		if (n == 0) {
			kern_pbufpool_free(rx_pp, ph);
			break;
		}
		(void)kern_buflet_set_data_offset(buf, 0);
		(void)kern_buflet_set_data_length(buf, (uint16_t)n);
		(void)kern_packet_finalize(ph);
		if (kern_channel_slot_attach_packet(ring, rs, ph) != 0) {
			__atomic_add_fetch(&btsk_rx_attach_fail, 1u, __ATOMIC_RELAXED);
			kern_pbufpool_free(rx_pp, ph);
			break;
		}
		last = rs;
	}
	if (last != NULL) {
		kern_channel_advance_slot(ring, last);
	}
	return 0;
}

/* the chip said something: wake bluetoothd's RX side (it syncs, btsk_sync_rx fills) */
void
hakios_btsk_kick(void)
{
	if (!__atomic_load_n(&btsk_up, __ATOMIC_ACQUIRE)) {
		__atomic_store_n(&btsk_kick_missed, 1u, __ATOMIC_SEQ_CST);
		if (!__atomic_load_n(&btsk_up, __ATOMIC_SEQ_CST)) {
			return;
		}
		__atomic_store_n(&btsk_kick_missed, 0u, __ATOMIC_RELEASE);
	}
	__atomic_add_fetch(&btsk_kick_inflight, 1u, __ATOMIC_SEQ_CST);
	if (__atomic_load_n(&btsk_up, __ATOMIC_SEQ_CST)) {
		kern_channel_ring_t ring = __atomic_load_n(&btsk_rxring, __ATOMIC_ACQUIRE);

		if (ring != NULL) {
			kern_channel_notify(ring, 0);
		}
	}
	__atomic_sub_fetch(&btsk_kick_inflight, 1u, __ATOMIC_RELEASE);
}

bool
hakios_btsk_uuid(uint8_t uuid[16])
{
	if (uuid_is_null(btsk_nx_uuid)) {
		return false;
	}
	memcpy(uuid, btsk_nx_uuid, 16);
	return true;
}

void
hakios_btsk_start(void)
{
	nexus_attr_t nxa = NULL;
	errno_t error;
	uuid_string_t text;

	struct kern_nexus_domain_provider_init dom_init = {
		.nxdpi_version = KERN_NEXUS_DOMAIN_PROVIDER_CURRENT_VERSION,
		.nxdpi_flags = 0,
		.nxdpi_init = btsk_dom_init,
		.nxdpi_fini = btsk_dom_fini,
	};
	struct kern_nexus_provider_init prov_init = {
		.nxpi_version = KERN_NEXUS_DOMAIN_PROVIDER_CURRENT_VERSION,
		.nxpi_flags = NXPIF_VIRTUAL_DEVICE,
		.nxpi_pre_connect = btsk_pre_connect,
		.nxpi_connected = btsk_connected,
		.nxpi_pre_disconnect = btsk_pre_disconnect,
		.nxpi_disconnected = btsk_disconnected,
		.nxpi_ring_init = btsk_ring_init,
		.nxpi_ring_fini = btsk_ring_fini,
		.nxpi_slot_init = btsk_slot_init,
		.nxpi_slot_fini = btsk_slot_fini,
		.nxpi_sync_tx = btsk_sync_tx,
		.nxpi_sync_rx = btsk_sync_rx,
		.nxpi_tx_doorbell = NULL,
	};
	struct kern_nexus_init nx_init = {
		.nxi_version = KERN_NEXUS_CURRENT_VERSION,
		.nxi_flags = 0,
		.nxi_tx_pbufpool = NULL,
		.nxi_rx_pbufpool = NULL,
	};

	if (!uuid_is_null(btsk_nx_uuid)) {
		return;
	}
	error = kern_nexus_register_domain_provider(NEXUS_TYPE_KERNEL_PIPE, (const uint8_t *)"com.apple.uart.sk.bluetooth",
	    &dom_init, sizeof(dom_init), &btsk_dom_uuid);
	if (error == 0) {
		error = kern_nexus_controller_create(&btsk_ncd);
	}
	if (error == 0) {
		error = kern_nexus_attr_create(&nxa);
	}
	if (error == 0) {
		error = kern_nexus_attr_set(nxa, NEXUS_ATTR_ANONYMOUS, 1);
	}
	if (error == 0) {
		error = kern_nexus_controller_register_provider(btsk_ncd, btsk_dom_uuid,
		    (const uint8_t *)"com.apple.nexus.uart.sk.bluetooth", &prov_init, sizeof(prov_init), nxa, &btsk_prov_uuid);
	}
	if (error == 0) {
		(void)kern_nexus_controller_read_provider_attr(btsk_ncd, btsk_prov_uuid, nxa);
		(void)kern_nexus_attr_get(nxa, NEXUS_ATTR_SLOT_BUF_SIZE, &btsk_bufsz);
		error = kern_nexus_controller_alloc_provider_instance(btsk_ncd, btsk_prov_uuid, NULL, NULL, &btsk_nx_uuid,
		    &nx_init);
	}
	if (nxa != NULL) {
		kern_nexus_attr_destroy(nxa);
	}
	uuid_unparse_upper(btsk_nx_uuid, text);
	printf("btsk: the Bluetooth UART's nexus: %s (error %d), buffers of %llu bytes\n", error == 0 ? text : "NONE", error,
	    (unsigned long long)btsk_bufsz);
}
