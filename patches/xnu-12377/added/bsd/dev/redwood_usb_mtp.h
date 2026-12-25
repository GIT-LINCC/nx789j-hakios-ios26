/* SPDX-License-Identifier: MIT */
/*
 * redwood_usb_mtp.h -- XNU /dev/redwood-mtp character device & read-only telemetry
 * for DWC3 4th-function USB Still Image / MTP 1.1 (IF 6, EPs 14/15/17).
 *
 * Design:
 *   - Shared UAPI ioctl ABI (included by both kernel redwood_usb_data.c and
 *     userspace userland/redwood_mtpd.c via RWMTP_USERSPACE=1).
 *   - Split RX/TX mutexes + 128 KiB bounce buffers + race-free atomic sequence waits.
 *   - Strictly 0 Hz idle wakeups: rwmtp_read() blocks indefinitely on rwmtp_wait_chan
 *     (no polling timer) until USB Bulk OUT data, USB Reset, Still Image Cancel (0x64),
 *     disconnect, or device close occurs.
 *   - Exact MTP container framing via RWMTP_IOC_TX_SYNC (waits for Bulk IN drain and
 *     optionally emits a trailing 0-byte ZLP so Data and Response containers are never
 *     coalesced and exact 512B multiples terminate cleanly on Windows WpdMtp.dll).
 *   - Strictly read-only sysctl hw.nx789j_usb_mtp_stats (CTLFLAG_RD | CTLFLAG_LOCKED).
 *   - Zero floating-point arithmetic (FP_ARITH=0), zero MMIO unmap calls, zero new boot-args.
 */
#ifndef _REDWOOD_USB_MTP_H_
#define _REDWOOD_USB_MTP_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(RWMTP_USERSPACE)
#include <sys/ioctl.h>
#elif !defined(RWMTP_HOST_TEST)
#include <sys/ioccom.h>
#endif

struct rwmtp_status {
	uint32_t enabled;
	uint32_t active;
	uint32_t max_packet;
	uint32_t generation;
	uint32_t cancel_seq;
	uint32_t cancel_txid;
	uint32_t rx_pending;
	uint32_t tx_free;
	uint32_t tx_pending;
	uint32_t tx_idle;
};

struct rwmtp_event_req {
	uint32_t len;
	uint8_t  data[28];
};

struct rwmtp_tx_sync_req {
	uint32_t send_zlp;
	uint32_t timeout_ms;
};

#if defined(RWMTP_USERSPACE) || !defined(RWMTP_HOST_TEST)
#define RWMTP_IOC_STATUS     _IOR('M', 1, struct rwmtp_status)
#define RWMTP_IOC_FLUSH      _IO('M', 2)
#define RWMTP_IOC_SEND_ZLP   _IO('M', 3)
#define RWMTP_IOC_TX_SYNC    _IOW('M', 4, struct rwmtp_tx_sync_req)
#define RWMTP_IOC_SEND_EVENT _IOW('M', 5, struct rwmtp_event_req)
#endif

#define RWMTP_BOUNCE_BYTES          131072u
#define RWMTP_WRITE_BACKPRESSURE_MS 10u
#define RWMTP_TX_SYNC_DEFAULT_MS    2000u
#define RWMTP_TX_SYNC_MAX_MS        10000u

/* ---- Pure Wave 18 /dev/redwood-mtp wait & telemetry helpers (host-testable, FP_ARITH=0) ---- */
static inline bool
rwmtp_read_should_skip_wait(uint32_t seq_now, uint32_t seq_before, size_t rx_pending,
                            int open_count, uint32_t gen_now, uint32_t gen_seen,
                            uint32_t cancel_now, uint32_t cancel_seen)
{
	return (seq_now != seq_before) || (rx_pending > 0u) || (open_count == 0) ||
	       (gen_now != gen_seen) || (cancel_now != cancel_seen);
}

static inline bool
rwmtp_write_should_skip_wait(uint32_t seq_now, uint32_t seq_before, size_t tx_free,
                             int active, int open_count, uint32_t gen_now, uint32_t gen_seen,
                             uint32_t cancel_now, uint32_t cancel_seen)
{
	return (seq_now != seq_before) || (tx_free > 0u) || (active == 0) || (open_count == 0) ||
	       (gen_now != gen_seen) || (cancel_now != cancel_seen);
}

static inline bool
rwmtp_tx_sync_should_skip_wait(uint32_t seq_now, uint32_t seq_before, int tx_idle,
                               int active, int open_count, uint32_t gen_now, uint32_t gen_seen,
                               uint32_t cancel_now, uint32_t cancel_seen)
{
	return (seq_now != seq_before) || (tx_idle != 0) || (active == 0) || (open_count == 0) ||
	       (gen_now != gen_seen) || (cancel_now != cancel_seen);
}

static inline uint32_t
rwmtp_clamp_sync_timeout_ms(uint32_t req_ms)
{
	if (req_ms == 0u) {
		return RWMTP_TX_SYNC_DEFAULT_MS;
	}
	if (req_ms > RWMTP_TX_SYNC_MAX_MS) {
		return RWMTP_TX_SYNC_MAX_MS;
	}
	return req_ms;
}

/* Wave-58: non-I/O metadata/event opens (e.g. launchd PathState O_EVTONLY, neither FREAD nor FWRITE)
 * must NEVER claim the exclusive MTP responder slot or trigger EBUSY crash-loops on redwood_mtpd. */
static inline bool
rwmtp_flags_need_exclusive(int flags, int rw_mask)
{
	return (flags & rw_mask) != 0;
}
/* ---- End pure Wave 18 /dev/redwood-mtp wait & telemetry helpers ---- */

#if !defined(RWMTP_HOST_TEST) && !defined(RWMTP_USERSPACE)

#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/qcom_usb_debug.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/uio.h>
#include <sys/vnode.h>

static LCK_GRP_DECLARE(rwmtp_lck_grp, "redwood-mtp");
static LCK_MTX_DECLARE(rwmtp_lock, &rwmtp_lck_grp);
static LCK_MTX_DECLARE(rwmtp_rx_lock, &rwmtp_lck_grp);
static LCK_MTX_DECLARE(rwmtp_tx_lock, &rwmtp_lck_grp);

static volatile int rwmtp_open_count;
static uint8_t rwmtp_rx_bounce[RWMTP_BOUNCE_BYTES];
static uint8_t rwmtp_tx_bounce[RWMTP_BOUNCE_BYTES];
static int rwmtp_wait_chan;
static volatile uint32_t rwmtp_io_seq;
static volatile uint32_t rwmtp_seen_gen;
static volatile uint32_t rwmtp_seen_cancel;

static void
rwmtp_on_io_wakeup(void)
{
	__atomic_add_fetch(&rwmtp_io_seq, 1u, __ATOMIC_RELEASE);
	thread_wakeup((event_t)&rwmtp_wait_chan);
}

static int
rwmtp_open(__unused dev_t dev, int flags, __unused int devtype, __unused struct proc *p)
{
	if (!rwmtp_flags_need_exclusive(flags, FREAD | FWRITE)) {
		return 0;
	}
	lck_mtx_lock(&rwmtp_lock);
	if (rwmtp_open_count > 0) {
		lck_mtx_unlock(&rwmtp_lock);
		return EBUSY;
	}
	__atomic_store_n(&rwmtp_seen_gen, qcom_usb_mtp_generation(), __ATOMIC_RELEASE);
	__atomic_store_n(&rwmtp_seen_cancel, qcom_usb_mtp_cancel_seq(), __ATOMIC_RELEASE);
	__atomic_store_n(&rwmtp_open_count, 1, __ATOMIC_RELEASE);
	/* Attach wakeup callback so QcomXnuUsbDebug flips GET_DEVICE_STATUS 0x2019 -> 0x2001 (OK)
	 * while preserving any valid cold-boot OpenSession/GetDeviceInfo already queued in RX ring. */
	qcom_usb_mtp_set_callbacks(rwmtp_on_io_wakeup, qcom_usb_wake_worker);
	lck_mtx_unlock(&rwmtp_lock);
	qcom_usb_wake_worker();
	return 0;
}

static int
rwmtp_close(__unused dev_t dev, int flags, __unused int devtype, __unused struct proc *p)
{
	if (!rwmtp_flags_need_exclusive(flags, FREAD | FWRITE)) {
		return 0;
	}
	lck_mtx_lock(&rwmtp_lock);
	__atomic_store_n(&rwmtp_open_count, 0, __ATOMIC_RELEASE);
	qcom_usb_mtp_set_callbacks(NULL, qcom_usb_wake_worker);
	lck_mtx_unlock(&rwmtp_lock);
	/* Guaranteed by XNU even on SIGKILL: discard any partial RX/TX container bytes left
	 * behind by a terminated responder instance so the next launch starts clean without
	 * having to flush fresh cold-boot host commands on open(). Strict acyclic lock order:
	 * rwmtp_lock released before acquiring rwmtp_rx_lock. */
	lck_mtx_lock(&rwmtp_rx_lock);
	qcom_usb_mtp_flush();
	lck_mtx_unlock(&rwmtp_rx_lock);
	rwmtp_on_io_wakeup();
	return 0;
}

static int
rwmtp_read(__unused dev_t dev, struct uio *uio, int ioflag)
{
	int error = 0;
	size_t moved = 0;

	lck_mtx_lock(&rwmtp_rx_lock);
	while (uio_resid(uio) > 0) {
		uint32_t seq_before = __atomic_load_n(&rwmtp_io_seq, __ATOMIC_ACQUIRE);
		uint32_t gen_now = qcom_usb_mtp_generation();
		uint32_t gen_seen = __atomic_load_n(&rwmtp_seen_gen, __ATOMIC_ACQUIRE);
		uint32_t cancel_now = qcom_usb_mtp_cancel_seq();
		uint32_t cancel_seen = __atomic_load_n(&rwmtp_seen_cancel, __ATOMIC_ACQUIRE);

		if (gen_now != gen_seen || cancel_now != cancel_seen) {
			__atomic_store_n(&rwmtp_seen_gen, gen_now, __ATOMIC_RELEASE);
			__atomic_store_n(&rwmtp_seen_cancel, cancel_now, __ATOMIC_RELEASE);
			if (moved == 0) {
				error = ECONNRESET;
			}
			break;
		}

		size_t want = (size_t)uio_resid(uio);
		if (want > sizeof(rwmtp_rx_bounce)) {
			want = sizeof(rwmtp_rx_bounce);
		}
		size_t got = qcom_usb_mtp_read(rwmtp_rx_bounce, want);
		if (got > 0) {
			error = uiomove((caddr_t)rwmtp_rx_bounce, (int)got, uio);
			if (error) {
				break;
			}
			moved += got;
			if (qcom_usb_mtp_rx_pending() == 0) {
				break;
			}
			continue;
		}
		if (moved > 0 || __atomic_load_n(&rwmtp_open_count, __ATOMIC_ACQUIRE) == 0) {
			break;
		}
		if (ioflag & IO_NDELAY) {
			error = EAGAIN;
			break;
		}
		/* Strictly event-driven wait: 0 Hz idle wakeups when USB is unplugged or silent. */
		wait_result_t wr = assert_wait((event_t)&rwmtp_wait_chan, THREAD_ABORTSAFE);
		if (wr == THREAD_WAITING) {
			if (rwmtp_read_should_skip_wait(
			    __atomic_load_n(&rwmtp_io_seq, __ATOMIC_ACQUIRE),
			    seq_before, qcom_usb_mtp_rx_pending(),
			    __atomic_load_n(&rwmtp_open_count, __ATOMIC_ACQUIRE),
			    qcom_usb_mtp_generation(), gen_seen,
			    qcom_usb_mtp_cancel_seq(), cancel_seen)) {
				clear_wait(current_thread(), THREAD_AWAKENED);
				continue;
			}
			lck_mtx_unlock(&rwmtp_rx_lock);
			wr = thread_block(THREAD_CONTINUE_NULL);
			lck_mtx_lock(&rwmtp_rx_lock);
		}
		if (wr == THREAD_INTERRUPTED) {
			error = EINTR;
			break;
		}
	}
	lck_mtx_unlock(&rwmtp_rx_lock);
	return moved > 0 ? 0 : error;
}

static int
rwmtp_write_wait_room(uint32_t seq_before, uint32_t gen_seen, uint32_t cancel_seen)
{
	uint64_t deadline;
	wait_result_t wr;

	clock_interval_to_deadline(RWMTP_WRITE_BACKPRESSURE_MS, NSEC_PER_MSEC, &deadline);
	wr = assert_wait_deadline((event_t)&rwmtp_wait_chan, THREAD_ABORTSAFE, deadline);
	if (wr == THREAD_WAITING) {
		if (rwmtp_write_should_skip_wait(
		    __atomic_load_n(&rwmtp_io_seq, __ATOMIC_ACQUIRE),
		    seq_before, qcom_usb_mtp_tx_free(), qcom_usb_mtp_active(),
		    __atomic_load_n(&rwmtp_open_count, __ATOMIC_ACQUIRE),
		    qcom_usb_mtp_generation(), gen_seen,
		    qcom_usb_mtp_cancel_seq(), cancel_seen)) {
			clear_wait(current_thread(), THREAD_AWAKENED);
			return 0;
		}
		lck_mtx_unlock(&rwmtp_tx_lock);
		wr = thread_block(THREAD_CONTINUE_NULL);
		lck_mtx_lock(&rwmtp_tx_lock);
	}
	return (wr == THREAD_INTERRUPTED) ? EINTR : 0;
}

static int
rwmtp_write(__unused dev_t dev, struct uio *uio, int ioflag)
{
	int error = 0;
	size_t moved = 0;

	lck_mtx_lock(&rwmtp_tx_lock);
	while (uio_resid(uio) > 0) {
		uint32_t gen_now = qcom_usb_mtp_generation();
		uint32_t gen_seen = __atomic_load_n(&rwmtp_seen_gen, __ATOMIC_ACQUIRE);
		uint32_t cancel_now = qcom_usb_mtp_cancel_seq();
		uint32_t cancel_seen = __atomic_load_n(&rwmtp_seen_cancel, __ATOMIC_ACQUIRE);

		if (__atomic_load_n(&rwmtp_open_count, __ATOMIC_ACQUIRE) == 0 ||
		    !qcom_usb_mtp_active()) {
			error = EPIPE;
			break;
		}
		if (gen_now != gen_seen || cancel_now != cancel_seen) {
			error = ECONNRESET;
			break;
		}

		uint32_t seq_before = __atomic_load_n(&rwmtp_io_seq, __ATOMIC_ACQUIRE);
		size_t room = qcom_usb_mtp_tx_free();
		if (room == 0) {
			qcom_usb_wake_worker();
			if (ioflag & IO_NDELAY) {
				error = moved > 0 ? 0 : EAGAIN;
				break;
			}
			error = rwmtp_write_wait_room(seq_before, gen_seen, cancel_seen);
			if (error) {
				break;
			}
			continue;
		}
		size_t want = (size_t)uio_resid(uio);
		if (want > room) {
			want = room;
		}
		if (want > sizeof(rwmtp_tx_bounce)) {
			want = sizeof(rwmtp_tx_bounce);
		}
		error = uiomove((caddr_t)rwmtp_tx_bounce, (int)want, uio);
		if (error) {
			break;
		}
		size_t off = 0;
		while (off < want) {
			uint32_t wseq = __atomic_load_n(&rwmtp_io_seq, __ATOMIC_ACQUIRE);
			size_t put = qcom_usb_mtp_write(rwmtp_tx_bounce + off, want - off);
			if (put > 0) {
				off += put;
				moved += put;
			} else {
				qcom_usb_wake_worker();
				error = rwmtp_write_wait_room(wseq, gen_seen, cancel_seen);
				if (error) {
					break;
				}
				if (!qcom_usb_mtp_active() ||
				    __atomic_load_n(&rwmtp_open_count, __ATOMIC_ACQUIRE) == 0) {
					error = EPIPE;
					break;
				}
				if (qcom_usb_mtp_generation() != gen_seen ||
				    qcom_usb_mtp_cancel_seq() != cancel_seen) {
					error = ECONNRESET;
					break;
				}
			}
		}
		if (error) {
			break;
		}
	}
	lck_mtx_unlock(&rwmtp_tx_lock);
	return moved > 0 && error == 0 ? 0 : error;
}

static int
rwmtp_tx_sync_locked(uint32_t send_zlp, uint32_t timeout_ms)
{
	uint32_t clamped_ms = rwmtp_clamp_sync_timeout_ms(timeout_ms);
	uint32_t gen_seen = __atomic_load_n(&rwmtp_seen_gen, __ATOMIC_ACQUIRE);
	uint32_t cancel_seen = __atomic_load_n(&rwmtp_seen_cancel, __ATOMIC_ACQUIRE);
	uint64_t end_deadline;

	if (!qcom_usb_mtp_active() || __atomic_load_n(&rwmtp_open_count, __ATOMIC_ACQUIRE) == 0) {
		return EPIPE;
	}
	if (send_zlp) {
		qcom_usb_mtp_request_zlp();
	} else {
		qcom_usb_wake_worker();
	}

	clock_interval_to_deadline(clamped_ms, NSEC_PER_MSEC, &end_deadline);
	for (;;) {
		uint32_t seq_before = __atomic_load_n(&rwmtp_io_seq, __ATOMIC_ACQUIRE);
		if (qcom_usb_mtp_generation() != gen_seen ||
		    qcom_usb_mtp_cancel_seq() != cancel_seen) {
			return ECONNRESET;
		}
		if (!qcom_usb_mtp_active() || __atomic_load_n(&rwmtp_open_count, __ATOMIC_ACQUIRE) == 0) {
			return EPIPE;
		}
		if (qcom_usb_mtp_tx_idle()) {
			return 0;
		}
		qcom_usb_wake_worker();
		wait_result_t wr = assert_wait_deadline((event_t)&rwmtp_wait_chan,
		                                        THREAD_ABORTSAFE, end_deadline);
		if (wr == THREAD_WAITING) {
			if (rwmtp_tx_sync_should_skip_wait(
			    __atomic_load_n(&rwmtp_io_seq, __ATOMIC_ACQUIRE),
			    seq_before, qcom_usb_mtp_tx_idle(), qcom_usb_mtp_active(),
			    __atomic_load_n(&rwmtp_open_count, __ATOMIC_ACQUIRE),
			    qcom_usb_mtp_generation(), gen_seen,
			    qcom_usb_mtp_cancel_seq(), cancel_seen)) {
				clear_wait(current_thread(), THREAD_AWAKENED);
				continue;
			}
			lck_mtx_unlock(&rwmtp_tx_lock);
			wr = thread_block(THREAD_CONTINUE_NULL);
			lck_mtx_lock(&rwmtp_tx_lock);
		}
		if (wr == THREAD_INTERRUPTED) {
			return EINTR;
		}
		if (wr == THREAD_TIMED_OUT) {
			return qcom_usb_mtp_tx_idle() ? 0 : ETIMEDOUT;
		}
	}
}

static int
rwmtp_ioctl(__unused dev_t dev, u_long cmd, caddr_t data, __unused int fflag, __unused struct proc *p)
{
	switch (cmd) {
	case RWMTP_IOC_STATUS: {
		struct rwmtp_status *st = (struct rwmtp_status *)(void *)data;
		st->enabled = (uint32_t)qcom_usb_mtp_enabled();
		st->active = (uint32_t)qcom_usb_mtp_active();
		st->max_packet = qcom_usb_mtp_max_packet();
		st->generation = qcom_usb_mtp_generation();
		st->cancel_seq = qcom_usb_mtp_cancel_seq();
		st->cancel_txid = qcom_usb_mtp_cancel_txid();
		st->rx_pending = (uint32_t)qcom_usb_mtp_rx_pending();
		st->tx_free = (uint32_t)qcom_usb_mtp_tx_free();
		st->tx_pending = (uint32_t)qcom_usb_mtp_tx_pending();
		st->tx_idle = (uint32_t)qcom_usb_mtp_tx_idle();
		return 0;
	}
	case RWMTP_IOC_FLUSH:
		lck_mtx_lock(&rwmtp_rx_lock);
		qcom_usb_mtp_flush();
		__atomic_store_n(&rwmtp_seen_gen, qcom_usb_mtp_generation(), __ATOMIC_RELEASE);
		__atomic_store_n(&rwmtp_seen_cancel, qcom_usb_mtp_cancel_seq(), __ATOMIC_RELEASE);
		lck_mtx_unlock(&rwmtp_rx_lock);
		return 0;
	case RWMTP_IOC_SEND_ZLP:
		if (!qcom_usb_mtp_active()) {
			return EPIPE;
		}
		qcom_usb_mtp_request_zlp();
		return 0;
	case RWMTP_IOC_TX_SYNC: {
		const struct rwmtp_tx_sync_req *req = (const struct rwmtp_tx_sync_req *)(const void *)data;
		int err;
		lck_mtx_lock(&rwmtp_tx_lock);
		err = rwmtp_tx_sync_locked(req->send_zlp, req->timeout_ms);
		lck_mtx_unlock(&rwmtp_tx_lock);
		return err;
	}
	case RWMTP_IOC_SEND_EVENT: {
		const struct rwmtp_event_req *ev = (const struct rwmtp_event_req *)(const void *)data;
		if (ev->len == 0u || ev->len > sizeof(ev->data)) {
			return EINVAL;
		}
		return qcom_usb_mtp_send_event(ev->data, ev->len) ? 0 : EAGAIN;
	}
	default:
		return ENOTTY;
	}
}

static int
sysctl_nx789j_usb_mtp_stats SYSCTL_HANDLER_ARGS
{
	struct qcom_usb_mtp_stats st;
	char buf[224];
	int n;

	(void)oidp;
	(void)arg1;
	(void)arg2;
	qcom_usb_mtp_get_stats(&st);
	n = snprintf(buf, sizeof(buf),
	    "en=%u open=%u active=%u mps=%u gen=%u cancel=%u fifo=%u "
	    "rx_bytes=%llu tx_bytes=%llu resets=%llu drops=%llu",
	    st.enabled,
	    (unsigned int)(__atomic_load_n(&rwmtp_open_count, __ATOMIC_ACQUIRE) > 0 ? 1u : 0u),
	    st.active,
	    st.max_packet,
	    st.generation,
	    st.cancel_seq,
	    st.txfifo_depth_words,
	    (unsigned long long)st.rx_bytes,
	    (unsigned long long)st.tx_bytes,
	    (unsigned long long)st.resets,
	    (unsigned long long)st.drops);
	if (n < 0) {
		n = 0;
	} else if ((size_t)n >= sizeof(buf)) {
		n = (int)(sizeof(buf) - 1u);
	}
	return SYSCTL_OUT(req, buf, (size_t)n + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_usb_mtp_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_usb_mtp_stats, "A",
    "NX789J USB MTP 1.1 (/dev/redwood-mtp) telemetry (read-only)");

static const struct cdevsw rwmtp_cdevsw = {
	.d_open = rwmtp_open,
	.d_close = rwmtp_close,
	.d_read = rwmtp_read,
	.d_write = rwmtp_write,
	.d_ioctl = rwmtp_ioctl,
	.d_stop = eno_stop,
	.d_reset = eno_reset,
	.d_select = eno_select,
	.d_mmap = eno_mmap,
	.d_strategy = eno_strat,
	.d_type = 0
};

static void
redwood_usb_mtp_init(void)
{
	int major = cdevsw_add(-1, &rwmtp_cdevsw);
	if (major < 0 ||
	    devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0600, "redwood-mtp") == NULL) {
		printf("redwood-mtp: cannot create /dev/redwood-mtp\n");
		return;
	}
	/* Start with on_io=NULL until redwood_mtpd opens /dev/redwood-mtp so GET_DEVICE_STATUS
	 * honestly reports 0x2019 (Device_Busy) during early cold boot before launchd spawns mtpd. */
	qcom_usb_mtp_set_callbacks(NULL, qcom_usb_wake_worker);
	printf("redwood-mtp: /dev/redwood-mtp ready (IF 6 MTP 1.1, MS OS 1.0, 0 Hz idle)\n");
}

#endif /* !RWMTP_HOST_TEST && !RWMTP_USERSPACE */
#endif /* _REDWOOD_USB_MTP_H_ */
