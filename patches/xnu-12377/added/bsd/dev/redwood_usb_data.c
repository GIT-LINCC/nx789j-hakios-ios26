/*
 * /dev/redwood-usb: high-speed full-duplex binary data pipe backed by QCOM DWC3 Port 1.
 * Used by /redwood/bin/hotd for fast in-iOS hot-updates, file transfers, and respring.
 */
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
#include <sys/ioccom.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/uio.h>
#include <sys/vnode.h>

#define RWUSB_IOC_STATUS _IOR('U', 1, struct rwusb_status)
#define RWUSB_IOC_FLUSH  _IO('U', 2)

struct rwusb_status {
	uint32_t ready;
	uint32_t generation;
	uint32_t rx_pending;
	uint32_t tx_free;
};

extern void qcom_usb_wake_worker(void);
extern void qcom_usb_request_recover(void) __attribute__((weak));
extern void redwood_usb_drd_init(void) __attribute__((weak));
extern void redwood_nfc_init(void) __attribute__((weak));

static LCK_GRP_DECLARE(rwusb_lck_grp, "redwood-usb");
static LCK_MTX_DECLARE(rwusb_lock, &rwusb_lck_grp);
static LCK_MTX_DECLARE(rwusb_rx_lock, &rwusb_lck_grp);
static LCK_MTX_DECLARE(rwusb_tx_lock, &rwusb_lck_grp);
static volatile int rwusb_open_count;
static uint8_t rwusb_rx_bounce[65536];
static uint8_t rwusb_tx_bounce[65536];
static int rwusb_wait_chan;
static volatile uint32_t rwusb_io_seq;

/* ---- Pure v22 /dev/redwood-usb read fallback cadence (host-testable, FP_ARITH=0) ---- */
#define RWUSB_READ_IDLE_TIMEOUT_MS  5000u

static inline bool
rwusb_should_skip_wait(uint32_t seq_now, uint32_t seq_before, size_t rx_pending, int open_count)
{
	return (seq_now != seq_before) || (rx_pending > 0u) || (open_count == 0);
}
/* ---- End pure v22 /dev/redwood-usb read fallback cadence ---- */

/* ---- Pure Wave 17 COM7 long-stream write wait guard (host-testable, FP_ARITH=0) ---- */
#define RWUSB_WRITE_BACKPRESSURE_MS 10u

static inline bool
rwusb_write_should_skip_wait(uint32_t seq_now, uint32_t seq_before, size_t tx_free,
                             int data_ready, int open_count)
{
	return (seq_now != seq_before) || (tx_free > 0u) || (data_ready == 0) || (open_count == 0);
}
/* ---- End pure Wave 17 COM7 long-stream write wait guard ---- */

#include "redwood_usb_ncm.h"
#include "redwood_usb_mtp.h"

static void
rwusb_on_io_wakeup(void)
{
	__atomic_add_fetch(&rwusb_io_seq, 1u, __ATOMIC_RELEASE);
	thread_wakeup((event_t)&rwusb_wait_chan);
}

static int
rwusb_open(__unused dev_t dev, int flags, __unused int devtype, __unused struct proc *p)
{
	if ((flags & (FREAD | FWRITE)) == 0) {
		return 0;
	}
	lck_mtx_lock(&rwusb_lock);
	if (rwusb_open_count > 0) {
		lck_mtx_unlock(&rwusb_lock);
		return EBUSY;
	}
	__atomic_store_n(&rwusb_open_count, 1, __ATOMIC_RELEASE);
	lck_mtx_unlock(&rwusb_lock);
	qcom_usb_wake_worker();
	return 0;
}

static int
rwusb_close(__unused dev_t dev, int flags, __unused int devtype, __unused struct proc *p)
{
	if ((flags & (FREAD | FWRITE)) == 0) {
		return 0;
	}
	lck_mtx_lock(&rwusb_lock);
	__atomic_store_n(&rwusb_open_count, 0, __ATOMIC_RELEASE);
	lck_mtx_unlock(&rwusb_lock);
	rwusb_on_io_wakeup();
	return 0;
}

static int
rwusb_read(__unused dev_t dev, struct uio *uio, int ioflag)
{
	int error = 0;
	size_t moved = 0;

	lck_mtx_lock(&rwusb_rx_lock);
	while (uio_resid(uio) > 0) {
		uint32_t seq_before = __atomic_load_n(&rwusb_io_seq, __ATOMIC_ACQUIRE);
		size_t want = (size_t)uio_resid(uio);
		if (want > sizeof(rwusb_rx_bounce)) {
			want = sizeof(rwusb_rx_bounce);
		}
		size_t got = qcom_usb_data_read(rwusb_rx_bounce, want);
		if (got > 0) {
			/* Keep rwusb_rx_lock across uiomove so concurrent readers cannot clobber rwusb_rx_bounce. */
			error = uiomove((caddr_t)rwusb_rx_bounce, (int)got, uio);
			if (error) {
				break;
			}
			moved += got;
			/* Return promptly once we have data unless more is immediately ready. */
			if (qcom_usb_data_rx_pending() == 0) {
				break;
			}
			continue;
		}
		if (moved > 0 || __atomic_load_n(&rwusb_open_count, __ATOMIC_ACQUIRE) == 0) {
			break;
		}
		if (ioflag & IO_NDELAY) {
			error = EAGAIN;
			break;
		}
		uint64_t deadline;
		wait_result_t wr;
		clock_interval_to_deadline(RWUSB_READ_IDLE_TIMEOUT_MS, NSEC_PER_MSEC, &deadline);
		wr = assert_wait_deadline((event_t)&rwusb_wait_chan, THREAD_ABORTSAFE, deadline);
		if (wr == THREAD_WAITING) {
			if (rwusb_should_skip_wait(
			    __atomic_load_n(&rwusb_io_seq, __ATOMIC_ACQUIRE),
			    seq_before, qcom_usb_data_rx_pending(),
			    __atomic_load_n(&rwusb_open_count, __ATOMIC_ACQUIRE))) {
				clear_wait(current_thread(), THREAD_AWAKENED);
				continue;
			}
			lck_mtx_unlock(&rwusb_rx_lock);
			wr = thread_block(THREAD_CONTINUE_NULL);
			lck_mtx_lock(&rwusb_rx_lock);
		}
		if (wr == THREAD_INTERRUPTED) {
			error = EINTR;
			break;
		}
	}
	lck_mtx_unlock(&rwusb_rx_lock);
	return moved > 0 ? 0 : error;
}

static int
rwusb_write_wait_room(uint32_t seq_before)
{
	uint64_t deadline;
	wait_result_t wr;

	clock_interval_to_deadline(RWUSB_WRITE_BACKPRESSURE_MS, NSEC_PER_MSEC, &deadline);
	wr = assert_wait_deadline((event_t)&rwusb_wait_chan, THREAD_ABORTSAFE, deadline);
	if (wr == THREAD_WAITING) {
		if (rwusb_write_should_skip_wait(
		    __atomic_load_n(&rwusb_io_seq, __ATOMIC_ACQUIRE),
		    seq_before, qcom_usb_data_tx_free(), qcom_usb_data_ready(),
		    __atomic_load_n(&rwusb_open_count, __ATOMIC_ACQUIRE))) {
			clear_wait(current_thread(), THREAD_AWAKENED);
			return 0;
		}
		lck_mtx_unlock(&rwusb_tx_lock);
		wr = thread_block(THREAD_CONTINUE_NULL);
		lck_mtx_lock(&rwusb_tx_lock);
	}
	return (wr == THREAD_INTERRUPTED) ? EINTR : 0;
}

static int
rwusb_write(__unused dev_t dev, struct uio *uio, int ioflag)
{
	int error = 0;
	size_t moved = 0;

	lck_mtx_lock(&rwusb_tx_lock);
	while (uio_resid(uio) > 0) {
		if (__atomic_load_n(&rwusb_open_count, __ATOMIC_ACQUIRE) == 0) {
			error = EPIPE;
			break;
		}
		if (!qcom_usb_data_ready()) {
			if (moved > 0) {
				break;
			}
			if (ioflag & IO_NDELAY) {
				error = EAGAIN;
				break;
			}
			struct timespec ts = { .tv_sec = 0, .tv_nsec = 20 * NSEC_PER_MSEC };
			error = msleep(&rwusb_wait_chan, &rwusb_tx_lock, PZERO | PCATCH, "redwood-usb-w0", &ts);
			if (error == EWOULDBLOCK) {
				error = 0;
				continue;
			}
			if (error) {
				break;
			}
			continue;
		}
		uint32_t seq_before = __atomic_load_n(&rwusb_io_seq, __ATOMIC_ACQUIRE);
		size_t room = qcom_usb_data_tx_free();
		if (room == 0) {
			qcom_usb_wake_worker();
			if (ioflag & IO_NDELAY) {
				error = moved > 0 ? 0 : EAGAIN;
				break;
			}
			error = rwusb_write_wait_room(seq_before);
			if (error) {
				break;
			}
			continue;
		}
		size_t want = (size_t)uio_resid(uio);
		if (want > room) {
			want = room;
		}
		if (want > sizeof(rwusb_tx_bounce)) {
			want = sizeof(rwusb_tx_bounce);
		}
		/* Hold rwusb_tx_lock across uiomove so concurrent writers cannot corrupt rwusb_tx_bounce. */
		error = uiomove((caddr_t)rwusb_tx_bounce, (int)want, uio);
		if (error) {
			break;
		}
		size_t off = 0;
		while (off < want) {
			uint32_t wseq = __atomic_load_n(&rwusb_io_seq, __ATOMIC_ACQUIRE);
			size_t put = qcom_usb_data_write(rwusb_tx_bounce + off, want - off);
			if (put > 0) {
				off += put;
				moved += put;
			} else {
				qcom_usb_wake_worker();
				error = rwusb_write_wait_room(wseq);
				if (error) {
					break;
				}
				if (!qcom_usb_data_ready() ||
				    __atomic_load_n(&rwusb_open_count, __ATOMIC_ACQUIRE) == 0) {
					error = EPIPE;
					break;
				}
			}
		}
		if (error) {
			break;
		}
	}
	lck_mtx_unlock(&rwusb_tx_lock);
	return moved > 0 && error == 0 ? 0 : error;
}

static int
rwusb_ioctl(__unused dev_t dev, u_long cmd, caddr_t data, __unused int fflag, __unused struct proc *p)
{
	switch (cmd) {
	case RWUSB_IOC_STATUS: {
		struct rwusb_status *st = (struct rwusb_status *)(void *)data;
		st->ready = (uint32_t)qcom_usb_data_ready();
		st->generation = qcom_usb_data_generation();
		st->rx_pending = (uint32_t)qcom_usb_data_rx_pending();
		st->tx_free = (uint32_t)qcom_usb_data_tx_free();
		return 0;
	}
	case RWUSB_IOC_FLUSH:
		qcom_usb_data_flush_rx();
		return 0;
	default:
		return ENOTTY;
	}
}

static const struct cdevsw rwusb_cdevsw = {
	.d_open = rwusb_open,
	.d_close = rwusb_close,
	.d_read = rwusb_read,
	.d_write = rwusb_write,
	.d_ioctl = rwusb_ioctl,
	.d_stop = eno_stop,
	.d_reset = eno_reset,
	.d_select = eno_select,
	.d_mmap = eno_mmap,
	.d_strategy = eno_strat,
	.d_type = 0
};

static int
sysctl_nx789j_usb_stats(__unused struct sysctl_oid *oidp, __unused void *arg1,
                        __unused int arg2, struct sysctl_req *req)
{
	struct qcom_usb_debug_status dbg;
	struct qcom_usb_data_stats dst;
	struct qcom_usb_recover_stats rst;
	char buf[512];

	bzero(&dbg, sizeof(dbg));
	qcom_usb_debug_get_status(&dbg);
	qcom_usb_data_get_stats(&dst);
	qcom_usb_debug_get_recover_stats(&rst);

	int open_cnt = __atomic_load_n(&rwusb_open_count, __ATOMIC_ACQUIRE);
	int ncm_up = qcom_usb_ncm_link_up();
	int mtp_act = qcom_usb_mtp_active();
	uint32_t rx_pend = dst.rx_spsc_used + dst.dwc_rx_pending;

	int len = snprintf(buf, sizeof(buf),
	    "phase=%u speed_mbps=%u mps=%u trb_max=%u com6_tx=%llu com6_drop=%llu com6_rx=%u "
	    "com7_rdy=%u open=%d gen=%u rx_bytes=%llu tx_bytes=%llu tx_chunks=%llu tx_zlp=%llu "
	    "rx_pend=%u tx_pend=%u tx_spsc=%u tx_free=%u ep9_act=%u zlp_pend=%u "
	    "tx_err=%llu rx_err=%llu rx_ovf=%llu irq_armed=%u susp=%u ncm_up=%d mtp_act=%d "
	    "cfg=%u bus_rst=%u ep0=%u c6err=%u rec=%u/%u/%u iof=%u stall=%u man=%u cab=%u/%u storm_rst=%u",
	    dbg.phase, dst.speed_mbps, dst.max_packet, dst.tx_trb_max,
	    (unsigned long long)dbg.buffer_replayed, (unsigned long long)dbg.dropped, dbg.rx_pending,
	    dst.ready, open_cnt, dst.generation,
	    (unsigned long long)dst.rx_bytes, (unsigned long long)dst.tx_bytes,
	    (unsigned long long)dst.tx_chunks, (unsigned long long)dst.tx_zlp,
	    rx_pend, dst.dwc_tx_pending, dst.tx_spsc_used, dst.tx_spsc_free,
	    dst.ep_in_active, dst.zlp_pending,
	    (unsigned long long)dst.tx_errors, (unsigned long long)dst.rx_errors,
	    (unsigned long long)dst.rx_overflow, dst.irq_armed, dst.suspended,
	    ncm_up, mtp_act,
	    rst.configured, rst.bus_resets, rst.ep0_activity, rst.com6_errors,
	    rst.recoveries, rst.recover_ok, rst.recover_err,
	    rst.iofail_recoveries, rst.stall_recoveries, rst.manual_recoveries,
	    rst.cable_online, rst.cable_attach_edges, rst.irq_storm_resets);
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_usb_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_usb_stats, "A",
    "NX789J USB-C DWC3 COM6/COM7/NCM/MTP telemetry (read-only)");

static int
sysctl_nx789j_usb_recover(__unused struct sysctl_oid *oidp, __unused void *arg1,
                          __unused int arg2, struct sysctl_req *req)
{
	struct qcom_usb_recover_stats rst;
	qcom_usb_debug_get_recover_stats(&rst);
	int val = (int)rst.recover_ok;
	int err = sysctl_handle_int(oidp, &val, 0, req);
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val != 1) {
		return EINVAL;
	}
	if (qcom_usb_request_recover == NULL || qcom_usb_debug_is_suspended()) {
		return EBUSY;
	}
	qcom_usb_request_recover();
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_usb_recover, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_usb_recover, "I",
    "NX789J USB-C DWC3 soft-disconnect & CSFTRST re-enumeration trigger (write 1)");

void
redwood_usb_data_init(void)
{
	int major = cdevsw_add(-1, &rwusb_cdevsw);
	if (major < 0 ||
	    devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0600, "redwood-usb") == NULL) {
		printf("redwood-usb: cannot create /dev/redwood-usb\n");
		return;
	}
	qcom_usb_data_set_callbacks(rwusb_on_io_wakeup, qcom_usb_wake_worker);
	printf("redwood-usb: /dev/redwood-usb ready (high-speed Port 1 data pipe)\n");
	redwood_usb_ncm_init();
	redwood_usb_mtp_init();
	if (redwood_usb_drd_init != NULL) {
		redwood_usb_drd_init();
	}
	if (redwood_nfc_init != NULL) {
		redwood_nfc_init();
	}
}
