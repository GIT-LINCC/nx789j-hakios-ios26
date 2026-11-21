#!/usr/bin/env python3
"""Wire /dev/redwood-usb character device + 100us USB data burst polling into xnu-12377."""
from pathlib import Path

BASE = Path("/root/hakios-nx789j")
XNU = BASE / "xnu-12377"
DBG_C = BASE / "usbcdc-src/kernel/QcomXnuUsbDebug.c"

# 1. Add !rdy stale TX drain in QcomXnuUsbDebug.c so client reconnects always start clean
s = DBG_C.read_text()
old_tx = """    /* Move TX: usb_data_tx_spsc -> dwc3_data_write */
    if (rdy) {"""
new_tx = """    /* Move TX: usb_data_tx_spsc -> dwc3_data_write (or drop stale TX if host closed Port 1) */
    if (!rdy) {
        uint32_t h = __atomic_load_n(&usb_data_tx_spsc.head, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&usb_data_tx_spsc.tail, __ATOMIC_RELAXED) != h) {
            __atomic_store_n(&usb_data_tx_spsc.tail, h, __ATOMIC_RELEASE);
            moved = 1u;
        }
    } else {"""
if old_tx in s:
    DBG_C.write_text(s.replace(old_tx, new_tx, 1))
    print("Patched QcomXnuUsbDebug.c: !rdy stale TX drain")
else:
    assert "drop stale TX if host closed Port 1" in s

# 2. Write bsd/dev/redwood_usb_data.c
dev_c = XNU / "bsd/dev/redwood_usb_data.c"
dev_c.write_text("""/*
 * /dev/redwood-usb: high-speed full-duplex binary data pipe backed by QCOM DWC3 Port 1.
 * Used by /redwood/bin/hotd for fast in-iOS hot-updates, file transfers, and respring.
 */
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <libkern/libkern.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/qcom_usb_debug.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/ioccom.h>
#include <sys/proc.h>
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

static LCK_GRP_DECLARE(rwusb_lck_grp, "redwood-usb");
static LCK_MTX_DECLARE(rwusb_lock, &rwusb_lck_grp);
static int rwusb_open_count;
static uint8_t rwusb_rx_bounce[32768];
static uint8_t rwusb_tx_bounce[32768];
static int rwusb_wait_chan;

static void
rwusb_on_io_wakeup(void)
{
	wakeup(&rwusb_wait_chan);
}

static int
rwusb_open(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	lck_mtx_lock(&rwusb_lock);
	if (rwusb_open_count > 0) {
		lck_mtx_unlock(&rwusb_lock);
		return EBUSY;
	}
	rwusb_open_count = 1;
	lck_mtx_unlock(&rwusb_lock);
	qcom_usb_wake_worker();
	return 0;
}

static int
rwusb_close(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	lck_mtx_lock(&rwusb_lock);
	rwusb_open_count = 0;
	lck_mtx_unlock(&rwusb_lock);
	wakeup(&rwusb_wait_chan);
	return 0;
}

static int
rwusb_read(__unused dev_t dev, struct uio *uio, int ioflag)
{
	int error = 0;
	size_t moved = 0;

	lck_mtx_lock(&rwusb_lock);
	while (uio_resid(uio) > 0) {
		size_t want = (size_t)uio_resid(uio);
		if (want > sizeof(rwusb_rx_bounce)) {
			want = sizeof(rwusb_rx_bounce);
		}
		size_t got = qcom_usb_data_read(rwusb_rx_bounce, want);
		if (got > 0) {
			lck_mtx_unlock(&rwusb_lock);
			error = uiomove((caddr_t)rwusb_rx_bounce, (int)got, uio);
			lck_mtx_lock(&rwusb_lock);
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
		if (moved > 0) {
			break;
		}
		if (ioflag & IO_NDELAY) {
			error = EAGAIN;
			break;
		}
		struct timespec ts = { .tv_sec = 0, .tv_nsec = 20 * NSEC_PER_MSEC };
		error = msleep(&rwusb_wait_chan, &rwusb_lock, PZERO | PCATCH, "redwood-usb-r", &ts);
		if (error == EWOULDBLOCK) {
			error = 0;
			continue;
		}
		if (error) {
			break;
		}
	}
	lck_mtx_unlock(&rwusb_lock);
	return moved > 0 ? 0 : error;
}

static int
rwusb_write(__unused dev_t dev, struct uio *uio, int ioflag)
{
	int error = 0;
	size_t moved = 0;

	lck_mtx_lock(&rwusb_lock);
	while (uio_resid(uio) > 0) {
		if (!qcom_usb_data_ready()) {
			if (moved > 0) {
				break;
			}
			if (ioflag & IO_NDELAY) {
				error = EAGAIN;
				break;
			}
			struct timespec ts = { .tv_sec = 0, .tv_nsec = 20 * NSEC_PER_MSEC };
			error = msleep(&rwusb_wait_chan, &rwusb_lock, PZERO | PCATCH, "redwood-usb-w0", &ts);
			if (error == EWOULDBLOCK) {
				error = 0;
				continue;
			}
			if (error) {
				break;
			}
			continue;
		}
		size_t room = qcom_usb_data_tx_free();
		if (room == 0) {
			qcom_usb_wake_worker();
			if (ioflag & IO_NDELAY) {
				error = moved > 0 ? 0 : EAGAIN;
				break;
			}
			struct timespec ts = { .tv_sec = 0, .tv_nsec = 10 * NSEC_PER_MSEC };
			error = msleep(&rwusb_wait_chan, &rwusb_lock, PZERO | PCATCH, "redwood-usb-w", &ts);
			if (error == EWOULDBLOCK) {
				error = 0;
				continue;
			}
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
		lck_mtx_unlock(&rwusb_lock);
		error = uiomove((caddr_t)rwusb_tx_bounce, (int)want, uio);
		lck_mtx_lock(&rwusb_lock);
		if (error) {
			break;
		}
		size_t off = 0;
		while (off < want) {
			size_t put = qcom_usb_data_write(rwusb_tx_bounce + off, want - off);
			if (put > 0) {
				off += put;
				moved += put;
			} else {
				qcom_usb_wake_worker();
				struct timespec ts = { .tv_sec = 0, .tv_nsec = 5 * NSEC_PER_MSEC };
				int werr = msleep(&rwusb_wait_chan, &rwusb_lock, PZERO | PCATCH, "redwood-usb-wp", &ts);
				if (werr && werr != EWOULDBLOCK) {
					error = werr;
					break;
				}
				if (!qcom_usb_data_ready()) {
					error = EPIPE;
					break;
				}
			}
		}
		if (error) {
			break;
		}
	}
	lck_mtx_unlock(&rwusb_lock);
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

void
redwood_usb_data_init(void)
{
	int major = cdevsw_add(-1, &rwusb_cdevsw);
	if (major < 0 ||
	    devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0600, "redwood-usb") == NULL) {
		printf("redwood-usb: cannot create /dev/redwood-usb\\n");
		return;
	}
	qcom_usb_data_set_callbacks(rwusb_on_io_wakeup, qcom_usb_wake_worker);
	printf("redwood-usb: /dev/redwood-usb ready (high-speed Port 1 data pipe)\\n");
}
""")
print(f"Wrote {dev_c}")

# 3. Register bsd/dev/redwood_usb_data.c in bsd/conf/files
files_p = XNU / "bsd/conf/files"
fs = files_p.read_text()
if "bsd/dev/redwood_usb_data.c" not in fs:
    needle = "bsd/dev/redwood_input.c\tstandard\n"
    assert needle in fs, "redwood_input.c not found in bsd/conf/files"
    files_p.write_text(fs.replace(needle, needle + "bsd/dev/redwood_usb_data.c\tstandard\n", 1))
    print("Patched bsd/conf/files")

# 4. Update bsd/kern/bsd_init.c: init /dev/redwood-usb, 100us burst wait, qcom_usb_wake_worker()
bsd_init = XNU / "bsd/kern/bsd_init.c"
bs = bsd_init.read_text()

if "redwood_usb_data_init" not in bs:
    old_call = "\t\tredwood_input_init();           /* /dev/redwood-touch */"
    new_call = old_call + "\n\t\t{ extern void redwood_usb_data_init(void); redwood_usb_data_init(); }"
    assert old_call in bs, "redwood_input_init call not found in bsd_init.c"
    bs = bs.replace(old_call, new_call, 1)
    print("Patched bsd_init.c: redwood_usb_data_init()")

old_wait = """static void
qcom_usb_worker_wait(unsigned int active_burst)
{
\tuint64_t deadline;

\tif (active_burst) {
\t\tclock_interval_to_deadline(1, NSEC_PER_MSEC, &deadline);
\t} else {
\t\tclock_interval_to_deadline(5, NSEC_PER_MSEC, &deadline);
\t}
\tif (assert_wait_deadline((event_t)&qcom_usb_worker_state,
\t    THREAD_UNINT, deadline) == THREAD_WAITING) {
\t\tthread_block(THREAD_CONTINUE_NULL);
\t}
}"""

new_wait = """void
qcom_usb_wake_worker(void)
{
\tthread_wakeup((event_t)&qcom_usb_worker_state);
}

static void
qcom_usb_worker_wait(unsigned int active_burst)
{
\tuint64_t deadline;

\tif (active_burst >= 2u) {
\t\tclock_interval_to_deadline(100, NSEC_PER_USEC, &deadline);
\t} else if (active_burst) {
\t\tclock_interval_to_deadline(1, NSEC_PER_MSEC, &deadline);
\t} else {
\t\tclock_interval_to_deadline(5, NSEC_PER_MSEC, &deadline);
\t}
\tif (assert_wait_deadline((event_t)&qcom_usb_worker_state,
\t    THREAD_UNINT, deadline) == THREAD_WAITING) {
\t\tthread_block(THREAD_CONTINUE_NULL);
\t}
}"""

if "qcom_usb_wake_worker" not in bs:
    assert old_wait in bs, "qcom_usb_worker_wait not found in bsd_init.c"
    bs = bs.replace(old_wait, new_wait, 1)
    print("Patched bsd_init.c: qcom_usb_wake_worker + 100us data burst")

bsd_init.write_text(bs)
print("APPLY_KERNEL_HOT_T57_OK")
