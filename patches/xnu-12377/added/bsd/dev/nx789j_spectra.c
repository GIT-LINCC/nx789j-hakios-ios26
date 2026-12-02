/*
 * Character device /dev/redwood-spectra for SM8750 Qualcomm Spectra Titan 980
 * dual-ICP (icp0/IPE680 + icp1/OFE) hardware bring-up and session lifecycle.
 * Zero hardware or firmware accesses on boot/open; all hardware bring-up runs
 * lazily on SPECTRA_IOC_BOOT under spectra_lock.
 */
#ifndef NX789J_SPECTRA_HOST_TEST
#include <kern/locks.h>
#include <libkern/libkern.h>
#include <miscfs/devfs/devfs.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/ioccom.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#endif

#include "nx789j_spectra_private.h"

struct spectra_controller g_spectra;

#ifndef NX789J_SPECTRA_HOST_TEST
static LCK_GRP_DECLARE(spectra_lck_grp, "nx789j-spectra");
static LCK_MTX_DECLARE(spectra_lock, &spectra_lck_grp);

static void
spectra_lock_acquire(void)
{
	lck_mtx_lock(&spectra_lock);
}

static void
spectra_lock_release(void)
{
	lck_mtx_unlock(&spectra_lock);
}

static int
spectra_caller_pid(struct proc *p)
{
	return p != NULL ? proc_pid(p) : 0;
}

static bool
spectra_pid_alive(int pid)
{
	if (pid <= 0) {
		return true;
	}
	proc_t p = proc_find(pid);
	if (p != PROC_NULL) {
		proc_rele(p);
		return true;
	}
	return false;
}
#endif /* !NX789J_SPECTRA_HOST_TEST */

static int
spectra_dev_open(dev_t dev __unused, int flags __unused, int devtype __unused, struct proc *p __unused)
{
	return 0;
}

static void
spectra_reap_handles(int target_pid)
{
	for (uint32_t i = 0; i < SPECTRA_MAX_HANDLES; i++) {
		struct spectra_handle_slot *s = &g_spectra.handles[i];
		if (!s->active) {
			continue;
		}
		if (target_pid == 0 || s->owner_pid == target_pid || !spectra_pid_alive(s->owner_pid)) {
			uint32_t fw_err = 0;
			(void)spectra_hw_destroy_handle(s->core_id, s->handle_type, s->fw_handle, &fw_err);
			memset(s, 0, sizeof(*s));
		}
	}
}

static int
spectra_dev_close(dev_t dev __unused, int flags __unused, int devtype __unused, struct proc *p)
{
	int pid = spectra_caller_pid(p);

	spectra_lock_acquire();
	spectra_reap_handles(pid);
	spectra_lock_release();
	return 0;
}

static int
spectra_ioctl_get_info(struct spectra_device_info *info)
{
	struct spectra_device_info out;

	memset(&out, 0, sizeof(out));
	out.version = SPECTRA_ABI_VERSION;
	out.flags = SPECTRA_INFO_DEV_PRESENT;
	for (uint32_t i = 0; i < SPECTRA_CORE_COUNT; i++) {
		struct spectra_icp_core *c = &g_spectra.cores[i];
		if (spectra_hw_probe_firmware(i)) {
			out.flags |= (i == 0 ? SPECTRA_INFO_FW0_PRESENT : SPECTRA_INFO_FW1_PRESENT);
			out.fw_size[i] = c->fw_size;
		}
		if (c->hfi_ready) {
			out.flags |= (i == 0 ? SPECTRA_INFO_ICP0_READY : SPECTRA_INFO_ICP1_READY);
		}
		out.fw_version[i] = c->fw_version;
		out.api_version[i] = c->api_version;
		out.dev_version[i] = c->dev_version;
		out.num_icp_hw[i] = c->num_icp_hw;
		out.dbg_msgs[i] = c->dbg_msgs;
		memcpy(out.fw_banner[i], c->fw_banner, sizeof(out.fw_banner[i]));
		out.fw_banner[i][sizeof(out.fw_banner[i]) - 1u] = '\0';
	}
	for (uint32_t i = 0; i < SPECTRA_MAX_HANDLES; i++) {
		if (g_spectra.handles[i].active && g_spectra.handles[i].core_id < SPECTRA_CORE_COUNT) {
			out.active_handles[g_spectra.handles[i].core_id]++;
		}
	}
	out.smmu_cb = g_spectra.smmu_ready ? g_spectra.smmu_cb : UINT32_MAX;
	out.smmu_fsr = spectra_hw_read_smmu_fsr();
	out.last_error = g_spectra.last_error;
	*info = out;
	return 0;
}

static int
spectra_ioctl_boot(struct spectra_boot_req *req)
{
	uint32_t mask = req->core_mask & SPECTRA_CORE_MASK_ALL;

	if (mask == 0 || req->flags != 0) {
		return EINVAL;
	}
	req->booted_mask = 0;
	for (uint32_t i = 0; i < SPECTRA_CORE_COUNT; i++) {
		if ((mask & (1u << i)) == 0) {
			continue;
		}
		int rc = spectra_hw_boot_core(i);
		if (rc != 0) {
			g_spectra.last_error = rc;
			return rc;
		}
		req->booted_mask |= (1u << i);
		req->fw_version[i] = g_spectra.cores[i].fw_version;
		req->api_version[i] = g_spectra.cores[i].api_version;
	}
	return 0;
}

static int
spectra_ioctl_create_handle(struct spectra_handle_req *req, int pid)
{
	if (req->core_id >= SPECTRA_CORE_COUNT) {
		return EINVAL;
	}
	spectra_reap_handles(-1);

	struct spectra_handle_slot *slot = NULL;
	for (uint32_t i = 0; i < SPECTRA_MAX_HANDLES; i++) {
		if (!g_spectra.handles[i].active) {
			slot = &g_spectra.handles[i];
			break;
		}
	}
	if (slot == NULL) {
		return EBUSY;
	}

	uint32_t fw_handle = 0, fw_err = 0;
	int rc = spectra_hw_create_handle(req->core_id, req->handle_type, &fw_handle, &fw_err);
	req->fw_handle = fw_handle;
	req->err_type = fw_err;
	if (rc != 0) {
		return rc;
	}
	slot->active = true;
	slot->owner_pid = pid;
	slot->core_id = req->core_id;
	slot->handle_type = req->handle_type;
	slot->fw_handle = fw_handle;
	return 0;
}

static int
spectra_ioctl_destroy_handle(struct spectra_handle_req *req, int pid)
{
	if (req->core_id >= SPECTRA_CORE_COUNT || req->fw_handle == 0) {
		return EINVAL;
	}
	struct spectra_handle_slot *slot = NULL;
	for (uint32_t i = 0; i < SPECTRA_MAX_HANDLES; i++) {
		struct spectra_handle_slot *s = &g_spectra.handles[i];
		if (s->active && s->core_id == req->core_id && s->fw_handle == req->fw_handle &&
		    (pid == 0 || s->owner_pid == 0 || s->owner_pid == pid)) {
			slot = s;
			break;
		}
	}
	if (slot == NULL) {
		return ENOENT;
	}
	uint32_t fw_err = 0;
	int rc = spectra_hw_destroy_handle(slot->core_id, slot->handle_type, slot->fw_handle, &fw_err);
	req->err_type = fw_err;
	if (rc == 0) {
		memset(slot, 0, sizeof(*slot));
	}
	return rc;
}

static int
spectra_ioctl_shutdown(uint32_t mask)
{
	mask &= SPECTRA_CORE_MASK_ALL;
	if (mask == 0) {
		return EINVAL;
	}
	for (uint32_t i = 0; i < SPECTRA_MAX_HANDLES; i++) {
		struct spectra_handle_slot *s = &g_spectra.handles[i];
		if (s->active && ((mask & (1u << s->core_id)) != 0)) {
			uint32_t fw_err = 0;
			(void)spectra_hw_destroy_handle(s->core_id, s->handle_type, s->fw_handle, &fw_err);
			memset(s, 0, sizeof(*s));
		}
	}
	for (uint32_t i = 0; i < SPECTRA_CORE_COUNT; i++) {
		if ((mask & (1u << i)) != 0) {
			(void)spectra_hw_shutdown_core(i);
		}
	}
	return 0;
}

static int
spectra_dev_ioctl(dev_t dev __unused, u_long cmd, caddr_t data, int flags __unused, struct proc *p)
{
	if (data == NULL) {
		switch (cmd) {
		case SPECTRA_IOC_GET_INFO:
		case SPECTRA_IOC_BOOT:
		case SPECTRA_IOC_PING:
		case SPECTRA_IOC_CREATE_HANDLE:
		case SPECTRA_IOC_DESTROY_HANDLE:
		case SPECTRA_IOC_SHUTDOWN:
			return EINVAL;
		default:
			return ENOTTY;
		}
	}

	int pid = spectra_caller_pid(p);
	int err = 0;
	spectra_lock_acquire();
	switch (cmd) {
	case SPECTRA_IOC_GET_INFO:
		err = spectra_ioctl_get_info((struct spectra_device_info *)data);
		break;
	case SPECTRA_IOC_BOOT:
		err = spectra_ioctl_boot((struct spectra_boot_req *)data);
		break;
	case SPECTRA_IOC_PING: {
		struct spectra_ping_req *req = (struct spectra_ping_req *)data;
		err = spectra_hw_ping_core(req->core_id, req->cookie_in, &req->cookie_out, &req->rtt_us);
		break;
	}
	case SPECTRA_IOC_CREATE_HANDLE:
		err = spectra_ioctl_create_handle((struct spectra_handle_req *)data, pid);
		break;
	case SPECTRA_IOC_DESTROY_HANDLE:
		err = spectra_ioctl_destroy_handle((struct spectra_handle_req *)data, pid);
		break;
	case SPECTRA_IOC_SHUTDOWN:
		err = spectra_ioctl_shutdown(*(const uint32_t *)data);
		break;
	default:
		err = ENOTTY;
		break;
	}
	if (err != 0) {
		g_spectra.last_error = err;
	}
	spectra_lock_release();
	return err;
}

#ifndef NX789J_SPECTRA_HOST_TEST

static int
sysctl_nx789j_spectra_diag(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[320];
	uint32_t h0 = 0, h1 = 0;

	spectra_lock_acquire();
	for (uint32_t i = 0; i < SPECTRA_MAX_HANDLES; i++) {
		if (g_spectra.handles[i].active) {
			if (g_spectra.handles[i].core_id == 0) {
				h0++;
			} else {
				h1++;
			}
		}
	}
	snprintf(buf, sizeof(buf),
	    "fw0=%u fw1=%u icp0=%u icp1=%u ver0=%#x ver1=%#x api0=%#x api1=%#x ping0=%u ping1=%u hdl=%u/%u dbg=%u/%u cb=%d fsr=%#x err=%d",
	    g_spectra.cores[0].fw_present ? 1u : 0u,
	    g_spectra.cores[1].fw_present ? 1u : 0u,
	    g_spectra.cores[0].hfi_ready ? 1u : 0u,
	    g_spectra.cores[1].hfi_ready ? 1u : 0u,
	    g_spectra.cores[0].fw_version,
	    g_spectra.cores[1].fw_version,
	    g_spectra.cores[0].api_version,
	    g_spectra.cores[1].api_version,
	    g_spectra.cores[0].ping_ok,
	    g_spectra.cores[1].ping_ok,
	    h0, h1,
	    g_spectra.cores[0].dbg_msgs,
	    g_spectra.cores[1].dbg_msgs,
	    g_spectra.smmu_ready ? (int)g_spectra.smmu_cb : -1,
	    g_spectra.smmu_last_fsr,
	    g_spectra.last_error);
	spectra_lock_release();
	return sysctl_io_string(req, buf, sizeof(buf), 0, NULL);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_spectra_diag, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_spectra_diag, "A", "NX789J SM8750 Spectra Titan 980 dual-ICP diagnostics");

static const struct cdevsw spectra_cdevsw = {
	.d_open = spectra_dev_open,
	.d_close = spectra_dev_close,
	.d_read = eno_rdwrt,
	.d_write = eno_rdwrt,
	.d_ioctl = spectra_dev_ioctl,
	.d_stop = eno_stop,
	.d_reset = eno_reset,
	.d_select = eno_select,
	.d_mmap = eno_mmap,
	.d_strategy = eno_strat,
	.d_type = 0
};

void
nx789j_spectra_init(void)
{
	static bool initialized = false;

	if (initialized) {
		return;
	}
	initialized = true;
	spectra_hw_init_static();

	int major = cdevsw_add(-1, &spectra_cdevsw);
	if (major >= 0) {
		if (devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666, "redwood-spectra") != NULL) {
			spectra_say("/dev/redwood-spectra registered (SM8750 Spectra Titan 980 dual-ICP lazy)\n");
		} else {
			spectra_say("warning: failed to create /dev/redwood-spectra\n");
		}
	} else {
		spectra_say("warning: failed to allocate cdevsw major for spectra\n");
	}
}

#endif /* !NX789J_SPECTRA_HOST_TEST */
