/*
 * Stand-ins for the two closed security policies user space cannot do
 * without: AMFI and the Sandbox. On a device they are kexts that register
 * MAC policies of those names; system software talks to them through
 * __mac_syscall() and relies on what they decide.
 *
 * Neither stand-in is a security mechanism. This kernel runs whatever it is
 * given (see libkern/amfi/miniamfi.c); these only give the answers the iOS
 * user space needs in order to run at all:
 *
 *   AMFI     The binaries of the operating system carry ad hoc signatures
 *            (no certificate chain); on a device AMFI finds their hashes
 *            in the trust cache and flags them as platform binaries.
 *            launchd panics if a system daemon is not one. There is no
 *            trust cache here, so every ad hoc signed binary is taken for
 *            a platform binary. Unsigned programs (our own) are not.
 *
 *   Sandbox  Every query (may this process look up that service?) is
 *            answered "allowed", and every request to apply a profile
 *            succeeds without applying anything. The one question with
 *            an answer of its own is which container a process is in.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/codesign.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/kpi_socket.h>
#include <sys/priv.h>
#include <sys/proc_internal.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/ubc_internal.h>
#include <sys/vnode_internal.h>
#include <netinet/in.h>
#include <libkern/libkern.h>
#include <kern/startup.h>
#include <kern/task.h>
#include <pexpert/pexpert.h>
#include <mach/vm_param.h>
#include <kern/kalloc.h>
#include <vm/vm_kern.h>
#include <vm/vm_kern_xnu.h>
#include <vm/vm_map.h>
#include <vm/vm_map_xnu.h>  /* xnu-12377 internal VM API split */
#include <security/mac_framework.h>
#include <security/mac_policy.h>
#include "MiniSandboxPolicyCore.h"

_Static_assert(FWRITE == RW_MSBX_FWRITE, "RW_MSBX_FWRITE must match BSD FWRITE");
_Static_assert(VWRITE == RW_MSBX_VWRITE, "RW_MSBX_VWRITE must match BSD VWRITE");
_Static_assert(AF_INET == RW_MSBX_AF_INET, "RW_MSBX_AF_INET must match BSD AF_INET");
_Static_assert(AF_INET6 == RW_MSBX_AF_INET6, "RW_MSBX_AF_INET6 must match BSD AF_INET6");
_Static_assert(makedev(0, 0) == RW_MSBX_CONSOLE_RDEV, "RW_MSBX_CONSOLE_RDEV must match /dev/console");
_Static_assert(CS_ADHOC == RW_MSBX_CS_ADHOC, "RW_MSBX_CS_ADHOC must match XNU CS_ADHOC");
_Static_assert(CS_VALIDATION_CATEGORY_PLATFORM == RW_MSBX_VALCAT_PLATFORM, "VALCAT_PLATFORM mismatch");
_Static_assert(CS_VALIDATION_CATEGORY_APP_STORE == RW_MSBX_VALCAT_APP_STORE, "VALCAT_APP_STORE mismatch");
_Static_assert(CS_MAX_TEAMID_LEN == RW_MSBX_MAX_TEAMID_LEN, "MAX_TEAMID_LEN mismatch");

static struct RwMiniSandboxState minisandbox_state;
static TUNABLE(uint32_t, miniamfi_app_no_platform, "miniamfi_app_no_platform", 1);
static TUNABLE(uint32_t, hakios_hide_jb_apps, "hakios_hide_jb_apps", 1);

extern int csproc_get_validation_category(struct proc *, unsigned int *);

void minimac_policy_init(void);
bool rw_minimac_extract_teamid(const char *team_ent, const char *app_id_ent,
    char *out_buf, size_t out_size);
bool rw_minimac_should_hide_jb_path(proc_t p, const char *path);
bool rw_minimac_should_hide_mount(proc_t p, const char *mnton, const char *mntfrom,
    const char *fstype);
bool rw_minimac_is_app_store_hidden(proc_t p);
bool rw_minimac_jb_diag_active(void);
void rw_minimac_jb_diag_namei(proc_t p, const char *path, int kind);
void rw_minimac_jb_diag_csops(proc_t p, uint32_t ops, uint32_t flags);

/*
 * Wave 57b/57c: Zero-overhead opt-in per-process dual-ring probe audit (default off).
 * Enabled at runtime ONLY by root via sysctl hw.nx789j_jb_diag_comm=<procname>.
 *   - Ring A (hw.nx789j_jb_diag_log):  high-signal events (NH/NE/S/A/B/CS/F/W/K/X/R/C/M/P)
 *   - Ring B (hw.nx789j_jb_diag_log2): missing-path probes (NX) so ENOENT storms never evict Ring A
 * Lock-free, allocation-free, zero PII.
 */
#define RW_JB_DIAG_SLOTS 64u
#define RW_JB_DIAG_ENTRY_LEN 64u

static char rw_jb_diag_comm[32];
static uint32_t rw_jb_diag_enabled;
static uint32_t rw_jb_diag_count;
static uint32_t rw_jb_diag_total;
static char rw_jb_diag_ring[RW_JB_DIAG_SLOTS][RW_JB_DIAG_ENTRY_LEN];
static uint32_t rw_jb_diag2_count;
static uint32_t rw_jb_diag2_total;
static char rw_jb_diag2_ring[RW_JB_DIAG_SLOTS][RW_JB_DIAG_ENTRY_LEN];

bool
rw_minimac_is_app_store_hidden(proc_t p)
{
	if (hakios_hide_jb_apps == 0u || p == PROC_NULL) {
		return false;
	}
	unsigned int valcat = CS_VALIDATION_CATEGORY_INVALID;
	if (csproc_get_validation_category(p, &valcat) != 0) {
		return false;
	}
	return valcat == CS_VALIDATION_CATEGORY_APP_STORE;
}

bool
rw_minimac_jb_diag_active(void)
{
	return __atomic_load_n(&rw_jb_diag_enabled, __ATOMIC_RELAXED) != 0u;
}

static bool
rw_jb_diag_proc_matches(proc_t p)
{
	if (p == PROC_NULL || __atomic_load_n(&rw_jb_diag_enabled, __ATOMIC_RELAXED) == 0u) {
		return false;
	}
	if (rw_jb_diag_comm[0] == '\0') {
		return false;
	}
	return strcmp(p->p_comm, rw_jb_diag_comm) == 0 ||
	    strcmp(p->p_name, rw_jb_diag_comm) == 0;
}

static void
rw_jb_diag_push_ring(char ring[RW_JB_DIAG_SLOTS][RW_JB_DIAG_ENTRY_LEN],
    uint32_t *cntp, uint32_t *totp, char tag, char verdict, const char *detail)
{
	if (detail == NULL || detail[0] == '\0') {
		detail = "-";
	}
	char line[RW_JB_DIAG_ENTRY_LEN];
	line[0] = tag;
	line[1] = verdict;
	line[2] = ':';
	size_t i = 3u;
	for (size_t j = 0u; detail[j] != '\0' && i + 1u < sizeof(line); j++) {
		unsigned char c = (unsigned char)detail[j];
		line[i++] = (c >= 0x20u && c < 0x7fu) ? (char)c : '?';
	}
	line[i] = '\0';

	(void)__atomic_add_fetch(totp, 1u, __ATOMIC_RELAXED);
	uint32_t cnt = __atomic_load_n(cntp, __ATOMIC_ACQUIRE);
	if (cnt > RW_JB_DIAG_SLOTS) {
		cnt = RW_JB_DIAG_SLOTS;
	}
	for (uint32_t s = 0u; s < cnt; s++) {
		if (strncmp(ring[s], line, RW_JB_DIAG_ENTRY_LEN) == 0) {
			return;
		}
	}
	uint32_t slot = __atomic_fetch_add(cntp, 1u, __ATOMIC_ACQ_REL);
	if (slot < RW_JB_DIAG_SLOTS) {
		memcpy(ring[slot], line, i + 1u);
	}
}

static void
rw_jb_diag_push(char tag, char verdict, const char *detail)
{
	rw_jb_diag_push_ring(rw_jb_diag_ring, &rw_jb_diag_count, &rw_jb_diag_total,
	    tag, verdict, detail);
}

static void
rw_jb_diag_push_miss(const char *detail)
{
	rw_jb_diag_push_ring(rw_jb_diag2_ring, &rw_jb_diag2_count, &rw_jb_diag2_total,
	    'N', 'X', detail);
}

static void
rw_jb_diag_push_port(char verdict, uint16_t port)
{
	char pbuf[12];
	char rev[6];
	size_t n = 0u;
	uint16_t v = port;
	do {
		rev[n++] = (char)('0' + (v % 10u));
		v = (uint16_t)(v / 10u);
	} while (v != 0u && n < sizeof(rev));
	pbuf[0] = 'l';
	pbuf[1] = 'o';
	pbuf[2] = ':';
	size_t o = 3u;
	while (n > 0u) {
		pbuf[o++] = rev[--n];
	}
	pbuf[o] = '\0';
	rw_jb_diag_push('C', verdict, pbuf);
}

void
rw_minimac_jb_diag_namei(proc_t p, const char *path, int kind)
{
	if (!rw_jb_diag_proc_matches(p) || path == NULL) {
		return;
	}
	/* kind: 1 = hidden by Wave 57 (NH -> Ring A), 2 = existed on disk (NE -> Ring A), 0 = missing (NX -> Ring B) */
	if (kind == 1) {
		rw_jb_diag_push('N', 'H', path);
		return;
	}
	if (rw_msbx_jb_diag_path_is_noise(path)) {
		return;
	}
	if (kind == 2) {
		rw_jb_diag_push('N', 'E', path);
	} else if (!rw_msbx_is_jb_hidden_path(path)) {
		rw_jb_diag_push_miss(path);
	}
}

void
rw_minimac_jb_diag_csops(proc_t p, uint32_t ops, uint32_t flags)
{
	if (!rw_jb_diag_proc_matches(p)) {
		return;
	}
	static const char hex[] = "0123456789abcdef";
	char buf[24];
	size_t o = 0u;
	buf[o++] = 'o';
	buf[o++] = 'p';
	buf[o++] = hex[(ops >> 4) & 0xfu];
	buf[o++] = hex[ops & 0xfu];
	buf[o++] = ':';
	for (int sh = 28; sh >= 0; sh -= 4) {
		buf[o++] = hex[(flags >> (unsigned int)sh) & 0xfu];
	}
	buf[o] = '\0';
	rw_jb_diag_push('C', 'S', buf);
}

bool
rw_minimac_extract_teamid(const char *team_ent, const char *app_id_ent,
    char *out_buf, size_t out_size)
{
	return rw_msbx_extract_teamid_from_entitlements(&minisandbox_state,
	    team_ent, app_id_ent, out_buf, out_size);
}

bool
rw_minimac_should_hide_jb_path(proc_t p, const char *path)
{
	if (hakios_hide_jb_apps == 0u || p == PROC_NULL ||
	    !rw_msbx_is_jb_hidden_path(path)) {
		return false;
	}
	unsigned int valcat = CS_VALIDATION_CATEGORY_INVALID;
	if (csproc_get_validation_category(p, &valcat) != 0) {
		return false;
	}
	return rw_msbx_should_hide_jb_path(&minisandbox_state,
	    (uint32_t)valcat, path, hakios_hide_jb_apps);
}

bool
rw_minimac_should_hide_mount(proc_t p, const char *mnton, const char *mntfrom,
    const char *fstype)
{
	bool diag = (p != PROC_NULL && rw_jb_diag_proc_matches(p));
	if (hakios_hide_jb_apps == 0u || p == PROC_NULL ||
	    !rw_msbx_is_hidden_mount_entry(mnton, mntfrom, fstype)) {
		if (diag && mnton != NULL) {
			rw_jb_diag_push('M', 'P', mnton);
		}
		return false;
	}
	unsigned int valcat = CS_VALIDATION_CATEGORY_INVALID;
	if (csproc_get_validation_category(p, &valcat) != 0) {
		if (diag && mnton != NULL) {
			rw_jb_diag_push('M', 'P', mnton);
		}
		return false;
	}
	bool hide = rw_msbx_should_hide_mount(&minisandbox_state,
	    (uint32_t)valcat, mnton, mntfrom, fstype, hakios_hide_jb_apps);
	if (diag && mnton != NULL) {
		rw_jb_diag_push('M', hide ? 'H' : 'P', mnton);
	}
	return hide;
}

static int
miniamfi_vnode_check_signature(struct vnode *vp, __unused struct label *label, __unused cpu_type_t cpu_type,
    struct cs_blob *cs_blob, unsigned int *cs_flags, __unused unsigned int *signer_type, __unused int flags,
    __unused unsigned int platform, __unused char **fatal_failure_desc, __unused size_t *fatal_failure_desc_len)
{
	if (cs_blob == NULL) {
		return 0;
	}
	/*
	 * Accepting a signature is what marks the process as signed; the
	 * kernel consults the signature of a process only when that is set.
	 * Keep CS_PLATFORM_BINARY for all system binaries, /Applications,
	 * /redwood and /var/jb, but withhold it for third-party app bundles
	 * under /private/var/containers/Bundle/Application/ and populate
	 * CS_VALIDATION_CATEGORY_{PLATFORM,APP_STORE} matching genuine iOS.
	 */
	*cs_flags |= CS_SIGNED;
	char *pathbuf = NULL;
	const char *vpath = NULL;
	if (miniamfi_app_no_platform != 0u && vp != NULL) {
		pathbuf = kalloc_data(MAXPATHLEN, Z_WAITOK);
		if (pathbuf != NULL) {
			int pathlen = MAXPATHLEN;
			if (vn_getpath(vp, pathbuf, &pathlen) == 0) {
				vpath = pathbuf;
			}
		}
	}
	if (*cs_flags & CS_ADHOC) {
		if (rw_msbx_should_grant_platform_binary(&minisandbox_state,
		    *cs_flags, vpath, miniamfi_app_no_platform)) {
			*cs_flags |= CS_PLATFORM_BINARY;
		}
	}
	uint32_t valcat = rw_msbx_choose_validation_category(&minisandbox_state,
	    (*cs_flags & CS_PLATFORM_BINARY) != 0u, vpath);
	if (valcat != RW_MSBX_VALCAT_INVALID) {
		(void)csblob_set_validation_category(cs_blob, valcat);
	}
	if (pathbuf != NULL) {
		kfree_data(pathbuf, MAXPATHLEN);
	}
	return 0;
}

/*
 * dyld asks AMFI what it may do for the process it is starting (request 0x5a, "check dyld
 * policy"): the argument is { flags in, pointer to flags out }. Everything is allowed --
 * @paths, the DYLD_* variables, inserted libraries and interposing -- which is what lets
 * our own library be loaded into stock daemons (DYLD_INSERT_LIBRARIES).
 */
#define AMFI_SYSCALL_CHECK_DYLD_POLICY  0x5a
/*
 * (Bit 8 since iOS 17 or so: the development variables. libsystem_trace honours OS_ACTIVITY_DT_MODE,
 * ACTIVITY_LOG_STDERR and the like -- os_log on standard error -- only when it is set:
 * _os_trace_allow_development_env_vars.)
 */
#define AMFI_DYLD_OUTPUT_ALLOW_ALL      0x1ffULL

/*
 * Request 0x60, "query boot-arg state" (amfi_interface_query_bootarg_state() in libamfi): the
 * argument points to 64 bits of flags, one for each boot-arg that switches a part of AMFI off
 * (amfi_get_out_of_my_way and its kin). ExtensionKit asks, and unless one of the bits 0x86 is set
 * it wants the signature of the system's table of extension points
 * (/System/Library/xpc/extensions.plist.sig) verified by AMFI's IOKit service. There is no such
 * service here ("Unable to find AMFI"); the table is then not read and LaunchServices knows no
 * extension point: every application extension is refused when the applications are registered
 * ("does not correspond to a known extension point"), pkd cannot make a record for any extension
 * point, and Shortcuts dies on a nil one. Nothing is enforced by this kernel, so that is what it
 * says. (Which of the three bits stands for which boot-arg is not known; ExtensionKit takes any
 * of them.)
 */
#define AMFI_SYSCALL_QUERY_BOOTARG_STATE 0x60

/*
 * Request 0x66, "does this process meet this constraint" (amfi_launch_constraint_matches_process()
 * in libamfi; libxpc asks it for every peer requirement, e.g. "has this entitlement"): the argument
 * is { audit token (32 bytes), constraint, its size, result, the result's size } and the result a
 * 32-bit code, 0 for a match, then text. Nothing is enforced here, so every constraint is met.
 * Unanswered, libamfi said "no match" while the result it left behind said 0, and libxpc asserts
 * that the two agree: backboardd died of it at its first peer requirement (LaunchServices').
 */
#define AMFI_SYSCALL_CONSTRAINT_MATCH   0x66
#define AMFI_BOOTARG_STATE_NOT_ENFORCING 0x86ULL

static int
miniamfi_policy_syscall(struct proc *p, int call, user_addr_t arg)
{
	struct {
		uint64_t input_flags;
		user_addr_t output_flags;
	} args;
	unsigned int valcat = CS_VALIDATION_CATEGORY_INVALID;
	if (p != PROC_NULL && hakios_hide_jb_apps != 0u) {
		(void)csproc_get_validation_category(p, &valcat);
	}
	uint64_t flags = rw_msbx_amfi_dyld_policy_flags(&minisandbox_state, (uint32_t)valcat, hakios_hide_jb_apps);
	uint64_t state = rw_msbx_amfi_bootarg_state(&minisandbox_state, (uint32_t)valcat, hakios_hide_jb_apps);
	int error;

	if (call == AMFI_SYSCALL_QUERY_BOOTARG_STATE) {
		if (rw_jb_diag_proc_matches(p)) {
			rw_jb_diag_push('A', state == 0ULL ? '0' : 'P', "query_bootarg_0x60");
		}
		return copyout(&state, arg, sizeof(state));
	}
	if (call == AMFI_SYSCALL_CONSTRAINT_MATCH) {
		if (rw_jb_diag_proc_matches(p)) {
			rw_jb_diag_push('A', 'P', "constraint_0x66");
		}
		struct {
			uint8_t     token[32];
			user_addr_t constraint;
			uint32_t    constraint_size;
			uint32_t    pad;
			user_addr_t result;
			uint32_t    result_size;
		} match;
		uint32_t matched = 0;

		error = copyin(arg, &match, sizeof(match));
		if (error == 0 && match.result != 0 && match.result_size >= sizeof(matched)) {
			error = copyout(&matched, match.result, sizeof(matched));
		}
		return error;
	}
	if (call != AMFI_SYSCALL_CHECK_DYLD_POLICY) {
		if (rw_jb_diag_proc_matches(p)) {
			rw_jb_diag_push('A', 'U', "other_amfi_call");
		}
		return ENOPOLICY;               /* what user space got before there was a handler */
	}
	if (rw_jb_diag_proc_matches(p)) {
		rw_jb_diag_push('A', flags == 0x001ULL ? '1' : 'P', "dyld_policy_0x5a");
	}
	/*
	 * boot-arg inject_strict=1: backboardd may not go on without an inserted library (bit 0x20, "failed
	 * insertions allowed", cleared): dyld halts with its reason instead of dropping the library silently
	 * (and kern_exit.c logs the reason).
	 */
	{
		uint32_t strict = 0;

		if (PE_parse_boot_argn("inject_strict", &strict, sizeof(strict)) && strict && p != NULL &&
		    strcmp(proc_best_name(p), "backboardd") == 0) {
			flags &= ~0x20ULL;
		}
	}
	error = copyin(arg, &args, sizeof(args));
	if (error == 0) {
		error = copyout(&flags, args.output_flags, sizeof(flags));
	}
	return error;
}

static const struct mac_policy_ops miniamfi_ops = {
	.mpo_vnode_check_signature = miniamfi_vnode_check_signature,
	.mpo_policy_syscall = miniamfi_policy_syscall,
};

SECURITY_READ_ONLY_LATE(static struct mac_policy_conf) miniamfi_conf = {
	.mpc_name = "AMFI",
	.mpc_fullname = "Apple Mobile File Integrity (stand-in)",
	.mpc_ops = &miniamfi_ops,
};
SECURITY_READ_ONLY_LATE(static mac_policy_handle_t) miniamfi_handle;

/*
 * Request 4, "container path of a process": sandbox_container_path_for_pid() and
 * sandbox_container_path_for_audit_token() of libsystem_sandbox. The argument is
 * { pid, version of the pid, buffer, its size, whether the version is to be compared }.
 *
 * On a device the Sandbox learns the container when the program is executed (it asks
 * containermanagerd) and confines the process to it. Nothing is confined here, but the question
 * is still asked and the answer matters: an application extension hosted by PlugInKit does not
 * run without a container. It gives the buffer a "?" to start with and wants a longer string
 * back, else "plugin has invalid sandbox or container" (-[PKService checkEnvironment:]) -- the
 * end of every Intents extension while this request "succeeded" without writing anything.
 *
 * Whoever starts a program that lives in a container -- RunningBoard an application, pkd an
 * extension -- has had the path from containermanagerd and passes it in the environment as
 * CFFIXED_USER_HOME, which is where Foundation takes the home directory from. So that is the
 * answer: it is looked up among the strings exec left at the top of the stack of the process.
 * A process without the variable has no container, and gets what every process got before:
 * success and an untouched buffer.
 */
#define SANDBOX_SYSCALL_CONTAINER_PATH  4
#define SANDBOX_CONTAINER_VARIABLE      "CFFIXED_USER_HOME="

static int
minisandbox_container_path(user_addr_t arg)
{
	struct {
		int64_t     pid;
		uint64_t    pidversion;
		user_addr_t buffer;
		user_size_t size;
		uint64_t    check_pidversion;
	} args;
	const size_t prefix_len = sizeof(SANDBOX_CONTAINER_VARIABLE) - 1;
	proc_t p;
	task_t task;
	vm_map_t map;
	vm_map_copy_t copy = NULL;
	vm_offset_t strings = 0;
	vm_size_t strings_size;
	user_addr_t user_stack;
	size_t argslen, len;
	const char *s, *end;
	int error;

	error = copyin(arg, &args, sizeof(args));
	if (error) {
		return error;
	}
	p = proc_find((int)args.pid);
	if (p == PROC_NULL) {
		return ESRCH;
	}
	if (args.check_pidversion && (uint64_t)proc_pidversion(p) != args.pidversion) {
		proc_rele(p);
		return ESRCH;
	}
	user_stack = p->user_stack;
	argslen = p->p_argslen;
	task = proc_task(p);
	if (user_stack == 0 || argslen == 0 || task == TASK_NULL) {
		proc_rele(p);
		return ENOENT;
	}
	/* the same way as sysctl_procargsx(): the task keeps the map alive once the process is let go */
	task_reference(task);
	proc_rele(p);
	map = get_task_map_reference(task);
	task_deallocate(task);
	if (map == VM_MAP_NULL) {
		return ENOENT;
	}
	strings_size = vm_map_round_page(argslen, vm_map_page_mask(map));
	if (kmem_alloc(kernel_map, &strings, strings_size, KMA_DATA | KMA_ZERO, VM_KERN_MEMORY_BSD) != KERN_SUCCESS) {
		vm_map_deallocate(map);
		return ENOMEM;
	}
	if (vm_map_copyin(map, (vm_map_address_t)(user_stack - strings_size), strings_size, FALSE, &copy) != KERN_SUCCESS) {
		copy = NULL;
	}
	vm_map_deallocate(map);
	if (copy == NULL || vm_map_copy_overwrite(kernel_map, strings, copy, strings_size, FALSE) != KERN_SUCCESS) {
		if (copy != NULL) {
			vm_map_copy_discard(copy);
		}
		kmem_free(kernel_map, strings, strings_size);
		return ENOENT;                  /* the process is on its way out, or has unmapped its own stack */
	}

	bool found = false;
	end = (const char *)(strings + strings_size);
	for (s = end - argslen; s < end; s += len + 1) {
		len = strnlen(s, end - s);
		if (len > prefix_len && s + len < end && strncmp(s, SANDBOX_CONTAINER_VARIABLE, prefix_len) == 0) {
			found = true;
			s += prefix_len;
			len -= prefix_len;
			error = len < args.size ? copyout(s, args.buffer, len + 1) : ENAMETOOLONG;
			break;
		}
	}
	kmem_free(kernel_map, strings, strings_size);
	return found ? error : ENOENT;
}

/*
 * Trial-48 / upstream 0329 (yechenan/data-a-live 479e2ab): issue and consume sandbox extensions.
 * Argument layouts match libsystem_sandbox on iOS 26.6.2 (23G90):
 *   op 5: sandbox_extension_issue_* (writes Sandbox.kext-format token string into a.token)
 *   op 6: sandbox_extension_consume (writes non-zero int64_t handle into *a.handle)
 */
#define SANDBOX_SYSCALL_EXTENSION_ISSUE   5
#define SANDBOX_SYSCALL_EXTENSION_CONSUME 6
#define MINIMAC_SB_TOKEN                  0x800

struct minimac_sb_issue {
	user_addr_t class_name;
	uint64_t type;                  /* 0 = file, 3 = generic, ... */
	user_addr_t name;               /* path / mach service / NULL */
	uint64_t flags;
	user_addr_t token;              /* MINIMAC_SB_TOKEN+ bytes */
	int64_t pid;
	uint64_t extra;
};

struct minimac_sb_consume {
	user_addr_t token;
	uint64_t length;                /* includes NUL */
	user_addr_t handle;             /* int64_t * */
};

static uint64_t minisandbox_sb_serial;
static int minisandbox_sb_on = -1;
/* Wave 6: quiet routine success logs & deflect mobileassetd RestoreOS /dev/console flood by default;
 * boot-arg minisandbox_log=1 restores legacy verbose output (0 new default boot-args). */
static TUNABLE(uint32_t, minisandbox_log_verbose, "minisandbox_log", 0);

static bool
minisandbox_ext_enabled(void)
{
	if (minisandbox_sb_on < 0) {
		int on = 1;
		(void)PE_parse_boot_argn("sweet_sb_ext", &on, sizeof(on));
		minisandbox_sb_on = (on != 0);
	}
	return minisandbox_sb_on != 0;
}

static void
minisandbox_sb_log(struct proc *p, bool is_issue, const char *what, const char *detail, int error)
{
	if (!rw_msbx_record_sb_op(&minisandbox_state, is_issue, error, minisandbox_log_verbose)) {
		return;
	}
	printf("minisandbox: %s %s %s -> %d\n",
	    p != NULL ? p->p_comm : "?", what, detail != NULL ? detail : "?", error);
}

static int
minisandbox_extension_issue(struct proc *p, user_addr_t arg)
{
	struct minimac_sb_issue a;
	char cls[128];
	size_t len = 0;
	int error = copyin(arg, &a, sizeof(a));
	char *name = NULL;
	char *token = NULL;

	if (!error) {
		error = copyinstr(a.class_name, cls, sizeof(cls), &len);
	}
	if (error) {
		minisandbox_sb_log(p, true, "issue", "(unreadable)", error);
		return error;
	}
	name = kalloc_data(MAXPATHLEN, Z_WAITOK | Z_ZERO);
	token = kalloc_data(MINIMAC_SB_TOKEN, Z_WAITOK | Z_ZERO);
	if (name == NULL || token == NULL) {
		error = ENOMEM;
	} else if (a.name != 0 && copyinstr(a.name, name, MAXPATHLEN, &len) != 0) {
		name[0] = '\0';
	}
	if (!error && a.token == 0) {
		error = EFAULT;
	}
	if (!error) {
		const uint64_t serial = __atomic_add_fetch(&minisandbox_sb_serial, 1, __ATOMIC_RELAXED);
		uint64_t h = serial * 0x9e3779b97f4a7c15ULL ^ ((uint64_t)strlen(cls) << 48);
		uint64_t w[4];
		int n;

		for (unsigned i = 0; i < 4; i++) {
			h ^= h >> 31;
			h *= 0xbf58476d1ce4e5b9ULL;
			w[i] = h ^ (h >> 29);
		}
		n = snprintf(token, MINIMAC_SB_TOKEN,
		    "%016llx%016llx%016llx%016llx;00;00000000;00000000;00000000;%016llx;%s;01;%08llx;%016llx;%s",
		    (unsigned long long)w[0], (unsigned long long)w[1],
		    (unsigned long long)w[2], (unsigned long long)w[3],
		    (unsigned long long)strlen(cls), cls,
		    (unsigned long long)a.type, (unsigned long long)serial, name);
		error = (n <= 0 || n >= MINIMAC_SB_TOKEN) ? ENAMETOOLONG :
		    copyout(token, a.token, (size_t)n + 1);
	}
	minisandbox_sb_log(p, true, "issue", cls, error);
	if (name != NULL) {
		kfree_data(name, MAXPATHLEN);
	}
	if (token != NULL) {
		kfree_data(token, MINIMAC_SB_TOKEN);
	}
	return error;
}

static int
minisandbox_extension_consume(struct proc *p, user_addr_t arg)
{
	struct minimac_sb_consume a;
	int error = copyin(arg, &a, sizeof(a));

	if (!error && a.handle == 0) {
		error = EFAULT;
	}
	if (!error) {
		const int64_t handle = (int64_t)__atomic_add_fetch(&minisandbox_sb_serial, 1, __ATOMIC_RELAXED);
		error = copyout(&handle, a.handle, sizeof(handle));
	}
	minisandbox_sb_log(p, false, "consume", "token", error);
	return error;
}

/*
 * SANDBOX_SYSCALL_CHECK (call == 2): libsystem_sandbox!_sandbox_check_common.
 * BlastDoor services (MessagesBlastDoorService / IDSBlastDoorService) assert
 * sandbox_check(getpid(), NULL, 0) == 1 at startup; report confined=1 ONLY
 * for BlastDoor processes so cfprefsd's non-sandboxed senders stay untouched.
 */
#define SANDBOX_SYSCALL_CHECK 2

struct minimac_sb_check {
	user_addr_t out_result;         /* +0x00: uint64_t * */
	int64_t     pid;                /* +0x08: target pid */
	user_addr_t operation;          /* +0x10: const char * (NULL => "is sandboxed?") */
};

static int
minisandbox_sandbox_check(user_addr_t arg)
{
	struct minimac_sb_check a;
	proc_t tp;
	bool is_blastdoor;
	bool is_self = false;
	unsigned int valcat = CS_VALIDATION_CATEGORY_INVALID;
	char opbuf[32];
	const char *op_str = NULL;

	if (copyin(arg, &a, sizeof(a)) != 0) {
		return 0;
	}
	if (a.out_result == 0 || a.pid <= 0 || a.pid > INT_MAX) {
		return 0;
	}
	tp = proc_find((int)a.pid);
	if (tp == PROC_NULL) {
		return 0;
	}
	is_self = (tp == current_proc());
	is_blastdoor = (strnstr(tp->p_name, "BlastDoor", sizeof(tp->p_name)) != NULL) ||
	    (strnstr(tp->p_comm, "BlastDoo", sizeof(tp->p_comm)) != NULL);
	if (hakios_hide_jb_apps != 0u) {
		(void)csproc_get_validation_category(tp, &valcat);
	}
	proc_rele(tp);
	if (a.operation == 0) {
		bool deny = is_blastdoor ||
		    rw_msbx_sandbox_check_should_deny((uint32_t)valcat, NULL, is_self, hakios_hide_jb_apps);
		if (rw_jb_diag_proc_matches(current_proc())) {
			rw_jb_diag_push('B', deny ? '1' : '0', "NULL");
		}
		if (deny) {
			const uint64_t confined = 1;
			(void)copyout(&confined, a.out_result, sizeof(confined));
		}
		return 0;
	}
	if (valcat == CS_VALIDATION_CATEGORY_APP_STORE && hakios_hide_jb_apps != 0u) {
		size_t oplen = 0;
		opbuf[0] = '\0';
		if (copyinstr(a.operation, opbuf, sizeof(opbuf), &oplen) == 0) {
			op_str = opbuf;
		}
		bool deny = (op_str != NULL &&
		    rw_msbx_sandbox_check_should_deny((uint32_t)valcat, op_str, is_self, hakios_hide_jb_apps));
		if (rw_jb_diag_proc_matches(current_proc())) {
			rw_jb_diag_push('B', deny ? '1' : '0', op_str != NULL ? op_str : "?");
		}
		if (deny) {
			const uint64_t denied = 1;
			(void)copyout(&denied, a.out_result, sizeof(denied));
		}
	}
	return 0;
}

static int
minisandbox_policy_syscall(struct proc *p, int call, user_addr_t arg)
{
	const bool answered = (call == SANDBOX_SYSCALL_CHECK) ||
	    (call == SANDBOX_SYSCALL_CONTAINER_PATH) ||
	    (minisandbox_ext_enabled() &&
	    (call == SANDBOX_SYSCALL_EXTENSION_ISSUE || call == SANDBOX_SYSCALL_EXTENSION_CONSUME));

	if (rw_msbx_record_syscall_first_seen(&minisandbox_state, call, minisandbox_log_verbose)) {
		printf("minisandbox: request %d (first seen from %s[%d]): %s\n", call, p->p_comm, proc_getpid(p),
		    answered ? "answered" : "allowed");
	}
	if (call == SANDBOX_SYSCALL_CHECK) {
		return minisandbox_sandbox_check(arg);
	}
	if (call == SANDBOX_SYSCALL_CONTAINER_PATH) {
		return minisandbox_container_path(arg);
	}
	if (minisandbox_ext_enabled()) {
		if (call == SANDBOX_SYSCALL_EXTENSION_ISSUE) {
			return minisandbox_extension_issue(p, arg);
		}
		if (call == SANDBOX_SYSCALL_EXTENSION_CONSUME) {
			return minisandbox_extension_consume(p, arg);
		}
	}
	return 0;
}

/*
 * Privileges for processes that are not root. On a device the sandbox hands them out by
 * entitlement: a privilege is granted to a process whose code signature has the entitlement
 * that goes with it. The table is the same pairing: the names are the entitlements iOS's own
 * programs carry for them (dasd "vm-pressure-level", symptomsd and aggregated
 * com.apple.private.network.statistics, mediaserverd and mDNSResponder
 * com.apple.private.network.socket-delegate -- without which NECP said "does not hold the
 * necessary entitlement to delegate network traffic" -- and so on).
 *
 * That NECP line is worth knowing for what it is NOT: it costs nothing. The macro that prints it
 * (bsd/net/necp.c, NECP_VERIFY_DELEGATION_ENTITLEMENT) only breaks out of the parameter it was
 * reading, so the delegation is dropped and the policy is matched against the caller itself; no
 * error is returned and no connection is refused. A session where trustd prints it four hundred
 * times is a session where trustd's own connections all go through. A stock iPhone prints it too.
 * It is noise, not a wall -- do not go looking for a daemon's missing network behind it.
 *
 *   PRIV_WORK_INTERVAL    is granted to every process, entitlement or not: telling the scheduler
 *                         about the work of drawing a frame. UIKit does it as soon as anything
 *                         scrolls, and takes a refusal for a programming error ("Failed to create
 *                         work interval"): SpringBoard died of it on the first swipe between
 *                         pages of the home screen.
 *
 * Whatever is refused is said once, to learn what there is. Boot-arg privs=0: only
 * PRIV_WORK_INTERVAL, as before.
 */
extern kern_return_t miniamfi_entitlement_boolean(struct proc *proc, const char *name);

static const struct {
	int priv;
	const char *entitlement;
} minisandbox_privileges[] = {
	{ PRIV_PROC_UUID_POLICY, "com.apple.private.kernel.uuid-policy" },
	{ PRIV_GLOBAL_PROC_INFO, "com.apple.private.kernel.global-proc-info" },
	{ PRIV_SYSTEM_OVERRIDE, "com.apple.private.kernel.system-override" },
	{ PRIV_HW_DEBUG_DATA, "com.apple.private.kernel.hw-debug-data" },
	{ PRIV_SELECTIVE_FORCED_IDLE, "com.apple.private.kernel.selective-forced-idle" },
	{ PRIV_DARKBOOT, "com.apple.private.kernel.darkboot" },
	{ PRIV_AUDIO_LATENCY, "com.apple.private.kernel.audio_latency" },
	{ PRIV_KTRACE_BACKGROUND, "com.apple.private.kernel.ktrace-background" },
	{ PRIV_SETPRIORITY_DARWIN_ROLE, "com.apple.private.kernel.setpriority-darwin-role" },
	{ PRIV_PACKAGE_EXTENSIONS, "com.apple.private.kernel.set-package-extensions" },
	{ PRIV_TRIM_ACTIVE_FILE, "com.apple.private.apfs.trim-active-file" },
	{ PRIV_PROC_CPUMON_OVERRIDE, "com.apple.private.kernel.override-cpumon" },
	{ PRIV_VM_PRESSURE, "vm-pressure-level" },
	{ PRIV_VM_JETSAM, "com.apple.private.kernel.jetsam" },
	{ PRIV_NET_PRIVILEGED_TRAFFIC_CLASS, "com.apple.private.network.privileged-traffic-class" },
	{ PRIV_NET_PRIVILEGED_SOCKET_DELEGATE, "com.apple.private.network.socket-delegate" },
	{ PRIV_NET_INTERFACE_CONTROL, "com.apple.private.network.interface-control" },
	{ PRIV_NET_PRIVILEGED_NETWORK_STATISTICS, "com.apple.private.network.statistics" },
	{ PRIV_NET_PRIVILEGED_NECP_POLICIES, "com.apple.private.necp.policies" },
	{ PRIV_NET_RESTRICTED_AWDL, "com.apple.private.network.awdl.restricted" },
	{ PRIV_NET_QOSMARKING_POLICY_OVERRIDE, "com.apple.private.network.qos-marking-policy-override" },
	{ PRIV_NET_RESTRICTED_MULTIPATH_EXTENDED, "com.apple.developer.networking.multipath_extended" },
	{ PRIV_NET_RESTRICTED_ROUTE_NC_READ, "com.apple.developer.networking.route_nc_read" },
	{ PRIV_NET_VALIDATED_RESOLVER, "com.apple.private.validated-resolver" },
	{ PRIV_NET_CUSTOM_PROTOCOL, "com.apple.developer.networking.custom-protocol" },
	{ PRIV_NET_PRIVILEGED_NECP_DROP_ALL_BYPASS, "com.apple.private.necp.drop_all_bypass" },
	{ PRIV_NET_PRIVILEGED_IPSEC_WAKE_PACKET, "com.apple.private.network.ipsec-wake-packet" },
	{ PRIV_NETINET_RESERVEDPORT, "com.apple.private.network.reserved-port" },
	{ PRIV_NETINET_TCP_KA_OFFLOAD, "com.apple.developer.networking.tcp_ka_offload" },
	{ PRIV_SKYWALK_REGISTER_USER_PIPE, "com.apple.private.skywalk.register-user-pipe" },
	{ PRIV_SKYWALK_REGISTER_KERNEL_PIPE, "com.apple.private.skywalk.register-kernel-pipe" },
	{ PRIV_SKYWALK_REGISTER_NET_IF, "com.apple.private.skywalk.register-net-if" },
	{ PRIV_SKYWALK_REGISTER_FLOW_SWITCH, "com.apple.private.skywalk.register-flow-switch" },
	{ PRIV_SKYWALK_OBSERVE_ALL, "com.apple.private.skywalk.observe-all" },
	{ PRIV_SKYWALK_OBSERVE_STATS, "com.apple.private.skywalk.observe-stats" },
	{ PRIV_VFS_OPEN_BY_ID, "com.apple.private.vfs.open-by-id" },
	{ PRIV_VFS_MOVE_DATA_EXTENTS, "com.apple.private.vfs.move-data-extents" },
	{ PRIV_VFS_SNAPSHOT, "com.apple.private.vfs.snapshot" },
	{ PRIV_VFS_DATALESS_RESOLVER, "com.apple.private.vfs.dataless-resolver" },
	{ PRIV_VFS_SETSIZE, "com.apple.private.vfs.setsize" },
};
static TUNABLE(uint32_t, minisandbox_by_entitlement, "privs", 1);

static int
minisandbox_priv_grant(kauth_cred_t cred, int priv)
{
	proc_t proc = current_proc();

	/*
	 * Wave-56: PRIV_PROC_CPUMON_OVERRIDE MUST require root (kern_priv.c) or the
	 * com.apple.private.kernel.override-cpumon entitlement (minisandbox_privileges[])
	 * so unprivileged 3rd-party apps cannot disable/escape XNU's CPU monitor.
	 * Wave-57c: Withhold blanket PRIV_GLOBAL_PROC_INFO from App Store apps so
	 * proc_listpids()/KERN_PROC_ALL cannot enumerate system/non-stock daemons.
	 */
	if (priv == PRIV_WORK_INTERVAL) {
		return 0;
	}
	if (priv == PRIV_GLOBAL_PROC_INFO) {
		unsigned int valcat = CS_VALIDATION_CATEGORY_INVALID;
		if (hakios_hide_jb_apps != 0u && proc != PROC_NULL &&
		    csproc_get_validation_category(proc, &valcat) == 0 &&
		    rw_msbx_should_deny_app_global_proc_info(&minisandbox_state, (uint32_t)valcat,
		    hakios_hide_jb_apps)) {
			if (rw_jb_diag_proc_matches(proc)) {
				rw_jb_diag_push('P', 'D', "PRIV_GLOBAL_PROC_INFO");
			}
			return EPERM;
		}
		return 0;
	}
	/* (the entitlements are the current process's: only for a question about its own credential) */
	for (unsigned i = 0; minisandbox_by_entitlement && cred == kauth_cred_get() &&
	    i < sizeof(minisandbox_privileges) / sizeof(minisandbox_privileges[0]); i++) {
		if (minisandbox_privileges[i].priv == priv) {
			if (miniamfi_entitlement_boolean(proc, minisandbox_privileges[i].entitlement) == KERN_SUCCESS) {
				return 0;
			}
			break;
		}
	}
	if (rw_msbx_record_priv_refused(&minisandbox_state, (int32_t)priv)) {
		printf("minisandbox: privilege %d refused to %s[%d] (first time)\n", priv, proc->p_comm,
		    proc_getpid(proc));
	}
	return EPERM;
}

/*
 * Wave 7 (primary root-cause fix): Prevent mobileassetd's stock 23G90 libimage4.dylib
 * from misdetecting RestoreOS ramdisk mode via sysctl("kern.bootargs") ("rd=md0").
 * Unlike mac_vnode_check_open() (which short-circuits when cred == proc_ucred_unsafe(kernproc)
 * for uid=0 root daemons under label-free MiniSandbox), mac_system_check_sysctlbyname()
 * has NO mac_cred_check_enforce() gate and runs unconditionally for both sysctlbyname()
 * and sysctlnametomib()+sysctl(mib) (bsd/kern/kern_newsysctl.c:1623-1785).
 * Stock libimage4 os_parse_boot_arg_{int,string} handles EPERM NULL-safely (returns 0 /
 * not found), keeping __darwin_runtime_log on stock os_log (335 AppleImage4 lines -> 0).
 */
static int
minisandbox_system_check_sysctlbyname(__unused kauth_cred_t cred,
    const char *namestring, __unused int *name, __unused size_t namelen,
    __unused user_addr_t oldctl, __unused size_t oldlen,
    user_addr_t newctl, size_t newlen)
{
	if (namestring == NULL || newctl != 0 || newlen != 0) {
		return 0;
	}
	proc_t proc = current_proc();
	bool diag = (proc != PROC_NULL && rw_jb_diag_proc_matches(proc) &&
	    !rw_msbx_jb_diag_sysctl_is_noise(namestring));
	if (namestring[0] != 'k') {
		if (diag) {
			rw_jb_diag_push('S', 'P', namestring);
		}
		return 0;
	}
	bool is_bootargs = (strcmp(namestring, RW_MSBX_BOOTARGS_SYSCTL) == 0);
	bool is_cand = is_bootargs ||
	    strcmp(namestring, RW_MSBX_EXEC_INJECT_SYSCTL) == 0 ||
	    strncmp(namestring, "kern.proc.", 10u) == 0;
	if (!is_cand) {
		if (diag) {
			rw_jb_diag_push('S', 'P', namestring);
		}
		return 0;
	}
	if (proc == PROC_NULL) {
		return 0;
	}
	if (is_bootargs && minisandbox_log_verbose == 0u &&
	    rw_msbx_should_deny_bootargs_sysctl(&minisandbox_state, namestring,
	    false, proc->p_comm, proc->p_name, minisandbox_log_verbose)) {
		return EPERM;
	}
	if (hakios_hide_jb_apps != 0u) {
		unsigned int valcat = CS_VALIDATION_CATEGORY_INVALID;
		if (csproc_get_validation_category(proc, &valcat) == 0 &&
		    rw_msbx_should_deny_app_sysctl(&minisandbox_state, (uint32_t)valcat,
		    namestring, false, hakios_hide_jb_apps)) {
			if (diag) {
				rw_jb_diag_push('S', 'D', namestring);
			}
			return EPERM;
		}
	}
	if (diag) {
		rw_jb_diag_push('S', 'P', namestring);
	}
	return 0;
}

/*
 * Wave 6 (defense-in-depth Layer 2) + Wave 57 (App Store container-escape write guard):
 *   1. Deflect mobileassetd /dev/console write flood (VCHR rdev==0).
 *   2. Deny App Store third-party apps opening regular files for write outside
 *      their sandbox containers (e.g. /private/var/tmp/..., /private/jailbreak.txt).
 */
static int
minisandbox_vnode_check_open(__unused kauth_cred_t cred, struct vnode *vp,
    __unused struct label *label, int acc_mode)
{
	if (vp == NULL) {
		return 0;
	}
	if ((acc_mode & FWRITE) == 0) {
		if (vp->v_type == VDIR && hakios_hide_jb_apps != 0u) {
			proc_t proc = current_proc();
			unsigned int valcat = CS_VALIDATION_CATEGORY_INVALID;
			if (proc != PROC_NULL &&
			    csproc_get_validation_category(proc, &valcat) == 0 &&
			    valcat == CS_VALIDATION_CATEGORY_APP_STORE) {
				char pathbuf[256];
				int pathlen = (int)sizeof(pathbuf);
				if (vn_getpath(vp, pathbuf, &pathlen) == 0) {
					bool deny = rw_msbx_should_deny_app_dir_read(&minisandbox_state,
					    (uint32_t)valcat, pathbuf, hakios_hide_jb_apps);
					if (rw_jb_diag_proc_matches(proc) &&
					    (deny || !rw_msbx_jb_diag_path_is_noise(pathbuf))) {
						rw_jb_diag_push('O', deny ? 'D' : 'P', pathbuf);
					}
					if (deny) {
						return EPERM;
					}
				}
			}
		}
		return 0;
	}
	if (vp->v_type == VCHR) {
		uint32_t rdev = (uint32_t)vnode_specrdev(vp);
		if (rdev != RW_MSBX_CONSOLE_RDEV) {
			return 0;
		}
		proc_t proc = current_proc();
		if (proc == PROC_NULL) {
			return 0;
		}
		if (rw_msbx_should_deny_console_open(&minisandbox_state, true, rdev, acc_mode,
		    proc->p_comm, proc->p_name, minisandbox_log_verbose)) {
			return EPERM;
		}
		return 0;
	}
	if (vp->v_type == VREG && hakios_hide_jb_apps != 0u) {
		proc_t proc = current_proc();
		unsigned int valcat = CS_VALIDATION_CATEGORY_INVALID;
		if (proc == PROC_NULL ||
		    csproc_get_validation_category(proc, &valcat) != 0 ||
		    valcat != CS_VALIDATION_CATEGORY_APP_STORE) {
			return 0;
		}
		char pathbuf[384];
		int pathlen = (int)sizeof(pathbuf);
		if (vn_getpath(vp, pathbuf, &pathlen) == 0) {
			bool deny = rw_msbx_should_deny_app_write(&minisandbox_state, (uint32_t)valcat,
			    pathbuf, false, hakios_hide_jb_apps);
			if (rw_jb_diag_proc_matches(proc) && (deny || !rw_msbx_jb_diag_path_is_noise(pathbuf))) {
				rw_jb_diag_push('W', deny ? 'D' : 'P', pathbuf);
			}
			if (deny) {
				return EPERM;
			}
		}
	}
	return 0;
}

static int
minisandbox_vnode_check_create(__unused kauth_cred_t cred, struct vnode *dvp,
    __unused struct label *dlabel, __unused struct componentname *cnp,
    __unused struct vnode_attr *vap)
{
	if (hakios_hide_jb_apps == 0u || dvp == NULL) {
		return 0;
	}
	proc_t proc = current_proc();
	unsigned int valcat = CS_VALIDATION_CATEGORY_INVALID;
	if (proc == PROC_NULL ||
	    csproc_get_validation_category(proc, &valcat) != 0 ||
	    valcat != CS_VALIDATION_CATEGORY_APP_STORE) {
		return 0;
	}
	char pathbuf[384];
	int pathlen = (int)sizeof(pathbuf);
	if (vn_getpath(dvp, pathbuf, &pathlen) == 0) {
		bool deny = rw_msbx_should_deny_app_write(&minisandbox_state, (uint32_t)valcat,
		    pathbuf, true, hakios_hide_jb_apps);
		if (rw_jb_diag_proc_matches(proc) && (deny || !rw_msbx_jb_diag_path_is_noise(pathbuf))) {
			rw_jb_diag_push('K', deny ? 'D' : 'P', pathbuf);
		}
		if (deny) {
			return EPERM;
		}
	}
	return 0;
}

static int
minisandbox_vnode_check_access(__unused kauth_cred_t cred, struct vnode *vp,
    __unused struct label *label, int acc_mode)
{
	if (hakios_hide_jb_apps == 0u || vp == NULL || (acc_mode & VWRITE) == 0) {
		return 0;
	}
	proc_t proc = current_proc();
	unsigned int valcat = CS_VALIDATION_CATEGORY_INVALID;
	if (proc == PROC_NULL ||
	    csproc_get_validation_category(proc, &valcat) != 0 ||
	    valcat != CS_VALIDATION_CATEGORY_APP_STORE) {
		return 0;
	}
	char pathbuf[384];
	int pathlen = (int)sizeof(pathbuf);
	if (vn_getpath(vp, pathbuf, &pathlen) == 0) {
		bool deny = rw_msbx_should_deny_app_write(&minisandbox_state, (uint32_t)valcat,
		    pathbuf, false, hakios_hide_jb_apps);
		if (rw_jb_diag_proc_matches(proc) && (deny || !rw_msbx_jb_diag_path_is_noise(pathbuf))) {
			rw_jb_diag_push('X', deny ? 'D' : 'P', pathbuf);
		}
		if (deny) {
			return EACCES;
		}
	}
	return 0;
}

static int
minisandbox_vnode_check_readdir(__unused kauth_cred_t cred, struct vnode *dvp,
    __unused struct label *dlabel)
{
	if (hakios_hide_jb_apps == 0u || dvp == NULL) {
		return 0;
	}
	proc_t proc = current_proc();
	unsigned int valcat = CS_VALIDATION_CATEGORY_INVALID;
	if (proc == PROC_NULL ||
	    csproc_get_validation_category(proc, &valcat) != 0 ||
	    valcat != CS_VALIDATION_CATEGORY_APP_STORE) {
		return 0;
	}
	char pathbuf[384];
	int pathlen = (int)sizeof(pathbuf);
	if (vn_getpath(dvp, pathbuf, &pathlen) == 0) {
		bool deny = rw_msbx_should_deny_app_readdir(&minisandbox_state, (uint32_t)valcat,
		    pathbuf, hakios_hide_jb_apps);
		if (rw_jb_diag_proc_matches(proc) && (deny || !rw_msbx_jb_diag_path_is_noise(pathbuf))) {
			rw_jb_diag_push('R', deny ? 'D' : 'P', pathbuf);
		}
		if (deny) {
			return EPERM;
		}
	}
	return 0;
}

static int
minisandbox_proc_check_fork(__unused kauth_cred_t cred, struct proc *proc)
{
	if (hakios_hide_jb_apps == 0u || proc == PROC_NULL) {
		return 0;
	}
	unsigned int valcat = CS_VALIDATION_CATEGORY_INVALID;
	if (csproc_get_validation_category(proc, &valcat) != 0) {
		return 0;
	}
	if (rw_msbx_should_deny_app_fork(&minisandbox_state, (uint32_t)valcat,
	    hakios_hide_jb_apps)) {
		if (rw_jb_diag_proc_matches(proc)) {
			rw_jb_diag_push('F', 'D', "fork");
		}
		return EPERM;
	}
	return 0;
}

static int
minisandbox_socket_check_connect(__unused kauth_cred_t cred, __unused socket_t so,
    __unused struct label *socklabel, struct sockaddr *addr)
{
	if (hakios_hide_jb_apps == 0u || addr == NULL) {
		return 0;
	}
	uint32_t fam = (uint32_t)addr->sa_family;
	uint16_t port = 0u;
	uint32_t ipv4 = 0u;
	const uint8_t *ipv6 = NULL;
	bool is_lo = false;
	if (fam == AF_INET) {
		if (addr->sa_len < sizeof(struct sockaddr_in)) {
			return 0;
		}
		const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
		port = ntohs(sin->sin_port);
		ipv4 = ntohl(sin->sin_addr.s_addr);
		is_lo = rw_msbx_is_loopback_ipv4(ipv4);
	} else if (fam == AF_INET6) {
		if (addr->sa_len < sizeof(struct sockaddr_in6)) {
			return 0;
		}
		const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
		port = ntohs(sin6->sin6_port);
		ipv6 = (const uint8_t *)&sin6->sin6_addr;
		is_lo = rw_msbx_is_loopback_ipv6(ipv6);
	} else {
		return 0;
	}
	if (!is_lo) {
		return 0;
	}
	proc_t proc = current_proc();
	bool diag = (proc != PROC_NULL && rw_jb_diag_proc_matches(proc));
	if (!rw_msbx_is_jb_probe_port(port)) {
		if (diag) {
			rw_jb_diag_push_port('P', port);
		}
		return 0;
	}
	unsigned int valcat = CS_VALIDATION_CATEGORY_INVALID;
	if (proc == PROC_NULL || csproc_get_validation_category(proc, &valcat) != 0) {
		return 0;
	}
	if (rw_msbx_should_deny_app_connect(&minisandbox_state, (uint32_t)valcat,
	    fam, port, ipv4, ipv6, hakios_hide_jb_apps)) {
		if (diag) {
			rw_jb_diag_push_port('D', port);
		}
		return ECONNREFUSED;
	}
	return 0;
}

static int
minisandbox_iokit_check_filter_properties(__unused kauth_cred_t cred,
    __unused io_object_t entry)
{
	proc_t proc = current_proc();
	if (proc == PROC_NULL) {
		return 0;
	}
	if (rw_jb_diag_proc_matches(proc)) {
		return 1;
	}
	if (hakios_hide_jb_apps != 0u && rw_minimac_is_app_store_hidden(proc)) {
		return 1;
	}
	return 0;
}

static int
minisandbox_iokit_check_get_property(__unused kauth_cred_t cred,
    __unused io_object_t entry, const char *name)
{
	if (name == NULL || name[0] == '\0') {
		return 0;
	}
	proc_t proc = current_proc();
	if (proc == PROC_NULL) {
		return 0;
	}
	bool diag = rw_jb_diag_proc_matches(proc) && rw_msbx_iokit_prop_is_diag_interesting(name);
	bool deny = false;
	if (hakios_hide_jb_apps != 0u && rw_msbx_is_hidden_iokit_prop(name)) {
		unsigned int valcat = CS_VALIDATION_CATEGORY_INVALID;
		if (csproc_get_validation_category(proc, &valcat) == 0 &&
		    rw_msbx_should_deny_iokit_prop(&minisandbox_state, (uint32_t)valcat,
		    name, hakios_hide_jb_apps)) {
			deny = true;
		}
	}
	if (diag) {
		rw_jb_diag_push('I', deny ? 'D' : 'P', name);
	}
	return deny ? EPERM : 0;
}

static int
nx789j_minimac_stats_sysctl SYSCTL_HANDLER_ARGS
{
	(void)oidp;
	(void)arg1;
	(void)arg2;
	char line[448];
	uint64_t deny = __atomic_load_n(&minisandbox_state.img4ConsoleDenied, __ATOMIC_RELAXED);
	uint64_t ba_deny = __atomic_load_n(&minisandbox_state.img4BootargsDenied, __ATOMIC_RELAXED);
	uint64_t app_no_plat = __atomic_load_n(&minisandbox_state.appNoPlatformCount, __ATOMIC_RELAXED);
	uint64_t app_valcat = __atomic_load_n(&minisandbox_state.appValCatCount, __ATOMIC_RELAXED);
	uint64_t teamid_synth = __atomic_load_n(&minisandbox_state.teamidSynthCount, __ATOMIC_RELAXED);
	uint64_t jb_hide = __atomic_load_n(&minisandbox_state.jbHideCount, __ATOMIC_RELAXED);
	uint64_t jb_fork = __atomic_load_n(&minisandbox_state.jbForkDenyCount, __ATOMIC_RELAXED);
	uint64_t jb_wr = __atomic_load_n(&minisandbox_state.jbWriteDenyCount, __ATOMIC_RELAXED);
	uint64_t jb_port = __atomic_load_n(&minisandbox_state.jbPortDenyCount, __ATOMIC_RELAXED);
	uint64_t jb_sysctl = __atomic_load_n(&minisandbox_state.jbSysctlDenyCount, __ATOMIC_RELAXED);
	uint64_t jb_rd = __atomic_load_n(&minisandbox_state.jbReaddirDenyCount, __ATOMIC_RELAXED);
	uint64_t jb_mnt = __atomic_load_n(&minisandbox_state.jbMountHideCount, __ATOMIC_RELAXED);
	uint64_t jb_pi = __atomic_load_n(&minisandbox_state.jbProcInfoDenyCount, __ATOMIC_RELAXED);
	uint64_t jb_amfi = __atomic_load_n(&minisandbox_state.jbAmfiParityCount, __ATOMIC_RELAXED);
	uint64_t jb_iokit = __atomic_load_n(&minisandbox_state.jbIokitDenyCount, __ATOMIC_RELAXED);
	uint64_t iss_ok = __atomic_load_n(&minisandbox_state.sbIssueOk, __ATOMIC_RELAXED);
	uint64_t con_ok = __atomic_load_n(&minisandbox_state.sbConsumeOk, __ATOMIC_RELAXED);
	uint64_t sb_err = __atomic_load_n(&minisandbox_state.sbErrCount, __ATOMIC_RELAXED);
	uint64_t mask = __atomic_load_n(&minisandbox_state.seenSyscallMask, __ATOMIC_RELAXED);
	uint32_t pdeny = __atomic_load_n(&minisandbox_state.privSeenCount, __ATOMIC_RELAXED);
	int n = snprintf(line, sizeof(line),
	    "sb_ext=%u log=%u img4_cons_deny=%llu sb_ok=%llu/%llu sb_err=%llu req_mask=0x%llx priv_deny=%u img4_ba_deny=%llu app_no_plat=%llu app_valcat=%llu teamid_synth=%llu jb_hide=%llu jb_fork=%llu jb_wr=%llu jb_port=%llu jb_sysctl=%llu jb_rd=%llu jb_mnt=%llu jb_pi=%llu jb_amfi=%llu jb_iokit=%llu",
	    minisandbox_ext_enabled() ? 1u : 0u,
	    minisandbox_log_verbose != 0u ? 1u : 0u,
	    (unsigned long long)deny,
	    (unsigned long long)iss_ok,
	    (unsigned long long)con_ok,
	    (unsigned long long)sb_err,
	    (unsigned long long)mask,
	    (unsigned int)pdeny,
	    (unsigned long long)ba_deny,
	    (unsigned long long)app_no_plat,
	    (unsigned long long)app_valcat,
	    (unsigned long long)teamid_synth,
	    (unsigned long long)jb_hide,
	    (unsigned long long)jb_fork,
	    (unsigned long long)jb_wr,
	    (unsigned long long)jb_port,
	    (unsigned long long)jb_sysctl,
	    (unsigned long long)jb_rd,
	    (unsigned long long)jb_mnt,
	    (unsigned long long)jb_pi,
	    (unsigned long long)jb_amfi,
	    (unsigned long long)jb_iokit);
	if (n < 0) {
		return EINVAL;
	}
	size_t outlen = ((size_t)n < sizeof(line)) ? (size_t)n + 1u : sizeof(line);
	return SYSCTL_OUT(req, line, outlen);
}

static SYSCTL_PROC(_hw, OID_AUTO, nx789j_minimac_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, nx789j_minimac_stats_sysctl, "A",
    "NX789J minimac/minisandbox non-PII policy telemetry");

static int
nx789j_jb_diag_comm_sysctl SYSCTL_HANDLER_ARGS
{
	(void)oidp;
	(void)arg1;
	(void)arg2;
	char cur[32];
	memcpy(cur, rw_jb_diag_comm, sizeof(cur));
	cur[sizeof(cur) - 1u] = '\0';
	int err = sysctl_handle_string(oidp, cur, sizeof(cur), req);
	if (err == 0 && req->newptr != USER_ADDR_NULL) {
		__atomic_store_n(&rw_jb_diag_enabled, 0u, __ATOMIC_RELEASE);
		memset(rw_jb_diag_ring, 0, sizeof(rw_jb_diag_ring));
		__atomic_store_n(&rw_jb_diag_count, 0u, __ATOMIC_RELEASE);
		__atomic_store_n(&rw_jb_diag_total, 0u, __ATOMIC_RELEASE);
		memset(rw_jb_diag2_ring, 0, sizeof(rw_jb_diag2_ring));
		__atomic_store_n(&rw_jb_diag2_count, 0u, __ATOMIC_RELEASE);
		__atomic_store_n(&rw_jb_diag2_total, 0u, __ATOMIC_RELEASE);
		size_t n = strnlen(cur, sizeof(cur) - 1u);
		while (n > 0u && (cur[n - 1u] == '\n' || cur[n - 1u] == '\r' || cur[n - 1u] == ' ')) {
			cur[--n] = '\0';
		}
		if (n == 1u && cur[0] == '0') {
			cur[0] = '\0';
			n = 0u;
		}
		memcpy(rw_jb_diag_comm, cur, sizeof(rw_jb_diag_comm));
		if (n > 0u) {
			__atomic_store_n(&rw_jb_diag_enabled, 1u, __ATOMIC_RELEASE);
		}
	}
	return err;
}

static int
nx789j_jb_diag_fmt_ring(struct sysctl_req *req, const char *label,
    char ring[RW_JB_DIAG_SLOTS][RW_JB_DIAG_ENTRY_LEN],
    uint32_t *cntp, uint32_t *totp)
{
	char out[1980];
	uint32_t cnt = __atomic_load_n(cntp, __ATOMIC_ACQUIRE);
	uint32_t tot = __atomic_load_n(totp, __ATOMIC_RELAXED);
	uint32_t shown = (cnt < RW_JB_DIAG_SLOTS) ? cnt : RW_JB_DIAG_SLOTS;
	int pos = snprintf(out, sizeof(out), "%s comm=%s uniq=%u tot=%u\n",
	    label,
	    rw_jb_diag_comm[0] != '\0' ? rw_jb_diag_comm : "<off>",
	    (unsigned int)cnt, (unsigned int)tot);
	if (pos < 0) {
		return EINVAL;
	}
	for (uint32_t i = 0u; i < shown && (size_t)pos + 4u < sizeof(out); i++) {
		int w = snprintf(out + pos, sizeof(out) - (size_t)pos, "%s\n", ring[i]);
		if (w <= 0) {
			break;
		}
		if ((size_t)pos + (size_t)w >= sizeof(out)) {
			pos = (int)sizeof(out) - 1;
			break;
		}
		pos += w;
	}
	return SYSCTL_OUT(req, out, (size_t)pos + 1u);
}

static int
nx789j_jb_diag_log_sysctl SYSCTL_HANDLER_ARGS
{
	(void)oidp;
	(void)arg1;
	(void)arg2;
	return nx789j_jb_diag_fmt_ring(req, "ringA", rw_jb_diag_ring,
	    &rw_jb_diag_count, &rw_jb_diag_total);
}

static int
nx789j_jb_diag_log2_sysctl SYSCTL_HANDLER_ARGS
{
	(void)oidp;
	(void)arg1;
	(void)arg2;
	return nx789j_jb_diag_fmt_ring(req, "ringB", rw_jb_diag2_ring,
	    &rw_jb_diag2_count, &rw_jb_diag2_total);
}

static SYSCTL_PROC(_hw, OID_AUTO, nx789j_jb_diag_comm,
    CTLTYPE_STRING | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, nx789j_jb_diag_comm_sysctl, "A",
    "NX789J opt-in per-process jailbreak probe audit target comm (root-only)");

static SYSCTL_PROC(_hw, OID_AUTO, nx789j_jb_diag_log,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, nx789j_jb_diag_log_sysctl, "A",
    "NX789J opt-in deduplicated high-signal jailbreak probe audit ring A");

static SYSCTL_PROC(_hw, OID_AUTO, nx789j_jb_diag_log2,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, nx789j_jb_diag_log2_sysctl, "A",
    "NX789J opt-in deduplicated missing-path probe audit ring B");

static const struct mac_policy_ops minisandbox_ops = {
	.mpo_policy_syscall = minisandbox_policy_syscall,
	.mpo_system_check_sysctlbyname = minisandbox_system_check_sysctlbyname,
	.mpo_priv_grant = minisandbox_priv_grant,
	.mpo_proc_check_fork = minisandbox_proc_check_fork,
	.mpo_socket_check_connect = minisandbox_socket_check_connect,
	.mpo_vnode_check_open = minisandbox_vnode_check_open,
	.mpo_vnode_check_create = minisandbox_vnode_check_create,
	.mpo_vnode_check_access = minisandbox_vnode_check_access,
	.mpo_vnode_check_readdir = minisandbox_vnode_check_readdir,
	.mpo_iokit_check_filter_properties = minisandbox_iokit_check_filter_properties,
	.mpo_iokit_check_get_property = minisandbox_iokit_check_get_property,
};

SECURITY_READ_ONLY_LATE(static struct mac_policy_conf) minisandbox_conf = {
	.mpc_name = "Sandbox",
	.mpc_fullname = "Seatbelt sandbox policy (stand-in)",
	.mpc_ops = &minisandbox_ops,
};
SECURITY_READ_ONLY_LATE(static mac_policy_handle_t) minisandbox_handle;

/* Called from kernel_bootstrap_thread() once the MAC framework is up. */
void
minimac_policy_init(void)
{
	mac_policy_register(&miniamfi_conf, &miniamfi_handle, NULL);
	mac_policy_register(&minisandbox_conf, &minisandbox_handle, NULL);
}
