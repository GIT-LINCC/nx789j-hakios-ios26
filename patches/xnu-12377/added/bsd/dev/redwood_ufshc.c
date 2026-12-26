/*
 * The phone's UFS host controller, driven from this kernel -- read only, next to UEFI's driver.
 *
 * Reading the storage through the loader (redwood_ufs.c) is one request at a time: Qualcomm's
 * UFSDxe reads synchronously on core 0, and its transfer request list has room for one request
 * only (UTRLBA points at a single descriptor, with UFSDxe's command descriptor right behind it,
 * where slots 8.. would be). The controller takes 32 at once. So for the length of a run this
 * kernel puts a list of its own into the controller: with nothing in flight, the list is stopped
 * (UTRLRSR 0), UTRLBA/UTRLBAU are pointed at the new one, the list is started again; at the end
 * (redwood_ufs_quiesce, from loader_return), what is in flight is waited for, the list stopped,
 * UEFI's address written back, the list started. The list and its command descriptors are in
 * memory the loader owns (it offers it in its page, with UEFI's address); the loader checks the
 * address on every way back from a run and puts UEFI's back itself if the kernel did not
 * (xnuloader/loader.c, hc_take_back), and neither reads nor writes for the kernel or for its log
 * while another list is in. While this kernel's list is in, it asks the loader for nothing.
 *
 * Nothing else of the controller is changed: no reset, no link startup, no UIC command, no
 * interrupt enable, aggregation, clock or power setting; the task management list is not
 * touched; IS and UTRLCNR are only read. UTRLCLR is written only to clear this kernel's own
 * slots when they do not finish at the end.
 *
 * Read only by construction: a command is made in a buffer of its own, and only one that passes
 * ufshc_permitted() is ever written into a slot; what the slot then holds is read back and must
 * be the same and pass again before the doorbell is rung. The whitelist checks three things of
 * every command: the SCSI operation (READ(10)/READ(16), TEST UNIT READY, REQUEST SENSE, INQUIRY,
 * READ CAPACITY(10/16), nothing else -- no query, no task management, no NOP), the data
 * direction in the request descriptor (from the device or none, never to it), and the command
 * UPIU's flags (never W); and the logical unit: never a well-known one (REPORT LUNS, BOOT, RPMB,
 * the device), and only those reads are allowed to go to now (ufshc_set_luns: LUN 0, where the
 * iOS volume is, unless a comparison with the loader's reads asks for more). A read's length in
 * the CDB must be what the UPIU expects. It is tried at the probe on made-up commands that must
 * pass or be refused. This file builds READ(10) and TEST UNIT READY only.
 *
 * Every slot of this list holds a whitelisted command at all times: TEST UNIT READY until it is
 * used for a read. Slot 0 is kept for the proof that the controller does read this list: after
 * every switch, before any read, slot 0's TEST UNIT READY is rung and must come back in this
 * list (its status written here). Were the controller still reading UEFI's list, the doorbell
 * would run UEFI's slot 0 instead -- so first UEFI's slot 0 must hold a read too (it does: the
 * loader's last use of the storage before a run is reading back the log it wrote), and the
 * proof costs nothing either way. Reads go in slots 1..31.
 *
 * The doorbell is rung only with interrupts off, after looking that this kernel's list is the
 * one in the controller and running, that the slot is free, and that the loader is not taking
 * the controller back (it says so in its page, then waits before it does).
 *
 * The list and the command descriptors are mapped here without caching (nothing of them is ever
 * in a cache line of this kernel's to be written back over what the controller writes); the data
 * buffers are this kernel's memory, cleaned and invalidated around every read.
 */
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <kern/thread_call.h>
#include <os/atomic_private.h>
#include <libkern/libkern.h>
#include <stdarg.h>
#include <mach/mach_types.h>
#include <mach/vm_param.h>
#include <machine/machine_routines.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/hakios_rpmh.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/systm.h>
#include <sys/sysctl.h>
#include <vm/vm_kern.h>
#include <vm/vm_kern_xnu.h>  /* xnu-12377: KMA_* / kmem_alloc moved to the internal header */
#include <vm/memory_types.h>
#include "redwood_ufshc.h"

/*
 * Layer 1 (compile-time) hardware write lock for NX789J /dev/ufs_var:
 * strictly LUN 0, absolute 4 KiB LBA [119,152,384, 123,870,976) = unixnu [14, 32 GiB).
 */
_Static_assert(UFSHC_NX_VAR_ABS_FIRST == 119152384ULL, "NX789J 14 GiB abs LBA mismatch");
_Static_assert(UFSHC_NX_VAR_ABS_END == 123870976ULL, "NX789J 32 GiB abs LBA mismatch");
_Static_assert(UFSHC_NX_VAR_BLOCKS == 4718592ULL, "NX789J 18.0 GiB block count mismatch");
_Static_assert(UFSHC_NX_VAR_BYTES == 19327352832ULL, "NX789J 18.0 GiB byte size mismatch");
_Static_assert(UFSHC_NX_VAR_ABS_END <= 0xffffffffULL, "abs LBA must fit SCSI READ(10)/WRITE(10)");

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern vm_offset_t ml_io_map_unmappable(vm_offset_t phys_addr, vm_size_t size, unsigned int flags);
extern uint64_t kvtophys(vm_offset_t va);       /* pmap_paddr_t */
extern boolean_t pmap_valid_address(uint64_t addr);
extern void FlushPoC_DcacheRegion(vm_offset_t va, size_t length);
extern void IOSleep(unsigned int milliseconds);
extern boolean_t ml_set_interrupts_enabled(boolean_t enable);
extern bool hakios_soc_is_sm8750(void);

#define UFSHC_PHYS          0x1d84000ULL        /* ufshc@1d84000, "ufs_mem", in the phone's Android device tree */
#define UFSHC_SIZE          0x3000

/* UFSHCI registers (JESD223). 0x38..0x48, the UIC error codes, clear when read: never read here. */
#define UFSHC_CAP           0x00
#define UFSHC_VER           0x08
#define UFSHC_HCDDID        0x10
#define UFSHC_HCPMID        0x14
#define UFSHC_AHIT          0x18
#define UFSHC_IS            0x20
#define UFSHC_IE            0x24
#define UFSHC_HCS           0x30
#define UFSHC_HCE           0x34
#define UFSHC_UTRIACR       0x4c
#define UFSHC_UTRLBA        0x50
#define UFSHC_UTRLBAU       0x54
#define UFSHC_UTRLDBR       0x58
#define UFSHC_UTRLCLR       0x5c
#define UFSHC_UTRLRSR       0x60
#define UFSHC_UTRLCNR       0x64
#define UFSHC_UTMRLBA       0x70
#define UFSHC_UTMRLBAU      0x74
#define UFSHC_UTMRLDBR      0x78
#define UFSHC_UTMRLRSR      0x80
#define UFSHC_UICCMD        0x90
#define UFSHC_UICCMDARG1    0x94
#define UFSHC_UICCMDARG2    0x98
#define UFSHC_UICCMDARG3    0x9c

#define CAP_NUTRS(c)        (((c) & 0x1f) + 1)
#define CAP_64AS            (1u << 24)
#define HCS_DP              (1u << 0)
#define HCS_UTRLRDY         (1u << 1)
#define HCS_UCRDY           (1u << 3)
#define IS_UCCS             (1u << 10)
#define IS_FATAL            ((1u << 2) | (1u << 11) | (1u << 12) | (1u << 16) | (1u << 17))  /* UE, DFES, UTPES, HCFES, SBFES */
#define UIC_CMD_DME_GET     0x01u

/* the request descriptor's first word: command type, data direction */
#define UTRD_CT_MASK        0xf0000000u
#define UTRD_CT_UFS         (1u << 28)
#define UTRD_DD_MASK        (3u << 25)
#define UTRD_DD_NONE        (0u << 25)
#define UTRD_DD_OUT         (1u << 25)          /* host to device: never */
#define UTRD_DD_IN          (2u << 25)
#define OCS_SUCCESS         0x0
#define OCS_INVALID         0xf

#define UPIU_COMMAND        0x01
#define UPIU_RESPONSE       0x21
#define UPIU_FLAG_READ      0x40
#define UPIU_FLAG_WRITE     0x20
#define LUN_WELL_KNOWN      0x80

#define SLOTS               32                  /* this kernel's list */
#define SLOT_PROOF          0
#define UFSHC_WRITE_MAX_INFLIGHT 16u            /* Wave-61: cap per-write concurrency at 16/31 slots so >=15 slots stay free for UI/APFS reads */
#define UFSHC_POLLER_SPIN_US     1000u          /* Wave-61: tight-yield up to 1 ms, then short sleep during slow NAND flush/GC */
#define UCD_RESPONSE        512
#define UCD_PRDT            1024
#define PRD_MAX             (256u << 10)        /* the most one table entry describes */
#define SLOT_BUFFER_DEFAULT (256u << 10)
#define BLOCK               4096u               /* the logical block size of every unit here */

/* Pure Wave-61 UFSHCI 4.0 & write-fairness helpers (host-testable, FP_ARITH=0). */
static inline __attribute__((unused)) bool
ufshc_ver_supported(uint32_t ver)
{
	/* JESD223 UFSHCI 2.x, 3.x, and SM8750 UFSHCI 4.0 (0x400) in legacy 32-slot UTRL mode. */
	return ver >= 0x200u && ver <= 0x410u;
}

static inline __attribute__((unused)) uint32_t
ufshc_write_slot_cap(uint32_t total_slots)
{
	if (total_slots <= 1u) {
		return 1u;
	}
	uint32_t half = total_slots / 2u;
	if (half > UFSHC_WRITE_MAX_INFLIGHT) {
		return UFSHC_WRITE_MAX_INFLIGHT;
	}
	return half > 0u ? half : 1u;
}

#define TIMEOUT_MS          10000

struct hc_cmd {
	uint8_t upiu[32];
	uint32_t dw0;
};

struct hc_slot {
	uint32_t number;                        /* in this kernel's list */
	volatile uint32_t *utrd;                /* its descriptor (the loader's memory, not cached here) */
	volatile uint32_t *ucd;                 /* its command descriptor (likewise) */
	uint64_t ucd_pa;
	uint8_t *data;                          /* this kernel's memory, cached */
	uint64_t data_pa;
};

static vm_offset_t hc;                          /* the registers */
static struct ufshc_loader hc_loader;
static uint32_t hc_list_lo, hc_list_hi;         /* this kernel's list's address */
static volatile uint32_t *hc_uefi_list;         /* UEFI's list, not cached here, only read */
static uint64_t hc_uefi_map_pa, hc_uefi_map_size;
static vm_offset_t hc_uefi_map_va;
static struct hc_slot hc_slots[SLOTS];
static uint32_t hc_free;                        /* bit i: hc_slots[i] free */
static uint32_t hc_slot_buffer = SLOT_BUFFER_DEFAULT;
static uint32_t hc_lun_mask = 1;                /* the logical units reads may go to: LUN 0 */
/* Layer 2 (runtime) write window: disarmed by default, strictly a subset of [UFSHC_NX_VAR_ABS_FIRST, END). */
static uint32_t hc_write_armed_flag;
static uint64_t hc_write_abs_first;
static uint64_t hc_write_abs_end;
static bool hc_usable;
static uint32_t hc_leave;                       /* ufs_native_leave=1 (a test): the list left in at the end, for the loader */
static volatile bool hc_in, hc_closed, hc_dead;
static uint32_t hc_is_in, hc_cnr_in;            /* IS and UTRLCNR when this kernel's list went in */
static uint64_t hc_requests, hc_errors, hc_bytes, hc_wait_us, hc_refused, hc_most_in_flight, hc_proofs;
static uint64_t hc_writes, hc_write_bytes, hc_write_errors, hc_syncs;
static uint64_t hc_switch_in_count, hc_switch_out_count;
static uint32_t hc_in_flight;
/* where the time goes: doorbell reads while waiting, waits for a free slot, taking hc_lock, how many in flight */
static uint64_t hc_polls, hc_slot_waits, hc_slot_wait_ticks, hc_lock_ticks, hc_flight_hist[6];
static uint32_t hc_slot_waiters;                /* threads currently sleeping on &hc_free (hc_lock) */

static LCK_GRP_DECLARE(hc_lck_grp, "redwood-ufshc");
static LCK_MTX_DECLARE(hc_lock, &hc_lck_grp);

SYSCTL_DECL(_kern_redwood);
SYSCTL_QUAD(_kern_redwood, OID_AUTO, ufs_native_requests, CTLFLAG_RD | CTLFLAG_LOCKED, &hc_requests,
    "reads this kernel's own UFS driver has had answered");
SYSCTL_QUAD(_kern_redwood, OID_AUTO, ufs_native_errors, CTLFLAG_RD | CTLFLAG_LOCKED, &hc_errors,
    "reads of this kernel's own UFS driver that failed");
SYSCTL_QUAD(_kern_redwood, OID_AUTO, ufs_native_bytes, CTLFLAG_RD | CTLFLAG_LOCKED, &hc_bytes,
    "bytes this kernel's own UFS driver has read");
SYSCTL_QUAD(_kern_redwood, OID_AUTO, ufs_native_wait_us, CTLFLAG_RD | CTLFLAG_LOCKED, &hc_wait_us,
    "microseconds spent waiting for the controller, summed over the reads");
SYSCTL_QUAD(_kern_redwood, OID_AUTO, ufs_native_refused, CTLFLAG_RD | CTLFLAG_LOCKED, &hc_refused,
    "commands the whitelist refused (there should never be one)");
SYSCTL_QUAD(_kern_redwood, OID_AUTO, ufs_native_most_in_flight, CTLFLAG_RD | CTLFLAG_LOCKED, &hc_most_in_flight,
    "the most reads this kernel's own UFS driver has had in flight at once");
SYSCTL_QUAD(_kern_redwood, OID_AUTO, ufs_native_writes, CTLFLAG_RD | CTLFLAG_LOCKED, &hc_writes,
    "bounded WRITE(10) commands this kernel's own UFS driver has completed");
SYSCTL_QUAD(_kern_redwood, OID_AUTO, ufs_native_write_bytes, CTLFLAG_RD | CTLFLAG_LOCKED, &hc_write_bytes,
    "bytes written by this kernel's own UFS driver inside the locked [14, 19.5 GiB) window");
SYSCTL_QUAD(_kern_redwood, OID_AUTO, ufs_native_write_errors, CTLFLAG_RD | CTLFLAG_LOCKED, &hc_write_errors,
    "native bounded write or synchronize commands that failed");
SYSCTL_QUAD(_kern_redwood, OID_AUTO, ufs_native_syncs, CTLFLAG_RD | CTLFLAG_LOCKED, &hc_syncs,
    "SYNCHRONIZE CACHE(10) commands this kernel's own UFS driver has completed");
SYSCTL_UINT(_kern_redwood, OID_AUTO, ufs_native_write_armed, CTLFLAG_RD | CTLFLAG_LOCKED, &hc_write_armed_flag, 0,
    "1 when native bounded [14, 19.5 GiB) LUN 0 write window is armed");

/*
 * What this file says goes to the kernel's log, and the last lines are kept: the start of a long
 * run's log does not come back to the loader (the buffer wraps), so they are said again at the
 * end, into the loader's log directly (redwood_ufs_quiesce; printf is not for that moment).
 */
extern void loader_log_putc(char c);
#define KEPT_LINES          64
static char hc_kept[KEPT_LINES][208];
static uint32_t hc_kept_count;

static void
hc_say(const char *format, ...) __printflike(1, 2);
static void
hc_say(const char *format, ...)
{
	char line[208];
	va_list list;

	va_start(list, format);
	vsnprintf(line, sizeof(line), format, list);
	va_end(list);
	printf("%s", line);
	strlcpy(hc_kept[hc_kept_count++ % KEPT_LINES], line, sizeof(hc_kept[0]));
}

/* the same, at the end: into the loader's log only */
static void
hc_say_late(const char *format, ...) __printflike(1, 2);
static void
hc_say_late(const char *format, ...)
{
	char line[208];
	va_list list;

	va_start(list, format);
	vsnprintf(line, sizeof(line), format, list);
	va_end(list);
	for (const char *c = line; *c != 0; c++) {
		loader_log_putc(*c);
	}
}

static inline uint32_t
hc_read(uint32_t reg)
{
	return *(volatile uint32_t *)(hc + reg);
}

static inline void
hc_write(uint32_t reg, uint32_t value)
{
	__asm__ volatile ("dsb sy" ::: "memory");
	*(volatile uint32_t *)(hc + reg) = value;
	__asm__ volatile ("dsb sy" ::: "memory");
}

static uint64_t
hc_us_since(uint64_t start)
{
	uint64_t ns;

	absolutetime_to_nanoseconds(mach_absolute_time() - start, &ns);
	return ns / 1000;
}

/* ---- the whitelist: the one check every command passes before it goes into a slot ---- */

static bool
hc_lba_span_in_window(uint64_t lba, uint64_t blocks, uint64_t first, uint64_t end)
{
	return blocks != 0 && first < end && lba >= first && lba < end && blocks <= end - lba;
}

/*
 * Compile-time Layer 1 LUN 0 hardware fence:
 *   - Strictly LUN 0 only (non-LUN0 including LUN 5 Modem EFS is unconditionally refused).
 *   - Strictly >= UFSHC_NX_DEDVAR_MIN_FIRST (4,350,760: past primary GPT, persist, super,
 *     metadata, rawdump and all LUN 0 system partitions).
 *   - Bounded length <= UFSHC_NX_DEDVAR_MAX_BLOCKS (512 GiB) within 32-bit WRITE(10) LBA space.
 *   - Exact partition boundaries (strictly past Android userdata, zero GPT overlap, and
 *     >= 14 GiB inside single-partition unixnu) are independently verified by both loader.c
 *     and redwood_ufs.c before arming [write_first, write_end).
 */
static bool
hc_window_bounds_ok(uint64_t write_first, uint64_t write_end)
{
	if (write_first >= write_end || write_end > 0xffffffffULL) {
		return false;
	}
	if (write_first < UFSHC_NX_DEDVAR_MIN_FIRST) {
		return false;
	}
	if ((write_end - write_first) > UFSHC_NX_DEDVAR_MAX_BLOCKS) {
		return false;
	}
	return true;
}

/*
 * Layer 3 (command-level) pure whitelist check:
 *   - Default (write_armed == false): strictly read-only, identical to original policy.
 *   - Armed (write_armed == true): additionally permits ONLY LUN 0 WRITE(10) (0x2A) strictly
 *     within BOTH the compile-time disjoint LUN 0 hardware fence (hc_window_bounds_ok) AND
 *     the runtime [write_first, write_end) window, and LUN 0 SYNCHRONIZE CACHE(10) (0x35).
 *     Every other write/destructive opcode (WRITE(16), UNMAP, FORMAT, MODE SELECT, etc.),
 *     every other LUN, and every out-of-window / zero-length / overflow LBA is refused.
 */
static const char *
hc_refusal_ext(const uint8_t *upiu, uint32_t dw0, uint32_t lun_mask, bool any_command_type,
    bool write_armed, uint64_t write_first, uint64_t write_end)
{
	const uint8_t *cdb = upiu + 16;
	uint32_t dd = dw0 & UTRD_DD_MASK;
	uint64_t expected = (uint64_t)upiu[12] << 24 | (uint64_t)upiu[13] << 16 | (uint64_t)upiu[14] << 8 | upiu[15];
	uint8_t lun = upiu[2];

	if (dd == UTRD_DD_MASK) {
		return "reserved data direction";
	}
	if (!any_command_type && (dw0 & UTRD_CT_MASK) != UTRD_CT_UFS) {
		return "not a UFS storage command type";
	}
	if ((upiu[0] & 0x3f) != UPIU_COMMAND) {
		return "not a SCSI command (a query, task management, NOP, ...)";
	}
	if (upiu[4] & 0x0f) {
		return "not the SCSI command set";
	}
	if (lun & LUN_WELL_KNOWN) {
		return "a well-known logical unit";
	}
	if (lun >= 8 || (lun_mask & (1u << lun)) == 0) {
		return "a logical unit commands do not go to now";
	}

	/* Bounded native write opcodes: strictly gated on armed LUN 0 verified window. */
	if (cdb[0] == 0x2a) {           /* WRITE(10) */
		uint64_t lba = ((uint64_t)cdb[2] << 24) | ((uint64_t)cdb[3] << 16) |
		    ((uint64_t)cdb[4] << 8) | (uint64_t)cdb[5];
		uint64_t blocks = ((uint64_t)cdb[7] << 8) | (uint64_t)cdb[8];

		if (!write_armed) {
			return "WRITE(10) while write window is disarmed";
		}
		if (lun != 0) {
			return "WRITE(10) on non-LUN0 logical unit";
		}
		if (!hc_window_bounds_ok(write_first, write_end)) {
			return "armed write window outside compile-time bounds";
		}
		if (dd != UTRD_DD_OUT || upiu[1] != UPIU_FLAG_WRITE) {
			return "WRITE(10) without exact host-to-device W flag";
		}
		if ((cdb[1] != 0x00 && cdb[1] != 0x08) || cdb[6] != 0 || cdb[9] != 0) {
			return "WRITE(10) with disallowed CDB flags";
		}
		if (blocks == 0 || expected != blocks * BLOCK) {
			return "WRITE(10) whose length is zero or mismatches UPIU";
		}
		if (!hc_lba_span_in_window(lba, blocks, write_first, write_end)) {
			return "WRITE(10) outside armed write window";
		}
		return NULL;
	}
	if (cdb[0] == 0x35) {           /* SYNCHRONIZE CACHE(10) */
		uint64_t lba = ((uint64_t)cdb[2] << 24) | ((uint64_t)cdb[3] << 16) |
		    ((uint64_t)cdb[4] << 8) | (uint64_t)cdb[5];
		uint64_t blocks = ((uint64_t)cdb[7] << 8) | (uint64_t)cdb[8];

		if (!write_armed) {
			return "SYNCHRONIZE CACHE(10) while write window is disarmed";
		}
		if (lun != 0) {
			return "SYNCHRONIZE CACHE(10) on non-LUN0 logical unit";
		}
		if (!hc_window_bounds_ok(write_first, write_end)) {
			return "armed write window outside compile-time bounds";
		}
		if (dd != UTRD_DD_NONE || upiu[1] != 0 || expected != 0) {
			return "SYNCHRONIZE CACHE(10) with data or R/W flags";
		}
		if (cdb[1] != 0 || cdb[6] != 0 || cdb[9] != 0) {
			return "SYNCHRONIZE CACHE(10) with disallowed CDB flags";
		}
		if ((lba != 0 || blocks != 0) &&
		    !hc_lba_span_in_window(lba, blocks, write_first, write_end)) {
			return "SYNCHRONIZE CACHE(10) range outside armed write window";
		}
		return NULL;
	}

	/* All non-write commands remain strictly read-only / no-data-out. */
	if (dd == UTRD_DD_OUT) {
		return "data from host to device";
	}
	if (upiu[1] & UPIU_FLAG_WRITE) {
		return "the W flag";
	}
	switch (cdb[0]) {
	case 0x28:      /* READ(10) */
	case 0x88: {    /* READ(16) */
		uint64_t blocks = cdb[0] == 0x28 ? ((uint64_t)cdb[7] << 8 | cdb[8]) :
		    ((uint64_t)cdb[10] << 24 | (uint64_t)cdb[11] << 16 | (uint64_t)cdb[12] << 8 | cdb[13]);

		if (dd != UTRD_DD_IN || (upiu[1] & UPIU_FLAG_READ) == 0) {
			return "a read without data from the device";
		}
		if (blocks == 0 || expected != blocks * BLOCK) {
			return "a read whose length is not what the UPIU expects";
		}
		return NULL;
	}
	case 0x00:      /* TEST UNIT READY */
		return dd == UTRD_DD_NONE && expected == 0 && (upiu[1] & UPIU_FLAG_READ) == 0 ? NULL :
		       "TEST UNIT READY with data";
	case 0x03:      /* REQUEST SENSE */
	case 0x12:      /* INQUIRY */
	case 0x25:      /* READ CAPACITY(10) */
		return NULL;
	case 0x9e:      /* SERVICE ACTION IN(16): READ CAPACITY(16) only */
		return (cdb[1] & 0x1f) == 0x10 ? NULL : "a SERVICE ACTION IN other than READ CAPACITY(16)";
	default:
		return "a SCSI operation not on the list";
	}
}

static const char *
hc_refusal(const uint8_t *upiu, uint32_t dw0, uint32_t lun_mask, bool any_command_type)
{
	return hc_refusal_ext(upiu, dw0, lun_mask, any_command_type, false, 0, 0);
}

static bool
ufshc_permitted(const uint8_t *upiu, uint32_t dw0)
{
	bool armed = os_atomic_load(&hc_write_armed_flag, acquire) != 0;
	uint64_t wfirst = armed ? hc_write_abs_first : 0;
	uint64_t wend = armed ? hc_write_abs_end : 0;
	const char *why = hc_refusal_ext(upiu, dw0, hc_lun_mask, false, armed, wfirst, wend);

	if (why == NULL) {
		return true;
	}
	os_atomic_inc(&hc_refused, relaxed);
	hc_say("ufs: native: REFUSED (%s): UPIU %02x %02x %02x %02x, CDB %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x, "
	    "descriptor %08x; it goes into no slot\n", why, upiu[0], upiu[1], upiu[2], upiu[3], upiu[16], upiu[17], upiu[18],
	    upiu[19], upiu[20], upiu[21], upiu[22], upiu[23], upiu[24], upiu[25], dw0);
	return false;
}

static void
hc_make_read(struct hc_cmd *c, uint8_t lun, uint8_t tag, uint32_t lba, uint32_t blocks)
{
	uint32_t bytes = blocks * BLOCK;

	bzero(c, sizeof(*c));
	c->upiu[0] = UPIU_COMMAND;
	c->upiu[1] = UPIU_FLAG_READ;            /* simple task attribute */
	c->upiu[2] = lun;
	c->upiu[3] = tag;
	c->upiu[12] = (uint8_t)(bytes >> 24);
	c->upiu[13] = (uint8_t)(bytes >> 16);
	c->upiu[14] = (uint8_t)(bytes >> 8);
	c->upiu[15] = (uint8_t)bytes;
	c->upiu[16] = 0x28;                     /* READ(10) */
	c->upiu[18] = (uint8_t)(lba >> 24);
	c->upiu[19] = (uint8_t)(lba >> 16);
	c->upiu[20] = (uint8_t)(lba >> 8);
	c->upiu[21] = (uint8_t)lba;
	c->upiu[23] = (uint8_t)(blocks >> 8);
	c->upiu[24] = (uint8_t)blocks;
	c->dw0 = UTRD_CT_UFS | UTRD_DD_IN;      /* no interrupt, no inline encryption */
}

static void
hc_make_write(struct hc_cmd *c, uint8_t lun, uint8_t tag, uint32_t lba, uint32_t blocks)
{
	uint32_t bytes = blocks * BLOCK;

	bzero(c, sizeof(*c));
	c->upiu[0] = UPIU_COMMAND;
	c->upiu[1] = UPIU_FLAG_WRITE;           /* simple task attribute, W only */
	c->upiu[2] = lun;
	c->upiu[3] = tag;
	c->upiu[12] = (uint8_t)(bytes >> 24);
	c->upiu[13] = (uint8_t)(bytes >> 16);
	c->upiu[14] = (uint8_t)(bytes >> 8);
	c->upiu[15] = (uint8_t)bytes;
	c->upiu[16] = 0x2a;                     /* WRITE(10) */
	c->upiu[18] = (uint8_t)(lba >> 24);
	c->upiu[19] = (uint8_t)(lba >> 16);
	c->upiu[20] = (uint8_t)(lba >> 8);
	c->upiu[21] = (uint8_t)lba;
	c->upiu[23] = (uint8_t)(blocks >> 8);
	c->upiu[24] = (uint8_t)blocks;
	c->dw0 = UTRD_CT_UFS | UTRD_DD_OUT;
}

static void
hc_make_sync(struct hc_cmd *c, uint8_t lun, uint8_t tag)
{
	bzero(c, sizeof(*c));
	c->upiu[0] = UPIU_COMMAND;
	c->upiu[2] = lun;
	c->upiu[3] = tag;
	c->upiu[16] = 0x35;                     /* SYNCHRONIZE CACHE(10), full LUN */
	c->dw0 = UTRD_CT_UFS | UTRD_DD_NONE;
}

static void
hc_make_tur(struct hc_cmd *c, uint8_t lun, uint8_t tag)
{
	bzero(c, sizeof(*c));
	c->upiu[0] = UPIU_COMMAND;
	c->upiu[2] = lun;
	c->upiu[3] = tag;
	c->upiu[16] = 0x00;                     /* TEST UNIT READY */
	c->dw0 = UTRD_CT_UFS | UTRD_DD_NONE;
}

/*
 * The whitelist tried on commands made up here and never sent: those that must be refused,
 * and those that must pass. Pure bytes; nothing touches the controller.
 */
static bool
hc_whitelist_selftest(void)
{
	static const struct {
		uint8_t type, flags, lun, op, cdb1;
		uint16_t blocks;                /* the CDB's length (READ(10)/(16)) */
		uint32_t expected;              /* the UPIU's */
		uint32_t dd;
		bool pass;
		const char *what;
	} cases[] = {
		{ UPIU_COMMAND, UPIU_FLAG_READ, 0, 0x28, 0, 1, 4096, UTRD_DD_IN, true, "READ(10) of LUN 0" },
		{ UPIU_COMMAND, UPIU_FLAG_READ, 0, 0x88, 0, 1, 4096, UTRD_DD_IN, true, "READ(16) of LUN 0" },
		{ UPIU_COMMAND, 0, 0, 0x00, 0, 0, 0, UTRD_DD_NONE, true, "TEST UNIT READY of LUN 0" },
		{ UPIU_COMMAND, UPIU_FLAG_READ, 0, 0x25, 0, 0, 8, UTRD_DD_IN, true, "READ CAPACITY(10)" },
		{ UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0x2a, 0, 1, 4096, UTRD_DD_OUT, false, "WRITE(10)" },
		{ UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0x8a, 0, 1, 4096, UTRD_DD_OUT, false, "WRITE(16)" },
		{ UPIU_COMMAND, UPIU_FLAG_READ, 0, 0x2a, 0, 1, 4096, UTRD_DD_IN, false, "WRITE(10) dressed as a read" },
		{ UPIU_COMMAND, 0, 0, 0x2a, 0, 0, 0, UTRD_DD_NONE, false, "WRITE(10) with no data" },
		{ UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0x42, 0, 0, 24, UTRD_DD_OUT, false, "UNMAP" },
		{ UPIU_COMMAND, 0, 0, 0x42, 0, 0, 0, UTRD_DD_NONE, false, "UNMAP with no data" },
		{ UPIU_COMMAND, UPIU_FLAG_READ, 0, 0x28, 0, 1, 4096, UTRD_DD_OUT, false, "READ(10) with data host to device" },
		{ UPIU_COMMAND, UPIU_FLAG_READ, 0, 0x28, 0, 1, 4096, UTRD_DD_MASK, false, "READ(10) with direction 3" },
		{ UPIU_COMMAND, UPIU_FLAG_READ | UPIU_FLAG_WRITE, 0, 0x28, 0, 1, 4096, UTRD_DD_IN, false, "READ(10) with the W flag" },
		{ UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0x28, 0, 1, 4096, UTRD_DD_IN, false, "READ(10) with only the W flag" },
		{ UPIU_COMMAND, UPIU_FLAG_READ, 0, 0x28, 0, 1, 8192, UTRD_DD_IN, false, "READ(10) of a length other than expected" },
		{ UPIU_COMMAND, UPIU_FLAG_READ, 0xc4, 0x28, 0, 1, 4096, UTRD_DD_IN, false, "READ(10) of the RPMB unit" },
		{ UPIU_COMMAND, UPIU_FLAG_READ, 0xb0, 0x28, 0, 1, 4096, UTRD_DD_IN, false, "READ(10) of the BOOT unit" },
		{ UPIU_COMMAND, UPIU_FLAG_READ, 0xd0, 0x28, 0, 1, 4096, UTRD_DD_IN, false, "READ(10) of the device unit" },
		{ UPIU_COMMAND, UPIU_FLAG_READ, 0x81, 0x28, 0, 1, 4096, UTRD_DD_IN, false, "READ(10) of REPORT LUNS" },
		{ UPIU_COMMAND, UPIU_FLAG_READ, 3, 0x28, 0, 1, 4096, UTRD_DD_IN, false, "READ(10) of LUN 3 (not allowed now)" },
		{ UPIU_COMMAND, 0, 0, 0x04, 0, 0, 0, UTRD_DD_NONE, false, "FORMAT UNIT" },
		{ UPIU_COMMAND, 0, 0, 0x1b, 0, 0, 0, UTRD_DD_NONE, false, "START STOP UNIT" },
		{ UPIU_COMMAND, 0, 0, 0x35, 0, 0, 0, UTRD_DD_NONE, false, "SYNCHRONIZE CACHE(10)" },
		{ UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0x3b, 0, 0, 4096, UTRD_DD_OUT, false, "WRITE BUFFER" },
		{ UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0xb5, 0, 0, 512, UTRD_DD_OUT, false, "SECURITY PROTOCOL OUT" },
		{ UPIU_COMMAND, UPIU_FLAG_READ, 0, 0xa2, 0, 0, 512, UTRD_DD_IN, false, "SECURITY PROTOCOL IN" },
		{ UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0x15, 0, 0, 24, UTRD_DD_OUT, false, "MODE SELECT" },
		{ UPIU_COMMAND, UPIU_FLAG_READ, 0, 0x9e, 0x11, 0, 32, UTRD_DD_IN, false, "SERVICE ACTION IN 0x11" },
		{ UPIU_COMMAND, 0, 0, 0x00, 0, 0, 0, UTRD_DD_IN, false, "TEST UNIT READY with data in" },
		{ 0x16, 0, 0, 0, 0, 0, 0, UTRD_DD_NONE, false, "a QUERY REQUEST" },
		{ 0x04, 0, 0, 0, 0, 0, 0, UTRD_DD_NONE, false, "TASK MANAGEMENT" },
		{ 0x00, 0, 0, 0, 0, 0, 0, UTRD_DD_NONE, false, "NOP OUT" },
	};
	bool right = true;

	for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		uint8_t upiu[32] = { 0 };
		bool passed;

		upiu[0] = cases[i].type;
		upiu[1] = cases[i].flags;
		upiu[2] = cases[i].lun;
		upiu[12] = (uint8_t)(cases[i].expected >> 24);
		upiu[13] = (uint8_t)(cases[i].expected >> 16);
		upiu[14] = (uint8_t)(cases[i].expected >> 8);
		upiu[15] = (uint8_t)cases[i].expected;
		upiu[16] = cases[i].op;
		upiu[17] = cases[i].cdb1;
		if (cases[i].op == 0x88) {
			upiu[16 + 12] = (uint8_t)(cases[i].blocks >> 8);
			upiu[16 + 13] = (uint8_t)cases[i].blocks;
		} else {
			upiu[16 + 7] = (uint8_t)(cases[i].blocks >> 8);
			upiu[16 + 8] = (uint8_t)cases[i].blocks;
		}
		passed = hc_refusal(upiu, UTRD_CT_UFS | cases[i].dd, 1u << 0, false) == NULL;
		if (passed != cases[i].pass) {
			hc_say("ufs: native: the whitelist %s %s\n", passed ? "LETS THROUGH" : "refuses", cases[i].what);
			right = false;
		}
	}
	/* and what this file makes */
	{
		struct hc_cmd c;

		hc_make_read(&c, 0, 1, 12345, 64);
		right &= hc_refusal(c.upiu, c.dw0, 1u << 0, false) == NULL;
		hc_make_read(&c, 2, 1, 12345, 64);
		right &= hc_refusal(c.upiu, c.dw0, 1u << 0, false) != NULL;
		hc_make_tur(&c, 0, 0);
		right &= hc_refusal(c.upiu, c.dw0, 1u << 0, false) == NULL;

		/* Bounded native write whitelist checks (disarmed vs armed [14, 19.5 GiB)) */
		hc_make_write(&c, 0, 1, (uint32_t)UFSHC_NX_VAR_ABS_FIRST, 1);
		right &= hc_refusal_ext(c.upiu, c.dw0, 1u << 0, false, false, 0, 0) != NULL;
		right &= hc_refusal_ext(c.upiu, c.dw0, 1u << 0, false, true, UFSHC_NX_VAR_ABS_FIRST, UFSHC_NX_VAR_ABS_END) == NULL;
		hc_make_write(&c, 0, 1, (uint32_t)(UFSHC_NX_VAR_ABS_END - 1), 1);
		right &= hc_refusal_ext(c.upiu, c.dw0, 1u << 0, false, true, UFSHC_NX_VAR_ABS_FIRST, UFSHC_NX_VAR_ABS_END) == NULL;
		hc_make_write(&c, 0, 1, (uint32_t)(UFSHC_NX_VAR_ABS_FIRST - 1), 1);
		right &= hc_refusal_ext(c.upiu, c.dw0, 1u << 0, false, true, UFSHC_NX_VAR_ABS_FIRST, UFSHC_NX_VAR_ABS_END) != NULL;
		hc_make_write(&c, 0, 1, (uint32_t)UFSHC_NX_VAR_ABS_END, 1);
		right &= hc_refusal_ext(c.upiu, c.dw0, 1u << 0, false, true, UFSHC_NX_VAR_ABS_FIRST, UFSHC_NX_VAR_ABS_END) != NULL;
		hc_make_write(&c, 0, 1, (uint32_t)(UFSHC_NX_VAR_ABS_END - 1), 2);
		right &= hc_refusal_ext(c.upiu, c.dw0, 1u << 0, false, true, UFSHC_NX_VAR_ABS_FIRST, UFSHC_NX_VAR_ABS_END) != NULL;
		hc_make_write(&c, 1, 1, (uint32_t)UFSHC_NX_VAR_ABS_FIRST, 1);
		right &= hc_refusal_ext(c.upiu, c.dw0, 0xff, false, true, UFSHC_NX_VAR_ABS_FIRST, UFSHC_NX_VAR_ABS_END) != NULL;
		hc_make_sync(&c, 0, 1);
		right &= hc_refusal_ext(c.upiu, c.dw0, 1u << 0, false, false, 0, 0) != NULL;
		right &= hc_refusal_ext(c.upiu, c.dw0, 1u << 0, false, true, UFSHC_NX_VAR_ABS_FIRST, UFSHC_NX_VAR_ABS_END) == NULL;
		hc_make_sync(&c, 1, 1);
		right &= hc_refusal_ext(c.upiu, c.dw0, 0xff, false, true, UFSHC_NX_VAR_ABS_FIRST, UFSHC_NX_VAR_ABS_END) != NULL;
	}
	hc_say("ufs: native: whitelist tried on %u commands made up and never sent -- read-only baseline + bounded LUN0 "
	    "[14, 19.5 GiB) WRITE(10)/SYNCHRONIZE CACHE(10) gates: %s\n",
	    (unsigned)(sizeof(cases) / sizeof(cases[0])) + 13, right ? "as it should" : "WRONG");
	return right;
}

/* ---- one command in one slot ---- */

static void
hc_put(volatile uint32_t *to, const void *from, uint32_t bytes)
{
	for (uint32_t i = 0; i < bytes / 4; i++) {
		uint32_t w;

		memcpy(&w, (const uint8_t *)from + 4 * i, 4);
		to[i] = w;
	}
}

/*
 * Into the slot: the command UPIU, an empty response, the PRD table for bytes of the slot's
 * buffer, the descriptor -- only a command the whitelist passes, and only if what the slot then
 * holds is the same and passes again.
 */
static int
hc_place(struct hc_slot *s, const struct hc_cmd *c, uint32_t bytes)
{
	uint32_t n = 0, back[8], utrd0, utrd7;
	uint32_t want_utrd7;

	if (!ufshc_permitted(c->upiu, c->dw0)) {
		return EPERM;
	}
	hc_put(s->ucd, c->upiu, sizeof(c->upiu));
	for (uint32_t i = sizeof(c->upiu) / 4; i < UCD_PRDT / 4; i++) {
		s->ucd[i] = 0;
	}
	for (uint32_t at = 0; at < bytes; at += PRD_MAX, n++) {
		volatile uint32_t *prd = s->ucd + (UCD_PRDT + 16 * n) / 4;
		uint64_t pa = s->data_pa + at;
		uint32_t len = bytes - at < PRD_MAX ? bytes - at : PRD_MAX;

		prd[0] = (uint32_t)pa;
		prd[1] = (uint32_t)(pa >> 32);
		prd[2] = 0;
		prd[3] = len - 1;
	}
	want_utrd7 = ((UCD_PRDT / 4) << 16) | n;
	s->utrd[0] = c->dw0;
	s->utrd[1] = 0;
	s->utrd[2] = OCS_INVALID;
	s->utrd[3] = 0;
	s->utrd[4] = (uint32_t)s->ucd_pa;
	s->utrd[5] = (uint32_t)(s->ucd_pa >> 32);
	s->utrd[6] = ((UCD_RESPONSE / 4) << 16) | (UCD_RESPONSE / 4);   /* response: offset, length in dwords */
	s->utrd[7] = want_utrd7;                                        /* PRD table: offset in dwords, entries */
	__asm__ volatile ("dsb sy" ::: "memory");
	for (int i = 0; i < 8; i++) {
		back[i] = s->ucd[i];
	}
	utrd0 = s->utrd[0];
	utrd7 = s->utrd[7];
	{
		const uint8_t *bp = (const uint8_t *)back;
		uint64_t back_expected = ((uint64_t)bp[12] << 24) | ((uint64_t)bp[13] << 16) |
		    ((uint64_t)bp[14] << 8) | (uint64_t)bp[15];
		bool write_prdt_bad = ((utrd0 & UTRD_DD_MASK) == UTRD_DD_OUT) &&
		    (bytes == 0 || n == 0 || back_expected != (uint64_t)bytes);

		if (memcmp(back, c->upiu, sizeof(back)) != 0 || utrd0 != c->dw0 || utrd7 != want_utrd7 ||
		    write_prdt_bad || !ufshc_permitted(bp, utrd0)) {
			hc_say("ufs: native: slot %u does not hold what was put in it: not rung\n", s->number);
			os_atomic_inc(&hc_refused, relaxed);
			return EPERM;
		}
	}
	return 0;
}

/* The doorbell: only while this kernel's list is the one in, running, and the loader not taking it back */
static int
hc_ring(struct hc_slot *s)
{
	uint32_t bit = 1u << s->number;
	boolean_t istate;
	bool ok;

	lck_mtx_lock(&hc_lock);
	istate = ml_set_interrupts_enabled(FALSE);
	ok = hc_in && !hc_closed && !hc_dead && *hc_loader.take_back == 0 &&
	    hc_read(UFSHC_UTRLBA) == hc_list_lo && hc_read(UFSHC_UTRLBAU) == hc_list_hi &&
	    (hc_read(UFSHC_UTRLRSR) & 1) != 0 && (hc_read(UFSHC_UTRLDBR) & bit) == 0;
	if (ok) {
		hc_write(UFSHC_UTRLDBR, bit);
	}
	ml_set_interrupts_enabled(istate);
	lck_mtx_unlock(&hc_lock);
	return ok ? 0 : ENXIO;
}

/*
 * ufs_native_hang=N (a test of the loader's side): once N reads are done, the thread that has just
 * rung a doorbell stops the kernel -- every processor spinning with interrupts off, this one
 * included -- with reads in flight and this kernel's list in. The heartbeat stops, and the
 * loader (or the watchdog) must take it from there.
 */
extern unsigned int cpu_broadcast_xcall(uint32_t *synch, boolean_t self_xcall, void (*func)(void *), void *parm);
static uint32_t hc_hang_after;
static volatile uint32_t hc_hanging;

static void
hc_spin_forever(__unused void *parm)
{
	(void)ml_set_interrupts_enabled(FALSE);
	for (;;) {
		__builtin_arm_yield();
	}
}

static void
hc_hang(uint32_t slot)
{
	static int parm;

	/* (into the loader's log directly as well: a hung kernel's own log never comes back to it) */
	hc_say_late("ufs: native: ufs_native_hang=%u: the kernel stops HERE, every processor spinning with interrupts "
	    "off; slot %u just rung, doorbell %08x, %u reads in flight, this kernel's list in\n", hc_hang_after, slot,
	    hc_read(UFSHC_UTRLDBR), hc_in_flight);
	cpu_broadcast_xcall(NULL, TRUE, hc_spin_forever, &parm);
}

/* Nothing more is sent from here on; whoever waits for a slot is told. */
static void
hc_off(void)
{
	hc_dead = true;
	lck_mtx_lock(&hc_lock);
	wakeup(&hc_free);
	lck_mtx_unlock(&hc_lock);
}

/*
 * Waiting for the controller. Its interrupt stays off (UEFI's setting), so completions are seen
 * by reading UTRLDBR. A waiter looks at its own bit for a short while (hc_spin_us: a small read
 * is done by then), then sleeps; one poller thread looks for all who sleep and wakes each whose
 * slot is done. So the processors are not all taken by threads spinning on the doorbell, which
 * kept others -- one woken because the volume's lock came free, say -- from running.
 */
static volatile uint32_t hc_waiting;            /* slots whose waiters sleep (hc_lock) */
static uint32_t hc_done;                        /* slots the poller has seen done, not yet collected (hc_lock) */
static bool hc_poller_asleep;
static uint32_t hc_spin_us = 40;                /* boot-arg ufs_native_spin */
static uint64_t hc_sleeps, hc_poller_polls, hc_poller_rounds;

static void
hc_poller(__unused void *arg, __unused wait_result_t wr)
{
	for (;;) {
		uint32_t waiting, db, done;

		lck_mtx_lock(&hc_lock);
		while (hc_waiting == 0) {
			hc_poller_asleep = true;
			msleep((void *)&hc_waiting, &hc_lock, PRIBIO, "ufshc-poll", NULL);
		}
		hc_poller_asleep = false;
		waiting = hc_waiting;
		lck_mtx_unlock(&hc_lock);
		hc_poller_rounds++;
		/* until one of them is done, or another waiter comes (tight yield <=1 ms, then 1 ms sleep for slow GC/flush) */
		{
			uint64_t poll_t0 = mach_absolute_time();
			while (((db = hc_read(UFSHC_UTRLDBR)) & waiting) == waiting && hc_waiting == waiting) {
				hc_poller_polls++;
				if (hc_us_since(poll_t0) >= UFSHC_POLLER_SPIN_US) {
					IOSleep(1);
					poll_t0 = mach_absolute_time();
				} else {
					__builtin_arm_yield();
				}
			}
		}
		done = waiting & ~db;
		if (done != 0) {
			lck_mtx_lock(&hc_lock);
			hc_done |= done;
			hc_waiting &= ~done;
			for (uint32_t m = done; m != 0; m &= m - 1) {
				wakeup(&hc_slots[__builtin_ctz(m)]);
			}
			lck_mtx_unlock(&hc_lock);
		}
	}
}

/* Lazy error-path formatter so successful reads/writes pay 0 snprintf overhead. */
static const char *
hc_format_io_what(char *buf, size_t cap, const char *what, bool is_write, uint8_t lun, uint32_t lba, uint32_t blocks)
{
	if (what != NULL) {
		return what;
	}
	if (is_write) {
		snprintf(buf, cap, "LUN %u WRITE blocks %u..%u", lun, lba, lba + blocks - 1u);
	} else {
		snprintf(buf, cap, "LUN %u, blocks %u..%u", lun, lba, lba + blocks - 1u);
	}
	return buf;
}

static void ufshc_w71_note_read_us(uint64_t wait_us, uint32_t blocks);

/* Until the controller is done with the slot's command; then whether it went well. */
static int
hc_complete_ex(struct hc_slot *s, const char *what, bool tur, bool is_write, uint8_t lun, uint32_t lba, uint32_t blocks)
{
	uint64_t started = mach_absolute_time(), us;
	volatile const uint8_t *r = (volatile const uint8_t *)s->ucd + UCD_RESPONSE;
	uint32_t ocs, bit = 1u << s->number;

	uint64_t polls = 1;

	while ((hc_read(UFSHC_UTRLDBR) & bit) && hc_us_since(started) < hc_spin_us) {
		polls++;
		__builtin_arm_yield();
	}
	if (hc_read(UFSHC_UTRLDBR) & bit) {
		struct timespec second = { 1, 0 };

		lck_mtx_lock(&hc_lock);
		/* v58-w28: recheck doorbell under hc_lock before waking poller/sleeping. */
		if ((hc_read(UFSHC_UTRLDBR) & bit) != 0u) {
			hc_sleeps++;
			hc_waiting |= bit;
			if (hc_poller_asleep) {
				wakeup((void *)&hc_waiting);
			}
			while ((hc_done & bit) == 0) {
				(void)msleep(s, &hc_lock, PRIBIO, "ufshc-io", &second);
				us = hc_us_since(started);
				if ((hc_done & bit) == 0 && us > TIMEOUT_MS * 1000ULL) {
					char wbuf[64];
					const char *wstr = hc_format_io_what(wbuf, sizeof(wbuf), what, is_write, lun, lba, blocks);
					hc_waiting &= ~bit;
					lck_mtx_unlock(&hc_lock);
					hc_say("ufs: native: slot %u (%s) not done in %u s (doorbell %08x, IS %08x, HCS %08x): "
					    "this path is off from now on\n", s->number, wstr, TIMEOUT_MS / 1000, hc_read(UFSHC_UTRLDBR),
					    hc_read(UFSHC_IS), hc_read(UFSHC_HCS));
					hc_off();
					return ETIMEDOUT;
				}
			}
			hc_done &= ~bit;
		}
		lck_mtx_unlock(&hc_lock);
	}
	__asm__ volatile ("dsb sy" ::: "memory");
	os_atomic_add(&hc_polls, polls, relaxed);
	if (!tur) {
		uint64_t elapsed_us = hc_us_since(started);

		os_atomic_add(&hc_wait_us, elapsed_us, relaxed);
		if (!is_write) {
			ufshc_w71_note_read_us(elapsed_us, blocks);
		}
	}
	ocs = s->utrd[2] & 0xff;
	if (ocs != OCS_SUCCESS || (r[0] & 0x3f) != UPIU_RESPONSE || r[3] != s->number || r[6] != 0 ||
	    (r[7] != 0 && !(tur && r[7] == 0x02))) {
		char wbuf[64];
		const char *wstr = hc_format_io_what(wbuf, sizeof(wbuf), what, is_write, lun, lba, blocks);
		/* sense data follows the 32 bytes of the header: its length (2), then the fixed format */
		hc_say("ufs: native: slot %u (%s): OCS %x, response %02x tag %02x, response %02x status %02x, "
		    "sense key %x asc %02x ascq %02x\n", s->number, wstr, ocs, r[0], r[3], r[6], r[7],
		    r[34 + 2] & 0x0f, r[34 + 12], r[34 + 13]);
		if (!tur) {
			os_atomic_inc(&hc_errors, relaxed);
		}
		return EIO;
	}
	return 0;
}

static int
hc_complete(struct hc_slot *s, const char *what, bool tur)
{
	return hc_complete_ex(s, what, tur, false, 0u, 0u, 0u);
}

/*
 * SM8750 / NX789J UFS native clock-driven CX/MX corner voting and dynamic interconnect
 * bandwidth scaling (adapted from upstream iola1999@38babf3c, using per-client RPMh
 * aggregation HAKIOS_RPMH_CLIENT_UFS so CPU DDR scaling and Wi-Fi votes are never disturbed).
 * Zero periodic wakeups when idle: a one-shot 50 ms delayed thread_call retires the UFS
 * bandwidth vote once hc_in_flight drops to 0.
 */
#define UFS_GCC_PHYS            0x100000ULL     /* gcc: clock-controller@100000 */
#define UFS_GCC_PAGE_PHYS       0x174000ULL     /* page holding UFS PHY RCGs */
#define UFS_GCC_PAGE_SIZE       0x4000u
#define UFS_RCG_AXI             0x77034u        /* gcc_ufs_phy_axi_clk_src.cmd_rcgr */
#define UFS_RCG_ICE             0x7708cu        /* gcc_ufs_phy_ice_core_clk_src.cmd_rcgr */
#define UFS_RCG_UNIPRO          0x770a4u        /* gcc_ufs_phy_unipro_core_clk_src.cmd_rcgr */
#define RCG_CMD_ROOT_OFF        (1u << 31)
#define RCG_CFG_OFFSET          4u
#define UFS_MEM_PEAK_KBPS       7643136u        /* ufs_qcom_bw_table[MODE_MAX][0][0].mem_bw */
#define UFS_GATING_DELAY_MS     50u             /* UFS_QCOM_CLK_GATING_DELAY_MS_PERF */
#define UFS_MHZ                 1000000u

static const struct {
	uint32_t src, div2, hz;
} ufs_rcg_rates[] = {
	{ 0u, 1u,   19200000u },                /* bi_tcxo */
	{ 6u, 23u,  25000000u },                /* gpll0_out_even / 12 */
	{ 6u, 5u,  100000000u },                /* gpll0_out_even / 3 */
	{ 5u, 7u,  201500000u },                /* gpll4 / 4 */
	{ 5u, 3u,  403000000u },                /* gpll4 / 2 */
};

static const struct {
	uint32_t hz, level;
} ufs_rcg_corners[] = {
	{ 100000000u, HAKIOS_RPMPD_LEVEL_LOW_SVS },
	{ 201500000u, HAKIOS_RPMPD_LEVEL_SVS },
	{ 403000000u, HAKIOS_RPMPD_LEVEL_NOM },
};

static const struct {
	const char *bcm;
	uint32_t    buswidth;                   /* 0: enable mask (1) */
	bool        keepalive;
} ufs_paths[] = {
	{ "SN2", 16u, false },                  /* qnm_aggre1_noc */
	{ "SN0", 16u, true },                   /* qns_gemnoc_sf */
	{ "SH0", 16u, true },                   /* qns_llcc */
	{ "MC0", 4u,  true },                   /* ebi */
	{ "SH1", 0u,  false },                  /* chm_apps, qns_gem_noc_cnoc */
	{ "CN0", 0u,  true },                   /* qnm_gemnoc_cnoc, qsm_cfg, qhs_ufs_mem_cfg */
};
#define UFS_PATH_BCMS           (sizeof(ufs_paths) / sizeof(ufs_paths[0]))

static LCK_MTX_DECLARE(ufs_power_lock, &hc_lck_grp);
static bool ufs_power_enabled;
static volatile bool ufs_power_quiesced;
static uint32_t ufs_io_in_flight;
static bool ufs_bw_on;
static bool ufs_cx_ok, ufs_mx_ok;
static int32_t ufs_axi_mhz = -1, ufs_unipro_mhz = -1, ufs_ice_mhz = -1;
static uint32_t ufs_corner_lvl;
static uint64_t ufs_bw_last, ufs_bw_ons, ufs_bw_offs;
static thread_call_t ufs_idle_call;

extern void ufshc_v24_on_resident(vm_offset_t gcc_page, uint32_t boot_lvl) __attribute__((weak));
extern bool ufshc_v24_needs_busy_wake(void) __attribute__((weak));
extern void ufshc_v24_on_busy_locked(void) __attribute__((weak));
extern void ufshc_v24_on_idle_locked(void) __attribute__((weak));
extern bool ufshc_v24_hold_pending(void) __attribute__((weak));
extern bool ufshc_v24_quiesce_can_cancel_call(void) __attribute__((weak));
extern void ufshc_v24_on_quiesce(void) __attribute__((weak));
extern uint32_t ufshc_v26_bw_gating_delay_ms(void) __attribute__((weak));
extern void ufshc_v26_on_bw_on_locked(void) __attribute__((weak));
extern bool ufshc_v28_idle_call_try_skip_arm(uint32_t gate_ms) __attribute__((weak));
extern void ufshc_v28_idle_call_note_armed(void) __attribute__((weak));
extern void ufshc_v28_idle_call_note_disarmed(void) __attribute__((weak));
extern uint64_t ufshc_v28_idle_rearm_us(uint64_t elapsed_us, uint32_t gate_ms) __attribute__((weak));
extern bool ufshc_v31_consume_dark_poke(void) __attribute__((weak));

static uint32_t
ufs_rcg_hz(vm_offset_t page, uint32_t rcg)
{
	vm_offset_t at = page + (vm_offset_t)(UFS_GCC_PHYS + rcg - UFS_GCC_PAGE_PHYS);
	uint32_t cmd = *(volatile uint32_t *)at;
	uint32_t cfg = *(volatile uint32_t *)(at + RCG_CFG_OFFSET);

	if ((cmd & RCG_CMD_ROOT_OFF) != 0) {
		return 0;
	}
	for (unsigned i = 0; i < sizeof(ufs_rcg_rates) / sizeof(ufs_rcg_rates[0]); i++) {
		if (((cfg >> 8) & 7u) == ufs_rcg_rates[i].src && (cfg & 0x1fu) == ufs_rcg_rates[i].div2) {
			return ufs_rcg_rates[i].hz;
		}
	}
	return UINT32_MAX;
}

static uint32_t
ufs_corner_of(uint32_t hz)
{
	if (hz == 0) {
		return 0;
	}
	for (unsigned i = 0; i < sizeof(ufs_rcg_corners) / sizeof(ufs_rcg_corners[0]); i++) {
		if (hz <= ufs_rcg_corners[i].hz) {
			return ufs_rcg_corners[i].level;
		}
	}
	return ufs_rcg_corners[sizeof(ufs_rcg_corners) / sizeof(ufs_rcg_corners[0]) - 1].level;
}

static bool
ufshc_power_bandwidth(bool on)
{
	bool ok = true;

	for (unsigned i = 0; i < UFS_PATH_BCMS; i++) {
		uint32_t y = !on ? 0u : (ufs_paths[i].buswidth == 0 ? 1u :
		    hakios_rpmh_bcm_kbps(ufs_paths[i].bcm, UFS_MEM_PEAK_KBPS, ufs_paths[i].buswidth));
		ok = hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_UFS, ufs_paths[i].bcm, 0, y, ufs_paths[i].keepalive) && ok;
	}
	return ok;
}

static void
ufshc_power_idle_cb(__unused thread_call_param_t p0, __unused thread_call_param_t p1)
{
	if (!ufs_power_enabled || hc_dead || hc_closed || ufs_power_quiesced) {
		return;
	}
	lck_mtx_lock(&ufs_power_lock);
	if (ufshc_v28_idle_call_note_disarmed != NULL) {
		ufshc_v28_idle_call_note_disarmed();
	}
	if (ufs_bw_on && !hc_dead && !hc_closed && !ufs_power_quiesced &&
	    os_atomic_load(&hc_in_flight, relaxed) == 0 &&
	    os_atomic_load(&ufs_io_in_flight, relaxed) == 0) {
		uint32_t gate_ms = (ufshc_v26_bw_gating_delay_ms != NULL)
		    ? ufshc_v26_bw_gating_delay_ms() : UFS_GATING_DELAY_MS;
		uint64_t elapsed_us = hc_us_since(os_atomic_load(&ufs_bw_last, acquire));
		if (elapsed_us >= (uint64_t)gate_ms * 1000ULL) {
			bool ok = ufshc_power_bandwidth(false);
			os_atomic_store(&ufs_bw_on, false, release);
			uint64_t offs = ++ufs_bw_offs;
			if (offs == 1u) {
				hc_say("ufs: native: bandwidth given back after %u ms idle: %s\n",
				    gate_ms, ok ? "ok" : "a request failed");
			}
			if (ufshc_v24_on_idle_locked != NULL &&
			    os_atomic_load(&hc_in_flight, acquire) == 0 &&
			    os_atomic_load(&ufs_io_in_flight, acquire) == 0) {
				ufshc_v24_on_idle_locked();
			}
		} else if (ufs_idle_call != NULL) {
			uint64_t deadline = 0;
			if (ufshc_v28_idle_rearm_us != NULL) {
				uint64_t rem_us = ufshc_v28_idle_rearm_us(elapsed_us, gate_ms);
				uint32_t rem_ms = (uint32_t)((rem_us + 999ULL) / 1000ULL);
				clock_interval_to_deadline(rem_ms > 0u ? rem_ms : 1u, NSEC_PER_MSEC, &deadline);
			} else {
				clock_interval_to_deadline(gate_ms, NSEC_PER_MSEC, &deadline);
			}
			if (ufshc_v28_idle_call_note_armed != NULL) {
				ufshc_v28_idle_call_note_armed();
			}
			(void)thread_call_enter_delayed(ufs_idle_call, deadline);
		}
	} else if (!ufs_bw_on && !hc_dead && !hc_closed && !ufs_power_quiesced &&
	    os_atomic_load(&hc_in_flight, acquire) == 0 &&
	    os_atomic_load(&ufs_io_in_flight, acquire) == 0 &&
	    ((ufshc_v24_hold_pending != NULL && ufshc_v24_hold_pending()) ||
	     (ufshc_v31_consume_dark_poke != NULL && ufshc_v31_consume_dark_poke())) &&
	    ufshc_v24_on_idle_locked != NULL) {
		/* v25/w31: deferred dark downscale hold expired OR panel entered dark standby while UFS was already idle. */
		ufshc_v24_on_idle_locked();
	}
	lck_mtx_unlock(&ufs_power_lock);
}

static void
ufshc_power_resident(void)
{
	uint32_t enable = 1u;

	if (ufs_power_enabled || ufs_power_quiesced) {
		return;
	}
	PE_parse_boot_argn("ufs_power", &enable, sizeof(enable));
	if (enable == 0 || !hakios_soc_is_sm8750()) {
		return;
	}
	vm_offset_t page = ml_io_map(UFS_GCC_PAGE_PHYS, UFS_GCC_PAGE_SIZE);
	uint32_t hz[3] = { UINT32_MAX, UINT32_MAX, UINT32_MAX }, level = 0;

	if (page != 0) {
		hz[0] = ufs_rcg_hz(page, UFS_RCG_AXI);
		hz[1] = ufs_rcg_hz(page, UFS_RCG_UNIPRO);
		hz[2] = ufs_rcg_hz(page, UFS_RCG_ICE);
	}
	for (unsigned i = 0; i < 3u; i++) {
		uint32_t c = ufs_corner_of(hz[i]);
		if (c > level) {
			level = c;
		}
	}
	ufs_axi_mhz = hz[0] == UINT32_MAX ? -1 : (int32_t)(hz[0] / UFS_MHZ);
	ufs_unipro_mhz = hz[1] == UINT32_MAX ? -1 : (int32_t)(hz[1] / UFS_MHZ);
	ufs_ice_mhz = hz[2] == UINT32_MAX ? -1 : (int32_t)(hz[2] / UFS_MHZ);
	ufs_corner_lvl = level;
	if (level != 0) {
		ufs_cx_ok = hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_UFS, "cx.lvl", level);
		ufs_mx_ok = hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_UFS, "mx.lvl", level);
	}
	ufs_idle_call = thread_call_allocate(ufshc_power_idle_cb, NULL);
	ufs_power_enabled = true;
	hc_say("ufs: native: own votes: cx.lvl=%d mx.lvl=%d at level %u (axi %d, unipro %d, ice %d MHz)\n",
	    ufs_cx_ok ? 1 : 0, ufs_mx_ok ? 1 : 0, level, ufs_axi_mhz, ufs_unipro_mhz, ufs_ice_mhz);
	if (ufshc_v24_on_resident != NULL) {
		ufshc_v24_on_resident(page, level);
	}
}

static uint64_t
ufshc_power_busy(void)
{
	uint64_t now;

	if (ufs_power_enabled && !hc_dead && !hc_closed && !ufs_power_quiesced &&
	    (!os_atomic_load(&ufs_bw_on, acquire) ||
	     (ufshc_v24_needs_busy_wake != NULL && ufshc_v24_needs_busy_wake()))) {
		lck_mtx_lock(&ufs_power_lock);
		if (!hc_dead && !hc_closed && !ufs_power_quiesced) {
			if (ufshc_v24_on_busy_locked != NULL) {
				ufshc_v24_on_busy_locked();
			}
			if (!ufs_bw_on) {
				bool ok = ufshc_power_bandwidth(true);
				os_atomic_store(&ufs_bw_on, true, release);
				if (ufshc_v28_idle_call_note_disarmed != NULL) {
					ufshc_v28_idle_call_note_disarmed();
				}
				if (ufshc_v26_on_bw_on_locked != NULL) {
					ufshc_v26_on_bw_on_locked();
				}
				if (ufs_bw_ons++ == 0) {
					hc_say("ufs: native: bandwidth asked (MODE_MAX peak %u KB/s on ufs-ddr, cpu-ufs enabled): %s\n",
					    UFS_MEM_PEAK_KBPS, ok ? "ok" : "a request failed");
				}
			}
		}
		lck_mtx_unlock(&ufs_power_lock);
	}
	now = mach_absolute_time();
	os_atomic_store(&ufs_bw_last, now, relaxed);
	return now;
}

static void
ufshc_power_maybe_schedule_idle(void)
{
	if (ufs_power_enabled && ufs_idle_call != NULL && !hc_dead && !hc_closed && !ufs_power_quiesced &&
	    os_atomic_load(&ufs_bw_on, acquire)) {
		uint64_t deadline = 0;
		uint32_t gate_ms = (ufshc_v26_bw_gating_delay_ms != NULL)
		    ? ufshc_v26_bw_gating_delay_ms() : UFS_GATING_DELAY_MS;
		__atomic_store_n(&ufs_bw_last, mach_absolute_time(), __ATOMIC_SEQ_CST);
		if (ufshc_v28_idle_call_try_skip_arm != NULL && ufshc_v28_idle_call_try_skip_arm(gate_ms)) {
			return;
		}
		clock_interval_to_deadline(gate_ms, NSEC_PER_MSEC, &deadline);
		if (ufshc_v28_idle_call_note_armed != NULL) {
			ufshc_v28_idle_call_note_armed();
		}
		(void)thread_call_enter_delayed(ufs_idle_call, deadline);
	}
}

void
ufshc_power_init(void)
{
	ufshc_power_resident();
}

void
ufshc_power_io_begin(void)
{
	if (!ufs_power_enabled || ufs_power_quiesced) {
		return;
	}
	os_atomic_inc(&ufs_io_in_flight, relaxed);
	(void)ufshc_power_busy();
}

void
ufshc_power_io_end(void)
{
	if (!ufs_power_enabled) {
		return;
	}
	if (os_atomic_dec(&ufs_io_in_flight, acq_rel) == 0) {
		ufshc_power_maybe_schedule_idle();
	}
}

void
ufshc_power_quiesce(void)
{
	__atomic_store_n(&ufs_power_quiesced, true, __ATOMIC_RELEASE);
	if (ufs_idle_call != NULL &&
	    (ufshc_v24_quiesce_can_cancel_call == NULL || ufshc_v24_quiesce_can_cancel_call())) {
		(void)thread_call_cancel(ufs_idle_call);
	}
	if (ufshc_v24_on_quiesce != NULL) {
		ufshc_v24_on_quiesce();
	}
}

static int
sysctl_nx789j_ufs_power(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	extern int ufshc_v24_sysctl_append(char *buf, size_t cap);
	char buf[512];
	int len = snprintf(buf, sizeof(buf),
	    "enabled=%u axi_mhz=%d unipro_mhz=%d ice_mhz=%d corner=%u cx=%u mx=%u bw_on=%u bw_ons=%llu bw_offs=%llu",
	    ufs_power_enabled ? 1u : 0u, ufs_axi_mhz, ufs_unipro_mhz, ufs_ice_mhz, ufs_corner_lvl,
	    ufs_cx_ok ? 1u : 0u, ufs_mx_ok ? 1u : 0u, os_atomic_load(&ufs_bw_on, relaxed) ? 1u : 0u,
	    (unsigned long long)ufs_bw_ons, (unsigned long long)ufs_bw_offs);
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len < sizeof(buf) - 1u) {
		int extra = ufshc_v24_sysctl_append(buf + len, sizeof(buf) - (size_t)len);
		if (extra > 0) {
			len += extra;
		}
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_ufs_power, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_ufs_power, "A", "NX789J UFS native clock corner & RPMh dynamic bandwidth telemetry");

/* ---- Pure v24 UFS dynamic RCG/VF & Auto-Hibern8 helpers (host-testable, FP_ARITH=0) ---- */
#define UFSHC_CAP_AH8                   (1u << 23)      /* JESD223 CAP.AUTOH8 */
#define UFSHC_UFS_AH8_CFG               0xfcu           /* QCOM UFS_AH8_CFG (ufs-qcom.h) */
#define UFS_HW_CLK_CTRL_EN              ((1u << 2) | (1u << 3) | (1u << 4) | (1u << 5)) /* 0x3C */
#define UFS_AHIT_BRIGHT                 ((3u << 10) | 15u) /* TS=3 (1 ms) * 15 = 15 ms (0x0C0F) */
#define UFS_AHIT_DARK                   ((3u << 10) | 5u)  /* TS=3 (1 ms) * 5  = 5 ms  (0x0C05) */
#define UFS_RCG_CFG_MASK                0x71fu          /* SRC_SEL[10:8] | HID_DIV[4:0] */
#define UFS_RCG_CFG_SVS_201MHZ          ((5u << 8) | 7u)/* gpll4 / 4 = 201.5 MHz (same PLL as 403 MHz, SVS) */
#define UFS_RCG_CMD_UPDATE              1u
#define UFS_V24_BOOT_GRACE_US           60000000ULL     /* 60 s post-boot grace: never scale during boot/ADSP/MPSS */
#define UFS_CBCR_AXI                    0x77018u
#define UFS_CBCR_UNIPRO                 0x7706cu
#define UFS_CBCR_ICE                    0x7707cu
#define UFS_CBCR_HW_CTL                 (1u << 1)

static inline uint32_t
ufs_v24_rcg_low_cfg(uint32_t saved_cfg)
{
	return (saved_cfg & ~UFS_RCG_CFG_MASK) | UFS_RCG_CFG_SVS_201MHZ;
}

static inline uint32_t
ufs_v24_target_ahit(bool ah8_supported, bool ah8_enabled, bool panel_dark, uint32_t boot_ahit)
{
	if (!ah8_supported || !ah8_enabled) {
		return boot_ahit;
	}
	return panel_dark ? UFS_AHIT_DARK : UFS_AHIT_BRIGHT;
}

static inline bool
ufs_v24_should_upscale_on_busy(bool scaled_down, bool panel_dark, bool force_full)
{
	/* v24-r3: ALWAYS restore 403 MHz / NOM (256) before ANY UFS I/O (bright or dark).
	 * SM8750 UFS 4.0 HS-Gear5 + REG_UFS_SYS1CLK_1US (0xC0) expect 403 MHz / NOM during transfer;
	 * dark idle re-enters 201.5 MHz / SVS (128) automatically 50 ms after I/O finishes. */
	(void)panel_dark;
	(void)force_full;
	return scaled_down;
}

static inline bool
ufs_v24_can_downscale(bool scale_ready, bool scaled_down, bool panel_dark, uint64_t uptime_us,
    uint32_t hc_inf, uint32_t io_inf, uint32_t utrldbr, uint32_t utmrldbr)
{
	return scale_ready && !scaled_down && panel_dark && uptime_us >= UFS_V24_BOOT_GRACE_US &&
	    hc_inf == 0u && io_inf == 0u && utrldbr == 0u && utmrldbr == 0u;
}

static inline bool
ufs_v24_can_program_ah8(bool ah8_ready, bool panel_dark, uint64_t uptime_us,
    uint32_t hc_inf, uint32_t io_inf, uint32_t utrldbr, uint32_t utmrldbr)
{
	return ah8_ready && panel_dark && uptime_us >= UFS_V24_BOOT_GRACE_US &&
	    hc_inf == 0u && io_inf == 0u && utrldbr == 0u && utmrldbr == 0u;
}
/* ---- End pure v24 UFS dynamic RCG/VF & Auto-Hibern8 helpers ---- */

/* ---- Pure v25 UFS dark downscale hold helpers (host-testable, FP_ARITH=0) ---- */
/*
 * v25 dark downscale hold: r5 dark logs show the NOM<->SVS cycle (2 RCG passes + 4 RPMh ARC votes + 12 BCM
 * votes) running back-to-back for every small write burst. Optionally keep 403 MHz/NOM until the controller
 * has been idle for hold_us, so a burst of I/Os costs one cycle. hold_us == 0 is the exact v24-r3 behaviour.
 * Returns the microseconds still to wait (0 = downscale now).
 */
#define UFS_V24_DARK_HOLD_MS_DEFAULT    0u
#define UFS_V24_DARK_HOLD_MS_MAX        10000u

static inline uint64_t
ufs_v24_dark_hold_remaining_us(uint64_t since_idle_us, uint64_t hold_us)
{
	if (hold_us == 0u || since_idle_us >= hold_us) {
		return 0u;
	}
	return hold_us - since_idle_us;
}

static inline uint32_t
ufs_v24_clamp_hold_ms(uint32_t ms)
{
	return ms > UFS_V24_DARK_HOLD_MS_MAX ? UFS_V24_DARK_HOLD_MS_MAX : ms;
}
/* ---- End pure v25 UFS dark downscale hold helpers ---- */

/* ---- Pure v58-w22 UFS adaptive dark downscale hold & AH8 race-guard helpers (host-testable, FP_ARITH=0) ---- */
#define UFS_V24_DARK_HOLD_NX789J_DEFAULT_MS     300u    /* NX789J safe default: coalesces dark 50..280 ms bursts */
#define UFS_V24_DARK_HOLD_THRASH_WIN_US         2000000ULL /* consecutive dark upscales <=2 s = thrash burst */
#define UFS_V24_DARK_HOLD_QUIET_RESET_US        10000000ULL /* >=10 s between dark upscales resets streak */
#define UFS_V24_DARK_HOLD_THRASH_CAP_MS         1000u   /* adaptive burst extension ceiling (ms) */
#define UFS_V24_DARK_HOLD_LEEWAY_MIN_US         25000ULL
#define UFS_V24_DARK_HOLD_LEEWAY_MAX_US         250000ULL

static inline uint32_t
ufs_v24_default_hold_ms_w22(bool has_arg, uint32_t arg_ms, bool is_nx789j)
{
	if (has_arg) {
		return ufs_v24_clamp_hold_ms(arg_ms);
	}
	return is_nx789j ? UFS_V24_DARK_HOLD_NX789J_DEFAULT_MS : UFS_V24_DARK_HOLD_MS_DEFAULT;
}

/*
 * Adaptive burst-thrash dark hold (pure integer, FP_ARITH=0):
 *   - base_ms == 0 always returns 0 (exact v24-r3 rollback).
 *   - Tracks consecutive dark upscales within 2 s; extends hold 300 -> 600 -> 1000 ms (capped at
 *     MAX(base_ms, 1000 ms) and UFS_V24_DARK_HOLD_MS_MAX) to quench NOM<->SVS flapping, and
 *     decays cleanly back to base_ms once >=10 s elapse without a dark upscale.
 */
static inline uint32_t
ufs_v24_adaptive_hold_ms_w22(uint32_t base_ms, uint64_t since_last_up_us, uint32_t *thrash_streak)
{
	uint32_t clamped = ufs_v24_clamp_hold_ms(base_ms);
	uint32_t streak = (thrash_streak != NULL) ? *thrash_streak : 0u;

	if (clamped == 0u) {
		if (thrash_streak != NULL) {
			*thrash_streak = 0u;
		}
		return 0u;
	}
	if (since_last_up_us >= UFS_V24_DARK_HOLD_QUIET_RESET_US) {
		streak = 0u;
		if (thrash_streak != NULL) {
			*thrash_streak = 0u;
		}
	}
	uint32_t cap_ms = (clamped > UFS_V24_DARK_HOLD_THRASH_CAP_MS) ? clamped : UFS_V24_DARK_HOLD_THRASH_CAP_MS;
	uint32_t eff = clamped;
	if (streak >= 2u) {
		eff = cap_ms;
	} else if (streak == 1u) {
		uint32_t twice = (clamped <= UFS_V24_DARK_HOLD_MS_MAX / 2u) ? (clamped * 2u) : UFS_V24_DARK_HOLD_MS_MAX;
		eff = (twice > cap_ms) ? cap_ms : twice;
	}
	return ufs_v24_clamp_hold_ms(eff);
}

static inline bool
ufs_v24_note_dark_upscale_w22(uint32_t base_ms, uint64_t now_us, uint64_t *last_up_us, uint32_t *thrash_streak)
{
	if (last_up_us == NULL || thrash_streak == NULL) {
		return false;
	}
	if (base_ms == 0u) {
		*last_up_us = now_us;
		*thrash_streak = 0u;
		return false;
	}
	uint64_t prev = *last_up_us;
	*last_up_us = now_us;
	if (prev == 0ull || now_us < prev) {
		*thrash_streak = 0u;
		return false;
	}
	uint64_t gap = now_us - prev;
	if (gap <= UFS_V24_DARK_HOLD_THRASH_WIN_US) {
		if (*thrash_streak < 3u) {
			(*thrash_streak)++;
		}
		return true;
	}
	if (gap >= UFS_V24_DARK_HOLD_QUIET_RESET_US) {
		*thrash_streak = 0u;
	} else if (*thrash_streak > 0u) {
		(*thrash_streak)--;
	}
	return false;
}

static inline uint64_t
ufs_v24_dark_hold_leeway_us_w22(uint64_t hold_rem_us)
{
	if (hold_rem_us < UFS_V24_DARK_HOLD_LEEWAY_MIN_US * 2ull) {
		return 0ull;
	}
	uint64_t leeway = hold_rem_us / 4ull;
	if (leeway < UFS_V24_DARK_HOLD_LEEWAY_MIN_US) {
		leeway = UFS_V24_DARK_HOLD_LEEWAY_MIN_US;
	}
	if (leeway > UFS_V24_DARK_HOLD_LEEWAY_MAX_US) {
		leeway = UFS_V24_DARK_HOLD_LEEWAY_MAX_US;
	}
	return leeway;
}

/*
 * Wave-22 AH8-vs-deferred-hold safety guard:
 *   NEVER enable UFS_HW_CLK_CTRL_EN / AHIT while a deferred dark RCG downscale is pending
 *   (hold_pending==true), otherwise HWCG can gate GCC RCGs (ROOT_OFF=1) before the deferred
 *   403->201.5 MHz CMD_UPDATE runs and permanently latch scale_err / scale_ready=false.
 */
static inline bool
ufs_v24_can_program_ah8_w22(bool ah8_ready, bool hold_pending, bool panel_dark, uint64_t uptime_us,
    uint32_t hc_inf, uint32_t io_inf, uint32_t utrldbr, uint32_t utmrldbr)
{
	if (hold_pending) {
		return false;
	}
	return ufs_v24_can_program_ah8(ah8_ready, panel_dark, uptime_us, hc_inf, io_inf, utrldbr, utmrldbr);
}
/* ---- End pure v58-w22 UFS adaptive dark downscale hold & AH8 race-guard helpers ---- */

/* ---- Pure v58-w23b UFS quiesce atomic-context safety helpers ---- */
static inline bool
ufs_v24_quiesce_is_atomic(int preempt_lvl, bool irqs_en)
{
	return (preempt_lvl != 0) || !irqs_en;
}

static inline bool
ufs_v24_quiesce_can_cancel_call(int preempt_lvl, bool irqs_en)
{
	return !ufs_v24_quiesce_is_atomic(preempt_lvl, irqs_en);
}
/* ---- End pure v58-w23b UFS quiesce atomic-context safety helpers ---- */

/* ---- Pure v58-w26 UFS adaptive BW gating, sustained dark-hold & SM8750 AH8/HWCG safety helpers ---- */
#define UFS_W26_BW_GATE_DARK_MS         50u     /* dark idle keeps fast 50 ms BW retirement for standby power */
#define UFS_W26_BW_GATE_BRIGHT_BASE_MS  100u    /* bright base coalesces 50..99 ms inter-page RPMh vote flaps */
#define UFS_W26_BW_GATE_BRIGHT_MID_MS   200u    /* bright rapid burst tier 1 */
#define UFS_W26_BW_GATE_BRIGHT_MAX_MS   300u    /* bright sustained burst cap (still retires <=300 ms idle) */
#define UFS_W26_BW_BURST_WIN_US         500000ULL  /* consecutive bw_on <=500 ms indicates burst thrash */
#define UFS_W26_BW_QUIET_RESET_US       2000000ULL /* >=2 s quiet resets bright BW burst streak */
#define UFS_W26_DARK_THRASH_EXT_WIN_US  5000000ULL /* 5 s iOS dark journal write spacing */
#define UFS_W26_DARK_THRASH_QUIET_US    15000000ULL/* 15 s quiet resets extended dark hold back to 300 ms */
#define UFS_W26_DARK_HOLD_EXT_CAP_MS    2000u   /* tier-3 dark burst cap (2 s) cuts NOM<->SVS flaps */
#define UFS_W26_HWCG_ALL_MASK           0x7u    /* AXI + UniPro + ICE CBCR HW_CTL all armed */

/*
 * SM8750 AH8/HWCG fail-closed opt-in gate (upstream Linux ufs-qcom.c + live v58-wave17b silicon):
 *   - ufs_ah8 stays strictly 0 by default (UEFI UFSDxe dual-driver has no DME_HIBER_EXIT recovery).
 *   - Even when explicitly opted in (ufs_ah8=1), refuse AH8 programming if GCC CBCR HW_CTL is off
 *     (hwcg_mask != 0x7, live NX789J reports hwcg=0x0) or any prior RCG/IO error has latched.
 */
static inline bool
ufs_v26_ah8_hwcg_safe(uint32_t hwcg_mask, uint32_t scale_err, uint32_t io_err_latch)
{
	return (hwcg_mask == UFS_W26_HWCG_ALL_MASK) && (scale_err == 0u) && (io_err_latch == 0u);
}

/*
 * Adaptive UFS RPMh bandwidth retirement delay (ms):
 *   - Dark screen: stays 50 ms (fast standby vote retirement; 100 ms only on tight dark burst).
 *   - Bright screen: 100 ms base -> 200 ms -> 300 ms cap on back-to-back bw_on flaps (<=500 ms),
 *     eliminating 6-BCM RPMh vote churn during boot/app launch while retiring <=300 ms after idle.
 */
static inline uint32_t
ufs_v26_bw_gating_delay_ms(bool panel_dark, uint64_t since_last_on_us, uint32_t burst_streak)
{
	if (since_last_on_us >= UFS_W26_BW_QUIET_RESET_US) {
		burst_streak = 0u;
	}
	if (panel_dark) {
		return (burst_streak >= 2u) ? UFS_W26_BW_GATE_BRIGHT_BASE_MS : UFS_W26_BW_GATE_DARK_MS;
	}
	if (burst_streak >= 3u) {
		return UFS_W26_BW_GATE_BRIGHT_MAX_MS;
	}
	if (burst_streak >= 1u) {
		return UFS_W26_BW_GATE_BRIGHT_MID_MS;
	}
	return UFS_W26_BW_GATE_BRIGHT_BASE_MS;
}

static inline void
ufs_v26_note_bw_on(uint64_t now_us, uint64_t *last_on_us, uint32_t *burst_streak)
{
	if (last_on_us == NULL || burst_streak == NULL) {
		return;
	}
	uint64_t prev = *last_on_us;
	*last_on_us = now_us;
	if (prev == 0ull || now_us < prev) {
		*burst_streak = 0u;
		return;
	}
	uint64_t gap = now_us - prev;
	if (gap <= UFS_W26_BW_BURST_WIN_US) {
		if (*burst_streak < 4u) {
			(*burst_streak)++;
		}
	} else if (gap >= UFS_W26_BW_QUIET_RESET_US) {
		*burst_streak = 0u;
	} else if (*burst_streak > 0u) {
		(*burst_streak)--;
	}
}

/*
 * Sustained dark-burst hold extension layered cleanly over Wave-22 ufs_v24_adaptive_hold_ms_w22():
 *   - base_ms == 0 always returns 0 (exact v24-r3 rollback).
 *   - On sustained iOS dark background bursts (streak >= 3 within 5 s upscale spacing), extends
 *     hold from 1000 ms to 2000 ms (capped at MAX(base_ms, 2000 ms)) to halve NOM<->SVS flaps
 *     while resetting cleanly back to base_ms after 15 s quiet (>=94% dark SVS residency).
 */
static inline uint32_t
ufs_v26_dark_hold_ms(uint32_t base_ms, uint32_t w22_eff_ms, uint64_t since_last_up_us, uint32_t streak)
{
	uint32_t clamped = ufs_v24_clamp_hold_ms(base_ms);
	if (clamped == 0u) {
		return 0u;
	}
	if (since_last_up_us >= UFS_W26_DARK_THRASH_QUIET_US) {
		return clamped;
	}
	if (streak >= 3u) {
		uint32_t cap = (clamped > UFS_W26_DARK_HOLD_EXT_CAP_MS) ? clamped : UFS_W26_DARK_HOLD_EXT_CAP_MS;
		return ufs_v24_clamp_hold_ms(cap > w22_eff_ms ? cap : w22_eff_ms);
	}
	return ufs_v24_clamp_hold_ms(w22_eff_ms);
}

static inline bool
ufs_v26_note_dark_upscale(uint32_t base_ms, uint64_t now_us, uint64_t *last_up_us, uint32_t *thrash_streak)
{
	if (last_up_us == NULL || thrash_streak == NULL) {
		return false;
	}
	uint64_t prev = *last_up_us;
	uint32_t prev_streak = *thrash_streak;
	if (ufs_v24_note_dark_upscale_w22(base_ms, now_us, last_up_us, thrash_streak)) {
		return true;
	}
	if (base_ms != 0u && prev != 0ull && now_us >= prev &&
	    (now_us - prev) <= UFS_W26_DARK_THRASH_EXT_WIN_US) {
		*thrash_streak = (prev_streak < 4u) ? (prev_streak + 1u) : 4u;
		return true;
	}
	return false;
}

static inline void
ufs_v26_on_dark_hold_cancel(bool was_pending, bool panel_dark, uint64_t now_us,
    uint64_t *last_up_us, uint32_t *thrash_streak)
{
	if (last_up_us == NULL || thrash_streak == NULL) {
		return;
	}
	if (!panel_dark) {
		*thrash_streak = 0u;
		return;
	}
	if (was_pending && *thrash_streak > 0u) {
		*last_up_us = now_us;
	}
}
/* ---- End pure v58-w26 UFS adaptive BW gating, sustained dark-hold & SM8750 AH8/HWCG safety helpers ---- */

/* ---- Pure v58-w28 UFS idle-timer coalescing & exact re-arm helpers (host-testable, FP_ARITH=0) ---- */
#define UFS_W28_REARM_MIN_US            5000ULL /* 5 ms floor on remaining-time re-arm */

/*
 * Skip redundant thread_call_enter_delayed() spinlock re-arms under high-IOPS QD=1 bursts:
 *   When ufs_idle_call is already armed and less than half of gate_ms has elapsed since arming,
 *   stamping ufs_bw_last (SEQ_CST) is sufficient because the pending callback will inspect
 *   ufs_bw_last and either retire or re-arm cleanly for the exact remaining interval.
 */
static inline bool
ufs_v28_should_skip_idle_arm(bool armed, uint64_t armed_at_us, uint64_t now_us, uint32_t gate_ms)
{
	if (!armed || gate_ms == 0u || now_us < armed_at_us) {
		return false;
	}
	uint64_t half_gate_us = (uint64_t)gate_ms * 500ULL;
	return (now_us - armed_at_us) < half_gate_us;
}

static inline uint64_t
ufs_v28_rearm_delay_us(uint64_t elapsed_us, uint32_t gate_ms)
{
	uint64_t gate_us = (uint64_t)(gate_ms == 0u ? UFS_GATING_DELAY_MS : gate_ms) * 1000ULL;
	if (elapsed_us >= gate_us) {
		return UFS_W28_REARM_MIN_US;
	}
	uint64_t rem = gate_us - elapsed_us;
	if (rem < UFS_W28_REARM_MIN_US) {
		return UFS_W28_REARM_MIN_US;
	}
	if (rem > gate_us) {
		return gate_us;
	}
	return rem;
}
/* ---- End pure v58-w28 UFS idle-timer coalescing & exact re-arm helpers ---- */

/* ---- Pure v58-w31 UFS SM8750 AH8 audit & dark-transition downscale trigger helpers (host-testable, FP_ARITH=0) ---- */
/*
 * SM8750 / NX789J UFS 4.0 Auto-Hibern8 (AH8) audit findings (live v58-wave24 + loader.c + ufs-qcom.c):
 *   1. ufs_ah8 defaults to 0 (UFS_W31_AH8_BLK_OPT_OUT).
 *   2. UEFI leaves all 3 GCC UFS CBCR HW_CTL bits off (hwcg=0x0, ah8_cfg=0x1800 -> UFS_W31_AH8_BLK_HWCG_OFF).
 *   3. On UFSHCI 4.0 (ver=0x400), all I/O runs through Core-0 loader.c:nx_ufshc_submit() / nx_ufshc_restore()
 *      which lacks runtime DME_HIBERNATE_EXIT (0x18) recovery and permanently poisons storage (nx_ufshc_poisoned=1)
 *      on any IS & 0x71880 (ULSS|DFES|UTPES|HCFES|SBFES|CEFES) if AH8 fires while RCGs are at 201.5 MHz with
 *      UEFI's 403 MHz UFS_SYS1CLK_1US / DME_VS_CORE_CLK_CTRL divider (UFS_W31_AH8_BLK_DUAL_DRV).
 *   4. Conversely, dark-idle RCG 403->201.5 MHz (same gpll4) + CX/MX NOM(256)->SVS(128) is 100% proven
 *      zero-error (scale_err=0, io_err_latch=0), YET missed every bright-idle -> dark-standby transition
 *      whenever bw_on had already dropped before panel_dark flipped true (or before 60 s boot grace expired),
 *      leaving CX/MX rails pinned at NOM(256) until a random dark I/O occurred!
 *   - Wave-31 keeps AH8 strictly fail-closed with explicit ah8_blk bitmask telemetry, fixes AHIT-before-RCG
 *     disarm ordering on upscale, and closes the bright-idle -> dark-standby SVS gap via lockless poke.
 */
#define UFS_W31_AH8_BLK_OPT_OUT         (1u << 0)
#define UFS_W31_AH8_BLK_HWCG_OFF        (1u << 1)
#define UFS_W31_AH8_BLK_DUAL_DRV        (1u << 2)
#define UFS_W31_AH8_BLK_NO_CAP          (1u << 3)
#define UFS_W31_AH8_BLK_ERR_LATCH       (1u << 4)

static inline uint32_t
ufs_v31_ah8_block_mask(bool ah8_en, bool cap_ah8, uint32_t ver, uint32_t hce,
    uint32_t hwcg_mask, bool native_list_in, uint32_t scale_err, uint32_t io_err_latch)
{
	uint32_t mask = 0u;

	if (!ah8_en) {
		mask |= UFS_W31_AH8_BLK_OPT_OUT;
	}
	if (hwcg_mask != UFS_W26_HWCG_ALL_MASK) {
		mask |= UFS_W31_AH8_BLK_HWCG_OFF;
	}
	if (!native_list_in) {
		mask |= UFS_W31_AH8_BLK_DUAL_DRV;
	}
	if (!cap_ah8 || ver < 0x200u || (hce & 1u) == 0u) {
		mask |= UFS_W31_AH8_BLK_NO_CAP;
	}
	if (scale_err != 0u || io_err_latch != 0u) {
		mask |= UFS_W31_AH8_BLK_ERR_LATCH;
	}
	return mask;
}

static inline bool
ufs_v31_ah8_safe_to_arm(bool ah8_en, bool cap_ah8, uint32_t ver, uint32_t hce,
    uint32_t hwcg_mask, bool native_list_in, uint32_t scale_err, uint32_t io_err_latch)
{
	return ufs_v31_ah8_block_mask(ah8_en, cap_ah8, ver, hce, hwcg_mask, native_list_in,
	    scale_err, io_err_latch) == 0u;
}

static inline bool
ufs_v31_should_poke_dark_downscale(bool power_enabled, bool dead, bool closed, bool quiesced,
    bool scale_ready, bool scaled_down, bool bw_on, bool hold_pending, bool panel_dark,
    uint64_t uptime_us, uint32_t hc_inf, uint32_t io_inf, bool poke_pending)
{
	return power_enabled && !dead && !closed && !quiesced &&
	    scale_ready && !scaled_down && !bw_on && !hold_pending && panel_dark &&
	    uptime_us >= UFS_V24_BOOT_GRACE_US && hc_inf == 0u && io_inf == 0u && !poke_pending;
}
/* ---- End pure v58-w31 UFS SM8750 AH8 audit & dark-transition downscale trigger helpers ---- */

/* ---- Pure v58-w71 UFS active-link clock-scale guard & UniPro link telemetry helpers (host-testable, FP_ARITH=0) ---- */
/*
 * Root-cause fix (live NX789J UFS 4.0 throughput collapse to ~608 kB/s after 1,407 active-link scale cycles):
 *   Upstream Linux drivers/ufs/host/ufs-qcom.c (ufs_qcom_clk_scale_notify) strictly requires entering
 *   Hibern8 (ufshcd_uic_hibern8_enter) AND reprogramming REG_UFS_SYS1CLK_1US (0xC0),
 *   DME_VS_CORE_CLK_CTRL (0xD002), and PA_VS_CORE_CLK_40NS_CYCLES (0x9007) before changing
 *   gcc_ufs_phy_{axi,unipro_core,ice_core}_clk_src or CX/MX corner.
 *   On SM8750 with ah8_en=0 (active HS-G5 link), toggling RCGs 403<->201.5 MHz and CX/MX NOM<->SVS
 *   without Hibern8 or UniPro timer/gear sync silently degrades the M-PHY/UniPro link (e.g. PWM-G1
 *   ~608 kB/s across both ufs_native=1 and UEFI ufs_native=0, LUN 0 and LUN 4) with scale_err=0 and
 *   ufs_native_errors=0.
 *   Wave-71 sets ufs_scale default to 0 (matching upstream iola1999: static boot CX/MX + dynamic RPMh
 *   BCM bandwidth gating only), gates ufs_scale=1 behind verified Hibern8 readiness (ufs_scale=2 for
 *   explicit lab-only override), reads live hardware RCG rates, flags slow reads, and exposes safe
 *   read-only UIC DME_GET link-gear telemetry via hw.nx789j_ufs_link.
 */
#define UFS_W71_SCALE_DEFAULT           0u
#define UFS_W71_SCALE_FORCE_ARG         2u
#define UFS_W71_SCALE_BLK_DEFAULT_OFF   (1u << 0)
#define UFS_W71_SCALE_BLK_NO_HIBERN8    (1u << 1)
#define UFS_W71_SCALE_BLK_NO_RCG        (1u << 2)
#define UFS_W71_SCALE_BLK_LOW_CORNER    (1u << 3)
#define UFS_W71_SCALE_BLK_ERR_LATCH     (1u << 4)

#define UFS_W71_PWR_FAST                1u
#define UFS_W71_PWR_SLOW                2u
#define UFS_W71_PWR_FASTAUTO            4u
#define UFS_W71_PWR_SLOWAUTO            5u
#define UFS_W71_HS_HEALTHY_MIN_GEAR     3u
#define UFS_W71_HS_HEALTHY_MIN_LANES    2u
#define UFS_W71_SLOW_READ_MIN_US        20000ULL        /* 20 ms floor before flagging a slow read */
#define UFS_W71_SLOW_READ_US_PER_BLK    400ULL          /* >400 us / 4 KiB (~<10 MB/s) indicates link degradation */

/* MIPI UniPro / Qualcomm vendor MIB attributes for read-only local DME_GET (0x01) */
#define UFS_MIB_TX_FSM_STATE            0x0041u
#define UFS_MIB_PA_ACTIVETXDATALANES    0x1560u
#define UFS_MIB_PA_TXGEAR               0x1568u
#define UFS_MIB_PA_HSSERIES             0x156au
#define UFS_MIB_PA_PWRMODE              0x1571u
#define UFS_MIB_PA_ACTIVERXDATALANES    0x1580u
#define UFS_MIB_PA_RXGEAR               0x1583u
#define UFS_MIB_PA_MAXRXHSGEAR          0x1587u
#define UFS_MIB_PA_VS_CORE_CLK_40NS     0x9007u
#define UFS_MIB_DME_VS_CORE_CLK_CTRL    0xd002u

static inline uint32_t
ufs_w71_scale_block_mask(uint32_t scale_arg, bool ah8_ready, uint32_t scalable_rcgs,
    uint32_t boot_lvl, uint32_t scale_err, uint32_t io_err_latch)
{
	uint32_t mask = 0u;

	if (scale_arg == 0u) {
		mask |= UFS_W71_SCALE_BLK_DEFAULT_OFF;
	}
	if (scale_arg != UFS_W71_SCALE_FORCE_ARG && !ah8_ready) {
		mask |= UFS_W71_SCALE_BLK_NO_HIBERN8;
	}
	if (scalable_rcgs == 0u) {
		mask |= UFS_W71_SCALE_BLK_NO_RCG;
	}
	if (boot_lvl <= HAKIOS_RPMPD_LEVEL_SVS) {
		mask |= UFS_W71_SCALE_BLK_LOW_CORNER;
	}
	if (scale_err != 0u || io_err_latch != 0u) {
		mask |= UFS_W71_SCALE_BLK_ERR_LATCH;
	}
	return mask;
}

static inline bool
ufs_w71_scale_ready(uint32_t scale_arg, bool ah8_ready, bool has_gcc_page, uint32_t scalable_rcgs,
    uint32_t boot_lvl, uint32_t scale_err, uint32_t io_err_latch)
{
	if (!has_gcc_page) {
		return false;
	}
	return ufs_w71_scale_block_mask(scale_arg, ah8_ready, scalable_rcgs, boot_lvl,
	    scale_err, io_err_latch) == 0u;
}

static inline bool
ufs_w71_pwr_mode_is_fast(uint32_t mode)
{
	return mode == UFS_W71_PWR_FAST || mode == UFS_W71_PWR_FASTAUTO;
}

static inline bool
ufs_w71_pwr_mode_is_slow(uint32_t mode)
{
	return mode == UFS_W71_PWR_SLOW || mode == UFS_W71_PWR_SLOWAUTO;
}

static inline bool
ufs_w71_link_is_hs_healthy(uint32_t tx_gear, uint32_t rx_gear, uint32_t tx_lanes,
    uint32_t rx_lanes, uint32_t pwr_mode)
{
	uint32_t tx_mode = pwr_mode & 0xfu;
	uint32_t rx_mode = (pwr_mode >> 4) & 0xfu;

	return ufs_w71_pwr_mode_is_fast(tx_mode) && ufs_w71_pwr_mode_is_fast(rx_mode) &&
	    tx_gear >= UFS_W71_HS_HEALTHY_MIN_GEAR && rx_gear >= UFS_W71_HS_HEALTHY_MIN_GEAR &&
	    tx_lanes >= UFS_W71_HS_HEALTHY_MIN_LANES && rx_lanes >= UFS_W71_HS_HEALTHY_MIN_LANES;
}

static inline bool
ufs_w71_link_is_pwm_fallback(uint32_t pwr_mode)
{
	uint32_t tx_mode = pwr_mode & 0xfu;
	uint32_t rx_mode = (pwr_mode >> 4) & 0xfu;

	return ufs_w71_pwr_mode_is_slow(tx_mode) || ufs_w71_pwr_mode_is_slow(rx_mode);
}

static inline bool
ufs_w71_is_slow_read_us(uint64_t wait_us, uint32_t blocks)
{
	uint64_t blks = (blocks == 0u) ? 1ULL : (uint64_t)blocks;

	return wait_us >= UFS_W71_SLOW_READ_MIN_US &&
	    wait_us > blks * UFS_W71_SLOW_READ_US_PER_BLK;
}

static inline bool
ufs_w71_dme_probe_allowed(bool usable, bool list_in, bool closed, bool dead, bool quiesced,
    uint32_t take_back, uint32_t hc_inf, uint32_t utrldbr, uint32_t utmrldbr, uint32_t hcs)
{
	return usable && list_in && !closed && !dead && !quiesced && take_back == 0u &&
	    hc_inf == 0u && utrldbr == 0u && utmrldbr == 0u && (hcs & HCS_UCRDY) != 0u;
}
/* ---- End pure v58-w71 UFS active-link clock-scale guard & UniPro link telemetry helpers ---- */

extern int get_preemption_level(void);

extern const char *hakios_soc_device(void) __attribute__((weak));

static bool
ufs_is_nx789j_board(void)
{
	const char *dev = (hakios_soc_device != NULL) ? hakios_soc_device() : NULL;
	return dev != NULL && strcmp(dev, "nx789j") == 0;
}

extern bool hakios_dada_panel_is_off(void) __attribute__((weak));

static const uint32_t ufs_v24_rcg_offs[3] = { UFS_RCG_AXI, UFS_RCG_UNIPRO, UFS_RCG_ICE };

static vm_offset_t ufs_v24_gcc_page;
static vm_offset_t ufs_v24_hc;
static uint64_t ufs_v24_init_time;
static uint32_t ufs_v24_boot_lvl;
static uint32_t ufs_v24_saved_cfg[3];
static int32_t ufs_v24_boot_mhz[3] = { -1, -1, -1 };
static bool ufs_v24_rcg_scalable[3];
static uint32_t ufs_v24_hwcg_mask;
static bool ufs_v24_scale_en;
static bool ufs_v24_scale_ready;
static uint32_t ufs_v24_scaled_down;
static uint64_t ufs_v24_scale_dn, ufs_v24_scale_up;
static uint32_t ufs_v24_scale_err;
static uint32_t ufs_v24_io_err_latch;
static uint32_t ufs_v24_dark_hold_ms = UFS_V24_DARK_HOLD_MS_DEFAULT;
static uint32_t ufs_v24_eff_hold_ms = UFS_V24_DARK_HOLD_MS_DEFAULT;
static bool ufs_v24_hold_pending;               /* (ufs_power_lock) a deferred dark downscale is armed */
static uint64_t ufs_v24_hold_defer;
static uint64_t ufs_v24_last_dark_up_us;
static uint32_t ufs_v24_thrash_streak;
static uint64_t ufs_v24_thrash_ext;
static uint64_t ufs_v26_last_bw_on_us;
static uint32_t ufs_v26_bw_burst_streak;
static uint32_t ufs_v26_last_gate_ms = UFS_GATING_DELAY_MS;
static uint32_t ufs_v26_ah8_refused;
static volatile uint32_t ufs_v28_idle_armed;
static volatile uint64_t ufs_v28_idle_armed_at_us;
static volatile uint64_t ufs_v28_idle_arm_skips;
static volatile uint32_t ufs_v31_dark_poke;
static volatile uint64_t ufs_v31_dark_pokes;
static uint32_t ufs_v31_ver;
static uint32_t ufs_v31_hce;
static uint32_t ufs_w71_scale_arg = UFS_W71_SCALE_DEFAULT;
static uint32_t ufs_w71_scalable_rcgs;
static volatile uint64_t ufs_w71_slow_reads;

struct ufs_w71_link_snap {
	bool     valid;
	uint32_t tx_gear;
	uint32_t rx_gear;
	uint32_t tx_lanes;
	uint32_t rx_lanes;
	uint32_t pwr_mode;
	uint32_t hs_series;
	uint32_t max_rx_gear;
	uint32_t tx_fsm;
	uint32_t core_clk_ctrl;
	uint32_t clk_40ns;
	uint64_t probes;
	uint32_t errs;
};
static struct ufs_w71_link_snap ufs_w71_link;

static void
ufshc_w71_note_read_us(uint64_t wait_us, uint32_t blocks)
{
	if (ufs_w71_is_slow_read_us(wait_us, blocks)) {
		os_atomic_inc(&ufs_w71_slow_reads, relaxed);
	}
}

static int32_t
ufs_w71_live_rcg_mhz(uint32_t rcg)
{
	if (ufs_v24_gcc_page == 0) {
		return -1;
	}
	uint32_t hz = ufs_rcg_hz(ufs_v24_gcc_page, rcg);
	return (hz == UINT32_MAX) ? -1 : (int32_t)(hz / UFS_MHZ);
}

static bool ufs_v24_ah8_en;
static bool ufs_v24_cap_ah8;
static bool ufs_v24_ah8_ready;
static volatile bool ufs_v24_ah8_active;
static uint32_t ufs_v24_boot_ahit, ufs_v24_boot_ah8_cfg;
static uint32_t ufs_v24_cur_ahit;

static inline uint32_t
ufs_v24_hc_rd(uint32_t reg)
{
	return *(volatile uint32_t *)(ufs_v24_hc + reg);
}

static inline void
ufs_v24_hc_wr(uint32_t reg, uint32_t val)
{
	__asm__ volatile ("dsb sy" ::: "memory");
	*(volatile uint32_t *)(ufs_v24_hc + reg) = val;
	__asm__ volatile ("dsb sy" ::: "memory");
}

static inline vm_offset_t
ufs_v24_rcg_va(uint32_t rcg)
{
	return ufs_v24_gcc_page + (vm_offset_t)(UFS_GCC_PHYS + rcg - UFS_GCC_PAGE_PHYS);
}

static bool
ufs_v24_rcg_wait_root_on(uint32_t rcg)
{
	vm_offset_t at = ufs_v24_rcg_va(rcg);
	uint64_t t0 = mach_absolute_time();

	while ((*(volatile uint32_t *)at & RCG_CMD_ROOT_OFF) != 0u) {
		if (hc_us_since(t0) >= 200ULL) {
			return false;
		}
		__builtin_arm_yield();
	}
	return true;
}

static bool
ufs_v24_rcg_write_cfg(uint32_t rcg, uint32_t new_cfg)
{
	vm_offset_t at = ufs_v24_rcg_va(rcg);
	uint32_t cmd = *(volatile uint32_t *)at;
	uint64_t t0;

	if ((cmd & RCG_CMD_ROOT_OFF) != 0u) {
		return false;
	}
	*(volatile uint32_t *)(at + RCG_CFG_OFFSET) = new_cfg;
	__asm__ volatile ("dsb sy" ::: "memory");
	*(volatile uint32_t *)at = cmd | UFS_RCG_CMD_UPDATE;
	__asm__ volatile ("dsb sy" ::: "memory");
	for (t0 = mach_absolute_time(); (*(volatile uint32_t *)at & UFS_RCG_CMD_UPDATE) != 0u;) {
		if (hc_us_since(t0) >= 500ULL) {
			return false;
		}
		__builtin_arm_yield();
	}
	return true;
}

static bool
ufs_v24_any_root_off(void)
{
	for (unsigned i = 0; i < 3u; i++) {
		if (ufs_v24_rcg_scalable[i] &&
		    (*(volatile uint32_t *)ufs_v24_rcg_va(ufs_v24_rcg_offs[i]) & RCG_CMD_ROOT_OFF) != 0u) {
			return true;
		}
	}
	return false;
}

static void
ufs_v24_apply_upscale_locked(bool force_full)
{
	bool panel_dark = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());
	bool ok = true;

	if (!ufs_v24_should_upscale_on_busy(os_atomic_load(&ufs_v24_scaled_down, acquire) != 0u,
	    panel_dark, force_full)) {
		return;
	}
	/* STRICT VF ORDER (STEP 1): raise CX & MX voltage to boot NOM BEFORE raising RCG clocks! */
	ufs_cx_ok = hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_UFS, "cx.lvl", ufs_v24_boot_lvl);
	ufs_mx_ok = hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_UFS, "mx.lvl", ufs_v24_boot_lvl);
	if (!ufs_cx_ok || !ufs_mx_ok) {
		ufs_v24_scale_err++;
		return;
	}
	ufs_corner_lvl = ufs_v24_boot_lvl;

	/* Wave-31: ALWAYS disarm AHIT before RCG CMD_UPDATE when AH8 was active (upstream ufshcd order),
	 * and if HWCG gated UFS RCGs (ROOT_OFF=1), clear UFS_HW_CLK_CTRL_EN so GCC forces roots ON first. */
	if (ufs_v24_hc != 0 && ufs_v24_ah8_active &&
	    ufs_v24_hc_rd(UFSHC_UTRLDBR) == 0u && ufs_v24_hc_rd(UFSHC_UTMRLDBR) == 0u) {
		ufs_v24_hc_wr(UFSHC_AHIT, ufs_v24_boot_ahit);
		ufs_v24_cur_ahit = ufs_v24_boot_ahit;
		if (ufs_v24_any_root_off() ||
		    (ufs_v24_hc_rd(UFSHC_UFS_AH8_CFG) & UFS_HW_CLK_CTRL_EN) != 0u) {
			ufs_v24_hc_wr(UFSHC_UFS_AH8_CFG, ufs_v24_boot_ah8_cfg);
			for (unsigned i = 0; i < 3u; i++) {
				if (ufs_v24_rcg_scalable[i]) {
					(void)ufs_v24_rcg_wait_root_on(ufs_v24_rcg_offs[i]);
				}
			}
		}
		__atomic_store_n(&ufs_v24_ah8_active, false, __ATOMIC_RELEASE);
	}

	/* STRICT VF ORDER (STEP 2): restore saved 403 MHz RCGs AFTER voltage is confirmed at NOM! */
	for (unsigned i = 0; i < 3u; i++) {
		if (!ufs_v24_rcg_scalable[i]) {
			continue;
		}
		if (!ufs_v24_rcg_write_cfg(ufs_v24_rcg_offs[i], ufs_v24_saved_cfg[i])) {
			ok = false;
		}
	}
	if (ok) {
		ufs_axi_mhz = ufs_v24_boot_mhz[0];
		ufs_unipro_mhz = ufs_v24_boot_mhz[1];
		ufs_ice_mhz = ufs_v24_boot_mhz[2];
		os_atomic_store(&ufs_v24_scaled_down, 0u, release);
		ufs_v24_scale_up++;
		if (panel_dark) {
			uint64_t now_us = hc_us_since(ufs_v24_init_time);
			if (ufs_v26_note_dark_upscale(ufs_v24_dark_hold_ms, now_us,
			    &ufs_v24_last_dark_up_us, &ufs_v24_thrash_streak)) {
				ufs_v24_thrash_ext++;
			}
		} else {
			ufs_v24_thrash_streak = 0u;
		}
		if (ufs_v24_scale_up == 1u) {
			hc_say("ufs: v24: upscaled back to %d MHz + NOM (%u) (dark=%u)\n",
			    ufs_axi_mhz, ufs_corner_lvl, panel_dark ? 1u : 0u);
		}
	} else {
		ufs_v24_scale_err++;
		ufs_v24_scale_ready = false;
		os_atomic_store(&ufs_v24_scaled_down, 0u, release);
		hc_say("ufs: v24: upscale rcg failed (err=%u), keeping NOM\n", ufs_v24_scale_err);
	}
}

static void
ufshc_v24_drain_doorbells_nolock(void)
{
	if (ufs_v24_hc == 0) {
		return;
	}
	uint64_t t0 = mach_absolute_time();
	while ((ufs_v24_hc_rd(UFSHC_UTRLDBR) != 0u || ufs_v24_hc_rd(UFSHC_UTMRLDBR) != 0u) &&
	    hc_us_since(t0) < 50000ULL) {
		__builtin_arm_yield();
	}
}

static void
ufshc_v24_restore_ah8_nolock(void)
{
	if (ufs_v24_hc == 0 || !__atomic_load_n(&ufs_v24_ah8_active, __ATOMIC_ACQUIRE)) {
		return;
	}
	if (ufs_v24_hc_rd(UFSHC_UTRLDBR) == 0u && ufs_v24_hc_rd(UFSHC_UTMRLDBR) == 0u) {
		ufs_v24_hc_wr(UFSHC_AHIT, ufs_v24_boot_ahit);
		ufs_v24_hc_wr(UFSHC_UFS_AH8_CFG, ufs_v24_boot_ah8_cfg);
		ufs_v24_cur_ahit = ufs_v24_boot_ahit;
		__atomic_store_n(&ufs_v24_ah8_active, false, __ATOMIC_RELEASE);
	}
}

void
ufshc_v24_on_resident(vm_offset_t gcc_page, uint32_t boot_lvl)
{
	uint32_t scale_arg = UFS_W71_SCALE_DEFAULT, ah8_arg = 0u, scalable = 0u;

	PE_parse_boot_argn("ufs_scale", &scale_arg, sizeof(scale_arg));
	PE_parse_boot_argn("ufs_ah8", &ah8_arg, sizeof(ah8_arg));
	{
		uint32_t hold_ms = UFS_V24_DARK_HOLD_MS_DEFAULT;
		bool has_hold_arg = PE_parse_boot_argn("ufs_dark_hold_ms", &hold_ms, sizeof(hold_ms));
		ufs_v24_dark_hold_ms = ufs_v24_default_hold_ms_w22(has_hold_arg, hold_ms, ufs_is_nx789j_board());
		ufs_v24_eff_hold_ms = ufs_v24_dark_hold_ms;
		ufs_v24_last_dark_up_us = 0ull;
		ufs_v24_thrash_streak = 0u;
		ufs_v24_thrash_ext = 0ull;
	}
	ufs_v24_init_time = mach_absolute_time();
	ufs_w71_scale_arg = scale_arg;
	ufs_v24_scale_en = (scale_arg != 0u);
	ufs_v24_ah8_en = (ah8_arg != 0u);
	ufs_v24_gcc_page = gcc_page;
	ufs_v24_boot_lvl = boot_lvl;
	ufs_v24_boot_mhz[0] = ufs_axi_mhz;
	ufs_v24_boot_mhz[1] = ufs_unipro_mhz;
	ufs_v24_boot_mhz[2] = ufs_ice_mhz;

	if (gcc_page != 0) {
		for (unsigned i = 0; i < 3u; i++) {
			vm_offset_t at = ufs_v24_rcg_va(ufs_v24_rcg_offs[i]);
			uint32_t cmd = *(volatile uint32_t *)at;
			uint32_t cfg = *(volatile uint32_t *)(at + RCG_CFG_OFFSET);
			uint32_t hz = ufs_rcg_hz(gcc_page, ufs_v24_rcg_offs[i]);

			ufs_v24_saved_cfg[i] = cfg;
			ufs_v24_rcg_scalable[i] = ((cmd & RCG_CMD_ROOT_OFF) == 0u &&
			    hz > 201500000u && hz != UINT32_MAX);
			if (ufs_v24_rcg_scalable[i]) {
				scalable++;
			}
		}
		/* Read-only HWCG telemetry check on UFS CBCRs (never writes CBCRs) */
		{
			static const uint32_t cbcrs[3] = { UFS_CBCR_AXI, UFS_CBCR_UNIPRO, UFS_CBCR_ICE };
			uint32_t mask = 0u;
			for (unsigned i = 0; i < 3u; i++) {
				uint32_t v = *(volatile uint32_t *)(gcc_page +
				    (vm_offset_t)(UFS_GCC_PHYS + cbcrs[i] - UFS_GCC_PAGE_PHYS));
				if ((v & UFS_CBCR_HW_CTL) != 0u) {
					mask |= (1u << i);
				}
			}
			ufs_v24_hwcg_mask = mask;
		}
	}
	ufs_w71_scalable_rcgs = scalable;

	ufs_v24_hc = (hc != 0) ? hc : ml_io_map(UFSHC_PHYS, UFSHC_SIZE);
	if (ufs_v24_hc != 0) {
		uint32_t cap = ufs_v24_hc_rd(UFSHC_CAP);
		uint32_t ver = ufs_v24_hc_rd(UFSHC_VER);
		uint32_t hce = ufs_v24_hc_rd(UFSHC_HCE);

		ufs_v31_ver = ver;
		ufs_v31_hce = hce;
		ufs_v24_cap_ah8 = ((cap & UFSHC_CAP_AH8) != 0u);
		ufs_v24_boot_ahit = ufs_v24_hc_rd(UFSHC_AHIT);
		ufs_v24_boot_ah8_cfg = ufs_v24_hc_rd(UFSHC_UFS_AH8_CFG);
		ufs_v24_cur_ahit = ufs_v24_boot_ahit;
		uint32_t ah8_blk = ufs_v31_ah8_block_mask(ufs_v24_ah8_en, ufs_v24_cap_ah8, ver, hce,
		    ufs_v24_hwcg_mask, hc_in, ufs_v24_scale_err, ufs_v24_io_err_latch);
		ufs_v24_ah8_ready = (ah8_blk == 0u);
		uint32_t scale_blk = ufs_w71_scale_block_mask(scale_arg, ufs_v24_ah8_ready, scalable, boot_lvl,
		    ufs_v24_scale_err, ufs_v24_io_err_latch);
		ufs_v24_scale_ready = ufs_w71_scale_ready(scale_arg, ufs_v24_ah8_ready, gcc_page != 0, scalable,
		    boot_lvl, ufs_v24_scale_err, ufs_v24_io_err_latch);
		hc_say("ufs: v24: scale=%u(rdy=%u,rcgs=%u,blk=%#x) ah8=%u(cap=%u,ver=%#x,rdy=%u,blk=%#x) boot_ahit=%#x ah8_cfg=%#x hwcg=%#x dark_hold=%ums\n",
		    scale_arg, ufs_v24_scale_ready ? 1u : 0u, scalable, scale_blk,
		    ufs_v24_ah8_en ? 1u : 0u, ufs_v24_cap_ah8 ? 1u : 0u, ver, ufs_v24_ah8_ready ? 1u : 0u, ah8_blk,
		    ufs_v24_boot_ahit, ufs_v24_boot_ah8_cfg, ufs_v24_hwcg_mask, ufs_v24_dark_hold_ms);
	} else {
		ufs_v24_ah8_ready = false;
		ufs_v24_scale_ready = ufs_w71_scale_ready(scale_arg, false, gcc_page != 0, scalable,
		    boot_lvl, ufs_v24_scale_err, ufs_v24_io_err_latch);
	}
}

bool
ufshc_v24_needs_busy_wake(void)
{
	return os_atomic_load(&ufs_v24_scaled_down, acquire) != 0u || ufs_v24_ah8_active;
}

/* v25: (ufs_power_lock) a dark downscale was deferred by the hold and the idle call is re-armed for it. */
bool
ufshc_v24_hold_pending(void)
{
	return ufs_v24_hold_pending;
}

void
ufshc_v24_on_busy_locked(void)
{
	bool was_pending = ufs_v24_hold_pending;
	ufs_v24_hold_pending = false;
	__atomic_store_n(&ufs_v31_dark_poke, 0u, __ATOMIC_RELEASE);
	if (was_pending) {
		bool panel_dark = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());
		ufs_v26_on_dark_hold_cancel(true, panel_dark, hc_us_since(ufs_v24_init_time),
		    &ufs_v24_last_dark_up_us, &ufs_v24_thrash_streak);
	}
	if (os_atomic_load(&ufs_v24_scaled_down, acquire) == 0u && !ufs_v24_ah8_active) {
		return;
	}
	ufs_v24_apply_upscale_locked(true);
	ufshc_v24_restore_ah8_nolock();
}

bool
ufshc_v24_on_io_error(uint64_t status)
{
	bool latched = false;

	if (!ufs_power_enabled || __atomic_load_n(&ufs_power_quiesced, __ATOMIC_ACQUIRE) ||
	    ufs_v24_quiesce_is_atomic(get_preemption_level(), ml_get_interrupts_enabled())) {
		return false;
	}
	lck_mtx_lock(&ufs_power_lock);
	if (ufs_v24_scale_dn > 0u &&
	    (ufs_v24_scale_ready || os_atomic_load(&ufs_v24_scaled_down, acquire) != 0u || ufs_v24_ah8_active)) {
		ufs_v24_apply_upscale_locked(true);
		ufshc_v24_restore_ah8_nolock();
		ufs_v24_scale_ready = false;
		ufs_v24_ah8_ready = false;
		ufs_v24_io_err_latch++;
		latched = true;
	}
	lck_mtx_unlock(&ufs_power_lock);
	if (latched) {
		hc_say("ufs: v24: loader status=%#llx after scale_dn=%llu -> latched 403 MHz/NOM for rest of boot\n",
		    (unsigned long long)status, (unsigned long long)ufs_v24_scale_dn);
	}
	return latched;
}

void
ufshc_v24_on_idle_locked(void)
{
	uint32_t hc_inf = os_atomic_load(&hc_in_flight, relaxed);
	uint32_t io_inf = os_atomic_load(&ufs_io_in_flight, relaxed);
	uint32_t utrldbr = (ufs_v24_hc != 0) ? ufs_v24_hc_rd(UFSHC_UTRLDBR) : 0u;
	uint32_t utmrldbr = (ufs_v24_hc != 0) ? ufs_v24_hc_rd(UFSHC_UTMRLDBR) : 0u;
	bool panel_dark = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());
	uint64_t uptime_us = hc_us_since(ufs_v24_init_time);
	bool can_dn = ufs_v24_can_downscale(ufs_v24_scale_ready, os_atomic_load(&ufs_v24_scaled_down, acquire) != 0u,
	    panel_dark, uptime_us, hc_inf, io_inf, utrldbr, utmrldbr);
	uint64_t since_up_us = (ufs_v24_last_dark_up_us != 0ull && uptime_us >= ufs_v24_last_dark_up_us)
	    ? (uptime_us - ufs_v24_last_dark_up_us) : UFS_V24_DARK_HOLD_QUIET_RESET_US;
	uint32_t w22_hold_ms = ufs_v24_adaptive_hold_ms_w22(ufs_v24_dark_hold_ms, since_up_us, &ufs_v24_thrash_streak);
	uint32_t eff_hold_ms = ufs_v26_dark_hold_ms(ufs_v24_dark_hold_ms, w22_hold_ms, since_up_us, ufs_v24_thrash_streak);
	ufs_v24_eff_hold_ms = eff_hold_ms;
	uint64_t hold_rem = can_dn ? ufs_v24_dark_hold_remaining_us(hc_us_since(os_atomic_load(&ufs_bw_last, relaxed)),
	    (uint64_t)eff_hold_ms * 1000ULL) : 0u;

	ufs_v24_hold_pending = false;
	if (can_dn && hold_rem != 0u) {
		/* v25+w22: controller idle for less than adaptive dark hold; coalesce wake with dark background leeway. */
		ufs_v24_hold_pending = true;
		ufs_v24_hold_defer++;
		if (ufs_idle_call != NULL) {
			uint64_t deadline = 0;
			uint64_t leeway_us = ufs_v24_dark_hold_leeway_us_w22(hold_rem);
			clock_interval_to_deadline((uint32_t)hold_rem, NSEC_PER_USEC, &deadline);
			if (leeway_us != 0ull) {
				uint64_t leeway_abs = 0;
				nanoseconds_to_absolutetime(leeway_us * NSEC_PER_USEC, &leeway_abs);
				(void)thread_call_enter_delayed_with_leeway(ufs_idle_call, NULL, deadline, leeway_abs,
				    THREAD_CALL_DELAY_SYS_BACKGROUND | THREAD_CALL_DELAY_LEEWAY);
			} else {
				(void)thread_call_enter_delayed(ufs_idle_call, deadline);
			}
		}
	}
	/* H7-1 (v24-r2): Dark-screen + post-boot (>=60 s) only: RCG 403->201.5 MHz FIRST, CX/MX NOM->SVS (128) SECOND */
	else if (can_dn) {
		bool switched[3] = { false, false, false };
		bool ok = true;

		for (unsigned i = 0; i < 3u; i++) {
			if (!ufs_v24_rcg_scalable[i]) {
				continue;
			}
			if (ufs_v24_rcg_write_cfg(ufs_v24_rcg_offs[i], ufs_v24_rcg_low_cfg(ufs_v24_saved_cfg[i]))) {
				switched[i] = true;
			} else {
				ok = false;
				break;
			}
		}
		if (!ok) {
			for (unsigned i = 0; i < 3u; i++) {
				if (switched[i]) {
					(void)ufs_v24_rcg_write_cfg(ufs_v24_rcg_offs[i], ufs_v24_saved_cfg[i]);
				}
			}
			ufs_v24_scale_err++;
			ufs_v24_scale_ready = false;
		} else {
			ufs_cx_ok = hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_UFS, "cx.lvl", HAKIOS_RPMPD_LEVEL_SVS);
			ufs_mx_ok = hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_UFS, "mx.lvl", HAKIOS_RPMPD_LEVEL_SVS);
			ufs_corner_lvl = HAKIOS_RPMPD_LEVEL_SVS;
			if (ufs_v24_rcg_scalable[0]) {
				ufs_axi_mhz = 201;
			}
			if (ufs_v24_rcg_scalable[1]) {
				ufs_unipro_mhz = 201;
			}
			if (ufs_v24_rcg_scalable[2]) {
				ufs_ice_mhz = 201;
			}
			os_atomic_store(&ufs_v24_scaled_down, 1u, release);
			ufs_v24_scale_dn++;
			if (ufs_v24_scale_dn == 1u) {
				hc_say("ufs: v24: dark idle downscaled to 201 MHz + SVS (128) (cx=%d mx=%d)\n",
				    ufs_cx_ok ? 1 : 0, ufs_mx_ok ? 1 : 0);
			}
		}
	}

	/* H7-2 (v24-r2 + w22 + w26): Opt-in (ufs_ah8=1) Auto-Hibern8, dark-screen + post-boot (>=60 s) only,
	 * NEVER armed while a deferred dark RCG downscale is pending, HWCG CBCRs are off (hwcg!=0x7),
	 * or any scale/IO error has latched. */
	if (ufs_v24_hc != 0 && ufs_v24_can_program_ah8_w22(ufs_v24_ah8_ready, ufs_v24_hold_pending,
	    panel_dark, uptime_us, hc_inf, io_inf, utrldbr, utmrldbr)) {
		if (!ufs_v26_ah8_hwcg_safe(ufs_v24_hwcg_mask, ufs_v24_scale_err, ufs_v24_io_err_latch) ||
		    !ufs_v31_ah8_safe_to_arm(ufs_v24_ah8_en, ufs_v24_cap_ah8, ufs_v31_ver, ufs_v31_hce,
		        ufs_v24_hwcg_mask, hc_in, ufs_v24_scale_err, ufs_v24_io_err_latch)) {
			ufs_v24_ah8_ready = false;
			ufs_v26_ah8_refused++;
		} else {
			uint32_t want = ufs_v24_target_ahit(ufs_v24_cap_ah8, ufs_v24_ah8_en, panel_dark, ufs_v24_boot_ahit);
			if (!ufs_v24_ah8_active || ufs_v24_cur_ahit != want) {
				uint32_t cfg = ufs_v24_hc_rd(UFSHC_UFS_AH8_CFG);
				if ((cfg & UFS_HW_CLK_CTRL_EN) != UFS_HW_CLK_CTRL_EN) {
					ufs_v24_hc_wr(UFSHC_UFS_AH8_CFG, cfg | UFS_HW_CLK_CTRL_EN);
				}
				ufs_v24_hc_wr(UFSHC_AHIT, want);
				ufs_v24_cur_ahit = want;
				if (!ufs_v24_ah8_active) {
					ufs_v24_ah8_active = true;
					hc_say("ufs: v24: Auto-Hibern8 armed (AHIT=%#x, AH8_CFG=%#x, dark=%u)\n",
					    want, ufs_v24_hc_rd(UFSHC_UFS_AH8_CFG), panel_dark ? 1u : 0u);
				}
			}
		}
	}
}

void
ufshc_v24_on_quiesce(void)
{
	bool atomic_ctx = ufs_v24_quiesce_is_atomic(get_preemption_level(), ml_get_interrupts_enabled());

	__atomic_store_n(&ufs_power_quiesced, true, __ATOMIC_RELEASE);
	if (atomic_ctx) {
		/*
		 * Non-preemptible or IRQ-disabled quiesce (e.g. _gic_irq_handler -> _psci_smp_stop_here
		 * -> _loader_return -> _redwood_ufs_close): NEVER acquire ufs_power_lock or RPMh mutexes,
		 * NEVER call sleep_us / printf / hc_say, and NEVER raise RCG clocks without first raising
		 * CX/MX voltage (leave valid SVS+201.5MHz or NOM+403MHz intact).
		 */
		__atomic_store_n(&ufs_v24_hold_pending, false, __ATOMIC_RELEASE);
		ufshc_v24_drain_doorbells_nolock();
		ufshc_v24_restore_ah8_nolock();
		return;
	}
	lck_mtx_lock(&ufs_power_lock);
	ufs_v24_hold_pending = false;
	ufshc_v24_drain_doorbells_nolock();
	ufs_v24_apply_upscale_locked(true);
	ufshc_v24_restore_ah8_nolock();
	lck_mtx_unlock(&ufs_power_lock);
}

int
ufshc_v24_sysctl_append(char *buf, size_t cap)
{
	uint32_t cur_ahit = (ufs_v24_hc != 0) ? ufs_v24_hc_rd(UFSHC_AHIT) : ufs_v24_cur_ahit;
	uint32_t cur_cfg = (ufs_v24_hc != 0) ? ufs_v24_hc_rd(UFSHC_UFS_AH8_CFG) : ufs_v24_boot_ah8_cfg;
	uint32_t ah8_blk = ufs_v31_ah8_block_mask(ufs_v24_ah8_en, ufs_v24_cap_ah8, ufs_v31_ver, ufs_v31_hce,
	    ufs_v24_hwcg_mask, hc_in, ufs_v24_scale_err, ufs_v24_io_err_latch);
	uint32_t scale_blk = ufs_w71_scale_block_mask(ufs_w71_scale_arg, ufs_v24_ah8_ready,
	    ufs_w71_scalable_rcgs, ufs_v24_boot_lvl, ufs_v24_scale_err, ufs_v24_io_err_latch);
	int32_t hw_axi = ufs_w71_live_rcg_mhz(UFS_RCG_AXI);
	int32_t hw_uni = ufs_w71_live_rcg_mhz(UFS_RCG_UNIPRO);
	int32_t hw_ice = ufs_w71_live_rcg_mhz(UFS_RCG_ICE);

	return snprintf(buf, cap,
	    " scaled=%u scale_dn=%llu scale_up=%llu scale_err=%u io_err_latch=%u cap_ah8=%u ah8_en=%u ahit=0x%x ah8_cfg=0x%x hwcg=0x%x"
	    " dark_hold_ms=%u hold_defer=%llu eff_hold_ms=%u thrash_ext=%llu bw_ms=%u ah8_ref=%u arm_sk=%llu ah8_blk=0x%x dark_poke=%llu"
	    " scale_blk=0x%x hw_mhz=%d/%d/%d slow_r=%llu",
	    os_atomic_load(&ufs_v24_scaled_down, relaxed) ? 1u : 0u,
	    (unsigned long long)ufs_v24_scale_dn, (unsigned long long)ufs_v24_scale_up,
	    ufs_v24_scale_err, ufs_v24_io_err_latch, ufs_v24_cap_ah8 ? 1u : 0u,
	    ufs_v24_ah8_active ? 1u : 0u, cur_ahit, cur_cfg, ufs_v24_hwcg_mask,
	    ufs_v24_dark_hold_ms, (unsigned long long)ufs_v24_hold_defer,
	    ufs_v24_eff_hold_ms, (unsigned long long)ufs_v24_thrash_ext,
	    ufs_v26_last_gate_ms, ufs_v26_ah8_refused,
	    (unsigned long long)__atomic_load_n(&ufs_v28_idle_arm_skips, __ATOMIC_RELAXED),
	    ah8_blk, (unsigned long long)__atomic_load_n(&ufs_v31_dark_pokes, __ATOMIC_RELAXED),
	    scale_blk, hw_axi, hw_uni, hw_ice,
	    (unsigned long long)os_atomic_load(&ufs_w71_slow_reads, relaxed));
}

bool
ufshc_v24_quiesce_can_cancel_call(void)
{
	return ufs_v24_quiesce_can_cancel_call(get_preemption_level(), ml_get_interrupts_enabled());
}

static int
sysctl_nx789j_ufs_dark_hold_ms(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = (int)ufs_v24_dark_hold_ms;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || (uint32_t)val > UFS_V24_DARK_HOLD_MS_MAX) {
		return EINVAL;
	}
	lck_mtx_lock(&ufs_power_lock);
	ufs_v24_dark_hold_ms = ufs_v24_clamp_hold_ms((uint32_t)val);
	if (ufs_v24_dark_hold_ms == 0u) {
		ufs_v24_thrash_streak = 0u;
	}
	ufs_v24_eff_hold_ms = ufs_v24_dark_hold_ms;
	lck_mtx_unlock(&ufs_power_lock);
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_ufs_dark_hold_ms, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_ufs_dark_hold_ms, "I",
    "NX789J UFS dark-screen downscale hold base hysteresis in ms (0=v24-r3 immediate, default 300, max 10000)");

void
ufshc_v26_on_bw_on_locked(void)
{
	uint64_t now_us = (ufs_v24_init_time != 0ull) ? hc_us_since(ufs_v24_init_time) : 0ull;
	uint64_t last_on = __atomic_load_n(&ufs_v26_last_bw_on_us, __ATOMIC_RELAXED);
	uint32_t streak = __atomic_load_n(&ufs_v26_bw_burst_streak, __ATOMIC_RELAXED);
	ufs_v26_note_bw_on(now_us, &last_on, &streak);
	__atomic_store_n(&ufs_v26_last_bw_on_us, last_on, __ATOMIC_RELEASE);
	__atomic_store_n(&ufs_v26_bw_burst_streak, streak, __ATOMIC_RELEASE);
}

uint32_t
ufshc_v26_bw_gating_delay_ms(void)
{
	bool panel_dark = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());
	uint64_t now_us = (ufs_v24_init_time != 0ull) ? hc_us_since(ufs_v24_init_time) : 0ull;
	uint64_t last_on = __atomic_load_n(&ufs_v26_last_bw_on_us, __ATOMIC_RELAXED);
	uint32_t streak = __atomic_load_n(&ufs_v26_bw_burst_streak, __ATOMIC_RELAXED);
	uint64_t since = (last_on != 0ull && now_us >= last_on) ? (now_us - last_on) : UFS_W26_BW_QUIET_RESET_US;
	uint32_t ms = ufs_v26_bw_gating_delay_ms(panel_dark, since, streak);
	__atomic_store_n(&ufs_v26_last_gate_ms, ms, __ATOMIC_RELAXED);
	return ms;
}

bool
ufshc_v28_idle_call_try_skip_arm(uint32_t gate_ms)
{
	uint32_t armed = __atomic_load_n(&ufs_v28_idle_armed, __ATOMIC_SEQ_CST);
	if (armed == 0u) {
		return false;
	}
	uint64_t armed_at = __atomic_load_n(&ufs_v28_idle_armed_at_us, __ATOMIC_ACQUIRE);
	uint64_t now_us = (ufs_v24_init_time != 0ull) ? hc_us_since(ufs_v24_init_time) : 0ull;
	if (ufs_v28_should_skip_idle_arm(true, armed_at, now_us, gate_ms)) {
		(void)__atomic_add_fetch(&ufs_v28_idle_arm_skips, 1ull, __ATOMIC_RELAXED);
		return true;
	}
	return false;
}

void
ufshc_v28_idle_call_note_armed(void)
{
	uint64_t now_us = (ufs_v24_init_time != 0ull) ? hc_us_since(ufs_v24_init_time) : 0ull;
	__atomic_store_n(&ufs_v28_idle_armed_at_us, now_us, __ATOMIC_RELEASE);
	__atomic_store_n(&ufs_v28_idle_armed, 1u, __ATOMIC_SEQ_CST);
}

void
ufshc_v28_idle_call_note_disarmed(void)
{
	__atomic_store_n(&ufs_v28_idle_armed, 0u, __ATOMIC_SEQ_CST);
}

uint64_t
ufshc_v28_idle_rearm_us(uint64_t elapsed_us, uint32_t gate_ms)
{
	return ufs_v28_rearm_delay_us(elapsed_us, gate_ms);
}

bool
ufshc_v31_consume_dark_poke(void)
{
	return __atomic_exchange_n(&ufs_v31_dark_poke, 0u, __ATOMIC_ACQ_REL) != 0u;
}

/*
 * Wave-31 lockless bright-idle -> dark-standby UFS downscale poke:
 *   Called from hakios_dada_cpu.c once panel_dark has been steady (>=300 ms). If UFS retired BW
 *   while bright (or during the 60 s boot grace) and is still parked at 403 MHz + CX/MX NOM (256),
 *   schedule ufs_idle_call ONCE so ufshc_v24_on_idle_locked() drops to 201.5 MHz + SVS (128)
 *   without waiting for a random dark I/O. Zero locks, zero MMIO, zero wakeups once scaled.
 */
void ufshc_v31_poke_dark_idle(void);
void
ufshc_v31_poke_dark_idle(void)
{
	if (!ufs_power_enabled || ufs_idle_call == NULL) {
		return;
	}
	bool panel_dark = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());
	uint64_t uptime_us = (ufs_v24_init_time != 0ull) ? hc_us_since(ufs_v24_init_time) : 0ull;
	if (!ufs_v31_should_poke_dark_downscale(ufs_power_enabled, hc_dead, hc_closed,
	    __atomic_load_n(&ufs_power_quiesced, __ATOMIC_ACQUIRE),
	    ufs_v24_scale_ready, os_atomic_load(&ufs_v24_scaled_down, acquire) != 0u,
	    os_atomic_load(&ufs_bw_on, acquire), ufs_v24_hold_pending, panel_dark, uptime_us,
	    os_atomic_load(&hc_in_flight, acquire), os_atomic_load(&ufs_io_in_flight, acquire),
	    __atomic_load_n(&ufs_v31_dark_poke, __ATOMIC_ACQUIRE) != 0u)) {
		return;
	}
	if (__atomic_exchange_n(&ufs_v31_dark_poke, 1u, __ATOMIC_ACQ_REL) == 0u) {
		(void)__atomic_add_fetch(&ufs_v31_dark_pokes, 1ull, __ATOMIC_RELAXED);
		(void)thread_call_enter(ufs_idle_call);
	}
}

/*
 * Wave-71 safe local read-only UIC DME_GET (0x01) probe:
 *   - Caller holds hc_lock, hc_in == true, UTRLDBR == 0, UTMRLDBR == 0, take_back == 0.
 *   - NEVER reads 0x38..0x48 (clear-on-read UIC error registers) and NEVER sends wire frames.
 *   - Clears ONLY IS.UCCS (bit 10) before & after our own DME_GET, preserving all other IS bits.
 */
static int
ufshc_w71_dme_get_locked(uint16_t attr, uint16_t gen_sel, uint32_t *val_out)
{
	uint64_t t0;
	uint32_t res;

	if (hc == 0 || val_out == NULL) {
		return ENXIO;
	}
	for (t0 = mach_absolute_time(); (hc_read(UFSHC_HCS) & HCS_UCRDY) == 0u;) {
		if (hc_us_since(t0) >= 1000ULL) {
			return EBUSY;
		}
		__builtin_arm_yield();
	}
	if ((hc_read(UFSHC_IS) & IS_UCCS) != 0u) {
		hc_write(UFSHC_IS, IS_UCCS);
	}
	hc_write(UFSHC_UICCMDARG1, ((uint32_t)attr << 16) | (uint32_t)gen_sel);
	hc_write(UFSHC_UICCMDARG2, 0u);
	hc_write(UFSHC_UICCMDARG3, 0u);
	hc_write(UFSHC_UICCMD, UIC_CMD_DME_GET);
	for (t0 = mach_absolute_time(); (hc_read(UFSHC_IS) & IS_UCCS) == 0u;) {
		if (hc_us_since(t0) >= 5000ULL) {
			return ETIMEDOUT;
		}
		__builtin_arm_yield();
	}
	res = hc_read(UFSHC_UICCMDARG2) & 0xffu;
	*val_out = hc_read(UFSHC_UICCMDARG3);
	hc_write(UFSHC_IS, IS_UCCS);
	return (res == 0u) ? 0 : EIO;
}

static bool
ufshc_w71_probe_link(bool log_once)
{
	struct ufs_w71_link_snap snap;
	bool live = false;

	if (!hc_usable || !hc_in || hc_closed || hc_dead ||
	    __atomic_load_n(&ufs_power_quiesced, __ATOMIC_ACQUIRE) || hc == 0) {
		return false;
	}
	/* Strict lock order: ufshc_power_io_begin() (ufs_power_lock) BEFORE hc_lock! */
	ufshc_power_io_begin();
	for (unsigned attempt = 0; attempt < 15u; attempt++) {
		lck_mtx_lock(&hc_lock);
		if (ufs_w71_dme_probe_allowed(hc_usable, hc_in, hc_closed, hc_dead,
		    __atomic_load_n(&ufs_power_quiesced, __ATOMIC_ACQUIRE),
		    hc_loader.take_back != NULL ? *hc_loader.take_back : 1u,
		    hc_in_flight, hc_read(UFSHC_UTRLDBR), hc_read(UFSHC_UTMRLDBR),
		    hc_read(UFSHC_HCS))) {
			struct ufs_w71_link_snap tmp;
			uint32_t v = 0;
			int e = 0;

			bzero(&tmp, sizeof(tmp));
			if (ufshc_w71_dme_get_locked(UFS_MIB_PA_TXGEAR, 0u, &v) == 0) {
				tmp.tx_gear = v;
			} else {
				e++;
			}
			if (ufshc_w71_dme_get_locked(UFS_MIB_PA_RXGEAR, 0u, &v) == 0) {
				tmp.rx_gear = v;
			} else {
				e++;
			}
			if (ufshc_w71_dme_get_locked(UFS_MIB_PA_ACTIVETXDATALANES, 0u, &v) == 0) {
				tmp.tx_lanes = v;
			} else {
				e++;
			}
			if (ufshc_w71_dme_get_locked(UFS_MIB_PA_ACTIVERXDATALANES, 0u, &v) == 0) {
				tmp.rx_lanes = v;
			} else {
				e++;
			}
			if (ufshc_w71_dme_get_locked(UFS_MIB_PA_PWRMODE, 0u, &v) == 0) {
				tmp.pwr_mode = v;
			} else {
				e++;
			}
			if (ufshc_w71_dme_get_locked(UFS_MIB_PA_HSSERIES, 0u, &v) == 0) {
				tmp.hs_series = v;
			} else {
				e++;
			}
			if (ufshc_w71_dme_get_locked(UFS_MIB_PA_MAXRXHSGEAR, 0u, &v) == 0) {
				tmp.max_rx_gear = v;
			}
			if (ufshc_w71_dme_get_locked(UFS_MIB_TX_FSM_STATE, 0u, &v) == 0) {
				tmp.tx_fsm = v;
			}
			/* Optional QCOM vendor attributes: never fail standard PA_* telemetry */
			tmp.core_clk_ctrl = (ufshc_w71_dme_get_locked(UFS_MIB_DME_VS_CORE_CLK_CTRL, 0u, &v) == 0) ? v : 0xffffffffu;
			tmp.clk_40ns = (ufshc_w71_dme_get_locked(UFS_MIB_PA_VS_CORE_CLK_40NS, 0u, &v) == 0) ? v : 0xffffffffu;

			ufs_w71_link.probes++;
			if (e == 0) {
				tmp.valid = true;
				tmp.probes = ufs_w71_link.probes;
				tmp.errs = ufs_w71_link.errs;
				ufs_w71_link = tmp;
				snap = tmp;
				live = true;
			} else {
				ufs_w71_link.errs += (uint32_t)e;
				snap = ufs_w71_link;
			}
			lck_mtx_unlock(&hc_lock);
			break;
		}
		lck_mtx_unlock(&hc_lock);
		IOSleep(2);
	}
	ufshc_power_io_end();
	if (live && log_once) {
		bool healthy = ufs_w71_link_is_hs_healthy(snap.tx_gear, snap.rx_gear,
		    snap.tx_lanes, snap.rx_lanes, snap.pwr_mode);
		hc_say("ufs: w71: link tx_g=%u rx_g=%u tx_l=%u rx_l=%u pwr=%#x hs_ser=%u max_rx_g=%u tx_fsm=%u core_clk=%#x clk40ns=%#x healthy=%u\n",
		    snap.tx_gear, snap.rx_gear, snap.tx_lanes, snap.rx_lanes, snap.pwr_mode,
		    snap.hs_series, snap.max_rx_gear, snap.tx_fsm, snap.core_clk_ctrl, snap.clk_40ns,
		    healthy ? 1u : 0u);
	}
	return live;
}

static int
sysctl_nx789j_ufs_link(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	struct ufs_w71_link_snap snap;
	bool live = ufshc_w71_probe_link(false);
	char buf[384];
	int32_t hw_axi = ufs_w71_live_rcg_mhz(UFS_RCG_AXI);
	int32_t hw_uni = ufs_w71_live_rcg_mhz(UFS_RCG_UNIPRO);
	int32_t hw_ice = ufs_w71_live_rcg_mhz(UFS_RCG_ICE);
	int len;

	lck_mtx_lock(&hc_lock);
	snap = ufs_w71_link;
	lck_mtx_unlock(&hc_lock);

	bool healthy = snap.valid && ufs_w71_link_is_hs_healthy(snap.tx_gear, snap.rx_gear,
	    snap.tx_lanes, snap.rx_lanes, snap.pwr_mode);
	bool pwm = snap.valid && ufs_w71_link_is_pwm_fallback(snap.pwr_mode);
	len = snprintf(buf, sizeof(buf),
	    "valid=%u live=%u healthy=%u pwm=%u tx_g=%u rx_g=%u tx_l=%u rx_l=%u pwr=0x%x hs_ser=%u max_rx_g=%u"
	    " tx_fsm=%u core_clk=0x%x clk40ns=0x%x hw_mhz=%d/%d/%d slow_r=%llu probes=%llu errs=%u",
	    snap.valid ? 1u : 0u, live ? 1u : 0u, healthy ? 1u : 0u, pwm ? 1u : 0u,
	    snap.tx_gear, snap.rx_gear, snap.tx_lanes, snap.rx_lanes, snap.pwr_mode,
	    snap.hs_series, snap.max_rx_gear, snap.tx_fsm, snap.core_clk_ctrl, snap.clk_40ns,
	    hw_axi, hw_uni, hw_ice,
	    (unsigned long long)os_atomic_load(&ufs_w71_slow_reads, relaxed),
	    (unsigned long long)snap.probes, snap.errs);
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_ufs_link, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_ufs_link, "A", "NX789J UFS UniPro/M-PHY read-only DME_GET link gear & live RCG telemetry");

static struct hc_slot *
hc_take(bool wait)
{
	struct hc_slot *s = NULL;

	/* Wave-61: hold ufs_io_in_flight BEFORE ufshc_power_busy() so dark idle cannot downscale before ++hc_in_flight. */
	os_atomic_inc(&ufs_io_in_flight, acq_rel);
	uint64_t t0 = ufshc_power_busy();

	lck_mtx_lock(&hc_lock);
	hc_lock_ticks += mach_absolute_time() - t0;
	if (hc_free == 0 && wait && !hc_dead && hc_in) {
		uint64_t w0 = mach_absolute_time();

		hc_slot_waits++;
		hc_slot_waiters++;
		while (hc_free == 0 && wait && !hc_dead && hc_in) {
			msleep(&hc_free, &hc_lock, PRIBIO, "ufshc", NULL);
		}
		hc_slot_waiters--;
		hc_slot_wait_ticks += mach_absolute_time() - w0;
	}
	if (hc_free != 0 && hc_in && !hc_dead) {
		uint32_t i = (uint32_t)__builtin_ctz(hc_free), f;

		hc_free &= ~(1u << i);
		s = &hc_slots[i];
		f = ++hc_in_flight;
		if (f > hc_most_in_flight) {
			hc_most_in_flight = f;
		}
		hc_flight_hist[f <= 1 ? 0 : f <= 2 ? 1 : f <= 4 ? 2 : f <= 8 ? 3 : f <= 16 ? 4 : 5]++;
	}
	lck_mtx_unlock(&hc_lock);
	if (s == NULL) {
		if (os_atomic_dec(&ufs_io_in_flight, acq_rel) == 0 &&
		    os_atomic_load(&hc_in_flight, acquire) == 0) {
			ufshc_power_maybe_schedule_idle();
		}
	}
	return s;
}

static void
hc_give(struct hc_slot *s)
{
	uint32_t rem;

	lck_mtx_lock(&hc_lock);
	hc_free |= 1u << (s - hc_slots);
	rem = --hc_in_flight;
	if (hc_slot_waiters != 0u) {
		wakeup(&hc_free);
	}
	lck_mtx_unlock(&hc_lock);
	if (os_atomic_dec(&ufs_io_in_flight, acq_rel) == 0 && rem == 0) {
		ufshc_power_maybe_schedule_idle();
	}
}

/*
 * Bytes [offset, offset + len) of logical unit lun into dst: the blocks that cover them, a slot's
 * buffer at a time, with as many slots in flight at once as are free (at least one), the wanted
 * bytes copied out of each as it is done.
 */
int
ufshc_read(uint8_t lun, uint64_t offset, uint8_t *dst, uint64_t len)
{
	struct {
		struct hc_slot *slot;
		uint32_t lba, blocks, skip, take;
		uint8_t *to;
	} q[SLOTS];
	uint32_t head = 0, tail = 0, per = hc_slot_buffer / BLOCK;
	int error = 0;

	if (!hc_usable || !hc_in || hc_dead || hc_closed) {
		return ENXIO;
	}
	while ((len > 0 && error == 0) || head != tail) {
		/* as many more reads as there are free slots (and one, waiting for it, if none is in flight) */
		while (len > 0 && error == 0 && tail - head < SLOTS) {
			uint64_t first = offset / BLOCK, skip = offset % BLOCK;
			uint64_t blocks = (skip + len + BLOCK - 1) / BLOCK, take;
			struct hc_slot *s = hc_take(head == tail);
			struct hc_cmd c;
			int e;

			if (s == NULL) {
				if (head == tail) {
					error = ENXIO;                  /* the path went off while waiting */
				}
				break;
			}
			if (blocks > per) {
				blocks = per;
			}
			if (first + blocks > 0xffffffffULL) {
				hc_give(s);
				error = EINVAL;
				break;
			}
			take = blocks * BLOCK - skip;
			if (take > len) {
				take = len;
			}
			hc_make_read(&c, lun, (uint8_t)s->number, (uint32_t)first, (uint32_t)blocks);
			/* nothing of the buffer is left in a cache to be written back over what the controller writes */
			FlushPoC_DcacheRegion((vm_offset_t)s->data, (size_t)blocks * BLOCK);
			e = hc_place(s, &c, (uint32_t)blocks * BLOCK);
			if (e == 0) {
				e = hc_ring(s);
			}
			if (e == 0 && hc_hang_after != 0 && hc_requests >= hc_hang_after &&
			    os_atomic_cmpxchg(&hc_hanging, 0, 1, relaxed)) {
				hc_hang(s->number);
			}
			if (e != 0) {
				hc_give(s);
				error = e;
				break;
			}
			q[tail % SLOTS].slot = s;
			q[tail % SLOTS].lba = (uint32_t)first;
			q[tail % SLOTS].blocks = (uint32_t)blocks;
			q[tail % SLOTS].skip = (uint32_t)skip;
			q[tail % SLOTS].take = (uint32_t)take;
			q[tail % SLOTS].to = dst;
			tail++;
			offset += take;
			dst += take;
			len -= take;
		}
		/* the oldest one done, copied out, its slot free again */
		if (head != tail) {
			typeof(q[0]) *e = &q[head % SLOTS];
			int r;

			r = hc_complete_ex(e->slot, NULL, false, false, lun, e->lba, e->blocks);
			if (r == 0) {
				FlushPoC_DcacheRegion((vm_offset_t)e->slot->data, (size_t)e->blocks * BLOCK);
				os_atomic_inc(&hc_requests, relaxed);
				os_atomic_add(&hc_bytes, (uint64_t)e->blocks * BLOCK, relaxed);
				if (error == 0) {
					memcpy(e->to, e->slot->data + e->skip, e->take);
				}
			} else if (error == 0) {
				error = r;
			}
			if (r != ETIMEDOUT) {
				hc_give(e->slot);                       /* (a slot that never came back is not used again) */
			}
			head++;
		}
	}
	return error;
}

/*
 * Bounded concurrent native WRITE(10) into LUN 0 [14, 19.5 GiB): whole 4 KiB blocks only.
 * Shares the 31-slot transfer list concurrently with system-zh.apfs reads without switching
 * back to UEFI's single-slot mailbox. Every slot is double-checked by hc_place() before doorbell.
 */
int
ufshc_write(uint8_t lun, uint64_t offset, const uint8_t *src, uint64_t len)
{
	struct {
		struct hc_slot *slot;
		uint32_t lba, blocks;
	} q[SLOTS];
	uint32_t head = 0, tail = 0, per = hc_slot_buffer / BLOCK;
	uint32_t wcap = ufshc_write_slot_cap(SLOTS - 1u);
	uint64_t first_lba, total_blocks, wfirst, wend;
	int error = 0;

	if (!hc_usable || !hc_in || hc_dead || hc_closed || !ufshc_write_armed()) {
		return ENXIO;
	}
	if (lun != 0 || src == NULL || len == 0 || (offset % BLOCK) != 0 || (len % BLOCK) != 0) {
		return EINVAL;
	}
	first_lba = offset / BLOCK;
	total_blocks = len / BLOCK;
	wfirst = hc_write_abs_first;
	wend = hc_write_abs_end;
	if (!hc_window_bounds_ok(wfirst, wend) ||
	    !hc_lba_span_in_window(first_lba, total_blocks, wfirst, wend)) {
		os_atomic_inc(&hc_refused, relaxed);
		return EROFS;
	}
	if (per > 0xffffu) {
		per = 0xffffu;                  /* WRITE(10) 16-bit transfer length limit */
	}
	while ((len > 0 && error == 0) || head != tail) {
		while (len > 0 && error == 0 && tail - head < wcap) {
			uint64_t lba = offset / BLOCK;
			uint64_t blocks = len / BLOCK;
			struct hc_slot *s = hc_take(head == tail);
			struct hc_cmd c;
			int e;

			if (s == NULL) {
				if (head == tail) {
					error = ENXIO;
				}
				break;
			}
			if (blocks > per) {
				blocks = per;
			}
			if (!hc_window_bounds_ok(wfirst, wend) ||
			    !hc_lba_span_in_window(lba, blocks, wfirst, wend)) {
				hc_give(s);
				os_atomic_inc(&hc_refused, relaxed);
				error = EROFS;
				break;
			}
			memcpy(s->data, src, (size_t)blocks * BLOCK);
			FlushPoC_DcacheRegion((vm_offset_t)s->data, (size_t)blocks * BLOCK);
			hc_make_write(&c, 0, (uint8_t)s->number, (uint32_t)lba, (uint32_t)blocks);
			e = hc_place(s, &c, (uint32_t)blocks * BLOCK);
			if (e == 0) {
				e = hc_ring(s);
			}
			if (e != 0) {
				hc_give(s);
				error = e;
				break;
			}
			q[tail % SLOTS].slot = s;
			q[tail % SLOTS].lba = (uint32_t)lba;
			q[tail % SLOTS].blocks = (uint32_t)blocks;
			tail++;
			offset += blocks * BLOCK;
			src += blocks * BLOCK;
			len -= blocks * BLOCK;
		}
		if (head != tail) {
			typeof(q[0]) *e = &q[head % SLOTS];
			int r;

			r = hc_complete_ex(e->slot, NULL, false, true, 0u, e->lba, e->blocks);
			if (r == 0) {
				os_atomic_inc(&hc_writes, relaxed);
				os_atomic_add(&hc_write_bytes, (uint64_t)e->blocks * BLOCK, relaxed);
			} else {
				os_atomic_inc(&hc_write_errors, relaxed);
				if (error == 0) {
					error = r;
				}
			}
			if (r != ETIMEDOUT) {
				hc_give(e->slot);
			}
			head++;
		}
	}
	return error;
}

/* Native SCSI SYNCHRONIZE CACHE(10) on LUN 0: flushes volatile device write cache to NAND. */
int
ufshc_sync(uint8_t lun)
{
	struct hc_slot *s;
	struct hc_cmd c;
	int e;

	if (!hc_usable || !hc_in || hc_dead || hc_closed || !ufshc_write_armed()) {
		return ENXIO;
	}
	if (lun != 0) {
		os_atomic_inc(&hc_refused, relaxed);
		return EROFS;
	}
	s = hc_take(true);
	if (s == NULL) {
		return ENXIO;
	}
	hc_make_sync(&c, 0, (uint8_t)s->number);
	e = hc_place(s, &c, 0);
	if (e == 0) {
		e = hc_ring(s);
	}
	if (e == 0) {
		e = hc_complete(s, "LUN 0 SYNCHRONIZE CACHE(10)", false);
	}
	if (e == 0) {
		os_atomic_inc(&hc_syncs, relaxed);
	} else {
		os_atomic_inc(&hc_write_errors, relaxed);
	}
	if (e != ETIMEDOUT) {
		hc_give(s);
	}
	return e;
}

/* ---- the proof, and the switches ---- */

/* UEFI's slot 0 holds a read (what the controller would run were it to take no notice of this list) */
static const char *
hc_uefi_slot0(uint8_t *upiu, uint32_t *dw0)
{
	uint64_t ucd = (uint64_t)hc_uefi_list[5] << 32 | hc_uefi_list[4];
	volatile const uint8_t *u;

	*dw0 = hc_uefi_list[0];
	if (ucd < hc_uefi_map_pa || ucd + 32 > hc_uefi_map_pa + hc_uefi_map_size) {
		return "UEFI's command descriptor is not where it was";
	}
	u = (volatile const uint8_t *)(hc_uefi_map_va + (ucd - hc_uefi_map_pa));
	for (int i = 0; i < 32; i++) {
		upiu[i] = u[i];
	}
	return hc_refusal(upiu, *dw0, 0xff, true) == NULL ? NULL : "UEFI's slot 0 does not hold a read";
}

/* This kernel's slot 0: TEST UNIT READY rung, and its status must come back in this list */
static int
hc_prove(void)
{
	struct hc_slot *s = &hc_slots[SLOT_PROOF];
	struct hc_cmd c;
	uint32_t ocs;
	int e;

	hc_make_tur(&c, (uint8_t)__builtin_ctz(hc_lun_mask), SLOT_PROOF);
	e = hc_place(s, &c, 0);
	if (e == 0) {
		e = hc_ring(s);
	}
	if (e == 0) {
		e = hc_complete(s, "the proof's TEST UNIT READY", true);
	}
	ocs = s->utrd[2] & 0xff;
	hc_proofs++;
	if (e != 0 || ocs != OCS_SUCCESS) {
		hc_say("ufs: native: proof FAILED (%d): this list's slot 0 has OCS %x after its doorbell -- the controller "
		    "did not run it from this list\n", e, ocs);
		return e != 0 ? e : EIO;
	}
	hc_say("ufs: native: proof: TEST UNIT READY in this list's slot 0 came back here (OCS 0, response %02x, status %02x)\n",
	    ((volatile const uint8_t *)s->ucd)[UCD_RESPONSE + 6], ((volatile const uint8_t *)s->ucd)[UCD_RESPONSE + 7]);
	return 0;
}

struct hc_put_back_result {
	uint32_t db_before, db_after_clear, lo, hi, rsr, db, is, cnr, cnr_ours;
	bool cleared, ok;
};

/*
 * UEFI's list back into the controller: what is in flight waited for (1 s), cleared if it does
 * not finish (every slot of this list is this kernel's), the list stopped, UEFI's address
 * written, the list started, read back. Interrupts off, no locks, no printing (the quiesce).
 */
static void
hc_put_back(struct hc_put_back_result *r)
{
	uint64_t t;

	bzero(r, sizeof(*r));
	for (t = mach_absolute_time(); (r->db_before = hc_read(UFSHC_UTRLDBR)) != 0 && hc_us_since(t) < 1000000;) {
		__builtin_arm_yield();
	}
	if (r->db_before != 0 && hc_read(UFSHC_UTRLBA) == hc_list_lo && hc_read(UFSHC_UTRLBAU) == hc_list_hi) {
		r->cleared = true;
		hc_write(UFSHC_UTRLCLR, 0);
		for (t = mach_absolute_time(); (r->db_after_clear = hc_read(UFSHC_UTRLDBR)) != 0 && hc_us_since(t) < 1000000;) {
			__builtin_arm_yield();
		}
	}
	/* the completion notifications this kernel's requests left: exactly those bits, written with ones */
	r->cnr_ours = hc_read(UFSHC_UTRLCNR) & ~hc_cnr_in;
	if (r->cnr_ours != 0) {
		hc_write(UFSHC_UTRLCNR, r->cnr_ours);
	}
	hc_write(UFSHC_UTRLRSR, 0);
	for (t = mach_absolute_time(); (hc_read(UFSHC_UTRLRSR) & 1) && hc_us_since(t) < 5000;) {
		__builtin_arm_yield();
	}
	ufshc_v24_restore_ah8_nolock();
	hc_write(UFSHC_UTRLBA, hc_loader.uefi_lo);
	hc_write(UFSHC_UTRLBAU, hc_loader.uefi_hi);
	hc_write(UFSHC_UTRLRSR, 1);
	r->lo = hc_read(UFSHC_UTRLBA);
	r->hi = hc_read(UFSHC_UTRLBAU);
	r->rsr = hc_read(UFSHC_UTRLRSR);
	r->db = hc_read(UFSHC_UTRLDBR);
	r->is = hc_read(UFSHC_IS);
	r->cnr = hc_read(UFSHC_UTRLCNR);
	r->ok = r->lo == hc_loader.uefi_lo && r->hi == hc_loader.uefi_hi && (r->rsr & 1);
	if (r->ok) {
		*hc_loader.list_in = 0;
		(*hc_loader.switched_out)++;
		hc_switch_out_count++;
	}
}

static void
hc_put_back_print(const char *why, const struct hc_put_back_result *r, bool late)
{
	void (*say)(const char *, ...) = late ? hc_say_late : hc_say;

	if (r->cleared) {
		say("ufs: native: %s: doorbell %08x did not clear in 1 s: this kernel's slots cleared (UTRLCLR), doorbell "
		    "then %08x\n", why, r->db_before, r->db_after_clear);
	}
	say("ufs: native: %s: transfer list %s UEFI's %08x:%08x (run %u, doorbell %08x; IS %08x, at the switch %08x; "
	    "completion %08x after clearing this kernel's %08x, at the switch %08x%s)\n", why, r->ok ? "back to" :
	    "NOT BACK TO", r->hi, r->lo, r->rsr, r->db, r->is, hc_is_in, r->cnr, r->cnr_ours, hc_cnr_in,
	    r->cnr == hc_cnr_in ? ", as it was" : ", NOT AS IT WAS");
}

/*
 * This kernel's list into the controller (the caller holds the loader's mailbox: nothing is asked
 * of UEFI meanwhile). prove: then slot 0's TEST UNIT READY, before anything is read.
 */
int
ufshc_switch_in(bool prove)
{
	uint32_t lo, hi, db, rsr, hcs, uefi_dw0 = 0;
	uint8_t uefi_upiu[32] = { 0 };
	const char *no = NULL;
	struct hc_put_back_result undo;
	boolean_t istate;
	bool undone = false;

	if (!hc_usable || hc_dead || hc_closed) {
		return ENXIO;
	}
	lck_mtx_lock(&hc_lock);
	if (hc_in) {
		lck_mtx_unlock(&hc_lock);
		return 0;
	}
	istate = ml_set_interrupts_enabled(FALSE);
	if (*hc_loader.take_back != 0) {
		no = "the loader has taken the controller back";
	} else {
		no = hc_uefi_slot0(uefi_upiu, &uefi_dw0);
	}
	lo = hc_read(UFSHC_UTRLBA);
	hi = hc_read(UFSHC_UTRLBAU);
	db = hc_read(UFSHC_UTRLDBR);
	rsr = hc_read(UFSHC_UTRLRSR);
	hcs = hc_read(UFSHC_HCS);
	if (no == NULL) {
		if (lo != hc_loader.uefi_lo || hi != hc_loader.uefi_hi) {
			no = "the controller's list is not UEFI's";
		} else if (db != 0) {
			no = "a request in flight";
		} else if ((rsr & 1) == 0 || (hcs & HCS_UTRLRDY) == 0) {
			no = "the list is not running, or not ready";
		}
	}
	if (no == NULL) {
		uint64_t t;

		hc_is_in = hc_read(UFSHC_IS);
		hc_cnr_in = hc_read(UFSHC_UTRLCNR);
		hc_write(UFSHC_UTRLRSR, 0);
		for (t = mach_absolute_time(); (hc_read(UFSHC_UTRLRSR) & 1) && hc_us_since(t) < 5000;) {
			__builtin_arm_yield();
		}
		if (hc_read(UFSHC_UTRLRSR) & 1) {
			no = "the list did not stop";
			hc_write(UFSHC_UTRLRSR, 1);     /* (UEFI's list, running, as it was) */
		} else {
			hc_write(UFSHC_UTRLBA, hc_list_lo);
			hc_write(UFSHC_UTRLBAU, hc_list_hi);
			hc_write(UFSHC_UTRLRSR, 1);
			lo = hc_read(UFSHC_UTRLBA);
			hi = hc_read(UFSHC_UTRLBAU);
			rsr = hc_read(UFSHC_UTRLRSR);
			if (lo != hc_list_lo || hi != hc_list_hi || (rsr & 1) == 0) {
				no = "the controller did not take this list";
				hc_put_back(&undo);
				undone = true;
			} else {
				hc_in = true;
				*hc_loader.cnr_at_switch = hc_cnr_in;
				*hc_loader.list_in = 1;
				(*hc_loader.switched_in)++;
				hc_switch_in_count++;
			}
		}
	}
	ml_set_interrupts_enabled(istate);
	lck_mtx_unlock(&hc_lock);
	if (undone) {
		hc_put_back_print("undoing", &undo, false);
	}
	if (no != NULL) {
		hc_say("ufs: native: this kernel's list not put in: %s (list %08x:%08x, doorbell %08x, run %08x, HCS %08x; UEFI's "
		    "slot 0 %08x, CDB %02x)\n", no, hi, lo, db, rsr, hcs, uefi_dw0, uefi_upiu[16]);
		return EIO;
	}
	hc_say("ufs: native: transfer list switched from UEFI's %08x:%08x to this kernel's %08x:%08x (doorbell 0, run %u; "
	    "IS %08x, completion %08x; UEFI's slot 0 holds a read: %08x, CDB %02x)\n", hc_loader.uefi_hi,
	    hc_loader.uefi_lo, hi, lo, rsr, hc_is_in, hc_cnr_in, uefi_dw0, uefi_upiu[16]);
	if (prove) {
		int e = hc_prove();

		if (e != 0) {
			ufshc_switch_out("after the failed proof");
			hc_off();
			return e;
		}
		(void)ufshc_w71_probe_link(true);
	}
	return 0;
}

/* UEFI's list back (the caller holds the loader's mailbox) */
int
ufshc_switch_out(const char *why)
{
	struct hc_put_back_result r;
	uint64_t started;
	boolean_t istate;

	lck_mtx_lock(&hc_lock);
	if (!hc_in) {
		lck_mtx_unlock(&hc_lock);
		return 0;
	}
	hc_in = false;                          /* nothing more is rung */
	wakeup(&hc_free);
	lck_mtx_unlock(&hc_lock);
	/* what is in flight finishes (whoever waits for it sees it done) */
	for (started = mach_absolute_time(); hc_read(UFSHC_UTRLDBR) != 0 && hc_us_since(started) < 2000000;) {
		IOSleep(1);
	}
	lck_mtx_lock(&hc_lock);
	istate = ml_set_interrupts_enabled(FALSE);
	hc_put_back(&r);
	ml_set_interrupts_enabled(istate);
	lck_mtx_unlock(&hc_lock);
	hc_put_back_print(why, &r, false);
	if (!r.ok) {
		hc_off();
		return EIO;
	}
	return 0;
}

bool
ufshc_list_in(void)
{
	return hc_in;
}

bool
ufshc_available(void)
{
	return hc_usable && !hc_dead && !hc_closed;
}

void
ufshc_set_luns(uint32_t mask)
{
	hc_lun_mask = mask & 0xff;
}

/*
 * Arm the Layer 2 runtime write window. Strictly refuses anything outside LUN 0 or outside
 * the compile-time disjoint envelopes (legacy unixnu [14, 32 GiB) OR dedicated unixnu_var).
 */
bool
ufshc_set_write_window(uint8_t lun, uint64_t abs_first, uint64_t abs_end)
{
	bool ok = false;

	lck_mtx_lock(&hc_lock);
	os_atomic_store(&hc_write_armed_flag, 0u, release);
	hc_write_abs_first = 0;
	hc_write_abs_end = 0;
	if (lun == 0 && (hc_lun_mask & 1u) != 0 && hc_window_bounds_ok(abs_first, abs_end)) {
		hc_write_abs_first = abs_first;
		hc_write_abs_end = abs_end;
		os_atomic_store(&hc_write_armed_flag, 1u, release);
		ok = true;
	}
	lck_mtx_unlock(&hc_lock);
	if (ok) {
		hc_say("ufs: native: armed LUN 0 bounded write window abs LBA [%llu, %llu) (%llu MB)\n",
		    abs_first, abs_end, ((abs_end - abs_first) * BLOCK) >> 20);
	} else {
		hc_say("ufs: native: write window REFUSED (lun=%u abs=[%llu, %llu))\n", lun, abs_first, abs_end);
	}
	return ok;
}

void
ufshc_disarm_write_window(void)
{
	lck_mtx_lock(&hc_lock);
	os_atomic_store(&hc_write_armed_flag, 0u, release);
	hc_write_abs_first = 0;
	hc_write_abs_end = 0;
	lck_mtx_unlock(&hc_lock);
}

bool
ufshc_write_armed(void)
{
	return os_atomic_load(&hc_write_armed_flag, acquire) != 0;
}

uint32_t
ufshc_slot_buffer_bytes(void)
{
	return hc_slot_buffer;
}

static void
hc_report(const char *when, bool late)
{
	(late ? hc_say_late : hc_say)("ufs: native: %s: %llu reads, %llu errors, %llu bytes, %llu ms waiting (summed over reads), at most %llu "
	    "in flight, %llu refused, list in %llu times and out %llu times, %llu proofs%s\n", when, hc_requests, hc_errors,
	    hc_bytes, hc_wait_us / 1000, hc_most_in_flight, hc_refused, hc_switch_in_count, hc_switch_out_count, hc_proofs,
	    hc_dead ? "; THE PATH IS OFF" : "");
	if (hc_writes != 0 || hc_syncs != 0 || hc_write_errors != 0 || ufshc_write_armed()) {
		(late ? hc_say_late : hc_say)("ufs: native: %s: bounded writes %llu (%llu bytes), syncs %llu, write errors %llu, armed %u\n",
		    when, hc_writes, hc_write_bytes, hc_syncs, hc_write_errors, ufshc_write_armed() ? 1u : 0u);
	}
	{
		uint64_t wait_ns, lock_ns;

		absolutetime_to_nanoseconds(hc_slot_wait_ticks, &wait_ns);
		absolutetime_to_nanoseconds(hc_lock_ticks, &lock_ns);
		(late ? hc_say_late : hc_say)("ufs: native: %s: %llu doorbell reads while waiting (%llu a read), %llu waits for a "
		    "free slot (%llu ms), %llu ms taking the slots' lock; reads put in with 1 in flight %llu, 2 %llu, 3-4 %llu, "
		    "5-8 %llu, 9-16 %llu, more %llu\n", when, hc_polls, hc_requests ? hc_polls / hc_requests : 0, hc_slot_waits,
		    wait_ns / 1000000, lock_ns / 1000000, hc_flight_hist[0], hc_flight_hist[1], hc_flight_hist[2],
		    hc_flight_hist[3], hc_flight_hist[4], hc_flight_hist[5]);
		(late ? hc_say_late : hc_say)("ufs: native: %s: waiters spin %u us, then sleep: %llu slept; the poller %llu "
		    "rounds, %llu doorbell reads\n", when, hc_spin_us, hc_sleeps, hc_poller_rounds, hc_poller_polls);
	}
}

void
ufshc_report(const char *when)
{
	if (hc_usable) {
		hc_report(when, false);
	}
}

/* ---- the probe ---- */

/*
 * What the controller looks like as UEFI left it, and whether this kernel may put a list of its
 * own in (only == true: say so and do not use it).
 */
bool
ufshc_probe(const struct ufshc_loader *loader, bool only)
{
	uint32_t cap, ver, hcs, hce, is, ie, iacr, ahit, base, baseu, db, rsr, cnr, tm_base, tm_baseu, tm_db, tm_rsr;
	uint32_t uefi_dw0 = 0, slots = 31;
	uint8_t uefi_upiu[32] = { 0 };
	uint64_t uefi_pa;
	const char *no = NULL;
	vm_offset_t area;

	if (!hc_whitelist_selftest()) {
		return false;
	}
	hc_loader = *loader;
	PE_parse_boot_argn("ufs_native_buffer", &hc_slot_buffer, sizeof(hc_slot_buffer));
	if (hc_slot_buffer < BLOCK || hc_slot_buffer > (4u << 20) || hc_slot_buffer % BLOCK) {
		hc_slot_buffer = SLOT_BUFFER_DEFAULT;
	}
	PE_parse_boot_argn("ufs_native_slots", &slots, sizeof(slots));
	if (slots < 1 || slots > SLOTS - 1) {
		slots = SLOTS - 1;
	}
	PE_parse_boot_argn("ufs_native_leave", &hc_leave, sizeof(hc_leave));
	PE_parse_boot_argn("ufs_native_hang", &hc_hang_after, sizeof(hc_hang_after));
	if (loader->hc_pa != UFSHC_PHYS || loader->area_pa == 0 || loader->slots != SLOTS || (loader->area_pa & 0x3ff) ||
	    loader->ucd_size < UCD_PRDT + 16 * (hc_slot_buffer / PRD_MAX + 1) || (loader->ucd_offset & 0x7f) ||
	    (loader->ucd_size & 0x7f) || loader->ucd_offset < SLOTS * 32 ||
	    loader->area_size < loader->ucd_offset + SLOTS * loader->ucd_size) {
		hc_say("ufs: native: not used: the loader offers no area for a list (or not one as expected: controller %llx, "
		    "area %llx of %u, command descriptors at %u of %u)\n", loader->hc_pa, loader->area_pa, loader->area_size,
		    loader->ucd_offset, loader->ucd_size);
		return false;
	}
	if (pmap_valid_address(loader->area_pa) || pmap_valid_address(loader->area_pa + loader->area_size - 1)) {
		hc_say("ufs: native: not used: the loader's area %llx is memory this kernel manages\n", loader->area_pa);
		return false;
	}
	hc = ml_io_map(UFSHC_PHYS, UFSHC_SIZE);
	cap = hc_read(UFSHC_CAP);
	ver = hc_read(UFSHC_VER);
	hcs = hc_read(UFSHC_HCS);
	hce = hc_read(UFSHC_HCE);
	is = hc_read(UFSHC_IS);
	ie = hc_read(UFSHC_IE);
	iacr = hc_read(UFSHC_UTRIACR);
	ahit = hc_read(UFSHC_AHIT);
	base = hc_read(UFSHC_UTRLBA);
	baseu = hc_read(UFSHC_UTRLBAU);
	db = hc_read(UFSHC_UTRLDBR);
	rsr = hc_read(UFSHC_UTRLRSR);
	cnr = hc_read(UFSHC_UTRLCNR);
	tm_base = hc_read(UFSHC_UTMRLBA);
	tm_baseu = hc_read(UFSHC_UTMRLBAU);
	tm_db = hc_read(UFSHC_UTMRLDBR);
	tm_rsr = hc_read(UFSHC_UTMRLRSR);
	hc_say("ufs: native: controller at %llx: CAP %08x (%u slots, 64-bit %s), VER %08x, HCDDID %08x, HCPMID %08x\n",
	    UFSHC_PHYS, cap, CAP_NUTRS(cap), (cap & CAP_64AS) ? "yes" : "no", ver, hc_read(UFSHC_HCDDID),
	    hc_read(UFSHC_HCPMID));
	hc_say("ufs: native: HCE %08x, HCS %08x, IS %08x, IE %08x, UTRIACR %08x, AHIT %08x\n", hce, hcs, is, ie, iacr, ahit);
	hc_say("ufs: native: transfer list %08x:%08x (the loader's note of UEFI's: %08x:%08x), doorbell %08x, run %08x, "
	    "completion %08x; task management list %08x:%08x, doorbell %08x, run %08x\n", baseu, base, loader->uefi_hi,
	    loader->uefi_lo, db, rsr, cnr, tm_baseu, tm_base, tm_db, tm_rsr);
	uefi_pa = (uint64_t)baseu << 32 | base;

	if ((hce & 1) == 0) {
		no = "the controller is not enabled";
	} else if ((hcs & (HCS_DP | HCS_UTRLRDY)) != (HCS_DP | HCS_UTRLRDY)) {
		no = "no device present or the transfer list not ready";
	} else if ((rsr & 1) == 0) {
		no = "the transfer list is not running";
	} else if (!ufshc_ver_supported(ver)) {
		no = "a controller version other than 2.x, 3.x, or 4.0";
	} else if (CAP_NUTRS(cap) < SLOTS) {
		no = "fewer than 32 slots";
	} else if ((cap & CAP_64AS) == 0) {
		no = "no 64-bit addressing";
	} else if (is & IS_FATAL) {
		no = "an error status";
	} else if (base != loader->uefi_lo || baseu != loader->uefi_hi) {
		no = "the transfer list is not the one the loader noted as UEFI's";
	} else if (db != 0) {
		no = "a request in flight";
	} else if (pmap_valid_address(uefi_pa)) {
		no = "UEFI's transfer list is in memory this kernel manages";
	}
	if (no == NULL) {
		/* UEFI/loader's list and command descriptor (cover +0x2000 across any page offset), uncached, read-only */
		hc_uefi_map_pa = uefi_pa & ~(uint64_t)PAGE_MASK;
		hc_uefi_map_size = round_page((uefi_pa & (uint64_t)PAGE_MASK) + 0x2000ULL);
		hc_uefi_map_va = ml_io_map_unmappable((vm_offset_t)hc_uefi_map_pa, (vm_size_t)hc_uefi_map_size, VM_WIMG_WCOMB);
		hc_uefi_list = (volatile uint32_t *)(hc_uefi_map_va + (uefi_pa - hc_uefi_map_pa));
		hc_say("ufs: native: UEFI's slot 0: %08x %08x %08x %08x %08x %08x %08x %08x\n", hc_uefi_list[0], hc_uefi_list[1],
		    hc_uefi_list[2], hc_uefi_list[3], hc_uefi_list[4], hc_uefi_list[5], hc_uefi_list[6], hc_uefi_list[7]);
		no = hc_uefi_slot0(uefi_upiu, &uefi_dw0);
		hc_say("ufs: native: UEFI's last command: UPIU %02x %02x %02x %02x, CDB %02x %02x %02x %02x %02x %02x %02x %02x "
		    "%02x %02x\n", uefi_upiu[0], uefi_upiu[1], uefi_upiu[2], uefi_upiu[3], uefi_upiu[16], uefi_upiu[17],
		    uefi_upiu[18], uefi_upiu[19], uefi_upiu[20], uefi_upiu[21], uefi_upiu[22], uefi_upiu[23], uefi_upiu[24],
		    uefi_upiu[25]);
	}
	if (no != NULL) {
		hc_say("ufs: native: not used: %s; the storage is read through the loader\n", no);
		return false;
	}
	if (only) {
		hc_say("ufs: native: as expected; ufs_native=2 asks for no more than this look\n");
		return false;
	}

	/* this kernel's list and command descriptors, in the loader's area; every slot TEST UNIT READY to begin with */
	area = ml_io_map_unmappable((vm_offset_t)(loader->area_pa & ~(uint64_t)PAGE_MASK),
	    (vm_size_t)round_page((loader->area_pa & PAGE_MASK) + loader->area_size), VM_WIMG_WCOMB) +
	    (vm_offset_t)(loader->area_pa & PAGE_MASK);
	hc_list_lo = (uint32_t)loader->area_pa;
	hc_list_hi = (uint32_t)(loader->area_pa >> 32);
	for (uint32_t i = 0; i < SLOTS; i++) {
		struct hc_slot *s = &hc_slots[i];
		struct hc_cmd c;

		s->number = i;
		s->utrd = (volatile uint32_t *)(area + 32 * i);
		s->ucd = (volatile uint32_t *)(area + loader->ucd_offset + i * loader->ucd_size);
		s->ucd_pa = loader->area_pa + loader->ucd_offset + i * loader->ucd_size;
		if (i >= 1 && i <= slots) {
			vm_offset_t data = 0;

			if (kmem_alloc_contig(kernel_map, &data, round_page(hc_slot_buffer), PAGE_MASK, 0, 0,
			    KMA_KOBJECT | KMA_ZERO | KMA_DATA, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
				hc_say("ufs: native: not used: no memory for the slots' buffers\n");
				return false;
			}
			s->data = (uint8_t *)data;
			s->data_pa = kvtophys(data);
			FlushPoC_DcacheRegion(data, hc_slot_buffer);
		}
		hc_make_tur(&c, 0, (uint8_t)i);
		if (hc_place(s, &c, 0) != 0) {
			hc_say("ufs: native: not used: slot %u would not take its TEST UNIT READY\n", i);
			return false;
		}
	}
	PE_parse_boot_argn("ufs_native_spin", &hc_spin_us, sizeof(hc_spin_us));
	if (hc_spin_us > 5000) {
		hc_spin_us = 5000;
	}
	{
		thread_t th;

		if (kernel_thread_start(hc_poller, NULL, &th) != KERN_SUCCESS) {
			hc_say("ufs: native: not used: no poller thread\n");
			return false;
		}
		thread_deallocate(th);
	}
	hc_free = (uint32_t)(((1ULL << (slots + 1)) - 1) & ~1ULL);       /* slots 1..n */
	hc_usable = true;
	ufshc_power_resident();
	hc_say("ufs: native: usable: a list of %u slots at %llx (the loader's), reads in %u of them, %u KB each (the logical units reads may go to are set by redwood_ufs.c)%s\n",
	    SLOTS, loader->area_pa, slots, hc_slot_buffer >> 10, hc_leave ? "; ufs_native_leave=1: the list is left in "
	    "at the end, for the loader to take back" : "");
	return true;
}

/*
 * Before the kernel gives the phone back to the loader (loader_return, the other processors
 * already stopped): nothing more is sent, what is in flight is waited for, UEFI's list put back.
 * No locks (a stopped processor may hold one).
 */
void
redwood_ufs_quiesce(void)
{
	struct hc_put_back_result r;

	__atomic_store_n(&ufs_power_quiesced, true, __ATOMIC_RELEASE);
	__atomic_store_n(&ufs_v24_hold_pending, false, __ATOMIC_RELEASE);
	ufshc_v24_restore_ah8_nolock();
	if (hc_kept_count != 0) {
		hc_say_late("ufs: native: what happened in this run, again:\n");
		for (uint32_t i = hc_kept_count > KEPT_LINES ? hc_kept_count - KEPT_LINES : 0; i < hc_kept_count; i++) {
			const char *line = hc_kept[i % KEPT_LINES];

			hc_say_late("> %s%s", line, line[0] != 0 && line[strlen(line) - 1] == '\n' ? "" : "...\n");
		}
	}
	if (!hc_usable) {
		return;
	}
	os_atomic_store(&hc_write_armed_flag, 0u, relaxed);
	hc_closed = true;
	__asm__ volatile ("dsb sy" ::: "memory");
	hc_say_late("ufs: native: at the end: entered with doorbell %08x, %u reads of this kernel's in flight, its list %s\n",
	    hc_read(UFSHC_UTRLDBR), hc_in_flight, hc_in ? "in" : "out");
	if (!hc_in && hc_read(UFSHC_UTRLBA) == hc_loader.uefi_lo && hc_read(UFSHC_UTRLBAU) == hc_loader.uefi_hi &&
	    (hc_read(UFSHC_UTRLRSR) & 1)) {
		hc_say_late("ufs: native: at the end: UEFI's list is in (doorbell %08x)\n", hc_read(UFSHC_UTRLDBR));
		hc_report("at the end", true);
		return;
	}
	hc_in = false;
	if (hc_leave) {
		hc_say_late("ufs: native: at the end: this kernel's list LEFT IN for the loader to take back "
		    "(ufs_native_leave=1; doorbell %08x)\n", hc_read(UFSHC_UTRLDBR));
		hc_report("at the end", true);
		return;
	}
	hc_put_back(&r);
	hc_put_back_print("at the end", &r, true);
	hc_report("at the end", true);
}
