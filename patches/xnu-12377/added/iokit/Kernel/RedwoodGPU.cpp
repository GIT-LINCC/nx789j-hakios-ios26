/*
 * RedwoodGPU: the phone's Adreno for programs to draw with.
 *
 * bsd/dev/redwood_adreno.c wakes the GPU and, with boot-arg adreno_keep=1, keeps it on and
 * starts this service. A program that opens it speaks the interface of Linux's msm DRM driver,
 * the one Mesa's freedreno knows: every request of that interface is a call of the user client
 * with the request's number as the selector and the request's structure passed in and back
 * (userland: tools/mesa/redwood-drm, which stands in for libdrm inside Mesa). What Linux does
 * with mmap() on the device is the client memory of the type that is the buffer's handle.
 *
 * What there is of the interface is what freedreno uses to draw: parameters, buffers (made,
 * told their address in the GPU's address space, mapped, given back), submission of command
 * buffers, and waiting for one to be done. A buffer is wired kernel memory entered into the 3D
 * core's SMMU context; it is zero when made, and write-combined: what the program writes goes to
 * memory, where the GPU reads it, and not into this processor's cache (as Linux maps them for
 * freedreno; boot-arg gpu_cached=1 makes them ordinary memory, pushed out of the cache whenever
 * the GPU is given something to do: see submit()).
 *
 * One request is not Linux's: a buffer that is the memory of an IOSurface (surfaceBuffer()), for
 * drawing into what the display shows and for reading pictures where other programs have drawn
 * them. Linux hands such memory around as file descriptors; here it has a name already. That
 * memory is ordinary, cached memory, which everybody else reads and writes as such.
 *
 * Not here yet: interrupts (waiting is asking again five times a millisecond), more than one
 * program's worth of care (every client's buffers are in the one address space; a client that
 * goes takes its own away), fences and buffers as file descriptors. A GPU that has stopped
 * answering is reported (redwood_gpu_report()) and, with boot-arg gpu_recover=1, reset and
 * started again, so that the submission that hung is all that is lost: what that does and
 * which source says so is at redwood_gpu_recover() in bsd/dev/redwood_adreno.c. Without the
 * boot-arg it stays stopped and nothing is waited for again.
 */

#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOSubMemoryDescriptor.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <mach/mach_time.h>
#include <mach/vm_param.h>
#include <mach/vm_statistics.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

#include "MiniIOSurface.h"
#include <vm/vm_kern_xnu.h>             /* dada: kmem_alloc for the allocation diagnostic (gemNew) */
extern "C" unsigned int vm_page_free_count, vm_page_wire_count, memorystatus_available_pages;

extern "C" void redwood_tl(const char * format, ...) __printflike(1, 2);
extern "C" kern_return_t kernel_thread_start_priority(
	thread_continue_t continuation,
	void * parameter,
	integer_t priority,
	thread_t * new_thread);

extern "C" {
/* bsd/dev/redwood_adreno.c ("the GPU kept on"; declared in bsd/sys/redwood_input.h, which is not seen from here) */
bool redwood_gpu_ready(void);
bool redwood_gpu_parameter(uint32_t which, uint64_t * value);
uint64_t redwood_gpu_address(uint64_t size);
void redwood_gpu_address_free(uint64_t address, uint64_t size);
void redwood_gpu_space(uint64_t * used, uint32_t * live, uint64_t * largest, unsigned * holes, unsigned * most,
    uint64_t * lost, uint32_t * refused);
extern uint32_t gpu_va;                 /* boot-arg gpu_va: 0 as before, 1 describe the addresses, 2 also guard them */
bool redwood_gpu_map(uint64_t address, uint64_t phys, bool read_only);
void redwood_gpu_mapped(void);
void redwood_gpu_unmap(uint64_t address, uint64_t size);
void redwood_gpu_to_memory(void * start, uint64_t size);
uint32_t redwood_gpu_submit(const uint64_t * addresses, const uint32_t * words, uint32_t count);
extern uint32_t gpu_log;
bool redwood_gpu_done(uint32_t fence);
uint32_t redwood_gpu_last(void);
uint32_t redwood_gpu_completed_on(uint32_t ring);
void redwood_gpu_worked(uint64_t * microseconds, uint32_t * submissions, uint32_t by[7]);
void redwood_gpu_report(const char * why);
bool redwood_gpu_recover(void);
void redwood_gpu_stop(void);

/*
 * bsd/dev/hakios_dada_gpu.c, boot-arg dadagpu_preempt: two rings, backboardd's (0) preempting everybody else's (1).
 * A fence is then a ticket whose lowest bit is its ring; redwood_gpu_done() still answers for any one of them, but a
 * later ticket being done says nothing about an earlier one of the other ring, nor redwood_gpu_last() about the other
 * ring's last. Without the boot-arg (or on the redwood) dada_gpu_rings() is false and none of this changes anything.
 */
bool hakios_dada_gpu_ready(void);
bool dada_gpu_rings(void);
uint32_t dada_gpu_last_on(uint32_t ring);
void dada_gpu_next_ring(uint32_t ring);
bool dada_gpu_map_range(uint64_t address, uint64_t phys, uint64_t size, bool read_only);
bool dada_gpu_map_ex(uint64_t address, uint64_t phys, bool read_only, bool coherent);
bool dada_gpu_map_range_ex(uint64_t address, uint64_t phys, uint64_t size, bool read_only, bool coherent);
bool dada_gpu_iocoher_ready(void);
bool hakios_dada_panel_is_off(void) __attribute__((weak));
void dada_gpu_unmap_deferred(uint64_t address, uint64_t size);
void dada_gpu_tlb_flush(void);
void dada_gpu_to_memory_range(void * start, uint64_t size);
uint32_t hakios_dada_gpu_dark_reclaim_level(uint64_t * target_cap_mb_out);
void hakios_dada_gpu_note_vm_reclaim(void);

void RedwoodGPUStart(void);
void RedwoodGPUStop(void);
void MiniIOMobileFramebufferShow(const uint8_t * pixels, uint32_t width, uint32_t height, uint32_t rowBytes);
}

/* Linux's include/uapi/drm/msm_drm.h and drm.h: the requests' numbers and structures. */
enum {
	kDrmGemClose            = 0x09,
	kMsmGetParam            = 0x40,
	kMsmSetParam            = 0x41,
	kMsmGemNew              = 0x42,
	kMsmGemInfo             = 0x43,
	kMsmGemCpuPrep          = 0x44,
	kMsmGemCpuFini          = 0x45,
	kMsmGemSubmit           = 0x46,
	kMsmWaitFence           = 0x47,
	kMsmGemMadvise          = 0x48,
	kMsmSubmitQueueNew      = 0x4a,
	kMsmSubmitQueueClose    = 0x4b,
	kMsmSubmitQueueQuery    = 0x4c,
	kRedwoodHost            = 0x7c,         /* ours: pages of the caller's own memory as a buffer (Metal's no-copy buffers) */
	kRedwoodGPUWorked       = 0x7d,         /* ours: how long the 3D core itself has worked, and on how many */
	kRedwoodSurface         = 0x7e,         /* ours: an IOSurface's memory as a buffer */
	kRedwoodShow            = 0x7f,         /* ours: pixels of the caller's onto the panel, to see a test's result */
};

struct msm_timespec {
	int64_t seconds, nanoseconds;           /* of the clock that goes on while the machine sleeps */
};
struct msm_param {
	uint32_t pipe, param;
	uint64_t value;
	uint32_t len, pad;
};
struct msm_gem_new {
	uint64_t size;
	uint32_t flags, handle;
};
struct msm_gem_info {
	uint32_t handle, info;
	uint64_t value;
	uint32_t len, pad;
};
struct msm_gem_cpu_prep {
	uint32_t handle, op;
	struct msm_timespec timeout;
};
struct msm_gem_submit_cmd {
	uint32_t type, submit_idx, submit_offset, size, pad, nr_relocs;
	uint64_t relocs;
};
struct msm_gem_submit_bo {
	uint32_t flags, handle;
	uint64_t presumed;
};
struct msm_gem_submit {
	uint32_t flags, fence, nr_bos, nr_cmds;
	uint64_t bos, cmds;
	int32_t fence_fd;
	uint32_t queueid;
	uint64_t in_syncobjs, out_syncobjs;
	uint32_t nr_in_syncobjs, nr_out_syncobjs, syncobj_stride, pad;
};
struct msm_wait_fence {
	uint32_t fence, flags;
	struct msm_timespec timeout;
	uint32_t queueid;
};
struct msm_gem_madvise {
	uint32_t handle, madv, retained;
};
struct msm_submitqueue {
	uint32_t flags, prio, id;
};
struct msm_submitqueue_query {
	uint64_t data;
	uint32_t id, param, len, pad;
};
struct drm_gem_close {
	uint32_t handle, pad;
};
/*
 * kRedwoodHost: `bytes` of the caller's memory from `address` (both 4 KB aligned) as a buffer: the pages are wired and entered
 * into the GPU's address space for as long as the buffer is there, and pushed out of the cache before every submission that
 * names the buffer (the memory is the program's ordinary, cached memory). Back: the buffer.
 */
struct redwood_host {
	uint64_t address;
	uint64_t bytes;
	uint32_t handle;
	uint32_t flags;                         /* MSM_BO_GPU_READONLY, or 0 */
};
#define GPU_BUFFER_HOST         0x40000000u     /* in gpu_buffer.flags: a kRedwoodHost buffer (never kept for another) */

struct redwood_surface {
	uint32_t surface;                       /* the IOSurface's ID */
	uint32_t handle;                        /* kRedwoodDescribe: no buffer is wanted; else, back: the buffer, */
	uint64_t size;                          /* how big it is, */
	uint32_t offset, rowBytes;              /* where the pixels start in it and how long a row of them is, */
	uint32_t width, height, pixelFormat, planes;    /* and what they are */
};
struct redwood_show {
	uint64_t pixels;
	uint32_t width, height, rowBytes, pad;
};
/*
 * kRedwoodGPUWorked: the GPU's own side of a measurement a program makes with its own clock.
 *
 * A program timing this driver (userland/src/metal_drv_test.m --time) can measure only wall
 * time: the whole of a draw, which is its own work, this ioctl, the submission, the core's
 * execution and the wait. Nothing it can reach says how much of that was the core -- and the
 * kernel has known all along, because bsd/dev/redwood_adreno.c times every submission off
 * CP_ALWAYS_ON_COUNTER (19.2 ticks a microsecond) and until now only ever printed it. This
 * request hands the same three numbers to the program, so the subtraction happens where the
 * two halves are both in hand instead of in whoever reads the log afterwards.
 *
 * It RESETS what it reports, which is redwood_gpu_worked()'s own contract ("since this was
 * last asked") and is what makes it useful: a caller reads once to zero the counters, does the
 * work it wants to price, and reads again. Two consequences, and they are the whole of the
 * sharp edge: two programs asking at once each get a part of the truth, and the kernel's own
 * five-second report in submit() below shares the same counters -- so a boot that reads this
 * will see gaps in those lines, and that is expected rather than a fault.
 */
struct redwood_worked {
	uint64_t microseconds;                  /* the core's own time on the submissions counted here */
	uint32_t submissions;                   /* how many of them it timed; 0 means nothing finished since */
	uint32_t by[7];                         /* ... of which under 0.1, 0.25, 0.5, 1, 2, 4 ms, and longer */
};

#define kRedwoodDescribe        0xffffffffu

#define MSM_INFO_GET_OFFSET     0
#define MSM_INFO_GET_IOVA       1
#define MSM_INFO_SET_NAME       2
#define MSM_INFO_SET_IOVA       4
#define MSM_INFO_GET_FLAGS      5
#define MSM_BO_GPU_READONLY     0x00000002
#define MSM_BO_CACHED_COHERENT  0x00080000u
#define MSM_PREP_NOSYNC         0x04
#define MSM_SUBMIT_CMD_BUF      1
#define MSM_SUBMIT_FENCE_FD_OUT 0x20000000

#define GPU_BUFFERS             8192            /* a client's, at most */
#define GPU_BUFFER_MAX          (2048ull << 20) /* 2 GiB: matches MTLDevice.maxBufferLength & 15.5 GiB Adreno 830 SMMU */
#define GPU_SURFACE_MAX         (256u << 20)    /* IOSurface/splash cap remains 256 MiB */
#define GPU_ZERO_CHUNK_BYTES    (64ull << 20)   /* chunked passing KVA mapping for >64 MiB BO zeroing */
#define GPU_ZERO_FALLBACK_CHUNK (4ull << 20)    /* fallback chunk size under tight KVA fragmentation */
#define GPU_SUBMIT_CMDS         128
#define GPU_SUBMIT_BOS          8192
#define GPU_SUBMIT_BO_TRACK     0x8000u         /* a submission's buffer flag (Turnip's darwin transport): named for the surface's
                                                 * "drawn" mark only, not to be pushed out of the cache here (the plugin does) */
#define GPU_PATIENCE_MS         5000            /* for a buffer or a submission that somebody waits for without a limit */
#define GPU_ASK_AGAIN_US        150             /* while waiting for the core: steady poll interval (us); tightened from 200->150 us in G10 */
#define GPU_PUSH_AGAIN_MS       16              /* a surface is pushed out of the cache again for a submission this long after the last (4 ms was 8 MB a submission, 2.4 GB/s on the home screen; 100 ms left a writer that does not say so stale for a tenth of a second, black or old blocks that flicker: one frame) */

static IOLock * gGPULock;                       /* around everything that is the GPU's (redwood_gpu_...) */
static bool gGPUCached;                         /* boot-arg gpu_cached=1 */

/* BEGIN REDWOOD_GPU_HANG_CORE */
/*
 * Wave-96 per-ring self-healing GPU hang tracker (host-testable, FP_ARITH=0):
 *
 * Replaces the legacy permanent global hang-reported latch that poisoned ALL kernel GPU waits
 * (MiniIOSurfaceDrawn, Ring-0/1 sync, kMsmWaitFence, freeBuffer) forever after any single
 * >=1000 ms timeout on SM8750 (where `dada_gpu_recover()` returns false), even when hardware
 * resumed retiring fences milliseconds later.
 *
 * Invariants:
 *   1. Per-ring isolation: Ring 0 (compositor) and Ring 1 (client apps) track hung state
 *      independently; a Ring-1 shader stall never breaks Ring-0 display synchronization.
 *   2. Forward-progress guard: a >=1000 ms timeout latches hung ONLY if `end_done == start_done`
 *      (zero fences retired on that ring during the entire wait).
 *   3. Lock-free ABA-free auto-heal: even/odd epoch `state` (`odd = hung`, `even = healthy`)
 *      auto-clears the instant hardware advances past `snap_done` or completes `stuck_fence`.
 *   4. Diagnostic rate-limit: caps `redwood_gpu_report()` to <=1 per 5 s (max 16 per boot).
 */
#define REDWOOD_GPU_HANG_RINGS          2u
#define REDWOOD_GPU_HANG_REPORT_MAX     16u
#define REDWOOD_GPU_HANG_COOLDOWN_NS    5000000000ULL

struct redwood_gpu_ring_hang {
	uint32_t state;                 /* even=healthy, odd=hung (atomic ABA-free epoch) */
	uint32_t stuck_fence;           /* fence that timed out when hung was latched (0=ring-full) */
	uint32_t snap_done;             /* hardware completed fence on this ring when latched */
	uint32_t latch_count;           /* diagnostic: total times latched on this ring */
	uint32_t heal_count;            /* diagnostic: total times auto-healed on this ring */
	uint32_t busy_skip_count;       /* diagnostic: >=1s timeouts skipped due to forward progress */
};

static inline uint32_t
redwood_gpu_hang_ring_for_fence(uint32_t fence, bool dual_ring)
{
	return dual_ring ? (fence & 1u) : 0u;
}

static inline bool
redwood_gpu_hang_fence_advanced(uint32_t cur_done, uint32_t snap_done)
{
	return cur_done != snap_done && (int32_t)(cur_done - snap_done) > 0;
}

static inline bool
redwood_gpu_hang_fence_done(uint32_t cur_done, uint32_t target_fence)
{
	return target_fence == 0u || (int32_t)(cur_done - target_fence) >= 0;
}

static inline bool
redwood_gpu_hang_check_or_heal(struct redwood_gpu_ring_hang * rings, uint32_t ring,
    uint32_t cur_done, bool * healed_out, uint32_t * old_snap_out, uint32_t * old_target_out)
{
	if (healed_out != NULL) {
		*healed_out = false;
	}
	if (rings == NULL || ring >= REDWOOD_GPU_HANG_RINGS) {
		return false;
	}
	struct redwood_gpu_ring_hang * st = &rings[ring];
	uint32_t s = __atomic_load_n(&st->state, __ATOMIC_ACQUIRE);
	if ((s & 1u) == 0u) {
		return false;
	}
	uint32_t snap = __atomic_load_n(&st->snap_done, __ATOMIC_RELAXED);
	uint32_t target = __atomic_load_n(&st->stuck_fence, __ATOMIC_RELAXED);
	__atomic_thread_fence(__ATOMIC_ACQUIRE);
	uint32_t s2 = __atomic_load_n(&st->state, __ATOMIC_ACQUIRE);
	if (s2 != s) {
		return (s2 & 1u) != 0u;
	}
	if (redwood_gpu_hang_fence_advanced(cur_done, snap) ||
	    (target != 0u && redwood_gpu_hang_fence_done(cur_done, target))) {
		uint32_t expected = s;
		if (__atomic_compare_exchange_n(&st->state, &expected, s + 1u, false,
		    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
			__atomic_fetch_add(&st->heal_count, 1u, __ATOMIC_RELAXED);
			if (healed_out != NULL) {
				*healed_out = true;
			}
			if (old_snap_out != NULL) {
				*old_snap_out = snap;
			}
			if (old_target_out != NULL) {
				*old_target_out = target;
			}
			return false;
		}
		return (expected & 1u) != 0u;
	}
	return true;
}

static inline bool
redwood_gpu_hang_should_latch(struct redwood_gpu_ring_hang * rings, uint32_t ring,
    uint32_t target_fence, uint32_t start_done, uint32_t end_done)
{
	if (rings == NULL || ring >= REDWOOD_GPU_HANG_RINGS) {
		return false;
	}
	if (target_fence != 0u && redwood_gpu_hang_fence_done(end_done, target_fence)) {
		return false;
	}
	if (redwood_gpu_hang_fence_advanced(end_done, start_done)) {
		__atomic_fetch_add(&rings[ring].busy_skip_count, 1u, __ATOMIC_RELAXED);
		return false;
	}
	return true;
}

static inline void
redwood_gpu_hang_latch_locked(struct redwood_gpu_ring_hang * rings, uint32_t ring,
    uint32_t target_fence, uint32_t snap_done)
{
	if (rings == NULL || ring >= REDWOOD_GPU_HANG_RINGS) {
		return;
	}
	struct redwood_gpu_ring_hang * st = &rings[ring];
	uint32_t s = __atomic_load_n(&st->state, __ATOMIC_RELAXED);
	if ((s & 1u) != 0u) {
		return;
	}
	__atomic_store_n(&st->snap_done, snap_done, __ATOMIC_RELAXED);
	__atomic_store_n(&st->stuck_fence, target_fence, __ATOMIC_RELAXED);
	__atomic_fetch_add(&st->latch_count, 1u, __ATOMIC_RELAXED);
	__atomic_store_n(&st->state, s + 1u, __ATOMIC_RELEASE);
}

static inline void
redwood_gpu_hang_clear_all_locked(struct redwood_gpu_ring_hang * rings)
{
	if (rings == NULL) {
		return;
	}
	for (uint32_t r = 0u; r < REDWOOD_GPU_HANG_RINGS; r++) {
		uint32_t s = __atomic_load_n(&rings[r].state, __ATOMIC_RELAXED);
		if ((s & 1u) != 0u) {
			__atomic_store_n(&rings[r].state, s + 1u, __ATOMIC_RELEASE);
		}
	}
}

static inline bool
redwood_gpu_hang_report_allowed_locked(uint64_t now_ns, uint64_t * last_report_ns,
    uint32_t * report_count)
{
	if (last_report_ns == NULL || report_count == NULL) {
		return false;
	}
	if (*report_count >= REDWOOD_GPU_HANG_REPORT_MAX) {
		return false;
	}
	if (*report_count != 0u && now_ns >= *last_report_ns &&
	    (now_ns - *last_report_ns) < REDWOOD_GPU_HANG_COOLDOWN_NS) {
		return false;
	}
	*last_report_ns = now_ns;
	(*report_count)++;
	return true;
}
/* END REDWOOD_GPU_HANG_CORE */

static struct redwood_gpu_ring_hang gGPURingHang[REDWOOD_GPU_HANG_RINGS];
static uint64_t gGPUHangLastReportNs;
static uint32_t gGPUHangReportCount;

static bool
gpuRingIsHung(uint32_t ring)
{
	if (ring >= REDWOOD_GPU_HANG_RINGS) {
		return false;
	}
	if ((__atomic_load_n(&gGPURingHang[ring].state, __ATOMIC_ACQUIRE) & 1u) == 0u) {
		return false;
	}
	uint32_t cur_done = redwood_gpu_completed_on(ring);
	bool healed = false;
	uint32_t old_snap = 0u, old_target = 0u;
	bool still_hung = redwood_gpu_hang_check_or_heal(gGPURingHang, ring, cur_done,
	    &healed, &old_snap, &old_target);
	if (healed) {
		IOLog("RedwoodGPU: ring %u resumed forward progress (done %u -> %u, stuck target %u); waits re-enabled\n",
		    ring, old_snap, cur_done, old_target);
	}
	return still_hung;
}

static bool
gpuHangReportAllowedLocked(void)
{
	uint64_t now_ns = 0;

	absolutetime_to_nanoseconds(mach_absolute_time(), &now_ns);
	return redwood_gpu_hang_report_allowed_locked(now_ns, &gGPUHangLastReportNs, &gGPUHangReportCount);
}
/*
 * boot-arg gpu_fair_ms=N: the GPU has one ring and no preemption, so a program that hands it frame after frame (the wallpaper's
 * 40-55 ms ones, widgets) has the window server's frames wait behind all of them. Every program but the window server
 * (backboardd) then submits only once its last submission is done, or N milliseconds have gone by: at most one of its
 * submissions is ahead of the window server's next. (0: off.)
 */
static uint32_t gGPUFairMs;
static TUNABLE(uint32_t, gGPURingSyncMs, "gpu_ring_sync_ms", 3);
static TUNABLE(uint32_t, gGPURingSyncAdapt, "gpu_ring_sync_adapt", 1);
static TUNABLE_WRITEABLE(uint32_t, gGPURingSyncFullscreenMs, "gpu_ring_sync_fs_ms", 100);
static TUNABLE_WRITEABLE(uint32_t, gGPURingSyncFullscreenPx, "gpu_ring_sync_fs_px", 400000);
static TUNABLE_WRITEABLE(uint32_t, gGPURingSyncTrace, "gpu_ring_sync_trace", 0);
extern "C" void hakios_cputop_start(void);
static uint64_t gGPUFairWaits, gGPUFairWaited;  /* submissions that waited so, and for how long together (absolute time) */
static uint64_t gGPURingSyncWaits, gGPURingSyncWaited, gGPURingSyncSkipped;
static uint64_t gGPURingSyncFsWaits, gGPURingSyncFsTimeouts;
static uint32_t gGPURingSyncTimeoutStreak, gGPURingSyncSkipLeft, gGPURingSyncCleanStreak;
static TUNABLE(uint32_t, gGPUClientSnapshot, "gpu_client_snapshot", 1);
static TUNABLE(uint32_t, gGPUWaitSpinUs, "gpu_wait_spin_us", 40);
static TUNABLE(uint32_t, gGPUWaitSpinBrightUs, "gpu_wait_spin_bright_us", 45);
static TUNABLE_WRITEABLE(uint32_t, gGPUHostIocoher, "gpu_host_iocoher", 1);
static TUNABLE_WRITEABLE(uint32_t, gGPULedgerAcct, "gpu_ledger_acct", 1);
static TUNABLE_WRITEABLE(uint32_t, gGPUMemGuard, "gpu_mem_guard", 1);
static bool gGPUSaidSetIova;                    /* MSM_INFO_SET_IOVA has been refused out loud once */

/* ---- Pure Wave-67 GPU memory ledger & anti-respring OOM guard helpers (host-testable, FP_ARITH=0) ---- */
#define REDWOOD_GPU_MEM_SOFT_RECLAIM_MB_W67     1536ull
#define REDWOOD_GPU_MEM_FLOOR_MB_W67            448ull
#define REDWOOD_GPU_MEM_POST_FLOOR_MB_W67       384ull
#define REDWOOD_GPU_MEM_MAX_WIRED_PCT_W67       68u
#define REDWOOD_GPU_MEM_RECLAIM_COOLDOWN_MS_W67 250u
#define REDWOOD_GPU_KEPT_COMP_BYTES_W68         (64ull << 20)
#define REDWOOD_GPU_KEPT_CLIENT_BYTES_W68       (32ull << 20)

static inline uint64_t
redwood_gpu_pages_to_mb_w67(uint64_t pages, uint64_t page_size_bytes)
{
	return (pages * page_size_bytes) >> 20;
}

static inline uint64_t
redwood_gpu_kept_cap_bytes_w68(uint32_t guard_en, bool is_compositor, uint64_t avail_mb,
    uint64_t soft_reclaim_mb, uint64_t legacy_cap_bytes)
{
	if (guard_en == 0u) {
		return legacy_cap_bytes;
	}
	if (avail_mb < soft_reclaim_mb) {
		return 0ull;
	}
	uint64_t cap = is_compositor ? REDWOOD_GPU_KEPT_COMP_BYTES_W68 : REDWOOD_GPU_KEPT_CLIENT_BYTES_W68;
	return cap < legacy_cap_bytes ? cap : legacy_cap_bytes;
}

static inline bool
redwood_gpu_ledger_params_w67(uint32_t acct_en, bool to_pool, int * out_tag, uint32_t * out_flags)
{
	if (acct_en == 0u) {
		if (out_tag != NULL) {
			*out_tag = 0;
		}
		if (out_flags != NULL) {
			*out_flags = 0u;
		}
		return false;
	}
	if (out_tag != NULL) {
		*out_tag = kIOMemoryLedgerTagGraphics;
	}
	if (out_flags != NULL) {
		*out_flags = VM_LEDGER_FLAG_FROM_KERNEL | (to_pool ? kIOMemoryLedgerFlagNoFootprint : 0u);
	}
	return true;
}

static inline bool
redwood_gpu_mem_should_reclaim_w67(uint32_t guard_en, uint64_t avail_mb, uint64_t soft_reclaim_mb)
{
	if (guard_en == 0u) {
		return false;
	}
	return avail_mb < soft_reclaim_mb;
}

static inline bool
redwood_gpu_mem_allow_alloc_w67(uint32_t guard_en, bool is_compositor, uint64_t avail_mb,
    uint64_t wired_mb, uint64_t total_mb, uint64_t req_bytes,
    uint64_t floor_mb, uint64_t post_floor_mb, uint32_t max_wired_pct)
{
	if (guard_en == 0u || is_compositor) {
		return true;
	}
	uint64_t req_mb = (req_bytes >> 20) + (((req_bytes & ((1ull << 20) - 1ull)) != 0ull) ? 1ull : 0ull);
	if (avail_mb < floor_mb) {
		return false;
	}
	if (avail_mb < post_floor_mb || (avail_mb - post_floor_mb) < req_mb) {
		return false;
	}
	if (total_mb != 0ull && max_wired_pct > 0u && max_wired_pct < 100u) {
		uint64_t post_wired_mb = wired_mb + req_mb;
		if (post_wired_mb < wired_mb || post_wired_mb > (UINT64_MAX / 100ull) ||
		    post_wired_mb * 100ull > total_mb * (uint64_t) max_wired_pct) {
			return false;
		}
	}
	return true;
}

static struct {
	uint64_t credit_ok;
	uint64_t credit_err;
	uint64_t take_ok;
	uint64_t take_err;
	uint64_t disown_ok;
	uint64_t disown_err;
	uint64_t prewarm_ok;
	uint64_t prewarm_err;
	uint64_t reclaim_cnt;
	uint64_t reclaim_bytes;
	uint64_t jetsam_cnt;
	uint64_t jetsam_bytes;
	uint64_t guard_deny;
	uint32_t last_err;
} gGPUMemStatW67;
static uint64_t gGPUPressureReclaimNs;
/* ---- End pure Wave-67 GPU memory ledger & anti-respring OOM guard helpers --------------------------- */

/*
 * Pure-integer adaptive Ring-0 compositor hazard wait budget (host-testable, FP_ARITH=0):
 * keeps full gpu_ring_sync_ms when Ring-1 draws finish within budget (normal daily UI),
 * and backs off after repeated timeouts (heavy 3D game / Control Center blur) so Ring-0
 * stops burning 3 ms of futile timeout stall per frame before preempting anyway.
 */
static inline uint32_t
redwood_ring_sync_budget_ms(uint32_t base_ms, bool adapt, uint32_t timeout_streak, uint32_t * skip_left)
{
	if (base_ms == 0u) {
		return 0u;
	}
	uint32_t clamped = base_ms > 250u ? 250u : base_ms;

	if (!adapt) {
		return clamped;
	}
	if (skip_left != NULL && *skip_left > 0u) {
		(*skip_left)--;
		return 0u;
	}
	if (timeout_streak == 0u) {
		return clamped;
	}
	if (timeout_streak == 1u) {
		uint32_t half = clamped / 2u;
		return half > 0u ? half : 1u;
	}
	if (skip_left != NULL) {
		*skip_left = timeout_streak >= 4u ? 3u : 1u;
	}
	return 1u;
}

/*
 * Pure-integer fullscreen/large client IOSurface cross-ring sync guard (host-testable, FP_ARITH=0):
 * small widgets/overlays keep the G8 3 ms adaptive backoff so 120 Hz desktop UI never stalls,
 * while fullscreen/large client CAMetalLayer drawables (e.g. 1566x720 AAA 3D games) wait up to
 * gpu_ring_sync_fs_ms (default 100 ms, capped <= 250 ms) with no skip backoff so Ring-0 hardware
 * preemption never reads stale N-3 buffers or half-rendered tiles (temporal ping-pong twitching).
 */
static inline bool
redwood_surface_is_fullscreen_client(uint32_t width, uint32_t height, uint32_t min_pixels)
{
	if (width == 0u || height == 0u || min_pixels == 0u) {
		return false;
	}
	return (uint64_t) width * (uint64_t) height >= (uint64_t) min_pixels;
}

static inline uint32_t
redwood_ring_sync_effective_budget_ms(uint32_t base_ms, uint32_t fs_ms, bool has_fullscreen,
    bool adapt, uint32_t timeout_streak, uint32_t * skip_left)
{
	if (has_fullscreen && fs_ms != 0u) {
		return fs_ms > 250u ? 250u : fs_ms;
	}
	return redwood_ring_sync_budget_ms(base_ms, adapt, timeout_streak, skip_left);
}

/* Progressive sleep interval (us) after bounded lock-free spin in gpuWait(): 50 -> 50 -> 100 -> 100 -> 150 us. */
static uint32_t
redwood_gpu_wait_sleep_us(uint32_t attempt)
{
	if (attempt < 2u) {
		return 50u;
	}
	if (attempt < 4u) {
		return 100u;
	}
	return GPU_ASK_AGAIN_US;
}

/* Lock-free CAS slot allocator for per-client preallocated submit() scratch buffers (avoids IONew/IODelete churn). */
static int
redwood_submit_pool_try_acquire(uint32_t * mask, uint32_t slots)
{
	if (mask == NULL || slots == 0 || slots > 31u) {
		return -1;
	}
	uint32_t cur = __atomic_load_n(mask, __ATOMIC_RELAXED);
	for (;;) {
		int free_slot = -1;
		for (uint32_t s = 0; s < slots; s++) {
			if ((cur & (1u << s)) == 0) {
				free_slot = (int) s;
				break;
			}
		}
		if (free_slot < 0) {
			return -1;
		}
		uint32_t next = cur | (1u << (uint32_t) free_slot);
		if (__atomic_compare_exchange_n(mask, &cur, next, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
			return free_slot;
		}
	}
}

static void
redwood_submit_pool_release(uint32_t * mask, int slot)
{
	if (mask == NULL || slot < 0 || slot >= 31) {
		return;
	}
	__atomic_fetch_and(mask, ~(1u << (uint32_t) slot), __ATOMIC_RELEASE);
}

/* What the last seconds' submissions were and cost here, for the log. */
static struct {
	uint64_t since, flushing, waiting, taking;      /* times of the processor's clock */
	uint64_t flushed;                       /* bytes sent out of the cache */
	uint64_t host_ro_skipped;               /* read-only RW_HOST bytes skipped (flushed once on import) */
	uint64_t host_track_skipped;            /* tracked-idle RW_HOST bytes skipped via GPU_SUBMIT_BO_TRACK */
	uint64_t host_rw_flushed;               /* writable active RW_HOST bytes flushed */
	uint32_t submissions, commands, buffers, surfaces, waits, over;
	uint32_t made, given_again;             /* buffers of their own made for programs, and of those kept ones given again */
	uint64_t making;                        /* ... and the time it took to make the others */
	uint64_t coher_made, coher_reused;      /* Wave-54: MSM_BO_CACHED_COHERENT allocations & fKept reuses */
	uint64_t host_coher_made, host_coher_skipped; /* v77: IO-coherent RW_HOST imports & skipped flush bytes */
} gGPUStat;

/* Pure-integer Wave-54 IO-coherent BO classification, zpool isolation & bright-screen wait latency helpers (host-testable, FP_ARITH=0). */
static inline bool
redwood_bo_is_coherent_w54(uint32_t flags, bool hw_iocoher_ready)
{
	return hw_iocoher_ready && (flags & MSM_BO_CACHED_COHERENT) != 0u;
}

static inline bool
redwood_zpool_allows_flags_w54(uint32_t flags, bool gpu_cached)
{
	if (gpu_cached) {
		return false;
	}
	return (flags & (GPU_BUFFER_HOST | MSM_BO_CACHED_COHERENT)) == 0u;
}

static inline uint32_t
redwood_gpu_wait_spin_budget_us_w54(uint32_t legacy_spin_us, uint32_t bright_spin_us, bool panel_dark)
{
	if (panel_dark) {
		uint32_t s = legacy_spin_us < 20u ? legacy_spin_us : 20u;
		return s;
	}
	uint32_t chosen = bright_spin_us != 0u ? bright_spin_us : legacy_spin_us;
	return chosen > 250u ? 250u : chosen;
}

static inline uint32_t
redwood_gpu_wait_sleep_us_w54(uint32_t attempt, bool panel_dark)
{
	if (!panel_dark) {
		if (attempt == 0u) {
			return 25u;
		}
		if (attempt < 3u) {
			return 50u;
		}
		if (attempt < 5u) {
			return 100u;
		}
		return GPU_ASK_AGAIN_US;
	}
	return redwood_gpu_wait_sleep_us(attempt);
}

/* Wait for the 3D core to be done with submission `fence`; with the lock held, which is let go of while waiting. */
static bool
gpuWait(uint32_t fence, uint64_t milliseconds)
{
	if (redwood_gpu_done(fence)) {
		return true;
	}
	uint32_t ring = redwood_gpu_hang_ring_for_fence(fence, dada_gpu_rings());
	if (milliseconds == 0 || gpuRingIsHung(ring)) {
		return false;
	}
	uint32_t start_done = redwood_gpu_completed_on(ring);
	uint64_t began = mach_absolute_time(), patience, spin_limit = 0;
	bool done = false;

	nanoseconds_to_absolutetime(milliseconds * NSEC_PER_MSEC, &patience);
	uint32_t spin_us = MIN(gGPUWaitSpinUs, 200u);
	if (spin_us != 0) {
		nanoseconds_to_absolutetime((uint64_t) spin_us * NSEC_PER_USEC, &spin_limit);
		if (spin_limit > patience) {
			spin_limit = patience;
		}
	}

	/* Drop gGPULock once for the entire wait: redwood_gpu_done() reads the lock-free NC scratch fence. */
	IOLockUnlock(gGPULock);
	if (spin_limit != 0) {
		while (!gpuRingIsHung(ring) && redwood_gpu_ready()) {
			if (redwood_gpu_done(fence)) {
				done = true;
				break;
			}
			if (mach_absolute_time() - began >= spin_limit) {
				break;
			}
			__asm__ volatile ("yield" ::: "memory");
		}
	}
	for (uint32_t attempt = 0; !done && !gpuRingIsHung(ring) && redwood_gpu_ready(); attempt++) {
		if (mach_absolute_time() - began >= patience) {
			break;                  /* (a GPU that has stopped answering is not waited for again) */
		}
		delay_for_interval(redwood_gpu_wait_sleep_us(attempt), NSEC_PER_USEC);
		if (redwood_gpu_done(fence)) {
			done = true;
			break;
		}
	}
	IOLockLock(gGPULock);

	if (done || redwood_gpu_done(fence)) {
		(void) gpuRingIsHung(ring);
		__atomic_fetch_add(&gGPUStat.waits, 1u, __ATOMIC_RELAXED);
		__atomic_fetch_add(&gGPUStat.waiting, mach_absolute_time() - began, __ATOMIC_RELAXED);
		return true;
	}
	/*
	 * A wait of a second or more with ZERO forward progress on this ring: log diagnostics
	 * (rate-limited), try recovery, and latch hung ONLY for this ring; gpuRingIsHung() clears
	 * the latch lock-free the instant hardware resumes retiring fences on this ring.
	 */
	if (milliseconds >= 1000 && !gpuRingIsHung(ring)) {
		uint32_t end_done = redwood_gpu_completed_on(ring);
		if (redwood_gpu_hang_should_latch(gGPURingHang, ring, fence, start_done, end_done)) {
			if (gpuHangReportAllowedLocked()) {
				redwood_gpu_report("no answer");
			}
			if (redwood_gpu_recover()) {
				redwood_gpu_hang_clear_all_locked(gGPURingHang);
			} else {
				redwood_gpu_hang_latch_locked(gGPURingHang, ring, fence, end_done);
			}
		}
		if (redwood_gpu_done(fence)) {
			(void) gpuRingIsHung(ring);
			return true;
		}
	}
	return false;
}

/*
 * Lock-free fence wait for kMsmWaitFence (microsecond-precision timeout_us): never acquires
 * gGPULock on the normal poll/sleep path (only on the >=1,000,000 us hang-recovery path),
 * eliminating cross-thread gGPULock contention with backboardd submit()/newBuffer() and
 * using kernel delay_for_interval() (leeway=0, zero userland timer coalescing).
 */
static bool
gpuWaitLockFree(uint32_t fence, uint64_t timeout_us)
{
	if (redwood_gpu_done(fence)) {
		return true;
	}
	uint32_t ring = redwood_gpu_hang_ring_for_fence(fence, dada_gpu_rings());
	if (timeout_us == 0 || gpuRingIsHung(ring)) {
		return false;
	}
	uint32_t start_done = redwood_gpu_completed_on(ring);
	uint64_t began = mach_absolute_time(), patience, spin_limit = 0;
	bool done = false;

	nanoseconds_to_absolutetime(timeout_us * NSEC_PER_USEC, &patience);
	bool panel_dark = (hakios_dada_panel_is_off != NULL) && hakios_dada_panel_is_off();
	uint32_t spin_us = redwood_gpu_wait_spin_budget_us_w54(gGPUWaitSpinUs, gGPUWaitSpinBrightUs, panel_dark);
	if (spin_us != 0) {
		nanoseconds_to_absolutetime((uint64_t) spin_us * NSEC_PER_USEC, &spin_limit);
		if (spin_limit > patience) {
			spin_limit = patience;
		}
	}
	if (spin_limit != 0) {
		while (!gpuRingIsHung(ring) && redwood_gpu_ready()) {
			if (redwood_gpu_done(fence)) {
				done = true;
				break;
			}
			if (mach_absolute_time() - began >= spin_limit) {
				break;
			}
			__asm__ volatile ("yield" ::: "memory");
		}
	}
	for (uint32_t attempt = 0; !done && !gpuRingIsHung(ring) && redwood_gpu_ready(); attempt++) {
		uint64_t elapsed = mach_absolute_time() - began;
		if (elapsed >= patience) {
			break;
		}
		uint64_t rem_ns = 0;
		absolutetime_to_nanoseconds(patience - elapsed, &rem_ns);
		uint64_t rem_us = (rem_ns + NSEC_PER_USEC - 1u) / NSEC_PER_USEC;
		if (rem_us == 0u) {
			break;
		}
		uint32_t sleep_us = redwood_gpu_wait_sleep_us_w54(attempt, panel_dark);
		if ((uint64_t) sleep_us > rem_us) {
			sleep_us = (uint32_t) rem_us;
		}
		delay_for_interval(sleep_us, NSEC_PER_USEC);
		if (redwood_gpu_done(fence)) {
			done = true;
			break;
		}
	}
	if (done || redwood_gpu_done(fence)) {
		(void) gpuRingIsHung(ring);
		__atomic_fetch_add(&gGPUStat.waits, 1u, __ATOMIC_RELAXED);
		__atomic_fetch_add(&gGPUStat.waiting, mach_absolute_time() - began, __ATOMIC_RELAXED);
		return true;
	}
	if (timeout_us >= 1000000ULL && !gpuRingIsHung(ring)) {
		IOLockLock(gGPULock);
		if (!redwood_gpu_done(fence) && !gpuRingIsHung(ring)) {
			uint32_t end_done = redwood_gpu_completed_on(ring);
			if (redwood_gpu_hang_should_latch(gGPURingHang, ring, fence, start_done, end_done)) {
				if (gpuHangReportAllowedLocked()) {
					redwood_gpu_report("no answer");
				}
				if (redwood_gpu_recover()) {
					redwood_gpu_hang_clear_all_locked(gGPURingHang);
				} else {
					redwood_gpu_hang_latch_locked(gGPURingHang, ring, fence, end_done);
				}
			}
		}
		IOLockUnlock(gGPULock);
		if (redwood_gpu_done(fence)) {
			(void) gpuRingIsHung(ring);
			return true;
		}
	}
	return false;
}

/* Pure-integer fence list deduplicator (host-testable, FP_ARITH=0): strips 0 and duplicate fence IDs
 * in order so dual-ring waits never poll or bounce synchronization redundantly on the same ticket. */
static inline uint32_t
redwood_dedup_fences(const uint32_t * in_fences, uint32_t in_count, uint32_t * out_fences)
{
	uint32_t out_n = 0;

	if (in_fences == NULL || out_fences == NULL) {
		return 0;
	}
	for (uint32_t i = 0; i < in_count; i++) {
		uint32_t f = in_fences[i];
		if (f == 0) {
			continue;
		}
		bool dup = false;
		for (uint32_t j = 0; j < out_n; j++) {
			if (out_fences[j] == f) {
				dup = true;
				break;
			}
		}
		if (!dup) {
			out_fences[out_n++] = f;
		}
	}
	return out_n;
}

/* Pure-integer wraparound-safe newest fence selector for a single FIFO ring (host-testable, FP_ARITH=0):
 * collapses N in-flight Ring-1 surface fences into one newest fence wait, eliminating N-1 redundant
 * gGPULock unlock/relock cycles during multi-layer 120 Hz + camera composition with no 16-fence cap. */
static inline uint32_t
redwood_newest_ring_fence(const uint32_t * fences, uint32_t count)
{
	uint32_t newest = 0;

	if (fences == NULL) {
		return 0;
	}
	for (uint32_t i = 0; i < count; i++) {
		uint32_t f = fences[i];
		if (f == 0) {
			continue;
		}
		if (newest == 0 || (int32_t) (f - newest) > 0) {
			newest = f;
		}
	}
	return newest;
}

/* Lock-free microsecond wait across multiple fences (strictly outside gGPULock). */
static bool
gpuWaitListLockFree(const uint32_t * fences, unsigned count, uint64_t timeout_us)
{
	uint64_t began = mach_absolute_time();

	for (unsigned i = 0; i < count; i++) {
		if (fences[i] == 0 || redwood_gpu_done(fences[i])) {
			continue;
		}
		uint64_t ns = 0;
		absolutetime_to_nanoseconds(mach_absolute_time() - began, &ns);
		uint64_t used_us = ns / NSEC_PER_USEC;
		uint64_t rem_us = used_us < timeout_us ? (timeout_us - used_us) : 0;
		if (!gpuWaitLockFree(fences[i], rem_us)) {
			return false;
		}
	}
	return true;
}

/*
 * With two rings: every one of `fences` (0s left out) done, in `milliseconds` together -- as gpuWait, of which this is
 * one call a fence, each with what is left of the time.
 */
static bool
gpuWaitList(const uint32_t * fences, unsigned count, uint64_t milliseconds)
{
	uint64_t began = mach_absolute_time(), ns, used;

	for (unsigned i = 0; i < count; i++) {
		if (fences[i] == 0) {
			continue;
		}
		absolutetime_to_nanoseconds(mach_absolute_time() - began, &ns);
		used = ns / NSEC_PER_MSEC;
		if (!gpuWait(fences[i], used < milliseconds ? milliseconds - used : 0)) {
			return false;
		}
	}
	return true;
}

/* All the GPU has been given: its last submission, or with two rings each ring's last. With the lock held. */
static bool
gpuWaitAll(uint64_t milliseconds)
{
	if (dada_gpu_rings()) {
		uint32_t lasts[2] = { dada_gpu_last_on(0), dada_gpu_last_on(1) };

		return gpuWaitList(lasts, 2, milliseconds);
	}
	return gpuWait(redwood_gpu_last(), milliseconds);
}

bool
MiniIOSurfaceDrawn(MiniIOSurface * surface, uint64_t milliseconds)
{
	uint32_t fence = __atomic_load_n(&surface->drawn, __ATOMIC_ACQUIRE);
	uint32_t raw[2] = { 0, 0 };
	uint32_t uniq[2] = { 0, 0 };
	uint32_t ucnt = 0;
	bool ready = false;

	if (fence == 0 || gGPULock == NULL) {
		return true;
	}
	/* Snapshot ring fences briefly under gGPULock, then wait lock-free outside gGPULock so
	 * 120 Hz DPU presentation never contends with concurrent Ring-0 compositor submits. */
	IOLockLock(gGPULock);
	ready = redwood_gpu_ready();
	if (ready) {
		if (dada_gpu_rings()) {
			raw[0] = surface->drawnOn[0];
			raw[1] = surface->drawnOn[1];
		} else {
			raw[0] = surface->drawn;
		}
	}
	IOLockUnlock(gGPULock);
	if (!ready) {
		return true;
	}
	ucnt = redwood_dedup_fences(raw, 2u, uniq);
	if (ucnt == 0) {
		return true;
	}
	uint64_t timeout_us = milliseconds > GPU_PATIENCE_MS ? ((uint64_t) GPU_PATIENCE_MS * 1000u) : (milliseconds * 1000u);
	return gpuWaitListLockFree(uniq, ucnt, timeout_us);
}

/*
 * Boot-arg touch_lat=1: a line for every wait of a program's for the GPU that took a millisecond or
 * more ("tl: f KIND US at US"), for telling apart what holds a frame up (tools/frames.py).
 */
static TUNABLE(uint32_t, gWaitLines, "touch_lat", 0);

static void
slowWait(const char * kind, uint64_t began)
{
	uint64_t now = mach_absolute_time(), ns, at;

	if (!gWaitLines) {
		return;
	}
	absolutetime_to_nanoseconds(now - began, &ns);
	if (ns >= NSEC_PER_MSEC) {
		absolutetime_to_nanoseconds(now, &at);
		redwood_tl("tl: f %s %llu at %llu\n", kind, ns / 1000, at / 1000);
	}
}

/* Pure unsigned microsecond delta from now_ns_total to (when_sec, when_nsec); 0 if past/invalid.
 * Ceiling-rounds sub-microsecond positive remainders to 1 us and clamps to GPU_PATIENCE_MS * 1000. */
static inline uint64_t
redwood_microseconds_until_ns(int64_t when_sec, int64_t when_nsec, uint64_t now_ns_total)
{
	const uint64_t max_us = (uint64_t) GPU_PATIENCE_MS * 1000u;

	if (when_sec < 0 || when_nsec < 0) {
		return 0;
	}
	uint64_t now_s = now_ns_total / NSEC_PER_SEC;
	uint64_t now_ns = now_ns_total % NSEC_PER_SEC;
	uint64_t ws = (uint64_t) when_sec;
	uint64_t wns = (uint64_t) when_nsec;

	if (wns >= NSEC_PER_SEC) {
		uint64_t carry = wns / NSEC_PER_SEC;
		if (ws > UINT64_MAX - carry) {
			return max_us;
		}
		ws += carry;
		wns %= NSEC_PER_SEC;
	}
	if (ws < now_s || (ws == now_s && wns <= now_ns)) {
		return 0;
	}
	uint64_t ds = ws - now_s;
	if (ds > (uint64_t) (GPU_PATIENCE_MS / 1000u) + 1u) {
		return max_us;
	}
	uint64_t left_ns = ds * (uint64_t) NSEC_PER_SEC + wns - now_ns;
	uint64_t us = (left_ns + NSEC_PER_USEC - 1u) / NSEC_PER_USEC;
	return us > max_us ? max_us : us;
}

/* How long from now a time of msm's is, in microseconds; 0: now or past. */
static uint64_t
microsecondsUntil(const struct msm_timespec * when)
{
	uint64_t now;

	absolutetime_to_nanoseconds(mach_continuous_time(), &now);
	return redwood_microseconds_until_ns(when->seconds, when->nanoseconds, now);
}

/* How long from now a time of msm's is, in milliseconds; 0: now or past. */
static uint64_t __unused
millisecondsUntil(const struct msm_timespec * when)
{
	uint64_t now;
	int64_t left;

	absolutetime_to_nanoseconds(mach_continuous_time(), &now);
	left = when->seconds * (int64_t) NSEC_PER_SEC + when->nanoseconds - (int64_t) now;
	if (left <= 0) {
		return 0;
	}
	return (uint64_t) left / NSEC_PER_MSEC > GPU_PATIENCE_MS ? GPU_PATIENCE_MS : (uint64_t) left / NSEC_PER_MSEC;
}

/* Pure-integer overdue-wait COM6 log filter (host-testable, FP_ARITH=0):
 * suppresses benign sub-10 ms Mesa WaitFence/CPU_PREP polling boundary expirations while preserving
 * first-4 diagnostics for genuine clock skew (>= 10 ms overdue or invalid negative timestamps) or gpu_log!=0. */
static inline bool
redwood_wait_over_should_log(int64_t when_sec, int64_t when_nsec, uint64_t now_ns_total,
    uint32_t already_told, bool verbose_log)
{
	if (already_told >= 4u) {
		return false;
	}
	if (verbose_log) {
		return true;
	}
	if (when_sec < 0 || when_nsec < 0) {
		return true;
	}
	uint64_t now_s = now_ns_total / NSEC_PER_SEC;
	uint64_t now_ns = now_ns_total % NSEC_PER_SEC;
	uint64_t ws = (uint64_t) when_sec;
	uint64_t wns = (uint64_t) when_nsec;

	if (wns >= NSEC_PER_SEC) {
		uint64_t carry = wns / NSEC_PER_SEC;
		if (ws > UINT64_MAX - carry) {
			return false;
		}
		ws += carry;
		wns %= NSEC_PER_SEC;
	}
	if (ws > now_s || (ws == now_s && wns >= now_ns)) {
		return false;
	}
	uint64_t ds = now_s - ws;
	if (ds > 1u) {
		return true;
	}
	uint64_t overdue_ns = ds * (uint64_t) NSEC_PER_SEC + now_ns - wns;
	return overdue_ns >= 10ull * NSEC_PER_MSEC;
}

/* Pure-integer 5s submit summary COM6 rate-limiter (host-testable, FP_ARITH=0):
 * emits active window #1 (live telemetry), abnormal >=8 ms mean GPU work spikes, first Ring-0/Ring-1
 * cross-ring sync window, or every 12th active window (60 s heartbeat); gpu_log!=0 restores every 5 s. */
static inline bool
redwood_should_log_submit_window(uint64_t active_window_num, uint64_t mean_gpu_us,
    uint64_t ring_sync_waits, bool first_ring_sync, bool verbose_log)
{
	if (verbose_log || active_window_num <= 1ull || mean_gpu_us >= 8000ull) {
		return true;
	}
	if (first_ring_sync && ring_sync_waits != 0ull) {
		return true;
	}
	return (active_window_num % 12ull) == 0ull;
}

/*
 * A wait that was to end at a time that had passed when it was asked for, and the GPU was not
 * done: whoever asked goes on as if it were (a picture is shown half drawn). That is what comes
 * of a caller whose clock is not this one, so genuine clock-skew waits (>= 10 ms overdue) are told.
 */
static void
waitOver(const struct msm_timespec * when, uint32_t fence)
{
	static uint32_t told;
	uint64_t now;

	__atomic_fetch_add(&gGPUStat.over, 1u, __ATOMIC_RELAXED);
	uint32_t seen = __atomic_load_n(&told, __ATOMIC_RELAXED);
	if (seen >= 4u) {
		return;
	}
	absolutetime_to_nanoseconds(mach_continuous_time(), &now);
	if (!redwood_wait_over_should_log(when->seconds, when->nanoseconds, now, seen, gpu_log != 0)) {
		return;
	}
	if (__atomic_fetch_add(&told, 1u, __ATOMIC_RELAXED) < 4u) {
		IOLog("RedwoodGPU: a wait for submission %u, which is not done, until %lld.%09lld s, asked for at %llu.%09llu s: "
		    "over before it began\n", fence, when->seconds, when->nanoseconds, now / NSEC_PER_SEC, now % NSEC_PER_SEC);
	}
}

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

class RedwoodGPU : public IOService
{
	OSDeclareDefaultStructors(RedwoodGPU);

public:
	virtual bool start(IOService * provider) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(RedwoodGPU, IOService);

bool
RedwoodGPU::start(IOService * provider)
{
	if (!IOService::start(provider)) {
		return false;
	}
	setProperty(kIOUserClientClassKey, "RedwoodGPUUserClient");
	setName("RedwoodGPU");
	registerService();
	return true;
}

/*
 * dada: the pipeline-cache export (NativeMetal's CacheExport.h, UniXNU's int-147): the render server's plugin sends its shader-cache
 * directory, as one stream in pieces, through the user-client "tunnel" -- a structure starting {0x4e544e4c, method}, any selector --
 * with method 0x7100 and {generation, total, offset, length} before each piece. The pieces go into one piece of physical memory
 * (boot-arg gpu_export_mb=N, none without it), which once whole is handed to the loader as the screen recording is (loader_recording;
 * not when rec_secs records the screen): the host fetches it after the run ("oem recording", tools/dada-run.sh) and bakes it into the
 * next image (~/hakios-gpu2/tools/m2vpack.py), whose plugin imports it before the device opens -- every boot otherwise compiled the
 * whole UI's pipelines again on the render thread (g2k25: 138 in backboardd, 5.5 s).
 */
extern "C" uint64_t loader_recording[3];        /* { physical address, bytes, kernel address }: osfmk/arm64/loader_return.c */
extern "C" void dada_gpu_worked_by(char *out, size_t size);     /* bsd/dev/hakios_dada_gpu.c: the GPU's time by process */
static struct {
	IOBufferMemoryDescriptor *      memory;
	uint8_t *                       base;
	uint64_t                        size, physical, received;
	uint32_t                        generation, total;
	bool                            whole;
} gExport;

#define kTunnelMagic            0x4e544e4cu
#define kTunnelProbe            0xffffffffu
#define kTunnelExport           0x7100u

static IOReturn
tunnel(const uint32_t * words, size_t size)
{
	uint32_t generation, total, offset, length;

	if (words[1] == kTunnelProbe) {
		static bool said;

		if (!said) {
			said = true;
			IOLog("RedwoodGPU: the tunnel probed by pid %d (the pipeline-cache export: %llu MB of memory)\n", proc_selfpid(),
			    gExport.size >> 20);
		}
		return kIOReturnSuccess;
	}
	if (words[1] != kTunnelExport || size < 24) {
		return kIOReturnUnsupported;
	}
	generation = words[2];
	total = words[3];
	offset = words[4];
	length = words[5];
	if (gExport.base == NULL || 24 + (size_t) length > size || (uint64_t) total > gExport.size ||
	    (uint64_t) offset + length > total) {
		static uint32_t said;

		if (said++ < 4) {
			IOLog("RedwoodGPU: a pipeline-cache export piece refused (%s; %u bytes at %u of %u)\n",
			    gExport.base == NULL ? "no export memory: boot-arg gpu_export_mb" : "out of bounds", length, offset, total);
		}
		return kIOReturnNoSpace;
	}
	IOLockLock(gGPULock);
	if (generation != gExport.generation || total != gExport.total) {
		IOLog("RedwoodGPU: pipeline-cache export %u begins: %u bytes\n", generation, total);
		gExport.generation = generation;
		gExport.total = total;
		gExport.received = 0;
	}
	memcpy(gExport.base + offset, words + 6, length);
	gExport.received += length;
	if (offset + length == total && gExport.received >= total) {
		uint32_t recording = 0;

		gExport.whole = true;
		if (!PE_parse_boot_argn("rec_secs", &recording, sizeof(recording)) || recording == 0) {
			loader_recording[0] = gExport.physical;
			loader_recording[1] = total;
			loader_recording[2] = (uint64_t) (uintptr_t) gExport.base;
		}
		IOLog("RedwoodGPU: pipeline-cache export %u whole: %u bytes, for the loader\n", generation, total);
	}
	IOLockUnlock(gGPULock);
	return kIOReturnSuccess;
}

/*
 * Global asynchronous pre-zeroing reclaim pool (Phase G11-G1 / zpool 2.0):
 * Eliminates 4.3-9.6 ms synchronous single-core 32 MiB buffer allocation/zeroing spikes in gemNew()
 * when a new or newly-woken process allocates large GPU buffers (e.g. cold app launch / MapKit).
 *
 * Concurrency & isolation invariants:
 *  1. Strict two-queue separation: dirty descriptors enter pending[] ONLY after SMMU unmap + TLB
 *     flush and ONLY when getRetainCount() == 1 (zero lingering user IOMemoryMap). Only the low-
 *     priority background worker ("redwood-gpu-zpool") zeroes + dc-civac-flushes a descriptor
 *     outside all locks and commits it into ready[]. gemNew() pops EXCLUSIVELY from ready[].
 *  2. Hard two-bucket quotas (192 MiB / 16 slots): dedicated 32 MiB big bucket (128 MiB / 4 slots,
 *     prioritized by worker) + mid-size 4..<32 MiB bucket (64 MiB / 12 slots, FIFO oldest-mid
 *     eviction when full so mid buffers can never starve 32 MiB allocations).
 *  3. Disjoint lock domains: gZeroPoolLock is NEVER acquired while holding gGPULock, and gGPULock
 *     is NEVER acquired while holding gZeroPoolLock. Buffers staged under gGPULock (including
 *     submit() -> reap(&zbatch)) are submitted only after IOLockUnlock(gGPULock).
 *  4. No heavy work or descriptor release under gZeroPoolLock: bzero, dc civac, IOLog, prewarm
 *     allocation, and IOBufferMemoryDescriptor::release() ALWAYS execute outside gZeroPoolLock.
 *  5. Immediate full drain on reclaimMemory() (VM pressure) and RedwoodGPUStop() (shutdown) with
 *     monotonic drain_gen so in-flight worker / prewarm items abort and release outside lock.
 */
static TUNABLE(uint32_t, gGPUZeroPool, "gpu_zero_pool", 1);
static TUNABLE(uint32_t, gGPUZeroPrewarm, "gpu_zero_prewarm", 2);

/* BEGIN REDWOOD_ZPOOL_CORE */
#define GPU_ZPOOL_BIG_BYTES             (32ull << 20)
#define GPU_ZPOOL_BIG_SLOTS             4u
#define GPU_ZPOOL_BIG_MAX               (128ull << 20)
#define GPU_ZPOOL_MID_SLOTS             12u
#define GPU_ZPOOL_MID_MAX               (64ull << 20)
#define GPU_ZPOOL_MAX_BUCKET_SLOTS      GPU_ZPOOL_MID_SLOTS
#define GPU_ZPOOL_SLOTS                 (GPU_ZPOOL_BIG_SLOTS + GPU_ZPOOL_MID_SLOTS)
#define GPU_ZPOOL_MIN_BYTES             (4ull << 20)
#define GPU_ZPOOL_MAX_ITEM              GPU_ZPOOL_BIG_BYTES
#define GPU_ZPOOL_MAX_BYTES             (GPU_ZPOOL_BIG_MAX + GPU_ZPOOL_MID_MAX)

struct redwood_zpool_item {
	void *          handle;
	uint64_t        size;
};

struct redwood_zpool_bucket {
	struct redwood_zpool_item       pending[GPU_ZPOOL_MAX_BUCKET_SLOTS];
	uint32_t                        pending_count;
	uint64_t                        pending_bytes;
	struct redwood_zpool_item       ready[GPU_ZPOOL_MAX_BUCKET_SLOTS];
	uint32_t                        ready_count;
	uint64_t                        ready_bytes;
	uint64_t                        in_flight_bytes;
	uint32_t                        max_slots;
	uint64_t                        max_bytes;
	uint64_t                        hit;
	uint64_t                        miss;
	uint64_t                        async_zeroed;
};

struct redwood_zpool_core {
	struct redwood_zpool_bucket     big;    /* == 32 MiB: 128 MiB / 4 slots */
	struct redwood_zpool_bucket     mid;    /* 4..<32 MiB: 64 MiB / 12 slots (FIFO evict) */
	uint64_t                        drain_gen;
	bool                            shutdown;
	uint64_t                        enqueued;
	uint64_t                        dropped_full;
	uint64_t                        drained;
	uint64_t                        evicted_mid;
	uint64_t                        prewarmed;
};

static inline void
redwood_zpool_ensure_init(struct redwood_zpool_core * c)
{
	if (c->big.max_slots == 0) {
		c->big.max_slots = GPU_ZPOOL_BIG_SLOTS;
		c->big.max_bytes = GPU_ZPOOL_BIG_MAX;
	}
	if (c->mid.max_slots == 0) {
		c->mid.max_slots = GPU_ZPOOL_MID_SLOTS;
		c->mid.max_bytes = GPU_ZPOOL_MID_MAX;
	}
}

static inline bool
redwood_zpool_size_ok(uint64_t size)
{
	return size >= GPU_ZPOOL_MIN_BYTES && size <= GPU_ZPOOL_MAX_ITEM && (size & 4095ull) == 0;
}

static inline struct redwood_zpool_bucket *
redwood_zpool_bucket_for(struct redwood_zpool_core * c, uint64_t size)
{
	return size == GPU_ZPOOL_BIG_BYTES ? &c->big : &c->mid;
}

static inline uint64_t
redwood_zpool_bucket_bytes(const struct redwood_zpool_bucket * b)
{
	return b->pending_bytes + b->in_flight_bytes + b->ready_bytes;
}

static inline uint64_t
redwood_zpool_total_bytes(const struct redwood_zpool_core * c)
{
	return redwood_zpool_bucket_bytes(&c->big) + redwood_zpool_bucket_bytes(&c->mid);
}

static inline bool
redwood_zpool_bucket_evict_oldest(struct redwood_zpool_bucket * b, struct redwood_zpool_item * evicted,
    uint32_t ev_cap, uint32_t * ev_count)
{
	if (evicted == NULL || ev_count == NULL || *ev_count >= ev_cap) {
		return false;
	}
	if (b->ready_count > 0) {
		struct redwood_zpool_item old = b->ready[0];
		for (uint32_t i = 1; i < b->ready_count; i++) {
			b->ready[i - 1] = b->ready[i];
		}
		b->ready_count--;
		b->ready[b->ready_count].handle = NULL;
		b->ready[b->ready_count].size = 0;
		b->ready_bytes = b->ready_bytes >= old.size ? (b->ready_bytes - old.size) : 0;
		evicted[(*ev_count)++] = old;
		return true;
	}
	if (b->pending_count > 0) {
		struct redwood_zpool_item old = b->pending[0];
		for (uint32_t i = 1; i < b->pending_count; i++) {
			b->pending[i - 1] = b->pending[i];
		}
		b->pending_count--;
		b->pending[b->pending_count].handle = NULL;
		b->pending[b->pending_count].size = 0;
		b->pending_bytes = b->pending_bytes >= old.size ? (b->pending_bytes - old.size) : 0;
		evicted[(*ev_count)++] = old;
		return true;
	}
	return false;
}

static inline bool
redwood_zpool_enqueue_pending(struct redwood_zpool_core * c, void * handle, uint64_t size, bool enabled,
    struct redwood_zpool_item * evicted, uint32_t ev_cap, uint32_t * ev_count)
{
	redwood_zpool_ensure_init(c);
	if (!enabled || c->shutdown || handle == NULL || !redwood_zpool_size_ok(size)) {
		return false;
	}
	struct redwood_zpool_bucket * b = redwood_zpool_bucket_for(c, size);
	if (b == &c->mid) {
		while ((b->pending_count >= b->max_slots ||
		        (b->pending_count + b->ready_count) >= b->max_slots ||
		        redwood_zpool_bucket_bytes(b) + size > b->max_bytes)) {
			if (!redwood_zpool_bucket_evict_oldest(b, evicted, ev_cap, ev_count)) {
				break;
			}
			c->evicted_mid++;
		}
	}
	if (b->pending_count >= b->max_slots ||
	    (b->pending_count + b->ready_count) >= b->max_slots ||
	    redwood_zpool_bucket_bytes(b) + size > b->max_bytes) {
		c->dropped_full++;
		return false;
	}
	b->pending[b->pending_count].handle = handle;
	b->pending[b->pending_count].size = size;
	b->pending_count++;
	b->pending_bytes += size;
	c->enqueued++;
	return true;
}

/* Reserve a 32 MiB slot in big.in_flight_bytes for background boot pre-warming. */
static inline bool
redwood_zpool_begin_prewarm(struct redwood_zpool_core * c, uint64_t size, bool enabled, uint64_t * out_gen)
{
	redwood_zpool_ensure_init(c);
	if (!enabled || c->shutdown || c->drain_gen != 0 || size != GPU_ZPOOL_BIG_BYTES) {
		return false;
	}
	struct redwood_zpool_bucket * b = &c->big;
	if ((b->pending_count + b->ready_count) >= b->max_slots ||
	    redwood_zpool_bucket_bytes(b) + size > b->max_bytes) {
		return false;
	}
	b->in_flight_bytes += size;
	*out_gen = c->drain_gen;
	return true;
}

/* Worker always prioritizes 32 MiB big bucket ahead of mid-size bucket. */
static inline bool
redwood_zpool_pop_pending(struct redwood_zpool_core * c, struct redwood_zpool_item * out, uint64_t * out_gen)
{
	redwood_zpool_ensure_init(c);
	if (c->shutdown) {
		return false;
	}
	struct redwood_zpool_bucket * b = NULL;
	if (c->big.pending_count > 0) {
		b = &c->big;
	} else if (c->mid.pending_count > 0) {
		b = &c->mid;
	} else {
		return false;
	}
	*out = b->pending[0];
	for (uint32_t i = 1; i < b->pending_count; i++) {
		b->pending[i - 1] = b->pending[i];
	}
	b->pending_count--;
	b->pending[b->pending_count].handle = NULL;
	b->pending[b->pending_count].size = 0;
	b->pending_bytes = b->pending_bytes >= out->size ? (b->pending_bytes - out->size) : 0;
	b->in_flight_bytes += out->size;
	*out_gen = c->drain_gen;
	return true;
}

static inline bool
redwood_zpool_commit_clean(struct redwood_zpool_core * c, void * handle, uint64_t size, uint64_t pop_gen,
    bool zeroed_ok, bool enabled, struct redwood_zpool_item * evicted, uint32_t ev_cap, uint32_t * ev_count)
{
	redwood_zpool_ensure_init(c);
	struct redwood_zpool_bucket * b = redwood_zpool_bucket_for(c, size);
	b->in_flight_bytes = b->in_flight_bytes >= size ? (b->in_flight_bytes - size) : 0;
	if (!zeroed_ok || !enabled || c->shutdown || c->drain_gen != pop_gen || handle == NULL ||
	    !redwood_zpool_size_ok(size)) {
		return false;
	}
	if (b == &c->mid) {
		while ((b->ready_count >= b->max_slots ||
		        redwood_zpool_bucket_bytes(b) + size > b->max_bytes)) {
			if (!redwood_zpool_bucket_evict_oldest(b, evicted, ev_cap, ev_count)) {
				break;
			}
			c->evicted_mid++;
		}
	}
	if (b->ready_count >= b->max_slots ||
	    redwood_zpool_bucket_bytes(b) + size > b->max_bytes) {
		c->dropped_full++;
		return false;
	}
	b->ready[b->ready_count].handle = handle;
	b->ready[b->ready_count].size = size;
	b->ready_count++;
	b->ready_bytes += size;
	b->async_zeroed++;
	return true;
}

static inline void *
redwood_zpool_take_clean(struct redwood_zpool_core * c, uint64_t size, bool enabled)
{
	redwood_zpool_ensure_init(c);
	if (!enabled || c->shutdown || !redwood_zpool_size_ok(size)) {
		return NULL;
	}
	struct redwood_zpool_bucket * b = redwood_zpool_bucket_for(c, size);
	for (uint32_t i = b->ready_count; i > 0; i--) {
		uint32_t idx = i - 1;
		if (b->ready[idx].size == size) {
			void * handle = b->ready[idx].handle;
			for (uint32_t j = idx + 1; j < b->ready_count; j++) {
				b->ready[j - 1] = b->ready[j];
			}
			b->ready_count--;
			b->ready[b->ready_count].handle = NULL;
			b->ready[b->ready_count].size = 0;
			b->ready_bytes = b->ready_bytes >= size ? (b->ready_bytes - size) : 0;
			b->hit++;
			return handle;
		}
	}
	b->miss++;
	return NULL;
}

static inline uint32_t
redwood_zpool_drain_bucket(struct redwood_zpool_bucket * b, struct redwood_zpool_item * out, uint32_t out_cap,
    uint32_t n, uint64_t * freed)
{
	for (uint32_t i = 0; i < b->ready_count && n < out_cap; i++) {
		out[n++] = b->ready[i];
		*freed += b->ready[i].size;
		b->ready[i].handle = NULL;
		b->ready[i].size = 0;
	}
	b->ready_count = 0;
	b->ready_bytes = 0;
	for (uint32_t i = 0; i < b->pending_count && n < out_cap; i++) {
		out[n++] = b->pending[i];
		*freed += b->pending[i].size;
		b->pending[i].handle = NULL;
		b->pending[i].size = 0;
	}
	b->pending_count = 0;
	b->pending_bytes = 0;
	return n;
}

static inline uint32_t
redwood_zpool_drain(struct redwood_zpool_core * c, struct redwood_zpool_item * out, uint32_t out_cap,
    bool mark_shutdown, uint64_t * out_bytes)
{
	uint32_t n = 0;
	uint64_t freed = 0;

	redwood_zpool_ensure_init(c);
	c->drain_gen++;
	if (mark_shutdown) {
		c->shutdown = true;
	}
	n = redwood_zpool_drain_bucket(&c->big, out, out_cap, n, &freed);
	n = redwood_zpool_drain_bucket(&c->mid, out, out_cap, n, &freed);
	c->drained += n;
	if (out_bytes != NULL) {
		*out_bytes = freed;
	}
	return n;
}
/* END REDWOOD_ZPOOL_CORE */

#define GPU_ZPOOL_BATCH_MAX     16u

struct gpu_zpool_batch_item {
	IOBufferMemoryDescriptor *      memory;
	uint64_t                        size;
};

struct gpu_zpool_batch {
	struct gpu_zpool_batch_item     items[GPU_ZPOOL_BATCH_MAX];
	uint32_t                        count;
};

static IOLock * gZeroPoolLock;
static struct redwood_zpool_core gZeroPoolCore;
static bool gZeroPoolWorkerRunning;

/* Stage an unmapped, GPU-idle buffer under gGPULock without touching gZeroPoolLock. */
static inline bool
gpuZeroPoolStage(struct gpu_zpool_batch * batch, IOMemoryDescriptor * memory, uint64_t size, uint32_t flags)
{
	if (batch == NULL || memory == NULL || gZeroPoolLock == NULL || gGPUZeroPool == 0 ||
	    !redwood_zpool_allows_flags_w54(flags, gGPUCached)) {
		return false;
	}
	if (!redwood_zpool_size_ok(size) || batch->count >= GPU_ZPOOL_BATCH_MAX) {
		return false;
	}
	IOBufferMemoryDescriptor * buf = OSDynamicCast(IOBufferMemoryDescriptor, memory);
	if (buf == NULL || (uint64_t) buf->getLength() != size) {
		return false;
	}
	/* Refuse if any userland IOMemoryMap or external retain still references this descriptor. */
	if (buf->getRetainCount() != 1) {
		return false;
	}
	batch->items[batch->count].memory = buf;
	batch->items[batch->count].size = size;
	batch->count++;
	return true;
}

/* Pure-integer zpool dark-slumber / VM-cooldown cap trimmer (host-testable, FP_ARITH=0, outside REDWOOD_ZPOOL_CORE):
 * evicts excess wired pages down to cap_bytes (preferring 32 MiB big blocks and pending_zero before ready_clean),
 * returning handles in out[0..n) for lock-free release outside gZeroPoolLock. */
static inline uint32_t
redwood_zpool_trim_to_cap(struct redwood_zpool_core * c, uint64_t cap_bytes,
    struct redwood_zpool_item * out, uint32_t out_cap, uint64_t * freed_bytes_out)
{
	uint32_t n = 0;
	uint64_t freed = 0;

	redwood_zpool_ensure_init(c);
	if (out == NULL || out_cap == 0u) {
		if (freed_bytes_out != NULL) {
			*freed_bytes_out = 0;
		}
		return 0u;
	}
	uint64_t total = c->big.ready_bytes + c->big.pending_bytes +
	    c->mid.ready_bytes + c->mid.pending_bytes;
	if (total <= cap_bytes) {
		if (freed_bytes_out != NULL) {
			*freed_bytes_out = 0;
		}
		return 0u;
	}
	if (cap_bytes == 0ull) {
		return redwood_zpool_drain(c, out, out_cap, false, freed_bytes_out);
	}
	struct redwood_zpool_bucket * order[2] = { &c->big, &c->mid };
	while (total > cap_bytes && n < out_cap) {
		bool progress = false;
		for (uint32_t bi = 0; bi < 2u && total > cap_bytes && n < out_cap; bi++) {
			struct redwood_zpool_bucket * b = order[bi];
			if (b->pending_count > 0u) {
				struct redwood_zpool_item it = b->pending[0];
				for (uint32_t j = 1u; j < b->pending_count; j++) {
					b->pending[j - 1u] = b->pending[j];
				}
				b->pending_count--;
				b->pending[b->pending_count].handle = NULL;
				b->pending[b->pending_count].size = 0;
				b->pending_bytes = b->pending_bytes >= it.size ? (b->pending_bytes - it.size) : 0;
				out[n++] = it;
				freed += it.size;
				total = total >= it.size ? (total - it.size) : 0;
				c->drained++;
				progress = true;
				break;
			}
			if (b->ready_count > 0u) {
				struct redwood_zpool_item it = b->ready[0];
				for (uint32_t j = 1u; j < b->ready_count; j++) {
					b->ready[j - 1u] = b->ready[j];
				}
				b->ready_count--;
				b->ready[b->ready_count].handle = NULL;
				b->ready[b->ready_count].size = 0;
				b->ready_bytes = b->ready_bytes >= it.size ? (b->ready_bytes - it.size) : 0;
				out[n++] = it;
				freed += it.size;
				total = total >= it.size ? (total - it.size) : 0;
				c->drained++;
				progress = true;
				break;
			}
		}
		if (!progress) {
			break;
		}
	}
	if (freed_bytes_out != NULL) {
		*freed_bytes_out = freed;
	}
	return n;
}

/* Trim zero-pool wired pages down to capBytes strictly OUTSIDE gGPULock with lock-free release. */
static uint64_t __attribute__((noinline))
gpuZeroPoolTrimToCap(uint64_t capBytes)
{
	uint64_t totalFreed = 0;

	if (gZeroPoolLock == NULL || capBytes >= GPU_ZPOOL_MAX_BYTES) {
		return 0;
	}
	for (uint32_t pass = 0; pass < 4u; pass++) {
		struct redwood_zpool_item trimmed[16];
		uint64_t freed = 0;
		uint32_t count = 0;

		IOLockLock(gZeroPoolLock);
		count = redwood_zpool_trim_to_cap(&gZeroPoolCore, capBytes, trimmed, 16u, &freed);
		IOLockUnlock(gZeroPoolLock);
		for (uint32_t i = 0; i < count; i++) {
			if (trimmed[i].handle != NULL) {
				((IOBufferMemoryDescriptor *) trimmed[i].handle)->release();
			}
		}
		totalFreed += freed;
		if (count < 16u) {
			break;
		}
	}
	return totalFreed;
}

/* Submit staged buffers to pending_zero OUTSIDE gGPULock (and after SMMU TLB flush). */
static void
gpuZeroPoolSubmitBatch(struct gpu_zpool_batch * batch)
{
	if (batch == NULL || batch->count == 0) {
		return;
	}
	uint64_t targetCapMb = GPU_ZPOOL_MAX_BYTES >> 20;
	if (hakios_dada_gpu_ready()) {
		(void)hakios_dada_gpu_dark_reclaim_level(&targetCapMb);
	}
	bool allowEnqueue = (targetCapMb != 0ull);
	uint64_t availMb = redwood_gpu_pages_to_mb_w67((uint64_t) memorystatus_available_pages, PAGE_SIZE);
	if (redwood_gpu_mem_should_reclaim_w67(__atomic_load_n(&gGPUMemGuard, __ATOMIC_RELAXED),
	    availMb, REDWOOD_GPU_MEM_SOFT_RECLAIM_MB_W67)) {
		allowEnqueue = false;
	}
	struct redwood_zpool_item evicted[2 * GPU_ZPOOL_MID_SLOTS];
	uint32_t evCount = 0;
	bool wake = false;
	bool eligible[GPU_ZPOOL_BATCH_MAX];
	bool canPool = (gZeroPoolLock != NULL && allowEnqueue && gGPUZeroPool != 0 && !gGPUCached && gZeroPoolWorkerRunning);
	int ltag = 0;
	uint32_t lflags = 0;
	bool doLedger = canPool &&
	    redwood_gpu_ledger_params_w67(__atomic_load_n(&gGPULedgerAcct, __ATOMIC_RELAXED), true, &ltag, &lflags);
	for (uint32_t i = 0; i < batch->count && i < GPU_ZPOOL_BATCH_MAX; i++) {
		eligible[i] = false;
		if (!canPool || batch->items[i].memory == NULL) {
			continue;
		}
		if (doLedger) {
			/* Disown from client task to kernel_task (no_footprint) strictly outside all GPU locks. */
			IOReturn lkr = batch->items[i].memory->setOwnership(kernel_task, ltag, lflags);
			if (lkr == kIOReturnSuccess) {
				__atomic_fetch_add(&gGPUMemStatW67.disown_ok, 1ull, __ATOMIC_RELAXED);
				eligible[i] = true;
			} else {
				__atomic_store_n(&gGPUMemStatW67.last_err, (uint32_t) lkr, __ATOMIC_RELAXED);
				__atomic_fetch_add(&gGPUMemStatW67.disown_err, 1ull, __ATOMIC_RELAXED);
			}
		} else {
			eligible[i] = true;
		}
	}
	if (canPool) {
		IOLockLock(gZeroPoolLock);
		for (uint32_t i = 0; i < batch->count && i < GPU_ZPOOL_BATCH_MAX; i++) {
			if (eligible[i] && batch->items[i].memory != NULL &&
			    redwood_zpool_enqueue_pending(&gZeroPoolCore, batch->items[i].memory,
			        batch->items[i].size, gGPUZeroPool != 0 && !gGPUCached && gZeroPoolWorkerRunning,
			        evicted, 2 * GPU_ZPOOL_MID_SLOTS, &evCount)) {
				batch->items[i].memory = NULL;
				wake = true;
			}
		}
		if (wake) {
			IOLockWakeup(gZeroPoolLock, &gZeroPoolCore, true);
		}
		IOLockUnlock(gZeroPoolLock);
	}
	/* Release any rejected or FIFO-evicted items completely outside all locks. */
	for (uint32_t i = 0; i < batch->count; i++) {
		if (batch->items[i].memory != NULL) {
			batch->items[i].memory->release();
			batch->items[i].memory = NULL;
		}
	}
	for (uint32_t i = 0; i < evCount; i++) {
		if (evicted[i].handle != NULL) {
			((IOBufferMemoryDescriptor *) evicted[i].handle)->release();
		}
	}
	batch->count = 0;
	if (targetCapMb < (GPU_ZPOOL_MAX_BYTES >> 20)) {
		(void)gpuZeroPoolTrimToCap(targetCapMb << 20);
	}
}

/* Pop a pre-zeroed, dc-civac-flushed descriptor from ready_clean OUTSIDE gGPULock. */
static IOBufferMemoryDescriptor *
gpuZeroPoolTake(uint64_t size)
{
	if (gZeroPoolLock == NULL || gGPUZeroPool == 0 || gGPUCached || !redwood_zpool_size_ok(size)) {
		return NULL;
	}
	IOLockLock(gZeroPoolLock);
	void * handle = redwood_zpool_take_clean(&gZeroPoolCore, size, gGPUZeroPool != 0 && !gGPUCached);
	IOLockUnlock(gZeroPoolLock);
	return (IOBufferMemoryDescriptor *) handle;
}

/* Drain ready_clean + pending_zero OUTSIDE gGPULock; release descriptors outside all locks. */
static uint64_t
gpuZeroPoolDrainEx(bool markShutdown, bool tryLock)
{
	struct redwood_zpool_item drained[2 * GPU_ZPOOL_SLOTS];
	uint32_t count = 0;
	uint64_t freed = 0;

	if (gZeroPoolLock == NULL) {
		return 0;
	}
	if (tryLock) {
		if (!IOLockTryLock(gZeroPoolLock)) {
			return 0;
		}
	} else {
		IOLockLock(gZeroPoolLock);
	}
	count = redwood_zpool_drain(&gZeroPoolCore, drained, 2 * GPU_ZPOOL_SLOTS, markShutdown, &freed);
	if (markShutdown) {
		IOLockWakeup(gZeroPoolLock, &gZeroPoolCore, false);
	}
	IOLockUnlock(gZeroPoolLock);
	for (uint32_t i = 0; i < count; i++) {
		if (drained[i].handle != NULL) {
			((IOBufferMemoryDescriptor *) drained[i].handle)->release();
		}
	}
	return freed;
}

static uint64_t
gpuZeroPoolDrain(bool markShutdown)
{
	return gpuZeroPoolDrainEx(markShutdown, false);
}

static uint64_t
gpuZeroPoolDrainTry(void)
{
	return gpuZeroPoolDrainEx(false, true);
}

static void
redwood_gpu_zpool_worker(void * arg __unused, wait_result_t wr __unused)
{
	/* Optional low-priority boot pre-warm of 32 MiB blocks (aborts on reclaim or shutdown). */
	uint32_t prewarmTarget = gGPUZeroPrewarm > GPU_ZPOOL_BIG_SLOTS ? GPU_ZPOOL_BIG_SLOTS : gGPUZeroPrewarm;
	for (uint32_t pw = 0; pw < prewarmTarget; pw++) {
		uint64_t availMb = redwood_gpu_pages_to_mb_w67((uint64_t) memorystatus_available_pages, PAGE_SIZE);
		if (redwood_gpu_mem_should_reclaim_w67(__atomic_load_n(&gGPUMemGuard, __ATOMIC_RELAXED),
		    availMb, REDWOOD_GPU_MEM_SOFT_RECLAIM_MB_W67)) {
			break;
		}
		uint64_t popGen = 0;
		IOLockLock(gZeroPoolLock);
		bool canPrewarm = redwood_zpool_begin_prewarm(&gZeroPoolCore, GPU_ZPOOL_BIG_BYTES,
		    gGPUZeroPool != 0 && !gGPUCached, &popGen);
		IOLockUnlock(gZeroPoolLock);
		if (!canPrewarm) {
			break;
		}
		uint32_t acctEn = __atomic_load_n(&gGPULedgerAcct, __ATOMIC_RELAXED);
		IOOptionBits prewarmOpts = kIODirectionInOut | kIOMemoryPageable | kIOMapWriteCombineCache |
		    (acctEn != 0u ? kIOMemoryPurgeable : 0u);
		IOBufferMemoryDescriptor * mem = IOBufferMemoryDescriptor::inTaskWithOptions(NULL,
		    prewarmOpts, (vm_size_t) GPU_ZPOOL_BIG_BYTES, PAGE_SIZE);
		bool zeroedOk = false;
		if (mem != NULL) {
			int ltag = 0;
			uint32_t lflags = 0;
			bool tagOk = true;
			if (redwood_gpu_ledger_params_w67(acctEn, true, &ltag, &lflags)) {
				/* Tag as GRAPHICS + NO_FOOTPRINT strictly BEFORE prepare() while resident_page_count == 0. */
				IOReturn lkr = mem->setOwnership(kernel_task, ltag, lflags);
				if (lkr == kIOReturnSuccess) {
					__atomic_fetch_add(&gGPUMemStatW67.prewarm_ok, 1ull, __ATOMIC_RELAXED);
				} else {
					__atomic_store_n(&gGPUMemStatW67.last_err, (uint32_t) lkr, __ATOMIC_RELAXED);
					__atomic_fetch_add(&gGPUMemStatW67.prewarm_err, 1ull, __ATOMIC_RELAXED);
					tagOk = false;
				}
			}
			if (tagOk && mem->prepare() == kIOReturnSuccess) {
				IOMemoryMap * passing = mem->map(kIOMapAnywhere | kIOMapDefaultCache);
				if (passing != NULL) {
					bzero((void *) passing->getVirtualAddress(), (size_t) GPU_ZPOOL_BIG_BYTES);
					redwood_gpu_to_memory((void *) passing->getVirtualAddress(), GPU_ZPOOL_BIG_BYTES);
					redwood_gpu_to_memory(NULL, 0);
					passing->release();
					zeroedOk = true;
				}
			}
		}
		struct redwood_zpool_item evicted[GPU_ZPOOL_MAX_BUCKET_SLOTS];
		uint32_t evCount = 0;
		IOLockLock(gZeroPoolLock);
		bool kept = redwood_zpool_commit_clean(&gZeroPoolCore, mem, GPU_ZPOOL_BIG_BYTES, popGen,
		    zeroedOk, gGPUZeroPool != 0 && !gGPUCached, evicted, GPU_ZPOOL_MAX_BUCKET_SLOTS, &evCount);
		if (kept) {
			gZeroPoolCore.prewarmed++;
		}
		IOLockUnlock(gZeroPoolLock);
		if (!kept && mem != NULL) {
			mem->release();
		}
		for (uint32_t e = 0; e < evCount; e++) {
			if (evicted[e].handle != NULL) {
				((IOBufferMemoryDescriptor *) evicted[e].handle)->release();
			}
		}
		if (!zeroedOk || !kept) {
			break;
		}
	}

	IOLockLock(gZeroPoolLock);
	while (!gZeroPoolCore.shutdown) {
		struct redwood_zpool_item item;
		uint64_t popGen = 0;

		if (!redwood_zpool_pop_pending(&gZeroPoolCore, &item, &popGen)) {
			IOLockSleep(gZeroPoolLock, &gZeroPoolCore, THREAD_UNINT);
			continue;
		}
		IOLockUnlock(gZeroPoolLock);

		IOBufferMemoryDescriptor * mem = (IOBufferMemoryDescriptor *) item.handle;
		bool zeroedOk = false;
		IOMemoryMap * passing = mem->map(kIOMapAnywhere | kIOMapDefaultCache);
		if (passing != NULL) {
			bzero((void *) passing->getVirtualAddress(), (size_t) item.size);
			redwood_gpu_to_memory((void *) passing->getVirtualAddress(), item.size);
			redwood_gpu_to_memory(NULL, 0);
			passing->release();
			zeroedOk = true;
		}

		struct redwood_zpool_item evicted[GPU_ZPOOL_MAX_BUCKET_SLOTS];
		uint32_t evCount = 0;
		uint64_t targetCapMb = GPU_ZPOOL_MAX_BYTES >> 20;
		if (hakios_dada_gpu_ready()) {
			(void)hakios_dada_gpu_dark_reclaim_level(&targetCapMb);
		}
		IOLockLock(gZeroPoolLock);
		bool kept = redwood_zpool_commit_clean(&gZeroPoolCore, item.handle, item.size, popGen,
		    zeroedOk, gGPUZeroPool != 0 && !gGPUCached && targetCapMb != 0ull, evicted, GPU_ZPOOL_MAX_BUCKET_SLOTS, &evCount);
		if (!kept || evCount > 0) {
			IOLockUnlock(gZeroPoolLock);
			if (!kept) {
				mem->release();
			}
			for (uint32_t e = 0; e < evCount; e++) {
				if (evicted[e].handle != NULL) {
					((IOBufferMemoryDescriptor *) evicted[e].handle)->release();
				}
			}
			IOLockLock(gZeroPoolLock);
		}
	}
	gZeroPoolWorkerRunning = false;
	IOLockWakeup(gZeroPoolLock, &gZeroPoolWorkerRunning, false);
	IOLockUnlock(gZeroPoolLock);
	thread_terminate(current_thread());
}

static void
gpuZeroPoolStart(void)
{
	gZeroPoolLock = IOLockAlloc();
	if (gZeroPoolLock == NULL) {
		return;
	}
	bzero(&gZeroPoolCore, sizeof(gZeroPoolCore));
	redwood_zpool_ensure_init(&gZeroPoolCore);
	gZeroPoolWorkerRunning = false;
	if (gGPUZeroPool == 0 || gGPUCached) {
		return;
	}
	IOLockLock(gZeroPoolLock);
	gZeroPoolWorkerRunning = true;
	IOLockUnlock(gZeroPoolLock);
	thread_t worker = THREAD_NULL;
	/* Priority 46 == XNU BASEPRI_BACKGROUND: below BASEPRI_KERNEL (81) & UI compositor threads. */
	if (kernel_thread_start_priority(&redwood_gpu_zpool_worker, NULL, 46, &worker) == KERN_SUCCESS) {
		thread_set_thread_name(worker, "redwood-gpu-zpool");
		thread_deallocate(worker);
		IOLog("RedwoodGPU: async zero-pool 2.0 active (cap=%llu MB: big=%llu MB/%u + mid=%llu MB/%u, prewarm=%u)\n",
		    GPU_ZPOOL_MAX_BYTES >> 20, GPU_ZPOOL_BIG_MAX >> 20, GPU_ZPOOL_BIG_SLOTS,
		    GPU_ZPOOL_MID_MAX >> 20, GPU_ZPOOL_MID_SLOTS,
		    gGPUZeroPrewarm > GPU_ZPOOL_BIG_SLOTS ? GPU_ZPOOL_BIG_SLOTS : gGPUZeroPrewarm);
	} else {
		IOLockLock(gZeroPoolLock);
		gZeroPoolWorkerRunning = false;
		gZeroPoolCore.shutdown = true;
		IOLockUnlock(gZeroPoolLock);
		IOLog("RedwoodGPU: async zero-pool worker failed to start (disabled)\n");
	}
}

static void
gpuZeroPoolStop(void)
{
	if (gZeroPoolLock == NULL) {
		return;
	}
	(void)gpuZeroPoolDrain(true);
	uint64_t deadline = 0;
	clock_interval_to_deadline(2, NSEC_PER_SEC, &deadline);
	IOLockLock(gZeroPoolLock);
	while (gZeroPoolWorkerRunning) {
		if (IOLockSleepDeadline(gZeroPoolLock, &gZeroPoolWorkerRunning, deadline, THREAD_UNINT) == THREAD_TIMED_OUT) {
			break;
		}
	}
	IOLockUnlock(gZeroPoolLock);
}

static int
sysctl_redwood_gpu_zpool_u64 SYSCTL_HANDLER_ARGS
{
	uint64_t val = 0;

	(void)oidp;
	(void)arg1;
	if (req->newptr != USER_ADDR_NULL) {
		return EPERM;
	}
	if (gZeroPoolLock != NULL) {
		IOLockLock(gZeroPoolLock);
		if (arg2 == 0) {
			val = gZeroPoolCore.big.hit + gZeroPoolCore.mid.hit;
		} else if (arg2 == 1) {
			val = gZeroPoolCore.big.miss + gZeroPoolCore.mid.miss;
		} else if (arg2 == 2) {
			val = gZeroPoolCore.big.async_zeroed + gZeroPoolCore.mid.async_zeroed;
		}
		IOLockUnlock(gZeroPoolLock);
	}
	return SYSCTL_OUT(req, &val, sizeof(val));
}

static int
sysctl_redwood_gpu_zpool_stats SYSCTL_HANDLER_ARGS
{
	struct redwood_zpool_core snap;
	char buf[384];

	(void)oidp;
	(void)arg1;
	(void)arg2;
	if (req->newptr != USER_ADDR_NULL) {
		return EPERM;
	}
	bzero(&snap, sizeof(snap));
	if (gZeroPoolLock != NULL) {
		IOLockLock(gZeroPoolLock);
		snap = gZeroPoolCore;
		IOLockUnlock(gZeroPoolLock);
	}
	uint32_t readyCount = snap.big.ready_count + snap.mid.ready_count;
	uint64_t readyBytes = snap.big.ready_bytes + snap.mid.ready_bytes;
	uint32_t pendingCount = snap.big.pending_count + snap.mid.pending_count;
	uint64_t pendingBytes = snap.big.pending_bytes + snap.mid.pending_bytes;
	uint64_t inflightBytes = snap.big.in_flight_bytes + snap.mid.in_flight_bytes;
	uint64_t totalHit = snap.big.hit + snap.mid.hit;
	uint64_t totalMiss = snap.big.miss + snap.mid.miss;
	uint64_t totalZeroed = snap.big.async_zeroed + snap.mid.async_zeroed;
	int len = snprintf(buf, sizeof(buf),
	    "enabled=%u cap_mb=%llu ready=%u(%lluMB) pending=%u(%lluMB) inflight=%lluMB "
	    "hit=%llu miss=%llu zeroed=%llu enq=%llu drop=%llu drain=%llu "
	    "hit32=%llu miss32=%llu ready32=%u prewarm=%llu evict_mid=%llu coher_made=%llu coher_reuse=%llu "
	    "host_coher=%llu host_skip_mb=%llu",
	    (gGPUZeroPool != 0 && !gGPUCached && !snap.shutdown) ? 1u : 0u,
	    (unsigned long long)(GPU_ZPOOL_MAX_BYTES >> 20),
	    readyCount, (unsigned long long)(readyBytes >> 20),
	    pendingCount, (unsigned long long)(pendingBytes >> 20),
	    (unsigned long long)(inflightBytes >> 20),
	    (unsigned long long)totalHit,
	    (unsigned long long)totalMiss,
	    (unsigned long long)totalZeroed,
	    (unsigned long long)snap.enqueued,
	    (unsigned long long)snap.dropped_full,
	    (unsigned long long)snap.drained,
	    (unsigned long long)snap.big.hit,
	    (unsigned long long)snap.big.miss,
	    snap.big.ready_count,
	    (unsigned long long)snap.prewarmed,
	    (unsigned long long)snap.evicted_mid,
	    (unsigned long long)__atomic_load_n(&gGPUStat.coher_made, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gGPUStat.coher_reused, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gGPUStat.host_coher_made, __ATOMIC_RELAXED),
	    (unsigned long long)(__atomic_load_n(&gGPUStat.host_coher_skipped, __ATOMIC_RELAXED) >> 20));
	if (len < 0) {
		return EINVAL;
	}
	size_t outLen = (size_t)len < sizeof(buf) ? (size_t)len + 1 : sizeof(buf);
	return SYSCTL_OUT(req, buf, outLen);
}

static SYSCTL_PROC(_hw, OID_AUTO, redwood_gpu_zpool_hit,
    CTLTYPE_QUAD | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_redwood_gpu_zpool_u64, "Q", "RedwoodGPU async zero-pool hits");
static SYSCTL_PROC(_hw, OID_AUTO, redwood_gpu_zpool_miss,
    CTLTYPE_QUAD | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 1, sysctl_redwood_gpu_zpool_u64, "Q", "RedwoodGPU async zero-pool misses");
static SYSCTL_PROC(_hw, OID_AUTO, redwood_gpu_zpool_zeroed,
    CTLTYPE_QUAD | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 2, sysctl_redwood_gpu_zpool_u64, "Q", "RedwoodGPU async zero-pool buffers pre-zeroed");
static SYSCTL_PROC(_hw, OID_AUTO, redwood_gpu_zpool_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_redwood_gpu_zpool_stats, "A", "RedwoodGPU async zero-pool summary");
static SYSCTL_UINT(_hw, OID_AUTO, nx789j_gpu_host_iocoher,
    CTLFLAG_RW | CTLFLAG_LOCKED,
    &gGPUHostIocoher, 0, "RedwoodGPU hardware IO-coherency for RW_HOST buffers (1=on, 0=legacy dc civac)");
static SYSCTL_UINT(_hw, OID_AUTO, nx789j_gpu_ring_sync_fs_ms,
    CTLFLAG_RW | CTLFLAG_LOCKED,
    &gGPURingSyncFullscreenMs, 0, "RedwoodGPU Ring-0 sync budget (ms) for fullscreen/large Ring-1 IOSurfaces (0=legacy backoff, max 250)");
static SYSCTL_UINT(_hw, OID_AUTO, nx789j_gpu_ring_sync_fs_px,
    CTLFLAG_RW | CTLFLAG_LOCKED,
    &gGPURingSyncFullscreenPx, 0, "RedwoodGPU minimum pixel area (width*height) for fullscreen Ring-1 IOSurface sync");
static SYSCTL_UINT(_hw, OID_AUTO, nx789j_gpu_ring_sync_trace,
    CTLFLAG_RW | CTLFLAG_LOCKED,
    &gGPURingSyncTrace, 0, "RedwoodGPU countdown trace lines for fullscreen Ring-1/Ring-0 IOSurface ordering (0=off)");

void
RedwoodGPUStart(void)
{
	IOService * provider = IOService::getPlatform();
	RedwoodGPU * gpu;
	uint32_t cached = 0;

	gGPUCached = PE_parse_boot_argn("gpu_cached", &cached, sizeof(cached)) && cached != 0;
	(void)PE_parse_boot_argn("gpu_fair_ms", &gGPUFairMs, sizeof(gGPUFairMs));
	hakios_cputop_start();                         /* (boot-arg cputop=S: who the CPUs work for; bsd/dev/hakios_cputop.c) */
	gGPUFairMs = MIN(gGPUFairMs, 500u);             /* (a wait of a second is taken for a GPU that has stopped: gpuWait) */
	gGPULock = IOLockAlloc();
	gpuZeroPoolStart();
	{
		uint32_t megabytes = 0;

		if (PE_parse_boot_argn("gpu_export_mb", &megabytes, sizeof(megabytes)) && megabytes != 0 && megabytes <= 512) {
			gExport.memory = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task,
			    kIODirectionInOut | kIOMemoryPhysicallyContiguous, (mach_vm_size_t) megabytes << 20, ~0ULL);
			if (gExport.memory != NULL) {
				gExport.base = (uint8_t *) gExport.memory->getBytesNoCopy();
				gExport.size = (uint64_t) megabytes << 20;
				gExport.physical = gExport.memory->getPhysicalSegment(0, NULL);
			}
			IOLog("RedwoodGPU: pipeline-cache export memory: %u MB at %#llx%s\n", megabytes, gExport.physical,
			    gExport.memory != NULL ? "" : " (refused)");
		}
	}
	gpu = OSTypeAlloc(RedwoodGPU);
	if (gpu == NULL || provider == NULL || !gpu->init() || !gpu->attach(provider)) {
		OSSafeReleaseNULL(gpu);
		IOLog("RedwoodGPU: cannot create the service\n");
		return;
	}
	if (!gpu->start(provider)) {
		gpu->detach(provider);
		IOLog("RedwoodGPU: the service did not start\n");
	}
	gpu->release();
}

/* The run is ending (redwood_adreno.c): nobody is in the middle of anything when the GPU goes. */
void
RedwoodGPUStop(void)
{
	IOLockLock(gGPULock);
	redwood_gpu_stop();
	IOLockUnlock(gGPULock);
	gpuZeroPoolStop();
}

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

struct gpu_buffer {
	IOMemoryDescriptor *            memory;         /* NULL: this handle is free */
	uint8_t *                       kernel;         /* where it is in the kernel */
	MiniIOSurface *                 surface;        /* whose memory it is, when not its own */
	uint64_t                        address;        /* the GPU's for it */
	uint64_t                        size;
	uint32_t                        flags;
	uint32_t                        seed;           /* the surface's when it was last pushed out of the cache, */
	uint64_t                        pushed;         /* ... and when that was */
	bool                            seen;           /* by the program: mapped, and from then on written by it */
	uint32_t                        fence;          /* the last submission that names it (0: none has) */
	uint64_t                        flushSize;      /* what of it is pushed out of the cache, when not all (0: all) */
	IOMemoryMap *                   map;            /* a kRedwoodHost buffer's pages in the kernel (for the cache pushes) */
};

/*
 * A buffer given back while the GPU is still at it: its memory and its place in the GPU's
 * address space are kept until the submission is done, and nobody waits for that. (A window
 * server that makes a surface for every frame gives the last frame's back while the GPU draws
 * this one: waiting there, for all the GPU had been given, cost it some five milliseconds a
 * frame.)
 */
struct gpu_left {
	IOMemoryDescriptor *            memory;
	IOMemoryMap *                   map;            /* gpu_buffer's */
	MiniIOSurface *                 surface;
	uint8_t *                       kernel;
	uint64_t                        address, size;
	uint32_t                        fence, flags;
};
#define GPU_LEFT                64

/*
 * A buffer of the program's own given back, and done with: kept, memory and place in the GPU's
 * address space, for the next one of the same size and kind. CoreAnimation makes a new texture to
 * draw a blur into for every frame of an animation with one (Search: 1082 x 1226, 6 MB with Mesa's
 * rounding), and gives them back only later, a score at a time; Mesa keeps what is given back for
 * a second and then lets it go. Each made afresh here took 2 to 3.5 ms of the window server's frame
 * (memory got, cleared, made write-combined, and entered page by page into the GPU's address
 * space). A buffer kept is given again as it is, not cleared: it was the same program's (Mesa's own
 * cache gives buffers back the same way). At most GPU_KEPT_BYTES are kept (the one kept longest
 * makes way), none for longer than GPU_KEPT_SECONDS. rc.jobs.fps, Search: 8 such textures made
 * slowly instead of 77, the window server's frames drawn in 6.8 ms instead of 9.3-10 (median).
 */
struct gpu_kept {
	IOMemoryDescriptor *            memory;         /* NULL: this place is free */
	uint8_t *                       kernel;
	uint64_t                        address, size, since;
	uint32_t                        flags;
};
#define GPU_KEPT                96
#define GPU_KEPT_BYTES          (160ull << 20)
#define GPU_KEPT_SECONDS        120             /* G2: 60s -> 120s so warm compositor/app BOs survive idle gaps */
#define GPU_KEEP_FROM           (16u << 10)     /* reuse >= 16 KiB BOs to cut wired alloc + SMMU map churn */
#define GPU_CLIENTS             64              /* live clients tracked for cross-client VA & wired memory reclaim */
#define GPU_RECLAIM_WAIT_MS     50              /* max wait for in-flight retired buffers during VA reclaim */
#define GPU_SUBMIT_POOL_SLOTS   2               /* per-client lock-free submit() scratch slots (zero IONew churn) */
#define GPU_SUBMIT_POOL_BOS     128
#define GPU_SUBMIT_POOL_CMDS    32
static TUNABLE(uint32_t, gGPUKeep, "gpu_keep", 1);      /* boot-arg gpu_keep=0 (a test): none kept; gpu_keep=2: kept ones cleared when given again */

class RedwoodGPUUserClient;
static RedwoodGPUUserClient * gGPUClients[GPU_CLIENTS];

class RedwoodGPUUserClient : public IOUserClient
{
	OSDeclareDefaultStructors(RedwoodGPUUserClient);

	task_t                  fTask;
	pid_t                   fPid;
	bool                    fClosed;
	struct gpu_buffer *     fBuffers;               /* handle n is fBuffers[n - 1] */
	uint32_t                fNextQueue;
	uint32_t                fNextBuffer;            /* where the search for a free handle starts: one given back is not the next given */
	uint32_t                fBufferCount;
	uint64_t                fBufferBytes;
	uint32_t                fSubmits;
	uint32_t                fStrangers;             /* requests that named a buffer the client does not have */
	uint32_t                fLastFence;             /* this client's last submission */
	bool                    fYields;                /* ... which the next waits for (gpu_fair_ms): not the window server */
	struct gpu_left         fLeft[GPU_LEFT];
	uint32_t                fLeftCount;
	struct gpu_kept         fKept[GPU_KEPT];
	uint64_t                fKeptBytes;
	struct msm_gem_submit_bo *  fSubmitBosPool[GPU_SUBMIT_POOL_SLOTS];
	struct msm_gem_submit_cmd * fSubmitCmdsPool[GPU_SUBMIT_POOL_SLOTS];
	uint32_t                fSubmitPoolMask;

	struct gpu_buffer * buffer(uint32_t handle);
	void enlist(bool in);
	uint64_t reclaimSpace(uint64_t size);
	uint64_t reclaimMemory(uint64_t needed);
	struct gpu_buffer * newBuffer(IOMemoryDescriptor * memory, uint64_t from, uint64_t size, uint32_t flags, uint32_t * handle,
	    uint64_t shift = 0, uint64_t length = 0);
	void freeBuffer(struct gpu_buffer * b, struct gpu_zpool_batch * batch = NULL);
	bool keep(IOMemoryDescriptor * memory, uint8_t * kernel, uint64_t address, uint64_t size, uint32_t flags,
	    struct gpu_zpool_batch * batch = NULL);
	IOReturn hostBuffer(struct redwood_host * request);
	void dropKept(struct gpu_kept * k, struct gpu_zpool_batch * batch = NULL);
	void dropKeptDeferred(struct gpu_kept * k, struct gpu_zpool_batch * batch = NULL);
	void reap(struct gpu_zpool_batch * batch = NULL);
	IOReturn gemNew(struct msm_gem_new * request);
	IOReturn surfaceBuffer(struct redwood_surface * request);
	IOReturn clientSurfaceBuffer(MiniIOSurface * s, struct redwood_surface * request, uint64_t began);
	IOReturn gemInfo(struct msm_gem_info * request);
	IOReturn submit(struct msm_gem_submit * request);
	IOReturn show(const struct redwood_show * request);

public:
	static void snapshotMemTotals(uint32_t * clients_out, uint64_t * bo_bytes_out, uint64_t * kept_bytes_out);
	static uint64_t jetsamReclaimAll(void);
	virtual bool initWithTask(task_t owningTask, void * securityID, UInt32 type, OSDictionary * properties) APPLE_KEXT_OVERRIDE;
	virtual bool start(IOService * provider) APPLE_KEXT_OVERRIDE;
	virtual IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
	virtual void free(void) APPLE_KEXT_OVERRIDE;
	virtual IOReturn clientMemoryForType(UInt32 type, IOOptionBits * options, IOMemoryDescriptor ** memory) APPLE_KEXT_OVERRIDE;
	virtual IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments * args,
	    IOExternalMethodDispatch * dispatch, OSObject * target, void * reference) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(RedwoodGPUUserClient, IOUserClient);

bool
RedwoodGPUUserClient::initWithTask(task_t owningTask, void * securityID, UInt32 type, OSDictionary * properties)
{
	if (!IOUserClient::initWithTask(owningTask, securityID, type, properties)) {
		return false;
	}
	fTask = owningTask;
	return true;
}

bool
RedwoodGPUUserClient::start(IOService * provider)
{
	if (!redwood_gpu_ready() || !IOUserClient::start(provider)) {
		return false;
	}
	fBuffers = IONewZero(struct gpu_buffer, GPU_BUFFERS);
	if (fBuffers == NULL) {
		return false;
	}
	fSubmitPoolMask = 0;
	for (uint32_t s = 0; s < GPU_SUBMIT_POOL_SLOTS; s++) {
		fSubmitBosPool[s] = IONew(struct msm_gem_submit_bo, GPU_SUBMIT_POOL_BOS);
		fSubmitCmdsPool[s] = IONew(struct msm_gem_submit_cmd, GPU_SUBMIT_POOL_CMDS);
		if (fSubmitBosPool[s] == NULL || fSubmitCmdsPool[s] == NULL) {
			if (fSubmitBosPool[s] != NULL) {
				IODelete(fSubmitBosPool[s], struct msm_gem_submit_bo, GPU_SUBMIT_POOL_BOS);
				fSubmitBosPool[s] = NULL;
			}
			if (fSubmitCmdsPool[s] != NULL) {
				IODelete(fSubmitCmdsPool[s], struct msm_gem_submit_cmd, GPU_SUBMIT_POOL_CMDS);
				fSubmitCmdsPool[s] = NULL;
			}
		}
	}
	{
		char name[32] = "";

		fPid = proc_selfpid();
		fClosed = false;
		proc_name(fPid, name, sizeof(name));
		fYields = strcmp(name, "backboardd") != 0;
	}
	IOLockLock(gGPULock);
	enlist(true);
	IOLockUnlock(gGPULock);
	return true;
}

/*
 * With the lock held, and the GPU done with everything it has been given (`idle`). If it is
 * not -- it has stopped answering -- the buffer's memory stays the GPU's for good: it may yet be
 * written, and must not be somebody else's by then.
 */
void
RedwoodGPUUserClient::freeBuffer(struct gpu_buffer * b, struct gpu_zpool_batch * batch)
{
	bool busy = redwood_gpu_ready() && b->fence != 0 && !redwood_gpu_done(b->fence);

	if (busy && fLeftCount == GPU_LEFT) {
		busy = !gpuWait(b->fence, 1000);        /* (nowhere to keep it: this one is waited for) */
	}
	if (busy && fLeftCount < GPU_LEFT) {
		struct gpu_left * left = &fLeft[fLeftCount++];

		left->memory = b->memory;
		left->map = b->map;
		left->surface = b->surface;
		left->kernel = b->kernel;
		left->address = b->address;
		left->size = b->size;
		left->fence = b->fence;
		left->flags = b->flags;
	} else {
		if (busy) {
			static uint32_t said;

			if (b->surface == NULL) {
				b->memory->retain();
			} else {
				b->surface->memory->retain();
			}
			if (said++ < 8) {
				IOLog("RedwoodGPU: the GPU is not done with what it was given: a buffer of %llu bytes stays its own\n", b->size);
			}
		} else if (b->surface == NULL && redwood_gpu_ready() && keep(b->memory, b->kernel, b->address, b->size, b->flags, batch)) {
			b->memory = NULL;               /* (now the kept one's) */
		} else if (redwood_gpu_ready()) {
			redwood_gpu_unmap(b->address, b->size);
			redwood_gpu_address_free(b->address, b->size);
		}
		if (b->map != NULL) {
			b->map->release();
		}
		if (b->memory != NULL) {
			if (!busy && b->surface == NULL && b->map == NULL && redwood_gpu_ready() &&
			    gpuZeroPoolStage(batch, b->memory, b->size, b->flags)) {
				b->memory = NULL;
			} else {
				b->memory->release();
			}
		}
		if (b->surface != NULL) {
			MiniIOSurfaceDrop(b->surface);
		}
	}
	b->memory = NULL;
	b->surface = NULL;
	fBufferCount--;
	fBufferBytes -= b->size;
}

/* The buffers that were given back early and that the GPU is done with now: freed. With the lock held. */
void
RedwoodGPUUserClient::reap(struct gpu_zpool_batch * batch)
{
	for (uint32_t i = 0; i < fLeftCount;) {
		struct gpu_left * left = &fLeft[i];

		if (redwood_gpu_ready() && !redwood_gpu_done(left->fence)) {
			i++;
			continue;
		}
		if (left->surface == NULL && redwood_gpu_ready() &&
		    keep(left->memory, left->kernel, left->address, left->size, left->flags, batch)) {
			left->memory = NULL;
		} else if (redwood_gpu_ready()) {
			redwood_gpu_unmap(left->address, left->size);
			redwood_gpu_address_free(left->address, left->size);
		}
		if (left->map != NULL) {
			left->map->release();
		}
		if (left->memory != NULL) {
			if (left->surface == NULL && left->map == NULL && redwood_gpu_ready() &&
			    gpuZeroPoolStage(batch, left->memory, left->size, left->flags)) {
				left->memory = NULL;
			} else {
				left->memory->release();
			}
		}
		if (left->surface != NULL) {
			MiniIOSurfaceDrop(left->surface);
		}
		*left = fLeft[--fLeftCount];
	}
}

IOReturn
RedwoodGPUUserClient::clientClose(void)
{
	if (fBuffers != NULL) {
		struct gpu_zpool_batch zbatch = {};

		IOLockLock(gGPULock);
		fClosed = true;
		enlist(false);
		/* what the client had the GPU do last may still be going on, in these buffers */
		if (redwood_gpu_ready()) {
			gpuWaitAll(1000);
		}
		for (uint32_t i = 0; i < GPU_BUFFERS; i++) {
			if (fBuffers[i].memory != NULL) {
				freeBuffer(&fBuffers[i], &zbatch);
			}
		}
		reap(&zbatch);
		bool unmappedKept = false;
		for (uint32_t i = 0; i < GPU_KEPT; i++) {
			if (fKept[i].memory != NULL) {
				dropKeptDeferred(&fKept[i], &zbatch);
				unmappedKept = true;
			}
		}
		if (unmappedKept && redwood_gpu_ready() && hakios_dada_gpu_ready()) {
			dada_gpu_tlb_flush();
		}
		if (fLeftCount != 0) {
			IOLog("RedwoodGPU: the GPU is not done with %u buffers of a program that is gone: they stay its own\n", fLeftCount);
		}
		IOLockUnlock(gGPULock);
		/* Submit to pending_zero strictly after SMMU TLB flush and outside gGPULock. */
		gpuZeroPoolSubmitBatch(&zbatch);
	}
	if (!isInactive()) {
		terminate();
	}
	return kIOReturnSuccess;
}

void
RedwoodGPUUserClient::free(void)
{
	if (gGPULock != NULL) {
		IOLockLock(gGPULock);
		fClosed = true;
		enlist(false);
		IOLockUnlock(gGPULock);
	}
	if (fBuffers != NULL) {
		IODelete(fBuffers, struct gpu_buffer, GPU_BUFFERS);
		fBuffers = NULL;
	}
	for (uint32_t s = 0; s < GPU_SUBMIT_POOL_SLOTS; s++) {
		if (fSubmitBosPool[s] != NULL) {
			IODelete(fSubmitBosPool[s], struct msm_gem_submit_bo, GPU_SUBMIT_POOL_BOS);
			fSubmitBosPool[s] = NULL;
		}
		if (fSubmitCmdsPool[s] != NULL) {
			IODelete(fSubmitCmdsPool[s], struct msm_gem_submit_cmd, GPU_SUBMIT_POOL_CMDS);
			fSubmitCmdsPool[s] = NULL;
		}
	}
	IOUserClient::free();
}

struct gpu_buffer *
RedwoodGPUUserClient::buffer(uint32_t handle)
{
	if (handle == 0 || handle > GPU_BUFFERS || fBuffers[handle - 1].memory == NULL) {
		/* (a program that names a buffer it has given back draws into somebody else's next: worth knowing) */
		if (handle != 0 && fStrangers++ < 16) {
			IOLog("RedwoodGPU: buffer %u is asked for and is not there\n", handle);
		}
		return NULL;
	}
	return &fBuffers[handle - 1];
}

/* With the lock held: register or unregister this client in gGPUClients for cross-client reclaim. */
void
RedwoodGPUUserClient::enlist(bool in)
{
	if (in) {
		int freeSlot = -1;

		for (uint32_t i = 0; i < GPU_CLIENTS; i++) {
			if (gGPUClients[i] == this) {
				return;
			}
			if (freeSlot < 0 && gGPUClients[i] == NULL) {
				freeSlot = (int) i;
			}
		}
		if (freeSlot >= 0) {
			gGPUClients[freeSlot] = this;
		}
	} else {
		for (uint32_t i = 0; i < GPU_CLIENTS; i++) {
			if (gGPUClients[i] == this) {
				gGPUClients[i] = NULL;
			}
		}
	}
}

/*
 * With the lock held, after redwood_gpu_address(size) found no free span:
 * Every client shares the single GPU SMMU address space, so kept reuse buffers (fKept[]) and
 * retired buffers waiting for the GPU (fLeft[]) held by any client are reclaimed across all live
 * clients before failing. If retired buffers are still in flight, wait up to GPU_RECLAIM_WAIT_MS
 * (dropping gGPULock during gpuWait; caller reserves VA before claiming a handle slot).
 */
uint64_t
RedwoodGPUUserClient::reclaimSpace(uint64_t size)
{
	static uint64_t saidAt;
	static uint32_t unsaidFound, unsaidRefused;
	uint64_t began = mach_absolute_time(), elapsed = 0, address = 0, kept = 0, live = 0;
	uint32_t given = 0, clients = 0;

	for (;;) {
		uint32_t pending = 0;
		bool sawSelf = false;

		clients = 0;
		for (uint32_t i = 0; i <= GPU_CLIENTS; i++) {
			RedwoodGPUUserClient * c = i < GPU_CLIENTS ? gGPUClients[i] : (sawSelf ? NULL : this);

			if (c == NULL) {
				continue;
			}
			if (c == this) {
				sawSelf = true;
			}
			uint32_t had = c->fLeftCount;
			c->reap();
			given += had - c->fLeftCount;
			if (pending == 0 && c->fLeftCount != 0) {
				pending = c->fLeft[0].fence;
			}
			clients++;
		}
		if (fClosed || !redwood_gpu_ready()) {
			return 0;
		}
		address = redwood_gpu_address(size);
		if (address != 0) {
			break;
		}
		/* Incrementally evict oldest kept buffers globally across clients until the requested VA span opens,
		 * preserving warm compositor buffers instead of wiping every client's pool to 0 MB. */
		uint64_t batchBytes = 0;
		uint32_t batchCount = 0;
		bool needTlbFlush = false;
		for (;;) {
			RedwoodGPUUserClient * victimClient = NULL;
			struct gpu_kept * victim = NULL;
			bool checkedSelf = false;

			for (uint32_t i = 0; i <= GPU_CLIENTS; i++) {
				RedwoodGPUUserClient * c = i < GPU_CLIENTS ? gGPUClients[i] : (checkedSelf ? NULL : this);

				if (c == NULL) {
					continue;
				}
				if (c == this) {
					checkedSelf = true;
				}
				for (uint32_t k = 0; k < GPU_KEPT; k++) {
					if (c->fKept[k].memory != NULL &&
					    (victim == NULL || c->fKept[k].since < victim->since)) {
						victim = &c->fKept[k];
						victimClient = c;
					}
				}
			}
			if (victim == NULL) {
				break;
			}
			kept += victim->size;
			batchBytes += victim->size;
			batchCount++;
			victimClient->dropKeptDeferred(victim);
			needTlbFlush = true;
			if (batchBytes >= size || batchCount >= 8u) {
				if (needTlbFlush && hakios_dada_gpu_ready()) {
					dada_gpu_tlb_flush();
					needTlbFlush = false;
				}
				address = redwood_gpu_address(size);
				if (address != 0) {
					break;
				}
				batchBytes = 0;
				batchCount = 0;
			}
		}
		if (needTlbFlush && redwood_gpu_ready() && hakios_dada_gpu_ready()) {
			dada_gpu_tlb_flush();
		}
		if (address == 0) {
			address = redwood_gpu_address(size);
		}
		absolutetime_to_nanoseconds(mach_absolute_time() - began, &elapsed);
		if (address != 0 || pending == 0 || elapsed >= GPU_RECLAIM_WAIT_MS * NSEC_PER_MSEC ||
		    !gpuWait(pending, GPU_RECLAIM_WAIT_MS - elapsed / NSEC_PER_MSEC)) {
			break;
		}
	}
	uint64_t since;

	absolutetime_to_nanoseconds(mach_absolute_time() - saidAt, &since);
	if (saidAt != 0 && since < NSEC_PER_SEC) {
		unsaidFound += address != 0;
		unsaidRefused += address == 0;
		return address;
	}
	saidAt = mach_absolute_time();
	for (uint32_t i = 0; i < GPU_CLIENTS; i++) {
		if (gGPUClients[i] != NULL) {
			live += gGPUClients[i]->fBufferBytes;
		}
	}
	IOLog("RedwoodGPU: VA reclaim for %llu KB: %u clients dropped %llu MB kept + %u retired (%llu ms wait, %llu MB live): %s (+%u ok/%u fail)\n",
	    size >> 10, clients, kept >> 20, given, elapsed / NSEC_PER_MSEC, live >> 20,
	    address != 0 ? "found" : "refused", unsaidFound, unsaidRefused);
	unsaidFound = unsaidRefused = 0;
	for (uint32_t i = 0; address == 0 && i < GPU_CLIENTS; i++) {
		RedwoodGPUUserClient * c = gGPUClients[i];
		char name[24] = "";

		if (c == NULL) {
			continue;
		}
		proc_name(c->fPid, name, sizeof(name));
		IOLog("RedwoodGPU:   client %s[%d]: %llu MB in %u buffers, %u pending\n", name, c->fPid,
		    c->fBufferBytes >> 20, c->fBufferCount, c->fLeftCount);
	}
	return address;
}

/*
 * Called without gGPULock held when wired memory allocation in gemNew() fails:
 * drain fLeft[] and fKept[] across all live clients so wired kernel memory returns to XNU VM.
 */
uint64_t
RedwoodGPUUserClient::reclaimMemory(uint64_t needed)
{
	static uint64_t saidAt;
	uint64_t kept = 0, since;
	uint64_t goal = needed < (16ull << 20) ? (16ull << 20) : needed;
	uint32_t given = 0, clients = 0;
	bool sawSelf = false, needTlbFlush = false;

	/* First drain idle global async zero-pool & MiniIOSurface kept pool outside gGPULock, and start 30 s refill cooldown. */
	if (hakios_dada_gpu_ready()) {
		hakios_dada_gpu_note_vm_reclaim();
	}
	kept += gpuZeroPoolDrain(false);
	kept += MiniIOSurfaceDrainKept(false);

	IOLockLock(gGPULock);
	for (uint32_t i = 0; i <= GPU_CLIENTS; i++) {
		RedwoodGPUUserClient * c = i < GPU_CLIENTS ? gGPUClients[i] : (sawSelf ? NULL : this);

		if (c == NULL) {
			continue;
		}
		if (c == this) {
			sawSelf = true;
		}
		uint32_t had = c->fLeftCount;
		c->reap();
		given += had - c->fLeftCount;
		clients++;
	}
	/* Evict oldest kept buffers globally until target memory is freed, batching SMMU TLB invalidation. */
	while (kept < goal) {
		RedwoodGPUUserClient * victimClient = NULL;
		struct gpu_kept * victim = NULL;
		bool checkedSelf = false;

		for (uint32_t i = 0; i <= GPU_CLIENTS; i++) {
			RedwoodGPUUserClient * c = i < GPU_CLIENTS ? gGPUClients[i] : (checkedSelf ? NULL : this);

			if (c == NULL) {
				continue;
			}
			if (c == this) {
				checkedSelf = true;
			}
			for (uint32_t k = 0; k < GPU_KEPT; k++) {
				if (c->fKept[k].memory != NULL &&
				    (victim == NULL || c->fKept[k].since < victim->since)) {
					victim = &c->fKept[k];
					victimClient = c;
				}
			}
		}
		if (victim == NULL) {
			break;
		}
		kept += victim->size;
		victimClient->dropKeptDeferred(victim);
		needTlbFlush = true;
	}
	if (needTlbFlush && redwood_gpu_ready() && hakios_dada_gpu_ready()) {
		dada_gpu_tlb_flush();
	}
	IOLockUnlock(gGPULock);
	absolutetime_to_nanoseconds(mach_absolute_time() - saidAt, &since);
	if (kept > 0 && (saidAt == 0 || since >= NSEC_PER_SEC)) {
		saidAt = mach_absolute_time();
		IOLog("RedwoodGPU: mem reclaim for %llu KB: %u clients returned %llu MB kept + %u retired (free %u, wired %u)\n",
		    needed >> 10, clients, kept >> 20, given, vm_page_free_count, vm_page_wire_count);
	}
	return kept;
}

/*
 * A handle and addresses of the GPU's for `size` bytes of a memory descriptor, from byte `from`
 * of it on (wired memory; both in whole pages). With the lock held; NULL: there is no room.
 */
struct gpu_buffer *
RedwoodGPUUserClient::newBuffer(IOMemoryDescriptor * memory, uint64_t from, uint64_t size, uint32_t flags, uint32_t * handle,
    uint64_t shift, uint64_t length)
{
	struct gpu_buffer * b = NULL;
	bool mapped = true;
	uint64_t address = redwood_gpu_address(size);

	if (address == 0) {
		address = reclaimSpace(size);
	}
	if (address == 0) {
		IOLog("RedwoodGPU: no addresses left for a buffer of %llu bytes\n", size);
		return NULL;
	}
	if (fClosed || fBuffers == NULL || !redwood_gpu_ready()) {
		if (redwood_gpu_ready()) {
			redwood_gpu_address_free(address, size);
		}
		return NULL;
	}
	for (uint32_t n = 0; n < GPU_BUFFERS; n++) {
		uint32_t i = (fNextBuffer + n) % GPU_BUFFERS;

		if (fBuffers[i].memory == NULL) {
			b = &fBuffers[i];
			*handle = i + 1;
			fNextBuffer = i + 1;
			break;
		}
	}
	if (b == NULL) {
		redwood_gpu_address_free(address, size);
		IOLog("RedwoodGPU: no handles left for a buffer of %llu bytes\n", size);
		return NULL;
	}
	b->address = address;
	{
		bool fastRange = hakios_dada_gpu_ready();
		bool ro = (flags & MSM_BO_GPU_READONLY) != 0;
		bool coherent = fastRange && redwood_bo_is_coherent_w54(flags, dada_gpu_iocoher_ready());
		uint64_t fastLimit = (shift == 0) ? ((length != 0 && length < size) ? (length & ~4095ull) : size) : 0;

		for (uint64_t offset = 0; offset < size && mapped; ) {
			IOByteCount got = 0;
			addr64_t phys;

			if (fastRange && offset < fastLimit) {
				phys = memory->getPhysicalSegment(from + offset, &got, kIOMemoryMapperNone);
				if (phys != 0 && (phys & 4095ull) == 0 && got >= 4096) {
					uint64_t span = (uint64_t) (got & ~(IOByteCount) 4095);
					if (offset + span > fastLimit) {
						span = fastLimit - offset;
					}
					mapped = dada_gpu_map_range_ex(b->address + offset, phys, span, ro, coherent);
					offset += span;
					continue;
				}
			}

			/*
			 * `shift`: memory that does not start on a page of the GPU's (a program's own, which a
			 * surface was made around): GPU page n holds the physical page that byte n * 4096 - shift
			 * of the memory is in, so the memory's first byte is at the buffer's `shift`. No byte past
			 * `length` is asked for: the last page is the one the last byte is in.
			 */
			if (shift != 0 || length != 0) {
				uint64_t at = offset > shift ? offset - shift : 0;

				if (length != 0 && at >= length) {
					at = length - 1;
				}
				phys = memory->getPhysicalSegment(from + at, &got, kIOMemoryMapperNone) & ~(addr64_t) 4095;
			} else {
				phys = memory->getPhysicalSegment(from + offset, &got, kIOMemoryMapperNone);
			}

			mapped = phys != 0 && (coherent ? dada_gpu_map_ex(b->address + offset, phys, ro, true) :
			    redwood_gpu_map(b->address + offset, phys, ro));
			offset += 4096;
		}
	}
	redwood_gpu_mapped();
	if (!mapped) {
		redwood_gpu_unmap(b->address, size);
		redwood_gpu_address_free(b->address, size);
		IOLog("RedwoodGPU: a buffer of %llu bytes cannot be entered into the GPU's address space\n", size);
		return NULL;
	}
	b->size = size;
	b->flags = flags;
	b->seed = 0;
	b->pushed = 0;
	b->seen = false;
	b->fence = 0;
	b->flushSize = 0;
	b->surface = NULL;
	b->map = NULL;
	fBufferCount++;
	fBufferBytes += size;
	return b;
}

/* With the lock held. */
void
RedwoodGPUUserClient::dropKept(struct gpu_kept * k, struct gpu_zpool_batch * batch)
{
	if (k->memory == NULL) {
		return;
	}
	if (redwood_gpu_ready()) {
		redwood_gpu_unmap(k->address, k->size);
		redwood_gpu_address_free(k->address, k->size);
	}
	if (!redwood_gpu_ready() || !gpuZeroPoolStage(batch, k->memory, k->size, k->flags)) {
		k->memory->release();
	}
	k->memory = NULL;
	fKeptBytes -= k->size;
}

/* With the lock held: unmap PTEs without per-BO SMMU TLB sync; caller invokes dada_gpu_tlb_flush() once. */
void
RedwoodGPUUserClient::dropKeptDeferred(struct gpu_kept * k, struct gpu_zpool_batch * batch)
{
	if (k->memory == NULL) {
		return;
	}
	if (redwood_gpu_ready()) {
		if (hakios_dada_gpu_ready()) {
			dada_gpu_unmap_deferred(k->address, k->size);
		} else {
			redwood_gpu_unmap(k->address, k->size);
		}
		redwood_gpu_address_free(k->address, k->size);
	}
	if (!redwood_gpu_ready() || !gpuZeroPoolStage(batch, k->memory, k->size, k->flags)) {
		k->memory->release();
	}
	k->memory = NULL;
	fKeptBytes -= k->size;
}

/* With the lock held, the GPU done with the buffer: kept if it is worth it (those kept longest make way). */
bool
RedwoodGPUUserClient::keep(IOMemoryDescriptor * memory, uint8_t * kernel, uint64_t address, uint64_t size, uint32_t flags,
    struct gpu_zpool_batch * batch)
{
	if (flags & GPU_BUFFER_HOST) {
		return false;                   /* the program's own pages: never another's */
	}
	struct gpu_kept * place = NULL;

	uint64_t availMb = redwood_gpu_pages_to_mb_w67((uint64_t) memorystatus_available_pages, PAGE_SIZE);
	uint64_t keptCap = redwood_gpu_kept_cap_bytes_w68(__atomic_load_n(&gGPUMemGuard, __ATOMIC_RELAXED),
	    !fYields, availMb, REDWOOD_GPU_MEM_SOFT_RECLAIM_MB_W67, GPU_KEPT_BYTES);
	if (gGPUKeep == 0 || keptCap == 0ull || size < GPU_KEEP_FROM || size > keptCap / 2 || memory == NULL ||
	    (kernel == NULL && OSDynamicCast(IOBufferMemoryDescriptor, memory) == NULL)) {
		return false;
	}
	for (;;) {
		struct gpu_kept * oldest = NULL;

		place = NULL;
		for (uint32_t i = 0; i < GPU_KEPT; i++) {
			if (fKept[i].memory == NULL) {
				place = place != NULL ? place : &fKept[i];
			} else if (oldest == NULL || fKept[i].since < oldest->since) {
				oldest = &fKept[i];
			}
		}
		if (place != NULL && fKeptBytes + size <= keptCap) {
			break;
		}
		if (oldest == NULL) {
			return false;
		}
		dropKept(oldest, batch);
	}
	place->memory = memory;
	place->kernel = kernel != NULL ? kernel : (uint8_t *) OSDynamicCast(IOBufferMemoryDescriptor, memory)->getBytesNoCopy();
	place->address = address;
	place->size = size;
	place->flags = flags;
	place->since = mach_absolute_time();
	fKeptBytes += size;
	return true;
}

static bool
redwood_gpu_zero_descriptor(IOBufferMemoryDescriptor * memory, uint64_t size)
{
	if (size <= GPU_ZERO_CHUNK_BYTES) {
		IOMemoryMap * passing = memory->map(kIOMapAnywhere | kIOMapDefaultCache);
		if (passing != NULL) {
			bzero((void *) passing->getVirtualAddress(), (size_t) size);
			redwood_gpu_to_memory((void *) passing->getVirtualAddress(), size);
			passing->release();
			return true;
		}
	}
	uint64_t off = 0;
	while (off < size) {
		uint64_t rem = size - off;
		uint64_t chunk = rem > GPU_ZERO_CHUNK_BYTES ? GPU_ZERO_CHUNK_BYTES : rem;
		IOMemoryMap * passing = memory->createMappingInTask(kernel_task, 0,
		    kIOMapAnywhere | kIOMapDefaultCache, (mach_vm_size_t) off, (mach_vm_size_t) chunk);
		if (passing == NULL && chunk > GPU_ZERO_FALLBACK_CHUNK) {
			chunk = rem > GPU_ZERO_FALLBACK_CHUNK ? GPU_ZERO_FALLBACK_CHUNK : rem;
			passing = memory->createMappingInTask(kernel_task, 0,
			    kIOMapAnywhere | kIOMapDefaultCache, (mach_vm_size_t) off, (mach_vm_size_t) chunk);
		}
		if (passing == NULL) {
			return false;
		}
		bzero((void *) passing->getVirtualAddress(), (size_t) chunk);
		redwood_gpu_to_memory((void *) passing->getVirtualAddress(), chunk);
		passing->release();
		off += chunk;
	}
	return true;
}

IOReturn
RedwoodGPUUserClient::gemNew(struct msm_gem_new * request)
{
	uint64_t size = round_page_64(request->size), began = mach_absolute_time();
	struct gpu_buffer * b;
	IOBufferMemoryDescriptor * memory = NULL;
	struct gpu_zpool_batch zbatch = {};

	if (size == 0 || size > GPU_BUFFER_MAX) {
		return kIOReturnBadArgument;
	}
	bool wantCoherent = (request->flags & MSM_BO_CACHED_COHERENT) != 0;
	if (wantCoherent && !(hakios_dada_gpu_ready() && dada_gpu_iocoher_ready())) {
		return kIOReturnUnsupported;
	}
	/* one kept of this size and kind, if there is one (the one kept last: likeliest still in the caches' way) */
	IOLockLock(gGPULock);
	struct gpu_kept * found = NULL;
	uint64_t old;

	nanoseconds_to_absolutetime(GPU_KEPT_SECONDS * NSEC_PER_SEC, &old);
	for (uint32_t i = 0; i < GPU_KEPT; i++) {
		struct gpu_kept * k = &fKept[i];

		if (k->memory != NULL && began - k->since > old) {
			dropKept(k, &zbatch);
		}

		if (k->memory != NULL && k->size == size && k->flags == request->flags && (found == NULL || k->since > found->since)) {
			found = k;
		}
	}
	for (uint32_t n = 0; found != NULL && n < GPU_BUFFERS; n++) {
		uint32_t h = (fNextBuffer + n) % GPU_BUFFERS;

		if (fBuffers[h].memory == NULL) {
			b = &fBuffers[h];
			bzero(b, sizeof(*b));
			b->memory = found->memory;
			b->kernel = found->kernel;
			b->address = found->address;
			b->size = found->size;
			b->flags = found->flags;
			fNextBuffer = h + 1;
			fBufferCount++;
			fBufferBytes += size;
			request->handle = h + 1;
			found->memory = NULL;
			fKeptBytes -= size;
			gGPUStat.given_again++;
			if (wantCoherent) {
				__atomic_fetch_add(&gGPUStat.coher_reused, 1ull, __ATOMIC_RELAXED);
			}
			IOLockUnlock(gGPULock);
			gpuZeroPoolSubmitBatch(&zbatch);
			if (gGPUKeep == 2 && b->kernel != NULL) {
				bzero(b->kernel, (size_t) b->size);
			}
			return kIOReturnSuccess;
		}
	}
	IOLockUnlock(gGPULock);
	gpuZeroPoolSubmitBatch(&zbatch);

	/*
	 * Wave-67 proactive pressure reclaim (strictly outside gGPULock): drain idle zpool, fKept[],
	 * and MiniIOSurface kept buffers before low available memory reaches Jetsam's foreground band.
	 */
	uint32_t guardEn = __atomic_load_n(&gGPUMemGuard, __ATOMIC_RELAXED);
	uint64_t availMb = redwood_gpu_pages_to_mb_w67((uint64_t) memorystatus_available_pages, PAGE_SIZE);
	if (redwood_gpu_mem_should_reclaim_w67(guardEn, availMb, REDWOOD_GPU_MEM_SOFT_RECLAIM_MB_W67)) {
		uint64_t nowNs = 0;
		absolutetime_to_nanoseconds(mach_absolute_time(), &nowNs);
		uint64_t lastNs = __atomic_load_n(&gGPUPressureReclaimNs, __ATOMIC_RELAXED);
		if (lastNs == 0 || nowNs - lastNs >= (uint64_t) REDWOOD_GPU_MEM_RECLAIM_COOLDOWN_MS_W67 * NSEC_PER_MSEC) {
			if (__atomic_compare_exchange_n(&gGPUPressureReclaimNs, &lastNs, nowNs, false,
			    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
				uint64_t goal = size < (256ull << 20) ? (256ull << 20) : size;
				uint64_t freed = reclaimMemory(goal);
				if (freed != 0) {
					__atomic_fetch_add(&gGPUMemStatW67.reclaim_cnt, 1ull, __ATOMIC_RELAXED);
					__atomic_fetch_add(&gGPUMemStatW67.reclaim_bytes, freed, __ATOMIC_RELAXED);
				}
			}
		}
	}

	/*
	 * Fast path (Phase G11-G1): pop an already-prepared, background-zeroed & dc-civac-flushed
	 * WC descriptor from ready_clean. Coherent cached BOs bypass WC zero-pool strictly.
	 */
	if (!wantCoherent) {
		memory = gpuZeroPoolTake(size);
		if (memory != NULL) {
			int ltag = 0;
			uint32_t lflags = 0;
			if (redwood_gpu_ledger_params_w67(__atomic_load_n(&gGPULedgerAcct, __ATOMIC_RELAXED), false, &ltag, &lflags) &&
			    fTask != TASK_NULL && fTask == current_task()) {
				IOReturn lkr = memory->setOwnership(fTask, ltag, lflags);
				if (lkr == kIOReturnSuccess) {
					__atomic_fetch_add(&gGPUMemStatW67.take_ok, 1ull, __ATOMIC_RELAXED);
				} else {
					__atomic_store_n(&gGPUMemStatW67.last_err, (uint32_t) lkr, __ATOMIC_RELAXED);
					__atomic_fetch_add(&gGPUMemStatW67.take_err, 1ull, __ATOMIC_RELAXED);
					memory->release();
					memory = NULL;
				}
			}
		}
	}
	if (memory == NULL) {
		/*
		 * Wave-67 anti-respring wired headroom guard: never block backboardd (!fYields); for
		 * apps/games, enforce available-RAM floor and wired-RAM ceiling after synchronous reclaim
		 * so unmanaged wired pressure cannot starve hotd/redwood_thpd/SpringBoard/backboardd.
		 */
		uint64_t totalMb = max_mem >> 20;
		uint64_t wiredMb = redwood_gpu_pages_to_mb_w67((uint64_t) vm_page_wire_count, PAGE_SIZE);
		availMb = redwood_gpu_pages_to_mb_w67((uint64_t) memorystatus_available_pages, PAGE_SIZE);
		if (!redwood_gpu_mem_allow_alloc_w67(guardEn, !fYields, availMb, wiredMb, totalMb, size,
		    REDWOOD_GPU_MEM_FLOOR_MB_W67, REDWOOD_GPU_MEM_POST_FLOOR_MB_W67,
		    REDWOOD_GPU_MEM_MAX_WIRED_PCT_W67)) {
			uint64_t goal = size < (64ull << 20) ? (64ull << 20) : size;
			uint64_t freed = reclaimMemory(goal);
			if (freed != 0) {
				__atomic_fetch_add(&gGPUMemStatW67.reclaim_cnt, 1ull, __ATOMIC_RELAXED);
				__atomic_fetch_add(&gGPUMemStatW67.reclaim_bytes, freed, __ATOMIC_RELAXED);
			}
			availMb = redwood_gpu_pages_to_mb_w67((uint64_t) memorystatus_available_pages, PAGE_SIZE);
			wiredMb = redwood_gpu_pages_to_mb_w67((uint64_t) vm_page_wire_count, PAGE_SIZE);
			if (!redwood_gpu_mem_allow_alloc_w67(guardEn, !fYields, availMb, wiredMb, totalMb, size,
			    REDWOOD_GPU_MEM_FLOOR_MB_W67, REDWOOD_GPU_MEM_POST_FLOOR_MB_W67,
			    REDWOOD_GPU_MEM_MAX_WIRED_PCT_W67)) {
				uint64_t denies = __atomic_fetch_add(&gGPUMemStatW67.guard_deny, 1ull, __ATOMIC_RELAXED) + 1ull;
				if (denies <= 8ull || (denies & 63ull) == 0ull) {
					IOLog("RedwoodGPU: mem-guard denied %llu KB for pid %d (avail=%lluMB wired=%llu/%lluMB client=%lluMB deny=%llu)\n",
					    size >> 10, fPid, availMb, wiredMb, totalMb, fBufferBytes >> 20, denies);
				}
				return kIOReturnNoMemory;
			}
		}

		/*
		 * dada: the memory is no task's (pageable, wired here by prepare(), mapped only into the client that asks for it), not
		 * the kernel's: kernel buffers come from the kernel's shared data range, which the Metal clients' buffers filled until
		 * every allocation of the system's, IOSurfaces' too, failed with KERN_NO_SPACE (g2k4, g2k5: about 1.2 GB of buffers, with
		 * gigabytes of memory free). The zeroes are pushed out of the cache through a passing kernel mapping.
		 * Wave-67: tag ownership to fTask (kIOMemoryLedgerTagGraphics) strictly BEFORE prepare() so XNU credits
		 * fTask's graphics_footprint and phys_footprint (enabling os_proc_available_memory() & per-app Jetsam HWM).
		 */
		for (int attempt = 0; attempt < 2; attempt++) {
			uint32_t acctEn = __atomic_load_n(&gGPULedgerAcct, __ATOMIC_RELAXED);
			IOOptionBits allocOpts = kIODirectionInOut | kIOMemoryPageable |
			    (acctEn != 0u ? kIOMemoryPurgeable : 0u) |
			    ((gGPUCached || wantCoherent) ? kIOMapDefaultCache : kIOMapWriteCombineCache);
			memory = IOBufferMemoryDescriptor::inTaskWithOptions(NULL, allocOpts, (vm_size_t) size, PAGE_SIZE);
			if (memory != NULL) {
				int ltag = 0;
				uint32_t lflags = 0;
				if (redwood_gpu_ledger_params_w67(acctEn, false, &ltag, &lflags) &&
				    fTask != TASK_NULL && fTask == current_task()) {
					IOReturn lkr = memory->setOwnership(fTask, ltag, lflags);
					if (lkr == kIOReturnSuccess) {
						__atomic_fetch_add(&gGPUMemStatW67.credit_ok, 1ull, __ATOMIC_RELAXED);
					} else {
						__atomic_store_n(&gGPUMemStatW67.last_err, (uint32_t) lkr, __ATOMIC_RELAXED);
						__atomic_fetch_add(&gGPUMemStatW67.credit_err, 1ull, __ATOMIC_RELAXED);
					}
				}
				if (memory->prepare() != kIOReturnSuccess) {
					memory->release();
					memory = NULL;
				}
			}
			if (memory != NULL || attempt != 0 || reclaimMemory(size) == 0) {
				break;
			}
		}
		if (memory != NULL && !redwood_gpu_zero_descriptor(memory, size)) {
			IOLog("RedwoodGPU: failed to map/zero %llu-byte buffer in kernel_task\n", size);
			memory->complete();
			memory->release();
			memory = NULL;
		}
	}
	if (memory == NULL) {
		/* dada: why: the same size from the kernel's shared data range directly, for its error (all clients were refused at once
		 * with gigabytes free, g2k4); cap diagnostic probe at 256 MiB so large-BO OOM never stresses kernel_map */
		static uint32_t asked;
		if (size <= (256ull << 20) && asked++ < 6) {
			vm_offset_t probe = 0;
			kern_return_t kr = kmem_alloc(kernel_map, &probe, (vm_size_t) size, (kma_flags_t)(KMA_DATA_SHARED | KMA_ZERO), VM_KERN_MEMORY_IOKIT);
			IOLog("RedwoodGPU: kmem_alloc of the same %llu bytes: %d; free pages %u, wired %u\n", size, kr, vm_page_free_count,
			    vm_page_wire_count);
			if (kr == KERN_SUCCESS) {
				kmem_free(kernel_map, probe, (vm_size_t) size);
			}
		}
		IOLog("RedwoodGPU: no memory for a buffer of %llu bytes (%u buffers, %llu MB with this client)\n", size, fBufferCount,
		    fBufferBytes >> 20);
		return kIOReturnNoMemory;
	}
	IOLockLock(gGPULock);
	b = newBuffer(memory, 0, size, request->flags, &request->handle);
	if (b != NULL) {
		b->memory = memory;
		b->kernel = NULL;               /* (no kernel mapping is kept: gpu_cached=1 and gpu_keep=2 have nothing to clear) */
		gGPUStat.made++;
		gGPUStat.making += mach_absolute_time() - began;
		if (wantCoherent) {
			__atomic_fetch_add(&gGPUStat.coher_made, 1ull, __ATOMIC_RELAXED);
		}
	}
	IOLockUnlock(gGPULock);
	if (b == NULL) {
		memory->release();
		return kIOReturnNoMemory;
	}
	return kIOReturnSuccess;
}

/* Pure-integer v77 RW_HOST hardware IO-coherency helpers (host-testable, FP_ARITH=0):
 * Ordinary userland pages imported via newBufferWithBytesNoCopy (RW_HOST) are already Normal
 * Inner/Outer WB-RWA Inner-Shareable on CPU. When SM8750 boot-verified hardware IO-coherency
 * (iocoher=1) is active, mapping them with PTE_CORE_COHERENT (MSM_BO_CACHED_COHERENT) eliminates
 * both kernel VA mapping overhead and 130-630 MB/submit dc civac storms under gGPULock. */
static inline bool
redwood_host_is_coherent_w77(uint32_t cfg_enable, bool hw_iocoher_ready)
{
	return cfg_enable != 0u && hw_iocoher_ready;
}

static inline uint32_t
redwood_host_flags_w77(bool readonly, bool coherent)
{
	uint32_t f = GPU_BUFFER_HOST;
	if (readonly) {
		f |= MSM_BO_GPU_READONLY;
	}
	if (coherent) {
		f |= MSM_BO_CACHED_COHERENT;
	}
	return f;
}

static inline bool
redwood_host_needs_flush_w77(uint32_t flags)
{
	if ((flags & GPU_BUFFER_HOST) == 0u) {
		return false;
	}
	return (flags & (MSM_BO_GPU_READONLY | MSM_BO_CACHED_COHERENT)) == 0u;
}

IOReturn
RedwoodGPUUserClient::hostBuffer(struct redwood_host * request)
{
	const uint64_t start = trunc_page_64(request->address), end = round_page_64(request->address + request->bytes);
	const uint64_t from = request->address - start, size = (request->bytes + 4095) & ~4095ull;
	struct gpu_buffer * b;
	IOMemoryDescriptor * memory;
	IOReturn ret;

	if (request->bytes == 0 || (request->address & 4095) != 0 || size > GPU_BUFFER_MAX || end <= start) {
		return kIOReturnBadArgument;
	}
	bool readonly = (request->flags & MSM_BO_GPU_READONLY) != 0;
	memory = IOMemoryDescriptor::withAddressRange(start, end - start,
	    readonly ? kIODirectionOut : kIODirectionInOut, fTask);
	if (memory == NULL) {
		return kIOReturnNoMemory;
	}
	if ((ret = memory->prepare()) != kIOReturnSuccess) {
		memory->release();
		if (readonly) {
			return ret;
		}
		/* Fallback for read-only host mappings when caller omitted MSM_BO_GPU_READONLY. */
		readonly = true;
		memory = IOMemoryDescriptor::withAddressRange(start, end - start, kIODirectionOut, fTask);
		if (memory == NULL) {
			return kIOReturnNoMemory;
		}
		if ((ret = memory->prepare()) != kIOReturnSuccess) {
			memory->release();
			return ret;
		}
	}
	bool hostCoherent = redwood_host_is_coherent_w77(__atomic_load_n(&gGPUHostIocoher, __ATOMIC_RELAXED),
	    hakios_dada_gpu_ready() && dada_gpu_iocoher_ready());
	IOMemoryMap * map = NULL;
	if (!hostCoherent) {
		map = memory->map(kIOMapAnywhere | (readonly ? kIOMapReadOnly : 0)); /* kernel view for legacy dc civac */
		if (map == NULL) {
			memory->complete();
			memory->release();
			return kIOReturnVMError;
		}
		/* Clean CPU D-cache once at import (outside gGPULock) so immutable read-only pages and
		 * freshly imported host buffers are immediately coherent with DRAM before first GPU read. */
		redwood_gpu_to_memory((uint8_t *) map->getVirtualAddress() + from, request->bytes);
		redwood_gpu_to_memory(NULL, 0);
	}
	uint32_t hostFlags = redwood_host_flags_w77(readonly, hostCoherent);
	IOLockLock(gGPULock);
	b = newBuffer(memory, from, size, hostFlags, &request->handle);
	if (b != NULL && size >= (12u << 20)) {
		static uint32_t said;

		/* (dada, flicker hunt: a full-screen buffer of a program's own pages is not tied to a surface -- nothing waits for it) */
		if (gpu_log != 0 && said++ < 24) {
			IOLog("RedwoodGPU: pid %d: %llu bytes of its own memory at %#llx as buffer %u (no surface, coher=%u)\n", proc_selfpid(),
			    (unsigned long long) size, (unsigned long long) request->address, request->handle, hostCoherent ? 1u : 0u);
		}
	}
	if (b != NULL) {
		b->memory = memory;
		b->map = map;
		b->kernel = (map != NULL) ? ((uint8_t *) map->getVirtualAddress() + from) : NULL;
		b->flushSize = request->bytes;
		b->seen = !hostCoherent;        /* non-coherent legacy host pages are flushed before every submit */
		if (hostCoherent) {
			__atomic_fetch_add(&gGPUStat.host_coher_made, 1ull, __ATOMIC_RELAXED);
		}
	}
	IOLockUnlock(gGPULock);
	if (b == NULL) {
		if (map != NULL) {
			map->release();
		}
		memory->complete();
		memory->release();
		return kIOReturnNoMemory;
	}
	return kIOReturnSuccess;
}

/*
 * The memory of an IOSurface as a buffer: its pixels, from the page after the surface's shared
 * state on (MiniIOSurface.h). The surface is held for as long as the buffer is there. A surface
 * that is a buffer of this client's already is that buffer again, as with Linux's handles: so
 * the client must not be giving that buffer back at the same moment (freedreno asks under the
 * lock it gives buffers back under). Asked only to describe (kRedwoodDescribe), no buffer is made.
 */
IOReturn
RedwoodGPUUserClient::surfaceBuffer(struct redwood_surface * request)
{
	MiniIOSurface * s = MiniIOSurfaceCopy(request->surface);
	struct gpu_buffer * b = NULL;
	IOMemoryDescriptor * memory;
	uint64_t size, began = mach_absolute_time();

	if (s == NULL) {
		return kIOReturnNotFound;
	}
	if (s->client != NULL) {
		return clientSurfaceBuffer(s, request, began);
	}
	size = round_page_64(s->info.allocSize);
	/*
	 * (the GPU's buffer runs past the surface: freedreno lays an image out with its height aligned to four
	 * rows, and SpringBoard's 2622x1206 surfaces -- 1208 rows of 10496 bytes -- were refused for wanting
	 * 14 KB more than they have; the pages past the end repeat the last one, as for a program's memory)
	 */
	uint64_t mapped = round_page_64(size + 4 * (uint64_t)s->info.bytesPerRow) + PAGE_SIZE;

	if (s->splashMem != NULL) {
		if (size == 0 || mapped > s->splashBytes || mapped > GPU_SURFACE_MAX) {
			MiniIOSurfaceDrop(s);
			return kIOReturnNoMemory;
		}
		memory = IOMemoryDescriptor::withPhysicalAddress((IOPhysicalAddress) s->splashPa, mapped, kIODirectionInOut);
	} else {
		memory = IOSubMemoryDescriptor::withSubRange(s->memory, PAGE_SIZE, size, kIODirectionInOut);
	}
	if (memory == NULL || size == 0 || size > GPU_SURFACE_MAX) {
		OSSafeReleaseNULL(memory);
		MiniIOSurfaceDrop(s);
		return kIOReturnNoMemory;
	}

	request->size = mapped;
	request->offset = s->info.offset;
	request->rowBytes = s->info.bytesPerRow;
	request->width = s->info.width;
	request->height = s->info.height;
	request->pixelFormat = s->info.pixelFormat;
	request->planes = s->info.planeCount;
	if (request->handle == kRedwoodDescribe) {
		request->handle = 0;
		memory->release();
		MiniIOSurfaceDrop(s);
		return kIOReturnSuccess;
	}

	IOLockLock(gGPULock);
	for (uint32_t i = 0; i < GPU_BUFFERS; i++) {
		if (fBuffers[i].memory != NULL && fBuffers[i].surface == s) {
			b = &fBuffers[i];
			request->handle = i + 1;
			break;
		}
	}
	if (b != NULL) {
		memory->release();
		MiniIOSurfaceDrop(s);
	} else if (s->splashMem != NULL) {
		if ((b = newBuffer(memory, 0, mapped, 0, &request->handle, 0, mapped)) != NULL) {
			b->memory = memory;
			b->kernel = NULL;       /* Write-Combined splash_region: zero CPU dc-civac needed on submit() */
			b->flushSize = 0;
			b->surface = s;
			gGPUStat.surfaces++;
		}
	} else if ((b = newBuffer(s->memory, PAGE_SIZE, mapped, 0, &request->handle, 0, size)) != NULL) {
		b->memory = memory;
		b->kernel = s->kbase + PAGE_SIZE;
		b->flushSize = size;
		b->surface = s;
		gGPUStat.surfaces++;
	}
	gGPUStat.taking += mach_absolute_time() - began;
	IOLockUnlock(gGPULock);
	if (b == NULL) {
		memory->release();
		MiniIOSurfaceDrop(s);
		return kIOReturnNoMemory;
	}
	return kIOReturnSuccess;
}

/*
 * A surface made around memory of a program's own (IOSurfaceAddress): its pages are held in place
 * already (MiniIOSurface's prepare()), so they are entered into the GPU's address space as they
 * are. The memory need not start on a page of the GPU's: the buffer starts on the page its first
 * byte is in, and the pixels at that byte's place in it, which goes back to the program as more of
 * the offset. The rows are the program's and the GPU may not take them; that is for the program's
 * side to see in the description (rowBytes). iconservicesagent and SpringBoard hand the window
 * server every icon this way; refused, the home screen's draws had no textures and it stayed black.
 */
IOReturn
RedwoodGPUUserClient::clientSurfaceBuffer(MiniIOSurface * s, struct redwood_surface * request, uint64_t began)
{
	struct gpu_buffer * b = NULL;
	uint64_t length = s->info.allocSize, shift = s->clientAddress & 4095, size;

	/* (a page more than the memory: freedreno lays an image out with its height aligned to four
	 * rows, and a 41-row icon was refused for wanting 44; the page past the end repeats the last
	 * one of the memory, so whatever reads there reads the program's own bytes) */
	size = round_page_64(shift + length) + PAGE_SIZE;
	if (length == 0 || size > GPU_SURFACE_MAX) {
		MiniIOSurfaceDrop(s);
		return kIOReturnNoMemory;
	}
	request->size = size;
	request->offset = (uint32_t) (s->info.offset + shift);
	if (gGPUClientSnapshot && s->kpixels != NULL) {          /* (as the copy below will be) */
		request->size = round_page_64(length + 4 * (uint64_t) s->info.bytesPerRow) + PAGE_SIZE;
		request->offset = (uint32_t) s->info.offset;
	}
	request->rowBytes = s->info.bytesPerRow;
	request->width = s->info.width;
	request->height = s->info.height;
	request->pixelFormat = s->info.pixelFormat;
	request->planes = s->info.planeCount;
	if (request->handle == kRedwoodDescribe) {
		request->handle = 0;
		MiniIOSurfaceDrop(s);
		return kIOReturnSuccess;
	}

	IOLockLock(gGPULock);
	for (uint32_t i = 0; i < GPU_BUFFERS; i++) {
		if (fBuffers[i].memory != NULL && fBuffers[i].surface == s) {
			b = &fBuffers[i];
			request->handle = i + 1;
			break;
		}
	}
	if (b != NULL) {
		MiniIOSurfaceDrop(s);
	} else if (gGPUClientSnapshot && s->snapshot != NULL) {
		/* the copy made with the surface (MiniIOSurface.h `snapshot`), again if its maker has written it since */
		IOBufferMemoryDescriptor * copy = s->snapshot;

		if (s->shared()->seed != s->snapshotSeed) {
			memcpy(copy->getBytesNoCopy(), s->kpixels, (size_t) length);
			s->snapshotSeed = s->shared()->seed;
		}
		uint64_t mapped = copy->getLength();

		request->size = mapped;
		request->offset = (uint32_t) s->info.offset;
		if ((b = newBuffer(copy, 0, mapped, 0, &request->handle)) != NULL) {
			copy->retain();
			b->memory = copy;
			b->kernel = (uint8_t *) copy->getBytesNoCopy();
			b->surface = s;
			b->seed = s->snapshotSeed;
			gGPUStat.surfaces++;
		}
	} else if (gGPUClientSnapshot && s->kpixels != NULL) {
		/*
		 * (boot-arg gpu_client_snapshot, default 1) Allocate the kernel snapshot buffer and copy
		 * the client pixels OUTSIDE gGPULock so backboardd Ring-0 submits never stall behind
		 * kernel memory allocation or pixel copy; re-check fClosed/fBuffers[] after re-locking.
		 */
		vm_size_t copyBytes = (vm_size_t) round_page_64(length + 4 * (uint64_t) s->info.bytesPerRow) + PAGE_SIZE;

		IOLockUnlock(gGPULock);
		IOBufferMemoryDescriptor * copy = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,
		    kIODirectionInOut | kIOMemoryKernelUserShared | (gGPUCached ? 0 : kIOMapWriteCombineCache),
		    copyBytes, PAGE_SIZE);
		if (copy != NULL) {
			memcpy(copy->getBytesNoCopy(), s->kpixels, (size_t) length);
		}
		IOLockLock(gGPULock);
		if (fClosed || fBuffers == NULL || !redwood_gpu_ready()) {
			OSSafeReleaseNULL(copy);
			IOLockUnlock(gGPULock);
			MiniIOSurfaceDrop(s);
			return kIOReturnNoMemory;
		}
		for (uint32_t i = 0; i < GPU_BUFFERS; i++) {
			if (fBuffers[i].memory != NULL && fBuffers[i].surface == s) {
				b = &fBuffers[i];
				request->handle = i + 1;
				break;
			}
		}
		if (b != NULL) {
			OSSafeReleaseNULL(copy);
			MiniIOSurfaceDrop(s);
		} else if (copy != NULL) {
			uint64_t mapped = copy->getLength();

			request->size = mapped;
			request->offset = (uint32_t) s->info.offset;
			if ((b = newBuffer(copy, 0, mapped, 0, &request->handle)) != NULL) {
				b->memory = copy;
				b->kernel = (uint8_t *) copy->getBytesNoCopy();
				b->surface = s;
				gGPUStat.surfaces++;
			} else {
				copy->release();
			}
		}
	} else if ((b = newBuffer(s->client, 0, size, 0, &request->handle, shift, length)) != NULL) {
		s->client->retain();
		b->memory = s->client;
		b->kernel = s->kpixels;
		b->flushSize = length;
		b->surface = s;
		gGPUStat.surfaces++;
	}
	if (b != NULL && s->sid < 16) {
		static uint32_t said;

		/* (dada, flicker hunt: which program's GPU buffers a frame's surface is, and how it was taken) */
		if (gpu_log != 0 && said++ < 48) {
			IOLog("RedwoodGPU: surface %u is buffer %u of pid %d (%s, %u bytes a row)\n", s->sid, request->handle, proc_selfpid(),
			    b->memory == s->client ? "its pages" : b->memory->getLength() == s->memory->getLength() ? "the surface" : "a copy",
			    s->info.bytesPerRow);
		}
	}
	gGPUStat.taking += mach_absolute_time() - began;
	IOLockUnlock(gGPULock);
	if (b == NULL) {
		MiniIOSurfaceDrop(s);
		return kIOReturnNoMemory;
	}
	return kIOReturnSuccess;
}

IOReturn
RedwoodGPUUserClient::gemInfo(struct msm_gem_info * request)
{
	struct gpu_buffer * b;
	IOReturn ret = kIOReturnSuccess;

	IOLockLock(gGPULock);
	b = buffer(request->handle);
	if (b == NULL) {
		ret = kIOReturnBadArgument;
	} else if (request->info == MSM_INFO_GET_OFFSET) {
		request->value = (uint64_t) request->handle << 32;      /* nobody maps by it here */
	} else if (request->info == MSM_INFO_GET_IOVA) {
		/*
		 * The address the buffer was given when it was made, and the buffer's until it is
		 * given back. Nothing here ever moves a live buffer, so a caller may ask once and
		 * keep the answer -- which is what freedreno does (fd_bo_init_common).
		 */
		request->value = b->address;
	} else if (request->info == MSM_INFO_SET_IOVA) {
		/*
		 * Where a buffer goes is not the program's to choose here: every client is in the
		 * one SMMU context 0, so an address one program picked would be a place in every
		 * other program's space as well. Linux draws the line in the same place for the
		 * two parameters that describe a space -- VA_START and VA_SIZE are refused unless
		 * the client has page tables of its own (adreno_gpu.c, adreno_get_param) -- and
		 * placing a buffer is the stronger request of the two. Said once, by name, rather
		 * than returned as a bare code nobody can look up.
		 */
		if (!gGPUSaidSetIova) {
			gGPUSaidSetIova = true;
			IOLog("RedwoodGPU: a program asked to place buffer %u at %#llx itself: refused. There is one "
			    "page table here for every client, so addresses are the kernel's to give and "
			    "MSM_INFO_GET_IOVA is how to learn them\n", request->handle, request->value);
		}
		ret = kIOReturnUnsupported;
	} else if (request->info == MSM_INFO_GET_FLAGS) {
		request->value = b->flags;
	} else if (request->info != MSM_INFO_SET_NAME) {            /* a name for somebody's debugger: not kept */
		ret = kIOReturnUnsupported;
	}
	IOLockUnlock(gGPULock);
	return ret;
}

static void __attribute__((noinline))
redwood_log_worked_by(void)
{
	char by_pid[256];

	dada_gpu_worked_by(by_pid, sizeof(by_pid));
	IOLog("RedwoodGPU: the GPU's time by process:%s\n", by_pid);
}

IOReturn
RedwoodGPUUserClient::submit(struct msm_gem_submit * request)
{
	struct msm_gem_submit_bo * bos = NULL;
	struct msm_gem_submit_cmd * cmds = NULL;
	int pool_slot = -1;
	uint64_t addresses[GPU_SUBMIT_CMDS];
	uint32_t words[GPU_SUBMIT_CMDS], count = 0;
	uint64_t began, nanos, again;
	bool batchCacheFlush = false, didFlush = false;
	uint32_t tr_r0_sid = 0, tr_r0_w = 0, tr_r0_h = 0, tr_r0_f1 = 0, tr_r0_fs_cnt = 0;
	bool tr_r0_done_pre = true, tr_r0_synced = true;
	uint64_t tr_r0_wait_us = 0;
	uint32_t tr_fs_min_px = 0;
	uint32_t tr_r1_sids[4] = { 0, 0, 0, 0 };
	uint32_t tr_r1_cnt = 0, tr_r1_w = 0, tr_r1_h = 0, tr_r1_prev_f1 = 0;
	bool tr_r1_prev_done = true;
	IOReturn ret = kIOReturnBadArgument;

	if (request->nr_cmds == 0 || request->nr_cmds > GPU_SUBMIT_CMDS || request->nr_bos == 0 || request->nr_bos > GPU_SUBMIT_BOS) {
		IOLog("RedwoodGPU: a submission of %u command buffers in %u buffers: not taken\n", request->nr_cmds, request->nr_bos);
		return kIOReturnBadArgument;
	}
	if (request->nr_bos <= GPU_SUBMIT_POOL_BOS && request->nr_cmds <= GPU_SUBMIT_POOL_CMDS) {
		int s = redwood_submit_pool_try_acquire(&fSubmitPoolMask, GPU_SUBMIT_POOL_SLOTS);
		if (s >= 0) {
			if (fSubmitBosPool[s] != NULL && fSubmitCmdsPool[s] != NULL) {
				pool_slot = s;
				bos = fSubmitBosPool[s];
				cmds = fSubmitCmdsPool[s];
			} else {
				redwood_submit_pool_release(&fSubmitPoolMask, s);
			}
		}
	}
	if (pool_slot < 0) {
		bos = IONew(struct msm_gem_submit_bo, request->nr_bos);
		cmds = IONew(struct msm_gem_submit_cmd, request->nr_cmds);
	}
	if (bos == NULL || cmds == NULL) {
		ret = kIOReturnNoMemory;
		goto out;
	}
	if (copyin((user_addr_t) request->bos, bos, request->nr_bos * sizeof(*bos)) != 0 ||
	    copyin((user_addr_t) request->cmds, cmds, request->nr_cmds * sizeof(*cmds)) != 0) {
		ret = kIOReturnVMError;
		goto out;
	}
	IOLockLock(gGPULock);
	if (gGPUFairMs != 0 && fYields && fLastFence != 0 && !redwood_gpu_done(fLastFence)) {
		uint64_t waited = mach_absolute_time();

		(void)gpuWait(fLastFence, gGPUFairMs);
		gGPUFairWaits++;
		gGPUFairWaited += mach_absolute_time() - waited;
	}
	/*
	 * Cross-ring compositor hazard guard: when Ring 0 (backboardd) composites an IOSurface whose
	 * latest draw on Ring 1 (widgets/apps) is still in flight, wait for Ring 1 before submitting
	 * Ring 0 so hardware preemption cannot read half-rendered tiles or stale triple-buffered frames.
	 * Small widgets/overlays use bounded adaptive gpu_ring_sync_ms (3 ms); fullscreen/large client
	 * surfaces (>= gpu_ring_sync_fs_px pixels) use gpu_ring_sync_fs_ms (100 ms, no skip backoff).
	 */
	if ((gGPURingSyncMs != 0 || __atomic_load_n(&gGPURingSyncFullscreenMs, __ATOMIC_RELAXED) != 0) &&
	    !fYields && dada_gpu_rings()) {
		uint32_t max_f1 = 0;
		bool has_fullscreen = false;
		uint32_t fs_ms = __atomic_load_n(&gGPURingSyncFullscreenMs, __ATOMIC_RELAXED);
		uint32_t fs_min_px = __atomic_load_n(&gGPURingSyncFullscreenPx, __ATOMIC_RELAXED);
		bool want_trace = __atomic_load_n(&gGPURingSyncTrace, __ATOMIC_RELAXED) != 0u;

		for (uint32_t i = 0; i < request->nr_bos; i++) {
			struct gpu_buffer * b = buffer(bos[i].handle);

			if (b != NULL && b->surface != NULL) {
				uint32_t f1 = b->surface->drawnOn[1];
				bool is_fs = redwood_surface_is_fullscreen_client(b->surface->info.width,
				    b->surface->info.height, fs_min_px);
				bool f1_done = (f1 == 0) || redwood_gpu_done(f1);

				if (want_trace && is_fs && f1 != 0 &&
				    !(b->surface->info.width == 1216u && b->surface->info.height == 2688u)) {
					tr_r0_fs_cnt++;
					if (tr_r0_sid == 0 || !f1_done) {
						tr_r0_sid = b->surface->sid;
						tr_r0_w = b->surface->info.width;
						tr_r0_h = b->surface->info.height;
						tr_r0_f1 = f1;
						tr_r0_done_pre = f1_done;
					}
				}
				if (f1 != 0 && !f1_done) {
					uint32_t pair[2] = { max_f1, f1 };
					max_f1 = redwood_newest_ring_fence(pair, 2u);
					if (is_fs) {
						has_fullscreen = true;
					}
				}
			}
		}
		if (max_f1 != 0) {
			uint32_t budgetMs = redwood_ring_sync_effective_budget_ms(gGPURingSyncMs, fs_ms,
			    has_fullscreen, gGPURingSyncAdapt != 0, gGPURingSyncTimeoutStreak, &gGPURingSyncSkipLeft);
			bool used_fs_budget = has_fullscreen && fs_ms != 0u;

			gGPURingSyncCleanStreak = 0;
			if (budgetMs != 0) {
				uint64_t waited = mach_absolute_time();
				bool synced = gpuWait(max_f1, budgetMs);
				uint64_t wait_ticks = mach_absolute_time() - waited;

				gGPURingSyncWaits++;
				gGPURingSyncWaited += wait_ticks;
				if (want_trace && tr_r0_sid != 0) {
					uint64_t wns = 0;
					absolutetime_to_nanoseconds(wait_ticks, &wns);
					tr_r0_wait_us = wns / NSEC_PER_USEC;
					tr_r0_synced = synced;
				}
				if (used_fs_budget) {
					gGPURingSyncFsWaits++;
					if (synced) {
						gGPURingSyncTimeoutStreak = 0;
						gGPURingSyncSkipLeft = 0;
					} else {
						gGPURingSyncFsTimeouts++;
					}
				} else if (synced) {
					gGPURingSyncTimeoutStreak = 0;
					gGPURingSyncSkipLeft = 0;
				} else if (gGPURingSyncTimeoutStreak < 255u) {
					gGPURingSyncTimeoutStreak++;
				}
			} else {
				gGPURingSyncSkipped++;
				tr_r0_synced = false;
			}
		} else if (gGPURingSyncTimeoutStreak != 0 || gGPURingSyncSkipLeft != 0) {
			if (++gGPURingSyncCleanStreak >= 4u) {
				gGPURingSyncTimeoutStreak = 0;
				gGPURingSyncSkipLeft = 0;
				gGPURingSyncCleanStreak = 0;
			}
		}
	}
	/*
	 * The GPU reads memory and writes memory. What this processor's cache holds of an IOSurface
	 * (somebody has written it, or has read it, as the display's driver does, and the GPU is to
	 * draw into it again) goes out of the cache now: when the surface is said to have changed
	 * (its seed: who writes one is to lock it, and so does a program that has had the GPU draw
	 * into one: userland/src/eagl.c), and in any case once in a few milliseconds, which is once
	 * a frame and not once a submission: not everybody who draws into a surface says so (an
	 * application drawing a picture that is on the screen meanwhile). A surface this program
	 * has mapped, every time. The buffers made here need none of that, unless they are
	 * ordinary memory (gpu_cached=1).
	 */
	began = mach_absolute_time();
	nanoseconds_to_absolutetime(GPU_PUSH_AGAIN_MS * NSEC_PER_MSEC, &again);
	batchCacheFlush = hakios_dada_gpu_ready();
	didFlush = false;
	for (uint32_t i = 0; i < request->nr_bos; i++) {
		struct gpu_buffer * b = buffer(bos[i].handle);

		if (b == NULL) {
			continue;
		}
		if (bos[i].flags & GPU_SUBMIT_BO_TRACK) {
			if (b->flags & GPU_BUFFER_HOST) {
				gGPUStat.host_track_skipped += b->flushSize ? b->flushSize : b->size;
			}
			continue;
		}
		if (b->surface != NULL) {
			MiniIOSurface * s = b->surface;
			uint32_t seed = s->shared()->seed;

			/* a snapshot of its maker's memory (MiniIOSurface.h): taken again only when the maker has written the
			 * surface under a lock since, and then out of the cache; never merely because time has passed, which
			 * would copy whatever the maker has drawn into that memory since */
			if (s->snapshot != NULL && b->memory == s->snapshot) {
				if (seed == s->snapshotSeed) {
					continue;
				}
				memcpy(s->snapshot->getBytesNoCopy(), s->kpixels, (size_t) s->info.allocSize);
				s->snapshotSeed = seed;
				b->seed = seed;
				b->pushed = began;
			} else if (seed == b->seed && !b->seen && began - b->pushed < again) {
				continue;
			} else {
				b->seed = seed;
				b->pushed = began;
			}
		} else if (b->flags & GPU_BUFFER_HOST) {
			if (!redwood_host_needs_flush_w77(b->flags)) {
				uint64_t skip_len = b->flushSize ? b->flushSize : b->size;
				if (b->flags & MSM_BO_CACHED_COHERENT) {
					__atomic_fetch_add(&gGPUStat.host_coher_skipped, skip_len, __ATOMIC_RELAXED);
				} else {
					/* Read-only host pages were flushed once in hostBuffer(); CPU cannot modify them. */
					gGPUStat.host_ro_skipped += skip_len;
				}
				continue;
			}
		} else if (!b->seen || !gGPUCached) {
			continue;
		}
		if (b->kernel == NULL) {
			continue;               /* (a buffer of no kernel mapping: write-combined for the program, nothing cached) */
		}
		uint64_t flush_len = b->flushSize ? b->flushSize : b->size;
		if (batchCacheFlush) {
			dada_gpu_to_memory_range(b->kernel, flush_len);
		} else {
			redwood_gpu_to_memory(b->kernel, flush_len);
		}
		didFlush = true;
		gGPUStat.flushed += flush_len;
		if (b->flags & GPU_BUFFER_HOST) {
			gGPUStat.host_rw_flushed += flush_len;
		}
	}
	if (didFlush) {
		redwood_gpu_to_memory(NULL, 0);                 /* (and what was written last is in memory: a barrier) */
	}
	gGPUStat.flushing += mach_absolute_time() - began;
	gGPUStat.buffers += request->nr_bos;
	for (uint32_t i = 0; i < request->nr_cmds; i++) {
		struct gpu_buffer * b = cmds[i].submit_idx < request->nr_bos ? buffer(bos[cmds[i].submit_idx].handle) : NULL;

		if (cmds[i].type != MSM_SUBMIT_CMD_BUF) {
			continue;                               /* the other kinds are for a GPU shared between address spaces */
		}
		if (b == NULL || cmds[i].nr_relocs != 0 || (cmds[i].size & 3) || (cmds[i].submit_offset & 3) ||
		    (uint64_t) cmds[i].submit_offset + cmds[i].size > b->size) {
			IOLog("RedwoodGPU: command buffer %u of a submission: buffer %u, offset %u, %u bytes, %u relocations: not taken\n",
			    i, cmds[i].submit_idx, cmds[i].submit_offset, cmds[i].size, cmds[i].nr_relocs);
			IOLockUnlock(gGPULock);
			goto out;
		}
		addresses[count] = b->address + cmds[i].submit_offset;
		words[count++] = cmds[i].size / 4;
	}
	/*
	 * (With two rings: the window server's to ring 0, everybody else's to ring 1. A client's submissions are all on one
	 * ring, so its own fences -- fLastFence for gpu_fair_ms, its buffers' -- are done in the order they were given.)
	 */
	dada_gpu_next_ring(fYields ? 1 : 0);
	request->fence = redwood_gpu_submit(addresses, words, count);
	fLastFence = request->fence != 0 ? request->fence : fLastFence;
	/*
	 * The ring is full and the core is not reading it: it has stopped. With gpu_recover=1 it is
	 * reset and given this submission again -- after a reset the ring is empty, so there is
	 * room for it. (A wait of a second or more notices a stopped core first, as a rule; this is
	 * for a program that submits without waiting.)
	 */
	if (request->fence == 0) {
		uint32_t sub_ring = dada_gpu_rings() ? (fYields ? 1u : 0u) : 0u;
		if (!gpuRingIsHung(sub_ring)) {
			if (gpuHangReportAllowedLocked()) {
				redwood_gpu_report("the ring is full");
			}
			if (redwood_gpu_recover()) {
				redwood_gpu_hang_clear_all_locked(gGPURingHang);
				dada_gpu_next_ring(fYields ? 1 : 0);
				request->fence = redwood_gpu_submit(addresses, words, count);
			} else {
				redwood_gpu_hang_latch_locked(gGPURingHang, sub_ring, 0u, redwood_gpu_completed_on(sub_ring));
			}
		}
	}
	if (gpu_log && request->fence != 0) {
		/* "tl: Q FENCE at US: N buffers, B of 4 MB or more, W words of commands": what was given (tl: q: what it took) */
		uint32_t big = 0, all_words = 0;
		uint64_t ns;

		for (uint32_t i = 0; i < request->nr_bos; i++) {
			struct gpu_buffer * b = buffer(bos[i].handle);

			big += b != NULL && b->size >= (4u << 20);
		}
		for (uint32_t i = 0; i < count; i++) {
			all_words += words[i];
		}
		absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
		redwood_tl("tl: Q %u at %llu: %u buffers, %u big, %u words\n", request->fence, ns / 1000, request->nr_bos, big, all_words);
	}
	if (request->flags & MSM_SUBMIT_FENCE_FD_OUT) {
		request->fence_fd = -1;
	}
	/*
	 * The surfaces named are being drawn into, or read, until this submission is done: the
	 * display's driver waits for that before it puts one on the panel (MiniIOSurfaceDrawn()).
	 * (freedreno names every buffer for reading and writing alike, so which it is cannot be
	 * told; the last submission of a frame names the surface the frame is drawn into.)
	 */
	tr_fs_min_px = __atomic_load_n(&gGPURingSyncFullscreenPx, __ATOMIC_RELAXED);
	tr_r1_cnt = 0;
	for (uint32_t i = 0; request->fence != 0 && i < request->nr_bos; i++) {
		struct gpu_buffer * b = buffer(bos[i].handle);

		if (b != NULL) {
			b->fence = request->fence;
			if (b->surface != NULL) {
				uint32_t prev_f1 = b->surface->drawnOn[1];
				__atomic_store_n(&b->surface->drawn, request->fence, __ATOMIC_RELEASE);
				/*
				 * (with two rings, also as the last of its ring: a surface named on both is drawn when both are done.
				 * Nothing here orders the GPU's own work across the rings: backboardd reading a surface that a program
				 * on ring 1 is still drawing reads it as it is then -- with one ring, the order of submission did that)
				 */
				if (dada_gpu_rings()) {
					__atomic_store_n(&b->surface->drawnOn[request->fence & 1], request->fence, __ATOMIC_RELEASE);
					if (fYields && __atomic_load_n(&gGPURingSyncTrace, __ATOMIC_RELAXED) != 0u &&
					    redwood_surface_is_fullscreen_client(b->surface->info.width,
					        b->surface->info.height, tr_fs_min_px)) {
						if (tr_r1_cnt == 0u) {
							tr_r1_w = b->surface->info.width;
							tr_r1_h = b->surface->info.height;
							tr_r1_prev_f1 = prev_f1;
							tr_r1_prev_done = (prev_f1 == 0 || redwood_gpu_done(prev_f1));
						}
						if (tr_r1_cnt < 4u) {
							tr_r1_sids[tr_r1_cnt] = b->surface->sid;
						}
						tr_r1_cnt++;
					}
				}
			}
		}
	}
	if (fYields && request->fence != 0 && tr_r1_cnt > 0u) {
		uint32_t rem = __atomic_load_n(&gGPURingSyncTrace, __ATOMIC_RELAXED);
		if (rem > 0u) {
			__atomic_store_n(&gGPURingSyncTrace, rem - 1u, __ATOMIC_RELAXED);
			uint64_t tns = 0;
			absolutetime_to_nanoseconds(mach_absolute_time(), &tns);
			IOLog("RedwoodGPU: [TR-R1] t=%llu f=%u cnt=%u sids=%u,%u,%u,%u %ux%u prev_f1=%u prev_done=%d\n",
			    tns / NSEC_PER_USEC, request->fence, tr_r1_cnt,
			    tr_r1_sids[0], tr_r1_sids[1], tr_r1_sids[2], tr_r1_sids[3],
			    tr_r1_w, tr_r1_h, tr_r1_prev_f1, tr_r1_prev_done ? 1 : 0);
		}
	}
	if (!fYields && request->fence != 0 && tr_r0_sid != 0) {
		uint32_t rem = __atomic_load_n(&gGPURingSyncTrace, __ATOMIC_RELAXED);
		if (rem > 0u) {
			__atomic_store_n(&gGPURingSyncTrace, rem - 1u, __ATOMIC_RELAXED);
			uint64_t tns = 0;
			absolutetime_to_nanoseconds(mach_absolute_time(), &tns);
			IOLog("RedwoodGPU: [TR-R0] t=%llu f=%u cnt=%u sid=%u %ux%u f1=%u done_pre=%d wait_us=%llu synced=%d\n",
			    tns / NSEC_PER_USEC, request->fence, tr_r0_fs_cnt, tr_r0_sid, tr_r0_w, tr_r0_h,
			    tr_r0_f1, tr_r0_done_pre ? 1 : 0, tr_r0_wait_us, tr_r0_synced ? 1 : 0);
		}
	}
	struct gpu_zpool_batch zbatch;
	zbatch.count = 0;
	reap(&zbatch);
	if (gpu_log != 0 && fSubmits++ < 4) {
		IOLog("RedwoodGPU: submission %u: %u command buffers, the first at %#llx, %u words\n", request->fence, count,
		    addresses[0], words[0]);
	}
	/* every five seconds in which something was submitted: how much, and what it cost here */
	gGPUStat.submissions++;
	gGPUStat.commands += count;
	if (gGPUStat.since == 0) {
		gGPUStat.since = began;
	}
	absolutetime_to_nanoseconds(mach_absolute_time() - gGPUStat.since, &nanos);
	if (nanos >= 5 * NSEC_PER_SEC) {
		static uint64_t gSubmitLogWindows;
		static bool gLoggedRingSyncOnce;
		uint64_t flushing, waiting, taking, worked;
		uint32_t timed, by[7];
		uint32_t statWaits = __atomic_exchange_n(&gGPUStat.waits, 0u, __ATOMIC_RELAXED);
		uint32_t statOver = __atomic_exchange_n(&gGPUStat.over, 0u, __ATOMIC_RELAXED);
		uint64_t statWaitingTicks = __atomic_exchange_n(&gGPUStat.waiting, 0ull, __ATOMIC_RELAXED);
		uint64_t winNum = ++gSubmitLogWindows;

		absolutetime_to_nanoseconds(gGPUStat.flushing, &flushing);
		absolutetime_to_nanoseconds(statWaitingTicks, &waiting);
		absolutetime_to_nanoseconds(gGPUStat.taking, &taking);
		redwood_gpu_worked(&worked, &timed, by);
		uint64_t meanGpuUs = timed ? (worked / timed) : 0;
		bool hasRingSync = (gGPURingSyncWaits != 0 || gGPURingSyncSkipped != 0);
		bool firstRingSync = hasRingSync && !gLoggedRingSyncOnce;
		bool logWin = redwood_should_log_submit_window(winNum, meanGpuUs,
		    gGPURingSyncWaits + gGPURingSyncSkipped, firstRingSync, gpu_log != 0);

		if (gpu_log != 0) {
			uint64_t making;

			absolutetime_to_nanoseconds(gGPUStat.making, &making);
			IOLog("RedwoodGPU: buffers: %u made in %llu us each, %u kept ones given again (%llu MB kept)\n", gGPUStat.made,
			    gGPUStat.made ? making / NSEC_PER_USEC / gGPUStat.made : 0, gGPUStat.given_again, fKeptBytes >> 20);
		}
		if (logWin) {
			IOLog("RedwoodGPU: %u submissions in %llu ms: %u command buffers and %u buffers named, %llu KB out of the cache "
			    "in %llu us a submission; the GPU worked %llu us on each of %u (%u under 0.1 ms, %u under 0.25, %u under 0.5, "
			    "%u under 1, %u under 2, %u under 4, %u longer; %llu ms in all); %u waits of %llu us, %u over before they "
			    "began; %u IOSurfaces taken as buffers in %llu us each; %u buffers, %llu MB\n",
			    gGPUStat.submissions, nanos / NSEC_PER_MSEC, gGPUStat.commands, gGPUStat.buffers,
			    (gGPUStat.flushed >> 10) / gGPUStat.submissions, flushing / NSEC_PER_USEC / gGPUStat.submissions,
			    meanGpuUs, timed, by[0], by[1], by[2], by[3], by[4], by[5], by[6], worked / 1000,
			    statWaits, statWaits ? waiting / NSEC_PER_USEC / statWaits : 0, statOver,
			    gGPUStat.surfaces, gGPUStat.surfaces ? taking / NSEC_PER_USEC / gGPUStat.surfaces : 0, fBufferCount,
			    fBufferBytes >> 20);
		}
		if (gpu_log != 0 && (gGPUStat.host_ro_skipped || gGPUStat.host_track_skipped || gGPUStat.host_rw_flushed)) {
			IOLog("RedwoodGPU: host-cache/sub: rw_flushed=%llu KB ro_skipped=%llu KB track_skipped=%llu KB\n",
			    (gGPUStat.host_rw_flushed >> 10) / gGPUStat.submissions,
			    (gGPUStat.host_ro_skipped >> 10) / gGPUStat.submissions,
			    (gGPUStat.host_track_skipped >> 10) / gGPUStat.submissions);
		}
		if (gpu_log != 0) {
			redwood_log_worked_by();
		}
		if (gGPUFairMs != 0) {
			uint64_t waited;

			absolutetime_to_nanoseconds(gGPUFairWaited, &waited);
			IOLog("RedwoodGPU: %llu submissions waited for their program's last first (gpu_fair_ms=%u), %llu us each\n",
			    gGPUFairWaits, gGPUFairMs, gGPUFairWaits ? waited / 1000 / gGPUFairWaits : 0);
			gGPUFairWaits = gGPUFairWaited = 0;
		}
		if (hasRingSync) {
			if (logWin || firstRingSync) {
				uint64_t synced;

				absolutetime_to_nanoseconds(gGPURingSyncWaited, &synced);
				IOLog("RedwoodGPU: %llu Ring-0 compositor submits synced Ring-1 surfaces (gpu_ring_sync_ms=%u, fs_ms=%u, fs=%llu, fs_to=%llu, skipped=%llu), %llu us each\n",
				    gGPURingSyncWaits, gGPURingSyncMs,
				    __atomic_load_n(&gGPURingSyncFullscreenMs, __ATOMIC_RELAXED),
				    gGPURingSyncFsWaits, gGPURingSyncFsTimeouts, gGPURingSyncSkipped,
				    gGPURingSyncWaits ? synced / 1000 / gGPURingSyncWaits : 0);
				gLoggedRingSyncOnce = true;
			}
			gGPURingSyncWaits = gGPURingSyncWaited = gGPURingSyncSkipped = 0;
			gGPURingSyncFsWaits = gGPURingSyncFsTimeouts = 0;
		}
		if (gpu_va != 0) {
			/*
			 * The address space itself, because nothing else said anything about it: what
			 * argument buffers and heaps are built on is that this allocator holds, and
			 * "lost" and "refused" are the two ways it stops holding (bsd/dev/
			 * redwood_adreno.c, redwood_gpu_address_free).
			 */
			uint64_t used, largest, lost;
			uint32_t live, refused;
			unsigned holes, most;

			redwood_gpu_space(&used, &live, &largest, &holes, &most, &lost, &refused);
			IOLog("RedwoodGPU: addresses: %llu MB in %u buffers, longest run free %llu MB, %u holes "
			    "(%u at most, of 1024), %llu KB lost, %u allocations refused\n", used >> 20, live,
			    largest >> 20, holes, most, lost >> 10, refused);
		}
		gGPUStat.since = 0;
		gGPUStat.flushing = 0;
		gGPUStat.taking = 0;
		gGPUStat.flushed = 0;
		gGPUStat.host_ro_skipped = 0;
		gGPUStat.host_track_skipped = 0;
		gGPUStat.host_rw_flushed = 0;
		gGPUStat.submissions = 0;
		gGPUStat.commands = 0;
		gGPUStat.buffers = 0;
		gGPUStat.surfaces = 0;
		gGPUStat.made = 0;
		gGPUStat.given_again = 0;
		gGPUStat.making = 0;
	}
	IOLockUnlock(gGPULock);
	if (zbatch.count != 0) {
		gpuZeroPoolSubmitBatch(&zbatch);
	}
	ret = request->fence != 0 ? kIOReturnSuccess : kIOReturnTimeout;
out:
	if (pool_slot >= 0) {
		redwood_submit_pool_release(&fSubmitPoolMask, pool_slot);
	} else {
		if (bos != NULL) {
			IODelete(bos, struct msm_gem_submit_bo, request->nr_bos);
		}
		if (cmds != NULL) {
			IODelete(cmds, struct msm_gem_submit_cmd, request->nr_cmds);
		}
	}
	return ret;
}

/* Pixels of the caller's (32 bits each, blue first) copied to the panel: for a test to show what it has drawn. */
IOReturn
RedwoodGPUUserClient::show(const struct redwood_show * request)
{
	uint64_t size = (uint64_t) request->rowBytes * request->height;
	uint8_t * pixels;
	IOReturn ret = kIOReturnSuccess;

	if (request->width == 0 || request->width > 4096 || request->height == 0 || request->height > 4096 ||
	    request->rowBytes < 4 * request->width) {
		return kIOReturnBadArgument;
	}
	pixels = (uint8_t *) IOMallocData(size);
	if (pixels == NULL) {
		return kIOReturnNoMemory;
	}
	if (copyin((user_addr_t) request->pixels, pixels, size) != 0) {
		ret = kIOReturnVMError;
	} else {
		MiniIOMobileFramebufferShow(pixels, request->width, request->height, request->rowBytes);
	}
	IOFreeData(pixels, size);
	return ret;
}

IOReturn
RedwoodGPUUserClient::clientMemoryForType(UInt32 type, IOOptionBits * options, IOMemoryDescriptor ** memory)
{
	struct gpu_buffer * b;
	IOReturn ret = kIOReturnBadArgument;

	IOLockLock(gGPULock);
	b = buffer(type);
	if (b != NULL) {
		b->memory->retain();
		b->seen = true;
		*memory = b->memory;
		*options = 0;
		ret = kIOReturnSuccess;
	}
	IOLockUnlock(gGPULock);
	return ret;
}

IOReturn
RedwoodGPUUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments * args,
    IOExternalMethodDispatch * dispatch, OSObject * target, void * reference)
{
	union {
		struct msm_param param;
		struct msm_gem_new gemNew;
		struct msm_gem_info gemInfo;
		struct msm_gem_cpu_prep cpuPrep;
		struct msm_gem_submit submit;
		struct msm_wait_fence waitFence;
		struct msm_gem_madvise madvise;
		struct msm_submitqueue queue;
		struct msm_submitqueue_query query;
		struct drm_gem_close close;
		struct redwood_surface surface;
		struct redwood_host host;
		struct redwood_show show;
		struct redwood_worked worked;
	} r;
	size_t size = args->structureInputSize;
	struct gpu_buffer * b;
	IOReturn ret = kIOReturnSuccess;
	uint64_t zero = 0, patience, waitBegan;

	if (args->structureInput != NULL && size >= 8 && ((const uint32_t *) args->structureInput)[0] == kTunnelMagic) {
		return tunnel((const uint32_t *) args->structureInput, size);  /* the pipeline-cache export (gExport) */
	}
	if (args->structureInput == NULL || size > sizeof(r) || fBuffers == NULL) {
		return kIOReturnBadArgument;
	}
	if (!redwood_gpu_ready() && selector != kRedwoodShow) {
		return kIOReturnNotReady;                       /* given back: the run is ending */
	}
	bzero(&r, sizeof(r));
	memcpy(&r, args->structureInput, size);

	switch (selector) {
	case kMsmGetParam:
		ret = redwood_gpu_parameter(r.param.param, &r.param.value) ? kIOReturnSuccess : kIOReturnBadArgument;
		break;
	case kMsmSetParam:                              /* the program's name, for Linux's lists of who uses the GPU */
	case kMsmGemCpuFini:
	case kMsmSubmitQueueClose:
		break;
	case kMsmGemNew:
		ret = gemNew(&r.gemNew);
		break;
	case kMsmGemInfo:
		ret = gemInfo(&r.gemInfo);
		break;
	case kMsmGemCpuPrep:                            /* is the GPU done with a buffer: with every submission that named it */
		/*
		 * Snapshot the buffer/surface fences under a brief gGPULock critical section, deduplicate them,
		 * and execute the actual microsecond-precision wait lock-free outside gGPULock so Ring-1 CPU_PREP
		 * never stalls Ring-0 compositor submits on gGPULock.
		 */
		{
			uint32_t rawFences[3] = { 0, 0, 0 };
			uint32_t uniqFences[3] = { 0, 0, 0 };
			uint32_t reportFence = 0;
			uint32_t ucnt;

			IOLockLock(gGPULock);
			b = buffer(r.cpuPrep.handle);
			reportFence = b != NULL ? b->fence : redwood_gpu_last();
			if (dada_gpu_rings()) {
				rawFences[0] = reportFence;
				if (b == NULL) {
					rawFences[0] = dada_gpu_last_on(0);
					rawFences[1] = dada_gpu_last_on(1);
				} else if (b->surface != NULL) {
					rawFences[1] = b->surface->drawnOn[0];
					rawFences[2] = b->surface->drawnOn[1];
				}
			} else {
				if (b != NULL && b->surface != NULL && (int32_t)(b->surface->drawn - reportFence) > 0) {
					reportFence = b->surface->drawn;
				}
				rawFences[0] = reportFence;
			}
			IOLockUnlock(gGPULock);

			ucnt = redwood_dedup_fences(rawFences, 3u, uniqFences);
			bool pending = false;
			for (uint32_t i = 0; i < ucnt; i++) {
				if (!redwood_gpu_done(uniqFences[i])) {
					pending = true;
					reportFence = uniqFences[i];
					break;
				}
			}
			if (!pending) {
				break;
			}
			waitBegan = mach_absolute_time();
			patience = (r.cpuPrep.op & MSM_PREP_NOSYNC) ? 0 : microsecondsUntil(&r.cpuPrep.timeout);
			if (!gpuWaitListLockFree(uniqFences, ucnt, patience)) {
				ret = kIOReturnBusy;
				if (patience == 0 && !(r.cpuPrep.op & MSM_PREP_NOSYNC)) {
					waitOver(&r.cpuPrep.timeout, reportFence);
				}
			}
			slowWait("cpu-prep", waitBegan);
		}
		break;
	case kMsmGemSubmit:
		ret = submit(&r.submit);
		break;
	case kMsmWaitFence:
		/*
		 * Lock-free fast path: redwood_gpu_done() reads the non-cacheable scratch fence word directly,
		 * and microsecondsUntil() preserves sub-millisecond WaitFence slices without truncating to 0
		 * or triggering spurious waitOver() ("over before it began") storms.
		 */
		if (redwood_gpu_done(r.waitFence.fence)) {
			break;
		}
		waitBegan = mach_absolute_time();
		patience = microsecondsUntil(&r.waitFence.timeout);
		if (!gpuWaitLockFree(r.waitFence.fence, patience)) {
			ret = kIOReturnTimeout;
			if (patience == 0) {
				waitOver(&r.waitFence.timeout, r.waitFence.fence);
			}
		}
		slowWait("fence", waitBegan);
		break;
	case kMsmGemMadvise:
		r.madvise.retained = 1;
		break;
	case kMsmSubmitQueueNew:
		r.queue.id = ++fNextQueue;
		break;
	case kMsmSubmitQueueQuery:                      /* how often the GPU has faulted on this client's commands */
		if (r.query.data != 0 && r.query.len >= sizeof(zero)) {
			copyout(&zero, (user_addr_t) r.query.data, sizeof(zero));
		}
		break;
	case kDrmGemClose: {
		struct gpu_zpool_batch zbatch = {};

		IOLockLock(gGPULock);
		b = buffer(r.close.handle);
		if (b == NULL) {
			ret = kIOReturnBadArgument;
		} else {
			freeBuffer(b, &zbatch);
			reap(&zbatch);
		}
		IOLockUnlock(gGPULock);
		gpuZeroPoolSubmitBatch(&zbatch);
		break;
	}
	case kRedwoodGPUWorked:
		/*
		 * Under gGPULock because redwood_gpu_worked() calls gpu_times(), which reads the
		 * scratch page and advances the same counters the submit path advances -- and
		 * submit() holds this lock while it does exactly that. The output goes back
		 * through the common copy at the end of this method, so a caller that passes a
		 * struct of this size in gets it filled on the way out; one that passes fewer
		 * bytes gets as many as it asked for, and the rest of the numbers are lost with
		 * the reset, which is the one way to misuse this request.
		 */
		IOLockLock(gGPULock);
		redwood_gpu_worked(&r.worked.microseconds, &r.worked.submissions, r.worked.by);
		IOLockUnlock(gGPULock);
		break;
	case kRedwoodSurface: {
		static uint32_t said;
		uint32_t asked = r.surface.handle;

		ret = surfaceBuffer(&r.surface);
		/* (every refusal of the first forty; routine successes only under gpu_log!=0) */
		if (said < 40 && (ret != kIOReturnSuccess || (gpu_log != 0 && said < 12))) {
			said++;
			IOLog("RedwoodGPU: surface %u%s for pid %d: %#x (%ux%u '%c%c%c%c', %u a row, offset %u, %llu bytes)\n",
			    r.surface.surface, asked == kRedwoodDescribe ? " described" : "", proc_selfpid(), ret, r.surface.width,
			    r.surface.height, (char) (r.surface.pixelFormat >> 24), (char) (r.surface.pixelFormat >> 16),
			    (char) (r.surface.pixelFormat >> 8), (char) r.surface.pixelFormat, r.surface.rowBytes,
			    r.surface.offset, r.surface.size);
		}
		break;
	}
	case kRedwoodShow:
		ret = show(&r.show);
		break;
	case kRedwoodHost:
		ret = hostBuffer(&r.host);
		break;
	default:
		IOLog("RedwoodGPU: request %#x (%zu bytes) is not known here\n", selector, size);
		ret = kIOReturnUnsupported;
		break;
	}
	if (ret == kIOReturnSuccess && args->structureOutput != NULL) {
		if (args->structureOutputSize > size) {
			args->structureOutputSize = (uint32_t) size;
		}
		memcpy(args->structureOutput, &r, args->structureOutputSize);
	}
	return ret;
}

void
RedwoodGPUUserClient::snapshotMemTotals(uint32_t * clients_out, uint64_t * bo_bytes_out, uint64_t * kept_bytes_out)
{
	uint32_t clients = 0;
	uint64_t boBytes = 0, keptBytes = 0;

	if (gGPULock != NULL) {
		IOLockLock(gGPULock);
		for (uint32_t i = 0; i < GPU_CLIENTS; i++) {
			RedwoodGPUUserClient * c = gGPUClients[i];
			if (c == NULL || c->fClosed) {
				continue;
			}
			clients++;
			boBytes += c->fBufferBytes;
			keptBytes += c->fKeptBytes;
		}
		IOLockUnlock(gGPULock);
	}
	if (clients_out != NULL) {
		*clients_out = clients;
	}
	if (bo_bytes_out != NULL) {
		*bo_bytes_out = boBytes;
	}
	if (kept_bytes_out != NULL) {
		*kept_bytes_out = keptBytes;
	}
}

uint64_t
RedwoodGPUUserClient::jetsamReclaimAll(void)
{
	uint64_t freed = 0;

	if (hakios_dada_gpu_ready()) {
		hakios_dada_gpu_note_vm_reclaim();
	}
	freed += gpuZeroPoolDrainTry();
	freed += MiniIOSurfaceDrainKept(true);
	if (gGPULock == NULL || !IOLockTryLock(gGPULock)) {
		return freed;
	}
	IOMemoryDescriptor * releaseList[64];
	uint32_t releaseCount = 0;
	bool needTlbFlush = false;

	for (uint32_t i = 0; i < GPU_CLIENTS; i++) {
		RedwoodGPUUserClient * c = gGPUClients[i];
		if (c == NULL || c->fClosed) {
			continue;
		}
		c->reap(NULL);
		for (uint32_t k = 0; k < GPU_KEPT && releaseCount < 64u; k++) {
			struct gpu_kept * kept = &c->fKept[k];
			if (kept->memory == NULL) {
				continue;
			}
			if (redwood_gpu_ready()) {
				if (hakios_dada_gpu_ready()) {
					dada_gpu_unmap_deferred(kept->address, kept->size);
				} else {
					redwood_gpu_unmap(kept->address, kept->size);
				}
				redwood_gpu_address_free(kept->address, kept->size);
				needTlbFlush = true;
			}
			releaseList[releaseCount++] = kept->memory;
			freed += kept->size;
			kept->memory = NULL;
			c->fKeptBytes -= kept->size;
		}
	}
	if (needTlbFlush && redwood_gpu_ready() && hakios_dada_gpu_ready()) {
		dada_gpu_tlb_flush();
	}
	IOLockUnlock(gGPULock);
	for (uint32_t r = 0; r < releaseCount; r++) {
		releaseList[r]->release();
	}
	return freed;
}

extern "C" uint64_t
redwood_gpu_jetsam_reclaim(void)
{
	if (__atomic_load_n(&gGPUMemGuard, __ATOMIC_RELAXED) == 0u) {
		return 0;
	}
	uint64_t freed = RedwoodGPUUserClient::jetsamReclaimAll();
	__atomic_fetch_add(&gGPUMemStatW67.jetsam_cnt, 1ull, __ATOMIC_RELAXED);
	if (freed != 0) {
		__atomic_fetch_add(&gGPUMemStatW67.jetsam_bytes, freed, __ATOMIC_RELAXED);
	}
	return freed;
}

static int
sysctl_redwood_gpu_mem_stats SYSCTL_HANDLER_ARGS
{
	char buf[512];
	uint32_t clients = 0;
	uint64_t boBytes = 0, keptBytes = 0, zpoolBytes = 0;

	(void)oidp;
	(void)arg1;
	(void)arg2;
	if (req->newptr != USER_ADDR_NULL) {
		return EPERM;
	}
	RedwoodGPUUserClient::snapshotMemTotals(&clients, &boBytes, &keptBytes);
	if (gZeroPoolLock != NULL) {
		IOLockLock(gZeroPoolLock);
		zpoolBytes = gZeroPoolCore.big.ready_bytes + gZeroPoolCore.big.pending_bytes +
		    gZeroPoolCore.big.in_flight_bytes + gZeroPoolCore.mid.ready_bytes +
		    gZeroPoolCore.mid.pending_bytes + gZeroPoolCore.mid.in_flight_bytes;
		IOLockUnlock(gZeroPoolLock);
	}
	uint64_t availMb = redwood_gpu_pages_to_mb_w67((uint64_t) memorystatus_available_pages, PAGE_SIZE);
	uint64_t wiredMb = redwood_gpu_pages_to_mb_w67((uint64_t) vm_page_wire_count, PAGE_SIZE);
	uint64_t totalMb = max_mem >> 20;
	int len = snprintf(buf, sizeof(buf),
	    "acct=%u guard=%u clients=%u bo_mb=%llu kept_mb=%llu zpool_mb=%llu "
	    "avail_mb=%llu wired_mb=%llu total_mb=%llu "
	    "credit_ok=%llu credit_err=%llu take_ok=%llu take_err=%llu "
	    "disown_ok=%llu disown_err=%llu prewarm_ok=%llu prewarm_err=%llu "
	    "reclaim_cnt=%llu reclaim_mb=%llu jetsam_cnt=%llu jetsam_mb=%llu guard_deny=%llu last_err=%#x",
	    __atomic_load_n(&gGPULedgerAcct, __ATOMIC_RELAXED),
	    __atomic_load_n(&gGPUMemGuard, __ATOMIC_RELAXED),
	    clients,
	    (unsigned long long)(boBytes >> 20),
	    (unsigned long long)(keptBytes >> 20),
	    (unsigned long long)(zpoolBytes >> 20),
	    (unsigned long long)availMb,
	    (unsigned long long)wiredMb,
	    (unsigned long long)totalMb,
	    (unsigned long long)__atomic_load_n(&gGPUMemStatW67.credit_ok, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gGPUMemStatW67.credit_err, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gGPUMemStatW67.take_ok, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gGPUMemStatW67.take_err, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gGPUMemStatW67.disown_ok, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gGPUMemStatW67.disown_err, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gGPUMemStatW67.prewarm_ok, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gGPUMemStatW67.prewarm_err, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gGPUMemStatW67.reclaim_cnt, __ATOMIC_RELAXED),
	    (unsigned long long)(__atomic_load_n(&gGPUMemStatW67.reclaim_bytes, __ATOMIC_RELAXED) >> 20),
	    (unsigned long long)__atomic_load_n(&gGPUMemStatW67.jetsam_cnt, __ATOMIC_RELAXED),
	    (unsigned long long)(__atomic_load_n(&gGPUMemStatW67.jetsam_bytes, __ATOMIC_RELAXED) >> 20),
	    (unsigned long long)__atomic_load_n(&gGPUMemStatW67.guard_deny, __ATOMIC_RELAXED),
	    __atomic_load_n(&gGPUMemStatW67.last_err, __ATOMIC_RELAXED));
	if (len < 0) {
		return EINVAL;
	}
	size_t outLen = (size_t) len < sizeof(buf) ? (size_t) len + 1 : sizeof(buf);
	return SYSCTL_OUT(req, buf, outLen);
}

static SYSCTL_UINT(_hw, OID_AUTO, nx789j_gpu_ledger_acct,
    CTLFLAG_RW | CTLFLAG_LOCKED,
    &gGPULedgerAcct, 0, "RedwoodGPU Wave-67 per-task kIOMemoryLedgerTagGraphics footprint accounting (1=on, 0=off)");
static SYSCTL_UINT(_hw, OID_AUTO, nx789j_gpu_mem_guard,
    CTLFLAG_RW | CTLFLAG_LOCKED,
    &gGPUMemGuard, 0, "RedwoodGPU Wave-67 proactive reclaim + wired headroom anti-respring guard (1=on, 0=off)");
static int
sysctl_redwood_gpu_hang_stats SYSCTL_HANDLER_ARGS
{
	char buf[384];

	(void)oidp;
	(void)arg1;
	(void)arg2;
	if (req->newptr != USER_ADDR_NULL) {
		return EPERM;
	}
	uint32_t r0_s = __atomic_load_n(&gGPURingHang[0].state, __ATOMIC_ACQUIRE);
	uint32_t r1_s = __atomic_load_n(&gGPURingHang[1].state, __ATOMIC_ACQUIRE);
	uint32_t d0 = redwood_gpu_ready() ? redwood_gpu_completed_on(0u) : 0u;
	uint32_t d1 = redwood_gpu_ready() ? redwood_gpu_completed_on(1u) : 0u;
	int len = snprintf(buf, sizeof(buf),
	    "r0(hung=%u state=%u latch=%u heal=%u busy=%u snap=%u stuck=%u done=%u) "
	    "r1(hung=%u state=%u latch=%u heal=%u busy=%u snap=%u stuck=%u done=%u) reports=%u",
	    r0_s & 1u, r0_s,
	    __atomic_load_n(&gGPURingHang[0].latch_count, __ATOMIC_RELAXED),
	    __atomic_load_n(&gGPURingHang[0].heal_count, __ATOMIC_RELAXED),
	    __atomic_load_n(&gGPURingHang[0].busy_skip_count, __ATOMIC_RELAXED),
	    __atomic_load_n(&gGPURingHang[0].snap_done, __ATOMIC_RELAXED),
	    __atomic_load_n(&gGPURingHang[0].stuck_fence, __ATOMIC_RELAXED),
	    d0,
	    r1_s & 1u, r1_s,
	    __atomic_load_n(&gGPURingHang[1].latch_count, __ATOMIC_RELAXED),
	    __atomic_load_n(&gGPURingHang[1].heal_count, __ATOMIC_RELAXED),
	    __atomic_load_n(&gGPURingHang[1].busy_skip_count, __ATOMIC_RELAXED),
	    __atomic_load_n(&gGPURingHang[1].snap_done, __ATOMIC_RELAXED),
	    __atomic_load_n(&gGPURingHang[1].stuck_fence, __ATOMIC_RELAXED),
	    d1,
	    __atomic_load_n(&gGPUHangReportCount, __ATOMIC_RELAXED));
	if (len < 0) {
		return EINVAL;
	}
	size_t outLen = (size_t) len < sizeof(buf) ? (size_t) len + 1 : sizeof(buf);
	return SYSCTL_OUT(req, buf, outLen);
}

static SYSCTL_PROC(_hw, OID_AUTO, nx789j_gpu_mem_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_redwood_gpu_mem_stats, "A", "RedwoodGPU Wave-67 memory ledger & anti-respring guard stats");
static SYSCTL_PROC(_hw, OID_AUTO, nx789j_gpu_hang_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_redwood_gpu_hang_stats, "A", "RedwoodGPU Wave-96 per-ring self-healing hang tracker stats");
