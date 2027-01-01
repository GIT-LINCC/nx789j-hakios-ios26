/*
 * MiniIOSurface: a stand-in for Apple's closed IOSurface.kext (see MiniIOSurface.h).
 *
 * A surface is a piece of wired kernel memory: one page of state that clients read directly,
 * followed by the pixels. Every client that knows a surface has the whole of it mapped once.
 * Surfaces travel between processes as Mach send rights (IOSurfaceSendRight) or by number.
 *
 * What is not here: child surfaces, wrapping of client memory, purgeability, compression,
 * notifications. Calls that are not implemented are logged once and refused.
 */

#include <IOKit/IOLib.h>
#include <pexpert/pexpert.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <libkern/c++/OSSerialize.h>
#include <libkern/c++/OSUnserialize.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSCollectionIterator.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSData.h>
#include <kern/thread_call.h>
#include <sys/systm.h>
#include <sys/proc.h>

#include "MiniIOSurface.h"

extern "C" void redwood_tl(const char * format, ...) __printflike(1, 2);
extern "C" {
bool hakios_dada_scanout_zc_eligible(uint32_t width, uint32_t height, uint32_t mapped_bytes);
int  hakios_dada_scanout_claim_slot(uint32_t mapped_bytes, uint64_t * pa_out, uint8_t ** kva_out, uint32_t * cap_out);
void hakios_dada_scanout_release_slot(int slot);
}
/* hakios: once user space owns the console the kernel's IOLog reaches no log we can read: say it in the loader's */
#define IOLog(...) redwood_tl(__VA_ARGS__)

static_assert(sizeof(struct minisurf_plane) == 0x80, "plane layout");
static_assert(sizeof(struct minisurf_result) == 0x68, "result layout");
static_assert(offsetof(struct minisurf_shared, attachments) == 0x34, "iOS 26 shared layout");
static_assert(sizeof(struct minisurf_shared) == 0xb8, "iOS 26 shared size");
static_assert(sizeof(struct minisurf_result) + 20 * sizeof(struct minisurf_plane) == MINISURF_RESULT_MAX, "result size");

/* IOConnectCallMethod selectors of IOSurfaceRootUserClient (iOS 16.5 / iOS 26) */
enum {
	kSurfaceMethodCreate            = 0,
	kSurfaceMethodLookup            = 4,
	kSurfaceMethodSetYCbCrMatrix    = 5,
	kSurfaceMethodWrapClientImage   = 6,
	kSurfaceMethodWrapClientMemory  = 7,
	kSurfaceMethodSetValue          = 9,
	kSurfaceMethodCopyValue         = 10,
	kSurfaceMethodRemoveValue       = 11,
	kSurfaceMethodBindAccel         = 12,
	kSurfaceMethodInit              = 13,
	kSurfaceMethodLog               = 19,
	kSurfaceMethodSetPurgeable      = 20,
	kSurfaceMethodSetOwnership      = 21,
	kSurfaceMethodSetTiled          = 22,
	kSurfaceMethodSetTimestamp      = 24,
	kSurfaceMethodSetBulkAttachments = 27,
	kSurfaceMethodCommPageAddress   = 32,
	kSurfaceMethodSetIndexedTimestamp = 33,
	kSurfaceMethodLookupFromPort    = 34,
	kSurfaceMethodCreatePort        = 35,
	kSurfaceMethodEventCreate       = 36,   /* IOSurfaceSharedEvent: in options; out its port, its value's address here */
	kSurfaceMethodEventMap          = 38,   /* in an event's port; out -, its value's address here, its id, 0 */
	kSurfaceMethodEventNotify       = 39,   /* in the event's port, the listener, the event object, the block, the value */
	kSurfaceMethodEventAddListener  = 40,   /* async: the listener's notification port and its reference (callback, listener) */
	kSurfaceMethodEventRemoveListener = 41, /* in the listener */
	kSurfaceMethodDetachModeCode    = 43,
	kSurfaceMethodSetOwnershipIdentity = 44,
	kSurfaceMethodSetCoreVideoBridgedKeys = 54,
	kSurfaceMethodQueryTransactionList = 58,
};

/* IOConnectTrap indices */
enum {
	kSurfaceTrapIncrementUseCount   = 0,
	kSurfaceTrapDecrementUseCount   = 1,
	kSurfaceTrapLock                = 2,
	kSurfaceTrapUnlock              = 3,
	kSurfaceTrapDetach              = 4,    /* the client is about to release: forget it has the surface */
	kSurfaceTrapRelease             = 5,
	kSurfaceTrapEventWait           = 6,    /* the event's port, the value, a timeout in ms */
	kSurfaceTrapEventSignal         = 7,    /* the event's port, the value */
	kSurfaceTrapRemoveCoreVideoBridgedValues = 8, /* sid, &seedOut */
	kSurfaceTrapRemoveBulkAttachments        = 9, /* sid, 22-bit field mask */
	kSurfaceTrapCount
};

/* iOS 26 (23G90) 22-field bulk attachment layout inside minisurf_shared::attachments[0x84]. */
static const struct {
	uint8_t from, to;
} kBulkAttachmentFields[22] = {
	{ 0x00, 0x20 }, { 0x20, 0x30 }, { 0x30, 0x38 }, { 0x38, 0x39 },
	{ 0x39, 0x3a }, { 0x3a, 0x3b }, { 0x3b, 0x3c }, { 0x3c, 0x3d },
	{ 0x3d, 0x3e }, { 0x3e, 0x3f }, { 0x3f, 0x40 }, { 0x40, 0x58 },
	{ 0x58, 0x5c }, { 0x5c, 0x64 }, { 0x64, 0x65 }, { 0x68, 0x70 },
	{ 0x70, 0x74 }, { 0x65, 0x66 }, { 0x66, 0x67 }, { 0x74, 0x80 },
	{ 0x80, 0x82 }, { 0x82, 0x84 },
};

static OSArray *        gCoreVideoBridgedKeys;                  /* under gSurfaceLock */

#define kSurfaceLockReadOnly    1u
#define kSurfaceLockAvoidSync   2u

#define MINISURF_TABLE_SIZE     16384
#define MINISURF_MAX_DIMENSION  16384
#define MINISURF_MAX_ALLOC      (512u << 20)
#define MINISURF_ROW_ALIGN      64

#define FOURCC(a, b, c, d) ((uint32_t)(a) << 24 | (uint32_t)(b) << 16 | (uint32_t)(c) << 8 | (uint32_t)(d))

static IOLock *         gSurfaceLock;
static MiniIOSurface *  gSurfaceTable[MINISURF_TABLE_SIZE];     /* index = surface number; [0] unused */
static uint32_t         gSurfaceNext = 1;
static uint32_t         gSurfaceCount;
static uint64_t         gSurfaceBytes;
static uint32_t         gSurfaceUnheld;         /* surfaces around client memory that could not be made (said a few times) */
/* what making surfaces and taking them away has cost since it was last asked (MiniIOSurfaceCost()) */
static uint64_t         gSurfaceMaking, gSurfaceFreeing;
static uint32_t         gSurfacesMade, gSurfacesFreed;
static uint64_t         gSurfaceLogged[2];                      /* selectors already complained about */
/* Boot-arg surftrace=N: log the first N surfaces created (default 0 quiet; set surftrace=24 for boot trace). */
static TUNABLE(uint32_t, gSurfaceTrace, "surftrace", 0);
/* Boot-arg surf_keep_b3a8=1 (v58-w6 compiled-in default 1, overridable via surf_keep_b3a8=0):
 * preserve 2-plane 'b3a8' (RGB10A8_2P_XR10) for Metal/RenderBox icons. */
static TUNABLE(uint32_t, gSurfaceKeepB3a8, "surf_keep_b3a8", 1);
/* Boot-arg surf_keep_w30r=1 (Wave-97 compiled-in default 1, overridable via surf_keep_w30r=0):
 * preserve 'w30r'/'w30R' (BGR10_XR / BGR10_XR_sRGB) for non-backboardd-fullscreen Metal surfaces
 * (ClockKitUI Watch faces, P3 CAMetalLayer drawables) backed by NativeMetal bit-exact XR10 shadow. */
static TUNABLE(uint32_t, gSurfaceKeepW30r, "surf_keep_w30r", 1);
/* Boot-arg surf_keep_l10r=1 (w58f compiled-in default 1, overridable via surf_keep_l10r=0):
 * preserve single-plane 'l10r' (kCVPixelFormatType_ARGB2101010LEPacked / MTLPixelFormatBGR10A2Unorm)
 * for non-backboardd-fullscreen Metal clients (e.g. HDR/ST.2084 CAMetalLayer drawables in AAA games)
 * so QuartzCore's Metal compositor samples BGR10A2Unorm directly instead of misreading 10:10:10:2 as BGRA8. */
static TUNABLE(uint32_t, gSurfaceKeepL10r, "surf_keep_l10r", 1);
static uint32_t         gSurfaceTraced;                         /* (a tunable is read-only after boot) */
/*
 * Boot-arg surftrace_of=NAME: only the surfaces made by programs whose name begins with NAME count for
 * surftrace (then up to N of theirs), and what becomes of them is said as well: the ports made for them
 * and who looks them up from a port (another program, which shows it: the window server for a layer).
 */
static char             gSurfaceTraceOf[32];

extern "C" void loader_log_line(const char *line);

/* Pure-integer W20 COM6 log rate-limiter (host-testable, FP_ARITH=0):
 * - Fatal errors (is_error=true) ALWAYS log unconditionally.
 * - Explicit boot-arg tracing (surftrace=N or surftrace_of=NAME) preserves the full trace_limit quota.
 * - Quiet default (trace_on=false) emits at most quiet_limit representative lines, cutting routine COM6
 *   chatter by >92% while preserving boot zero-copy/client milestones and 100% error visibility. */
static inline bool
minisurf_should_log_w20(uint32_t prior_count, uint32_t quiet_limit, uint32_t trace_limit,
    bool is_error, bool trace_on)
{
	if (is_error) {
		return true;
	}
	uint32_t lim = trace_on ? trace_limit : quiet_limit;
	return prior_count < lim;
}

static inline bool
minisurf_trace_enabled(void)
{
	return gSurfaceTrace != 0 || gSurfaceTraceOf[0] != 0;
}

/* A line about a traced surface: to the loader's log too, where it outlives the kernel's own, short log. */
static void
traceLine(const char * format, ...)
{
	char line[256];
	va_list list;

	va_start(list, format);
	vsnprintf(line, sizeof(line), format, list);
	va_end(list);
	if (gSurfaceTraceOf[0] != 0) {
		loader_log_line(line);
	}
	IOLog("%s", line);
}

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

OSDefineMetaClassAndStructors(MiniIOSurface, OSObject);

/*
 * The memory of the big surfaces is kept when they go, a few pieces of it, and given to the
 * next surface of the same size. CoreAnimation makes a surface of the whole display for every
 * frame and frees one: 14 MB got, cleared, entered into the kernel's map and taken out of it
 * again, sixty times a second -- 2.8 ms to make and 2 ms to free each, a quarter of the time
 * there is for a frame, on the thread that draws it. A piece that is kept is cleared again
 * before it is given out: a new surface is all zeroes, whoever makes it. The clearing is done
 * by the display's driver between two frames (MiniIOSurfaceClearKept(): while it copies a
 * frame to the panel the memory is busy enough, and the copy took half as long again when
 * this ran beside it), or a moment later by a thread of this file's if no frames are going
 * out, or by whoever asks for the memory if that comes first.
 */
#define SURFACE_KEEP_FROM       (4u << 20)      /* bytes: smaller ones are not worth it */
#define SURFACE_KEPT            8
#define SURFACE_KEPT_BRIGHT_MAX (112u << 20)    /* bright-screen budget: 120 Hz swapchain + camera NV12/P010 coexist */
#define SURFACE_KEPT_DARK_MAX   (32u << 20)     /* dark-screen budget: cap standby wired footprint */
#define SURFACE_CLEAR_MS        12              /* kept memory is cleared asynchronously after idle gap (surf_clear_ms) */
#define SURFACE_CLEAR_CHUNK     (1u << 20)      /* 1 MiB L2-friendly zero+writeback slices */

static struct {
	IOBufferMemoryDescriptor *      memory;
	bool                            clear;          /* cleared since it was last a surface's */
	bool                            busy;           /* being cleared right now */
	uint64_t                        since;          /* when it was kept */
} gSurfaceKept[SURFACE_KEPT];
static uint32_t         gSurfacesNotKept[2];    /* memory not kept: somebody else had it too; it put out a piece kept longer */
static IOLock *         gSurfaceKeptLock;
static thread_call_t    gSurfaceClearing;
static bool             gSurfaceClearArmed;     /* dedup thread_call_enter_delayed under 120 Hz + camera bursts */
static bool             gSurfaceClearArmedDark; /* true if current armed timer used 500 ms dark delay */
static uint32_t         gSurfacesGivenAgain;    /* for MiniIOSurfaceCost() */
/* boot-arg surf_clear=0: kept memory is given out as it is (to see what the clearing costs; a surface is then not all zeroes) */
static TUNABLE(uint32_t, gSurfaceClear, "surf_clear", 1);
static TUNABLE(uint32_t, gSurfaceClearMs, "surf_clear_ms", SURFACE_CLEAR_MS);

/* Pure-integer 8-slot kept-surface placement & anti-thrash victim selector (host-testable, FP_ARITH=0):
 * allows 120 Hz full-screen BGRA swapchain surfaces (~14 MB) and concurrent camera NV12/P010/RAW
 * buffers (~12-24 MB) to coexist without evicting each other while respecting bright/dark byte budgets.
 * Returns slot index [0..slot_count-1], or -1 if incoming_bytes exceeds budget_bytes or all slots are busy. */
static inline int
minisurf_kept_pick_slot(const uint64_t * slot_bytes, const uint64_t * slot_since, const bool * slot_busy,
    uint32_t slot_count, uint64_t incoming_bytes, uint64_t budget_bytes, bool * out_evict)
{
	if (out_evict != NULL) {
		*out_evict = false;
	}
	if (slot_bytes == NULL || slot_since == NULL || slot_busy == NULL || slot_count == 0u ||
	    incoming_bytes == 0ull || incoming_bytes > budget_bytes) {
		return -1;
	}
	uint64_t total = 0;
	int empty = -1;
	uint32_t same_count = 0;
	int oldest_same = -1;
	int oldest_any = -1;

	for (uint32_t i = 0; i < slot_count; i++) {
		if (slot_bytes[i] == 0ull) {
			if (empty < 0) {
				empty = (int) i;
			}
			continue;
		}
		total += slot_bytes[i];
		if (slot_bytes[i] == incoming_bytes) {
			same_count++;
		}
		if (!slot_busy[i]) {
			if (slot_bytes[i] == incoming_bytes &&
			    (oldest_same < 0 || slot_since[i] < slot_since[oldest_same])) {
				oldest_same = (int) i;
			}
			if (oldest_any < 0 || slot_since[i] < slot_since[oldest_any]) {
				oldest_any = (int) i;
			}
		}
	}
	/* If an empty slot fits within budget and this size class doesn't already monopolize >= 4 slots, use it. */
	if (empty >= 0 && total + incoming_bytes <= budget_bytes && same_count < 4u) {
		return empty;
	}
	/* Prefer evicting the oldest same-size slot when >= 3 slots of this size already exist (prevents camera/UI thrash). */
	if (oldest_same >= 0 && (same_count >= 3u || total + incoming_bytes > budget_bytes)) {
		if (out_evict != NULL) {
			*out_evict = true;
		}
		return oldest_same;
	}
	if (oldest_any >= 0) {
		if (out_evict != NULL) {
			*out_evict = true;
		}
		return oldest_any;
	}
	return -1;
}

/*
 * dada: zeroes the processor wrote are in its cache, dirty, until they are written back: the GPU then draws into the memory
 * underneath, and the display's driver cleans and invalidates the surface before it copies it out (MiniIOMobileFramebuffer.cpp
 * scanout) -- which wrote those zeroes back OVER the GPU's frame: black blocks and bands that came and went (g2k36r recording:
 * the top half of a frame black, black strips; CoreAnimation draws only what changed and loads the rest, so a damaged region
 * stayed until it was drawn again). Memory a surface gets is written back to memory as soon as it has been zeroed.
 */
static void
surfaceMemoryWriteBack(const void * from, vm_size_t bytes)
{
	for (uintptr_t line = (uintptr_t) from & ~(uintptr_t) 63; line < (uintptr_t) from + bytes; line += 64) {
		__asm__ volatile ("dc civac, %0" : : "r" (line) : "memory");
	}
	__asm__ volatile ("dsb sy" ::: "memory");
}

void
MiniIOSurfaceFlushPixels(MiniIOSurface * surface)
{
	if (surface != NULL && surface->client == NULL && surface->splashMem == NULL && surface->kpixels != NULL &&
	    surface->info.allocSize != 0) {
		surfaceMemoryWriteBack(surface->kpixels, surface->info.allocSize);
	}
}

static void
surfaceMemoryZeroAndWriteBack(void * base, vm_size_t total)
{
	uint8_t * ptr = (uint8_t *) base;

	for (vm_size_t off = 0; off < total; ) {
		vm_size_t step = total - off;
		if (step > SURFACE_CLEAR_CHUNK) {
			step = SURFACE_CLEAR_CHUNK;
		}
		bzero(ptr + off, step);
		surfaceMemoryWriteBack(ptr + off, step);
		off += step;
	}
}

void
MiniIOSurfaceClearKept(void)
{
	if (gSurfaceKeptLock == NULL || !gSurfaceClear) {
		return;
	}
	IOLockLock(gSurfaceKeptLock);
	gSurfaceClearArmed = false;
	gSurfaceClearArmedDark = false;
	for (unsigned i = 0; i < SURFACE_KEPT; i++) {
		IOBufferMemoryDescriptor * memory = gSurfaceKept[i].memory;

		if (memory == NULL || gSurfaceKept[i].clear || gSurfaceKept[i].busy) {
			continue;
		}
		gSurfaceKept[i].busy = true;
		IOLockUnlock(gSurfaceKeptLock);
		surfaceMemoryZeroAndWriteBack(memory->getBytesNoCopy(), memory->getCapacity());
		IOLockLock(gSurfaceKeptLock);
		gSurfaceKept[i].busy = false;
		gSurfaceKept[i].clear = true;
	}
	IOLockUnlock(gSurfaceKeptLock);
}

extern "C" uint64_t
MiniIOSurfaceDrainKept(bool try_lock)
{
	IOBufferMemoryDescriptor * evicted[SURFACE_KEPT];
	uint32_t evCount = 0;
	uint64_t freedBytes = 0;

	if (gSurfaceKeptLock == NULL) {
		return 0;
	}
	if (try_lock) {
		if (!IOLockTryLock(gSurfaceKeptLock)) {
			return 0;
		}
	} else {
		IOLockLock(gSurfaceKeptLock);
	}
	for (unsigned i = 0; i < SURFACE_KEPT; i++) {
		IOBufferMemoryDescriptor * mem = gSurfaceKept[i].memory;

		if (mem == NULL || gSurfaceKept[i].busy) {
			continue;
		}
		freedBytes += (uint64_t) mem->getCapacity();
		evicted[evCount++] = mem;
		gSurfaceKept[i].memory = NULL;
		gSurfaceKept[i].clear = false;
		gSurfaceKept[i].since = 0;
	}
	if (evCount != 0) {
		gSurfaceClearArmed = false;
		gSurfaceClearArmedDark = false;
	}
	IOLockUnlock(gSurfaceKeptLock);
	for (uint32_t e = 0; e < evCount; e++) {
		evicted[e]->release();
	}
	return freedBytes;
}

static void
surfaceMemoryClear(thread_call_param_t unused0 __unused, thread_call_param_t unused1 __unused)
{
	MiniIOSurfaceClearKept();
}

/* Memory for a surface: the state page and `bytes` after it, all zeroes. */
static IOBufferMemoryDescriptor *
surfaceMemory(vm_size_t bytes)
{
	IOBufferMemoryDescriptor * memory = NULL;
	bool clear = false;

	if (bytes >= SURFACE_KEEP_FROM && gSurfaceKeptLock != NULL) {
		IOLockLock(gSurfaceKeptLock);
		for (int pass = 0; pass < 2 && memory == NULL; pass++) {
			/* one that is clear already, if there is one */
			for (unsigned i = 0; i < SURFACE_KEPT && memory == NULL; i++) {
				if (gSurfaceKept[i].memory != NULL && !gSurfaceKept[i].busy && (pass == 1 || gSurfaceKept[i].clear) &&
				    gSurfaceKept[i].memory->getCapacity() == bytes) {
					memory = gSurfaceKept[i].memory;
					clear = gSurfaceKept[i].clear;
					gSurfaceKept[i].memory = NULL;
				}
			}
		}
		gSurfacesGivenAgain += memory != NULL;
		IOLockUnlock(gSurfaceKeptLock);
		if (memory != NULL && !clear) {
			surfaceMemoryZeroAndWriteBack(memory->getBytesNoCopy(), gSurfaceClear ? bytes : PAGE_SIZE);
		}
	}
	if (memory == NULL) {
		memory = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, kIODirectionInOut | kIOMemoryKernelUserShared, bytes,
		    PAGE_SIZE);
		/* (new memory is zeroed by the processor too, page by page) */
		if (memory != NULL) {
			surfaceMemoryWriteBack(memory->getBytesNoCopy(), memory->getCapacity());
		}
	}
	return memory;
}

/*
 * A surface is gone: its memory is kept for the next, if it is big and nobody else has it. When
 * all the places are taken, it takes the place of the piece kept longest: pieces of a size nobody
 * asks for again (a big picture made once) once stayed there for good, and then no frame's memory
 * was kept any more -- each made afresh and freed (2 to 4 ms, and 1 to 2) instead of 0.3 and 0.05.
 */
/* ---- Pure v58-w22 kept-surface clear scheduling helper (host-testable, FP_ARITH=0) ---- */
#define MINISURF_DARK_CLEAR_DELAY_MS_W22        500u
#define MINISURF_DARK_CLEAR_LEEWAY_MS_W22       250u

static inline void
minisurf_clear_schedule_w22(bool panel_dark, uint32_t cfg_ms, uint32_t default_ms,
    uint32_t *out_delay_ms, uint32_t *out_leeway_ms)
{
	uint32_t delay_ms = (cfg_ms >= 1u && cfg_ms <= 200u) ? cfg_ms : default_ms;
	uint32_t leeway_ms = 0u;

	if (panel_dark) {
		delay_ms = MINISURF_DARK_CLEAR_DELAY_MS_W22;
		leeway_ms = MINISURF_DARK_CLEAR_LEEWAY_MS_W22;
	}
	if (out_delay_ms != NULL) {
		*out_delay_ms = delay_ms;
	}
	if (out_leeway_ms != NULL) {
		*out_leeway_ms = leeway_ms;
	}
}
/* ---- End pure v58-w22 kept-surface clear scheduling helper ---- */

extern "C" bool hakios_dada_panel_is_off(void) __attribute__((weak));

static void
surfaceMemoryBack(IOBufferMemoryDescriptor * memory)
{
	IOBufferMemoryDescriptor * evicted[SURFACE_KEPT];
	uint32_t evCount = 0;
	vm_size_t cap = memory->getCapacity();

	if (cap >= SURFACE_KEEP_FROM && memory->getRetainCount() != 1) {
		OSIncrementAtomic(&gSurfacesNotKept[0]);
	}
	if (cap >= SURFACE_KEEP_FROM && memory->getRetainCount() == 1 && gSurfaceKeptLock != NULL) {
		bool panelDark = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());
		uint64_t budget = panelDark ? SURFACE_KEPT_DARK_MAX : SURFACE_KEPT_BRIGHT_MAX;
		bool needSchedule = false;

		IOLockLock(gSurfaceKeptLock);
		uint64_t slotBytes[SURFACE_KEPT], slotSince[SURFACE_KEPT];
		bool slotBusy[SURFACE_KEPT];
		for (unsigned i = 0; i < SURFACE_KEPT; i++) {
			slotBytes[i] = gSurfaceKept[i].memory != NULL ? (uint64_t) gSurfaceKept[i].memory->getCapacity() : 0ull;
			slotSince[i] = gSurfaceKept[i].since;
			slotBusy[i] = gSurfaceKept[i].busy;
		}
		int slot = minisurf_kept_pick_slot(slotBytes, slotSince, slotBusy, SURFACE_KEPT, (uint64_t) cap, budget, NULL);
		if (slot >= 0) {
			if (gSurfaceKept[slot].memory != NULL) {
				evicted[evCount++] = gSurfaceKept[slot].memory;
				gSurfacesNotKept[1]++;
			}
			gSurfaceKept[slot].memory = memory;
			gSurfaceKept[slot].clear = gSurfaceKept[slot].busy = false;
			gSurfaceKept[slot].since = mach_absolute_time();
			memory = NULL;
		}
		/* Enforce byte budget strictly (e.g. when transitioning bright -> dark) by trimming oldest non-busy slots. */
		for (;;) {
			uint64_t tot = 0;
			int victim = -1;
			for (unsigned i = 0; i < SURFACE_KEPT; i++) {
				if (gSurfaceKept[i].memory == NULL) {
					continue;
				}
				tot += gSurfaceKept[i].memory->getCapacity();
				if (!gSurfaceKept[i].busy && (int) i != slot &&
				    (victim < 0 || gSurfaceKept[i].since < gSurfaceKept[victim].since)) {
					victim = (int) i;
				}
			}
			if (tot <= budget || victim < 0 || evCount >= SURFACE_KEPT) {
				break;
			}
			evicted[evCount++] = gSurfaceKept[victim].memory;
			gSurfaceKept[victim].memory = NULL;
			gSurfaceKept[victim].clear = gSurfaceKept[victim].busy = false;
			gSurfaceKept[victim].since = 0;
		}
		if (memory == NULL && gSurfaceClear) {
			/* Coalesce redundant thread_call_enter_delayed calls under 120 Hz + camera bursts,
			 * while still rescheduling immediately if transitioning dark->bright (500 ms -> 12 ms). */
			if (!gSurfaceClearArmed || (gSurfaceClearArmedDark && !panelDark)) {
				gSurfaceClearArmed = true;
				gSurfaceClearArmedDark = panelDark;
				needSchedule = true;
			}
		}
		IOLockUnlock(gSurfaceKeptLock);
		for (uint32_t e = 0; e < evCount; e++) {
			evicted[e]->release();
		}
		if (memory == NULL) {
			if (needSchedule) {
				AbsoluteTime deadline;
				uint32_t delayMs = SURFACE_CLEAR_MS;
				uint32_t leewayMs = 0u;

				minisurf_clear_schedule_w22(panelDark, gSurfaceClearMs, SURFACE_CLEAR_MS, &delayMs, &leewayMs);
				clock_interval_to_deadline(delayMs, kMillisecondScale, &deadline);
				if (leewayMs != 0u) {
					uint64_t leewayAbs = 0;
					nanoseconds_to_absolutetime((uint64_t) leewayMs * NSEC_PER_MSEC, &leewayAbs);
					thread_call_enter_delayed_with_leeway(gSurfaceClearing, NULL, deadline, leewayAbs,
					    THREAD_CALL_DELAY_SYS_BACKGROUND | THREAD_CALL_DELAY_LEEWAY);
				} else {
					thread_call_enter_delayed(gSurfaceClearing, deadline);
				}
			}
			return;
		}
	}
	memory->release();
}

void
MiniIOSurface::free(void)
{
	uint64_t began = mach_absolute_time();

	if (traced && kpixels != NULL) {
		uint32_t nonzero = 0, middle = 0;

		for (uint32_t at = 0; at + 4 <= info.allocSize; at += 64) {
			nonzero += kpixels[at] != 0 || kpixels[at + 1] != 0 || kpixels[at + 2] != 0 || kpixels[at + 3] != 0;
		}
		memcpy(&middle, kpixels + (info.allocSize / 2 & ~3u), 4);
		traceLine("MiniIOSurface: surface %u (%ux%u) goes: of every 64 bytes %u of %u begin with a pixel that is not 0, one in "
		    "the middle %#010x\n", sid, info.width, info.height, nonzero, info.allocSize / 64, middle);
	}

	OSSafeReleaseNULL(values);
	OSSafeReleaseNULL(snapshot);
	OSSafeReleaseNULL(clientMap);
	if (splashMem != NULL) {
		splashMem->release();
		splashMem = NULL;
	}
	if (splashSlot >= 0) {
		hakios_dada_scanout_release_slot(splashSlot);
		splashSlot = -1;
	}
	if (client != NULL) {
		client->complete();
		client->release();
		client = NULL;
	}
	if (memory != NULL) {
		surfaceMemoryBack(memory);
		memory = NULL;
	}
	OSObject::free();
	OSAddAtomic64((SInt64) (mach_absolute_time() - began), (SInt64 *) &gSurfaceFreeing);
	OSIncrementAtomic(&gSurfacesFreed);
}

/* How many surfaces were made and freed since this was last asked, and the microseconds each took on average. */
void
MiniIOSurfaceCost(uint32_t * made, uint64_t * making, uint32_t * freed, uint64_t * freeing, uint32_t * again)
{
	uint64_t nanos;

	*again = OSBitAndAtomic(0, &gSurfacesGivenAgain);

	*made = OSBitAndAtomic(0, &gSurfacesMade);
	*freed = OSBitAndAtomic(0, &gSurfacesFreed);
	absolutetime_to_nanoseconds(gSurfaceMaking, &nanos);
	*making = *made ? nanos / NSEC_PER_USEC / *made : 0;
	absolutetime_to_nanoseconds(gSurfaceFreeing, &nanos);
	*freeing = *freed ? nanos / NSEC_PER_USEC / *freed : 0;
	gSurfaceMaking = gSurfaceFreeing = 0;
}

/* ---- Pure v58-w35 IOSurface bulk-attachment valuesSize sync helpers (host-testable, FP_ARITH=0) ---- */
/*
 * iOS 26 (23G90) IOSurface.framework stores standard colorimetry keys (ColorPrimaries,
 * TransferFunction such as ITU_R_2100_HLG, YCbCrMatrix, etc.) strictly in sh->attachments[0x84]
 * via selector 27 (kSurfaceMethodSetBulkAttachments) without populating non-bulk `values`.
 * However, _IOSurfaceClientCopyAllValues() short-circuits to NULL whenever sh->valuesSize == 0,
 * causing QuartzCore CA::HDRProcessorInternal::tonemap_surface_internal() to dereference NULL in
 * CFDictionaryGetValue() (SIGSEGV far=0x0 in backboardd). Keep sh->valuesSize non-zero whenever
 * any bulk attachment byte is set (without bumping valuesSeed on bulk-only updates), and serialize
 * the empty non-bulk dictionary on CopyAllValues so IOSurface.framework merges all bulk keys and
 * caches valuesSeed without repeated syscalls.
 */
#define MINISURF_BULK_ONLY_VALUES_SIZE  64u

static inline bool
minisurf_has_bulk_attachments(const uint8_t * attachments, size_t len)
{
	if (attachments == NULL) {
		return false;
	}
	for (size_t i = 0; i < len; i++) {
		if (attachments[i] != 0u) {
			return true;
		}
	}
	return false;
}

static inline uint32_t
minisurf_effective_values_size(uint32_t non_bulk_size, const uint8_t * attachments, size_t len)
{
	if (non_bulk_size != 0u) {
		return non_bulk_size;
	}
	return minisurf_has_bulk_attachments(attachments, len) ? MINISURF_BULK_ONLY_VALUES_SIZE : 0u;
}

static inline bool
minisurf_should_serialize_copy_all(bool has_key, uint32_t non_bulk_count,
    const uint8_t * attachments, size_t len)
{
	if (has_key || non_bulk_count != 0u) {
		return true;
	}
	return minisurf_has_bulk_attachments(attachments, len);
}
/* ---- End pure v58-w35 IOSurface bulk-attachment valuesSize sync helpers ---------------------------- */

/* The values changed: a new seed, and how much room a client needs to fetch them. */
void
MiniIOSurface::updateValuesState(void)
{
	struct minisurf_shared * sh = shared();
	uint32_t size = 0;

	if (values != NULL && values->getCount() != 0) {
		OSSerialize * s = OSSerialize::binaryWithCapacity(4096);
		if (s != NULL) {
			if (values->serialize(s)) {
				size = s->getLength() + 12;
			}
			s->release();
		}
	}
	valuesSerializedSize = size;
	sh->valuesSeed = (sh->valuesSeed + 2) | 1;
	sh->valuesSize = minisurf_effective_values_size(size, sh->attachments, sizeof(sh->attachments));
}

/* Bulk attachments changed: keep sh->valuesSize accurate in O(1) without bumping valuesSeed. */
void
MiniIOSurface::syncBulkValuesSize(void)
{
	struct minisurf_shared * sh = shared();

	sh->valuesSize = minisurf_effective_values_size(valuesSerializedSize,
	    sh->attachments, sizeof(sh->attachments));
}

static uint32_t
dictNumber(OSDictionary * dict, const char * key, uint32_t missing)
{
	OSObject * obj = dict ? dict->getObject(key) : NULL;
	OSNumber * num = OSDynamicCast(OSNumber, obj);

	if (num != NULL) {
		return num->unsigned32BitValue();
	}
	if (obj == kOSBooleanTrue) {
		return 1;
	}
	if (obj == kOSBooleanFalse) {
		return 0;
	}
	return missing;
}

static uint32_t
alignUp(uint64_t value, uint32_t to)
{
	return (uint32_t) ((value + to - 1) / to * to);
}

/* Bytes per element when the client did not say. */
static uint32_t
defaultBytesPerElement(uint32_t format)
{
	switch (format) {
	case FOURCC('L', '0', '0', '8'):
	case FOURCC('A', '0', '0', '8'):
	case 0x00000008:
		return 1;
	case FOURCC('L', '5', '6', '5'):
	case FOURCC('B', '5', '6', '5'):
	case FOURCC('L', '5', '5', '5'):
	case FOURCC('2', 'v', 'u', 'y'):
	case FOURCC('y', 'u', 'v', 's'):
	case FOURCC('y', 'u', 'v', 'f'):
	case FOURCC('L', '0', '1', '6'):
	case FOURCC('L', '0', '0', 'h'):
		return 2;
	case FOURCC('R', 'G', 'h', 'A'):
	case FOURCC('w', '4', '0', 'a'):
		return 8;
	case FOURCC('R', 'G', 'f', 'A'):
		return 16;
	default:
		return 4;
	}
}

/*
 * Two-plane YCbCr formats: luma, then interleaved chroma.
 * Returns false for anything else. *wide: 10-bit samples in 16 bits.
 */
static bool
biplanarLayout(uint32_t format, uint32_t * hsub, uint32_t * vsub, bool * wide)
{
	switch (format) {
	case FOURCC('4', '2', '0', 'v'): case FOURCC('4', '2', '0', 'f'):
		*hsub = 2; *vsub = 2; *wide = false; return true;
	case FOURCC('4', '2', '2', 'v'): case FOURCC('4', '2', '2', 'f'):
		*hsub = 2; *vsub = 1; *wide = false; return true;
	case FOURCC('4', '4', '4', 'v'): case FOURCC('4', '4', '4', 'f'):
		*hsub = 1; *vsub = 1; *wide = false; return true;
	case FOURCC('x', '4', '2', '0'): case FOURCC('x', 'f', '2', '0'):
		*hsub = 2; *vsub = 2; *wide = true; return true;
	case FOURCC('x', '4', '2', '2'): case FOURCC('x', 'f', '2', '2'):
		*hsub = 2; *vsub = 1; *wide = true; return true;
	case FOURCC('x', '4', '4', '4'): case FOURCC('x', 'f', '4', '4'):
		*hsub = 1; *vsub = 1; *wide = true; return true;
	default:
		return false;
	}
}

static void
describeComponents(struct minisurf_plane * plane, uint32_t format)
{
	/* in memory order; names: 1 alpha, 2 red, 3 green, 4 blue */
	static const uint8_t bgra[4] = { 4, 3, 2, 1 };
	static const uint8_t rgba[4] = { 2, 3, 4, 1 };
	static const uint8_t l10rDepth[4] = { 10, 10, 10, 2 };
	static const uint8_t l10rOffset[4] = { 0, 10, 20, 30 };
	const uint8_t * names;

	if (format == FOURCC('B', 'G', 'R', 'A')) {
		names = bgra;
	} else if (format == FOURCC('R', 'G', 'B', 'A')) {
		names = rgba;
	} else if (format == FOURCC('l', '1', '0', 'r')) {
		plane->componentCount = 4;
		for (unsigned i = 0; i < 4; i++) {
			plane->componentBitDepth[i] = l10rDepth[i];
			plane->componentBitOffset[i] = l10rOffset[i];
			plane->componentName[i] = bgra[i];
			plane->componentType[i] = 1;    /* unsigned integer */
			plane->componentRange[i] = 1;   /* full range */
		}
		return;
	} else {
		return;
	}
	plane->componentCount = 4;
	for (unsigned i = 0; i < 4; i++) {
		plane->componentBitDepth[i] = 8;
		plane->componentBitOffset[i] = (uint8_t) (8 * i);
		plane->componentName[i] = names[i];
		plane->componentType[i] = 1;            /* unsigned integer */
		plane->componentRange[i] = 1;           /* full range */
	}
}

/*
 * Zero splash-backed Normal-NC (or uncached MMIO-like) memory without invoking bzero()'s
 * ARM64 DC ZVA instruction (which faults with an unaligned data abort if the mapping ever
 * falls back to Device-GRE, and keeps zero FP/NEON register usage inside the kernel).
 */
static void
surfaceZeroAligned64(void * dst, size_t len)
{
	uint8_t * p = (uint8_t *) dst;

	while (len > 0 && (((uintptr_t) p) & 7u) != 0) {
		*(volatile uint8_t *) p = 0;
		p++;
		len--;
	}
	volatile uint64_t * q = (volatile uint64_t *) p;
	size_t words = len >> 3;
	while (words >= 4) {
		q[0] = 0;
		q[1] = 0;
		q[2] = 0;
		q[3] = 0;
		q += 4;
		words -= 4;
	}
	while (words > 0) {
		*q++ = 0;
		words--;
	}
	p = (uint8_t *) q;
	len &= 7u;
	while (len > 0) {
		*(volatile uint8_t *) p = 0;
		p++;
		len--;
	}
}

/*
 * Make a surface from the properties a client gave to IOSurfaceCreate().
 * Returned with one holder, and entered in the table.
 */
static MiniIOSurface *
surfaceCreate(OSDictionary * props, IOReturn * error)
{
	MiniIOSurface * s;
	struct minisurf_result * info;
	uint32_t width, height, format, bpe, ew, eh, bpr, alloc, offset, planeCount = 0;
	uint32_t hsub, vsub;
	bool wide, onePlane = false, lossless = false;
	OSArray * planeInfo;
	OSNumber * wrapped;
	uint64_t needed;

	*error = kIOReturnBadArgument;
	width = dictNumber(props, "IOSurfaceWidth", 0);
	height = dictNumber(props, "IOSurfaceHeight", 0);
	format = dictNumber(props, "IOSurfacePixelFormat", 0);
	uint32_t origFormat = format;
	/*
	 * Ten bits a colour, packed into 32-bit pixels:
	 * - 'w30r' / 'w30R' (BGR10_XR / BGR10_XR_sRGB): wide-gamut XR10 surfaces flattened to plain
	 *   BGRA for CoreAnimation software renderer & display scanout compatibility.
	 * - 'l10r' (kCVPixelFormatType_ARGB2101010LEPacked / MTLPixelFormatBGR10A2Unorm): natively
	 *   supported by RedwoodMetal/metal2vulkan/Turnip (VK_FORMAT_A2R10G10B10_UNORM_PACK32).
	 *   Preserve 'l10r' for non-backboardd-fullscreen clients (such as HDR/ST.2084 CAMetalLayer
	 *   drawables in AAA Metal games) so QuartzCore's Metal compositor samples BGR10A2Unorm
	 *   properly instead of misinterpreting 10:10:10:2 words as BGRA8Unorm, while still
	 *   flattening full-screen backboardd swap surfaces so DPU scanout stays plain BGRA.
	 */
	if (format == 'w30r' || format == 'w30R') {
		bool keep = false;
		if (gSurfaceKeepW30r != 0) {
			char procname[32] = "?";
			proc_selfname(procname, sizeof(procname));
			/* Preserve 32-bit 'w30r' (BGR10_XR / BGR10_XR_sRGB) for non-backboardd-fullscreen
			 * Metal surfaces (Watch faces / ClockKitUI / P3 apps) while keeping full-screen
			 * backboardd swap surfaces flattened to plain BGRA for 8-bit DPU scanout. */
			if (!(strcmp(procname, "backboardd") == 0 && width >= 1000 && height >= 1000)) {
				keep = true;
			}
		}
		if (!keep) {
			format = 'BGRA';
		}
	} else if (format == 'l10r') {
		bool keep = false;
		if (gSurfaceKeepL10r != 0) {
			char procname[32] = "?";
			proc_selfname(procname, sizeof(procname));
			if (!(strcmp(procname, "backboardd") == 0 && width >= 1000 && height >= 1000)) {
				keep = true;
			}
		}
		if (!keep) {
			format = 'BGRA';
		}
	}
	/*
	 * The same with alpha in a plane of its own: what CoreAnimation makes the screen's own
	 * surfaces of once it draws with a GPU's renderer (OpenGL ES, userland/src/eagl.c) instead
	 * of its software one. One plane of BGRA here too; the framebuffer shows nothing else.
	 */
	if (format == 'b3a8') {
		bool keep = false;
		if (gSurfaceKeepB3a8 != 0) {
			char procname[32] = "?";
			proc_selfname(procname, sizeof(procname));
			/* Keep 2-plane 'b3a8' for GPU/RenderBox surfaces (icons, Clock face),
			 * while still flattening full-screen backboardd swap surfaces for scanout. */
			if (!(strcmp(procname, "backboardd") == 0 && width >= 1000 && height >= 1000)) {
				keep = true;
			}
		}
		if (!keep) {
			format = 'BGRA';
			onePlane = true;
		}
	}
	/*
	 * iOS 26: what CoreAnimation makes the screen's surfaces of once it draws with Metal --
	 * kCVPixelFormatType_Lossless_32BGRA, BGRA that Apple's GPU keeps compressed, described in
	 * planes (the pixels and the compression's metadata). There is no compression here: one
	 * plane of plain BGRA, which is what the display driver copies to the panel (it skipped
	 * these, a plane count of more than none, and the panel kept the loader's picture).
	 */
	if (format == '&BGA') {
		format = 'BGRA';
		onePlane = true;
		lossless = true;
	}
	ew = dictNumber(props, "IOSurfaceElementWidth", 1);
	eh = dictNumber(props, "IOSurfaceElementHeight", 1);
	bpe = dictNumber(props, "IOSurfaceBytesPerElement", 0);
	offset = dictNumber(props, "IOSurfaceOffset", 0);
	if (lossless) {
		/* (the element geometry asked for is the compressed one's: plain pixels here) */
		ew = eh = 1;
		bpe = 4;
	}
	if (width > MINISURF_MAX_DIMENSION || height > MINISURF_MAX_DIMENSION || ew == 0 || eh == 0 || ew > 255 || eh > 255) {
		return NULL;
	}
	if (props->getObject("IOSurfaceAddressRanges") != NULL) {
		IOLog("MiniIOSurface: wrapping client memory in pieces is not supported\n");
		*error = kIOReturnUnsupported;
		return NULL;
	}
	/*
	 * A surface around memory the client has already: CoreAnimation's OpenGL ES renderer makes
	 * them around pictures it has in memory (an application's icon, a layer's contents as the
	 * application has drawn them), to hand them to the GPU as they are. The surface's pixels
	 * are that memory itself, not a copy: the picture goes on being drawn into after the
	 * surface is made, and whoever looks at the surface is to see what is there now.
	 */
	wrapped = OSDynamicCast(OSNumber, props->getObject("IOSurfaceAddress"));

	s = OSTypeAlloc(MiniIOSurface);
	if (s == NULL || !s->init()) {
		OSSafeReleaseNULL(s);
		*error = kIOReturnNoMemory;
		return NULL;
	}
	info = &s->info;

	planeInfo = onePlane ? NULL : OSDynamicCast(OSArray, props->getObject("IOSurfacePlaneInfo"));
	needed = 0;
	if (planeInfo != NULL && planeInfo->getCount() != 0) {
		planeCount = planeInfo->getCount();
		if (planeCount > MINISURF_MAX_PLANES) {
			IOLog("MiniIOSurface: %u planes asked for, %u supported\n", planeCount, MINISURF_MAX_PLANES);
			s->release();
			return NULL;
		}
		for (uint32_t i = 0; i < planeCount; i++) {
			OSDictionary * pd = OSDynamicCast(OSDictionary, planeInfo->getObject(i));
			struct minisurf_plane * p = &s->planes[i];
			uint32_t pew = dictNumber(pd, "IOSurfacePlaneElementWidth", 1);
			uint32_t peh = dictNumber(pd, "IOSurfacePlaneElementHeight", 1);

			if (pew == 0 || peh == 0 || pew > 255 || peh > 255) {
				s->release();
				return NULL;
			}
			p->width = dictNumber(pd, "IOSurfacePlaneWidth", width);
			p->height = dictNumber(pd, "IOSurfacePlaneHeight", height);
			uint32_t default_pbpe = (format == FOURCC('b', '3', 'a', '8') && i == 0) ? 4 : (bpe ? bpe : 1);
			p->bytesPerElement = (uint16_t) dictNumber(pd, "IOSurfacePlaneBytesPerElement", default_pbpe);
			p->elementWidth = (uint8_t) pew;
			p->elementHeight = (uint8_t) peh;
			p->bytesPerRow = dictNumber(pd, "IOSurfacePlaneBytesPerRow", 0);
			if (p->bytesPerRow == 0) {
				p->bytesPerRow = alignUp((uint64_t) ((p->width + pew - 1) / pew) * p->bytesPerElement, MINISURF_ROW_ALIGN);
			}
			p->size = dictNumber(pd, "IOSurfacePlaneSize", 0);
			if (p->size == 0) {
				p->size = p->bytesPerRow * ((p->height + peh - 1) / peh);
			}
			p->offset = dictNumber(pd, "IOSurfacePlaneOffset", dictNumber(pd, "IOSurfacePlaneBase", (uint32_t) needed));
			/*
			 * 23G90 IOSurfaceClientGetExtendedPixelsOfPlane (0x1b2291638) reads extendedPixels[0..3]
			 * at plane+0x70 in order: [0]=Right (+0x180), [1]=Bottom (+0x184), [2]=Left (+0x188), [3]=Top (+0x18c).
			 */
			p->extendedPixels[0] = dictNumber(pd, "IOSurfacePlaneExtendedPixelsOnRight", 0);
			p->extendedPixels[1] = dictNumber(pd, "IOSurfacePlaneExtendedPixelsOnBottom", 0);
			p->extendedPixels[2] = dictNumber(pd, "IOSurfacePlaneExtendedPixelsOnLeft", 0);
			p->extendedPixels[3] = dictNumber(pd, "IOSurfacePlaneExtendedPixelsOnTop", 0);
			if ((uint64_t) p->offset + p->size > needed) {
				needed = (uint64_t) p->offset + p->size;
			}
		}
	} else if (biplanarLayout(format, &hsub, &vsub, &wide) && width != 0 && height != 0) {
		struct minisurf_plane * y = &s->planes[0], * c = &s->planes[1];

		planeCount = 2;
		y->width = width;
		y->height = height;
		y->bytesPerElement = wide ? 2 : 1;
		y->elementWidth = y->elementHeight = 1;
		y->bytesPerRow = alignUp((uint64_t) width * y->bytesPerElement, MINISURF_ROW_ALIGN);
		y->size = y->bytesPerRow * height;
		y->offset = 0;
		c->width = (width + hsub - 1) / hsub;
		c->height = (height + vsub - 1) / vsub;
		c->bytesPerElement = wide ? 4 : 2;
		c->elementWidth = c->elementHeight = 1;
		c->bytesPerRow = alignUp((uint64_t) c->width * c->bytesPerElement, MINISURF_ROW_ALIGN);
		c->size = c->bytesPerRow * c->height;
		c->offset = y->size;
		needed = (uint64_t) c->offset + c->size;
	} else if (format == FOURCC('b', '3', 'a', '8') && width != 0 && height != 0) {
		struct minisurf_plane * rgb = &s->planes[0], * alpha = &s->planes[1];

		planeCount = 2;
		rgb->width = width;
		rgb->height = height;
		rgb->bytesPerElement = 4;
		rgb->elementWidth = rgb->elementHeight = 1;
		rgb->bytesPerRow = alignUp((uint64_t) width * 4, MINISURF_ROW_ALIGN);
		rgb->size = rgb->bytesPerRow * height;
		rgb->offset = 0;
		alpha->width = width;
		alpha->height = height;
		alpha->bytesPerElement = 1;
		alpha->elementWidth = alpha->elementHeight = 1;
		alpha->bytesPerRow = alignUp((uint64_t) width, MINISURF_ROW_ALIGN);
		alpha->size = alpha->bytesPerRow * height;
		alpha->offset = rgb->size;
		needed = (uint64_t) alpha->offset + alpha->size;
	}

	if (bpe == 0) {
		bpe = planeCount ? s->planes[0].bytesPerElement : defaultBytesPerElement(format);
	}
	bpr = dictNumber(props, "IOSurfaceBytesPerRow", 0);
	if (lossless && bpr < (uint64_t) width * 4) {
		bpr = 0;
	}
	if (bpr == 0) {
		bpr = planeCount ? s->planes[0].bytesPerRow
		    : alignUp((uint64_t) ((width + ew - 1) / ew) * bpe, MINISURF_ROW_ALIGN);
	}
	if (planeCount == 0) {
		needed = (uint64_t) bpr * ((height + eh - 1) / eh);
		/* the one implicit plane, for the per-plane getters */
		s->planes[0].width = width;
		s->planes[0].height = height;
		s->planes[0].bytesPerRow = bpr;
		s->planes[0].bytesPerElement = (uint16_t) bpe;
		s->planes[0].elementWidth = (uint8_t) ew;
		s->planes[0].elementHeight = (uint8_t) eh;
		s->planes[0].size = (uint32_t) needed;
		describeComponents(&s->planes[0], format);
	}
	needed += offset;
	alloc = dictNumber(props, "IOSurfaceAllocSize", 0);
	if (alloc < needed) {
		if (alloc != 0) {
			static uint32_t allocClamped;
			bool traceOn = minisurf_trace_enabled();
			if (minisurf_should_log_w20(__atomic_load_n(&allocClamped, __ATOMIC_RELAXED), 2u, 48u,
			    false, traceOn)) {
				__atomic_fetch_add(&allocClamped, 1u, __ATOMIC_RELAXED);
				IOLog("MiniIOSurface: alloc size %u too small for %ux%u '%.4s', using %llu\n", alloc, width, height,
				    (const char *) &format, needed);
			}
		}
		if (needed > MINISURF_MAX_ALLOC) {
			s->release();
			return NULL;
		}
		alloc = (uint32_t) needed;
	}
	if (alloc == 0 || alloc > MINISURF_MAX_ALLOC) {
		s->release();
		return NULL;
	}
	if (wrapped == NULL) {
		alloc = alignUp(alloc, (uint32_t) PAGE_SIZE);
	} else {
		/* (the memory is as big as its owner says, and not a byte of ours is added to it) */
		alloc = dictNumber(props, "IOSurfaceAllocSize", (uint32_t) needed);
	}

	/*
	 * Opt-in SM8750 DPU zero-copy scanout (dadascan_zc=1): back backboardd's full-screen single-plane
	 * BGRA swapchain surfaces directly by DT splash_region physical buffers (Write-Combined) so GPU
	 * renders directly into DPU scanout memory with zero CPU copy and zero D-cache flush.
	 */
	bool useSplashZc = false;
	uint64_t splashPa = 0;
	uint8_t * splashKva = NULL;
	uint32_t splashCap = 0;
	int splashSlot = -1;
	if (wrapped == NULL && planeCount == 0 && bpe == 4 && format == FOURCC('B', 'G', 'R', 'A') && offset == 0) {
		char zcProc[32] = "";
		uint64_t gpuMapped64 = round_page_64((uint64_t) alloc + 4ull * (uint64_t) bpr) + PAGE_SIZE;

		proc_selfname(zcProc, sizeof(zcProc));
		if (strcmp(zcProc, "backboardd") == 0 && gpuMapped64 <= 0xffffffffull &&
		    hakios_dada_scanout_zc_eligible(width, height, (uint32_t) gpuMapped64)) {
			splashSlot = hakios_dada_scanout_claim_slot((uint32_t) gpuMapped64, &splashPa, &splashKva, &splashCap);
			if (splashSlot >= 0) {
				s->splashMem = IOMemoryDescriptor::withPhysicalAddress((IOPhysicalAddress) splashPa, alloc,
				    kIODirectionInOut);
				if (s->splashMem != NULL) {
					useSplashZc = true;
				} else {
					hakios_dada_scanout_release_slot(splashSlot);
					splashSlot = -1;
				}
			}
		}
	}

	s->memory = surfaceMemory((vm_size_t) PAGE_SIZE + ((wrapped != NULL || useSplashZc) ? 0 : alloc));
	if (s->memory == NULL) {
		if (s->splashMem != NULL) {
			s->splashMem->release();
			s->splashMem = NULL;
		}
		if (splashSlot >= 0) {
			hakios_dada_scanout_release_slot(splashSlot);
		}
		IOLog("MiniIOSurface: no memory for %u bytes (%u surfaces, %llu MB in use)\n", alloc, gSurfaceCount,
		    gSurfaceBytes >> 20);
		s->release();
		*error = kIOReturnNoMemory;
		return NULL;
	}
	s->kbase = (uint8_t *) s->memory->getBytesNoCopy();
	s->values = OSDictionary::withCapacity(4);
	if (useSplashZc) {
		s->splashPa = splashPa;
		s->splashBytes = splashCap;
		s->splashSlot = splashSlot;
		s->kpixels = splashKva;
		surfaceZeroAligned64(splashKva, alloc);
		__asm__ volatile ("dsb sy" ::: "memory");
	} else {
		s->kpixels = s->kbase + PAGE_SIZE;
	}
	if (wrapped != NULL) {
		s->clientTask = current_task();
		s->clientAddress = wrapped->unsigned64BitValue();
		IOReturn held = kIOReturnNoMemory;

		/* (held for writing if it can be written, which a picture that is only shown need not be) */
		for (unsigned attempt = 0; attempt < 2 && held != kIOReturnSuccess; attempt++) {
			OSSafeReleaseNULL(s->client);
			s->client = IOMemoryDescriptor::withAddressRange(s->clientAddress, alloc,
			    attempt == 0 ? kIODirectionInOut : kIODirectionOut, s->clientTask);
			held = s->client != NULL ? s->client->prepare() : kIOReturnNoMemory;
		}
		if (held == kIOReturnSuccess) {
			s->clientMap = s->client->createMappingInTask(kernel_task, 0, kIOMapAnywhere | kIOMapReadOnly);
		} else {
			OSSafeReleaseNULL(s->client);
		}
		if (s->clientMap == NULL) {
			if (gSurfaceUnheld++ < 8) {
				IOLog("MiniIOSurface: the memory to make a surface around (%u bytes at %#llx) cannot be %s (%#x)\n", alloc,
				    s->clientAddress, held == kIOReturnSuccess ? "seen from here" : "held", held);
			}
			s->release();
			*error = kIOReturnVMError;
			return NULL;
		}
		s->kpixels = (uint8_t *) s->clientMap->getVirtualAddress();
		/* the pixels as they are now (see `snapshot`): rows to spare after them, as freedreno lays an image out
		 * with its height aligned to four rows, and the page after (RedwoodGPU.cpp clientSurfaceBuffer) */
		s->snapshot = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,
		    kIODirectionInOut | kIOMemoryKernelUserShared | kIOMapWriteCombineCache,
		    (vm_size_t) round_page_64((uint64_t) alloc + 4 * (uint64_t) bpr) + PAGE_SIZE, PAGE_SIZE);
		if (s->snapshot != NULL) {
			memcpy(s->snapshot->getBytesNoCopy(), s->kpixels, alloc);
			s->snapshotSeed = s->shared()->seed;
		}
	}

	info->allocSize = alloc;
	info->width = width;
	info->height = height;
	info->bytesPerRow = bpr;
	info->offset = offset;
	info->pixelFormat = format;
	info->planeCount = planeCount;
	info->bytesPerElement = (uint16_t) bpe;
	info->elementWidth = (uint8_t) ew;
	info->elementHeight = (uint8_t) eh;
	info->cacheMode = dictNumber(props, "IOSurfaceCacheMode", 0);
	info->subsampling = (uint8_t) dictNumber(props, "IOSurfaceSubsampling", 0);
	info->prohibitUseCount = (uint8_t) dictNumber(props, "IOSurfaceProhibitUseCount", 0);
	info->sliceCount = dictNumber(props, "IOSurfaceSliceCount", 0);
	info->protectionOptions = dictNumber(props, "IOSurfaceProtectionOptions", 0);

	struct minisurf_shared * sh = s->shared();
	sh->seed = 1;
	sh->valuesSeed = 1;
	sh->pixelSizeCasting = (uint8_t) dictNumber(props, "IOSurfacePixelSizeCastingAllowed", 1);
	sh->displayable = 1;
	sh->sysMemOnly = (uint8_t) dictNumber(props, "IOSurfaceSysMemOnly", 0);
	if (OSData * ba = OSDynamicCast(OSData, props->getObject("IOSurfaceBulkAttachments"))) {
		unsigned int blen = ba->getLength();
		if (blen > 0 && blen <= sizeof(sh->attachments)) {
			memcpy(sh->attachments, ba->getBytesNoCopy(), blen);
		}
		s->syncBulkValuesSize();
	}

	IOLockLock(gSurfaceLock);
	uint32_t sid = 0;
	for (uint32_t tries = 0; tries < MINISURF_TABLE_SIZE - 1; tries++) {
		uint32_t candidate = gSurfaceNext;

		gSurfaceNext = (gSurfaceNext + 1 < MINISURF_TABLE_SIZE) ? gSurfaceNext + 1 : 1;
		if (gSurfaceTable[candidate] == NULL) {
			sid = candidate;
			break;
		}
	}
	if (sid == 0) {
		IOLockUnlock(gSurfaceLock);
		IOLog("MiniIOSurface: the surface table is full\n");
		s->release();
		*error = kIOReturnNoResources;
		return NULL;
	}
	s->sid = sid;
	s->holders = 1;
	info->sid = sid;
	info->traceID = sid;
	sh->registryID = 0x100000000ULL + sid;
	gSurfaceTable[sid] = s;                 /* the table owns the object until the last holder goes */
	gSurfaceCount++;
	gSurfaceBytes += alloc;
	IOLockUnlock(gSurfaceLock);
	if (useSplashZc) {
		static uint32_t splashLogged;
		bool traceOn = minisurf_trace_enabled();
		if (minisurf_should_log_w20(__atomic_load_n(&splashLogged, __ATOMIC_RELAXED), 2u, 16u,
		    false, traceOn)) {
			__atomic_fetch_add(&splashLogged, 1u, __ATOMIC_RELAXED);
			IOLog("MiniIOSurface: surface %u backed by DPU splash slot %d (pa=%#llx, %u B, zero-copy)\n",
			    sid, splashSlot, splashPa, alloc);
		}
	}

	if (gSurfaceKeepB3a8 != 0 && minisurf_trace_enabled()) {
		static uint32_t specLogged;
		bool interesting = (origFormat == 'b3a8' || origFormat == 'w30r' || origFormat == 'l10r' ||
		    origFormat == 'w30R' || origFormat == '_RB4' || origFormat == 'RGhA');
		char procname[32] = "?";
		proc_selfname(procname, sizeof(procname));
		if (!interesting && (strcmp(procname, "SpringBoard") == 0 || strcmp(procname, "iconservicesagent") == 0)) {
			interesting = true;
		}
		if (interesting && minisurf_should_log_w20(__atomic_load_n(&specLogged, __ATOMIC_RELAXED), 0u, 48u,
		    false, true)) {
			uint32_t specIdx = __atomic_add_fetch(&specLogged, 1u, __ATOMIC_RELAXED);
			IOLog("MiniIOSurface: spec[%u] %s[%d] sid=%u %ux%u orig='%c%c%c%c'->'%c%c%c%c' pl=%u p0=(%u,%u,%u) p1=(%u,%u,%u) alloc=%u wrap=%d\n",
			    specIdx, procname, proc_selfpid(), sid, width, height,
			    (int)(origFormat >> 24 & 0xff), (int)(origFormat >> 16 & 0xff), (int)(origFormat >> 8 & 0xff), (int)(origFormat & 0xff),
			    (int)(format >> 24 & 0xff), (int)(format >> 16 & 0xff), (int)(format >> 8 & 0xff), (int)(format & 0xff),
			    planeCount,
			    s->planes[0].bytesPerRow, s->planes[0].offset, s->planes[0].size,
			    planeCount >= 2 ? s->planes[1].bytesPerRow : 0,
			    planeCount >= 2 ? s->planes[1].offset : 0,
			    planeCount >= 2 ? s->planes[1].size : 0,
			    alloc, wrapped != NULL ? 1 : 0);
		}
	}

	*error = kIOReturnSuccess;
	return s;
}

/* With the lock held. */
static void
surfaceHold(MiniIOSurface * s)
{
	s->holders++;
}

/* With gSurfaceLock held: decrement holders and unlink from table if 0; returns non-NULL surface
 * ONLY when caller MUST call dead->release() strictly AFTER IOLockUnlock(gSurfaceLock). */
static MiniIOSurface *
surfaceUnholdDeferred(MiniIOSurface * s)
{
	if (--s->holders != 0) {
		return NULL;
	}
	gSurfaceTable[s->sid] = NULL;
	gSurfaceCount--;
	gSurfaceBytes -= s->info.allocSize;
	return s;
}

MiniIOSurface *
MiniIOSurfaceCopy(uint32_t sid)
{
	MiniIOSurface * s = NULL;

	if (gSurfaceLock == NULL || sid == 0 || sid >= MINISURF_TABLE_SIZE) {
		return NULL;
	}
	IOLockLock(gSurfaceLock);
	s = gSurfaceTable[sid];
	if (s != NULL) {
		surfaceHold(s);
	}
	IOLockUnlock(gSurfaceLock);
	return s;
}

/* How many surfaces there are and how much (wired) memory they hold: for the kernel's memory report. */
extern "C" void
MiniIOSurfaceUsage(uint32_t * count, uint64_t * bytes)
{
	*count = gSurfaceCount;
	*bytes = gSurfaceBytes;
}

void
MiniIOSurfaceSetKernelUse(MiniIOSurface * s, int delta)
{
	if (s == NULL || gSurfaceLock == NULL) {
		return;
	}
	IOLockLock(gSurfaceLock);
	if (delta > 0 || s->useCount[0] != 0) {
		s->useCount[0] += (uint32_t) delta;
		if (s->kbase != NULL) {
			__atomic_store_n(&s->shared()->useCount,
			    ((uint64_t) s->useCount[1] << 32) | s->useCount[0],
			    __ATOMIC_RELEASE);
		}
	}
	IOLockUnlock(gSurfaceLock);
}

void
MiniIOSurfaceDrop(MiniIOSurface * s)
{
	MiniIOSurface * dead;

	if (s == NULL) {
		return;
	}
	IOLockLock(gSurfaceLock);
	dead = surfaceUnholdDeferred(s);
	IOLockUnlock(gSurfaceLock);
	if (dead != NULL) {
		dead->release();
	}
}

MiniIOSurface *
MiniIOSurfaceCreateSimple(uint32_t width, uint32_t height, uint32_t pixelFormat)
{
	OSDictionary * props = OSDictionary::withCapacity(4);
	MiniIOSurface * s = NULL;
	IOReturn error;

	if (props == NULL || gSurfaceLock == NULL) {
		OSSafeReleaseNULL(props);
		return NULL;
	}
	OSNumber * n;
	n = OSNumber::withNumber(width, 32); props->setObject("IOSurfaceWidth", n); n->release();
	n = OSNumber::withNumber(height, 32); props->setObject("IOSurfaceHeight", n); n->release();
	n = OSNumber::withNumber(pixelFormat, 32); props->setObject("IOSurfacePixelFormat", n); n->release();
	s = surfaceCreate(props, &error);
	props->release();
	return s;
}

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

/* What a Mach send right for a surface points at. Holds the surface while any right exists. */
/*
 * dada: IOSurfaceSharedEvent, the events processes signal each other's frames with (CoreAnimation, PosterKit): a value of 64 bits in a
 * page every holder maps read-only, set through a trap, waited for through another, and listeners told by an asynchronous message
 * once it reaches theirs. Missing, every poster's IOSurfaceSharedEventAddEventListener failed (e00002c7), no snapshot completed and
 * the wallpaper stayed black (g2k16). The event's port is the event object's own.
 */
/* The event: kept by an IOSurfaceSendRight (whose port is the event's) in memory of no type -- a class of its own was one kalloc type
 * too many for its size (g2k17 panicked at boot: KT_ZONES_FOR_SIZE_SIZE). */
struct mini_event_data {
	IOBufferMemoryDescriptor *      page;
	volatile uint64_t *             value;
	uint64_t                        id;
};
class IOSurfaceSendRight;
typedef IOSurfaceSendRight MiniSharedEvent;

#define MINI_EVENT_WAITS        512
struct mini_event_wait {
	MiniSharedEvent *       event;          /* held while waiting */
	void *                  client;         /* the user client that asked (forgotten as it closes) */
	uint64_t                target;
	OSAsyncReference64      ref;
	io_user_reference_t     args[3];        /* the block, the event object, the value */
};
static IOLock * gEventLock;
static struct mini_event_wait gEventWaits[MINI_EVENT_WAITS];
static uint64_t gEventIds;

class IOSurfaceSendRight : public OSObject
{
	OSDeclareDefaultStructors(IOSurfaceSendRight);

public:
	MiniIOSurface * surface;
	struct mini_event_data * ev;            /* an IOSurfaceSharedEvent's, not a surface's */

	virtual bool
	init(void) APPLE_KEXT_OVERRIDE
	{
		return OSObject::init();
	}
	virtual void free(void) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(IOSurfaceSendRight, OSObject);

void
IOSurfaceSendRight::free(void)
{
	if (ev != NULL) {
		OSSafeReleaseNULL(ev->page);
		IOFreeData(ev, sizeof(*ev));
		ev = NULL;
	}
	if (surface != NULL) {
		MiniIOSurfaceDrop(surface);
	}
	surface = NULL;
	OSObject::free();
}

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

class IOCoreSurfaceRoot : public IOService
{
	OSDeclareDefaultStructors(IOCoreSurfaceRoot);

public:
	virtual bool start(IOService * provider) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(IOCoreSurfaceRoot, IOService);

bool
IOCoreSurfaceRoot::start(IOService * provider)
{
	if (!IOService::start(provider)) {
		return false;
	}
	setProperty(kIOUserClientClassKey, "IOSurfaceRootUserClient");
	setName("IOCoreSurfaceRoot");
	registerService();
	return true;
}

void
MiniIOSurfaceStart(IOService * provider)
{
	IOCoreSurfaceRoot * root;

	gSurfaceLock = IOLockAlloc();
	gSurfaceKeptLock = IOLockAlloc();
	gEventLock = IOLockAlloc();
	if (!PE_parse_boot_arg_str("surftrace_of", gSurfaceTraceOf, sizeof(gSurfaceTraceOf))) {
		gSurfaceTraceOf[0] = 0;
	}
	gSurfaceClearing = thread_call_allocate(surfaceMemoryClear, NULL);
	root = OSTypeAlloc(IOCoreSurfaceRoot);
	if (root == NULL || !root->init() || !root->attach(provider)) {
		OSSafeReleaseNULL(root);
		IOLog("MiniIOSurface: cannot create the root service\n");
		return;
	}
	if (!root->start(provider)) {
		root->detach(provider);
		IOLog("MiniIOSurface: the root service did not start\n");
	}
	root->release();
}

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

/* One surface as one client has it. */
struct minisurf_client_ref {
	MiniIOSurface * surface;                /* held */
	IOMemoryMap *   map;                    /* the whole of it in the client's address space */
	IOMemoryMap *   pixelMap;               /* ... the pixels, where those are another client's memory */
	uint32_t        use[2];                 /* what this client added to the use counts */
	bool            detached;               /* the client let go of it and will release shortly */
};

class IOSurfaceRootUserClient : public IOUserClient
{
	OSDeclareDefaultStructors(IOSurfaceRootUserClient);

	task_t                          fTask;
	struct minisurf_client_ref *    fRefs;
	uint32_t                        fRefCount;
	uint32_t                        fRefCapacity;
	IOExternalTrap                  fTraps[kSurfaceTrapCount];
	struct {
		uint64_t                key;            /* the listener object's address (its reference's refcon) */
		OSAsyncReference64      ref;
	}                               fListeners[16];
	OSArray *                       fEventMaps;     /* the event pages mapped into the task */

	struct minisurf_client_ref * findRef(uint32_t sid, bool detached);
	bool createRefMapsUnlocked(MiniIOSurface * surface, IOMemoryMap ** mapOut, IOMemoryMap ** pixelMapOut);
	struct minisurf_client_ref * attachRefLocked(MiniIOSurface * surface, IOMemoryMap * map, IOMemoryMap * pixelMap);
	void dropRefDeferred(struct minisurf_client_ref * ref, IOMemoryMap ** mapOut, IOMemoryMap ** pixelMapOut,
	    MiniIOSurface ** deadOut);
	void drainAllRefs(void);
	IOReturn returnSurface(struct minisurf_client_ref * ref, bool known, IOExternalMethodArguments * args);
	IOReturn returnSurface26(struct minisurf_client_ref * ref, bool known, IOExternalMethodArguments * args);

	IOReturn methodInit(IOExternalMethodArguments * args);
	IOReturn methodCreate(IOExternalMethodArguments * args);
	IOReturn methodLookup(IOExternalMethodArguments * args);
	IOReturn methodLookupFromPort(IOExternalMethodArguments * args);
	IOReturn methodCreatePort(IOExternalMethodArguments * args);
	IOReturn methodSetValue(IOExternalMethodArguments * args, const uint8_t * in, size_t inSize);
	IOReturn methodCopyValue(IOExternalMethodArguments * args, const uint8_t * in, size_t inSize);
	IOReturn methodRemoveValue(IOExternalMethodArguments * args, const uint8_t * in, size_t inSize);
	IOReturn methodSetBulkAttachments(const uint8_t * in, size_t inSize);
	IOReturn methodSetCoreVideoBridgedKeys(const uint8_t * in, size_t inSize);

	IOReturn trapIncrementUseCount(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6);
	IOReturn trapDecrementUseCount(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6);
	IOReturn trapLock(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6);
	IOReturn trapUnlock(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6);
	IOReturn trapDetach(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6);
	IOReturn trapRelease(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6);
	IOReturn trapEventWait(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6);
	IOReturn trapEventSignal(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6);
	IOReturn trapRemoveCoreVideoBridgedValues(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6);
	IOReturn trapRemoveBulkAttachments(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6);
	MiniSharedEvent * copyEvent(mach_port_name_t name);
	IOReturn mapEvent(MiniSharedEvent * event, uint64_t * address);
	IOReturn methodEventCreate(IOExternalMethodArguments * args);
	IOReturn methodEventMap(IOExternalMethodArguments * args);
	IOReturn methodEventNotify(IOExternalMethodArguments * args);
	IOReturn methodEventAddListener(IOExternalMethodArguments * args);
	IOReturn methodEventRemoveListener(IOExternalMethodArguments * args);
	void forgetEventWaits(void);
	static void eventTell(MiniSharedEvent * event, uint64_t value);
	static MiniSharedEvent * copyEventInTask(task_t task, mach_port_name_t name);
	IOReturn lockCommon(uint32_t sid, uint32_t options, user_addr_t seedOut, bool locking);
	IOReturn useCountCommon(uint32_t sid, uint32_t category, int delta);

public:
	virtual bool initWithTask(task_t owningTask, void * securityID, UInt32 type, OSDictionary * properties) APPLE_KEXT_OVERRIDE;
	virtual bool start(IOService * provider) APPLE_KEXT_OVERRIDE;
	virtual IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
	virtual void free(void) APPLE_KEXT_OVERRIDE;
	virtual IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments * args,
	    IOExternalMethodDispatch * dispatch, OSObject * target, void * reference) APPLE_KEXT_OVERRIDE;
	virtual IOExternalTrap * getTargetAndTrapForIndex(IOService ** targetP, UInt32 index) APPLE_KEXT_OVERRIDE;
	static mach_port_name_t makeSendRight(task_t task, MiniIOSurface * surface);
	static IOReturn waitSharedEventInTask(task_t task, mach_port_name_t portName, uint64_t target, uint64_t timeoutMS);
	static IOReturn signalSharedEventInTask(task_t task, mach_port_name_t portName, uint64_t value);
};

OSDefineMetaClassAndStructors(IOSurfaceRootUserClient, IOUserClient);

bool
IOSurfaceRootUserClient::initWithTask(task_t owningTask, void * securityID, UInt32 type, OSDictionary * properties)
{
	if (!IOUserClient::initWithTask(owningTask, securityID, type, properties)) {
		return false;
	}
	fTask = owningTask;
	{
		static uint32_t openedLogged;
		bool traceOn = minisurf_trace_enabled();
		if (minisurf_should_log_w20(__atomic_load_n(&openedLogged, __ATOMIC_RELAXED), 2u, 48u,
		    false, traceOn)) {
			char procname[32] = "?";
			__atomic_fetch_add(&openedLogged, 1u, __ATOMIC_RELAXED);
			proc_selfname(procname, sizeof(procname));
			IOLog("MiniIOSurface: opened by %s[%d], type %u\n", procname, proc_selfpid(), (unsigned) type);
		}
	}
	return true;
}

bool
IOSurfaceRootUserClient::start(IOService * provider)
{
	if (!IOUserClient::start(provider)) {
		return false;
	}
	fTraps[kSurfaceTrapIncrementUseCount].func = (IOTrap) & IOSurfaceRootUserClient::trapIncrementUseCount;
	fTraps[kSurfaceTrapDecrementUseCount].func = (IOTrap) & IOSurfaceRootUserClient::trapDecrementUseCount;
	fTraps[kSurfaceTrapLock].func = (IOTrap) & IOSurfaceRootUserClient::trapLock;
	fTraps[kSurfaceTrapUnlock].func = (IOTrap) & IOSurfaceRootUserClient::trapUnlock;
	fTraps[kSurfaceTrapDetach].func = (IOTrap) & IOSurfaceRootUserClient::trapDetach;
	fTraps[kSurfaceTrapRelease].func = (IOTrap) & IOSurfaceRootUserClient::trapRelease;
	fTraps[kSurfaceTrapEventWait].func = (IOTrap) & IOSurfaceRootUserClient::trapEventWait;
	fTraps[kSurfaceTrapEventSignal].func = (IOTrap) & IOSurfaceRootUserClient::trapEventSignal;
	fTraps[kSurfaceTrapRemoveCoreVideoBridgedValues].func = (IOTrap) & IOSurfaceRootUserClient::trapRemoveCoreVideoBridgedValues;
	fTraps[kSurfaceTrapRemoveBulkAttachments].func = (IOTrap) & IOSurfaceRootUserClient::trapRemoveBulkAttachments;
	for (unsigned i = 0; i < kSurfaceTrapCount; i++) {
		fTraps[i].object = this;
	}
	return true;
}

void
IOSurfaceRootUserClient::drainAllRefs(void)
{
	struct {
		IOMemoryMap *   map;
		IOMemoryMap *   pixelMap;
		MiniIOSurface * dead;
	} batch[16];
	uint32_t count;

	if (gSurfaceLock == NULL) {
		return;
	}
	do {
		count = 0;
		IOLockLock(gSurfaceLock);
		while (fRefCount != 0 && count < 16u) {
			dropRefDeferred(&fRefs[fRefCount - 1], &batch[count].map, &batch[count].pixelMap, &batch[count].dead);
			count++;
		}
		IOLockUnlock(gSurfaceLock);
		/* Release heavy userland VM mappings and wired surfaces strictly OUTSIDE gSurfaceLock. */
		for (uint32_t i = 0; i < count; i++) {
			OSSafeReleaseNULL(batch[i].map);
			OSSafeReleaseNULL(batch[i].pixelMap);
			OSSafeReleaseNULL(batch[i].dead);
		}
	} while (count == 16u);
}

IOReturn
IOSurfaceRootUserClient::clientClose(void)
{
	forgetEventWaits();
	drainAllRefs();
	if (!isInactive()) {
		terminate();
	}
	return kIOReturnSuccess;
}

void
IOSurfaceRootUserClient::free(void)
{
	if (fRefs != NULL) {
		drainAllRefs();
		IODelete(fRefs, struct minisurf_client_ref, fRefCapacity);
		fRefs = NULL;
	}
	forgetEventWaits();
	OSSafeReleaseNULL(fEventMaps);
	IOUserClient::free();
}

/* With gSurfaceLock held. */
struct minisurf_client_ref *
IOSurfaceRootUserClient::findRef(uint32_t sid, bool detached)
{
	for (uint32_t i = 0; i < fRefCount; i++) {
		if (fRefs[i].surface->sid == sid && fRefs[i].detached == detached) {
			return &fRefs[i];
		}
	}
	return NULL;
}

/* Strictly OUTSIDE gSurfaceLock (caller holds surface alive via holders>=1): perform heavy task VM mappings
 * without stalling 120 Hz backboardd or concurrent camera threads on the global surface mutex. */
bool
IOSurfaceRootUserClient::createRefMapsUnlocked(MiniIOSurface * surface, IOMemoryMap ** mapOut, IOMemoryMap ** pixelMapOut)
{
	IOMemoryMap * map;
	IOMemoryMap * pixelMap = NULL;

	*mapOut = NULL;
	*pixelMapOut = NULL;
	map = surface->memory->createMappingInTask(fTask, 0, kIOMapAnywhere);
	if (map == NULL) {
		IOLog("MiniIOSurface: cannot map surface %u (%u bytes) into the client\n", surface->sid, surface->info.allocSize);
		return false;
	}
	if (surface->splashMem != NULL) {
		pixelMap = surface->splashMem->createMappingInTask(fTask, 0, kIOMapAnywhere | kIOMapWriteCombineCache);
		if (pixelMap == NULL) {
			map->release();
			IOLog("MiniIOSurface: cannot map zero-copy splash surface %u (%u bytes) into the client\n",
			    surface->sid, surface->info.allocSize);
			return false;
		}
	} else if (surface->client != NULL && surface->clientTask != fTask) {
		pixelMap = surface->client->createMappingInTask(fTask, 0, kIOMapAnywhere);
	}
	*mapOut = map;
	*pixelMapOut = pixelMap;
	return true;
}

/* With gSurfaceLock held: attach pre-created task mappings in O(1) without blocking VM operations. */
struct minisurf_client_ref *
IOSurfaceRootUserClient::attachRefLocked(MiniIOSurface * surface, IOMemoryMap * map, IOMemoryMap * pixelMap)
{
	struct minisurf_client_ref * ref;

	if (fRefCount == fRefCapacity) {
		uint32_t capacity = fRefCapacity ? fRefCapacity * 2 : 16;
		struct minisurf_client_ref * refs = IONew(struct minisurf_client_ref, capacity);

		if (refs == NULL) {
			return NULL;
		}
		if (fRefs != NULL) {
			memcpy(refs, fRefs, fRefCount * sizeof(*refs));
			IODelete(fRefs, struct minisurf_client_ref, fRefCapacity);
		}
		fRefs = refs;
		fRefCapacity = capacity;
	}
	ref = &fRefs[fRefCount++];
	bzero(ref, sizeof(*ref));
	ref->surface = surface;
	ref->map = map;
	ref->pixelMap = pixelMap;
	surfaceHold(surface);
	return ref;
}

/* With gSurfaceLock held: detach ref and extract heavy map/surface pointers for lock-free release after unlock. */
void
IOSurfaceRootUserClient::dropRefDeferred(struct minisurf_client_ref * ref, IOMemoryMap ** mapOut,
    IOMemoryMap ** pixelMapOut, MiniIOSurface ** deadOut)
{
	MiniIOSurface * s = ref->surface;

	for (unsigned c = 0; c < 2; c++) {
		s->useCount[c] -= ref->use[c];
	}
	s->shared()->useCount = (uint64_t) s->useCount[1] << 32 | s->useCount[0];
	*mapOut = ref->map;
	*pixelMapOut = ref->pixelMap;
	ref->map = NULL;
	ref->pixelMap = NULL;
	*ref = fRefs[--fRefCount];
	*deadOut = surfaceUnholdDeferred(s);
}

static uint32_t
resultSize(const MiniIOSurface * s)
{
	uint32_t planes = s->info.planeCount ? s->info.planeCount : 1;

	return (uint32_t) (sizeof(struct minisurf_result) + planes * sizeof(struct minisurf_plane));
}

/*
 * The description iOS 26's IOSurface.framework takes (it reserves 0xc68 bytes for it, and copies it to
 * offset 0x70 of its client object, where its getters read it): the iOS 16.5 one with the sizes widened
 * to 64 bits. In the header, allocSize, width, height, bytesPerRow and offset become 64-bit and what
 * follows them moves down; each plane's first six words (width, height, -, offset, bytesPerRow, size)
 * become 64-bit and the rest of the plane moves down by 0x18, so a plane is 0x98 bytes.
 */
#define MINISURF_RESULT26_HEADER 0x88
#define MINISURF_PLANE26_SIZE    0x98
#define MINISURF_RESULT26_MAX    (MINISURF_RESULT26_HEADER + 20 * MINISURF_PLANE26_SIZE)
static_assert(MINISURF_RESULT26_MAX == 0xc68, "iOS 26 result size");

static void
put64(uint8_t * p, size_t at, uint64_t v)
{
	memcpy(p + at, &v, sizeof(v));
}

static void
put32(uint8_t * p, size_t at, uint32_t v)
{
	memcpy(p + at, &v, sizeof(v));
}

IOReturn
IOSurfaceRootUserClient::returnSurface26(struct minisurf_client_ref * ref, bool known, IOExternalMethodArguments * args)
{
	MiniIOSurface * s = ref->surface;
	const struct minisurf_result * i = &s->info;
	uint32_t planes = i->planeCount ? i->planeCount : 1;
	uint32_t size = MINISURF_RESULT26_HEADER + planes * MINISURF_PLANE26_SIZE;
	uint8_t * r = (uint8_t *) args->structureOutput;
	mach_vm_address_t address = ref->map->getAddress();

	if (r == NULL || args->structureOutputSize < size) {
		return kIOReturnBadArgument;
	}
	bzero(r, size);
	put64(r, 0x00, known ? ~0ULL : s->splashMem != NULL ? ref->pixelMap->getAddress() : s->client == NULL ? address + PAGE_SIZE :
	    ref->pixelMap != NULL ? ref->pixelMap->getAddress() : s->clientAddress);
	put64(r, 0x08, address);
	put64(r, 0x10, address + MINISURF_AUX_OFFSET);
	put32(r, 0x18, i->sid);
	put64(r, 0x20, i->allocSize);
	put64(r, 0x28, i->width);
	put64(r, 0x30, i->height);
	put64(r, 0x38, i->bytesPerRow);
	put64(r, 0x40, i->offset);
	put32(r, 0x48, i->pixelFormat);
	put32(r, 0x58, i->planeCount);
	/* bytesPerElement .. lockSeed, then subsampling .. protectionOptions: as in iOS 16.5, 0x20 further on */
	memcpy(r + 0x60, (const uint8_t *) i + 0x40, 0x88 - 0x60);
	for (uint32_t k = 0; k < planes; k++) {
		const struct minisurf_plane * p = &s->planes[k];
		uint8_t * o = r + MINISURF_RESULT26_HEADER + k * MINISURF_PLANE26_SIZE;

		put64(o, 0x00, p->width);
		put64(o, 0x08, p->height);
		put64(o, 0x18, p->offset);
		put64(o, 0x20, p->bytesPerRow);
		put64(o, 0x28, p->size);
		memcpy(o + 0x30, (const uint8_t *) p + 0x18, sizeof(*p) - 0x18);
	}
	args->structureOutputSize = size;
	return kIOReturnSuccess;
}

/* Describe the surface to the client. known: it has the surface already, do not build a second view. */
IOReturn
IOSurfaceRootUserClient::returnSurface(struct minisurf_client_ref * ref, bool known, IOExternalMethodArguments * args)
{
	MiniIOSurface * s = ref->surface;
	uint32_t size = resultSize(s);
	struct minisurf_result * r = (struct minisurf_result *) args->structureOutput;
	mach_vm_address_t address = ref->map->getAddress();

	if (r == NULL || args->structureOutputSize < size) {
		return kIOReturnBadArgument;
	}
	if (args->structureOutputSize >= MINISURF_RESULT26_MAX) {
		return returnSurface26(ref, known, args);
	}
	*r = s->info;
	memcpy(r + 1, s->planes, size - sizeof(*r));
	r->shared = address;
	r->aux = address + MINISURF_AUX_OFFSET;
	r->base = known ? ~0ULL : s->splashMem != NULL ? ref->pixelMap->getAddress() : s->client == NULL ? address + PAGE_SIZE :
	    ref->pixelMap != NULL ? ref->pixelMap->getAddress() : s->clientAddress;
	args->structureOutputSize = size;
	return kIOReturnSuccess;
}

IOReturn
IOSurfaceRootUserClient::methodInit(IOExternalMethodArguments * args)
{
	struct {
		uint32_t allocAlignMask;
		uint32_t rowAlignMask;
		uint32_t maxBytesPerRow;
		uint32_t maxWidth;
		uint32_t maxHeight;
		uint16_t reserved;
		uint16_t version;
	} reply;

	/*
	 * iOS 26 (IOSurface.framework, _iosConnectInitalize) asks for 0x28 bytes: the same limits with the
	 * maxima widened to 64 bits, a byte at 0x20 it reads in IOSurfaceClientInitDetachModeCode and
	 * IOSurfaceClientSetIndexedTimestamp (left 0), and the version, which must be 1, at 0x22.
	 */
	struct {
		uint32_t allocAlignMask;
		uint32_t rowAlignMask;
		uint64_t maxBytesPerRow;
		uint64_t maxWidth;
		uint64_t maxHeight;
		uint8_t  features;
		uint8_t  reserved;
		uint16_t version;
		uint32_t reserved2;
	} reply26;

	static_assert(sizeof(reply) == 0x18, "init reply");
	static_assert(sizeof(reply26) == 0x28, "init reply (iOS 26)");
	if (args->structureOutput != NULL && args->structureOutputSize >= sizeof(reply26)) {
		bzero(&reply26, sizeof(reply26));
		reply26.allocAlignMask = (uint32_t) PAGE_MASK;
		reply26.rowAlignMask = MINISURF_ROW_ALIGN - 1;
		reply26.maxBytesPerRow = MINISURF_MAX_DIMENSION * 16;
		reply26.maxWidth = MINISURF_MAX_DIMENSION;
		reply26.maxHeight = MINISURF_MAX_DIMENSION;
		reply26.version = 1;
		memcpy(args->structureOutput, &reply26, sizeof(reply26));
		args->structureOutputSize = sizeof(reply26);
		return kIOReturnSuccess;
	}
	if (args->structureOutput == NULL || args->structureOutputSize < sizeof(reply)) {
		return kIOReturnBadArgument;
	}
	reply.allocAlignMask = (uint32_t) PAGE_MASK;
	reply.rowAlignMask = MINISURF_ROW_ALIGN - 1;
	reply.maxBytesPerRow = MINISURF_MAX_DIMENSION * 16;
	reply.maxWidth = MINISURF_MAX_DIMENSION;
	reply.maxHeight = MINISURF_MAX_DIMENSION;
	reply.reserved = 0;
	reply.version = 1;
	memcpy(args->structureOutput, &reply, sizeof(reply));
	args->structureOutputSize = sizeof(reply);
	return kIOReturnSuccess;
}

/* The serialized object in a request, or NULL. */
static OSObject *
unserialize(const uint8_t * data, size_t size)
{
	if (data == NULL || size < 4) {
		return NULL;
	}
	return OSUnserializeXML((const char *) data, size, NULL);
}

IOReturn
IOSurfaceRootUserClient::methodCreate(IOExternalMethodArguments * args)
{
	IOReturn ret;
	IOMemoryMap * inMap = NULL;
	const uint8_t * in = (const uint8_t *) args->structureInput;
	size_t inSize = args->structureInputSize;
	OSObject * obj;
	OSDictionary * props;
	MiniIOSurface * s;
	struct minisurf_client_ref * ref;
	uint64_t began = mach_absolute_time();

	if (args->scalarInputCount >= 1 && args->scalarInput[0] != 0) {
		IOLog("MiniIOSurface: child surfaces are not supported (parent %llu)\n", args->scalarInput[0]);
		return kIOReturnUnsupported;
	}
	if (args->structureInputDescriptor != NULL) {
		inMap = args->structureInputDescriptor->map(kIOMapReadOnly);
		if (inMap == NULL) {
			return kIOReturnNoMemory;
		}
		in = (const uint8_t *) inMap->getVirtualAddress();
		inSize = inMap->getLength();
	}
	obj = unserialize(in, inSize);
	OSSafeReleaseNULL(inMap);
	props = OSDynamicCast(OSDictionary, obj);
	if (props == NULL) {
		OSSafeReleaseNULL(obj);
		return kIOReturnBadArgument;
	}
	uint64_t made_at = mach_absolute_time();
	s = surfaceCreate(props, &ret);
	made_at = mach_absolute_time() - made_at;
	if (s == NULL) {
		IOLog("MiniIOSurface: create failed 0x%x: %ux%u format 0x%x alloc %u\n", ret,
		    dictNumber(props, "IOSurfaceWidth", 0), dictNumber(props, "IOSurfaceHeight", 0),
		    dictNumber(props, "IOSurfacePixelFormat", 0), dictNumber(props, "IOSurfaceAllocSize", 0));
		props->release();
		return ret;
	}
	{
		char procname[32] = "?";
		static unsigned keysSaid;

		proc_selfname(procname, sizeof(procname));
		/* what a traced program asks for, key by key (the first few surfaces) */
		if (gSurfaceTraceOf[0] != 0 && strncmp(procname, gSurfaceTraceOf, strlen(gSurfaceTraceOf)) == 0 && keysSaid++ < 6) {
			OSCollectionIterator * keys = OSCollectionIterator::withCollection(props);
			char line[256];
			size_t used = 0;
			OSSymbol * key;

			line[0] = 0;
			while (keys != NULL && (key = OSDynamicCast(OSSymbol, keys->getNextObject())) != NULL && used < sizeof(line)) {
				OSNumber * n = OSDynamicCast(OSNumber, props->getObject(key));

				used += (size_t) snprintf(line + used, sizeof(line) - used, " %s=%lld", key->getCStringNoCopy(),
				    n ? (long long) n->unsigned64BitValue() : -1LL);
			}
			OSSafeReleaseNULL(keys);
			traceLine("MiniIOSurface: %s asks for a surface with%s\n", procname, line);
		}
	}
	props->release();
	uint32_t traceLim = (gSurfaceTrace != 0) ? gSurfaceTrace : (gSurfaceTraceOf[0] != 0 ? 24u : 0u);
	if (traceLim != 0) {
		char procname[32] = "?";

		proc_selfname(procname, sizeof(procname));
		if (gSurfaceTraceOf[0] != 0 && strncmp(procname, gSurfaceTraceOf, strlen(gSurfaceTraceOf)) != 0) {
			procname[0] = 0;        /* (not one of those asked about: not counted) */
		}
		if (procname[0] != 0 && gSurfaceTraced < traceLim) {
			s->traced = gSurfaceTraceOf[0] != 0;
		}
	}
	if (s->traced || (gSurfaceTraceOf[0] == 0 && gSurfaceTraced < traceLim)) {
		char procname[32] = "?";

		gSurfaceTraced++;
		proc_selfname(procname, sizeof(procname));
		traceLine("MiniIOSurface: %s[%d] created surface %u: %ux%u '%c%c%c%c', %u bytes per row, %u planes, %u bytes\n",
		    procname, proc_selfpid(), s->sid, s->info.width, s->info.height, (int) (s->info.pixelFormat >> 24 & 0xff),
		    (int) (s->info.pixelFormat >> 16 & 0xff), (int) (s->info.pixelFormat >> 8 & 0xff),
		    (int) (s->info.pixelFormat & 0xff), s->info.bytesPerRow, s->info.planeCount, s->info.allocSize);
	}

	uint64_t mapped_at = mach_absolute_time();
	IOMemoryMap * map = NULL, * pixelMap = NULL;
	IOMemoryMap * dropMap = NULL, * dropPixelMap = NULL;
	MiniIOSurface * deadRef = NULL, * deadCreate = NULL;
	uint32_t allocSize = s->info.allocSize;

	if (createRefMapsUnlocked(s, &map, &pixelMap)) {
		IOLockLock(gSurfaceLock);
		ref = attachRefLocked(s, map, pixelMap);
		if (ref != NULL) {
			map = pixelMap = NULL;
			ret = returnSurface(ref, false, args);
			if (ret != kIOReturnSuccess) {
				dropRefDeferred(ref, &dropMap, &dropPixelMap, &deadRef);
			}
		} else {
			ret = kIOReturnNoMemory;
		}
		deadCreate = surfaceUnholdDeferred(s);  /* release creator's hold; client's own is in ref */
		IOLockUnlock(gSurfaceLock);
	} else {
		ret = kIOReturnNoMemory;
		IOLockLock(gSurfaceLock);
		deadCreate = surfaceUnholdDeferred(s);
		IOLockUnlock(gSurfaceLock);
	}
	OSSafeReleaseNULL(map);
	OSSafeReleaseNULL(pixelMap);
	OSSafeReleaseNULL(dropMap);
	OSSafeReleaseNULL(dropPixelMap);
	OSSafeReleaseNULL(deadRef);
	OSSafeReleaseNULL(deadCreate);
	mapped_at = mach_absolute_time() - mapped_at;
	OSAddAtomic64((SInt64) (mach_absolute_time() - began), (SInt64 *) &gSurfaceMaking);
	OSIncrementAtomic(&gSurfacesMade);
	if (allocSize >= SURFACE_KEEP_FROM) {
		/* the big ones (the window server's of the whole display): where the time to make one goes, every 5 s */
		static uint64_t since, all, making, mapping;
		static uint32_t count;
		uint64_t now = mach_absolute_time(), ns;

		count++;
		all += now - began;
		making += made_at;
		mapping += mapped_at;
		absolutetime_to_nanoseconds(now - since, &ns);
		if (since == 0) {
			since = now;
		} else if (ns >= 5 * NSEC_PER_SEC) {
			static uint32_t bigLogged;
			uint32_t nk0 = OSBitAndAtomic(0, &gSurfacesNotKept[0]);
			uint32_t nk1 = OSBitAndAtomic(0, &gSurfacesNotKept[1]);
			if (minisurf_should_log_w20(__atomic_load_n(&bigLogged, __ATOMIC_RELAXED), 0u, 48u,
			    false, minisurf_trace_enabled())) {
				uint64_t a, m, p;

				__atomic_fetch_add(&bigLogged, 1u, __ATOMIC_RELAXED);
				absolutetime_to_nanoseconds(all, &a);
				absolutetime_to_nanoseconds(making, &m);
				absolutetime_to_nanoseconds(mapping, &p);
				IOLog("MiniIOSurface: %u big surfaces made, %llu us each: %llu getting the memory and the surface, %llu mapping it "
				    "for its maker; memory not kept as somebody else had it %u times, a piece kept longer put out for it %u times\n",
				    count, a / 1000 / count, m / 1000 / count, p / 1000 / count, nk0, nk1);
			}
			since = now;
			count = 0;
			all = making = mapping = 0;
		}
	}
	return ret;
}

IOReturn
IOSurfaceRootUserClient::methodLookup(IOExternalMethodArguments * args)
{
	IOReturn ret = kIOReturnNotFound;
	uint32_t sid;
	struct minisurf_client_ref * ref;
	MiniIOSurface * s = NULL;
	IOMemoryMap * map = NULL, * pixelMap = NULL;
	IOMemoryMap * dropMap = NULL, * dropPixelMap = NULL;
	MiniIOSurface * deadDrop = NULL, * deadHold = NULL;

	if (args->scalarInputCount < 1) {
		return kIOReturnBadArgument;
	}
	sid = (uint32_t) args->scalarInput[0];
	IOLockLock(gSurfaceLock);
	ref = findRef(sid, false);
	if (ref != NULL) {
		ret = returnSurface(ref, false, args);
		IOLockUnlock(gSurfaceLock);
		return ret;
	}
	if (sid != 0 && sid < MINISURF_TABLE_SIZE && gSurfaceTable[sid] != NULL) {
		s = gSurfaceTable[sid];
		surfaceHold(s);
	}
	IOLockUnlock(gSurfaceLock);
	if (s == NULL) {
		return kIOReturnNotFound;
	}
	if (createRefMapsUnlocked(s, &map, &pixelMap)) {
		IOLockLock(gSurfaceLock);
		ref = findRef(sid, false);
		if (ref == NULL) {
			ref = attachRefLocked(s, map, pixelMap);
			if (ref != NULL) {
				map = pixelMap = NULL;
			}
		}
		if (ref != NULL) {
			ret = returnSurface(ref, false, args);
			if (ret != kIOReturnSuccess && map == NULL) {
				dropRefDeferred(ref, &dropMap, &dropPixelMap, &deadDrop);
			}
		} else {
			ret = kIOReturnNoMemory;
		}
		deadHold = surfaceUnholdDeferred(s);
		IOLockUnlock(gSurfaceLock);
	} else {
		ret = kIOReturnNoMemory;
		IOLockLock(gSurfaceLock);
		deadHold = surfaceUnholdDeferred(s);
		IOLockUnlock(gSurfaceLock);
	}
	OSSafeReleaseNULL(map);
	OSSafeReleaseNULL(pixelMap);
	OSSafeReleaseNULL(dropMap);
	OSSafeReleaseNULL(dropPixelMap);
	OSSafeReleaseNULL(deadDrop);
	OSSafeReleaseNULL(deadHold);
	return ret;
}

IOReturn
IOSurfaceRootUserClient::methodLookupFromPort(IOExternalMethodArguments * args)
{
	IOReturn ret;
	OSObject * obj = NULL;
	IOSurfaceSendRight * right;
	struct minisurf_client_ref * ref;
	bool known;

	if (args->scalarInputCount < 1) {
		return kIOReturnBadArgument;
	}
	ret = copyObjectForPortNameInTask(fTask, (mach_port_name_t) args->scalarInput[0], &obj);
	right = OSDynamicCast(IOSurfaceSendRight, obj);
	if (ret != kIOReturnSuccess || right == NULL || right->surface == NULL) {
		static uint32_t said;

		if (minisurf_should_log_w20(__atomic_load_n(&said, __ATOMIC_RELAXED), 4u, 48u,
		    false, minisurf_trace_enabled())) {
			char procname[32] = "?";

			__atomic_fetch_add(&said, 1u, __ATOMIC_RELAXED);
			proc_selfname(procname, sizeof(procname));
			traceLine("MiniIOSurface: %s[%d] looked up a surface from port %#llx: %s\n", procname, proc_selfpid(),
			    args->scalarInput[0], ret != kIOReturnSuccess ? "no object behind the port" : obj ? "not a surface's port" :
			    "no surface");
		}
		OSSafeReleaseNULL(obj);
		return kIOReturnBadArgument;
	}
	if (minisurf_trace_enabled()) {
		static uint32_t found;

		if (minisurf_should_log_w20(__atomic_load_n(&found, __ATOMIC_RELAXED), 0u, 48u, false, true)) {
			uint32_t n = __atomic_add_fetch(&found, 1u, __ATOMIC_RELAXED);
			char procname[32] = "?";

			proc_selfname(procname, sizeof(procname));
			traceLine("MiniIOSurface: %s[%d] found surface %u (%ux%u) from port %#llx (%u found)\n", procname, proc_selfpid(),
			    right->surface->sid, right->surface->info.width, right->surface->info.height, args->scalarInput[0], n);
		}
	}
	IOLockLock(gSurfaceLock);
	ref = findRef(right->surface->sid, false);
	known = ref != NULL;
	if (known) {
		ret = returnSurface(ref, true, args);
		IOLockUnlock(gSurfaceLock);
	} else {
		IOLockUnlock(gSurfaceLock);
		IOMemoryMap * map = NULL, * pixelMap = NULL;
		IOMemoryMap * dropMap = NULL, * dropPixelMap = NULL;
		MiniIOSurface * deadDrop = NULL;
		if (createRefMapsUnlocked(right->surface, &map, &pixelMap)) {
			IOLockLock(gSurfaceLock);
			ref = findRef(right->surface->sid, false);
			known = ref != NULL;
			if (!known) {
				ref = attachRefLocked(right->surface, map, pixelMap);
				if (ref != NULL) {
					map = pixelMap = NULL;
				}
			}
			if (ref != NULL) {
				ret = returnSurface(ref, known, args);
				if (ret != kIOReturnSuccess && !known && map == NULL) {
					dropRefDeferred(ref, &dropMap, &dropPixelMap, &deadDrop);
				}
			} else {
				ret = kIOReturnNoMemory;
			}
			IOLockUnlock(gSurfaceLock);
			OSSafeReleaseNULL(map);
			OSSafeReleaseNULL(pixelMap);
			OSSafeReleaseNULL(dropMap);
			OSSafeReleaseNULL(dropPixelMap);
			OSSafeReleaseNULL(deadDrop);
		} else {
			ret = kIOReturnNoMemory;
		}
	}
	if (right->surface->traced) {
		char procname[32] = "?";
		uint32_t format = right->surface->info.pixelFormat, nonzero = 0, first = 0, middle = 0;
		const uint8_t * pixels = right->surface->kpixels;
		uint32_t size = right->surface->info.allocSize;

		/* what is in it by now: how many of its bytes are not zero, its first pixel and one in the middle */
		for (uint32_t at = 0; pixels != NULL && at < size; at += 64) {
			nonzero += pixels[at] != 0 || pixels[at + 1] != 0 || pixels[at + 2] != 0 || pixels[at + 3] != 0;
		}
		if (pixels != NULL && size >= 8) {
			memcpy(&first, pixels, 4);
			memcpy(&middle, pixels + (size / 2 & ~3u), 4);
		}
		proc_selfname(procname, sizeof(procname));
		traceLine("MiniIOSurface: %s[%d] looked up surface %u (%ux%u '%c%c%c%c') from a port: %#x; of every 64 bytes %u of %u "
		    "begin with a pixel that is not 0, the first %#010x, one in the middle %#010x\n", procname, proc_selfpid(),
		    right->surface->sid, right->surface->info.width, right->surface->info.height, (int) (format >> 24 & 0xff),
		    (int) (format >> 16 & 0xff), (int) (format >> 8 & 0xff), (int) (format & 0xff), ret, nonzero, size / 64, first, middle);
	}
	obj->release();
	return ret;
}

mach_port_name_t
IOSurfaceRootUserClient::makeSendRight(task_t task, MiniIOSurface * s)
{
	IOSurfaceSendRight * right;
	mach_port_name_t name = 0;

	right = OSTypeAlloc(IOSurfaceSendRight);
	if (right == NULL || !right->init()) {
		OSSafeReleaseNULL(right);
		return 0;
	}
	IOLockLock(gSurfaceLock);
	surfaceHold(s);                         /* for as long as the send right exists */
	IOLockUnlock(gSurfaceLock);
	right->surface = s;
	copyPortNameForObjectInTask(task, right, &name);
	right->release();
	return name;
}

mach_port_name_t
MiniIOSurfaceMakeSendRight(task_t task, MiniIOSurface * surface)
{
	return IOSurfaceRootUserClient::makeSendRight(task, surface);
}

IOReturn
IOSurfaceRootUserClient::methodCreatePort(IOExternalMethodArguments * args)
{
	MiniIOSurface * s;
	mach_port_name_t name;

	if (args->scalarInputCount < 1 || args->scalarOutputCount < 1) {
		return kIOReturnBadArgument;
	}
	s = MiniIOSurfaceCopy((uint32_t) args->scalarInput[0]);
	if (s == NULL) {
		static uint32_t missed;

		/* dada: g2k13's backboardd looked up port 0 for the wallpaper's surfaces: a maker's port that was never made */
		if (minisurf_should_log_w20(__atomic_load_n(&missed, __ATOMIC_RELAXED), 4u, 32u,
		    false, minisurf_trace_enabled())) {
			char procname[32] = "?";

			__atomic_fetch_add(&missed, 1u, __ATOMIC_RELAXED);
			proc_selfname(procname, sizeof(procname));
			traceLine("MiniIOSurface: %s[%d] asked a port for surface %llu, which is not there\n", procname, proc_selfpid(),
			    args->scalarInput[0]);
		}
		return kIOReturnNotFound;
	}
	name = makeSendRight(fTask, s);
	if (name == 0 || minisurf_trace_enabled()) {
		static uint32_t made;

		if (minisurf_should_log_w20(__atomic_load_n(&made, __ATOMIC_RELAXED), 0u, 48u,
		    name == 0, minisurf_trace_enabled())) {
			uint32_t n = __atomic_add_fetch(&made, 1u, __ATOMIC_RELAXED);
			char procname[32] = "?";

			proc_selfname(procname, sizeof(procname));
			traceLine("MiniIOSurface: %s[%d] port for surface %u (%ux%u): %#x (%u ports made)\n", procname, proc_selfpid(), s->sid,
			    s->info.width, s->info.height, name, n);
		}
	}
	if (s->traced) {
		char procname[32] = "?";

		proc_selfname(procname, sizeof(procname));
		traceLine("MiniIOSurface: %s[%d] made a port for surface %u: %#x\n", procname, proc_selfpid(), s->sid, name);
	}
	MiniIOSurfaceDrop(s);
	args->scalarOutput[0] = name;
	args->scalarOutputCount = 1;
	return name != 0 ? kIOReturnSuccess : kIOReturnNoMemory;
}

/* Requests about values start with the surface number in 8 bytes; the reply to a change is the new seed. */
static IOReturn
returnSeed(IOExternalMethodArguments * args, uint32_t seed)
{
	if (args->structureOutput != NULL && args->structureOutputSize >= sizeof(seed)) {
		memcpy(args->structureOutput, &seed, sizeof(seed));
		args->structureOutputSize = sizeof(seed);
	}
	return kIOReturnSuccess;
}

IOReturn
IOSurfaceRootUserClient::methodSetValue(IOExternalMethodArguments * args, const uint8_t * in, size_t inSize)
{
	uint32_t sid, seed = 0;
	OSObject * obj;
	OSArray * array;
	struct minisurf_client_ref * ref;
	IOReturn ret = kIOReturnBadArgument;

	if (inSize < 12) {
		return kIOReturnBadArgument;
	}
	memcpy(&sid, in, sizeof(sid));
	/* iOS 26 (23G90) uses a 12-byte header (sid, 0, flags=0|1); fallback to 8-byte legacy header */
	obj = (inSize >= 16) ? unserialize(in + 12, inSize - 12) : NULL;
	if (obj == NULL) {
		obj = unserialize(in + 8, inSize - 8);
	}
	if (obj == NULL && inSize >= 20) {
		obj = unserialize(in + 16, inSize - 16);
	}
	array = OSDynamicCast(OSArray, obj);
	if (array == NULL) {
		static unsigned bad_sv;
		if (bad_sv++ < 8) {
			IOLog("MiniIOSurface: setValue non-array sid=%u inSize=%zu obj=%s h8=%02x%02x%02x%02x h12=%02x%02x%02x%02x h16=%02x%02x%02x%02x\n",
			    sid, inSize, obj ? obj->getMetaClass()->getClassName() : "NULL",
			    in[8], in[9], in[10], in[11],
			    inSize > 15 ? in[12] : 0, inSize > 15 ? in[13] : 0, inSize > 15 ? in[14] : 0, inSize > 15 ? in[15] : 0,
			    inSize > 19 ? in[16] : 0, inSize > 19 ? in[17] : 0, inSize > 19 ? in[18] : 0, inSize > 19 ? in[19] : 0);
		}
		OSSafeReleaseNULL(obj);
		return kIOReturnBadArgument;
	}
	IOLockLock(gSurfaceLock);
	ref = findRef(sid, false);
	if (ref == NULL) {
		ret = kIOReturnNotFound;
	} else if (ref->surface->values != NULL) {
		MiniIOSurface * s = ref->surface;
		OSString * key = OSDynamicCast(OSString, array->getObject(1));
		OSDictionary * all = OSDynamicCast(OSDictionary, array->getObject(0));

		if (array->getCount() == 2 && key != NULL) {
			s->values->setObject(key, array->getObject(0));         /* [value, key] */
			ret = kIOReturnSuccess;
		} else if (array->getCount() == 1 && all != NULL) {
			s->values->merge(all);                                   /* [all the values] */
			ret = kIOReturnSuccess;
		}
		if (ret == kIOReturnSuccess) {
			s->updateValuesState();
			seed = s->shared()->valuesSeed;
		}
	}
	IOLockUnlock(gSurfaceLock);
	obj->release();
	return ret == kIOReturnSuccess ? returnSeed(args, seed) : ret;
}

IOReturn
IOSurfaceRootUserClient::methodRemoveValue(IOExternalMethodArguments * args, const uint8_t * in, size_t inSize)
{
	uint32_t sid, seed = 0;
	struct minisurf_client_ref * ref;
	IOReturn ret = kIOReturnNotFound;

	if (inSize < 9 || in[inSize - 1] != 0) {
		return kIOReturnBadArgument;
	}
	memcpy(&sid, in, sizeof(sid));
	IOLockLock(gSurfaceLock);
	ref = findRef(sid, false);
	if (ref != NULL && ref->surface->values != NULL) {
		MiniIOSurface * s = ref->surface;
		size_t hdr = (inSize >= 13 && in[8] <= 1 && in[9] == 0 && in[10] == 0 && in[11] == 0) ? 12 : 8;
		const char * key = (const char *) in + hdr;

		if (key[0] == 0) {
			s->values->flushCollection();
		} else {
			s->values->removeObject(key);
		}
		s->updateValuesState();
		seed = s->shared()->valuesSeed;
		ret = kIOReturnSuccess;
	}
	IOLockUnlock(gSurfaceLock);
	return ret == kIOReturnSuccess ? returnSeed(args, seed) : ret;
}

/* The reply: 4 bytes unused, the seed, then the serialized value (a dictionary when all were asked for). */
IOReturn
IOSurfaceRootUserClient::methodCopyValue(IOExternalMethodArguments * args, const uint8_t * in, size_t inSize)
{
	uint32_t sid, header[3] = { 0, 0, 0 };
	struct minisurf_client_ref * ref;
	OSSerialize * s = NULL;
	IOReturn ret = kIOReturnNotFound;
	uint32_t length = 0, total, reply_hdr = 8;

	if (inSize < 9 || in[inSize - 1] != 0) {
		return kIOReturnBadArgument;
	}
	memcpy(&sid, in, sizeof(sid));
	IOLockLock(gSurfaceLock);
	ref = findRef(sid, false);
	if (ref != NULL && ref->surface->values != NULL) {
		size_t hdr = (inSize >= 13 && in[8] <= 1 && in[9] == 0 && in[10] == 0 && in[11] == 0) ? 12 : 8;
		const char * key = (const char *) in + hdr;
		OSObject * value = key[0] ? ref->surface->values->getObject(key) : ref->surface->values;

		reply_hdr = (uint32_t) hdr;
		header[1] = ref->surface->shared()->valuesSeed;
		ret = kIOReturnSuccess;
		if (value != NULL && minisurf_should_serialize_copy_all(key[0] != 0,
		    ref->surface->values->getCount(),
		    ref->surface->shared()->attachments, sizeof(ref->surface->shared()->attachments))) {
			s = OSSerialize::binaryWithCapacity(4096);
			if (s == NULL || !value->serialize(s)) {
				ret = kIOReturnNoMemory;
			} else {
				length = s->getLength();
			}
		}
	}
	IOLockUnlock(gSurfaceLock);

	/* iOS 26 skips reply_hdr (12B) before IOCFUnserializeBinary; if length==0 return 0 bytes so client takes cbz->NULL */
	total = (length != 0) ? (reply_hdr + length) : 0;
	if (ret == kIOReturnSuccess) {
		if (args->structureOutputDescriptor != NULL) {
			IOMemoryDescriptor * out = args->structureOutputDescriptor;

			if (out->getLength() < total) {
				ret = kIOReturnNoSpace;
			} else if (total == 0) {
				args->structureOutputDescriptorSize = 0;
			} else if ((ret = out->prepare()) == kIOReturnSuccess) {
				out->writeBytes(0, header, reply_hdr);
				out->writeBytes(reply_hdr, s->text(), length);
				out->complete();
				args->structureOutputDescriptorSize = total;
			}
		} else if (args->structureOutput == NULL || args->structureOutputSize < total) {
			ret = kIOReturnNoSpace;
		} else {
			if (total != 0) {
				memcpy(args->structureOutput, header, reply_hdr);
				memcpy((uint8_t *) args->structureOutput + reply_hdr, s->text(), length);
			}
			args->structureOutputSize = total;
		}
	}
	OSSafeReleaseNULL(s);
	return ret;
}

/*
 * Colour space, transfer function, alpha channel mode and the like: a fixed structure kept in the shared page.
 * iOS 26 (23G90) widened bulk attachments to 0x84 bytes (22 fields, starting at shared+0x34) with a 0xa0-byte
 * request: attachments[0x84], 4B pad, uint64_t size@0x88, uint64_t mask@0x90, uint32_t sid@0x98.
 * Legacy iOS 16.5 requests (0x88 bytes: attachments[0x70], size@0x70, mask@0x78, sid@0x80) are still accepted.
 */
IOReturn
IOSurfaceRootUserClient::methodSetBulkAttachments(const uint8_t * in, size_t inSize)
{
	uint64_t size, mask;
	uint32_t sid;
	unsigned fieldCount;
	size_t maxSize;
	struct minisurf_client_ref * ref;
	IOReturn ret = kIOReturnNotFound;

	if (inSize >= 0xa0) {
		memcpy(&size, in + 0x88, sizeof(size));
		memcpy(&mask, in + 0x90, sizeof(mask));
		memcpy(&sid, in + 0x98, sizeof(sid));
		maxSize = 0x84;
		fieldCount = 22;
	} else if (inSize >= 0x88) {
		memcpy(&size, in + 0x70, sizeof(size));
		memcpy(&mask, in + 0x78, sizeof(mask));
		memcpy(&sid, in + 0x80, sizeof(sid));
		maxSize = 0x70;
		fieldCount = 15;
	} else {
		return kIOReturnBadArgument;
	}
	if (size > maxSize) {
		return kIOReturnBadArgument;
	}
	IOLockLock(gSurfaceLock);
	ref = findRef(sid, false);
	if (ref != NULL) {
		uint8_t * attachments = ref->surface->shared()->attachments;

		for (unsigned i = 0; i < fieldCount; i++) {
			if ((mask & (1ULL << i)) && kBulkAttachmentFields[i].to <= size) {
				memcpy(attachments + kBulkAttachmentFields[i].from, in + kBulkAttachmentFields[i].from,
				    kBulkAttachmentFields[i].to - kBulkAttachmentFields[i].from);
			}
		}
		ref->surface->syncBulkValuesSize();
		ret = kIOReturnSuccess;
	}
	IOLockUnlock(gSurfaceLock);
	return ret;
}

/*
 * Selector 54: _IOSurfaceClientSetCoreVideoBridgedKeys sends a 12-byte header followed by a
 * binary-serialized CFArray of bridged key strings. Store the array so trap 8 can clear them.
 */
IOReturn
IOSurfaceRootUserClient::methodSetCoreVideoBridgedKeys(const uint8_t * in, size_t inSize)
{
	OSObject * obj = NULL;

	if (inSize >= 16) {
		obj = unserialize(in + 12, inSize - 12);
	}
	if (obj == NULL && inSize >= 12) {
		obj = unserialize(in + 8, inSize - 8);
	}
	OSArray * arr = OSDynamicCast(OSArray, obj);
	if (arr != NULL) {
		IOLockLock(gSurfaceLock);
		OSSafeReleaseNULL(gCoreVideoBridgedKeys);
		gCoreVideoBridgedKeys = arr;
		IOLockUnlock(gSurfaceLock);
	} else {
		OSSafeReleaseNULL(obj);
	}
	return kIOReturnSuccess;
}

IOReturn
IOSurfaceRootUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments * args,
    IOExternalMethodDispatch * dispatch, OSObject * target, void * reference)
{
	const uint8_t * in = (const uint8_t *) args->structureInput;
	size_t inSize = args->structureInputSize;
	IOMemoryMap * inMap = NULL;
	struct minisurf_client_ref * ref;
	IOReturn ret;
	static uint32_t hk_calls;

	if (minisurf_trace_enabled() &&
	    minisurf_should_log_w20(__atomic_load_n(&hk_calls, __ATOMIC_RELAXED), 0u, 40u, false, true)) {
		char procname[32] = "?";
		__atomic_fetch_add(&hk_calls, 1u, __ATOMIC_RELAXED);
		proc_selfname(procname, sizeof(procname));
		IOLog("MiniIOSurface: %s[%d] selector %u (scalars %u in, %u out; structure %u in, %u out)\n", procname,
		    proc_selfpid(), selector, args->scalarInputCount, args->scalarOutputCount, args->structureInputSize,
		    args->structureOutputSize);
	}

	switch (selector) {
	case kSurfaceMethodInit:
		return methodInit(args);
	case kSurfaceMethodCreate:
		return methodCreate(args);
	case kSurfaceMethodLookup:
		return methodLookup(args);
	case kSurfaceMethodLookupFromPort:
		return methodLookupFromPort(args);
	case kSurfaceMethodCreatePort:
		return methodCreatePort(args);
	case kSurfaceMethodEventCreate:
		return methodEventCreate(args);
	case kSurfaceMethodEventMap:
		return methodEventMap(args);
	case kSurfaceMethodEventNotify:
		return methodEventNotify(args);
	case kSurfaceMethodEventAddListener:
		return methodEventAddListener(args);
	case kSurfaceMethodEventRemoveListener:
		return methodEventRemoveListener(args);

	case kSurfaceMethodSetValue:
	case kSurfaceMethodCopyValue:
	case kSurfaceMethodRemoveValue:
	case kSurfaceMethodSetBulkAttachments:
	case kSurfaceMethodSetCoreVideoBridgedKeys:
		if (args->structureInputDescriptor != NULL) {
			inMap = args->structureInputDescriptor->map(kIOMapReadOnly);
			if (inMap == NULL) {
				return kIOReturnNoMemory;
			}
			in = (const uint8_t *) inMap->getVirtualAddress();
			inSize = inMap->getLength();
		}
		if (in == NULL) {
			ret = kIOReturnBadArgument;
		} else if (selector == kSurfaceMethodSetValue) {
			ret = methodSetValue(args, in, inSize);
		} else if (selector == kSurfaceMethodCopyValue) {
			ret = methodCopyValue(args, in, inSize);
		} else if (selector == kSurfaceMethodRemoveValue) {
			ret = methodRemoveValue(args, in, inSize);
		} else if (selector == kSurfaceMethodSetBulkAttachments) {
			ret = methodSetBulkAttachments(in, inSize);
		} else {
			ret = methodSetCoreVideoBridgedKeys(in, inSize);
		}
		OSSafeReleaseNULL(inMap);
		return ret;

	case kSurfaceMethodSetPurgeable:                /* in: surface, new state; out: old state */
		if (args->scalarInputCount < 2) {
			return kIOReturnBadArgument;
		}
		ret = kIOReturnNotFound;
		IOLockLock(gSurfaceLock);
		ref = findRef((uint32_t) args->scalarInput[0], false);
		if (ref != NULL) {
			if (args->scalarOutputCount >= 1) {
				args->scalarOutput[0] = ref->surface->purgeable;
				args->scalarOutputCount = 1;
			}
			if (args->scalarInput[1] != 3) {        /* 3 = keep current */
				ref->surface->purgeable = (uint32_t) args->scalarInput[1];
			}
			ret = kIOReturnSuccess;
		}
		IOLockUnlock(gSurfaceLock);
		return ret;

	case kSurfaceMethodBindAccel:                   /* in: surface, accelerator, sub-id */
		if (args->scalarInputCount < 3) {
			return kIOReturnBadArgument;
		}
		IOLockLock(gSurfaceLock);
		ref = findRef((uint32_t) args->scalarInput[0], false);
		if (ref != NULL) {
			ref->surface->shared()->accelID = (uint16_t) args->scalarInput[1];
			ref->surface->shared()->accelSubID = (uint16_t) args->scalarInput[2];
		}
		IOLockUnlock(gSurfaceLock);
		return ref ? kIOReturnSuccess : kIOReturnNotFound;

	case kSurfaceMethodSetYCbCrMatrix:              /* in: surface, matrix */
		if (args->scalarInputCount < 2) {
			break;
		}
		IOLockLock(gSurfaceLock);
		ref = findRef((uint32_t) args->scalarInput[0], false);
		if (ref != NULL) {
			/* iOS 26 _IOSurfaceClientGetYCbCrMatrix reads byte shared+0x6e == attachments[0x3a]. */
			ref->surface->shared()->attachments[0x3a] = (uint8_t) args->scalarInput[1];
			ref->surface->syncBulkValuesSize();
		}
		IOLockUnlock(gSurfaceLock);
		return ref ? kIOReturnSuccess : kIOReturnNotFound;

	case kSurfaceMethodSetOwnership:
	case kSurfaceMethodSetOwnershipIdentity:
	case kSurfaceMethodSetTimestamp:
	case kSurfaceMethodSetIndexedTimestamp:
	case kSurfaceMethodDetachModeCode:
	case kSurfaceMethodLog:
	case kSurfaceMethodQueryTransactionList:
		/* accounting and diagnostics: nothing depends on them here */
		if (args->scalarOutputCount != 0) {
			bzero(args->scalarOutput, args->scalarOutputCount * sizeof(args->scalarOutput[0]));
		}
		return kIOReturnSuccess;

	default:
		break;
	}

	if (selector < 128 && !(gSurfaceLogged[selector / 64] & (1ULL << (selector % 64)))) {
		gSurfaceLogged[selector / 64] |= 1ULL << (selector % 64);
		IOLog("MiniIOSurface: selector %u not implemented (scalars %u in, %u out; structure %u in, %u out)\n", selector,
		    args->scalarInputCount, args->scalarOutputCount, args->structureInputSize, args->structureOutputSize);
	}
	return kIOReturnUnsupported;
}

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */
/* IOSurfaceSharedEvent (MiniSharedEvent above) */

MiniSharedEvent *
IOSurfaceRootUserClient::copyEventInTask(task_t task, mach_port_name_t name)
{
	OSObject * obj = NULL;
	MiniSharedEvent * event;

	if (task == TASK_NULL || name == 0) {
		return NULL;
	}
	if (copyObjectForPortNameInTask(task, name, &obj) != kIOReturnSuccess) {
		return NULL;
	}
	event = OSDynamicCast(IOSurfaceSendRight, obj);
	if (event == NULL || event->ev == NULL) {
		OSSafeReleaseNULL(obj);
		return NULL;
	}
	return event;
}

MiniSharedEvent *
IOSurfaceRootUserClient::copyEvent(mach_port_name_t name)
{
	return copyEventInTask(fTask, name);
}

/* The event's page, read-only, in this client's task (kept until the client goes): its value's address there. */
IOReturn
IOSurfaceRootUserClient::mapEvent(MiniSharedEvent * event, uint64_t * address)
{
	IOMemoryMap * map;

	map = event->ev->page->createMappingInTask(fTask, 0, kIOMapAnywhere | kIOMapReadOnly);
	if (map == NULL) {
		return kIOReturnNoMemory;
	}
	IOLockLock(gEventLock);
	if (fEventMaps == NULL) {
		fEventMaps = OSArray::withCapacity(4);
	}
	if (fEventMaps != NULL) {
		fEventMaps->setObject(map);
	}
	IOLockUnlock(gEventLock);
	*address = map->getAddress();
	map->release();
	return fEventMaps != NULL ? kIOReturnSuccess : kIOReturnNoMemory;
}

IOReturn
IOSurfaceRootUserClient::methodEventCreate(IOExternalMethodArguments * args)
{
	MiniSharedEvent * event;
	mach_port_name_t name = 0;
	uint64_t address = 0;
	IOReturn ret;

	if (args->scalarOutputCount < 2) {
		return kIOReturnBadArgument;
	}
	event = OSTypeAlloc(IOSurfaceSendRight);
	if (event == NULL || !event->init()) {
		OSSafeReleaseNULL(event);
		return kIOReturnNoMemory;
	}
	event->ev = (struct mini_event_data *) IOMallocZeroData(sizeof(struct mini_event_data));
	if (event->ev != NULL) {
		event->ev->page = IOBufferMemoryDescriptor::withOptions(kIODirectionInOut | kIOMemoryKernelUserShared, PAGE_SIZE, PAGE_SIZE);
	}
	if (event->ev == NULL || event->ev->page == NULL) {
		event->release();
		return kIOReturnNoMemory;
	}
	event->ev->value = (volatile uint64_t *) event->ev->page->getBytesNoCopy();
	bzero((void *) event->ev->value, PAGE_SIZE);
	event->ev->id = OSIncrementAtomic64((SInt64 *) &gEventIds) + 1;
	ret = mapEvent(event, &address);
	if (ret == kIOReturnSuccess) {
		copyPortNameForObjectInTask(fTask, event, &name);
	}
	event->release();
	if (ret != kIOReturnSuccess || name == 0) {
		return ret != kIOReturnSuccess ? ret : kIOReturnNoMemory;
	}
	args->scalarOutput[0] = name;
	args->scalarOutput[1] = address;
	args->scalarOutputCount = 2;
	return kIOReturnSuccess;
}

IOReturn
IOSurfaceRootUserClient::methodEventMap(IOExternalMethodArguments * args)
{
	MiniSharedEvent * event;
	uint64_t address = 0;
	IOReturn ret;

	if (args->scalarInputCount < 1 || args->scalarOutputCount < 4) {
		return kIOReturnBadArgument;
	}
	event = copyEvent((mach_port_name_t) args->scalarInput[0]);
	if (event == NULL) {
		return kIOReturnBadArgument;
	}
	ret = mapEvent(event, &address);
	if (ret == kIOReturnSuccess) {
		args->scalarOutput[0] = 0;
		args->scalarOutput[1] = address;
		args->scalarOutput[2] = event->ev->id;
		args->scalarOutput[3] = 0;
		args->scalarOutputCount = 4;
	}
	event->release();
	return ret;
}

/* Tell, outside the lock, the listeners whose values `event` has reached (every event's where `event` is NULL and `client` given: none) */
void
IOSurfaceRootUserClient::eventTell(MiniSharedEvent * event, uint64_t value)
{
	struct {
		OSAsyncReference64 ref;
		io_user_reference_t args[3];
		MiniSharedEvent * event;
	} told[16];
	unsigned count;

	do {
		count = 0;
		IOLockLock(gEventLock);
		for (unsigned i = 0; i < MINI_EVENT_WAITS && count < 16; i++) {
			struct mini_event_wait * w = &gEventWaits[i];

			if (w->event == event && w->target <= value) {
				memcpy(told[count].ref, w->ref, sizeof(w->ref));
				memcpy(told[count].args, w->args, sizeof(w->args));
				told[count].event = w->event;
				count++;
				bzero(w, sizeof(*w));
			}
		}
		IOLockUnlock(gEventLock);
		for (unsigned i = 0; i < count; i++) {
			IOUserClient::sendAsyncResult64(told[i].ref, kIOReturnSuccess, told[i].args, 3);
			told[i].event->release();
		}
	} while (count == 16);
}

IOReturn
IOSurfaceRootUserClient::methodEventNotify(IOExternalMethodArguments * args)
{
	MiniSharedEvent * event;
	uint64_t listener, target;
	IOReturn ret = kIOReturnNoResources;
	unsigned l;

	if (args->scalarInputCount < 5) {
		return kIOReturnBadArgument;
	}
	event = copyEvent((mach_port_name_t) args->scalarInput[0]);
	if (event == NULL) {
		return kIOReturnBadArgument;
	}
	listener = args->scalarInput[1];
	target = args->scalarInput[4];
	IOLockLock(gEventLock);
	for (l = 0; l < 16 && fListeners[l].key != listener; l++) {
	}
	if (l == 16 || listener == 0) {
		ret = kIOReturnNotFound;
	} else {
		for (unsigned i = 0; i < MINI_EVENT_WAITS; i++) {
			struct mini_event_wait * w = &gEventWaits[i];

			if (w->event == NULL) {
				w->event = event;
				event->retain();
				w->client = this;
				w->target = target;
				memcpy(w->ref, fListeners[l].ref, sizeof(w->ref));
				w->args[0] = args->scalarInput[3];      /* the block */
				w->args[1] = args->scalarInput[2];      /* the event object */
				w->args[2] = target;
				ret = kIOReturnSuccess;
				break;
			}
		}
	}
	IOLockUnlock(gEventLock);
	if (ret == kIOReturnSuccess) {
		eventTell(event, *event->ev->value);        /* reached already */
	} else {
		static unsigned said;

		if (said++ < 8) {
			IOLog("MiniIOSurface: an event's notification refused: %#x\n", ret);
		}
	}
	event->release();
	return ret;
}

IOReturn
IOSurfaceRootUserClient::methodEventAddListener(IOExternalMethodArguments * args)
{
	uint64_t key;
	IOReturn ret = kIOReturnNoResources;

	if (args->asyncWakePort == MACH_PORT_NULL || args->asyncReference == NULL) {
		return kIOReturnBadArgument;
	}
	key = args->asyncReference[kIOAsyncCalloutRefconIndex];
	IOLockLock(gEventLock);
	for (unsigned l = 0; l < 16; l++) {
		if (fListeners[l].key == 0 || fListeners[l].key == key) {
			fListeners[l].key = key;
			bzero(fListeners[l].ref, sizeof(fListeners[l].ref));
			memcpy(fListeners[l].ref, args->asyncReference,
			    MIN(sizeof(fListeners[l].ref), args->asyncReferenceCount * sizeof(io_user_reference_t)));
			ret = kIOReturnSuccess;
			break;
		}
	}
	IOLockUnlock(gEventLock);
	return ret;
}

IOReturn
IOSurfaceRootUserClient::methodEventRemoveListener(IOExternalMethodArguments * args)
{
	if (args->scalarInputCount < 1) {
		return kIOReturnBadArgument;
	}
	IOLockLock(gEventLock);
	for (unsigned l = 0; l < 16; l++) {
		if (fListeners[l].key == args->scalarInput[0]) {
			bzero(&fListeners[l], sizeof(fListeners[l]));
		}
	}
	IOLockUnlock(gEventLock);
	return kIOReturnSuccess;
}

/* The client goes: its notifications still waiting are dropped. */
void
IOSurfaceRootUserClient::forgetEventWaits(void)
{
	MiniSharedEvent * drop[16];
	unsigned count;

	if (gEventLock == NULL) {
		return;
	}
	do {
		count = 0;
		IOLockLock(gEventLock);
		for (unsigned i = 0; i < MINI_EVENT_WAITS && count < 16; i++) {
			if (gEventWaits[i].event != NULL && gEventWaits[i].client == this) {
				drop[count++] = gEventWaits[i].event;
				bzero(&gEventWaits[i], sizeof(gEventWaits[i]));
			}
		}
		bzero(fListeners, sizeof(fListeners));
		IOLockUnlock(gEventLock);
		for (unsigned i = 0; i < count; i++) {
			drop[i]->release();
		}
	} while (count == 16);
}

IOReturn
IOSurfaceRootUserClient::signalSharedEventInTask(task_t task, mach_port_name_t portName, uint64_t value)
{
	if (gEventLock == NULL) {
		return kIOReturnNotReady;
	}
	MiniSharedEvent * event = copyEventInTask(task, portName);
	if (event == NULL) {
		return kIOReturnBadArgument;
	}
	IOLockLock(gEventLock);
	*event->ev->value = value;
	IOLockWakeup(gEventLock, (event_t) event, false);
	IOLockUnlock(gEventLock);
	eventTell(event, value);
	event->release();
	return kIOReturnSuccess;
}

IOReturn
IOSurfaceRootUserClient::waitSharedEventInTask(task_t task, mach_port_name_t portName, uint64_t target, uint64_t timeoutMS)
{
	if (gEventLock == NULL) {
		return kIOReturnNotReady;
	}
	MiniSharedEvent * event = copyEventInTask(task, portName);
	uint64_t deadline;
	IOReturn ret = kIOReturnSuccess;

	if (event == NULL) {
		return kIOReturnBadArgument;
	}
	clock_interval_to_deadline((uint32_t) MIN(timeoutMS, 0xffffffffull), kMillisecondScale, &deadline);
	IOLockLock(gEventLock);
	while (*event->ev->value < target) {
		int r = IOLockSleepDeadline(gEventLock, (event_t) event, deadline, THREAD_ABORTSAFE);

		if (r != THREAD_AWAKENED && *event->ev->value < target) {
			ret = r == THREAD_TIMED_OUT ? kIOReturnTimeout : kIOReturnAborted;
			break;
		}
	}
	IOLockUnlock(gEventLock);
	event->release();
	return ret;
}

IOReturn
MiniIOSurfaceWaitSharedEvent(task_t task, mach_port_name_t portName, uint64_t target, uint64_t timeoutMS)
{
	return IOSurfaceRootUserClient::waitSharedEventInTask(task, portName, target, timeoutMS);
}

IOReturn
MiniIOSurfaceSignalSharedEvent(task_t task, mach_port_name_t portName, uint64_t value)
{
	return IOSurfaceRootUserClient::signalSharedEventInTask(task, portName, value);
}

IOReturn
IOSurfaceRootUserClient::trapEventSignal(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6)
{
	(void)p3; (void)p4; (void)p5; (void)p6;
	return signalSharedEventInTask(fTask, (mach_port_name_t) (uintptr_t) p1, (uint64_t) p2);
}

IOReturn
IOSurfaceRootUserClient::trapEventWait(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6)
{
	(void)p4; (void)p5; (void)p6;
	return waitSharedEventInTask(fTask, (mach_port_name_t) (uintptr_t) p1, (uint64_t) p2, (uint64_t) p3);
}

IOExternalTrap *
IOSurfaceRootUserClient::getTargetAndTrapForIndex(IOService ** targetP, UInt32 index)
{
	if (index >= kSurfaceTrapCount) {
		return NULL;
	}
	*targetP = this;
	return &fTraps[index];
}

IOReturn
IOSurfaceRootUserClient::useCountCommon(uint32_t sid, uint32_t category, int delta)
{
	struct minisurf_client_ref * ref;
	IOReturn ret = kIOReturnNotFound;

	if (category > 1) {
		return kIOReturnBadArgument;
	}
	IOLockLock(gSurfaceLock);
	ref = findRef(sid, false);
	if (ref != NULL) {
		MiniIOSurface * s = ref->surface;

		if (delta > 0 || ref->use[category] != 0) {
			ref->use[category] += delta;
			s->useCount[category] += delta;
			s->shared()->useCount = (uint64_t) s->useCount[1] << 32 | s->useCount[0];
		}
		ret = kIOReturnSuccess;
	}
	IOLockUnlock(gSurfaceLock);
	return ret;
}

IOReturn
IOSurfaceRootUserClient::trapIncrementUseCount(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6)
{
	return useCountCommon((uint32_t) (uintptr_t) p1, (uint32_t) (uintptr_t) p2, 1);
}

IOReturn
IOSurfaceRootUserClient::trapDecrementUseCount(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6)
{
	return useCountCommon((uint32_t) (uintptr_t) p1, (uint32_t) (uintptr_t) p2, -1);
}

/*
 * Lock and unlock do not exclude anybody: the memory is shared and always mapped.
 * What matters is the seed, which tells readers that the pixels may have changed,
 * and on non-coherent Adreno DMA, ensuring any prior GPU render targeting this surface
 * has finished and CPU D-cache lines covering its pixels are invalidated before CPU reads.
 */
IOReturn
IOSurfaceRootUserClient::lockCommon(uint32_t sid, uint32_t options, user_addr_t seedOut, bool locking)
{
	struct minisurf_client_ref * ref;
	MiniIOSurface * s = NULL;
	uint32_t seed = 0;
	uint32_t d = 0, d0 = 0, d1 = 0;
	bool needSync = false;

	IOLockLock(gSurfaceLock);
	ref = findRef(sid, false);
	if (ref != NULL) {
		s = ref->surface;
		if (locking) {
			d = __atomic_load_n(&s->drawn, __ATOMIC_ACQUIRE);
			d0 = __atomic_load_n(&s->drawnOn[0], __ATOMIC_ACQUIRE);
			d1 = __atomic_load_n(&s->drawnOn[1], __ATOMIC_ACQUIRE);
			if (d != 0 && (d != s->drawnFlushed || d0 != s->drawnFlushedOn[0] || d1 != s->drawnFlushedOn[1])) {
				needSync = true;
				surfaceHold(s);
			}
		}
		if (!needSync) {
			struct minisurf_shared * sh = s->shared();

			if (!(options & kSurfaceLockReadOnly)) {
				sh->seed++;
			}
			seed = sh->seed;
		}
	}
	IOLockUnlock(gSurfaceLock);
	if (ref == NULL) {
		return kIOReturnNotFound;
	}
	if (needSync) {
		bool done = false;

		if (!(options & kSurfaceLockAvoidSync)) {
			done = MiniIOSurfaceDrawn(s, 500);
		}
		MiniIOSurfaceFlushPixels(s);
		IOLockLock(gSurfaceLock);
		if (done &&
		    __atomic_load_n(&s->drawn, __ATOMIC_ACQUIRE) == d &&
		    __atomic_load_n(&s->drawnOn[0], __ATOMIC_ACQUIRE) == d0 &&
		    __atomic_load_n(&s->drawnOn[1], __ATOMIC_ACQUIRE) == d1) {
			s->drawnFlushed = d;
			s->drawnFlushedOn[0] = d0;
			s->drawnFlushedOn[1] = d1;
		}
		struct minisurf_shared * sh = s->shared();
		if (!(options & kSurfaceLockReadOnly)) {
			sh->seed++;
		}
		seed = sh->seed;
		MiniIOSurface * dead = surfaceUnholdDeferred(s);
		IOLockUnlock(gSurfaceLock);
		OSSafeReleaseNULL(dead);
	}
	if (seedOut != 0) {
		copyout(&seed, seedOut, sizeof(seed));
	}
	return kIOReturnSuccess;
}

IOReturn
IOSurfaceRootUserClient::trapLock(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6)
{
	return lockCommon((uint32_t) (uintptr_t) p1, (uint32_t) (uintptr_t) p2, (user_addr_t) (uintptr_t) p3, true);
}

IOReturn
IOSurfaceRootUserClient::trapUnlock(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6)
{
	return lockCommon((uint32_t) (uintptr_t) p1, (uint32_t) (uintptr_t) p2, (user_addr_t) (uintptr_t) p3, false);
}

/*
 * A client drops a surface in two steps: "detach" while it still holds its own lock, and
 * "release" after it. A lookup of the same surface in between must make a fresh view.
 */
IOReturn
IOSurfaceRootUserClient::trapDetach(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6)
{
	struct minisurf_client_ref * ref;

	IOLockLock(gSurfaceLock);
	ref = findRef((uint32_t) (uintptr_t) p1, false);
	if (ref != NULL) {
		ref->detached = true;
	}
	IOLockUnlock(gSurfaceLock);
	return kIOReturnSuccess;
}

IOReturn
IOSurfaceRootUserClient::trapRelease(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6)
{
	struct minisurf_client_ref * ref;
	uint32_t sid = (uint32_t) (uintptr_t) p1;
	IOMemoryMap * map = NULL, * pixelMap = NULL;
	MiniIOSurface * dead = NULL;

	IOLockLock(gSurfaceLock);
	ref = findRef(sid, true);
	if (ref == NULL) {
		ref = findRef(sid, false);
	}
	if (ref != NULL) {
		dropRefDeferred(ref, &map, &pixelMap, &dead);
	}
	IOLockUnlock(gSurfaceLock);
	/* Release userland VM mappings & wired backing pages strictly outside gSurfaceLock. */
	OSSafeReleaseNULL(map);
	OSSafeReleaseNULL(pixelMap);
	OSSafeReleaseNULL(dead);
	return ref ? kIOReturnSuccess : kIOReturnNotFound;
}

/*
 * Fast trap 8: _IOSurfaceClientRemoveCoreVideoBridgedValues(sid, &seedOut).
 * Clears all bulk attachments and removes any keys previously registered via selector 54
 * (kSurfaceMethodSetCoreVideoBridgedKeys) from s->values, then returns the new valuesSeed.
 */
IOReturn
IOSurfaceRootUserClient::trapRemoveCoreVideoBridgedValues(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6)
{
	uint32_t sid = (uint32_t) (uintptr_t) p1;
	user_addr_t seedOut = (user_addr_t) (uintptr_t) p2;
	struct minisurf_client_ref * ref;
	uint32_t seed = 0;

	(void)p3; (void)p4; (void)p5; (void)p6;
	IOLockLock(gSurfaceLock);
	ref = findRef(sid, false);
	if (ref != NULL) {
		MiniIOSurface * s = ref->surface;

		bzero(s->shared()->attachments, sizeof(s->shared()->attachments));
		if (s->values != NULL && gCoreVideoBridgedKeys != NULL) {
			unsigned int n = gCoreVideoBridgedKeys->getCount();
			for (unsigned int i = 0; i < n; i++) {
				OSString * key = OSDynamicCast(OSString, gCoreVideoBridgedKeys->getObject(i));
				if (key != NULL) {
					s->values->removeObject(key);
				}
			}
		}
		s->updateValuesState();
		seed = s->shared()->valuesSeed;
	}
	IOLockUnlock(gSurfaceLock);
	if (ref == NULL) {
		return kIOReturnNotFound;
	}
	if (seedOut != 0) {
		copyout(&seed, seedOut, sizeof(seed));
	}
	return kIOReturnSuccess;
}

/*
 * Fast trap 9: kIOSurfaceTrapRemoveBulkAttachments(sid, mask).
 * Zeroes each bulk attachment field selected by the 22-bit field mask in shared->attachments.
 */
IOReturn
IOSurfaceRootUserClient::trapRemoveBulkAttachments(void * p1, void * p2, void * p3, void * p4, void * p5, void * p6)
{
	uint32_t sid = (uint32_t) (uintptr_t) p1;
	uint64_t mask = (uint64_t) (uintptr_t) p2;
	struct minisurf_client_ref * ref;

	(void)p3; (void)p4; (void)p5; (void)p6;
	IOLockLock(gSurfaceLock);
	ref = findRef(sid, false);
	if (ref != NULL) {
		uint8_t * attachments = ref->surface->shared()->attachments;

		if ((mask & 0x3fffffULL) == 0x3fffffULL) {
			bzero(attachments, sizeof(ref->surface->shared()->attachments));
		} else {
			for (unsigned i = 0; i < 22; i++) {
				if (mask & (1ULL << i)) {
					bzero(attachments + kBulkAttachmentFields[i].from,
					    kBulkAttachmentFields[i].to - kBulkAttachmentFields[i].from);
				}
			}
		}
		ref->surface->syncBulkValuesSize();
	}
	IOLockUnlock(gSurfaceLock);
	return ref ? kIOReturnSuccess : kIOReturnNotFound;
}
