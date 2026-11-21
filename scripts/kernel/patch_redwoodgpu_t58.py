#!/usr/bin/env python3
"""Apply Stage 3 cross-ring IOSurface sync and small-BO cache reuse to RedwoodGPU.cpp from .t57.bak."""
from pathlib import Path

RG = Path("/root/hakios-nx789j/xnu-12377/iokit/Kernel/RedwoodGPU.cpp")
BAK = Path("/root/hakios-nx789j/xnu-12377/iokit/Kernel/RedwoodGPU.cpp.t57.bak")


def replace_once(text: str, old: str, new: str, tag: str) -> str:
    cnt = text.count(old)
    assert cnt == 1, f"{tag}: expected 1 match, got {cnt}"
    return text.replace(old, new)


def main() -> None:
    assert BAK.is_file(), f"missing backup: {BAK}"
    src = BAK.read_text(encoding="utf-8")

    # 1. Add gGPURingSyncMs tunable + stats
    src = replace_once(
        src,
        r"""static uint32_t gGPUFairMs;
extern "C" void hakios_cputop_start(void);
static uint64_t gGPUFairWaits, gGPUFairWaited;  /* submissions that waited so, and for how long together (absolute time) */""",
        r"""static uint32_t gGPUFairMs;
static TUNABLE(uint32_t, gGPURingSyncMs, "gpu_ring_sync_ms", 3);
extern "C" void hakios_cputop_start(void);
static uint64_t gGPUFairWaits, gGPUFairWaited;  /* submissions that waited so, and for how long together (absolute time) */
static uint64_t gGPURingSyncWaits, gGPURingSyncWaited;""",
        "tunable_ring_sync",
    )

    # 2. Add kernel pointer to gpu_left and lower GPU_KEEP_FROM / raise GPU_KEPT
    src = replace_once(
        src,
        r"""struct gpu_left {
	IOMemoryDescriptor *            memory;
	IOMemoryMap *                   map;            /* gpu_buffer's */
	MiniIOSurface *                 surface;
	uint64_t                        address, size;
	uint32_t                        fence, flags;
};""",
        r"""struct gpu_left {
	IOMemoryDescriptor *            memory;
	IOMemoryMap *                   map;            /* gpu_buffer's */
	MiniIOSurface *                 surface;
	uint8_t *                       kernel;
	uint64_t                        address, size;
	uint32_t                        fence, flags;
};""",
        "struct_gpu_left",
    )

    src = replace_once(
        src,
        r"""#define GPU_KEPT                48
#define GPU_KEPT_BYTES          (160ull << 20)
#define GPU_KEPT_SECONDS        60              /* a buffer not asked for again in so long is let go */
#define GPU_KEEP_FROM           (256u << 10)    /* bytes: smaller ones are not worth it */""",
        r"""#define GPU_KEPT                96
#define GPU_KEPT_BYTES          (160ull << 20)
#define GPU_KEPT_SECONDS        60              /* a buffer not asked for again in so long is let go */
#define GPU_KEEP_FROM           (16u << 10)     /* reuse >= 16 KiB BOs to cut wired alloc + SMMU map churn */""",
        "keep_limits",
    )

    # 3. Preserve b->kernel in freeBuffer() and pass left->kernel in reap()
    src = replace_once(
        src,
        r"""		left->memory = b->memory;
		left->map = b->map;
		left->surface = b->surface;
		left->address = b->address;
		left->size = b->size;
		left->fence = b->fence;
		left->flags = b->flags;""",
        r"""		left->memory = b->memory;
		left->map = b->map;
		left->surface = b->surface;
		left->kernel = b->kernel;
		left->address = b->address;
		left->size = b->size;
		left->fence = b->fence;
		left->flags = b->flags;""",
        "freeBuffer_left_kernel",
    )

    src = replace_once(
        src,
        r"""		if (left->surface == NULL && redwood_gpu_ready() &&
		    keep(left->memory, NULL, left->address, left->size, left->flags)) {""",
        r"""		if (left->surface == NULL && redwood_gpu_ready() &&
		    keep(left->memory, left->kernel, left->address, left->size, left->flags)) {""",
        "reap_keep_kernel",
    )

    # 4. Cross-ring IOSurface read-after-write sync for compositor (Ring 0) vs apps/widgets (Ring 1)
    src = replace_once(
        src,
        r"""	if (gGPUFairMs != 0 && fYields && fLastFence != 0 && !redwood_gpu_done(fLastFence)) {
		uint64_t waited = mach_absolute_time();

		(void)gpuWait(fLastFence, gGPUFairMs);
		gGPUFairWaits++;
		gGPUFairWaited += mach_absolute_time() - waited;
	}""",
        r"""	if (gGPUFairMs != 0 && fYields && fLastFence != 0 && !redwood_gpu_done(fLastFence)) {
		uint64_t waited = mach_absolute_time();

		(void)gpuWait(fLastFence, gGPUFairMs);
		gGPUFairWaits++;
		gGPUFairWaited += mach_absolute_time() - waited;
	}
	/*
	 * Cross-ring compositor hazard guard: when Ring 0 (backboardd) composites an IOSurface whose
	 * latest draw on Ring 1 (widgets/apps) is still in flight, briefly wait (<= gpu_ring_sync_ms)
	 * so hardware preemption cannot read half-rendered tiles or stale surface contents.
	 */
	if (gGPURingSyncMs != 0 && !fYields && dada_gpu_rings()) {
		uint32_t ring1_fences[16];
		unsigned n_ring1 = 0;

		for (uint32_t i = 0; i < request->nr_bos && n_ring1 < 16; i++) {
			struct gpu_buffer * b = buffer(bos[i].handle);

			if (b != NULL && b->surface != NULL) {
				uint32_t f1 = b->surface->drawnOn[1];

				if (f1 != 0 && !redwood_gpu_done(f1)) {
					bool dup = false;

					for (unsigned k = 0; k < n_ring1; k++) {
						if (ring1_fences[k] == f1) {
							dup = true;
							break;
						}
					}
					if (!dup) {
						ring1_fences[n_ring1++] = f1;
					}
				}
			}
		}
		if (n_ring1 != 0) {
			uint64_t waited = mach_absolute_time();

			(void)gpuWaitList(ring1_fences, n_ring1, MIN(gGPURingSyncMs, 250u));
			gGPURingSyncWaits++;
			gGPURingSyncWaited += mach_absolute_time() - waited;
		}
	}""",
        "cross_ring_sync",
    )

    # 5. Report ring-sync stats in 5-second GPU telemetry
    src = replace_once(
        src,
        r"""				IOLog("RedwoodGPU: %llu submissions waited for their program's last first (gpu_fair_ms=%u), %llu us each\n",
				    gGPUFairWaits, gGPUFairMs, gGPUFairWaits ? waited / 1000 / gGPUFairWaits : 0);
				gGPUFairWaits = gGPUFairWaited = 0;
			}""",
        r"""				IOLog("RedwoodGPU: %llu submissions waited for their program's last first (gpu_fair_ms=%u), %llu us each\n",
				    gGPUFairWaits, gGPUFairMs, gGPUFairWaits ? waited / 1000 / gGPUFairWaits : 0);
				gGPUFairWaits = gGPUFairWaited = 0;
			}
			if (gGPURingSyncWaits != 0) {
				uint64_t synced;

				absolutetime_to_nanoseconds(gGPURingSyncWaited, &synced);
				IOLog("RedwoodGPU: %llu Ring-0 compositor submits synced Ring-1 surfaces (gpu_ring_sync_ms=%u), %llu us each\n",
				    gGPURingSyncWaits, gGPURingSyncMs, synced / 1000 / gGPURingSyncWaits);
				gGPURingSyncWaits = gGPURingSyncWaited = 0;
			}""",
        "ring_sync_stats",
    )

    RG.write_text(src, encoding="utf-8")
    print(f"PATCH_REDWOODGPU_T58_OK: wrote {RG} ({len(src.splitlines())} lines)")


if __name__ == "__main__":
    main()
