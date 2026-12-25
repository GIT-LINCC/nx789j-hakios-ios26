/*
 * /dev/redwood-audio: the sound that iOS plays (see sys/redwood_audio.h).
 *
 * What is written goes two ways:
 *
 *   to a sink   a driver that plays it: the virtio sound device under QEMU
 *               (redwood_virtio_sound.c). On the phone there is none yet (redwood_speaker.c
 *               is where it begins).
 *
 *   into a recording, with boot-arg rec_sound=N: the first N seconds of sound are also kept
 *               in one piece of memory that is left in place when the kernel returns to the
 *               loader, which hands it to the host ("xl sound"; under QEMU, the monitor's
 *               pmemsave), where tools/sound.py makes a WAV file of it. Only what is played
 *               takes room, the silence in between does not: every write is stored with the
 *               time it was made.
 *
 *                 struct rec_header, then per write: struct rec_block, frames * 4 bytes
 *
 *               With rec_sound_fed=1 as well, the recording has instead what the speakers' guard
 *               let through (redwood_guard.c, on the phone): what reaches the amplifiers. With
 *               rec_sound_mic=1, what the main microphone hears (redwood_mic.c, mic=3), in both
 *               channels.
 *
 * When the writer has stopped, a line in the log says how long it wrote, at what rate, how much
 * of it was not silence and how loud: the only way to "hear" a machine one cannot listen to.
 * (The audio server writes for as long as its device runs, a second or two beyond the sound.)
 */
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/task.h>
#include <kern/thread_call.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <mach/vm_param.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/kauth.h>
#include <sys/proc.h>
#include <sys/redwood_audio.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/uio.h>
#include <vm/vm_kern.h>
#include <vm/vm_kern_xnu.h>  /* xnu-12377: KMA_* / kmem_alloc moved to the internal header */
#include <vm/vm_page.h>

extern uint64_t kvtophys(vm_offset_t va);       /* pmap_paddr_t */
extern vm_offset_t phystokv(uint64_t pa);
extern uint64_t pmap_find_pa(pmap_t pmap, uint64_t va);
extern boolean_t vm_object_lock_try(vm_object_t object);
extern void vm_object_unlock(vm_object_t object);
extern void vm_page_wire(vm_page_t mem, vm_tag_t tag, boolean_t check_memorystatus);

#define CHUNK_FRAMES    1024            /* what one pass of write() moves */
#define QUIET_MS        500             /* no write for this long: the writer has stopped */
#define SILENCE         8               /* samples no larger than this are silence */
#define REC_MAX_SECONDS 1200            /* 220 MB */

struct rec_header {
	char     magic[8];              /* "RWSND001" */
	uint32_t rate, channels;        /* REDWOOD_AUDIO_RATE, REDWOOD_AUDIO_CHANNELS; the samples are 16-bit */
	uint32_t blocks;
	uint32_t reserved;
};
struct rec_block {
	uint64_t nanoseconds;           /* when it was written, since the kernel started */
	uint32_t frames;
	uint32_t reserved;
};

/* { physical address, bytes, kernel address } of the recording, for the loader: osfmk/arm64/loader_return.c */
extern uint64_t loader_sound[3];

static LCK_GRP_DECLARE(audio_lck_grp, "redwood-audio");
static LCK_MTX_DECLARE(audio_lock, &audio_lck_grp);

static redwood_audio_sink_t audio_sink;

static uint8_t *rec_base;
static bool rec_fed;                    /* boot-arg rec_sound_fed=1: what the guard let through is recorded, not what was written */
static bool rec_mic;                    /* boot-arg rec_sound_mic=1: what the microphone hears (redwood_mic.c) */
static uint64_t rec_size, rec_used;
static uint64_t rec_frames, rec_frames_max;

/* the stretch of writing in progress */
static uint64_t stretch_first, stretch_last;    /* mach_absolute_time() of its first and its latest write */
static uint64_t stretch_frames, stretch_latest; /* frames written, and how many of them by the latest write */
static uint64_t stretch_sound, stretch_lost;    /* frames in writes that were not silence; frames the sink did not take */
static uint32_t stretch_peak;                   /* the largest sample, as an absolute value */
static thread_call_t report_call;
static bool report_armed;

static void
audio_report(__unused thread_call_param_t p0, __unused thread_call_param_t p1)
{
	uint64_t frames, latest, sound, lost, deadline, since = 0, lasted = 0;
	uint32_t loudest;

	lck_mtx_lock(&audio_lock);
	absolutetime_to_nanoseconds(mach_absolute_time() - stretch_last, &since);
	if (since < QUIET_MS * NSEC_PER_MSEC) {
		/* still writing: look again later */
		clock_interval_to_deadline(2 * QUIET_MS, NSEC_PER_MSEC, &deadline);
		thread_call_enter_delayed(report_call, deadline);
		lck_mtx_unlock(&audio_lock);
		return;
	}
	absolutetime_to_nanoseconds(stretch_last - stretch_first, &lasted);
	frames = stretch_frames;
	latest = stretch_latest;
	sound = stretch_sound;
	lost = stretch_lost;
	loudest = stretch_peak;
	stretch_frames = stretch_sound = stretch_lost = 0;
	stretch_peak = 0;
	report_armed = false;
	lck_mtx_unlock(&audio_lock);

	printf("redwood-audio: %llu.%02llu s written", frames / REDWOOD_AUDIO_RATE,
	    frames % REDWOOD_AUDIO_RATE * 100 / REDWOOD_AUDIO_RATE);
	if (lasted >= NSEC_PER_SEC) {
		/* what was written before the latest write took the time between the first and the latest */
		printf(" at %llu frames a second", (frames - latest) * NSEC_PER_SEC / lasted);
	}
	printf(", %llu.%02llu s of it sound, peak %u%% of full scale", sound / REDWOOD_AUDIO_RATE,
	    sound % REDWOOD_AUDIO_RATE * 100 / REDWOOD_AUDIO_RATE, loudest * 100 / 32768);
	if (lost) {
		printf(", %llu ms lost (the sink was full)", lost * 1000 / REDWOOD_AUDIO_RATE);
	}
	printf("\n");
}

/* With audio_lock held. */
static void
audio_record(const int16_t *frames, uint32_t count)
{
	struct rec_header *header = (struct rec_header *)rec_base;
	struct rec_block *block;
	uint64_t bytes = (uint64_t)count * REDWOOD_AUDIO_FRAME;

	if (rec_base == NULL || rec_frames >= rec_frames_max || rec_used + sizeof(*block) + bytes > rec_size) {
		return;
	}
	block = (struct rec_block *)(rec_base + rec_used);
	absolutetime_to_nanoseconds(mach_absolute_time(), &block->nanoseconds);
	block->frames = count;
	block->reserved = 0;
	memcpy(block + 1, frames, bytes);
	rec_used += sizeof(*block) + bytes;
	rec_frames += count;
	header->blocks++;
	loader_sound[1] = rec_used;
	if (rec_frames >= rec_frames_max) {
		printf("redwood-audio: recording finished: %llu s in %u writes\n", rec_frames / REDWOOD_AUDIO_RATE, header->blocks);
	}
}

bool
redwood_audio_recording_fed(void)
{
	return rec_fed && rec_base != NULL && rec_frames < rec_frames_max;
}

bool
redwood_audio_recording_mic(void)
{
	return rec_mic && rec_base != NULL && rec_frames < rec_frames_max;
}

/* From the speakers' feeder: what the guard let through, into the recording (rec_sound_fed=1). */
void
redwood_audio_record_fed(const int16_t *frames, uint32_t count)
{
	lck_mtx_lock(&audio_lock);
	audio_record(frames, count);
	lck_mtx_unlock(&audio_lock);
}

static void
audio_play(const int16_t *frames, uint32_t count)
{
	uint32_t loudest = 0, taken = 0;
	uint64_t deadline;

	for (uint32_t i = 0; i < count * REDWOOD_AUDIO_CHANNELS; i++) {
		uint32_t level = frames[i] < 0 ? -(int32_t)frames[i] : frames[i];

		if (level > loudest) {
			loudest = level;
		}
	}
	lck_mtx_lock(&audio_lock);
	if (!rec_fed && !rec_mic) {
		audio_record(frames, count);
	}
	if (audio_sink != NULL) {
		taken = audio_sink(frames, count);
		stretch_lost += count - taken;
	}
	stretch_last = mach_absolute_time();
	if (stretch_frames == 0) {
		stretch_first = stretch_last;
	}
	stretch_frames += count;
	stretch_latest = count;
	if (loudest > SILENCE) {
		stretch_sound += count;
	}
	if (loudest > stretch_peak) {
		stretch_peak = loudest;
	}
	if (!report_armed && report_call != NULL) {
		report_armed = true;
		clock_interval_to_deadline(2 * QUIET_MS, NSEC_PER_MSEC, &deadline);
		thread_call_enter_delayed(report_call, deadline);
	}
	lck_mtx_unlock(&audio_lock);
}

void
redwood_audio_set_sink(const char *name, redwood_audio_sink_t sink)
{
	lck_mtx_lock(&audio_lock);
	audio_sink = sink;
	lck_mtx_unlock(&audio_lock);
	printf("redwood-audio: sound goes to %s\n", name);
}

static int
audio_open(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	return 0;
}

static int
audio_close(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	return 0;
}

static int
audio_write(__unused dev_t dev, struct uio *uio, __unused int ioflag)
{
	int16_t frames[CHUNK_FRAMES * REDWOOD_AUDIO_CHANNELS];
	int error = 0;

	while (uio_resid(uio) >= REDWOOD_AUDIO_FRAME) {
		user_ssize_t bytes = uio_resid(uio);

		if (bytes > (user_ssize_t)sizeof(frames)) {
			bytes = sizeof(frames);
		}
		bytes -= bytes % REDWOOD_AUDIO_FRAME;
		error = uiomove((caddr_t)frames, (int)bytes, uio);
		if (error) {
			break;
		}
		audio_play(frames, (uint32_t)(bytes / REDWOOD_AUDIO_FRAME));
	}
	return error;
}

/* the speakers' volume, as iOS sets it (sys/redwood_audio.h): kept for the sink's driver to look at */
static uint32_t volume_below, volume_generation;
static bool volume_muted;

/* Forward declaration for permanent canonical page wiring (shared by host/swift/audio clock patches). */
static bool clock_wire_page_once(uint64_t page_pa, uint32_t *wire_count_out);

static uint64_t
clock_gcd64(uint64_t a, uint64_t b)
{
	while (b != 0) {
		uint64_t t = a % b;
		a = b;
		b = t;
	}
	return a ? a : 1ULL;
}

/*
 * Exact zero-FPU IEEE-754 binary64 encoding of rational num/den (round-to-nearest-even).
 * Caller ensures 0 < num <= 2^50 and 0 < den <= 2^50 after GCD reduction.
 */
static bool
clock_ieee754_ratio(uint64_t num, uint64_t den, uint64_t *bits_out)
{
	uint64_t g, a, b, mant = 0;
	int exp = 0;
	bool guard, sticky;

	if (num == 0 || den == 0 || bits_out == NULL) {
		return false;
	}
	g = clock_gcd64(num, den);
	a = num / g;
	b = den / g;
	if (a > (1ULL << 50) || b > (1ULL << 50)) {
		return false;
	}
	while (a < b) {
		a <<= 1;
		exp--;
	}
	while (a >= (b << 1)) {
		b <<= 1;
		exp++;
	}
	if (exp < -1022 || exp > 1023) {
		return false;
	}
	a -= b;
	for (unsigned i = 0; i < 53u; i++) {
		a <<= 1;
		mant <<= 1;
		if (a >= b) {
			a -= b;
			mant |= 1ULL;
		}
	}
	guard = (mant & 1ULL) != 0;
	sticky = (a != 0);
	mant >>= 1;
	if (guard && (sticky || (mant & 1ULL))) {
		mant++;
		if (mant == (1ULL << 52)) {
			mant = 0;
			exp++;
		}
	}
	*bits_out = ((uint64_t)(1023 + exp) << 52) | mant;
	return true;
}

static int
audio_set_host_clock(struct redwood_audio_host_clock *req)
{
	const uint64_t k_apple_24mhz = 0x4176e36000000000ULL;   /* IEEE-754 double 24000000.0 */
	uint64_t addr = req->address, seen = 0, after = 0, pa, hz, bits = 0;
	mach_timebase_info_data_t tb = { 0, 0 };
	volatile uint64_t *slot;
	bool wired;

	if ((addr & 7ULL) != 0 || addr < 0x180000000ULL || addr >= 0x400000000ULL) {
		printf("redwood-audio: host clock: rejected address %#llx\n", addr);
		return EINVAL;
	}
	clock_timebase_info(&tb);
	if (tb.numer == 0 || tb.denom == 0) {
		return EINVAL;
	}
	hz = (1000000000ULL * (uint64_t)tb.denom) / (uint64_t)tb.numer;
	if (hz == 0 || !clock_ieee754_ratio(1000000000ULL * (uint64_t)tb.denom, (uint64_t)tb.numer, &bits)) {
		return EINVAL;
	}

	/* Fault the dyld shared cache page into the caller's pmap and read its current value. */
	if (copyin((user_addr_t)addr, &seen, sizeof(seen)) != 0) {
		printf("redwood-audio: host clock: copyin failed at %#llx\n", addr);
		return EFAULT;
	}
	if (seen == bits) {
		pa = pmap_find_pa(get_task_pmap(current_task()), addr);
		if (pa != 0) {
			(void)clock_wire_page_once(pa & ~0x3fffULL, NULL);
		}
		req->hz_applied = hz;
		req->status = 1;
		return 0;
	}
	if (seen != k_apple_24mhz) {
		printf("redwood-audio: host clock: unexpected value at %#llx: 0x%016llx\n", addr, seen);
		return EOPNOTSUPP;
	}
	pa = pmap_find_pa(get_task_pmap(current_task()), addr);
	if (pa == 0) {
		printf("redwood-audio: host clock: pmap_find_pa returned 0 for %#llx\n", addr);
		return EFAULT;
	}
	wired = clock_wire_page_once(pa & ~0x3fffULL, NULL);
	lck_mtx_lock(&audio_lock);
	slot = (volatile uint64_t *)phystokv(pa);
	if (*slot != seen && *slot != bits) {
		uint64_t actual = *slot;
		lck_mtx_unlock(&audio_lock);
		printf("redwood-audio: host clock: PA %#llx mismatch (0x%016llx != 0x%016llx)\n", pa, actual, seen);
		return EIO;
	}
	if (*slot == seen) {
		*slot = bits;
		__builtin_arm_dsb(0xf);
	}
	lck_mtx_unlock(&audio_lock);

	if (copyin((user_addr_t)addr, &after, sizeof(after)) != 0 || after != bits) {
		printf("redwood-audio: host clock: verify failed at %#llx (read 0x%016llx, want 0x%016llx)\n", addr, after, bits);
		return EIO;
	}
	req->hz_applied = hz;
	req->status = 0;
	printf("redwood-audio: CoreAudio host clock patched %#llx (pa %#llx wired=%d): 24000000 -> %llu Hz (0x%016llx)\n",
	    addr, pa, wired ? 1 : 0, hz, bits);
	return 0;
}

static bool
swift_clock_build_patch(uint32_t out[9], uint32_t numer, uint32_t denom, unsigned *shift_out, uint64_t *magic_out)
{
	unsigned s = 0;
	uint64_t rem, hi_num, q_hi, r_hi, lo_num, q_lo, r_lo, magic;

	if (numer == 0 || denom == 0 || denom >= numer) {
		return false;
	}
	/*
	 * Find minimal shift s in [0, 63] such that (denom * 2^(64+s)) / numer >= 2^63,
	 * i.e. denom * 2^(s+1) >= numer. Maintains rem = denom * 2^s < numer <= UINT32_MAX.
	 */
	rem = (uint64_t)denom;
	while ((rem << 1) < (uint64_t)numer && s < 63u) {
		rem <<= 1;
		s++;
	}
	if ((rem << 1) < (uint64_t)numer) {
		return false;
	}
	/*
	 * Exact 64-bit ceil((rem * 2^64) / numer) via two 64-by-32 hardware divisions
	 * (zero __uint128_t / ___udivti3 dependency in XNU kernel).
	 */
	hi_num = rem << 32;
	q_hi = hi_num / (uint64_t)numer;
	r_hi = hi_num % (uint64_t)numer;
	lo_num = r_hi << 32;
	q_lo = lo_num / (uint64_t)numer;
	r_lo = lo_num % (uint64_t)numer;
	magic = (q_hi << 32) | q_lo;
	if (r_lo != 0) {
		if (magic == ~0ULL) {
			return false;
		}
		magic++;
	}

	/*
	 * Compute x21 = umulh(x8, magic) >> s  (zero-overflow 128-bit fixed-point ns -> Mach ticks).
	 * On SM8750 (19.2 MHz, numer=625, denom=12): s=5, magic=0x9d495182a9930be1 (0-tick exact
	 * over [0, 230.93 years], <= +1 tick up to 292 years). Only x8 (in), x9 (dead scratch), x21 (out).
	 */
	out[0] = 0xd2800009u | ((uint32_t)(magic & 0xffffu) << 5);                 /* mov  x9, #imm0 */
	out[1] = 0xf2a00009u | ((uint32_t)((magic >> 16) & 0xffffu) << 5);         /* movk x9, #imm1, lsl #16 */
	out[2] = 0xf2c00009u | ((uint32_t)((magic >> 32) & 0xffffu) << 5);         /* movk x9, #imm2, lsl #32 */
	out[3] = 0xf2e00009u | ((uint32_t)((magic >> 48) & 0xffffu) << 5);         /* movk x9, #imm3, lsl #48 */
	out[4] = 0x9bc97d09u;                                                      /* umulh x9, x8, x9 */
	out[5] = 0xd340fd35u | ((s & 63u) << 16);                                  /* lsr  x21, x9, #s */
	out[6] = 0xd503201fu;                                                      /* nop */
	out[7] = 0xd503201fu;                                                      /* nop */
	out[8] = 0xd503201fu;                                                      /* nop */
	if (shift_out != NULL) {
		*shift_out = s;
	}
	if (magic_out != NULL) {
		*magic_out = magic;
	}
	return true;
}

static void
swift_clock_sync_icache(uintptr_t kv_a, uintptr_t kv_b, size_t len)
{
	const uintptr_t stride = 32u;
	uintptr_t p;

	for (p = kv_a & ~(stride - 1u); p < kv_a + len; p += stride) {
		__asm__ __volatile__ ("dc cvau, %0" :: "r" (p) : "memory");
	}
	for (p = kv_b & ~(stride - 1u); p < kv_b + len; p += stride) {
		__asm__ __volatile__ ("dc cvau, %0" :: "r" (p) : "memory");
	}
	__asm__ __volatile__ ("dsb ish" ::: "memory");
	__asm__ __volatile__ ("ic ialluis" ::: "memory");
	__asm__ __volatile__ ("dsb ish\n\tisb" ::: "memory");
}

#define CLOCK_WIRED_MAX         512u
static uint64_t clock_wired_pas[CLOCK_WIRED_MAX];
static uint32_t clock_wired_count;
static bool clock_wiring;

/*
 * Permanently wire a patched 16 KiB canonical physical page (DSC or signed Mach-O __TEXT)
 * via XNU's canonical vm_page_wire() without unnesting or CoW-breaking code signing (unlike
 * user mlock() / vm_map_wire_kernel(), which rejects VM_PROT_EXECUTE on iOS). Uses non-blocking
 * vm_object_lock_try() while holding vm_page_queue_lock so lock-order inversion is impossible,
 * and deduplicates page_pa in clock_wired_pas[] under audio_lock so repeated ioctl calls never
 * increment vmp_wire_count more than once per page.
 */
static bool
clock_wire_page_once(uint64_t page_pa, uint32_t *wire_count_out)
{
	ppnum_t pnum;
	vm_page_t m;
	vm_object_t obj;
	bool wired = false;
	uint32_t wc = 0;

	for (int wait_i = 0; wait_i < 32; wait_i++) {
		lck_mtx_lock(&audio_lock);
		for (uint32_t i = 0; i < clock_wired_count; i++) {
			if (clock_wired_pas[i] == page_pa) {
				lck_mtx_unlock(&audio_lock);
				if (wire_count_out != NULL) {
					*wire_count_out = 1u;
				}
				return true;
			}
		}
		if (clock_wired_count >= CLOCK_WIRED_MAX) {
			lck_mtx_unlock(&audio_lock);
			return false;
		}
		if (!clock_wiring) {
			clock_wiring = true;
			lck_mtx_unlock(&audio_lock);
			break;
		}
		lck_mtx_unlock(&audio_lock);
		delay(10);
		if (wait_i == 31) {
			return false;
		}
	}

	pnum = (ppnum_t)(page_pa >> PAGE_SHIFT);
	m = vm_page_find_canonical(pnum);
	if (m != VM_PAGE_NULL) {
		for (int attempt = 0; attempt < 16; attempt++) {
			lck_mtx_lock(&vm_page_queue_lock);
			obj = VM_PAGE_OBJECT(m);
			if (obj == VM_OBJECT_NULL) {
				lck_mtx_unlock(&vm_page_queue_lock);
				break;
			}
			if (!vm_object_lock_try(obj)) {
				lck_mtx_unlock(&vm_page_queue_lock);
				delay(10);
				continue;
			}
			if (VM_PAGE_OBJECT(m) != obj ||
			    VM_PAGE_GET_PHYS_PAGE(m) != pnum ||
			    !m->vmp_canonical || !m->vmp_tabled ||
			    m->vmp_unusual || m->vmp_absent || m->vmp_error ||
			    m->vmp_cleaning || m->vmp_free_when_done ||
			    m->vmp_q_state == VM_PAGE_ON_FREE_Q ||
			    m->vmp_q_state == VM_PAGE_ON_FREE_LOCAL_Q) {
				lck_mtx_unlock(&vm_page_queue_lock);
				vm_object_unlock(obj);
				break;
			}
			if (m->vmp_busy) {
				lck_mtx_unlock(&vm_page_queue_lock);
				vm_object_unlock(obj);
				delay(10);
				continue;
			}
			vm_page_wire(m, VM_KERN_MEMORY_OSFMK, FALSE);
			wc = (uint32_t)m->vmp_wire_count;
			lck_mtx_unlock(&vm_page_queue_lock);
			vm_object_unlock(obj);
			wired = true;
			break;
		}
	}

	lck_mtx_lock(&audio_lock);
	if (wired && clock_wired_count < CLOCK_WIRED_MAX) {
		clock_wired_pas[clock_wired_count++] = page_pa;
	}
	clock_wiring = false;
	lck_mtx_unlock(&audio_lock);

	if (wire_count_out != NULL) {
		*wire_count_out = wc;
	}
	return wired;
}

static bool
swift_clock_wire_page_once(uint64_t page_pa, uint32_t *wire_count_out)
{
	return clock_wire_page_once(page_pa, wire_count_out);
}

static int
audio_patch_swift_clock(struct redwood_swift_clock_patch *req)
{
	/* Exact 23G90 libswift_Concurrency.dylib 24 MHz (ns * 3 / 125) signatures inside 0x18160c850 */
	static const uint32_t k_slot_a[9] = {
		0xd297cee9u, /* mov   x9, #0xbe77 */
		0xf2a353e9u, /* movk  x9, #0x1a9f, lsl #16 */
		0xf2dba5e9u, /* movk  x9, #0xdd2f, lsl #32 */
		0xf2e0c489u, /* movk  x9, #0x0624, lsl #48 */
		0x9bc97d09u, /* umulh x9, x8, x9 */
		0xcb090108u, /* sub   x8, x8, x9 */
		0x8b480528u, /* add   x8, x9, x8, lsr #1 */
		0xd346fd08u, /* lsr   x8, x8, #6 */
		0x8b080515u, /* add   x21, x8, x8, lsl #1 */
	};
	static const uint32_t k_slot_b[9] = {
		0x8b080508u, /* add   x8, x8, x8, lsl #1 */
		0xd297cee9u, /* mov   x9, #0xbe77 */
		0xf2a353e9u, /* movk  x9, #0x1a9f, lsl #16 */
		0xf2dba5e9u, /* movk  x9, #0xdd2f, lsl #32 */
		0xf2e0c489u, /* movk  x9, #0x0624, lsl #48 */
		0x9bc97d09u, /* umulh x9, x8, x9 */
		0xcb090108u, /* sub   x8, x8, x9 */
		0x8b480528u, /* add   x8, x9, x8, lsr #1 */
		0xd346fd15u, /* lsr   x21, x8, #6 */
	};
	const uint64_t k_slot_bytes = sizeof(k_slot_a);
	const uint64_t k_page_mask = ~0x3fffULL;
	uint64_t addr_a = req->slot_a_address;
	uint64_t addr_b = req->slot_b_address;
	uint64_t pa_a, pa_b, page_pa, hz, magic = 0;
	unsigned shift = 0;
	uint32_t wire_count = 0;
	bool page_wired = false;
	mach_timebase_info_data_t tb = { 0, 0 };
	uint32_t patch[9], seen_a[9], seen_b[9], after_a[9], after_b[9];
	uint32_t cur_a[9], cur_b[9];
	volatile uint32_t *kv_a, *kv_b;

	if (kauth_cred_getuid(kauth_cred_get()) != 0) {
		return EPERM;
	}
	if ((addr_a & 3ULL) != 0 || (addr_b & 3ULL) != 0 ||
	    addr_a < 0x180000000ULL || addr_a >= 0x400000000ULL - k_slot_bytes ||
	    addr_b < 0x180000000ULL || addr_b >= 0x400000000ULL - k_slot_bytes) {
		printf("redwood-audio: swift clock: rejected addresses a=%#llx b=%#llx\n", addr_a, addr_b);
		return EINVAL;
	}
	if ((addr_a & k_page_mask) != (addr_b & k_page_mask) ||
	    ((addr_a + k_slot_bytes - 1ULL) & k_page_mask) != (addr_a & k_page_mask) ||
	    ((addr_b + k_slot_bytes - 1ULL) & k_page_mask) != (addr_b & k_page_mask) ||
	    (addr_a < addr_b + k_slot_bytes && addr_b < addr_a + k_slot_bytes)) {
		printf("redwood-audio: swift clock: invalid page/overlap a=%#llx b=%#llx\n", addr_a, addr_b);
		return EINVAL;
	}

	clock_timebase_info(&tb);
	if (tb.numer == 0 || tb.denom == 0) {
		return EINVAL;
	}
	hz = (1000000000ULL * (uint64_t)tb.denom) / (uint64_t)tb.numer;
	if (tb.numer == 125u && tb.denom == 3u) {
		req->hz_applied = 24000000ULL;
		req->status = 2u;
		req->reserved = 0u;
		return 0;
	}
	if (!swift_clock_build_patch(patch, tb.numer, tb.denom, &shift, &magic)) {
		printf("redwood-audio: swift clock: unsupported timebase %u/%u\n", tb.numer, tb.denom);
		return EOPNOTSUPP;
	}

	/* Fault the dyld shared cache __TEXT page into the caller's pmap and verify exact instructions. */
	if (copyin((user_addr_t)addr_a, seen_a, sizeof(seen_a)) != 0 ||
	    copyin((user_addr_t)addr_b, seen_b, sizeof(seen_b)) != 0) {
		printf("redwood-audio: swift clock: copyin failed a=%#llx b=%#llx\n", addr_a, addr_b);
		return EFAULT;
	}
	if (memcmp(seen_a, patch, sizeof(patch)) == 0 && memcmp(seen_b, patch, sizeof(patch)) == 0) {
		pa_a = pmap_find_pa(get_task_pmap(current_task()), addr_a);
		if (pa_a != 0) {
			(void)swift_clock_wire_page_once(pa_a & k_page_mask, &wire_count);
		}
		req->hz_applied = hz;
		req->status = 1u;
		req->reserved = 0u;
		return 0;
	}
	if (memcmp(seen_a, k_slot_a, sizeof(k_slot_a)) != 0 || memcmp(seen_b, k_slot_b, sizeof(k_slot_b)) != 0) {
		printf("redwood-audio: swift clock: signature mismatch at a=%#llx (0x%08x) b=%#llx (0x%08x)\n",
		    addr_a, seen_a[0], addr_b, seen_b[0]);
		return EOPNOTSUPP;
	}

	pa_a = pmap_find_pa(get_task_pmap(current_task()), addr_a);
	pa_b = pmap_find_pa(get_task_pmap(current_task()), addr_b);
	if (pa_a == 0 || pa_b == 0 || (pa_a & k_page_mask) != (pa_b & k_page_mask)) {
		printf("redwood-audio: swift clock: pmap_find_pa failed pa_a=%#llx pa_b=%#llx\n", pa_a, pa_b);
		return EFAULT;
	}
	page_pa = pa_a & k_page_mask;
	page_wired = swift_clock_wire_page_once(page_pa, &wire_count);

	lck_mtx_lock(&audio_lock);
	kv_a = (volatile uint32_t *)phystokv(pa_a);
	kv_b = (volatile uint32_t *)phystokv(pa_b);
	for (unsigned i = 0; i < 9u; i++) {
		cur_a[i] = kv_a[i];
		cur_b[i] = kv_b[i];
	}
	if (memcmp(cur_a, patch, sizeof(patch)) == 0 && memcmp(cur_b, patch, sizeof(patch)) == 0) {
		lck_mtx_unlock(&audio_lock);
		req->hz_applied = hz;
		req->status = 1u;
		req->reserved = 0u;
		return 0;
	}
	if (memcmp(cur_a, k_slot_a, sizeof(k_slot_a)) != 0 || memcmp(cur_b, k_slot_b, sizeof(k_slot_b)) != 0) {
		lck_mtx_unlock(&audio_lock);
		printf("redwood-audio: swift clock: PA mismatch pa_a=%#llx (0x%08x) pa_b=%#llx (0x%08x)\n",
		    pa_a, cur_a[0], pa_b, cur_b[0]);
		return EIO;
	}
	for (unsigned i = 0; i < 9u; i++) {
		kv_a[i] = patch[i];
		kv_b[i] = patch[i];
	}
	swift_clock_sync_icache((uintptr_t)kv_a, (uintptr_t)kv_b, sizeof(patch));
	lck_mtx_unlock(&audio_lock);

	if (copyin((user_addr_t)addr_a, after_a, sizeof(after_a)) != 0 ||
	    copyin((user_addr_t)addr_b, after_b, sizeof(after_b)) != 0 ||
	    memcmp(after_a, patch, sizeof(patch)) != 0 ||
	    memcmp(after_b, patch, sizeof(patch)) != 0) {
		printf("redwood-audio: swift clock: verify failed at a=%#llx b=%#llx\n", addr_a, addr_b);
		return EIO;
	}
	req->hz_applied = hz;
	req->status = 0u;
	req->reserved = 0u;
	printf("redwood-audio: Swift Concurrency clock patched a=%#llx b=%#llx (pa %#llx wired=%d wc=%u): 24000000 -> %llu Hz (tb=%u/%u s=%u M=0x%016llx)\n",
	    addr_a, addr_b, page_pa, page_wired ? 1 : 0, wire_count, hz, tb.numer, tb.denom, shift, magic);
	return 0;
}

static inline bool
clock_insn_is_umulh(uint32_t w)
{
	return (w & 0xffe0fc00u) == 0x9bc07c00u;
}

static inline bool
clock_insn_is_mul(uint32_t w)
{
	return (w & 0xffe0fc00u) == 0x9b007c00u;
}

static inline bool
clock_insn_is_bl(uint32_t w)
{
	return (w & 0xfc000000u) == 0x94000000u;
}

static inline bool
clock_insn_is_udiv(uint32_t w)
{
	return (w & 0x7fe0fc00u) == 0x1ac00800u;
}

static int
audio_patch_clock_site(struct redwood_audio_clock_site *req)
{
	const uint64_t k_page_mask = ~0x3fffULL;
	const uint64_t k_va_min = 0x100000000ULL;
	const uint64_t k_va_max = 0x400000000ULL - 48ULL;
	mach_timebase_info_data_t tb = { 0, 0 };
	uint64_t addr_a = req->addr_a;
	uint64_t addr_b = req->addr_b;
	uint64_t addr_c = req->addr_c;
	uint32_t kind = req->kind;

	if (kauth_cred_getuid(kauth_cred_get()) != 0) {
		return EPERM;
	}
	clock_timebase_info(&tb);
	if (tb.numer == 0 || tb.denom == 0) {
		return EINVAL;
	}
	if (tb.numer == 125u && tb.denom == 3u) {
		req->status = 2u;
		return 0;
	}
	if (addr_a < k_va_min || addr_a >= k_va_max) {
		return EINVAL;
	}

	if (kind == REDWOOD_CLK_KIND_DOUBLE_HZ ||
	    kind == REDWOOD_CLK_KIND_DOUBLE_INV_HZ ||
	    kind == REDWOOD_CLK_KIND_DOUBLE_NS_TICK) {
		uint64_t old_a = 0, old_b = 0, new_bits = 0, seen = 0, after = 0, pa;
		volatile uint64_t *slot;
		bool ok = false;

		if ((addr_a & 7ULL) != 0) {
			return EINVAL;
		}
		if (kind == REDWOOD_CLK_KIND_DOUBLE_HZ) {
			old_a = old_b = 0x4176e36000000000ULL;          /* 24000000.0 */
			ok = clock_ieee754_ratio(1000000000ULL * (uint64_t)tb.denom, (uint64_t)tb.numer, &new_bits);
		} else if (kind == REDWOOD_CLK_KIND_DOUBLE_INV_HZ) {
			old_a = old_b = 0x3e665e9f80f29212ULL;          /* 1.0 / 24000000.0 */
			ok = clock_ieee754_ratio((uint64_t)tb.numer, 1000000000ULL * (uint64_t)tb.denom, &new_bits);
		} else {
			old_a = 0x4044d55555555555ULL;                  /* 125.0 / 3.0 (floor/round) */
			old_b = 0x4044d55555555556ULL;
			ok = clock_ieee754_ratio((uint64_t)tb.numer, (uint64_t)tb.denom, &new_bits);
		}
		if (!ok) {
			return EOPNOTSUPP;
		}
		if (copyin((user_addr_t)addr_a, &seen, sizeof(seen)) != 0) {
			return EFAULT;
		}
		if (seen == new_bits) {
			pa = pmap_find_pa(get_task_pmap(current_task()), addr_a);
			if (pa != 0) {
				(void)clock_wire_page_once(pa & k_page_mask, NULL);
			}
			req->status = 1u;
			return 0;
		}
		if (seen != old_a && seen != old_b) {
			return EOPNOTSUPP;
		}
		pa = pmap_find_pa(get_task_pmap(current_task()), addr_a);
		if (pa == 0) {
			return EFAULT;
		}
		(void)clock_wire_page_once(pa & k_page_mask, NULL);
		lck_mtx_lock(&audio_lock);
		slot = (volatile uint64_t *)phystokv(pa);
		if (*slot != seen && *slot != new_bits) {
			lck_mtx_unlock(&audio_lock);
			return EIO;
		}
		if (*slot == seen) {
			*slot = new_bits;
			__builtin_arm_dsb(0xf);
		}
		lck_mtx_unlock(&audio_lock);
		if (copyin((user_addr_t)addr_a, &after, sizeof(after)) != 0 || after != new_bits) {
			return EIO;
		}
		req->status = 0u;
		return 0;
	}

	if (tb.numer > 65535u || tb.denom > 65535u) {
		return EOPNOTSUPP;
	}

	if (kind == REDWOOD_CLK_KIND_INSN_TO_NS) {
		uint32_t win[16], after_a = 0, after_b = 0;
		uint64_t page_end, pa_a, pa_b;
		uint32_t off_b, win_n, wa, wb, r, rb, new_a, new_b;
		bool has_mul = false, has_umulh = false, has_div = false;
		volatile uint32_t *kv_a, *kv_b;

		if ((addr_a & 3ULL) != 0 || (addr_b & 3ULL) != 0 ||
		    addr_b <= addr_a || addr_b - addr_a > 24ULL ||
		    (addr_a & k_page_mask) != (addr_b & k_page_mask)) {
			return EINVAL;
		}
		off_b = (uint32_t)((addr_b - addr_a) / 4ULL);
		page_end = (addr_a & k_page_mask) + 0x4000ULL;
		win_n = (uint32_t)((page_end - addr_a) / 4ULL);
		if (win_n > 16u) {
			win_n = 16u;
		}
		if (win_n <= off_b + 1u) {
			return EINVAL;
		}
		if (copyin((user_addr_t)addr_a, win, (size_t)win_n * sizeof(uint32_t)) != 0) {
			return EFAULT;
		}
		wa = win[0];
		wb = win[off_b];
		r = wa & 31u;
		rb = wb & 31u;
		new_a = 0x52800000u | (tb.numer << 5) | r;
		new_b = 0x52800000u | (tb.denom << 5) | rb;
		for (uint32_t i = 1u; i < win_n && i <= off_b + 6u; i++) {
			uint32_t u = win[i];
			if (clock_insn_is_umulh(u) && ((((u >> 16) & 31u) == r) || (((u >> 5) & 31u) == r))) {
				has_umulh = true;
			}
			if (clock_insn_is_mul(u) && ((((u >> 16) & 31u) == r) || (((u >> 5) & 31u) == r))) {
				has_mul = true;
			}
		}
		for (uint32_t i = off_b + 1u; i < win_n && i <= off_b + 8u; i++) {
			if (clock_insn_is_bl(win[i]) || clock_insn_is_udiv(win[i])) {
				has_div = true;
				break;
			}
		}
		if (!has_mul || !has_umulh || !has_div) {
			return EOPNOTSUPP;
		}
		if (wa == new_a && wb == new_b) {
			pa_a = pmap_find_pa(get_task_pmap(current_task()), addr_a);
			if (pa_a != 0) {
				(void)clock_wire_page_once(pa_a & k_page_mask, NULL);
			}
			req->status = 1u;
			return 0;
		}
		if ((wa & 0xffffffe0u) != 0x52800fa0u || (wb & 0xffffffe0u) != 0x52800060u) {
			return EOPNOTSUPP;
		}
		pa_a = pmap_find_pa(get_task_pmap(current_task()), addr_a);
		pa_b = pmap_find_pa(get_task_pmap(current_task()), addr_b);
		if (pa_a == 0 || pa_b == 0 || (pa_a & k_page_mask) != (pa_b & k_page_mask)) {
			return EFAULT;
		}
		(void)clock_wire_page_once(pa_a & k_page_mask, NULL);
		lck_mtx_lock(&audio_lock);
		kv_a = (volatile uint32_t *)phystokv(pa_a);
		kv_b = (volatile uint32_t *)phystokv(pa_b);
		if (*kv_a == new_a && *kv_b == new_b) {
			lck_mtx_unlock(&audio_lock);
			req->status = 1u;
			return 0;
		}
		if (*kv_a != wa || *kv_b != wb) {
			lck_mtx_unlock(&audio_lock);
			return EIO;
		}
		*kv_a = new_a;
		*kv_b = new_b;
		swift_clock_sync_icache((uintptr_t)kv_a, (uintptr_t)kv_b, sizeof(uint32_t));
		lck_mtx_unlock(&audio_lock);
		if (copyin((user_addr_t)addr_a, &after_a, sizeof(after_a)) != 0 ||
		    copyin((user_addr_t)addr_b, &after_b, sizeof(after_b)) != 0 ||
		    after_a != new_a || after_b != new_b) {
			return EIO;
		}
		req->status = 0u;
		return 0;
	}

	if (kind == REDWOOD_CLK_KIND_INSN_FROM_NS) {
		uint32_t win[6], after[4];
		uint64_t pa_a;
		uint32_t u1, r, sreg, old_a, old_b, new_a, new_b, new_c;
		volatile uint32_t *kv;

		if ((addr_a & 3ULL) != 0 || addr_b != addr_a + 8ULL || addr_c != addr_a + 12ULL ||
		    (addr_a & k_page_mask) != ((addr_a + 20ULL) & k_page_mask)) {
			return EINVAL;
		}
		if (copyin((user_addr_t)addr_a, win, sizeof(win)) != 0) {
			return EFAULT;
		}
		u1 = win[1];
		if ((u1 & 0xffe0fc1fu) != 0x9bc07c01u || win[4] != 0xd2800003u || !clock_insn_is_bl(win[5])) {
			return EOPNOTSUPP;
		}
		r = (u1 >> 16) & 31u;
		sreg = (u1 >> 5) & 31u;
		old_a = 0x52800060u | r;
		old_b = 0x8b000400u | (sreg << 16) | (sreg << 5);
		new_a = 0x52800000u | (tb.denom << 5) | r;
		new_b = 0x9b007c00u | (r << 16) | (sreg << 5);
		new_c = 0x52800002u | (tb.numer << 5);
		if (win[0] == new_a && win[2] == new_b && win[3] == new_c) {
			pa_a = pmap_find_pa(get_task_pmap(current_task()), addr_a);
			if (pa_a != 0) {
				(void)clock_wire_page_once(pa_a & k_page_mask, NULL);
			}
			req->status = 1u;
			return 0;
		}
		if (win[0] != old_a || win[2] != old_b || win[3] != 0x52800fa2u) {
			return EOPNOTSUPP;
		}
		pa_a = pmap_find_pa(get_task_pmap(current_task()), addr_a);
		if (pa_a == 0) {
			return EFAULT;
		}
		(void)clock_wire_page_once(pa_a & k_page_mask, NULL);
		lck_mtx_lock(&audio_lock);
		kv = (volatile uint32_t *)phystokv(pa_a);
		if (kv[0] == new_a && kv[2] == new_b && kv[3] == new_c) {
			lck_mtx_unlock(&audio_lock);
			req->status = 1u;
			return 0;
		}
		if (kv[0] != old_a || kv[2] != old_b || kv[3] != 0x52800fa2u) {
			lck_mtx_unlock(&audio_lock);
			return EIO;
		}
		kv[0] = new_a;
		kv[2] = new_b;
		kv[3] = new_c;
		swift_clock_sync_icache((uintptr_t)kv, (uintptr_t)kv, 4u * sizeof(uint32_t));
		lck_mtx_unlock(&audio_lock);
		if (copyin((user_addr_t)addr_a, after, sizeof(after)) != 0 ||
		    after[0] != new_a || after[2] != new_b || after[3] != new_c) {
			return EIO;
		}
		req->status = 0u;
		return 0;
	}

	return EINVAL;
}

static int
audio_ioctl(__unused dev_t dev, u_long command, caddr_t data, __unused int flags, __unused struct proc *p)
{
	if (command == REDWOOD_AUDIO_SET_HOST_CLOCK) {
		return audio_set_host_clock((struct redwood_audio_host_clock *)data);
	}
	if (command == REDWOOD_AUDIO_PATCH_SWIFT_CLOCK) {
		return audio_patch_swift_clock((struct redwood_swift_clock_patch *)data);
	}
	if (command == REDWOOD_AUDIO_PATCH_CLOCK_SITE) {
		return audio_patch_clock_site((struct redwood_audio_clock_site *)data);
	}
	if (command == REDWOOD_AUDIO_SET_VOICE_MODE) {
		return hakios_dada_audio_set_voice_mode(*(const uint32_t *)data);
	}
	if (command == REDWOOD_AUDIO_GET_VOICE_MODE) {
		*(uint32_t *)data = hakios_dada_audio_get_voice_mode();
		return 0;
	}
	if (command == REDWOOD_AUDIO_SET_ROUTE) {
		return hakios_dada_audio_set_route(*(const uint32_t *)data);
	}
	if (command == REDWOOD_AUDIO_GET_ROUTE) {
		*(uint32_t *)data = hakios_dada_audio_get_route();
		return 0;
	}
	if (command == REDWOOD_AUDIO_SET_MIC_CONFIG) {
		return hakios_dada_audio_set_mic_config((const struct redwood_mic_config *)data);
	}
	if (command == REDWOOD_AUDIO_GET_MIC_CONFIG) {
		hakios_dada_audio_get_mic_config((struct redwood_mic_config *)data);
		return 0;
	}
	if (command == REDWOOD_AUDIO_READ_REF) {
		return hakios_dada_audio_read_ref((struct redwood_audio_ref_chunk *)data);
	}
	if (command == REDWOOD_AUDIO_SET_AEC_CONFIG) {
		return hakios_dada_audio_set_aec_config((const struct redwood_aec_config *)data);
	}
	if (command == REDWOOD_AUDIO_GET_AEC_CONFIG) {
		hakios_dada_audio_get_aec_config((struct redwood_aec_config *)data);
		return 0;
	}
	if (command == REDWOOD_AUDIO_SET_DSP_CONFIG) {
		return hakios_dada_audio_set_dsp_config((const struct redwood_speaker_dsp_config *)data);
	}
	if (command == REDWOOD_AUDIO_GET_DSP_CONFIG) {
		hakios_dada_audio_get_dsp_config((struct redwood_speaker_dsp_config *)data);
		return 0;
	}
	if (command != REDWOOD_AUDIO_SET_VOLUME) {
		return ENOTTY;
	}
	const struct redwood_audio_volume *volume = (const struct redwood_audio_volume *)data;
	extern void hakios_dada_audio_notify_volume(void) __attribute__((weak));
	lck_mtx_lock(&audio_lock);
	volume_below = volume->below;
	volume_muted = volume->muted != 0;
	volume_generation++;
	lck_mtx_unlock(&audio_lock);
	if (hakios_dada_audio_notify_volume != NULL) {
		hakios_dada_audio_notify_volume();
	}
	printf("redwood-audio: the volume: %s%u.%03u dB under the loudest\n", volume->muted ? "muted; " : "", volume->below / 8,
	    volume->below % 8 * 125);
	return 0;
}

bool
redwood_audio_volume(uint32_t *below, bool *muted, uint32_t *generation)
{
	lck_mtx_lock(&audio_lock);
	*below = volume_below;
	*muted = volume_muted;
	*generation = volume_generation;
	lck_mtx_unlock(&audio_lock);
	return *generation != 0;
}

static const struct cdevsw audio_cdevsw = {
	.d_open = audio_open, .d_close = audio_close, .d_read = eno_rdwrt, .d_write = audio_write,
	.d_ioctl = audio_ioctl, .d_stop = eno_stop, .d_reset = eno_reset, .d_select = eno_select,
	.d_mmap = eno_mmap, .d_strategy = eno_strat, .d_type = 0
};

static void
audio_recording_init(void)
{
	struct rec_header *header;
	uint32_t seconds = 0, fed = 0;
	vm_offset_t memory = 0;
	uint64_t size;

	if (!PE_parse_boot_argn("rec_sound", &seconds, sizeof(seconds)) || seconds == 0) {
		return;
	}
	if (seconds > REC_MAX_SECONDS) {
		seconds = REC_MAX_SECONDS;
	}
	/* the samples, and a block header for every write of ten milliseconds or more */
	size = sizeof(*header) + (uint64_t)seconds * (REDWOOD_AUDIO_RATE * REDWOOD_AUDIO_FRAME + 100 * sizeof(struct rec_block));
	size = round_page(size);
	/* one piece of physical memory: the loader will send it over USB as it lies */
	if (kmem_alloc_contig(kernel_map, &memory, size, PAGE_MASK, 0, 0, KMA_KOBJECT | KMA_ZERO | KMA_DATA,
	    VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
		printf("redwood-audio: no memory for a recording of %u s (%llu MB)\n", seconds, size >> 20);
		return;
	}
	header = (struct rec_header *)memory;
	memcpy(header->magic, "RWSND001", 8);
	header->rate = REDWOOD_AUDIO_RATE;
	header->channels = REDWOOD_AUDIO_CHANNELS;
	rec_size = size;
	rec_used = sizeof(*header);
	rec_frames_max = (uint64_t)seconds * REDWOOD_AUDIO_RATE;
	rec_base = (uint8_t *)memory;
	loader_sound[0] = kvtophys(memory);
	loader_sound[1] = rec_used;
	loader_sound[2] = (uint64_t)memory;
	PE_parse_boot_argn("rec_sound_fed", &fed, sizeof(fed));
	rec_fed = fed != 0;
	fed = 0;
	PE_parse_boot_argn("rec_sound_mic", &fed, sizeof(fed));
	rec_mic = fed != 0;
	printf("redwood-audio: recording the first %u s of sound%s, into %llu MB at %#llx\n", seconds,
	    rec_fed ? " as the speakers' guard lets it through" : rec_mic ? " the microphone hears (in both channels)" : "", size >> 20,
	    loader_sound[0]);
}

void
redwood_audio_init(void)
{
	int major = cdevsw_add(-1, &audio_cdevsw);

	if (major < 0 || devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666, "redwood-audio") == NULL) {
		printf("redwood-audio: cannot create the device\n");
		return;
	}
	report_call = thread_call_allocate(audio_report, NULL);
	audio_recording_init();
	redwood_virtio_sound_init();
	redwood_speaker_init();
	redwood_haptic_init();
	redwood_torch_init();
	redwood_camera_init();
}

/*
 * Wave-59: Per-process 32-bit mach_timebase_info compatibility shim for Qualcomm 19.2 MHz.
 *
 * On SM8750 (CNTVCT_EL0 = 19.2 MHz), XNU reports mach_timebase_info = 625/12 (52.0833 ns/tick).
 * On every Apple Silicon iPhone/iPad, mach_timebase_info is 125/3 (denom <= 3). Third-party
 * engines (notably Capcom RE Engine in Resident Evil 4 / Village / 2 / 3 / 7) compute their
 * cached timer frequency in __mod_init_func via 32-bit arithmetic:
 *     (uint32_t)(1000000000u * tb.denom) / tb.numer
 * With denom=12, 1000000000u * 12u wraps uint32_t to 3410065408u, giving 5456104 Hz instead of
 * 19200000 Hz (3.519x fast frame_dt -> cutscene backward-frame twitch, 36s stall, 3.5x gameplay).
 *
 * Returning the reduced coprime approximation 52/1 (== 156/3, 52.000 ns/tick -> 19230769 Hz,
 * -0.16%, zero uint32/int32 overflow) strictly from mach_timebase_info_trap() for matched
 * non-platform third-party apps fixes the overflow before __mod_init_func runs without dylib
 * injection, without touching kernel clock_timebase_info(), and without drifting system daemons
 * or unrelated App Store apps relative to backboardd/audiomxd.
 */
/* ---- Pure 32-bit timebase compatibility core (Wave-59, host-testable) ---- */
#define NX789J_TB_RAW_NUMER     625u
#define NX789J_TB_RAW_DENOM     12u
#define NX789J_TB_COMPAT_NUMER  52u
#define NX789J_TB_COMPAT_DENOM  1u
#define NX789J_TB_PROCS_MAX     256u
#define NX789J_TB_PROCNAME_MAX  64u
#define NX789J_TB_MODE_OFF      0
#define NX789J_TB_MODE_LIST     1
#define NX789J_TB_MODE_ALL_3P   2

static inline bool
nx789j_tb_is_space(char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static bool
nx789j_tb_proc_matches_list(const char *proc_name, const char *csv_list)
{
	const char *p;

	if (proc_name == NULL || proc_name[0] == '\0' || csv_list == NULL || csv_list[0] == '\0') {
		return false;
	}
	p = csv_list;
	while (*p != '\0') {
		const char *tok_start;
		const char *tok_end;
		size_t tok_len;

		while (*p != '\0' && (nx789j_tb_is_space(*p) || *p == ',')) {
			p++;
		}
		if (*p == '\0') {
			break;
		}
		tok_start = p;
		while (*p != '\0' && *p != ',') {
			p++;
		}
		tok_end = p;
		while (tok_end > tok_start && nx789j_tb_is_space(*(tok_end - 1))) {
			tok_end--;
		}
		tok_len = (size_t)(tok_end - tok_start);
		if (tok_len == 0) {
			continue;
		}
		if (tok_len == 1u && tok_start[0] == '*') {
			return true;
		}
		if (strncmp(proc_name, tok_start, tok_len) == 0) {
			return true;
		}
	}
	return false;
}

static bool
nx789j_tb_compat_decide(uint32_t *numer, uint32_t *denom, int mode, bool is_platform,
    const char *proc_name, const char *csv_list)
{
	if (numer == NULL || denom == NULL) {
		return false;
	}
	if (*numer != NX789J_TB_RAW_NUMER || *denom != NX789J_TB_RAW_DENOM) {
		return false;
	}
	if (is_platform) {
		return false;
	}
	if (mode == NX789J_TB_MODE_OFF) {
		return false;
	}
	if (mode == NX789J_TB_MODE_LIST) {
		if (!nx789j_tb_proc_matches_list(proc_name, csv_list)) {
			return false;
		}
	} else if (mode != NX789J_TB_MODE_ALL_3P) {
		return false;
	}
	*numer = NX789J_TB_COMPAT_NUMER;
	*denom = NX789J_TB_COMPAT_DENOM;
	return true;
}

static void
nx789j_tb_sanitize_procs(const char *in, char *out, size_t out_sz)
{
	size_t w = 0;

	if (out == NULL || out_sz == 0) {
		return;
	}
	if (in != NULL) {
		for (size_t i = 0; in[i] != '\0' && w + 1u < out_sz; i++) {
			unsigned char ch = (unsigned char)in[i];
			if (ch >= 0x20u && ch <= 0x7eu) {
				out[w++] = (char)ch;
			}
		}
	}
	out[w] = '\0';
}
/* ---- End pure 32-bit timebase compatibility core ---- */

void nx789j_timebase_info_compat(mach_timebase_info_t info);

static LCK_MTX_DECLARE(nx789j_tb_lock, &audio_lck_grp);
static int nx789j_tb_compat_mode = NX789J_TB_MODE_LIST;
static char nx789j_tb3_procs[NX789J_TB_PROCS_MAX] = "Resident Evil";
static uint64_t nx789j_tb_compat_hits;
static uint64_t nx789j_tb_compat_skips;
static char nx789j_tb_last_proc[NX789J_TB_PROCNAME_MAX] = "none";

void
nx789j_timebase_info_compat(mach_timebase_info_t info)
{
	int mode;
	char proc_name[NX789J_TB_PROCNAME_MAX];
	bool applied;

	if (info == NULL ||
	    info->numer != NX789J_TB_RAW_NUMER ||
	    info->denom != NX789J_TB_RAW_DENOM) {
		return;
	}
	mode = __atomic_load_n(&nx789j_tb_compat_mode, __ATOMIC_RELAXED);
	if (mode == NX789J_TB_MODE_OFF) {
		return;
	}
	if (task_get_platform_binary(current_task())) {
		return;
	}
	proc_selfname(proc_name, (int)sizeof(proc_name));
	lck_mtx_lock(&nx789j_tb_lock);
	mode = __atomic_load_n(&nx789j_tb_compat_mode, __ATOMIC_RELAXED);
	applied = nx789j_tb_compat_decide(&info->numer, &info->denom, mode, false,
	    proc_name, nx789j_tb3_procs);
	if (applied) {
		nx789j_tb_compat_hits++;
		strlcpy(nx789j_tb_last_proc, proc_name[0] != '\0' ? proc_name : "unknown",
		    sizeof(nx789j_tb_last_proc));
	} else {
		nx789j_tb_compat_skips++;
	}
	lck_mtx_unlock(&nx789j_tb_lock);
}

static int
sysctl_nx789j_tb_compat(struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = __atomic_load_n(&nx789j_tb_compat_mode, __ATOMIC_RELAXED);
	int error = sysctl_handle_int(oidp, &val, 0, req);

	if (error != 0 || req->newptr == USER_ADDR_NULL) {
		return error;
	}
	if (kauth_cred_getuid(kauth_cred_get()) != 0) {
		return EPERM;
	}
	if (val < NX789J_TB_MODE_OFF || val > NX789J_TB_MODE_ALL_3P) {
		return EINVAL;
	}
	__atomic_store_n(&nx789j_tb_compat_mode, val, __ATOMIC_RELAXED);
	return 0;
}

static int
sysctl_nx789j_tb3_procs(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char cur[NX789J_TB_PROCS_MAX];
	char raw[NX789J_TB_PROCS_MAX];
	char clean[NX789J_TB_PROCS_MAX];
	int error;

	lck_mtx_lock(&nx789j_tb_lock);
	strlcpy(cur, nx789j_tb3_procs, sizeof(cur));
	lck_mtx_unlock(&nx789j_tb_lock);

	error = SYSCTL_OUT(req, cur, strlen(cur) + 1u);
	if (error != 0 || req->newptr == USER_ADDR_NULL) {
		return error;
	}
	if (kauth_cred_getuid(kauth_cred_get()) != 0) {
		return EPERM;
	}
	if (req->newlen >= sizeof(raw)) {
		return EINVAL;
	}
	bzero(raw, sizeof(raw));
	if (req->newlen > 0) {
		error = SYSCTL_IN(req, raw, req->newlen);
		if (error != 0) {
			return error;
		}
	}
	nx789j_tb_sanitize_procs(raw, clean, sizeof(clean));
	lck_mtx_lock(&nx789j_tb_lock);
	strlcpy(nx789j_tb3_procs, clean, sizeof(nx789j_tb3_procs));
	lck_mtx_unlock(&nx789j_tb_lock);
	return 0;
}

static int
sysctl_nx789j_tb_compat_stats(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	char procs[NX789J_TB_PROCS_MAX];
	char last_proc[NX789J_TB_PROCNAME_MAX];
	char buf[384];
	uint64_t hits, skips;
	int mode, len;

	lck_mtx_lock(&nx789j_tb_lock);
	hits = nx789j_tb_compat_hits;
	skips = nx789j_tb_compat_skips;
	strlcpy(last_proc, nx789j_tb_last_proc, sizeof(last_proc));
	strlcpy(procs, nx789j_tb3_procs, sizeof(procs));
	lck_mtx_unlock(&nx789j_tb_lock);

	mode = __atomic_load_n(&nx789j_tb_compat_mode, __ATOMIC_RELAXED);
	len = snprintf(buf, sizeof(buf),
	    "mode=%d ratio=%u/%u hits=%llu skips=%llu last_proc=%s procs=%s",
	    mode, NX789J_TB_COMPAT_NUMER, NX789J_TB_COMPAT_DENOM,
	    (unsigned long long)hits, (unsigned long long)skips, last_proc, procs);
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_tb_compat, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_tb_compat, "I",
    "NX789J 32-bit mach_timebase_info compat mode (0=off 1=list 2=all-3p)");
SYSCTL_PROC(_hw, OID_AUTO, nx789j_tb3_procs, CTLTYPE_STRING | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_tb3_procs, "A",
    "NX789J comma-separated process prefixes using 52/1 timebase compat");
SYSCTL_PROC(_hw, OID_AUTO, nx789j_tb_compat_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_tb_compat_stats, "A",
    "NX789J 32-bit timebase compatibility telemetry");
