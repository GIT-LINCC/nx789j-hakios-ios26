/*
 * XNU loader: a UEFI application that plays the role of iBoot for an
 * open-source arm64 XNU kernel on non-Apple hardware.
 *
 *   - finds the "XNUP" payload in RAM (placed there by the boot shim on the
 *     phone, by `-device loader` under QEMU) and the Mach-O kernel inside it
 *   - picks a block of free RAM to be XNU's [physBase, physBase + memSize)
 *   - copies the Mach-O segments there, builds an Apple-format device tree
 *     and a boot_args structure behind the kernel
 *   - exits boot services, turns the MMU off and jumps to the kernel entry
 */
#include "efi.h"
#include "identity.h"         /* who iOS shall think we are: from the iPhone's own device tree (mkidentity.py) */

/* ------------------------------------------------------------------------ */
/* Fixed conventions shared with the boot shim, the packer and the kernel   */

/* The device's reserved payload RAM (UEFI memory map). Overridable at build time with
 * -DPAYLOAD_BASE=... for a device whose reservation is elsewhere (dada: 0xA8000000). */
#ifndef PAYLOAD_BASE
#define PAYLOAD_BASE        0xF0000000ULL
#endif
#define PAYLOAD_MAGIC       0x50554E58u /* "XNUP" */

struct payload_header { uint32_t magic; uint32_t size; };
struct payload_entry { char name[16]; uint32_t size; uint32_t reserved; };

#define KERNEL_VIRT_BASE    0xFFFFFFF004000000ULL /* boot_args.virtBase */
#define KERNEL_LINK_OFFSET  0x03000000ULL         /* kernel text sits 48 MB above the base */
#define BASE_ALIGN          0x02000000ULL         /* 32 MB: L2 block size with 16K pages */
#define LEGACY_MAX_MEM_SIZE 0x1F0000000ULL        /* 7.75 GB legacy cap (old 20-page bootstrap pool) */
#define MAX_MEM_SIZE        0x380000000ULL        /* 14.0 GB cap (Wave-81: 40-page bootstrap pool covers up to 16+ GB; auto-clamped to actual UEFI contiguous block, ~12.69 GB on 16 GB NX789J) */
#define MAXMEM_MB_MIN_W81   256ULL
#define MAXMEM_MB_MAX_W81   16384ULL
/*
 * A root image too big for the payload area is placed here, at a fixed
 * offset inside the kernel's memory window, once; it then survives any
 * number of kernel runs (nothing writes to it: the root is read-only).
 */
#define RESIDENT_RD_OFFSET  0x08000000ULL
#define RESIDENT_RD_RESERVE 0x30000000ULL         /* RAM that must remain for the kernel itself */
#define PAGE_SIZE_MAX       0x4000ULL

#define LOG_PARTITION       u"logdump"
#define CHECKPOINT_SELFTEST 999
#define PANIC_LOG_SIZE      0x80000u
#define NVRAM_BANK_SIZE     0x2000u
/*
 * The panic log: the last MB of XNU's window, which the kernel is told is not its memory. (It used
 * to be the tail of the payload reservation, but under the Qualcomm hypervisor that RAM behaves as
 * Device memory -- DC ZVA and unaligned loads fault there -- while the window is ordinary DRAM.)
 */
#define PANIC_LOG_RESERVE   0x100000ULL
#define PANIC_LOG_BASE      (win_base + win_size - PANIC_LOG_RESERVE)
/* RAM reserved for the payload in the UEFI memory map. -DPAYLOAD_MAX_SIZE=... where the reservation is
 * bigger: dada's Mu-Silicium map reserves 256 MB at 0xA8000000 ("Kernel", dadaPkg MemoryMapLib.c), and
 * its kernel (22 MB) and small image with the radios' firmware (64 MB) do not fit in 64. */
#ifndef PAYLOAD_MAX_SIZE
#define PAYLOAD_MAX_SIZE    0x04000000ULL
#endif

/* ------------------------------------------------------------------------ */
/* XNU structures (pexpert/pexpert/arm64/boot.h, mach-o/loader.h)           */

struct boot_video {
	uint64_t v_baseAddr, v_display, v_rowBytes, v_width, v_height, v_depth;
};

/*
 * xnu-12377's (iOS 26) pexpert/arm64/boot.h: 1024. This was 608, an older layout: the kernel then read bootFlags and
 * memSizeActual 416 bytes past what was written and zeroed here -- whatever an earlier run left in that memory, which moved with
 * the payload's size. Some images booted; others gave max_mem_actual garbage, scale_setup a thread_max of 0x7ffff600 and
 * ulock_initialize a 16 GB hash: a panic in the first second, every boot of those images (dada g2k36, g2k55..g2k58).
 */
#define BOOT_LINE_LENGTH 1024

struct boot_args {
	uint16_t revision;
	uint16_t version;
	uint64_t virtBase;
	uint64_t physBase;
	uint64_t memSize;
	uint64_t topOfKernelData;
	struct boot_video video;
	uint32_t machineType;
	uint64_t deviceTreeP;
	uint32_t deviceTreeLength;
	char commandLine[BOOT_LINE_LENGTH];
	uint64_t bootFlags;
	uint64_t memSizeActual;
};

_Static_assert(BOOT_LINE_LENGTH == 1024, "xnu-12377 BOOT_LINE_LENGTH must stay 1024");
_Static_assert(offsetof(struct boot_args, commandLine) == 108, "boot_args.commandLine ABI offset mismatch");
_Static_assert(offsetof(struct boot_args, bootFlags) == 1136, "boot_args.bootFlags ABI offset mismatch");
_Static_assert(offsetof(struct boot_args, memSizeActual) == 1144, "boot_args.memSizeActual ABI offset mismatch");
_Static_assert(sizeof(struct boot_args) == 1152 && sizeof(struct boot_args) <= PAGE_SIZE_MAX, "boot_args ABI size mismatch");
_Static_assert(PANIC_LOG_SIZE <= PANIC_LOG_RESERVE, "PANIC_LOG_SIZE must fit inside PANIC_LOG_RESERVE");

#define MH_MAGIC_64      0xFEEDFACFu
#define LC_SEGMENT_64    0x19
#define LC_UNIXTHREAD    0x5
#define LC_DYLD_CHAINED_FIXUPS 0x80000034u

struct mach_header_64 { uint32_t magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved; };
struct load_command { uint32_t cmd, cmdsize; };
struct segment_command_64 {
	uint32_t cmd, cmdsize; char segname[16];
	uint64_t vmaddr, vmsize, fileoff, filesize;
	uint32_t maxprot, initprot, nsects, flags;
};
struct section_64 {
	char sectname[16]; char segname[16];
	uint64_t addr, size;
	uint32_t offset, align, reloff, nreloc, flags, reserved1, reserved2, reserved3;
};
struct linkedit_data_command { uint32_t cmd, cmdsize, dataoff, datasize; };
struct chained_fixups_header {
	uint32_t fixups_version, starts_offset, imports_offset, symbols_offset;
	uint32_t imports_count, imports_format, symbols_format;
};
struct chained_starts_in_segment {
	uint32_t size;
	uint16_t page_size, pointer_format;
	uint64_t segment_offset;
	uint32_t max_valid_pointer;
	uint16_t page_count;
	uint16_t page_start[1];
};
#define CHAINED_PTR_START_NONE    0xFFFF
#define CHAINED_PTR_START_MULTI   0x8000  /* page_start[] entry is an index into an overflow list */
#define CHAINED_PTR_START_LAST    0x8000  /* in that overflow list, the last chain start on the page */
#define CHAINED_PTR_ARM64E_KERNEL 7

/* ------------------------------------------------------------------------ */
/* Globals and small helpers                                                */

static efi_system_table *ST;
static efi_boot_services *BS;
static efi_handle IMAGE;

static char log_buf[32768];
static uint32_t log_len;

void *
memset(void *dst, int c, size_t n)
{
	uint8_t *d = dst;
	uint8_t b = (uint8_t)c;

	while (n > 0 && (((uintptr_t)d) & 7u) != 0) {
		*d++ = b;
		n--;
	}
	if (n >= 8) {
		uint64_t w = (uint64_t)b * 0x0101010101010101ULL;
		uint64_t *dw = (uint64_t *)d;

		for (; n >= 32; n -= 32, dw += 4) {
			dw[0] = w;
			dw[1] = w;
			dw[2] = w;
			dw[3] = w;
		}
		for (; n >= 8; n -= 8) {
			*dw++ = w;
		}
		d = (uint8_t *)dw;
	}
	while (n--) {
		*d++ = b;
	}
	return dst;
}

int
memcmp(const void *a, const void *b, size_t n)
{
	const uint8_t *x = a, *y = b;

	for (; n > 0; n--, x++, y++) {
		if (*x != *y) {
			return *x < *y ? -1 : 1;
		}
	}
	return 0;
}

void *
memcpy(void *dst, const void *src, size_t n)
{
	uint8_t *d = dst;
	const uint8_t *s = src;

	/*
	 * Word at a time when possible: USB transfer buffers are uncached, where
	 * a byte loop costs one bus access per byte (6 MB/s instead of 30+).
	 */
	if ((((uintptr_t)d | (uintptr_t)s) & 7) == 0) {
		uint64_t *dw = (uint64_t *)d;
		const uint64_t *sw = (const uint64_t *)s;

		for (; n >= 32; n -= 32, dw += 4, sw += 4) {
			uint64_t a = sw[0], b = sw[1], c = sw[2], e = sw[3];
			dw[0] = a;
			dw[1] = b;
			dw[2] = c;
			dw[3] = e;
		}
		for (; n >= 8; n -= 8) {
			*dw++ = *sw++;
		}
		d = (uint8_t *)dw;
		s = (const uint8_t *)sw;
	}
	while (n--) {
		*d++ = *s++;
	}
	return dst;
}

static size_t
str_len(const char *s)
{
	size_t n = 0;
	while (s[n]) {
		n++;
	}
	return n;
}

static int
str_eq(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++, b++;
	}
	return *a == *b;
}

/*
 * Set once the loader takes commands over USB: its log travels that way, and
 * the screen is left to the kernel (and to "oem screenshot").
 */
static int screen_quiet;

static void
put_char(char c)
{
	char16 w[3] = { 0, 0, 0 };

	if (log_len < sizeof(log_buf) - 1) {
		log_buf[log_len++] = c;
	}
	if (ST->con_out != NULL && !screen_quiet) {
		if (c == '\n') {
			w[0] = '\r', w[1] = '\n';
		} else {
			w[0] = (char16)c;
		}
		ST->con_out->output_string(ST->con_out, w);
	}
}

/* printf subset: %s %x %d (64-bit values), %% */
static void
print(const char *fmt, ...)
{
	__builtin_va_list ap;
	__builtin_va_start(ap, fmt);
	for (; *fmt; fmt++) {
		if (*fmt != '%') {
			put_char(*fmt);
			continue;
		}
		fmt++;
		if (*fmt == 's') {
			const char *s = __builtin_va_arg(ap, const char *);
			while (*s) {
				put_char(*s++);
			}
		} else if (*fmt == 'x' || *fmt == 'd') {
			uint64_t v = __builtin_va_arg(ap, uint64_t);
			unsigned base = (*fmt == 'x') ? 16 : 10;
			char tmp[24];
			int i = 0;
			do {
				tmp[i++] = "0123456789abcdef"[v % base];
				v /= base;
			} while (v);
			while (i) {
				put_char(tmp[--i]);
			}
		} else {
			put_char(*fmt);
		}
	}
	__builtin_va_end(ap);
}

#define READ_SYSREG(name) ({ uint64_t _v; __asm__ volatile ("mrs %0, " #name : "=r" (_v)); _v; })

/*
 * Write back and drop cached copies of a range. Required for memory the
 * kernel will touch with the MMU (and so the data cache) off: its early code
 * builds page tables that way, and a stale cached copy of those pages would
 * be what the table walker sees once caches are turned on again.
 */
static void
flush_dcache(uint64_t start, uint64_t end)
{
	uint64_t line = 4ULL << ((READ_SYSREG(CTR_EL0) >> 16) & 0xF);
	for (uint64_t p = start & ~(line - 1); p < end; p += line) {
		__asm__ volatile ("dc civac, %0" : : "r" (p));
	}
	__asm__ volatile ("dsb sy");
}

static void
clean_dcache(uint64_t start, uint64_t end)
{
	uint64_t line = 4ULL << ((READ_SYSREG(CTR_EL0) >> 16) & 0xF);
	for (uint64_t p = start & ~(line - 1); p < end; p += line) {
		__asm__ volatile ("dc cvac, %0" : : "r" (p));
	}
	__asm__ volatile ("dsb sy");
}

/*
 * Discard cached copies without writeback so DMA results in DRAM are never
 * overwritten by stale CPU cache lines.
 */
static void
inval_dcache(uint64_t start, uint64_t end)
{
	uint64_t line = 4ULL << ((READ_SYSREG(CTR_EL0) >> 16) & 0xF);

	__asm__ volatile ("dsb sy" : : : "memory");
	for (uint64_t p = start & ~(line - 1); p < end; p += line) {
		__asm__ volatile ("dc ivac, %0" : : "r" (p) : "memory");
	}
	__asm__ volatile ("dsb sy" : : : "memory");
}

/* ------------------------------------------------------------------------ */
/* Log persistence: raw write to a GPT partition (phone only)               */

static int bb_efs_gate_check(uint8_t lun, uint16_t unit, const char *name,
    const uint8_t *type_guid, uint64_t start_lba, uint64_t lba, uint64_t count,
    uint32_t op, const char *caller);

static efi_block_io *
find_log_partition(void)
{
	static const efi_guid part_guid = EFI_PARTITION_INFO_GUID;
	static const efi_guid blk_guid = EFI_BLOCK_IO_GUID;
	static const char16 want[] = LOG_PARTITION;
	efi_handle *handles;
	uint64_t count;

	if (EFI_ERROR(BS->locate_handle_buffer(ByProtocol, &part_guid, NULL, &count, &handles))) {
		return NULL;
	}
	for (uint64_t i = 0; i < count; i++) {
		efi_partition_info *info;
		efi_block_io *bio;
		char pname[36];
		int match = 1;

		if (EFI_ERROR(BS->handle_protocol(handles[i], &part_guid, (void **)&info)) || info->type != 2) {
			continue;
		}
		for (unsigned k = 0; k < sizeof(want) / sizeof(want[0]); k++) {
			if (info->name[k] != want[k]) {
				match = 0;
				break;
			}
		}
		if (match && !EFI_ERROR(BS->handle_protocol(handles[i], &blk_guid, (void **)&bio))) {
			unsigned c = 0;
			while (c + 1u < sizeof(pname) && info->name[c] != 0) {
				pname[c] = (info->name[c] < 0x80u) ? (char)info->name[c] : '?';
				c++;
			}
			pname[c] = '\0';
			if (bb_efs_gate_check(0xffu, 0xffffu, pname, (const uint8_t *)&info->type_guid,
			    info->start_lba, 0, 0, 1u /* BLOCK_OP_WRITE */, "find_log_partition") != 0) {
				return NULL;
			}
			return bio;
		}
	}
	return NULL;
}

/*
 * The "staged" buffer holds the loader log followed by the kernel log of the
 * last run. It is what gets written to the log partition and what the host
 * fetches over USB (fastboot get_staged).
 */
static char out_buf[2 * 1024 * 1024];
/* the storage's reads for the kernel land here (block_poll); also where the log is read back */
#define BLOCK_BUFFER_SIZE  (4u << 20)
static uint8_t block_buffer[BLOCK_BUFFER_SIZE] __attribute__((aligned(0x2000)));
static const char *staged_data = out_buf;   /* what "upload" sends: normally the log in out_buf */
static uint64_t staged_len;

static void
compose_logs(const char *klog, uint64_t klog_len)
{
	static const char sep[] = "\n== KERNEL LOG ==\n", end[] = "\n== END OF LOG ==\n";
	uint64_t n = log_len;
	uint64_t pad_end;

	staged_data = out_buf;
	if (n > sizeof(out_buf) - 1) {
		n = sizeof(out_buf) - 1;
	}
	memcpy(out_buf, log_buf, (size_t)n);
	if (klog != NULL) {
		if (klog_len > sizeof(out_buf) - n - 8192) {
			klog_len = sizeof(out_buf) - n - 8192;
		}
		memcpy(out_buf + n, sep, sizeof(sep) - 1);
		n += sizeof(sep) - 1;
		memcpy(out_buf + n, klog, (size_t)klog_len);
		n += klog_len;
		memcpy(out_buf + n, end, sizeof(end) - 1);
		n += sizeof(end) - 1;
	}
	/* Zero only NUL + 4 KiB block-alignment tail instead of zeroing the full 2 MiB buffer every checkpoint. */
	pad_end = (n + 1ULL + 4095ULL) & ~4095ULL;
	if (pad_end > sizeof(out_buf)) {
		pad_end = sizeof(out_buf);
	}
	if (pad_end > n) {
		memset(out_buf + n, 0, (size_t)(pad_end - n));
	}
	staged_len = n;
}

static int hc_list_is_uefis(void);
static int hc_log_skips;                /* logs not written this run (said twice at most) */
static void hc_print_state(const char *when);
static void hc_take_back(const char *when);

static void
ramoops_save_uefi_head(void);

static void
ramoops_mirror(const char *klog, uint64_t klog_len);

static const char *last_klog;
static uint64_t last_klog_len;

static int nx789j_is_platform(void);

static void
write_logs(const char *klog, uint64_t klog_len)
{
	if (klog != NULL) {
		last_klog = klog;
		last_klog_len = klog_len;
	}
	compose_logs(klog, klog_len);
	ramoops_mirror(klog, klog_len);
	if (nx789j_is_platform()) {
		return;
	}
	efi_block_io *bio = find_log_partition();
	if (bio == NULL) {
		/* No log partition (QEMU): echo the returned kernel log on the console instead. */
		if (klog != NULL) {
			print("\n== KERNEL LOG ==\n");
			for (uint64_t i = 0; i < klog_len; i++) {
				put_char(klog[i]);
			}
			print("\n== END OF LOG ==\n");
		}
		return;
	}
	uint64_t bs = bio->media->block_size;
	uint64_t len = (staged_len + 1 + bs - 1) / bs * bs;
	if (len > sizeof(out_buf)) {
		len = sizeof(out_buf) - (sizeof(out_buf) % bs);
	}
	if (len > staged_len) {
		memset(out_buf + staged_len, 0, (size_t)(len - staged_len));
	}
	efi_status ws, rs = 0;
	int same = 0;

	/* only through UEFI's own transfer list (see hc_take_back) */
	if (!hc_list_is_uefis()) {
		if (hc_log_skips++ < 2) {
			hc_print_state("log not written");
			print("log: NOT WRITTEN to logdump: UEFI's transfer list is not the one in the controller\n");
		}
		compose_logs(klog, klog_len);
		return;
	}
	ws = bio->write_blocks(bio, bio->media->media_id, 0, len, out_buf);

	if (!EFI_ERROR(ws)) {
		bio->flush_blocks(bio);
		/*
		 * And read back: that the log is in the partition is what a run of the kernel's own UFS
		 * driver must leave possible (the controller is shared with this one). The line goes into
		 * the copy the host fetches over USB, not into the partition, which already has the rest.
		 */
		if (len <= sizeof(block_buffer)) {
			rs = bio->read_blocks(bio, bio->media->media_id, 0, len, block_buffer);
			same = !EFI_ERROR(rs) && memcmp(block_buffer, out_buf, len) == 0;
		}
	}
	print("log: %d bytes written to logdump (%x), read back %s (%x)\n", len, ws,
	    EFI_ERROR(ws) ? "not tried" : same ? "the same" : "DIFFERENT", rs);
	compose_logs(klog, klog_len);
}

static void
flush_log(void)
{
	write_logs(last_klog, last_klog_len);
}


/* ------------------------------------------------------------------------ */
/* Apple device tree writer                                                 */
/*                                                                          */
/* node := u32 nProperties, u32 nChildren, props[], children[]              */
/* prop := char name[32], u32 length, value padded to 4 bytes               */

struct dt_writer {
	uint8_t *base, *cur, *limit;
	uint32_t *counts[16]; /* [depth] -> {nProperties, nChildren} of the open node */
	int depth;
	int overflow;
};

static void
dt_prop(struct dt_writer *w, const char *name, const void *data, uint32_t len)
{
	uint32_t padded = (len + 3u) & ~3u;
	size_t need = 36u + (size_t)padded;
	size_t nlen;

	if (w->overflow || w->depth <= 0 || w->depth > 16 ||
	    (w->limit != NULL && (w->cur > w->limit || (size_t)(w->limit - w->cur) < need))) {
		w->overflow = 1;
		return;
	}
	nlen = str_len(name);
	if (nlen > 31u) {
		nlen = 31u;
	}
	memset(w->cur, 0, 32);
	memcpy(w->cur, name, nlen);
	*(uint32_t *)(w->cur + 32) = len;
	if (padded > len) {
		memset(w->cur + 36 + len, 0, padded - len);
	}
	if (len > 0) {
		memcpy(w->cur + 36, data, len);
	}
	w->cur += need;
	w->counts[w->depth - 1][0]++;
}

static void
dt_prop_str(struct dt_writer *w, const char *name, const char *value)
{
	dt_prop(w, name, value, (uint32_t)str_len(value) + 1);
}

static void
dt_prop_u32(struct dt_writer *w, const char *name, uint32_t value)
{
	dt_prop(w, name, &value, sizeof(value));
}

static void
dt_prop_u64(struct dt_writer *w, const char *name, uint64_t value)
{
	dt_prop(w, name, &value, sizeof(value));
}

/* Seconds since 1970 by the firmware's real-time clock, or 0 when it has none or it is not set. */
static uint64_t
firmware_epoch(void)
{
	static const uint16_t before_month[12] = { 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334 };
	struct efi_time t;
	uint64_t days;

	if (ST->rt == NULL || ST->rt->get_time == NULL || EFI_ERROR(ST->rt->get_time(&t, NULL)) ||
	    t.year < 2024 || t.year > 2099 || t.month < 1 || t.month > 12) {
		return 0;
	}
	days = (uint64_t)(t.year - 1970) * 365 + (t.year - 1969) / 4 + before_month[t.month - 1] + (t.day - 1);
	if (t.month > 2 && t.year % 4 == 0) {
		days++;
	}
	uint64_t secs = days * 86400 + (uint64_t)t.hour * 3600 + (uint64_t)t.minute * 60 + t.second;
	if (t.timezone != 0x7FF) {
		secs += (int64_t)t.timezone * 60;       /* local time = UTC - timezone */
	}
	return secs;
}

/* A string in a field of fixed size, the rest zeros. */
static void
dt_prop_padded(struct dt_writer *w, const char *name, const char *value, uint32_t size)
{
	uint8_t field[64];
	size_t vlen = str_len(value);

	if (size > sizeof(field)) {
		size = (uint32_t)sizeof(field);
	}
	if (vlen > size) {
		vlen = size;
	}
	memset(field, 0, sizeof(field));
	memcpy(field, value, vlen);
	dt_prop(w, name, field, size);
}

/*
 * Properties copied from the iPhone's device tree (identity.h), but one: the iPhone X's display is a
 * wide-gamut one ("artwork-display-gamut" P3), and with it iOS takes the screen for one that shows
 * extended colour (MobileGestalt's HasExtendedColorDisplay): WebKit then draws a page's tiles into
 * surfaces of ten bits a colour ('w30r', 'b3a8'), which neither the kernel's surfaces nor the window
 * server's renderer here do (eight bits, BGRA), and every page comes out black. Here the screen is
 * what the framebuffer is: sRGB.
 */
static int gamut_p3;    /* boot-arg gamut=p3 (a test): the iPhone's own "P3" left in place */

static void
dt_identity(struct dt_writer *w, const struct identity_prop *props, uint32_t count, const unsigned char *data)
{
	for (uint32_t i = 0; i < count; i++) {
		if (str_eq(props[i].name, "artwork-display-gamut") && !gamut_p3) {
			dt_prop(w, props[i].name, "sRGB", 5);
			continue;
		}
		dt_prop(w, props[i].name, data + props[i].offset, props[i].length);
	}
}

/* One property of those copied from the iPhone's device tree, by name. */
static void
dt_identity_one(struct dt_writer *w, const struct identity_prop *props, uint32_t count, const unsigned char *data, const char *name)
{
	for (uint32_t i = 0; i < count; i++) {
		if (str_eq(props[i].name, name)) {
			dt_prop(w, props[i].name, data + props[i].offset, props[i].length);
		}
	}
}

static void
dt_begin(struct dt_writer *w, const char *name)
{
	if (w->overflow || w->depth < 0 || w->depth >= 16 ||
	    (w->limit != NULL && (w->cur > w->limit || (size_t)(w->limit - w->cur) < 8u))) {
		w->overflow = 1;
		return;
	}
	if (w->depth > 0) {
		w->counts[w->depth - 1][1]++;
	}
	w->counts[w->depth++] = (uint32_t *)w->cur;
	memset(w->cur, 0, 8);
	w->cur += 8;
	dt_prop_str(w, "name", name);
}

static void
dt_end(struct dt_writer *w)
{
	if (w->depth > 0) {
		w->depth--;
	} else {
		w->overflow = 1;
	}
}

/* ------------------------------------------------------------------------ */
/* Platform description                                                     */

struct platform {
	const char *name;
	uint64_t io_base, io_size;       /* one window covering the SoC peripherals */
	uint64_t gic_dist, gic_redist;   /* GICv3 */
	uint64_t gic_redist_size;        /* the redistributors' region, 0 = 1 MB (8 GICv3 frames of 128 KB) */
	uint64_t gic_redist_stride;      /* the distance between redistributors, 0 = as GICR_TYPER says */
	uint64_t uart;                   /* PL011, 0 if none */
	int psci_hvc;                    /* the firmware's power interface is called with HVC, not SMC */
	int log_other_cpu;               /* keep notes in the log partition while a kernel starts on another core */
	int cores;                       /* at most this many processor cores, numbered from 0 ... */
	int core_shift;                  /* ... in this bit of MPIDR: the phone numbers them in the second affinity field */
	uint32_t timeout_scale;          /* a kernel on several cores gets this much longer to wait for a lock, 0: as it is */
	uint32_t small_cores;            /* a bit for each of the slower cores, by number: "small-core" in the device tree */
	uint64_t fb_base;                /* the framebuffer the firmware reports (GOP): it tells this device apart */
	uint32_t panel_width, panel_height; /* disambiguate phones sharing fb_base (0 = match any resolution) */
};

static const struct platform platform_qemu_virt = {
	.name = "qemu-virt", .io_base = 0x08000000, .io_size = 0x08000000,
	.gic_dist = 0x08000000, .gic_redist = 0x080A0000, .uart = 0x09000000, .psci_hvc = 1,
	.cores = 8, .core_shift = 0,
	/*
	 * QEMU's emulated cores stop each other all the time (every flush of a page from all the
	 * TLBs is a rendezvous of all its CPU threads), and the kernel's patience with a spin lock
	 * is that of real hardware: an eighth of a second by a 24 MHz clock, a twentieth here.
	 */
	.timeout_scale = 20,
};

static const struct platform platform_redwood = {
	/* io_base must be non-zero: XNU treats a zero SoC base as "no SoC" and skips clock setup. */
	.name = "redwood", .io_base = 0x00400000, .io_size = 0x3FC00000,
	.gic_dist = 0x17A00000, .gic_redist = 0x17A60000, .uart = 0, .log_other_cpu = 1,
	.cores = 8, .core_shift = 8,
	/*
	 * Cores 0-3 are Cortex-A55s (1.8 GHz at most), 4-7 Cortex-A78s (2.4 GHz): a big one is about
	 * 2.5 times as fast. The kernel uses the small ones only when the big ones are all busy
	 * (XNU's machine_routines.c, ml_choose_slow_core_partners()).
	 */
	.small_cores = 0x0f,
	.fb_base = 0xE1000000,
};

/*
 * dada (Xiaomi 15, Snapdragon 8 Elite / SM8750): the Milestone 5 arm64e-on-real-silicon target.  Its
 * Oryon cores carry standard PAC (paca/pacg), so the HAS_STD_PAC kernel runs natively.  Addresses from
 * the UniXNU-dada reconnaissance (docs/known-values.md); see common/devices/dada.platform.c for notes,
 * including the two-cluster MPIDR caveat (six Oryon-M at Aff1 0..5, two prime Oryon-L at Aff2=1).
 */
static const struct platform platform_dada = {
	.name = "dada",
	.io_base = 0x00400000, .io_size = 0x3FC00000,       /* one window over the SoC peripherals below DRAM (0x80000000) */
	.gic_dist = 0x16000000, .gic_redist = 0x16080000,   /* APSS interrupt-controller@16000000 */
	.gic_redist_size = 0x200000, .gic_redist_stride = 0x40000, /* redistributor-stride 0x40000; Gunyah's GICR_TYPER.VLPIS reads 0 */
	.uart = 0, .log_other_cpu = 1,                      /* UART7 is a GENI/QUP, not a PL011: log via xl log */
	.cores = 8, .core_shift = 8,                        /* Qualcomm numbers cores in MPIDR Aff1 (shift 8) */
	.small_cores = 0x0,                                 /* bring-up: no slow-core special-casing */
	.fb_base = 0xFC800000,                              /* GOP framebuffer (1200x2670, stride 0x12c0) */
	.panel_width = 1200, .panel_height = 2670,
};

/*
 * nx789j (nubia RedMagic 10 Pro, Snapdragon 8 Elite / SM8750): same SoC peripheral map, GICv3,
 * 2-cluster Oryon layout and 0xFC800000 GOP framebuffer as dada, distinguished by 1216x2688 panel.
 */
static const struct platform platform_nx789j = {
	.name = "nx789j",
	.io_base = 0x00400000, .io_size = 0x3FC00000,
	.gic_dist = 0x16000000, .gic_redist = 0x16080000,
	.gic_redist_size = 0x200000, .gic_redist_stride = 0x40000,
	.uart = 0, .log_other_cpu = 1,
	.cores = 8, .core_shift = 8,
	.small_cores = 0x0,
	.fb_base = 0xFC800000,
	.panel_width = 1216, .panel_height = 2688,
};

/*
 * The devices the loader knows, told apart by the framebuffer base their UEFI reports. A port to another
 * device adds its description here (common/new-device.sh writes a starting point, docs/PORTING.md says
 * where each value comes from); a display that matches none is QEMU's ramfb.
 */
static const struct platform *const platforms[] = {
	&platform_redwood,
	&platform_dada,
	&platform_nx789j,
};

static int
plat_is_sm8750(const struct platform *p)
{
	return p == &platform_dada || p == &platform_nx789j;
}

static const struct platform *PLAT;

static int
nx789j_is_platform(void)
{
	return PLAT == &platform_nx789j;
}

static void
draw_status_bar(unsigned quarter, uint32_t bgra);
static void
checkpoint_ramoops(const char *tag);

#define NX789J_RAMOOPS_BASE  0xE4A00000ULL
#define NX789J_RAMOOPS_SIZE  0x00200000U
#define NX789J_RAMOOPS_CAP   (NX789J_RAMOOPS_SIZE - 12U)
#define NX789J_RAMOOPS_SIG   0x43474244U

struct nx789j_ram_console {
	volatile uint32_t signature;
	volatile uint32_t start;
	volatile uint32_t size;
	uint8_t data[];
};

_Static_assert(NX789J_RAMOOPS_BASE == 0xE4A00000ULL && NX789J_RAMOOPS_SIZE == 0x00200000U,
    "NX789J RAMOOPS layout mismatch");
_Static_assert(sizeof(struct nx789j_ram_console) == 12, "nx789j_ram_console header must be 12 bytes");

static char uefi_ramoops_head[262144];
static uint32_t uefi_ramoops_head_len;

static void
ramoops_save_uefi_head(void)
{
	const struct nx789j_ram_console *ring = (const struct nx789j_ram_console *)NX789J_RAMOOPS_BASE;
	uint32_t start, size, keep, first;

	if (uefi_ramoops_head_len != 0 || ring->signature != NX789J_RAMOOPS_SIG) {
		return;
	}
	start = ring->start;
	size = ring->size;
	if (start >= NX789J_RAMOOPS_CAP || size == 0 || size > NX789J_RAMOOPS_CAP) {
		return;
	}
	/* Reconstruct linear UEFI boot log (oldest -> newest) and keep up to 256 KiB tail. */
	keep = size < sizeof(uefi_ramoops_head) ? size : (uint32_t)sizeof(uefi_ramoops_head);
	if (size < NX789J_RAMOOPS_CAP) {
		uint32_t off = size - keep;
		memcpy(uefi_ramoops_head, ring->data + off, keep);
	} else {
		uint32_t off = (start + (size - keep)) % NX789J_RAMOOPS_CAP;
		first = NX789J_RAMOOPS_CAP - off;
		if (first > keep) {
			first = keep;
		}
		memcpy(uefi_ramoops_head, ring->data + off, first);
		if (keep > first) {
			memcpy(uefi_ramoops_head + first, ring->data, keep - first);
		}
	}
	uefi_ramoops_head_len = keep;
}

static void
ramoops_mirror(const char *klog, uint64_t klog_len)
{
	static const char banner[] = "\n== XNULOADER/XNU ==\n";
	struct nx789j_ram_console *ring = (struct nx789j_ram_console *)NX789J_RAMOOPS_BASE;
	uint64_t pos = 0, avail, take;

	if (PLAT != &platform_nx789j) {
		return;
	}
	ramoops_save_uefi_head();
	ring->signature = 0;
	__asm__ volatile ("dsb sy" ::: "memory");
	if (uefi_ramoops_head_len > 0) {
		memcpy(ring->data, uefi_ramoops_head, uefi_ramoops_head_len);
		pos = uefi_ramoops_head_len;
	}
	if (pos + sizeof(banner) - 1 < NX789J_RAMOOPS_CAP) {
		memcpy(ring->data + pos, banner, sizeof(banner) - 1);
		pos += sizeof(banner) - 1;
	}
	avail = NX789J_RAMOOPS_CAP - pos;
	take = (staged_data != NULL) ? staged_len : 0ULL;
	if (take > avail) {
		memcpy(ring->data + pos, staged_data + (take - avail), (size_t)avail);
		pos += avail;
	} else if (take > 0) {
		memcpy(ring->data + pos, staged_data, (size_t)take);
		pos += take;
	}
	if (pos > NX789J_RAMOOPS_CAP) {
		pos = NX789J_RAMOOPS_CAP;
	}
	/* Flush payload data to DRAM (clamped to RAMOOPS end) BEFORE publishing DBGC signature header. */
	{
		uint64_t data_end = NX789J_RAMOOPS_BASE + 12ULL + pos;
		uint64_t ring_end = NX789J_RAMOOPS_BASE + (uint64_t)NX789J_RAMOOPS_SIZE;
		if (data_end > ring_end) {
			data_end = ring_end;
		}
		if (pos > 0) {
			flush_dcache(NX789J_RAMOOPS_BASE + 12ULL, data_end);
		}
	}
	ring->start = (uint32_t)(pos % NX789J_RAMOOPS_CAP);
	ring->size = (uint32_t)pos;
	__asm__ volatile ("dsb sy" ::: "memory");
	ring->signature = NX789J_RAMOOPS_SIG;
	flush_dcache(NX789J_RAMOOPS_BASE, NX789J_RAMOOPS_BASE + 64ULL);
	(void)klog;
	(void)klog_len;
}

/* ------------------------------------------------------------------------ */

static void nx_ufshc_restore(const char *when);

uint64_t nx789j_scm_smc(uint64_t fid, uint64_t arginfo, uint64_t a0, uint64_t a1,
    uint64_t *r1, uint64_t *r2, uint64_t *r3);

uint64_t __attribute__((noinline))
nx789j_scm_smc(uint64_t fid, uint64_t arginfo, uint64_t a0, uint64_t a1,
    uint64_t *r1, uint64_t *r2, uint64_t *r3)
{
	register uint64_t x0 __asm__("x0") = fid;
	register uint64_t x1 __asm__("x1") = arginfo;
	register uint64_t x2 __asm__("x2") = a0;
	register uint64_t x3 __asm__("x3") = a1;
	register uint64_t x4 __asm__("x4") = 0;
	register uint64_t x5 __asm__("x5") = 0;
	register uint64_t x6 __asm__("x6") = 0;
	register uint64_t x7 __asm__("x7") = 0;

	__asm__ volatile ("dsb sy\n\tsmc #0"
	    : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3),
	      "+r"(x4), "+r"(x5), "+r"(x6), "+r"(x7)
	    :
	    : "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
	      "x16", "x17", "memory");
	if (r1 != NULL) {
		*r1 = x1;
	}
	if (r2 != NULL) {
		*r2 = x2;
	}
	if (r3 != NULL) {
		*r3 = x3;
	}
	return x0;
}

static int32_t
nx789j_clear_dload_sdi(void)
{
	uint64_t r0_64 = 0, r1_64 = 0, r0_32 = 0, r1_32 = 0, scm_base;
	uint64_t r0_rd0 = 0, r1_rd0 = 0, r0_sdi = 0, r1_sdi = 0;
	uint64_t r0_wr = 0, r1_wr = 0, r0_rd1 = 0, r1_rd1 = 0;
	uint64_t r0_dload = 0, r1_dload = 0, r0_psci = 0, r1_psci = 0;

	/* Never access 0x01fd9000 directly from NS EL1: probe SMCCC FAST_CALL SCM64/32 and clear SDI + dload cookie via TZ. */
	r0_64 = nx789j_scm_smc(0xC2000106ULL, 1ULL, 0x02000601ULL, 0ULL, &r1_64, NULL, NULL);
	r0_32 = nx789j_scm_smc(0x82000106ULL, 1ULL, 0x02000601ULL, 0ULL, &r1_32, NULL, NULL);
	if (r0_64 == 0ULL && r1_64 == 1ULL) {
		scm_base = 0xC2000000ULL;
	} else if (r0_32 == 0ULL && r1_32 == 1ULL) {
		scm_base = 0x82000000ULL;
	} else {
		scm_base = 0xC2000000ULL;
	}

	r0_rd0   = nx789j_scm_smc(scm_base | 0x0501ULL, 1ULL, 0x01fd9000ULL, 0ULL, &r1_rd0, NULL, NULL);
	r0_sdi   = nx789j_scm_smc(scm_base | 0x0109ULL, 2ULL, 1ULL, 0ULL, &r1_sdi, NULL, NULL);
	r0_wr    = nx789j_scm_smc(scm_base | 0x0502ULL, 2ULL, 0x01fd9000ULL, 0ULL, &r1_wr, NULL, NULL);
	r0_rd1   = nx789j_scm_smc(scm_base | 0x0501ULL, 1ULL, 0x01fd9000ULL, 0ULL, &r1_rd1, NULL, NULL);
	r0_dload = nx789j_scm_smc(scm_base | 0x0110ULL, 2ULL, 0ULL, 0ULL, &r1_dload, NULL, NULL);
	r0_psci  = nx789j_scm_smc(0x8400000aULL, 0xc4000012ULL, 0ULL, 0ULL, &r1_psci, NULL, NULL);

	print("nx789j: scm base=%x avail64=(%x,%x) avail32=(%x,%x)\n",
	    scm_base, r0_64, r1_64, r0_32, r1_32);
	print("nx789j: dload before=(%x,%x) sdi=(%x,%x) wr=(%x,%x) after=(%x,%x) mode0=(%x,%x) reset2_feat=(%x,%x)\n",
	    r0_rd0, r1_rd0, r0_sdi, r1_sdi, r0_wr, r1_wr, r0_rd1, r1_rd1, r0_dload, r1_dload, r0_psci, r1_psci);

	return (int32_t)r0_psci;
}

static void wdt_pet(void);
static void __attribute__((noreturn)) wdt_fast_reset(uint64_t wait_ms);

static void __attribute__((noreturn))
nx789j_flush_and_reset(void)
{
	wdt_pet();
	if (PLAT == &platform_nx789j) {
		(void)nx789j_clear_dload_sdi();
	}
	flush_log();
	if (PLAT == &platform_nx789j) {
		wdt_fast_reset(1000ULL);
	}
	ST->rt->reset_system(0 /* EfiResetCold */, 0, 0, NULL);
	for (;;) {
	}
}

static void
reboot(void)
{
	hc_take_back("before the reset");
	nx_ufshc_restore("before the reset");
	nx789j_flush_and_reset();
}

/*
 * Return-from-kernel support.
 *
 * Boot services are never exited: UEFI stays resident outside XNU's memory
 * window. loader_save_ctx() records the UEFI execution environment and
 * returns 0. When the kernel is done it jumps to loader_return_stub (mapped
 * 1:1 or with the MMU off) with x0 = PA of its log, x1 = length, x2 = reason
 * (0 = orderly, 1 = early exception, then x3..x7 = ESR, ELR, FAR, LR, SP).
 * The stub switches the MMU off, reinstates the saved environment and makes
 * loader_save_ctx() return a second time, with 1.
 *
 * The EL1 physical timer (CNTP_*) is deliberately left alone: the Qualcomm
 * hypervisor traps it. The CTX_CNTP_* slots are unused.
 */
enum {
	CTX_TTBR0, CTX_TCR, CTX_MAIR, CTX_SCTLR, CTX_VBAR, CTX_CPACR, CTX_SP, CTX_SPSEL, CTX_DAIF,
	CTX_CNTV_CTL, CTX_CNTV_CVAL, CTX_CNTP_CTL, CTX_CNTP_CVAL, CTX_CNTKCTL,
	CTX_X18, CTX_X19, /* ... x30 */
	CTX_LOG_PA = CTX_X19 + 12, CTX_LOG_LEN, CTX_REASON, CTX_ESR, CTX_ELR, CTX_FAR, CTX_LR, CTX_KSP,
	CTX_TPIDR_EL1, CTX_TPIDR_EL0, CTX_TPIDRRO_EL0, CTX_SP_EL0, CTX_CONTEXTIDR, CTX_MDSCR, CTX_FPCR, CTX_FPSR,
	CTX_ICC_PMR, CTX_ICC_IGRPEN1, CTX_ICC_BPR1, CTX_COUNT
};
uint64_t loader_ctx[CTX_COUNT];
int loader_save_ctx(void);
void loader_return_stub(void);

__asm__ (
        ".text\n"
        ".balign 64\n"
        ".globl loader_save_ctx\n"
        "loader_save_ctx:\n"
        "  adrp x10, loader_ctx\n"
        "  add  x10, x10, :lo12:loader_ctx\n"
        "  mrs x9, ttbr0_el1\n   str x9, [x10, #0]\n"
        "  mrs x9, tcr_el1\n     str x9, [x10, #8]\n"
        "  mrs x9, mair_el1\n    str x9, [x10, #16]\n"
        "  mrs x9, sctlr_el1\n   str x9, [x10, #24]\n"
        "  mrs x9, vbar_el1\n    str x9, [x10, #32]\n"
        "  mrs x9, cpacr_el1\n   str x9, [x10, #40]\n"
        "  mov x9, sp\n          str x9, [x10, #48]\n"
        "  mrs x9, spsel\n       str x9, [x10, #56]\n"
        "  mrs x9, daif\n        str x9, [x10, #64]\n"
        "  mrs x9, cntv_ctl_el0\n  str x9, [x10, #72]\n"
        "  mrs x9, cntv_cval_el0\n str x9, [x10, #80]\n"
        "  mrs x9, cntkctl_el1\n   str x9, [x10, #104]\n"
        /* Qualcomm's UEFI has its own thread scheduler and keeps its current-thread
         * pointer in TPIDR_EL1; the kernel overwrites it, so it must come back intact. */
        "  mrs x9, tpidr_el1\n     str x9, [x10, #280]\n"
        "  mrs x9, tpidr_el0\n     str x9, [x10, #288]\n"
        "  mrs x9, tpidrro_el0\n   str x9, [x10, #296]\n"
        "  mrs x9, contextidr_el1\n str x9, [x10, #312]\n"
        "  mrs x9, mdscr_el1\n     str x9, [x10, #320]\n"
        "  mrs x9, s3_3_c4_c4_0\n          str x9, [x10, #328]\n"
        "  mrs x9, s3_3_c4_c4_1\n          str x9, [x10, #336]\n"
        /* GICv3 CPU interface: the kernel reprograms it for its own interrupts */
        "  mrs x9, icc_pmr_el1\n     str x9, [x10, #344]\n"
        "  mrs x9, icc_igrpen1_el1\n str x9, [x10, #352]\n"
        "  mrs x9, icc_bpr1_el1\n    str x9, [x10, #360]\n"
        "  mrs x9, spsel\n"
        "  cbz x9, 1f\n"                  /* SP_EL0 is only accessible while running on SP_EL1 */
        "  mrs x9, sp_el0\n        str x9, [x10, #304]\n"
        "1:\n"
        "  str x18, [x10, #112]\n"
        "  stp x19, x20, [x10, #120]\n"
        "  stp x21, x22, [x10, #136]\n"
        "  stp x23, x24, [x10, #152]\n"
        "  stp x25, x26, [x10, #168]\n"
        "  stp x27, x28, [x10, #184]\n"
        "  stp x29, x30, [x10, #200]\n"
        "  mov x0, #0\n"
        "  ret\n"
        ".balign 64\n"
        ".globl loader_return_stub\n"
        "loader_return_stub:\n"
        "  msr daifset, #0xf\n"
        /* PSTATE bits the kernel may have left set. PAN in particular is fatal:
         * UEFI maps its memory as EL0-accessible, so with PAN every data access
         * (including the exception handler's own stack push) faults. */
        "  .inst 0xd500409f\n"          /* msr PAN, #0 */
        "  .inst 0xd500407f\n"          /* msr UAO, #0 */
        "  mrs x9, sctlr_el1\n"
        "  bic x9, x9, #0x1\n"
        "  bic x9, x9, #0x4\n"
        "  bic x9, x9, #0x1000\n"
        "  msr sctlr_el1, x9\n"
        "  isb\n"
        "  adrp x10, loader_ctx\n"
        "  add  x10, x10, :lo12:loader_ctx\n"
        "  ldr x9, [x10, #0]\n   msr ttbr0_el1, x9\n"
        "  ldr x9, [x10, #8]\n   msr tcr_el1, x9\n"
        "  ldr x9, [x10, #16]\n  msr mair_el1, x9\n"
        "  ldr x9, [x10, #32]\n  msr vbar_el1, x9\n"
        "  ldr x9, [x10, #40]\n  msr cpacr_el1, x9\n"
        "  isb\n"
        "  tlbi vmalle1\n"
        "  dsb sy\n"
        "  ic iallu\n"
        "  isb\n"
        "  ldr x9, [x10, #24]\n  msr sctlr_el1, x9\n"
        "  isb\n"
        "  ldr x9, [x10, #56]\n"
        "  cbz x9, 1f\n"
        "  msr spsel, #1\n"
        "  ldr x9, [x10, #304]\n msr sp_el0, x9\n"
        "  b 2f\n"
        "1:\n"
        "  msr spsel, #0\n"
        "2:\n"
        "  ldr x9, [x10, #48]\n  mov sp, x9\n"
        "  ldr x9, [x10, #280]\n msr tpidr_el1, x9\n"
        "  ldr x9, [x10, #288]\n msr tpidr_el0, x9\n"
        "  ldr x9, [x10, #296]\n msr tpidrro_el0, x9\n"
        "  ldr x9, [x10, #312]\n msr contextidr_el1, x9\n"
        "  ldr x9, [x10, #320]\n msr mdscr_el1, x9\n"
        "  ldr x9, [x10, #344]\n msr icc_pmr_el1, x9\n"
        "  ldr x9, [x10, #360]\n msr icc_bpr1_el1, x9\n"
        "  ldr x9, [x10, #352]\n msr icc_igrpen1_el1, x9\n"
        "  ldr x9, [x10, #328]\n msr s3_3_c4_c4_0, x9\n"
        "  ldr x9, [x10, #336]\n msr s3_3_c4_c4_1, x9\n"
        "  ldr x9, [x10, #104]\n msr cntkctl_el1, x9\n"
        "  ldr x9, [x10, #80]\n  msr cntv_cval_el0, x9\n"
        "  ldr x9, [x10, #72]\n  msr cntv_ctl_el0, x9\n"
        "  ldr x18, [x10, #112]\n"
        "  ldp x19, x20, [x10, #120]\n"
        "  ldp x21, x22, [x10, #136]\n"
        "  ldp x23, x24, [x10, #152]\n"
        "  ldp x25, x26, [x10, #168]\n"
        "  ldp x27, x28, [x10, #184]\n"
        "  ldp x29, x30, [x10, #200]\n"
        "  stp x0, x1, [x10, #216]\n"   /* kernel log PA and length, stored with caches on */
        "  stp x2, x3, [x10, #232]\n"   /* reason, ESR */
        "  stp x4, x5, [x10, #248]\n"   /* ELR, FAR */
        "  stp x6, x7, [x10, #264]\n"   /* LR, SP */
        "  ldr x9, [x10, #64]\n  msr daif, x9\n"
        "  mov x0, #1\n"
        "  ret\n"
        );

__attribute__((noreturn)) static void
jump_to_kernel(uint64_t entry, uint64_t boot_args_pa)
{
	__asm__ volatile (
                "msr daifset, #0xf\n"
                /* Last thing before the MMU goes off: write this stack back to RAM
                 * (dirty cache lines do not survive, and we come back to this frame). */
                "mov x2, sp\n"
                "sub x2, x2, #0x400\n"
                "bic x2, x2, #63\n"
                "add x3, x2, #0x4000\n"
                "1: dc cvac, x2\n"
                "add x2, x2, #64\n"
                "cmp x2, x3\n"
                "b.lo 1b\n"
                "dsb sy\n"
                "mrs x2, sctlr_el1\n"
                "bic x2, x2, #0x1\n"    /* M: MMU off */
                "bic x2, x2, #0x4\n"    /* C: data cache off */
                "bic x2, x2, #0x1000\n" /* I: instruction cache off */
                "msr sctlr_el1, x2\n"
                "isb\n"
                "ic iallu\n"
                "dsb sy\n"
                "isb\n"
                "mov x0, %1\n"
                "br %0\n"
                : : "r" (entry), "r" (boot_args_pa) : "x0", "x2", "x3");
	__builtin_unreachable();
}

/* ------------------------------------------------------------------------ */
/* The kernel on another core.                                               */
/*                                                                          */
/* The firmware runs on core 0, one of the four small ones (Cortex-A55); the */
/* kernel uses a single core, and it had better be a big one (the A78s are   */
/* about 2.5 times as fast). With "bootcpu=N" among the kernel's arguments   */
/* the loader does not jump into the kernel itself: it has the firmware      */
/* (PSCI) start core N at other_cpu_entry, which enters the kernel exactly   */
/* as core 0 would have, and waits. UEFI stays resident and lives on core 0, */
/* so the kernel's way back is different too: other_cpu_return_stub, on core */
/* N, leaves what the kernel returned where core 0 looks for it, wakes core  */
/* 0 and switches its own core off.                                         */

#define PSCI_CPU_SUSPEND        0xC4000001u
#define PSCI_CPU_OFF            0x84000002u
#define PSCI_CPU_ON             0xC4000003u
#define PSCI_AFFINITY_INFO      0xC4000004u      /* (MPIDR, 0): 0 = that core is on, 1 = off, 2 = being started */
#define PSCI_SYSTEM_OFF         0x84000008u
#define PSCI_FEATURES           0x8400000Au
#define PSCI_SET_SUSPEND_MODE   0x8400000Fu      /* DEN0022D §5.19: 0=PC, 1=OSI (0x0E is SYSTEM_SUSPEND!) */
#define PSCI_STATE_CORE_RET     0x00000004u      /* SM8750 C4 retention (bit 30 == 0: no context loss) */
#define PSCI_STATE_CLUS_RET_PLL 0x01000054u      /* SM8750 CL5 ret-pll-off (bit 30 == 0, min 9.144 ms) */
#define PSCI_NOT_SUPPORTED      (-1)
#define PSCI_RET_DENIED         (-3)

#define CORE0_GIC_SGI_WAKE      2u               /* dedicated XNU -> Core 0 wakeup SGI (XNU uses SGI 0/1) */
#define CORE0_GIC_PPI_VTIMER    27u              /* EL1 virtual timer PPI (CNTP_* traps under Gunyah) */
#define CORE0_GIC_PRIO_WAKE     0x20u            /* strictly higher than ICC_PMR_EL1=0x40 (SPIs >= 0x80 masked) */
#define CORE0_GIC_PMR_MASK      0x40u
#define CORE0_STRAY_IRQ_LIMIT   32u              /* per-second stray non-SGI2/non-PPI27 IAR trip -> legacy WFE */

#define LOADER_INTENT_MAGIC    0x52455455524E0000ULL /* "RETURN\0\0" in CTX_ELR (x4) on reason == 0 */
#define LOADER_INTENT_POWEROFF 1ULL
#define LOADER_INTENT_RESTART  2ULL
static uint64_t kernel_return_intent;

/* each alone in a cache line: one core reads them with its caches off */
static struct {
	uint64_t entry, boot_args, probe_keys_pa, probe_slot_pa;
} other_cpu_start __attribute__((aligned(64)));
volatile uint64_t other_cpu_stage __attribute__((aligned(64)));  /* 1: that core has reached other_cpu_entry */
volatile uint64_t other_cpu_done __attribute__((aligned(64)));   /* 1: the kernel is back (other_cpu_return_stub) */
uint64_t psci_by_hvc __attribute__((aligned(64)));
/* hakios core-200 PAC probe: what the kernel's core reads for the IA key straight from physical
 * pac_std_keys (MMU/caches off), and the result of autia'ing the actual signed startup slot with it */
volatile uint64_t other_cpu_probe_key0 __attribute__((aligned(64)));
volatile uint64_t other_cpu_probe_key1 __attribute__((aligned(64)));
volatile uint64_t other_cpu_probe_autia __attribute__((aligned(64)));
uint64_t g_probe_keys_pa;   /* hakios: physical pac_std_keys, set while signing, read by the probe */
void other_cpu_entry(void);
void other_cpu_return_stub(void);
void secondary_cpu_entry(void);
/* hakios: what the first secondary core saw in secondary_cpu_entry (pacib fingerprints, IB key and
 * CPACR read-backs around a first FP instruction); written with the MMU off, read by the loader */
volatile uint64_t secondary_probe[8] __attribute__((aligned(64)));

/*
 * Where the kernel has the firmware start its other processors (/chosen/hakios,secondary-entry):
 * under Qualcomm's hypervisor the kernel's own writes to the pointer-authentication key registers
 * do not take, and a core started straight into the kernel would run with whatever keys it had
 * (and fault at the kernel's first signed pointer). So, as for the kernel's first core
 * (other_cpu_entry), the keys are put in place here, with the MMU and caches still off, before
 * going on to the kernel's reset vector. x0 (the CPU_ON context) = that vector's physical address.
 */
__asm__ (
        ".text\n"
        ".balign 64\n"
        ".globl secondary_cpu_entry\n"
        "secondary_cpu_entry:\n"
        /* exactly what other_cpu_entry does before the keys (on that core they then stay put):
         * vectors, CPACR, and the fixed bits of SCTLR with the MMU and caches off */
        "  msr daifset, #0xf\n"
        "  adrp x9, other_cpu_vectors\n"
        "  add  x9, x9, :lo12:other_cpu_vectors\n"
        "  msr vbar_el1, x9\n"
        /* (constants and other_cpu_start only: the core reads memory with its caches off, and those
         * are what was written back before the kernel started; loader_ctx and g_probe_keys_pa may not be) */
        "  movz x9, #0x30, lsl #16\n"          /* CPACR: FP and SIMD allowed (0x300000) */
        "  msr cpacr_el1, x9\n"
        "  mrs x9, sctlr_el1\n"
        "  bic x9, x9, #0x1\n"
        "  bic x9, x9, #0x4\n"
        "  bic x9, x9, #0x1000\n"
        "  msr sctlr_el1, x9\n"
        "  isb\n"
        "  .arch_extension pauth\n"
        "  movz x15, #0x3514\n"
        "  movk x15, #0x809a, lsl #16\n"
        "  movk x15, #0x0004, lsl #32\n"       /* the TCR the kernel's first core was given */
        "  msr tcr_el1, x15\n"
        "  adrp x11, other_cpu_start\n"
        "  add  x11, x11, :lo12:other_cpu_start\n"
        "  ldr x11, [x11, #16]\n"               /* probe_keys_pa: physical pac_std_keys */
        "  ldp x12, x13, [x11, #0]\n   msr APIAKeyLo_EL1, x12\n  msr APIAKeyHi_EL1, x13\n"
        "  ldp x12, x13, [x11, #16]\n  msr APIBKeyLo_EL1, x12\n  msr APIBKeyHi_EL1, x13\n"
        "  ldp x12, x13, [x11, #32]\n  msr APDAKeyLo_EL1, x12\n  msr APDAKeyHi_EL1, x13\n"
        "  ldp x12, x13, [x11, #48]\n  msr APDBKeyLo_EL1, x12\n  msr APDBKeyHi_EL1, x13\n"
        "  ldp x12, x13, [x11, #64]\n  msr APGAKeyLo_EL1, x12\n  msr APGAKeyHi_EL1, x13\n"
        "  isb\n"
        /* probe: fingerprint, IB key and CPACR; then a first FP instruction; again; then the keys once
         * more and a last fingerprint (x14 = value, x15 = modifier, as the kernel's "first heartbeat") */
        "  adrp x16, secondary_probe\n"
        "  add  x16, x16, :lo12:secondary_probe\n"
        "  movz x14, #0x4000\n  movk x14, #0x0700, lsl #16\n  movk x14, #0xfff0, lsl #32\n  movk x14, #0xffff, lsl #48\n"
        "  movz x15, #0x1234\n"
        "  mov x17, x14\n  pacib x17, x15\n  str x17, [x16, #0]\n"
        "  mrs x17, APIBKeyLo_EL1\n  str x17, [x16, #8]\n"
        "  mrs x17, cpacr_el1\n  str x17, [x16, #16]\n"
        "  .inst 0x9e6703e0\n"                  /* fmov d0, xzr: a first FP instruction */
        "  mrs x17, cpacr_el1\n  str x17, [x16, #24]\n"
        "  mov x17, x14\n  pacib x17, x15\n  str x17, [x16, #32]\n"
        "  mrs x17, APIBKeyLo_EL1\n  str x17, [x16, #40]\n"
        "  ldp x12, x13, [x11, #0]\n   msr APIAKeyLo_EL1, x12\n  msr APIAKeyHi_EL1, x13\n"
        "  ldp x12, x13, [x11, #16]\n  msr APIBKeyLo_EL1, x12\n  msr APIBKeyHi_EL1, x13\n"
        "  ldp x12, x13, [x11, #32]\n  msr APDAKeyLo_EL1, x12\n  msr APDAKeyHi_EL1, x13\n"
        "  ldp x12, x13, [x11, #48]\n  msr APDBKeyLo_EL1, x12\n  msr APDBKeyHi_EL1, x13\n"
        "  ldp x12, x13, [x11, #64]\n  msr APGAKeyLo_EL1, x12\n  msr APGAKeyHi_EL1, x13\n"
        "  movz x9, #0x30, lsl #16\n  msr cpacr_el1, x9\n"
        "  isb\n"
        "  mov x17, x14\n  pacib x17, x15\n  str x17, [x16, #48]\n"
        "  movz x17, #0x5ec0\n  str x17, [x16, #56]\n"
        "  dsb sy\n"
        /* one call into the firmware (PSCI_VERSION) with the keys in place: the hypervisor takes the
         * core's registers as they are now, keys included, instead of what it held from CPU_ON */
        "  mov x20, x0\n"
        "  adrp x10, psci_by_hvc\n"
        "  ldr x9, [x10, :lo12:psci_by_hvc]\n"
        "  movz x0, #0x0000\n"
        "  movk x0, #0x8400, lsl #16\n"
        "  cbnz x9, 1f\n"
        "  smc #0\n"
        "  b 2f\n"
        "1: hvc #0\n"
        "2: isb\n"
        "  mov x9, x20\n"
        "  mov x0, #0\n"
        "  br x9\n"
);

__asm__ (
        ".text\n"
        ".balign 64\n"
        ".globl other_cpu_entry\n"
        "other_cpu_entry:\n"                    /* x0 = &other_cpu_start; MMU and caches are off */
        "  msr daifset, #0xf\n"
        /* until the kernel has vectors of its own, an exception must not go nowhere */
        "  adrp x9, other_cpu_vectors\n"
        "  add  x9, x9, :lo12:other_cpu_vectors\n"
        "  msr vbar_el1, x9\n"
        /* what the firmware had set up on the core the kernel used to start on, the kernel may take
         * for granted: floating point allowed (CPACR), the fixed bits of SCTLR */
        "  adrp x10, loader_ctx\n"
        "  add  x10, x10, :lo12:loader_ctx\n"
        "  ldr x9, [x10, #40]\n"
        "  msr cpacr_el1, x9\n"
        "  ldr x9, [x10, #24]\n"
        "  bic x9, x9, #0x1\n"
        "  bic x9, x9, #0x4\n"
        "  bic x9, x9, #0x1000\n"
        "  msr sctlr_el1, x9\n"
        "  isb\n"
        /*
         * The pointer-authentication keys and TCR, before the kernel: under Qualcomm's hypervisor the
         * kernel's own writes to the key registers do not take -- what a core holds is what was written
         * to it first. So the first write is the real key, every key (an earlier probe here wrote a zero
         * IB key first, and that core then authenticated with zero while every other core used the real
         * one). secondary_cpu_entry does the same for the kernel's other cores.
         */
        "  .arch_extension pauth\n"
        "  ldr x11, [x0, #16]\n"               /* probe_keys_pa: physical pac_std_keys */
        "  movz x15, #0x3514\n"
        "  movk x15, #0x809a, lsl #16\n"
        "  movk x15, #0x0004, lsl #32\n"       /* x15 = 0x00000004809a3514 = loader's final TCR */
        "  msr tcr_el1, x15\n"
        "  ldp x12, x13, [x11, #0]\n   msr APIAKeyLo_EL1, x12\n  msr APIAKeyHi_EL1, x13\n"
        "  ldp x12, x13, [x11, #16]\n  msr APIBKeyLo_EL1, x12\n  msr APIBKeyHi_EL1, x13\n"
        "  ldp x12, x13, [x11, #32]\n  msr APDAKeyLo_EL1, x12\n  msr APDAKeyHi_EL1, x13\n"
        "  ldp x12, x13, [x11, #48]\n  msr APDBKeyLo_EL1, x12\n  msr APDBKeyHi_EL1, x13\n"
        "  ldp x12, x13, [x11, #64]\n  msr APGAKeyLo_EL1, x12\n  msr APGAKeyHi_EL1, x13\n"
        "  isb\n"
        "  dsb sy\n"
        "  adrp x9, other_cpu_stage\n"
        "  add  x9, x9, :lo12:other_cpu_stage\n"
        "  mov x10, #1\n"
        "  str x10, [x9]\n"
        "  ldp x9, x10, [x0]\n"
        "  mov x0, x10\n"
        "  br x9\n"
        "other_cpu_fault:\n"                    /* as an early exception in the kernel: reason 1 */
        "  mrs x3, esr_el1\n"
        "  mrs x4, elr_el1\n"
        "  mrs x5, far_el1\n"
        "  mov x6, x30\n"
        "  mov x7, sp\n"
        "  mov x0, #0\n"
        "  mov x1, #0\n"
        "  mov x2, #1\n"
        "  b other_cpu_return_stub\n"
        ".balign 0x800\n"
        "other_cpu_vectors:\n"
        "  b other_cpu_fault\n  .balign 0x80\n  b other_cpu_fault\n  .balign 0x80\n"
        "  b other_cpu_fault\n  .balign 0x80\n  b other_cpu_fault\n  .balign 0x80\n"
        "  b other_cpu_fault\n  .balign 0x80\n  b other_cpu_fault\n  .balign 0x80\n"
        "  b other_cpu_fault\n  .balign 0x80\n  b other_cpu_fault\n  .balign 0x80\n"
        "  b other_cpu_fault\n  .balign 0x80\n  b other_cpu_fault\n  .balign 0x80\n"
        "  b other_cpu_fault\n  .balign 0x80\n  b other_cpu_fault\n  .balign 0x80\n"
        "  b other_cpu_fault\n  .balign 0x80\n  b other_cpu_fault\n  .balign 0x80\n"
        "  b other_cpu_fault\n  .balign 0x80\n  b other_cpu_fault\n  .balign 0x80\n"
        ".balign 64\n"
        ".globl other_cpu_return_stub\n"
        "other_cpu_return_stub:\n"              /* x0..x7 as for loader_return_stub */
        "  msr daifset, #0xf\n"
        "  .inst 0xd500409f\n"                  /* msr PAN, #0 */
        "  .inst 0xd500407f\n"                  /* msr UAO, #0 */
        "  mrs x9, sctlr_el1\n"
        "  bic x9, x9, #0x1\n"
        "  bic x9, x9, #0x4\n"
        "  bic x9, x9, #0x1000\n"
        "  msr sctlr_el1, x9\n"
        "  isb\n"
        "  adrp x10, loader_ctx\n"
        "  add  x10, x10, :lo12:loader_ctx\n"
        "  stp x0, x1, [x10, #216]\n"           /* kernel log PA and length */
        "  stp x2, x3, [x10, #232]\n"           /* reason, ESR */
        "  stp x4, x5, [x10, #248]\n"           /* ELR, FAR */
        "  stp x6, x7, [x10, #264]\n"           /* LR, SP */
        "  adrp x10, other_cpu_done\n"
        "  add  x10, x10, :lo12:other_cpu_done\n"
        "  mov x9, #1\n"
        "  str x9, [x10]\n"
        "  dsb sy\n"
        "  sev\n"
        /* Wake physical Core 0 (MPIDR 0x0) out of PSCI_CPU_SUSPEND via dedicated GICv3 SGI 2 (0x02000001). */
        "  mrs x9, icc_sre_el1\n"
        "  tbz x9, #0, 3f\n"
        "  mov x9, #1\n"
        "  movk x9, #0x0200, lsl #16\n"
        "  msr icc_sgi1r_el1, x9\n"
        "  isb\n"
        "3:\n"
        "  adrp x10, psci_by_hvc\n"
        "  add  x10, x10, :lo12:psci_by_hvc\n"
        "  ldr x9, [x10]\n"
        "  mov x0, #0x0002\n"                   /* PSCI CPU_OFF: does not return */
        "  movk x0, #0x8400, lsl #16\n"
        "  cbnz x9, 2f\n"
        "  smc #0\n"
        "1: wfi\n"
        "  b 1b\n"
        "2: hvc #0\n"
        "  b 1b\n"
        );

static uint64_t smc_call(uint64_t id, uint64_t a1, uint64_t a2, uint64_t *r1, uint64_t *r2);
static uint64_t smc_x3;
static const struct platform *PLAT;
static void clean_dcache(uint64_t start, uint64_t end);
static void flush_dcache(uint64_t start, uint64_t end);
static void inval_dcache(uint64_t start, uint64_t end);

/* What the kernel shows a watching loader (struct loader_live in XNU's loader_return.c). */
struct kernel_live {
	uint64_t magic;                 /* "XNULIVE!" */
	uint64_t heartbeat;             /* goes up every 10 seconds while the kernel is alive */
	uint64_t log, log_len, log_ring_at, log_wrapped;        /* the kernel's virtual addresses: add the slide */
	uint64_t log_head, log_ring;    /* the log: this much from the start of the boot, then a ring this big */
	uint64_t recording;             /* (a virtual address too) { physical address, bytes } of a screen recording */
	uint64_t stop;                  /* ours to write: the host wants the run to end ("oem stop") */
	uint64_t magic2;                /* "XNULIVE2": the kernel is new enough to have what follows */
	uint64_t sound;                 /* (a virtual address too) the same for a recording of the sound */
	uint64_t crumb;                 /* the last loader_checkpoint(n) the kernel passed */
};

/*
 * Battery state shared with XNU.  Qualcomm's charger firmware remains a UEFI
 * boot-service client on core 0 while XNU runs on another core.  The loader is
 * therefore the one safe place to call it; XNU only reads this cache.
 */
#define LOADER_BATTERY_MAGIC            0x2154544142574452ULL /* "RDWBATT!" */
#define LOADER_BATTERY_VERSION          1
#define LOADER_BATTERY_VALID            (1u << 0)
#define LOADER_BATTERY_PRESENT          (1u << 1)
#define LOADER_BATTERY_CHARGER_PRESENT  (1u << 2)
#define LOADER_BATTERY_VOLTAGE_VALID    (1u << 3)
#define LOADER_BATTERY_CHARGING         (1u << 4)
#define LOADER_BATTERY_SOC_ESTIMATED    (1u << 5)

struct loader_battery {
	uint64_t magic;
	uint32_t version, size;
	volatile uint32_t sequence;
	uint32_t flags;
	int32_t soc_percent;
	int32_t voltage_mv;
	int32_t current_ma;
	int32_t temperature_c;
	uint32_t charger_action;
	uint32_t polls;
	uint32_t failures;
	uint32_t reserved;
};

/*
 * Layout returned by QcomChargerDxeLA's GetChargingAction, word offsets confirmed by dumping the
 * raw buffer on this phone: [2] state of charge, [3] charge current (signed mA), [4] battery
 * voltage (mV), [5] temperature (C). `rest` is oversized on purpose so a firmware that writes
 * more than the fields we name cannot smash the stack.
 */
struct qcom_battery_status {
	uint32_t status0, status1;
	int32_t state_of_charge;
	int32_t charge_current_ma;
	int32_t battery_voltage_mv;
	int32_t battery_temperature_c;
	uint32_t rest[26];
};

static struct loader_battery charger_shared __attribute__((aligned(0x2000))) = {
	.magic = LOADER_BATTERY_MAGIC,
	.version = LOADER_BATTERY_VERSION,
	.size = sizeof(struct loader_battery),
	.soc_percent = -1,
	.voltage_mv = -1,
	.current_ma = 0,
	.temperature_c = -273,
	.charger_action = 0xffffffffu,
};
static efi_charger_ex *CHARGER_EX;
static efi_qcom_charger *QCOM_CHARGER;
static int charger_enabled;

/* The screen recording the last kernel left in memory, if it made one ("oem recording" stages it). */
static const char *recording_data;
static uint64_t recording_len;
/* ... and the recording of the sound ("oem sound"). */
static const char *sound_data;
static uint64_t sound_len;
#define KERNEL_LIVE_MAGIC2      0x324556494c554e58ULL
#define KERNEL_LIVE_MAGIC       0x214556494c554e58ULL
#define OTHER_CPU_NOT_STARTED   1000    /* run_on_other_cpu(): the firmware said yes but the core never arrived */
#define OTHER_CPU_HUNG          1001    /* ... the kernel stopped giving signs of life */
#define START_SECONDS           5
#define SILENCE_SECONDS         50
#define NOTE_SECONDS            24      /* how long the kernel's progress is written down as it happens */

static void wdt_pet(void);
static int wdt_armed;
/*
 * Dead-man switch: the watchdog is only fed while the host has spoken within HOST_SILENCE_SECONDS.
 * A loader the host can no longer reach (its USB wedged, or the loader itself stuck) lets the
 * watchdog reset the phone, which then comes back up in Android on its own.
 */
#define HOST_SILENCE_SECONDS    180
static uint64_t host_last_cmd;
static int getenv_wdt_off = 0;   /* set to 1 to run dada without the watchdog */

/*
 * While a kernel runs on another core and this one watches it: where it shows its signs of life,
 * for the commands that the host sends meanwhile (usb_poll_command).
 */
static const struct kernel_live *running_live;
static uint64_t running_slide;
static void usb_poll_command(void);
static int usb_is_active(void);

static uint64_t
seconds_since(uint64_t then)
{
	return (READ_SYSREG(CNTVCT_EL0) - then) / READ_SYSREG(CNTFRQ_EL0);
}

/* Reverse a stretch of memory in place. */
static void
reverse(char *p, uint64_t n)
{
	for (uint64_t i = 0; i < n / 2; i++) {
		char c = p[i];

		p[i] = p[n - 1 - i];
		p[n - 1 - i] = c;
	}
}

/*
 * The log of a kernel that did not come back to hand it over: put its two parts in order
 * (the ring's oldest character first) and say where it is and how long.
 */
static void
log_of_hung_kernel(const struct kernel_live *live, uint64_t slide)
{
	char *log = (char *)(live->log + slide);
	uint32_t len, ring_at;

	loader_ctx[CTX_LOG_PA] = loader_ctx[CTX_LOG_LEN] = 0;
	len = *(volatile uint32_t *)(live->log_len + slide);
	ring_at = *(volatile uint32_t *)(live->log_ring_at + slide);
	if (*(volatile uint8_t *)(live->log_wrapped + slide) && ring_at < live->log_ring) {
		/* rotate the ring left by ring_at: three reversals */
		reverse(log + live->log_head, ring_at);
		reverse(log + live->log_head + ring_at, live->log_ring - ring_at);
		reverse(log + live->log_head, live->log_ring);
		len = (uint32_t)(live->log_head + live->log_ring);
	}
	if (len <= live->log_head + live->log_ring) {
		loader_ctx[CTX_LOG_PA] = (uint64_t)(uintptr_t)log;
		loader_ctx[CTX_LOG_LEN] = len;
	}
}

/*
 * The log of a kernel that is alive and is merely being asked how it is doing ("oem log" during
 * a run): a copy in the right order after the loader's own log, with nothing moved under the
 * kernel's feet.
 */
static void
compose_live_log(const struct kernel_live *live, uint64_t slide)
{
	static const char sep[] = "\n== KERNEL LOG (the kernel is still running) ==\n";
	const char *log = (const char *)(live->log + slide);
	uint32_t len = *(volatile uint32_t *)(live->log_len + slide);
	uint32_t ring_at = *(volatile uint32_t *)(live->log_ring_at + slide);
	int wrapped = *(volatile uint8_t *)(live->log_wrapped + slide);
	uint64_t n, room = sizeof(out_buf) - 8192;

	{
		static int secondary_probe_said;

		flush_dcache((uint64_t)(uintptr_t)secondary_probe, (uint64_t)(uintptr_t)secondary_probe + sizeof(secondary_probe));
		if (!secondary_probe_said && secondary_probe[7] == 0x5ec0) {
			secondary_probe_said = 1;
			print("secondary probe: pacib %x ib %x cpacr %x | after fp: cpacr %x pacib %x ib %x | rewritten: pacib %x\n",
			    secondary_probe[0], secondary_probe[1], secondary_probe[2], secondary_probe[3], secondary_probe[4],
			    secondary_probe[5], secondary_probe[6]);
		}
	}
	compose_logs(NULL, 0);
	n = staged_len;
#define PUT(from, size) do { \
	uint64_t take = (size); \
	if (n + take > room) { \
	        take = room - n; \
	} \
	memcpy(out_buf + n, (from), take); \
	n += take; \
} while (0)
	PUT(sep, sizeof(sep) - 1);
	if (!wrapped || ring_at >= live->log_ring) {
		PUT(log, len <= live->log_head + live->log_ring ? len : live->log_head + live->log_ring);
	} else {
		PUT(log, live->log_head);
		PUT(log + live->log_head + ring_at, live->log_ring - ring_at);
		PUT(log + live->log_head, ring_at);
	}
#undef PUT
	staged_len = n;
}

static void print(const char *fmt, ...);
static void flush_log(void);
static void put_char(char c);

/* A voltage-only fallback is deliberately conservative; the real QG SOC wins whenever available. */
static int
soc_from_voltage(uint32_t mv)
{
	if (mv <= 3300) return 0;
	if (mv < 3700) return (int)((mv - 3300) * 10 / 400);
	if (mv < 3900) return 10 + (int)((mv - 3700) * 40 / 200);
	if (mv < 4200) return 50 + (int)((mv - 3900) * 40 / 300);
	if (mv < 4400) return 90 + (int)((mv - 4200) * 10 / 200);
	return 100;
}

/* Read-only status query.  No TakeAction call and no charger-limit writes are made here. */
static void
charger_poll(void)
{
	struct qcom_battery_status status;
	uint32_t action = 0xffffffffu, flags = 0, voltage = 0;
	uint8_t present = 0, plugged = 0;
	efi_status s;
	int have_soc = 0, have_voltage = 0;

	if (!charger_enabled) {
		return;
	}
	memset(&status, 0, sizeof(status));

	charger_shared.sequence++;
	__asm__ volatile ("dmb ish" ::: "memory");
	if (CHARGER_EX != NULL) {
		s = CHARGER_EX->get_battery_presence(&present);
		if (!EFI_ERROR(s) && present) flags |= LOADER_BATTERY_PRESENT;
		s = CHARGER_EX->get_charger_presence(&plugged);
		if (!EFI_ERROR(s) && plugged) flags |= LOADER_BATTERY_CHARGER_PRESENT;
		s = CHARGER_EX->get_battery_voltage(&voltage);
		if (!EFI_ERROR(s) && voltage >= 2500 && voltage <= 5000) {
			have_voltage = 1;
			flags |= LOADER_BATTERY_VOLTAGE_VALID;
			charger_shared.voltage_mv = (int32_t)voltage;
		}
	}
	if (QCOM_CHARGER != NULL) {
		s = QCOM_CHARGER->get_charging_action(&action, &status, 0);
		if (!EFI_ERROR(s)) {
			charger_shared.charger_action = action;
			if (status.battery_voltage_mv >= 2500 && status.battery_voltage_mv <= 5000) {
				charger_shared.voltage_mv = status.battery_voltage_mv;
				have_voltage = 1;
				flags |= LOADER_BATTERY_VOLTAGE_VALID;
			}
			/*
			 * GetChargingAction returns the firmware's state of charge in word [2] of its
			 * output (confirmed by dumping the raw buffer on this device). We use it as-is
			 * EXCEPT when the fuel gauge is clearly not ready yet: right after initialize()
			 * it can report a near-empty SOC while the cell voltage says otherwise, which is
			 * where the old "shows 1% on a half-full battery" came from. A Li-ion cell above
			 * ~3.6 V is never under 5%, so in that case we distrust the gauge and fall back to
			 * the voltage estimate below until it settles.
			 */
			if (status.state_of_charge >= 0 && status.state_of_charge <= 100) {
				int vmv = have_voltage ? charger_shared.voltage_mv : 0;
				if (status.state_of_charge < 5 && vmv > 3600) {
					/* fuel gauge not settled; leave it to the voltage fallback */
				} else {
					charger_shared.soc_percent = status.state_of_charge;
					have_soc = 1;
					flags |= LOADER_BATTERY_VALID;
				}
			}
			charger_shared.current_ma = status.charge_current_ma;
			charger_shared.temperature_c = status.battery_temperature_c;
		}
	}
	if (!have_soc && have_voltage) {
		charger_shared.soc_percent = soc_from_voltage((uint32_t)charger_shared.voltage_mv);
		flags |= LOADER_BATTERY_VALID | LOADER_BATTERY_SOC_ESTIMATED;
	}
	if (plugged && charger_shared.soc_percent < 100) {
		flags |= LOADER_BATTERY_CHARGING;
	}
	charger_shared.flags = flags;
	charger_shared.polls++;
	if (!(flags & LOADER_BATTERY_VALID)) charger_shared.failures++;
	__asm__ volatile ("dmb ish" ::: "memory");
	charger_shared.sequence++;
	clean_dcache((uint64_t)(uintptr_t)&charger_shared,
	    (uint64_t)(uintptr_t)&charger_shared + sizeof(charger_shared));
}

/* ------------------------------------------------------------------------ */
/* UFS survey (ufs=1): what the phone's storage holds, read only            */

/*
 * The phone's storage as Qualcomm's own UFS driver in this UEFI sees it (UFSDxe): every raw
 * logical unit, every GPT partition with its name, place and size, and for the partitions there
 * are reference images of -- firmware-update/ in the ROM's fw.zip -- an FNV-1a hash of exactly
 * as many bytes as the image has, which tools/ufs-survey.py computes from the images on the host.
 * Where the two agree, reading through this driver gives the bytes that are on the flash, and that
 * is the ground a block device for the kernel is to stand on.
 *
 * Only read_blocks is ever called here: nothing is written, flushed or reset. It runs before the
 * kernel is started, with UEFI's boot services whole and interrupts on.
 */
static const struct {
	const char *name;
	uint64_t bytes;
} ufs_references[] = {
	{ "bluetooth", 503808 }, { "abl", 208896 }, { "aop", 208896 }, { "xbl", 3706880 },
	{ "tz", 3710976 }, { "hyp", 3653632 }, { "dsp", 67108864 }, { "modem", 214265856 },
};

static uint8_t ufs_buffer[1024 * 1024] __attribute__((aligned(4096)));

static uint64_t
ufs_fnv(uint64_t h, const uint8_t *p, uint64_t n)
{
	for (uint64_t i = 0; i < n; i++) {
		h = (h ^ p[i]) * 0x100000001b3ULL;
	}
	return h;
}

/* the partition's name in ASCII (GPT names are UTF-16; these are all plain letters) */
static void
ufs_name(const efi_partition_info *info, char *out, unsigned size)
{
	unsigned i = 0;

	for (; i + 1 < size && i < 36 && info->name[i] != 0; i++) {
		out[i] = info->name[i] < 0x80 ? (char)info->name[i] : '?';
	}
	out[i] = 0;
}

/* "bluetooth_a" and "bluetooth_b" are both "bluetooth": the image is the same for either slot */
static int
ufs_reference_of(const char *name)
{
	for (unsigned r = 0; r < sizeof(ufs_references) / sizeof(ufs_references[0]); r++) {
		const char *a = ufs_references[r].name, *b = name;

		while (*a && *a == *b) {
			a++;
			b++;
		}
		if (*a == 0 && (*b == 0 || ((b[0] == '_') && (b[1] == 'a' || b[1] == 'b') && b[2] == 0))) {
			return (int)r;
		}
	}
	return -1;
}

static void
ufs_hash_partition(efi_block_io *bio, const char *name, uint64_t bytes)
{
	uint64_t bs = bio->media->block_size, h = 0xcbf29ce484222325ULL, done = 0, started = READ_SYSREG(CNTVCT_EL0);
	uint64_t chunk = sizeof(ufs_buffer) / bs * bs, lba = 0;

	if (bs == 0 || bs > sizeof(ufs_buffer) || (bio->media->last_block + 1) * bs < bytes) {
		print("ufs: %s: %d bytes asked for, the partition is smaller\n", name, bytes);
		return;
	}
	while (done < bytes) {
		uint64_t want = bytes - done < chunk ? (bytes - done + bs - 1) / bs * bs : chunk;
		efi_status s = bio->read_blocks(bio, bio->media->media_id, lba, want, ufs_buffer);

		if (EFI_ERROR(s)) {
			print("ufs: %s: reading at block %d: error %x\n", name, lba, (uint64_t)s);
			return;
		}
		if (done == 0) {
			print("ufs: %s: begins", name);
			for (int k = 0; k < 16; k++) {
				print(" %x", (uint64_t)ufs_buffer[k]);
			}
			print("\n");
		}
		h = ufs_fnv(h, ufs_buffer, bytes - done < want ? bytes - done : want);
		done += bytes - done < want ? bytes - done : want;
		lba += want / bs;
		if (wdt_armed) {
			wdt_pet();
		}
	}
	print("ufs: %s: fnv %x over %d bytes, %d ms\n", name, h, bytes,
	    (READ_SYSREG(CNTVCT_EL0) - started) * 1000 / READ_SYSREG(CNTFRQ_EL0));
}

/* CRC-32 as GPT and UFS write verification use it (IEEE 802.3, reflected, 0xedb88320). */
static uint32_t ufs_crc32_table[256];

static uint32_t
ufs_crc32_sw(const uint8_t *p, uint64_t n)
{
	uint32_t c = 0xffffffffu;

	if (ufs_crc32_table[1] == 0) {
		for (uint32_t i = 0; i < 256u; i++) {
			uint32_t v = i;

			for (int k = 0; k < 8; k++) {
				v = (v >> 1) ^ (0xedb88320u & (0u - (v & 1u)));
			}
			ufs_crc32_table[i] = v;
		}
	}
	for (uint64_t i = 0; i < n; i++) {
		c = ufs_crc32_table[(c ^ p[i]) & 0xffu] ^ (c >> 8);
	}
	return ~c;
}

static uint32_t
ufs_crc32(const uint8_t *p, uint64_t n)
{
	if (n == 0) {
		return 0;
	}
#if defined(__aarch64__)
	if (((READ_SYSREG(ID_AA64ISAR0_EL1) >> 16) & 0xfu) != 0) {
		uint32_t c = 0xffffffffu;

		/* Align to 8-byte boundary before 64-bit hardware crc32x loop (IEEE 0xedb88320). */
		if (n >= 1 && (((uintptr_t)p) & 1u)) {
			uint32_t b = *p++;
			__asm__(".arch_extension crc\n\tcrc32b %w0, %w0, %w1" : "+r"(c) : "r"(b));
			n--;
		}
		if (n >= 2 && (((uintptr_t)p) & 2u)) {
			uint32_t h = *(const uint16_t *)p;
			__asm__(".arch_extension crc\n\tcrc32h %w0, %w0, %w1" : "+r"(c) : "r"(h));
			p += 2;
			n -= 2;
		}
		if (n >= 4 && (((uintptr_t)p) & 4u)) {
			uint32_t w = *(const uint32_t *)p;
			__asm__(".arch_extension crc\n\tcrc32w %w0, %w0, %w1" : "+r"(c) : "r"(w));
			p += 4;
			n -= 4;
		}
		while (n >= 32) {
			const uint64_t *q = (const uint64_t *)p;
			uint64_t v0 = q[0], v1 = q[1], v2 = q[2], v3 = q[3];
			__asm__(
				".arch_extension crc\n\t"
				"crc32x %w0, %w0, %x1\n\t"
				"crc32x %w0, %w0, %x2\n\t"
				"crc32x %w0, %w0, %x3\n\t"
				"crc32x %w0, %w0, %x4"
				: "+r"(c) : "r"(v0), "r"(v1), "r"(v2), "r"(v3));
			p += 32;
			n -= 32;
		}
		while (n >= 8) {
			uint64_t v = *(const uint64_t *)p;
			__asm__(".arch_extension crc\n\tcrc32x %w0, %w0, %x1" : "+r"(c) : "r"(v));
			p += 8;
			n -= 8;
		}
		if (n >= 4) {
			uint32_t w = *(const uint32_t *)p;
			__asm__(".arch_extension crc\n\tcrc32w %w0, %w0, %w1" : "+r"(c) : "r"(w));
			p += 4;
			n -= 4;
		}
		if (n >= 2) {
			uint32_t h = *(const uint16_t *)p;
			__asm__(".arch_extension crc\n\tcrc32h %w0, %w0, %w1" : "+r"(c) : "r"(h));
			p += 2;
			n -= 2;
		}
		if (n >= 1) {
			uint32_t b = *p;
			__asm__(".arch_extension crc\n\tcrc32b %w0, %w0, %w1" : "+r"(c) : "r"(b));
		}
		return ~c;
	}
#endif
	return ufs_crc32_sw(p, n);
}

/*
 * A unit's GPT checks itself: its header carries a CRC-32 of the header and one of the table of
 * partitions. Whatever firmware is on the phone, the bytes read are the bytes on the flash only if
 * both come out right -- the one check here that does not depend on having the same images.
 */
static void
ufs_check_gpt(efi_block_io *bio, uint64_t unit)
{
	uint64_t bs = bio->media->block_size, entries_lba, count, size, bytes, read;
	uint32_t header_size, header_crc, entries_crc, got_header, got_entries;
	uint8_t header[512];

	if (bs < 512 || bs > sizeof(ufs_buffer) ||
	    EFI_ERROR(bio->read_blocks(bio, bio->media->media_id, 1, bs, ufs_buffer))) {
		print("ufs: unit %d: the GPT header could not be read\n", unit);
		return;
	}
	if (ufs_buffer[0] != 'E' || ufs_buffer[1] != 'F' || ufs_buffer[2] != 'I' || ufs_buffer[3] != ' ' ||
	    ufs_buffer[4] != 'P' || ufs_buffer[5] != 'A' || ufs_buffer[6] != 'R' || ufs_buffer[7] != 'T') {
		print("ufs: unit %d: no GPT header in block 1\n", unit);
		return;
	}
	memcpy(header, ufs_buffer, sizeof(header));
	header_size = *(uint32_t *)(header + 12);
	header_crc = *(uint32_t *)(header + 16);
	entries_lba = *(uint64_t *)(header + 72);
	count = *(uint32_t *)(header + 80);
	size = *(uint32_t *)(header + 84);
	entries_crc = *(uint32_t *)(header + 88);
	if (header_size < 92 || header_size > sizeof(header)) {
		print("ufs: unit %d: GPT header size %d\n", unit, (uint64_t)header_size);
		return;
	}
	*(uint32_t *)(header + 16) = 0;
	got_header = ufs_crc32(header, header_size);
	bytes = count * size;
	if (bytes == 0 || bytes > sizeof(ufs_buffer)) {
		print("ufs: unit %d: GPT header crc %s, a table of %d bytes not checked\n", unit,
		    got_header == header_crc ? "right" : "WRONG", bytes);
		return;
	}
	read = (bytes + bs - 1) / bs * bs;
	if (EFI_ERROR(bio->read_blocks(bio, bio->media->media_id, entries_lba, read, ufs_buffer))) {
		print("ufs: unit %d: the GPT table could not be read\n", unit);
		return;
	}
	got_entries = ufs_crc32(ufs_buffer, bytes);
	print("ufs: unit %d: GPT header crc %s (%x), table of %d entries crc %s (%x)\n", unit,
	    got_header == header_crc ? "right" : "WRONG", (uint64_t)got_header, count,
	    got_entries == entries_crc ? "right" : "WRONG", (uint64_t)got_entries);
}

/* one line per 32 bytes: "ufs: PART WHAT +OFFSET: hex" */
static void
ufs_dump_of(const char *part, const char *what, const uint8_t *p, uint64_t n)
{
	for (uint64_t at = 0; at < n; at += 32) {
		char line[72];
		unsigned k = 0;

		for (uint64_t i = at; i < n && i < at + 32; i++) {
			line[k++] = "0123456789abcdef"[p[i] >> 4];
			line[k++] = "0123456789abcdef"[p[i] & 15];
		}
		line[k] = 0;
		print("ufs: %s %s +%x: %s\n", part, what, at, line);
	}
}

static void
ufs_dump(const char *what, const uint8_t *p, uint64_t n)
{
	ufs_dump_of("super", what, p, n);
}

/*
 * The start of userdata: where an f2fs (or ext4) of Android's would have its superblock, at 1024
 * and, for f2fs, its copy at 4096 + 1024. Plain text there says the filesystem itself lies on the
 * flash as it is; anything else says it lies under an encryption of the whole partition
 * (Android's metadata encryption, dm-default-key), and only Android can see into it.
 */
static void
ufs_dump_userdata(efi_block_io *bio)
{
	uint64_t bs = bio->media->block_size, want = 8192;

	if (bs == 0 || want % bs || EFI_ERROR(bio->read_blocks(bio, bio->media->media_id, 0, want, ufs_buffer))) {
		print("ufs: userdata: its start could not be read\n");
		return;
	}
	ufs_dump_of("userdata", "sb", ufs_buffer + 1024, 1024);
	ufs_dump_of("userdata", "sb2", ufs_buffer + 4096 + 1024, 64);
}

/*
 * Android's own system (system, vendor, product, ...) is not in GPT partitions but in logical ones
 * inside "super", which liblp's metadata at its start describes: a geometry at 4096 (and its copy
 * at 8192), then its metadata slots from 12288 on -- each a header and its tables of partitions,
 * extents, groups and block devices. Printed raw for tools/ufs-super.py, which checks their SHA-256 sums and
 * says where in super nothing lies: a place a volume of this port's own could have without
 * anything of Android's being moved.
 */
static void
ufs_dump_super(efi_block_io *bio)
{
	uint64_t bs = bio->media->block_size, want = 256 * 1024;
	const uint8_t *geometry = ufs_buffer + 4096;
	uint32_t max_size, slots;

	if (bs == 0 || want % bs || (bio->media->last_block + 1) * bs < want ||
	    EFI_ERROR(bio->read_blocks(bio, bio->media->media_id, 0, want, ufs_buffer))) {
		print("ufs: super: its start could not be read\n");
		return;
	}
	if (*(const uint32_t *)geometry != 0x616c4467) {
		print("ufs: super: no liblp geometry (magic %x)\n", (uint64_t)*(const uint32_t *)geometry);
		return;
	}
	ufs_dump("geometry", geometry, 52);
	max_size = *(const uint32_t *)(geometry + 40);
	slots = *(const uint32_t *)(geometry + 44);
	/* a slot per A/B slot: the first describes super as slot _a sees it, the second as _b does */
	for (uint32_t slot = 0; slot < slots && slot < 2; slot++) {
		const uint8_t *header = ufs_buffer + 3 * 4096 + (uint64_t)slot * max_size;
		uint32_t header_size, tables_size;
		char what[8] = "header0", tables[8] = "tables0";

		if (3 * 4096 + (uint64_t)(slot + 1) * max_size > want || *(const uint32_t *)header != 0x414c5030) {
			print("ufs: super: slot %d: no metadata header within the first %d KB\n", (uint64_t)slot, want >> 10);
			continue;
		}
		header_size = *(const uint32_t *)(header + 8);
		tables_size = *(const uint32_t *)(header + 44);
		if (header_size < 128 || header_size > 256 || tables_size > max_size - header_size || tables_size > 16384) {
			print("ufs: super: slot %d: header of %d bytes, tables of %d: not dumped\n", (uint64_t)slot,
			    (uint64_t)header_size, (uint64_t)tables_size);
			continue;
		}
		what[6] = tables[6] = (char)('0' + slot);
		ufs_dump(what, header, header_size);
		ufs_dump(tables, header + header_size, tables_size);
	}
}

static void
ufs_survey(void)
{
	static const efi_guid part_guid = EFI_PARTITION_INFO_GUID;
	static const efi_guid blk_guid = EFI_BLOCK_IO_GUID;
	efi_handle *handles;
	uint64_t count, units = 0, partitions = 0;

	/* the raw logical units: the block devices that are not partitions of another */
	if (!EFI_ERROR(BS->locate_handle_buffer(ByProtocol, &blk_guid, NULL, &count, &handles))) {
		for (uint64_t i = 0; i < count; i++) {
			efi_block_io *bio;

			if (EFI_ERROR(BS->handle_protocol(handles[i], &blk_guid, (void **)&bio)) || bio->media->logical) {
				continue;
			}
			print("ufs: unit %d: media %d, %d blocks of %d (%d MB), %s, align %d\n", units++,
			    (uint64_t)bio->media->media_id, bio->media->last_block + 1, (uint64_t)bio->media->block_size,
			    (bio->media->last_block + 1) * bio->media->block_size >> 20,
			    bio->media->read_only ? "read only" : "writable", (uint64_t)bio->media->io_align);
			ufs_check_gpt(bio, units - 1);
		}
	}
	/* the GPT partitions, with the hash of those there are images of */
	if (EFI_ERROR(BS->locate_handle_buffer(ByProtocol, &part_guid, NULL, &count, &handles))) {
		print("ufs: no partition information in this UEFI\n");
		return;
	}
	for (uint64_t i = 0; i < count; i++) {
		efi_partition_info *info;
		efi_block_io *bio;
		char name[40];
		int r;

		if (EFI_ERROR(BS->handle_protocol(handles[i], &part_guid, (void **)&info)) || info->type != 2 ||
		    EFI_ERROR(BS->handle_protocol(handles[i], &blk_guid, (void **)&bio))) {
			continue;
		}
		ufs_name(info, name, sizeof(name));
		partitions++;
		print("ufs: part %s: lba %d..%d, %d KB\n", name, info->start_lba, info->end_lba,
		    (bio->media->last_block + 1) * bio->media->block_size >> 10);
		if ((r = ufs_reference_of(name)) >= 0) {
			ufs_hash_partition(bio, name, ufs_references[r].bytes);
		}
		if (name[0] == 's' && name[1] == 'u' && name[2] == 'p' && name[3] == 'e' && name[4] == 'r' && name[5] == 0) {
			ufs_dump_super(bio);
		}
		if (name[0] == 'u' && name[1] == 's' && name[2] == 'e' && name[3] == 'r' && name[4] == 'd' &&
		    name[5] == 'a' && name[6] == 't' && name[7] == 'a' && name[8] == 0) {
			ufs_dump_userdata(bio);
		}
	}
	print("ufs: %d raw units, %d partitions\n", units, partitions);
}

/* ------------------------------------------------------------------------ */
/* UFS block service (ufs=2): the kernel reads the phone's storage through  */
/* this loader, and this loader through Qualcomm's own UFS driver           */

/*
 * The kernel has no driver for the phone's storage, and does not need one: UEFI never exits here,
 * Qualcomm's UFS driver (UFSDxe) has the controller, its PHY, clocks and power up and stays
 * resident, and this loader already serves the kernel from core 0 while the kernel runs on another
 * (the battery). So the kernel asks for blocks through a page both can see, and core 0 reads them
 * with that driver's ReadBlocks into a buffer both can see. The kernel's side is
 * bsd/dev/redwood_ufs.c; it gets the page's address as ufs_shared_pa= on its command line.
 *
 * Reads, and -- with ufs_write=1 on the command line -- writes into one partition and nowhere
 * else: the port's own darwin, proved by its GPT entry (name, both GUIDs, first and last LBA, its
 * logical unit), and in it only past everything the build writes from the computer, so that no
 * answer to the kernel can reach Android's partitions, the iOS volume or the cryptexes. The
 * refusals are here, in the kernel (bsd/dev/redwood_ufs.c) and in UEFI's own driver, which gives
 * out a partition's BlockIo and bounds it: a request has to pass all three.
 *
 * Each side writes its own cache lines only: the kernel the request, core 0 the answer (and the
 * table, once, before the kernel starts). A line one side cleans out of its cache therefore never
 * carries a stale copy of what the other side wrote into it. Into the data buffer core 0 writes
 * only what it has read back after a write of its own, so after the controller's DMA there is
 * nothing of its own in its cache to write back over the data; the kernel, which fills the buffer
 * for a write, cleans its own lines of it before it asks.
 */
#define BLOCK_MAGIC        0x4b434f4c42574452ULL       /* "RDWBLOCK" */
#define BLOCK_VERSION      3
#define BLOCK_MAX_PARTS    160
#define BLOCK_MAX_UNITS    16
#define BLOCK_PART_UNIT    1u                          /* the entry is a whole logical unit, not a partition */
#define BLOCK_PART_DSU     2u                          /* the DSU image: blocks mapped through its extents, read only */
#define BLOCK_OP_READ          0u
#define BLOCK_OP_WRITE         1u
#define BLOCK_OP_UNMAP         2u
#define BLOCK_OP_FORMAT        3u
#define BLOCK_OP_WRITE_BUFFER  4u
#define BLOCK_OP_FLUSH         5u

/*
 * Unified Baseband EFS / Slot B Hardware Safety Gate (mirror of bsd/dev/hakios_bb_efs.c).
 * Always armed on core 0 before any write-class or destructive UFS command executes.
 */
/* BB_EFS_LOADER_GATE_START */
#define BB_EFS_ALLOW               0
#define BB_EFS_DENY_LUN5           1
#define BB_EFS_DENY_EFS_NAME       2
#define BB_EFS_DENY_EFS_GUID       3
#define BB_EFS_DENY_MODEM          4
#define BB_EFS_DENY_SLOT_B         5
#define BB_EFS_DENY_DESTRUCTIVE_OP 6
#define BB_EFS_DENY_NON_LUN0       7
#define BB_EFS_DENY_UNKNOWN_TARGET 8

#define BB_NX_LUN4_MODEM_A_FIRST   4870ULL
#define BB_NX_LUN4_MODEM_A_LAST    94469ULL
#define BB_NX_LUN4_MODEM_B_FIRST   357184ULL
#define BB_NX_LUN4_MODEM_B_LAST    446783ULL
#define BB_NX_LUN4_SLOT_B_FIRST    352320ULL
#define BB_NX_LUN4_SLOT_B_LAST     696953ULL

#define BB_GUID_BYTES(a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
	{ \
		(uint8_t)((a) & 0xffu), (uint8_t)(((a) >> 8) & 0xffu), \
		(uint8_t)(((a) >> 16) & 0xffu), (uint8_t)(((a) >> 24) & 0xffu), \
		(uint8_t)((b) & 0xffu), (uint8_t)(((b) >> 8) & 0xffu), \
		(uint8_t)((c) & 0xffu), (uint8_t)(((c) >> 8) & 0xffu), \
		(d0), (d1), (d2), (d3), (d4), (d5), (d6), (d7) \
	}

static const uint8_t bb_efs_type_guids[][16] = {
	/* LUN 5 Qualcomm EFS / calibration Type GUIDs (FS1, FS2, FSG, FSC, ztecfg, ALIGN_TO_128K_2) */
	BB_GUID_BYTES(0xebbeadafu, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu),
	BB_GUID_BYTES(0x0a288b1fu, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu),
	BB_GUID_BYTES(0x638ff8e2u, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu),
	BB_GUID_BYTES(0x57b90a16u, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu),
	BB_GUID_BYTES(0xd0271ee3u, 0x60f5u, 0x571fu, 0xb9u, 0x2au, 0x9du, 0x9cu, 0x6bu, 0x00u, 0x90u, 0x7cu),
	BB_GUID_BYTES(0x6891a3b7u, 0x0cccu, 0x4705u, 0xbbu, 0x53u, 0x26u, 0x73u, 0xcau, 0xc1u, 0x93u, 0xbdu),
};

static const uint8_t bb_modem_type_guids[][16] = {
	/* LUN 4 modem_a / modem_b Type GUIDs */
	BB_GUID_BYTES(0x77036cd4u, 0x03d5u, 0x42bbu, 0x8eu, 0xd1u, 0x37u, 0xe5u, 0xa8u, 0x8bu, 0xaau, 0x34u),
	BB_GUID_BYTES(0xebd0a0a2u, 0xb9e5u, 0x4433u, 0x87u, 0xc0u, 0x68u, 0xb6u, 0xb7u, 0x26u, 0x99u, 0xc7u),
};

static const uint8_t bb_slot_b_type_guids[][16] = {
	BB_GUID_BYTES(0x1344859du, 0x3a6au, 0x4c14u, 0xa3u, 0x16u, 0x9eu, 0x69u, 0x6bu, 0x3au, 0x54u, 0x00u),
	BB_GUID_BYTES(0x400ffdcdu, 0x22e0u, 0x47e7u, 0x9au, 0x23u, 0xf1u, 0x6eu, 0xd9u, 0x38u, 0x23u, 0x88u),
	BB_GUID_BYTES(0x20117f86u, 0xe985u, 0x4357u, 0xb9u, 0xeeu, 0x37u, 0x4bu, 0xc1u, 0xd8u, 0x48u, 0x7du),
	BB_GUID_BYTES(0x6d286a7fu, 0x9f1eu, 0x46b3u, 0xacu, 0xf4u, 0x96u, 0xa0u, 0x59u, 0x1fu, 0xe6u, 0x6fu),
	BB_GUID_BYTES(0x24d0d418u, 0xd31du, 0x4d8du, 0xacu, 0x2cu, 0x4du, 0x43u, 0x05u, 0x18u, 0x84u, 0x50u),
	BB_GUID_BYTES(0xbd6928a1u, 0x4ce0u, 0xa038u, 0x4fu, 0x3au, 0x14u, 0x95u, 0xe3u, 0xedu, 0xdfu, 0xfbu),
	BB_GUID_BYTES(0x7efe5010u, 0x2a1au, 0x4a1au, 0xb8u, 0xbcu, 0x99u, 0x02u, 0x57u, 0x81u, 0x35u, 0x12u),
	BB_GUID_BYTES(0x6cb747f1u, 0xc2efu, 0x4092u, 0xadu, 0xd0u, 0xcau, 0x39u, 0xf7u, 0x9cu, 0x7au, 0xf4u),
	BB_GUID_BYTES(0xa053aa7fu, 0x40b8u, 0x4b1cu, 0xbau, 0x08u, 0x2fu, 0x68u, 0xacu, 0x71u, 0xa4u, 0xf4u),
	BB_GUID_BYTES(0xe1a6a689u, 0x0c8du, 0x4cc6u, 0xb4u, 0xe8u, 0x55u, 0xa4u, 0x32u, 0x0fu, 0xbdu, 0x8au),
	BB_GUID_BYTES(0x4b7a15d6u, 0x322cu, 0x42acu, 0x81u, 0x10u, 0x88u, 0xb7u, 0xdau, 0x0cu, 0x5du, 0x77u),
	BB_GUID_BYTES(0xe5b0f3f7u, 0x6606u, 0x43dau, 0xbcu, 0xe1u, 0x84u, 0xdcu, 0x0au, 0x23u, 0x9du, 0xddu),
	BB_GUID_BYTES(0xd504d6dbu, 0xfa92u, 0x4853u, 0xb5u, 0x9eu, 0xc7u, 0xf2u, 0x92u, 0xe2u, 0xeau, 0x19u),
	BB_GUID_BYTES(0xdea0ba2cu, 0xcbddu, 0x4805u, 0xb4u, 0xf9u, 0xf4u, 0x28u, 0x25u, 0x1cu, 0x3eu, 0x98u),
	BB_GUID_BYTES(0x5a325ae4u, 0x4276u, 0xb66du, 0x0au, 0xddu, 0x34u, 0x94u, 0xdfu, 0x27u, 0x70u, 0x6au),
};

static inline char
bb_efs_tolower(char c)
{
	return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static size_t
bb_efs_strlen(const char *s)
{
	size_t n = 0;

	if (s == NULL) {
		return 0;
	}
	while (s[n] != '\0') {
		n++;
	}
	return n;
}

static int
bb_efs_streq_ci(const char *a, const char *b)
{
	if (a == NULL || b == NULL) {
		return 0;
	}
	while (*a != '\0' && *b != '\0') {
		if (bb_efs_tolower(*a) != bb_efs_tolower(*b)) {
			return 0;
		}
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static int
bb_efs_prefix_ci(const char *s, const char *prefix)
{
	if (s == NULL || prefix == NULL) {
		return 0;
	}
	while (*prefix != '\0') {
		if (bb_efs_tolower(*s) != bb_efs_tolower(*prefix)) {
			return 0;
		}
		s++;
		prefix++;
	}
	return 1;
}

static int
bb_efs_ends_slot_b(const char *name)
{
	size_t n = bb_efs_strlen(name);

	return n >= 2u && name[n - 2u] == '_' && bb_efs_tolower(name[n - 1u]) == 'b';
}

static int
bb_efs_guid_match(const uint8_t *guid, const uint8_t table[][16], size_t count)
{
	if (guid == NULL) {
		return 0;
	}
	for (size_t i = 0; i < count; i++) {
		if (memcmp(guid, table[i], 16u) == 0) {
			return 1;
		}
	}
	return 0;
}

static int
bb_efs_lba_overlaps(uint64_t base, uint64_t lba, uint64_t count, uint64_t first, uint64_t last)
{
	uint64_t r0, r1;

	if (base > ~0ULL - lba) {
		return 1;
	}
	r0 = base + lba;
	if (count == 0ULL) {
		return r0 >= first && r0 <= last;
	}
	if (r0 > ~0ULL - (count - 1ULL)) {
		return 1;
	}
	r1 = r0 + (count - 1ULL);
	return r0 <= last && r1 >= first;
}

static const char *
bb_efs_reason_str(int reason)
{
	switch (reason) {
	case BB_EFS_ALLOW:               return "ALLOW";
	case BB_EFS_DENY_LUN5:           return "LUN5_PROTECTED";
	case BB_EFS_DENY_EFS_NAME:       return "LUN5_EFS_GPT_NAME";
	case BB_EFS_DENY_EFS_GUID:       return "LUN5_EFS_GPT_GUID";
	case BB_EFS_DENY_MODEM:          return "LUN4_MODEM_PROTECTED";
	case BB_EFS_DENY_SLOT_B:         return "SLOT_B_PROTECTED";
	case BB_EFS_DENY_DESTRUCTIVE_OP: return "DESTRUCTIVE_OP_FORBIDDEN";
	case BB_EFS_DENY_NON_LUN0:       return "NON_LUN0_WRITE_FORBIDDEN";
	case BB_EFS_DENY_UNKNOWN_TARGET: return "UNKNOWN_TARGET_FORBIDDEN";
	default:                         return "UNKNOWN_DENY";
	}
}

static int
bb_efs_scsi_op_is_write(uint8_t cdb0)
{
	switch (cdb0) {
	case 0x00u: /* TEST UNIT READY */
	case 0x03u: /* REQUEST SENSE */
	case 0x12u: /* INQUIRY */
	case 0x25u: /* READ CAPACITY(10) */
	case 0x28u: /* READ(10) */
	case 0x88u: /* READ(16) */
	case 0x9eu: /* SERVICE ACTION IN(16) */
		return 0;
	default:
		return 1;
	}
}

static int
bb_efs_scsi_gate_eval(uint8_t lun, uint32_t direction, const uint8_t *cdb, unsigned cdb_len)
{
	uint8_t op;

	if (cdb == NULL || cdb_len == 0u) {
		return BB_EFS_DENY_DESTRUCTIVE_OP;
	}
	op = cdb[0];
	if (op == 0x1bu && lun == 0xd0u && direction == 0u) {
		return BB_EFS_ALLOW;
	}
	if (!bb_efs_scsi_op_is_write(op) && direction != 1u) {
		if (op != 0x9eu || (cdb_len >= 2u && (cdb[1] & 0x1fu) == 0x10u)) {
			return BB_EFS_ALLOW;
		}
	}
	if (lun == 5u) {
		return BB_EFS_DENY_LUN5;
	}
	if (lun == 2u) {
		return BB_EFS_DENY_SLOT_B;
	}
	if (lun == 4u) {
		if ((op == 0x2au || op == 0x2eu) && cdb_len >= 10u) {
			uint64_t lba = ((uint64_t)cdb[2] << 24) | ((uint64_t)cdb[3] << 16) |
			    ((uint64_t)cdb[4] << 8) | (uint64_t)cdb[5];
			uint64_t cnt = ((uint64_t)cdb[7] << 8) | (uint64_t)cdb[8];

			if (bb_efs_lba_overlaps(0ULL, lba, cnt, BB_NX_LUN4_MODEM_A_FIRST, BB_NX_LUN4_MODEM_A_LAST) ||
			    bb_efs_lba_overlaps(0ULL, lba, cnt, BB_NX_LUN4_MODEM_B_FIRST, BB_NX_LUN4_MODEM_B_LAST)) {
				return BB_EFS_DENY_MODEM;
			}
			if (bb_efs_lba_overlaps(0ULL, lba, cnt, BB_NX_LUN4_SLOT_B_FIRST, BB_NX_LUN4_SLOT_B_LAST)) {
				return BB_EFS_DENY_SLOT_B;
			}
		}
		return BB_EFS_DENY_NON_LUN0;
	}
	if (op != 0x2au && op != 0x35u) {
		return BB_EFS_DENY_DESTRUCTIVE_OP;
	}
	if (lun != 0u) {
		return BB_EFS_DENY_NON_LUN0;
	}
	return BB_EFS_ALLOW;
}

static int
bb_efs_gate_eval(uint8_t lun, uint16_t unit, const char *name, const uint8_t *type_guid,
    uint64_t start_lba, uint64_t lba, uint64_t count, uint32_t op)
{
	if (op == BLOCK_OP_READ) {
		return BB_EFS_ALLOW;
	}
	if (lun == 5u || unit == 5u || bb_efs_streq_ci(name, "unit5") || bb_efs_streq_ci(name, "sdf")) {
		return BB_EFS_DENY_LUN5;
	}
	if (name != NULL && (
	    bb_efs_prefix_ci(name, "modemst") ||
	    bb_efs_prefix_ci(name, "modem_fs") ||
	    bb_efs_streq_ci(name, "fsg") ||
	    bb_efs_streq_ci(name, "fsg_a") ||
	    bb_efs_streq_ci(name, "fsc") ||
	    bb_efs_streq_ci(name, "fsc_a") ||
	    bb_efs_streq_ci(name, "ztecfg") ||
	    bb_efs_streq_ci(name, "ALIGN_TO_128K_2"))) {
		return BB_EFS_DENY_EFS_NAME;
	}
	if (bb_efs_guid_match(type_guid, bb_efs_type_guids,
	    sizeof(bb_efs_type_guids) / sizeof(bb_efs_type_guids[0]))) {
		return BB_EFS_DENY_EFS_GUID;
	}
	if (name != NULL && (
	    bb_efs_streq_ci(name, "modem_a") ||
	    bb_efs_streq_ci(name, "modem_b") ||
	    bb_efs_streq_ci(name, "modem"))) {
		return BB_EFS_DENY_MODEM;
	}
	if (bb_efs_guid_match(type_guid, bb_modem_type_guids,
	    sizeof(bb_modem_type_guids) / sizeof(bb_modem_type_guids[0]))) {
		return BB_EFS_DENY_MODEM;
	}
	if ((lun == 4u || unit == 4u || bb_efs_streq_ci(name, "unit4") || bb_efs_streq_ci(name, "sde")) &&
	    (bb_efs_lba_overlaps(start_lba, lba, count, BB_NX_LUN4_MODEM_A_FIRST, BB_NX_LUN4_MODEM_A_LAST) ||
	     bb_efs_lba_overlaps(start_lba, lba, count, BB_NX_LUN4_MODEM_B_FIRST, BB_NX_LUN4_MODEM_B_LAST))) {
		return BB_EFS_DENY_MODEM;
	}
	if (bb_efs_ends_slot_b(name) || bb_efs_streq_ci(name, "apdpb") ||
	    bb_efs_streq_ci(name, "unit2") || bb_efs_streq_ci(name, "sdc") ||
	    lun == 2u || unit == 2u) {
		return BB_EFS_DENY_SLOT_B;
	}
	if (bb_efs_guid_match(type_guid, bb_slot_b_type_guids,
	    sizeof(bb_slot_b_type_guids) / sizeof(bb_slot_b_type_guids[0]))) {
		return BB_EFS_DENY_SLOT_B;
	}
	if ((lun == 4u || unit == 4u || bb_efs_streq_ci(name, "unit4") || bb_efs_streq_ci(name, "sde")) &&
	    bb_efs_lba_overlaps(start_lba, lba, count, BB_NX_LUN4_SLOT_B_FIRST, BB_NX_LUN4_SLOT_B_LAST)) {
		return BB_EFS_DENY_SLOT_B;
	}
	if (op != BLOCK_OP_WRITE && op != BLOCK_OP_FLUSH) {
		return BB_EFS_DENY_DESTRUCTIVE_OP;
	}
	if (lun == 0xffu && unit == 0xffffu &&
	    !(name != NULL &&
	      (bb_efs_streq_ci(name, "userdata") || bb_efs_streq_ci(name, "var")))) {
		return BB_EFS_DENY_UNKNOWN_TARGET;
	}
	if ((lun != 0xffu && lun != 0u) || (unit != 0xffffu && unit != 0u)) {
		return BB_EFS_DENY_NON_LUN0;
	}
	return BB_EFS_ALLOW;
}

static inline uint64_t
bb_efs_gate_blocks(uint64_t len)
{
	if (len == 0ULL) {
		return 0ULL;
	}
	if (len <= ~0ULL - 4095ULL) {
		return (len + 4095ULL) / 4096ULL;
	}
	return (len - 1ULL) / 4096ULL + 1ULL;
}
/* BB_EFS_LOADER_GATE_END */

/*
 * The one partition a write may reach, and from which of its blocks. darwin is the port's own
 * 20 GiB at the end of logical unit 0 (README, "The port's partition"); what the build puts there
 * from the computer (tools/darwin-write.py) is the iOS volume at its start and the two cryptexes
 * behind it, and nothing of this port reads or writes the rest -- so the data of iOS lives there
 * and a write is refused before that block. The identity is the whole of darwin-write.py's: the
 * same partition, named the same, of the same size, in the same place, on logical unit 0.
 */
#define BLOCK_WRITE_FIRST  2042368ULL                  /* darwin's blocks of 4096: past both cryptexes */
#define BLOCK_DARWIN_FIRST 25374720ULL                 /* its first and last LBA of unit 0, as the GPT has them */
#define BLOCK_DARWIN_LAST  30617594ULL
#define BLOCK_DARWIN_TYPE  { 0x7c3457ef, 0x0000, 0x11aa, { 0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec, 0xac } }
#define BLOCK_DARWIN_UNIQ  { 0xfd6854ad, 0x24aa, 0x4fc3, { 0x94, 0xfe, 0x29, 0x01, 0x16, 0x85, 0x8d, 0x68 } }

/*
 * NX789J (SM8750) LUN 0 "unixnu" (sda13, 32 GiB) -- Milestone S4 (v58-wave13 18 GiB HFSX expansion):
 *   [0, 14 GiB)        expanded read-only system-full.apfs (NEVER writable; legacy [6, 14 GiB) var_store retired)
 *   [14 GiB, 32 GiB)   safe writable window for /dev/ufs_var HFSX (18.0 GiB, rel LBA [3670016, 8388608))
 *                      (legacy 20 GiB HKFONT01 retired; CJK fonts reside inside persistent /private/var/hakios_fonts)
 */
#define BLOCK_NX_UNIXNU_FIRST     115482368ULL
#define BLOCK_NX_UNIXNU_LAST      123870975ULL
#define BLOCK_NX_UNIXNU_BLOCKS    8388608ULL
#define BLOCK_NX_WRITE_FIRST      3670016ULL           /* 14 GiB / 4096 (inclusive) */
#define BLOCK_NX_WRITE_END        8388608ULL           /* 32 GiB / 4096 (exclusive) */
#define BLOCK_NX_ABS_WRITE_FIRST  (BLOCK_NX_UNIXNU_FIRST + BLOCK_NX_WRITE_FIRST)  /* 119152384 */
#define BLOCK_NX_ABS_WRITE_END    (BLOCK_NX_UNIXNU_FIRST + BLOCK_NX_WRITE_END)    /* 123870976 */
_Static_assert(BLOCK_NX_WRITE_FIRST == 3670016ULL, "NX789J write lower bound must be 14 GiB");
_Static_assert(BLOCK_NX_ABS_WRITE_FIRST == 119152384ULL, "NX789J abs write lower bound must be 119152384");
_Static_assert(BLOCK_NX_ABS_WRITE_END == 123870976ULL, "NX789J abs write upper bound must be 123870976");
#define BLOCK_NX_UNIXNU_TYPE      { 0x0fc63daf, 0x8483, 0x4772, { 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4 } }
#define BLOCK_NX_UNIXNU_UNIQ      { 0x4fdf0d56, 0x34e0, 0x4ca0, { 0x8f, 0x16, 0x1c, 0x0e, 0x3f, 0xc9, 0x68, 0xa7 } }
/* Dedicated LUN 0 unixnu_var envelope (strictly past Android userdata & before RO unixnu 115482368). */
#define BLOCK_NX_DEDVAR_MIN_FIRST  4350760ULL
#define BLOCK_NX_DEDVAR_MIN_BLOCKS 1048576ULL          /* 4.0 GiB minimum */
#define BLOCK_NX_DEDVAR_MAX_BLOCKS 134217728ULL        /* 512.0 GiB maximum */

/*
 * The partitions first, then the logical units they are on (BLOCK_PART_UNIT, named unit0, unit1,
 * ... in the order UEFI lists them). Each partition says which of those it is on and where it
 * begins there, so that a reader of the units themselves -- the kernel's own UFS driver -- finds
 * it; a unit says its logical unit number if its device path does.
 */
struct loader_block_part {
	char name[36];
	uint32_t block_size;
	uint64_t blocks;
	uint64_t start_lba;            /* where it begins on its unit, in the unit's blocks (0 for a unit) */
	uint16_t unit;                 /* the unit it is on, its number among the units; 0xffff: not known */
	uint8_t lun;                   /* a unit's logical unit number as its device path says; 0xff: it does not */
	uint8_t flags;                 /* BLOCK_PART_UNIT */
	uint32_t reserved;
};

struct loader_block {
	/* written by the loader, once, before the kernel starts */
	uint64_t magic;
	uint32_t version, size;
	uint32_t parts, buffer_size;
	uint64_t buffer_pa;
	/*
	 * Which partition takes writes this run, as its index among part[] plus one (0: none), and
	 * from which of its blocks. They are here, in what was padding before ask, so that the page
	 * stays the size and the version it was: one phone is shared between working copies, and a
	 * kernel built before writes existed must go on reading through a loader built after them,
	 * and the other way about -- a kernel that does not know these fields leaves ask.op zero,
	 * which is a read, and a loader that does not know them leaves these zero, which is no write.
	 */
	uint32_t write_part_plus_one;
	uint32_t write_reserved;
	uint64_t write_first;
	uint64_t write_end;            /* exclusive upper bound in partition blocks (0: legacy darwin unbounded) */
	/* written by the kernel: what it wants, then request is advanced */
	struct {
		volatile uint32_t request;
		uint32_t part;
		uint64_t lba, count;           /* in the partition's own blocks */
		uint32_t op;                   /* BLOCK_OP_READ, BLOCK_OP_WRITE */
		uint32_t reserved;
	} ask __attribute__((aligned(128)));
	/* written by the loader: answered becomes request when the data is in the buffer */
	struct {
		volatile uint32_t answered;
		uint32_t reserved;
		int64_t status;                /* the EFI status of the read, 0 when it went well */
		uint64_t served, failed, bytes, ticks;
	} answer __attribute__((aligned(128)));
	struct loader_block_part part[BLOCK_MAX_PARTS] __attribute__((aligned(128)));
	/*
	 * Written by the loader before the kernel starts, with ufs_native= on the command line: where
	 * the kernel may put a transfer request list of its own into the UFS host controller for the
	 * run (hc_area, below), and UEFI's, which the loader puts back. hc_pa 0: it may not.
	 */
	struct {
		uint64_t hc_pa;                /* the controller's registers */
		uint64_t area_pa;              /* the list (1 KB, at the start) and command descriptors */
		uint32_t area_size, ucd_offset, ucd_size, slots;
		uint32_t uefi_utrlba, uefi_utrlbau;
	} native __attribute__((aligned(128)));
	/* written by the loader during a run: it takes the controller back (a hung kernel); send nothing more */
	struct {
		volatile uint32_t take_back;
		volatile uint32_t core0_idle_mode;     /* 0=legacy WFE, 1=Core 0 PSCI C4, 2=Core 0 PSCI C4 + OSI CL5 */
		volatile uint32_t core0_psci_state;    /* 0=active/WFE, 1=Core 0 parked in PSCI_CPU_SUSPEND */
		volatile uint32_t core0_fallback;      /* 1 if Core 0 tripped self-protection fallback to legacy WFE */
		volatile uint64_t core0_c4_ok;         /* Core 0 PSCI C4 retention entries */
		volatile uint64_t core0_cl5_ok;        /* Core 0 PSCI CL5 entries (mode 2) */
		volatile uint64_t core0_sgi_wakes;     /* SGI 2 wakeups (UFS / return) */
		volatile uint64_t core0_tmr_wakes;     /* CNTV PPI 27 timer wakeups (5 s WDT / heartbeat) */
		volatile uint64_t core0_psci_errs;     /* PSCI_CPU_SUSPEND errors on Core 0 */
		volatile uint64_t core0_stray_irqs;    /* unexpected non-SGI2/non-PPI27 IAR hits on Core 0 */
		volatile int64_t  core0_last_err;      /* last PSCI error code on Core 0 */
	} loader_native __attribute__((aligned(128)));
	/* written by the kernel: its list is in the controller (for the loader's log) */
	struct {
		volatile uint32_t list_in;
		uint32_t switched_in, switched_out;
		volatile uint32_t cnr_at_switch;       /* UTRLCNR when the kernel's list went in */
		volatile uint32_t cluster0_xnu_idle;   /* 1 while all XNU Perf cores in Cluster 0 are in PSCI sleep */
		uint32_t reserved_k;
	} kernel_native __attribute__((aligned(128)));
};

_Static_assert(__builtin_offsetof(struct loader_block, ask) == 128,
    "the page must stay the size it was: the fields before ask have to fit in what was padding");
_Static_assert(__builtin_offsetof(struct loader_block, kernel_native) -
    __builtin_offsetof(struct loader_block, loader_native) == 128,
    "loader_native must remain inside its existing 128 B cache line");

/* (8 KB is as far as this target aligns; the kernel maps whole 16 KB pages around both) */
static struct loader_block block_shared __attribute__((aligned(0x2000)));
static void block_io2_probe(efi_handle h, efi_block_io *bio);
static int block_probe_requested;       /* ufs_probe=1: block_io2_probe() at block_start() */
static efi_block_io *block_bios[BLOCK_MAX_PARTS];
static efi_guid block_part_tguid[BLOCK_MAX_PARTS];
static efi_guid block_part_uguid[BLOCK_MAX_PARTS];
static uint8_t block_part_has_guid[BLOCK_MAX_PARTS];
static int block_enabled;
static int block_write_requested;       /* ufs_write=1 on the command line */
static int block_write_part = -1;       /* the only partition a write may reach; -1: none, writes refused */
static uint64_t block_write_first_lba;  /* inclusive lower bound in partition blocks */
static uint64_t block_write_end_lba;    /* exclusive upper bound in partition blocks */
static int block_dsu_part = -1;         /* the DSU image's entry (BLOCK_PART_DSU); -1: none */
static uint64_t block_writes, block_writes_refused, block_write_bytes, block_efs_denied;
static int block_writes_dirty;
#define BLOCK_STREAM_VERIFY_MAX 16ULL /* <= 64 KiB (slot headers / small metadata): full sync+readback+CRC */

static int
bb_efs_gate_check(uint8_t lun, uint16_t unit, const char *name, const uint8_t *type_guid,
    uint64_t start_lba, uint64_t lba, uint64_t count, uint32_t op, const char *caller)
{
	int reason = bb_efs_gate_eval(lun, unit, name, type_guid, start_lba, lba, count, op);

	if (reason == BB_EFS_ALLOW) {
		return 0;
	}
	block_efs_denied++;
	if (block_efs_denied <= 64ULL || (block_efs_denied & (block_efs_denied - 1ULL)) == 0ULL) {
		print("bb_efs: loader DENY[%s] caller=%s op=%d lun=%d unit=%d part=%s lba=%d cnt=%d denied=%d\n",
		    bb_efs_reason_str(reason), caller != NULL ? caller : "loader",
		    (uint64_t)op, (uint64_t)lun, (uint64_t)unit,
		    (name != NULL && name[0] != '\0') ? name : "(unnamed)",
		    lba, count, block_efs_denied);
	}
	return -1;
}

/* the bytes of a device path before its end node */
static uint64_t
device_path_bytes(const efi_device_path *dp)
{
	const uint8_t *p = (const uint8_t *)dp;
	uint64_t n = 0;

	for (int nodes = 0; nodes < 64; nodes++) {
		uint64_t len = p[n + 2] | (uint64_t)p[n + 3] << 8;

		if (p[n] == 0x7f || len < 4) {
			break;
		}
		n += len;
	}
	return n;
}

/*
 * A unit's device path, a node at a time ("ufs: unit N: path TYPE.SUBTYPE[data] ..."), and its
 * logical unit number if a UFS node (messaging, subtype 0x19: target, then LUN) says it.
 */
static uint8_t
device_path_print(uint64_t unit, const efi_device_path *dp)
{
	const uint8_t *p = (const uint8_t *)dp;
	uint64_t n = 0, total = device_path_bytes(dp);
	uint8_t lun = 0xff;

	print("ufs: unit %d: path", unit);
	while (n < total) {
		uint64_t len = p[n + 2] | (uint64_t)p[n + 3] << 8;

		print(" %x.%x[", (uint64_t)p[n], (uint64_t)p[n + 1]);
		for (uint64_t i = 4; i < len && i < 4 + 24; i++) {
			print("%s%x", (uint64_t)p[n + i] < 16 ? "0" : "", (uint64_t)p[n + i]);
		}
		print("%s]", len > 4 + 24 ? "..." : "");
		if (p[n] == 3 && p[n + 1] == 0x19 && len >= 6) {
			lun = p[n + 5];
		}
		n += len;
	}
	print(lun == 0xff ? "\n" : " (LUN %d)\n", (uint64_t)lun);
	return lun;
}

/*
 * The UFS host controller, for the kernel's own driver (ufs_native= on the command line; without it
 * this loader never touches the controller's registers). The kernel may, for the length of a run,
 * stop the controller's transfer request list, point it at a list of its own in hc_area (memory of
 * this loader, so that putting UEFI's back never depends on the kernel's memory), and start it
 * again; UEFI's list is one slot and its command descriptor, with no room for another request.
 * This loader keeps UEFI's list address (UTRLBA/UTRLBAU) from before the first run and checks it,
 * and puts it back if need be, on every way back from a run (hc_take_back) before anything here
 * touches the storage; it reads for the kernel (block_poll) and writes the log (write_logs) only
 * while UEFI's list is the one in the controller.
 */
#define HC_PA              0x1d84000ULL        /* ufshc@1d84000, "ufs_mem", in this phone's Android device tree */
#define HC_CAP             0x00
#define HC_VER             0x08
#define HC_AHIT            0x18
#define HC_IS              0x20
#define HC_IE              0x24
#define HC_HCS             0x30
#define HC_HCE             0x34
#define HC_UTRIACR         0x4c
#define HC_UTRLBA          0x50
#define HC_UTRLBAU         0x54
#define HC_UTRLDBR         0x58
#define HC_UTRLCLR         0x5c
#define HC_UTRLRSR         0x60
#define HC_UTRLCNR         0x64
#define HC_UTMRLDBR        0x78
#define HC_UICCMD          0x90
#define HC_UICCMDARG1      0x94
#define HC_UICCMDARG2      0x98
#define HC_UICCMDARG3      0x9c
#define HC_SLOTS           32
#define HC_UCD_OFFSET      0x1000
#define HC_UCD_SIZE        0x800
#define HC_AREA_SIZE       (HC_UCD_OFFSET + HC_SLOTS * HC_UCD_SIZE)

static uint8_t hc_area[HC_AREA_SIZE] __attribute__((aligned(0x2000)));
static int hc_requested;                /* ufs_native= on the command line */
static int hc_known;                    /* UEFI's list address is kept here: check it, put it back */
static uint32_t hc_uefi_lo, hc_uefi_hi;
static int hc_refused_reads;

static inline uint32_t
hc_rd(uint32_t off)
{
	return *(volatile uint32_t *)(uintptr_t)(HC_PA + off);
}

static inline void
hc_wr(uint32_t off, uint32_t v)
{
	__asm__ volatile ("dsb sy" ::: "memory");
	*(volatile uint32_t *)(uintptr_t)(HC_PA + off) = v;
	__asm__ volatile ("dsb sy" ::: "memory");
}

static uint64_t
hc_ms_since(uint64_t then)
{
	return (READ_SYSREG(CNTVCT_EL0) - then) * 1000 / READ_SYSREG(CNTFRQ_EL0);
}

/* UEFI's list in, and running: what UEFI's driver needs to read or write */
static int
hc_list_is_uefis(void)
{
	return !hc_known || (hc_rd(HC_UTRLBA) == hc_uefi_lo && hc_rd(HC_UTRLBAU) == hc_uefi_hi &&
	       (hc_rd(HC_UTRLRSR) & 1) != 0);
}

static void
hc_print_state(const char *when)
{
	print("ufs: %s: list %x:%x (UEFI's %x:%x), run %x, doorbell %x, HCS %x, IS %x, IE %x, completion %x, "
	    "task doorbell %x\n", when, (uint64_t)hc_rd(HC_UTRLBAU), (uint64_t)hc_rd(HC_UTRLBA), (uint64_t)hc_uefi_hi,
	    (uint64_t)hc_uefi_lo, (uint64_t)hc_rd(HC_UTRLRSR), (uint64_t)hc_rd(HC_UTRLDBR), (uint64_t)hc_rd(HC_HCS),
	    (uint64_t)hc_rd(HC_IS), (uint64_t)hc_rd(HC_IE), (uint64_t)hc_rd(HC_UTRLCNR), (uint64_t)hc_rd(HC_UTMRLDBR));
}

/*
 * Whatever the kernel left: UEFI's list back in the controller. The kernel is told to send nothing
 * more (it looks before every doorbell, with interrupts off), given 50 ms, then what is in flight
 * is waited for (1 s), cleared if it does not finish (UTRLCLR: every slot of that list is the
 * kernel's), the list stopped, UEFI's address written back, the list started, all read back.
 */
static int nx_ensure_mmio_mapped(uint64_t base, uint64_t size);
static int nx_pa_is_mapped(uint64_t pa);

static void
hc_take_back(const char *when)
{
	uint32_t lo, hi, rsr, db;
	uint64_t t;

	if (!hc_known) {
		return;
	}
	if (PLAT == &platform_nx789j && !nx_pa_is_mapped(HC_PA)) {
		return;
	}
	lo = hc_rd(HC_UTRLBA);
	hi = hc_rd(HC_UTRLBAU);
	rsr = hc_rd(HC_UTRLRSR);
	db = hc_rd(HC_UTRLDBR);
	if (lo == hc_uefi_lo && hi == hc_uefi_hi && (rsr & 1)) {
		print("ufs: %s: UEFI's transfer list is in the controller (%x), running, doorbell %x\n", when, (uint64_t)lo,
		    (uint64_t)db);
		return;
	}
	print("ufs: %s: the controller has list %x:%x (run %x, doorbell %x), not UEFI's %x:%x: taking it back\n", when,
	    (uint64_t)hi, (uint64_t)lo, (uint64_t)rsr, (uint64_t)db, (uint64_t)hc_uefi_hi, (uint64_t)hc_uefi_lo);
	block_shared.loader_native.take_back = 1;
	clean_dcache((uint64_t)(uintptr_t)&block_shared.loader_native,
	    (uint64_t)(uintptr_t)&block_shared.loader_native + sizeof(block_shared.loader_native));
	for (t = READ_SYSREG(CNTVCT_EL0); hc_ms_since(t) < 50;) {
	}
	for (t = READ_SYSREG(CNTVCT_EL0); (db = hc_rd(HC_UTRLDBR)) != 0 && hc_ms_since(t) < 1000;) {
	}
	if (db != 0) {
		print("ufs: %s: doorbell %x still set after 1 s\n", when, (uint64_t)db);
		if (hc_rd(HC_UTRLBA) != hc_uefi_lo || hc_rd(HC_UTRLBAU) != hc_uefi_hi) {
			print("ufs: %s: clearing the kernel's slots (UTRLCLR)\n", when);
			hc_wr(HC_UTRLCLR, 0);
			for (t = READ_SYSREG(CNTVCT_EL0); (db = hc_rd(HC_UTRLDBR)) != 0 && hc_ms_since(t) < 1000;) {
			}
			print("ufs: %s: doorbell %x after the clear\n", when, (uint64_t)db);
		}
	}
	/* the completion notifications the kernel's requests left (it says what there was when its list went in) */
	flush_dcache((uint64_t)(uintptr_t)&block_shared.kernel_native,
	    (uint64_t)(uintptr_t)&block_shared.kernel_native + sizeof(block_shared.kernel_native));
	if (block_shared.kernel_native.switched_in != 0) {
		uint32_t cnr = hc_rd(HC_UTRLCNR), ours = cnr & ~block_shared.kernel_native.cnr_at_switch;

		if (ours != 0) {
			hc_wr(HC_UTRLCNR, ours);
		}
		print("ufs: %s: completion %x, at the kernel's switch %x: cleared %x, now %x\n", when, (uint64_t)cnr,
		    (uint64_t)block_shared.kernel_native.cnr_at_switch, (uint64_t)ours, (uint64_t)hc_rd(HC_UTRLCNR));
	}
	hc_wr(HC_UTRLRSR, 0);
	for (t = READ_SYSREG(CNTVCT_EL0); (hc_rd(HC_UTRLRSR) & 1) && hc_ms_since(t) < 100;) {
	}
	hc_wr(HC_UTRLBA, hc_uefi_lo);
	hc_wr(HC_UTRLBAU, hc_uefi_hi);
	hc_wr(HC_UTRLRSR, 1);
	for (t = READ_SYSREG(CNTVCT_EL0); hc_ms_since(t) < 50;) {
	}
	hc_print_state(when);
	print("ufs: %s: UEFI's list %s\n", when, hc_list_is_uefis() ? "put back" : "NOT PUT BACK: the storage is not used");
}

/*
 * Before a run (ufs_native=): what the controller looks like, and UEFI's list address kept -- the
 * first time; later it must be the same (or this loader's own area, which is then taken back).
 */
static int
hc_init(void)
{
	uint32_t lo, hi, area = (uint32_t)(uintptr_t)hc_area;

	if (!hc_requested) {
		return 0;
	}
	if (PLAT == &platform_nx789j && !nx_ensure_mmio_mapped(HC_PA, 0x4000ULL)) {
		print("ufs: nx789j: hc_init skipped (UFSHC MMIO unmapped)\n");
		return 0;
	}
	lo = hc_rd(HC_UTRLBA);
	hi = hc_rd(HC_UTRLBAU);
	print("ufs: controller at %x: CAP %x, VER %x, HCE %x, HCS %x, IS %x, IE %x, list %x:%x, run %x, doorbell %x\n",
	    HC_PA, (uint64_t)hc_rd(HC_CAP), (uint64_t)hc_rd(HC_VER), (uint64_t)hc_rd(HC_HCE), (uint64_t)hc_rd(HC_HCS),
	    (uint64_t)hc_rd(HC_IS), (uint64_t)hc_rd(HC_IE), (uint64_t)hi, (uint64_t)lo, (uint64_t)hc_rd(HC_UTRLRSR),
	    (uint64_t)hc_rd(HC_UTRLDBR));
	if (!hc_known) {
		if (hi == 0 && lo == area) {
			print("ufs: the controller has this loader's own area for its list before any run: left alone\n");
			return 0;
		}
		hc_uefi_lo = lo;
		hc_uefi_hi = hi;
		hc_known = 1;
		print("ufs: UEFI's transfer list is at %x:%x; it is put back after every run\n", (uint64_t)hi, (uint64_t)lo);
	} else if (lo != hc_uefi_lo || hi != hc_uefi_hi) {
		if (hi == 0 && lo == area) {
			hc_take_back("before the run");
		} else {
			print("ufs: UEFI's list moved from %x:%x to %x:%x: that is UEFI's now\n", (uint64_t)hc_uefi_hi,
			    (uint64_t)hc_uefi_lo, (uint64_t)hi, (uint64_t)lo);
			hc_uefi_lo = lo;
			hc_uefi_hi = hi;
		}
	}
	return hc_list_is_uefis();
}

/*
 * The firmware's configuration tables, by GUID (an ACPI or device tree table among them would say
 * where the storage controller is).
 */
static void
block_tables(void)
{
	for (uint64_t i = 0; ST->tables != NULL && i < ST->nr_tables && i < 32; i++) {
		const efi_guid *g = &ST->tables[i].guid;

		print("ufs: firmware table %d: %x-%x-%x-%x%x-%x%x%x%x%x%x at %x\n", i, (uint64_t)g->a, (uint64_t)g->b,
		    (uint64_t)g->c, (uint64_t)g->d[0], (uint64_t)g->d[1], (uint64_t)g->d[2], (uint64_t)g->d[3],
		    (uint64_t)g->d[4], (uint64_t)g->d[5], (uint64_t)g->d[6], (uint64_t)g->d[7],
		    (uint64_t)(uintptr_t)ST->tables[i].table);
	}
}

/*
 * Is this partition the one a write may reach? Everything about it has to be what it was when the
 * port was set up; one field out of place and nothing is written this run. The name UEFI reports
 * is already in bp->name (ufs_name), in ASCII.
 */
static int
block_is_darwin(const efi_partition_info *info, const efi_block_io *bio, const struct loader_block_part *bp)
{
	static const efi_guid type = BLOCK_DARWIN_TYPE, uniq = BLOCK_DARWIN_UNIQ;
	static const char name[] = "darwin";
	const char *why = NULL;

	for (unsigned i = 0; i < sizeof(name); i++) {
		if (bp->name[i] != name[i]) {
			return 0;               /* another partition: nothing to say about it */
		}
	}
	if (memcmp(&info->type_guid, &type, sizeof(type)) != 0) {
		why = "its type GUID is not the one it had";
	} else if (memcmp(&info->unique_guid, &uniq, sizeof(uniq)) != 0) {
		why = "its unique GUID is not the one it had";
	} else if (info->start_lba != BLOCK_DARWIN_FIRST || info->end_lba != BLOCK_DARWIN_LAST) {
		why = "it does not begin and end where it did";
	} else if (bp->unit != 0) {
		/* the first unit UEFI lists: this firmware's device paths say no logical unit number
		 * (device_path_print finds no 3.19 node), so bp->lun is 0xff for every unit */
		why = "it is not on the first logical unit";
	} else if (bp->block_size != 4096 || bp->blocks != BLOCK_DARWIN_LAST - BLOCK_DARWIN_FIRST + 1) {
		why = "its blocks are not what they were";
	} else if (bio->media->read_only) {
		why = "UEFI gives it out read only";
	}
	if (why != NULL) {
		print("ufs: darwin: no write will be served: %s\n", why);
		return 0;
	}
	print("ufs: darwin (LBA %d..%d of unit 0): its blocks from %d on may be written this run\n",
	    info->start_lba, info->end_lba, BLOCK_WRITE_FIRST);
	return 1;
}

/* (the DSU image's place on the storage: see "oem dsu" below) */
static efi_status dsu_read(efi_block_io *data, uint64_t offset, uint64_t n, uint8_t *dest);
#define DSU_MAX_EXTENTS 4096
#define LP_GEOMETRY_MAGIC 0x616c4467u
#define LP_HEADER_MAGIC   0x414c5030u

static struct {
	uint64_t sector, count;         /* in userdata, 512-byte sectors */
} dsu_extent[DSU_MAX_EXTENTS];
static unsigned dsu_extents;
static uint64_t dsu_bytes;

/* ------------------------------------------------------------------------ */
/* NX789J bare-metal UFSHCI (0x1d84000) + Apps SMMU SID 0x60                */
/* fallback when 60-module UEFI has no HWIODxe / EFI_PARTITION_INFO_GUID.   */
/* Read-only by default; ONLY when ufs_write=1 AND LUN 0 unixnu uniquely    */
/* passes dual-GUID + LBA verification is WRITE(10) 0x2A + SYNCHRONIZE      */
/* CACHE(10) 0x35 enabled strictly inside [14 GiB, 19.5 GiB).               */
/* Strictly timer-counter polled (CNTVCT_EL0/CNTFRQ_EL0, no BS->stall).     */

enum {
	kUcdOffset  = 4096,
	kRspOffset  = 512,
	kPrdtOffset = 1024,
	kDataOffset = 8192,
	kDataMax    = 262144, /* 256 KiB: UFS single-PRD hardware max (dbc = 0x3ffff) */
	kDmaBytes   = kDataOffset + kDataMax, /* 270336 B (264 KiB), 4K aligned */
};
_Static_assert(kDataMax <= 262144U && (kDataMax & 4095U) == 0, "UFS single-PRD max is 256 KiB");

#define NX_GCC_UFS_PAGE      0x00177000ULL
#define NX_GCC_UFS_MAP_SIZE  0x00001000ULL
#define NX_GCC_UFS_PHY_GDSCR 0x00177004ULL
#define NX_UFSHC_PA          0x01d84000ULL
#define NX_UFSHC_MAP_SIZE    0x00004000ULL
#define NX_SMMU_PA           0x15000000ULL
#define NX_SMMU_MAP_SIZE     0x00200000ULL
#define NX_UFS_STREAM_ID     0x60U
#define NX_UFS_FATAL_STATUS  0x71880U

static uint8_t nx_ufs_dma[kDmaBytes] __attribute__((aligned(8192)));
static int nx_ufshc_saved, nx_ufshc_active, nx_ufshc_ready, nx_ufshc_poisoned, nx_ufshc_parts_ready;
static uint32_t nx_fw_utrlba, nx_fw_utrlbau, nx_fw_utrlrsr;
static uint64_t nx_meta_start_lba, nx_data_start_lba;
static efi_block_media nx_meta_media, nx_data_media, nx_lun0_media, nx_lun4_media, nx_lun5_media;
static efi_block_io nx_meta_bio, nx_data_bio, nx_lun0_bio, nx_lun4_bio, nx_lun5_bio;
static int nx_lun0_ready, nx_lun4_ready, nx_lun5_ready;
#define NX_MAX_RO_PARTS 16U
struct nx_ro_part {
	char name[24];
	uint8_t lun;
	uint64_t start_lba;
	uint64_t end_lba;
	efi_guid type_guid;
	efi_guid unique_guid;
	efi_block_media media;
	efi_block_io bio;
};
static struct nx_ro_part nx_ro_parts[NX_MAX_RO_PARTS];
static uint32_t nx_ro_part_count;
static uint32_t nx_unixnu_gpt_count;      /* total LUN 0 GPT entries named "unixnu" (must be == 1 for legacy) */
static uint32_t nx_unixnu_var_gpt_count;  /* total LUN 0 GPT entries named "unixnu_var" (must be == 1 to arm) */
static uint64_t nx_lun0_userdata_last;    /* LUN 0 GPT userdata last_lba: writable iOS part MUST start strictly past it */
static uint64_t nx_lun0_last_usable;      /* LUN 0 GPT last_usable_lba: writable iOS part MUST end <= it */
#define NX_MAX_LUN0_GPT_SPANS 32U
static uint64_t nx_lun0_gpt_first[NX_MAX_LUN0_GPT_SPANS];
static uint64_t nx_lun0_gpt_last[NX_MAX_LUN0_GPT_SPANS];
static uint32_t nx_lun0_gpt_used;
static efi_block_io *nx_unixnu_bio;       /* non-NULL ONLY when ufs_write=1 and target GPT identity verified */
static uint64_t nx_write_part_first;      /* armed writable partition start_lba on LUN 0 */
static uint64_t nx_write_part_last;       /* armed writable partition end_lba on LUN 0 */
static uint64_t nx_write_abs_first;       /* armed absolute 4K LBA write lower bound (inclusive) */
static uint64_t nx_write_abs_end;         /* armed absolute 4K LBA write upper bound (exclusive) */
static uint64_t nx_ufshc_reads, nx_ufshc_read_errors;
static uint64_t nx_ufshc_writes, nx_ufshc_write_errors, nx_ufshc_flushes;
static uint32_t nx_ufshc_last_ocs, nx_ufshc_last_proto, nx_ufshc_last_scsi;

static int
nx_write_range_ok(uint64_t lba, uint64_t count, uint64_t first, uint64_t end)
{
	return count != 0 && first < end && lba >= first && lba < end && count <= end - lba;
}

struct nx_efi_cpu_arch {
	void *flush_data_cache, *enable_interrupt, *disable_interrupt, *get_interrupt_state, *init;
	void *register_interrupt_handler, *get_timer_value;
	efi_status (EFIAPI *set_memory_attributes)(struct nx_efi_cpu_arch *self,
	    uint64_t base, uint64_t length, uint64_t attributes);
};

static uint64_t
nx_ticks_from_us(uint64_t us)
{
	uint64_t freq = READ_SYSREG(CNTFRQ_EL0);

	if (freq == 0) {
		freq = 19200000ULL;
	}
	return (us / 1000000ULL) * freq + ((us % 1000000ULL) * freq + 999999ULL) / 1000000ULL;
}

static void
nx_delay_us(uint64_t us)
{
	uint64_t start = READ_SYSREG(CNTVCT_EL0);
	uint64_t wait = nx_ticks_from_us(us);

	while (READ_SYSREG(CNTVCT_EL0) - start < wait) {
	}
}

static int
nx_pa_is_mapped(uint64_t pa)
{
	uint64_t par;

	__asm__ volatile (
	    "at s1e1r, %1\n\t"
	    "isb\n\t"
	    "mrs %0, par_el1"
	    : "=r"(par)
	    : "r"(pa)
	    : "memory");
	return (par & 1ULL) == 0;
}

static int
nx_ensure_mmio_mapped(uint64_t base, uint64_t size)
{
	static const efi_guid cpu_guid = EFI_CPU_ARCH_GUID;
	struct nx_efi_cpu_arch *cpu = NULL;
	int all_mapped = 1;

	for (uint64_t off = 0; off < size; off += 4096ULL) {
		if (!nx_pa_is_mapped(base + off)) {
			all_mapped = 0;
			break;
		}
	}
	if (all_mapped) {
		return 1;
	}
	if (EFI_ERROR(BS->locate_protocol(&cpu_guid, NULL, (void **)&cpu)) ||
	    cpu == NULL || cpu->set_memory_attributes == NULL) {
		return 0;
	}
	if (EFI_ERROR(cpu->set_memory_attributes(cpu, base, size, 0x1ULL /* EFI_MEMORY_UC */))) {
		return 0;
	}
	for (uint64_t off = 0; off < size; off += 4096ULL) {
		if (!nx_pa_is_mapped(base + off)) {
			return 0;
		}
	}
	return 1;
}

static inline uint32_t
nx_mmio_rd(uint64_t pa)
{
	return *(volatile uint32_t *)(uintptr_t)pa;
}

static inline void
nx_mmio_wr(uint64_t pa, uint32_t v)
{
	__asm__ volatile ("dsb sy" ::: "memory");
	*(volatile uint32_t *)(uintptr_t)pa = v;
	__asm__ volatile ("dsb sy" ::: "memory");
}

static inline uint32_t
nx_hc_rd(uint32_t off)
{
	return nx_mmio_rd(NX_UFSHC_PA + off);
}

static inline void
nx_hc_wr(uint32_t off, uint32_t v)
{
	nx_mmio_wr(NX_UFSHC_PA + off, v);
}

static inline uint32_t
nx_smmu_rd(uint32_t off)
{
	return nx_mmio_rd(NX_SMMU_PA + off);
}

static inline void
nx_smmu_wr(uint32_t off, uint32_t v)
{
	nx_mmio_wr(NX_SMMU_PA + off, v);
}

static int
nx_hc_wait_reg(uint32_t off, uint32_t mask, uint32_t want, uint64_t timeout_us)
{
	uint64_t start = READ_SYSREG(CNTVCT_EL0);
	uint64_t limit = nx_ticks_from_us(timeout_us);

	for (;;) {
		if ((nx_hc_rd(off) & mask) == want) {
			return 1;
		}
		if (READ_SYSREG(CNTVCT_EL0) - start >= limit) {
			return 0;
		}
		nx_delay_us(10);
	}
}

struct nx_smmu_plan {
	uint32_t slot, bank, pages;
	uint32_t smr, s2cr;
	int reuse;
	const char *error;
};

static unsigned
nx_smmu_addr_bits(unsigned code)
{
	switch (code) {
	case 0: return 32;
	case 1: return 36;
	case 2: return 40;
	case 3: return 42;
	case 4: return 44;
	case 5: return 48;
	default: return 0;
	}
}

static void
nx_smmu_plan_bank(uint16_t stream, uint64_t dma, uint64_t bytes, unsigned bank_from_top, struct nx_smmu_plan *p)
{
	uint32_t idr0 = nx_smmu_rd(0x20), idr1, idr2 = nx_smmu_rd(0x28), sctlr;
	unsigned count = idr0 & 255U, banks, matches = 0;

	memset(p, 0, sizeof(*p));
	p->slot = 0xffffffffU;
	if (!(idr0 & (1U << 30)) || !(idr2 & (1U << 12))) {
		p->error = "SMMU AArch64 stage 1 unsupported";
		return;
	}
	for (unsigned shift = 0; shift <= 8; shift += 4) {
		unsigned bits = nx_smmu_addr_bits((idr2 >> shift) & 15U);
		uint64_t lim = bits >= 64 ? ~0ULL : (1ULL << bits);

		if (!bits || !bytes || dma >= lim || bytes > lim - dma) {
			p->error = "DMA exceeds SMMU address width";
			return;
		}
	}
	idr1 = nx_smmu_rd(0x24);
	banks = idr1 & 255U;
	p->pages = 1U << (((idr1 >> 28) & 7U) + 1U);
	if ((idr1 >> 31) || !count || p->pages > 128U || banks < 2U || banks > 128U ||
	    (uint64_t)(p->pages + banks) * 4096ULL > NX_SMMU_MAP_SIZE) {
		p->error = "unsupported SMMU geometry";
		return;
	}
	if (count > 128U) {
		count = 128U;
	}
	if (bank_from_top >= banks - 1U) {
		p->error = "no free context bank";
		return;
	}
	p->bank = banks - 1U - bank_from_top;
	for (unsigned i = 0; i < count; i++) {
		uint32_t smr = nx_smmu_rd(0x800U + 4U * i), s2cr, mask;
		int match, our_bank;

		if (!(smr & 0x80000000U)) {
			if (!matches) {
				p->slot = i;
			}
			continue;
		}
		s2cr = nx_smmu_rd(0xc00U + 4U * i);
		mask = (smr >> 16) & 0x7fffU;
		match = (((smr ^ stream) & 0xffffU & ~mask) == 0);
		our_bank = (((s2cr >> 16) & 3U) == 0 && (s2cr & 255U) == p->bank);
		if (match) {
			int usable = our_bank || (stream == 0x60U && s2cr == 0U);

			matches++;
			if (matches > 1U || mask || !usable) {
				p->slot = i;
				p->smr = smr;
				p->s2cr = s2cr;
				p->error = "conflicting UFS stream mapping";
				return;
			}
			p->reuse = our_bank;
			p->slot = i;
		} else if (our_bank) {
			p->slot = i;
			p->smr = smr;
			p->s2cr = s2cr;
			p->error = "reserved context bank already used";
			return;
		}
	}
	sctlr = nx_smmu_rd((p->pages + p->bank) * 4096U);
	if ((sctlr & 1U) || (p->reuse && (sctlr != 0 || nx_smmu_rd(0x1000U + 4U * p->bank) != 0x10000U ||
	    (nx_smmu_rd(0x1800U + 4U * p->bank) & ~1U) != 0))) {
		p->error = "reserved context bank not bypass";
		return;
	}
	if (p->slot == 0xffffffffU) {
		p->error = "no free stream-match group";
	}
}

static int
nx_smmu_retryable(const char *e)
{
	return e != NULL && (str_eq(e, "reserved context bank already used") ||
	    str_eq(e, "reserved context bank not bypass") ||
	    str_eq(e, "conflicting UFS stream mapping"));
}

static void
nx_smmu_plan(uint16_t stream, uint64_t dma, uint64_t bytes, struct nx_smmu_plan *out)
{
	struct nx_smmu_plan first, next, failure;

	nx_smmu_plan_bank(stream, dma, bytes, 0, &first);
	if (first.error == NULL || !nx_smmu_retryable(first.error)) {
		*out = first;
		return;
	}
	failure = first;
	for (unsigned attempt = 1; attempt < 8U; attempt++) {
		nx_smmu_plan_bank(stream, dma, bytes, attempt, &next);
		if (next.error == NULL) {
			*out = next;
			return;
		}
		if (str_eq(next.error, "conflicting UFS stream mapping")) {
			failure = next;
		}
		if (!nx_smmu_retryable(next.error)) {
			break;
		}
	}
	*out = failure;
}

static const char *
nx_smmu_configure(const struct nx_smmu_plan *p, uint16_t stream)
{
	uint32_t cb;

	if (p->error != NULL) {
		return p->error;
	}
	cb = (p->pages + p->bank) * 4096U;
	if (!p->reuse) {
		nx_smmu_wr(cb, 0);
	}
	if (nx_smmu_rd(cb) != 0) {
		return "SMMU bypass disable readback";
	}
	if (nx_smmu_rd(0x1800U + 4U * p->bank) != 1U) {
		nx_smmu_wr(0x1800U + 4U * p->bank, 1U);
	}
	if (!p->reuse) {
		nx_smmu_wr(0x1000U + 4U * p->bank, 0x10000U);
	}
	if (nx_smmu_rd(0x1800U + 4U * p->bank) != 1U ||
	    nx_smmu_rd(0x1000U + 4U * p->bank) != 0x10000U ||
	    nx_smmu_rd(cb) != 0) {
		return "SMMU VA64 bypass readback";
	}
	if (!p->reuse) {
		nx_smmu_wr(0xc00U + 4U * p->slot, p->bank);
		if (nx_smmu_rd(0xc00U + 4U * p->slot) != p->bank) {
			return "SMMU stream context readback";
		}
		nx_smmu_wr(0x800U + 4U * p->slot, 0x80000000U | stream);
	}
	if (nx_smmu_rd(0x800U + 4U * p->slot) != (0x80000000U | stream) ||
	    nx_smmu_rd(0xc00U + 4U * p->slot) != p->bank) {
		return "SMMU stream mapping readback";
	}
	return NULL;
}

static int
nx_smmu_sync(uint32_t *status_out)
{
	uint64_t start = READ_SYSREG(CNTVCT_EL0);
	uint64_t limit = nx_ticks_from_us(100000);
	uint32_t status;

	/* Qualcomm trapped MMIO requires non-WZR writes (QCOM_DUMMY_VAL). */
	nx_smmu_wr(0x68U, 0xffffffffU); /* TLBIALLNSNH */
	nx_smmu_wr(0x70U, 0xffffffffU); /* sTLBGSYNC */
	for (;;) {
		status = nx_smmu_rd(0x74U); /* sTLBGSTATUS.GSACTIVE */
		*status_out = status;
		if ((status & 1U) == 0) {
			return 1;
		}
		if (READ_SYSREG(CNTVCT_EL0) - start >= limit) {
			return 0;
		}
		nx_delay_us(10);
	}
}

static void
nx_put_be32(uint8_t *at, uint32_t v)
{
	at[0] = (uint8_t)(v >> 24);
	at[1] = (uint8_t)(v >> 16);
	at[2] = (uint8_t)(v >> 8);
	at[3] = (uint8_t)v;
}

static uint32_t
nx_load_be32(const uint8_t *at)
{
	return ((uint32_t)at[0] << 24) | ((uint32_t)at[1] << 16) | ((uint32_t)at[2] << 8) | at[3];
}

static uint32_t
nx_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t
nx_le64(const uint8_t *p)
{
	return (uint64_t)nx_le32(p) | ((uint64_t)nx_le32(p + 4) << 32);
}

static int
nx_ufshc_clear_ucd(void)
{
	uint32_t *words;

	if (nx_ufshc_poisoned) {
		return 0;
	}
	if (nx_hc_rd(HC_UTRLDBR) != 0 || (nx_hc_rd(HC_IS) & NX_UFS_FATAL_STATUS) != 0) {
		nx_ufshc_poisoned = 1;
		nx_ufshc_ready = 0;
		return 0;
	}
	words = (uint32_t *)(nx_ufs_dma + kUcdOffset);
	for (unsigned i = 0; i < (kPrdtOffset + 16U) / 4U; i++) {
		words[i] = 0;
	}
	return 1;
}

/* UTP submission: direction 0 (no data), 2 (device -> host read), or 1 (host -> device write, gated on unixnu). */
static int
nx_ufshc_submit(uint32_t direction, uint32_t data_bytes, uint64_t timeout_us, uint32_t *ocs_out)
{
	uint64_t dma_pa = (uint64_t)(uintptr_t)nx_ufs_dma;
	uint64_t ucd_pa = dma_pa + kUcdOffset;
	uint32_t *words = (uint32_t *)nx_ufs_dma;
	uint64_t start, limit;
	int final_sample = 0;

	*ocs_out = 15U;
	if (timeout_us == 0 || data_bytes > kDataMax || (data_bytes & 3U) != 0) {
		return -1;
	}
	if (data_bytes == 0) {
		if (direction != 0U) {
			return -1;
		}
	} else if (direction == 1U) {
		if (!block_write_requested || nx_unixnu_bio == NULL) {
			return -1;
		}
	} else if (direction != 2U) {
		return -1;
	}
	if (nx_ufshc_poisoned) {
		return -2;
	}
	if (nx_hc_rd(HC_UTRLDBR) != 0 || (nx_hc_rd(HC_IS) & NX_UFS_FATAL_STATUS) != 0) {
		nx_ufshc_poisoned = 1;
		nx_ufshc_ready = 0;
		return -3;
	}
	for (unsigned i = 0; i < 8U; i++) {
		words[i] = 0;
	}
	words[0] = 0x10000000U | (direction << 25) | (1U << 24); /* Interrupt command: bypass aggregation */
	words[2] = 0x0fU;
	words[4] = (uint32_t)ucd_pa;
	words[5] = (uint32_t)(ucd_pa >> 32);
	words[6] = (512U >> 2) | ((kRspOffset >> 2) << 16);
	words[7] = (data_bytes ? 1U : 0U) | ((kPrdtOffset >> 2) << 16);
	if (data_bytes != 0) {
		uint64_t data_pa = dma_pa + kDataOffset;
		uint32_t *prd = (uint32_t *)(nx_ufs_dma + kUcdOffset + kPrdtOffset);

		prd[0] = (uint32_t)data_pa;
		prd[1] = (uint32_t)(data_pa >> 32);
		prd[2] = 0;
		prd[3] = data_bytes - 1U;
	}
	flush_dcache(dma_pa, dma_pa + kDataOffset + data_bytes);
	nx_hc_wr(HC_IS, 1U);
	start = READ_SYSREG(CNTVCT_EL0);
	limit = nx_ticks_from_us(timeout_us);
	nx_hc_wr(HC_UTRLDBR, 1U);
	for (;;) {
		uint32_t db = nx_hc_rd(HC_UTRLDBR);
		uint32_t intr = nx_hc_rd(HC_IS);

		if (intr & NX_UFS_FATAL_STATUS) {
			inval_dcache(dma_pa, dma_pa + 64U);
			inval_dcache(dma_pa + kUcdOffset + kRspOffset, dma_pa + kUcdOffset + kRspOffset + 64U);
			nx_ufshc_poisoned = 1;
			nx_ufshc_ready = 0;
			nx_ufshc_last_ocs = 15U;
			return -4;
		}
		if ((db & 1U) == 0) {
			uint32_t ocs;

			inval_dcache(dma_pa, dma_pa + 64U);
			ocs = *(volatile uint32_t *)(nx_ufs_dma + 8U) & 0xffU;
			if (ocs != 15U) {
				*ocs_out = ocs;
				break;
			}
		}
		if (final_sample) {
			inval_dcache(dma_pa, dma_pa + 64U);
			inval_dcache(dma_pa + kUcdOffset + kRspOffset, dma_pa + kUcdOffset + kRspOffset + 64U);
			nx_ufshc_poisoned = 1;
			nx_ufshc_ready = 0;
			nx_ufshc_last_ocs = 15U;
			return -5;
		}
		final_sample = (READ_SYSREG(CNTVCT_EL0) - start >= limit);
		if (!final_sample) {
			nx_delay_us(2);
		}
	}
	inval_dcache(dma_pa, dma_pa + kDataOffset + (direction == 2U ? data_bytes : 0U));
	nx_ufshc_last_ocs = *ocs_out;
	return *ocs_out == 0 ? 0 : -6;
}

static int
nx_ufshc_proto_err(uint32_t code)
{
	nx_ufshc_last_proto = code;
	nx_ufshc_ready = 0;
	nx_ufshc_poisoned = 1;
	return -10;
}

static int
nx_ufshc_resp_hdr(uint8_t type, uint8_t lun, uint8_t tag)
{
	const uint8_t *rsp = nx_ufs_dma + kUcdOffset + kRspOffset;
	unsigned len;

	if (rsp[0] != type) {
		return nx_ufshc_proto_err(1);
	}
	if (rsp[3] != tag) {
		return nx_ufshc_proto_err(2);
	}
	if (rsp[2] != lun) {
		return nx_ufshc_proto_err(3);
	}
	len = ((unsigned)rsp[10] << 8) | rsp[11];
	if (rsp[8] != 0 || len > 512U - 32U) {
		return nx_ufshc_proto_err(4);
	}
	return 0;
}

static int
nx_ufshc_nop(void)
{
	uint32_t ocs = 15U;
	const uint8_t *rsp;

	if (!nx_ufshc_clear_ucd()) {
		return -1;
	}
	nx_ufs_dma[kUcdOffset + 3] = 1U;
	if (nx_ufshc_submit(0, 0, 200000, &ocs) != 0) {
		return -2;
	}
	if (nx_ufshc_resp_hdr(0x20, 0, 1) != 0) {
		return -3;
	}
	rsp = nx_ufs_dma + kUcdOffset + kRspOffset;
	if (rsp[10] || rsp[11]) {
		return nx_ufshc_proto_err(4);
	}
	if (rsp[6] || rsp[7]) {
		return nx_ufshc_proto_err(7);
	}
	return 0;
}

static int
nx_ufshc_query_read(uint8_t opcode, uint8_t idn, uint32_t *val_out)
{
	uint32_t ocs = 15U;
	uint8_t *ucd;
	const uint8_t *rsp;

	if (val_out == NULL || (opcode != 3U && opcode != 5U)) {
		return -1;
	}
	if (!nx_ufshc_clear_ucd()) {
		return -2;
	}
	ucd = nx_ufs_dma + kUcdOffset;
	ucd[0] = 0x16U;
	ucd[3] = 1U;
	ucd[5] = 0x01U;
	ucd[12] = opcode;
	ucd[13] = idn;
	if (nx_ufshc_submit(0, 0, 200000, &ocs) != 0) {
		return -3;
	}
	if (nx_ufshc_resp_hdr(0x36, 0, 1) != 0) {
		return -4;
	}
	rsp = ucd + kRspOffset;
	if (rsp[10] || rsp[11]) {
		return nx_ufshc_proto_err(4);
	}
	if (rsp[12] != opcode || rsp[13] != idn || rsp[14] || rsp[15]) {
		return nx_ufshc_proto_err(5);
	}
	if (rsp[6] != 0) {
		return -5;
	}
	*val_out = nx_load_be32(rsp + 20);
	return 0;
}

/*
 * D1-2b armed write/flush guard for bare-metal UFSHCI SCSI commands:
 * both WRITE(10) (direction=1) and SYNCHRONIZE CACHE(10) (cdb[0]=0x35, direction=0)
 * require an armed write window on LUN 0 and strict CDB/window validation.
 */
/* BB_EFS_LOADER_SCSI_EX_GUARD_START */
static int
nx_ufshc_scsi_write_guard_win(uint8_t lun, uint32_t direction, const uint8_t *cdb,
    unsigned cdb_len, uint32_t data_bytes, int armed, uint64_t abs_first, uint64_t abs_end)
{
	if (cdb == NULL || cdb_len == 0U || cdb_len > 16U) {
		return -1;
	}
	if (direction == 1U || cdb[0] == 0x35U) {
		uint64_t cdb_lba, cdb_blks;

		if (!armed || lun != 0U || cdb_len < 10U || abs_first >= abs_end || abs_end > 0xffffffffULL) {
			return -1;
		}
		if (abs_first < 4350760ULL || (abs_end - abs_first) > 134217728ULL) {
			return -1;
		}
		cdb_lba = ((uint64_t)cdb[2] << 24) | ((uint64_t)cdb[3] << 16) |
		    ((uint64_t)cdb[4] << 8) | (uint64_t)cdb[5];
		cdb_blks = ((uint64_t)cdb[7] << 8) | (uint64_t)cdb[8];
		if (cdb[0] == 0x35U) {
			if (direction != 0U || data_bytes != 0U ||
			    cdb[1] != 0U || cdb[6] != 0U || cdb[9] != 0U) {
				return -1;
			}
			if ((cdb_lba != 0ULL || cdb_blks != 0ULL) &&
			    !nx_write_range_ok(cdb_lba, cdb_blks, abs_first, abs_end)) {
				return -1;
			}
		} else {
			if (cdb[0] != 0x2aU) {
				return -1;
			}
			if (!nx_write_range_ok(cdb_lba, cdb_blks, abs_first, abs_end) ||
			    data_bytes != cdb_blks * 4096ULL) {
				return -1;
			}
		}
	}
	return 0;
}

static __attribute__((unused)) int
nx_ufshc_scsi_write_guard(uint8_t lun, uint32_t direction, const uint8_t *cdb,
    unsigned cdb_len, uint32_t data_bytes, int armed)
{
	return nx_ufshc_scsi_write_guard_win(lun, direction, cdb, cdb_len, data_bytes, armed,
	    BLOCK_NX_ABS_WRITE_FIRST, BLOCK_NX_ABS_WRITE_END);
}
/* BB_EFS_LOADER_SCSI_EX_GUARD_END */

/* SCSI command over UTP: direction 0 (no data), 2 (device -> host read), or 1 (host -> device write). */
static int
nx_ufshc_scsi_ex(uint8_t lun, uint32_t direction, const uint8_t *cdb, unsigned cdb_len, uint32_t data_bytes,
    uint64_t timeout_us, uint32_t *scsi_out)
{
	uint32_t ocs = 15U, residual;
	unsigned len;
	uint8_t *ucd;
	const uint8_t *rsp;

	*scsi_out = 0xffffU;
	if (cdb == NULL || cdb_len == 0 || cdb_len > 16U || data_bytes > kDataMax || (data_bytes & 3U) != 0) {
		return -1;
	}
	{
		int scsi_deny = bb_efs_scsi_gate_eval(lun, direction, cdb, cdb_len);
		if (scsi_deny != BB_EFS_ALLOW) {
			block_efs_denied++;
			if (block_efs_denied <= 64ULL || (block_efs_denied & (block_efs_denied - 1ULL)) == 0ULL) {
				print("bb_efs: scsi DENY[%s] lun=%d dir=%d cdb0=%x len=%d denied=%d\n",
				    bb_efs_reason_str(scsi_deny), (uint64_t)lun, (uint64_t)direction,
				    (uint64_t)cdb[0], (uint64_t)data_bytes, block_efs_denied);
			}
			return -1;
		}
	}
	if (nx_ufshc_scsi_write_guard_win(lun, direction, cdb, cdb_len, data_bytes,
	    block_write_requested && nx_unixnu_bio != NULL, nx_write_abs_first, nx_write_abs_end) != 0) {
		return -1;
	}
	if (!nx_ufshc_clear_ucd()) {
		return -2;
	}
	ucd = nx_ufs_dma + kUcdOffset;
	ucd[0] = 0x01U;
	ucd[1] = direction == 2U ? 0x40U : (direction == 1U ? 0x20U : 0x00U);
	ucd[2] = lun;
	nx_put_be32(ucd + 12, data_bytes);
	for (unsigned i = 0; i < cdb_len; i++) {
		ucd[16 + i] = cdb[i];
	}
	if (nx_ufshc_submit(direction, data_bytes, timeout_us, &ocs) != 0) {
		return -3;
	}
	if (nx_ufshc_resp_hdr(0x21, lun, 0) != 0) {
		return -4;
	}
	rsp = ucd + kRspOffset;
	*scsi_out = ((uint32_t)rsp[6] << 8) | rsp[7];
	nx_ufshc_last_scsi = *scsi_out;
	residual = nx_load_be32(rsp + 12);
	len = ((unsigned)rsp[10] << 8) | rsp[11];
	if (len != 0) {
		unsigned sense_len = ((unsigned)rsp[32] << 8) | rsp[33];

		if (len < 2U || sense_len > len - 2U) {
			return nx_ufshc_proto_err(4);
		}
	}
	if (*scsi_out == 0 && ((rsp[1] & 0x60U) != 0 || residual != 0)) {
		return nx_ufshc_proto_err(6);
	}
	return *scsi_out == 0 ? 0 : -5;
}

/* Read-only SCSI command: direction is 0 (no data) or 2 (device -> host). */
static int
nx_ufshc_scsi(uint8_t lun, const uint8_t *cdb, unsigned cdb_len, uint32_t data_bytes,
    uint64_t timeout_us, uint32_t *scsi_out)
{
	return nx_ufshc_scsi_ex(lun, data_bytes != 0 ? 2U : 0U, cdb, cdb_len, data_bytes, timeout_us, scsi_out);
}

/* Hard-locked WRITE(10) strictly inside armed NX789J LUN 0 unixnu_var or legacy unixnu [14, 32 GiB). */
static int
nx_ufshc_write4k(uint8_t lun, uint64_t abs_lba, uint32_t blocks, const void *src)
{
	uint8_t cdb[10];
	uint32_t scsi = 0;

	if (!block_write_requested || nx_unixnu_bio == NULL || !nx_ufshc_ready ||
	    lun != 0U || src == NULL || blocks == 0 || blocks > kDataMax / 4096U ||
	    !nx_write_range_ok(abs_lba, blocks, nx_write_abs_first, nx_write_abs_end) ||
	    abs_lba > 0xffffffffULL - (blocks - 1U)) {
		nx_ufshc_write_errors++;
		return 0;
	}
	memcpy(nx_ufs_dma + kDataOffset, src, (size_t)blocks * 4096U);
	cdb[0] = 0x2aU; /* WRITE(10) */
	cdb[1] = 0;
	cdb[2] = (uint8_t)(abs_lba >> 24);
	cdb[3] = (uint8_t)(abs_lba >> 16);
	cdb[4] = (uint8_t)(abs_lba >> 8);
	cdb[5] = (uint8_t)abs_lba;
	cdb[6] = 0;
	cdb[7] = (uint8_t)(blocks >> 8);
	cdb[8] = (uint8_t)blocks;
	cdb[9] = 0;
	if (nx_ufshc_scsi_ex(0U, 1U, cdb, 10U, blocks * 4096U, 3000000ULL, &scsi) != 0) {
		nx_ufshc_write_errors++;
		return 0;
	}
	nx_ufshc_writes++;
	return 1;
}

static efi_status EFIAPI
nx_bio_write_blocks(efi_block_io *self, uint32_t media_id, uint64_t lba, uint64_t size, void *buf)
{
	uint64_t blocks, abs_lba;
	const uint8_t *src = (const uint8_t *)buf;
	const struct nx_ro_part *rp = NULL;

	if (!block_write_requested || nx_unixnu_bio == NULL || self == NULL || self != nx_unixnu_bio ||
	    self->media == NULL || self->media->read_only || buf == NULL || media_id != self->media->media_id) {
		return 0x800000000000000FULL; /* EFI_ACCESS_DENIED */
	}
	if (size == 0 || (size & 4095ULL) != 0) {
		return 0x8000000000000002ULL; /* EFI_INVALID_PARAMETER */
	}
	blocks = size / 4096ULL;
	if (!nx_write_range_ok(lba, blocks, block_write_first_lba, block_write_end_lba)) {
		return 0x800000000000000FULL; /* EFI_ACCESS_DENIED */
	}
	for (uint32_t k = 0; k < nx_ro_part_count; k++) {
		if (self == &nx_ro_parts[k].bio) {
			rp = &nx_ro_parts[k];
			break;
		}
	}
	if (rp == NULL || rp->lun != 0U || rp->start_lba != nx_write_part_first ||
	    rp->end_lba != nx_write_part_last || rp->media.last_block != (rp->end_lba - rp->start_lba)) {
		return 0x800000000000000FULL;
	}
	if (bb_efs_gate_check(rp->lun, 0xffffu, rp->name, (const uint8_t *)&rp->type_guid,
	    rp->start_lba, lba, blocks, BLOCK_OP_WRITE, "nx_bio_write_blocks") != 0) {
		return 0x800000000000000FULL;
	}
	abs_lba = rp->start_lba + lba;
	if (!nx_write_range_ok(abs_lba, blocks, nx_write_abs_first, nx_write_abs_end)) {
		return 0x800000000000000FULL;
	}
	while (blocks > 0) {
		uint32_t take = blocks > (kDataMax / 4096U) ? (kDataMax / 4096U) : (uint32_t)blocks;

		if (!nx_ufshc_write4k(0U, abs_lba, take, src)) {
			return 0x8000000000000007ULL; /* EFI_DEVICE_ERROR */
		}
		src += (uint64_t)take * 4096ULL;
		abs_lba += take;
		blocks -= take;
	}
	return 0;
}

static efi_status EFIAPI
nx_bio_flush_blocks(efi_block_io *self)
{
	static const uint8_t sync_cdb[10] = { 0x35U, 0, 0, 0, 0, 0, 0, 0, 0, 0 }; /* SYNCHRONIZE CACHE(10) */
	const struct nx_ro_part *rp = NULL;
	uint32_t scsi = 0;

	if (!block_write_requested || nx_unixnu_bio == NULL || self != nx_unixnu_bio || !nx_ufshc_ready) {
		return 0x800000000000000FULL;
	}
	for (uint32_t k = 0; k < nx_ro_part_count; k++) {
		if (self == &nx_ro_parts[k].bio) {
			rp = &nx_ro_parts[k];
			break;
		}
	}
	if (rp == NULL || rp->lun != 0U || rp->start_lba != nx_write_part_first) {
		return 0x800000000000000FULL;
	}
	if (bb_efs_gate_check(0u, 0xffffu, rp->name, (const uint8_t *)&rp->type_guid, rp->start_lba, 0, 0,
	    BLOCK_OP_FLUSH, "nx_bio_flush_blocks") != 0) {
		return 0x800000000000000FULL;
	}
	if (nx_ufshc_scsi_ex(0U, 0U, sync_cdb, 10U, 0U, 5000000ULL, &scsi) != 0) {
		nx_ufshc_write_errors++;
		return 0x8000000000000007ULL; /* EFI_DEVICE_ERROR */
	}
	nx_ufshc_flushes++;
	return 0;
}

static efi_status
block_flush_dirty_writes(void)
{
	efi_status s = 0;

	if (!block_writes_dirty) {
		return 0;
	}
	if (nx_unixnu_bio != NULL && nx_ufshc_ready && nx_unixnu_bio->flush_blocks != NULL) {
		s = nx_unixnu_bio->flush_blocks(nx_unixnu_bio);
		if (!EFI_ERROR(s)) {
			block_writes_dirty = 0;
		}
	} else {
		block_writes_dirty = 0;
	}
	return s;
}

static int
nx_ufshc_read4k(uint8_t lun, uint64_t lba, uint32_t blocks, void *dst)
{
	uint8_t cdb[10];
	uint32_t scsi = 0;

	if (!nx_ufshc_ready || dst == NULL || blocks == 0 || blocks > kDataMax / 4096U ||
	    lba > 0xffffffffULL - (blocks - 1U)) {
		return 0;
	}
	cdb[0] = 0x28U; /* READ(10) */
	cdb[1] = 0;
	cdb[2] = (uint8_t)(lba >> 24);
	cdb[3] = (uint8_t)(lba >> 16);
	cdb[4] = (uint8_t)(lba >> 8);
	cdb[5] = (uint8_t)lba;
	cdb[6] = 0;
	cdb[7] = (uint8_t)(blocks >> 8);
	cdb[8] = (uint8_t)blocks;
	cdb[9] = 0;
	if (nx_ufshc_scsi(lun, cdb, 10U, blocks * 4096U, 1000000ULL, &scsi) != 0) {
		nx_ufshc_read_errors++;
		return 0;
	}
	memcpy(dst, nx_ufs_dma + kDataOffset, (size_t)blocks * 4096U);
	nx_ufshc_reads++;
	return 1;
}

static efi_status EFIAPI
nx_bio_read_blocks(efi_block_io *self, uint32_t media_id, uint64_t lba, uint64_t size, void *buf)
{
	uint64_t start_lba, blocks;
	uint8_t *dst = (uint8_t *)buf;

	if (self == NULL || self->media == NULL || buf == NULL) {
		return 0x8000000000000002ULL;
	}
	if (media_id != self->media->media_id) {
		return 0x8000000000000002ULL;
	}
	if (size == 0) {
		return 0;
	}
	if ((size & 4095ULL) != 0) {
		return 0x8000000000000002ULL;
	}
	blocks = size / 4096ULL;
	if (lba > self->media->last_block || blocks - 1ULL > self->media->last_block - lba) {
		return 0x8000000000000002ULL;
	}
	uint8_t lun = 0;
	if (self == &nx_meta_bio) {
		start_lba = nx_meta_start_lba;
	} else if (self == &nx_data_bio) {
		start_lba = nx_data_start_lba;
	} else if (self == &nx_lun0_bio) {
		lun = 0U;
		start_lba = 0ULL;
	} else if (self == &nx_lun4_bio) {
		lun = 4U;
		start_lba = 0ULL;
	} else if (self == &nx_lun5_bio) {
		lun = 5U;
		start_lba = 0ULL;
	} else {
		uint32_t k;
		for (k = 0; k < nx_ro_part_count; k++) {
			if (self == &nx_ro_parts[k].bio) {
				break;
			}
		}
		if (k >= nx_ro_part_count) {
			return 0x8000000000000002ULL;
		}
		lun = nx_ro_parts[k].lun;
		start_lba = nx_ro_parts[k].start_lba;
	}
	while (blocks > 0) {
		uint32_t take = blocks > (kDataMax / 4096U) ? (kDataMax / 4096U) : (uint32_t)blocks;

		if (!nx_ufshc_read4k(lun, start_lba + lba, take, dst)) {
			return 0x8000000000000007ULL; /* EFI_DEVICE_ERROR */
		}
		dst += (uint64_t)take * 4096ULL;
		lba += take;
		blocks -= take;
	}
	return 0;
}

static uint32_t
nx_gpt_crc32(const uint8_t *data, size_t bytes, int zero_hdr_crc)
{
	uint32_t crc = 0xffffffffU;

	for (size_t i = 0; i < bytes; i++) {
		uint8_t b = (zero_hdr_crc && i >= 16U && i < 20U) ? 0 : data[i];

		crc ^= b;
		for (unsigned bit = 0; bit < 8U; bit++) {
			crc = (crc >> 1) ^ (0xedb88320U & (0U - (crc & 1U)));
		}
	}
	return ~crc;
}

static int
nx_gpt_entry_used(const uint8_t *e)
{
	uint8_t used = 0;

	for (unsigned i = 0; i < 16U; i++) {
		used |= e[i];
	}
	return used != 0;
}

static int
nx_gpt_name_eq(const uint8_t *utf16, const char *ascii)
{
	for (unsigned c = 0; c < 36U; c++) {
		uint8_t want = (uint8_t)ascii[c];

		if (utf16[2U * c] != want || utf16[2U * c + 1U] != 0) {
			return 0;
		}
		if (want == 0) {
			return 1;
		}
	}
	return 0;
}

static int
nx_ufs_uic_cmd(uint32_t command, uint32_t argument)
{
	uint32_t completion = (command == 0x18U) ? 0x420U : 0x400U;
	uint32_t res, st, hcs;
	int done;

	if (!nx_hc_wait_reg(HC_HCS, 8U, 8U, 100000ULL)) {
		print("ufs: nx789j: UIC cmd %x arg %x not ready (hcs %x)\n",
		    (uint64_t)command, (uint64_t)argument, (uint64_t)nx_hc_rd(HC_HCS));
		return 0;
	}
	nx_hc_wr(HC_IS, completion);
	nx_hc_wr(HC_UICCMDARG1, argument);
	nx_hc_wr(HC_UICCMDARG2, 0U);
	nx_hc_wr(HC_UICCMDARG3, 0U);
	nx_hc_wr(HC_UICCMD, command);
	done = nx_hc_wait_reg(HC_IS, 0x400U, 0x400U, 100000ULL);
	res = nx_hc_rd(HC_UICCMDARG2) & 0xffU;
	if (done && res == 0U && command == 0x18U && !(nx_hc_rd(HC_IS) & (NX_UFS_FATAL_STATUS | 4U))) {
		done = nx_hc_wait_reg(HC_IS, 0x20U, 0x20U, 500000ULL);
	}
	st = nx_hc_rd(HC_IS);
	hcs = nx_hc_rd(HC_HCS);
	if (!done || res != 0U || (st & (NX_UFS_FATAL_STATUS | 4U)) != 0U ||
	    (command == 0x18U && ((hcs >> 8) & 7U) != 1U)) {
		print("ufs: nx789j: UIC cmd %x arg %x failed (done %d res %x is %x hcs %x)\n",
		    (uint64_t)command, (uint64_t)argument, (uint64_t)done,
		    (uint64_t)res, (uint64_t)st, (uint64_t)hcs);
		return 0;
	}
	nx_hc_wr(HC_IS, completion);
	return 1;
}

static int
nx_ufs_wake_link(void)
{
	uint32_t ahit_before = nx_hc_rd(HC_AHIT);
	uint32_t ahit_after, tx_before, tx_after;

	if (ahit_before != 0U) {
		nx_hc_wr(HC_AHIT, 0U);
	}
	ahit_after = nx_hc_rd(HC_AHIT);
	if (ahit_after != 0U) {
		print("ufs: nx789j: auto hibernation disable failed (ahit %x->%x)\n",
		    (uint64_t)ahit_before, (uint64_t)ahit_after);
		return 0;
	}
	if (!nx_ufs_uic_cmd(0x01U, 0x00410000U)) {
		return 0;
	}
	tx_before = nx_hc_rd(HC_UICCMDARG3);
	tx_after = tx_before;
	if (tx_before == 1U) {
		if (!nx_ufs_uic_cmd(0x18U, 0U) || !nx_ufs_uic_cmd(0x01U, 0x00410000U)) {
			return 0;
		}
		tx_after = nx_hc_rd(HC_UICCMDARG3);
		if (tx_after == 1U) {
			print("ufs: nx789j: link remains in Hibern8\n");
			return 0;
		}
	}
	print("ufs: nx789j: link ahit %x->%x tx %x->%x hcs %x\n",
	    (uint64_t)ahit_before, (uint64_t)ahit_after,
	    (uint64_t)tx_before, (uint64_t)tx_after, (uint64_t)nx_hc_rd(HC_HCS));
	return 1;
}

static void
nx_ufshc_restore(const char *when)
{
	uint32_t db;
	uint64_t start, limit;

	if (!nx_ufshc_active || !nx_ufshc_saved) {
		return;
	}
	(void)block_flush_dirty_writes();
	start = READ_SYSREG(CNTVCT_EL0);
	limit = nx_ticks_from_us(200000);
	while ((db = nx_hc_rd(HC_UTRLDBR)) != 0 && READ_SYSREG(CNTVCT_EL0) - start < limit) {
		nx_delay_us(10);
	}
	if (db != 0) {
		nx_hc_wr(HC_UTRLCLR, 0);
		nx_hc_wait_reg(HC_UTRLDBR, 0xffffffffU, 0, 100000);
	}
	nx_hc_wr(HC_IE, 0);
	nx_hc_wr(HC_UTRLRSR, 0);
	nx_hc_wait_reg(HC_UTRLRSR, 1U, 0, 100000);
	nx_hc_wr(HC_UTRLBA, nx_fw_utrlba);
	nx_hc_wr(HC_UTRLBAU, nx_fw_utrlbau);
	nx_hc_wr(HC_IS, nx_hc_rd(HC_IS));
	if (nx_fw_utrlrsr && (nx_fw_utrlba != 0 || nx_fw_utrlbau != 0)) {
		nx_hc_wr(HC_UTRLRSR, 1U);
		nx_hc_wait_reg(HC_UTRLRSR, 1U, 1U, 100000);
	}
	print("ufs: nx789j: %s: restored firmware list %x:%x (run %x, doorbell %x)\n",
	    when, (uint64_t)nx_fw_utrlbau, (uint64_t)nx_fw_utrlba,
	    (uint64_t)nx_hc_rd(HC_UTRLRSR), (uint64_t)nx_hc_rd(HC_UTRLDBR));
	nx_ufshc_active = 0;
	nx_ufshc_ready = 0;
	nx_ufshc_parts_ready = 0;
	nx_lun0_ready = 0;
	nx_lun4_ready = 0;
	nx_lun5_ready = 0;
	hc_known = 0;
	nx_unixnu_gpt_count = 0;
	nx_unixnu_var_gpt_count = 0;
	nx_lun0_userdata_last = 0;
	nx_lun0_last_usable = 0;
	nx_lun0_gpt_used = 0;
	nx_unixnu_bio = NULL;
	nx_write_part_first = 0;
	nx_write_part_last = 0;
	nx_write_abs_first = 0;
	nx_write_abs_end = 0;
}

static int
nx_ufshc_init(void)
{
	uint64_t dma_pa = (uint64_t)(uintptr_t)nx_ufs_dma;
	uint32_t gdsc, cap, ver, hce, hcs, is_val, ie_val, lo, hi, rsr, db, tmdb, power = 0;
	struct nx_smmu_plan plan;
	const char *smmu_err;
	uint32_t hdr_bytes, entry_count, entries_crc, entry_blocks;
	uint64_t backup_lba, first_usable, last_usable, entries_lba;
	uint64_t meta_first = 0, meta_last = 0, data_first = 0, data_last = 0;
	int meta_found = 0, data_found = 0;

	if (nx_ufshc_parts_ready && nx_ufshc_ready) {
		return 1;
	}
	nx_ufshc_poisoned = 0;
	nx_ufshc_ready = 0;
	nx_ufshc_parts_ready = 0;
	nx_lun0_ready = 0;
	nx_lun4_ready = 0;
	nx_lun5_ready = 0;
	nx_unixnu_gpt_count = 0;
	nx_unixnu_var_gpt_count = 0;
	nx_lun0_userdata_last = 0;
	nx_lun0_last_usable = 0;
	nx_lun0_gpt_used = 0;
	nx_unixnu_bio = NULL;
	nx_write_part_first = 0;
	nx_write_part_last = 0;
	nx_write_abs_first = 0;
	nx_write_abs_end = 0;
	nx_ufshc_reads = 0;
	nx_ufshc_read_errors = 0;
	nx_ufshc_writes = 0;
	nx_ufshc_write_errors = 0;
	nx_ufshc_flushes = 0;

	if (!nx_ensure_mmio_mapped(NX_GCC_UFS_PAGE, NX_GCC_UFS_MAP_SIZE) ||
	    !nx_ensure_mmio_mapped(NX_UFSHC_PA, NX_UFSHC_MAP_SIZE) ||
	    !nx_ensure_mmio_mapped(NX_SMMU_PA, NX_SMMU_MAP_SIZE)) {
		print("ufs: nx789j: failed to map GCC/UFSHC/SMMU MMIO in UEFI page tables\n");
		return 0;
	}
	gdsc = nx_mmio_rd(NX_GCC_UFS_PHY_GDSCR);
	if ((gdsc & 0x80000000U) == 0) {
		print("ufs: nx789j: GCC UFS PHY GDSC off (%x)\n", (uint64_t)gdsc);
		return 0;
	}
	cap = nx_hc_rd(HC_CAP);
	ver = nx_hc_rd(HC_VER);
	hce = nx_hc_rd(HC_HCE);
	hcs = nx_hc_rd(HC_HCS);
	is_val = nx_hc_rd(HC_IS);
	ie_val = nx_hc_rd(HC_IE);
	lo = nx_hc_rd(HC_UTRLBA);
	hi = nx_hc_rd(HC_UTRLBAU);
	rsr = nx_hc_rd(HC_UTRLRSR);
	db = nx_hc_rd(HC_UTRLDBR);
	tmdb = nx_hc_rd(HC_UTMRLDBR);
	print("ufs: nx789j: gdsc %x cap %x ver %x hce %x hcs %x is %x ie %x list %x:%x rsr %x db %x tmdb %x dma %x\n",
	    (uint64_t)gdsc, (uint64_t)cap, (uint64_t)ver, (uint64_t)hce, (uint64_t)hcs,
	    (uint64_t)is_val, (uint64_t)ie_val, (uint64_t)hi, (uint64_t)lo,
	    (uint64_t)rsr, (uint64_t)db, (uint64_t)tmdb, dma_pa);

	if ((dma_pa & 4095ULL) != 0 ||
	    (!(cap & 0x01000000U) && dma_pa + kDmaBytes > 0x100000000ULL)) {
		print("ufs: nx789j: DMA buffer %x unusable for CAP %x\n", dma_pa, (uint64_t)cap);
		return 0;
	}
	if ((hce & 1U) == 0 || (hcs & 0x09U) != 0x09U || ((rsr & 1U) && (hcs & 0x0fU) != 0x0fU) ||
	    db != 0 || tmdb != 0 || (is_val & NX_UFS_FATAL_STATUS) != 0) {
		print("ufs: nx789j: controller not ready for clean takeover\n");
		return 0;
	}
	if (!nx_ufshc_saved && (((uint64_t)hi << 32) | lo) != dma_pa) {
		nx_fw_utrlba = lo;
		nx_fw_utrlbau = hi;
		nx_fw_utrlrsr = rsr & 1U;
		nx_ufshc_saved = 1;
	}
	memset(nx_ufs_dma, 0, sizeof(nx_ufs_dma));
	flush_dcache(dma_pa, dma_pa + sizeof(nx_ufs_dma));

	nx_hc_wr(HC_IE, 0);
	nx_hc_wr(HC_UTRLRSR, 0);
	if (!nx_hc_wait_reg(HC_UTRLRSR, 1U, 0, 100000)) {
		print("ufs: nx789j: request list did not stop\n");
		return 0;
	}
	nx_ufshc_active = 1;

	nx_smmu_plan(NX_UFS_STREAM_ID, dma_pa, kDmaBytes, &plan);
	if (plan.error != NULL) {
		print("ufs: nx789j: SMMU plan failed: %s (slot %d smr %x s2cr %x idr0 %x idr1 %x idr2 %x)\n",
		    plan.error, (uint64_t)plan.slot, (uint64_t)plan.smr, (uint64_t)plan.s2cr,
		    (uint64_t)nx_smmu_rd(0x20U), (uint64_t)nx_smmu_rd(0x24U), (uint64_t)nx_smmu_rd(0x28U));
		nx_ufshc_restore("smmu plan failed");
		return 0;
	}
	smmu_err = nx_smmu_configure(&plan, NX_UFS_STREAM_ID);
	print("ufs: nx789j: SMMU sid 0x60 slot %d bank %d reuse %d smr %x s2cr %x cbar %x cba2r %x\n",
	    (uint64_t)plan.slot, (uint64_t)plan.bank, (uint64_t)plan.reuse,
	    (uint64_t)nx_smmu_rd(0x800U + 4U * plan.slot),
	    (uint64_t)nx_smmu_rd(0xc00U + 4U * plan.slot),
	    (uint64_t)nx_smmu_rd(0x1000U + 4U * plan.bank),
	    (uint64_t)nx_smmu_rd(0x1800U + 4U * plan.bank));
	if (smmu_err != NULL) {
		print("ufs: nx789j: SMMU configure failed: %s\n", smmu_err);
		nx_ufshc_restore("smmu configure failed");
		return 0;
	}
	{
		uint32_t tlb_status = 0;

		if (!nx_smmu_sync(&tlb_status)) {
			print("ufs: nx789j: SMMU TLB sync timeout (sTLBGSTATUS %x)\n", (uint64_t)tlb_status);
			nx_ufshc_restore("smmu tlb sync timeout");
			return 0;
		}
	}

	if (!nx_ufs_wake_link()) {
		nx_ufshc_restore("link wake failed");
		return 0;
	}
	{
		uint32_t iacr_before = nx_hc_rd(HC_UTRIACR);
		uint32_t iacr_after;

		nx_hc_wr(HC_UTRIACR, 0U);
		iacr_after = nx_hc_rd(HC_UTRIACR);
		print("ufs: nx789j: iacr %x->%x\n", (uint64_t)iacr_before, (uint64_t)iacr_after);
		if ((iacr_after & 0x80000000U) != 0U) {
			print("ufs: nx789j: interrupt aggregation disable failed (iacr %x)\n", (uint64_t)iacr_after);
			nx_ufshc_restore("iacr disable failed");
			return 0;
		}
	}

	nx_hc_wr(HC_UTRLBA, (uint32_t)dma_pa);
	nx_hc_wr(HC_UTRLBAU, (uint32_t)(dma_pa >> 32));
	if (nx_hc_rd(HC_UTRLBA) != (uint32_t)dma_pa || nx_hc_rd(HC_UTRLBAU) != (uint32_t)(dma_pa >> 32)) {
		print("ufs: nx789j: UTRLBA readback mismatch\n");
		nx_ufshc_restore("utrlba mismatch");
		return 0;
	}
	nx_hc_wr(HC_IS, nx_hc_rd(HC_IS));
	nx_hc_wr(HC_UTRLRSR, 1U);
	if (!nx_hc_wait_reg(HC_UTRLRSR, 1U, 1U, 100000) || !nx_hc_wait_reg(HC_HCS, 3U, 3U, 100000)) {
		print("ufs: nx789j: request list not ready (hcs %x)\n", (uint64_t)nx_hc_rd(HC_HCS));
		nx_ufshc_restore("utrl not ready");
		return 0;
	}

	if (nx_ufshc_nop() != 0) {
		inval_dcache(dma_pa, dma_pa + 64U);
		print("ufs: nx789j: NOP OUT failed (ocs %x proto %d db %x is %x hcs %x dma_ocs %x)\n",
		    (uint64_t)nx_ufshc_last_ocs, (uint64_t)nx_ufshc_last_proto,
		    (uint64_t)nx_hc_rd(HC_UTRLDBR), (uint64_t)nx_hc_rd(HC_IS),
		    (uint64_t)nx_hc_rd(HC_HCS), (uint64_t)(*(volatile uint32_t *)(nx_ufs_dma + 8U) & 0xffU));
		nx_ufshc_restore("nop failed");
		return 0;
	}
	if (nx_ufshc_query_read(0x03U, 0x02U, &power) != 0) {
		print("ufs: nx789j: bCurrentPowerMode query failed (ocs %x proto %d)\n",
		    (uint64_t)nx_ufshc_last_ocs, (uint64_t)nx_ufshc_last_proto);
		nx_ufshc_restore("power query failed");
		return 0;
	}
	print("ufs: nx789j: NOP OUT ok, bCurrentPowerMode=%x\n", (uint64_t)power);
	if ((power & 0xffU) != 0x11U) {
		static const uint8_t ssu[6] = { 0x1bU, 0, 0, 0, 0x10U, 0 };
		uint32_t scsi = 0;

		if (nx_ufshc_scsi(0xd0U, ssu, 6U, 0, 500000ULL, &scsi) != 0) {
			print("ufs: nx789j: START STOP UNIT wake failed (ocs %x scsi %x)\n",
			    (uint64_t)nx_ufshc_last_ocs, (uint64_t)scsi);
			nx_ufshc_restore("wake failed");
			return 0;
		}
		nx_delay_us(50000);
	}
	for (unsigned attempt = 0; attempt < 20U; attempt++) {
		static const uint8_t tur[6] = { 0, 0, 0, 0, 0, 0 };
		uint32_t scsi = 0;

		if (nx_ufshc_scsi(0, tur, 6U, 0, 200000ULL, &scsi) == 0) {
			nx_ufshc_ready = 1;
			break;
		}
		if (nx_ufshc_poisoned) {
			break;
		}
		nx_delay_us(10000);
	}
	if (!nx_ufshc_ready) {
		print("ufs: nx789j: LUN 0 not ready after 20 attempts (ocs %x scsi %x)\n",
		    (uint64_t)nx_ufshc_last_ocs, (uint64_t)nx_ufshc_last_scsi);
		nx_ufshc_restore("lun0 not ready");
		return 0;
	}

	/* Read LUN 0 primary GPT (4096 B blocks: header at LBA 1, entries at LBA 2..33) */
	if (!nx_ufshc_read4k(0, 1ULL, 1U, ufs_buffer)) {
		print("ufs: nx789j: GPT header read failed\n");
		nx_ufshc_restore("gpt hdr read failed");
		return 0;
	}
	if (nx_le32(ufs_buffer) != 0x20494645U || nx_le32(ufs_buffer + 4) != 0x54524150U ||
	    nx_le32(ufs_buffer + 84) != 128U) {
		print("ufs: nx789j: invalid GPT signature/entry size\n");
		nx_ufshc_restore("gpt bad sig");
		return 0;
	}
	hdr_bytes = nx_le32(ufs_buffer + 12);
	if (nx_le32(ufs_buffer + 8) != 0x00010000U || hdr_bytes < 92U || hdr_bytes > 4096U ||
	    nx_le32(ufs_buffer + 20) != 0 || nx_le64(ufs_buffer + 24) != 1ULL ||
	    nx_gpt_crc32(ufs_buffer, hdr_bytes, 1) != nx_le32(ufs_buffer + 16)) {
		print("ufs: nx789j: GPT header CRC/revision check failed\n");
		nx_ufshc_restore("gpt hdr crc");
		return 0;
	}
	backup_lba = nx_le64(ufs_buffer + 32);
	first_usable = nx_le64(ufs_buffer + 40);
	last_usable = nx_le64(ufs_buffer + 48);
	entries_lba = nx_le64(ufs_buffer + 72);
	entry_count = nx_le32(ufs_buffer + 80);
	entries_crc = nx_le32(ufs_buffer + 88);
	if (entries_lba < 2ULL || entries_lba > 64ULL || entry_count == 0 || entry_count > 1024U) {
		print("ufs: nx789j: unsupported GPT geometry (elba %x count %d)\n", entries_lba, (uint64_t)entry_count);
		nx_ufshc_restore("gpt geom");
		return 0;
	}
	entry_blocks = (entry_count * 128U + 4095U) / 4096U;
	if (entry_blocks > kDataMax / 4096U || first_usable < entries_lba + entry_blocks ||
	    last_usable < first_usable || backup_lba <= last_usable || backup_lba > 0xffffffffULL) {
		print("ufs: nx789j: invalid GPT usable range\n");
		nx_ufshc_restore("gpt range");
		return 0;
	}
	if (!nx_ufshc_read4k(0, entries_lba, entry_blocks, ufs_buffer)) {
		print("ufs: nx789j: GPT entries read failed\n");
		nx_ufshc_restore("gpt entries read");
		return 0;
	}
	if (nx_gpt_crc32(ufs_buffer, (size_t)entry_count * 128U, 0) != entries_crc) {
		print("ufs: nx789j: GPT entries CRC mismatch\n");
		nx_ufshc_restore("gpt entries crc");
		return 0;
	}
	nx_ro_part_count = 0;
	nx_unixnu_gpt_count = 0;
	nx_unixnu_var_gpt_count = 0;
	nx_lun0_userdata_last = 0;
	nx_lun0_last_usable = 0;
	nx_lun0_gpt_used = 0;
	for (uint32_t i = 0; i < entry_count; i++) {
		const uint8_t *e = ufs_buffer + i * 128U;
		uint64_t ef, el;

		if (!nx_gpt_entry_used(e)) {
			continue;
		}
		ef = nx_le64(e + 32);
		el = nx_le64(e + 40);
		if (ef < first_usable || el < ef || el > last_usable) {
			print("ufs: nx789j: GPT entry %d out of bounds\n", (uint64_t)i);
			nx_ufshc_restore("gpt bounds");
			return 0;
		}
		if (nx_lun0_gpt_used < NX_MAX_LUN0_GPT_SPANS) {
			nx_lun0_gpt_first[nx_lun0_gpt_used] = ef;
			nx_lun0_gpt_last[nx_lun0_gpt_used] = el;
			nx_lun0_gpt_used++;
		}
		if (nx_gpt_name_eq(e + 56, "metadata")) {
			if (meta_found++) {
				nx_ufshc_restore("dup metadata");
				return 0;
			}
			meta_first = ef;
			meta_last = el;
		} else if (nx_gpt_name_eq(e + 56, "userdata")) {
			if (data_found++) {
				nx_ufshc_restore("dup userdata");
				return 0;
			}
			data_first = ef;
			data_last = el;
		} else if (nx_gpt_name_eq(e + 56, "persist") && nx_ro_part_count < NX_MAX_RO_PARTS) {
			struct nx_ro_part *rp = &nx_ro_parts[nx_ro_part_count];
			memset(rp, 0, sizeof(*rp));
			memcpy(rp->name, "persist", 8);
			rp->lun = 0;
			rp->start_lba = ef;
			rp->end_lba = el;
			rp->media.media_id = 10U + nx_ro_part_count;
			rp->media.present = 1U;
			rp->media.logical = 1U;
			rp->media.read_only = 1U;
			rp->media.block_size = 4096U;
			rp->media.io_align = 4096U;
			rp->media.last_block = el - ef;
			rp->bio.revision = 0x00010000ULL;
			rp->bio.media = &rp->media;
			rp->bio.read_blocks = nx_bio_read_blocks;
			nx_ro_part_count++;
		} else if (nx_gpt_name_eq(e + 56, "unixnu_var")) {
			/* Count EVERY LUN 0 GPT entry named "unixnu_var" even if NX_MAX_RO_PARTS is full. */
			nx_unixnu_var_gpt_count++;
			if (nx_ro_part_count < NX_MAX_RO_PARTS) {
				struct nx_ro_part *rp = &nx_ro_parts[nx_ro_part_count];
				memset(rp, 0, sizeof(*rp));
				memcpy(rp->name, "unixnu_var", 11);
				rp->lun = 0;
				rp->start_lba = ef;
				rp->end_lba = el;
				memcpy(&rp->type_guid, e + 0, sizeof(rp->type_guid));
				memcpy(&rp->unique_guid, e + 16, sizeof(rp->unique_guid));
				rp->media.media_id = 10U + nx_ro_part_count;
				rp->media.present = 1U;
				rp->media.logical = 1U;
				rp->media.read_only = 1U;
				rp->media.block_size = 4096U;
				rp->media.io_align = 4096U;
				rp->media.last_block = el - ef;
				rp->bio.revision = 0x00010000ULL;
				rp->bio.media = &rp->media;
				rp->bio.read_blocks = nx_bio_read_blocks;
				rp->bio.write_blocks = NULL;
				rp->bio.flush_blocks = NULL;
				nx_ro_part_count++;
			}
		} else if (nx_gpt_name_eq(e + 56, "unixnu")) {
			/* Count EVERY LUN 0 GPT entry named "unixnu" even if NX_MAX_RO_PARTS is full. */
			nx_unixnu_gpt_count++;
			if (nx_ro_part_count < NX_MAX_RO_PARTS) {
				struct nx_ro_part *rp = &nx_ro_parts[nx_ro_part_count];
				memset(rp, 0, sizeof(*rp));
				memcpy(rp->name, "unixnu", 7);
				rp->lun = 0;
				rp->start_lba = ef;
				rp->end_lba = el;
				memcpy(&rp->type_guid, e + 0, sizeof(rp->type_guid));
				memcpy(&rp->unique_guid, e + 16, sizeof(rp->unique_guid));
				rp->media.media_id = 10U + nx_ro_part_count;
				rp->media.present = 1U;
				rp->media.logical = 1U;
				rp->media.read_only = 1U;
				rp->media.block_size = 4096U;
				rp->media.io_align = 4096U;
				rp->media.last_block = el - ef;
				rp->bio.revision = 0x00010000ULL;
				rp->bio.media = &rp->media;
				rp->bio.read_blocks = nx_bio_read_blocks;
				rp->bio.write_blocks = NULL;
				rp->bio.flush_blocks = NULL;
				nx_ro_part_count++;
			}
		}
	}
	if (meta_found != 1 || data_found != 1) {
		print("ufs: nx789j: missing metadata (%d) or userdata (%d) in LUN0 GPT\n",
		    (uint64_t)meta_found, (uint64_t)data_found);
		nx_ufshc_restore("missing parts");
		return 0;
	}
	nx_lun0_userdata_last = data_last;
	nx_lun0_last_usable = last_usable;
	/* Expose strictly read-only whole LUN 0 ("unit0") for kernel native UFSHCI GPT verification. */
	memset(&nx_lun0_media, 0, sizeof(nx_lun0_media));
	nx_lun0_media.media_id = 100U;
	nx_lun0_media.present = 1U;
	nx_lun0_media.logical = 0U;
	nx_lun0_media.read_only = 1U;
	nx_lun0_media.block_size = 4096U;
	nx_lun0_media.io_align = 4096U;
	nx_lun0_media.last_block = backup_lba;
	memset(&nx_lun0_bio, 0, sizeof(nx_lun0_bio));
	nx_lun0_bio.revision = 0x00010000ULL;
	nx_lun0_bio.media = &nx_lun0_media;
	nx_lun0_bio.read_blocks = nx_bio_read_blocks;
	nx_lun0_bio.write_blocks = NULL;
	nx_lun0_bio.flush_blocks = NULL;
	nx_lun0_ready = 1;
	/* Also expose read-only firmware partitions on LUN 4 (modem_a/b, bluetooth_a/b, dsp_a/b) */
	{
		static const char *const want_lun4[] = {
			"modem_b", "modem_a", "bluetooth_b", "bluetooth_a", "dsp_b", "dsp_a"
		};
		static const uint8_t tur[6] = { 0, 0, 0, 0, 0, 0 };
		int lun4_ok = 0;

		for (unsigned attempt = 0; attempt < 8U; attempt++) {
			uint32_t scsi = 0;
			if (nx_ufshc_scsi(4U, tur, 6U, 0, 200000ULL, &scsi) == 0) {
				lun4_ok = 1;
				break;
			}
			nx_delay_us(5000);
		}
		if (lun4_ok && nx_ufshc_read4k(4U, 1ULL, 1U, ufs_buffer) &&
		    nx_le32(ufs_buffer) == 0x20494645U && nx_le32(ufs_buffer + 4) == 0x54524150U &&
		    nx_le32(ufs_buffer + 84) == 128U) {
			uint64_t l4_bak = nx_le64(ufs_buffer + 32);
			uint64_t l4_first = nx_le64(ufs_buffer + 40);
			uint64_t l4_last = nx_le64(ufs_buffer + 48);
			uint64_t l4_elba = nx_le64(ufs_buffer + 72);
			uint32_t l4_ecnt = nx_le32(ufs_buffer + 80);
			uint32_t l4_ecrc = nx_le32(ufs_buffer + 88);
			uint32_t l4_eblk = (l4_ecnt * 128U + 4095U) / 4096U;

			if (l4_elba >= 2ULL && l4_ecnt > 0 && l4_ecnt <= 256U && l4_eblk <= kDataMax / 4096U &&
			    nx_ufshc_read4k(4U, l4_elba, l4_eblk, ufs_buffer) &&
			    nx_gpt_crc32(ufs_buffer, (size_t)l4_ecnt * 128U, 0) == l4_ecrc) {
				if (l4_bak > 1ULL && l4_bak <= 0xffffffffULL) {
					memset(&nx_lun4_media, 0, sizeof(nx_lun4_media));
					nx_lun4_media.media_id = 104U;
					nx_lun4_media.present = 1U;
					nx_lun4_media.logical = 0U;
					nx_lun4_media.read_only = 1U;
					nx_lun4_media.block_size = 4096U;
					nx_lun4_media.io_align = 4096U;
					nx_lun4_media.last_block = l4_bak;
					memset(&nx_lun4_bio, 0, sizeof(nx_lun4_bio));
					nx_lun4_bio.revision = 0x00010000ULL;
					nx_lun4_bio.media = &nx_lun4_media;
					nx_lun4_bio.read_blocks = nx_bio_read_blocks;
					nx_lun4_bio.write_blocks = NULL;
					nx_lun4_bio.flush_blocks = NULL;
					nx_lun4_ready = 1;
				}
				for (unsigned w = 0; w < sizeof(want_lun4) / sizeof(want_lun4[0]); w++) {
					for (uint32_t i = 0; i < l4_ecnt && nx_ro_part_count < NX_MAX_RO_PARTS; i++) {
						const uint8_t *e = ufs_buffer + i * 128U;
						uint64_t ef, el;

						if (!nx_gpt_entry_used(e) || !nx_gpt_name_eq(e + 56, want_lun4[w])) {
							continue;
						}
						ef = nx_le64(e + 32);
						el = nx_le64(e + 40);
						if (ef < l4_first || el < ef || el > l4_last) {
							break;
						}
						struct nx_ro_part *rp = &nx_ro_parts[nx_ro_part_count];
						unsigned k = 0;
						memset(rp, 0, sizeof(*rp));
						while (want_lun4[w][k] != 0 && k + 1 < sizeof(rp->name)) {
							rp->name[k] = want_lun4[w][k];
							k++;
						}
						rp->lun = 4U;
						rp->start_lba = ef;
						rp->end_lba = el;
						memcpy(&rp->type_guid, e + 0, sizeof(rp->type_guid));
						memcpy(&rp->unique_guid, e + 16, sizeof(rp->unique_guid));
						rp->media.media_id = 10U + nx_ro_part_count;
						rp->media.present = 1U;
						rp->media.logical = 1U;
						rp->media.read_only = 1U;
						rp->media.block_size = 4096U;
						rp->media.io_align = 4096U;
						rp->media.last_block = el - ef;
						rp->bio.revision = 0x00010000ULL;
						rp->bio.media = &rp->media;
						rp->bio.read_blocks = nx_bio_read_blocks;
						print("ufs: nx789j: ro part %s on LUN4 @%x (%d blocks)\n",
						    rp->name, ef, rp->media.last_block + 1ULL);
						nx_ro_part_count++;
						break;
					}
				}
			}
		}
	}
	/* Also expose strictly read-only whole LUN 5 ("unit5") for kernel bb_efs GPT snapshot */
	{
		static const uint8_t tur[6] = { 0, 0, 0, 0, 0, 0 };
		int lun5_ok = 0;

		for (unsigned attempt = 0; attempt < 8U; attempt++) {
			uint32_t scsi = 0;
			if (nx_ufshc_scsi(5U, tur, 6U, 0, 200000ULL, &scsi) == 0) {
				lun5_ok = 1;
				break;
			}
			nx_delay_us(5000);
		}
		if (lun5_ok && nx_ufshc_read4k(5U, 1ULL, 1U, ufs_buffer) &&
		    nx_le32(ufs_buffer) == 0x20494645U && nx_le32(ufs_buffer + 4) == 0x54524150U &&
		    nx_le32(ufs_buffer + 84) == 128U) {
			uint32_t l5_hb = nx_le32(ufs_buffer + 12);
			uint64_t l5_bak = nx_le64(ufs_buffer + 32);

			if (nx_le32(ufs_buffer + 8) == 0x00010000U && l5_hb >= 92U && l5_hb <= 4096U &&
			    nx_le64(ufs_buffer + 24) == 1ULL &&
			    nx_gpt_crc32(ufs_buffer, l5_hb, 1) == nx_le32(ufs_buffer + 16) &&
			    l5_bak > 1ULL && l5_bak < 262144ULL) {
				memset(&nx_lun5_media, 0, sizeof(nx_lun5_media));
				nx_lun5_media.media_id = 5U;
				nx_lun5_media.present = 1U;
				nx_lun5_media.logical = 0U;
				nx_lun5_media.read_only = 1U;
				nx_lun5_media.block_size = 4096U;
				nx_lun5_media.io_align = 4096U;
				nx_lun5_media.last_block = l5_bak;
				memset(&nx_lun5_bio, 0, sizeof(nx_lun5_bio));
				nx_lun5_bio.revision = 0x00010000ULL;
				nx_lun5_bio.media = &nx_lun5_media;
				nx_lun5_bio.read_blocks = nx_bio_read_blocks;
				nx_lun5_bio.write_blocks = NULL;
				nx_lun5_bio.flush_blocks = NULL;
				nx_lun5_ready = 1;
				print("ufs: nx789j: ro unit5 (LUN5) ready (%d blocks, writes permanently disabled)\n",
				    nx_lun5_media.last_block + 1ULL);
			}
		}
	}
	memset(&nx_meta_media, 0, sizeof(nx_meta_media));
	nx_meta_media.media_id = 1U;
	nx_meta_media.present = 1U;
	nx_meta_media.logical = 1U;
	nx_meta_media.read_only = 1U;
	nx_meta_media.block_size = 4096U;
	nx_meta_media.io_align = 4096U;
	nx_meta_media.last_block = meta_last - meta_first;
	nx_meta_start_lba = meta_first;
	memset(&nx_meta_bio, 0, sizeof(nx_meta_bio));
	nx_meta_bio.revision = 0x00010000ULL;
	nx_meta_bio.media = &nx_meta_media;
	nx_meta_bio.read_blocks = nx_bio_read_blocks;
	nx_meta_bio.write_blocks = NULL;
	nx_meta_bio.flush_blocks = NULL;

	memset(&nx_data_media, 0, sizeof(nx_data_media));
	nx_data_media.media_id = 2U;
	nx_data_media.present = 1U;
	nx_data_media.logical = 1U;
	nx_data_media.read_only = 1U;
	nx_data_media.block_size = 4096U;
	nx_data_media.io_align = 4096U;
	nx_data_media.last_block = data_last - data_first;
	nx_data_start_lba = data_first;
	memset(&nx_data_bio, 0, sizeof(nx_data_bio));
	nx_data_bio.revision = 0x00010000ULL;
	nx_data_bio.media = &nx_data_media;
	nx_data_bio.read_blocks = nx_bio_read_blocks;
	nx_data_bio.write_blocks = NULL;
	nx_data_bio.flush_blocks = NULL;

	nx_ufshc_parts_ready = 1;
	print("ufs: nx789j: native ro UFSHC ready: metadata @%x (%d blocks), userdata @%x (%d blocks)\n",
	    meta_first, nx_meta_media.last_block + 1ULL, data_first, nx_data_media.last_block + 1ULL);
	return 1;
}

static efi_block_io *
nx_ufshc_partition_named(const char *want)
{
	if (PLAT != &platform_nx789j || !nx_ufshc_parts_ready) {
		return NULL;
	}
	if (str_eq(want, "metadata")) {
		return &nx_meta_bio;
	}
	if (str_eq(want, "userdata")) {
		return &nx_data_bio;
	}
	for (uint32_t k = 0; k < nx_ro_part_count; k++) {
		if (str_eq(want, nx_ro_parts[k].name)) {
			return &nx_ro_parts[k].bio;
		}
	}
	return NULL;
}

static efi_block_io *
partition_named(const char *want)
{
	static const efi_guid part_guid = EFI_PARTITION_INFO_GUID;
	static const efi_guid blk_guid = EFI_BLOCK_IO_GUID;
	efi_handle *handles;
	uint64_t count;

	if (EFI_ERROR(BS->locate_handle_buffer(ByProtocol, &part_guid, NULL, &count, &handles))) {
		return nx_ufshc_partition_named(want);
	}
	for (uint64_t i = 0; i < count; i++) {
		efi_partition_info *info;
		efi_block_io *bio;
		char name[40];
		unsigned k = 0;

		if (EFI_ERROR(BS->handle_protocol(handles[i], &part_guid, (void **)&info)) || info->type != 2 ||
		    EFI_ERROR(BS->handle_protocol(handles[i], &blk_guid, (void **)&bio))) {
			continue;
		}
		ufs_name(info, name, sizeof(name));
		while (want[k] != 0 && name[k] == want[k]) {
			k++;
		}
		if (want[k] == 0 && name[k] == 0) {
			return bio;
		}
	}
	return nx_ufshc_partition_named(want);
}

/* The extents of system_gsi from one lp_metadata found at `at` in buffer `p` (geometry first); 0 = none. */
static int
dsu_parse(const uint8_t *p, uint64_t room, uint64_t userdata_sectors)
{
	const uint8_t *h = p + 4096;
	uint32_t header_size, tables_size, po, pn, ps, eo, en, es;
	const uint8_t *t;

	if (room < 4096 + 256 || *(const uint32_t *)h != LP_HEADER_MAGIC) {
		return 0;
	}
	header_size = *(const uint32_t *)(h + 8);
	tables_size = *(const uint32_t *)(h + 44);
	if (header_size < 128 || header_size > 256 || tables_size > room - 4096 - header_size) {
		return 0;
	}
	t = h + header_size;
	po = *(const uint32_t *)(h + 80), pn = *(const uint32_t *)(h + 84), ps = *(const uint32_t *)(h + 88);
	eo = *(const uint32_t *)(h + 92), en = *(const uint32_t *)(h + 96), es = *(const uint32_t *)(h + 100);
	if (ps < 52 || es < 24 || (uint64_t)po + (uint64_t)pn * ps > tables_size || (uint64_t)eo + (uint64_t)en * es > tables_size) {
		return 0;
	}
	for (uint32_t i = 0; i < pn; i++) {
		const uint8_t *e = t + po + (uint64_t)i * ps;
		static const char want[] = "system_gsi";
		uint32_t first, n;
		uint64_t bytes = 0;
		unsigned k = 0;

		while (k < sizeof(want) && e[k] == (uint8_t)want[k]) {
			k++;
		}
		if (k != sizeof(want)) {
			continue;
		}
		first = *(const uint32_t *)(e + 40);
		n = *(const uint32_t *)(e + 44);
		if (n == 0 || n > DSU_MAX_EXTENTS || (uint64_t)first + n > en) {
			return 0;
		}
		for (uint32_t x = 0; x < n; x++) {
			const uint8_t *ex = t + eo + (uint64_t)(first + x) * es;
			uint64_t count = *(const uint64_t *)ex, sector = *(const uint64_t *)(ex + 12);

			if (*(const uint32_t *)(ex + 8) != 0 /* linear */ || sector + count > userdata_sectors) {
				return 0;
			}
			dsu_extent[x].sector = sector;
			dsu_extent[x].count = count;
			bytes += count * 512;
		}
		dsu_extents = n;
		dsu_bytes = bytes;
		return 1;
	}
	return 0;
}

static int dsu_is_unixnu;
static int dsu_prefer_unixnu;

static int
dsu_try_unixnu(efi_block_io **userdata_out)
{
	if (PLAT == &platform_nx789j) {
		efi_block_io *ux = partition_named("unixnu");

		if (ux != NULL && ux->media != NULL) {
			uint64_t ubs = ux->media->block_size;

			if (ubs >= 40 && ubs <= sizeof(ufs_buffer) &&
			    !EFI_ERROR(ux->read_blocks(ux, ux->media->media_id, 0, ubs, ufs_buffer)) &&
			    *(const uint32_t *)(ufs_buffer + 32) == 0x4253584eu) {
				uint64_t total = (ux->media->last_block + 1) * ubs;
				uint64_t cap = 14ULL << 30; /* Strictly [0, 14 GiB) read-only system image; [14, 19.5 GiB) is HFSX /dev/ufs_var */

				if (total > cap) {
					total = cap;
				}
				total -= total % 512;
				if (total > 0) {
					dsu_extent[0].sector = 0;
					dsu_extent[0].count = total / 512;
					dsu_extents = 1;
					dsu_bytes = total;
					dsu_is_unixnu = 1;
					*userdata_out = ux;
					print("dsu: nx789j read-only unixnu partition (%d bytes, NXSB)\n", total);
					return 1;
				}
			}
		}
	}
	return 0;
}

/* Find system_gsi's extents; 1 if there is exactly one plausible copy of the metadata (older ones a rename left are ignored when they agree). */
static int
dsu_find(efi_block_io **userdata_out)
{
	efi_block_io *meta, *data;
	uint64_t bs, meta_bytes, chunk = sizeof(ufs_buffer), found = 0;
	uint64_t first_bytes = 0, first_extents = 0, first_sector = 0;

	dsu_is_unixnu = 0;
	if (dsu_prefer_unixnu && dsu_try_unixnu(userdata_out)) {
		return 1;
	}
	meta = partition_named("metadata");
	data = partition_named("userdata");

	if (meta == NULL || data == NULL) {
		print("dsu: no %s partition\n", meta == NULL ? "metadata" : "userdata");
	} else {
		bs = meta->media->block_size;
		meta_bytes = (meta->media->last_block + 1) * bs;
		for (uint64_t at = 0; at < meta_bytes; at += chunk - 64 * 1024) {
			uint64_t n = meta_bytes - at < chunk ? meta_bytes - at : chunk;

			n -= n % bs;
			if (EFI_ERROR(meta->read_blocks(meta, meta->media->media_id, at / bs, n, ufs_buffer))) {
				print("dsu: metadata read failed at %x\n", at);
				found = 0;
				break;
			}
			/* only blocks in the first part of the window start a copy: the last 64 KB are read again next time */
			for (uint64_t b = 0; b + 4096 <= n && (b < chunk - 64 * 1024 || at + n == meta_bytes); b += 4096) {
				if (*(const uint32_t *)(ufs_buffer + b) != LP_GEOMETRY_MAGIC ||
				    !dsu_parse(ufs_buffer + b, n - b, (data->media->last_block + 1) * data->media->block_size / 512)) {
					continue;
				}
				print("dsu: lp_metadata at %x of metadata: system_gsi %d bytes in %d extents, the first at sector %x\n",
				    at + b, dsu_bytes, (uint64_t)dsu_extents, dsu_extent[0].sector);
				if (found++ == 0) {
					first_bytes = dsu_bytes, first_extents = dsu_extents, first_sector = dsu_extent[0].sector;
				} else if (dsu_bytes != first_bytes || dsu_extents != first_extents || dsu_extent[0].sector != first_sector) {
					print("dsu: two different copies of the metadata: not choosing\n");
					return 0;
				}
			}
		}
		if (found > 0) {
			*userdata_out = data;
			return 1;
		}
		print("dsu: no lp_metadata with a system_gsi in the metadata partition\n");
	}

	return dsu_try_unixnu(userdata_out);
}

/* `n` bytes of the DSU image from byte `offset` (both whole blocks), through its extents */
static efi_status
dsu_read(efi_block_io *data, uint64_t offset, uint64_t n, uint8_t *dest)
{
	uint64_t bs = data->media->block_size, image_at = 0;

	if (offset + n > dsu_bytes || offset % bs || n % bs) {
		return 0x8000000000000002ULL;   /* EFI_INVALID_PARAMETER */
	}
	for (unsigned x = 0; x < dsu_extents && n > 0; x++) {
		uint64_t len = dsu_extent[x].count * 512;

		while (n > 0 && offset < image_at + len) {
			uint64_t at = dsu_extent[x].sector * 512 + (offset - image_at), piece = image_at + len - offset;
			efi_status st;

			if (piece > n) {
				piece = n;
			}
			if (at % bs) {
				return 0x8000000000000002ULL;
			}
			st = data->read_blocks(data, data->media->media_id, at / bs, piece, dest);
			if (EFI_ERROR(st)) {
				return st;
			}
			dest += piece;
			offset += piece;
			n -= piece;
		}
		image_at += len;
	}
	return n == 0 ? 0 : 0x8000000000000002ULL;
}

static void
block_start(void)
{
	static const efi_guid part_guid = EFI_PARTITION_INFO_GUID;
	static const efi_guid blk_guid = EFI_BLOCK_IO_GUID;
	efi_handle *handles;
	uint64_t count;

	static const efi_guid dp_guid = EFI_DEVICE_PATH_GUID;
	static struct {
		efi_block_io *bio;
		const efi_device_path *path;
		uint64_t path_bytes;
		uint8_t lun;
	} units[BLOCK_MAX_UNITS];
	uint64_t nunits = 0;

	memset(&block_shared, 0, sizeof(block_shared));
	memset(block_part_tguid, 0, sizeof(block_part_tguid));
	memset(block_part_uguid, 0, sizeof(block_part_uguid));
	memset(block_part_has_guid, 0, sizeof(block_part_has_guid));
	block_tables();
	/* the logical units: the block devices that are not partitions of another */
	if (!EFI_ERROR(BS->locate_handle_buffer(ByProtocol, &blk_guid, NULL, &count, &handles))) {
		for (uint64_t i = 0; i < count && nunits < BLOCK_MAX_UNITS; i++) {
			efi_block_io *bio;
			efi_device_path *dp;

			if (EFI_ERROR(BS->handle_protocol(handles[i], &blk_guid, (void **)&bio)) || bio->media->logical ||
			    bio->media->block_size == 0 || bio->media->block_size > BLOCK_BUFFER_SIZE ||
			    EFI_ERROR(BS->handle_protocol(handles[i], &dp_guid, (void **)&dp))) {
				continue;
			}
			units[nunits].bio = bio;
			units[nunits].path = dp;
			units[nunits].path_bytes = device_path_bytes(dp);
			units[nunits].lun = device_path_print(nunits, dp);
			nunits++;
		}
	}
	if (EFI_ERROR(BS->locate_handle_buffer(ByProtocol, &part_guid, NULL, &count, &handles))) {
		if (PLAT == &platform_nx789j && nx_ufshc_init()) {
			count = 0;
			handles = NULL;
		} else {
			print("ufs: no partition information: the block service is off\n");
			return;
		}
	}
	for (uint64_t i = 0; i < count && block_shared.parts + nunits < BLOCK_MAX_PARTS; i++) {
		struct loader_block_part *bp = &block_shared.part[block_shared.parts];
		efi_partition_info *info;
		efi_block_io *bio;
		efi_device_path *dp;

		if (EFI_ERROR(BS->handle_protocol(handles[i], &part_guid, (void **)&info)) || info->type != 2 ||
		    EFI_ERROR(BS->handle_protocol(handles[i], &blk_guid, (void **)&bio)) ||
		    bio->media->block_size == 0 || bio->media->block_size > BLOCK_BUFFER_SIZE) {
			continue;
		}
		ufs_name(info, bp->name, sizeof(bp->name));
		bp->block_size = bio->media->block_size;
		bp->blocks = bio->media->last_block + 1;
		bp->start_lba = info->start_lba;
		bp->unit = 0xffff;
		bp->lun = 0xff;
		/* its unit: the one whose device path its own begins with */
		if (!EFI_ERROR(BS->handle_protocol(handles[i], &dp_guid, (void **)&dp))) {
			uint64_t bytes = device_path_bytes(dp);

			for (uint64_t u = 0; u < nunits; u++) {
				if (units[u].path_bytes < bytes &&
				    memcmp(units[u].path, dp, units[u].path_bytes) == 0) {
					bp->unit = (uint16_t)u;
					bp->lun = units[u].lun;
				}
			}
		}
		block_part_tguid[block_shared.parts] = info->type_guid;
		block_part_uguid[block_shared.parts] = info->unique_guid;
		block_part_has_guid[block_shared.parts] = 1u;
		if (block_write_requested && block_is_darwin(info, bio, bp) &&
		    bb_efs_gate_check(bp->lun, bp->unit, bp->name, (const uint8_t *)&info->type_guid,
		        bp->start_lba, BLOCK_WRITE_FIRST, 1, BLOCK_OP_WRITE, "block_start_darwin") == 0) {
			block_write_part = (int)block_shared.parts;
			block_write_first_lba = BLOCK_WRITE_FIRST;
			block_write_end_lba = bp->blocks;
		}
		block_bios[block_shared.parts++] = bio;
		if (block_probe_requested && bp->name[0] == 'd' && bp->name[1] == 'a' && bp->name[2] == 'r' &&
		    bp->name[3] == 'w' && bp->name[4] == 'i' && bp->name[5] == 'n' && bp->name[6] == 0) {
			block_io2_probe(handles[i], bio);
		}
	}
	for (uint64_t u = 0; u < nunits; u++) {
		struct loader_block_part *bp = &block_shared.part[block_shared.parts];
		char *n = bp->name;

		n[0] = 'u', n[1] = 'n', n[2] = 'i', n[3] = 't';
		n[4] = (char)('0' + u / 10 % 10), n[5] = (char)('0' + u % 10), n[6] = 0;
		if (u < 10) {
			n[4] = n[5], n[5] = 0;
		}
		bp->block_size = units[u].bio->media->block_size;
		bp->blocks = units[u].bio->media->last_block + 1;
		bp->unit = (uint16_t)u;
		bp->lun = units[u].lun;
		bp->flags = BLOCK_PART_UNIT;
		block_bios[block_shared.parts++] = units[u].bio;
	}
	if (PLAT == &platform_nx789j && nx_ufshc_parts_ready && count == 0) {
		static const efi_guid nx_type = BLOCK_NX_UNIXNU_TYPE;
		uint32_t unixnu_count = 0, unixnu_var_count = 0;

		/* Pass 1: reset ALL partitions read-only and count every "unixnu"/"unixnu_var" entry. */
		nx_unixnu_bio = NULL;
		nx_write_part_first = 0;
		nx_write_part_last = 0;
		nx_write_abs_first = 0;
		nx_write_abs_end = 0;
		block_write_part = -1;
		block_write_first_lba = 0;
		block_write_end_lba = 0;
		for (uint32_t k = 0; k < nx_ro_part_count; k++) {
			nx_ro_parts[k].media.read_only = 1U;
			nx_ro_parts[k].bio.write_blocks = NULL;
			nx_ro_parts[k].bio.flush_blocks = NULL;
			if (str_eq(nx_ro_parts[k].name, "unixnu_var")) {
				unixnu_var_count++;
			} else if (str_eq(nx_ro_parts[k].name, "unixnu")) {
				unixnu_count++;
			}
		}
		if (block_write_requested && nx_unixnu_var_gpt_count > 1U) {
			print("ufs: nx789j: unixnu_var: writes REFUSED (duplicate unixnu_var: gpt=%d parts=%d)\n",
			    (uint64_t)nx_unixnu_var_gpt_count, (uint64_t)unixnu_var_count);
		} else if (block_write_requested && nx_unixnu_var_gpt_count == 0U &&
		    (nx_unixnu_gpt_count != 1U || unixnu_count != 1U)) {
			print("ufs: nx789j: unixnu: writes REFUSED (non-unique unixnu: gpt=%d parts=%d)\n",
			    (uint64_t)nx_unixnu_gpt_count, (uint64_t)unixnu_count);
		}

		/*
		 * Pass 2: publish partitions and arm writes ONLY for:
		 *   Priority 1: unique verified LUN 0 "unixnu_var" (strictly past userdata & before unixnu)
		 *   Priority 2 (when no unixnu_var exists): legacy unique LUN 0 "unixnu" [14, 32 GiB).
		 */
		for (uint32_t k = 0; k < nx_ro_part_count && block_shared.parts + 1 < BLOCK_MAX_PARTS; k++) {
			struct nx_ro_part *rp = &nx_ro_parts[k];
			struct loader_block_part *bp = &block_shared.part[block_shared.parts];
			unsigned m = 0;

			memset(bp, 0, sizeof(*bp));
			while (rp->name[m] != 0 && m + 1 < sizeof(bp->name)) {
				bp->name[m] = rp->name[m];
				m++;
			}
			bp->block_size = 4096U;
			bp->blocks = rp->media.last_block + 1ULL;
			bp->start_lba = rp->start_lba;
			bp->unit = (rp->lun < 8U) ? (uint16_t)rp->lun : 0xffffU;
			bp->lun = rp->lun;
			block_part_tguid[block_shared.parts] = rp->type_guid;
			block_part_uguid[block_shared.parts] = rp->unique_guid;
			block_part_has_guid[block_shared.parts] = 1u;

			if (block_write_requested && nx_unixnu_var_gpt_count == 1U && unixnu_var_count == 1U &&
			    str_eq(rp->name, "unixnu_var")) {
				const char *why = NULL;
				uint32_t self_hits = 0;
				int overlaps = 0;

				for (uint32_t j = 0; j < nx_lun0_gpt_used; j++) {
					if (nx_lun0_gpt_first[j] == rp->start_lba && nx_lun0_gpt_last[j] == rp->end_lba) {
						self_hits++;
					} else if (rp->start_lba <= nx_lun0_gpt_last[j] && nx_lun0_gpt_first[j] <= rp->end_lba) {
						overlaps = 1;
					}
				}
				if (bb_efs_gate_check(rp->lun, 0xffffu, rp->name, (const uint8_t *)&rp->type_guid,
				    rp->start_lba, 0, 1, BLOCK_OP_WRITE, "block_start_unixnu_var") != 0) {
					why = "refused by baseband EFS hardware safety gate";
				} else if (rp->lun != 0U) {
					why = "not on LUN 0";
				} else if (memcmp(&rp->type_guid, &nx_type, sizeof(nx_type)) != 0) {
					why = "type GUID mismatch";
				} else if (nx_lun0_userdata_last == 0ULL || rp->start_lba <= nx_lun0_userdata_last) {
					why = "not strictly past Android userdata";
				} else if (rp->start_lba < BLOCK_NX_DEDVAR_MIN_FIRST ||
				    nx_lun0_last_usable == 0ULL || rp->end_lba > nx_lun0_last_usable ||
				    rp->end_lba < rp->start_lba) {
					why = "outside LUN 0 GPT safe usable range";
				} else if (bp->block_size != 4096U || bp->blocks < BLOCK_NX_DEDVAR_MIN_BLOCKS ||
				    bp->blocks > BLOCK_NX_DEDVAR_MAX_BLOCKS) {
					why = "block size/count out of [4 GiB, 512 GiB]";
				} else if (self_hits != 1U || overlaps) {
					why = "GPT overlap or non-unique span on LUN 0";
				}
				if (why != NULL) {
					print("ufs: nx789j: unixnu_var: writes REFUSED (%s)\n", why);
				} else {
					rp->media.read_only = 0U;
					rp->bio.write_blocks = nx_bio_write_blocks;
					rp->bio.flush_blocks = nx_bio_flush_blocks;
					nx_unixnu_bio = &rp->bio;
					nx_write_part_first = rp->start_lba;
					nx_write_part_last = rp->end_lba;
					nx_write_abs_first = rp->start_lba;
					nx_write_abs_end = rp->end_lba + 1ULL;
					block_write_part = (int)block_shared.parts;
					block_write_first_lba = 0ULL;
					block_write_end_lba = bp->blocks;
					print("ufs: nx789j: unixnu_var (LUN0 LBA %d..%d, %d MiB): dedicated write window [0, %d) (unixnu RO)\n",
					    rp->start_lba, rp->end_lba, (bp->blocks * 4096ULL) >> 20, block_write_end_lba);
				}
			} else if (block_write_requested && nx_unixnu_var_gpt_count == 0U &&
			    nx_unixnu_gpt_count == 1U && unixnu_count == 1U &&
			    str_eq(rp->name, "unixnu")) {
				const char *why = NULL;
				uint32_t self_hits = 0;
				int overlaps = 0;

				for (uint32_t j = 0; j < nx_lun0_gpt_used; j++) {
					if (nx_lun0_gpt_first[j] == rp->start_lba && nx_lun0_gpt_last[j] == rp->end_lba) {
						self_hits++;
					} else if (rp->start_lba <= nx_lun0_gpt_last[j] && nx_lun0_gpt_first[j] <= rp->end_lba) {
						overlaps = 1;
					}
				}
				if (bb_efs_gate_check(rp->lun, 0xffffu, rp->name, (const uint8_t *)&rp->type_guid,
				    rp->start_lba, BLOCK_NX_WRITE_FIRST, 1, BLOCK_OP_WRITE, "block_start_unixnu") != 0) {
					why = "refused by baseband EFS hardware safety gate";
				} else if (rp->lun != 0U) {
					why = "not on LUN 0";
				} else if (memcmp(&rp->type_guid, &nx_type, sizeof(nx_type)) != 0) {
					why = "type GUID mismatch";
				} else if (nx_lun0_userdata_last == 0ULL || rp->start_lba <= nx_lun0_userdata_last) {
					why = "not strictly past Android userdata";
				} else if (rp->start_lba < BLOCK_NX_DEDVAR_MIN_FIRST ||
				    nx_lun0_last_usable == 0ULL || rp->end_lba > nx_lun0_last_usable ||
				    rp->end_lba < rp->start_lba) {
					why = "outside LUN 0 GPT safe usable range";
				} else if (bp->block_size != 4096U ||
				    bp->blocks < BLOCK_NX_WRITE_FIRST + BLOCK_NX_DEDVAR_MIN_BLOCKS ||
				    (bp->blocks - BLOCK_NX_WRITE_FIRST) > BLOCK_NX_DEDVAR_MAX_BLOCKS) {
					why = "block size/count out of [18 GiB, 526 GiB]";
				} else if (self_hits != 1U || overlaps) {
					why = "GPT overlap or non-unique span on LUN 0";
				}
				if (why != NULL) {
					print("ufs: nx789j: unixnu: writes REFUSED (%s)\n", why);
				} else {
					rp->media.read_only = 0U;
					rp->bio.write_blocks = nx_bio_write_blocks;
					rp->bio.flush_blocks = nx_bio_flush_blocks;
					nx_unixnu_bio = &rp->bio;
					nx_write_part_first = rp->start_lba;
					nx_write_part_last = rp->end_lba;
					nx_write_abs_first = rp->start_lba + BLOCK_NX_WRITE_FIRST;
					nx_write_abs_end = rp->end_lba + 1ULL;
					block_write_part = (int)block_shared.parts;
					block_write_first_lba = BLOCK_NX_WRITE_FIRST;
					block_write_end_lba = bp->blocks;
					print("ufs: nx789j: unixnu (LUN0 LBA %d..%d, %d MiB): safe write window [%d, %d) (abs [%d, %d))\n",
					    rp->start_lba, rp->end_lba, (bp->blocks * 4096ULL) >> 20,
					    block_write_first_lba, block_write_end_lba,
					    nx_write_abs_first, nx_write_abs_end);
				}
			}
			block_bios[block_shared.parts++] = &rp->bio;
		}
		if (nx_lun0_ready && block_shared.parts < BLOCK_MAX_PARTS) {
			struct loader_block_part *bp = &block_shared.part[block_shared.parts];

			memset(bp, 0, sizeof(*bp));
			bp->name[0] = 'u', bp->name[1] = 'n', bp->name[2] = 'i', bp->name[3] = 't', bp->name[4] = '0';
			bp->block_size = 4096U;
			bp->blocks = nx_lun0_media.last_block + 1ULL;
			bp->start_lba = 0ULL;
			bp->unit = 0U;
			bp->lun = 0U;
			bp->flags = BLOCK_PART_UNIT;
			block_bios[block_shared.parts++] = &nx_lun0_bio;
			nunits++;
		}
		if (nx_lun4_ready && block_shared.parts < BLOCK_MAX_PARTS) {
			struct loader_block_part *bp = &block_shared.part[block_shared.parts];

			memset(bp, 0, sizeof(*bp));
			bp->name[0] = 'u', bp->name[1] = 'n', bp->name[2] = 'i', bp->name[3] = 't', bp->name[4] = '4';
			bp->block_size = 4096U;
			bp->blocks = nx_lun4_media.last_block + 1ULL;
			bp->start_lba = 0ULL;
			bp->unit = 4U;
			bp->lun = 4U;
			bp->flags = BLOCK_PART_UNIT;
			block_bios[block_shared.parts++] = &nx_lun4_bio;
			nunits++;
		}
		if (nx_lun5_ready && block_shared.parts < BLOCK_MAX_PARTS) {
			struct loader_block_part *bp = &block_shared.part[block_shared.parts];

			memset(bp, 0, sizeof(*bp));
			bp->name[0] = 'u', bp->name[1] = 'n', bp->name[2] = 'i', bp->name[3] = 't', bp->name[4] = '5';
			bp->block_size = 4096U;
			bp->blocks = nx_lun5_media.last_block + 1ULL;
			bp->start_lba = 0ULL;
			bp->unit = 5U;
			bp->lun = 5U;
			bp->flags = BLOCK_PART_UNIT;
			block_bios[block_shared.parts++] = &nx_lun5_bio;
			nunits++;
		}
	}
	/*
	 * The iOS system image installed as an Android DSU image, as one more partition: "dsu", its
	 * blocks those of the image, wherever on userdata its extents put them (block_poll). Read only.
	 */
	{
		efi_block_io *data;
		uint64_t saved = log_len;

		block_dsu_part = -1;
		if (block_shared.parts < BLOCK_MAX_PARTS && dsu_find(&data) && data->media->block_size == 4096) {
			struct loader_block_part *bp = &block_shared.part[block_shared.parts];

			memset(bp, 0, sizeof(*bp));
			bp->name[0] = 'd', bp->name[1] = 's', bp->name[2] = 'u';
			bp->block_size = 4096;
			bp->blocks = dsu_bytes / 4096;
			bp->unit = 0xffff;
			bp->lun = 0xff;
			if (dsu_is_unixnu && dsu_extents == 1U && dsu_extent[0].sector == 0ULL) {
				for (uint32_t ux_i = 0; ux_i < block_shared.parts; ux_i++) {
					if ((block_shared.part[ux_i].flags & BLOCK_PART_UNIT) == 0 &&
					    str_eq(block_shared.part[ux_i].name, "unixnu") &&
					    block_shared.part[ux_i].lun == 0U) {
						bp->unit = 0U;
						bp->lun = 0U;
						bp->start_lba = block_shared.part[ux_i].start_lba;
						break;
					}
				}
			}
			bp->flags = BLOCK_PART_DSU;
			block_dsu_part = (int)block_shared.parts;
			block_bios[block_shared.parts++] = data;
			print("ufs: dsu: the DSU image as partition %d, %d blocks of 4096 in %d extents\n",
			    (uint64_t)block_dsu_part, bp->blocks, (uint64_t)dsu_extents);
		} else {
			log_len = saved;        /* (no DSU image: nothing to say about it) */
		}
	}
	/*
	 * Wave-61: on NX789J (nx_ufshc_active), loader.c owns the active SMMU-bypassed UFSHCI list
	 * (nx_ufs_dma). When ufs_native=1 is requested, prime slot 0 with a clean LUN 0 READ(10) and
	 * record nx_ufs_dma as hc_uefi_lo/hi so XNU can safely hand in/out its 31-slot concurrent list
	 * and hc_take_back() always returns control to nx_ufs_dma before nx_ufshc_restore().
	 */
	if (nx_ufshc_active && nx_ufshc_ready && hc_requested &&
	    nx_hc_rd(HC_UTRLDBR) == 0 && (nx_hc_rd(HC_HCE) & 1U) != 0U) {
		uint64_t dma_pa = (uint64_t)(uintptr_t)nx_ufs_dma;

		if (nx_ufshc_read4k(0U, 1ULL, 1U, ufs_buffer)) {
			clean_dcache(dma_pa, dma_pa + kUcdOffset + 64U);
			hc_uefi_lo = (uint32_t)dma_pa;
			hc_uefi_hi = (uint32_t)(dma_pa >> 32);
			hc_known = 1;
			print("ufs: nx789j: loader transfer list at %x:%x primed for native XNU handoff\n",
			    (uint64_t)hc_uefi_hi, (uint64_t)hc_uefi_lo);
		}
	}
	/* the kernel's own transfer list: this loader's area, if the controller is as UEFI/loader keeps it */
	if ((!nx_ufshc_active || nx_ufshc_ready) && hc_known && hc_list_is_uefis() &&
	    hc_rd(HC_UTRLDBR) == 0 && (hc_rd(HC_HCE) & 1)) {
		memset(hc_area, 0, sizeof(hc_area));
		flush_dcache((uint64_t)(uintptr_t)hc_area, (uint64_t)(uintptr_t)hc_area + sizeof(hc_area));
		block_shared.native.hc_pa = HC_PA;
		block_shared.native.area_pa = (uint64_t)(uintptr_t)hc_area;
		block_shared.native.area_size = sizeof(hc_area);
		block_shared.native.ucd_offset = HC_UCD_OFFSET;
		block_shared.native.ucd_size = HC_UCD_SIZE;
		block_shared.native.slots = HC_SLOTS;
		block_shared.native.uefi_utrlba = hc_uefi_lo;
		block_shared.native.uefi_utrlbau = hc_uefi_hi;
		print("ufs: the kernel may put its own transfer list in, at %x (this loader's), for the run\n",
		    (uint64_t)(uintptr_t)hc_area);
	} else if (hc_requested) {
		print("ufs: the kernel's own transfer list is not offered: the controller is not as UEFI keeps it\n");
	}
	hc_refused_reads = 0;
	hc_log_skips = 0;
	/* per run, like the two above: this loader stays resident across runs, and a tally carried
	 * over from the run before is read as this one's */
	block_writes = block_writes_refused = block_write_bytes = block_efs_denied = 0;
	block_writes_dirty = 0;
	if (block_write_part >= 0) {
		block_shared.write_part_plus_one = (uint32_t)block_write_part + 1;
		block_shared.write_first = block_write_first_lba;
		block_shared.write_end = block_write_end_lba;
	}
	block_shared.magic = BLOCK_MAGIC;
	block_shared.version = BLOCK_VERSION;
	block_shared.size = sizeof(block_shared);
	block_shared.buffer_size = BLOCK_BUFFER_SIZE;
	block_shared.buffer_pa = (uint64_t)(uintptr_t)block_buffer;
	clean_dcache((uint64_t)(uintptr_t)&block_shared, (uint64_t)(uintptr_t)&block_shared + sizeof(block_shared));
	block_enabled = 1;
	print("ufs: block service: %d partitions and %d units, page %x, buffer %x of %d KB\n",
	    (uint64_t)block_shared.parts - nunits, nunits, (uint64_t)(uintptr_t)&block_shared, block_shared.buffer_pa,
	    (uint64_t)(BLOCK_BUFFER_SIZE >> 10));
}

/*
 * Whether the storage could have more than one request in flight (ufs_probe=1): Block I/O 2
 * on the partitions, and whether its reads come back before they are done.  Eight 4 KB
 * reads at places 64 MB apart in "darwin", one after another through Block I/O and then all
 * eight at once through Block I/O 2, each into its own part of the buffer.  Before the kernel
 * runs (the UEFI timer still ticks), and only to say what there is.
 *
 * What it says on this phone: Block I/O 2 is there and the calls come back at once (eight in
 * 160 us, none done), but the eight are done only after 61.5 ms, against 1.0 ms one at a time
 * through Block I/O -- Qualcomm's driver finishes them from the UEFI timer, which besides does
 * not tick on core 0 while the kernel runs.  So one request at a time, synchronously.
 */
static void
block_io2_probe(efi_handle h, efi_block_io *bio)
{
	static const efi_guid blk2_guid = EFI_BLOCK_IO2_GUID;
	efi_status (EFIAPI *create_event)(uint32_t, uint64_t, void *, void *, void **) =
	    (efi_status (EFIAPI *)(uint32_t, uint64_t, void *, void *, void **))BS->create_event;
	efi_status (EFIAPI *check_event)(void *) = (efi_status (EFIAPI *)(void *))BS->check_event;
	static efi_block_io2_token tokens[8];
	efi_block_io2 *bio2 = NULL;
	uint64_t bs = bio->media->block_size, t0, t_sync, t_issue = 0, t_all, freq = READ_SYSREG(CNTFRQ_EL0);
	uint64_t returned_done = 0, pending, polls = 0;
	efi_status s;

	if (EFI_ERROR(BS->handle_protocol(h, &blk2_guid, (void **)&bio2)) || bio2 == NULL) {
		print("ufs: darwin: no Block I/O 2: one request at a time it is\n");
		return;
	}
	t0 = READ_SYSREG(CNTVCT_EL0);
	for (int i = 0; i < 8; i++) {
		s = bio->read_blocks(bio, bio->media->media_id, (uint64_t)i * (64ULL << 20) / bs + 7, bs,
		    block_buffer + i * 65536);
		if (EFI_ERROR(s)) {
			print("ufs: probe: Block I/O read failed %x\n", s);
			return;
		}
	}
	t_sync = READ_SYSREG(CNTVCT_EL0) - t0;
	for (int i = 0; i < 8; i++) {
		tokens[i].transaction_status = 0;
		if (EFI_ERROR(create_event(0, 8 /* TPL_CALLBACK */, NULL, NULL, &tokens[i].event))) {
			print("ufs: probe: no event\n");
			return;
		}
	}
	t0 = READ_SYSREG(CNTVCT_EL0);
	for (int i = 0; i < 8; i++) {
		/* other places than the synchronous reads, so that nothing the storage kept is read again */
		s = bio2->read_blocks_ex(bio2, bio2->media->media_id, (uint64_t)i * (64ULL << 20) / bs + 1031,
		    &tokens[i], bs, block_buffer + 1048576 + i * 65536);
		if (EFI_ERROR(s)) {
			print("ufs: probe: ReadBlocksEx %d failed %x\n", (uint64_t)i, s);
			return;
		}
		if (check_event(tokens[i].event) == 0) {
			returned_done++;        /* already signalled when the call came back */
		}
	}
	t_issue = READ_SYSREG(CNTVCT_EL0) - t0;
	pending = 8 - returned_done;
	while (pending > 0 && polls < 50000000) {
		pending = 0;
		for (int i = 0; i < 8; i++) {
			if (tokens[i].event != NULL && check_event(tokens[i].event) != 0) {
				pending++;
			} else if (tokens[i].event != NULL) {
				BS->close_event(tokens[i].event);
				tokens[i].event = NULL;
			}
		}
		polls++;
	}
	t_all = READ_SYSREG(CNTVCT_EL0) - t0;
	print("ufs: darwin: Block I/O 2 there. 8 random 4 KB reads: one at a time %d us; at once: the calls came back "
	    "after %d us (%d of them done by then), all done after %d us, %d still pending\n",
	    t_sync * 1000000 / freq, t_issue * 1000000 / freq, returned_done, t_all * 1000000 / freq, pending);
}

/* one request, if there is one: called from core 0's watch loop while the kernel runs */
static int
block_poll(void)
{
	uint64_t ask = (uint64_t)(uintptr_t)&block_shared.ask;
	uint32_t request, part, op;
	uint64_t lba, count, bytes, started;
	efi_status s = 0x8000000000000002ULL;     /* EFI_INVALID_PARAMETER: a request out of bounds */

	/* the kernel writes the request into memory past this core's cache: look at memory */
	flush_dcache(ask, ask + sizeof(block_shared.ask));
	request = block_shared.ask.request;
	if (request == block_shared.answer.answered) {
		return 0;
	}
	part = block_shared.ask.part;
	lba = block_shared.ask.lba;
	count = block_shared.ask.count;
	op = block_shared.ask.op;
	started = READ_SYSREG(CNTVCT_EL0);
	bytes = 0;
	if (op != BLOCK_OP_READ) {
		uint8_t glun = (part < block_shared.parts) ? block_shared.part[part].lun : 0xffu;
		uint16_t gunit = (part < block_shared.parts) ? block_shared.part[part].unit : 0xffffu;
		const char *gname = (part < block_shared.parts) ? block_shared.part[part].name : NULL;
		const uint8_t *gtguid = (part < block_shared.parts && block_part_has_guid[part])
		    ? (const uint8_t *)&block_part_tguid[part] : NULL;
		uint64_t gstart = (part < block_shared.parts) ? block_shared.part[part].start_lba : 0ULL;

		if (bb_efs_gate_check(glun, gunit, gname, gtguid, gstart, lba, count, op, "block_poll") != 0) {
			block_writes_refused++;
			s = 0x800000000000000FULL;      /* EFI_ACCESS_DENIED */
			bytes = 0;
			goto block_poll_done;
		}
	}
	if (part < block_shared.parts && count != 0 && count <= BLOCK_BUFFER_SIZE / block_shared.part[part].block_size &&
	    lba < block_shared.part[part].blocks && count <= block_shared.part[part].blocks - lba) {
		efi_block_io *bio = block_bios[part];

		bytes = count * block_shared.part[part].block_size;
		if (!hc_list_is_uefis()) {
			/* the kernel's own list is in: UEFI's driver must not ring now (the kernel should not ask) */
			if (hc_refused_reads++ < 4) {
				print("ufs: a read asked for while the kernel's own transfer list is in the controller: refused\n");
			}
			s = 0x800000000000000FULL;      /* EFI_ACCESS_DENIED */
			bytes = 0;
		} else if ((int)part == block_dsu_part) {
			if (op != BLOCK_OP_READ) {
				s = 0x800000000000000FULL;      /* EFI_ACCESS_DENIED: the image is read only here */
				bytes = 0;
			} else {
				s = dsu_read(bio, lba * 4096, bytes, block_buffer);
				flush_dcache((uint64_t)(uintptr_t)block_buffer, (uint64_t)(uintptr_t)block_buffer + bytes);
			}
		} else if (op == BLOCK_OP_WRITE) {
			if (block_write_part < 0 || part != (uint32_t)block_write_part ||
			    !nx_write_range_ok(lba, count, block_write_first_lba, block_write_end_lba) ||
			    bio->write_blocks == NULL || bio->flush_blocks == NULL) {
				/* outside the verified partition or outside [write_first, write_end): never */
				if (block_writes_refused++ < 8) {
					print("ufs: a write of %d blocks from %d of %s: REFUSED\n", count, lba,
					    block_shared.part[part].name);
				}
				s = 0x800000000000000FULL;      /* EFI_ACCESS_DENIED */
				bytes = 0;
			} else if (count > BLOCK_STREAM_VERIFY_MAX && nx_ufshc_active && bio == nx_unixnu_bio) {
				/*
				 * Streaming payload write (e.g. var_store 4 MiB body chunks): keep all 4 layers of
				 * [6 GiB, 19.5 GiB) write guards active, issue 256 KiB WRITE(10) bursts, and defer
				 * SYNCHRONIZE CACHE(10) until the atomic slot-header barrier (count <= 16) or exit.
				 */
				flush_dcache((uint64_t)(uintptr_t)block_buffer,
				    (uint64_t)(uintptr_t)block_buffer + bytes);
				s = bio->write_blocks(bio, bio->media->media_id, lba, bytes, block_buffer);
				if (!EFI_ERROR(s)) {
					block_writes_dirty = 1;
					block_writes++;
					block_write_bytes += bytes;
				}
			} else {
				/*
				 * Slot header / small metadata write (count <= 16, including var_store slot-zero
				 * and final slot-commit headers): if streaming payload writes are pending, flush
				 * the full cache to NAND FIRST to preserve A/B atomic ordering, then write, flush,
				 * and read-back verify via IEEE CRC32.
				 */
				uint32_t want;

				s = 0;
				if (block_writes_dirty) {
					s = bio->flush_blocks(bio);
					if (!EFI_ERROR(s)) {
						block_writes_dirty = 0;
					}
				}
				if (!EFI_ERROR(s)) {
					flush_dcache((uint64_t)(uintptr_t)block_buffer,
					    (uint64_t)(uintptr_t)block_buffer + bytes);
					want = ufs_crc32(block_buffer, bytes);
					s = bio->write_blocks(bio, bio->media->media_id, lba, bytes, block_buffer);
				}
				if (!EFI_ERROR(s)) {
					s = bio->flush_blocks(bio);
				}
				if (!EFI_ERROR(s)) {
					s = bio->read_blocks(bio, bio->media->media_id, lba, bytes, block_buffer);
					flush_dcache((uint64_t)(uintptr_t)block_buffer,
					    (uint64_t)(uintptr_t)block_buffer + bytes);
					if (!EFI_ERROR(s) && ufs_crc32(block_buffer, bytes) != want) {
						print("ufs: %d blocks from %d of %s read back DIFFERENT\n",
						    count, lba, block_shared.part[part].name);
						s = 0x800000000000000AULL;      /* EFI_VOLUME_CORRUPTED */
					}
				}
				if (!EFI_ERROR(s)) {
					block_writes++;
					block_write_bytes += bytes;
				}
			}
		} else if (op == BLOCK_OP_READ) {
			s = bio->read_blocks(bio, bio->media->media_id, lba, bytes, block_buffer);
			/* what the controller wrote is in memory; drop whatever this core held of the buffer */
			flush_dcache((uint64_t)(uintptr_t)block_buffer, (uint64_t)(uintptr_t)block_buffer + bytes);
		} else {
			bytes = 0;              /* an operation this loader does not know: nothing is touched */
		}
	}
block_poll_done:
	block_shared.answer.status = (int64_t)s;
	block_shared.answer.ticks += READ_SYSREG(CNTVCT_EL0) - started;
	if (EFI_ERROR(s)) {
		block_shared.answer.failed++;
	} else {
		block_shared.answer.served++;
		block_shared.answer.bytes += bytes;
	}
	__asm__ volatile ("dmb sy");
	block_shared.answer.answered = request;
	clean_dcache((uint64_t)(uintptr_t)&block_shared.answer,
	    (uint64_t)(uintptr_t)&block_shared.answer + sizeof(block_shared.answer));
	return 1;
}

static void
charger_start(void)
{
	static const efi_guid charger_ex_guid = QCOM_CHARGER_EX_GUID;
	static const efi_guid qcom_charger_guid = QCOM_CHARGER_GUID;
	efi_status ex_status, qcom_status, init_status = 0;

	if (charger_enabled || (PLAT != &platform_redwood && PLAT != &platform_nx789j)) {
		return;
	}
	ex_status = BS->locate_protocol(&charger_ex_guid, NULL, (void **)&CHARGER_EX);
	qcom_status = BS->locate_protocol(&qcom_charger_guid, NULL, (void **)&QCOM_CHARGER);
	if (!EFI_ERROR(qcom_status) && QCOM_CHARGER != NULL) {
		/* Re-open the driver's status path after QcomChargerApp handed off to the OS. */
		init_status = QCOM_CHARGER->initialize(1);
	}
	charger_enabled = (!EFI_ERROR(ex_status) && CHARGER_EX != NULL) ||
	    (!EFI_ERROR(qcom_status) && QCOM_CHARGER != NULL);
	print("battery: ChargerEx=%x QcomCharger=%x init=%x shared=%x\n", ex_status, qcom_status, init_status,
	    (uint64_t)(uintptr_t)&charger_shared);
	charger_poll();
	print("battery: flags=%x SOC=%d%% V=%d mV I=%d mA T=%d C action=%d\n", (uint64_t)charger_shared.flags,
	    (uint64_t)(int64_t)charger_shared.soc_percent, (uint64_t)(int64_t)charger_shared.voltage_mv,
	    (uint64_t)(int64_t)charger_shared.current_ma, (uint64_t)(int64_t)charger_shared.temperature_c,
	    (uint64_t)charger_shared.charger_action);
}

/* For the record: how much the kernel on the other core has logged so far, and the end of it. */
static void
note_kernel_progress(const struct kernel_live *live, uint64_t slide, uint64_t seconds)
{
	const char *log;
	uint32_t len, from;

	if (live == NULL) {
		print("%d s\n", seconds);
		return;
	}
	log = (const char *)(live->log + slide);
	/* its first words are written with the caches off: look at memory */
	flush_dcache(live->log_len + slide, live->log_len + slide + 4);
	len = *(volatile uint32_t *)(live->log_len + slide);
	if (len > live->log_head + live->log_ring) {
		len = 0;
	}
	from = len > 240 ? len - 240 : 0;
	flush_dcache((uint64_t)(uintptr_t)log + from, (uint64_t)(uintptr_t)log + len);
	flush_dcache((uint64_t)(uintptr_t)&live->crumb, (uint64_t)(uintptr_t)&live->crumb + 8);
	print("%d s: the kernel has logged %d bytes, heartbeat %d, crumb %d; the last of it:\n", seconds, (uint64_t)len,
	    live->heartbeat, *(volatile uint64_t *)&live->crumb);
	for (uint32_t i = from; i < len; i++) {
		put_char(log[i] >= 0x20 && log[i] < 0x7f ? log[i] : log[i] == '\n' ? '\n' : '.');
	}
	print("\n");
}

/* A call of the firmware's power interface, the way this platform makes them. */
static int64_t
psci_call(uint64_t function, uint64_t a1, uint64_t a2, uint64_t a3)
{
	int64_t status;

	if (PLAT->psci_hvc) {
		register uint64_t x0 __asm__("x0") = function;
		register uint64_t x1 __asm__("x1") = a1;
		register uint64_t x2 __asm__("x2") = a2;
		register uint64_t x3 __asm__("x3") = a3;

		__asm__ volatile ("hvc #0" : "+r" (x0), "+r" (x1), "+r" (x2), "+r" (x3)
                        : : "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17");
		status = (int64_t)(int32_t)(uint32_t)x0;
	} else {
		smc_x3 = a3;
		status = (int64_t)(int32_t)(uint32_t)smc_call(function, a1, a2, NULL, NULL);
		smc_x3 = 0;
	}
	return status;
}

/* ---- v24 H1: Core 0 PSCI retention sleep + GICv3 SGI 2 + CNTV 5s timer + pre-boot OSI ---- */
static uint32_t core0_idle_requested;
static uint64_t core0_gicr_pa;
static int      core0_psci_feat_ok;
static int      loader_psci_osi_state;   /* 0=PC/untried, 1=OSI active, -1=denied/unsupported */
static int64_t  loader_psci_osi_rc = -1;

/* H1_CORE0_IDLE_PURE_START */
struct core0_idle_sm {
	uint32_t mode;            /* 0=WFE, 1=C4, 2=C4+OSI CL5 */
	uint32_t osi_active;      /* 1 if PSCI_SET_SUSPEND_MODE(1) succeeded pre-boot */
	uint32_t fallback;        /* 1 if tripped self-protection -> permanently legacy WFE */
	uint32_t cl5_disabled;    /* 1 if CL5 returned hard error (!= -3) */
	uint64_t stray_win_t0;    /* start tick of 1-second stray IRQ sliding window */
	uint32_t stray_in_win;    /* unexpected non-SGI2/non-PPI27 count in current window */
	uint64_t c4_ok, cl5_ok, sgi_wakes, tmr_wakes, psci_errs, stray_irqs;
	int64_t  last_err;
};

static inline uint64_t
core0_next_wake_tick_pure(uint64_t now, uint64_t last_pet, uint64_t freq, int wdt_on)
{
	uint64_t five_s;
	uint64_t margin;
	uint64_t target;

	if (freq == 0ULL) {
		freq = 19200000ULL;
	}
	five_s = 5ULL * freq;
	margin = freq / 100ULL;          /* +10 ms past 5 s so seconds_since(last_pet) >= 5 on first wake */
	if (wdt_on) {
		target = last_pet + five_s + margin;
		if (target <= now + (freq / 1000ULL)) {
			return 0ULL;         /* WDT pet already due (<1 ms): skip sleep and pet immediately */
		}
		if (target - now > five_s + margin) {
			target = now + five_s + margin;
		}
		return target;
	}
	return now + five_s + margin;
}

static inline uint32_t
core0_select_psci_state_pure(const struct core0_idle_sm *sm, uint32_t cluster0_xnu_idle, uint64_t budget_ticks,
    uint64_t freq)
{
	uint64_t min_cl5_ticks = (freq ? freq : 19200000ULL) / 100ULL; /* 10 ms (> 9.144 ms DTS CL5 residency) */

	if (sm->mode >= 2u && sm->osi_active != 0u && sm->cl5_disabled == 0u &&
	    cluster0_xnu_idle != 0u && budget_ticks >= min_cl5_ticks) {
		return 0x01000054u;      /* PSCI_STATE_CLUS_RET_PLL (Cluster 0 CL5) */
	}
	return 0x00000004u;              /* PSCI_STATE_CORE_RET (Core 0 C4) */
}

/*
 * Process PSCI_CPU_SUSPEND outcome on Core 0.
 * Returns: 0 = sleep succeeded (or CL5 -3 handled by retry C4), 1 = retry immediately with C4,
 *         -1 = fatal C4 error -> caller MUST disarm GIC/CNTV and fall back to legacy WFE.
 */
static inline int
core0_handle_psci_rc_pure(struct core0_idle_sm *sm, uint32_t req_state, int64_t rc)
{
	if (rc == 0) {
		if (req_state == 0x01000054u) {
			sm->cl5_ok++;
		} else {
			sm->c4_ok++;
		}
		return 0;
	}
	if (req_state == 0x01000054u) {
		if (rc == -3) {
			/* DEN0022D §5.4.2.2: benign OSI race with another cluster core waking -> single-shot C4 retry. */
			return 1;
		}
		/* Hard error (-1 NOT_SUPPORTED / -2 INVALID_PARAMETERS): disable Core 0 CL5, keep C4 alive. */
		sm->cl5_disabled = 1u;
		sm->psci_errs++;
		sm->last_err = rc;
		return 1;
	}
	sm->psci_errs++;
	sm->last_err = rc;
	sm->fallback = 1u;
	return -1;
}

/*
 * Account one acknowledged GICv3 INTID after PSCI_CPU_SUSPEND returns.
 * Returns 1 if stray IRQ storm (> 32/s) tripped fallback, else 0.
 */
static inline int
core0_account_irq_pure(struct core0_idle_sm *sm, uint32_t intid, uint64_t now, uint64_t freq)
{
	if (intid == 2u) {
		sm->sgi_wakes++;
		return 0;
	}
	if (intid == 27u) {
		sm->tmr_wakes++;
		return 0;
	}
	sm->stray_irqs++;
	if (freq == 0ULL) {
		freq = 19200000ULL;
	}
	if (sm->stray_win_t0 == 0ULL || now - sm->stray_win_t0 >= freq) {
		sm->stray_win_t0 = now;
		sm->stray_in_win = 1u;
	} else {
		sm->stray_in_win++;
	}
	if (sm->stray_in_win > 32u) {
		sm->fallback = 1u;
		return 1;
	}
	return 0;
}
/* H1_CORE0_IDLE_PURE_END */

static inline void
core0_sync_telemetry(const struct core0_idle_sm *sm, uint32_t psci_state)
{
	block_shared.loader_native.core0_idle_mode = sm->mode;
	block_shared.loader_native.core0_psci_state = psci_state;
	block_shared.loader_native.core0_fallback = sm->fallback;
	block_shared.loader_native.core0_c4_ok = sm->c4_ok;
	block_shared.loader_native.core0_cl5_ok = sm->cl5_ok;
	block_shared.loader_native.core0_sgi_wakes = sm->sgi_wakes;
	block_shared.loader_native.core0_tmr_wakes = sm->tmr_wakes;
	block_shared.loader_native.core0_psci_errs = sm->psci_errs;
	block_shared.loader_native.core0_stray_irqs = sm->stray_irqs;
	block_shared.loader_native.core0_last_err = sm->last_err;
	clean_dcache((uint64_t)(uintptr_t)&block_shared.loader_native,
	    (uint64_t)(uintptr_t)&block_shared.loader_native + sizeof(block_shared.loader_native));
	__asm__ volatile ("dsb sy" ::: "memory");
}

static uint64_t
core0_find_gicr_pa(uint64_t this_mpidr)
{
	uint64_t base = PLAT->gic_redist;
	uint64_t size = PLAT->gic_redist_size ? PLAT->gic_redist_size : 0x100000ULL;
	uint64_t stride = PLAT->gic_redist_stride;
	uint32_t want_aff = (uint32_t)(((this_mpidr >> 32) & 0xffu) << 24 | (this_mpidr & 0xffffffu));

	if (base == 0 || !nx_ensure_mmio_mapped(base, size)) {
		return 0;
	}
	for (uint64_t frame = base; frame + 0x20000ULL <= base + size;) {
		uint64_t typer = *(volatile uint64_t *)(uintptr_t)(frame + 0x0008ULL);

		if ((uint32_t)(typer >> 32) == want_aff) {
			return frame;
		}
		if (typer & (1ULL << 4)) {
			break;
		}
		frame += stride ? stride : ((typer & (1ULL << 1)) ? 0x40000ULL : 0x20000ULL);
	}
	return 0;
}

static void
core0_idle_prepare(uint64_t this_mpidr, uint64_t kernel_mpidr)
{
	int64_t feat;

	core0_gicr_pa = 0;
	core0_psci_feat_ok = 0;
	if (!plat_is_sm8750(PLAT) || kernel_mpidr == this_mpidr || core0_idle_requested == 0u) {
		return;
	}
	feat = psci_call(PSCI_FEATURES, PSCI_CPU_SUSPEND, 0, 0);
	if (feat < 0) {
		print("core0_idle: PSCI_CPU_SUSPEND unsupported (%d), falling back to WFE\n", (uint64_t)feat);
		return;
	}
	core0_gicr_pa = core0_find_gicr_pa(this_mpidr);
	if (core0_gicr_pa == 0) {
		print("core0_idle: failed to map/find GICR0 for MPIDR %x, falling back to WFE\n", this_mpidr);
		return;
	}
	core0_psci_feat_ok = 1;
	/*
	 * Pre-boot OSI mode activation (core0_idle=2): right now physical Core 0 is the ONLY online CPU
	 * in the SoC (all secondary cores 1..7 are PSCI_AFFINITY_OFF == 1), satisfying ARM DEN0022D §5.19.
	 */
	if (core0_idle_requested >= 2u && (feat & 1) != 0) {
		if (loader_psci_osi_state == 0) {
			int64_t sfeat = psci_call(PSCI_FEATURES, PSCI_SET_SUSPEND_MODE, 0, 0);

			if (sfeat >= 0) {
				loader_psci_osi_rc = psci_call(PSCI_SET_SUSPEND_MODE, 1, 0, 0);
				loader_psci_osi_state = (loader_psci_osi_rc == 0) ? 1 : -1;
			} else {
				loader_psci_osi_rc = sfeat;
				loader_psci_osi_state = -1;
			}
		}
	} else if (core0_idle_requested < 2u && loader_psci_osi_state == 1) {
		/* Resident loader switching back from mode 2 -> mode 0/1 between runs: restore PC mode cleanly. */
		if (psci_call(PSCI_SET_SUSPEND_MODE, 0, 0, 0) == 0) {
			loader_psci_osi_state = 0;
			loader_psci_osi_rc = 0;
		}
	}
	print("core0_idle: req=%d feat=%x gicr0=%x osi_state=%x osi_rc=%x\n",
	    (uint64_t)core0_idle_requested, (uint64_t)feat, core0_gicr_pa,
	    (uint64_t)(int64_t)loader_psci_osi_state, (uint64_t)loader_psci_osi_rc);
}

/*
 * v25: once the kernel is gone (all its cores CPU_OFF), put the firmware back into Platform-Coordinated
 * mode so whatever runs next (UEFI, another payload, a kernel started with core0_idle=0|1) never inherits
 * OSI. DEN0022D §5.19: DENIED while any other core is still on -- harmless, the state stays OSI and the
 * next core0_idle_prepare() retries.
 */
static void
core0_idle_restore_pc(const char *why)
{
	int64_t rc;

	if (loader_psci_osi_state != 1) {
		return;
	}
	rc = psci_call(PSCI_SET_SUSPEND_MODE, 0, 0, 0);
	if (rc == 0) {
		loader_psci_osi_state = 0;
		loader_psci_osi_rc = 0;
	}
	print("core0_idle: OSI -> PC after %s: rc=%x\n", why, (uint64_t)rc);
}

struct core0_gic_saved {
	int armed;
	uint64_t pmr, bpr1, cntv_ctl, cntv_cval;
	uint32_t gicr_ien, gicr_ig, gicr_igm;
	uint8_t  prio_sgi2, prio_ppi27;
};

static int
core0_gic_arm(struct core0_gic_saved *sv, uint64_t gicr0)
{
	uint64_t sre, sgi_base, t0, lim;
	uint32_t waker, mask;

	memset(sv, 0, sizeof(*sv));
	sre = READ_SYSREG(S3_0_C12_C12_5);               /* ICC_SRE_EL1 */
	if ((sre & 1ULL) == 0ULL || gicr0 == 0ULL) {
		return 0;
	}
	waker = nx_mmio_rd(gicr0 + 0x0014ULL);
	if (waker & 0x6u) {
		nx_mmio_wr(gicr0 + 0x0014ULL, waker & ~0x2u);
		t0 = READ_SYSREG(CNTVCT_EL0);
		lim = nx_ticks_from_us(10000ULL);
		while (nx_mmio_rd(gicr0 + 0x0014ULL) & 0x4u) {
			if (READ_SYSREG(CNTVCT_EL0) - t0 >= lim) {
				return 0;
			}
		}
	}
	sgi_base = gicr0 + 0x10000ULL;
	sv->pmr = READ_SYSREG(S3_0_C4_C6_0);             /* ICC_PMR_EL1 */
	sv->bpr1 = READ_SYSREG(S3_0_C12_C12_3);          /* ICC_BPR1_EL1 */
	sv->cntv_ctl = READ_SYSREG(CNTV_CTL_EL0);
	sv->cntv_cval = READ_SYSREG(CNTV_CVAL_EL0);
	sv->gicr_ien = nx_mmio_rd(sgi_base + 0x0100ULL); /* GICR_ISENABLER0 */
	sv->gicr_ig = nx_mmio_rd(sgi_base + 0x0080ULL);  /* GICR_IGROUPR0 */
	sv->gicr_igm = nx_mmio_rd(sgi_base + 0x0d00ULL); /* GICR_IGRPMODR0 */
	sv->prio_sgi2 = *(volatile uint8_t *)(uintptr_t)(sgi_base + 0x0400ULL + CORE0_GIC_SGI_WAKE);
	sv->prio_ppi27 = *(volatile uint8_t *)(uintptr_t)(sgi_base + 0x0400ULL + CORE0_GIC_PPI_VTIMER);

	/* Mask CNTV so stale UEFI tick cannot fire; clear all Core 0 private SGI/PPI enable/pending/active. */
	__asm__ volatile ("msr cntv_ctl_el0, %0\nisb" : : "r" (2ULL));
	nx_mmio_wr(sgi_base + 0x0180ULL, 0xffffffffu);   /* GICR_ICENABLER0 */
	nx_mmio_wr(sgi_base + 0x0280ULL, 0xffffffffu);   /* GICR_ICPENDR0 */
	nx_mmio_wr(sgi_base + 0x0380ULL, 0xffffffffu);   /* GICR_ICACTIVER0 */

	/* Enable ONLY SGI 2 + PPI 27 at priority 0x20; PMR=0x40 hardware-masks all SPIs (>=0x80). */
	mask = (1u << CORE0_GIC_SGI_WAKE) | (1u << CORE0_GIC_PPI_VTIMER);
	nx_mmio_wr(sgi_base + 0x0080ULL, sv->gicr_ig | mask);
	nx_mmio_wr(sgi_base + 0x0d00ULL, sv->gicr_igm & ~mask);
	*(volatile uint8_t *)(uintptr_t)(sgi_base + 0x0400ULL + CORE0_GIC_SGI_WAKE) = CORE0_GIC_PRIO_WAKE;
	*(volatile uint8_t *)(uintptr_t)(sgi_base + 0x0400ULL + CORE0_GIC_PPI_VTIMER) = CORE0_GIC_PRIO_WAKE;
	__asm__ volatile ("dsb sy" ::: "memory");
	nx_mmio_wr(sgi_base + 0x0100ULL, mask);

	__asm__ volatile ("msr S3_0_C12_C9_0, %0" : : "r" (0ULL));                     /* ICC_AP1R0_EL1 */
	__asm__ volatile ("msr S3_0_C12_C12_3, %0" : : "r" (0ULL));                    /* ICC_BPR1_EL1 */
	__asm__ volatile ("msr S3_0_C4_C6_0, %0" : : "r" ((uint64_t)CORE0_GIC_PMR_MASK)); /* ICC_PMR_EL1 */
	__asm__ volatile ("msr S3_0_C12_C12_7, %0\nisb" : : "r" (1ULL));               /* ICC_IGRPEN1_EL1 */
	sv->armed = 1;
	return 1;
}

static void
core0_gic_disarm_to_wfe(const struct core0_gic_saved *sv, uint64_t orig_cntk)
{
	__asm__ volatile ("msr cntv_ctl_el0, %0\nisb" : : "r" (2ULL));
	__asm__ volatile ("msr S3_0_C12_C12_7, %0\nisb" : : "r" (0ULL));               /* ICC_IGRPEN1_EL1 = 0 */
	if (sv->armed) {
		__asm__ volatile ("msr S3_0_C4_C6_0, %0\nisb" : : "r" (sv->pmr));
	}
	/* Restore 3.41 ms ARMv8 Event Stream so legacy WFE loop works identically. */
	__asm__ volatile ("msr cntkctl_el1, %0\nisb" : : "r" ((orig_cntk & ~(0xfull << 4)) | (15ull << 4) | (1ull << 2)));
}

static void
core0_gic_restore(const struct core0_gic_saved *sv, uint64_t gicr0)
{
	uint64_t sgi_base;

	if (!sv->armed || gicr0 == 0ULL) {
		return;
	}
	sgi_base = gicr0 + 0x10000ULL;
	__asm__ volatile ("msr S3_0_C12_C12_7, %0\nisb" : : "r" (0ULL));
	__asm__ volatile ("msr cntv_ctl_el0, %0\nisb" : : "r" (2ULL));
	nx_mmio_wr(sgi_base + 0x0180ULL, 0xffffffffu);
	nx_mmio_wr(sgi_base + 0x0280ULL, 0xffffffffu);
	nx_mmio_wr(sgi_base + 0x0380ULL, 0xffffffffu);
	*(volatile uint8_t *)(uintptr_t)(sgi_base + 0x0400ULL + CORE0_GIC_SGI_WAKE) = sv->prio_sgi2;
	*(volatile uint8_t *)(uintptr_t)(sgi_base + 0x0400ULL + CORE0_GIC_PPI_VTIMER) = sv->prio_ppi27;
	nx_mmio_wr(sgi_base + 0x0080ULL, sv->gicr_ig);
	nx_mmio_wr(sgi_base + 0x0d00ULL, sv->gicr_igm);
	nx_mmio_wr(sgi_base + 0x0100ULL, sv->gicr_ien);
	__asm__ volatile ("msr cntv_cval_el0, %0" : : "r" (sv->cntv_cval));
	__asm__ volatile ("msr cntv_ctl_el0, %0" : : "r" (sv->cntv_ctl));
	__asm__ volatile ("msr S3_0_C12_C9_0, %0" : : "r" (0ULL));
	__asm__ volatile ("msr S3_0_C12_C12_3, %0" : : "r" (sv->bpr1));
	__asm__ volatile ("msr S3_0_C4_C6_0, %0\nisb" : : "r" (sv->pmr));
}

/*
 * Run the kernel on the core with that MPIDR and wait until it is back. Returns 0 when it has
 * been and gone (the caller goes on as after loader_return_stub), a negative number if the
 * firmware refused to start the core, OTHER_CPU_NOT_STARTED, or OTHER_CPU_HUNG: then the kernel
 * is still sitting on that core, but what it logged is there to be read (loader_ctx, as after a
 * return). `live` is where the kernel shows its signs of life, if it has such a place;
 * `budget` is how many seconds it has said it will run.
 */
static int64_t
run_on_other_cpu(uint64_t mpidr, uint64_t entry, uint64_t boot_args_pa, const struct kernel_live *live, uint64_t slide,
    uint64_t budget)
{
	uint64_t daif = 0, group1 = 0, orig_cntk = 0, started, last_pet, last_battery, last_beat_at, last_beat = 0, noted = 0;
	uint64_t last_ufs_at = 0, freq = READ_SYSREG(CNTFRQ_EL0);
	struct core0_idle_sm c0sm;
	struct core0_gic_saved c0gic;
	int64_t status;
	int arrived = 0, watching_only = 0, c0_psci_on = 0;

	if (freq == 0ULL) {
		freq = 19200000ULL;
	}
	memset(&c0sm, 0, sizeof(c0sm));
	memset(&c0gic, 0, sizeof(c0gic));
	c0sm.mode = (core0_psci_feat_ok && !usb_is_active()) ? core0_idle_requested : 0u;
	c0sm.osi_active = (loader_psci_osi_state == 1) ? 1u : 0u;
	core0_sync_telemetry(&c0sm, 0u);

	running_live = live;
	running_slide = slide;
	other_cpu_start.entry = entry;
	other_cpu_start.boot_args = boot_args_pa;
	other_cpu_start.probe_keys_pa = g_probe_keys_pa;                 /* hakios probe inputs */
	other_cpu_probe_key0 = other_cpu_probe_key1 = other_cpu_probe_autia = 0;
	other_cpu_stage = 0;
	other_cpu_done = 0;
	psci_by_hvc = PLAT->psci_hvc;
	/* that core starts with its caches off: all it reads must be in memory, not in this core's cache */
	clean_dcache((uint64_t)(uintptr_t)&other_cpu_probe_key0, (uint64_t)(uintptr_t)&other_cpu_probe_key0 + 8);
	clean_dcache((uint64_t)(uintptr_t)&other_cpu_probe_key1, (uint64_t)(uintptr_t)&other_cpu_probe_key1 + 8);
	clean_dcache((uint64_t)(uintptr_t)&other_cpu_probe_autia, (uint64_t)(uintptr_t)&other_cpu_probe_autia + 8);
	clean_dcache((uint64_t)(uintptr_t)&other_cpu_start, (uint64_t)(uintptr_t)&other_cpu_start + sizeof(other_cpu_start));
	clean_dcache((uint64_t)(uintptr_t)&other_cpu_stage, (uint64_t)(uintptr_t)&other_cpu_stage + 8);
	clean_dcache((uint64_t)(uintptr_t)&other_cpu_done, (uint64_t)(uintptr_t)&other_cpu_done + 8);
	clean_dcache((uint64_t)(uintptr_t)&psci_by_hvc, (uint64_t)(uintptr_t)&psci_by_hvc + 8);
	clean_dcache((uint64_t)(uintptr_t)&other_cpu_entry, (uint64_t)(uintptr_t)&other_cpu_entry + 0x1000);
	for (int k = 0; k < 8; k++) {
		secondary_probe[k] = 0;
	}
	clean_dcache((uint64_t)(uintptr_t)secondary_probe, (uint64_t)(uintptr_t)secondary_probe + sizeof(secondary_probe));
	/* what the kernel's other cores read with their caches off on the way in (secondary_cpu_entry) */
	clean_dcache((uint64_t)(uintptr_t)&secondary_cpu_entry, (uint64_t)(uintptr_t)&secondary_cpu_entry + 0x100);
	clean_dcache((uint64_t)(uintptr_t)&g_probe_keys_pa, (uint64_t)(uintptr_t)&g_probe_keys_pa + 8);
	clean_dcache((uint64_t)(uintptr_t)loader_ctx, (uint64_t)(uintptr_t)loader_ctx + sizeof(loader_ctx));

	/* the last argument arrives in that core's x0 */
	status = psci_call(PSCI_CPU_ON, mpidr, (uint64_t)(uintptr_t)&other_cpu_entry, (uint64_t)(uintptr_t)&other_cpu_start);

	started = last_pet = last_battery = last_beat_at = last_ufs_at = READ_SYSREG(CNTVCT_EL0);
	print("core %x: the firmware answers %d to the request to start it\n", mpidr, (uint64_t)status);
	if (PLAT->log_other_cpu) {
		flush_log();
	}
	while (status == 0) {
		/*
		 * The first seconds are the ones in which a new arrangement goes wrong, and a machine
		 * that resets takes this loader's memory with it: where there is storage for the log,
		 * what the kernel is seen to do goes there as it happens. That needs UEFI's services,
		 * so until NOTE_SECONDS are over this core keeps its interrupts.
		 */
		if (!watching_only && seconds_since(started) >= noted + 2) {
			noted = seconds_since(started);
			if (PLAT->log_other_cpu) {
				if (!arrived) {
					print("%d s: the core has not arrived\n", noted);
				} else {
					note_kernel_progress(live, slide, noted);
				}
				flush_log();
			}
		}
		/*
		 * After that this core only watches: no interrupts (the kernel reprograms the interrupt
		 * controller's shared half; UEFI's handlers had better not run on top of that for long).
		 */
		if (!watching_only && seconds_since(started) >= NOTE_SECONDS) {
			watching_only = 1;
			daif = READ_SYSREG(DAIF);
			__asm__ volatile ("msr daifset, #0xf");
			group1 = READ_SYSREG(S3_0_C12_C12_7);          /* ICC_IGRPEN1_EL1 */
			__asm__ volatile ("msr S3_0_C12_C12_7, %0\nisb" : : "r" ((uint64_t)0));
			orig_cntk = READ_SYSREG(CNTKCTL_EL1);
			/* Enable ARMv8 Event Stream (EVNTEN=1, EVNTI=15 -> 3.41 ms WFE wakeup on 19.2 MHz timer) */
			__asm__ volatile ("msr cntkctl_el1, %0\nisb" : : "r" ((orig_cntk & ~(0xfull << 4)) | (15ull << 4) | (1ull << 2)));
			if (c0sm.mode >= 1u && !usb_is_active() && core0_gic_arm(&c0gic, core0_gicr_pa)) {
				c0_psci_on = 1;
			} else if (c0sm.mode >= 1u) {
				c0sm.fallback = 1u;
			}
			core0_sync_telemetry(&c0sm, 0u);
		}
		/* both are written by a core with its caches off: look at memory, not at our copy */
		flush_dcache((uint64_t)(uintptr_t)&other_cpu_done, (uint64_t)(uintptr_t)&other_cpu_done + 8);
		if (other_cpu_done) {
			/* what the kernel returned, written the same way */
			flush_dcache((uint64_t)(uintptr_t)&loader_ctx[CTX_LOG_PA], (uint64_t)(uintptr_t)&loader_ctx[CTX_KSP + 1]);
			break;
		}
		if (!arrived) {
			flush_dcache((uint64_t)(uintptr_t)&other_cpu_stage, (uint64_t)(uintptr_t)&other_cpu_stage + 8);
			arrived = other_cpu_stage != 0;
			if (!arrived && seconds_since(started) >= START_SECONDS) {
				status = OTHER_CPU_NOT_STARTED;
			}
		}
		/*
		 * The watchdog is this core's to feed for as long as the kernel is expected to run:
		 * the kernel does it too, but whether that counts from another core is not known.
		 * After that a kernel that neither returns nor hangs visibly meets the watchdog.
		 */
		if (wdt_armed && seconds_since(last_pet) >= 5 &&
		    (budget == 0 || seconds_since(started) < budget + 60)) {
			if (budget == 0) {
				host_last_cmd = READ_SYSREG(CNTVCT_EL0);
			}
			wdt_pet();
			last_pet = READ_SYSREG(CNTVCT_EL0);
		}
		/* Qualcomm's UEFI charger stack owns the PMIC/GLINK side; keep XNU's cache live. */
		if (!watching_only && charger_enabled && seconds_since(last_battery) >= 5 && hc_list_is_uefis()) {
			/* (not while the kernel's own transfer list is in: Qualcomm's DXEs are not to touch the storage) */
			charger_poll();
			last_battery = READ_SYSREG(CNTVCT_EL0);
		}
		if (arrived && live != NULL) {
			if (live->heartbeat != last_beat) {
				last_beat = live->heartbeat;
				last_beat_at = READ_SYSREG(CNTVCT_EL0);
			} else if (seconds_since(last_beat_at) >= SILENCE_SECONDS) {
				log_of_hung_kernel(live, slide);
				status = OTHER_CPU_HUNG;
			}
		}
		if (watching_only) {
			static unsigned ufs_hot;
			if (block_enabled && block_poll()) {
				ufs_hot = 64;
				last_ufs_at = READ_SYSREG(CNTVCT_EL0);
			}
			usb_poll_command();
			if (ufs_hot > 0) {
				for (int k = 0; k < 32; k++) {
					if (block_enabled && block_poll()) {
						ufs_hot = 64;
						last_ufs_at = READ_SYSREG(CNTVCT_EL0);
					}
					for (volatile int i = 0; i < 200; i++) {
					}
				}
				if (ufs_hot > 0) {
					ufs_hot--;
				}
			} else if (c0_psci_on && c0sm.fallback == 0u && !usb_is_active()) {
				uint64_t now = READ_SYSREG(CNTVCT_EL0);

				if (now - last_ufs_at < freq / 100ULL) {
					/* <10 ms after UFS burst: one fast WFE pass (<50 ns SEV wake) before PSCI sleep. */
					__asm__ volatile ("wfe" ::: "memory");
					if (block_enabled && block_poll()) {
						ufs_hot = 64;
						last_ufs_at = READ_SYSREG(CNTVCT_EL0);
					}
				} else {
					uint64_t target = core0_next_wake_tick_pure(now, last_pet, freq,
					    wdt_armed && (budget == 0 || seconds_since(started) < budget + 60));

					if (target != 0ULL) {
						/* Dekker step 1: publish core0_psci_state=1 to DRAM BEFORE final check. */
						core0_sync_telemetry(&c0sm, 1u);
						/* Dekker step 2: re-check return & UFS mailbox after barrier -> 0 lost wakeups. */
						flush_dcache((uint64_t)(uintptr_t)&other_cpu_done,
						    (uint64_t)(uintptr_t)&other_cpu_done + 8);
						if (other_cpu_done) {
							core0_sync_telemetry(&c0sm, 0u);
							flush_dcache((uint64_t)(uintptr_t)&loader_ctx[CTX_LOG_PA],
							    (uint64_t)(uintptr_t)&loader_ctx[CTX_KSP + 1]);
							break;
						}
						if (block_enabled && block_poll()) {
							ufs_hot = 64;
							last_ufs_at = READ_SYSREG(CNTVCT_EL0);
							core0_sync_telemetry(&c0sm, 0u);
						} else {
							uint32_t xnu_c0_idle = 0u;
							uint32_t pstate;
							int64_t rc;
							int act;

							if (c0sm.mode >= 2u && c0sm.osi_active != 0u && c0sm.cl5_disabled == 0u) {
								flush_dcache((uint64_t)(uintptr_t)&block_shared.kernel_native,
								    (uint64_t)(uintptr_t)&block_shared.kernel_native +
								    sizeof(block_shared.kernel_native));
								xnu_c0_idle = block_shared.kernel_native.cluster0_xnu_idle;
							}
							pstate = core0_select_psci_state_pure(&c0sm, xnu_c0_idle,
							    target - now, freq);
							/* Silence 293 Hz Event Stream while parked in PSCI_CPU_SUSPEND. */
							__asm__ volatile ("msr cntkctl_el1, %0" : : "r" (orig_cntk & ~(1ULL << 2)));
							__asm__ volatile ("msr cntv_cval_el0, %0" : : "r" (target));
							__asm__ volatile ("msr cntv_ctl_el0, %0\nisb" : : "r" (1ULL));
							rc = psci_call(PSCI_CPU_SUSPEND, pstate, 0, 0);
							act = core0_handle_psci_rc_pure(&c0sm, pstate, rc);
							if (act == 1) {
								/* Transient OSI CL5 -3 (or hard CL5 err): single-shot C4 retry. */
								rc = psci_call(PSCI_CPU_SUSPEND, PSCI_STATE_CORE_RET, 0, 0);
								act = core0_handle_psci_rc_pure(&c0sm, PSCI_STATE_CORE_RET, rc);
							}
							/* Immediately quiet CNTV and clear core0_psci_state=0. */
							__asm__ volatile ("msr cntv_ctl_el0, %0\nisb" : : "r" (2ULL));
							if (act < 0) {
								c0_psci_on = 0;
								core0_gic_disarm_to_wfe(&c0gic, orig_cntk);
							} else {
								/* Drain pending SGI 2 / PPI 27 via ICC_IAR1_EL1 + EOI (DAIF.I stays 1). */
								uint64_t wake_now = READ_SYSREG(CNTVCT_EL0);
								int got_sgi = 0;

								for (int d = 0; d < 8; d++) {
									uint64_t iar = READ_SYSREG(S3_0_C12_C12_0);
									uint32_t intid = (uint32_t)(iar & 0xffffffu);

									if (intid >= 1020u) {
										break;
									}
									if (intid == CORE0_GIC_SGI_WAKE) {
										got_sgi = 1;
									}
									__asm__ volatile ("msr S3_0_C12_C12_1, %0\nisb" : : "r" (iar));
									if (core0_account_irq_pure(&c0sm, intid, wake_now, freq) != 0) {
										c0_psci_on = 0;
										core0_gic_disarm_to_wfe(&c0gic, orig_cntk);
										break;
									}
								}
								if (got_sgi && c0_psci_on) {
									/* Re-enable Event Stream for fast burst WFE hysteresis. */
									__asm__ volatile ("msr cntkctl_el1, %0\nisb" : :
									    "r" ((orig_cntk & ~(0xfull << 4)) | (15ull << 4) | (1ull << 2)));
								}
							}
							core0_sync_telemetry(&c0sm, 0u);
							if (block_enabled && block_poll()) {
								ufs_hot = 64;
								last_ufs_at = READ_SYSREG(CNTVCT_EL0);
							}
						}
					}
				}
			} else {
				/* UFS idle: park core 0 in WFE (woken <50ns by redwood_ufs SEV, or 3.41ms event stream) */
				for (int k = 0; k < 25; k++) {
					__asm__ volatile ("wfe" ::: "memory");
					if (block_enabled && block_poll()) {
						ufs_hot = 64;
						last_ufs_at = READ_SYSREG(CNTVCT_EL0);
						break;
					}
					flush_dcache((uint64_t)(uintptr_t)&other_cpu_done, (uint64_t)(uintptr_t)&other_cpu_done + 8);
					if (other_cpu_done) {
						break;
					}
				}
			}
		} else {
			if (block_enabled) {
				if (block_poll()) {
					last_ufs_at = READ_SYSREG(CNTVCT_EL0);
				}
			}
			usb_poll_command();
			if (block_enabled) {
				/*
				 * The pause is spent looking at the kernel's mailbox: with one look a pass, a
				 * request waited 60-75 us on average before this core noticed it, more than a
				 * 4 KB ReadBlocks takes (27 us). Same length of pause as below.
				 */
				for (int k = 0; k < 64; k++) {
					if (block_poll()) {
						last_ufs_at = READ_SYSREG(CNTVCT_EL0);
					}
					for (volatile int i = 0; i < 300; i++) {
					}
				}
			} else {
				for (volatile int i = 0; i < 20000; i++) {
				}
			}
		}
	}
	running_live = NULL;

	if (watching_only) {
		core0_sync_telemetry(&c0sm, 0u);
		core0_gic_restore(&c0gic, core0_gicr_pa);
		__asm__ volatile ("msr cntkctl_el1, %0\nisb" : : "r" (orig_cntk));
		__asm__ volatile ("msr S3_0_C12_C12_7, %0\nisb" : : "r" (group1));
		__asm__ volatile ("msr daif, %0" : : "r" (daif));
	}
	if (c0sm.mode >= 1u) {
		print("core0_idle: mode=%d fb=%d c4=%d cl5=%d sgi=%d tmr=%d err=%d(%x) stray=%d\n",
		    (uint64_t)c0sm.mode, (uint64_t)c0sm.fallback, c0sm.c4_ok, c0sm.cl5_ok,
		    c0sm.sgi_wakes, c0sm.tmr_wakes, c0sm.psci_errs, (uint64_t)c0sm.last_err, c0sm.stray_irqs);
	}
	/* hakios: report the core-200 PAC probe (written by the stub with its caches off) */
	flush_dcache((uint64_t)(uintptr_t)&other_cpu_probe_key0, (uint64_t)(uintptr_t)&other_cpu_probe_key0 + 8);
	flush_dcache((uint64_t)(uintptr_t)&other_cpu_probe_key1, (uint64_t)(uintptr_t)&other_cpu_probe_key1 + 8);
	flush_dcache((uint64_t)(uintptr_t)&other_cpu_probe_autia, (uint64_t)(uintptr_t)&other_cpu_probe_autia + 8);
	print("pac: CORE200-PROBEv6 pacib_zero=%x pacib_real=%x pacia_zero=%x (fault lr 1aac2370073e3604)\n",
	    other_cpu_probe_key0, other_cpu_probe_key1, other_cpu_probe_autia);
	return status;
}

/* ------------------------------------------------------------------------ */
/* Hypervisor watchdog (Qualcomm "Haven" virtual watchdog, SMC interface as  */
/* used by Linux drivers/virt/haven/hh_virt_wdt.c). Armed for the whole stay */
/* in the loader and the kernel: any hang ends in a reset without a human.   */

#define VIRT_WDT_CONTROL   0x86000005u
#define VIRT_WDT_STATUS    0x86000006u
#define VIRT_WDT_PET       0x86000007u
#define VIRT_WDT_SET_TIME  0x86000008u
#define WDT_BITE_MS        30000u

static const struct platform *PLAT;
static int wdt_armed;

static uint64_t smc_x3;             /* the fourth argument register, for the one call that has one */

static uint64_t
smc_call(uint64_t id, uint64_t a1, uint64_t a2, uint64_t *r1, uint64_t *r2)
{
	register uint64_t x0 __asm__("x0") = id;
	register uint64_t x1 __asm__("x1") = a1;
	register uint64_t x2 __asm__("x2") = a2;
	register uint64_t x3 __asm__("x3") = smc_x3;

	__asm__ volatile ("smc #0" : "+r" (x0), "+r" (x1), "+r" (x2), "+r" (x3)
                : : "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17");
	if (r1 != NULL) {
		*r1 = x1;
	}
	if (r2 != NULL) {
		*r2 = x2;
	}
	return x0;
}

static void
wdt_pet(void)
{
	uint64_t freq = READ_SYSREG(CNTFRQ_EL0);

	if (wdt_armed && READ_SYSREG(CNTVCT_EL0) - host_last_cmd < HOST_SILENCE_SECONDS * freq) {
		smc_call(VIRT_WDT_PET, 0, 0, NULL, NULL);
	}
}

/* Change the time to the bite, and start counting again. The hypervisor takes 16 bits of milliseconds. */
static void
wdt_set_ms(uint64_t ms)
{
	if (ms > 65000) {
		ms = 65000;
	}
	if (wdt_armed) {
		smc_call(VIRT_WDT_SET_TIME, ms, ms, NULL, NULL);
		smc_call(VIRT_WDT_PET, 0, 0, NULL, NULL);
	}
}

/* Unconditional Haven VIRT_WDT warm reset (preserves 0xE4A00000 ramoops; avoids EfiResetCold clearing DRAM and EfiResetWarm 30s ASSERT). */
static void __attribute__((noreturn))
wdt_fast_reset(uint64_t wait_ms)
{
	if (wait_ms > 65000ULL) {
		wait_ms = 65000ULL;
	}
	if (plat_is_sm8750(PLAT)) {
		uint64_t r_time = smc_call(VIRT_WDT_SET_TIME, wait_ms, wait_ms, NULL, NULL);
		uint64_t r_ctl = smc_call(VIRT_WDT_CONTROL, 3ULL, 0ULL, NULL, NULL);
		uint64_t r_pet = smc_call(VIRT_WDT_PET, 0ULL, 0ULL, NULL, NULL);

		if (r_time == 0ULL && r_ctl == 0ULL && r_pet == 0ULL) {
			uint64_t freq = READ_SYSREG(CNTFRQ_EL0);
			uint64_t start = READ_SYSREG(CNTVCT_EL0);
			uint64_t timeout;

			if (freq == 0ULL) {
				freq = 19200000ULL;
			}
			timeout = 5ULL * freq;
			while (READ_SYSREG(CNTVCT_EL0) - start < timeout) {
				__asm__ volatile ("yield");
			}
		}
	}
	ST->rt->reset_system(0 /* EfiResetCold */, 0, 0, NULL);
	for (;;) {
	}
}

static void
wdt_arm(void)
{
	uint64_t ctl = 0, since = 0;

	if (PLAT == &platform_qemu_virt || (plat_is_sm8750(PLAT) && getenv_wdt_off)) {
		return; /* SMC is not routed anywhere useful on QEMU virt */
	}
	uint64_t st = smc_call(VIRT_WDT_STATUS, 0, 0, &ctl, &since);
	uint64_t r_time = smc_call(VIRT_WDT_SET_TIME, WDT_BITE_MS, WDT_BITE_MS, NULL, NULL);
	uint64_t r_ctl = smc_call(VIRT_WDT_CONTROL, 3, 0, NULL, NULL);
	uint64_t r_pet = smc_call(VIRT_WDT_PET, 0, 0, NULL, NULL);
	print("watchdog: status ret=%x ctl=%x since_pet=%x; set_time=%x enable=%x pet=%x\n", st, ctl, since, r_time,
	    r_ctl, r_pet);
	wdt_armed = (r_pet == 0);
	host_last_cmd = READ_SYSREG(CNTVCT_EL0);
}

/* ------------------------------------------------------------------------ */
/* UEFI exception hook: put the fault into the log instead of on the screen  */

extern char __ImageBase;

static void EFIAPI
exception_handler(int64_t type, uint64_t *ctx)
{
	print("\nUEFI EXCEPTION type=%d elr=%x esr=%x far=%x lr=%x sp=%x spsr=%x\n", (uint64_t)type, ctx[EXC_CTX_ELR],
	    ctx[EXC_CTX_ESR], ctx[EXC_CTX_FAR], ctx[EXC_CTX_LR], ctx[EXC_CTX_SP], ctx[EXC_CTX_SPSR]);
	print("loader image base %x (elr offset %x)\n", (uint64_t)(uintptr_t)&__ImageBase,
	    ctx[EXC_CTX_ELR] - (uint64_t)(uintptr_t)&__ImageBase);
	nx789j_flush_and_reset();
}

static void
install_exception_hook(void)
{
	static const efi_guid cpu_guid = EFI_CPU_ARCH_GUID;
	efi_cpu_arch *cpu;

	if (EFI_ERROR(BS->locate_protocol(&cpu_guid, NULL, (void **)&cpu))) {
		return;
	}
	for (int64_t type = 0; type <= 3; type += 3) { /* synchronous, SError */
		cpu->register_interrupt_handler(cpu, type, NULL);
		efi_status s = cpu->register_interrupt_handler(cpu, type, exception_handler);
		if (EFI_ERROR(s)) {
			print("exception hook %d: status %x\n", (uint64_t)type, s);
		}
	}
}

/* ------------------------------------------------------------------------ */
/* Payload                                                                  */

struct payload_info {
	const uint8_t *kernel;
	const uint8_t *ramdisk;
	uint32_t ramdisk_size;
	const char *cmdline;
	uint64_t checkpoint;
	uint64_t forced_base;
	uint64_t resident_rd;           /* size of a root image the host put at the resident address */
	int usb_mode;
};

static uint64_t
parse_number(const char *c, unsigned base)
{
	uint64_t v = 0;
	for (; *c; c++) {
		uint64_t d = (*c >= '0' && *c <= '9') ? (uint64_t)(*c - '0') : (*c >= 'a' && *c <= 'f') ? (uint64_t)(*c - 'a' + 10) : 16;
		if (d >= base) {
			break;
		}
		v = v * base + d;
	}
	return v;
}

static int
parse_payload(struct payload_info *pi, int verbose)
{
	struct payload_header *ph = (struct payload_header *)PAYLOAD_BASE;

	memset(pi, 0, sizeof(*pi));
	pi->cmdline = "";
	if (ph->magic != PAYLOAD_MAGIC) {
		print("no payload at %x (magic %x)\n", PAYLOAD_BASE, (uint64_t)ph->magic);
		return 0;
	}
	const uint8_t *p = (const uint8_t *)(ph + 1), *pend = p + ph->size;
	while (p + sizeof(struct payload_entry) <= pend) {
		const struct payload_entry *e = (const struct payload_entry *)p;
		const char *text = (const char *)(p + sizeof(*e));
		if (e->name[0] == 0) {
			break;
		}
		if (verbose) {
			print("payload entry '%s' size %x\n", e->name, (uint64_t)e->size);
		}
		if (str_eq(e->name, "ramdisk")) {
			pi->ramdisk = p + sizeof(*e);             /* becomes /dev/md0, the root device */
			pi->ramdisk_size = e->size;
		} else if (str_eq(e->name, "kernel")) {
			pi->kernel = p + sizeof(*e);
		} else if (str_eq(e->name, "cmdline")) {
			pi->cmdline = text;
		} else if (str_eq(e->name, "physbase")) {
			pi->forced_base = parse_number(text, 16); /* testing aid; must be free RAM */
		} else if (str_eq(e->name, "rdres")) {
			pi->resident_rd = parse_number(text, 16); /* e.g. loaded there by QEMU; see RESIDENT_RD_OFFSET */
		} else if (str_eq(e->name, "checkpoint")) {
			pi->checkpoint = parse_number(text, 10);  /* where the kernel should stop and come back */
		} else if (str_eq(e->name, "usb")) {
			pi->usb_mode = 1;                         /* stay in the loader and take commands over USB */
		}
		p += sizeof(*e) + ((e->size + 15) & ~15u);
	}
	return 1;
}

/* ------------------------------------------------------------------------ */
/* NVRAM image                                                              */
/*                                                                          */
/* iBoot hands the kernel a copy of the NVRAM contents in CHRP format       */
/* (iokit/Kernel/IONVRAMCHRPHandler.cpp). There is no NVRAM here, so build  */
/* an image with a valid header and one empty "common" partition.           */

static void
nvram_chrp_header(uint8_t *h, uint8_t sig, uint32_t bytes, const char *name)
{
	uint16_t blocks = (uint16_t)(bytes / 16), sum;

	memset(h, 0, 16);
	h[0] = sig;
	h[2] = (uint8_t)blocks;
	h[3] = (uint8_t)(blocks >> 8);
	memcpy(h + 4, name, str_len(name));
	/* checksum over signature, length and name, folded to 8 bits */
	sum = h[0];
	for (int i = 2; i < 16; i++) {
		sum += h[i];
	}
	while (sum > 0xff) {
		sum = (sum & 0xff) + (sum >> 8);
	}
	h[1] = (uint8_t)sum;
}

static void
build_nvram_image(uint8_t *image)
{
	uint32_t lo = 1, hi = 0, generation = 1;

	memset(image, 0, NVRAM_BANK_SIZE);
	nvram_chrp_header(image, 0x5a, 0x20, "nvram");                           /* Apple header: 32 bytes */
	nvram_chrp_header(image + 0x20, 0x70, NVRAM_BANK_SIZE - 0x20, "common"); /* the rest: common partition */
	memcpy(image + 20, &generation, 4);
	/* Adler-32 over everything after the checksum field itself */
	for (uint32_t i = 20; i < NVRAM_BANK_SIZE; i++) {
		lo = (lo + image[i]) % 65521;
		hi = (hi + lo) % 65521;
	}
	uint32_t adler = (hi << 16) | lo;
	memcpy(image + 16, &adler, 4);
}

/* ------------------------------------------------------------------------ */
/* Running the kernel                                                       */

static efi_gop *GOP;
/* The display handed to the kernel: the firmware's, or one we set up ourselves (QEMU). base 0 = none. */
static struct {
	uint64_t base;
	uint32_t width, height, stride;
} SCREEN;
static uint64_t win_base, win_size; /* XNU's physical memory window, claimed once */
static uint64_t resident_rd_size;   /* root image kept at win_base + RESIDENT_RD_OFFSET, 0 if none */
static uint64_t download_ramdisk_patch; /* "oem ramdisk patch": where the next download goes in it */
#define RAMDISK_CRC_CHUNK (256ULL << 20)
static char last_result[64] = "idle";

static void
set_result(const char *what, uint64_t a, uint64_t b)
{
	uint32_t saved = log_len;
	uint32_t start = log_len;
	print("%s %d %x", what, a, b);
	uint32_t n = log_len - start;
	if (n > sizeof(last_result) - 1) {
		n = sizeof(last_result) - 1;
	}
	memcpy(last_result, log_buf + start, n);
	last_result[n] = 0;
	log_len = saved;
}

/* Every range of the firmware's memory map of 1 MB or more, and the total of each type. */
static void
print_memory_map(void)
{
	static uint8_t map_buf[65536];
	uint64_t map_size = sizeof(map_buf), map_key, desc_size, totals[16];
	uint32_t desc_ver;

	if (EFI_ERROR(BS->get_memory_map(&map_size, map_buf, &map_key, &desc_size, &desc_ver)) ||
	    desc_size < sizeof(efi_memory_descriptor)) {
		print("GetMemoryMap failed\n");
		return;
	}
	memset(totals, 0, sizeof(totals));
	print("memory map (type 7 = free, 1/2 = loader, 3/4 = boot services, 5/6 = runtime, 0 = reserved):\n");
	for (uint64_t off = 0; off < map_size; off += desc_size) {
		efi_memory_descriptor *d = (efi_memory_descriptor *)(map_buf + off);

		if (d->type < 16) {
			totals[d->type] += d->pages << 12;
		}
		if (d->pages >= 256) {
			print("  %x - %x  type %d  %d MB\n", d->phys_start, d->phys_start + (d->pages << 12), (uint64_t)d->type,
			    d->pages >> 8);
		}
	}
	for (int t = 0; t < 16; t++) {
		if (totals[t] != 0) {
			print("  total of type %d: %d MB\n", (uint64_t)t, totals[t] >> 20);
		}
	}
}

#define LOW_DMA_SIZE        0x8000000ULL    /* 128 MB: the sound (64 KiB), the Wi-Fi chip's firmware, its memory and rings, the driver's buffers (124 MB from 4 MB on; 60 ran out before the first receive buffers: run wifi22) */
static uint64_t low_dma;

/* W81_RAM_WINDOW_PURE_START */
#define W81_MAX_CONV_SPANS  128u

struct loader_mem_span_w81 {
	uint64_t base;
	uint64_t size;
};

/*
 * Parse optional boot-arg escape hatch "maxmem_mb=<MB>" (0 = unset / auto full capacity).
 * Allows zero-rebuild fallback (e.g. maxmem_mb=7936 -> exact 7.75 GiB legacy window) with
 * zero default cmdline byte overhead.
 */
static uint64_t
loader_parse_maxmem_mb_w81(const char *cmdline)
{
	uint64_t found = 0ULL;

	if (cmdline == NULL) {
		return 0ULL;
	}
	for (const char *c = cmdline; *c != '\0'; c++) {
		static const char key[11] = "maxmem_mb=";
		int match = 1;

		if (c != cmdline && c[-1] != ' ') {
			continue;
		}
		for (int i = 0; i < 10; i++) {
			if (c[i] != key[i]) {
				match = 0;
				break;
			}
		}
		if (!match) {
			continue;
		}
		const char *p = c + 10;
		if (*p < '0' || *p > '9') {
			continue;
		}
		uint64_t val = 0ULL;
		while (*p >= '0' && *p <= '9') {
			uint64_t digit = (uint64_t)(*p - '0');
			if (val > MAXMEM_MB_MAX_W81) {
				val = MAXMEM_MB_MAX_W81 + 1ULL;
			} else {
				val = val * 10ULL + digit;
			}
			p++;
		}
		if (*p != '\0' && *p != ' ') {
			continue;
		}
		if (val == 0ULL) {
			found = 0ULL;
		} else if (val < MAXMEM_MB_MIN_W81) {
			found = MAXMEM_MB_MIN_W81;
		} else if (val > MAXMEM_MB_MAX_W81) {
			found = MAXMEM_MB_MAX_W81;
		} else {
			found = val;
		}
	}
	return found;
}

/*
 * Clamp a candidate contiguous RAM window to the active ceiling (default MAX_MEM_SIZE, or
 * explicit maxmem_mb_arg within [256, 16384] MiB) and round down to base_align (32 MiB).
 */
static uint64_t
loader_clamp_window_size_w81(uint64_t avail_size, uint64_t default_cap,
    uint64_t maxmem_mb_arg, uint64_t base_align)
{
	if (base_align == 0ULL || (base_align & (base_align - 1ULL)) != 0ULL) {
		return 0ULL;
	}
	uint64_t cap = default_cap;
	if (maxmem_mb_arg != 0ULL) {
		uint64_t mb = maxmem_mb_arg;
		if (mb < MAXMEM_MB_MIN_W81) {
			mb = MAXMEM_MB_MIN_W81;
		} else if (mb > MAXMEM_MB_MAX_W81) {
			mb = MAXMEM_MB_MAX_W81;
		}
		cap = mb << 20;
	}
	uint64_t out = avail_size > cap ? cap : avail_size;
	out &= ~(base_align - 1ULL);
	return out;
}

static void
loader_trim_and_align_span_w81(uint64_t lo, uint64_t hi, uint64_t pay_lo, uint64_t pay_hi,
    uint64_t base_align, uint64_t *out_base, uint64_t *out_size)
{
	*out_base = 0ULL;
	*out_size = 0ULL;
	if (hi <= lo || base_align == 0ULL || (base_align & (base_align - 1ULL)) != 0ULL) {
		return;
	}
	/* Stay clear of the reserved payload region if UEFI reports it as conventional RAM. */
	if (pay_hi > pay_lo && lo < pay_hi && hi > pay_lo) {
		uint64_t left = pay_lo > lo ? (pay_lo - lo) : 0ULL;
		uint64_t right = hi > pay_hi ? (hi - pay_hi) : 0ULL;
		if (left > right) {
			hi = pay_lo;
		} else {
			lo = pay_hi;
		}
	}
	uint64_t mask = base_align - 1ULL;
	if (lo > (~0ULL - mask)) {
		return;
	}
	lo = (lo + mask) & ~mask;
	hi &= ~mask;
	if (hi > lo) {
		*out_base = lo;
		*out_size = hi - lo;
	}
}

/*
 * Select both the largest contiguous EfiConventionalMemory window after coalescing adjacent
 * descriptors (best_merged) and the largest single uncoalesced descriptor (best_single) for
 * fail-safe fallback if a non-standard UEFI rejects cross-descriptor AllocateAddress.
 */
static void
loader_select_window_spans_w81(const struct loader_mem_span_w81 *raw_spans, uint32_t count,
    uint64_t pay_lo, uint64_t pay_hi, uint64_t base_align,
    struct loader_mem_span_w81 *scratch, uint32_t scratch_cap,
    struct loader_mem_span_w81 *best_merged, struct loader_mem_span_w81 *best_single)
{
	best_merged->base = 0ULL;
	best_merged->size = 0ULL;
	best_single->base = 0ULL;
	best_single->size = 0ULL;

	if (raw_spans == NULL || count == 0u || scratch == NULL || scratch_cap == 0u) {
		return;
	}
	uint32_t n = 0u;
	for (uint32_t i = 0u; i < count; i++) {
		uint64_t lo = raw_spans[i].base;
		uint64_t sz = raw_spans[i].size;
		if (sz == 0ULL || lo > (~0ULL - sz)) {
			continue;
		}
		uint64_t hi = lo + sz;
		uint64_t s_base = 0ULL, s_size = 0ULL;
		loader_trim_and_align_span_w81(lo, hi, pay_lo, pay_hi, base_align, &s_base, &s_size);
		if (s_size > best_single->size) {
			best_single->base = s_base;
			best_single->size = s_size;
		}
		if (n < scratch_cap) {
			scratch[n].base = lo;
			scratch[n].size = sz;
			n++;
		} else {
			/* Keep the largest scratch_cap spans so huge blocks are never evicted by fragments. */
			uint32_t min_idx = 0u;
			for (uint32_t j = 1u; j < n; j++) {
				if (scratch[j].size < scratch[min_idx].size) {
					min_idx = j;
				}
			}
			if (sz > scratch[min_idx].size) {
				scratch[min_idx].base = lo;
				scratch[min_idx].size = sz;
			}
		}
	}
	if (n == 0u) {
		return;
	}
	/* Insertion sort by base address ascending. */
	for (uint32_t i = 1u; i < n; i++) {
		struct loader_mem_span_w81 key = scratch[i];
		uint32_t j = i;
		while (j > 0u && scratch[j - 1u].base > key.base) {
			scratch[j] = scratch[j - 1u];
			j--;
		}
		scratch[j] = key;
	}
	/* Coalesce adjacent/overlapping spans and evaluate each contiguous run. */
	uint64_t run_lo = scratch[0].base;
	uint64_t run_hi = scratch[0].base + scratch[0].size;
	for (uint32_t i = 1u; i < n; i++) {
		uint64_t lo = scratch[i].base;
		uint64_t hi = lo + scratch[i].size;
		if (lo <= run_hi) {
			if (hi > run_hi) {
				run_hi = hi;
			}
		} else {
			uint64_t m_base = 0ULL, m_size = 0ULL;
			loader_trim_and_align_span_w81(run_lo, run_hi, pay_lo, pay_hi, base_align, &m_base, &m_size);
			if (m_size > best_merged->size) {
				best_merged->base = m_base;
				best_merged->size = m_size;
			}
			run_lo = lo;
			run_hi = hi;
		}
	}
	uint64_t m_base = 0ULL, m_size = 0ULL;
	loader_trim_and_align_span_w81(run_lo, run_hi, pay_lo, pay_hi, base_align, &m_base, &m_size);
	if (m_size > best_merged->size) {
		best_merged->base = m_base;
		best_merged->size = m_size;
	}
}
/* W81_RAM_WINDOW_PURE_END */

static int
choose_window(const struct payload_info *pi)
{
	static uint8_t map_buf[65536];
	static struct loader_mem_span_w81 raw_spans[W81_MAX_CONV_SPANS];
	static struct loader_mem_span_w81 sort_spans[W81_MAX_CONV_SPANS];
	uint64_t map_size = sizeof(map_buf), map_key, desc_size;
	uint32_t desc_ver;
	uint64_t best_base = 0, best_size = 0;
	uint64_t pay_lo = PAYLOAD_BASE, pay_hi = PAYLOAD_BASE + PAYLOAD_MAX_SIZE;
	uint32_t span_count = 0u;
	struct loader_mem_span_w81 best_merged, best_single;

	if (win_size != 0) {
		return 1;
	}
	if (EFI_ERROR(BS->get_memory_map(&map_size, map_buf, &map_key, &desc_size, &desc_ver)) ||
	    desc_size < sizeof(efi_memory_descriptor)) {
		print("GetMemoryMap failed\n");
		return 0;
	}
	for (uint64_t off = 0; off < map_size; off += desc_size) {
		efi_memory_descriptor *d = (efi_memory_descriptor *)(map_buf + off);
		if (d->type != EfiConventionalMemory || d->pages == 0) {
			continue;
		}
		uint64_t lo = d->phys_start;
		uint64_t sz = d->pages << 12;
		if (lo > (~0ULL - sz)) {
			continue;
		}
		if (span_count < W81_MAX_CONV_SPANS) {
			raw_spans[span_count].base = lo;
			raw_spans[span_count].size = sz;
			span_count++;
		} else {
			uint32_t min_idx = 0u;
			for (uint32_t j = 1u; j < span_count; j++) {
				if (raw_spans[j].size < raw_spans[min_idx].size) {
					min_idx = j;
				}
			}
			if (sz > raw_spans[min_idx].size) {
				raw_spans[min_idx].base = lo;
				raw_spans[min_idx].size = sz;
			}
		}
	}
	loader_select_window_spans_w81(raw_spans, span_count, pay_lo, pay_hi, BASE_ALIGN,
	    sort_spans, W81_MAX_CONV_SPANS, &best_merged, &best_single);
	print("largest free block %x size %x (single %x size %x)\n",
	    best_merged.base, best_merged.size, best_single.base, best_single.size);

	uint64_t maxmem_mb = loader_parse_maxmem_mb_w81(pi->cmdline);
	if (pi->forced_base != 0) {
		best_base = pi->forced_base;
		best_size = loader_clamp_window_size_w81(MAX_MEM_SIZE, MAX_MEM_SIZE, maxmem_mb, BASE_ALIGN);
	} else {
		best_base = best_merged.base;
		best_size = loader_clamp_window_size_w81(best_merged.size, MAX_MEM_SIZE, maxmem_mb, BASE_ALIGN);
	}
	if (maxmem_mb != 0ULL) {
		print("ram window: maxmem_mb=%d -> %x (%d MB)\n", maxmem_mb, best_size, best_size >> 20);
	}
	if (best_size == 0ULL) {
		print("no usable RAM window found\n");
		return 0;
	}
	/* UEFI stays alive while the kernel runs, so the kernel must own all of its window. */
	uint64_t claim = best_base;
	efi_status s = BS->allocate_pages(AllocateAddress, EfiLoaderData, best_size >> 12, &claim);
	print("phys window %x size %x (%d MB), claim status %x\n", best_base, best_size, best_size >> 20, s);
	if (EFI_ERROR(s) && pi->forced_base == 0 && best_single.size != 0ULL &&
	    (best_single.base != best_base || best_single.size != best_merged.size)) {
		uint64_t fb_base = best_single.base;
		uint64_t fb_size = loader_clamp_window_size_w81(best_single.size, MAX_MEM_SIZE, maxmem_mb, BASE_ALIGN);
		if (fb_size != 0ULL) {
			claim = fb_base;
			s = BS->allocate_pages(AllocateAddress, EfiLoaderData, fb_size >> 12, &claim);
			print("phys window fallback %x size %x (%d MB), claim status %x\n", fb_base, fb_size, fb_size >> 20, s);
			if (!EFI_ERROR(s)) {
				best_base = fb_base;
				best_size = fb_size;
			}
		}
	}
	if (EFI_ERROR(s)) {
		return 0;
	}
	win_base = best_base;
	win_size = best_size;
	/*
	 * Memory below 4 GB for devices that take only 32-bit addresses (the audio DSP's buffers): every
	 * page of the kernel's window is above. Once, kept for the kernel (UEFI stays alive), and handed to
	 * it as boot-arg lowdma=<address> (LOW_DMA_SIZE bytes).
	 */
	if (low_dma == 0) {
		uint64_t at = 0xFFFFFFFFULL;
		if (EFI_ERROR(BS->allocate_pages(AllocateMaxAddress, EfiLoaderData, LOW_DMA_SIZE >> 12, &at))) {
			at = 0;
		}
		low_dma = at;
		print("low DMA memory %x\n", low_dma);
	}
	return 1;
}

/*
 * Pointer authentication of the kernel image.
 *
 * An -arch arm64e kernel has pointers in it that carry a __ptrauth qualifier -- C++ vtables, the
 * syscall table, and the fields XNU declares with XNU_PTRAUTH_SIGNED_PTR -- and the linker writes
 * those as chained "auth" fixups: what is in the file has to be signed, before the kernel runs,
 * with the key of the field it lives in.  Only the loader can do that here: dyld does it for user
 * processes, Apple's kernelcache generator for device kernels, and both have the keys.
 *
 * So the loader makes the five keys (pac_std_keys, the kernel's own section, filled in here),
 * programs them into the CPU, and signs the chains with them.  The kernel loads the same keys from
 * that section when it starts (PAC_INIT_KEY_STATE, osfmk/arm64/pac_std_asm.h) and signs and
 * authenticates with them from then on.  Keys are random per boot; the section is 80 bytes of the
 * kernel's __DATA, in a section of its own so that no symbols are needed to find it.
 */

static uint64_t
pac_mix64(uint64_t *state)
{
	uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);

	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
	return z ^ (z >> 31);
}

/* ptrauth_sign_unauthenticated(value, key, modifier), key as in the fixup: 0 IA, 1 IB, 2 DA, 3 DB */
static uint64_t
pac_sign(uint64_t value, uint64_t modifier, uint32_t key)
{
	uint64_t v = value;

	switch (key) {
	case 0:
		__asm__ volatile(".arch_extension pauth\n\tpacia %0, %1" : "+r"(v) : "r"(modifier));
		break;
	case 1:
		__asm__ volatile(".arch_extension pauth\n\tpacib %0, %1" : "+r"(v) : "r"(modifier));
		break;
	case 2:
		__asm__ volatile(".arch_extension pauth\n\tpacda %0, %1" : "+r"(v) : "r"(modifier));
		break;
	default:
		__asm__ volatile(".arch_extension pauth\n\tpacdb %0, %1" : "+r"(v) : "r"(modifier));
		break;
	}
	return v;
}

static void
pac_program_keys(const uint64_t *k)
{
	__asm__ volatile(
		".arch_extension pauth\n\t"
		"msr APIAKeyLo_EL1, %0\n\tmsr APIAKeyHi_EL1, %1\n\t"
		"msr APIBKeyLo_EL1, %2\n\tmsr APIBKeyHi_EL1, %3\n\t"
		"msr APDAKeyLo_EL1, %4\n\tmsr APDAKeyHi_EL1, %5\n\t"
		"msr APDBKeyLo_EL1, %6\n\tmsr APDBKeyHi_EL1, %7\n\t"
		"msr APGAKeyLo_EL1, %8\n\tmsr APGAKeyHi_EL1, %9\n\t"
		"isb"
		:
		: "r"(k[0]), "r"(k[1]), "r"(k[2]), "r"(k[3]), "r"(k[4]),
		  "r"(k[5]), "r"(k[6]), "r"(k[7]), "r"(k[8]), "r"(k[9]));
}

/*
 * SCTLR_EL1.EnIA/EnIB/EnDA/EnDB: without them the signing instructions execute as NOPs.  The bit
 * positions are architectural (ARM DDI 0487, SCTLR_EL1): EnIA 31, EnIB 30, EnDA 27, EnDB 13 -- not
 * 29/28, which are LSMAOE/nTLSMD (RES1).  The kernel enables the same four bits (proc_reg.h,
 * HAS_STD_PAC); the two have to agree or the loader signs with a key the kernel does not use.
 */
static void
pac_enable(void)
{
	uint64_t sctlr;

	__asm__ volatile("mrs %0, SCTLR_EL1" : "=r"(sctlr));
	sctlr |= (1ULL << 31) | (1ULL << 30) | (1ULL << 27) | (1ULL << 13);
	__asm__ volatile("msr SCTLR_EL1, %0\n\tisb" : : "r"(sctlr));
}

/*
 * The signature of a pointer depends on the translation regime it names: for a TTBR1 (high) address
 * like every pointer in the kernel image, on TCR_EL1.T1SZ (the size of the high half, which fixes
 * where the PAC bits sit) and on TBI1/TBID1 (whether the top byte is the PAC or is ignored).  The
 * loader runs under the firmware's TCR, whose T1SZ and TBI differ from the kernel's, so a pointer
 * signed here would not authenticate once the kernel installs its own TCR -- the first such
 * authentication faults (FPAC) before the kernel prints a line.  Match the kernel's TTBR1 fields
 * before signing.  The values here are not guesses: they are read straight out of the TCR_EL1 that
 * the kernel's common_start loads (disassembled from this build's mach.*: movk-assembled
 * 0x0008_0022_a51a_251a), so T1SZ=26, TBI1=0, TBID1=0.
 *
 * TBI1/TBID1 fix the placement of the PAC field in a TTBR1 (kernel) pointer.  With TBI1=1 the top
 * byte is ignored and the IA PAC sits only in [54:T1SZ]; with TBI1=0 the top byte is part of the
 * address, so the PAC extends into [63:56] as well.  This bcm2837 build does NOT define
 * CONFIG_KERNEL_TBI, so the kernel runs TBI1=0 and its blraa authenticates an IA pointer with the PAC
 * spread across the top byte too.  If the loader signs under TBI1=1 it writes the PAC only in the low
 * field and leaves the top byte 0xff, so the kernel's autia -- which also checks the top byte -- sees
 * a wrong PAC there and faults.  Data (DA) pointers never exposed this because XNU_PTRAUTH_DATA_PTRS_
 * PLAIN leaves them unsigned, so static_if_init's blraa is the first real auth.  A CPU without
 * FEAT_FPAC (QEMU cortex-a710) does not model TBI-dependent PAC placement and tolerated the mismatch;
 * a real FPAC core (Oryon) faults.  TBID1 is likewise 0 (TCR_TBID1_ENABLE is non-zero only for
 * HAS_APPLE_PAC).  The loader itself only ever reads and writes low (TTBR0) addresses, so leaving the
 * TTBR0 fields alone keeps its own accesses working.  Returns the TCR as it was.
 */
static uint64_t
pac_match_kernel_tcr(void)
{
	uint64_t tcr, was;

	__asm__ volatile("mrs %0, TCR_EL1" : "=r"(tcr));
	was = tcr;
	tcr &= ~(0x3FULL << 16);     /* T1SZ */
	tcr |= (26ULL << 16);        /* T1SZ_BOOT */
	tcr &= ~(1ULL << 38);        /* TBI1=0:  kernel does not define CONFIG_KERNEL_TBI */
	tcr &= ~(1ULL << 52);        /* TBID1=0: std-PAC kernel (TBID1 is HAS_APPLE_PAC only) */
	__asm__ volatile("msr TCR_EL1, %0\n\tisb" : : "r"(tcr));
	return was;
}

static const struct segment_command_64 *
find_segment(const struct mach_header_64 *mh, const char *name)
{
	const struct load_command *lc = (const struct load_command *)(mh + 1);

	for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize)) {
		if (lc->cmd == LC_SEGMENT_64) {
			const struct segment_command_64 *sg = (const void *)lc;
			const char *sn = sg->segname;
			const char *want = name;
			while (*sn && *sn == *want) {
				sn++;
				want++;
			}
			if (*sn == *want) {
				return sg;
			}
		}
	}
	return NULL;
}

/*
 * Walks one fixup chain, starting at byte offset `off` into segment `sg`, to its end (next == 0),
 * signing auth fixups and resolving plain ones in place.  The slot's link-time virtual address is
 * the address the kernel will authenticate it at (it runs at its link address), so that address --
 * not the loaded physical one -- is what goes into an address-diversified modifier.
 */
static void
pac_sign_chain(const struct segment_command_64 *sg, uint64_t off, uint64_t imgbase, uint64_t slide,
    uint32_t *signed_count, uint32_t *rebased_count, uint32_t *skipped)
{
	for (;;) {
		uint64_t va = sg->vmaddr + off;
		uint64_t *slot = (uint64_t *)(uintptr_t)(va + slide);
		uint64_t raw = *slot;
		uint64_t next = (raw >> 51) & 0x7FF;
		unsigned is_bind = (raw >> 62) & 1;
		unsigned is_auth = (raw >> 63) & 1;

		if (is_bind) {
			/* a standalone kernel image binds nothing; imports_count == 0 is checked first */
			(*skipped)++;
			break;
		}
		if (is_auth) {
			uint64_t target = imgbase + (raw & 0xFFFFFFFFu);
			uint32_t diversity = (uint32_t)((raw >> 32) & 0xFFFF);
			unsigned addr_div = (raw >> 48) & 1;
			uint32_t key = (uint32_t)(raw >> 49) & 3;
			/*
			 * The modifier clang forms at the use site.  Not address-diversified: the
			 * bare 16-bit diversity.  Address-diversified: the slot's own virtual address,
			 * and then -- only when there is a diversity constant -- its top 16 bits
			 * replaced by that constant (a movk at bit 48).  With no constant the whole
			 * 64-bit address is the modifier, so a kernel (TTBR1) address keeps its 0xffff
			 * top; truncating it to 48 bits, as a userland blend would, is the mismatch
			 * that faults every addrDiv pointer that has no constant.
			 */
			uint64_t modifier;
			if (addr_div) {
				modifier = va;
				if (diversity) {
					modifier = (va & 0x0000FFFFFFFFFFFFULL) | ((uint64_t)diversity << 48);
				}
			} else {
				modifier = diversity;
			}
			*slot = pac_sign(target, modifier, key);
			(*signed_count)++;
		} else {
			*slot = imgbase + (raw & ((1ULL << 43) - 1));
			(*rebased_count)++;
		}
		if (next == 0) {
			break;
		}
		off += next * 4;
	}
}

/*
 * Signs the kernel image's chained auth fixups with the keys made here, resolves the plain ones
 * (the image is loaded at the address it was linked for, so they are absolute), and hands the keys
 * to the kernel through its __pac_keys section.  A kernel without that section -- an arm64 one, or
 * one that does not authenticate pointers -- is left alone.
 */
static void
kernel_pac_setup(const uint8_t *file, const struct mach_header_64 *mh, uint64_t slide)
{
	const struct load_command *lc = (const struct load_command *)(mh + 1);
	const struct linkedit_data_command *fixups = NULL;
	const struct segment_command_64 *text = find_segment(mh, "__TEXT");
	uint64_t keys_pa = 0;
	uint64_t imgbase;

	if (text == NULL) {
		print("pac: no __TEXT segment\n");
		return;
	}
	imgbase = text->vmaddr;
	for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize)) {
		if (lc->cmd == LC_SEGMENT_64) {
			const struct segment_command_64 *sg = (const void *)lc;
			const struct section_64 *sc = (const void *)(sg + 1);
			for (uint32_t s = 0; s < sg->nsects; s++, sc++) {
				if (sc->sectname[0] == '_' && sc->sectname[1] == '_' &&
				    sc->sectname[2] == 'p' && sc->sectname[3] == 'a' &&
				    sc->sectname[4] == 'c' && sc->sectname[5] == '_' &&
				    sc->sectname[6] == 'k' && sc->sectname[7] == 'e' &&
				    sc->sectname[8] == 'y' && sc->sectname[9] == 's' &&
				    sc->sectname[10] == 0) {
					keys_pa = sc->addr + slide;
				}
			}
		} else if (lc->cmd == LC_DYLD_CHAINED_FIXUPS) {
			fixups = (const void *)lc;
		}
	}
	if (keys_pa == 0) {
		print("pac: the kernel has no __DATA,__pac_keys section: no keys, nothing to sign\n");
		return;
	}

	uint64_t keys[10];
	uint64_t state;
	__asm__ volatile("mrs %0, CNTPCT_EL0" : "=r"(state));
	state ^= (uint64_t)(uintptr_t)mh >> 4;
	for (int i = 0; i < 10; i++) {
		keys[i] = pac_mix64(&state);
	}
	memcpy((void *)(uintptr_t)keys_pa, keys, sizeof(keys));
	g_probe_keys_pa = keys_pa;      /* hakios: let the core-200 probe read the same block */
	pac_program_keys(keys);
	uint64_t sctlr_before, sctlr_after;
	__asm__ volatile("mrs %0, SCTLR_EL1" : "=r"(sctlr_before));
	pac_enable();
	__asm__ volatile("mrs %0, SCTLR_EL1" : "=r"(sctlr_after));
	uint64_t tcr_before = pac_match_kernel_tcr();
	uint64_t tcr_after;
	__asm__ volatile("mrs %0, TCR_EL1" : "=r"(tcr_after));

	uint32_t signed_count = 0, rebased_count = 0, skipped = 0;
	if (fixups != NULL) {
		const struct chained_fixups_header *hdr = (const void *)(file + fixups->dataoff);
		const uint8_t *starts = (const uint8_t *)hdr + hdr->starts_offset;
		uint32_t seg_count = *(const uint32_t *)starts;
		const uint32_t *seg_info = (const uint32_t *)(starts + 4);

		if (hdr->imports_count != 0) {
			print("pac: %u imported symbols in the kernel image: unsupported, not signing\n",
			    hdr->imports_count);
			return;
		}
		for (uint32_t si = 0; si < seg_count; si++) {
			if (seg_info[si] == 0) {
				continue;
			}
			const struct chained_starts_in_segment *cs =
			    (const void *)(starts + seg_info[si]);
			if (cs->pointer_format != CHAINED_PTR_ARM64E_KERNEL) {
				print("pac: pointer format %u in segment %u: unsupported\n",
				    cs->pointer_format, si);
				continue;
			}
			const struct segment_command_64 *sg = NULL;
			lc = (const struct load_command *)(mh + 1);
			for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize)) {
				if (lc->cmd == LC_SEGMENT_64) {
					const struct segment_command_64 *cand = (const void *)lc;
					if (cand->vmsize != 0 && cand->vmaddr - imgbase == cs->segment_offset) {
						sg = cand;
						break;
					}
				}
			}
			if (sg == NULL) {
				continue;
			}
			for (uint16_t page = 0; page < cs->page_count; page++) {
				uint16_t start = cs->page_start[page];
				uint64_t base = (uint64_t)page * cs->page_size;

				if (start == CHAINED_PTR_START_NONE) {
					continue;
				}
				if (start & CHAINED_PTR_START_MULTI) {
					/* several chains on one page: page_start[idx] is a list of their
					 * starts, the last one flagged CHAINED_PTR_START_LAST */
					uint32_t idx = start & (uint16_t)~CHAINED_PTR_START_MULTI;
					for (;;) {
						uint16_t e = cs->page_start[idx];
						pac_sign_chain(sg, base + (e & (uint16_t)~CHAINED_PTR_START_LAST),
						    imgbase, slide, &signed_count, &rebased_count, &skipped);
						idx++;
						if (e & CHAINED_PTR_START_LAST) {
							break;
						}
					}
					continue;
				}
				pac_sign_chain(sg, base + start, imgbase, slide,
				    &signed_count, &rebased_count, &skipped);
			}
		}
	}
	print("pac: keys IA %x %x IB %x %x GA %x %x\n", keys[0], keys[1], keys[2], keys[3], keys[8], keys[9]);
	/*
	 * hakios: PAC round-trip self-test on THIS hardware, with the kernel's keys + the exact IA
	 * key and modifier the first failing kernel auth uses (static_if_init: blraa x8, #0x2abe).
	 * On real FPAC silicon (Oryon) a failed autia faults; so if we print ROUNDTRIP-OK the loader's
	 * IA sign matches what the kernel's blraa expects (a kernel-side failure is then a key-load /
	 * context problem), and if the loader faults before this line the mismatch is the loader's own
	 * pacia/autia on this CPU.  xpaci-strip is also shown to see the PAC field width.
	 */
	{
		uint64_t v = 0xfffffff007004000ULL;     /* a canonical kernel code VA (TTBR1 high half) */
		uint64_t mod = 0x2abe;
		uint64_t s = v, stripped = 0, a;
		__asm__ volatile(".arch_extension pauth\n\tpacia %0, %1" : "+r"(s) : "r"(mod));
		stripped = s;
		__asm__ volatile(".arch_extension pauth\n\txpaci %0" : "+r"(stripped));
		a = s;
		__asm__ volatile(".arch_extension pauth\n\tautia %0, %1" : "+r"(a) : "r"(mod));
		print("pac: SELFTEST IA mod=%x v=%x signed=%x xpaci=%x authed=%x %s\n",
		    mod, v, s, stripped, a, a == v ? "ROUNDTRIP-OK" : "ROUNDTRIP-FAIL");
	}
	/*
	 * hakios: isolate "key register as programmed" vs "key as the kernel re-loads it from
	 * pac_std_keys memory".  Read the 10 key words back out of the section (exactly what the
	 * kernel's PAC_INIT_KEY_STATE does), compare to what we programmed, re-program from the
	 * read-back copy, and re-check STARTUP[0]'s auth.  If this now faults/poisons, the keys the
	 * kernel loads from memory differ from the ones the image was signed with (memcpy / coherency /
	 * wrong section) -- a core-0-visible bug.  If it still auths, the in-memory keys are correct and
	 * the kernel-side failure is genuinely local to the core the kernel runs on.
	 */
	{
		const uint64_t *mem = (const uint64_t *)(uintptr_t)keys_pa;
		int mism = 0;
		for (int i = 0; i < 10; i++) {
			if (mem[i] != keys[i]) {
				mism++;
			}
		}
		print("pac: KEYMEM mism=%d  mem0=%x mem1=%x (prog0=%x prog1=%x)\n",
		    (uint64_t)mism, mem[0], mem[1], keys[0], keys[1]);
	}
	print("pac: keys made, %x pointers signed, %x rebased, %x skipped\n",
	    (uint64_t)signed_count, (uint64_t)rebased_count, (uint64_t)skipped);
	print("pac: sctlr %x -> %x; tcr %x -> %x\n", sctlr_before, sctlr_after, tcr_before, tcr_after);
	if (skipped != 0) {
		print("pac: WARNING %x fixups left unsigned: the kernel will fail to authenticate them\n",
		    (uint64_t)skipped);
	}
}

/*
 * Load and run the kernel from the payload. Returns when the kernel comes
 * back (panic, checkpoint, early exception); the combined log is staged and
 * written to the log partition. Returns 0 if the kernel could not be started.
 */
static int starts_with(const char *s, const char *prefix);

static int
run_kernel(int have_checkpoint, uint64_t checkpoint)
{
	static uint8_t map_buf[65536];
	uint64_t map_size, map_key, desc_size;
	uint32_t desc_ver;
	struct payload_info pi;

	if (!parse_payload(&pi, 1) || pi.kernel == NULL) {
		print("no kernel in payload\n");
		draw_status_bar(3, 0xFFFF2222U);
		checkpoint_ramoops("[XNULOADER] no_kernel");
		return 0;
	}
	if (!have_checkpoint) {
		checkpoint = pi.checkpoint;
	}
	const uint8_t *kernel = pi.kernel;
	const struct mach_header_64 *mh = (const struct mach_header_64 *)kernel;
	if (mh->magic != MH_MAGIC_64) {
		print("kernel is not a 64-bit Mach-O\n");
		return 0;
	}

	/* --- kernel extent -------------------------------------------------- */
	uint64_t vm_lo = ~0ULL, vm_hi = 0, entry_va = 0;
	const struct load_command *lc = (const struct load_command *)(mh + 1);
	for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize)) {
		if (lc->cmd == LC_SEGMENT_64) {
			const struct segment_command_64 *sg = (const void *)lc;
			if (sg->vmsize == 0) {
				continue;
			}
			if (sg->vmaddr < vm_lo) {
				vm_lo = sg->vmaddr;
			}
			if (sg->vmaddr + sg->vmsize > vm_hi) {
				vm_hi = sg->vmaddr + sg->vmsize;
			}
		} else if (lc->cmd == LC_UNIXTHREAD) {
			/* cmd, cmdsize, flavor, count, x0..x28, fp, lr, sp, pc */
			entry_va = ((const uint64_t *)((const uint8_t *)lc + 16))[32];
		}
	}
	print("kernel va %x..%x entry %x\n", vm_lo, vm_hi, entry_va);
	if (vm_lo < KERNEL_VIRT_BASE + KERNEL_LINK_OFFSET || entry_va == 0) {
		print("unexpected kernel layout\n");
		return 0;
	}
	if (!choose_window(&pi)) {
		draw_status_bar(3, 0xFFFF2222U);
		checkpoint_ramoops("[XNULOADER] no_window");
		return 0;
	}
	draw_status_bar(3, 0xFF00AAFFU);
	checkpoint_ramoops("[XNULOADER] window_ok");

	uint64_t phys_base = win_base;
	uint64_t slide = phys_base - KERNEL_VIRT_BASE; /* pa = va + slide */
	uint64_t kern_lo = vm_lo + slide, kern_hi = (vm_hi + slide + PAGE_SIZE_MAX - 1) & ~(PAGE_SIZE_MAX - 1);
	/* The ramdisk must sit inside the kernel's static mapping, i.e. below topOfKernelData. */
	uint64_t rd_pa = kern_hi;
	uint64_t rd_size = (pi.ramdisk_size + PAGE_SIZE_MAX - 1) & ~(PAGE_SIZE_MAX - 1);
	int rd_resident = 0;
	/* A resident image next to a payload ramdisk: two disks (which is which is decided where the device tree is written). */
	uint64_t rd1_pa = 0, rd1_size = 0;

	if (pi.resident_rd != 0) {
		resident_rd_size = pi.resident_rd;
	}
	if (resident_rd_size != 0) {
		uint64_t res_pa = phys_base + RESIDENT_RD_OFFSET;
		uint64_t res_size = (resident_rd_size + PAGE_SIZE_MAX - 1) & ~(PAGE_SIZE_MAX - 1);

		if (kern_hi + rd_size > res_pa) {
			print("kernel and ramdisk overlap the resident image\n");
			return 0;
		}
		if (rd_size == 0) {
			rd_pa = res_pa;
			rd_size = res_size;
			rd_resident = 1;
		} else {
			rd1_pa = res_pa;
			rd1_size = res_size;
		}
	}
	/* everything up to topOfKernelData is the kernel's static region: it must cover both images */
	uint64_t dt_pa = rd1_size != 0 ? rd1_pa + rd1_size : rd_pa + rd_size;
	uint64_t dt_max = 0x10000;
	uint64_t ba_pa = dt_pa + dt_max;
	uint64_t top = ba_pa + PAGE_SIZE_MAX;

	if (win_size < top - phys_base + 0x4000000ULL || top > PANIC_LOG_BASE) {
		print("not enough contiguous RAM\n");
		return 0;
	}

	/* --- load segments -------------------------------------------------- */
	lc = (const struct load_command *)(mh + 1);
	for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize)) {
		const struct segment_command_64 *sg = (const void *)lc;
		if (lc->cmd != LC_SEGMENT_64 || sg->vmsize == 0) {
			continue;
		}
		if (sg->filesize > sg->vmsize || sg->vmaddr < vm_lo) {
			print("unexpected segment bounds\n");
			return 0;
		}
		if (sg->filesize > 0) {
			memcpy((void *)(sg->vmaddr + slide), kernel + sg->fileoff, sg->filesize);
		}
		if (sg->vmsize > sg->filesize) {
			memset((void *)(sg->vmaddr + slide + sg->filesize), 0, sg->vmsize - sg->filesize);
		}
	}
	print("kernel loaded at pa %x..%x\n", kern_lo, kern_hi);
	kernel_pac_setup(kernel, mh, slide);
	if (rd_resident) {
		print("resident ramdisk at pa %x size %x\n", rd_pa, rd_size);
	} else if (rd_size != 0) {
		if (pi.ramdisk_size > 0) {
			memcpy((void *)rd_pa, pi.ramdisk, pi.ramdisk_size);
		}
		if (rd_size > pi.ramdisk_size) {
			memset((void *)(rd_pa + pi.ramdisk_size), 0, rd_size - pi.ramdisk_size);
		}
		print("ramdisk at pa %x size %x\n", rd_pa, rd_size);
	}
	if (rd1_size != 0) {
		print("resident image at pa %x size %x: it is the root (md0), the payload ramdisk is md1\n", rd1_pa, rd1_size);
	}

	/* "bootcpu=N" among the kernel's arguments: run it on core N (see run_on_other_cpu) */
	uint64_t this_mpidr = READ_SYSREG(MPIDR_EL1) & 0xFFFFFF, kernel_mpidr = this_mpidr;
	/* "cpus=N" or "cpumask=M" there too: the kernel may have more cores than the one it starts on */
	int more_cores = 0, battery_requested = 0, ufs_requested = 0;
	/* "torch=N" (not 0) there too: the phone's flashlight is the kernel's (bsd/dev/redwood_torch.c) */
	int torch_requested = 0;
	/* "cam=5" there too: the phone's wide camera is iOS's (bsd/dev/redwood_camera.c) */
	int camera_requested = 0;
	/* (the loader stays for run after run: what the last run's arguments said must not hold for this one) */
	gamut_p3 = 0;
	/* a run that does not ask for writes does not get them, whatever an earlier run of this
	 * loader asked for (the loader stays resident across runs) */
	block_write_requested = 0;
	block_write_part = -1;
	block_write_first_lba = 0;
	block_write_end_lba = 0;
	nx_unixnu_bio = NULL;
	nx_write_part_first = 0;
	nx_write_part_last = 0;
	nx_write_abs_first = 0;
	nx_write_abs_end = 0;
	dsu_prefer_unixnu = 0;
	/* v24 H1: default core0_idle=1 (Core 0 PSCI C4 + SGI 2 + CNTV 5s) on SM8750; override via core0_idle=0|1|2. */
	core0_idle_requested = plat_is_sm8750(PLAT) ? 1u : 0u;
	for (const char *c = pi.cmdline; *c; c++) {
		if (starts_with(c, "bootcpu=") && (c == pi.cmdline || c[-1] == ' ') && c[8] >= '0' && c[8] <= '7') {
			kernel_mpidr = (uint64_t)(c[8] - '0') << PLAT->core_shift;
		}
		if (starts_with(c, "core0_idle=") && (c == pi.cmdline || c[-1] == ' ') &&
		    c[11] >= '0' && c[11] <= '2' && (c[12] == 0 || c[12] == ' ')) {
			core0_idle_requested = (uint32_t)(c[11] - '0');
		}
		more_cores |= (starts_with(c, "cpus=") || starts_with(c, "cpumask=")) && (c == pi.cmdline || c[-1] == ' ');
		battery_requested |= starts_with(c, "battery=1") && (c == pi.cmdline || c[-1] == ' ') &&
		    (c[9] == 0 || c[9] == ' ');
		torch_requested |= starts_with(c, "torch=") && (c == pi.cmdline || c[-1] == ' ') && c[6] >= '1' && c[6] <= '9';
		camera_requested |= starts_with(c, "cam=5") && (c == pi.cmdline || c[-1] == ' ') && (c[5] == 0 || c[5] == ' ');
		gamut_p3 |= starts_with(c, "gamut=p3") && (c == pi.cmdline || c[-1] == ' ');
		if (starts_with(c, "ufs=") && (c == pi.cmdline || c[-1] == ' ') && c[4] >= '1' && c[4] <= '2' &&
		    (c[5] == 0 || c[5] == ' ')) {
			ufs_requested = c[4] - '0';
		}
		block_probe_requested |= starts_with(c, "ufs_probe=1") && (c == pi.cmdline || c[-1] == ' ');
		block_write_requested |= starts_with(c, "ufs_write=1") && (c == pi.cmdline || c[-1] == ' ') &&
		    (c[11] == 0 || c[11] == ' ');
		dsu_prefer_unixnu |= starts_with(c, "dsu_unixnu=1") && (c == pi.cmdline || c[-1] == ' ') &&
		    (c[12] == 0 || c[12] == ' ');
		hc_requested |= starts_with(c, "ufs_native=") && (c == pi.cmdline || c[-1] == ' ') && c[11] >= '1' &&
		    c[11] <= '9';
	}
	if (battery_requested) {
		charger_start();
	}
	if (ufs_requested >= 2) {
		hc_init();              /* (ufs_native=: UEFI's transfer list kept, before anything reads) */
	}
	if (ufs_requested == 1) {
		ufs_survey();           /* (ufs=1 only: with the block service its 30 KB would fill the log before the run) */
	}
	if (ufs_requested >= 2) {
		block_start();
	}
	if (checkpoint == CHECKPOINT_SELFTEST) {
		kernel_mpidr = this_mpidr;
	}
	/* v24 H1: map GICR0 + probe PSCI_CPU_SUSPEND + optionally enable OSI mode while Core 0 is the sole online CPU. */
	core0_idle_prepare(this_mpidr, kernel_mpidr);

	/* where the kernel will show its signs of life, and how long it has said it will run */
	const struct kernel_live *kernel_live = NULL;
	uint64_t kernel_budget = 0;
	for (uint64_t *q = (uint64_t *)kern_lo; q < (uint64_t *)kern_hi; q++) {
		if (*q == KERNEL_LIVE_MAGIC) {
			kernel_live = (const struct kernel_live *)q;
			break;
		}
	}
	for (const char *c = pi.cmdline; *c; c++) {
		if (starts_with(c, "loader_return_after=")) {
			for (c += 20; *c >= '0' && *c <= '9'; c++) {
				kernel_budget = kernel_budget * 10 + (uint64_t)(*c - '0');
			}
			break;
		}
	}

	/* Give the kernel the address of our return stub and the checkpoint to stop at. */
	for (uint64_t *q = (uint64_t *)kern_lo; q < (uint64_t *)kern_hi; q++) {
		if (*q == 0x545352444C554E58ULL /* "XNULDRST" */) {
			q[1] = kernel_mpidr != this_mpidr ? (uint64_t)(uintptr_t)&other_cpu_return_stub :
			    (uint64_t)(uintptr_t)&loader_return_stub;
			q[2] = checkpoint;
			q[3] = slide;
			print("return slot patched at %x, checkpoint %d\n", (uint64_t)(uintptr_t)q, checkpoint);
			break;
		}
	}

	/* --- boot_args ------------------------------------------------------ */
	struct boot_args *ba = (struct boot_args *)ba_pa;
	memset(ba, 0, PAGE_SIZE_MAX);   /* the whole page: whatever layout the kernel reads, nothing left from before (see BOOT_LINE_LENGTH) */
	ba->revision = 2;
	ba->version = 2;
	ba->virtBase = KERNEL_VIRT_BASE;
	ba->physBase = phys_base;
	ba->memSize = win_size - PANIC_LOG_RESERVE;
	ba->memSizeActual = win_size - PANIC_LOG_RESERVE;
	ba->topOfKernelData = top;
	/* any display the firmware has set up: the phone's panel, or QEMU's ramfb */
	if (SCREEN.base != 0) {
		/*
		 * v_display is how iBoot says "graphics mode": the kernel then keeps
		 * its text off the screen. A verbose boot (-v) wants the text.
		 */
		int verbose = 0;
		for (const char *c = pi.cmdline; *c; c++) {
			verbose |= starts_with(c, "-v") && (c[2] == ' ' || c[2] == 0) && (c == pi.cmdline || c[-1] == ' ');
		}
		ba->video.v_baseAddr = SCREEN.base;
		ba->video.v_display = verbose ? 0 : 1;
		ba->video.v_rowBytes = SCREEN.stride;
		ba->video.v_width = SCREEN.width;
		ba->video.v_height = SCREEN.height;
		ba->video.v_depth = 32;
	}
	/*
	 * No "-v" by default: on the phone the verbose console is a text
	 * framebuffer that scrolls 10 MB per line and slows boot to a crawl.
	 * The log comes back through the loader instead. Add -v via the
	 * payload's cmdline entry to watch the boot on screen.
	 */
	/*
	 * serial=3 sends the console to the UART. Where there is none it would
	 * only silence the screen; and a "serial=" in the payload's own
	 * arguments must win, which means ours must not come first.
	 */
	int own_serial = 0;
	for (const char *c = pi.cmdline; *c; c++) {
		own_serial |= starts_with(c, "serial=");
	}
	const char *base_cmdline = (PLAT->uart != 0 && !own_serial) ? "debug=0x8 serial=3 " : "debug=0x8 ";
	uint32_t n = 0;
	for (const char *c = base_cmdline; *c && n < BOOT_LINE_LENGTH - 1; c++) {
		ba->commandLine[n++] = *c;
	}
	if (low_dma != 0) {
		char text[48] = "lowdma=0x";
		int k = 9;
		for (int shift = 28; shift >= 0; shift -= 4) {
			text[k++] = "0123456789abcdef"[(low_dma >> shift) & 0xF];
		}
		/* and how much: a kernel must not assume more than the loader it came from kept */
		for (const char *m = " lowdma_mb="; *m; m++) {
			text[k++] = *m;
		}
		if ((LOW_DMA_SIZE >> 20) >= 100) {
			text[k++] = (char)('0' + (LOW_DMA_SIZE >> 20) / 100);
		}
		text[k++] = (char)('0' + (LOW_DMA_SIZE >> 20) / 10 % 10);
		text[k++] = (char)('0' + (LOW_DMA_SIZE >> 20) % 10);
		text[k++] = ' ';
		text[k] = 0;
		for (const char *c = text; *c && n < BOOT_LINE_LENGTH - 1; c++) {
			ba->commandLine[n++] = *c;
		}
	}
	/* one processor unless the payload asks for more (of two "cpus=" the kernel takes the first) */
	if (!more_cores) {
		for (const char *c = "cpus=1 "; *c && n < BOOT_LINE_LENGTH - 1; c++) {
			ba->commandLine[n++] = *c;
		}
	}
	/* the root is the first RAM disk unless the payload says otherwise */
	int own_root = 0;
	for (const char *c = pi.cmdline; *c; c++) {
		own_root |= starts_with(c, "rd=") && (c == pi.cmdline || c[-1] == ' ');
	}
	if (rd_size != 0 && !own_root) {
		for (const char *c = "rd=md0 "; *c && n < BOOT_LINE_LENGTH - 1; c++) {
			ba->commandLine[n++] = *c;
		}
	}
	/* not on sm8750: there the loader alone feeds it, so that a loader the host cannot reach is reset */
	if (wdt_armed && !plat_is_sm8750(PLAT)) {
		for (const char *c = "hv_wdt_pet=1 "; *c && n < BOOT_LINE_LENGTH - 1; c++) {
			ba->commandLine[n++] = *c;
		}
	}
	if (block_enabled) {
		static const char prefix[] = "ufs_shared_pa=0x";
		static const char hex[] = "0123456789abcdef";
		uint64_t address = (uint64_t)(uintptr_t)&block_shared;

		for (const char *c = prefix; *c && n < BOOT_LINE_LENGTH - 1; c++) {
			ba->commandLine[n++] = *c;
		}
		for (int shift = 60; shift >= 0 && n < BOOT_LINE_LENGTH - 1; shift -= 4) {
			ba->commandLine[n++] = hex[(address >> shift) & 0xf];
		}
		if (n < BOOT_LINE_LENGTH - 1) ba->commandLine[n++] = ' ';
	}
	if (battery_requested) {
		static const char prefix[] = "battery_shared_pa=0x";
		static const char hex[] = "0123456789abcdef";
		uint64_t address = (uint64_t)(uintptr_t)&charger_shared;

		for (const char *c = prefix; *c && n < BOOT_LINE_LENGTH - 1; c++) {
			ba->commandLine[n++] = *c;
		}
		for (int shift = 60; shift >= 0 && n < BOOT_LINE_LENGTH - 1; shift -= 4) {
			ba->commandLine[n++] = hex[(address >> shift) & 0xf];
		}
		if (n < BOOT_LINE_LENGTH - 1) ba->commandLine[n++] = ' ';
	}
	{
		const char *c = pi.cmdline;
		for (; *c && n < BOOT_LINE_LENGTH - 1; c++) {
			ba->commandLine[n++] = *c;
		}
		if (*c != 0) {
			print("cmdline: WARNING truncated at %d B\n", (uint64_t)n);
		}
	}

	/* --- device tree ---------------------------------------------------- */
	const struct platform *plat = PLAT;
	/* Zero entire reserved DT span so no stale dirty DRAM pages remain inside [phys_base, top). */
	memset((void *)(uintptr_t)dt_pa, 0, (size_t)dt_max);
	struct dt_writer w = {
		.base = (uint8_t *)dt_pa,
		.cur = (uint8_t *)dt_pa,
		.limit = (uint8_t *)(dt_pa + dt_max),
		.depth = 0,
		.overflow = 0,
	};
	uint64_t cntfrq = READ_SYSREG(CNTFRQ_EL0);
	uint64_t ranges[3] = { 0, plat->io_base, plat->io_size };
	uint64_t reg2[2];
	/* iOS 26 (xnu-12377) asks the bootloader for 4*SHA512 = 256 entropy bytes (prng_random.c);
	 * xnu-8796 only read the first 64, so a larger seed stays compatible with both. */
	uint8_t seed[256];

	for (unsigned i = 0; i < sizeof(seed); i++) {
		seed[i] = (uint8_t)(READ_SYSREG(CNTVCT_EL0) >> (i & 7)) ^ (uint8_t)(i * 37);
	}

	dt_begin(&w, "device-tree");
	/*
	 * The identity is the iPhone's (model, compatible, target-type ...): iOS user space looks
	 * its device up by these, and its files -- the dyld shared cache to begin with -- are
	 * those of that phone. XNU itself does not care; the hardware is described further down.
	 */
	dt_identity(&w, identity_root, sizeof(identity_root) / sizeof(identity_root[0]), identity_root_data);
	dt_prop_str(&w, "platform-name", "t8150");   /* the A19 Pro of the iPhone 17 Pro (identity.h, from its device tree) */
	/* what iBoot takes from the factory configuration of a real phone; fixed size fields */
	dt_prop_padded(&w, "serial-number", "RDW00POCOX5P", 32);
	dt_prop_padded(&w, "mlb-serial-number", "RDW00POCOX5PMLB00", 32);
	dt_prop_padded(&w, "model-number", "MQAC2", 32);
	dt_prop_padded(&w, "region-info", "LL/A", 32);
	dt_prop_padded(&w, "regulatory-model-number", "A1865", 32);
	dt_prop_u32(&w, "#address-cells", 2);
	dt_prop_u32(&w, "#size-cells", 2);

	dt_begin(&w, "chosen");
	dt_prop(&w, "random-seed", seed, sizeof(seed));
	dt_prop_u64(&w, "dram-base", phys_base);
	dt_prop_u64(&w, "dram-size", win_size);
	dt_prop_u32(&w, "debug-enabled", 1);
	/* what MobileGestalt answers "main screen scale" from: 3 device pixels per point */
	dt_prop_u32(&w, "display-scale", 3);
	dt_prop_u32(&w, "display-rotation", 0);
	/* how the kernel is to ask the firmware for more cores (PSCI) */
	dt_prop_str(&w, "psci-method", plat->psci_hvc ? "hvc" : "smc");
	/* where the kernel is to start its other cores: the PAC keys first (secondary_cpu_entry) */
	dt_prop_u64(&w, "hakios,secondary-entry", (uint64_t)(uintptr_t)&secondary_cpu_entry);
	dt_prop_u32(&w, "hakios,core0-idle", core0_psci_feat_ok ? core0_idle_requested : 0u);
	dt_prop_u32(&w, "hakios,psci-osi", loader_psci_osi_state == 1 ? 1u : 0u);
	dt_prop_u32(&w, "hakios,psci-osi-rc", (uint32_t)(int32_t)loader_psci_osi_rc);
	/* the time now, by the firmware's clock (the kernel has no real-time clock driver) */
	uint64_t epoch = firmware_epoch();
	if (epoch != 0) {
		dt_prop_u64(&w, "boot-epoch", epoch);
	}
	/*
	 * More of what iBoot reports about the phone. MobileGestalt builds the device identifier
	 * (UDID) from the serial number, the chip ID and the two addresses; when one is missing it
	 * asks its helper for the factory data, is refused and waits forever (and lsd with it).
	 */
	static const uint8_t wifi_address[6] = { 0x02, 0x52, 0x44, 0x57, 0x00, 0x01 };
	static const uint8_t bluetooth_address[6] = { 0x02, 0x52, 0x44, 0x57, 0x00, 0x02 };
	static const uint8_t manifest_hash[48] = { 0x72, 0x65, 0x64, 0x77, 0x6f, 0x6f, 0x64 };
	static const uint8_t no_behavior[16];
	dt_prop_u64(&w, "unique-chip-id", 0x000052445730001ULL);
	dt_prop_u32(&w, "chip-id", 0x8015);
	dt_prop_u32(&w, "board-id", 0x06);
	dt_prop(&w, "mac-address-wifi0", wifi_address, sizeof(wifi_address));
	dt_prop(&w, "mac-address-bluetooth0", bluetooth_address, sizeof(bluetooth_address));
	dt_prop(&w, "boot-manifest-hash", manifest_hash, sizeof(manifest_hash));
	dt_prop_str(&w, "crypto-hash-method", "sha2-384");
	dt_prop(&w, "software-behavior", no_behavior, sizeof(no_behavior));
	dt_prop_str(&w, "firmware-version", "iBoot-8422.100.650");
	dt_prop_u32(&w, "certificate-production-status", 1);
	dt_prop_u32(&w, "certificate-security-mode", 1);
	dt_prop_u32(&w, "effective-production-status-ap", 1);
	dt_prop_u32(&w, "effective-security-mode-ap", 1);
	dt_prop_u32(&w, "secure-boot", 1);
	dt_prop_u32(&w, "production-cert", 1);
	dt_prop_u32(&w, "development-cert", 0);
	dt_prop_u32(&w, "embedded-panic-log-size", PANIC_LOG_SIZE);
	/* An empty but well-formed NVRAM image: IOKit refuses to start without it. */
	static uint8_t nvram_image[NVRAM_BANK_SIZE];
	build_nvram_image(nvram_image);
	dt_prop_u32(&w, "nvram-bank-size", NVRAM_BANK_SIZE);
	dt_prop_u32(&w, "nvram-bank-count", 1);
	dt_prop_u32(&w, "nvram-current-bank", 0);
	dt_prop(&w, "nvram-proxy-data", nvram_image, sizeof(nvram_image));
	dt_begin(&w, "memory-map");
	/*
	 * "RAMDisk" becomes /dev/md0, the root (the kernel and launchd treat
	 * only md0 as a RAM disk boot); "RAMDisk1" becomes /dev/md1. With both
	 * images present the big resident one is the root and the payload's
	 * small one is the second disk.
	 */
	if (rd_size != 0 || rd1_size != 0) {
		uint64_t first[2] = { rd1_size != 0 ? rd1_pa : rd_pa, rd1_size != 0 ? rd1_size : rd_size };
		dt_prop(&w, "RAMDisk", first, sizeof(first));
	}
	if (rd_size != 0 && rd1_size != 0) {
		uint64_t second[2] = { rd_pa, rd_size };
		dt_prop(&w, "RAMDisk1", second, sizeof(second));
	}
	dt_end(&w);
	/*
	 * iOS 26 libimage4 (_img4_runtime_init_userspace) looks up IODeviceTree:/chosen/manifest-properties
	 * and aborts via BRK #1 (SIGTRAP) if the node is missing (seen in mobileassetd on cold boot).
	 * Upstream UniXNU ADT always emits an empty manifest-properties child alongside crypto-hash-method.
	 */
	dt_begin(&w, "manifest-properties");
	dt_end(&w);
	if (more_cores && plat->timeout_scale != 0) {
		/* multiplies every "machine timeout" of the kernel (machine_timeout_init_with_suffix()) */
		dt_begin(&w, "machine-timeouts");
		dt_prop_u32(&w, "global-scale", plat->timeout_scale);
		dt_end(&w);
	}
	dt_end(&w);

	/*
	 * What iBoot's device tree tells the kernel to do unless told otherwise. The compressor: an
	 * embedded kernel left to itself keeps it for the freezer alone, and with nothing being
	 * compressed the memory is gone twice as fast (2 = VM_PAGER_COMPRESSOR_NO_SWAP, as on a phone).
	 */
	dt_begin(&w, "defaults");
	dt_prop_u32(&w, "kern.vm_compressor", 2);
	dt_end(&w);

	/* the product: screen class, artwork scale, name ... as on the real phone */
	dt_begin(&w, "product");
	dt_identity(&w, identity_product, sizeof(identity_product) / sizeof(identity_product[0]), identity_product_data);
	/*
	 * and its audio acoustic-id (iPhone 17 Pro / V53AP = 8021, matching
	 * /Library/Audio/Tunings/AID8021/VPVX): MobileGestalt's AcousticID reads
	 * IODeviceTree:/product/audio property "acoustic-id" as a 32-bit integer.
	 * Without this node, VoiceProcessor.framework skips AID8021/VPVX and falls
	 * back to legacy VoiceProcessorV2 (gen-evil-vile-foul-dlnk, REF BitMap 0),
	 * disabling AEC and causing FaceTime howling/echo. No compatible property,
	 * so no IOKit driver matches this node.
	 */
	dt_begin(&w, "audio");
	dt_prop_u32(&w, "acoustic-id", 8021u);
	dt_end(&w);
	/*
	 * and its haptics: "closed-loop" (MobileGestalt's DeviceSupportsClosedLoopHaptics) makes iOS play
	 * its vibrations and feedbacks as waveforms on the "Actuator" audio device (the audio plug-in
	 * hands them to the kernel's motor driver); without it iOS looks for an IOKit vibration motor
	 * that the iPhone X does not have, and nothing vibrates.
	 */
	dt_begin(&w, "haptics");
	dt_identity(&w, identity_haptics, sizeof(identity_haptics) / sizeof(identity_haptics[0]), identity_haptics_data);
	dt_end(&w);
	/*
	 * and of its camera what is here: with torch=N the flash (MobileGestalt's camera-flash; without
	 * it Control Center has no flashlight); with cam=5 the node itself, for a camera there is (with it
	 * MobileGestalt's video-camera). The rest of the iPhone's camera is not here, nor said to be.
	 */
	if (torch_requested || camera_requested) {
		dt_begin(&w, "camera");
		if (torch_requested) {
			dt_identity_one(&w, identity_camera, sizeof(identity_camera) / sizeof(identity_camera[0]), identity_camera_data, "flash");
		}
		dt_end(&w);
	}
	dt_end(&w);

	/*
	 * The buttons, as the iPhone 17 Pro's own device tree has them (DeviceTree.v53ap): home-button-type 2,
	 * no home button but the gesture -- MobileGestalt's HomeButtonType. Without the node iOS 26 took the
	 * phone for one with a home button ("Press home to open" on the lock screen, instead of swiping up).
	 * No compatible: no driver matches it; the phone's real keys are the kernel's (redwood_buttons).
	 */
	dt_begin(&w, "buttons");
	dt_prop_u32(&w, "home-button-type", 2);
	dt_prop_u32(&w, "opposed-power-vol-buttons", 1);
	dt_end(&w);

	/* IOKit publishes its NVRAM object on this node; without it IOKit asserts. */
	dt_begin(&w, "options");
	dt_end(&w);

	/* Panic log region: the last MB of the window, kept out of XNU's memory (memSize above). */
	uint64_t pram_reg[2] = { PANIC_LOG_BASE, PANIC_LOG_SIZE };
	memset((void *)PANIC_LOG_BASE, 0, PANIC_LOG_SIZE);
	/* Flush zeroed panic log region to DRAM: it sits outside [phys_base, top) and is skipped by the memmap clean loop. */
	flush_dcache(PANIC_LOG_BASE, PANIC_LOG_BASE + PANIC_LOG_SIZE);
	dt_begin(&w, "pram");
	dt_prop(&w, "reg", pram_reg, sizeof(pram_reg));
	dt_end(&w);

	/*
	 * The processors. The first is the one the kernel starts on. With "cpus=N" in its
	 * arguments the kernel takes that one and the next N-1 of this list and starts them
	 * itself (PSCI CPU_ON); "cpumask=M" picks by position, bit 0 being the first. So the
	 * order matters: after the boot core come those whose numbers are nearest to its own
	 * (on the phone, where the kernel boots on the biggest core, 7: the other big ones
	 * 6, 5, 4, then the small ones 3, 2, 1). Only cores that are off are listed: the one
	 * this loader stays on while it watches is not the kernel's, nor any the firmware runs.
	 */
	uint64_t cpu_mpidr[8] = { kernel_mpidr };
	int cpu_count = 1, boot_core = (int)(kernel_mpidr >> plat->core_shift);

	if (more_cores) {
		for (int distance = 1; distance < plat->cores; distance++) {
			for (int side = 0; side < 2; side++) {
				int core = side == 0 ? boot_core + distance : boot_core - distance;
				uint64_t mpidr = (uint64_t)core << plat->core_shift;
				int64_t state;

				if (core < 0 || core >= plat->cores || mpidr == this_mpidr) {
					continue;
				}
				state = psci_call(PSCI_AFFINITY_INFO, mpidr, 0, 0);
				if ((state == 1 || state == PSCI_NOT_SUPPORTED) && cpu_count < 8) {
					cpu_mpidr[cpu_count++] = mpidr;
				} else if (state >= 0) {
					print("core %x is not off (the firmware says %d): not the kernel's to take\n", mpidr, (uint64_t)state);
				}
			}
		}
		/* sm8750's two prime cores are a cluster of their own (MPIDR Aff2 = 1): 0x10000 and 0x10100, last */
		if (plat_is_sm8750(plat)) {
			static const uint64_t prime[] = { 0x10000, 0x10100 };

			for (int i = 0; i < 2 && cpu_count < 8; i++) {
				int64_t state = prime[i] == this_mpidr ? -1 : psci_call(PSCI_AFFINITY_INFO, prime[i], 0, 0);

				if (state == 1) {
					cpu_mpidr[cpu_count++] = prime[i];
				}
			}
		}
		print("cores for the kernel, in the order it takes them:");
		for (int i = 0; i < cpu_count; i++) {
			print(" %x", cpu_mpidr[i]);
		}
		print("\n");
	}

	dt_begin(&w, "cpus");
	for (int i = 0; i < cpu_count; i++) {
		char name[5] = { 'c', 'p', 'u', (char)('0' + i), 0 };

		dt_begin(&w, name);
		dt_prop_str(&w, "device_type", "cpu");
		dt_prop_str(&w, "state", i == 0 ? "running" : "waiting");
		dt_prop_u32(&w, "reg", (uint32_t)cpu_mpidr[i]);
		dt_prop_u32(&w, "cpu-id", (uint32_t)i);
		dt_prop_u64(&w, "timebase-frequency", cntfrq);
		dt_prop_u64(&w, "fixed-frequency", cntfrq);
		dt_prop_u64(&w, "clock-frequency", 1800000000ULL);
		dt_prop_u64(&w, "bus-frequency", 100000000ULL);
		dt_prop_u64(&w, "memory-frequency", 100000000ULL);
		dt_prop_u64(&w, "peripheral-frequency", 24000000ULL);
		if (plat->small_cores & (1u << ((cpu_mpidr[i] >> plat->core_shift) & 31))) {
			dt_prop_u32(&w, "small-core", 1);
		}
		dt_end(&w);
	}
	dt_end(&w);

	dt_begin(&w, "arm-io");
	dt_prop_str(&w, "device_type", plat->name);
	dt_prop(&w, "ranges", ranges, sizeof(ranges));
	dt_prop_u32(&w, "#address-cells", 2);
	dt_prop_u32(&w, "#size-cells", 2);
	/*
	 * With cam=5, where MobileGestalt looks for the cameras (IODeviceTree:/arm-io/isp, its still-camera,
	 * rear-facing-camera and front-facing-camera, by which SpringBoard shows Camera.app and
	 * FTDeviceSupport exposes supportsFrontFacingCamera for FaceTime). Neither a compatible nor a
	 * device_type: no driver matches it.
	 */
	if (camera_requested) {
		dt_begin(&w, "isp");
		dt_prop_u32(&w, "camera-rear", 1);
		dt_prop_u32(&w, "camera-front", 1);
		dt_end(&w);
	}
	dt_begin(&w, "gic");
	dt_prop_str(&w, "device_type", "interrupt-controller");
	dt_prop_str(&w, "compatible", "arm,gic-v3");
	uint64_t gic_reg[4] = { plat->gic_dist - plat->io_base, 0x10000, plat->gic_redist - plat->io_base,
	    plat->gic_redist_size ? plat->gic_redist_size : 0x100000 };
	dt_prop(&w, "reg", gic_reg, sizeof(gic_reg));
	if (plat->gic_redist_stride != 0) {
		dt_prop_u64(&w, "redistributor-stride", plat->gic_redist_stride);
	}
	dt_end(&w);
	if (plat->uart != 0) {
		dt_begin(&w, "uart0");
		dt_prop_str(&w, "device_type", "uart");
		dt_prop_str(&w, "compatible", "arm,pl011");
		reg2[0] = plat->uart - plat->io_base;
		reg2[1] = 0x1000;
		dt_prop(&w, "reg", reg2, sizeof(reg2));
		dt_prop_u32(&w, "boot-console", 1);
		dt_end(&w);
	}
	dt_end(&w);

	dt_end(&w);

	if (w.overflow || w.depth != 0 || (uint64_t)(w.cur - w.base) > dt_max) {
		print("device tree overflow (limit %x)\n", dt_max);
		return 0;
	}
	uint32_t dt_len = (uint32_t)(w.cur - w.base);
	ba->deviceTreeP = dt_pa - slide;
	ba->deviceTreeLength = dt_len;
	print("device tree %x len %x, boot_args %x, top %x\n", dt_pa, (uint64_t)dt_len, ba_pa, top);
	print("cmdline: %s\n", ba->commandLine);
	if (kernel_mpidr != this_mpidr) {
		print("the kernel will run on core %x (this is core %x)\n", kernel_mpidr, this_mpidr);
	}
	print("jumping to %x\n", entry_va + slide);
	flush_log();
	/* From here on the kernel feeds the watchdog (boot-arg hv_wdt_pet, see loader_return.c in XNU). */
	if (!plat_is_sm8750(PLAT)) {
		wdt_set_ms(60000);
	}

	/* --- hand off (UEFI is left resident, see loader_save_ctx) ------------ */
	if (loader_save_ctx() == 0) {
		/*
		 * On real hardware (under the Qualcomm hypervisor) dirty data-cache
		 * lines do not survive the MMU-off round trip. UEFI stays resident,
		 * so everything it owns must be written back to RAM first: clean
		 * every allocated region in the memory map, then this stack again.
		 */
		map_size = sizeof(map_buf);
		if (!EFI_ERROR(BS->get_memory_map(&map_size, map_buf, &map_key, &desc_size, &desc_ver)) &&
		    desc_size >= sizeof(efi_memory_descriptor)) {
			for (uint64_t off = 0; off < map_size; off += desc_size) {
				efi_memory_descriptor *d = (efi_memory_descriptor *)(map_buf + off);
				if (d->pages == 0) {
					continue;
				}
				/* loader/boot-services/runtime code and data, ACPI tables; XNU's own window is handled below */
				if (d->phys_start >= win_base && d->phys_start < win_base + win_size) {
					continue;
				}
				if ((d->type >= 1 && d->type <= 6) || d->type == 9 || d->type == 10) {
					clean_dcache(d->phys_start, d->phys_start + (d->pages << 12));
				}
			}
		}
		uint64_t sp_now = (uint64_t)(uintptr_t)__builtin_frame_address(0);
		clean_dcache(sp_now - 0x2000, sp_now + 0x2000);
		draw_status_bar(3, 0xFF00FF44U);
		checkpoint_ramoops("[XNULOADER] jumping_kernel");
		flush_dcache(phys_base, top);
		if (checkpoint == CHECKPOINT_SELFTEST) {
			/* Do not enter the kernel at all: exercise only the return path. */
			jump_to_kernel((uint64_t)(uintptr_t)&loader_return_stub, 0);
		}
		if (kernel_mpidr != this_mpidr) {
			int64_t status = run_on_other_cpu(kernel_mpidr, entry_va + slide, ba_pa, kernel_live, slide, kernel_budget);

			wdt_set_ms(WDT_BITE_MS);
			if (status != 0) {
				/* a kernel that hung may have left its own transfer list in the controller */
				hc_take_back(status == OTHER_CPU_HUNG ? "the kernel hung" : "the kernel did not start");
			}
			if (status == OTHER_CPU_HUNG) {
				/* the kernel still has that core; what it logged can be had all the same */
				print("THE KERNEL HUNG on core %x: no sign of life for %d seconds; its log follows\n", kernel_mpidr,
				    (uint64_t)SILENCE_SECONDS);
				set_result("hung", loader_ctx[CTX_LOG_LEN], 0);
				write_logs((const char *)loader_ctx[CTX_LOG_PA], loader_ctx[CTX_LOG_LEN]);
				return 1;
			} else if (status != 0) {
				/* the kernel was told it would be on that core (return path, device tree): no second try */
				core0_idle_restore_pc("a kernel that did not start");
				if (status == OTHER_CPU_NOT_STARTED) {
					print("core %x was started but never arrived\n", kernel_mpidr);
				} else {
					print("core %x did not start: PSCI error %d\n", kernel_mpidr, (uint64_t)-status);
				}
				set_result("no-such-core", (uint64_t)(status < 0 ? -status : status), 0);
				write_logs(NULL, 0);
				return 1;
			}
		} else {
			jump_to_kernel(entry_va + slide, ba_pa);
		}
	}

	/* --- the kernel came back ------------------------------------------- */
	wdt_set_ms(WDT_BITE_MS);
	hc_take_back("the kernel came back");   /* before anything here touches the storage */
	if (nx_ufshc_active) {
		print("ufs: nx789j: served %d read chunks (%d err), %d write chunks (%d err, %d flushes)\n",
		    nx_ufshc_reads, nx_ufshc_read_errors, nx_ufshc_writes, nx_ufshc_write_errors, nx_ufshc_flushes);
		nx_ufshc_restore("the kernel came back");
	}
	if (hc_known) {
		flush_dcache((uint64_t)(uintptr_t)&block_shared.kernel_native,
		    (uint64_t)(uintptr_t)&block_shared.kernel_native + sizeof(block_shared.kernel_native));
		print("ufs: the kernel put its own list in %d times and took it out %d times\n",
		    (uint64_t)block_shared.kernel_native.switched_in, (uint64_t)block_shared.kernel_native.switched_out);
	}
	if (block_write_requested || block_efs_denied != 0) {
		const char *wname = (block_write_part >= 0 && (uint32_t)block_write_part < block_shared.parts)
		    ? block_shared.part[block_write_part].name : "none";
		print("ufs: %d writes into %s, %d bytes, read back the same; %d refused (%d efs-gate denied)\n", block_writes,
		    wname, block_write_bytes, block_writes_refused, block_efs_denied);
	}
	/* ... and its other cores should all be off again: the next kernel cannot start one that is not */
	for (int i = 1; i < cpu_count; i++) {
		int64_t state = psci_call(PSCI_AFFINITY_INFO, cpu_mpidr[i], 0, 0);

		if (state != 1 && state != PSCI_NOT_SUPPORTED) {
			print("THE KERNEL LEFT CORE %x RUNNING (the firmware says %d): restart before running another\n", cpu_mpidr[i],
			    (uint64_t)state);
		}
	}
	core0_idle_restore_pc("the kernel came back");
	recording_data = NULL;
	recording_len = 0;
	if (kernel_live != NULL && kernel_live->recording != 0 && checkpoint != CHECKPOINT_SELFTEST) {
		const uint64_t *recording = (const uint64_t *)(kernel_live->recording + slide);

		if (recording[0] != 0 && recording[1] > 24 && recording[1] <= (1ULL << 30)) {
			recording_data = (const char *)recording[0];
			recording_len = recording[1];
			print("the kernel left a screen recording: %d bytes at %x\n", recording_len, recording[0]);
		}
	}
	sound_data = NULL;
	sound_len = 0;
	if (kernel_live != NULL && kernel_live->magic2 == KERNEL_LIVE_MAGIC2 && kernel_live->sound != 0 &&
	    checkpoint != CHECKPOINT_SELFTEST) {
		const uint64_t *sound = (const uint64_t *)(kernel_live->sound + slide);

		if (sound[0] != 0 && sound[1] > 24 && sound[1] <= (1ULL << 30)) {
			sound_data = (const char *)sound[0];
			sound_len = sound[1];
			print("the kernel left a sound recording: %d bytes at %x\n", sound_len, sound[0]);
		}
	}
	const char *klog = (const char *)loader_ctx[CTX_LOG_PA];
	uint64_t klog_len = loader_ctx[CTX_LOG_LEN];
	uint64_t reason = loader_ctx[CTX_REASON];
	kernel_return_intent = 0;
	if (checkpoint == CHECKPOINT_SELFTEST) {
		print("return-path self test passed\n");
		set_result("selftest-ok", 0, 0);
		klog = NULL;
		klog_len = 0;
	} else {
		print("kernel returned: log at %x, %d bytes\n", (uint64_t)(uintptr_t)klog, klog_len);
		if (reason == 2) {
			print("STOPPED AT CHECKPOINT %d\n", loader_ctx[CTX_ESR]);
			set_result("checkpoint", loader_ctx[CTX_ESR], 0);
		} else if (reason == 1) {
			print("EARLY KERNEL EXCEPTION: esr=%x elr=%x far=%x lr=%x sp=%x\n", loader_ctx[CTX_ESR], loader_ctx[CTX_ELR],
			    loader_ctx[CTX_FAR], loader_ctx[CTX_LR], loader_ctx[CTX_KSP]);
			print("  (pa-va slide %x: subtract it from physical addresses to symbolicate)\n", slide);
			set_result("early-exception", 0, loader_ctx[CTX_ELR]);
			klog_len = klog_len > (1u << 20) ? 0 : klog_len;
		} else {
			if ((loader_ctx[CTX_ELR] & ~0xffULL) == LOADER_INTENT_MAGIC) {
				kernel_return_intent = loader_ctx[CTX_ELR] & 0xffULL;
				print("iOS asked to %s (intent=%d)\n",
				    kernel_return_intent == LOADER_INTENT_POWEROFF ? "power off" :
				    kernel_return_intent == LOADER_INTENT_RESTART ? "restart" : "return",
				    kernel_return_intent);
			}
			set_result("returned", klog_len, 0);
		}
	}
	write_logs(klog, klog_len);
	return 1;
}

/* ------------------------------------------------------------------------ */
/* USB command channel: a small fastboot-protocol server.                    */
/*                                                                          */
/* Host side (stock `fastboot` tool):                                        */
/*   fastboot stage payload.bin    download a new "XNUP" payload            */
/*   fastboot oem run [N]          run its kernel (optionally stop at N)    */
/*   fastboot getvar result        blocks until the kernel is back          */
/*   fastboot get_staged log.txt   fetch loader + kernel log                */
/*   fastboot oem hang             stop petting the watchdog (test)         */
/*   fastboot reboot               cold reset                               */

#define USB_EP_OUT   0x01
#define USB_EP_IN    0x81
#define USB_CHUNK    (1024 * 1024)

static usb_device_protocol *USB;

static int
usb_is_active(void)
{
	return USB != NULL;
}
static int download_to_ramdisk;     /* set by "oem ramdisk" for the one download that follows */
static int download_ramdisk_append; /* ... "oem ramdisk append": after what is there (an image over 4 GB, in pieces) */
static uint8_t *usb_rx_buf, *usb_tx_buf;
static int usb_connected;

static const uint8_t usb_dev_desc[18] = { 18, 1, 0x10, 0x02, 0, 0, 0, 64, 0xd1, 0x18, 0x0d, 0xd0, 0x00, 0x01, 1, 2, 3, 1 };
static const uint8_t usb_ss_dev_desc[18] = { 18, 1, 0x00, 0x03, 0, 0, 0, 9, 0xd1, 0x18, 0x0d, 0xd0, 0x00, 0x01, 1, 2, 3, 1 };
static const uint8_t usb_cfg_desc[32] = {
	9, 2, 32, 0, 1, 1, 0, 0x80, 0x50,
	9, 4, 0, 0, 2, 0xff, 0x42, 0x03, 4,   /* fastboot interface */
	7, 5, USB_EP_IN, 2, 0x00, 0x02, 0,
	7, 5, USB_EP_OUT, 2, 0x00, 0x02, 0,
};
static const uint8_t usb_ss_cfg_desc[44] = {
	9, 2, 44, 0, 1, 1, 0, 0x80, 0x10,
	9, 4, 0, 0, 2, 0xff, 0x42, 0x03, 4,
	7, 5, USB_EP_IN, 2, 0x00, 0x04, 0,   6, 0x30, 4, 0, 0, 0,
	7, 5, USB_EP_OUT, 2, 0x00, 0x04, 0,  6, 0x30, 4, 0, 0, 0,
};
static const uint8_t usb_qualifier[10] = { 10, 6, 0x00, 0x02, 0xff, 0xff, 0xff, 64, 1, 0 };
static const uint8_t usb_bos[42] = {
	5, 0x0f, 42, 0, 3,
	7, 0x10, 0x02, 0x06, 0, 0, 0,
	10, 0x10, 0x03, 0x00, 0x0e, 0x00, 0x01, 0x07, 0x65, 0x00,
	20, 0x10, 0x0a, 0x00, 0x01, 0, 0, 0, 0x00, 0x11, 0, 0, 0x30, 0x40, 0x0a, 0x00, 0xb0, 0x40, 0x0a, 0x00,
};
static const uint8_t usb_str0[4] = { 4, 3, 0x09, 0x04 };
static const uint8_t usb_str_mfr[8] = { 8, 3, 'X', 0, 'N', 0, 'U', 0 };
static const uint8_t usb_str_prod[20] = { 20, 3, 'x', 0, 'n', 0, 'u', 0, 'l', 0, 'o', 0, 'a', 0, 'd', 0, 'e', 0, 'r', 0 };
static const uint8_t usb_str_serial[20] = { 20, 3, 'x', 0, 'n', 0, 'u', 0, 'l', 0, 'o', 0, 'a', 0, 'd', 0, 'e', 0, 'r', 0 };
static const uint8_t usb_str_iface[18] = { 18, 3, 'f', 0, 'a', 0, 's', 0, 't', 0, 'b', 0, 'o', 0, 'o', 0, 't', 0 };

static void EFIAPI
usb_dummy_notify(void *event, void *ctx)
{
}

static int
usb_start(void)
{
	static const efi_guid usb_guid = QCOM_USB_DEVICE_GUID;
	static const efi_guid init_guid = QCOM_USB_INIT_EVENT_GUID;
	static const efi_guid usbfn_guid = { 0x32d2963a, 0xfe5d, 0x4f30, { 0xb6, 0x33, 0x6e, 0x5d, 0xc5, 0x58, 0x03, 0xcc } };
	static const void *cfg = usb_cfg_desc, *ss_cfg = usb_ss_cfg_desc;
	static const void *strings[5] = { usb_str0, usb_str_mfr, usb_str_prod, usb_str_serial, usb_str_iface };
	static usb_device_descriptor_set set;
	void *event = NULL;
	void *usbfn_io = NULL;

	/* Ask the platform to bring the controller up in peripheral mode (as the stock fastboot does). */
	efi_status ev_s = BS->create_event_ex(0x200 /* EVT_NOTIFY_SIGNAL */, 8 /* TPL_CALLBACK */,
	    usb_dummy_notify, NULL, &init_guid, &event);
	if (!EFI_ERROR(ev_s)) {
		checkpoint_ramoops("[XNULOADER] usb_init_event_sig");
		efi_status sig_s = BS->signal_event(event);
		BS->close_event(event);
		print("usb: init_event signaled status=%x\n", sig_s);
	} else {
		print("usb: create_event_ex(init) failed %x\n", ev_s);
		checkpoint_ramoops("[XNULOADER] usb_init_event_fail");
	}

	efi_status fn_s = BS->locate_protocol(&usbfn_guid, NULL, &usbfn_io);
	print("usb: EFI_USBFN_IO_PROTOCOL status=%x ptr=%x\n", fn_s, (uint64_t)(uintptr_t)usbfn_io);
	checkpoint_ramoops(EFI_ERROR(fn_s) ? "[XNULOADER] usb_usbfn_io_err" : "[XNULOADER] usb_usbfn_io_ok");

	efi_status dev_s = BS->locate_protocol(&usb_guid, NULL, (void **)&USB);
	if (EFI_ERROR(dev_s) || USB == NULL) {
		print("usb: device protocol not found status=%x\n", dev_s);
		checkpoint_ramoops("[XNULOADER] usb_dev_proto_fail");
		return 0;
	}
	print("usb: QCOM_USB_DEVICE_PROTOCOL ok ptr=%x rev=%x\n", (uint64_t)(uintptr_t)USB, USB->revision);
	checkpoint_ramoops("[XNULOADER] usb_dev_proto_ok");

	set.device_descriptor = usb_dev_desc;
	set.descriptors = &cfg;
	set.ss_device_descriptor = usb_ss_dev_desc;
	set.ss_descriptors = &ss_cfg;
	set.device_qualifier = usb_qualifier;
	set.bos = usb_bos;
	set.string_count = 5;
	set.strings = strings;
	checkpoint_ramoops("[XNULOADER] usb_start_ex_begin");
	efi_status s = USB->start_ex(&set);
	if (EFI_ERROR(s)) {
		print("usb: start_ex failed %x\n", s);
		checkpoint_ramoops("[XNULOADER] usb_start_ex_fail");
		return 0;
	}
	print("usb: start_ex ok\n");
	checkpoint_ramoops("[XNULOADER] usb_start_ex_ok");

	efi_status rx_s = USB->allocate_transfer_buffer(USB_CHUNK, (void **)&usb_rx_buf);
	efi_status tx_s = USB->allocate_transfer_buffer(USB_CHUNK, (void **)&usb_tx_buf);
	if (EFI_ERROR(rx_s) || EFI_ERROR(tx_s) || usb_rx_buf == NULL || usb_tx_buf == NULL) {
		print("usb: transfer buf failed rx=%x tx=%x\n", rx_s, tx_s);
		checkpoint_ramoops("[XNULOADER] usb_ep_buf_fail");
		return 0;
	}
	print("usb: started endpoints rx=%x tx=%x\n", (uint64_t)(uintptr_t)usb_rx_buf, (uint64_t)(uintptr_t)usb_tx_buf);
	checkpoint_ramoops("[XNULOADER] usb_ep_ready");
	return 1;
}

/*
 * Pump controller events until a transfer on `endpoint` finishes.
 * Returns the byte count, or -1 if the transfer was cancelled or the cable
 * state changed. Keeps the watchdog fed while idle.
 */
static int64_t
usb_wait(uint8_t endpoint)
{
	/* static: a long transfer is many short waits, and the watchdog must be fed across them */
	static uint64_t last_pet;
	uint64_t freq = READ_SYSREG(CNTFRQ_EL0), began = READ_SYSREG(CNTVCT_EL0);

	for (;;) {
		uint32_t msg = UsbDeviceEventNoEvent;
		uint64_t size = 0;
		usb_device_event_data data;

		USB->handle_event(&msg, &size, &data);
		if (msg == UsbDeviceEventDeviceStateChange) {
			static int usb_conn_logged;
			usb_connected = (data.device_state == UsbDeviceStateConnected);
			if (usb_connected && running_live == NULL && !usb_conn_logged) {
				usb_conn_logged = 1;
				checkpoint_ramoops("[XNULOADER] usb_host_connected");
			}
			return -1;
		}
		/* with a kernel running, a host that went away must not keep this core from watching it */
		if (running_live != NULL && READ_SYSREG(CNTVCT_EL0) - began > 3 * freq) {
			return -1;
		}
		if (msg == UsbDeviceEventTransferNotification && data.transfer.endpoint_index == endpoint) {
			return data.transfer.status == UsbDeviceTransferStatusCompleteOK ? (int64_t)data.transfer.bytes_completed : -1;
		}
		if (READ_SYSREG(CNTVCT_EL0) - last_pet > freq) {
			last_pet = READ_SYSREG(CNTVCT_EL0);
			wdt_pet();
		}
	}
}

static int usb_rx_queued;       /* usb_poll_command() has left the receive for the next command with the controller */

static int64_t
usb_rx(uint8_t *buf, uint64_t len)
{
	if (usb_rx_queued) {
		usb_rx_queued = 0;      /* (every command is received the same way, into the same buffer) */
	} else if (EFI_ERROR(USB->send(USB_EP_OUT, len, buf))) {
		return -1;
	}
	return usb_wait(USB_EP_OUT);
}

static int64_t
usb_tx(const uint8_t *data, uint64_t len)
{
	if (data != usb_tx_buf) {
		memcpy(usb_tx_buf, data, len);
	}
	if (EFI_ERROR(USB->send(USB_EP_IN, len, usb_tx_buf))) {
		return -1;
	}
	return usb_wait(USB_EP_IN);
}

static void
fb_reply(const char *code, const char *text)
{
	uint32_t n = 0;
	for (; *code; code++) {
		usb_tx_buf[n++] = (uint8_t)*code;
	}
	for (; *text && n < 63; text++) {
		usb_tx_buf[n++] = (uint8_t)*text;
	}
	usb_tx(usb_tx_buf, n);
}

static void
fb_reply_data(uint64_t len)
{
	char msg[13] = "DATA00000000";
	for (int i = 0; i < 8; i++) {
		msg[4 + i] = "0123456789abcdef"[(len >> (28 - 4 * i)) & 0xf];
	}
	usb_tx((const uint8_t *)msg, 12);
}

static int
starts_with(const char *s, const char *prefix)
{
	while (*prefix) {
		if (*s++ != *prefix++) {
			return 0;
		}
	}
	return 1;
}

/*
 * One command from the host. While a kernel runs on another core (running_live) only what does
 * not disturb it: questions, the screen, the log so far, and "oem stop".
 */
/* ------------------------------------------------------------------------ */
/* The iOS system image as an Android DSU image ("oem dsu")                  */

/*
 * Android's Dynamic System Updates keep an installed image in userdata as a pinned file, written
 * beneath the metadata encryption (libfiemap maps it with dm-linear onto the raw partition and
 * writes it through that), so on the storage it is plaintext. Where it is, libfiemap writes down
 * in /metadata/gsi/dsu/<slot>/lp_metadata: a liblp geometry block (4 KB) followed by a metadata
 * header and tables whose one partition, "system_gsi", lists the extents in 512-byte sectors of
 * userdata. /metadata is not encrypted; this loader has no ext4 reader and does not need one: the
 * file is small, and its blocks are found by their magic in the raw partition.
 *
 * "oem dsu"          say what was found (read only)
 * "oem dsu load N"   read the first N bytes (hex) of system_gsi into the resident area: the image
 *                    the kernel mounts as /dev/md0, as "oem ramdisk" would have had it over USB
 * Nothing here writes to the storage.
 */
/*
 * Write `n` bytes (whole blocks) at byte `offset` of system_gsi, and nowhere else: each piece is put
 * where the extents say that part of the image lives, and read back. 1 if all went in and came
 * back the same.
 */
static uint8_t dsu_check[8u << 20] __attribute__((aligned(4096)));

static int
dsu_write(efi_block_io *data, uint64_t offset, const uint8_t *src, uint64_t n)
{
	uint64_t bs = data->media->block_size, image_at = 0;

	if (dsu_is_unixnu || data == NULL || data == &nx_lun5_bio || data->write_blocks == NULL) {
		print("dsu: refusing write to read-only nx789j partition\n");
		return 0;
	}
	if (bb_efs_gate_check(0xffu, 0xffffu, "userdata", NULL, 0, offset / 4096ULL, bb_efs_gate_blocks(n),
	    BLOCK_OP_WRITE, "dsu_write") != 0) {
		return 0;
	}
	if (bs == 0 || offset % bs || n % bs || offset + n > dsu_bytes) {
		print("dsu: patch at %x of %d bytes: not whole blocks inside the image\n", offset, n);
		return 0;
	}
	for (unsigned x = 0; x < dsu_extents && n > 0; x++) {
		uint64_t len = dsu_extent[x].count * 512, start = dsu_extent[x].sector * 512;

		if (offset >= image_at + len) {
			image_at += len;
			continue;
		}
		while (n > 0 && offset < image_at + len) {
			uint64_t at = start + (offset - image_at);
			uint64_t piece = image_at + len - offset;

			if (piece > n) {
				piece = n;
			}
			if (piece > sizeof(dsu_check)) {
				piece = sizeof(dsu_check);
			}
			if (at % bs || EFI_ERROR(data->write_blocks(data, data->media->media_id, at / bs, piece, (void *)src)) ||
			    EFI_ERROR(data->flush_blocks(data)) ||
			    EFI_ERROR(data->read_blocks(data, data->media->media_id, at / bs, piece, dsu_check)) ||
			    memcmp(dsu_check, src, piece) != 0) {
				print("dsu: patch: writing %d bytes at sector %x failed or did not read back\n", piece, at / 512);
				return 0;
			}
			src += piece;
			offset += piece;
			n -= piece;
		}
		image_at += len;
	}
	return n == 0;
}

static efi_block_io *dsu_patch_data;     /* "oem dsu patch": the next download goes into the image */
static uint64_t dsu_patch_offset;

static void
dsu_command(char *cmd)
{
	efi_block_io *data;
	struct payload_info pi;
	uint64_t want, got = 0, t0;
	uint8_t *dest;

	log_len = 0;
	if (!dsu_find(&data)) {
		fb_reply("FAIL", "no DSU image (see oem log)");
		return;
	}
	if (starts_with(cmd, "oem dsu patch ")) {
		/*
		 * "oem dsu patch OFFSET" (hex): the next download (whole blocks, at most the download buffer)
		 * replaces those bytes of the image on the storage -- and in the resident area, if the image
		 * is loaded there.
		 */
		if (dsu_is_unixnu) {
			fb_reply("FAIL", "unixnu partition is read-only");
			return;
		}
		dsu_patch_offset = parse_number(cmd + 14, 16);
		if (dsu_patch_offset >= dsu_bytes || dsu_patch_offset % data->media->block_size) {
			fb_reply("FAIL", "bad offset");
			return;
		}
		dsu_patch_data = data;
		fb_reply("OKAY", "");
		return;
	}
	if (!starts_with(cmd, "oem dsu load ")) {
		fb_reply("OKAY", "");
		return;
	}
	want = parse_number(cmd + 13, 16);
	parse_payload(&pi, 0);
	if (want == 0 || want > dsu_bytes || !choose_window(&pi) ||
	    want > win_size - RESIDENT_RD_OFFSET - RESIDENT_RD_RESERVE) {
		fb_reply("FAIL", "bad size or no memory window");
		return;
	}
	log_len = 0;
	dest = (uint8_t *)(win_base + RESIDENT_RD_OFFSET);
	t0 = READ_SYSREG(CNTVCT_EL0);
	for (unsigned x = 0; x < dsu_extents && got < want; x++) {
		uint64_t bs = data->media->block_size, start = dsu_extent[x].sector * 512, left = dsu_extent[x].count * 512;

		if (start % bs) {
			fb_reply("FAIL", "extent not block aligned");
			return;
		}
		while (left > 0 && got < want) {
			uint64_t n = left < (8u << 20) ? left : (8u << 20);

			if (want - got < n) {
				n = (want - got + bs - 1) / bs * bs;
			}
			if (EFI_ERROR(data->read_blocks(data, data->media->media_id, start / bs, n, dest + got))) {
				print("dsu: read failed at sector %x\n", start / 512);
				resident_rd_size = 0;
				fb_reply("FAIL", "read failed");
				return;
			}
			start += n;
			left -= n;
			got += n;
		}
	}
	resident_rd_size = want;
	print("dsu: %d bytes read into the resident area in %d ms\n", want,
	    (READ_SYSREG(CNTVCT_EL0) - t0) / (READ_SYSREG(CNTFRQ_EL0) / 1000));
	fb_reply("OKAY", "");
}

static void
fb_command(char *cmd)
{
	int busy = running_live != NULL;

	host_last_cmd = READ_SYSREG(CNTVCT_EL0);

	{
		if (busy && (starts_with(cmd, "oem ramdisk") || starts_with(cmd, "download:") || starts_with(cmd, "oem run") ||
		    starts_with(cmd, "oem boot") || starts_with(cmd, "oem selftest") || starts_with(cmd, "oem hang") ||
		    starts_with(cmd, "oem recording") || starts_with(cmd, "oem sound") || starts_with(cmd, "oem clearscreen") ||
		    starts_with(cmd, "oem memmap"))) {
			fb_reply("FAIL", "a kernel is running (oem stop ends it)");
		} else if (starts_with(cmd, "oem stop")) {
			/* the kernel looks at this once a second and comes back as it does when its time is up */
			if (busy) {
				((struct kernel_live *)(uintptr_t)running_live)->stop = 1;
			}
			fb_reply("OKAY", "");
		} else if (starts_with(cmd, "getvar:")) {
			const char *var = cmd + 7;
			if (str_eq(var, "product")) {
				fb_reply("OKAY", "xnuloader");
			} else if (str_eq(var, "version")) {
				fb_reply("OKAY", "0.5");
			} else if (str_eq(var, "max-download-size")) {
				if (download_to_ramdisk) {
					fb_reply("OKAY", "0xffffffff");
				} else {
					char hex[12];
					uint64_t lim = PAYLOAD_MAX_SIZE - 0x100000ULL;
					hex[0] = '0';
					hex[1] = 'x';
					for (int i = 0; i < 8; i++) {
						hex[2 + i] = "0123456789abcdef"[(lim >> (28 - 4 * i)) & 0xf];
					}
					hex[10] = 0;
					fb_reply("OKAY", hex);
				}
			} else if (str_eq(var, "result")) {
				fb_reply("OKAY", last_result);
			} else if (str_eq(var, "screen") && SCREEN.base != 0) {
				/* width height bytes-per-row -- formatted here, not through the log, which a kernel run leaves full */
				char geom[40], *o = geom;
				uint64_t v[3] = { SCREEN.width, SCREEN.height, SCREEN.stride };
				for (int k = 0; k < 3; k++) {
					char digits[20];
					int nd = 0;
					uint64_t x = v[k];
					do {
						digits[nd++] = (char)('0' + x % 10);
						x /= 10;
					} while (x);
					if (k) {
						*o++ = ' ';
					}
					while (nd) {
						*o++ = digits[--nd];
					}
				}
				*o = 0;
				fb_reply("OKAY", geom);
			} else {
				fb_reply("OKAY", "");
			}
		} else if (starts_with(cmd, "oem read ") && !busy) {
			/*
			 * "oem read NAME OFFSET LENGTH" (hex; whole blocks, at most 2 MB): that part of a GPT
			 * partition into the staged buffer, for "fastboot get_staged". Read only -- for taking a
			 * look at what Android has (its vendor modules in super, say) without root.
			 */
			char name[40];
			unsigned k = 0;
			const char *c = cmd + 9;
			uint64_t off, len;
			efi_block_io *bio;

			while (*c != 0 && *c != ' ' && k + 1 < sizeof(name)) {
				name[k++] = *c++;
			}
			name[k] = 0;
			while (*c == ' ') {
				c++;
			}
			off = parse_number(c, 16);
			while (*c != 0 && *c != ' ') {
				c++;
			}
			while (*c == ' ') {
				c++;
			}
			len = parse_number(c, 16);
			bio = partition_named(name);
			if (bio == NULL || len == 0 || len > sizeof(out_buf) || off % bio->media->block_size ||
			    len % bio->media->block_size || off + len > (bio->media->last_block + 1) * bio->media->block_size ||
			    EFI_ERROR(bio->read_blocks(bio, bio->media->media_id, off / bio->media->block_size, len, out_buf))) {
				fb_reply("FAIL", "no such partition, or out of it");
				return;
			}
			staged_data = out_buf;
			staged_len = len;
			fb_reply("OKAY", "");
		} else if (starts_with(cmd, "oem dsu") && !busy) {
			dsu_command(cmd);
		} else if (starts_with(cmd, "oem ramdisk crc") && !busy) {
			/*
			 * "oem ramdisk crc": a CRC-32 of each 256 MB of the resident image into the log (then "oem
			 * log"): whether a run left it as it was uploaded, and which parts it changed.
			 */
			static uint32_t table[256];
			const uint8_t *base = (const uint8_t *)(win_base + RESIDENT_RD_OFFSET);

			if (table[1] == 0) {
				for (uint32_t i = 0; i < 256; i++) {
					uint32_t c = i;

					for (int k = 0; k < 8; k++) {
						c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1)));
					}
					table[i] = c;
				}
			}
			log_len = 0;            /* (the log of a run fills it: these lines would be dropped) */
			print("ramdisk crc: %d bytes at %x\n", resident_rd_size, win_base + RESIDENT_RD_OFFSET);
			for (uint64_t at = 0; at < resident_rd_size; at += RAMDISK_CRC_CHUNK) {
				uint64_t n = resident_rd_size - at < RAMDISK_CRC_CHUNK ? resident_rd_size - at : RAMDISK_CRC_CHUNK;
				uint32_t c = 0xffffffffu;

				for (uint64_t i = 0; i < n; i++) {
					c = table[(c ^ base[at + i]) & 0xff] ^ (c >> 8);
				}
				print("ramdisk crc %d: %x\n", at / RAMDISK_CRC_CHUNK, (uint64_t)~c);
			}
			fb_reply("OKAY", "");
		} else if (starts_with(cmd, "oem ramdisk patch ") && !busy) {
			/*
			 * "oem ramdisk patch OFFSET" (hex): the next download overwrites the resident image from
			 * OFFSET on -- an image changed in a few places is sent as those places only.
			 */
			uint64_t at = parse_number(cmd + 18, 16);

			if (resident_rd_size == 0 || at >= resident_rd_size) {
				fb_reply("FAIL", "no resident image there");
				return;
			}
			download_ramdisk_patch = at;
			download_to_ramdisk = 2;
			fb_reply("OKAY", "");
		} else if (starts_with(cmd, "oem ramdisk")) {
			/* "oem ramdisk": the next download is a root image for the resident area; "oem ramdisk none" drops it */
			struct payload_info pi;

			if (starts_with(cmd, "oem ramdisk none")) {
				resident_rd_size = 0;
				fb_reply("OKAY", "");
				return;
			}
			/*
			 * "oem ramdisk append": the next download goes after what the resident area holds already.
			 * A fastboot download is at most 4 GB (its size is 32 bits), and iOS 26's system image is
			 * more: tools/dada-run.sh sends it in pieces.
			 */
			download_ramdisk_append = starts_with(cmd, "oem ramdisk append");
			if (!download_ramdisk_append) {
				parse_payload(&pi, 0);
				log_len = 0;
			}
			if ((!download_ramdisk_append && !choose_window(&pi)) || win_size <= RESIDENT_RD_OFFSET + RESIDENT_RD_RESERVE) {
				fb_reply("FAIL", "no memory window");
				return;
			}
			download_to_ramdisk = 1;
			fb_reply("OKAY", "");
		} else if (starts_with(cmd, "download:")) {
			uint64_t total = parse_number(cmd + 9, 16), got = 0;
			uint64_t limit = PAYLOAD_MAX_SIZE - 0x100000;
			uint8_t *dest = (uint8_t *)PAYLOAD_BASE;
			int to_ramdisk = download_to_ramdisk;

			download_to_ramdisk = 0;
			uint64_t before = 0;

			if (to_ramdisk == 2) {
				/* a patch: inside what is there, nothing beyond its end */
				before = download_ramdisk_patch;
				limit = resident_rd_size - before;
				dest = (uint8_t *)(win_base + RESIDENT_RD_OFFSET + before);
			} else if (to_ramdisk) {
				before = download_ramdisk_append ? resident_rd_size : 0;
				limit = win_size - RESIDENT_RD_OFFSET - RESIDENT_RD_RESERVE - before;
				dest = (uint8_t *)(win_base + RESIDENT_RD_OFFSET + before);
				resident_rd_size = before;
			}
			download_ramdisk_append = 0;
			if (total == 0 || total > limit) {
				fb_reply("FAIL", "bad size");
				return;
			}
			fb_reply_data(total);
			while (got < total) {
				uint64_t want = total - got > USB_CHUNK ? USB_CHUNK : total - got;
				int64_t r = usb_rx(usb_rx_buf, want);
				if (r <= 0) {
					break;
				}
				memcpy(dest + got, usb_rx_buf, (size_t)r);
				got += (uint64_t)r;
				host_last_cmd = READ_SYSREG(CNTVCT_EL0);
			}
			if (got == total && dsu_patch_data != NULL && !to_ramdisk) {
				efi_block_io *data = dsu_patch_data;

				dsu_patch_data = NULL;
				if (!dsu_write(data, dsu_patch_offset, dest, total)) {
					fb_reply("FAIL", "patch not written (oem log)");
					return;
				}
				if (resident_rd_size >= dsu_patch_offset + total) {
					memcpy((uint8_t *)(win_base + RESIDENT_RD_OFFSET + dsu_patch_offset), dest, total);
				}
				fb_reply("OKAY", "");
				return;
			}
			if (got == total) {
				if (to_ramdisk == 1) {
					resident_rd_size = before + total;
				}
				fb_reply("OKAY", "");
			} else {
				fb_reply("FAIL", "short download");
			}
		} else if (starts_with(cmd, "upload")) {
			uint64_t sent = 0;
			fb_reply_data(staged_len);
			while (sent < staged_len) {
				uint64_t chunk = staged_len - sent > USB_CHUNK ? USB_CHUNK : staged_len - sent;
				if (usb_tx((const uint8_t *)staged_data + sent, chunk) < 0) {
					break;
				}
				sent += chunk;
				host_last_cmd = READ_SYSREG(CNTVCT_EL0);
			}
			fb_reply("OKAY", "");
		} else if (starts_with(cmd, "oem screenshot") || (starts_with(cmd, "oem fb") && (cmd[6] == 0 || cmd[6] == ' '))) {
			/* stage the raw framebuffer; "getvar screen" gives its geometry */
			if (SCREEN.base == 0) {
				fb_reply("FAIL", "no display");
				return;
			}
			staged_data = (const char *)(uintptr_t)SCREEN.base;
			staged_len = (uint64_t)SCREEN.stride * SCREEN.height;
			/* what the kernel drew went to memory, past our cache: drop the lines we still hold of it */
			for (uint64_t at = SCREEN.base & ~63ULL; at < SCREEN.base + staged_len; at += 64) {
				__asm__ volatile ("dc civac, %0" : : "r" (at) : "memory");
			}
			__asm__ volatile ("dsb sy" : : : "memory");
			fb_reply("OKAY", "");
		} else if (starts_with(cmd, "oem recording")) {
			/* stage what the kernel's display driver recorded (boot-arg rec_secs) */
			if (recording_data == NULL) {
				fb_reply("FAIL", "no recording");
				return;
			}
			staged_data = recording_data;
			staged_len = recording_len;
			fb_reply("OKAY", "");
		} else if (starts_with(cmd, "oem sound")) {
			/* stage what the kernel recorded of the sound (boot-arg rec_sound) */
			if (sound_data == NULL) {
				fb_reply("FAIL", "no sound recording");
				return;
			}
			staged_data = sound_data;
			staged_len = sound_len;
			fb_reply("OKAY", "");
		} else if (starts_with(cmd, "oem clearscreen")) {
			if (SCREEN.base != 0) {
				memset((void *)(uintptr_t)SCREEN.base, 0, (size_t)SCREEN.stride * SCREEN.height);
			}
			fb_reply("OKAY", "");
		} else if (starts_with(cmd, "oem run") || starts_with(cmd, "oem boot") || starts_with(cmd, "oem selftest")) {
			int selftest = starts_with(cmd, "oem selftest");
			const char *arg = selftest ? (cmd + 12) : starts_with(cmd, "oem boot") ? (cmd + 8) : (cmd + 7);
			while (*arg == ' ') {
				arg++;
			}
			int have_cp = selftest || (*arg >= '0' && *arg <= '9');
			uint64_t cp = selftest ? CHECKPOINT_SELFTEST : parse_number(arg, 10);

			set_result("running", cp, 0);
			fb_reply("OKAY", "");
			log_len = 0;
			print("== XNULOADER run (usb) ==\n");
			if (!run_kernel(have_cp, cp)) {
				set_result("not-started", 0, 0);
				compose_logs(NULL, 0);
			}
		} else if (starts_with(cmd, "oem hang")) {
			fb_reply("OKAY", "watchdog test: not petting any more");
			for (;;) {
			}
		} else if (starts_with(cmd, "oem ufs") && !busy) {
			/* read only: the storage's units, the GPT partitions and super's liblp metadata into the
			   log (then "oem log" and fetch it) -- for choosing where the iOS system image can live */
			log_len = 0;
			ufs_survey();
			fb_reply("OKAY", "");
		} else if (starts_with(cmd, "oem memmap")) {
			/* the firmware's memory map into the log (then "oem log" and fetch it) */
			print_memory_map();
			fb_reply("OKAY", "");
		} else if (starts_with(cmd, "oem log")) {
			if (busy) {
				compose_live_log(running_live, running_slide);
			} else {
				compose_logs(NULL, 0);
			}
			fb_reply("OKAY", "");
		} else if (starts_with(cmd, "reboot") || starts_with(cmd, "oem reboot")) {
			fb_reply("OKAY", "");
			BS->stall(200000);
			reboot();
		} else {
			fb_reply("FAIL", "unknown command");
		}
	}
}

/*
 * A kernel is running on another core and this one watches it: see whether the host has said
 * something meanwhile, without waiting for it to. This is how a run can be asked to end, and
 * the screen and the log be had while it lasts.
 */
static void
usb_poll_command(void)
{
	uint32_t msg = UsbDeviceEventNoEvent;
	uint64_t size = 0, n;
	usb_device_event_data data;
	char cmd[128];

	if (USB == NULL) {
		return;         /* this run was not started over USB */
	}
	if (!usb_rx_queued && usb_connected && !EFI_ERROR(USB->send(USB_EP_OUT, 511, usb_rx_buf))) {
		usb_rx_queued = 1;
	}
	USB->handle_event(&msg, &size, &data);
	if (msg == UsbDeviceEventDeviceStateChange) {
		usb_connected = (data.device_state == UsbDeviceStateConnected);
		usb_rx_queued = 0;
		return;
	}
	if (msg != UsbDeviceEventTransferNotification || data.transfer.endpoint_index != USB_EP_OUT) {
		return;
	}
	usb_rx_queued = 0;
	if (data.transfer.status != UsbDeviceTransferStatusCompleteOK || data.transfer.bytes_completed == 0) {
		return;
	}
	n = data.transfer.bytes_completed < sizeof(cmd) - 1 ? data.transfer.bytes_completed : sizeof(cmd) - 1;
	memcpy(cmd, usb_rx_buf, (size_t)n);
	cmd[n] = 0;
	fb_command(cmd);
}

static void
usb_command_loop(void)
{
	print("usb: entering fastboot loop (max_dl=%x)\n", (uint64_t)(PAYLOAD_MAX_SIZE - 0x100000ULL));
	checkpoint_ramoops("[XNULOADER] usb_cmd_loop_enter");
	screen_quiet = 1;
	for (;;) {
		char cmd[128];
		int64_t n;

		if (!usb_connected) {
			usb_wait(0xff); /* returns on the next cable state change */
			continue;
		}
		n = usb_rx(usb_rx_buf, 511);
		if (n <= 0) {
			continue;
		}
		if (n > (int64_t)sizeof(cmd) - 1) {
			n = sizeof(cmd) - 1;
		}
		memcpy(cmd, usb_rx_buf, (size_t)n);
		cmd[n] = 0;
		fb_command(cmd);
	}
}

/* ------------------------------------------------------------------------ */

/*
 * QEMU's "ramfb" display shows whatever guest memory it is told to, in any size; the firmware
 * only offers a few small landscape modes of it. So we point it at memory of our own with the
 * shape of the iPhone's screen, through the fw_cfg file "etc/ramfb" (the firmware's own mode
 * is simply replaced). In QEMU the display is then exactly what iOS expects; on the real phone
 * the kernel's display driver scales that picture to the panel.
 */
#define PHONE_WIDTH     1125            /* the screen of the iPhone X, whose identity we carry */
#define PHONE_HEIGHT    2436
/* HAKIOS_RAMFB_HEIGHT: QEMU's ramfb refuses a mode taller than 2048 (bochs-vbe's
 * VBE_DISPI_MAX_YRES), so the panel is asked for 2048 rows and the kernel scales the
 * 1125x2436 display into it -- the same thing it does on a real phone. */
#define RAMFB_HEIGHT    2048
#define FW_CFG_BASE     0x09020000ULL   /* QEMU virt: data at +0, selector at +8, DMA address at +16 */
#define FW_CFG_FILE_DIR 0x19
#define FW_CFG_DMA_SELECT 0x08
#define FW_CFG_DMA_WRITE  0x10

static uint32_t
be32(uint32_t v)
{
	return __builtin_bswap32(v);
}

static void
fw_cfg_read(void *buf, uint32_t len)
{
	for (uint32_t i = 0; i < len; i++) {
		((uint8_t *)buf)[i] = *(volatile uint8_t *)FW_CFG_BASE;
	}
}

static void
ramfb_phone_screen(void)
{
	static struct {
		uint64_t addr;
		uint32_t fourcc, flags, width, height, stride;
	} __attribute__((packed)) cfg;
	static struct {
		uint32_t control, length;
		uint64_t address;
	} dma;
	struct {
		uint32_t size;
		uint16_t select, reserved;
		char name[56];
	} file;
	uint32_t count, select = 0;
	uint64_t fb = 0, bytes = (uint64_t)PHONE_WIDTH * 4 * RAMFB_HEIGHT;

	*(volatile uint16_t *)(FW_CFG_BASE + 8) = __builtin_bswap16(FW_CFG_FILE_DIR);
	fw_cfg_read(&count, sizeof(count));
	count = be32(count);
	for (uint32_t i = 0; i < count && i < 256 && select == 0; i++) {
		fw_cfg_read(&file, sizeof(file));
		if (str_eq(file.name, "etc/ramfb")) {
			select = __builtin_bswap16(file.select);
		}
	}
	if (select == 0 || EFI_ERROR(BS->allocate_pages(AllocateAnyPages, EfiLoaderData, (bytes + 0xFFF) >> 12, &fb))) {
		return;
	}
	memset((void *)(uintptr_t)fb, 0, (size_t)bytes);
	cfg.addr = __builtin_bswap64(fb);
	cfg.fourcc = be32(0x34325258);          /* 'XR24': blue, green, red, unused */
	cfg.flags = 0;
	cfg.width = be32(PHONE_WIDTH);
	cfg.height = be32(RAMFB_HEIGHT);
	cfg.stride = be32(PHONE_WIDTH * 4);
	dma.control = be32(select << 16 | FW_CFG_DMA_SELECT | FW_CFG_DMA_WRITE);
	dma.length = be32(sizeof(cfg));
	dma.address = __builtin_bswap64((uint64_t)(uintptr_t)&cfg);
	*(volatile uint64_t *)(FW_CFG_BASE + 16) = __builtin_bswap64((uint64_t)(uintptr_t)&dma);
	if (dma.control != 0) {
		/* HAKIOS: this is the value we wrote ourselves; nothing writes back into it, so it
		 * says nothing about whether the request worked. QEMU's ramfb refuses a mode taller
		 * than 2048 (VBE_DISPI_MAX_YRES), and the mode it takes is the one in the panel. */
		print("ramfb: control %x after the request (the mode is taken as it stands)\n",
		    (uint64_t)be32(dma.control));
	}
	SCREEN.base = fb;
	SCREEN.width = PHONE_WIDTH;
	SCREEN.height = RAMFB_HEIGHT;
	SCREEN.stride = PHONE_WIDTH * 4;
}

static void
draw_status_bar(unsigned quarter, uint32_t bgra)
{
	uint64_t base = SCREEN.base != 0 ? SCREEN.base : 0xFC800000ULL;
	uint32_t w = SCREEN.width != 0 ? SCREEN.width : 1216U;
	uint32_t h = SCREEN.height != 0 ? SCREEN.height : 2688U;
	uint32_t stride = SCREEN.stride != 0 ? SCREEN.stride : (w * 4U);

	if (base == 0 || w < 4 || h < 16 || stride < w * 4U || quarter >= 4) {
		return;
	}
	uint32_t y0 = h - 16U;
	uint32_t x0 = (quarter * w) / 4U;
	uint32_t x1 = ((quarter + 1U) * w) / 4U;
	for (uint32_t y = y0; y < h; y++) {
		volatile uint32_t *row = (volatile uint32_t *)(uintptr_t)(base + (uint64_t)y * stride);
		for (uint32_t x = x0; x < x1; x++) {
			row[x] = bgra;
		}
	}
	clean_dcache(base + (uint64_t)y0 * stride, base + (uint64_t)h * stride);
}

static void
checkpoint_ramoops(const char *tag)
{
	if (tag != NULL) {
		print("%s\n", tag);
	}
	compose_logs(NULL, 0);
	ramoops_mirror(NULL, 0);
}

static void __attribute__((noreturn))
poweroff(void)
{
	int64_t st;

	print("loader: orderly poweroff requested by iOS\n");
	(void)block_flush_dirty_writes();
	hc_take_back("before poweroff");
	nx_ufshc_restore("before poweroff");
	wdt_pet();
	if (PLAT == &platform_nx789j) {
		(void)nx789j_clear_dload_sdi();
	}
	flush_log();
	st = psci_call(PSCI_SYSTEM_OFF, 0, 0, 0);
	print("loader: PSCI_SYSTEM_OFF returned %x; trying EfiResetShutdown\n", (uint64_t)st);
	flush_log();
	ST->rt->reset_system(2 /* EfiResetShutdown */, 0, 0, NULL);
	print("loader: EfiResetShutdown returned; falling back to reboot\n");
	flush_log();
	reboot();
	for (;;) {
	}
}

efi_status EFIAPI
efi_main(efi_handle image, efi_system_table *st)
{
	static const efi_guid gop_guid = EFI_GOP_GUID;
	struct payload_info pi;

	ST = st;
	BS = st->bs;
	IMAGE = image;

	BS->set_watchdog_timer(0, 0, 0, NULL);
	print("== XNULOADER v3 ==\n");
	print("CurrentEL=%x MIDR=%x MMFR0=%x CNTFRQ=%d image=%x\n", READ_SYSREG(CurrentEL) >> 2, READ_SYSREG(MIDR_EL1),
	    READ_SYSREG(ID_AA64MMFR0_EL1), READ_SYSREG(CNTFRQ_EL0), (uint64_t)(uintptr_t)&__ImageBase);

	PLAT = &platform_qemu_virt;
	if (EFI_ERROR(BS->locate_protocol(&gop_guid, NULL, (void **)&GOP)) || GOP->mode == NULL ||
	    GOP->mode->info == NULL || GOP->mode->fb_base == 0) {
		GOP = NULL;                     /* no display (QEMU without -device ramfb) */
	} else {
		SCREEN.base = GOP->mode->fb_base;
		SCREEN.width = GOP->mode->info->width;
		SCREEN.height = GOP->mode->info->height;
		SCREEN.stride = GOP->mode->info->pixels_per_scanline * 4;
		for (unsigned i = 0; i < sizeof(platforms) / sizeof(platforms[0]); i++) {
			if (platforms[i]->fb_base == SCREEN.base &&
			    (platforms[i]->panel_width == 0 ||
			     (platforms[i]->panel_width == SCREEN.width &&
			      platforms[i]->panel_height == SCREEN.height))) {
				PLAT = platforms[i];
				break;
			}
		}
		if (PLAT == &platform_nx789j) {
			ramoops_save_uefi_head();
			/* Disarm XBL/ABL SDI + 0x01fd9000 dload cookie upfront so any WDT/NOC reset boots Android cleanly instead of ZTE Memorydump Mode. */
			(void)nx789j_clear_dload_sdi();
		} else if (PLAT == &platform_qemu_virt) {
			ramfb_phone_screen();
		}
		print("display %d x %d at %x\n", (uint64_t)SCREEN.width, (uint64_t)SCREEN.height, SCREEN.base);
	}
	print("platform %s\n", PLAT->name);
	draw_status_bar(2, 0xFFFF00FFU);
	checkpoint_ramoops("[XNULOADER] efi_main");

	install_exception_hook();
	wdt_arm();

	int have_payload = parse_payload(&pi, 0);
	print("payload: have=%d usb_mode=%d\n", (uint64_t)have_payload, (uint64_t)pi.usb_mode);
	if (have_payload && pi.usb_mode) {
		checkpoint_ramoops("[XNULOADER] usb_mode_enter");
		if (usb_start()) {
			flush_log();
			usb_command_loop();
		}
		checkpoint_ramoops("[XNULOADER] usb_mode_failed");
		draw_status_bar(3, 0xFFFF2222U);
		BS->stall(200000);
		reboot();
		return 0;
	}

	/* One-shot mode: run the kernel that came with the image, then honor poweroff or reset. */
	if (have_payload) {
		kernel_return_intent = 0;
		run_kernel(0, 0);
		if (kernel_return_intent == LOADER_INTENT_POWEROFF) {
			poweroff();
		}
	}
	reboot();
	return 0;
}
