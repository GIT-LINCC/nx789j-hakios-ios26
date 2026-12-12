/*
 * SM8750 Iris VPU v3.5 hardware bring-up & quiesce for NX789J:
 *   - Lazy firmware discovery (fw/vpu35_4v.mbn via redwood_image_file or VFS)
 *   - ELF32/ELF64 MBN parser & Qualcomm PAS 9 authentication into video_region@0x9c300000
 *     using <4 GiB lowdma staging for PAS_INIT_IMAGE metadata
 *   - Per-client RPMh MMCX/MXC ARC & MM0/MC0 BCM votes (HAKIOS_RPMH_CLIENT_IRIS)
 *   - GCC video branches, VIDEO_CC Lucid Ole PLL0 (720 MHz) & MVS0C/MVS0 GDSCs
 *   - redwood_smmu_lock-protected apps-smmu@0x15000000 Stage-1 CB for SID 0x1940 & 0x1947
 *   - VPU35 presets, HFI Gen2 queue table setup, CTRL_INIT handshake, & clean return quiesce
 */
#include "nx789j_iris_private.h"

#define IRIS_MBN_META_MAX               0x4000u
#define IRIS_MBN_MAX_SEGS               32u

#define IRIS_SCM_PAS_INIT_IMAGE         0x42000201ULL
#define IRIS_SCM_PAS_MEM_SETUP          0x42000202ULL
#define IRIS_SCM_PAS_AUTH_AND_RESET     0x42000205ULL
#define IRIS_SCM_PAS_SHUTDOWN           0x42000206ULL
#define IRIS_SCM_MEM_PROTECT_VIDEO_VAR  0x42000c08ULL
#define IRIS_SCM_INTERRUPTED            1ULL

/* SMMU Stage-1 PTE flags (MAIR0 = 0xf404ff44: idx0=NC, idx1=WBWA, idx2=Device-nGnRE) */
#define IRIS_PTE_TABLE                  3ULL
#define IRIS_PTE_ADDR_MASK              0x0000fffffffff000ULL
#define IRIS_PTE_NORMAL_NC              (3ULL | (1ULL << 6) | (0ULL << 2) | (3ULL << 8) | (1ULL << 10) | (1ULL << 11))
#define IRIS_PTE_NORMAL_WB              (3ULL | (1ULL << 6) | (1ULL << 2) | (3ULL << 8) | (1ULL << 10) | (1ULL << 11))
#define IRIS_PTE_DEVICE_XN              (3ULL | (2ULL << 2) | (1ULL << 10) | (1ULL << 11) | (3ULL << 53))

struct iris_mbn_seg {
	uint32_t file_off;
	uint32_t file_sz;
	uint64_t paddr;
	uint32_t mem_sz;
};

struct iris_mbn_image {
	uint32_t header_size;
	uint32_t hash_off;
	uint32_t hash_size;
	uint64_t min_paddr;
	uint32_t total_mem_size;
	uint32_t seg_count;
	struct iris_mbn_seg segs[IRIS_MBN_MAX_SEGS];
};

static uint16_t
le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t
le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	    ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t
le64(const uint8_t *p)
{
	return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32);
}

bool iris_mbn_parse(const uint8_t *data, size_t size, struct iris_mbn_image *img);

bool
iris_mbn_parse(const uint8_t *data, size_t size, struct iris_mbn_image *img)
{
	uint64_t phoff = 0, max_end = 0;
	uint16_t ehsize = 0, phentsize = 0, phnum = 0;
	bool is64 = false, hash_found = false;

	if (data == NULL || img == NULL || size < 64 || memcmp(data, "\177ELF", 4) != 0 || data[5] != 1) {
		return false;
	}
	memset(img, 0, sizeof(*img));
	img->min_paddr = ~0ULL;

	if (data[4] == 1) {
		is64 = false;
		phoff = le32(data + 28);
		ehsize = le16(data + 40);
		phentsize = le16(data + 42);
		phnum = le16(data + 44);
		if (ehsize != 52 || phentsize != 32) {
			return false;
		}
	} else if (data[4] == 2) {
		is64 = true;
		phoff = le64(data + 32);
		ehsize = le16(data + 52);
		phentsize = le16(data + 54);
		phnum = le16(data + 56);
		if (ehsize != 64 || phentsize != 56) {
			return false;
		}
	} else {
		return false;
	}

	if (phnum < 2 || phnum > 64 || phoff < ehsize || phoff + (uint64_t)phnum * phentsize > size) {
		return false;
	}
	const uint8_t *ph0 = data + phoff;
	img->header_size = is64 ? (uint32_t)le64(ph0 + 32) : le32(ph0 + 16);
	if (img->header_size < phoff + (uint32_t)phnum * phentsize || img->header_size > size) {
		return false;
	}

	for (uint16_t i = 1; i < phnum; i++) {
		const uint8_t *ph = data + phoff + (size_t)i * phentsize;
		uint32_t type = le32(ph);
		uint32_t flags = is64 ? le32(ph + 4) : le32(ph + 24);
		uint64_t off = is64 ? le64(ph + 8) : le32(ph + 4);
		uint64_t paddr = is64 ? le64(ph + 24) : le32(ph + 12);
		uint64_t filesz = is64 ? le64(ph + 32) : le32(ph + 16);
		uint64_t memsz = is64 ? le64(ph + 40) : le32(ph + 20);

		if ((flags & 0x07000000u) == 0x02000000u) {
			if (hash_found || filesz == 0 || off + filesz > size) {
				return false;
			}
			img->hash_off = (uint32_t)off;
			img->hash_size = (uint32_t)filesz;
			hash_found = true;
			continue;
		}
		if (type != 1u || memsz == 0) {
			continue;
		}
		if (img->seg_count >= IRIS_MBN_MAX_SEGS || filesz > memsz ||
		    off + filesz > size || memsz > IRIS_VIDEO_MEM_SIZE) {
			return false;
		}
		struct iris_mbn_seg *s = &img->segs[img->seg_count++];
		s->file_off = (uint32_t)off;
		s->file_sz = (uint32_t)filesz;
		s->paddr = paddr;
		s->mem_sz = (uint32_t)memsz;
		if (paddr < img->min_paddr) {
			img->min_paddr = paddr;
		}
		if (paddr + memsz > max_end) {
			max_end = paddr + memsz;
		}
	}

	if (!hash_found || img->seg_count == 0 || (img->min_paddr & 0xfffULL) != 0 ||
	    img->header_size + img->hash_size > IRIS_MBN_META_MAX || max_end <= img->min_paddr) {
		return false;
	}
	uint64_t span = ((max_end + 0xfffULL) & ~0xfffULL) - img->min_paddr;
	if (span == 0 || span > IRIS_VIDEO_MEM_SIZE) {
		return false;
	}
	img->total_mem_size = (uint32_t)span;
	return true;
}

#ifndef NX789J_IRIS_HOST_TEST

#include "hakios_soc.h"

static inline uint32_t
mmio_r32(vm_offset_t base, uint32_t off)
{
	uint32_t v;

	__asm__ volatile ("ldr %w0, [%1]" : "=r" (v) : "r" (base + off) : "memory");
	__asm__ volatile ("dsb ld" ::: "memory");
	return v;
}

static inline void
mmio_w32(vm_offset_t base, uint32_t off, uint32_t v)
{
	__asm__ volatile ("dsb sy" ::: "memory");
	__asm__ volatile ("str %w0, [%1]" :: "r" (v), "r" (base + off) : "memory");
	__asm__ volatile ("dsb sy" ::: "memory");
}

static void
iris_wcomb_zero(vm_offset_t dst, size_t len)
{
	size_t i = 0;

	while (i < len && ((dst + i) & 7UL) != 0) {
		*(volatile uint8_t *)(dst + i) = 0;
		i++;
	}
	while (i + 8 <= len) {
		*(volatile uint64_t *)(dst + i) = 0ULL;
		i += 8;
	}
	while (i < len) {
		*(volatile uint8_t *)(dst + i) = 0;
		i++;
	}
}

static void
iris_wcomb_copy(vm_offset_t dst, const uint8_t *src, size_t len)
{
	size_t i = 0;

	while (i < len && ((dst + i) & 7UL) != 0) {
		*(volatile uint8_t *)(dst + i) = src[i];
		i++;
	}
	while (i + 8 <= len) {
		uint64_t w;
		memcpy(&w, src + i, sizeof(w));
		*(volatile uint64_t *)(dst + i) = w;
		i += 8;
	}
	while (i < len) {
		*(volatile uint8_t *)(dst + i) = src[i];
		i++;
	}
}

static void
iris_wcomb_read(uint8_t *dst, vm_offset_t src, size_t len)
{
	size_t i = 0;

	while (i < len && ((src + i) & 7UL) != 0) {
		dst[i] = *(volatile uint8_t *)(src + i);
		i++;
	}
	while (i + 8 <= len) {
		uint64_t w = *(volatile uint64_t *)(src + i);
		memcpy(dst + i, &w, sizeof(w));
		i += 8;
	}
	while (i < len) {
		dst[i] = *(volatile uint8_t *)(src + i);
		i++;
	}
}

static void
iris_uc_setup_wcomb(void)
{
	if (!g_iris.uc_nc_ready && g_iris.uc_region.kva != 0 && g_iris.uc_region.size > 0u) {
		uint32_t psz = (uint32_t)PAGE_SIZE;
		uint32_t npages = g_iris.uc_region.size / psz;
		if (npages > 0u && npages <= IRIS_UC_MAX_PAGES &&
		    (g_iris.uc_region.size % psz) == 0u) {
			/* Flush & invalidate cacheable alias ONCE before exposing WCOMB alias. */
			iris_cache_clean_inval((const void *)g_iris.uc_region.kva, g_iris.uc_region.size);
			bool all_ok = true;
			for (uint32_t p = 0; p < npages; p++) {
				uint64_t pa = kvtophys(g_iris.uc_region.kva + (vm_offset_t)p * psz);
				vm_offset_t va = (pa != 0) ? ml_io_map_wcomb((vm_offset_t)pa, psz) : 0;
				if (va == 0) {
					for (uint32_t k = 0; k < p; k++) {
						ml_io_unmap(g_iris.uc_nc_pages[k], psz);
						g_iris.uc_nc_pages[k] = 0;
					}
					all_ok = false;
					break;
				}
				g_iris.uc_nc_pages[p] = va;
			}
			if (all_ok) {
				g_iris.uc_nc_page_size = psz;
				g_iris.uc_nc_page_count = npages;
				g_iris.uc_nc_ready = true;
				iris_say("HFI UC queue mapped WCOMB (%u pages x %u B, zero cache-line race)\n",
				    npages, psz);
			}
		}
	}
	if (g_iris.sfr_nc == 0 && g_iris.sfr_region.kva != 0 && g_iris.sfr_region.size > 0u) {
		iris_cache_clean_inval((const void *)g_iris.sfr_region.kva, g_iris.sfr_region.size);
		uint64_t spa = kvtophys(g_iris.sfr_region.kva);
		if (spa != 0) {
			g_iris.sfr_nc = ml_io_map_wcomb((vm_offset_t)spa, PAGE_SIZE);
		}
	}
}

uint32_t
iris_uc_read32(uint32_t off)
{
	if (g_iris.uc_region.kva == 0 || off > g_iris.uc_region.size ||
	    g_iris.uc_region.size - off < sizeof(uint32_t) || (off & 3u) != 0u) {
		return 0u;
	}
	if (g_iris.uc_nc_ready) {
		uint32_t p = off / g_iris.uc_nc_page_size;
		uint32_t po = off % g_iris.uc_nc_page_size;
		if (p < g_iris.uc_nc_page_count && po <= g_iris.uc_nc_page_size - 4u) {
			__asm__ volatile ("dsb ld" ::: "memory");
			uint32_t v = *(volatile uint32_t *)(g_iris.uc_nc_pages[p] + po);
			__asm__ volatile ("dsb ld" ::: "memory");
			return v;
		}
	}
	const uint8_t *ptr = (const uint8_t *)g_iris.uc_region.kva + off;
	iris_cache_clean_inval(ptr, sizeof(uint32_t));
	uint32_t v = 0u;
	memcpy(&v, ptr, sizeof(v));
	return v;
}

void
iris_uc_write32(uint32_t off, uint32_t val)
{
	if (g_iris.uc_region.kva == 0 || off > g_iris.uc_region.size ||
	    g_iris.uc_region.size - off < sizeof(uint32_t) || (off & 3u) != 0u) {
		return;
	}
	if (g_iris.uc_nc_ready) {
		uint32_t p = off / g_iris.uc_nc_page_size;
		uint32_t po = off % g_iris.uc_nc_page_size;
		if (p < g_iris.uc_nc_page_count && po <= g_iris.uc_nc_page_size - 4u) {
			__asm__ volatile ("dsb st" ::: "memory");
			*(volatile uint32_t *)(g_iris.uc_nc_pages[p] + po) = val;
			__asm__ volatile ("dsb st" ::: "memory");
			return;
		}
	}
	uint8_t *ptr = (uint8_t *)g_iris.uc_region.kva + off;
	memcpy(ptr, &val, sizeof(val));
	iris_cache_clean_inval(ptr, sizeof(uint32_t));
}

void
iris_uc_read_bytes(void *dst, uint32_t off, uint32_t len)
{
	if (dst == NULL || len == 0u || g_iris.uc_region.kva == 0 ||
	    off > g_iris.uc_region.size || len > g_iris.uc_region.size - off) {
		return;
	}
	if (g_iris.uc_nc_ready) {
		__asm__ volatile ("dsb ld" ::: "memory");
		uint8_t *out = (uint8_t *)dst;
		uint32_t done = 0u;
		while (done < len) {
			uint32_t cur = off + done;
			uint32_t p = cur / g_iris.uc_nc_page_size;
			uint32_t po = cur % g_iris.uc_nc_page_size;
			uint32_t chunk = g_iris.uc_nc_page_size - po;
			if (chunk > len - done) {
				chunk = len - done;
			}
			if (p >= g_iris.uc_nc_page_count) {
				break;
			}
			iris_wcomb_read(out + done, g_iris.uc_nc_pages[p] + po, chunk);
			done += chunk;
		}
		__asm__ volatile ("dsb ld" ::: "memory");
		return;
	}
	const uint8_t *ptr = (const uint8_t *)g_iris.uc_region.kva + off;
	iris_cache_clean_inval(ptr, len);
	memcpy(dst, ptr, len);
}

void
iris_uc_write_bytes(uint32_t off, const void *src, uint32_t len)
{
	if (src == NULL || len == 0u || g_iris.uc_region.kva == 0 ||
	    off > g_iris.uc_region.size || len > g_iris.uc_region.size - off) {
		return;
	}
	if (g_iris.uc_nc_ready) {
		const uint8_t *in = (const uint8_t *)src;
		uint32_t done = 0u;
		while (done < len) {
			uint32_t cur = off + done;
			uint32_t p = cur / g_iris.uc_nc_page_size;
			uint32_t po = cur % g_iris.uc_nc_page_size;
			uint32_t chunk = g_iris.uc_nc_page_size - po;
			if (chunk > len - done) {
				chunk = len - done;
			}
			if (p >= g_iris.uc_nc_page_count) {
				break;
			}
			iris_wcomb_copy(g_iris.uc_nc_pages[p] + po, in + done, chunk);
			done += chunk;
		}
		__asm__ volatile ("dsb st" ::: "memory");
		return;
	}
	uint8_t *ptr = (uint8_t *)g_iris.uc_region.kva + off;
	memcpy(ptr, src, len);
	iris_cache_clean_inval(ptr, len);
}

void
iris_uc_zero_all(void)
{
	if (g_iris.uc_region.kva == 0 || g_iris.uc_region.size == 0u) {
		return;
	}
	if (g_iris.uc_nc_ready) {
		for (uint32_t p = 0; p < g_iris.uc_nc_page_count; p++) {
			iris_wcomb_zero(g_iris.uc_nc_pages[p], g_iris.uc_nc_page_size);
		}
		__asm__ volatile ("dsb sy" ::: "memory");
		return;
	}
	memset((void *)g_iris.uc_region.kva, 0, g_iris.uc_region.size);
	iris_cache_clean_inval((const void *)g_iris.uc_region.kva, g_iris.uc_region.size);
}

uint32_t
iris_sfr_read32(uint32_t off)
{
	if (g_iris.sfr_region.kva == 0 || off > g_iris.sfr_region.size ||
	    g_iris.sfr_region.size - off < sizeof(uint32_t) || (off & 3u) != 0u) {
		return 0u;
	}
	if (g_iris.sfr_nc != 0 && off <= PAGE_SIZE - 4u) {
		__asm__ volatile ("dsb ld" ::: "memory");
		uint32_t v = *(volatile uint32_t *)(g_iris.sfr_nc + off);
		__asm__ volatile ("dsb ld" ::: "memory");
		return v;
	}
	const uint8_t *ptr = (const uint8_t *)g_iris.sfr_region.kva + off;
	iris_cache_clean_inval(ptr, sizeof(uint32_t));
	uint32_t v = 0u;
	memcpy(&v, ptr, sizeof(v));
	return v;
}

void
iris_sfr_write32(uint32_t off, uint32_t val)
{
	if (g_iris.sfr_region.kva == 0 || off > g_iris.sfr_region.size ||
	    g_iris.sfr_region.size - off < sizeof(uint32_t) || (off & 3u) != 0u) {
		return;
	}
	if (g_iris.sfr_nc != 0 && off <= PAGE_SIZE - 4u) {
		__asm__ volatile ("dsb st" ::: "memory");
		*(volatile uint32_t *)(g_iris.sfr_nc + off) = val;
		__asm__ volatile ("dsb st" ::: "memory");
		return;
	}
	uint8_t *ptr = (uint8_t *)g_iris.sfr_region.kva + off;
	memcpy(ptr, &val, sizeof(val));
	iris_cache_clean_inval(ptr, sizeof(uint32_t));
}

void
iris_sfr_read_bytes(void *dst, uint32_t off, uint32_t len)
{
	if (dst == NULL || len == 0u || g_iris.sfr_region.kva == 0 ||
	    off > g_iris.sfr_region.size || len > g_iris.sfr_region.size - off) {
		return;
	}
	if (g_iris.sfr_nc != 0 && off <= PAGE_SIZE && len <= PAGE_SIZE - off) {
		__asm__ volatile ("dsb ld" ::: "memory");
		iris_wcomb_read((uint8_t *)dst, g_iris.sfr_nc + off, len);
		__asm__ volatile ("dsb ld" ::: "memory");
		return;
	}
	const uint8_t *ptr = (const uint8_t *)g_iris.sfr_region.kva + off;
	iris_cache_clean_inval(ptr, len);
	memcpy(dst, ptr, len);
}

void
iris_sfr_zero_all(void)
{
	if (g_iris.sfr_region.kva == 0 || g_iris.sfr_region.size == 0u) {
		return;
	}
	if (g_iris.sfr_nc != 0) {
		uint32_t sz = g_iris.sfr_region.size < PAGE_SIZE ? g_iris.sfr_region.size : (uint32_t)PAGE_SIZE;
		iris_wcomb_zero(g_iris.sfr_nc, sz);
		__asm__ volatile ("dsb sy" ::: "memory");
		return;
	}
	memset((void *)g_iris.sfr_region.kva, 0, g_iris.sfr_region.size);
	iris_cache_clean_inval((const void *)g_iris.sfr_region.kva, g_iris.sfr_region.size);
}

uint64_t
iris_now_us(void)
{
	uint64_t ns = 0;

	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / 1000ULL;
}

void
iris_sleep_us(uint32_t us)
{
	delay_for_interval(us, NSEC_PER_USEC);
}

void
iris_cache_clean_inval(const void *addr, size_t len)
{
	if (len == 0) {
		return;
	}
	uintptr_t cur = (uintptr_t)addr & ~63UL;
	uintptr_t end = ((uintptr_t)addr + len + 63UL) & ~63UL;

	__asm__ volatile ("dsb sy" ::: "memory");
	while (end > cur && (end - cur) >= 256UL) {
		__asm__ volatile (
		    "dc civac, %0\n\t"
		    "dc civac, %1\n\t"
		    "dc civac, %2\n\t"
		    "dc civac, %3"
		    :: "r" (cur), "r" (cur + 64UL), "r" (cur + 128UL), "r" (cur + 192UL)
		    : "memory");
		cur += 256UL;
	}
	for (; cur < end; cur += 64UL) {
		__asm__ volatile ("dc civac, %0" :: "r" (cur) : "memory");
	}
	__asm__ volatile ("dsb sy\nisb" ::: "memory");
}

static int32_t
iris_scm_call_ex(uint64_t fn, uint64_t arginfo, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, bool atomic, uint64_t *ans_out)
{
	struct hakios_scm_res res = { ~0ULL, 0ULL, 0ULL };
	int32_t rc = hakios_scm_call_ex(fn, arginfo, a0, a1, a2, a3, atomic, &res);

	if (ans_out != NULL) {
		*ans_out = res.a1;
	}
	return rc;
}

static int32_t
iris_scm_call(uint64_t fn, uint64_t arginfo, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t *ans_out)
{
	return iris_scm_call_ex(fn, arginfo, a0, a1, a2, a3, false, ans_out);
}

static const uint8_t *
iris_vfs_read_fw(const char *path, uint64_t *size_out)
{
	vfs_context_t ctx = vfs_context_current();
	vnode_t vp = NULLVP;
	struct vnode_attr va;
	uint8_t *buf = NULL;
	int resid = 0;

	if (vnode_open(path, FREAD, 0, 0, &vp, ctx) != 0) {
		return NULL;
	}
	VATTR_INIT(&va);
	VATTR_WANTED(&va, va_data_size);
	if (vnode_getattr(vp, &va, ctx) != 0 || va.va_data_size < 4096 || va.va_data_size > 8 * 1024 * 1024) {
		vnode_close(vp, FREAD, ctx);
		return NULL;
	}
	buf = kalloc_data((size_t)va.va_data_size, Z_WAITOK | Z_ZERO);
	if (buf == NULL) {
		vnode_close(vp, FREAD, ctx);
		return NULL;
	}
	if (vn_rdwr(UIO_READ, vp, (caddr_t)buf, (int)va.va_data_size, 0, UIO_SYSSPACE, 0,
	    vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx)) != 0 || resid != 0) {
		kfree_data(buf, (size_t)va.va_data_size);
		vnode_close(vp, FREAD, ctx);
		return NULL;
	}
	vnode_close(vp, FREAD, ctx);
	g_iris.fw_vfs_buf = buf;
	*size_out = va.va_data_size;
	return buf;
}

bool
iris_hw_probe_firmware(void)
{
	struct iris_mbn_image img;
	uint64_t sz = 0;
	int disk = 0;

	if (g_iris.fw_checked) {
		return g_iris.fw_present;
	}
	g_iris.fw_checked = true;

	const uint8_t *data = redwood_image_file("fw", "vpu35_4v.mbn", &sz, &disk);
	if (data == NULL) {
		data = iris_vfs_read_fw("/redwood/fw/vpu35_4v.mbn", &sz);
	}
	if (data == NULL) {
		data = iris_vfs_read_fw("/private/var/firmware/vpu35_4v.mbn", &sz);
	}
	if (data == NULL || !iris_mbn_parse(data, (size_t)sz, &img)) {
		iris_say("vpu35_4v.mbn not present or invalid (sz=%llu)\n", (unsigned long long)sz);
		return false;
	}
	g_iris.fw_data = data;
	g_iris.fw_size = (uint32_t)sz;
	g_iris.fw_present = true;
	iris_say("firmware ready: vpu35_4v.mbn (%u B, %u segs, span=%#x)\n",
	    g_iris.fw_size, img.seg_count, img.total_mem_size);
	return true;
}

#endif /* !NX789J_IRIS_HOST_TEST */

#if !defined(NX789J_IRIS_HOST_TEST) || defined(NX789J_IRIS_HOST_TEST_HW)

/* ---- SMMU Stage-1 3-level page table (39-bit IOVA, 4 KiB granule) + Wave 22 DMA pool/batch --- */

#ifdef NX789J_IRIS_HOST_TEST_HW
extern bool iris_host_hw_kmem_alloc(vm_offset_t *kva_out, uint32_t size);
extern void iris_host_hw_kmem_free(vm_offset_t kva, uint32_t size);
extern uint64_t iris_host_hw_kvtophys(vm_offset_t va);
extern bool iris_host_hw_tlb_sync(void);

static inline bool
iris_hw_kmem_alloc(vm_offset_t *kva_out, uint32_t size)
{
	return iris_host_hw_kmem_alloc(kva_out, size);
}

static inline void
iris_hw_kmem_free(vm_offset_t kva, uint32_t size)
{
	iris_host_hw_kmem_free(kva, size);
}

static inline uint64_t
iris_hw_kvtophys(vm_offset_t va)
{
	return iris_host_hw_kvtophys(va);
}

static bool
iris_smmu_tlb_sync(void)
{
	if (!g_iris.smmu_ready) {
		return false;
	}
	if (iris_host_hw_tlb_sync()) {
		g_iris.smmu_tlb_syncs++;
		return true;
	}
	g_iris.smmu_tlb_fails++;
	g_iris.fault_count++;
	return false;
}
#else
static inline bool
iris_hw_kmem_alloc(vm_offset_t *kva_out, uint32_t size)
{
	return kmem_alloc(kernel_map, kva_out, size, KMA_KOBJECT | KMA_ZERO | KMA_DATA,
	    VM_KERN_MEMORY_BSD) == KERN_SUCCESS;
}

static inline void
iris_hw_kmem_free(vm_offset_t kva, uint32_t size)
{
	kmem_free(kernel_map, kva, size);
}

static inline uint64_t
iris_hw_kvtophys(vm_offset_t va)
{
	return kvtophys(va);
}

static bool
iris_smmu_tlb_sync(void)
{
	if (!g_iris.smmu_ready || g_iris.smmu == 0) {
		return false;
	}
	uint32_t cb_off = (g_iris.smmu_pages + g_iris.smmu_cb) * g_iris.smmu_page;
	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_TLBIASID, g_iris.smmu_cb);
	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_TLBSYNC, 0);
	for (uint32_t i = 0; i < 2000u; i++) {
		if ((mmio_r32(g_iris.smmu, cb_off + IRIS_CB_TLBSTATUS) & 1u) == 0) {
			g_iris.smmu_tlb_syncs++;
			return true;
		}
		iris_sleep_us(2);
	}
	g_iris.smmu_tlb_fails++;
	g_iris.fault_count++;
	return false;
}
#endif /* NX789J_IRIS_HOST_TEST_HW */

static vm_offset_t
iris_smmu_get_table(uint8_t level, uint32_t key, uint64_t *pa_out)
{
	if (level == 2u && g_iris.smmu_l3_cache_idx < g_iris.table_count) {
		const struct iris_smmu_table *c = &g_iris.tables[g_iris.smmu_l3_cache_idx];
		if (c->level == 2u && c->key == key) {
			*pa_out = c->pa;
			return c->kva;
		}
	}
	for (uint32_t i = 0; i < g_iris.table_count; i++) {
		if (g_iris.tables[i].level == level && g_iris.tables[i].key == key) {
			if (level == 2u) {
				g_iris.smmu_l3_cache_idx = i;
			}
			*pa_out = g_iris.tables[i].pa;
			return g_iris.tables[i].kva;
		}
	}
	if (g_iris.table_count >= IRIS_SMMU_MAX_TABLES) {
		return 0;
	}
	vm_offset_t kva = 0;
	if (!iris_hw_kmem_alloc(&kva, (uint32_t)PAGE_SIZE)) {
		return 0;
	}
	uint64_t pa = iris_hw_kvtophys(kva);
	if (pa == 0 || (pa & 0xfffULL) != 0 || (pa & ~IRIS_PTE_ADDR_MASK) != 0) {
		iris_hw_kmem_free(kva, (uint32_t)PAGE_SIZE);
		return 0;
	}
	iris_cache_clean_inval((const void *)kva, 4096u);
	uint32_t idx = g_iris.table_count++;
	struct iris_smmu_table *t = &g_iris.tables[idx];
	t->kva = kva;
	t->pa = pa;
	t->key = key;
	t->level = level;
	if (level == 2u) {
		g_iris.smmu_l3_cache_idx = idx;
	}
	*pa_out = pa;
	return kva;
}

static bool __attribute__((unused))
iris_smmu_map_page(uint32_t iova, uint64_t pa, uint64_t attrs)
{
	uint64_t root_pa = 0, l2_pa = 0, l3_pa = 0;

	if ((pa & 0xfffULL) != 0 || (pa & ~IRIS_PTE_ADDR_MASK) != 0) {
		return false;
	}
	vm_offset_t l1 = iris_smmu_get_table(0, 0, &root_pa);
	if (l1 == 0) {
		return false;
	}
	uint32_t idx1 = (iova >> 30) & 0x1ffu;
	uint32_t idx2 = (iova >> 21) & 0x1ffu;
	uint32_t idx3 = (iova >> 12) & 0x1ffu;

	vm_offset_t l2 = iris_smmu_get_table(1, idx1, &l2_pa);
	vm_offset_t l3 = iris_smmu_get_table(2, (idx1 << 9) | idx2, &l3_pa);
	if (l2 == 0 || l3 == 0) {
		return false;
	}

	uint64_t *p1 = (uint64_t *)l1;
	uint64_t *p2 = (uint64_t *)l2;
	uint64_t *p3 = (uint64_t *)l3;
	if (p1[idx1] == 0) {
		p1[idx1] = (l2_pa & IRIS_PTE_ADDR_MASK) | IRIS_PTE_TABLE;
		iris_cache_clean_inval(&p1[idx1], sizeof(uint64_t));
	}
	if (p2[idx2] == 0) {
		p2[idx2] = (l3_pa & IRIS_PTE_ADDR_MASK) | IRIS_PTE_TABLE;
		iris_cache_clean_inval(&p2[idx2], sizeof(uint64_t));
	}
	p3[idx3] = (pa & IRIS_PTE_ADDR_MASK) | attrs;
	iris_cache_clean_inval(&p3[idx3], sizeof(uint64_t));
	return true;
}

static void
iris_smmu_unmap_range_nosync(uint32_t iova, uint32_t size)
{
	uint32_t off = 0u;

	while (off < size) {
		uint32_t va = iova + off;
		uint32_t key2 = (((va >> 30) & 0x1ffu) << 9) | ((va >> 21) & 0x1ffu);
		uint32_t idx3_start = (va >> 12) & 0x1ffu;
		uint32_t max_in_l3 = 512u - idx3_start;
		uint32_t rem_pages = (size - off) >> 12;
		uint32_t n = rem_pages < max_in_l3 ? rem_pages : max_in_l3;

		if (n == 0u) {
			break;
		}
		vm_offset_t l3_kva = 0;
		if (g_iris.smmu_l3_cache_idx < g_iris.table_count) {
			const struct iris_smmu_table *c = &g_iris.tables[g_iris.smmu_l3_cache_idx];
			if (c->level == 2u && c->key == key2) {
				l3_kva = c->kva;
			}
		}
		if (l3_kva == 0) {
			for (uint32_t i = 0; i < g_iris.table_count; i++) {
				if (g_iris.tables[i].level == 2u && g_iris.tables[i].key == key2) {
					g_iris.smmu_l3_cache_idx = i;
					l3_kva = g_iris.tables[i].kva;
					break;
				}
			}
		}
		if (l3_kva != 0) {
			uint64_t *p3 = (uint64_t *)l3_kva;
			for (uint32_t j = 0; j < n; j++) {
				p3[idx3_start + j] = 0;
			}
			iris_cache_clean_inval(&p3[idx3_start], (size_t)n * sizeof(uint64_t));
			g_iris.smmu_l3_batches++;
		}
		off += n << 12;
	}
}

static bool
iris_dma_batch_flush_locked(void)
{
	if (!g_iris.smmu_tlb_dirty && g_iris.smmu_deferred_count == 0u) {
		return true;
	}
	if (!iris_smmu_tlb_sync()) {
		/* Fail-closed: retain all deferred buffers until TLB invalidation is confirmed. */
		return false;
	}
	g_iris.smmu_tlb_dirty = false;
	for (uint32_t i = 0; i < g_iris.smmu_deferred_count; i++) {
		if (g_iris.smmu_deferred_free[i].kva != 0 && g_iris.smmu_deferred_free[i].size != 0) {
			iris_hw_kmem_free(g_iris.smmu_deferred_free[i].kva, g_iris.smmu_deferred_free[i].size);
		}
	}
	g_iris.smmu_deferred_count = 0u;
	return true;
}

void
iris_dma_set_owner_pid(int pid)
{
	g_iris.dma_owner_pid = pid;
}

void
iris_dma_batch_begin(void)
{
	if (g_iris.smmu_batch_depth < UINT32_MAX) {
		g_iris.smmu_batch_depth++;
	}
}

bool
iris_dma_batch_end(void)
{
	if (g_iris.smmu_batch_depth == 0u) {
		return true;
	}
	g_iris.smmu_batch_depth--;
	if (g_iris.smmu_batch_depth > 0u) {
		return true;
	}
	return iris_dma_batch_flush_locked();
}

static bool
iris_dma_unmap_and_free_locked(vm_offset_t kva, uint32_t iova, uint32_t size)
{
	if (kva == 0 || size == 0) {
		return true;
	}
	iris_smmu_unmap_range_nosync(iova, size);
	if (g_iris.smmu_batch_depth > 0u) {
		g_iris.smmu_tlb_dirty = true;
		if (g_iris.smmu_deferred_count >= IRIS_DMA_BATCH_FREE_MAX) {
			if (!iris_dma_batch_flush_locked()) {
				return false;
			}
		}
		struct iris_dma_buf *d = &g_iris.smmu_deferred_free[g_iris.smmu_deferred_count++];
		d->kva = kva;
		d->iova = iova;
		d->size = size;
		d->cached = false;
		return true;
	}
	if (!iris_smmu_tlb_sync()) {
		return false;
	}
	iris_hw_kmem_free(kva, size);
	return true;
}

static bool
iris_dma_pool_evict_idx_locked(uint32_t idx)
{
	struct iris_dma_pool_entry *e = &g_iris.dma_pool[idx];
	if (!e->in_use) {
		return true;
	}
	if (!iris_dma_unmap_and_free_locked(e->kva, e->iova, e->size)) {
		return false;
	}
	if (g_iris.dma_pool_count > 0u) {
		g_iris.dma_pool_count--;
	}
	if (g_iris.dma_pool_bytes >= e->size) {
		g_iris.dma_pool_bytes -= e->size;
	} else {
		g_iris.dma_pool_bytes = 0ULL;
	}
	memset(e, 0, sizeof(*e));
	return true;
}

static bool
iris_dma_pool_evict_lru_locked(void)
{
	uint32_t best = IRIS_DMA_POOL_MAX;
	for (uint32_t i = 0; i < IRIS_DMA_POOL_MAX; i++) {
		if (!g_iris.dma_pool[i].in_use) {
			continue;
		}
		if (best == IRIS_DMA_POOL_MAX ||
		    (int32_t)(g_iris.dma_pool[i].last_used_seq - g_iris.dma_pool[best].last_used_seq) < 0) {
			best = i;
		}
	}
	if (best == IRIS_DMA_POOL_MAX) {
		return false;
	}
	return iris_dma_pool_evict_idx_locked(best);
}

static bool
iris_dma_pool_evict_overlaps_locked(uint32_t iova, uint32_t size)
{
	if (g_iris.dma_pool_count == 0u || size == 0u) {
		return true;
	}
	uint64_t a0 = iova;
	uint64_t a1 = a0 + size;
	bool ok = true;
	for (uint32_t i = 0; i < IRIS_DMA_POOL_MAX; i++) {
		const struct iris_dma_pool_entry *e = &g_iris.dma_pool[i];
		if (!e->in_use) {
			continue;
		}
		uint64_t b0 = e->iova;
		uint64_t b1 = b0 + e->size;
		if (a0 < b1 && b0 < a1) {
			if (!iris_dma_pool_evict_idx_locked(i)) {
				ok = false;
			}
		}
	}
	return ok;
}

void
iris_dma_pool_purge_pid(int pid)
{
	if (pid <= 0 || g_iris.dma_pool_count == 0u) {
		return;
	}
	iris_dma_batch_begin();
	for (uint32_t i = 0; i < IRIS_DMA_POOL_MAX; i++) {
		if (g_iris.dma_pool[i].in_use && g_iris.dma_pool[i].owner_pid == pid) {
			(void)iris_dma_pool_evict_idx_locked(i);
		}
	}
	(void)iris_dma_batch_end();
}

void
iris_dma_pool_purge_all(void)
{
	if (g_iris.dma_pool_count == 0u && g_iris.smmu_deferred_count == 0u) {
		return;
	}
	iris_dma_batch_begin();
	for (uint32_t i = 0; i < IRIS_DMA_POOL_MAX; i++) {
		if (g_iris.dma_pool[i].in_use) {
			(void)iris_dma_pool_evict_idx_locked(i);
		}
	}
	(void)iris_dma_batch_end();
}

uint32_t
iris_dma_pool_live_count(void)
{
	return g_iris.dma_pool_count + g_iris.smmu_deferred_count;
}

bool
iris_dma_alloc_map(struct iris_dma_buf *buf, uint32_t iova, uint32_t size, bool cached)
{
	vm_offset_t kva = 0;

	memset(buf, 0, sizeof(*buf));
	if (size == 0 || size > UINT32_MAX - (uint32_t)PAGE_MASK) {
		return false;
	}
	uint32_t aligned = (size + (uint32_t)PAGE_MASK) & ~(uint32_t)PAGE_MASK;
	if (aligned == 0 || (iova & 0xfffu) != 0 || aligned > UINT32_MAX - iova) {
		return false;
	}

	/* Wave 22: zero-SMMU-churn same-PID exact IOVA+size+cacheability reuse hit. */
	if (g_iris.dma_owner_pid > 0 && g_iris.hw_ready && g_iris.smmu_ready &&
	    g_iris.dma_pool_count > 0u) {
		for (uint32_t i = 0; i < IRIS_DMA_POOL_MAX; i++) {
			struct iris_dma_pool_entry *e = &g_iris.dma_pool[i];
			if (e->in_use && e->owner_pid == g_iris.dma_owner_pid &&
			    e->iova == iova && e->size == aligned && e->cached == cached) {
				buf->kva = e->kva;
				buf->iova = e->iova;
				buf->size = e->size;
				buf->cached = e->cached;
				memset(e, 0, sizeof(*e));
				g_iris.dma_pool_count--;
				if (g_iris.dma_pool_bytes >= aligned) {
					g_iris.dma_pool_bytes -= aligned;
				} else {
					g_iris.dma_pool_bytes = 0ULL;
				}
				g_iris.dma_pool_hits++;
				if (!cached) {
					/* Zero & flush non-cached internal/DPB slabs before VPU reuse. */
					memset((void *)buf->kva, 0, buf->size);
					iris_cache_clean_inval((const void *)buf->kva, buf->size);
				}
				return true;
			}
		}
	}

	/* Evict any stale pooled mapping overlapping [iova, iova + aligned) across all PIDs. */
	if (!iris_dma_pool_evict_overlaps_locked(iova, aligned)) {
		return false;
	}

	if (!iris_hw_kmem_alloc(&kva, aligned)) {
		return false;
	}
	iris_cache_clean_inval((const void *)kva, aligned);
	buf->kva = kva;
	buf->iova = iova;
	buf->size = aligned;
	buf->cached = cached;

	uint64_t attrs = cached ? IRIS_PTE_NORMAL_WB : IRIS_PTE_NORMAL_NC;
	uint64_t root_pa = 0;
	vm_offset_t l1 = iris_smmu_get_table(0, 0, &root_pa);
	if (l1 == 0) {
		iris_hw_kmem_free(kva, aligned);
		memset(buf, 0, sizeof(*buf));
		return false;
	}
	uint64_t *p1 = (uint64_t *)l1;
	uint32_t off = 0u;
	while (off < aligned) {
		uint32_t va = iova + off;
		uint32_t idx1 = (va >> 30) & 0x1ffu;
		uint32_t idx2 = (va >> 21) & 0x1ffu;
		uint32_t idx3_start = (va >> 12) & 0x1ffu;
		uint32_t max_in_l3 = 512u - idx3_start;
		uint32_t rem_pages = (aligned - off) >> 12;
		uint32_t n = rem_pages < max_in_l3 ? rem_pages : max_in_l3;

		uint64_t l2_pa = 0, l3_pa = 0;
		vm_offset_t l2 = iris_smmu_get_table(1, idx1, &l2_pa);
		vm_offset_t l3 = iris_smmu_get_table(2, (idx1 << 9) | idx2, &l3_pa);
		if (l2 == 0 || l3 == 0) {
			goto fail_unmap;
		}
		uint64_t *p2 = (uint64_t *)l2;
		uint64_t *p3 = (uint64_t *)l3;
		if (p1[idx1] == 0) {
			p1[idx1] = (l2_pa & IRIS_PTE_ADDR_MASK) | IRIS_PTE_TABLE;
			iris_cache_clean_inval(&p1[idx1], sizeof(uint64_t));
		}
		if (p2[idx2] == 0) {
			p2[idx2] = (l3_pa & IRIS_PTE_ADDR_MASK) | IRIS_PTE_TABLE;
			iris_cache_clean_inval(&p2[idx2], sizeof(uint64_t));
		}
		/* Coalesce kvtophys() across contiguous XNU 16 KiB host pages (4x fewer lookups). */
		uint64_t cur_pa = 0;
		for (uint32_t j = 0; j < n; j++) {
			vm_offset_t cur_va = kva + off + (j << 12);
			if (j == 0u || (cur_va & (vm_offset_t)PAGE_MASK) == 0) {
				cur_pa = iris_hw_kvtophys(cur_va);
			} else {
				cur_pa += 4096ULL;
			}
			if (cur_pa == 0 || (cur_pa & 0xfffULL) != 0 || (cur_pa & ~IRIS_PTE_ADDR_MASK) != 0) {
				if (j > 0u) {
					iris_cache_clean_inval(&p3[idx3_start], (size_t)j * sizeof(uint64_t));
				}
				off += j << 12;
				goto fail_unmap;
			}
			p3[idx3_start + j] = (cur_pa & IRIS_PTE_ADDR_MASK) | attrs;
		}
		iris_cache_clean_inval(&p3[idx3_start], (size_t)n * sizeof(uint64_t));
		g_iris.smmu_l3_batches++;
		g_iris.smmu_pages_mapped += n;
		off += n << 12;
	}
	if (g_iris.smmu_batch_depth > 0u) {
		g_iris.smmu_tlb_dirty = true;
		return true;
	}
	if (!iris_smmu_tlb_sync()) {
		goto fail_unmap;
	}
	return true;

fail_unmap:
	if (off == 0u) {
		iris_hw_kmem_free(kva, aligned);
		memset(buf, 0, sizeof(*buf));
	} else {
		iris_smmu_unmap_range_nosync(iova, off);
		if (g_iris.smmu_batch_depth > 0u) {
			g_iris.smmu_tlb_dirty = true;
			if (g_iris.smmu_deferred_count >= IRIS_DMA_BATCH_FREE_MAX) {
				if (!iris_dma_batch_flush_locked()) {
					return false;
				}
			}
			struct iris_dma_buf *d = &g_iris.smmu_deferred_free[g_iris.smmu_deferred_count++];
			d->kva = kva;
			d->iova = iova;
			d->size = aligned;
			d->cached = false;
			memset(buf, 0, sizeof(*buf));
		} else if (iris_smmu_tlb_sync()) {
			iris_hw_kmem_free(kva, aligned);
			memset(buf, 0, sizeof(*buf));
		}
	}
	return false;
}

bool
iris_dma_free_unmap(struct iris_dma_buf *buf)
{
	if (buf == NULL || buf->kva == 0 || buf->size == 0) {
		return true;
	}
	/* Wave 22: retain bounded same-PID session buffers in SMMU-mapped DMA pool while active. */
	if (g_iris.hw_ready && g_iris.smmu_ready && g_iris.dma_owner_pid > 0 &&
	    buf->iova >= IRIS_IOVA_BITSTREAM_BASE &&
	    buf->size >= IRIS_DMA_POOL_MIN_BUF_BYTES &&
	    buf->size <= IRIS_DMA_POOL_MAX_BUF_BYTES) {
		if (iris_dma_pool_evict_overlaps_locked(buf->iova, buf->size)) {
			bool space_ok = true;
			while ((g_iris.dma_pool_count >= IRIS_DMA_POOL_MAX ||
			    g_iris.dma_pool_bytes + (uint64_t)buf->size > (uint64_t)IRIS_DMA_POOL_MAX_BYTES) &&
			    g_iris.dma_pool_count > 0u) {
				if (!iris_dma_pool_evict_lru_locked()) {
					space_ok = false;
					break;
				}
			}
			if (space_ok && g_iris.dma_pool_count < IRIS_DMA_POOL_MAX &&
			    g_iris.dma_pool_bytes + (uint64_t)buf->size <= (uint64_t)IRIS_DMA_POOL_MAX_BYTES) {
				for (uint32_t i = 0; i < IRIS_DMA_POOL_MAX; i++) {
					if (!g_iris.dma_pool[i].in_use) {
						struct iris_dma_pool_entry *e = &g_iris.dma_pool[i];
						e->kva = buf->kva;
						e->iova = buf->iova;
						e->size = buf->size;
						e->owner_pid = g_iris.dma_owner_pid;
						e->cached = buf->cached;
						e->last_used_seq = ++g_iris.dma_pool_seq;
						e->in_use = true;
						g_iris.dma_pool_count++;
						g_iris.dma_pool_bytes += buf->size;
						memset(buf, 0, sizeof(*buf));
						return true;
					}
				}
			}
		}
	}
	if (!iris_dma_unmap_and_free_locked(buf->kva, buf->iova, buf->size)) {
		return false;
	}
	memset(buf, 0, sizeof(*buf));
	return true;
}

#endif /* !NX789J_IRIS_HOST_TEST || NX789J_IRIS_HOST_TEST_HW */

#ifndef NX789J_IRIS_HOST_TEST

static bool
iris_smmu_setup(void)
{
	if (g_iris.smmu_ready) {
		return true;
	}
	if (g_iris.smmu == 0) {
		g_iris.smmu = ml_io_map(IRIS_APPS_SMMU_PHYS, IRIS_APPS_SMMU_SIZE);
		if (g_iris.smmu == 0) {
			return false;
		}
	}

	/* Pre-allocate L1 root + static device pages outside redwood_smmu_lock. */
	uint64_t root_pa = 0;
	if (iris_smmu_get_table(0, 0, &root_pa) == 0 ||
	    !iris_smmu_map_page(IRIS_IOVA_DEV_QTIMER, IRIS_PHYS_DEV_QTIMER, IRIS_PTE_DEVICE_XN) ||
	    !iris_smmu_map_page(IRIS_IOVA_DEV_QDSS, IRIS_PHYS_DEV_QDSS, IRIS_PTE_DEVICE_XN)) {
		return false;
	}

	bool ok = false;
	lck_mtx_lock(&redwood_smmu_lock);

	uint32_t idr0 = mmio_r32(g_iris.smmu, IRIS_SMMU_IDR0);
	uint32_t idr1 = mmio_r32(g_iris.smmu, IRIS_SMMU_IDR1);
	if (idr0 == ~0u || idr1 == ~0u) {
		goto out_unlock;
	}
	uint32_t page = (idr1 >> 31) ? 0x10000u : 0x1000u;
	uint32_t pages = 2u << ((idr1 >> 28) & 7u);
	uint32_t streams = idr0 & 0xffu;
	uint32_t banks = idr1 & 0xffu;
	if (banks < 4 || streams < 8 || (pages + 1u) * page > IRIS_APPS_SMMU_SIZE) {
		goto out_unlock;
	}
	g_iris.smmu_page = page;
	g_iris.smmu_pages = pages;

	int smr_non_pix = -1, smr_pix = -1;
	uint64_t used_cbs[2] = { 0, 0 };
	for (uint32_t i = 0; i < streams; i++) {
		uint32_t smr = mmio_r32(g_iris.smmu, IRIS_SMMU_SMR(i));
		uint32_t s2cr = mmio_r32(g_iris.smmu, IRIS_SMMU_S2CR(i));
		if ((smr & (1u << 31)) != 0) {
			uint32_t sid = smr & 0x7fffu;
			if (sid == IRIS_SID_NON_PIXEL) {
				smr_non_pix = (int)i;
			} else if (sid == IRIS_SID_PIXEL) {
				smr_pix = (int)i;
			} else {
				uint32_t cb_idx = s2cr & 0x7fu;
				used_cbs[cb_idx >> 6] |= (1ULL << (cb_idx & 63u));
			}
		}
	}
	for (uint32_t i = 0; i < streams && (smr_non_pix < 0 || smr_pix < 0); i++) {
		uint32_t smr = mmio_r32(g_iris.smmu, IRIS_SMMU_SMR(i));
		if ((smr & (1u << 31)) == 0) {
			if (smr_non_pix < 0) {
				smr_non_pix = (int)i;
			} else if (smr_pix < 0 && (int)i != smr_non_pix) {
				smr_pix = (int)i;
			}
		}
	}
	if (smr_non_pix < 0 || smr_pix < 0) {
		iris_say("no free apps-smmu SMR slots for 0x1940/0x1947\n");
		goto out_unlock;
	}

	/* Search downward from banks - 2 (banks - 1 is the shared bypass bank). */
	uint32_t gr1_off = page;
	uint32_t cbar_s1 = (1u << 16) | (0xfu << 12) | (3u << 8);
	int chosen_cb = -1;
	for (uint32_t idx = banks - 1u; idx > 1u; idx--) {
		uint32_t cb = idx - 1u;
		if (cb >= 128u || (pages + cb + 1u) * page > IRIS_APPS_SMMU_SIZE ||
		    (used_cbs[cb >> 6] & (1ULL << (cb & 63u))) != 0) {
			continue;
		}
		uint32_t old_cbar = mmio_r32(g_iris.smmu, gr1_off + IRIS_SMMU_GR1_CBAR(cb));
		if ((old_cbar & 0x30000u) == 0x30000u) {
			continue;
		}
		mmio_w32(g_iris.smmu, gr1_off + IRIS_SMMU_GR1_CBAR(cb), cbar_s1);
		uint32_t cbar = mmio_r32(g_iris.smmu, gr1_off + IRIS_SMMU_GR1_CBAR(cb));
		if ((cbar & 0x30000u) != 0x10000u) {
			continue;
		}
		uint32_t cb_off = (pages + cb) * page;
		uint32_t sctlr = mmio_r32(g_iris.smmu, cb_off + IRIS_CB_SCTLR);
		if ((sctlr & 1u) == 0) {
			chosen_cb = (int)cb;
			break;
		}
	}
	if (chosen_cb < 0) {
		iris_say("no free apps-smmu Stage-1 CB for Iris\n");
		goto out_unlock;
	}

	uint32_t cb = (uint32_t)chosen_cb;
	uint32_t cb_off = (pages + cb) * page;
	uint32_t s2cr_fault = (2u << 16) | (3u << 8);
	uint32_t smr0_val = (1u << 31) | IRIS_SID_NON_PIXEL;
	uint32_t smr1_val = (1u << 31) | IRIS_SID_PIXEL;

	g_iris.smmu_cb = cb;
	g_iris.smmu_smr_non_pix = (uint32_t)smr_non_pix;
	g_iris.smmu_smr_pix = (uint32_t)smr_pix;
	g_iris.smmu_owned = true;
	__asm__ volatile ("dsb sy" ::: "memory");

	mmio_w32(g_iris.smmu, IRIS_SMMU_S2CR((uint32_t)smr_non_pix), s2cr_fault);
	mmio_w32(g_iris.smmu, IRIS_SMMU_SMR((uint32_t)smr_non_pix), smr0_val);
	mmio_w32(g_iris.smmu, IRIS_SMMU_S2CR((uint32_t)smr_pix), s2cr_fault);
	mmio_w32(g_iris.smmu, IRIS_SMMU_SMR((uint32_t)smr_pix), smr1_val);
	if (mmio_r32(g_iris.smmu, IRIS_SMMU_SMR((uint32_t)smr_non_pix)) != smr0_val ||
	    mmio_r32(g_iris.smmu, IRIS_SMMU_SMR((uint32_t)smr_pix)) != smr1_val) {
		iris_say("apps-smmu rejected SID 0x1940/0x1947 SMR programming\n");
		goto out_unlock;
	}

	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_SCTLR, 0u);
	mmio_w32(g_iris.smmu, gr1_off + IRIS_SMMU_GR1_CBA2R(cb), 1u);
	mmio_w32(g_iris.smmu, gr1_off + IRIS_SMMU_GR1_CBAR(cb), cbar_s1);
	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_TCR2, 0x00038011u);
	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_TCR, 0x00803519u);
	uint64_t ttbr0 = (root_pa & IRIS_PTE_ADDR_MASK) | ((uint64_t)cb << 48);
	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_TTBR0, (uint32_t)ttbr0);
	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_TTBR0 + 4u, (uint32_t)(ttbr0 >> 32));
	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_TTBR1, 0u);
	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_TTBR1 + 4u, 0u);
	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_MAIR0, 0xf404ff44u);
	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_MAIR1, 0u);
	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_FSR, 0xc00001feu);
	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_TLBIASID, cb);
	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_TLBSYNC, 0u);

	bool synchronized = false;
	for (uint32_t i = 0; i < 2000u; i++) {
		if ((mmio_r32(g_iris.smmu, cb_off + IRIS_CB_TLBSTATUS) & 1u) == 0) {
			synchronized = true;
			break;
		}
		iris_sleep_us(2);
	}
	if (!synchronized) {
		goto out_unlock;
	}
	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_SCTLR, 0x27u);

	uint32_t s2cr_val = (3u << 8) | cb;
	mmio_w32(g_iris.smmu, IRIS_SMMU_S2CR((uint32_t)smr_non_pix), s2cr_val);
	mmio_w32(g_iris.smmu, IRIS_SMMU_S2CR((uint32_t)smr_pix), s2cr_val);

	g_iris.smmu_ready = true;
	if (!iris_smmu_tlb_sync()) {
		g_iris.smmu_ready = false;
		goto out_unlock;
	}
	iris_say("apps-smmu CB %u armed for SID 0x1940 (SMR %d) & 0x1947 (SMR %d)\n",
	    cb, smr_non_pix, smr_pix);
	ok = true;

out_unlock:
	lck_mtx_unlock(&redwood_smmu_lock);
	return ok;
}

/* ---- Power, Clocks, PAS 9 Firmware Load & Controller Boot ------------------------------------ */

static bool
iris_enable_cbcr(vm_offset_t base, uint32_t off, bool check_off)
{
	mmio_w32(base, off, mmio_r32(base, off) | 1u);
	if (!check_off) {
		iris_sleep_us(20);
		uint32_t v = mmio_r32(base, off);
		if (v != UINT32_MAX && (v & 1u) != 0) {
			return true;
		}
		iris_say("CBCR +%#x enable readback failed (%#x)\n", off, v);
		return false;
	}
	for (uint32_t i = 0; i < 2000u; i++) {
		uint32_t v = mmio_r32(base, off);
		if ((v & (1u << 31)) == 0 || ((v >> 28) & 7u) == 2u) {
			return true;
		}
		iris_sleep_us(5);
	}
	iris_say("CBCR +%#x enable timeout (%#x)\n", off, mmio_r32(base, off));
	return false;
}

static void
iris_rcgr_enable_xo(vm_offset_t base, uint32_t cmd_off, uint32_t cfg_off)
{
	mmio_w32(base, cfg_off, 0x01u);
	mmio_w32(base, cmd_off, mmio_r32(base, cmd_off) | 0x03u);
	for (uint32_t i = 0; i < 500u; i++) {
		if ((mmio_r32(base, cmd_off) & 1u) == 0) {
			break;
		}
		iris_sleep_us(5);
	}
}

static bool
iris_enable_gdsc(vm_offset_t base, uint32_t off, const char *name)
{
	uint32_t v = mmio_r32(base, off);
	uint32_t cfg = mmio_r32(base, off + 4u);
	if (v == UINT32_MAX || cfg == UINT32_MAX) {
		iris_say("GDSC %s (+%#x) invalid read (gdscr=%#x cfg=%#x)\n", name, off, v, cfg);
		return false;
	}
	if ((cfg & (1u << 16)) != 0 && (v & 1u) == 0) {
		return true;
	}
	mmio_w32(base, off, v & ~3u);
	for (uint32_t i = 0; i < 5000u; i++) {
		v = mmio_r32(base, off);
		cfg = mmio_r32(base, off + 4u);
		if (cfg != UINT32_MAX && (cfg & (1u << 16)) != 0 && (v & 1u) == 0) {
			return true;
		}
		iris_sleep_us(10);
	}
	iris_say("GDSC %s (+%#x) power-on timeout (gdscr=%#x cfg=%#x)\n", name, off, v, cfg);
	return false;
}

#define IRIS_BCM_MC0_BW_KBPS    IRIS_BCM_MC0_BW_STD_KBPS
#define IRIS_BCM_MC0_BUSWIDTH   4u      /* Linux sm8750.c ebi.buswidth */
#define IRIS_BCM_MC0_MAX_VOTE   0x1000u /* guard against BCM_VOTE_MASK (0x3fff) saturation */

static uint32_t
iris_mc0_vote_calc_kbps(uint64_t bw_kbps)
{
	if (bw_kbps == 0ULL) {
		return 0u;
	}
	uint32_t mc0_v = hakios_rpmh_bcm_kbps("MC0", bw_kbps, IRIS_BCM_MC0_BUSWIDTH);
	if (mc0_v > IRIS_BCM_MC0_MAX_VOTE) {
		mc0_v = IRIS_BCM_MC0_MAX_VOTE;
	}
	return mc0_v;
}

static uint32_t
iris_mc0_vote_calc(void)
{
	uint64_t bw = g_iris.target_mc0_bw_kbps ? (uint64_t)g_iris.target_mc0_bw_kbps : IRIS_BCM_MC0_BW_KBPS;
	return iris_mc0_vote_calc_kbps(bw);
}

void
iris_hw_set_rpmh_active(bool active)
{
	if (!g_iris.rpmh_voted && !active) {
		g_iris.rpmh_active = false;
		g_iris.mc0_bw_kbps = 0u;
		return;
	}
	if (active) {
		uint32_t want_bw = g_iris.target_mc0_bw_kbps ?
		    g_iris.target_mc0_bw_kbps : (uint32_t)IRIS_BCM_MC0_BW_KBPS;
		if (g_iris.rpmh_voted && g_iris.rpmh_active) {
			if (g_iris.mc0_bw_kbps == want_bw) {
				return;
			}
			uint32_t mc0_v = iris_mc0_vote_calc_kbps(want_bw);
			if (mc0_v != 0u &&
			    hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IRIS, "MC0", mc0_v, mc0_v, false)) {
				g_iris.mc0_bw_kbps = want_bw;
			}
			return;
		}
		/*
		 * Upstream Linux drivers/interconnect/qcom/sm8750.c:
		 *  - qnm_video_{mvp,v_cpu,cv_cpu} route through qns_mem_noc_sf -> bcm_mm1
		 *    (enable_mask = BIT(0): vote_x=0, vote_y=1) and ebi -> bcm_mc0 (buswidth=4).
		 *  - bcm_mm0 owns qns_mem_noc_hf (Display MDP + Camera RT HF); Iris must NEVER
		 *    vote or zero MM0, and must NEVER downgrade shared mmcx.lvl / mxc.lvl below
		 *    NOM because MDSS/DPU/GPU rely on UEFI boot state without software votes.
		 */
		bool mmcx_ok = hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_IRIS, "mmcx.lvl", HAKIOS_RPMPD_LEVEL_NOM);
		bool mxc_ok = hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_IRIS, "mxc.lvl", HAKIOS_RPMPD_LEVEL_NOM);
		bool mm1_ok = hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IRIS, "MM1", 0u, 1u, false);
		uint32_t mc0_v = iris_mc0_vote_calc_kbps(want_bw);
		bool mc0_ok = mc0_v != 0 ? hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IRIS, "MC0", mc0_v, mc0_v, false) : false;
		g_iris.rpmh_voted = g_iris.rpmh_voted || mmcx_ok || mxc_ok || mm1_ok || mc0_ok;
		g_iris.rpmh_active = true;
		g_iris.mc0_bw_kbps = mc0_ok ? want_bw : 0u;
	} else {
		/*
		 * Release only Iris's private MM1 (enable_mask) and MC0 bandwidth votes while
		 * zero sessions are open. NEVER zero shared MM0 or downgrade shared mmcx.lvl /
		 * mxc.lvl to SVS: MDSS/DPU (120 Hz display) and Adreno GPU do not hold ARC/MM0
		 * slots in redwood_adsp.c, so dropping them stalls display/GPU 200x until reboot.
		 */
		if (g_iris.rpmh_voted && !g_iris.rpmh_active && g_iris.mc0_bw_kbps == 0u) {
			return;
		}
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IRIS, "MM1", 0u, 0u, false);
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IRIS, "MC0", 0u, 0u, false);
		if (g_iris.rpmh_active) {
			g_iris.rpmh_drops++;
		}
		g_iris.rpmh_active = false;
		g_iris.mc0_bw_kbps = 0u;
	}
}

static bool
iris_power_and_clocks(void)
{
	uint32_t want_bw = g_iris.target_mc0_bw_kbps ?
	    g_iris.target_mc0_bw_kbps : (uint32_t)IRIS_BCM_MC0_BW_KBPS;
	bool mmcx_ok = hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_IRIS, "mmcx.lvl", HAKIOS_RPMPD_LEVEL_NOM);
	bool mxc_ok = hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_IRIS, "mxc.lvl", HAKIOS_RPMPD_LEVEL_NOM);
	bool mm1_ok = hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IRIS, "MM1", 0u, 1u, false);
	uint32_t mc0_v = iris_mc0_vote_calc();
	bool mc0_ok = mc0_v != 0 ? hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IRIS, "MC0", mc0_v, mc0_v, false) : false;
	g_iris.rpmh_voted = mmcx_ok || mxc_ok || mm1_ok || mc0_ok;
	g_iris.rpmh_active = g_iris.rpmh_voted;
	g_iris.mc0_bw_kbps = mc0_ok ? want_bw : 0u;
	iris_say("RPMh votes mmcx=%u mxc=%u mm1=%u mc0=%u(%u)\n",
	    (unsigned)mmcx_ok, (unsigned)mxc_ok, (unsigned)mm1_ok, (unsigned)mc0_ok, mc0_v);

	if (g_iris.gcc == 0) {
		g_iris.gcc = ml_io_map(IRIS_GCC_PHYS, IRIS_GCC_SIZE);
	}
	if (g_iris.vidcc == 0) {
		g_iris.vidcc = ml_io_map(IRIS_VIDCC_PHYS, IRIS_VIDCC_SIZE);
	}
	if (g_iris.mmio == 0) {
		g_iris.mmio = ml_io_map(IRIS_MMIO_PHYS, IRIS_MMIO_SIZE);
	}
	if (g_iris.gcc == 0 || g_iris.vidcc == 0 || g_iris.mmio == 0) {
		iris_say("mapping failed gcc=%u vidcc=%u mmio=%u\n",
		    (unsigned)(g_iris.gcc != 0), (unsigned)(g_iris.vidcc != 0),
		    (unsigned)(g_iris.mmio != 0));
		return false;
	}

	if (!iris_enable_cbcr(g_iris.gcc, GCC_VIDEO_AHB_CBCR, false) ||
	    !iris_enable_cbcr(g_iris.gcc, GCC_VIDEO_XO_CBCR, true)) {
		return false;
	}

	mmio_w32(g_iris.vidcc, VIDCC_MVS0C_CFG_GDSCR,
	    mmio_r32(g_iris.vidcc, VIDCC_MVS0C_CFG_GDSCR) | 0x3e00000u);
	mmio_w32(g_iris.vidcc, VIDCC_MVS0_CFG_GDSCR,
	    mmio_r32(g_iris.vidcc, VIDCC_MVS0_CFG_GDSCR) | 0x3e00000u);
	mmio_w32(g_iris.vidcc, VIDCC_MISC_AO_EN, mmio_r32(g_iris.vidcc, VIDCC_MISC_AO_EN) | 1u);
	iris_rcgr_enable_xo(g_iris.vidcc, VIDCC_AHB_CMD_RCGR, VIDCC_AHB_CFG_RCGR);
	(void)iris_enable_cbcr(g_iris.vidcc, VIDCC_AHB_CBCR, true);
	iris_rcgr_enable_xo(g_iris.vidcc, VIDCC_XO_CMD_RCGR, VIDCC_XO_CFG_RCGR);
	(void)iris_enable_cbcr(g_iris.vidcc, VIDCC_XO_CBCR, true);
	iris_rcgr_enable_xo(g_iris.vidcc, VIDCC_SLEEP_CMD_RCGR, VIDCC_SLEEP_CFG_RCGR);
	(void)iris_enable_cbcr(g_iris.vidcc, VIDCC_SLEEP_CBCR, true);

	if (!iris_enable_gdsc(g_iris.vidcc, VIDCC_MVS0C_GDSCR, "mvs0c")) {
		return false;
	}

	/* Configure Lucid Ole video_cc_pll0 to 720 MHz (L=0x25, cal_L=0x44, alpha=0x8000) */
	mmio_w32(g_iris.vidcc, VIDCC_PLL0_USER_CTL,
	    mmio_r32(g_iris.vidcc, VIDCC_PLL0_USER_CTL) | 7u);
	uint32_t pll_mode = mmio_r32(g_iris.vidcc, VIDCC_PLL0_MODE);
	uint32_t pll_opmode = mmio_r32(g_iris.vidcc, VIDCC_PLL0_OPMODE);
	if ((pll_mode & 1u) == 0 || (pll_opmode & 1u) == 0) {
		if ((mmio_r32(g_iris.vidcc, VIDCC_PLL0_L_VAL) & 0xffffu) == 0) {
			mmio_w32(g_iris.vidcc, VIDCC_PLL0_MODE, pll_mode & ~4u);
			mmio_w32(g_iris.vidcc, VIDCC_PLL0_L_VAL, 0x44440025u);
			mmio_w32(g_iris.vidcc, VIDCC_PLL0_ALPHA_VAL, 0x8000u);
			mmio_w32(g_iris.vidcc, VIDCC_PLL0_CONFIG_CTL, 0x19660387u);
			mmio_w32(g_iris.vidcc, VIDCC_PLL0_CONFIG_CTL_U, 0x098060a0u);
			mmio_w32(g_iris.vidcc, VIDCC_PLL0_CONFIG_CTL_U1, 0xb416cb20u);
			mmio_w32(g_iris.vidcc, VIDCC_PLL0_USER_CTL, 7u);
			mmio_w32(g_iris.vidcc, VIDCC_PLL0_USER_CTL_U, 2u);
			mmio_w32(g_iris.vidcc, VIDCC_PLL0_TEST_CTL, 0u);
			mmio_w32(g_iris.vidcc, VIDCC_PLL0_TEST_CTL_U, 0u);
			mmio_w32(g_iris.vidcc, VIDCC_PLL0_MODE,
			    mmio_r32(g_iris.vidcc, VIDCC_PLL0_MODE) & ~1u);
		}
		mmio_w32(g_iris.vidcc, VIDCC_PLL0_MODE,
		    mmio_r32(g_iris.vidcc, VIDCC_PLL0_MODE) | 4u);
		mmio_w32(g_iris.vidcc, VIDCC_PLL0_OPMODE, 1u);
		for (uint32_t i = 0; i < 2000u; i++) {
			if ((mmio_r32(g_iris.vidcc, VIDCC_PLL0_MODE) & (1u << 31)) != 0) {
				break;
			}
			iris_sleep_us(5);
		}
		mmio_w32(g_iris.vidcc, VIDCC_PLL0_MODE,
		    mmio_r32(g_iris.vidcc, VIDCC_PLL0_MODE) | 1u);
	}

	if ((mmio_r32(g_iris.vidcc, VIDCC_PLL0_MODE) & (1u << 31)) != 0) {
		mmio_w32(g_iris.vidcc, VIDCC_MVS0_CFG_RCGR, 0x102u);
		mmio_w32(g_iris.vidcc, VIDCC_MVS0_CMD_RCGR, mmio_r32(g_iris.vidcc, VIDCC_MVS0_CMD_RCGR) | 1u);
		for (uint32_t i = 0; i < 1000u; i++) {
			if ((mmio_r32(g_iris.vidcc, VIDCC_MVS0_CMD_RCGR) & 1u) == 0) {
				break;
			}
			iris_sleep_us(2);
		}
	}
	mmio_w32(g_iris.vidcc, VIDCC_MVS0_DIV_CDIVR, 1u);
	mmio_w32(g_iris.vidcc, VIDCC_MVS0C_DIV2_CDIVR, 1u);

	if (!iris_enable_cbcr(g_iris.vidcc, VIDCC_MVS0C_FREERUN_CBCR, true) ||
	    !iris_enable_cbcr(g_iris.vidcc, VIDCC_MVS0C_CBCR, true)) {
		return false;
	}
	(void)iris_enable_cbcr(g_iris.vidcc, VIDCC_MVS0C_SHIFT_CBCR, false);

	if (!iris_enable_gdsc(g_iris.vidcc, VIDCC_MVS0_GDSCR, "mvs0")) {
		return false;
	}
	mmio_w32(g_iris.vidcc, VIDCC_MVS0_FREERUN_EN,
	    mmio_r32(g_iris.vidcc, VIDCC_MVS0_FREERUN_EN) | 1u);
	bool mvs0_freerun_ok = false;
	for (uint32_t i = 0; i < 2000u; i++) {
		uint32_t v = mmio_r32(g_iris.vidcc, VIDCC_MVS0_FREERUN_CBCR);
		if ((v & (1u << 31)) == 0 || ((v >> 28) & 7u) == 2u) {
			mvs0_freerun_ok = true;
			break;
		}
		iris_sleep_us(5);
	}
	if (!mvs0_freerun_ok) {
		iris_say("CBCR +%#x enable timeout (%#x)\n",
		    VIDCC_MVS0_FREERUN_CBCR, mmio_r32(g_iris.vidcc, VIDCC_MVS0_FREERUN_CBCR));
		return false;
	}
	if (!iris_enable_cbcr(g_iris.vidcc, VIDCC_MVS0_CBCR, true)) {
		return false;
	}
	(void)iris_enable_cbcr(g_iris.vidcc, VIDCC_MVS0_SHIFT_CBCR, false);

	if (!iris_enable_cbcr(g_iris.gcc, GCC_VIDEO_AXI0_CBCR, true) ||
	    !iris_enable_cbcr(g_iris.gcc, GCC_VIDEO_AXI1_CBCR, true)) {
		return false;
	}
	return true;
}

static bool
iris_pas_call_ex(uint64_t cmd, uint64_t arginfo, uint64_t a1, uint64_t a2, bool atomic)
{
	uint64_t ans = ~0ULL;
	int32_t st = iris_scm_call_ex(cmd, arginfo, IRIS_PAS_ID, a1, a2, 0, atomic, &ans);
	if (st != 0 || ans != 0) {
		iris_say("PAS 9 cmd %#llx failed: st=%d ans=%#llx\n",
		    (unsigned long long)cmd, st, (unsigned long long)ans);
		return false;
	}
	return true;
}

static bool
iris_pas_call(uint64_t cmd, uint64_t arginfo, uint64_t a1, uint64_t a2)
{
	return iris_pas_call_ex(cmd, arginfo, a1, a2, false);
}

static bool
iris_pas_init_image(const struct iris_mbn_image *img)
{
	uint64_t lowdma = 0;
	uint32_t lowdma_mb = 128u;
	uint64_t meta_pa = 0;
	vm_offset_t wcomb_va = 0;
	bool used_lowdma = false;

	/* Prefer <4 GiB lowdma staging (SM8750 TZ rejects >4 GiB metadata with 0xffcfffbb). */
	if (PE_parse_boot_argn("lowdma", &lowdma, sizeof(lowdma)) && lowdma != 0 &&
	    lowdma < 0x100000000ULL) {
		(void)PE_parse_boot_argn("lowdma_mb", &lowdma_mb, sizeof(lowdma_mb));
		if (lowdma_mb == 0 || lowdma_mb > 1024u) {
			lowdma_mb = 128u;
		}
		uint64_t stage_pa = (lowdma + IRIS_LOWDMA_STAGE_OFF + (uint64_t)PAGE_MASK) & ~(uint64_t)PAGE_MASK;
		if (stage_pa + PAGE_SIZE <= lowdma + ((uint64_t)lowdma_mb << 20) &&
		    stage_pa + PAGE_SIZE <= 0x100000000ULL) {
			wcomb_va = ml_io_map_unmappable((vm_offset_t)stage_pa, PAGE_SIZE, VM_WIMG_WCOMB);
			if (wcomb_va != 0) {
				iris_wcomb_zero(wcomb_va, IRIS_MBN_META_MAX);
				iris_wcomb_copy(wcomb_va, g_iris.fw_data, img->header_size);
				iris_wcomb_copy(wcomb_va + img->header_size,
				    g_iris.fw_data + img->hash_off, img->hash_size);
				__asm__ volatile ("dsb sy" ::: "memory");
				meta_pa = stage_pa;
				used_lowdma = true;
			}
		}
	}

	if (!used_lowdma) {
		uint32_t alloc_sz = (uint32_t)(PAGE_SIZE >= IRIS_MBN_META_MAX ? PAGE_SIZE : 0x10000u);
		if (g_iris.pas_meta == 0 && kmem_alloc(kernel_map, &g_iris.pas_meta, alloc_sz,
		    KMA_KOBJECT | KMA_ZERO | KMA_DATA, VM_KERN_MEMORY_BSD) != KERN_SUCCESS) {
			return false;
		}
		vm_offset_t meta_va = 0;
		for (uint32_t off = 0; off + IRIS_MBN_META_MAX <= alloc_sz; off += 4096u) {
			uint64_t p0 = kvtophys(g_iris.pas_meta + off);
			bool contig = (p0 != 0 && (p0 & 0xfffULL) == 0);
			for (uint32_t p = 4096u; contig && p < IRIS_MBN_META_MAX; p += 4096u) {
				if (kvtophys(g_iris.pas_meta + off + p) != p0 + p) {
					contig = false;
				}
			}
			if (contig) {
				meta_va = g_iris.pas_meta + off;
				meta_pa = p0;
				break;
			}
		}
		if (meta_pa == 0) {
			return false;
		}
		memset((void *)meta_va, 0, IRIS_MBN_META_MAX);
		memcpy((void *)meta_va, g_iris.fw_data, img->header_size);
		memcpy((void *)(meta_va + img->header_size), g_iris.fw_data + img->hash_off, img->hash_size);
		iris_cache_clean_inval((const void *)meta_va, IRIS_MBN_META_MAX);
	}

	uint64_t ans = ~0ULL;
	int32_t st = iris_scm_call(IRIS_SCM_PAS_INIT_IMAGE, 0x82ULL, IRIS_PAS_ID, meta_pa, 0, 0, &ans);
	if (st != 0 || ans != 0) {
		st = iris_scm_call(IRIS_SCM_PAS_INIT_IMAGE, 0x22ULL, IRIS_PAS_ID, meta_pa, 0, 0, &ans);
	}
	if (used_lowdma && wcomb_va != 0) {
		ml_io_unmap(wcomb_va, PAGE_SIZE);
	}
	if (st != 0 || ans != 0) {
		iris_say("PAS 9 INIT_IMAGE (pa=%#llx lowdma=%u) failed: st=%d ans=%#llx\n",
		    (unsigned long long)meta_pa, (unsigned)used_lowdma, st, (unsigned long long)ans);
		return false;
	}
	return true;
}

static bool
iris_pas_authenticate(void)
{
	struct iris_mbn_image img;

	if (g_iris.pas_authed) {
		return true;
	}
	if (!iris_hw_probe_firmware() || !iris_mbn_parse(g_iris.fw_data, g_iris.fw_size, &img)) {
		return false;
	}
	if (!iris_pas_init_image(&img)) {
		return false;
	}
	if (!iris_pas_call(IRIS_SCM_PAS_MEM_SETUP, 3ULL, IRIS_VIDEO_MEM_PHYS, img.total_mem_size)) {
		return false;
	}

	/* Round ml_io_map_unmappable/ml_io_unmap extent up to XNU 16 KiB PAGE_SIZE. */
	uint32_t map_sz = (img.total_mem_size + (uint32_t)PAGE_MASK) & ~(uint32_t)PAGE_MASK;
	if (map_sz > IRIS_VIDEO_MEM_SIZE) {
		map_sz = IRIS_VIDEO_MEM_SIZE;
	}
	vm_offset_t carveout = ml_io_map_unmappable((vm_offset_t)IRIS_VIDEO_MEM_PHYS, map_sz, VM_WIMG_WCOMB);
	if (carveout == 0) {
		iris_say("PAS 9 carveout map failed (%#x bytes)\n", map_sz);
		return false;
	}
	iris_wcomb_zero(carveout, img.total_mem_size);
	for (uint32_t i = 0; i < img.seg_count; i++) {
		const struct iris_mbn_seg *s = &img.segs[i];
		uint32_t at = (uint32_t)(s->paddr - img.min_paddr);
		if (s->file_sz > 0) {
			iris_wcomb_copy(carveout + at, g_iris.fw_data + s->file_off, s->file_sz);
		}
		if (s->mem_sz > s->file_sz) {
			iris_wcomb_zero(carveout + at + s->file_sz, s->mem_sz - s->file_sz);
		}
	}
	__asm__ volatile ("dsb sy" ::: "memory");
	ml_io_unmap(carveout, map_sz);

	g_iris.pas_shutdown_required = true;
	g_iris.dma_shutdown_unconfirmed = true;
	__asm__ volatile ("dsb sy" ::: "memory");
	if (!iris_pas_call(IRIS_SCM_PAS_AUTH_AND_RESET, 1ULL, 0, 0)) {
		return false;
	}

	/* Notify TZ CP non-pixel range (qcom_scm_mem_protect_video_var). */
	uint64_t mp_ans = 0;
	(void)iris_scm_call(IRIS_SCM_MEM_PROTECT_VIDEO_VAR, 4ULL, 0, 0x25800000ULL, 0x01000000ULL, 0x24800000ULL, &mp_ans);

	g_iris.pas_authed = true;
	iris_say("PAS 9 authentication succeeded (%u segments, %#x bytes)\n",
	    img.seg_count, img.total_mem_size);
	return true;
}

/* ---- VPU35 Power-off & Return-to-Loader Quiesce ---------------------------------------------- */

static bool
iris_return_poll(vm_offset_t base, uint32_t off, uint32_t mask, uint32_t want,
    uint32_t interval_us, unsigned attempts)
{
	uint32_t value = 0;

	for (unsigned i = 0; i < attempts; i++) {
		value = mmio_r32(base, off);
		if (value != UINT32_MAX && (value & mask) == want) {
			return true;
		}
		iris_sleep_us(interval_us);
	}
	iris_say("quiesce reg %#x val %#x want %#x mask %#x\n", off, value, want, mask);
	return false;
}

static bool
iris_return_noc(uint32_t request, uint32_t status, bool retry_busy)
{
	uint32_t control = mmio_r32(g_iris.mmio, request);

	if (control == UINT32_MAX) {
		return false;
	}
	mmio_w32(g_iris.mmio, request, control | 1u);
	for (unsigned i = 0; retry_busy && i < 1000; i++) {
		uint32_t value = mmio_r32(g_iris.mmio, status);
		if (value == UINT32_MAX || (value & 1u) != 0 || (value & 6u) == 0) {
			break;
		}
		mmio_w32(g_iris.mmio, request, control & ~1u);
		iris_sleep_us(10);
		mmio_w32(g_iris.mmio, request, control | 1u);
	}
	bool ack = iris_return_poll(g_iris.mmio, status, 1u, 1u, 200, 11);
	mmio_w32(g_iris.mmio, request, control & ~1u);
	return ack;
}

static bool
iris_return_collapse(uint32_t domain)
{
	uint32_t control = mmio_r32(g_iris.vidcc, domain);

	if (control == UINT32_MAX) {
		return false;
	}
	mmio_w32(g_iris.vidcc, domain, control | 1u);
	return iris_return_poll(g_iris.vidcc, domain + 4u, 1u << 15, 1u << 15, 10, 5000);
}

static bool
iris_vpu_power_off(bool allow_faulted)
{
	if (!g_iris.mmio || !g_iris.vidcc || (!allow_faulted && !g_iris.hw_ready)) {
		return false;
	}
	if (!iris_return_poll(g_iris.vidcc, VIDCC_MVS0C_GDSCR + 4u, 1u << 16, 1u << 16, 10, 1)) {
		return allow_faulted;
	}
	bool mvs0_on = iris_return_poll(g_iris.vidcc, VIDCC_MVS0_GDSCR + 4u, 1u << 16, 1u << 16, 10, 1);
	if (mvs0_on &&
	    iris_return_poll(g_iris.vidcc, VIDCC_MVS0C_CBCR, 1u << 31, 0, 10, 1) &&
	    iris_return_poll(g_iris.vidcc, VIDCC_MVS0_CBCR, 1u << 31, 0, 10, 1) &&
	    iris_return_poll(g_iris.mmio, IRIS35_CORE_POWER_STATUS, 2u, 2u, 10, 1)) {
		uint32_t clock_config = mmio_r32(g_iris.mmio, IRIS35_CORE_CLOCK_CONFIG);
		if (clock_config == UINT32_MAX) {
			return false;
		}
		if (clock_config != 0) {
			mmio_w32(g_iris.mmio, IRIS35_CORE_CLOCK_CONFIG, 0);
		}
		if (!iris_return_poll(g_iris.mmio, IRIS35_CORE_CLOCK_CONFIG, UINT32_MAX, 0, 10, 2) &&
		    !allow_faulted) {
			return false;
		}
		for (unsigned i = 0; i < 4; i++) {
			if (!iris_return_poll(g_iris.mmio, IRIS35_IDLE_PIPE + 4u * i,
			    IRIS35_PIPE_DMA_IDLE, IRIS35_PIPE_DMA_IDLE, 2000, 11) && !allow_faulted) {
				return false;
			}
		}
		if (!iris_return_noc(IRIS35_MNOC_REQ, IRIS35_MNOC_STATUS, true) && !allow_faulted) {
			return false;
		}
		mmio_w32(g_iris.mmio, IRIS35_AHB_BRIDGE_RESET, 3u);
		mmio_w32(g_iris.mmio, IRIS35_AHB_BRIDGE_RESET, 2u);
		mmio_w32(g_iris.mmio, IRIS35_AHB_BRIDGE_RESET, 0u);
		if (!iris_return_collapse(VIDCC_MVS0_GDSCR) && !allow_faulted) {
			return false;
		}
	} else if (!allow_faulted) {
		return false;
	}
	mmio_w32(g_iris.mmio, VPU_CPU_CS_X2RPMH, 3u);
	if ((!iris_return_noc(IRIS35_CPU_NOC_REQ, IRIS35_CPU_NOC_STATUS, false) ||
	     !iris_return_noc(IRIS35_CTL_NOC_REQ, IRIS35_CTL_NOC_STATUS, true)) && !allow_faulted) {
		return false;
	}
	mmio_w32(g_iris.mmio, IRIS35_DEBUG_BRIDGE_REQ, 0u);
	if (!iris_return_poll(g_iris.mmio, IRIS35_DEBUG_BRIDGE_STATUS, UINT32_MAX, 0, 200, 11) &&
	    !allow_faulted) {
		return false;
	}
	return iris_return_collapse(VIDCC_MVS0C_GDSCR);
}

static bool
iris_return_power_off(void)
{
	return iris_vpu_power_off(false);
}

static bool
iris_smmu_return_quiesce(void)
{
	if (!g_iris.smmu_owned) {
		return true;
	}
	uint32_t page = g_iris.smmu_page;
	uint32_t cb = g_iris.smmu_cb;
	uint32_t non_pixel = g_iris.smmu_smr_non_pix;
	uint32_t pixel = g_iris.smmu_smr_pix;
	if (g_iris.smmu == 0 || (page != 0x1000u && page != 0x10000u) ||
	    cb >= 128u || non_pixel >= 256u || pixel >= 256u || non_pixel == pixel ||
	    ((uint64_t)g_iris.smmu_pages + cb + 1u) * page > IRIS_APPS_SMMU_SIZE) {
		return false;
	}
	uint32_t smr_non_pixel = (1u << 31) | IRIS_SID_NON_PIXEL;
	uint32_t smr_pixel = (1u << 31) | IRIS_SID_PIXEL;
	uint32_t fault = (2u << 16) | (3u << 8);
	mmio_w32(g_iris.smmu, IRIS_SMMU_S2CR(non_pixel), fault);
	mmio_w32(g_iris.smmu, IRIS_SMMU_SMR(non_pixel), smr_non_pixel);
	mmio_w32(g_iris.smmu, IRIS_SMMU_S2CR(pixel), fault);
	mmio_w32(g_iris.smmu, IRIS_SMMU_SMR(pixel), smr_pixel);

	uint32_t cb_off = (g_iris.smmu_pages + cb) * page;
	uint32_t sctlr = mmio_r32(g_iris.smmu, cb_off + IRIS_CB_SCTLR);
	if (sctlr == UINT32_MAX) {
		return false;
	}
	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_SCTLR, sctlr & ~1u);
	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_TLBIASID, cb);
	mmio_w32(g_iris.smmu, cb_off + IRIS_CB_TLBSYNC, 0u);
	for (uint32_t i = 0; i < 2000u; i++) {
		if ((mmio_r32(g_iris.smmu, cb_off + IRIS_CB_TLBSTATUS) & 1u) == 0) {
			g_iris.smmu_ready = false;
			g_iris.smmu_owned = false;
			return true;
		}
		iris_sleep_us(2);
	}
	return false;
}

void
nx789j_iris_quiesce(void)
{
	/* Lockless: invoked from loader_return.c when other CPUs may already be stopped. */
	if (!g_iris.pas_shutdown_required && !g_iris.pas_authed && !g_iris.smmu_owned) {
		return;
	}
	if (g_iris.pas_shutdown_required || g_iris.pas_authed) {
		g_iris.dma_shutdown_unconfirmed = true;
		if (iris_pas_call_ex(IRIS_SCM_PAS_SHUTDOWN, 1ULL, 0, 0, true)) {
			g_iris.pas_shutdown_required = false;
			g_iris.pas_authed = false;
			if (iris_return_power_off()) {
				g_iris.dma_shutdown_unconfirmed = false;
				iris_say("quiesce confirmed PAS 9 + 4 pipes + NoC + MVS0/MVS0C off\n");
			}
		}
		if (g_iris.dma_shutdown_unconfirmed) {
			g_iris.hang_count++;
		}
		g_iris.hw_ready = false;
	}
	(void)iris_smmu_return_quiesce();
	g_iris.hw_ready = false;
	g_iris.rpmh_active = false;
	g_iris.mc0_bw_kbps = 0u;
	g_iris.target_mc0_bw_kbps = 0u;
	g_iris.smmu_batch_depth = 0u;
	g_iris.smmu_tlb_dirty = false;
}

static bool
iris_boot_controller(void)
{
	static const struct { uint32_t off, val; } presets[] = {
		{ VPU_WRAPPER_TZ_CPU_STATUS, 0x00000000u },
		{ 0x13030u, 0x33332211u },
		{ 0x13034u, 0x44444444u },
		{ 0x13038u, 0x00001011u },
		{ 0x13040u, 0xffaa5500u },
		{ 0x13048u, 0x000000ffu },
		{ 0x13430u, 0x33332211u },
		{ 0x13434u, 0x44444444u },
		{ 0x13438u, 0x00001011u },
		{ 0x13440u, 0xffaa5500u },
		{ 0x13448u, 0x000000ffu },
		{ 0xa013cu, 0x00000099u },
	};

	if (g_iris.uc_region.kva == 0 &&
	    !iris_dma_alloc_map(&g_iris.uc_region, IRIS_IOVA_UC_BASE, IRIS_IOVA_UC_SIZE, false)) {
		return false;
	}
	if (g_iris.sfr_region.kva == 0 &&
	    !iris_dma_alloc_map(&g_iris.sfr_region, IRIS_IOVA_SFR_BASE, IRIS_IOVA_SFR_SIZE, false)) {
		return false;
	}
	iris_uc_setup_wcomb();

	iris_uc_zero_all();
	iris_sfr_zero_all();

	struct hfi_queue_table_header tbl;
	memset(&tbl, 0, sizeof(tbl));
	tbl.version = 0;
	tbl.size = 0x1c8u;
	tbl.qhdr0_offset = 0x120u;
	tbl.qhdr_size = sizeof(struct hfi_queue_header);
	tbl.num_q = 3u;
	tbl.num_active_q = 3u;
	iris_uc_write_bytes(0u, &tbl, (uint32_t)sizeof(tbl));

	struct hfi_queue_header qhdr[3];
	memset(qhdr, 0, sizeof(qhdr));
	const uint32_t q_starts[3] = {
		IRIS_IOVA_UC_BASE + IRIS_HFI_CMDQ_OFF,
		IRIS_IOVA_UC_BASE + IRIS_HFI_MSGQ_OFF,
		IRIS_IOVA_UC_BASE + IRIS_HFI_DBGQ_OFF,
	};
	for (uint32_t i = 0; i < 3u; i++) {
		qhdr[i].status = 1u;
		qhdr[i].start_addr = q_starts[i];
		qhdr[i].type = 0x01010000u | i;
		qhdr[i].q_size = IRIS_HFI_Q_DWORDS;
		qhdr[i].pkt_size = 0;
		qhdr[i].rx_wm = 1u;
		qhdr[i].tx_wm = 1u;
		qhdr[i].rx_req = 1u;
		qhdr[i].tx_req = 0u;
	}
	iris_uc_write_bytes(0x120u, qhdr, (uint32_t)sizeof(qhdr));
	iris_sfr_write32(0u, IRIS_IOVA_SFR_SIZE);

	for (size_t i = 0; i < sizeof(presets) / sizeof(presets[0]); i++) {
		mmio_w32(g_iris.mmio, presets[i].off, presets[i].val);
	}
	mmio_w32(g_iris.mmio, VPU_WRAPPER_INTR_MASK,
	    mmio_r32(g_iris.mmio, VPU_WRAPPER_INTR_MASK) & ~0xcu);

	mmio_w32(g_iris.mmio, VPU_CPU_CS_UC_REGION_ADDR, IRIS_IOVA_UC_BASE);
	mmio_w32(g_iris.mmio, VPU_CPU_CS_UC_REGION_SIZE, IRIS_IOVA_UC_SIZE);
	mmio_w32(g_iris.mmio, VPU_CPU_CS_SCIACMDARG2, IRIS_IOVA_UC_BASE);
	mmio_w32(g_iris.mmio, VPU_CPU_CS_SCIACMDARG1, 1u);
	mmio_w32(g_iris.mmio, VPU_CPU_CS_VCICMDARG0, IRIS_IOVA_DEV_QTIMER);
	mmio_w32(g_iris.mmio, VPU_CPU_CS_VCICMDARG1, 0x2000u);
	mmio_w32(g_iris.mmio, VPU_CPU_CS_SFR_ADDR, IRIS_IOVA_SFR_BASE | 1u);
	mmio_w32(g_iris.mmio, VPU_WRAPPER_CPU_STATUS, 1u);
	mmio_w32(g_iris.mmio, VPU_CPU_CS_SCIACMD, 1u);

	for (uint32_t i = 0; i < 2000u; i++) {
		uint32_t st = mmio_r32(g_iris.mmio, VPU_CPU_CS_SCIACMDARG0);
		if ((st & 0xeu) != 0) {
			g_iris.fault_count++;
			iris_say("CTRL_STATUS error %#x\n", st);
			return false;
		}
		if ((st & 1u) != 0) {
			mmio_w32(g_iris.mmio, VPU_CPU_CS_H2XSOFTINTEN, 1u);
			mmio_w32(g_iris.mmio, VPU_CPU_CS_X2RPMH, 0u);
			return iris_hfi_sys_init();
		}
		iris_sleep_us(iris_poll_sleep_us(i, 250u));
	}
	g_iris.timeout_count++;
	g_iris.hang_count++;
	iris_say("CTRL_STATUS ready timeout (%#x)\n", mmio_r32(g_iris.mmio, VPU_CPU_CS_SCIACMDARG0));
	return false;
}

static bool
iris_hw_recover_vpu(void)
{
	if (!g_iris.fw_present || !g_iris.smmu_ready || g_iris.fault_count == 0u ||
	    g_iris.recovery_count >= IRIS_MAX_RECOVERIES) {
		return false;
	}
	g_iris.recovery_count++;
	uint64_t t_start = iris_now_us();
	iris_say("SSR recovery #%u begin (faults=%u fault_code=%#x)\n",
	    g_iris.recovery_count, g_iris.fault_count, g_iris.last_fault_code);

	/* Ensure MM1/MC0 NoC access is active before PAS 9 shutdown + VPU power-off. */
	g_iris.target_mc0_bw_kbps = (uint32_t)IRIS_BCM_MC0_BW_STD_KBPS;
	iris_hw_set_rpmh_active(true);

	if (g_iris.pas_shutdown_required || g_iris.pas_authed) {
		if (!iris_pas_call(IRIS_SCM_PAS_SHUTDOWN, 1ULL, 0, 0)) {
			/* Fail-closed: never unmap DMA if PAS 9 did not confirm VPU halt. */
			g_iris.recovery_fail_count++;
			iris_say("SSR recovery #%u aborted: PAS 9 shutdown failed\n", g_iris.recovery_count);
			iris_hw_set_rpmh_active(false);
			return false;
		}
		g_iris.pas_shutdown_required = false;
		g_iris.pas_authed = false;
	}

	bool pwr_off = iris_vpu_power_off(true);
	iris_say("SSR recovery #%u VPU power-off ok=%u\n", g_iris.recovery_count, pwr_off ? 1u : 0u);

	/* VPU is halted and powered down: safely reclaim all fault-retained sessions & DMA pool. */
	iris_hfi_force_reclaim_all_sessions();
	(void)iris_smmu_tlb_sync();

	if (!iris_power_and_clocks() || !iris_pas_authenticate() || !iris_boot_controller()) {
		g_iris.recovery_fail_count++;
		iris_say("SSR recovery #%u failed during re-bringup\n", g_iris.recovery_count);
		iris_hw_set_rpmh_active(false);
		return false;
	}

	uint64_t t_end = iris_now_us();
	uint64_t dt = (t_end >= t_start) ? (t_end - t_start) : 0ULL;
	g_iris.hw_ready = true;
	g_iris.dma_shutdown_unconfirmed = false;
	iris_say("SSR recovery #%u succeeded (%llu us, VPU back online)\n",
	    g_iris.recovery_count, (unsigned long long)dt);
	return true;
}

bool
iris_hw_ensure_ready(void)
{
	uint32_t hw_enable = 1u;

	if (g_iris.hw_ready) {
		return true;
	}
	if (g_iris.hw_attempted) {
		if (g_iris.fault_count > 0u && g_iris.fw_present && g_iris.smmu_ready &&
		    g_iris.recovery_count < IRIS_MAX_RECOVERIES) {
			return iris_hw_recover_vpu();
		}
		return false;
	}
	if (PE_parse_boot_argn("iris_hw", &hw_enable, sizeof(hw_enable)) && hw_enable == 0) {
		g_iris.hw_attempted = true;
		iris_say("hardware VPU disabled via boot-arg iris_hw=0\n");
		return false;
	}
	if (!iris_hw_probe_firmware()) {
		g_iris.hw_attempted = true;
		return false;
	}

	g_iris.hw_attempted = true;
	uint64_t t_start = iris_now_us();
	iris_say("bring-up begin (SM8750 Iris VPU v3.5)\n");
	if (!iris_power_and_clocks()) {
		iris_say("power/clocks failed\n");
		iris_hw_set_rpmh_active(false);
		return false;
	}
	if (!iris_smmu_setup()) {
		iris_say("SMMU setup failed\n");
		iris_hw_set_rpmh_active(false);
		return false;
	}
	if (!iris_pas_authenticate()) {
		iris_say("PAS 9 auth failed\n");
		iris_hw_set_rpmh_active(false);
		return false;
	}
	if (!iris_boot_controller()) {
		iris_say("HFI controller boot failed\n");
		iris_hw_set_rpmh_active(false);
		return false;
	}

	uint64_t t_end = iris_now_us();
	uint64_t dt = (t_end >= t_start) ? (t_end - t_start) : 0ULL;
	g_iris.bringup_us = dt > UINT32_MAX ? UINT32_MAX : (uint32_t)dt;
	g_iris.hw_ready = true;
	iris_say("SM8750 Iris VPU v3.5 online (%u us, HFI Gen2 encode+decode ready)\n", g_iris.bringup_us);
	return true;
}

#endif /* !NX789J_IRIS_HOST_TEST */
