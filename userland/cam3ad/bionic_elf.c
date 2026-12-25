// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * AArch64 Android Bionic ELF64 dynamic loader implementation for Darwin/iOS 26 (arm64).
 *
 * Key architecture features verified on NX789J SM8750 Oryon silicon:
 *  - 16 KiB page-aligned PT_LOAD mapping + W^X mprotect(R / RX / RW) + GNU_RELRO
 *  - Standard DT_RELA + DT_JMPREL + Android APS2 DT_ANDROID_RELA + DT_ANDROID_RELR / DT_RELR
 *  - R_AARCH64_{RELATIVE, ABS64, GLOB_DAT, JUMP_SLOT, TLSDESC}
 *  - Binary rewrite of `mrs xN, TPIDR_EL0` (0xD53BD040) -> `mrs xN, TPIDRRO_EL0` (0xD53BD060)
 *    so Bionic stack canaries ([tpidr+0x28]) and TLSDESC offsets survive XNU context switches
 *    (XNU overwrites TPIDR_EL0 with CPU ID on preempt, while TPIDRRO_EL0 is invariant per thread).
 *  - Diagnostic trap trampolines for any unresolved non-weak call symbol.
 */
#if !defined(__APPLE__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "bionic_elf.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __APPLE__
#include <libkern/OSCacheControl.h>
#endif

/* ---- Self-contained ELF64 AArch64 definitions (Darwin SDK has no <elf.h>) ---- */
#define EI_NIDENT           16
#define ELFMAG0             0x7f
#define ELFMAG1             'E'
#define ELFMAG2             'L'
#define ELFMAG3             'F'
#define ELFCLASS64          2
#define ELFDATA2LSB         1
#define EM_AARCH64          183

#define PT_LOAD             1
#define PT_DYNAMIC          2
#define PT_TLS              7
#define PT_GNU_RELRO        0x6474e552u

#define PF_X                0x1u
#define PF_W                0x2u
#define PF_R                0x4u

#define DT_NULL             0
#define DT_PLTRELSZ         2
#define DT_HASH             4
#define DT_STRTAB           5
#define DT_SYMTAB           6
#define DT_RELA             7
#define DT_RELASZ           8
#define DT_RELAENT          9
#define DT_STRSZ            10
#define DT_INIT             12
#define DT_JMPREL           23
#define DT_INIT_ARRAY       25
#define DT_FINI_ARRAY       26
#define DT_INIT_ARRAYSZ     27
#define DT_FINI_ARRAYSZ     28
#define DT_RELRSZ           35
#define DT_RELR             36
#define DT_ANDROID_RELA     0x60000011u
#define DT_ANDROID_RELASZ   0x60000012u
#define DT_GNU_HASH         0x6ffffef5u
#define DT_ANDROID_RELR     0x6fffe000u
#define DT_ANDROID_RELRSZ   0x6fffe001u

#define SHN_UNDEF           0
#define STB_LOCAL           0
#define STB_GLOBAL          1
#define STB_WEAK            2
#define ELF64_ST_BIND(i)    ((i) >> 4)
#define ELF64_R_SYM(i)      ((uint32_t)((i) >> 32))
#define ELF64_R_TYPE(i)     ((uint32_t)((i) & 0xffffffffu))

#define R_AARCH64_NONE      0u
#define R_AARCH64_ABS64     257u
#define R_AARCH64_GLOB_DAT  1025u
#define R_AARCH64_JUMP_SLOT 1026u
#define R_AARCH64_RELATIVE  1027u
#define R_AARCH64_TLSDESC   1031u

/* Android APS2 packed relocation group flags (AOSP bionic linker_reloc_iterators.h) */
#define APS2_GROUPED_BY_INFO         1
#define APS2_GROUPED_BY_OFFSET_DELTA 2
#define APS2_GROUPED_BY_ADDEND       4
#define APS2_GROUP_HAS_ADDEND        8

#define PAGE_SZ_16K         16384ULL
#define PAGE_MASK_16K       (PAGE_SZ_16K - 1ULL)

_Static_assert((size_t)BIONIC_ELF_MAX_TRAPS * 32u <= PAGE_SZ_16K,
    "BIONIC_ELF_MAX_TRAPS * 32B stubs must fit in one 16 KiB trap page");

typedef struct {
	uint8_t  e_ident[EI_NIDENT];
	uint16_t e_type;
	uint16_t e_machine;
	uint32_t e_version;
	uint64_t e_entry;
	uint64_t e_phoff;
	uint64_t e_shoff;
	uint32_t e_flags;
	uint16_t e_ehsize;
	uint16_t e_phentsize;
	uint16_t e_phnum;
	uint16_t e_shentsize;
	uint16_t e_shnum;
	uint16_t e_shstrndx;
} Elf64_Ehdr;

typedef struct {
	uint32_t p_type;
	uint32_t p_flags;
	uint64_t p_offset;
	uint64_t p_vaddr;
	uint64_t p_paddr;
	uint64_t p_filesz;
	uint64_t p_memsz;
	uint64_t p_align;
} Elf64_Phdr;

typedef struct {
	int64_t  d_tag;
	uint64_t d_val;
} Elf64_Dyn;

typedef struct {
	uint32_t st_name;
	uint8_t  st_info;
	uint8_t  st_other;
	uint16_t st_shndx;
	uint64_t st_value;
	uint64_t st_size;
} Elf64_Sym;

typedef struct {
	uint64_t r_offset;
	uint64_t r_info;
	int64_t  r_addend;
} Elf64_Rela;

/* ---- Per-Thread PT_TLS + ARM64 TLSDESC Resolver (preserves x1..x29, v0..v31, NZCV) ---- */
typedef struct {
	bionic_elf_module_t *mod;
	uint64_t             offset;
} bionic_tlsdesc_arg_t;

struct bionic_tlsdesc_node {
	bionic_tlsdesc_arg_t        arg;
	struct bionic_tlsdesc_node *next;
};

static void
bionic_tls_thread_dtor(void *blk)
{
	free(blk);
}

int
bionic_elf_mod_tls_init(bionic_elf_module_t *mod, const void *init_image,
    size_t filesz, size_t memsz, size_t align)
{
	if (mod == NULL) {
		return -1;
	}
	if (mod->tls_key_ready) {
		return 0;
	}
	size_t eff_align = (align >= 16u) ? align : 16u;
	/* Round alignment up to a power of two (bounded at 4096) */
	size_t p2 = 16u;
	while (p2 < eff_align && p2 < 4096u) {
		p2 <<= 1;
	}
	eff_align = p2;

	size_t tsz = memsz;
	if (filesz > tsz) {
		tsz = filesz;
	}
	if (tsz < 64u) {
		tsz = 64u;
	}
	tsz = (tsz + eff_align - 1u) & ~(eff_align - 1u);

	uint8_t *img = NULL;
	if (filesz > 0u && init_image != NULL) {
		img = (uint8_t *)malloc(filesz);
		if (img == NULL) {
			return -1;
		}
		memcpy(img, init_image, filesz);
	}

	pthread_key_t key;
	if (pthread_key_create(&key, bionic_tls_thread_dtor) != 0) {
		free(img);
		return -1;
	}

	mod->tls_init_image = img;
	mod->tls_filesz = (img != NULL) ? filesz : 0u;
	mod->tls_size = tsz;
	mod->tls_align = eff_align;
	mod->tls_key = key;
	mod->tls_key_ready = true;
	/* Eagerly instantiate loader-thread TLS block so mod->tls_block stays non-NULL */
	mod->tls_block = (uint8_t *)bionic_elf_tls_get_addr(mod, 0u);
	return (mod->tls_block != NULL) ? 0 : -1;
}

void
bionic_elf_mod_tls_destroy(bionic_elf_module_t *mod)
{
	if (mod == NULL) {
		return;
	}
	struct bionic_tlsdesc_node *n = mod->tlsdesc_head;
	while (n != NULL) {
		struct bionic_tlsdesc_node *next = n->next;
		free(n);
		n = next;
	}
	mod->tlsdesc_head = NULL;
	mod->tlsdesc_count = 0u;

	if (mod->tls_key_ready) {
		/* Free calling thread's TLS block explicitly (main thread does not run key dtor) */
		void *cur = pthread_getspecific(mod->tls_key);
		if (cur != NULL) {
			(void)pthread_setspecific(mod->tls_key, NULL);
			free(cur);
		}
		(void)pthread_key_delete(mod->tls_key);
		mod->tls_key_ready = false;
	} else if (mod->tls_block != NULL) {
		free(mod->tls_block);
	}
	mod->tls_block = NULL;
	free(mod->tls_init_image);
	mod->tls_init_image = NULL;
	mod->tls_filesz = 0u;
	mod->tls_size = 0u;
	mod->tls_align = 0u;
}

void *
bionic_elf_tls_get_addr(bionic_elf_module_t *mod, size_t offset)
{
	if (mod == NULL || !mod->tls_key_ready) {
		return NULL;
	}
	uint8_t *blk = (uint8_t *)pthread_getspecific(mod->tls_key);
	if (blk == NULL) {
		size_t sz = (mod->tls_size >= 64u) ? mod->tls_size : 64u;
		size_t al = (mod->tls_align >= 16u) ? mod->tls_align : 16u;
		void *mem = NULL;
		if (posix_memalign(&mem, al, sz) != 0 || mem == NULL) {
			return NULL;
		}
		blk = (uint8_t *)mem;
		memset(blk, 0, sz);
		if (mod->tls_init_image != NULL && mod->tls_filesz > 0u) {
			size_t cp = (mod->tls_filesz <= sz) ? mod->tls_filesz : sz;
			memcpy(blk, mod->tls_init_image, cp);
		}
		if (pthread_setspecific(mod->tls_key, blk) != 0) {
			free(blk);
			return NULL;
		}
	}
	return blk + offset;
}

static uintptr_t __attribute__((used))
bionic_tlsdesc_resolve_c(const bionic_tlsdesc_arg_t *arg)
{
	if (arg == NULL || arg->mod == NULL) {
		return 0u;
	}
	void *p = bionic_elf_tls_get_addr(arg->mod, (size_t)arg->offset);
	return (uintptr_t)p;
}

#if defined(__aarch64__) && defined(__APPLE__)
/*
 * AAPCS64 TLSDESC resolver contract:
 *   Input : x0 = pointer to GOT[2] { resolver_fn, bionic_tlsdesc_arg_t * }
 *   Output: x0 = signed byte offset from TPIDRRO_EL0 to this thread's TLS variable
 *   Must preserve ALL GPRs x1..x29, ALL SIMD/FP q0..q31, AND NZCV condition flags!
 *   Frame = 672 bytes (16B aligned):
 *     [sp+0x000..0x09f] x1..x18 + x29,x30 (20 regs = 160 B)
 *     [sp+0x0a0..0x0af] saved NZCV + pad  (16 B)
 *     [sp+0x0b0..0x2af] q0..q31           (32 x 16 = 512 B) -> total 688 B (0x2b0)
 */
__asm__(
	".text\n"
	".globl _bionic_tlsdesc_resolver\n"
	".p2align 4\n"
	"_bionic_tlsdesc_resolver:\n"
	"  sub sp, sp, #0x2b0\n"
	"  stp x1,  x2,  [sp, #0x000]\n"
	"  stp x3,  x4,  [sp, #0x010]\n"
	"  stp x5,  x6,  [sp, #0x020]\n"
	"  stp x7,  x8,  [sp, #0x030]\n"
	"  stp x9,  x10, [sp, #0x040]\n"
	"  stp x11, x12, [sp, #0x050]\n"
	"  stp x13, x14, [sp, #0x060]\n"
	"  stp x15, x16, [sp, #0x070]\n"
	"  stp x17, x18, [sp, #0x080]\n"
	"  stp x29, x30, [sp, #0x090]\n"
	"  mrs x16, nzcv\n"
	"  str x16, [sp, #0x0a0]\n"
	"  stp q0,  q1,  [sp, #0x0b0]\n"
	"  stp q2,  q3,  [sp, #0x0d0]\n"
	"  stp q4,  q5,  [sp, #0x0f0]\n"
	"  stp q6,  q7,  [sp, #0x110]\n"
	"  stp q8,  q9,  [sp, #0x130]\n"
	"  stp q10, q11, [sp, #0x150]\n"
	"  stp q12, q13, [sp, #0x170]\n"
	"  stp q14, q15, [sp, #0x190]\n"
	"  stp q16, q17, [sp, #0x1b0]\n"
	"  stp q18, q19, [sp, #0x1d0]\n"
	"  stp q20, q21, [sp, #0x1f0]\n"
	"  stp q22, q23, [sp, #0x210]\n"
	"  stp q24, q25, [sp, #0x230]\n"
	"  stp q26, q27, [sp, #0x250]\n"
	"  stp q28, q29, [sp, #0x270]\n"
	"  stp q30, q31, [sp, #0x290]\n"
	"  ldr x0, [x0, #8]\n"
	"  bl  _bionic_tlsdesc_resolve_c\n"
	"  mrs x1, tpidrro_el0\n"
	"  sub x0, x0, x1\n"
	"  ldp q30, q31, [sp, #0x290]\n"
	"  ldp q28, q29, [sp, #0x270]\n"
	"  ldp q26, q27, [sp, #0x250]\n"
	"  ldp q24, q25, [sp, #0x230]\n"
	"  ldp q22, q23, [sp, #0x210]\n"
	"  ldp q20, q21, [sp, #0x1f0]\n"
	"  ldp q18, q19, [sp, #0x1d0]\n"
	"  ldp q16, q17, [sp, #0x1b0]\n"
	"  ldp q14, q15, [sp, #0x190]\n"
	"  ldp q12, q13, [sp, #0x170]\n"
	"  ldp q10, q11, [sp, #0x150]\n"
	"  ldp q8,  q9,  [sp, #0x130]\n"
	"  ldp q6,  q7,  [sp, #0x110]\n"
	"  ldp q4,  q5,  [sp, #0x0f0]\n"
	"  ldp q2,  q3,  [sp, #0x0d0]\n"
	"  ldp q0,  q1,  [sp, #0x0b0]\n"
	"  ldr x16, [sp, #0x0a0]\n"
	"  msr nzcv, x16\n"
	"  ldp x29, x30, [sp, #0x090]\n"
	"  ldp x17, x18, [sp, #0x080]\n"
	"  ldp x15, x16, [sp, #0x070]\n"
	"  ldp x13, x14, [sp, #0x060]\n"
	"  ldp x11, x12, [sp, #0x050]\n"
	"  ldp x9,  x10, [sp, #0x040]\n"
	"  ldp x7,  x8,  [sp, #0x030]\n"
	"  ldp x5,  x6,  [sp, #0x020]\n"
	"  ldp x3,  x4,  [sp, #0x010]\n"
	"  ldp x1,  x2,  [sp, #0x000]\n"
	"  add sp, sp, #0x2b0\n"
	"  ret\n"
);
extern void bionic_tlsdesc_resolver(void);
#else
static void bionic_tlsdesc_resolver(void) {}
#endif

static bionic_elf_ctx_t *g_trap_ctx = NULL;

static void __attribute__((noreturn, used))
bionic_unresolved_trap_handler(uint64_t idx)
{
	const char *nm = "<unknown>";
	if (g_trap_ctx != NULL && idx < (uint64_t)g_trap_ctx->num_traps && g_trap_ctx->trap_names[idx] != NULL) {
		nm = g_trap_ctx->trap_names[idx];
	}
	fprintf(stderr, "[CAM3AD FATAL] invoked unresolved Bionic ELF symbol #%llu: %s\n",
	    (unsigned long long)idx, nm);
	fflush(stderr);
	abort();
}

static void *
bionic_alloc_trap(bionic_elf_ctx_t *ctx, const char *name)
{
	if (ctx->trap_page == NULL || ctx->num_traps >= BIONIC_ELF_MAX_TRAPS) {
		return (void *)(uintptr_t)&bionic_unresolved_trap_handler;
	}
	for (int i = 0; i < ctx->num_traps; i++) {
		if (strcmp(ctx->trap_names[i], name) == 0) {
			return ctx->trap_page + (size_t)i * 32u;
		}
	}
	int idx = ctx->num_traps++;
	ctx->trap_names[idx] = strdup(name);
#if defined(__aarch64__)
	/* Make trap page RW briefly, emit 32-byte ARM64 stub:
	 *   mov x0, #idx
	 *   ldr x16, .+12
	 *   br  x16
	 *   nop
	 *   .quad &bionic_unresolved_trap_handler
	 */
	(void)mprotect(ctx->trap_page, PAGE_SZ_16K, PROT_READ | PROT_WRITE);
	uint8_t *slot = ctx->trap_page + (size_t)idx * 32u;
	uint32_t *ins = (uint32_t *)slot;
	ins[0] = 0xd2800000u | (((uint32_t)idx & 0xffffu) << 5); /* movz x0, #idx */
	ins[1] = 0x58000070u; /* ldr x16, #12 (PC+12 -> offset +16) */
	ins[2] = 0xd61f0200u; /* br x16 */
	ins[3] = 0xd503201fu; /* nop */
	uint64_t target = (uint64_t)(uintptr_t)&bionic_unresolved_trap_handler;
	memcpy(slot + 16, &target, sizeof(target));
	(void)mprotect(ctx->trap_page, PAGE_SZ_16K, PROT_READ | PROT_EXEC);
#ifdef __APPLE__
	sys_icache_invalidate(slot, 32);
#endif
	return slot;
#else
	return (void *)(uintptr_t)&bionic_unresolved_trap_handler;
#endif
}

static uint32_t
elf_gnu_hash_fn(const char *s)
{
	uint32_t h = 5381u;
	for (const uint8_t *p = (const uint8_t *)s; *p != 0; p++) {
		h = (h << 5) + h + *p;
	}
	return h;
}

static uint32_t
elf_sysv_hash_fn(const char *s)
{
	uint32_t h = 0;
	for (const uint8_t *p = (const uint8_t *)s; *p != 0; p++) {
		h = (h << 4) + *p;
		uint32_t g = h & 0xf0000000u;
		if (g != 0) {
			h ^= g >> 24;
		}
		h &= ~g;
	}
	return h;
}

void *
bionic_elf_sym(const bionic_elf_module_t *mod, const char *name)
{
	if (mod == NULL || name == NULL || mod->symtab == NULL || mod->strtab == NULL) {
		return NULL;
	}
	const Elf64_Sym *syms = (const Elf64_Sym *)mod->symtab;

	if (mod->gnu_hash != NULL) {
		uint32_t nbuckets   = mod->gnu_hash[0];
		uint32_t symoffset  = mod->gnu_hash[1];
		uint32_t bloom_size = mod->gnu_hash[2];
		uint32_t bloom_shift = mod->gnu_hash[3];
		const uint64_t *bloom   = (const uint64_t *)(mod->gnu_hash + 4);
		const uint32_t *buckets = (const uint32_t *)(bloom + bloom_size);
		const uint32_t *chain   = buckets + nbuckets;

		uint32_t h = elf_gnu_hash_fn(name);
		uint64_t word = bloom[(h / 64u) % bloom_size];
		uint64_t mask = (1ULL << (h % 64u)) | (1ULL << ((h >> bloom_shift) % 64u));
		if ((word & mask) != mask) {
			return NULL;
		}
		uint32_t idx = buckets[h % nbuckets];
		if (idx < symoffset) {
			return NULL;
		}
		for (;;) {
			uint32_t ch = chain[idx - symoffset];
			if (((ch ^ h) & ~1u) == 0u) {
				const Elf64_Sym *s = &syms[idx];
				if (s->st_shndx != SHN_UNDEF &&
				    strcmp(mod->strtab + s->st_name, name) == 0) {
					return mod->base + s->st_value;
				}
			}
			if (ch & 1u) {
				break;
			}
			idx++;
		}
		return NULL;
	}

	if (mod->sysv_hash != NULL) {
		uint32_t nbuckets = mod->sysv_hash[0];
		const uint32_t *buckets = mod->sysv_hash + 2;
		const uint32_t *chains  = buckets + nbuckets;
		uint32_t h = elf_sysv_hash_fn(name);
		for (uint32_t idx = buckets[h % nbuckets]; idx != 0; idx = chains[idx]) {
			const Elf64_Sym *s = &syms[idx];
			if (s->st_shndx != SHN_UNDEF &&
			    strcmp(mod->strtab + s->st_name, name) == 0) {
				return mod->base + s->st_value;
			}
		}
	}
	return NULL;
}

static void *
find_shim_tier(const bionic_elf_ctx_t *ctx, const char *name, int tier)
{
	for (int i = 0; i < ctx->num_shims; i++) {
		if (ctx->shims[i].tier == tier && strcmp(ctx->shims[i].name, name) == 0) {
			return ctx->shims[i].addr;
		}
	}
	return NULL;
}

static inline void
bionic_ctx_lock(bionic_elf_ctx_t *ctx)
{
	if (ctx != NULL && ctx->lock_ready) {
		(void)pthread_mutex_lock(&ctx->lock);
	}
}

static inline void
bionic_ctx_unlock(bionic_elf_ctx_t *ctx)
{
	if (ctx != NULL && ctx->lock_ready) {
		(void)pthread_mutex_unlock(&ctx->lock);
	}
}

void *
bionic_elf_lookup_global(bionic_elf_ctx_t *ctx, const char *name, const bionic_elf_module_t *skip_mod)
{
	if (ctx == NULL || name == NULL) {
		return NULL;
	}
	bionic_ctx_lock(ctx);
	void *p = find_shim_tier(ctx, name, BIONIC_SHIM_CORE);
	if (p != NULL) {
		bionic_ctx_unlock(ctx);
		return p;
	}
	for (int i = 0; i < ctx->num_mods; i++) {
		if (&ctx->mods[i] == skip_mod) {
			continue;
		}
		p = bionic_elf_sym(&ctx->mods[i], name);
		if (p != NULL) {
			bionic_ctx_unlock(ctx);
			return p;
		}
	}
	p = find_shim_tier(ctx, name, BIONIC_SHIM_FALLBACK);
	bionic_ctx_unlock(ctx);
	return p;
}

int
bionic_elf_ctx_init(bionic_elf_ctx_t *ctx, const char *search_dir)
{
	memset(ctx, 0, sizeof(*ctx));
	if (search_dir != NULL) {
		snprintf(ctx->search_dir, sizeof(ctx->search_dir), "%s", search_dir);
	}
	pthread_mutexattr_t attr;
	if (pthread_mutexattr_init(&attr) == 0) {
		(void)pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
		if (pthread_mutex_init(&ctx->lock, &attr) == 0) {
			ctx->lock_ready = true;
		}
		(void)pthread_mutexattr_destroy(&attr);
	}
	ctx->trap_page = mmap(NULL, PAGE_SZ_16K, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (ctx->trap_page == MAP_FAILED) {
		ctx->trap_page = NULL;
		if (ctx->lock_ready) {
			(void)pthread_mutex_destroy(&ctx->lock);
			ctx->lock_ready = false;
		}
		return -1;
	}
	g_trap_ctx = ctx;
	return 0;
}

void
bionic_elf_ctx_destroy(bionic_elf_ctx_t *ctx)
{
	if (ctx == NULL) {
		return;
	}
	bionic_ctx_lock(ctx);
	for (int i = ctx->num_mods - 1; i >= 0; i--) {
		bionic_elf_module_t *m = &ctx->mods[i];
		bionic_elf_mod_tls_destroy(m);
		if (m->base != NULL && m->span_size > 0) {
			munmap(m->base + m->min_vaddr, m->span_size);
		}
	}
	for (int i = 0; i < ctx->num_traps; i++) {
		free((void *)ctx->trap_names[i]);
	}
	if (ctx->trap_page != NULL) {
		munmap(ctx->trap_page, PAGE_SZ_16K);
	}
	if (g_trap_ctx == ctx) {
		g_trap_ctx = NULL;
	}
	bool had_lock = ctx->lock_ready;
	bionic_ctx_unlock(ctx);
	if (had_lock) {
		(void)pthread_mutex_destroy(&ctx->lock);
	}
	memset(ctx, 0, sizeof(*ctx));
}

int
bionic_elf_add_shim(bionic_elf_ctx_t *ctx, const char *name, void *addr, int tier)
{
	if (ctx == NULL || name == NULL) {
		return -1;
	}
	bionic_ctx_lock(ctx);
	/* Replace existing entry if same name + tier */
	for (int i = 0; i < ctx->num_shims; i++) {
		if (ctx->shims[i].tier == tier && strcmp(ctx->shims[i].name, name) == 0) {
			ctx->shims[i].addr = addr;
			bionic_ctx_unlock(ctx);
			return 0;
		}
	}
	if (ctx->num_shims >= BIONIC_ELF_MAX_SHIMS) {
		bionic_ctx_unlock(ctx);
		return -1;
	}
	ctx->shims[ctx->num_shims].name = name;
	ctx->shims[ctx->num_shims].addr = addr;
	ctx->shims[ctx->num_shims].tier = tier;
	ctx->num_shims++;
	bionic_ctx_unlock(ctx);
	return 0;
}

bionic_elf_module_t *
bionic_elf_find_mod(bionic_elf_ctx_t *ctx, const char *soname)
{
	if (ctx == NULL || soname == NULL) {
		return NULL;
	}
	const char *base_q = strrchr(soname, '/');
	base_q = base_q ? base_q + 1 : soname;
	bionic_ctx_lock(ctx);
	for (int i = 0; i < ctx->num_mods; i++) {
		if (strcmp(ctx->mods[i].name, base_q) == 0) {
			bionic_elf_module_t *m = &ctx->mods[i];
			bionic_ctx_unlock(ctx);
			return m;
		}
	}
	bionic_ctx_unlock(ctx);
	return NULL;
}

static int
apply_one_rela(bionic_elf_ctx_t *ctx, bionic_elf_module_t *mod,
    uint64_t r_offset, uint64_t r_info, int64_t r_addend)
{
	uint32_t rtype = ELF64_R_TYPE(r_info);
	uint32_t rsym  = ELF64_R_SYM(r_info);
	uint64_t *slot = (uint64_t *)(mod->base + r_offset);
	const Elf64_Sym *syms = (const Elf64_Sym *)mod->symtab;

	mod->reloc_count++;
	switch (rtype) {
	case R_AARCH64_NONE:
		return 0;
	case R_AARCH64_RELATIVE:
		*slot = (uint64_t)(uintptr_t)(mod->base + r_addend);
		return 0;
	case R_AARCH64_TLSDESC: {
		uint64_t tls_off = 0u;
		if (rsym == 0) {
			tls_off = (uint64_t)r_addend;
		} else {
			const Elf64_Sym *s = &syms[rsym];
			if (s->st_shndx != SHN_UNDEF) {
				tls_off = s->st_value + (uint64_t)r_addend;
			} else {
				fprintf(stderr, "[CAM3AD] unsupported external TLSDESC sym=%s in %s\n",
				    mod->strtab + s->st_name, mod->name);
				return -1;
			}
		}
		if (!mod->tls_key_ready) {
			if (bionic_elf_mod_tls_init(mod, NULL, 0u, (size_t)tls_off + 64u, 16u) != 0) {
				return -1;
			}
		}
		struct bionic_tlsdesc_node *node = (struct bionic_tlsdesc_node *)calloc(1, sizeof(*node));
		if (node == NULL) {
			return -1;
		}
		node->arg.mod = mod;
		node->arg.offset = tls_off;
		node->next = mod->tlsdesc_head;
		mod->tlsdesc_head = node;
		mod->tlsdesc_count++;
		slot[0] = (uint64_t)(uintptr_t)&bionic_tlsdesc_resolver;
		slot[1] = (uint64_t)(uintptr_t)&node->arg;
		return 0;
	}
	case R_AARCH64_ABS64:
	case R_AARCH64_GLOB_DAT:
	case R_AARCH64_JUMP_SLOT: {
		if (rsym == 0) {
			*slot = (uint64_t)(uintptr_t)(mod->base + r_addend);
			return 0;
		}
		const Elf64_Sym *s = &syms[rsym];
		const char *sname = mod->strtab + s->st_name;
		void *resolved = NULL;
		if (s->st_shndx != SHN_UNDEF) {
			/* Local/defined symbol in current module; allow core OS shim override only for UNDEF */
			resolved = mod->base + s->st_value;
		} else {
			resolved = bionic_elf_lookup_global(ctx, sname, mod);
			if (resolved == NULL) {
				resolved = bionic_elf_sym(mod, sname);
			}
		}
		if (resolved == NULL) {
			if (ELF64_ST_BIND(s->st_info) == STB_WEAK) {
				*slot = 0;
				return 0;
			}
			mod->unresolved_count++;
			if (ctx->verbose) {
				fprintf(stderr, "[CAM3AD UNDEF] %s needs %s (type=%u)\n",
				    mod->name, sname, rtype);
			}
			if (ctx->strict_undef) {
				return -1;
			}
			if (rtype == R_AARCH64_JUMP_SLOT) {
				*slot = (uint64_t)(uintptr_t)bionic_alloc_trap(ctx, sname);
			} else {
				*slot = 0;
			}
			return 0;
		}
		*slot = (uint64_t)(uintptr_t)resolved + (uint64_t)r_addend;
		return 0;
	}
	default:
		fprintf(stderr, "[CAM3AD] unsupported AArch64 reloc type %u at %#llx in %s\n",
		    rtype, (unsigned long long)r_offset, mod->name);
		return -1;
	}
}

static int64_t
read_sleb128(const uint8_t *buf, size_t len, size_t *pos, bool *ok)
{
	uint64_t val = 0;
	unsigned shift = 0;
	while (*pos < len) {
		uint8_t b = buf[(*pos)++];
		val |= (uint64_t)(b & 0x7fu) << shift;
		shift += 7u;
		if ((b & 0x80u) == 0u) {
			if (shift < 64u && (b & 0x40u) != 0u) {
				val |= (~0ULL << shift);
			}
			return (int64_t)val;
		}
		if (shift >= 64u) {
			break;
		}
	}
	*ok = false;
	return 0;
}

static int
apply_android_rela(bionic_elf_ctx_t *ctx, bionic_elf_module_t *mod,
    const uint8_t *blob, size_t sz)
{
	if (sz < 4 || memcmp(blob, "APS2", 4) != 0) {
		fprintf(stderr, "[CAM3AD] bad DT_ANDROID_RELA header in %s\n", mod->name);
		return -1;
	}
	size_t pos = 4;
	bool ok = true;
	int64_t remaining = read_sleb128(blob, sz, &pos, &ok);
	uint64_t r_offset = (uint64_t)read_sleb128(blob, sz, &pos, &ok);
	uint64_t r_info = 0;
	int64_t r_addend = 0;

	while (ok && remaining > 0) {
		int64_t grp_sz = read_sleb128(blob, sz, &pos, &ok);
		int64_t grp_flags = read_sleb128(blob, sz, &pos, &ok);
		int64_t grp_off_delta = 0;
		if (grp_flags & APS2_GROUPED_BY_OFFSET_DELTA) {
			grp_off_delta = read_sleb128(blob, sz, &pos, &ok);
		}
		if (grp_flags & APS2_GROUPED_BY_INFO) {
			r_info = (uint64_t)read_sleb128(blob, sz, &pos, &ok);
		}
		if ((grp_flags & APS2_GROUP_HAS_ADDEND) && (grp_flags & APS2_GROUPED_BY_ADDEND)) {
			r_addend += read_sleb128(blob, sz, &pos, &ok);
		} else if ((grp_flags & APS2_GROUP_HAS_ADDEND) == 0) {
			r_addend = 0;
		}
		for (int64_t i = 0; ok && i < grp_sz; i++) {
			if (grp_flags & APS2_GROUPED_BY_OFFSET_DELTA) {
				r_offset = (uint64_t)((int64_t)r_offset + grp_off_delta);
			} else {
				r_offset = (uint64_t)((int64_t)r_offset + read_sleb128(blob, sz, &pos, &ok));
			}
			if ((grp_flags & APS2_GROUPED_BY_INFO) == 0) {
				r_info = (uint64_t)read_sleb128(blob, sz, &pos, &ok);
			}
			if ((grp_flags & APS2_GROUP_HAS_ADDEND) && (grp_flags & APS2_GROUPED_BY_ADDEND) == 0) {
				r_addend += read_sleb128(blob, sz, &pos, &ok);
			}
			if (!ok) {
				break;
			}
			if (apply_one_rela(ctx, mod, r_offset, r_info, r_addend) != 0) {
				return -1;
			}
		}
		remaining -= grp_sz;
	}
	if (!ok) {
		fprintf(stderr, "[CAM3AD] truncated APS2 stream in %s\n", mod->name);
		return -1;
	}
	return 0;
}

static void
apply_relr(bionic_elf_module_t *mod, const uint64_t *entries, size_t count)
{
	uint64_t where = 0;
	uint64_t base_u = (uint64_t)(uintptr_t)mod->base;
	for (size_t i = 0; i < count; i++) {
		uint64_t e = entries[i];
		if ((e & 1ULL) == 0ULL) {
			uint64_t *slot = (uint64_t *)(mod->base + e);
			*slot += base_u;
			mod->reloc_count++;
			where = e + 8ULL;
		} else {
			uint64_t bm = e >> 1;
			for (unsigned bit = 0; bit < 63u; bit++) {
				if (bm & (1ULL << bit)) {
					uint64_t *slot = (uint64_t *)(mod->base + where + (uint64_t)bit * 8ULL);
					*slot += base_u;
					mod->reloc_count++;
				}
			}
			where += 63ULL * 8ULL;
		}
	}
}

static bionic_elf_module_t *
bionic_elf_load_locked(bionic_elf_ctx_t *ctx, const char *path_or_soname)
{
	bionic_elf_module_t *existing = bionic_elf_find_mod(ctx, path_or_soname);
	if (existing != NULL) {
		return existing;
	}
	if (ctx->num_mods >= BIONIC_ELF_MAX_MODS) {
		fprintf(stderr, "[CAM3AD] too many ELF modules (max=%d)\n", BIONIC_ELF_MAX_MODS);
		return NULL;
	}

	char fullpath[512];
	if (strchr(path_or_soname, '/') != NULL) {
		snprintf(fullpath, sizeof(fullpath), "%s", path_or_soname);
	} else {
		snprintf(fullpath, sizeof(fullpath), "%s/%s", ctx->search_dir, path_or_soname);
	}

	int fd = open(fullpath, O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "[CAM3AD] open(%s) failed: %s\n", fullpath, strerror(errno));
		return NULL;
	}
	struct stat st;
	if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr)) {
		close(fd);
		return NULL;
	}
	size_t fsize = (size_t)st.st_size;
	uint8_t *file_buf = malloc(fsize);
	if (file_buf == NULL) {
		close(fd);
		return NULL;
	}
	size_t got = 0;
	while (got < fsize) {
		ssize_t n = read(fd, file_buf + got, fsize - got);
		if (n <= 0) {
			free(file_buf);
			close(fd);
			return NULL;
		}
		got += (size_t)n;
	}
	close(fd);

	const Elf64_Ehdr *eh = (const Elf64_Ehdr *)file_buf;
	if (eh->e_ident[0] != ELFMAG0 || eh->e_ident[1] != ELFMAG1 ||
	    eh->e_ident[2] != ELFMAG2 || eh->e_ident[3] != ELFMAG3 ||
	    eh->e_ident[4] != ELFCLASS64 || eh->e_ident[5] != ELFDATA2LSB ||
	    eh->e_machine != EM_AARCH64) {
		fprintf(stderr, "[CAM3AD] %s is not an AArch64 ELF64 binary\n", fullpath);
		free(file_buf);
		return NULL;
	}

	const Elf64_Phdr *phdrs = (const Elf64_Phdr *)(file_buf + eh->e_phoff);
	uint64_t min_vaddr = UINT64_MAX;
	uint64_t max_vaddr = 0;
	const Elf64_Phdr *dyn_ph = NULL;
	const Elf64_Phdr *tls_ph = NULL;
	const Elf64_Phdr *relro_ph = NULL;

	for (uint16_t i = 0; i < eh->e_phnum; i++) {
		const Elf64_Phdr *ph = &phdrs[i];
		if (ph->p_type == PT_LOAD) {
			uint64_t lo = ph->p_vaddr & ~PAGE_MASK_16K;
			uint64_t hi = (ph->p_vaddr + ph->p_memsz + PAGE_MASK_16K) & ~PAGE_MASK_16K;
			if (lo < min_vaddr) min_vaddr = lo;
			if (hi > max_vaddr) max_vaddr = hi;
		} else if (ph->p_type == PT_DYNAMIC) {
			dyn_ph = ph;
		} else if (ph->p_type == PT_TLS) {
			tls_ph = ph;
		} else if (ph->p_type == PT_GNU_RELRO) {
			relro_ph = ph;
		}
	}
	if (min_vaddr >= max_vaddr || dyn_ph == NULL) {
		fprintf(stderr, "[CAM3AD] invalid PT_LOAD/PT_DYNAMIC in %s\n", fullpath);
		free(file_buf);
		return NULL;
	}

	size_t span = (size_t)(max_vaddr - min_vaddr);
	uint8_t *mapped = mmap(NULL, span, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (mapped == MAP_FAILED) {
		fprintf(stderr, "[CAM3AD] mmap(%zu) failed for %s: %s\n", span, fullpath, strerror(errno));
		free(file_buf);
		return NULL;
	}
	uint8_t *base = mapped - min_vaddr;

	bionic_elf_module_t *mod = &ctx->mods[ctx->num_mods];
	memset(mod, 0, sizeof(*mod));
	const char *bn = strrchr(fullpath, '/');
	const char *src_name = bn ? bn + 1 : fullpath;
	size_t nlen = strlen(src_name);
	if (nlen >= sizeof(mod->name)) {
		nlen = sizeof(mod->name) - 1u;
	}
	memcpy(mod->name, src_name, nlen);
	mod->name[nlen] = '\0';
	mod->base = base;
	mod->span_size = span;
	mod->min_vaddr = min_vaddr;

	/* Copy all PT_LOAD segments into mapped RW memory */
	for (uint16_t i = 0; i < eh->e_phnum; i++) {
		const Elf64_Phdr *ph = &phdrs[i];
		if (ph->p_type != PT_LOAD) {
			continue;
		}
		if (ph->p_filesz > 0) {
			if (ph->p_offset + ph->p_filesz > fsize) {
				munmap(mapped, span);
				free(file_buf);
				return NULL;
			}
			memcpy(base + ph->p_vaddr, file_buf + ph->p_offset, (size_t)ph->p_filesz);
		}
		if (ph->p_memsz > ph->p_filesz) {
			memset(base + ph->p_vaddr + ph->p_filesz, 0, (size_t)(ph->p_memsz - ph->p_filesz));
		}
	}

	/* Allocate per-thread PT_TLS template + pthread_key_t (minimum 64 bytes, 16-byte aligned) */
	if (tls_ph != NULL && tls_ph->p_memsz > 0) {
		const void *img = NULL;
		size_t fsz = 0u;
		if (tls_ph->p_filesz > 0 && tls_ph->p_offset + tls_ph->p_filesz <= fsize) {
			img = file_buf + tls_ph->p_offset;
			fsz = (size_t)tls_ph->p_filesz;
		}
		if (bionic_elf_mod_tls_init(mod, img, fsz, (size_t)tls_ph->p_memsz,
		    (size_t)tls_ph->p_align) != 0) {
			munmap(mapped, span);
			free(file_buf);
			return NULL;
		}
	}

	/* Parse PT_DYNAMIC */
	const Elf64_Dyn *dyn = (const Elf64_Dyn *)(base + dyn_ph->p_vaddr);
	const Elf64_Rela *rela = NULL;
	size_t rela_sz = 0;
	const uint8_t *android_rela = NULL;
	size_t android_rela_sz = 0;
	const uint64_t *relr = NULL;
	size_t relr_sz = 0;
	const Elf64_Rela *jmprel = NULL;
	size_t pltrel_sz = 0;

	for (size_t i = 0; dyn[i].d_tag != DT_NULL; i++) {
		uint64_t v = dyn[i].d_val;
		switch ((uint64_t)dyn[i].d_tag) {
		case DT_SYMTAB:         mod->symtab = base + v; break;
		case DT_STRTAB:         mod->strtab = (const char *)(base + v); break;
		case DT_STRSZ:          mod->strtab_size = (size_t)v; break;
		case DT_GNU_HASH:       mod->gnu_hash = (const uint32_t *)(base + v); break;
		case DT_HASH:           mod->sysv_hash = (const uint32_t *)(base + v); break;
		case DT_RELA:           rela = (const Elf64_Rela *)(base + v); break;
		case DT_RELASZ:         rela_sz = (size_t)v; break;
		case DT_ANDROID_RELA:   android_rela = base + v; break;
		case DT_ANDROID_RELASZ: android_rela_sz = (size_t)v; break;
		case DT_RELR:
		case DT_ANDROID_RELR:   relr = (const uint64_t *)(base + v); break;
		case DT_RELRSZ:
		case DT_ANDROID_RELRSZ: relr_sz = (size_t)v; break;
		case DT_JMPREL:         jmprel = (const Elf64_Rela *)(base + v); break;
		case DT_PLTRELSZ:       pltrel_sz = (size_t)v; break;
		case DT_INIT:           if (v != 0) mod->init_fn = base + v; break;
		case DT_INIT_ARRAY:     mod->init_array = (void **)(base + v); break;
		case DT_INIT_ARRAYSZ:   mod->init_array_count = (size_t)(v / sizeof(void *)); break;
		case DT_FINI_ARRAY:     mod->fini_array = (void **)(base + v); break;
		case DT_FINI_ARRAYSZ:   mod->fini_array_count = (size_t)(v / sizeof(void *)); break;
		default: break;
		}
	}

	/* Register module before relocations so self-references work */
	ctx->num_mods++;

	/* Apply RELR -> RELA -> ANDROID_RELA -> JMPREL */
	if (relr != NULL && relr_sz > 0) {
		apply_relr(mod, relr, relr_sz / sizeof(uint64_t));
	}
	if (rela != NULL && rela_sz > 0) {
		size_t n = rela_sz / sizeof(Elf64_Rela);
		for (size_t i = 0; i < n; i++) {
			if (apply_one_rela(ctx, mod, rela[i].r_offset, rela[i].r_info, rela[i].r_addend) != 0) {
				ctx->num_mods--;
				bionic_elf_mod_tls_destroy(mod);
				munmap(mapped, span);
				free(file_buf);
				return NULL;
			}
		}
	}
	if (android_rela != NULL && android_rela_sz > 0) {
		if (apply_android_rela(ctx, mod, android_rela, android_rela_sz) != 0) {
			ctx->num_mods--;
			bionic_elf_mod_tls_destroy(mod);
			munmap(mapped, span);
			free(file_buf);
			return NULL;
		}
	}
	if (jmprel != NULL && pltrel_sz > 0) {
		size_t n = pltrel_sz / sizeof(Elf64_Rela);
		for (size_t i = 0; i < n; i++) {
			if (apply_one_rela(ctx, mod, jmprel[i].r_offset, jmprel[i].r_info, jmprel[i].r_addend) != 0) {
				ctx->num_mods--;
				bionic_elf_mod_tls_destroy(mod);
				munmap(mapped, span);
				free(file_buf);
				return NULL;
			}
		}
	}

	/* Rewrite `mrs xN, TPIDR_EL0` (0xD53BD040|Rd) -> `mrs xN, TPIDRRO_EL0` (0xD53BD060|Rd)
	 * in every executable PT_LOAD segment so stack canaries & TLSDESC survive XNU context switches. */
	for (uint16_t i = 0; i < eh->e_phnum; i++) {
		const Elf64_Phdr *ph = &phdrs[i];
		if (ph->p_type != PT_LOAD || (ph->p_flags & PF_X) == 0u) {
			continue;
		}
		uint32_t *ins = (uint32_t *)(base + ph->p_vaddr);
		size_t n_ins = (size_t)(ph->p_filesz / 4u);
		for (size_t k = 0; k < n_ins; k++) {
			if ((ins[k] & ~0x1fu) == 0xd53bd040u) {
				ins[k] = 0xd53bd060u | (ins[k] & 0x1fu);
				mod->tpidr_patched++;
			}
		}
	}

	/* Apply strict per-page 16 KiB permissions (union across touching PT_LOAD segments) */
	size_t n_pages = span / PAGE_SZ_16K;
	uint8_t *page_prot = calloc(n_pages, 1);
	if (page_prot != NULL) {
		for (uint16_t i = 0; i < eh->e_phnum; i++) {
			const Elf64_Phdr *ph = &phdrs[i];
			if (ph->p_type != PT_LOAD) {
				continue;
			}
			uint8_t prot = 0;
			if (ph->p_flags & PF_R) prot |= PROT_READ;
			if (ph->p_flags & PF_W) prot |= PROT_WRITE;
			if (ph->p_flags & PF_X) prot |= PROT_EXEC;
			size_t p0 = (size_t)(((ph->p_vaddr & ~PAGE_MASK_16K) - min_vaddr) / PAGE_SZ_16K);
			size_t p1 = (size_t)((((ph->p_vaddr + ph->p_memsz + PAGE_MASK_16K) & ~PAGE_MASK_16K) - min_vaddr) / PAGE_SZ_16K);
			if (p1 > n_pages) p1 = n_pages;
			for (size_t pg = p0; pg < p1; pg++) {
				page_prot[pg] |= prot;
			}
		}
		/* Apply RELRO read-only where a full 16 KiB page falls entirely within PT_GNU_RELRO */
		if (relro_ph != NULL && relro_ph->p_memsz > 0) {
			uint64_t r0 = (relro_ph->p_vaddr + PAGE_MASK_16K) & ~PAGE_MASK_16K;
			uint64_t r1 = (relro_ph->p_vaddr + relro_ph->p_memsz) & ~PAGE_MASK_16K;
			if (r1 > r0 && r0 >= min_vaddr) {
				size_t p0 = (size_t)((r0 - min_vaddr) / PAGE_SZ_16K);
				size_t p1 = (size_t)((r1 - min_vaddr) / PAGE_SZ_16K);
				if (p1 > n_pages) p1 = n_pages;
				for (size_t pg = p0; pg < p1; pg++) {
					if ((page_prot[pg] & PROT_EXEC) == 0) {
						page_prot[pg] = PROT_READ;
					}
				}
			}
		}
		size_t pg = 0;
		while (pg < n_pages) {
			uint8_t pr = page_prot[pg];
			size_t pg_end = pg + 1;
			while (pg_end < n_pages && page_prot[pg_end] == pr) {
				pg_end++;
			}
			if (pr != 0) {
				uint8_t *addr = mapped + pg * PAGE_SZ_16K;
				size_t len = (pg_end - pg) * PAGE_SZ_16K;
				if (mprotect(addr, len, pr) != 0) {
					fprintf(stderr, "[CAM3AD] mprotect(%p, %zu, %#x) failed in %s: %s\n",
					    (void *)addr, len, pr, mod->name, strerror(errno));
				}
#ifdef __APPLE__
				if (pr & PROT_EXEC) {
					sys_icache_invalidate(addr, len);
				}
#endif
			}
			pg = pg_end;
		}
		free(page_prot);
	}

	free(file_buf);

	if (ctx->verbose) {
		printf("[CAM3AD LOAD] %-30s base=%p span=%zuKB relocs=%u tpidr=%u tls=%zuB undef=%u inits=%zu\n",
		    mod->name, (void *)mod->base, mod->span_size / 1024u,
		    mod->reloc_count, mod->tpidr_patched, mod->tls_size,
		    mod->unresolved_count, mod->init_array_count);
		fflush(stdout);
	}

	/* Run DT_INIT and DT_INIT_ARRAY constructors */
	if (mod->init_fn != NULL) {
		typedef void (*init_fn_t)(void);
		((init_fn_t)mod->init_fn)();
	}
	for (size_t i = 0; i < mod->init_array_count; i++) {
		uintptr_t fn = (uintptr_t)mod->init_array[i];
		if (fn != 0 && fn != (uintptr_t)-1) {
			typedef void (*init_fn_t)(void);
			((init_fn_t)fn)();
		}
	}
	mod->inits_ran = true;
	return mod;
}

bionic_elf_module_t *
bionic_elf_load(bionic_elf_ctx_t *ctx, const char *path_or_soname)
{
	if (ctx == NULL || path_or_soname == NULL) {
		return NULL;
	}
	bionic_ctx_lock(ctx);
	bionic_elf_module_t *m = bionic_elf_load_locked(ctx, path_or_soname);
	bionic_ctx_unlock(ctx);
	return m;
}
