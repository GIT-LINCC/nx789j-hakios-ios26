// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * AArch64 Android Bionic ELF64 dynamic loader for iOS 26 (arm64, 16 KiB pages).
 * Loads stock Qualcomm 3A / PDLib / libc++ / OpenCV3A shared objects natively on Oryon.
 */
#ifndef CAM3AD_BIONIC_ELF_H
#define CAM3AD_BIONIC_ELF_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BIONIC_ELF_MAX_MODS      64
#define BIONIC_ELF_MAX_SHIMS     1536
#define BIONIC_ELF_MAX_TRAPS     256

enum bionic_shim_tier {
	BIONIC_SHIM_CORE = 0,     /* libc / libm / pthread / Bionic / CamX-OS (highest priority) */
	BIONIC_SHIM_FALLBACK = 1, /* Fallback stubs used only if no loaded ELF defines the symbol */
};

typedef struct bionic_elf_module bionic_elf_module_t;
typedef struct bionic_elf_ctx bionic_elf_ctx_t;

struct bionic_tlsdesc_node;

struct bionic_elf_module {
	char      name[128];
	uint8_t  *base;          /* Mapped virtual base (base + p_vaddr = runtime address) */
	size_t    span_size;     /* Total mmap span size (16 KiB aligned) */
	uint64_t  min_vaddr;     /* Lowest page-aligned PT_LOAD vaddr */
	uint8_t  *tls_block;     /* Loader-thread PT_TLS block (legacy convenience / main thread) */
	uint8_t  *tls_init_image;/* Immutable PT_TLS p_filesz template copied for every thread */
	size_t    tls_filesz;
	size_t    tls_size;      /* Per-thread PT_TLS allocation size (>= 64, 16-byte aligned) */
	size_t    tls_align;     /* PT_TLS p_align (>= 16) */
	pthread_key_t tls_key;   /* Per-thread independent PT_TLS block key (destructor = free) */
	bool      tls_key_ready;
	struct bionic_tlsdesc_node *tlsdesc_head; /* Stable GOT TLSDESC argument descriptors */
	uint32_t  tlsdesc_count;
	const void *symtab;
	const char *strtab;
	size_t    strtab_size;
	const uint32_t *gnu_hash;
	const uint32_t *sysv_hash;
	uint32_t  num_syms;
	uint32_t  tpidr_patched;
	uint32_t  reloc_count;
	uint32_t  unresolved_count;
	void     *init_fn;
	void    **init_array;
	size_t    init_array_count;
	void    **fini_array;
	size_t    fini_array_count;
	bool      inits_ran;
};

struct bionic_shim_entry {
	const char *name;
	void       *addr;
	int         tier;
};

struct bionic_elf_ctx {
	bionic_elf_module_t       mods[BIONIC_ELF_MAX_MODS];
	int                       num_mods;
	struct bionic_shim_entry  shims[BIONIC_ELF_MAX_SHIMS];
	int                       num_shims;
	char                      search_dir[256];
	uint8_t                  *trap_page;       /* 16 KiB RX page of diagnostic trampolines */
	const char               *trap_names[BIONIC_ELF_MAX_TRAPS];
	int                       num_traps;
	pthread_mutex_t           lock;            /* Recursive loader/shim registry lock */
	bool                      lock_ready;
	bool                      verbose;
	bool                      strict_undef;
};

int  bionic_elf_ctx_init(bionic_elf_ctx_t *ctx, const char *search_dir);
void bionic_elf_ctx_destroy(bionic_elf_ctx_t *ctx);

int  bionic_elf_add_shim(bionic_elf_ctx_t *ctx, const char *name, void *addr, int tier);
void *bionic_elf_lookup_global(bionic_elf_ctx_t *ctx, const char *name, const bionic_elf_module_t *skip_mod);

bionic_elf_module_t *bionic_elf_load(bionic_elf_ctx_t *ctx, const char *path_or_soname);
bionic_elf_module_t *bionic_elf_find_mod(bionic_elf_ctx_t *ctx, const char *soname);
void *bionic_elf_sym(const bionic_elf_module_t *mod, const char *name);

/* Per-thread PT_TLS lifecycle helpers (also used by ARM64 TLSDESC resolver & host tests) */
int   bionic_elf_mod_tls_init(bionic_elf_module_t *mod, const void *init_image,
          size_t filesz, size_t memsz, size_t align);
void  bionic_elf_mod_tls_destroy(bionic_elf_module_t *mod);
void *bionic_elf_tls_get_addr(bionic_elf_module_t *mod, size_t offset);

#endif /* CAM3AD_BIONIC_ELF_H */
