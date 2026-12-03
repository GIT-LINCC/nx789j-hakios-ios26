/*
 * AArch64 Android Bionic ELF64 dynamic loader for iOS 26 (arm64, 16 KiB pages).
 * Loads stock Qualcomm 3A / PDLib / libc++ / OpenCV3A shared objects natively on Oryon.
 */
#ifndef CAM3AD_BIONIC_ELF_H
#define CAM3AD_BIONIC_ELF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BIONIC_ELF_MAX_MODS      16
#define BIONIC_ELF_MAX_SHIMS     512
#define BIONIC_ELF_MAX_TRAPS     128

enum bionic_shim_tier {
	BIONIC_SHIM_CORE = 0,     /* libc / libm / pthread / Bionic / CamX-OS (highest priority) */
	BIONIC_SHIM_FALLBACK = 1, /* Fallback stubs used only if no loaded ELF defines the symbol */
};

typedef struct bionic_elf_module bionic_elf_module_t;
typedef struct bionic_elf_ctx bionic_elf_ctx_t;

struct bionic_elf_module {
	char      name[128];
	uint8_t  *base;          /* Mapped virtual base (base + p_vaddr = runtime address) */
	size_t    span_size;     /* Total mmap span size (16 KiB aligned) */
	uint64_t  min_vaddr;     /* Lowest page-aligned PT_LOAD vaddr */
	uint8_t  *tls_block;     /* Static PT_TLS storage (if p_memsz > 0) */
	size_t    tls_size;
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

#endif /* CAM3AD_BIONIC_ELF_H */
