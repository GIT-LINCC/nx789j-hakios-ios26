// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Live silicon smoke test for AArch64 Bionic ELF64 loader on NX789J iOS 26.
 * Loads stock Android libc++.so + libopencv3a.so + com.qti.stats.{pdlib,awb,aec,aecxcore,af}.so,
 * executes all DT_INIT_ARRAY constructors, and invokes every stock Chi*Entry function natively!
 */
#include "bionic_elf.h"
#include "bionic_shims.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
	uint32_t size;
	uint32_t pad;
	uint64_t version; /* or reserved */
	void    *fn[6];
} chi_algo_entry_t;

typedef void (*chi_entry_fn_t)(void *out_tbl);

static void
dump_entry(const char *label, const bionic_elf_module_t *mod, const char *sym, uint32_t req_size)
{
	void *fn = bionic_elf_sym(mod, sym);
	if (fn == NULL) {
		printf("[ENTRY] %s: symbol %s NOT FOUND\n", label, sym);
		return;
	}
	chi_algo_entry_t tbl;
	memset(&tbl, 0, sizeof(tbl));
	tbl.size = req_size;
	((chi_entry_fn_t)fn)(&tbl);
	printf("[ENTRY OK] %s (%s) size=%u ver=%#llx fn=[", label, sym, tbl.size, (unsigned long long)tbl.version);
	int n = (req_size > 16u) ? (int)((req_size - 16u) / 8u) : 0;
	if (n > 6) n = 6;
	for (int i = 0; i < n; i++) {
		uintptr_t off = (tbl.fn[i] != NULL) ? ((uintptr_t)tbl.fn[i] - (uintptr_t)mod->base) : 0;
		printf("%s+%#lx", i ? ", " : "", (unsigned long)off);
	}
	printf("]\n");
	fflush(stdout);
}

int
main(int argc, char **argv)
{
	const char *dir = (argc > 1) ? argv[1] : "/private/var/tmp/cam3a";
	bionic_elf_ctx_t ctx;
	if (bionic_elf_ctx_init(&ctx, dir) != 0) {
		fprintf(stderr, "bionic_elf_ctx_init failed\n");
		return 1;
	}
	ctx.verbose = true;
	bionic_shims_set_camx_log(1);
	bionic_shims_register(&ctx);

	printf("=== [CAM3AD SMOKE] Loading stock Android AArch64 libs from %s ===\n", dir);
	fflush(stdout);

	bionic_elf_module_t *m_cpp = bionic_elf_load(&ctx, "libc++.so");
	if (m_cpp == NULL) { fprintf(stderr, "FAIL libc++.so\n"); return 2; }

	/* Optional: load com.qti.stats.common.so if present */
	char common_path[320];
	snprintf(common_path, sizeof(common_path), "%s/com.qti.stats.common.so", dir);
	FILE *fp = fopen(common_path, "rb");
	if (fp != NULL) {
		fclose(fp);
		(void)bionic_elf_load(&ctx, "com.qti.stats.common.so");
	}

	bionic_elf_module_t *m_cv  = bionic_elf_load(&ctx, "libopencv3a.so");
	bionic_elf_module_t *m_pd  = bionic_elf_load(&ctx, "com.qti.stats.pdlib.so");
	bionic_elf_module_t *m_awb = bionic_elf_load(&ctx, "com.qti.stats.awb.so");
	bionic_elf_module_t *m_ax  = bionic_elf_load(&ctx, "com.qti.stats.aecxcore.so");
	bionic_elf_module_t *m_aec = bionic_elf_load(&ctx, "com.qti.stats.aec.so");
	bionic_elf_module_t *m_af  = bionic_elf_load(&ctx, "com.qti.stats.af.so");

	if (!m_cv || !m_pd || !m_awb || !m_ax || !m_aec || !m_af) {
		fprintf(stderr, "FAIL loading one or more stock modules\n");
		return 3;
	}

	printf("\n=== Invoking stock Qualcomm Chi*Entry points on LIVE Oryon iOS 26 ===\n");
	fflush(stdout);
	dump_entry("PDLib", m_pd, "ChiPDLibraryEntry", 48);
	dump_entry("AWB",   m_awb, "ChiAWBAlgorithmEntry", 48);
	dump_entry("AEC",   m_aec, "ChiAECAlgorithmEntry", 48);
	dump_entry("AF",    m_af, "ChiAFAlgorithmEntry", 56);

	/* Also verify Create* symbols exist */
	printf("[SYMS] CreatePDLib=%p CreateAWBAlgorithm=%p CreateAecXCoreAlgo=%p CreateAECAlgorithm=%p CreateAFAlgorithm=%p\n",
	    bionic_elf_sym(m_pd, "CreatePDLib"),
	    bionic_elf_sym(m_awb, "CreateAWBAlgorithm"),
	    bionic_elf_sym(m_ax, "CreateAecXCoreAlgo"),
	    bionic_elf_sym(m_aec, "CreateAECAlgorithm"),
	    bionic_elf_sym(m_af, "CreateAFAlgorithm"));

	uint32_t total_undef = 0;
	for (int i = 0; i < ctx.num_mods; i++) {
		total_undef += ctx.mods[i].unresolved_count;
	}
	printf("CAM3AD_LIVE_SMOKE_PASS: mods=%d total_undef=%u\n", ctx.num_mods, total_undef);
	bionic_elf_ctx_destroy(&ctx);
	return 0;
}
