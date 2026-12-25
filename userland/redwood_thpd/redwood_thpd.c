// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * redwood_thpd: Native arm64e iOS 26 daemon hosting stock Goodix GT9916 THP libraries
 * (libgdix_tsc.so, libgdix_tsa.so, libgdix_afeH018AM2900.so) via Bionic ELF loader,
 * talking directly to /dev/nx789j-thp (SM8750 SE4 20 MHz GSI/GPI DMA).
 *
 * Replaces stock Android odm_tsc directly via thp_set_touch_report_callback() ->
 * NXTHP_IOC_POST_TOUCH -> /dev/redwood-touch -> libredwood26.dylib.
 */
#if !defined(__APPLE__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "bionic_elf.h"
#include "bionic_shims.h"
#include "thp_bionic_shims.h"
#include "nx789j_thp.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif
#include <unistd.h>

/* Exact 0x324-byte init config struct verified from odm_tsc disassembly (0x5394..0x541c) */
struct stock_thp_init_cfg {
	char     project_id[10];   /* +0x000: "H018AM2900" (10 bytes, no NUL required) */
	char     lib_path[261];    /* +0x00a: library directory with trailing '/' */
	char     log_path[261];    /* +0x10f: log directory with trailing '/' */
	char     fw_path[261];     /* +0x214: firmware/config directory with trailing '/' */
	uint8_t  flag_319;         /* +0x319: 1 */
	uint8_t  pad_31a[2];
	uint32_t log_level;        /* +0x31c: 3 (info) */
	uint16_t val_320;          /* +0x320: 0x100 */
	uint8_t  flag_322;         /* +0x322: 0 */
	uint8_t  pad_323;
} __attribute__((packed));

_Static_assert(offsetof(struct stock_thp_init_cfg, lib_path)  == 0x00au, "lib_path offset");
_Static_assert(offsetof(struct stock_thp_init_cfg, log_path)  == 0x10fu, "log_path offset");
_Static_assert(offsetof(struct stock_thp_init_cfg, fw_path)   == 0x214u, "fw_path offset");
_Static_assert(offsetof(struct stock_thp_init_cfg, flag_319)  == 0x319u, "flag_319 offset");
_Static_assert(offsetof(struct stock_thp_init_cfg, log_level) == 0x31cu, "log_level offset");
_Static_assert(offsetof(struct stock_thp_init_cfg, val_320)   == 0x320u, "val_320 offset");
_Static_assert(offsetof(struct stock_thp_init_cfg, flag_322)  == 0x322u, "flag_322 offset");

typedef int (*thp_touch_cb_t)(const uint8_t *report_472b);
typedef int (*thp_init_fn)(const struct stock_thp_init_cfg *cfg);
typedef int (*thp_set_cb_fn)(thp_touch_cb_t cb);
typedef int (*thp_start_fn)(void);
typedef int (*thp_exit_fn)(void);

static volatile sig_atomic_t g_stop_requested = 0;
static uint64_t g_cb_count = 0ULL;
static bool g_verbose = false;

static void
on_signal(int sig)
{
	(void)sig;
	g_stop_requested = 1;
	int fd = thp_shims_get_dev_fd();
	if (fd >= 0) {
		(void)close(fd);
	}
	_exit(0);
}

static int
on_stock_touch_report(const uint8_t *report_472b)
{
	int fd = thp_shims_get_dev_fd();
	if (fd < 0) {
		return -1;
	}
	struct nxthp_touch_batch batch;
	thp_shims_parse_report_472b(report_472b, &batch);
	int rc = ioctl(fd, NXTHP_IOC_POST_TOUCH, &batch);
	g_cb_count++;
	if (g_verbose && (g_cb_count <= 8ULL || (g_cb_count % 500ULL) == 0ULL)) {
		fprintf(stderr, "[redwood_thpd] report #%llu: count=%u all_up=%u rc=%d\n",
		    (unsigned long long)g_cb_count, batch.count, batch.all_up, rc);
	}
	return rc;
}

static void
ensure_dir(const char *path)
{
	struct stat st;
	if (stat(path, &st) != 0) {
		(void)mkdir(path, 0755);
	}
}

static bool
file_exists(const char *path)
{
	struct stat st;
	return stat(path, &st) == 0;
}

static bool
panel_is_sleeping(void)
{
#ifdef __APPLE__
	char buf[192];
	size_t len = sizeof(buf) - 1u;
	if (sysctlbyname("hw.nx789j_touch_power", buf, &len, NULL, 0) == 0 && len > 0u) {
		buf[len] = '\0';
		return strstr(buf, "sleeping=1") != NULL;
	}
#endif
	return false;
}

static void
wait_for_panel_awake(void)
{
	bool logged = false;
	while (!g_stop_requested && panel_is_sleeping()) {
		if (!logged) {
			fprintf(stderr, "[redwood_thpd] panel sleeping (avdd_off); waiting for wake before THP init\n");
			fflush(stderr);
			logged = true;
		}
		usleep(200000);
	}
}

static int
run_selftest(const char *base_dir)
{
	bionic_elf_ctx_t ctx;
	if (bionic_elf_ctx_init(&ctx, base_dir) != 0) {
		fprintf(stderr, "[redwood_thpd] selftest: bionic_elf_ctx_init failed\n");
		return 1;
	}
	ctx.verbose = g_verbose;
	if (bionic_shims_register(&ctx) != 0 ||
	    thp_shims_register(&ctx, base_dir, g_verbose) != 0) {
		fprintf(stderr, "[redwood_thpd] selftest: shim registration failed\n");
		bionic_elf_ctx_destroy(&ctx);
		return 2;
	}

	static const char *const k_libs[3] = {
		"libgdix_tsc.so",
		"libgdix_tsa.so",
		"libgdix_afeH018AM2900.so",
	};
	uint32_t total_undef = 0u;
	bionic_elf_module_t *tsc_mod = NULL;
	for (int i = 0; i < 3; i++) {
		char full[512];
		snprintf(full, sizeof(full), "%s/%s", base_dir, k_libs[i]);
		bionic_elf_module_t *m = bionic_elf_load(&ctx, full);
		if (m == NULL) {
			fprintf(stderr, "[redwood_thpd] selftest: failed to load %s\n", full);
			bionic_elf_ctx_destroy(&ctx);
			return 3 + i;
		}
		fprintf(stdout, "SELFTEST_MOD: %s relocs=%u tpidr=%u undef=%u\n",
		    k_libs[i], m->reloc_count, m->tpidr_patched, m->unresolved_count);
		total_undef += m->unresolved_count;
		if (i == 0) {
			tsc_mod = m;
		}
	}
	void *p_init  = bionic_elf_sym(tsc_mod, "thp_init");
	void *p_cb    = bionic_elf_sym(tsc_mod, "thp_set_touch_report_callback");
	void *p_start = bionic_elf_sym(tsc_mod, "thp_start");
	void *p_exit  = bionic_elf_sym(tsc_mod, "thp_exit");
	fprintf(stdout, "SELFTEST_SYMS: init=%p cb=%p start=%p exit=%p traps=%d total_undef=%u\n",
	    p_init, p_cb, p_start, p_exit, ctx.num_traps, total_undef);
	if (ctx.num_traps > 0) {
		for (int i = 0; i < ctx.num_traps; i++) {
			fprintf(stderr, "  UNRESOLVED_TRAP[%d]: %s\n", i,
			    ctx.trap_names[i] ? ctx.trap_names[i] : "<null>");
		}
	}
	bool ok = (p_init != NULL && p_cb != NULL && p_start != NULL && p_exit != NULL && total_undef == 0u);
	bionic_elf_ctx_destroy(&ctx);
	if (!ok) {
		return 10;
	}
	fprintf(stdout, "REDWOOD_THPD_SELFTEST_PASS\n");
	return 0;
}

int
main(int argc, char **argv)
{
	const char *base_dir = "/private/var/hakios/thp";
	bool selftest = false;
	uint32_t log_level = 1u;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--base-dir") == 0 && i + 1 < argc) {
			base_dir = argv[++i];
		} else if (strcmp(argv[i], "--selftest") == 0) {
			selftest = true;
		} else if (strcmp(argv[i], "--verbose") == 0) {
			g_verbose = true;
			log_level = 3u;
		} else if (strcmp(argv[i], "--log-level") == 0 && i + 1 < argc) {
			log_level = (uint32_t)strtoul(argv[++i], NULL, 10);
		}
	}

	if (selftest) {
		return run_selftest(base_dir);
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGPIPE, SIG_IGN);

	/* Check stock MR1 binaries exist; if not staged yet, exit 0 cleanly so kernel legacy GSI mode stays active */
	char tsc_path[512], tsa_path[512], afe_path[512], cfg_path[512], log_dir[512], fw_dir[512];
	snprintf(tsc_path, sizeof(tsc_path), "%s/libgdix_tsc.so", base_dir);
	snprintf(tsa_path, sizeof(tsa_path), "%s/libgdix_tsa.so", base_dir);
	snprintf(afe_path, sizeof(afe_path), "%s/libgdix_afeH018AM2900.so", base_dir);
	snprintf(fw_dir, sizeof(fw_dir), "%s/fw", base_dir);
	snprintf(cfg_path, sizeof(cfg_path), "%s/thp_cfg_9916.bin", fw_dir);
	snprintf(log_dir, sizeof(log_dir), "%s/tp_logs", base_dir);

	if (!file_exists(tsc_path) || !file_exists(tsa_path) || !file_exists(afe_path)) {
		fprintf(stderr, "[redwood_thpd] stock Goodix THP libs not staged in %s; leaving kernel GSI coordinate mode active\n",
		    base_dir);
		return 0;
	}
	if (!file_exists(cfg_path)) {
		fprintf(stderr, "[redwood_thpd] warning: %s missing; TSA may use fallback defaults\n", cfg_path);
	}
	ensure_dir(fw_dir);
	ensure_dir(log_dir);

	/* Wait up to 15 s for /dev/nx789j-thp to appear during early boot */
	bool dev_ready = false;
	for (int i = 0; i < 150; i++) {
		if (file_exists(NX789J_THP_DEVICE)) {
			dev_ready = true;
			break;
		}
		usleep(100000);
	}
	if (!dev_ready) {
		fprintf(stderr, "[redwood_thpd] %s not available after 15 s; exiting cleanly\n", NX789J_THP_DEVICE);
		return 0;
	}
	wait_for_panel_awake();

#ifdef __APPLE__
	(void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
	/* Keep ALOG completely silent in production (zero 240 Hz DebugInfoPrintA disk writes) */
	bionic_shims_set_camx_log(g_verbose ? 2 : 0);

	bionic_elf_ctx_t ctx;
	if (bionic_elf_ctx_init(&ctx, base_dir) != 0) {
		fprintf(stderr, "[redwood_thpd] bionic_elf_ctx_init failed\n");
		return 1;
	}
	ctx.verbose = g_verbose;
	if (bionic_shims_register(&ctx) != 0 ||
	    thp_shims_register(&ctx, base_dir, g_verbose) != 0) {
		fprintf(stderr, "[redwood_thpd] shim register failed\n");
		bionic_elf_ctx_destroy(&ctx);
		return 2;
	}

	fprintf(stderr, "[redwood_thpd] loading %s\n", tsc_path);
	bionic_elf_module_t *tsc_mod = bionic_elf_load(&ctx, tsc_path);
	if (tsc_mod == NULL) {
		fprintf(stderr, "[redwood_thpd] failed to load %s\n", tsc_path);
		bionic_elf_ctx_destroy(&ctx);
		return 3;
	}
	fprintf(stderr, "[redwood_thpd] loaded libgdix_tsc.so (relocs=%u tpidr=%u undef=%u)\n",
	    tsc_mod->reloc_count, tsc_mod->tpidr_patched, tsc_mod->unresolved_count);

	thp_init_fn   fn_init  = (thp_init_fn)bionic_elf_sym(tsc_mod, "thp_init");
	thp_set_cb_fn fn_setcb = (thp_set_cb_fn)bionic_elf_sym(tsc_mod, "thp_set_touch_report_callback");
	thp_start_fn  fn_start = (thp_start_fn)bionic_elf_sym(tsc_mod, "thp_start");
	thp_exit_fn   fn_exit  = (thp_exit_fn)bionic_elf_sym(tsc_mod, "thp_exit");
	if (fn_init == NULL || fn_setcb == NULL || fn_start == NULL || fn_exit == NULL) {
		fprintf(stderr, "[redwood_thpd] missing libgdix_tsc.so entrypoints\n");
		bionic_elf_ctx_destroy(&ctx);
		return 4;
	}

	struct stock_thp_init_cfg cfg;
	memset(&cfg, 0, sizeof(cfg));
	memcpy(cfg.project_id, "H018AM2900", 10u);
	snprintf(cfg.lib_path, sizeof(cfg.lib_path), "%s/", base_dir);
	snprintf(cfg.log_path, sizeof(cfg.log_path), "%s/tp_logs/", base_dir);
	snprintf(cfg.fw_path,  sizeof(cfg.fw_path),  "%s/fw/", base_dir);
	cfg.flag_319 = 1u;
	cfg.log_level = log_level;
	cfg.val_320 = 0x100u;
	cfg.flag_322 = 0u;

	int rc = fn_init(&cfg);
	if (rc != 0) {
		fprintf(stderr, "[redwood_thpd] thp_init failed: %d\n", rc);
		bionic_elf_ctx_destroy(&ctx);
		return 5;
	}
	(void)fn_setcb(on_stock_touch_report);
	fprintf(stderr, "[redwood_thpd] thp_init OK; starting stock Goodix THP loop (project=H018AM2900)\n");
	fflush(stderr);

	/* Blocks inside libgdix_tsc.so tsc_work_thread() while processing 20 MHz GSI THP frames */
	rc = fn_start();
	fprintf(stderr, "[redwood_thpd] thp_start returned %d (reports=%llu)\n",
	    rc, (unsigned long long)g_cb_count);
	(void)fn_exit();
	bionic_elf_ctx_destroy(&ctx);
	return rc == 0 ? 0 : 6;
}
