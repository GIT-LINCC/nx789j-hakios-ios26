#!/usr/bin/env python3
"""Host ASan+LSan+UBSan regression & M0 Stock ELF symbol-closure suite for
bionic_elf.{h,c} and bionic_shims.{h,c}:
  - Capacity upgrades (MAX_MODS=64, MAX_SHIMS=1536, MAX_TRAPS=256)
  - Per-thread PT_TLS isolation across 8 concurrent threads + LSan leak-free teardown
  - NX789J read-only vendor property table (property_get / __system_property_get / bool / int32)
  - CamX::Hashmap::Remove(void*) ABI parity (0 on remove, 6 on absent/NULL)
  - dlopen / dlsym(NULL / RTLD_NEXT / invalid handle) / dlclose / dlerror hardening
  - CamX::HwInterface::{GetInstance, GetTitanVersion, GetHwVersion} CFI-safe singleton
  - 4-byte Bionic pthread_once concurrency + adjacent-word overrun guard
  - ChiImageFormatUtils::GetFormatAlignment packed 64-bit return value
  - cam3ad Jetsam plist & memorystatus_control limit parity (384/512 MiB)
  - Real ARM64 Stock ELF 21-library M0 symbol closure check (0 unresolved)
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

TEST_C = r'''
#if !defined(__APPLE__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cam3ad/bionic_elf.h"
#include "cam3ad/bionic_shims.h"
#include "cam3ad/cam3ad_csl_shim.h"
#include "cam3ad/cam3ad_swreg.h"

/* ---- 1. Capacity & shim table scalability (past legacy 768 limit) ---- */
static void
dummy_shim_fn(void)
{
}

static void
test_capacity_and_registry(const char *dump_path)
{
	assert(BIONIC_ELF_MAX_MODS == 64);
	assert(BIONIC_ELF_MAX_SHIMS == 1536);
	assert(BIONIC_ELF_MAX_TRAPS == 256);

	bionic_elf_ctx_t ctx;
	assert(bionic_elf_ctx_init(&ctx, "/nonexistent") == 0);
	assert(bionic_shims_register(&ctx) == 0);

	cam3ad_csl_shim_ctx_t *csl = cam3ad_csl_shim_create();
	assert(csl != NULL);
	cam3ad_csl_shim_set_active(csl);
	assert(cam3ad_csl_shim_register(&ctx) > 0);
	assert(cam3ad_swreg_register_shims(&ctx) > 0);

	int real_shim_count = ctx.num_shims;
	assert(real_shim_count > 100 && real_shim_count < BIONIC_ELF_MAX_SHIMS);

	if (dump_path != NULL && dump_path[0] != '\0') {
		FILE *fp = fopen(dump_path, "wb");
		assert(fp != NULL);
		for (int i = 0; i < ctx.num_shims; i++) {
			fprintf(fp, "%s\n", ctx.shims[i].name);
		}
		fclose(fp);
	}

	/* Verify deduplication does not inflate num_shims */
	int before = ctx.num_shims;
	assert(bionic_elf_add_shim(&ctx, "property_get", (void *)bionic_shim_property_get, BIONIC_SHIM_CORE) == 0);
	assert(ctx.num_shims == before);

	/* Push past old 768 cap to verify 1536 capacity works cleanly */
	static char synth_names[850][32];
	for (int i = 0; i < 850; i++) {
		snprintf(synth_names[i], sizeof(synth_names[i]), "__m0_synth_sym_%04d", i);
		assert(bionic_elf_add_shim(&ctx, synth_names[i], (void *)dummy_shim_fn, BIONIC_SHIM_FALLBACK) == 0);
	}
	assert(ctx.num_shims == before + 850);
	assert(ctx.num_shims > 768 && ctx.num_shims < BIONIC_ELF_MAX_SHIMS);
	assert(bionic_elf_lookup_global(&ctx, synth_names[0], NULL) == (void *)dummy_shim_fn);
	assert(bionic_elf_lookup_global(&ctx, synth_names[849], NULL) == (void *)dummy_shim_fn);

	cam3ad_csl_shim_set_active(NULL);
	cam3ad_csl_shim_destroy(csl);
	bionic_elf_ctx_destroy(&ctx);
	printf("  [PASS] capacity & shim registry (real=%d, max=%d, +850 synth ok)\n",
	    real_shim_count, BIONIC_ELF_MAX_SHIMS);
}

/* ---- 2. Multi-threaded PT_TLS per-thread isolation (8 workers + main) ---- */
#define TLS_WORKERS 8

struct tls_barrier {
	pthread_mutex_t mu;
	pthread_cond_t  cv;
	int             arrived;
	int             target;
	int             gen;
};

static void
tls_barrier_init(struct tls_barrier *b, int target)
{
	pthread_mutex_init(&b->mu, NULL);
	pthread_cond_init(&b->cv, NULL);
	b->arrived = 0;
	b->target = target;
	b->gen = 0;
}

static void
tls_barrier_wait(struct tls_barrier *b)
{
	pthread_mutex_lock(&b->mu);
	int my_gen = b->gen;
	if (++b->arrived == b->target) {
		b->arrived = 0;
		b->gen++;
		pthread_cond_broadcast(&b->cv);
	} else {
		while (b->gen == my_gen) {
			pthread_cond_wait(&b->cv, &b->mu);
		}
	}
	pthread_mutex_unlock(&b->mu);
}

static void
tls_barrier_destroy(struct tls_barrier *b)
{
	pthread_cond_destroy(&b->cv);
	pthread_mutex_destroy(&b->mu);
}

struct tls_worker_arg {
	bionic_elf_module_t *mod;
	struct tls_barrier  *bar;
	const uint8_t       *tmpl;
	size_t               filesz;
	int                  tid;
	void                *obs_base;
};

static void *
tls_worker_main(void *arg)
{
	struct tls_worker_arg *wa = (struct tls_worker_arg *)arg;
	uint8_t *base = (uint8_t *)bionic_elf_tls_get_addr(wa->mod, 0u);
	assert(base != NULL);
	assert(((uintptr_t)base & 31u) == 0u);
	assert(memcmp(base, wa->tmpl, wa->filesz) == 0);
	for (size_t i = wa->filesz; i < 128u; i++) {
		assert(base[i] == 0u);
	}
	/* Repeated lookup returns identical per-thread address + offset math */
	assert(bionic_elf_tls_get_addr(wa->mod, 32u) == base + 32u);
	wa->obs_base = base;

	/* Mutate both initialized and BSS regions with thread-unique pattern */
	uint32_t tag = 0xA5000000u | (uint32_t)(wa->tid + 1);
	memcpy(base + 8u, &tag, sizeof(tag));
	memset(base + 64u, (int)(0x30 + wa->tid), 48u);

	tls_barrier_wait(wa->bar);

	/* After all 8 workers wrote concurrently, verify zero cross-thread clobbering */
	uint32_t check_tag = 0u;
	memcpy(&check_tag, base + 8u, sizeof(check_tag));
	assert(check_tag == tag);
	for (size_t i = 0; i < 48u; i++) {
		assert(base[64u + i] == (uint8_t)(0x30 + wa->tid));
	}
	return NULL;
}

static void
test_multithread_pt_tls(void)
{
	bionic_elf_module_t mod;
	memset(&mod, 0, sizeof(mod));
	snprintf(mod.name, sizeof(mod.name), "tls_test_mod.so");

	uint8_t tmpl[32];
	for (size_t i = 0; i < sizeof(tmpl); i++) {
		tmpl[i] = (uint8_t)(0x5Au ^ (i * 13u + 7u));
	}
	assert(bionic_elf_mod_tls_init(&mod, tmpl, sizeof(tmpl), 128u, 32u) == 0);

	/* Main thread block must match init image and be 32-byte aligned */
	uint8_t *main_base = (uint8_t *)bionic_elf_tls_get_addr(&mod, 0u);
	assert(main_base != NULL);
	assert(((uintptr_t)main_base & 31u) == 0u);
	assert(memcmp(main_base, tmpl, sizeof(tmpl)) == 0);
	main_base[64] = 0xEEu;

	struct tls_barrier bar;
	tls_barrier_init(&bar, TLS_WORKERS);

	pthread_t th[TLS_WORKERS];
	struct tls_worker_arg args[TLS_WORKERS];
	for (int i = 0; i < TLS_WORKERS; i++) {
		args[i].mod = &mod;
		args[i].bar = &bar;
		args[i].tmpl = tmpl;
		args[i].filesz = sizeof(tmpl);
		args[i].tid = i;
		args[i].obs_base = NULL;
		assert(pthread_create(&th[i], NULL, tls_worker_main, &args[i]) == 0);
	}
	for (int i = 0; i < TLS_WORKERS; i++) {
		assert(pthread_join(th[i], NULL) == 0);
	}

	/* Verify main + 8 workers all received 9 pairwise-distinct TLS blocks */
	void *seen[TLS_WORKERS + 1];
	seen[0] = main_base;
	for (int i = 0; i < TLS_WORKERS; i++) {
		seen[i + 1] = args[i].obs_base;
	}
	for (int i = 0; i < TLS_WORKERS + 1; i++) {
		assert(seen[i] != NULL);
		for (int j = i + 1; j < TLS_WORKERS + 1; j++) {
			assert(seen[i] != seen[j]);
		}
	}
	assert(main_base[64] == 0xEEu);

	tls_barrier_destroy(&bar);
	bionic_elf_mod_tls_destroy(&mod);
	printf("  [PASS] multi-threaded PT_TLS isolation (8 workers + main = 9 distinct blocks, 0 leaks)\n");
}

/* ---- 3. RedMagic 10 Pro (NX789J) property table ---- */
static void
test_nx789j_properties(void)
{
	char buf[96];

	assert(bionic_shim_property_get("ro.product.device", buf, "bad") == 6);
	assert(strcmp(buf, "NX789J") == 0);

	assert(bionic_shim_system_property_get("ro.board.platform", buf) == 3);
	assert(strcmp(buf, "sun") == 0);

	assert(bionic_shim_property_get_int32("ro.build.version.sdk", -1) == 35);
	assert(bionic_shim_property_get_bool("persist.vendor.camera.HAL3.enabled", 0) == 1);
	assert(bionic_shim_property_get("ro.vendor.qti.camera.target", buf, "") == 3);
	assert(strcmp(buf, "sun") == 0);

	/* Unknown key falls back cleanly to default value */
	assert(bionic_shim_property_get("vendor.nonexistent.key", buf, "def42") == 5);
	assert(strcmp(buf, "def42") == 0);
	assert(bionic_shim_system_property_get("vendor.nonexistent.key", buf) == 0);
	assert(buf[0] == '\0');
	assert(bionic_shim_property_get_int32("vendor.nonexistent.int", 77) == 77);
	assert(bionic_shim_property_get_bool("vendor.nonexistent.bool", 1) == 1);

	/* Truncation safety: default > 91 bytes must cap at 91 + NUL */
	char long_def[128];
	memset(long_def, 'X', 120);
	long_def[120] = '\0';
	int rlen = bionic_shim_property_get("vendor.unknown.long", buf, long_def);
	assert(rlen == 91);
	assert(buf[91] == '\0');

	printf("  [PASS] NX789J property_get / __system_property_get / bool / int32 / truncation\n");
}

/* ---- 4. CamX::Hashmap::Remove(void*) ABI parity ---- */
static void
test_camx_hashmap_remove(void)
{
	/* Mode A: pointer-key (key_size == 0) */
	struct bionic_camx_hashmap_params p0 = {
		.capacity = 8u, .load_factor = 0.75f, .key_size = 0u, .value_size = sizeof(uint64_t),
	};
	void *hm0 = bionic_shim_hashmap_create(&p0);
	assert(hm0 != NULL);
	uint64_t vals[4] = { 101ULL, 202ULL, 303ULL, 404ULL };
	for (int i = 0; i < 4; i++) {
		assert(bionic_shim_hashmap_put(hm0, (void *)(uintptr_t)(0x1000u + (uintptr_t)i), &vals[i]) == 0);
	}
	uint64_t out = 0ULL;
	assert(bionic_shim_hashmap_get(hm0, (void *)(uintptr_t)0x1001u, &out) == 0 && out == 202ULL);
	/* Remove middle & head & tail */
	assert(bionic_shim_hashmap_remove(hm0, (void *)(uintptr_t)0x1001u) == 0);
	/* Absent key MUST return 6 (CamxResultENoSuch, libcamxcommonutils.so @0x31bbc parity);
	 * NULL arg MUST return 4 (CamxResultEInvalidArg). */
	assert(bionic_shim_hashmap_get(hm0, (void *)(uintptr_t)0x1001u, &out) == 6);
	assert(bionic_shim_hashmap_get(NULL, (void *)(uintptr_t)0x1001u, &out) == 4);
	assert(bionic_shim_hashmap_get(hm0, (void *)(uintptr_t)0x1001u, NULL) == 4);
	/* Removing absent key or NULL must return exact 6 (libcamxcommonutils.so parity) */
	assert(bionic_shim_hashmap_remove(hm0, (void *)(uintptr_t)0x1001u) == 6);
	assert(bionic_shim_hashmap_remove(hm0, NULL) == 6);
	assert(bionic_shim_hashmap_remove(hm0, (void *)(uintptr_t)0x1000u) == 0);
	assert(bionic_shim_hashmap_remove(hm0, (void *)(uintptr_t)0x1003u) == 0);
	assert(bionic_shim_hashmap_get(hm0, (void *)(uintptr_t)0x1002u, &out) == 0 && out == 303ULL);
	bionic_shim_hashmap_clear(hm0);
	assert(bionic_shim_hashmap_get(hm0, (void *)(uintptr_t)0x1002u, &out) == 6);
	bionic_shim_hashmap_destroy(hm0);

	/* Mode B: 16-byte value-copy key (key_size == 16) */
	struct bionic_camx_hashmap_params p1 = {
		.capacity = 4u, .load_factor = 0.75f, .key_size = 16u, .value_size = sizeof(uint32_t),
	};
	void *hm1 = bionic_shim_hashmap_create(&p1);
	assert(hm1 != NULL);
	char kA[16] = "key-alpha-00001";
	char kB[16] = "key-bravo-00002";
	uint32_t vA = 0x11223344u, vB = 0x55667788u, vOut = 0u;
	assert(bionic_shim_hashmap_put(hm1, kA, &vA) == 0);
	assert(bionic_shim_hashmap_put(hm1, kB, &vB) == 0);
	assert(bionic_shim_hashmap_remove(hm1, kA) == 0);
	assert(bionic_shim_hashmap_remove(hm1, kA) == 6);
	assert(bionic_shim_hashmap_get(hm1, kB, &vOut) == 0 && vOut == 0x55667788u);
	bionic_shim_hashmap_destroy(hm1);

	printf("  [PASS] CamX::Hashmap::Remove(void*) pointer/value modes (0=removed, 6=absent/NULL)\n");
}

/* ---- 5. Hardened dlsym / dlclose / dlerror ---- */
static void
test_dl_hardening(void)
{
	bionic_elf_ctx_t ctx;
	assert(bionic_elf_ctx_init(&ctx, "/nonexistent") == 0);
	assert(bionic_shims_register(&ctx) == 0);

	/* RTLD_DEFAULT (NULL), RTLD_NEXT (-1), Darwin RTLD_DEFAULT (-2) all resolve shims safely */
	assert(bionic_shim_dlsym(NULL, "property_get") == (void *)bionic_shim_property_get);
	assert(bionic_shim_dlsym((void *)(intptr_t)-1, "property_get") == (void *)bionic_shim_property_get);
	assert(bionic_shim_dlsym((void *)(intptr_t)-2, "property_get") == (void *)bionic_shim_property_get);
	assert(bionic_shim_dlerror() == NULL);

	/* Invalid / stale handle MUST NOT dereference or crash; sets dlerror once */
	assert(bionic_shim_dlsym((void *)(uintptr_t)0xdeadbeefULL, "property_get") == NULL);
	const char *err1 = bionic_shim_dlerror();
	assert(err1 != NULL && err1[0] != '\0');
	assert(bionic_shim_dlerror() == NULL);

	assert(bionic_shim_dlclose(NULL) == -1);
	assert(bionic_shim_dlerror() != NULL);
	assert(bionic_shim_dlclose((void *)(uintptr_t)0xdeadbeefULL) == -1);
	assert(bionic_shim_dlerror() != NULL);

	bionic_elf_ctx_destroy(&ctx);
	printf("  [PASS] dlopen/dlsym(NULL/RTLD_NEXT/invalid)/dlclose/dlerror hardening\n");
}

/* ---- 6. CamX::HwInterface singleton & CFI vtable safety ---- */
static void
test_hw_interface_singleton(void)
{
	void *inst = bionic_shim_hw_iface_get_instance();
	assert(inst != NULL);
	/* com.qti.camx.chiiqutils.so @ 0xaed4 executes `ldr x1, [x0]` immediately */
	void *vptr = *(void **)inst;
	assert(vptr != NULL);
	assert(bionic_shim_hw_iface_get_titan_version(inst) == 0x00090800u);
	assert(bionic_shim_hw_iface_get_hw_version(inst) == 0x00980100u);
	printf("  [PASS] CamX::HwInterface singleton (vptr=%p, titan=0x00090800, hw=0x00980100)\n", vptr);
}

/* ---- 7. 4-byte Bionic pthread_once concurrency & overrun guard ---- */
struct once_guarded {
	uint32_t lo;
	int32_t  once;
	uint32_t hi;
};

static struct once_guarded g_once_box;
static _Atomic int g_once_runs = 0;

static void
once_init_cb(void)
{
	atomic_fetch_add(&g_once_runs, 1);
}

static void *
once_worker(void *arg)
{
	struct tls_barrier *bar = (struct tls_barrier *)arg;
	tls_barrier_wait(bar);
	for (int i = 0; i < 16; i++) {
		assert(bionic_shim_pthread_once(&g_once_box.once, once_init_cb) == 0);
	}
	return NULL;
}

static void
test_pthread_once_4byte_safety(void)
{
	g_once_box.lo = 0xDEADBEEFu;
	g_once_box.once = 0;
	g_once_box.hi = 0xCAFEBABEu;
	atomic_store(&g_once_runs, 0);

	struct tls_barrier bar;
	tls_barrier_init(&bar, 8);
	pthread_t th[8];
	for (int i = 0; i < 8; i++) {
		assert(pthread_create(&th[i], NULL, once_worker, &bar) == 0);
	}
	for (int i = 0; i < 8; i++) {
		assert(pthread_join(th[i], NULL) == 0);
	}
	tls_barrier_destroy(&bar);

	assert(atomic_load(&g_once_runs) == 1);
	assert(g_once_box.once == 2);
	assert(g_once_box.lo == 0xDEADBEEFu);
	assert(g_once_box.hi == 0xCAFEBABEu);
	printf("  [PASS] 4-byte Bionic pthread_once (8 threads, runs=1, zero adjacent overrun)\n");
}

/* ---- 8. ChiImageFormatUtils::GetFormatAlignment packed 64-bit ABI ---- */
static void
test_chi_image_format_alignment(void)
{
	/* CamImageFormat.format is at +0x00 (verified in libcamximageformatutils.so @ 0x259d0) */
	uint32_t fmt_nv12[4] = { 0x01u /* NV12 */, 0u, 0u, 0u };
	uint64_t r_nv12 = bionic_shim_chi_get_format_alignment(0u, fmt_nv12, 0);
	assert((uint32_t)(r_nv12 & 0xFFFFFFFFu) == 64u);
	assert((uint32_t)(r_nv12 >> 32) == 64u);

	uint32_t fmt_ubwc_nv12[4] = { 0x0du /* UBWC NV12 */, 0u, 0u, 0u };
	uint64_t r_ubwc = bionic_shim_chi_get_format_alignment(0u, fmt_ubwc_nv12, 0);
	assert((uint32_t)(r_ubwc & 0xFFFFFFFFu) == 128u);
	assert((uint32_t)(r_ubwc >> 32) == 32u);

	uint32_t fmt_ubwc_tp10[4] = { 0x0cu /* UBWC TP10 */, 0u, 0u, 0u };
	uint64_t r_tp10 = bionic_shim_chi_get_format_alignment(0u, fmt_ubwc_tp10, 0);
	assert((uint32_t)(r_tp10 & 0xFFFFFFFFu) == 128u);
	assert((uint32_t)(r_tp10 >> 32) == 32u);
	printf("  [PASS] ChiImageFormatUtils::GetFormatAlignment packed u64 ABI (NV12=64x64, UBWC=128x32)\n");
}

int
main(int argc, char **argv)
{
	const char *dump_path = NULL;
	if (argc >= 3 && strcmp(argv[1], "--dump-shims") == 0) {
		dump_path = argv[2];
	}
	test_capacity_and_registry(dump_path);
	test_multithread_pt_tls();
	test_nx789j_properties();
	test_camx_hashmap_remove();
	test_dl_hardening();
	test_hw_interface_singleton();
	test_pthread_once_4byte_safety();
	test_chi_image_format_alignment();
	return 0;
}
'''

M0_BASE_LIBS = [
    "libc++.so",
    "com.qti.stats.common.so",
    "libopencv3a.so",
    "libcamxcoreutils.so",
    "libcamximageformatutils.so",
]

M0_TARGET_LIBS = [
    "com.qti.stats.af.so",
    "com.qti.stats.asd.so",
    "libhwliqinterface2.so",
    "libofestriping.so",
    "com.qti.hwcfg.ofe.so",
    "libcamxofehwl.so",
    "libipebpsstriping.so",
    "com.qti.hwcfg.ipe.so",
    "libcamxhwnodecontext.so",
    "libcamxhwlipedriver.so",
    "com.qti.camx.chiiqutils.so",
    "libchilog.so",
    "libcommonchiutils.so",
    "libcom.qti.chinodeutils.so",
    "libswregistrationalgo.so",
    "libopencv.so",
    "libmmcamera_mfnr.so",
    "libmmcamera_mfnr_t4.so",
    "com.qti.node.swregistration.so",
    "libcamxswispiqmodule.so",
    "com.qti.node.swhme.so",
]


def verify_hygiene(repo: Path) -> None:
    files = [
        "userland/cam3ad/bionic_elf.h",
        "userland/cam3ad/bionic_elf.c",
        "userland/cam3ad/bionic_shims.h",
        "userland/cam3ad/bionic_shims.c",
        "userland/cam3ad/cam3ad_main.c",
        "userland/com.redwood.cam3ad.plist",
        "scripts/kernel/test_cam_m0_bionic_host.py",
    ]
    forbidden = b"anni" + b"bale"
    for rel in files:
        raw = (repo / rel).read_bytes()
        assert b"\r" not in raw, f"CR found in {rel}"
        assert forbidden not in raw.lower(), f"forbidden token in {rel}"
    print(f"  [PASS] Hygiene check: CR=0 and clean naming across {len(files)} M0 files")


def verify_jetsam_config(repo: Path) -> None:
    plist = (repo / "userland/com.redwood.cam3ad.plist").read_text(encoding="utf-8")
    for key, val in [
        ("ActiveSoftMemoryLimit", "384"),
        ("JetsamMemoryLimit", "512"),
        ("InactiveHardMemoryLimit", "512"),
    ]:
        pat = rf"<key>{key}</key>\s*<integer>{val}</integer>"
        assert re.search(pat, plist), f"plist missing {key}={val}"

    main_c = (repo / "userland/cam3ad/cam3ad_main.c").read_text(encoding="utf-8")
    assert "512u" in main_c and "384u" in main_c, "cam3ad_main.c missing 512u/384u Jetsam limits"
    assert "--m0-closure-selftest" in main_c, "cam3ad_main.c missing --m0-closure-selftest CLI"
    print("  [PASS] Jetsam config parity (plist 384/512/512 MiB + memorystatus_control 512u/384u)")


def collect_domain_shims(repo: Path) -> set[str]:
    provided: set[str] = set()
    for rel in [
        "userland/cam3ad/cam3ad_hwliq.c",
        "userland/cam3ad/cam3ad_ofehwl.c",
        "userland/cam3ad/cam3ad_ipehwl.c",
    ]:
        txt = (repo / rel).read_text(encoding="utf-8")
        for m in re.finditer(
            r'(?:ADD_CORE|ADD_FALLBACK|ADD_OFE_CORE|ADD_IPE_CORE|ADD_IPE_FALLBACK|ipehwl_add_shim_if_missing|bionic_elf_add_shim)\s*\([^"]*?"([^"]+)"',
            txt,
        ):
            provided.add(m.group(1))
        for m in re.finditer(r'\{\s*"([^"]+)"\s*,\s*\(void\s*\*\)', txt):
            provided.add(m.group(1))
    return provided


def verify_m0_symbol_closure(repo: Path, stock_dir: Path, runtime_shims: set[str]) -> None:
    provided = set(runtime_shims) | collect_domain_shims(repo)
    # Include base + M0 target defined symbols (loaded in dependency order)
    loaded_count = 0
    for fn in M0_BASE_LIBS + M0_TARGET_LIBS:
        p = stock_dir / fn
        if not p.exists():
            continue
        loaded_count += 1
        out = subprocess.check_output(["nm", "-D", "--defined-only", str(p)], text=True)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                provided.add(parts[-1].split("@")[0])

    assert loaded_count <= 64, f"loaded_count {loaded_count} exceeds BIONIC_ELF_MAX_MODS=64"

    missing: dict[str, list[str]] = {}
    checked = 0
    total_undef = 0
    for fn in M0_TARGET_LIBS:
        p = stock_dir / fn
        if not p.exists():
            continue
        checked += 1
        out = subprocess.check_output(["nm", "-D", "--undefined-only", str(p)], text=True)
        for line in out.splitlines():
            parts = line.split()
            if not parts:
                continue
            sym = parts[-1].split("@")[0]
            total_undef += 1
            if sym not in provided:
                missing.setdefault(fn, []).append(sym)

    assert checked == len(M0_TARGET_LIBS), f"expected {len(M0_TARGET_LIBS)} M0 libs, found {checked}"
    if missing:
        for fn, syms in sorted(missing.items()):
            print(f"  [FAIL] {fn} missing {len(syms)} symbols: {syms[:12]}")
        sys.exit(1)
    print(
        f"  [PASS] M0 real ELF closure: 0 missing across {total_undef} UNDEF symbols "
        f"in {checked}/{len(M0_TARGET_LIBS)} Stock libs (mods={loaded_count}/64, shims={len(runtime_shims)}/1536)"
    )


def main() -> int:
    repo = Path(__file__).resolve().parents[2]
    stock_dir = Path(os.environ.get("STOCK_RE_DIR", "/root/hakios-nx789j/stock_re_full"))
    cc = os.environ.get("HOST_CC", "clang")

    print(f"[test_cam_m0_bionic_host] repo={repo} cc={cc}")
    verify_hygiene(repo)
    verify_jetsam_config(repo)

    runtime_shims: set[str] = set()
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        test_c = td_path / "test_m0_bionic.c"
        test_bin = td_path / "test_m0_bionic"
        dump_txt = td_path / "runtime_shims.txt"
        test_c.write_text(TEST_C, encoding="utf-8")

        cmd = [
            cc,
            "-O1",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            f"-I{repo / 'userland'}",
            f"-I{repo / 'userland' / 'cam3ad'}",
            str(test_c),
            str(repo / "userland" / "cam3ad" / "bionic_elf.c"),
            str(repo / "userland" / "cam3ad" / "bionic_shims.c"),
            str(repo / "userland" / "cam3ad" / "cam3ad_csl_shim.c"),
            str(repo / "userland" / "cam3ad" / "cam3ad_swreg.c"),
            "-lm",
            "-lpthread",
            "-ldl",
            "-o",
            str(test_bin),
        ]
        subprocess.run(cmd, check=True)

        env = dict(os.environ)
        env.setdefault("ASAN_OPTIONS", "detect_leaks=1:abort_on_error=1")
        env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")
        subprocess.run([str(test_bin), "--dump-shims", str(dump_txt)], check=True, env=env)
        runtime_shims = {
            ln.strip() for ln in dump_txt.read_text(encoding="utf-8").splitlines() if ln.strip()
        }

    if stock_dir.exists():
        verify_m0_symbol_closure(repo, stock_dir, runtime_shims)

    print("TEST_CAM_M0_BIONIC_HOST_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
