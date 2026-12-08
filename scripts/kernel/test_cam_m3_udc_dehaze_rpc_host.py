#!/usr/bin/env python3
"""Wave 16 Host & Dual-Arch Cross-Compile Verification Suite for Stock libdehaze_nvx.so UDC RPC:
  Gate 1 : Static LF/UTF-8 hygiene + Stock-First tokens + REAL Stock libdehaze_nvx.so
           ELF symbol closure (152/152 UNDEFs matched in bionic_shims.c, pure-CPU DT_NEEDED,
           dehaze_for_nvx_plane_with_roi / dehaze_for_nvx_with_roi exports & disassembly check).
  Gate 2 : Dual-compiler (clang + gcc) strict -std=c11 -O2 -Wall -Wextra -Werror ASan+LSan+UBSan
           testing REAL userland/camera_isp.c + userland/cam3ad_client.c +
           userland/cam3ad/cam3ad_udc_dehaze.c:
             - 2A: Server cam3ad_udc_dehaze_init() failure/success diagnostics (stock_so_init_rc),
                   cam3ad_udc_dehaze_exec_req() invoking dehaze_for_nvx_plane_with_roi,
                   mock fail-closed (used_stock_so==0), Jetsam >368 MiB guard (-6), NaN/Inf (-5),
                   odd/oversized/SHM bounds (-1/-2), ROI clamping & {-1,-1,-1,-1} sentinel.
             - 2B: Live AF_UNIX + SHM end-to-end via isp_udc_stock_bridge_bind_rpc() ->
                   cam3ad_client_udc_stock_rpc_nv12() -> CAM3AD_OP_UDC_DEHAZE (op=9) ->
                   server cam3ad_udc_dehaze_exec_req() -> dehaze_for_nvx_plane_with_roi:
                   padded IOSurface stride, tight stride, FULL/FAST/custom presets, ROI forwarding,
                   420v range enforcement, SHM ftruncate(0) cleanup, and map_cam3ad_reply parity.
             - 2C: Negative fail-closed gates: server silent downgrade (status=0, used_stock_so=0
                   -> ERR_ABI_FLAG -7, buffers untouched, non-silent diag logged), server Jetsam
                   refusal (-6), disabled client (-2), NaN custom params (-1), oversized (>20 MiB
                   SHM -> -3), stats verification & unbind.
  Gate 3 : Dual-compiler (clang + gcc) multi-threaded ThreadSanitizer (TSan, setarch -R)
           concurrent 4T x 15-round AF_UNIX + SHM RPC stress + concurrent stats polling (0 races).
  Gate 4 : Real iOS dual-arch cross-compile (xnu-clang -Wall -Wextra -Werror, codesign -v,
           otool -L PrivateFrameworks audit):
             - 4A: 15-TU arm64 cam3ad (0 PrivateFrameworks, custom-x18-abi + entitlements)
             - 4B: 10-TU arm64e PAC00 libredwood-torch26.dylib (auto-bound UDC RPC symbols verified)
"""
from __future__ import annotations

import concurrent.futures
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STOCK_DEHAZE_CANDIDATES = (
    Path("/root/stock_cam_libs_extra/libdehaze_nvx.so"),
    Path("/root/hakios-nx789j-cammulti/stock_audit/libdehaze_nvx.so"),
)


def _max_compile_workers() -> int:
    raw = os.environ.get("XIAOXIN_BUILD_JOBS") or os.environ.get("CAM_TEST_WORKERS")
    if raw and raw.isdigit() and int(raw) >= 1:
        return min(int(raw), 16)
    return min(max(2, os.cpu_count() or 4), 8)


def run(cmd: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if res.returncode != 0:
        print(f"CMD FAILED (rc={res.returncode}): {' '.join(cmd)}", file=sys.stderr)
        if res.stdout:
            print(res.stdout, file=sys.stderr)
        if res.stderr:
            print(res.stderr, file=sys.stderr)
        raise AssertionError(f"Command failed with rc={res.returncode}: {cmd[0]}")
    return res


def run_parallel(cmds: list[list[str]], max_workers: int | None = None) -> None:
    workers = max_workers or _max_compile_workers()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(run, c) for c in cmds]
        for f in futs:
            f.result()


def find_host_compilers() -> list[str]:
    found: list[str] = []
    for group in (("clang-18", "clang"), ("gcc",)):
        for cand in group:
            p = shutil.which(cand)
            if p:
                found.append(p)
                break
    assert found, "No host C compiler (clang/gcc) found"
    return found


def wrap_setarch_r(cmd: list[str]) -> list[str]:
    if platform.system() == "Linux" and shutil.which("setarch"):
        return ["setarch", platform.machine(), "-R", *cmd]
    return cmd


def make_host_stub_inc(tdp: Path) -> Path:
    inc = tdp / "host_inc"
    (inc / "sys").mkdir(parents=True, exist_ok=True)
    (inc / "sys/ioccom.h").write_text(
        "#ifndef _SYS_IOCCOM_H_\n#define _SYS_IOCCOM_H_\n"
        "#define IOCPARM_MASK 0x1fff\n"
        "#define IOC_VOID 0x20000000U\n"
        "#define IOC_OUT  0x40000000U\n"
        "#define IOC_IN   0x80000000U\n"
        "#define IOC_INOUT (IOC_IN|IOC_OUT)\n"
        "#define _IOC(inout,g,n,l) ((unsigned long)((inout)|(((l)&IOCPARM_MASK)<<16)|((g)<<8)|(n)))\n"
        "#define _IO(g,n) _IOC(IOC_VOID,(g),(n),0)\n"
        "#define _IOR(g,n,t) _IOC(IOC_OUT,(g),(n),sizeof(t))\n"
        "#define _IOW(g,n,t) _IOC(IOC_IN,(g),(n),sizeof(t))\n"
        "#define _IOWR(g,n,t) _IOC(IOC_INOUT,(g),(n),sizeof(t))\n"
        "#endif\n",
        encoding="utf-8",
    )
    return inc


def gate1_static_and_stock_elf() -> None:
    print("=== Gate 1: Static LF/UTF-8 Hygiene & Stock libdehaze_nvx.so ELF Symbol Closure ===")
    forbidden = "anni" + "bale"
    rel_files = [
        "userland/cam3ad/cam3ad_udc_dehaze.h",
        "userland/cam3ad/cam3ad_udc_dehaze.c",
        "userland/cam3ad/cam3ad_main.c",
        "userland/cam3ad_client.h",
        "userland/cam3ad_client.c",
        "userland/camera_isp_spectra.h",
        "userland/camera_isp_spectra.c",
        "scripts/kernel/test_cam_m3_udc_dehaze_rpc_host.py",
    ]
    for rel in rel_files:
        p = ROOT / rel
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {rel}"
        txt = raw.decode("utf-8", errors="strict")
        assert forbidden not in txt.lower(), f"Forbidden token in {rel}"

    # Verify Stock-First wiring tokens across server, client, and spectra bridge
    udc_c = (ROOT / "userland/cam3ad/cam3ad_udc_dehaze.c").read_text("utf-8")
    for tok in (
        "cam3ad_udc_dehaze_exec_req(",
        "cam3ad_udc_dehaze_process_planes(",
        "stock_so_init_rc=",
        "CAM3AD_M3_JETSAM_SAFE_TARGET_MB",
    ):
        assert tok in udc_c, f"Missing token in cam3ad_udc_dehaze.c: {tok}"

    main_c = (ROOT / "userland/cam3ad/cam3ad_main.c").read_text("utf-8")
    for tok in (
        "cam3ad_udc_dehaze_exec_req(&st->udc_dehaze",
        "st->udc_dehaze_init_rc = cam3ad_udc_dehaze_init(",
        "cam3ad_m4_teardown_all(",
        "plane_abi=1",
        "stock_so_init_rc=",
        "cam3ad_reclaim_cross_camera(",
        "cam3ad_mfnr_release_models(",
        "cam3ad_mfnr_switch_single_mode(",
        "cam3ad_m3_trim_heap(",
        "m3_m4_cb_release_m3_session",
        "cam3ad_ocl_svm_cache_purge(",
        "WARN UDC_STAGEB Stock libtensorflowlite_jni.so unavailable",
        "m3-idle-timeout",
    ):
        assert tok in main_c, f"Missing token in cam3ad_main.c: {tok}"

    cli_c = (ROOT / "userland/cam3ad_client.c").read_text("utf-8")
    for tok in (
        "cam3ad_client_udc_dehaze_nv12_roi(",
        "cam3ad_client_udc_stock_rpc_nv12(",
        "CAM3AD_UDC_F_HAS_ROI",
        "WARN UDC_DEHAZE Stock libdehaze_nvx.so RPC failed",
    ):
        assert tok in cli_c, f"Missing token in cam3ad_client.c: {tok}"

    sp_c = (ROOT / "userland/camera_isp_spectra.c").read_text("utf-8")
    for tok in (
        "isp_spectra_bind_udc_stock_rpc(",
        "isp_udc_stock_bridge_bind_rpc(",
        "isp_udc_stock_bridge_map_cam3ad_reply(",
        "cam3ad_client_udc_dehaze_nv12_roi(",
        "cam3ad_client_release_m4_shm(",
    ):
        assert tok in sp_c, f"Missing token in camera_isp_spectra.c: {tok}"

    # Real Stock libdehaze_nvx.so ELF symbol closure check against bionic_shims.c
    stock_so = next((p for p in STOCK_DEHAZE_CANDIDATES if p.is_file()), None)
    if stock_so is not None and shutil.which("readelf"):
        dyn_out = run(["readelf", "-d", str(stock_so)]).stdout
        needed = re.findall(r"Shared library: \[([^\]]+)\]", dyn_out)
        assert needed, f"No DT_NEEDED found in {stock_so}"
        allowed_needed = {"liblog.so", "libm.so", "libdl.so", "libc.so"}
        extra_needed = set(needed) - allowed_needed
        assert not extra_needed, f"Unexpected non-CPU DT_NEEDED in {stock_so}: {extra_needed}"

        sym_out = run(["readelf", "-Ws", "--dyn-syms", str(stock_so)]).stdout
        defs: set[str] = set()
        unds: set[str] = set()
        for ln in sym_out.splitlines():
            cols = ln.split()
            if len(cols) >= 8 and cols[0].endswith(":") and cols[0][:-1].isdigit():
                name = cols[7].split("@")[0]
                if not name:
                    continue
                if cols[6] == "UND":
                    unds.add(name)
                else:
                    defs.add(name)

        for sym in ("dehaze_for_nvx_plane_with_roi", "dehaze_for_nvx_with_roi", "dehaze_nvx_cpu_func"):
            assert sym in defs, f"Missing Stock export {sym} in {stock_so}"

        shims_src = (ROOT / "userland/cam3ad/bionic_shims.c").read_text("utf-8")
        shim_syms = set(re.findall(r'"([A-Za-z0-9_]+)"', shims_src))
        missing_unds = sorted(unds - shim_syms)
        assert not missing_unds, f"Unresolved libdehaze_nvx.so UNDEFs vs bionic_shims.c: {missing_unds}"

        objdump = shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump")
        dis_note = "skip"
        if objdump:
            dis = run([objdump, "-d", "--disassemble-symbols=dehaze_for_nvx_with_roi", str(stock_so)]).stdout
            assert "dehaze_for_nvx_plane_with_roi" in dis, "Expected dehaze_for_nvx_with_roi -> plane trampoline"
            dis_note = "plane-trampoline OK"

        print(
            f"  [PASS] Gate 1: {len(rel_files)} files clean (CR=0); Stock {stock_so.name} "
            f"DT_NEEDED={sorted(needed)}, {len(unds)}/{len(unds)} UNDEFs closed in bionic_shims.c, "
            f"3/3 exports verified ({dis_note})"
        )
    else:
        print(f"  [PASS] Gate 1: {len(rel_files)} files clean (CR=0), Stock ELF skipped (not on host)")


GATE2_HARNESS_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "redwood_camera.h"
#include "camera_isp.h"
#include "cam3ad_client.h"
#include "cam3ad/cam3ad_udc_dehaze.h"

/* ---- Controllable bionic_elf stubs so we test REAL cam3ad_udc_dehaze_init() + non-mock Stock path ---- */
static bionic_elf_module_t g_fake_mod;
static int g_fake_load_mode = 0; /* 0=OK, 1=NULL mod, 2=unres>0, 3=missing plane sym */

static struct {
	uint32_t plane_calls;
	uint32_t contig_calls;
	int32_t  last_w;
	int32_t  last_h;
	int32_t  last_roi[4];
	float    last_sat;
	float    last_roi_res;
	float    last_manual;
	uint8_t  y_delta;
	uint8_t  uv_xor;
} g_stock_spy;

static void
fake_stock_nvx_plane_with_roi(uint8_t *in_y, uint8_t *in_uv,
    int32_t width, int32_t height, int32_t *roi4,
    uint8_t *out_y, uint8_t *out_uv,
    float sat_max, float roi_reserve, float manual_add)
{
	g_stock_spy.plane_calls++;
	g_stock_spy.last_w = width;
	g_stock_spy.last_h = height;
	memcpy(g_stock_spy.last_roi, roi4, 4u * sizeof(int32_t));
	g_stock_spy.last_sat = sat_max;
	g_stock_spy.last_roi_res = roi_reserve;
	g_stock_spy.last_manual = manual_add;

	const size_t y_n = (size_t)width * (size_t)height;
	const size_t uv_n = y_n / 2u;
	for (size_t i = 0u; i < y_n; i++) {
		int v = (int)in_y[i];
		if (v < 8) {
			out_y[i] = 4u; /* exercises 420v lower legal clamp [16..235] */
		} else if (v > 246) {
			out_y[i] = 252u; /* exercises 420v upper legal clamp [16..235] */
		} else {
			out_y[i] = (uint8_t)((v + (int)g_stock_spy.y_delta) & 0xFF);
		}
	}
	for (size_t i = 0u; i < uv_n; i++) {
		int v = (int)in_uv[i];
		if (v < 10) {
			out_uv[i] = 6u; /* exercises 420v UV lower legal clamp [16..240] */
		} else if (v > 246) {
			out_uv[i] = 250u; /* exercises 420v UV upper legal clamp [16..240] */
		} else {
			out_uv[i] = (uint8_t)(in_uv[i] ^ g_stock_spy.uv_xor);
		}
	}
}

static void
fake_stock_nvx_with_roi(uint8_t *in_nvx, int32_t width, int32_t height, int32_t *roi4,
    uint8_t *out_nvx, float sat_max, float roi_reserve, float manual_add)
{
	g_stock_spy.contig_calls++;
	size_t y_n = (size_t)width * (size_t)height;
	fake_stock_nvx_plane_with_roi(in_nvx, in_nvx + y_n, width, height, roi4,
	    out_nvx, out_nvx + y_n, sat_max, roi_reserve, manual_add);
}

bionic_elf_module_t *
bionic_elf_load(bionic_elf_ctx_t *ctx, const char *soname)
{
	(void)ctx;
	if (soname == NULL || strcmp(soname, "libdehaze_nvx.so") != 0) return NULL;
	if (g_fake_load_mode == 1) return NULL;
	memset(&g_fake_mod, 0, sizeof(g_fake_mod));
	snprintf(g_fake_mod.name, sizeof(g_fake_mod.name), "%s", soname);
	g_fake_mod.unresolved_count = (g_fake_load_mode == 2) ? 3u : 0u;
	return &g_fake_mod;
}

void *
bionic_elf_sym(const bionic_elf_module_t *mod, const char *name)
{
	if (mod == NULL || name == NULL) return NULL;
	if (strcmp(name, NX_DEHAZE_SYM_NVX_WITH_ROI) == 0) {
		return (void *)(uintptr_t)fake_stock_nvx_with_roi;
	}
	if (strcmp(name, NX_DEHAZE_SYM_NVX_PLANE_WITH_ROI) == 0) {
		if (g_fake_load_mode == 3) return NULL;
		return (void *)(uintptr_t)fake_stock_nvx_plane_with_roi;
	}
	return NULL;
}

/* ---- Diagnostic log sink spy ---- */
struct diag_spy {
	uint32_t count;
	char     last_msg[256];
};

static void
diag_sink_cb(void *ctx, const char *msg)
{
	struct diag_spy *d = (struct diag_spy *)ctx;
	d->count++;
	snprintf(d->last_msg, sizeof(d->last_msg), "%s", msg ? msg : "");
}

/* ---- AF_UNIX server executing REAL cam3ad_udc_dehaze_exec_req() ---- */
static int
rd_all(int fd, void *buf, size_t len)
{
	uint8_t *p = (uint8_t *)buf;
	while (len > 0u) {
		ssize_t n = read(fd, p, len);
		if (n <= 0) return -1;
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

static int
wr_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	while (len > 0u) {
		ssize_t n = write(fd, p, len);
		if (n <= 0) return -1;
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

enum srv_mode {
	SRV_MODE_REAL_STOCK = 0,
	SRV_MODE_SILENT_DOWNGRADE = 1, /* status=0, used_stock_so=0 (must be rejected -7!) */
	SRV_MODE_JETSAM_OVER = 2,      /* cur_rss_kb = 380 MiB (> 368 MiB -> -6) */
};

struct rpc_srv_cfg {
	char          sock_path[96];
	char          shm_path[96];
	int           ready_fd;
	int           expected_calls;
	enum srv_mode modes[16];
	cam3ad_udc_dehaze_ctx_t dz_ctx;
};

static void *
rpc_server_thread(void *arg)
{
	struct rpc_srv_cfg *sc = (struct rpc_srv_cfg *)arg;
	(void)unlink(sc->sock_path);
	int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
	assert(lfd >= 0);
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sc->sock_path);
	assert(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
	assert(listen(lfd, 8) == 0);

	char ready = 'R';
	assert(write(sc->ready_fd, &ready, 1) == 1);

	int served = 0;
	while (served < sc->expected_calls) {
		int cfd = accept(lfd, NULL, NULL);
		if (cfd < 0) break;
		while (served < sc->expected_calls) {
			cam3ad_msg_hdr_t hdr;
			if (rd_all(cfd, &hdr, sizeof(hdr)) != 0) break;
			assert(hdr.magic == CAM3AD_MAGIC && hdr.op == CAM3AD_OP_UDC_DEHAZE &&
			       hdr.payload_bytes == sizeof(cam3ad_udc_dehaze_req_t));
			cam3ad_udc_dehaze_req_t req;
			assert(rd_all(cfd, &req, sizeof(req)) == 0);

			int fd = open(sc->shm_path, O_RDWR);
			assert(fd >= 0);
			struct stat sb;
			assert(fstat(fd, &sb) == 0 && sb.st_size >= (off_t)req.total_bytes);
			size_t map_len = ((size_t)sb.st_size < (size_t)CAM3AD_UDC_SHM_BYTES)
			    ? (size_t)sb.st_size : (size_t)CAM3AD_UDC_SHM_BYTES;
			uint8_t *shm = (uint8_t *)mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
			assert(shm != MAP_FAILED);

			cam3ad_udc_dehaze_resp_t resp;
			enum srv_mode m = sc->modes[served];
			if (m == SRV_MODE_SILENT_DOWNGRADE) {
				/* Simulate a rogue mock returning status=0 with used_stock_so=0 */
				cam3ad_udc_dehaze_ctx_t mock_ctx;
				cam3ad_udc_dehaze_ops_t mops = { fake_stock_nvx_with_roi, fake_stock_nvx_plane_with_roi };
				assert(cam3ad_udc_dehaze_init_with_ops(&mock_ctx, &mops) == 0);
				int rc = cam3ad_udc_dehaze_exec_req(&mock_ctx, &req, shm, map_len, 180u * 1024u, &resp);
				assert(rc == 0 && resp.status == 0 && resp.used_stock_so == 0u);
				cam3ad_udc_dehaze_destroy(&mock_ctx);
			} else if (m == SRV_MODE_JETSAM_OVER) {
				int rc = cam3ad_udc_dehaze_exec_req(&sc->dz_ctx, &req, shm, map_len, 380u * 1024u, &resp);
				assert(rc == -6 && resp.status == -6 && resp.used_stock_so == 0u);
			} else {
				int rc = cam3ad_udc_dehaze_exec_req(&sc->dz_ctx, &req, shm, map_len, 180u * 1024u, &resp);
				assert(rc == 0 && resp.status == 0 && resp.used_stock_so == 1u);
				resp.proc_us = 2345u;
			}

			(void)munmap(shm, map_len);
			close(fd);

			cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_UDC_DEHAZE, sizeof(resp) };
			assert(wr_all(cfd, &rh, sizeof(rh)) == 0 && wr_all(cfd, &resp, sizeof(resp)) == 0);
			served++;
		}
		close(cfd);
	}
	close(lfd);
	(void)unlink(sc->sock_path);
	return NULL;
}

static void
test_2a_server_exec_and_init(void)
{
	bionic_elf_ctx_t dummy_elf;
	memset(&dummy_elf, 0, sizeof(dummy_elf));
	cam3ad_udc_dehaze_ctx_t ctx;

	/* Init failure 1: module missing -> -2 */
	g_fake_load_mode = 1;
	assert(cam3ad_udc_dehaze_init(&ctx, &dummy_elf) == -2);
	assert(!ctx.initialized && ctx.last_init_rc == -2 && ctx.unres_dehaze == 0u);

	/* Init failure 2: unresolved symbols > 0 -> -2 + unres recorded */
	g_fake_load_mode = 2;
	assert(cam3ad_udc_dehaze_init(&ctx, &dummy_elf) == -2);
	assert(!ctx.initialized && ctx.last_init_rc == -2 && ctx.unres_dehaze == 3u);

	/* Init failure 3: dehaze_for_nvx_plane_with_roi missing -> -3 */
	g_fake_load_mode = 3;
	assert(cam3ad_udc_dehaze_init(&ctx, &dummy_elf) == -3);
	assert(!ctx.initialized && ctx.last_init_rc == -3);

	/* Exec on uninitialized ctx -> -3, used_stock_so == 0 */
	uint8_t buf[64 * 48 * 3 / 2];
	memset(buf, 100, sizeof(buf));
	cam3ad_udc_dehaze_req_t req;
	memset(&req, 0, sizeof(req));
	req.width = 64u; req.height = 48u; req.stride = 64u;
	req.total_bytes = (uint32_t)sizeof(buf);
	cam3ad_udc_dehaze_resp_t resp;
	assert(cam3ad_udc_dehaze_exec_req(&ctx, &req, buf, sizeof(buf), 120u * 1024u, &resp) == -3);
	assert(resp.status == -3 && resp.used_stock_so == 0u);

	/* Init success: genuine Stock non-mock ctx */
	g_fake_load_mode = 0;
	memset(&g_stock_spy, 0, sizeof(g_stock_spy));
	g_stock_spy.y_delta = 5u;
	g_stock_spy.uv_xor = 0x01u;
	assert(cam3ad_udc_dehaze_init(&ctx, &dummy_elf) == 0);
	assert(ctx.initialized && !ctx.using_mock && ctx.last_init_rc == 0 && ctx.unres_dehaze == 0u);

	/* Valid exec_req -> MUST invoke dehaze_for_nvx_plane_with_roi, NOT contig */
	assert(cam3ad_udc_dehaze_exec_req(&ctx, &req, buf, sizeof(buf), 150u * 1024u, &resp) == 0);
	assert(resp.status == 0 && resp.used_stock_so == 1u && resp.frames_processed == 1u);
	assert(g_stock_spy.plane_calls == 1u && g_stock_spy.contig_calls == 0u);
	assert(ctx.plane_frames == 1u && ctx.inplace_frames == 1u && ctx.roi_frames == 0u);
	assert(g_stock_spy.last_roi[0] == -1 && g_stock_spy.last_roi[3] == -1);
	assert(buf[0] == 105u && buf[64u * 48u] == (100u ^ 0x01u));

	/* Jetsam ceiling (> 368 MiB safe target) -> -6 */
	assert(cam3ad_udc_dehaze_exec_req(&ctx, &req, buf, sizeof(buf), 370u * 1024u, &resp) == -6);
	assert(resp.status == -6 && resp.used_stock_so == 0u && g_stock_spy.plane_calls == 1u);

	/* Non-finite custom params (NaN / Inf) -> -5 */
	req.flags = CAM3AD_UDC_F_CUSTOM_PARAMS;
	req.sat_max_strength = NAN; req.roi_reserve_strength = 0.85f; req.manual_add_strength = 0.0f;
	assert(cam3ad_udc_dehaze_exec_req(&ctx, &req, buf, sizeof(buf), 150u * 1024u, &resp) == -5);
	req.sat_max_strength = 1.0f; req.manual_add_strength = INFINITY;
	assert(cam3ad_udc_dehaze_exec_req(&ctx, &req, buf, sizeof(buf), 150u * 1024u, &resp) == -5);
	assert(g_stock_spy.plane_calls == 1u);

	/* Invalid dims (odd, >8192) & truncated SHM cap */
	req.flags = 0u;
	req.width = 63u;
	assert(cam3ad_udc_dehaze_exec_req(&ctx, &req, buf, sizeof(buf), 150u * 1024u, &resp) == -1);
	req.width = 8194u;
	assert(cam3ad_udc_dehaze_exec_req(&ctx, &req, buf, sizeof(buf), 150u * 1024u, &resp) == -1);
	req.width = 64u;
	assert(cam3ad_udc_dehaze_exec_req(&ctx, &req, buf, sizeof(buf) - 1u, 150u * 1024u, &resp) == -2);

	/* Mock ctx (init_with_ops) MUST NEVER claim used_stock_so == 1 */
	cam3ad_udc_dehaze_ctx_t mctx;
	cam3ad_udc_dehaze_ops_t mops = { fake_stock_nvx_with_roi, fake_stock_nvx_plane_with_roi };
	assert(cam3ad_udc_dehaze_init_with_ops(&mctx, &mops) == 0);
	assert(cam3ad_udc_dehaze_exec_req(&mctx, &req, buf, sizeof(buf), 150u * 1024u, &resp) == 0);
	assert(resp.status == 0 && resp.used_stock_so == 0u);
	cam3ad_udc_dehaze_destroy(&mctx);
	cam3ad_udc_dehaze_destroy(&ctx);
	printf("  [2A] Server cam3ad_udc_dehaze init/exec_req/plane_abi/Jetsam/NaN/mock-guard PASS\n");
}

static void
test_2b_and_2c_live_af_unix_bridge(void)
{
	isp_udc_stock_bridge_reset_stats();
	assert(isp_udc_stock_bridge_bind_rpc(NULL, NULL, NULL, NULL));
	assert(!isp_udc_stock_bridge_has_default_ops());

	bionic_elf_ctx_t dummy_elf;
	memset(&dummy_elf, 0, sizeof(dummy_elf));
	g_fake_load_mode = 0;
	memset(&g_stock_spy, 0, sizeof(g_stock_spy));
	g_stock_spy.y_delta = 7u;
	g_stock_spy.uv_xor = 0x03u;

	int pfd[2];
	assert(pipe(pfd) == 0);
	struct rpc_srv_cfg sc;
	memset(&sc, 0, sizeof(sc));
	snprintf(sc.sock_path, sizeof(sc.sock_path), "/tmp/w16_udc_g2_%d.sock", (int)getpid());
	snprintf(sc.shm_path, sizeof(sc.shm_path), "/tmp/w16_udc_g2_%d.shm", (int)getpid());
	sc.ready_fd = pfd[1];
	sc.expected_calls = 5;
	sc.modes[0] = SRV_MODE_REAL_STOCK;       /* padded stride FULL + ROI + 420v */
	sc.modes[1] = SRV_MODE_REAL_STOCK;       /* tight contig FAST + no ROI */
	sc.modes[2] = SRV_MODE_REAL_STOCK;       /* custom params + ROI */
	sc.modes[3] = SRV_MODE_SILENT_DOWNGRADE; /* server returns status=0, used_stock_so=0 -> -7 */
	sc.modes[4] = SRV_MODE_JETSAM_OVER;      /* server returns -6 -> fail-closed */
	assert(cam3ad_udc_dehaze_init(&sc.dz_ctx, &dummy_elf) == 0);

	pthread_t th;
	assert(pthread_create(&th, NULL, rpc_server_thread, &sc) == 0);
	char rch = 0;
	assert(read(pfd[0], &rch, 1) == 1);
	close(pfd[0]); close(pfd[1]);

	struct cam3ad_client cli;
	cam3ad_client_init(&cli);
	cam3ad_client_set_ipc_paths(&cli, sc.sock_path, NULL);
	snprintf(cli.udc_shm_path, sizeof(cli.udc_shm_path), "%s", sc.shm_path);

	struct diag_spy dspy;
	memset(&dspy, 0, sizeof(dspy));

	/* Bind real cam3ad_client_udc_stock_rpc_nv12 into camera_isp.c via isp_udc_stock_bridge_bind_rpc() */
	assert(isp_udc_stock_bridge_bind_rpc(cam3ad_client_udc_stock_rpc_nv12, &cli, diag_sink_cb, &dspy));
	assert(isp_udc_stock_bridge_has_default_ops());

	/* ---- Call 1: Padded IOSurface stride (64x48, y_stride=128, uv_stride=96) + FULL + ROI + 420v ---- */
	const uint32_t W = 64u, H = 48u;
	const size_t YS = 128u, UVS = 96u;
	uint8_t *y = (uint8_t *)malloc(H * YS);
	uint8_t *uv = (uint8_t *)malloc((H / 2u) * UVS);
	assert(y && uv);
	memset(y, 0xA5, H * YS);
	memset(uv, 0x5A, (H / 2u) * UVS);
	for (uint32_t r = 0u; r < H; r++) {
		for (uint32_t c = 0u; c < W; c++) {
			y[r * YS + c] = (c == 0u) ? 5u : ((c == W - 1u) ? 250u : 120u);
		}
	}
	for (uint32_t r = 0u; r < H / 2u; r++) {
		for (uint32_t c = 0u; c < W; c++) {
			uv[r * UVS + c] = (c == 0u) ? 8u : ((c == W - 1u) ? 248u : 128u);
		}
	}

	struct isp_udc_stock_bridge_cfg cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.preset = ISP_UDC_STOCK_PRESET_FULL;
	cfg.has_roi = true;
	cfg.roi[0] = -10; cfg.roi[1] = 8; cfg.roi[2] = 50; cfg.roi[3] = 40;
	cfg.video_range = true;

	struct isp_udc_stock_bridge_result res;
	assert(isp_udc_stock_dehaze_nv12(NULL, &cfg, NULL, NULL, y, YS, uv, UVS, W, H, &res));
	assert(res.stock_so_rc == ISP_UDC_STOCK_OK);
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0x08u);
	assert((res.flags & ISP_UDC_BRIDGE_F_RPC_BACKEND) != 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_REPACKED) != 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_ROI) != 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_VIDEO_RANGE) != 0u);
	assert((res.flags & (ISP_UDC_BRIDGE_F_FALLBACK_C | ISP_UDC_BRIDGE_F_FAIL_CLOSED)) == 0u);
	assert(res.exp_delay_frames == ISP_SENSOR_EXP_DELAY_OV16A1Q);
	assert(!res.diag_logged && dspy.count == 0u);
	assert(g_stock_spy.plane_calls == 1u && g_stock_spy.contig_calls == 0u);
	assert(g_stock_spy.last_roi[0] == 0 && g_stock_spy.last_roi[1] == 8 &&
	       g_stock_spy.last_roi[2] == 50 && g_stock_spy.last_roi[3] == 40);
	assert(fabsf(g_stock_spy.last_sat - 1.00f) < 1e-5f &&
	       fabsf(g_stock_spy.last_roi_res - 0.85f) < 1e-5f &&
	       fabsf(g_stock_spy.last_manual - 0.00f) < 1e-5f);
	for (uint32_t r = 0u; r < H; r++) {
		assert(y[r * YS + 0u] == 16u);
		assert(y[r * YS + 1u] == 127u);
		assert(y[r * YS + W - 1u] == 235u);
		for (size_t c = W; c < YS; c++) assert(y[r * YS + c] == 0xA5u);
	}
	for (uint32_t r = 0u; r < H / 2u; r++) {
		assert(uv[r * UVS + 0u] == 16u);
		assert(uv[r * UVS + 1u] == (128u ^ 0x03u));
		assert(uv[r * UVS + W - 1u] == 240u);
		for (size_t c = W; c < UVS; c++) assert(uv[r * UVS + c] == 0x5Au);
	}
	struct stat sb;
	assert(stat(sc.shm_path, &sb) == 0 && sb.st_size == 0);

	/* ---- Call 2: Tight contiguous NV12 + FAST preset + no ROI ---- */
	uint8_t *tight = (uint8_t *)malloc((size_t)W * H * 3u / 2u);
	assert(tight);
	memset(tight, 90, (size_t)W * H);
	memset(tight + (size_t)W * H, 124, (size_t)W * H / 2u);
	memset(&cfg, 0, sizeof(cfg));
	cfg.preset = ISP_UDC_STOCK_PRESET_FAST;
	cfg.has_roi = false;
	assert(isp_udc_stock_dehaze_nv12(NULL, &cfg, NULL, NULL,
	    tight, W, tight + (size_t)W * H, W, W, H, &res));
	assert(res.stock_so_rc == ISP_UDC_STOCK_OK);
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0x08u);
	assert((res.flags & ISP_UDC_BRIDGE_F_RPC_BACKEND) != 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_REPACKED) == 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_ROI) == 0u);
	assert(g_stock_spy.plane_calls == 2u && g_stock_spy.contig_calls == 0u);
	assert(g_stock_spy.last_roi[0] == -1 && g_stock_spy.last_roi[3] == -1);
	assert(fabsf(g_stock_spy.last_roi_res - 1.00f) < 1e-5f);
	assert(tight[0] == 97u && tight[(size_t)W * H] == (124u ^ 0x03u));
	assert(stat(sc.shm_path, &sb) == 0 && sb.st_size == 0);

	/* ---- Call 3: Custom params (0.78, 0.96, -0.05) + face ROI ---- */
	memset(&cfg, 0, sizeof(cfg));
	cfg.preset = ISP_UDC_STOCK_PRESET_FULL;
	cfg.use_custom = true;
	cfg.sat_max = 0.78f; cfg.roi_reserve = 0.96f; cfg.manual_add = -0.05f;
	cfg.has_roi = true;
	cfg.roi[0] = 4; cfg.roi[1] = 6; cfg.roi[2] = 40; cfg.roi[3] = 30;
	assert(isp_udc_stock_dehaze_nv12(NULL, &cfg, NULL, NULL,
	    tight, W, tight + (size_t)W * H, W, W, H, &res));
	assert(res.stock_so_rc == ISP_UDC_STOCK_OK && (res.flags & 0x08u) == 0x08u);
	assert(fabsf(g_stock_spy.last_sat - 0.78f) < 1e-4f &&
	       fabsf(g_stock_spy.last_roi_res - 0.96f) < 1e-4f &&
	       fabsf(g_stock_spy.last_manual - (-0.05f)) < 1e-4f);
	assert(g_stock_spy.last_roi[0] == 4 && g_stock_spy.last_roi[2] == 40);

	/* ---- Call 4 (2C): Server silent downgrade (status=0, used_stock_so=0) -> FAIL-CLOSED -7! ---- */
	uint8_t *y_snap = (uint8_t *)malloc(H * YS);
	uint8_t *uv_snap = (uint8_t *)malloc((H / 2u) * UVS);
	assert(y_snap && uv_snap);
	memcpy(y_snap, y, H * YS);
	memcpy(uv_snap, uv, (H / 2u) * UVS);
	memset(&cfg, 0, sizeof(cfg));
	cfg.preset = ISP_UDC_STOCK_PRESET_FULL;
	cfg.allow_c_fallback = false;
	assert(!isp_udc_stock_dehaze_nv12(NULL, &cfg, NULL, NULL, y, YS, uv, UVS, W, H, &res));
	assert(res.stock_so_rc == ISP_UDC_STOCK_ERR_ABI_FLAG);
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_FAIL_CLOSED) != 0u);
	assert(res.diag_logged && dspy.count == 1u && dspy.last_msg[0] != '\0');
	assert(memcmp(y, y_snap, H * YS) == 0 && memcmp(uv, uv_snap, (H / 2u) * UVS) == 0);
	assert(stat(sc.shm_path, &sb) == 0 && sb.st_size == 0);

	/* ---- Call 5 (2C): Server Jetsam >368 MiB refusal (-6) -> FAIL-CLOSED, buffers untouched! ---- */
	assert(!isp_udc_stock_dehaze_nv12(NULL, &cfg, NULL, NULL, y, YS, uv, UVS, W, H, &res));
	assert(res.stock_so_rc == -6);
	assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0u);
	assert((res.flags & ISP_UDC_BRIDGE_F_FAIL_CLOSED) != 0u);
	assert(res.diag_logged && dspy.count == 2u);
	assert(memcmp(y, y_snap, H * YS) == 0 && memcmp(uv, uv_snap, (H / 2u) * UVS) == 0);

	/* ---- Additional negative checks: disabled client, NaN custom params, >20 MiB Jetsam cap ---- */
	cam3ad_udc_dehaze_resp_t dresp;
	assert(!cam3ad_client_udc_dehaze_nv12_roi(&cli, 99u, y, (uint32_t)YS, uv, (uint32_t)UVS,
	    W, H, 1u, true, NAN, 0.85f, 0.0f, NULL, &dresp));
	assert(dresp.status == -1);
	uint32_t bflags = 0xDEADu;
	assert(cam3ad_client_udc_stock_rpc_nv12(&cli, y, 4096u, uv, 4096u, 4096u, 3456u,
	    1u, false, 1.0f, 0.85f, 0.0f, NULL, &bflags) == ISP_UDC_STOCK_ERR_JETSAM_CAP);
	assert(bflags == 0u);
	cli.disabled = true;
	assert(!cam3ad_client_udc_dehaze_nv12_roi(&cli, 100u, y, (uint32_t)YS, uv, (uint32_t)UVS,
	    W, H, 1u, false, 1.0f, 0.85f, 0.0f, NULL, &dresp));
	assert(dresp.status == -2);
	cli.disabled = false;

	/* Verify parity with isp_udc_stock_bridge_map_cam3ad_reply() */
	uint32_t mf = 0u;
	assert(isp_udc_stock_bridge_map_cam3ad_reply(0, 1u, true, &mf) == ISP_UDC_STOCK_OK);
	assert(mf == (ISP_UDC_BRIDGE_F_USED_STOCK_SO | ISP_UDC_BRIDGE_F_RPC_BACKEND | ISP_UDC_BRIDGE_F_REPACKED));
	assert(isp_udc_stock_bridge_map_cam3ad_reply(0, 0u, false, &mf) == ISP_UDC_STOCK_ERR_ABI_FLAG && mf == 0u);
	assert(isp_udc_stock_bridge_map_cam3ad_reply(-6, 0u, false, &mf) == -6 && mf == 0u);

	/* Verify bridge stats & unbind */
	struct isp_udc_stock_bridge_stats st;
	isp_udc_stock_bridge_get_stats(&st);
	assert(st.calls_total == 5u && st.stock_so_ok == 3u && st.stock_so_fail == 2u &&
	       st.fail_closed_count == 2u && st.c_fallback_count == 0u &&
	       st.repacked_frames == 1u && st.roi_frames == 2u);
	assert(isp_udc_stock_bridge_bind_rpc(NULL, NULL, NULL, NULL));
	assert(!isp_udc_stock_bridge_has_default_ops());

	cam3ad_client_close(&cli);
	pthread_join(th, NULL);
	cam3ad_udc_dehaze_destroy(&sc.dz_ctx);
	(void)unlink(sc.shm_path);
	free(y); free(uv); free(tight); free(y_snap); free(uv_snap);
	printf("  [2B+2C] Live AF_UNIX + SHM UDC Bridge E2E (padded/tight/ROI/420v/fail-closed/parity) PASS\n");
}

int
main(void)
{
	test_2a_server_exec_and_init();
	test_2b_and_2c_live_af_unix_bridge();
	printf("GATE2_UDC_DEHAZE_RPC_ALL_PASS\n");
	return 0;
}
'''


GATE3_TSAN_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "redwood_camera.h"
#include "camera_isp.h"
#include "cam3ad_client.h"
#include "cam3ad/cam3ad_udc_dehaze.h"

static bionic_elf_module_t g_tsan_mod;

static void
tsan_stock_plane_fn(uint8_t *in_y, uint8_t *in_uv,
    int32_t width, int32_t height, int32_t *roi4,
    uint8_t *out_y, uint8_t *out_uv,
    float sat_max, float roi_reserve, float manual_add)
{
	(void)roi4; (void)sat_max; (void)roi_reserve; (void)manual_add;
	const size_t y_n = (size_t)width * (size_t)height;
	const size_t uv_n = y_n / 2u;
	for (size_t i = 0u; i < y_n; i++) {
		out_y[i] = (uint8_t)((in_y[i] + 13u) & 0xFFu);
	}
	for (size_t i = 0u; i < uv_n; i++) {
		out_uv[i] = (uint8_t)(in_uv[i] ^ 0x05u);
	}
}

static void
tsan_stock_contig_fn(uint8_t *in_nvx, int32_t width, int32_t height, int32_t *roi4,
    uint8_t *out_nvx, float sat_max, float roi_reserve, float manual_add)
{
	size_t y_n = (size_t)width * (size_t)height;
	tsan_stock_plane_fn(in_nvx, in_nvx + y_n, width, height, roi4,
	    out_nvx, out_nvx + y_n, sat_max, roi_reserve, manual_add);
}

bionic_elf_module_t *
bionic_elf_load(bionic_elf_ctx_t *ctx, const char *soname)
{
	(void)ctx;
	memset(&g_tsan_mod, 0, sizeof(g_tsan_mod));
	snprintf(g_tsan_mod.name, sizeof(g_tsan_mod.name), "%s", soname ? soname : "");
	return &g_tsan_mod;
}

void *
bionic_elf_sym(const bionic_elf_module_t *mod, const char *name)
{
	(void)mod;
	if (strcmp(name, NX_DEHAZE_SYM_NVX_WITH_ROI) == 0) return (void *)(uintptr_t)tsan_stock_contig_fn;
	if (strcmp(name, NX_DEHAZE_SYM_NVX_PLANE_WITH_ROI) == 0) return (void *)(uintptr_t)tsan_stock_plane_fn;
	return NULL;
}

static int
rd_all(int fd, void *buf, size_t len)
{
	uint8_t *p = (uint8_t *)buf;
	while (len > 0u) {
		ssize_t n = read(fd, p, len);
		if (n <= 0) return -1;
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

static int
wr_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	while (len > 0u) {
		ssize_t n = write(fd, p, len);
		if (n <= 0) return -1;
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

struct tsan_srv {
	char sock_path[96];
	char shm_path[96];
	int  ready_fd;
	int  total_calls;
	cam3ad_udc_dehaze_ctx_t dz_ctx;
};

static void *
tsan_srv_main(void *arg)
{
	struct tsan_srv *s = (struct tsan_srv *)arg;
	(void)unlink(s->sock_path);
	int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
	assert(lfd >= 0);
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", s->sock_path);
	assert(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
	assert(listen(lfd, 8) == 0);
	char go = 'G';
	assert(write(s->ready_fd, &go, 1) == 1);

	int served = 0;
	while (served < s->total_calls) {
		int cfd = accept(lfd, NULL, NULL);
		if (cfd < 0) break;
		while (served < s->total_calls) {
			cam3ad_msg_hdr_t hdr;
			if (rd_all(cfd, &hdr, sizeof(hdr)) != 0) break;
			assert(hdr.op == CAM3AD_OP_UDC_DEHAZE && hdr.payload_bytes == sizeof(cam3ad_udc_dehaze_req_t));
			cam3ad_udc_dehaze_req_t req;
			assert(rd_all(cfd, &req, sizeof(req)) == 0);

			int fd = open(s->shm_path, O_RDWR);
			assert(fd >= 0);
			uint8_t *shm = (uint8_t *)mmap(NULL, CAM3AD_UDC_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
			assert(shm != MAP_FAILED);
			cam3ad_udc_dehaze_resp_t resp;
			int rc = cam3ad_udc_dehaze_exec_req(&s->dz_ctx, &req, shm, CAM3AD_UDC_SHM_BYTES, 170u * 1024u, &resp);
			assert(rc == 0 && resp.used_stock_so == 1u);
			(void)munmap(shm, CAM3AD_UDC_SHM_BYTES);
			close(fd);

			cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_UDC_DEHAZE, sizeof(resp) };
			assert(wr_all(cfd, &rh, sizeof(rh)) == 0 && wr_all(cfd, &resp, sizeof(resp)) == 0);
			served++;
		}
		close(cfd);
	}
	close(lfd);
	(void)unlink(s->sock_path);
	return NULL;
}

static _Atomic int g_done_workers = 0;

struct worker_arg {
	int tid;
	int rounds;
};

static void *
tsan_worker_main(void *arg)
{
	struct worker_arg *wa = (struct worker_arg *)arg;
	const uint32_t W = 48u, H = 32u;
	const size_t YS = 64u, UVS = 64u;
	uint8_t *y = (uint8_t *)malloc(H * YS);
	uint8_t *uv = (uint8_t *)malloc((H / 2u) * UVS);
	assert(y && uv);

	for (int it = 0; it < wa->rounds; it++) {
		uint8_t seed_y = (uint8_t)(20u + (wa->tid * 31u + it * 7u) % 180u);
		uint8_t seed_uv = (uint8_t)(40u + (wa->tid * 17u + it * 11u) % 160u);
		memset(y, 0xCC, H * YS);
		memset(uv, 0x33, (H / 2u) * UVS);
		for (uint32_t r = 0u; r < H; r++) {
			memset(y + r * YS, seed_y, W);
		}
		for (uint32_t r = 0u; r < H / 2u; r++) {
			memset(uv + r * UVS, seed_uv, W);
		}
		struct isp_udc_stock_bridge_cfg cfg;
		memset(&cfg, 0, sizeof(cfg));
		cfg.preset = (it & 1) ? ISP_UDC_STOCK_PRESET_FAST : ISP_UDC_STOCK_PRESET_FULL;
		cfg.has_roi = ((it & 2) != 0);
		cfg.roi[0] = 4; cfg.roi[1] = 4; cfg.roi[2] = 40; cfg.roi[3] = 28;

		struct isp_udc_stock_bridge_result res;
		assert(isp_udc_stock_dehaze_nv12(NULL, &cfg, NULL, NULL, y, YS, uv, UVS, W, H, &res));
		assert(res.stock_so_rc == 0 && (res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0x08u);
		const uint8_t exp_y = (uint8_t)((seed_y + 13u) & 0xFFu);
		const uint8_t exp_uv = (uint8_t)(seed_uv ^ 0x05u);
		for (uint32_t r = 0u; r < H; r++) {
			for (uint32_t c = 0u; c < W; c++) assert(y[r * YS + c] == exp_y);
			for (size_t c = W; c < YS; c++) assert(y[r * YS + c] == 0xCCu);
		}
		for (uint32_t r = 0u; r < H / 2u; r++) {
			for (uint32_t c = 0u; c < W; c++) assert(uv[r * UVS + c] == exp_uv);
			for (size_t c = W; c < UVS; c++) assert(uv[r * UVS + c] == 0x33u);
		}
	}
	free(y);
	free(uv);
	atomic_fetch_add(&g_done_workers, 1);
	return NULL;
}

static void *
tsan_poller_main(void *arg)
{
	int target = *(int *)arg;
	uint64_t prev = 0u;
	while (atomic_load(&g_done_workers) < target) {
		struct isp_udc_stock_bridge_stats st;
		isp_udc_stock_bridge_get_stats(&st);
		assert(st.calls_total >= prev);
		prev = st.calls_total;
		assert(isp_udc_stock_bridge_has_default_ops());
	}
	return NULL;
}

int
main(void)
{
	const int NTHREADS = 4;
	const int ROUNDS = 15;
	isp_udc_stock_bridge_reset_stats();
	bionic_elf_ctx_t dummy_elf;
	memset(&dummy_elf, 0, sizeof(dummy_elf));

	int pfd[2];
	assert(pipe(pfd) == 0);
	struct tsan_srv s;
	memset(&s, 0, sizeof(s));
	snprintf(s.sock_path, sizeof(s.sock_path), "/tmp/w16_udc_tsan_%d.sock", (int)getpid());
	snprintf(s.shm_path, sizeof(s.shm_path), "/tmp/w16_udc_tsan_%d.shm", (int)getpid());
	s.ready_fd = pfd[1];
	s.total_calls = NTHREADS * ROUNDS;
	assert(cam3ad_udc_dehaze_init(&s.dz_ctx, &dummy_elf) == 0);

	pthread_t srv_th;
	assert(pthread_create(&srv_th, NULL, tsan_srv_main, &s) == 0);
	char go = 0;
	assert(read(pfd[0], &go, 1) == 1);
	close(pfd[0]); close(pfd[1]);

	struct cam3ad_client cli;
	cam3ad_client_init(&cli);
	cam3ad_client_set_ipc_paths(&cli, s.sock_path, NULL);
	snprintf(cli.udc_shm_path, sizeof(cli.udc_shm_path), "%s", s.shm_path);
	assert(isp_udc_stock_bridge_bind_rpc(cam3ad_client_udc_stock_rpc_nv12, &cli, NULL, NULL));

	pthread_t workers[4], poller;
	struct worker_arg wargs[4];
	int target = NTHREADS;
	assert(pthread_create(&poller, NULL, tsan_poller_main, &target) == 0);
	for (int i = 0; i < NTHREADS; i++) {
		wargs[i].tid = i;
		wargs[i].rounds = ROUNDS;
		assert(pthread_create(&workers[i], NULL, tsan_worker_main, &wargs[i]) == 0);
	}
	for (int i = 0; i < NTHREADS; i++) pthread_join(workers[i], NULL);
	pthread_join(poller, NULL);
	pthread_join(srv_th, NULL);

	struct isp_udc_stock_bridge_stats st;
	isp_udc_stock_bridge_get_stats(&st);
	assert(st.calls_total == (uint64_t)(NTHREADS * ROUNDS));
	assert(st.stock_so_ok == (uint64_t)(NTHREADS * ROUNDS));
	assert(st.stock_so_fail == 0u && st.c_fallback_count == 0u);
	assert(cli.ok_udc_dehaze == (uint32_t)(NTHREADS * ROUNDS));
	struct stat sb;
	assert(stat(s.shm_path, &sb) == 0 && sb.st_size == 0);

	assert(isp_udc_stock_bridge_bind_rpc(NULL, NULL, NULL, NULL));
	cam3ad_client_close(&cli);
	cam3ad_udc_dehaze_destroy(&s.dz_ctx);
	(void)unlink(s.shm_path);
	printf("GATE3_TSAN_4T_60RPC_ALL_PASS\n");
	return 0;
}
'''


def gate2_and_gate3_sanitizers() -> None:
    compilers = find_host_compilers()
    print(f"=== Gate 2 & Gate 3: Dual-Compiler ASan+LSan+UBSan & TSan ({[Path(c).name for c in compilers]}) ===")
    with tempfile.TemporaryDirectory(prefix="w16_udc_san_") as td:
        tdp = Path(td)
        host_inc = make_host_stub_inc(tdp)
        g2_c = tdp / "gate2.c"
        g3_c = tdp / "gate3.c"
        g2_c.write_text(GATE2_HARNESS_C, encoding="utf-8")
        g3_c.write_text(GATE3_TSAN_C, encoding="utf-8")

        srcs = [
            str(ROOT / "userland/camera_isp.c"),
            str(ROOT / "userland/cam3ad_client.c"),
            str(ROOT / "userland/cam3ad/cam3ad_udc_dehaze.c"),
        ]
        inc = [
            "-I", str(host_inc),
            "-I", str(ROOT / "patches/xnu-12377/added/bsd/sys"),
            "-I", str(ROOT / "patches/xnu-12377/added/bsd/dev"),
            "-I", str(ROOT / "userland"),
            "-I", str(ROOT / "userland/cam3ad"),
        ]

        asan_env = os.environ.copy()
        asan_env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
        asan_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        tsan_env = os.environ.copy()
        tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"

        for cc in compilers:
            tag = Path(cc).name.replace("+", "p")
            g2_bin = tdp / f"g2_{tag}"
            g3_bin = tdp / f"g3_{tag}"
            run([
                cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                "-DCAM_ISP_HOST_TEST=1",
                *inc, str(g2_c), *srcs, "-lm", "-lpthread", "-o", str(g2_bin),
            ])
            out2 = run([str(g2_bin)], env=asan_env).stdout
            assert "GATE2_UDC_DEHAZE_RPC_ALL_PASS" in out2
            print(f"  [PASS] Gate 2 ASan+LSan+UBSan ({tag})")

            run([
                cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                "-DCAM_ISP_HOST_TEST=1",
                *inc, str(g3_c), *srcs, "-lm", "-lpthread", "-o", str(g3_bin),
            ])
            out3 = run(wrap_setarch_r([str(g3_bin)]), env=tsan_env).stdout
            assert "GATE3_TSAN_4T_60RPC_ALL_PASS" in out3
            print(f"  [PASS] Gate 3 TSan 4T x 60 live AF_UNIX RPCs ({tag})")


GATE2B_W17_RECLAIM_C = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "cam3ad_mfnr_network.h"
#include "cam3ad_stock_opencl_shim.h"
#include "cam3ad_m3_m4_fusion.h"
#include "cam3ad_client.h"

static uint32_t g_init_calls = 0u;
static uint32_t g_rel_calls = 0u;
static uint32_t g_rel_mask = 0u;
static uint32_t g_s1_calls = 0u;
static int      g_dummy_res = 0x57;

static void mock_model_init(const char *xml, int32_t mode_id)
{
	(void)xml; (void)mode_id;
	g_init_calls++;
}
static void mock_model_release(int32_t mode_id)
{
	g_rel_calls++;
	if (mode_id >= 1 && mode_id < 31) g_rel_mask |= (1u << (uint32_t)mode_id);
}
static nx_mfnr_denoising_resource_t *mock_create_dn(
    int32_t mode, int32_t cam, int32_t w, int32_t h, int32_t nf, int32_t *iso,
    float bl, float wl, int32_t cfa, float ndg, float dg)
{
	(void)mode; (void)cam; (void)w; (void)h; (void)nf; (void)iso;
	(void)bl; (void)wl; (void)cfa; (void)ndg; (void)dg;
	return (nx_mfnr_denoising_resource_t *)&g_dummy_res;
}
static void mock_release_dn(nx_mfnr_denoising_resource_t *r) { (void)r; }
static void mock_denoise_s1(uint16_t *in_raw, nx_mfnr_denoising_resource_t *r, uint16_t *out_raw)
{
	(void)r;
	memcpy(out_raw, in_raw, 64u * 64u * sizeof(uint16_t));
	g_s1_calls++;
}
static void mock_denoise_s2(uint16_t **in_raws, nx_mfnr_denoising_resource_t *r, uint16_t *out_raw)
{
	(void)r;
	if (in_raws != NULL && in_raws[0] != NULL && out_raw != NULL) {
		memcpy(out_raw, in_raws[0], 64u * 64u * sizeof(uint16_t));
	}
	g_s1_calls++;
}

typedef struct {
	cam3ad_mfnr_ctx_t *mctx;
	uint32_t           cur_rss_kb;
	int                seq_step;
	int                rel_order;
	int                m4_order;
	uint32_t           m4_rss_kb_seen;
	uint32_t           m4_mask_seen;
} w17b_order_ctx_t;

static uint32_t w17b_cb_rss(void *u) { return ((w17b_order_ctx_t *)u)->cur_rss_kb; }
static bool     w17b_cb_warm(void *u) { (void)u; return false; }
static void     w17b_cb_release_m3(void *u)
{
	w17b_order_ctx_t *c = (w17b_order_ctx_t *)u;
	c->rel_order = ++c->seq_step;
	(void)cam3ad_mfnr_release_models(c->mctx);
	(void)cam3ad_ocl_svm_cache_purge();
	cam3ad_m3_trim_heap();
	c->cur_rss_kb = 80u * 1024u; /* simulate 240 MiB TFLite release + pressure relief */
}
static int w17b_cb_render_m4(void *u, const cam3ad_m3_mf_req_t *req,
    const cam3ad_m3_m4_handoff_t *hoff, const uint8_t *raw10, uint32_t raw10_bytes,
    uint8_t *nv12_out, uint32_t nv12_cap, uint32_t *out_bytes, uint32_t *out_stride, uint32_t *out_fmt)
{
	(void)hoff; (void)raw10; (void)raw10_bytes;
	w17b_order_ctx_t *c = (w17b_order_ctx_t *)u;
	c->m4_order = ++c->seq_step;
	c->m4_rss_kb_seen = c->cur_rss_kb;
	c->m4_mask_seen = c->mctx->loaded_modes_mask;
	c->cur_rss_kb += 125u * 1024u; /* M4 opens AFTER M3 released -> 80+125=205 MiB << 368 MiB! */
	uint32_t need = req->width * req->height * 3u / 2u;
	if (nv12_cap < need) return -1;
	memset(nv12_out, 0x80, need);
	*out_bytes = need; *out_stride = req->width; *out_fmt = 3u;
	return 0;
}

int
main(void)
{
	/* 1. MFNR cross-camera model release -> unloaded guard -> seamless lazy reload */
	cam3ad_mfnr_ops_t ops;
	memset(&ops, 0, sizeof(ops));
	ops.model_init_with_xml = mock_model_init;
	ops.model_release = mock_model_release;
	ops.create_dn_res = mock_create_dn;
	ops.release_dn_res = mock_release_dn;
	ops.network_denoise_in_raw = mock_denoise_s1;
	ops.mfnr_network_denoise_in_raw = mock_denoise_s2;

	cam3ad_mfnr_ctx_t mctx;
	assert(cam3ad_mfnr_init_with_ops(&mctx, &ops, "/fake/mfnr.xml", NX_MFNR_MODE_NORMAL) == 0);
	assert(cam3ad_mfnr_ensure_mode(&mctx, "/fake/mfnr_night.xml", NX_MFNR_MODE_NIGHT) == 0);
	assert(g_init_calls == 2u);
	assert(cam3ad_mfnr_mode_is_loaded(&mctx, NX_MFNR_MODE_NORMAL));
	assert(cam3ad_mfnr_mode_is_loaded(&mctx, NX_MFNR_MODE_NIGHT));

	/* Cross-camera switch Rear -> Front UDC releases both models while keeping ELF loaded */
	assert(cam3ad_mfnr_release_models(&mctx) == 2u);
	assert(g_rel_calls == 2u && g_rel_mask == ((1u << NX_MFNR_MODE_NORMAL) | (1u << NX_MFNR_MODE_NIGHT)));
	assert(mctx.initialized && !mctx.model_loaded && mctx.loaded_modes_mask == 0u && mctx.model_releases == 2u);
	assert(cam3ad_mfnr_release_models(&mctx) == 0u); /* idempotent */

	/* Calling Stage 1 while unloaded MUST fail-closed (-3) instead of invoking Stock .so with released model! */
	uint16_t *raw_in  = (uint16_t *)calloc(64u * 64u, sizeof(uint16_t));
	uint16_t *raw_out = (uint16_t *)calloc(64u * 64u, sizeof(uint16_t));
	assert(raw_in && raw_out);
	cam3ad_mfnr_frame_desc_t desc;
	memset(&desc, 0, sizeof(desc));
	desc.camera_id = 0; desc.mode_id = NX_MFNR_MODE_NIGHT;
	desc.width = 64; desc.height = 64; desc.num_frames = 1; desc.iso[0] = 800;
	desc.black_level = 64.0f; desc.white_level = 1023.0f; desc.cfa = 0;
	desc.network_input_depth_gain = 1.0f; desc.depth_gain = 1.0f;
	assert(cam3ad_mfnr_run_stage1_single(&mctx, &desc, raw_in, raw_out) == -3);
	assert(g_s1_calls == 0u);

	/* Seamless reload on return to Rear Night -> executes cleanly! */
	assert(cam3ad_mfnr_ensure_mode(&mctx, "/fake/mfnr_night.xml", NX_MFNR_MODE_NIGHT) == 0);
	assert(g_init_calls == 3u && cam3ad_mfnr_mode_is_loaded(&mctx, NX_MFNR_MODE_NIGHT));
	assert(cam3ad_mfnr_run_stage1_single(&mctx, &desc, raw_in, raw_out) == 0);
	assert(g_s1_calls == 1u);
	free(raw_in);
	free(raw_out);
	cam3ad_mfnr_destroy(&mctx);

	/* 2. OpenCL SVM cache purge safety (0 bytes left idle, does not disturb active job scope) */
	cam3ad_ocl_job_scope_begin();
	assert(cam3ad_ocl_svm_cache_purge() == 0ULL);
	cam3ad_ocl_job_scope_end();
	assert(cam3ad_ocl_svm_cache_purge() == 0ULL);
	assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);
	cam3ad_stock_opencl_stats_t ocl_st;
	cam3ad_stock_opencl_get_stats(&ocl_st);
	assert(ocl_st.svm_live_bytes == 0ULL);

	/* 3. cam3ad_client_release_m4_shm unmaps M4 SHM without dropping socket fd */
	struct cam3ad_client cli;
	cam3ad_client_init(&cli);
	cli.fd = 42; /* synthetic sentinel: must NOT be closed or overwritten */
	char tmp_shm[96];
	snprintf(tmp_shm, sizeof(tmp_shm), "/tmp/w17_m4rel_%d.shm", (int)getpid());
	int fd = open(tmp_shm, O_RDWR | O_CREAT | O_TRUNC, 0600);
	assert(fd >= 0 && ftruncate(fd, 4096) == 0);
	void *mp = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	assert(mp != MAP_FAILED);
	cli.m4_shm = (uint8_t *)mp;
	cli.m4_shm_len = 4096u;
	cli.m4_shm_fd = fd;
	cam3ad_client_release_m4_shm(&cli);
	assert(cli.m4_shm == NULL && cli.m4_shm_len == 0u && cli.m4_shm_fd == -1);
	assert(cli.fd == 42);
	cli.fd = -1;
	cam3ad_client_release_m4_shm(&cli); /* idempotent */
	cam3ad_client_release_m4_shm(NULL);
	(void)unlink(tmp_shm);

	/* 4. cam3ad_m3_format_diag_json Wave 17 Stock-SO & Jetsam <368 MiB audit keys */
	cam3ad_m3_diag_snapshot_t snap;
	memset(&snap, 0, sizeof(snap));
	snap.m3_ready = true; snap.m4_ready = true;
	snap.daemon_ping_ok = true; snap.daemon_m3_status_ok = true;
	snap.daemon_m3.mfnr_ready = 1u; snap.daemon_m3.udc_ready = 1u;
	snap.daemon_m3.cur_rss_kb = 280u * 1024u;
	snap.daemon_m3.svm_live_kb = 0u;
	snap.daemon_m3.svm_peak_kb = 4096u;
	snap.daemon_m3.udc_frames_served = 7u;
	char jbuf[4096];
	assert(cam3ad_m3_format_diag_json(&snap, jbuf, sizeof(jbuf)) > 0);
	assert(strstr(jbuf, "\"jetsam_safe_mb\": 368") != NULL);
	assert(strstr(jbuf, "\"stock_so_default\": true") != NULL);
	assert(strstr(jbuf, "\"daemon_udc_frames\": 7") != NULL);
	assert(strstr(jbuf, "\"daemon_svm_peak_kb\": 4096") != NULL);
	assert(strstr(jbuf, "\"daemon_within_safe_jetsam\": true") != NULL);

	/* Exceeding 368 MiB OR non-zero svm_live_kb flips daemon_within_safe_jetsam -> false */
	snap.daemon_m3.cur_rss_kb = 370u * 1024u;
	assert(cam3ad_m3_format_diag_json(&snap, jbuf, sizeof(jbuf)) > 0);
	assert(strstr(jbuf, "\"daemon_within_safe_jetsam\": false") != NULL);
	snap.daemon_m3.cur_rss_kb = 200u * 1024u;
	snap.daemon_m3.svm_live_kb = 512u;
	assert(cam3ad_m3_format_diag_json(&snap, jbuf, sizeof(jbuf)) > 0);
	assert(strstr(jbuf, "\"daemon_within_safe_jetsam\": false") != NULL);

	/* 5. Wave 17b (#117): Strict single-mode switch (NEVER Day mode=1 + Night mode=2 together!) */
	g_init_calls = 0u; g_rel_calls = 0u; g_rel_mask = 0u; g_s1_calls = 0u;
	cam3ad_mfnr_ctx_t sctx;
	assert(cam3ad_mfnr_init_with_ops(&sctx, &ops, "/fake/mfnr.xml", NX_MFNR_MODE_NORMAL) == 0);
	assert(sctx.loaded_modes_mask == (1u << NX_MFNR_MODE_NORMAL));
	/* Switching NORMAL -> NIGHT MUST release NORMAL before loading NIGHT (0 dual-mode overlap!) */
	assert(cam3ad_mfnr_switch_single_mode(&sctx, "/fake/mfnr_night.xml", NX_MFNR_MODE_NIGHT) == 0);
	assert(g_rel_calls == 1u && g_rel_mask == (1u << NX_MFNR_MODE_NORMAL));
	assert(sctx.loaded_modes_mask == (1u << NX_MFNR_MODE_NIGHT) && sctx.mode_id == NX_MFNR_MODE_NIGHT);
	/* Idempotent re-switch to NIGHT does 0 extra release/init */
	assert(cam3ad_mfnr_switch_single_mode(&sctx, "/fake/mfnr_night.xml", NX_MFNR_MODE_NIGHT) == 0);
	assert(g_rel_calls == 1u && g_init_calls == 2u);
	/* Switching NIGHT -> NORMAL releases NIGHT first */
	assert(cam3ad_mfnr_switch_single_mode(&sctx, "/fake/mfnr.xml", NX_MFNR_MODE_NORMAL) == 0);
	assert(g_rel_calls == 2u && sctx.loaded_modes_mask == (1u << NX_MFNR_MODE_NORMAL));

	/* 6. Wave 17b (#117): Calibrated Stock-SO Jetsam pred planner (< 368 MiB & keeps multi-frame active) */
	cam3ad_m3_jetsam_plan_t p_stock, p_faulted, p_ocl;
	assert(cam3ad_m3_plan_jetsam_budget_ex(4096u, 3072u, 5u, 0u, CAM3AD_M3_ROUTE_STAGE2_MFNR,
	    62u * 1024u, false, 384u, 512u, CAM3AD_M3_STOCK_SO_EXTRA_MB, &p_stock) == 0);
	assert(p_stock.route == CAM3AD_M3_ROUTE_STAGE2_MFNR);
	assert(p_stock.eff_normal_frames == 3u && p_stock.frames_capped);
	assert(p_stock.predicted_peak_mb == 363u && p_stock.predicted_peak_mb < CAM3AD_M3_JETSAM_SAFE_TARGET_MB);
	/* Already faulted 120 MiB into cur_rss (62+120=182 MiB, extra=0) yields identical pred=363 MiB */
	assert(cam3ad_m3_plan_jetsam_budget_ex(4096u, 3072u, 5u, 0u, CAM3AD_M3_ROUTE_STAGE2_MFNR,
	    182u * 1024u, false, 384u, 512u, 0u, &p_faulted) == 0);
	assert(p_faulted.eff_normal_frames == 3u && p_faulted.predicted_peak_mb == 363u);
	/* Pure-OCL wrapper preserves exact Wave 1..16 contract (190 MiB warm M4, 8F -> 366 MiB) */
	assert(cam3ad_m3_plan_jetsam_budget(4096u, 3072u, 8u, 0u, CAM3AD_M3_ROUTE_STAGE2_MFNR,
	    190u * 1024u, true, 384u, 512u, &p_ocl) == 0);
	assert(p_ocl.need_park_m4_warm && p_ocl.eff_normal_frames == 8u && p_ocl.predicted_peak_mb == 366u);

	/* 7. Wave 17b (#117): End-to-end M3 -> release_m3_session -> M4 strict non-overlapping ordering */
	{
		w17b_order_ctx_t octx;
		memset(&octx, 0, sizeof(octx));
		octx.mctx = &sctx;
		octx.cur_rss_kb = 62u * 1024u;
		cam3ad_m3_m4_fusion_ops_t fops;
		memset(&fops, 0, sizeof(fops));
		fops.user_ctx = &octx;
		fops.get_rss_kb = w17b_cb_rss;
		fops.is_m4_warm_active = w17b_cb_warm;
		fops.stock_mfnr_ctx = &sctx;
		fops.render_m4_still = w17b_cb_render_m4;
		fops.release_m3_session = w17b_cb_release_m3;
		fops.stock_so_extra_mb = CAM3AD_M3_STOCK_SO_EXTRA_MB;

		const uint32_t W = 64u, H = 64u, ST = 80u, SLOTB = ST * H;
		uint8_t *shm = (uint8_t *)calloc(3u, SLOTB);
		uint8_t *nv12 = (uint8_t *)calloc(1u, W * H * 3u / 2u);
		assert(shm && nv12);
		cam3ad_m3_mf_req_t mreq;
		memset(&mreq, 0, sizeof(mreq));
		mreq.width = W; mreq.height = H; mreq.stride = ST;
		mreq.black_level = 64u; mreq.white_level = 1023u;
		mreq.num_normal = 3u; mreq.total_shm_bytes = 3u * SLOTB;
		mreq.adrc_gain = 1.0f; mreq.hdr_gain = 1.0f;
		for (uint32_t i = 0u; i < 3u; i++) {
			mreq.slots[i].shm_offset = i * SLOTB;
			mreq.slots[i].byte_length = SLOTB;
			mreq.slots[i].sensor_gain = 4.0f;
			mreq.slots[i].digital_gain = 1.0f;
			mreq.slots[i].iso = 800;
		}
		cam3ad_m3_mf_resp_t mresp;
		assert(cam3ad_m3_m4_execute_multiframe(&fops, &mreq, shm, 3u * SLOTB, nv12, W * H * 3u / 2u, &mresp) == 0);
		assert(mresp.status == 0);
		assert((mresp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u);
		assert((mresp.resp_flags & CAM3AD_M3_RESP_F_USED_M4_ICP) != 0u);
		assert((mresp.resp_flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK) != 0u);
		/* Strict ordering proof: release_m3_session MUST run BEFORE M4 opens! */
		assert(octx.rel_order == 1 && octx.m4_order == 2);
		assert(octx.m4_mask_seen == 0u); /* 0 M3 models resident when M4 opens! */
		assert(octx.m4_rss_kb_seen == 80u * 1024u);
		assert(mresp.peak_rss_kb <= 205u * 1024u); /* << 368 MiB! */
		assert(sctx.loaded_modes_mask == 0u && !sctx.model_loaded);
		free(shm);
		free(nv12);
	}
	cam3ad_mfnr_destroy(&sctx);

	printf("GATE2B_W17_CROSS_CAM_RECLAIM_AUDIT_PASS\n");
	return 0;
}
"""


def gate2b_w17_cross_camera_reclaim() -> None:
    compilers = find_host_compilers()
    print(f"=== Gate 2B (Wave 17): Cross-Camera Jetsam Reclamation & Stock-SO Lifecycle ({[Path(c).name for c in compilers]}) ===")
    with tempfile.TemporaryDirectory(prefix="w17_reclaim_") as td:
        tdp = Path(td)
        host_inc = make_host_stub_inc(tdp)
        src_c = tdp / "gate2b_w17.c"
        src_c.write_text(GATE2B_W17_RECLAIM_C, encoding="utf-8")

        cam3ad = ROOT / "userland/cam3ad"
        srcs = [
            str(cam3ad / "cam3ad_mfnr_network.c"),
            str(cam3ad / "cam3ad_stock_opencl_shim.c"),
            str(cam3ad / "cam3ad_m3_m4_fusion.c"),
            str(cam3ad / "bionic_elf.c"),
            str(cam3ad / "bionic_shims.c"),
            str(ROOT / "userland/cam3ad_client.c"),
        ]
        inc = [
            "-I", str(host_inc),
            "-I", str(ROOT / "patches/xnu-12377/added/bsd/sys"),
            "-I", str(ROOT / "patches/xnu-12377/added/bsd/dev"),
            "-I", str(ROOT / "patches/xnu-12377/added/bsd"),
            "-I", str(ROOT / "userland"),
            "-I", str(cam3ad),
        ]
        asan_env = os.environ.copy()
        asan_env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
        asan_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

        for cc in compilers:
            tag = Path(cc).name.replace("+", "p")
            exe = tdp / f"g2b_{tag}"
            run([
                cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                *inc, str(src_c), *srcs, "-lm", "-lz", "-lpthread", "-o", str(exe),
            ])
            out = run([str(exe)], env=asan_env).stdout
            assert "GATE2B_W17_CROSS_CAM_RECLAIM_AUDIT_PASS" in out
            print(f"  [PASS] Gate 2B ASan+LSan+UBSan ({tag}): MFNR release/reload + SVM purge + M4 SHM release + diag-json")




GATE2C_W18_BURST_SVM_M4_C = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cam3ad_mfnr_network.h"
#include "cam3ad_stock_opencl_shim.h"
#include "cam3ad_m3_m4_fusion.h"
#include "cam3ad_udc_dehaze.h"
#include "cam3ad_m2_cdm.h"

typedef void *(*w18_clSVMAlloc_fn)(void *, uint64_t, size_t, uint32_t);
typedef void  (*w18_clSVMFree_fn)(void *, void *);

static uint32_t g_w18_inits = 0u;
static uint32_t g_w18_rels = 0u;
static uint32_t g_w18_active_mask = 0u;
static uint32_t g_w18_max_concurrent_modes = 0u;
static uint32_t g_w18_s2_runs = 0u;
static uint32_t g_w18_udc_runs = 0u;

static uint32_t
popcnt32(uint32_t x)
{
	uint32_t c = 0u;
	while (x) { c += (x & 1u); x >>= 1; }
	return c;
}

static void
w18_mock_model_init(const char *xml, int32_t mode)
{
	(void)xml;
	g_w18_inits++;
	if (mode >= 1 && mode < 31) g_w18_active_mask |= (1u << (uint32_t)mode);
	uint32_t p = popcnt32(g_w18_active_mask);
	if (p > g_w18_max_concurrent_modes) g_w18_max_concurrent_modes = p;
}

static void
w18_mock_model_release(int32_t mode)
{
	g_w18_rels++;
	if (mode >= 1 && mode < 31) g_w18_active_mask &= ~(1u << (uint32_t)mode);
}

static nx_mfnr_denoising_resource_t *
w18_mock_create_dn(int32_t mode, int32_t cam_id, int32_t w, int32_t h, int32_t n,
                   int32_t *iso, float bl, float wl, int32_t cfa, float ndg, float dg)
{
	(void)mode; (void)cam_id; (void)n; (void)iso; (void)bl; (void)wl; (void)cfa; (void)ndg; (void)dg;
	nx_mfnr_denoising_resource_t *r = (nx_mfnr_denoising_resource_t *)calloc(1u, sizeof(*r));
	assert(r != NULL);
	r->width = w; r->height = h;
	return r;
}

static void w18_mock_release_dn(nx_mfnr_denoising_resource_t *r) { free(r); }

static void
w18_mock_s1(uint16_t *in_raw, nx_mfnr_denoising_resource_t *r, uint16_t *out_raw)
{
	memcpy(out_raw, in_raw, (size_t)r->width * (size_t)r->height * sizeof(uint16_t));
}

static void
w18_mock_s2(uint16_t **frames, nx_mfnr_denoising_resource_t *r, uint16_t *out_raw)
{
	g_w18_s2_runs++;
	/* Exercise real OpenCL SVM slab alloc/free inside Stock MFNR call to verify 0 leaks + cache reuse */
	w18_clSVMAlloc_fn fn_alloc = (w18_clSVMAlloc_fn)(uintptr_t)cam3ad_stock_opencl_lookup_sym("clSVMAlloc");
	w18_clSVMFree_fn  fn_free  = (w18_clSVMFree_fn)(uintptr_t)cam3ad_stock_opencl_lookup_sym("clSVMFree");
	assert(fn_alloc != NULL && fn_free != NULL);
	void *s0 = fn_alloc(NULL, 0u, 256u * 1024u, 64u);
	void *s1 = fn_alloc(NULL, 0u, 128u * 1024u, 64u);
	assert(s0 != NULL && s1 != NULL);
	memset(s0, 0x5a, 1024u);
	fn_free(NULL, s0);
	void *s2 = fn_alloc(NULL, 0u, 240u * 1024u, 64u); /* best-fit hit on 256 KiB slab! */
	assert(s2 == s0);
	fn_free(NULL, s2);
	fn_free(NULL, s1);
	memcpy(out_raw, frames[0], (size_t)r->width * (size_t)r->height * sizeof(uint16_t));
}

static void
w18_mock_udc_plane(uint8_t *in_y, uint8_t *in_uv, int32_t w, int32_t h,
                   int32_t *roi, uint8_t *out_y, uint8_t *out_uv,
                   float sat, float rres, float madd)
{
	(void)in_y; (void)in_uv; (void)out_uv; (void)sat; (void)rres; (void)madd; (void)roi;
	g_w18_udc_runs++;
	if (w > 0 && h > 0 && out_y != NULL) out_y[0] ^= 1u;
}

static void
w18_mock_udc_contig(uint8_t *in_nvx, int32_t w, int32_t h, int32_t *roi,
                    uint8_t *out_nvx, float sat, float rres, float madd)
{
	size_t yn = (size_t)w * (size_t)h;
	w18_mock_udc_plane(in_nvx, in_nvx + yn, w, h, roi, out_nvx, out_nvx + yn, sat, rres, madd);
}

typedef struct {
	cam3ad_mfnr_ctx_t *mctx;
	uint32_t           cur_rss_kb;
	uint32_t           peak_rss_kb;
	bool               m4_warm;
	uint32_t           m4_renders;
	uint32_t           m3_releases;
} w18_burst_sim_t;

static uint32_t w18_cb_rss(void *u) { return ((w18_burst_sim_t *)u)->cur_rss_kb; }
static bool     w18_cb_warm(void *u) { return ((w18_burst_sim_t *)u)->m4_warm; }

static int
w18_cb_park(void *u)
{
	w18_burst_sim_t *s = (w18_burst_sim_t *)u;
	if (s->m4_warm) {
		s->m4_warm = false;
		if (s->cur_rss_kb >= 120u * 1024u) s->cur_rss_kb -= 120u * 1024u;
	}
	return 0;
}

static void
w18_cb_rel_m3(void *u)
{
	w18_burst_sim_t *s = (w18_burst_sim_t *)u;
	uint32_t rel = cam3ad_mfnr_release_models(s->mctx);
	(void)cam3ad_ocl_svm_cache_purge();
	if (rel > 0u) {
		s->m3_releases += rel;
		if (s->cur_rss_kb >= 120u * 1024u) s->cur_rss_kb -= 120u * 1024u;
	}
}

static int
w18_cb_render_m4(void *u, const cam3ad_m3_mf_req_t *orig_req, const cam3ad_m3_m4_handoff_t *hoff,
                 const uint8_t *fused_raw10, uint32_t fused_bytes, uint8_t *nv12_out, uint32_t nv12_cap,
                 uint32_t *out_bytes, uint32_t *out_stride, uint32_t *out_fmt)
{
	(void)hoff; (void)fused_raw10; (void)fused_bytes;
	w18_burst_sim_t *s = (w18_burst_sim_t *)u;
	/* M3 model MUST already be released before M4 opens (+120 MiB) -> strict < 368 MiB! */
	assert(s->mctx->loaded_modes_mask == 0u && !s->mctx->model_loaded);
	assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);
	if (!s->m4_warm) {
		s->m4_warm = true;
		s->cur_rss_kb += 120u * 1024u;
	}
	if (s->cur_rss_kb > s->peak_rss_kb) s->peak_rss_kb = s->cur_rss_kb;
	assert(s->cur_rss_kb < CAM3AD_M3_JETSAM_SAFE_TARGET_MB * 1024u);
	s->m4_renders++;
	uint32_t need = orig_req->width * orig_req->height * 3u / 2u;
	assert(nv12_cap >= need);
	memset(nv12_out, 0x80, need);
	*out_bytes = need; *out_stride = orig_req->width; *out_fmt = 3u;
	return 0;
}

typedef struct {
	w18_clSVMAlloc_fn fn_alloc;
	w18_clSVMFree_fn  fn_free;
	int               tid;
} w18_tsan_arg_t;

static void *
w18_tsan_worker(void *arg)
{
	w18_tsan_arg_t *a = (w18_tsan_arg_t *)arg;
	for (int i = 0; i < 400; i++) {
		size_t sz = (size_t)(65536u + ((uint32_t)((i + a->tid) & 3) * 32768u));
		void *p = a->fn_alloc(NULL, 0u, sz, 64u);
		if (p != NULL) {
			((uint8_t *)p)[0] = (uint8_t)(i & 0xff);
			a->fn_free(NULL, p);
		}
		cam3ad_stock_opencl_stats_t st;
		cam3ad_stock_opencl_get_stats(&st);
		cam3ad_m2_sensor_profile_t prof;
		assert(cam3ad_m2_get_sensor_profile((uint32_t)(i & 3), &prof));
		assert(prof.sensor_id == (uint32_t)(i & 3));
		if ((i & 31) == 0) {
			char jbuf[4096];
			assert(cam3ad_m3_format_diag_json(NULL, jbuf, sizeof(jbuf)) > 0);
		}
	}
	return NULL;
}

int
main(void)
{
	cam3ad_stock_opencl_reset_stats();
	cam3ad_stock_opencl_set_mem_limit(0u);

	/* ---- 1. 5x Continuous Burst + Day(mode=1) <-> Night(mode=2) <-> Front UDC Round-Trip ---- */
	cam3ad_mfnr_ops_t mops;
	memset(&mops, 0, sizeof(mops));
	mops.model_init_with_xml = w18_mock_model_init;
	mops.model_release = w18_mock_model_release;
	mops.create_dn_res = w18_mock_create_dn;
	mops.release_dn_res = w18_mock_release_dn;
	mops.network_denoise_in_raw = w18_mock_s1;
	mops.mfnr_network_denoise_in_raw = w18_mock_s2;

	cam3ad_mfnr_ctx_t mctx;
	assert(cam3ad_mfnr_init_with_ops(&mctx, &mops, NULL, NX_MFNR_MODE_NORMAL) == 0);
	assert(!mctx.model_loaded && mctx.loaded_modes_mask == 0u && mctx.model_inits == 0u);

	cam3ad_udc_dehaze_ctx_t uctx;
	cam3ad_udc_dehaze_ops_t uops = { w18_mock_udc_contig, w18_mock_udc_plane };
	assert(cam3ad_udc_dehaze_init_with_ops(&uctx, &uops) == 0);

	w18_burst_sim_t sim;
	memset(&sim, 0, sizeof(sim));
	sim.mctx = &mctx;
	sim.cur_rss_kb = 64u * 1024u;
	sim.peak_rss_kb = sim.cur_rss_kb;

	cam3ad_m3_m4_fusion_ops_t fops;
	memset(&fops, 0, sizeof(fops));
	fops.user_ctx = &sim;
	fops.get_rss_kb = w18_cb_rss;
	fops.is_m4_warm_active = w18_cb_warm;
	fops.park_m4_warm = w18_cb_park;
	fops.stock_mfnr_ctx = &mctx;
	fops.render_m4_still = w18_cb_render_m4;
	fops.release_m3_session = w18_cb_rel_m3;
	fops.stock_so_extra_mb = CAM3AD_M3_STOCK_SO_EXTRA_MB;

	const uint32_t W = 64u, H = 64u, ST = 80u, SLOTB = ST * H;
	uint8_t *shm = (uint8_t *)calloc(3u, SLOTB);
	uint8_t *nv12 = (uint8_t *)calloc(1u, W * H * 3u / 2u);
	assert(shm && nv12);

	/* 5x Day burst + Night + Day + 2x back-to-back Front UDC (9 total shots!) */
	const int32_t seq_modes[7] = {
		NX_MFNR_MODE_NORMAL, NX_MFNR_MODE_NORMAL, NX_MFNR_MODE_NORMAL,
		NX_MFNR_MODE_NORMAL, NX_MFNR_MODE_NORMAL,
		NX_MFNR_MODE_NIGHT,  NX_MFNR_MODE_NORMAL,
	};
	for (uint32_t k = 0u; k < 7u; k++) {
		/* Park warm M4 before loading single-mode MFNR (+120 MiB) */
		(void)w18_cb_park(&sim);
		const char *xml = (seq_modes[k] == NX_MFNR_MODE_NIGHT) ? "/fake/night.xml" : "/fake/day.xml";
		assert(cam3ad_mfnr_switch_single_mode(&mctx, xml, seq_modes[k]) == 0);
		sim.cur_rss_kb += 120u * 1024u;
		if (sim.cur_rss_kb > sim.peak_rss_kb) sim.peak_rss_kb = sim.cur_rss_kb;
		assert(g_w18_max_concurrent_modes == 1u); /* NEVER dual-mode overlap! */
		assert(sim.cur_rss_kb < CAM3AD_M3_JETSAM_SAFE_TARGET_MB * 1024u);

		cam3ad_m3_mf_req_t mreq;
		memset(&mreq, 0, sizeof(mreq));
		mreq.frame_id = k + 1u;
		mreq.camera_id = (k == 4u) ? 2u : 0u; /* burst #5 tests OV50D40 UW cam_id=2 */
		mreq.width = W; mreq.height = H; mreq.stride = ST;
		mreq.black_level = 64u; mreq.white_level = 1023u;
		mreq.num_normal = 3u; mreq.total_shm_bytes = 3u * SLOTB;
		mreq.adrc_gain = 1.0f; mreq.hdr_gain = 1.0f;
		if (seq_modes[k] == NX_MFNR_MODE_NIGHT) mreq.flags |= CAM3AD_M3_MF_F_NIGHT_MODE;
		for (uint32_t i = 0u; i < 3u; i++) {
			mreq.slots[i].shm_offset = i * SLOTB;
			mreq.slots[i].byte_length = SLOTB;
			mreq.slots[i].sensor_gain = 4.0f;
			mreq.slots[i].digital_gain = 1.0f;
			mreq.slots[i].iso = 800;
		}
		cam3ad_m3_mf_resp_t mresp;
		assert(cam3ad_m3_m4_execute_multiframe(&fops, &mreq, shm, 3u * SLOTB, nv12, W * H * 3u / 2u, &mresp) == 0);
		assert(mresp.status == 0);
		assert((mresp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u);
		assert((mresp.resp_flags & CAM3AD_M3_RESP_F_USED_M4_ICP) != 0u);
		assert((mresp.resp_flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK) != 0u);
		assert((mresp.resp_flags & CAM3AD_M3_RESP_F_STOCK_SO_FAILED) == 0u);
		assert(mresp.peak_rss_kb < CAM3AD_M3_JETSAM_SAFE_TARGET_MB * 1024u);

		/* After Night (#5) and final Day (#6), run back-to-back Front UDC libdehaze_nvx.so! */
		if (k == 5u || k == 6u) {
			(void)w18_cb_park(&sim);
			w18_cb_rel_m3(&sim);
			assert(sim.cur_rss_kb < CAM3AD_M3_JETSAM_SAFE_TARGET_MB * 1024u);
			cam3ad_udc_dehaze_req_t ureq;
			memset(&ureq, 0, sizeof(ureq));
			ureq.frame_id = 100u + k;
			ureq.width = W; ureq.height = H; ureq.stride = W;
			ureq.total_bytes = W * H * 3u / 2u;
			ureq.roi_left = -1; ureq.roi_top = -1; ureq.roi_right = -1; ureq.roi_bottom = -1;
			cam3ad_udc_dehaze_resp_t uresp;
			assert(cam3ad_udc_dehaze_exec_req(&uctx, &ureq, nv12, W * H * 3u / 2u, sim.cur_rss_kb, &uresp) == 0);
			assert(uresp.status == 0 && uresp.used_stock_so == 0u && uresp.frames_processed >= 1u);
		}
	}
	assert(g_w18_s2_runs == 7u && g_w18_udc_runs == 2u && sim.m4_renders == 7u);
	assert(mctx.model_inits == 7u && mctx.model_releases == 7u);
	assert(g_w18_max_concurrent_modes == 1u);
	assert(sim.peak_rss_kb < CAM3AD_M3_JETSAM_SAFE_TARGET_MB * 1024u);

	/* Explicit failure telemetry: bad mode/NULL xml MUST set last_init_rc < 0 (no silent rc=0!) */
	assert(cam3ad_mfnr_ensure_mode(&mctx, NULL, NX_MFNR_MODE_NIGHT) == -3);
	assert(mctx.last_init_rc == -3);
	assert(cam3ad_mfnr_switch_single_mode(&mctx, "/fake/day.xml", 99) == -2);
	assert(mctx.last_init_rc == -2);
	/* Direct Day -> Night live mode switch increments mode_switches */
	assert(cam3ad_mfnr_switch_single_mode(&mctx, "/fake/day.xml", NX_MFNR_MODE_NORMAL) == 0);
	assert(cam3ad_mfnr_switch_single_mode(&mctx, "/fake/night.xml", NX_MFNR_MODE_NIGHT) == 0);
	assert(mctx.mode_switches == 1u && mctx.last_init_rc == 0);
	assert(cam3ad_mfnr_release_models(&mctx) == 1u);

	free(shm);
	free(nv12);
	cam3ad_udc_dehaze_destroy(&uctx);
	cam3ad_mfnr_destroy(&mctx);

	/* ---- 2. OpenCL SVM Slab Cache: LRU Eviction, Physical Budget Guard & Double-Free Safety ---- */
	w18_clSVMAlloc_fn fn_alloc = (w18_clSVMAlloc_fn)(uintptr_t)cam3ad_stock_opencl_lookup_sym("clSVMAlloc");
	w18_clSVMFree_fn  fn_free  = (w18_clSVMFree_fn)(uintptr_t)cam3ad_stock_opencl_lookup_sym("clSVMFree");
	assert(fn_alloc != NULL && fn_free != NULL);
	cam3ad_stock_opencl_reset_stats();
	cam3ad_stock_opencl_set_mem_limit(1024u * 1024u); /* 1 MiB strict physical cap */
	cam3ad_ocl_job_scope_begin();

	/* Allocate cold slab A (256 KiB) and hot slab B (512 KiB); free A first (older), then B (hotter) */
	void *pA = fn_alloc(NULL, 0u, 256u * 1024u, 64u);
	void *pB = fn_alloc(NULL, 0u, 512u * 1024u, 64u);
	assert(pA != NULL && pB != NULL);
	fn_free(NULL, pA); /* seq=1 (older/cold) */
	fn_free(NULL, pB); /* seq=2 (newer/hot), cache = 768 KiB */
	/* Double-free guard on already-cached pointer pA must NOT crash or double-free! */
	fn_free(NULL, pA);
	assert(cam3ad_ocl_svm_cache_bytes() == 768u * 1024u);

	/* Allocate 400 KiB fresh (misses 256 KiB too small, 512 KiB > 1.25*400=500 KiB slack):
	 * phys_live=400 KiB -> avail for cache = 624 KiB -> LRU evicts cold pA (256 KiB) & KEEPS hot pB (512 KiB)! */
	void *pC = fn_alloc(NULL, 0u, 400u * 1024u, 64u);
	assert(pC != NULL);
	assert(cam3ad_ocl_svm_cache_bytes() == 512u * 1024u);
	fn_free(NULL, pC);
	/* Requesting 512 KiB hits hot pB immediately! */
	void *pB2 = fn_alloc(NULL, 0u, 512u * 1024u, 64u);
	assert(pB2 == pB);
	fn_free(NULL, pB2);

	/* Physical budget guard: slab of 600 KiB cached, requesting 450 KiB misses & evicts 600 KiB */
	cam3ad_ocl_job_scope_end();
	assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);
	cam3ad_ocl_job_scope_begin();
	void *p600 = fn_alloc(NULL, 0u, 600u * 1024u, 64u);
	assert(p600 != NULL);
	fn_free(NULL, p600);
	void *p500a = fn_alloc(NULL, 0u, 500u * 1024u, 64u); /* recycles p600: phys_live=600 KiB */
	assert(p500a == p600);
	fn_free(NULL, p500a); /* p600 back in cache */
	void *p450 = fn_alloc(NULL, 0u, 450u * 1024u, 64u); /* 600 > 1.25*450=562.5 -> miss, evicts p600 */
	assert(p450 != NULL);
	void *p550 = fn_alloc(NULL, 0u, 550u * 1024u, 64u); /* 450+550=1000 <= 1024 -> ok */
	assert(p550 != NULL);
	fn_free(NULL, p550);
	fn_free(NULL, p450);
	cam3ad_ocl_job_scope_end();

	cam3ad_stock_opencl_stats_t ost;
	cam3ad_stock_opencl_get_stats(&ost);
	assert(ost.svm_live_bytes == 0ULL && ost.svm_phys_live_bytes == 0ULL && ost.buf_live_bytes == 0ULL);
	assert(cam3ad_ocl_svm_cache_bytes() == 0ULL);
	assert(ost.svm_cache_hits >= 2ULL && ost.svm_cache_misses >= 3ULL && ost.svm_cache_evictions >= 2ULL);
	assert(ost.svm_cache_peak_bytes >= 768u * 1024u);
	assert(ost.svm_phys_peak_bytes <= 1024u * 1024u);
	cam3ad_stock_opencl_set_mem_limit(0u);

	/* Verify diag-json exposes all 5 additive Wave 18 SVM cache fields */
	char jbuf[4096];
	assert(cam3ad_m3_format_diag_json(NULL, jbuf, sizeof(jbuf)) > 0);
	assert(strstr(jbuf, "\"svm_phys_live_bytes\": 0") != NULL);
	assert(strstr(jbuf, "\"svm_cache_hits\":") != NULL);
	assert(strstr(jbuf, "\"svm_cache_misses\":") != NULL);
	assert(strstr(jbuf, "\"svm_cache_evictions\":") != NULL);
	assert(strstr(jbuf, "\"svm_cache_peak_bytes\":") != NULL);

	/* ---- 3. All-4-Sensor Chromatix Parameter Packet, camera_id<->sid & TDM Switch Guard ---- */
	assert(cam3ad_mfnr_camera_id_to_sensor_id(0u)  == 1u);
	assert(cam3ad_mfnr_camera_id_to_sensor_id(1u)  == 2u);
	assert(cam3ad_mfnr_camera_id_to_sensor_id(2u)  == 3u);
	assert(cam3ad_mfnr_camera_id_to_sensor_id(3u)  == 0u);
	assert(cam3ad_mfnr_camera_id_to_sensor_id(30u) == 1u);
	assert(cam3ad_mfnr_sensor_id_to_camera_id(0u, false) == 3u);
	assert(cam3ad_mfnr_sensor_id_to_camera_id(1u, false) == 0u);
	assert(cam3ad_mfnr_sensor_id_to_camera_id(1u, true)  == 30u);
	assert(cam3ad_mfnr_sensor_id_to_camera_id(2u, false) == 1u);
	assert(cam3ad_mfnr_sensor_id_to_camera_id(3u, false) == 2u);

	const uint32_t exp_cam[4]   = { 3u, 0u, 1u, 2u };
	const uint32_t exp_smode[4] = { 0u, 1u, 0u, 0u };
	const uint32_t exp_bayer[4] = { 3u, 0u, 2u, 0u };
	const uint32_t exp_delay[4] = { 1u, 2u, 2u, 2u };
	const bool     exp_m4[4]    = { false, true, false, true };
	for (uint32_t sid = 0u; sid < 4u; sid++) {
		cam3ad_m2_sensor_profile_t sp;
		assert(cam3ad_m2_get_sensor_profile(sid, &sp));
		assert(sp.sensor_id == sid && sp.stock_camera_id == exp_cam[sid]);
		assert(sp.sensor_mode == exp_smode[sid] && sp.bayer_order == exp_bayer[sid]);
		assert(sp.camx_pixel_fmt == cam3ad_m2_ofe_sensor_pixel_fmt_from_bayer(sp.bayer_order));
		assert(sp.exp_frame_delay == exp_delay[sid] && sp.m4_dual_icp_supported == exp_m4[sid]);
		assert(sp.tuned_bin_name != NULL && strstr(sp.tuned_bin_name, "_aston.bin") != NULL);

		cam3ad_chi_tuning_mode_param_t tm;
		cam3ad_m2_init_tuning_mode_for_camera(sp.stock_camera_id, &tm);
		assert(tm.numModes == 7u && tm.modes[1].subMode == exp_smode[sid] && tm.modes[2].subMode == 1u);
	}
	assert(!cam3ad_m2_get_sensor_profile(4u, NULL));
	cam3ad_chi_tuning_mode_param_t tm_isz, tm_udc, tm_uw;
	cam3ad_m2_init_tuning_mode_for_camera(30u, &tm_isz);
	cam3ad_m2_init_tuning_mode_for_sensor(2u, &tm_udc);
	cam3ad_m2_init_tuning_mode_for_sensor(3u, &tm_uw);
	assert(tm_isz.modes[1].subMode == 1u && tm_udc.modes[1].subMode == 0u && tm_uw.modes[1].subMode == 0u);

	/* TDM switch guard: identical 4096x3072 RGGB geometry with different TDM* MUST force rcfg=1 & ft=1! */
	cam3ad_m4_session_t *sess = (cam3ad_m4_session_t *)calloc(1u, sizeof(*sess));
	cam3ad_m2_ofe_exec_scratch_t *scr = (cam3ad_m2_ofe_exec_scratch_t *)calloc(1u, sizeof(*scr));
	cam3ad_ofe_hwl_execute_in_t *ein = (cam3ad_ofe_hwl_execute_in_t *)calloc(1u, sizeof(*ein));
	assert(sess && scr && ein);
	int tdm_a = 1, tdm_b = 2;
	cam3ad_m2_scene_cfg_t sc;
	cam3ad_m2_scene_default(&sc);
	sc.width = 4096u; sc.height = 3072u; sc.sensor_id = 1u; sc.bayer_order = 0u;
	cam3ad_chi_tuning_mode_param_t tmode_w;
	cam3ad_m2_init_tuning_mode_for_sensor(1u, &tmode_w);
	sess->ofe_prev_valid = true;
	sess->ofe_prev_width = sc.width; sess->ofe_prev_height = sc.height;
	sess->ofe_prev_raw_format = sc.raw_format; sess->ofe_prev_camera_id = sc.camera_id;
	sess->ofe_prev_sensor_id = 1u; sess->ofe_prev_bayer_order = 0u;
	sess->ofe_prev_tdm = &tdm_a; sess->ofe_prev_tmode = tmode_w;
	ein->awbGainR = sess->ofe_prev_awb_r = 1.8f;
	ein->awbGainG = sess->ofe_prev_awb_g = 1.0f;
	ein->awbGainB = sess->ofe_prev_awb_b = 1.6f;
	ein->digitalGain = sess->ofe_prev_dig_gain = 1.0f;
	ein->blsDigitalGain = sess->ofe_prev_bls_dig_gain = 1.0f;
	ein->drcGainDark = sess->ofe_prev_drc_dark = 1.0f;
	/* Same TDM -> warm reuse (reconfig=0, forceTuning=0) */
	cam3ad_m2_apply_ofe_warm_state_ex(sess, &sc, &tmode_w, &tdm_a, false, false, scr, ein);
	assert(ein->reconfigFlags == 0u && ein->forceTuningUpdate == 0u);
	/* Different TDM* with identical geometry -> MUST force reconfigFlags=1 & forceTuningUpdate=1! */
	cam3ad_m2_apply_ofe_warm_state_ex(sess, &sc, &tmode_w, &tdm_b, false, false, scr, ein);
	assert(ein->reconfigFlags == 1u && ein->forceTuningUpdate == 1u);
	free(ein); free(scr); free(sess);

	/* ---- 4. 4-Thread Concurrent TSan Stress on SVM Cache + 4-Sensor Profile + diag-json ---- */
	cam3ad_ocl_job_scope_begin();
	pthread_t th[4];
	w18_tsan_arg_t ta[4];
	for (int t = 0; t < 4; t++) {
		ta[t].fn_alloc = fn_alloc;
		ta[t].fn_free = fn_free;
		ta[t].tid = t;
		assert(pthread_create(&th[t], NULL, w18_tsan_worker, &ta[t]) == 0);
	}
	for (int t = 0; t < 4; t++) assert(pthread_join(th[t], NULL) == 0);
	cam3ad_ocl_job_scope_end();
	cam3ad_stock_opencl_get_stats(&ost);
	assert(ost.svm_live_bytes == 0ULL && ost.svm_phys_live_bytes == 0ULL && cam3ad_ocl_svm_cache_bytes() == 0ULL);

	printf("GATE2C_W18_BURST_SVM_4SENSOR_PASS\n");
	return 0;
}
"""


def gate2c_w18_burst_svm_4sensor_audit() -> None:
    compilers = find_host_compilers()
    print(f"=== Gate 2C (Wave 18): 5x Burst + Day/Night/UDC + SVM LRU + 4-Sensor M4 + TSan ({[Path(c).name for c in compilers]}) ===")
    with tempfile.TemporaryDirectory(prefix="w18_burst_m4_") as td:
        tdp = Path(td)
        host_inc = make_host_stub_inc(tdp)
        src_c = tdp / "gate2c_w18.c"
        src_c.write_text(GATE2C_W18_BURST_SVM_M4_C, encoding="utf-8")

        cam3ad = ROOT / "userland/cam3ad"
        srcs = [
            str(cam3ad / "cam3ad_mfnr_network.c"),
            str(cam3ad / "cam3ad_stock_opencl_shim.c"),
            str(cam3ad / "cam3ad_m3_m4_fusion.c"),
            str(cam3ad / "cam3ad_udc_dehaze.c"),
            str(cam3ad / "cam3ad_m2_cdm.c"),
            str(cam3ad / "cam3ad_csl_shim.c"),
            str(cam3ad / "cam3ad_ofehwl.c"),
            str(cam3ad / "cam3ad_ipehwl.c"),
            str(cam3ad / "bionic_elf.c"),
            str(cam3ad / "bionic_shims.c"),
        ]
        inc = [
            "-DCAM3AD_M2_CDM_HOST_TEST=1", "-DCAM3AD_OFEHWL_HOST_TEST=1", "-DCAM3AD_IPEHWL_HOST_TEST=1", "-DCAM3AD_HWLIQ_HOST_TEST=1",
            "-I", str(host_inc),
            "-I", str(ROOT / "patches/xnu-12377/added/bsd/sys"),
            "-I", str(ROOT / "patches/xnu-12377/added/bsd/dev"),
            "-I", str(ROOT / "patches/xnu-12377/added/bsd"),
            "-I", str(ROOT / "userland"),
            "-I", str(cam3ad),
        ]
        asan_env = os.environ.copy()
        asan_env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
        asan_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        tsan_env = os.environ.copy()
        tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"

        for cc in compilers:
            tag = Path(cc).name.replace("+", "p")
            exe_a = tdp / f"g2c_asan_{tag}"
            run([
                cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                *inc, str(src_c), *srcs, "-lm", "-lz", "-ldl", "-lpthread", "-o", str(exe_a),
            ])
            out_a = run([str(exe_a)], env=asan_env).stdout
            assert "GATE2C_W18_BURST_SVM_4SENSOR_PASS" in out_a
            print(f"  [PASS] Gate 2C ASan+LSan+UBSan ({tag}): 5x burst + Day/Night/UDC + SVM LRU/budget + 4-sensor TDM guard")

            exe_t = tdp / f"g2c_tsan_{tag}"
            run([
                cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                *inc, str(src_c), *srcs, "-lm", "-lz", "-ldl", "-lpthread", "-o", str(exe_t),
            ])
            out_t = run(["setarch", "x86_64", "-R", str(exe_t)], env=tsan_env).stdout
            assert "GATE2C_W18_BURST_SVM_4SENSOR_PASS" in out_t
            print(f"  [PASS] Gate 2C 4T TSan ({tag}): 0 data races across SVM cache + 4-sensor + diag-json")




GATE2D_W19_XNNPACK_TWOPHASE_C = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cam3ad_mfnr_network.h"
#include "cam3ad_stock_opencl_shim.h"
#include "cam3ad_m3_m4_fusion.h"

typedef void *(*w19_clSVMAlloc_fn)(void *, uint64_t, size_t, uint32_t);
typedef void  (*w19_clSVMFree_fn)(void *, void *);

static uint32_t g_xnn_def_calls = 0u;
static uint32_t g_xnn_cre_calls = 0u;
static uint32_t g_xnn_del_calls = 0u;
static uint32_t g_xnn_mod_calls = 0u;
static uint32_t g_xnn_alloc_calls = 0u;
static int32_t  g_xnn_last_threads = 0;
static uint32_t g_xnn_last_flags = 0u;
static int      g_xnn_force_mod_fail = 0;

static cam3ad_tflite_xnnpack_options_t
w19_mock_xnn_default(void)
{
	__atomic_add_fetch(&g_xnn_def_calls, 1u, __ATOMIC_RELAXED);
	cam3ad_tflite_xnnpack_options_t o;
	memset(&o, 0, sizeof(o));
	o.flags = CAM3AD_TFLITE_XNNPACK_FLAG_QS8 | CAM3AD_TFLITE_XNNPACK_FLAG_QU8;
	return o;
}

static void *
w19_mock_xnn_create(const cam3ad_tflite_xnnpack_options_t *opts)
{
	assert(opts != NULL);
	__atomic_add_fetch(&g_xnn_cre_calls, 1u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_xnn_last_threads, opts->num_threads, __ATOMIC_RELAXED);
	__atomic_store_n(&g_xnn_last_flags, opts->flags, __ATOMIC_RELAXED);
	int *p = (int *)calloc(1u, sizeof(int));
	assert(p != NULL);
	*p = 0x584e4e;
	return p;
}

static void
w19_mock_xnn_delete(void *del)
{
	assert(del != NULL);
	assert(*(int *)del == 0x584e4e);
	__atomic_add_fetch(&g_xnn_del_calls, 1u, __ATOMIC_RELAXED);
	free(del);
}

static int
w19_mock_modify_graph(void *interp, void *del)
{
	assert(interp != NULL && del != NULL);
	__atomic_add_fetch(&g_xnn_mod_calls, 1u, __ATOMIC_RELAXED);
	return __atomic_load_n(&g_xnn_force_mod_fail, __ATOMIC_RELAXED) ? 1 : 0;
}

static int
w19_mock_alloc_tensors(void *interp)
{
	assert(interp != NULL);
	__atomic_add_fetch(&g_xnn_alloc_calls, 1u, __ATOMIC_RELAXED);
	return 0;
}

/* Two-phase Stock MFNR spy verifying norm_u16[1..N-1] + SVM slabs freed BEFORE network_denoise_in_raw! */
static uint32_t g_p1_calls = 0u;
static uint32_t g_p2_calls = 0u;
static uint32_t g_mono_calls = 0u;
static int32_t  g_p2_saw_nums = 0;
static uint64_t g_p2_saw_svm_cache = 999999ULL;

static void w19_m_init(const char *xml, int32_t mode) { (void)xml; (void)mode; }
static void w19_m_rel(int32_t mode) { (void)mode; }

static nx_mfnr_denoising_resource_t *
w19_create_dn(int32_t mode, int32_t cam_id, int32_t w, int32_t h, int32_t n,
              int32_t *iso, float bl, float wl, int32_t cfa, float ndg, float dg)
{
	(void)mode; (void)cam_id; (void)iso; (void)bl; (void)wl; (void)cfa; (void)ndg; (void)dg;
	nx_mfnr_denoising_resource_t *r = (nx_mfnr_denoising_resource_t *)calloc(1u, sizeof(*r));
	assert(r != NULL);
	r->width = w; r->height = h; r->nums = n;
	return r;
}
static void w19_rel_dn(nx_mfnr_denoising_resource_t *r) { free(r); }

static void
w19_mock_p1_align_merge(uint16_t **frames, nx_mfnr_denoising_resource_t *r, uint16_t *out_raw)
{
	g_p1_calls++;
	/* Populate OpenCL SVM slab cache (~256 KiB) to prove Phase 1b purges it before TFLite! */
	w19_clSVMAlloc_fn fa = (w19_clSVMAlloc_fn)(uintptr_t)cam3ad_stock_opencl_lookup_sym("clSVMAlloc");
	w19_clSVMFree_fn  ff = (w19_clSVMFree_fn)(uintptr_t)cam3ad_stock_opencl_lookup_sym("clSVMFree");
	void *s = fa(NULL, 0u, 256u * 1024u, 64u);
	assert(s != NULL);
	memset(s, 0x33, 4096u);
	ff(NULL, s);
	assert(cam3ad_ocl_svm_cache_bytes() >= 256u * 1024u);
	const size_t n = (size_t)r->width * (size_t)r->height;
	for (size_t i = 0u; i < n; i++) {
		uint32_t sum = 0u;
		for (int f = 0; f < r->nums; f++) sum += frames[f][i];
		out_raw[i] = (uint16_t)(sum / (uint32_t)r->nums);
	}
}

static void
w19_mock_p2_net_denoise(uint16_t *in_raw, nx_mfnr_denoising_resource_t *r, uint16_t *out_raw)
{
	g_p2_calls++;
	g_p2_saw_nums = r->nums;
	g_p2_saw_svm_cache = cam3ad_ocl_svm_cache_bytes();
	/* Mild smoothing to yield positive snr_gain_db */
	const size_t n = (size_t)r->width * (size_t)r->height;
	for (size_t i = 0u; i < n; i++) {
		uint32_t a = in_raw[i];
		out_raw[i] = (uint16_t)(200u + ((a > 200u) ? ((a - 200u) / 4u) : 0u));
	}
}

static void
w19_mock_mono_s2(uint16_t **frames, nx_mfnr_denoising_resource_t *r, uint16_t *out_raw)
{
	g_mono_calls++;
	memcpy(out_raw, frames[0], (size_t)r->width * (size_t)r->height * sizeof(uint16_t));
}

static uint32_t w19_rss_kb(void *u) { (void)u; return 180u * 1024u; }

static void *
w19_tsan_xnn_worker(void *arg)
{
	int tid = *(int *)arg;
	int fake_interp = 0x100 + tid;
	cam3ad_tflite_gpu_options_v2_t gopt = cam3ad_tflite_gpu_delegate_options_v2_default();
	for (int i = 0; i < 200; i++) {
		void *d = cam3ad_tflite_gpu_delegate_v2_create(&gopt);
		assert(d != NULL);
		assert(cam3ad_tflite_interpreter_modify_graph_with_delegate(&fake_interp, d) == 0);
		cam3ad_tflite_gpu_delegate_v2_delete(d);
		cam3ad_stock_opencl_stats_t st;
		cam3ad_stock_opencl_get_stats(&st);
		if ((i & 63) == 0) {
			char jbuf[4096];
			assert(cam3ad_m3_format_diag_json(NULL, jbuf, sizeof(jbuf)) > 0);
			assert(strstr(jbuf, "\"tflite_xnnpack_applied\"") != NULL);
		}
	}
	return NULL;
}

int
main(void)
{
	/* 1. Verify Stock XNNPACK delegate creation, 32B options ABI, apply, delete (0 leaks), fallback & kill-switch */
	assert(sizeof(cam3ad_tflite_xnnpack_options_t) == 32u);
	cam3ad_stock_opencl_reset_stats();
	unsetenv("CAM3AD_TFLITE_XNNPACK_OFF");
	unsetenv("CAM3AD_TFLITE_XNNPACK_FP16");
	unsetenv("CAM3AD_TFLITE_XNNPACK_THREADS");
	cam3ad_tflite_set_test_hooks(w19_mock_alloc_tensors, w19_mock_modify_graph);
	cam3ad_tflite_set_xnnpack_test_hooks(w19_mock_xnn_default, w19_mock_xnn_create, w19_mock_xnn_delete);

	cam3ad_tflite_gpu_options_v2_t gopt = cam3ad_tflite_gpu_delegate_options_v2_default();
	int fake_interp = 1;
	void *del = cam3ad_tflite_gpu_delegate_v2_create(&gopt);
	assert(del != NULL && del != CAM3AD_TFLITE_GPU_DELEGATE_SENTINEL);
	assert(g_xnn_def_calls == 1u && g_xnn_cre_calls == 1u);
	assert(g_xnn_last_threads == CAM3AD_TFLITE_XNNPACK_DEFAULT_THREADS);
	assert(g_xnn_last_flags == (CAM3AD_TFLITE_XNNPACK_FLAG_QS8 | CAM3AD_TFLITE_XNNPACK_FLAG_QU8));

	assert(cam3ad_tflite_interpreter_modify_graph_with_delegate(&fake_interp, del) == 0);
	cam3ad_stock_opencl_stats_t st;
	cam3ad_stock_opencl_get_stats(&st);
	assert(st.tflite_xnnpack_delegates_active == 1u);
	assert(st.tflite_xnnpack_delegates_applied == 1u);
	assert(st.tflite_xnnpack_fallbacks == 0u);
	assert(g_xnn_mod_calls == 1u && g_xnn_alloc_calls == 1u);
	cam3ad_tflite_gpu_delegate_v2_delete(del);
	cam3ad_stock_opencl_get_stats(&st);
	assert(st.tflite_xnnpack_delegates_active == 0u && g_xnn_del_calls == 1u);

	/* 1b. Non-silent fallback to AllocateTensors if ModifyGraphWithDelegate fails */
	g_xnn_force_mod_fail = 1;
	void *del2 = cam3ad_tflite_gpu_delegate_v2_create(&gopt);
	assert(del2 != NULL && del2 != CAM3AD_TFLITE_GPU_DELEGATE_SENTINEL);
	assert(cam3ad_tflite_interpreter_modify_graph_with_delegate(&fake_interp, del2) == 0);
	cam3ad_stock_opencl_get_stats(&st);
	assert(st.tflite_xnnpack_fallbacks == 1u && g_xnn_alloc_calls == 2u);
	cam3ad_tflite_gpu_delegate_v2_delete(del2);
	g_xnn_force_mod_fail = 0;

	/* 1c. Kill-switch CAM3AD_TFLITE_XNNPACK_OFF=1 cleanly bypasses XNNPACK */
	setenv("CAM3AD_TFLITE_XNNPACK_OFF", "1", 1);
	void *del3 = cam3ad_tflite_gpu_delegate_v2_create(&gopt);
	assert(del3 == CAM3AD_TFLITE_GPU_DELEGATE_SENTINEL);
	assert(cam3ad_tflite_interpreter_modify_graph_with_delegate(&fake_interp, del3) == 0);
	assert(g_xnn_alloc_calls == 3u);
	cam3ad_tflite_gpu_delegate_v2_delete(del3);
	unsetenv("CAM3AD_TFLITE_XNNPACK_OFF");

	/* 1d. Optional FP16 opt-in & thread count env override */
	setenv("CAM3AD_TFLITE_XNNPACK_FP16", "1", 1);
	setenv("CAM3AD_TFLITE_XNNPACK_THREADS", "2", 1);
	void *del4 = cam3ad_tflite_gpu_delegate_v2_create(&gopt);
	assert(del4 != NULL && del4 != CAM3AD_TFLITE_GPU_DELEGATE_SENTINEL);
	assert(g_xnn_last_threads == 2);
	assert((g_xnn_last_flags & CAM3AD_TFLITE_XNNPACK_FLAG_FORCE_FP16) != 0u);
	cam3ad_tflite_gpu_delegate_v2_delete(del4);
	unsetenv("CAM3AD_TFLITE_XNNPACK_FP16");
	unsetenv("CAM3AD_TFLITE_XNNPACK_THREADS");

	/* 2. Two-phase Stock Stage 2 MFNR: frees norm_u16[1..N-1] & purges SVM cache BEFORE network_denoise_in_raw! */
	cam3ad_mfnr_ops_t mops;
	memset(&mops, 0, sizeof(mops));
	mops.model_init_with_xml = w19_m_init;
	mops.model_release = w19_m_rel;
	mops.create_dn_res = w19_create_dn;
	mops.release_dn_res = w19_rel_dn;
	mops.network_denoise_in_raw = w19_mock_p2_net_denoise;
	mops.mfnr_network_denoise_in_raw = w19_mock_mono_s2;
	mops.mfnr_denoise_in_raw = w19_mock_p1_align_merge;

	cam3ad_mfnr_ctx_t mctx;
	/* Unloaded ctx (xml=NULL) -> ensure_mode(NIGHT) MUST update mode_id to NIGHT (fixes single-mode=1 mask=0x4!) */
	assert(cam3ad_mfnr_init_with_ops(&mctx, &mops, NULL, NX_MFNR_MODE_NORMAL) == 0);
	assert(cam3ad_mfnr_ensure_mode(&mctx, "/fake/night.xml", NX_MFNR_MODE_NIGHT) == 0);
	assert(mctx.mode_id == NX_MFNR_MODE_NIGHT && mctx.loaded_modes_mask == (1u << NX_MFNR_MODE_NIGHT));
	/* Additive ensure_mode(NORMAL) while NIGHT already loaded MUST keep mode_id == NIGHT */
	assert(cam3ad_mfnr_ensure_mode(&mctx, "/fake/day.xml", NX_MFNR_MODE_NORMAL) == 0);
	assert(mctx.mode_id == NX_MFNR_MODE_NIGHT);
	assert(cam3ad_mfnr_switch_single_mode(&mctx, "/fake/day.xml", NX_MFNR_MODE_NORMAL) == 0);
	assert(mctx.mode_id == NX_MFNR_MODE_NORMAL && mctx.loaded_modes_mask == (1u << NX_MFNR_MODE_NORMAL));

	const uint32_t W = 64u, H = 64u, ST = 80u, SLOTB = ST * H;
	uint8_t *shm = (uint8_t *)calloc(3u, SLOTB);
	uint8_t *out_raw10 = (uint8_t *)calloc(1u, SLOTB);
	uint16_t *tmp = (uint16_t *)calloc(W * H, sizeof(uint16_t));
	assert(shm && out_raw10 && tmp);
	for (uint32_t f = 0u; f < 3u; f++) {
		for (uint32_t i = 0u; i < W * H; i++) {
			uint32_t hv = (i + 1u) ^ (f * 0x9e3779b9u);
			hv ^= hv >> 16; hv *= 0x85ebca6bu; hv ^= hv >> 13; hv *= 0xc2b2ae35u; hv ^= hv >> 16;
			tmp[i] = (uint16_t)(200u + (hv & 127u));
		}
		assert(cam3ad_m3_pack_mipi_raw10(tmp, W, H, ST, shm + (size_t)f * SLOTB) == 0);
	}
	free(tmp);

	cam3ad_m3_m4_fusion_ops_t fops;
	memset(&fops, 0, sizeof(fops));
	fops.get_rss_kb = w19_rss_kb;
	fops.stock_mfnr_ctx = &mctx;
	cam3ad_m3_mf_req_t req;
	memset(&req, 0, sizeof(req));
	req.frame_id = 19u; req.camera_id = 0u; req.route = CAM3AD_M3_ROUTE_STAGE2_MFNR;
	req.width = W; req.height = H; req.stride = ST;
	req.black_level = 64u; req.white_level = 1023u;
	req.num_normal = 3u; req.total_shm_bytes = 3u * SLOTB;
	req.flags = CAM3AD_M3_MF_F_SKIP_M4_ISP;
	req.adrc_gain = 1.0f; req.hdr_gain = 1.0f;
	for (uint32_t i = 0u; i < 3u; i++) {
		req.slots[i].shm_offset = i * SLOTB;
		req.slots[i].byte_length = SLOTB;
		req.slots[i].sensor_gain = 4.0f; req.slots[i].digital_gain = 1.0f; req.slots[i].iso = 800;
	}
	cam3ad_m3_mf_resp_t resp;
	assert(cam3ad_m3_m4_execute_multiframe(&fops, &req, shm, 3u * SLOTB, out_raw10, SLOTB, &resp) == 0);
	assert(resp.status == 0);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK) != 0u);
	assert(g_p1_calls == 1u && g_p2_calls == 1u && g_mono_calls == 0u);
	assert(g_p2_saw_nums == 3);          /* Exact Stock multi-frame DenoisingResource->nums preserved! */
	assert(g_p2_saw_svm_cache == 0ULL);  /* OpenCL SVM cache purged BEFORE TFLite phase! */
	assert(resp.m3_snr_gain_db > 0.0f);  /* Pre-free anchor noise preserved! */
	assert(resp.peak_rss_kb < CAM3AD_M3_JETSAM_SAFE_TARGET_MB * 1024u);

	free(shm);
	free(out_raw10);
	cam3ad_mfnr_destroy(&mctx);

	/* 3. 4T TSan stress on XNNPACK delegate slot table + stats + diag-json */
	pthread_t th[4];
	int tids[4] = { 0, 1, 2, 3 };
	for (int t = 0; t < 4; t++) assert(pthread_create(&th[t], NULL, w19_tsan_xnn_worker, &tids[t]) == 0);
	for (int t = 0; t < 4; t++) assert(pthread_join(th[t], NULL) == 0);
	cam3ad_stock_opencl_get_stats(&st);
	assert(st.tflite_xnnpack_delegates_active == 0u);
	assert(st.tflite_xnnpack_delegates_applied >= 800u);

	cam3ad_tflite_set_xnnpack_test_hooks(NULL, NULL, NULL);
	cam3ad_tflite_set_test_hooks(NULL, NULL);
	printf("GATE2D_W19_XNNPACK_TWOPHASE_PASS\n");
	return 0;
}
"""


def gate2d_w19_xnnpack_and_twophase_mfnr() -> None:
    compilers = find_host_compilers()
    print(f"=== Gate 2D (Wave 19): Stock XNNPACK Delegate + 2-Phase MFNR Early-Free + 4T TSan ({[Path(c).name for c in compilers]}) ===")
    with tempfile.TemporaryDirectory(prefix="w19_xnn_") as td:
        tdp = Path(td)
        host_inc = make_host_stub_inc(tdp)
        src_c = tdp / "gate2d_w19.c"
        src_c.write_text(GATE2D_W19_XNNPACK_TWOPHASE_C, encoding="utf-8")

        cam3ad = ROOT / "userland/cam3ad"
        srcs = [
            str(cam3ad / "cam3ad_mfnr_network.c"),
            str(cam3ad / "cam3ad_stock_opencl_shim.c"),
            str(cam3ad / "cam3ad_m3_m4_fusion.c"),
            str(cam3ad / "bionic_elf.c"),
            str(cam3ad / "bionic_shims.c"),
        ]
        inc = [
            "-I", str(host_inc),
            "-I", str(ROOT / "patches/xnu-12377/added/bsd/sys"),
            "-I", str(ROOT / "patches/xnu-12377/added/bsd/dev"),
            "-I", str(ROOT / "patches/xnu-12377/added/bsd"),
            "-I", str(ROOT / "userland"),
            "-I", str(cam3ad),
        ]
        asan_env = os.environ.copy()
        asan_env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
        asan_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        tsan_env = os.environ.copy()
        tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"

        for cc in compilers:
            tag = Path(cc).name
            bin_a = tdp / f"g2d_asan_{tag}"
            run([
                cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                *inc, str(src_c), *srcs, "-lm", "-lz", "-lpthread", "-o", str(bin_a),
            ])
            out_a = run([str(bin_a)], env=asan_env).stdout
            assert "GATE2D_W19_XNNPACK_TWOPHASE_PASS" in out_a
            print(f"  [PASS] Gate 2D ASan+LSan+UBSan ({tag}): XNNPACK delegate 32B ABI + fallback + 2-phase MFNR early-free")

            bin_t = tdp / f"g2d_tsan_{tag}"
            run([
                cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                *inc, str(src_c), *srcs, "-lm", "-lz", "-lpthread", "-o", str(bin_t),
            ])
            cmd_t = [str(bin_t)]
            if shutil.which("setarch"):
                cmd_t = ["setarch", os.uname().machine, "-R", str(bin_t)]
            out_t = run(cmd_t, env=tsan_env).stdout
            assert "GATE2D_W19_XNNPACK_TWOPHASE_PASS" in out_t
            print(f"  [PASS] Gate 2D 4T TSan ({tag}): 0 data races across XNNPACK slot table + diag-json")


def gate4_ios_dual_arch_cross_compile() -> None:
    print("=== Gate 4: Real iOS Dual-Arch Cross-Compile (15-TU arm64 cam3ad + 10-TU arm64e torch26) ===")
    xnu_clang = Path("/root/hakios-nx789j/host-bin/xnu-clang")
    sdk = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
    codesign = next(
        (p for p in (
            Path("/root/hakios-nx789j/host-bin/codesign"),
            Path("/opt/unixnu-linux/CommandLineTools/usr/bin/codesign"),
        ) if p.exists()),
        Path("/root/hakios-nx789j/host-bin/codesign"),
    )
    nm = next(
        (p for p in (
            Path("/opt/unixnu-linux/CommandLineTools/usr/bin/nm"),
            Path("/root/hakios-nx789j/host-bin/nm"),
        ) if p.exists()),
        Path("/opt/unixnu-linux/CommandLineTools/usr/bin/nm"),
    )
    otool = next(
        (p for p in (
            Path("/opt/unixnu-linux/CommandLineTools/usr/bin/otool"),
            Path("/root/hakios-nx789j/host-bin/otool"),
        ) if p.exists()),
        Path("/opt/unixnu-linux/CommandLineTools/usr/bin/otool"),
    )
    if not (xnu_clang.exists() and sdk.exists()):
        print("  [SKIP] Gate 4: xnu-clang / iPhoneOS.sdk not present on this host")
        return

    t0 = time.monotonic()
    usr = ROOT / "userland"
    kern_inc = ROOT / "patches/xnu-12377/added/bsd/sys"
    dev_inc = ROOT / "patches/xnu-12377/added/bsd/dev"
    vk_inc = next(
        (p for p in (
            Path("/root/hakios-nx789j/mesa-t135/include"),
            Path("/root/hakios-nx789j/vulkan-headers/include"),
            Path("/usr/include"),
        ) if (p / "vulkan/vulkan_core.h").exists()),
        Path("/root/hakios-nx789j/mesa-t135/include"),
    )
    inc_flags = ["-I", str(kern_inc), "-I", str(dev_inc), "-I", str(usr)]
    if vk_inc.exists():
        inc_flags += ["-I", str(vk_inc)]

    vt_tus = ["iris_vt_plugin.c", "iris_vt_decoder.c", "iris_vt_encoder.c"]
    torch_tus = [
        "inject_torch26.c",
        "camera_device.c",
        "camera_m3.c",
        "camera_isp.c",
        "camera_isp_gpu.c",
        "camera_isp_spectra.c",
        "camera_pdaf.c",
        "cam3ad_client.c",
    ]
    cam3ad_tus = [
        "cam3ad_main.c", "cam3ad_ccm.c", "cam3ad_hwliq.c", "cam3ad_ofehwl.c",
        "cam3ad_ipehwl.c", "cam3ad_m2_cdm.c", "cam3ad_csl_shim.c",
        "cam3ad_spectra_exec.c", "cam3ad_swreg.c", "cam3ad_udc_dehaze.c",
        "cam3ad_stock_opencl_shim.c", "cam3ad_mfnr_network.c",
        "cam3ad_m3_m4_fusion.c", "bionic_elf.c", "bionic_shims.c",
    ]

    with tempfile.TemporaryDirectory(prefix="w16_udc_ios_") as td:
        tdp = Path(td)
        stub_c = tdp / "cmcapture_stub.c"
        stub_c.write_text("int FigCapturePreloadShaders(void) { return 0; }\n", encoding="utf-8")
        stub_o = tdp / "stub.o"
        stub_dylib = tdp / "CMCapture.dylib"

        cmds: list[list[str]] = [[
            str(xnu_clang), "-arch", "arm64e", "-isysroot", str(sdk),
            "-miphoneos-version-min=17.0", "-c", str(stub_c), "-o", str(stub_o),
        ]]
        vt_objs: list[str] = []
        for f in vt_tus:
            obj = tdp / f"vt_{f}.o"
            vt_objs.append(str(obj))
            cmds.append([
                str(xnu_clang), "-arch", "arm64e", "-isysroot", str(sdk),
                "-miphoneos-version-min=17.0", "-Os", "-fblocks",
                "-Wall", "-Wextra", "-Werror", "-DIRIS_VT_PLUGIN_BUILD",
                "-I", str(kern_inc), "-I", str(usr),
                "-c", str(usr / f), "-o", str(obj),
            ])
        torch_objs: list[str] = []
        for f in torch_tus:
            obj = tdp / f"t26_{f}.o"
            torch_objs.append(str(obj))
            cmds.append([
                str(xnu_clang), "-arch", "arm64e", "-isysroot", str(sdk),
                "-miphoneos-version-min=17.0", "-Os", "-fblocks",
                "-Wall", "-Wextra", "-Werror",
                *inc_flags, "-c", str(usr / f), "-o", str(obj),
            ])
        cam3ad_objs: list[str] = []
        for f in cam3ad_tus:
            obj = tdp / f"c3a_{f}.o"
            cam3ad_objs.append(str(obj))
            cmds.append([
                str(xnu_clang), "-arch", "arm64", "-isysroot", str(sdk),
                "-miphoneos-version-min=17.0", "-std=c11", "-O2",
                "-Wall", "-Wextra", "-Werror",
                "-I", str(kern_inc), "-I", str(usr / "cam3ad"), "-I", str(usr),
                "-c", str(usr / "cam3ad" / f), "-o", str(obj),
            ])

        run_parallel(cmds)

        # Link & audit 15-TU arm64 cam3ad
        cam3ad_out = tdp / "cam3ad"
        run([
            str(xnu_clang), "-arch", "arm64", "-isysroot", str(sdk),
            "-miphoneos-version-min=17.0", "-O2",
            *cam3ad_objs, "-lm", "-lz", "-ldl", "-lpthread",
            "-o", str(cam3ad_out),
        ])
        ent = usr / "cam3ad/cam3ad.entitlements"
        run([str(codesign), "-f", "-s", "-", "--entitlements", str(ent), str(cam3ad_out)])
        run([str(codesign), "-v", str(cam3ad_out)])
        if otool.exists():
            ot_c3a = run([str(otool), "-L", str(cam3ad_out)]).stdout
            assert "PrivateFrameworks" not in ot_c3a, f"PrivateFrameworks leaked into cam3ad:\n{ot_c3a}"
        c3a_bytes = cam3ad_out.read_bytes()
        for m in (b"dehaze_for_nvx_plane_with_roi", b"plane_abi=1", b"stock_so_init_rc=",
                  b"RECLAIM (", b"M3_SESSION_RELEASE", b"lazy-single-mode",
                  b"jetsam_safe_mb", b"daemon_within_safe_jetsam",
                  b"svm_cache_hits", b"svm_phys_live_bytes", b"svm_ev=",
                  b"com.zte.tuned.zte_ov02f10_aston.bin", b"com.zte.tuned.zte_ov50d40_aston.bin"):
            assert m in c3a_bytes, f"Missing runtime marker {m!r} in cam3ad"
        c3a_undef = run([str(nm), "-u", str(cam3ad_out)]).stdout
        assert "_malloc_zone_pressure_relief" in c3a_undef, "Missing Darwin _malloc_zone_pressure_relief in cam3ad"

        # Link & audit 10-TU arm64e PAC00 libredwood-torch26.dylib
        vt_dylib = tdp / "libredwood-vt.dylib"
        dylib_out = tdp / "libredwood-torch26.dylib"
        run([
            str(xnu_clang), "-arch", "arm64e", "-isysroot", str(sdk),
            "-miphoneos-version-min=17.0", "-dynamiclib",
            "-install_name", "/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture",
            str(stub_o), "-o", str(stub_dylib),
        ])
        run([
            str(xnu_clang), "-arch", "arm64e", "-isysroot", str(sdk),
            "-miphoneos-version-min=17.0", "-Os", "-fblocks", "-dynamiclib",
            "-install_name", "/redwood/lib/libredwood-vt.dylib",
            "-framework", "CoreFoundation", "-framework", "CoreMedia",
            "-framework", "CoreVideo", "-framework", "VideoToolbox", "-lm",
            *vt_objs, "-o", str(vt_dylib),
        ])
        run([
            str(xnu_clang), "-arch", "arm64e", "-isysroot", str(sdk),
            "-miphoneos-version-min=17.0", "-Os", "-fblocks", "-dynamiclib",
            "-install_name", "/redwood/lib/libredwood-torch26.dylib",
            "-framework", "CoreFoundation", "-framework", "CoreMedia",
            "-framework", "CoreVideo", "-framework", "IOSurface",
            "-framework", "Metal", "-framework", "VideoToolbox",
            "-lobjc", "-lz", "-lm", "-lMobileGestalt",
            *torch_objs, str(vt_dylib), str(stub_dylib),
            "-o", str(dylib_out),
        ])
        run([str(codesign), "-f", "-s", "-", str(dylib_out)])
        run([str(codesign), "-v", str(dylib_out)])
        syms = run([str(nm), "-gU", str(dylib_out)]).stdout
        for need in (
            "_cam3ad_client_udc_dehaze_nv12_roi",
            "_cam3ad_client_release_m4_shm",
            "_cam3ad_client_udc_stock_rpc_nv12",
            "_isp_spectra_bind_udc_stock_rpc",
            "_isp_udc_stock_bridge_bind_rpc",
            "_isp_udc_stock_bridge_map_cam3ad_reply",
        ):
            assert need in syms, f"Missing exported symbol {need} in libredwood-torch26.dylib"
        if otool.exists():
            ot_t26 = run([str(otool), "-L", str(dylib_out)]).stdout
            for ln in ot_t26.splitlines()[1:]:
                if "PrivateFrameworks" in ln:
                    assert "CMCapture.framework/CMCapture" in ln, f"Unexpected PrivateFramework in torch26:\n{ot_t26}"

        print(f"  [PASS] Gate 4A: 15-TU arm64 cam3ad = {cam3ad_out.stat().st_size} B (0 PrivateFrameworks, codesign -v PASS)")
        print(f"  [PASS] Gate 4B: 10-TU arm64e PAC00 libredwood-torch26.dylib = {dylib_out.stat().st_size} B (5/5 UDC RPC symbols, codesign -v PASS)")
        print(f"  [Timing] Gate 4 finished in {time.monotonic() - t0:.2f}s")


def main() -> None:
    t0 = time.monotonic()
    gate1_static_and_stock_elf()
    gate2_and_gate3_sanitizers()
    gate2b_w17_cross_camera_reclaim()
    gate2c_w18_burst_svm_4sensor_audit()
    gate2d_w19_xnnpack_and_twophase_mfnr()
    gate4_ios_dual_arch_cross_compile()
    print(f"TEST_CAM_M3_UDC_DEHAZE_RPC_HOST_ALL_PASS (total={time.monotonic() - t0:.2f}s)")


if __name__ == "__main__":
    main()

