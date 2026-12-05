#!/usr/bin/env python3
"""Host ASan+LSan+UBSan verification suite for N1b native Stock Titan 980 OFE HWL packet compiler
(cam3ad_ofehwl.{h,c}), ProfileDB binary parser, bit-exact CDM encoder/decoder, ImageFormatUtils
format math, decoupled cam3ad_ofehwl_csl_ops_t mock/default capture, and ELF symbol closure."""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

TEST_C = r'''
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cam3ad/cam3ad_ofehwl.h"

static void
test_abi_layout(void)
{
	assert(cam3ad_ofehwl_verify_abi_layout());
	assert(sizeof(cam3ad_csl_buf_info_t) == 48u);
	assert(offsetof(cam3ad_csl_buf_info_t, offset) == 0x10u);
	assert(offsetof(cam3ad_csl_buf_info_t, fd) == 0x14u);
	assert(offsetof(cam3ad_csl_buf_info_t, size) == 0x20u);
	assert(offsetof(cam3ad_csl_buf_info_t, flags) == 0x28u);
	assert(sizeof(cam3ad_ofe_create_in_t) == 24u);
	assert(sizeof(cam3ad_ofe_create_out_t) == 16u);
	assert(sizeof(cam3ad_ofe_ver_query_t) == 16u);
	assert(sizeof(cam3ad_ofe_hwcfg_table_t) == 32u);
	assert(CAM3AD_OFE_TITAN980_CAM_VER == 0x00090800u);
	assert(CAM3AD_OFE_TITAN980_BASE_ADDR == 0x0002a000u);
	printf("  [PASS] cam3ad_ofehwl ABI layout assertions\n");
}

static void
test_cdm_bit_exact(void)
{
	/* Verified against libcamxcsl.so @ 0x20b2c */
	const uint32_t expected_hdr[12] = { 0u, 3u, 0u, 2u, 1u, 2u, 2u, 3u, 1u, 1u, 3u, 3u };
	for (uint32_t t = 0; t < 12u; t++) {
		assert(cam3ad_cdm_get_cmd_header_size(t) == expected_hdr[t]);
	}
	assert(cam3ad_cdm_get_cmd_header_size(12u) == 0u);
	assert(cam3ad_cdm_get_cmd_header_size(99u) == 0u);

	assert(cam3ad_cdm_offsetof_dmi_addr() == 4u);
	assert(cam3ad_cdm_offsetof_indirect_addr() == 4u);
	assert(cam3ad_cdm_required_size_changebase() == 1u);
	assert(cam3ad_cdm_required_size_dmi() == 3u);
	assert(cam3ad_cdm_required_size_indirect() == 2u);
	assert(cam3ad_cdm_required_size_reg_continuous(6u) == 8u);
	assert(cam3ad_cdm_required_size_reg_continuous(UINT32_MAX) == 0u);
	assert(cam3ad_cdm_required_size_reg_random(4u) == 9u);
	assert(cam3ad_cdm_required_size_reg_random(0x80000000u) == 0u);

	uint32_t buf[64];
	memset(buf, 0, sizeof(buf));
	uint32_t *w = buf;

	w = cam3ad_cdm_write_changebase(w, CAM3AD_OFE_TITAN980_BASE_ADDR);
	assert(buf[0] == 0x0802a000u);

	uint32_t cont_vals[3] = { 0x11111111u, 0x22222222u, 0x33333333u };
	w = cam3ad_cdm_write_regcontinuous(w, 0x0120u, 3u, cont_vals);
	assert(buf[1] == 0x03000003u);
	assert(buf[2] == 0x00000120u);
	assert(buf[3] == 0x11111111u && buf[5] == 0x33333333u);

	uint32_t rand_pairs[4] = { 0x0200u, 0xaabbccddu, 0x0208u, 0x55667788u };
	w = cam3ad_cdm_write_regrandom(w, 2u, rand_pairs);
	assert(buf[6] == 0x04000002u);
	assert(buf[7] == 0x0200u && buf[8] == 0xaabbccddu);

	w = cam3ad_cdm_write_indirect(w, 0x40100000u, 128u);
	assert(buf[11] == 0x0500007fu);
	assert(buf[12] == 0x40100000u);

	w = cam3ad_cdm_write_dmi(w, CAM3AD_CDM_CMD_DMI, 0x0100u, 0x10u, 0x40200000u, 512u);
	assert(buf[13] == 0x010001ffu);
	assert(buf[14] == 0x40200000u);
	assert(buf[15] == 0x10000100u);

	size_t n_dw = (size_t)(w - buf);
	assert(n_dw == 16u);

	cam3ad_cdm_parse_stats_t ps;
	assert(cam3ad_ofehwl_parse_cdm_stream(buf, n_dw, &ps));
	assert(ps.valid);
	assert(ps.total_dwords == 16u);
	assert(ps.change_base_cmds == 1u);
	assert(ps.last_base_addr == 0x0002a000u);
	assert(ps.reg_cont_cmds == 1u);
	assert(ps.reg_rand_cmds == 1u);
	assert(ps.total_reg_writes == 5u);
	assert(ps.indirect_cmds == 1u);
	assert(ps.dmi_cmds == 1u);
	assert(ps.total_dmi_bytes == 512u);

	/* Negative tests: truncated stream & invalid opcode */
	assert(!cam3ad_ofehwl_parse_cdm_stream(buf, n_dw - 1u, &ps));
	uint32_t bad_op[2] = { 0xff000001u, 0u };
	assert(!cam3ad_ofehwl_parse_cdm_stream(bad_op, 2u, &ps));
	assert(!cam3ad_ofehwl_parse_cdm_stream(NULL, 1u, &ps));
	printf("  [PASS] Titan 980 CDM bit-exact encoder & parser (12 funcs + negative tests)\n");
}

static void
test_image_format_utils(void)
{
	cam3ad_camx_image_format_t f;
	memset(&f, 0, sizeof(f));

	/* MIPI RAW10 (0x09) 4096x3072 */
	f.width = 4096u;
	f.height = 3072u;
	f.format = CAM3AD_CAMX_FMT_MIPI_RAW10;
	assert(cam3ad_imgfmt_is_raw(&f));
	assert(!cam3ad_imgfmt_is_yuv(&f));
	assert(!cam3ad_imgfmt_is_rgb(&f));
	assert(!cam3ad_imgfmt_is_ubwc(f.format));
	assert(cam3ad_imgfmt_num_planes(&f) == 1u);
	assert(fabsf(cam3ad_imgfmt_bpp(&f) - 1.25f) < 1e-6f);
	assert(cam3ad_imgfmt_hw_mipi_padding(f.format, 4096u) == 16u);
	assert(cam3ad_imgfmt_total_size(&f) == (size_t)5120u * 3072u);

	/* NV12 (0x03) 4096x3072 */
	memset(&f, 0, sizeof(f));
	f.width = 4096u;
	f.height = 3072u;
	f.format = CAM3AD_CAMX_FMT_NV12;
	assert(!cam3ad_imgfmt_is_raw(&f));
	assert(cam3ad_imgfmt_is_yuv(&f));
	assert(!cam3ad_imgfmt_is_ubwc(f.format));
	assert(cam3ad_imgfmt_num_planes(&f) == 2u);
	assert(cam3ad_imgfmt_plane_size(&f, 0u) == (size_t)4096u * 3072u);
	assert(cam3ad_imgfmt_plane_size(&f, 1u) == (size_t)4096u * 1536u);
	assert(cam3ad_imgfmt_total_size(&f) == (size_t)4096u * 4608u);

	/* Explicit totalSize fast path */
	f.totalSize = 123456u;
	assert(cam3ad_imgfmt_total_size(&f) == 123456u);

	/* UBWC TP10 (0x0e), UBWC NV12 (0x0c), Bayer UBWC (0x27, 0x2a), GBR/RGB/ARGB */
	assert(cam3ad_imgfmt_is_ubwc(CAM3AD_CAMX_FMT_UBWC_NV12));
	assert(cam3ad_imgfmt_is_yuv_ubwc(CAM3AD_CAMX_FMT_UBWC_NV12));
	assert(cam3ad_imgfmt_is_ubwc(CAM3AD_CAMX_FMT_UBWC_TP10));
	assert(cam3ad_imgfmt_is_10bit(CAM3AD_CAMX_FMT_UBWC_TP10));
	assert(cam3ad_imgfmt_is_bayer_ubwc(CAM3AD_CAMX_FMT_BAYER_UBWC_10));
	assert(cam3ad_imgfmt_is_bayer_ubwc(CAM3AD_CAMX_FMT_BAYER_UBWC_12));
	assert(cam3ad_imgfmt_is_10bit_ubwc(CAM3AD_CAMX_FMT_BAYER_UBWC_10));
	assert(cam3ad_imgfmt_is_gbr_ubwc(CAM3AD_CAMX_FMT_GBR_UBWC));
	assert(cam3ad_imgfmt_is_flex(0x19u) && cam3ad_imgfmt_is_flex(0x1eu));
	assert(!cam3ad_imgfmt_is_flex(0x03u));

	const cam3ad_ubwc_tile_info_t *ti = cam3ad_imgfmt_ubwc_tile_info(CAM3AD_CAMX_FMT_UBWC_TP10);
	assert(ti != NULL && ti->tile_w == 48u && ti->tile_h == 4u);
	assert(cam3ad_imgfmt_ubwc_tile_info(CAM3AD_CAMX_FMT_NV12) == NULL);

	f.format = CAM3AD_CAMX_FMT_RGB;  assert(cam3ad_imgfmt_is_rgb(&f));
	f.format = CAM3AD_CAMX_FMT_GBR;  assert(cam3ad_imgfmt_is_gbr(&f));
	f.format = CAM3AD_CAMX_FMT_ARGB; assert(cam3ad_imgfmt_is_argb(&f));
	assert(!cam3ad_imgfmt_is_raw(NULL));
	assert(!cam3ad_imgfmt_is_yuv(NULL));
	assert(cam3ad_imgfmt_num_planes(NULL) == 0u);
	printf("  [PASS] CamX::ImageFormatUtils bit-exact masks, planes & UBWC math\n");
}

struct mock_csl_state {
	uint32_t magic;
	uint32_t acquire_hits;
	uint32_t release_dev_hits;
	uint32_t alloc_hits;
	uint32_t release_buf_hits;
	uint32_t submit_hits;
	uint32_t hdr_hits;
	uint32_t last_submit_buf;
	uint64_t last_submit_off;
	uint8_t  backing[256];
};

static int32_t mock_acq(void *u, uint32_t s, int32_t *ph, uint32_t d, void *a, uint32_t b, void *c, void *cb, const char *n)
{
	(void)s; (void)d; (void)a; (void)b; (void)c; (void)cb; (void)n;
	struct mock_csl_state *m = (struct mock_csl_state *)u;
	assert(m->magic == 0x51a71234u);
	m->acquire_hits++;
	*ph = 0x777;
	return 0;
}
static int32_t mock_rel_dev(void *u, uint32_t s, int32_t h)
{
	(void)s;
	struct mock_csl_state *m = (struct mock_csl_state *)u;
	assert(m->magic == 0x51a71234u && h == 0x777);
	m->release_dev_hits++;
	return 0;
}
static int32_t mock_alloc(void *u, const char *n, cam3ad_csl_buf_info_t *bi, uint32_t sz, uint32_t al, uint32_t fl, uint64_t hm, uint32_t r)
{
	(void)n; (void)al; (void)fl; (void)hm; (void)r;
	struct mock_csl_state *m = (struct mock_csl_state *)u;
	assert(m->magic == 0x51a71234u && sz <= sizeof(m->backing));
	m->alloc_hits++;
	memset(bi, 0, sizeof(*bi));
	bi->hBuffer = 0x888;
	bi->pVirtualAddr = m->backing;
	bi->offset = 0x50000000u;
	bi->size = sz;
	return 0;
}
static int32_t mock_rel_buf(void *u, uint32_t h)
{
	struct mock_csl_state *m = (struct mock_csl_state *)u;
	assert(m->magic == 0x51a71234u && h == 0x888u);
	m->release_buf_hits++;
	return 0;
}
static int32_t mock_submit(void *u, uint32_t s, int32_t dev, uint32_t h, uint64_t off, uint32_t fl)
{
	(void)s; (void)fl;
	struct mock_csl_state *m = (struct mock_csl_state *)u;
	assert(m->magic == 0x51a71234u && dev == 0x777);
	m->submit_hits++;
	m->last_submit_buf = h;
	m->last_submit_off = off;
	return 0;
}
static uint32_t mock_hdr(void *u, uint32_t t)
{
	struct mock_csl_state *m = (struct mock_csl_state *)u;
	assert(m->magic == 0x51a71234u);
	m->hdr_hits++;
	return cam3ad_cdm_get_cmd_header_size(t);
}

static void
test_default_and_custom_csl_ops(void)
{
	/* A. Built-in default capture backend */
	cam3ad_ofehwl_default_csl_t dcsl;
	cam3ad_ofehwl_csl_ops_t dops;
	cam3ad_ofehwl_default_csl_init(&dcsl);
	cam3ad_ofehwl_bind_default_csl(&dcsl, &dops);
	cam3ad_ofehwl_set_active_csl_ops(&dops);

	int32_t dev = 0;
	assert(cam3ad_ofehwl_csl_acquire_device(1u, &dev, 0u, NULL, 1u, NULL, NULL, "OFE") == 0);
	assert(dev > 0 && dcsl.live_devs == 1u);

	cam3ad_csl_buf_info_t cmd_bi, dmi_bi;
	assert(cam3ad_ofehwl_csl_alloc("cmd", &cmd_bi, 1024u, 64u, 0xc9u, 0ULL, 1u) == 0);
	assert(cam3ad_ofehwl_csl_alloc("dmi", &dmi_bi, 512u, 64u, 0xc9u, 0ULL, 1u) == 0);
	assert(dcsl.live_bufs == 2u && cmd_bi.hBuffer != dmi_bi.hBuffer);
	assert(cmd_bi.pVirtualAddr != NULL && dmi_bi.pVirtualAddr != NULL);

	uint32_t *w = (uint32_t *)cmd_bi.pVirtualAddr;
	uint32_t *w0 = w;
	w = cam3ad_cdm_write_changebase(w, CAM3AD_OFE_TITAN980_BASE_ADDR);
	uint32_t regs[4] = { 4096u, 3072u, 2u, 230u };
	w = cam3ad_cdm_write_regcontinuous(w, 0x0040u, 4u, regs);
	w = cam3ad_cdm_write_dmi(w, CAM3AD_CDM_CMD_DMI, 0x0100u, 0x10u, (uint32_t)dmi_bi.offset, 512u);
	uint32_t byte_len = (uint32_t)((w - w0) * 4u);

	assert(cam3ad_ofehwl_csl_submit(1u, dev, (uint32_t)cmd_bi.hBuffer, 0ULL, byte_len) == 0);
	assert(dcsl.submit_count == 1u && dcsl.captured_count == 1u);
	assert(dcsl.pkts[0].size == byte_len);
	assert(dcsl.pkts[0].cdm_stats.valid);
	assert(dcsl.pkts[0].cdm_stats.last_base_addr == CAM3AD_OFE_TITAN980_BASE_ADDR);
	assert(dcsl.pkts[0].cdm_stats.total_reg_writes == 4u);
	assert(dcsl.pkts[0].cdm_stats.dmi_cmds == 1u);
	assert(dcsl.pkts[0].cdm_stats.total_dmi_bytes == 512u);

	assert(cam3ad_ofehwl_csl_release_buffer((uint32_t)dmi_bi.hBuffer) == 0);
	assert(cam3ad_ofehwl_csl_release_buffer((uint32_t)cmd_bi.hBuffer) == 0);
	assert(cam3ad_ofehwl_csl_release_device(1u, dev) == 0);
	assert(dcsl.live_bufs == 0u && dcsl.live_devs == 0u);
	cam3ad_ofehwl_default_csl_destroy(&dcsl);

	/* B. Custom external decoupled cam3ad_ofehwl_csl_ops_t mock (1-line binding contract) */
	struct mock_csl_state ms;
	memset(&ms, 0, sizeof(ms));
	ms.magic = 0x51a71234u;
	cam3ad_ofehwl_csl_ops_t mops = {
		.user_ctx = &ms,
		.acquire_device = mock_acq,
		.release_device = mock_rel_dev,
		.alloc_buf = mock_alloc,
		.release_buf = mock_rel_buf,
		.submit = mock_submit,
		.cdm_get_cmd_header_size = mock_hdr,
	};
	cam3ad_ofehwl_set_active_csl_ops(&mops);

	int32_t mdev = 0;
	cam3ad_csl_buf_info_t mbi;
	assert(cam3ad_ofehwl_csl_acquire_device(2u, &mdev, 1u, NULL, 1u, NULL, NULL, "MOCK") == 0);
	assert(mdev == 0x777);
	assert(cam3ad_ofehwl_csl_alloc("mbuf", &mbi, 128u, 16u, 0u, 0ULL, 0u) == 0);
	assert(mbi.hBuffer == 0x888 && mbi.pVirtualAddr == ms.backing);
	assert(cam3ad_ofehwl_csl_cdm_hdr_size(CAM3AD_CDM_CMD_DMI) == 3u);
	assert(cam3ad_ofehwl_csl_submit(2u, mdev, (uint32_t)mbi.hBuffer, 64ULL, 32u) == 0);
	assert(ms.last_submit_buf == 0x888u && ms.last_submit_off == 64ULL);
	assert(cam3ad_ofehwl_csl_release_buffer((uint32_t)mbi.hBuffer) == 0);
	assert(cam3ad_ofehwl_csl_release_device(2u, mdev) == 0);
	assert(ms.acquire_hits == 1u && ms.release_dev_hits == 1u && ms.alloc_hits == 1u &&
	       ms.release_buf_hits == 1u && ms.submit_hits == 1u && ms.hdr_hits == 1u);
	cam3ad_ofehwl_set_active_csl_ops(NULL);
	printf("  [PASS] Decoupled cam3ad_ofehwl_csl_ops_t (default capture + custom mock, 0 leaks)\n");
}

static void
test_profiledb_parser(const char *real_pdb_path)
{
	/* Synthetic valid header */
	uint8_t syn[512];
	memset(syn, 0, sizeof(syn));
	memcpy(syn + 0x00, "QTI Chromatix Header", 20);
	uint32_t dsz = 508u, hver = 5u;
	memcpy(syn + 0x1c, &dsz, 4);
	memcpy(syn + 0x20, &hver, 4);
	memcpy(syn + 0x28, "Parameter Parser V5.0.7.3 (2407151012)", 38);
	memcpy(syn + 0x58, "com.qti.ofe.profiledb.default", 29);
	memcpy(syn + 0x90, "OFEProfileDatabase Single Pass Full Snapshot Pass B2Y Profile", 61);

	cam3ad_ofe_profiledb_info_t info;
	assert(cam3ad_ofehwl_parse_profiledb(syn, sizeof(syn), &info));
	assert(info.valid && info.header_version == 5u && info.profile_hits >= 3u);

	/* Negative tests: bad magic, truncated buffer, bad declared size */
	syn[0] = 'X';
	assert(!cam3ad_ofehwl_parse_profiledb(syn, sizeof(syn), &info));
	syn[0] = 'Q';
	assert(!cam3ad_ofehwl_parse_profiledb(syn, 64u, &info));
	uint32_t huge = 999999u;
	memcpy(syn + 0x1c, &huge, 4);
	assert(!cam3ad_ofehwl_parse_profiledb(syn, sizeof(syn), &info));

	/* Real Stock Android 15 com.qti.ofe.profiledb.default.bin if provided */
	if (real_pdb_path != NULL && real_pdb_path[0] != '\0') {
		assert(cam3ad_ofehwl_load_profiledb_file(real_pdb_path, &info));
		assert(info.valid);
		assert(info.file_size == 8795u);
		assert(info.declared_size == 8791u);
		assert(info.header_version == 5u);
		assert(strcmp(info.db_name, "com.qti.ofe.profiledb.default") == 0);
		assert(info.has_ofe_db && info.has_full_snapshot_pass && info.has_b2y_profile);
		assert(info.profile_hits >= 5u);
		printf("  [PASS] Real Stock com.qti.ofe.profiledb.default.bin (%uB, %s, hits=%u)\n",
		    info.file_size, info.parser_version, info.profile_hits);
	} else {
		printf("  [PASS] Synthetic ProfileDB parser + negative checks\n");
	}
}

int
main(int argc, char **argv)
{
	const char *pdb = (argc > 1) ? argv[1] : NULL;
	test_abi_layout();
	test_cdm_bit_exact();
	test_image_format_utils();
	test_default_and_custom_csl_ops();
	test_profiledb_parser(pdb);
	printf("ALL_CAM_OFEHWL_C_TESTS_PASS\n");
	return 0;
}
'''


def verify_symbol_closure(repo: Path, stock_dir: Path) -> None:
    """Verify 100% ELF symbol closure for libofestriping.so + com.qti.hwcfg.ofe.so + libcamxofehwl.so."""
    req_libs = [
        "libcamximageformatutils.so",
        "libcamxsettingsmanager.so",
        "libofestriping.so",
        "com.qti.hwcfg.ofe.so",
        "libcamxofehwl.so",
    ]
    if not all((stock_dir / fn).exists() for fn in req_libs):
        print(f"  [SKIP] stock_re_full OFE libs not present at {stock_dir}")
        return

    # 1. Collect all symbols registered in bionic_shims.c + cam3ad_hwliq.c + cam3ad_ofehwl.c
    provided = set()
    for rel in [
        "userland/cam3ad/bionic_shims.c",
        "userland/cam3ad/cam3ad_hwliq.c",
        "userland/cam3ad/cam3ad_ofehwl.c",
    ]:
        txt = (repo / rel).read_text(encoding="utf-8")
        for m in re.finditer(r'(?:ADD_CORE|ADD_FALLBACK|ADD_OFE_CORE|bionic_elf_add_shim)\s*\([^"]*?"([^"]+)"', txt):
            provided.add(m.group(1))
        # Direct Darwin libc/libm table in bionic_shims.c
        m_dir = re.search(r"k_direct\[\]\s*=\s*\{(.*?)\};", txt, re.S)
        if m_dir:
            for sm in re.finditer(r'"([^"]+)"', m_dir.group(1)):
                provided.add(sm.group(1))

    # 2. Collect all defined symbols from loaded Stock libraries
    loaded_libs = [
        "libc++.so",
        "com.qti.stats.common.so",
        "libopencv3a.so",
        "libcamximageformatutils.so",
        "libcamxsettingsmanager.so",
        "libcamxcoreutils.so",
        "libhwliqinterface2.so",
        "libofestriping.so",
        "com.qti.hwcfg.ofe.so",
        "libcamxofehwl.so",
    ]
    for fn in loaded_libs:
        p = stock_dir / fn
        if not p.exists():
            continue
        out = subprocess.check_output(["nm", "-D", "--defined-only", str(p)], text=True)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                provided.add(parts[-1].split("@")[0])

    # 3. Verify 0 unresolved symbols across all 3 OFE libraries
    missing = {}
    total_undef = 0
    for fn in req_libs:
        p = stock_dir / fn
        out = subprocess.check_output(["nm", "-D", "--undefined-only", str(p)], text=True)
        for line in out.splitlines():
            parts = line.split()
            if not parts:
                continue
            sym = parts[-1].split("@")[0]
            total_undef += 1
            if sym not in provided:
                missing.setdefault(fn, []).append(sym)

    if missing:
        for fn, syms in missing.items():
            print(f"  [FAIL] {fn} missing {len(syms)} symbols: {syms[:10]}")
        sys.exit(1)
    print(f"  [PASS] ELF symbol closure: 0 missing across {total_undef} UNDEF symbols in 3 Stock OFE libs")


def verify_hygiene(repo: Path) -> None:
    """Verify pure LF (CR=0) and zero forbidden strings across all N1b/N0 owned files."""
    files = [
        "userland/camera_device_stream.inc",
        "userland/cam3ad/cam3ad_ofehwl.h",
        "userland/cam3ad/cam3ad_ofehwl.c",
        "userland/cam3ad/cam3ad_main.c",
        "scripts/kernel/test_cam_ofehwl_host.py",
    ]
    forbidden = b"anni" + b"bale"
    for rel in files:
        raw = (repo / rel).read_bytes()
        assert b"\r" not in raw, f"CR found in {rel}"
        assert forbidden not in raw.lower(), f"forbidden token in {rel}"
    print(f"  [PASS] Hygiene check: CR=0 and clean naming across {len(files)} owned files")


def main() -> int:
    repo = Path(__file__).resolve().parents[2]
    stock_dir = Path(os.environ.get("STOCK_RE_DIR", "/root/hakios-nx789j/stock_re_full"))
    real_pdb = stock_dir / "com.qti.ofe.profiledb.default.bin"
    cc = os.environ.get("HOST_CC", "clang")

    print(f"[test_cam_ofehwl_host] repo={repo} cc={cc}")
    verify_hygiene(repo)

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        test_c = td_path / "test_ofehwl.c"
        test_bin = td_path / "test_ofehwl"
        test_c.write_text(TEST_C, encoding="utf-8")

        cmd = [
            cc,
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            "-DCAM3AD_OFEHWL_HOST_TEST=1",
            "-DCAM3AD_HWLIQ_HOST_TEST=1",
            f"-I{repo / 'userland'}",
            f"-I{repo / 'userland' / 'cam3ad'}",
            str(test_c),
            str(repo / "userland" / "cam3ad" / "cam3ad_ofehwl.c"),
            "-lm",
            "-lpthread",
            "-o",
            str(test_bin),
        ]
        subprocess.run(cmd, check=True)
        run_cmd = [str(test_bin)]
        if real_pdb.exists():
            run_cmd.append(str(real_pdb))
        env = dict(os.environ)
        env.setdefault("ASAN_OPTIONS", "detect_leaks=1:abort_on_error=1")
        env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")
        subprocess.run(run_cmd, check=True, env=env)

    if stock_dir.exists():
        verify_symbol_closure(repo, stock_dir)

    print("TEST_CAM_OFEHWL_HOST_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
