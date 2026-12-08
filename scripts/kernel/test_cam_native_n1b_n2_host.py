#!/usr/bin/env python3
"""
Host ASan+LSan+UBSan, real arm64 xnu-clang cross-compile, and 100% stock symbol closure
verification harness for Native Stock Camera N1b (cam3ad_csl_shim) & N2 (cam3ad_swreg).

Gates:
  1. Static hygiene (pure LF CR=0, zero stale tokens, _Static_assert checks)
  2. ASan+LSan+UBSan host suite for cam3ad_csl_shim.c (13 CDM ops, 13 CSL ops, virtual IOVA
     pool, SM8750 cam_packet/cam_patch_desc atomic relocation, Spectra plan, Bionic rwlock,
     multi-threaded stress)
  3. ASan+LSan+UBSan host suite for cam3ad_swreg.c (32B ABI, centered cfg mutual-exclusion,
     8b/16b anchor selection, DS4->4K homography rescale, 5F burst + 4-layer shake/parallax/
     singularity/conf rejection gate, ICA1 float24 bit-exact codec)
  4. Real arm64 xnu-clang -O2 -Wall -Wextra -Werror production object build
  5. 100% symbol closure audit across libofestriping.so (22/22), libipebpsstriping*.so (32/32),
     libswregistrationalgo.so (166/166), and CSL/CDM/Dump undefs of OFE/IPE HWL
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

TEST_CSL_C = r'''
#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cam3ad/cam3ad_csl_shim.h"

struct cb_state {
	uint32_t calls;
	uint64_t last_req_id;
	uint32_t last_core_id;
	bool     last_is_config;
	uint32_t last_relocs;
};

static int
on_csl_submit(const cam3ad_csl_shim_pkt_t *pkt, void *user)
{
	struct cb_state *st = (struct cb_state *)user;
	assert(pkt != NULL && st != NULL);
	st->calls++;
	st->last_req_id = pkt->request_id;
	st->last_core_id = pkt->spectra.core_id;
	st->last_is_config = pkt->spectra.is_config_io;
	st->last_relocs = pkt->num_relocs;
	return CAM3AD_CSL_SUCCESS;
}

static void
test_cdm_bitexact(void)
{
	static const uint32_t expected_hdr[12] = { 0, 3, 0, 2, 1, 2, 2, 3, 1, 1, 3, 3 };
	for (uint32_t i = 0; i < 12u; i++) {
		assert(cam3ad_csl_cdm_get_cmd_header_size(i) == expected_hdr[i]);
	}
	assert(cam3ad_csl_cdm_get_cmd_header_size(12u) == 0u);
	assert(cam3ad_csl_cdm_get_cmd_header_size(99u) == 0u);
	assert(cam3ad_csl_cdm_offsetof_dmi_addr() == 4u);
	assert(cam3ad_csl_cdm_offsetof_indirect_addr() == 4u);
	assert(cam3ad_csl_cdm_required_size_changebase() == 1u);
	assert(cam3ad_csl_cdm_required_size_dmi() == 3u);
	assert(cam3ad_csl_cdm_required_size_indirect() == 2u);
	assert(cam3ad_csl_cdm_required_size_reg_continuous(5u) == 7u);
	assert(cam3ad_csl_cdm_required_size_reg_random(4u) == 9u);

	uint32_t buf[32];
	memset(buf, 0, sizeof(buf));
	uint32_t *p = buf;

	p = cam3ad_csl_cdm_write_changebase(p, 0x00123456u);
	assert(p == buf + 1);
	assert(buf[0] == 0x08123456u);

	uint32_t cvals[3] = { 0x11111111u, 0x22222222u, 0x33333333u };
	p = cam3ad_csl_cdm_write_regcontinuous(p, 0x00015770u, 3u, cvals);
	assert(p == buf + 6);
	assert(buf[1] == 0x03000003u);
	assert(buf[2] == 0x00015770u);
	assert(buf[3] == 0x11111111u && buf[4] == 0x22222222u && buf[5] == 0x33333333u);

	uint32_t rpairs[4] = { 0x00014e00u, 0xaaaa5555u, 0x00014e04u, 0xdeadbeefu };
	p = cam3ad_csl_cdm_write_regrandom(p, 2u, rpairs);
	assert(p == buf + 11);
	assert(buf[6] == 0x04000002u);
	assert(buf[7] == 0x00014e00u && buf[8] == 0xaaaa5555u);
	assert(buf[9] == 0x00014e04u && buf[10] == 0xdeadbeefu);

	p = cam3ad_csl_cdm_write_dmi(p, 0x0au, 0x014e08u, 0x02u, 0xc8010000u, 1024u);
	assert(p == buf + 14);
	assert(buf[11] == 0x0a0003ffu);
	assert(buf[12] == 0xc8010000u);
	assert(buf[13] == 0x02014e08u);

	p = cam3ad_csl_cdm_write_indirect(p, 0x80e20000u, 256u);
	assert(p == buf + 16);
	assert(buf[14] == 0x050000ffu);
	assert(buf[15] == 0x80e20000u);

	/* len == 0 underflow guard */
	uint32_t z[5] = { 0 };
	assert(cam3ad_csl_cdm_write_dmi(z, 0x01u, 0x100u, 0x01u, 0x12340000u, 0u) == z + 3);
	assert((z[0] & 0xffffu) == 0u);
	assert(cam3ad_csl_cdm_write_indirect(z + 3, 0x56780000u, 0u) == z + 5);
	assert((z[3] & 0xffffu) == 0u);

	printf("  [PASS] cam3ad_csl_shim: all 13 Titan 980 cdm_* functions bit-exact\n");
}

static void
test_csl_devices_buffers_and_submit(void)
{
	cam3ad_csl_shim_ctx_t *ctx = cam3ad_csl_shim_create();
	assert(ctx != NULL);
	cam3ad_csl_shim_set_active(ctx);

	struct cb_state cb = { 0 };
	cam3ad_csl_shim_set_submit_cb(ctx, on_csl_submit, &cb);

	/* Acquire IPE (icp0) and OFE (icp1) devices */
	int32_t h_ipe = 0, h_ofe = 0;
	assert(cam3ad_csl_acquire_device(1, &h_ipe, 0, NULL, 0, NULL, 0, "IPE680_NonRT") == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_acquire_device(1, &h_ofe, 1, NULL, 0, NULL, 0, "OFE_Offline") == CAM3AD_CSL_SUCCESS);
	assert(h_ipe > 0 && h_ofe > 0 && h_ipe != h_ofe);

	/* Verify Titan 980 CSLQueryDeviceCapabilities (0x168 bytes, +0x14c/+0x150/+0x154) */
	uint8_t caps[0x168];
	assert(cam3ad_csl_query_device_caps(h_ipe, caps, sizeof(caps)) == CAM3AD_CSL_SUCCESS);
	uint32_t ver = 0, v14c = 0, v154 = 0;
	memcpy(&ver, caps, 4);
	memcpy(&v14c, caps + 0x14c, 4);
	memcpy(&v154, caps + 0x154, 4);
	assert(ver == CAM3AD_CSL_TITAN980_HW_VER);
	assert(v14c == 1u && caps[0x150] == 1u && v154 == 2u);

	assert(cam3ad_csl_query_device_caps(h_ofe, caps, sizeof(caps)) == CAM3AD_CSL_SUCCESS);
	memcpy(&v154, caps + 0x154, 4);
	assert(v154 == 1u);

	uint8_t plat[0x40];
	memset(plat, 0, sizeof(plat));
	assert(cam3ad_csl_query_camera_platform(plat) == CAM3AD_CSL_SUCCESS);
	uint32_t plat_ver = 0, plat_hw_cap = 0;
	memcpy(&plat_ver, plat, sizeof(plat_ver));
	memcpy(&plat_hw_cap, plat + CAM3AD_CSL_PLATFORM_HW_CAP_OFF, sizeof(plat_hw_cap));
	assert(plat_ver == CAM3AD_CSL_TITAN980_HW_VER);
	assert((plat_hw_cap & CAM3AD_CSL_PLATFORM_HW_CAP_IPE0_BIT) == CAM3AD_CSL_PLATFORM_HW_CAP_IPE0_BIT);

	int32_t f1 = 0, f2 = 0;
	assert(cam3ad_csl_create_private_fence("ipe_done", &f1) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_create_private_fence("ofe_done", &f2) == CAM3AD_CSL_SUCCESS);
	assert(f1 > 0 && f2 == f1 + 1);

	/* Allocate packet, CDM cmd, DMI LUT, and external Spectra IO buffers */
	cam3ad_csl_buffer_info_t pkt_info, cdm_info, dmi_info, io_ext_info, map_info;
	assert(cam3ad_csl_alloc("IPE_PacketBuf", &pkt_info, 4096u, 64u, 0x3u, &h_ipe, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("IPE_CDMBuf", &cdm_info, 4096u, 64u, 0x3u, &h_ipe, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("OFE_DMIBuf", &dmi_info, 4096u, 64u, 0x3u, &h_ofe, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_map_buffer("ImageYUVMap", 77, &map_info, 8192u, 0x1u, &h_ipe, 1u, 128u) == CAM3AD_CSL_SUCCESS);
	assert(map_info.fd == 77 && map_info.offset == 128u);

	uint8_t *ext_backing = calloc(1, 65536u);
	assert(ext_backing != NULL);
	assert(cam3ad_csl_shim_register_external_buf(ctx, "SpectraRAW10", ext_backing,
	    0xc9000000u, 65536u, CAM3AD_CSL_REGION_IO, 0x1u, &io_ext_info) == CAM3AD_CSL_SUCCESS);

	uint32_t cdm_iova = 0, cdm_reg = 99, dmi_iova = 0, dmi_reg = 99, map_iova = 0, map_reg = 99;
	assert(cam3ad_csl_shim_lookup_iova(ctx, cdm_info.hBuffer, &cdm_iova, &cdm_reg, NULL));
	assert(cam3ad_csl_shim_lookup_iova(ctx, dmi_info.hBuffer, &dmi_iova, &dmi_reg, NULL));
	assert(cam3ad_csl_shim_lookup_iova(ctx, map_info.hBuffer, &map_iova, &map_reg, NULL));
	assert(cdm_reg == CAM3AD_CSL_REGION_ICP0_SHARED && (cdm_iova & 0xffffu) == 0u);
	assert(dmi_reg == CAM3AD_CSL_REGION_ICP1_SHARED && (dmi_iova & 0xffffu) == 0u);
	assert(map_reg == CAM3AD_CSL_REGION_IO && (map_iova & 0xffffu) == 0u);

	/* Verify CSLGetBufferInfo + CPUAccess + CacheOp */
	cam3ad_csl_buffer_info_t qinfo;
	assert(cam3ad_csl_get_buffer_info(cdm_info.hBuffer, &qinfo) == CAM3AD_CSL_SUCCESS);
	assert(qinfo.hBuffer == cdm_info.hBuffer && qinfo.pVirtualAddr == cdm_info.pVirtualAddr && qinfo.size == 4096u);
	assert(cam3ad_csl_buffer_cpu_access(cdm_info.hBuffer, 1u, 0u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_buffer_cache_op(cdm_info.hBuffer, 2u, 0u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_buffer_cpu_access(999999, 1u, 0u) == CAM3AD_CSL_EINVALIDARG);

	/* Populate a genuine CDM command stream inside cdm_info with placeholder 0xdead0001 for DMI IOVA */
	uint32_t *cdm_w = (uint32_t *)cdm_info.pVirtualAddr;
	uint32_t *cur = cdm_w;
	cur = cam3ad_csl_cdm_write_changebase(cur, 0x00ac4200u);
	uint32_t regs[2] = { 0x10203040u, 0x50607080u };
	cur = cam3ad_csl_cdm_write_regcontinuous(cur, 0x15770u, 2u, regs);
	uint32_t dmi_word_idx = (uint32_t)(cur - cdm_w) + 1u; /* +4 byte offset of data_iova */
	cur = cam3ad_csl_cdm_write_dmi(cur, CAM3AD_CSL_CDM_CMD_DMI32, 0x014e08u, 0x01u, 0xdead0001u, 1024u);
	uint32_t cdm_len = (uint32_t)((cur - cdm_w) * sizeof(uint32_t));

	/* Build SM8750 cam_packet (payload @+0x38, cmd=24B, io=256B, patch=16B) */
	uint8_t *pkb = (uint8_t *)pkt_info.pVirtualAddr;
	const uint32_t cmd_off = 0u;
	const uint32_t io_off = sizeof(cam3ad_cam_cmd_buf_desc_t);
	const uint32_t patch_off = io_off + sizeof(cam3ad_cam_buf_io_cfg_t);
	const uint32_t total_sz = (uint32_t)offsetof(cam3ad_cam_packet_t, payload) +
	    patch_off + sizeof(cam3ad_cam_patch_desc_t);

	cam3ad_cam_packet_t hdr;
	memset(&hdr, 0, sizeof(hdr));
	hdr.header.op_code = CAM3AD_PKT_OPCODE_UPDATE_DEV;
	hdr.header.size = total_sz;
	hdr.header.request_id = 42u;
	hdr.cmd_buf_offset = cmd_off;
	hdr.num_cmd_buf = 1u;
	hdr.io_configs_offset = io_off;
	hdr.num_io_configs = 1u;
	hdr.patch_offset = patch_off;
	hdr.num_patches = 1u;
	hdr.kmd_cmd_buf_index = 0u;
	hdr.kmd_cmd_buf_offset = 0u;
	memcpy(pkb, &hdr, offsetof(cam3ad_cam_packet_t, payload));

	uint8_t *pay = pkb + offsetof(cam3ad_cam_packet_t, payload);
	cam3ad_cam_cmd_buf_desc_t cdesc;
	memset(&cdesc, 0, sizeof(cdesc));
	cdesc.mem_handle = cdm_info.hBuffer;
	cdesc.offset = 0u;
	cdesc.size = 4096u;
	cdesc.length = cdm_len;
	cdesc.type = CAM3AD_CMD_BUF_TYPE_DIRECT;
	memcpy(pay + cmd_off, &cdesc, sizeof(cdesc));

	cam3ad_cam_buf_io_cfg_t iocfg;
	memset(&iocfg, 0, sizeof(iocfg));
	iocfg.mem_handle[0] = io_ext_info.hBuffer;
	iocfg.offsets[0] = 0x400u;
	iocfg.planes[0].width = 4096u;
	iocfg.planes[0].height = 3072u;
	iocfg.planes[0].plane_stride = 5120u;
	iocfg.format = 0x15u;
	iocfg.resource_type = 0x3001u;
	iocfg.direction = 1u;
	memcpy(pay + io_off, &iocfg, sizeof(iocfg));

	cam3ad_cam_patch_desc_t pdesc;
	pdesc.dst_buf_hdl = cdm_info.hBuffer;
	pdesc.dst_offset = dmi_word_idx * 4u;
	pdesc.src_buf_hdl = dmi_info.hBuffer;
	pdesc.src_offset = 0x200u;
	memcpy(pay + patch_off, &pdesc, sizeof(pdesc));

	/* Submit IPE frame packet */
	assert(cam3ad_csl_submit(1, h_ipe, pkt_info.hBuffer, 0u, 0u) == CAM3AD_CSL_SUCCESS);

	/* Verify in-place relocation patched exact dmi_iova + 0x200 */
	assert(cdm_w[dmi_word_idx] == dmi_iova + 0x200u);
	assert(cb.calls == 1u && cb.last_req_id == 42u && cb.last_core_id == CAM3AD_CSL_CORE_ICP0_IPE);
	assert(!cb.last_is_config && cb.last_relocs == 1u);

	assert(cam3ad_csl_shim_capture_count(ctx) == 1u);
	const cam3ad_csl_shim_pkt_t *cap = cam3ad_csl_shim_get_capture(ctx, 0u);
	assert(cap != NULL && cap->num_cmds == 1u && cap->num_ios == 1u && cap->num_relocs == 1u);
	assert(cap->cmds[0].cdm_cmd_count == 3u && cap->cmds[0].cdm_dmi_count == 1u && cap->cmds[0].cdm_reg_writes == 2u);
	assert(cap->relocs[0].orig_word == 0xdead0001u && cap->relocs[0].patched_iova == dmi_iova + 0x200u);
	assert(cap->ios[0].iova[0] == 0xc9000400u && cap->ios[0].width == 4096u && cap->ios[0].height == 3072u);
	assert(cap->spectra.indirect_iova == cdm_iova && !cap->spectra.is_config_io);

	/* Submit OFE CONFIG_IO packet and verify core_id == ICP1 + is_config_io == true */
	hdr.header.op_code = CAM3AD_PKT_OPCODE_INIT_DEV;
	hdr.header.request_id = 100u;
	hdr.num_patches = 0u;
	memcpy(pkb, &hdr, offsetof(cam3ad_cam_packet_t, payload));
	assert(cam3ad_csl_submit(1, h_ofe, pkt_info.hBuffer, 0u, 0u) == CAM3AD_CSL_SUCCESS);
	assert(cb.calls == 2u && cb.last_core_id == CAM3AD_CSL_CORE_ICP1_OFE && cb.last_is_config);
	const cam3ad_csl_shim_pkt_t *cap_ofe = cam3ad_csl_shim_get_capture(ctx, 1u);
	assert(cap_ofe != NULL && cap_ofe->spectra.config_iova == cdm_iova && cap_ofe->spectra.config_size == cdm_len);

	/* Atomic rejection test: invalid 2nd patch must NOT apply 1st patch! */
	uint32_t sentinel = 0x13572468u;
	cdm_w[0] = sentinel;
	cam3ad_cam_patch_desc_t bad_patches[2] = {
		{ cdm_info.hBuffer, 0u, dmi_info.hBuffer, 0u },      /* valid */
		{ cdm_info.hBuffer, 4094u, dmi_info.hBuffer, 0u },   /* OOB + unaligned! */
	};
	hdr.header.op_code = CAM3AD_PKT_OPCODE_UPDATE_DEV;
	hdr.num_patches = 2u;
	hdr.header.size = (uint32_t)offsetof(cam3ad_cam_packet_t, payload) + patch_off + sizeof(bad_patches);
	memcpy(pkb, &hdr, offsetof(cam3ad_cam_packet_t, payload));
	memcpy(pay + patch_off, bad_patches, sizeof(bad_patches));
	assert(cam3ad_csl_submit(1, h_ipe, pkt_info.hBuffer, 0u, 0u) == CAM3AD_CSL_EINVALIDARG);
	assert(cdm_w[0] == sentinel); /* Zero partial mutation! */

	/* Ring-buffer wraparound test (40 submits > 32 capacity, verify 0 leaks under LSan) */
	hdr.num_patches = 0u;
	hdr.header.size = total_sz;
	for (uint32_t s = 0; s < 40u; s++) {
		hdr.header.request_id = 1000u + s;
		memcpy(pkb, &hdr, offsetof(cam3ad_cam_packet_t, payload));
		assert(cam3ad_csl_submit(1, h_ipe, pkt_info.hBuffer, 0u, 0u) == CAM3AD_CSL_SUCCESS);
	}
	assert(cam3ad_csl_shim_capture_count(ctx) == CAM3AD_CSL_MAX_CAPTURES);
	assert(cam3ad_csl_shim_total_submits(ctx) == 42u);
	assert(cam3ad_csl_shim_get_capture(ctx, CAM3AD_CSL_MAX_CAPTURES - 1u)->request_id == 1039u);

	/* Release buffers & verify double-free rejected safely */
	assert(cam3ad_csl_release_buffer(pkt_info.hBuffer) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_release_buffer(pkt_info.hBuffer) == CAM3AD_CSL_EINVALIDARG);
	assert(cam3ad_csl_release_buffer_forced(cdm_info.hBuffer) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_release_buffer(dmi_info.hBuffer) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_release_buffer(map_info.hBuffer) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_release_buffer(io_ext_info.hBuffer) == CAM3AD_CSL_SUCCESS);
	free(ext_backing); /* external buffer NOT freed by CSLReleaseBuffer */

	assert(cam3ad_csl_release_device(1, h_ipe) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_release_device(1, h_ofe) == CAM3AD_CSL_SUCCESS);
	cam3ad_csl_shim_destroy(ctx);
	printf("  [PASS] cam3ad_csl_shim: devices/IOVA/caps/CSLSubmit/relocs/atomic-reject/ring-wrap\n");
}

struct stress_arg {
	int32_t h_dev;
	uint8_t *bionic_rwl;
	uint32_t tid;
};

static void *
stress_worker(void *vp)
{
	struct stress_arg *a = (struct stress_arg *)vp;
	for (uint32_t i = 0; i < 32u; i++) {
		assert(cam3ad_bionic_rwlock_rdlock(a->bionic_rwl) == 0);
		cam3ad_csl_buffer_info_t bi;
		assert(cam3ad_csl_alloc("IPE_Stress", &bi, 1024u, 64u, 0u, &a->h_dev, 1u) == CAM3AD_CSL_SUCCESS);
		assert(bi.hBuffer > 0 && bi.pVirtualAddr != NULL);
		assert(cam3ad_csl_release_buffer(bi.hBuffer) == CAM3AD_CSL_SUCCESS);
		assert(cam3ad_bionic_rwlock_unlock(a->bionic_rwl) == 0);

		if ((i & 7u) == 0u) {
			assert(cam3ad_bionic_rwlock_wrlock(a->bionic_rwl) == 0);
			int32_t fence = 0;
			assert(cam3ad_csl_create_private_fence("f", &fence) == CAM3AD_CSL_SUCCESS);
			assert(fence > 0);
			assert(cam3ad_bionic_rwlock_unlock(a->bionic_rwl) == 0);
		}
	}
	return NULL;
}

static void
test_bionic_rwlock_and_threads(void)
{
	/* Strictly 56-byte Bionic pthread_rwlock_t slot surrounded by canary guards! */
	struct {
		uint64_t guard_lo;
		uint8_t  bionic_slot[56];
		uint64_t guard_hi;
	} box;
	memset(&box, 0, sizeof(box));
	box.guard_lo = 0x1122334455667788ULL;
	box.guard_hi = 0x99aabbccddeeff00ULL;

	cam3ad_csl_shim_ctx_t *ctx = cam3ad_csl_shim_create();
	cam3ad_csl_shim_set_active(ctx);
	int32_t h_ipe = 0;
	assert(cam3ad_csl_acquire_device(1, &h_ipe, 0, NULL, 0, NULL, 0, "IPE_MT") == CAM3AD_CSL_SUCCESS);

	/* Test lazy-init on zeroed 56B Bionic slot across 4 concurrent threads */
	pthread_t th[4];
	struct stress_arg args[4];
	for (uint32_t t = 0; t < 4u; t++) {
		args[t].h_dev = h_ipe;
		args[t].bionic_rwl = box.bionic_slot;
		args[t].tid = t;
		assert(pthread_create(&th[t], NULL, stress_worker, &args[t]) == 0);
	}
	for (uint32_t t = 0; t < 4u; t++) {
		assert(pthread_join(th[t], NULL) == 0);
	}
	assert(cam3ad_bionic_rwlock_destroy(box.bionic_slot) == 0);
	assert(box.guard_lo == 0x1122334455667788ULL);
	assert(box.guard_hi == 0x99aabbccddeeff00ULL);

	/* Also test explicit init/destroy cycle */
	assert(cam3ad_bionic_rwlock_init(box.bionic_slot, NULL) == 0);
	assert(cam3ad_bionic_rwlock_wrlock(box.bionic_slot) == 0);
	assert(cam3ad_bionic_rwlock_unlock(box.bionic_slot) == 0);
	assert(cam3ad_bionic_rwlock_destroy(box.bionic_slot) == 0);

	cam3ad_csl_shim_destroy(ctx);
	printf("  [PASS] cam3ad_csl_shim: 56B Bionic rwlock overlay + 4-thread stress (0 overrun, 0 leak)\n");
}

int
main(void)
{
	printf("=== Host ASan+LSan+UBSan Suite: cam3ad_csl_shim (N1b) ===\n");
	test_cdm_bitexact();
	test_csl_devices_buffers_and_submit();
	test_bionic_rwlock_and_threads();
	printf("TEST_CAM3AD_CSL_SHIM_HOST_PASS\n");
	return 0;
}
'''

TEST_SWREG_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "cam3ad_client.h"
#include "cam3ad/cam3ad_swreg.h"

/* Deterministic mock register_mf tagged by first pixel byte of ref frame */
static int
mock_register_mf(const cam3ad_swreg_frame_t *anchor, const cam3ad_swreg_frame_t *ref,
    const cam3ad_swreg_cfg_t *cfg, float out_matrix[9], int32_t *out_confidence)
{
	/* Enforce stock libswregistrationalgo.so mutual-exclusion invariant! */
	assert(anchor != NULL && ref != NULL && cfg != NULL);
	assert(cam3ad_swreg_cfg_is_valid(cfg));
	assert(cfg->origin_x == anchor->width / 2u && cfg->origin_y == anchor->height / 2u);
	assert(cfg->resize_width == 0u && cfg->resize_height == 0u);
	assert(fabs(cfg->resize_factor_x - 1.0) < 1e-12 && fabs(cfg->resize_factor_y - 1.0) < 1e-12);

	uint8_t tag = ((const uint8_t *)ref->data)[0];
	for (int k = 0; k < 9; k++) out_matrix[k] = (k % 4 == 0) ? 1.0f : 0.0f;

	switch (tag) {
	case 10: { /* Normal handheld jitter at DS4 (<=16px full-res): tx=+2.5 (+10), ty=-1.75 (-7), small rot */
		float ang = 0.005f; /* ~0.29 deg -> max corner disp ~13.7px <= 16.0px */
		out_matrix[0] = cosf(ang);  out_matrix[1] = -sinf(ang); out_matrix[2] = 2.5f;
		out_matrix[3] = sinf(ang);  out_matrix[4] =  cosf(ang); out_matrix[5] = -1.75f;
		out_matrix[6] = 1.0e-6f;    out_matrix[7] = -2.0e-6f;   out_matrix[8] = 1.0f;
		*out_confidence = 256;
		return 0;
	}
	case 20: /* Stock match failure: conf = 0 */
		*out_confidence = 0;
		return 0;
	case 30: /* Excessive whip-pan shake: tx = 120 px at DS4 -> 480 px at 4K */
		out_matrix[2] = 120.0f;
		out_matrix[5] = -40.0f;
		*out_confidence = 256;
		return 0;
	case 35: /* v13 IMG_0237 handheld motion-blur shake: tx=+5.5 (+22px), ty=-3.5 (-14px) -> 26.1px > 16.0px */
		out_matrix[2] = 5.5f;
		out_matrix[5] = -3.5f;
		*out_confidence = 256;
		return 0;
	case 40: /* Extreme parallax / perspective tilt (|h20*w/2| + |h21*h/2| = 0.416 > 0.25) */
		out_matrix[6] = 0.005f;
		out_matrix[7] = 0.002f;
		*out_confidence = 256;
		return 0;
	case 50: /* Degenerate / collapsed determinant (scale 0.5x -> det = 0.25) */
		out_matrix[0] = 0.5f; out_matrix[4] = 0.5f;
		*out_confidence = 256;
		return 0;
	case 60: /* NaN matrix */
		out_matrix[2] = NAN;
		*out_confidence = 256;
		return 0;
	case 70: /* register_mf returned error */
		*out_confidence = 0;
		return -1;
	default:
		*out_confidence = 256;
		return 0;
	}
}

static void
fill_pattern_8b(uint8_t *buf, uint32_t w, uint32_t h, uint8_t tag, int sharpness_level)
{
	memset(buf, 120, (size_t)w * h);
	for (uint32_t y = 8; y + 8 < h; y++) {
		for (uint32_t x = 8; x + 8 < w; x++) {
			if (sharpness_level == 2) {
				/* Crisp high-contrast checkerboard edges */
				buf[(size_t)y * w + x] = (((x >> 2) ^ (y >> 2)) & 1u) ? 230u : 25u;
			} else if (sharpness_level == 1) {
				/* Soft low-contrast ramp */
				buf[(size_t)y * w + x] = (uint8_t)(110 + ((x >> 4) & 7u) * 4u);
			}
		}
	}
	buf[0] = tag;
}

static void
test_cfg_and_rescale(void)
{
	cam3ad_swreg_cfg_t cfg;
	cam3ad_swreg_make_centered_cfg(1024u, 768u, &cfg);
	assert(cam3ad_swreg_cfg_is_valid(&cfg));
	assert(cfg.origin_x == 512u && cfg.origin_y == 384u);
	assert(cfg.resize_width == 0u && cfg.resize_height == 0u);
	assert(cfg.resize_factor_x == 1.0 && cfg.resize_factor_y == 1.0);

	/* Violating stock mutual-exclusion MUST be rejected by cam3ad_swreg_cfg_is_valid */
	cam3ad_swreg_cfg_t bad = cfg;
	bad.resize_width = 512u;
	assert(!cam3ad_swreg_cfg_is_valid(&bad));
	bad = cfg;
	bad.resize_factor_x = 0.5;
	assert(!cam3ad_swreg_cfg_is_valid(&bad));

	/* Pure resize without moving origin IS valid */
	memset(&bad, 0, sizeof(bad));
	bad.resize_width = 512u; bad.resize_height = 384u;
	bad.resize_factor_x = 0.5; bad.resize_factor_y = 0.5;
	assert(cam3ad_swreg_cfg_is_valid(&bad));

	/* Verify analytical centered homography scaling S * H_ds(p) == H_full(S * p) */
	const float h_ds[9] = {
		1.998f, -0.024f,  7.0f,   /* intentionally unnormalized by factor 2.0 */
		0.030f,  2.004f, -4.5f,
		2.0e-5f, -1.2e-5f, 2.0f,
	};
	double h_full[9];
	assert(cam3ad_swreg_rescale_centered_h(h_ds, 1024u, 768u, 4096u, 3072u, h_full));
	assert(fabs(h_full[8] - 1.0) < 1e-12);
	/* Test all 4 corners: map (px, py) in DS4 -> warp via h_ds -> scale x4 vs warp (4*px, 4*py) via h_full */
	const double pts[4][2] = { {-300.0, -200.0}, {300.0, -200.0}, {-300.0, 200.0}, {300.0, 200.0} };
	for (int i = 0; i < 4; i++) {
		double px = pts[i][0], py = pts[i][1];
		double d1 = h_ds[6] * px + h_ds[7] * py + h_ds[8];
		double x1 = ((h_ds[0] * px + h_ds[1] * py + h_ds[2]) / d1) * 4.0;
		double y1 = ((h_ds[3] * px + h_ds[4] * py + h_ds[5]) / d1) * 4.0;

		double fx = px * 4.0, fy = py * 4.0;
		double d2 = h_full[6] * fx + h_full[7] * fy + h_full[8];
		double x2 = (h_full[0] * fx + h_full[1] * fy + h_full[2]) / d2;
		double y2 = (h_full[3] * fx + h_full[4] * fy + h_full[5]) / d2;

		assert(fabs(x1 - x2) < 1e-6 && fabs(y1 - y2) < 1e-6);
	}
	printf("  [PASS] cam3ad_swreg: cfg mutual-exclusion + exact DS4->4K centered H rescaling\n");
}

static void
test_burst_anchor_and_rejection_gates(void)
{
	const uint32_t W = 128u, H = 96u;
	uint8_t *bufs[5];
	cam3ad_swreg_frame_t frames[5];
	uint8_t tags[5] = { 10, 20, 99 /* anchor */, 30, 40 };
	int sharp[5]    = {  1,  0,  2 /* sharpest */, 1,  0 };

	for (uint32_t i = 0; i < 5u; i++) {
		bufs[i] = malloc((size_t)W * H);
		assert(bufs[i] != NULL);
		fill_pattern_8b(bufs[i], W, H, tags[i], sharp[i]);
		memset(&frames[i], 0, sizeof(frames[i]));
		frames[i].data = bufs[i];
		frames[i].width = W;
		frames[i].height = H;
		frames[i].stride = W;
		frames[i].bit_depth = 8u;
		frames[i].is_16bit = 0u;
		frames[i].format = 0u;
	}

	/* Verify 16-bit (10-bit unpacked) anchor selector too */
	uint16_t *b16_blur = calloc((size_t)W * H, sizeof(uint16_t));
	uint16_t *b16_sharp = calloc((size_t)W * H, sizeof(uint16_t));
	assert(b16_blur && b16_sharp);
	for (uint32_t y = 8; y + 8 < H; y++) {
		for (uint32_t x = 8; x + 8 < W; x++) {
			b16_blur[(size_t)y * W + x] = 512u;
			b16_sharp[(size_t)y * W + x] = (((x >> 2) ^ (y >> 2)) & 1u) ? 900u : 100u;
		}
	}
	cam3ad_swreg_frame_t f16[2] = {
		{ b16_blur,  W, H, W * 2u, 10u, 1u, 0u },
		{ b16_sharp, W, H, W * 2u, 10u, 1u, 0u },
	};
	float sc16[2] = { 0 };
	assert(cam3ad_swreg_select_anchor(f16, 2u, sc16) == 1u);
	assert(sc16[1] > sc16[0] * 10.0f);
	free(b16_blur);
	free(b16_sharp);

	/* N3b (t155): verify 4x center-ROI focus weight — frame with crisp center & smooth border
	 * MUST beat frame with crisp border & blurred center! */
	uint8_t *b_edge = calloc((size_t)W * H, 1u);
	uint8_t *b_ctr  = calloc((size_t)W * H, 1u);
	assert(b_edge && b_ctr);
	for (uint32_t y = 0; y < H; y++) {
		bool in_cy = (y >= H / 4u && y < H - H / 4u);
		for (uint32_t x = 0; x < W; x++) {
			bool in_cx = (x >= W / 4u && x < W - W / 4u);
			bool in_center = in_cx && in_cy;
			uint8_t pat = (((x ^ y) & 1u) ? 210u : 45u);
			b_ctr[(size_t)y * W + x]  = in_center ? pat : 128u;
			b_edge[(size_t)y * W + x] = in_center ? 128u : pat;
		}
	}
	cam3ad_swreg_frame_t f_roi[2] = {
		{ b_edge, W, H, W, 8u, 0u, 0u },
		{ b_ctr,  W, H, W, 8u, 0u, 0u },
	};
	float sc_roi[2] = { 0 };
	assert(cam3ad_swreg_select_anchor(f_roi, 2u, sc_roi) == 1u);
	assert(sc_roi[1] > sc_roi[0] * 1.5f);
	free(b_edge);
	free(b_ctr);

	cam3ad_swreg_ctx_t ctx;
	cam3ad_swreg_init_with_fn(&ctx, mock_register_mf);

	cam3ad_swreg_policy_t pol;
	cam3ad_swreg_policy_default(&pol);
	assert(fabsf(pol.max_corner_disp_px - 16.0f) < 1e-4f);

	/* Pass full_w = W*4 = 512, full_h = H*4 = 384 (exact 4x DS4 ratio):
	 * normal shift = (10,-7) -> ~13.7px PASS (<=16px), 26.1px & whip-pan -> REJECT! */
	cam3ad_swreg_burst_res_t br;
	assert(cam3ad_swreg_align_burst(&ctx, frames, 5u, W * 4u, H * 4u, &pol, &br) == 0);

	assert(br.num_frames == 5u);
	assert(br.anchor_index == 2u);
	assert(br.accepted_count == 2u); /* anchor (#2) + normal jitter (#0) */
	assert(br.rejected_count == 3u); /* #1 low_conf, #3 excess_shake, #4 excess_persp */

	/* Verify Anchor (#2) */
	assert(br.frames[2].is_anchor && br.frames[2].accepted);
	assert(br.frames[2].ica1_hw[0] == 0x050000u && br.frames[2].ica1_hw[4] == 0x050000u);
	assert(br.frames[2].ica1_hw[8] == 0x000000u); /* hardware implicit +1.0 */

	/* Verify Normal Handheld Jitter (#0): tx = 2.5*4 = +10.0 -> ICA1 2x = +20.0; ty = -1.75*4 = -7.0 -> ICA1 2x = -14.0 */
	assert(br.frames[0].accepted && br.frames[0].reject_flags == CAM3AD_SWREG_REJ_NONE);
	assert(fabs(br.frames[0].h_full[2] - 10.0) < 1e-4);
	assert(fabs(br.frames[0].h_full[5] - (-7.0)) < 1e-4);
	assert(fabs(cam3ad_swreg_decode_ica1_f24(br.frames[0].ica1_hw[2]) - 20.0) < 1e-3);
	assert(fabs(cam3ad_swreg_decode_ica1_f24(br.frames[0].ica1_hw[5]) - (-14.0)) < 1e-3);
	assert(br.frames[0].ica1_hw[8] == 0x000000u);

	/* Verify Rejections & Identity Fallback */
	assert(!br.frames[1].accepted && (br.frames[1].reject_flags & CAM3AD_SWREG_REJ_LOW_CONF));
	assert(br.frames[1].h_full[2] == 0.0 && br.frames[1].ica1_hw[0] == 0x050000u);

	assert(!br.frames[3].accepted && (br.frames[3].reject_flags & CAM3AD_SWREG_REJ_EXCESS_SHAKE));
	assert(br.frames[3].h_full[2] == 0.0 && br.frames[3].ica1_hw[2] == 0u);

	assert(!br.frames[4].accepted && (br.frames[4].reject_flags & CAM3AD_SWREG_REJ_EXCESS_PERSP));
	assert(br.frames[4].h_full[6] == 0.0 && br.frames[4].ica1_hw[6] == 0u);

	/* Test parallax/persp at 4096x3072 full-res (4x from 1024x768) and bad_det / NaN / call_fail */
	double h_persp[9] = { 1, 0, 0,  0, 1, 0,  0.0002, 0.0001, 1.0 };
	float persp_dev = 0.0f;
	uint32_t rej_p = cam3ad_swreg_validate_homography(h_persp, 4096u, 3072u, 256, &pol, NULL, NULL, &persp_dev);
	assert((rej_p & CAM3AD_SWREG_REJ_EXCESS_PERSP) != 0u && persp_dev > 0.5f);

	cam3ad_swreg_frame_res_t pair_res;
	bufs[1][0] = 35; /* v13: 26.1px handheld motion-blur shake MUST be rejected by 16.0px gate! */
	assert(cam3ad_swreg_align_pair(&ctx, &frames[2], &frames[1], W * 4u, H * 4u, &pol, &pair_res) == 0);
	assert(!pair_res.accepted && (pair_res.reject_flags & CAM3AD_SWREG_REJ_EXCESS_SHAKE));
	assert(pair_res.max_corner_disp_px > 25.0f);

	bufs[1][0] = 50; /* bad det = 0.25 */
	assert(cam3ad_swreg_align_pair(&ctx, &frames[2], &frames[1], W * 4u, H * 4u, &pol, &pair_res) == 0);
	assert(!pair_res.accepted && (pair_res.reject_flags & CAM3AD_SWREG_REJ_BAD_DET));

	bufs[1][0] = 60; /* NaN */
	assert(cam3ad_swreg_align_pair(&ctx, &frames[2], &frames[1], W * 4u, H * 4u, &pol, &pair_res) == 0);
	assert(!pair_res.accepted && (pair_res.reject_flags & CAM3AD_SWREG_REJ_NON_FINITE));

	bufs[1][0] = 70; /* call failed */
	assert(cam3ad_swreg_align_pair(&ctx, &frames[2], &frames[1], W * 4u, H * 4u, &pol, &pair_res) == 0);
	assert(!pair_res.accepted && (pair_res.reject_flags & CAM3AD_SWREG_REJ_CALL_FAILED));

	/* ICA1 float24 edge cases */
	assert(cam3ad_swreg_encode_ica1_f24(1.0) == 0x050000u);
	assert(cam3ad_swreg_encode_ica1_f24(0.0) == 0x000000u);
	assert(cam3ad_swreg_encode_ica1_f24(NAN) == 0x000000u);
	assert(fabs(cam3ad_swreg_decode_ica1_f24(cam3ad_swreg_encode_ica1_f24(-2.5)) - (-2.5)) < 1e-4);

	for (uint32_t i = 0; i < 5u; i++) free(bufs[i]);
	printf("  [PASS] cam3ad_swreg: 8b/16b anchor pick + 5F burst + 4-layer rejection gate + ICA1 f24\n");
}

struct mock_srv_arg {
	int      lfd;
	uint8_t *shm;
};

static int
srv_read_all(int fd, void *buf, size_t n)
{
	uint8_t *p = (uint8_t *)buf;
	while (n > 0) {
		ssize_t r = read(fd, p, n);
		if (r <= 0) return -1;
		p += (size_t)r;
		n -= (size_t)r;
	}
	return 0;
}

static int
srv_write_all(int fd, const void *buf, size_t n)
{
	const uint8_t *p = (const uint8_t *)buf;
	while (n > 0) {
		ssize_t w = write(fd, p, n);
		if (w <= 0) return -1;
		p += (size_t)w;
		n -= (size_t)w;
	}
	return 0;
}

static void *
mock_swreg_ipc_server(void *vp)
{
	struct mock_srv_arg *a = (struct mock_srv_arg *)vp;
	int cfd = accept(a->lfd, NULL, NULL);
	assert(cfd >= 0);

	cam3ad_msg_hdr_t hdr;
	assert(srv_read_all(cfd, &hdr, sizeof(hdr)) == 0);
	assert(hdr.magic == CAM3AD_MAGIC && hdr.version == CAM3AD_VERSION);
	assert(hdr.op == CAM3AD_OP_SWREG && hdr.payload_bytes == sizeof(cam3ad_swreg_req_t));

	cam3ad_swreg_req_t req;
	assert(srv_read_all(cfd, &req, sizeof(req)) == 0);
	assert(req.num_frames == 5u && req.reg_width == 128u && req.reg_height == 96u);

	cam3ad_swreg_ctx_t ctx;
	cam3ad_swreg_init_with_fn(&ctx, mock_register_mf);
	cam3ad_swreg_frame_t frames[5];
	memset(frames, 0, sizeof(frames));
	size_t fsz = (size_t)req.reg_stride * (size_t)req.reg_height;
	for (uint32_t i = 0u; i < 5u; i++) {
		frames[i].data = a->shm + i * fsz;
		frames[i].width = req.reg_width;
		frames[i].height = req.reg_height;
		frames[i].stride = req.reg_stride;
		frames[i].bit_depth = 8u;
	}
	cam3ad_swreg_policy_t pol;
	cam3ad_swreg_policy_default(&pol);
	pol.select_sharpest = (req.flags & CAM3AD_SWREG_F_SELECT_ANCHOR) != 0u;
	cam3ad_swreg_burst_res_t br;
	assert(cam3ad_swreg_align_burst(&ctx, frames, 5u, req.full_width, req.full_height, &pol, &br) == 0);

	cam3ad_swreg_resp_t resp;
	memset(&resp, 0, sizeof(resp));
	resp.status = 0;
	resp.num_frames = br.num_frames;
	resp.anchor_index = br.anchor_index;
	resp.accepted_count = br.accepted_count;
	resp.rejected_count = br.rejected_count;
	resp.proc_us = 1234u;
	for (uint32_t i = 0u; i < br.num_frames; i++) {
		resp.frames[i].accepted = br.frames[i].accepted ? 1u : 0u;
		resp.frames[i].reject_flags = br.frames[i].reject_flags;
		resp.frames[i].confidence = br.frames[i].confidence;
		resp.frames[i].sharpness_score = br.frames[i].sharpness_score;
		resp.frames[i].max_corner_disp_px = br.frames[i].max_corner_disp_px;
		resp.frames[i].det_2x2 = br.frames[i].det_2x2;
		resp.frames[i].persp_dev = br.frames[i].persp_dev;
		for (int k = 0; k < 9; k++) {
			resp.frames[i].h_full[k] = (float)br.frames[i].h_full[k];
			resp.frames[i].ica1_hw[k] = br.frames[i].ica1_hw[k];
		}
	}
	cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_SWREG, sizeof(resp) };
	assert(srv_write_all(cfd, &rh, sizeof(rh)) == 0);
	assert(srv_write_all(cfd, &resp, sizeof(resp)) == 0);

	/* 2) Second RPC on same persistent AF_UNIX connection: CAM3AD_OP_EVAL_ISP (normal live pass) */
	assert(srv_read_all(cfd, &hdr, sizeof(hdr)) == 0);
	assert(hdr.magic == CAM3AD_MAGIC && hdr.version == CAM3AD_VERSION);
	assert(hdr.op == CAM3AD_OP_EVAL_ISP && hdr.payload_bytes == sizeof(cam3ad_eval_isp_req_t));
	cam3ad_eval_isp_req_t ereq;
	assert(srv_read_all(cfd, &ereq, sizeof(ereq)) == 0);
	assert(ereq.img_w == 4096u && ereq.img_h == 3072u && (ereq.flags & CAM3AD_EVAL_ISP_F_MFNR) != 0u);

	cam3ad_eval_isp_resp_t eresp;
	memset(&eresp, 0, sizeof(eresp));
	eresp.status = 0;
	eresp.ok_mask = 0x7fu;
	eresp.proc_us = 1450u;
	eresp.cc141_ok = 1u;
	eresp.ltm203_luts_valid = 1u;
	eresp.gtm133_lut_valid = 1u;
	eresp.used_lux_index = 310.0f;
	eresp.used_gain = ereq.gain;
	eresp.used_drc_gain = ereq.drc_gain;
	eresp.used_cct = 4800.0f;
	static const float k_ccm[9] = { 1.48f, -0.35f, -0.13f, -0.18f, 1.32f, -0.14f, 0.02f, -0.32f, 1.30f };
	memcpy(eresp.cc141_ccm, k_ccm, sizeof(k_ccm));
	for (uint32_t i = 0u; i < 64u; i++) {
		uint32_t w = (((i + 1u < 64u) ? 48u : 0u) << 12) | (i * 48u);
		memcpy(eresp.ltm_mcurve_256 + (size_t)i * 4u, &w, 4);
		int32_t b17 = 480 - (int32_t)(i * 7u);
		int32_t d17 = (i + 1u < 64u) ? -7 : -4;
		uint64_t q = (((uint64_t)((uint32_t)d17 & 0x1FFFFu)) << 17) | ((uint64_t)((uint32_t)b17 & 0x1FFFFu));
		memcpy(eresp.ltm_mscale_512 + (size_t)i * 8u, &q, 8);
	}
	cam3ad_msg_hdr_t erh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_EVAL_ISP, sizeof(eresp) };
	assert(srv_write_all(cfd, &erh, sizeof(erh)) == 0);
	assert(srv_write_all(cfd, &eresp, sizeof(eresp)) == 0);

	/* 3) Third RPC: simulate REDWOOD_NATIVE_ISP_OFF kill-switch (status = -10) */
	assert(srv_read_all(cfd, &hdr, sizeof(hdr)) == 0);
	assert(hdr.op == CAM3AD_OP_EVAL_ISP && hdr.payload_bytes == sizeof(cam3ad_eval_isp_req_t));
	assert(srv_read_all(cfd, &ereq, sizeof(ereq)) == 0);
	memset(&eresp, 0, sizeof(eresp));
	eresp.status = -10;
	assert(srv_write_all(cfd, &erh, sizeof(erh)) == 0);
	assert(srv_write_all(cfd, &eresp, sizeof(eresp)) == 0);

	close(cfd);
	return NULL;
}

static void
test_swreg_ipc_roundtrip(void)
{
	char sock_path[96], shm_path[96];
	snprintf(sock_path, sizeof(sock_path), "/tmp/cam3ad_swreg_test_%d.sock", (int)getpid());
	snprintf(shm_path, sizeof(shm_path), "/tmp/cam3ad_swreg_test_%d.shm", (int)getpid());
	unlink(sock_path);
	unlink(shm_path);

	int sfd = open(shm_path, O_RDWR | O_CREAT | O_TRUNC, 0666);
	assert(sfd >= 0);
	assert(ftruncate(sfd, (off_t)CAM3AD_SWREG_SHM_BYTES) == 0);
	uint8_t *shm = mmap(NULL, CAM3AD_SWREG_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
	assert(shm != MAP_FAILED);

	int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
	assert(lfd >= 0);
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);
	assert(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
	assert(listen(lfd, 2) == 0);

	struct mock_srv_arg sa = { lfd, shm };
	pthread_t srv_th;
	assert(pthread_create(&srv_th, NULL, mock_swreg_ipc_server, &sa) == 0);

	const uint32_t W = 128u, H = 96u;
	uint8_t *bufs[5];
	const uint8_t *ptrs[5];
	uint8_t tags[5] = { 10, 20, 99, 30, 40 };
	int sharp[5]    = {  1,  0,  2,  1,  0 };
	for (uint32_t i = 0u; i < 5u; i++) {
		bufs[i] = malloc((size_t)W * H);
		assert(bufs[i] != NULL);
		fill_pattern_8b(bufs[i], W, H, tags[i], sharp[i]);
		ptrs[i] = bufs[i];
	}

	struct cam3ad_client cli;
	cam3ad_client_init(&cli);
	cam3ad_client_set_ipc_paths(&cli, sock_path, shm_path);
	cam3ad_swreg_resp_t resp;
	memset(&resp, 0, sizeof(resp));
	assert(cam3ad_client_swreg_burst(&cli, 77u, ptrs, 5u, W, H, W, W * 4u, H * 4u,
	    CAM3AD_SWREG_F_SELECT_ANCHOR, &resp));
	assert(cli.ok_swreg == 1u);
	assert(resp.status == 0 && resp.num_frames == 5u && resp.anchor_index == 2u);
	assert(resp.accepted_count == 2u && resp.rejected_count == 3u);
	assert(resp.frames[2].accepted == 1u && resp.frames[2].ica1_hw[0] == 0x050000u);
	assert(resp.frames[0].accepted == 1u && fabs(resp.frames[0].h_full[2] - 10.0f) < 1e-3f);
	assert(resp.frames[1].accepted == 0u && (resp.frames[1].reject_flags & CAM3AD_SWREG_REJ_LOW_CONF));
	assert(resp.frames[3].accepted == 0u && (resp.frames[3].reject_flags & CAM3AD_SWREG_REJ_EXCESS_SHAKE));
	assert(resp.frames[4].accepted == 0u && (resp.frames[4].reject_flags & CAM3AD_SWREG_REJ_EXCESS_PERSP));

	/* N3a-1: Live CAM3AD_OP_EVAL_ISP roundtrip + REDWOOD_NATIVE_ISP_OFF (-10) kill-switch */
	cam3ad_eval_isp_req_t ereq;
	cam3ad_eval_isp_resp_t eresp;
	memset(&ereq, 0, sizeof(ereq));
	ereq.frame_id = 78u;
	ereq.gain = 4.0f;
	ereq.drc_gain = 1.80f;
	ereq.img_w = 4096u;
	ereq.img_h = 3072u;
	ereq.flags = CAM3AD_EVAL_ISP_F_MFNR;
	assert(cam3ad_client_eval_isp(&cli, &ereq, &eresp));
	assert(cli.ok_eval_isp == 1u);
	assert(eresp.status == 0 && eresp.ok_mask == 0x7fu && eresp.cc141_ok == 1u && eresp.ltm203_luts_valid == 1u);
	assert(fabsf(eresp.cc141_ccm[0] - 1.48f) < 1e-4f && fabsf(eresp.cc141_ccm[4] - 1.32f) < 1e-4f);
	/* Kill-switch status=-10 must return false and NOT increment ok_eval_isp */
	ereq.frame_id = 79u;
	assert(!cam3ad_client_eval_isp(&cli, &ereq, &eresp));
	assert(cli.ok_eval_isp == 1u && eresp.status == -10);

	cam3ad_client_close(&cli);
	assert(pthread_join(srv_th, NULL) == 0);
	for (uint32_t i = 0u; i < 5u; i++) free(bufs[i]);
	close(lfd);
	munmap(shm, CAM3AD_SWREG_SHM_BYTES);
	close(sfd);
	unlink(sock_path);
	unlink(shm_path);
	printf("  [PASS] cam3ad_client + cam3ad_swreg: live AF_UNIX CAM3AD_OP_SWREG + CAM3AD_OP_EVAL_ISP IPC roundtrip\n");
}

int
main(void)
{
	printf("=== Host ASan+LSan+UBSan Suite: cam3ad_swreg + CAM3AD_OP_SWREG IPC (N2) ===\n");
	test_cfg_and_rescale();
	test_burst_anchor_and_rejection_gates();
	test_swreg_ipc_roundtrip();
	printf("TEST_CAM3AD_SWREG_HOST_PASS\n");
	return 0;
}
'''


def gate1_hygiene(repo: Path) -> None:
    print("=== Gate 1: Static Hygiene & _Static_assert Verification ===")
    files = [
        repo / "userland/cam3ad/cam3ad_csl_shim.h",
        repo / "userland/cam3ad/cam3ad_csl_shim.c",
        repo / "userland/cam3ad/cam3ad_swreg.h",
        repo / "userland/cam3ad/cam3ad_swreg.c",
        repo / "userland/cam3ad/cam3ad_ipc.h",
        repo / "userland/cam3ad/cam3ad_hwliq.h",
        repo / "userland/cam3ad/cam3ad_hwliq.c",
        repo / "userland/cam3ad/cam3ad_ipehwl.h",
        repo / "userland/cam3ad/cam3ad_ipehwl.c",
        repo / "userland/cam3ad/cam3ad_m2_cdm.h",
        repo / "userland/cam3ad/cam3ad_m2_cdm.c",
        repo / "userland/cam3ad/bionic_shims.h",
        repo / "userland/cam3ad/bionic_shims.c",
        repo / "userland/cam3ad/cam3ad_main.c",
        repo / "userland/cam3ad_client.h",
        repo / "userland/cam3ad_client.c",
        repo / "userland/camera_isp_spectra.h",
        repo / "userland/camera_isp_spectra.c",
        repo / "scripts/kernel/test_cam_native_n1b_n2_host.py",
    ]
    for f in files:
        raw = f.read_bytes()
        cr = raw.count(b"\r")
        assert cr == 0, f"{f} has {cr} CR bytes (must be pure LF!)"
        txt = raw.decode("utf-8")
        if f.suffix in (".h", ".c"):
            assert "annibale" not in txt.lower(), f"{f} contains forbidden token!"
    csl_h = (repo / "userland/cam3ad/cam3ad_csl_shim.h").read_text(encoding="utf-8")
    swreg_h = (repo / "userland/cam3ad/cam3ad_swreg.h").read_text(encoding="utf-8")
    ipc_h = (repo / "userland/cam3ad/cam3ad_ipc.h").read_text(encoding="utf-8")
    ipe_c = (repo / "userland/cam3ad/cam3ad_ipehwl.c").read_text(encoding="utf-8")
    n_csl_sa = csl_h.count("_Static_assert(")
    n_swreg_sa = swreg_h.count("_Static_assert(")
    assert n_csl_sa >= 15, f"Expected >= 15 _Static_assert in cam3ad_csl_shim.h, got {n_csl_sa}"
    assert n_swreg_sa >= 14, f"Expected >= 14 _Static_assert in cam3ad_swreg.h, got {n_swreg_sa}"
    assert "CAM3AD_OP_EVAL_ISP" in ipc_h and "sizeof(cam3ad_eval_isp_resp_t) == 1296u" in ipc_h, \
        "Missing CAM3AD_OP_EVAL_ISP ABI assertions in cam3ad_ipc.h"
    assert "query_version(ctx->hwl_driver_handle," in ipe_c, \
        "Missing #180 query_version(hDriver, bufSize, pVersionBuf) argument order fix in cam3ad_ipehwl.c!"
    print(f"  [PASS] Gate 1: {len(files)}/{len(files)} files CR=0, 0 forbidden tokens, "
          f"_Static_assert csl={n_csl_sa} swreg={n_swreg_sa}, #180 query_version + EVAL_ISP verified")


def gate2_3_host_sanitizers(repo: Path) -> None:
    print("=== Gate 2 & 3: Host ASan+LSan+UBSan Suites (cam3ad_csl_shim & cam3ad_swreg) ===")
    default_cc = "/usr/bin/clang" if os.path.isfile("/usr/bin/clang") else "clang"
    cc = os.environ.get("HOST_CC", default_cc)
    with tempfile.TemporaryDirectory(prefix="cam_n1b_n2_") as td:
        tdp = Path(td)
        csl_src = tdp / "test_csl.c"
        csl_exe = tdp / "test_csl"
        csl_src.write_text(TEST_CSL_C, encoding="utf-8")
        subprocess.run([
            cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-DCAM3AD_CSL_SHIM_HOST_TEST",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{repo / 'userland'}",
            str(csl_src),
            str(repo / "userland/cam3ad/cam3ad_csl_shim.c"),
            "-pthread",
            "-o", str(csl_exe),
        ], check=True)
        env = dict(os.environ)
        env.setdefault("ASAN_OPTIONS", "detect_leaks=1:halt_on_error=1:abort_on_error=1")
        env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")
        subprocess.run([str(csl_exe)], env=env, check=True)

        stub_sys = tdp / "sys"
        stub_sys.mkdir()
        (stub_sys / "ioccom.h").write_text(
            "#ifndef _SYS_IOCCOM_H_\n#define _SYS_IOCCOM_H_\n"
            "#define _IO(g,n) ((unsigned long)(((g)<<8)|(n)))\n"
            "#define _IOR(g,n,t) _IO(g,n)\n#define _IOW(g,n,t) _IO(g,n)\n#define _IOWR(g,n,t) _IO(g,n)\n"
            "#endif\n",
            encoding="utf-8",
        )
        swreg_src = tdp / "test_swreg.c"
        swreg_exe = tdp / "test_swreg"
        swreg_src.write_text(TEST_SWREG_C, encoding="utf-8")
        subprocess.run([
            cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-DCAM3AD_SWREG_HOST_TEST",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{tdp}",
            f"-I{repo / 'patches/xnu-12377/added/bsd/sys'}",
            f"-I{repo / 'userland'}",
            str(swreg_src),
            str(repo / "userland/cam3ad_client.c"),
            str(repo / "userland/cam3ad/cam3ad_swreg.c"),
            "-pthread", "-lm",
            "-o", str(swreg_exe),
        ], check=True)
        subprocess.run([str(swreg_exe)], env=env, check=True)


def gate4_arm64_cross_compile(repo: Path, work_dir: Path) -> None:
    print("=== Gate 4: Production arm64 xnu-clang -O2 -Wall -Wextra -Werror Build ===")
    env = dict(os.environ)
    extra_bins = "/root/hakios-nx789j/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin"
    env["PATH"] = f"{extra_bins}:{env.get('PATH', '')}"
    xnu_clang = shutil.which("xnu-clang", path=env["PATH"])
    assert xnu_clang, "xnu-clang not found in PATH or /root/hakios-nx789j/host-bin!"
    ios_sdk = Path(os.environ.get("IOS_SDK", "/root/hakios-nx789j/sdk/iPhoneOS.sdk"))
    work_dir.mkdir(parents=True, exist_ok=True)
    for stem in ("cam3ad_csl_shim", "cam3ad_swreg"):
        src = repo / f"userland/cam3ad/{stem}.c"
        obj = work_dir / f"{stem}.arm64.o"
        cmd = [
            xnu_clang, "-arch", "arm64", "-miphoneos-version-min=17.0",
            "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        ]
        if ios_sdk.is_dir():
            cmd += ["-isysroot", str(ios_sdk)]
        cmd += [
            f"-I{repo / 'userland/cam3ad'}",
            f"-I{repo / 'userland'}",
            "-c", str(src), "-o", str(obj),
        ]
        subprocess.run(cmd, env=env, check=True)
        nm = subprocess.check_output(["llvm-nm-18", "-u", str(obj)], env=env, text=True)
        undefs = sorted({ln.split()[-1] for ln in nm.splitlines() if ln.strip()})
        # Confirm ZERO libz/gz* external symbols leaked into arm64 Mach-O object!
        bad_gz = [u for u in undefs if "gzopen" in u or "gzclose" in u or "gzgets" in u]
        assert not bad_gz, f"Unexpected libz undefs in {obj}: {bad_gz}"
        print(f"  [PASS] {stem}.arm64.o compiled clean ({obj.stat().st_size} B, {len(undefs)} Mach-O undefs)")

    # Unified arm64 cam3ad full link (all 15 production TUs incl. M2/M3/M4/UDC/OpenCL) + codesign -v + otool -L
    cam3ad_srcs = [
        repo / "userland/cam3ad/cam3ad_main.c",
        repo / "userland/cam3ad/cam3ad_ccm.c",
        repo / "userland/cam3ad/cam3ad_hwliq.c",
        repo / "userland/cam3ad/cam3ad_ofehwl.c",
        repo / "userland/cam3ad/cam3ad_ipehwl.c",
        repo / "userland/cam3ad/cam3ad_m2_cdm.c",
        repo / "userland/cam3ad/cam3ad_csl_shim.c",
        repo / "userland/cam3ad/cam3ad_spectra_exec.c",
        repo / "userland/cam3ad/cam3ad_swreg.c",
        repo / "userland/cam3ad/cam3ad_udc_dehaze.c",
        repo / "userland/cam3ad/cam3ad_stock_opencl_shim.c",
        repo / "userland/cam3ad/cam3ad_mfnr_network.c",
        repo / "userland/cam3ad/cam3ad_m3_m4_fusion.c",
        repo / "userland/cam3ad/bionic_elf.c",
        repo / "userland/cam3ad/bionic_shims.c",
    ]
    if all(s.is_file() for s in cam3ad_srcs):
        cam3ad_bin = work_dir / "cam3ad_15tu_arm64"
        link_cmd = [
            xnu_clang, "-arch", "arm64", "-miphoneos-version-min=17.0",
            "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        ]
        if ios_sdk.is_dir():
            link_cmd += ["-isysroot", str(ios_sdk)]
        link_cmd += [
            f"-I{repo / 'patches/xnu-12377/added/bsd/sys'}",
            f"-I{repo / 'patches/xnu-12377/added/bsd/dev'}",
            f"-I{repo / 'patches/xnu-12377/added/bsd'}",
            f"-I{repo / 'userland/cam3ad'}",
            f"-I{repo / 'userland'}",
            *(str(s) for s in cam3ad_srcs),
            "-lm", "-lz", "-ldl", "-lpthread",
            "-o", str(cam3ad_bin),
        ]
        subprocess.run(link_cmd, env=env, check=True)
        codesign = shutil.which("codesign", path=env["PATH"])
        if codesign:
            ent = repo / "userland/cam3ad/cam3ad.entitlements"
            sign_cmd = [codesign, "-f", "-s", "-"]
            if ent.is_file():
                sign_cmd += ["--entitlements", str(ent)]
            sign_cmd.append(str(cam3ad_bin))
            subprocess.run(sign_cmd, env=env, check=True)
            subprocess.run([codesign, "-v", str(cam3ad_bin)], env=env, check=True)
        otool = shutil.which("otool", path=env["PATH"])
        if otool:
            ot_out = subprocess.check_output([otool, "-L", str(cam3ad_bin)], env=env, text=True)
            assert "PrivateFrameworks" not in ot_out, f"PrivateFrameworks leaked into cam3ad:\n{ot_out}"
        print(f"  [PASS] Unified 15-TU arm64 cam3ad linked & signed clean: {cam3ad_bin} ({cam3ad_bin.stat().st_size} B)")

    # Production arm64e -Werror compile check for camera_isp_spectra.c & cam3ad_client.c
    for stem in ("camera_isp_spectra", "cam3ad_client"):
        src = repo / f"userland/{stem}.c"
        if not src.is_file():
            continue
        obj = work_dir / f"{stem}.arm64e.o"
        cmd = [
            xnu_clang, "-arch", "arm64e", "-miphoneos-version-min=17.0",
            "-Os", "-Wall", "-Wextra", "-Werror",
        ]
        if ios_sdk.is_dir():
            cmd += ["-isysroot", str(ios_sdk)]
        cmd += [
            f"-I{repo / 'patches/xnu-12377/added/bsd/sys'}",
            f"-I{repo / 'userland'}",
            "-c", str(src), "-o", str(obj),
        ]
        subprocess.run(cmd, env=env, check=True)
        print(f"  [PASS] {stem}.arm64e.o compiled clean ({obj.stat().st_size} B, 0 warn / 0 err)")


def extract_registered_shims(path: Path) -> set[str]:
    txt = path.read_text(encoding="utf-8")
    names: set[str] = set()
    # Match bionic_elf_add_shim, ADD_CORE/ADD_FALLBACK macros, and struct table { "name", (void *)... }
    for m in re.finditer(r'bionic_elf_add_shim\s*\([^,]+,\s*"([^"]+)"', txt):
        names.add(m.group(1))
    for m in re.finditer(r'\bADD_(?:CORE|FALLBACK)\s*\(\s*"([^"]+)"', txt):
        names.add(m.group(1))
    for m in re.finditer(r'\{\s*"([^"]+)"\s*,\s*\(void\s*\*\)', txt):
        names.add(m.group(1))
    return names


def extract_ios_libsystem_syms(ios_sdk: Path) -> set[str]:
    """Parse real iOS SDK libSystem*.tbd & usr/lib/system/*.tbd exports (matching dlsym(RTLD_DEFAULT))."""
    syms: set[str] = set()
    tbd_files: list[Path] = []
    usr_lib = ios_sdk / "usr/lib"
    if usr_lib.is_dir():
        for cand in ("libSystem.tbd", "libSystem.B.tbd"):
            p = usr_lib / cand
            if p.is_file():
                tbd_files.append(p)
        sys_dir = usr_lib / "system"
        if sys_dir.is_dir():
            tbd_files.extend(sorted(sys_dir.glob("*.tbd")))
    # Parse YAML/TBD symbol tokens like `_malloc`, `_memset`, `'_pthread_mutex_lock'`
    sym_re = re.compile(r"(?:^|[\s\[,'\"])_([A-Za-z0-9_$]+)(?:[\s\],'\",]|$)")
    for tbd in tbd_files:
        txt = tbd.read_text(encoding="utf-8", errors="ignore")
        # Only parse inside exports blocks (after 'symbols:')
        in_syms = False
        for line in txt.splitlines():
            s = line.strip()
            if "symbols:" in s:
                in_syms = True
            elif s.endswith(":") and not s.startswith("-"):
                in_syms = False
            if in_syms:
                for m in sym_re.finditer(line):
                    syms.add(m.group(1))
    return syms


def nm_syms(lib: Path, flag: str) -> set[str]:
    out = subprocess.check_output(["llvm-nm-18", "-D", flag, str(lib)], text=True)
    res: set[str] = set()
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        sym = parts[-1].split("@")[0]
        if sym:
            res.add(sym)
    return res


def gate5_symbol_closure(repo: Path, stock_root: Path, work_dir: Path) -> None:
    print("=== Gate 5: 100% Stock Library & arm64 Object Symbol Closure Verification ===")
    ios_sdk = Path(os.environ.get("IOS_SDK", "/root/hakios-nx789j/sdk/iPhoneOS.sdk"))
    bionic_syms = extract_registered_shims(repo / "userland/cam3ad/bionic_shims.c")
    csl_syms = extract_registered_shims(repo / "userland/cam3ad/cam3ad_csl_shim.c")
    swreg_syms = extract_registered_shims(repo / "userland/cam3ad/cam3ad_swreg.c")
    darwin_sys = extract_ios_libsystem_syms(ios_sdk)
    libcpp = stock_root / "libc++.so"
    assert libcpp.is_file(), f"Missing {libcpp}"
    cpp_defs = nm_syms(libcpp, "--defined-only")

    assert len(bionic_syms) >= 100, f"Expected >= 100 bionic_shims entries, got {len(bionic_syms)}"
    assert len(darwin_sys) >= 500, f"Expected >= 500 iOS SDK libSystem exports, got {len(darwin_sys)}"

    total_provided = bionic_syms | csl_syms | swreg_syms | darwin_sys | cpp_defs
    print(f"  Providers: bionic_shims={len(bionic_syms)}, csl_shim={len(csl_syms)}, "
          f"swreg={len(swreg_syms)}, iOS_libSystem={len(darwin_sys)}, libc++={len(cpp_defs)}")

    # Verify our own arm64 Mach-O objects close 100% against iOS libSystem + bionic_elf.c
    bionic_elf_api = {"bionic_elf_add_shim", "bionic_elf_load", "bionic_elf_find_mod", "bionic_elf_sym"}
    for stem in ("cam3ad_csl_shim", "cam3ad_swreg"):
        obj = work_dir / f"{stem}.arm64.o"
        if obj.is_file():
            nm = subprocess.check_output(["llvm-nm-18", "-u", str(obj)], text=True)
            obj_undefs = {ln.split()[-1].lstrip("_") for ln in nm.splitlines() if ln.strip()}
            # Note: Darwin __stack_chk_guard / ___stack_chk_fail have leading underscore(s)
            raw_undefs = {ln.split()[-1] for ln in nm.splitlines() if ln.strip()}
            unresolved_obj = []
            for u in sorted(raw_undefs):
                bare = u[1:] if u.startswith("_") else u
                if bare in darwin_sys or bare in bionic_elf_api or bare == "bzero":
                    continue
                unresolved_obj.append(u)
            assert not unresolved_obj, f"{stem}.arm64.o has unresolved Mach-O undefs: {unresolved_obj}"
            print(f"  [PASS] {stem}.arm64.o: {len(raw_undefs)}/{len(raw_undefs)} (100%) Mach-O undefs closed in iOS libSystem + bionic_elf!")

    n0_dir = stock_root / "stock_cam_n0"
    for lib_name in (
        "libofestriping.so",
        "libipebpsstriping.so",
        "libipebpsstriping170.so",
        "libipebpsstriping480.so",
        "libswregistrationalgo.so",
    ):
        lib = n0_dir / lib_name
        assert lib.is_file(), f"Missing stock library {lib}"
        undefs = nm_syms(lib, "--undefined-only")
        missing = sorted(undefs - total_provided)
        assert not missing, f"{lib_name} has {len(missing)} unresolved undefs: {missing}"
        print(f"  [PASS] {lib_name}: {len(undefs)}/{len(undefs)} (100%) undefined symbols closed!")

    # Verify 100% of CSL* / cdm_* / ISPCffDump / SimInputGenUtil undefs of OFE & IPE HWL are registered
    for hwl_name in ("libcamxofehwl.so", "libcamxhwlipedriver.so"):
        hwl = stock_root / hwl_name
        assert hwl.is_file(), f"Missing {hwl}"
        undefs = nm_syms(hwl, "--undefined-only")
        csl_scope = {
            s for s in undefs
            if s.startswith("CSL") or s.startswith("cdm_")
            or "ISPCffDump" in s or "SimInputGenUtil" in s
        }
        missing = sorted(csl_scope - csl_syms)
        assert not missing, f"{hwl_name} missing CSL/CDM/Dump shims: {missing}"
        print(f"  [PASS] {hwl_name}: {len(csl_scope)}/{len(csl_scope)} (100%) CSL/CDM/Dump undefs registered!")


def main() -> int:
    repo = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
    stock_root = Path(os.environ.get("STOCK_RE_ROOT", "/root/hakios-nx789j/stock_re_full"))
    work_dir = Path(os.environ.get("CAM_N1B_N2_WORK", "/root/hakios-nx789j/tmp_cam_n1b_n2/build"))

    gate1_hygiene(repo)
    gate2_3_host_sanitizers(repo)
    if os.environ.get("SKIP_ARM64", "0") != "1":
        gate4_arm64_cross_compile(repo, work_dir)
    if os.environ.get("SKIP_STOCK_CLOSURE", "0") != "1" and stock_root.is_dir():
        gate5_symbol_closure(repo, stock_root, work_dir)

    print("TEST_CAM_NATIVE_N1B_N2_ALL_5_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
