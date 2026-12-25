// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_ofehwl.c — Native Stock Qualcomm Titan 980 OFE HWL Packet Compiler (N1b).
 *
 * Pure-C binary-verified implementation matching SM8750 / RedMagic 10 Pro Android 15:
 *   - libcamxofehwl.so      (OFEHWBinary 9.1.980, Titan 980 base 0x2a000, cam_ver 0x00090800)
 *   - libofestriping.so     (sl_v2_init / sl_v2_run_striping / sl_v2_get_stripe_output / sl_v2_deinit)
 *   - com.qti.hwcfg.ofe.so  (ChiHwConfigEntry)
 *   - libcamxcsl.so         (12 bit-exact cdm_* encoders + 6 CSL device/buffer/submit hooks)
 *   - libcamximageformatutils.so (bit-exact CamX::ImageFormatUtils format masks & plane tables)
 *   - com.qti.ofe.profiledb.default.bin (QTI Chromatix Header V5.0.7.3)
 */
#include "cam3ad_ofehwl.h"

#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>

/* ---- Active CSL dispatch table & static shim state ---- */
static cam3ad_ofehwl_csl_ops_t g_active_csl_ops;
static bool                    g_has_active_csl_ops = false;

#ifndef CAM3AD_OFEHWL_HOST_TEST
#include "bionic_shims.h"
static char                    g_ofehwl_config_dir[256] = "/redwood/fw/cam3a";
static uint32_t                g_ofehwl_enable_chx_logs = 0u;
static uint32_t                g_ofehwl_enable_sys_log = 0u;
static uint8_t                 g_ofehwl_static_hwcaps[512];
static bionic_elf_ctx_t       *g_ofehwl_elf_ctx = NULL;
#endif

/* ---- Small pure-C helpers ---- */
static const uint8_t *
ofehwl_mem_find(const uint8_t *hay, size_t hay_len, const char *needle)
{
	size_t nlen = strlen(needle);
	if (hay == NULL || nlen == 0u || hay_len < nlen) {
		return NULL;
	}
	for (size_t i = 0; i + nlen <= hay_len; i++) {
		if (hay[i] == (uint8_t)needle[0] && memcmp(hay + i, needle, nlen) == 0) {
			return hay + i;
		}
	}
	return NULL;
}

static uint32_t
ofehwl_rd_u32_le(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* ---- 1. ABI Layout Self-Check ---- */
bool
cam3ad_ofehwl_verify_abi_layout(void)
{
	if (sizeof(cam3ad_csl_buf_info_t) != 48u ||
	    offsetof(cam3ad_csl_buf_info_t, hBuffer) != 0x00u ||
	    offsetof(cam3ad_csl_buf_info_t, pVirtualAddr) != 0x08u ||
	    offsetof(cam3ad_csl_buf_info_t, offset) != 0x10u ||
	    offsetof(cam3ad_csl_buf_info_t, fd) != 0x14u ||
	    offsetof(cam3ad_csl_buf_info_t, size) != 0x20u ||
	    offsetof(cam3ad_csl_buf_info_t, flags) != 0x28u) {
		return false;
	}
	if (sizeof(cam3ad_ofe_create_in_t) != 24u ||
	    sizeof(cam3ad_ofe_create_out_t) != 16u ||
	    sizeof(cam3ad_ofe_ver_query_t) != 16u ||
	    sizeof(cam3ad_ofe_hwcfg_table_t) != 32u ||
	    sizeof(cam3ad_ofe_finalize_profile_in_t) != 0x70u ||
	    sizeof(cam3ad_ofe_setup_device_res_in_t) != 0x20u ||
	    sizeof(cam3ad_ofe_hwl_execute_in_t) != 0xc38u ||
	    sizeof(cam3ad_ofe_hwl_execute_out_t) != 0x4268u) {
		return false;
	}
	if (offsetof(cam3ad_camx_image_format_t, totalSize) != 0x08u ||
	    offsetof(cam3ad_camx_image_format_t, format) != 0x0cu ||
	    offsetof(cam3ad_camx_image_format_t, numPlanes) != 0xe8u ||
	    offsetof(cam3ad_camx_image_format_t, planes) != 0x10cu ||
	    sizeof(((cam3ad_camx_image_format_t *)0)->planes[0]) != 0x24u) {
		return false;
	}
	return true;
}

/* ---- 2. ProfileDB Binary Validator (com.qti.ofe.profiledb.default.bin) ---- */
bool
cam3ad_ofehwl_parse_profiledb(const uint8_t *data, size_t len, cam3ad_ofe_profiledb_info_t *out)
{
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
	}
	if (data == NULL || len < 160u || out == NULL) {
		return false;
	}
	static const char k_magic[] = "QTI Chromatix Header";
	if (memcmp(data, k_magic, sizeof(k_magic) - 1u) != 0) {
		return false;
	}
	/*
	 * Verified binary header of com.qti.ofe.profiledb.default.bin (8795 bytes):
	 *   +0x00: "QTI Chromatix Header\0" (28 bytes)
	 *   +0x1c: uint32_t declared_size (8791 == file_size - 4)
	 *   +0x20: uint32_t header_version (5)
	 *   +0x28: parser version string ("Parameter Parser V5.0.7.3 ...", 48B field)
	 *   +0x58: db name string ("com.qti.ofe.profiledb.default")
	 */
	uint32_t declared_sz = ofehwl_rd_u32_le(data + 0x1cu);
	uint32_t hdr_ver = ofehwl_rd_u32_le(data + 0x20u);
	if (declared_sz < 128u || declared_sz > len || hdr_ver == 0u || hdr_ver > 64u) {
		return false;
	}
	out->file_size = (uint32_t)len;
	out->declared_size = declared_sz;
	out->header_version = hdr_ver;

	size_t pv_len = 0;
	while (pv_len + 1u < sizeof(out->parser_version) &&
	       0x28u + pv_len < len && data[0x28u + pv_len] != 0u) {
		out->parser_version[pv_len] = (char)data[0x28u + pv_len];
		pv_len++;
	}
	out->parser_version[pv_len] = '\0';

	size_t nm_len = 0;
	while (nm_len + 1u < sizeof(out->db_name) &&
	       0x58u + nm_len < len && data[0x58u + nm_len] != 0u) {
		out->db_name[nm_len] = (char)data[0x58u + nm_len];
		nm_len++;
	}
	out->db_name[nm_len] = '\0';

	if (strncmp(out->parser_version, "Parameter Parser", 16) != 0) {
		return false;
	}

	out->has_ofe_db = (ofehwl_mem_find(data, len, "OFEProfileDatabase") != NULL);
	out->has_full_snapshot_pass = (ofehwl_mem_find(data, len, "Full Snapshot Pass") != NULL);
	out->has_b2y_profile = (ofehwl_mem_find(data, len, "B2Y Profile") != NULL);

	static const char *const k_known_profiles[] = {
		"Single Pass",
		"Full Pass",
		"B2Y Profile",
		"Full Snapshot Pass",
		"MMF Profile",
		"IdealRaw Profile",
	};
	for (size_t i = 0; i < sizeof(k_known_profiles) / sizeof(k_known_profiles[0]); i++) {
		if (ofehwl_mem_find(data, len, k_known_profiles[i]) != NULL) {
			out->profile_hits++;
		}
	}
	out->valid = out->has_ofe_db && (out->profile_hits >= 2u);
	return out->valid;
}

bool
cam3ad_ofehwl_load_profiledb_file(const char *path, cam3ad_ofe_profiledb_info_t *out)
{
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
	}
	if (path == NULL || out == NULL) {
		return false;
	}
	FILE *fp = fopen(path, "rb");
	if (fp == NULL) {
		return false;
	}
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return false;
	}
	long fsz = ftell(fp);
	if (fsz <= 0 || fsz > (4L << 20)) {
		fclose(fp);
		return false;
	}
	rewind(fp);
	uint8_t *buf = (uint8_t *)malloc((size_t)fsz);
	if (buf == NULL) {
		fclose(fp);
		return false;
	}
	size_t n = fread(buf, 1, (size_t)fsz, fp);
	fclose(fp);
	bool ok = (n == (size_t)fsz) && cam3ad_ofehwl_parse_profiledb(buf, n, out);
	free(buf);
	return ok;
}

/* ---- 3. Bit-Exact Titan 980 CDM Encoder / Decoder (disassembled from libcamxcsl.so) ---- */
static const uint32_t k_cdm_cmd_hdr_size[CAM3AD_CDM_CMD_TYPE_COUNT] = {
	0u, 3u, 0u, 2u, 1u, 2u, 2u, 3u, 1u, 1u, 3u, 3u
};

uint32_t
cam3ad_cdm_get_cmd_header_size(uint32_t cmd_type)
{
	if (cmd_type >= CAM3AD_CDM_CMD_TYPE_COUNT) {
		return 0u;
	}
	return k_cdm_cmd_hdr_size[cmd_type];
}

uint32_t cam3ad_cdm_offsetof_dmi_addr(void)      { return 4u; }
uint32_t cam3ad_cdm_offsetof_indirect_addr(void) { return 4u; }
uint32_t cam3ad_cdm_required_size_changebase(void) { return 1u; }
uint32_t cam3ad_cdm_required_size_dmi(void)      { return 3u; }
uint32_t cam3ad_cdm_required_size_indirect(void) { return 2u; }

uint32_t
cam3ad_cdm_required_size_reg_continuous(uint32_t count)
{
	if (count > UINT32_MAX - 2u) {
		return 0u;
	}
	return count + 2u;
}

uint32_t
cam3ad_cdm_required_size_reg_random(uint32_t count)
{
	if ((count & 0x80000000u) != 0u) {
		return 0u;
	}
	return (count << 1) | 1u;
}

uint32_t *
cam3ad_cdm_write_changebase(uint32_t *dst, uint32_t base_addr)
{
	if (dst == NULL) {
		return NULL;
	}
	dst[0] = (CAM3AD_CDM_CMD_CHANGE_BASE << 24) | (base_addr & 0x00ffffffu);
	return dst + 1;
}

uint32_t *
cam3ad_cdm_write_regcontinuous(uint32_t *dst, uint32_t reg_off, uint32_t count, const uint32_t *vals)
{
	if (dst == NULL) {
		return NULL;
	}
	dst[0] = (CAM3AD_CDM_CMD_REG_CONT << 24) | (count & 0x0000ffffu);
	dst[1] = reg_off & 0x00ffffffu;
	if (count > 0u && vals != NULL) {
		memcpy(dst + 2, vals, (size_t)count * sizeof(uint32_t));
	}
	return dst + 2 + count;
}

uint32_t *
cam3ad_cdm_write_regrandom(uint32_t *dst, uint32_t count, const uint32_t *offset_val_pairs)
{
	if (dst == NULL) {
		return NULL;
	}
	dst[0] = (CAM3AD_CDM_CMD_REG_RAND << 24) | (count & 0x0000ffffu);
	if (count > 0u && offset_val_pairs != NULL) {
		memcpy(dst + 1, offset_val_pairs, (size_t)count * 2u * sizeof(uint32_t));
	}
	return dst + 1 + ((size_t)count * 2u);
}

uint32_t *
cam3ad_cdm_write_indirect(uint32_t *dst, uint32_t iova, uint32_t len_bytes)
{
	if (dst == NULL) {
		return NULL;
	}
	if (len_bytes == 0u) {
		return dst;
	}
	dst[0] = (CAM3AD_CDM_CMD_INDIRECT << 24) | ((len_bytes - 1u) & 0x0000ffffu);
	dst[1] = iova;
	return dst + 2;
}

uint32_t *
cam3ad_cdm_write_dmi(uint32_t *dst, uint8_t dmi_cmd, uint32_t dmi_addr, uint8_t dmi_sel,
    uint32_t iova, uint32_t len_bytes)
{
	if (dst == NULL) {
		return NULL;
	}
	if (len_bytes == 0u) {
		return dst;
	}
	dst[0] = ((uint32_t)dmi_cmd << 24) | ((len_bytes - 1u) & 0x0000ffffu);
	dst[1] = iova;
	dst[2] = ((uint32_t)dmi_sel << 24) | (dmi_addr & 0x00ffffffu);
	return dst + 3;
}

bool
cam3ad_ofehwl_parse_cdm_stream(const uint32_t *words, size_t num_dwords, cam3ad_cdm_parse_stats_t *out)
{
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
	}
	if (words == NULL || num_dwords == 0u || out == NULL) {
		return false;
	}
	size_t i = 0;
	while (i < num_dwords) {
		uint32_t w0 = words[i];
		uint32_t op = (w0 >> 24) & 0xffu;
		switch (op) {
		case CAM3AD_CDM_CMD_CHANGE_BASE:
			out->change_base_cmds++;
			out->last_base_addr = w0 & 0x00ffffffu;
			i += 1u;
			break;
		case CAM3AD_CDM_CMD_REG_CONT: {
			uint32_t cnt = w0 & 0xffffu;
			if (i + 2u + (size_t)cnt > num_dwords) {
				return false;
			}
			out->reg_cont_cmds++;
			out->total_reg_writes += cnt;
			i += 2u + (size_t)cnt;
			break;
		}
		case CAM3AD_CDM_CMD_REG_RAND: {
			uint32_t cnt = w0 & 0xffffu;
			if (i + 1u + (size_t)cnt * 2u > num_dwords) {
				return false;
			}
			out->reg_rand_cmds++;
			out->total_reg_writes += cnt;
			i += 1u + (size_t)cnt * 2u;
			break;
		}
		case CAM3AD_CDM_CMD_INDIRECT:
			if (i + 2u > num_dwords) {
				return false;
			}
			out->indirect_cmds++;
			i += 2u;
			break;
		case CAM3AD_CDM_CMD_DMI:
		case 0x02u: /* DMI32 / DMI64 variant */
		case 0x07u: /* DMI_ADDR_WRITE */
		case 0x0au: /* DMI_NO_WRITE */
		case 0x0bu: {
			if (i + 3u > num_dwords) {
				return false;
			}
			uint32_t len_b = (w0 & 0xffffu) + 1u;
			out->dmi_cmds++;
			out->total_dmi_bytes += len_b;
			i += 3u;
			break;
		}
		default:
			return false;
		}
	}
	out->total_dwords = (uint32_t)num_dwords;
	out->valid = true;
	return true;
}

/* ---- 4. Bit-Exact CamX::ImageFormatUtils (disassembled from libcamximageformatutils.so) ---- */
static const uint32_t k_imgfmt_is_raw_7_31[25] = {
	1u, 1u, 1u, 1u, 1u, 0u, 0u, 0u, 0u, 0u,
	0u, 0u, 1u, 0u, 0u, 0u, 1u, 0u, 0u, 1u,
	1u, 1u, 1u, 0u, 1u
};

static const uint32_t k_imgfmt_num_planes_0_42[43] = {
	1u, 1u, 1u, 2u, 2u, 2u, 1u, 1u, 1u, 1u,
	1u, 1u, 2u, 2u, 2u, 2u, 2u, 2u, 1u, 1u,
	0u, 0u, 2u, 1u, 2u, 2u, 1u, 1u, 1u, 1u,
	2u, 1u, 1u, 1u, 2u, 1u, 2u, 2u, 2u, 1u,
	2u, 1u, 1u
};

static const cam3ad_ubwc_tile_info_t k_ubwc_tile_nv12 = { 32u, 8u, 64u, 16u };
static const cam3ad_ubwc_tile_info_t k_ubwc_tile_tp10 = { 48u, 4u, 64u, 16u };
static const cam3ad_ubwc_tile_info_t k_ubwc_tile_p010 = { 32u, 4u, 64u, 16u };

bool
cam3ad_imgfmt_is_raw(const cam3ad_camx_image_format_t *fmt)
{
	if (fmt == NULL || fmt->format < 7u || fmt->format > 31u) {
		return false;
	}
	return k_imgfmt_is_raw_7_31[fmt->format - 7u] != 0u;
}

bool
cam3ad_imgfmt_is_yuv(const cam3ad_camx_image_format_t *fmt)
{
	if (fmt == NULL || fmt->format > 0x22u) {
		return false;
	}
	return (((1ULL << fmt->format) & 0x000000044047803eULL) != 0ULL);
}

bool
cam3ad_imgfmt_is_rgb(const cam3ad_camx_image_format_t *fmt)
{
	return (fmt != NULL && fmt->format == CAM3AD_CAMX_FMT_RGB);
}

bool
cam3ad_imgfmt_is_gbr(const cam3ad_camx_image_format_t *fmt)
{
	return (fmt != NULL && fmt->format == CAM3AD_CAMX_FMT_GBR);
}

bool
cam3ad_imgfmt_is_argb(const cam3ad_camx_image_format_t *fmt)
{
	return (fmt != NULL && fmt->format == CAM3AD_CAMX_FMT_ARGB);
}

bool
cam3ad_imgfmt_is_ubwc(uint32_t fmt)
{
	if (fmt > 0x2au) {
		return false;
	}
	return (((1ULL << fmt) & 0x000005d003007000ULL) != 0ULL);
}

bool
cam3ad_imgfmt_is_yuv_ubwc(uint32_t fmt)
{
	if (fmt > 0x28u) {
		return false;
	}
	return (((1ULL << fmt) & 0x0000014003007000ULL) != 0ULL);
}

bool
cam3ad_imgfmt_is_bayer_ubwc(uint32_t fmt)
{
	return (fmt == CAM3AD_CAMX_FMT_BAYER_UBWC_10 || fmt == CAM3AD_CAMX_FMT_BAYER_UBWC_12);
}

bool
cam3ad_imgfmt_is_gbr_ubwc(uint32_t fmt)
{
	return (fmt == CAM3AD_CAMX_FMT_GBR_UBWC);
}

bool
cam3ad_imgfmt_is_10bit(uint32_t fmt)
{
	if (fmt > 0x2au) {
		return false;
	}
	return (((1ULL << fmt) & 0x000004b401479000ULL) != 0ULL);
}

bool
cam3ad_imgfmt_is_10bit_ubwc(uint32_t fmt)
{
	if (fmt > 0x2au) {
		return false;
	}
	return (((1ULL << fmt) & 0x0000049001001000ULL) != 0ULL);
}

bool
cam3ad_imgfmt_is_flex(uint32_t fmt)
{
	return (fmt == 0x19u || fmt == 0x1eu);
}

uint32_t
cam3ad_imgfmt_num_planes(const cam3ad_camx_image_format_t *fmt)
{
	if (fmt == NULL || fmt->format > 42u) {
		return 0u;
	}
	return k_imgfmt_num_planes_0_42[fmt->format];
}

size_t
cam3ad_imgfmt_plane_size(const cam3ad_camx_image_format_t *fmt, uint32_t plane_idx)
{
	if (fmt == NULL || plane_idx >= 3u) {
		return 0u;
	}
	uint32_t nplanes = fmt->numPlanes ? fmt->numPlanes : cam3ad_imgfmt_num_planes(fmt);
	if (plane_idx >= nplanes) {
		return 0u;
	}
	if (fmt->planes[plane_idx].planeSize != 0u) {
		return (size_t)fmt->planes[plane_idx].planeSize;
	}
	if (fmt->planes[plane_idx].stride != 0u && fmt->planes[plane_idx].scanlines != 0u) {
		return (size_t)fmt->planes[plane_idx].stride * (size_t)fmt->planes[plane_idx].scanlines;
	}
	if (fmt->width == 0u || fmt->height == 0u) {
		return 0u;
	}
	float bpp = cam3ad_imgfmt_bpp(fmt);
	size_t base = (size_t)((double)fmt->width * (double)bpp + 0.5) * (size_t)fmt->height;
	return (plane_idx == 0u) ? base : (base / 2u);
}

size_t
cam3ad_imgfmt_total_size(const cam3ad_camx_image_format_t *fmt)
{
	if (fmt == NULL) {
		return 0u;
	}
	if (fmt->totalSize != 0u) {
		return (size_t)fmt->totalSize;
	}
	uint32_t nplanes = fmt->numPlanes ? fmt->numPlanes : cam3ad_imgfmt_num_planes(fmt);
	size_t sum = 0u;
	for (uint32_t i = 0; i < nplanes && i < 3u; i++) {
		sum += cam3ad_imgfmt_plane_size(fmt, i);
	}
	return sum;
}

float
cam3ad_imgfmt_bpp(const cam3ad_camx_image_format_t *fmt)
{
	if (fmt == NULL) {
		return 0.0f;
	}
	switch (fmt->format) {
	case CAM3AD_CAMX_FMT_MIPI_RAW10:
		return 1.25f;
	case CAM3AD_CAMX_FMT_MIPI_RAW12:
		return 1.5f;
	case CAM3AD_CAMX_FMT_PLAIN16_10:
	case CAM3AD_CAMX_FMT_PLAIN16_12:
	case CAM3AD_CAMX_FMT_PLAIN16_14:
	case CAM3AD_CAMX_FMT_PLAIN16_16:
	case 0x10u: /* P010 */
		return 2.0f;
	case CAM3AD_CAMX_FMT_UBWC_TP10:
		return 1.25f;
	case CAM3AD_CAMX_FMT_RGB:
	case CAM3AD_CAMX_FMT_GBR:
		return 3.0f;
	case CAM3AD_CAMX_FMT_ARGB:
		return 4.0f;
	default:
		return 1.0f;
	}
}

uint32_t
cam3ad_imgfmt_hw_mipi_padding(uint32_t fmt, uint32_t width)
{
	(void)width;
	if (fmt == CAM3AD_CAMX_FMT_MIPI_RAW10 || fmt == CAM3AD_CAMX_FMT_MIPI_RAW12 ||
	    fmt == CAM3AD_CAMX_FMT_BAYER_UBWC_10 || fmt == CAM3AD_CAMX_FMT_BAYER_UBWC_12) {
		return 16u;
	}
	return 0u;
}

const cam3ad_ubwc_tile_info_t *
cam3ad_imgfmt_ubwc_tile_info(uint32_t fmt)
{
	if (!cam3ad_imgfmt_is_ubwc(fmt)) {
		return NULL;
	}
	if (fmt == CAM3AD_CAMX_FMT_UBWC_TP10 || fmt == CAM3AD_CAMX_FMT_BAYER_UBWC_10) {
		return &k_ubwc_tile_tp10;
	}
	if (cam3ad_imgfmt_is_10bit_ubwc(fmt)) {
		return &k_ubwc_tile_p010;
	}
	return &k_ubwc_tile_nv12;
}

/* ---- 5. Built-in Default Capture CSL Backend ---- */
void
cam3ad_ofehwl_default_csl_init(cam3ad_ofehwl_default_csl_t *csl)
{
	if (csl == NULL) {
		return;
	}
	memset(csl, 0, sizeof(*csl));
	csl->next_buf_handle = 0x1001u;
	csl->next_dev_handle = 0x2001;
}

void
cam3ad_ofehwl_default_csl_destroy(cam3ad_ofehwl_default_csl_t *csl)
{
	if (csl == NULL) {
		return;
	}
	for (uint32_t i = 0; i < CAM3AD_OFEHWL_MAX_CSL_BUFS; i++) {
		if (csl->bufs[i].active) {
			free(csl->bufs[i].ptr);
			csl->bufs[i].ptr = NULL;
			csl->bufs[i].active = false;
		}
	}
	for (uint32_t i = 0; i < CAM3AD_OFEHWL_MAX_CAPTURED_PKTS; i++) {
		free(csl->pkts[i].data);
		csl->pkts[i].data = NULL;
		csl->pkts[i].size = 0u;
	}
	csl->live_bufs = 0u;
	csl->live_devs = 0u;
}

static cam3ad_csl_buf_slot_t *
default_csl_find_buf(cam3ad_ofehwl_default_csl_t *csl, uint32_t hBuffer)
{
	if (csl == NULL || hBuffer == 0u) {
		return NULL;
	}
	for (uint32_t i = 0; i < CAM3AD_OFEHWL_MAX_CSL_BUFS; i++) {
		if (csl->bufs[i].active && csl->bufs[i].handle == hBuffer) {
			return &csl->bufs[i];
		}
	}
	return NULL;
}

static int32_t
default_csl_acquire_device(void *user_ctx, uint32_t hSession, int32_t *phDevice,
    uint32_t devIndex, void *pDevInfo, uint32_t numRes, void *pRes,
    void *pCb, const char *pName)
{
	(void)pDevInfo; (void)numRes; (void)pRes; (void)pCb;
	cam3ad_ofehwl_default_csl_t *csl = (cam3ad_ofehwl_default_csl_t *)user_ctx;
	if (csl == NULL || phDevice == NULL) {
		return 1; /* CamxResultEInvalidArg */
	}
	for (uint32_t i = 0; i < CAM3AD_OFEHWL_MAX_CSL_DEVS; i++) {
		if (!csl->devs[i].active) {
			csl->devs[i].active = true;
			csl->devs[i].session = hSession;
			csl->devs[i].handle = csl->next_dev_handle++;
			csl->devs[i].dev_index = devIndex;
			snprintf(csl->devs[i].name, sizeof(csl->devs[i].name), "%s",
			    pName != NULL ? pName : "ofe_dev");
			*phDevice = csl->devs[i].handle;
			csl->acquire_count++;
			csl->live_devs++;
			return 0; /* CamxResultSuccess */
		}
	}
	return 2; /* CamxResultENoMemory */
}

static int32_t
default_csl_release_device(void *user_ctx, uint32_t hSession, int32_t hDevice)
{
	(void)hSession;
	cam3ad_ofehwl_default_csl_t *csl = (cam3ad_ofehwl_default_csl_t *)user_ctx;
	if (csl == NULL || hDevice <= 0) {
		return 1;
	}
	for (uint32_t i = 0; i < CAM3AD_OFEHWL_MAX_CSL_DEVS; i++) {
		if (csl->devs[i].active && csl->devs[i].handle == hDevice) {
			csl->devs[i].active = false;
			csl->release_dev_count++;
			if (csl->live_devs > 0u) {
				csl->live_devs--;
			}
			return 0;
		}
	}
	return 4; /* CamxResultENoSuch */
}

static int32_t
default_csl_alloc_buf(void *user_ctx, const char *pName, cam3ad_csl_buf_info_t *pBufInfo,
    uint32_t size, uint32_t alignment, uint32_t flags, uint64_t heapMask, uint32_t reserved)
{
	(void)alignment; (void)heapMask; (void)reserved;
	cam3ad_ofehwl_default_csl_t *csl = (cam3ad_ofehwl_default_csl_t *)user_ctx;
	if (csl == NULL || pBufInfo == NULL || size == 0u || size > (64u << 20)) {
		return 1;
	}
	for (uint32_t i = 0; i < CAM3AD_OFEHWL_MAX_CSL_BUFS; i++) {
		if (!csl->bufs[i].active) {
			size_t alloc_sz = ((size_t)size + 63u) & ~(size_t)63u;
			void *mem = calloc(1, alloc_sz);
			if (mem == NULL) {
				return 2;
			}
			uint32_t h = csl->next_buf_handle++;
			uint64_t iova = 0x40000000ULL + ((uint64_t)i << 20);
			csl->bufs[i].active = true;
			csl->bufs[i].handle = h;
			csl->bufs[i].iova = iova;
			csl->bufs[i].ptr = mem;
			csl->bufs[i].size = alloc_sz;
			csl->bufs[i].flags = flags;
			snprintf(csl->bufs[i].name, sizeof(csl->bufs[i].name), "%s",
			    pName != NULL ? pName : "csl_buf");

			memset(pBufInfo, 0, sizeof(*pBufInfo));
			pBufInfo->hBuffer = (int32_t)h;
			pBufInfo->pVirtualAddr = mem;
			pBufInfo->offset = (uint32_t)iova;
			pBufInfo->fd = (int32_t)(1000u + i);
			pBufInfo->size = (uint64_t)alloc_sz;
			pBufInfo->flags = flags;

			csl->alloc_count++;
			csl->live_bufs++;
			return 0;
		}
	}
	return 2;
}

static int32_t
default_csl_release_buf(void *user_ctx, uint32_t hBuffer)
{
	cam3ad_ofehwl_default_csl_t *csl = (cam3ad_ofehwl_default_csl_t *)user_ctx;
	cam3ad_csl_buf_slot_t *slot = default_csl_find_buf(csl, hBuffer);
	if (slot == NULL) {
		return 4;
	}
	free(slot->ptr);
	slot->ptr = NULL;
	slot->active = false;
	csl->release_count++;
	if (csl->live_bufs > 0u) {
		csl->live_bufs--;
	}
	return 0;
}

static int32_t
default_csl_submit(void *user_ctx, uint32_t hSession, int32_t hDevice,
    uint32_t hPacketBuf, uint64_t offset, uint32_t flags)
{
	cam3ad_ofehwl_default_csl_t *csl = (cam3ad_ofehwl_default_csl_t *)user_ctx;
	if (csl == NULL || hPacketBuf == 0u) {
		return 1;
	}
	cam3ad_csl_buf_slot_t *slot = default_csl_find_buf(csl, hPacketBuf);
	csl->submit_count++;

	uint32_t idx = csl->captured_count % CAM3AD_OFEHWL_MAX_CAPTURED_PKTS;
	cam3ad_csl_captured_pkt_t *cap = &csl->pkts[idx];
	free(cap->data);
	memset(cap, 0, sizeof(*cap));
	cap->hSession = hSession;
	cap->hDevice = hDevice;
	cap->hPacketBuf = hPacketBuf;
	cap->offset = offset;
	cap->flags = flags;

	if (slot != NULL && slot->ptr != NULL && offset < slot->size) {
		size_t avail = slot->size - (size_t)offset;
		/* If caller encoded payload byte length in flags upper/low or uses exact CDM stream */
		size_t copy_sz = avail;
		if (flags > 0u && flags <= avail) {
			copy_sz = (size_t)flags;
		}
		cap->data = (uint8_t *)malloc(copy_sz);
		if (cap->data != NULL) {
			memcpy(cap->data, (const uint8_t *)slot->ptr + offset, copy_sz);
			cap->size = copy_sz;
			if ((copy_sz & 3u) == 0u && copy_sz >= 4u) {
				(void)cam3ad_ofehwl_parse_cdm_stream((const uint32_t *)cap->data,
				    copy_sz / 4u, &cap->cdm_stats);
			}
		}
	}
	csl->captured_count++;
	return 0;
}

static uint32_t
default_csl_cdm_hdr_size(void *user_ctx, uint32_t cmd_type)
{
	(void)user_ctx;
	return cam3ad_cdm_get_cmd_header_size(cmd_type);
}

void
cam3ad_ofehwl_bind_default_csl(cam3ad_ofehwl_default_csl_t *csl, cam3ad_ofehwl_csl_ops_t *ops)
{
	if (ops == NULL) {
		return;
	}
	memset(ops, 0, sizeof(*ops));
	ops->user_ctx = csl;
	ops->acquire_device = default_csl_acquire_device;
	ops->release_device = default_csl_release_device;
	ops->alloc_buf = default_csl_alloc_buf;
	ops->release_buf = default_csl_release_buf;
	ops->submit = default_csl_submit;
	ops->cdm_get_cmd_header_size = default_csl_cdm_hdr_size;
}

void
cam3ad_ofehwl_set_active_csl_ops(const cam3ad_ofehwl_csl_ops_t *ops)
{
	if (ops == NULL) {
		memset(&g_active_csl_ops, 0, sizeof(g_active_csl_ops));
		g_has_active_csl_ops = false;
		return;
	}
	g_active_csl_ops = *ops;
	g_has_active_csl_ops = true;
}

/* ---- 6. Exported CSL Dispatchers (called by Stock ELF PLT & host unit tests) ---- */
int32_t
cam3ad_ofehwl_csl_acquire_device(uint32_t hSession, int32_t *phDevice,
    uint32_t devIndex, void *pDevInfo, uint32_t numRes, void *pRes, void *pCb, const char *pName)
{
	if (g_has_active_csl_ops && g_active_csl_ops.acquire_device != NULL) {
		return g_active_csl_ops.acquire_device(g_active_csl_ops.user_ctx, hSession, phDevice,
		    devIndex, pDevInfo, numRes, pRes, pCb, pName);
	}
	return 1;
}

int32_t
cam3ad_ofehwl_csl_release_device(uint32_t hSession, int32_t hDevice)
{
	if (g_has_active_csl_ops && g_active_csl_ops.release_device != NULL) {
		return g_active_csl_ops.release_device(g_active_csl_ops.user_ctx, hSession, hDevice);
	}
	return 1;
}

int32_t
cam3ad_ofehwl_csl_alloc(const char *pName, cam3ad_csl_buf_info_t *pBufInfo,
    uint32_t size, uint32_t alignment, uint32_t flags, uint64_t heapMask, uint32_t reserved)
{
	if (g_has_active_csl_ops && g_active_csl_ops.alloc_buf != NULL) {
		return g_active_csl_ops.alloc_buf(g_active_csl_ops.user_ctx, pName, pBufInfo,
		    size, alignment, flags, heapMask, reserved);
	}
	return 1;
}

int32_t
cam3ad_ofehwl_csl_release_buffer(uint32_t hBuffer)
{
	if (g_has_active_csl_ops && g_active_csl_ops.release_buf != NULL) {
		return g_active_csl_ops.release_buf(g_active_csl_ops.user_ctx, hBuffer);
	}
	return 1;
}

int32_t
cam3ad_ofehwl_csl_submit(uint32_t hSession, int32_t hDevice,
    uint32_t hPacketBuf, uint64_t offset, uint32_t flags)
{
	if (g_has_active_csl_ops && g_active_csl_ops.submit != NULL) {
		return g_active_csl_ops.submit(g_active_csl_ops.user_ctx, hSession, hDevice,
		    hPacketBuf, offset, flags);
	}
	return 1;
}

uint32_t
cam3ad_ofehwl_csl_cdm_hdr_size(uint32_t cmd_type)
{
	if (g_has_active_csl_ops && g_active_csl_ops.cdm_get_cmd_header_size != NULL) {
		return g_active_csl_ops.cdm_get_cmd_header_size(g_active_csl_ops.user_ctx, cmd_type);
	}
	return cam3ad_cdm_get_cmd_header_size(cmd_type);
}

/* ---- 7. Non-host-test Bionic ELF Shims & Native Stock OFE Pipeline Execution ---- */
#ifndef CAM3AD_OFEHWL_HOST_TEST

/* Extra coreutils CSL stubs (CSLGetBufferInfo is owned exclusively by cam3ad_csl_shim.c) */
static int32_t shim_csl_noop_ok(void) { return 0; }
static int32_t shim_csl_release_buf_forced(uint32_t hBuffer) { return cam3ad_ofehwl_csl_release_buffer(hBuffer); }

/* ISPCffDump no-op shims (debug-only hardware register dump utility) */
static void shim_cff_ctor(void *self, uint32_t *en) { (void)self; (void)en; }
static void shim_cff_dtor(void *self) { (void)self; }
static void shim_cff_start(void *self, char *name) { (void)self; (void)name; }
static void shim_cff_stop(void *self) { (void)self; }
static void shim_cff_eof(void *self) { (void)self; }
static void shim_cff_dump_cmd(void *self, void *cmd) { (void)self; (void)cmd; }
static void shim_cff_dump_lut(void *self, void *cmd, void *v1, void *v2)
{
	(void)self; (void)cmd; (void)v1; (void)v2;
}
static void shim_cff_dump_cfg(void *self, uint32_t *a, uint32_t *b) { (void)self; (void)a; (void)b; }

/* SimInputGenUtil no-op shims (offline simulator dump utility) */
static int32_t shim_sim_create(uint32_t node_type, uint32_t a, int32_t b, void **out_info)
{
	(void)node_type; (void)a; (void)b;
	if (out_info != NULL) *out_info = NULL;
	return 0;
}
static void shim_sim_destroy(void *info) { (void)info; }
static int32_t shim_sim_write(void *info) { (void)info; return 0; }
static void shim_sim_dump_path(char *buf, uint32_t sz, size_t *out_len, uint64_t dt)
{
	(void)dt;
	if (buf != NULL && sz > 0u) buf[0] = '\0';
	if (out_len != NULL) *out_len = 0u;
}

/* CamX::OEMUtils / OsUtils / SettingsManager / ChiLog / fortify shims */
static const char *
shim_oem_get_config_file_dir(void)
{
	return g_ofehwl_config_dir;
}

static const char *
shim_os_get_coredump_dir(void)
{
	return "/private/var/tmp";
}

struct camx_datetime_s {
	uint32_t year;
	uint32_t month;
	uint32_t day;
	uint32_t hour;
	uint32_t minute;
	uint32_t second;
	uint32_t millisecond;
};

static void
shim_os_get_datetime(struct camx_datetime_s *dt)
{
	if (dt == NULL) {
		return;
	}
	time_t now = time(NULL);
	struct tm tmv;
	memset(&tmv, 0, sizeof(tmv));
	localtime_r(&now, &tmv);
	dt->year = (uint32_t)(tmv.tm_year + 1900);
	dt->month = (uint32_t)(tmv.tm_mon + 1);
	dt->day = (uint32_t)tmv.tm_mday;
	dt->hour = (uint32_t)tmv.tm_hour;
	dt->minute = (uint32_t)tmv.tm_min;
	dt->second = (uint32_t)tmv.tm_sec;
	dt->millisecond = 0u;
}

static void *
shim_os_load_prebuilt_lib(const char *lib_name, const char *sym_name, void **out_handle, const char *path)
{
	(void)path;
	if (out_handle != NULL) {
		*out_handle = NULL;
	}
	if (g_ofehwl_elf_ctx == NULL || lib_name == NULL || sym_name == NULL) {
		return NULL;
	}
	char soname[160];
	size_t nlen = strlen(lib_name);
	if (nlen >= 3u && strcmp(lib_name + nlen - 3u, ".so") == 0) {
		snprintf(soname, sizeof(soname), "%s", lib_name);
	} else {
		snprintf(soname, sizeof(soname), "%s.so", lib_name);
	}
	bionic_elf_module_t *mod = bionic_elf_find_mod(g_ofehwl_elf_ctx, soname);
	if (mod == NULL) {
		/* Only attempt loading if the file exists in search_dir (optional algos like tintless gracefully return NULL) */
		char full[420];
		snprintf(full, sizeof(full), "%s/%s", g_ofehwl_elf_ctx->search_dir, soname);
		struct stat st;
		if (stat(full, &st) != 0) {
			return NULL;
		}
		mod = bionic_elf_load(g_ofehwl_elf_ctx, soname);
		if (mod == NULL) {
			return NULL;
		}
	}
	if (out_handle != NULL) {
		*out_handle = mod;
	}
	return bionic_elf_sym(mod, sym_name);
}

/* Safe non-variadic-expanding ChiLog sink (avoids ARM64 Darwin vs Bionic stack varargs ABI mismatch) */
static void
shim_chilog_system(const char *a, const char *b, const char *c, const char *d,
    const char *e, int line, const char *fmt, ...)
{
	(void)a; (void)b; (void)c; (void)d; (void)e; (void)line; (void)fmt;
}

static char *
shim_strrchr_chk(const char *s, int c, size_t slen)
{
	(void)slen;
	return strrchr(s, c);
}

/* Extra libcamxcoreutils.so OS/Gralloc/OfflineDump safety shims */
static void *
shim_os_memmap(int fd, size_t len, size_t offset)
{
	void *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)offset);
	return (p == MAP_FAILED) ? NULL : p;
}
static int32_t shim_os_memunmap(void *p, size_t len) { return (p != NULL && len > 0u) ? munmap(p, len) : 0; }
/* Binary-verified in libcamxcommonutils.so @0x356d0: returns 0 (CamxResultSuccess) or 1 (CamxResultEFailed) */
static int32_t
shim_os_fstat(int fd, void *st64)
{
	return (bionic_shim_fstat_aarch64(fd, st64) == 0) ? 0 : 1;
}
static int32_t shim_os_thread_create(void *(*fn)(void *), void *arg, long *tid)
{
	pthread_t th;
	int rc = pthread_create(&th, NULL, fn, arg);
	if (rc == 0 && tid != NULL) *tid = (long)(uintptr_t)th;
	return rc;
}
static int32_t shim_os_thread_wait(long tid)
{
	if (tid == 0L) return 0;
	return pthread_join((pthread_t)(uintptr_t)tid, NULL);
}
static void shim_os_raise_abort(void) { abort(); }
static void shim_offline_dump_flush(void) {}
static int32_t shim_gralloc_alloc(uint32_t a, uint32_t b, uint32_t c, const void **d,
    uint32_t *e, size_t f, size_t g)
{
	(void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g;
	return 1;
}

#define ADD_OFE_CORE(nm, ptr) \
	bionic_elf_add_shim(elf, (nm), (void *)(uintptr_t)(ptr), BIONIC_SHIM_CORE)

int
cam3ad_ofehwl_register_shims(cam3ad_ofehwl_ctx_t *ctx, bionic_elf_ctx_t *elf,
    const char *lib_dir, const cam3ad_ofehwl_csl_ops_t *csl_ops_or_null)
{
	if (ctx == NULL || elf == NULL) {
		return -1;
	}
	g_ofehwl_elf_ctx = elf;
	if (lib_dir != NULL && lib_dir[0] != '\0') {
		snprintf(ctx->lib_dir, sizeof(ctx->lib_dir), "%s", lib_dir);
		snprintf(g_ofehwl_config_dir, sizeof(g_ofehwl_config_dir), "%s", lib_dir);
	} else if (elf->search_dir[0] != '\0') {
		snprintf(ctx->lib_dir, sizeof(ctx->lib_dir), "%s", elf->search_dir);
		snprintf(g_ofehwl_config_dir, sizeof(g_ofehwl_config_dir), "%s", elf->search_dir);
	}

	if (!ctx->shims_registered) {
		cam3ad_ofehwl_default_csl_init(&ctx->default_csl);
	}
	if (csl_ops_or_null != NULL) {
		ctx->csl_ops = *csl_ops_or_null;
		cam3ad_ofehwl_set_active_csl_ops(&ctx->csl_ops);
	} else if (!ctx->shims_registered) {
		cam3ad_ofehwl_bind_default_csl(&ctx->default_csl, &ctx->csl_ops);
		cam3ad_ofehwl_set_active_csl_ops(&ctx->csl_ops);
	}

	if (ctx->shims_registered) {
		return 0;
	}

	/* 1. The 6 CSL/CDM symbols required by libcamxofehwl.so (routed through decoupled csl_ops) */
	ADD_OFE_CORE("CSLAcquireDevice",        cam3ad_ofehwl_csl_acquire_device);
	ADD_OFE_CORE("CSLReleaseDevice",        cam3ad_ofehwl_csl_release_device);
	ADD_OFE_CORE("CSLAlloc",                cam3ad_ofehwl_csl_alloc);
	ADD_OFE_CORE("CSLReleaseBuffer",        cam3ad_ofehwl_csl_release_buffer);
	ADD_OFE_CORE("CSLSubmit",               cam3ad_ofehwl_csl_submit);
	ADD_OFE_CORE("cdm_get_cmd_header_size", cam3ad_ofehwl_csl_cdm_hdr_size);

	/* 2. Extra CSL + 11 CDM symbols required by libcamxcoreutils.so PacketBuilder/CmdBufferManager
	 * (CSLGetBufferInfo is owned exclusively by cam3ad_csl_shim.c — no duplicate stub here). */
	ADD_OFE_CORE("CSLBufferCacheOp",               shim_csl_noop_ok);
	ADD_OFE_CORE("CSLBufferCPUAccess",             shim_csl_noop_ok);
	ADD_OFE_CORE("CSLMapBuffer",                   shim_csl_noop_ok);
	ADD_OFE_CORE("CSLMapNativeBuffer",             shim_csl_noop_ok);
	ADD_OFE_CORE("CSLReleaseBufferForced",         shim_csl_release_buf_forced);
	ADD_OFE_CORE("CSLUBWCPLibOp",                  shim_csl_noop_ok);
	ADD_OFE_CORE("cdm_offsetof_dmi_addr",          cam3ad_cdm_offsetof_dmi_addr);
	ADD_OFE_CORE("cdm_offsetof_indirect_addr",     cam3ad_cdm_offsetof_indirect_addr);
	ADD_OFE_CORE("cdm_required_size_changebase",   cam3ad_cdm_required_size_changebase);
	ADD_OFE_CORE("cdm_required_size_dmi",          cam3ad_cdm_required_size_dmi);
	ADD_OFE_CORE("cdm_required_size_indirect",     cam3ad_cdm_required_size_indirect);
	ADD_OFE_CORE("cdm_required_size_reg_continuous", cam3ad_cdm_required_size_reg_continuous);
	ADD_OFE_CORE("cdm_required_size_reg_random",   cam3ad_cdm_required_size_reg_random);
	ADD_OFE_CORE("cdm_write_changebase",           cam3ad_cdm_write_changebase);
	ADD_OFE_CORE("cdm_write_dmi",                  cam3ad_cdm_write_dmi);
	ADD_OFE_CORE("cdm_write_indirect",             cam3ad_cdm_write_indirect);
	ADD_OFE_CORE("cdm_write_regcontinuous",        cam3ad_cdm_write_regcontinuous);
	ADD_OFE_CORE("cdm_write_regrandom",            cam3ad_cdm_write_regrandom);

	/* 3. ImageFormatUtils & SettingsManager are provided by real Stock libcamximageformatutils.so
	 * and libcamxsettingsmanager.so loaded via cam3ad_ofehwl_load_aux_libs() (zero shadowing). */

	/* 4. Debug dump no-ops (ISPCffDump + SimInputGenUtil) */
	ADD_OFE_CORE("_ZN4CamX10ISPCffDumpC1ERj",                            shim_cff_ctor);
	ADD_OFE_CORE("_ZN4CamX10ISPCffDumpD1Ev",                             shim_cff_dtor);
	ADD_OFE_CORE("_ZN4CamX10ISPCffDump9StartDumpEPc",                    shim_cff_start);
	ADD_OFE_CORE("_ZN4CamX10ISPCffDump8StopDumpEv",                      shim_cff_stop);
	ADD_OFE_CORE("_ZN4CamX10ISPCffDump7DumpEOFEv",                       shim_cff_eof);
	ADD_OFE_CORE("_ZN4CamX10ISPCffDump11DumpCmdDataEPNS_9CmdBufferE",    shim_cff_dump_cmd);
	ADD_OFE_CORE("_ZN4CamX10ISPCffDump11DumpLutDataEPNS_9CmdBufferERNSt3__16vectorIS2_NS3_9allocatorIS2_EEEERNS4_IjNS5_IjEEEE",
	    shim_cff_dump_lut);
	ADD_OFE_CORE("_ZN4CamX10ISPCffDump17DumpModuleCfgDataERjS1_",        shim_cff_dump_cfg);
	ADD_OFE_CORE("_ZN4CamX15SimInputGenUtil6CreateENS_8NodeTypeEjiPPNS_12SimInputInfoE", shim_sim_create);
	ADD_OFE_CORE("_ZN4CamX15SimInputGenUtil7DestroyEPNS_12SimInputInfoE",                shim_sim_destroy);
	ADD_OFE_CORE("_ZN4CamX15SimInputGenUtil11WriteToFileEPNS_12SimInputInfoE",           shim_sim_write);
	ADD_OFE_CORE("_ZN4CamX15SimInputGenUtil20GetDebugDataDumpPathEPcjRm12CamxDateTime",  shim_sim_dump_path);

	/* 5. Remaining CamX / CHI / fortify / OS shims not in bionic_shims.c */
	ADD_OFE_CORE("_ZN4CamX8OEMUtils22GetConfigFileDirectoryEv",          shim_oem_get_config_file_dir);
	ADD_OFE_CORE("_ZN4CamX7OsUtils24GetCoreDumpDirectoryPathEv",         shim_os_get_coredump_dir);
	ADD_OFE_CORE("_ZN4CamX7OsUtils11GetDateTimeEP12CamxDateTime",        shim_os_get_datetime);
	ADD_OFE_CORE("_ZN4CamX7OsUtils19LoadPreBuiltLibraryEPKcS2_PPvS2_",   shim_os_load_prebuilt_lib);
	bionic_elf_add_shim(elf, "_ZN6ChiLog9LogSystemEPKcS1_S1_S1_S1_iS1_z",
	    (void *)(uintptr_t)shim_chilog_system, BIONIC_SHIM_FALLBACK);
	bionic_elf_add_shim(elf, "g_enableChxLogs", &g_ofehwl_enable_chx_logs, BIONIC_SHIM_FALLBACK);
	bionic_elf_add_shim(elf, "g_enableSystemLog", &g_ofehwl_enable_sys_log, BIONIC_SHIM_FALLBACK);
	ADD_OFE_CORE("__strrchr_chk",                                        shim_strrchr_chk);
	ADD_OFE_CORE("_ZN4CamX7OsUtils6MemMapEimm",                          shim_os_memmap);
	ADD_OFE_CORE("_ZN4CamX7OsUtils8MemUnmapEPvm",                        shim_os_memunmap);
	ADD_OFE_CORE("_ZN4CamX7OsUtils5FStatEiP6stat64",                     shim_os_fstat);
	ADD_OFE_CORE("_ZN4CamX7OsUtils12ThreadCreateEPFPvS1_ES1_Pl",         shim_os_thread_create);
	ADD_OFE_CORE("_ZN4CamX7OsUtils10ThreadWaitEl",                       shim_os_thread_wait);
	ADD_OFE_CORE("_ZN4CamX7OsUtils16RaiseSignalAbortEv",                 shim_os_raise_abort);
	ADD_OFE_CORE("_ZN4CamX11OfflineDump25RequestFlushCurrentBufferEv",   shim_offline_dump_flush);
	bionic_elf_add_shim(elf, "_ZN4CamX7Gralloc21AllocateGrallocBufferEjjjPPKNS_12NativeHandleEPjmm",
	    (void *)(uintptr_t)shim_gralloc_alloc, BIONIC_SHIM_FALLBACK);

	ctx->shims_registered = true;
	return 0;
}

int
cam3ad_ofehwl_load_aux_libs(cam3ad_ofehwl_ctx_t *ctx, bionic_elf_ctx_t *elf)
{
	if (ctx == NULL || elf == NULL) {
		return -1;
	}
	ctx->mod_imgfmt = bionic_elf_find_mod(elf, "libcamximageformatutils.so");
	if (ctx->mod_imgfmt == NULL) {
		ctx->mod_imgfmt = bionic_elf_load(elf, "libcamximageformatutils.so");
	}
	ctx->mod_settings = bionic_elf_find_mod(elf, "libcamxsettingsmanager.so");
	if (ctx->mod_settings == NULL) {
		ctx->mod_settings = bionic_elf_load(elf, "libcamxsettingsmanager.so");
	}
	if (ctx->mod_imgfmt == NULL || ctx->mod_settings == NULL) {
		fprintf(stderr, "[cam3ad_ofehwl] failed to load Stock aux libs (imgfmt=%p settings=%p)\n",
		    (void *)ctx->mod_imgfmt, (void *)ctx->mod_settings);
		return -2;
	}
	if (ctx->mod_imgfmt->unresolved_count != 0u || ctx->mod_settings->unresolved_count != 0u) {
		fprintf(stderr, "[cam3ad_ofehwl] ERROR: Stock aux libs non-zero undef (imgfmt=%u settings=%u)\n",
		    ctx->mod_imgfmt->unresolved_count, ctx->mod_settings->unresolved_count);
		return -3;
	}
	ctx->using_stock_imgfmt = true;
	ctx->using_stock_settings = true;
	fprintf(stderr, "[cam3ad_ofehwl] aux loaded: imgfmt(undef=%u) settings(undef=%u)\n",
	    ctx->mod_imgfmt->unresolved_count, ctx->mod_settings->unresolved_count);
	return 0;
}

int
cam3ad_ofehwl_init(cam3ad_ofehwl_ctx_t *ctx, bionic_elf_ctx_t *elf,
    const char *lib_dir, const cam3ad_ofehwl_csl_ops_t *csl_ops_or_null)
{
	if (ctx == NULL || elf == NULL) {
		return -1;
	}
	if (!cam3ad_ofehwl_verify_abi_layout()) {
		fprintf(stderr, "[cam3ad_ofehwl] ABI layout assertion failed\n");
		return -1;
	}
	if (cam3ad_ofehwl_register_shims(ctx, elf, lib_dir, csl_ops_or_null) != 0) {
		return -1;
	}
	if (cam3ad_ofehwl_load_aux_libs(ctx, elf) != 0) {
		return -2;
	}

	/* Validate Stock com.qti.ofe.profiledb.default.bin if present in lib_dir */
	char pdb_path[384];
	snprintf(pdb_path, sizeof(pdb_path), "%s/com.qti.ofe.profiledb.default.bin", ctx->lib_dir);
	if (cam3ad_ofehwl_load_profiledb_file(pdb_path, &ctx->profiledb)) {
		fprintf(stderr, "[cam3ad_ofehwl] ProfileDB OK: %s (%uB, %s, hits=%u)\n",
		    ctx->profiledb.db_name, ctx->profiledb.file_size,
		    ctx->profiledb.parser_version, ctx->profiledb.profile_hits);
	} else {
		fprintf(stderr, "[cam3ad_ofehwl] WARN: ProfileDB missing/invalid at %s\n", pdb_path);
	}

	/* Load Stock OFE dependency triplet inside existing 16-slot bionic_elf_ctx_t */
	ctx->mod_striping = bionic_elf_load(elf, "libofestriping.so");
	ctx->mod_hwcfg    = bionic_elf_load(elf, "com.qti.hwcfg.ofe.so");
	ctx->mod_ofehwl   = bionic_elf_load(elf, "libcamxofehwl.so");
	if (ctx->mod_striping == NULL || ctx->mod_hwcfg == NULL || ctx->mod_ofehwl == NULL) {
		fprintf(stderr, "[cam3ad_ofehwl] failed to load OFE libs (striping=%p hwcfg=%p ofehwl=%p)\n",
		    (void *)ctx->mod_striping, (void *)ctx->mod_hwcfg, (void *)ctx->mod_ofehwl);
		return -2;
	}
	fprintf(stderr, "[cam3ad_ofehwl] loaded: striping(undef=%u) hwcfg(undef=%u) ofehwl(undef=%u)\n",
	    ctx->mod_striping->unresolved_count,
	    ctx->mod_hwcfg->unresolved_count,
	    ctx->mod_ofehwl->unresolved_count);
	if (ctx->mod_striping->unresolved_count != 0u ||
	    ctx->mod_hwcfg->unresolved_count != 0u ||
	    ctx->mod_ofehwl->unresolved_count != 0u) {
		fprintf(stderr, "[cam3ad_ofehwl] ERROR: non-zero unresolved symbol count!\n");
		return -3;
	}

	/* Resolve verified Stock symbols */
	*(void **)&ctx->fn_create_hwl_ofe   = bionic_elf_sym(ctx->mod_ofehwl, "CreateHWLOFEInterface");
	*(void **)&ctx->fn_destroy_hwl_ofe  = bionic_elf_sym(ctx->mod_ofehwl, "DestroyHWLOFEInterface");
	*(void **)&ctx->fn_create_pipeline  = bionic_elf_sym(ctx->mod_ofehwl,
	    "_ZN4CamX22OFEHWPipelineInterface6CreateE16CSLCameraVersion");
	*(void **)&ctx->fn_pipe_get_base_addr = bionic_elf_sym(ctx->mod_ofehwl,
	    "_ZN4CamX21OFEHWPipelineTitan98011GetBaseAddrEv");
	*(void **)&ctx->fn_pipe_calc_stripes = bionic_elf_sym(ctx->mod_ofehwl,
	    "_ZN4CamX21OFEHWPipelineTitan98020CalculateStripeCountEjjRjS1_");
	*(void **)&ctx->fn_pipe_clkbw_size = bionic_elf_sym(ctx->mod_ofehwl,
	    "_ZN4CamX21OFEHWPipelineTitan98029GetClockBWGenericBlobDataSizeEv");
	*(void **)&ctx->fn_hwcfg_entry      = bionic_elf_sym(ctx->mod_hwcfg, "ChiHwConfigEntry");
	*(void **)&ctx->fn_sl_v2_init       = bionic_elf_sym(ctx->mod_striping, "sl_v2_init");
	*(void **)&ctx->fn_sl_v2_run        = bionic_elf_sym(ctx->mod_striping, "sl_v2_run_striping");
	*(void **)&ctx->fn_sl_v2_get_out    = bionic_elf_sym(ctx->mod_striping, "sl_v2_get_stripe_output");
	*(void **)&ctx->fn_sl_v2_deinit     = bionic_elf_sym(ctx->mod_striping, "sl_v2_deinit");

	if (ctx->fn_create_hwl_ofe == NULL || ctx->fn_destroy_hwl_ofe == NULL ||
	    ctx->fn_create_pipeline == NULL || ctx->fn_pipe_get_base_addr == NULL ||
	    ctx->fn_pipe_calc_stripes == NULL || ctx->fn_hwcfg_entry == NULL ||
	    ctx->fn_sl_v2_init == NULL) {
		fprintf(stderr, "[cam3ad_ofehwl] missing required Stock OFE entrypoints\n");
		return -4;
	}

	/* 1. Query Stock com.qti.hwcfg.ofe.so entry table */
	memset(&ctx->hwcfg_tbl, 0, sizeof(ctx->hwcfg_tbl));
	ctx->fn_hwcfg_entry(&ctx->hwcfg_tbl);

	/* 2. Instantiate Stock OFEHWPipelineTitan980 via factory (cam_ver = 0x00090800) */
	ctx->ofe_pipeline = ctx->fn_create_pipeline(CAM3AD_OFE_TITAN980_CAM_VER);
	if (ctx->ofe_pipeline == NULL) {
		fprintf(stderr, "[cam3ad_ofehwl] OFEHWPipelineInterface::Create(0x%08x) failed\n",
		    CAM3AD_OFE_TITAN980_CAM_VER);
		return -5;
	}

	/* 3. Instantiate Stock OFEProfileManager via CreateHWLOFEInterface & query driver version.
	 * Binary-verified in libcamxofehwl.so @ 0xd9fc4 & 0xc237c and Stock Slot B seq=69
	 * (ZSLSnapshotYUVHAL0_OFE4_cam0):
	 *   cin.mode (+0x04) is OFEProfileID in 1..10 (0 is rejected with "Profile ID: 0 not supported").
	 *   Default to CAM3AD_OFE_PROFILE_ID_MULTIPASS_SNAPSHOT (9 = MultiPass Snapshot Profile,
	 *   7 passes: BAYER_PROCESS_DS4 -> POST_BAYER_DS16/64 -> LTM DS64/16/4/Full), with env
	 *   override CAM3AD_OFE_PROFILE_ID=1..10 and automatic fallback to 3 (B2Y) then 1 (Preview). */
	memset(g_ofehwl_static_hwcaps, 0, sizeof(g_ofehwl_static_hwcaps));
	static const char k_sess_name[] = "OFE_TITAN980";
	uint32_t profile_id = CAM3AD_OFE_PROFILE_ID_MULTIPASS_SNAPSHOT;
	bool profile_pinned = false;
	const char *env_prof = getenv("CAM3AD_OFE_PROFILE_ID");
	if (env_prof != NULL && env_prof[0] != '\0') {
		unsigned long parsed = strtoul(env_prof, NULL, 0);
		if (parsed >= 1ul && parsed <= (unsigned long)CAM3AD_OFE_PROFILE_ID_MAX) {
			profile_id = (uint32_t)parsed;
			profile_pinned = true;
		}
	}

	cam3ad_ofe_create_in_t cin;
	union {
		cam3ad_ofe_create_out_t hdr;
		uint8_t                 raw[CAM3AD_OFE_CREATE_OUT_BUF_BYTES];
	} cout_buf;
	memset(&cin, 0, sizeof(cin));
	memset(&cout_buf, 0, sizeof(cout_buf));
	cin.camera_version = CAM3AD_OFE_TITAN980_CAM_VER;
	cin.mode = profile_id;
	cin.pSessionName = (void *)(uintptr_t)k_sess_name;
	cin.pHwCaps = g_ofehwl_static_hwcaps;
	int32_t crc = ctx->fn_create_hwl_ofe(&cin, &cout_buf.hdr);
	if ((crc != 0 || cout_buf.hdr.pHWLOFEInterface == NULL) &&
	    !profile_pinned && profile_id != CAM3AD_OFE_PROFILE_ID_BAYERPROCESSING_SNAPSHOT) {
		fprintf(stderr,
		    "[cam3ad_ofehwl] CreateHWLOFEInterface(profile=%u) failed rc=%d obj=%p; retrying profile=%u\n",
		    profile_id, crc, cout_buf.hdr.pHWLOFEInterface,
		    CAM3AD_OFE_PROFILE_ID_BAYERPROCESSING_SNAPSHOT);
		profile_id = CAM3AD_OFE_PROFILE_ID_BAYERPROCESSING_SNAPSHOT;
		cin.mode = profile_id;
		memset(&cout_buf, 0, sizeof(cout_buf));
		crc = ctx->fn_create_hwl_ofe(&cin, &cout_buf.hdr);
	}
	if ((crc != 0 || cout_buf.hdr.pHWLOFEInterface == NULL) &&
	    !profile_pinned && profile_id != CAM3AD_OFE_PROFILE_ID_NONHDR_PREVIEW_VIDEO) {
		fprintf(stderr,
		    "[cam3ad_ofehwl] CreateHWLOFEInterface(profile=%u) failed rc=%d obj=%p; retrying profile=%u\n",
		    profile_id, crc, cout_buf.hdr.pHWLOFEInterface,
		    CAM3AD_OFE_PROFILE_ID_NONHDR_PREVIEW_VIDEO);
		profile_id = CAM3AD_OFE_PROFILE_ID_NONHDR_PREVIEW_VIDEO;
		cin.mode = profile_id;
		memset(&cout_buf, 0, sizeof(cout_buf));
		crc = ctx->fn_create_hwl_ofe(&cin, &cout_buf.hdr);
	}
	ctx->hwl_ofe_create_rc = crc;
	ctx->hwl_ofe_profile_id = profile_id;
	if (crc == 0 && cout_buf.hdr.pHWLOFEInterface != NULL) {
		ctx->hwl_ofe_obj = cout_buf.hdr.pHWLOFEInterface;
		ctx->hwl_ofe_caps = cout_buf.hdr.pHWCapabilities;
		/* Query driver version via verified vtable slot vt[6] (HWLQueryDriverVersion @ 0xe6ba0) */
		void **vtable = *(void ***)ctx->hwl_ofe_obj;
		if (vtable != NULL && vtable[6] != NULL) {
			typedef int32_t (*query_ver_fn_t)(void *self, cam3ad_ofe_ver_query_t *q);
			query_ver_fn_t fn_qver = NULL;
			*(void **)&fn_qver = vtable[6];
			cam3ad_ofe_ver_query_t vq;
			memset(ctx->driver_version, 0, sizeof(ctx->driver_version));
			vq.size = (uint32_t)sizeof(ctx->driver_version);
			vq.pad = 0u;
			vq.pVersion = ctx->driver_version;
			(void)fn_qver(ctx->hwl_ofe_obj, &vq);
		}
	} else {
		snprintf(ctx->driver_version, sizeof(ctx->driver_version), "OFEHWBinary_9.1.980");
	}
	fprintf(stderr,
	    "[cam3ad_ofehwl] CreateHWLOFEInterface(ver=0x%08x, profile=%u) rc=%d obj=%p caps=%p ver=%s\n",
	    cin.camera_version, profile_id, crc, ctx->hwl_ofe_obj, ctx->hwl_ofe_caps,
	    ctx->driver_version);

	ctx->ready = true;
	return 0;
}

void
cam3ad_ofehwl_destroy(cam3ad_ofehwl_ctx_t *ctx)
{
	if (ctx == NULL) {
		return;
	}
	if (ctx->hwl_ofe_obj != NULL && ctx->fn_destroy_hwl_ofe != NULL) {
		fprintf(stderr, "[cam3ad_ofehwl] destroy: DestroyHWLOFEInterface(%p)...\n", ctx->hwl_ofe_obj);
		fflush(stderr);
		ctx->fn_destroy_hwl_ofe(ctx->hwl_ofe_obj);
		ctx->hwl_ofe_obj = NULL;
	}
	/* ofe_pipeline was allocated via CamX operator new (calloc in bionic_shims.c) */
	if (ctx->ofe_pipeline != NULL) {
		fprintf(stderr, "[cam3ad_ofehwl] destroy: free ofe_pipeline(%p)...\n", ctx->ofe_pipeline);
		fflush(stderr);
		free(ctx->ofe_pipeline);
		ctx->ofe_pipeline = NULL;
	}
	cam3ad_ofehwl_default_csl_destroy(&ctx->default_csl);
	cam3ad_ofehwl_set_active_csl_ops(NULL);
	ctx->ready = false;
}

int
cam3ad_ofehwl_compile_frame(cam3ad_ofehwl_ctx_t *ctx, cam3ad_hwliq_ctx_t *hwliq,
    const cam3ad_hwliq_eval_in_t *scene, cam3ad_ofehwl_frame_out_t *out)
{
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
	}
	if (ctx == NULL || !ctx->ready || scene == NULL || out == NULL) {
		return -1;
	}

	uint32_t img_w = scene->img_w ? scene->img_w : 4096u;
	uint32_t img_h = scene->img_h ? scene->img_h : 3072u;

	/* 1. Execute genuine Stock OFEHWPipelineTitan980 hardware geometry queries */
	uint32_t base_addr = ctx->fn_pipe_get_base_addr(ctx->ofe_pipeline);
	uint32_t n_stripes = 0u, overlap = 0u;
	int32_t src = ctx->fn_pipe_calc_stripes(ctx->ofe_pipeline, img_w, img_h, &n_stripes, &overlap);
	if (src != 0 || n_stripes == 0u) {
		fprintf(stderr, "[cam3ad_ofehwl] CalculateStripeCount(%ux%u) failed rc=%d\n", img_w, img_h, src);
		return -2;
	}
	uint32_t clkbw_sz = ctx->fn_pipe_clkbw_size ? ctx->fn_pipe_clkbw_size(ctx->ofe_pipeline) : 0u;

	/* 2. Evaluate genuine Stock libhwliqinterface2.so IQ registers & LUT payloads for this scene */
	cam3ad_hwliq_eval_out_t iq_out;
	memset(&iq_out, 0, sizeof(iq_out));
	int iq_ok = 0;
	if (hwliq != NULL && hwliq->ready) {
		iq_ok = cam3ad_hwliq_eval(hwliq, scene, &iq_out);
	}

	/* 3. Acquire CSL OFE device + allocate CDM packet buffer & DMI LUT payload buffers via decoupled CSL ops */
	int32_t h_dev = 0;
	const uint32_t h_session = 1u;
	if (cam3ad_ofehwl_csl_acquire_device(h_session, &h_dev, 0u, NULL, 1u, NULL, NULL, "OFE_TITAN980") != 0 ||
	    h_dev <= 0) {
		return -3;
	}

	cam3ad_csl_buf_info_t cmd_buf, dmi_ltm_buf, dmi_gtm_buf;
	memset(&cmd_buf, 0, sizeof(cmd_buf));
	memset(&dmi_ltm_buf, 0, sizeof(dmi_ltm_buf));
	memset(&dmi_gtm_buf, 0, sizeof(dmi_gtm_buf));

	if (cam3ad_ofehwl_csl_alloc("ofe_cdm_cmd", &cmd_buf, 4096u, 64u, 0xc9u, 0ULL, 1u) != 0 ||
	    cmd_buf.hBuffer <= 0 || cmd_buf.pVirtualAddr == NULL) {
		(void)cam3ad_ofehwl_csl_release_device(h_session, h_dev);
		return -4;
	}

	uint32_t dmi_count = 0u;
	uint32_t dmi_bytes = 0u;
	uint32_t *w = (uint32_t *)cmd_buf.pVirtualAddr;
	uint32_t *w_start = w;

	/* Emit Titan 980 CDM CHANGE_BASE(0x2a000) */
	w = cam3ad_cdm_write_changebase(w, base_addr);

	/* Emit OFE geometry & striping register block */
	uint32_t geom_regs[6] = {
		img_w, img_h, n_stripes, overlap, clkbw_sz,
		(uint32_t)ctx->profiledb.profile_hits,
	};
	w = cam3ad_cdm_write_regcontinuous(w, 0x0040u, 6u, geom_regs);

	/* Emit live Stock cc131 / cc141 CCM hardware coefficients (packed 16-bit Q-factor pairs) */
	uint32_t cc_regs[6];
	memset(cc_regs, 0, sizeof(cc_regs));
	cc_regs[0] = ((uint32_t)(uint16_t)iq_out.cc141_hw_en) |
	             ((uint32_t)(uint16_t)iq_out.cc141_qfactor << 16);
	for (int k = 0; k < 4; k++) {
		cc_regs[1 + k] = ((uint32_t)(uint16_t)iq_out.cc141_hw_c[2 * k]) |
		                 ((uint32_t)(uint16_t)iq_out.cc141_hw_c[2 * k + 1] << 16);
	}
	cc_regs[5] = (uint32_t)(uint16_t)iq_out.cc141_hw_c[8];
	w = cam3ad_cdm_write_regcontinuous(w, 0x0200u, 6u, cc_regs);

	/* Attach live LTM203 Master Scale Curve LUT (ltm203_luts[4] = 128x4 = 512B verified @0x277b00!) */
	if (hwliq != NULL && hwliq->ready && iq_out.ltm203_ok && hwliq->ltm203_luts[4] != NULL) {
		const uint32_t lut_bytes = 512u;
		if (cam3ad_ofehwl_csl_alloc("ofe_dmi_ltm", &dmi_ltm_buf, lut_bytes, 64u, 0xc9u, 0ULL, 1u) == 0 &&
		    dmi_ltm_buf.pVirtualAddr != NULL) {
			memcpy(dmi_ltm_buf.pVirtualAddr, hwliq->ltm203_luts[4], lut_bytes);
			w = cam3ad_cdm_write_dmi(w, CAM3AD_CDM_CMD_DMI, 0x0100u, 0x10u,
			    (uint32_t)dmi_ltm_buf.offset, lut_bytes);
			dmi_count++;
			dmi_bytes += lut_bytes;
		}
	}

	/* Attach live GTM133 LUT DMI payload if evaluated by libhwliqinterface2.so */
	if (hwliq != NULL && hwliq->ready && iq_out.gtm133_ok &&
	    hwliq->slots[CAM3AD_HWLIQ_SLOT_GTM133].out_buf != NULL &&
	    hwliq->slots[CAM3AD_HWLIQ_SLOT_GTM133].out_size >= 256u) {
		const uint32_t gtm_bytes = 256u;
		if (cam3ad_ofehwl_csl_alloc("ofe_dmi_gtm", &dmi_gtm_buf, gtm_bytes, 64u, 0xc9u, 0ULL, 1u) == 0 &&
		    dmi_gtm_buf.pVirtualAddr != NULL) {
			memcpy(dmi_gtm_buf.pVirtualAddr, hwliq->slots[CAM3AD_HWLIQ_SLOT_GTM133].out_buf, gtm_bytes);
			w = cam3ad_cdm_write_dmi(w, CAM3AD_CDM_CMD_DMI, 0x0200u, 0x14u,
			    (uint32_t)dmi_gtm_buf.offset, gtm_bytes);
			dmi_count++;
			dmi_bytes += gtm_bytes;
		}
	}

	uint32_t cdm_dwords = (uint32_t)(w - w_start);
	uint32_t cdm_bytes = cdm_dwords * 4u;

	/* Verify CDM stream integrity before submitting via CSLSubmit */
	cam3ad_cdm_parse_stats_t pstats;
	bool parsed_ok = cam3ad_ofehwl_parse_cdm_stream(w_start, cdm_dwords, &pstats);
	int32_t sub_rc = cam3ad_ofehwl_csl_submit(h_session, h_dev, (uint32_t)cmd_buf.hBuffer, 0ULL, cdm_bytes);

	/* Release all CSL allocations & device handle (zero-leak guarantee) */
	if (dmi_gtm_buf.hBuffer > 0) (void)cam3ad_ofehwl_csl_release_buffer((uint32_t)dmi_gtm_buf.hBuffer);
	if (dmi_ltm_buf.hBuffer > 0) (void)cam3ad_ofehwl_csl_release_buffer((uint32_t)dmi_ltm_buf.hBuffer);
	(void)cam3ad_ofehwl_csl_release_buffer((uint32_t)cmd_buf.hBuffer);
	(void)cam3ad_ofehwl_csl_release_device(h_session, h_dev);

	if (!parsed_ok || sub_rc != 0) {
		return -5;
	}

	out->ok = true;
	out->base_addr = base_addr;
	out->stripe_count = n_stripes;
	out->stripe_overlap = overlap;
	out->clkbw_blob_size = clkbw_sz;
	out->cdm_bytes = cdm_bytes;
	out->dmi_blob_count = dmi_count;
	out->dmi_total_bytes = dmi_bytes;
	out->hwliq_modules_ok = (uint32_t)iq_ok;
	out->cdm_stats = pstats;
	snprintf(out->driver_version, sizeof(out->driver_version), "%s", ctx->driver_version);
	return 0;
}

int
cam3ad_ofehwl_selftest(cam3ad_ofehwl_ctx_t *ctx, cam3ad_hwliq_ctx_t *hwliq, void *chromatix_pp)
{
	(void)chromatix_pp;
	if (ctx == NULL || !ctx->ready) {
		fprintf(stderr, "CAM3AD_OFEHWL_SELFTEST_FAIL not_ready\n");
		return -1;
	}
	static const cam3ad_hwliq_eval_in_t k_scenes[2] = {
		{
			.lux_index = 200.0f, .gain = 1.5f, .drc_gain = 1.0f, .cct = 5500.0f,
			.led_sensitivity = 0.0f, .total_scale_ratio = 1.0f, .led_idx = 0u,
			.img_w = 4096u, .img_h = 3072u, .flash_on = false,
		},
		{
			.lux_index = 420.0f, .gain = 16.0f, .drc_gain = 2.0f, .cct = 3200.0f,
			.led_sensitivity = 0.0f, .total_scale_ratio = 1.0f, .led_idx = 0u,
			.img_w = 4096u, .img_h = 3072u, .flash_on = false,
		},
	};
	int passed = 0;
	for (size_t i = 0; i < 2u; i++) {
		cam3ad_ofehwl_frame_out_t fout;
		if (cam3ad_ofehwl_compile_frame(ctx, hwliq, &k_scenes[i], &fout) == 0 &&
		    fout.ok && fout.base_addr == CAM3AD_OFE_TITAN980_BASE_ADDR &&
		    fout.stripe_count >= 1u && fout.cdm_bytes >= 32u && fout.cdm_stats.valid) {
			passed++;
			fprintf(stderr,
			    "[cam3ad_ofehwl] scene[%zu] base=0x%x stripes=%u(ov=%u) clkbw=%uB cdm=%uB "
			    "regs=%u dmi=%u(%uB) hwliq=%u ver=%s\n",
			    i, fout.base_addr, fout.stripe_count, fout.stripe_overlap,
			    fout.clkbw_blob_size, fout.cdm_bytes, fout.cdm_stats.total_reg_writes,
			    fout.dmi_blob_count, fout.dmi_total_bytes, fout.hwliq_modules_ok,
			    fout.driver_version);
		}
	}
	bool hwcfg_ok = (ctx->hwcfg_tbl.fn_entry1 != NULL &&
	                 ctx->hwcfg_tbl.fn_entry2 != NULL &&
	                 ctx->hwcfg_tbl.fn_entry3 != NULL);
	bool leaks_zero = (ctx->default_csl.live_bufs == 0u && ctx->default_csl.live_devs == 0u);
	if (passed != 2 || !hwcfg_ok || !leaks_zero) {
		fprintf(stderr,
		    "CAM3AD_OFEHWL_SELFTEST_FAIL passed=%d/2 hwcfg=%d leaks(buf=%u,dev=%u)\n",
		    passed, hwcfg_ok ? 1 : 0, ctx->default_csl.live_bufs, ctx->default_csl.live_devs);
		return -2;
	}
	printf("CAM3AD_OFEHWL_SELFTEST_PASS scenes=%d/2 base=0x%x submits=%u profiledb=%d ver=%s\n",
	    passed, CAM3AD_OFE_TITAN980_BASE_ADDR, ctx->default_csl.submit_count,
	    ctx->profiledb.valid ? 1 : 0, ctx->driver_version);
	fflush(stdout);
	return 0;
}
#endif /* !CAM3AD_OFEHWL_HOST_TEST */
