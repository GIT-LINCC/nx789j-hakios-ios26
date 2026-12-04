/*
 * cam3ad_csl_shim.h — Minimal Qualcomm CSL + CDM Interception Shim for Titan 980 OFE / IPE (N1b).
 *
 * Intercepts stock RedMagic 10 Pro Android 15 libcamxofehwl.so, libcamxhwlipedriver.so, and
 * libcamxcoreutils.so CSL / CDM calls inside arm64 cam3ad (via bionic_elf_add_shim), provides
 * a thread-safe virtual SMMU IOVA pool matching /dev/redwood-spectra regions, applies and records
 * SM8750 cam_patch_desc relocations, captures stock-generated CDM command streams, DMI LUT tables,
 * and IO configs from CSLSubmit(), and prepares ready-to-dispatch Spectra ioctl payloads.
 *
 * Also supplies Bionic-safe pthread_rwlock_{rdlock,wrlock,unlock,init,destroy} pointer-overlay
 * shims (closing the last 3 undefs of libipebpsstriping*.so) and no-op debug shims for
 * CamX::ISPCffDump::* and CamX::SimInputGenUtil::*.
 *
 * All binary layouts are verified against RedMagic 10 Pro Android 15 libcamxcsl.so and
 * libcamxcoreutils.so disassembly and enforced via C11 _Static_assert.
 */
#ifndef CAM3AD_CSL_SHIM_H
#define CAM3AD_CSL_SHIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef CAM3AD_CSL_SHIM_HOST_TEST
#include "bionic_elf.h"
#else
typedef struct bionic_elf_ctx bionic_elf_ctx_t;
#endif

/* ---- CamX / CSL Return Codes (verified from libcamxcsl.so) ---- */
#define CAM3AD_CSL_SUCCESS              0
#define CAM3AD_CSL_EFAILED              1
#define CAM3AD_CSL_EUNSUPPORTED         2
#define CAM3AD_CSL_EINVALIDSTATE        3
#define CAM3AD_CSL_EINVALIDARG          4
#define CAM3AD_CSL_ENOMEMORY            7
#define CAM3AD_CSL_ERETRY               28

/* ---- Titan 980 / SM8750 Platform & SMMU IOVA Regions (matching nx789j_spectra.h) ---- */
#define CAM3AD_CSL_TITAN980_HW_VER      0x00090800u
#define CAM3AD_CSL_IOVA_ALIGN           0x00010000u /* 64 KiB SMMU alignment */

#define CAM3AD_CSL_CORE_ICP0_IPE        0u
#define CAM3AD_CSL_CORE_ICP1_OFE        1u

#define CAM3AD_CSL_REGION_ICP0_SHARED   0u
#define CAM3AD_CSL_REGION_ICP1_SHARED   1u
#define CAM3AD_CSL_REGION_IO            2u
#define CAM3AD_CSL_REGION_COUNT         3u

#define CAM3AD_CSL_ICP0_SHARED_BASE     0x80e00000u
#define CAM3AD_CSL_ICP0_SHARED_END      0xa8000000u
#define CAM3AD_CSL_ICP1_SHARED_BASE     0xa8000000u
#define CAM3AD_CSL_ICP1_SHARED_END      0xc8000000u
#define CAM3AD_CSL_IO_BASE              0xc8000000u
#define CAM3AD_CSL_IO_END               0xff000000u

/* ---- Qualcomm Titan 980 CDM Command Opcodes (verified from libcamxcsl.so:0x30be0..0x310a0) ---- */
#define CAM3AD_CSL_CDM_CMD_DMI              0x1u
#define CAM3AD_CSL_CDM_CMD_REG_CONT         0x3u
#define CAM3AD_CSL_CDM_CMD_REG_RANDOM       0x4u
#define CAM3AD_CSL_CDM_CMD_BUFF_INDIRECT    0x5u
#define CAM3AD_CSL_CDM_CMD_GEN_IRQ          0x6u
#define CAM3AD_CSL_CDM_CMD_WAIT_EVENT       0x7u
#define CAM3AD_CSL_CDM_CMD_CHANGE_BASE      0x8u
#define CAM3AD_CSL_CDM_CMD_PERF_CTRL        0x9u
#define CAM3AD_CSL_CDM_CMD_DMI32            0xau
#define CAM3AD_CSL_CDM_CMD_DMI64            0xbu

/* ---- Qualcomm UAPI cam_cmd_buf_desc types / meta_data ---- */
#define CAM3AD_CMD_BUF_TYPE_DIRECT      1u
#define CAM3AD_CMD_BUF_TYPE_INDIRECT    2u
#define CAM3AD_CMD_BUF_TYPE_GENERIC     3u
#define CAM3AD_CMD_BUF_TYPE_META        4u
#define CAM3AD_CMD_BUF_TYPE_EXPL_GEN    5u

#define CAM3AD_PKT_OPCODE_INIT_DEV      0x0u
#define CAM3AD_PKT_OPCODE_CONFIG_DEV    0x1u
#define CAM3AD_PKT_OPCODE_UPDATE_DEV    0x2u
#define CAM3AD_PKT_OPCODE_OFE_CONFIG    0x100u
#define CAM3AD_PKT_OPCODE_IPE_CONFIG    0x101u

/* ---- Pool & Capture Limits ---- */
#define CAM3AD_CSL_MAX_DEVICES          32u
#define CAM3AD_CSL_MAX_BUFFERS          256u
#define CAM3AD_CSL_MAX_CAPTURES         32u
#define CAM3AD_CSL_MAX_PKT_CMDS         32u
#define CAM3AD_CSL_MAX_PKT_IOS          32u
#define CAM3AD_CSL_MAX_PKT_RELOCS       256u
#define CAM3AD_CSL_MAX_PLANES           3u

/* ---- Binary-Verified 48-byte CSLBufferInfo (libcamxcsl.so:0x6d1a0..0x6d1b0 & 0x5775c..0x5776c) ---- */
typedef struct {
	int32_t  hBuffer;       /* +0x00: non-zero mem handle */
	uint32_t pad0;          /* +0x04 */
	void    *pVirtualAddr;  /* +0x08: CPU virtual address */
	uint32_t offset;        /* +0x10: byte offset inside buffer */
	int32_t  fd;            /* +0x14: synthetic fd or -1 */
	uint64_t reserved;      /* +0x18 */
	uint64_t size;          /* +0x20: allocation size in bytes */
	uint32_t flags;         /* +0x28: CSLBufferFlags */
	uint32_t pad1;          /* +0x2c */
} cam3ad_csl_buffer_info_t;

_Static_assert(sizeof(cam3ad_csl_buffer_info_t) == 48u, "CSLBufferInfo must be 48 bytes");
_Static_assert(offsetof(cam3ad_csl_buffer_info_t, hBuffer)      == 0x00u, "hBuffer @+0x00");
_Static_assert(offsetof(cam3ad_csl_buffer_info_t, pVirtualAddr) == 0x08u, "pVirtualAddr @+0x08");
_Static_assert(offsetof(cam3ad_csl_buffer_info_t, offset)       == 0x10u, "offset @+0x10");
_Static_assert(offsetof(cam3ad_csl_buffer_info_t, fd)           == 0x14u, "fd @+0x14");
_Static_assert(offsetof(cam3ad_csl_buffer_info_t, size)         == 0x20u, "size @+0x20");
_Static_assert(offsetof(cam3ad_csl_buffer_info_t, flags)        == 0x28u, "flags @+0x28");

/* ---- Binary-Verified SM8750 UAPI cam_packet / descriptors (libcamxcoreutils.so:0xea910..0xed020) ---- */
typedef struct {
	uint32_t op_code;       /* +0x00 */
	uint32_t size;          /* +0x04 */
	uint64_t request_id;    /* +0x08 */
	uint32_t flags;         /* +0x10 */
	uint32_t padding;       /* +0x14 */
} cam3ad_cam_packet_hdr_t;

typedef struct {
	cam3ad_cam_packet_hdr_t header;             /* +0x00 (24 B) */
	uint32_t                cmd_buf_offset;     /* +0x18 (rel to payload) */
	uint32_t                num_cmd_buf;        /* +0x1c */
	uint32_t                io_configs_offset;  /* +0x20 (rel to payload) */
	uint32_t                num_io_configs;     /* +0x24 */
	uint32_t                patch_offset;       /* +0x28 (rel to payload) */
	uint32_t                num_patches;        /* +0x2c */
	uint32_t                kmd_cmd_buf_index;  /* +0x30 */
	uint32_t                kmd_cmd_buf_offset; /* +0x34 */
	uint64_t                payload[1];         /* +0x38 */
} cam3ad_cam_packet_t;

typedef struct {
	int32_t  mem_handle;    /* +0x00 */
	uint32_t offset;        /* +0x04 */
	uint32_t size;          /* +0x08 */
	uint32_t length;        /* +0x0c */
	uint32_t type;          /* +0x10 */
	uint32_t meta_data;     /* +0x14 */
} cam3ad_cam_cmd_buf_desc_t;

typedef struct {
	int32_t  dst_buf_hdl;   /* +0x00 */
	uint32_t dst_offset;    /* +0x04 */
	int32_t  src_buf_hdl;   /* +0x08 */
	uint32_t src_offset;    /* +0x0c */
} cam3ad_cam_patch_desc_t;

typedef struct {
	uint32_t width;         /* +0x00 */
	uint32_t height;        /* +0x04 */
	uint32_t plane_stride;  /* +0x08 */
	uint32_t slice_height;  /* +0x0c */
	uint32_t meta_stride;   /* +0x10 */
	uint32_t meta_size;     /* +0x14 */
	uint32_t meta_offset;   /* +0x18 */
	uint32_t packer_config; /* +0x1c */
	uint32_t mode_config;   /* +0x20 */
	uint32_t tile_config;   /* +0x24 */
	uint32_t h_init;        /* +0x28 */
	uint32_t v_init;        /* +0x2c */
} cam3ad_cam_plane_cfg_t;

typedef struct {
	int32_t                mem_handle[CAM3AD_CSL_MAX_PLANES]; /* +0x00 (12 B) */
	uint32_t               offsets[CAM3AD_CSL_MAX_PLANES];    /* +0x0c (12 B) */
	cam3ad_cam_plane_cfg_t planes[CAM3AD_CSL_MAX_PLANES];     /* +0x18 (144 B) */
	uint32_t               format;                            /* +0xa8 */
	uint32_t               color_space;                       /* +0xac */
	uint32_t               color_pattern;                     /* +0xb0 */
	uint32_t               bpp;                               /* +0xb4 */
	uint32_t               rotation;                          /* +0xb8 */
	uint32_t               resource_type;                     /* +0xbc */
	int32_t                fence;                             /* +0xc0 */
	int32_t                early_fence;                       /* +0xc4 */
	uint32_t               aux_cmd_buf;                       /* +0xc8 */
	uint32_t               direction;                         /* +0xcc */
	uint32_t               batch_size;                        /* +0xd0 */
	uint32_t               subsample_pattern;                 /* +0xd4 */
	uint32_t               subsample_period;                  /* +0xd8 */
	uint32_t               framedrop_pattern;                 /* +0xdc */
	uint32_t               framedrop_period;                  /* +0xe0 */
	uint32_t               flag;                              /* +0xe4 */
	uint32_t               padding[6];                        /* +0xe8..0xff */
} cam3ad_cam_buf_io_cfg_t;

_Static_assert(sizeof(cam3ad_cam_packet_hdr_t)    == 24u,  "cam_packet_hdr must be 24 B");
_Static_assert(offsetof(cam3ad_cam_packet_t, payload) == 0x38u, "cam_packet payload must be @+0x38");
_Static_assert(offsetof(cam3ad_cam_packet_t, cmd_buf_offset) == 0x18u, "cmd_buf_offset @+0x18");
_Static_assert(offsetof(cam3ad_cam_packet_t, io_configs_offset) == 0x20u, "io_configs_offset @+0x20");
_Static_assert(offsetof(cam3ad_cam_packet_t, patch_offset) == 0x28u, "patch_offset @+0x28");
_Static_assert(sizeof(cam3ad_cam_cmd_buf_desc_t)  == 24u,  "cam_cmd_buf_desc must be 24 B");
_Static_assert(sizeof(cam3ad_cam_patch_desc_t)    == 16u,  "cam_patch_desc must be 16 B");
_Static_assert(sizeof(cam3ad_cam_plane_cfg_t)     == 48u,  "cam_plane_cfg must be 48 B");
_Static_assert(sizeof(cam3ad_cam_buf_io_cfg_t)    == 256u, "cam_buf_io_cfg must be 256 B");
_Static_assert(offsetof(cam3ad_cam_buf_io_cfg_t, planes)        == 0x18u, "planes @+0x18");
_Static_assert(offsetof(cam3ad_cam_buf_io_cfg_t, format)        == 0xa8u, "format @+0xa8");
_Static_assert(offsetof(cam3ad_cam_buf_io_cfg_t, color_pattern) == 0xb0u, "color_pattern @+0xb0");
_Static_assert(offsetof(cam3ad_cam_buf_io_cfg_t, bpp)           == 0xb4u, "bpp @+0xb4");
_Static_assert(offsetof(cam3ad_cam_buf_io_cfg_t, resource_type) == 0xbcu, "resource_type @+0xbc");
_Static_assert(offsetof(cam3ad_cam_buf_io_cfg_t, direction)     == 0xccu, "direction @+0xcc");

/* ---- Captured Command / IO / Relocation Records from CSLSubmit() ---- */
typedef enum {
	CAM3AD_CSL_DEV_UNKNOWN = 0,
	CAM3AD_CSL_DEV_IPE     = 1, /* icp0 -> IPE680 */
	CAM3AD_CSL_DEV_OFE     = 2, /* icp1 -> OFE */
} cam3ad_csl_dev_kind_t;

typedef struct {
	int32_t  mem_handle;
	uint32_t buf_iova;
	uint32_t offset;
	uint32_t length;
	uint32_t type;
	uint32_t meta_data;
	uint32_t cdm_cmd_count;
	uint32_t cdm_dmi_count;
	uint32_t cdm_indirect_count;
	uint32_t cdm_reg_writes;
	uint8_t *data_copy; /* Owned deep copy of length bytes (freed on clear/destroy) */
} cam3ad_csl_cmd_rec_t;

typedef struct {
	int32_t  mem_handle[CAM3AD_CSL_MAX_PLANES];
	uint32_t iova[CAM3AD_CSL_MAX_PLANES];
	uint32_t offsets[CAM3AD_CSL_MAX_PLANES];
	uint32_t width;
	uint32_t height;
	uint32_t plane_stride;
	uint32_t format;
	uint32_t resource_type;
	uint32_t direction;
} cam3ad_csl_io_rec_t;

typedef struct {
	int32_t  dst_buf_hdl;
	uint32_t dst_offset;
	int32_t  src_buf_hdl;
	uint32_t src_offset;
	uint32_t orig_word;
	uint32_t patched_iova;
} cam3ad_csl_reloc_rec_t;

typedef struct {
	uint32_t core_id;            /* CAM3AD_CSL_CORE_ICP0_IPE or ICP1_OFE */
	bool     is_config_io;       /* true -> SPECTRA_IOC_CONFIG_IO, false -> FRAME_PROCESS */
	uint32_t config_iova;        /* 32-bit IOVA for SPECTRA_IOC_CONFIG_IO */
	uint32_t config_size;        /* payload size for SPECTRA_IOC_CONFIG_IO */
	uint32_t indirect_iova;      /* 32-bit IOVA for SPECTRA_IOC_FRAME_PROCESS */
	uint64_t request_id;         /* caller sequence tag */
	uint32_t total_cdm_cmds;
	uint32_t total_dmi_tables;
	uint32_t total_reg_writes;
	uint32_t total_relocs;
	uint32_t total_io_cfgs;
} cam3ad_csl_spectra_plan_t;

typedef struct {
	uint64_t                 seq;
	int32_t                  hSession;
	int32_t                  hDevice;
	cam3ad_csl_dev_kind_t    dev_kind;
	uint32_t                 op_code;
	uint64_t                 request_id;
	uint32_t                 flags;
	uint32_t                 packet_size;
	uint32_t                 kmd_cmd_buf_index;
	uint32_t                 kmd_cmd_buf_offset;
	uint32_t                 num_cmds;
	uint32_t                 num_ios;
	uint32_t                 num_relocs;
	cam3ad_csl_cmd_rec_t    *cmds;
	cam3ad_csl_io_rec_t     *ios;
	cam3ad_csl_reloc_rec_t  *relocs;
	cam3ad_csl_spectra_plan_t spectra;
} cam3ad_csl_shim_pkt_t;

typedef int (*cam3ad_csl_submit_cb_t)(const cam3ad_csl_shim_pkt_t *pkt, void *user);

typedef struct cam3ad_csl_shim_ctx cam3ad_csl_shim_ctx_t;

/* ---- Lifecycle & Interception Control API ---- */
cam3ad_csl_shim_ctx_t *cam3ad_csl_shim_create(void);
void                   cam3ad_csl_shim_destroy(cam3ad_csl_shim_ctx_t *ctx);
void                   cam3ad_csl_shim_set_active(cam3ad_csl_shim_ctx_t *ctx);
cam3ad_csl_shim_ctx_t *cam3ad_csl_shim_get_active(void);

void cam3ad_csl_shim_set_submit_cb(cam3ad_csl_shim_ctx_t *ctx, cam3ad_csl_submit_cb_t cb, void *user);
void cam3ad_csl_shim_clear_captures(cam3ad_csl_shim_ctx_t *ctx);

/* Bind an external /dev/redwood-spectra DMA buffer (real SMMU IOVA + CPU VA) into the CSL table. */
int cam3ad_csl_shim_register_external_buf(cam3ad_csl_shim_ctx_t *ctx, const char *name,
    void *cpu_va, uint32_t iova, uint64_t size, uint32_t region, uint32_t flags,
    cam3ad_csl_buffer_info_t *out_info);

/* Query virtual/bound SMMU IOVA for any active CSL buffer handle. Returns true on hit. */
bool cam3ad_csl_shim_lookup_iova(cam3ad_csl_shim_ctx_t *ctx, int32_t hBuffer,
    uint32_t *out_iova, uint32_t *out_region, uint64_t *out_size);

/* Inspect captured CSLSubmit() packets (index 0 = oldest retained, up to count-1). */
uint32_t cam3ad_csl_shim_capture_count(cam3ad_csl_shim_ctx_t *ctx);
const cam3ad_csl_shim_pkt_t *cam3ad_csl_shim_get_capture(cam3ad_csl_shim_ctx_t *ctx, uint32_t idx);
uint64_t cam3ad_csl_shim_total_submits(cam3ad_csl_shim_ctx_t *ctx);

/* Build /dev/redwood-spectra dispatch plan directly from a captured packet. */
bool cam3ad_csl_build_spectra_plan(const cam3ad_csl_shim_pkt_t *pkt,
    cam3ad_csl_spectra_plan_t *out_plan);

/* ---- Direct C Entry Points Matching Stock libcamxcsl.so ABI ---- */
int cam3ad_csl_acquire_device(int32_t hSession, int32_t *phDevice, int32_t devIndex,
    void *pResource, size_t numResources, void *pAttr, size_t numAttrs, const char *pName);
int cam3ad_csl_release_device(int32_t hSession, int32_t hDevice);
int cam3ad_csl_alloc(const char *pName, cam3ad_csl_buffer_info_t *pBufInfo,
    size_t size, size_t alignment, uint32_t flags, const int32_t *phDevices, uint32_t numDevices);
int cam3ad_csl_release_buffer(int32_t hBuffer);
int cam3ad_csl_release_buffer_forced(int32_t hBuffer);
int cam3ad_csl_map_buffer(const char *pName, int32_t fd, cam3ad_csl_buffer_info_t *pBufInfo,
    size_t size, uint32_t flags, const int32_t *phDevices, uint32_t numDevices, uint64_t offset);
int cam3ad_csl_get_buffer_info(int32_t hBuffer, cam3ad_csl_buffer_info_t *pBufInfo);
int cam3ad_csl_buffer_cpu_access(int32_t hBuffer, uint32_t op, uint32_t flags);
int cam3ad_csl_buffer_cache_op(int32_t hBuffer, uint32_t op, uint32_t flags);
int cam3ad_csl_create_private_fence(const char *pName, int32_t *phFence);
int cam3ad_csl_query_device_caps(int32_t hDevice, void *pCaps, size_t capsSize);
int cam3ad_csl_query_camera_platform(void *pPlatform);
int cam3ad_csl_submit(int32_t hSession, int32_t hDevice, int32_t hPacketBuf,
    uint64_t packetOffset, uint32_t flags);

/* ---- All 13 Bit-Exact Titan 980 CDM Encoders / Sizers (libcamxcsl.so:0x30be0..0x310a0) ---- */
uint32_t  cam3ad_csl_cdm_get_cmd_header_size(uint32_t cmd_type);
uint32_t  cam3ad_csl_cdm_offsetof_dmi_addr(void);
uint32_t  cam3ad_csl_cdm_offsetof_indirect_addr(void);
uint32_t  cam3ad_csl_cdm_required_size_changebase(void);
uint32_t  cam3ad_csl_cdm_required_size_dmi(void);
uint32_t  cam3ad_csl_cdm_required_size_indirect(void);
uint32_t  cam3ad_csl_cdm_required_size_reg_continuous(uint32_t count);
uint32_t  cam3ad_csl_cdm_required_size_reg_random(uint32_t count);
uint32_t *cam3ad_csl_cdm_write_changebase(uint32_t *p, uint32_t base);
uint32_t *cam3ad_csl_cdm_write_regcontinuous(uint32_t *p, uint32_t offset, uint32_t count, const uint32_t *vals);
uint32_t *cam3ad_csl_cdm_write_regrandom(uint32_t *p, uint32_t count, const uint32_t *pairs);
uint32_t *cam3ad_csl_cdm_write_dmi(uint32_t *p, uint8_t dmi_cmd, uint32_t dmi_addr, uint8_t dmi_sel,
    uint32_t data_iova, uint32_t len);
uint32_t *cam3ad_csl_cdm_write_indirect(uint32_t *p, uint32_t iova, uint32_t len);

/* ---- Bionic-Safe pthread_rwlock Shims (closes libipebpsstriping*.so 32/32 undefs) ---- */
int cam3ad_bionic_rwlock_init(void *vrw, const void *attr);
int cam3ad_bionic_rwlock_destroy(void *vrw);
int cam3ad_bionic_rwlock_rdlock(void *vrw);
int cam3ad_bionic_rwlock_wrlock(void *vrw);
int cam3ad_bionic_rwlock_unlock(void *vrw);

#ifndef CAM3AD_CSL_SHIM_HOST_TEST
/*
 * Register all 13 CSL* shims, 13 cdm_* encoders, 14 ISPCffDump/SimInputGenUtil no-op stubs,
 * and 5 Bionic pthread_rwlock_* shims into the provided bionic_elf_ctx_t.
 * Returns number of registered shims (>= 0) or negative on error.
 */
int cam3ad_csl_shim_register(bionic_elf_ctx_t *elf);
#endif

#endif /* CAM3AD_CSL_SHIM_H */
