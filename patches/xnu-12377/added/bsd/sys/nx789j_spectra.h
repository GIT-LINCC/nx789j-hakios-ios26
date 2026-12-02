/*
 * Userspace/kernel ABI for SM8750 Qualcomm Spectra Titan 980 offline hardware ISP
 * (/dev/redwood-spectra) on NX789J:
 *   - icp0 (CAMERA_ICP.mbn,   PAS 0x21, 0x9b300000) -> IPE680 (0x0ac42000)
 *   - icp1 (CAMERA_ICP_1.mbn, PAS 0x32, 0x9bb00000) -> OFE    (0x0ac2a000)
 */
#ifndef _SYS_NX789J_SPECTRA_H_
#define _SYS_NX789J_SPECTRA_H_

#include <stdint.h>
#ifndef NX789J_SPECTRA_HOST_TEST
#include <sys/ioccom.h>
#else
#include <sys/ioctl.h>
#endif

#define SPECTRA_DEVICE_PATH             "/dev/redwood-spectra"
#define SPECTRA_ABI_VERSION             2u

#define SPECTRA_CORE_ICP0               0u      /* CAMERA_ICP.mbn   -> IPE680 */
#define SPECTRA_CORE_ICP1               1u      /* CAMERA_ICP_1.mbn -> OFE */
#define SPECTRA_CORE_COUNT              2u
#define SPECTRA_CORE_MASK_ICP0          (1u << SPECTRA_CORE_ICP0)
#define SPECTRA_CORE_MASK_ICP1          (1u << SPECTRA_CORE_ICP1)
#define SPECTRA_CORE_MASK_ALL           (SPECTRA_CORE_MASK_ICP0 | SPECTRA_CORE_MASK_ICP1)

/* Info flags */
#define SPECTRA_INFO_DEV_PRESENT        (1u << 0)
#define SPECTRA_INFO_FW0_PRESENT        (1u << 1)
#define SPECTRA_INFO_FW1_PRESENT        (1u << 2)
#define SPECTRA_INFO_ICP0_READY         (1u << 3)
#define SPECTRA_INFO_ICP1_READY         (1u << 4)

/* Firmware handle types (matching Qualcomm hfi_session_defs.h) */
#define SPECTRA_HANDLE_IPE_RT           2u      /* HFI_IPEBPS_HANDLE_TYPE_IPE_RT */
#define SPECTRA_HANDLE_IPE_NON_RT       3u      /* HFI_IPEBPS_HANDLE_TYPE_IPE_NON_RT */
#define SPECTRA_HANDLE_IPE_SEMI_RT      4u      /* HFI_IPEBPS_HANDLE_TYPE_IPE_SEMI_RT */
#define SPECTRA_HANDLE_OFE_RT           0x101u  /* HFI_OFE_HANDLE_TYPE_OFE_RT (1) */
#define SPECTRA_HANDLE_OFE_NON_RT       0x102u  /* HFI_OFE_HANDLE_TYPE_OFE_NON_RT (2) */
#define SPECTRA_HANDLE_OFE_SEMI_RT      0x103u  /* HFI_OFE_HANDLE_TYPE_OFE_SEMI_RT (3) */

/* SMMU DMA buffer regions inside msm_cam_smmu_icp CB */
#define SPECTRA_BUF_REGION_ICP0_SHARED  0u      /* [0x80e00000 .. 0xa8000000) = 626 MiB */
#define SPECTRA_BUF_REGION_ICP1_SHARED  1u      /* [0xa8000000 .. 0xc8000000) = 512 MiB */
#define SPECTRA_BUF_REGION_IO           2u      /* [0xc8000000 .. 0xff000000) = 880 MiB */
#define SPECTRA_BUF_REGION_COUNT        3u

#define SPECTRA_BUF_FLAG_CACHED         (1u << 0)
#define SPECTRA_CFGIO_FLAG_WRAP_MEM_MAP (1u << 0)

struct spectra_device_info {
	uint32_t version;
	uint32_t flags;
	uint32_t fw_size[SPECTRA_CORE_COUNT];
	uint32_t fw_version[SPECTRA_CORE_COUNT];
	uint32_t api_version[SPECTRA_CORE_COUNT];
	uint32_t dev_version[SPECTRA_CORE_COUNT];
	uint32_t num_icp_hw[SPECTRA_CORE_COUNT];
	uint32_t active_handles[SPECTRA_CORE_COUNT];
	uint32_t dbg_msgs[SPECTRA_CORE_COUNT];
	uint32_t smmu_cb;
	uint32_t smmu_fsr;
	int32_t  last_error;
	char     fw_banner[SPECTRA_CORE_COUNT][96];
};

struct spectra_boot_req {
	uint32_t core_mask;             /* bit 0 = icp0 (IPE), bit 1 = icp1 (OFE) */
	uint32_t flags;                 /* reserved (0) */
	uint32_t booted_mask;           /* out: cores now ready */
	uint32_t fw_version[SPECTRA_CORE_COUNT];
	uint32_t api_version[SPECTRA_CORE_COUNT];
};

struct spectra_ping_req {
	uint32_t core_id;               /* SPECTRA_CORE_ICP0 or SPECTRA_CORE_ICP1 */
	uint32_t rtt_us;                /* out: round-trip latency in us */
	uint64_t cookie_in;             /* caller token */
	uint64_t cookie_out;            /* out: token echoed by firmware */
};

struct spectra_handle_req {
	uint32_t core_id;               /* SPECTRA_CORE_ICP0 (IPE) or SPECTRA_CORE_ICP1 (OFE) */
	uint32_t handle_type;           /* SPECTRA_HANDLE_IPE_* or SPECTRA_HANDLE_OFE_* */
	uint32_t fw_handle;             /* in (destroy) / out (create) */
	uint32_t err_type;              /* out: firmware HFI err_type */
};

struct spectra_buf_alloc_req {
	uint32_t region;                /* SPECTRA_BUF_REGION_* */
	uint32_t size;                  /* requested size in bytes (<= 48 MiB) */
	uint32_t flags;                 /* 0 or SPECTRA_BUF_FLAG_CACHED */
	uint32_t buf_id;                /* out: buffer handle (1..SPECTRA_MAX_USER_BUFS) */
	uint32_t iova;                  /* out: 64 KiB-aligned 32-bit IOVA in Apps SMMU CB */
	uint32_t mapped_size;           /* out: page-aligned mapped bytes */
};

struct spectra_buf_rw_req {
	uint32_t buf_id;                /* buffer handle from SPECTRA_IOC_ALLOC_BUF */
	uint32_t offset;                /* byte offset inside buffer */
	uint32_t length;                /* byte count to transfer */
	uint32_t flags;                 /* reserved (0) */
	uint64_t user_ptr;              /* userspace source/destination pointer */
};

struct spectra_config_io_req {
	uint32_t core_id;               /* SPECTRA_CORE_ICP0 or SPECTRA_CORE_ICP1 */
	uint32_t fw_handle;             /* firmware handle from SPECTRA_IOC_CREATE_HANDLE */
	uint32_t config_iova;           /* 32-bit IOVA of CONFIG_IO payload in core SHARED_MEM */
	uint32_t config_size;           /* byte size for MEM_MAP when WRAP_MEM_MAP is set */
	uint32_t flags;                 /* SPECTRA_CFGIO_FLAG_* */
	uint32_t timeout_ms;            /* 0 -> default 3000 ms */
	uint32_t err_type;              /* out: firmware HFI err_type */
	uint32_t scratch_mem_size;      /* out: scratch memory size reported by FW */
	uint32_t rtt_us;                /* out: round-trip latency in us */
	uint32_t smmu_fsr;              /* out: SMMU CB FSR */
};

struct spectra_frame_req {
	uint32_t core_id;               /* SPECTRA_CORE_ICP0 (IPE) or SPECTRA_CORE_ICP1 (OFE) */
	uint32_t fw_handle;             /* firmware handle from SPECTRA_IOC_CREATE_HANDLE */
	uint32_t indirect_iova;         /* 32-bit IOVA of indirect CMD[0] in core SHARED_MEM */
	uint32_t timeout_ms;            /* 0 -> default 5000 ms */
	uint64_t request_id;            /* caller sequence tag (echoed in user_data2) */
	uint32_t err_type;              /* out: firmware HFI err_type */
	uint32_t rtt_us;                /* out: hardware execution latency in us */
	uint32_t smmu_fsr;              /* out: SMMU CB FSR */
	uint32_t pfault_info;           /* out: ICP PFAULT_INFO register */
};

#define SPECTRA_IOC_GET_INFO            _IOR('S', 1, struct spectra_device_info)
#define SPECTRA_IOC_BOOT                _IOWR('S', 2, struct spectra_boot_req)
#define SPECTRA_IOC_PING                _IOWR('S', 3, struct spectra_ping_req)
#define SPECTRA_IOC_CREATE_HANDLE       _IOWR('S', 4, struct spectra_handle_req)
#define SPECTRA_IOC_DESTROY_HANDLE      _IOWR('S', 5, struct spectra_handle_req)
#define SPECTRA_IOC_SHUTDOWN            _IOW('S', 6, uint32_t)
#define SPECTRA_IOC_ALLOC_BUF           _IOWR('S', 7, struct spectra_buf_alloc_req)
#define SPECTRA_IOC_FREE_BUF            _IOW('S', 8, uint32_t)
#define SPECTRA_IOC_BUF_WRITE           _IOW('S', 9, struct spectra_buf_rw_req)
#define SPECTRA_IOC_BUF_READ            _IOW('S', 10, struct spectra_buf_rw_req)
#define SPECTRA_IOC_CONFIG_IO           _IOWR('S', 11, struct spectra_config_io_req)
#define SPECTRA_IOC_FRAME_PROCESS       _IOWR('S', 12, struct spectra_frame_req)

#ifdef KERNEL
void nx789j_spectra_init(void);
void nx789j_spectra_quiesce(void);
#endif

#endif /* _SYS_NX789J_SPECTRA_H_ */
