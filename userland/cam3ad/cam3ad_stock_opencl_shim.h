// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_stock_opencl_shim.h — Native C/NEON OpenCL 2.0 SVM + TFLite XNNPACK shim for Stock libmfnr_network.so.
 *
 * Implements:
 *   1. All 56 OpenCL cl* C API entrypoints dynamically resolved by libmfnr_network.so::load_libopencl()
 *      via virtual dlopen("libOpenCL.so") / dlsym().
 *   2. Bit-exact CPU implementations of all 5 Low-Light MFNR OpenCL-C kernels extracted verbatim from
 *      libmfnr_network.so::___assets_ns_raw_bin:
 *        - cal_mean_down
 *        - cal_tile_var
 *        - cal_alt_mean_down
 *        - temporal_tile_fusion_rate
 *        - defective_pixel_correction
 *   3. 3-symbol libtensorflowlite_gpu_jni.so stub (TfLiteGpuDelegateOptionsV2Default,
 *      TfLiteGpuDelegateV2Create -> sentinel (void*)0x1, TfLiteGpuDelegateV2Delete) +
 *      TfLiteInterpreterModifyGraphWithDelegate redirect to libtensorflowlite_jni.so::TfLiteInterpreterAllocateTensors
 *      for 4-thread ARM64 NEON XNNPACK CPU execution of libtflite_model_denoised_528_528.so.
 *   4. Real zlib uncompress() Bionic shim binding for decompressing ___assets_ns_raw_bin.
 */
#ifndef CAM3AD_STOCK_OPENCL_SHIM_H
#define CAM3AD_STOCK_OPENCL_SHIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "bionic_elf.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Exact 56-byte Android TFLite GPU delegate options struct (verified in libmfnr_network.so @0x272c0c..0x272c94) */
typedef struct {
	int32_t     is_precision_loss_allowed; /* +0x00 */
	int32_t     inference_preference;      /* +0x04 */
	int32_t     inference_priority1;       /* +0x08 */
	int32_t     inference_priority2;       /* +0x0c */
	int32_t     inference_priority3;       /* +0x10 */
	int32_t     pad14;                     /* +0x14 */
	int64_t     experimental_flags;        /* +0x18 */
	int32_t     max_delegated_partitions;  /* +0x20 */
	int32_t     pad24;                     /* +0x24 */
	const char *serialization_dir;         /* +0x28 */
	const char *model_token;               /* +0x30 */
} cam3ad_tflite_gpu_options_v2_t;

#if !defined(__cplusplus)
_Static_assert(sizeof(cam3ad_tflite_gpu_options_v2_t) == 56u,
    "TfLiteGpuDelegateOptionsV2 ABI size must be 56 bytes");
#endif

/* Sentinel pointer returned by TfLiteGpuDelegateV2Create when XNNPACK delegate is unavailable/disabled */
#define CAM3AD_TFLITE_GPU_DELEGATE_SENTINEL ((void *)(uintptr_t)0x1u)

/* Exact 32-byte Stock libtensorflowlite_jni.so TfLiteXNNPackDelegateOptions ABI
 * (verified @ TfLiteXNNPackDelegateOptionsDefault 0xa3e4c & CreateWithThreadpool 0xa407c..0xa40c0) */
#define CAM3AD_TFLITE_XNNPACK_FLAG_QS8                 0x00000001u
#define CAM3AD_TFLITE_XNNPACK_FLAG_QU8                 0x00000002u
#define CAM3AD_TFLITE_XNNPACK_FLAG_FORCE_FP16          0x00000004u
/* Binary-verified in stock libtensorflowlite_jni.so @ 0xbaa20 & 0x26af40: sets XNN_FLAG_TRANSIENT_INDIRECTION_BUFFER
 * on conv2d/dwconv2d/deconv2d, cutting persistent indirection tables (~170-240 MiB on 528/608 U-Nets) with bit-exact FP32! */
#define CAM3AD_TFLITE_XNNPACK_FLAG_TRANSIENT_INDIRECTION_BUFFER 0x00000020u
#define CAM3AD_TFLITE_XNNPACK_DEFAULT_THREADS          4

typedef struct {
	int32_t     num_threads;            /* +0x00 */
	uint32_t    flags;                  /* +0x04 (default 0x3 = QS8|QU8) */
	void       *weights_cache;          /* +0x08 */
	const char *weight_cache_file_path; /* +0x10 */
	size_t      runtime_flags;          /* +0x18 */
} cam3ad_tflite_xnnpack_options_t;

#if !defined(__cplusplus)
_Static_assert(sizeof(cam3ad_tflite_xnnpack_options_t) == 32u,
    "TfLiteXNNPackDelegateOptions ABI size must be 32 bytes");
#endif

/* OpenCL status & constant definitions matching Khronos OpenCL 2.0 */
#define CAM3AD_CL_SUCCESS                   0
#define CAM3AD_CL_DEVICE_NOT_FOUND         -1
#define CAM3AD_CL_OUT_OF_HOST_MEMORY       -6
#define CAM3AD_CL_INVALID_VALUE           -30
#define CAM3AD_CL_INVALID_DEVICE          -33
#define CAM3AD_CL_INVALID_CONTEXT         -34
#define CAM3AD_CL_INVALID_COMMAND_QUEUE   -36
#define CAM3AD_CL_INVALID_MEM_OBJECT      -38
#define CAM3AD_CL_INVALID_PROGRAM         -44
#define CAM3AD_CL_INVALID_KERNEL_NAME     -46
#define CAM3AD_CL_INVALID_KERNEL          -48
#define CAM3AD_CL_INVALID_ARG_INDEX       -49
#define CAM3AD_CL_INVALID_ARG_VALUE       -50
#define CAM3AD_CL_INVALID_ARG_SIZE        -51
#define CAM3AD_CL_INVALID_WORK_DIMENSION  -53
#define CAM3AD_CL_INVALID_GLOBAL_WORK_SIZE -63

#define CAM3AD_CL_PLATFORM_PROFILE        0x0900u
#define CAM3AD_CL_PLATFORM_VERSION        0x0901u
#define CAM3AD_CL_PLATFORM_NAME           0x0902u
#define CAM3AD_CL_PLATFORM_VENDOR         0x0903u
#define CAM3AD_CL_PLATFORM_EXTENSIONS     0x0904u

#define CAM3AD_CL_DEVICE_TYPE_GPU         (1u << 2)
#define CAM3AD_CL_DEVICE_MAX_COMPUTE_UNITS        0x1002u
#define CAM3AD_CL_DEVICE_MAX_WORK_ITEM_DIMENSIONS 0x1003u
#define CAM3AD_CL_DEVICE_MAX_WORK_GROUP_SIZE      0x1004u
#define CAM3AD_CL_DEVICE_MAX_WORK_ITEM_SIZES      0x1005u
#define CAM3AD_CL_DEVICE_MAX_CLOCK_FREQUENCY      0x100cu
#define CAM3AD_CL_DEVICE_MAX_MEM_ALLOC_SIZE       0x1010u
#define CAM3AD_CL_DEVICE_GLOBAL_MEM_SIZE          0x101fu
#define CAM3AD_CL_DEVICE_MAX_CONSTANT_BUFFER_SIZE 0x1021u
#define CAM3AD_CL_DEVICE_LOCAL_MEM_SIZE           0x1023u
#define CAM3AD_CL_DEVICE_NAME                     0x102bu
#define CAM3AD_CL_DEVICE_VENDOR                   0x102cu
#define CAM3AD_CL_DRIVER_VERSION                  0x102du
#define CAM3AD_CL_DEVICE_PROFILE                  0x102eu
#define CAM3AD_CL_DEVICE_VERSION                  0x102fu
#define CAM3AD_CL_DEVICE_EXTENSIONS               0x1030u
#define CAM3AD_CL_DEVICE_OPENCL_C_VERSION         0x103du
#define CAM3AD_CL_DEVICE_SVM_CAPABILITIES         0x1053u

#define CAM3AD_CL_DEVICE_SVM_COARSE_GRAIN_BUFFER  (1u << 0)
#define CAM3AD_CL_DEVICE_SVM_FINE_GRAIN_BUFFER    (1u << 1)

#define CAM3AD_CL_PROGRAM_NUM_DEVICES     0x1162u
#define CAM3AD_CL_PROGRAM_DEVICES         0x1163u
#define CAM3AD_CL_PROGRAM_SOURCE          0x1164u
#define CAM3AD_CL_PROGRAM_BINARY_SIZES    0x1165u
#define CAM3AD_CL_PROGRAM_BINARIES        0x1166u
#define CAM3AD_CL_PROGRAM_BUILD_STATUS    0x1181u
#define CAM3AD_CL_PROGRAM_BUILD_OPTIONS   0x1182u
#define CAM3AD_CL_PROGRAM_BUILD_LOG       0x1183u

#define CAM3AD_CL_MEM_USE_HOST_PTR        (1u << 3)
#define CAM3AD_CL_MEM_ALLOC_HOST_PTR      (1u << 4)
#define CAM3AD_CL_MEM_COPY_HOST_PTR       (1u << 5)

/* Registration & lookup entrypoints */
int   cam3ad_stock_opencl_register_shims(bionic_elf_ctx_t *ctx);
int   cam3ad_stock_tflite_register_shims(bionic_elf_ctx_t *ctx);
void *cam3ad_stock_opencl_lookup_sym(const char *sym_name);
size_t cam3ad_stock_opencl_symbol_count(void);
const char *cam3ad_stock_opencl_symbol_name(size_t index);
size_t cam3ad_stock_opencl_kernel_count(void);
const char *cam3ad_stock_opencl_kernel_name(size_t index);

/* TFLite GPU delegate stub + XNNPACK CPU redirect API (exported for host unit tests) */
typedef int (*cam3ad_tflite_allocate_tensors_fn)(void *interpreter);
typedef int (*cam3ad_tflite_modify_graph_fn)(void *interpreter, void *delegate);
typedef cam3ad_tflite_xnnpack_options_t (*cam3ad_tflite_xnn_default_fn)(void);
typedef void *(*cam3ad_tflite_xnn_create_fn)(const cam3ad_tflite_xnnpack_options_t *options);
typedef void  (*cam3ad_tflite_xnn_delete_fn)(void *delegate);
typedef void *(*cam3ad_tflite_get_in_tensor_fn)(const void *interpreter, int32_t idx);
typedef const void *(*cam3ad_tflite_get_out_tensor_fn)(const void *interpreter, int32_t idx);
typedef int   (*cam3ad_tflite_invoke_fn)(void *interpreter);
typedef void  (*cam3ad_tflite_interp_delete_fn)(void *interpreter);

cam3ad_tflite_gpu_options_v2_t cam3ad_tflite_gpu_delegate_options_v2_default(void);
void *cam3ad_tflite_gpu_delegate_v2_create(const cam3ad_tflite_gpu_options_v2_t *options);
void  cam3ad_tflite_gpu_delegate_v2_delete(void *delegate);
int   cam3ad_tflite_interpreter_modify_graph_with_delegate(void *interpreter, void *delegate);
void *cam3ad_tflite_interpreter_get_input_tensor(const void *interpreter, int32_t idx);
const void *cam3ad_tflite_interpreter_get_output_tensor(const void *interpreter, int32_t idx);
int   cam3ad_tflite_interpreter_invoke(void *interpreter);
void  cam3ad_tflite_interpreter_delete(void *interpreter);
void  cam3ad_tflite_set_defer_xnnpack(bool defer);
bool  cam3ad_tflite_get_defer_xnnpack(void);
uint32_t cam3ad_tflite_pending_xnnpack_count(void);
bool  cam3ad_tflite_xnnpack_uses_transient_indirection(void);
void  cam3ad_tflite_set_test_hooks(cam3ad_tflite_allocate_tensors_fn alloc_fn,
                                   cam3ad_tflite_modify_graph_fn real_modify_fn);
void  cam3ad_tflite_set_xnnpack_test_hooks(cam3ad_tflite_xnn_default_fn default_fn,
                                           cam3ad_tflite_xnn_create_fn create_fn,
                                           cam3ad_tflite_xnn_delete_fn delete_fn);
void  cam3ad_tflite_set_interp_test_hooks(cam3ad_tflite_get_in_tensor_fn get_in_fn,
                                          cam3ad_tflite_get_out_tensor_fn get_out_fn,
                                          cam3ad_tflite_invoke_fn invoke_fn,
                                          cam3ad_tflite_interp_delete_fn delete_fn);

/* Runtime dispatch telemetry (for diagnostics & unit tests) */
typedef struct {
	uint64_t svm_allocs;
	uint64_t svm_frees;
	uint64_t svm_live_bytes;
	uint64_t svm_peak_bytes;
	uint64_t buf_live_bytes;
	uint64_t buf_peak_bytes;
	uint64_t mem_limit_bytes;
	uint64_t mem_rejects_oom;
	uint64_t kernel_dispatches;
	uint64_t dispatches_cal_mean_down;
	uint64_t dispatches_cal_tile_var;
	uint64_t dispatches_cal_alt_mean_down;
	uint64_t dispatches_temporal_tile_fusion_rate;
	uint64_t dispatches_defective_pixel_correction;
	uint64_t dispatches_hdr_kernels;
	uint64_t tflite_xnnpack_redirects;
	uint64_t tflite_passthrough_calls;
	/* Wave 18: physical backing & LRU slab-cache fragmentation telemetry (strictly additive) */
	uint64_t svm_phys_live_bytes;
	uint64_t svm_phys_peak_bytes;
	uint64_t svm_cache_hits;
	uint64_t svm_cache_misses;
	uint64_t svm_cache_evictions;
	uint64_t svm_cache_peak_bytes;
	/* Wave 19: genuine Stock TfLiteXNNPackDelegate activation telemetry (strictly additive) */
	uint64_t tflite_xnnpack_delegates_active;
	uint64_t tflite_xnnpack_delegates_applied;
	uint64_t tflite_xnnpack_fallbacks;
} cam3ad_stock_opencl_stats_t;

void   cam3ad_stock_opencl_get_stats(cam3ad_stock_opencl_stats_t *out_stats);
void   cam3ad_stock_opencl_reset_stats(void);
void   cam3ad_stock_opencl_set_mem_limit(size_t max_bytes);
size_t cam3ad_stock_opencl_get_mem_limit(void);

/* Job-scoped bounded worker pool & SVM scratch-slab reuse (0 persistent threads / 0 live bytes after end) */
typedef void (*cam3ad_ocl_range_fn)(int begin, int end, int tid, void *ctx);

void     cam3ad_ocl_job_scope_begin(void);
void     cam3ad_ocl_job_scope_end(void);
void     cam3ad_ocl_parallel_for_tid(int count, int min_per_worker,
                                     cam3ad_ocl_range_fn fn, void *ctx);
int      cam3ad_ocl_get_max_workers(void);
uint32_t cam3ad_ocl_job_pool_active_workers(void);
uint64_t cam3ad_ocl_svm_cache_bytes(void);
uint64_t cam3ad_ocl_svm_cache_purge(void);

/* Direct C-callable entrypoints for all 32 OpenCL kernels (5 Low-Light MFNR + 27 RawHDR/Deghost) */
void cam3ad_ocl_kernel_cal_mean_down(
    const uint16_t *input, int w, int h,
    float black_level, float white_level,
    uint16_t *mean_output, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_cal_tile_var(
    const uint16_t *ref_mean, float k, float sigma,
    float black_level, float white_level,
    int width, int height, int num_tx, int num_ty, int half_tile_size,
    float *var_tile, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_cal_alt_mean_down(
    const uint16_t *input, const int16_t *align_result,
    int w, int h, int num_tx, int num_ty, int sequence,
    float bl, float wl, uint16_t *alt_mean_output,
    size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_temporal_tile_fusion_rate(
    const uint16_t *ref_mean_down, const uint16_t *alt_mean_down,
    const float *var_values, int sequence, int half_tile_size,
    int w, int h, int num_tx, int num_ty, float bl, float wl,
    float *fusion_rate, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_defective_pixel_correction(
    const uint16_t *input, const uint16_t *mean_down,
    int w, int h, float black_level, float white_level,
    float k, float sigma, int cfa, uint16_t *output,
    size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_bilateral_filter(
    const uint16_t *src_buffer, int width, int height,
    float sigma_range, float sigma_domain, int filter_radius,
    float begin_v, float end_v, const float *domain_weight,
    uint16_t *dst_buffer, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_cal_ghost_mask(
    const uint16_t *under_max_gray, const uint16_t *normal_max_gray,
    const uint8_t *weight, const uint16_t *normal,
    float bl, float wl, int width, int height, float hdr_gain,
    uint8_t *mask_ghost, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_cal_init_surround_merge_weight(
    const uint16_t *under_max_gray, const uint16_t *normal_max_gray,
    int width, int height, float hdr_gain,
    uint8_t *weight, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_cal_max_gray(
    const uint16_t *in, const float *wb,
    int half_width, int half_height, float black_level, float factor,
    uint16_t *in_max_gray, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_cal_mismatch_mask(
    const uint16_t *under_wb_aligned, const uint16_t *normal, const float *wb,
    float black_level, float white_level, int width, int height,
    float hdr_gain, uint8_t *mask_mismatch, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_demosaic_g_LED(
    const uint16_t *input, int width, int height, int cfa, float hdr_gain,
    uint16_t *output, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_demosaic_rb_s0(
    const uint16_t *input, const uint16_t *g_in,
    int width, int height, int cfa, float hdr_gain,
    uint16_t *output_r, uint16_t *output_b, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_demosaic_rb_s1(
    const uint16_t *input, const uint16_t *g_in,
    int width, int height, int cfa, float hdr_gain,
    uint16_t *output_r, uint16_t *output_b, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_gauss_blur_5_landscape(
    const uint16_t *input, int width, int height, int vec12_width,
    uint16_t *output, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_gauss_blur_5_portrait(
    const uint16_t *input, int width, int height, int vec16_width,
    uint16_t *output, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_gauss_down_5(
    const uint16_t *src, int src_width, int src_height,
    float *dst, int dst_width, int dst_height);

void cam3ad_ocl_kernel_gauss_down_5_f32(
    const float *src, int src_width, int src_height,
    float *dst, int dst_width, int dst_height);

void cam3ad_ocl_kernel_gen_merge_inputs(
    float *in, const uint8_t *mask, int width, int height,
    float gain0, float gain1, float gain2, float gain_i,
    uint16_t *out, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_ghost_fix(
    const uint8_t *input, int width, int height, int size, int threshold,
    uint8_t *output, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_h_transform(
    const uint16_t *g, const uint16_t *r, const uint16_t *b,
    const float *H, int width, int height, float h_down_ratio, int cfa,
    uint16_t *output, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_hdr_merge(
    const uint16_t *normal, const uint16_t *under_aligned, const uint8_t *weight0,
    const float *wb, float hdr_gain, int width, int height,
    float out_bl, float out_wl, float *output, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_knn_match_single(
    const uint8_t *query, const uint8_t *train,
    int32_t *best_train_idx, float *best_distance,
    int query_rows, int train_rows, size_t global_x);

void cam3ad_ocl_kernel_low_deghost_merge(
    uint16_t *ref_low, const uint16_t *alt_low, const uint16_t *normal,
    const uint8_t *ghost_mask, const float *H, const float *wb,
    float hdr_gain, float black_level, float white_level,
    int width, int height, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_mean_blur_5_landscape(
    const uint8_t *input, int width, int height, int vec12_width,
    uint8_t *output, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_mean_blur_5_portrait(
    const uint8_t *input, int width, int height, int vec16_width,
    uint8_t *output, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_merge_laplace(
    const float *merged_pre, const float *pyr_pre, const float *pyr_cur,
    int pre_width, int pre_height, int cur_width, int cur_height,
    float weight_centralize, float *merged_out, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_merge_laplace_u16(
    const float *merged_pre, const float *pyr_pre, const uint16_t *pyr_cur,
    int pre_width, int pre_height, int cur_width, int cur_height,
    float weight_centralize, float *merged_out, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_raw_to_wb(
    const uint16_t *input, float black_level, float white_level,
    int width, int height, float factor, const float *wb,
    uint16_t *output, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_tm_ratio(
    const float *tm_in, const float *tm_out, int tm_w, int tm_h,
    float gain0, float isp_gain, float max_gain, float min_value,
    uint16_t *ratio, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_tone_map_raw_preprocess(
    const float *input, const float *ls_map, const float *wb,
    int cfa, int width, int height, int ls_w, int ls_h,
    float bl, float wl, float *output, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_tone_map_raw_preprocess_u16(
    const uint16_t *input, const float *ls_map, const float *wb,
    int cfa, int width, int height, int ls_w, int ls_h,
    float bl, float wl, float *output, size_t global_x, size_t global_y);

void cam3ad_ocl_kernel_tri_interpolated(
    float *high_res_in, const float *line, float gain_in,
    int grid_w, int grid_h, int grid_z,
    int high_res_w, int high_res_h,
    float r_sigma, float s_sigma, float upsample_factor,
    float *high_res_out, size_t global_x, size_t global_y);

#ifdef __cplusplus
}
#endif

#endif /* CAM3AD_STOCK_OPENCL_SHIM_H */
