// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * System-wide native VideoToolbox plugin entry points for SM8750 Iris VPU v3.5
 * (/redwood/lib/libredwood-vt.dylib).
 *
 * iOS 26 (23G90) VideoToolbox automatically probes and dlopen()s:
 *   - /System/Library/VideoDecoders/H8.videodecoder   -> dlsym("H8Register")()
 *   - /System/Library/VideoEncoders/HEVCH9.videoencoder -> dlsym("HEVCH9EncoderRegister")()
 * neither of which exists in the 23G90 dyld_shared_cache.
 *
 * By staging both paths as symlinks to /redwood/lib/libredwood-vt.dylib via init.c
 * union bindfs mounts, EVERY process on the system (videocodecd, mediaplaybackd,
 * com.apple.WebKit.GPU, deferredmediad, cameracaptured, Photos, VideoConversionService,
 * and third-party App Store apps like Bilibili/YouTube) discovers SM8750 Iris HW decode
 * & encode natively with zero DYLD_INSERT_LIBRARIES and zero PrivateFramework deps.
 *
 * IMPORTANT: Do NOT add a __attribute__((constructor)) calling VTRegister*; VideoToolbox
 * invokes H8Register()/HEVCH9EncoderRegister() after finishing its registry dispatch_once.
 */

/*
 * Wave 17 audit: strictly 2 exported symbols (H8Register, HEVCH9EncoderRegister),
 * both thread-safe and idempotent via pthread_once() inside iris_vt_{decoder,encoder}.c,
 * zero __attribute__((constructor)), zero private-framework linkage, and lazy /dev/redwood-iris
 * power-up (dma_live=0, rpmh_active=0 until first active OPEN_SESSION).
 */
extern void nx789j_vt_register_decoders(void);
extern void nx789j_vt_register_encoders(void);

__attribute__((visibility("default")))
void H8Register(void);
__attribute__((visibility("default")))
void HEVCH9EncoderRegister(void);

__attribute__((visibility("default")))
void
H8Register(void)
{
	nx789j_vt_register_decoders();
}

__attribute__((visibility("default")))
void
HEVCH9EncoderRegister(void)
{
	nx789j_vt_register_encoders();
}
