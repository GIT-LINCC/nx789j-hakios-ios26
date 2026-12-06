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

extern void nx789j_vt_register_decoders(void);
extern void nx789j_vt_register_encoders(void);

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
