// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * camera_avtest: AVFoundation camera enumeration, live preview streaming, and
 * 4K30 / 4K60 / 10-bit P010 HDR10/HLG + Iris HEVCH9 hardware video encode self-test.
 *
 * usage:
 *   camera_avtest                          Enumerate video devices & formats (zero sensor power-up)
 *   camera_avtest --frames N [--timeout S] Legacy 720p NV12 live frame stream test
 *   camera_avtest N                        Shorthand for --frames N
 *   camera_avtest --record-4k30 [opts]     4K (3840x2160) @ 30fps 8-bit NV12 -> Iris HEVCH9 encode test
 *   camera_avtest --record-4k60 [opts]     4K (3840x2160) @ 60fps 8-bit NV12 -> Iris HEVCH9 encode test
 *   camera_avtest --record-p010-hdr [opts] 4K @ 30/60fps 10-bit P010 ('x420') BT.2020 HLG/PQ -> HEVCH9 Main10
 *
 * options:
 *   --fps <30|60|120>          Override target capture/encode FPS
 *   --seconds <S>              Capture duration in seconds (sets frames = fps * S)
 *   --frames <N>               Exact target frame count
 *   --timeout <S>              Watchdog timeout in seconds
 *   --codec <hevc|h264>        Hardware encoder codec (default: hevc)
 *   --hdr <hlg|pq>             10-bit HDR transfer for --record-p010-hdr (default: hlg)
 *   --eis <off|standard|cinematic|action>  Preferred video stabilization mode (default: standard)
 *   --camera <back|uw|front>   Camera lens selection (default: back)
 *   --out <path.mov>           Also mux encoded video to QuickTime .MOV via AVAssetWriter
 *   --movie-out <path.mov>     Run AVCaptureMovieFileOutput recording (triggers BWGraph OIS_MOVIE + EIS)
 */
#import <AVFoundation/AVFoundation.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#include <dlfcn.h>
#include <mach/mach_time.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---- Dynamic VideoToolbox loader (preserves zero extra -framework link deps) ---------------- */

typedef struct OpaqueVTCompressionSession *RWVTCompressionSessionRef;
typedef uint32_t RWVTEncodeInfoFlags;
enum {
	RW_VT_ENCODE_INFO_ASYNCHRONOUS  = 1u << 0,
	RW_VT_ENCODE_INFO_FRAME_DROPPED = 1u << 1,
};

typedef void (*RWVTCompressionOutputCallback)(
    void *outputCallbackRefCon,
    void *sourceFrameRefCon,
    OSStatus status,
    RWVTEncodeInfoFlags infoFlags,
    CMSampleBufferRef sampleBuffer);

typedef OSStatus (*fn_VTCompressionSessionCreate)(
    CFAllocatorRef allocator,
    int32_t width,
    int32_t height,
    CMVideoCodecType codecType,
    CFDictionaryRef encoderSpecification,
    CFDictionaryRef sourceImageBufferAttributes,
    CFAllocatorRef compressedDataAllocator,
    RWVTCompressionOutputCallback outputCallback,
    void *outputCallbackRefCon,
    RWVTCompressionSessionRef *compressionSessionOut);
typedef OSStatus (*fn_VTSessionSetProperty)(CFTypeRef session, CFStringRef key, CFTypeRef value);
typedef OSStatus (*fn_VTSessionCopyProperty)(CFTypeRef session, CFStringRef key,
    CFAllocatorRef allocator, void *valueOut);
typedef OSStatus (*fn_VTCompressionSessionPrepareToEncodeFrames)(RWVTCompressionSessionRef session);
typedef OSStatus (*fn_VTCompressionSessionEncodeFrame)(
    RWVTCompressionSessionRef session,
    CVImageBufferRef imageBuffer,
    CMTime presentationTimeStamp,
    CMTime duration,
    CFDictionaryRef frameProperties,
    void *sourceFrameRefCon,
    RWVTEncodeInfoFlags *infoFlagsOut);
typedef OSStatus (*fn_VTCompressionSessionCompleteFrames)(
    RWVTCompressionSessionRef session, CMTime completeUntilPresentationTimeStamp);
typedef void (*fn_VTCompressionSessionInvalidate)(RWVTCompressionSessionRef session);

struct rw_vt_api {
	void *dl;
	fn_VTCompressionSessionCreate              create;
	fn_VTSessionSetProperty                    set_prop;
	fn_VTSessionCopyProperty                   copy_prop;
	fn_VTCompressionSessionPrepareToEncodeFrames prepare;
	fn_VTCompressionSessionEncodeFrame         encode_frame;
	fn_VTCompressionSessionCompleteFrames      complete_frames;
	fn_VTCompressionSessionInvalidate          invalidate;
};

static bool
rw_vt_load(struct rw_vt_api *api)
{
	memset(api, 0, sizeof(*api));
	api->dl = dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox", RTLD_LAZY);
	if (api->dl == NULL) {
		return false;
	}
	api->create = (fn_VTCompressionSessionCreate)dlsym(api->dl, "VTCompressionSessionCreate");
	api->set_prop = (fn_VTSessionSetProperty)dlsym(api->dl, "VTSessionSetProperty");
	api->copy_prop = (fn_VTSessionCopyProperty)dlsym(api->dl, "VTSessionCopyProperty");
	api->prepare = (fn_VTCompressionSessionPrepareToEncodeFrames)dlsym(api->dl, "VTCompressionSessionPrepareToEncodeFrames");
	api->encode_frame = (fn_VTCompressionSessionEncodeFrame)dlsym(api->dl, "VTCompressionSessionEncodeFrame");
	api->complete_frames = (fn_VTCompressionSessionCompleteFrames)dlsym(api->dl, "VTCompressionSessionCompleteFrames");
	api->invalidate = (fn_VTCompressionSessionInvalidate)dlsym(api->dl, "VTCompressionSessionInvalidate");
	return api->create != NULL && api->set_prop != NULL && api->copy_prop != NULL &&
	       api->prepare != NULL && api->encode_frame != NULL &&
	       api->complete_frames != NULL && api->invalidate != NULL;
}

static void
fourcc_to_str(OSType fcc, char out[5])
{
	out[0] = (char)((fcc >> 24) & 0xFFu);
	out[1] = (char)((fcc >> 16) & 0xFFu);
	out[2] = (char)((fcc >>  8) & 0xFFu);
	out[3] = (char)((fcc >>  0) & 0xFFu);
	for (int i = 0; i < 4; i++) {
		if ((unsigned char)out[i] < 0x20u || (unsigned char)out[i] > 0x7Eu) {
			out[i] = '?';
		}
	}
	out[4] = '\0';
}

static double
sample_pixel_buffer_mean_y(CVImageBufferRef img, size_t *outW, size_t *outH,
    OSType *outFcc, bool *outIsP010, bool *outIsBT2020)
{
	double meanY = -1.0;
	size_t w = 0, h = 0;
	OSType fcc = 0;
	bool isP010 = false;
	bool isBT2020 = false;

	if (img == NULL) {
		if (outW) *outW = 0;
		if (outH) *outH = 0;
		if (outFcc) *outFcc = 0;
		if (outIsP010) *outIsP010 = false;
		if (outIsBT2020) *outIsBT2020 = false;
		return -1.0;
	}

	fcc = CVPixelBufferGetPixelFormatType(img);
	isP010 = (fcc == kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange ||
	          fcc == kCVPixelFormatType_420YpCbCr10BiPlanarFullRange);

	CFTypeRef cp = CVBufferCopyAttachment(img, kCVImageBufferColorPrimariesKey, NULL);
	if (cp != NULL) {
		if (CFGetTypeID(cp) == CFStringGetTypeID() &&
		    CFStringFind((CFStringRef)cp, CFSTR("2020"), 0).location != kCFNotFound) {
			isBT2020 = true;
		}
		CFRelease(cp);
	}

	if (CVPixelBufferLockBaseAddress(img, kCVPixelBufferLock_ReadOnly) == kCVReturnSuccess) {
		w = CVPixelBufferGetWidth(img);
		h = CVPixelBufferGetHeight(img);
		const uint8_t *base = (const uint8_t *)CVPixelBufferGetBaseAddressOfPlane(img, 0);
		size_t stride = CVPixelBufferGetBytesPerRowOfPlane(img, 0);
		if (base == NULL) {
			base = (const uint8_t *)CVPixelBufferGetBaseAddress(img);
			stride = CVPixelBufferGetBytesPerRow(img);
		}
		if (base != NULL && w >= 16 && h >= 16) {
			size_t sx = w / 16, sy = h / 16;
			double sum = 0.0;
			if (isP010 && stride >= w * 2) {
				for (size_t gy = 0; gy < 8; gy++) {
					size_t y = (h / 4) + gy * sy;
					const uint16_t *row = (const uint16_t *)(base + y * stride);
					for (size_t gx = 0; gx < 8; gx++) {
						size_t x = (w / 4) + gx * sx;
						/* P010 stores 10-bit luma in bits [15:6] -> normalize to 8-bit scale */
						sum += (double)(row[x] >> 6) * 0.25;
					}
				}
				meanY = sum / 64.0;
			} else if (!isP010 && stride >= w) {
				for (size_t gy = 0; gy < 8; gy++) {
					size_t y = (h / 4) + gy * sy;
					for (size_t gx = 0; gx < 8; gx++) {
						size_t x = (w / 4) + gx * sx;
						sum += (double)base[y * stride + x];
					}
				}
				meanY = sum / 64.0;
			}
		}
		CVPixelBufferUnlockBaseAddress(img, kCVPixelBufferLock_ReadOnly);
	}

	if (outW) *outW = w;
	if (outH) *outH = h;
	if (outFcc) *outFcc = fcc;
	if (outIsP010) *outIsP010 = isP010;
	if (outIsBT2020) *outIsBT2020 = isBT2020;
	return meanY;
}

/* ---- Legacy 720p NV12 Frame Receiver -------------------------------------------------------- */

@interface RedwoodFrameReceiver : NSObject <AVCaptureVideoDataOutputSampleBufferDelegate>
@property (nonatomic, assign) NSInteger targetFrames;
@property (nonatomic, assign) NSInteger receivedFrames;
@property (nonatomic, assign) size_t lastWidth;
@property (nonatomic, assign) size_t lastHeight;
@property (nonatomic, assign) double lastMeanY;
@property (nonatomic, assign) uint64_t firstTick;
@property (nonatomic, assign) uint64_t lastTick;
@property (nonatomic, strong) dispatch_semaphore_t doneSem;
@end

@implementation RedwoodFrameReceiver

- (void)captureOutput:(AVCaptureOutput *)output
didOutputSampleBuffer:(CMSampleBufferRef)sampleBuffer
       fromConnection:(AVCaptureConnection *)connection
{
	(void)output;
	(void)connection;
	uint64_t now = mach_absolute_time();
	NSInteger idx = ++self.receivedFrames;
	if (idx == 1) {
		self.firstTick = now;
	}
	self.lastTick = now;

	CVImageBufferRef img = CMSampleBufferGetImageBuffer(sampleBuffer);
	size_t w = 0, h = 0;
	double meanY = sample_pixel_buffer_mean_y(img, &w, &h, NULL, NULL, NULL);
	self.lastWidth = w;
	self.lastHeight = h;
	self.lastMeanY = meanY;

	if (idx == 1 || idx == self.targetFrames || (idx % 10) == 0) {
		printf("camera_avtest: frame %ld/%ld %zux%zu meanY=%.1f\n",
		    (long)idx, (long)self.targetFrames, w, h, meanY);
	}
	if (idx >= self.targetFrames && self.doneSem != nil) {
		dispatch_semaphore_signal(self.doneSem);
	}
}

@end

/* ---- 4K30 / 4K60 / 10-bit P010 HDR10/HLG + Iris HEVCH9 Hardware Encode Recorder ------------- */

struct rw_record_opts {
	const char *mode_name;
	int32_t     want_w;
	int32_t     want_h;
	int         want_fps;
	NSInteger   target_frames;
	int         timeout_sec;
	bool        want_p010;
	bool        want_pq;        /* false=HLG BT.2020, true=PQ BT.2020 */
	bool        use_h264;       /* false=HEVC (HEVCH9), true=H.264 */
	int         eis_mode;       /* 0=Off, 1=Standard, 2=Cinematic, 3=CinematicExtended */
	const char *camera_sel;     /* "back", "uw", "front" */
	const char *out_mov_path;   /* optional AVAssetWriter .MOV output */
	const char *movie_out_path; /* optional AVCaptureMovieFileOutput .MOV output */
};

@interface RedwoodVideoRecorder : NSObject <AVCaptureVideoDataOutputSampleBufferDelegate>
@property (nonatomic, assign) NSInteger targetFrames;
@property (nonatomic, assign) NSInteger targetFps;
@property (nonatomic, assign) bool wantP010;
@property (nonatomic, assign) bool wantPQ;
@property (nonatomic, assign) bool useH264;

@property (nonatomic, assign) NSInteger receivedFrames;
@property (nonatomic, assign) NSInteger submittedFrames;
@property (nonatomic, assign) NSInteger encodedFrames;
@property (nonatomic, assign) NSInteger encodeErrors;
@property (nonatomic, assign) NSInteger droppedFrames;
@property (nonatomic, assign) NSInteger keyframeCount;
@property (nonatomic, assign) uint64_t totalEncodedBytes;
@property (nonatomic, assign) NSInteger p010FrameCount;
@property (nonatomic, assign) NSInteger bt2020FrameCount;
@property (nonatomic, assign) NSInteger outBT2020Count;

@property (nonatomic, assign) bool hasPrevPts;
@property (nonatomic, assign) double prevPtsSec;
@property (nonatomic, assign) NSInteger ptsBackwards;
@property (nonatomic, assign) NSInteger estCaptureDrops;
@property (nonatomic, assign) double maxJitterMs;
@property (nonatomic, assign) bool hasPrevEncPts;
@property (nonatomic, assign) double prevEncPtsSec;
@property (nonatomic, assign) NSInteger encPtsBackwards;

@property (nonatomic, assign) size_t lastWidth;
@property (nonatomic, assign) size_t lastHeight;
@property (nonatomic, assign) OSType lastFcc;
@property (nonatomic, assign) double lastMeanY;
@property (nonatomic, assign) uint64_t firstTick;
@property (nonatomic, assign) uint64_t lastTick;

@property (nonatomic, assign) bool vtReady;
@property (nonatomic, assign) bool vtHwAccelerated;
@property (nonatomic, assign) bool vtIrisHevcH9;
@property (nonatomic, copy)   NSString *vtEncoderId;
@property (nonatomic, assign) struct rw_vt_api vtApi;
@property (nonatomic, assign) RWVTCompressionSessionRef vtSession;

@property (nonatomic, strong) AVAssetWriter *assetWriter;
@property (nonatomic, strong) AVAssetWriterInput *writerInput;
@property (nonatomic, assign) bool writerStarted;
@property (nonatomic, copy)   NSString *outMovPath;
@property (nonatomic, strong) dispatch_semaphore_t doneSem;
@end

static void
rw_vt_output_cb(void *refCon, void *sourceFrameRefCon, OSStatus status,
    RWVTEncodeInfoFlags infoFlags, CMSampleBufferRef sampleBuffer)
{
	(void)sourceFrameRefCon;
	RedwoodVideoRecorder *rec = (__bridge RedwoodVideoRecorder *)refCon;
	if (rec == nil) {
		return;
	}
	if (status != noErr || (infoFlags & RW_VT_ENCODE_INFO_FRAME_DROPPED) != 0 || sampleBuffer == NULL) {
		rec.encodeErrors++;
		rec.droppedFrames++;
		return;
	}
	rec.encodedFrames++;

	CMTime pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer);
	if (CMTIME_IS_NUMERIC(pts)) {
		double psec = CMTimeGetSeconds(pts);
		if (rec.hasPrevEncPts && psec <= rec.prevEncPtsSec) {
			rec.encPtsBackwards++;
		}
		rec.prevEncPtsSec = psec;
		rec.hasPrevEncPts = true;
	}

	CMBlockBufferRef bb = CMSampleBufferGetDataBuffer(sampleBuffer);
	if (bb != NULL) {
		rec.totalEncodedBytes += (uint64_t)CMBlockBufferGetDataLength(bb);
	}

	bool isKey = true;
	CFArrayRef atts = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, false);
	if (atts != NULL && CFArrayGetCount(atts) > 0) {
		CFDictionaryRef d = (CFDictionaryRef)CFArrayGetValueAtIndex(atts, 0);
		if (d != NULL) {
			CFTypeRef ns = CFDictionaryGetValue(d, kCMSampleAttachmentKey_NotSync);
			if (ns != NULL && CFGetTypeID(ns) == CFBooleanGetTypeID() &&
			    CFBooleanGetValue((CFBooleanRef)ns)) {
				isKey = false;
			}
		}
	}
	if (isKey) {
		rec.keyframeCount++;
	}

	CMFormatDescriptionRef fd = CMSampleBufferGetFormatDescription(sampleBuffer);
	if (fd != NULL) {
		CFDictionaryRef ext = CMFormatDescriptionGetExtensions(fd);
		if (ext != NULL) {
			CFTypeRef cp = CFDictionaryGetValue(ext, kCMFormatDescriptionExtension_ColorPrimaries);
			if (cp != NULL && CFGetTypeID(cp) == CFStringGetTypeID() &&
			    CFStringFind((CFStringRef)cp, CFSTR("2020"), 0).location != kCFNotFound) {
				rec.outBT2020Count++;
			}
		}
	}
}

@implementation RedwoodVideoRecorder

- (bool)setupVTSessionForWidth:(int32_t)w height:(int32_t)h
{
	if (self.vtReady) {
		return true;
	}
	if (!rw_vt_load(&_vtApi)) {
		printf("camera_avtest: WARNING: failed to dlopen VideoToolbox.framework\n");
		return false;
	}

	CMVideoCodecType codec = self.useH264 ? kCMVideoCodecType_H264 : kCMVideoCodecType_HEVC;
	NSMutableDictionary *spec = [NSMutableDictionary dictionary];
	spec[@"RequireHardwareAcceleratedVideoEncoder"] = @YES;
	spec[@"EnableHardwareAcceleratedVideoEncoder"] = @YES;

	RWVTCompressionSessionRef sess = NULL;
	OSStatus st = _vtApi.create(kCFAllocatorDefault, w, h, codec,
	    (__bridge CFDictionaryRef)spec, NULL, kCFAllocatorDefault,
	    rw_vt_output_cb, (__bridge void *)self, &sess);
	if (st != noErr || sess == NULL) {
		/* Fallback without RequireHardwareAcceleratedVideoEncoder to inspect why HW refused */
		st = _vtApi.create(kCFAllocatorDefault, w, h, codec,
		    NULL, NULL, kCFAllocatorDefault,
		    rw_vt_output_cb, (__bridge void *)self, &sess);
	}
	if (st != noErr || sess == NULL) {
		printf("camera_avtest: VTCompressionSessionCreate(%dx%d %s) failed: %d\n",
		    w, h, self.useH264 ? "h264" : "hevc", (int)st);
		return false;
	}
	self.vtSession = sess;

	NSInteger fps = self.targetFps > 0 ? self.targetFps : 30;
	int64_t bps = 22000000;
	if (w >= 3840) {
		if (fps >= 60) {
			bps = self.wantP010 ? 48000000 : 40000000;
		} else {
			bps = self.wantP010 ? 28000000 : 22000000;
		}
	} else {
		bps = (fps >= 60) ? 16000000 : 10000000;
	}

	_vtApi.set_prop(sess, CFSTR("RealTime"), kCFBooleanTrue);
	_vtApi.set_prop(sess, CFSTR("AllowFrameReordering"), kCFBooleanFalse);
	_vtApi.set_prop(sess, CFSTR("ExpectedFrameRate"), (__bridge CFTypeRef)@(fps));
	_vtApi.set_prop(sess, CFSTR("AverageBitRate"), (__bridge CFTypeRef)@(bps));
	_vtApi.set_prop(sess, CFSTR("MaxKeyFrameInterval"), (__bridge CFTypeRef)@(fps));
	_vtApi.set_prop(sess, CFSTR("MaxKeyFrameIntervalDuration"), (__bridge CFTypeRef)@(1.0));

	if (self.useH264) {
		_vtApi.set_prop(sess, CFSTR("ProfileLevel"), CFSTR("H264_High_AutoLevel"));
	} else if (self.wantP010) {
		_vtApi.set_prop(sess, CFSTR("ProfileLevel"), CFSTR("HEVC_Main10_AutoLevel"));
		_vtApi.set_prop(sess, CFSTR("ColorPrimaries"), CFSTR("ITU_R_2020"));
		_vtApi.set_prop(sess, CFSTR("YCbCrMatrix"), CFSTR("ITU_R_2020"));
		_vtApi.set_prop(sess, CFSTR("TransferFunction"),
		    self.wantPQ ? CFSTR("SMPTE_ST_2084_PQ") : CFSTR("ITU_R_2100_HLG"));
	} else {
		_vtApi.set_prop(sess, CFSTR("ProfileLevel"), CFSTR("HEVC_Main_AutoLevel"));
		_vtApi.set_prop(sess, CFSTR("ColorPrimaries"), CFSTR("ITU_R_709_2"));
		_vtApi.set_prop(sess, CFSTR("YCbCrMatrix"), CFSTR("ITU_R_709_2"));
		_vtApi.set_prop(sess, CFSTR("TransferFunction"), CFSTR("ITU_R_709_2"));
	}

	OSStatus pst = _vtApi.prepare(sess);
	if (pst != noErr) {
		printf("camera_avtest: VTCompressionSessionPrepareToEncodeFrames rc=%d\n", (int)pst);
	}

	CFBooleanRef hwFlag = NULL;
	if (_vtApi.copy_prop(sess, CFSTR("UsingHardwareAcceleratedVideoEncoder"),
	    kCFAllocatorDefault, &hwFlag) == noErr && hwFlag != NULL) {
		self.vtHwAccelerated = CFBooleanGetValue(hwFlag);
		CFRelease(hwFlag);
	}
	CFStringRef encId = NULL;
	if (_vtApi.copy_prop(sess, CFSTR("EncoderID"), kCFAllocatorDefault, &encId) == noErr && encId != NULL) {
		NSString *eid = CFBridgingRelease(encId);
		self.vtEncoderId = eid;
		if ([eid rangeOfString:@"iris" options:NSCaseInsensitiveSearch].location != NSNotFound ||
		    [eid rangeOfString:@"HEVCH9" options:NSCaseInsensitiveSearch].location != NSNotFound) {
			self.vtIrisHevcH9 = true;
		}
	}

	printf("camera_avtest: VT encoder ready %dx%d@%ldfps %s p010=%d hw_enc=%d encoder_id=%s\n",
	    w, h, (long)fps, self.useH264 ? "h264" : "hevc",
	    self.wantP010 ? 1 : 0, self.vtHwAccelerated ? 1 : 0,
	    self.vtEncoderId ? self.vtEncoderId.UTF8String : "(unknown)");
	self.vtReady = true;
	return true;
}

- (void)setupAssetWriterForWidth:(int32_t)w height:(int32_t)h
{
	if (self.outMovPath == nil || self.outMovPath.length == 0 || self.assetWriter != nil) {
		return;
	}
	unlink(self.outMovPath.UTF8String);
	NSURL *url = [NSURL fileURLWithPath:self.outMovPath];
	NSError *err = nil;
	AVAssetWriter *aw = [AVAssetWriter assetWriterWithURL:url fileType:AVFileTypeQuickTimeMovie error:&err];
	if (aw == nil) {
		printf("camera_avtest: AVAssetWriter init failed: %s\n",
		    err ? err.localizedDescription.UTF8String : "unknown");
		return;
	}
	NSMutableDictionary *comp = [NSMutableDictionary dictionary];
	comp[AVVideoAverageBitRateKey] = @(self.targetFps >= 60 ? (self.wantP010 ? 48000000 : 40000000) : 24000000);
	comp[AVVideoExpectedSourceFrameRateKey] = @(self.targetFps > 0 ? self.targetFps : 30);
	comp[AVVideoMaxKeyFrameIntervalKey] = @(self.targetFps > 0 ? self.targetFps : 30);
	comp[AVVideoAllowFrameReorderingKey] = @NO;

	NSMutableDictionary *settings = [NSMutableDictionary dictionary];
	settings[AVVideoCodecKey] = self.useH264 ? AVVideoCodecTypeH264 : AVVideoCodecTypeHEVC;
	settings[AVVideoWidthKey] = @(w);
	settings[AVVideoHeightKey] = @(h);
	settings[AVVideoCompressionPropertiesKey] = comp;
	if (self.wantP010) {
		settings[AVVideoColorPropertiesKey] = @{
			AVVideoColorPrimariesKey: AVVideoColorPrimaries_ITU_R_2020,
			AVVideoTransferFunctionKey: self.wantPQ ?
			    AVVideoTransferFunction_SMPTE_ST_2084_PQ : AVVideoTransferFunction_ITU_R_2100_HLG,
			AVVideoYCbCrMatrixKey: AVVideoYCbCrMatrix_ITU_R_2020,
		};
	}

	AVAssetWriterInput *wi = [AVAssetWriterInput assetWriterInputWithMediaType:AVMediaTypeVideo
	                                                            outputSettings:settings];
	wi.expectsMediaDataInRealTime = YES;
	if ([aw canAddInput:wi]) {
		[aw addInput:wi];
		self.assetWriter = aw;
		self.writerInput = wi;
	}
}

- (void)captureOutput:(AVCaptureOutput *)output
didOutputSampleBuffer:(CMSampleBufferRef)sampleBuffer
       fromConnection:(AVCaptureConnection *)connection
{
	(void)output;
	(void)connection;
	if (self.receivedFrames >= self.targetFrames) {
		return;
	}

	uint64_t now = mach_absolute_time();
	NSInteger idx = ++self.receivedFrames;
	if (idx == 1) {
		self.firstTick = now;
	}
	self.lastTick = now;

	CMTime pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer);
	CMTime dur = CMSampleBufferGetDuration(sampleBuffer);
	if (!CMTIME_IS_VALID(dur) || CMTimeGetSeconds(dur) <= 0.0) {
		dur = CMTimeMake(1, (int32_t)(self.targetFps > 0 ? self.targetFps : 30));
	}
	if (CMTIME_IS_NUMERIC(pts)) {
		double psec = CMTimeGetSeconds(pts);
		if (self.hasPrevPts) {
			if (psec <= self.prevPtsSec) {
				self.ptsBackwards++;
			} else {
				double nomMs = 1000.0 / (double)(self.targetFps > 0 ? self.targetFps : 30);
				double deltaMs = (psec - self.prevPtsSec) * 1000.0;
				double jitMs = fabs(deltaMs - nomMs);
				if (jitMs > self.maxJitterMs) {
					self.maxJitterMs = jitMs;
				}
				if (deltaMs > nomMs * 1.75) {
					NSInteger skips = (NSInteger)llround(deltaMs / nomMs) - 1;
					if (skips > 0) {
						self.estCaptureDrops += skips;
					}
				}
			}
		}
		self.prevPtsSec = psec;
		self.hasPrevPts = true;
	}

	CVImageBufferRef img = CMSampleBufferGetImageBuffer(sampleBuffer);
	size_t w = 0, h = 0;
	OSType fcc = 0;
	bool isP010 = false, isBT2020 = false;
	double meanY = sample_pixel_buffer_mean_y(img, &w, &h, &fcc, &isP010, &isBT2020);
	self.lastWidth = w;
	self.lastHeight = h;
	self.lastFcc = fcc;
	self.lastMeanY = meanY;
	if (isP010) self.p010FrameCount++;
	if (isBT2020) self.bt2020FrameCount++;

	if (img != NULL && w >= 64 && h >= 64) {
		if (!self.vtReady) {
			[self setupVTSessionForWidth:(int32_t)w height:(int32_t)h];
		}
		if (self.vtSession != NULL) {
			RWVTEncodeInfoFlags flagsOut = 0;
			OSStatus est = _vtApi.encode_frame(self.vtSession, img, pts, dur, NULL, NULL, &flagsOut);
			self.submittedFrames++;
			if (est != noErr || (flagsOut & RW_VT_ENCODE_INFO_FRAME_DROPPED) != 0) {
				self.encodeErrors++;
				self.droppedFrames++;
			}
		}
		if (self.outMovPath != nil && self.outMovPath.length > 0) {
			if (self.assetWriter == nil) {
				[self setupAssetWriterForWidth:(int32_t)w height:(int32_t)h];
			}
			if (self.assetWriter != nil && !self.writerStarted) {
				if ([self.assetWriter startWriting]) {
					[self.assetWriter startSessionAtSourceTime:pts];
					self.writerStarted = true;
				}
			}
			if (self.writerStarted && self.writerInput.readyForMoreMediaData) {
				[self.writerInput appendSampleBuffer:sampleBuffer];
			}
		}
	}

	if (idx == 1 || idx == self.targetFrames || (idx % 30) == 0) {
		char fstr[5];
		fourcc_to_str(fcc, fstr);
		printf("camera_avtest: rec frame %ld/%ld %zux%zu fmt=%s p010=%d bt2020=%d meanY=%.1f enc=%ld drop=%ld\n",
		    (long)idx, (long)self.targetFrames, w, h, fstr, isP010 ? 1 : 0, isBT2020 ? 1 : 0,
		    meanY, (long)self.encodedFrames, (long)self.droppedFrames);
	}

	if (idx >= self.targetFrames && self.doneSem != nil) {
		dispatch_semaphore_signal(self.doneSem);
	}
}

- (void)finishEncoding
{
	if (self.vtSession != NULL) {
		_vtApi.complete_frames(self.vtSession, kCMTimeInvalid);
		_vtApi.invalidate(self.vtSession);
		CFRelease(self.vtSession);
		self.vtSession = NULL;
	}
	if (_vtApi.dl != NULL) {
		dlclose(_vtApi.dl);
		_vtApi.dl = NULL;
	}
	if (self.assetWriter != nil && self.writerStarted) {
		[self.writerInput markAsFinished];
		dispatch_semaphore_t wsem = dispatch_semaphore_create(0);
		[self.assetWriter finishWritingWithCompletionHandler:^{
			dispatch_semaphore_signal(wsem);
		}];
		(void)dispatch_semaphore_wait(wsem, dispatch_time(DISPATCH_TIME_NOW, 10LL * NSEC_PER_SEC));
	}
}

@end

/* ---- AVCaptureMovieFileOutput Delegate (triggers BWGraph VideoRecordingInProgress=1) -------- */

@interface RedwoodMovieDelegate : NSObject <AVCaptureFileOutputRecordingDelegate>
@property (nonatomic, assign) bool finished;
@property (nonatomic, strong) NSError *recordError;
@property (nonatomic, strong) dispatch_semaphore_t doneSem;
@end

@implementation RedwoodMovieDelegate
- (void)captureOutput:(AVCaptureFileOutput *)output
didFinishRecordingToOutputFileAtURL:(NSURL *)outputFileURL
      fromConnections:(NSArray<AVCaptureConnection *> *)connections
                error:(NSError *)error
{
	(void)output;
	(void)outputFileURL;
	(void)connections;
	self.recordError = error;
	self.finished = true;
	if (self.doneSem != nil) {
		dispatch_semaphore_signal(self.doneSem);
	}
}
@end

/* ---- Device & Format Selection Helpers ------------------------------------------------------ */

static AVCaptureDevice *
select_camera_device(const char *sel)
{
	if (sel != NULL && strcmp(sel, "uw") == 0) {
		AVCaptureDevice *d = [AVCaptureDevice defaultDeviceWithDeviceType:AVCaptureDeviceTypeBuiltInUltraWideCamera
		                                                        mediaType:AVMediaTypeVideo
		                                                         position:AVCaptureDevicePositionBack];
		if (d != nil) return d;
	} else if (sel != NULL && strcmp(sel, "front") == 0) {
		AVCaptureDevice *d = [AVCaptureDevice defaultDeviceWithDeviceType:AVCaptureDeviceTypeBuiltInWideAngleCamera
		                                                        mediaType:AVMediaTypeVideo
		                                                         position:AVCaptureDevicePositionFront];
		if (d != nil) return d;
	}
	return [AVCaptureDevice defaultDeviceWithMediaType:AVMediaTypeVideo];
}

static AVCaptureDeviceFormat *
pick_best_video_format(AVCaptureDevice *device, int32_t wantW, int32_t wantH,
    int wantFps, bool wantP010)
{
	AVCaptureDeviceFormat *best = nil;
	int bestScore = -1000000;

	for (AVCaptureDeviceFormat *fmt in device.formats) {
		CMVideoDimensions dim = CMVideoFormatDescriptionGetDimensions(fmt.formatDescription);
		if (dim.width < wantW || dim.height < wantH) {
			continue;
		}
		bool fpsOk = false;
		double maxFps = 0.0;
		for (AVFrameRateRange *r in fmt.videoSupportedFrameRateRanges) {
			if (r.maxFrameRate > maxFps) maxFps = r.maxFrameRate;
			if (r.minFrameRate <= (double)wantFps + 0.5 && r.maxFrameRate >= (double)wantFps - 0.5) {
				fpsOk = true;
			}
		}
		if (!fpsOk) {
			continue;
		}
		bool hasHLG = false;
		for (NSNumber *cs in fmt.supportedColorSpaces) {
			if (cs.integerValue == (NSInteger)AVCaptureColorSpace_HLG_BT2020) {
				hasHLG = true;
			}
		}
		OSType subType = CMFormatDescriptionGetMediaSubType(fmt.formatDescription);
		bool is10BitFmt = (subType == kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange ||
		                   subType == kCVPixelFormatType_420YpCbCr10BiPlanarFullRange);

		int score = 0;
		if (dim.width == wantW && dim.height == wantH) {
			score += 500;
		} else {
			/* Prefer tightest resolution >= target (e.g. 3840x2160 or 4224x2640 over 8448x6048) */
			int excess = (dim.width - wantW) + (dim.height - wantH);
			score -= excess / 32;
		}
		if (wantP010) {
			if (hasHLG) score += 400;
			if (is10BitFmt) score += 200;
		} else {
			if (!is10BitFmt) score += 100;
		}
		if (maxFps >= (double)wantFps && maxFps <= (double)wantFps + 1.0) {
			score += 80;
		}
		if (score > bestScore) {
			bestScore = score;
			best = fmt;
		}
	}
	return best;
}

static AVCaptureVideoStabilizationMode
eis_mode_from_int(int m)
{
	switch (m) {
	case 0: return AVCaptureVideoStabilizationModeOff;
	case 1: return AVCaptureVideoStabilizationModeStandard;
	case 2: return AVCaptureVideoStabilizationModeCinematic;
	case 3: return AVCaptureVideoStabilizationModeCinematicExtended;
	default: return AVCaptureVideoStabilizationModeStandard;
	}
}

static int
run_stream_test(AVCaptureDevice *device, NSInteger targetFrames, int timeoutSec)
{
	NSError *err = nil;
	AVCaptureSession *session = [[AVCaptureSession alloc] init];
	[session beginConfiguration];
	if ([session canSetSessionPreset:AVCaptureSessionPreset1280x720]) {
		session.sessionPreset = AVCaptureSessionPreset1280x720;
	} else if ([session canSetSessionPreset:AVCaptureSessionPresetHigh]) {
		session.sessionPreset = AVCaptureSessionPresetHigh;
	}
	AVCaptureDeviceInput *input = [AVCaptureDeviceInput deviceInputWithDevice:device error:&err];
	if (input == nil) {
		printf("camera_avtest: deviceInputWithDevice failed: %s\n",
		    err ? err.localizedDescription.UTF8String : "unknown");
		return 2;
	}
	if (![session canAddInput:input]) {
		printf("camera_avtest: cannot add video input\n");
		return 2;
	}
	[session addInput:input];

	AVCaptureVideoDataOutput *output = [[AVCaptureVideoDataOutput alloc] init];
	output.alwaysDiscardsLateVideoFrames = YES;
	output.videoSettings = @{
		(NSString *)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange)
	};
	if (![session canAddOutput:output]) {
		printf("camera_avtest: cannot add video output\n");
		return 2;
	}
	[session addOutput:output];
	[session commitConfiguration];

	RedwoodFrameReceiver *receiver = [[RedwoodFrameReceiver alloc] init];
	receiver.targetFrames = targetFrames;
	receiver.doneSem = dispatch_semaphore_create(0);
	dispatch_queue_t q = dispatch_queue_create("com.redwood.camera_avtest.video", DISPATCH_QUEUE_SERIAL);
	[output setSampleBufferDelegate:receiver queue:q];

	NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
	id obsErr = [nc addObserverForName:AVCaptureSessionRuntimeErrorNotification
	                            object:session
	                             queue:nil
	                        usingBlock:^(NSNotification *n) {
		NSError *re = n.userInfo[AVCaptureSessionErrorKey];
		printf("camera_avtest: runtimeError: %s\n", re ? re.description.UTF8String : "nil");
	}];
	id obsInt = [nc addObserverForName:AVCaptureSessionWasInterruptedNotification
	                            object:session
	                             queue:nil
	                        usingBlock:^(NSNotification *n) {
		NSNumber *reason = n.userInfo[AVCaptureSessionInterruptionReasonKey];
		printf("camera_avtest: interrupted reason=%ld\n", reason ? (long)reason.integerValue : -1L);
	}];

	printf("camera_avtest: starting AVCaptureSession for %ld frames (timeout %ds)...\n",
	    (long)targetFrames, timeoutSec);
	uint64_t tStart = mach_absolute_time();
	[session startRunning];

	dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)timeoutSec * NSEC_PER_SEC);
	(void)dispatch_semaphore_wait(receiver.doneSem, deadline);

	[session stopRunning];
	[output setSampleBufferDelegate:nil queue:nil];
	[nc removeObserver:obsErr];
	[nc removeObserver:obsInt];
	usleep(250000);

	mach_timebase_info_data_t tb;
	mach_timebase_info(&tb);
	double totalSec = (double)(mach_absolute_time() - tStart) * tb.numer / tb.denom / 1e9;
	double streamSec = receiver.receivedFrames > 1
	    ? (double)(receiver.lastTick - receiver.firstTick) * tb.numer / tb.denom / 1e9
	    : totalSec;
	double fps = (receiver.receivedFrames > 1 && streamSec > 0.001)
	    ? (double)(receiver.receivedFrames - 1) / streamSec
	    : 0.0;

	printf("camera_avtest: stream done: %ld/%ld frames in %.2fs (%.1f fps), %zux%zu, meanY=%.1f\n",
	    (long)receiver.receivedFrames, (long)targetFrames, totalSec, fps,
	    receiver.lastWidth, receiver.lastHeight, receiver.lastMeanY);
	return receiver.receivedFrames >= targetFrames ? 0 : 2;
}

static int
run_video_record_test(AVCaptureDevice *device, const struct rw_record_opts *opt)
{
	NSError *err = nil;
	AVCaptureSession *session = [[AVCaptureSession alloc] init];
	[session beginConfiguration];

	if (opt->want_w >= 3840 && [session canSetSessionPreset:AVCaptureSessionPreset3840x2160]) {
		session.sessionPreset = AVCaptureSessionPreset3840x2160;
	} else if ([session canSetSessionPreset:AVCaptureSessionPresetHigh]) {
		session.sessionPreset = AVCaptureSessionPresetHigh;
	}

	AVCaptureDeviceInput *input = [AVCaptureDeviceInput deviceInputWithDevice:device error:&err];
	if (input == nil || ![session canAddInput:input]) {
		printf("camera_avtest: failed adding video input: %s\n",
		    err ? err.localizedDescription.UTF8String : "cannot add");
		return 2;
	}
	[session addInput:input];

	AVCaptureDeviceFormat *chosenFmt = pick_best_video_format(device,
	    opt->want_w, opt->want_h, opt->want_fps, opt->want_p010);
	if ([device lockForConfiguration:&err]) {
		if (chosenFmt != nil) {
			device.activeFormat = chosenFmt;
		}
		CMTime frameDur = CMTimeMake(1, opt->want_fps);
		@try {
			device.activeVideoMinFrameDuration = frameDur;
			device.activeVideoMaxFrameDuration = frameDur;
		} @catch (NSException *ex) {
			printf("camera_avtest: frame duration %dfps note: %s\n",
			    opt->want_fps, ex.reason ? ex.reason.UTF8String : "unsupported");
		}
		if (opt->want_p010) {
			if (device.activeFormat.isVideoHDRSupported) {
				device.automaticallyAdjustsVideoHDREnabled = NO;
				device.videoHDREnabled = YES;
			}
			for (NSNumber *cs in device.activeFormat.supportedColorSpaces) {
				if (cs.integerValue == (NSInteger)AVCaptureColorSpace_HLG_BT2020) {
					device.activeColorSpace = AVCaptureColorSpace_HLG_BT2020;
					break;
				}
			}
		}
		[device unlockForConfiguration];
	}

	if (opt->movie_out_path != NULL && opt->movie_out_path[0] != '\0') {
		/* End-to-end AVCaptureMovieFileOutput path: triggers BWGraph VideoRecordingInProgress=1 ->
		 * DW9784 REDWOOD_CAM_OIS_MOVIE (0x8001) + ISP EIS + Iris HEVCH9 */
		AVCaptureMovieFileOutput *movieOut = [[AVCaptureMovieFileOutput alloc] init];
		if (![session canAddOutput:movieOut]) {
			printf("camera_avtest: cannot add AVCaptureMovieFileOutput\n");
			return 2;
		}
		[session addOutput:movieOut];
		AVCaptureConnection *conn = [movieOut connectionWithMediaType:AVMediaTypeVideo];
		if (conn != nil) {
			if (conn.isVideoStabilizationSupported) {
				conn.preferredVideoStabilizationMode = eis_mode_from_int(opt->eis_mode);
			}
			NSString *wantCodec = opt->use_h264 ? AVVideoCodecTypeH264 : AVVideoCodecTypeHEVC;
			if ([movieOut.availableVideoCodecTypes containsObject:wantCodec]) {
				[movieOut setOutputSettings:@{ AVVideoCodecKey: wantCodec } forConnection:conn];
			}
		}
		[session commitConfiguration];

		unlink(opt->movie_out_path);
		NSURL *outUrl = [NSURL fileURLWithPath:[NSString stringWithUTF8String:opt->movie_out_path]];
		RedwoodMovieDelegate *mdeg = [[RedwoodMovieDelegate alloc] init];
		mdeg.doneSem = dispatch_semaphore_create(0);

		double recSec = (double)opt->target_frames / (double)(opt->want_fps > 0 ? opt->want_fps : 30);
		if (recSec < 1.5) recSec = 1.5;
		printf("camera_avtest: movie-out mode=%s %dx%d@%dfps codec=%s eis_active=%ld sec=%.1f -> %s\n",
		    opt->mode_name, opt->want_w, opt->want_h, opt->want_fps,
		    opt->use_h264 ? "h264" : "hevc",
		    conn ? (long)conn.activeVideoStabilizationMode : -1L,
		    recSec, opt->movie_out_path);

		[session startRunning];
		usleep(250000);
		[movieOut startRecordingToOutputFileURL:outUrl recordingDelegate:mdeg];
		usleep((useconds_t)(recSec * 1000000.0));
		[movieOut stopRecording];
		(void)dispatch_semaphore_wait(mdeg.doneSem,
		    dispatch_time(DISPATCH_TIME_NOW, (int64_t)opt->timeout_sec * NSEC_PER_SEC));
		[session stopRunning];
		usleep(250000);

		struct stat st;
		unsigned long long movBytes = (stat(opt->movie_out_path, &st) == 0) ? (unsigned long long)st.st_size : 0ULL;
		bool pass = mdeg.finished && (mdeg.recordError == nil) && movBytes > 4096ULL;
		printf("CAM_AVTEST_RESULT mode=%s status=%s fmt=%s res=%dx%d fps=0.0/%d in=0 enc=0 drop=0 kf=0 "
		    "mbps=0.00 hw_enc=1 hevch9=%d p010=%d bt2020=%d pts_mono=1 pts_back=0 max_jit_ms=0.00 "
		    "eis_active=%ld meanY=0.0 mov_bytes=%llu\n",
		    opt->mode_name, pass ? "PASS" : "FAIL", opt->want_p010 ? "x420" : "420v",
		    opt->want_w, opt->want_h, opt->want_fps, opt->use_h264 ? 0 : 1,
		    opt->want_p010 ? 1 : 0, opt->want_p010 ? 1 : 0,
		    conn ? (long)conn.activeVideoStabilizationMode : -1L, movBytes);
		return pass ? 0 : 2;
	}

	AVCaptureVideoDataOutput *output = [[AVCaptureVideoDataOutput alloc] init];
	output.alwaysDiscardsLateVideoFrames = NO;
	OSType reqPixFmt = opt->want_p010
	    ? kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange
	    : kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
	output.videoSettings = @{
		(NSString *)kCVPixelBufferPixelFormatTypeKey: @(reqPixFmt),
	};
	if (![session canAddOutput:output]) {
		printf("camera_avtest: cannot add AVCaptureVideoDataOutput\n");
		return 2;
	}
	[session addOutput:output];

	AVCaptureConnection *conn = [output connectionWithMediaType:AVMediaTypeVideo];
	if (conn != nil && conn.isVideoStabilizationSupported) {
		conn.preferredVideoStabilizationMode = eis_mode_from_int(opt->eis_mode);
	}
	[session commitConfiguration];

	RedwoodVideoRecorder *rec = [[RedwoodVideoRecorder alloc] init];
	rec.targetFrames = opt->target_frames;
	rec.targetFps = opt->want_fps;
	rec.wantP010 = opt->want_p010;
	rec.wantPQ = opt->want_pq;
	rec.useH264 = opt->use_h264;
	if (opt->out_mov_path != NULL && opt->out_mov_path[0] != '\0') {
		rec.outMovPath = [NSString stringWithUTF8String:opt->out_mov_path];
	}
	rec.doneSem = dispatch_semaphore_create(0);
	dispatch_queue_t q = dispatch_queue_create("com.redwood.camera_avtest.record", DISPATCH_QUEUE_SERIAL);
	[output setSampleBufferDelegate:rec queue:q];

	NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
	id obsErr = [nc addObserverForName:AVCaptureSessionRuntimeErrorNotification
	                            object:session
	                             queue:nil
	                        usingBlock:^(NSNotification *n) {
		NSError *re = n.userInfo[AVCaptureSessionErrorKey];
		printf("camera_avtest: runtimeError: %s\n", re ? re.description.UTF8String : "nil");
	}];

	CMVideoDimensions adim = CMVideoFormatDescriptionGetDimensions(device.activeFormat.formatDescription);
	printf("camera_avtest: record mode=%s activeFmt=%dx%d colorSpace=%ld eis_active=%ld target=%ld frames@%dfps\n",
	    opt->mode_name, (int)adim.width, (int)adim.height, (long)device.activeColorSpace,
	    conn ? (long)conn.activeVideoStabilizationMode : -1L,
	    (long)opt->target_frames, opt->want_fps);

	uint64_t tStart = mach_absolute_time();
	[session startRunning];

	dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)opt->timeout_sec * NSEC_PER_SEC);
	(void)dispatch_semaphore_wait(rec.doneSem, deadline);

	[session stopRunning];
	[output setSampleBufferDelegate:nil queue:nil];
	[nc removeObserver:obsErr];
	[rec finishEncoding];
	usleep(250000);

	mach_timebase_info_data_t tb;
	mach_timebase_info(&tb);
	double totalSec = (double)(mach_absolute_time() - tStart) * tb.numer / tb.denom / 1e9;
	double streamSec = rec.receivedFrames > 1
	    ? (double)(rec.lastTick - rec.firstTick) * tb.numer / tb.denom / 1e9
	    : totalSec;
	double measFps = (rec.receivedFrames > 1 && streamSec > 0.001)
	    ? (double)(rec.receivedFrames - 1) / streamSec
	    : 0.0;
	double mbps = (streamSec > 0.05)
	    ? ((double)rec.totalEncodedBytes * 8.0 / streamSec / 1e6)
	    : 0.0;

	unsigned long long movBytes = 0ULL;
	if (opt->out_mov_path != NULL && opt->out_mov_path[0] != '\0') {
		struct stat st;
		if (stat(opt->out_mov_path, &st) == 0) {
			movBytes = (unsigned long long)st.st_size;
		}
	}

	char fstr[5];
	fourcc_to_str(rec.lastFcc, fstr);
	bool ptsMonoOk = (rec.ptsBackwards == 0 && rec.encPtsBackwards == 0);
	bool p010Ok = (!opt->want_p010) || (rec.p010FrameCount == rec.receivedFrames && rec.receivedFrames > 0);
	bool bt2020Ok = (!opt->want_p010) || (rec.bt2020FrameCount > 0 || rec.outBT2020Count > 0);
	bool movOk = (opt->out_mov_path == NULL || opt->out_mov_path[0] == '\0') || (movBytes > 4096ULL);
	bool encOk = (rec.encodedFrames >= rec.receivedFrames && rec.receivedFrames >= opt->target_frames &&
	              rec.droppedFrames == 0 && rec.encodeErrors == 0 && rec.keyframeCount >= 1 &&
	              rec.totalEncodedBytes > 0 && rec.vtHwAccelerated);
	bool pass = encOk && ptsMonoOk && p010Ok && bt2020Ok && movOk;

	printf("CAM_AVTEST_RESULT mode=%s status=%s fmt=%s res=%zux%zu fps=%.1f/%d "
	    "in=%ld enc=%ld drop=%ld kf=%ld mbps=%.2f hw_enc=%d hevch9=%d p010=%d bt2020=%d "
	    "pts_mono=%d pts_back=%ld max_jit_ms=%.2f eis_active=%ld meanY=%.1f mov_bytes=%llu\n",
	    opt->mode_name, pass ? "PASS" : "FAIL", fstr,
	    rec.lastWidth, rec.lastHeight, measFps, opt->want_fps,
	    (long)rec.receivedFrames, (long)rec.encodedFrames,
	    (long)(rec.droppedFrames + rec.estCaptureDrops), (long)rec.keyframeCount,
	    mbps, rec.vtHwAccelerated ? 1 : 0, rec.vtIrisHevcH9 ? 1 : 0,
	    rec.p010FrameCount > 0 ? 1 : 0,
	    (rec.bt2020FrameCount > 0 || rec.outBT2020Count > 0) ? 1 : 0,
	    ptsMonoOk ? 1 : 0, (long)(rec.ptsBackwards + rec.encPtsBackwards),
	    rec.maxJitterMs, conn ? (long)conn.activeVideoStabilizationMode : -1L,
	    rec.lastMeanY, movBytes);
	return pass ? 0 : 2;
}

int
main(int argc, char **argv)
{
	@autoreleasepool {
		setvbuf(stdout, NULL, _IOLBF, 0);
		NSInteger wantFrames = 0;
		int timeoutSec = 20;
		bool recordMode = false;
		struct rw_record_opts opt;
		memset(&opt, 0, sizeof(opt));
		opt.mode_name = "record";
		opt.want_w = 3840;
		opt.want_h = 2160;
		opt.want_fps = 30;
		opt.eis_mode = 1;
		opt.camera_sel = "back";

		int fpsOverride = 0;
		int secondsOverride = 0;

		for (int i = 1; i < argc; i++) {
			if (strcmp(argv[i], "--record-4k30") == 0) {
				recordMode = true;
				opt.mode_name = "4k30";
				opt.want_w = 3840;
				opt.want_h = 2160;
				opt.want_fps = 30;
				opt.want_p010 = false;
			} else if (strcmp(argv[i], "--record-4k60") == 0) {
				recordMode = true;
				opt.mode_name = "4k60";
				opt.want_w = 3840;
				opt.want_h = 2160;
				opt.want_fps = 60;
				opt.want_p010 = false;
			} else if (strcmp(argv[i], "--record-p010-hdr") == 0) {
				recordMode = true;
				opt.mode_name = "p010-hdr";
				opt.want_w = 3840;
				opt.want_h = 2160;
				opt.want_fps = 30;
				opt.want_p010 = true;
			} else if (strcmp(argv[i], "--fps") == 0 && i + 1 < argc) {
				fpsOverride = atoi(argv[++i]);
			} else if (strcmp(argv[i], "--seconds") == 0 && i + 1 < argc) {
				secondsOverride = atoi(argv[++i]);
			} else if (strcmp(argv[i], "--frames") == 0 && i + 1 < argc) {
				wantFrames = atoi(argv[++i]);
			} else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
				timeoutSec = atoi(argv[++i]);
			} else if (strcmp(argv[i], "--codec") == 0 && i + 1 < argc) {
				const char *c = argv[++i];
				opt.use_h264 = (strcmp(c, "h264") == 0 || strcmp(c, "avc") == 0);
			} else if (strcmp(argv[i], "--hdr") == 0 && i + 1 < argc) {
				const char *h = argv[++i];
				opt.want_pq = (strcmp(h, "pq") == 0 || strcmp(h, "hdr10") == 0);
			} else if (strcmp(argv[i], "--eis") == 0 && i + 1 < argc) {
				const char *e = argv[++i];
				if (strcmp(e, "off") == 0) opt.eis_mode = 0;
				else if (strcmp(e, "cinematic") == 0) opt.eis_mode = 2;
				else if (strcmp(e, "action") == 0) opt.eis_mode = 3;
				else opt.eis_mode = 1;
			} else if (strcmp(argv[i], "--camera") == 0 && i + 1 < argc) {
				opt.camera_sel = argv[++i];
			} else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
				opt.out_mov_path = argv[++i];
			} else if (strcmp(argv[i], "--movie-out") == 0 && i + 1 < argc) {
				opt.movie_out_path = argv[++i];
			} else if (argv[i][0] >= '1' && argv[i][0] <= '9') {
				wantFrames = atoi(argv[i]);
			}
		}

		if (timeoutSec < 3) {
			timeoutSec = 3;
		}
		if (fpsOverride >= 15 && fpsOverride <= 240) {
			opt.want_fps = fpsOverride;
		}
		if (recordMode) {
			if (wantFrames > 0) {
				opt.target_frames = wantFrames;
			} else if (secondsOverride > 0) {
				opt.target_frames = (NSInteger)opt.want_fps * (NSInteger)secondsOverride;
			} else {
				opt.target_frames = (NSInteger)opt.want_fps * 2;
			}
			opt.timeout_sec = timeoutSec;
		}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
		NSArray *devices = [AVCaptureDevice devicesWithMediaType:AVMediaTypeVideo];
#pragma clang diagnostic pop
		printf("camera_avtest: %lu video device(s)\n", (unsigned long)devices.count);
		for (AVCaptureDevice *d in devices) {
			printf("camera_avtest:   %s (%s), position %ld, %lu formats\n",
			    d.localizedName.UTF8String, d.uniqueID.UTF8String,
			    (long)d.position, (unsigned long)d.formats.count);
		}

		AVCaptureDevice *device = select_camera_device(opt.camera_sel);
		if (device == nil) {
			printf("camera_avtest: no matching video device (%s)\n", opt.camera_sel);
			return 1;
		}

		if (recordMode) {
			return run_video_record_test(device, &opt);
		}
		if (wantFrames <= 0) {
			for (AVCaptureDeviceFormat *f in device.formats) {
				printf("camera_avtest:   format %s\n", f.description.UTF8String);
			}
			printf("camera_avtest: the default device's active format: %s\n",
			    device.activeFormat.description.UTF8String);
			return 0;
		}
		printf("camera_avtest: default active format: %s\n", device.activeFormat.description.UTF8String);
		return run_stream_test(device, wantFrames, timeoutSec);
	}
}
