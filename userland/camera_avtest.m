/*
 * camera_avtest: AVFoundation camera enumeration and optional live frame-streaming verification.
 *
 * usage:
 *   camera_avtest                      Enumerate video devices & formats (zero sensor power-up)
 *   camera_avtest --frames N [--timeout S]
 *   camera_avtest N                    Start an AVCaptureSession + AVCaptureVideoDataOutput,
 *                                      pull N live NV12 frames (measuring fps & mean Y luma),
 *                                      then cleanly stop the session so the sensor powers down.
 */
#import <AVFoundation/AVFoundation.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#include <mach/mach_time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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
	double meanY = -1.0;
	size_t w = 0, h = 0;
	if (img != NULL && CVPixelBufferLockBaseAddress(img, kCVPixelBufferLock_ReadOnly) == kCVReturnSuccess) {
		w = CVPixelBufferGetWidth(img);
		h = CVPixelBufferGetHeight(img);
		const uint8_t *base = (const uint8_t *)CVPixelBufferGetBaseAddressOfPlane(img, 0);
		size_t stride = CVPixelBufferGetBytesPerRowOfPlane(img, 0);
		if (base == NULL) {
			base = (const uint8_t *)CVPixelBufferGetBaseAddress(img);
			stride = CVPixelBufferGetBytesPerRow(img);
		}
		if (base != NULL && w >= 16 && h >= 16 && stride >= w) {
			double sum = 0.0;
			size_t sx = w / 16, sy = h / 16;
			for (size_t gy = 0; gy < 8; gy++) {
				for (size_t gx = 0; gx < 8; gx++) {
					size_t x = (w / 4) + gx * sx;
					size_t y = (h / 4) + gy * sy;
					sum += (double)base[y * stride + x];
				}
			}
			meanY = sum / 64.0;
		}
		CVPixelBufferUnlockBaseAddress(img, kCVPixelBufferLock_ReadOnly);
	}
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

int
main(int argc, char **argv)
{
	@autoreleasepool {
		setvbuf(stdout, NULL, _IOLBF, 0);
		NSInteger wantFrames = 0;
		int timeoutSec = 15;
		for (int i = 1; i < argc; i++) {
			if (strcmp(argv[i], "--frames") == 0 && i + 1 < argc) {
				wantFrames = atoi(argv[++i]);
			} else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
				timeoutSec = atoi(argv[++i]);
			} else if (argv[i][0] >= '1' && argv[i][0] <= '9') {
				wantFrames = atoi(argv[i]);
			}
		}
		if (timeoutSec < 3) {
			timeoutSec = 3;
		}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
		NSArray *devices = [AVCaptureDevice devicesWithMediaType:AVMediaTypeVideo];
#pragma clang diagnostic pop
		printf("camera_avtest: %lu video device(s)\n", (unsigned long)devices.count);
		for (AVCaptureDevice *d in devices) {
			printf("camera_avtest:   %s (%s), position %ld, %lu formats\n", d.localizedName.UTF8String, d.uniqueID.UTF8String,
			    (long)d.position, (unsigned long)d.formats.count);
		}
		AVCaptureDevice *device = [AVCaptureDevice defaultDeviceWithMediaType:AVMediaTypeVideo];
		if (device == nil) {
			printf("camera_avtest: no default video device\n");
			return 1;
		}
		if (wantFrames <= 0) {
			for (AVCaptureDeviceFormat *f in device.formats) {
				printf("camera_avtest:   format %s\n", f.description.UTF8String);
			}
			printf("camera_avtest: the default device's active format: %s\n", device.activeFormat.description.UTF8String);
			return 0;
		}
		printf("camera_avtest: default active format: %s\n", device.activeFormat.description.UTF8String);
		return run_stream_test(device, wantFrames, timeoutSec);
	}
}
