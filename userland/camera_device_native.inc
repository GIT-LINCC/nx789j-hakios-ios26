// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Native /dev/redwood-camera session probe, streaming open/stop, and RAW10 frame reads.
 * Included by camera_device.c.
 *
 * Uses the built-in NX789J SM8750 OV50E40 contract (bsd/sys/redwood_camera.h):
 *   - open() + ioctl(CAMIOC_G_INFO) + close() performs ZERO hardware power-up (active=0, dma_held=0)
 *     and returns built-in native sensor geometry (1280x720 RAW10, stride=1600, BGGR, 30.05 fps).
 *   - No external .tab profile upload is required when REDWOOD_CAM_INFO_FLAG_BUILTIN_WIDE is set.
 *   - Streaming lazily powers up on first CAMIOC_CAPTURE; CAMIOC_STOP + close() tears down cleanly.
 */
#include <sys/ioctl.h>

struct redwood_camera_profile {
	uint32_t        valid;          /* 1 when sensor capability & geometry are valid */
	uint32_t        sensor;         /* 1 = rear wide (OV50E40), 2 = front */
	uint32_t        width;          /* pixels (1280) */
	uint32_t        height;         /* pixels (720) */
	uint32_t        stride;         /* bytes per row (1600) */
	uint32_t        bayer;          /* 0 RGGB, 1 GRBG, 2 GBRG, 3 BGGR */
	uint32_t        black;          /* black level in 10-bit steps (64) */
	uint32_t        fps_milli;      /* nominal fps * 1000 (30050) */
	uint32_t        info_flags;     /* REDWOOD_CAM_INFO_FLAG_* */
	uint16_t        chip_id;        /* detected sensor chip ID (0x5045) */
};

static bool
camera_native_fill_profile(uint32_t sensor, const struct redwood_camera_info *info,
    struct redwood_camera_profile *profile)
{
	bool supported = false;
	uint16_t chip_id = 0;

	if (sensor == 0) {
		supported = (info->flags & REDWOOD_CAM_INFO_FLAG_MACRO_DETECTED) != 0;
		chip_id = 0x0056u;
	} else if (sensor == 1) {
		supported = (info->flags & (REDWOOD_CAM_INFO_FLAG_BUILTIN_WIDE |
		    REDWOOD_CAM_INFO_FLAG_WIDE_DETECTED)) != 0;
		chip_id = info->wide_chip_id;
	} else if (sensor == 2) {
		supported = (info->flags & REDWOOD_CAM_INFO_FLAG_FRONT_DETECTED) != 0 &&
		    info->front_chip_id != 0;
		chip_id = info->front_chip_id;
	} else if (sensor == 3) {
		supported = (info->flags & REDWOOD_CAM_INFO_FLAG_ULTRA_DETECTED) != 0;
		chip_id = 0x5044u;
	}
	if (!supported || info->active_sensor != sensor ||
	    info->width == 0 || info->height == 0 || info->stride < info->width) {
		return false;
	}
	memset(profile, 0, sizeof(*profile));
	profile->valid = 1;
	profile->sensor = sensor;
	profile->width = info->width;
	profile->height = info->height;
	profile->stride = info->stride;
	profile->bayer = info->bayer;
	profile->black = info->black <= 1023u ? info->black : 64u;
	profile->fps_milli = info->fps_milli > 0 ? info->fps_milli : 30000u;
	profile->info_flags = info->flags;
	profile->chip_id = chip_id;
	return true;
}

static int
camera_native_select_sensor_mode(int fd, uint32_t sensor, uint32_t mode)
{
	struct redwood_camera_command cmd = {
		.command = REDWOOD_CAMERA_SENSOR,
		.a = sensor,
		.b = mode,
	};
	ssize_t written = write(fd, &cmd, sizeof(cmd));

	if (written != (ssize_t)sizeof(cmd)) {
		if (written >= 0) {
			errno = EIO;
		}
		return -1;
	}
	return 0;
}

static int
camera_native_select_sensor(int fd, uint32_t sensor)
{
	return camera_native_select_sensor_mode(fd, sensor, ~0u);
}

static int
camera_native_open_fd(void)
{
	int fd = -1;

	for (int tries = 0; tries < 20; tries++) {
		fd = open(REDWOOD_CAMERA_DEVICE, O_RDWR);
		if (fd >= 0 || errno != EBUSY) {
			break;
		}
		usleep(25000);
	}
	return fd;
}

/*
 * Lightweight zero-power probe for device creation: selects sensor, queries CAMIOC_G_INFO,
 * and closes immediately without starting streaming or holding DMA buffers.
 */
static int
camera_native_probe(uint32_t sensor, struct redwood_camera_profile *profile)
{
	struct redwood_camera_info info;
	int fd, err;

	memset(profile, 0, sizeof(*profile));
	if (sensor > 3) {
		errno = ENOTSUP;
		return -1;
	}
	fd = camera_native_open_fd();
	if (fd < 0) {
		return -1;
	}
	if (camera_native_select_sensor(fd, sensor) != 0) {
		err = errno;
		close(fd);
		errno = err;
		return -1;
	}
	memset(&info, 0, sizeof(info));
	if (ioctl(fd, CAMIOC_G_INFO, &info) != 0) {
		err = errno;
		close(fd);
		errno = err;
		return -1;
	}
	close(fd);
	if (!camera_native_fill_profile(sensor, &info, profile)) {
		errno = ENOTSUP;
		return -1;
	}
	return 0;
}

/*
 * Opens an exclusive /dev/redwood-camera session for the worker thread.
 * Hardware powers up lazily on the first CAMIOC_CAPTURE.
 */
static int
camera_native_open_mode(uint32_t sensor, uint32_t mode, struct redwood_camera_profile *profile)
{
	struct redwood_camera_info info;
	int device = -1, err;

	memset(profile, 0, sizeof(*profile));
	if (sensor > 3) {
		errno = ENOTSUP;
		return -1;
	}
	device = camera_native_open_fd();
	if (device < 0) {
		return -1;
	}
	if (camera_native_select_sensor_mode(device, sensor, mode) != 0) {
		goto fail;
	}
	memset(&info, 0, sizeof(info));
	if (ioctl(device, CAMIOC_G_INFO, &info) != 0) {
		goto fail;
	}
	if (!camera_native_fill_profile(sensor, &info, profile)) {
		errno = ENOTSUP;
		goto fail;
	}
	return device;

fail:
	err = errno;
	if (device >= 0) {
		close(device);
	}
	errno = err;
	return -1;
}

static int
camera_native_open(uint32_t sensor, struct redwood_camera_profile *profile)
{
	return camera_native_open_mode(sensor, ~0u, profile);
}

static void
camera_native_stop(int device)
{
	if (device >= 0) {
		(void)ioctl(device, CAMIOC_STOP);
		close(device);
	}
}

/* Acquires one completed RAW10 frame via CAMIOC_CAPTURE + read() with strict ABI & geometry checks. */
static ssize_t
camera_native_frame(int device, const struct redwood_camera_profile *profile, void *buffer, size_t bytes,
    struct redwood_camera_capture *capture)
{
	int rc;

	do {
		memset(capture, 0, sizeof(*capture));
		rc = ioctl(device, CAMIOC_CAPTURE, capture);
	} while (rc != 0 && errno == EINTR);
	if (rc != 0) {
		return -1;
	}
	if (!REDWOOD_CAM_CAPTURE_HAS_FRAME(capture)) {
		errno = capture->error != 0 ? (int)capture->error : EIO;
		return -1;
	}
	if (capture->width != profile->width || capture->height != profile->height ||
	    capture->stride != profile->stride || capture->bytes != (uint64_t)profile->stride * profile->height ||
	    bytes != sizeof(struct redwood_camera_frame) + (size_t)capture->bytes) {
		errno = EIO;
		return -1;
	}
	ssize_t n;
	do {
		n = read(device, buffer, bytes);
	} while (n < 0 && errno == EINTR);
	if (n != (ssize_t)bytes) {
		if (n >= 0) {
			errno = EIO;
		}
		return -1;
	}
	const struct redwood_camera_frame *frame = buffer;
	if (memcmp(frame->magic, REDWOOD_CAMERA_MAGIC, sizeof(frame->magic)) != 0 ||
	    frame->header_bytes != sizeof(*frame) || frame->width != profile->width || frame->height != profile->height ||
	    frame->stride != profile->stride || frame->format != 1 || frame->bayer != profile->bayer ||
	    frame->sensor != profile->sensor || frame->black > 1023 ||
	    frame->sequence != capture->sequence || frame->time != capture->time) {
		errno = EIO;
		return -1;
	}
	return n;
}
