// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Front camera mounting angle override for MobileGestalt & CMCapture (included by inject_torch26.c).
 *
 * On NX789J (SM8750), OV16A1Q (Front UDC) reports android.sensor.orientation = 270 while iOS 26
 * (23G90 / V53 / iPhone18,1) combines FrontCameraRotationForISP with its cached CMCapture angle at
 * unslid address 0x1ED0F2D30 (normalize360(raw + 180)).
 *
 * REDWOOD_FRONT_CAM_ROTATION_ISP (env) or /private/var/tmp/redwood_front_cam_rotation_isp (file)
 * overrides the angle live across the four quarter-turn candidates (0, 90, 180, 270). When neither
 * override is present, REDWOOD_FRONT_CAM_ROTATION_DEFAULT (if >= 0) supplies the calibrated angle;
 * otherwise MobileGestalt's device-tree answer passes through unchanged.
 */

#define FRONT_CAM_ROTATION_ENV     "REDWOOD_FRONT_CAM_ROTATION_ISP"
#define FRONT_CAM_ROTATION_PATH    "/private/var/tmp/redwood_front_cam_rotation_isp"
/* CMCapture's cached frontCameraRotationAngle in the 23G90 shared cache, before the slide. */
#define FRONT_CAM_ANGLE_CACHE      0x1ED0F2D30UL
/* Compiled-in default (-1 = defer to MobileGestalt / device tree; 0/90/180/270 = calibrated). */
#define REDWOOD_FRONT_CAM_ROTATION_DEFAULT (-1)

extern int32_t MGGetSInt32Answer(CFStringRef key, int32_t default_value);
extern const void *_dyld_get_shared_cache_range(size_t *length);

static uintptr_t
dsc_shared_cache_slide(void)
{
	size_t dsc_len = 0;
	const void *base = _dyld_get_shared_cache_range(&dsc_len);

	if (base == NULL || dsc_len == 0) {
		return 0;
	}
	return (uintptr_t)base - 0x180000000UL;
}

static const char *
front_cam_rotation_text(char *buf, size_t bytes)
{
	const char *v = getenv(FRONT_CAM_ROTATION_ENV);
	int fd;

	if (v != NULL && v[0] != '\0') {
		return v;
	}
	fd = open(FRONT_CAM_ROTATION_PATH, O_RDONLY);
	if (fd < 0) {
		return NULL;
	}
	ssize_t n = read(fd, buf, bytes - 1);

	close(fd);
	if (n <= 0) {
		return NULL;
	}
	buf[n] = '\0';
	return buf;
}

static int
front_cam_rotation_override(int *out)
{
	char buf[16];
	const char *v = front_cam_rotation_text(buf, sizeof(buf));
	int value = 0, digits = 0;

	if (v == NULL) {
		if (REDWOOD_FRONT_CAM_ROTATION_DEFAULT >= 0) {
			*out = REDWOOD_FRONT_CAM_ROTATION_DEFAULT;
			return 1;
		}
		return 0;
	}
	while (*v >= '0' && *v <= '9') {
		value = value * 10 + (*v++ - '0');
		digits++;
	}
	if (!digits || (*v != '\0' && *v != '\n' && *v != '\r') ||
	    (value != 0 && value != 90 && value != 180 && value != 270)) {
		return -1;
	}
	*out = value;
	return 1;
}

static int32_t
media_hook_MGGetSInt32Answer(CFStringRef key, int32_t default_value)
{
	if (key != NULL && CFEqual(key, CFSTR("FrontCameraRotationForISP"))) {
		int value = 0;
		int status = front_cam_rotation_override(&value);
		static int said_value = -2;
		static bool invalid_said;

		if (status > 0) {
			if (value != said_value) {
				said_value = value;
				invalid_said = false;
				say("redwood: media: FrontCameraRotationForISP %d (override)\n", value);
			}
			return value;
		}
		if (status < 0 && !invalid_said) {
			invalid_said = true;
			say("redwood: media: FrontCameraRotationForISP override invalid; using device tree\n");
		}
	}
	return MGGetSInt32Answer(key, default_value);
}

static void *
front_cam_rotation_watch(void *unused)
{
	uintptr_t slide = dsc_shared_cache_slide();

	(void)unused;
	if (slide == 0) {
		say("redwood: media: front camera rotation watch skipped (no DSC slide)\n");
		return NULL;
	}
	volatile int32_t *cached = (volatile int32_t *)(FRONT_CAM_ANGLE_CACHE + slide);
	int last_value = -2;
	bool invalid_said = false;

	for (;;) {
		int value = 0;
		int status = front_cam_rotation_override(&value);

		if (status > 0) {
			int32_t angle = (value + 180) % 360;
			if (*cached != angle) {
				*cached = angle;
			}
			if (value != last_value) {
				last_value = value;
				invalid_said = false;
				say("redwood: media: frontCameraRotationAngle cache %d for FrontCameraRotationForISP %d\n",
				    angle, value);
			}
		} else if (status < 0 && !invalid_said) {
			invalid_said = true;
			say("redwood: media: front camera rotation override invalid; cache untouched\n");
		}
		usleep(100000);
	}
	return NULL;
}

static void
front_cam_rotation_watch_start(void)
{
	pthread_t thread;

	if (pthread_create(&thread, NULL, front_cam_rotation_watch, NULL) == 0) {
		pthread_detach(thread);
	} else {
		say("redwood: media: front camera rotation watch failed to start\n");
	}
}

DYLD_INTERPOSE(media_hook_MGGetSInt32Answer, MGGetSInt32Answer)
