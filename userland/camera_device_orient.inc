// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Stream DeviceOrientation tracking, dynamic photograph ExifOrientation attachment,
 * and runtime calibration switches (included by camera_device.c).
 */

static bool
rigging_switch_on(const char *env, const char *path)
{
	const char *v = getenv(env);

	return (v != NULL && v[0] != '\0' && strcmp(v, "0") != 0) || access(path, F_OK) == 0;
}

static const char *
rigging_switch_value(const char *env, const char *path, char *buf, size_t bytes)
{
	const char *v = getenv(env);
	int fd;

	if (v != NULL && v[0] != '\0') {
		return v;
	}
	fd = open(path, O_RDONLY);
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

static void
device_orientation_set(struct stream *s, CFTypeRef value)
{
	int64_t orientation = 0;
	bool changed;

	if (value != NULL && CFGetTypeID(value) == CFNumberGetTypeID()) {
		CFNumberGetValue(value, kCFNumberSInt64Type, &orientation);
	}
	pthread_mutex_lock(&s->lock);
	changed = orientation != s->device_orientation;
	s->device_orientation = orientation;
	pthread_mutex_unlock(&s->lock);
	if (changed) {
		say("stream: device orientation %lld", (long long)orientation);
	}
}

/*
 * Map backboardd / CMCapture DeviceOrientation (1 portrait, 2 upside-down, 3/4 landscapes)
 * to EXIF orientation for a landscape-mounted sensor (0 -> fallback 6 portrait).
 */
static int
exif_from_device_orientation(int64_t orientation)
{
	switch (orientation) {
	case 1:
		return 6;
	case 2:
		return 8;
	case 3:
		return 1;
	case 4:
		return 3;
	default:
		return 6;
	}
}

/*
 * Photograph ExifOrientation mode:
 *   -1 ("auto", default): derive from stream's live DeviceOrientation (1->6, 2->8, 3->1, 4->3, 0->6)
 *    0 ("none"): omit ExifOrientation attachment (let pipeline compute it)
 *  1..8: force constant ExifOrientation tag
 */
static int
orient_exif_mode(void)
{
	char buf[16];
	const char *v = rigging_switch_value("REDWOOD_EXIF_ORIENTATION", "/private/var/tmp/redwood_exif_orientation",
	    buf, sizeof(buf));

	if (v != NULL) {
		if (strncmp(v, "auto", 4) == 0 && (v[4] == '\0' || v[4] == '\n' || v[4] == '\r')) {
			return -1;
		}
		if (strncmp(v, "none", 4) == 0 && (v[4] == '\0' || v[4] == '\n' || v[4] == '\r')) {
			return 0;
		}
		if (v[0] >= '1' && v[0] <= '8' && (v[1] == '\0' || v[1] == '\n' || v[1] == '\r')) {
			return v[0] - '0';
		}
	}
	return -1;
}

static int32_t
still_exif_orientation(const struct stream *s)
{
	if (s->exif_mode > 0) {
		return s->exif_mode;
	}
	if (s->exif_mode < 0) {
		return exif_from_device_orientation(s->device_orientation);
	}
	return 0;
}
