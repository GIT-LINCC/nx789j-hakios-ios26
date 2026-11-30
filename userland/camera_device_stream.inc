/*
 * Stream frame rendering, metadata attachment, contrast autofocus state machine,
 * and /dev/redwood-camera worker thread (included by camera_device.c).
 */

/*
 * ModuleInfo follows V53/CameraSetup.plist's ModuleIDSchemeVersion 1 and BWFigVideoCaptureDevice:
 *   V53 DefaultSensorIDs: PortTypeBack = 0x0903, PortTypeFrontSuperWide = 0x0914.
 */
static CFDictionaryRef
stream_module_info(const struct stream *s)
{
	CFMutableDictionaryRef m = (CFMutableDictionaryRef)new_dict();
	int32_t sensor_id = s->camera->sensor == 1 ? 0x0903 : (s->camera->sensor == 3 ? 0x0972 : 0x0914);

	put(m, "sensorID", number_i32(sensor_id));
	put(m, "SensorID", number_i32(sensor_id));
	put(m, "ModuleFocusID", number_i32(1));
	put(m, "ModuleActuatorID", number_i32(1));
	put(m, "ModuleLensID", number_i32(1));
	put(m, "ModuleIntegratorID", number_i32(1));
	return m;
}

static CFDictionaryRef
stream_raw_pool_requirements(const struct stream *s)
{
	CFMutableDictionaryRef r = (CFMutableDictionaryRef)new_dict();
	int32_t w = (int32_t)s->profile.width;
	int32_t h = (int32_t)s->profile.height;

	put(r, "MinimumBufferCount", number_i32(4));
	put(r, "Width", number_i32(w));
	put(r, "Height", number_i32(h));
	put(r, "BytesPerRowAlignment", number_i32(64));
	put(r, "PlaneAlignment", number_i32(64));
	put(r, "PixelFormatType", number_i32((int32_t)PF_BGRA));
	return r;
}

static CFDictionaryRef
stream_gdc_rects(const struct stream *s)
{
	CFMutableDictionaryRef d = (CFMutableDictionaryRef)new_dict();
	int32_t def_w = (int32_t)s->profile.width;
	int32_t def_h = (int32_t)s->profile.height;

	if (s->formats != NULL && s->format_index >= 0 && s->format_index < CFArrayGetCount(s->formats)) {
		CFDictionaryRef fmt = CFArrayGetValueAtIndex(s->formats, s->format_index);
		CFNumberRef fw = fmt != NULL ? CFDictionaryGetValue(fmt, CFSTR("VideoMaxWidth")) : NULL;
		CFNumberRef fh = fmt != NULL ? CFDictionaryGetValue(fmt, CFSTR("VideoMaxHeight")) : NULL;

		if (fw != NULL && CFGetTypeID(fw) == CFNumberGetTypeID()) {
			CFNumberGetValue(fw, kCFNumberSInt32Type, &def_w);
		}
		if (fh != NULL && CFGetTypeID(fh) == CFNumberGetTypeID()) {
			CFNumberGetValue(fh, kCFNumberSInt32Type, &def_h);
		}
	}
	for (int i = 0; i < OUTPUTS; i++) {
		CFDictionaryRef oc = s->out[i].config;
		CFTypeRef cr = oc != NULL ? CFDictionaryGetValue(oc, CFSTR("CropRect")) : NULL;

		if (cr != NULL && CFGetTypeID(cr) == CFDictionaryGetTypeID()) {
			put(d, output_names[i], CFRetain(cr));
			continue;
		}
		int32_t w = def_w, h = def_h;
		CFNumberRef cw = oc != NULL ? CFDictionaryGetValue(oc, CFSTR("Width")) : NULL;
		CFNumberRef ch = oc != NULL ? CFDictionaryGetValue(oc, CFSTR("Height")) : NULL;

		if (cw != NULL && CFGetTypeID(cw) == CFNumberGetTypeID()) {
			CFNumberGetValue(cw, kCFNumberSInt32Type, &w);
		}
		if (ch != NULL && CFGetTypeID(ch) == CFNumberGetTypeID()) {
			CFNumberGetValue(ch, kCFNumberSInt32Type, &h);
		}
		CFMutableDictionaryRef r = (CFMutableDictionaryRef)new_dict();

		put(r, "X", number_f(0));
		put(r, "Y", number_f(0));
		put(r, "Width", number_f(w));
		put(r, "Height", number_f(h));
		put(d, output_names[i], r);
	}
	return d;
}

/* ---- the frames ------------------------------------------------------------------------------------- */

struct render_job {
	const struct isp *isp;
	const struct redwood_camera_frame *f;
	const uint8_t *raw;
	CVPixelBufferRef pb;
	uint32_t format, width, height, pieces;
	bool still;                     /* the photograph: every pixel of the sensor (isp_render_still_nv12) */
};

static void
render_piece(void *context, size_t i)
{
	struct render_job *j = context;
	uint32_t rows = (j->height + j->pieces - 1) / j->pieces, first = (uint32_t)i * rows, end = first + rows;

	first &= ~1u;
	end = i + 1 == j->pieces ? j->height : end & ~1u;
	if (j->format == PF_BGRA) {
		isp_render_bgra(j->isp, j->f, j->raw, CVPixelBufferGetBaseAddress(j->pb), CVPixelBufferGetBytesPerRow(j->pb), j->width,
		    j->height, first, end);
	} else if (j->still) {
		isp_render_still_nv12(j->isp, j->f, j->raw, CVPixelBufferGetBaseAddressOfPlane(j->pb, 0),
		    CVPixelBufferGetBytesPerRowOfPlane(j->pb, 0), CVPixelBufferGetBaseAddressOfPlane(j->pb, 1),
		    CVPixelBufferGetBytesPerRowOfPlane(j->pb, 1), j->width, j->height, first, end,
		    j->format == PF_420V || j->format == PF_X420 || j->format == PF_X422);
	} else {
		isp_render_nv12(j->isp, j->f, j->raw, CVPixelBufferGetBaseAddressOfPlane(j->pb, 0), CVPixelBufferGetBytesPerRowOfPlane(j->pb, 0),
		    CVPixelBufferGetBaseAddressOfPlane(j->pb, 1), CVPixelBufferGetBytesPerRowOfPlane(j->pb, 1), j->width, j->height, first, end,
		    j->format == PF_420V || j->format == PF_X420 || j->format == PF_X422);
	}
}

static CVPixelBufferRef
output_buffer(struct output *out)
{
	CVPixelBufferPoolRef pool = NULL;
	CVPixelBufferRef pb = NULL;
	CFTypeRef value = out->config != NULL ? CFDictionaryGetValue(out->config, CFSTR("BufferPool")) : NULL;

	if (value != NULL && CFGetTypeID(value) == CVPixelBufferPoolGetTypeID()) {
		pool = (CVPixelBufferPoolRef)value;
	}
	if (pool == NULL) {
		if (!out->said_shape) {
			out->said_shape = true;
			say("%s: no pool of the graph's in the configuration: no pictures", out->name);
		}
		return NULL;
	}
	for (unsigned i = 0; CVPixelBufferPoolCreatePixelBuffer(NULL, pool, &pb) != kCVReturnSuccess && i < HELD; i++) {
		unsigned oldest = (out->held_next + i) % HELD;

		if (out->held[oldest] != NULL) {
			CVPixelBufferRelease(out->held[oldest]);
			out->held[oldest] = NULL;
		}
		if (!out->said_pool) {
			out->said_pool = true;
			say("%s: the graph's pool will not grow by %u: fewer pictures kept", out->name, HELD);
		}
	}
	if (pb == NULL) {
		if (out->refused++ % 300 == 0) {
			say("%s: the graph's pool has no buffer to spare (%llu frames so)", out->name,
			    (unsigned long long)out->refused);
		}
		return NULL;
	}
	return pb;
}

typedef void (^pixel_buffer_handler)(CVPixelBufferRef, CMTime);

static void
let_go(struct output *out)
{
	for (unsigned i = 0; i < HELD; i++) {
		if (out->held[i] != NULL) {
			CVPixelBufferRelease(out->held[i]);
			out->held[i] = NULL;
		}
	}
}

static void
md_put(CFMutableDictionaryRef m, int key, CFTypeRef value)
{
	if (md_key[key] != NULL && value != NULL) {
		CFDictionarySetValue(m, md_key[key], value);
	}
	if (value != NULL) {
		CFRelease(value);
	}
}

/* the frame's metadata, as H10ISP/H16ISP's stream gives them (see md_names) */
static CFDictionaryRef
frame_metadata(const struct isp *isp, const struct redwood_camera_frame *f, CFStringRef port, int af_status,
    bool af_locked, unsigned focus_pos, int64_t focus_cmdid)
{
	CFMutableDictionaryRef m;
	if (md_attachment == NULL) {
		return NULL;
	}
	m = (CFMutableDictionaryRef)new_dict();
	md_put(m, MD_PORT, CFRetain(port));
	md_put(m, MD_PTS, CMTimeCopyAsDictionary(CMClockMakeHostTimeFromSystemUnits(f->time), NULL));
	if (f->exposure_lines != 0 && f->line_ns != 0) {
		md_put(m, MD_EXPOSURE, number_f(f->exposure_lines * (double)f->line_ns / 1e9));
	}
	if (f->gain != 0 && f->gain_unity != 0) {
		md_put(m, MD_AGC, number_i((int64_t)((double)f->gain / f->gain_unity * 256 + 0.5)));
	}
	md_put(m, MD_ISP_DGAIN, number_i((int64_t)(isp->digital * 256 + 0.5)));
	if (f->frame_lines != 0 && f->line_ns != 0) {
		md_put(m, MD_FRAME_RATE, number_f(1e9 / ((double)f->frame_lines * f->line_ns)));
	}
	md_put(m, MD_ZOOM, number_f(isp->zoom));
	if (af_status >= 0) {
		md_put(m, MD_AFSTATUS, number_i(af_status));
		md_put(m, MD_AFLOCKED, CFRetain(af_locked ? kCFBooleanTrue : kCFBooleanFalse));
		md_put(m, MD_AFSTABLE, CFRetain(af_status == 2 ? kCFBooleanTrue : kCFBooleanFalse));
		md_put(m, MD_FOCUSPOS, number_i((int64_t)focus_pos));
		if (focus_cmdid != 0) {
			md_put(m, MD_FOCUSCMDID, number_i(focus_cmdid));
		}
		if (md_focus_peaks != NULL) {
			md_put(m, MD_FOCUSPEAKS, CFRetain(md_focus_peaks));
		}
	}
	return m;
}

static void
deliver(struct stream *s, struct output *out, const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw,
    CFDictionaryRef metadata)
{
	CVPixelBufferRef pb = output_buffer(out);
	uint32_t pf, width, height;

	if (pb == NULL) {
		return;
	}
	pf = CVPixelBufferGetPixelFormatType(pb);
	width = (uint32_t)CVPixelBufferGetWidth(pb);
	height = (uint32_t)CVPixelBufferGetHeight(pb);
	if (width == 0 || height == 0 ||
	    (pf != PF_420F && pf != PF_420V && pf != PF_X420 && pf != PF_X422 && pf != PF_XF20 && pf != PF_BGRA)) {
		if (out->delivered == 0 && out->said_shape == false) {
			out->said_shape = true;
			say("%s: %ux%u %c%c%c%c buffers are not for this ISP", out->name, width, height, pf >> 24, pf >> 16 & 255,
			    pf >> 8 & 255, pf & 255);
		}
		CVPixelBufferRelease(pb);
		return;
	}
	CVPixelBufferLockBaseAddress(pb, 0);

	bool is_still = strncmp(out->name, "StillImage", 10) == 0;
	struct render_job job = { isp, f, raw, pb, pf, width, height, 8, is_still && pf != PF_BGRA };
	uint64_t began = mach_absolute_time();

	dispatch_apply_f(job.pieces, dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0), &job, render_piece);
	double still_y = 0, still_cb = 0, still_cr = 0;

	if (job.still) {
		const uint8_t *yp = CVPixelBufferGetBaseAddressOfPlane(pb, 0), *cp = CVPixelBufferGetBaseAddressOfPlane(pb, 1);
		size_t ys = CVPixelBufferGetBytesPerRowOfPlane(pb, 0), cs = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
		unsigned n = 0;

		for (uint32_t y = 0; y + 1 < height; y += 16) {
			for (uint32_t x = 0; x + 1 < width; x += 16, n++) {
				still_y += yp[(size_t)y * ys + x];
				still_cb += cp[(size_t)(y / 2) * cs + (x & ~1u)];
				still_cr += cp[(size_t)(y / 2) * cs + (x & ~1u) + 1];
			}
		}
		if (n > 0) {
			still_y /= n;
			still_cb /= n;
			still_cr /= n;
		}
	}
	if (pf == PF_X420 || pf == PF_X422 || pf == PF_XF20) {
		uint8_t *y_base = CVPixelBufferGetBaseAddressOfPlane(pb, 0);
		size_t y_stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
		uint8_t *uv_base = CVPixelBufferGetBaseAddressOfPlane(pb, 1);
		size_t uv_stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);

		for (uint32_t y = 0; y < height; y++) {
			uint8_t *r8 = y_base + (size_t)y * y_stride;
			uint16_t *r16 = (uint16_t *)r8;

			for (int32_t x = (int32_t)width - 1; x >= 0; x--) {
				r16[x] = (uint16_t)r8[x] << 8;
			}
		}
		if (pf == PF_X422) {
			for (int32_t y = (int32_t)height - 1; y >= 0; y--) {
				const uint8_t *r8 = uv_base + (size_t)(y / 2) * uv_stride;
				uint16_t *r16 = (uint16_t *)(uv_base + (size_t)y * uv_stride);

				for (int32_t x = (int32_t)width - 1; x >= 0; x--) {
					r16[x] = (uint16_t)r8[x] << 8;
				}
			}
		} else {
			for (uint32_t y = 0; y < height / 2; y++) {
				uint8_t *r8 = uv_base + (size_t)y * uv_stride;
				uint16_t *r16 = (uint16_t *)r8;

				for (int32_t x = (int32_t)width - 1; x >= 0; x--) {
					r16[x] = (uint16_t)r8[x] << 8;
				}
			}
		}
	}
	if (job.still) {
		static mach_timebase_info_data_t tb;

		if (tb.denom == 0) {
			mach_timebase_info(&tb);
		}
		say("%s: %ux%u %c%c%c%c made of every pixel in %.0f ms; Y %.0f Cb %.0f Cr %.0f; exposure %u lines gain %.2fx, AE's tone curve %.2f",
		    out->name, width, height, pf >> 24, pf >> 16 & 255, pf >> 8 & 255, pf & 255,
		    (double)(mach_absolute_time() - began) * tb.numer / tb.denom / 1e6, still_y, still_cb, still_cr,
		    f->exposure_lines, f->gain_unity ? (double)f->gain / f->gain_unity : 0, isp->drc);
	}
	CVPixelBufferUnlockBaseAddress(pb, 0);
	CVBufferSetAttachments(pb, colour_attachments(), kCVAttachmentMode_ShouldPropagate);

	if (metadata != NULL) {
		CFMutableDictionaryRef m = CFDictionaryCreateMutableCopy(NULL, 0, metadata);

		if (is_still) {
			/* V53 DefaultSensorIDs: PortTypeBack = 0x0903, PortTypeBackSuperWide = 0x0972, PortTypeFrontSuperWide = 0x0914 */
			put(m, "SensorID", number_i32(s->camera->sensor == 1 ? 0x0903 : (s->camera->sensor == 3 ? 0x0972 : 0x0914)));
			put(m, "ExifOrientation", number_i32(6));
			put(m, "AWBRGain", number_i32((int32_t)(isp->wb[0] * 4096.0f + 0.5f)));
			put(m, "AWBGGain", number_i32(4096));
			put(m, "AWBBGain", number_i32((int32_t)(isp->wb[2] * 4096.0f + 0.5f)));
			if (s->last_lux >= 0 && isfinite(s->last_lux)) {
				put(m, "LuxLevel", number_f(s->last_lux));
			}
			if (s->last_cct > 0 && isfinite(s->last_cct)) {
				put(m, "CCT", number_f(s->last_cct));
			}
			if (s->still_redeye_wanted) {
				put(m, "RedEyeAuxiliaryImage", CFRetain(kCFBooleanTrue));
			}
			if (s->torch >= 0) {
				CFMutableDictionaryRef exif = (CFMutableDictionaryRef)new_dict();

				put(exif, "Flash", number_i32(s->flash_lit ? 1 : 16));
				put(m, "{Exif}", exif);
			}
		}
		CVBufferSetAttachment(pb, md_attachment, m, kCVAttachmentMode_ShouldPropagate);
		CFRelease(m);
	}

	CMTime pts = CMClockMakeHostTimeFromSystemUnits(f->time);

	((pixel_buffer_handler)out->handler)(pb, pts);
	if (!is_still) {
		if (out->held[out->held_next] != NULL) {
			CVPixelBufferRelease(out->held[out->held_next]);
		}
		out->held[out->held_next] = pb;
		out->held_next = (out->held_next + 1) % HELD;
	} else {
		CVPixelBufferRelease(pb);
	}
	if (out->delivered++ == 0) {
		say("%s: the first picture given (%ux%u %c%c%c%c)", out->name, width, height, pf >> 24, pf >> 16 & 255,
		    pf >> 8 & 255, pf & 255);
	}
}

static float
lux_index(const struct isp *isp, const struct redwood_camera_frame *f)
{
	if (f->exposure_lines == 0 || f->line_ns == 0 || f->gain == 0 || f->gain_unity == 0) {
		return NAN;
	}
	double exposure = f->exposure_lines * (double)f->line_ns / 1e9 * f->gain / f->gain_unity * isp->digital;

	return (float)(197 + 46 * log2(exposure > 1e-6 ? exposure / 0.0333 : 1e-6 / 0.0333));
}

static float
colour_temperature(const struct isp *isp)
{
	static const float ratio[3] = { 0.8f, 1.3f, 2.0f }, kelvin[3] = { 6500, 4000, 2850 };
	float r = isp->wb[0] > 0 ? isp->wb[2] / isp->wb[0] : 1, cct = isp_cct(isp);

	if (cct > 0) {
		return cct;
	}
	if (r <= ratio[0]) {
		return kelvin[0];
	}
	for (int i = 1; i < 3; i++) {
		if (r <= ratio[i]) {
			float t = logf(r / ratio[i - 1]) / logf(ratio[i] / ratio[i - 1]);

			return kelvin[i - 1] + t * (kelvin[i] - kelvin[i - 1]);
		}
	}
	return kelvin[2];
}

/* Contrast AF state machine (no-op when f->focus == REDWOOD_CAMERA_NO_FOCUS). */
enum { AF_WATCH, AF_STEADY, AF_SEARCH, AF_SETTLE };
#define AF_NEAR         16
#define AF_FAR          900
#define AF_LONG_MOVE    100

struct af {
	int             state;
	uint32_t        at;
	struct af_search search;
	uint32_t        pos[AF_POSITIONS];
	float           sharp[AF_POSITIONS];
	unsigned        next, best, below;
	float           sharpness, level;
	float           last_sharpness, last_level;
	unsigned        unlike, steady, steps;
	bool            now;
	float           sum_sharpness, sum_level;
	unsigned        measured;
	unsigned        lag;
	unsigned        skip;
	uint64_t        began;
};

static void
af_go(int device, struct af *af, uint32_t target)
{
	struct redwood_camera_command c = { .command = REDWOOD_CAMERA_FOCUS };
	uint32_t from = af->at;

	af->at = c.a = target < AF_NEAR ? AF_NEAR : target > AF_FAR ? AF_FAR : target;
	af->steps++;
	af->lag = 0;
	af->skip = (from > af->at ? from - af->at : af->at - from) > AF_LONG_MOVE ? 1 : 0;
	af->sum_sharpness = af->sum_level = 0;
	af->measured = 0;
	(void)write(device, &c, sizeof(c));
}

static void
af_search(int device, struct af *af)
{
	const struct af_search *p = &af->search;
	uint32_t first = AF_NEAR + p->position[0] * (AF_FAR - AF_NEAR) / 255,
	    last = AF_NEAR + p->position[p->count - 1] * (AF_FAR - AF_NEAR) / 255;
	bool backwards = (af->at > first ? af->at - first : first - af->at) > (af->at > last ? af->at - last : last - af->at);

	for (unsigned i = 0; i < p->count; i++) {
		af->pos[i] = AF_NEAR + p->position[backwards ? p->count - 1 - i : i] * (AF_FAR - AF_NEAR) / 255;
	}
	af->state = AF_SEARCH;
	af->next = af->best = af->below = 0;
	af->steps = 0;
	af->began = mach_absolute_time();
	af_go(device, af, af->pos[0]);
}

static uint32_t
af_peak(const struct af *af)
{
	unsigned b = af->best;

	if (!af->search.peak_prediction || b == 0 || b >= af->next) {
		return af->pos[b];
	}
	double x0 = af->pos[b - 1], x1 = af->pos[b], x2 = af->pos[b + 1];
	double y0 = af->sharp[b - 1], y1 = af->sharp[b], y2 = af->sharp[b + 1];
	double d = (x0 - x1) * (x0 - x2) * (x1 - x2);
	double a = (x2 * (y1 - y0) + x1 * (y0 - y2) + x0 * (y2 - y1)) / d;
	double bb = (x2 * x2 * (y0 - y1) + x1 * x1 * (y2 - y0) + x0 * x0 * (y1 - y2)) / d;

	if (a >= 0) {
		return af->pos[b];
	}
	double peak = -bb / (2 * a), lo = x0 < x2 ? x0 : x2, hi = x0 < x2 ? x2 : x0;

	return (uint32_t)(peak < lo ? lo : peak > hi ? hi : peak + 0.5);
}

static void
af_frame(int device, struct af *af, const struct redwood_camera_frame *f, const uint8_t *raw, const float window[4], bool locked)
{
	float level, sharpness;
	unsigned needed = f->gain >= 16 * f->gain_unity ? 2 : 1;

	if (f->focus == REDWOOD_CAMERA_NO_FOCUS) {
		return;
	}
	if (af->at == 0) {
		af->at = f->focus;
	}
	if (f->focus != af->at && af->lag < 4) {
		af->lag++;
		return;
	}
	af->lag = 0;
	if (af->skip > 0) {
		af->skip--;
		return;
	}
	sharpness = isp_sharpness(f, raw, window[0], window[1], window[2], window[3], &level);
	af->sum_sharpness += sharpness;
	af->sum_level += level;
	if (++af->measured < needed) {
		return;
	}
	sharpness = af->sum_sharpness / af->measured;
	level = af->sum_level / af->measured;
	af->sum_sharpness = af->sum_level = 0;
	af->measured = 0;
	switch (af->state) {
	case AF_WATCH:
		if (locked || (af->sharpness > 0 && sharpness > af->sharpness * 0.6f && level > af->level * 0.7f &&
		    level < af->level * 1.4f)) {
			af->unlike = 0;
			return;
		}
		if (af->sharpness > 0 && ++af->unlike < 30) {
			return;
		}
		af->state = AF_STEADY;
		af->steady = 0;
		af->last_sharpness = sharpness;
		af->last_level = level;
		return;
	case AF_STEADY:
		if (fabsf(sharpness - af->last_sharpness) < 0.15f * af->last_sharpness && fabsf(level - af->last_level) < 0.1f * af->last_level) {
			af->steady++;
		} else {
			af->steady = 0;
		}
		af->last_sharpness = sharpness;
		af->last_level = level;
		if (af->steady < 10 && !af->now) {
			return;
		}
		af->now = false;
		af_search(device, af);
		return;
	case AF_SEARCH: {
		const struct af_search *p = &af->search;

		say("focus: searched %u: sharpness %.4f level %.1f frame %llu", af->at, sharpness, level,
		    (unsigned long long)f->sequence);
		af->sharp[af->next] = sharpness;
		if (sharpness > af->sharp[af->best]) {
			af->best = af->next;
			af->below = 0;
		} else if (sharpness < af->sharp[af->best] * (1 - p->early_out_drop) && (af->best > 0 || p->early_out_at_start)) {
			af->below++;
		}
		if (af->next + 1 < p->count && !(p->early_out && af->below >= p->early_out_count)) {
			af_go(device, af, af->pos[++af->next]);
			return;
		}
		af->state = AF_SETTLE;
		af_go(device, af, af_peak(af));
		return;
	}
	case AF_SETTLE: {
		static mach_timebase_info_data_t tb;

		if (tb.denom == 0) {
			mach_timebase_info(&tb);
		}
		af->state = AF_WATCH;
		af->sharpness = sharpness;
		af->level = level;
		af->unlike = 0;
		say("focus: the lens at %u after %u moves in %.0f ms (sharpness %.3f, the best searched %.3f at %u)", af->at,
		    af->steps, (double)(mach_absolute_time() - af->began) * tb.numer / tb.denom / 1e6, sharpness,
		    af->sharp[af->best], af->pos[af->best]);
		return;
	}
	}
}

/* Optional per-sensor CCM/LSC tuning file under /redwood/fw/camera-<sensor>.isp. */
static void
load_tuning(struct isp *isp, uint32_t sensor)
{
	static const char *const names[] = { NULL, "ov50e40", "ov16a1q", "ov50d40" };
	char path[96];

	if (sensor >= sizeof(names) / sizeof(names[0]) || names[sensor] == NULL) {
		return;
	}
	snprintf(path, sizeof(path), "/redwood/fw/camera-%s.isp", names[sensor]);
	if (isp_load_tuning(isp, path)) {
		say("the %s's colour tuning from %s: %u colour matrices' lights, %u lens shadings'", names[sensor], path,
		    isp->tuning->ccm.lights, isp->tuning->lsc.lights);
	} else {
		say("no colour tuning for the %s (%s): identity CCM, no LSC", names[sensor], path);
		isp_set_ccm(isp, (const float[9]){ 1, 0, 0, 0, 1, 0, 0, 0, 1 });
		isp->lsc.on = false;
	}
}

struct flash_meter {
	unsigned frames;
	uint32_t lines, gain;
};

static bool
flash_wait_for_exposure(struct flash_meter *meter, const struct isp *isp, const struct redwood_camera_frame *f)
{
	const unsigned warmup = 2;
	if (++meter->frames <= warmup) {
		return true;
	}
	if (meter->frames == warmup + 1 && isp_ae_pending(isp, f)) {
		meter->lines = isp->asked_lines;
		meter->gain = isp->asked_gain;
	}
	return meter->lines != 0 && meter->frames <= warmup + ISP_AE_READBACK_FRAMES &&
	    (f->exposure_lines != meter->lines || f->gain != meter->gain);
}

static void *
worker(void *context)
{
	CMBaseObjectRef o = context;
	struct stream *s = stream_of(o);
	struct redwood_camera_profile profile;
	struct redwood_camera_capture capture;
	struct isp isp;
	struct flash_meter flash = { 0 };
	struct isp_stats st;
	uint8_t *buffer = NULL;
	size_t bytes = 0;
	uint32_t tuned_for = ~0u;
	float lux = -1, cct = -1;
	struct af af = { 0 };
	int device = camera_native_open(s->camera->sensor, &profile);

	pthread_setname_np("redwood-camera");
	if (device < 0) {
		say("no %s (%s): no frames", REDWOOD_CAMERA_DEVICE, strerror(errno));
		s->state = CAM_STREAM_FAULTED;
		return NULL;
	}
	bytes = sizeof(struct redwood_camera_frame) + (size_t)profile.stride * profile.height;
	buffer = malloc(bytes);
	if (buffer == NULL) {
		camera_native_stop(device);
		s->state = CAM_STREAM_FAULTED;
		return NULL;
	}
	unsigned consecutive_failures = 0;
	mach_timebase_info_data_t tb;
	uint64_t got = 0, pace_from = 0, longest = 0, work = 0, rendering = 0;
	uint32_t pace_frames = 0, skipped = 0, last_sequence = 0;

	mach_timebase_info(&tb);
	isp_init(&isp);
	while (s->state == CAM_STREAM_ACTIVE) {
		uint64_t asked = mach_absolute_time();

		if (camera_native_frame(device, &profile, buffer, bytes, &capture) < 0) {
			if (capture.state == REDWOOD_CAM_CAPTURE_FAILED && ++consecutive_failures <= 3) {
				say("transient capture error (%u/3): state %u flags %#x error %u (%s)",
				    consecutive_failures, capture.state, capture.flags, capture.error, strerror(errno));
				continue;
			}
			say("capture failed: state %u flags %#x error %u (%s)", capture.state, capture.flags,
			    capture.error, strerror(errno));
			break;
		}
		consecutive_failures = 0;

		const struct redwood_camera_frame *f = (const void *)buffer;
		uint64_t now = mach_absolute_time();

		if (got != 0 && now - got > longest) {
			longest = now - got;
		}
		if (got != 0 && (now - got) * tb.numer / tb.denom > 200000000ull) {
			say("frame %llu came %.0f ms after the one before: %.0f ms of it waiting for it",
			    (unsigned long long)f->sequence,
			    (now - got) * (double)tb.numer / tb.denom / 1e6,
			    (now - asked) * (double)tb.numer / tb.denom / 1e6);
		}
		if (last_sequence != 0 && f->sequence > last_sequence + 1) {
			skipped += (uint32_t)(f->sequence - last_sequence - 1);
		}
		last_sequence = (uint32_t)f->sequence;
		got = now;
		if (pace_from == 0) {
			pace_from = now;
		}
		const uint8_t *raw = buffer + f->header_bytes;
		struct redwood_camera_command c;
		uint64_t mark[5];

		isp_measure(&isp, f, raw, &st);
		isp_awb(&isp, &st);
		mark[0] = mach_absolute_time();
		if (f->sensor != tuned_for) {
			tuned_for = f->sensor;
			load_tuning(&isp, f->sensor);
		}
		float measured_lux = lux_index(&isp, f);
		if (isfinite(measured_lux)) {
			lux = lux < 0 ? measured_lux : lux * 0.9f + measured_lux * 0.1f;
		}
		cct = cct < 0 ? colour_temperature(&isp) : cct * 0.97f + colour_temperature(&isp) * 0.03f;
		if (lux >= 0) {
			isp_tune(&isp, lux, cct);
		}
		isp.zoom = s->zoom;
		isp.turned = s->camera->turned;
		pthread_mutex_lock(&s->lock);
		isp.bias = s->exposure_bias / 256.0f;
		pthread_mutex_unlock(&s->lock);
		mark[1] = mach_absolute_time();
		if (isp_ae(&isp, f, &st, &c)) {
			(void)write(device, &c, sizeof(c));
		}
		mark[2] = mach_absolute_time();
		bool af_now, af_locked;
		float af_win[4];
		pthread_mutex_lock(&s->lock);
		if (af.state != AF_SEARCH && af.state != AF_SETTLE) {
			af.search = s->af_search;
		}
		s->last_lux = lux;
		s->last_cct = cct;
		af_now = s->af_now;
		s->af_now = false;
		af_locked = s->af_locked;
		memcpy(af_win, s->af_window, sizeof(af_win));
		pthread_mutex_unlock(&s->lock);
		if (af_now) {
			af.state = AF_STEADY;
			af.now = true;
		}
		af_frame(device, &af, f, raw, af_win, af_locked);
		mark[3] = mach_absolute_time();
		s->frames++;

		int64_t focus_cmdid;
		pthread_mutex_lock(&s->lock);
		focus_cmdid = s->focus_cmdid;
		pthread_mutex_unlock(&s->lock);
		int af_status = f->focus == REDWOOD_CAMERA_NO_FOCUS ? -1 :
		    (af.state == AF_SEARCH || af.state == AF_SETTLE ? 1 : 2);
		CFDictionaryRef metadata = frame_metadata(&isp, f, s->port, af_status, af_locked, af.at, focus_cmdid);

		if (metadata != NULL) {
			pthread_mutex_lock(&s->metadata_lock);
			if (s->metadata != NULL) {
				CFRelease(s->metadata);
			}
			s->metadata = CFRetain(metadata);
			pthread_mutex_unlock(&s->metadata_lock);
		}
		pthread_mutex_lock(&s->lock);
		bool hold_still = false;
		if (s->stills_wanted > 0 && !s->still_redeye_wanted && s->still_flash_wanted && s->torch >= 0) {
			if (!s->flash_lit) {
				uint32_t full = 1000;

				if (write(s->torch, &full, sizeof(full)) == (ssize_t)sizeof(full)) {
					s->flash_lit = true;
					flash = (struct flash_meter){ 0 };
					hold_still = true;
					say("still flash lit (1000/1000) for photograph warmup");
				} else {
					s->still_flash_wanted = false;
					say("still flash write failed; delivering photograph without flash");
				}
			} else {
				hold_still = flash_wait_for_exposure(&flash, &isp, f);
			}
		}
		bool gave_still = false;
		uint64_t render_from = mach_absolute_time();

		for (int i = 0; s->state == CAM_STREAM_ACTIVE && i < OUTPUTS; i++) {
			struct output *out = &s->out[i];

			if (strcmp(out->name, "Depth") == 0 || strcmp(out->name, "IntermediateTap") == 0) {
				continue;
			}
			bool still = strncmp(out->name, "StillImage", 10) == 0;

			if (out->handler == NULL || out->config == NULL || !(out->enabled || i == 0)) {
				continue;
			}
			if (still && (s->stills_wanted == 0 || hold_still)) {
				continue;
			}
			deliver(s, out, &isp, f, raw, metadata);
			if (still) {
				gave_still = true;
			}
		}
		mark[4] = mach_absolute_time();
		rendering += mark[4] - render_from;
		if (gave_still && s->stills_wanted > 0) {
			s->stills_wanted--;
			s->still_redeye_wanted = false;
			if (s->stills_wanted == 0) {
				if (s->flash_lit && s->torch >= 0) {
					uint32_t dark = 0;

					(void)write(s->torch, &dark, sizeof(dark));
					say("still flash extinguished (0/1000) after photograph");
				}
				s->flash_lit = false;
				s->still_flash_wanted = false;
			}
			say("the photograph is given (%llu so far)", (unsigned long long)++s->stills_given);
		}
		pthread_mutex_unlock(&s->lock);
		if (metadata != NULL) {
			CFRelease(metadata);
		}
		work += mach_absolute_time() - got;
		if ((mach_absolute_time() - got) * tb.numer / tb.denom > 150000000ull) {
			double ms = (double)tb.numer / tb.denom / 1e6;

			say("frame %llu took %.0f ms here: measuring %.0f, tuning %.0f, AE %.0f, focus %.0f, giving pictures %.0f",
			    (unsigned long long)f->sequence, (mach_absolute_time() - got) * ms, (mark[0] - got) * ms,
			    (mark[1] - mark[0]) * ms, (mark[2] - mark[1]) * ms, (mark[3] - mark[2]) * ms,
			    (mark[4] - render_from) * ms);
		}
		if (++pace_frames == 300) {
			double ms = (double)tb.numer / tb.denom / 1e6;

			say("pace: %u frames in %.1f s, %u of the sensor's skipped; at most %.0f ms between two; %.1f ms each here (%.1f giving pictures)",
			    pace_frames, (got - pace_from) * ms / 1000, skipped, longest * ms, work * ms / pace_frames,
			    rendering * ms / pace_frames);
			pace_frames = skipped = 0;
			pace_from = got;
			longest = work = rendering = 0;
		}
		if (s->frames == 1 || s->frames == 10 || s->frames == 30 || s->frames == 60 || s->frames % 300 == 0) {
			say("frame %llu: s%u %ux%u RAW10, green %.0f above black; wb R %.2f B %.2f; exp=%u gain=%#x vts=%u focus=%#x dgain=%.2f",
			    (unsigned long long)f->sequence, f->sensor, f->width, f->height, st.mean[1], isp.wb[0], isp.wb[2],
			    f->exposure_lines, f->gain, f->frame_lines, f->focus, isp.digital);
		}
	}
	free(buffer);
	isp_destroy(&isp);
	camera_native_stop(device);
	pthread_mutex_lock(&s->lock);
	if (s->flash_lit && s->torch >= 0) {
		uint32_t dark = 0;

		(void)write(s->torch, &dark, sizeof(dark));
	}
	s->flash_lit = false;
	s->still_flash_wanted = false;
	s->still_redeye_wanted = false;
	pthread_mutex_unlock(&s->lock);
	if (s->state == CAM_STREAM_ACTIVE) {
		s->state = CAM_STREAM_FAULTED;
	}
	say("the frames stopped (%llu)", (unsigned long long)s->frames);
	return NULL;
}

/* Frames are read from the kernel from the graph's Start of a stream until its Stop. */
#define MAX_STREAMS 3
static CMBaseObjectRef all_streams[MAX_STREAMS];
static OSStatus stream_stop(CMBaseObjectRef o);

static OSStatus
stream_start(CMBaseObjectRef o)
{
	struct stream *s = stream_of(o);

	if (!s->profile.valid) {
		return ERR_NOT_AVAILABLE;
	}
	if (s->state == CAM_STREAM_FAULTED && s->worker_started) {
		pthread_join(s->worker, NULL);
		s->worker_started = false;
		s->state = CAM_STREAM_STOPPED;
	}
	if (s->state == CAM_STREAM_ACTIVE) {
		return 0;
	}
	for (int i = 0; i < MAX_STREAMS; i++) {
		if (all_streams[i] != NULL && all_streams[i] != o &&
		    stream_of(all_streams[i])->state != CAM_STREAM_STOPPED) {
			say("stream: the %s's frames stop for the %s's", stream_of(all_streams[i])->camera->name, s->camera->name);
			(void)stream_stop(all_streams[i]);
		}
	}
	s->state = CAM_STREAM_ACTIVE;
	s->frames = 0;
	say("stream: the graph starts the stream (format %d)", s->format_index);
	if (pthread_create(&s->worker, NULL, worker, o) != 0) {
		s->state = CAM_STREAM_STOPPED;
		return ERR_UNSUPPORTED;
	}
	s->worker_started = true;
	return 0;
}

static OSStatus
stream_stop(CMBaseObjectRef o)
{
	struct stream *s = stream_of(o);

	say("stream: stop (%llu frames, %llu pictures given)", (unsigned long long)s->frames,
	    (unsigned long long)s->out[0].delivered);
	pthread_mutex_lock(&s->lock);
	s->state = CAM_STREAM_STOPPED;
	for (int i = 0; i < OUTPUTS; i++) {
		let_go(&s->out[i]);
	}
	pthread_mutex_unlock(&s->lock);
	if (s->worker_started) {
		pthread_join(s->worker, NULL);
		s->worker_started = false;
	}
	pthread_mutex_lock(&s->lock);
	if (s->flash_lit && s->torch >= 0) {
		uint32_t dark = 0;

		(void)write(s->torch, &dark, sizeof(dark));
		s->flash_lit = false;
	}
	s->still_flash_wanted = false;
	s->still_redeye_wanted = false;
	s->stills_wanted = 0;
	pthread_mutex_unlock(&s->lock);
	return 0;
}

static void
add_absent(const void *key, const void *value, void *context)
{
	if (!CFDictionaryContainsKey(context, key)) {
		CFDictionarySetValue(context, key, value);
	}
}

static OSStatus
stream_add_attachments(CMBaseObjectRef o, CMSampleBufferRef sbuf, CFDictionaryRef options)
{
	struct stream *s = stream_of(o);
	static bool said;
	CVImageBufferRef image = sbuf != NULL ? CMSampleBufferGetImageBuffer(sbuf) : NULL;
	CFTypeRef ours = image != NULL && md_attachment != NULL ? CVBufferCopyAttachment(image, md_attachment, NULL) : NULL, theirs;
	CFMutableDictionaryRef m;

	if (!said) {
		said = true;
		say("stream: AddAttachmentsToSampleBuffer (options %s): the frames' metadata %s", options ? "given" : "none",
		    md_attachment != NULL ? "attached" : "NOT THERE");
	}
	if (md_attachment == NULL || sbuf == NULL) {
		if (ours != NULL) {
			CFRelease(ours);
		}
		return 0;
	}
	if (ours == NULL || CFGetTypeID(ours) != CFDictionaryGetTypeID()) {
		if (ours != NULL) {
			CFRelease(ours);
		}
		pthread_mutex_lock(&s->metadata_lock);
		ours = s->metadata != NULL ? CFDictionaryCreateMutableCopy(NULL, 0, s->metadata) : NULL;
		pthread_mutex_unlock(&s->metadata_lock);
	}
	if (ours == NULL) {
		return 0;
	}
	theirs = CMGetAttachment(sbuf, md_attachment, NULL);
	if (theirs == ours) {
		CFRelease(ours);
		return 0;
	}
	if (theirs != NULL && CFGetTypeID(theirs) == CFDictionaryGetTypeID()) {
		m = CFDictionaryCreateMutableCopy(NULL, 0, theirs);
		CFDictionaryApplyFunction(ours, add_absent, m);
	} else {
		m = (CFMutableDictionaryRef)CFRetain(ours);
	}
	CMSetAttachment(sbuf, md_attachment, m, kCMAttachmentMode_ShouldPropagate);
	CFRelease(m);
	CFRelease(ours);
	return 0;
}

static OSStatus
stream_invalidate(CMBaseObjectRef o)
{
	(void)stream_stop(o);
	return 0;
}

static void
stream_finalize(CMBaseObjectRef o)
{
	struct stream *s = stream_of(o);

	(void)stream_stop(o);
	for (int i = 0; i < MAX_STREAMS; i++) {
		if (all_streams[i] == o) {
			all_streams[i] = NULL;
		}
	}
	for (int i = 0; i < OUTPUTS; i++) {
		if (s->out[i].config) {
			CFRelease(s->out[i].config);
		}
		if (s->out[i].handler) {
			CFRelease(s->out[i].handler);
		}
	}
	if (s->formats) {
		CFRelease(s->formats);
	}
	if (s->supported) {
		CFRelease(s->supported);
	}
	if (s->face_config) {
		CFRelease(s->face_config);
	}
	if (s->meta_config) {
		CFRelease(s->meta_config);
	}
	if (s->metadata) {
		CFRelease(s->metadata);
	}
	if (s->torch >= 0) {
		close(s->torch);
	}
}

static CFStringRef
stream_description(CMBaseObjectRef o)
{
	return CFStringCreateWithFormat(NULL, NULL, CFSTR("<RedwoodCaptureStream: %s>"), stream_of(o)->camera->name);
}

static const struct base_class stream_base = {
	1, sizeof(struct stream), NULL, stream_invalidate, stream_finalize, stream_description, stream_copy_property, stream_set_property,
	NULL, NULL, NULL
};
static const struct stream_class stream_derived = { 2, stream_start, stream_stop, stream_add_attachments };
static const struct stream_vtable stream_vtable = { NULL, &stream_base, &stream_derived };

static CMBaseObjectRef
stream_create(CFAllocatorRef allocator, const struct camera *camera, CFStringRef port,
    const struct redwood_camera_profile *profile, int torch_fd)
{
	CMBaseObjectRef o = NULL;
	struct stream *s;

	if (derived_create(allocator, &stream_vtable, stream_class_id(), &o) != 0 || o == NULL) {
		say("the stream cannot be made");
		return NULL;
	}
	s = stream_of(o);
	memset(s, 0, sizeof(*s));
	pthread_mutex_init(&s->lock, NULL);
	pthread_mutex_init(&s->metadata_lock, NULL);
	s->torch = torch_fd;
	s->zoom = 1;
	s->exposure_bias = s->said_bias = 256;
	s->af_search = (struct af_search){ 13, { 13, 31, 48, 66, 86, 107, 128, 149, 171, 192, 213, 234, 255 }, true, 2, 56 / 256.0f,
		true, true };
	s->af_window[0] = s->af_window[1] = 0.3f;
	s->af_window[2] = s->af_window[3] = 0.7f;
	s->camera = camera;
	s->port = port;
	for (int i = 0; i < OUTPUTS; i++) {
		s->out[i].name = output_names[i];
	}

	if (profile != NULL && profile->valid) {
		s->profile = *profile;
		s->min_fps = s->max_fps = profile->fps_milli / 1000.0;
		s->formats = build_v53_stream_formats(profile->sensor, profile->width, profile->height,
		    s->max_fps, camera->field_of_view);
		CFMutableDictionaryRef sup = (CFMutableDictionaryRef)supported(stream_props,
		    sizeof(stream_props) / sizeof(stream_props[0]));

		if (torch_fd >= 0) {
			CFMutableDictionaryRef tprop = (CFMutableDictionaryRef)new_dict();

			put(tprop, "PropertyType", CFRetain(CFSTR("Number")));
			put(tprop, "ReadWriteStatus", CFRetain(CFSTR("ReadWrite")));
			put(sup, "TorchLevel", tprop);
		}
		s->supported = sup;
	} else {
		s->formats = CFArrayCreate(NULL, NULL, 0, &kCFTypeArrayCallBacks);
		s->supported = supported(torch_props, sizeof(torch_props) / sizeof(torch_props[0]));
	}
	return o;
}
