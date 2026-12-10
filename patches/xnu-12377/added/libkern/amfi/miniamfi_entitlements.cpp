/*
 * Entitlement queries for the AMFI stand-in (see miniamfi.c).
 *
 * The kernel asks AMFI whether a process holds an entitlement: a key in the
 * property list that is part of the program's code signature. The real kext
 * answers from its own validated copy. Here the list embedded in the
 * signature of the running program is read directly; nothing vouches for it,
 * in keeping with a kernel that checks no signatures at all. A program
 * without a signature has no entitlements.
 */

#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSCollectionIterator.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/c++/OSUnserialize.h>
#include <libkern/OSByteOrder.h>
#include <kern/cs_blobs.h>
#include <mach/kern_return.h>
#include <kern/kalloc.h>
#include <sys/errno.h>
#include <string.h>

extern "C" {
struct proc;
int cs_entitlements_blob_get(struct proc *p, void **out_start, size_t *out_length);

kern_return_t miniamfi_entitlement_boolean(struct proc *proc, const char *name);
kern_return_t miniamfi_entitlement_string(struct proc *proc, const char *name, const char *value);
kern_return_t miniamfi_entitlement_object(struct proc *proc, const char *name, void **object);
int miniamfi_copy_der_entitlements(struct proc *proc, void **out_start, size_t *out_length);
int miniamfi_copy_teamid(struct proc *proc, char *out_buf, size_t out_size);
bool rw_minimac_extract_teamid(const char *team_ent, const char *app_id_ent,
    char *out_buf, size_t out_size);
}

/* The entitlements of a process as a dictionary, or NULL; the caller releases it. */
static OSDictionary *
copy_entitlements(struct proc *proc)
{
	void *start = NULL;
	size_t length = 0, text_length;
	OSObject *parsed;
	OSDictionary *dict;
	char *text;

	if (proc == NULL || cs_entitlements_blob_get(proc, &start, &length) != 0 || start == NULL ||
	    length <= sizeof(CS_GenericBlob)) {
		return NULL;
	}
	/*
	 * The blob is a header followed by the text of an XML property list.
	 * The parser wants that text terminated, which in the blob it is not.
	 */
	text_length = length - sizeof(CS_GenericBlob);
	text = (char *)kalloc_data(text_length + 1, Z_WAITOK);
	if (text == NULL) {
		return NULL;
	}
	memcpy(text, ((const CS_GenericBlob *)start)->data, text_length);
	text[text_length] = '\0';
	parsed = OSUnserializeXML(text, NULL);
	kfree_data(text, text_length + 1);

	dict = OSDynamicCast(OSDictionary, parsed);
	if (dict == NULL && parsed != NULL) {
		parsed->release();
	}
	return dict;
}

kern_return_t
miniamfi_entitlement_boolean(struct proc *proc, const char *name)
{
	OSDictionary *entitlements = copy_entitlements(proc);
	kern_return_t result = KERN_NOT_FOUND;

	if (entitlements != NULL) {
		if (entitlements->getObject(name) == kOSBooleanTrue) {
			result = KERN_SUCCESS;
		}
		entitlements->release();
	}
	return result;
}

/* True if the entitlement is that string, or an array that contains it. */
kern_return_t
miniamfi_entitlement_string(struct proc *proc, const char *name, const char *value)
{
	OSDictionary *entitlements = copy_entitlements(proc);
	kern_return_t result = KERN_NOT_FOUND;

	if (entitlements != NULL) {
		OSObject *object = entitlements->getObject(name);
		OSString *string = OSDynamicCast(OSString, object);
		OSArray *array = OSDynamicCast(OSArray, object);

		if (string != NULL && string->isEqualTo(value)) {
			result = KERN_SUCCESS;
		}
		for (unsigned int i = 0; array != NULL && i < array->getCount(); i++) {
			string = OSDynamicCast(OSString, array->getObject(i));
			if (string != NULL && string->isEqualTo(value)) {
				result = KERN_SUCCESS;
			}
		}
		entitlements->release();
	}
	return result;
}

/* The value itself, retained, as IOKit wants it. */
kern_return_t
miniamfi_entitlement_object(struct proc *proc, const char *name, void **object)
{
	OSDictionary *entitlements = copy_entitlements(proc);
	OSObject *value = NULL;

	if (entitlements != NULL) {
		value = entitlements->getObject(name);
		if (value != NULL) {
			value->retain();
		}
		entitlements->release();
	}
	*object = value;
	return value != NULL ? KERN_SUCCESS : KERN_NOT_FOUND;
}

/* ---- CoreEntitlements DER v1 synthesis for XML-only ad-hoc binaries (ldid -S) ---- */

static size_t
der_len_bytes(size_t n)
{
	if (n < 0x80) {
		return 1;
	}
	if (n < 0x100) {
		return 2;
	}
	if (n < 0x10000) {
		return 3;
	}
	return 4;
}

static size_t
der_tlv_size(size_t body_len)
{
	return 1 + der_len_bytes(body_len) + body_len;
}

static uint8_t *
der_emit_hdr(uint8_t *p, uint8_t tag, size_t n)
{
	*p++ = tag;
	if (n < 0x80) {
		*p++ = (uint8_t)n;
	} else if (n < 0x100) {
		*p++ = 0x81;
		*p++ = (uint8_t)n;
	} else if (n < 0x10000) {
		*p++ = 0x82;
		*p++ = (uint8_t)(n >> 8);
		*p++ = (uint8_t)(n & 0xff);
	} else {
		*p++ = 0x83;
		*p++ = (uint8_t)(n >> 16);
		*p++ = (uint8_t)((n >> 8) & 0xff);
		*p++ = (uint8_t)(n & 0xff);
	}
	return p;
}

static size_t
der_int_bytes(int64_t v, uint8_t out[9])
{
	uint64_t u = (uint64_t)v;
	uint8_t tmp[8];
	unsigned start = 0;

	for (int i = 7; i >= 0; i--) {
		tmp[i] = (uint8_t)(u & 0xff);
		u >>= 8;
	}
	while (start < 7) {
		if (tmp[start] == 0x00 && (tmp[start + 1] & 0x80) == 0) {
			start++;
		} else if (tmp[start] == 0xff && (tmp[start + 1] & 0x80) != 0) {
			start++;
		} else {
			break;
		}
	}
	size_t n = 8 - start;
	memcpy(out, tmp + start, n);
	return n;
}

static bool
der_measure_or_write(const OSObject *obj, uint8_t **cursor, size_t *size_out, unsigned depth)
{
	if (obj == NULL || depth > 8) {
		return false;
	}
	if (obj == kOSBooleanTrue || obj == kOSBooleanFalse) {
		if (cursor != NULL) {
			uint8_t *p = *cursor;
			p[0] = 0x01;
			p[1] = 0x01;
			p[2] = (obj == kOSBooleanTrue) ? 0xff : 0x00;
			*cursor = p + 3;
		}
		*size_out = 3;
		return true;
	}
	if (const OSString *str = OSDynamicCast(OSString, obj)) {
		const char *s = str->getCStringNoCopy();
		size_t slen = s != NULL ? strlen(s) : 0;
		if (cursor != NULL) {
			uint8_t *p = der_emit_hdr(*cursor, 0x0c, slen);
			if (slen > 0) {
				memcpy(p, s, slen);
			}
			*cursor = p + slen;
		}
		*size_out = der_tlv_size(slen);
		return true;
	}
	if (const OSNumber *num = OSDynamicCast(OSNumber, obj)) {
		uint8_t ibuf[9];
		size_t ilen = der_int_bytes((int64_t)num->unsigned64BitValue(), ibuf);
		if (cursor != NULL) {
			uint8_t *p = der_emit_hdr(*cursor, 0x02, ilen);
			memcpy(p, ibuf, ilen);
			*cursor = p + ilen;
		}
		*size_out = der_tlv_size(ilen);
		return true;
	}
	if (const OSData *dat = OSDynamicCast(OSData, obj)) {
		size_t dlen = dat->getLength();
		const void *bytes = dat->getBytesNoCopy();
		if (cursor != NULL) {
			uint8_t *p = der_emit_hdr(*cursor, 0x04, dlen);
			if (dlen > 0 && bytes != NULL) {
				memcpy(p, bytes, dlen);
			}
			*cursor = p + dlen;
		}
		*size_out = der_tlv_size(dlen);
		return true;
	}
	if (const OSArray *arr = OSDynamicCast(OSArray, obj)) {
		unsigned int cnt = arr->getCount();
		size_t body = 0;
		for (unsigned int i = 0; i < cnt; i++) {
			size_t elem_sz = 0;
			if (!der_measure_or_write(arr->getObject(i), NULL, &elem_sz, depth + 1)) {
				return false;
			}
			body += elem_sz;
		}
		if (cursor != NULL) {
			uint8_t *p = der_emit_hdr(*cursor, 0x30, body);
			for (unsigned int i = 0; i < cnt; i++) {
				size_t elem_sz = 0;
				if (!der_measure_or_write(arr->getObject(i), &p, &elem_sz, depth + 1)) {
					return false;
				}
			}
			*cursor = p;
		}
		*size_out = der_tlv_size(body);
		return true;
	}
	if (const OSDictionary *dict = OSDynamicCast(OSDictionary, obj)) {
		unsigned int cnt = dict->getCount();
		if (cnt > 256) {
			return false;
		}
		const OSSymbol **keys = cnt > 0 ? (const OSSymbol **)kalloc_data(cnt * sizeof(*keys), (zalloc_flags_t)(Z_WAITOK | Z_ZERO)) : NULL;
		if (cnt > 0 && keys == NULL) {
			return false;
		}
		unsigned int nkeys = 0;
		OSCollectionIterator *it = OSCollectionIterator::withCollection(dict);
		if (it == NULL && cnt > 0) {
			kfree_data(keys, cnt * sizeof(*keys));
			return false;
		}
		if (it != NULL) {
			while (OSObject *ko = it->getNextObject()) {
				const OSSymbol *sym = OSDynamicCast(OSSymbol, ko);
				if (sym != NULL && nkeys < cnt) {
					keys[nkeys++] = sym;
				}
			}
			it->release();
		}
		/* Sort keys in ascending UTF-8 byte order as required by CoreEntitlements DER v1. */
		for (unsigned int i = 1; i < nkeys; i++) {
			const OSSymbol *cur = keys[i];
			const char *cs = cur->getCStringNoCopy();
			unsigned int j = i;
			while (j > 0) {
				const char *ps = keys[j - 1]->getCStringNoCopy();
				if (strcmp(ps ? ps : "", cs ? cs : "") <= 0) {
					break;
				}
				keys[j] = keys[j - 1];
				j--;
			}
			keys[j] = cur;
		}

		size_t body = 0;
		bool ok = true;
		for (unsigned int i = 0; i < nkeys; i++) {
			const char *ks = keys[i]->getCStringNoCopy();
			size_t klen = ks ? strlen(ks) : 0;
			size_t vsz = 0;
			if (!der_measure_or_write(dict->getObject(keys[i]), NULL, &vsz, depth + 1)) {
				ok = false;
				break;
			}
			size_t pair_body = der_tlv_size(klen) + vsz;
			body += der_tlv_size(pair_body);
		}
		if (ok && cursor != NULL) {
			uint8_t *p = der_emit_hdr(*cursor, 0xb0, body);
			for (unsigned int i = 0; i < nkeys; i++) {
				const char *ks = keys[i]->getCStringNoCopy();
				size_t klen = ks ? strlen(ks) : 0;
				size_t vsz = 0;
				if (!der_measure_or_write(dict->getObject(keys[i]), NULL, &vsz, depth + 1)) {
					ok = false;
					break;
				}
				size_t pair_body = der_tlv_size(klen) + vsz;
				p = der_emit_hdr(p, 0x30, pair_body);
				p = der_emit_hdr(p, 0x0c, klen);
				if (klen > 0) {
					memcpy(p, ks, klen);
					p += klen;
				}
				if (!der_measure_or_write(dict->getObject(keys[i]), &p, &vsz, depth + 1)) {
					ok = false;
					break;
				}
			}
			*cursor = p;
		}
		if (keys != NULL) {
			kfree_data(keys, cnt * sizeof(*keys));
		}
		if (!ok) {
			return false;
		}
		*size_out = der_tlv_size(body);
		return true;
	}
	return false;
}

/*
 * Synthesize a CS_GenericBlob (CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xfade7172) from the
 * process's XML entitlements dictionary when no native slot-7 DER blob is present.
 * Caller frees *out_start of *out_length bytes via kfree_data().
 */
int
miniamfi_copy_der_entitlements(struct proc *proc, void **out_start, size_t *out_length)
{
	OSDictionary *dict = copy_entitlements(proc);
	size_t dict_der_sz = 0;

	*out_start = NULL;
	*out_length = 0;
	if (dict == NULL) {
		return EINVAL;
	}
	if (!der_measure_or_write(dict, NULL, &dict_der_sz, 0) || dict_der_sz > 65536) {
		dict->release();
		return EINVAL;
	}
	/* Outer CE DER v1 container: [APPLICATION 16] (0x70) { INTEGER 1 (02 01 01), dict_der } */
	size_t app_body = 3 + dict_der_sz;
	size_t der_total = der_tlv_size(app_body);
	size_t blob_total = sizeof(CS_GenericBlob) + der_total;

	uint8_t *buf = (uint8_t *)kalloc_data(blob_total, (zalloc_flags_t)(Z_WAITOK | Z_ZERO));
	if (buf == NULL) {
		dict->release();
		return ENOMEM;
	}
	CS_GenericBlob *hdr = (CS_GenericBlob *)buf;
	hdr->magic = OSSwapHostToBigInt32(CSMAGIC_EMBEDDED_DER_ENTITLEMENTS);
	hdr->length = OSSwapHostToBigInt32((uint32_t)blob_total);

	uint8_t *p = buf + sizeof(CS_GenericBlob);
	p = der_emit_hdr(p, 0x70, app_body);
	p[0] = 0x02;
	p[1] = 0x01;
	p[2] = 0x01;
	p += 3;
	size_t written_dict = 0;
	if (!der_measure_or_write(dict, &p, &written_dict, 0) || (size_t)(p - buf) != blob_total) {
		dict->release();
		kfree_data(buf, blob_total);
		return EINVAL;
	}
	dict->release();
	*out_start = buf;
	*out_length = blob_total;
	return 0;
}

/*
 * Fallback TeamIdentifier resolution for third-party App Store binaries whose
 * re-signed CodeDirectory carries teamOffset == 0 (ldid 2.1.5 lacks -T).
 * Reads "com.apple.developer.team-identifier" (preferred) or the 10-char
 * TeamID prefix of "application-identifier" from the process's embedded
 * entitlements XML, validates via MiniSandboxPolicyCore, and copies into out_buf.
 */
int
miniamfi_copy_teamid(struct proc *proc, char *out_buf, size_t out_size)
{
	if (proc == NULL || out_buf == NULL || out_size < 2) {
		return EINVAL;
	}
	out_buf[0] = '\0';

	OSDictionary *dict = copy_entitlements(proc);
	if (dict == NULL) {
		return ENOENT;
	}

	const char *team_str = NULL;
	const char *appid_str = NULL;
	if (const OSString *s = OSDynamicCast(OSString, dict->getObject("com.apple.developer.team-identifier"))) {
		team_str = s->getCStringNoCopy();
	}
	if (const OSString *s = OSDynamicCast(OSString, dict->getObject("application-identifier"))) {
		appid_str = s->getCStringNoCopy();
	}

	bool ok = rw_minimac_extract_teamid(team_str, appid_str, out_buf, out_size);
	dict->release();
	return ok ? 0 : ENOENT;
}
