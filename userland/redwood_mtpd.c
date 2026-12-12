/* SPDX-License-Identifier: MIT
 * redwood_mtpd.c -- Pure-C, zero-power, event-driven USB MTP 1.1 / PTP Responder for NX789J iOS 26.6.2.
 *
 * Architecture:
 *   - Strictly event-driven blocking on /dev/redwood-mtp (0.0% CPU / 0 wakeups/s when idle).
 *   - Zero private Apple frameworks (standard POSIX / libSystem only), zero floating-point (FP_ARITH=0).
 *   - Full Windows 11 WpdMtp.dll & macOS Image Capture / OpenMTP command set:
 *       GetDeviceInfo (0x1001), OpenSession (0x1002), CloseSession (0x1003),
 *       GetStorageIDs (0x1004), GetStorageInfo (0x1005), GetNumObjects (0x1006),
 *       GetObjectHandles (0x1007), GetObjectInfo (0x1008), GetObject (0x1009),
 *       GetThumb (0x100A), DeleteObject (0x100B), SendObjectInfo (0x100C),
 *       SendObject (0x100D), GetDevicePropDesc (0x1014), GetDevicePropValue (0x1015),
 *       GetPartialObject (0x101B), GetObjectPropsSupported (0x9801),
 *       GetObjectPropDesc (0x9802), GetObjectPropValue (0x9803), GetObjectPropList (0x9805).
 *   - Strict triple-storage sandbox:
 *       0x00010001 -> /private/var/mobile/Media/DCIM
 *       0x00010002 -> /private/var/mobile/Media/Downloads
 *       0x00010003 -> iOS "On My iPhone" (dynamically discovered group.com.apple.FileProvider.LocalStorage/File Provider Storage)
 *     Rejects path traversal ("..", "/", "\\", NUL, control chars), skips symlinks (lstat + O_NOFOLLOW),
 *     canonicalizes parent paths with realpath(), never exposes "/", and preserves root owner uid:gid (mobile:mobile).
 *   - Constant-memory 128 KiB coalesced streaming I/O for GB-scale videos, >4 GiB 0xFFFFFFFF
 *     container framing, and exact 512B/1024B Bulk ZLP + container boundary sync via RWMTP_IOC_TX_SYNC.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef __APPLE__
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#endif
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__APPLE__) && !defined(RWMTPD_HOST_TEST)
#include <sys/event.h>
#endif
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define RWMTP_USERSPACE 1
#include "redwood_usb_mtp.h"

/* ---- MTP / PTP 1.1 Protocol Constants ---- */
#define MTP_CONTAINER_CMD               0x0001u
#define MTP_CONTAINER_DATA              0x0002u
#define MTP_CONTAINER_RESP              0x0003u
#define MTP_CONTAINER_EVENT             0x0004u
#define MTP_HDR_BYTES                   12u
#define MTP_MAX_CMD_BYTES               32u
#define MTP_MAX_OBJINFO_BYTES           65536u
#define MTP_STREAM_CHUNK_BYTES          131072u
#define MTP_MAX_HANDLES                 65536u
#define MTP_MAX_DEPTH                   32u
#define MTP_MAX_EVENTS_PER_SCAN         64u
#define MTP_EXIF_SCAN_MAX               65536u
#define MTP_WATCH_MAX_DIRS              64u
#define MTP_STAGING_TMP_PREFIX          ".mtpd_tmp_"
#define MTP_STAGING_TMP_PREFIX_LEN      10u

/* Operation Codes */
#define MTP_OP_GET_DEVICE_INFO          0x1001u
#define MTP_OP_OPEN_SESSION             0x1002u
#define MTP_OP_CLOSE_SESSION            0x1003u
#define MTP_OP_GET_STORAGE_IDS          0x1004u
#define MTP_OP_GET_STORAGE_INFO         0x1005u
#define MTP_OP_GET_NUM_OBJECTS          0x1006u
#define MTP_OP_GET_OBJECT_HANDLES       0x1007u
#define MTP_OP_GET_OBJECT_INFO          0x1008u
#define MTP_OP_GET_OBJECT               0x1009u
#define MTP_OP_GET_THUMB                0x100Au
#define MTP_OP_DELETE_OBJECT            0x100Bu
#define MTP_OP_SEND_OBJECT_INFO         0x100Cu
#define MTP_OP_SEND_OBJECT              0x100Du
#define MTP_OP_RESET_DEVICE             0x1010u
#define MTP_OP_GET_DEVICE_PROP_DESC     0x1014u
#define MTP_OP_GET_DEVICE_PROP_VALUE    0x1015u
#define MTP_OP_GET_PARTIAL_OBJECT       0x101Bu
#define MTP_OP_GET_PARTIAL_OBJECT_64    0x95C1u
#define MTP_OP_GET_OBJ_PROPS_SUPPORTED  0x9801u
#define MTP_OP_GET_OBJ_PROP_DESC        0x9802u
#define MTP_OP_GET_OBJ_PROP_VALUE       0x9803u
#define MTP_OP_SET_OBJ_PROP_VALUE       0x9804u
#define MTP_OP_GET_OBJ_PROP_LIST        0x9805u

/* Event Codes (PIMA 15740 / MTP 1.1) */
#define MTP_EV_OBJECT_ADDED             0x4002u
#define MTP_EV_OBJECT_REMOVED           0x4003u
#define MTP_EV_STORE_ADDED              0x4004u
#define MTP_EV_STORE_REMOVED            0x4005u
#define MTP_EV_OBJECT_INFO_CHANGED      0x4007u

/* Response Codes */
#define MTP_RESP_OK                     0x2001u
#define MTP_RESP_GENERAL_ERROR          0x2002u
#define MTP_RESP_SESSION_NOT_OPEN       0x2003u
#define MTP_RESP_INVALID_TXID           0x2004u
#define MTP_RESP_OP_NOT_SUPPORTED       0x2005u
#define MTP_RESP_PARAM_NOT_SUPPORTED    0x2006u
#define MTP_RESP_INCOMPLETE_TRANSFER    0x2007u
#define MTP_RESP_INVALID_STORAGE_ID     0x2008u
#define MTP_RESP_INVALID_OBJECT_HANDLE  0x2009u
#define MTP_RESP_DEV_PROP_NOT_SUPP      0x200Au
#define MTP_RESP_STORE_FULL             0x200Cu
#define MTP_RESP_ACCESS_DENIED          0x200Fu
#define MTP_RESP_NO_THUMBNAIL           0x2010u
#define MTP_RESP_PARTIAL_DELETION       0x2012u
#define MTP_RESP_NO_VALID_OBJECT_INFO   0x2018u
#define MTP_RESP_INVALID_PARAMETER      0x201Du
#define MTP_RESP_SESSION_ALREADY_OPEN   0x201Eu
#define MTP_RESP_TX_CANCELLED           0x201Fu
#define MTP_RESP_SPEC_BY_FORMAT_UNSUPP  0x2014u
#define MTP_RESP_INVALID_OBJ_PROP_CODE  0xA801u
#define MTP_RESP_INVALID_OBJ_PROP_FMT   0xA802u
#define MTP_RESP_INVALID_PARENT_OBJECT  0x201Au
#define MTP_RESP_OBJ_PROP_NOT_SUPP      0xA80Au

/* Object Format Codes */
#define MTP_FMT_UNDEFINED               0x3000u
#define MTP_FMT_ASSOCIATION             0x3001u
#define MTP_FMT_TEXT                    0x3004u
#define MTP_FMT_WAV                     0x3008u
#define MTP_FMT_MP3                     0x3009u
#define MTP_FMT_MOV                     0x300Du
#define MTP_FMT_EXIF_JPEG               0x3801u
#define MTP_FMT_PNG                     0x380Bu
#define MTP_FMT_HEIF                    0x3812u
#define MTP_FMT_MP4                     0xB982u

/* Device Property Codes */
#define MTP_DPROP_BATTERY_LEVEL         0x5001u
#define MTP_DPROP_FRIENDLY_NAME         0xD402u

/* Object Property Codes */
#define MTP_OPROP_STORAGE_ID            0xDC01u
#define MTP_OPROP_OBJECT_FORMAT         0xDC02u
#define MTP_OPROP_PROTECTION_STATUS     0xDC03u
#define MTP_OPROP_OBJECT_SIZE           0xDC04u
#define MTP_OPROP_OBJECT_FILENAME       0xDC07u
#define MTP_OPROP_DATE_CREATED          0xDC08u
#define MTP_OPROP_DATE_MODIFIED         0xDC09u
#define MTP_OPROP_PARENT_OBJECT         0xDC0Bu
#define MTP_OPROP_PERSISTENT_UID        0xDC41u
#define MTP_OPROP_NAME                  0xDC44u

/* MTP Data Types */
#define MTP_TYPE_UINT8                  0x0002u
#define MTP_TYPE_UINT16                 0x0004u
#define MTP_TYPE_UINT32                 0x0006u
#define MTP_TYPE_UINT64                 0x0008u
#define MTP_TYPE_UINT128                0x000Au
#define MTP_TYPE_STR                    0xFFFFu

/* Triple Storage IDs (DCIM + Downloads + iOS "On My iPhone" File Provider Storage) */
#define MTP_STORAGE_DCIM                0x00010001u
#define MTP_STORAGE_DOWNLOADS           0x00010002u
#define MTP_STORAGE_FILES               0x00010003u
#define MTP_NUM_STORAGES                3u
#define MTP_DEFAULT_APPGROUP_ROOT       "/private/var/mobile/Containers/Shared/AppGroup"
#define MTP_LOCAL_FP_GROUP_ID           "group.com.apple.FileProvider.LocalStorage"
#define MTP_LOCAL_FP_SUBDIR             "File Provider Storage"
#define MTP_MCM_META_FILENAME           ".com.apple.mobile_container_manager.metadata.plist"
#define MTP_MCM_META_MAX_BYTES          65536u

/* ---- Transport Abstraction (kernel /dev/redwood-mtp or host mock) ---- */
struct mtpd_transport {
	void *ctx;
	ssize_t (*read_fn)(void *ctx, void *buf, size_t len);
	ssize_t (*write_fn)(void *ctx, const void *buf, size_t len);
	int (*tx_sync_fn)(void *ctx, uint32_t send_zlp, uint32_t timeout_ms);
	int (*flush_fn)(void *ctx);
	int (*get_status_fn)(void *ctx, struct rwmtp_status *out);
	int (*send_event_fn)(void *ctx, const void *buf, size_t len);
};

struct mtpd_storage {
	uint32_t id;
	char root_cfg[PATH_MAX];
	char root_real[PATH_MAX];
	char desc[64];
	char label[32];
	uint8_t root_ready;
	uint8_t auto_create_root;
	uint8_t has_owner;
	uid_t   owner_uid;
	gid_t   owner_gid;
};

struct mtpd_obj {
	uint32_t handle;
	uint32_t storage_id;
	uint32_t parent_handle;
	uint16_t format;
	uint8_t  is_dir;
	uint8_t  children_scanned;
	uint8_t  deleted;
	uint64_t size;
	int64_t  mtime;
	int64_t  ctime;
	char    *name;
	char    *full_path;
};

struct mtpd_ctx {
	struct mtpd_transport io;
	struct mtpd_storage storages[MTP_NUM_STORAGES];
	char appgroup_scan_root[PATH_MAX];
	char friendly_name[64];
	char serial_str[32];
	uint32_t max_packet;

	pthread_mutex_t lock;
	uint8_t  lock_init;
	uint8_t  session_open;
	uint32_t session_id;

	struct mtpd_obj *objs;
	uint32_t obj_count;
	uint32_t obj_cap;
	uint8_t  root_scanned[MTP_NUM_STORAGES];

	/* Staged SendObjectInfo -> SendObject state */
	uint8_t  pending_send;
	uint8_t  pending_existed;
	uint32_t pending_handle;
	uint32_t pending_storage_id;
	uint32_t pending_parent_handle;
	uint16_t pending_format;
	uint64_t pending_size;
	char     pending_name[256];
	char     pending_path[PATH_MAX];

	/* Incremental event push telemetry (strict 0 Hz idle via kqueue on Darwin) */
	uint64_t events_sent;
	uint64_t events_dropped;
#if defined(__APPLE__) && !defined(RWMTPD_HOST_TEST)
	int       kq_fd;
	pthread_t watch_thread;
	uint8_t   watch_started;
	uint8_t   watch_stop;
#endif

	/* Constant-memory streaming I/O buffer (128 KiB, main command thread only) */
	uint8_t  stream_buf[MTP_STREAM_CHUNK_BYTES];
};

static inline void mtpd_lock(struct mtpd_ctx *ctx)
{
	if (ctx && ctx->lock_init) (void)pthread_mutex_lock(&ctx->lock);
}

static inline void mtpd_unlock(struct mtpd_ctx *ctx)
{
	if (ctx && ctx->lock_init) (void)pthread_mutex_unlock(&ctx->lock);
}

static void mtpd_watcher_kick(struct mtpd_ctx *ctx);

/* ---- Little-Endian Wire Helpers ---- */
static inline uint16_t rd_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] |
	       ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
}

static inline void wr_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static inline void wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static inline void wr_le64(uint8_t *p, uint64_t v)
{
	wr_le32(p + 0u, (uint32_t)(v & 0xffffffffu));
	wr_le32(p + 4u, (uint32_t)(v >> 32));
}

/* ---- Growable Memory Buffer for Variable-Length MTP Datasets ---- */
struct mtpd_buf {
	uint8_t *data;
	size_t   len;
	size_t   cap;
	int      oom;
};

static void mbuf_init(struct mtpd_buf *b)
{
	b->data = NULL;
	b->len = 0u;
	b->cap = 0u;
	b->oom = 0;
}

static void mbuf_free(struct mtpd_buf *b)
{
	free(b->data);
	b->data = NULL;
	b->len = 0u;
	b->cap = 0u;
	b->oom = 0;
}

static int mbuf_reserve(struct mtpd_buf *b, size_t extra)
{
	if (b->oom) return 0;
	if (extra > (SIZE_MAX / 2u) - b->len) {
		b->oom = 1;
		return 0;
	}
	size_t need = b->len + extra;
	if (need <= b->cap) return 1;
	size_t new_cap = b->cap ? b->cap : 1024u;
	while (new_cap < need) {
		if (new_cap > (16u * 1024u * 1024u)) {
			b->oom = 1;
			return 0;
		}
		new_cap *= 2u;
	}
	uint8_t *np = (uint8_t *)realloc(b->data, new_cap);
	if (!np) {
		b->oom = 1;
		return 0;
	}
	b->data = np;
	b->cap = new_cap;
	return 1;
}

static void mbuf_put_u8(struct mtpd_buf *b, uint8_t v)
{
	if (!mbuf_reserve(b, 1u)) return;
	b->data[b->len++] = v;
}

static void mbuf_put_u16(struct mtpd_buf *b, uint16_t v)
{
	if (!mbuf_reserve(b, 2u)) return;
	wr_le16(b->data + b->len, v);
	b->len += 2u;
}

static void mbuf_put_u32(struct mtpd_buf *b, uint32_t v)
{
	if (!mbuf_reserve(b, 4u)) return;
	wr_le32(b->data + b->len, v);
	b->len += 4u;
}

static void mbuf_put_u64(struct mtpd_buf *b, uint64_t v)
{
	if (!mbuf_reserve(b, 8u)) return;
	wr_le64(b->data + b->len, v);
	b->len += 8u;
}

static void mbuf_put_u128(struct mtpd_buf *b, uint64_t lo, uint64_t hi)
{
	mbuf_put_u64(b, lo);
	mbuf_put_u64(b, hi);
}

static void mbuf_put_u16_array(struct mtpd_buf *b, const uint16_t *arr, uint32_t n)
{
	uint32_t i;
	mbuf_put_u32(b, n);
	for (i = 0u; i < n; ++i) {
		mbuf_put_u16(b, arr[i]);
	}
}

/* Encode UTF-8 string into PTP String (uint8_t num_chars incl. NUL + UTF-16LE code units). */
static void mbuf_put_ptp_str(struct mtpd_buf *b, const char *utf8)
{
	uint16_t u16[255];
	uint32_t n = 0u;
	if (!utf8 || utf8[0] == '\0') {
		mbuf_put_u8(b, 0u);
		return;
	}
	const uint8_t *s = (const uint8_t *)utf8;
	while (*s != '\0' && n < 254u) {
		uint32_t cp = 0u;
		if ((*s & 0x80u) == 0u) {
			cp = *s++;
		} else if ((*s & 0xE0u) == 0xC0u && (s[1] & 0xC0u) == 0x80u) {
			cp = ((uint32_t)(s[0] & 0x1Fu) << 6) | (uint32_t)(s[1] & 0x3Fu);
			s += 2u;
		} else if ((*s & 0xF0u) == 0xE0u && (s[1] & 0xC0u) == 0x80u && (s[2] & 0xC0u) == 0x80u) {
			cp = ((uint32_t)(s[0] & 0x0Fu) << 12) |
			     ((uint32_t)(s[1] & 0x3Fu) << 6) |
			     (uint32_t)(s[2] & 0x3Fu);
			s += 3u;
		} else if ((*s & 0xF8u) == 0xF0u && (s[1] & 0xC0u) == 0x80u &&
		           (s[2] & 0xC0u) == 0x80u && (s[3] & 0xC0u) == 0x80u) {
			cp = ((uint32_t)(s[0] & 0x07u) << 18) |
			     ((uint32_t)(s[1] & 0x3Fu) << 12) |
			     ((uint32_t)(s[2] & 0x3Fu) << 6) |
			     (uint32_t)(s[3] & 0x3Fu);
			s += 4u;
		} else {
			cp = '?';
			s++;
		}
		if (cp <= 0xFFFFu) {
			u16[n++] = (uint16_t)cp;
		} else if (cp <= 0x10FFFFu && n + 2u <= 254u) {
			uint32_t v = cp - 0x10000u;
			u16[n++] = (uint16_t)(0xD800u + (v >> 10));
			u16[n++] = (uint16_t)(0xDC00u + (v & 0x3FFu));
		}
	}
	u16[n++] = 0u;
	mbuf_put_u8(b, (uint8_t)n);
	for (uint32_t i = 0u; i < n; ++i) {
		mbuf_put_u16(b, u16[i]);
	}
}

/* Decode PTP String (uint8_t num_chars + UTF-16LE) into UTF-8 buffer. Returns bytes consumed, or 0 on bad input. */
static size_t mtpd_decode_ptp_str(const uint8_t *src, size_t avail, char *out, size_t out_cap)
{
	if (!src || avail < 1u || !out || out_cap == 0u) return 0u;
	uint8_t num = src[0];
	size_t wire_bytes = 1u + (size_t)num * 2u;
	if (wire_bytes > avail) return 0u;
	size_t o = 0u;
	for (uint32_t i = 0u; i < num; ++i) {
		uint16_t w = rd_le16(src + 1u + i * 2u);
		if (w == 0u) break;
		uint32_t cp = w;
		if (w >= 0xD800u && w <= 0xDBFFu && (i + 1u) < num) {
			uint16_t w2 = rd_le16(src + 1u + (i + 1u) * 2u);
			if (w2 >= 0xDC00u && w2 <= 0xDFFFu) {
				cp = 0x10000u + (((uint32_t)(w - 0xD800u) << 10) | (uint32_t)(w2 - 0xDC00u));
				i++;
			}
		}
		if (cp < 0x80u) {
			if (o + 1u >= out_cap) return 0u;
			out[o++] = (char)cp;
		} else if (cp < 0x800u) {
			if (o + 2u >= out_cap) return 0u;
			out[o++] = (char)(0xC0u | (cp >> 6));
			out[o++] = (char)(0x80u | (cp & 0x3Fu));
		} else if (cp < 0x10000u) {
			if (o + 3u >= out_cap) return 0u;
			out[o++] = (char)(0xE0u | (cp >> 12));
			out[o++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
			out[o++] = (char)(0x80u | (cp & 0x3Fu));
		} else {
			if (o + 4u >= out_cap) return 0u;
			out[o++] = (char)(0xF0u | (cp >> 18));
			out[o++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
			out[o++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
			out[o++] = (char)(0x80u | (cp & 0x3Fu));
		}
	}
	out[o] = '\0';
	return wire_bytes;
}

/* ---- Security Sandbox Helpers ---- */
static inline bool mtpd_is_staging_tmp_name(const char *name)
{
	return name != NULL && strncmp(name, MTP_STAGING_TMP_PREFIX, MTP_STAGING_TMP_PREFIX_LEN) == 0;
}

static bool mtpd_validate_filename(const char *name)
{
	size_t len;
	if (!name || name[0] == '\0') return false;
	if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return false;
	if (mtpd_is_staging_tmp_name(name)) return false;
	if (strcmp(name, ".Trash") == 0 || strcmp(name, ".TemporaryItems") == 0 ||
	    strncmp(name, ".com.apple.", 11u) == 0) {
		return false;
	}
	len = strlen(name);
	if (len == 0u || len > 250u) return false;
	for (size_t i = 0u; i < len; ++i) {
		unsigned char c = (unsigned char)name[i];
		if (c == '/' || c == '\\' || c < 0x20u || c == 0x7Fu) {
			return false;
		}
	}
	return true;
}

static bool mtpd_path_within_root(const char *candidate_real, const char *root_real)
{
	size_t rlen;
	if (!candidate_real || !root_real || root_real[0] != '/') return false;
	/* Never allow exposing filesystem root "/" as a storage root. */
	if (root_real[1] == '\0') return false;
	rlen = strlen(root_real);
	if (strncmp(candidate_real, root_real, rlen) != 0) return false;
	return candidate_real[rlen] == '\0' || candidate_real[rlen] == '/';
}

static bool mtpd_build_safe_child_path(const struct mtpd_storage *st,
                                       const char *parent_dir,
                                       const char *child_name,
                                       char out_path[PATH_MAX])
{
	char parent_real[PATH_MAX];
	int n;
	if (!st || !st->root_ready || !parent_dir || !mtpd_validate_filename(child_name)) {
		return false;
	}
	if (!realpath(parent_dir, parent_real)) {
		return false;
	}
	if (!mtpd_path_within_root(parent_real, st->root_real)) {
		return false;
	}
	n = snprintf(out_path, PATH_MAX, "%s/%s", parent_real, child_name);
	if (n <= 0 || (size_t)n >= PATH_MAX) {
		return false;
	}
	return mtpd_path_within_root(out_path, st->root_real);
}

static bool mtpd_verify_existing_path_safe(const struct mtpd_storage *st,
                                           const char *path,
                                           struct stat *lst_out)
{
	struct stat lst;
	char real_buf[PATH_MAX];
	if (!st || !st->root_ready || !path) return false;
	if (lstat(path, &lst) != 0) return false;
	if (S_ISLNK(lst.st_mode)) return false;
	if (!S_ISREG(lst.st_mode) && !S_ISDIR(lst.st_mode)) return false;
	if (!realpath(path, real_buf)) return false;
	if (!mtpd_path_within_root(real_buf, st->root_real)) return false;
	if (lst_out) *lst_out = lst;
	return true;
}

static int mtpd_ascii_casecmp(const char *a, const char *b)
{
	while (*a && *b) {
		unsigned char ca = (unsigned char)*a++;
		unsigned char cb = (unsigned char)*b++;
		if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
		if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
		if (ca != cb) return (int)ca - (int)cb;
	}
	return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static uint16_t mtpd_guess_format(const char *name, bool is_dir)
{
	const char *dot;
	if (is_dir) return MTP_FMT_ASSOCIATION;
	if (!name) return MTP_FMT_UNDEFINED;
	dot = strrchr(name, '.');
	if (!dot || dot[1] == '\0') return MTP_FMT_UNDEFINED;
	dot++;
	if (mtpd_ascii_casecmp(dot, "jpg") == 0 || mtpd_ascii_casecmp(dot, "jpeg") == 0)
		return MTP_FMT_EXIF_JPEG;
	if (mtpd_ascii_casecmp(dot, "png") == 0) return MTP_FMT_PNG;
	if (mtpd_ascii_casecmp(dot, "heic") == 0 || mtpd_ascii_casecmp(dot, "heif") == 0)
		return MTP_FMT_HEIF;
	if (mtpd_ascii_casecmp(dot, "mp4") == 0 || mtpd_ascii_casecmp(dot, "m4v") == 0)
		return MTP_FMT_MP4;
	if (mtpd_ascii_casecmp(dot, "mov") == 0) return MTP_FMT_MOV;
	if (mtpd_ascii_casecmp(dot, "mp3") == 0) return MTP_FMT_MP3;
	if (mtpd_ascii_casecmp(dot, "wav") == 0) return MTP_FMT_WAV;
	if (mtpd_ascii_casecmp(dot, "txt") == 0 || mtpd_ascii_casecmp(dot, "log") == 0)
		return MTP_FMT_TEXT;
	return MTP_FMT_UNDEFINED;
}

static void mtpd_format_ptp_time(int64_t epoch_sec, char out[32])
{
	time_t t = (time_t)(epoch_sec > 0 ? epoch_sec : 0);
	struct tm tm_utc;
	if (!gmtime_r(&t, &tm_utc)) {
		snprintf(out, 32u, "19700101T000000");
		return;
	}
	snprintf(out, 32u, "%04d%02d%02dT%02d%02d%02d",
	         tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
	         tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
}

/* ---- Storage & Object Handle Table Management ---- */
static struct mtpd_storage *mtpd_find_storage(struct mtpd_ctx *ctx, uint32_t storage_id)
{
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		if (ctx->storages[i].id == storage_id) {
			return &ctx->storages[i];
		}
	}
	return NULL;
}

static int mtpd_storage_index(const struct mtpd_ctx *ctx, uint32_t storage_id)
{
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		if (ctx->storages[i].id == storage_id) return (int)i;
	}
	return -1;
}

static bool mtpd_memfind(const uint8_t *hay, size_t hlen, const uint8_t *needle, size_t nlen)
{
	if (!hay || !needle || nlen == 0u || hlen < nlen) return false;
	size_t limit = hlen - nlen;
	for (size_t i = 0u; i <= limit; ++i) {
		if (hay[i] == needle[0] && memcmp(hay + i, needle, nlen) == 0) {
			return true;
		}
	}
	return false;
}

static bool mtpd_join_path_exact(const char *dir, const char *leaf, char out[PATH_MAX])
{
	size_t dlen, llen;
	if (!dir || !leaf || dir[0] != '/' || leaf[0] == '\0') return false;
	dlen = strlen(dir);
	llen = strlen(leaf);
	if (dlen + 1u + llen >= PATH_MAX) return false;
	memcpy(out, dir, dlen);
	out[dlen] = '/';
	memcpy(out + dlen + 1u, leaf, llen + 1u);
	return true;
}

static bool mtpd_plist_matches_local_fp(const uint8_t *buf, size_t len)
{
	static const char k_gid[] = MTP_LOCAL_FP_GROUP_ID;
	const size_t gid_len = sizeof(k_gid) - 1u; /* 41 == 0x29 */
	if (!buf || len < gid_len) return false;

	if (len >= 8u && memcmp(buf, "bplist00", 8u) == 0) {
		/* Exact bplist00 ASCII string encoding: 0x5F 0x10 <1B len> (or 0x5F 0x11 <2B BE len>). */
		uint8_t pat1[3u + sizeof(k_gid) - 1u];
		uint8_t pat2[4u + sizeof(k_gid) - 1u];
		pat1[0] = 0x5Fu;
		pat1[1] = 0x10u;
		pat1[2] = (uint8_t)gid_len;
		memcpy(pat1 + 3u, k_gid, gid_len);
		if (mtpd_memfind(buf, len, pat1, sizeof(pat1))) return true;

		pat2[0] = 0x5Fu;
		pat2[1] = 0x11u;
		pat2[2] = (uint8_t)((gid_len >> 8) & 0xFFu);
		pat2[3] = (uint8_t)(gid_len & 0xFFu);
		memcpy(pat2 + 4u, k_gid, gid_len);
		return mtpd_memfind(buf, len, pat2, sizeof(pat2));
	}

	static const char k_xml[] = "<string>" MTP_LOCAL_FP_GROUP_ID "</string>";
	return mtpd_memfind(buf, len, (const uint8_t *)k_xml, sizeof(k_xml) - 1u);
}

static void mtpd_fchown_dir_nofollow(const char *path, uid_t uid, gid_t gid)
{
	int dfd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (dfd < 0) return;
	if (fchown(dfd, uid, gid) != 0) {
		/* Best-effort: succeeds as root on iOS (mobile:mobile); may EPERM in non-root host tests. */
	}
	close(dfd);
}

static bool mtpd_discover_local_files_root(const char *appgroup_root, char out_path[PATH_MAX])
{
	struct stat root_sb;
	char ag_real[PATH_MAX];
	DIR *dp;
	struct dirent *de;
	bool found = false;

	if (!appgroup_root || !out_path || appgroup_root[0] != '/' || appgroup_root[1] == '\0') {
		return false;
	}
	if (lstat(appgroup_root, &root_sb) != 0 || !S_ISDIR(root_sb.st_mode) || S_ISLNK(root_sb.st_mode)) {
		return false;
	}
	if (!realpath(appgroup_root, ag_real) || ag_real[0] != '/' || ag_real[1] == '\0') {
		return false;
	}

	dp = opendir(ag_real);
	if (!dp) return false;

	while ((de = readdir(dp)) != NULL) {
		char cont_path[PATH_MAX];
		char plist_path[PATH_MAX];
		char fps_path[PATH_MAX];
		char fps_real[PATH_MAX];
		struct stat csb, psb, fsb;

		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
		if (strchr(de->d_name, '/') != NULL) continue;
		if (!mtpd_join_path_exact(ag_real, de->d_name, cont_path)) continue;
		if (lstat(cont_path, &csb) != 0 || !S_ISDIR(csb.st_mode) || S_ISLNK(csb.st_mode)) continue;
		if (!mtpd_join_path_exact(cont_path, MTP_MCM_META_FILENAME, plist_path)) continue;

		int fd = open(plist_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		if (fd < 0) continue;
		if (fstat(fd, &psb) != 0 || !S_ISREG(psb.st_mode) ||
		    psb.st_size <= 0 || (uint64_t)psb.st_size > MTP_MCM_META_MAX_BYTES) {
			close(fd);
			continue;
		}
		size_t psz = (size_t)psb.st_size;
		uint8_t *pbuf = (uint8_t *)malloc(psz);
		if (!pbuf) {
			close(fd);
			continue;
		}
		size_t got = 0u;
		while (got < psz) {
			ssize_t r = read(fd, pbuf + got, psz - got);
			if (r < 0) {
				if (errno == EINTR) continue;
				break;
			}
			if (r == 0) break;
			got += (size_t)r;
		}
		close(fd);

		bool matched = mtpd_plist_matches_local_fp(pbuf, got);
		free(pbuf);
		if (!matched) continue;

		if (!mtpd_join_path_exact(cont_path, MTP_LOCAL_FP_SUBDIR, fps_path)) continue;
		if (lstat(fps_path, &fsb) != 0 && errno == ENOENT) {
			if (mkdir(fps_path, 0755) == 0 && (csb.st_uid != 0 || csb.st_gid != 0)) {
				mtpd_fchown_dir_nofollow(fps_path, csb.st_uid, csb.st_gid);
			}
		}
		if (lstat(fps_path, &fsb) != 0 || !S_ISDIR(fsb.st_mode) || S_ISLNK(fsb.st_mode)) continue;
		if (!realpath(fps_path, fps_real)) continue;
		if (!mtpd_path_within_root(fps_real, ag_real)) continue;

		size_t rlen = strlen(fps_real);
		if (rlen > 1u && rlen < PATH_MAX) {
			memcpy(out_path, fps_real, rlen + 1u);
			found = true;
			break;
		}
	}
	closedir(dp);
	return found;
}

static void mtpd_refresh_storage_roots(struct mtpd_ctx *ctx)
{
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		struct mtpd_storage *st = &ctx->storages[i];
		struct stat sb;
		st->root_ready = 0u;
		st->root_real[0] = '\0';
		st->has_owner = 0u;

		if (st->id == MTP_STORAGE_FILES && st->auto_create_root == 0u &&
		    ctx->appgroup_scan_root[0] == '/') {
			if (st->root_cfg[0] != '\0') {
				if (lstat(st->root_cfg, &sb) != 0 || !S_ISDIR(sb.st_mode) || S_ISLNK(sb.st_mode)) {
					st->root_cfg[0] = '\0';
				}
			}
			if (st->root_cfg[0] == '\0') {
				char discovered[PATH_MAX];
				if (mtpd_discover_local_files_root(ctx->appgroup_scan_root, discovered)) {
					size_t dlen = strlen(discovered);
					if (dlen > 1u && dlen < sizeof(st->root_cfg)) {
						memcpy(st->root_cfg, discovered, dlen + 1u);
					}
				}
			}
		}

		if (st->root_cfg[0] != '/' || st->root_cfg[1] == '\0') continue;
		if (st->auto_create_root != 0u && stat(st->root_cfg, &sb) != 0) {
			(void)mkdir(st->root_cfg, 0755);
		}
		if (lstat(st->root_cfg, &sb) == 0 && S_ISDIR(sb.st_mode) && !S_ISLNK(sb.st_mode)) {
			if (realpath(st->root_cfg, st->root_real) != NULL &&
			    st->root_real[0] == '/' && st->root_real[1] != '\0') {
				st->root_ready = 1u;
				if (sb.st_uid != 0 || sb.st_gid != 0) {
					st->has_owner = 1u;
					st->owner_uid = sb.st_uid;
					st->owner_gid = sb.st_gid;
				}
			}
		}
	}
}

static void mtpd_cleanup_stale_temps_dir(const struct mtpd_storage *st,
                                         const char *dir_path, uint32_t depth)
{
	DIR *dp;
	struct dirent *de;
	if (!st || !st->root_ready || !dir_path || depth > MTP_MAX_DEPTH) return;
	dp = opendir(dir_path);
	if (!dp) return;
	while ((de = readdir(dp)) != NULL) {
		char child_path[PATH_MAX];
		struct stat lst;
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
		size_t dlen = strlen(dir_path);
		size_t nlen = strlen(de->d_name);
		if (dlen + 1u + nlen >= sizeof(child_path)) continue;
		memcpy(child_path, dir_path, dlen);
		child_path[dlen] = '/';
		memcpy(child_path + dlen + 1u, de->d_name, nlen + 1u);
		if (lstat(child_path, &lst) != 0 || S_ISLNK(lst.st_mode)) continue;
		if (S_ISREG(lst.st_mode) && mtpd_is_staging_tmp_name(de->d_name)) {
			if (mtpd_path_within_root(child_path, st->root_real)) {
				(void)unlink(child_path);
			}
		} else if (S_ISDIR(lst.st_mode) && mtpd_validate_filename(de->d_name)) {
			if (mtpd_verify_existing_path_safe(st, child_path, NULL)) {
				mtpd_cleanup_stale_temps_dir(st, child_path, depth + 1u);
			}
		}
	}
	closedir(dp);
}

static void mtpd_cleanup_stale_temps(struct mtpd_ctx *ctx)
{
	if (!ctx) return;
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		if (ctx->storages[i].root_ready) {
			mtpd_cleanup_stale_temps_dir(&ctx->storages[i], ctx->storages[i].root_real, 0u);
		}
	}
}

static void mtpd_clear_pending_send(struct mtpd_ctx *ctx)
{
	ctx->pending_send = 0u;
	ctx->pending_existed = 0u;
	ctx->pending_handle = 0u;
	ctx->pending_storage_id = 0u;
	ctx->pending_parent_handle = 0u;
	ctx->pending_format = 0u;
	ctx->pending_size = 0u;
	ctx->pending_name[0] = '\0';
	ctx->pending_path[0] = '\0';
}

static void mtpd_free_objects(struct mtpd_ctx *ctx)
{
	if (ctx->objs) {
		for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
			free(ctx->objs[i].name);
			free(ctx->objs[i].full_path);
		}
		free(ctx->objs);
		ctx->objs = NULL;
	}
	ctx->obj_count = 0u;
	ctx->obj_cap = 0u;
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		ctx->root_scanned[i] = 0u;
	}
	mtpd_clear_pending_send(ctx);
}

static void mtpd_reset_session_locked(struct mtpd_ctx *ctx)
{
	ctx->session_open = 0u;
	ctx->session_id = 0u;
	mtpd_free_objects(ctx);
}

static void mtpd_reset_session(struct mtpd_ctx *ctx)
{
	mtpd_lock(ctx);
	mtpd_reset_session_locked(ctx);
	mtpd_unlock(ctx);
	mtpd_watcher_kick(ctx);
}

static struct mtpd_obj *mtpd_find_obj(struct mtpd_ctx *ctx, uint32_t handle)
{
	if (handle == 0u || handle > ctx->obj_count) return NULL;
	struct mtpd_obj *o = &ctx->objs[handle - 1u];
	return o->deleted ? NULL : o;
}

static struct mtpd_obj *mtpd_find_obj_by_path(struct mtpd_ctx *ctx, uint32_t storage_id, const char *full_path)
{
	for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
		struct mtpd_obj *o = &ctx->objs[i];
		if (!o->deleted && o->storage_id == storage_id &&
		    o->full_path && strcmp(o->full_path, full_path) == 0) {
			return o;
		}
	}
	return NULL;
}

static struct mtpd_obj *mtpd_add_or_update_obj(struct mtpd_ctx *ctx,
                                               uint32_t storage_id,
                                               uint32_t parent_handle,
                                               const char *name,
                                               const char *full_path,
                                               uint16_t format,
                                               bool is_dir,
                                               uint64_t size,
                                               int64_t mtime,
                                               int64_t ctime)
{
	struct mtpd_obj *existing = mtpd_find_obj_by_path(ctx, storage_id, full_path);
	if (existing) {
		existing->size = size;
		existing->mtime = mtime;
		existing->ctime = ctime;
		existing->is_dir = is_dir ? 1u : 0u;
		existing->format = format;
		return existing;
	}
	if (ctx->obj_count >= MTP_MAX_HANDLES) return NULL;
	if (ctx->obj_count >= ctx->obj_cap) {
		uint32_t new_cap = ctx->obj_cap ? (ctx->obj_cap * 2u) : 128u;
		if (new_cap > MTP_MAX_HANDLES) new_cap = MTP_MAX_HANDLES;
		struct mtpd_obj *na = (struct mtpd_obj *)realloc(ctx->objs, (size_t)new_cap * sizeof(*na));
		if (!na) return NULL;
		ctx->objs = na;
		ctx->obj_cap = new_cap;
	}
	char *dup_name = strdup(name);
	char *dup_path = strdup(full_path);
	if (!dup_name || !dup_path) {
		free(dup_name);
		free(dup_path);
		return NULL;
	}
	struct mtpd_obj *o = &ctx->objs[ctx->obj_count];
	memset(o, 0, sizeof(*o));
	o->handle = ctx->obj_count + 1u;
	o->storage_id = storage_id;
	o->parent_handle = parent_handle;
	o->format = format;
	o->is_dir = is_dir ? 1u : 0u;
	o->size = size;
	o->mtime = mtime;
	o->ctime = ctime;
	o->name = dup_name;
	o->full_path = dup_path;
	ctx->obj_count++;
	return o;
}

static void mtpd_scan_dir(struct mtpd_ctx *ctx, struct mtpd_storage *st,
                          uint32_t parent_handle, const char *dir_path,
                          bool recursive, uint32_t depth)
{
	DIR *dp;
	struct dirent *de;
	if (!st || !st->root_ready || !dir_path || depth > MTP_MAX_DEPTH) return;

	dp = opendir(dir_path);
	if (!dp) return;

	while ((de = readdir(dp)) != NULL) {
		char child_path[PATH_MAX];
		struct stat lst;
		if (!mtpd_validate_filename(de->d_name)) continue;
		if (!mtpd_build_safe_child_path(st, dir_path, de->d_name, child_path)) continue;
		if (!mtpd_verify_existing_path_safe(st, child_path, &lst)) continue;
		bool is_dir = S_ISDIR(lst.st_mode);
		uint64_t fsize = is_dir ? 0u : (lst.st_size > 0 ? (uint64_t)lst.st_size : 0u);
		uint16_t fmt = mtpd_guess_format(de->d_name, is_dir);
		struct mtpd_obj *obj = mtpd_add_or_update_obj(
		    ctx, st->id, parent_handle, de->d_name, child_path, fmt, is_dir,
		    fsize, (int64_t)lst.st_mtime, (int64_t)lst.st_ctime);
		if (!obj) continue;
		if (is_dir && recursive) {
			uint32_t child_handle = obj->handle;
			/* Re-fetch path after possible realloc during recursion. */
			char subdir_copy[PATH_MAX];
			snprintf(subdir_copy, sizeof(subdir_copy), "%.*s", (int)(sizeof(subdir_copy) - 1u), child_path);
			mtpd_scan_dir(ctx, st, child_handle, subdir_copy, true, depth + 1u);
			struct mtpd_obj *after = mtpd_find_obj(ctx, child_handle);
			if (after) after->children_scanned = 1u;
		}
	}
	closedir(dp);

	/* Prune any previously-indexed child whose file vanished on disk. */
	for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
		struct mtpd_obj *o = &ctx->objs[i];
		if (!o->deleted && o->storage_id == st->id && o->parent_handle == parent_handle) {
			struct stat chk;
			if (!mtpd_verify_existing_path_safe(st, o->full_path, &chk)) {
				o->deleted = 1u;
			}
		}
	}
}

static void mtpd_ensure_scanned(struct mtpd_ctx *ctx, uint32_t storage_id,
                                uint32_t parent_handle, bool recursive)
{
	mtpd_refresh_storage_roots(ctx);
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		struct mtpd_storage *st = &ctx->storages[i];
		if (storage_id != 0xFFFFFFFFu && st->id != storage_id) continue;
		if (!st->root_ready) continue;
		if (parent_handle == 0u || parent_handle == 0xFFFFFFFFu) {
			mtpd_scan_dir(ctx, st, 0u, st->root_real, recursive, 0u);
			ctx->root_scanned[i] = 1u;
		} else {
			struct mtpd_obj *p = mtpd_find_obj(ctx, parent_handle);
			if (p && p->is_dir && p->storage_id == st->id) {
				char pcopy[PATH_MAX];
				snprintf(pcopy, sizeof(pcopy), "%.*s", (int)(sizeof(pcopy) - 1u), p->full_path);
				mtpd_scan_dir(ctx, st, parent_handle, pcopy, recursive, 1u);
				p = mtpd_find_obj(ctx, parent_handle);
				if (p) p->children_scanned = 1u;
			}
		}
	}
}

/* ---- Exact Wire Framing Helpers ---- */
static uint32_t mtpd_current_mps(struct mtpd_ctx *ctx)
{
	if (ctx->io.get_status_fn) {
		struct rwmtp_status st;
		memset(&st, 0, sizeof(st));
		if (ctx->io.get_status_fn(ctx->io.ctx, &st) == 0 && st.max_packet > 0u) {
			ctx->max_packet = st.max_packet;
		}
	}
	return ctx->max_packet ? ctx->max_packet : 512u;
}

static int mtpd_read_exact(struct mtpd_ctx *ctx, void *buf, size_t len)
{
	uint8_t *p = (uint8_t *)buf;
	size_t off = 0u;
	while (off < len) {
		ssize_t r = ctx->io.read_fn(ctx->io.ctx, p + off, len - off);
		if (r < 0) {
			if (errno == EINTR) return -EINTR;
			return -errno;
		}
		if (r == 0) return -ENODEV;
		off += (size_t)r;
	}
	return 0;
}

static int mtpd_write_all(struct mtpd_ctx *ctx, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t off = 0u;
	while (off < len) {
		ssize_t w = ctx->io.write_fn(ctx->io.ctx, p + off, len - off);
		if (w < 0) {
			if (errno == EINTR) return -EINTR;
			return -errno;
		}
		if (w == 0) return -EPIPE;
		off += (size_t)w;
	}
	return 0;
}

static inline size_t mtpd_first_chunk_payload_cap(size_t buf_cap)
{
	return (buf_cap > MTP_HDR_BYTES) ? (buf_cap - MTP_HDR_BYTES) : 0u;
}

static int mtpd_finish_tx_container(struct mtpd_ctx *ctx, uint64_t total_wire_bytes)
{
	uint32_t mps = mtpd_current_mps(ctx);
	uint32_t need_zlp = (total_wire_bytes > 0u && (total_wire_bytes % (uint64_t)mps) == 0u) ? 1u : 0u;
	uint32_t tmo_ms = total_wire_bytes >= 65536u
	                      ? RWMTP_TX_SYNC_MAX_MS
	                      : RWMTP_TX_SYNC_DEFAULT_MS;
	if (ctx->io.tx_sync_fn) {
		int rc = ctx->io.tx_sync_fn(ctx->io.ctx, need_zlp, tmo_ms);
		if (rc < 0) return rc;
	}
	return 0;
}

static int mtpd_emit_event(struct mtpd_ctx *ctx, uint16_t event_code, uint32_t param1)
{
	uint8_t ev[16];
	if (!ctx || !ctx->io.send_event_fn) return -ENOTSUP;
	wr_le32(ev + 0u, 16u);
	wr_le16(ev + 4u, MTP_CONTAINER_EVENT);
	wr_le16(ev + 6u, event_code);
	wr_le32(ev + 8u, 0xFFFFFFFFu); /* PIMA 15740 sec 7.1.1: session-wide async event */
	wr_le32(ev + 12u, param1);
	int rc = ctx->io.send_event_fn(ctx->io.ctx, ev, sizeof(ev));
	if (rc == 0) {
		__atomic_add_fetch(&ctx->events_sent, 1u, __ATOMIC_RELAXED);
	} else {
		__atomic_add_fetch(&ctx->events_dropped, 1u, __ATOMIC_RELAXED);
	}
	return rc;
}

/* ---- Bounded Pure-C EXIF IFD1 JPEG Thumbnail Extractor (0 alloc, 0 FP) ---- */
static inline uint16_t rd_u16_end(const uint8_t *p, bool le)
{
	return le ? (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8))
	          : (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t rd_u32_end(const uint8_t *p, bool le)
{
	return le ? ((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	             ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24))
	          : (((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	             ((uint32_t)p[2] << 8) | (uint32_t)p[3]);
}

static bool mtpd_parse_jpeg_exif_thumb_buf(const uint8_t *buf, size_t n,
                                           size_t *thumb_off_out, uint32_t *thumb_len_out)
{
	if (!buf || n < 24u || buf[0] != 0xFFu || buf[1] != 0xD8u) return false;
	size_t pos = 2u;
	for (uint32_t iter = 0u; iter < 32u && pos + 2u <= n; ++iter) {
		if (buf[pos] != 0xFFu) return false;
		while (pos < n && buf[pos] == 0xFFu) pos++;
		if (pos >= n) return false;
		uint8_t marker = buf[pos++];
		if (marker == 0xDAu || marker == 0xD9u || marker == 0x00u) return false;
		if ((marker >= 0xD0u && marker <= 0xD8u) || marker == 0x01u) continue;
		if (pos + 2u > n) return false;
		uint32_t seg_len = ((uint32_t)buf[pos] << 8) | (uint32_t)buf[pos + 1u];
		if (seg_len < 2u || seg_len > n - pos) return false;
		if (marker == 0xE1u && seg_len >= 16u && memcmp(buf + pos + 2u, "Exif\0\0", 6u) == 0) {
			const uint8_t *tiff = buf + pos + 8u;
			size_t tiff_len = (size_t)(seg_len - 8u);
			bool le;
			if (tiff_len < 16u) return false;
			if (tiff[0] == 'I' && tiff[1] == 'I') le = true;
			else if (tiff[0] == 'M' && tiff[1] == 'M') le = false;
			else return false;
			if (rd_u16_end(tiff + 2u, le) != 0x002Au) return false;
			uint32_t ifd0 = rd_u32_end(tiff + 4u, le);
			if (ifd0 < 8u || ifd0 > tiff_len - 2u) return false;
			uint32_t n0 = rd_u16_end(tiff + ifd0, le);
			if (n0 > 256u || (size_t)ifd0 + 2u + (size_t)n0 * 12u + 4u > tiff_len) return false;
			uint32_t ifd1 = rd_u32_end(tiff + ifd0 + 2u + n0 * 12u, le);
			if (ifd1 < 8u || ifd1 > tiff_len - 2u) return false;
			uint32_t n1 = rd_u16_end(tiff + ifd1, le);
			if (n1 == 0u || n1 > 128u || (size_t)ifd1 + 2u + (size_t)n1 * 12u > tiff_len) return false;
			bool has_off = false, has_len = false;
			uint32_t toff = 0u, tlen = 0u;
			for (uint32_t i = 0u; i < n1; ++i) {
				const uint8_t *e = tiff + ifd1 + 2u + i * 12u;
				uint16_t tag = rd_u16_end(e + 0u, le);
				uint16_t typ = rd_u16_end(e + 2u, le);
				uint32_t cnt = rd_u32_end(e + 4u, le);
				if (cnt != 1u || (typ != 3u && typ != 4u)) continue;
				uint32_t val = (typ == 3u) ? (uint32_t)rd_u16_end(e + 8u, le) : rd_u32_end(e + 8u, le);
				if (tag == 0x0201u) { toff = val; has_off = true; }
				else if (tag == 0x0202u) { tlen = val; has_len = true; }
			}
			if (!has_off || !has_len || tlen < 4u || tlen > (MTP_STREAM_CHUNK_BYTES - MTP_HDR_BYTES)) {
				return false;
			}
			if (toff > tiff_len || tlen > tiff_len - toff) return false;
			if (tiff[toff] != 0xFFu || tiff[toff + 1u] != 0xD8u) return false;
			if (thumb_off_out) *thumb_off_out = (size_t)((tiff + toff) - buf);
			if (thumb_len_out) *thumb_len_out = tlen;
			return true;
		}
		pos += seg_len;
	}
	return false;
}

static bool mtpd_probe_jpeg_thumb_file(const char *path, uint8_t *scan_buf, size_t scan_cap,
                                       size_t *thumb_off_out, uint32_t *thumb_len_out)
{
	struct stat sb;
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return false;
	if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_size < 24) {
		close(fd);
		return false;
	}
	size_t want = (uint64_t)sb.st_size < scan_cap ? (size_t)sb.st_size : scan_cap;
	size_t got = 0u;
	while (got < want) {
		ssize_t r = read(fd, scan_buf + got, want - got);
		if (r < 0) {
			if (errno == EINTR) continue;
			break;
		}
		if (r == 0) break;
		got += (size_t)r;
	}
	close(fd);
	return mtpd_parse_jpeg_exif_thumb_buf(scan_buf, got, thumb_off_out, thumb_len_out);
}

static int mtpd_send_response(struct mtpd_ctx *ctx, uint16_t code, uint32_t txid,
                              uint32_t nparams, const uint32_t *params)
{
	uint8_t pkt[MTP_MAX_CMD_BYTES];
	uint32_t len = MTP_HDR_BYTES + nparams * 4u;
	int rc;
	if (nparams > 5u) nparams = 5u;
	wr_le32(pkt + 0u, len);
	wr_le16(pkt + 4u, MTP_CONTAINER_RESP);
	wr_le16(pkt + 6u, code);
	wr_le32(pkt + 8u, txid);
	for (uint32_t i = 0u; i < nparams; ++i) {
		wr_le32(pkt + 12u + i * 4u, params[i]);
	}
	rc = mtpd_write_all(ctx, pkt, len);
	if (rc < 0) return rc;
	return mtpd_finish_tx_container(ctx, len);
}

static int mtpd_send_data_buf(struct mtpd_ctx *ctx, uint16_t code, uint32_t txid,
                              const uint8_t *payload, size_t payload_len)
{
	uint8_t hdr[MTP_HDR_BYTES];
	uint64_t total = (uint64_t)MTP_HDR_BYTES + (uint64_t)payload_len;
	uint32_t wire_len = (total >= 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (uint32_t)total;
	int rc;

	wr_le32(hdr + 0u, wire_len);
	wr_le16(hdr + 4u, MTP_CONTAINER_DATA);
	wr_le16(hdr + 6u, code);
	wr_le32(hdr + 8u, txid);

	/* Always coalesce the 12-byte MTP DATA header with the leading payload chunk so
	 * DWC3 Bulk IN never emits a standalone 12-byte short packet (< 512/1024 MPS) that
	 * could prematurely terminate the MTP container on Windows WpdMtp.dll. */
	size_t first_cap = mtpd_first_chunk_payload_cap(sizeof(ctx->stream_buf));
	size_t first_len = payload_len < first_cap ? payload_len : first_cap;
	memcpy(ctx->stream_buf, hdr, MTP_HDR_BYTES);
	if (first_len > 0u) {
		memcpy(ctx->stream_buf + MTP_HDR_BYTES, payload, first_len);
	}
	rc = mtpd_write_all(ctx, ctx->stream_buf, MTP_HDR_BYTES + first_len);
	if (rc == 0 && first_len < payload_len) {
		rc = mtpd_write_all(ctx, payload + first_len, payload_len - first_len);
	}
	if (rc < 0) return rc;
	return mtpd_finish_tx_container(ctx, total);
}

/* ---- Object Property Encoding (Windows WpdMtp.dll Critical Path) ---- */
static const uint16_t k_supported_obj_props[] = {
	MTP_OPROP_STORAGE_ID,
	MTP_OPROP_OBJECT_FORMAT,
	MTP_OPROP_PROTECTION_STATUS,
	MTP_OPROP_OBJECT_SIZE,
	MTP_OPROP_OBJECT_FILENAME,
	MTP_OPROP_DATE_CREATED,
	MTP_OPROP_DATE_MODIFIED,
	MTP_OPROP_PARENT_OBJECT,
	MTP_OPROP_PERSISTENT_UID,
	MTP_OPROP_NAME,
};
#define K_NUM_OBJ_PROPS ((uint32_t)(sizeof(k_supported_obj_props) / sizeof(k_supported_obj_props[0])))

static uint16_t mtpd_obj_prop_datatype(uint16_t prop_code)
{
	switch (prop_code) {
	case MTP_OPROP_STORAGE_ID:
	case MTP_OPROP_PARENT_OBJECT:
		return MTP_TYPE_UINT32;
	case MTP_OPROP_OBJECT_FORMAT:
	case MTP_OPROP_PROTECTION_STATUS:
		return MTP_TYPE_UINT16;
	case MTP_OPROP_OBJECT_SIZE:
		return MTP_TYPE_UINT64;
	case MTP_OPROP_PERSISTENT_UID:
		return MTP_TYPE_UINT128;
	case MTP_OPROP_OBJECT_FILENAME:
	case MTP_OPROP_DATE_CREATED:
	case MTP_OPROP_DATE_MODIFIED:
	case MTP_OPROP_NAME:
		return MTP_TYPE_STR;
	default:
		return 0u;
	}
}

static bool mtpd_encode_obj_prop_value(struct mtpd_buf *b, const struct mtpd_obj *o, uint16_t prop_code)
{
	char tbuf[32];
	switch (prop_code) {
	case MTP_OPROP_STORAGE_ID:
		mbuf_put_u32(b, o->storage_id);
		return true;
	case MTP_OPROP_OBJECT_FORMAT:
		mbuf_put_u16(b, o->format);
		return true;
	case MTP_OPROP_PROTECTION_STATUS:
		mbuf_put_u16(b, 0x0000u); /* No protection (read-write) */
		return true;
	case MTP_OPROP_OBJECT_SIZE:
		mbuf_put_u64(b, o->size);
		return true;
	case MTP_OPROP_OBJECT_FILENAME:
	case MTP_OPROP_NAME:
		mbuf_put_ptp_str(b, o->name);
		return true;
	case MTP_OPROP_DATE_CREATED:
		mtpd_format_ptp_time(o->ctime, tbuf);
		mbuf_put_ptp_str(b, tbuf);
		return true;
	case MTP_OPROP_DATE_MODIFIED:
		mtpd_format_ptp_time(o->mtime, tbuf);
		mbuf_put_ptp_str(b, tbuf);
		return true;
	case MTP_OPROP_PARENT_OBJECT:
		mbuf_put_u32(b, o->parent_handle);
		return true;
	case MTP_OPROP_PERSISTENT_UID:
		mbuf_put_u128(b, ((uint64_t)o->storage_id << 32) | (uint64_t)o->handle,
		              (uint64_t)(o->mtime > 0 ? o->mtime : 0));
		return true;
	default:
		return false;
	}
}

/* ---- Recursive Safe Deletion Inside Sandbox ---- */
static int mtpd_delete_tree_safe(const struct mtpd_storage *st, const char *path, uint32_t depth)
{
	struct stat lst;
	if (!mtpd_verify_existing_path_safe(st, path, &lst) || depth > MTP_MAX_DEPTH) {
		return -EACCES;
	}
	if (!S_ISDIR(lst.st_mode)) {
		return unlink(path) == 0 ? 0 : -errno;
	}
	DIR *dp = opendir(path);
	if (!dp) return -errno;
	struct dirent *de;
	int first_err = 0;
	while ((de = readdir(dp)) != NULL) {
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
		char child[PATH_MAX];
		if (!mtpd_build_safe_child_path(st, path, de->d_name, child)) {
			if (!first_err) first_err = -EACCES;
			continue;
		}
		int rc = mtpd_delete_tree_safe(st, child, depth + 1u);
		if (rc < 0 && !first_err) first_err = rc;
	}
	closedir(dp);
	if (first_err < 0) return first_err;
	return rmdir(path) == 0 ? 0 : -errno;
}

struct mtpd_pending_ev {
	uint16_t code;
	uint32_t handle;
};

static void mtpd_queue_ev(struct mtpd_pending_ev *evs, uint32_t *ev_cnt, uint32_t ev_cap,
                          uint16_t code, uint32_t handle)
{
	if (evs && ev_cnt && *ev_cnt < ev_cap) {
		evs[*ev_cnt].code = code;
		evs[*ev_cnt].handle = handle;
		(*ev_cnt)++;
	}
}

static void mtpd_mark_subtree_deleted_notify(struct mtpd_ctx *ctx, uint32_t handle,
                                             struct mtpd_pending_ev *evs,
                                             uint32_t *ev_cnt, uint32_t ev_cap)
{
	struct mtpd_obj *o = mtpd_find_obj(ctx, handle);
	if (!o) return;
	for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
		if (!ctx->objs[i].deleted && ctx->objs[i].parent_handle == handle) {
			mtpd_mark_subtree_deleted_notify(ctx, ctx->objs[i].handle, evs, ev_cnt, ev_cap);
		}
	}
	o = mtpd_find_obj(ctx, handle);
	if (o) {
		o->deleted = 1u;
		mtpd_queue_ev(evs, ev_cnt, ev_cap, MTP_EV_OBJECT_REMOVED, handle);
	}
}

static void mtpd_mark_subtree_deleted(struct mtpd_ctx *ctx, uint32_t handle)
{
	mtpd_mark_subtree_deleted_notify(ctx, handle, NULL, NULL, 0u);
}

/* Incremental directory diff: detects newly captured photos/videos, modified sizes,
 * new DCIM/101APPLE subdirs, and deletions while respecting sandbox & pending uploads. */
static void mtpd_scan_dir_notify(struct mtpd_ctx *ctx, struct mtpd_storage *st,
                                 uint32_t parent_handle, const char *dir_path,
                                 uint32_t depth, struct mtpd_pending_ev *evs,
                                 uint32_t *ev_cnt, uint32_t ev_cap)
{
	DIR *dp;
	struct dirent *de;
	if (!st || !st->root_ready || !dir_path || depth > MTP_MAX_DEPTH) return;

	dp = opendir(dir_path);
	if (!dp) return;

	while ((de = readdir(dp)) != NULL) {
		char child_path[PATH_MAX];
		struct stat lst;
		if (!mtpd_validate_filename(de->d_name)) continue;
		if (!mtpd_build_safe_child_path(st, dir_path, de->d_name, child_path)) continue;
		if (!mtpd_verify_existing_path_safe(st, child_path, &lst)) continue;
		bool is_dir = S_ISDIR(lst.st_mode);
		uint64_t fsize = is_dir ? 0u : (lst.st_size > 0 ? (uint64_t)lst.st_size : 0u);
		int64_t fmtime = (int64_t)lst.st_mtime;
		int64_t fctime = (int64_t)lst.st_ctime;
		uint16_t fmt = mtpd_guess_format(de->d_name, is_dir);

		struct mtpd_obj *existing = mtpd_find_obj_by_path(ctx, st->id, child_path);
		uint32_t child_handle = 0u;
		if (!existing) {
			struct mtpd_obj *added = mtpd_add_or_update_obj(
			    ctx, st->id, parent_handle, de->d_name, child_path, fmt, is_dir,
			    fsize, fmtime, fctime);
			if (!added) continue;
			child_handle = added->handle;
			if (!(ctx->pending_send && child_handle == ctx->pending_handle)) {
				mtpd_queue_ev(evs, ev_cnt, ev_cap, MTP_EV_OBJECT_ADDED, child_handle);
			}
		} else {
			child_handle = existing->handle;
			bool changed = (!is_dir && (existing->size != fsize || existing->mtime != fmtime));
			existing->size = fsize;
			existing->mtime = fmtime;
			existing->ctime = fctime;
			existing->format = fmt;
			existing->is_dir = is_dir ? 1u : 0u;
			if (changed && !(ctx->pending_send && child_handle == ctx->pending_handle)) {
				mtpd_queue_ev(evs, ev_cnt, ev_cap, MTP_EV_OBJECT_INFO_CHANGED, child_handle);
			}
		}
		if (is_dir && child_handle > 0u) {
			char subcopy[PATH_MAX];
			snprintf(subcopy, sizeof(subcopy), "%.*s", (int)(sizeof(subcopy) - 1u), child_path);
			mtpd_scan_dir_notify(ctx, st, child_handle, subcopy, depth + 1u, evs, ev_cnt, ev_cap);
			struct mtpd_obj *after = mtpd_find_obj(ctx, child_handle);
			if (after) after->children_scanned = 1u;
		}
	}
	closedir(dp);

	for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
		struct mtpd_obj *o = &ctx->objs[i];
		if (!o->deleted && o->storage_id == st->id && o->parent_handle == parent_handle) {
			if (ctx->pending_send && o->handle == ctx->pending_handle) continue;
			struct stat chk;
			if (!mtpd_verify_existing_path_safe(st, o->full_path, &chk)) {
				mtpd_mark_subtree_deleted_notify(ctx, o->handle, evs, ev_cnt, ev_cap);
			}
		}
	}
}

/* Host-testable incremental rescan + Interrupt IN event push (ObjectAdded 0x4002 /
 * ObjectRemoved 0x4003 / ObjectInfoChanged 0x4007). Safe to call concurrently with mtpd_step(). */
static int mtpd_rescan_and_notify(struct mtpd_ctx *ctx, uint32_t storage_id)
{
	struct mtpd_pending_ev evs[MTP_MAX_EVENTS_PER_SCAN];
	uint32_t ev_cnt = 0u;
	int emitted = 0;

	if (!ctx) return -EINVAL;
	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return 0;
	}
	mtpd_refresh_storage_roots(ctx);
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		struct mtpd_storage *st = &ctx->storages[i];
		if (storage_id != 0xFFFFFFFFu && st->id != storage_id) continue;
		if (!ctx->root_scanned[i] || !st->root_ready) continue;
		mtpd_scan_dir_notify(ctx, st, 0u, st->root_real, 0u, evs, &ev_cnt, MTP_MAX_EVENTS_PER_SCAN);
	}
	mtpd_unlock(ctx);

	for (uint32_t k = 0u; k < ev_cnt; ++k) {
		if (mtpd_emit_event(ctx, evs[k].code, evs[k].handle) == 0) {
			emitted++;
		}
	}
	return emitted;
}

/* ---- Individual MTP Command Handlers ---- */
static int handle_get_device_info(struct mtpd_ctx *ctx, uint32_t txid)
{
	static const uint16_t ops[] = {
		MTP_OP_GET_DEVICE_INFO,
		MTP_OP_OPEN_SESSION,
		MTP_OP_CLOSE_SESSION,
		MTP_OP_GET_STORAGE_IDS,
		MTP_OP_GET_STORAGE_INFO,
		MTP_OP_GET_NUM_OBJECTS,
		MTP_OP_GET_OBJECT_HANDLES,
		MTP_OP_GET_OBJECT_INFO,
		MTP_OP_GET_OBJECT,
		MTP_OP_GET_THUMB,
		MTP_OP_DELETE_OBJECT,
		MTP_OP_SEND_OBJECT_INFO,
		MTP_OP_SEND_OBJECT,
		MTP_OP_RESET_DEVICE,
		MTP_OP_GET_DEVICE_PROP_DESC,
		MTP_OP_GET_DEVICE_PROP_VALUE,
		MTP_OP_GET_PARTIAL_OBJECT,
		MTP_OP_GET_PARTIAL_OBJECT_64,
		MTP_OP_GET_OBJ_PROPS_SUPPORTED,
		MTP_OP_GET_OBJ_PROP_DESC,
		MTP_OP_GET_OBJ_PROP_VALUE,
		MTP_OP_SET_OBJ_PROP_VALUE,
		MTP_OP_GET_OBJ_PROP_LIST,
	};
	static const uint16_t events[] = {
		0x4002u, 0x4003u, 0x4004u, 0x4005u, 0x4006u, 0x4007u, 0x400Au
	};
	static const uint16_t dprops[] = {
		MTP_DPROP_BATTERY_LEVEL,
		MTP_DPROP_FRIENDLY_NAME,
	};
	static const uint16_t fmts[] = {
		MTP_FMT_UNDEFINED,
		MTP_FMT_ASSOCIATION,
		MTP_FMT_TEXT,
		MTP_FMT_WAV,
		MTP_FMT_MP3,
		MTP_FMT_MOV,
		MTP_FMT_EXIF_JPEG,
		MTP_FMT_PNG,
		MTP_FMT_HEIF,
		MTP_FMT_MP4,
	};
	struct mtpd_buf b;
	int rc;

	mbuf_init(&b);
	mbuf_put_u16(&b, 100u);                       /* StandardVersion = 1.00 */
	mbuf_put_u32(&b, 6u);                         /* MTPVendorExtensionID = 6 (Microsoft) */
	mbuf_put_u16(&b, 100u);                       /* MTPVersion = 1.00 */
	mbuf_put_ptp_str(&b, "microsoft.com: 1.0;");  /* MTPExtensions */
	mbuf_put_u16(&b, 0u);                         /* FunctionalMode = Standard */
	mbuf_put_u16_array(&b, ops, (uint32_t)(sizeof(ops) / sizeof(ops[0])));
	mbuf_put_u16_array(&b, events, (uint32_t)(sizeof(events) / sizeof(events[0])));
	mbuf_put_u16_array(&b, dprops, (uint32_t)(sizeof(dprops) / sizeof(dprops[0])));
	mbuf_put_u16_array(&b, NULL, 0u);             /* CaptureFormats */
	mbuf_put_u16_array(&b, fmts, (uint32_t)(sizeof(fmts) / sizeof(fmts[0])));
	mbuf_put_ptp_str(&b, "UniXNU");               /* Manufacturer */
	mbuf_put_ptp_str(&b, ctx->friendly_name);     /* Model */
	mbuf_put_ptp_str(&b, "26.6.2-MTP1.1");        /* DeviceVersion */
	mbuf_put_ptp_str(&b, ctx->serial_str);        /* SerialNumber */

	if (b.oom) {
		mbuf_free(&b);
		return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
	}
	rc = mtpd_send_data_buf(ctx, MTP_OP_GET_DEVICE_INFO, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_get_storage_ids(struct mtpd_ctx *ctx, uint32_t txid)
{
	struct mtpd_buf b;
	uint32_t count = 0u;
	int rc;
	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	mtpd_refresh_storage_roots(ctx);
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		if (ctx->storages[i].root_ready) count++;
	}
	mbuf_init(&b);
	mbuf_put_u32(&b, count);
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		if (ctx->storages[i].root_ready) mbuf_put_u32(&b, ctx->storages[i].id);
	}
	mtpd_unlock(ctx);
	rc = b.oom ? -ENOMEM : mtpd_send_data_buf(ctx, MTP_OP_GET_STORAGE_IDS, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_get_storage_info(struct mtpd_ctx *ctx, uint32_t txid, uint32_t storage_id)
{
	struct mtpd_storage *st;
	struct statvfs vfs;
	struct mtpd_buf b;
	uint64_t max_cap = 0u;
	uint64_t free_bytes = 0u;
	char root_copy[PATH_MAX];
	char desc_copy[64], label_copy[32];
	int rc;

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	mtpd_refresh_storage_roots(ctx);
	st = mtpd_find_storage(ctx, storage_id);
	if (!st || !st->root_ready) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_STORAGE_ID, txid, 0u, NULL);
	}
	snprintf(root_copy, sizeof(root_copy), "%.*s", (int)(sizeof(root_copy) - 1u), st->root_real);
	snprintf(desc_copy, sizeof(desc_copy), "%.*s", (int)(sizeof(desc_copy) - 1u), st->desc);
	snprintf(label_copy, sizeof(label_copy), "%.*s", (int)(sizeof(label_copy) - 1u), st->label);
	mtpd_unlock(ctx);

	if (statvfs(root_copy, &vfs) == 0) {
		uint64_t frsize = vfs.f_frsize ? (uint64_t)vfs.f_frsize : (uint64_t)vfs.f_bsize;
		max_cap = (uint64_t)vfs.f_blocks * frsize;
		free_bytes = (uint64_t)vfs.f_bavail * frsize;
	}

	mbuf_init(&b);
	mbuf_put_u16(&b, 0x0003u);         /* StorageType: Fixed RAM / Internal */
	mbuf_put_u16(&b, 0x0002u);         /* FilesystemType: Generic Hierarchical */
	mbuf_put_u16(&b, 0x0000u);         /* AccessCapability: Read-Write */
	mbuf_put_u64(&b, max_cap);         /* MaxCapacity */
	mbuf_put_u64(&b, free_bytes);      /* FreeSpaceInBytes */
	mbuf_put_u32(&b, 0xFFFFFFFFu);     /* FreeSpaceInImages/Objects */
	mbuf_put_ptp_str(&b, desc_copy);   /* StorageDescription */
	mbuf_put_ptp_str(&b, label_copy);  /* VolumeLabel */

	rc = b.oom ? -ENOMEM : mtpd_send_data_buf(ctx, MTP_OP_GET_STORAGE_INFO, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static bool mtpd_obj_matches_query(const struct mtpd_obj *o, uint32_t storage_id,
                                   uint32_t fmt, uint32_t parent_req)
{
	if (o->deleted) return false;
	if (storage_id != 0xFFFFFFFFu && o->storage_id != storage_id) return false;
	if (fmt != 0u && fmt != 0xFFFFFFFFu && o->format != fmt) return false;
	if (parent_req == 0u) return true;
	if (parent_req == 0xFFFFFFFFu) return o->parent_handle == 0u;
	return o->parent_handle == parent_req;
}

static int handle_get_num_or_handles(struct mtpd_ctx *ctx, uint16_t op, uint32_t txid,
                                     uint32_t nparams, const uint32_t *params)
{
	uint32_t storage_id = nparams >= 1u ? params[0] : 0xFFFFFFFFu;
	uint32_t fmt = nparams >= 2u ? params[1] : 0u;
	uint32_t parent = nparams >= 3u ? params[2] : 0u;

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	if (storage_id != 0xFFFFFFFFu && mtpd_storage_index(ctx, storage_id) < 0) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_STORAGE_ID, txid, 0u, NULL);
	}
	if (parent != 0u && parent != 0xFFFFFFFFu) {
		struct mtpd_obj *po = mtpd_find_obj(ctx, parent);
		if (!po || !po->is_dir) {
			mtpd_unlock(ctx);
			return mtpd_send_response(ctx, MTP_RESP_INVALID_PARENT_OBJECT, txid, 0u, NULL);
		}
	}

	bool recursive = (parent == 0u);
	mtpd_ensure_scanned(ctx, storage_id, parent, recursive);

	uint32_t count = 0u;
	for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
		if (mtpd_obj_matches_query(&ctx->objs[i], storage_id, fmt, parent)) {
			count++;
		}
	}

	if (op == MTP_OP_GET_NUM_OBJECTS) {
		mtpd_unlock(ctx);
		mtpd_watcher_kick(ctx);
		return mtpd_send_response(ctx, MTP_RESP_OK, txid, 1u, &count);
	}

	struct mtpd_buf b;
	mbuf_init(&b);
	mbuf_put_u32(&b, count);
	for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
		if (mtpd_obj_matches_query(&ctx->objs[i], storage_id, fmt, parent)) {
			mbuf_put_u32(&b, ctx->objs[i].handle);
		}
	}
	mtpd_unlock(ctx);
	mtpd_watcher_kick(ctx);
	int rc = b.oom ? -ENOMEM : mtpd_send_data_buf(ctx, op, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_get_object_info(struct mtpd_ctx *ctx, uint32_t txid, uint32_t handle)
{
	struct mtpd_obj *o;
	struct mtpd_storage *st;
	struct stat sb;
	struct mtpd_buf b;
	char ctime_s[32], mtime_s[32], path_copy[PATH_MAX], name_copy[256];
	uint32_t size32, storage_id, parent_handle;
	uint16_t format, thumb_fmt = 0u;
	uint32_t thumb_size = 0u;
	uint8_t is_dir;
	uint64_t fsize;
	int64_t fctime, fmtime;
	int rc;

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	o = mtpd_find_obj(ctx, handle);
	if (!o) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
	}
	st = mtpd_find_storage(ctx, o->storage_id);
	if (!o->is_dir && st && mtpd_verify_existing_path_safe(st, o->full_path, &sb) && S_ISREG(sb.st_mode)) {
		o->size = sb.st_size > 0 ? (uint64_t)sb.st_size : 0u;
		o->mtime = (int64_t)sb.st_mtime;
		o->ctime = (int64_t)sb.st_ctime;
	}
	storage_id = o->storage_id;
	format = o->format;
	parent_handle = o->parent_handle;
	is_dir = o->is_dir;
	fsize = o->size;
	fctime = o->ctime;
	fmtime = o->mtime;
	snprintf(name_copy, sizeof(name_copy), "%.*s", (int)(sizeof(name_copy) - 1u), o->name);
	snprintf(path_copy, sizeof(path_copy), "%.*s", (int)(sizeof(path_copy) - 1u), o->full_path);
	mtpd_unlock(ctx);

	if (!is_dir && format == MTP_FMT_EXIF_JPEG) {
		size_t scan_cap = sizeof(ctx->stream_buf) < MTP_EXIF_SCAN_MAX
		                      ? sizeof(ctx->stream_buf)
		                      : MTP_EXIF_SCAN_MAX;
		if (mtpd_probe_jpeg_thumb_file(path_copy, ctx->stream_buf, scan_cap,
		                               NULL, &thumb_size)) {
			thumb_fmt = MTP_FMT_EXIF_JPEG;
		}
	}

	size32 = fsize >= 0xFFFFFFFFULL ? 0xFFFFFFFFu : (uint32_t)fsize;
	mtpd_format_ptp_time(fctime, ctime_s);
	mtpd_format_ptp_time(fmtime, mtime_s);

	mbuf_init(&b);
	mbuf_put_u32(&b, storage_id);                           /* StorageID */
	mbuf_put_u16(&b, format);                               /* ObjectFormat */
	mbuf_put_u16(&b, 0x0000u);                              /* ProtectionStatus */
	mbuf_put_u32(&b, size32);                               /* ObjectCompressedSize */
	mbuf_put_u16(&b, thumb_fmt);                            /* ThumbFormat */
	mbuf_put_u32(&b, thumb_size);                           /* ThumbCompressedSize */
	mbuf_put_u32(&b, 0u);                                   /* ThumbPixWidth */
	mbuf_put_u32(&b, 0u);                                   /* ThumbPixHeight */
	mbuf_put_u32(&b, 0u);                                   /* ImagePixWidth */
	mbuf_put_u32(&b, 0u);                                   /* ImagePixHeight */
	mbuf_put_u32(&b, 0u);                                   /* ImageBitDepth */
	mbuf_put_u32(&b, parent_handle);                        /* ParentObject */
	mbuf_put_u16(&b, is_dir ? 0x0001u : 0x0000u);           /* AssociationType (GenericFolder) */
	mbuf_put_u32(&b, 0u);                                   /* AssociationDesc */
	mbuf_put_u32(&b, 0u);                                   /* SequenceNumber */
	mbuf_put_ptp_str(&b, name_copy);                        /* Filename */
	mbuf_put_ptp_str(&b, ctime_s);                          /* CaptureDate */
	mbuf_put_ptp_str(&b, mtime_s);                          /* ModificationDate */
	mbuf_put_ptp_str(&b, "");                               /* Keywords */

	rc = b.oom ? -ENOMEM : mtpd_send_data_buf(ctx, MTP_OP_GET_OBJECT_INFO, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_get_thumb(struct mtpd_ctx *ctx, uint32_t txid, uint32_t handle)
{
	struct mtpd_obj *o;
	struct mtpd_storage st_copy;
	char path_copy[PATH_MAX];
	uint16_t format;
	struct stat sb;
	size_t thumb_off = 0u;
	uint32_t thumb_len = 0u;
	int rc;

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	o = mtpd_find_obj(ctx, handle);
	if (!o || o->is_dir) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
	}
	struct mtpd_storage *st = mtpd_find_storage(ctx, o->storage_id);
	if (!st || !st->root_ready) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_NO_THUMBNAIL, txid, 0u, NULL);
	}
	st_copy = *st;
	format = o->format;
	snprintf(path_copy, sizeof(path_copy), "%.*s", (int)(sizeof(path_copy) - 1u), o->full_path);
	mtpd_unlock(ctx);

	if (format != MTP_FMT_EXIF_JPEG || !mtpd_verify_existing_path_safe(&st_copy, path_copy, &sb) ||
	    !S_ISREG(sb.st_mode)) {
		return mtpd_send_response(ctx, MTP_RESP_NO_THUMBNAIL, txid, 0u, NULL);
	}
	size_t scan_cap = sizeof(ctx->stream_buf) < MTP_EXIF_SCAN_MAX
	                      ? sizeof(ctx->stream_buf)
	                      : MTP_EXIF_SCAN_MAX;
	if (!mtpd_probe_jpeg_thumb_file(path_copy, ctx->stream_buf, scan_cap,
	                                &thumb_off, &thumb_len)) {
		return mtpd_send_response(ctx, MTP_RESP_NO_THUMBNAIL, txid, 0u, NULL);
	}
	/* Move extracted EXIF thumbnail in-place behind 12B MTP DATA header (0 malloc, 0 overlap UB). */
	uint32_t total = MTP_HDR_BYTES + thumb_len;
	memmove(ctx->stream_buf + MTP_HDR_BYTES, ctx->stream_buf + thumb_off, thumb_len);
	wr_le32(ctx->stream_buf + 0u, total);
	wr_le16(ctx->stream_buf + 4u, MTP_CONTAINER_DATA);
	wr_le16(ctx->stream_buf + 6u, MTP_OP_GET_THUMB);
	wr_le32(ctx->stream_buf + 8u, txid);
	rc = mtpd_write_all(ctx, ctx->stream_buf, total);
	if (rc < 0) return rc;
	rc = mtpd_finish_tx_container(ctx, total);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_get_object_range(struct mtpd_ctx *ctx, uint16_t op, uint32_t txid,
                                   uint32_t handle, uint64_t offset, uint64_t req_len,
                                   bool partial)
{
	struct mtpd_obj *o;
	struct mtpd_storage st_copy;
	char path_copy[PATH_MAX];
	struct stat sb;
	int fd, rc;
	uint64_t file_size, to_send, sent = 0u, total_wire;
	uint8_t hdr[MTP_HDR_BYTES];

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	o = mtpd_find_obj(ctx, handle);
	if (!o || o->is_dir) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
	}
	struct mtpd_storage *st = mtpd_find_storage(ctx, o->storage_id);
	if (!st || !st->root_ready) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
	}
	st_copy = *st;
	snprintf(path_copy, sizeof(path_copy), "%.*s", (int)(sizeof(path_copy) - 1u), o->full_path);
	mtpd_unlock(ctx);

	if (!mtpd_verify_existing_path_safe(&st_copy, path_copy, &sb) || !S_ISREG(sb.st_mode)) {
		return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
	}

	fd = open(path_copy, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) {
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
		close(fd);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	file_size = sb.st_size > 0 ? (uint64_t)sb.st_size : 0u;
	mtpd_lock(ctx);
	o = mtpd_find_obj(ctx, handle);
	if (o) o->size = file_size;
	mtpd_unlock(ctx);

	if (partial) {
		if (offset >= file_size || offset > (uint64_t)INT64_MAX) {
			to_send = 0u;
		} else {
			uint64_t rem = file_size - offset;
			to_send = req_len < rem ? req_len : rem;
		}
		if (offset > 0u && to_send > 0u && lseek(fd, (off_t)offset, SEEK_SET) < 0) {
			close(fd);
			return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
		}
	} else {
		to_send = file_size;
	}

	total_wire = (uint64_t)MTP_HDR_BYTES + to_send;
	wr_le32(hdr + 0u, total_wire >= 0xFFFFFFFFULL ? 0xFFFFFFFFu : (uint32_t)total_wire);
	wr_le16(hdr + 4u, MTP_CONTAINER_DATA);
	wr_le16(hdr + 6u, op);
	wr_le32(hdr + 8u, txid);

	/* Stream 12-byte MTP DATA header coalesced with the leading file payload in
	 * constant 128 KiB memory chunks. Never emit an isolated 12-byte Bulk IN write
	 * or an unaligned mid-stream chunk (< 512/1024 MPS) that could prematurely
	 * terminate the MTP container on Windows WpdMtp.dll. */
	size_t first_cap = mtpd_first_chunk_payload_cap(sizeof(ctx->stream_buf));
	size_t first_want = to_send < (uint64_t)first_cap ? (size_t)to_send : first_cap;
	size_t first_got = 0u;
	memcpy(ctx->stream_buf, hdr, MTP_HDR_BYTES);
	rc = 0;
	while (first_got < first_want) {
		ssize_t r = read(fd, ctx->stream_buf + MTP_HDR_BYTES + first_got,
		                 first_want - first_got);
		if (r < 0) {
			if (errno == EINTR) continue;
			rc = -errno;
			break;
		}
		if (r == 0) {
			/* File shrank mid-read: zero-pad remaining promised bytes so USB framing stays intact. */
			memset(ctx->stream_buf + MTP_HDR_BYTES + first_got, 0, first_want - first_got);
			first_got = first_want;
			break;
		}
		first_got += (size_t)r;
	}
	if (rc == 0) {
		rc = mtpd_write_all(ctx, ctx->stream_buf, MTP_HDR_BYTES + first_want);
		sent = (uint64_t)first_want;
	}
	while (rc == 0 && sent < to_send) {
		size_t want = (to_send - sent) > sizeof(ctx->stream_buf)
		                  ? sizeof(ctx->stream_buf)
		                  : (size_t)(to_send - sent);
		size_t got = 0u;
		while (got < want) {
			ssize_t r = read(fd, ctx->stream_buf + got, want - got);
			if (r < 0) {
				if (errno == EINTR) continue;
				rc = -errno;
				break;
			}
			if (r == 0) {
				/* File shrank mid-read: zero-pad remaining promised bytes so USB framing stays intact. */
				memset(ctx->stream_buf + got, 0, want - got);
				got = want;
				break;
			}
			got += (size_t)r;
		}
		if (rc == 0) {
			rc = mtpd_write_all(ctx, ctx->stream_buf, want);
			sent += (uint64_t)want;
		}
	}
	close(fd);
	if (rc < 0) return rc;
	rc = mtpd_finish_tx_container(ctx, total_wire);
	if (rc < 0) return rc;

	if (partial) {
		uint32_t actual = to_send >= 0xFFFFFFFFULL ? 0xFFFFFFFFu : (uint32_t)to_send;
		return mtpd_send_response(ctx, MTP_RESP_OK, txid, 1u, &actual);
	}
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_delete_object(struct mtpd_ctx *ctx, uint32_t txid, uint32_t handle)
{
	struct mtpd_obj *o;
	struct mtpd_storage st_copy;
	char path_copy[PATH_MAX];
	int rc;

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	o = mtpd_find_obj(ctx, handle);
	if (!o) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
	}
	struct mtpd_storage *st = mtpd_find_storage(ctx, o->storage_id);
	if (!st || !st->root_ready) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_STORAGE_ID, txid, 0u, NULL);
	}
	st_copy = *st;
	snprintf(path_copy, sizeof(path_copy), "%.*s", (int)(sizeof(path_copy) - 1u), o->full_path);
	mtpd_unlock(ctx);

	rc = mtpd_delete_tree_safe(&st_copy, path_copy, 0u);
	if (rc < 0) {
		return mtpd_send_response(ctx,
		    (rc == -EACCES || rc == -EPERM) ? MTP_RESP_ACCESS_DENIED : MTP_RESP_GENERAL_ERROR,
		    txid, 0u, NULL);
	}
	mtpd_lock(ctx);
	mtpd_mark_subtree_deleted(ctx, handle);
	mtpd_unlock(ctx);
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int mtpd_drain_rx_bytes(struct mtpd_ctx *ctx, uint64_t rem)
{
	while (rem > 0u) {
		size_t chunk = rem > sizeof(ctx->stream_buf) ? sizeof(ctx->stream_buf) : (size_t)rem;
		int rc = mtpd_read_exact(ctx, ctx->stream_buf, chunk);
		if (rc < 0) return rc;
		rem -= chunk;
	}
	return 0;
}

static int handle_send_object_info(struct mtpd_ctx *ctx, uint32_t txid,
                                   uint32_t nparams, const uint32_t *params)
{
	uint8_t hdr[MTP_HDR_BYTES];
	uint32_t req_storage = nparams >= 1u ? params[0] : 0u;
	uint32_t req_parent = nparams >= 2u ? params[1] : 0u;
	uint32_t data_len, payload_len;
	uint16_t dtype, dcode;
	uint8_t *payload;
	int rc;

	/* Always consume the Host->Device Data container first so the Bulk OUT stream stays aligned. */
	rc = mtpd_read_exact(ctx, hdr, MTP_HDR_BYTES);
	if (rc < 0) return rc;
	data_len = rd_le32(hdr + 0u);
	dtype = rd_le16(hdr + 4u);
	dcode = rd_le16(hdr + 6u);
	if (dtype != MTP_CONTAINER_DATA || dcode != MTP_OP_SEND_OBJECT_INFO || data_len < MTP_HDR_BYTES) {
		return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
	}
	payload_len = data_len - MTP_HDR_BYTES;
	if (payload_len > MTP_MAX_OBJINFO_BYTES) {
		rc = mtpd_drain_rx_bytes(ctx, payload_len);
		if (rc < 0) return rc;
		return mtpd_send_response(ctx, MTP_RESP_INVALID_PARAMETER, txid, 0u, NULL);
	}
	payload = (uint8_t *)malloc(payload_len ? payload_len : 1u);
	if (!payload) {
		rc = mtpd_drain_rx_bytes(ctx, payload_len);
		if (rc < 0) return rc;
		return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
	}
	if (payload_len > 0u) {
		rc = mtpd_read_exact(ctx, payload, payload_len);
		if (rc < 0) {
			free(payload);
			return rc;
		}
	}

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		free(payload);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	mtpd_unlock(ctx);
	if (payload_len < 53u) {
		free(payload);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_PARAMETER, txid, 0u, NULL);
	}

	uint16_t obj_fmt = rd_le16(payload + 4u);
	uint32_t obj_size = rd_le32(payload + 8u);
	char fname[256];
	size_t consumed = mtpd_decode_ptp_str(payload + 52u, payload_len - 52u, fname, sizeof(fname));
	free(payload);

	if (consumed == 0u || !mtpd_validate_filename(fname)) {
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	mtpd_refresh_storage_roots(ctx);
	uint32_t target_sid = (req_storage == 0u || req_storage == 0xFFFFFFFFu)
	                          ? MTP_STORAGE_DOWNLOADS
	                          : req_storage;
	struct mtpd_storage *st = mtpd_find_storage(ctx, target_sid);
	if (!st || !st->root_ready) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_STORAGE_ID, txid, 0u, NULL);
	}

	const char *parent_dir = st->root_real;
	uint32_t norm_parent = 0u;
	if (req_parent != 0u && req_parent != 0xFFFFFFFFu) {
		struct mtpd_obj *po = mtpd_find_obj(ctx, req_parent);
		if (!po || !po->is_dir || po->storage_id != st->id) {
			mtpd_unlock(ctx);
			return mtpd_send_response(ctx, MTP_RESP_INVALID_PARENT_OBJECT, txid, 0u, NULL);
		}
		parent_dir = po->full_path;
		norm_parent = po->handle;
	}

	char target_path[PATH_MAX];
	if (!mtpd_build_safe_child_path(st, parent_dir, fname, target_path)) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	/* Refuse overwriting a pre-existing symlink at target_path. */
	struct stat exist_st;
	bool existed = (lstat(target_path, &exist_st) == 0);
	if (existed && S_ISLNK(exist_st.st_mode)) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}

	if (obj_fmt == MTP_FMT_ASSOCIATION) {
		int mkrc = mkdir(target_path, 0755);
		if (mkrc != 0 && errno != EEXIST) {
			int mkerr = errno;
			mtpd_unlock(ctx);
			return mtpd_send_response(ctx,
			    mkerr == ENOSPC ? MTP_RESP_STORE_FULL : MTP_RESP_ACCESS_DENIED,
			    txid, 0u, NULL);
		}
		if (mkrc == 0 && st->has_owner) {
			mtpd_fchown_dir_nofollow(target_path, st->owner_uid, st->owner_gid);
		}
		struct stat dsb;
		if (!mtpd_verify_existing_path_safe(st, target_path, &dsb) || !S_ISDIR(dsb.st_mode)) {
			mtpd_unlock(ctx);
			return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
		}
		struct mtpd_obj *dir_obj = mtpd_add_or_update_obj(
		    ctx, st->id, norm_parent, fname, target_path, MTP_FMT_ASSOCIATION, true,
		    0u, (int64_t)dsb.st_mtime, (int64_t)dsb.st_ctime);
		if (!dir_obj) {
			mtpd_unlock(ctx);
			return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
		}
		uint32_t resp[3] = { st->id, norm_parent, dir_obj->handle };
		mtpd_clear_pending_send(ctx);
		mtpd_unlock(ctx);
		mtpd_watcher_kick(ctx);
		return mtpd_send_response(ctx, MTP_RESP_OK, txid, 3u, resp);
	}

	/* Pre-flight free space check so oversized uploads fail fast with STORE_FULL. */
	if (obj_size > 0u && obj_size != 0xFFFFFFFFu) {
		struct statvfs vfs;
		if (statvfs(st->root_real, &vfs) == 0) {
			uint64_t frsize = vfs.f_frsize ? (uint64_t)vfs.f_frsize : (uint64_t)vfs.f_bsize;
			uint64_t free_bytes = (uint64_t)vfs.f_bavail * frsize;
			if (free_bytes < (uint64_t)obj_size) {
				mtpd_unlock(ctx);
				return mtpd_send_response(ctx, MTP_RESP_STORE_FULL, txid, 0u, NULL);
			}
		}
	}

	/* Regular file: register handle and stage pending SendObject. */
	uint16_t eff_fmt = obj_fmt ? obj_fmt : mtpd_guess_format(fname, false);
	struct mtpd_obj *fobj = mtpd_add_or_update_obj(
	    ctx, st->id, norm_parent, fname, target_path, eff_fmt, false, obj_size,
	    (int64_t)time(NULL), (int64_t)time(NULL));
	if (!fobj) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
	}
	ctx->pending_send = 1u;
	ctx->pending_existed = existed ? 1u : 0u;
	ctx->pending_handle = fobj->handle;
	ctx->pending_storage_id = st->id;
	ctx->pending_parent_handle = norm_parent;
	ctx->pending_format = eff_fmt;
	ctx->pending_size = obj_size;
	snprintf(ctx->pending_name, sizeof(ctx->pending_name), "%.*s", (int)(sizeof(ctx->pending_name) - 1u), fname);
	snprintf(ctx->pending_path, sizeof(ctx->pending_path), "%.*s", (int)(sizeof(ctx->pending_path) - 1u), target_path);

	uint32_t resp[3] = { st->id, norm_parent, fobj->handle };
	mtpd_unlock(ctx);
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 3u, resp);
}

static void mtpd_abort_pending_file(struct mtpd_ctx *ctx, const char *path,
                                    uint32_t handle, uint8_t existed)
{
	if (!existed && path && path[0] != '\0') {
		(void)unlink(path);
	}
	mtpd_lock(ctx);
	if (!existed && handle > 0u) {
		struct mtpd_obj *o = mtpd_find_obj(ctx, handle);
		if (o) o->deleted = 1u;
	}
	mtpd_clear_pending_send(ctx);
	mtpd_unlock(ctx);
}

static int handle_send_object(struct mtpd_ctx *ctx, uint32_t txid)
{
	uint8_t hdr[MTP_HDR_BYTES];
	uint32_t data_len;
	uint16_t dtype, dcode;
	uint64_t payload_len;
	uint32_t pend_handle = 0u, pend_sid = 0u;
	uint8_t pend_existed = 0u, is_open = 0u, has_pend = 0u, has_owner = 0u;
	uid_t owner_uid = 0;
	gid_t owner_gid = 0;
	char pend_path[PATH_MAX];
	char root_real[PATH_MAX];
	int rc;

	pend_path[0] = '\0';
	root_real[0] = '\0';

	rc = mtpd_read_exact(ctx, hdr, MTP_HDR_BYTES);
	if (rc < 0) {
		mtpd_lock(ctx);
		if (!ctx->pending_existed && ctx->pending_handle > 0u) {
			struct mtpd_obj *po = mtpd_find_obj(ctx, ctx->pending_handle);
			if (po) po->deleted = 1u;
		}
		mtpd_clear_pending_send(ctx);
		mtpd_unlock(ctx);
		return rc;
	}
	data_len = rd_le32(hdr + 0u);
	dtype = rd_le16(hdr + 4u);
	dcode = rd_le16(hdr + 6u);
	if (dtype != MTP_CONTAINER_DATA || dcode != MTP_OP_SEND_OBJECT ||
	    (data_len != 0xFFFFFFFFu && data_len < MTP_HDR_BYTES)) {
		mtpd_lock(ctx);
		mtpd_clear_pending_send(ctx);
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
	}

	mtpd_lock(ctx);
	is_open = ctx->session_open;
	has_pend = ctx->pending_send;
	pend_existed = ctx->pending_existed;
	pend_handle = ctx->pending_handle;
	pend_sid = ctx->pending_storage_id;
	payload_len = (data_len == 0xFFFFFFFFu) ? ctx->pending_size : (uint64_t)(data_len - MTP_HDR_BYTES);
	if (has_pend) {
		snprintf(pend_path, sizeof(pend_path), "%.*s", (int)(sizeof(pend_path) - 1u), ctx->pending_path);
		struct mtpd_storage *st = mtpd_find_storage(ctx, pend_sid);
		if (st && st->root_ready) {
			snprintf(root_real, sizeof(root_real), "%.*s", (int)(sizeof(root_real) - 1u), st->root_real);
			has_owner = st->has_owner;
			owner_uid = st->owner_uid;
			owner_gid = st->owner_gid;
		}
	}
	mtpd_unlock(ctx);

	if (!is_open) {
		mtpd_abort_pending_file(ctx, NULL, 0u, 1u);
		if (data_len != 0xFFFFFFFFu) (void)mtpd_drain_rx_bytes(ctx, payload_len);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	if (!has_pend) {
		if (data_len != 0xFFFFFFFFu) (void)mtpd_drain_rx_bytes(ctx, payload_len);
		return mtpd_send_response(ctx, MTP_RESP_NO_VALID_OBJECT_INFO, txid, 0u, NULL);
	}
	if (data_len == 0xFFFFFFFFu && payload_len == 0xFFFFFFFFu) {
		mtpd_abort_pending_file(ctx, NULL, pend_handle, pend_existed);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_PARAMETER, txid, 0u, NULL);
	}

	if (root_real[0] == '\0' || !mtpd_path_within_root(pend_path, root_real)) {
		mtpd_abort_pending_file(ctx, NULL, pend_handle, pend_existed);
		(void)mtpd_drain_rx_bytes(ctx, payload_len);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}

	/* Write to a same-directory hidden staging file and atomically rename() on completion
	 * so an abrupt SIGKILL, power loss, or USB reset never corrupts an existing file or
	 * leaves a half-written orphan visible in DCIM/Downloads. */
	char tmp_path[PATH_MAX];
	const char *slash = strrchr(pend_path, '/');
	size_t dir_len = slash ? (size_t)(slash - pend_path) : 0u;
	if (!slash || dir_len == 0u || dir_len + 48u >= sizeof(tmp_path)) {
		mtpd_abort_pending_file(ctx, NULL, pend_handle, pend_existed);
		(void)mtpd_drain_rx_bytes(ctx, payload_len);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	int fd = -1;
	int open_err = EEXIST;
	for (uint32_t seq = 0u; seq < 8u && fd < 0; ++seq) {
		memcpy(tmp_path, pend_path, dir_len);
		int tn = snprintf(tmp_path + dir_len, sizeof(tmp_path) - dir_len,
		                  "/%s%lu_%u_%u", MTP_STAGING_TMP_PREFIX,
		                  (unsigned long)getpid(), pend_handle, seq);
		if (tn <= 0 || (size_t)tn >= sizeof(tmp_path) - dir_len) {
			open_err = ENAMETOOLONG;
			break;
		}
		if (!mtpd_path_within_root(tmp_path, root_real)) {
			open_err = EACCES;
			break;
		}
		fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
		if (fd < 0) {
			open_err = errno;
			if (open_err != EEXIST) break;
		}
	}
	if (fd < 0) {
		uint16_t err_code = (open_err == ENOSPC) ? MTP_RESP_STORE_FULL : MTP_RESP_ACCESS_DENIED;
		mtpd_abort_pending_file(ctx, NULL, pend_handle, pend_existed);
		(void)mtpd_drain_rx_bytes(ctx, payload_len);
		return mtpd_send_response(ctx, err_code, txid, 0u, NULL);
	}

	uint64_t rem = payload_len;
	uint64_t written = 0u;
	uint16_t resp_code = MTP_RESP_OK;
	while (rem > 0u) {
		size_t chunk = rem > sizeof(ctx->stream_buf) ? sizeof(ctx->stream_buf) : (size_t)rem;
		rc = mtpd_read_exact(ctx, ctx->stream_buf, chunk);
		if (rc < 0) {
			close(fd);
			(void)unlink(tmp_path);
			mtpd_abort_pending_file(ctx, NULL, pend_handle, pend_existed);
			return rc;
		}
		if (resp_code == MTP_RESP_OK) {
			size_t woff = 0u;
			while (woff < chunk) {
				ssize_t w = write(fd, ctx->stream_buf + woff, chunk - woff);
				if (w < 0) {
					if (errno == EINTR) continue;
					resp_code = (errno == ENOSPC) ? MTP_RESP_STORE_FULL : MTP_RESP_GENERAL_ERROR;
					break;
				}
				woff += (size_t)w;
				written += (uint64_t)w;
			}
		}
		rem -= chunk;
	}
	if (resp_code == MTP_RESP_OK && has_owner) {
		if (fchown(fd, owner_uid, owner_gid) != 0) {
			/* Best-effort: succeeds as root on iOS (mobile:mobile); may EPERM in non-root host tests. */
		}
	}
	if (close(fd) != 0 && resp_code == MTP_RESP_OK) {
		resp_code = (errno == ENOSPC) ? MTP_RESP_STORE_FULL : MTP_RESP_GENERAL_ERROR;
	}

	if (resp_code != MTP_RESP_OK) {
		(void)unlink(tmp_path);
		mtpd_abort_pending_file(ctx, NULL, pend_handle, pend_existed);
		return mtpd_send_response(ctx, resp_code, txid, 0u, NULL);
	}

	/* Re-verify destination is not a symlink right before atomic publish. */
	struct stat dst_sb;
	if (lstat(pend_path, &dst_sb) == 0 && S_ISLNK(dst_sb.st_mode)) {
		(void)unlink(tmp_path);
		mtpd_abort_pending_file(ctx, NULL, pend_handle, pend_existed);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	if (rename(tmp_path, pend_path) != 0) {
		int rerr = errno;
		(void)unlink(tmp_path);
		mtpd_abort_pending_file(ctx, NULL, pend_handle, pend_existed);
		return mtpd_send_response(ctx,
		    rerr == ENOSPC ? MTP_RESP_STORE_FULL : MTP_RESP_ACCESS_DENIED,
		    txid, 0u, NULL);
	}

	struct stat sb;
	bool got_stat = (lstat(pend_path, &sb) == 0);
	mtpd_lock(ctx);
	struct mtpd_obj *o = mtpd_find_obj(ctx, pend_handle);
	if (o) {
		o->size = written;
		if (got_stat) {
			o->mtime = (int64_t)sb.st_mtime;
			o->ctime = (int64_t)sb.st_ctime;
		}
	}
	mtpd_clear_pending_send(ctx);
	mtpd_unlock(ctx);
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_get_device_prop(struct mtpd_ctx *ctx, uint16_t op, uint32_t txid, uint32_t prop_code)
{
	struct mtpd_buf b;
	int rc;

	mbuf_init(&b);
	if (prop_code == MTP_DPROP_FRIENDLY_NAME) {
		if (op == MTP_OP_GET_DEVICE_PROP_DESC) {
			mbuf_put_u16(&b, MTP_DPROP_FRIENDLY_NAME);
			mbuf_put_u16(&b, MTP_TYPE_STR);
			mbuf_put_u8(&b, 0x00u); /* GetOnly */
			mbuf_put_ptp_str(&b, ctx->friendly_name); /* Factory default */
			mbuf_put_ptp_str(&b, ctx->friendly_name); /* Current value */
			mbuf_put_u8(&b, 0x00u); /* FormFlag = None */
		} else {
			mbuf_put_ptp_str(&b, ctx->friendly_name);
		}
	} else if (prop_code == MTP_DPROP_BATTERY_LEVEL) {
		if (op == MTP_OP_GET_DEVICE_PROP_DESC) {
			mbuf_put_u16(&b, MTP_DPROP_BATTERY_LEVEL);
			mbuf_put_u16(&b, MTP_TYPE_UINT8);
			mbuf_put_u8(&b, 0x00u); /* GetOnly */
			mbuf_put_u8(&b, 100u);  /* Default */
			mbuf_put_u8(&b, 100u);  /* Current */
			mbuf_put_u8(&b, 0x01u); /* FormFlag = Range */
			mbuf_put_u8(&b, 0u);    /* Min */
			mbuf_put_u8(&b, 100u);  /* Max */
			mbuf_put_u8(&b, 1u);    /* Step */
		} else {
			mbuf_put_u8(&b, 100u);
		}
	} else {
		mbuf_free(&b);
		return mtpd_send_response(ctx, MTP_RESP_DEV_PROP_NOT_SUPP, txid, 0u, NULL);
	}

	rc = b.oom ? -ENOMEM : mtpd_send_data_buf(ctx, op, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_get_obj_props_supported(struct mtpd_ctx *ctx, uint32_t txid)
{
	struct mtpd_buf b;
	int rc;
	mtpd_lock(ctx);
	uint8_t open = ctx->session_open;
	mtpd_unlock(ctx);
	if (!open) {
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	mbuf_init(&b);
	mbuf_put_u16_array(&b, k_supported_obj_props, K_NUM_OBJ_PROPS);
	rc = b.oom ? -ENOMEM : mtpd_send_data_buf(ctx, MTP_OP_GET_OBJ_PROPS_SUPPORTED, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_get_obj_prop_desc(struct mtpd_ctx *ctx, uint32_t txid, uint32_t prop_code)
{
	uint16_t dt;
	struct mtpd_buf b;
	int rc;

	mtpd_lock(ctx);
	uint8_t open = ctx->session_open;
	mtpd_unlock(ctx);
	if (!open) {
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	dt = mtpd_obj_prop_datatype((uint16_t)prop_code);
	if (dt == 0u) {
		return mtpd_send_response(ctx, MTP_RESP_OBJ_PROP_NOT_SUPP, txid, 0u, NULL);
	}
	mbuf_init(&b);
	mbuf_put_u16(&b, (uint16_t)prop_code);
	mbuf_put_u16(&b, dt);
	/* Allow safe in-sandbox rename via SetObjectPropValue on ObjectFileName (0xDC07). */
	mbuf_put_u8(&b, (prop_code == MTP_OPROP_OBJECT_FILENAME) ? 0x01u : 0x00u);
	switch (dt) {
	case MTP_TYPE_UINT16: mbuf_put_u16(&b, 0u); break;
	case MTP_TYPE_UINT32: mbuf_put_u32(&b, 0u); break;
	case MTP_TYPE_UINT64: mbuf_put_u64(&b, 0u); break;
	case MTP_TYPE_UINT128: mbuf_put_u128(&b, 0u, 0u); break;
	case MTP_TYPE_STR: mbuf_put_u8(&b, 0u); break;
	default: break;
	}
	mbuf_put_u32(&b, 0u);   /* GroupCode */
	mbuf_put_u8(&b, 0x00u); /* FormFlag = None */

	rc = b.oom ? -ENOMEM : mtpd_send_data_buf(ctx, MTP_OP_GET_OBJ_PROP_DESC, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_get_obj_prop_value(struct mtpd_ctx *ctx, uint32_t txid,
                                     uint32_t handle, uint32_t prop_code)
{
	struct mtpd_obj *o;
	struct mtpd_storage *st;
	struct stat sb;
	struct mtpd_buf b;
	int rc;

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	o = mtpd_find_obj(ctx, handle);
	if (!o) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
	}
	st = mtpd_find_storage(ctx, o->storage_id);
	if (!o->is_dir && st && mtpd_verify_existing_path_safe(st, o->full_path, &sb) && S_ISREG(sb.st_mode)) {
		o->size = sb.st_size > 0 ? (uint64_t)sb.st_size : 0u;
		o->mtime = (int64_t)sb.st_mtime;
		o->ctime = (int64_t)sb.st_ctime;
	}
	mbuf_init(&b);
	bool ok = mtpd_encode_obj_prop_value(&b, o, (uint16_t)prop_code);
	mtpd_unlock(ctx);
	if (!ok) {
		mbuf_free(&b);
		return mtpd_send_response(ctx, MTP_RESP_OBJ_PROP_NOT_SUPP, txid, 0u, NULL);
	}
	rc = b.oom ? -ENOMEM : mtpd_send_data_buf(ctx, MTP_OP_GET_OBJ_PROP_VALUE, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static void mtpd_update_renamed_prefix_locked(struct mtpd_ctx *ctx, uint32_t storage_id,
                                              const char *old_prefix, const char *new_prefix)
{
	size_t olen = strlen(old_prefix);
	for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
		struct mtpd_obj *c = &ctx->objs[i];
		if (c->deleted || c->storage_id != storage_id || !c->full_path) continue;
		if (strncmp(c->full_path, old_prefix, olen) == 0 && c->full_path[olen] == '/') {
			char updated[PATH_MAX];
			int n = snprintf(updated, sizeof(updated), "%s%s", new_prefix, c->full_path + olen);
			if (n > 0 && (size_t)n < sizeof(updated)) {
				char *dup = strdup(updated);
				if (dup) {
					free(c->full_path);
					c->full_path = dup;
				}
			}
		}
	}
}

static int handle_set_obj_prop_value(struct mtpd_ctx *ctx, uint32_t txid,
                                     uint32_t handle, uint32_t prop_code)
{
	uint8_t hdr[MTP_HDR_BYTES];
	uint8_t pbuf[520];
	uint32_t data_len, payload_len;
	uint16_t dtype, dcode;
	int rc;

	/* Always consume Host->Device Data container first to keep Bulk OUT synchronized. */
	rc = mtpd_read_exact(ctx, hdr, MTP_HDR_BYTES);
	if (rc < 0) return rc;
	data_len = rd_le32(hdr + 0u);
	dtype = rd_le16(hdr + 4u);
	dcode = rd_le16(hdr + 6u);
	if (dtype != MTP_CONTAINER_DATA || dcode != MTP_OP_SET_OBJ_PROP_VALUE || data_len < MTP_HDR_BYTES) {
		return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
	}
	payload_len = data_len - MTP_HDR_BYTES;
	if (payload_len > sizeof(pbuf)) {
		rc = mtpd_drain_rx_bytes(ctx, payload_len);
		if (rc < 0) return rc;
		return mtpd_send_response(ctx, MTP_RESP_INVALID_PARAMETER, txid, 0u, NULL);
	}
	if (payload_len > 0u) {
		rc = mtpd_read_exact(ctx, pbuf, payload_len);
		if (rc < 0) return rc;
	}

	if (prop_code != MTP_OPROP_OBJECT_FILENAME && prop_code != MTP_OPROP_NAME) {
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	char new_name[256];
	if (mtpd_decode_ptp_str(pbuf, payload_len, new_name, sizeof(new_name)) == 0u ||
	    !mtpd_validate_filename(new_name)) {
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	struct mtpd_obj *o = mtpd_find_obj(ctx, handle);
	if (!o || (ctx->pending_send && handle == ctx->pending_handle)) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
	}
	struct mtpd_storage *st = mtpd_find_storage(ctx, o->storage_id);
	if (!st || !st->root_ready) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_STORAGE_ID, txid, 0u, NULL);
	}
	const char *parent_dir = st->root_real;
	if (o->parent_handle != 0u) {
		struct mtpd_obj *po = mtpd_find_obj(ctx, o->parent_handle);
		if (!po || !po->is_dir) {
			mtpd_unlock(ctx);
			return mtpd_send_response(ctx, MTP_RESP_INVALID_PARENT_OBJECT, txid, 0u, NULL);
		}
		parent_dir = po->full_path;
	}
	char new_path[PATH_MAX];
	if (!mtpd_build_safe_child_path(st, parent_dir, new_name, new_path)) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	struct stat old_sb, new_sb;
	if (!mtpd_verify_existing_path_safe(st, o->full_path, &old_sb)) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
	}
	if (strcmp(o->full_path, new_path) == 0) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
	}
	/* Refuse clobbering any existing file, directory, or symlink. */
	if (lstat(new_path, &new_sb) == 0) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	if (rename(o->full_path, new_path) != 0) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	char *dup_name = strdup(new_name);
	char *dup_path = strdup(new_path);
	if (dup_name && dup_path) {
		char old_copy[PATH_MAX];
		snprintf(old_copy, sizeof(old_copy), "%.*s", (int)(sizeof(old_copy) - 1u), o->full_path);
		bool was_dir = (o->is_dir != 0u);
		uint32_t sid = o->storage_id;
		free(o->name);
		free(o->full_path);
		o->name = dup_name;
		o->full_path = dup_path;
		o->format = mtpd_guess_format(new_name, was_dir);
		if (was_dir) {
			mtpd_update_renamed_prefix_locked(ctx, sid, old_copy, new_path);
		}
	} else {
		free(dup_name);
		free(dup_path);
	}
	mtpd_unlock(ctx);
	mtpd_watcher_kick(ctx);
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static bool mtpd_is_descendant_within_depth(struct mtpd_ctx *ctx, const struct mtpd_obj *o,
                                            uint32_t ancestor_handle, uint32_t max_depth)
{
	uint32_t cur = o->parent_handle;
	uint32_t d = 1u;
	if (ancestor_handle == 0u) {
		if (o->parent_handle == 0u) return max_depth >= 1u;
		while (cur != 0u && d < MTP_MAX_DEPTH) {
			const struct mtpd_obj *p = mtpd_find_obj(ctx, cur);
			if (!p) return false;
			cur = p->parent_handle;
			d++;
		}
		return d <= max_depth;
	}
	while (cur != 0u && d <= max_depth && d < MTP_MAX_DEPTH) {
		if (cur == ancestor_handle) return true;
		const struct mtpd_obj *p = mtpd_find_obj(ctx, cur);
		if (!p) return false;
		cur = p->parent_handle;
		d++;
	}
	return false;
}

static void mtpd_append_proplist_for_obj(struct mtpd_buf *b, const struct mtpd_obj *o,
                                         uint32_t prop_code, uint32_t *elem_count)
{
	if (prop_code == 0u || prop_code == 0xFFFFFFFFu) {
		for (uint32_t pi = 0u; pi < K_NUM_OBJ_PROPS; ++pi) {
			uint16_t pc = k_supported_obj_props[pi];
			uint16_t dt = mtpd_obj_prop_datatype(pc);
			mbuf_put_u32(b, o->handle);
			mbuf_put_u16(b, pc);
			mbuf_put_u16(b, dt);
			(void)mtpd_encode_obj_prop_value(b, o, pc);
			(*elem_count)++;
		}
	} else {
		uint16_t pc = (uint16_t)prop_code;
		uint16_t dt = mtpd_obj_prop_datatype(pc);
		if (dt != 0u) {
			mbuf_put_u32(b, o->handle);
			mbuf_put_u16(b, pc);
			mbuf_put_u16(b, dt);
			(void)mtpd_encode_obj_prop_value(b, o, pc);
			(*elem_count)++;
		}
	}
}

static int handle_get_obj_prop_list(struct mtpd_ctx *ctx, uint32_t txid,
                                    uint32_t nparams, const uint32_t *params)
{
	uint32_t handle = nparams >= 1u ? params[0] : 0u;
	uint32_t fmt = nparams >= 2u ? params[1] : 0u;
	uint32_t prop_code = nparams >= 3u ? params[2] : 0u;
	uint32_t group_code = nparams >= 4u ? params[3] : 0u;
	uint32_t depth = nparams >= 5u ? params[4] : 0u;
	struct mtpd_buf b;
	uint32_t elem_count = 0u;
	int rc;

	(void)group_code;
	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	if (prop_code != 0u && prop_code != 0xFFFFFFFFu &&
	    mtpd_obj_prop_datatype((uint16_t)prop_code) == 0u) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_OBJ_PROP_NOT_SUPP, txid, 0u, NULL);
	}

	if (handle == 0xFFFFFFFFu || handle == 0u) {
		mtpd_ensure_scanned(ctx, 0xFFFFFFFFu, 0u, depth != 1u);
	} else {
		struct mtpd_obj *target = mtpd_find_obj(ctx, handle);
		if (!target) {
			mtpd_unlock(ctx);
			return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
		}
		if (target->is_dir && depth > 0u) {
			mtpd_ensure_scanned(ctx, target->storage_id, handle, depth > 1u);
		}
	}

	mbuf_init(&b);
	mbuf_put_u32(&b, 0u); /* placeholder for num_elements */

	if (handle == 0xFFFFFFFFu) {
		for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
			const struct mtpd_obj *o = &ctx->objs[i];
			if (o->deleted) continue;
			if (fmt != 0u && fmt != 0xFFFFFFFFu && o->format != fmt) continue;
			if (depth == 1u && o->parent_handle != 0u) continue;
			mtpd_append_proplist_for_obj(&b, o, prop_code, &elem_count);
		}
	} else if (handle == 0u) {
		if (depth > 0u) {
			for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
				const struct mtpd_obj *o = &ctx->objs[i];
				if (o->deleted) continue;
				if (fmt != 0u && fmt != 0xFFFFFFFFu && o->format != fmt) continue;
				if (depth == 0xFFFFFFFFu || mtpd_is_descendant_within_depth(ctx, o, 0u, depth)) {
					mtpd_append_proplist_for_obj(&b, o, prop_code, &elem_count);
				}
			}
		}
	} else {
		const struct mtpd_obj *self = mtpd_find_obj(ctx, handle);
		if (self) {
			if (fmt == 0u || fmt == 0xFFFFFFFFu || self->format == fmt) {
				mtpd_append_proplist_for_obj(&b, self, prop_code, &elem_count);
			}
			if (self->is_dir && depth > 0u) {
				for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
					const struct mtpd_obj *o = &ctx->objs[i];
					if (o->deleted || o->handle == handle) continue;
					if (fmt != 0u && fmt != 0xFFFFFFFFu && o->format != fmt) continue;
					if (mtpd_is_descendant_within_depth(ctx, o, handle, depth)) {
						mtpd_append_proplist_for_obj(&b, o, prop_code, &elem_count);
					}
				}
			}
		}
	}
	mtpd_unlock(ctx);
	mtpd_watcher_kick(ctx);

	if (b.oom || b.len < 4u) {
		mbuf_free(&b);
		return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
	}
	wr_le32(b.data, elem_count);
	rc = mtpd_send_data_buf(ctx, MTP_OP_GET_OBJ_PROP_LIST, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

/* ---- Strict 0 Hz Idle kqueue DCIM/Downloads Watcher (Darwin Production) ---- */
#if defined(__APPLE__) && !defined(RWMTPD_HOST_TEST)
static void mtpd_watcher_kick(struct mtpd_ctx *ctx)
{
	if (!ctx || ctx->kq_fd < 0) return;
	struct kevent kev;
	EV_SET(&kev, 1u, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
	(void)kevent(ctx->kq_fd, &kev, 1, NULL, 0, NULL);
}

static void mtpd_watch_close_fds(int *fds, uint32_t *cnt)
{
	for (uint32_t i = 0u; i < *cnt; ++i) {
		if (fds[i] >= 0) close(fds[i]);
	}
	*cnt = 0u;
}

static void mtpd_watch_add_dir(int kq, int *fds, uint32_t *cnt, const char *path)
{
	if (*cnt >= MTP_WATCH_MAX_DIRS || !path || path[0] != '/') return;
	int fd = open(path, O_EVTONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return;
	struct kevent kev;
	EV_SET(&kev, (uintptr_t)fd, EVFILT_VNODE, EV_ADD | EV_CLEAR,
	       NOTE_WRITE | NOTE_EXTEND | NOTE_DELETE | NOTE_RENAME | NOTE_ATTRIB, 0, NULL);
	if (kevent(kq, &kev, 1, NULL, 0, NULL) != 0) {
		close(fd);
		return;
	}
	fds[(*cnt)++] = fd;
}

static void mtpd_watch_refresh_dirs(struct mtpd_ctx *ctx, int kq, int *fds, uint32_t *cnt)
{
	char dirs[MTP_WATCH_MAX_DIRS][PATH_MAX];
	uint32_t ndirs = 0u;

	mtpd_watch_close_fds(fds, cnt);
	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return;
	}
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES && ndirs < MTP_WATCH_MAX_DIRS; ++i) {
		if (ctx->storages[i].root_ready) {
			snprintf(dirs[ndirs++], PATH_MAX, "%.*s",
			         (int)(PATH_MAX - 1u), ctx->storages[i].root_real);
		}
	}
	for (uint32_t i = 0u; i < ctx->obj_count && ndirs < MTP_WATCH_MAX_DIRS; ++i) {
		const struct mtpd_obj *o = &ctx->objs[i];
		if (!o->deleted && o->is_dir && o->full_path) {
			snprintf(dirs[ndirs++], PATH_MAX, "%.*s", (int)(PATH_MAX - 1u), o->full_path);
		}
	}
	mtpd_unlock(ctx);

	for (uint32_t i = 0u; i < ndirs; ++i) {
		mtpd_watch_add_dir(kq, fds, cnt, dirs[i]);
	}
}

static void *mtpd_watcher_main(void *arg)
{
	struct mtpd_ctx *ctx = (struct mtpd_ctx *)arg;
	int fds[MTP_WATCH_MAX_DIRS];
	uint32_t fd_cnt = 0u;
	struct kevent evs[8];

	while (!__atomic_load_n(&ctx->watch_stop, __ATOMIC_ACQUIRE)) {
		/* Block with NULL timeout: strictly 0.0 Hz CPU/wakeups while idle! */
		int n = kevent(ctx->kq_fd, NULL, 0, evs, 8, NULL);
		if (n < 0) {
			if (errno == EINTR) continue;
			break;
		}
		if (__atomic_load_n(&ctx->watch_stop, __ATOMIC_ACQUIRE)) break;

		bool saw_vnode = false;
		bool saw_user = false;
		for (int i = 0; i < n; ++i) {
			if (evs[i].filter == EVFILT_VNODE) saw_vnode = true;
			if (evs[i].filter == EVFILT_USER) saw_user = true;
		}
		if (saw_vnode) {
			/* Coalesce multi-write photo capture bursts (150 ms) before returning to 0 Hz sleep. */
			struct timespec ts = { .tv_sec = 0, .tv_nsec = 150000000L };
			for (int k = 0; k < 4; ++k) {
				int m = kevent(ctx->kq_fd, NULL, 0, evs, 8, &ts);
				if (m <= 0 || __atomic_load_n(&ctx->watch_stop, __ATOMIC_ACQUIRE)) break;
			}
			if (!__atomic_load_n(&ctx->watch_stop, __ATOMIC_ACQUIRE)) {
				(void)mtpd_rescan_and_notify(ctx, 0xFFFFFFFFu);
				mtpd_watch_refresh_dirs(ctx, ctx->kq_fd, fds, &fd_cnt);
			}
		} else if (saw_user) {
			mtpd_watch_refresh_dirs(ctx, ctx->kq_fd, fds, &fd_cnt);
		}
	}
	mtpd_watch_close_fds(fds, &fd_cnt);
	return NULL;
}

static void mtpd_watcher_start(struct mtpd_ctx *ctx)
{
	if (!ctx || ctx->watch_started) return;
	ctx->kq_fd = kqueue();
	if (ctx->kq_fd < 0) return;
	(void)fcntl(ctx->kq_fd, F_SETFD, FD_CLOEXEC);
	struct kevent kev;
	EV_SET(&kev, 1u, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
	if (kevent(ctx->kq_fd, &kev, 1, NULL, 0, NULL) != 0) {
		close(ctx->kq_fd);
		ctx->kq_fd = -1;
		return;
	}
	__atomic_store_n(&ctx->watch_stop, 0u, __ATOMIC_RELEASE);
	if (pthread_create(&ctx->watch_thread, NULL, mtpd_watcher_main, ctx) == 0) {
		ctx->watch_started = 1u;
	} else {
		close(ctx->kq_fd);
		ctx->kq_fd = -1;
	}
}

static void mtpd_watcher_stop(struct mtpd_ctx *ctx)
{
	if (!ctx) return;
	if (ctx->watch_started) {
		__atomic_store_n(&ctx->watch_stop, 1u, __ATOMIC_RELEASE);
		mtpd_watcher_kick(ctx);
		(void)pthread_join(ctx->watch_thread, NULL);
		ctx->watch_started = 0u;
	}
	if (ctx->kq_fd >= 0) {
		close(ctx->kq_fd);
		ctx->kq_fd = -1;
	}
}
#else
static void mtpd_watcher_kick(struct mtpd_ctx *ctx) { (void)ctx; }
#endif

/* ---- Main Single-Command Dispatcher (Event-Driven, Host-Testable) ---- */
static void mtpd_sync_startup_status(struct mtpd_ctx *ctx)
{
	/* Non-destructive startup sync: refresh current USB MPS (512/1024B) without flushing
	 * any cold-boot OpenSession(16B)/GetDeviceInfo(12B) already queued in /dev/redwood-mtp
	 * by Windows 11 WpdMtp.dll before launchd spawned redwood_mtpd. Stale partial bytes from
	 * any SIGKILL'd prior instance are already flushed by kernel rwmtp_close(). */
	if (!ctx) return;
	(void)mtpd_current_mps(ctx);
}

static int mtpd_init_ctx_ex(struct mtpd_ctx *ctx, const struct mtpd_transport *io,
                            const char *dcim_root, const char *dl_root,
                            const char *files_root, const char *appgroup_scan_root,
                            const char *friendly_name)
{
	if (!ctx || !io || !io->read_fn || !io->write_fn) return -EINVAL;
	memset(ctx, 0, sizeof(*ctx));
#if defined(__APPLE__) && !defined(RWMTPD_HOST_TEST)
	ctx->kq_fd = -1;
#endif
	if (pthread_mutex_init(&ctx->lock, NULL) != 0) return -ENOMEM;
	ctx->lock_init = 1u;
	ctx->io = *io;
	ctx->max_packet = 512u;
	snprintf(ctx->friendly_name, sizeof(ctx->friendly_name), "%s",
	         (friendly_name && friendly_name[0]) ? friendly_name : "NX789J (iOS)");
	snprintf(ctx->serial_str, sizeof(ctx->serial_str), "NX789J000001");

	if (appgroup_scan_root && appgroup_scan_root[0] == '/') {
		snprintf(ctx->appgroup_scan_root, sizeof(ctx->appgroup_scan_root), "%.*s",
		         (int)(sizeof(ctx->appgroup_scan_root) - 1u), appgroup_scan_root);
	}

	ctx->storages[0].id = MTP_STORAGE_DCIM;
	ctx->storages[0].auto_create_root = 1u;
	snprintf(ctx->storages[0].root_cfg, sizeof(ctx->storages[0].root_cfg), "%s",
	         dcim_root ? dcim_root : "/private/var/mobile/Media/DCIM");
	snprintf(ctx->storages[0].desc, sizeof(ctx->storages[0].desc), "DCIM (Photos)");
	snprintf(ctx->storages[0].label, sizeof(ctx->storages[0].label), "DCIM");

	ctx->storages[1].id = MTP_STORAGE_DOWNLOADS;
	ctx->storages[1].auto_create_root = 1u;
	snprintf(ctx->storages[1].root_cfg, sizeof(ctx->storages[1].root_cfg), "%s",
	         dl_root ? dl_root : "/private/var/mobile/Media/Downloads");
	snprintf(ctx->storages[1].desc, sizeof(ctx->storages[1].desc), "Downloads");
	snprintf(ctx->storages[1].label, sizeof(ctx->storages[1].label), "Downloads");

	ctx->storages[2].id = MTP_STORAGE_FILES;
	if (files_root && files_root[0] == '/') {
		ctx->storages[2].auto_create_root = 1u;
		snprintf(ctx->storages[2].root_cfg, sizeof(ctx->storages[2].root_cfg), "%.*s",
		         (int)(sizeof(ctx->storages[2].root_cfg) - 1u), files_root);
	} else {
		ctx->storages[2].auto_create_root = 0u;
	}
	snprintf(ctx->storages[2].desc, sizeof(ctx->storages[2].desc), "Files (On My iPhone)");
	snprintf(ctx->storages[2].label, sizeof(ctx->storages[2].label), "Files");

	mtpd_refresh_storage_roots(ctx);
	mtpd_cleanup_stale_temps(ctx);
	mtpd_sync_startup_status(ctx);
	return 0;
}

static int mtpd_init_ctx(struct mtpd_ctx *ctx, const struct mtpd_transport *io,
                         const char *dcim_root, const char *dl_root,
                         const char *friendly_name)
{
	return mtpd_init_ctx_ex(ctx, io, dcim_root, dl_root, NULL, NULL, friendly_name);
}

static void mtpd_destroy_ctx(struct mtpd_ctx *ctx)
{
	if (!ctx) return;
#if defined(__APPLE__) && !defined(RWMTPD_HOST_TEST)
	mtpd_watcher_stop(ctx);
#endif
	mtpd_reset_session(ctx);
	if (ctx->lock_init) {
		(void)pthread_mutex_destroy(&ctx->lock);
		ctx->lock_init = 0u;
	}
}

static void mtpd_handle_transport_drop(struct mtpd_ctx *ctx, int rc)
{
	if (rc == -ECONNRESET || rc == -EPIPE || rc == -ETIMEDOUT) {
		if (rc == -ETIMEDOUT && ctx->io.flush_fn) {
			(void)ctx->io.flush_fn(ctx->io.ctx);
		}
		mtpd_reset_session(ctx);
	}
}

static int mtpd_step(struct mtpd_ctx *ctx)
{
	uint8_t hdr[MTP_HDR_BYTES];
	uint8_t pbuf[20];
	uint32_t params[5] = { 0u, 0u, 0u, 0u, 0u };
	uint32_t len, txid, nparams = 0u;
	uint16_t type, code;
	int rc;

	rc = mtpd_read_exact(ctx, hdr, MTP_HDR_BYTES);
	if (rc < 0) {
		mtpd_handle_transport_drop(ctx, rc);
		return rc;
	}
	len = rd_le32(hdr + 0u);
	type = rd_le16(hdr + 4u);
	code = rd_le16(hdr + 6u);
	txid = rd_le32(hdr + 8u);

	if (type != MTP_CONTAINER_CMD || len < MTP_HDR_BYTES || len > MTP_MAX_CMD_BYTES ||
	    ((len - MTP_HDR_BYTES) & 3u) != 0u) {
		/* Malformed command container: flush residual bytes & report GeneralError cleanly. */
		if (ctx->io.flush_fn) (void)ctx->io.flush_fn(ctx->io.ctx);
		return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
	}
	nparams = (len - MTP_HDR_BYTES) / 4u;
	if (nparams > 0u) {
		rc = mtpd_read_exact(ctx, pbuf, nparams * 4u);
		if (rc < 0) {
			mtpd_handle_transport_drop(ctx, rc);
			return rc;
		}
		for (uint32_t i = 0u; i < nparams; ++i) {
			params[i] = rd_le32(pbuf + i * 4u);
		}
	}

	switch (code) {
	case MTP_OP_GET_DEVICE_INFO:
		rc = handle_get_device_info(ctx, txid);
		break;
	case MTP_OP_OPEN_SESSION:
		if (nparams < 1u || params[0] == 0u) {
			rc = mtpd_send_response(ctx, MTP_RESP_INVALID_PARAMETER, txid, 0u, NULL);
		} else {
			uint32_t cur = 0u;
			bool already = false;
			mtpd_lock(ctx);
			if (ctx->session_open) {
				already = true;
				cur = ctx->session_id;
			} else {
				mtpd_free_objects(ctx);
				ctx->session_open = 1u;
				ctx->session_id = params[0];
			}
			mtpd_unlock(ctx);
			if (already) {
				rc = mtpd_send_response(ctx, MTP_RESP_SESSION_ALREADY_OPEN, txid, 1u, &cur);
			} else {
				mtpd_watcher_kick(ctx);
				rc = mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
			}
		}
		break;
	case MTP_OP_CLOSE_SESSION: {
		mtpd_lock(ctx);
		uint8_t was_open = ctx->session_open;
		if (was_open) mtpd_reset_session_locked(ctx);
		mtpd_unlock(ctx);
		if (!was_open) {
			rc = mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
		} else {
			mtpd_watcher_kick(ctx);
			rc = mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
		}
		break;
	}
	case MTP_OP_RESET_DEVICE:
		mtpd_reset_session(ctx);
		rc = mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
		break;
	case MTP_OP_GET_STORAGE_IDS:
		rc = handle_get_storage_ids(ctx, txid);
		break;
	case MTP_OP_GET_STORAGE_INFO:
		rc = handle_get_storage_info(ctx, txid, nparams >= 1u ? params[0] : 0u);
		break;
	case MTP_OP_GET_NUM_OBJECTS:
	case MTP_OP_GET_OBJECT_HANDLES:
		rc = handle_get_num_or_handles(ctx, code, txid, nparams, params);
		break;
	case MTP_OP_GET_OBJECT_INFO:
		rc = handle_get_object_info(ctx, txid, nparams >= 1u ? params[0] : 0u);
		break;
	case MTP_OP_GET_OBJECT:
		rc = handle_get_object_range(ctx, code, txid, nparams >= 1u ? params[0] : 0u,
		                             0u, 0u, false);
		break;
	case MTP_OP_GET_PARTIAL_OBJECT:
		rc = handle_get_object_range(ctx, code, txid,
		                             nparams >= 1u ? params[0] : 0u,
		                             nparams >= 2u ? (uint64_t)params[1] : 0u,
		                             nparams >= 3u ? (uint64_t)params[2] : 0u,
		                             true);
		break;
	case MTP_OP_GET_PARTIAL_OBJECT_64: {
		uint64_t off64 = (nparams >= 3u)
		                     ? ((uint64_t)params[1] | ((uint64_t)params[2] << 32))
		                     : (nparams >= 2u ? (uint64_t)params[1] : 0u);
		uint64_t req64 = nparams >= 4u ? (uint64_t)params[3] : 0u;
		rc = handle_get_object_range(ctx, code, txid,
		                             nparams >= 1u ? params[0] : 0u,
		                             off64, req64, true);
		break;
	}
	case MTP_OP_GET_THUMB:
		rc = handle_get_thumb(ctx, txid, nparams >= 1u ? params[0] : 0u);
		break;
	case MTP_OP_DELETE_OBJECT:
		rc = handle_delete_object(ctx, txid, nparams >= 1u ? params[0] : 0u);
		break;
	case MTP_OP_SEND_OBJECT_INFO:
		rc = handle_send_object_info(ctx, txid, nparams, params);
		break;
	case MTP_OP_SEND_OBJECT:
		rc = handle_send_object(ctx, txid);
		break;
	case MTP_OP_GET_DEVICE_PROP_DESC:
	case MTP_OP_GET_DEVICE_PROP_VALUE:
		rc = handle_get_device_prop(ctx, code, txid, nparams >= 1u ? params[0] : 0u);
		break;
	case MTP_OP_GET_OBJ_PROPS_SUPPORTED:
		rc = handle_get_obj_props_supported(ctx, txid);
		break;
	case MTP_OP_GET_OBJ_PROP_DESC:
		rc = handle_get_obj_prop_desc(ctx, txid, nparams >= 1u ? params[0] : 0u);
		break;
	case MTP_OP_GET_OBJ_PROP_VALUE:
		rc = handle_get_obj_prop_value(ctx, txid,
		                               nparams >= 1u ? params[0] : 0u,
		                               nparams >= 2u ? params[1] : 0u);
		break;
	case MTP_OP_SET_OBJ_PROP_VALUE:
		rc = handle_set_obj_prop_value(ctx, txid,
		                               nparams >= 1u ? params[0] : 0u,
		                               nparams >= 2u ? params[1] : 0u);
		break;
	case MTP_OP_GET_OBJ_PROP_LIST:
		rc = handle_get_obj_prop_list(ctx, txid, nparams, params);
		break;
	default:
		rc = mtpd_send_response(ctx, MTP_RESP_OP_NOT_SUPPORTED, txid, 0u, NULL);
		break;
	}

	mtpd_handle_transport_drop(ctx, rc);
	return rc;
}

#ifndef RWMTPD_HOST_TEST

/* ---- Production POSIX /dev/redwood-mtp Backend & Daemon Main ---- */
static volatile sig_atomic_t g_stop_requested = 0;

static void on_stop_signal(int sig)
{
	(void)sig;
	g_stop_requested = 1;
}

struct dev_io_ctx {
	int fd;
};

static ssize_t dev_read(void *vctx, void *buf, size_t len)
{
	struct dev_io_ctx *dc = (struct dev_io_ctx *)vctx;
	return read(dc->fd, buf, len);
}

static ssize_t dev_write(void *vctx, const void *buf, size_t len)
{
	struct dev_io_ctx *dc = (struct dev_io_ctx *)vctx;
	return write(dc->fd, buf, len);
}

static int dev_tx_sync(void *vctx, uint32_t send_zlp, uint32_t timeout_ms)
{
	struct dev_io_ctx *dc = (struct dev_io_ctx *)vctx;
	struct rwmtp_tx_sync_req req = { .send_zlp = send_zlp, .timeout_ms = timeout_ms };
	if (ioctl(dc->fd, RWMTP_IOC_TX_SYNC, &req) < 0) {
		return -errno;
	}
	return 0;
}

static int dev_flush(void *vctx)
{
	struct dev_io_ctx *dc = (struct dev_io_ctx *)vctx;
	if (ioctl(dc->fd, RWMTP_IOC_FLUSH) < 0) {
		return -errno;
	}
	return 0;
}

static int dev_get_status(void *vctx, struct rwmtp_status *out)
{
	struct dev_io_ctx *dc = (struct dev_io_ctx *)vctx;
	if (!dc || dc->fd < 0) return -ENODEV;
	if (ioctl(dc->fd, RWMTP_IOC_STATUS, out) < 0) {
		return -errno;
	}
	return 0;
}

static int dev_send_event(void *vctx, const void *buf, size_t len)
{
	struct dev_io_ctx *dc = (struct dev_io_ctx *)vctx;
	struct rwmtp_event_req ev;
	if (!buf || len == 0u || len > sizeof(ev.data)) return -EINVAL;
	memset(&ev, 0, sizeof(ev));
	ev.len = (uint32_t)len;
	memcpy(ev.data, buf, len);
	if (ioctl(dc->fd, RWMTP_IOC_SEND_EVENT, &ev) < 0) {
		return -errno;
	}
	return 0;
}

int main(int argc, char **argv)
{
	const char *dev_path = "/dev/redwood-mtp";
	const char *dcim_path = "/private/var/mobile/Media/DCIM";
	const char *dl_path = "/private/var/mobile/Media/Downloads";
	const char *files_path = NULL;
	const char *appgroup_dir = MTP_DEFAULT_APPGROUP_ROOT;
	const char *friendly = "NX789J (iOS)";

	for (int i = 1; i < argc; ++i) {
		if (strcmp(argv[i], "--version") == 0) {
			puts("redwood_mtpd 1.1 (NX789J MTP 1.1 zero-power responder)");
			return 0;
		} else if (strcmp(argv[i], "--device") == 0 && i + 1 < argc) {
			dev_path = argv[++i];
		} else if (strcmp(argv[i], "--dcim") == 0 && i + 1 < argc) {
			dcim_path = argv[++i];
		} else if (strcmp(argv[i], "--downloads") == 0 && i + 1 < argc) {
			dl_path = argv[++i];
		} else if (strcmp(argv[i], "--files") == 0 && i + 1 < argc) {
			files_path = argv[++i];
		} else if (strcmp(argv[i], "--appgroup-dir") == 0 && i + 1 < argc) {
			appgroup_dir = argv[++i];
		} else if (strcmp(argv[i], "--friendly-name") == 0 && i + 1 < argc) {
			friendly = argv[++i];
		}
	}

	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_stop_signal;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0; /* Do NOT set SA_RESTART so SIGTERM cleanly interrupts blocking read(). */
	(void)sigaction(SIGTERM, &sa, NULL);
	(void)sigaction(SIGINT, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	struct dev_io_ctx dctx = { .fd = -1 };
	/* Prepare all storage roots (AppGroup Files discovery + stale temp sweep) BEFORE
	 * open("/dev/redwood-mtp") so kernel GET_DEVICE_STATUS stays 0x2019 (Device_Busy)
	 * under cold-boot I/O load instead of advertising ready too early and timing out
	 * Win11 WpdMtp.dll's initial OpenSession(1). Do NOT call dev_flush() on startup. */
	struct mtpd_transport io = {
		.ctx = &dctx,
		.read_fn = dev_read,
		.write_fn = dev_write,
		.tx_sync_fn = dev_tx_sync,
		.flush_fn = dev_flush,
		.get_status_fn = dev_get_status,
		.send_event_fn = dev_send_event,
	};

	struct mtpd_ctx *ctx = (struct mtpd_ctx *)calloc(1u, sizeof(*ctx));
	if (!ctx) {
		return 1;
	}
	if (mtpd_init_ctx_ex(ctx, &io, dcim_path, dl_path, files_path, appgroup_dir, friendly) != 0) {
		free(ctx);
		return 1;
	}

	int fd = open(dev_path, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "redwood_mtpd: open(%s) failed: %s\n", dev_path, strerror(errno));
		mtpd_destroy_ctx(ctx);
		free(ctx);
		return 1;
	}
	dctx.fd = fd;
	mtpd_sync_startup_status(ctx);
#if defined(__APPLE__) && !defined(RWMTPD_HOST_TEST)
	mtpd_watcher_start(ctx);
#endif

	fprintf(stderr, "redwood_mtpd: ready on %s (DCIM=%s Downloads=%s Files=%s, 0 Hz idle + kqueue events)\n",
	        dev_path, dcim_path, dl_path,
	        ctx->storages[2].root_ready ? ctx->storages[2].root_real : "(pending AppGroup discovery)");

	while (!g_stop_requested) {
		int rc = mtpd_step(ctx);
		if (rc == 0) continue;
		if (rc == -EINTR) {
			if (g_stop_requested) break;
			continue;
		}
		if (rc == -ECONNRESET || rc == -EPIPE || rc == -ETIMEDOUT) {
			/* USB Reset, Still Image Cancel, or cable unplug: session already reset;
			 * immediately return to blocking read() (0 Hz idle wakeup). */
			continue;
		}
		fprintf(stderr, "redwood_mtpd: fatal transport error %d, exiting\n", rc);
		break;
	}

	mtpd_destroy_ctx(ctx);
	free(ctx);
	close(fd);
	return 0;
}

#endif /* !RWMTPD_HOST_TEST */
