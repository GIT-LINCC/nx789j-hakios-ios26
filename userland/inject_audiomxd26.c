// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * libredwood26_audiomxd.dylib (userland/inject_audiomxd26.c):
 * Lightweight, zero-DSC-modification in-process anonymous XPC stub for NX789J (SM8750)
 * iOS 26.6.2 (23G90) /usr/libexec/audiomxd.
 *
 * Loaded via XNU kern.exec_inject (/redwood/etc/inject.conf):
 *   /redwood/lib/libredwood26_audiomxd.dylib audiomxd
 *
 * Root cause eliminated (verified on 23G90 CoreMedia.framework disassembly + v16 live logs):
 *   - com.apple.airplayd.plist is disabled (no AWDL/AirPlayClock on SM8750), leaving its
 *     sole MachService "com.apple.coremedia.endpointmanager.xpc" unregistered.
 *   - When Control Center is pulled down, MediaControls queries AirPlay routes through
 *     audiomxd -> CoreMedia!remoteXPCEndpointManager_getSharedXPCClient (0x197cebdcc).
 *   - CoreMedia only caches (gSharedClient != NULL && gSharedClientErr == 0) via
 *     `cmp w9, #0; ccmp x8, #0, #4, eq; b.ne fast_path`. Whenever the initial '.png' sync
 *     handshake fails with launchd error=3, every subsequent call falls through and
 *     re-creates CFDictionary + FigXPCClient + FigXPCConnection + 2 dispatch queues +
 *     xpc_connection_t at ~5,421 calls/sec (~635k lookups), exhausting audiomxd's stock
 *     75 MB InactiveHardMemoryLimit in ~61 s (JETSAM_REASON_MEMORY_PERPROCESSLIMIT) and
 *     pinning a Perf core at 100%.
 *   - Hijacking endpointmanager.xpc in pandora_sink ImmediateRejectServices caused a
 *     61k/min CONNECTION_INTERRUPTED storm + audiomxd SIGTRAP (trial-116).
 *
 * Design (zero vm_protect, zero W^X mutation, zero private-framework links, zero sleep under lock):
 *   - Strictly process-gated to "audiomxd" (opt-out via REDWOOD_AUDIOMXD_STUB=0).
 *   - Strictly service-gated to "com.apple.coremedia.endpointmanager.xpc" (all other XPC
 *     services pass through 100% untouched).
 *   - In-process anonymous XPC listener (xpc_connection_create(NULL, q) + xpc_endpoint_create):
 *       1. On '.png' (0x2e706e67): replies .ErrorReturn=0, .Token=1, .ServerCapabilities=1
 *          (bit 0 bypasses .ProcessStateMonitorEndpoint per 23G90 figXPCConnection_validateReplyType),
 *          while kernel-assigned xpc_connection_get_pid() == getpid() > 0 passes natively.
 *       2. On 'gemp' (0x6765706d): replies .ErrorReturn=0, .objectID=0 while keeping the
 *          connection open (clean -16151 return in remoteXPCEndpointManager_ensureConnected,
 *          zero DeadConnectionCallback, zero ServerConnectionDied, zero SIGTRAP).
 *       3. On any other sync message: replies .ErrorReturn=-16151 while keeping connection open.
 *   - Belt #1 (covers intra-DSC branch-island calls in CoreMedia): asynchronously after dyld
 *     init completes, dynamically locates CoreMedia's remoteXPCEndpointManager_getSharedXPCClient
 *     and FigXPCClientCreateWithBlock via strict ARM64 instruction decoding (zero hardcoded
 *     addresses/slides), constructs a genuine Apple FigXPCClientRef OUTSIDE gSharedClientLock,
 *     and atomically publishes (gSharedClient, gSharedClientErr=0) under a ~5 ns lock critical
 *     section so CoreMedia permanently hits its 4-instruction cached fast path.
 *   - Belt #2 (covers any GOT / non-DSC callers): DYLD_INTERPOSE on
 *     xpc_connection_create_mach_service redirecting ONLY "com.apple.coremedia.endpointmanager.xpc"
 *     to xpc_connection_create_from_endpoint(anonymous_ep), passing all other services untouched.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RW_AUDIOMXD_TARGET_PROG      "audiomxd"
#define RW_AUDIOMXD_TARGET_SERVICE   "com.apple.coremedia.endpointmanager.xpc"
#define RW_AUDIOMXD_OP_PING          0x2e706e67u /* '.png' */
#define RW_AUDIOMXD_OP_GEMP          0x6765706du /* 'gemp' */
#define RW_AUDIOMXD_ERR_OK           0
#define RW_AUDIOMXD_ERR_NO_OBJECT    (-16151)
#define RW_AUDIOMXD_DUMMY_TOKEN      1LL
#define RW_AUDIOMXD_SERVER_CAPS_OK   1ULL        /* bit 0: skip .ProcessStateMonitorEndpoint */

typedef enum {
	RW_AUDIOMXD_REPLY_PING = 1,
	RW_AUDIOMXD_REPLY_GEMP = 2,
	RW_AUDIOMXD_REPLY_OTHER_SYNC = 3,
} rw_audiomxd_reply_kind_t;

typedef struct {
	rw_audiomxd_reply_kind_t kind;
	int64_t  error_return;
	bool     set_token;
	int64_t  token;
	bool     set_server_caps;
	uint64_t server_caps;
	bool     set_object_id;
	uint64_t object_id;
	bool     keep_alive;
} rw_audiomxd_reply_plan_t;

typedef struct {
	uint64_t call_pc;
	uint64_t callbacks_addr;
	uint64_t client_slot_addr;
	uint64_t lock_addr;
	uint64_t err_slot_addr;
	uint64_t create_with_name_pc;
	uint64_t create_with_block_pc;
} rw_audiomxd_cm_sites_t;

/* -------------------------------------------------------------------------
 * Pure-C helpers (shared between arm64e iOS dylib and host ASan+UBSan tests)
 * ------------------------------------------------------------------------- */

static inline bool
rw_audiomxd_is_target_prog(const char *prog)
{
	return prog != NULL && strcmp(prog, RW_AUDIOMXD_TARGET_PROG) == 0;
}

static inline bool
rw_audiomxd_env_enabled(const char *env_val)
{
	if (env_val == NULL || env_val[0] == '\0') {
		return true;
	}
	if (strcmp(env_val, "0") == 0 || strcmp(env_val, "false") == 0 ||
	    strcmp(env_val, "FALSE") == 0 || strcmp(env_val, "off") == 0) {
		return false;
	}
	return true;
}

static inline bool
rw_audiomxd_is_target_service(const char *name)
{
	return name != NULL && strcmp(name, RW_AUDIOMXD_TARGET_SERVICE) == 0;
}

/*
 * Compute deterministic FigXPC reply payload for an incoming message's `.Operation` field.
 * CoreMedia ORs bit 33 (0x200000000ULL) onto `.Operation` for sync requests (0x197dc6594),
 * so only the low 32-bit FourCC selects the operation.
 * Never requests connection teardown (keep_alive is always true).
 */
static inline void
rw_audiomxd_build_reply_plan(uint64_t raw_op, rw_audiomxd_reply_plan_t *out)
{
	uint32_t op = (uint32_t)(raw_op & 0xffffffffu);

	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	out->keep_alive = true;

	if (op == RW_AUDIOMXD_OP_PING) {
		out->kind = RW_AUDIOMXD_REPLY_PING;
		out->error_return = RW_AUDIOMXD_ERR_OK;
		out->set_token = true;
		out->token = RW_AUDIOMXD_DUMMY_TOKEN;
		out->set_server_caps = true;
		out->server_caps = RW_AUDIOMXD_SERVER_CAPS_OK;
		return;
	}
	if (op == RW_AUDIOMXD_OP_GEMP) {
		out->kind = RW_AUDIOMXD_REPLY_GEMP;
		out->error_return = RW_AUDIOMXD_ERR_OK;
		out->set_object_id = true;
		out->object_id = 0ULL;
		return;
	}
	out->kind = RW_AUDIOMXD_REPLY_OTHER_SYNC;
	out->error_return = RW_AUDIOMXD_ERR_NO_OBJECT;
}

/* ---- Strict ARM64 instruction decoders (zero hardcoded DSC addresses/slides) ---- */

static inline bool
rw_audiomxd_decode_adrp(uint64_t pc, uint32_t insn, uint32_t expected_rd, uint64_t *out_page)
{
	if (out_page == NULL || expected_rd > 30u) {
		return false;
	}
	if ((insn & 0x9f00001fu) != (0x90000000u | expected_rd)) {
		return false;
	}
	uint32_t immlo = (insn >> 29) & 0x3u;
	uint32_t immhi = (insn >> 5) & 0x7ffffu;
	uint32_t imm21 = (immhi << 2) | immlo;
	int64_t simm = (imm21 & (1u << 20)) != 0u
	    ? (int64_t)((uint64_t)imm21 | ~0x1fffffuLL)
	    : (int64_t)imm21;
	*out_page = (pc & ~0xfffuLL) + ((uint64_t)simm * 4096uLL);
	return true;
}

static inline bool
rw_audiomxd_decode_add_imm12(uint32_t insn, uint32_t expected_rd, uint32_t expected_rn, uint32_t *out_imm)
{
	if (out_imm == NULL || expected_rd > 30u || expected_rn > 30u) {
		return false;
	}
	/* 64-bit ADD (immediate), shift=0: 0x91000000 */
	uint32_t mask = 0xffc003ffu;
	uint32_t want = 0x91000000u | (expected_rn << 5) | expected_rd;
	if ((insn & mask) != want) {
		return false;
	}
	*out_imm = (insn >> 10) & 0xfffu;
	return true;
}

static inline bool
rw_audiomxd_decode_ldr_uoff(uint32_t insn, uint32_t expected_rt, uint32_t expected_rn,
    bool is_64bit, uint32_t *out_off)
{
	if (out_off == NULL || expected_rt > 30u || expected_rn > 30u) {
		return false;
	}
	uint32_t base_op = is_64bit ? 0xf9400000u : 0xb9400000u;
	uint32_t scale = is_64bit ? 8u : 4u;
	uint32_t mask = 0xffc003ffu;
	uint32_t want = base_op | (expected_rn << 5) | expected_rt;
	if ((insn & mask) != want) {
		return false;
	}
	*out_off = ((insn >> 10) & 0xfffu) * scale;
	return true;
}

static inline bool
rw_audiomxd_decode_str_uoff32(uint32_t insn, uint32_t expected_rt, uint32_t expected_rn, uint32_t *out_off)
{
	if (out_off == NULL || expected_rt > 30u || expected_rn > 30u) {
		return false;
	}
	uint32_t mask = 0xffc003ffu;
	uint32_t want = 0xb9000000u | (expected_rn << 5) | expected_rt;
	if ((insn & mask) != want) {
		return false;
	}
	*out_off = ((insn >> 10) & 0xfffu) * 4u;
	return true;
}

static inline bool
rw_audiomxd_decode_bl(uint64_t pc, uint32_t insn, uint64_t *out_target)
{
	if (out_target == NULL || (insn & 0xfc000000u) != 0x94000000u) {
		return false;
	}
	uint32_t imm26 = insn & 0x03ffffffu;
	int64_t simm = (imm26 & (1u << 25)) != 0u
	    ? (int64_t)((uint64_t)imm26 | ~0x03ffffffuLL)
	    : (int64_t)imm26;
	*out_target = pc + ((uint64_t)simm * 4uLL);
	return true;
}

/*
 * Strictly validate the 9-instruction call sequence inside
 * CoreMedia!remoteXPCEndpointManager_getSharedXPCClient (23G90 @ 0x197cebf54):
 *   [0] adrp x0, <str_page>
 *   [1] add  x0, x0, #<str_off>      -> must equal target_str_va
 *   [2] adrp x1, <cb_page>
 *   [3] add  x1, x1, #<cb_off>       -> callbacks_addr
 *   [4] adrp x3, <client_page>
 *   [5] add  x3, x3, #<client_off>   -> client_slot_addr
 *   [6] mov  x2, x21                 (0xaa1503e2)
 *   [7] bl   FigXPCClientCreateWithName
 *   [8] str  w0, [x25, #<err_off>]   -> err_off_out
 */
static bool
rw_audiomxd_decode_get_shared_call(uint64_t call_pc, const uint32_t insns[9],
    uint64_t target_str_va, uint64_t *out_callbacks, uint64_t *out_client_slot,
    uint64_t *out_create_name_pc, uint32_t *out_err_off)
{
	uint64_t p0 = 0, p1 = 0, p3 = 0, bl_tgt = 0;
	uint32_t o0 = 0, o1 = 0, o3 = 0, eoff = 0;

	if (insns == NULL || (call_pc & 3u) != 0u) {
		return false;
	}
	if (!rw_audiomxd_decode_adrp(call_pc + 0u, insns[0], 0u, &p0) ||
	    !rw_audiomxd_decode_add_imm12(insns[1], 0u, 0u, &o0)) {
		return false;
	}
	if (p0 + o0 != target_str_va) {
		return false;
	}
	if (!rw_audiomxd_decode_adrp(call_pc + 8u, insns[2], 1u, &p1) ||
	    !rw_audiomxd_decode_add_imm12(insns[3], 1u, 1u, &o1)) {
		return false;
	}
	if (!rw_audiomxd_decode_adrp(call_pc + 16u, insns[4], 3u, &p3) ||
	    !rw_audiomxd_decode_add_imm12(insns[5], 3u, 3u, &o3)) {
		return false;
	}
	if (insns[6] != 0xaa1503e2u) { /* mov x2, x21 */
		return false;
	}
	if (!rw_audiomxd_decode_bl(call_pc + 28u, insns[7], &bl_tgt)) {
		return false;
	}
	if (!rw_audiomxd_decode_str_uoff32(insns[8], 0u, 25u, &eoff)) {
		return false;
	}
	if (out_callbacks) *out_callbacks = p1 + o1;
	if (out_client_slot) *out_client_slot = p3 + o3;
	if (out_create_name_pc) *out_create_name_pc = bl_tgt;
	if (out_err_off) *out_err_off = eoff;
	return true;
}

/*
 * Strictly validate the 10-instruction lock + fast-path cache check earlier in
 * remoteXPCEndpointManager_getSharedXPCClient (23G90 @ 0x197cebe08):
 *   [0] adrp x0, <lock_page>
 *   [1] add  x0, x0, #<lock_off>
 *   [2] bl   os_unfair_lock_lock
 *   [3] adrp x25, <err_page>
 *   [4] ldr  w9, [x25, #<err_off>]
 *   [5] adrp x26, <client_page>
 *   [6] ldr  x8, [x26, #<client_off>]
 *   [7] cmp  w9, #0                  (0x7100013f)
 *   [8] ccmp x8, #0, #4, eq          (0xfa400904)
 *   [9] b.ne <fast_path>             ((insn & 0xff00001f) == 0x54000001)
 */
static bool
rw_audiomxd_decode_lock_cache(uint64_t pc, const uint32_t insns[10],
    uint64_t expected_client_slot, uint32_t expected_err_off,
    uint64_t *out_lock_addr, uint64_t *out_err_slot)
{
	uint64_t plock = 0, perr = 0, pcli = 0, bl_lock = 0;
	uint32_t olock = 0, oerr = 0, ocli = 0;
	uint64_t lock_addr, err_addr, cli_addr;

	if (insns == NULL || (pc & 3u) != 0u) {
		return false;
	}
	if (!rw_audiomxd_decode_adrp(pc + 0u, insns[0], 0u, &plock) ||
	    !rw_audiomxd_decode_add_imm12(insns[1], 0u, 0u, &olock) ||
	    !rw_audiomxd_decode_bl(pc + 8u, insns[2], &bl_lock)) {
		return false;
	}
	if (!rw_audiomxd_decode_adrp(pc + 12u, insns[3], 25u, &perr) ||
	    !rw_audiomxd_decode_ldr_uoff(insns[4], 9u, 25u, false, &oerr)) {
		return false;
	}
	if (!rw_audiomxd_decode_adrp(pc + 20u, insns[5], 26u, &pcli) ||
	    !rw_audiomxd_decode_ldr_uoff(insns[6], 8u, 26u, true, &ocli)) {
		return false;
	}
	if (insns[7] != 0x7100013fu || insns[8] != 0xfa400904u ||
	    (insns[9] & 0xff00001fu) != 0x54000001u) {
		return false;
	}

	lock_addr = plock + olock;
	err_addr = perr + oerr;
	cli_addr = pcli + ocli;
	if (cli_addr != expected_client_slot || oerr != expected_err_off) {
		return false;
	}
	/* Cross-check packed globals layout in CoreMedia __DATA: { client (+0), lock (+8), err (+12) } */
	if (lock_addr != cli_addr + 8uLL || err_addr != cli_addr + 12uLL) {
		return false;
	}
	if (out_lock_addr) *out_lock_addr = lock_addr;
	if (out_err_slot) *out_err_slot = err_addr;
	return true;
}

/*
 * Strictly validate FigXPCClientCreateWithName's tail delegation to FigXPCClientCreateWithBlock
 * (23G90 @ 0x197dc7038):
 *   [0]  mov  x5, sp                 (0x910003e5)
 *   [1]  mov  x0, x22                (0xaa1603e0)
 *   [2]  mov  x1, x21                (0xaa1503e1)
 *   [3]  mov  x2, x20                (0xaa1403e2)
 *   [4]  mov  x3, #0                 (0xd2800003)
 *   [5]  mov  x4, x19                (0xaa1303e4)
 *   [6]  bl   FigXPCClientCreateWithBlock
 *   [7..11] epilogue ending with retab (0xd65f0fff)
 */
static bool
rw_audiomxd_decode_create_with_block_call(uint64_t tail_pc, const uint32_t insns[12],
    uint64_t *out_create_with_block_pc)
{
	uint64_t bl_tgt = 0;

	if (insns == NULL || (tail_pc & 3u) != 0u) {
		return false;
	}
	if (insns[0] != 0x910003e5u || insns[1] != 0xaa1603e0u ||
	    insns[2] != 0xaa1503e1u || insns[3] != 0xaa1403e2u ||
	    insns[4] != 0xd2800003u || insns[5] != 0xaa1303e4u) {
		return false;
	}
	if (!rw_audiomxd_decode_bl(tail_pc + 24u, insns[6], &bl_tgt)) {
		return false;
	}
	if (insns[11] != 0xd65f0fffu) { /* retab */
		return false;
	}
	if (out_create_with_block_pc) {
		*out_create_with_block_pc = bl_tgt;
	}
	return true;
}

#ifndef RW_AUDIOMXD26_HOST_TEST

#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <os/lock.h>
#include <ptrauth.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <unistd.h>

#if __has_include(<xpc/xpc.h>)
#include <xpc/xpc.h>
/* Minimal SDK header may omit anonymous listener/endpoint & error-constant declarations (all in libSystem.B.tbd). */
#ifndef XPC_ERROR_CONNECTION_INVALID
typedef xpc_object_t xpc_endpoint_t;
extern struct _xpc_dictionary_s _xpc_error_connection_invalid;
#define XPC_ERROR_CONNECTION_INVALID ((xpc_object_t)&_xpc_error_connection_invalid)
extern xpc_connection_t xpc_connection_create(const char *name, dispatch_queue_t targetq);
extern xpc_endpoint_t xpc_endpoint_create(xpc_connection_t connection);
extern xpc_connection_t xpc_connection_create_from_endpoint(xpc_endpoint_t endpoint);
extern void xpc_connection_set_target_queue(xpc_connection_t connection, dispatch_queue_t targetq);
#endif
#else
/* Minimal ABI-exact libxpc declarations (all symbols live in libSystem.B.dylib). */
typedef void *xpc_object_t;
typedef xpc_object_t xpc_connection_t;
typedef xpc_object_t xpc_endpoint_t;
typedef const struct _xpc_type_s *xpc_type_t;
typedef void (^xpc_handler_t)(xpc_object_t object);

extern const struct _xpc_type_s _xpc_type_connection;
extern const struct _xpc_type_s _xpc_type_dictionary;
extern const struct _xpc_type_s _xpc_type_error;
extern struct _xpc_dictionary_s _xpc_error_connection_invalid;

#define XPC_TYPE_CONNECTION          (&_xpc_type_connection)
#define XPC_TYPE_DICTIONARY          (&_xpc_type_dictionary)
#define XPC_TYPE_ERROR               (&_xpc_type_error)
#define XPC_ERROR_CONNECTION_INVALID ((xpc_object_t)&_xpc_error_connection_invalid)

extern xpc_type_t xpc_get_type(xpc_object_t object);
extern xpc_object_t xpc_retain(xpc_object_t object);
extern void xpc_release(xpc_object_t object);
extern xpc_connection_t xpc_connection_create(const char *name, dispatch_queue_t targetq);
extern xpc_connection_t xpc_connection_create_mach_service(const char *name, dispatch_queue_t targetq, uint64_t flags);
extern xpc_endpoint_t xpc_endpoint_create(xpc_connection_t connection);
extern xpc_connection_t xpc_connection_create_from_endpoint(xpc_endpoint_t endpoint);
extern void xpc_connection_set_target_queue(xpc_connection_t connection, dispatch_queue_t targetq);
extern void xpc_connection_set_event_handler(xpc_connection_t connection, xpc_handler_t handler);
extern void xpc_connection_resume(xpc_connection_t connection);
extern void xpc_connection_cancel(xpc_connection_t connection);
extern void xpc_connection_send_message(xpc_connection_t connection, xpc_object_t message);
extern xpc_object_t xpc_dictionary_create_reply(xpc_object_t original);
extern uint64_t xpc_dictionary_get_uint64(xpc_object_t xdict, const char *key);
extern void xpc_dictionary_set_int64(xpc_object_t xdict, const char *key, int64_t value);
extern void xpc_dictionary_set_uint64(xpc_object_t xdict, const char *key, uint64_t value);
#endif

#define DYLD_INTERPOSE(_replacement, _replacee) \
	__attribute__((used)) static struct { const void *replacement; const void *replacee; } \
	_interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
		(const void *)(unsigned long)&_replacement, \
		(const void *)(unsigned long)&_replacee \
	};

typedef int32_t (*rw_fig_xpc_create_with_block_fn)(
	const char *service_name,
	const void *callbacks,
	CFDictionaryRef options,
	uint64_t flags,
	CFTypeRef *client_out,
	xpc_connection_t (^create_conn_block)(dispatch_queue_t targetq)
);

static os_unfair_lock g_stub_init_lock = OS_UNFAIR_LOCK_INIT;
static dispatch_queue_t g_stub_queue = NULL;
static xpc_connection_t g_stub_listener = NULL;
static xpc_endpoint_t g_stub_endpoint = NULL;

static _Atomic bool g_active = false;
static _Atomic bool g_install_scheduled = false;
static _Atomic bool g_cm_seeded = false;
static _Atomic uint32_t g_ping_count = 0;
static _Atomic uint32_t g_gemp_count = 0;
static _Atomic uint32_t g_other_count = 0;
static _Atomic uint32_t g_interpose_hits = 0;

static void
rw_audiomxd_log(const char *fmt, ...)
{
	char buf[256];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n <= 0) {
		return;
	}
	if ((size_t)n >= sizeof(buf)) {
		n = (int)(sizeof(buf) - 1u);
	}
	(void)write(STDERR_FILENO, buf, (size_t)n);
}

static void
rw_audiomxd_handle_peer_msg(xpc_connection_t peer, xpc_object_t msg)
{
	xpc_object_t reply = xpc_dictionary_create_reply(msg);
	if (reply == NULL) {
		return; /* fire-and-forget notification; keep connection open */
	}

	uint64_t raw_op = xpc_dictionary_get_uint64(msg, ".Operation");
	rw_audiomxd_reply_plan_t plan;
	rw_audiomxd_build_reply_plan(raw_op, &plan);

	xpc_dictionary_set_int64(reply, ".ErrorReturn", plan.error_return);
	if (plan.set_token) {
		xpc_dictionary_set_int64(reply, ".Token", plan.token);
	}
	if (plan.set_server_caps) {
		xpc_dictionary_set_uint64(reply, ".ServerCapabilities", plan.server_caps);
	}
	if (plan.set_object_id) {
		xpc_dictionary_set_uint64(reply, ".objectID", plan.object_id);
	}

	if (plan.kind == RW_AUDIOMXD_REPLY_PING) {
		(void)atomic_fetch_add_explicit(&g_ping_count, 1u, memory_order_relaxed);
	} else if (plan.kind == RW_AUDIOMXD_REPLY_GEMP) {
		uint32_t n = atomic_fetch_add_explicit(&g_gemp_count, 1u, memory_order_relaxed) + 1u;
		if (n == 1u) {
			rw_audiomxd_log("redwood-audiomxd26: served first 'gemp' with objectID=0 (keep-alive, zero launchd lookup)\n");
		}
	} else {
		(void)atomic_fetch_add_explicit(&g_other_count, 1u, memory_order_relaxed);
	}

	xpc_connection_send_message(peer, reply);
	xpc_release(reply);
}

/*
 * Lazily initialize the single process-private anonymous XPC listener.
 * Never sleeps or performs blocking IPC while holding g_stub_init_lock.
 */
static xpc_endpoint_t
rw_audiomxd_get_stub_endpoint(void)
{
	xpc_endpoint_t ep;

	os_unfair_lock_lock(&g_stub_init_lock);
	ep = g_stub_endpoint;
	if (ep != NULL) {
		os_unfair_lock_unlock(&g_stub_init_lock);
		return ep;
	}

	dispatch_queue_t q = dispatch_queue_create("com.redwood.audiomxd.endpointmgr.stub", DISPATCH_QUEUE_SERIAL);
	xpc_connection_t listener = (q != NULL) ? xpc_connection_create(NULL, q) : NULL;
	if (listener == NULL) {
		os_unfair_lock_unlock(&g_stub_init_lock);
		return NULL;
	}

	xpc_connection_set_event_handler(listener, ^(xpc_object_t peer) {
		if (peer == NULL || xpc_get_type(peer) != XPC_TYPE_CONNECTION) {
			return;
		}
		xpc_retain(peer);
		xpc_connection_set_target_queue(peer, q);
		xpc_connection_set_event_handler(peer, ^(xpc_object_t event) {
			if (event == NULL) {
				return;
			}
			xpc_type_t ty = xpc_get_type(event);
			if (ty == XPC_TYPE_DICTIONARY) {
				rw_audiomxd_handle_peer_msg(peer, event);
			} else if (ty == XPC_TYPE_ERROR) {
				if (event == XPC_ERROR_CONNECTION_INVALID) {
					xpc_release(peer);
				} else {
					xpc_connection_cancel(peer);
				}
			}
		});
		xpc_connection_resume(peer);
	});
	xpc_connection_resume(listener);

	ep = xpc_endpoint_create(listener);
	if (ep == NULL) {
		xpc_connection_cancel(listener);
		xpc_release(listener);
		os_unfair_lock_unlock(&g_stub_init_lock);
		return NULL;
	}

	g_stub_queue = q;
	g_stub_listener = listener;
	g_stub_endpoint = ep;
	os_unfair_lock_unlock(&g_stub_init_lock);
	return ep;
}

static bool
rw_audiomxd_find_coremedia_sites(rw_audiomxd_cm_sites_t *out)
{
	const struct mach_header_64 *cm_mh = NULL;
	intptr_t cm_slide = 0;
	uint32_t img_cnt = _dyld_image_count();

	for (uint32_t i = 0; i < img_cnt; i++) {
		const char *nm = _dyld_get_image_name(i);
		if (nm != NULL && strstr(nm, "/CoreMedia.framework/CoreMedia") != NULL) {
			const struct mach_header *mh = _dyld_get_image_header(i);
			if (mh != NULL && mh->magic == MH_MAGIC_64) {
				cm_mh = (const struct mach_header_64 *)mh;
				cm_slide = _dyld_get_image_vmaddr_slide(i);
				break;
			}
		}
	}
	if (cm_mh == NULL) {
		return false;
	}

	uintptr_t text_lo = 0, text_hi = 0;
	uintptr_t cstr_lo = 0, cstr_hi = 0;
	uintptr_t data_lo = 0, data_hi = 0;
	const uint8_t *p = (const uint8_t *)(cm_mh + 1);

	for (uint32_t c = 0; c < cm_mh->ncmds; c++) {
		const struct load_command *lc = (const struct load_command *)p;
		if (lc->cmd == LC_SEGMENT_64) {
			const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
			if (strcmp(seg->segname, "__TEXT") == 0) {
				const struct section_64 *sects = (const struct section_64 *)(seg + 1);
				for (uint32_t s = 0; s < seg->nsects; s++) {
					if (strncmp(sects[s].sectname, "__text", 16) == 0) {
						text_lo = (uintptr_t)sects[s].addr + (uintptr_t)cm_slide;
						text_hi = text_lo + (uintptr_t)sects[s].size;
					} else if (strncmp(sects[s].sectname, "__cstring", 16) == 0) {
						cstr_lo = (uintptr_t)sects[s].addr + (uintptr_t)cm_slide;
						cstr_hi = cstr_lo + (uintptr_t)sects[s].size;
					}
				}
			} else if (strcmp(seg->segname, "__DATA") == 0) {
				data_lo = (uintptr_t)seg->vmaddr + (uintptr_t)cm_slide;
				data_hi = data_lo + (uintptr_t)seg->vmsize;
			}
		}
		p += lc->cmdsize;
	}
	if (text_lo == 0 || cstr_lo == 0 || data_lo == 0 || text_hi <= text_lo + 64u) {
		return false;
	}

	/* 1. Locate unique C string "com.apple.coremedia.endpointmanager.xpc" in __cstring */
	const size_t needle_len = sizeof(RW_AUDIOMXD_TARGET_SERVICE); /* includes trailing NUL */
	uintptr_t str_va = 0;
	if (cstr_hi > cstr_lo + needle_len) {
		const uint8_t *base = (const uint8_t *)cstr_lo;
		size_t avail = cstr_hi - cstr_lo;
		for (size_t off = 0; off + needle_len <= avail; off++) {
			if (base[off] == 'c' &&
			    memcmp(base + off, RW_AUDIOMXD_TARGET_SERVICE, needle_len) == 0) {
				if (off == 0 || base[off - 1u] == '\0') {
					str_va = cstr_lo + off;
					break;
				}
			}
		}
	}
	if (str_va == 0) {
		return false;
	}

	/* 2. Locate exact call sequence in remoteXPCEndpointManager_getSharedXPCClient */
	const uint32_t *insns = (const uint32_t *)text_lo;
	size_t n_ins = (text_hi - text_lo) / sizeof(uint32_t);
	uint64_t str_page = (uint64_t)str_va & ~0xfffuLL;

	for (size_t i = 0; i + 9u <= n_ins; i++) {
		uint64_t pc = (uint64_t)(text_lo + i * 4u);
		uint64_t pg = 0;
		if (!rw_audiomxd_decode_adrp(pc, insns[i], 0u, &pg) || pg != str_page) {
			continue;
		}
		uint64_t cb_addr = 0, cli_slot = 0, cwn_pc = 0;
		uint32_t err_off = 0;
		if (!rw_audiomxd_decode_get_shared_call(pc, &insns[i], (uint64_t)str_va,
		    &cb_addr, &cli_slot, &cwn_pc, &err_off)) {
			continue;
		}
		if (cli_slot < data_lo || cli_slot + 16uLL > data_hi || (cli_slot & 7uLL) != 0uLL) {
			continue;
		}
		if (cwn_pc < text_lo || cwn_pc + 64uLL * 4uLL > text_hi) {
			continue;
		}

		/* 3. Walk backward within same function (bounded <= 128 insns) for lock + cache check */
		uint64_t lock_addr = 0, err_slot = 0;
		bool found_lock = false;
		size_t min_k = (i > 128u) ? (i - 128u) : 0u;
		for (size_t k = i; k-- > min_k;) {
			if (insns[k] == 0xd503237fu) { /* PACIBSP: function start */
				break;
			}
			if (k + 10u <= i) {
				uint64_t kpc = (uint64_t)(text_lo + k * 4u);
				if (rw_audiomxd_decode_lock_cache(kpc, &insns[k], cli_slot, err_off,
				    &lock_addr, &err_slot)) {
					found_lock = true;
					break;
				}
			}
		}
		if (!found_lock) {
			continue;
		}

		/* 4. Locate FigXPCClientCreateWithBlock inside FigXPCClientCreateWithName */
		size_t cwn_idx = (size_t)((cwn_pc - text_lo) / 4uLL);
		if (insns[cwn_idx] != 0xd503237fu) { /* must start with PACIBSP */
			continue;
		}
		uint64_t cwb_pc = 0;
		bool found_cwb = false;
		size_t max_m = (cwn_idx + 60u < n_ins) ? (cwn_idx + 60u) : n_ins;
		for (size_t m = cwn_idx + 1u; m + 12u <= max_m; m++) {
			uint64_t mpc = (uint64_t)(text_lo + m * 4u);
			if (rw_audiomxd_decode_create_with_block_call(mpc, &insns[m], &cwb_pc)) {
				if (cwb_pc >= text_lo && cwb_pc + 4uLL < text_hi &&
				    insns[(cwb_pc - text_lo) / 4uLL] == 0xd503237fu) {
					found_cwb = true;
					break;
				}
			}
		}
		if (!found_cwb) {
			continue;
		}

		out->call_pc = pc;
		out->callbacks_addr = cb_addr;
		out->client_slot_addr = cli_slot;
		out->lock_addr = lock_addr;
		out->err_slot_addr = err_slot;
		out->create_with_name_pc = cwn_pc;
		out->create_with_block_pc = cwb_pc;
		return true;
	}
	return false;
}

static void
rw_audiomxd_seed_coremedia_client(void)
{
	if (!atomic_load_explicit(&g_active, memory_order_acquire) ||
	    atomic_load_explicit(&g_cm_seeded, memory_order_acquire)) {
		return;
	}

	rw_audiomxd_cm_sites_t sites;
	memset(&sites, 0, sizeof(sites));
	if (!rw_audiomxd_find_coremedia_sites(&sites)) {
		return;
	}

	os_unfair_lock *cm_lock = (os_unfair_lock *)(uintptr_t)sites.lock_addr;
	CFTypeRef *cm_client_slot = (CFTypeRef *)(uintptr_t)sites.client_slot_addr;
	int32_t *cm_err_slot = (int32_t *)(uintptr_t)sites.err_slot_addr;

	/* Fast check under lock: stand down if CoreMedia already has a live shared client */
	os_unfair_lock_lock(cm_lock);
	bool already_live = (*cm_client_slot != NULL && *cm_err_slot == 0);
	os_unfair_lock_unlock(cm_lock);
	if (already_live) {
		atomic_store_explicit(&g_cm_seeded, true, memory_order_release);
		return;
	}

	xpc_endpoint_t ep = rw_audiomxd_get_stub_endpoint();
	if (ep == NULL) {
		return;
	}

	/* Construct genuine FigXPCClientRef OUTSIDE gSharedClientLock (zero lock hold during sync .png!) */
	CFDictionaryRef empty_opts = CFDictionaryCreate(
	    kCFAllocatorDefault, NULL, NULL, 0,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (empty_opts == NULL) {
		return;
	}
	rw_fig_xpc_create_with_block_fn create_fn =
	    (rw_fig_xpc_create_with_block_fn)ptrauth_sign_unauthenticated(
	        (void *)(uintptr_t)sites.create_with_block_pc, ptrauth_key_asia, 0);
	CFTypeRef new_client = NULL;
	int32_t rc = create_fn(
	    RW_AUDIOMXD_TARGET_SERVICE,
	    (const void *)(uintptr_t)sites.callbacks_addr,
	    empty_opts,
	    0ULL,
	    &new_client,
	    ^xpc_connection_t(dispatch_queue_t targetq) {
		    xpc_connection_t c = xpc_connection_create_from_endpoint(ep);
		    if (c != NULL && targetq != NULL) {
			    xpc_connection_set_target_queue(c, targetq);
		    }
		    return c;
	    });
	CFRelease(empty_opts);

	if (rc != 0 || new_client == NULL) {
		if (new_client != NULL) {
			CFRelease(new_client);
		}
		rw_audiomxd_log("redwood-audiomxd26: FigXPCClientCreateWithBlock failed rc=%d (standing down)\n", (int)rc);
		return;
	}

	/* Publish under ~5 ns critical section (zero sleep, zero IPC under lock) */
	bool published = false;
	os_unfair_lock_lock(cm_lock);
	if (*cm_client_slot == NULL) {
		*cm_client_slot = new_client;
		*cm_err_slot = 0;
		published = true;
	}
	os_unfair_lock_unlock(cm_lock);

	if (!published) {
		CFRelease(new_client);
	}
	atomic_store_explicit(&g_cm_seeded, true, memory_order_release);
	rw_audiomxd_log("redwood-audiomxd26: seeded CoreMedia endpointmanager.xpc anonymous stub (published=%u ping=%u)\n",
	    published ? 1u : 0u, atomic_load_explicit(&g_ping_count, memory_order_relaxed));
}

static void
rw_audiomxd_schedule_seed(void)
{
	bool expected = false;
	if (!atomic_compare_exchange_strong_explicit(
	    &g_install_scheduled, &expected, true, memory_order_acq_rel, memory_order_acquire)) {
		return;
	}
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		rw_audiomxd_seed_coremedia_client();
	});
}

static void
rw_audiomxd_add_image_cb(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	if (!atomic_load_explicit(&g_active, memory_order_acquire) ||
	    atomic_load_explicit(&g_cm_seeded, memory_order_acquire) ||
	    atomic_load_explicit(&g_install_scheduled, memory_order_acquire)) {
		return;
	}
	uint32_t img_cnt = _dyld_image_count();
	for (uint32_t i = 0; i < img_cnt; i++) {
		if (_dyld_get_image_header(i) == mh) {
			const char *nm = _dyld_get_image_name(i);
			if (nm != NULL && strstr(nm, "/CoreMedia.framework/CoreMedia") != NULL) {
				rw_audiomxd_schedule_seed();
			}
			break;
		}
	}
}

/*
 * Belt #2: DYLD_INTERPOSE on xpc_connection_create_mach_service.
 * Redirects ONLY "com.apple.coremedia.endpointmanager.xpc" inside audiomxd to our
 * in-process anonymous XPC endpoint; 100% of all other services pass through untouched.
 */
static xpc_connection_t
rw_xpc_connection_create_mach_service(const char *name, dispatch_queue_t targetq, uint64_t flags)
{
	if (atomic_load_explicit(&g_active, memory_order_acquire) &&
	    rw_audiomxd_is_target_service(name)) {
		xpc_endpoint_t ep = rw_audiomxd_get_stub_endpoint();
		if (ep != NULL) {
			xpc_connection_t conn = xpc_connection_create_from_endpoint(ep);
			if (conn != NULL) {
				if (targetq != NULL) {
					xpc_connection_set_target_queue(conn, targetq);
				}
				uint32_t hits = atomic_fetch_add_explicit(&g_interpose_hits, 1u, memory_order_relaxed) + 1u;
				if (hits == 1u) {
					rw_audiomxd_log("redwood-audiomxd26: interposed xpc_connection_create_mach_service(%s)\n", name);
				}
				return conn;
			}
		}
	}
	return xpc_connection_create_mach_service(name, targetq, flags);
}
DYLD_INTERPOSE(rw_xpc_connection_create_mach_service, xpc_connection_create_mach_service)

__attribute__((constructor))
static void
rw_audiomxd26_init(void)
{
	const char *prog = getprogname();
	if (!rw_audiomxd_is_target_prog(prog)) {
		return;
	}
	if (!rw_audiomxd_env_enabled(getenv("REDWOOD_AUDIOMXD_STUB"))) {
		rw_audiomxd_log("redwood-audiomxd26: disabled via REDWOOD_AUDIOMXD_STUB=0\n");
		return;
	}
	atomic_store_explicit(&g_active, true, memory_order_release);

	/* Defer sync .png handshake out of dyld static initializers via dispatch_async */
	bool cm_loaded = false;
	uint32_t img_cnt = _dyld_image_count();
	for (uint32_t i = 0; i < img_cnt; i++) {
		const char *nm = _dyld_get_image_name(i);
		if (nm != NULL && strstr(nm, "/CoreMedia.framework/CoreMedia") != NULL) {
			cm_loaded = true;
			break;
		}
	}
	if (cm_loaded) {
		rw_audiomxd_schedule_seed();
	} else {
		_dyld_register_func_for_add_image(rw_audiomxd_add_image_cb);
	}
}

#endif /* !RW_AUDIOMXD26_HOST_TEST */
