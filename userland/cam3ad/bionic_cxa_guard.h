// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Thread-safe Linux AArch64 TID & Itanium/ARM64 C++ ABI __cxa_guard_* implementation.
 * Shared verbatim between production arm64 cam3ad (bionic_shims.c) and host ASan+UBSan tests.
 */
#ifndef CAM3AD_BIONIC_CXA_GUARD_H
#define CAM3AD_BIONIC_CXA_GUARD_H

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int32_t g_bionic_tid_seq = 1000;
static __thread int32_t g_bionic_tid = 0;

static pthread_mutex_t g_cxa_guard_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_cxa_guard_cv  = PTHREAD_COND_INITIALIZER;

static inline int32_t
bionic_cxa_gettid_impl(void)
{
	int32_t tid = g_bionic_tid;
	if (__builtin_expect(tid == 0, 0)) {
		tid = __atomic_add_fetch(&g_bionic_tid_seq, 1, __ATOMIC_RELAXED);
		if (tid <= 0) {
			tid = 1;
		}
		g_bionic_tid = tid;
	}
	return tid;
}

static inline int
bionic_cxa_guard_acquire_impl(uint64_t *guard, bool *recursive_out)
{
	if (recursive_out != NULL) {
		*recursive_out = false;
	}
	if (guard == NULL) {
		return 0;
	}
	uint8_t *b = (uint8_t *)guard;
	if (__atomic_load_n(&b[0], __ATOMIC_ACQUIRE) != 0u) {
		return 0;
	}

	int32_t my_tid = bionic_cxa_gettid_impl();
	pthread_mutex_lock(&g_cxa_guard_mtx);
	if (__atomic_load_n(&b[0], __ATOMIC_RELAXED) != 0u) {
		pthread_mutex_unlock(&g_cxa_guard_mtx);
		return 0;
	}
	while ((b[1] & 0x02u) != 0u) {
		int32_t owner_tid = 0;
		memcpy(&owner_tid, b + 4, sizeof(owner_tid));
		if (owner_tid == my_tid) {
			pthread_mutex_unlock(&g_cxa_guard_mtx);
			if (recursive_out != NULL) {
				*recursive_out = true;
				return -1;
			}
			fprintf(stderr, "[BIONIC CXA] __cxa_guard_acquire recursive init on tid=%d\n", my_tid);
			fflush(stderr);
			abort();
		}
		b[1] |= 0x04u;
		pthread_cond_wait(&g_cxa_guard_cv, &g_cxa_guard_mtx);
	}
	if (__atomic_load_n(&b[0], __ATOMIC_RELAXED) != 0u) {
		pthread_mutex_unlock(&g_cxa_guard_mtx);
		return 0;
	}
	memcpy(b + 4, &my_tid, sizeof(my_tid));
	b[1] = 0x02u;
	pthread_mutex_unlock(&g_cxa_guard_mtx);
	return 1;
}

static inline void
bionic_cxa_guard_release_impl(uint64_t *guard)
{
	if (guard == NULL) {
		return;
	}
	uint8_t *b = (uint8_t *)guard;
	int32_t zero_tid = 0;

	pthread_mutex_lock(&g_cxa_guard_mtx);
	bool had_waiters = ((b[1] & 0x04u) != 0u);
	memcpy(b + 4, &zero_tid, sizeof(zero_tid));
	b[1] = 0x01u;
	__atomic_store_n(&b[0], 1u, __ATOMIC_RELEASE);
	pthread_mutex_unlock(&g_cxa_guard_mtx);
	if (had_waiters) {
		pthread_cond_broadcast(&g_cxa_guard_cv);
	}
}

static inline void
bionic_cxa_guard_abort_impl(uint64_t *guard)
{
	if (guard == NULL) {
		return;
	}
	uint8_t *b = (uint8_t *)guard;
	int32_t zero_tid = 0;

	pthread_mutex_lock(&g_cxa_guard_mtx);
	bool had_waiters = ((b[1] & 0x04u) != 0u);
	memcpy(b + 4, &zero_tid, sizeof(zero_tid));
	b[1] = 0x00u;
	pthread_mutex_unlock(&g_cxa_guard_mtx);
	if (had_waiters) {
		pthread_cond_broadcast(&g_cxa_guard_cv);
	}
}

#endif /* CAM3AD_BIONIC_CXA_GUARD_H */
