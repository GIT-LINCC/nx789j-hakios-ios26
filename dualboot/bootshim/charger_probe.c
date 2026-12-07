/*
 * charger_probe.c - Compact, bounded, read-only passthrough detector for Android 15 (SM8750)
 * Detects offline charger (1='C') and GKI v4 Recovery/Fastbootd (2='R') across BOTH
 * FDT /chosen/bootargs and initrd #BOOTCONFIG trailer (quoted or unquoted).
 * Zero MMIO, zero heap, zero libc, PIC-safe (zero .rodata pointers), optimized for <4 KiB BootShim.
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#include <stdint.h>
#include <stddef.h>

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int is_id(uint8_t c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
}

static int eq_n(const uint8_t *p, size_t n, const char *s) {
    size_t i = 0;
    while (s[i]) {
        if (i >= n || p[i] != (uint8_t)s[i]) return 0;
        i++;
    }
    return i == n;
}

/* Match NUL-terminated string s at *pp (bounded by end); advances *pp on match */
static int match_str(const uint8_t **pp, const uint8_t *end, const char *s) {
    const uint8_t *q = *pp;
    while (*s) {
        if (q >= end || *q != (uint8_t)*s) return 0;
        q++;
        s++;
    }
    *pp = q;
    return 1;
}

static const uint8_t *skip_ws(const uint8_t *p, const uint8_t *end) {
    while (p < end && (*p == ' ' || *p == '\t')) p++;
    return p;
}

/* Unified matcher for "androidboot.<subkey>" [=]["']<val>["'] (or key presence if val == NULL).
 * Sharing the common "androidboot." prefix eliminates duplicate .rodata literals and cuts frame size. */
static int has_ab_kv(const uint8_t *b, size_t len, const char *subkey, const char *val) {
    const uint8_t *end = b + len;
    for (const uint8_t *cur = b; cur < end; cur++) {
        if (cur > b && is_id(cur[-1])) continue;
        const uint8_t *p = cur;
        if (!match_str(&p, end, "androidboot.") || !match_str(&p, end, subkey)) continue;
        if (!val) {
            if (p == end || !is_id(*p)) return 1;
            continue;
        }
        p = skip_ws(p, end);
        if (p >= end || *p != '=') continue;
        p = skip_ws(p + 1, end);
        uint8_t q = 0;
        if (p < end && (*p == '"' || *p == '\'')) q = *p++;
        if (!match_str(&p, end, val)) continue;
        if (q) {
            if (p >= end || *p != q) continue;
            p++;
        }
        if (p == end || !is_id(*p)) return 1;
    }
    return 0;
}

/* Packed PIC-safe (zero .rodata pointers) list of 8 (subkey, val) rules for androidboot.*:
 *   bit 0: mode=charger   bit 1: bootmode=charger   bit 2: mode=normal
 *   bit 3: mode=recovery  bit 4: bootmode=recovery  bit 5: fastboot=1
 *   bit 6: slot_suffix (presence)   bit 7: force_normal_boot (presence) */
static int scan_kv_buf(const uint8_t *b, size_t len, int is_bc) {
    static const char rules[] =
        "mode\0charger\0"
        "bootmode\0charger\0"
        "mode\0normal\0"
        "mode\0recovery\0"
        "bootmode\0recovery\0"
        "fastboot\0" "1\0"
        "slot_suffix\0\0"
        "force_normal_boot\0\0";
    unsigned mask = 0;
    const char *r = rules;
    for (unsigned bit = 1; bit < 256; bit <<= 1) {
        const char *k = r;
        while (*r) r++;
        const char *v = ++r;
        while (*r) r++;
        r++;
        if (has_ab_kv(b, len, k, *v ? v : NULL)) mask |= bit;
    }
    if ((mask & 0x03U) && !(mask & 0x04U)) return 1;
    if (mask & 0x38U) return 2;
    if (is_bc && (mask & 0x40U) && !(mask & 0x80U)) return 2;
    return 0;
}

static int scan_bootconfig_buf(const uint8_t *buf, size_t total) {
    if (!buf || total < 24 || total > 0x10000000ULL) return 0;

    const uint8_t *tail = NULL;
    for (size_t back = 20; back <= 36 && back <= total; back += 4) {
        const uint8_t *cand = buf + (total - back);
        if (eq_n(cand + 8, 12, "#BOOTCONFIG\n")) { tail = cand; break; }
    }
    if (!tail) return 0;
    uint32_t sz = le32(tail);
    if (!sz || sz > 65536 || (size_t)sz > (size_t)(tail - buf)) return 0;
    return scan_kv_buf(tail - sz, sz, 1);
}

#ifndef DUALBOOT_HOST_TEST
static int scan_bootconfig(uint64_t initrd_start, uint64_t initrd_end) {
    if (initrd_start < 0x80000000ULL || initrd_end <= initrd_start || initrd_end > 0x100000000ULL) return 0;
    return scan_bootconfig_buf((const uint8_t *)(uintptr_t)initrd_start, (size_t)(initrd_end - initrd_start));
}
#endif

static const uint8_t *fdt_align4_checked(const uint8_t *b, const uint8_t *p, const uint8_t *end) {
    size_t pad = (4 - ((size_t)(p - b) & 3)) & 3;
    return (pad <= (size_t)(end - p)) ? (p + pad) : NULL;
}

static unsigned probe_fdt_buf_core(const void *fdt_ptr, size_t max_bytes) {
    const uint8_t *b = (const uint8_t *)fdt_ptr;
    if (be32(b) != 0xd00dfeedU) return 0;
    uint32_t total = be32(b + 4), os = be32(b + 8), ot = be32(b + 12);
    uint32_t nt = be32(b + 32), ns = be32(b + 36);
    if (total < 40 || total > max_bytes || os < 40 || (os & 3) || ot < 40 ||
        os > total || ns > total - os || ot > total || nt > total - ot) return 0;

    const uint8_t *p = b + os, *end = p + ns, *strings = b + ot;
    unsigned depth = 0, chosen = 0;
    uint64_t istart = 0, iend = 0;
    int mode = 0;

    while ((size_t)(end - p) >= 4) {
        uint32_t tok = be32(p); p += 4;
        if (tok == 1) {
            const uint8_t *nm = p;
            while (p < end && *p) p++;
            if (p == end) return 0;
            size_t len = (size_t)(p - nm);
            p = fdt_align4_checked(b, p + 1, end);
            if (!p) return 0;
            if (depth == 1 && eq_n(nm, len, "chosen")) chosen = 2;
            if (++depth > 64) return 0;
        } else if (tok == 2) {
            if (!depth) return 0;
            if (chosen == depth) chosen = 0;
            depth--;
        } else if (tok == 3) {
            if ((size_t)(end - p) < 8 || !depth) return 0;
            uint32_t plen = be32(p), noff = be32(p + 4); p += 8;
            if (plen > (size_t)(end - p) || noff >= nt) return 0;
            if (chosen == depth) {
                const uint8_t *nm = strings + noff;
                size_t nl = 0;
                while (nl < nt - noff && nm[nl]) nl++;
                if (eq_n(nm, nl, "bootargs")) {
                    int m = scan_kv_buf(p, plen, 0);
                    if (m) mode = m;
                } else if (plen == 4 || plen == 8) {
                    uint64_t v = (plen == 8) ? (((uint64_t)be32(p) << 32) | be32(p + 4)) : be32(p);
                    if (eq_n(nm, nl, "linux,initrd-start")) istart = v;
                    else if (eq_n(nm, nl, "linux,initrd-end")) iend = v;
                }
            }
            p = fdt_align4_checked(b, p + plen, end);
            if (!p) return 0;
        } else if (tok == 9) {
            break;
        } else if (tok != 4) {
            return 0;
        }
    }
    if (mode) return (unsigned)mode;
#ifdef DUALBOOT_HOST_TEST
    (void)istart; (void)iend;
    return 0;
#else
    return (istart && iend) ? (unsigned)scan_bootconfig(istart, iend) : 0;
#endif
}

unsigned nx789j_is_charger_boot(const void *fdt_ptr, size_t max_bytes) {
    uintptr_t fa = (uintptr_t)fdt_ptr;
    if (!fa || (fa & 3) || fa < 0x80000000ULL || fa >= 0xFFE00000ULL || max_bytes < 40) return 0;
    return probe_fdt_buf_core(fdt_ptr, max_bytes);
}

#ifdef DUALBOOT_HOST_TEST
unsigned nx789j_probe_fdt_buf(const void *fdt_ptr, size_t max_bytes) {
    if (!fdt_ptr || max_bytes < 40) return 0;
    return probe_fdt_buf_core(fdt_ptr, max_bytes);
}
unsigned nx789j_probe_bootconfig_buf(const uint8_t *buf, size_t total) {
    return (unsigned)scan_bootconfig_buf(buf, total);
}
#endif
