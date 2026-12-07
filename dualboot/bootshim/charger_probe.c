/*
 * charger_probe.c - Compact, bounded, read-only passthrough detector for Android 15 (SM8750)
 * Detects offline charger (1='C') and GKI v4 Recovery/Fastbootd (2='R') across BOTH
 * FDT /chosen/bootargs and initrd #BOOTCONFIG trailer (quoted or unquoted).
 * Zero MMIO, zero heap, zero libc, PIC-safe, optimized for <4 KiB BootShim budget.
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

/* Unified key=value / key-presence matcher for BOTH bootargs and #BOOTCONFIG.
 * If val == NULL, checks key presence; otherwise matches key[ ]=[ ]["']val["'] */
static int has_kv(const uint8_t *b, size_t len, const char *key, const char *val) {
    size_t kl = 0, vl = 0;
    while (key[kl]) kl++;
    if (val) while (val[vl]) vl++;
    if (!kl || kl > len) return 0;

    for (size_t i = 0; i + kl <= len; i++) {
        if (i > 0 && is_id(b[i - 1])) continue;
        size_t j = 0;
        while (j < kl && b[i + j] == (uint8_t)key[j]) j++;
        if (j != kl) continue;
        size_t p = i + kl;
        if (!val) {
            if (p == len || !is_id(b[p])) return 1;
            continue;
        }
        while (p < len && (b[p] == ' ' || b[p] == '\t')) p++;
        if (p >= len || b[p] != '=') continue;
        p++;
        while (p < len && (b[p] == ' ' || b[p] == '\t')) p++;
        uint8_t q = 0;
        if (p < len && (b[p] == '"' || b[p] == '\'')) q = b[p++];
        if (p + vl > len) continue;
        size_t v = 0;
        while (v < vl && b[p + v] == (uint8_t)val[v]) v++;
        if (v != vl) continue;
        p += vl;
        if (q) { if (p >= len || b[p] != q) continue; p++; }
        if (p == len || !is_id(b[p])) return 1;
    }
    return 0;
}

/* Scan either bootargs or #BOOTCONFIG text. is_bc=1 enables NX789J Recovery check
 * (LinuxLoader.efi @ 0x121d4 skips androidboot.force_normal_boot iff BootIntoRecovery==1). */
static int scan_kv_buf(const uint8_t *b, size_t len, int is_bc) {
    if ((has_kv(b, len, "androidboot.mode", "charger") ||
         has_kv(b, len, "androidboot.bootmode", "charger")) &&
        !has_kv(b, len, "androidboot.mode", "normal")) {
        return 1;
    }
    if (has_kv(b, len, "androidboot.mode", "recovery") ||
        has_kv(b, len, "androidboot.bootmode", "recovery") ||
        has_kv(b, len, "androidboot.fastboot", "1")) {
        return 2;
    }
    if (is_bc &&
        has_kv(b, len, "androidboot.slot_suffix", NULL) &&
        !has_kv(b, len, "androidboot.force_normal_boot", NULL)) {
        return 2;
    }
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
            size_t adv = 1 + ((4 - (((size_t)(p - b) + 1) & 3)) & 3);
            if (adv > (size_t)(end - p)) return 0;
            p += adv;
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
            p += plen;
            size_t pad = (4 - ((size_t)(p - b) & 3)) & 3;
            if ((size_t)(end - p) < pad) return 0;
            p += pad;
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
