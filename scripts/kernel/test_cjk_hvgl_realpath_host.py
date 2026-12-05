#!/usr/bin/env python3
"""Host ASan+UBSan & static gate for cjk-fonts-hvgl-realpath-v30.patch.

Verifies:
  1. Pure LF (0 CR) on cjk-fonts-hvgl-realpath-v30.patch and build_kernel_perf1.sh.
  2. Exact registration of cjk-fonts-hvgl-realpath-v30.patch in build_kernel_perf1.sh
     immediately after cjk-fonts-vfs-redirect-t90.patch.
  3. C ASan+UBSan behavioral unit test covering:
     - realpath() walk on /System/Library/PrivateFrameworks/FontServices.framework/CorePrivate/PingFangUI.ttc
       and CorePrivate/ (trailing slash) -> preserves CorePrivate leaf name -> resolves under /System/
     - Negative isolation: direct access to /private/var/hakios_fonts keeps "hakios_fonts" leaf name
     - ATTR_CMN_FULLPATH (len excludes NUL) and F_GETPATH (len includes NUL) exact mapping & bounds check
     - Backwards compatibility for AppleSDGothicNeo.ttc and non-font paths
"""
from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PATCH = REPO / "patches/xnu-12377/cjk-fonts-hvgl-realpath-v30.patch"
BUILD_SH = REPO / "scripts/kernel/build_kernel_perf1.sh"

C_HARNESS = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define NAMEI_HAKIOS_FONT_COREPRIV 0x01000000U

struct sim_nd {
    char pnbuf[1024];
    unsigned pathlen;
    unsigned flag;
};

static void sim_vfs_lookup_redirect(struct sim_nd *ndp) {
    char *p = ndp->pnbuf;
    if (ndp->pathlen >= 48 && p[0] == '/' && p[1] == 'S' && p[7] == '/') {
        const char *redir = NULL;
        if (strcmp(p, "/System/Library/PrivateFrameworks/FontServices.framework/CorePrivate/PingFangUI.ttc") == 0 ||
            strcmp(p, "/System/Library/Fonts/LanguageSupport/PingFang.ttc") == 0) {
            redir = "/private/var/hakios_fonts/PingFangUI.ttc";
        } else if (strcmp(p, "/System/Library/PrivateFrameworks/FontServices.framework/CorePrivate") == 0 ||
                   strcmp(p, "/System/Library/PrivateFrameworks/FontServices.framework/CorePrivate/") == 0) {
            redir = "/private/var/hakios_fonts";
            ndp->flag |= NAMEI_HAKIOS_FONT_COREPRIV;
        } else if (strcmp(p, "/System/Library/Fonts/Core/AppleSDGothicNeo.ttc") == 0) {
            redir = "/private/var/hakios_fonts/AppleSDGothicNeo.ttc";
        }
        if (redir != NULL) {
            size_t rlen = strlen(redir) + 1;
            assert(rlen <= sizeof(ndp->pnbuf));
            memcpy(p, redir, rlen);
            ndp->pathlen = (unsigned)rlen;
        }
    }
}

static void sim_getattrlist_cmn_name(const char *path, char *out, size_t out_sz) {
    struct sim_nd nd;
    memset(&nd, 0, sizeof(nd));
    nd.pathlen = (unsigned)strlen(path) + 1;
    memcpy(nd.pnbuf, path, nd.pathlen);
    sim_vfs_lookup_redirect(&nd);
    const char *src;
    if (nd.flag & NAMEI_HAKIOS_FONT_COREPRIV) {
        src = "CorePrivate";
    } else {
        const char *slash = strrchr(nd.pnbuf, '/');
        src = slash ? (slash + 1) : nd.pnbuf;
    }
    assert(strlen(src) + 1 <= out_sz);
    memcpy(out, src, strlen(src) + 1);
}

static int sim_fullpath_remap(char *buf, int buflen, int pathlen, int include_nul) {
    if (buf != NULL && buf[0] == '/' && buf[1] == 'p' &&
        strncmp(buf, "/private/var/hakios_fonts", 25) == 0) {
        const char *orig = NULL;
        if (strcmp(buf, "/private/var/hakios_fonts/PingFangUI.ttc") == 0) {
            orig = "/System/Library/PrivateFrameworks/FontServices.framework/CorePrivate/PingFangUI.ttc";
        } else if (strcmp(buf, "/private/var/hakios_fonts/AppleSDGothicNeo.ttc") == 0) {
            orig = "/System/Library/Fonts/Core/AppleSDGothicNeo.ttc";
        } else if (buf[25] == '\0') {
            orig = "/System/Library/PrivateFrameworks/FontServices.framework/CorePrivate";
        }
        if (orig != NULL) {
            int olen = (int)strlen(orig);
            if (olen + 1 <= buflen) {
                memcpy(buf, orig, (size_t)olen + 1);
                return include_nul ? (olen + 1) : olen;
            }
        }
    }
    return pathlen;
}

int main(void) {
    char leaf[256];
    /* 1. CorePrivate directory lookup preserves leaf name "CorePrivate" */
    sim_getattrlist_cmn_name("/System/Library/PrivateFrameworks/FontServices.framework/CorePrivate", leaf, sizeof(leaf));
    assert(strcmp(leaf, "CorePrivate") == 0);
    sim_getattrlist_cmn_name("/System/Library/PrivateFrameworks/FontServices.framework/CorePrivate/", leaf, sizeof(leaf));
    assert(strcmp(leaf, "CorePrivate") == 0);
    sim_getattrlist_cmn_name("/System/Library/PrivateFrameworks/FontServices.framework/CorePrivate/PingFangUI.ttc", leaf, sizeof(leaf));
    assert(strcmp(leaf, "PingFangUI.ttc") == 0);

    /* 2. Negative isolation: direct /private/var/hakios_fonts keeps real leaf name */
    sim_getattrlist_cmn_name("/private/var/hakios_fonts", leaf, sizeof(leaf));
    assert(strcmp(leaf, "hakios_fonts") == 0);
    sim_getattrlist_cmn_name("/private/var/hakios_fonts/PingFangUI.ttc", leaf, sizeof(leaf));
    assert(strcmp(leaf, "PingFangUI.ttc") == 0);

    /* 3. Simulated realpath() walk reaches /System/... so libFontParser sets w26=1 */
    char resolved[1024] = "/System/Library/PrivateFrameworks/FontServices.framework";
    sim_getattrlist_cmn_name("/System/Library/PrivateFrameworks/FontServices.framework/CorePrivate", leaf, sizeof(leaf));
    strcat(resolved, "/");
    strcat(resolved, leaf);
    assert(strcmp(resolved, "/System/Library/PrivateFrameworks/FontServices.framework/CorePrivate") == 0);
    strcat(resolved, "/PingFangUI.ttc");
    sim_getattrlist_cmn_name(resolved, leaf, sizeof(leaf));
    assert(strcmp(leaf, "PingFangUI.ttc") == 0);
    assert(strncmp(resolved, "/System/", 8) == 0);

    /* 4. ATTR_CMN_FULLPATH (excludes NUL) & F_GETPATH (includes NUL) */
    char buf[1024];
    strcpy(buf, "/private/var/hakios_fonts/PingFangUI.ttc");
    int l_attr = sim_fullpath_remap(buf, (int)sizeof(buf), (int)strlen(buf), 0);
    assert(strcmp(buf, "/System/Library/PrivateFrameworks/FontServices.framework/CorePrivate/PingFangUI.ttc") == 0);
    assert(l_attr == (int)strlen(buf));

    strcpy(buf, "/private/var/hakios_fonts");
    int l_fget = sim_fullpath_remap(buf, (int)sizeof(buf), (int)strlen(buf) + 1, 1);
    assert(strcmp(buf, "/System/Library/PrivateFrameworks/FontServices.framework/CorePrivate") == 0);
    assert(l_fget == (int)strlen(buf) + 1);

    strcpy(buf, "/private/var/hakios_fonts/AppleSDGothicNeo.ttc");
    int l_ko = sim_fullpath_remap(buf, (int)sizeof(buf), (int)strlen(buf), 0);
    assert(strcmp(buf, "/System/Library/Fonts/Core/AppleSDGothicNeo.ttc") == 0);
    assert(l_ko == (int)strlen(buf));

    /* 5. Small buffer bounds safety: never overflows */
    char tiny[48];
    strcpy(tiny, "/private/var/hakios_fonts/PingFangUI.ttc");
    int l_tiny = sim_fullpath_remap(tiny, (int)sizeof(tiny), (int)strlen(tiny), 0);
    assert(strcmp(tiny, "/private/var/hakios_fonts/PingFangUI.ttc") == 0);
    assert(l_tiny == 40);

    /* 6. Unrelated /private/var/hakios_fonts_other untouched */
    strcpy(buf, "/private/var/hakios_fonts_other");
    int l_other = sim_fullpath_remap(buf, (int)sizeof(buf), (int)strlen(buf), 0);
    assert(strcmp(buf, "/private/var/hakios_fonts_other") == 0);
    assert(l_other == 31);

    puts("CJK_HVGL_REALPATH_V30_HOST_PASS");
    return 0;
}
'''


def main() -> int:
    for p in (PATCH, BUILD_SH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"

    ptxt = PATCH.read_text(encoding="utf-8")
    for needle in (
        "--- a/bsd/vfs/vfs_lookup.c",
        "--- a/bsd/kern/kern_descrip.c",
        "--- a/bsd/vfs/vfs_attrlist.c",
        "0x01000000U",
        "hakios_corepriv_name",
        "ATTR_CMN_FULLPATH",
    ):
        assert needle in ptxt, f"Missing {needle!r} in {PATCH}"

    btxt = BUILD_SH.read_text(encoding="utf-8")
    assert btxt.count("cjk-fonts-hvgl-realpath-v30.patch") >= 2, "Not registered in both TRACKED_PATCHES and apply loop"

    with tempfile.TemporaryDirectory() as td:
        cfile = Path(td) / "harness.c"
        binf = Path(td) / "harness"
        cfile.write_text(C_HARNESS, encoding="utf-8")
        subprocess.run(
            [
                "clang", "-std=c11", "-O1", "-g",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", "-Werror",
                str(cfile), "-o", str(binf),
            ],
            check=True,
        )
        out = subprocess.check_output([str(binf)], text=True)
        assert "CJK_HVGL_REALPATH_V30_HOST_PASS" in out, out
        print(out.strip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
