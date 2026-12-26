#!/usr/bin/env python3
"""Host ASan+UBSan unit test for G1/M3 RedwoodMetalPlugin foreground 3D game classification."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

CPP_HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

static bool isForegroundGameApp(uid_t uid, const char *progname, const char *execPath, const char *gameModeEnv) {
    if (gameModeEnv) {
        if (!strcmp(gameModeEnv, "1")) return true;
        if (!strcmp(gameModeEnv, "0")) return false;
    }
    if (!progname) progname = "";
    if (!execPath) execPath = "";

    if (!strcmp(progname, "backboardd") || !strcmp(progname, "SpringBoard") ||
        !strcmp(progname, "chronod") || !strcmp(progname, "iconservicesagent") ||
        !strcmp(progname, "mediaserverd") || !strcmp(progname, "cameracaptured"))
        return false;
    if (strstr(progname, "Poster") || strstr(progname, "Widget") ||
        strstr(progname, "Extension") || strstr(progname, "Service") ||
        strstr(execPath, ".appex/"))
        return false;

    if (strstr(execPath, "/redwood-hot/") != nullptr)
        return true;

    if (!strncmp(execPath, "/var/jb/Applications/", 21) ||
        !strncmp(execPath, "/private/var/jb/Applications/", 29))
        return true;

    if (uid == 501) {
        if (!strncmp(execPath, "/var/containers/Bundle/Application/", 35) ||
            !strncmp(execPath, "/private/var/containers/Bundle/Application/", 43) ||
            !strncmp(execPath, "/Applications/", 14))
            return true;
    }
    return false;
}

static uint64_t effectiveDiskCacheCapMB(const char *cacheDir, uint64_t requestedCapMB, bool explicitBootArg) {
    if (explicitBootArg || !cacheDir) return requestedCapMB;
    static constexpr const char kSharedPrefix[] = "/private/var/mobile/Library/Caches/RedwoodMetal";
    if (!strncmp(cacheDir, kSharedPrefix, sizeof(kSharedPrefix) - 1) && requestedCapMB < 1024ULL) {
        return 1024ULL;
    }
    return requestedCapMB;
}

int main() {
    /* System daemons & compositors must NOT be classified as games */
    assert(!isForegroundGameApp(0, "backboardd", "/usr/libexec/backboardd", nullptr));
    assert(!isForegroundGameApp(501, "SpringBoard", "/System/Library/CoreServices/SpringBoard.app/SpringBoard", nullptr));
    assert(!isForegroundGameApp(501, "CollectionsPoster", "/Applications/CollectionsPoster.app/CollectionsPoster", nullptr));
    assert(!isForegroundGameApp(501, "MyWidgetExtension", "/var/containers/Bundle/Application/UUID/Game.app/PlugIns/MyWidget.appex/MyWidgetExtension", nullptr));
    assert(!isForegroundGameApp(501, "GameWidget", "/var/containers/Bundle/Application/UUID/Game.app/PlugIns/W.appex/GameWidget", nullptr));
    assert(!isForegroundGameApp(501, "chronod", "/System/Library/CoreServices/chronod", nullptr));
    assert(!isForegroundGameApp(501, "iconservicesagent", "/usr/libexec/iconservicesagent", nullptr));
    assert(!isForegroundGameApp(0, "cameracaptured", "/usr/libexec/cameracaptured", nullptr));

    /* Genuine foreground 3D games / user apps (uid 501) */
    assert(isForegroundGameApp(501, "vkQuake", "/var/containers/Bundle/Application/1234/vkQuake.app/vkQuake", nullptr));
    assert(isForegroundGameApp(501, "vkQuake", "/var/jb/Applications/vkQuake.app/vkQuake", nullptr));
    assert(isForegroundGameApp(501, "Redwood3DBench", "/private/var/jb/Applications/Redwood3DBench.app/Redwood3DBench", nullptr));
    assert(isForegroundGameApp(501, "Quake3e", "/private/var/containers/Bundle/Application/5678/Quake3e.app/Quake3e", nullptr));
    assert(isForegroundGameApp(501, "Redwood3DBench", "/Applications/Redwood3DBench.app/Redwood3DBench", nullptr));

    /* Hot-deployed benchmarks under /private/var/redwood-hot/ (even uid 0) */
    assert(isForegroundGameApp(0, "Redwood3DBench", "/private/var/redwood-hot/Redwood3DBench.app/Redwood3DBench", nullptr));
    assert(isForegroundGameApp(0, "redwood_metal_bench", "/var/redwood-hot/redwood_metal_bench", nullptr));

    /* Explicit env overrides always win */
    assert(isForegroundGameApp(0, "cli_bench", "/usr/local/bin/cli_bench", "1"));
    assert(!isForegroundGameApp(501, "vkQuake", "/var/containers/Bundle/Application/1234/vkQuake.app/vkQuake", "0"));

    /* Null safety */
    assert(!isForegroundGameApp(501, nullptr, nullptr, nullptr));

    /* G64/w70: Shared RedwoodMetal/m2v enforces >=1024 MiB floor unless explicitly overridden */
    assert(effectiveDiskCacheCapMB("/private/var/mobile/Library/Caches/RedwoodMetal/m2v", 192ULL, false) == 1024ULL);
    assert(effectiveDiskCacheCapMB("/private/var/mobile/Library/Caches/RedwoodMetal/m2v", 384ULL, false) == 1024ULL);
    assert(effectiveDiskCacheCapMB("/private/var/mobile/Library/Caches/RedwoodMetal/m2v", 1024ULL, false) == 1024ULL);
    assert(effectiveDiskCacheCapMB("/private/var/mobile/Library/Caches/RedwoodMetal/m2v", 2048ULL, false) == 2048ULL);
    assert(effectiveDiskCacheCapMB("/private/var/mobile/Library/Caches/RedwoodMetal/m2v", 192ULL, true) == 192ULL);
    /* Per-sandbox container caches preserve their exact tier cap */
    assert(effectiveDiskCacheCapMB("/var/mobile/Containers/Data/Application/UUID/Library/Caches/m2v", 192ULL, false) == 192ULL);
    assert(effectiveDiskCacheCapMB(nullptr, 192ULL, false) == 192ULL);

    printf("TEST_METAL_PLUGIN_G1_HOST_ALL_PASS\n");
    return 0;
}
"""


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="metal_plugin_g1_") as td:
        src = Path(td) / "test_metal_plugin_g1.cpp"
        exe = Path(td) / "test_metal_plugin_g1"
        src.write_text(CPP_HARNESS, encoding="utf-8", newline="\n")
        cxx = os.environ.get("CXX", "clang++")
        cmd = [
            cxx, "-std=c++17", "-O2", "-g",
            "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            str(src), "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
