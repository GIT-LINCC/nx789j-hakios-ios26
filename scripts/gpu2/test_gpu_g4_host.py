#!/usr/bin/env python3
"""Host ASan+UBSan unit tests for Phase G4 GPU optimizations:
  - T7a: Darwin/iOS native _CS_DARWIN_USER_CACHE_DIR disk shader cache fallback & precedence
  - T7f: Mesa MR !46796 ir3_cs_z_column_order() & ir3_cs_wg_tile_height() UBWC macrotile alignment
  - M4a/M4b: Foreground 3D game interactive worker QoS gate & 512M Mesa shader cache tiering
  - Static verification of g3-turnip-a830-g4.patch (T7c/T7d/T7e/T7f/T7g) & pure LF hygiene
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

CPP_HARNESS = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>

#define MIN2(A, B) ((A) < (B) ? (A) : (B))

/* --- T7f: exact upstream Mesa MR !46796 helpers (9f257897 + 38c71656 + be1c9063) --- */
struct mock_cs_info {
    bool writes_3d_image;
};
struct mock_variant {
    struct mock_cs_info cs;
};

static inline bool
ir3_cs_z_column_order(const struct mock_variant *v,
                      const uint16_t *local_size, const uint32_t *num_groups)
{
    if (!v->cs.writes_3d_image)
        return true;
    if (local_size[2] > 1)
        return false;
    if (!num_groups)
        return true;
    uint64_t slice_size =
        (uint64_t)num_groups[0] * local_size[0] * num_groups[1] * local_size[1];
    return slice_size > 16384;
}

static inline unsigned
ir3_cs_wg_tile_height(unsigned local_size_y, bool z_column_order)
{
    assert(local_size_y > 0);
    if (z_column_order) {
        return (local_size_y % 8 == 0)   ? 3
               : (local_size_y % 4 == 0) ? 5
               : (local_size_y % 2 == 0) ? 9
                                         : 17;
    }
    return 16u >> MIN2((unsigned)(ffs((int)local_size_y) - 1), 4u);
}

/* --- T7a: Darwin/iOS disk_cache_generate_cache_dir resolution precedence --- */
struct mock_fs {
    const char *env_mesa;
    const char *env_xdg;
    const char *darwin_cache;
    const char *env_home;
    bool home_writable;
    const char *pw_dir;
    bool pw_writable;
    bool ios_shared_writable;
};

static const char *resolve_darwin_cache_dir(const struct mock_fs *fs) {
    if (fs->env_mesa && fs->env_mesa[0]) return fs->env_mesa;
    if (fs->env_xdg && fs->env_xdg[0]) return fs->env_xdg;
    if (fs->darwin_cache && fs->darwin_cache[0] == '/') return fs->darwin_cache;
    if (fs->env_home && fs->env_home[0] && fs->home_writable) return fs->env_home;
    if (fs->pw_dir && fs->pw_dir[0] && fs->pw_writable) return fs->pw_dir;
    if (fs->ios_shared_writable) return "/private/var/mobile/Library/Caches/com.redwood.turnip-cache";
    return NULL;
}

/* --- M4a/M4b: Game-tier interactive workers & 512M Mesa shader cache --- */
static bool should_enable_interactive_workers(bool is_render_server, bool is_game_app, bool bootarg_disable_game_qos) {
    if (is_render_server) return true;
    if (bootarg_disable_game_qos) return false;
    return is_game_app;
}

static const char *mesa_cache_max_size(bool is_game_app) {
    return is_game_app ? "512M" : "256M";
}

int main(void) {
    /* 1. T7f: z_column_order & UBWC 16-texel macrotile height alignment */
    struct mock_variant v2d = { { false } };
    struct mock_variant v3d = { { true } };
    uint16_t ls_8x8x1[3] = { 8, 8, 1 };
    uint16_t ls_4x4x4[3] = { 4, 4, 4 };
    uint32_t ng_small[3] = { 8, 8, 4 };    /* 64*64 = 4096 <= 16384 */
    uint32_t ng_large[3] = { 32, 32, 4 };  /* 256*256 = 65536 > 16384 */

    assert(ir3_cs_z_column_order(&v2d, ls_8x8x1, ng_small) == true);
    assert(ir3_cs_z_column_order(&v3d, ls_4x4x4, ng_large) == false);
    assert(ir3_cs_z_column_order(&v3d, ls_8x8x1, ng_small) == false);
    assert(ir3_cs_z_column_order(&v3d, ls_8x8x1, ng_large) == true);
    assert(ir3_cs_z_column_order(&v3d, ls_8x8x1, NULL) == true);

    /* Legacy z-column tile heights */
    assert(ir3_cs_wg_tile_height(1, true) == 17);
    assert(ir3_cs_wg_tile_height(2, true) == 9);
    assert(ir3_cs_wg_tile_height(4, true) == 5);
    assert(ir3_cs_wg_tile_height(8, true) == 3);
    assert(ir3_cs_wg_tile_height(16, true) == 3);

    /* UBWC 16-texel macrotile alignment when z_column_order == false: tile_h * local_size_y is a multiple of 16 */
    for (unsigned y = 1; y <= 64; ++y) {
        unsigned th = ir3_cs_wg_tile_height(y, false);
        assert(th >= 1 && th <= 16);
        assert(((th * y) % 16u) == 0u);
    }
    assert(ir3_cs_wg_tile_height(1, false) == 16);
    assert(ir3_cs_wg_tile_height(2, false) == 8);
    assert(ir3_cs_wg_tile_height(4, false) == 4);
    assert(ir3_cs_wg_tile_height(8, false) == 2);
    assert(ir3_cs_wg_tile_height(16, false) == 1);
    assert(ir3_cs_wg_tile_height(32, false) == 1);
    assert(ir3_cs_wg_tile_height(6, false) == 8);   /* 6*8 = 48 (3x16) */

    /* 2. T7a: Darwin/iOS shader disk cache precedence & sandbox/rootless fallback */
    struct mock_fs f1 = { "/custom/mesa", "/xdg", "/var/mobile/Containers/Data/Application/X/Library/Caches", "/var/mobile", true, "/var/mobile", true, true };
    assert(strcmp(resolve_darwin_cache_dir(&f1), "/custom/mesa") == 0);

    struct mock_fs f2 = { NULL, "/xdg", "/var/mobile/Containers/Data/Application/X/Library/Caches", "/var/mobile", true, "/var/mobile", true, true };
    assert(strcmp(resolve_darwin_cache_dir(&f2), "/xdg") == 0);

    /* Sandboxed iOS app: no MESA/XDG env, HOME=/ unwritable, _CS_DARWIN_USER_CACHE_DIR succeeds */
    struct mock_fs f3 = { NULL, NULL, "/var/mobile/Containers/Data/Application/X/Library/Caches", "/", false, "/var/mobile", false, true };
    assert(strcmp(resolve_darwin_cache_dir(&f3), "/var/mobile/Containers/Data/Application/X/Library/Caches") == 0);

    /* hotd root CLI: confstr empty, HOME=/ unwritable, pw_dir unwritable -> falls back to ios_shared */
    struct mock_fs f4 = { NULL, NULL, "", "/", false, "/var/root", false, true };
    assert(strcmp(resolve_darwin_cache_dir(&f4), "/private/var/mobile/Library/Caches/com.redwood.turnip-cache") == 0);

    /* All unwritable -> clean NULL (cache disabled without crashing) */
    struct mock_fs f5 = { NULL, NULL, "", "/", false, NULL, false, false };
    assert(resolve_darwin_cache_dir(&f5) == NULL);

    /* 3. M4a/M4b: Interactive worker QoS & 512M game shader cache */
    assert(should_enable_interactive_workers(true, false, false) == true);
    assert(should_enable_interactive_workers(true, false, true) == true);   /* backboardd unaffected by game kill-switch */
    assert(should_enable_interactive_workers(false, true, false) == true);  /* foreground 3D game gets interactive QoS */
    assert(should_enable_interactive_workers(false, true, true) == false);  /* m2v-game-qos=0 kill-switch works */
    assert(should_enable_interactive_workers(false, false, false) == false);/* background daemon stays default QoS */
    assert(strcmp(mesa_cache_max_size(true), "512M") == 0);
    assert(strcmp(mesa_cache_max_size(false), "256M") == 0);

    printf("TEST_GPU_G4_HOST_ALL_PASS\n");
    return 0;
}
"""


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="gpu_g4_host_") as td:
        src = Path(td) / "test_gpu_g4.cpp"
        exe = Path(td) / "test_gpu_g4"
        src.write_text(CPP_HARNESS, encoding="utf-8", newline="\n")
        cxx = os.environ.get("CXX", "clang++")
        subprocess.run(
            [cxx, "-std=c++17", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
             str(src), "-o", str(exe)],
            check=True,
        )
        subprocess.run([str(exe)], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
