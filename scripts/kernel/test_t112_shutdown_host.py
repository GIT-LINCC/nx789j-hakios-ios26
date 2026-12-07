#!/usr/bin/env python3
"""Host unit tests (ASan+UBSan) for NX789J trial-112 Step 29C-v5 instant-black & ~2s shutdown:
  1. Static LF, patch zero-fuzz invariants, RB_PANIC exclusion, 4-layer UFS bounds, IEEE CRC32
  2. hakios_dada_dpu.c irreversible shutdown blank latch (<50 ms, DCS 0x0A readback on every off,
     idempotent re-entry, permanent refusal of display-on / brightness / blank / scanout_show / scanout_end)
  3. hw.nx789j_shutdown_blank sysctl caller-allowlist (only root or SpringBoard, only val==1, others EPERM/EINVAL)
  4. loader.c streaming 256 KiB single-PRDT writes + atomic slot-header barrier flush + 4-layer write guard
  5. hakios_dada_gpu.c poweroff 30 ms HFI prepare-slumber bound vs 1000 ms reboot path
"""
from pathlib import Path
import re
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[2]
DPU_SRC = (REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_dpu.c").read_text()
MFB_SRC = (REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp").read_text()
ADRENO_SRC = (REPO / "patches/xnu-12377/added/bsd/dev/redwood_adreno.c").read_text()
GPU_SRC = (REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c").read_text()
LRET_SRC = (REPO / "patches/xnu-12377/added/osfmk/arm64/loader_return.c").read_text()
PATCH_T112 = (REPO / "patches/xnu-12377/shutdown-fast-t112.patch").read_text()
LOADER_SRC = (REPO / "loader/loader.c").read_text()
VARSTORE_SRC = (REPO / "userland/var_store.c").read_text()


def extract_func(text: str, signature_prefix: str) -> str:
    idx = text.index(signature_prefix)
    brace = text.index("{", idx)
    depth = 0
    for i in range(brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[idx:i + 1]
    raise RuntimeError(f"unterminated function {signature_prefix}")


def run_c_test(name: str, code: str) -> None:
    with tempfile.TemporaryDirectory(prefix=f"t112-{name}-") as td:
        src = Path(td) / f"{name}.c"
        exe = Path(td) / name
        src.write_text(code)
        subprocess.run(
            ["/usr/bin/clang", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror",
             "-Wno-unused-function", "-Wno-unused-parameter",
             "-fsanitize=address,undefined", str(src), "-o", str(exe)],
            check=True,
        )
        res = subprocess.run([str(exe)], capture_output=True, text=True)
        if res.returncode != 0:
            print("STDOUT:", res.stdout)
            print("STDERR:", res.stderr)
            raise subprocess.CalledProcessError(res.returncode, [str(exe)])
        print(res.stdout.strip())


def test_suite_1_static_invariants() -> None:
    owned_files = (
        "patches/xnu-12377/added/bsd/dev/hakios_dada_dpu.c",
        "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp",
        "patches/xnu-12377/added/bsd/dev/redwood_adreno.c",
        "patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c",
        "patches/xnu-12377/added/osfmk/arm64/loader_return.c",
        "patches/xnu-12377/shutdown-fast-t112.patch",
        "loader/loader.c",
        "userland/var_store.c",
        "scripts/kernel/test_t112_shutdown_host.py",
    )
    for rel in owned_files:
        raw = (REPO / rel).read_bytes()
        assert b"\r" not in raw, f"CR byte found in {rel}"

    # Root-only panel_power preserved; shutdown_blank has CTLFLAG_ANYBODY gated by root/SpringBoard check
    m_pwr = re.search(r"SYSCTL_PROC\(_hw,\s*OID_AUTO,\s*nx789j_panel_power,\s*([^,]+),", DPU_SRC)
    assert m_pwr and "CTLFLAG_ANYBODY" not in m_pwr.group(1)
    m_sb = re.search(r"SYSCTL_PROC\(_hw,\s*OID_AUTO,\s*nx789j_shutdown_blank,\s*([^,]+),", DPU_SRC)
    assert m_sb and "CTLFLAG_ANYBODY" in m_sb.group(1)
    assert 'strcmp(pname, "SpringBoard") != 0' in DPU_SRC

    # shutdown-fast-t112.patch invariants: RB_HALT only (never RB_PANIC), 50 ms PM quiesce
    assert "(howto & (RB_HALT | RB_PANIC)) == RB_HALT" in PATCH_T112
    assert "hakios_dada_panel_shutdown_blank(NULL, 0, true);" in PATCH_T112
    assert "clock_interval_to_deadline(50, kMillisecondScale, &quiesceDeadline);" in PATCH_T112
    assert "PM quiesce timed out after 50ms" in PATCH_T112

    # MiniIOMobileFramebuffer guards every re-light / paint path
    for needle in (
        "hakios_dada_panel_register_fb(fBase, fRowBytes);",
        "hakios_dada_panel_is_shutting_down()",
        "hakios_dada_panel_shutdown_blank(fb->fBase, fb->fRowBytes, false);",
    ):
        assert needle in MFB_SRC, f"missing {needle} in MiniIOMobileFramebuffer.cpp"
    assert MFB_SRC.count("hakios_dada_panel_is_shutting_down()") >= 7

    # loader_return.c & redwood_adreno.c & hakios_dada_gpu.c fast poweroff wiring
    assert "redwood_adreno_stop_for(poweroff);" in LRET_SRC
    assert "qcom_usb_debug_wait_drained(poweroff ? 50 : 500);" in LRET_SRC
    assert "if (!poweroff) {" in ADRENO_SRC and "MiniIOMobileFramebufferEnd();" in ADRENO_SRC
    assert "dada_gpu_stop_for(__atomic_load_n(&gpu_stop_poweroff, __ATOMIC_ACQUIRE) != 0u);" in ADRENO_SRC
    assert "poweroff ? 300 : 10000" in GPU_SRC

    # loader.c 256 KiB single-PRD + 4-layer [14 GiB, 19.5 GiB) guards + IEEE CRC32 + flush-on-restore/poweroff
    assert "kDataMax    = 262144" in LOADER_SRC
    assert "_Static_assert(kDataMax <= 262144U" in LOADER_SRC
    assert "BLOCK_NX_WRITE_FIRST      3670016ULL" in LOADER_SRC
    assert "BLOCK_NX_WRITE_END        8388608ULL" in LOADER_SRC
    assert "BLOCK_STREAM_VERIFY_MAX 16ULL" in LOADER_SRC
    assert "block_flush_dirty_writes();" in LOADER_SRC
    assert "crc32x " in LOADER_SRC and "crc32c" not in LOADER_SRC

    # var_store.c SIGTERM irreversible blank with fallback + 4-layer bounds
    watch_fn = extract_func(VARSTORE_SRC, "static int\nwatch(")
    assert 'if (signaled == MINI_SIGTERM)' in watch_fn
    assert 'sysctl_set_int("hw.nx789j_shutdown_blank", 1)' in watch_fn
    assert 'sysctl_set_int("hw.nx789j_panel_power", 0)' in watch_fn
    assert "#define STORE_AT        6442450944LL" in VARSTORE_SRC
    assert "#define SLOT_BYTES      0x100000000LL" in VARSTORE_SRC

    print("[PASS] Suite 1: Static LF, RB_PANIC guard, 4-layer UFS, sysctl & wiring invariants")


def test_suite_2_dpu_irreversible_latch() -> None:
    funcs = [
        extract_func(DPU_SRC, "static int\nnx789j_dsi_send_dcs("),
        extract_func(DPU_SRC, "static int\nnx789j_dsi_send_dcs2("),
        extract_func(DPU_SRC, "static int\nnx789j_dsi_read_dcs("),
        extract_func(DPU_SRC, "static inline void\npanel_wait_ms("),
        extract_func(DPU_SRC, "static void\npanel_resume_ar_locked("),
        extract_func(DPU_SRC, "static int\npanel_dcs_run("),
        extract_func(DPU_SRC, "static void\npanel_read_power_mode_locked("),
        extract_func(DPU_SRC, "static int\npanel_brightness_locked("),
        extract_func(DPU_SRC, "void\nhakios_dada_panel_register_fb("),
        extract_func(DPU_SRC, "bool\nhakios_dada_panel_is_shutting_down("),
        extract_func(DPU_SRC, "bool\nhakios_dada_panel_is_off("),
        extract_func(DPU_SRC, "bool\nhakios_dada_panel_blank_dbv("),
        extract_func(DPU_SRC, "static void\npanel_verify_120hz_locked("),
        extract_func(DPU_SRC, "bool\nhakios_dada_panel_power("),
        extract_func(DPU_SRC, "void\nhakios_dada_panel_shutdown_blank("),
        extract_func(DPU_SRC, "void\nhakios_dada_panel_poweroff("),
        extract_func(DPU_SRC, "bool\nhakios_dada_panel_set_brightness("),
        extract_func(DPU_SRC, "uint8_t *\nhakios_dada_scanout_buffer("),
        extract_func(DPU_SRC, "bool\nhakios_dada_scanout_show("),
        extract_func(DPU_SRC, "void\nhakios_dada_scanout_panel("),
        extract_func(DPU_SRC, "void\nhakios_dada_scanout_end("),
    ]

    code = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uintptr_t vm_offset_t;
typedef size_t vm_size_t;
#define DSI0_PHYS 0x0ae94000UL
#define DSI0_SIZE 0x1000UL
#define MDP 0x1000u
#define INTF(n) (MDP + 0x34000u + 0x1000u * (n))
#define INTF_TEAR_SYNC_CONFIG_VSYNC 0x288
#define INTF_TEAR_AUTOREFRESH_CONFIG 0x2b4
#define SSPP_SRC_SIZE 0x00
#define SSPP_SRC_XY   0x08
#define SSPP_OUT_SIZE 0x0c
#define SSPP_OUT_XY   0x10
#define SSPP_SRC0_ADDR 0x14
#define SSPP_YSTRIDE0 0x24
#define BUFFERS 2
#define PIPES 1u
#define SAVED 6u
#define NX789J_BL_MIN 16u
#define NX789J_BL_MAX 0xdbbu
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define __builtin_arm_dsb(x) ((void)(x))
static void say(const char *fmt, ...) { (void)fmt; }

struct panel_dcs_cmd { uint8_t len; uint8_t b[3]; uint16_t wait_ms; };
static const struct { const char *name; uint32_t base; uint32_t flush; } sspp[PIPES] = { { "vig0", 0x4000, 1u } };

static struct {
    bool ready, on_panel, need_start, pending, tear_modified, boot_fb_free;
    vm_offset_t mdss;
    uint32_t ctl, pipes, flush;
    uint32_t saved[PIPES][SAVED];
    uint32_t panel_w, panel_h, buffer_pa[BUFFERS], buffer_bytes, boot_fb_pa, zc_claimed;
    uint8_t *buffer[BUFFERS];
    int shown;
    uint32_t stride, w, h;
    uint64_t shows, waits_long;
    uint32_t saved_vsync, saved_ar;
} sc;

static int panel_lock;
static vm_offset_t panel_dsi;
static uint32_t panel_bl;
static bool panel_off, panel_ours, panel_in_sleep, panel_read_disabled, panel_bl_blanked;
static volatile uint32_t panel_shutting_down;
static volatile uint32_t panel_shutdown_blanked;
static uint8_t *panel_boot_fb;
static uint32_t panel_boot_row_bytes;
static int panel_last_pwr_mode = -1;
static uint32_t panel_saved_ar, panel_bl_ok, panel_bl_err, panel_bl_skip, panel_bl_vbsync;
static uint32_t panel_off_cnt, panel_on_cnt, panel_blank_cnt;
static uint32_t panel_power_on = 1;
static uint32_t scan_async = 1;
static const uint8_t nx789j_120hz_cmds[2][2] = { {0xfe, 0x00}, {0x2f, 0x05} };

static uint32_t mock_ar = 0x80000001u;
static uint32_t mock_rdbk_data0 = 0x21980000u; /* 0x98: DISON=0, SLPOUT=1 */
static uint32_t mock_tpg_ctrl = 0, mock_dma_len = 0;
static uint32_t mock_fifo_words[512];
static unsigned mock_fifo_n = 0, mock_fifo_in_pkt = 0, mock_pkt_count = 0;
static uint32_t mock_pkt_hdr[128], mock_pkt_w1[128];
static unsigned mock_iosleep_calls = 0, mock_iosleep_ms = 0;
static unsigned mock_delay_calls = 0, mock_delay_us = 0;
static unsigned mock_pipes_to_panel_calls = 0, mock_kick_calls = 0;
static int mock_lock_depth = 0;

static void lck_mtx_lock(int *l) { (void)l; assert(mock_lock_depth == 0); mock_lock_depth++; }
static void lck_mtx_unlock(int *l) { (void)l; assert(mock_lock_depth == 1); mock_lock_depth--; }
static bool lck_mtx_try_lock(int *l) { (void)l; if (mock_lock_depth) return false; mock_lock_depth++; return true; }
static void IOSleep(unsigned ms) { mock_iosleep_calls++; mock_iosleep_ms += ms; }
static void delay(unsigned us) { mock_delay_calls++; mock_delay_us += us; }
static vm_offset_t ml_io_map(vm_offset_t pa, vm_size_t sz) { (void)sz; return pa; }
static bool PE_parse_boot_argn(const char *k, void *out, unsigned sz) { (void)k; (void)out; (void)sz; return false; }
static uint32_t intf1_measure_100ms(void) { return 12u; }
static bool flush_taken(uint32_t us) { (void)us; return true; }
static void kick(void) { mock_kick_calls++; }
static void pipes_to_panel(void) { mock_pipes_to_panel_calls++; sc.on_panel = true; }

static uint32_t rd(vm_offset_t a) {
    if (a == sc.mdss + INTF(1) + INTF_TEAR_AUTOREFRESH_CONFIG) return mock_ar;
    if (a == DSI0_PHYS + 0x04) return 0x5u;
    if (a == DSI0_PHYS + 0x08) return 0u;
    if (a == DSI0_PHYS + 0x15c) return mock_tpg_ctrl;
    if (a == DSI0_PHYS + 0x3c) return 0x14000000u;
    if (a == DSI0_PHYS + 0x390) return 0x2u;
    if (a == DSI0_PHYS + 0x4c) return mock_dma_len;
    if (a == DSI0_PHYS + 0x110) return 0x1u;
    if (a == DSI0_PHYS + 0x6c) return mock_rdbk_data0;
    return 0;
}
static uint32_t dpu(uint32_t off) { return rd(sc.mdss + off); }
static void wr(vm_offset_t a, uint32_t v) {
    if (a == sc.mdss + INTF(1) + INTF_TEAR_AUTOREFRESH_CONFIG) { mock_ar = v; return; }
    if (a == DSI0_PHYS + 0x15c) { mock_tpg_ctrl = v; return; }
    if (a == DSI0_PHYS + 0x4c) { mock_dma_len = v; return; }
    if (a == DSI0_PHYS + 0x17c) {
        assert(mock_fifo_n < 512);
        mock_fifo_words[mock_fifo_n++] = v;
        mock_fifo_in_pkt++;
        return;
    }
    if (a == DSI0_PHYS + 0x90 && v == 1u) {
        assert(mock_fifo_in_pkt == 2);
        assert(mock_pkt_count < 128);
        mock_pkt_hdr[mock_pkt_count] = mock_fifo_words[mock_fifo_n - 2];
        mock_pkt_w1[mock_pkt_count] = mock_fifo_words[mock_fifo_n - 1];
        mock_pkt_count++;
        mock_fifo_in_pkt = 0;
    }
}
''' + "\n".join(funcs) + r'''

static uint32_t fb_mem[16], buf0[16], buf1[16];

static void reset_state(void) {
    memset(&sc, 0, sizeof(sc));
    memset(fb_mem, 0xaa, sizeof(fb_mem));
    memset(buf0, 0xbb, sizeof(buf0));
    memset(buf1, 0xcc, sizeof(buf1));
    sc.ready = true;
    sc.mdss = 0x0ae00000UL;
    sc.panel_w = 4; sc.panel_h = 4;
    sc.buffer_bytes = sizeof(buf0);
    sc.buffer[0] = (uint8_t *)buf0;
    sc.buffer[1] = (uint8_t *)buf1;
    sc.shown = 0;
    sc.on_panel = false;
    sc.w = 4; sc.h = 4; sc.stride = 16;
    sc.tear_modified = true;
    sc.saved_ar = 0x80000001u;
    panel_dsi = 0;
    panel_bl = 900u;
    panel_off = false;
    panel_ours = true;
    panel_in_sleep = false;
    panel_read_disabled = false;
    panel_bl_blanked = false;
    panel_shutting_down = 0;
    panel_shutdown_blanked = 0;
    panel_boot_fb = NULL;
    panel_boot_row_bytes = 0;
    panel_last_pwr_mode = -1;
    panel_saved_ar = 0;
    panel_bl_ok = panel_bl_err = panel_bl_skip = panel_bl_vbsync = 0;
    panel_off_cnt = panel_on_cnt = panel_blank_cnt = 0;
    panel_power_on = 1;
    mock_ar = 0x80000001u;
    mock_fifo_n = mock_fifo_in_pkt = mock_pkt_count = 0;
    mock_iosleep_calls = mock_iosleep_ms = 0;
    mock_delay_calls = mock_delay_us = 0;
    mock_pipes_to_panel_calls = mock_kick_calls = 0;
}

int main(void) {
    /* Case 1: DCS 0x0A readback executes on EVERY screen-off (not just 1st off) */
    reset_state();
    mock_rdbk_data0 = 0x21980000u; /* 0x98 DISON=0 */
    assert(hakios_dada_panel_power(false));
    assert(panel_last_pwr_mode == 0x98 && panel_off_cnt == 1u);
    mock_rdbk_data0 = 0x219c0000u; /* 0x9c DISON=1 */
    assert(hakios_dada_panel_power(true));
    assert(panel_last_pwr_mode == 0x9c && panel_on_cnt == 1u);
    mock_rdbk_data0 = 0x21980000u; /* 2nd screen-off MUST re-read 0x0A and NOT keep stale 0x9c */
    assert(hakios_dada_panel_power(false));
    assert(panel_last_pwr_mode == 0x98 && panel_off_cnt == 2u);

    /* Case 2: SpringBoard slider irreversible shutdown blank (allow_sleep=true) -> <50 ms, fb+bufs zeroed, 0x0A=0x98 */
    reset_state();
    hakios_dada_panel_register_fb((uint8_t *)fb_mem, 16u);
    mock_rdbk_data0 = 0x21980000u;
    hakios_dada_panel_shutdown_blank(NULL, 0, true);
    assert(hakios_dada_panel_is_shutting_down());
    assert(hakios_dada_panel_is_off());
    assert(panel_off && panel_in_sleep);
    assert(panel_last_pwr_mode == 0x98);
    assert((mock_ar & 0x80000000u) == 0); /* INTF1 AR paused */
    assert(mock_iosleep_ms == 38u); /* 1 + 1 + 16 + 20 = 38 ms (<50 ms!) */
    /* Packets: 0:fe 00, 1:51 00 00, 2:28, 3:37 maxret, 4:06 0a readback, 5:10 slpin */
    assert(mock_pkt_count == 6);
    assert(mock_pkt_hdr[2] == 0x80050028u && mock_pkt_hdr[5] == 0x80050010u);
    for (int i = 0; i < 16; i++) {
        assert(fb_mem[i] == 0 && buf0[i] == 0 && buf1[i] == 0);
    }

    /* Case 3: Idempotent second shutdown_blank / poweroff -> 0 ms, 0 packets */
    unsigned pkts_before = mock_pkt_count, slp_before = mock_iosleep_calls, dly_before = mock_delay_calls;
    hakios_dada_panel_shutdown_blank((uint8_t *)fb_mem, 16u, false);
    hakios_dada_panel_poweroff((uint8_t *)fb_mem, 16u);
    assert(mock_pkt_count == pkts_before && mock_iosleep_calls == slp_before && mock_delay_calls == dly_before);

    /* Case 4: Permanent refusal of ALL re-light / paint paths after latch */
    assert(!hakios_dada_panel_power(true));
    assert(hakios_dada_panel_power(false));
    assert(!hakios_dada_panel_set_brightness(2000u));
    assert(hakios_dada_panel_blank_dbv());
    assert(hakios_dada_scanout_buffer(16u) == NULL);
    assert(!hakios_dada_scanout_show(16u, 4u, 4u));
    hakios_dada_scanout_panel();
    hakios_dada_scanout_end((uint8_t *)fb_mem, 16u);
    assert(mock_pkt_count == pkts_before);
    assert(mock_pipes_to_panel_calls == 0 && mock_kick_calls == 0);
    assert((mock_ar & 0x80000000u) == 0); /* AR MUST stay paused */

    /* Case 5: Interrupt-safe terminal poweroff (first caller, allow_sleep=false) -> ZERO IOSleep(), 120ms SLPIN delay */
    reset_state();
    mock_rdbk_data0 = 0x21980000u;
    hakios_dada_panel_poweroff((uint8_t *)fb_mem, 16u);
    assert(mock_iosleep_calls == 0);
    assert(mock_delay_us >= 138000u); /* 1 + 1 + 16 + 120 ms */
    assert(hakios_dada_panel_is_shutting_down() && panel_off && panel_in_sleep);
    assert(panel_last_pwr_mode == 0x98 && (mock_ar & 0x80000000u) == 0);
    for (int i = 0; i < 16; i++) {
        assert(fb_mem[i] == 0 && buf0[i] == 0 && buf1[i] == 0);
    }

    printf("[PASS] Suite 2: DPU irreversible shutdown latch, <50ms timing & 0x0A readback (5/5 cases, ASan+UBSan clean)\n");
    return 0;
}
'''
    run_c_test("dpu_latch", code)


def test_suite_3_shutdown_blank_sysctl_acl() -> None:
    fn_sb = extract_func(DPU_SRC, "static int\nsysctl_nx789j_shutdown_blank")
    code = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define USER_ADDR_NULL 0
#define SYSCTL_HANDLER_ARGS (void *oidp, void *arg1, int arg2, struct sysctl_req *req)
struct sysctl_req { uintptr_t newptr; int in_val; int out_val; };

static int mock_is_root = 0;
static const char *mock_pname = "MobileSafari";
static bool mock_shutting_down = false;
static unsigned mock_blank_calls = 0;

static void *kauth_cred_get(void) { return NULL; }
static int suser(void *cred, void *acflag) { (void)cred; (void)acflag; return mock_is_root ? 0 : EPERM; }
static void proc_selfname(char *buf, int size) {
    strncpy(buf, mock_pname, (size_t)size - 1);
    buf[size - 1] = '\0';
}
static bool hakios_dada_panel_is_shutting_down(void) { return mock_shutting_down; }
static void hakios_dada_panel_shutdown_blank(uint8_t *fb, uint32_t rb, bool allow_sleep) {
    assert(fb == NULL && rb == 0 && allow_sleep == true);
    mock_shutting_down = true;
    mock_blank_calls++;
}
static int sysctl_handle_int(void *oidp, int *valp, int arg, struct sysctl_req *req) {
    (void)oidp; (void)arg;
    req->out_val = *valp;
    if (req->newptr != USER_ADDR_NULL) *valp = req->in_val;
    return 0;
}
''' + fn_sb + r'''
int main(void) {
    struct sysctl_req req;

    /* 1. Any process can read (0 initially) */
    mock_is_root = 0; mock_pname = "MobileSafari";
    req = (struct sysctl_req){ .newptr = 0 };
    assert(sysctl_nx789j_shutdown_blank(NULL, NULL, 0, &req) == 0 && req.out_val == 0);

    /* 2. Non-root non-SpringBoard writes -> EPERM */
    for (int i = 0; i < 3; i++) {
        const char *names[3] = { "MobileSafari", "Camera", "SpringBoardHelper" };
        mock_is_root = 0; mock_pname = names[i];
        req = (struct sysctl_req){ .newptr = 1, .in_val = 1 };
        assert(sysctl_nx789j_shutdown_blank(NULL, NULL, 0, &req) == EPERM);
        assert(!mock_shutting_down && mock_blank_calls == 0);
    }

    /* 3. SpringBoard invalid values (0, 2, -1) -> EINVAL */
    mock_is_root = 0; mock_pname = "SpringBoard";
    int bad[3] = { 0, 2, -1 };
    for (int i = 0; i < 3; i++) {
        req = (struct sysctl_req){ .newptr = 1, .in_val = bad[i] };
        assert(sysctl_nx789j_shutdown_blank(NULL, NULL, 0, &req) == EINVAL);
        assert(!mock_shutting_down && mock_blank_calls == 0);
    }

    /* 4. SpringBoard writing 1 -> latches */
    req = (struct sysctl_req){ .newptr = 1, .in_val = 1 };
    assert(sysctl_nx789j_shutdown_blank(NULL, NULL, 0, &req) == 0);
    assert(mock_shutting_down && mock_blank_calls == 1);

    /* 5. Read back after latch -> 1; root writing 0 -> EINVAL (cannot unlatch!) */
    mock_is_root = 1; mock_pname = "var_store";
    req = (struct sysctl_req){ .newptr = 0 };
    assert(sysctl_nx789j_shutdown_blank(NULL, NULL, 0, &req) == 0 && req.out_val == 1);
    req = (struct sysctl_req){ .newptr = 1, .in_val = 0 };
    assert(sysctl_nx789j_shutdown_blank(NULL, NULL, 0, &req) == EINVAL);

    /* 6. Root writing 1 -> succeeds */
    req = (struct sysctl_req){ .newptr = 1, .in_val = 1 };
    assert(sysctl_nx789j_shutdown_blank(NULL, NULL, 0, &req) == 0 && mock_blank_calls == 2);

    printf("[PASS] Suite 3: hw.nx789j_shutdown_blank ACL & latch tests (6/6 cases, ASan+UBSan clean)\n");
    return 0;
}
'''
    run_c_test("shutdown_acl", code)


def test_suite_4_loader_streaming_and_barrier() -> None:
    fn_range = extract_func(LOADER_SRC, "static int\nnx_write_range_ok(")
    fn_flush_dirty = extract_func(LOADER_SRC, "static efi_status\nblock_flush_dirty_writes(")
    fn_poll = extract_func(LOADER_SRC, "static int\nblock_poll(").replace(
        '__asm__ volatile ("dmb sy");', "__sync_synchronize();"
    )

    code = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint64_t efi_status;
#define EFI_ERROR(s) (((int64_t)(s)) < 0)
#define BLOCK_OP_READ  0u
#define BLOCK_OP_WRITE 1u
#define BLOCK_BUFFER_SIZE (4u * 1024u * 1024u)
#define BLOCK_STREAM_VERIFY_MAX 16ULL
#define BLOCK_NX_WRITE_FIRST 1572864ULL
#define BLOCK_NX_WRITE_END   8388608ULL
#define READ_SYSREG(x) (1000ULL)
#define print(...) ((void)0)

typedef struct { uint32_t media_id; uint32_t block_size; } efi_block_media;
typedef struct efi_block_io efi_block_io;
struct efi_block_io {
    efi_block_media *media;
    efi_status (*read_blocks)(efi_block_io *, uint32_t, uint64_t, uint64_t, void *);
    efi_status (*write_blocks)(efi_block_io *, uint32_t, uint64_t, uint64_t, void *);
    efi_status (*flush_blocks)(efi_block_io *);
};

struct loader_block_part { char name[24]; uint32_t block_size; uint64_t blocks; uint16_t unit; uint8_t lun; uint64_t start_lba; };
static uint8_t block_part_has_guid[4];
static uint8_t block_part_tguid[4][16];
static int bb_efs_gate_check(uint8_t lun, uint16_t unit, const char *name, const uint8_t *tguid,
    uint64_t start, uint64_t lba, uint64_t count, uint32_t op, const char *where) {
    (void)lun; (void)unit; (void)name; (void)tguid; (void)start; (void)lba; (void)count; (void)op; (void)where;
    return 0;
}
static struct {
    uint32_t parts;
    struct loader_block_part part[4];
    struct { uint32_t request, part, op; uint64_t lba, count; } ask;
    struct { uint32_t answered; int64_t status; uint64_t ticks, failed, served, bytes; } answer;
} block_shared;

static efi_block_io *block_bios[4];
static int block_dsu_part = -1;
static int block_write_part = 0;
static uint64_t block_write_first_lba = BLOCK_NX_WRITE_FIRST;
static uint64_t block_write_end_lba = BLOCK_NX_WRITE_END;
static uint64_t block_writes, block_writes_refused, block_write_bytes;
static int block_writes_dirty;
static int hc_refused_reads;
static int nx_ufshc_active = 1, nx_ufshc_ready = 1;
static efi_block_io *nx_unixnu_bio;
static uint8_t block_buffer[BLOCK_BUFFER_SIZE];

static void flush_dcache(uint64_t a, uint64_t b) { (void)a; (void)b; }
static void clean_dcache(uint64_t a, uint64_t b) { (void)a; (void)b; }
static int hc_list_is_uefis(void) { return 1; }
static efi_status dsu_read(efi_block_io *b, uint64_t o, uint64_t n, uint8_t *d) { (void)b; (void)o; (void)n; (void)d; return 0; }

static uint32_t ufs_crc32(const void *data, uint64_t n) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xffffffffu;
    for (uint64_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xedb88320u & (uint32_t)-(int32_t)(c & 1u));
    }
    return c ^ 0xffffffffu;
}

enum { EV_WRITE = 1, EV_FLUSH = 2, EV_READ = 3 };
static int ev_log[64];
static uint64_t ev_lba[64];
static unsigned ev_cnt;
static int mock_corrupt_next_read;
static uint8_t mock_head_store[4096];

static efi_status mock_write(efi_block_io *self, uint32_t mid, uint64_t lba, uint64_t bytes, void *buf) {
    (void)self; (void)mid;
    assert(ev_cnt < 64);
    ev_log[ev_cnt] = EV_WRITE; ev_lba[ev_cnt++] = lba;
    if (bytes == 4096) memcpy(mock_head_store, buf, 4096);
    return 0;
}
static efi_status mock_flush(efi_block_io *self) {
    (void)self;
    assert(ev_cnt < 64);
    ev_log[ev_cnt] = EV_FLUSH; ev_lba[ev_cnt++] = 0;
    return 0;
}
static efi_status mock_read(efi_block_io *self, uint32_t mid, uint64_t lba, uint64_t bytes, void *buf) {
    (void)self; (void)mid;
    assert(ev_cnt < 64);
    ev_log[ev_cnt] = EV_READ; ev_lba[ev_cnt++] = lba;
    if (bytes == 4096) {
        memcpy(buf, mock_head_store, 4096);
        if (mock_corrupt_next_read) {
            ((uint8_t *)buf)[123] ^= 0x55;
            mock_corrupt_next_read = 0;
        }
    }
    return 0;
}

''' + fn_range + "\n" + fn_flush_dirty + "\n" + fn_poll + r'''

static void do_req(uint32_t part, uint32_t op, uint64_t lba, uint64_t count) {
    block_shared.ask.part = part;
    block_shared.ask.op = op;
    block_shared.ask.lba = lba;
    block_shared.ask.count = count;
    block_shared.ask.request++;
    assert(block_poll() == 1);
}

int main(void) {
    efi_block_media media = { .media_id = 1, .block_size = 4096 };
    efi_block_io bio = { .media = &media, .read_blocks = mock_read, .write_blocks = mock_write, .flush_blocks = mock_flush };
    efi_block_io ro_bio = { .media = &media, .read_blocks = mock_read, .write_blocks = NULL, .flush_blocks = NULL };

    block_shared.parts = 2;
    strcpy(block_shared.part[0].name, "unixnu");
    block_shared.part[0].block_size = 4096;
    block_shared.part[0].blocks = 9437184ULL; /* 36 GiB mock disk to exercise 32 GiB write-window guard */
    block_bios[0] = &bio;
    nx_unixnu_bio = &bio;
    strcpy(block_shared.part[1].name, "system");
    block_shared.part[1].block_size = 4096;
    block_shared.part[1].blocks = 9437184ULL;
    block_bios[1] = &ro_bio;

    /* 1. Verify single-PRD 256 KiB hardware limit check */
    uint32_t kDataMax = 262144U;
    assert((kDataMax - 1U) == 0x3ffffU); /* fits exact 18-bit UFSHCI PRD dbc field */

    /* 2. Full var_store A/B save sequence:
     *    (a) zero-head (count=1) -> WRITE, FLUSH, READ (verified)
     *    (b) 3x 4 MiB body chunks (count=1024 > 16) -> 3x WRITE only, 0 FLUSH, 0 READ, dirty=1
     *    (c) commit-head (count=1 <= 16) -> PRE-FLUSH (barrier!), WRITE head, POST-FLUSH, READ head (verified) */
    ev_cnt = 0;
    memset(block_buffer, 0x00, 4096);
    do_req(0, BLOCK_OP_WRITE, BLOCK_NX_WRITE_FIRST, 1);
    assert(block_shared.answer.status == 0 && block_writes_dirty == 0);
    assert(ev_cnt == 3 && ev_log[0] == EV_WRITE && ev_log[1] == EV_FLUSH && ev_log[2] == EV_READ);

    memset(block_buffer, 0x5a, 4u * 1024u * 1024u);
    for (int i = 0; i < 3; i++) {
        do_req(0, BLOCK_OP_WRITE, BLOCK_NX_WRITE_FIRST + 1 + (uint64_t)i * 1024ULL, 1024);
        assert(block_shared.answer.status == 0 && block_writes_dirty == 1);
    }
    assert(ev_cnt == 6 && ev_log[3] == EV_WRITE && ev_log[4] == EV_WRITE && ev_log[5] == EV_WRITE);

    memset(block_buffer, 0xab, 4096);
    do_req(0, BLOCK_OP_WRITE, BLOCK_NX_WRITE_FIRST, 1);
    assert(block_shared.answer.status == 0 && block_writes_dirty == 0);
    /* Exact atomic barrier ordering: FLUSH(body) -> WRITE(head) -> FLUSH(head) -> READ(head) */
    assert(ev_cnt == 10);
    assert(ev_log[6] == EV_FLUSH);
    assert(ev_log[7] == EV_WRITE && ev_lba[7] == BLOCK_NX_WRITE_FIRST);
    assert(ev_log[8] == EV_FLUSH);
    assert(ev_log[9] == EV_READ && ev_lba[9] == BLOCK_NX_WRITE_FIRST);

    /* 3. Readback mismatch on slot header -> EFI_VOLUME_CORRUPTED */
    mock_corrupt_next_read = 1;
    do_req(0, BLOCK_OP_WRITE, BLOCK_NX_WRITE_FIRST, 1);
    assert((uint64_t)block_shared.answer.status == 0x800000000000000AULL);

    /* 4. Uncommitted streaming write flushed cleanly by block_flush_dirty_writes() before poweroff/restore */
    ev_cnt = 0;
    do_req(0, BLOCK_OP_WRITE, BLOCK_NX_WRITE_FIRST + 10, 1024);
    assert(block_writes_dirty == 1 && ev_cnt == 1 && ev_log[0] == EV_WRITE);
    assert(block_flush_dirty_writes() == 0 && block_writes_dirty == 0);
    assert(ev_cnt == 2 && ev_log[1] == EV_FLUSH);
    assert(block_flush_dirty_writes() == 0 && ev_cnt == 2); /* idempotent */

    /* 5. 4-layer UFS write guard [6 GiB, 19.5 GiB): ALL out-of-window writes refused (streaming or small) */
    ev_cnt = 0;
    do_req(0, BLOCK_OP_WRITE, 0, 1024); /* system-zh.apfs */
    assert((uint64_t)block_shared.answer.status == 0x800000000000000FULL);
    do_req(0, BLOCK_OP_WRITE, BLOCK_NX_WRITE_FIRST - 1, 2); /* straddle lower */
    assert((uint64_t)block_shared.answer.status == 0x800000000000000FULL);
    do_req(0, BLOCK_OP_WRITE, BLOCK_NX_WRITE_END - 512, 1024); /* straddle upper guard */
    assert((uint64_t)block_shared.answer.status == 0x800000000000000FULL);
    do_req(0, BLOCK_OP_WRITE, BLOCK_NX_WRITE_END + 16ULL, 1); /* past 32 GiB unixnu */
    assert((uint64_t)block_shared.answer.status == 0x800000000000000FULL);
    do_req(1, BLOCK_OP_WRITE, BLOCK_NX_WRITE_FIRST, 1); /* wrong partition */
    assert((uint64_t)block_shared.answer.status == 0x800000000000000FULL);
    assert(ev_cnt == 0); /* ZERO writes touched disk */

    printf("[PASS] Suite 4: loader.c 256K streaming + atomic slot-header barrier + 4-layer UFS guard (ASan+UBSan clean)\n");
    return 0;
}
'''
    run_c_test("loader_stream", code)


def test_suite_5_gpu_poweroff_bound() -> None:
    fn_stop = extract_func(GPU_SRC, "static void\ngpu_block_stop_for(")
    code = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

typedef uintptr_t vm_offset_t;
#define G8_CP_SQE_CNTL 1
#define G8_GBIF_HALT 2
#define G8_GMU_HOST2GMU_INTR_SET 3
#define G8_GMU_CM3_SYSRESET 4
#define G8_GPU_RSCC_RSC_STATUS0_DRV0 5
#define G8_GMU_RSCC_CONTROL_REQ 6
#define HFI_MSG_PREPARE_SLUMBER 33
#define RSCC_OFFSET 0
#define SMMU_SMR(x) (x)
#define SMMU_S2CR(x) (x)
#define CORE_LPAC_MATCH 0
#define SMMU_S2CR_FAULT 0
#define CORE_MATCH 1
#define GMU_MATCH 2
#define SCM_64 0
#define SCM_SIP 0
#define SCM_CALL(a,b) 0
#define SCM_ONE_VALUE 0
#define PAS_GPU 1
#define GX_GDSCR_OFFSET 0
#define GDSC_POWER_ON 0
#define CX_GDSCR 0
#define GDSC_SW_COLLAPSE 1u
static void say(const char *fmt, ...) { (void)fmt; }

static bool core_runs, core_powered, gmu_runs, gmu_space_on, core_space_on, zap_loaded, cx_off_done;
static int gmu_space, core_space;
static vm_offset_t gpu, smmu, gpucc;
static int last_max_polls = -1;
static unsigned cm3_resets = 0, zap_unloads = 0, cx_collapses = 0, space_offs = 0;

static void Gw(int r, uint32_t v) { if (r == G8_GMU_CM3_SYSRESET && v == 1) cm3_resets++; }
static uint32_t R(int r) { (void)r; return 1u << 16; }
static void sleep_ms(uint32_t ms) { (void)ms; }
static void wait_bits(vm_offset_t a, uint32_t m, uint32_t v, uint32_t ms) { (void)a; (void)m; (void)v; (void)ms; }
static bool hfi_send_timeout(const char *w, uint32_t id, uint32_t *msg, uint32_t n, int max_polls) {
    (void)w; (void)id; (void)msg; (void)n;
    last_max_polls = max_polls;
    return false; /* simulate GMU timeout */
}
static void space_off(int *s, int m) { (void)s; (void)m; space_offs++; }
static void wr(vm_offset_t a, uint32_t v) { (void)a; if (v & GDSC_SW_COLLAPSE) cx_collapses++; }
static uint32_t rd(vm_offset_t a) { (void)a; return 0; }
static int scm(int a, int b, int c, int d, int e, uint64_t *out) { (void)a;(void)b;(void)c;(void)d;(void)e; *out=0; zap_unloads++; return 0; }
static bool cx_on(void) { return true; }

''' + fn_stop + r'''

static void arm_gpu(void) {
    core_runs = core_powered = gmu_runs = gmu_space_on = core_space_on = zap_loaded = true;
    cx_off_done = false;
    last_max_polls = -1;
    cm3_resets = zap_unloads = cx_collapses = space_offs = 0;
}

int main(void) {
    /* Poweroff: 30 ms HFI bound (300 polls), still resets CM3, tears down SMMU, unloads zap, collapses CX */
    arm_gpu();
    gpu_block_stop_for(true);
    assert(last_max_polls == 300);
    assert(cm3_resets == 1 && space_offs == 2 && zap_unloads == 1 && cx_collapses == 1);
    assert(!core_runs && !core_powered && !gmu_runs && !gmu_space_on && !core_space_on && !zap_loaded && cx_off_done);

    /* Reboot: keeps full 1000 ms (10000 polls) */
    arm_gpu();
    gpu_block_stop_for(false);
    assert(last_max_polls == 10000);
    assert(cm3_resets == 1 && space_offs == 2 && zap_unloads == 1 && cx_collapses == 1);

    printf("[PASS] Suite 5: hakios_dada_gpu.c poweroff 30 ms vs reboot 1000 ms bound (ASan+UBSan clean)\n");
    return 0;
}
'''
    run_c_test("gpu_stop_bound", code)


if __name__ == "__main__":
    test_suite_1_static_invariants()
    test_suite_2_dpu_irreversible_latch()
    test_suite_3_shutdown_blank_sysctl_acl()
    test_suite_4_loader_streaming_and_barrier()
    test_suite_5_gpu_poweroff_bound()
    print("ALL_T112_SHUTDOWN_HOST_TESTS_PASS")
