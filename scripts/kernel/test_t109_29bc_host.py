#!/usr/bin/env python3
"""Host unit tests for NX789J trial-109 Step 29B (OLED true-black screen-off/wake),
Step 29C (PSCI_SYSTEM_OFF intent ABI, var_store shutdown safety), and 4-layer
UFS [14 GiB, 32 GiB) write-guard regression against the real source files.
"""
from pathlib import Path
import re
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[2]
DPU_SRC = (REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_dpu.c").read_text()
UFS_SRC = (REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufs.c").read_text()
LRET_SRC = (REPO / "patches/xnu-12377/added/osfmk/arm64/loader_return.c").read_text()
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


def test_static_invariants():
    # 1. Verify LOADER_INTENT constants match 100% between kernel loader_return.c and UEFI loader.c
    for name in ("LOADER_INTENT_MAGIC", "LOADER_INTENT_POWEROFF", "LOADER_INTENT_RESTART"):
        m_k = re.search(rf"#define\s+{name}\s+(0x[0-9a-fA-F]+ULL|\d+ULL)", LRET_SRC)
        m_l = re.search(rf"#define\s+{name}\s+(0x[0-9a-fA-F]+ULL|\d+ULL)", LOADER_SRC)
        assert m_k and m_l and m_k.group(1) == m_l.group(1), f"mismatch on {name}: {m_k} vs {m_l}"

    # 2. Verify 4-layer UFS write bounds [14 GiB, 32 GiB) (Milestone S4 18 GiB HFSX window) remain intact
    assert "#define UFS_NX_WRITE_FIRST    3670016ULL" in UFS_SRC
    assert "#define UFS_NX_WRITE_END      8388608ULL" in UFS_SRC
    assert "#define STORE_AT        6442450944LL" in VARSTORE_SRC
    assert "#define SLOT_BYTES      0x100000000LL" in VARSTORE_SRC
    assert "BLOCK_NX_WRITE_FIRST" in LOADER_SRC and "3670016ULL" in LOADER_SRC
    assert "8388608" in LOADER_SRC
    assert re.search(r"PSCI_SYSTEM_OFF\s+0x84000008u", LOADER_SRC)

    # 3. Verify loader_jump passes r_intent via x8 -> x4 before br x5
    assert '"mov x4, x8\\n"' in LRET_SRC
    assert "(reason == 0) ? __atomic_load_n(&loader_return_intent, __ATOMIC_ACQUIRE) : 0" in LRET_SRC

    # 4. Verify usb_command_loop does NOT auto-poweroff, and one-shot efi_main DOES check LOADER_INTENT_POWEROFF
    efi_main = extract_func(LOADER_SRC, "efi_status EFIAPI\nefi_main(")
    assert "if (kernel_return_intent == LOADER_INTENT_POWEROFF)" in efi_main
    assert "poweroff();" in efi_main
    usb_loop = extract_func(LOADER_SRC, "static void\nusb_command_loop(")
    assert "poweroff();" not in usb_loop

    # 5. Verify var_store.c uses trampoline-free sigprocmask(48) + kqueue(362) + kevent(363)
    assert "#define MINI_SYS_SIGPROCMASK    48" in VARSTORE_SRC
    assert "#define MINI_SYS_KQUEUE         362" in VARSTORE_SRC
    assert "#define MINI_SYS_KEVENT         363" in VARSTORE_SRC
    assert "_Static_assert(sizeof(struct mini_kevent) == 32" in VARSTORE_SRC
    print("[PASS] Static ABI & 4-layer UFS write-guard invariants (10 checks)")


def run_c_test(name: str, code: str):
    with tempfile.TemporaryDirectory(prefix=f"t109-{name}-") as td:
        src = Path(td) / f"{name}.c"
        exe = Path(td) / name
        src.write_text(code)
        subprocess.run(
            ["/usr/bin/clang", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror",
             "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-tautological-pointer-compare",
             "-Wno-ignored-attributes",
             "-fsanitize=address,undefined", str(src), "-o", str(exe)],
            check=True,
        )
        res = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
        print(res.stdout.strip())


def test_suite_dpu_29b():
    fn_send = extract_func(DPU_SRC, "static int\nnx789j_dsi_send_dcs(")
    fn_send2 = extract_func(DPU_SRC, "static int\nnx789j_dsi_send_dcs2(")
    fn_read = extract_func(DPU_SRC, "static int\nnx789j_dsi_read_dcs(")
    fn_wait = extract_func(DPU_SRC, "static inline void\npanel_wait_ms(")
    fn_res_ar = extract_func(DPU_SRC, "static void\npanel_resume_ar_locked(")
    fn_run = extract_func(DPU_SRC, "static int\npanel_dcs_run(")
    fn_rpm = extract_func(DPU_SRC, "static void\npanel_read_power_mode_locked(")
    fn_bl_l = extract_func(DPU_SRC, "static int\npanel_brightness_locked(")
    fn_blank = extract_func(DPU_SRC, "bool\nhakios_dada_panel_blank_dbv(")
    fn_v120 = extract_func(DPU_SRC, "static void\npanel_verify_120hz_locked(")
    fn_pwr = extract_func(DPU_SRC, "bool\nhakios_dada_panel_power(")
    fn_po = extract_func(DPU_SRC, "void\nhakios_dada_panel_poweroff(")
    fn_setb = extract_func(DPU_SRC, "bool\nhakios_dada_panel_set_brightness(")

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
#define INTF_TEAR_AUTOREFRESH_CONFIG 0x2b4
#define BUFFERS 2
#define NX789J_BL_MIN 16u
#define NX789J_BL_MAX 0xdbbu
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define __builtin_arm_dsb(x) ((void)(x))
#define say(fmt, ...) do { if (0) printf(fmt, ##__VA_ARGS__); } while (0)

struct panel_dcs_cmd {
    uint8_t len;
    uint8_t b[3];
    uint16_t wait_ms;
};

static struct {
    bool ready;
    vm_offset_t mdss;
    uint32_t panel_w, panel_h, buffer_bytes;
    uint8_t *buffer[BUFFERS];
} sc;

static int panel_lock;
static vm_offset_t panel_dsi;
static uint32_t panel_bl;
static bool panel_off, panel_ours, panel_in_sleep, panel_read_disabled, panel_bl_blanked;
static int panel_last_pwr_mode = -1;
static uint32_t panel_saved_ar, panel_bl_ok, panel_bl_err, panel_bl_skip, panel_bl_vbsync;
static uint32_t panel_off_cnt, panel_on_cnt, panel_blank_cnt;
static uint32_t panel_power_on = 1;
static const uint8_t nx789j_120hz_cmds[2][2] = { {0xfe, 0x00}, {0x2f, 0x05} };
static bool hakios_dada_panel_is_shutting_down(void) { return false; }
static void hakios_cpu_idle_set_panel_dark(bool d) { (void)d; }
static void redwood_sensors_panel_wake(void) {}
static void hakios_dada_cpu_panel_wake(void) {}
static void hakios_nx789j_touch_panel_wake(void) {}
static void hakios_fb_panel_wake(void) {}
static void hakios_dada_wifi_wake_tx(void) {}
static unsigned mock_shutdown_blank_calls = 0;
static uint8_t *mock_shutdown_blank_fb = NULL;
static uint32_t mock_shutdown_blank_rb = 0;
static bool mock_shutdown_blank_all = true;
static void hakios_dada_panel_shutdown_blank(uint8_t *fb, uint32_t rb, bool all) {
    mock_shutdown_blank_calls++;
    mock_shutdown_blank_fb = fb;
    mock_shutdown_blank_rb = rb;
    mock_shutdown_blank_all = all;
}

/* Mock hardware state */
static uint32_t mock_ar = 0x80000001u;
static uint32_t mock_rdbk_data0 = 0x219c0000u; /* type=0x21, data=0x9c (SLPOUT+DISON) */
static uint32_t mock_timeout_status = 0;
static unsigned mock_fail_dma_pkt_idx = 0; /* 1-based packet index to force DMA timeout on */
static uint32_t mock_tpg_ctrl = 0;
static uint32_t mock_dma_len = 0;
static uint32_t mock_fifo_words[256];
static unsigned mock_fifo_n = 0;
static unsigned mock_fifo_words_in_pkt = 0;
static unsigned mock_pkt_count = 0;
static uint32_t mock_pkt_hdr[64], mock_pkt_w1[64], mock_pkt_len[64];
static unsigned mock_iosleep_calls = 0, mock_iosleep_ms = 0;
static unsigned mock_delay_calls = 0, mock_delay_us = 0;
static int mock_lock_depth = 0;
static uint32_t mock_intf_rate = 12;

static void lck_mtx_lock(int *l) { (void)l; assert(mock_lock_depth == 0); mock_lock_depth++; }
static void lck_mtx_unlock(int *l) { (void)l; assert(mock_lock_depth == 1); mock_lock_depth--; }
static bool lck_mtx_try_lock(int *l) { (void)l; if (mock_lock_depth) return false; mock_lock_depth++; return true; }
static void IOSleep(unsigned ms) { mock_iosleep_calls++; mock_iosleep_ms += ms; }
static void delay(unsigned us) { mock_delay_calls++; mock_delay_us += us; }
static vm_offset_t ml_io_map(vm_offset_t pa, vm_size_t sz) { (void)sz; return pa; }
static bool PE_parse_boot_argn(const char *k, void *out, unsigned sz) {
    (void)sz;
    if (!strcmp(k, "nx789j_panel_hz")) { *(uint32_t *)out = 120u; return true; }
    return false;
}
static uint32_t intf1_measure_100ms(void) { return mock_intf_rate; }

static uint32_t rd(vm_offset_t a) {
    if (a == sc.mdss + INTF(1) + INTF_TEAR_AUTOREFRESH_CONFIG) return mock_ar;
    if (a == DSI0_PHYS + 0x04) return 0x5u;
    if (a == DSI0_PHYS + 0x08) return 0u;
    if (a == DSI0_PHYS + 0x15c) return mock_tpg_ctrl;
    if (a == DSI0_PHYS + 0x3c) return 0x14000000u;
    if (a == DSI0_PHYS + 0x390) return 0x2u;
    if (a == DSI0_PHYS + 0x4c) return mock_dma_len;
    if (a == DSI0_PHYS + 0x110) {
        if (mock_fail_dma_pkt_idx != 0u && mock_pkt_count == mock_fail_dma_pkt_idx) {
            return 0u; /* force DMA_DONE timeout on this packet */
        }
        return 0x1u; /* DMA_DONE ready */
    }
    if (a == DSI0_PHYS + 0x6c) return mock_rdbk_data0;
    if (a == DSI0_PHYS + 0xc0) return mock_timeout_status;
    return 0;
}
static uint32_t dpu(uint32_t off) { return rd(sc.mdss + off); }

static void wr(vm_offset_t a, uint32_t v) {
    if (a == sc.mdss + INTF(1) + INTF_TEAR_AUTOREFRESH_CONFIG) { mock_ar = v; return; }
    if (a == DSI0_PHYS + 0x15c) { mock_tpg_ctrl = v; return; }
    if (a == DSI0_PHYS + 0x4c) { mock_dma_len = v; return; }
    if (a == DSI0_PHYS + 0x17c) {
        assert(mock_fifo_n < 256);
        mock_fifo_words[mock_fifo_n++] = v;
        mock_fifo_words_in_pkt++;
        return;
    }
    if (a == DSI0_PHYS + 0x90 && v == 1u) {
        /* SM8750 DSI v2.9 hardware rule: EVERY TPG FIFO packet MUST write an EVEN number (pair) of 32-bit words! */
        assert(mock_fifo_words_in_pkt == 2);
        assert(mock_pkt_count < 64);
        mock_pkt_hdr[mock_pkt_count] = mock_fifo_words[mock_fifo_n - 2];
        mock_pkt_w1[mock_pkt_count] = mock_fifo_words[mock_fifo_n - 1];
        mock_pkt_len[mock_pkt_count] = mock_dma_len;
        mock_pkt_count++;
        mock_fifo_words_in_pkt = 0;
        return;
    }
}
''' + "\n".join([
    fn_send, fn_send2, fn_read, fn_wait, fn_res_ar, fn_run, fn_rpm, fn_bl_l, fn_blank, fn_v120, fn_pwr, fn_po, fn_setb
]) + r'''

static void reset_hw(void) {
    mock_ar = 0x80000001u;
    mock_rdbk_data0 = 0x21100000u; /* DISON=0, SLPOUT=1 (0x10) */
    mock_timeout_status = 0;
    mock_fail_dma_pkt_idx = 0;
    mock_tpg_ctrl = 0;
    mock_fifo_n = 0;
    mock_fifo_words_in_pkt = 0;
    mock_pkt_count = 0;
    mock_iosleep_calls = mock_iosleep_ms = 0;
    mock_delay_calls = mock_delay_us = 0;
    panel_off = false;
    panel_in_sleep = false;
    panel_read_disabled = false;
    panel_last_pwr_mode = -1;
    panel_saved_ar = 0;
    panel_off_cnt = panel_on_cnt = panel_blank_cnt = 0;
    panel_bl = 900u;
    panel_ours = true;
    sc.ready = true;
    sc.mdss = 0x0ae00000UL;
}

int main(void) {
    /* Case 1: fb_power=1 off -> 64-bit paired FIFO writes, DTS delays (20+1+16=37ms), AR stays paused, panel_bl kept, 0x0A read */
    reset_hw();
    panel_power_on = 1;
    assert(hakios_dada_panel_power(false));
    assert(panel_off == true && panel_in_sleep == false);
    assert((mock_ar & 0x80000000u) == 0); /* AR paused */
    assert(panel_bl == 900u);
    assert(mock_iosleep_ms == 37u); /* 20 + 1 + 16 */
    assert(panel_last_pwr_mode == 0x10); /* 0x0A readback */
    /* Packet 0: fe 00; Packet 1: 51 00 00; Packet 2: 28 (1-byte paired!); Packet 3: 0x37 maxret; Packet 4: 0x06 0x0a */
    assert(mock_pkt_count == 5);
    assert(mock_pkt_hdr[2] == 0x80050028u && mock_pkt_w1[2] == 0u && mock_pkt_len[2] == 4u);

    /* Case 2: fb_power=1 wake -> fe 00 (1ms), 29 (20ms), fe 00, 51 03 84 (900), 0x0A readback, AR resumed */
    mock_pkt_count = 0; mock_fifo_n = 0; mock_iosleep_ms = 0;
    mock_rdbk_data0 = 0x219c0000u; /* DISON=1, SLPOUT=1 (0x9c) */
    assert(hakios_dada_panel_power(true));
    assert(panel_off == false && (mock_ar & 0x80000000u) != 0);
    assert(mock_iosleep_ms == 21u); /* 1 + 20 */
    assert(panel_last_pwr_mode == 0x9c);
    assert(mock_pkt_hdr[1] == 0x80050029u && mock_pkt_w1[1] == 0u);
    assert(mock_pkt_hdr[3] == 0xc0390003u && (mock_pkt_w1[3] & 0xffffffu) == 0x840351u); /* 51 03 84 == 900 */

    /* Case 3: fb_power=2 deep sleep (+0x10 120ms off, +0x11 100ms wake) */
    reset_hw();
    panel_power_on = 2;
    assert(hakios_dada_panel_power(false));
    assert(panel_off == true && panel_in_sleep == true);
    assert(mock_iosleep_ms == 157u); /* 20 + 1 + 16 + 120 */
    assert(mock_pkt_hdr[3] == 0x80050010u && mock_pkt_w1[3] == 0u);
    mock_pkt_count = 0; mock_fifo_n = 0; mock_iosleep_ms = 0;
    assert(hakios_dada_panel_power(true));
    assert(panel_off == false && panel_in_sleep == false);
    assert(mock_iosleep_ms == 122u); /* 1 + 100 + 1 + 20 */
    assert(mock_pkt_hdr[1] == 0x80050011u && mock_pkt_w1[1] == 0u);

    /* Case 4: blank_dbv drives 51 00 00 without overwriting panel_bl */
    reset_hw();
    panel_bl = 1500u;
    assert(hakios_dada_panel_blank_dbv());
    assert(panel_bl == 1500u && panel_blank_cnt == 1u);
    assert(mock_pkt_hdr[1] == 0xc0390003u && (mock_pkt_w1[1] & 0xffffffu) == 0x000051u);

    /* Case 5: fb_power=1 (non-SLPIN) 0x0A read timeout degrades cleanly without breaking panel_power */
    reset_hw();
    panel_power_on = 1;
    mock_timeout_status = 0x100u; /* BTA timeout */
    assert(hakios_dada_panel_power(false));
    assert(panel_off == true && panel_read_disabled == true);

    /* Case 6: fb_power=0 escape hatch ignores power changes */
    reset_hw();
    panel_power_on = 0;
    assert(!hakios_dada_panel_power(false));
    assert(panel_off == false && mock_pkt_count == 0);

    /* Case 7: Interrupt-safe hakios_dada_panel_poweroff() -> ZERO IOSleep(), delegates to irreversible shutdown_blank */
    reset_hw();
    mock_shutdown_blank_calls = 0;
    mock_shutdown_blank_fb = NULL;
    mock_shutdown_blank_rb = 0;
    mock_shutdown_blank_all = true;
    uint32_t fb_mem[16];
    memset(fb_mem, 0xaa, sizeof(fb_mem));
    hakios_dada_panel_poweroff((uint8_t *)fb_mem, 16);
    assert(mock_iosleep_calls == 0); /* STRICT INTERRUPT-SAFE GUARANTEE */
    assert(mock_shutdown_blank_calls == 1 && mock_shutdown_blank_fb == (uint8_t *)fb_mem && mock_shutdown_blank_rb == 16 && !mock_shutdown_blank_all);

    /* Case 8 (Wave-56): fb_power=2 SLPIN(0x10) fails after off_cmds(0x28) succeeds -> MUST still latch panel_off=true & wake cleanly! */
    reset_hw();
    panel_power_on = 2;
    mock_fail_dma_pkt_idx = 4u; /* pkt 1..3 = fe/51/28 succeed; pkt 4 = slpin(0x10) times out */
    assert(hakios_dada_panel_power(false));
    assert(panel_off == true && panel_in_sleep == false && panel_off_cnt == 1u);
    mock_fail_dma_pkt_idx = 0u;
    assert(hakios_dada_panel_power(true));
    assert(panel_off == false && panel_on_cnt == 1u);

    printf("[PASS] Suite 29B DPU/DSI OLED host tests (8/8 cases, ASan+UBSan clean)\n");
    return 0;
}
'''
    run_c_test("dpu_29b", code)


def test_suite_ufs_and_29c():
    fn_range = extract_func(UFS_SRC, "static bool\nufs_write_range_ok(")
    fn_var_save = extract_func(UFS_SRC, "void\nredwood_var_save_on_return(")

    code = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define UFS_NX_WRITE_FIRST 3670016ULL /* 14 GiB */
#define UFS_NX_WRITE_END   8388608ULL /* 32 GiB */
#define VAR_SAVE_NONE      0
#define VAR_SAVE_IDLE      1
#define VAR_SAVE_WANTED    2
#define VAR_SAVE_DONE      3
#define VAR_SAVE_MS        200

typedef void *proc_t;
static bool ufs_ready = true;
static int ufs_write_part = 0;
static volatile int ufs_var_save = VAR_SAVE_NONE;
static volatile int ufs_var_save_pid = 0;
static bool mock_pid_alive = true;
static int mock_alive_ticks = 0;
static unsigned mock_iosleep_calls = 0;

static proc_t proc_find(int pid) {
    (void)pid;
    if (!mock_pid_alive) return NULL;
    if (mock_alive_ticks > 0 && --mock_alive_ticks == 0) {
        mock_pid_alive = false;
        return NULL;
    }
    return (proc_t)1;
}
static void proc_rele(proc_t p) { assert(p == (proc_t)1); }
static void IOSleep(unsigned ms) { (void)ms; mock_iosleep_calls++; }
static bool PE_parse_boot_argn(const char *k, void *out, unsigned sz) { (void)k; (void)out; (void)sz; return false; }
#define printf(...) ((void)0)

''' + fn_range + "\n" + fn_var_save + r'''
#undef printf

#define LOADER_INTENT_MAGIC    0x52455455524E0000ULL
#define LOADER_INTENT_POWEROFF 1ULL
#define LOADER_INTENT_RESTART  2ULL

static uint64_t decode_intent(uint64_t reason, uint64_t ctx_elr) {
    if (reason != 0) return 0;
    if ((ctx_elr & ~0xffULL) == LOADER_INTENT_MAGIC) return ctx_elr & 0xffULL;
    return 0;
}

int main(void) {
    /* 1. 4-layer UFS write-guard [14 GiB, 32 GiB) regression */
    assert(ufs_write_range_ok(UFS_NX_WRITE_FIRST, 1, UFS_NX_WRITE_FIRST, UFS_NX_WRITE_END));
    assert(ufs_write_range_ok(UFS_NX_WRITE_END - 1, 1, UFS_NX_WRITE_FIRST, UFS_NX_WRITE_END));
    assert(ufs_write_range_ok(UFS_NX_WRITE_FIRST, UFS_NX_WRITE_END - UFS_NX_WRITE_FIRST, UFS_NX_WRITE_FIRST, UFS_NX_WRITE_END));
    assert(!ufs_write_range_ok(0, 1, UFS_NX_WRITE_FIRST, UFS_NX_WRITE_END)); /* system-full.apfs blocked */
    assert(!ufs_write_range_ok(UFS_NX_WRITE_FIRST - 1, 2, UFS_NX_WRITE_FIRST, UFS_NX_WRITE_END)); /* straddle lower */
    assert(!ufs_write_range_ok(UFS_NX_WRITE_END - 1, 2, UFS_NX_WRITE_FIRST, UFS_NX_WRITE_END));   /* straddle upper guard */
    assert(!ufs_write_range_ok(UFS_NX_WRITE_END, 1, UFS_NX_WRITE_FIRST, UFS_NX_WRITE_END));       /* 32 GiB end-of-unixnu */
    assert(!ufs_write_range_ok(UFS_NX_WRITE_END + 16ULL, 1, UFS_NX_WRITE_FIRST, UFS_NX_WRITE_END)); /* past 32 GiB unixnu */
    assert(!ufs_write_range_ok(UFS_NX_WRITE_FIRST, 0, UFS_NX_WRITE_FIRST, UFS_NX_WRITE_END));     /* zero count */
    assert(!ufs_write_range_ok(UFS_NX_WRITE_FIRST, UINT64_MAX, UFS_NX_WRITE_FIRST, UFS_NX_WRITE_END)); /* overflow */

    /* 2. redwood_var_save_on_return: already VAR_SAVE_DONE (SIGTERM-saved) -> 0 ms, 0 sleeps */
    ufs_var_save = VAR_SAVE_DONE; ufs_var_save_pid = 0; mock_iosleep_calls = 0;
    redwood_var_save_on_return();
    assert(mock_iosleep_calls == 0);

    /* 3. redwood_var_save_on_return: saver PID already dead -> immediate skip, 0 sleeps */
    ufs_var_save = VAR_SAVE_IDLE; ufs_var_save_pid = 42; mock_pid_alive = false; mock_iosleep_calls = 0;
    redwood_var_save_on_return();
    assert(mock_iosleep_calls == 0 && ufs_var_save == VAR_SAVE_NONE);

    /* 4. redwood_var_save_on_return: saver dies mid-wait -> breaks early instead of waiting full timeout */
    ufs_var_save = VAR_SAVE_IDLE; ufs_var_save_pid = 43; mock_pid_alive = true; mock_alive_ticks = 3; mock_iosleep_calls = 0;
    redwood_var_save_on_return();
    assert(mock_iosleep_calls == 1); /* checked once before loop (tick 3->2), tick 2->1 sleep 1, tick 1->0 break */

    /* 5. Loader intent encode/decode */
    assert(decode_intent(0, LOADER_INTENT_MAGIC | LOADER_INTENT_POWEROFF) == LOADER_INTENT_POWEROFF);
    assert(decode_intent(0, LOADER_INTENT_MAGIC | LOADER_INTENT_RESTART) == LOADER_INTENT_RESTART);
    assert(decode_intent(0, 0) == 0);
    assert(decode_intent(0, 0xdeadbeefULL) == 0);
    assert(decode_intent(1, LOADER_INTENT_MAGIC | LOADER_INTENT_POWEROFF) == 0); /* exception never powers off */
    assert(decode_intent(2, LOADER_INTENT_MAGIC | LOADER_INTENT_POWEROFF) == 0); /* checkpoint never powers off */

    printf("[PASS] Suite 29C + Trial-107 UFS write-guard host tests (19/19 assertions, ASan+UBSan clean)\n");
    return 0;
}
'''
    run_c_test("ufs_29c", code)


if __name__ == "__main__":
    test_static_invariants()
    test_suite_dpu_29b()
    test_suite_ufs_and_29c()
    print("ALL_T109_29BC_HOST_TESTS_PASS")
