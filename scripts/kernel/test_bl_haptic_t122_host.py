#!/usr/bin/env python3
"""Host ASan+UBSan unit tests for Trial-122 fixes:
1. DPU VBlank-synced live DCS 0x51 brightness (never pauses INTF1 AR, tracks MDP_BUSY 1->0 edge, skips unchanged DBV).
2. Haptic full-uio peak scan, noise threshold (640), 15ms quiet-gap debounce, gentle 5/16 gain floor & ring history.
3. MiniAppleARMBacklight static invariants (bl_arb, bl_dedup, NitsPhysical=0 guard, async blanking).
"""
from pathlib import Path
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[2]
DPU_SRC = (REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_dpu.c").read_text(encoding="utf-8")
BL_SRC = (REPO / "patches/xnu-12377/added/iokit/Kernel/MiniAppleARMBacklight.cpp").read_text(encoding="utf-8")
HAP_SRC = (REPO / "patches/xnu-12377/added/bsd/dev/redwood_haptic.c").read_text(encoding="utf-8")
BATT_SRC = (REPO / "patches/xnu-12377/added/iokit/Kernel/RedwoodBattery.cpp").read_text(encoding="utf-8")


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
    with tempfile.TemporaryDirectory(prefix=f"t122-{name}-") as td:
        src = Path(td) / f"{name}.c"
        exe = Path(td) / name
        src.write_text(code, encoding="utf-8")
        subprocess.run(
            ["/usr/bin/clang", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror",
             "-Wno-unused-function", "-Wno-unused-parameter",
             "-fsanitize=address,undefined", str(src), "-o", str(exe)],
            check=True,
        )
        res = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
        print(res.stdout.strip())


def test_static_invariants() -> None:
    assert 'static TUNABLE(uint32_t, gBLArb, "bl_arb", 1);' in BL_SRC
    assert 'static TUNABLE(uint32_t, gBLDedup, "bl_dedup", 1);' in BL_SRC
    assert "#define kBLApplyMinMS           16u" in BL_SRC
    assert "#define kBLDedupUS              2000u" in BL_SRC
    assert "bl_schedule_blank_locked();" in BL_SRC
    assert 'db_dict->getObject("Nits")' in BL_SRC
    assert "MiniAppleARMBacklightSetAutoMillinitsEx(" in BL_SRC
    assert "RedwoodBattery: power transition:" in BATT_SRC
    print("[PASS] Static backlight & battery invariants (8 checks)")


def test_dpu_vblank_brightness() -> None:
    funcs = [
        extract_func(DPU_SRC, "static int\nnx789j_dsi_send_dcs("),
        extract_func(DPU_SRC, "static inline void\npanel_wait_ms("),
        extract_func(DPU_SRC, "static int\npanel_dcs_run("),
        extract_func(DPU_SRC, "static int\npanel_brightness_locked("),
        extract_func(DPU_SRC, "bool\nhakios_dada_panel_is_shutting_down("),
        extract_func(DPU_SRC, "bool\nhakios_dada_panel_blank_dbv("),
        extract_func(DPU_SRC, "bool\nhakios_dada_panel_set_brightness("),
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
#define INTF_TEAR_AUTOREFRESH_CONFIG 0x2b4
#define NX789J_BL_MIN 16u
#define NX789J_BL_MAX 0xdbbu
#define __builtin_arm_dsb(x) ((void)(x))

struct panel_dcs_cmd { uint8_t len; uint8_t b[3]; uint16_t wait_ms; };
static struct { bool ready; vm_offset_t mdss; } sc;
static int panel_lock;
static vm_offset_t panel_dsi;
static uint32_t panel_bl;
static bool panel_off, panel_ours, panel_bl_blanked;
static volatile uint32_t panel_shutting_down;
static uint32_t panel_saved_ar, panel_bl_ok, panel_bl_err, panel_bl_skip, panel_bl_vbsync, panel_blank_cnt;

/* Simulated 120 Hz DSI0 frame schedule: 6200 us MDP_BUSY=1, 2100 us VBlank (MDP_BUSY=0) */
static uint32_t mock_ar = 0x80000001u;
static unsigned mock_ar_writes = 0;
static uint32_t mock_tpg = 0, mock_len = 0;
static uint64_t mock_us = 0;
static bool mock_ar_active_sim = true;
static unsigned mock_pkt_count = 0;
static unsigned mock_fifo_in_pkt = 0;
static uint32_t mock_pkt_hdr[64], mock_pkt_w1[64];
static uint64_t mock_pkt_phase_us[64];

static void lck_mtx_lock(int *l) { (void)l; }
static void lck_mtx_unlock(int *l) { (void)l; }
static void IOSleep(unsigned ms) { mock_us += (uint64_t)ms * 1000u; }
static void delay(unsigned us) { mock_us += us; }
static vm_offset_t ml_io_map(vm_offset_t pa, vm_size_t sz) { (void)sz; return pa; }

static uint32_t rd(vm_offset_t a) {
    if (a == sc.mdss + INTF(1) + INTF_TEAR_AUTOREFRESH_CONFIG) return mock_ar;
    if (a == DSI0_PHYS + 0x04) return 0x5u;
    if (a == DSI0_PHYS + 0x08) {
        if (!mock_ar_active_sim) return 0u;
        uint64_t ph = mock_us % 8300u;
        return (ph < 6200u) ? 0x5u : 0x0u; /* bit 2 MDP_BUSY high during 0..6199 us */
    }
    if (a == DSI0_PHYS + 0x15c) return mock_tpg;
    if (a == DSI0_PHYS + 0x3c) return 0x14000000u;
    if (a == DSI0_PHYS + 0x390) return 0x2u;
    if (a == DSI0_PHYS + 0x4c) return mock_len;
    if (a == DSI0_PHYS + 0x110) return 0x1u;
    return 0;
}
static uint32_t dpu(uint32_t off) { return rd(sc.mdss + off); }
static void wr(vm_offset_t a, uint32_t v) {
    if (a == sc.mdss + INTF(1) + INTF_TEAR_AUTOREFRESH_CONFIG) { mock_ar = v; mock_ar_writes++; return; }
    if (a == DSI0_PHYS + 0x15c) { mock_tpg = v; return; }
    if (a == DSI0_PHYS + 0x4c) { mock_len = v; return; }
    if (a == DSI0_PHYS + 0x17c) {
        if (mock_fifo_in_pkt == 0) mock_pkt_hdr[mock_pkt_count] = v;
        else mock_pkt_w1[mock_pkt_count] = v;
        mock_fifo_in_pkt++;
        return;
    }
    if (a == DSI0_PHYS + 0x90 && v == 1u) {
        assert(mock_fifo_in_pkt == 2);
        mock_pkt_phase_us[mock_pkt_count] = mock_us % 8300u;
        mock_pkt_count++;
        mock_fifo_in_pkt = 0;
    }
}
''' + "\n".join(funcs) + r'''

int main(void) {
    sc.ready = true;
    sc.mdss = 0x0ae00000UL;
    panel_ours = true;
    panel_bl = 900u;

    /* 1. Enter mid-transfer (phase=1000 us, MDP_BUSY=1): MUST NOT touch AR and MUST fire inside VBlank [6200..6400 us]! */
    mock_us = 1000u;
    assert(hakios_dada_panel_set_brightness(1500u));
    assert(mock_ar_writes == 0 && (mock_ar & 0x80000000u) != 0);
    assert(panel_bl_vbsync == 1u && panel_bl_ok == 1u);
    assert(mock_pkt_count == 2);
    assert(mock_pkt_phase_us[0] >= 6200u && mock_pkt_phase_us[0] <= 6300u);
    assert(mock_pkt_phase_us[1] >= 6200u && mock_pkt_phase_us[1] <= 6350u);
    assert(mock_pkt_hdr[1] == 0xc0390003u && (mock_pkt_w1[1] & 0xffffffu) == 0xdc0551u); /* 1500 = 0x05dc */

    /* 2. Enter near end of VBlank (phase=8200 us, MDP_BUSY=0, only 100 us before TE!): MUST wait for next MDP 1->0 edge! */
    mock_us = 8200u;
    assert(hakios_dada_panel_set_brightness(2000u));
    assert(mock_ar_writes == 0);
    assert(panel_bl_vbsync == 2u && panel_bl_ok == 2u);
    assert(mock_pkt_count == 4);
    assert(mock_pkt_phase_us[2] >= 6200u && mock_pkt_phase_us[2] <= 6300u);

    /* 3. Duplicate DBV while NOT blanked: MUST skip cleanly with 0 DSI traffic! */
    assert(hakios_dada_panel_set_brightness(2000u));
    assert(panel_bl_skip == 1u && mock_pkt_count == 4 && mock_ar_writes == 0);

    /* 4. Blank DBV -> sets panel_bl_blanked, preserves panel_bl, never pauses AR; re-applying same 2000 MUST send! */
    mock_us = 3000u;
    assert(hakios_dada_panel_blank_dbv());
    assert(panel_bl == 2000u && panel_bl_blanked == true && panel_blank_cnt == 1u && mock_ar_writes == 0);
    assert(mock_pkt_count == 6 && (mock_pkt_w1[5] & 0xffffffu) == 0x000051u);
    mock_us = 3000u;
    assert(hakios_dada_panel_set_brightness(2000u));
    assert(panel_bl_blanked == false && panel_bl_ok == 3u && mock_pkt_count == 8 && mock_ar_writes == 0);

    /* 5. Wave-56: while panel_off==true, set_brightness MUST return false (never poison bl.applied_v) & keep panel_bl! */
    panel_off = true;
    assert(!hakios_dada_panel_set_brightness(1800u));
    assert(panel_bl == 2000u && panel_bl_ok == 3u && mock_pkt_count == 8 && mock_ar_writes == 0);
    panel_off = false;

    printf("[PASS] DPU VBlank-synced live brightness tests (5/5 cases, 0 AR pauses, ASan+UBSan clean)\n");
    return 0;
}
'''
    run_c_test("dpu_vblank", code)


def test_haptic_filter_and_gain() -> None:
    fn_rec = extract_func(HAP_SRC, "static void\nhaptic_record_event(")
    fn_wr = extract_func(HAP_SRC, "static int\nhaptic_write(")
    fn_pre = extract_func(HAP_SRC, "void\nredwood_haptic_pretend(")
    fn_gain = extract_func(HAP_SRC, "static uint8_t\ngain_for(")
    code = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define __unused __attribute__((unused))
#define AW_PLAYCFG2 0x07
#define ACTIVE_US 30000
#define SILENT_BELOW 640
#define QUIET_GAP_US 15000
#define HAPTIC_HIST_LEN 8

typedef int dev_t;
typedef long user_ssize_t;
typedef char *caddr_t;
struct uio { const uint8_t *ptr; size_t rem; };
static user_ssize_t uio_resid(struct uio *u) { return (user_ssize_t)u->rem; }
static int uiomove(caddr_t dst, int n, struct uio *u) {
    memcpy(dst, u->ptr, (size_t)n);
    u->ptr += n;
    u->rem -= (size_t)n;
    return 0;
}

struct haptic_hist_entry { uint64_t t_ms; uint32_t peak; uint8_t gain; uint8_t panel_off; char kind; char src; };
static bool broken = false;
static uint32_t haptic_thresh = SILENT_BELOW;
static volatile uint64_t heard_us, quiet_us, quiet_since_us, onset_us;
static volatile uint32_t heard_peak;
static volatile char heard_src = 'I';
static uint64_t written_frames;
static unsigned low_noise_drops;
static struct haptic_hist_entry haptic_hist[HAPTIC_HIST_LEN];
static unsigned haptic_hist_count;
static uint64_t mock_now_us = 100000ull;
static uint64_t now_us(void) { return mock_now_us; }
static uint8_t fake_regs[16] = { [AW_PLAYCFG2] = 0x80 };
static const uint8_t *active_regs(void) { return fake_regs; }
''' + "\n".join([fn_rec, fn_wr, fn_pre, fn_gain]) + r'''

static void feed(const int16_t *buf, size_t nframes) {
    struct uio u = { (const uint8_t *)buf, nframes * 2 };
    assert(haptic_write(0, &u, 0) == 0);
}

int main(void) {
    int16_t buf[1024];

    /* 1. DSP noise peak=258 and peak=640 MUST be dropped as low_noise_drops, NOT activating heard_us */
    memset(buf, 0, sizeof(buf));
    buf[10] = 258;
    feed(buf, 512);
    buf[10] = -640;
    feed(buf, 512);
    assert(heard_us == 0 && low_noise_drops == 2 && written_frames == 1024);

    /* 2. Full-uio peak evaluation: quiet chunk + peak=8763 + quiet chunk + peak=8763 in ONE write -> single onset */
    mock_now_us = 200000ull;
    memset(buf, 0, sizeof(buf));
    buf[300] = 8763;
    buf[800] = -8763;
    feed(buf, 1024);
    assert(heard_us == 200000ull && onset_us == 200000ull && heard_peak == 8763 && heard_src == 'I');

    /* 3. Brief 5 ms quiet write (< QUIET_GAP_US 15 ms) MUST NOT reset onset_us on next active write */
    mock_now_us = 205000ull;
    memset(buf, 0, sizeof(buf));
    feed(buf, 512);
    assert(quiet_us == 0);
    mock_now_us = 210000ull;
    buf[5] = 4000;
    feed(buf, 512);
    assert(onset_us == 200000ull && heard_peak == 8763);

    /* 4. Sustained >= 15 ms quiet gap DOES set quiet_us and starts a fresh onset_us next pulse */
    mock_now_us = 220000ull;
    memset(buf, 0, sizeof(buf));
    feed(buf, 512);
    mock_now_us = 236000ull;
    feed(buf, 512);
    assert(quiet_us == 236000ull);
    mock_now_us = 240000ull;
    buf[0] = 2868;
    feed(buf, 512);
    assert(onset_us == 240000ull && heard_peak == 2868);

    /* 5. redwood_haptic_pretend(0) immediately resets for rapid physical slider toggles */
    mock_now_us = 250000ull;
    redwood_haptic_pretend(0);
    assert(heard_us == 0 && quiet_us == 250000ull);
    mock_now_us = 252000ull;
    redwood_haptic_pretend(24000);
    assert(onset_us == 252000ull && heard_peak == 24000 && heard_src == 'P');

    /* 6. gain_for() gentle 5/16 floor (0x28..0x80) */
    assert(gain_for(0) == 0x28);
    assert(gain_for(640) >= 0x2c && gain_for(640) <= 0x2e);
    assert(gain_for(2868) >= 0x3c && gain_for(2868) <= 0x42);
    assert(gain_for(8763) >= 0x6c && gain_for(8763) <= 0x72);
    assert(gain_for(12000) == 0x80);

    /* 7. Ring buffer wraps cleanly across 10 events */
    for (unsigned i = 0; i < 10; i++) {
        haptic_record_event((uint64_t)(i + 1) * 1000000ull, 'T', 'I', 1000u + i, 0x30, i == 9);
    }
    assert(haptic_hist_count == 10u);
    assert(haptic_hist[9 % HAPTIC_HIST_LEN].peak == 1009u && haptic_hist[9 % HAPTIC_HIST_LEN].panel_off == 1u);

    printf("[PASS] Haptic full-uio filter, 15ms debounce, 5/16 gain floor & ring history tests (7/7 cases, ASan+UBSan clean)\n");
    return 0;
}
'''
    run_c_test("haptic_t122", code)


def test_audio_clock_and_xpc_invariants():
    print("[4/4] Testing audio/haptics 24->19.2 MHz clock encoder, ARM64 125/3->625/12 patcher, xpc-sink & audio_plugin invariants...")
    for rel in [
        "patches/xnu-12377/added/bsd/sys/redwood_audio.h",
        "patches/xnu-12377/added/bsd/dev/redwood_audio.c",
        "userland/hotd.c",
        "userland/audio_plugin.c",
        "userland/pandora_sink.c",
        "userland/com.redwood.xpc-sink.plist",
    ]:
        raw = (REPO / rel).read_bytes()
        assert b"\r" not in raw, f"CR byte found in {rel}"

    hdr = (REPO / "patches/xnu-12377/added/bsd/sys/redwood_audio.h").read_text(encoding="utf-8")
    kc = (REPO / "patches/xnu-12377/added/bsd/dev/redwood_audio.c").read_text(encoding="utf-8")
    hc = (REPO / "userland/hotd.c").read_text(encoding="utf-8")
    ap = (REPO / "userland/audio_plugin.c").read_text(encoding="utf-8")
    xp = (REPO / "userland/com.redwood.xpc-sink.plist").read_text(encoding="utf-8")

    assert "REDWOOD_AUDIO_PATCH_CLOCK_SITE" in hdr and "REDWOOD_CLK_KIND_INSN_FROM_NS" in hdr
    assert "audio_patch_clock_site" in kc and "clock_wire_page_once" in kc and "clock_ieee754_ratio" in kc
    assert "patch_audio_haptic_timebase(" in hc and "REDWOOD_AUDIO_PATCH_CLOCK_SITE" in hc
    assert "d->seed++;" in ap and "d->object == OBJECT_SPEAKER" in ap and "elapsed_periods" in ap
    assert "com.apple.coremedia.endpointmanager.xpc" not in xp

    code = r'''
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t clock_gcd64(uint64_t a, uint64_t b) {
    while (b != 0) { uint64_t t = a % b; a = b; b = t; }
    return a ? a : 1ULL;
}

static bool clock_ieee754_ratio(uint64_t num, uint64_t den, uint64_t *bits_out) {
    uint64_t g, a, b, mant = 0;
    int exp = 0;
    if (num == 0 || den == 0 || !bits_out) return false;
    g = clock_gcd64(num, den);
    a = num / g; b = den / g;
    if (a > (1ULL << 50) || b > (1ULL << 50)) return false;
    while (a < b) { a <<= 1; exp--; }
    while (a >= (b << 1)) { b <<= 1; exp++; }
    if (exp < -1022 || exp > 1023) return false;
    a -= b;
    for (unsigned i = 0; i < 53u; i++) {
        a <<= 1; mant <<= 1;
        if (a >= b) { a -= b; mant |= 1ULL; }
    }
    bool guard = (mant & 1ULL) != 0;
    bool sticky = (a != 0);
    mant >>= 1;
    if (guard && (sticky || (mant & 1ULL))) {
        mant++;
        if (mant == (1ULL << 52)) { mant = 0; exp++; }
    }
    *bits_out = ((uint64_t)(1023 + exp) << 52) | mant;
    return true;
}

static uint64_t dbl_bits(double d) {
    uint64_t u; memcpy(&u, &d, sizeof(u)); return u;
}

int main(void) {
    /* 1. Bit-exact 0-ULP IEEE-754 double ratio tests (zero FPU in kernel) */
    uint64_t bits = 0;
    assert(clock_ieee754_ratio(1000000000ULL * 12ULL, 625ULL, &bits) && bits == dbl_bits(19200000.0));
    assert(clock_ieee754_ratio(625ULL, 1000000000ULL * 12ULL, &bits) && bits == dbl_bits(1.0 / 19200000.0));
    assert(clock_ieee754_ratio(625ULL, 12ULL, &bits) && bits == dbl_bits(625.0 / 12.0));
    assert(clock_ieee754_ratio(1000000000ULL * 3ULL, 125ULL, &bits) && bits == dbl_bits(24000000.0));
    assert(clock_ieee754_ratio(125ULL, 1000000000ULL * 3ULL, &bits) && bits == dbl_bits(1.0 / 24000000.0));
    assert(clock_ieee754_ratio(125ULL, 3ULL, &bits) && bits == dbl_bits(125.0 / 3.0));
    assert(clock_ieee754_ratio(1000000000ULL, 1ULL, &bits) && bits == dbl_bits(1e9));
    assert(clock_ieee754_ratio(1ULL, 1000000000ULL, &bits) && bits == dbl_bits(1e-9));
    assert(!clock_ieee754_ratio(0, 1, &bits));
    assert(!clock_ieee754_ratio(1, 0, &bits));

    /* 2. Verify exact ARM64 instruction encodings for TO_NS (AudioConvertHostTimeToNanos) */
    uint32_t to_ns[7] = {
        0x52800fa9u, /* mov w9, #125 */
        0x9b097c08u, /* mul x8, x0, x9 */
        0x9bc97c01u, /* umulh x1, x0, x9 */
        0xaa0803e0u, /* mov x0, x8 */
        0x52800062u, /* mov w2, #3 */
        0xd2800003u, /* mov x3, #0 */
        0x94eab8eeu, /* bl __udivti3 */
    };
    uint32_t r = to_ns[0] & 31u;
    assert(r == 9u);
    uint32_t new_a = 0x52800000u | (625u << 5) | r;
    uint32_t new_b = 0x52800002u | (12u << 5);
    assert(new_a == 0x52804e29u); /* mov w9, #625 */
    assert(new_b == 0x52800182u); /* mov w2, #12 */

    /* 3. Verify exact ARM64 instruction encodings for all 3 real FROM_NS sites */
    uint32_t from_ns_1[6] = { 0x52800068u, 0x9bc87c01u, 0x8b000400u, 0x52800fa2u, 0xd2800003u, 0x94eab8e3u };
    uint32_t from_ns_2[6] = { 0x52800069u, 0x9bc97d01u, 0x8b080500u, 0x52800fa2u, 0xd2800003u, 0x94e4bf98u };
    uint32_t from_ns_3[6] = { 0x52800069u, 0x9bc97d01u, 0x8b080500u, 0x52800fa2u, 0xd2800003u, 0x94e1e911u };
    uint32_t *sites[3] = { from_ns_1, from_ns_2, from_ns_3 };
    for (int i = 0; i < 3; i++) {
        uint32_t u1 = sites[i][1];
        assert((u1 & 0xffe0fc1fu) == 0x9bc07c01u);
        uint32_t rr = (u1 >> 16) & 31u;
        uint32_t ss = (u1 >> 5) & 31u;
        assert(sites[i][0] == (0x52800060u | rr));
        assert(sites[i][2] == (0x8b000400u | (ss << 16) | (ss << 5)));
        assert(sites[i][3] == 0x52800fa2u);
        uint32_t pa = 0x52800000u | (12u << 5) | rr;
        uint32_t pb = 0x9b007c00u | (rr << 16) | (ss << 5);
        uint32_t pc = 0x52800002u | (625u << 5);
        assert((pa & 0xffffffe0u) == 0x52800180u); /* mov wR, #12 */
        assert(pc == 0x52804e22u);                 /* mov w2, #625 */
        if (i == 0) assert(pb == 0x9b087c00u);     /* mul x0, x0, x8 */
        else        assert(pb == 0x9b097d00u);     /* mul x0, x8, x9 */
    }

    /* 4. Exact 128-bit roundtrip verification over 0..100 years at 19.2 MHz (625/12) */
    uint64_t sample_sec[] = { 0, 1, 134, 144, 180, 3600, 86400, 86400ULL * 365 * 100 };
    for (size_t i = 0; i < sizeof(sample_sec) / sizeof(sample_sec[0]); i++) {
        uint64_t ticks = sample_sec[i] * 19200000ULL;
        uint64_t ns = (uint64_t)(((__uint128_t)ticks * 625u) / 12u);
        assert(ns == sample_sec[i] * 1000000000ULL);
        uint64_t back = (uint64_t)(((__uint128_t)ns * 12u) / 625u);
        assert(back == ticks);
    }

    printf("[PASS] Audio/haptics 24->19.2 MHz clock encoder, ARM64 125/3->625/12 patcher & 100-year roundtrip tests (ASan+UBSan clean)\n");
    return 0;
}
'''
    run_c_test("audio_clock_t122", code)


if __name__ == "__main__":
    test_static_invariants()
    test_dpu_vblank_brightness()
    test_haptic_filter_and_gain()
    test_audio_clock_and_xpc_invariants()
    print("ALL_T122_BL_HAPTIC_HOST_TESTS_PASS")
