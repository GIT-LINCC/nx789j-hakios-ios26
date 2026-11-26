#!/usr/bin/env python3
"""Host unit tests for NX789J (SM8750) Step 22 QCC2072 / WCN7851 Bluetooth Stage 2 driver:
  - Static hardware redline & LF / ml_io_unmap / shared-rail (s7i) / SPMI lock invariants
  - QCA EDL_PATCH_VER_REQ (soc_ver/rom_ver/peach quirk) & EDL_GET_BID_REQ / build_info / HCI parsers
  - SM8750 gcc_qupv3_wrap2_s6_clk_src + GENI SE14 baudrate/divider math (115200..3.2 Mbps)
  - TLV/ELF (.tlv/.mbn) header validation, 243-byte H4 segment packing, NVM Tag 2/17/27 patching
  - SPMI v7 single-PPID (0x58a) + register whitelist (0x41 DIG_VIN_CTL forbidden, s7i forbidden)
  - Zero-ramdisk FAT16 /image/ chunked streaming + full Stage 2 mock hardware state machine
    (3.2 Mbps fast path, Peach no-0xFC48 automatic fallback to 115200, clean power-off, panic quiesce)
"""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[2]
BT_H_PATH = REPO / "patches/xnu-12377/added/bsd/dev/redwood_bt.h"
BT_C_PATH = REPO / "patches/xnu-12377/added/bsd/dev/redwood_bt.c"
HOOK_PATH = REPO / "patches/xnu-12377/bt-hook-t111.patch"
SELF_PATH = Path(__file__).resolve()

BT_H = BT_H_PATH.read_text(encoding="utf-8")
BT_C = BT_C_PATH.read_text(encoding="utf-8")
HOOK = HOOK_PATH.read_text(encoding="utf-8")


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


def strip_c_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    src = re.sub(r"//[^\n]*", "", src)
    return src


def find_host_clang() -> str:
    for cand in ("/usr/bin/clang", "clang", "clang.exe"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("host clang not found in PATH")


def run_c_test(name: str, code: str):
    clang = find_host_clang()
    with tempfile.TemporaryDirectory(prefix=f"t111-bt-{name}-") as td:
        src = Path(td) / f"{name}.c"
        exe = Path(td) / name
        src.write_text(code, encoding="utf-8")
        cmd = [
            clang, "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function", "-Wno-unused-parameter",
            "-I", str(BT_H_PATH.parent),
            str(src), "-o", str(exe),
        ]
        if not clang.lower().endswith(".exe"):
            cmd.insert(-3, "-fsanitize=address,undefined")
        subprocess.run(cmd, check=True)
        res = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
        print(res.stdout.strip())


def test_static_redlines():
    # 1. Pure LF (CR=0) on all deliverables
    for p in (BT_H_PATH, BT_C_PATH, HOOK_PATH, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"

    code_only = strip_c_comments(BT_C)

    # 2. ZERO ml_io_unmap
    assert "ml_io_unmap" not in code_only, "ml_io_unmap is forbidden"

    # 3. ZERO shared Wi-Fi/BT power-rail calls or RPMh / AOP rail names in executable code
    forbidden_tokens = [
        "hakios_rpmh_regulator",
        "hakios_rpmh_level",
        "hakios_rpmh_write",
        "hakios_aop_send",
        '"smpi7"',
        '"s7i"',
        '"smpd4"',
        '"smpf5"',
        '"smpg3"',
        '"ldof2"',
        '"ldof3"',
        '"ldok6"',
        '"clka1"',
        "PIN_WLAN_EN",
    ]
    for tok in forbidden_tokens:
        assert tok not in code_only, f"FORBIDDEN shared-rail token found in code: {tok}"

    # 4. ZERO forbidden PPIDs (flash 0x1ee, RTC 0x061, SDAM 0x071) written anywhere
    for bad_ppid in ("0x1ee", "0x061", "0x071"):
        assert bad_ppid not in code_only, f"FORBIDDEN PPID {bad_ppid} referenced in redwood_bt.c"

    # 5. DIG_VIN_CTL (0x41) is NEVER passed to bt_bten_write_reg
    assert "bt_bten_write_reg(REDWOOD_BT_PMIC_REG_VIN_RO" not in code_only
    assert "bt_bten_write_reg(0x41" not in code_only

    # 6. Shared SW_CTRL (gpio18) is NEVER written via bt_tlmm_set_pin
    assert "bt_tlmm_set_pin(REDWOOD_BT_GPIO_SW_CTRL" not in code_only
    assert "bt_tlmm_set_pin(18" not in code_only

    # 7. All SPMI transfers use redwood_spmi_lock / redwood_spmi_unlock via bt_spmi_lock/unlock
    assert "redwood_spmi_lock();" in code_only
    assert "redwood_spmi_unlock();" in code_only
    assert "bt_spmi_lock();" in extract_func(BT_C, "static int BT_COLD\nbt_spmi_read_once(")
    assert "bt_spmi_unlock();" in extract_func(BT_C, "static int BT_COLD\nbt_spmi_read_once(")
    assert "bt_spmi_lock();" in extract_func(BT_C, "static int BT_COLD\nbt_bten_write_reg(")
    assert "bt_spmi_unlock();" in extract_func(BT_C, "static int BT_COLD\nbt_bten_write_reg(")

    # 8. Boot default Stage 1 (redwood_bt_init) performs ZERO hardware writes & ZERO boot-arg additions
    init_fn = strip_c_comments(extract_func(BT_C, "void\nredwood_bt_init("))
    for mmio_fn in ("mmio_wr32", "ml_io_map", "bt_bten_set", "bt_se14_setup", "bt_pins_activate"):
        assert mmio_fn not in init_fn, f"redwood_bt_init must be zero-write Stage 1 (found {mmio_fn})"

    # 9. Panic / IRQ-off quiesce performs ZERO blocking lock or sleep calls
    quiesce_fn = strip_c_comments(extract_func(BT_C, "void\nredwood_bt_quiesce("))
    for bad in ("lck_mtx_lock", "IOSleep", "delay_for_interval", "redwood_spmi_lock"):
        assert bad not in quiesce_fn, f"redwood_bt_quiesce must be IRQ/panic-safe (found {bad})"
    assert "__atomic_store_n(&g_bt_leaving, 1u" in quiesce_fn

    # 10. Sysctls present and zero symbol collision with hakios_dada_wifi.c
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_bt_ctl" in code_only
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_bt_stats" in code_only
    assert "hakios_bt_put" not in code_only
    assert "hakios_bt_take" not in code_only

    # 11. Minimal hook patch references all 3 expected kernel files cleanly
    for expected in ("bsd/dev/redwood_bt.c\tstandard", "redwood_bt_init()", "redwood_bt_stop()", "redwood_bt_quiesce()"):
        assert expected in HOOK, f"missing {expected} in bt-hook-t111.patch"

    print("[PASS] Static redline, s7i protection, SPMI-lock & zero-boot-write checks (11/11 PASS)")


def test_suite_protocol_and_policy():
    funcs = [
        extract_func(BT_C, "static inline uint16_t\nbt_le16("),
        extract_func(BT_C, "static inline uint32_t\nbt_le32("),
        extract_func(BT_C, "static bool\nredwood_bt_spmi_write_allowed("),
        extract_func(BT_C, "static bool\nredwood_bt_is_peach_no_fc48_tuple("),
        extract_func(BT_C, "static bool\nredwood_bt_calc_baud_cfg("),
        extract_func(BT_C, "static bool\nredwood_bt_parse_edl_version("),
        extract_func(BT_C, "static bool\nredwood_bt_parse_edl_board_id("),
        extract_func(BT_C, "static bool\nredwood_bt_parse_edl_build_info("),
        extract_func(BT_C, "static bool\nredwood_bt_parse_hci_local_ver("),
        extract_func(BT_C, "static bool\nredwood_bt_parse_hci_bdaddr("),
        extract_func(BT_C, "static int\nredwood_bt_validate_patch_hdr("),
        extract_func(BT_C, "static int\nredwood_bt_patch_nvm_blob("),
        extract_func(BT_C, "static int\nredwood_bt_pack_tlv_segment("),
        extract_func(BT_C, "static void\nredwood_bt_format_fw_names("),
    ]

    code = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef EFTYPE
#define EFTYPE 79
#endif
#define BT_NVM_MAX_FILE_SZ   (64u << 10)
#define BT_PATCH_MAX_FILE_SZ (1u << 20)
#include "redwood_bt.h"

''' + "\n".join(funcs) + r'''

static void put_le16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

int main(void) {
    /* 1. SPMI write policy: ONLY 0x58a + APSS(0) + GPIO(0x10/0x10..0x13) + regs {0x40,0x42,0x44,0x46} */
    assert(redwood_bt_spmi_write_allowed(0x58a, 0, 0x10, 0x13, 0x40));
    assert(redwood_bt_spmi_write_allowed(0x58a, 0, 0x10, 0x13, 0x42));
    assert(redwood_bt_spmi_write_allowed(0x58a, 0, 0x10, 0x13, 0x44));
    assert(redwood_bt_spmi_write_allowed(0x58a, 0, 0x10, 0x13, 0x46));
    assert(!redwood_bt_spmi_write_allowed(0x58a, 0, 0x10, 0x13, 0x41)); /* DIG_VIN_CTL (0x02) FORBIDDEN! */
    assert(!redwood_bt_spmi_write_allowed(0x58a, 0, 0x10, 0x13, 0x45)); /* DRV_CTL not whitelisted */
    assert(!redwood_bt_spmi_write_allowed(0x58a, 1, 0x10, 0x13, 0x44)); /* non-APSS owner FORBIDDEN */
    assert(!redwood_bt_spmi_write_allowed(0x58a, 0, 0x18, 0x07, 0x44)); /* non-GPIO peripheral FORBIDDEN */
    assert(!redwood_bt_spmi_write_allowed(0x58d, 0, 0x10, 0x13, 0x44)); /* BT_FMD read-only */
    assert(!redwood_bt_spmi_write_allowed(0x1ee, 0, 0x10, 0x13, 0x44)); /* Flash LED FORBIDDEN */
    assert(!redwood_bt_spmi_write_allowed(0x061, 0, 0x10, 0x13, 0x44)); /* PMK8550 RTC FORBIDDEN */
    assert(!redwood_bt_spmi_write_allowed(0x071, 0, 0x10, 0x13, 0x44)); /* PMK8550 SDAM FORBIDDEN */
    assert(!redwood_bt_spmi_write_allowed(0x826, 0, 0x10, 0x13, 0x44)); /* PM8550VE SMPS s7i FORBIDDEN */

    /* 2. SM8750 GCC wrap2_s6 + GENI SE14 baudrate / divider calculation */
    struct redwood_bt_uart_clk_cfg clk;
    assert(redwood_bt_calc_baud_cfg(115200u, 16u, &clk));
    assert(clk.src_hz == 7372800u && clk.src_sel == 6u && clk.m == 384u && clk.n == 15625u && clk.d == 15625u);
    assert(clk.divider == 4u && clk.qca_baud_code == QCA_BAUDRATE_115200);
    assert((300000000ULL * clk.m) / clk.n == (uint64_t)clk.baud * clk.oversampling * clk.divider);

    assert(redwood_bt_calc_baud_cfg(115200u, 32u, &clk));
    assert(clk.divider == 2u && clk.src_hz == 7372800u);

    assert(redwood_bt_calc_baud_cfg(3200000u, 16u, &clk));
    assert(clk.src_hz == 102400000u && clk.src_sel == 6u && clk.m == 128u && clk.n == 375u && clk.d == 375u);
    assert(clk.divider == 2u && clk.qca_baud_code == QCA_BAUDRATE_3200000);
    assert((300000000ULL * clk.m) / clk.n == (uint64_t)clk.baud * clk.oversampling * clk.divider);

    assert(redwood_bt_calc_baud_cfg(3200000u, 32u, &clk));
    assert(clk.divider == 1u && clk.src_hz == 102400000u);

    assert(redwood_bt_calc_baud_cfg(921600u, 16u, &clk) && clk.divider == 2u);
    assert(redwood_bt_calc_baud_cfg(3000000u, 16u, &clk) && clk.divider == 2u);
    assert(!redwood_bt_calc_baud_cfg(57600u, 16u, &clk));   /* unsupported */
    assert(!redwood_bt_calc_baud_cfg(3200000u, 8u, &clk));  /* invalid oversampling */

    /* 3. EDL_PATCH_VER_REQ parsing (Ganges v2.0 + v1.0 + malformed rejection) */
    uint8_t ver_ev[21] = {
        0x04, 0x0e, 0x12, 0x01, 0x00, 0xfc, 0x00, 0x19, 0x00,
        0x21, 0x00, 0x00, 0x00, /* product_id = 0x21 */
        0x00, 0x00,             /* patch_ver = 0 */
        0x00, 0x02,             /* rom_ver = 0x0200 */
        0x00, 0x02, 0x21, 0x40  /* soc_id = 0x40210200 */
    };
    struct redwood_bt_edl_version v;
    assert(redwood_bt_parse_edl_version(ver_ev, sizeof(ver_ev), &v));
    assert(v.product_id == 0x21u && v.rom_ver == 0x0200u && v.soc_id == 0x40210200u);
    assert(v.soc_ver == 0x02000200u && v.rom_ver_byte == 0x20u && v.peach_no_fc48 == true);
    assert(!redwood_bt_parse_edl_version(ver_ev, 20u, &v)); /* truncated */
    ver_ev[7] = 0x18;
    assert(!redwood_bt_parse_edl_version(ver_ev, sizeof(ver_ev), &v)); /* wrong rtype */

    /* Non-Peach WCN7850 v2.1 tuple */
    uint8_t ver_wcn[21] = {
        0x04, 0x0e, 0x12, 0x01, 0x00, 0xfc, 0x00, 0x19, 0x00,
        0x17, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x02, 0x00, 0x02, 0x17, 0x40
    };
    assert(redwood_bt_parse_edl_version(ver_wcn, sizeof(ver_wcn), &v));
    assert(v.rom_ver_byte == 0x21u && v.peach_no_fc48 == false);

    /* 4. EDL_GET_BID_REQ, EDL_GET_BUILD_INFO, HCI_Read_Local_Version, HCI_Read_BD_ADDR */
    uint8_t bid_ev[11] = { 0x04, 0x0e, 0x08, 0x01, 0x00, 0xfc, 0x00, 0x23, 0x00, 0x00, 0x2a };
    uint16_t bid = 0;
    assert(redwood_bt_parse_edl_board_id(bid_ev, sizeof(bid_ev), &bid) && bid == 0x002au);
    assert(!redwood_bt_parse_edl_board_id(bid_ev, 10u, &bid));

    uint8_t bld_ev[20] = { 0x04, 0x0e, 0x11, 0x01, 0x00, 0xfc, 0x00, 0x20, 0x09, 'G','N','G','-','2','0','"','\n','!' };
    char bld[32];
    assert(redwood_bt_parse_edl_build_info(bld_ev, 18u, bld, sizeof(bld)));
    assert(strcmp(bld, "GNG-20  !") == 0);

    uint8_t lver_ev[15] = { 0x04, 0x0e, 0x0c, 0x01, 0x01, 0x10, 0x00, 13, 0x34, 0x12, 13, 0x1d, 0x00, 0x78, 0x56 };
    struct redwood_bt_hci_local_ver lv;
    assert(redwood_bt_parse_hci_local_ver(lver_ev, sizeof(lver_ev), &lv));
    assert(lv.hci_ver == 13u && lv.hci_rev == 0x1234u && lv.lmp_ver == 13u && lv.manufacturer == 0x001du && lv.lmp_subver == 0x5678u);

    uint8_t bda_ev[13] = { 0x04, 0x0e, 0x0a, 0x01, 0x09, 0x10, 0x00, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11 };
    uint8_t disp[6];
    bool is_ph = false;
    assert(redwood_bt_parse_hci_bdaddr(bda_ev, sizeof(bda_ev), disp, &is_ph));
    assert(disp[0] == 0x11 && disp[5] == 0x66 && is_ph == false);
    uint8_t bda_ph[13] = { 0x04, 0x0e, 0x0a, 0x01, 0x09, 0x10, 0x00, 0x00, 0xbd, 0x00, 0x00, 0xbd, 0x00 };
    assert(redwood_bt_parse_hci_bdaddr(bda_ph, sizeof(bda_ph), disp, &is_ph) && is_ph == true);

    /* 5. TLV & ELF (.mbn) rampatch header validation + 243-byte segment packing */
    uint8_t elf_hdr[64] = { 0x7f, 'E', 'L', 'F', 1, 1, 1, 0 };
    uint8_t dm = 0xff;
    assert(redwood_bt_validate_patch_hdr(QCA_ELF_TYPE_PATCH, elf_hdr, sizeof(elf_hdr), 173140u, &dm) == 0);
    assert(dm == QCA_SKIP_EVT_VSE_CC);
    elf_hdr[0] = 0x00;
    assert(redwood_bt_validate_patch_hdr(QCA_ELF_TYPE_PATCH, elf_hdr, sizeof(elf_hdr), 173140u, &dm) == EFTYPE);

    uint8_t tlv_hdr[64] = { 0 };
    put_le32(tlv_hdr, (225096u << 8) | QCA_TLV_TYPE_PATCH);
    tlv_hdr[14] = QCA_SKIP_EVT_VSE_CC;
    assert(redwood_bt_validate_patch_hdr(QCA_TLV_TYPE_PATCH, tlv_hdr, sizeof(tlv_hdr), 225100u, &dm) == 0);
    assert(dm == QCA_SKIP_EVT_VSE_CC);
    tlv_hdr[14] = 9u;
    assert(redwood_bt_validate_patch_hdr(QCA_TLV_TYPE_PATCH, tlv_hdr, sizeof(tlv_hdr), 225100u, &dm) == EINVAL);

    uint8_t seg_in[243], pkt[256];
    uint32_t pkt_len = 0;
    for (unsigned i = 0; i < 243u; i++) seg_in[i] = (uint8_t)(i ^ 0x5au);
    assert(redwood_bt_pack_tlv_segment(seg_in, 243u, pkt, sizeof(pkt), &pkt_len) == 0);
    assert(pkt_len == 249u && pkt[0] == 0x01 && pkt[1] == 0x00 && pkt[2] == 0xfc && pkt[3] == 245u && pkt[4] == 0x1e && pkt[5] == 243u);
    assert(memcmp(pkt + 6, seg_in, 243u) == 0);
    assert(redwood_bt_pack_tlv_segment(seg_in, 0u, pkt, sizeof(pkt), &pkt_len) == EINVAL);
    assert(redwood_bt_pack_tlv_segment(seg_in, 244u, pkt, sizeof(pkt), &pkt_len) == EINVAL);
    assert(redwood_bt_pack_tlv_segment(seg_in, 10u, pkt, 15u, &pkt_len) == ENOSPC);

    /* 6. NVM TLV patching (direct type=2 AND wrapped type=4->2, plus malformed bounds rejection) */
    uint8_t nvm[128] = { 0 };
    /* Enclosing type=4 header + inner type=2 header containing tags 2 (6B), 17 (4B), 27 (1B) */
    uint32_t inner_len = (12u + 6u) + (12u + 4u) + (12u + 1u); /* 47 bytes */
    put_le32(nvm + 0, ((4u + inner_len) << 8) | QCA_TLV_TYPE_NVM_WRAP);
    put_le32(nvm + 4, (inner_len << 8) | QCA_TLV_TYPE_NVM);
    uint8_t *t = nvm + 8;
    /* Tag 2: BD_ADDR */
    put_le16(t + 0, QCA_EDL_TAG_ID_BD_ADDR); put_le16(t + 2, 6u);
    t[12] = 0xaa; t[13] = 0xbb; t[14] = 0xcc; t[15] = 0xdd; t[16] = 0xee; t[17] = 0xff;
    t += 18;
    /* Tag 17: HCI transport (IBS=0x80 set, baud=0x00) */
    put_le16(t + 0, QCA_EDL_TAG_ID_HCI); put_le16(t + 2, 4u);
    t[12] = 0x85; t[13] = 0x00; t[14] = 0x01; t[15] = 0x02;
    t += 16;
    /* Tag 27: Deep sleep (bit 0 set) */
    put_le16(t + 0, QCA_EDL_TAG_ID_DEEP_SLEEP); put_le16(t + 2, 1u);
    t[12] = 0x03;

    struct redwood_bt_nvm_info ninfo;
    assert(redwood_bt_patch_nvm_blob(nvm, 8u + inner_len, QCA_BAUDRATE_3200000, true, true, &ninfo) == 0);
    assert(ninfo.total_tags == 3u && ninfo.has_bdaddr_tag && ninfo.patched_hci_tag && ninfo.patched_ds_tag);
    assert(ninfo.old_hci_flags == 0x85 && ninfo.new_hci_flags == 0x05);
    assert(ninfo.old_hci_baud == 0x00 && ninfo.new_hci_baud == QCA_BAUDRATE_3200000);
    assert(ninfo.old_ds_flags == 0x03 && ninfo.new_ds_flags == 0x02);
    assert(nvm[8 + 18 + 12] == 0x05 && nvm[8 + 18 + 13] == QCA_BAUDRATE_3200000);
    assert(nvm[8 + 18 + 16 + 12] == 0x02);
    /* Corrupt tag_len overflowing inner_len must be rejected */
    put_le16(nvm + 8 + 2, 999u);
    assert(redwood_bt_patch_nvm_blob(nvm, 8u + inner_len, QCA_BAUDRATE_115200, true, true, &ninfo) == EINVAL);

    /* 7. Firmware filename selection */
    char f1[32], f2[32], f3[32], f4[32];
    redwood_bt_format_fw_names("gng", 0x20u, 0x002au, f1, sizeof(f1), f2, sizeof(f2), f3, sizeof(f3), f4, sizeof(f4));
    assert(strcmp(f1, "gngbtfw20.tlv") == 0 && strcmp(f2, "gngbtfw20.mbn") == 0);
    assert(strcmp(f3, "gngbtnv20.b2a") == 0 && strcmp(f4, "gngbtnv20.bin") == 0);
    redwood_bt_format_fw_names("gng", 0x10u, 0xffffu, f1, sizeof(f1), f2, sizeof(f2), f3, sizeof(f3), f4, sizeof(f4));
    assert(strcmp(f1, "gngbtfw10.tlv") == 0 && f3[0] == '\0' && strcmp(f4, "gngbtnv10.bin") == 0);

    printf("[PASS] Suite 1 QCA protocol, baudrate, TLV/ELF/NVM & SPMI whitelist (all assertions, ASan+UBSan clean)\n");
    return 0;
}
'''
    run_c_test("proto_policy", code)


def test_suite_fat_and_stage2_mock():
    """Extract and run the real FAT16 streaming engine + SPMI/TLMM/GCC/SE14 Stage 2 state machine
    against an in-memory FAT16 bluetooth_b partition and a simulated QCC2072 controller."""
    # Extract everything from BT_C after the kernel #includes and externs, replacing kernel primitives with mocks
    marker = "/* ---- SPMI v7 arbiter registers"
    body = BT_C[BT_C.index(marker):]
    # Remove SYSCTL_PROC macros & sysctl handlers that reference XNU struct sysctl_oid / struct sysctl_req
    cut_sysctl = body.index("/* ========================================================================== */\n/* Sysctls:")
    cut_life = body.index("/* ========================================================================== */\n/* Lifecycle hooks")
    body_mock = body[:cut_sysctl] + body[cut_life:]
    # Remove XNU-only attributes/builtins
    body_mock = body_mock.replace("__unused ", "")
    body_mock = body_mock.replace("__printflike(1, 2)", "")
    body_mock = body_mock.replace("__printflike(4, 5)", "")

    code = r'''
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef EFTYPE
#define EFTYPE 79
#endif
#ifndef ECANCELED
#define ECANCELED 125
#endif
#ifndef NSEC_PER_USEC
#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL
#define NSEC_PER_SEC  1000000000ULL
#endif

typedef uintptr_t vm_offset_t;
typedef size_t vm_size_t;
typedef int wait_result_t;
typedef void *thread_t;
typedef int kern_return_t;
#define KERN_SUCCESS 0
#define Z_WAITOK 0
#define LCK_GRP_DECLARE(n, s) int n __attribute__((unused)) = 0
#define LCK_MTX_DECLARE(n, g) int n __attribute__((unused)) = 0
#define __builtin_arm_dsb(x) ((void)(x))
#define __builtin_arm_yield() ((void)0)

#include "redwood_bt.h"

/* ---- Mock kernel primitives & hardware registers ---- */
static uint64_t mock_time_ns = 1000000ULL;
static int mock_spmi_lock_depth = 0;
static int mock_spmi_lock_ops = 0;
static int mock_mtx_lock_ops = 0;
static int mock_sleep_calls = 0;
static bool mock_irqs_enabled = true;

static uint64_t mach_absolute_time(void) { mock_time_ns += 1000ULL; return mock_time_ns; }
static void nanoseconds_to_absolutetime(uint64_t ns, uint64_t *out) { *out = ns; }
static bool ml_get_interrupts_enabled(void) { return mock_irqs_enabled; }
static void loader_log_putc(char c) { (void)c; }
static bool hakios_soc_is_sm8750(void) { return true; }
static void delay_for_interval(uint32_t v, uint64_t scale) { (void)v; (void)scale; mock_sleep_calls++; }
static void *kalloc_data(vm_size_t sz, int fl) { (void)fl; return calloc(1, sz); }
static void kfree_data(void *p, vm_size_t sz) { (void)sz; free(p); }
static void lck_mtx_lock(int *l) { (void)l; mock_mtx_lock_ops++; }
static void lck_mtx_unlock(int *l) { (void)l; }
static bool lck_mtx_try_lock(int *l) { (void)l; return true; }
static kern_return_t thread_terminate(thread_t t) { (void)t; return KERN_SUCCESS; }
static thread_t current_thread(void) { return NULL; }
static size_t strlcpy(char *dst, const char *src, size_t cap) {
    size_t n = strlen(src);
    if (cap > 0) {
        size_t c = n < cap - 1 ? n : cap - 1;
        memcpy(dst, src, c);
        dst[c] = '\0';
    }
    return n;
}
static void redwood_spmi_lock(void) { assert(mock_spmi_lock_depth == 0); mock_spmi_lock_depth++; mock_spmi_lock_ops++; }
static void redwood_spmi_unlock(void) { assert(mock_spmi_lock_depth == 1); mock_spmi_lock_depth--; }

/* Synthetic FAT16 /dev/rufs_bluetooth_b image (128 KiB, bps=512, spc=4 -> csz=2048) */
static uint8_t mock_fat_img[128 * 1024];
static uint32_t mock_ufs_reads = 0;

static int redwood_ufs_read_named(const char *name, uint64_t offset, void *buf, uint64_t len) {
    /* Strict read-only partition whitelist assertion */
    assert(strcmp(name, "bluetooth_b") == 0 || strcmp(name, "bluetooth_a") == 0);
    if (strcmp(name, "bluetooth_b") != 0) return ENOENT;
    if (offset + len > sizeof(mock_fat_img)) return EINVAL;
    memcpy(buf, mock_fat_img + offset, (size_t)len);
    mock_ufs_reads++;
    return 0;
}

/* Mock hardware MMIO spaces */
static uint8_t mock_arb_core[0x3000];
static uint8_t mock_arb_cnfg[0x4000];
static uint8_t mock_arb_obs[0x8000];
static uint8_t mock_arb_chnl_bten[0x1000];
static uint8_t mock_tlmm[0x102000];
static uint8_t mock_gcc[0x60000];
static uint8_t mock_se14[0x4000];

static uint8_t mock_bten_regs[256];
static bool mock_r41_written = false;
static bool mock_gpio18_written = false;

/* Simulated QCC2072 controller attached to SE14 */
static bool mock_chip_ignore_fc48 = false;
static uint32_t mock_chip_baud = 115200u;
static uint32_t mock_host_baud = 115200u;
static uint8_t mock_tx_acc[512];
static uint32_t mock_tx_expect = 0, mock_tx_have = 0;
static uint8_t mock_rx_q[4096];
static uint32_t mock_rx_head = 0, mock_rx_tail = 0;
static uint8_t mock_patch_rx[16384];
static uint32_t mock_patch_rx_len = 0, mock_patch_segs = 0;
static uint8_t mock_nvm_rx[4096];
static uint32_t mock_nvm_rx_len = 0, mock_nvm_segs = 0;
static bool mock_got_preshutdown = false;

static void q_push(const uint8_t *p, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        mock_rx_q[mock_rx_tail++ % sizeof(mock_rx_q)] = p[i];
    }
}
static uint32_t q_used(void) { return mock_rx_tail - mock_rx_head; }

static void mock_chip_handle_cmd(const uint8_t *p, uint32_t n) {
    if (mock_bten_regs[0x44] != 0x80u) return; /* chip powered off */
    if (mock_host_baud != mock_chip_baud) return; /* baud mismatch -> silent */
    if (n < 4 || p[0] != 0x01) return;
    uint16_t op = (uint16_t)(p[1] | (p[2] << 8));
    if (op == 0xfc48 && n >= 5) {
        if (!mock_chip_ignore_fc48 && p[4] == QCA_BAUDRATE_3200000) {
            mock_chip_baud = 3200000u;
        }
        return;
    }
    if (op == 0xfc00 && n >= 5) {
        uint8_t sub = p[4];
        if (sub == 0x19) {
            uint8_t ev[21] = {
                0x04, 0x0e, 0x12, 0x01, 0x00, 0xfc, 0x00, 0x19, 0x00,
                0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x02, 0x21, 0x40
            };
            q_push(ev, sizeof(ev));
        } else if (sub == 0x1e && n >= 6) {
            uint8_t slen = p[5];
            assert(n == (uint32_t)(6u + slen));
            if (mock_patch_rx_len < 6000u) {
                memcpy(mock_patch_rx + mock_patch_rx_len, p + 6, slen);
                mock_patch_rx_len += slen;
                mock_patch_segs++;
                if (slen < 243u || mock_patch_rx_len == 6000u) {
                    uint8_t ev[8] = { 0x04, 0x0e, 0x05, 0x01, 0x00, 0xfc, 0x00, 0x1e };
                    q_push(ev, sizeof(ev));
                }
            } else {
                memcpy(mock_nvm_rx + mock_nvm_rx_len, p + 6, slen);
                mock_nvm_rx_len += slen;
                mock_nvm_segs++;
                uint8_t ev[8] = { 0x04, 0x0e, 0x05, 0x01, 0x00, 0xfc, 0x00, 0x1e };
                q_push(ev, sizeof(ev));
            }
        } else if (sub == 0x23) {
            uint8_t ev[11] = { 0x04, 0x0e, 0x08, 0x01, 0x00, 0xfc, 0x00, 0x23, 0x00, 0x00, 0x2a };
            q_push(ev, sizeof(ev));
        } else if (sub == 0x20) {
            const char *lbl = "GANGES-20-TEST";
            uint8_t ev[32] = { 0x04, 0x0e, (uint8_t)(6 + strlen(lbl)), 0x01, 0x00, 0xfc, 0x00, 0x20, (uint8_t)strlen(lbl) };
            memcpy(ev + 9, lbl, strlen(lbl));
            q_push(ev, (uint32_t)(9 + strlen(lbl)));
        }
    } else if (op == 0xfc17) {
        uint8_t ev[7] = { 0x04, 0x0e, 0x04, 0x01, 0x17, 0xfc, 0x00 };
        q_push(ev, sizeof(ev));
    } else if (op == 0x0c03) {
        uint8_t ev[7] = { 0x04, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00 };
        q_push(ev, sizeof(ev));
    } else if (op == 0x1001) {
        uint8_t ev[15] = { 0x04, 0x0e, 0x0c, 0x01, 0x01, 0x10, 0x00, 13, 0x00, 0x20, 13, 0x1d, 0x00, 0x02, 0x00 };
        q_push(ev, sizeof(ev));
    } else if (op == 0x1009) {
        uint8_t ev[13] = { 0x04, 0x0e, 0x0a, 0x01, 0x09, 0x10, 0x00, 0x66, 0x55, 0x44, 0x33, 0x22, 0x12 };
        q_push(ev, sizeof(ev));
    } else if (op == 0xfc08) {
        mock_got_preshutdown = true;
        uint8_t ev[7] = { 0x04, 0x0e, 0x04, 0x01, 0x08, 0xfc, 0x00 };
        q_push(ev, sizeof(ev));
    }
}

static vm_offset_t ml_io_map(vm_offset_t phys, vm_size_t sz) {
    (void)sz;
    if (phys == REDWOOD_BT_ARB_CORE_PHYS) return (vm_offset_t)mock_arb_core;
    if (phys == REDWOOD_BT_ARB_CNFG_PHYS) return (vm_offset_t)mock_arb_cnfg;
    if (phys == REDWOOD_BT_ARB_OBSERVER_PHYS) return (vm_offset_t)mock_arb_obs;
    if (phys == REDWOOD_BT_ARB_CHNLS_PHYS + REDWOOD_BT_ARB_CHNL_STRIDE * 629u) return (vm_offset_t)mock_arb_chnl_bten;
    if (phys == REDWOOD_BT_TLMM_PHYS) return (vm_offset_t)mock_tlmm;
    if (phys == REDWOOD_BT_GCC_PHYS) return (vm_offset_t)mock_gcc;
    if (phys == REDWOOD_BT_SE14_PHYS) return (vm_offset_t)mock_se14;
    return 0;
}

/* Intercept mmio_rd32 / mmio_wr32 by renaming real ones inside body_mock */
static uint32_t mock_mmio_rd32(vm_offset_t addr);
static void mock_mmio_wr32(vm_offset_t addr, uint32_t val);

#define mmio_rd32 mock_mmio_rd32
#define mmio_wr32 mock_mmio_wr32
''' + body_mock.replace("static inline uint32_t\nmmio_rd32(", "static inline uint32_t\nunused_mmio_rd32(").replace("static inline void\nmmio_wr32(", "static inline void\nunused_mmio_wr32(") + r'''
#undef mmio_rd32
#undef mmio_wr32

static uint32_t mock_mmio_rd32(vm_offset_t addr) {
    if (addr >= (vm_offset_t)mock_se14 && addr < (vm_offset_t)mock_se14 + sizeof(mock_se14)) {
        uint32_t off = (uint32_t)(addr - (vm_offset_t)mock_se14);
        if (off == SE_GENI_RX_FIFO_STATUS) {
            uint32_t avail = q_used();
            if (avail == 0) return 0;
            uint32_t words = (avail + 3u) / 4u;
            uint32_t rem = avail % 4u;
            return words | (1u << 31) | ((rem ? rem : 4u) << 28);
        }
        if (off == SE_GENI_RX_FIFO) {
            uint32_t w = 0;
            for (unsigned k = 0; k < 4u && q_used() > 0; k++) {
                w |= (uint32_t)mock_rx_q[mock_rx_head++ % sizeof(mock_rx_q)] << (8u * k);
            }
            return w;
        }
    }
    return *(volatile uint32_t *)addr;
}

static void mock_mmio_wr32(vm_offset_t addr, uint32_t val) {
    /* SPMI Observer read */
    if (addr >= (vm_offset_t)mock_arb_obs && addr < (vm_offset_t)mock_arb_obs + sizeof(mock_arb_obs)) {
        uint32_t off = (uint32_t)(addr - (vm_offset_t)mock_arb_obs);
        if ((off & 0x1fu) == CH_COMMAND) {
            uint32_t ch_base = off & ~0x1fu;
            uint8_t reg = (uint8_t)((val >> 4) & 0xffu);
            uint32_t cnt = (val & 7u) + 1u;
            uint32_t d0 = 0, d1 = 0;
            for (uint32_t i = 0; i < cnt; i++) {
                uint8_t b = mock_bten_regs[(reg + i) & 0xffu];
                if (i < 4u) d0 |= (uint32_t)b << (8u * i);
                else d1 |= (uint32_t)b << (8u * (i - 4u));
            }
            *(uint32_t *)(mock_arb_obs + ch_base + OBS_DATA0) = d0;
            *(uint32_t *)(mock_arb_obs + ch_base + OBS_DATA1) = d1;
            *(uint32_t *)(mock_arb_obs + ch_base + CH_STATUS) = STATUS_DONE;
        }
        return;
    }
    /* SPMI BT_EN write channel */
    if (addr >= (vm_offset_t)mock_arb_chnl_bten && addr < (vm_offset_t)mock_arb_chnl_bten + sizeof(mock_arb_chnl_bten)) {
        uint32_t off = (uint32_t)(addr - (vm_offset_t)mock_arb_chnl_bten);
        *(uint32_t *)(mock_arb_chnl_bten + off) = val;
        if (off == CH_COMMAND) {
            uint8_t reg = (uint8_t)((val >> 4) & 0xffu);
            uint8_t wv = (uint8_t)(*(uint32_t *)(mock_arb_chnl_bten + CH_WDATA0) & 0xffu);
            if (reg == 0x41u) mock_r41_written = true;
            mock_bten_regs[reg] = wv;
            if (reg == 0x44u && wv == 0x00u) {
                /* Chip reset when BT_EN lowered */
                mock_chip_baud = 115200u;
                mock_rx_head = mock_rx_tail = 0;
                mock_patch_rx_len = mock_patch_segs = 0;
                mock_nvm_rx_len = mock_nvm_segs = 0;
            }
            *(uint32_t *)(mock_arb_chnl_bten + CH_STATUS) = STATUS_DONE;
        }
        return;
    }
    /* TLMM */
    if (addr >= (vm_offset_t)mock_tlmm && addr < (vm_offset_t)mock_tlmm + sizeof(mock_tlmm)) {
        uint32_t off = (uint32_t)(addr - (vm_offset_t)mock_tlmm);
        if (off / 0x1000u == REDWOOD_BT_GPIO_SW_CTRL) mock_gpio18_written = true;
        *(uint32_t *)(mock_tlmm + off) = val;
        return;
    }
    /* GCC RCG update clears bit 0 immediately and updates mock_host_baud */
    if (addr >= (vm_offset_t)mock_gcc && addr < (vm_offset_t)mock_gcc + sizeof(mock_gcc)) {
        uint32_t off = (uint32_t)(addr - (vm_offset_t)mock_gcc);
        if (off == REDWOOD_BT_GCC_QUP2_S6_RCG) val &= ~1u;
        *(uint32_t *)(mock_gcc + off) = val;
        if (off == REDWOOD_BT_GCC_QUP2_S6_RCG) {
            uint32_t m = *(uint32_t *)(mock_gcc + REDWOOD_BT_GCC_QUP2_S6_RCG + 8u);
            mock_host_baud = (m == 128u) ? 3200000u : 115200u;
        }
        return;
    }
    /* GENI SE14 */
    if (addr >= (vm_offset_t)mock_se14 && addr < (vm_offset_t)mock_se14 + sizeof(mock_se14)) {
        uint32_t off = (uint32_t)(addr - (vm_offset_t)mock_se14);
        *(uint32_t *)(mock_se14 + off) = val;
        if (off == SE_UART_TX_TRANS_LEN) {
            mock_tx_expect = val;
            mock_tx_have = 0;
        } else if (off == SE_GENI_TX_FIFO) {
            for (unsigned k = 0; k < 4u && mock_tx_have < mock_tx_expect; k++) {
                mock_tx_acc[mock_tx_have++] = (uint8_t)(val >> (8u * k));
            }
            if (mock_tx_have >= mock_tx_expect) {
                *(uint32_t *)(mock_se14 + SE_GENI_M_IRQ_STATUS) = GENI_IRQ_CMD_DONE;
                mock_chip_handle_cmd(mock_tx_acc, mock_tx_expect);
            }
        } else if (off == SE_GENI_M_IRQ_CLEAR) {
            *(uint32_t *)(mock_se14 + SE_GENI_M_IRQ_STATUS) &= ~val;
        } else if (off == SE_GENI_S_IRQ_CLEAR) {
            *(uint32_t *)(mock_se14 + SE_GENI_S_IRQ_STATUS) &= ~val;
        }
        return;
    }
}

/* Build a valid FAT16 image with /image/gngbtfw20.mbn (6000 B across 3 clusters) and /image/gngbtnv20.b2a */
static uint8_t expected_mbn[6000];
static uint8_t expected_nvm[55];

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static void build_mock_fat16(void) {
    memset(mock_fat_img, 0, sizeof(mock_fat_img));
    /* BPB: bps=512, spc=4 (csz=2048), res=1, nfats=1, rde=64 (root_sec=4), tot16=256, spf16=2
     * Note: put tot32=20000 (>4085 clusters) so FAT16 is selected per MS FAT spec! */
    put16(mock_fat_img + 11, 512u);
    mock_fat_img[13] = 4u;
    put16(mock_fat_img + 14, 1u);
    mock_fat_img[16] = 1u;
    put16(mock_fat_img + 17, 64u);
    put16(mock_fat_img + 22, 32u); /* 32 sectors FAT = 16384 B = 8192 entries */
    put32(mock_fat_img + 32, 20000u);
    mock_fat_img[510] = 0x55u;
    mock_fat_img[511] = 0xaau;

    uint32_t fat_off = 1u * 512u;
    uint32_t root_off = fat_off + 32u * 512u;
    uint32_t data_off = root_off + 4u * 512u; /* cluster 2 starts here */
    uint32_t csz = 2048u;

    /* FAT chain:
     * clus 2: /image dir (EOC)
     * clus 3 -> 4 -> 5: gngbtfw20.mbn (6000 B across 3 clusters)
     * clus 6: gngbtnv20.b2a (55 B) */
    put16(mock_fat_img + fat_off + 2 * 2, 0xffffu);
    put16(mock_fat_img + fat_off + 3 * 2, 4u);
    put16(mock_fat_img + fat_off + 4 * 2, 5u);
    put16(mock_fat_img + fat_off + 5 * 2, 0xffffu);
    put16(mock_fat_img + fat_off + 6 * 2, 0xffffu);

    /* Root dir entry 0: IMAGE (dir, clus 2) */
    memcpy(mock_fat_img + root_off, "IMAGE      ", 11);
    mock_fat_img[root_off + 11] = 0x10u;
    put16(mock_fat_img + root_off + 26, 2u);

    /* /image/ dir at cluster 2 */
    uint8_t *idir = mock_fat_img + data_off;
    /* LFN + SFN for gngbtfw20.mbn (name length > 8 -> LFN!) */
    const char *lfn1 = "gngbtfw20.mbn";
    static const uint8_t lfn_offs[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
    idir[0] = 0x41u;
    idir[11] = 0x0fu;
    for (unsigned i = 0; i < 13u; i++) put16(idir + lfn_offs[i], (uint16_t)lfn1[i]);
    memcpy(idir + 32, "GNGBTF~1MBN", 11);
    idir[32 + 11] = 0x20u;
    put16(idir + 32 + 26, 3u);
    put32(idir + 32 + 28, sizeof(expected_mbn));

    /* LFN + SFN for gngbtnv20.b2a */
    const char *lfn2 = "gngbtnv20.b2a";
    idir[64 + 0] = 0x41u;
    idir[64 + 11] = 0x0fu;
    for (unsigned i = 0; i < 13u; i++) put16(idir + 64 + lfn_offs[i], (uint16_t)lfn2[i]);
    memcpy(idir + 96, "GNGBTN~1B2A", 11);
    idir[96 + 11] = 0x20u;
    put16(idir + 96 + 26, 6u);
    put32(idir + 96 + 28, sizeof(expected_nvm));

    /* Populate gngbtfw20.mbn with valid ELF header + deterministic payload */
    memset(expected_mbn, 0, sizeof(expected_mbn));
    expected_mbn[0] = 0x7fu; expected_mbn[1] = 'E'; expected_mbn[2] = 'L'; expected_mbn[3] = 'F';
    expected_mbn[4] = 1u; expected_mbn[5] = 1u; expected_mbn[6] = 1u;
    for (uint32_t i = 16u; i < sizeof(expected_mbn); i++) expected_mbn[i] = (uint8_t)((i * 37u + 11u) & 0xffu);
    memcpy(mock_fat_img + data_off + (3u - 2u) * csz, expected_mbn, sizeof(expected_mbn));

    /* Populate gngbtnv20.b2a with direct TLV type 2 + Tag 2/17/27 */
    memset(expected_nvm, 0, sizeof(expected_nvm));
    uint32_t inner = (12u + 6u) + (12u + 4u) + (12u + 1u); /* 47 B -> total 51 B */
    put32(expected_nvm + 0, (inner << 8) | QCA_TLV_TYPE_NVM);
    uint8_t *t = expected_nvm + 4;
    put16(t + 0, QCA_EDL_TAG_ID_BD_ADDR); put16(t + 2, 6u);
    t[12] = 0x10; t[13] = 0x20; t[14] = 0x30; t[15] = 0x40; t[16] = 0x50; t[17] = 0x60;
    t += 18;
    put16(t + 0, QCA_EDL_TAG_ID_HCI); put16(t + 2, 4u);
    t[12] = 0x80; t[13] = 0x00; t[14] = 0x01; t[15] = 0x00;
    t += 16;
    put16(t + 0, QCA_EDL_TAG_ID_DEEP_SLEEP); put16(t + 2, 1u);
    t[12] = 0x01;
    memcpy(mock_fat_img + data_off + (6u - 2u) * csz, expected_nvm, sizeof(expected_nvm));
}

static void init_mock_hw(void) {
    memset(mock_arb_core, 0, sizeof(mock_arb_core));
    memset(mock_arb_cnfg, 0, sizeof(mock_arb_cnfg));
    memset(mock_arb_obs, 0, sizeof(mock_arb_obs));
    memset(mock_arb_chnl_bten, 0, sizeof(mock_arb_chnl_bten));
    memset(mock_tlmm, 0, sizeof(mock_tlmm));
    memset(mock_gcc, 0, sizeof(mock_gcc));
    memset(mock_se14, 0, sizeof(mock_se14));
    memset(mock_bten_regs, 0, sizeof(mock_bten_regs));
    mock_r41_written = false;
    mock_gpio18_written = false;
    mock_got_preshutdown = false;
    mock_chip_baud = 115200u;
    mock_host_baud = 115200u;
    mock_rx_head = mock_rx_tail = 0;
    mock_patch_rx_len = mock_patch_segs = 0;
    mock_nvm_rx_len = mock_nvm_segs = 0;

    /* Match exact trial-108 NX789J hardware truth */
    *(uint32_t *)(mock_arb_core + ARB_VERSION) = 0x70020000u;
    *(uint32_t *)(mock_arb_core + ARB_FEATURES) = 896u;
    *(uint32_t *)(mock_arb_core + ARB_CHANNEL(629u)) = (0x58au << 8);
    *(uint32_t *)(mock_arb_cnfg + ARB_OWNER(629u)) = 0u; /* APSS */
    mock_bten_regs[0x04] = 0x10u; /* GPIO */
    mock_bten_regs[0x05] = 0x13u; /* MV_VIN3 */
    mock_bten_regs[0x40] = 0x01u;
    mock_bten_regs[0x41] = 0x02u; /* NX789J DIG_VIN_CTL = 0x02 */
    mock_bten_regs[0x42] = 0x04u;
    mock_bten_regs[0x44] = 0x00u; /* BT_EN initially LOW */
    mock_bten_regs[0x46] = 0x80u;

    for (unsigned g = 24u; g <= 27u; g++) *(uint32_t *)(mock_tlmm + 0x1000u * g) = 0x1u;
    *(uint32_t *)(mock_tlmm + 0x1000u * 18u + 4u) = 0x0u;

    *(uint32_t *)(mock_gcc + REDWOOD_BT_GCC_QUP_VOTE) = 0xf10000u;
    *(uint32_t *)(mock_gcc + REDWOOD_BT_GCC_QUP2_S6_RCG + 4u) = 0x100000u; /* bit 20 HW_CLK_CTRL */

    *(uint32_t *)(mock_se14 + SE_GENI_FW_REVISION_RO) = 0x206u; /* proto 2 = UART */
    *(uint32_t *)(mock_se14 + SE_HW_PARAM_0) = 0x203029e4u;     /* txd=48 */
    *(uint32_t *)(mock_se14 + SE_HW_PARAM_1) = 0x20304800u;     /* rxd=48 */
}

int main(void) {
    build_mock_fat16();
    init_mock_hw();

    /* Case 1: Boot Stage 1 zero-write invariant */
    redwood_bt_init();
    assert(g_bt.state == REDWOOD_BT_STATE_IDLE);
    assert(mock_spmi_lock_ops == 0 && mock_bten_regs[0x44] == 0x00u);

    /* Case 2: Full Stage 2 bring-up at 3.2 Mbps (mode=1) */
    mock_chip_ignore_fc48 = false;
    bt_stage2_worker((void *)(uintptr_t)REDWOOD_BT_CTL_UP_FAST, 0);
    assert(g_bt.state == REDWOOD_BT_STATE_READY && g_bt.last_err == 0);
    assert(g_bt.baud_active == 3200000u && g_bt.baud_fallback_115200 == false);
    assert(g_bt.tx_fifo_depth == 48u && g_bt.rx_fifo_depth == 48u);
    assert(strcmp(g_bt.patch_name, "gngbtfw20.mbn") == 0 && g_bt.patch_bytes == sizeof(expected_mbn));
    assert(mock_patch_rx_len == sizeof(expected_mbn) && memcmp(mock_patch_rx, expected_mbn, sizeof(expected_mbn)) == 0);
    assert(strcmp(g_bt.nvm_name, "gngbtnv20.b2a") == 0 && g_bt.nvm_bytes == sizeof(expected_nvm));
    assert(g_bt.nvm_info.new_hci_baud == QCA_BAUDRATE_3200000 && g_bt.nvm_info.new_hci_flags == 0x00);
    assert(g_bt.nvm_info.new_ds_flags == 0x00);
    assert(g_bt.hci_reset_ok && g_bt.local_ver_ok && g_bt.local_ver.manufacturer == 0x001du);
    assert(g_bt.bdaddr_ok && g_bt.bdaddr_disp[0] == 0x12u && g_bt.bdaddr_disp[5] == 0x66u);
    assert(strcmp(g_bt.build_info, "GANGES-20-TEST") == 0);
    assert(mock_r41_written == false && mock_bten_regs[0x41] == 0x02u); /* 0x41 NEVER clobbered! */
    assert(mock_gpio18_written == false);                               /* SW_CTRL NEVER written! */
    assert(g_bt.shared_rails_touched == 0u);                            /* s7i NEVER touched! */
    assert(mock_spmi_lock_ops > 0 && mock_spmi_lock_depth == 0);        /* SPMI lock balanced */
    assert(redwood_bt_is_ready());
    uint8_t bd[6];
    assert(redwood_bt_get_bdaddr(bd) && bd[0] == 0x12u && bd[5] == 0x66u);

    /* Case 3: Clean power-down (BT_EN LOW only, TLMM restored, pre-shutdown sent, 0x41 preserved) */
    assert(bt_power_down_locked(true) == 0);
    assert(mock_got_preshutdown == true);
    assert(g_bt.state == REDWOOD_BT_STATE_OFF && mock_bten_regs[0x44] == 0x00u);
    assert(mock_bten_regs[0x41] == 0x02u && mock_r41_written == false);
    for (unsigned g = 24u; g <= 27u; g++) assert(*(uint32_t *)(mock_tlmm + 0x1000u * g) == 0x1u);

    /* Case 4: Peach no-0xFC48 ROM quirk -> automatic BT_EN recovery & full download at 115200 bps */
    mock_chip_ignore_fc48 = true;
    bt_stage2_worker((void *)(uintptr_t)REDWOOD_BT_CTL_UP_FAST, 0);
    assert(g_bt.state == REDWOOD_BT_STATE_READY && g_bt.last_err == 0);
    assert(g_bt.baud_active == 115200u && g_bt.baud_fallback_115200 == true);
    assert(g_bt.nvm_info.new_hci_baud == QCA_BAUDRATE_115200);
    assert(mock_patch_rx_len == sizeof(expected_mbn) && memcmp(mock_patch_rx, expected_mbn, sizeof(expected_mbn)) == 0);
    assert(mock_r41_written == false && g_bt.shared_rails_touched == 0u);

    /* Case 5: IRQ-off / panic redwood_bt_quiesce() -> ZERO sleeps, ZERO blocking locks, BT_EN=0 */
    int spmi_ops_before = mock_spmi_lock_ops;
    int mtx_ops_before = mock_mtx_lock_ops;
    int sleeps_before = mock_sleep_calls;
    mock_irqs_enabled = false;
    redwood_bt_quiesce();
    assert(mock_sleep_calls == sleeps_before);     /* ZERO sleep in panic context */
    assert(mock_mtx_lock_ops == mtx_ops_before);   /* ZERO mutex in panic context */
    assert(mock_spmi_lock_ops == spmi_ops_before); /* ZERO spinlock in single-CPU panic context */
    assert(mock_bten_regs[0x44] == 0x00u && mock_bten_regs[0x41] == 0x02u);
    assert(g_bt.state == REDWOOD_BT_STATE_OFF && g_bt.shared_rails_touched == 0u);
    for (unsigned g = 24u; g <= 27u; g++) assert(*(uint32_t *)(mock_tlmm + 0x1000u * g) == 0x1u);

    /* Cleanup FAT buffers for clean LeakSanitizer exit */
    free(g_bt_fat.fat_raw);
    free(g_bt_fat.dir_buf);

    printf("[PASS] Suite 2 FAT16 streaming + Stage 2 mock HW (3.2M + Peach fallback + poweroff + panic quiesce, ASan+UBSan clean)\n");
    return 0;
}
'''
    run_c_test("stage2_mock", code)


if __name__ == "__main__":
    test_static_redlines()
    test_suite_protocol_and_policy()
    test_suite_fat_and_stage2_mock()
    print("ALL_BT_STAGE2_HOST_TESTS_PASS")
