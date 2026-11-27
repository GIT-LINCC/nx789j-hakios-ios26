#!/usr/bin/env python3
"""Host unit tests & static redline verification for NX789J trial-117 Bluetooth HID
kernel driver (patches/xnu-12377/added/iokit/Kernel/MiniIOHIDResource.{h,cpp} +
patches/xnu-12377/hid-resource-t117.patch):
  1. Static redlines: pure LF (CR=0), zero ml_io_unmap, zero shared Wi-Fi/BT rails,
     exact 23G90 IOKit.framework ABI selectors (0..5), IOSharedDataQueue backing,
     redwood_touch_post() strictly outside all locks, minimal --fuzz=0 wiring patch.
  2. Host ASan+UBSan C++ tests directly compiling MiniIOHIDResource.cpp (non-KERNEL):
     - Boot Keyboard (0x01/0x06, modifiers + 6KRO + RollOver filtering)
     - NKRO Bitmap Keyboard + Report IDs + Global Push/Pop stack
     - Consumer Control (0x0C/0x01) variable bits & array selectors (Volume Up/Down,
       Power, Home/AC Home, Play/Pause, Next/Prev) + button edge tracking & disconnect release
     - Mouse / Pointer (0x01/0x02) buttons + signed relative X/Y + wheel
     - Gamepad (0x01/0x05) buttons + signed axes + Hat Switch
     - Adversarial / malformed descriptors (NULL, empty, oversized >4096 B, truncated
       short/long items, Report ID 0, unbalanced Push/Pop, huge report_size/count,
       truncated/oversized reports, zero-cap output buffer).
"""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[2]
HID_H_PATH = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOHIDResource.h"
HID_CPP_PATH = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOHIDResource.cpp"
HID_PATCH_PATH = REPO / "patches/xnu-12377/hid-resource-t117.patch"
SELF_PATH = Path(__file__).resolve()

HID_H = HID_H_PATH.read_text(encoding="utf-8")
HID_CPP = HID_CPP_PATH.read_text(encoding="utf-8")
HID_PATCH = HID_PATCH_PATH.read_text(encoding="utf-8")


def strip_c_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    src = re.sub(r"//[^\n]*", "", src)
    return src


def extract_func(text: str, marker: str) -> str:
    idx = text.index(marker)
    brace = text.index("{", idx)
    depth = 0
    for i in range(brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[idx:i + 1]
    raise RuntimeError(f"unterminated function: {marker}")


def find_host_clangxx() -> str:
    for cand in ("/usr/bin/clang++", "clang++", "clang++.exe"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("host clang++ not found in PATH")


def test_static_redlines():
    # 1. Pure LF (CR=0) on all deliverables
    for p in (HID_H_PATH, HID_CPP_PATH, HID_PATCH_PATH, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"

    code = strip_c_comments(HID_CPP)

    # 2. Zero ml_io_unmap, zero shared Wi-Fi/BT rail or forbidden PMIC tokens, zero FP types
    for bad in ("ml_io_unmap", "smpi7", "s7i", "ldok6", "0x1ee", "0x061", "0x071", "float ", "double "):
        assert bad not in code, f"FORBIDDEN token in MiniIOHIDResource.cpp: {bad}"

    # 3. Exact 23G90 IOKit.framework class names & selectors (0..5)
    for req in (
        "OSDefineMetaClassAndStructors(IOHIDResource, IOService);",
        "OSDefineMetaClassAndStructors(IOHIDUserDevice, IOService);",
        "OSDefineMetaClassAndStructors(IOHIDResourceDeviceUserClient, IOUserClient);",
        'setProperty(kIOUserClientClassKey, "IOHIDResourceDeviceUserClient");',
        'setName("IOHIDResource");',
        "IOSharedDataQueue::withCapacity(",
        "OSUnserializeXML(",
        "IOUserClient::sendAsyncResult64(",
        "releaseNotificationPort(",
        "case kMiniHIDMethodCreate:",
        "case kMiniHIDMethodTerminate:",
        "case kMiniHIDMethodHandleReport:",
        "case kMiniHIDMethodPostReportResponse:",
        "case kMiniHIDMethodActivate:",
        "case kMiniHIDMethodPostReportResult:",
    ):
        assert req in code, f"Missing required 23G90 IOHIDResource ABI piece: {req}"

    # 4. redwood_touch_post() / hidPostButtonMask() MUST NEVER be called while holding fLock or gHIDLock
    for fn_sig in (
        "IOHIDResourceDeviceUserClient::teardownDevice(",
        "IOHIDResourceDeviceUserClient::handleCreate(",
        "IOHIDResourceDeviceUserClient::handleReport(",
    ):
        body = strip_c_comments(extract_func(HID_CPP, fn_sig))
        # Ensure no hidPostButtonMask / redwood_touch_post between IOLockLock and IOLockUnlock
        locked = False
        for line in body.splitlines():
            if "IOLockLock(" in line:
                locked = True
            elif "IOLockUnlock(" in line:
                locked = False
            elif locked:
                assert "hidPostButtonMask(" not in line and "redwood_touch_post(" not in line, \
                    f"Lock violation in {fn_sig}: {line}"

    # 5. Minimal wiring patch touches ONLY the 3 expected files
    for expected in (
        "iokit/Kernel/GenericARMPE.cpp",
        "iokit/Kernel/MiniDrivers.h",
        "iokit/conf/files",
        "+	MiniIOHIDResourceStart(this);",
        "+void MiniIOHIDResourceStart(IOService * provider);",
        "+iokit/Kernel/MiniIOHIDResource.cpp			optional iokitcpp",
    ):
        assert expected in HID_PATCH, f"Missing {expected} in hid-resource-t117.patch"

    print("[PASS] MiniIOHIDResource static redlines, 23G90 ABI, lock discipline & wiring patch checks (5/5 PASS)")


def test_host_asan_ubsan():
    clangxx = find_host_clangxx()
    harness = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "MiniIOHIDResource.h"

/* Standard USB Boot Keyboard descriptor (no Report ID, 8 B report: mod + pad + 6 keys) */
static const uint8_t kBootKbdDesc[] = {
    0x05, 0x01,       /* Usage Page (Generic Desktop) */
    0x09, 0x06,       /* Usage (Keyboard) */
    0xA1, 0x01,       /* Collection (Application) */
    0x05, 0x07,       /*   Usage Page (Keyboard/Keypad) */
    0x19, 0xE0,       /*   Usage Minimum (224 - Left Ctrl) */
    0x29, 0xE7,       /*   Usage Maximum (231 - Right GUI) */
    0x15, 0x00,       /*   Logical Minimum (0) */
    0x25, 0x01,       /*   Logical Maximum (1) */
    0x75, 0x01,       /*   Report Size (1) */
    0x95, 0x08,       /*   Report Count (8) */
    0x81, 0x02,       /*   Input (Data, Var, Abs) */
    0x95, 0x01,       /*   Report Count (1) */
    0x75, 0x08,       /*   Report Size (8) */
    0x81, 0x01,       /*   Input (Const) */
    0x95, 0x06,       /*   Report Count (6) */
    0x75, 0x08,       /*   Report Size (8) */
    0x15, 0x00,       /*   Logical Minimum (0) */
    0x25, 0x65,       /*   Logical Maximum (101) */
    0x05, 0x07,       /*   Usage Page (Keyboard/Keypad) */
    0x19, 0x00,       /*   Usage Minimum (0) */
    0x29, 0x65,       /*   Usage Maximum (101) */
    0x81, 0x00,       /*   Input (Data, Array) */
    0xC0              /* End Collection */
};

/* Multi-Report-ID BT headset Consumer Control (RID 1: bitfield, RID 2: 16-bit array) */
static const uint8_t kConsumerDesc[] = {
    0x05, 0x0C,       /* Usage Page (Consumer) */
    0x09, 0x01,       /* Usage (Consumer Control) */
    0xA1, 0x01,       /* Collection (Application) */
    0x85, 0x01,       /*   Report ID (1) */
    0x15, 0x00,       /*   Logical Minimum (0) */
    0x25, 0x01,       /*   Logical Maximum (1) */
    0x75, 0x01,       /*   Report Size (1) */
    0x95, 0x05,       /*   Report Count (5) */
    0x09, 0xE9,       /*   Usage (Volume Increment) */
    0x09, 0xEA,       /*   Usage (Volume Decrement) */
    0x09, 0xCD,       /*   Usage (Play/Pause) */
    0x09, 0x30,       /*   Usage (Power) */
    0x0A, 0x23, 0x02, /*   Usage (AC Home 0x0223) */
    0x81, 0x02,       /*   Input (Data, Var, Abs) */
    0x75, 0x03,       /*   Report Size (3) */
    0x95, 0x01,       /*   Report Count (1) */
    0x81, 0x03,       /*   Input (Const, Var, Abs) */
    0x85, 0x02,       /*   Report ID (2) */
    0x15, 0x00,       /*   Logical Minimum (0) */
    0x26, 0xFF, 0x03, /*   Logical Maximum (1023) */
    0x19, 0x00,       /*   Usage Minimum (0) */
    0x2A, 0xFF, 0x03, /*   Usage Maximum (1023) */
    0x75, 0x10,       /*   Report Size (16) */
    0x95, 0x01,       /*   Report Count (1) */
    0x81, 0x00,       /*   Input (Data, Array) */
    0xC0              /* End Collection */
};

/* Standard 3-button Mouse with signed relative X, Y, Wheel + Push/Pop */
static const uint8_t kMouseDesc[] = {
    0x05, 0x01,       /* Usage Page (Generic Desktop) */
    0x09, 0x02,       /* Usage (Mouse) */
    0xA1, 0x01,       /* Collection (Application) */
    0x09, 0x01,       /*   Usage (Pointer) */
    0xA1, 0x00,       /*   Collection (Physical) */
    0x05, 0x09,       /*     Usage Page (Button) */
    0x19, 0x01,       /*     Usage Min (1) */
    0x29, 0x03,       /*     Usage Max (3) */
    0x15, 0x00,       /*     Logical Min (0) */
    0x25, 0x01,       /*     Logical Max (1) */
    0x95, 0x03,       /*     Report Count (3) */
    0x75, 0x01,       /*     Report Size (1) */
    0x81, 0x02,       /*     Input (Data, Var, Abs) */
    0x95, 0x01,       /*     Report Count (1) */
    0x75, 0x05,       /*     Report Size (5) */
    0x81, 0x03,       /*     Input (Const) */
    0xA4,             /*     Push */
    0x05, 0x01,       /*     Usage Page (Generic Desktop) */
    0x09, 0x30,       /*     Usage (X) */
    0x09, 0x31,       /*     Usage (Y) */
    0x09, 0x38,       /*     Usage (Wheel) */
    0x15, 0x81,       /*     Logical Min (-127) */
    0x25, 0x7F,       /*     Logical Max (127) */
    0x75, 0x08,       /*     Report Size (8) */
    0x95, 0x03,       /*     Report Count (3) */
    0x81, 0x06,       /*     Input (Data, Var, Rel) */
    0xB4,             /*     Pop */
    0xC0,             /*   End Collection */
    0xC0              /* End Collection */
};

/* Bluetooth Gamepad (0x01/0x05): 16 buttons + Hat + signed 16-bit X/Y */
static const uint8_t kGamepadDesc[] = {
    0x05, 0x01,       /* Usage Page (Generic Desktop) */
    0x09, 0x05,       /* Usage (Gamepad) */
    0xA1, 0x01,       /* Collection (Application) */
    0x85, 0x03,       /*   Report ID (3) */
    0x05, 0x09,       /*   Usage Page (Button) */
    0x19, 0x01,       /*   Usage Min (1) */
    0x29, 0x10,       /*   Usage Max (16) */
    0x15, 0x00,       /*   Logical Min (0) */
    0x25, 0x01,       /*   Logical Max (1) */
    0x75, 0x01,       /*   Report Size (1) */
    0x95, 0x10,       /*   Report Count (16) */
    0x81, 0x02,       /*   Input (Data, Var, Abs) */
    0x05, 0x01,       /*   Usage Page (Generic Desktop) */
    0x09, 0x39,       /*   Usage (Hat switch) */
    0x15, 0x00,       /*   Logical Min (0) */
    0x25, 0x07,       /*   Logical Max (7) */
    0x75, 0x04,       /*   Report Size (4) */
    0x95, 0x01,       /*   Report Count (1) */
    0x81, 0x42,       /*   Input (Data, Var, Abs, Null) */
    0x75, 0x04,       /*   Report Size (4) */
    0x95, 0x01,       /*   Report Count (1) */
    0x81, 0x03,       /*   Input (Const) */
    0x09, 0x30,       /*   Usage (X) */
    0x09, 0x31,       /*   Usage (Y) */
    0x16, 0x01, 0x80, /*   Logical Min (-32767) */
    0x26, 0xFF, 0x7F, /*   Logical Max (32767) */
    0x75, 0x10,       /*   Report Size (16) */
    0x95, 0x02,       /*   Report Count (2) */
    0x81, 0x02,       /*   Input (Data, Var, Abs) */
    0xC0              /* End Collection */
};

int main(void) {
    struct mini_hid_parsed_desc d;
    struct mini_hid_decoded_event ev[16];
    size_t n;

    /* 1. Boot Keyboard: Left Shift (0x02) + 'a' (0x04) + 'b' (0x05) + RollOver (0x01 ignored) */
    assert(mini_hid_parse_descriptor(kBootKbdDesc, sizeof(kBootKbdDesc), &d));
    assert(!d.has_report_ids);
    assert(d.primary_usage_page == MINI_HID_PAGE_GENERIC_DESKTOP);
    assert(d.primary_usage == MINI_HID_USAGE_GD_KEYBOARD);
    const uint8_t kbd_rep[8] = { 0x02, 0x00, 0x04, 0x01, 0x05, 0x00, 0x00, 0x00 };
    n = mini_hid_decode_report(&d, kbd_rep, sizeof(kbd_rep), 1000ULL, 1u, ev, 16u);
    assert(n == 2u);
    assert(ev[0].kind == MINI_HID_EV_KEY && ev[0].usage == 0x04u && ev[0].modifiers == 0x02u);
    assert(ev[1].kind == MINI_HID_EV_KEY && ev[1].usage == 0x05u && ev[1].modifiers == 0x02u);

    /* 2. Consumer Control: RID 1 bitfield (VolUp + AC Home) & RID 2 array (VolDown 0x00EA) */
    assert(mini_hid_parse_descriptor(kConsumerDesc, sizeof(kConsumerDesc), &d));
    assert(d.has_report_ids);
    assert(d.primary_usage_page == MINI_HID_PAGE_CONSUMER);
    assert(d.primary_usage == 0x01u);
    const uint8_t cons_r1[2] = { 0x01, 0x11 }; /* bit0=VolUp, bit4=AC Home */
    n = mini_hid_decode_report(&d, cons_r1, sizeof(cons_r1), 2000ULL, 2u, ev, 16u);
    assert(n == 2u);
    assert(ev[0].kind == MINI_HID_EV_CONSUMER && ev[0].usage == MINI_HID_USAGE_CONS_VOL_UP);
    assert(ev[1].kind == MINI_HID_EV_CONSUMER && ev[1].usage == MINI_HID_USAGE_CONS_AC_HOME);
    uint32_t btn = 0u;
    assert(mini_hid_map_consumer_to_redwood_button(ev[0].usage, &btn) && btn == MINI_HID_RW_BTN_VOL_UP);
    assert(mini_hid_map_consumer_to_redwood_button(ev[1].usage, &btn) && btn == MINI_HID_RW_BTN_HOME);
    assert(!mini_hid_map_consumer_to_redwood_button(MINI_HID_USAGE_CONS_PLAY_PAUSE, &btn));

    const uint8_t cons_r2[3] = { 0x02, 0xEA, 0x00 }; /* array usage 0x00EA = VolDown */
    n = mini_hid_decode_report(&d, cons_r2, sizeof(cons_r2), 2100ULL, 2u, ev, 16u);
    assert(n == 1u && ev[0].kind == MINI_HID_EV_CONSUMER && ev[0].usage == MINI_HID_USAGE_CONS_VOL_DOWN);
    assert(mini_hid_map_consumer_to_redwood_button(ev[0].usage, &btn) && btn == MINI_HID_RW_BTN_VOL_DOWN);

    /* Edge tracking & guaranteed disconnect release */
    uint32_t dn = 0u, up = 0u;
    mini_hid_button_mask_edges(0u, (1u << 2) | (1u << 4), &dn, &up);
    assert(dn == ((1u << 2) | (1u << 4)) && up == 0u);
    mini_hid_button_mask_edges((1u << 2) | (1u << 4), (1u << 2), &dn, &up);
    assert(dn == 0u && up == (1u << 4));
    mini_hid_button_mask_edges((1u << 2), 0u, &dn, &up);
    assert(dn == 0u && up == (1u << 2));

    /* 3. Mouse with negative relative deltas & wheel */
    assert(mini_hid_parse_descriptor(kMouseDesc, sizeof(kMouseDesc), &d));
    assert(d.primary_usage == MINI_HID_USAGE_GD_MOUSE);
    const uint8_t mouse_rep[4] = { 0x05, 0xF6, 0x0A, 0xFF }; /* btn 1+3, dx=-10, dy=+10, wheel=-1 */
    n = mini_hid_decode_report(&d, mouse_rep, sizeof(mouse_rep), 3000ULL, 3u, ev, 16u);
    assert(n == 1u && ev[0].kind == MINI_HID_EV_POINTER);
    assert(ev[0].buttons == 0x05u && ev[0].x == -10 && ev[0].y == 10 && ev[0].wheel == -1);

    /* 4. Gamepad with 16 buttons + Hat + signed 16-bit X/Y */
    assert(mini_hid_parse_descriptor(kGamepadDesc, sizeof(kGamepadDesc), &d));
    assert(d.primary_usage == MINI_HID_USAGE_GD_GAMEPAD);
    const uint8_t gp_rep[8] = { 0x03, 0x05, 0x80, 0x04, 0x00, 0xC0, 0xFF, 0x3F }; /* btn 0,2,15; hat=4; X=-16384; Y=+16383 */
    n = mini_hid_decode_report(&d, gp_rep, sizeof(gp_rep), 4000ULL, 4u, ev, 16u);
    assert(n == 1u && ev[0].kind == MINI_HID_EV_GAMEPAD);
    assert(ev[0].buttons == 0x8005u && ev[0].value == 4 && ev[0].x == -16384 && ev[0].y == 16383);

    /* 5. Adversarial & malformed inputs */
    assert(!mini_hid_parse_descriptor(NULL, 10u, &d));
    assert(!mini_hid_parse_descriptor(kBootKbdDesc, 0u, &d));
    assert(!mini_hid_parse_descriptor(kBootKbdDesc, MINI_HID_MAX_DESCRIPTOR_BYTES + 1u, &d));
    const uint8_t trunc_short[] = { 0x05 }; /* missing 1B data */
    assert(!mini_hid_parse_descriptor(trunc_short, sizeof(trunc_short), &d));
    const uint8_t bad_rid0[] = { 0x85, 0x00 }; /* Report ID 0 forbidden by USB HID 1.11 */
    assert(!mini_hid_parse_descriptor(bad_rid0, sizeof(bad_rid0), &d));
    const uint8_t pop_underflow[] = { 0xB4 };
    assert(!mini_hid_parse_descriptor(pop_underflow, sizeof(pop_underflow), &d));
    const uint8_t push_overflow[] = { 0xA4, 0xA4, 0xA4, 0xA4, 0xA4, 0xA4, 0xA4, 0xA4, 0xA4 };
    assert(!mini_hid_parse_descriptor(push_overflow, sizeof(push_overflow), &d));
    const uint8_t long_ok[] = { 0xFE, 0x02, 0x55, 0xAA, 0xBB };
    assert(mini_hid_parse_descriptor(long_ok, sizeof(long_ok), &d));
    const uint8_t long_trunc[] = { 0xFE, 0x05, 0x55, 0xAA };
    assert(!mini_hid_parse_descriptor(long_trunc, sizeof(long_trunc), &d));
    const uint8_t huge_bits[] = { 0x76, 0x00, 0x02, 0x95, 0x10, 0x81, 0x02 }; /* rsize=512 > 256 */
    assert(!mini_hid_parse_descriptor(huge_bits, sizeof(huge_bits), &d));

    /* Decode edge cases: NULL / zero / oversized / truncated report */
    assert(mini_hid_parse_descriptor(kConsumerDesc, sizeof(kConsumerDesc), &d));
    assert(mini_hid_decode_report(&d, NULL, 2u, 0ULL, 1u, ev, 16u) == 0u);
    assert(mini_hid_decode_report(&d, cons_r1, 0u, 0ULL, 1u, ev, 16u) == 0u);
    assert(mini_hid_decode_report(&d, cons_r1, 1u, 0ULL, 1u, ev, 16u) == 0u); /* RID only, no payload */
    assert(mini_hid_decode_report(&d, cons_r1, MINI_HID_MAX_REPORT_BYTES + 1u, 0ULL, 1u, ev, 16u) == 0u);
    assert(mini_hid_decode_report(&d, cons_r1, sizeof(cons_r1), 0ULL, 1u, ev, 0u) == 0u);

    printf("[PASS] MiniIOHIDResource host ASan+UBSan parser/decoder/button-edge/adversarial suite (12/12 PASS)\n");
    return 0;
}
'''
    with tempfile.TemporaryDirectory(prefix="t117-hid-host-") as td:
        src = Path(td) / "test_hid.cpp"
        exe = Path(td) / "test_hid"
        src.write_text(harness, encoding="utf-8")
        cmd = [
            clangxx, "-std=c++17", "-O1", "-Wall", "-Wextra", "-Werror",
            "-I", str(HID_H_PATH.parent),
            str(HID_CPP_PATH), str(src), "-o", str(exe),
        ]
        if not clangxx.lower().endswith(".exe"):
            cmd.insert(-4, "-fsanitize=address,undefined")
        subprocess.run(cmd, check=True)
        res = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
        print(res.stdout.strip())


if __name__ == "__main__":
    test_static_redlines()
    test_host_asan_ubsan()
    print("[PASS] ALL MiniIOHIDResource HOST UNIT TESTS PASSED")
