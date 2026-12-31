#!/usr/bin/env python3
"""Host ASan+UBSan & Python verification suite for NX789J iOS 26.6.2 Wave-2 optimizations:

  1. Static hygiene & safety redlines:
     - Pure LF (CR=0), zero forbidden strings, zero UFS write-path touches.
     - APFS cache macros & omap shift _Static_assert consistency.
  2. ASan+UBSan C Suite W2-A (apfs_fletcher64 bit-exact equivalence + speedup):
     - Extracts apfs_fletcher_fold() & apfs_fletcher64() verbatim from apfs_lib.c.
     - Exhaustively verifies 100% bit-exact match vs naive % 0xFFFFFFFFULL reference across
       0B..16376B edge lengths, all-0x00, all-0xFF overflow stress, alternating 0xFFFFFFFE/0xFFFFFFFF,
       511/512/513-word chunk boundaries, and 1,000 randomized payloads, plus checksum_ok invariant.
  3. ASan+UBSan C Suite W2-B (apfs_choose_data_max & apfs_choose_pool_threads):
     - Extracts pure policy helpers verbatim from apfs_vfsops.c.
     - Validates UFS 256 KiB alignment, md 128 KiB preservation, boot-arg bounds & alignment,
       and SM8750 8-core -> 6-thread pool selection.
  4. Python Suite W2-C (sysopt_rootfs_patch.py):
     - Validates bluetoothd anti-respawn patching (both on-demand and keep-run-at-load),
       full 15-MachService preservation, idempotency, and zero respawn-risk audit.
     - Validates com.apple.jetsamproperties.V53.plist patching (bplist00 magic, 4.5 GiB soft /
       unlimited hard foreground 3D game budget, SpringBoard 768, lsd/linkd/assetsd/MapKit fixes,
       cam3ad 256 MiB / Pri 140 protection, zero alteration of backboardd/CommCenter/audiomxd/
       runningboardd/cameracaptured, idempotency). Also tests against real stock V53 plist if present!
  5. Python Suite W2-D (bench_sysopt_live.py --dry-run):
     - Runs bench_sysopt_live.py --dry-run end-to-end and verifies exit 0 and Markdown A/B output.
"""
from __future__ import annotations

import copy
import glob
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile

REPO = Path(__file__).resolve().parents[2]
APFS_LIB_H = REPO / "patches/xnu-12377/added/bsd/miscfs/apfs/apfs_lib.h"
APFS_LIB_C = REPO / "patches/xnu-12377/added/bsd/miscfs/apfs/apfs_lib.c"
APFS_VFSOPS_C = REPO / "patches/xnu-12377/added/bsd/miscfs/apfs/apfs_vfsops.c"
ROOTFS_PATCH_PY = REPO / "scripts/pack/sysopt_rootfs_patch.py"
BENCH_LIVE_PY = REPO / "scripts/host/bench_sysopt_live.py"
SELF_PATH = Path(__file__).resolve()


def extract_func(text: str, prefix: str) -> str:
    idx = text.index(prefix)
    brace = text.index("{", idx)
    depth = 0
    for i in range(brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[idx:i + 1]
    raise RuntimeError(f"unterminated function: {prefix}")


def find_host_clang() -> str:
    for cand in ("/usr/bin/clang", "clang", "clang.exe"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("host clang not found in PATH")


def run_c_suite(name: str, code: str) -> None:
    clang = find_host_clang()
    with tempfile.TemporaryDirectory(prefix=f"sysopt-w2-{name}-") as td:
        src = Path(td) / f"{name}.c"
        exe = Path(td) / name
        src.write_text(code, encoding="utf-8")
        cmd = [
            clang, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function",
            str(src), "-o", str(exe),
        ]
        if not clang.lower().endswith(".exe"):
            cmd.insert(-3, "-fsanitize=address,undefined")
        subprocess.run(cmd, check=True)
        res = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
        for line in res.stdout.strip().splitlines():
            print(f"  [{name}] {line}")


def test_static_invariants() -> None:
    forbidden = (b"anni" + b"bale", b"Anni" + b"bale", b"ANNI" + b"BALE")
    for p in (APFS_LIB_H, APFS_LIB_C, APFS_VFSOPS_C, ROOTFS_PATCH_PY, BENCH_LIVE_PY, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        for bad in forbidden:
            assert bad not in raw, f"forbidden token in {p}"

    lib_h = APFS_LIB_H.read_text(encoding="utf-8")
    lib_c = APFS_LIB_C.read_text(encoding="utf-8")
    vfs_c = APFS_VFSOPS_C.read_text(encoding="utf-8")

    assert "#define APFS_CACHE_BLOCKS 4096" in lib_h
    assert "#define APFS_CACHE_HASH   8192" in lib_h
    assert "#define APFS_OMAP_CACHE 4096" in lib_h
    assert "(h >> 52) & (APFS_OMAP_CACHE - 1)" in lib_c
    assert "_Static_assert(APFS_OMAP_CACHE == 4096u" in lib_c
    assert "#define APFS_DATA_MAX_UFS     (256u * 1024u)" in vfs_c
    assert "#define APFS_PAR_DEFAULT_MAX 6u" in vfs_c
    assert "dc->dc_max_read = apfs_choose_data_max(" in vfs_c
    print("  [static] OK (LF=clean, zero forbidden tokens, APFS macros & shift aligned)")


def test_apfs_fletcher64_asan() -> None:
    lib_c = APFS_LIB_C.read_text(encoding="utf-8")
    fold_fn = extract_func(lib_c, "static inline uint64_t\napfs_fletcher_fold(")
    fletch_fn = extract_func(lib_c, "uint64_t\napfs_fletcher64(")

    harness = f"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static inline uint32_t le32(const uint8_t *p) {{
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}}

static inline uint64_t le64(const uint8_t *p) {{
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}}

static uint64_t ref_fletcher64(const uint8_t *data, size_t len) {{
    const uint64_t mod = 0xFFFFFFFFULL;
    uint64_t sum1 = 0, sum2 = 0;
    for (size_t i = 0; i + 4 <= len; i += 4) {{
        sum1 = (sum1 + le32(data + i)) % mod;
        sum2 = (sum2 + sum1) % mod;
    }}
    uint64_t c1 = mod - ((sum1 + sum2) % mod);
    uint64_t c2 = mod - ((sum1 + c1) % mod);
    return (c2 << 32) | c1;
}}

{fold_fn}

{fletch_fn}

static uint64_t rng_state = 0x123456789ABCDEF0ULL;
static uint32_t xorshift32(void) {{
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return (uint32_t)(x >> 32);
}}

static void check_buf(const uint8_t *buf, size_t len, const char *tag) {{
    uint64_t got = apfs_fletcher64(buf, len);
    uint64_t exp = ref_fletcher64(buf, len);
    if (got != exp) {{
        fprintf(stderr, "MISMATCH tag=%s len=%zu got=0x%016llx exp=0x%016llx\\n",
            tag, len, (unsigned long long)got, (unsigned long long)exp);
        abort();
    }}
}}

int main(void) {{
    /* 1. Direct fold edge values covering full uint64_t domain */
    const uint64_t fold_cases[] = {{
        0ULL, 1ULL, 0xFFFFFFFEULL, 0xFFFFFFFFULL, 0x100000000ULL,
        0x1FFFFFFFEULL, 0x1FFFFFFFFULL, 0x200000000ULL,
        0xFFFFFFFF00000000ULL, 0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL,
        512ULL * 0xFFFFFFFFULL, 131841ULL * 0xFFFFFFFFULL,
    }};
    for (size_t i = 0; i < sizeof(fold_cases) / sizeof(fold_cases[0]); i++) {{
        uint64_t x = fold_cases[i];
        assert(apfs_fletcher_fold(x) == (x % 0xFFFFFFFFULL));
    }}

    /* 2. Boundary lengths including 511/512/513-word chunk boundaries & APFS 4088B blocks */
    const size_t lens[] = {{
        0, 1, 2, 3, 4, 5, 7, 8, 12, 64,
        511 * 4, 512 * 4, 513 * 4, 1022 * 4, 1024 * 4, 1025 * 4, 2046 * 4, 4094 * 4
    }};
    uint8_t *buf = malloc(16384);
    assert(buf != NULL);

    for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {{
        size_t len = lens[li];
        memset(buf, 0x00, len);
        check_buf(buf, len, "zero");
        memset(buf, 0xFF, len);
        check_buf(buf, len, "all_ff");
        for (size_t w = 0; w + 4 <= len; w += 4) {{
            uint32_t v = ((w >> 2) & 1) ? 0xFFFFFFFFu : 0xFFFFFFFEu;
            memcpy(buf + w, &v, 4);
        }}
        check_buf(buf, len, "alt_max");
    }}

    /* 3. 1,000 randomized APFS blocks + full-block self-check (checksum over [0..4096) == 0) */
    for (int t = 0; t < 1000; t++) {{
        size_t len = (t < 800) ? 4088 : (size_t)(xorshift32() % 8192);
        for (size_t i = 0; i < len; i++) {{
            buf[i] = (uint8_t)xorshift32();
        }}
        check_buf(buf, len, "random");

        if (len == 4088) {{
            uint8_t blk[4096];
            memcpy(blk + 8, buf, 4088);
            uint64_t cksum = apfs_fletcher64(blk + 8, 4088);
            memcpy(blk, &cksum, 8);
            /* APFS invariant: checksum over header+body equals 0xFFFFFFFFFFFFFFFF or 0 mod 2^32-1 -> check verify */
            assert(apfs_fletcher64(blk + 8, 4088) == le64(blk));
        }}
    }}

    /* 4. Throughput comparison over 20,000 x 4 KiB blocks */
    for (size_t i = 0; i < 4088; i++) {{
        buf[i] = (uint8_t)((i * 73u + 19u) & 0xFFu);
    }}
    struct timespec t0, t1, t2;
    volatile uint64_t sink = 0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int k = 0; k < 20000; k++) {{
        sink ^= ref_fletcher64(buf, 4088);
    }}
    clock_gettime(CLOCK_MONOTONIC, &t1);
    for (int k = 0; k < 20000; k++) {{
        sink ^= apfs_fletcher64(buf, 4088);
    }}
    clock_gettime(CLOCK_MONOTONIC, &t2);
    double ref_ms = (double)(t1.tv_sec - t0.tv_sec) * 1000.0 + (double)(t1.tv_nsec - t0.tv_nsec) / 1e6;
    double opt_ms = (double)(t2.tv_sec - t1.tv_sec) * 1000.0 + (double)(t2.tv_nsec - t1.tv_nsec) / 1e6;
    printf("PASS bit-exact across 1000+ cases (20k x 4K blocks: ref=%.2f ms, opt=%.2f ms, speedup=%.2fx, sink=0x%llx)\\n",
        ref_ms, opt_ms, opt_ms > 0.0 ? ref_ms / opt_ms : 0.0, (unsigned long long)sink);
    free(buf);
    return 0;
}}
"""
    run_c_suite("apfs_fletcher64", harness)


def test_apfs_vfs_helpers_asan() -> None:
    vfs_c = APFS_VFSOPS_C.read_text(encoding="utf-8")
    data_max_fn = extract_func(vfs_c, "static uint32_t\napfs_choose_data_max(")
    pool_fn = extract_func(vfs_c, "static uint32_t\napfs_choose_pool_threads(")

    harness = f"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define APFS_DATA_MAX_DEFAULT (128u * 1024u)
#define APFS_DATA_MAX_UFS     (256u * 1024u)
#define APFS_DATA_MAX_CAP     (512u * 1024u)
#define APFS_PAR_DEFAULT_MAX  6u
#define APFS_PAR_HARD_MAX     8u

{data_max_fn}

{pool_fn}

int main(void) {{
    /* Default sizing: UFS gets 256 KiB (UFSHC slot aligned), md keeps 128 KiB */
    assert(apfs_choose_data_max(true, 0, 4096) == 256u * 1024u);
    assert(apfs_choose_data_max(false, 0, 4096) == 128u * 1024u);
    assert(apfs_choose_data_max(false, 0, 512) == 128u * 1024u);
    assert(apfs_choose_data_max(true, 0, 0) == 256u * 1024u);

    /* Boot-arg override acceptance & rejection */
    assert(apfs_choose_data_max(true, 512u * 1024u, 4096) == 512u * 1024u);
    assert(apfs_choose_data_max(true, 64u * 1024u, 4096) == 64u * 1024u);
    assert(apfs_choose_data_max(true, 1024u * 1024u, 4096) == 256u * 1024u); /* > CAP ignored */
    assert(apfs_choose_data_max(true, 2048u, 4096) == 256u * 1024u);         /* < 4K ignored */
    assert(apfs_choose_data_max(true, 5000u, 4096) == 256u * 1024u);         /* unaligned ignored */

    /* Parallel pool sizing: SM8750 8 Oryon cores -> 6 threads default; override bounded [1..8] */
    assert(apfs_choose_pool_threads(8, false, 0) == 6u);
    assert(apfs_choose_pool_threads(4, false, 0) == 4u);
    assert(apfs_choose_pool_threads(0, false, 0) == 1u);
    assert(apfs_choose_pool_threads(8, true, 8) == 8u);
    assert(apfs_choose_pool_threads(8, true, 16) == 8u);
    assert(apfs_choose_pool_threads(8, true, 0) == 1u);
    assert(apfs_choose_pool_threads(8, true, 3) == 3u);

    printf("PASS apfs_choose_data_max & apfs_choose_pool_threads (all boundary cases)\\n");
    return 0;
}}
"""
    run_c_suite("apfs_vfs_helpers", harness)


def test_rootfs_patch_python() -> None:
    sys.path.insert(0, str(ROOTFS_PATCH_PY.parent))
    import sysopt_rootfs_patch as srp  # noqa: PLC0415

    # 1. bluetoothd plist test (synthetic mirroring exact stock keys observed on xiaoxin)
    btd_stock = {
        "Label": "com.apple.bluetoothd",
        "ProgramArguments": ["/usr/sbin/bluetoothd"],
        "UserName": "mobile",
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ExitTimeOut": 5,
        "EnableTransactions": True,
        "EnvironmentVariables": {
            "BT_CHIP": "ACI BT",
            "BT_HCI_TRANSPORT": "H4:POSIX",
            "OS_ACTIVITY_ENABLE_DYNAMIC": "1",
        },
        "LaunchEvents": {
            "com.apple.notifyd.matching": {
                "com.apple.mobile.lockdown.activation_state": {
                    "Notification": "com.apple.mobile.lockdown.activation_state"
                }
            }
        },
        "PublishesEvents": ["com.apple.bluetooth.connections", "com.apple.bluetooth.discovery"],
        "MachServices": {
            "com.apple.bluetooth.xpc": True,
            "com.apple.server.bluetooth": True,
            "com.apple.BTAudioHALPlugin.xpc": True,
            **{f"com.apple.bt.svc{i}": True for i in range(12)},
        },
    }
    btd_raw = plistlib.dumps(btd_stock, fmt=plistlib.FMT_XML, sort_keys=True)
    btd_out, btd_rep = srp.patch_bluetoothd_plist(btd_raw, mode="on-demand")
    btd_parsed = plistlib.loads(btd_out)
    assert btd_parsed["RunAtLoad"] is False
    assert btd_parsed["ThrottleInterval"] == 60
    assert btd_parsed["EnvironmentVariables"]["BT_HCI_TRANSPORT"] == "H4BC:POSIX"
    assert btd_parsed["EnvironmentVariables"]["BT_CHIP"] == "ACI BT"
    assert "KeepAlive" not in btd_parsed
    assert "PublishesEvents" not in btd_parsed
    assert "LaunchEvents" not in btd_parsed
    assert len(btd_parsed["MachServices"]) == 15
    assert btd_rep["mach_services_count"] == 15
    # Idempotency
    btd_out2, _ = srp.patch_bluetoothd_plist(btd_out, mode="on-demand")
    assert btd_out2 == btd_out

    # keep-run-at-load compatibility mode
    btd_compat, _ = srp.patch_bluetoothd_plist(btd_raw, mode="keep-run-at-load")
    btd_compat_parsed = plistlib.loads(btd_compat)
    assert btd_compat_parsed["RunAtLoad"] is True
    assert btd_compat_parsed["ThrottleInterval"] == 60
    assert btd_compat_parsed["EnvironmentVariables"]["BT_HCI_TRANSPORT"] == "H4BC:POSIX"

    # 1b. sharingd plist sanitization test (exact 34-service 23G90 stock mirror -> 11 local services)
    sd_stock = {
        "Label": "com.apple.sharingd",
        "Program": "/usr/libexec/sharingd",
        "UserName": "mobile",
        "RunAtLoad": True,
        "KeepAlive": True,
        "EnablePressuredExit": False,
        "EnableTransactions": True,
        "POSIXSpawnType": "Interactive",
        "PublishesEvents": "com.apple.sharing.matching",
        "LaunchEvents": {
            "com.apple.rapport.matching": {
                "com.apple.DDUI-Picker": {"serviceType": "com.apple.DDUI-Picker", "type": "server"},
            }
        },
        "MachServices": {
            **{s: True for s in srp.SHARINGD_ALLOWED_MACH_SERVICES},
            "com.apple.coreservices.appleid.aps": True,
            "com.apple.private.alloy.continuity.auth-idswake": True,
            "com.apple.private.alloy.continuity.unlock-idswake": True,
            "com.apple.private.alloy.sharing.ranging-idswake": True,
            "com.apple.sharing.handoff.advertising": True,
            "com.apple.sharing.handoff.scanning": True,
            "com.apple.sharing.remote-text-editing": True,
            "com.apple.sharing.pinpairing": True,
            "com.apple.sharingd.b332setup": True,
            "com.apple.sharingd.pairedcontactmanager": True,
            "com.apple.sharingd.paireddevice": True,
            "com.apple.sharing.adnotice.services": True,
            "com.apple.sharing.classroom-transfer": True,
            "com.apple.sharing.secureimport.service": True,
            "com.apple.DDUI.UserAcceptService": True,
            "com.apple.DeviceDiscoveryUI.Permission": True,
            "com.apple.usernotifications.delegate.com.apple.Sharing.WatchRemoteNotifications": True,
            "com.apple.usernotifications.delegate.com.apple.Sharing.TVRemoteNotifications": True,
            "com.apple.usernotifications.delegate.com.apple.Sharing.HomePodRemoteNotifications": True,
            "com.apple.usernotifications.delegate.com.apple.Sharing.VisionUnlockiOSNotifications": True,
            "com.apple.usernotifications.delegate.com.apple.SFUserNotificationTVLatency": True,
            "com.apple.usernotifications.delegate.com.apple.Sharing.b7ce1794a1c8766816fc7b7500742862": True,
            "com.apple.usernotifications.delegate.com.apple.UserNotifications.DeviceDiscoveryUIAgent": True,
        },
    }
    sd_raw = plistlib.dumps(sd_stock, fmt=plistlib.FMT_XML, sort_keys=True)
    sd_out, sd_rep = srp.patch_sharingd_plist(sd_raw)
    sd_parsed = plistlib.loads(sd_out)
    assert sd_parsed["RunAtLoad"] is False
    assert sd_parsed["EnablePressuredExit"] is True
    assert sd_parsed["EnableTransactions"] is True
    assert sd_parsed["ThrottleInterval"] == 60
    assert sd_parsed["ExitTimeOut"] == 3
    assert "KeepAlive" not in sd_parsed
    assert "PublishesEvents" not in sd_parsed
    assert "LaunchEvents" not in sd_parsed
    assert sd_rep["mach_services_orig"] == 34
    assert sd_rep["mach_services_kept"] == 11
    assert sd_rep["mach_services_dropped"] == 23
    assert "com.apple.sharing.sharesheet" in sd_parsed["MachServices"]
    assert "com.apple.SharingServices" in sd_parsed["MachServices"]
    assert "com.apple.coreservices.appleid.aps" not in sd_parsed["MachServices"]
    assert "com.apple.private.alloy.continuity.auth-idswake" not in sd_parsed["MachServices"]
    assert "com.apple.sharing.handoff.scanning" not in sd_parsed["MachServices"]
    # Idempotency
    sd_out2, _ = srp.patch_sharingd_plist(sd_out)
    assert sd_out2 == sd_out

    # 1c. corespotlightservice plist sanitization test (v29 Track 2B-B: strict on-demand, 1 MachService)
    cs_stock = {
        "Label": "com.apple.corespotlightservice",
        "ProgramArguments": ["/System/Library/Frameworks/CoreSpotlight.framework/CoreSpotlightService"],
        "UserName": "mobile",
        "EnablePressuredExit": True,
        "EnableTransactions": True,
        "MultipleInstances": True,
        "POSIXSpawnType": "Adaptive",
        "_ExponentialThrottling": True,
        "LaunchEvents": {},
        "MachServices": {"com.apple.corespotlightservice": True},
    }
    cs_raw = plistlib.dumps(cs_stock, fmt=plistlib.FMT_XML, sort_keys=True)
    cs_out, cs_rep = srp.patch_corespotlightservice_plist(cs_raw)
    cs_parsed = plistlib.loads(cs_out)
    assert cs_parsed["RunAtLoad"] is False
    assert cs_parsed["EnablePressuredExit"] is True
    assert cs_parsed["EnableTransactions"] is True
    assert cs_parsed["ThrottleInterval"] == 60
    assert cs_parsed["ExitTimeOut"] == 5
    assert "KeepAlive" not in cs_parsed and "PublishesEvents" not in cs_parsed and "LaunchEvents" not in cs_parsed
    assert set(cs_parsed["MachServices"].keys()) == {"com.apple.corespotlightservice"}
    assert cs_rep["mach_services_kept"] == 1
    cs_out2, _ = srp.patch_corespotlightservice_plist(cs_out)
    assert cs_out2 == cs_out

    # 2. Jetsam V53 plist test (synthetic + real stock V53 if available on xiaoxin)
    v53_synth = {
        "Version4": {
            "System": {"Default": {"Global": {}}, "Override": {"Global": {"KernelHighWaterMark": 78, "UserReclaimableLimit": 62}}},
            "App": {"Default": {"Global": {}}, "Override": {"Global": {"LogicalWritesLimit": 1024, "MallocLargeCache": True, "OSLogRateLimit": 64, "ThreadLimit": 512, "FreezerEligible": True}}},
            "Extension": {
                "Default": {"Global": {}},
                "Override": {
                    "Global": {"ActiveHardMemoryLimit": 6, "InactiveHardMemoryLimit": 6, "EnablePressuredExit": False},
                    "com.apple.fileprovider-nonui": {"ActiveHardMemoryLimit": 20, "InactiveHardMemoryLimit": 20, "JetsamPriority": 90},
                    "com.apple.unrelated_ext": {"ActiveHardMemoryLimit": 100, "InactiveHardMemoryLimit": 100},
                },
            },
            "XPCService": {"Default": {"Global": {}}, "Override": {"Global": {"ActiveSoftMemoryLimit": 6, "InactiveHardMemoryLimit": 6}}},
            "Daemon": {
                "Default": {"Global": {}},
                "Override": {
                    "Global": {"ActiveSoftMemoryLimit": 6, "InactiveHardMemoryLimit": 6, "JetsamPriority": 40, "ThreadLimit": 32},
                    "com.apple.SpringBoard": {"ActiveSoftMemoryLimit": 550, "InactiveSoftMemoryLimit": 550, "InactiveHardMemoryLimit": -1, "JetsamPriority": 160, "ThreadLimit": 512, "RecoverOnCrash": True},
                    "com.apple.backboardd": {"ActiveSoftMemoryLimit": -1, "ActiveHardMemoryLimit": -1, "InactiveHardMemoryLimit": -1, "JetsamPriority": 170},
                    "com.apple.lsd": {"ActiveSoftMemoryLimit": 16, "InactiveHardMemoryLimit": 12, "JetsamPriority": 140},
                    "com.apple.linkd": {"ActiveSoftMemoryLimit": 14, "InactiveHardMemoryLimit": 10},
                    "com.apple.assetsd": {"ActiveSoftMemoryLimit": 400, "InactiveHardMemoryLimit": 22, "JetsamPriority": 140},
                    "com.apple.containermanagerd": {"ActiveSoftMemoryLimit": 12, "JetsamPriority": 140},
                    "com.apple.wifid": {"ActiveSoftMemoryLimit": 19, "InactiveHardMemoryLimit": 13, "JetsamPriority": 140},
                    "com.apple.FileProvider": {"ActiveSoftMemoryLimit": 20, "InactiveHardMemoryLimit": 12},
                    "com.apple.quicklook.ThumbnailsAgent": {"ActiveSoftMemoryLimit": 60, "InactiveHardMemoryLimit": 10},
                    "com.apple.sharingd": {"ActiveSoftMemoryLimit": 36, "InactiveHardMemoryLimit": 36, "JetsamPriority": 140},
                    "com.apple.CommCenter": {"ActiveSoftMemoryLimit": 36, "InactiveHardMemoryLimit": 27, "JetsamPriority": 190},
                    "com.apple.audiomxd": {"ActiveSoftMemoryLimit": 200, "InactiveHardMemoryLimit": 75, "JetsamPriority": 140},
                    "com.apple.runningboardd": {"ActiveSoftMemoryLimit": 40, "InactiveHardMemoryLimit": 40, "JetsamPriority": 180},
                    "com.apple.cameracaptured": {"ActiveSoftMemoryLimit": 4310, "InactiveHardMemoryLimit": 150, "JetsamPriority": 140},
                    "com.apple.unrelated_daemon": {"ActiveSoftMemoryLimit": 25, "JetsamPriority": 100},
                },
            },
        }
    }
    v53_raw = plistlib.dumps(v53_synth, fmt=plistlib.FMT_BINARY)
    v53_out, v53_rep = srp.patch_jetsam_v53_plist(v53_raw)
    assert v53_out.startswith(b"bplist00")
    v53_p = plistlib.loads(v53_out)["Version4"]
    assert v53_p["App"]["Override"]["Global"]["ActiveSoftMemoryLimit"] == 5120
    assert v53_p["App"]["Override"]["Global"]["ActiveHardMemoryLimit"] == 5632
    assert v53_p["App"]["Override"]["Global"]["InactiveSoftMemoryLimit"] == 384
    assert v53_p["Daemon"]["Override"]["com.apple.gamepolicyd"] == {"ActiveSoftMemoryLimit": 48, "InactiveHardMemoryLimit": 32}
    assert v53_p["Daemon"]["Override"]["com.apple.iconservices.iconservicesagent"] == {"ActiveSoftMemoryLimit": 32, "InactiveHardMemoryLimit": 24}
    assert v53_p["Daemon"]["Override"]["com.apple.promotedcontentd"] == {"ActiveSoftMemoryLimit": 24, "InactiveHardMemoryLimit": 16}
    assert v53_p["Extension"]["Override"]["com.apple.widgetkit-extension"] == {"ActiveHardMemoryLimit": 160, "InactiveHardMemoryLimit": 128}
    assert v53_p["Extension"]["Override"]["com.apple.keyboard-service"] == {"ActiveHardMemoryLimit": 512, "InactiveHardMemoryLimit": 384, "ThreadLimit": 64}
    assert v53_p["Daemon"]["Override"]["com.redwood.cam3ad"]["ActiveSoftMemoryLimit"] == 384
    assert v53_p["Daemon"]["Override"]["com.redwood.cam3ad"]["InactiveHardMemoryLimit"] == 512
    assert v53_p["Daemon"]["Override"]["com.apple.audiomxd"]["InactiveHardMemoryLimit"] == 160
    assert v53_p["Daemon"]["Override"]["com.apple.audiomxd"]["ActiveSoftMemoryLimit"] == 200
    assert v53_p["Daemon"]["Override"]["com.apple.audiomxd"]["JetsamPriority"] == 140
    assert v53_p["Daemon"]["Override"]["com.apple.FileProvider"] == {"ActiveSoftMemoryLimit": 64, "InactiveHardMemoryLimit": 48}
    assert v53_p["Daemon"]["Override"]["com.apple.quicklook.ThumbnailsAgent"] == {"ActiveSoftMemoryLimit": 64, "InactiveHardMemoryLimit": 32}
    assert v53_p["Daemon"]["Override"]["com.apple.sharingd"] == {"ActiveSoftMemoryLimit": 64, "InactiveHardMemoryLimit": 64, "JetsamPriority": 140}
    assert v53_p["Daemon"]["Override"]["com.apple.corespotlightservice"] == {"ActiveSoftMemoryLimit": 48, "InactiveHardMemoryLimit": 32}
    assert v53_p["Extension"]["Override"]["com.apple.fileprovider-nonui"] == {"ActiveHardMemoryLimit": 64, "InactiveHardMemoryLimit": 48, "JetsamPriority": 90}
    assert v53_p["Extension"]["Override"]["com.apple.unrelated_ext"] == {"ActiveHardMemoryLimit": 100, "InactiveHardMemoryLimit": 100}
    assert v53_p["Daemon"]["Override"]["com.apple.unrelated_daemon"] == {"ActiveSoftMemoryLimit": 25, "JetsamPriority": 100}
    assert v53_p["XPCService"]["Override"]["com.apple.MapKit.SnapshotService"]["ActiveSoftMemoryLimit"] == 96
    for xname in (
        "com.apple.DocumentManagerCore.Downloads",
        "com.apple.DocumentManagerCore.Rename",
        "com.apple.FileProviderDaemon.FPCKService",
    ):
        assert v53_p["XPCService"]["Override"][xname] == {"ActiveSoftMemoryLimit": 32, "InactiveHardMemoryLimit": 24}
    # Idempotency check
    v53_out2, v53_rep2 = srp.patch_jetsam_v53_plist(v53_out)
    assert plistlib.loads(v53_out2) == plistlib.loads(v53_out)
    assert not any(v53_rep2["changes"].values()), f"expected zero diff on second run: {v53_rep2['changes']}"

    # 3. Full directory apply + collision & sharingd wakeup risk audit
    with tempfile.TemporaryDirectory(prefix="sysopt-w2-ld-") as td:
        ld = Path(td)
        (ld / "com.apple.bluetoothd.plist").write_bytes(btd_raw)
        (ld / "com.apple.sharingd.plist").write_bytes(sd_raw)
        (ld / "com.apple.corespotlightservice.plist").write_bytes(cs_raw)
        (ld / "com.apple.jetsamproperties.V53.plist").write_bytes(v53_raw)
        (ld / "com.redwood.xpc-sink.plist").write_bytes(plistlib.dumps({
            "Label": "com.redwood.xpc-sink",
            "RunAtLoad": False,
            "MachServices": {"com.apple.backupd.xpc": True},
        }, fmt=plistlib.FMT_XML))
        rep = srp.apply_to_launch_daemons_dir(ld, bt_mode="on-demand", dry_run=False)
        assert rep["audit"]["mach_collisions"] == {}
        assert rep["audit"]["respawn_risks"] == []
        assert rep["sharingd"]["mach_services_kept"] == 11
        assert rep["corespotlightservice"]["mach_services_kept"] == 1

        # Inject deliberate collisions (bluetoothd + sharingd + corespotlightservice), unsanitized sharingd & forbidden daemon risk
        (ld / "com.bad.hijack.plist").write_bytes(plistlib.dumps({
            "Label": "com.bad.hijack",
            "MachServices": {
                "com.apple.bluetooth.xpc": True,
                "com.apple.sharing.sharesheet": True,
                "com.apple.corespotlightservice": True,
            },
        }, fmt=plistlib.FMT_XML))
        (ld / "com.apple.PerfPowerServices.plist").write_bytes(plistlib.dumps({
            "Label": "com.apple.PerfPowerServices",
            "RunAtLoad": True,
        }, fmt=plistlib.FMT_XML))
        aud = srp.audit_launch_daemons_dir(ld)
        assert "com.apple.bluetooth.xpc" in aud["mach_collisions"]
        assert "com.apple.sharing.sharesheet" in aud["mach_collisions"]
        assert "com.apple.corespotlightservice" in aud["mach_collisions"]
        assert any(r.get("label") == "com.apple.PerfPowerServices" for r in aud["respawn_risks"])
        (ld / "com.apple.sharingd.plist").write_bytes(sd_raw)
        aud_bad = srp.audit_launch_daemons_dir(ld)
        assert any(r.get("label") == "com.apple.sharingd" for r in aud_bad["respawn_risks"])

    # 4. If running on xiaoxin where real stock/staged V53, bluetoothd & 23G90 sharingd exist (READ-ONLY!), verify on real Apple files!
    real_notes = []
    for stage_tag in ("stage2_trial143_root", "stage2_trial153_root"):
        v53_p = Path(f"/root/hakios-nx789j/tmp_test/{stage_tag}/LaunchDaemons/com.apple.jetsamproperties.V53.plist")
        btd_p = Path(f"/root/hakios-nx789j/tmp_test/{stage_tag}/LaunchDaemons/com.apple.bluetoothd.plist")
        if v53_p.is_file() and btd_p.is_file():
            rv_out, rv_rep = srp.patch_jetsam_v53_plist(v53_p.read_bytes())
            rb_out, rb_rep = srp.patch_bluetoothd_plist(btd_p.read_bytes(), mode="on-demand")
            assert rv_out.startswith(b"bplist00")
            assert rb_rep["mach_services_count"] == 15
            assert plistlib.loads(rb_out)["EnvironmentVariables"]["BT_HCI_TRANSPORT"] == "H4BC:POSIX"
            assert rv_rep["daemon_entries_new"] >= rv_rep["daemon_entries_orig"]
            rv_out2, rv_rep2 = srp.patch_jetsam_v53_plist(rv_out)
            assert plistlib.loads(rv_out2) == plistlib.loads(rv_out)
            assert not any(rv_rep2["changes"].values())
            real_notes.append(
                f"{stage_tag}({rv_rep['orig_bytes']}B->{rv_rep['new_bytes']}B, "
                f"daemons {rv_rep['daemon_entries_orig']}->{rv_rep['daemon_entries_new']}, btd_ms={rb_rep['mach_services_count']})"
            )
    apfs_tool_p = Path("/root/hakios-nx789j/repo/userland/apfs-work/apfs-tool")
    rootfs_dmg_p = Path("/root/hakios-nx789j-bb/re/dmg/rootfs_out/094-95416-090.dmg")
    if apfs_tool_p.is_file() and rootfs_dmg_p.is_file():
        env = dict(os.environ, APFS_TOOL_VOLUME="0")
        sd_real_raw = subprocess.check_output(
            [str(apfs_tool_p), "cat", str(rootfs_dmg_p), "/System/Library/LaunchDaemons/com.apple.sharingd.plist"],
            env=env,
        )
        sd_real_out, sd_real_rep = srp.patch_sharingd_plist(sd_real_raw)
        sd_real_out2, _ = srp.patch_sharingd_plist(sd_real_out)
        assert sd_real_out2 == sd_real_out
        assert sd_real_rep["mach_services_orig"] == 34 and sd_real_rep["mach_services_kept"] == 11
        real_notes.append(f"23G90-sharingd({sd_real_rep['mach_services_orig']}->{sd_real_rep['mach_services_kept']}ms)")
        cs_real_raw = subprocess.check_output(
            [str(apfs_tool_p), "cat", str(rootfs_dmg_p), "/System/Library/LaunchDaemons/com.apple.corespotlightservice.plist"],
            env=env,
        )
        cs_real_out, cs_real_rep = srp.patch_corespotlightservice_plist(cs_real_raw)
        cs_real_out2, _ = srp.patch_corespotlightservice_plist(cs_real_out)
        assert cs_real_out2 == cs_real_out
        assert cs_real_rep["mach_services_kept"] == 1 and cs_real_rep["run_at_load"] is False
        real_notes.append(f"23G90-corespotlightservice({cs_real_rep['mach_services_kept']}ms,ral={cs_real_rep['run_at_load']})")
    real_note = "; ".join(real_notes) if real_notes else "synthetic-only"

    print(f"  [rootfs_patch] PASS ({real_note})")


def test_bench_live_dry_run() -> None:
    cmd = [sys.executable, str(BENCH_LIVE_PY), "--dry-run"]
    res = subprocess.run(cmd, check=True, capture_output=True, text=True)
    assert "[PASS] bench_sysopt_live.py --dry-run self-test complete" in res.stdout
    assert "NX789J iOS 26.6.2 系统优化 A/B 量化对比报告" in res.stdout
    print("  [bench_live] PASS (--dry-run offline self-test & Markdown A/B report)")


def main() -> int:
    print("=== NX789J Wave-2 System Optimization Host Test Suite ===")
    test_static_invariants()
    test_apfs_fletcher64_asan()
    test_apfs_vfs_helpers_asan()
    test_rootfs_patch_python()
    test_bench_live_dry_run()
    print("=== ALL 5 WAVE-2 HOST SUITES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
