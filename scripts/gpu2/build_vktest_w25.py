#!/usr/bin/env python3
"""v58 Wave 25 `vktest_w25` arm64e PAC00 cross-builder (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Compiles `userland/vktest.c` + `userland/vktest_spv.h` (including the Wave 25 Part 5
`0 -> VK_SUBPASS_EXTERNAL` COLOR_ATTACHMENT_WRITE -> TRANSFER_READ `VkSubpassDependency` fix
that flushes Adreno 830 Turnip sysmem CCU color cache before `vkCmdCopyImageToBuffer`) on
`xiaoxin` into `/root/hakios-nx789j-gpu/out/vktest_w25`:
  - arm64e PAC00 Mach-O, ad-hoc signed `com.apple.vktest`
  - Linked ONLY against `/usr/lib/libSystem.B.dylib` (ZERO PrivateFrameworks)
  - ZERO blind `_sleep` import (`_usleep` + `_sysctlbyname` event-driven `wait=0ms` readiness)
  - 2-line default quiet COM6 PASS output (`VKTEST: start` + `VKTEST: PASS`)

Strictly isolated to `/root/hakios-nx789j-gpu/` (NEVER touches `/root/hakios-nx789j`,
`stage_root`, `vktest_w24`, or historical `RedwoodMetal_gpu*` / `libvulkan_freedreno_gpu*` artifacts).
"""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path("/root/hakios-nx789j-gpu")
BUILD_DIR = ROOT / "gpu2-opt" / "build-vktest-w25"
OUT_DIR = ROOT / "out"
OUT_BIN = OUT_DIR / "vktest_w25"

RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
RO_MESA_INC = Path("/root/hakios-nx789j/mesa-t135/include")

CLANG = "/opt/unixnu-linux/llvm/bin/clang"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"


def run(cmd: list[str], capture: bool = False, timeout: int = 120) -> str:
    print(f"+ {' '.join(cmd)}", flush=True)
    res = subprocess.run(cmd, capture_output=capture, text=True, timeout=timeout)
    if res.returncode != 0:
        if capture:
            if res.stdout:
                print(res.stdout, flush=True)
            if res.stderr:
                print(res.stderr, flush=True)
        raise subprocess.CalledProcessError(res.returncode, cmd)
    return res.stdout if capture else ""


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    src_dir = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2] / "userland"
    vktest_c = src_dir / "vktest.c"
    vktest_spv_h = src_dir / "vktest_spv.h"
    assert vktest_c.is_file(), f"Missing {vktest_c}"
    assert vktest_spv_h.is_file(), f"Missing {vktest_spv_h}"
    c_raw = vktest_c.read_bytes()
    assert b"\r" not in c_raw, "CR found in vktest.c"
    assert b"\r" not in vktest_spv_h.read_bytes(), "CR found in vktest_spv.h"
    for req in (
        b"VK_SUBPASS_EXTERNAL",
        b"VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT",
        b"VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT",
        b"VK_ACCESS_TRANSFER_READ_BIT",
        b"rpci.dependencyCount = 1u;",
    ):
        assert req in c_raw, f"Missing Part 5 CCU sync dependency token {req!r} in vktest.c"

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    bin_path = BUILD_DIR / "vktest"

    run(
        [
            CLANG,
            "-target", "arm64e-apple-ios26.0",
            "-isysroot", str(RO_SDK),
            f"--ld-path={LD64}",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fstack-protector-strong",
            "-I", str(src_dir),
            "-I", str(RO_MESA_INC),
            str(vktest_c),
            "-o", str(bin_path),
        ],
        timeout=120,
    )
    run([STRIP, "-x", str(bin_path)], timeout=60)
    run([CODESIGN, "-s", "-", "-f", "--identifier", "com.apple.vktest", str(bin_path)], timeout=60)
    run([CODESIGN, "-v", str(bin_path)], timeout=60)
    shutil.copy2(bin_path, OUT_BIN)
    run([CODESIGN, "-v", str(OUT_BIN)], timeout=60)

    ft = run(["file", str(OUT_BIN)], capture=True, timeout=30).strip()
    print(f"  file: {ft}")
    assert "arm64e" in ft

    deps = run([OTOOL, "-L", str(OUT_BIN)], capture=True, timeout=30)
    dep_list = [ln.strip().split(" ")[0] for ln in deps.splitlines()[1:] if ln.strip()]
    print(f"  deps: {dep_list}")
    assert dep_list == ["/usr/lib/libSystem.B.dylib"], f"Unexpected deps: {dep_list}"

    nm_u = run([NM, "-u", str(OUT_BIN)], capture=True, timeout=30)
    undefs = {ln.strip() for ln in nm_u.splitlines() if ln.strip()}
    assert "_sleep" not in undefs, f"Forbidden blind _sleep import found: {sorted(undefs)}"
    assert "_usleep" in undefs, f"Expected _usleep readiness poll import: {sorted(undefs)}"
    assert "_sysctlbyname" in undefs, f"Expected _sysctlbyname import: {sorted(undefs)}"

    raw = OUT_BIN.read_bytes()
    for m in (
        b"hw.nx789j_gpu_stats",
        b"VKTEST: start (service %s)",
        b"VKTEST: %s (%u failures, %s, parts 1..5 %s, wait=%ums, run=%ums)",
    ):
        assert m in raw, f"Missing marker {m!r} in vktest_w25"

    print(f"SHA256 vktest_w25 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    print("VKTEST_W25_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
