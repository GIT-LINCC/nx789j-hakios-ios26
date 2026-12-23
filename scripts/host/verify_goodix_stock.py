#!/usr/bin/env python3
"""Exercise NX789J vendor report functions offline using decoded coordinates.

Each input directory contains libgdix_tsa.so and libgdix_tsc.so from one ROM.
Optional probe and config inputs require the matching libgdix_afeH018AM2900.so.
Report fixtures enter after matrix processing, independently of AFE checks.
Requires unicorn 2.1.4 and pyelftools 0.32.
"""

import argparse
import hashlib
import io
import json
import struct
from pathlib import Path

import unicorn
from elftools.elf.elffile import ELFFile
from unicorn import arm64_const as arm


# The state fields below were checked against these exact library pairs.
TSC_24_25 = "2d8d76735f548c7ac861d20b8930abdd7323713c775d04f3266c1ffff803e37b"
LIBRARY_PAIRS = {
    "MR1": ("1c46086ffe9925bfa9684e1a4561fee0e2d4c49fc7ce1f3ace591f9021d29bcf", TSC_24_25),
    "BG": (
        "f2b2f1963996c5f674c8c3124f181cc119b2d5d673f920ae0b69eca506d721ef",
        "17d2638a44807c0cfd32c2c8584e2ac8c1200be5ea18081c0f9cc2f1cfeffdce",
    ),
    "B12": (
        "a28fecbec7a5e5399777db973c22449a007578d7a9ea853d736c414174bdc4c7",
        "f47299099746712ef4295db54e6bcdcf0591e503e39cd6d7254f24d4632c7fd4",
    ),
    "B24": ("5bc2492594d3b01259e739caf88c0b278423625e2cc83ad1f2d26608e0ff63d9", TSC_24_25),
    "B25": ("12894e63ae4b9e23dba5b9a3e20e11a0384214ba34b1a2c09eac7e32d5db4e2b", TSC_24_25),
}
AFE_EARLY = "a09b40ca41c8b7d54f8794ae172e048370db88acdbd67fa3157b5dd6d2b33f80"
AFE_LATE = "31c67609aee40795708255bfe0da7d09d70e862ad7c0b2f40e655c8b04a6d6ed"
AFE_HASHES = {"MR1": AFE_LATE, "BG": AFE_EARLY, "B12": AFE_EARLY, "B24": AFE_LATE, "B25": AFE_LATE}
LOG_FUNCTIONS = ("CLOG", "GdixLogPrint", "NLOG")
BASE = 0x10000000
SCRATCH = 0x40000000
RETURN = 0x60000000
BUFFER = SCRATCH + 0x1000
CAPACITY = 4096
SLOTS = 10
REPORT_BYTES = 472
PAIR = [(1, 4032, 34000, 202), (8, 18220, 1341, 56)]


def check(label, actual, expected):
    if actual != expected:
        raise ValueError(f"{label}: got {actual!r}, expected {expected!r}")


class VendorLibrary:
    """One independent ARM64 address space per vendor library."""

    def __init__(self, image):
        elf = ELFFile(io.BytesIO(image))
        self.cpu = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        self.cpu.mem_map(SCRATCH, 0x200000)
        self.cpu.mem_map(RETURN, 0x10000)
        self.cpu.reg_write(arm.UC_ARM64_REG_TPIDR_EL0, SCRATCH)
        for segment in elf.iter_segments():
            if segment["p_type"] != "PT_LOAD":
                continue
            address = BASE + segment["p_vaddr"]
            start = address & ~4095
            end = (address + segment["p_memsz"] + 4095) & ~4095
            self.cpu.mem_map(start, end - start)
            self.cpu.mem_write(address, segment.data())

        symbols = elf.get_section_by_name(".dynsym")
        self.addresses = {
            symbol.name: BASE + symbol["st_value"]
            for symbol in symbols.iter_symbols() if symbol["st_value"]
        }
        self.imports = {}
        for section in (".rela.plt", ".rela.dyn"):
            for relocation in elf.get_section_by_name(section).iter_relocations():
                symbol = symbols.get_symbol(relocation["r_info_sym"])
                kind = relocation["r_info_type"]
                if kind == 1027:  # R_AARCH64_RELATIVE
                    target = BASE
                elif kind in (257, 1025, 1026):  # ABS64, GLOB_DAT, JUMP_SLOT
                    if symbol["st_value"]:
                        target = BASE + symbol["st_value"]
                    else:
                        target = RETURN + 4 * (len(self.imports) + 1)
                        self.imports[target] = symbol.name
                else:
                    raise ValueError(f"Unsupported AArch64 relocation {kind}")
                value = struct.pack("<Q", target + relocation["r_addend"])
                self.cpu.mem_write(BASE + relocation["r_offset"], value)

        self.cpu.hook_add(unicorn.UC_HOOK_CODE, self.external, begin=RETURN + 4, end=RETURN + 0xffff)
        for name in LOG_FUNCTIONS:
            if name in self.addresses:
                address = self.addresses[name]
                self.imports[address] = name
                self.cpu.hook_add(unicorn.UC_HOOK_CODE, self.external, begin=address, end=address)

    def external(self, cpu, address, size, context):
        name = self.imports[address]
        dest, source, length = (cpu.reg_read(arm.UC_ARM64_REG_X0 + i) for i in range(3))
        if name in LOG_FUNCTIONS:
            cpu.reg_write(arm.UC_ARM64_REG_X0, 0)
        elif name in ("memcpy", "memmove", "__memcpy_chk", "memset"):
            if length > 65536:
                raise ValueError(f"Unexpected {name} size {length}")
            if name == "__memcpy_chk" and length > cpu.reg_read(arm.UC_ARM64_REG_X3):
                raise ValueError("Destination size exceeded")
            if name == "memset":
                data = bytes([source & 255]) * length
            else:
                data = bytes(cpu.mem_read(source, length))
            cpu.mem_write(dest, data)
        else:
            raise ValueError(f"Unexpected external call {name}")
        cpu.reg_write(arm.UC_ARM64_REG_PC, cpu.reg_read(arm.UC_ARM64_REG_LR))

    def call(self, name, *args, stop_before=None):
        self.cpu.reg_write(arm.UC_ARM64_REG_SP, SCRATCH + 0x1ff000)
        self.cpu.reg_write(arm.UC_ARM64_REG_LR, RETURN)
        for i in range(8):
            self.cpu.reg_write(arm.UC_ARM64_REG_X0 + i, args[i] if i < len(args) else 0)
        end = RETURN if stop_before is None else self.addresses[stop_before]
        hook = None
        if stop_before is not None:
            # A cached Unicorn translation may run past a changed emu_start end PC.
            hook = self.cpu.hook_add(
                unicorn.UC_HOOK_CODE, lambda cpu, *_: cpu.emu_stop(), begin=end, end=end
            )
        try:
            self.cpu.emu_start(self.addresses[name], RETURN, timeout=2_000_000, count=350_000)
        finally:
            if hook is not None:
                self.cpu.hook_del(hook)
        check(name + " stop PC", self.cpu.reg_read(arm.UC_ARM64_REG_PC), end)
        return self.cpu.reg_read(arm.UC_ARM64_REG_X0)

    def write(self, name, offset, fmt, value):
        self.cpu.mem_write(self.addresses[name] + offset, struct.pack("<" + fmt, value))


def verify_report(tsa, tsc, expected, *, interpolated=False):
    function = "TsaGetInterpolateReportInfo" if interpolated else "TsaGetReportInfo"
    tsa.cpu.mem_write(BUFFER - 4, struct.pack("<I", CAPACITY))
    status = tsa.call(function, BUFFER, BUFFER - 4)
    if interpolated and not expected:
        check(function, status, 2)
        return {"status": status}
    check(function, status, 0)
    size, = struct.unpack("<I", tsa.cpu.mem_read(BUFFER - 4, 4))
    if not 0 < size <= CAPACITY:
        raise ValueError(f"Unexpected packet length {size}")
    packet = bytes(tsa.cpu.mem_read(BUFFER, size))
    tsc.cpu.mem_write(BUFFER, packet)
    address = tsc.call("tsa_pointer_info_unpack", BUFFER, size)
    if not address:
        raise ValueError("TSC rejected the TSA packet")
    report = tsc.cpu.mem_read(address, REPORT_BYTES)
    check("release-all flag", report[401], 0)
    check("contact count", struct.unpack_from("<I", report, 440)[0], len(expected))
    contacts = []
    for slot in range(SLOTS):
        offset = slot * 40
        if report[offset + 1]:
            x, y = struct.unpack_from("<II", report, offset + 4)
            major, = struct.unpack_from("<I", report, offset + 28)
            contacts.append((slot, x, y, major))
    check(function, contacts, sorted(expected))
    return {"size": size, "contacts": contacts}


def verify_packets(tsa, tsc):
    ten = [(i, i * 2000, i * 4500, i * 400) for i in range(SLOTS)]
    bounds = [(1, 0, 0, 1), (8, 19455, 43007, 4079)]
    sequence = [PAIR, PAIR[::-1], PAIR[::-1], PAIR[1:], [], PAIR[:1], bounds, ten, []]
    sizes = []
    for points in sequence:
        tsa.call("SetTouchNum", len(points))
        for index, point in enumerate(points):
            for field, value in zip(("TrackId", "XPos", "YPos", "Major"), point):
                tsa.call("SetTouch" + field, index, value)
        sizes.append(verify_report(tsa, tsc, points)["size"])
    check("packet sizes", sizes, [333, 333, 333, 222, 111, 222, 333, 1221, 111])
    return sizes


def request_interpolation(tsa, enabled):
    # TSC passes a command ID, a 16-bit length and the payload by value.
    command = 0xc1 | (6 << 32) | (int(enabled) << 48)
    tsa.call("TsaCtrlState", command, 0)
    return tsa.call("TsaGetInterpolateReportConfig")


def verify_controls(tsa, version):
    tsa.write("gpubThpCmdBak", 0, "Q", SCRATCH + 0x9000)
    period_field = ("gstTimeCtrlCfg", 10) if version == "B12" else ("gstCommon", 0x1eb)
    tsa.write(*period_field, "H", 4167)
    check("initial delay", tsa.call("TsaGetInterpolateReportConfig"), 0)
    check("inactive mode", request_interpolation(tsa, True), 0)
    tsa.write("gstCommon", 1, "B", 1)
    delays = {}
    for period, expected in ((8333, 4166), (2083, 1041), (4167, 2083)):
        tsa.write(*period_field, "H", period)
        delays[period] = request_interpolation(tsa, True)
        check(f"period {period}", delays[period], expected)
        check("disable", request_interpolation(tsa, False), 0)
    tsa.write("gstDurationXdata", 10, "B", 1)
    guarded = request_interpolation(tsa, True)
    check("duration field set", guarded, 0 if version in ("MR1", "B24", "B25") else 2083)
    tsa.write("gstDurationXdata", 10, "B", 0)
    check("enable", request_interpolation(tsa, True), 2083)
    return {"simulated_period_to_delay_us": delays, "duration_field_set_us": guarded}


def verify_coordinates(tsa, tsc):
    # Synthetic output of the coordinate stage, indexed by vendor track ID.
    tsa.write("gstTouchPannelCfg", 0x14, "B", SLOTS)
    moved = [(1, 5002, 34404, 230), PAIR[1]]
    sequence = [
        (PAIR, PAIR),
        (moved, [(1, 4517, 34202, 230), PAIR[1]]),
        (PAIR, [(1, 4517, 34202, 202), PAIR[1]]),
        (PAIR, PAIR),
        (PAIR[1:], PAIR[1:]),
        ([], []),
        (PAIR, PAIR),
    ]
    results = []
    for points, intermediate in sequence:
        for axis, empty in enumerate((65535, 65535, 0)):
            address = SCRATCH + 0x10000 + axis * 64
            tsa.write("gstCoordComOutput", axis * 8, "Q", address)
            values = [empty] * 12
            for point in points:
                values[point[0]] = point[axis + 1]
            tsa.cpu.mem_write(address, struct.pack("<12H", *values))
        tsa.call("GetInsertPoint")
        tsa.call("ThpTouchReport")
        results.append({
            "interpolated": verify_report(tsa, tsc, intermediate, interpolated=True),
            "normal": verify_report(tsa, tsc, points),
        })
    return results


def verify_ic_info(afe, raw):
    """Feed a complete v1 probe block into the AFE without issuing device I/O."""
    if not 226 <= len(raw) <= 288:
        raise ValueError(f"Unexpected v1 IC size {len(raw)}")
    check("IC length", struct.unpack_from("<H", raw)[0], len(raw))
    check("IC version", raw[3], 1)
    afe.cpu.mem_write(BUFFER, raw)
    check("AFE is_risk_data", afe.call("is_risk_data", BUFFER, len(raw)), 0)
    check("AFE IC checksum", afe.call("checksum_cmp", BUFFER, len(raw), 0), 0)

    # The packed input has five counted uint16 arrays before a 187-byte tail.
    # Check the exact extent before calling the vendor's lengthless converter.
    arrays = []
    offset = 32
    for limit in (5, 6, 6, 6, 8):
        count = raw[offset]
        if count > limit:
            raise ValueError(f"IC count {count} at {offset:#x} exceeds {limit}")
        end = offset + 1 + count * 2
        arrays.append(raw[offset + 1:end])
        offset = end
    check("IC tail and checksum length", len(raw) - offset, 187 + 2)

    fw = afe.addresses["fw_info"]
    afe.call("convert_fw_info", fw, BUFFER)
    expanded = bytes(afe.cpu.mem_read(fw, 288))
    check("AFE IC header", expanded[:32], raw[:32])
    check("AFE IC tail", expanded[0x63:0x11e], raw[offset:-2])
    afe.call("init_hw_cap")
    cap = afe.cpu.mem_read(afe.addresses["hw_cap"], 192)
    dimensions = struct.unpack_from("<HH", cap)
    check("AFE dimensions", dimensions, (raw[0x1c], raw[0x1d]))
    for index, values in enumerate(arrays):
        field = 0x68 + 16 * index
        check(f"AFE count {index}", cap[field] * 2, len(values))
        if values:
            pointer, = struct.unpack_from("<Q", cap, field + 8)
            check(f"AFE array {index}", bytes(afe.cpu.mem_read(pointer, len(values))), values)
    address, limit = struct.unpack_from("<IH", expanded, 0x75)
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "hw_cap_dimensions": dimensions,
        "array_counts": [len(group) // 2 for group in arrays],
        "config_address": address,
        "config_payload_limit": limit,
    }


def verify_config(afe, raw, ic):
    """Validate a binary chip read or a comma-separated goodix_config.cfg."""
    if raw.startswith(b"0x"):
        raw = bytes(int(token, 16) for token in raw.strip().split(b","))
    if len(raw) < 68:
        raise ValueError("Missing config header or payload checksum")
    size, = struct.unpack_from("<H", raw, 0x3b)
    check("config length", len(raw), 64 + size)
    if size % 2 or (ic and size > ic["config_payload_limit"]):
        raise ValueError(f"Invalid config payload size {size}")
    afe.cpu.mem_write(BUFFER, raw)
    check("AFE config header", afe.call("checksum_cmp", BUFFER, 64, 0), 0)
    check("AFE config payload", afe.call("checksum_cmp", BUFFER + 64, size, 1), 0)
    return {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw), "payload_bytes": size}


def verify(directory, ic_info=None, config=None):
    images = [(directory / f"libgdix_{name}.so").read_bytes() for name in ("tsa", "tsc")]
    hashes = tuple(hashlib.sha256(image).hexdigest() for image in images)
    version = next((name for name, pair in LIBRARY_PAIRS.items() if pair == hashes), None)
    if not version:
        raise ValueError(f"{directory}: verify field offsets for this TSA/TSC pair first {hashes}")
    sizes = verify_packets(VendorLibrary(images[0]), VendorLibrary(images[1]))
    tsa = VendorLibrary(images[0])
    tsc = VendorLibrary(images[1])
    result = {
        "version": version,
        "sha256": dict(zip(("tsa", "tsc"), hashes)),
        "packet_sizes": sizes,
        "controls": verify_controls(tsa, version),
        "synthetic_coordinate_reports": verify_coordinates(tsa, tsc),
    }
    if ic_info is not None or config is not None:
        image = (directory / "libgdix_afeH018AM2900.so").read_bytes()
        digest = hashlib.sha256(image).hexdigest()
        check(f"{version} AFE SHA-256", digest, AFE_HASHES[version])
        result["sha256"]["afe"] = digest
        afe = VendorLibrary(image)
        if ic_info is not None:
            result["ic_info"] = verify_ic_info(afe, ic_info)
        if config is not None:
            result["config"] = verify_config(afe, config, result.get("ic_info"))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directories", type=Path, nargs="+")
    parser.add_argument("--ic-info", type=Path, help="Binary hw.nx789j_touch_ic_info v1 snapshot")
    parser.add_argument("--config", type=Path, help="Binary config read or goodix_config.cfg")
    args = parser.parse_args()
    try:
        ic_info = args.ic_info.read_bytes() if args.ic_info else None
        config = args.config.read_bytes() if args.config else None
        print(json.dumps([verify(path, ic_info, config) for path in args.directories], indent=2))
    except (OSError, ValueError) as error:
        parser.error(str(error))
