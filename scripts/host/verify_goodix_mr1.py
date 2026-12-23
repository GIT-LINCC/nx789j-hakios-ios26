#!/usr/bin/env python3
"""Replay an NX789J EEA 10.0.10MR1 Goodix matrix through the device's own libraries.

Inputs are read-only local snapshots. The decoded frame is re-encoded using
the vendor routine. This is not a wire capture or a reconstruction of history.
"""

import argparse
import hashlib
import json
import struct
from pathlib import Path

import unicorn
from unicorn import arm64_const as arm

from verify_goodix_config_path import (
    EEA_PARAMS, FLASH_HASHES, MAIN, Replay, blocks, capability_packet, send,
)
from verify_goodix_stock import (
    AFE_HASHES, BUFFER, LIBRARY_PAIRS, VendorLibrary, check, verify_config,
    verify_ic_info, verify_report,
)


class DeviceTSA(Replay):
    """Isolated fixed-size heap for the stock initialization and one frame."""

    HEAP = 0x42000000
    SIZE = 8 * 1024 * 1024

    def __init__(self, image, flash):
        super().__init__(image, {MAIN: flash})
        self.cpu.mem_map(self.HEAP, self.SIZE)
        self.heap = self.HEAP
        self.large_buffer = None

    def external(self, cpu, address, size, context):
        name = self.imports[address]
        first = cpu.reg_read(arm.UC_ARM64_REG_X0)
        second = cpu.reg_read(arm.UC_ARM64_REG_X1)
        if name in ("malloc", "calloc"):
            length = first * second if name == "calloc" else first
            result = self.heap
            self.heap += (length + 15) & ~15
            if self.heap > self.HEAP + self.SIZE:
                raise ValueError("TSA replay heap exhausted")
            # Unicorn zero-initializes fresh pages. No freed block is reused.
            if length == 0x400000:
                self.large_buffer = result
        elif name == "memset" and cpu.reg_read(arm.UC_ARM64_REG_X2) == 0x400000:
            check("TSA pool address", first, self.large_buffer)
            cpu.mem_write(first, bytes([second & 255]) * 0x400000)
            result = first
        else:
            return super().external(cpu, address, size, context)
        cpu.reg_write(arm.UC_ARM64_REG_X0, result)
        cpu.reg_write(arm.UC_ARM64_REG_PC, cpu.reg_read(arm.UC_ARM64_REG_LR))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def repack_ic(expanded):
    """Undo the padding in AFE fw_info. The checksum is regenerated."""
    check("fw_info length", len(expanded), 288)
    packed = bytearray(expanded[:32])
    for offset, limit in ((32, 5), (43, 6), (56, 6), (69, 6), (82, 8)):
        count = expanded[offset]
        if count > limit:
            raise ValueError(f"Invalid array count at {offset}")
        packed.extend(expanded[offset:offset + 1 + 2 * count])
    packed.extend(expanded[99:286])
    check("IC length", len(packed) + 2, struct.unpack_from("<H", packed)[0])
    packed.extend(struct.pack("<H", sum(packed) & 65535))
    return bytes(packed)


def initialize(directory):
    images = [(directory / f"libgdix_{n}.so").read_bytes() for n in ("tsa", "tsc")]
    check("device libraries", tuple(map(digest, images)), LIBRARY_PAIRS["MR1"])
    image = (directory / "libgdix_afeH018AM2900.so").read_bytes()
    check("device AFE", digest(image), AFE_HASHES["MR1"])
    flash = (directory / MAIN).read_bytes()
    check("THP file", digest(flash), FLASH_HASHES["EEA"])
    expanded = (directory / "afe_fw_info.bin").read_bytes()
    config = (directory / "tsa_config.bin").read_bytes()
    check("device fw_info", digest(expanded),
          "54d10623a90e044df1f8706d8cf6e029229be05888e45991af7455ab3bf2948a")
    check("runtime config", digest(config),
          "22d986d3e1ed6530a87cd8275b15b6d4c2b6d4cdca6ea48bdd07c3f8d4368fe9")

    afe = VendorLibrary(image)
    ic = verify_ic_info(afe, repack_ic(expanded))
    check("AFE round trip", afe.cpu.mem_read(afe.addresses["fw_info"], 288), expanded)
    verify_config(afe, config, ic)
    cap = afe.cpu.mem_read(afe.addresses["hw_cap"], 192)
    for offset in (16, 32, 88, 112, 128, 144, 160, 176):
        cap[offset:offset + 8] = bytes(8)
    check("AFE non-pointer fields", cap, (directory / "hw_cap_scalar.bin").read_bytes())

    tsa = DeviceTSA(images[0], flash)
    tsa.cpu.mem_write(BUFFER, b"9916\0")
    tsa.call("ReplayUnpackInitInfo", 0x100003ee, BUFFER, 5)
    capability, arrays = capability_packet(afe, images[1])
    config_packet = send(images[1], config)
    for packet in (capability, config_packet):
        tsa.cpu.mem_write(BUFFER, packet)
        check("TsaInit", tsa.call("TsaInit", BUFFER, len(packet)), 0)
    check("closed files", tsa.handles, {})
    check("writes", tsa.writes, [])
    check("config blocks", digest(b"".join(blocks(tsa).values())), EEA_PARAMS)
    check("file header", tsa.cpu.mem_read(tsa.addresses["gstCfgHeadBakNcln"], 64), flash[1:65])
    check("GetConfig", tsa.call("GetConfig", BUFFER, BUFFER - 4), 0)
    check("config length", tsa.cpu.mem_read(BUFFER - 4, 4), struct.pack("<I", len(config)))
    check("config contents", digest(tsa.cpu.mem_read(BUFFER, len(config))), digest(config))
    for key, data in arrays.items():
        getter = "GetAfe" + key
        check(key + " count", tsa.call(getter + "Num"), len(data) // 2)
        if data:
            check(key, tsa.cpu.mem_read(tsa.call(getter), len(data)), data)
    return tsa, VendorLibrary(images[1]), {
        "repacked_ic": ic,
        "capability_packet_bytes": len(capability),
        "config_packet_bytes": len(config_packet),
        "scan_periods": [v for v, in struct.iter_unpack("<H", arrays["ScanRate"])],
    }


def frame_fields(packet):
    """Extract group 7 from a complete TsaGetFrameData packet."""
    groups = []
    fields = {}
    offset = 0
    while offset < len(packet):
        if offset + 8 > len(packet):
            raise ValueError("Truncated replay item")
        key, size = struct.unpack_from("<II", packet, offset)
        offset += 8
        data = packet[offset:offset + size]
        check("replay item size", len(data), size)
        offset += size
        if key in (0x1000000, 0x1000001):
            check("group size", size, 2)
            group = int.from_bytes(data, "little")
            if key == 0x1000000:
                groups.append(group)
            elif not groups or groups.pop() != group:
                raise ValueError("Mismatched group")
        elif groups == [5, 7]:
            if key in fields:
                raise ValueError(f"Duplicate replay item {key:#x}")
            fields[key] = data
    check("unclosed groups", groups, [])
    return fields


# (ADC metadata, matrix, bytes, pointer offset in this TSA's gstCommon)
MATRICES = (
    (0x1001789, 0x100177a, 1440, 0xb1),
    (0x100178a, 0x100177f, 116, 0xa1),
    (0x1001791, 0x1001782, 400, 0xe9),
)


def rebuild_frame(tsa, fields):
    header = fields[0x800179f][:14]
    check("frame kind", header[:3], b"\x80\x02\x07")
    check("header sum", sum(header[:12]), int.from_bytes(header[12:14], "little"))
    frame = bytearray(header)
    for metadata, key, size, _ in MATRICES:
        check("ADC size", len(fields[metadata]), 6)
        check("matrix size", len(fields[key]), size)
        tsa.cpu.mem_write(BUFFER, fields[key])
        tsa.call("gdix_encrypt", BUFFER, BUFFER + 4096, size)
        frame.extend(fields[metadata])
        frame.extend(tsa.cpu.mem_read(BUFFER + 4096, size))
    frame.extend(header[4:6])
    check("frame length", len(frame), int.from_bytes(header[6:8], "little"))
    return bytes(frame)


def verify(directory):
    tsa, tsc, result = initialize(directory)
    packet = (directory / "idle_tsa_frame.tlv").read_bytes()
    check("retained frame", digest(packet),
          "f5803f5cc2fd7d19938e61a72c74b873a9afdf48070072a1576a8254e18021c0")
    fields = frame_fields(packet)
    frame = rebuild_frame(tsa, fields)
    decoded = []

    def observe(cpu, address, size, context):
        check("ParseFramedata", cpu.reg_read(arm.UC_ARM64_REG_W0), 0)
        for _, key, length, offset in MATRICES:
            pointer, = struct.unpack("<Q", cpu.mem_read(tsa.addresses["gstCommon"] + offset, 8))
            check(f"matrix {key:#x}", digest(cpu.mem_read(pointer, length)), digest(fields[key]))
            decoded.append(length)

    # Immediately after ParseFramedata, before any further processing.
    address = tsa.addresses["ProcessFramedata"] + 0xcc
    hook = tsa.cpu.hook_add(unicorn.UC_HOOK_CODE, observe, begin=address, end=address)
    try:
        tsa.cpu.mem_write(BUFFER, frame)
        check("TsaProcessingFrame", tsa.call("TsaProcessingFrame", BUFFER, len(frame)), 0)
    finally:
        tsa.cpu.hook_del(hook)
    check("decoded sizes", decoded, [1440, 116, 400])
    result["rebuilt_frame_sha256"] = digest(frame)
    result["decoded_bytes"] = decoded
    result["report"] = verify_report(tsa, tsc, [])
    tsa.cpu.mem_write(BUFFER - 4, struct.pack("<I", 65536))
    check("TsaGetFrameData", tsa.call("TsaGetFrameData", BUFFER, BUFFER - 4), 0)
    size, = struct.unpack("<I", tsa.cpu.mem_read(BUFFER - 4, 4))
    check("repacked size", size, len(packet))
    output = frame_fields(bytes(tsa.cpu.mem_read(BUFFER, size)))
    for metadata, _, _, _ in MATRICES:
        check("ADC metadata", output[metadata], fields[metadata])
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    print(json.dumps(verify(parser.parse_args().directory), indent=2))
