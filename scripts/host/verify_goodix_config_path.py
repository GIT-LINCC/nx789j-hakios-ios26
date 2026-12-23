#!/usr/bin/env python3
"""Run the stock NX789J TSC/TSA config exchange offline, with in-memory files."""

import argparse
import hashlib
import json
import struct
from pathlib import Path

import unicorn
from unicorn import arm64_const as arm

from verify_goodix_stock import (
    AFE_HASHES, BUFFER, LIBRARY_PAIRS, RETURN, SCRATCH, VendorLibrary, check,
    request_interpolation, verify_ic_info,
)


MAIN = "thp_cfg_9916.bin"
BACKUP = "thp_cfg_9916_bak.bin"
CALLBACK = RETURN + 0xff00


class Replay(VendorLibrary):
    """Only the two fixture files are visible to the emulated ARM code."""

    def __init__(self, image, files=None):
        super().__init__(image)
        self.files = dict(files or {})
        self.handles = {}
        self.heap = SCRATCH + 0x20000
        self.reads = []
        self.writes = []
        self.packet = None

    def init_packet(self, name, *args):
        self.imports[CALLBACK] = "TsaInit"
        self.write("tsa_lib", 0x40, "Q", CALLBACK)
        check(name, self.call(name, *args), 0)
        check("callback invoked", self.packet is not None, True)
        return self.packet

    def open_file(self, filename, flags):
        if flags & 0x40:  # O_CREAT
            self.files.setdefault(filename, b"")
        if filename not in self.files:
            return -1
        if flags & 0x200:  # O_TRUNC
            self.files[filename] = b""
        fd = max(self.handles, default=2) + 1
        self.handles[fd] = (filename, 0)
        return fd

    def external(self, cpu, address, size, context):
        name = self.imports[address]
        a, b, c, d = (cpu.reg_read(arm.UC_ARM64_REG_X0 + i) for i in range(4))
        result = 0
        if name == "malloc":
            result = self.heap
            self.heap += (a + 15) & ~15
            if self.heap > SCRATCH + 0x180000:
                raise ValueError("Scratch heap exhausted")
        elif name == "TsaInit":
            if self.packet is not None or not 0 < b <= 4096:
                raise ValueError(f"Unexpected initialization packet of {b} bytes")
            self.packet = bytes(cpu.mem_read(a, b))
        elif name == "thp_afe_get_hw_cap":
            result = BUFFER
        elif name == "gettimeofday":
            cpu.mem_write(a, struct.pack("<qq", 1, 0))
        elif name in ("__open_2", "open", "access"):
            path = bytes(cpu.mem_read(a, 128)).split(b"\0", 1)[0].decode()
            filename = path.rsplit("/", 1)[-1]
            if filename not in (MAIN, BACKUP):
                raise ValueError(f"Unexpected path: {path}")
            if name == "access":
                result = 0 if filename in self.files else -1
            else:
                result = self.open_file(filename, b)
        elif name == "__read_chk":
            if c > d:
                raise ValueError("Read exceeds destination")
            filename, offset = self.handles[a]
            data = self.files[filename][offset:offset + c]
            result = len(data)
            self.handles[a] = (filename, offset + result)
            self.reads.append((filename, c, result))
            if data:
                cpu.mem_write(b, data)
        elif name == "write":
            filename, offset = self.handles[a]
            previous = self.files[filename]
            data = bytes(cpu.mem_read(b, c))
            self.files[filename] = previous[:offset] + data + previous[offset + c:]
            self.handles[a] = (filename, offset + c)
            self.writes.append((filename, c))
            result = c
        elif name == "close":
            self.handles.pop(a)
        elif name not in ("free", "chmod"):
            return super().external(cpu, address, size, context)
        cpu.reg_write(arm.UC_ARM64_REG_X0, result)
        cpu.reg_write(arm.UC_ARM64_REG_PC, cpu.reg_read(arm.UC_ARM64_REG_LR))


def send(image, config):
    tsc = Replay(image)
    tsc.cpu.mem_write(BUFFER, config)
    packet = tsc.init_packet("tsa_config_send", BUFFER, len(config))
    check("config packet length", len(packet), 28 + len(config))
    return packet


def capability_packet(afe, tsc_image):
    # Each library has an independent address space. Relocate only the five
    # pointers consumed by tsa_afecap_init, keeping the original scalar fields.
    address = afe.call("thp_afe_get_hw_cap")
    check("AFE capability pointer", address, afe.addresses["hw_cap"])
    cap = afe.cpu.mem_read(address, 192)
    tsc = Replay(tsc_image)
    arrays = {}
    for i, key in enumerate(("ScanRate", "MutualFreq", "SelfTxFreq", "SelfRxFreq", "StylusFreq")):
        field = 0x68 + i * 16
        size = 2 * cap[field]
        source, = struct.unpack_from("<Q", cap, field + 8)
        dest = BUFFER + 256 + 32 * i
        arrays[key] = bytes(afe.cpu.mem_read(source, size)) if size else b""
        if size:
            tsc.cpu.mem_write(dest, arrays[key])
        struct.pack_into("<Q", cap, field + 8, dest)
    tsc.cpu.mem_write(BUFFER, bytes(cap))
    tsc.imports[CALLBACK + 4] = "thp_afe_get_hw_cap"
    tsc.write("afe_lib", 0x78, "Q", CALLBACK + 4)
    packet = tsc.init_packet("tsa_afecap_init")
    check("capability packet size", len(packet), 269 + sum(map(len, arrays.values())))
    return packet, arrays


def verify_capabilities(directory, version, images, raw):
    image = (directory / "libgdix_afeH018AM2900.so").read_bytes()
    check("AFE SHA-256", hashlib.sha256(image).hexdigest(), AFE_HASHES[version])
    afe = VendorLibrary(image)
    result = verify_ic_info(afe, raw)
    packet, arrays = capability_packet(afe, images[1])
    tsa = VendorLibrary(images[0])
    tsa.cpu.mem_write(BUFFER, packet)
    check("TsaInit capabilities", tsa.call("TsaInit", BUFFER, len(packet)), 0)
    dimensions = tsa.call("GetAfeDrvNum"), tsa.call("GetAfeSenNum")
    check("TSA dimensions", dimensions, result["hw_cap_dimensions"])
    for key, data in arrays.items():
        getter = "GetAfe" + key
        check(key + " count", tsa.call(getter + "Num"), len(data) // 2)
        if data:
            check(key, bytes(tsa.cpu.mem_read(tsa.call(getter), len(data))), data)
    result["packet_bytes"] = len(packet)
    result["packet_sha256"] = hashlib.sha256(packet).hexdigest()
    result["array_counts"] = {key: len(data) // 2 for key, data in arrays.items()}
    return result




def blocks(tsa):
    names = {address: name for name, address in tsa.addresses.items()}
    table = tsa.cpu.mem_read(tsa.addresses["gpstCfg"], 62 * 12)
    result = {}
    for size, address in struct.iter_unpack("<xBxxQ", table):
        if size:
            result[names[address]] = bytes(tsa.cpu.mem_read(address, size))
    check("nonempty entries", len(result), 48)
    check("total bytes", sum(map(len, result.values())), 1234)
    return result


def start(image, packet, files):
    tsa = Replay(image, files)
    tsa.cpu.mem_write(BUFFER, b"9916\0")
    tsa.call("ReplayUnpackInitInfo", 0x100003ee, BUFFER, 5)
    tsa.cpu.mem_write(BUFFER, packet)
    updates = []

    def record_update(cpu, address, size, context):
        updates.append(address)

    entry = tsa.addresses["FirmwareConfigUpdate"]
    tsa.cpu.hook_add(unicorn.UC_HOOK_CODE, record_update, begin=entry, end=entry)
    tsa.call("TsaInit", BUFFER, len(packet), stop_before="SoftwareInit")
    return tsa, len(updates)


def fixtures(directory):
    raw = (directory / "goodix_config.cfg").read_bytes()
    config = bytes(int(part, 16) for part in raw.strip().split(b","))
    flash = (directory / MAIN).read_bytes()
    check("config size", len(config), 2298)
    check("flash size", len(flash), 86017)
    check("embedded config", flash[1:1 + len(config)] == config, True)
    return config, flash


def periods(tsa, idle):
    table = tsa.cpu.mem_read(tsa.addresses["gpstStateTransferTable"], 600)
    edges = set(struct.iter_unpack("<III4xQ", table))
    for active_state, idle_state in ((2, 9), (3, 8)):
        to_idle = (active_state, 5, idle_state, tsa.addresses["ActiveToIdleAction"])
        to_active = (idle_state, 6, active_state, tsa.addresses["IdleToActiveAction"])
        check("idle transition", to_idle in edges, True)
        check("active transition", to_active in edges, True)

    # Run these two initializers independently. No matrix or AFE dimensions are assumed.
    tsa.call("FrameworkStateMachineInit")
    tsa.call("StatePeriodInit")
    expected = {2: 4166, 3: 2083, 8: idle, 9: idle}
    samples = []
    requests = []

    def observe(cpu, address, size, context):
        pointer = cpu.reg_read(arm.UC_ARM64_REG_X0)
        if address == tsa.addresses["GxTpSampleStart"]:
            samples.append(struct.unpack("<H", cpu.mem_read(pointer + 4, 2))[0])
        else:
            requests.append(bytes(cpu.mem_read(pointer, 13)))

    for name in ("GxTpSampleStart", "SetRequest"):
        entry = tsa.addresses[name]
        tsa.cpu.hook_add(unicorn.UC_HOOK_CODE, observe, begin=entry, end=entry)
    for state in expected:
        tsa.write("gstStateMachine", 0, "I", state)
        tsa.call("SampleStart", 2)
    check("periods at sample entry", samples, list(expected.values()))
    check("requests with fixed argument", requests, [bytes.fromhex("010000000700000005f102f800")] * 4)
    return expected


def verify_idle_requests(tsa, version, *, disabled):
    """Run just the no-touch timer branch, after its frame-dependent gates."""
    entry = tsa.addresses["ProcessFramedata"] + (0x604 if version == "BG" else 0x5d0)
    end = entry + 0x2a4
    requests = []

    def observe(cpu, address, size, context):
        pointer = cpu.reg_read(arm.UC_ARM64_REG_X0)
        kind, length = struct.unpack("<IH", cpu.mem_read(pointer, 6))
        check("idle request type", kind, 1)
        requests.append(bytes(cpu.mem_read(pointer + 6, length)).hex())

    target = tsa.addresses["SetRequest"]
    hook = tsa.cpu.hook_add(unicorn.UC_HOOK_CODE, observe, begin=target, end=target)
    tsa.write("gubFrameState", 0, "B", 2)
    tsa.write("gubCmdIdleEn", 0, "B", 1)
    tsa.write("guwCmdActiveToIdleTime", 0, "Q", 0xffff if disabled else 0)
    tsa.write("guiiNoTouchRecordTime", 0, "Q", 0)
    tsa.write("gubHaveSendRstIdleBaseLine", 0, "B", 0)
    tsa.write("gstCommon", 0x16, "B", 0)
    tsa.write("gstCommon", 0x31, "B", 0)
    # With no override the EEA table has 0 at +22 and 30 at +7.
    # The B25 code at 0x74fd0 then scales 30 by 100,000.
    expected = ["000004a2a600", "0000059f01a500"]
    probes = [(0, 0), (1_500_000, 0), (1_500_001, 1), (3_000_000, 1), (3_000_001, 2)]
    for elapsed, count in probes:
        now = 1_000_000 + elapsed
        tsa.write("gullProcTimeStamp", 0, "Q", now)
        cpu = tsa.cpu
        cpu.reg_write(arm.UC_ARM64_REG_SP, SCRATCH + 0x1f0000)
        cpu.reg_write(arm.UC_ARM64_REG_X29, SCRATCH + 0x1f0100)
        cpu.reg_write(arm.UC_ARM64_REG_X20, 2)
        cpu.reg_write(arm.UC_ARM64_REG_X21, now)
        cpu.reg_write(arm.UC_ARM64_REG_X23, tsa.addresses["gstCommon"])
        cpu.reg_write(arm.UC_ARM64_REG_X25, tsa.addresses["gullProcTimeStamp"])
        cpu.emu_start(entry, end, timeout=2_000_000, count=2000)
        check("idle branch exit", cpu.reg_read(arm.UC_ARM64_REG_PC), end)
        check(f"requests at {elapsed} us", requests, [] if disabled else expected[:count])
    tsa.cpu.hook_del(hook)
    return requests


def scan_commands(tsa, version):
    # Exercise the same synthetic active-mode precondition as verify_controls.
    tsa.write("gpubThpCmdBak", 0, "Q", SCRATCH + 0x9000)
    tsa.write("gstCommon", 1, "B", 1)
    result = {}
    for index in (0, 1, 2, 4, 255, 3):
        tsa.call("TsaCtrlState", 0x9d | (6 << 32) | (index << 48), 0)
        period, = struct.unpack("<H", tsa.cpu.mem_read(tsa.addresses["gstCommon"] + 0x1eb, 2))
        delay = request_interpolation(tsa, True)
        check("disable interpolation", request_interpolation(tsa, False), 0)
        result[index] = (period, delay)
    if version == "B12":
        expected = [(4166, 1041)] * 6
    else:
        expected = [(8333, 4166), (4167, 2083), (2083, 1041),
                    (2083, 1041), (2083, 1041), (8333, 4166)]
    check("0x9d period and 0xc1 delay", list(result.values()), expected)
    return result


def run_case(image, packet, config, flash, version, backup=None, corrupt=False):
    files = {MAIN: flash}
    if backup is not None:
        files[BACKUP] = backup
    tsa, updates = start(image, packet, files)
    check("config update count", updates, 0 if corrupt else 1)
    check("GetConfig", tsa.call("GetConfig", BUFFER, BUFFER + 4000), 0)
    check("TSC length", tsa.cpu.mem_read(BUFFER + 4000, 4), struct.pack("<I", len(config)))
    check("TSC bytes", tsa.cpu.mem_read(BUFFER, len(config)) == config, True)
    check("closed files", tsa.handles, {})
    expected_writes = []
    source = MAIN
    actual = 86017
    if version in ("B24", "B25"):
        source = BACKUP
        actual = 86017 if backup is None else 86033
        expected_writes.append((BACKUP, actual))
    check("backup writes", tsa.writes, expected_writes)
    reads = [r for r in tsa.reads if r[0] == source]
    if source == BACKUP:
        main_reads = [(MAIN, 86033, 86017)]
        if backup is None:
            main_reads.append((MAIN, 86033, 0))
        else:
            check("original backup read", reads[:1], [(BACKUP, 86033, 86017)])
            reads = reads[1:]
        check("main file reads", [r for r in tsa.reads if r[0] == MAIN], main_reads)
    check("config reads", reads, [(source, 86033, actual)] * (4 if corrupt else 2))
    values = blocks(tsa)
    if corrupt:
        check("rejected data", any(map(any, values.values())), False)
        return None
    check("header", tsa.cpu.mem_read(tsa.addresses["gstCfgHeadBakNcln"], 64), flash[1:65])
    check("config ID", tsa.cpu.mem_read(tsa.addresses["guiConfigId"], 4), flash[31:35])
    return tsa, values


EEA_PARAMS = "2df2ca4d529067d4f56b27f1d4c5951f2dc476383bbc6873f83012528da1e997"
FLASH_HASHES = {
    "BG": "3aa9994ad49673e9a5cae2b8d84efbb9ce2002b3e72fb3d9720187f60eab4f08",
    "B12": "35ccecbd30c1b9c5f14ab7a31a377be2b86190cdd91620edd774796ecfa83833",
    "B24": "ddb8271f5af440755aeaa36773b3ab0d744ad7a74381f11e77b36e7930f5f596",
    "B25": "ddb8271f5af440755aeaa36773b3ab0d744ad7a74381f11e77b36e7930f5f596",
    "EEA": "553eac03998afe405acf3d8cd502c59ef531f462829a29d8bb7cd1fbfacff5b0",
}


def verify(root, version, eea, retained, ic_info=None):
    directory = root / version
    images = [(directory / f"libgdix_{name}.so").read_bytes() for name in ("tsa", "tsc")]
    hashes = tuple(hashlib.sha256(image).hexdigest() for image in images)
    check(version, hashes, LIBRARY_PAIRS[version])
    image, tsc = images
    local, flash = fixtures(directory)
    check("ROM file", hashlib.sha256(flash).hexdigest(), FLASH_HASHES[version])
    original = send(tsc, local)
    alternate = send(tsc, eea)
    native, rom = run_case(image, original, local, flash, version)
    same_device, reference = run_case(image, alternate, eea, retained, version)
    digest = hashlib.sha256(b"".join(reference.values())).hexdigest()
    check("EEA blocks", digest, EEA_PARAMS)
    # Cross both input sources, with and without the other version's backup.
    for backup in (None, retained):
        _, observed = run_case(image, alternate, eea, flash, version, backup)
        check("ROM differences", [k for k in rom if observed[k] != rom[k]], [])
    replay, observed = run_case(image, original, local, retained, version)
    check("EEA differences", [k for k in reference if observed[k] != reference[k]], [])
    _, observed = run_case(image, original, local, retained, version, flash)
    check("EEA backup differences", [k for k in reference if observed[k] != reference[k]], [])
    idle_requests = verify_idle_requests(replay, version, disabled=False)
    verify_idle_requests(replay, version, disabled=True)
    damaged = bytearray(retained)
    damaged[len(eea)] ^= 1  # The config begins at file offset 1.
    run_case(image, alternate, eea, bytes(damaged), version, corrupt=True)
    result = {
        "version": version,
        "eea_blocks_sha256": digest,
        "eea_simulated_idle_requests": idle_requests,
        "changed_blocks": sorted(k for k in rom if rom[k] != reference[k]),
        "rom_periods": periods(native, 10000 if version in ("B24", "B25") else 16666),
        "eea_periods": periods(same_device, 16666),
        "rom_commands": scan_commands(native, version),
        "eea_commands": scan_commands(same_device, version),
    }
    if ic_info is not None:
        result["capabilities"] = verify_capabilities(directory, version, images, ic_info)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="Directory containing BG, B12, B24, B25 and EEA")
    parser.add_argument("--ic-info", type=Path, help="Also replay a v1 binary IC snapshot via AFE/TSC/TSA")
    args = parser.parse_args()
    ic_info = args.ic_info.read_bytes() if args.ic_info else None
    eea, retained = fixtures(args.root / "EEA")
    check("EEA file", hashlib.sha256(retained).hexdigest(), FLASH_HASHES["EEA"])
    print(json.dumps([verify(args.root, v, eea, retained, ic_info) for v in ("BG", "B12", "B24", "B25")], indent=2))
