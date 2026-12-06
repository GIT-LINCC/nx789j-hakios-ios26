#!/usr/bin/env python3
"""Generate deterministic NX789J (RedMagic 10 Pro, SM8750) camera register tables
from stock vendor sensormodule .bin blobs (Parameter Parser V5.0.7.3).

Emits patches/xnu-12377/added/bsd/dev/nx789j_cam_tables.h containing:
  - nx_ov50e40_mode1[352]  : Rear Wide OV50E40 4096x3072 3-trio C-PHY (12.5MP 100% 4:3 FOV @ 30fps)
  - nx_ov50e40_mode7[352]  : Rear Wide OV50E40 1920x1080 3-trio C-PHY (fallback via cam_wide_1080p=1)
  - nx_ov16a1q_mode1[650]  : Front UDC OV16A1Q 2304x1728 4-lane D-PHY (self-contained w/ 0x0103=1)
  - nx_ov50d40_init[1649]  : Rear Ultra-Wide OV50D40 init table
  - nx_ov50d40_mode0[116]  : Rear Ultra-Wide OV50D40 4096x3072 4-lane D-PHY (12.5MP 100% 4:3 FOV @ 30fps)
  - nx_ov50d40_mode1[116]  : Rear Ultra-Wide OV50D40 3840x2160 4-lane D-PHY (fallback via cam_uw_4k16x9=1)
  - DW9784 VCM actuator & active OIS / centering constants (extracted & verified from ov50e40_aston.bin)
"""
import hashlib
import pathlib
import struct
import sys
import zlib

CAM_DIR = pathlib.Path(r"L:\hakios-artifacts\nx789j\vendor-periph-dump\camera\sensormodules")
OUT_HDR = pathlib.Path(__file__).resolve().parents[2] / "patches/xnu-12377/added/bsd/dev/nx789j_cam_tables.h"


class V5073Module:
    def __init__(self, path: pathlib.Path):
        self.path = path
        self.data = path.read_bytes()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        assert self.data.startswith(b"QTI Chromatix Header\0"), f"{path.name}: bad magic"
        assert self.data[0x28:0x3C] == b"Parameter Parser V5.", f"{path.name}: bad parser label"
        declared_len = struct.unpack_from("<I", self.data, 0x1C)[0]
        assert declared_len == len(self.data) - 4, f"{path.name}: length mismatch"
        crc = struct.unpack_from("<I", self.data, len(self.data) - 4)[0]
        assert crc == zlib.crc32(self.data[:-4]), f"{path.name}: CRC32 mismatch"

        sections = {}
        for i in range(4):
            kind, offset, size = struct.unpack_from("<3I", self.data, 0xA8 + i * 12)
            sections[kind] = (offset, size)
        self.pool, self.pool_size = sections[1]
        self.named = {}
        off, sz = sections[0]
        for at in range(off, off + sz, 60):
            name = self.data[at + 4:at + 36].split(b"\0", 1)[0].decode("ascii")
            fields = struct.unpack_from("<6I", self.data, at + 36)
            self.named[name] = fields[3:5]
        self.numeric = {}
        off, sz = sections[3]
        for at in range(off, off + sz, 16):
            sid, ref, length, canonical = struct.unpack_from("<4I", self.data, at)
            self.numeric[sid] = (ref, length, canonical)

    def words(self, raw, offset, count):
        return struct.unpack_from("<" + "I" * count, raw, offset)

    def value(self, sid, expected=None):
        ref, size, _ = self.numeric[sid]
        if expected is not None:
            assert size == expected, f"sid {sid}: size {size} != {expected}"
        return self.data[self.pool + ref:self.pool + ref + size]

    def array(self, raw, offset, stride):
        count, sid = self.words(raw, offset, 2)
        if count == 0:
            return []
        vals = self.value(sid, count * stride)
        return [vals[i * stride:(i + 1) * stride] for i in range(count)]

    def optional(self, raw, offset, width=None):
        present, sid = self.words(raw, offset, 2)
        if not present:
            return None
        payload = self.value(sid)
        if width is not None:
            assert len(payload) == width
        return payload

    def decode_reg_array(self, raw, offset):
        count, sid = self.words(raw, offset, 2)
        if count == 0:
            return []
        vals = self.value(sid)
        stride = len(vals) // count
        assert stride * count == len(vals)
        regs = []
        for i in range(count):
            s = vals[i * stride:(i + 1) * stride]
            w = self.words(s, 0, stride // 4)
            if stride == 56:
                addr, dcnt, dsid, at, dt, op = w[6], w[7], w[8], w[9], w[10], w[11]
                dp = self.optional(s, 48, 4)
                delay = struct.unpack("<I", dp)[0] if dp else 0
            elif stride == 48:
                addr, dcnt, dsid, at, dt, op = w[4], w[5], w[6], w[7], w[8], w[9]
                dp = self.optional(s, 40, 4)
                delay = struct.unpack("<I", dp)[0] if dp else 0
            else:
                raise ValueError(f"unsupported setting stride {stride}")
            dvals = list(self.words(self.value(dsid, dcnt * 4), 0, dcnt))
            regs.append((addr, dvals, at, dt, op, delay))
        return regs

    def driver_data(self):
        ref, sz = self.named["sensorDriverData"]
        assert sz == 680, f"{self.path.name}: unexpected sensorDriverData size {sz}"
        return self.data[self.pool + ref:self.pool + ref + sz]

    def init_regs(self):
        drv = self.driver_data()
        inits = self.array(drv, 512, 20)
        assert len(inits) == 1
        return self.decode_reg_array(inits[0], 12)

    def mode_regs(self, idx: int):
        drv = self.driver_data()
        res_wraps = self.array(drv, 296, 16)
        modes = self.array(res_wraps[0], 8, 340)
        md = modes[idx]
        mw = self.words(md, 0, 85)
        fps = struct.unpack_from("<d", md, 72)[0]
        streams = self.array(md, 28, 84)
        sw0 = self.words(streams[0], 0, 21)
        regs = self.decode_reg_array(md, 132)
        return {
            "w": sw0[5], "h": sw0[6], "dt": sw0[2], "bw": sw0[7],
            "cfa": mw[6], "llp": mw[11], "fll": mw[12], "pclk": mw[15],
            "fps": fps, "lanes": mw[22], "settle": mw[29], "is3ph": mw[30],
            "deskew": mw[31], "regs": regs,
        }


def fmt_reg16_table(name: str, regs: list, comment: str) -> str:
    for i, (addr, dvals, at, dt, op, delay) in enumerate(regs):
        assert at == 2 and dt == 1 and op == 0 and delay == 0 and len(dvals) == 1, (
            f"{name}[{i}] non-standard entry: {(hex(addr), dvals, at, dt, op, delay)}"
        )
        assert 0 <= addr <= 0xFFFF and 0 <= dvals[0] <= 0xFF
    lines = [
        f"/* {comment} */",
        f"static const struct nx_cam_reg16 {name}[{len(regs)}] = {{",
    ]
    for i in range(0, len(regs), 6):
        chunk = regs[i:i + 6]
        row = ", ".join(f"{{ 0x{r[0]:04x}u, 0x{r[1][0]:02x}u, 0u }}" for r in chunk)
        lines.append(f"\t{row},")
    lines.append("};\n")
    return "\n".join(lines)


def main():
    m50e = V5073Module(CAM_DIR / "com.zte.sensormodule.zte_ov50e40_aston.bin")
    m16a = V5073Module(CAM_DIR / "com.zte.sensormodule.zte_ov16a1q_aston.bin")
    m50d = V5073Module(CAM_DIR / "com.zte.sensormodule.zte_ov50d40_aston.bin")

    ov50e_m0 = m50e.mode_regs(0)
    assert (ov50e_m0["w"], ov50e_m0["h"], ov50e_m0["cfa"], ov50e_m0["lanes"], ov50e_m0["is3ph"]) == (8192, 6144, 4, 3, 1)
    assert len(ov50e_m0["regs"]) == 352 and ov50e_m0["llp"] == 550 and ov50e_m0["fll"] == 6818

    ov50e_m1 = m50e.mode_regs(1)
    assert (ov50e_m1["w"], ov50e_m1["h"], ov50e_m1["cfa"], ov50e_m1["lanes"], ov50e_m1["is3ph"]) == (4096, 3072, 4, 3, 1)
    assert len(ov50e_m1["regs"]) == 352

    ov50e_m2 = m50e.mode_regs(2)
    assert (ov50e_m2["w"], ov50e_m2["h"], ov50e_m2["cfa"], ov50e_m2["lanes"], ov50e_m2["is3ph"]) == (4096, 3072, 4, 3, 1)
    assert len(ov50e_m2["regs"]) == 350 and ov50e_m2["fll"] == 3128

    ov50e_m3 = m50e.mode_regs(3)
    assert (ov50e_m3["w"], ov50e_m3["h"], ov50e_m3["cfa"], ov50e_m3["lanes"], ov50e_m3["is3ph"]) == (4096, 3072, 4, 3, 1)
    assert len(ov50e_m3["regs"]) == 352

    ov50e_m4 = m50e.mode_regs(4)
    assert (ov50e_m4["w"], ov50e_m4["h"], ov50e_m4["cfa"], ov50e_m4["lanes"], ov50e_m4["is3ph"]) == (3840, 2160, 4, 3, 1)
    assert len(ov50e_m4["regs"]) == 349

    ov50e_m7 = m50e.mode_regs(7)
    assert (ov50e_m7["w"], ov50e_m7["h"], ov50e_m7["cfa"], ov50e_m7["lanes"], ov50e_m7["is3ph"]) == (1920, 1080, 4, 3, 1)
    assert len(ov50e_m7["regs"]) == 352

    ov16a_m1 = m16a.mode_regs(1)
    assert (ov16a_m1["w"], ov16a_m1["h"], ov16a_m1["cfa"], ov16a_m1["lanes"], ov16a_m1["is3ph"], ov16a_m1["deskew"]) == (2304, 1728, 1, 4, 0, 0)
    assert len(ov16a_m1["regs"]) == 650
    assert ov16a_m1["regs"][0][0] == 0x0103 and ov16a_m1["regs"][0][1] == [1]

    ov50d_init = m50d.init_regs()
    ov50d_m0 = m50d.mode_regs(0)
    assert (ov50d_m0["w"], ov50d_m0["h"], ov50d_m0["cfa"], ov50d_m0["lanes"], ov50d_m0["is3ph"], ov50d_m0["deskew"]) == (4096, 3072, 4, 4, 0, 1)
    assert len(ov50d_m0["regs"]) == 116
    ov50d_m1 = m50d.mode_regs(1)
    assert (ov50d_m1["w"], ov50d_m1["h"], ov50d_m1["cfa"], ov50d_m1["lanes"], ov50d_m1["is3ph"], ov50d_m1["deskew"]) == (3840, 2160, 4, 4, 0, 1)
    assert len(ov50d_init) == 1649 and len(ov50d_m1["regs"]) == 116
    ov50d_m2 = m50d.mode_regs(2)
    assert (ov50d_m2["w"], ov50d_m2["h"], ov50d_m2["cfa"], ov50d_m2["lanes"], ov50d_m2["is3ph"], ov50d_m2["deskew"]) == (4000, 3000, 4, 4, 0, 1)
    assert len(ov50d_m2["regs"]) == 116
    assert ov50d_init[0][0] == 0x0103 and ov50d_init[0][1] == [1]

    # Verify DW9784 actuator init & OISDriver active/centering sequences inside ov50e40_aston.bin
    act_ref, act_sz = m50e.named["actuatorDriver"]
    act_raw = m50e.data[m50e.pool + act_ref:m50e.pool + act_ref + act_sz]
    act_init = m50e.decode_reg_array(act_raw, 72)
    assert [(r[0], r[1], r[2], r[3], r[5]) for r in act_init] == [
        (0xD002, [0x0001], 2, 2, 4),
        (0xD001, [0x0001], 2, 2, 25),
        (0xEBF1, [0x56FA], 2, 2, 1),
    ], f"unexpected DW9784 init: {act_init}"

    ois_ref, ois_sz = m50e.named["OISDriver"]
    ois_raw = m50e.data[m50e.pool + ois_ref:m50e.pool + ois_ref + ois_sz]
    ois_init = m50e.decode_reg_array(ois_raw, 94)
    ois_enable = m50e.decode_reg_array(ois_raw, 102)
    ois_center = m50e.decode_reg_array(ois_raw, 110)
    ois_movie_wrap = m50e.value(m50e.words(ois_raw, 126, 2)[1])
    ois_still_wrap = m50e.value(m50e.words(ois_raw, 134, 2)[1])
    ois_movie = m50e.decode_reg_array(ois_movie_wrap, 0)
    ois_still = m50e.decode_reg_array(ois_still_wrap, 0)
    assert [(r[0], r[1], r[2], r[3], r[5]) for r in ois_init] == [
        (0xD002, [0x0001], 2, 2, 4),
        (0xD001, [0x0001], 2, 2, 25),
        (0xEBF1, [0x56FA], 2, 2, 0),
        (0x71E4, [0x02EE], 2, 2, 0),
    ], f"unexpected DW9784 OIS init: {ois_init}"
    assert [(r[0], r[1], r[2], r[3], r[5]) for r in ois_enable] == [
        (0x7012, [0x0001], 2, 2, 1),
        (0x7011, [0x0000], 2, 2, 1),
    ], f"unexpected DW9784 OIS enable: {ois_enable}"
    assert [(r[0], r[1], r[2], r[3], r[5]) for r in ois_center] == [
        (0x7012, [0x0001], 2, 2, 1),
        (0x7011, [0x0001], 2, 2, 1),
    ], f"unexpected DW9784 OIS center: {ois_center}"
    assert [(r[0], r[1], r[2], r[3], r[5]) for r in ois_movie] == [
        (0x7013, [0x8001], 2, 2, 1),
        (0x7014, [0x8000], 2, 2, 1),
    ], f"unexpected DW9784 OIS movie: {ois_movie}"
    assert [(r[0], r[1], r[2], r[3], r[5]) for r in ois_still] == [
        (0x7013, [0x8000], 2, 2, 1),
        (0x7014, [0x8000], 2, 2, 1),
    ], f"unexpected DW9784 OIS still: {ois_still}"

    hdr = f"""/*
 * Auto-generated by scripts/kernel/gen_nx789j_cam_tables.py — DO NOT HAND-EDIT.
 * Source stock vendor sensormodules (Parameter Parser V5.0.7.3, CRC32-verified):
 *   - com.zte.sensormodule.zte_ov50e40_aston.bin sha256={m50e.sha256[:16]}...
 *   - com.zte.sensormodule.zte_ov16a1q_aston.bin sha256={m16a.sha256[:16]}...
 *   - com.zte.sensormodule.zte_ov50d40_aston.bin sha256={m50d.sha256[:16]}...
 */
#ifndef _NX789J_CAM_TABLES_H_
#define _NX789J_CAM_TABLES_H_

#include <stdint.h>

struct nx_cam_reg16 {{
\tuint16_t reg;
\tuint8_t val;
\tuint8_t pad;
}};

/* DW9784 VCM Autofocus + Active OIS / Centering (CCI0-M1 GPIO 115/116, 7-bit 0x72, 16-bit BE reg & data) */
#define NX_DW9784_ADDR7                 0x72u   /* 8-bit 0xE4 */
#define NX_DW9784_REG_PWR_DN            0xD002u /* 0x0001 (+4 ms) */
#define NX_DW9784_REG_DSP_EN            0xD001u /* 0x0001 (+25 ms DSP boot) */
#define NX_DW9784_REG_UNLOCK            0xEBF1u /* 0x56FA (+1 ms unlock) */
#define NX_DW9784_REG_OIS_GYRO_CFG      0x71E4u /* 0x02EE (factory OISDriver init) */
#define NX_DW9784_OIS_GYRO_VAL          0x02EEu
#define NX_DW9784_REG_OIS_MODE          0x7012u /* 0x0001 (+1 ms) */
#define NX_DW9784_REG_OIS_CENTER        0x7011u /* 0x0000=OIS active, 0x0001=hold lens centered (+1 ms) */
#define NX_DW9784_REG_OIS_SUBMODE       0x7013u /* 0x8000=Still, 0x8001=Movie (+1 ms) */
#define NX_DW9784_REG_OIS_COMMIT        0x7014u /* 0x8000=commit submode (+1 ms) */
#define NX_DW9784_OIS_ON                0x0000u /* Factory OISDriver enableOIS */
#define NX_DW9784_OIS_CENTER_HOLD       0x0001u /* Factory OISDriver centering hold */
#define NX_DW9784_OIS_SERVO_OFF         0x0002u /* Factory OISDriver servoOff */
#define NX_DW9784_OIS_STILL             0x8000u /* Factory OISDriver Still mode */
#define NX_DW9784_OIS_MOVIE             0x8001u /* Factory OISDriver Movie mode */
#define NX_DW9784_OIS_COMMIT_VAL        0x8000u /* Factory OISDriver commit trigger for 0x7014 */
#define NX_DW9784_OIS_CAL_REG0          0x108Au /* Factory EEPROMDriverData SID 0x57ac OIS OTP cal regs */
#define NX_DW9784_OIS_CAL_REG1          0x108Cu
#define NX_DW9784_OIS_CAL_REG2          0x108Eu
#define NX_DW9784_OIS_CAL_REG3          0x1090u
#define NX_DW9784_REG_VCM_DAC           0xD013u /* 11-bit hardware AF register: logical 10-bit DAC << 1 */
#define NX_DW9784_DATA_SHIFT            1u      /* Factory actuatorDriver SID 0x5760 dataShift = 1 */
#define NX_DW9784_INIT_CODE             200u    /* Logical 10-bit DAC init code = 200 (0xD013 = 400 / 0x0190) */
#define NX_DW9784_PARK_CODE             133u    /* Stock ParkLens final resting DAC = 133 (0xD013 = 266) */
#define NX_DW9784_HYPERFOCAL_CODE       416u    /* Logical 10-bit DAC hyperfocal (~0.8m; 0xD013 = 832) */
#define NX_OV50E40_EEPROM_ADDR7         0x50u   /* Module EEPROM (8-bit 0xA0, 16-bit reg addr) */
#define NX_OV50E40_EEPROM_AWB_FLAG      0x000Bu /* com.zte.eeprom.ov50e40_aston.so: AWB flag + 0x000C..0x0017 + csum 0x0018 */
#define NX_OV50E40_EEPROM_AF_FLAG       0x0019u /* com.zte.eeprom.ov50e40_aston.so: AF flag + 0x001A..0x0022 + csum 0x0023 */
#define NX_OV50E40_EEPROM_AF_A_REG      0x001Au /* EEPROMDriverData + com.zte.eeprom.ov50e40_aston.so AF code #1 */
#define NX_OV50E40_EEPROM_AF_B_REG      0x001Cu /* EEPROMDriverData + com.zte.eeprom.ov50e40_aston.so AF code #2 */
#define NX_OV50E40_EEPROM_PD_BASE       0x070Eu /* PDAF2D: 0x070F ver, 0x0711 w(17), 0x0713 h(13), 0x0715 L, 0x08CF R */
#define NX_OV50E40_EEPROM_DCC_BASE      0x0A89u /* PDAF2D DCC: 0x0A89 Q, 0x0A8B w(8), 0x0A8D h(6), 0x0A8F..0x0AEE 8x6 */
#define NX_OV50E40_EEPROM_OIS_FLAG      0x105Du /* OIS info: 0x105E..0x1101 (164 B; first 8 B = 4xBE16 cal) + csum 0x1102 */
#define NX_OV50E40_EEPROM_OIS_CAL       0x105Eu /* 4xBE16 OTP words -> DW9784 0x108A/8C/8E/90 */
#define NX_OV16A1Q_EEPROM_ADDR7         0x54u   /* com.zte.eeprom.ov16a1q_aston.so (CCI1-M0, 8-bit 0xA8, 16-bit reg addr) */
#define NX_OV16A1Q_EEPROM_MOD_FLAG      0x0000u /* flag + 0x0001..0x0007 (7 B) + csum 0x0008 */
#define NX_OV16A1Q_EEPROM_AWB_FLAG      0x000Cu /* flag + 0x000D..0x0018 (12 B) + csum 0x0019 */
#define NX_OV16A1Q_EEPROM_LSC_FLAG      0x001Au /* flag + 0x001B..0x0702 (1768 B) + csum 0x0703 */
#define NX_OV50D40_EEPROM_ADDR7         0x51u   /* com.zte.eeprom.ov50d40_aston.so (CCI0-M0, 8-bit 0xA2, 16-bit reg addr) */
#define NX_OV50D40_EEPROM_MOD_FLAG      0x0000u /* flag + 0x0001..0x0009 (9 B) + csum 0x000A */
#define NX_OV50D40_EEPROM_AWB_FLAG      0x000Bu /* flag + 0x000C..0x0017 (12 B) + csum 0x0018 */
#define NX_OV50D40_EEPROM_LSC_FLAG      0x0024u /* flag + 0x0025..0x070C (1768 B) + csum 0x070D */
#define NX_DW9784_MAX_CODE              1023u   /* Max 10-bit logical DAC (0xD013 = 2046) */
#define NX_DW9784_SOFT_STEP             32u     /* Max logical DAC delta per soft-landing step (64 hw codes) */
#define NX_DW9784_STEP_US               300u    /* Settling interval between soft-landing steps */

{fmt_reg16_table("nx_ov50e40_mode0", ov50e_m0["regs"], "OV50E40_ASTON mode 0: 8192x6144 50MP on-chip QBC Remosaic RAW10 3-trio C-PHY (llp=550, fll=6818@20.00fps, 1931MHz)")}
{fmt_reg16_table("nx_ov50e40_mode1", ov50e_m1["regs"], "OV50E40_ASTON mode 1: 4096x3072 RAW10 3-trio C-PHY (llp=400, fll=6250@30.00fps + 4096x768 2PD)")}
{fmt_reg16_table("nx_ov50e40_mode2", ov50e_m2["regs"], "OV50E40_ASTON mode 2: 4096x3072 RAW10 3-trio C-PHY (llp=400, fll=3128@60.00fps + 4096x768 2PD, 4K60/1080p60 w/ PDAF)")}
{fmt_reg16_table("nx_ov50e40_mode3", ov50e_m3["regs"], "OV50E40_ASTON mode 3: 4096x3072 RAW10 3-trio C-PHY Night LongExp (llp=1650, fll=4544@10.00fps, line_ns=22007, max 1.44s)")}
{fmt_reg16_table("nx_ov50e40_mode4", ov50e_m4["regs"], "OV50E40_ASTON mode 4: 3840x2160 RAW10 3-trio C-PHY (llp=237, fll=2636@120.05fps -> 1080p120 / 4K60 no2pd fallback)")}
{fmt_reg16_table("nx_ov50e40_mode7", ov50e_m7["regs"], "OV50E40_ASTON mode 7: 1920x1080 RAW10 3-trio C-PHY (llp=237, fll=1318@240.00fps -> true 1080p240 Slo-Mo & fallback)")}
{fmt_reg16_table("nx_ov16a1q_mode1", ov16a_m1["regs"], "OV16A1Q_ASTON mode 1: 2304x1728 RAW10 GBRG 4-lane D-PHY (self-contained w/ 0x0103=1, llp=850, fll=3920@30fps)")}
{fmt_reg16_table("nx_ov50d40_init", ov50d_init, "OV50D40_ASTON init: 1649 regs (starts w/ 0x0103=1)")}
{fmt_reg16_table("nx_ov50d40_mode0", ov50d_m0["regs"], "OV50D40_ASTON mode 0: 4096x3072 RAW10 4-lane D-PHY deskew=1 (llp=850, fll=3920@30.01fps, 12.5MP 100% 4:3 FOV)")}
{fmt_reg16_table("nx_ov50d40_mode1", ov50d_m1["regs"], "OV50D40_ASTON mode 1: 3840x2160 RAW10 4-lane D-PHY deskew=1 (llp=650, fll=2564@60fps -> VTS=5128@30fps, fallback)")}
{fmt_reg16_table("nx_ov50d40_mode2", ov50d_m2["regs"], "OV50D40_ASTON mode 2: 4000x3000 RAW10 4-lane D-PHY deskew=1 Night LongExp (llp=4250, fll=3920@6.00fps, line_ns=42517, max 2.79s)")}
#endif /* _NX789J_CAM_TABLES_H_ */
"""
    OUT_HDR.write_text(hdr, encoding="utf-8", newline="\n")
    print(f"GENERATED {OUT_HDR} ({len(hdr):,} B)")
    print(f"  ov50e40_mode0 : {len(ov50e_m0['regs'])} regs ({ov50e_m0['w']}x{ov50e_m0['h']} fps={ov50e_m0['fps']:.2f})")
    print(f"  ov50e40_mode1 : {len(ov50e_m1['regs'])} regs ({ov50e_m1['w']}x{ov50e_m1['h']} fps={ov50e_m1['fps']:.2f})")
    print(f"  ov50e40_mode2 : {len(ov50e_m2['regs'])} regs ({ov50e_m2['w']}x{ov50e_m2['h']} fps={ov50e_m2['fps']:.2f})")
    print(f"  ov50e40_mode3 : {len(ov50e_m3['regs'])} regs ({ov50e_m3['w']}x{ov50e_m3['h']} fps={ov50e_m3['fps']:.2f})")
    print(f"  ov50e40_mode4 : {len(ov50e_m4['regs'])} regs ({ov50e_m4['w']}x{ov50e_m4['h']} fps={ov50e_m4['fps']:.2f})")
    print(f"  ov50e40_mode7 : {len(ov50e_m7['regs'])} regs ({ov50e_m7['w']}x{ov50e_m7['h']} fps={ov50e_m7['fps']:.2f})")
    print(f"  ov16a1q_mode1 : {len(ov16a_m1['regs'])} regs ({ov16a_m1['w']}x{ov16a_m1['h']} fps={ov16a_m1['fps']:.2f})")
    print(f"  ov50d40_init  : {len(ov50d_init)} regs")
    print(f"  ov50d40_mode0 : {len(ov50d_m0['regs'])} regs ({ov50d_m0['w']}x{ov50d_m0['h']} fps={ov50d_m0['fps']:.2f})")
    print(f"  ov50d40_mode1 : {len(ov50d_m1['regs'])} regs ({ov50d_m1['w']}x{ov50d_m1['h']} fps={ov50d_m1['fps']:.2f})")
    print(f"  ov50d40_mode2 : {len(ov50d_m2['regs'])} regs ({ov50d_m2['w']}x{ov50d_m2['h']} fps={ov50d_m2['fps']:.2f})")


if __name__ == "__main__":
    main()
