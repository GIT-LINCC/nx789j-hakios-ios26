#!/bin/bash
set -euo pipefail

BASE=/root/hakios-nx789j
K="$BASE/out/mach.development.bcm2837"
OUT="$BASE/out"

echo "=== 1. File & Mach-O header ==="
ls -la "$K" "$OUT/hello" "$OUT/pac_keys"
sha256sum "$K" "$OUT/hello" "$OUT/pac_keys"
/opt/unixnu-linux/CommandLineTools/usr/bin/otool -hv "$K" "$OUT/hello" "$OUT/pac_keys"

echo "=== 2. Python Mach-O ABI, sections & fixups audit ==="
python3 - "$K" "$OUT/hello" "$OUT/pac_keys" << 'PY'
import struct, sys

for path in sys.argv[1:]:
    with open(path, 'rb') as f:
        hdr = f.read(32)
        magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack('<8I', hdr)
        assert magic == 0xfeedfacf, f"{path}: bad magic {magic:#x}"
        assert cputype == 0x0100000c, f"{path}: bad cputype {cputype:#x}"
        assert (cpusub & 0xffffffff) == 0x80000002, f"{path}: expected cpusubtype 0x80000002, got {cpusub:#x}"
        print(f"OK Mach-O {path}: cputype={cputype:#x} cpusubtype={cpusub:#010x} ncmds={ncmds}")

        cmds_raw = f.read(sizeofcmds)
        off = 0
        sections = []
        has_chained_fixups = False
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from('<II', cmds_raw, off)
            if cmd == 0x19:  # LC_SEGMENT_64
                segname = cmds_raw[off+8:off+24].split(b'\0', 1)[0].decode('ascii', 'replace')
                nsects, = struct.unpack_from('<I', cmds_raw, off+64)
                for s in range(nsects):
                    soff = off + 72 + s * 80
                    sectname = cmds_raw[soff:soff+16].split(b'\0', 1)[0].decode('ascii', 'replace')
                    sections.append(f"{segname},{sectname}")
            elif cmd == 0x80000034:  # LC_DYLD_CHAINED_FIXUPS
                has_chained_fixups = True
            off += cmdsize
        if path.endswith("mach.development.bcm2837"):
            pac_sects = [s for s in sections if "pac" in s.lower() or "auth" in s.lower() or "const" in s.lower()]
            print("  sections count:", len(sections), "pac/auth/const sample:", pac_sects[:20])
            print("  has LC_DYLD_CHAINED_FIXUPS:", has_chained_fixups)
PY

echo "=== 3. Checking real arm64e ptrauth instructions in mach.development.bcm2837 ==="
OBJDUMP="$(command -v llvm-objdump || command -v llvm-objdump-18)"
"$OBJDUMP" -d --mcpu=apple-a14 "$K" > "$BASE/tmp_test/kernel.disasm.txt"
python3 - "$BASE/tmp_test/kernel.disasm.txt" << 'PY'
import re, sys
p = sys.argv[1]
counts = {}
pats = ("pacia", "pacib", "pacda", "pacdb", "pacga", "autia", "autib", "autda", "autdb", "retab", "retaa", "blraa", "blrab", "braa", "brab", "pacibsp", "autibsp")
rx = re.compile(r'\b(' + '|'.join(pats) + r')\b')
samples = []
with open(p, 'r', errors='replace') as f:
    for line in f:
        m = rx.search(line)
        if m:
            op = m.group(1)
            counts[op] = counts.get(op, 0) + 1
            if len(samples) < 12:
                samples.append(line.strip())
total = sum(counts.values())
print("  ptrauth insn counts:", counts)
print("  total ptrauth insns:", total)
assert total > 0, "NO ptrauth instructions emitted in kernel!"
for s in samples[:6]:
    print("   sample:", s)
PY

echo "=== 4. Checking hakios_soc symbols & NX789J strings ==="
/opt/unixnu-linux/CommandLineTools/usr/bin/nm -n "$K" > "$BASE/tmp_test/kernel-symbols.txt"
for sym in _hakios_soc_device _hakios_soc_facts _hakios_soc_is_sm8750 _hakios_soc_device_info; do
  grep -q " ${sym}\$" "$BASE/tmp_test/kernel-symbols.txt" || { echo "MISSING symbol $sym"; exit 1; }
  echo "  symbol OK: $sym"
done

strings "$K" > "$BASE/tmp_test/kernel-strings.txt"
for st in "nx789j" "dada" "dodge" "sm8750" "GT9916" "nubia RedMagic 10 Pro (NX789J)"; do
  grep -Fxq "$st" "$BASE/tmp_test/kernel-strings.txt" || { echo "MISSING string: $st"; exit 1; }
  echo "  string OK: $st"
done

echo "STEP5_KERNEL_AND_USERLAND_VERIFIED_OK"
