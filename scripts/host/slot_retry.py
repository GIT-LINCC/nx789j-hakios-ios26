"""Validate GPT CRCs and change only boot_a's retry count, on byte copies."""
import struct
import zlib

SECTOR = 4096
RETRY_MASK = 7 << 51


def validate(raw, first_lba, expected_header_lba):
    header_offset = (expected_header_lba - first_lba) * SECTOR
    assert 0 <= header_offset <= len(raw) - SECTOR
    h = struct.unpack_from('<8sIIIIQQQQ16sQIII', raw, header_offset)
    assert h[0] == b'EFI PART' and h[1] == 0x10000 and 92 <= h[2] <= SECTOR
    assert h[5] == expected_header_lba and h[11] <= 1024 and h[12] == 128
    header = bytearray(raw[header_offset:header_offset + h[2]])
    struct.pack_into('<I', header, 16, 0)
    assert zlib.crc32(header) == h[3], 'GPT header CRC mismatch'
    table_offset = (h[10] - first_lba) * SECTOR
    table_size = h[11] * h[12]
    assert 0 <= table_offset <= len(raw) - table_size
    table = raw[table_offset:table_offset + table_size]
    assert zlib.crc32(table) == h[13], 'GPT entry CRC mismatch'
    entries = {}
    for offset in range(0, table_size, h[12]):
        entry = table[offset:offset + h[12]]
        if entry[:16] == b'\0' * 16:
            continue
        name = entry[56:128].decode('utf-16-le').split('\0', 1)[0]
        assert name not in entries
        start, end, attr = struct.unpack_from('<QQQ', entry, 32)
        assert h[7] <= start <= end <= h[8]
        entries[name] = {'offset': table_offset + offset, 'start': start, 'end': end,
                         'attributes': attr, 'type_guid': entry[:16].hex()}
    return h, header_offset, table_offset, table_size, entries


def single_trial(raw, first_lba, expected_header_lba):
    h, ho, to, ts, entries = validate(raw, first_lba, expected_header_lba)
    b_attr = entries['boot_b']['attributes']
    assert (b_attr & (1 << 54)) and not (b_attr & (1 << 55)), (
        f'Refusing A trial: boot_b lacks SUCCESSFUL bit ({hex(b_attr)}), ABL would stop in fastboot'
    )
    part = entries['boot_a']
    attr = part['attributes']
    assert attr & (1 << 50) and not attr & ((1 << 54) | (1 << 55)), 'A is not a fresh active trial'
    assert (attr >> 51) & 7 >= 1
    modified = bytearray(raw)
    struct.pack_into('<Q', modified, part['offset'] + 48, (attr & ~RETRY_MASK) | (1 << 51))
    struct.pack_into('<I', modified, ho + 88, zlib.crc32(modified[to:to + ts]))
    struct.pack_into('<I', modified, ho + 16, 0)
    struct.pack_into('<I', modified, ho + 16, zlib.crc32(modified[ho:ho + h[2]]))
    allowed = set(range(part['offset'] + 48, part['offset'] + 56))
    allowed.update(range(ho + 16, ho + 20))
    allowed.update(range(ho + 88, ho + 92))
    assert all(i in allowed for i, (a, b) in enumerate(zip(raw, modified)) if a != b)
    _, _, _, _, after = validate(modified, first_lba, expected_header_lba)
    assert (after['boot_a']['attributes'] >> 51) & 7 == 1
    for name, entry in entries.items():
        other = after[name]
        assert other['start'] == entry['start'] and other['end'] == entry['end']
        assert other['type_guid'] == entry['type_guid']
        if name != 'boot_a':
            assert other == entry
    changed_sectors = [i for i in range(len(raw) // SECTOR)
                       if raw[i * SECTOR:(i + 1) * SECTOR] != modified[i * SECTOR:(i + 1) * SECTOR]]
    return bytes(modified), changed_sectors
