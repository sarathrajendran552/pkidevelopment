#!/usr/bin/env python3
"""Static scan for CRC-16 lookup tables and immediate constants in vendor binaries.
Read-only; writes only stdout (caller redirects to a results file).
"""
import os, sys

def gen_table_reflected(poly):
    tab = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ poly if (c & 1) else (c >> 1)
        tab.append(c & 0xffff)
    return tab

def gen_table_normal(poly):
    tab = []
    for i in range(256):
        c = i << 8
        for _ in range(8):
            c = ((c << 1) ^ poly) & 0xffff if (c & 0x8000) else ((c << 1) & 0xffff)
        tab.append(c & 0xffff)
    return tab

Polys = {
    "reflected_0xA001 (CRC-16/ARC,MODBUS)": gen_table_reflected(0xA001),
    "normal_0x1021 (CRC-16/CCITT-FALSE,XMODEM)": gen_table_normal(0x1021),
    "reflected_0x8408 (CRC-16/KERMIT,X25)": gen_table_reflected(0x8408),
    "reflected_0x8BB7 (CRC-16/T10-DIF)": gen_table_reflected(0x8BB7),
    "reflected_0xA6BC (CRC-16/DNP)": gen_table_reflected(0xA6BC),
    "normal_0x8005 (CRC-16/BUYPASS)": gen_table_normal(0x8005),
    "normal_0xC867 (CRC-16/CDMA2000)": gen_table_normal(0xC867),
    "normal_0x0589 (CRC-16/DECT-R)": gen_table_normal(0x0589),
    "normal_0xA097 (CRC-16/TELEDISK)": gen_table_normal(0xA097),
}

def as_le(entries):
    out = b""
    for e in entries:
        out += e.to_bytes(2, "little")
    return out

def as_be(entries):
    out = b""
    for e in entries:
        out += e.to_bytes(2, "big")
    return out

# instruction-immediate patterns (little-endian imm32 for xor/add/sub/or/and with $0xNNNN)
consts = {
    0xA001: b"\x01\xa0\x00\x00",
    0x8005: b"\x05\x80\x00\x00",
    0x1021: b"\x21\x10\x00\x00",
    0x8408: b"\x08\x84\x00\x00",
    0x8BB7: b"\xb7\x8b\x00\x00",
    0xA6BC: b"\xbc\xa6\x00\x00",
    0xC867: b"\x67\xc8\x00\x00",
}

files = sys.argv[1:]
for path in files:
    print(f"== {path}")
    if not os.path.isfile(path):
        print("  (missing)")
        continue
    data = open(path, "rb").read()
    print(f"  size={len(data)}")
    found_any = False
    for name, tab in Polys.items():
        for endian, pack in (("LE", as_le), ("BE", as_be)):
            probe = pack(tab[:16])  # first 16 entries = 32 bytes
            start = 0
            hits = []
            while True:
                i = data.find(probe, start)
                if i < 0:
                    break
                # verify how much of table matches at this alignment
                full = pack(tab)
                matched = 0
                while matched < 256 and i + (matched + 1) * 2 <= len(data):
                    if data[i + matched * 2:i + matched * 2 + 2] == full[matched * 2:matched * 2 + 2]:
                        matched += 1
                    else:
                        break
                hits.append((i, matched))
                start = i + 1
            for i, matched in hits:
                found_any = True
                print(f"  TABLE {name} {endian} offset=0x{i:x} entries_matched={matched}/256")
    # immediate-constant patterns
    for val, pat in consts.items():
        cnt = data.count(pat)
        if cnt:
            first = data.find(pat)
            print(f"  CONST_LE32 0x{val:04x} count={cnt} first_offset=0x{first:x}")
    # short 16-bit imm patterns (66 35/81 etc not isolated; report raw 2-byte count only if table absent)
    if not found_any:
        print("  no known CRC-16 table (>=16 entries) found")
