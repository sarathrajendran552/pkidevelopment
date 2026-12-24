# Static CRC-16 / firmware-string scan notes — HYP2003 binaries

Date: 2026-12-24
Scope: read-only static scan of vendor binaries for CRC-16 lookup tables,
CRC-16 immediate constants, and firmware/flash/bootloader/version strings, as
a follow-up to the FIPS 140-3 security-policy statement that firmware
components are CRC-16 protected.

Tool created: `oemfiles/analysis/static_scans/crc16_scan.py`
Results: `oemfiles/analysis/static_scans/crc16_scan_results.txt`

## What was scanned

- `oemfiles/extracted/HYP2003-Linux-x86_64-FIPS140-3/redist/HyperPKIMgr`
  (FIPS 140-3 Linux manager, ELF x86-64, stripped, 5,310,256 bytes)
- `oemfiles/extracted/HYP2003-Linux-x86_64-FIPS140-3/redist/libcastle_v2.so.1.0.0`
  (FIPS libcastle, ELF x86-64, not stripped, 2,766,046 bytes)
- `oemfiles/hyp2003/libcastle_v2.so.1.0.0`
  (non-FIPS libcastle, ELF x86-64, not stripped, 1,949,009 bytes, identical
  to `oemfiles/HYP2003-Linux-x86_64/redist/libcastle_v2.so.1.0.0`)
- `oemfiles/HYP2003-Linux-x86_64/redist/HyperPKIManger`
  (non-FIPS manager, ELF x86-64, stripped, 5,302,624 bytes)
- `oemfiles/extracted/HYP2003-Setup-FIPS140-3/CCID/usbccid.sys`
- `oemfiles/extracted/HYP2003-Setup-FIPS140-3/CCID/SetupTool.dll`
- `oemfiles/extracted/HYP2003-Setup-FIPS140-3/$_2_/HYP2003csp11IND64.dll`
- `oemfiles/extracted/HYP2003-Setup-FIPS140-3/HyperPKITokenManager_HYP2003.exe`
- `oemfiles/extracted/HYP2003-Setup-FIPS140-3/HyperPKICertD_HYP2003.exe`
- `oemfiles/extracted/HyperPKI_ePass2003_Setup/Diagnostic_Tool.exe`
- `oemfiles/Middleware-Updater-for-HYP2003-Tokens/ScsiWriteIso.exe`
- `oemfiles/epass2003auto-iso-updater-160803/Update Middlware.exe`

## Method

1. Generated 256-entry (512-byte) lookup tables for common CRC-16
   polynomials and scanned each binary for the first 16 table entries (32
   bytes) in both little-endian and big-endian 16-bit encodings. The first
   16 entries also match a 16-entry nibble table:
   - reflected `0xA001` (CRC-16/ARC, MODBUS; poly 0x8005 reflected)
   - normal `0x1021` (CRC-16/CCITT-FALSE, XMODEM)
   - reflected `0x8408` (CRC-16/KERMIT, X.25)
   - reflected `0x8BB7` (CRC-16/T10-DIF)
   - reflected `0xA6BC` (CRC-16/DNP)
   - normal `0x8005` (CRC-16/BUYPASS)
   - normal `0xC867` (CRC-16/CDMA2000)
   - normal `0x0589` (CRC-16/DECT-R)
   - normal `0xA097` (CRC-16/TELEDISK)
2. Searched for little-endian 32-bit immediate patterns for `0xA001`,
   `0x8005`, `0x1021`, `0x8408`, `0x8BB7`, `0xA6BC`, `0xC867` and inspected
   all hits with `objdump`/`xxd` context.
3. Ran `objdump -d -j .text` grep for `$0xa001|$0x8005|$0x1021|$0x8408|$0x8bb7|$0xa6bc`
   on FIPS `libcastle`, non-FIPS `libcastle`, FIPS `HyperPKIMgr`, and
   non-FIPS `HyperPKIManger`.
4. Searched symbols (`nm -C`) and strings (`strings -a`) for CRC, firmware,
   flash, bootloader, EEPROM, version.

## Results

- CONFIRMED: **No CRC-16 lookup table (>=16 entries) was found** in any
  scanned binary for any of the listed polynomials.
- CONFIRMED: **No CRC-16 routine/constant code was found in disassembly.**
  - FIPS `libcastle` and non-FIPS `libcastle`: `objdump` grep returned no
    CRC polynomial immediate hits (the only textual match in old libcastle
    was an incidental `lea 0x80052(%rip)` instruction whose displacement
    contains bytes `05 80 00 00`).
  - FIPS `HyperPKIMgr`: the only `$0x8005` hits are five
    `mov $0x8005,%esi` instructions (addresses `0x43c105`, `0x44126f`,
    `0x44281f`, `0x44bbc0`, `0x44c4b0`), each used as an argument alongside
    a pointer into the UI/string resource area (e.g. `0x774cfb`) and a call
    to `0x459790`. These are GTK/wxWidgets string-resource IDs (32773), not
    CRC constants. The non-FIPS `HyperPKIManger` has the identical pattern
    (`0x43b475`, `0x43fefb`, `0x441afb`, `0x44ad00`, `0x44b5f0`).
  - Data matches for `0x1021` (e.g. FIPS `HyperPKIMgr` file offset
    `0x4be9b4`, non-FIPS `0x4bcc58`) and `0xa6bc` (`0x4a05e4`,
    `0x49e9dc`) are ordinary 32-bit data/vtable values, not tables.
  - Windows DLL/EXE `0x1021` matches are relative call displacements
    (`e8 21 10 00 00`) or pointer/data bytes, not CRC immediates.
  - `ScsiWriteIso.exe`, old `Update Middlware.exe`, `usbccid.sys`,
    `SetupTool.dll`, `Diagnostic_Tool.exe`: no table and no constant matches.
- CONFIRMED: the only CRC-related named code in both `libcastle` builds is
  the C++ class `CCRC32` (`CCRC32::_InitTable()`, `CCRC32::GetCRC32()`,
  `CCRC32::_Reflect()`; source string `es_crc32.cpp`; strings `6CCRC32`).
  It implements CRC-32, not CRC-16, and exists in both non-FIPS and FIPS
  builds (e.g. symbol at `0x0be05a`/`0x0bde3c` in non-FIPS and
  `0x0c8b6a`/`0x0c894c` in FIPS for constructor/`_InitTable`).
- CONFIRMED: no `crc`/`checksum` strings in the inspected Windows PE files;
  no `flash`, `bootloader`, `EPAS`, `WRST` strings in the FIPS manager/libcastle.
- CONFIRMED: both non-FIPS and FIPS managers contain the UI labels
  `Firmware Version` and `Hardware Version` (strings), with no accompanying
  flash-update strings. These are UI fields likely populated via smart-card
  commands, not storage-update code.

## Interpretation

- STRONG INFERENCE: the FIPS 140-3 statement that firmware components are
  CRC-16 protected refers to a **device-side integrity check**, not a
  host-visible update protocol. No user-space implementation of CRC-16 was
  found in the vendor Linux/Windows user-space stack scanned.
- STRONG INFERENCE: renaming the legacy vendor command set would not require
  CRC-16 in user space; the absence of CRC-16 tables/constants does not
  reveal an alternate command set, and the existing full-binary negative
  scans for SCSI/mass-storage/EPAS paths remain consistent.
- UNKNOWN: whether the device firmware uses CRC-16 at boot/runtime, over the
  2 MiB ISO storage, or during any hidden update flow; static host analysis
  cannot resolve this without firmware dump or non-public protocol
  documentation.
- HYPOTHESIS (untested, and not to be probed without approval): CRC-16
  validation could be part of a firmware-internal update/verify mechanism
  distinct from the legacy 128-byte RSA `.sig` scheme, but no host command
  for it has been identified.
