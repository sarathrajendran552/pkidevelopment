# Hardware Probe Log — HYP2003 `2ccf:080a`

Date: 2026-12-24
Device under test: Hypersecu USB TOKEN `2ccf:080a` (USB `Bus 001 Device 005`,
sysfs `/sys/bus/usb/devices/1-9`, `bcdDevice 1302`, `HYPERSECU` / `USB TOKEN`).
Transport: direct libusb Bulk-Only on interface 0 (endpoints `0x03` OUT,
`0x84` IN). Tool: `oemfiles/analysis/usbscsi/usbscsi` (original, unmodified;
SHA-256 of source preserved) or the fresh LUN-aware variant
`oemfiles/analysis/usbscsi_lun/usbscsi_lun` and `get_max_lun` built in a new
directory. No PC/SC daemon was running (`pgrep pcscd` empty), `/dev/sr0` was
not mounted, and no OpenSC/PCSC access was used.

Safety summary for this session's probes:

- All SCSI CDBs below are **standard, data-in only** (no data-out, no vendor
  opcodes, no MODE SELECT, no WRITE, no FORMAT, no START STOP UNIT, no
  command that changes device state).
- Each `usbscsi` run detaches `usb-storage` from interface 0, claims the
  interface, sends one Bulk-Only CBW/data-in/CSW exchange, releases the
  interface and reattaches `usb-storage`. Observed effect: `/dev/sr0`
  transiently disappears and reappears; VID/PID and device identity remain
  `2ccf:080a`. No other side effect observed.
- No flash write/erase/format/initialization/zeroization/firmware command was
  issued. No `sudo`. No system configuration change.

## Probe results

### P1 — READ BUFFER(10), mode 0x03 (descriptor) — executed

Purpose: test whether the device implements standard SCSI firmware-download
buffer reporting (SPC `READ BUFFER(10)`, opcode `0x3C`).

Exact command:

```sh
./oemfiles/analysis/usbscsi/usbscsi '3c 03 00 00 00 00 00 00 04 00' 1024 -
```

CDB: `3C 03 00 00 00 00 00 00 04 00` (mode 0x03, buffer ID 0, offset 0,
alloc len 0x0400 = 1024 bytes), data-in 1024 bytes.

Observed raw output:

```text
data_in got=2/1024
CSW sig=53425355 tag=12345678 residue=0 status=1
SCSI CHECK CONDITION
SENSE CSW status=0
reattach=0
DATA 00 00
SENSE 70 00 05 00 00 00 00 0a 00 00 00 00 20 00 00 00 00 00
exit=3
```

Decode: CSW status 1 = CHECK CONDITION; sense response code `0x70`, sense
key `0x05` (ILLEGAL REQUEST), additional sense length `0x0A`, ASC/ASCQ
`0x20 0x00` = **INVALID COMMAND OPERATION CODE**. `/dev/sr0` returned after
probe.

- CONFIRMED: opcode `0x3C` (READ BUFFER(10)) is rejected by the current
  `2ccf:080a` firmware with ILLEGAL REQUEST / ASC 0x20. No firmware-download
  buffer descriptor is exposed via this command.

### P2 — READ FORMAT CAPACITIES(10) — executed

Purpose: check whether the device reports any additional "maximum formattable
capacity" descriptor beyond the current CD-ROM capacity.

Exact command:

```sh
./oemfiles/analysis/usbscsi/usbscsi '23 00 00 00 00 00 00 00 40 00' 64 -
```

CDB: `23 00 00 00 00 00 00 00 40 00` (allocation length bytes 7–8 = 0x0040 =
64 bytes), data-in 64 bytes.

Observed raw output:

```text
data_in got=12/64
CSW sig=53425355 tag=12345678 residue=0 status=0
reattach=0
DATA 00 00 00 08 00 00 04 0f 00 00 08 00
exit=0
```

Decode (MMC-6 `READ FORMAT CAPACITIES` data format; header bytes 0–3,
8-byte capacity descriptors from byte 4):

- Capacity List Header, bytes 0–3 = `00 00 00 08`; Capacity List Length is
  bytes 2–3 = `0x0008` (8 bytes = **one** 8-byte descriptor).
- Current/Maximum Capacity Descriptor, bytes 4–11:
  - Number of Blocks (bytes 4–7, big-endian) = `0x0000040F` = **1039**
  - byte 8 (reserved/Descriptor Type) = `0x00` (descriptor type 0/reserved;
    spec values: 1 = unformatted media, 2 = formatted media)
  - Block Length (bytes 9–11, 3-byte big-endian) = `0x000800` = **2048**
- Total descriptor bytes returned = 8; no second/formattable-capacity
  descriptor follows. Values match the known `READ CAPACITY(10)` last LBA
  (`0x40F`) and block size (`2048`), though the device reports `0x40F` in a
  field normally carrying a block *count* (expected 1040 / `0x410`) and uses
  reserved descriptor type 0 — i.e. firmware's descriptor fields are
  non-conformant/synthesized, but only a single current-capacity descriptor is
  present.

Findings:

- CONFIRMED: command returns GOOD status with 12 bytes and exactly one
  8-byte capacity descriptor; no formattable-capacity descriptor is present.
- STRONG INFERENCE: the device does not advertise any larger formattable or
  hidden writable capacity through READ FORMAT CAPACITIES.
- UNKNOWN: whether the descriptor quirks (count=0x40F, type=0) reflect a
  firmware table bug or an intentionally minimal response; they do not
  indicate a write path.

### P3 — REPORT LUNS(10) — executed

Purpose: enumerate SCSI LUNs to test for a hidden second LUN.

Exact command:

```sh
./oemfiles/analysis/usbscsi/usbscsi 'a0 00 00 00 00 00 00 00 00 00 10 00' 16 -
```

CDB (12 bytes): `A0 00 00 00 00 00 00 00 00 00 10 00` (select report 0,
allocation length bytes 7–10 = 0x00000010 = 16), data-in 16 bytes.

Observed raw output:

```text
data_in got=2/16
CSW sig=53425355 tag=12345678 residue=0 status=1
SCSI CHECK CONDITION
SENSE CSW status=0
reattach=0
DATA 00 00
SENSE 70 00 05 00 00 00 00 0a 00 00 00 00 20 00 00 00 00 00
exit=3
```

Decode: CHECK CONDITION, ILLEGAL REQUEST, ASC/ASCQ `20 00` (INVALID COMMAND
OPERATION CODE).

- CONFIRMED: `REPORT LUNS` (opcode `0xA0`) is not implemented/rejected with
  ASC 0x20.

### P4 — MODE SENSE(10) header (read-only WP check) — executed

Purpose: read the write-protect bit in the mode parameter header without
issuing any MODE SELECT.

Exact command:

```sh
./oemfiles/analysis/usbscsi/usbscsi '5a 08 3f 00 00 00 00 00 08 00' 8 -
```

CDB: `5A 08 3F 00 00 00 00 00 08 00` (DBD=1, page code 0x3F, allocation
length 0x0008), data-in 8 bytes.

Observed raw output:

```text
data_in got=8/8
CSW sig=53425355 tag=12345678 residue=0 status=0
reattach=0
DATA 00 4e 70 80 00 00 00 00
exit=0
```

Decode (mode parameter header(10)):

- bytes 0–1: Mode Data Length = `0x004E` (78 bytes total mode data)
- byte 2: Medium Type = `0x70`
- byte 3: Device-Specific Parameter = `0x80` → **WP bit (bit 7) = 1**
- bytes 4–5: Block Descriptor Length = `0x0000` (DBD=1, no block descriptor)
- bytes 6–7: reserved = `0x0000`

Findings: CONFIRMED — device reports WP=1 (write protected). This was a
read-only probe; no MODE SELECT or WRITE command was issued.

### P5 — INQUIRY on LUN 1 (`bCBWLUN=1`) — executed

Purpose: test whether a second LUN exists by issuing standard INQUIRY with
the USB Bulk-Only CBW LUN field set to 1.

Exact command (fresh helper; original `usbscsi` untouched):

```sh
USBSCSI_LUN=1 ./oemfiles/analysis/usbscsi_lun/usbscsi_lun '12 00 00 00 24 00' 36 -
```

(`usbscsi_lun.c` is a copy of `usbscsi.c` with `cbw[13]` set from env
`USBSCSI_LUN` instead of hardcoded 0; it prints `bCBWLUN=1`.)

Observed raw output:

```text
bCBWLUN=1
data_in got=36/36
CSW sig=53425355 tag=12345678 residue=0 status=0
reattach=0
DATA 05 80 02 02 1f 00 00 00 48 53 20 55 53 42 20 20 44 65 76 69 63 65 00 00 00 00 00 00 00 00 00 00 00 00 00 00
exit=0
```

Decode: SELECTION status GOOD; standard INQUIRY response, PDT 5 (CD/DVD),
RMB=1, vendor `HS USB  `, product `Device  ` (same as the documented LUN 0
INQUIRY response).

- CONFIRMED: a Bulk-Only command with `bCBWLUN=1` returns success and the
  identical LUN-0 INQUIRY identity (vendor `HS USB  `, product `Device`).
- STRONG INFERENCE: the device ignores/aliases `bCBWLUN=1` to LUN 0 (or a
  second LUN is not exposed through Bulk-Only LUN addressing). No distinct
  LUN 1 identity observed.

### P6 — USB MSC Bulk-Only GET_MAX_LUN control request — executed

Purpose: ask the standard Bulk-Only class control request for the maximum
LUN, complementing P3/P5.

Tool: fresh `oemfiles/analysis/usbscsi_lun/get_max_lun` (source
`get_max_lun.c`). Read-only control IN: `bmRequestType=0xA1`,
`bRequest=0xFE`, `wValue=0`, `wIndex=0` (interface 0), `wLength=1`.

Exact command:

```sh
./oemfiles/analysis/usbscsi_lun/get_max_lun
```

Observed raw output:

```text
GET_MAX_LUN failed: -1 (LIBUSB_ERROR_IO)
exit=2
```

Findings:

- CONFIRMED: GET_MAX_LUN did not succeed (libusb error -1; request
  unsupported/stalled).
- STRONG INFERENCE: per USB Mass Storage Bulk-Only Transport, a STALL or
  unsupported GET_MAX_LUN implies a single LUN (max LUN = 0). Combined with
  P3 (REPORT LUNS rejected) and P5 (LUN 1 aliases LUN 0), no evidence of a
  second LUN exists.

### P7 — Read-only ISO integrity check (READ(10) LBA 0) — executed

Purpose: verify after the probes that the virtual CD-ROM first block is still
byte-identical to the preserved ISO backup.

Exact command:

```sh
got=$(./oemfiles/analysis/usbscsi/usbscsi '28 00 00 00 00 00 00 00 01 00' 2048 - 2>/dev/null \
  | sed 's/^DATA //' | xxd -r -p | sha256sum | cut -d' ' -f1)
```

CDB: `28 00 00 00 00 00 00 00 01 00` (READ(10), LBA 0, 1 block), data-in
2048 bytes.

Observed output/check:

```text
sysfs_size=4160
iso_blocks=1040
expected=e5a00aa9991ac8a5ee3109844d84a55583bd20572ad3ffcd42792f3c36b183ad
readback=e5a00aa9991ac8a5ee3109844d84a55583bd20572ad3ffcd42792f3c36b183ad
MATCH
sr0-present
Bus 001 Device 005: ID 2ccf:080a Hypersecu USB TOKEN
```

- CONFIRMED: `/sys/block/sr0/size` = 4160 512-byte sectors (2,129,920 bytes
  = 1040 × 2048) and LBA 0 still matches `oemfiles/HyperPKI_260911/HyperPKI_260911.iso`.
  No change to the virtual CD-ROM was observed.

## Disposition of the eight suggested directions

| # | Direction | Status | Basis |
|---|---|---|---|
| 1 | READ BUFFER(10) mode 0x03 | Executed (P1) | Rejected with ILLEGAL REQUEST / ASC 0x20 (unsupported). |
| 2 | READ FORMAT CAPACITIES(0x23) | Executed (P2) | GOOD; one current-capacity descriptor only, no maximum-formattable descriptor; WP=1 reported by MODE SENSE. |
| 3 | Sweep vendor opcodes 0xC0–0xFF | **Declined** | Non-negotiable rule 2: no guessed or fuzzed proprietary commands against the physical token; also risk that some vendor opcodes act on zero-length CDBs. |
| 4 | Second LUN check | Executed (P3, P5, P6) | REPORT LUNS rejected ASC 0x20; GET_MAX_LUN failed; LUN 1 INQUIRY aliases LUN 0. No second LUN evidence. |
| 5 | CRC-16 static hunt | Executed (static) | No CRC-16 table/constant code in scanned binaries; only CCRC32 class in libcastle; `0x8005` hits are UI string IDs. See `static_scans/crc16_scan_notes.md`. |
| 6 | MODE SELECT to clear WP then WRITE(10) | **Not executed** | MODE SELECT is state-changing (not a read-only probe); WRITE(10) is prohibited (no writes). Read-only MODE SENSE (P4) shows WP=1. |
| 7 | PKCS#11 C_CreateObject (CKO_DATA) write | **Not executed** | Would modify stored token objects/EEPROM (rule 6: do not modify token/stored credentials); needs explicit approval, capacity/rollback analysis, and is a separate data-store goal, not a 2 MiB ISO update path. |
| 8 | Source older `096e:080a` hardware | Note only | Procurement/different-hardware alternative; out of scope for current-token modification. |

## Proposed follow-up probes (not executed; require explicit approval)

1. `INQUIRY` VPD pages (e.g., standard INQUIRY with EVPD=1, page 0x00) to
   enumerate supported VPD pages and check for firmware-download capability
   descriptors; read-only, standard, data-in only. Would still need to respect
   the "no access beyond documented read-only baseline without explicit
   approval" rule.
2. No mutating probes (MODE SELECT, WRITE BUFFER, WRITE(10), vendor CDB
   fuzzing, format, zeroize) are proposed.

## Evidence files

- `oemfiles/analysis/usbscsi/usbscsi.c`, `usbscsi` — original probe tool
  (unmodified).
- `oemfiles/analysis/usbscsi_lun/usbscsi_lun.c`, `usbscsi_lun`,
  `get_max_lun.c`, `get_max_lun` — fresh LUN/GET_MAX_LUN helpers (new
  directory; original untouched).
- `oemfiles/analysis/static_scans/crc16_scan.py`,
  `crc16_scan_results.txt`, `crc16_scan_notes.md` — static CRC-16 scan
  evidence.
- `oemfiles/analysis/static_scans/crc16_scan_results.txt`.
- Preserved ISO: `oemfiles/HyperPKI_260911/HyperPKI_260911.iso`
  (SHA-256 `26e4dc18...`). A duplicate root copy (`hyp2003-image.bin`) was
  removed during repository cleanup.
