# HYP2003 `2ccf:080a` — MODE SELECT(10) WP-clear + single-block WRITE(10) test

Date: 2026-12-24 (local session time ~21:41–21:43; payload timestamp
`2026-12-24T16:11:05Z`).

## Result summary

- Correct `MODE SELECT(10)` CDB `55100000000000000800` with 8-byte data-out
  `00 00 00 00 00 00 00 00`: **CSW status 0 (GOOD)**.
- Correct `WRITE(10)` CDB `2a000000040200000100` to LBA **1026 / 0x402** with
  the 2048-byte test pattern: **CSW status 0 (GOOD)**.
- Immediate `READ(10)` CDB `28000000040200000100` of LBA 1026:
  **CSW status 0 (GOOD)**, but readback is **byte-identical to the original
  ISO backup sector**, and equal to the pre-write readback
  (`sha256 376beac5e16dfc8698a872c564aa247e2121efee2b2f2c1cf124de17ee8d88f5`).
  It does **not** match the test pattern
  (`sha256 37f5e6657784c339ad4ad6ef5b01a09d951f5f81c6f31be6de0b7a34acc2183d`).
- Post-test `MODE SENSE(10)` still reports `00 4e 70 80 00 00 00 00`
  (device-specific byte `0x80`, WP bit still 1).
- `/dev/sr0` re-enumerated normally; full-device SHA-256 still equals the
  preserved ISO backup: `26e4dc188fcfae230f483f146ccb6be0e1e4ae52776529af0b2129728fca22f0`.
- USB identity unchanged: `2ccf:080a Hypersecu USB TOKEN`.

Interpretation: this firmware accepts the standard MODE SELECT(10) and
WRITE(10) commands with GOOD SCSI status, but does not actually clear the
reported WP bit or change the backing ISO content. The write path is a no-op
(or discarded) for this test; no custom ISO/data write was achieved.

## Chosen LBA and payload

`autorun.inf` is 210 bytes at LBA 1026 (`0x402`); its final sector has 1838
bytes of trailing zero padding. The test payload preserves the first 210
bytes of `autorun.inf` exactly and fills only the trailing padding with a
repeating ASCII marker containing the LBA and timestamp, so even a successful
write would leave the file content (as read according to ISO9660 file length)
unchanged.

- `lba1026_original.bin`: 2048-byte original sector, sha256
  `376beac5e16dfc8698a872c564aa247e2121efee2b2f2c1cf124de17ee8d88f5`.
- `lba1026_test_pattern.bin`: 2048-byte payload, sha256
  `37f5e6657784c339ad4ad6ef5b01a09d951f5f81c6f31be6de0b7a34acc2183d`.
  First 210 bytes equal `oemfiles/HyperPKI_260911/autorun.inf`; bytes
  210..2047 begin with `HYP2003-WP-TEST-LBA-0x402-PRESERVE-AUTORUN-INF-2026-12-24T16:11:...`.
- `mode_select_10_payload.bin`: 8 bytes `00 00 00 00 00 00 00 00`.

## Exact executed commands (final, valid CDB byte strings)

The `usbscsi` helper accepts **contiguous** or **colon-separated** CDB hex.
Passing space-separated hex (as in older examples) makes its parser advance
past whitespace incorrectly and emit a malformed CDB; see the caveat below.
All final commands below use contiguous hex so the intended 10-byte CDBs are
sent.

```sh
# Preflight storage check: direct READ(10) LBA 16 and LBA 1026
./oemfiles/analysis/usbscsi/usbscsi '28000000001000000100' 2048 oemfiles/analysis/wp_write_test/preflight_lba16.bin
./oemfiles/analysis/usbscsi/usbscsi '28000000040200000100' 2048 oemfiles/analysis/wp_write_test/preflight_lba1026.bin

# Preflight MODE SENSE(10)
./oemfiles/analysis/usbscsi/usbscsi '5a083f00000000000800' 8 -

# Command 1 — MODE SELECT(10), PF=1, SP=0, parameter list length 8
./oemfiles/analysis/usbscsi/usbscsi '55100000000000000800' 0 - oemfiles/analysis/wp_write_test/mode_select_10_payload.bin

# Command 2 — WRITE(10), 1 block at LBA 0x402
./oemfiles/analysis/usbscsi/usbscsi '2a000000040200000100' 0 - oemfiles/analysis/wp_write_test/lba1026_test_pattern.bin

# Immediate READ(10), 1 block at LBA 0x402
./oemfiles/analysis/usbscsi/usbscsi '28000000040200000100' 2048 oemfiles/analysis/wp_write_test/lba1026_readback.bin

# Post-test MODE SENSE(10)
./oemfiles/analysis/usbscsi/usbscsi '5a083f00000000000800' 8 -
```

## Observed raw helper outputs

`preflight_mode_sense.out`:

```text
data_in got=8/8
CSW sig=53425355 tag=12345678 residue=0 status=0
reattach=0
DATA 00 4e 70 80 00 00 00 00
```

`cmd1_mode_select_correct.out`:

```text
CSW sig=53425355 tag=12345678 residue=0 status=0
reattach=0
```

`cmd2_write_correct.out`:

```text
CSW sig=53425355 tag=12345678 residue=0 status=0
reattach=0
```

`cmd3_read_correct.out`:

```text
data_in got=2048/2048
CSW sig=53425355 tag=12345678 residue=0 status=0
reattach=0
```

`post_mode_sense.out`:

```text
data_in got=8/8
CSW sig=53425355 tag=12345678 residue=0 status=0
reattach=0
DATA 00 4e 70 80 00 00 00 00
```

## Readback diffs

- vs original sector / ISO backup / preflight readback: **0 differing bytes**
  (all 2048 bytes identical; file-content first 210 bytes still
  `autorun.inf`, trailing bytes still zero).
- vs test pattern: **1838 differing bytes**, exactly offsets 210..2047
  (the test pattern is absent; readback padding remains zeros).

## Helper CDB-parsing caveat (important for future probes)

`oemfiles/analysis/usbscsi/usbscsi.c` parses `argv[1]` by scanning `%2x` and
advancing the pointer by 2 characters regardless of skipped whitespace. With
space-separated CDB strings, `sscanf` skips the space but the pointer only
advances 2 characters, so bytes are duplicated/misaligned and a bogus
`cdb_len` can be emitted. The parser works correctly with contiguous or
colon-separated hex.

An initial set of invocations in this test used the space-separated examples
from the earlier notes and therefore sent malformed CDBs (preserved under
`malformed-cdb-parser-attempts/`; they produced no storage change as confirmed
by subsequent correct reads and full `/dev/sr0` hash). The final valid
commands above were re-run with contiguous CDB strings.

**Follow-up fix:** the parser in `oemfiles/analysis/usbscsi/usbscsi.c` was
subsequently fixed and the `usbscsi` binary rebuilt (see
`oemfiles/analysis/usbscsi/parser_fix_validation/`). It now accepts
contiguous, colon-separated, or whitespace-separated hex bytes and rejects
malformed/truncated CDBs with exit code 2 instead of silently shifting or
truncating them. Read-only INQUIRY validation produced identical output for
contiguous, space-separated, and colon-separated CDB inputs.
