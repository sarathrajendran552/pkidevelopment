# HYP2003 2 MB virtual CD-ROM update investigation

> **Repository note:** This document preserves the original investigation
> record. Historical root-level duplicates that were later removed are marked
> as such; current artifacts live under `qrsign-cli/`, `docs/`, and `oemfiles/`.

## Objective

Reverse engineer the HYP2003 / Feitian ePass2003Auto-family 2 MB read-only
virtual CD-ROM update mechanism, then (only after understanding verification
and rollback behavior) write custom ISO/data to the token's onboard flash
without breaking or interfering with its smart-card / PKCS#11 / PKI
functionality.

Working directory and durable evidence root:
`/home/sierra/playground/pkidevelopment` (historical record path:
`/home/user/playground/pkitowebauthn/pkidevelopment`; artifacts moved with
the repo and remain under `./oemfiles/`)

## Operating state and history

- The existing record below describes work done up to this point; no flash
  write, erase, format, or update packet had been issued to the attached token
  during the read-only investigation, no root/sudo command had been run, and no
  OpenCode or REA configuration files were modified.
- All reverse-engineering artifacts needed after shutdown are preserved under
  `./oemfiles/`; no document references rely on transient system directories.
- Prior read-only constraints have since been rescinded by the operator. The
  next planned hardware step is the MODE SELECT(10) / single-block WRITE(10)
  readback test described in the latest session update; no such write has yet
  been issued and the token remains in its original state.

## Hardware and current host state

Attached token currently enumerates as:

- `lsusb`: `2ccf:080a Hypersecu USB TOKEN`
- `bcdDevice 13.02`, USB 1.10, 12 Mbps, bus-powered 50 mA
- Manufacturer string: `HYPERSECU`
- Product string: `USB TOKEN`

Interfaces:

- Interface 0: class `8` Mass Storage, subclass `6` SCSI,
  protocol `80` Bulk-Only
  - Bulk OUT: `0x03`, max packet 64
  - Bulk IN: `0x84`, max packet 64
- Interface 1: class `11` Chip/SmartCard, CCID 1.10, T=1
  - Endpoints: `0x01` OUT, `0x82` IN, `0x85` interrupt IN
  - Supports short and extended APDU, max CCID message 2096 bytes

`/dev/sr0` and standard SCSI state:

- Read-only 2 MB virtual CD-ROM.
- `blkid`: `TYPE="iso9660"`, label `HyperPKI_260911`,
  UUID `2026-09-11-14-52-26-00`.
- `/sys/block/sr0/size` = `4160` 512-byte sectors = 2,129,920 bytes.
- Direct Bulk-Only `READ CAPACITY(10)` returned last LBA `0x40f` (1039),
  logical block size `0x800` (2048), i.e. 1040 logical blocks total.
- Standard `INQUIRY` (`12 00 00 00 24 00`) with 36-byte data-in succeeded
  over direct Bulk-Only:
  - Returned bytes start:
    `05 80 02 02 1f 00 00 00 48 53 20 55 53 42 20 20 44 65 76 69 63 65 ...`
  - PDT 5 (CD/DVD), RMB=1.
  - Vendor field: `HS USB  ` (with spaces), product field: `Device`,
    revision blank.
- Standard `TEST UNIT READY`, `READ CAPACITY(10)`, and `MODE SENSE(10)` also
  succeeded over direct libusb Bulk-Only.
- `/dev/sr0` contents (the mounted virtual ISO) are byte-identical to
  `oemfiles/HyperPKI_260911/HyperPKI_260911.iso`. (A duplicate copy named
  `hyp2003-image.bin` was removed from the repository root during cleanup; the
  archived ISO remains the canonical copy.)
- Kernel behavior during direct USB access:
  - `/dev/sr0` and `sg_raw` vendor commands require root and fail with
    `EPERM` for this user because vendor opcodes are filtered by the kernel
    SCSI layer.
  - `ioctl(CDROM_SEND_PACKET)` also returned `EPERM`.
  - Direct libusb access to the USB device node works as the normal user.
    The tool detaches `usb-storage` from interface 0, claims interface 0,
    performs Bulk-Only transfers, releases the interface, and reattaches
    `usb-storage`.
  - `/dev/sr0` temporarily disappears after detaching interface 0 and
    reappears shortly after reattaching (sometimes >1 second; wait/retry).
  - The physical USB bus/device number can change after re-enumeration; always
    discover the token by `2ccf:080a` rather than a fixed device path.

Important device-generation discrepancy:

- Existing notes in `oemfiles/hyp2003/README.md` describe a `096e:080a`
  Feitian ePass2003Auto token. The currently attached device is
  `2ccf:080a` Hypersecu `USB TOKEN`, likely the FIPS 140-3 generation.
- Do not assume firmware equivalence between `096e:080a` and `2ccf:080a`.
- Existing lower-level notes in `oemfiles/hyp2003/` mention a separate
  CCID/smart-card path and a vendor recovery script (`recover-lowlevel.py`);
  they do not establish that the mass-storage vendor update protocol works
  on the current token.
- No PC/SC daemon or OpenSC write operation was used. The vendor Linux
  PKCS#11 library uses libusb directly; avoid concurrent `pcscd`/OpenSC
  access to the same token.

## Artifact inventory and hashes

### Supplied HYP2003 updater package

- Originally supplied as `Middleware-Updater-for-HYP2003-Tokens.zip` at the
  repository root:
  - SHA-256:
    `4d7a1b4496c07fd139c6a21cda05f01729fc75b9028827fa354d33bcf0df2d34`
  - The duplicate top-level ZIP was removed during repository cleanup; the
    unpacked contents are preserved under
    `oemfiles/Middleware-Updater-for-HYP2003-Tokens/`.
- `oemfiles/Middleware-Updater-for-HYP2003-Tokens/ScsiWriteIso.exe`
  - 65,320 bytes; PE32 x86 GUI.
  - SHA-256:
    `accd8eebecbeca8719e120b2cdfd6a1aea881b56ac162a9a3578a84ab32dbd25`
- `oemfiles/Middleware-Updater-for-HYP2003-Tokens/HyperPKI_251219.iso`
  - 1,796,096 bytes = 877 × 2048-byte blocks exactly.
  - SHA-256:
    `2a16fba0ebb49de951b9ee1ebeba63ba8f8d75fe1c99b7d7ca16df59acf1b727`
- `oemfiles/Middleware-Updater-for-HYP2003-Tokens/HyperPKI_251219.sig`
  - 128 bytes (0x80 bytes).
  - SHA-256:
    `4ace6f7fd7e36b16fef9ed31899523fd0c44ec1251b77036980862f9d6ffe6ce`
- `oemfiles/Middleware-Updater-for-HYP2003-Tokens/1. Instruction for use ISO Middleware.txt`
  - Instructs user to run `ScsiWriteIso.exe`, select `HyperPKI_251219.iso`,
    and click Update.
  - Says: "The In-built drivers in your ePass2003Auto got updated to latest
    version."

### Current token ISO and current vendor installer

- `oemfiles/HyperPKI_260911/HyperPKI_260911.iso`
  - 2,129,920 bytes = 1040 × 2048-byte blocks exactly.
  - SHA-256:
    `26e4dc188fcfae230f483f146ccb6be0e1e4ae52776529af0b2129728fca22f0`
  - Contains `autorun.exe`, `autorun.inf`, `HyperPKI_HYP2003_Setup.exe`,
    `README.md` (note says folder was downloaded from a Hypersecu HYP2003).
  - `autorun.inf`: `RuntimePackage=HyperPKI_HYP2003_Setup.exe`,
    `RegPath=Hypersecu\HyperPKI`, `Product=HyperPKI_HYP2003`,
    `Version=110260911`, `OEMID=00860000`.
- `oemfiles/HyperPKI_260911/HyperPKI_HYP2003_Setup.exe`
  - 2,036,800 bytes; NSIS self-extracting installer.
  - SHA-256:
    `571b2caf17047776d7595d10a4580a936eb8d3d3d76a5e8ae0067f051bb4c7b6`

### Older comparison package

- `oemfiles/HyperPKI_210113/HyperPKI_ePass2003_Setup.exe`
  - 1,703,280 bytes; NSIS self-extracting installer.
  - SHA-256:
    `b4201e92110a6b21d9e08795ee9b68c50414328da052ff6dfd22751e8f3d550b`
  - Folder README says downloaded from a Feitian ePass2003auto.
- `oemfiles/epass2003auto-iso-updater-160803/Update Middlware.exe`
  - Note vendor spelling "Middlware".
  - PE32 x86 GUI, 59,712 bytes, signed by Feitian Technologies Co., Ltd.
  - SHA-256:
    `38300e96bfb8c1d86b98fdffad448f52435fa0ac1a513d5492272d7e5e832849`
- `oemfiles/epass2003auto-iso-updater-160803/es2003_160803.iso`
  - 2,111,488 bytes.
  - SHA-256:
    `aebe7166244b9b6f43d1b7fd38394fb0272817915e324312e183ef53c815ca21`
- `oemfiles/epass2003auto-iso-updater-160803/es2003_160803.sig`
  - 128 bytes.
  - SHA-256:
    `3a880b4b5cc43e17186eb48f22533790387f2465ca4a3a13358934bc49148296`
- `oemfiles/epass2003auto-iso-updater-160803/Middleware-Updater-for-ePass2003Auto-Tokens.zip`

### Vendor middleware and packages already in repo

- `oemfiles/HYP2003-Linux-x86_64/` (non-FIPS Linux package: `readme`,
  `config/{config.sh,unconfig.sh}`, `sample/{include,source}`, and
  `redist/{HyperPKIManger,libcastle_v2.so.1.0.0,lang}` — see session update
  below; corrected from an earlier "readme only" note)
- `oemfiles/hyp2003/libcastle_v2.so.1.0.0`
  - Older Linux PKCS#11 library, 1,949,009 bytes (SHA-256
    `2dd1c96e58dfa610c093b5108c49098d6634ec85a0aeea83a60b3ba0ea1e49f7`,
    not stripped; byte-identical copy in
    `oemfiles/HYP2003-Linux-x86_64/redist/`).
- `oemfiles/hyp2003/recover-lowlevel.py`, `oemfiles/hyp2003/README.md`,
  `oemfiles/hyp2003/redist/{HyperPKIManger,libcastle_v2.so.1.0.0}`
- `jsonsigner/vendor/libcastle_v2.so.1.0.0` (larger/newer 2,766,046 bytes)
  — NOTE: `jsonsigner/vendor/` was removed from the working tree by commit
  `4ad26d2` ("trim repo"); the same bytes exist in
  `qrsign-cli/vendor/libcastle_v2.so.1.0.0` (SHA-256
  `75df0f4a474f88996b0218e6c0b41f99a0d5825b03900a3d48b6d38384f8e9e0`,
  identical to the extracted FIPS copy); the FIPS CSP DLL likewise exists
  as `qrsign-cli/vendor/HYP2003csp11IND64.dll` (SHA-256
  `2b31d7a68a20d4ea2ef44d10052aaa5e672d4c72a0bd9869c81adfa1c91ae7c8`).
- `qrsign-cli/vendor/HYP2003-Linux-x86_64-FIPS140-3.zip`
  - Contains newer 2026 Linux package:
    `HYP2003-Linux-x86_64-FIPS140-3/redist/libcastle_v2.so.1.0.0`
    (2,766,046 bytes) and `redist/HyperPKIMgr` (5,310,256 bytes).
- `jsonsigner/vendor/windows/HYP2003csp11IND64.dll` (removed by `4ad26d2`;
  equivalent DLL at `qrsign-cli/vendor/HYP2003csp11IND64.dll` and in the
  extracted FIPS trees)
- `oemfiles/emBridge-v3.3.0.6.deb` (application package, not a token updater)

### Extracted installers preserved in repo

Extracted with a standalone 7-Zip binary (NSIS installer payloads); all
extracted files are now under repo paths:

- `oemfiles/extracted/HyperPKI_260911_Setup/`
  - `HyperPKITokenManager_HYP2003.exe` (958,824 bytes; SHA-256
    `b81519f4a7824af33c88957b00b994af08a24becc4d35e531915decf50fb3e1c`)
  - `HyperPKICertD_HYP2003.exe`
  - `$_2_/HYP2003csp11IND64.dll` (1,465,192 bytes; SHA-256
    `2b31d7a68a20d4ea2ef44d10052aaa5e672d4c72a0bd9869c81adfa1c91ae7c8`)
  - `$_2_/HYP2003csp11IND.dll`, `HYP2003csp11IND_s.dll`,
    `HYP2003csp11IND.inf`, `.cat`, `.sig` (256-byte signatures,
    `HYP2003csp11IND.sig` SHA-256
    `c44294e100182c0926cecad5816995f016382dcb88571ce706bdd36df96d13c0`)
  - `$_2_/eps2003csp1164.dll`
  - `$_2_/fts...` CSP installer DLLs (`ftCoCspInst_HYP2003IND_x64.dll`,
    `ftCoCspInst_HYP2003IND_x86.dll`, etc.)
  - `CCID/SetupTool.dll` (49,152 bytes; SHA-256
    `cf1ff0dae5ac79dfb7cba63443670a29c1af387ad7b0d780d5a763964bb67a9d`)
  - `CCID/usbccid.sys`, `usbccid.inf`, `usbccid.CAT`
  - `SetupTool.dll`, `FtUiKit_u.dll`, language files, NSIS plugin files.
- `oemfiles/extracted/HyperPKI_ePass2003_Setup/`
  - `Diagnostic_Tool.exe` (277,376 bytes; SHA-256
    `0b03df58376b46df29813dd402fa2749ef485f885206195d94190cee2bd1e703`)
  - `HyperPKITokenManager_ePass2003.exe`
  - `HyperPKICertD_ePass2003.exe`
  - `$_2_/eps2003csp11v2.dll`, `eps2003csp11v264.dll`,
    `eps2003csp1164.dll`, `eps2003csp11v2.inf`, `.cat`, `.sig`
  - `CCID/SetupTool.dll`, `CCID/usbccid.sys`, `usbccid.inf`, `.CAT`
  - language files and NSIS plugin files.

### Reverse-engineering artifacts preserved in repo

- `oemfiles/analysis/scsiwriteiso_rea/`
  - `scsiwriteiso.dis` — full disassembly of `ScsiWriteIso.exe`.
  - `decomp_hyp/functions/` — 288 decompiled function files (Ghidra 12.2
    via REA).
  - `decomp_hyp/decompile-index.json`, `decomp_hyp/decompile-journal.jsonl`.
  - `decomp_hyp-manifest.json`, `rea-hyp-analyze.json`.
  - `hyp_key.txt` — extracted key functions concatenated.
  - `newstr.txt`, `newstr.s`, `oldstr.txt`, `oldstr.s` — string comparison
    outputs between new and old updater binaries.
- `oemfiles/analysis/old_updater_rea/`
  - `updater.dis` — full disassembly of old `Update Middlware.exe`.
  - `helpers.dis` — helper function disassembly.
  - `decomp2/functions/` — 288 decompiled function files.
  - `decomp2/decompile-index.json`, `decomp2/decompile-journal.jsonl`.
  - `decomp-all-manifest.json`, `rea-analyze-720.json`, `procs.json`,
    `rawstrings.json`.
- `oemfiles/analysis/usbscsi/`
  - `usbscsi.c` — direct libusb Bulk-Only probe tool source.
  - `usbscsi` — compiled helper binary (x86-64 Linux).
  - `cdprobe.c` — small earlier CD/SCSI probe source.

REA metadata copied from transient output locations has been rewritten to
point at the durable paths above; the original binaries remain unchanged.

## REA / Ghidra analysis of old updater

Tooling used:

- REA CLI: `npx -y rea-agents@7.2.0`
- Provider: Ghidra 12.2.
- Analysis manifest: `oemfiles/analysis/old_updater_rea/rea-analyze-720.json`
- Procedure list: `oemfiles/analysis/old_updater_rea/procs.json`
  (453 procedures)
- Raw strings: `oemfiles/analysis/old_updater_rea/rawstrings.json`
- Decompiled functions:
  `oemfiles/analysis/old_updater_rea/decomp2/functions/` (288 files)
- Full disassembly:
  `oemfiles/analysis/old_updater_rea/updater.dis`
- Helper disassembly:
  `oemfiles/analysis/old_updater_rea/helpers.dis`
- No recognized hash/RSA/signature-verification logic or relevant crypto
  imports were found in the updater. `sha`/`verify` string hits were mainly
  embedded Authenticode certificate strings, not updater verification code.

### Product identity finding (old updater)

The old updater is not clearly HYP2003-specific:

- Embedded UI/product strings identify it as:
  - `ePass3003Auto ISO Update Tool`
  - `ePass3003Auto CDROM UPDATE V1.0`
  - `ePass3003Auto ISO`
  - `Manufacture: http://www.EnterSafe.com`
  - `www.EnterSafe.com`
- Despite the local folder name `epass2003auto-iso-updater-160803`, the
  executable's text consistently references ePass3003Auto, not
  ePass2003/HYP2003.
- It is signed by Feitian Technologies Co., Ltd.

### Key old-updater functions

- `FUN_00401b20` — enumerate/probe device candidates and create updater
  context.
- `FUN_004020f0` / `FUN_00402160` — device probe:
  `SetupDiGetClassDevsA(..., flags=0x12)` →
  `SetupDiEnumDeviceInterfaces` / `SetupDiGetDeviceInterfaceDetailA` →
  `CreateFileA(path, 0xc0000000, 3, NULL, 3, 0, NULL)`.
  `FUN_00402160` calls `DeviceIoControl(handle, 0x2d1400, ...)` with a
  12-byte input buffer and 0x28-byte output buffer. The probe logic requires
  a returned 32-bit field to equal 7 to mark the interface as acceptable.
- `FUN_004022a0` — vendor initialization exchange using `"WRST"`.
- `FUN_004024d0` — raw SCSI `IOCTL_SCSI_PASS_THROUGH` transport over
  Windows `0x4d004` and the `0xFF EPASS S...U` vendor tunnel.
- `FUN_00405530` — write `.sig` using vendor opcode `0xFE`, subcommand 0.
- `FUN_00405780` — write and read-back/verify ISO blocks using vendor opcode
  `0xFE`, subcommand 1.
- `FUN_004059c0` — finalize/end update using vendor opcode `0xFE`,
  subcommand 2.
- `FUN_00402b20`, `FUN_00404560`, `FUN_004048b0`, `FUN_00402f00` — small
  vector/buffer helpers.

## Analysis of supplied HYP2003 updater (`ScsiWriteIso.exe`)

Tooling and artifacts:

- REA CLI/Ghidra 12.2 analysis output in
  `oemfiles/analysis/scsiwriteiso_rea/`.
- 288 decompiled function files; disassembly in
  `oemfiles/analysis/scsiwriteiso_rea/scsiwriteiso.dis`.

Identity/signature:

- The binary is signed by Hypersecu Information Systems Inc. (Authenticode
  certificate subject string present in the executable; Sectigo timestamping
  chain also present).
- Its embedded application/product strings still contain old family names:
  - `ePass3003Auto ISO`
  - `ePass3003Auto CDROM UPDATE V1.0`
  - `ePass3003Auto Update ISO Tool`
  - `ePass2003Auto ISO`
  - `ePass2003Auto ISO Update Tool`
  - `ScsiWriteIso.EXE`, `Copyright (C) 2013`
  - `About CDROM UPDATE`
  - `Write iso successfully.`
  - `Write iso failed.`
  - `Write ISO Err!`
  - `Write ISO end Err!`
  - `Write ISO sig Err!`
  - `Device Connect Err!`
  - `Write sig Err! ErrCode = 0x%04x`
  - `Write ISO & Verify error!`
  - `ISO write end ok!`
  - `Cannot find .sig file! Please place the .sig file to the same folder of .iso file and use the same filename.`
  - `Cannot find .iso file`
  - `Update success`
- It is essentially a recompiled/rebranded version of the same updater
  architecture: new function addresses are shifted slightly from the old
  binary (e.g. `FUN_00405520` vs old `FUN_00405530`; `FUN_00405770` vs old
  `FUN_00405780`; `FUN_004059b0` vs old `FUN_004059c0`), but the protocol and
  SCSI CDB formats are the same.

Key new-updater functions:

- `FUN_00401b20` — SetupDi enumeration/probing loop (up to 0x80 interfaces),
  `CreateFileA` with `GENERIC_READ|GENERIC_WRITE=0xc0000000`, share `3`,
  `OPEN_EXISTING=3`, geometry probe via `FUN_004020f0`, then `WRST` via
  `FUN_004022a0`.
- `FUN_004020f0` / `FUN_00402160` — `IOCTL 0x2d1400` probe (12-byte input,
  0x28-byte output).
- `FUN_004022a0` — builds 4-byte `"WRST"` payload (`57 52 53 54`) and calls
  the `0xFF` vendor tunnel.
- `FUN_004024d0` — `0xFF EPASS S...U` vendor tunnel: separate data-out and
  data-in SCSI pass-through commands, retries, and recursive handling of
  `0x61` (`'a'`) two-byte responses.
- `FUN_00404dc0` — update worker: reads ISO and `.sig` files; invokes
  subcommand 0 (`FUN_00405520`), loops chunks through subcommand 1
  (`FUN_00405770`), then invokes subcommand 2 (`FUN_004059b0`).
- `FUN_00405520` — `.sig` write (`0xFE` subcommand 0).
- `FUN_00405770` — ISO block write + read-back verify (`0xFE` subcommand 1).
- `FUN_004059b0` — finalization (`0xFE` subcommand 2).
- `FUN_00402b20`, `FUN_00404580`, `FUN_004048d0`, `FUN_00402af0`,
  `FUN_00403270`, etc. — buffer/vector helpers.

## Exact SCSI transport and vendor protocol

### Windows SCSI pass-through structure used by both updaters

Both updaters call:

```text
DeviceIoControl(handle, 0x4d004 /* IOCTL_SCSI_PASS_THROUGH */, ...)
```

They build an inline `SCSI_PASS_THROUGH` structure (32-bit build) with:

```text
offset  size  field
0x00    2     Length              = 0x2c
0x02    1     ScsiStatus          = 0
0x03    1     PathId              = 0
0x04    1     TargetId            = 1
0x05    1     Lun                 = 0
0x06    1     CdbLength           = 10
0x07    1     SenseInfoLength     = 0x18
0x08    1     DataIn              = 0 for data-out, 1 for data-in
0x0c    4     DataTransferLength  = payload/response length
0x10    4     TimeOut             = seconds (2 or 100)
0x14    4     DataBufferOffset    = 0x50
0x18    4     SenseInfoOffset     = 0x30
0x1c    10    Cdb                 = 10-byte vendor CDB
```

The data buffer therefore starts at structure offset `0x50`; the 24-byte
sense buffer starts at offset `0x30`. `DeviceIoControl` total input/output
buffer size is normally `0x50 + data_length`, e.g. `0xd0` for a 0x80-byte
signature write, `0x850` for an 0x800-byte data-in. For the `0xFF` data-in
path the transfer length is `0x1040` and total buffer is `0x1090`.
The `0xFF` structure is zeroed to `0x1094` bytes before each attempt.

Both directions are issued as separate SCSI commands (separate
`DeviceIoControl` calls), even when the updater logically performs one
write-then-read/verify operation. The response status is placed in the first
two bytes of the data-in buffer for vendor commands that return an APDU-style
status (`90 00` means success).

Retry behavior:

- `0xFF` data-out phase: up to 5 attempts total (counter 0..4), with
  `Sleep(200)` ms between failures; after 5 failures returns `GetLastError()`.
- `0xFF` data-in phase: up to 20 attempts total (counter 0..19), with
  `Sleep(1)` ms between failures. On exhaustion it formats
  `apdu ret err 0x%08x` and shows a MessageBox titled `InitLib_SCSI`.
- The `0xFE` subcommand functions return internal codes `0x0a` on data path
  failure and `0x0b` on readback path failure; caller maps these to user
  messages.

### `0xFF` vendor tunnel / `"WRST"` exchange

CDB shape (10 bytes):

```text
FF 45 50 41 53 53 00 00 00 55
```

Byte view:

```text
CDB[0]   = 0xFF            vendor opcode
CDB[1..4]= 45 50 41 53     "EPAS"
CDB[5]   = 0x53            'S'
CDB[6..8]= 00 00 00
CDB[9]   = 0x55            'U'
```

Sequence implemented by `FUN_004022a0` → `FUN_004024d0`:

1. Data-out phase (if payload length nonzero):
   - `DataIn = 0`
   - `DataTransferLength = payload_length` (4 for `WRST`)
   - `TimeOut = 2` seconds
   - payload bytes at data buffer.
   - For `WRST`, payload is exactly `57 52 53 54` (4 bytes);
     the C string's NUL terminator is not included in the transfer.
2. Data-in phase (always performed after the optional data-out in the same
   call):
   - `DataIn = 1`
   - `DataTransferLength = 0x1040` (4160 bytes)
   - `TimeOut = 100` seconds
   - retries up to 20 times.
3. Response parsing:
   - If returned transfer length is exactly 2 and the first returned byte is
     `0x61` (`'a'`), the updater constructs a 5-byte request:
     ```text
     00 C0 00 00 <Le>
     ```
     where `Le` is the second returned byte, or `0x80` if that byte is zero.
     It recursively invokes the same `0xFF` tunnel with this 5-byte payload
     (data-out then data-in). This resembles an ISO 7816 GET RESPONSE APDU
     `00 C0 00 00 Le` carried inside the vendor CDB.
   - Other responses are returned as-is with length in the output parameter.

The purpose of `WRST` is not yet established. It may be initialization,
reset, session handshake, or a command-tunnel enable sequence from the older
updater family. The current `2ccf:080a` token rejects both the data-out
`WRST` command and the `0xFE` commands with ASC `0x20` (see hardware probe
results below).

### `0xFE EPAS` vendor update command

General CDB shape:

```text
FE 45 50 41 53 <subcommand> <argument bytes...>
```

Byte view:

```text
CDB[0]    = 0xFE
CDB[1..4] = 45 50 41 53   "EPAS"
CDB[5]    = subcommand (0, 1, or 2)
CDB[6..9] = subcommand-specific argument bytes (zero when unused)
```

#### Subcommand 0 — write 128-byte `.sig`

CDB for both phases:

```text
FE 45 50 41 53 00 00 00 00 00
```

Phase A (write signature):

- `DataIn = 0`
- `DataTransferLength = 0x80` (128 bytes)
- `TimeOut = 100` seconds
- Sends full 128-byte `.sig` file contents.
- `DeviceIoControl` buffer size `0xd0` (= `0x50 + 0x80`).

Phase B (command status/response):

- Same CDB.
- `DataIn = 1`
- `DataTransferLength = 0x800` (2048 bytes)
- `TimeOut = 100` seconds
- `DeviceIoControl` buffer size `0x850` (= `0x50 + 0x800`).
- Success requires returned transfer length exactly `2` and first two bytes
  exactly `90 00`.
- If response is not `90 00`, error text is formatted as
  `Write sig Err! ErrCode = 0x%04x` using the two response bytes; caller-side
  failure messages include `Write ISO sig Err!` and `Write ISO Err!`.

#### Subcommand 1 — write one ISO block and read it back for verify

CDB (index is 32-bit big-endian starting at `0`):

```text
FE 45 50 41 53 01 <index_byte3> <index_byte2> <index_byte1> <index_byte0>
```

where `CDB[6] = (index >> 24) & 0xff`,
`CDB[7] = (index >> 16) & 0xff`,
`CDB[8] = (index >> 8) & 0xff`,
`CDB[9] = index & 0xff`.

Phase A (write chunk):

- `DataIn = 0`
- `DataTransferLength = chunk_length` where `chunk_length` is normally
  `0x800` (2048), or the remaining bytes for the final partial chunk.
- `TimeOut = 100` seconds
- `DeviceIoControl` buffer size `0x50 + chunk_length`.
- Sends chunk bytes at data buffer offset `0x50` (the internal temporary
  buffer is 0x800 bytes and is filled from the ISO buffer).
- For the supplied ISO `HyperPKI_251219.iso` and current ISO
  `HyperPKI_260911.iso`, sizes are exact multiples of 0x800, so every chunk
  is full 0x800 bytes.

Phase B (read back/verify):

- Same CDB, including same block index.
- `DataIn = 1`
- `DataTransferLength = chunk_length`
- `TimeOut = 100` seconds
- `DeviceIoControl` buffer size `0x50 + chunk_length`.
- Compares returned bytes with the original chunk:
  - if returned length is `0x800`, compares 0x800 bytes;
  - otherwise compares `chunk_length` bytes.
- Mismatch returns code `1` and outputs debug string
  `Write ISO & Verify error!`.
- Failures in phase A/B return `0x0a`/`0x0b`; caller messages include
  `Write ISO Err!` and `Write iso failed.`.

Block iteration in `FUN_00404dc0`:

- The worker reads the selected ISO file into memory and computes the chunk
  count; progress text starts with `Updating...`.
- Block index `ebp` starts at `0` and increments by 1 for each 0x800-byte
  chunk (32-bit index in CDB).
- Chunk size is `min(remaining_bytes, 0x800)`.
- Entire ISO is processed before finalization.
- For `HyperPKI_251219.iso`: 877 chunks, indexes `0..876`.
- For current 2,129,920-byte ISO: 1040 chunks, indexes `0..1039`.

#### Subcommand 2 — finalize/end update

CDB:

```text
FE 45 50 41 53 02 00 00 00 00
```

Note `CDB[6..9]` are all zero. The caller passes the total chunk count/progress
argument to the finalization function, but the finalization function does not
put it into the CDB payload.

Phase A (trigger/no-data command):

- `DataIn = 0`
- `DataTransferLength = 0`
- `TimeOut = 100` seconds
- `DeviceIoControl` buffer/input length `0x50` (header + sense area; no data).
- No meaningful data payload is sent.

Phase B (status response):

- Same CDB.
- `DataIn = 1`
- `DataTransferLength = 0x800` (2048 bytes)
- `TimeOut = 100` seconds
- `DeviceIoControl` buffer size `0x850`.
- Success requires returned transfer length exactly `2` and first two bytes
  exactly `90 00`.
- On success outputs debug string `ISO write end ok!`.
- On failure returns error codes and caller messages include
  `Write ISO end Err!` and `Write iso failed.` / `Write iso successfully.`

### End-to-end updater sequence

1. Enumerate mass-storage device interfaces and open candidate with
   `CreateFileA(..., GENERIC_READ|GENERIC_WRITE, share=3, OPEN_EXISTING)`.
2. Geometry/device probe via `IOCTL 0x2d1400` (accepts when probe field is 7).
3. Send `0xFF` vendor tunnel with 4-byte `WRST` payload and read response
   (up to 0x1040 bytes; handles leading `'a'` response with recursive
   `00 C0 00 00 Le`).
4. Load matching `.iso` and `.sig` files from UI selection (same basename).
5. `0xFE` subcommand 0: write 128-byte `.sig`, then read 0x800-byte response;
   require `90 00`.
6. For each block index 0, 1, 2, ...:
   `0xFE` subcommand 1: write chunk (up to 0x800 bytes), then issue same
   command data-in and compare read-back bytes with source chunk.
7. `0xFE` subcommand 2: send no-data finalization command, then read
   0x800-byte response; require `90 00`.
8. UI reports success/failure; no hashing or signature verification code is
   present in the updater itself.

## Direct USB Bulk-Only probe results

### Tool and safe usage

Source and binary preserved in repo:

- Source: `oemfiles/analysis/usbscsi/usbscsi.c`
- Binary: `oemfiles/analysis/usbscsi/usbscsi`

Capabilities:

- Hard-codes current VID/PID `2ccf:080a`; endpoints `0x03` OUT, `0x84` IN.
- Accepts CDB hex as first argument (contiguous/colon-separated hex bytes).
- Optional data-in length, optional output filename or `-` to print to stdout.
- Optional data-out file as fourth argument.
- Sends Bulk-Only CBW, optional data stage, Bulk-Only CSW.
- On CHECK CONDITION, automatically issues `REQUEST SENSE`
  (`03 00 00 00 12 00`, 18-byte data-in) and prints the 18 sense bytes.
- Detaches/claims interface 0 and reattaches kernel driver afterward.
- Supports **one direction per CBW**: it chooses direction from whether
  `inlen` is nonzero (`inlen ? 0x80 : 0x00`) and uses
  `datalen = inlen ? inlen : outlen`. Do **not** pass both data-in length and
  data-out file to one invocation; the updater issues separate SCSI commands
  for write and read/verify, so do the same in direct USB tests.
- Example invocations from repo root:

```bash
# Standard INQUIRY, 36-byte data-in
./oemfiles/analysis/usbscsi/usbscsi '12 00 00 00 24 00' 36 -

# Rejected 0xFE subcommand 1 data-in probe (read-only)
./oemfiles/analysis/usbscsi/usbscsi 'fe 45 50 41 53 01 00 00 00 00' 2048 -

# Rejected 0xFF WRST data-out probe
./oemfiles/analysis/usbscsi/usbscsi 'ff 45 50 41 53 53 00 00 00 55' 0 - wrst.bin
```

The last example requires a 4-byte `wrst.bin` containing `57 52 53 54`.
Before any vendor probe, ensure no PC/SC daemon or other process is actively
using the token.

### Observed results on current `2ccf:080a` token

Standard SCSI:

- `INQUIRY` (`12 00 00 00 24 00`): status GOOD, 36 bytes returned:
  `05 80 02 02 1f 00 00 00 48 53 20 55 53 42 20 20 44 65 76 69 63 65 ...`
- `TEST UNIT READY`: status GOOD.
- `READ CAPACITY(10)`: status GOOD; returned last LBA `0x40f`, block length
  `0x800`.
- `MODE SENSE(10)`: status GOOD.

Vendor `0xFE`:

- CDB `FE 45 50 41 53 01 00 00 00 00` with `data-in` length 2048:
  - Bulk-Only CSW status `1` (CHECK CONDITION).
  - Auto `REQUEST SENSE` returned 18 bytes:
    ```text
    70 00 05 00 00 00 00 0a 00 00 00 00 20 00 00 00 00 00
    ```
  - Decoding: fixed sense format `70`, sense key `05` (ILLEGAL REQUEST),
    additional sense length `0a`, ASC/ASCQ `20 00`
    (INVALID COMMAND OPERATION CODE).
- CDB `FE 45 50 41 53 00 00 00 00 00` with the actual 128-byte `.sig`
  as data-out:
  - CHECK CONDITION, same ASC `0x20` / ASCQ `0x00`.
  - Subsequent data-in also returned CHECK CONDITION (data bytes `00 00`).
- Conclusion: current firmware rejects `0xFE EPAS` opcode/subcommand as
  issued, at least in current state/mode.

Vendor `0xFF`:

- CDB `FF 45 50 41 53 53 00 00 00 55` with 4-byte `WRST` data-out:
  - CHECK CONDITION, ASC `0x20` / ASCQ `0x00`.
- Conclusion: current firmware rejects `0xFF` vendor tunnel CDB as issued.

Probe caveat:

- One earlier accidental test combined data-out and data-in arguments in a
  single `usbscsi` invocation, corrupting framing. That test is invalid and
  must not be interpreted as a valid combined protocol exchange. The six
  observed results above use one direction per CBW.

## Vendor installer/middleware analysis findings

Extraction:

- Both vendor setup EXEs are NSIS installers with 5 sections, 32-bit x86.
  A standalone 7-Zip binary was used for extraction; extracted trees are
  preserved under `oemfiles/extracted/`.
- Current `HyperPKI_HYP2003_Setup.exe` (v1.1.26.911, 2026) payload contains:
  - `HyperPKITokenManager_HYP2003.exe`
  - `HyperPKICertD_HYP2003.exe`
  - `HYP2003csp11IND64.dll` / `HYP2003csp11IND.dll` /
    `HYP2003csp11IND_s.dll`, `.inf`, `.cat`, `.sig`
  - `eps2003csp1164.dll`
  - `SetupTool.dll`, `usbccid.sys` / `.inf` / `.CAT`
  - `FtUiKit_u.dll`, CSP installer DLLs, language resources.
- Older `HyperPKI_ePass2003_Setup.exe` payload contains:
  - `Diagnostic_Tool.exe`
  - `HyperPKITokenManager_ePass2003.exe`
  - `HyperPKICertD_ePass2003.exe`
  - `eps2003csp11v2.dll`, `eps2003csp11v264.dll`, `eps2003csp1164.dll`
  - `SetupTool.dll`, `usbccid.sys` / `.inf` / `.CAT`
  - language resources.

Negative findings from strings/imports search:

- No SCSI/CD-ROM vendor update code or relevant
  `DeviceIoControl`/`SetupDi` imports were found in
  `HyperPKITokenManager_HYP2003.exe`, `HYP2003csp11IND*.dll`, old
  `Diagnostic_Tool.exe`, or FIPS `HyperPKIMgr` during initial inspection.
- `HyperPKITokenManager_HYP2003.exe` has online update / PIN / admin-related
  UI strings, but no obvious ISO/SCSI updater implementation in the
  inspected strings/imports.
- Linux `libcastle_v2.so` (older and newer FIPS versions) is a PKCS#11/CCID
  library over libusb with crypto/OpenSSL/mbedTLS code; no obvious ISO/SCSI
  update strings were found.
- FIPS Linux config supports VID `096e` and VID `2ccf` udev rules.
- These are initial negative searches, not full decompilation of every
  middleware binary.

## FIPS 140-3 package inventory and identity findings

Packages analyzed:

- `oemfiles/HYP2003-Setup-FIPS140-3/` (NSIS; payload in
  `oemfiles/extracted/HYP2003-Setup-FIPS140-3/`, note literal `$_2_`
  directory name — quote it in shells).
- `qrsign-cli/vendor/HYP2003-Linux-x86_64-FIPS140-3.zip`, extracted to
  `oemfiles/extracted/HYP2003-Linux-x86_64-FIPS140-3/` (contains
  `redist/HyperPKIMgr` ELF x86_64 and `redist/libcastle_v2.so.1.0.0`).

Binary formats:

- CSP DLLs `HYP2003csp11IND64.dll`, `HYP2003csp11IND_s.dll`: PE32+
  x86-64. `SetupTool.dll`, token manager, CertD: PE32 i386.
- `HyperPKIMgr` (FIPS Linux): ELF x86_64, sha256
  `d8870722722540b276855d42f7c15bbc23746ced72281711f394d5b9b3381a87`,
  `.text` ~3.47 MB, 8804 functions / 11361 strings (Ghidra 12.2 via REA).

Identical-file hash findings (md5):

- `HYP2003csp11IND.dll` == `HYP2003csp11IND64.dll` ==
  `eps2003csp1164.dll` == `a95f0f2ef529e119aee33861c3b8c972`
  (the "32-bit" and "64-bit" CSP names are the same x86-64 image).
- `HYP2003csp11IND.sig` == `HYP2003csp11IND64.sig` ==
  `fd163ac982a488f5baa0ce1f688dfcb0` (both installers ship the same blob).
- `SetupTool.dll` copies identical across FIPS setup `$_2_/` and
  `CCID/`: `0f40b1866de2e72d26a7b45842c2054e`.

`.sig` file formats (two distinct families):

- Token/ISO update sigs are **128 bytes** raw (not PEM/PKCS#7):
  `es2003_160803.sig` (old updater) and `HyperPKI_251219.sig`
  (current Middleware-Updater). 128 bytes = 1024-bit RSA signature,
  matching the `0xFE EPAS` subcommand-0 `0x80`-byte sig write.
- Installer/driver sigs are **256 bytes** raw: all
  `HYP2003csp11IND*.sig` (both setups) and `eps2003csp11v2.sig`.
  256 bytes = 2048-bit RSA signature blob — a different (larger-key)
  signing scheme than the token update sigs; not interchangeable.

Strings pre-filter (negative for updater code):

- `HYP2003csp11IND64.dll`, `HYP2003csp11IND_s.dll`, `SetupTool.dll`,
  `FtUiKit_u.dll`, `ftCoCspInst_HYP2003IND.dll`: no `EPAS`/`WRST`/
  `CDROM`/`ScsiWrite`/`ISO`/firmware-update strings.
- Token Manager and CertD: only generic "Update" UI strings.
- Conclusion so far: the middleware/CSP stack does not itself appear to
  implement the vendor ISO update protocol; update logic lives in the
  separate updater EXEs (`ScsiWriteIso.exe` et al.) or in the token
  firmware only.

REA/Ghidra toolchain status (resolved 2026-12-24):

- Installed user-level (no sudo) under `~/.local/share/rea-tools/`:
  Temurin JDK 25.0.5.1+2 (sha256 verified against Adoptium:
  `760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0`)
  and Ghidra 12.2 PUBLIC (`ghidra_12.2_PUBLIC_20261016.zip`, computed
  sha256 `2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67`,
  recorded in `~/.local/share/rea-tools/ghidra_12.2.sha256.local`).
- Persisted via `rea config --set GHIDRA_INSTALL_DIR=...` and
  `rea config --set JAVA_HOME=...` (the only config changes made;
  `~/.config/opencode/opencode.jsonc` untouched).
- `rea doctor` reports the ghidra provider `available: true`; the only
  remaining failing check is the untouched `opencode.jsonc` registration
  drift. REA server was reconnected via
  `opencode api post /api/experimental/mcp/rea/connect
  --param location.directory=<project dir>` after the restart.
- Verified: `rea analyze <path>` (Ghidra 12.2, ephemeral
  source-immutable mode) succeeds on `HyperPKIMgr`.

## FIPS `libcastle_v2.so.1.0.0` and FIPS stack analysis (REA/Ghidra 12.2)

Target: `oemfiles/extracted/HYP2003-Linux-x86_64-FIPS140-3/redist/libcastle_v2.so.1.0.0`,
sha256 `75df0f4a474f88996b0218e6c0b41f99a0d5825b03900a3d48b6d38384f8e9e0`,
ELF x86_64, 2,766,046 bytes; `.text` 0x12ad80-0x288f38, `.rodata`
0x288f60-0x2b36c4. REA evidence bundle and snapshot exported to
`oemfiles/analysis/fips_libcastle/rea_evidence/`.

Negative protocol findings (full-binary coverage):

- `search_bytes` over all 24 executable/data blocks (`.text` + `.rodata`
  included, `complete: true`): **0 hits** for `FE 45 50 41 53` (legacy
  `0xFE EPAS` CDB) and **0 hits** for `WRST`; raw `EPAS`/`CDROM`/
  `ScsiWrite`/`SG_IO` also absent.
- Same negative raw scan on the older non-FIPS Linux `libcastle`
  (`oemfiles/HYP2003-Linux-x86_64/redist/libcastle_v2.so.1.0.0`,
  1,949,009 bytes) and on every FIPS Windows EXE/DLL/SYS payload
  (CSP DLLs, token manager, CertD, SetupTool, `usbccid.sys`): 0 hits for
  `0xFE EPAS`, `WRST`, `EPAS`.
- No SCSI/mass-storage code: no SG_IO, no `/dev/sg*`, no CDB builder, no
  interface class 0x08 handling. All "Update" symbols are PKCS#11 crypto
  mechanism `Update`, object-store `CheckUpdate`/`UpdateObject`, key
  management (`CToken2003::UpdateKey`, `cmdUpdateExternalAuthKey`),
  key-format migration (`IsOldKey`/`IsOldKeyV1`/`IsOldOemid`) or mbedTLS.
  `E_BlankToken`/`E_LowLevelPKIInitToken` are card token-init over APDU,
  not flash.

Transport layer (CCID over statically linked libusb-0.1, bulk pipes only):

- DT_NEEDED is only libpthread/libstdc++/libm/libgcc_s/libc; libusb-0.1
  and mbedTLS are statically linked (`usb_init`, `usb_find_busses`,
  `usb_find_devices`, `usb_bulk_write`/`usb_bulk_read`,
  `usb_claim_interface`, `usb_detach_kernel_driver_np`; paths
  `/dev/bus/usb`, `/dev/usb`).
- `LibusbBus::Investigate()` (0x1d7142) is the only enumeration path and
  filters `(idVendor == 0x2ccf || idVendor == 0x096e) && idProduct ==
  0x080a` - so the FIPS middleware **does** bind the current `2ccf:080a`
  device. The old non-FIPS build has the same VID pair but accepts PIDs
  `0x0807 | 0x080a | 0x080f`; FIPS narrowed support to `0x080a` only.
- `libusb_dev_t::parse_device` (0x1d6636) selects the interface with
  `bInterfaceClass == 0x0b` (smart-card CCID), never mass storage.
- `CCID_Transmit` (0x1d56c4) builds `PC_to_RDR_XfrBlock` (`0x6f` +
  length/slot/seq/BWI/level) + APDU and calls `usb_bulk_write(..., 5000)`;
  `CCID_Receive` (0x1d591c) bulk-reads and strips the CCID header;
  `CmdXfrBlock` (0x1d5e36) dispatches to `CmdXfrBlockAPDU_extended`
  (0x1d5bf0) for extended-length APDUs.
- `libusb_dev_t::Transmit` (0x1d6a12) wraps CmdXfrBlock, takes the last
  two bytes as SW1/SW2 and, on SW1 `0x61`, loops with a 5-byte
  `00 0C 00 00 00` follow-up APDU.
- `CToken2003::GetTransmit` (0x1b0b8e) -> `im_TransmitAPDU` (0x1b2a1e);
  secure-channel APDU build/verify in `im_BuildSafeAPDU` (0x1b28e0),
  `Build_Plaintext_APDU` (0x1b013c), `build_Ciphertext_APDU` (0x1b2306),
  `GetAPDUMacTLV*` (0x1b1cc6/0x1b1f9a). ePass API wrappers: `E_TransmitAPDU`
  (0x13b7f2), `E_BlankToken` (0x13ad78), etc.

Windows FIPS payload imports: CSP DLL imports winscard
(`SCardEstablishContext`, `SCardConnectW`, `SCardTransmit`, ...) - PC/SC
CCID path; CertD imports SCard; SetupTool/`ftCoCspInst` only
SetupDi driver-install APIs; `usbccid.sys` is the generic CCID class
driver (no vendor update strings). The FIPS packages ship no ISO/SCSI
updater EXE at all (Linux: HyperPKIMgr + libcastle only).

Conclusion: the FIPS 140-3 user-space stack talks to the token
exclusively as a CCID smart-card device (interface class 0x0b) over
bulk APDUs. Nothing in HyperPKIMgr, libcastle, the CSP DLLs, or the
installer references or drives the legacy `0xFE EPAS` / `WRST` SCSI
vendor update protocol or the mass-storage interface. This is consistent
with the observed ILLEGAL REQUEST for the legacy vendor CDBs on
`2ccf:080a`.

## Web/search findings

Official/observed HYP2003 URLs and related tools:

- `charteredinfo.com/DSC/TokenDrivers/Middleware-Updater-for-HYP2003-Tokens.zip`
  is the official utility download for HYP2003 tokens and matches the
  supplied package.
- Other related downloads observed:
  - `HYP2003_Initialization_Tool.zip`
  - `FIPS140-3_Token_ZeorizationTool.zip`
  - `ePass2003-SDK.zip`
  - `HYP2003-Setup-FIPS140-3.zip`
  - `HYP2003-Linux-x86_64-FIPS140-3.zip`
- Vendor setup archive candidate observed:
  `https://www.hypersecu.com/_files/archives/5aae8d_8f16a71d57c34db1808d74031a89f29b.zip?dn=HyperPKI_HYP2003_Setup.zip`
  (HEAD redirected to a Wix filesusr.com archive; current repo installer was
  obtained through ISO extraction, no need to rely on this URL).
- `hyperpki.com/ePass_v2_Update/` currently returns a JS lander redirect;
  old Download_1/2/3.php paths did not yield files.
- `dscfb.com` direct zip timed out/unavailable.
- A krishnacomputers.online `Update-Driver-File-Inside-Token.zip` URL
  returned 404.

Security-policy context:

- HYP2003 FIPS 140-3 security policy says module firmware components are
  CRC-16 protected.
- Older FIPS 140-2 policy for the family stated firmware updates not
  supported.
- This may indicate the FIPS 140-3 `2ccf:080a` generation does not accept the
  old updater's vendor `0xFE`/`0xFF` protocol, or exposes a different update
  mechanism/state. This is a hypothesis, not yet proven.

## Open questions / blockers

1. Why does the current `2ccf:080a` token reject the old updater's `0xFE`
   and `0xFF` CDBs with ILLEGAL REQUEST / ASC `0x20` (INVALID COMMAND
   OPERATION CODE)?
   - Is the vendor opcode set different on HYP2003/FIPS 140-3?
   - Is the command gated by a mode, unlock, authentication, alternate
     `CDB[5..9]` argument, or a different vendor CDB layout?
   - Does `WRST` need different timing/payload, or is `0xFF` not present on
     this generation?
   - Is ISO firmware update disabled entirely on FIPS 140-3 hardware?
2. What is the actual vendor SCSI command set of `2ccf:080a`? No working
   vendor write/update command has been identified.
3. Do the current middleware/installer binaries or other official tools
   (`HYP2003_Initialization_Tool.zip`,
   `FIPS140-3_Token_ZeorizationTool.zip`, admin manager, SDK,
   `usbccid.sys`, FIPS `HyperPKIMgr`) contain a different update/format/
   initialization protocol or hidden vendor command?
4. Does firmware verify the 128-byte `.sig` before or after changing flash?
   Is verification bound to the image, token, or both?
5. Is the update atomic/rollback-capable? Where is the ISO stored, and what
   happens if power is lost or a chunk/finalization fails?
6. Are `HyperPKI_251219.sig` and `HyperPKI_251219.iso` intended for the
   current FIPS 140-3 token at all, or only for older FIPS 140-2 /
   ePass2003Auto-family hardware?
7. Can existing repo notes/scripts (`oemfiles/hyp2003/recover-lowlevel.py`)
   reveal a valid vendor command format without touching flash?

Status update (2026-12-24, REA/Ghidra 12.2 of FIPS stack):

- Q1/Q2: The FIPS user-space stack (HyperPKIMgr, libcastle, CSP DLL,
  SetupTool, CertD, token manager) has no SCSI/mass-storage path or
  `0xFE EPAS`/`WRST` code at all; it speaks only CCID APDUs on interface
  class 0x0b. The rejection of the legacy CDBs must therefore be
  explained by token firmware (or by a different vendor mechanism not
  present in these user-space binaries), not by the middleware.
- Q3 (partial): answered for the FIPS Linux/Windows packages listed
  above - no update/format/init vendor SCSI protocol found. Still
  unchecked: `usbccid.sys` internals, and the not-yet-downloaded
  `HYP2003_Initialization_Tool.zip`, `FIPS140-3_Token_ZeorizationTool.zip`,
  SDK, and old `Diagnostic_Tool.exe`.
- Q6: The FIPS middleware does not reference or consume the 128-byte
  `.sig` files at all (no hash/RSA verification logic for them), so the
  128-byte sig family still only maps to the old `0xFE EPAS` protocol.

## Next steps (safe order)

1. **Preserve baseline state**
   - Current ISO is already backed up byte-identically at
     `oemfiles/HyperPKI_260911/HyperPKI_260911.iso`.
   - Capture USB descriptors/INQUIRY/sense state and read-only PKCS#11
     inventory using the vendor module if needed, without concurrent
     `pcscd`/OpenSC access.
2. **Deeper REA/Ghidra analysis of current vendor binaries**
   - Focus on `HYP2003csp11IND64.dll`, `HYP2003csp11IND.dll`,
     `HyperPKITokenManager_HYP2003.exe`, `HyperPKICertD_HYP2003.exe`,
     `SetupTool.dll`, `usbccid.sys`, `Diagnostic_Tool.exe`, and newer FIPS
     `HyperPKIMgr`/`libcastle_v2.so`.
   - Search for vendor SCSI/SCSI pass-through, `0xFE`/`0xFF`, `EPAS`,
     `WRST`, `SCSI_PASS_THROUGH`, `IOCTL_SCSI_PASS_THROUGH`, `DeviceIoControl`,
     `CCID`, firmware update, ISO, initialization, format, zeroization, and
     admin command dispatch.
   - Compare old/new Linux `libcastle_v2.so` and old/new Windows binaries for
     added/removed vendor commands.
3. **Acquire and inspect related official HYP2003 utilities**
   - Download `HYP2003_Initialization_Tool.zip`,
     `FIPS140-3_Token_ZeorizationTool.zip`, SDK/FIPS packages if available.
   - Extract into `oemfiles/` and analyze statically with REA/strings before
     considering any execution.
   - Do not run format/initialization/zeroization tools against the token.
4. **Validate candidate command surface conservatively**
   - If a candidate vendor command/CDB is found, first send only no-data or
     data-in probes while watching CSW status, sense bytes, USB
     re-enumeration, `/dev/sr0` contents, and token PKCS#11 visibility.
   - Keep per-probe logs in `oemfiles/`.
   - Do not guess or fuzz write/erase/format/finalize opcodes.
   - Never issue a real flash write/erase/finalize until signature
     verification, finalization, and rollback behavior are understood.
5. **Before any real update test**
   - Confirm exact device-generation applicability of the updater/ISO/sig.
   - Preserve full pre-update state (ISO bytes, descriptors/inquiry, PKCS#11
     metadata, optional firmware/version info).
   - Use a known-good vendor ISO first on a recoverable device only.
   - Verify token re-enumerates and smart-card/PKCS#11/PKI functionality
     remains intact afterward.
6. **Only then** design and document a custom-ISO write procedure.

## Commands known to work

REA CLI:

```bash
npx -y rea-agents@7.2.0 analyze <path> --provider ghidra --format json > file
npx -y rea-agents@7.2.0 list-procedures <path> --format json > file
npx -y rea-agents@7.2.0 inspect-file-strings <path> --format json > file
npx -y rea-agents@7.2.0 decompile-all <path> --output <fresh-dir> --format json
```

Note: `decompile-all` refuses an existing output directory unless it contains
a valid `decompile-journal.jsonl`; use a fresh directory or resume an actual
journal.

Direct USB SCSI probe from repo root:

```bash
./oemfiles/analysis/usbscsi/usbscsi '12 00 00 00 24 00' 36 -
./oemfiles/analysis/usbscsi/usbscsi 'fe 45 50 41 53 01 00 00 00 00' 2048 -
```

Build from source if needed (requires libusb development headers):

```bash
cc -O2 oemfiles/analysis/usbscsi/usbscsi.c -o oemfiles/analysis/usbscsi/usbscsi -lusb-1.0
```

Avoid concurrent PC/SC daemon or OpenSC access while using the token.

## Evidence locations (all repo-durable)

- Supplied updater package (unpacked):
  `oemfiles/Middleware-Updater-for-HYP2003-Tokens/`
- Current updater binary/ISO/sig: `oemfiles/Middleware-Updater-for-HYP2003-Tokens/`
- Current token ISO and installer: `oemfiles/HyperPKI_260911/`
- Older Feitian installer: `oemfiles/HyperPKI_210113/`
- Old updater and ISO/sig: `oemfiles/epass2003auto-iso-updater-160803/`
- Extracted installer payloads: `oemfiles/extracted/HyperPKI_260911_Setup/`
  and `oemfiles/extracted/HyperPKI_ePass2003_Setup/`
- New updater REA/Ghidra artifacts:
  `oemfiles/analysis/scsiwriteiso_rea/`
- Old updater REA/Ghidra artifacts:
  `oemfiles/analysis/old_updater_rea/`
- FIPS Linux `libcastle_v2.so.1.0.0` REA/Ghidra evidence bundle + snapshot:
  `oemfiles/analysis/fips_libcastle/rea_evidence/`
- Direct USB probe source and binary:
  `oemfiles/analysis/usbscsi/`
- Existing vendor Linux PKCS#11/recovery notes:
  `oemfiles/hyp2003/`, `oemfiles/HYP2003-Linux-x86_64/`
- Newer FIPS Linux package:
  `qrsign-cli/vendor/HYP2003-Linux-x86_64-FIPS140-3.zip`

## Session update 2026-12-24 — baseline re-verification and artifact reconciliation

Scope of this session's checks: host-side read-only inspection only —
`git status/log/show`, `sha256sum`, `lsusb`, sysfs descriptor reads,
`file`, `cmp`, `ls`. **No** SCSI/CCID/USB protocol command was issued to the
token, no `sudo` was used, no system/configuration change was made, and no
PC/SC daemon was started (`pgrep pcscd` returned nothing). No existing
artifact was modified.

### Repository state

- Live working directory: `/home/sierra/playground/pkidevelopment`.
- Git working tree clean at HEAD `0a5930d` (`rea_complete`).
- Commit `0a5930d` added `Plantoutilise2mb.md` (now
  `docs/2mb-update-investigation.md`), a temporary
  `jsonsigner/ePass2003-Setup.exe`,
  and `oemfiles/analysis/fips_libcastle/rea_evidence/libcastle_v2_fips1403_{evidence_bundle,snapshot}.json`.
- Commit `4ad26d2` ("trim repo") removed `jsonsigner/vendor/` (including
  `libcastle_v2.so.1.0.0` and `windows/HYP2003csp11IND64.dll`). The equivalent
  files remain available under `qrsign-cli/vendor/` and the extracted FIPS
  trees; the earlier inventory references were annotated accordingly.

### Hardware presence (enumeration only, no device protocol traffic)

- `lsusb`: `Bus 001 Device 005: ID 2ccf:080a Hypersecu USB TOKEN`.
- sysfs `/sys/bus/usb/devices/1-9`: `idVendor=2ccf`, `idProduct=080a`,
  `bcdDevice=1302` (13.02), `manufacturer=HYPERSECU`,
  `product=USB TOKEN`, serial string empty; interface directories
  `1-9:1.0` and `1-9:1.1` present.
- Matches the documented baseline. The documented read-only INQUIRY /
  READ CAPACITY / vendor-CDB rejection results were not repeated this
  session and remain the current firmware-behavior evidence.

### Hash re-verification — all matched documented values

| Artifact | SHA-256 | Result |
|---|---|---|
| `oemfiles/HyperPKI_260911/HyperPKI_260911.iso` | `26e4dc188fcfae230f483f146ccb6be0e1e4ae52776529af0b2129728fca22f0` | matches |
| `hyp2003-image.bin` (removed duplicate) | same as above | was byte-identical copy |
| `oemfiles/Middleware-Updater-for-HYP2003-Tokens/ScsiWriteIso.exe` | `accd8eebecbeca8719e120b2cdfd6a1aea881b56ac162a9a3578a84ab32dbd25` | matches |
| `oemfiles/Middleware-Updater-for-HYP2003-Tokens/HyperPKI_251219.iso` | `2a16fba0ebb49de951b9ee1ebeba63ba8f8d75fe1c99b7d7ca16df59acf1b727` | matches |
| `oemfiles/Middleware-Updater-for-HYP2003-Tokens/HyperPKI_251219.sig` | `4ace6f7fd7e36b16fef9ed31899523fd0c44ec1251b77036980862f9d6ffe6ce` | matches |
| `Middleware-Updater-for-HYP2003-Tokens.zip` (removed duplicate) | `4d7a1b4496c07fd139c6a21cda05f01729fc75b9028827fa354d33bcf0df2d34` | matched; unpacked copy retained |
| `oemfiles/extracted/HYP2003-Linux-x86_64-FIPS140-3/redist/HyperPKIMgr` | `d8870722722540b276855d42f7c15bbc23746ced72281711f394d5b9b3381a87` | matches |
| `oemfiles/extracted/HYP2003-Linux-x86_64-FIPS140-3/redist/libcastle_v2.so.1.0.0` | `75df0f4a474f88996b0218e6c0b41f99a0d5825b03900a3d48b6d38384f8e9e0` | matches |

### Newly hashed / newly noticed artifacts

- **Old non-FIPS `libcastle_v2.so.1.0.0`**:
  SHA-256 `2dd1c96e58dfa610c093b5108c49098d6634ec85a0aeea83a60b3ba0ea1e49f7`,
  1,949,009 bytes, ELF x86-64, **not stripped**. Byte-identical copies in
  `oemfiles/hyp2003/libcastle_v2.so.1.0.0` and
  `oemfiles/HYP2003-Linux-x86_64/redist/libcastle_v2.so.1.0.0` (`cmp` equal).
  Useful for Task 4 because symbol names are intact in the old build.
- **Old non-FIPS `HyperPKIManger`** (vendor's filename spelling, "Manger"):
  SHA-256 `43e5774a553e83c386b595638e2e000353fa8905a45e00d33784d9472b9d223b`,
  5,302,624 bytes, stripped ELF x86-64. Byte-identical copies in
  `oemfiles/HYP2003-Linux-x86_64/redist/` and `oemfiles/hyp2003/redist/`.
  This is the pre-FIPS counterpart to FIPS `HyperPKIMgr` (5,310,256 bytes)
  and enables generation comparison for Task 3.
- `qrsign-cli/vendor/libcastle_v2.so.1.0.0` and
  `qrsign-cli/vendor/HYP2003csp11IND64.dll` are byte-identical copies of the
  FIPS `libcastle` (`75df0f4a…`) and FIPS CSP DLL (`2b31d7a6…`).
- **`jsonsigner/ePass2003-Setup.exe`**: 2,303,376 bytes, PE32 i386 NSIS
  self-extracting (5 sections), SHA-256
  `d7dfda94e415ef5653aab567733f02c752ff72e7bb9a9dbe08d3c54519c01540`.
  Added in commit `0a5930d`; not previously inventoried. Candidate for
  extraction/inspection in Tasks 5–6.
- **`oemfiles/extracted/HyperPKI-HYP2003-Token-Driver-for-Windows-OS/HyperPKI_HYP2003_Setup.exe`**:
  1,699,024 bytes, PE32 i386 NSIS (5 sections), SHA-256
  `bea014783502c101edcfb2d7bd8150fcc4b6dba95aa9aa08c81bd4b561eb33f8`.
  Extracted "driver for Windows OS" package not previously analyzed; add to
  Task 6 inventory.
- FIPS Windows setup package hashes: `oemfiles/HYP2003-Setup-FIPS140-3/HYP2003-Setup-FIPS140-3.zip`
  SHA-256 `19e0bd69b20cdb9278f426c34af8c7fba7c6cd05ec7893b5eb1c277667ec1957`;
  its `HyperPKI_HYP2003_Setup.exe` (14,819,424 bytes) SHA-256
  `03b9c449a4f484fda980f86c69e49ed5237c53309f31d4d2dca290bf904e1f12`.
  `oemfiles/extracted/HYP2003-Setup-FIPS140-3/` contains `$_2_`,
  `$PLUGINSDIR`, `$SYSDIR`, `CCID`, `lang`, `Skins.zip`, `uninst.exe`,
  `VC_redist.x86.exe`, `HyperPKICertD_HYP2003.exe`,
  `HyperPKITokenManager_HYP2003.exe`.
- Existing secure-channel disassembly extracts already on disk for Tasks 3–4:
  `oemfiles/analysis/fips_libcastle/GetTransmit.asm`,
  `im_BuildSafe_Transmit.asm`, `im_TransmitAPDU.asm` (from the FIPS
  `libcastle`), plus the REA evidence bundle/snapshot in
  `oemfiles/analysis/fips_libcastle/rea_evidence/`.

### Implications for remaining tasks

- Task 3 can compare old `HyperPKIManger` (non-FIPS) with FIPS `HyperPKIMgr`.
- Task 4 can use unstripped symbol names in old `libcastle` against the
  analyzed FIPS `libcastle`.
- Tasks 5–6 should include `jsonsigner/ePass2003-Setup.exe` and the extracted
  `HyperPKI-HYP2003-Token-Driver-for-Windows-OS` installer in addition to the
  already listed packages.
- Tasks 1–2 reports to be produced under `oemfiles/analysis/` following the
  mission's output requirements.

## Session update 2026-12-24 (continued) — standard-SCSI read-only probes and CRC-16 scan

Per reviewer directions, tested standard SCSI read-only assumptions and ran a
static CRC-16 scan. Full details and raw outputs:
`oemfiles/analysis/hardware-probe-log.md` and
`oemfiles/analysis/static_scans/crc16_scan_notes.md`.

### Executed probes (all data-in only, standard SCSI; no writes/MODE SELECT)

- `READ BUFFER(10)` mode 0x03 (`3C 03 00 00 00 00 00 00 04 00`, 1024 in):
  **CHECK CONDITION** — sense `70 00 05 ... 20 00` = ILLEGAL REQUEST,
  ASC/ASCQ `20 00` (INVALID COMMAND OPERATION CODE). Opcode `0x3C`
  unsupported. No firmware-download descriptor.
- `READ FORMAT CAPACITIES(10)` (`23 00 00 00 00 00 00 00 40 00`, 64 in):
  GOOD status, 12 bytes `00 00 00 08 00 00 04 0f 00 00 08 00`. Header bytes
  2–3 = `00 08` → capacity list length 8 = **one** 8-byte descriptor:
  Number of Blocks `0x0000040F` (1039), byte 8 descriptor type `0x00`
  (reserved), Block Length `0x000800` (2048). No second/formattable-capacity
  descriptor → no larger hidden writable capacity advertised. Device fields
  are non-conformant (`0x40F` is the last-LBA value, not block count 1040;
  descriptor type 0 instead of 2).
- `REPORT LUNS(10)` (`A0 00 00 00 00 00 00 00 00 00 10 00`, 16 in):
  CHECK CONDITION — ILLEGAL REQUEST, ASC/ASCQ `20 00` (unsupported).
- `MODE SENSE(10)` header (`5A 08 3F 00 00 00 00 00 08 00`, 8 in): GOOD,
  `00 4e 70 80 00 00 00 00` → device-specific byte `0x80`, **WP=1**
  (device reports write-protected). No MODE SELECT issued.
- `INQUIRY` with CBW `bCBWLUN=1` via new helper (`usbscsi_lun`, original
  `usbscsi` unmodified): GOOD; returns identical LUN-0 identity (`05 80 02
  02 1f 00 00 00 48 53 20 55 53 42 20 20 44 65 76 69 63 65...`) → bCBWLUN
  ignored/aliased or LUN 1 shares LUN 0 identity.
- `GET_MAX_LUN` class control request (0xA1/0xFE, interface 0): failed
  `LIBUSB_ERROR_IO` (unsupported/STALL) → per USB MSC spec implies max LUN 0.
  No second LUN evidence.
- Read-only `READ(10)` LBA 0 check: sha256 matches ISO first 2048 bytes
  (`e5a00aa9991ac8a5ee3109844d84a55583bd20572ad3ffcd42792f3c36b183ad`);
  `/sys/block/sr0/size` = 4160 (1040 × 2048). ISO content unchanged.

### Directions not executed in the read-only session

- Systematic vendor opcode sweep 0xC0–0xFF (data-in): not executed in this
  session; some vendor opcodes could have state effects even on zero-length
  CDBs.
- MODE SELECT to clear WP bit + WRITE(10): not executed in this session. Read-only
  MODE SENSE shows WP=1 (device-specific byte 0x80 at response offset 3;
  response `00 4E 70 80 00 00 00 00`, Mode Data Length 0x004E). The operator has
  since rescinded the prior read-only restriction and directed this experiment
  as the next step; see "Operator authorization update" below.
- PKCS#11 C_CreateObject CKO_DATA write: not executed; modifies stored token
  objects, separate from the ISO-update path.
- Sourcing older `096e:080a` hardware: noted as procurement alternative only.

### Static CRC-16 / firmware scan

- COP `crc16_scan.py` scanned FIPS/non-FIPS `HyperPKIMgr`/`HyperPKIManger`,
  FIPS/non-FIPS `libcastle`, `usbccid.sys`, `SetupTool.dll`,
  `HYP2003csp11IND64.dll`, Token Manager, CertD, `Diagnostic_Tool.exe`, and
  both updater EXEs for 9 common CRC-16 tables plus polynomial immediates.
- **CONFIRMED**: no CRC-16 lookup table or CRC-16 routine/immediate found in
  any scanned binary. The only CRC code is the `CCRC32` class in both
  libcastle builds (CRC-32, `es_crc32.cpp`). `0x8005` hits in the managers are
  five `mov $0x8005,%esi` GTK/wx string-resource IDs per binary (identical
  pattern in FIPS and non-FIPS); `0x1021` hits are data/call relocations.
- **STRONG INFERENCE**: the FIPS "CRC-16 protected firmware" statement is a
  device-side integrity property, not a host-visible protocol; no alternative
  update path was revealed. No flash/bootloader strings beyond the
  `Firmware Version` / `Hardware Version` UI labels (present in both manager
  builds).

### New/updated durable artifacts

- `oemfiles/analysis/hardware-probe-log.md`
- `oemfiles/analysis/static_scans/crc16_scan.py`,
  `crc16_scan_results.txt`, `crc16_scan_notes.md`
- `oemfiles/analysis/usbscsi_lun/{usbscsi_lun.c,usbscsi_lun,get_max_lun.c,get_max_lun}`
  (fresh directory; original `oemfiles/analysis/usbscsi/` untouched)

## Operator authorization update (2026-12-24, latest)

- The operator has rescinded the earlier read-only/no-write constraints for
  the attached `2ccf:080a` token. The next experiment is:
  1. `MODE SELECT(10)` with CDB `55 10 00 00 00 00 00 00 08 00` and 8-byte
     data-out intended to mirror the MODE SENSE(10) header with WP cleared
     (note: the MODE SENSE header was `00 4E 70 80 00 00 00 00`; response
     byte 2 = 0x70 medium type, response byte 3 = 0x80 device-specific
     parameter/WP bit; Mode Data Length = 0x004E = 78 bytes).
  2. One-block `WRITE(10)` (`2A 00 00 00 00 00 00 00 01 00` or chosen LBA) with
     a distinctive 2048-byte test pattern, followed by `READ(10)` readback and
     comparison with the test pattern and the preserved ISO backup.
- Status: not yet executed as of this record update; the token and ISO remain
  unmodified. Known risks noted for the experiment: the virtual CD-ROM is
  PDT 5/read-only with WP=1; there is no free block (1040/1040 blocks used);
  any accepted write would overwrite part of the ISO (and may affect the
  token's storage state); no rollback/update mechanism has been established
  yet.

## Session update 2026-12-24 (continued) — MODE SELECT + WRITE(10) result

Full raw logs, payloads, readback, and diff details are preserved in
`oemfiles/analysis/wp_write_test/` (summary: `TEST-LOG.md`).

### Commands actually issued (correct contiguous CDB encoding)

```sh
# Baseline MODE SENSE(10): 00 4e 70 80 00 00 00 00 (WP=1)
./oemfiles/analysis/usbscsi/usbscsi '5a083f00000000000800' 8 -

# Command 1 — MODE SELECT(10), 8-byte data-out of 00 00 00 00 00 00 00 00
./oemfiles/analysis/usbscsi/usbscsi '55100000000000000800' 0 - oemfiles/analysis/wp_write_test/mode_select_10_payload.bin

# Command 2 — WRITE(10), one 2048-byte block at LBA 0x402 (1026)
./oemfiles/analysis/usbscsi/usbscsi '2a000000040200000100' 0 - oemfiles/analysis/wp_write_test/lba1026_test_pattern.bin

# Immediate READ(10) of LBA 0x402
./oemfiles/analysis/usbscsi/usbscsi '28000000040200000100' 2048 oemfiles/analysis/wp_write_test/lba1026_readback.bin

# Post-test MODE SENSE(10)
./oemfiles/analysis/usbscsi/usbscsi '5a083f00000000000800' 8 -
```

### Results

- **MODE SELECT(10): GOOD** (CSW status 0, no sense data).
- **WRITE(10): GOOD** (CSW status 0, no sense data).
- **Immediate READ(10): GOOD**, 2048/2048 bytes, but readback equals the
  original ISO backup sector byte-for-byte:
  - original/preflight/readback SHA-256:
    `376beac5e16dfc8698a872c564aa247e2121efee2b2f2c1cf124de17ee8d88f5`
  - test-pattern SHA-256:
    `37f5e6657784c339ad4ad6ef5b01a09d951f5f81c6f31be6de0b7a34acc2183d`
  - diff vs test pattern: **1838 bytes differ** (offsets 210..2047);
    diff vs preserved original/backup: **0 bytes differ**.
- **Post-test MODE SENSE(10)** still returns `00 4e 70 80 00 00 00 00`
  → WP bit still 1.
- `/dev/sr0` re-enumerated; full-device SHA-256 remained
  `26e4dc188fcfae230f483f146ccb6be0e1e4ae52776529af0b2129728fca22f0`
  (matches preserved ISO backup). USB identity unchanged (`2ccf:080a`).

### Target LBA choice and payload

LBA 1026 (`0x402`) is the final sector of 210-byte `autorun.inf` (1838 bytes
of trailing zero padding). The 2048-byte write payload preserves the first
210 bytes of `autorun.inf` exactly and places a repeating ASCII marker
(`HYP2003-WP-TEST-LBA-0x402-PRESERVE-AUTORUN-INF-...`) only in the padding,
so even an accepted write would not change the file's stored content bytes.

### Outcome / caveat

- The device acknowledges both MODE SELECT(10) and WRITE(10) with GOOD status
  but does **not** clear the WP bit or change the stored ISO block. This
  confirms the standard-SCSI MODE SELECT/WRITE path is a silent no-op/ignored
  write on the current `2ccf:080a` firmware; it does not unlock custom ISO
  writing.
- **Helper parsing caveat (fixed):** `usbscsi` CDB parsing only handled
  contiguous or colon-separated hex correctly; space-separated CDB examples
  in earlier notes caused pointer misalignment and malformed CDBs. Initial
  space-separated invocations from this test were malformed (archived under
  `wp_write_test/malformed-cdb-parser-attempts/`) and produced no storage
  change; all final results above use contiguous encoding.
- **Parser fix applied after this test:** `oemfiles/analysis/usbscsi/usbscsi.c`
  now parses bytes from contiguous, colon-separated, or whitespace-separated
  hex (including mixes), requires every byte to be exactly two hex digits, and
  returns exit code 2 on malformed/truncated/overlong CDBs instead of
  silently misparsing. Rebuilt binary and source hashes:
  - `usbscsi.c`: `de4babf59dbfe0da8d6fb4d9c27fd7ce523fda01485f1652442347edc59d9dee`
  - `usbscsi`: `1c556c3a77fc991f0fc906d5eab5bccc70fbe01d88e76a4f6a30319c2d4180fe`
  Validation (malformed rejection plus identical read-only INQUIRY output for
  contiguous, space-separated, and colon-separated CDBs) is preserved in
  `oemfiles/analysis/usbscsi/parser_fix_validation/`.

