# HYP2003 / PKI Dongle Summary

> **Repository note:** This document preserves the original investigation
> record. Historical paths such as `/home/user/playground/pki/...` and the
> former `token-sign-web/` demo describe the original test environment; current
> repository artifacts live under `qrsign-cli/`, `docs/`, and `oemfiles/`.

**Last updated:** 2026-12-24

**Scope:** Everything tested with the Feitian ePass2003 Auto / Hypersecu HYP2003
token in this workspace: PKCS#11 setup, token-state snapshots, recovery from an
accidental OpenSC erase, signing tests, key generation, CSR and certificate
methods, NSS/SSH integration, the web demo, private-key import limits, and the
2026-12-24 storage experiments covering `CKO_DATA`, shared memory accounting,
RSA keypair storage cost, object deletion, and private-key-only storage.

> **Important:** This document describes a **local test token** and includes
> two different token snapshots. Some certificates and keys described here were
> self-signed test objects and are **not legally valid DSCs**; they are not
> trusted by portals or OS trust stores. Always confirm the current token
> serial, object inventory, and certificate before running commands or relying
> on an identity. The main snapshots are:
>
> - **2026-12-24 storage snapshot:** serial `HS32607160118276`; 5 certificates,
>   2 RSA-2048 keypairs, 1 AES secret key, 0 `CKO_DATA` objects.
> - **2026-11-05 recovery snapshot:** serial `2A2602248016801C`; one local test
>   RSA-2048 keypair and one self-signed test certificate under `CKA_ID=01`.
>
> See §2 for the snapshots and §7 for recovery/history details.

---

## Contents

1. [At a Glance](#1-at-a-glance)
2. [Token and Environment](#2-token-and-environment)
3. [Feature and Test Matrix](#3-feature-and-test-matrix)
4. [Storage Model and Capacity](#4-storage-model-and-capacity)
5. [PKI Workflows](#5-pki-workflows)
6. [Integrations](#6-integrations)
7. [Recovery and Token History](#7-recovery-and-token-history)
8. [Security and Operational Notes](#8-security-and-operational-notes)
9. [Troubleshooting](#9-troubleshooting)
10. [Files and Artifacts](#10-files-and-artifacts)
11. [Recommended Next Steps](#11-recommended-next-steps)
12. [qrsign-cli Hardware Findings (2026-12-25)](#12-qrsign-cli-hardware-findings-2026-12-25)
13. [Glossary](#13-glossary)

**Conventions used in commands:**

- `$MOD` is the vendor PKCS#11 module; `$TOKEN_PIN` is the user PIN. Never loop
  over PIN guesses; a wrong PIN consumes a retry.
- Examples using `ID=01` come from the 2026-11-05 snapshot. On another token,
  list objects first and substitute the correct ID.
- `CKA_*` are PKCS#11 **attributes**; `CKO_*` are PKCS#11 **object classes**.
  There is no `CKA_DATA` object class. The data object class is `CKO_DATA`, and
  its payload attribute is `CKA_VALUE`.

---

## 1. At a Glance

| Question | Short answer |
| --- | --- |
| Which module works? | Vendor module `libcastle_v2.so.1.0.0` only; stock OpenSC/`pkcs15-tool` is not compatible. |
| Token serial / label? | 2026-12-24: `HS32607160118276`; 2026-11-05: `2A2602248016801C`. Label `HYP2003`. Confirm before use. |
| Current objects? | 2026-12-24 snapshot: 5 certificates, 2 RSA-2048 keypairs, 1 AES secret key, 0 `CKO_DATA` objects. All 2026-12-24 test objects were deleted. |
| Available memory? | Shared public pool: `totalPublicMemory=63488`, `freePublicMemory=31744`; `totalPrivateMemory=0`, `freePrivateMemory=0` at the 2026-12-24 baseline. |
| Can private keys be exported? | No. Existing and generated private keys report `sensitive`, `always sensitive`, `not extractable`, `never extractable`, `private`; direct `CKA_VALUE` reads fail with `CKR_ATTRIBUTE_SENSITIVE`. |
| Can external private keys/P12 be imported? | No. Direct import fails with `CKR_TEMPLATE_INCONSISTENT`; OEM app reports status 4 / `5030`. Only certificates can be imported. |
| Can arbitrary data/CBOR be stored? | **Yes**, in `CKO_DATA` objects (class `CKO_DATA`, payload `CKA_VALUE`). Tested with arbitrary binary bytes including embedded NUL and `0xFF`, in-place update, replug persistence, and deletion. |
| How do I make data persistent? | Set `CKA_TOKEN=true` explicitly. Omitted `CKA_TOKEN` creates a session-only object on this vendor module. |
| How should I set `CKA_PRIVATE`? | Default to `CKA_PRIVATE=true` for sensitive/integrity-sensitive data. `CKA_PRIVATE=false` data is readable, creatable, modifiable, and deletable without login on this module; `CKA_PRIVATE=true` requires user login. `CKA_PRIVATE` is not encryption. |
| How much space does data use? | Shared pool. 4 × 1 KiB `CKO_DATA` objects consumed 6 KiB whether public or private. Budget at least 1 KiB per object. |
| How much space does a keypair use? | RSA-2048 full keypair: 3 KiB (3072 bytes). Private-only key (public `CKA_TOKEN=false`): 2 KiB (2048 bytes). |
| Can the token hold only the private key? | Yes. Generate with public `CKA_TOKEN=false` and private `CKA_TOKEN=true`; the public key exists only during the generation session, so export/use it before closing that session. The private key persists. |
| Can token objects be deleted? | Yes, with login, via `C_DestroyObject`. Deletion is irreversible and per-object; deleting a private key does not delete its public key or certificate. |
| Can I store data in a key or certificate object? | No, not as general-purpose storage. Use `CKO_DATA`; keys are for cryptographic operations, certificates are public/fixed-format X.509, and private keys are non-exportable. |
| Does signing work? | Yes: `SHA256-RSA-PKCS` with OpenSSL and Python verification; the web demo signs roughly 0.2 s per statement. |

### Quick task map

| I want to... | Go to |
| --- | --- |
| Check the token and list objects | §2 and §5.2 |
| Store CBOR/metadata on the token | §4.2–§4.3 |
| Estimate available storage | §4.4 |
| Generate a keypair | §5.3 |
| Keep only the private key on the token | §4.5 |
| Make a CSR | §5.4 |
| Import a CA certificate | §5.5 |
| Sign and verify | §5.6 |
| Delete objects | §5.7 |
| Use the web demo | §6.1 |
| Recover an erased token | §7.1 |
| Diagnose an error | §9 |

---

## 2. Token and Environment

> **Check the token before running anything.** The two snapshots below have
> different serials and inventories. Use `pkcs11-tool -L` or a token-info call
> to see which token is connected. Do not assume `CKA_ID=01` is present.

### 2.1 Current storage-test snapshot (2026-12-24)

This is the snapshot used for the storage experiments in §4.

| Property | Value |
| --- | --- |
| Token label | `HYP2003` |
| Manufacturer / model | Hypersecu / `HYP2003` |
| Reported serial | `HS32607160118276` |
| Memory | `totalPublicMemory=63488`, `freePublicMemory=31744`, `totalPrivateMemory=0`, `freePrivateMemory=0` |
| Object inventory | 5 certificates, 2 RSA-2048 private keys, 2 RSA-2048 public keys, 1 AES secret key, 0 `CKO_DATA` objects |
| Test residue | None; all temporary `CKO_DATA` and keypair objects were deleted |
| Module used for storage tests | `/home/user/playground/pkitowebauthn/pkidevelopment/qrsign-cli/vendor/libcastle_v2.so.1.0.0` |

Existing private keys in this snapshot both reported `sensitive=true`,
`always_sensitive=true`, `extractable=false`, `never_extractable=true`, and
`private=true`; direct `CKA_VALUE` reads failed with
`CKR_ATTRIBUTE_SENSITIVE`. A direct object count and memory check after cleanup
returned the inventory and memory values above.

### 2.2 Earlier recovery snapshot (2026-11-05)

This is the snapshot after the accidental OpenSC erase and the vendor-level
recovery. It is the source of the `ID=01` examples in §5.

| Property | Value |
| --- | --- |
| Reported serial | `2A2602248016801C` |
| Token label | `HYP2003` |
| Keypair | RSA-2048 public + private, key label `Test User`, `CKA_ID=01` |
| Certificate | Local self-signed test certificate, label `Local Test (not a DSC)`, same `CKA_ID=01` |
| Status | Local demo identity only; **not a legally valid DSC** |
| Full identity details | §7.3 |

The token was accidentally erased with OpenSC and recovered using the vendor
low-level initialization call; see §7.1.

### 2.3 Hardware, module, and host setup

| Item | Value |
| --- | --- |
| USB identity | `096e:080a` — Feitian `ePass2003Auto` |
| ATR | Reports `epass2003` |
| Product | Hypersecu HYP2003 (HyperPKI / EnterSafe ESPK firmware) |
| Token label | `HYP2003` |
| Manufacturer / model | Hypersecu / `HYP2003` |
| Serial observed | `2A2602248016801C` (2026-11-05); `HS32607160118276` (2026-12-24) |
| Hardware / firmware (2026-11-05) | `1.0` / `1.0` |
| PIN length | 8–255 characters |
| Token flags (2026-11-05) | `login required`, `rng`, `SO PIN to be changed`, `token initialized`, `PIN initialized`, `user PIN to be changed` |
| PKCS#11 module | Hypersecu `libcastle_v2.so.1.0.0` |
| Cryptoki version | `2.20` |
| Module manufacturer | `Feitian Technologies Co., Ltd.` |
| Module library | `Feitian PKCS#11 Library. (ver 1.20)` |

#### Working module locations

```text
/usr/lib/libcastle_v2.so.1.0.0
/home/user/playground/pki/hyp2003/libcastle_v2.so.1.0.0
/home/user/playground/pki/token-sign-web/vendor/libcastle_v2.so.1.0.0

# Used for the 2026-12-24 storage tests:
/home/user/playground/pkitowebauthn/pkidevelopment/qrsign-cli/vendor/libcastle_v2.so.1.0.0
```

The web app prefers `token-sign-web/vendor/libcastle_v2.so.1.0.0`.

#### Important driver limitation

Stock OpenSC is **not** compatible with this card:

- `opensc-pkcs11.so`
- `pkcs15-tool`
- generic PKCS#15 tooling

They do not work because the token uses a Feitian `ENTERSAFE-ESPK` / `mscp`
container filesystem, not PKCS#15.

The vendor module talks to the token over USB directly (`libusb`). Do **not**
run `pcscd`/OpenSC against the same token at the same time; if the vendor module
reports “no token”, stop `pcscd` and retry.

#### USB permissions

On a desktop session, udev `uaccess` normally grants the logged-in user access
to `/dev/bus/usb/...`. For headless/SSH use, add a udev rule or run the client
as a user with access:

```udev
SUBSYSTEM=="usb", ATTR{idVendor}=="096e", ATTR{idProduct}=="080a", TAG+="uaccess", MODE="0660", GROUP="pcscd"
```

### 2.4 Supported mechanisms (relevant subset)

`pkcs11-tool --module "$MOD" -M` reports 39 mechanisms. The relevant RSA/SHA
entries are:

```text
RSA-PKCS-KEY-PAIR-GEN, keySize={1024,2048}, hw, generate_key_pair
RSA-PKCS,             keySize={1024,2048}, hw, encrypt, decrypt, sign, verify, wrap, unwrap
RSA-X-509,            keySize={512,2048},  sign, verify
SHA1-RSA-PKCS,        keySize={1024,2048}, hw, sign, verify
SHA256-RSA-PKCS,      keySize={1024,2048}, hw, sign, verify
SHA384-RSA-PKCS,      keySize={512,2048},  sign, verify
SHA512-RSA-PKCS,      keySize={1024,2048}, sign, verify
SHA-1, SHA256         digest/sign/verify
```

The web app uses `SHA256-RSA-PKCS`.

---

## 3. Feature and Test Matrix

| Area | Test | Result |
| --- | --- | --- |
| Enumeration | `pkcs11-tool -I`, `-L`, `-M` | Pass |
| Login | User PIN login | Pass |
| Object listing | Certificates, public keys, private keys | Pass |
| Recovery | Vendor `E_LowLevelPKIInitToken` after OpenSC erase | Pass; MF/file system recreated without PIN guessing (§7.1) |
| Key generation | `pkcs11-tool --keypairgen`, RSA-2048, ID `01`, label `Test User` | Pass; private key non-exportable |
| Key generation | `python-pkcs11` `generate_keypair`, RSA-2048 | Pass (temporary ID 99, deleted) |
| Private-key protection | `CKA_SENSITIVE`, `CKA_EXTRACTABLE` | Sensitive, always sensitive, never extractable |
| Private-key read | `C_GetAttributeValue(CKA_VALUE)` | Refused with `CKR_ATTRIBUTE_SENSITIVE` |
| Certificate read | Export DER from token | Pass |
| Certificate-only import | Local self-signed cert imported under ID `01` | Pass |
| External private-key import | `--write-object mykey.pem --type privkey` | **Fails** with `CKR_TEMPLATE_INCONSISTENT (0xd1)` |
| P12 import through OEM app | `mycertificate*.p12` | **Fails** with OEM status 4 / `5030 = Certificate is not supported` |
| Signing | `SHA256-RSA-PKCS`, current test key | Pass, 256-byte signature |
| Verification | OpenSSL `dgst -sha256 -verify` | `Verified OK` |
| Verification | Python `cryptography` | Pass |
| CSR | NSS `certutil -R` for an existing on-token key | Pass on the pre-erase key; method unchanged |
| NSS key listing | `certutil -K -h HYP2003` | Pass before the erase |
| SSH public keys | `ssh-keygen -D "$MOD"` | Pass before the erase |
| Web demo | `uv` app, browser/API signing, ID `01` | Pass, about 181 ms |
| Web demo | 201-character rejection | Pass |
| Web demo | External signature verification | Pass |
| Firefox/Chrome registration | NSS module and browser setup | Method prepared; NSS side tested |
| emBridge enrollment | CA enrollment end-to-end | **Not completed**; `.deb` available |
| PIN change | User/SO PIN change | Not exercised; see §6.5 |
| CKO_DATA storage | 4 × 1 KiB opaque objects (public and private runs) | Pass; exact binary round-trip incl. NUL/`0xFF`, in-place update, replug persistence, delete |
| CKO_DATA memory | Shared-pool accounting | 4 × 1 KiB consumed 6 KiB in both `CKA_PRIVATE=false` and `true` cases |
| CKO_DATA access | `CKA_PRIVATE=false` vs `CKA_PRIVATE=true` | Public readable/writable/deletable without login; private requires login (`CKR_USER_NOT_LOGGED_IN` on unauth create) |
| Keypair storage | RSA-2048 generated with `CKA_TOKEN=true` | 3 KiB consumed (`31744 → 28672`); deletion restored 31744 |
| Private-only storage | Public `CKA_TOKEN=false`, private `CKA_TOKEN=true` | Pass; public session object vanished on close, private persisted; 2 KiB consumed |
| Object deletion | Delete temporary keypair objects with authenticated session | Pass; memory restored; irreversible; public/cert not implicitly deleted |
| Stock OpenSC | `opensc-pkcs11.so`, `pkcs15-tool` | **Not compatible** |

---

## 4. Storage Model and Capacity

This section answers the storage questions: what object types exist, whether
arbitrary data (including CBOR) can be stored, how access control works, what
things cost, and how to keep only a private key on the token.

### 4.1 Object types: what to use for what

PKCS#11 distinguishes **attributes** (`CKA_*`) from **object classes**
(`CKO_*`). There is no `CKA_DATA` object class. Data objects have class
`CKO_DATA` and store their bytes in the `CKA_VALUE` attribute.

| Object class | Purpose | Suitable for arbitrary app data? | Notes |
| --- | --- | --- | --- |
| `CKO_DATA` | Opaque application data in `CKA_VALUE` | **Yes — recommended** | Standard data storage; accepts arbitrary bytes, persists with `CKA_TOKEN=true`, updates in place, deletes cleanly. |
| `CKO_PRIVATE_KEY` | Signing/decryption key | No | Generated on-token; non-exportable; can be deleted with login; deleting it does not delete related objects. |
| `CKO_PUBLIC_KEY` | Verification/encryption/wrapping | No | Public and exportable; can be a token object or session-only (`CKA_TOKEN=false`). |
| `CKO_CERTIFICATE` | X.509 certificate | No | Public fixed-format certificate; usually CA-issued or a local test cert; match by `CKA_ID`. |
| `CKO_SECRET_KEY` | Symmetric keys (snapshot has 1 AES secret key) | No | Use for cryptographic keys, not general blob storage. |

Storage-method choice:

- **`CKO_DATA` is the standard, tested method for opaque data.** Use it for
  CBOR records, credential metadata, or other application blobs.
- **Key and certificate objects are not general storage.** Certificates are
  public and CA-controlled; private keys are non-exportable and meant for
  cryptographic use.
- **Do not use the undocumented vendor container filesystem/APDU storage.** The
  vendor PKCS#11 module is the supported interface, and the card is not PKCS#15.

### 4.2 Storing application data in `CKO_DATA` objects (2026-12-24)

`CKO_DATA` is the PKCS#11 object class for arbitrary application data. Set
`CKA_CLASS=CKO_DATA` and place the payload bytes in `CKA_VALUE`. This is the
supported standard way to store opaque records such as CBOR metadata on the
token.

Minimal object template:

```text
CKA_CLASS       = CKO_DATA
CKA_TOKEN       = CK_TRUE      # must be set explicitly for persistence
CKA_PRIVATE     = CK_TRUE      # recommended; see access control below
CKA_LABEL       = "record:key" # non-empty
CKA_APPLICATION = "my-app"     # optional namespace
CKA_VALUE       = <arbitrary bytes; CBOR and embedded NUL/0xFF are allowed>
```

- On this vendor module, omitted `CKA_TOKEN` defaults to `false` (session
  object), so always set `CKA_TOKEN=true` for data that must survive session
  close/replug.
- `CKA_OBJECT_ID` is optional and was not required for the tested records.
- Use one small object per record, with a namespaced `CKA_APPLICATION` and
  `CKA_LABEL`. Delete or replace old objects to reclaim space.

Test setup for the 2026-12-24 runs:

- Token serial `HS32607160118276`, label `HYP2003`; module
  `/home/user/playground/pkitowebauthn/pkidevelopment/qrsign-cli/vendor/libcastle_v2.so.1.0.0`.
- Baseline memory: `totalPublicMemory=63488`, `freePublicMemory=31744`,
  `totalPrivateMemory=0`, `freePrivateMemory=0`.
- Baseline objects: 5 certificates, 2 RSA-2048 keypairs, 1 AES secret key, 0
  `CKO_DATA` objects.
- Tests used a temporary ctypes probe (`/tmp/opencode/cko_data_probe.py`) and
  temporary labels; all test objects were deleted afterwards.

Observed behavior:

- **Binary round-trip:** arbitrary bytes, including embedded `0x00` and `0xFF`,
  round-tripped exactly. CBOR values are therefore fine; no text/UTF-8
  restriction was observed.
- **In-place update:** `C_SetAttributeValue` successfully updated `CKA_LABEL`,
  `CKA_APPLICATION`, and `CKA_VALUE`; updating the value did not require
  deleting/recreating the object.
- **Persistence:** both public (`CKA_PRIVATE=false`) and private
  (`CKA_PRIVATE=true`) objects survived process close, token unplug/replug, and
  a fresh process; read-back matched and the token serial stayed the same.
- **Deletion:** `C_DestroyObject` removed the objects cleanly and freed the
  storage. Deletion is per-object and irreversible.
- **Storage accounting:** four 1024-byte public objects consumed 6144 bytes
  (`freePublicMemory` 31744 → 25600); four 1024-byte private objects consumed
  the same 6144 bytes. `totalPrivateMemory` stayed 0 in both runs, so
  `CKA_PRIVATE` neither selects a separate private-memory pool nor changes
  storage cost.
- **Allocation granularity:** memory reporting is coarse (1 KiB granularity) and
  can look lagged for a single small object. Budget at least 1 KiB per object
  and more for metadata; the tested payload was 1024 bytes per object. The
  maximum `CKA_VALUE` size per object was not measured.
- **Transactions:** the token provides no transaction or atomic multi-object
  update. If atomic replacement matters, the application must implement it
  (for example, a versioned or temporary object plus cleanup).

### 4.3 `CKO_DATA` access control and security

Access observed on this vendor module:

| Operation without login | `CKA_PRIVATE=false` | `CKA_PRIVATE=true` |
| --- | --- | --- |
| Find/read object and value | Yes | Object hidden / not found |
| Create object | Yes | `CKR_USER_NOT_LOGGED_IN` |
| Modify value/label/application | Yes | Requires user login |
| Delete object | Yes | No matching object without login |

With user login, private objects can be read, updated, and deleted normally.

Implications:

- **`CKA_PRIVATE=false` is not protected on this module.** Any process that can
  open a read/write session can create, alter, or delete public data without
  the PIN. Do not rely on it for integrity or confidentiality.
- **`CKA_PRIVATE=true` is access control, not encryption.** It hides data from
  unauthenticated sessions and requires the user PIN, but any logged-in
  application can read `CKA_VALUE`. If confidentiality from logged-in apps is
  required, encrypt the payload in the application (preferably using a key held
  on the token).
- **Use `CKA_PRIVATE=true` by default** for credential mappings, CBOR metadata,
  or anything whose tampering matters. Use `CKA_PRIVATE=false` only for
  non-sensitive, reconstructible public metadata, and assume it can be
  tampered with.
- **For a CBOR/credential mapping that must be found before login:** either
  accept that it is publicly writable/deletable on this module, or store a
  signed/authenticated copy and verify it after login. Prefer one small object
  per record.

### 4.4 Memory costs and capacity

All measured objects used the shared public pool (`totalPrivateMemory=0` and
`freePrivateMemory=0` throughout). Measurements on the 2026-12-24 token:

| Operation or object | `freePublicMemory` change | Measured cost |
| --- | ---: | ---: |
| Baseline before tests | `31744` | — |
| 4 × 1 KiB `CKO_DATA`, `CKA_PRIVATE=false` | `31744 → 25600` | 6144 bytes total (≈1.5 KiB per 1 KiB object) |
| 4 × 1 KiB `CKO_DATA`, `CKA_PRIVATE=true` | `31744 → 25600` | 6144 bytes total (same as public) |
| RSA-2048 full keypair (`CKA_TOKEN=true` public + private) | `31744 → 28672` | 3072 bytes (3 KiB) |
| RSA-2048 private-only key (public `CKA_TOKEN=false`, private `CKA_TOKEN=true`) | `31744 → 29696` | 2048 bytes (2 KiB) |
| After deleting all test objects | restored to `31744` | Storage reclaimed |

Notes:

- `CKA_PRIVATE` does not change storage cost; it is an access-control attribute.
- Reporting is coarse at 1 KiB granularity and can look lagged for small objects.
  A single small object may not visibly change free memory.
- **Capacity estimate:** at `freePublicMemory=31744`, the linear upper bound is
  roughly **10 additional RSA-2048 keypairs** (31744 ÷ 3072) or **15
  private-only RSA-2048 keys** (31744 ÷ 2048), before accounting for new
  certificates, metadata, allocation rounding, or the existing object set.
- This is an estimate, **not a guaranteed limit**: exact maximum key-object count
  was not tested, and the vendor specification only guarantees a minimum of
  5 × 2048-bit certificate/key sets. Certificates add storage on top of keys.

### 4.5 Private keys: protection, deletion, and private-only storage

#### Protection and exportability

Existing and generated private keys report:

```text
CKA_SENSITIVE=true
CKA_ALWAYS_SENSITIVE=true
CKA_EXTRACTABLE=false
CKA_NEVER_EXTRACTABLE=true
CKA_PRIVATE=true
CKA_TOKEN=true
```

Generated/on-token keys also report `CKA_LOCAL=true`; inspect pre-existing keys
individually rather than assuming that flag.

Direct `C_GetAttributeValue(CKA_VALUE)` returns `CKR_ATTRIBUTE_SENSITIVE`.
Private keys cannot be exported; external private-key import also fails (see
§4.6). There is no private-key backup; if the token is lost or reset, the key is
gone.

#### Full keypair storage test (2026-12-24)

A temporary RSA-2048 keypair was generated with explicit attributes
`CKA_TOKEN=true`, `CKA_PRIVATE=true`, `CKA_SENSITIVE=true`, and
`CKA_EXTRACTABLE=false` (temporary label `qa-key-20261224-130136`; deleted
afterwards).

Observed:

- **Full keypair cost:** `freePublicMemory` went `31744 → 28672`, i.e.
  **3072 bytes (3 KiB)** for one RSA-2048 public + private keypair. A fresh
  process saw the same `28672`, confirming persistence.
- **Private-key protection:** the generated private key had
  `sensitive=true`, `always_sensitive=true`, `extractable=false`,
  `never_extractable=true`, `local=true`, `private=true`, `token=true`. Direct
  `C_GetAttributeValue(CKA_VALUE)` returned `CKR_ATTRIBUTE_SENSITIVE`.
- **Public key:** RSA-2048, `token=true`, usable for encrypt/verify/wrap;
  exportable as a normal public key.
- **Deletion:** deleting the public and private objects separately with an
  authenticated session returned `CKR_OK`; memory returned to `31744` and the
  object counts returned to baseline. Deletion is irreversible. Deleting one
  object does not implicitly delete the matching public key or certificate;
  each object must be deleted explicitly.
- **Cleanup verification:** after deletion there were 5 certificates, 2 public
  keys, 2 private keys, 0 data objects, and no `qa-key-*` labels remaining.

#### Storing only the private key

A second temporary private-only key was generated with:

```text
public  template: CKA_TOKEN = false
private template: CKA_TOKEN = true
```

Result:

- In the generating session, the public key was present as a **session object**
  (handle had the session-object high bit; 2048-bit modulus readable, modulus
  length 256 bytes, SHA-256 computed), while the private key was a persistent
  token object.
- After closing that session, a fresh process saw `public_key_count=0` and
  `private_key_count=1`.
- Storage consumed was `31744 → 29696`, i.e. **2048 bytes (2 KiB)** for the
  private key alone, versus 3072 bytes for a full keypair.
- The persisted private key kept `sensitive`, `always_sensitive`,
  `extractable=false`, `never_extractable=true`, `private=true`.
- Deleting the private key restored memory to `31744`.

Caveats:

- The vendor reported `CKA_TOKEN=true` when reading the in-session public key
  attributes even though the public template requested `false`. The session
  handle high bit and its disappearance after session close confirm it was not
  persisted; verify persistence by closing/reopening a session rather than
  trusting that attribute read.
- Because the public key is session-only, export/use it **during the generation
  session** (for a CSR, public-key file, or external record). Once the session
  closes, it is gone while the private key remains.
- This is useful when the public key is stored externally or in a certificate;
  the token alone then holds only the non-exportable private key.

### 4.6 Why external private keys and P12 files cannot be imported

This was one of the most important findings.

**What was tried:**

- A valid software-generated private key: `mykey.pem`
- Valid P12 bundles:
  - `mycertificate.p12`
  - `mycertificate-legacy.p12`
  - `mycertificate-new.p12`
- OEM HyperPKI Manager import
- Direct `pkcs11-tool` private-key import

**Results:**

Direct private-key import:

```text
C_CreateObject failed: rv = CKR_TEMPLATE_INCONSISTENT (0xd1)
```

OEM application:

```text
status 4
5030 = Certificate is not supported.
```

Certificate-only import:

```text
Success (temporary certificate ID 99; deleted afterwards)
```

**Interpretation:**

- The P12 files are valid and their password was accepted.
- The token intentionally rejects externally generated private keys.
- The token supports **on-token key generation** only.
- A certificate without a matching private key can be imported, but it cannot
  sign.
- Any existing software key/P12 must be replaced by a new key generated on the
  token and a new CA-issued certificate for that new public key.
- The `.crt` files (`mycert.crt`, `mycert-new.crt`) are public certificates and
  can be imported, but they only work if their public key matches an existing
  on-token private key. The software certificates listed in §10 do not match
  the token keys and are not usable for token signing.

---

## 5. PKI Workflows

### 5.1 Set common shell variables

```bash
export MOD=/usr/lib/libcastle_v2.so.1.0.0
read -rsp 'Token PIN: ' TOKEN_PIN; echo
```

For the web app’s bundled module, use:

```bash
export MOD=/home/user/playground/pki/token-sign-web/vendor/libcastle_v2.so.1.0.0
```

Never loop over PIN guesses. Every wrong PIN consumes a retry; repeated failures
can lock the token.

### 5.2 Inspect the token and list objects

```bash
pkcs11-tool --module "$MOD" -I
pkcs11-tool --module "$MOD" -L
pkcs11-tool --module "$MOD" -M
```

Expected token in the 2026-11-05 snapshot:

```text
token label        : HYP2003
token manufacturer : Hypersecu
serial num         : 2A2602248016801C
flags              : login required, rng, SO PIN to be changed,
                     token initialized, PIN initialized,
                     user PIN to be changed
```

The 2026-12-24 storage-test token reported serial `HS32607160118276`; always
verify the serial with `pkcs11-tool -L` or a token-info call before using a
test script.

Using the app helper:

```bash
cd /home/user/playground/pki/token-sign-web
uv run python list_objects.py
```

Or directly with `pkcs11-tool`:

```bash
pkcs11-tool --module "$MOD" --login --pin "$TOKEN_PIN" -O
pkcs11-tool --module "$MOD" --login --pin "$TOKEN_PIN" -O --type cert
pkcs11-tool --module "$MOD" --login --pin "$TOKEN_PIN" -O --type privkey
pkcs11-tool --module "$MOD" --login --pin "$TOKEN_PIN" -O --type pubkey
```

`pkcs11-tool` displays `CKA_ID` values as colon-separated hex. NSS `certutil`
displays the same IDs as lowercase hex without colons.

### 5.3 Generate a new private/public keypair on the token

A keypair generated on the token creates both a public key and a private key.
The private key is non-exportable. **The public key is exportable** and is what
the CA needs (usually inside a CSR).

Choose a new, unused `CKA_ID`. The examples below use `ID=01` from the
2026-11-05 snapshot; check the current inventory first. For a production process,
use a random 20-byte ID or the ID assigned by your CA/enrollment tool. To keep
only the private key on the token, see §4.5.

#### Method A — `pkcs11-tool` (tested)

```bash
ID=20
LABEL='DSC Production'

pkcs11-tool --module "$MOD" \
  --login --pin "$TOKEN_PIN" \
  --keypairgen \
  --key-type rsa:2048 \
  --id "$ID" \
  --label "$LABEL" \
  --usage-sign
```

Verify:

```bash
pkcs11-tool --module "$MOD" --login --pin "$TOKEN_PIN" -O --type privkey
pkcs11-tool --module "$MOD" --login --pin "$TOKEN_PIN" -O --type pubkey
```

Observed with a temporary ID:

```text
Key pair generated:
Private Key Object; RSA 2048 bits
  label:      TEMP CLI Test
  ID:         152 (0x98)
  Usage:      decrypt, sign, signRecover, unwrap
  Access:     sensitive, always sensitive, never extractable, local

Public Key Object; RSA 2048 bits
  label:      TEMP CLI Test
  ID:         152 (0x98)
  Usage:      encrypt, verify, verifyRecover, wrap
  Access:     local
```

The temporary test key was deleted afterwards.

#### Method B — `python-pkcs11` through `uv` (tested)

Run from the app folder:

```bash
cd /home/user/playground/pki/token-sign-web

uv run python - <<'PY'
import getpass
import pkcs11
from pkcs11 import KeyType, Mechanism

pin = getpass.getpass("Token PIN: ")
key_id = bytes.fromhex("20")
label = "DSC Production"

lib = pkcs11.lib("vendor/libcastle_v2.so.1.0.0")
token = lib.get_token(token_label="HYP2003")

with token.open(rw=True, user_pin=pin) as session:
    public, private = session.generate_keypair(
        KeyType.RSA,
        2048,
        id=key_id,
        label=label,
        store=True,
        mechanism=Mechanism.RSA_PKCS_KEY_PAIR_GEN,
    )
    print("public: ", public)
    print("private:", private)
PY
```

This was tested with a temporary ID `99`; the generated private key reported:

```text
private sign: True
private sensitive: True
private extractable: False
```

The temporary objects were deleted afterwards.

#### Notes

- Use `rw=True` with `python-pkcs11`; `store=True` needs a read/write session.
- The token only generates keys on-device. There is no supported path to import
  an external private key.
- Generating a keypair alone does **not** create a certificate. The web demo
  needs a certificate object with the same `CKA_ID` before it can verify a
  signature. For a real DSC, the CA enrollment tool creates/installs that
  certificate. For local testing, you need a self-signed certificate created by
  a PKCS#11-aware tool or the existing test certificate.

### 5.4 Create a CSR for the on-token public key

The CA only needs the public key, normally in a PKCS#10 CSR. Never send the
private key.

#### Preferred real-DSC route

Use the CA’s enrollment client (eMudhra emBridge for eMudhra) with the “generate
key on token” option. The client creates the keypair and CSR on the token and
installs the CA-issued certificate afterwards.

#### Manual NSS `certutil` route (tested)

Set up an NSS database that loads the vendor module:

```bash
export NSSDB=/tmp/opencode/nssdb
export MOD=/usr/lib/libcastle_v2.so.1.0.0

mkdir -p "$NSSDB"
certutil -N -d sql:"$NSSDB" --empty-password

# Add the vendor module if it is not already present.
modutil -dbdir sql:"$NSSDB" -add hyp2003 -libfile "$MOD" -force
```

List the token’s private keys and their NSS key IDs:

```bash
printf '%s\n' "$TOKEN_PIN" > /tmp/opencode/nsspin
chmod 600 /tmp/opencode/nsspin

certutil -K -d sql:"$NSSDB" -h HYP2003 -f /tmp/opencode/nsspin
```

Observed before the erase (the 2026-11-05 snapshot had ID `01`):

```text
< 0> rsa      01                                         DSC Local Test
< 1> rsa      424d3b974521807ec26383cb79d57e60c523e73e   (orphan)
< 2> rsa      f25e9b7bf4879d055b386d0061671e982702e762   HYP2003:DSC Local Test
```

Create a CSR for an **existing** token key. The example below uses `01` (the
2026-11-05 snapshot test identity); substitute the ID returned by
`certutil -K` for the current token. The pre-erase list above also shows the old
`f25e...` ID:

```bash
certutil -R -d sql:"$NSSDB" -h HYP2003 \
  -k 01 \
  -s 'CN=Test User,O=Local Test,C=IN' \
  -a -o testuser.csr \
  -Z SHA256 \
  -f /tmp/opencode/nsspin

rm -f /tmp/opencode/nsspin
```

Verify the CSR:

```bash
openssl req -in dsc.csr -noout -subject -verify
```

Observed in an earlier test:

```text
Certificate request self-signature verify OK
subject=C=IN, O=PERSONAL, CN=PRAVEEN JAHAGIRDAR
```

Notes:

- `-k <hex-key-id>` uses an existing token key.
- `-k rsa` (without an ID) asks NSS to generate a new RSA keypair instead.
- `-a` writes ASCII/PEM. Without `-a`, `certutil` writes binary DER.
- If a CA portal insists on DER:

  ```bash
  openssl req -in dsc.csr -outform DER -out dsc.csr.der
  ```

- The NSS database in `/tmp` is temporary and may disappear after a reboot.
  Recreate it with the commands above if needed.

### 5.5 Import the CA-issued certificate onto the token

Only the **certificate** is imported. The private key stays on the token.

```bash
# Convert PEM certificate to DER if needed.
openssl x509 -in dsc.pem -outform DER -out dsc.der

# Import under the same CKA_ID as the private key.
KEY_ID='20'
pkcs11-tool --module "$MOD" \
  --login --pin "$TOKEN_PIN" \
  --write-object dsc.der \
  --type cert \
  --id "$KEY_ID" \
  --label 'DSC Production'
```

This certificate-only import path was tested with a temporary certificate ID
`99`; it succeeded and the temporary object was deleted.

Verify:

```bash
pkcs11-tool --module "$MOD" --login --pin "$TOKEN_PIN" -O --type cert
pkcs11-tool --module "$MOD" --login --pin "$TOKEN_PIN" --read-object \
  --type cert --id "$KEY_ID" --output-file dsc-readback.der
openssl x509 -inform DER -in dsc-readback.der -noout -subject -issuer -dates
```

Important:

- The certificate’s public key must match the on-token private key.
- The certificate `CKA_ID` must equal the private key `CKA_ID`.
- Import the **leaf** certificate to the token. The issuing CA chain normally
  belongs in the OS/app trust store, not necessarily on the token.
- If a certificate with that ID already exists, delete the old certificate
  object first (see §5.7).
- After changing the certificate or key ID, restart the web demo so it reloads
  and re-caches the certificate.

#### Why the certificate must be on the token

The CA only receives the CSR/public key. The issued certificate is public and
can also be hosted elsewhere. But standard PKCS#11 applications locate the
signing identity by the pair:

```text
CKA_ID of certificate == CKA_ID of private key
```

The token copy of the certificate is what lets PKCS#11 apps, browsers, DSC
middleware, and smart-card signing tools associate the certificate with the
non-exportable private key. The CA certificate chain is separate and is used
for trust/path building.

### 5.6 Sign and verify

#### With `pkcs11-tool` and OpenSSL (tested)

```bash
ID=01

printf 'Test message\nSecond line\n' > msg.txt

pkcs11-tool --module "$MOD" \
  --login --pin "$TOKEN_PIN" \
  --sign --mechanism SHA256-RSA-PKCS \
  --id "$ID" \
  --input-file msg.txt \
  --output-file sig.bin

pkcs11-tool --module "$MOD" --read-object --type cert --id "$ID" \
  --output-file cert.der

openssl x509 -inform DER -in cert.der -pubkey -noout > pub.pem
openssl dgst -sha256 -verify pub.pem -signature sig.bin msg.txt
```

Observed:

```text
Verified OK
```

The signature is 256 bytes for the RSA-2048 key.

#### With the web app (tested)

The web app signs the exact UTF-8 bytes of the statement and verifies the
signature against the token certificate before returning it. See §6.1.

### 5.7 Delete objects

Deletion is irreversible. Use it only for test/orphan objects.

```bash
# Private key
pkcs11-tool --module "$MOD" --login --pin "$TOKEN_PIN" \
  --delete-object --type privkey --id "$ID"

# Public key
pkcs11-tool --module "$MOD" --login --pin "$TOKEN_PIN" \
  --delete-object --type pubkey --id "$ID"

# Certificate
pkcs11-tool --module "$MOD" --login --pin "$TOKEN_PIN" \
  --delete-object --type cert --id "$ID"
```

- Tested with temporary keypairs ID 98 and 99; both public and private objects
  were removed cleanly.
- The 2026-12-24 tests also verified that deletion returns freed storage to the
  shared pool; see §4.4–§4.5.
- Deleting one object does not automatically remove the matching public key or
  certificate; each object must be deleted explicitly.
- `CKO_DATA` objects are deleted with `C_DestroyObject` after login;
  `CKO_DATA` create/read/update/delete behavior was tested with the probe script
  described in §4.2.

> The keypair and certificate under ID `01` from the 2026-11-05 snapshot were
> the active local demo identity. Do not delete active production identities
> unless you intend to generate and enroll a new key. The old `42:4d...` and
> `f2:5e...` objects no longer exist after the OpenSC erase.

### 5.8 Real DSC lifecycle

A legally valid DSC needs a CA-issued certificate. The correct flow is:

1. **Generate a new keypair on the token.**
   - Use the CA enrollment client’s “generate key on token” option, or
   - use `pkcs11-tool`/`python-pkcs11` and then create a CSR for the existing
     key.
2. **Create a CSR.**
   - Preferred: the CA enrollment client creates it on the token.
   - Manual: NSS `certutil -R` for the existing key ID (tested).
3. **Submit the CSR + KYC to the CA.**
   - The CA receives the public key/CSR and identity documents.
   - The private key is never sent.
4. **Receive the CA-issued leaf certificate and chain.**
5. **Import the leaf certificate onto the token** under the same `CKA_ID` as the
   private key.
6. **Install the CA chain in the OS/application trust store** as required.
7. **Update the application** to use the new key/cert IDs.
8. **Verify** a signature with the token certificate.
9. **Change the default SO/user PINs** before production use.
10. **Record the certificate serial/fingerprint** and keep the public
    certificate/CSR for audit. There is no private-key backup.

The CA does not need the token, and it does not need the private key. It needs
the public key (normally in a CSR) plus the required identity/KYC information.

---

## 6. Integrations

### 6.1 Web demo (`token-sign-web/`)

The app is a local Python HTTP server plus a browser UI.

```bash
cd /home/user/playground/pki/token-sign-web
uv sync
uv run python app.py
```

Or:

```bash
./run.sh
```

Open:

```text
http://127.0.0.1:8000/
```

Defaults used in the tested demo (ID `01` was the 2026-11-05 local test
identity; update for another identity):

```text
Token label: HYP2003
Key ID:      01
Cert ID:     same as key ID
Mechanism:   SHA256-RSA-PKCS
Max text:    200 characters
```

What it does:

- Accepts multiline text up to 200 characters.
- Encodes the exact text as UTF-8.
- Signs with the token private key using `SHA256-RSA-PKCS`.
- Reads the matching certificate from the token.
- Verifies the signature with the certificate’s RSA public key.
- Returns signature base64, statement SHA-256, certificate metadata/PEM,
  verification status, and timing.
- Provides copy/download buttons for the signature, certificate, and result
  JSON.

API:

```bash
curl -s http://127.0.0.1:8000/api/info | python3 -m json.tool

curl -s http://127.0.0.1:8000/api/sign \
  -H 'Content-Type: application/json' \
  -d '{"statement":"Test statement from curl.","pin":"<PIN>"}' \
  | python3 -m json.tool
```

End-to-end smoke test, with the server running:

```bash
cd /home/user/playground/pki/token-sign-web
uv run python smoke_test.py
```

Observed after the 2026-11-05 recovery:

```text
Signature verified OK
  Subject:     C=IN,O=Local Test,CN=Test User
  Fingerprint: 96:B1:EE:86:CC:26:16:A2:F2:23:8D:7A:12:F0:BB:37:7B:54:07:8B:2A:96:76:08:48:BA:0C:DD:77:4B:FC:FF
  Bytes:       256
  Elapsed:     181 ms
```

The earlier CLI-based implementation took about 5.5 seconds per signature because
each `pkcs11-tool` process reopened the module/token. The current Python
implementation keeps the PKCS#11 library/token handle and is much faster.

Security behavior:

- PIN is used only for the PKCS#11 login; it is not stored or logged.
- Wrong-PIN attempts are not retried automatically.
- Server binds to `127.0.0.1` by default.
- Certificate is cached at startup; restart after replacing it.
- The demo signs raw text without timestamp/canonicalization. A production
  format should define a canonical payload.

### 6.2 NSS, Firefox, and Chrome

#### NSS database

The NSS database used for testing is:

```text
/tmp/opencode/nssdb
```

It is configured with the `hyp2003` module and supports:

```bash
certutil -K -d sql:/tmp/opencode/nssdb -h HYP2003 -f <pin-file>
certutil -R -d sql:/tmp/opencode/nssdb -h HYP2003 ...
```

#### Firefox

Settings → Privacy & Security → Certificates → **Security Devices** → **Load**

- Module name: `Hypersecu HYP2003`
- Module filename: `/usr/lib/libcastle_v2.so.1.0.0`

The token certificates/keys then appear under **Your Certificates**.

#### Chrome / Chromium

Close Chrome, then run:

```bash
cd /home/user/playground/pki/hyp2003
./chrome-nss.sh
```

This creates `~/.pki/nssdb` if needed and registers the module with `modutil`.

### 6.3 SSH and Git

List the token’s public keys:

```bash
ssh-keygen -D /usr/lib/libcastle_v2.so.1.0.0
```

In the 2026-11-05 snapshot, the token returned one `ssh-rsa` line labelled
`Test User`, with modulus starting `c4acd151...`.

Use the token as an SSH key agent:

```bash
eval "$(ssh-agent -s)"
ssh-add -s /usr/lib/libcastle_v2.so.1.0.0     # prompts for PIN
ssh-add -L
```

To use a token public key with GitHub/GitLab/`authorized_keys`, add the desired
`ssh-rsa` line. The private key stays on the token and each signature requires
the PIN.

This is separate from the DSC/signing use case but uses the same PKCS#11 key
material.

### 6.4 eMudhra emBridge

The eMudhra enrollment client is present at:

```text
/home/user/playground/pki/emBridge-v3.3.0.6.deb
```

The `.deb` contains the .NET service, not the token driver. The Linux provider
expects the vendor module at:

```text
/usr/lib/libcastle_v2.so.1.0.0
```

It can also be pointed explicitly:

```bash
export EMBRIDGE_PKCS11_MODULE_PATH=/usr/lib/libcastle_v2.so.1.0.0
```

**End-to-end emBridge enrollment was not completed.** For a real DSC, use the
enrollment client with “generate key on token”, complete KYC, and install the
CA-issued certificate.

### 6.5 PIN changes (not exercised)

The 2026-11-05 token flags said both the SO PIN and user PIN should be changed.
The standard PKCS#11 commands are shown below, but **PIN change was not
exercised in this work**. Prefer the vendor HyperPKI Manager for production PIN
changes.

User PIN:

```bash
pkcs11-tool --module "$MOD" \
  --login --pin "$OLD_USER_PIN" \
  --change-pin --new-pin "$NEW_USER_PIN"
```

SO PIN:

```bash
pkcs11-tool --module "$MOD" \
  --login-type so --so-pin "$OLD_SO_PIN" \
  --change-pin --new-pin "$NEW_SO_PIN"
```

Caution:

- Do not experiment with wrong PINs; retries are limited (typically 3–5).
- A locked user PIN requires the PUK/vendor admin workflow.
- A locked SO PIN may require a factory reset/reinitialization.

---

## 7. Recovery and Token History

### 7.1 Accidental OpenSC erase and low-level recovery (2026-11-05)

**What happened:** an OpenSC operation (`pkcs15-init -E -T`, `epass2003` driver)
deleted the token’s master file (MF). Stock OpenSC does not understand the
Feitian container filesystem, so afterwards the vendor module could not read the
token:

```text
C_GetTokenInfo() failed: rv = CKR_GENERAL_ERROR
```

`C_InitToken` also failed with `CKR_GENERAL_ERROR (0x5)` because it calls
`Slot::CheckUpdate()` first, which fails with the internal vendor error
`0x80100026` before any PIN is checked. Repeated PIN attempts were therefore
neither necessary nor attempted.

**Recovery path:** the vendor library exports `E_GetAuxFunctionList`, whose
returned table contains `E_LowLevelPKIInitToken` at byte offset `+0x02`. That
function calls `Slot::LowLevelPKIInit()` → `CToken2003::LowLevelPKIInit()` →
`CToken2003::PkiInit()`, which recreates the MF, ADF, PIN files, and token-info
record without going through `Slot::CheckUpdate()`.

The recovery input structure (`_AUX_INIT_TOKEN_LOWLEVL_PKI`) has this layout:

```text
+0x02  char*   token label
+0x12  char*   SO PIN
+0x1a  char*   user PIN
+0x22  uint8   SO PIN max tries
+0x23  uint8   user PIN max tries
+0x3f  uint64  extra token-info qword
```

The recovery call used slot `1`, label `HYP2003`, and the existing test PINs
`12345678`/`12345678` with 10 tries. It returned `0x0`, after which
`C_GetTokenInfo` also returned `0x0`. No PIN was guessed.

The working probe is kept at
`/home/user/playground/pki/hyp2003/recover-lowlevel.py`. The important part is
that it calls the auxiliary table entry directly, not `C_InitToken`. The script
checks `C_GetTokenInfo` first and refuses to run on a healthy token unless
`--force` is given, because reinitializing a working token destroys its objects.

> Do **not** run `pkcs15-init`, `opensc-tool`, or any other OpenSC write/reset
> command against this token. OpenSC’s `epass2003` erase path is destructive and
> is not compatible with the vendor container filesystem. Use only the vendor
> module for normal operation.

After recovery, a fresh RSA-2048 keypair was generated on-token:

```bash
pkcs11-tool --module "$MOD" --login --pin "$TOKEN_PIN" \
  --keypairgen --key-type rsa:2048 --id 01 \
  --label "Test User" --usage-sign
```

The private key reports `sensitive, always sensitive, never extractable,
local`. A local self-signed test certificate was then installed under the same
`CKA_ID` for the web demo. It is not a DSC.

### 7.2 Historical state before the factory reset

Before the token was reset, it presented different content and a different
label. This is kept because it explains the old files and the expired DSC.

| Item | Old state |
| --- | --- |
| Token label | `Novel Digital India 95000 96111` |
| Serial | `2A2602248016801C` (same hardware) |
| Contents | eMudhra Class 3 Individual DSC |
| Subject | `CN=PRAVEEN JAHAGIRDAR, O=PERSONAL, C=IN` |
| Chain | leaf → e-Mudhra Sub CA for Class 3 Individual 2014 → e-Mudhra CA 2014 → CCA India 2014 |
| Validity | 2021-12-07 → 2023-12-07 (**expired**) |
| Old leaf key ID | `{f8549bad-c7de-4095-8224-4143127f5991}\0` encoded as a 40-byte ASCII/NUL `CKA_ID` |
| Old OpenSC status | Did not work; card is not PKCS#15 |
| Old vendor module | `libcastle_v2.so.1.0.0` worked |

The old eMudhra DSC was already expired when tested, so portals and TLS client
auth would reject it even though the cryptographic signing operation worked. The
later factory reset erased that old content and created an intermediate
`HYP2003` test state. An accidental OpenSC erase then removed the vendor master
file; the token was recovered on 2026-11-05 with the vendor low-level
initialization path described in §7.1. The old eMudhra private key is not
recoverable from the token; reissue/renewal is required if that DSC is needed
again.

> `hyp2003/test-sign.sh` defaulted to the 2026-11-05 test key/certificate ID
> `01`. Run it with the current PIN:
>
> ```bash
> TOKEN_PIN=... ./hyp2003/test-sign.sh
> ```

### 7.3 2026-11-05 recovery snapshot details (`Test User` / `Local Test`)

This identity is the source of the `ID=01` examples in §5. It is a local test
identity, not a legally valid DSC.

| CKA_ID | Label | Objects | Certificate? | Status |
| --- | --- | --- | --- | --- |
| `01` | `Test User` (key); `Local Test (not a DSC)` (cert) | RSA-2048 public + private + X.509 cert | Yes | **Local demo key/cert** |

Private-key attributes:

```text
Usage:  decrypt, sign, signRecover, unwrap
Access: sensitive, always sensitive, never extractable, local
```

Direct `C_GetAttributeValue(CKA_VALUE)` on the private key is refused with
`CKR_ATTRIBUTE_SENSITIVE`. The boolean attributes confirm
`CKA_SENSITIVE=True`, `CKA_EXTRACTABLE=False`, `CKA_ALWAYS_SENSITIVE=True`, and
`CKA_NEVER_EXTRACTABLE=True`.

Public-key attributes:

```text
Usage:  encrypt, verify, verifyRecover, wrap
Access: local
```

The active key modulus started with:

```text
c4acd15108a61dea905050bac06be041a846efaed7dbfde25f16a00637739314...
```

Certificate details:

```text
Subject:      CN=Test User, O=Local Test, C=IN
Issuer:       CN=Test User, O=Local Test, C=IN
Serial:       1CE04973E6C6CEB82B71A34781F03E5225CFD65C
Not before:   2026-11-05T06:02:36+00:00
Not after:    2027-11-05T06:03:36+00:00
Key:          RSA 2048-bit
Signature:    sha256WithRSAEncryption
SHA-256:      96:B1:EE:86:CC:26:16:A2:F2:23:8D:7A:12:F0:BB:37:7B:54:07:8B:2A:96:76:08:48:BA:0C:DD:77:4B:FC:FF
Basic constraints: CA:FALSE (critical)
Key usage:         digitalSignature, nonRepudiation, keyEncipherment (critical)
Extended key usage: clientAuth, emailProtection
Self-signed:       yes
Certificate signature: valid, made by the on-token private key
```

> The key and certificate use different labels but the **same CKA_ID** (`01`).
> Use the **CKA_ID** to match a certificate with its private key. The old
> `f2:5e...`, `42:4d...`, and earlier `01` objects were destroyed by the erase
> and no longer exist.

---

## 8. Security and Operational Notes

### Private keys and certificates

- **Private keys are non-exportable.** `CKA_SENSITIVE`,
  `CKA_ALWAYS_SENSITIVE`, `CKA_EXTRACTABLE=false`, and
  `CKA_NEVER_EXTRACTABLE` are set; `CKA_VALUE` reads return
  `CKR_ATTRIBUTE_SENSITIVE`.
- **No private-key backup.** If the token is lost or destroyed, the key is gone.
- **Deletion is irreversible and per-object.** Authenticated deletion is
  supported, but deleting a private key does not delete its public key or
  certificate; deleting any object frees its storage in the shared pool.
- **Local test certificate from the 2026-11-05 snapshot is self-signed.** It is
  not trusted and has no DSC policy extensions. Always verify the certificate
  currently on the token before relying on it.
- **Do not import random P12s.** The token rejects external private keys by
  design; certificate-only imports are possible but only useful with a matching
  token key.

### Storing data in `CKO_DATA`

- **Always set `CKA_TOKEN=true` explicitly for persistent `CKO_DATA`.** Omitted
  `CKA_TOKEN` creates a session object on this module, which disappears when the
  session closes.
- **`CKA_PRIVATE=false` `CKO_DATA` is publicly writable on this module.** Any
  unauthenticated RW session can read, create, modify, and delete such objects.
  Use `CKA_PRIVATE=true` for sensitive or integrity-sensitive metadata. See
  §4.3.
- **`CKA_PRIVATE=true` is access control, not encryption.** Any logged-in
  application can read `CKA_VALUE`; encrypt or authenticate payloads in the
  application if that matters.
- **Do not assume integrity for public metadata.** If data must be found before
  login, treat it as untrusted/tamperable, or store a signed/authenticated copy.
- **For private-only key storage, export the public key during generation.**
  With public `CKA_TOKEN=false`, the public key is session-only and disappears
  when that session closes. See §4.5.
- **Plan for shared storage.** All objects share the public pool
  (`totalPrivateMemory=0`); allow for 1 KiB allocation granularity and extra
  certificate usage.

### PINs, host, and operations

- **PIN lockout is real.** Do not loop wrong PINs. The app and scripts do not
  auto-retry.
- **Default test PINs may still be in use.** Change both SO and user PINs before
  production.
- **Local server only.** The web demo binds to `127.0.0.1`; do not expose it
  publicly.
- **Vendor module uses libusb.** Do not run `pcscd`/OpenSC against the token
  simultaneously.
- **USB permissions** are an OS-level requirement; the module being present is
  not enough if the user cannot access the USB device node.
- **The old eMudhra DSC is expired and was erased.** Reissue if needed; it
  cannot be restored from the token.
- **Never use OpenSC write/erase commands on this token.** `pkcs15-init -E -T`
  with the `epass2003` driver deleted the vendor master file and required the
  low-level vendor recovery in §7.1.

---

## 9. Troubleshooting

| Symptom | Likely cause | Action |
| --- | --- | --- |
| `no token` / `CKR_TOKEN_NOT_PRESENT` | Token not inserted, USB permission, `pcscd` conflict | Reinsert, check `lsusb`, stop `pcscd`, check udev access |
| `C_GetTokenInfo() failed: CKR_GENERAL_ERROR` after an OpenSC erase | Vendor MF/file system was deleted | Do not guess PINs; recover with the vendor `E_LowLevelPKIInitToken` path in §7.1 |
| `C_InitToken` returns `CKR_GENERAL_ERROR` with internal `0x80100026` | `Slot::CheckUpdate()` fails before PIN verification | Same recovery path; the PIN is not the problem |
| Token label not found | Wrong label | `pkcs11-tool -L`; use `--token-label` |
| `CKR_PIN_INCORRECT` | Wrong PIN | Stop. Verify PIN; do not guess repeatedly |
| `CKR_PIN_LOCKED` | Too many wrong PINs | Use PUK/vendor admin workflow |
| `CKR_TEMPLATE_INCONSISTENT (0xd1)` | Tried to import external private key | Not supported; generate key on token |
| OEM `5030 = Certificate is not supported` | P12 contains external private key | Not supported; re-enroll on token |
| Certificate not found | Cert ID mismatch or no cert imported | List certs; import matching cert |
| `NoSuchKey` / key handle invalid | Wrong key ID | `list_objects.py` or `pkcs11-tool -O` |
| Signature verification fails | Cert does not match private key | Match `CKA_ID`s; check public modulus |
| Web app shows old cert | Certificate cache | Restart the app |
| `opensc-pkcs11.so` sees no useful objects | Card is not PKCS#15 | Use `libcastle_v2.so.1.0.0` |
| eMudhra client cannot find token | Provider path/module mismatch | Set `EMBRIDGE_PKCS11_MODULE_PATH` |
| `certutil -R` cannot use key | Wrong `-k` value | Use ID from `certutil -K` or `-k rsa` for new key |
| NSS database gone after reboot | It was under `/tmp` | Recreate `/tmp/opencode/nssdb` |
| Web app port in use | Another process on 8000 | `uv run python app.py --port 9000` |
| `CKO_DATA` disappears after session close | `CKA_TOKEN` omitted/false | Create with `CKA_TOKEN=true`; verify from a fresh session |
| Public `CKO_DATA` visible or writable without PIN | `CKA_PRIVATE=false` by design on this module | Use `CKA_PRIVATE=true` for sensitive/integrity-sensitive data |
| Creating private data returns `CKR_USER_NOT_LOGGED_IN` | User not logged in | Open session with user PIN |
| `CKA_VALUE` read on private key returns `CKR_ATTRIBUTE_SENSITIVE` | Key is non-exportable by design | Expected; use the key via PKCS#11 operations |
| Public key from private-only keypair missing in a new session | Public template had `CKA_TOKEN=false` | Export/use public key during generation session; only private key persists |

---

## 10. Files and Artifacts

### Token and driver

```text
/usr/lib/libcastle_v2.so.1.0.0
/home/user/playground/pki/hyp2003/libcastle_v2.so.1.0.0
/home/user/playground/pki/token-sign-web/vendor/libcastle_v2.so.1.0.0
/home/user/playground/pkitowebauthn/pkidevelopment/qrsign-cli/vendor/libcastle_v2.so.1.0.0  # 2026-12-24 storage tests
/home/user/playground/pki/hyp2003/vendor-readme.txt
/home/user/playground/pki/hyp2003/install.sh
/home/user/playground/pki/hyp2003/test-sign.sh
/home/user/playground/pki/hyp2003/chrome-nss.sh
/home/user/playground/pki/hyp2003/README.md
```

### Web demo

```text
/home/user/playground/pki/token-sign-web/
├── app.py
├── list_objects.py
├── smoke_test.py
├── pyproject.toml
├── uv.lock
├── run.sh
├── README.md
├── static/
└── vendor/
```

### Software keys/certs that cannot be imported as private keys

```text
/home/user/playground/pki/mykey.pem
/home/user/playground/pki/myrequest.csr
/home/user/playground/pki/mycert.crt
/home/user/playground/pki/mycert-new.crt
/home/user/playground/pki/mycertificate.p12
/home/user/playground/pki/mycertificate-legacy.p12
/home/user/playground/pki/mycertificate-new.p12
/home/user/playground/pki/extensions.cnf
```

### Recovery and test artifacts

```text
/home/user/playground/pki/erase.log                       # OpenSC erase log
/home/user/playground/pki/hyp2003/recover-lowlevel.py     # working vendor recovery probe
/home/user/playground/pki/hyp2003/make-local-cert.py      # local test cert generator
/home/user/playground/pki/local-test-cert.der             # installed local test cert
/home/user/playground/pki/local-test-cert.pem             # PEM copy of the same cert
/tmp/opencode/nssdb                                        # NSS test database
/tmp/opencode/token-sign-web.log                           # earlier server log
/tmp/opencode/cko_data_probe.py                            # temporary CKO_DATA/key storage probe (2026-12-24)
```

`/tmp/opencode` is temporary; do not rely on it across reboots.

### CA enrollment client

```text
/home/user/playground/pki/emBridge-v3.3.0.6.deb
```

---

## 11. Recommended Next Steps

1. **Change the default user PIN and SO PIN.**
2. **Confirm the current token inventory.** The 2026-11-05 snapshot had local
   test key `01` (`Test User`); the 2026-12-24 storage snapshot has 5
   certificates, 2 RSA-2048 keypairs, and 1 AES secret key. Decide which
   identities are needed before deleting anything.
3. **For a real DSC:**
   - Generate a fresh keypair on the token.
   - Create a CSR for that key.
   - Complete CA KYC/enrollment with eMudhra emBridge or the CA’s process.
   - Import the CA-issued leaf certificate under the same `CKA_ID`.
   - Update `token-sign-web` `--key-id` and `--cert-id`.
   - Verify with `smoke_test.py`.
4. **Keep a copy of the public certificate and CSR.** Do not expect private-key
   export or backup.
5. **Do not use the self-signed `Local Test (not a DSC)` certificate for legal
   signing or production authentication.**
6. **Never use OpenSC `pkcs15-init`/`opensc-tool` write or erase commands** on
   this token; use only the vendor module.
7. **For CBOR/metadata storage:** use `CKO_DATA` with `CKA_TOKEN=true` and
   default `CKA_PRIVATE=true`; account for 1 KiB allocation granularity. Do not
   put integrity-sensitive data in a public (`CKA_PRIVATE=false`) object.
8. **`CKO_DATA` list/read/write/delete support is now in `qrsign-cli`**
   (`data put/get/delete` and `objects --class data`), with safe defaults
   (`CKA_TOKEN=true`, `CKA_PRIVATE=true`), client-side `(label, application)`
   uniqueness, memory prechecks, and delete dry-run/`--yes` safeguards. The
   app can use the same patterns; see §12 for the live findings.
9. **For credential keys whose public key is stored externally/in a
   certificate:** generate with public `CKA_TOKEN=false` and private
   `CKA_TOKEN=true`, and export the public key during the generation session.

---

## 12. qrsign-cli Hardware Findings (2026-12-25/26)

Live findings from the `qrsign-cli` feature-completion work (Phases 0–5)
against the HYP2003 token. All results were verified with the hardware test
harness (`QRSIGN_HW_TESTS=1 cargo test --offline --test hardware`), which
captures inventory + free memory before each test, cleans up on failure, and
verifies the token back to baseline afterwards.

### ECDSA mechanisms

- The module advertises `CKM_ECDSA_SHA256`, `CKM_ECDSA_SHA384`, and
  `CKM_ECDSA_SHA512` via `C_GetMechanismList`, but `C_SignInit` with any of
  them returns `CKR_GENERAL_ERROR` (0x5). Working ECDSA therefore hashes the
  message locally (SHA-256/384/512) and calls the raw `CKM_ECDSA` with the
  digest. The CLI exposes this as `sha256-ecdsa`, `sha384-ecdsa`, and
  `sha512-ecdsa`; raw pre-hash signing is deliberately not exposed.
- `C_Verify` with the raw `CKM_ECDSA` mechanism works with a locally computed
  digest and is the verification path for all ECDSA mechanisms.
- **Native signature format is P1363** (raw `r||s`, 64 bytes for P-256).
  `C_Verify` rejects DER-encoded signatures with `CKR_SIGNATURE_LEN_RANGE`
  (0x91) or `CKR_SIGNATURE_INVALID` (0xC0). The CLI converts between P1363 and
  DER itself (`--signature-format` / `--format`).

### Curve support

- **Only P-256 works.** `CKM_EC_KEY_PAIR_GEN` for P-384/P-521 returns
  `CKR_ARGUMENTS_BAD`; importing P-384/P-521 public keys succeeds but
  `C_VerifyInit` then fails with `CKR_GENERAL_ERROR`.
- The CLI pre-checks digest length against curve component width
  (`hash_curve_mismatch`) so that, e.g., `sha384-ecdsa` over a P-256 key fails
  with a clear diagnostic instead of the token's misleading
  `CKR_DATA_LEN_RANGE` (whose generic message mentions RSA).

### EC public-key import quirk

- `C_CreateObject` for `CKO_PUBLIC_KEY` (EC) expects `CKA_EC_POINT` as the raw
  `X||Y` point **without** the leading `0x04` uncompressed-point prefix; the
  module prepends `0x04` itself and stores 65 bytes. Passing the standard
  prefixed point fails. The token's own EC keys, by contrast, read back
  `CKA_EC_POINT` as the full 65-byte `04||X||Y` value, and `CKA_EC_PARAMS` as
  the 10-byte OID TLV (`06082a8648ce3d030107` for P-256).

### RSA verification-failure code

- A **failed** RSA PKCS#1 v1.5 verification (tampered message or random
  full-length signature) returns `CKR_GENERAL_ERROR`, not the standard
  `CKR_SIGNATURE_INVALID`. ECDSA verification failures correctly return
  `CKR_SIGNATURE_INVALID`. Scripts must therefore treat both codes as
  "signature rejected" for RSA-PKCS.
- `CKM_SHA1_RSA_PKCS` signing fails at `C_SignInit` with `CKR_GENERAL_ERROR`
  (also not advertised by `C_GetMechanismList`), confirming the earlier note
  that SHA-1 RSA signing is unavailable on this firmware.

### RSA-PSS and RSA-OAEP: advertised but unimplemented (2026-12-26)

The module advertises `CKM_SHA256_RSA_PKCS_PSS`, `CKM_SHA384_RSA_PKCS_PSS`,
`CKM_SHA512_RSA_PKCS_PSS`, and `CKM_RSA_PKCS_OAEP` via `C_GetMechanismList`,
but live probing (spike `tests/pss_oaep_spike.rs`) shows it implements
neither:

- **PSS signing** — all five probed configurations (SHA-256 salt 32/0,
  SHA-384 salt 48, SHA-512 salt 64, raw `CKM_RSA_PKCS_PSS` with SHA-256
  salt 32) fail at `C_SignInit` with `CKR_GENERAL_ERROR` (0x5).
- **PSS verification** — token-side `C_Verify` rejects valid PSS signatures
  produced by OpenSSL (salt 32 and salt 0), with the public key imported via
  `key import-public`, failing at `C_VerifyInit` with `CKR_GENERAL_ERROR`.
- **OAEP encryption** — SHA-256/MGF1-SHA256, SHA-1/MGF1-SHA1, and
  SHA-256 with a data-specified label all fail at `C_EncryptInit` with
  `CKR_MECHANISM_INVALID` (0x65).
- **OAEP decryption** — decrypting an OpenSSL-generated ciphertext fails at
  `C_DecryptInit` with `CKR_MECHANISM_INVALID`.

Consequence: neither PSS nor OAEP is exposed by the CLI; the
`MECHANISM_CATALOG` entries are marked `fail` with these dated notes, and
`sign`/`encrypt` cleanly reject the corresponding mechanism names. The spike
test is retained as a re-investigation probe to re-run after any firmware
change.

OpenSSL 4.x caveat found while probing: `openssl pkeyutl -sign` (and
`-verify`) does **not** hash its input — the RSA provider requires the input
length to equal the digest size — so PSS signatures must be produced by
pre-hashing (`openssl dgst -sha256 -binary -out digest.bin msg.bin`) and then
signing the raw digest with `-pkeyopt digest:sha256`. The `openssl dgst`
flow used for ECDSA/PKCS#1 v1.5 interop still hashes internally and is
unaffected.

### HMAC, digest, and random (2026-12-26)

Phase 4 probes (spike `tests/hmac_digest_spike.rs`, then the hardware suite)
show the enumeration mismatch runs in **both** directions: the firmware
advertises mechanisms it does not implement (PSS/OAEP above) *and* implements
mechanisms it does not advertise.

- **HMAC signing works for all four hash variants**, including the three the
  module does *not* advertise. `C_GetMechanismList` lists only `CKM_SHA_1_HMAC`
  (23 advertised mechanisms total), but `CKM_SHA256_HMAC`, `CKM_SHA384_HMAC`,
  and `CKM_SHA512_HMAC` all sign correctly on both `keygen`-generated and
  imported (`CKA_VALUE`) `CKK_GENERIC_SECRET` keys. SHA-1/256/384 MACs match
  `openssl dgst -<hash> -mac HMAC -macopt hexkey:<key> -binary` byte for byte;
  the token's `C_Verify` also accepts an OpenSSL-produced MAC.
- **`CKM_SHA512_HMAC` verification is broken.** The token signs SHA-512-HMAC
  correctly (64-byte MAC, matches OpenSSL) but its own `C_Verify` then rejects
  that MAC with `CKR_SIGNATURE_LEN_RANGE` (0x91). The CLI therefore does not
  expose `sha512-hmac`; `parse_signing_mechanism` rejects the name with a
  hint to use `sha256-hmac`. Exposed variants: `sha256-hmac` (primary),
  `sha384-hmac`, and `sha1-hmac` (clearly-labeled fallback).
- **`CKM_GENERIC_SECRET_KEY_GEN` works.** `keygen hmac` generates persistent
  16–64-byte secret keys (`CKA_SENSITIVE(true)`, `CKA_SIGN/VERIFY(true)`);
  sign/verify round trips verified live for 32- and 64-byte keys. HMAC
  verify requires a logged-in session, so the CLI requires `--pin` for
  `--key-id` HMAC verification and rejects `--pubkey` with `invalid_verify_key`.
- **Token-side digest: only `CKM_SHA256` works.** `CKM_SHA384`/`CKM_SHA512`
  are advertised but fail at `C_DigestInit` with `CKR_GENERAL_ERROR`
  (0x5); the CLI rejects them locally with a firmware-bug hint. Additionally,
  `C_DigestInit` **requires a user login** even though no key is involved — an
  anonymous session gets `CKR_USER_NOT_LOGGED_IN` (0x101) — so the `digest`
  command requires the PIN. SHA-256 output matches `openssl dgst -sha256`
  for text and raw binary input.
- **`C_GenerateRandom` works** (no login required), verified for 16/32/48/
  1024-byte requests; the CLI caps requests at 1024 bytes.
- **AES large payloads need no CLI-side chunking.** A ~1 MiB plaintext
  round-trips byte-identical through a single `C_EncryptUpdate`/
  `C_DecryptUpdate` pair (ciphertext = 16-byte IV prefix + PKCS#7-padded
  body), so the multipart encrypt/decrypt path is fine as-is.

### OpenSSL interop (verified)

- Token-sign → OpenSSL-verify: export the P-256 public key as SPKI DER,
  convert the token's P1363 signature to DER, and
  `openssl dgst -sha256 -verify pub.der -keyform DER -signature sig.der`
  reports "Verified OK".
- OpenSSL-sign → token-verify: `openssl dgst -sha256 -sign key.pem` produces a
  DER signature that `qrsign-cli verify --pubkey ... --signature-format der`
  accepts after conversion.
- HMAC interop (both directions): for a key with a known `CKA_VALUE`, the
  token's SHA-1/SHA-256 MACs equal `openssl dgst -sha1/-sha256 -mac HMAC
  -macopt hexkey:<key-hex> -binary` output, and `qrsign-cli verify` accepts an
  OpenSSL-produced MAC (hardware test
  `hmac_openssl_interop_known_value_key`).

### Data objects and vendor auxiliary calls (2026-12-26)

Phase 5 probes (spike `tests/vendor_data_spike.rs` plus disassembly of the
vendor module, then the hardware suite) established the following.

#### `CKO_DATA` behavior and CLI semantics (`data put/get/delete`)

- Binary values round-trip byte-exact, including embedded NUL, `0xFF`, and
  payloads larger than 1 KiB. In-place update works, `--replace` updates
  `CKA_VALUE`, `CKA_LABEL`, `CKA_APPLICATION`, and `CKA_PRIVATE` on the same
  object without changing `CKA_ID` (verified toggling a 1200-byte private
  object to an 18-byte public object), and deletion is clean.
- **The module does not enforce uniqueness.** It accepts duplicate
  `(label, application)` objects and duplicate `CKA_ID` values. The CLI
  therefore enforces uniqueness client-side: `data put` refuses an existing
  `(label, application)` unless `--replace` is given (`data_object_exists`),
  refuses an ambiguous replace (`data_object_ambiguous`), refuses an explicit
  `--id` collision (`data_object_exists`), and refuses an explicit `--id` that
  differs from the replace target (`data_object_id_conflict`). `data get` and
  `data delete` refuse ambiguous selections (`data_object_ambiguous`) and
  suggest narrowing with `--application` or `--id`.
- **`CKA_PRIVATE=false` data is readable without login.** `data get` treats the
  PIN as optional so public data objects can be read anonymously; private
  objects are only visible after login, and a missing object without a PIN
  returns `data_object_not_found` with a hint mentioning login.
- **`CKA_VALUE_LEN` is not readable for `CKO_DATA` on this module.** Reading
  it is rejected, so `objects --class data` reports `value_len: null` (with
  `application` now included). The actual length is reported by `data get`.
  The baseline `CKO_DATA` object `bouncer-storage-a` has application
  `bouncer-manual-test` and no `CKA_ID`.
- **Memory accounting is coarse.** Live measurement of four 1 KiB data objects
  consumed 6144 bytes (1536 bytes each). The CLI estimates
  `ceil(max(len, 1) / 1024) * 1024 + 512` bytes, emits a `memory_warning` for
  values over 1 KiB, and performs a hard precheck against the token's
  `free_public_memory` (`insufficient_token_memory`); `--replace` credits the
  old object's estimate.
- `CKA_APPLICATION` is optional on create (the CLI accepts 1–64 bytes and
  trims whitespace) and is used as an additional selector for `get`/`delete`.

#### `EP_GetDevInfo` (index 9) is a stub on this firmware

- Calling `EP_GetDevInfo` with the caller-supplied `CK_VERSION 1.0` header
  returns `CKR_OK`, but the `AUX_DEV_INFO` buffer (84 bytes packed) is left
  completely untouched. Disassembly of the vendor module (around `0x3a886`)
  shows the function only locks the slot and returns success without writing
  any field.
- The CLI therefore ships `token devinfo` as an **honest limitation**: it
  detects the untouched buffer and fails with `vendor_devinfo_unavailable`
  plus details, never reporting fabricated zero fields. The `AUX_DEV_INFO`
  parser (version, product type, frequency, hardware version, ATR, date,
  serial, total user space) remains implemented for firmware that populates
  it.

#### `EP_GetTokenTimeout` (6) / `EP_SetTokenTimeout` (5)

- `EP_GetTokenTimeout(slot, *ms)` returns a `CK_ULONG` in milliseconds (the
  test token reported `0`) and works without login.
- `EP_SetTokenTimeout(slot, ms)` takes the timeout in milliseconds and, on this
  firmware, **writes without login**. The CLI deliberately requires an
  authenticated user session (PIN) plus explicit `--yes`; without `--yes` it
  fails with `confirmation_required`, and an empty PIN fails with
  `pin_required`. `token timeout set` accepts `--seconds` or `--milliseconds`
  (mutually exclusive; `0` is valid) and reports previous/requested/actual
  values and whether the value changed. Live-tested `0 -> 60000 -> 0` and back
  through both unit paths.

#### `EP_GetTokenState` (7)

- `bTimeout` must be `true` (`1`); `false` is rejected with `0x7`
  (`vendor_arguments_bad`).
- The call uses a two-step query: a length-0 request returns the required
  buffer length `8` and `CKR_BUFFER_TOO_SMALL` (`0x150`); a buffer of at least
  8 bytes then returns `CKR_OK` and an 8-byte little-endian value (live:
  `02 00 00 00 00 00 00 00` = `2`, from `Slot::IsTokenTimeout()` per
  disassembly).
- The buffer layout is not documented in the vendor headers. The CLI queries
  the size (bounded to 4096 bytes), allocates exactly that length, and reports
  `raw_hex`, `raw_len`, `ascii_preview`, `utf8_text` (only for printable
  UTF-8), `little_endian_u64` (only for 8-byte buffers), and a `note` labeling
  all interpretations as best-effort.

#### Vendor auxiliary table

- `E_GetAuxFunctionList` reports table version 1.0; indices 0–9 and 14–19 are
  present. Exposed by the CLI: `1 EP_SetTokenLabel`, `2 EP_GetPinInfo`,
  `5 EP_SetTokenTimeout`, `6 EP_GetTokenTimeout`, `7 EP_GetTokenState`, and
  `9 EP_GetDevInfo`.
- Deliberately unexposed (destructive/foot-gun): `0` init-private, `8` blank
  token, `10–13` InterPass, `14–16` raw APDU passthrough, `3`
  wait-for-slot-event, and `4` parse-combo-cert.

### Baseline

After all tests the token is back to its captured baseline:
`freePublicMemory=30720` of 63488, 11 objects (5 certificates, 2 RSA-2048
keypairs, 1 AES secret key, and 1 `CKO_DATA` object `bouncer-storage-a`
left over from the 2026-12-24 storage tests); no probe or test objects
remain. (`qrsign-cli objects` shows 9 without `--pin` and 11 with the PIN:
the difference is the two RSA private keys, which are only listed after
login; `--class` additionally filters the listing.)

---

## 13. Glossary

| Term | Meaning |
| --- | --- |
| **DSC** | Digital Signature Certificate, normally issued by a licensed CA |
| **PKCS#11** | Standard API for cryptographic tokens/smart cards |
| **CKA_ID** | Object ID used to match a private key with its certificate |
| **CKA_*** | PKCS#11 attribute names (e.g. `CKA_TOKEN`, `CKA_PRIVATE`, `CKA_VALUE`) |
| **CKO_*** | PKCS#11 object classes; e.g. `CKO_DATA`, `CKO_PRIVATE_KEY` |
| **CKO_DATA** | PKCS#11 data object class for opaque application data in `CKA_VALUE` |
| **CKA_TOKEN** | Persistence attribute; `false`/omitted creates a session-only object |
| **CKA_PRIVATE** | Access-control attribute; not encryption and not a separate storage pool |
| **CBOR** | Concise Binary Object Representation; suitable for `CKO_DATA` payloads |
| **CKR_** | PKCS#11 return code prefix, e.g. `CKR_PIN_INCORRECT` |
| **NSS** | Mozilla Network Security Services; used by Firefox/Chrome and `certutil` |
| **CSR** | Certificate Signing Request containing the public key and subject |
| **emBridge** | eMudhra’s DSC enrollment/management client |
| **Non-extractable** | The private key cannot be read out of the token |
| **Self-signed** | Certificate signed by its own key; not a CA-issued trust anchor |
| **Local Test (not a DSC)** | Local self-signed certificate from the 2026-11-05 snapshot |
