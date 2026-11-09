# HYP2003 / PKI Dongle Summary

**Last updated:** 2026-11-05  
**Scope:** everything tested with the Feitian ePass2003 Auto / Hypersecu HYP2003
token in this workspace, including the working PKCS#11 setup, the current token
state, the recovery from the accidental OpenSC erase, signing tests, key
generation, CSR/certificate methods, NSS/SSH integration, the web demo, and the
limits discovered around private-key import.

> This document describes a **local test token**. The certificate currently on
> the token is self-signed and is **not a legally valid DSC**. A real DSC needs a
> CA-issued certificate for a key generated on the token.

---

## 0. Short version

- The token works only with the vendor module
  `libcastle_v2.so.1.0.0`, not with stock OpenSC/`pkcs15-tool`.
- The token serial is `2A2602248016801C`; it currently presents the label
  `HYP2003`.
- The token was accidentally erased with OpenSC `pkcs15-init -E -T` and was
  recovered on 2026-11-05 with the vendor-only
  `E_LowLevelPKIInitToken` auxiliary call. See §2.5.
- The token now has one RSA-2048 keypair and one local test certificate, both
  under CKA_ID `01`. The keypair label is `Test User`.
- Private keys are marked `sensitive, always sensitive, never extractable,
  local`. They cannot be exported.
- Signing with `SHA256-RSA-PKCS` works and verifies with both OpenSSL and
  Python `cryptography`.
- Generating a new RSA keypair on the token works with both `pkcs11-tool` and
  `python-pkcs11`.
- Creating a CSR for an existing on-token key works through NSS `certutil`.
- Importing an externally generated private key or P12 **does not work** and is
  expected to fail. Only certificate-only import works.
- The web demo in `token-sign-web/` starts with `uv` and signs a 200-character
  statement in roughly 0.2 seconds.

---

## 1. Hardware, driver, and host setup

| Item | Value |
| --- | --- |
| USB identity | `096e:080a` — Feitian `ePass2003Auto` |
| ATR | Reports `epass2003` |
| Product | Hypersecu HYP2003 (HyperPKI / EnterSafe ESPK firmware) |
| Token label | `HYP2003` (current) |
| Manufacturer | `Hypersecu` |
| Model | `HYP2003` |
| Serial | `2A2602248016801C` |
| Hardware version | `1.0` |
| Firmware version | `1.0` |
| PIN length | 8–255 characters |
| Token flags | `login required`, `rng`, `SO PIN to be changed`, `token initialized`, `PIN initialized`, `user PIN to be changed` |
| PKCS#11 module | Hypersecu `libcastle_v2.so.1.0.0` |
| Cryptoki version | `2.20` |
| Module manufacturer | `Feitian Technologies Co., Ltd.` |
| Module library | `Feitian PKCS#11 Library. (ver 1.20)` |

### Working module locations

```text
/usr/lib/libcastle_v2.so.1.0.0
/home/user/playground/pki/hyp2003/libcastle_v2.so.1.0.0
/home/user/playground/pki/token-sign-web/vendor/libcastle_v2.so.1.0.0
```

The web app prefers `token-sign-web/vendor/libcastle_v2.so.1.0.0`.

### Important driver limitation

Stock OpenSC is **not** compatible with this card:

- `opensc-pkcs11.so`
- `pkcs15-tool`
- generic PKCS#15 tooling

do not work because the token uses a Feitian `ENTERSAFE-ESPK` / `mscp`
container filesystem, not PKCS#15.

The vendor module talks to the token over USB directly (`libusb`). Do not run
`pcscd`/OpenSC against the same token at the same time; if the vendor module
reports “no token”, stop `pcscd` and retry.

### USB permissions

On a desktop session, udev `uaccess` normally grants the logged-in user access
to `/dev/bus/usb/...`. For headless/SSH use, either add a udev rule or run the
client as a user with access:

```udev
SUBSYSTEM=="usb", ATTR{idVendor}=="096e", ATTR{idProduct}=="080a", TAG+="uaccess", MODE="0660", GROUP="pcscd"
```

---

## 2. Current token state

This is the state after the accidental OpenSC erase and the vendor-level
recovery on 2026-11-05.

### 2.1 Token information

```bash
export MOD=/usr/lib/libcastle_v2.so.1.0.0
pkcs11-tool --module "$MOD" -I
pkcs11-tool --module "$MOD" -L
```

Observed:

```text
Cryptoki version 2.20
Manufacturer     Feitian Technologies Co., Ltd.
Library          Feitian PKCS#11 Library. (ver 1.20)

Slot 0 (0x1): ES SLOT 1
  token label        : HYP2003
  token manufacturer : Hypersecu
  token model        : HYP2003
  token flags        : login required, rng, SO PIN to be changed,
                       token initialized, PIN initialized,
                       user PIN to be changed
  hardware version   : 1.0
  firmware version   : 1.0
  serial num         : 2A2602248016801C
  pin min/max        : 8/255
```

### 2.2 Current key and certificate inventory

| CKA_ID | Label | Objects | Certificate? | Status |
| --- | --- | --- | --- | --- |
| `01` | `Test User` (key); `Local Test (not a DSC)` (cert) | RSA-2048 public + private + X.509 cert | Yes | **Active local demo key/cert** |

Private-key attributes:

```text
Usage:  decrypt, sign, signRecover, unwrap
Access: sensitive, always sensitive, never extractable, local
```

Direct `C_GetAttributeValue(CKA_VALUE)` on the private key is refused with
`CKR_ATTRIBUTE_SENSITIVE`. The boolean attributes confirm
`CKA_SENSITIVE=True`, `CKA_EXTRACTABLE=False`, `CKA_ALWAYS_SENSITIVE=True`,
and `CKA_NEVER_EXTRACTABLE=True`.

Public-key attributes:

```text
Usage:  encrypt, verify, verifyRecover, wrap
Access: local
```

The active key modulus starts with:

```text
c4acd15108a61dea905050bac06be041a846efaed7dbfde25f16a00637739314...
```

> The key and certificate use different labels but the **same CKA_ID** (`01`).
> Use the **CKA_ID** to match a certificate with its private key. The old
> `f2:5e...`, `42:4d...`, and earlier `01` objects were destroyed by the erase
> and no longer exist.

### 2.3 Active certificate details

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

This is a local test certificate. It is self-signed, has no DSC policy
extensions, and is not trusted by portals or operating-system trust stores. It
exists only so the local web demo has a certificate next to the non-exportable
key.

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

### 2.5 Recovery after the accidental OpenSC erase

**What happened:** an OpenSC operation (`pkcs15-init -E -T`, `epass2003` driver)
deleted the token's master file (MF). The stock OpenSC tools do not understand
the Feitian container file system, so afterwards the vendor module could not
read the token:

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
> command against this token. OpenSC's `epass2003` erase path is destructive and
> is not compatible with the vendor container file system. Use only the vendor
> module for normal operation.

After recovery, a fresh RSA-2048 keypair was generated on-token:

```bash
pkcs11-tool --module "$MOD" --login --pin "$TOKEN_PIN" \
  --keypairgen --key-type rsa:2048 --id 01 \
  --label "Test User" --usage-sign
```

The private key reports `sensitive, always sensitive, never extractable,
local`. A local self-signed test certificate was then installed under the same
CKA_ID for the web demo. It is not a DSC.

---

## 3. Historical state before the factory reset

Before the token was reset, it presented different content and a different
label. This is kept here because it explains the old files and the expired DSC.

| Item | Old state |
| --- | --- |
| Token label | `Novel Digital India 95000 96111` |
| Serial | `2A2602248016801C` (same hardware) |
| Contents | eMudhra Class 3 Individual DSC |
| Subject | `CN=PRAVEEN JAHAGIRDAR, O=PERSONAL, C=IN` |
| Chain | leaf → e-Mudhra Sub CA for Class 3 Individual 2014 → e-Mudhra CA 2014 → CCA India 2014 |
| Validity | 2021-12-07 → 2023-12-07 (**expired**) |
| Old leaf key ID | `{f8549bad-c7de-4095-8224-4143127f5991}\0` encoded as a 40-byte ASCII/NUL CKA_ID |
| Old OpenSC status | Did not work; card is not PKCS#15 |
| Old vendor module | `libcastle_v2.so.1.0.0` worked |

The old eMudhra DSC was already expired when tested, so portals and TLS client
auth would reject it even though the cryptographic signing operation worked.

The later factory reset erased that old content and created an intermediate
`HYP2003` test state. An accidental OpenSC erase then removed the vendor master
file; the token was recovered on 2026-11-05 with the vendor low-level
initialization path described in §2.5. The old eMudhra private key is not
recoverable from the token; reissue/renewal is required if that DSC is needed
again.

> `hyp2003/test-sign.sh` now defaults to the current key/certificate ID `01`.
> Run it with the current PIN:
>
> ```bash
> TOKEN_PIN=... ./hyp2003/test-sign.sh
> ```

---

## 4. Feature and test matrix

| Area | Test | Result |
| --- | --- | --- |
| Enumeration | `pkcs11-tool -I`, `-L`, `-M` | Pass |
| Login | User PIN login | Pass |
| Object listing | Certificates, public keys, private keys | Pass |
| Recovery | Vendor `E_LowLevelPKIInitToken` after OpenSC erase | Pass; MF/file system recreated without PIN guessing |
| Key generation | `pkcs11-tool --keypairgen`, RSA-2048, ID `01`, label `Test User` | Pass; private key non-exportable |
| Key generation | `python-pkcs11` `generate_keypair`, RSA-2048 | Pass (temporary ID 99, deleted) |
| Private-key protection | `CKA_SENSITIVE`, `CKA_EXTRACTABLE` | Sensitive, always sensitive, never extractable |
| Certificate read | Export DER from token | Pass |
| Certificate-only import | Local self-signed cert imported under ID `01` | Pass |
| External private-key import | `--write-object mykey.pem --type privkey` | **Fails** with `CKR_TEMPLATE_INCONSISTENT (0xd1)` |
| P12 import through OEM app | `mycertificate*.p12` | **Fails** with OEM status 4 / `5030 = Certificate is not supported` |
| Signing | `SHA256-RSA-PKCS`, current ID `01` key | Pass, 256-byte signature |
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
| PIN change | User/SO PIN change | Not exercised; see caution below |
| Stock OpenSC | `opensc-pkcs11.so`, `pkcs15-tool` | **Not compatible** |

---

## 5. Working methods

### 5.0 Set common shell variables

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

---

### 5.1 Inspect the token

```bash
pkcs11-tool --module "$MOD" -I
pkcs11-tool --module "$MOD" -L
pkcs11-tool --module "$MOD" -M
```

Expected current token:

```text
token label        : HYP2003
token manufacturer : Hypersecu
serial num         : 2A2602248016801C
flags              : login required, rng, SO PIN to be changed,
                     token initialized, PIN initialized,
                     user PIN to be changed
```

---

### 5.2 List objects and IDs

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

`pkcs11-tool` displays CKA_ID values as colon-separated hex. NSS `certutil`
displays the same IDs as lowercase hex without colons.

---

### 5.3 Generate a new private/public keypair on the token

A keypair generated on the token creates both a public key and a private key.
The private key is non-exportable. **The public key is exportable** and is what
the CA needs (usually inside a CSR).

Choose a new, unused CKA_ID. The current token uses only `01`. For a simple
test, `20` works. For a production process, use a random 20-byte ID or the ID
assigned by your CA/enrollment tool.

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

#### Method B — `python-pkcs11` through uv (tested)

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
  needs a certificate object with the same CKA_ID before it can verify a
  signature. For real DSC, the CA enrollment tool creates/installs that
  certificate. For local testing, you need a self-signed certificate created by
  a PKCS#11-aware tool or the existing test certificate.

---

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

Observed before the erase (the current token only has ID `01`):

```text
< 0> rsa      01                                         DSC Local Test
< 1> rsa      424d3b974521807ec26383cb79d57e60c523e73e   (orphan)
< 2> rsa      f25e9b7bf4879d055b386d0061671e982702e762   HYP2003:DSC Local Test
```

Create a CSR for an **existing** token key. The current key ID is `01`; the
example below shows the pre-erase `f25e...` ID:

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

Observed:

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

---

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
- The certificate CKA_ID must equal the private key CKA_ID.
- Import the **leaf** certificate to the token. The issuing CA chain normally
  belongs in the OS/app trust store, not necessarily on the token.
- If a certificate with that ID already exists, delete the old certificate
  object first (see §5.8).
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

---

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

pkcs11-tool --module "$MOD" \
  --read-object --type cert --id "$ID" \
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
signature against the token certificate before returning it.

---

### 5.7 Web demo (`token-sign-web/`)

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

Current app defaults:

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

---

### 5.8 Delete objects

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

Tested with temporary keypairs ID 98 and 99; both public and private objects
were removed cleanly.

> The current keypair and certificate under ID `01` are the active local demo
> identity. Do not delete them unless you intend to generate and enroll a new
> key. The old `42:4d...` and `f2:5e...` objects no longer exist after the
> OpenSC erase.

---

### 5.9 NSS, Firefox, and Chrome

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

---

### 5.10 SSH and Git

List the token’s public keys:

```bash
ssh-keygen -D /usr/lib/libcastle_v2.so.1.0.0
```

The current token returns one `ssh-rsa` line, labelled `Test User`, with modulus
starting `c4acd151...`.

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

---

### 5.11 eMudhra emBridge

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

The token currently contains only one local test keypair and its self-signed certificate.
**End-to-end emBridge enrollment was not completed.** For a real DSC, use the
enrollment client with “generate key on token”, complete KYC, and install the
CA-issued certificate.

---

### 5.12 PIN changes (not exercised)

The token flags currently say both the SO PIN and user PIN should be changed.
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

## 6. Private-key / P12 import limitation

This was one of the most important findings.

### What was tried

- A valid software-generated private key: `mykey.pem`
- Valid P12 bundles:
  - `mycertificate.p12`
  - `mycertificate-legacy.p12`
  - `mycertificate-new.p12`
- OEM HyperPKI Manager import
- Direct `pkcs11-tool` private-key import

### Results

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

### Interpretation

- The P12 files are valid and their password was accepted.
- The token intentionally rejects externally generated private keys.
- The token supports **on-token key generation** only.
- A certificate without a matching private key can be imported, but it cannot
  sign.
- Any existing software key/P12 must be replaced by a new key generated on the
  token and a new CA-issued certificate for that new public key.

Files that cannot be moved into the token as private keys:

```text
/home/user/playground/pki/mykey.pem
/home/user/playground/pki/mycertificate.p12
/home/user/playground/pki/mycertificate-legacy.p12
/home/user/playground/pki/mycertificate-new.p12
```

The `.crt` files (`mycert.crt`, `mycert-new.crt`) are public certificates and can
be imported, but they will only work if their public key matches an existing
on-token private key. These software certificates do not match the token keys
and are not usable for token signing.

---

## 7. Real DSC lifecycle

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
5. **Import the leaf certificate onto the token** under the same CKA_ID as the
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

## 8. Security and operational notes

- **Private key is non-exportable.** `CKA_SENSITIVE`, `CKA_ALWAYS_SENSITIVE`,
  `CKA_EXTRACTABLE=false`, `CKA_NEVER_EXTRACTABLE` are set.
- **No private-key backup.** If the token is lost or destroyed, the key is gone.
- **PIN lockout is real.** Do not loop wrong PINs. The app and scripts do not
  auto-retry.
- **Current test certificate is self-signed.** It is not trusted and has no DSC
  policy extensions.
- **Default test PINs are still in use.** Change both SO and user PINs before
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
  low-level vendor recovery in §2.5.
- **Do not import random P12s.** The token rejects external private keys by
  design; certificate-only imports are possible but only useful with a matching
  token key.

---

## 9. Troubleshooting

| Symptom | Likely cause | Action |
| --- | --- | --- |
| `no token` / `CKR_TOKEN_NOT_PRESENT` | Token not inserted, USB permission, `pcscd` conflict | Reinsert, check `lsusb`, stop `pcscd`, check udev access |
| `C_GetTokenInfo() failed: CKR_GENERAL_ERROR` after an OpenSC erase | Vendor MF/file system was deleted | Do not guess PINs; recover with the vendor `E_LowLevelPKIInitToken` path in §2.5 |
| `C_InitToken` returns `CKR_GENERAL_ERROR` with internal `0x80100026` | `Slot::CheckUpdate()` fails before PIN verification | Same recovery path; the PIN is not the problem |
| Token label not found | Wrong label | `pkcs11-tool -L`; use `--token-label` |
| `CKR_PIN_INCORRECT` | Wrong PIN | Stop. Verify PIN; do not guess repeatedly |
| `CKR_PIN_LOCKED` | Too many wrong PINs | Use PUK/vendor admin workflow |
| `CKR_TEMPLATE_INCONSISTENT (0xd1)` | Tried to import external private key | Not supported; generate key on token |
| OEM `5030 = Certificate is not supported` | P12 contains external private key | Not supported; re-enroll on token |
| Certificate not found | Cert ID mismatch or no cert imported | List certs; import matching cert |
| `NoSuchKey` / key handle invalid | Wrong key ID | `list_objects.py` or `pkcs11-tool -O` |
| Signature verification fails | Cert does not match private key | Match CKA_IDs; check public modulus |
| Web app shows old cert | Certificate cache | Restart the app |
| `opensc-pkcs11.so` sees no useful objects | Card is not PKCS#15 | Use `libcastle_v2.so.1.0.0` |
| eMudhra client cannot find token | Provider path/module mismatch | Set `EMBRIDGE_PKCS11_MODULE_PATH` |
| `certutil -R` cannot use key | Wrong `-k` value | Use ID from `certutil -K` or `-k rsa` for new key |
| NSS database gone after reboot | It was under `/tmp` | Recreate `/tmp/opencode/nssdb` |
| Web app port in use | Another process on 8000 | `uv run python app.py --port 9000` |

---

## 10. Files and artifacts

### Token / driver

```text
/usr/lib/libcastle_v2.so.1.0.0
/home/user/playground/pki/hyp2003/libcastle_v2.so.1.0.0
/home/user/playground/pki/token-sign-web/vendor/libcastle_v2.so.1.0.0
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
/home/user/playground/pki/erase.log              # OpenSC erase log
/home/user/playground/pki/hyp2003/recover-lowlevel.py  # working vendor recovery probe
/home/user/playground/pki/hyp2003/make-local-cert.py    # local test cert generator
/home/user/playground/pki/local-test-cert.der    # installed local test cert
/home/user/playground/pki/local-test-cert.pem    # PEM copy of the same cert
/tmp/opencode/nssdb                              # NSS test database
/tmp/opencode/token-sign-web.log                 # earlier server log
```

`/tmp/opencode` is temporary; do not rely on it across reboots.

### CA enrollment client

```text
/home/user/playground/pki/emBridge-v3.3.0.6.deb
```

---

## 11. Recommended next steps

1. Change the default user PIN and SO PIN.
2. Decide whether the current local test key `01` (`Test User`) is sufficient
   for more testing. If yes, keep using it.
3. For a real DSC:
   - Generate a fresh keypair on the token.
   - Create a CSR for that key.
   - Complete CA KYC/enrollment with eMudhra emBridge or the CA’s process.
   - Import the CA-issued leaf certificate under the same CKA_ID.
   - Update `token-sign-web` `--key-id` and `--cert-id`.
   - Verify with `smoke_test.py`.
4. Keep a copy of the public certificate and CSR. Do not expect any private-key
   export or backup.
5. Do not use the self-signed `Local Test (not a DSC)` certificate for legal
   signing or production authentication.
6. Never use OpenSC `pkcs15-init`/`opensc-tool` write or erase commands on this
   token; use only the vendor module.

---

## 12. Glossary

| Term | Meaning |
| --- | --- |
| **DSC** | Digital Signature Certificate, normally issued by a licensed CA |
| **PKCS#11** | Standard API for cryptographic tokens/smart cards |
| **CKA_ID** | Object ID used to match a private key with its certificate |
| **CKR_** | PKCS#11 return code prefix, e.g. `CKR_PIN_INCORRECT` |
| **NSS** | Mozilla Network Security Services; used by Firefox/Chrome and `certutil` |
| **CSR** | Certificate Signing Request containing the public key and subject |
| **emBridge** | eMudhra’s DSC enrollment/management client |
| **Non-extractable** | The private key cannot be read out of the token |
| **Self-signed** | Certificate signed by its own key; not a CA-issued trust anchor |
| **Local Test (not a DSC)** | Local self-signed certificate currently on the token |
