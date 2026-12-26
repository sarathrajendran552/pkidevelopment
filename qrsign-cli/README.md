# qrsign-cli

A standalone Rust command-line application for the Feitian ePass2003 /
Hypersecu HYP2003 PKI token. It talks directly to the vendor PKCS#11 module
(`libcastle_v2.so.1.0.0`) and has no web-server dependency.

## What it can do

- Detect Feitian (`096e`) and Hypersecu (`2ccf`) PKI dongles through Linux sysfs.
- Enumerate PKCS#11 slots, token flags, mechanisms, and the vendor module status.
- List certificates, public keys, private-key metadata, and `CKO_DATA`
  object identities (`objects --class data`).
- Safely delete or relabel one object at a time (`object delete`,
  `object set-label`) with dry-run and exact-confirmation safeguards.
- Store, read, and delete persistent `CKO_DATA` objects (`data put/get/delete`),
  including binary values, optional `CKA_APPLICATION`, public/private access,
  and in-place replacement.
- Show full X.509 details, print PEM, or write decoded DER.
- Import certificates from PEM, base64 DER, raw DER, a file, or stdin.
- Match an imported certificate to an on-token RSA public key by CKA_ID or RSA
  modulus.
- Export a token public key (RSA or EC) as an X.509 SubjectPublicKeyInfo in PEM
  or DER, selected by CKA_ID or label, and import an external SubjectPublicKeyInfo
  as a persistent public-key object.
- Create a PKCS#10 certificate signing request (CSR) signed by the token key,
  ready for submission to a CA such as eMudhra.
- Create a self-signed v3 certificate for local testing, writing it to a file
  by default and optionally importing it onto the token.
- Generate RSA-1024 and RSA-2048 keypairs on the token.
- Generate EC keypairs when the loaded module advertises
  `CKM_EC_KEY_PAIR_GEN` (only P-256 is usable on the tested HYP2003 firmware).
- Explain why private-key import is not supported by this token.
- Sign text with a token private key using PKCS#1 v1.5 or ECDSA (P-256)
  mechanisms, verify signatures with a token public key or an external
  SubjectPublicKeyInfo file, and compute/verify HMAC-SHA1/256/384 MACs with
  token-stored secret keys.
- Compute a token-side SHA-256 digest (`digest`) and generate random bytes on
  the token (`random`).
- Encrypt small payloads with a token RSA public key and decrypt them with the
  matching token private key, using `CKM_RSA_PKCS` (PKCS#1 v1.5), on modules
  that implement RSA encryption.
- Generate a persistent AES key and encrypt/decrypt data on the token with
  `CKM_AES_CBC_PAD`, which is the working encryption path on the HYP2003 Linux
  module. On that module, decrypting a persistent AES key requires the user PIN
  (the vendor library rejects token-key decryption in a public session).
- Change the user or SO PIN.
- Read vendor PIN retry counters and raw PIN flags with `EP_GetPinInfo`.
- Change the token label with `EP_SetTokenLabel` without reinitializing the
  token or erasing keys and certificates.
- Read and change the token inactivity timeout with `EP_GetTokenTimeout` /
  `EP_SetTokenTimeout` (`token timeout get/set`; set requires a user PIN and
  `--yes`).
- Read the vendor token-state buffer with `EP_GetTokenState` as raw hex plus
  clearly labeled best-effort interpretations (`token state`).
- Attempt vendor device metadata through `EP_GetDevInfo` (`token devinfo`);
  the tested firmware ships this as a stub, so the command reports
  `vendor_devinfo_unavailable` instead of fabricating fields.
- Initialize the token through `C_InitToken` behind an exact destructive
  confirmation guard.
- Emit human-readable output or machine-readable JSON with `--json`.

## Architecture

The token and certificate logic was originally shared with an earlier web
application that is no longer part of this repository. In this standalone
project:

| File | Responsibility |
| --- | --- |
| `src/token.rs` | PKCS#11 operations (including `CKO_DATA` lifecycle and object delete/relabel) plus the vendor auxiliary calls `EP_SetTokenLabel`, `EP_GetPinInfo`, `EP_SetTokenTimeout`, `EP_GetTokenTimeout`, `EP_GetTokenState`, and `EP_GetDevInfo`; RSA `CKM_RSA_PKCS` and AES `CKM_AES_CBC_PAD` encrypt/decrypt helpers. |
| `src/cert.rs` | X.509 parsing, PEM, base64, and DER helpers. |
| `src/usb.rs` | Linux sysfs detection for Feitian and Hypersecu dongles. |
| `src/error.rs` | CLI error codes, hints, and PKCS#11 error mapping with no HTTP dependency. |
| `src/x509.rs` | Pure-Rust X.509 construction (`x509-cert`, `rsa`, `der`). Builds the TBS DER locally and asks the token to sign it with `CKM_SHA256_RSA_PKCS`. |
| `src/main.rs` | CLI entry point using clap, rpassword, JSON output, module discovery, and command dispatch. |
| `vendor/libcastle_v2.so.1.0.0` | Bundled 2026 HyperPKI HYP2003 Linux module; supports both Feitian and Hypersecu variants. |

The CLI does not include axum, tokio, tower-http, or any web-server code. It
drives the token synchronously, like a normal local administration tool.

## Requirements

- Linux, with the token attached as USB `096e:080a` (Feitian ePass2003) or
  `2ccf:080a` (Hypersecu HYP2003).
- Rust and Cargo with edition-2024 support.
- The vendor PKCS#11 module, normally
  `/usr/lib/libcastle_v2.so.1.0.0` or the bundled
  `vendor/libcastle_v2.so.1.0.0`. The bundled 2026 HyperPKI build supports
  both the Feitian and Hypersecu USB IDs; it was obtained from Hypersecu's
  updates page at <https://www.hypersecu.com/updates-india>.
- Permission to open the USB device. Depending on the distribution this may
  require a udev rule, membership in a suitable group, or root.
- A healthy, initialized token for operations that use a PIN.

Use the vendor module, not OpenSC's PKCS#15 stack. This token stores a Feitian
`ENTERSAFE-ESPK`/mscp containers filesystem rather than a PKCS#15 filesystem.

## Build

```bash
cd qrsign-cli
cargo build --release
./target/release/qrsign-cli --help
```

For development:

```bash
cargo run -- --help
cargo fmt --check
cargo build
cargo clippy --all-targets
```

The debug build used during development is also available at
`target/debug/qrsign-cli`.

The `--` separates Cargo's own arguments from the program's. Put it **before**
the subcommand:

```bash
cargo run -- --help              # top-level help
cargo run -- decrypt --help      # help for one subcommand
cargo run -- decrypt -- --help   # wrong: --help reaches the program as a stray argument
```

## Quick start

```bash
cd qrsign-cli

# See the USB dongle and the module status.
./target/release/qrsign-cli devices
./target/release/qrsign-cli info

# List slots and tokens.
./target/release/qrsign-cli slots

# List public objects. Private keys stay hidden without a login.
./target/release/qrsign-cli objects

# Supply the PIN through the prompt, environment, or --pin.
QRSIGN_PIN='<TOKEN_USER_PIN>' ./target/release/qrsign-cli objects

# Certificate details.
./target/release/qrsign-cli cert list
./target/release/qrsign-cli cert show --id 01
./target/release/qrsign-cli cert show --id 01 --pem
./target/release/qrsign-cli cert show --id 01 --der-out cert.der

# Export the token public key and create certificate material for the key.
./target/release/qrsign-cli key export --id 01 --out public-key.pem
./target/release/qrsign-cli cert csr --id 01 \
  --subject "CN=Test User,O=Local Test,C=IN" --out request.csr

# Local testing only. File output is the default; add --import to store it.
./target/release/qrsign-cli cert self-sign --id 01 \
  --subject "CN=Test User,O=Local Test,C=IN" --out selfsigned-cert.pem

# Generate an RSA keypair. This creates a key only; issue/import a certificate
# for the public key separately.
./target/release/qrsign-cli keygen rsa --label "Demo key" --bits 2048

# Sign a text message. The default output is base64 on stdout.
./target/release/qrsign-cli sign --key-id 01 --message "hello"

# Encryption on the HYP2003 Linux module uses token-backed AES. Generate a
# persistent key once (this needs the user PIN) and note the CKA_ID it prints.
./target/release/qrsign-cli keygen aes --label "CLI AES" --bits 256

# Encrypt. The default output is base64 on stdout; --out writes raw bytes.
./target/release/qrsign-cli encrypt --mechanism aes-cbc-pad --key-id <HEX> \
  --message "secret"

# Decrypt it. Persistent AES keys need the user PIN on HYP2003; omit --pin to
# be prompted. The RSA path (--mechanism rsa-pkcs) only works on modules that
# implement RSA encryption, which this Linux build does not.
./target/release/qrsign-cli decrypt --mechanism aes-cbc-pad --key-id <HEX> \
  --ciphertext "<BASE64>"

# Read vendor PIN retry counters. This is read-only and needs no PIN.
./target/release/qrsign-cli pin info

# Rename the token without erasing keys or certificates. Use the SO PIN when
# the user PIN is unavailable or when the token allows SO authorization.
./target/release/qrsign-cli token label "My Token" --role so

# Store a private CKO_DATA object (value from stdin, a file, or --value).
printf 'hello token' | ./target/release/qrsign-cli data put \
  --label "demo-note" --application "demo-app"

# Read it back (base64 on stdout, or raw bytes with --out).
./target/release/qrsign-cli data get --label "demo-note" \
  --application "demo-app" --out note.bin

# Delete it after reviewing --dry-run; --yes is required to actually delete.
./target/release/qrsign-cli data delete --label "demo-note" \
  --application "demo-app" --dry-run
./target/release/qrsign-cli data delete --label "demo-note" \
  --application "demo-app" --yes

# Vendor token metadata (all read-only without login except timeout set).
./target/release/qrsign-cli token timeout get
./target/release/qrsign-cli token state
./target/release/qrsign-cli token timeout set --seconds 60 --yes
```

Do not put a real PIN in a shell command if you can avoid it. See
[PIN handling](#pin-handling).

## Module discovery

Global option:

```text
--module <PATH>
```

Resolution order is:

1. `--module <PATH>`
2. `QRSIGN_PKCS11_MODULE`
3. `./vendor/libcastle_v2.so.1.0.0`
4. `$CARGO_MANIFEST_DIR/vendor/libcastle_v2.so.1.0.0`
5. `/usr/lib/libcastle_v2.so.1.0.0`
6. `../oemfiles/hyp2003/libcastle_v2.so.1.0.0`
7. `$CARGO_MANIFEST_DIR/../oemfiles/hyp2003/libcastle_v2.so.1.0.0`

Explicit example:

```bash
./target/release/qrsign-cli \
  --module /usr/lib/libcastle_v2.so.1.0.0 \
  slots
```

`devices`, `info`, and `curves` do not need the PKCS#11 module for basic
output. Commands that read or write token objects do need it and return a
`module_not_found` or `module_load_failed` error if discovery fails.

## Command overview

```text
qrsign-cli [--module <PATH>] [--json] <COMMAND>

Commands:
  devices       List detected Feitian/Hypersecu USB dongles
  info          Show module, USB dongle, and PKCS#11 slot overview
  slots         List PKCS#11 slots and token status
  capabilities  Show advertised, tested, and CLI-exposed mechanisms (three-state report)
  objects       List certificates, public keys, private keys, and data objects
  object        Safe object lifecycle operations: delete, set-label
  data          Store, retrieve, and delete CKO_DATA objects
  curves        List EC curves accepted by `keygen ec`
  cert          Certificate operations: list, show, import, csr, self-sign
  keygen        Key operations: rsa, ec, aes, hmac, import-private
  key           Public-key operations: export, import-public
  sign          Sign a text message with a token private key or HMAC key
  verify        Verify a signature with a token key or an external public key
  encrypt       Encrypt with a token RSA public key or AES secret key
  decrypt       Decrypt with a token RSA private key or AES secret key
  pin           PIN management: change, info
  token         Token metadata operations: label, devinfo, timeout, state
  digest        Compute a token-side hash (only CKM_SHA256 works on this firmware; PIN required)
  random        Generate random bytes from the token's C_GenerateRandom
  init          Destructively initialize the token
```

All commands accept the global `--json` flag. The slot defaults to `1` for
token commands; use `--slot <SLOT>` when needed.

## Command details

### `devices`

```bash
qrsign-cli devices
qrsign-cli devices --json
```

Reads `/sys/bus/usb/devices` and lists devices whose vendor ID is `096e`
(Feitian) or `2ccf` (Hypersecu). The human output includes product,
manufacturer, serial, device node, whether the node currently exists, and the
sysfs device name. Devices with product ID `0807`, `080a`, or `080f` are marked
as supported.

`--json` prints an array of USB dongle objects.

### `info`

```bash
qrsign-cli info
qrsign-cli info --json
```

Diagnostic overview. It shows:

- the resolved module path and whether the module loaded;
- module load or slot-enumeration errors, hints, and details;
- detected Feitian/Hypersecu USB dongles;
- PKCS#11 slots and token information when the module is available.

`info` is intentionally diagnostic: it exits successfully after printing a
module error so that USB information is still visible. Commands that need the
module return a failing exit status.

### `slots`

```bash
qrsign-cli slots
qrsign-cli slots --json
```

Shows each slot, token present/removable/hardware flags, token label,
manufacturer, model, serial, hardware/firmware versions, PIN length range,
token flags, advertised mechanisms, and whether EC key generation is advertised.

`--json` prints an array of `SlotSummary` objects.

### `capabilities`

```bash
qrsign-cli capabilities
qrsign-cli capabilities --slot 1 --json
```

Produces a three-state report for every catalogued mechanism:
**advertised** (live `C_GetMechanismList`), **tested** (whether this project's
hardware tests exercised it, with `pass`/`fail` and a dated note), and
**CLI-exposed** (whether `qrsign-cli` provides a subcommand/flag for it). It
also prints the live advertised count, the historical documented count, and a
`discrepancy_note`, because the firmware both advertises unimplemented
mechanisms (PSS/OAEP) and implements unadvertised ones (SHA-256/384 HMAC).

The generated table for the tested firmware is included in
[Capabilities table](#capabilities-table).

`--json` emits `{slot_id, token_label, advertised_count, documented_count,
discrepancy_note, mechanisms: [...]}`.

### Capabilities table

Generated from `qrsign-cli capabilities --json` against the tested token on
2026-12-26. Counts: 23 advertised live, 42 documented historically, 21
advertised-and-tested rows (11 pass, 13 fail across all tested rows), and 17
CLI-exposed mechanism rows (some non-exposed rows such as raw `CKM_ECDSA` are
used internally by the CLI).

> docs/pki-summary.md documents 42 mechanisms (39 from the historical `pkcs11-tool -M` output plus three HMAC mechanisms found by live probing on 2026-12-26), but live C_GetMechanismList on this module/firmware returns 23. This report treats the live enumeration as authoritative; the historical tool output was not reproducible in this environment.

| Mechanism | Advertised | Tested | CLI | Detail |
| --- | :-: | :-: | :-: | --- |
| `CKM_AES_CBC` | yes | no | no | CBC with caller-supplied IV is not wrapped by the CLI; CBC-PAD is the supported path. |
| `CKM_AES_CBC_PAD` | yes | pass | yes | CLI: `encrypt/decrypt --mechanism aes-cbc-pad`<br>Live encrypt/decrypt round-trip verified on 2026-12-25. |
| `CKM_AES_ECB` | yes | no | no | Deliberately not exposed: ECB has no semantic security. |
| `CKM_AES_KEY_GEN` | yes | pass | yes | CLI: `keygen aes`<br>Persistent 256-bit AES key generated, round-tripped, and deleted in the live hardware harness on 2026-12-25. |
| `CKM_ECDSA` | yes | pass | no | Live on 2026-12-25: P-256 sign/verify round-trip and OpenSSL interop passed. Raw mechanism takes a pre-hash, so the CLI hashes locally and calls this internally; kept out of the public surface to avoid caller-prehash misuse. |
| `CKM_ECDSA_SHA256` | yes | fail | yes | CLI: `sign --mechanism sha256-ecdsa`<br>Advertised by C_GetMechanismList, but SignInit returned CKR_GENERAL_ERROR live on 2026-12-25; the CLI implements sha256-ecdsa by hashing locally and calling raw CKM_ECDSA instead. |
| `CKM_ECDSA_SHA384` | yes | fail | yes | CLI: `sign --mechanism sha384-ecdsa`<br>Advertised by C_GetMechanismList, but SignInit returned CKR_GENERAL_ERROR live on 2026-12-25. The CLI rejects sha384-ecdsa over P-256 up front (hash/curve width mismatch). |
| `CKM_ECDSA_SHA512` | yes | fail | yes | CLI: `sign --mechanism sha512-ecdsa`<br>Advertised by C_GetMechanismList, but SignInit returned CKR_GENERAL_ERROR live on 2026-12-25. The CLI rejects sha512-ecdsa over P-256 up front (hash/curve width mismatch). |
| `CKM_EC_KEY_PAIR_GEN` | yes | pass | yes | CLI: `keygen ec`<br>P-256 keypair generated and pair-deleted live on 2026-12-25 (baseline memory restored). P-384/P-521 keygen returned CKR_ARGUMENTS_BAD on this firmware. |
| `CKM_GENERIC_SECRET_KEY_GEN` | yes | pass | yes | CLI: `keygen hmac`<br>32-byte secret key generated, used for HMAC sign/verify, and deleted in the live hardware harness on 2026-12-26. |
| `CKM_RSA_PKCS` | yes | fail | yes | CLI: `encrypt/decrypt --mechanism rsa-pkcs`<br>EncryptInit returned CKR_GENERAL_ERROR live on 2026-12-25; decryption is also documented as broken on this module. |
| `CKM_RSA_PKCS_KEY_PAIR_GEN` | yes | pass | yes | CLI: `keygen rsa`<br>2048-bit RSA keypair generated, signed with SHA256-RSA-PKCS, and pair-deleted in the live hardware harness on 2026-12-25. |
| `CKM_RSA_PKCS_OAEP` | yes | fail | no | Advertised but unimplemented: EncryptInit and DecryptInit both returned CKR_MECHANISM_INVALID live on 2026-12-26 (SHA-256/SHA-1 hashes, MGF1, empty and data-specified labels, token round-trip and OpenSSL-generated ciphertext). |
| `CKM_SHA1_RSA_PKCS` | no | fail | yes | CLI: `sign --mechanism sha1-rsa-pkcs`<br>Not advertised by C_GetMechanismList; SignInit returned CKR_GENERAL_ERROR live on 2026-12-25. |
| `CKM_SHA256` | yes | pass | yes | CLI: `digest --mechanism sha256`<br>Token-side digest matches OpenSSL SHA-256 live on 2026-12-26. |
| `CKM_SHA256_HMAC` | no | pass | yes | CLI: `sign --mechanism sha256-hmac`<br>Not advertised by C_GetMechanismList, yet sign/verify work live on 2026-12-26: HMAC matches `openssl dgst -sha256 -mac HMAC` and token-side verify accepts its own MAC. |
| `CKM_SHA256_RSA_PKCS` | yes | pass | yes | CLI: `sign --mechanism sha256-rsa-pkcs`<br>Live sign with an on-token RSA private key verified on 2026-12-25. |
| `CKM_SHA256_RSA_PKCS_PSS` | yes | fail | no | Advertised but unimplemented: SignInit returned CKR_GENERAL_ERROR live on 2026-12-26 (salt 0 and 32), and VerifyInit returned CKR_GENERAL_ERROR for valid OpenSSL PSS signatures. |
| `CKM_SHA384` | yes | fail | no | Advertised but unimplemented for digesting: DigestInit returned CKR_GENERAL_ERROR live on 2026-12-26. The CLI rejects sha384 locally with a firmware-bug hint. |
| `CKM_SHA384_HMAC` | no | pass | yes | CLI: `sign --mechanism sha384-hmac`<br>Not advertised by C_GetMechanismList, yet sign/verify work live on 2026-12-26: HMAC matches `openssl dgst -sha384 -mac HMAC` and token-side verify accepts its own MAC. |
| `CKM_SHA384_RSA_PKCS` | yes | fail | yes | CLI: `sign --mechanism sha384-rsa-pkcs`<br>Sign returned CKR_DEVICE_ERROR live on 2026-12-25 even though the mechanism is advertised. |
| `CKM_SHA384_RSA_PKCS_PSS` | yes | fail | no | Advertised but unimplemented: SignInit returned CKR_GENERAL_ERROR live on 2026-12-26 (salt 48). |
| `CKM_SHA512` | yes | fail | no | Advertised but unimplemented for digesting: DigestInit returned CKR_GENERAL_ERROR live on 2026-12-26. The CLI rejects sha512 locally with a firmware-bug hint. |
| `CKM_SHA512_RSA_PKCS` | yes | fail | yes | CLI: `sign --mechanism sha512-rsa-pkcs`<br>Sign returned CKR_DEVICE_ERROR live on 2026-12-25 even though the mechanism is advertised. |
| `CKM_SHA512_RSA_PKCS_PSS` | yes | fail | no | Advertised but unimplemented: SignInit returned CKR_GENERAL_ERROR live on 2026-12-26 (salt 64). |
| `CKM_SHA_1_HMAC` | yes | pass | yes | CLI: `sign --mechanism sha1-hmac`<br>Sign/verify match `openssl dgst -sha1 -mac HMAC` and token-side verify works live on 2026-12-26. The only advertised HMAC mechanism, but SHA-1 is a legacy hash: the CLI labels sha1-hmac as a fallback. |

### `objects`

```bash
qrsign-cli objects
QRSIGN_PIN='<PIN>' qrsign-cli objects
qrsign-cli objects --pin '<PIN>'
qrsign-cli objects --slot 1 --json
```

Lists certificates, public keys, private-key metadata, and `CKO_DATA` object
identities. The listing is grouped in JSON as `certificates`, `public_keys`,
`private_keys`, `secret_keys`, and `data_objects`; data objects include
`id_hex`, `label`, `application`, and `value_len` (null on the HYP2003 module,
which does not let `CKA_VALUE_LEN` be read for `CKO_DATA`).

Without a PIN, only public objects are normally visible. With a PIN, private
keys are visible and certificate-to-key matching is checked. The command never
requires a PIN; it simply does less without one.

Options:

- `--class certificate|public-key|private-key|secret-key|data` (aliases
  accepted): show only one object class;
- `--slot <SLOT>`, `--pin <PIN>`, `--json`.

### `object delete`

```bash
qrsign-cli object delete --id 01 --dry-run
qrsign-cli object delete --id 01 --class public-key --yes
qrsign-cli object delete --id 01 --pair --yes
qrsign-cli object delete --label "Old certificate" --class certificate --yes
```

Deletes exactly one object, or an opt-in key pair. Requires login
(`--pin`/`QRSIGN_PIN`/prompt). Select with exactly one of `--id <HEX>` or
`--label <LABEL>`; certificates must be selected by `--id`.
`--class certificate|public-key|private-key|secret-key|data` narrows a match
(same IDs are often shared by a public and private key). Ambiguous selectors
are refused with the candidate list.

`--pair` also deletes the matching public/private key counterpart with the same
`CKA_ID`, and is accepted only for key classes. `--dry-run` prints the exact
class/CKA_ID/label references that would be deleted without modifying the
token. Actual deletion requires `--yes`; otherwise the command returns
`confirmation_required` with the target list in `details`. Partial failures
report what was already deleted.

JSON shape: `{slot_id, class_filter, pair_delete, dry_run, objects, deleted}`
where `objects` is the planned/selected list and `deleted` is what was actually
removed.

### `object set-label`

```bash
qrsign-cli object set-label --id 01 --class public-key --new-label "New label"
qrsign-cli object set-label --label "Old label" --new-label "New label"
qrsign-cli object set-label --id 01 --new-label "New label" --json
```

Renames exactly one token object's `CKA_LABEL`. Requires login. Select with
exactly one of `--id <HEX>` or `--label <LABEL>`, optionally narrowed by
`--class` (useful when a public and private key share a `CKA_ID`); ambiguous or
missing selectors are rejected. `--new-label <LABEL>` is required and must be
1–64 bytes with no embedded NUL. The command only changes the label; it does not
alter key material, `CKA_ID`, or other attributes.

JSON shape: `{slot_id, object, old_label, new_label}` with `object` describing
the relabelled object.

### `data put`

```bash
printf 'hello' | qrsign-cli data put --label "note" --application "app"
qrsign-cli data put --label "note" --value "hello" --public
qrsign-cli data put --label "note" --value-file payload.bin --replace
qrsign-cli data put --label "note" --id 71712d64617461 --value "hello" --json
```

Stores a persistent `CKO_DATA` object (`CKA_TOKEN=true`) and prints its
`CKA_ID`, label, application, byte count, access, action, and memory estimate.

The value comes from `--value <TEXT>` (raw UTF-8), `--value-file <FILE>`
(raw binary, `-` for stdin), or stdin when neither flag is given. An empty
value is allowed. Values over 1 KiB succeed with a `memory_warning` and a
conservative memory estimate of `ceil(max(len,1)/1024)*1024 + 512` bytes; a
hard precheck against the token's free public memory rejects writes that
cannot fit with `insufficient_token_memory`.

Options:

- `--label <LABEL>` (required, 1–64 bytes)
- `--id <HEX>`: explicit `CKA_ID`; omitted by default, in which case the CLI
  generates a unique ID
- `--application <TEXT>`: optional `CKA_APPLICATION` (1–64 bytes)
- `--public`: store with `CKA_PRIVATE=false` so it can be read without login
  (default is private)
- `--replace`: update an existing object with the same label and application
  in place; its `CKA_ID` is preserved and `CKA_VALUE`, `CKA_LABEL`,
  `CKA_APPLICATION`, and `CKA_PRIVATE` are updated. `--id` cannot change an
  existing object's `CKA_ID` (`data_object_id_conflict`).

Uniqueness is enforced by the CLI because the token module allows duplicate
labels and IDs: a duplicate `(label, application)` without `--replace` returns
`data_object_exists`, an explicit `CKA_ID` collision returns
`data_object_exists`, and replacing when several objects share the label and
application returns `data_object_ambiguous`.

### `data get`

```bash
qrsign-cli data get --label "note" --application "app"
qrsign-cli data get --id 71712d64617461 --out note.bin
qrsign-cli data get --label "public-note" --json   # public: no PIN required
```

Reads one `CKO_DATA` object. Select by `--id <HEX>` or `--label <LABEL>`
(exactly one), optionally narrowed by `--application <TEXT>`. The value is
printed as base64 on stdout with metadata on stderr, or written as raw bytes to
`--out <FILE>`. With `--json`, the result includes `value_base64`,
`value_bytes`, `id_hex`, `label`, `application`, and `private`.

The PIN is optional: public data objects (`CKA_PRIVATE=false`) can be read
anonymously, while private objects need `--pin`/`QRSIGN_PIN`/prompt. Missing
objects return `data_object_not_found` (with a login hint when no PIN was
supplied); ambiguous matches return `data_object_ambiguous` and list the
candidates.

### `data delete`

```bash
qrsign-cli data delete --label "note" --application "app" --dry-run
qrsign-cli data delete --label "note" --application "app" --yes
qrsign-cli data delete --id 71712d64617461 --yes --json
```

Deletes exactly one `CKO_DATA` object. Requires login (`--pin`/`QRSIGN_PIN`/
prompt). Use `--dry-run` to list the exact object without deleting it; actual
deletion requires `--yes` (otherwise `confirmation_required` lists the object).
Selecting by `--id` or `--label` (optionally narrowed by `--application`) and
refusing ambiguous matches works as in `data get`. The command is scoped to
`CKO_DATA` only and never touches other object classes.

### `curves`

```bash
qrsign-cli curves
qrsign-cli curves --json
```

Lists the EC curves the CLI knows about:

| Alias/name | Bits | OID |
| --- | --- | --- |
| `p256`, `P-256 (prime256v1)`, `prime256v1`, `secp256r1` | 256 | `1.2.840.10045.3.1.7` |
| `p384`, `P-384 (secp384r1)`, `secp384r1` | 384 | `1.3.132.0.34` |
| `p521`, `P-521 (secp521r1)`, `secp521r1` | 521 | `1.3.132.0.35` |
| `secp256k1`, `k256` | 256 | `1.3.132.0.10` |

EC key generation depends on the loaded module and token firmware. The bundled
2026 module advertises `CKM_EC_KEY_PAIR_GEN` on the tested HYP2003 token; run
`slots` to confirm the capability on your token. When EC is unavailable, use
RSA.

### `cert list`

```bash
qrsign-cli cert list
QRSIGN_PIN='<PIN>' qrsign-cli cert list
qrsign-cli cert list --json
```

Lists X.509 certificates with CKA_ID, label, subject, issuer, validity,
key/signature algorithm, SHA-256 fingerprint, and private-key matching status.

Without a PIN, private-key matching is reported as “not checked” rather than
“no matching private key”.

### `cert show`

```bash
qrsign-cli cert show --id 01
qrsign-cli cert show --index 1
qrsign-cli cert show --id 01 --pem
qrsign-cli cert show --id 01 --der-out cert.der
qrsign-cli cert show --id 01 --json
```

Select a certificate with:

- `--id <HEX>`: CKA_ID, for example `01`, `0x01`, or `01:02`;
- `--index <N>`: one-based index from `cert list`.

If exactly one certificate exists and neither selector is given, it is selected
automatically. If several exist, the command returns `certificate_ambiguous` and
lists the available IDs and indexes.

`--pem` prints only the PEM certificate to stdout. `--der-out <FILE>` writes the
decoded DER certificate. `--json` prints the certificate metadata and parsed
certificate fields. `--pem` and `--json` are mutually exclusive.

### `cert import`

```bash
qrsign-cli cert import --file cert.pem
qrsign-cli cert import --file cert.pem --id 01
qrsign-cli cert import --file cert.der --format der --id 02 --label "Issued cert"
cat cert.pem | qrsign-cli cert import --id 01
qrsign-cli cert import --pem "$(cat cert.pem)" --id 01
qrsign-cli cert import --file cert.pem --id 01 --replace
```

Input sources:

- `--file <FILE>`; use `-` for stdin;
- `--pem <TEXT>` for inline certificate text;
- if neither is given, read from stdin.

Formats:

| `--format` | Behavior |
| --- | --- |
| `auto` (default) | Detects PEM/base64 text and encodes raw DER automatically. |
| `pem` | Treat the input as PEM text. |
| `base64` | Treat the input as base64-encoded DER. |
| `der` | Treat the file/stdin bytes as raw DER and base64-encode them for the PKCS#11 layer. |

If `--id` is omitted, the CLI asks the token layer to match the certificate's
RSA public key to an existing public key on the token. If `--id` is supplied,
that CKA_ID is used directly. `--replace` overwrites an existing certificate
with the same CKA_ID; without it the command returns `certificate_exists`.

### `cert csr`

```bash
qrsign-cli cert csr --id 01 --subject "CN=Test User,O=Local Test,C=IN"
qrsign-cli cert csr --id 01 --subject "CN=Test User,O=Local Test,C=IN" --out request.csr
qrsign-cli cert csr --id 01 --subject "CN=Test User,O=Local Test,C=IN" --out request.der --der
qrsign-cli cert csr --id 01 --subject "CN=Test User,O=Local Test,C=IN" --out - --json
```

Creates a PKCS#10 certificate signing request for the token private key. The
CSR is a normal SHA-256/RSA PKCS#1 v1.5 request and can be submitted to a CA
such as eMudhra. The request contains the token's public key and the supplied
subject; the CA adds the certificate extensions and returns the issued
certificate.

Options:

- `--id <HEX>`: required CKA_ID of the token private key;
- `--subject <DN>`: required RFC 4514 subject, for example
  `CN=Test User,O=Local Test,C=IN`;
- `--out <FILE>`: output file. The default is `request.csr`, or `request.der`
  with `--der`. Use `-` to write the request to stdout;
- `--der`: write DER instead of PEM;
- `--pin`, `--slot`, `--json`.

The command needs the token and PIN because the CSR signature is produced by
the token private key. A CSR does not modify the token.

### `cert self-sign`

```bash
qrsign-cli cert self-sign --id 01 --subject "CN=Test User,O=Local Test,C=IN"
qrsign-cli cert self-sign --id 01 --subject "CN=Test User,O=Local Test,C=IN" --out cert.pem
qrsign-cli cert self-sign --id 01 --subject "CN=Test User,O=Local Test,C=IN" --days 30 --der
qrsign-cli cert self-sign --id 01 --subject "CN=Test User,O=Local Test,C=IN" --import --replace
```

Creates a self-signed v3 certificate signed by the token private key. This is
useful for local testing, for exercising PKCS#11 certificate lookup, and for
checking a key/certificate installation before a real CA-issued certificate
arrives. It is **not** a substitute for a CA-issued DSC, and public CAs and most
applications will not trust it.

The default behaviour writes the certificate to a file and **does not modify
the token**. `--import` explicitly asks the CLI to also create the certificate
object on the token under the same CKA_ID, so `cert list`, `objects`, and
PKCS#11 applications can see it. Use `--replace` together with `--import` to
overwrite an existing certificate with that CKA_ID.

Certificate profile:

- X.509 v3, random 16-byte positive serial number;
- issuer = subject;
- `BasicConstraints` critical `CA:FALSE`;
- `KeyUsage` critical `digitalSignature, nonRepudiation`;
- subject key identifier and authority key identifier;
- signature algorithm `sha256WithRSAEncryption`.

Options:

- `--id <HEX>`: required CKA_ID of the token private key;
- `--subject <DN>`: required RFC 4514 subject;
- `--days <DAYS>`: validity period, default `365`, allowed range `1..=3650`;
- `--out <FILE>`: output file. The default is `selfsigned-cert.pem`, or
  `selfsigned-cert.der` with `--der`. Use `-` for stdout;
- `--der`: write DER instead of PEM;
- `--import`: also import the finished certificate onto the token;
- `--label <LABEL>`: label for the imported certificate object, default
  `Self-signed certificate`;
- `--replace`: replace an existing certificate with the same CKA_ID when
  importing (requires `--import`);
- `--pin`, `--slot`, `--json`.

Even without `--import`, the token and PIN are needed because the certificate
signature is produced by the token private key.

### `key export`

```bash
qrsign-cli key export --id 01
qrsign-cli key export --id 01 --out public-key.pem
qrsign-cli key export --id 01 --der --out public-key.der
qrsign-cli key export --label "Demo key" --out - --json
```

Exports the token's RSA public key as an X.509 SubjectPublicKeyInfo. The public
key can be given to a verifier alongside a signature, or compared with the key
inside an issued certificate.

Select the key with exactly one of:

- `--id <HEX>`: CKA_ID of the public key;
- `--label <LABEL>`: label of the public key.

Options:

- `--out <FILE>`: output file. The default is `public-key.pem`, or
  `public-key.der` with `--der`. Use `-` for stdout;
- `--der`: write DER instead of PEM;
- `--pin`: optional. Public keys are normally readable without a login;
- `--slot`, `--json`.

The private key is never exported. The token's private-key object is marked
sensitive and non-extractable, and the vendor firmware rejects private-key
import.

### `key import-public`

```bash
qrsign-cli key import-public --in public-key.pem --label "External key"
qrsign-cli key import-public --in public-key.der --id 01 --json
cat public-key.pem | qrsign-cli key import-public --in - --label "External key"
```

Parses an external X.509 SubjectPublicKeyInfo (PEM or DER, RSA or EC) and stores
it as a persistent public-key object (`CKA_TOKEN=true`, `CKA_PRIVATE=false`) so
`verify --key-id` and `objects` can use it. It does not import a private key;
external private keys cannot be loaded onto this token.

Options:

- `--in <FILE>`: required SubjectPublicKeyInfo file; `-` reads stdin;
- `--label <LABEL>`: label for the public-key object, default
  `Imported public key`;
- `--id <HEX>`: explicit `CKA_ID`. May share an ID with the matching private
  key, but must not collide with an existing public key (`object_id_exists`);
  omit to generate a globally unique random ID;
- `--slot <SLOT>`, `--pin <PIN>`, `--json`.

EC public-key import has a module quirk: the CLI submits `CKA_EC_POINT` as the
raw `X||Y` point without the leading `0x04` prefix because the vendor module
prepends it; the token then stores the standard 65-byte point. The imported
object reads back as `04||X||Y`.

### `keygen rsa`

```bash
qrsign-cli keygen rsa --label "Demo key" --bits 2048
qrsign-cli keygen rsa --label "Demo key" --bits 1024 --id 02
qrsign-cli keygen rsa --label "Demo key" --json
```

Options:

- `--bits <BITS>`: `1024` or `2048`, default `2048`;
- `--label <LABEL>`: label for both key objects, default `RSA key`;
- `--id <HEX>`: explicit CKA_ID; omit to generate a random 20-byte ID;
- `--slot <SLOT>`, `--pin <PIN>`, `--json`.

The private key is created with sensitive/non-extractable attributes. Generating
a keypair does **not** create a certificate. Issue or import a certificate for
the public key before using the key for certificate-based signing workflows.

### `keygen ec`

```bash
qrsign-cli keygen ec
qrsign-cli keygen ec --curve p256 --force
qrsign-cli keygen ec --curve P-384 --label "EC test"
```

`keygen ec` checks whether the loaded module advertises
`CKM_EC_KEY_PAIR_GEN`. The bundled 2026 module advertises it on the tested
HYP2003 token. Without `--force`, a module that does not advertise the mechanism
returns `ec_unsupported` and includes the advertised mechanism list.

`--force` deliberately tries the underlying EC call even when the mechanism is
not advertised. Older vendor modules or firmware may still return
`CKR_DEVICE_ERROR`; the CLI reports that as `ec_unsupported`. Use RSA when EC is
unavailable.

On the tested HYP2003 firmware **only P-256 works**: P-384 and P-521 key
generation fails with `CKR_ARGUMENTS_BAD`, and imported P-384/P-521 public keys
then fail `C_VerifyInit` with `CKR_GENERAL_ERROR`. ECDSA signatures use
locally computed hashes with raw `CKM_ECDSA`; the module advertises
`CKM_ECDSA_SHA256/384/512` but rejects them at `C_SignInit`.

### `keygen aes`

```bash
qrsign-cli keygen aes --label "CLI AES" --bits 256
qrsign-cli keygen aes --label "CLI AES" --bits 128 --id 0a0b --json
```

Generates a persistent AES key on the token with `CKM_AES_KEY_GEN` for
`encrypt`/`decrypt --mechanism aes-cbc-pad` (the working encryption path on
HYP2003 Linux). The key is created with `CKA_TOKEN=true`,
`CKA_PRIVATE=false`, and `CKA_SENSITIVE=true`, so encryption works
anonymously but the key value cannot be read out. Decryption of a persistent
AES key requires the user PIN on this module.

Options:

- `--label <LABEL>`: label for the key object, default `AES key`;
- `--id <HEX>`: explicit CKA_ID; omit to generate a random one;
- `--bits <BITS>`: `128` or `256`, default `256`;
- `--slot <SLOT>`, `--pin <PIN>`, `--json`.

The token caps persistent AES keys at 10. The result includes `id_hex`,
`key_type`, `key_bits`, `mechanism`, and an optional `memory_warning`.

### `keygen import-private`

```bash
qrsign-cli keygen import-private
```

This command exists to document the limitation. It always returns
`private_key_import_unsupported` with exit status `1`. The vendor firmware
rejects externally generated private keys with `CKR_TEMPLATE_INCONSISTENT`.
Only certificates can be imported onto the token.

### `keygen hmac`

```bash
qrsign-cli keygen hmac --label "HMAC key"
qrsign-cli keygen hmac --label "HMAC key" --bytes 64
qrsign-cli keygen hmac --label "HMAC key" --id 0a0b --json
```

Generates a persistent `CKK_GENERIC_SECRET` key on the token with
`CKM_GENERIC_SECRET_KEY_GEN` for token-side HMAC signing and verification. The
key value is generated on the token (`CKA_SENSITIVE=true`) and cannot be read
out; the CLI deliberately has no secret-key import command.

Options:

- `--label <LABEL>`: label for the key object, default `HMAC key`;
- `--id <HEX>`: explicit CKA_ID; omit to generate a random one (printed as
  `id_hex`);
- `--bytes <BYTES>`: key size in bytes, default `32`, accepted range `16`–`64`;
- `--slot <SLOT>`, `--pin <PIN>`, `--json`.

The bundled HYP2003 module advertises only `CKM_SHA_1_HMAC`, but live testing
(2026-12-26) shows `CKM_SHA256_HMAC` and `CKM_SHA384_HMAC` work too. Sign and
verify with `sign`/`verify --mechanism sha256-hmac` (primary),
`sha384-hmac`, or `sha1-hmac` (fallback).

### `sign`

```bash
qrsign-cli sign --key-id 01 --message "hello"
qrsign-cli sign --key-id 01 --message-file statement.txt
printf 'hello' | qrsign-cli sign --key-id 01
qrsign-cli sign --key-id 01 --message "hello" --signature-out hello.sig
qrsign-cli sign --key-id 01 --message "hello" --json
```

Options:

- `--key-id <HEX>`: required CKA_ID of the private key (or of the HMAC secret
  key for the `*-hmac` mechanisms);
- `--mechanism`: `sha256-rsa-pkcs` (default), `sha1-rsa-pkcs`,
  `sha384-rsa-pkcs`, `sha512-rsa-pkcs`, `sha256-ecdsa`, `sha384-ecdsa`,
  `sha512-ecdsa`, `sha256-hmac`, `sha384-hmac`, or `sha1-hmac`;
- `--message <TEXT>` or `--message-file <FILE>`; use `-` for stdin; if neither
  is given, read stdin;
- `--signature-out <FILE>`: write the raw signature bytes instead of base64;
- `--format <p1363|der>`: ECDSA signature encoding only (default `p1363`; the
  token natively emits P1363 `r||s`); rejected for RSA and HMAC;
- `--pin`, `--slot`, `--json`.

ECDSA (on HYP2003 only P-256 works; `sha256-ecdsa` is the matching
mechanism) is computed by hashing locally and calling the token's raw
`CKM_ECDSA`. HMAC mechanisms pass the raw message to the token and return the
MAC bytes with `signature_format: "raw"`; use `verify --key-id <HMAC key id>
--mechanism sha256-hmac --signature-file ... --pin` for HMAC verification
(HMAC verification requires a logged-in session; `--pubkey` is rejected).
`sha512-hmac` is not exposed: the HYP2003 token signs it correctly but its own
`C_Verify` rejects the 64-byte MAC.

By default the raw signature is emitted as base64 on stdout and diagnostic
metadata is written to stderr. This keeps the command pipe-friendly:

```bash
qrsign-cli sign --key-id 01 --message-file message.txt > signature.b64
base64 -d signature.b64 > signature.sig
```

Verify with the certificate's public key:

```bash
openssl x509 -in cert.pem -pubkey -noout > pub.pem
openssl dgst -sha256 -verify pub.pem -signature signature.sig message.txt
```

The CLI signs UTF-8 text. It is not a binary-signing tool.

### `verify`

```bash
qrsign-cli verify --key-id 01 --message "hello" --signature-file hello.sig
qrsign-cli verify --pubkey public-key.pem --message "hello" \
  --signature-file hello.sig --mechanism sha256-ecdsa --signature-format der
qrsign-cli verify --key-id 01 --message "hello" --signature-file mac.bin \
  --mechanism sha256-hmac --pin
qrsign-cli verify --key-id 01 --message-file msg.bin \
  --signature-file sig.bin --signature-format der --json
```

Verifies a raw signature/MAC file with a token key or an external
SubjectPublicKeyInfo. Successful verification prints the mechanism, key source,
message SHA-256, signature format/length, and `verified: true` in JSON. A
rejected signature exits non-zero (ECDSA returns `CKR_SIGNATURE_INVALID` →
`signature_invalid`; RSA validation failures surface as the token's
non-standard `CKR_GENERAL_ERROR` instead).

Options:

- `--key-id <HEX>` **or** `--pubkey <FILE>` (exactly one): a token key, or an
  external SPKI PEM/DER file loaded as a session-only object;
- `--mechanism`: `sha256-rsa-pkcs` (default), `sha1-rsa-pkcs`,
  `sha384-rsa-pkcs`, `sha512-rsa-pkcs`, `sha256-ecdsa`, `sha384-ecdsa`,
  `sha512-ecdsa`, `sha256-hmac`, `sha384-hmac`, or `sha1-hmac`;
- `--message <TEXT>` or `--message-file <FILE>`; use `-` for stdin; if neither
  is given, read stdin;
- `--signature-file <FILE>`: required file containing the raw signature/MAC
  bytes (not base64);
- `--signature-format <p1363|der>`: ECDSA only, default `p1363`; describes the
  encoding of the supplied signature file. Rejected for RSA and HMAC, whose
  formats are fixed (PKCS#1 v1.5 and raw MAC bytes);
- `--pin`, `--slot`, `--json`.

Token public-key verification needs no login; `--pubkey` verification is
session-local and needs no login either. HMAC verification needs the user PIN
(logged-in session) and rejects `--pubkey` with `invalid_verify_key`. For
ECDSA, the CLI hashes locally and calls raw `CKM_ECDSA`; for RSA-PKCS it calls
`CKM_SHA*_RSA_PKCS`; only P-256 works on HYP2003.

JSON shape: `{slot_id, key_source, key_id_hex, mechanism, message_sha256,
signature_format, signature_bytes, verified}`.

### `digest`

```bash
qrsign-cli digest --message "hello"
qrsign-cli digest --message-file payload.bin --json
printf 'hello' | qrsign-cli digest
```

Computes a hash on the token with `C_Digest`. Only `--mechanism sha256`
(default) is implemented on the HYP2003 firmware: `sha384` and `sha512` are
advertised by the module but fail at `C_DigestInit` with `CKR_GENERAL_ERROR`,
so the CLI rejects them locally with an `invalid_mechanism` error and a hint.
Output is lowercase hex on stdout (`digest_hex` in JSON).

A user PIN is required (`--pin` or `QRSIGN_PIN`) even though no key is
involved: the module rejects `C_DigestInit` from an anonymous session with
`CKR_USER_NOT_LOGGED_IN`. Input comes from `--message`, `--message-file`, or
stdin; raw binary input is allowed.

### `random`

```bash
qrsign-cli random
qrsign-cli random --length 16
qrsign-cli random --length 32 --out random.bin
qrsign-cli random --length 64 --json
```

Generates random bytes on the token with `C_GenerateRandom` (no PIN needed).
`--length` defaults to `32` and must be between `1` and `1024` bytes. The
default output is lowercase hex on stdout (`random_hex` and `length` in
JSON); `--out <FILE>` writes the raw bytes to a file instead.

### `encrypt`

```bash
qrsign-cli encrypt --key-id 01 --message "secret"
qrsign-cli encrypt --key-id 01 --message-file secret.bin
printf 'secret' | qrsign-cli encrypt --key-id 01
qrsign-cli encrypt --key-id 01 --message-file secret.bin --out secret.enc
qrsign-cli encrypt --key-id 01 --message "secret" --json
qrsign-cli encrypt --mechanism rsa-pkcs --key-id 01 --message "secret"
```

Encrypts with the selected token key. The default mechanism is `aes-cbc-pad`,
which uses a persistent AES secret key (see
[AES encryption](#aes-encryption-recommended-on-hyp2003-linux)). On HYP2003 it
works without a login; if `--pin`/`QRSIGN_PIN` is supplied the command logs in
first. Decryption of the same key still requires the PIN. The key is selected by
`--key-id`, the same CKA_ID that `objects` displays.

The `rsa-pkcs` mechanism uses a token RSA public key with `CKM_RSA_PKCS`
(PKCS#1 v1.5); only the public key object is used, so no login or PIN is
required. That path only works on modules that actually implement RSA
encryption — the HYP2003 Linux `libcastle` build does **not** — so pass
`--mechanism rsa-pkcs` only where RSA encryption is supported.

Options:

- `--key-id <HEX>`: required CKA_ID of the RSA public key or AES secret key;
- `--mechanism`: `aes-cbc-pad` (default) for token-backed AES encryption (see
  below) or `rsa-pkcs` on modules that implement RSA encryption;
- `--message <TEXT>` or `--message-file <FILE>`; use `-` for stdin; if neither
  is given, read stdin. `--message` is treated as UTF-8 bytes; `--message-file`
  and stdin are read as raw bytes;
- `--out <FILE>`: write the raw ciphertext bytes instead of base64 on stdout;
- `--slot`, `--json`.

By default the ciphertext is emitted as base64 on stdout and diagnostic
metadata is written to stderr:

```bash
qrsign-cli encrypt --key-id 01 --message-file secret.bin > secret.b64
base64 -d secret.b64 > secret.enc
```

### `decrypt`

```bash
qrsign-cli decrypt --key-id 01 --ciphertext "<BASE64>"
qrsign-cli decrypt --key-id 01 --ciphertext-file secret.enc
cat secret.enc | qrsign-cli decrypt --key-id 01
qrsign-cli decrypt --key-id 01 --ciphertext-file secret.enc --out secret.bin
QRSIGN_PIN='<TOKEN_USER_PIN>' qrsign-cli decrypt --key-id 01 --ciphertext-file secret.enc
qrsign-cli decrypt --mechanism rsa-pkcs --key-id 01 --ciphertext-file secret.enc --pin
```

Decrypts with the selected token key. The default mechanism is `aes-cbc-pad`,
which decrypts `IV || AES-CBC-PAD` data with a persistent AES secret key. On the
HYP2003 Linux module this **requires the user PIN**, even though the key has
`CKA_PRIVATE=false`: the vendor module rejects `C_DecryptInit` for `CKA_TOKEN`
keys in a public session. The CLI asks for the PIN (or reads `QRSIGN_PIN`) and
reports `login_required` if the module still refuses.

The `rsa-pkcs` mechanism decrypts a small payload with the token RSA private key
using `CKM_RSA_PKCS` (PKCS#1 v1.5). That is a private-key operation as well, so it
also needs the user PIN like `sign`.

Options:

- `--key-id <HEX>`: required CKA_ID of the RSA private key or AES secret key;
- `--mechanism`: `aes-cbc-pad` (default) or `rsa-pkcs`;
- `--ciphertext <BASE64>`: base64 ciphertext;
- `--ciphertext-file <FILE>`: raw ciphertext file; use `-` for stdin; if neither
  is given, read stdin as raw bytes;
- `--out <FILE>`: write the raw plaintext bytes instead of base64 on stdout;
- `--pin`, `--slot`, `--json`.

By default the plaintext is emitted as base64 on stdout and diagnostic metadata
is written to stderr. This avoids dumping binary plaintext to a terminal:

```bash
qrsign-cli decrypt --key-id 01 --ciphertext-file secret.enc > secret.b64
base64 -d secret.b64 > secret.out
```

### AES encryption (recommended on HYP2003 Linux)

Some vendor modules advertise `CKM_RSA_PKCS` for signing only and return
`CKR_GENERAL_ERROR` from `C_EncryptInit`; `CKM_RSA_PKCS_OAEP` is advertised
but not implemented (live-tested 2026-12-26: `C_EncryptInit` and
`C_DecryptInit` both return `CKR_MECHANISM_INVALID`), and the advertised
`CKM_SHA{256,384,512}_RSA_PKCS_PSS` signing mechanisms fail the same way.
If `pkcs11-tool -M` shows `RSA-PKCS` without `encrypt`/`decrypt`, use
token-backed AES instead. On the HYP2003 Linux module AES-CBC-PAD is real
hardware crypto.

Create a persistent AES key once (this needs the user PIN):

```bash
qrsign-cli keygen aes --label "qrsign AES" --bits 256
```

The command prints the new key's CKA_ID. Then encrypt and decrypt with
`--mechanism aes-cbc-pad`:

```bash
qrsign-cli encrypt --mechanism aes-cbc-pad --key-id <HEX> \
  --message-file secret.bin --out secret.enc
qrsign-cli decrypt --mechanism aes-cbc-pad --key-id <HEX> \
  --ciphertext-file secret.enc --out secret.out --pin
```

The key is created with `CKA_PRIVATE=false` and `CKA_SENSITIVE=true`, so its
value cannot be read out. Encryption with the key works without a login, but on
the HYP2003 Linux module **decryption of a persistent (`CKA_TOKEN`) key requires
the user PIN**. The module enforces this inside `C_DecryptInit` and misreports a
missing login as `CKR_SESSION_HANDLE_INVALID`; the CLI detects that and asks for
the PIN (or uses `QRSIGN_PIN`) before reporting a clear `login_required` error.
`decrypt --mechanism aes-cbc-pad` therefore behaves like `sign` and the RSA
decrypt path:

```bash
qrsign-cli decrypt --mechanism aes-cbc-pad --key-id <HEX> \
  --ciphertext-file secret.enc --out secret.out --pin
QRSIGN_PIN='<TOKEN_USER_PIN>' qrsign-cli decrypt --mechanism aes-cbc-pad \
  --key-id <HEX> --ciphertext-file secret.enc
```

The ciphertext is `IV || AES-256-CBC-PAD(plaintext)`: a fresh random 16-byte IV
is generated on the token and prepended, so the file is self-contained.
`encrypt_aes`/`decrypt_aes` use `C_EncryptUpdate`/`C_EncryptFinal` and
`C_DecryptUpdate`/`C_DecryptFinal` because this module's single-part AES decrypt
is unreliable.

Persistent AES keys consume one of a small, fixed set of token key slots. The
HYP2003 module allocates AES keys from `CKA_ID` range `0x0511`–`0x051A`, so a
token holds at most **10 persistent AES keys** regardless of free memory. Session
keys (used by the tests) do not consume a slot. Delete unused keys with the
vendor tooling before rotating; the CLI does not expose key destruction.

### RSA encryption limits and interoperability

`encrypt` and `decrypt` with `--mechanism rsa-pkcs` are deliberately
**small-payload** operations, and only work on modules that actually implement
RSA encryption. The HYP2003 Linux `libcastle` build is **not** one of them: it
advertises `CKM_RSA_PKCS` for sign/verify only and rejects `C_EncryptInit` with
`CKR_GENERAL_ERROR`. The CLI exposes `CKM_RSA_PKCS`, which uses PKCS#1 v1.5
padding. That padding costs 11 bytes, so the maximum plaintext for a module that
does support it is:

| Key size | Ciphertext size | Maximum plaintext |
| --- | --- | --- |
| RSA-1024 | 128 bytes | 117 bytes |
| RSA-2048 | 256 bytes | 245 bytes |

Larger payloads fail with `payload_too_large`. Ciphertext of the wrong length
fails with `invalid_ciphertext_length`, and malformed ciphertext fails with
`invalid_ciphertext`.

For bulk data on a module without RSA encryption, use the token-backed
`--mechanism aes-cbc-pad` workflow above. The CLI still does not implement an
RSA-wrapped hybrid scheme (`RSA` encrypting a symmetric key).

Interoperability with OpenSSL:

```bash
# 1. Export the token public key.
qrsign-cli key export --id 01 --out public-key.pem

# 2. Encrypt with OpenSSL using PKCS#1 v1.5 padding.
printf 'small secret' > secret.txt
openssl pkeyutl -encrypt -pubin -inkey public-key.pem \
  -pkeyopt rsa_padding_mode:pkcs1 -in secret.txt -out secret.enc

# 3. Decrypt on the token.
qrsign-cli decrypt --key-id 01 --ciphertext-file secret.enc --out secret.out
```

The reverse direction (encrypt on the token, decrypt with OpenSSL) is **not
possible**, because the token private key is non-extractable and there is no
private-key export command.

Security notes:

- PKCS#1 v1.5 is legacy padding. Use it for key wrapping or short secrets, not
  as a general-purpose encryption scheme.
- Decryption failures can reveal padding information if exposed as a network
  service. This CLI is a local tool and does not provide an oracle API.
- The command does not zeroize plaintext buffers in memory.
- Only the token's RSA keys can be used. The current key is RSA-2048, so the
  practical limit is 245 bytes.

### `pin change`

```bash
qrsign-cli pin change --role user
QRSIGN_OLD_PIN='<OLD>' QRSIGN_NEW_PIN='<NEW>' qrsign-cli pin change --role user
qrsign-cli pin change --old-pin '<OLD>' --new-pin '<NEW>'
```

Options:

- `--role user|so`, default `user`;
- `--old-pin <PIN>`, `--new-pin <PIN>`; if omitted, prompts securely;
- `--slot <SLOT>`, `--json`.

New PINs must be 8 to 255 characters, matching the token layer's validation.
This is a persistent token operation. A mistyped or forgotten new PIN can make
the token inaccessible. Use the secure prompt or environment variables and keep
a recovery plan.

### `pin info`

```bash
qrsign-cli pin info
qrsign-cli --json pin info
```

Reads the vendor PIN information through `EP_GetPinInfo`. This command does
**not** authenticate and does **not** need a PIN. It reports:

- the current token label, when `C_GetTokenInfo` can read it;
- the maximum and current SO PIN retry counter;
- the maximum and current user PIN retry counter;
- the raw vendor-defined PIN flags (`pin_flags` in JSON, plus `pin_flags_hex`).

The current counter is a vendor field, normally the number of attempts left.
It is not a standard PKCS#11 token flag. The vendor `AUX_PIN_INFO.pinflags`
value is intentionally shown as raw hex because the vendor header does not
document its bits. Do not interpret it as the standard `CK_TOKEN_INFO` flags.

This is a read-only diagnostic command, but the vendor module still owns the
token while the call runs. Stop other PKCS#11 clients if the token is busy.

### `token label`

```bash
qrsign-cli token label "My Token"
QRSIGN_SO_PIN='<SO>' qrsign-cli token label "My Token" --role so
qrsign-cli token label "My Token" --role user --pin '<USER>'
```

Options:

- `<LABEL>`: new token label, 1 to 32 UTF-8 bytes, with no embedded NUL;
  leading and trailing whitespace is trimmed;
- `--role user|so`, default `user`: PIN role used to authorize the change;
- `--pin <PIN>`: PIN for the selected role. If omitted, the command prompts;
  `QRSIGN_PIN` is used for the `user` role, and `QRSIGN_SO_PIN` is preferred
  for the `so` role (falling back to `QRSIGN_PIN`);
- `--slot <SLOT>`, `--json`.

This command calls the vendor auxiliary function `EP_SetTokenLabel`. It changes
only token metadata. It does **not** call `C_InitToken`, does not change either
PIN, and does not erase keys, certificates, or other token objects.

Use this command instead of `init` when you only need to rename the token.
`init` is destructive and requires `--confirm INITIALIZE`.

The label change is authorized by passing the selected role and PIN directly to
the vendor function. Both `user` and `so` are supported when the firmware allows
that role. If the user PIN is unavailable, try `--role so` with the SO PIN. The
command reads the label before and after the call and reports whether it
changed. Setting the same label is accepted and reported as unchanged.

This is a vendor extension, not a standard PKCS#11 operation. It depends on
`E_GetAuxFunctionList` and the module's auxiliary function table. A module that
does not export that symbol or does not implement `EP_SetTokenLabel` fails with
`vendor_extension_unsupported`.

### `token devinfo`

```bash
qrsign-cli token devinfo
qrsign-cli token devinfo --json
```

Calls the vendor `EP_GetDevInfo` auxiliary function and, when the firmware
populates the structure, reports the struct version, product type, frequency,
hardware version, ATR, date, serial number, and total user space.

On the tested HYP2003 firmware the function is a **stub**: it returns `CKR_OK`
without writing the `AUX_DEV_INFO` structure. Rather than print fabricated zero
fields, the command fails with:

```text
error[vendor_devinfo_unavailable]: EP_GetDevInfo returned CKR_OK without populating the device-info structure.
```

The command is read-only and takes only `--slot <SLOT>` and the global `--json`.

### `token timeout get`

```bash
qrsign-cli token timeout get
qrsign-cli token timeout get --json
```

Reads the token inactivity timeout through `EP_GetTokenTimeout` and reports it
in milliseconds and seconds. Read-only and needs no login. On the tested
firmware the default is `0` (no timeout).

### `token timeout set`

```bash
qrsign-cli token timeout set --seconds 60 --yes
qrsign-cli token timeout set --milliseconds 30000 --yes --json
qrsign-cli token timeout set --seconds 0 --yes    # disable / restore
```

Changes the token inactivity timeout through `EP_SetTokenTimeout`. Accepts
exactly one of `--seconds <N>` or `--milliseconds <MS>` (`0` is valid).

Even though the vendor write call itself accepts writes without login on the
tested firmware, this CLI deliberately requires an authenticated user PIN
session (`--pin`/`QRSIGN_PIN`/prompt) **and** `--yes`. Without `--yes` the
command fails with `confirmation_required`; without a PIN it fails with
`pin_required`. The result reports previous, requested, and actual timeout
values (read back after the write) and whether the value changed.

### `token state`

```bash
qrsign-cli token state
qrsign-cli token state --json
```

Reads the vendor token-state buffer through `EP_GetTokenState` (with
`bTimeout=true`, as the firmware requires). The buffer layout is undocumented,
so the output always includes the raw bytes and labels anything derived from
them as best-effort:

- `raw_hex`, `raw_len`
- `ascii_preview`, `utf8_text` (only when printable UTF-8), and
  `little_endian_u64` (only for an 8-byte buffer)
- `note` stating that the layout is undocumented

On the tested firmware the length query returns 8 bytes and the live value is
`0200000000000000` (little-endian `2`, from `Slot::IsTokenTimeout()`). The
command is read-only and needs no login.

### `init`

```bash
qrsign-cli init --confirm INITIALIZE
QRSIGN_SO_PIN='<SO>' QRSIGN_USER_PIN='<USER>' \
  qrsign-cli init --confirm INITIALIZE --label HYP2003
```

Options:

- `--confirm INITIALIZE`: required and case-sensitive;
- `--so-pin <PIN>`: current SO PIN. For a blank token this becomes the SO PIN;
  on an already initialized token `C_InitToken` does not change it;
- `--user-pin <PIN>`: new user PIN, applied with `C_InitPIN`;
- `--label <LABEL>`: new token label, default `HYP2003`;
- `--slot <SLOT>`, `--json`.

**Danger:** this calls `C_InitToken` and erases certificates, keys, private
objects, and the vendor object state. It requires the exact confirmation text in
addition to the SO and user PINs. Do not use it on a token whose contents you
need.

On an already initialized token, `--so-pin` must be the **current** SO PIN.
Passing a different value fails with `pin_incorrect`. To change the SO PIN,
initialize first and then run:

```bash
qrsign-cli pin change --role so --old-pin '<current>' --new-pin '<new>'
```

The vendor module may leave the security officer logged in after `C_InitToken`.
The CLI checks the post-initialization session state and continues with
`C_InitPIN` when that login is already active, instead of failing with
`CKR_USER_ALREADY_LOGGED_IN`. If `C_InitToken` succeeds but `C_InitPIN` fails,
the command reports `user_pin_init_failed`: the token has already been
reinitialized, but the new user PIN was not applied.

If the token is already erased and normal `C_InitToken` fails inside the vendor
module with `CKR_GENERAL_ERROR`, the existing vendor-only recovery path in
`../oemfiles/hyp2003/recover-lowlevel.py` may be required. Do not use OpenSC
write/erase commands on this token.

## PIN handling

Commands that need a login accept `--pin`, but the preferred options are:

1. omit `--pin` and let the CLI prompt with `rpassword` (no echo);
2. set `QRSIGN_PIN` in the environment;
3. use `--pin` only for controlled testing.

Passing a PIN with `--pin` may expose it in shell history, process listings, or
terminal scrollback. `init` uses `--so-pin` and `--user-pin` instead, with
`QRSIGN_SO_PIN` and `QRSIGN_USER_PIN` as the environment equivalents.

Environment variables:

| Variable | Used by |
| --- | --- |
| `QRSIGN_PIN` | User PIN for `objects`, `cert list`, `cert show`, `cert import`, `keygen rsa/ec/aes`, `keygen hmac`, `sign`, `verify` (when needed), `digest`, `object`, `data put/get/delete`, `token timeout set`, RSA and AES `decrypt`, AES `encrypt` (optional), and `token label --role user` |
| `QRSIGN_OLD_PIN` | Current PIN for `pin change` (falls back to `QRSIGN_PIN`) |
| `QRSIGN_NEW_PIN` | New PIN for `pin change`, and fallback for the new user PIN in `init` |
| `QRSIGN_SO_PIN` | Current SO PIN for `init` (or SO PIN for a blank token), and preferred SO PIN for `token label --role so` |
| `QRSIGN_USER_PIN` | New user PIN for `init` |
| `QRSIGN_PKCS11_MODULE` | PKCS#11 module path |

`pin info`, `token devinfo`, `token timeout get`, `token state`, `token
label` (with an explicit PIN), and `random` need no PIN. `token label` uses
`--pin` with the selected `--role`; it reads `QRSIGN_PIN` for `user` and
`QRSIGN_SO_PIN` (then `QRSIGN_PIN`) for `so`.

`token timeout set` always requires the user PIN (and `--yes`) even though the
vendor write call works without login on this firmware.

Optional PIN commands (`objects`, `cert list`, `cert show`, `data get`) do not
prompt when the PIN is omitted; they simply list or read public data. Set
`QRSIGN_PIN` or pass `--pin` when you want private-key visibility, matching, or
to read private data objects.

If the token rejects a PIN, stop after the first failure. Repeated wrong
attempts can lock the token. Use the vendor/PUK recovery procedure or the
recovery notes in `docs/pki-summary.md`; do not guess repeatedly.

## JSON output

Add `--json` globally:

```bash
qrsign-cli --json slots
qrsign-cli slots --json
```

Successful JSON is printed to stdout. Errors with `--json` are JSON on stderr
and still return a non-zero exit status:

```json
{
  "ok": false,
  "code": "module_not_found",
  "error": "No libcastle_v2.so.1.0.0 module was found.",
  "hint": "Pass --module, set QRSIGN_PKCS11_MODULE, or place the vendor library at ./vendor/libcastle_v2.so.1.0.0.",
  "details": null
}
```

The exact object shapes follow the serializable structs in `src/token.rs`:

| Command | JSON shape |
| --- | --- |
| `devices` | array of USB dongle objects |
| `info` | module status, USB array, slot array |
| `slots` | array of slot summaries |
| `objects` | object inventory with certificates, public keys, private keys, secret keys, data objects (`id_hex`, `label`, `application`, `value_len`), warnings |
| `object delete` | dry-run/result with exact object refs and `deleted` |
| `object set-label` | old/new label and the updated object ref |
| `data put` | `{slot_id, id_hex, label, application, value_bytes, private, replaced_existing, memory_estimate_bytes, memory_warning}` |
| `data get` | `{slot_id, id_hex, label, application, private, value_base64, value_bytes}` |
| `data delete` | `{slot_id, dry_run, objects, deleted}` |
| `curves` | array of `{name, oid, bits}` |
| `cert list` | certificate list with `pin_used` and warnings |
| `cert show` | `{pin_used, certificate}` |
| `cert import` | certificate import result |
| `keygen rsa/ec/aes/hmac` | key generation result |
| `sign` | signature result including `signature_base64`, `message_sha256`, mechanism, key ID |
| `encrypt` | encryption result including `ciphertext_base64`, `plaintext_bytes`, `ciphertext_bytes`, mechanism, key ID |
| `decrypt` | decryption result including `plaintext_base64`, `ciphertext_bytes`, `plaintext_bytes`, mechanism, key ID |
| `pin change` | PIN change result |
| `pin info` | vendor PIN retry counters, raw `pin_flags`, and `pin_flags_hex` |
| `token label` | old/new token label, role, and whether the label changed |
| `token devinfo` | device-info fields (or the `vendor_devinfo_unavailable` error) |
| `token timeout get` | `{slot_id, timeout_ms, timeout_seconds}` |
| `token timeout set` | `{slot_id, previous_timeout_ms/seconds, requested_timeout_ms/seconds, timeout_ms/seconds, changed}` |
| `token state` | `{slot_id, b_timeout, raw_len, raw_hex, ascii_preview, utf8_text, little_endian_u64, note}` |
| `init` | token initialization result |

`--json` and `--pem` cannot be combined for `cert show`.

## Errors and exit codes

Human-readable errors look like:

```text
error[pin_incorrect]: Logging in with the user PIN: The token rejected the PIN.
  hint: Check it before trying again; repeated wrong attempts can lock the token.
  details: Function::Login: PKCS11 error: ...
```

Common error codes include:

- `module_not_found`, `module_load_failed`
- `pin_required`, `pin_prompt_failed`, `pin_incorrect`, `pin_locked`,
  `pin_mismatch`, `pin_not_initialized`, `invalid_pin`, `invalid_pin_length`,
  `pin_expired`
- `login_required`, `token_not_present`, `already_logged_in`, `missing_pin`
- `mechanism_unsupported`, `invalid_mechanism`, `template_inconsistent`,
  `token_general_error`, `invalid_slot`, `invalid_message`, `empty_input`,
  `empty_message`
- `invalid_object_id`, `object_id_exists`, `object_not_found`,
  `object_ambiguous`, `object_selector_required`, `invalid_object_class`,
  `conflicting_selector`, `certificate_delete_requires_id`,
  `counterpart_ambiguous`
- `invalid_key_size`, `invalid_curve`, `ec_unsupported`,
  `unsupported_curve`, `unsupported_key_type`, `invalid_public_key`,
  `invalid_ec_point`, `invalid_pem`, `invalid_certificate`,
  `invalid_certificate_input`, `invalid_subject`, `invalid_validity`,
  `invalid_index`, `invalid_length`, `invalid_role`, `ec_params_missing`,
  `hash_curve_mismatch`, `key_type_mismatch`, `key_type_missing`,
  `key_usage_unsupported`, `unsupported_public_key`, `subject_required`
- `certificate_exists`, `certificate_not_found`, `certificate_ambiguous`,
  `certificate_empty`, `certificate_not_parsed`, `certificate_build_failed`,
  `csr_build_failed`, `pki_build_failed`, `public_key_export_failed`
- `private_key_import_unsupported`, `key_not_found`, `public_key_not_found`,
  `missing_public_key`, `matching_key_not_found`
- `data_object_not_found`, `data_object_exists`, `data_object_ambiguous`,
  `data_object_id_conflict`, `data_selector_required`,
  `invalid_application`, `application_too_long`, `insufficient_token_memory`,
  `data_value_unavailable`
- `invalid_timeout`, `conflicting_timeout`, `timeout_required`
- `vendor_devinfo_unavailable`
- `empty_plaintext`, `empty_ciphertext`, `empty_signature`,
  `payload_too_large`, `invalid_ciphertext`, `invalid_ciphertext_length`,
  `data_length_invalid`, `key_type_inconsistent`, `invalid_verify_key`,
  `invalid_signature`, `invalid_signature_format`
- `confirmation_required`, `conflicting_output`, `conflicting_format`
- `user_pin_init_failed` when `C_InitToken` completed but `C_InitPIN` did not
- `vendor_module_load_failed`, `vendor_extension_unsupported`,
  `vendor_extension_failed`, `vendor_extension_error`, `vendor_arguments_bad`
- `invalid_token_label`, `label_required`, `label_too_long`
- `file_read_error`, `file_write_error`, `stdin_read_error`

Exit statuses:

| Status | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Operational/token/validation error |
| `2` | Command-line usage error from clap |
| `141` | Normal Unix SIGPIPE termination when a downstream pipeline closes (for example `... | head`); the CLI does not panic |

The CLI restores the default `SIGPIPE` disposition before producing output,
including after the vendor module has been loaded, so piping into tools such as
`head` does not produce a Rust panic.

## Certificate and key limitations

- The token's private keys are sensitive/non-extractable. There is no export
  command and no attempt to read private-key material.
- Private-key import is unsupported by the firmware. Generate the keypair on the
  token, create a CSR for that public key, and import the issued certificate.
- EC key generation requires the loaded module to advertise
  `CKM_EC_KEY_PAIR_GEN`. The bundled 2026 module supports it on the tested
  HYP2003 token; use `slots` to confirm on other firmware.
- RSA key generation supports 1024- and 2048-bit keys on this token.
- The RSA `encrypt`/`decrypt` path uses `CKM_RSA_PKCS` and is limited to
  `key_bytes - 11` plaintext bytes (117 bytes for RSA-1024, 245 for RSA-2048).
  It is for small secrets and key wrapping, not file encryption, and it does not
  work on the HYP2003 Linux module (RSA encryption is not implemented there).
- The AES `encrypt`/`decrypt` path uses `CKM_AES_CBC_PAD` and handles arbitrary
  lengths. Persistent AES keys are capped at 10 per token, and decryption needs
  the user PIN on HYP2003.
- Certificates can be imported as PEM, base64 DER, or raw DER.
- Without a PIN, certificate listing is public and private-key matching is not
  checked. This is reported explicitly so it is not confused with “no key”.
- Object deletion is intentionally narrow (`object delete` and `data delete`):
  each selects one object by `--id` or `--label`, refuses ambiguous matches,
  shows the exact class/CKA_ID/label references, supports `--dry-run`, and
  requires `--yes` to delete. `object delete --pair` is an explicit opt-in for
  removing a matching public/private keypair together. The baseline token
  contents should not be deleted casually.
- `CKO_DATA` storage is allocated in coarse 1 KiB chunks (about 1.5 KiB per
  object including overhead). `data put` warns above 1 KiB, estimates memory,
  and refuses values that exceed the reported free public memory. The module
  does not enforce data-object uniqueness, so the CLI enforces
  `(label, application)` uniqueness client-side.
- `CKO_DATA` objects stored with `--public` (`CKA_PRIVATE=false`) are readable
  (and on this module writable) without login. Use the default private mode for
  sensitive or integrity-sensitive data. `CKA_VALUE_LEN` is not readable for
  `CKO_DATA` on this module, so `objects --class data` shows `value_len: null`;
  use `data get` to learn the actual byte count.
- `token devinfo` cannot return real device metadata on the tested firmware
  because `EP_GetDevInfo` is a stub that leaves the buffer untouched; the
  command reports `vendor_devinfo_unavailable` instead of fabricated zeros.
  `token state` interprets an undocumented 8-byte buffer, so treat its derived
  fields as best-effort hints and rely on `raw_hex`.

## Vendor extension notes

`pin info`, `token label`, `token timeout get/set`, `token state`, and
`token devinfo` use the Feitian/HYP2003 vendor auxiliary API rather than
standard PKCS#11. The CLI loads the module's `E_GetAuxFunctionList` symbol,
reads the packed auxiliary function table, and calls:

| Index | Function | CLI command |
| ---: | --- | --- |
| 1 | `EP_SetTokenLabel` | `token label` |
| 2 | `EP_GetPinInfo` | `pin info` |
| 5 | `EP_SetTokenTimeout` | `token timeout set` |
| 6 | `EP_GetTokenTimeout` | `token timeout get` |
| 7 | `EP_GetTokenState` | `token state` |
| 9 | `EP_GetDevInfo` | `token devinfo` |

The function-table layout is packed: a two-byte `CK_VERSION` followed by the
function pointers. The CLI reads the unaligned pointers using the vendor header
layout (`AUX_FUNC_LIST`). The `AUX_PIN_INFO` result is also packed: four one-byte
retry fields followed by the platform-sized `CK_FLAGS pinflags`.

These interfaces are vendor-specific and may vary by firmware or module build.
They are not a replacement for the standard PKCS#11 calls used by the rest of
the CLI. On the tested firmware the auxiliary table is version 1.0 and exposes
indices 0–9 and 14–19. The CLI intentionally does **not** expose the
destructive or foot-gun entries: low-level private-object initialization
(index 0), blanking the token (8), InterPass (10–13), raw APDU passthrough
(14–16), wait-for-slot-event (3), or combo-certificate parsing (4).

`EP_GetDevInfo` (9) is a stub on the tested firmware: it returns `CKR_OK` and
leaves every `AUX_DEV_INFO` field untouched. The CLI detects that and reports
`vendor_devinfo_unavailable`; the parser is retained for firmware builds that
populate the structure.

`EP_GetTokenState` (7) requires `bTimeout=true` (`false` returns `0x7`
`vendor_arguments_bad`) and uses a two-step length query: a zero-length request
reports the required length (8 on the tested firmware) with
`CKR_BUFFER_TOO_SMALL` (`0x150`), then an 8-byte buffer returns the raw state.
The buffer layout is undocumented, so `token state` prints `raw_hex` plus
clearly labeled best-effort interpretations.

`EP_SetTokenTimeout` (5) accepts writes without login on the tested firmware,
but the CLI deliberately requires an authenticated user PIN plus `--yes`.

If a vendor call fails, the error includes the raw return code in `details`. Do
not retry a rejected PIN blindly; run `pin info` first. If the module lacks the
symbol or function table entry, the CLI returns `vendor_extension_unsupported`
and the standard commands still work.

## Security notes

- Prefer the secure PIN prompt or `QRSIGN_PIN`.
- Do not bind this CLI behind a network service or wrap it in an unauthenticated
  web endpoint.
- Do not run `init` or `pin change` on a token whose contents or PIN you cannot
  recover.
- Do not use OpenSC `pkcs15-init`, erase commands, or other OpenSC write/erase
  operations on this token. The vendor filesystem was previously damaged that
  way and recovered with a vendor-only low-level initialization path.
- The bundled vendor module is included for local development. Check its
  redistribution/license terms before publishing a release or container image
  containing it.

## Project layout

```text
qrsign-cli/
├── Cargo.toml
├── Cargo.lock
├── README.md
├── .gitignore
├── src/
│   ├── main.rs      CLI commands, clap definitions, output, PIN/module handling
│   ├── error.rs     CLI error type and PKCS#11 error mapping
│   ├── token.rs     PKCS#11 operations, vendor aux helpers, catalog, data objects
│   ├── cert.rs      X.509/PEM/base64/DER helpers
│   ├── pubkey.rs    SubjectPublicKeyInfo/DER public-key encoding helpers
│   ├── sigfmt.rs    P1363 <-> DER signature conversion helpers
│   ├── tlv.rs       Minimal DER TLV helpers
│   ├── x509.rs      Pure-Rust X.509 certificate/CSR construction
│   └── usb.rs       Linux sysfs Feitian/Hypersecu detection
├── tests/
│   ├── common/mod.rs      Software/hardware harness helpers
│   ├── hardware.rs        Live hardware suite (QRSIGN_HW_TESTS=1)
│   ├── aes_multipart.rs   Ignored hardware test: session-key AES round trip
│   └── *_spike.rs         Investigation spikes retained for re-runs
└── vendor/
    ├── libcastle_v2.so.1.0.0              Bundled Linux PKCS#11 module
    ├── HYP2003-Linux-x86_64-FIPS140-3.zip FIPS build (same capability)
    └── HYP2003csp11IND64.dll              Windows PKCS#11 DLL (not used on Linux)
```

The Windows DLL implements RSA encrypt/decrypt, but it needs WinSCard and the
Windows token driver, so the Linux CLI does not load it. PC/SC on the test host
did not expose the token's CCID interface either.

### Dependencies

- `clap` 4.5 with derive: command definitions and help
- `rpassword` 7.3: no-echo PIN prompts
- `cryptoki` 0.12.1: PKCS#11 bindings
- `x509-parser` 0.18.1: certificate parsing
- `base64` 0.23.1, `hex` 0.4.3, `sha2` 0.11.1
- `serde`/`serde_json` for JSON output
- `chrono` for certificate validity formatting
- `libc` for the Unix SIGPIPE reset and the vendor auxiliary loader
  (`dlopen`/`dlsym`)

The web-only dependencies axum, tokio, and tower-http are intentionally absent.

## Development checks

```bash
cargo fmt --check
cargo build
cargo clippy --all-targets
```

Useful smoke tests that do not modify the token:

```bash
./target/debug/qrsign-cli --help
./target/debug/qrsign-cli devices
./target/debug/qrsign-cli info
./target/debug/qrsign-cli slots
./target/debug/qrsign-cli objects
./target/debug/qrsign-cli curves
./target/debug/qrsign-cli cert list
./target/debug/qrsign-cli cert show --index 1 --pem
```

## Tested behavior

During development the CLI was exercised against a Feitian ePass2003/HYP2003
token using the vendor module. Verified operations included:

- module discovery, `devices`, `info`, `slots`, and `curves`;
- object inventory with and without a PIN;
- certificate listing, detail display, PEM output, DER output, and JSON output;
- RSA-1024 key generation with a temporary CKA_ID;
- certificate import from PEM, raw DER, and stdin;
- duplicate-CKA_ID conflict and invalid key-size/curve errors;
- EC unsupported and forced-EC error reporting;
- private-key import explanation;
- SHA256-RSA-PKCS signing, with the signature verified by OpenSSL;
- AES `CKM_AES_CBC_PAD` key generation, encrypt/decrypt round trips
  (multipart `EncryptUpdate`/`Final` and `DecryptUpdate`/`Final`), base64 and raw
  file paths, JSON output, and wrong-length ciphertext rejection;
- confirmed the HYP2003 Linux module does not implement RSA encryption
  (`C_EncryptInit`/`C_DecryptInit` are rejected), so `--mechanism rsa-pkcs` is
  documented as unsupported there;
- confirmed a persistent AES key rejects `C_DecryptInit` with
  `CKR_SESSION_HANDLE_INVALID` until the session is logged in, and that supplying
  the user PIN makes the same key decrypt successfully;
- `pin info` with human and JSON output, including the vendor retry counters and
  raw `pin_flags`;
- `token label` with `--role so`, including a real rename and a restore to the
  original label, confirming that keys and certificates were not erased;
- `data put/get/delete`: a 1200-byte binary value (including NUL and `0xFF`)
  round-tripped byte-exact, duplicate `(label, application)` rejection,
  `--replace` updating value and `CKA_PRIVATE` in place while preserving
  `CKA_ID`, anonymous reads of public data, private data requiring login,
  `--out` raw writes, and `delete` dry-run/`--yes` safeguards with full
  cleanup;
- `token devinfo` returning the honest `vendor_devinfo_unavailable` error
  against the stub `EP_GetDevInfo`;
- `token timeout get/set` with no-pin reads, `confirmation_required` without
  `--yes`, `pin_required` without a PIN, a live change via both `--seconds`
  and `--milliseconds`, read-back verification, and restoration of the
  original timeout;
- `token state` reading the 8-byte buffer as raw hex with best-effort
  interpretations and `bTimeout=true`;
- object delete/relabel safety (`--dry-run`, `--yes`, ambiguous-match refusal,
  pair opt-in), ECDSA P-256 signing/verification and OpenSSL interop, HMAC
  SHA-1/256/384, SHA-256 digest, random bytes, and the three-state
  `capabilities` report (13 live hardware tests, all restoring the token to
  baseline).

Temporary test objects were removed after the key-generation/import/signing
checks. The token's PIN is intentionally not recorded in this repository.

## Troubleshooting

### Module not found

```text
error[module_not_found]: No libcastle_v2.so.1.0.0 module was found.
```

Pass `--module`, set `QRSIGN_PKCS11_MODULE`, or place the vendor library at
`qrsign-cli/vendor/libcastle_v2.so.1.0.0`.

### USB dongle not listed

`devices` reads `/sys/bus/usb/devices` and looks for vendor ID `096e`
(Feitian) or `2ccf` (Hypersecu). Inside a container the sysfs view or USB
permissions may be incomplete. Check the host with `lsusb` and confirm the
device is present as `096e:080a` or `2ccf:080a`.

### `CKR_GENERAL_ERROR` or an erased/uninitialized token

The vendor module can return `CKR_GENERAL_ERROR` when the token is erased,
uninitialized, or not recognized by the vendor firmware. Normal `C_InitToken`
may fail inside the vendor driver in that state. Use the vendor-only recovery
path described in the repository documentation and
`../oemfiles/hyp2003/recover-lowlevel.py`; do not use OpenSC write/erase commands.

### PIN rejected

Stop after the first rejection. Repeated wrong PIN attempts can lock the token.
Run `qrsign-cli pin info` to see the vendor retry counters and the raw
`pin_flags` value, then verify the PIN with the vendor tooling or the known-good
recovery notes before trying again.

### Vendor extension unsupported

```text
error[vendor_extension_unsupported]: The loaded PKCS#11 module does not export E_GetAuxFunctionList.
```

`pin info`, `token label`, `token timeout`, `token state`, and `token devinfo`
require the Feitian/HYP2003 vendor module. Check that `--module` points to
`libcastle_v2.so.1.0.0`, not an OpenSC or other PKCS#11 module. Older module
builds may lack these auxiliary functions; the standard token, certificate,
key, data-object, signing, and PIN commands still work without them.

### `vendor_devinfo_unavailable`

On the tested HYP2003 firmware `EP_GetDevInfo` is a stub that returns `CKR_OK`
without writing the `AUX_DEV_INFO` structure. `token devinfo` therefore fails
with `vendor_devinfo_unavailable` rather than report zeros. This is a firmware
limitation, not a module-loading or PIN error; `token timeout get`, `token
state`, and `pin info` still return live values.

### Data object errors

- `data_object_not_found`: check `objects --class data`; if no PIN was supplied,
  private data objects are invisible (the error hint mentions login).
- `data_object_ambiguous`: several objects share the label; add
  `--application <TEXT>` or select with `--id <HEX>`.
- `data_object_exists` / `data_object_id_conflict`: the label+application or
  explicit `CKA_ID` is already in use. Use `--replace` (preserving `CKA_ID`) or
  choose another identity.
- `insufficient_token_memory`: the conservative estimate exceeds reported free
  public memory; delete unused objects or store a smaller value.
- `confirmation_required` on `data delete`: review the exact object with
  `--dry-run`, then rerun with `--yes`.

### Encryption payload rejected

```text
error[payload_too_large]: The payload is 300 bytes, but a 2048-bit RSA key can
encrypt at most 245 bytes with PKCS#1 v1.5.
```

RSA with PKCS#1 v1.5 cannot encrypt arbitrary-size data. Encrypt a symmetric key
or a short secret instead, and use that key for the bulk data. On the HYP2003
Linux module RSA encryption is not implemented at all, so even a short payload
fails; use `--mechanism aes-cbc-pad` there. `decrypt` also rejects ciphertext
that is not exactly the key size with `invalid_ciphertext_length`, and malformed
base64 or ciphertext with `invalid_ciphertext`.

### AES decryption reports login_required / CKR_SESSION_HANDLE_INVALID

Decrypting a persistent (`CKA_TOKEN`) AES key on HYP2003 requires the user PIN.
The vendor module rejects `C_DecryptInit` in a public session and reports
`CKR_SESSION_HANDLE_INVALID` (`0xb3`), which looks like a bad session handle but
really means "not logged in". Supply `--pin` or `QRSIGN_PIN`, or let the command
prompt. Encryption with the same key does not need a login.

### Device is busy

Only one process should drive the vendor token at a time. Stop any running web
app, vendor manager, OpenSC/PC/SC service, or other PKCS#11 client that may have
claimed the dongle, then unplug/replug it if necessary.
