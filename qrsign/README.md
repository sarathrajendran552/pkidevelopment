# qrsign

A small local web application for a Feitian ePass2003 / Hypersecu HYP2003 PKI
dongle. It talks directly to the vendor PKCS#11 module (`libcastle_v2.so.1.0.0`)
and exposes the operations that actually work on this token:

- detect the USB dongle and enumerate PKCS#11 slots/token flags
- list certificates, public keys, and private-key metadata
- view, copy, and download X.509 certificates
- generate RSA-1024/RSA-2048 keypairs on the token
- try EC key generation (with a clear unsupported result unless forced)
- import certificates and match them to an existing token key by CKA_ID or RSA modulus
- sign statements with a token private key
- change the user or SO PIN
- initialize the token through `C_InitToken` behind an exact confirmation guard

The UI is plain HTML/CSS/JavaScript and has no external frontend dependencies.
The server is Rust + axum and listens on `http://127.0.0.1:5050/` by default.

## Status

This build was tested against the recovered HYP2003 at slot `1`:

| Item | Value |
| --- | --- |
| Token label | `HYP2003` |
| Token serial | `2A2602248016801C` |
| Slot | `1` (`Slot 0 (0x1)` in `pkcs11-tool` output) |
| Active key | RSA-2048, label `Test User`, CKA_ID `01` |
| Active certificate | `Local Test (not a DSC)`, CKA_ID `01` |
| Private key | sensitive, always sensitive, never extractable |

The SHA256-RSA-PKCS signature produced through the UI was verified with
OpenSSL using the certificate's public key.

The certificate is a local self-signed test certificate. It is **not** a legal
Digital Signature Certificate (DSC).

## Requirements

- Linux with the dongle attached (`096e:080a`)
- Rust/Cargo (edition 2024)
- The vendor module. A copy is bundled at
  `vendor/libcastle_v2.so.1.0.0`; the system copy is normally
  `/usr/lib/libcastle_v2.so.1.0.0`.

Use the vendor module, not OpenSC's PKCS#15 stack. This token stores a Feitian
`ENTERSAFE-ESPK` / mscp containers filesystem, not a PKCS#15 filesystem.

## Run

```bash
cd qrsign
cargo run
# open http://127.0.0.1:5050/
```

Explicit module and bind address:

```bash
cargo run -- \
  --module /usr/lib/libcastle_v2.so.1.0.0 \
  --bind 127.0.0.1:5050
```

Module discovery order:

1. `--module <path>`
2. `QRSIGN_PKCS11_MODULE`
3. `./vendor/libcastle_v2.so.1.0.0`
4. `$CARGO_MANIFEST_DIR/vendor/libcastle_v2.so.1.0.0`
5. `/usr/lib/libcastle_v2.so.1.0.0`
6. the vendor copies in `../token-sign-web/vendor/` and `../hyp2003/`

Useful environment variables:

| Variable | Meaning |
| --- | --- |
| `QRSIGN_PKCS11_MODULE` | PKCS#11 module path |
| `QRSIGN_STATIC_DIR` | UI directory (defaults to `static/`) |
| `RUST_LOG` | Log filter, e.g. `qrsign=debug,tower_http=info` |

## Security notes

- The default bind is `127.0.0.1:5050`. qrsign has no authentication layer
  besides the token PIN; do not bind it to a public or untrusted network
  interface.
- The PIN is sent to the local server in a POST body over loopback HTTP. It is
  never copied into a URL, cookie, local storage, or log.
- Private keys are non-extractable and there is intentionally no key export or
  private-key import endpoint.
- Token initialization is destructive. qrsign requires the exact text
  `INITIALIZE`, the SO PIN, and a new user PIN before calling `C_InitToken`.

## Using the browser UI

1. Plug in the dongle and open <http://127.0.0.1:5050/>.
2. Enter the token **user PIN** in the toolbar and click **Load token**.
   Public certificates and public keys can be listed without a PIN; private keys
   require a login.
3. **Certificates** shows the parsed X.509 metadata and the PEM/DER downloads.
   A certificate with a matching private key can be used directly for signing.
4. **Keys** lists private/public keys and generates RSA keypairs. Generating a
   new RSA key creates a new keypair only; issue or import a certificate for its
   public key separately.
5. **Import** accepts PEM or base64 DER certificates. If CKA_ID is blank, the
   server tries to match the certificate's RSA public key to an on-token public
   key. Importing a private key is intentionally rejected by the firmware.
6. **Sign** signs a statement with a private key. The signature is PKCS#1 v1.5
   and can be verified with the certificate's public key.
7. **Initialize / PIN** changes a PIN or calls `C_InitToken`. Initialization is
   destructive and requires typing `INITIALIZE`.

The PIN is held only in the page's input element and in the request body. It is
not put in a URL, local storage, a cookie, or a log. The server also never logs
request bodies or PINs.

## API

All responses are JSON with `"ok": true` on success. Errors are JSON with
`"ok": false`, `"code"`, `"error"`, and optional `"hint"`/`"details"`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/health` | server and module status |
| GET | `/api/devices` | USB dongles and PKCS#11 slots |
| GET | `/api/slots` | slots only |
| GET | `/api/slots/{slot}` | one slot |
| GET | `/api/curves` | EC curves exposed by the UI |
| POST | `/api/slots/{slot}/objects` | certificates and key inventory |
| POST | `/api/slots/{slot}/certificates` | certificates only |
| POST | `/api/slots/{slot}/keys/rsa` | generate an on-token RSA keypair |
| POST | `/api/slots/{slot}/keys/ec` | attempt EC key generation |
| POST | `/api/slots/{slot}/keys/import` | explains the private-key import limitation |
| POST | `/api/slots/{slot}/certificates/import` | import a certificate |
| POST | `/api/slots/{slot}/sign` | sign with a private key |
| POST | `/api/slots/{slot}/pin/change` | change user/SO PIN |
| POST | `/api/slots/{slot}/init` | destructive `C_InitToken` |

The list endpoints take a JSON body such as `{"pin":"…"}`. With no PIN they
return public objects only.

Example: generate and sign

```bash
curl -s -X POST http://127.0.0.1:5050/api/slots/1/keys/rsa \
  -H 'Content-Type: application/json' \
  -d '{"pin":"YOUR_USER_PIN","label":"Demo key","key_bits":2048}'

curl -s -X POST http://127.0.0.1:5050/api/slots/1/sign \
  -H 'Content-Type: application/json' \
  -d '{"pin":"YOUR_USER_PIN","key_id":"01","message":"hello","mechanism":"SHA256-RSA-PKCS"}'
```

## Token-specific limitations

### EC key generation

The vendor module advertises RSA key generation but **not**
`CKM_EC_KEY_PAIR_GEN`:

```text
CKM_RSA_PKCS_KEY_PAIR_GEN, CKM_RSA_PKCS, CKM_RSA_X_509,
CKM_SHA1_RSA_PKCS, CKM_SHA256_RSA_PKCS, CKM_SHA384_RSA_PKCS,
CKM_SHA512_RSA_PKCS, ...
```

qrsign returns HTTP 422 with code `ec_unsupported` and the mechanism list. The
UI has a **force attempt** checkbox for deliberately trying the underlying call
anyway. On this token a forced P-256 attempt returned `CKR_DEVICE_ERROR` and
created no key objects; qrsign reports that as `ec_unsupported` with the
mechanism explanation.

### Private-key import

The token rejects externally generated private keys with
`CKR_TEMPLATE_INCONSISTENT`. Only certificates can be imported. To use a CA
certificate with an existing token key:

1. Generate the keypair on the token, or use the existing CKA_ID `01`.
2. Create a CSR for the token public key.
3. Import the issued certificate with the matching CKA_ID.

### Destructive operations

Do **not** use OpenSC `pkcs15-init`, `open-sc erase`, or other OpenSC write/erase
commands on this token. The vendor filesystem was previously removed this way
and recovered with the vendor-only low-level initialization path.

qrsign's initialize endpoint calls `C_InitToken`, which erases keys,
certificates, and vendor objects. It requires the exact confirmation text
`INITIALIZE` in addition to the SO PIN and new user PIN. Do not use it on a token
whose contents you need.

If the token is already erased and `C_GetTokenInfo` fails with
`CKR_GENERAL_ERROR`, normal `C_InitToken` may fail inside the vendor module's
`Slot::CheckUpdate()`. Use the recovery path in
`../hyp2003/recover-lowlevel.py` (vendor `E_LowLevelPKIInitToken` →
`CToken2003::PkiInit`) and then reload the module/application.

## Architecture

```text
src/main.rs    CLI, module discovery, axum router, static file serving
src/api.rs     HTTP handlers, request bodies, blocking PKCS#11 calls
src/token.rs   PKCS#11 session wrapper, key/cert/sign/PIN/init operations
src/cert.rs    PEM/base64 DER decoding and X.509 metadata
src/usb.rs     sysfs USB dongle detection (096e:080a)
src/error.rs   PKCS#11 error mapping and JSON error responses
static/        browser UI (no build step)
vendor/        bundled vendor PKCS#11 module
```

All PKCS#11 work runs on `spawn_blocking` tasks and is serialized with a mutex;
the vendor module and the physical token are not safe to drive concurrently from
many sessions.

## Development checks

```bash
cargo fmt --check
cargo build
node --check static/app.js
```

The UI was also exercised with a jsdom smoke test that loaded the page against
the live token, logged in with the user PIN, rendered the certificate and key
inventory, checked the EC/private-key limitation messages, signed a statement,
and verified the resulting signature with OpenSSL.
