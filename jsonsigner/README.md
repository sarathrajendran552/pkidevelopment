# JSONsigner

A local Rust service that signs JSON payloads with a Feitian ePass2003 /
Hypersecu HYP2003 PKI token. It serves both the **signing popup UI** and a small
**JSON API** on `127.0.0.1:5050`.

The token, certificate and error-handling code is vendored under
[`src/pki/`](src/pki/) (copied from `qrsign-cli`) and the vendor PKCS#11 module
is bundled in [`vendor/`](vendor/). This project builds and runs on its own and
has no path dependency on another repository. It does not shell out to
`pkcs11-tool`; it drives the vendor PKCS#11 module directly through `cryptoki`.

```text
POST /api/sign
{ "payload": { ... }, "pin": "...", "key_id": "01" }

=> {
     "d": { ... },              // original payload
     "t": 1794230400,           // POSIX time in seconds
     "s": "BASE64_SIGNATURE"    // RSA PKCS#1 v1.5 SHA-256 signature
   }
```

---

## Why the popup is served by the signer

The PIN is the sensitive value. If the caller's page served the popup, any
JavaScript on that page could read the PIN. This service serves `/sign` from
its own origin (`http://127.0.0.1:5050`), so the PIN is typed into a document
owned by the signer. The browser's same-origin policy keeps the caller from
reading that document.

The flow is:

```text
  Browser tab: JSONsigntester (6060)          Popup: JSONsigner (5050)
  ─────────────────────────────────           ────────────────────────
  1. user clicks "Sign JSON"
  2. window.open("http://127.0.0.1:5050/sign")
  3.                                         popup posts "jsonsigner:ready"
  4. tab posts {payload} via postMessage ──▶
  5.                                         shows payload, keys, PIN input
  6.                                         POST /api/sign (same origin)
  7.                                         token signs
  8. tab receives {envelope} ◀────────────── postMessage("jsonsigner:result")
  9. tab displays the signed JSON
```

The caller (6060) never sees the PIN. It only receives the signed envelope.
The popup never trusts an arbitrary origin: it replies to the origin that sent
the request, and the test client checks that the result came from the signer
origin.

---

## Requirements

- Linux — the vendor module talks to the token over USB (`libusb`).
- Rust 1.85+ / Cargo with edition-2024 support.
- The Feitian/HYP2003 vendor PKCS#11 module
  (`libcastle_v2.so.1.0.0`). A copy is bundled at `vendor/`.
- USB access to the token (`096e:080a`). A udev `uaccess` rule or an
  appropriate group membership is normally required.
- An initialized token with a signing keypair and a user PIN.

Do **not** run `pcscd`/OpenSC against the same token at the same time. The
vendor module drives the USB device directly. Do not use OpenSC
`pkcs15-init`/erase commands on this token.

---

## Build

```bash
cd jsonsigner
cargo build --release
```

The debug build used during development is also available with `cargo build`.

## Run

```bash
cd jsonsigner
cargo run --release
```

or, after building:

```bash
./target/release/jsonsigner
```

Default startup:

```text
jsonsigner 0.1.0
  URL:    http://127.0.0.1:5050/
  Popup:  http://127.0.0.1:5050/sign
  Slot:   1
  Module: /path/to/jsonsigner/vendor/libcastle_v2.so.1.0.0
  Press Ctrl+C to stop.
```

Open <http://127.0.0.1:5050/> for a small service page, or
<http://127.0.0.1:5050/sign> to open the signing popup directly.

### Configuration

| Option | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `--bind <ADDR>` | `JSONSIGNER_BIND` | `127.0.0.1:5050` | Listen address |
| `--module <PATH>` | `QRSIGN_PKCS11_MODULE` | auto-discover | Vendor PKCS#11 module |
| `--slot <SLOT>` | `JSONSIGNER_SLOT` | `1` | PKCS#11 slot |

Module discovery order:

1. `--module`
2. `QRSIGN_PKCS11_MODULE`
3. `./vendor/libcastle_v2.so.1.0.0`
4. `$CARGO_MANIFEST_DIR/vendor/libcastle_v2.so.1.0.0`
5. `/usr/lib/libcastle_v2.so.1.0.0`

Example:

```bash
QRSIGN_PKCS11_MODULE=/usr/lib/libcastle_v2.so.1.0.0 \
  ./target/release/jsonsigner --bind 127.0.0.1:5050 --slot 1
```

---

## API

### `GET /api/health`

```bash
curl -s http://127.0.0.1:5050/api/health | python3 -m json.tool
```

```json
{
  "ok": true,
  "name": "jsonsigner",
  "version": "0.1.0",
  "slot": 1,
  "module_loaded": true,
  "module_path": "/.../jsonsigner/vendor/libcastle_v2.so.1.0.0",
  "module_error": null,
  "uptime_seconds": 42
}
```

The server starts even when the module or token is unavailable, so the popup
can show a useful error. Signing endpoints then return `503`.

### `GET /api/keys`

Lists the public signing identities visible without a PIN. Public-key objects
provide the CKA_ID, label, type and size. Certificates provide the subject,
issuer and expiry. Private-key visibility is not required for this endpoint.

```bash
curl -s http://127.0.0.1:5050/api/keys | python3 -m json.tool
```

```json
{
  "ok": true,
  "slot": 1,
  "keys": [
    {
      "key_id": "01",
      "label": "Test User",
      "subject": "CN=Test User, O=Local Test, C=IN",
      "issuer": "CN=Test User, O=Local Test, C=IN",
      "key_type": "RSA",
      "bits": 2048,
      "not_after": "2027-11-05T06:03:36Z",
      "has_certificate": true
    }
  ],
  "warnings": []
}
```

`key_id` is what must be sent to `/api/sign`.

### `POST /api/sign`

Request:

```json
{
  "payload": { "id": "12345", "name": "John Doe", "department": "Engineering" },
  "pin": "<TOKEN_USER_PIN>",
  "key_id": "01"
}
```

`payload` may be any JSON value (object, array, string, number, boolean or
`null`). An object is the normal case. `key_id` is required. `slot` is optional
and overrides the configured slot.

Response — exactly the signed envelope:

```json
{
  "d": {
    "id": "12345",
    "name": "John Doe",
    "department": "Engineering"
  },
  "t": 1794230400,
  "s": "BASE64_SIGNATURE"
}
```

Errors use a consistent JSON shape and the appropriate HTTP status:

```json
{
  "ok": false,
  "code": "pin_incorrect",
  "error": "Logging in with the user PIN: The token rejected the PIN.",
  "hint": "Check it before trying again; repeated wrong attempts can lock the token.",
  "details": "Function::Login: PKCS11 error: ..."
}
```

Common statuses: `400` validation, `401` wrong/absent PIN, `404` unknown key,
`423` PIN locked, `503` module/token unavailable. The PIN is never logged and
never included in an error body.

Example with `curl` (use the environment, not shell history, for a real PIN):

```bash
read -rsp 'Token PIN: ' TOKEN_PIN; echo
curl -s http://127.0.0.1:5050/api/sign \
  -H 'Content-Type: application/json' \
  -d "$(python3 -c 'import json,os; print(json.dumps({"payload":{"id":"12345"},"pin":os.environ["TOKEN_PIN"],"key_id":"01"}))')" \
  | python3 -m json.tool
```

---

## Signed envelope and canonical bytes

`t` is taken with `SystemTime::now()` at the start of the request and is POSIX
seconds.

The signature covers the exact UTF-8 bytes of:

```json
{"d":<payload>,"t":<t>}
```

The canonicalisation is:

- compact JSON (no insignificant whitespace);
- struct fields in the order `d`, then `t`;
- object keys sorted lexicographically at every level (`serde_json`'s default
  map is a `BTreeMap`);
- no trailing newline.

The full response additionally contains `s`, which is the base64 encoding of
the raw RSA signature. The signing mechanism is `SHA256-RSA-PKCS` (PKCS#1 v1.5).

### Verify externally

Export the token public key (the token must not be in use by another process):

```bash
MOD=./vendor/libcastle_v2.so.1.0.0
ssh-keygen -D "$MOD" > token.pub
ssh-keygen -e -m PKCS8 -f token.pub > pub.pem
```

Reproduce the canonical bytes and decode the signature:

```python
import base64, json
from pathlib import Path

envelope = json.loads(Path("envelope.json").read_text())
canonical = json.dumps(
    {"d": envelope["d"], "t": envelope["t"]},
    separators=(",", ":"),
    sort_keys=True,
    ensure_ascii=False,
).encode("utf-8")
Path("canonical.json").write_bytes(canonical)
Path("signature.bin").write_bytes(base64.b64decode(envelope["s"]))
```

Then:

```bash
openssl dgst -sha256 -verify pub.pem \
  -signature signature.bin canonical.json
# Verified OK
```

For payloads containing only strings, integers and booleans, Python's
`json.dumps` reproduces the Rust serialisation. For unusual floating-point
formats, use the exact canonical bytes from a Rust helper or verify the
signature as an opaque byte string.

---

## Popup protocol

The popup is a normal top-level window served from `/sign`. It speaks a small
`postMessage` protocol with its opener:

| Message | Direction | Payload |
| --- | --- | --- |
| `jsonsigner:ready` | popup → opener | none (popup is loaded) |
| `jsonsigner:request` | opener → popup | `{ payload }` |
| `jsonsigner:result` | popup → opener | `{ envelope, key_id }` |
| `jsonsigner:cancel` | popup → opener | none |

The popup stores the origin that sent the request and sends the result only to
that origin. The opener should validate `event.origin` against the signer origin
and `event.source` against its popup reference before using a result. The
bundled `jsonsigntester` does both.

For manual testing, the popup also accepts a payload in the query string:

```text
http://127.0.0.1:5050/sign?payload=%7B%22id%22%3A%221%22%7D
```

---

## Security notes

- Binds to `127.0.0.1` by default. Do not expose this service on a network
  interface; it is an unauthenticated local signing oracle once a PIN is
  supplied.
- The PIN is sent only to `/api/sign` on the signer origin. It is not logged,
  not stored, and cleared from the input after each attempt.
- Failed attempts are not retried automatically. Repeated wrong PINs can lock
  the token.
- The popup sets conservative headers: `Cache-Control: no-store`,
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, and a restrictive CSP.
- No CORS headers are sent. Browser callers should use the popup; a server-side
  caller can use the API directly. Do not send a PIN from an unrelated browser
  origin.
- The token private key is non-extractable. This service never reads or exports
  private-key material.
- The bundled vendor library is for local development. Check its redistribution
  terms before shipping it in a release or container image.

---

## Portability

- Both the service and its HTML are compiled into one binary; there is no
  static directory to copy or configure.
- The vendor module is bundled in `vendor/`. Set `--module` or
  `QRSIGN_PKCS11_MODULE` to use a system copy instead.
- No Python, `uv`, Node, or external web assets are required at runtime.
- The project is self-contained: the PKCS#11/certificate code is copied into
  `src/pki/`, and no Cargo path dependency points at another repository. It can
  be moved or copied anywhere and built independently.

---

## Project layout

```text
jsonsigner/
├── Cargo.toml
├── README.md
├── .gitignore
├── src/
│   ├── main.rs      CLI, server setup, security headers, module discovery
│   ├── api.rs       HTTP handlers, error mapping, key listing, signing
│   ├── signing.rs   canonical bytes, envelope format, unit tests
│   └── pki/
│       ├── mod.rs   vendored module declarations
│       ├── token.rs PKCS#11 token operations (copied from qrsign-cli)
│       ├── cert.rs  X.509/PEM/base64/DER helpers (copied from qrsign-cli)
│       ├── error.rs token error type and PKCS#11 mapping (copied from qrsign-cli)
│       └── usb.rs   Linux sysfs token discovery (copied from qrsign-cli)
├── static/
│   ├── index.html   small service page
│   └── sign.html    signing popup (served from 5050)
└── vendor/
    └── libcastle_v2.so.1.0.0
```

## Development checks

```bash
cargo fmt --check
cargo build
cargo clippy --all-targets
cargo test
```

The unit tests cover the canonical document and envelope field names.

## Troubleshooting

| Symptom | Cause | Action |
| --- | --- | --- |
| `module_loaded: false` in health | Module not found or failed to load | Pass `--module`, set `QRSIGN_PKCS11_MODULE`, or check `vendor/` |
| `token_not_present` | Dongle missing, USB permission, or `pcscd` conflict | Reinsert, check `lsusb`, stop `pcscd`, fix udev permissions |
| `pin_incorrect` | Wrong PIN | Stop. Verify the PIN; do not guess repeatedly |
| `pin_locked` | Too many wrong attempts | Use the vendor/PUK recovery workflow |
| `key_not_found` | No private key with that CKA_ID | Run `GET /api/keys`; use a key that exists on the token |
| Popup blocked | Browser blocked `window.open` | Allow popups for the tester origin |
| Port already in use | Another process is listening | Change `--bind` or stop the other process |
| Token busy / device error | Another process is using the dongle | Stop the other PKCS#11 client (including a second signer) |

## Tested behavior

The service was exercised against the current test token:

- module discovery and `GET /api/health`;
- `GET /api/keys` without a PIN;
- the full popup flow: tester page → popup → key selection → PIN → signed
  envelope returned to the tester;
- a 256-byte RSA-2048 signature produced with `SHA256-RSA-PKCS`;
- independent verification with OpenSSL:

  ```text
  Verified OK
  ```

The test PIN is intentionally not recorded in this repository.
