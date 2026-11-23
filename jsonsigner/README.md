# JSONsigner

A local Rust service that signs JSON payloads with a Feitian ePass2003 /
Hypersecu HYP2003 PKI token, or with a file-based RSA key when no token is
available. It serves both the **signing popup UI** and a small **JSON API** on
`127.0.0.1:5050`.

The same source tree builds for Linux and Windows x64. The token, certificate
and error-handling code is vendored under [`src/pki/`](src/pki/) (copied from
`qrsign-cli`) and the platform PKCS#11 module is bundled under
[`vendor/`](vendor/). This project builds and runs on its own and has no path
dependency on another repository. It does not shell out to `pkcs11-tool`; it
drives the vendor PKCS#11 module directly through `cryptoki`.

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

- Rust 1.85+ / Cargo with edition-2024 support.
- An initialized token with a signing keypair and a user PIN, **or** a
  file-based RSA keypair in the `keys/` directory.
- The Feitian/HYP2003 vendor PKCS#11 module for the target platform:

  | Platform | Module | Bundled at | Transport |
  | --- | --- | --- | --- |
  | Linux x86-64 | `libcastle_v2.so.1.0.0` | `vendor/` | USB (`libusb`) |
  | Windows x64 | `eps2003csp1164.dll` | `vendor/windows/` | Windows PC/SC |

  The bundled Linux module is the 2026 HyperPKI build and supports both Feitian
  and Hypersecu USB IDs. It was obtained from Hypersecu's updates page at
  <https://www.hypersecu.com/updates-india>.

- **Linux:** USB access to the token (`096e:080a` or `2ccf:080a`) normally
  needs a udev `uaccess` rule or appropriate group membership.
- **Windows:** the token must be visible to the Windows Smart Card service
  (`SCardSvr`). The Windows 10/11 inbox CCID driver is sufficient; installing
  the vendor middleware is **not** required for the bundled HyperPKI module.
- **Windows:** start the service from your interactive desktop session
  (double-click, or a normal Command Prompt). When it runs in a non-interactive
  session, such as an OpenSSH session or a Windows service, the HyperPKI module
  makes each PKCS#11 call take several seconds. `/api/keys` can then take about
  a minute even though it still returns the correct result. From the desktop it
  completes in well under a second.

On Linux, do **not** run `pcscd`/OpenSC against the same token at the same
time. The vendor module drives the USB device directly. Do not use OpenSC
`pkcs15-init`/erase commands on this token.

---

## Build

Linux:

```bash
cd jsonsigner
cargo build --release
```

The debug build used during development is also available with `cargo build`.

Windows (cross-compiled from Linux):

```bash
rustup target add x86_64-pc-windows-gnu
# Arch/CachyOS: sudo pacman -S mingw-w64-gcc
# Debian/Ubuntu: sudo apt install gcc-mingw-w64-x86-64
./scripts/build-windows.sh
```

That writes a portable bundle to `dist/windows/` (and
`dist/jsonsigner-windows-x86_64.zip`) containing `jsonsigner.exe`,
`eps2003csp1164.dll` and `README-WINDOWS.txt`. The DLL is found automatically
when it sits next to the executable. Set `INCLUDE_KEYS=1` to also copy the
`keys/` directory into the bundle.

On a Windows machine, install the MSVC build tools and run
`cargo build --release` with the default `stable-x86_64-pc-windows-msvc`
toolchain instead.

`libc` is a Unix-only dependency, and the Linux sysfs USB scan in
`src/pki/usb.rs` is compiled only on Linux. Other platforms get an empty USB
scan stub, so the Windows build does not depend on Linux APIs.

## Run

Linux:

```bash
cd jsonsigner
cargo run --release
```

or, after building:

```bash
./target/release/jsonsigner
```

Windows:

```bat
cd C:\path\to\jsonsigner
jsonsigner.exe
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

To check token detection without starting the HTTP service:

```bash
jsonsigner --list-slots
```

It prints the same slot/token JSON as `GET /api/slots` and exits. On Windows
this is the quickest way to confirm that the bundled DLL sees the token.

### Configuration

| Option | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `--bind <ADDR>` | `JSONSIGNER_BIND` | `127.0.0.1:5050` | Listen address |
| `--module <PATH>` | `QRSIGN_PKCS11_MODULE` | auto-discover | Vendor PKCS#11 module |
| `--slot <SLOT>` | `JSONSIGNER_SLOT` | `1` | PKCS#11 slot |
| `--keys-dir <DIR>` | `JSONSIGNER_KEYS_DIR` | auto-discover | File-based `.key`/`.crt` directory |
| `--list-slots` | — | off | Print slots/tokens and exit |

Module discovery order:

1. `--module`
2. `QRSIGN_PKCS11_MODULE`
3. the executable's directory
4. the current working directory
5. `$CARGO_MANIFEST_DIR` (development builds)
6. system locations (`/usr/lib` on Linux, `%SystemRoot%\System32` on Windows)

Within each of directories 3–5, these paths are tried:

- `<root>/<module-name>`
- `<root>/vendor/<platform>/<module-name>`
- `<root>/vendor/<module-name>` (legacy flat layout)

The platform names are tried in order:

- Linux: `libcastle_v2.so.1.0.0`
- Windows: `eps2003csp1164.dll`, then `eps2003csp11.dll`

The executable directory is searched first so a copied Windows bundle works
even when a shortcut starts it from a different working directory.

If `--keys-dir` or `JSONSIGNER_KEYS_DIR` is set, that directory is used and
must exist. Otherwise the first existing directory among these is used:

1. `<executable directory>/keys`
2. `<current working directory>/keys`
3. `$CARGO_MANIFEST_DIR/keys` (development builds)

Examples:

```bash
QRSIGN_PKCS11_MODULE=/usr/lib/libcastle_v2.so.1.0.0 \
  ./target/release/jsonsigner --bind 127.0.0.1:5050 --slot 1
```

```bat
jsonsigner.exe --module "C:\path\to\eps2003csp1164.dll" --slot 1
jsonsigner.exe --keys-dir "C:\path\to\keys"
```

---

## Windows notes

### Which vendor module

The ePass2003 family is rebranded by several vendors, and the PKCS#11 modules
are not interchangeable. The bundled module is the **HyperPKI** build:

| Module | Installer | Size | SHA-256 | Result |
| --- | --- | --- | --- | --- |
| HyperPKI `eps2003csp1164.dll` | `HyperPKI_ePass2003_Setup.exe` v1.1.21.113 | 1,446,272 | `9e15650420df329a9ece1a2e860ac88a712c2ff153fa3e3d4df59c2f5b930b37` | Works with the HyperPKI ePass2003Auto token |
| EnterSafe `eps2003csp1164.dll` | `ePass2003-Setup.exe` v1.1.25.1204 | 1,776,768 | `c86ba2c5cef3b051e92401ea25d9520047a368789d9dd74d6b2d6d8a7547522e` | Reports `CKR_TOKEN_NOT_PRESENT` for the same token |

The HyperPKI DLL is taken from the installer payload path
`$_2_/eps2003csp1164.dll`. It is PE32+ x86-64 and is Authenticode-signed by
Hypersecu (Sectigo RSA Code Signing CA). The installer's INF targets
`SCFILTER\CID_75DB616E-7286-40FA-A911-E8952351E54F`, which matches the smart
card device used by this token.

The EnterSafe module is signed by Feitian (DigiCert) but does not detect the
HyperPKI-branded token, so it is not bundled. `ePass2003-Setup.exe` is kept out
of the repository by `.gitignore`.

See [`vendor/windows/README.md`](vendor/windows/README.md) for the full
provenance notes.

### Verified Windows token

The Windows build was verified with this token through the Windows inbox CCID
driver, without installing the vendor middleware:

```text
Reader:       feitian ePass2003 0
Label:        Test User2
Manufacturer: Hypersecu
Model:        ePass2003Auto
Serial:       2A2602248016801C
Hardware:     1.0
Firmware:     1.0
Min PIN:      8
Max PIN:      255
Flags:        token initialized, PIN initialized, login required, RNG,
              user PIN to be changed
ATR:          3B 9F 95 81 31 FE 9F 00 66 46 53 05 10 04 31 71 DF 00 00
              86 00 00 A0
```

The token advertises RSA key generation, raw RSA, and PKCS#1 v1.5 signing with
SHA-1/SHA-256/SHA-384/SHA-512. The `--list-slots` output reported
`token_present: true` and the mechanisms above.

### Performance and sessions

The HyperPKI module is fast in an interactive desktop session:

- `GET /api/keys` with one token key and one file key: about 70–114 ms.
- `GET /api/slots`: about 1.6–1.7 s.

In a non-interactive session (OpenSSH on Windows runs as a service in session
0), individual PKCS#11 calls can take about 8.5 s. A full `/api/keys` request
then takes about 63 s. It is not hung; it eventually returns the same keys. If
you are testing over SSH, use a longer client timeout or start the service from
the desktop session.

`key_summary()` intentionally reads all key attributes in one
`get_attributes` call. Some modules have a high per-call latency, and
`cryptoki` already omits attributes the token does not support, so splitting
the request into one call per attribute is much slower.

---

## File-based keys

When no token is available, or in addition to a token, the service can sign
with RSA keys stored on disk. Each identity is a pair:

```text
keys/<id>.key    RSA private key (PKCS#1 or PKCS#8, optionally encrypted)
keys/<id>.crt    X.509 certificate in DER or PEM format
```

The `.key` file is what defines an identity; the `.crt` file is optional and
provides the label, subject, issuer and expiry. Encrypted keys use the legacy
OpenSSL PEM format (`Proc-Type: 4,ENCRYPTED`, AES-256-CBC, PBKDF1/MD5).

`GET /api/keys` lists file keys with `"source": "file"` without decrypting
them. Signing a file key requires `"source": "file"` and the `passphrase` field
instead of `pin`.

File keys are listed even when the token is missing, the token is unreadable,
or the PKCS#11 module is not loaded. Token failures are reported as warnings in
the `/api/keys` response rather than failing the whole request.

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
  "module_path": "\\\\?\\C:\\Users\\aryas\\Documents\\jsonsigner-test\\eps2003csp1164.dll",
  "module_error": null,
  "uptime_seconds": 42
}
```

The server starts even when the module or token is unavailable, so the popup
can show a useful error. Signing endpoints then return `503`.

### `GET /api/status`

Summarizes what the service can currently see. `devices` counts PKCS#11 slots
that report a token. `certificates` counts X.509 certificates on the configured
token slot plus `.crt` certificates in the file-based keys directory. Token
failures are reported in `warnings` but do not fail the request.

```bash
curl -s http://127.0.0.1:5050/api/status | python3 -m json.tool
```

```json
{
  "ok": true,
  "devices": 1,
  "certificates": 2,
  "token_certificates": 1,
  "file_certificates": 1,
  "warnings": []
}
```

The landing page at `/` uses this endpoint to show the device and certificate
counts.

### `GET /api/slots`

Enumerates PKCS#11 slots and token presence, including token flags and
mechanisms. This is useful when the configured slot number does not match the
platform module. Returns `503` with `module_unavailable` if no module is
loaded.

```bash
curl -s http://127.0.0.1:5050/api/slots | python3 -m json.tool
```

```json
{
  "ok": true,
  "slots": [
    {
      "slot_id": 1,
      "slot_description": "feitian ePass2003 0",
      "slot_manufacturer": "Hypersecu",
      "token_present": true,
      "removable_device": true,
      "hardware_slot": true,
      "token": {
        "label": "Test User2",
        "manufacturer": "Hypersecu",
        "model": "ePass2003Auto",
        "serial": "2A2602248016801C",
        "hardware_version": "1.0",
        "firmware_version": "1.0",
        "min_pin_length": 8,
        "max_pin_length": 255,
        "flags": [
          "token initialized",
          "PIN initialized",
          "login required",
          "RNG",
          "user PIN to be changed"
        ],
        "token_initialized": true,
        "user_pin_initialized": true,
        "user_pin_locked": false,
        "so_pin_locked": false,
        "user_pin_to_be_changed": true,
        "so_pin_to_be_changed": false,
        "login_required": true,
        "error_state": false
      },
      "token_error": null,
      "mechanisms": [
        "CKM_RSA_PKCS_KEY_PAIR_GEN",
        "CKM_RSA_PKCS",
        "CKM_RSA_X_509",
        "CKM_SHA1_RSA_PKCS",
        "CKM_SHA256_RSA_PKCS",
        "CKM_SHA384_RSA_PKCS",
        "CKM_SHA512_RSA_PKCS"
      ],
      "mechanism_error": null,
      "ec_keygen_supported": false
    }
  ]
}
```

The mechanism list above is abbreviated; the actual response contains every
mechanism reported by the module.

### `GET /api/keys`

Lists the public signing identities visible without a PIN, plus file-based
keys. Public-key objects provide the CKA_ID, label, type and size.
Certificates provide the subject, issuer and expiry. Private-key visibility is
not required for this endpoint; the actual sign call remains the authority on
whether the private key is present.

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
      "label": "test",
      "subject": "C=IN, O=Local Test, CN=Test User",
      "issuer": "C=IN, O=Local Test, CN=Test User",
      "key_type": "RSA",
      "bits": 2048,
      "not_after": "2026-12-10T18:46:34Z",
      "has_certificate": true,
      "source": "token"
    },
    {
      "key_id": "icard_sign",
      "label": null,
      "subject": null,
      "issuer": null,
      "key_type": "RSA",
      "bits": 2048,
      "not_after": null,
      "has_certificate": false,
      "source": "file"
    }
  ],
  "warnings": []
}
```

`key_id` is what must be sent to `/api/sign`, together with `source`. Token
errors are returned in `warnings` instead of failing the request, so file keys
remain visible when the token is absent or unreadable.

### `POST /api/sign`

Token request:

```json
{
  "payload": { "id": "12345", "name": "John Doe", "department": "Engineering" },
  "pin": "<TOKEN_USER_PIN>",
  "key_id": "01",
  "source": "token"
}
```

File-key request:

```json
{
  "payload": { "id": "12345" },
  "passphrase": "<KEY_PASSPHRASE>",
  "key_id": "icard_sign",
  "source": "file"
}
```

`payload` may be any JSON value (object, array, string, number, boolean or
`null`). An object is the normal case. `key_id` is required. `slot` is optional
and overrides the configured slot for token keys. `source` defaults to
`"token"` for backwards compatibility.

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

Common statuses: `400` validation or a bad file-key passphrase, `401`
wrong/absent PIN, `404` unknown key, `423` PIN locked, `503` module/token
unavailable. The PIN and file-key passphrase are never logged and never
included in an error body.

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
the raw RSA signature. The signing mechanism is `SHA256-RSA-PKCS` (PKCS#1 v1.5)
for both token and file-based keys.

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

The popup shows the token PIN field for token keys and the passphrase field for
file-based keys, and tags each key with `token` or `file`.

---

## Security notes

- Binds to `127.0.0.1` by default. Do not expose this service on a network
  interface; it is an unauthenticated local signing oracle once a PIN or
  passphrase is supplied.
- The PIN and file-key passphrase are sent only to `/api/sign` on the signer
  origin. They are not logged, not stored, and cleared from the input after
  each attempt.
- Failed attempts are not retried automatically. Repeated wrong PINs can lock
  the token.
- The popup sets conservative headers: `Cache-Control: no-store`,
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, and a restrictive CSP.
- No CORS headers are sent. Browser callers should use the popup; a server-side
  caller can use the API directly. Do not send a PIN from an unrelated browser
  origin.
- The token private key is non-extractable. This service never reads or exports
  private-key material. File-based private keys are read from disk only when
  signing with the correct passphrase.
- The bundled vendor library is for local development. Check its redistribution
  terms before shipping it in a release or container image.

---

## Portability

- Both the service and its HTML are compiled into one binary; there is no
  static directory to copy or configure.
- The vendor module is bundled per platform. Set `--module` or
  `QRSIGN_PKCS11_MODULE` to use a system copy instead.
- No Python, `uv`, Node, or external web assets are required at runtime.
- The project is self-contained: the PKCS#11/certificate code is copied into
  `src/pki/`, and no Cargo path dependency points at another repository. It can
  be moved or copied anywhere and built independently.
- Windows-specific code is limited to module discovery and the bundled DLL; the
  Linux USB/sysfs path is compiled out on Windows.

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
│       ├── file_keys.rs  file-based RSA keys and passphrase handling
│       └── usb.rs   Linux sysfs token discovery (copied from qrsign-cli)
├── static/
│   ├── index.html   small service page
│   └── sign.html    signing popup (served from 5050)
├── scripts/
│   └── build-windows.sh   cross-compile and stage the Windows bundle
├── packaging/windows/
│   └── README-WINDOWS.txt shipped inside the bundle
└── vendor/
    ├── libcastle_v2.so.1.0.0     Linux vendor module
    └── windows/
        ├── README.md
        └── eps2003csp1164.dll    Windows x64 HyperPKI module
```

## Development checks

```bash
cargo fmt --check
cargo build
cargo clippy --all-targets
cargo test
```

The unit tests cover the canonical document, envelope field names, and the
file-key scanner/decryption helpers.

## Troubleshooting

| Symptom | Cause | Action |
| --- | --- | --- |
| `module_loaded: false` in health | Module not found or failed to load | Pass `--module`, set `QRSIGN_PKCS11_MODULE`, or check `vendor/` |
| `token_not_present` on Windows | Wrong vendor module, or the card is not visible to PC/SC | Run `jsonsigner --list-slots`; use the bundled HyperPKI DLL; check Device Manager and `SCardSvr` |
| Token present but no keys | Token has no public objects, or the module cannot read them | Run `--list-slots` and `GET /api/slots`; reinsert the token; try the vendor middleware module |
| `token_not_present` on Linux | Dongle missing, USB permission, or `pcscd` conflict | Reinsert, check `lsusb` for `096e:080a` or `2ccf:080a`, stop `pcscd`, fix udev permissions |
| `/api/keys` takes about a minute on Windows | Service is running in session 0 (SSH/service) | Start it from the interactive desktop session; otherwise use a longer client timeout |
| `pin_incorrect` | Wrong PIN | Stop. Verify the PIN; do not guess repeatedly |
| `pin_locked` | Too many wrong attempts | Use the vendor/PUK recovery workflow |
| `key_not_found` | No private key with that CKA_ID | Run `GET /api/keys`; use a key that exists on the token |
| `passphrase_required` / `invalid_passphrase` | File key needs its passphrase | Use the `passphrase` field with `source: "file"` |
| Popup blocked | Browser blocked `window.open` | Allow popups for the tester origin |
| Port already in use | Another process is listening | Change `--bind` or stop the other process |
| Token busy / device error | Another process is using the dongle | Stop the other PKCS#11 client (including a second signer) |

## Tested behavior

The service was exercised against the Linux test token:

- module discovery and `GET /api/health`;
- `GET /api/status` reported one device and one token certificate, and `/`
  displayed those counts;
- `GET /api/keys` without a PIN;
- the full popup flow: tester page → popup → key selection → PIN → signed
  envelope returned to the tester;
- a 256-byte RSA-2048 signature produced with `SHA256-RSA-PKCS`;
- independent verification with OpenSSL:

  ```text
  Verified OK
  ```

The Windows x64 build was verified against the HyperPKI token described above:

- cross-compiled with `x86_64-pc-windows-gnu` and bundled with the HyperPKI
  `eps2003csp1164.dll`;
- `jsonsigner.exe --list-slots` reported `token_present: true`, label
  `Test User2`, model `ePass2003Auto`, serial `2A2602248016801C`, and the RSA
  mechanisms;
- `GET /api/health`, `GET /api/slots`, `/` and `/sign` returned successfully;
- `GET /api/keys` returned both the token key (`01`, RSA 2048, certificate
  `C=IN, O=Local Test, CN=Test User`) and the file key (`icard_sign`, RSA 2048)
  with no warnings;
- the same request took about 70–114 ms from the interactive desktop session
  and about 63 s from the non-interactive SSH session.

Token signing through `/api/sign` on Windows was **not** exercised because the
test token's user PIN was not available; the token reported
`user PIN to be changed`. The public-key listing, certificate parsing, slot
enumeration and file-key listing paths were verified.

The test PIN and passphrase are intentionally not recorded in this repository.
