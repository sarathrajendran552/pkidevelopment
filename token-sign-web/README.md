# Token Signature Web Demo

A small, self-contained Python web app that signs a statement with a
non-exportable private key stored on the **HYP2003 / Feitian ePass2003** token.

The browser sends the statement and PIN to a local server. The server talks to
the vendor PKCS#11 module with `python-pkcs11`, signs the exact UTF-8 bytes with
the private key on the token, then verifies the signature with the matching
certificate. The private key never leaves the token.

The current certificate is the self-signed **Local Test (not a DSC)**
certificate. It is suitable for testing this flow, but it is **not a legally
valid DSC**. A real DSC needs a CA-issued certificate for a key generated on the
token.

---

## What is in this folder

Everything needed to run the demo is in this folder:

| Path | Purpose |
| --- | --- |
| `app.py` | HTTP server, PKCS#11 signing, certificate handling, verification |
| `static/` | Browser UI (`index.html`, `app.js`, `style.css`) |
| `vendor/libcastle_v2.so.1.0.0` | Hypersecu PKCS#11 module used by the token |
| `pyproject.toml` | Python dependencies for `uv` |
| `uv.lock` | Exact resolved dependency versions |
| `run.sh` | Convenience wrapper that starts the app with `uv` |
| `list_objects.py` | Lists certificate/key IDs on the token |
| `smoke_test.py` | End-to-end API/signature verification test |
| `.venv/` | Created by `uv sync`; contains the Python dependencies |

The app does **not** require `pkcs11-tool` or the `openssl` command-line tool.
Python dependencies are installed into `.venv/` inside this folder by `uv`.

The only external prerequisites are:

- `uv` (Python package/project manager)
- Linux USB access to the token
- the token itself, inserted and unlocked

If `uv` is not installed:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

---

## Quick start

### 1. Install dependencies

```bash
cd /home/user/playground/pki/token-sign-web
uv sync
```

`uv` creates `.venv/` and installs the pinned dependencies from `uv.lock`.

### 2. Start the app

```bash
uv run python app.py
```

Or use the wrapper:

```bash
./run.sh
```

Both bind to `127.0.0.1:8000` by default.

### 3. Open the page

```text
http://127.0.0.1:8000/
```

Enter the token user PIN, write up to 200 characters, and click **Sign with
token**.

### 4. Optional: run the smoke test

With the server still running, open another terminal:

```bash
cd /home/user/playground/pki/token-sign-web
uv run python smoke_test.py
```

The script prompts for the PIN, calls `/api/sign`, decodes the returned
signature, loads the returned certificate, and verifies the signature
independently. It prints `Signature verified OK` on success.

---

## Current token configuration

Defaults in `app.py`:

```text
Token label: HYP2003
Key ID:      01
Cert ID:     same as key ID
Mechanism:   SHA256-RSA-PKCS
```

The matching certificate is self-signed:

```text
Subject: CN=Test User, O=Local Test, C=IN
SHA-256: 96:B1:EE:86:CC:26:16:A2:F2:23:8D:7A:12:F0:BB:37:7B:54:07:8B:2A:96:76:08:48:BA:0C:DD:77:4B:FC:FF
```

The certificate object is read once at startup and cached in memory. If you
replace the certificate on the token, **restart the server**.

---

## Use a different key or certificate

List the objects on the token:

```bash
uv run python list_objects.py
```

The script prompts for the PIN. You can also pass it explicitly:

```bash
uv run python list_objects.py --pin "$TOKEN_PIN"
```

You will see output like:

```text
certificates:
  id=01  label='(no label)'

public keys:
  id=01  label='Test User'

private keys:
  id=01  label='Test User'
```

Start the app with the IDs you want:

```bash
uv run python app.py \
  --token-label HYP2003 \
  --key-id 01 \
  --cert-id 01
```

`--cert-id` defaults to `--key-id`. Keep the certificate and private key IDs
matched. `run.sh` accepts the same options after its own defaults:

```bash
./run.sh --port 9000
```

You can point at a different PKCS#11 module with `--module`:

```bash
uv run python app.py --module /usr/lib/libcastle_v2.so.1.0.0
```

The app tries, in order:

1. `--module`, if supplied
2. `vendor/libcastle_v2.so.1.0.0`
3. `/usr/lib/libcastle_v2.so.1.0.0`
4. `../hyp2003/libcastle_v2.so.1.0.0`

---

## What gets signed

The app signs the **exact UTF-8 bytes** of the textarea contents:

```text
statement (UTF-8 bytes)
        │
        ▼
SHA-256 hash inside the token (SHA256-RSA-PKCS)
        │
        ▼
RSA signature with the token private key
        │
        ▼
verified with the public key in the token certificate
```

It does not add a timestamp, purpose, or canonicalization. For a real
application, define a canonical signed payload. For example:

```text
DSC-SIGNATURE-V1
purpose=document-approval
signed_at=2026-11-03T12:00:00Z
document_sha256=...
statement=...
```

Then sign that exact payload and return the metadata alongside the signature.

---

## API

The browser uses the same API you can test with `curl`.

### Token information

```bash
curl -s http://127.0.0.1:8000/api/info | python3 -m json.tool
```

### Sign a statement

Replace `<PIN>` with the token user PIN:

```bash
curl -s http://127.0.0.1:8000/api/sign \
  -H 'Content-Type: application/json' \
  -d '{"statement":"Test statement from curl.","pin":"<PIN>"}' \
  | python3 -m json.tool
```

The response includes:

- `signature_base64`
- `signature_bytes`
- `statement`
- `statement_sha256`
- `verified` (server-side verification result)
- `signed_at`
- `elapsed_ms`
- `certificate.subject`, `issuer`, `serial`, validity dates, SHA-256
  fingerprint, and PEM

The page also provides buttons to copy the base64 signature and download the
signature, certificate, or full result as JSON.

---

## Security notes

- **Local demo only.** The server binds to `127.0.0.1` by default. Do not expose
  it on a public interface.
- **PIN handling.** The PIN is sent to the local Python process and passed to
  `token.open(user_pin=...)` for that request. It is not written to disk or
  logged. It remains in process memory only for the duration of the request.
- **Wrong PINs can lock the token.** The app does not retry failed logins. After
  a wrong-PIN error, check the PIN before trying again.
- **No key export or backup.** The private key is generated on the token and is
  non-exportable. If the token is lost or destroyed, the key is gone.
- **Self-signed certificate.** `Local Test (not a DSC)` is not trusted by
  anyone. It is only for local testing.
- **Real DSC.** A legally valid DSC requires CA enrollment/KYC and a CA-issued
  certificate for the on-token public key. The CA receives a CSR/public key,
  never the private key. Install the CA-issued certificate on the token and
  point `--cert-id`/`--key-id` at the matching objects.

---

## Troubleshooting

### `Could not select token 'HYP2003'`

- Confirm the token is inserted.
- Check the label with `uv run python list_objects.py`.
- If the token has a different label, pass `--token-label`.

### `The configured key or certificate was not found`

- List the actual IDs with `uv run python list_objects.py`.
- Update `--key-id` and `--cert-id`.
- The certificate and key IDs must match the objects you intend to use.

### `Incorrect token PIN`

- Check the PIN.
- Do not keep retrying: repeated failures can lock the token.
- If it is locked, use the vendor tool/PUK or the admin workflow to unlock it.

### USB permission or device error

The vendor module needs permission to access the USB token. Depending on the
system, this may require the vendor device-permission setup or a udev rule. The
module itself is already included in `vendor/`; this is an operating-system
USB-access issue, not a Python dependency issue.

### `uv` cannot install dependencies

```bash
cd /home/user/playground/pki/token-sign-web
uv sync --reinstall
```

Check that the machine can reach the package index. `uv.lock` pins the versions
used by this demo.

### Port already in use

```bash
uv run python app.py --port 9000
```

Then open `http://127.0.0.1:9000/`.

### Certificate changed but the page shows the old one

The certificate is cached at startup. Stop the server and start it again.

---

## Development checks

```bash
cd /home/user/playground/pki/token-sign-web

# Python syntax check
uv run python -m py_compile app.py list_objects.py smoke_test.py

# Show CLI options
uv run python app.py --help

# List token objects
uv run python list_objects.py

# Start the server and, in another terminal, test it
uv run python app.py
uv run python smoke_test.py
```

No private key material is stored in this folder. The only key material is
inside the token.
