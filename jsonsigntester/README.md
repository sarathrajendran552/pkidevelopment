# JSONsignTester

A small Rust + axum web client for exercising the local
[`jsonsigner`](../jsonsigner/) service. It listens on `127.0.0.1:6060` by
default and does exactly one job:

1. accept JSON in a text area;
2. open the signing popup served by **jsonsigner** on port 5050;
3. send the JSON to that popup;
4. display the signed envelope sent back by the popup.

The tester never asks for, receives, or stores the token PIN. The PIN is typed
into the popup, which is served from the signer's own origin. This is the point
of the split: a page that served the popup itself could read the PIN, while a
page that only opens it cannot read the popup's document because of the
browser's same-origin policy.

---

## Requirements

- Rust 1.85+ / Cargo with edition-2024 support.
- A running `jsonsigner` (default `http://127.0.0.1:5050`).
- A modern browser with popups allowed for the tester origin.

The tester has no token, PKCS#11, or USB dependencies.

---

## Build and run

```bash
cd jsonsigntester
cargo build --release
cargo run --release
```

or, after building:

```bash
./target/release/jsonsigntester
```

Expected startup:

```text
jsonsigntester 0.1.0
  Tester: http://127.0.0.1:6060/
  Signer: http://127.0.0.1:5050/sign
  Press Ctrl+C to stop.
```

Open <http://127.0.0.1:6060/>.

### Start both services

Terminal 1:

```bash
cd jsonsigner
cargo run --release
```

Terminal 2:

```bash
cd jsonsigntester
cargo run --release
```

Then browse to <http://127.0.0.1:6060/>.

### Configuration

| Option | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `--bind <ADDR>` | `JSONSIGNTESTER_BIND` | `127.0.0.1:6060` | Tester listen address |
| `--signer-url <URL>` | `JSONSIGNER_URL` | `http://127.0.0.1:5050` | Base URL of jsonsigner |

Example:

```bash
cargo run --release -- \
  --bind 127.0.0.1:6061 \
  --signer-url http://127.0.0.1:5051
```

The signer URL is injected into the page as a JavaScript string literal at
request time, so no rebuild is needed to point at a different signer port.

---

## Usage

1. Start JSONsigner and JSONsignTester (commands above).
2. Open <http://127.0.0.1:6060/>.
3. Paste or edit JSON in the text area. The default sample is:

   ```json
   {
     "id": "12345",
     "name": "John Doe",
     "department": "Engineering"
   }
   ```

4. Click **Sign JSON** (or press Ctrl+Enter).
5. A small window opens from `http://127.0.0.1:5050/sign`. It shows:
   - the JSON to sign;
   - a drop-down of the token's public keys/certificates;
   - a token PIN field;
   - **Sign** and **Cancel** buttons.
6. Choose the key, enter the PIN, and click **Sign**.
7. The signed envelope is returned to the tester page and displayed under
   **Signed JSON returned by jsonsigner**:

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

If you click **Cancel**, the popup closes and the tester reports that signing
was cancelled.

---

## How the handshake works

The tester and signer are different origins (ports). They communicate only with
`postMessage`:

```text
tester (6060)                              popup / signer (5050)
────────────────────────────────           ─────────────────────
window.open("http://127.0.0.1:5050/sign")
                                           postMessage({type:"jsonsigner:ready"}, "*")
listener receives ready
postMessage({type:"jsonsigner:request",
             payload}, signerOrigin)  ───▶
                                           user selects key + enters PIN
                                           fetch POST /api/sign (same origin)
receive {type:"jsonsigner:result",   ◀──── postMessage(result, testerOrigin)
         envelope}
display envelope
```

The tester validates both:

- `event.origin ===` the signer origin (derived from `--signer-url`);
- `event.source ===` the popup window reference it opened.

The popup replies only to the origin that sent the request. Neither side uses
`document.domain`, iframes, or a shared storage area.

### Manual popup test

The signer popup can also be opened without the tester:

```text
http://127.0.0.1:5050/sign
```

Use the `payload` query parameter to pre-fill it:

```text
http://127.0.0.1:5050/sign?payload=%7B%22id%22%3A%2212345%22%7D
```

---

## Security notes

- The tester never sees the PIN. It sends only the JSON payload to the popup and
  receives only the signed envelope.
- The tester does not call the signer API directly, so no CORS configuration is
  needed.
- No payload or PIN is logged. The page sets `Cache-Control: no-store`,
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, and a restrictive CSP.
- Popups must be allowed for the tester origin. The page reports a clear error
  if `window.open` is blocked.
- This is a local test client. Do not deploy it as a public signing portal.

---

## Portability

- The HTML is embedded in the binary with `include_str!`; there is no static
  directory to copy.
- Only Rust crates are required at runtime; no Python, `uv`, or Node.
- The only external service is JSONsigner, whose URL is configurable at start
  time.

---

## Project layout

```text
jsonsigntester/
├── Cargo.toml
├── README.md
├── .gitignore
├── src/
│   └── main.rs      axum server, config injection, security headers
└── static/
    └── index.html   text area, popup handshake, result display
```

## Development checks

```bash
cargo fmt --check
cargo build
cargo clippy --all-targets
```

The page's inline JavaScript can be syntax-checked with Node:

```bash
python3 - <<'PY'
import re, pathlib
text = pathlib.Path("static/index.html").read_text()
pathlib.Path("/tmp/tester.js").write_text("\n".join(re.findall(r"<script>(.*?)</script>", text, re.S)))
PY
node --check /tmp/tester.js
```

## Troubleshooting

| Symptom | Cause | Action |
| --- | --- | --- |
| "The browser blocked the signing window" | Popup blocker | Allow popups for `127.0.0.1:6060` |
| "Is jsonsigner running on port 5050?" | Signer not started or wrong `--signer-url` | Start jsonsigner; check `GET /api/health` |
| "Signing window was closed before returning a result" | User closed the popup | Click **Sign JSON** again |
| "Invalid JSON" | Text area is not valid JSON | Fix the syntax shown in the error |
| Nothing happens | Clicked button while popup was already loading | Wait for the popup; the latest payload is used |
| Envelope never appears | PIN rejected or token error | Read the error shown in the popup; do not retry wrong PINs |
| Port 6060 already in use | Another process | Change `--bind` or stop the other process |

## Tested behavior

The client was exercised in headless Chrome against the real token through
JSONsigner:

- the tester opened the 5050 popup;
- the payload was transferred and rendered in the popup;
- the public-key list loaded from `GET /api/keys`;
- the PIN was entered only in the popup;
- the signed envelope returned to the tester and was displayed;
- the envelope's 256-byte RSA signature verified with OpenSSL (`Verified OK`).
