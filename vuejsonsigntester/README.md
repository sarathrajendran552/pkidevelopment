# vuejsonsigntester

A Vue 3 front end modelled on [`jsonsigntester`](../jsonsigntester/). It does
exactly the same job:

1. accept JSON in a text area;
2. open the signing popup served by **jsonsigner** on port 5050;
3. send the JSON to that popup;
4. display the signed envelope returned by the popup;
5. display a QR code containing the complete signed JSON.

The PIN is entered only in the popup. This app never asks for, receives, or
stores it.

The production image is built and run from `node:24-trixie-slim`. The app is
served on **http://127.0.0.1:7070/**.

---

## Quick start

Requirements:

- Docker with Compose.
- `jsonsigner` running on the host at `http://127.0.0.1:5050`.
- A browser that allows popups for `127.0.0.1:7070`.

Start the app:

```bash
cd vuejsonsigntester
docker compose up
```

The first run builds the image. If the image already exists and you changed
the source, rebuild explicitly:

```bash
docker compose up --build
```

Then open <http://127.0.0.1:7070/>.

Port `7070` is published by Compose; the container itself also listens on
`7070`.

Stop it with:

```bash
docker compose down
```

---

## Usage

1. Start `jsonsigner` on the host (`http://127.0.0.1:5050`).
2. Start this app with `docker compose up`.
3. Open <http://127.0.0.1:7070/>.
4. Paste or edit JSON. The default sample is:

   ```json
   {
     "id": "12345",
     "name": "John Doe",
     "department": "Engineering"
   }
   ```

5. Click **Sign JSON** (or press Ctrl+Enter).
6. The signing window opens from `http://127.0.0.1:5050/sign`. Select the
   token key, enter the PIN there, and click **Sign**.
7. The signed envelope appears under **Signed JSON returned by jsonsigner**,
   followed by a QR code of the compact envelope.

The signed envelope has the form:

```json
{
  "d": { "id": "12345", "name": "John Doe", "department": "Engineering" },
  "t": 1794230400,
  "s": "BASE64_SIGNATURE"
}
```

The QR code encodes `JSON.stringify(envelope)` (compact JSON). It uses error
correction level L so that typical envelopes fit. If an unusually large
payload makes the QR code too big, the envelope is still displayed and the QR
card shows a clear message.

---

## The jsonsigner bridge

The app uses the browser bridge from
[`../VueSRCforMaterialModule/jsonsigner.js`](../VueSRCforMaterialModule/jsonsigner.js)
**without any changes**.

It is vendored byte-for-byte at
[`src/lib/jsonsigner.js`](src/lib/jsonsigner.js) so the Docker build is
self-contained. Its SHA-256 is:

```text
dd2625e2dfead406ada681c8b8b9ff1fa61a293a126be494f14c67cb86cc236a
```

Verify that it still matches the original:

```bash
npm run check:signer
```

`signJson(payload, { signerUrl })` opens the popup, sends the payload, and
resolves with `{ envelope, keyId }`. It must be called synchronously from the
click handler so the browser does not block the popup. No `fetch` to port 5050
is used: jsonsigner sends no CORS headers by design, and the PIN must stay
inside the signer origin.

---

## Configuration

| Setting | Where | Default | Meaning |
| --- | --- | --- | --- |
| `VITE_JSONSIGNER_URL` | Compose build arg / env | `http://127.0.0.1:5050` | jsonsigner base URL embedded in the app |
| `PORT` | Container env | `7070` | Listen port inside the container |
| `HOST` | Container env | `0.0.0.0` | Listen address inside the container |

The signer URL is compiled into the client bundle, because the browser opens
it directly. It must be reachable from the browser, so `127.0.0.1` refers to
the client machine, not the container.

Use a different signer port:

```bash
VITE_JSONSIGNER_URL=http://127.0.0.1:5051 docker compose up --build
```

Or edit the default in `docker-compose.yml`.

---

## How the popup works

The app and the signer are different origins (ports). They communicate only
with `postMessage`:

```text
Vue app (7070)                             popup / signer (5050)
──────────────────────────────             ─────────────────────
window.open("http://127.0.0.1:5050/sign")
                                           postMessage({type:"jsonsigner:ready"}, "*")
listener receives ready
postMessage({type:"jsonsigner:request",
             payload}, signerOrigin)  ───▶
                                           user selects key + enters PIN
                                           fetch POST /api/sign (same origin)
receive {type:"jsonsigner:result",   ◀──── postMessage(result, appOrigin)
        envelope}
display envelope and QR code
```

The bridge validates both `event.origin` (the signer origin) and
`event.source` (the popup it opened). The popup replies only to the origin
that sent the request.

---

## Development

Node 22.12+ (Node 24 recommended) and npm:

```bash
npm install
npm run dev
```

Vite listens on <http://127.0.0.1:7070> with the same port and host defaults.
The production build can be previewed with:

```bash
npm run build
npm run preview
```

The bundled static server used by Docker can also be run directly:

```bash
npm run build
node server/server.mjs
```

### Docker image

- Build stage: `node:24-trixie-slim`, `npm ci`, `vite build`.
- Runtime stage: `node:24-trixie-slim`, static files plus a small Node HTTP
  server, running as the non-root `node` user.
- No Vite or development dependencies are present in the final image.

The static server sets the same defensive headers as `jsonsigntester`:
`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and a restrictive CSP.
The CSP allows `data:` images for the QR code and does not restrict popups or
`postMessage`.

---

## Project layout

```text
vuejsonsigntester/
├── Dockerfile
├── docker-compose.yml
├── package.json / package-lock.json
├── vite.config.js
├── index.html
├── src/
│   ├── App.vue              text area, popup call, result, QR code
│   ├── main.js
│   ├── style.css
│   └── lib/
│       └── jsonsigner.js    unmodified bridge from VueSRCforMaterialModule
├── server/
│   └── server.mjs           static server used by the Docker image
└── scripts/
    └── check-signer.mjs     verifies the vendored bridge
```

---

## Security notes

- The PIN never enters this page, its JavaScript, or its storage. It is typed
  only into the popup served from port 5050.
- The app does not call the jsonsigner API directly, so no CORS configuration
  is required.
- No payload or PIN is logged.
- The popup must be allowed for the app's origin. `noopener` must not be added
  to the popup, because the bridge needs `window.opener`.
- If you put a reverse proxy in front of the app and set
  `Cross-Origin-Opener-Policy`, use `same-origin-allow-popups`, not
  `same-origin`, or the popup loses `window.opener`.
- This is a local test client. Do not deploy it as a public signing portal.
  Compose publishes port 7070 on all interfaces; change the mapping to
  `"127.0.0.1:7070:7070"` if you want it reachable only from the local machine.

---

## Troubleshooting

| Symptom | Cause | Action |
| --- | --- | --- |
| "The signing window was blocked" | Popup blocker | Allow popups for `127.0.0.1:7070` |
| "Is jsonsigner running on …" | Signer not running or wrong URL | Start jsonsigner; check `GET /api/health` |
| "Signing window was closed before returning a result" | Popup was closed | Click **Sign JSON** again |
| "Invalid JSON" | Text area is not valid JSON | Fix the syntax shown in the error |
| QR card says the JSON is too large | Envelope exceeds QR capacity | Use the displayed/copied JSON instead |
| Port 7070 already in use | Another process or container | Stop it, or change the published port in Compose |

---

## Tested behavior

Tested end-to-end in headless Chrome against the running jsonsigner and the
real test token:

- the Vue app opened the `5050` popup;
- the payload was transferred and rendered in the popup;
- the public-key list loaded from `GET /api/keys`;
- the PIN was entered only in the popup;
- the 256-byte RSA signature envelope returned to the app and was displayed;
- the QR code was decoded and its content matched the complete envelope JSON;
- no page errors were reported.

The same test passed with the app served directly by `server/server.mjs` and
inside the `node:24-trixie-slim` Docker container on port 7070.
