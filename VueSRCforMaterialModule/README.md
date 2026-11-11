# JSONsigner bridge for the Material Pass Vue app

One file: `jsonsigner.js`. It sends a JSON payload to the local jsonsigner
popup and resolves with the signed envelope.

## Install

Copy `jsonsigner.js` into the Vue app, for example `src/lib/jsonsigner.js`.

## Use

```vue
<script setup>
import { ref } from 'vue'
import { signJson } from '@/lib/jsonsigner'

const signing = ref(false)

async function signPass(passId) {
  signing.value = true
  try {
    // 1. Ask our own server for the exact payload to sign (recommended).
    const request = await fetch(`/api/passes/${passId}/sign-requests`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'approve-arrival' })
    }).then(async (r) => {
      const body = await r.json()
      if (!r.ok) throw new Error(body.error || 'Could not prepare signing')
      return body
    })

    // 2. Sign locally. The user enters the token PIN in the popup.
    const { envelope, keyId } = await signJson(request.payload)

    // 3. Send the signature to our server for verification.
    const result = await fetch(`/api/passes/${passId}/signatures`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        request_id: request.request_id,
        key_id: keyId,
        envelope
      })
    }).then(async (r) => {
      const body = await r.json()
      if (!r.ok) throw new Error(body.error || 'Signature rejected')
      return body
    })

    return result
  } catch (error) {
    if (error.code !== 'cancelled') alert(error.message)
  } finally {
    signing.value = false
  }
}
</script>
```

If the payload is already available in the browser, call `signJson(payload)`
directly. It must be called synchronously from the click handler so the popup
is not blocked.

## Result

```js
{
  envelope: {
    d: { /* original payload */ },
    t: 1794230400,          // POSIX seconds, set by jsonsigner
    s: "BASE64_SIGNATURE"   // RSA PKCS#1 v1.5 SHA-256
  },
  keyId: "01"               // CKA_ID of the token key used
}
```

The signature covers the exact UTF-8 bytes of the compact, key-sorted document:

```json
{"d":<payload>,"t":<t>}
```

The server must reconstruct those bytes and verify `s` against the signer's
registered certificate.

## Errors

`signJson` rejects with an `Error` whose `code` is one of:

| code | Meaning |
| --- | --- |
| `cancelled` | User clicked Cancel |
| `popup_closed` | Window closed, or jsonsigner not reachable |
| `timeout` | No result before `timeoutMs` (default 5 minutes) |
| `invalid_result` | Malformed message from the popup |
| `invalid_payload` | Payload could not be sent with `postMessage` |

## Configuration

Default signer URL is `http://127.0.0.1:5050`. Override per call:

```js
signJson(payload, { signerUrl: 'http://127.0.0.1:5051' })
```

Do not call `http://127.0.0.1:5050` with `fetch`. jsonsigner has no CORS
support by design; the popup is the supported browser integration.

## Requirements and caveats

- jsonsigner must be running on the client machine at `127.0.0.1:5050`.
- Popups must be allowed for the Vue app's origin.
- Do not add `noopener` to the popup: the bridge needs `window.opener`.
- If the app sets `Cross-Origin-Opener-Policy`, use
  `same-origin-allow-popups` (not `same-origin`), otherwise the popup loses
  `window.opener` and the handshake fails.
- The PIN is typed only in the jsonsigner popup; this module never sees it.
