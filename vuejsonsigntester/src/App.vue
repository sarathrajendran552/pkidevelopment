<script setup>
import { computed, nextTick, ref } from 'vue'
import QRCode from 'qrcode'
import { signJson } from './lib/jsonsigner.js'

const signerUrl = String(
  import.meta.env.VITE_JSONSIGNER_URL || 'http://127.0.0.1:5050'
).replace(/\/+$/, '')
const signerLink = signerUrl + '/api/health'

const DEFAULT_PAYLOAD = `{
  "id": "12345",
  "name": "John Doe",
  "department": "Engineering"
}`

const payloadText = ref(DEFAULT_PAYLOAD)
const parseError = ref('')
const status = ref('')
const statusKind = ref('')
const signing = ref(false)

const signedEnvelope = ref(null)
const signedKeyId = ref('')
const qrDataUrl = ref('')
const qrError = ref('')
const resultCard = ref(null)

const prettyResult = computed(() =>
  signedEnvelope.value ? JSON.stringify(signedEnvelope.value, null, 2) : ''
)

const signedAt = computed(() => {
  const seconds = Number(signedEnvelope.value && signedEnvelope.value.t)
  return Number.isFinite(seconds) ? new Date(seconds * 1000).toLocaleString() : ''
})

function setStatus(text, kind = '') {
  status.value = text
  statusKind.value = kind
}

function setParseError(text) {
  parseError.value = text || ''
}

async function showResult(envelope, keyId) {
  signedEnvelope.value = envelope
  signedKeyId.value = keyId || ''
  qrDataUrl.value = ''
  qrError.value = ''

  setStatus('Signed. The envelope below was returned by the signing window.', 'ok')

  await nextTick()
  resultCard.value?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })

  try {
    // Compact JSON keeps the QR code as small as possible while still carrying
    // the complete envelope, including the base64 signature.
    qrDataUrl.value = await QRCode.toDataURL(JSON.stringify(envelope), {
      errorCorrectionLevel: 'L',
      margin: 2,
      width: 640,
      color: { dark: '#000000', light: '#ffffff' }
    })
  } catch {
    qrError.value =
      'The signed JSON is too large to fit in a QR code. The envelope is still shown above.'
  }
}

async function submit() {
  if (signing.value) return

  let payload
  try {
    payload = JSON.parse(payloadText.value)
  } catch (error) {
    setParseError('Invalid JSON: ' + error.message)
    setStatus('Fix the JSON before signing.', 'error')
    return
  }

  setParseError('')
  signing.value = true
  setStatus('Opening the signing window…', 'busy')

  try {
    // Do not await anything before signJson: window.open must run from the
    // click gesture or the browser blocks the popup.
    const { envelope, keyId } = await signJson(payload, { signerUrl })
    await showResult(envelope, keyId)
  } catch (error) {
    if (error && error.code === 'cancelled') {
      setStatus('Signing cancelled.', '')
    } else {
      setStatus((error && error.message) || 'Signing failed.', 'error')
    }
  } finally {
    signing.value = false
  }
}

async function copyResult() {
  try {
    await navigator.clipboard.writeText(prettyResult.value)
    setStatus('Signed JSON copied to the clipboard.', 'ok')
  } catch {
    setStatus('Could not copy automatically. Select the text and copy it manually.', 'error')
  }
}
</script>

<template>
  <main>
    <header>
      <h1>JSON Sign Tester</h1>
      <p class="muted">
        Vue front end for the local signing popup served by
        <a :href="signerLink" target="_blank" rel="noopener noreferrer"><code>{{ signerUrl }}</code></a>.
        The payload is sent to that window; this page only receives the signed envelope.
      </p>
    </header>

    <section class="card">
      <h2>JSON to sign</h2>
      <textarea
        v-model="payloadText"
        spellcheck="false"
        autocomplete="off"
        @keydown.ctrl.enter.prevent="submit"
        @keydown.meta.enter.prevent="submit"
      ></textarea>
      <p v-if="parseError" class="error">{{ parseError }}</p>
      <div class="actions">
        <button type="button" :disabled="signing" @click="submit">
          {{ signing ? 'Signing…' : 'Sign JSON' }}
        </button>
        <span class="muted">Ctrl+Enter also submits. The PIN is entered only in the 5050 popup.</span>
      </div>
      <p class="status" :class="statusKind" role="status" aria-live="polite">{{ status }}</p>
    </section>

    <section v-if="signedEnvelope" ref="resultCard" class="card">
      <h2>Signed JSON returned by jsonsigner</h2>
      <div class="meta">
        <span v-if="signedAt">Signed at: {{ signedAt }}</span>
        <span v-if="signedKeyId">Key ID: {{ signedKeyId }}</span>
      </div>
      <pre>{{ prettyResult }}</pre>
      <div class="actions">
        <button type="button" class="secondary" @click="copyResult">Copy signed JSON</button>
      </div>
    </section>

    <section v-if="signedEnvelope" class="card">
      <h2>QR code of the signed JSON</h2>
      <p class="muted">
        Scan to read the complete envelope, including the signature. The QR code encodes its compact
        JSON form.
      </p>
      <div class="qr-wrap">
        <img
          v-if="qrDataUrl"
          :src="qrDataUrl"
          width="320"
          height="320"
          alt="QR code containing the signed JSON envelope"
        >
        <p v-else-if="qrError" class="error">{{ qrError }}</p>
        <p v-else class="muted">Generating QR code…</p>
      </div>
    </section>

    <section class="card">
      <h2>How the popup works</h2>
      <p class="muted">
        Clicking <strong>Sign JSON</strong> opens <code>/sign</code> on the signer origin. That page
        lists the token's public keys, accepts the PIN, and calls <code>POST /api/sign</code> on the
        same origin. The signed envelope is then sent back here with <code>postMessage</code>.
      </p>
      <p class="muted">
        The PIN never enters this page, its JavaScript, or its origin's storage. A site that serves
        the popup itself could read the PIN; serving it from 5050 keeps it behind the browser's
        same-origin boundary.
      </p>
    </section>
  </main>
</template>
