/**
 * JSONsigner browser bridge (Vue-compatible ES module).
 *
 * Usage:
 *   import { signJson } from '@/lib/jsonsigner'
 *   const { envelope, keyId } = await signJson({ id: '12345', name: 'John' })
 *
 * `envelope` is exactly what jsonsigner returns:
 *   { d: <original payload>, t: <unix seconds>, s: <base64 RSA-SHA256 signature> }
 *
 * The PIN is entered only in the popup served by jsonsigner. It never reaches
 * this page, this module, the caller, or the remote server.
 *
 * Do NOT replace this with fetch('http://127.0.0.1:5050/...'): jsonsigner
 * sends no CORS headers by design, and the PIN must stay behind its origin.
 */

const DEFAULT_SIGNER_URL = 'http://127.0.0.1:5050'
const DEFAULT_TIMEOUT_MS = 5 * 60 * 1000

const EVENTS = {
  ready: 'jsonsigner:ready',
  request: 'jsonsigner:request',
  result: 'jsonsigner:result',
  cancel: 'jsonsigner:cancel'
}

/**
 * Open the local signing popup, send `payload`, and resolve with the signature.
 *
 * @param {unknown} payload Any JSON value (object, array, string, number, boolean, null).
 * @param {{signerUrl?: string, timeoutMs?: number}} [options]
 * @returns {Promise<{envelope: {d: unknown, t: number, s: string}, keyId: string}>}
 *
 * Rejects with an Error. `error.code` is one of:
 *   'cancelled' | 'popup_closed' | 'timeout' | 'invalid_result' | 'invalid_payload'
 */
export function signJson(payload, options = {}) {
  const signerUrl = String(options.signerUrl || DEFAULT_SIGNER_URL).replace(/\/+$/, '')
  const timeoutMs = Number(options.timeoutMs || DEFAULT_TIMEOUT_MS)

  if (payload === undefined) {
    return Promise.reject(new Error('signJson: a JSON payload is required.'))
  }

  let signerOrigin
  try {
    signerOrigin = new URL(signerUrl).origin
  } catch {
    return Promise.reject(new Error(`signJson: invalid signer URL "${signerUrl}".`))
  }

  return new Promise((resolve, reject) => {
    // window.open must run synchronously from a user gesture, otherwise the
    // browser blocks the popup. Do not await anything before calling signJson.
    const popup = window.open(
      signerUrl + '/sign',
      'jsonsigner_' + Math.random().toString(36).slice(2),
      'popup=yes,width=560,height=780,resizable=yes,scrollbars=yes'
    )

    if (!popup) {
      reject(new Error('The signing window was blocked. Allow popups for this site and try again.'))
      return
    }

    let settled = false
    let ready = false
    let watchTimer
    let timeoutTimer

    const cleanup = () => {
      clearInterval(watchTimer)
      clearTimeout(timeoutTimer)
      window.removeEventListener('message', onMessage)
    }

    const settle = (fn, value) => {
      if (settled) return
      settled = true
      cleanup()
      try {
        if (!popup.closed) popup.close()
      } catch {
        /* already closed */
      }
      fn(value)
    }

    const fail = (message, code) => {
      const error = new Error(message)
      error.code = code
      settle(reject, error)
    }

    function onMessage(event) {
      // Only accept messages from the signer origin and from our popup.
      if (event.origin !== signerOrigin) return
      if (event.source !== popup) return

      const message = event.data
      if (!message || typeof message !== 'object') return

      if (message.type === EVENTS.ready) {
        ready = true
        try {
          popup.postMessage({ type: EVENTS.request, payload }, signerOrigin)
        } catch (error) {
          fail('The payload is not JSON-serialisable: ' + error.message, 'invalid_payload')
        }
      } else if (message.type === EVENTS.result) {
        if (!message.envelope || typeof message.envelope.s !== 'string') {
          fail('The signing window returned an invalid result.', 'invalid_result')
          return
        }
        settle(resolve, { envelope: message.envelope, keyId: message.key_id })
      } else if (message.type === EVENTS.cancel) {
        fail('Signing was cancelled.', 'cancelled')
      }
    }

    window.addEventListener('message', onMessage)

    watchTimer = setInterval(() => {
      if (popup.closed && !settled) {
        fail(
          ready
            ? 'The signing window was closed before returning a result.'
            : 'The signing window could not load. Is jsonsigner running on ' + signerUrl + '?',
          'popup_closed'
        )
      }
    }, 500)

    timeoutTimer = setTimeout(() => fail('Signing timed out.', 'timeout'), timeoutMs)
  })
}

export default signJson
