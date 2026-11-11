import { createReadStream } from 'node:fs'
import { stat } from 'node:fs/promises'
import { createServer } from 'node:http'
import { extname, join, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = fileURLToPath(new URL('.', import.meta.url))
const DIST_DIR = resolve(process.env.DIST_DIR || join(here, '..', 'dist'))
const HOST = process.env.HOST || '0.0.0.0'
const PORT = Number(process.env.PORT || 7070)

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.map': 'application/json; charset=utf-8'
}

// The test page needs no network access of its own. Opening a popup and using
// postMessage are not restricted by CSP.
const SECURITY_HEADERS = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
    "img-src 'self' data:; connect-src 'self'; base-uri 'none'; " +
    "form-action 'none'; frame-ancestors 'none'"
}

async function findFile(pathname) {
  let candidate = resolve(DIST_DIR, '.' + pathname)
  if (candidate !== DIST_DIR && !candidate.startsWith(DIST_DIR + sep)) {
    return null
  }

  let info = await stat(candidate).catch(() => null)
  if (info && info.isDirectory()) {
    candidate = join(candidate, 'index.html')
    info = await stat(candidate).catch(() => null)
  }

  if (!info || !info.isFile()) {
    return null
  }

  return { path: candidate, size: info.size }
}

function send(response, statusCode, body, contentType) {
  const payload = Buffer.from(body)
  response.writeHead(statusCode, {
    ...SECURITY_HEADERS,
    'Content-Type': contentType,
    'Content-Length': payload.length
  })
  response.end(payload)
}

const server = createServer(async (request, response) => {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    response.writeHead(405, { ...SECURITY_HEADERS, Allow: 'GET, HEAD' })
    response.end()
    return
  }

  let pathname
  try {
    pathname = decodeURIComponent(new URL(request.url, 'http://localhost').pathname)
  } catch {
    send(response, 400, 'Bad request\n', 'text/plain; charset=utf-8')
    return
  }

  if (pathname === '/favicon.ico') {
    response.writeHead(204, SECURITY_HEADERS)
    response.end()
    return
  }

  let file = await findFile(pathname)

  // SPA fallback: extensionless paths are handled by the Vue app.
  if (!file && extname(pathname) === '') {
    file = await findFile('/index.html')
  }

  if (!file) {
    send(response, 404, 'Not found\n', 'text/plain; charset=utf-8')
    return
  }

  response.writeHead(200, {
    ...SECURITY_HEADERS,
    'Content-Type': MIME_TYPES[extname(file.path).toLowerCase()] || 'application/octet-stream',
    'Content-Length': file.size
  })

  if (request.method === 'HEAD') {
    response.end()
    return
  }

  const stream = createReadStream(file.path)
  stream.on('error', () => {
    if (!response.headersSent) {
      send(response, 500, 'Internal server error\n', 'text/plain; charset=utf-8')
    } else {
      response.destroy()
    }
  })
  stream.pipe(response)
})

server.listen(PORT, HOST, () => {
  console.log(`vuejsonsigntester listening on http://${HOST}:${PORT}/`)
  console.log(`  Serving: ${DIST_DIR}`)
})

function shutdown() {
  server.close(() => process.exit(0))
}

process.on('SIGINT', shutdown)
process.on('SIGTERM', shutdown)
