import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const copyPath = join(here, '..', 'src', 'lib', 'jsonsigner.js')
const sourcePath = join(here, '..', '..', 'VueSRCforMaterialModule', 'jsonsigner.js')

const [copy, source] = await Promise.all([
  readFile(copyPath),
  readFile(sourcePath).catch(() => null)
])

if (!source) {
  console.error(`Source bridge not found at ${sourcePath}`)
  process.exit(1)
}

const digest = createHash('sha256').update(source).digest('hex')

if (!copy.equals(source)) {
  console.error('src/lib/jsonsigner.js differs from ../VueSRCforMaterialModule/jsonsigner.js')
  process.exit(1)
}

console.log('src/lib/jsonsigner.js is byte-identical to ../VueSRCforMaterialModule/jsonsigner.js')
console.log('sha256:', digest)
