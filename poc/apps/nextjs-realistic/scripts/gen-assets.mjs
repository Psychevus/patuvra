// "prebuild": writes public/big.bin (200 KiB) and public/big.bin.sha256.
// The bytes come from a fixed-seed xorshift32, so every build produces the same file and a test
// can check the download against the published hash (and that nothing in the path altered it).
// Random-looking bytes are incompressible: the 200 KiB really travel through the proxy.
import { createHash } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const SIZE = 200 * 1024
const publicDir = join(dirname(fileURLToPath(import.meta.url)), '..', 'public')

const buf = Buffer.alloc(SIZE)
let x = 0x2545f491
for (let i = 0; i < SIZE; i += 4) {
  x ^= x << 13
  x ^= x >>> 17
  x ^= x << 5
  x >>>= 0
  buf.writeUInt32LE(x, i)
}

const sha256 = createHash('sha256').update(buf).digest('hex')
mkdirSync(publicDir, { recursive: true })
writeFileSync(join(publicDir, 'big.bin'), buf)
writeFileSync(join(publicDir, 'big.bin.sha256'), `${sha256}  big.bin\n`)
console.log(`gen-assets: public/big.bin ${SIZE} bytes sha256=${sha256}`)
