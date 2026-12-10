// Plain-JS twin of lib/secret.ts for server.mjs and scripts/migrate.mjs, which run outside the
// Next.js bundle. Reads /run/secrets/<NAME> first, then the environment variable <NAME>.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const NAME_RE = /^[A-Z_][A-Z0-9_]{0,63}$/
export const SECRETS_DIR = process.env.SECRETS_DIR || '/run/secrets'

/** @param {string} name @returns {string | undefined} */
export function readSecret(name) {
  if (!NAME_RE.test(name)) throw new Error(`invalid secret name: ${name}`)
  try {
    const value = readFileSync(join(SECRETS_DIR, name), 'utf8').replace(/[\r\n]+$/, '')
    if (value !== '') return value
  } catch (err) {
    if (err?.code !== 'ENOENT') {
      console.warn(`secret file ${join(SECRETS_DIR, name)} not readable (${err?.code}); falling back to env`)
    }
  }
  const fromEnv = process.env[name]
  return fromEnv ? fromEnv : undefined
}
