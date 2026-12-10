// Secrets arrive as files in /run/secrets/<NAME> (Patuvra materialises them on tmpfs).
// Read the file first, then fall back to the environment variable of the same name.
// Never log or return secret values from here to clients; callers report names only.
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

const NAME_RE = /^[A-Z_][A-Z0-9_]{0,63}$/
export const SECRETS_DIR = process.env.SECRETS_DIR || '/run/secrets'

export type SecretSource = 'file' | 'env' | 'missing'

const warned = new Set<string>()

function readSecretFile(name: string): string | undefined {
  if (!NAME_RE.test(name)) throw new Error(`invalid secret name: ${name}`)
  try {
    // strip the trailing newline that `echo value > file` adds; keep everything else verbatim
    const value = readFileSync(join(SECRETS_DIR, name), 'utf8').replace(/[\r\n]+$/, '')
    return value === '' ? undefined : value
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code !== 'ENOENT' && !warned.has(name)) {
      // e.g. EACCES when the file belongs to another uid: worth knowing, never fatal
      warned.add(name)
      console.warn(`secret file ${join(SECRETS_DIR, name)} not readable (${code}); falling back to env`)
    }
    return undefined
  }
}

export function readSecret(name: string): string | undefined {
  const fromFile = readSecretFile(name)
  if (fromFile !== undefined) return fromFile
  const fromEnv = process.env[name]
  return fromEnv ? fromEnv : undefined
}

export function secretSource(name: string): SecretSource {
  if (readSecretFile(name) !== undefined) return 'file'
  return process.env[name] ? 'env' : 'missing'
}

/** Names (never contents) of the files in the secrets directory. */
export function listSecretFiles(): string[] {
  try {
    return readdirSync(SECRETS_DIR)
      .filter((name) => NAME_RE.test(name))
      .sort()
  } catch {
    return []
  }
}
