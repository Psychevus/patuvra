// GET /api/env-report: which expected env vars and secrets are present. Names and booleans
// only; values are never returned.
import { NextResponse } from 'next/server'
import { listSecretFiles, SECRETS_DIR, secretSource } from '@/lib/secret'

export const dynamic = 'force-dynamic'
export const runtime = 'nodejs'

const EXPECTED_ENV = [
  'APP_VERSION',
  'RELEASE_ID',
  'PORT',
  'HOSTNAME',
  'NODE_ENV',
  'NEXT_TELEMETRY_DISABLED',
  'SHUTDOWN_TIMEOUT_MS',
] as const

const EXPECTED_SECRETS = ['DATABASE_URL'] as const

export async function GET(): Promise<Response> {
  const env: Record<string, boolean> = {}
  for (const name of EXPECTED_ENV) env[name] = process.env[name] !== undefined

  // 'file' = /run/secrets/<NAME>, 'env' = environment fallback, 'missing' = neither
  const secrets: Record<string, string> = {}
  for (const name of EXPECTED_SECRETS) secrets[name] = secretSource(name)

  return NextResponse.json(
    { env, secrets, secrets_dir: SECRETS_DIR, secret_files: listSecretFiles() },
    { headers: { 'Cache-Control': 'no-store' } },
  )
}
