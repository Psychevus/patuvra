// Lazily created Postgres pool. Nothing connects at import time (next build imports route
// modules), and a missing or unreachable database surfaces as an error the caller handles.
import { Pool, type QueryResult, type QueryResultRow } from 'pg'
import { readSecret } from './secret'

// One pool per process even if several route bundles include this module. server.mjs closes it
// on shutdown under the same key.
type WithPool = typeof globalThis & { __nextjsRealisticPgPool?: Pool | null }

export class DbUnavailableError extends Error {}

export function getPool(): Pool | null {
  const g = globalThis as WithPool
  if (g.__nextjsRealisticPgPool !== undefined) return g.__nextjsRealisticPgPool
  const connectionString = readSecret('DATABASE_URL')
  if (!connectionString) {
    g.__nextjsRealisticPgPool = null
    return null
  }
  const pool = new Pool({
    connectionString,
    application_name: 'nextjs-realistic-web',
    max: 5,
    connectionTimeoutMillis: 2_000, // fail fast: pages render "db: unavailable" instead of hanging
    idleTimeoutMillis: 30_000,
    statement_timeout: 5_000,
    query_timeout: 6_000,
  })
  // An idle client losing its connection (database restart) emits 'error' on the pool;
  // unhandled, that would crash the process.
  pool.on('error', (err) => console.warn(`postgres pool: idle client error: ${err.message}`))
  g.__nextjsRealisticPgPool = pool
  return pool
}

export async function dbQuery<R extends QueryResultRow>(text: string, values: unknown[] = []): Promise<QueryResult<R>> {
  const pool = getPool()
  if (!pool) throw new DbUnavailableError('DATABASE_URL is not configured')
  return pool.query<R>(text, values)
}

/** Short, value-free description of a database error for logs and JSON responses. */
export function describeDbError(err: unknown): string {
  if (err instanceof DbUnavailableError) return 'not configured'
  const code = (err as { code?: unknown }).code
  return typeof code === 'string' ? code : 'unreachable'
}
