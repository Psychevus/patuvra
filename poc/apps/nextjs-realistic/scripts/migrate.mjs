// Migration runner: plain 'pg', idempotent, safe when two releases start at the same time.
//
//   1. connect (retrying while the database starts, up to MIGRATE_CONNECT_WAIT_MS)
//   2. take a session-level Postgres advisory lock; a second runner waits here, then finds
//      nothing left to do. The lock dies with the connection, so a crash cannot leave it held.
//   3. create schema_migrations if needed, then apply each migrations/NNN_name.sql not yet
//      recorded, each in its own transaction together with its schema_migrations row.
//
// Exit 0: schema is current (or no DATABASE_URL configured, or SKIP_MIGRATIONS=1).
// Exit 1: anything failed. The container stops before server.mjs starts, so the health gate
//         never sees a healthy release and Patuvra keeps the previous one.
//
// Test knobs: MIGRATE_TARGET=001 applies migrations up to that version only (to deploy an "old"
// schema), MIGRATE_FORCE_FAIL=1 fails on purpose after taking the lock, MIGRATE_HOLD_LOCK_MS
// keeps the lock that long before migrating (makes the two-runners race easy to observe).
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { readSecret } from './secret.mjs'

// require(): resolves pg's CommonJS entry, the one Next.js traces into .next/standalone.
const require = createRequire(import.meta.url)
const { Client } = require('pg')

const MIGRATIONS_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'migrations')
const FILE_RE = /^(\d{3})_([a-z0-9_]+)\.sql$/
// Any bigint unique among the advisory locks used in this database.
const LOCK_KEY = '7270010001'

function intEnv(name, fallback) {
  const n = Number.parseInt(process.env[name] ?? '', 10)
  return Number.isFinite(n) && n >= 0 ? n : fallback
}

const CONNECT_WAIT_MS = intEnv('MIGRATE_CONNECT_WAIT_MS', 30_000)
const LOCK_WAIT_MS = intEnv('MIGRATE_LOCK_WAIT_MS', 60_000)
const HOLD_LOCK_MS = intEnv('MIGRATE_HOLD_LOCK_MS', 0)
const TARGET = process.env.MIGRATE_TARGET || null

function log(level, msg, extra = {}) {
  console.log(JSON.stringify({ ts: new Date().toISOString(), level, component: 'migrate', msg, ...extra }))
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

function loadMigrations() {
  const migrations = readdirSync(MIGRATIONS_DIR)
    .filter((file) => FILE_RE.test(file))
    .sort()
    .map((file) => {
      const [, version, name] = FILE_RE.exec(file)
      const sql = readFileSync(join(MIGRATIONS_DIR, file), 'utf8')
      const checksum = createHash('sha256').update(sql).digest('hex')
      return { version, name, file, sql, checksum }
    })
  const versions = migrations.map((m) => m.version)
  if (new Set(versions).size !== versions.length) throw new Error(`duplicate migration versions in ${MIGRATIONS_DIR}`)
  if (TARGET && !versions.includes(TARGET)) throw new Error(`MIGRATE_TARGET=${TARGET} matches no migration file`)
  return TARGET ? migrations.filter((m) => m.version <= TARGET) : migrations
}

async function connectWithRetry(connectionString) {
  const deadline = Date.now() + CONNECT_WAIT_MS
  for (let attempt = 1; ; attempt += 1) {
    const client = new Client({
      connectionString,
      application_name: 'nextjs-realistic-migrate',
      connectionTimeoutMillis: 3_000,
    })
    client.on('error', (err) => log('warn', 'connection error', { error: err.message }))
    try {
      await client.connect()
      return client
    } catch (err) {
      client.end().catch(() => {}) // not awaited: on a failed connect pg may never emit 'end'
      if (Date.now() >= deadline) {
        throw new Error(`database not reachable after ${attempt} attempts: ${err.message}`)
      }
      log('warn', 'database not reachable yet, retrying', { attempt, error: err.message })
      await sleep(1_000)
    }
  }
}

async function acquireLock(client) {
  const started = Date.now()
  let announced = false
  for (;;) {
    const { rows } = await client.query('SELECT pg_try_advisory_lock($1::bigint) AS locked', [LOCK_KEY])
    if (rows[0].locked) return Date.now() - started
    if (!announced) {
      log('info', 'another process holds the migration lock; waiting')
      announced = true
    }
    if (Date.now() - started > LOCK_WAIT_MS) throw new Error(`gave up waiting ${LOCK_WAIT_MS} ms for the migration lock`)
    await sleep(500)
  }
}

async function migrate(client, migrations) {
  await client.query(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version    text        PRIMARY KEY,
      name       text        NOT NULL,
      checksum   text        NOT NULL,
      applied_at timestamptz NOT NULL DEFAULT now()
    )`)
  const { rows } = await client.query('SELECT version, checksum FROM schema_migrations')
  const applied = new Map(rows.map((r) => [r.version, r.checksum]))

  const known = new Set(migrations.map((m) => m.version))
  const newer = [...applied.keys()].filter((v) => !known.has(v)).sort()
  if (newer.length) {
    // e.g. a rollback to an older release: fine as long as every migration is expand-only
    log('info', 'database has migrations this release does not know (expected after a rollback)', { versions: newer })
  }

  let count = 0
  for (const m of migrations) {
    const previous = applied.get(m.version)
    if (previous !== undefined) {
      if (previous !== m.checksum) {
        log('warn', 'migration file changed after it was applied; not re-running it', { version: m.version, file: m.file })
      }
      continue
    }
    const t0 = Date.now()
    await client.query('BEGIN')
    try {
      // do not queue behind a long transaction (and block everyone queued behind us) forever
      await client.query("SET LOCAL lock_timeout = '10s'")
      await client.query(m.sql)
      await client.query('INSERT INTO schema_migrations (version, name, checksum) VALUES ($1, $2, $3)', [
        m.version,
        m.name,
        m.checksum,
      ])
      await client.query('COMMIT')
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {})
      throw new Error(`migration ${m.file} failed: ${err.message}`)
    }
    count += 1
    log('info', 'applied migration', { version: m.version, name: m.name, ms: Date.now() - t0 })
  }
  return count
}

async function main() {
  if (process.env.SKIP_MIGRATIONS === '1') {
    log('info', 'SKIP_MIGRATIONS=1: not running migrations')
    return
  }
  const connectionString = readSecret('DATABASE_URL')
  if (!connectionString) {
    log('warn', 'no DATABASE_URL (secret file or env): skipping migrations; the app runs without a database')
    return
  }
  const migrations = loadMigrations()
  const client = await connectWithRetry(connectionString)
  let locked = false
  try {
    const waitedMs = await acquireLock(client)
    locked = true
    log('info', 'migration lock acquired', { waited_ms: waitedMs })
    if (HOLD_LOCK_MS > 0) {
      log('info', 'MIGRATE_HOLD_LOCK_MS: holding the lock', { ms: HOLD_LOCK_MS })
      await sleep(HOLD_LOCK_MS)
    }
    if (process.env.MIGRATE_FORCE_FAIL === '1') throw new Error('MIGRATE_FORCE_FAIL=1: failing on purpose (test knob)')
    const count = await migrate(client, migrations)
    const latest = migrations.at(-1)?.version ?? null
    log('info', count ? `applied ${count} migration(s)` : 'schema already up to date', { latest, target: TARGET })
  } finally {
    if (locked) await client.query('SELECT pg_advisory_unlock($1::bigint)', [LOCK_KEY]).catch(() => {})
    await Promise.race([client.end().catch(() => {}), sleep(2_000)])
  }
}

main().then(
  () => process.exit(0),
  (err) => {
    log('error', 'migration failed; refusing to start the server', { error: err.message })
    process.exit(1)
  },
)
