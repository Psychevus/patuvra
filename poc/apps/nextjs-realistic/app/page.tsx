// SSR on every request: server time, APP_VERSION and the DB-backed counter. If the database is
// missing or unreachable the page still renders (200) and says "db: unavailable".
import { dbQuery, describeDbError } from '@/lib/db'
import { appVersion, releaseId } from '@/lib/version'
import LiveTicks from './_components/live-ticks'

export const dynamic = 'force-dynamic'

async function readCounter(): Promise<number | null> {
  try {
    const { rows } = await dbQuery<{ value: string }>('SELECT value FROM counter WHERE id = 1')
    return Number(rows[0]?.value ?? 0)
  } catch (err) {
    console.warn(`page /: database unavailable (${describeDbError(err)})`)
    return null
  }
}

const ENDPOINTS: Array<[string, string]> = [
  ['/api/healthz', 'health (no database)'],
  ['/api/stream?seconds=10', 'chunked text stream, one line per second'],
  ['/api/events?seconds=10', 'server-sent events'],
  ['/api/slow?ms=3000', 'slow response'],
  ['/api/counter', 'counter (POST increments)'],
  ['/api/jobs/last', 'latest background-job heartbeat'],
  ['/api/env-report', 'env vars and secrets present (names only)'],
  ['/big.bin', '200 KiB static file (sha256 in /big.bin.sha256)'],
]

export default async function Home() {
  const counter = await readCounter()
  return (
    <main>
      <h1>
        {/* plain <img>: images.unoptimized, nothing written to .next/cache */}
        <img src="/logo.svg" alt="" width={40} height={40} />
        nextjs-realistic
      </h1>
      <dl>
        <dt>version</dt>
        <dd data-testid="version">{appVersion()}</dd>
        <dt>release</dt>
        <dd data-testid="release">{releaseId()}</dd>
        <dt>server time</dt>
        <dd data-testid="server-time">{new Date().toISOString()}</dd>
        <dt>database</dt>
        <dd data-testid="db">{counter === null ? 'db: unavailable' : `db: ok, counter: ${counter}`}</dd>
      </dl>
      <LiveTicks />
      <h2>Endpoints</h2>
      <ul>
        {ENDPOINTS.map(([href, label]) => (
          <li key={href}>
            <a href={href}>
              <code>{href}</code>
            </a>{' '}
            {label}
          </li>
        ))}
        <li>
          <code>/ws</code> WebSocket: echo plus a tick every second
        </li>
      </ul>
    </main>
  )
}
