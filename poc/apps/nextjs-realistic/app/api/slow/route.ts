// GET /api/slow?ms=N (0..60000, default 1000): answers after N ms.
// Started before a release switch, it must still complete on the old release while it drains.
import { NextResponse } from 'next/server'
import { lifecycle } from '@/lib/lifecycle'
import { intParam } from '@/lib/params'
import { appVersion, releaseId } from '@/lib/version'

export const dynamic = 'force-dynamic'
export const runtime = 'nodejs'

/** Resolves after `ms`, or early if the client disconnects (nobody is waiting any more). */
function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) return resolve()
    const done = (): void => {
      clearTimeout(timer)
      signal.removeEventListener('abort', done)
      resolve()
    }
    const timer = setTimeout(done, ms)
    signal.addEventListener('abort', done, { once: true })
  })
}

export async function GET(request: Request): Promise<Response> {
  const ms = intParam(new URL(request.url), 'ms', 1000, 0, 60_000)
  const started = Date.now()
  const drainingAtStart = lifecycle().draining
  await sleep(ms, request.signal)
  return NextResponse.json(
    {
      ok: true,
      requested_ms: ms,
      slept_ms: Date.now() - started,
      version: appVersion(),
      release: releaseId(),
      draining_at_start: drainingAtStart,
      draining_at_end: lifecycle().draining,
    },
    { headers: { 'Cache-Control': 'no-store' } },
  )
}
