// GET /api/jobs/last: the newest row written by the in-process heartbeat job (server.mjs,
// every 10 s). Shows that background work keeps running across a release switch and which
// release/version wrote last.
import { NextResponse } from 'next/server'
import { dbQuery, describeDbError } from '@/lib/db'
import { appVersion } from '@/lib/version'

export const dynamic = 'force-dynamic'
export const runtime = 'nodejs'

type HeartbeatRow = { release: string; app_version: string | null; ts: Date }

export async function GET(): Promise<Response> {
  try {
    // to_jsonb(h)->>'app_version' is NULL (not an error) while migration 002 is not applied yet
    const { rows } = await dbQuery<HeartbeatRow>(
      `SELECT h.release, to_jsonb(h)->>'app_version' AS app_version, h.ts
         FROM job_heartbeats h
        ORDER BY h.ts DESC, h.id DESC
        LIMIT 1`,
    )
    const row = rows[0]
    const last = row
      ? {
          release: row.release,
          app_version: row.app_version,
          ts: row.ts.toISOString(),
          age_seconds: Math.round((Date.now() - row.ts.getTime()) / 100) / 10,
        }
      : null
    return NextResponse.json({ ok: true, last, version: appVersion() }, { headers: { 'Cache-Control': 'no-store' } })
  } catch (err) {
    const reason = describeDbError(err)
    console.warn(`jobs/last: database unavailable (${reason})`)
    return NextResponse.json(
      { ok: false, db: 'unavailable', reason, version: appVersion() },
      { status: 503, headers: { 'Cache-Control': 'no-store' } },
    )
  }
}
