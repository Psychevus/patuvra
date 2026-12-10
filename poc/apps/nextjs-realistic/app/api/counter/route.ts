// GET  /api/counter  -> current value
// POST /api/counter  -> increments and returns the new value (write traffic during switches)
// 503 when the database is not configured or unreachable.
import { NextResponse } from 'next/server'
import { dbQuery, describeDbError } from '@/lib/db'
import { appVersion, releaseId } from '@/lib/version'

export const dynamic = 'force-dynamic'
export const runtime = 'nodejs'

type CounterRow = { value: string } // bigint arrives as a string from pg

function unavailable(err: unknown): Response {
  const reason = describeDbError(err)
  console.warn(`counter: database unavailable (${reason})`)
  return NextResponse.json(
    { ok: false, db: 'unavailable', reason, version: appVersion() },
    { status: 503, headers: { 'Cache-Control': 'no-store' } },
  )
}

function ok(value: string): Response {
  return NextResponse.json(
    { ok: true, value: Number(value), version: appVersion(), release: releaseId() },
    { headers: { 'Cache-Control': 'no-store' } },
  )
}

export async function GET(): Promise<Response> {
  try {
    const { rows } = await dbQuery<CounterRow>('SELECT value FROM counter WHERE id = 1')
    return ok(rows[0]?.value ?? '0')
  } catch (err) {
    return unavailable(err)
  }
}

export async function POST(): Promise<Response> {
  try {
    const { rows } = await dbQuery<CounterRow>(
      `INSERT INTO counter (id, value) VALUES (1, 1)
       ON CONFLICT (id) DO UPDATE SET value = counter.value + 1
       RETURNING value`,
    )
    return ok(rows[0]?.value ?? '0')
  } catch (err) {
    return unavailable(err)
  }
}
