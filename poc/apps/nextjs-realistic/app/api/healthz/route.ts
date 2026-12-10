// Liveness/readiness for the Docker healthcheck and the Patuvra health gate.
// Must stay fast and must not touch the database.
import { NextResponse } from 'next/server'

export const dynamic = 'force-dynamic'
export const runtime = 'nodejs'

export async function GET(): Promise<Response> {
  return NextResponse.json(
    {
      ok: true,
      release: process.env.RELEASE_ID ?? 'unknown',
      version: process.env.APP_VERSION ?? 'dev',
    },
    { headers: { 'Cache-Control': 'no-store' } },
  )
}
