// GET /api/events?seconds=N (1..120, default 30): Server-Sent Events.
//   event: hello      once, with version/release and where the count resumes
//   event: heartbeat  every second, `id:` = n, so a reconnecting EventSource sends Last-Event-ID
//                     and the count continues (possibly on the other release) instead of restarting
//   event: done       after n = N; the stream then ends
//   event: shutdown   if the server's grace period runs out first; EventSource reconnects by itself
// A request whose Last-Event-ID is already >= N gets 204, which tells EventSource to stop.
import { lifecycle } from '@/lib/lifecycle'
import { intParam } from '@/lib/params'
import { appVersion, releaseId } from '@/lib/version'

export const dynamic = 'force-dynamic'
export const runtime = 'nodejs'

export async function GET(request: Request): Promise<Response> {
  const seconds = intParam(new URL(request.url), 'seconds', 30, 1, 120)
  const lastId = Number.parseInt(request.headers.get('last-event-id') ?? '', 10)
  const resumeFrom = Number.isFinite(lastId) && lastId > 0 ? lastId : 0
  if (resumeFrom >= seconds) return new Response(null, { status: 204 })

  const version = appVersion()
  const release = releaseId()
  const life = lifecycle()
  const encoder = new TextEncoder()
  let cleanup = (): void => {}

  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      let n = resumeFrom
      let closed = false

      const send = (event: string, data: object, id?: number): void => {
        if (closed) return
        const idLine = id === undefined ? '' : `id: ${id}\n`
        try {
          controller.enqueue(encoder.encode(`${idLine}event: ${event}\ndata: ${JSON.stringify(data)}\n\n`))
        } catch {
          cleanup()
        }
      }
      const end = (event: string, data: object): void => {
        if (closed) return
        send(event, data)
        cleanup()
        try {
          controller.close()
        } catch {
          // already closed or cancelled
        }
      }
      const onStop = (): void => end('shutdown', { n, seconds, version, release })

      const timer = setInterval(() => {
        n += 1
        send('heartbeat', { n, seconds, version, release, draining: life.draining, ts: new Date().toISOString() }, n)
        if (n >= seconds) end('done', { n, version, release })
      }, 1000)

      cleanup = () => {
        closed = true
        clearInterval(timer)
        life.stopSignal.removeEventListener('abort', onStop)
      }
      life.stopSignal.addEventListener('abort', onStop, { once: true })

      // retry: reconnect delay hint (ms) for EventSource after the stream ends or breaks
      try {
        controller.enqueue(encoder.encode('retry: 1000\n\n'))
      } catch {
        cleanup()
      }
      send('hello', { version, release, seconds, resume_from: resumeFrom })
      if (life.stopSignal.aborted) onStop()
    },
    cancel() {
      cleanup()
    },
  })

  return new Response(body, {
    headers: {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      'X-Accel-Buffering': 'no',
    },
  })
}
