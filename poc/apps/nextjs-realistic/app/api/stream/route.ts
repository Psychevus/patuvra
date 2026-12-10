// GET /api/stream?seconds=N (1..120, default 10)
// Chunked text/plain: a "start" line at once, one "tick" line per second for N seconds, then a
// "done" line. If the server reaches the end of its shutdown grace period first, the stream ends
// with an "aborted ... reason=shutdown" line instead (a clean end, not a cut connection).
import { lifecycle } from '@/lib/lifecycle'
import { intParam } from '@/lib/params'
import { appVersion, releaseId } from '@/lib/version'

export const dynamic = 'force-dynamic'
export const runtime = 'nodejs'

export async function GET(request: Request): Promise<Response> {
  const seconds = intParam(new URL(request.url), 'seconds', 10, 1, 120)
  const version = appVersion()
  const release = releaseId()
  const life = lifecycle()
  const encoder = new TextEncoder()
  let cleanup = (): void => {}

  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      let n = 0
      let closed = false

      const write = (line: string): void => {
        if (closed) return
        try {
          controller.enqueue(encoder.encode(`${line}\n`))
        } catch {
          cleanup() // consumer went away between ticks
        }
      }
      const end = (line: string): void => {
        if (closed) return
        write(line)
        cleanup()
        try {
          controller.close()
        } catch {
          // already closed or cancelled
        }
      }
      const onStop = (): void => end(`aborted n=${n}/${seconds} reason=shutdown version=${version}`)

      const timer = setInterval(() => {
        n += 1
        write(
          `tick n=${n}/${seconds} version=${version} release=${release} ` +
            `draining=${life.draining} t=${new Date().toISOString()}`,
        )
        if (n >= seconds) end(`done n=${n} version=${version}`)
      }, 1000)

      cleanup = () => {
        closed = true
        clearInterval(timer)
        life.stopSignal.removeEventListener('abort', onStop)
      }
      life.stopSignal.addEventListener('abort', onStop, { once: true })

      write(`start seconds=${seconds} version=${version} release=${release} t=${new Date().toISOString()}`)
      if (life.stopSignal.aborted) onStop()
    },
    cancel() {
      cleanup()
    },
  })

  return new Response(body, {
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      // no-transform: keeps any gzip layer (app, proxy, CDN) from buffering the lines
      'Cache-Control': 'no-cache, no-transform',
      'X-Accel-Buffering': 'no',
    },
  })
}
