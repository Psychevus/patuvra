'use client'

// Client component (a hashed /_next/static chunk) that keeps a WebSocket to /ws open and
// reconnects after the server closes it, e.g. with 1001 when a release drains.
import { useEffect, useState } from 'react'

type ServerMessage = { type?: string; n?: number; version?: string }

export default function LiveTicks() {
  const [status, setStatus] = useState('connecting')
  const [last, setLast] = useState('')

  useEffect(() => {
    let ws: WebSocket | null = null
    let retry: ReturnType<typeof setTimeout> | undefined
    let stopped = false

    const connect = (): void => {
      const proto = window.location.protocol === 'https:' ? 'wss' : 'ws'
      ws = new WebSocket(`${proto}://${window.location.host}/ws`)
      ws.onopen = () => setStatus('open')
      ws.onmessage = (ev: MessageEvent) => {
        try {
          const msg = JSON.parse(String(ev.data)) as ServerMessage
          if (msg.type === 'tick') setLast(`tick ${msg.n} from ${msg.version}`)
        } catch {
          // not JSON: ignore
        }
      }
      ws.onclose = (ev: CloseEvent) => {
        setStatus(`closed (${ev.code}), reconnecting`)
        if (!stopped) retry = setTimeout(connect, 1000)
      }
    }

    connect()
    return () => {
      stopped = true
      if (retry !== undefined) clearTimeout(retry)
      ws?.close()
    }
  }, [])

  return (
    <p data-testid="ws">
      WebSocket: {status}
      {last ? ` | ${last}` : ''}
    </p>
  )
}
