// Shutdown state shared with server.mjs through globalThis (route handlers run in the same
// Node.js process). server.mjs sets `draining` when SIGTERM arrives and aborts `stopSignal`
// shortly before its grace period ends, so streams can finish with a clean last line instead
// of being cut mid-chunk.
export type Lifecycle = {
  draining: boolean
  drainStartedAt: number
  stopSignal: AbortSignal
}

type WithLifecycle = typeof globalThis & { __patuvraLifecycle?: Lifecycle }

// Used under `next dev` (no custom server): never drains.
const fallback: Lifecycle = {
  draining: false,
  drainStartedAt: 0,
  stopSignal: new AbortController().signal,
}

export function lifecycle(): Lifecycle {
  return (globalThis as WithLifecycle).__patuvraLifecycle ?? fallback
}
