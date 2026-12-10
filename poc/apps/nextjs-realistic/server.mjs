// Custom server around Next.js' request handler.
//
// It exists for what the stock standalone server.js cannot do:
//   * one port (PORT, default 3000) for Next.js pages/routes and the /ws WebSocket ('ws');
//   * X-App-Version on every response, so tests can tell releases apart across a switch;
//   * the in-process heartbeat job (job_heartbeats, every JOB_INTERVAL_MS);
//   * graceful shutdown: on SIGTERM stop accepting connections, close WebSockets with 1001,
//     let in-flight requests finish for up to SHUTDOWN_TIMEOUT_MS (25 s), then exit 0.
//
// Runs from the standalone output (/app in the image) or from the project root after
// `next build` (`npm start`). `node server.mjs --dev` runs Next.js in dev mode instead.
import { existsSync, lstatSync, mkdirSync, readFileSync, readlinkSync } from 'node:fs'
import { createServer } from 'node:http'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { readSecret } from './scripts/secret.mjs'

const dir = dirname(fileURLToPath(import.meta.url))
process.chdir(dir)
const dev = process.argv.includes('--dev')
// before Next.js is loaded (require() below, not a hoisted import)
process.env.NODE_ENV = dev ? 'development' : 'production'

function intEnv(name, fallback) {
  const n = Number.parseInt(process.env[name] ?? '', 10)
  return Number.isFinite(n) && n >= 0 ? n : fallback
}

const PORT = intEnv('PORT', 3000)
// Patuvra contract: listen on all interfaces. HOSTNAME is not used here (Docker sets it to the
// container id unless overridden); the image sets HOSTNAME=0.0.0.0 for the stock server.js.
const LISTEN_HOST = '0.0.0.0'
const VERSION = process.env.APP_VERSION ?? 'dev'
const RELEASE = process.env.RELEASE_ID ?? 'unknown'
const VERSION_HEADER = VERSION.replace(/[^\x20-\x7e]/g, '?') // never let a bad value break responses
const SHUTDOWN_TIMEOUT_MS = intEnv('SHUTDOWN_TIMEOUT_MS', 25_000)
const STREAM_STOP_LEAD_MS = 1_500 // streams get their clean last line this long before the deadline
// Longer than the proxy's idle keep-alive (Caddy's default is 2 min), so Caddy never reuses a
// connection that Node is closing at the same moment (a classic source of sporadic 502s).
const KEEP_ALIVE_TIMEOUT_MS = intEnv('KEEP_ALIVE_TIMEOUT_MS', 125_000)
const JOB_INTERVAL_MS = intEnv('JOB_INTERVAL_MS', 10_000) || 10_000
const WS_TICK_MS = 1_000

function log(level, msg, extra = {}) {
  console.log(
    JSON.stringify({ ts: new Date().toISOString(), level, component: 'server', msg, version: VERSION, release: RELEASE, ...extra }),
  )
}

const sleep = (ms) => new Promise((done) => setTimeout(done, ms))

// --- shutdown state shared with route handlers (lib/lifecycle.ts) ----------------------------
const stopController = new AbortController()
const lifecycle = { draining: false, drainStartedAt: 0, stopSignal: stopController.signal }
globalThis.__patuvraLifecycle = lifecycle

// --- read-only root filesystem: the image links .next/cache -> /tmp/next-cache (tmpfs) --------
try {
  const cacheLink = join(dir, '.next', 'cache')
  if (lstatSync(cacheLink).isSymbolicLink()) {
    mkdirSync(resolve(dirname(cacheLink), readlinkSync(cacheLink)), { recursive: true })
  }
} catch {
  // no .next/cache (dev) or a real directory: nothing to prepare
}

// --- Next.js -----------------------------------------------------------------------------------
// The build serialised the resolved config into .next/required-server-files.json. The stock
// standalone server.js hands that config to Next's config loader through this variable, which
// also stops the loader from needing build-time modules (webpack) that standalone does not
// contain. Do the same; it is equally valid when running from the project root after a build.
const requiredServerFiles = join(dir, '.next', 'required-server-files.json')
if (!dev && existsSync(requiredServerFiles)) {
  process.env.__NEXT_PRIVATE_STANDALONE_CONFIG = JSON.stringify(JSON.parse(readFileSync(requiredServerFiles, 'utf8')).config)
}

// require() on purpose: resolves the CommonJS entry points, which are the files Next.js traces
// into .next/standalone/node_modules (the Dockerfile adds 'ws' and checks all three).
const require = createRequire(import.meta.url)
const nextModule = require('next')
const createNextApp = typeof nextModule === 'function' ? nextModule : nextModule.default
const { WebSocket, WebSocketServer } = require('ws')
const pg = require('pg')

const app = createNextApp({ dev, dir, hostname: 'localhost', port: PORT })
const handle = app.getRequestHandler()

// --- heartbeat job -----------------------------------------------------------------------------
const databaseUrl = readSecret('DATABASE_URL')
const jobPool = databaseUrl
  ? new pg.Pool({
      connectionString: databaseUrl,
      application_name: 'nextjs-realistic-job',
      max: 1,
      connectionTimeoutMillis: 3_000,
      idleTimeoutMillis: 30_000,
      statement_timeout: 5_000,
    })
  : null
jobPool?.on('error', (err) => log('warn', 'job pool: idle client error', { error: err.message }))

let jobTimer
let jobBusy = false
let jobHealthy = null // log state changes only, not every 10 s
let jobWritesVersion = true

async function heartbeat() {
  if (!jobPool || jobBusy || lifecycle.draining) return
  jobBusy = true
  try {
    if (jobWritesVersion) {
      try {
        await jobPool.query('INSERT INTO job_heartbeats (release, app_version) VALUES ($1, $2)', [RELEASE, VERSION])
      } catch (err) {
        if (err.code !== '42703') throw err // 42703 undefined_column: schema is before migration 002
        jobWritesVersion = false
        log('info', 'job_heartbeats.app_version does not exist yet; writing heartbeats without it')
      }
    }
    if (!jobWritesVersion) await jobPool.query('INSERT INTO job_heartbeats (release) VALUES ($1)', [RELEASE])
    if (jobHealthy !== true) log('info', 'heartbeat job: writing to job_heartbeats', { interval_ms: JOB_INTERVAL_MS })
    jobHealthy = true
  } catch (err) {
    if (jobHealthy !== false) log('warn', 'heartbeat job: database unavailable, will keep trying', { error: err.message })
    jobHealthy = false
  } finally {
    jobBusy = false
  }
}

// --- HTTP --------------------------------------------------------------------------------------
let inflight = 0

const server = createServer((req, res) => {
  inflight += 1
  res.once('close', () => {
    inflight -= 1
  })
  res.setHeader('X-App-Version', VERSION_HEADER)
  // while draining, a kept-alive connection gets this one last response and is then closed
  if (lifecycle.draining) res.setHeader('Connection', 'close')
  handle(req, res).catch((err) => {
    log('error', 'request handler failed', { method: req.method, url: req.url, error: String(err?.stack ?? err) })
    if (!res.headersSent) {
      res.statusCode = 500
      res.end('internal error\n')
    } else {
      res.destroy()
    }
  })
})
server.keepAliveTimeout = KEEP_ALIVE_TIMEOUT_MS

// --- WebSocket /ws -----------------------------------------------------------------------------
const wss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 })
wss.on('headers', (headers) => headers.push(`X-App-Version: ${VERSION_HEADER}`))

wss.on('connection', (ws) => {
  let n = 0
  const send = (msg) => {
    if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(msg))
  }
  send({ type: 'hello', version: VERSION, release: RELEASE })
  const ticker = setInterval(() => {
    n += 1
    send({ type: 'tick', version: VERSION, n })
  }, WS_TICK_MS)
  ws.on('message', (data, isBinary) => {
    if (isBinary) {
      if (ws.readyState === WebSocket.OPEN) ws.send(data, { binary: true })
    } else {
      send({ type: 'echo', version: VERSION, data: data.toString() })
    }
  })
  ws.on('close', () => clearInterval(ticker))
  ws.on('error', (err) => log('warn', 'websocket error', { error: err.message }))
})

function rejectUpgrade(socket, status, reason) {
  socket.end(
    `HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\nContent-Length: 0\r\nX-App-Version: ${VERSION_HEADER}\r\n\r\n`,
  )
}

server.on('upgrade', (req, socket, head) => {
  socket.on('error', () => {}) // Node removes its own error listener from upgraded sockets
  const path = (req.url ?? '/').split('?', 1)[0]
  if (path !== '/ws') {
    if (dev) return // Next.js dev server handles /_next/webpack-hmr itself
    // Next.js only takes upgrades for external rewrites (none here); answer rather than hang
    rejectUpgrade(socket, 404, 'Not Found')
    return
  }
  if (lifecycle.draining) {
    rejectUpgrade(socket, 503, 'Service Unavailable')
    return
  }
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req))
})

// --- graceful shutdown -------------------------------------------------------------------------
let shuttingDown = false
let exiting = false

async function exit(reason) {
  if (exiting) return
  exiting = true
  clearInterval(jobTimer)
  const pools = [jobPool, globalThis.__nextjsRealisticPgPool].filter(Boolean)
  await Promise.race([Promise.allSettled(pools.map((p) => p.end())), sleep(1_000)])
  log('info', 'exit', { code: 0, reason, drain_ms: lifecycle.drainStartedAt ? Date.now() - lifecycle.drainStartedAt : 0 })
  process.exit(0)
}

function forceClose(reason) {
  if (exiting) return
  log('warn', 'closing remaining connections', { reason, inflight, websockets: wss.clients.size })
  for (const ws of wss.clients) ws.terminate()
  server.closeAllConnections()
  exit(reason)
}

function shutdown(signal) {
  if (shuttingDown) {
    forceClose(`second ${signal}`) // e.g. Ctrl-C twice
    return
  }
  if (!server.listening) {
    log('info', 'signal before the server was listening; exiting', { signal })
    process.exit(0)
  }
  shuttingDown = true
  lifecycle.draining = true
  lifecycle.drainStartedAt = Date.now()
  log('info', 'draining', { signal, timeout_ms: SHUTDOWN_TIMEOUT_MS, inflight, websockets: wss.clients.size })

  clearInterval(jobTimer)
  // 1001 "going away": clients reconnect, and the proxy now routes them to the new release
  for (const ws of wss.clients) ws.close(1001, 'server shutting down')
  // stop listening; the callback runs once every connection (HTTP and WebSocket) is gone
  server.close(() => exit('drained'))
  // keep-alive connections without a request in flight are closed now and as they become idle
  server.closeIdleConnections()
  setInterval(() => server.closeIdleConnections(), 250)
  // streams and SSE end with a clean last line just before the deadline...
  setTimeout(() => stopController.abort(), Math.max(0, SHUTDOWN_TIMEOUT_MS - STREAM_STOP_LEAD_MS))
  // ...and whatever is still open at the deadline is closed hard
  setTimeout(() => forceClose('grace period over'), SHUTDOWN_TIMEOUT_MS)
}

process.on('SIGTERM', () => shutdown('SIGTERM'))
process.on('SIGINT', () => shutdown('SIGINT'))
process.on('unhandledRejection', (err) => log('error', 'unhandled rejection', { error: String(err?.stack ?? err) }))

// --- start -------------------------------------------------------------------------------------
await app.prepare()
server.on('error', (err) => {
  log('error', 'http server error', { error: err.message })
  process.exit(1)
})
server.listen(PORT, LISTEN_HOST, () => {
  log('info', 'listening', {
    host: LISTEN_HOST,
    port: PORT,
    dev,
    database: databaseUrl ? 'configured' : 'not configured',
    shutdown_timeout_ms: SHUTDOWN_TIMEOUT_MS,
  })
  heartbeat()
  jobTimer = setInterval(heartbeat, JOB_INTERVAL_MS)
})
