# nextjs-realistic: Patuvra release-switch test app

A small but realistic Next.js 15 app (App Router, TypeScript strict, `output: 'standalone'`)
that runs behind a custom server (`server.mjs`). Each feature exists so that a Patuvra test can
check one thing that must keep working while traffic moves from one release to the next.

It needs nothing but Postgres, and it runs without Postgres too (DB-backed parts then report
`db: unavailable` or answer 503). It sends no telemetry (`NEXT_TELEMETRY_DISABLED=1`).

## Runtime contract

| Item | Value |
| --- | --- |
| Listen | `0.0.0.0:$PORT`, `PORT=3000` |
| User | `10001:10001`, read-only root filesystem, tmpfs at `/tmp` (`.next/cache` is a link to `/tmp/next-cache`) |
| Health | `GET /api/healthz` → `200 {"ok":true,"release":RELEASE_ID ?? "unknown","version":APP_VERSION ?? "dev"}`, never touches the DB |
| Version header | every HTTP response, and the WebSocket handshake, carries `X-App-Version: $APP_VERSION` |
| Secrets | `/run/secrets/<NAME>` first, then env `<NAME>` (`lib/secret.ts`, `scripts/secret.mjs`); used: `DATABASE_URL` |
| Start | `node scripts/migrate.mjs && exec node server.mjs` (migration failure = exit 1, server never starts) |
| Stop | SIGTERM → drain up to 25 s → exit 0 (details below) |

## Endpoints and what they test

| Endpoint | Behaviour | Tests |
| --- | --- | --- |
| `GET /` | SSR on every request: server time, `APP_VERSION`, `RELEASE_ID`, counter from Postgres; renders `db: unavailable` when the DB is missing or down (still 200) | SSR works on both releases; DB outage degrades instead of 5xx |
| `GET /logo.svg`, `GET /big.bin`, `GET /big.bin.sha256` | files from `public/`; `big.bin` is 200 KiB of deterministic bytes made by `prebuild` (same sha256 on every build) | static files through the proxy, no truncation or alteration |
| `GET /_next/static/...` | hashed CSS and JS chunks (the page's stylesheet and the `LiveTicks` client component) | Next.js build assets are served (see "asset skew" below) |
| `GET /api/stream?seconds=N` | chunked `text/plain`, N in 1..120 (default 10): `start` line at once, one `tick n=k/N version=... draining=...` line per second, then `done n=N`. Headers: `Cache-Control: no-cache, no-transform`, `X-Accel-Buffering: no` | long-lived response survives the switch; lines arrive one per second (no buffering in any proxy) |
| `GET /api/events?seconds=N` | SSE, N in 1..120 (default 30): `hello`, then `heartbeat` each second with `id: n`, then `done`. Honours `Last-Event-ID` (count continues after a reconnect); 204 once n ≥ N | SSE through the proxy; reconnect lands on the new release and resumes |
| `GET /api/slow?ms=N` | answers after N ms, N in 0..60000 (default 1000); reports `draining_at_start/end` | in-flight requests finish on the old release while it drains |
| `WS /ws` | sends `{"type":"hello",...}`, then `{"type":"tick","version":V,"n":k}` every second; echoes text as `{"type":"echo","version":V,"data":...}` and binary as-is; on SIGTERM closes with **1001** "server shutting down"; refuses new upgrades with 503 while draining | WebSockets through the proxy; clean close + reconnect to the new release |
| `GET /api/counter`, `POST /api/counter` | read / increment the counter row; 503 `{"db":"unavailable"}` without a DB | write traffic during the switch: no lost or failed writes |
| `GET /api/jobs/last` | newest `job_heartbeats` row (written every 10 s by the in-process job in `server.mjs`), with `release`, `app_version`, `age_seconds` | background work continues across the switch; shows which release wrote last |
| `GET /api/env-report` | which expected env vars are set (booleans), where `DATABASE_URL` came from (`file`/`env`/`missing`), names of files in `/run/secrets`; never values | secrets delivery as files; nothing leaks |

## Release-switch test recipe

Deploy release A (`APP_VERSION=vA`), wait until it is live, then:

1. Start background load against the public host, all through the proxy:
   * a loop of `GET /` and `GET /api/healthz` (e.g. 20 req/s) recording status and `X-App-Version`;
   * a loop of `POST /api/counter` recording the returned values;
   * `GET /api/stream?seconds=S` with S shorter than `drain_seconds` + stop grace (e.g. 20);
   * `GET /api/events?seconds=S` with an EventSource-like client that reconnects with `Last-Event-ID`;
   * a few `GET /api/slow?ms=M` (e.g. 15000);
   * WebSocket clients on `/ws` that reconnect after close.
2. Deploy release B (`APP_VERSION=vB`) while the load runs.
3. Pass criteria:
   * **no 5xx** and no connection errors in the request loops; `X-App-Version` flips from vA to vB
     exactly once per client (no flapping back); Caddy's `X-Paas-Release` flips with it;
   * the stream started before the switch delivers `start`, every `tick` 1..S and `done`, all
     with `version=vA` (lines show `draining=true` once A got SIGTERM); a stream that ends with
     `aborted ... reason=shutdown` means the drain window was shorter than the stream;
   * slow requests started before the switch return 200 with `version: vA`;
   * WebSocket clients receive close code **1001**, reconnect, and then get ticks with
     `version: vB` (ticks from A stop before the close frame);
   * SSE clients either finish on A or get `event: shutdown`, reconnect with `Last-Event-ID` and
     continue the count on B without gaps or repeats;
   * counter values are strictly increasing, with no failed POSTs;
   * `/api/jobs/last` shows `app_version: vB` within ~10 s after the switch, and `age_seconds`
     never exceeds ~20 s;
   * `/big.bin` matches `/big.bin.sha256` before and after.

### Asset skew

Hashed `/_next/static/*` files exist only in the release that built them. A browser that loaded
HTML from A and fetches a chunk after the switch asks B for A's file and gets 404 (unless both
builds produced identical hashes). That is expected for this app and Patuvra does not hide it;
a test should fetch a page's assets from the same release (check `X-App-Version`), or record
the 404s as the measured skew.

## Graceful shutdown

On SIGTERM (or SIGINT) `server.mjs`:

1. marks the process as draining (route handlers see it through `lib/lifecycle.ts`), stops the
   heartbeat job;
2. sends a close frame **1001** to every WebSocket client and refuses new upgrades with 503;
3. stops listening (new connections are refused; by now the proxy routes to the new release),
   closes idle keep-alive connections at once and every 250 ms, and answers requests that still
   arrive on open connections with `Connection: close`;
4. lets in-flight requests and streams continue;
5. at `SHUTDOWN_TIMEOUT_MS - 1.5 s` streams and SSE end cleanly (`aborted ... reason=shutdown`,
   `event: shutdown`);
6. exits 0 as soon as every connection is closed, or at `SHUTDOWN_TIMEOUT_MS` (default 25 000)
   after closing whatever is left (logs `grace period over`). A second signal forces step 6.

Docker must give it that time: `stop_grace_period: 30s` in compose. Logs are JSON lines
(`component: server|migrate`), e.g. `draining` with the in-flight count and `exit` with
`drain_ms`.

## Migrations

`scripts/migrate.mjs` (plain `pg`) runs `migrations/NNN_name.sql` in order:

* `001_init`: `counter` (+ row id 1) and `job_heartbeats (release, ts)`;
* `002_heartbeat_app_version`: adds nullable `job_heartbeats.app_version` (expand-only: releases
  without it keep working; rollback needs no down-migration).

It takes a session-level advisory lock first, so two releases starting at once serialise: the
second waits, then finds nothing to do. Each migration and its `schema_migrations` row commit
in one transaction with `lock_timeout = 10s`. Already applied migrations are skipped (a changed
file is reported, not re-run); versions in the DB that this release does not know (after a
rollback) are logged and accepted. Without a `DATABASE_URL` it skips and exits 0. Any failure
exits 1, so the container dies before the server starts and the health gate blocks the release.

Test knobs (env): `MIGRATE_FORCE_FAIL=1` (fail after taking the lock; the deploy must be
rejected and the old release keep serving), `MIGRATE_HOLD_LOCK_MS=N` (hold the lock N ms; start
two containers to watch one wait), `MIGRATE_TARGET=001` (apply only up to 001, i.e. deploy an
"old schema" release, then switch to a release without it to watch 002 apply while the old
code keeps running), `SKIP_MIGRATIONS=1`, `MIGRATE_CONNECT_WAIT_MS` (30 000),
`MIGRATE_LOCK_WAIT_MS` (60 000).

## Configuration

| Env | Default | Meaning |
| --- | --- | --- |
| `APP_VERSION` | `dev` (image build arg) | shown everywhere, `X-App-Version` header |
| `RELEASE_ID` | `unknown` | release id in health/stream/heartbeats |
| `PORT` | `3000` | listen port |
| `DATABASE_URL` | none | secret file preferred (`/run/secrets/DATABASE_URL`) |
| `SHUTDOWN_TIMEOUT_MS` | `25000` | drain limit after SIGTERM |
| `KEEP_ALIVE_TIMEOUT_MS` | `125000` | HTTP keep-alive; above Caddy's 2 min idle timeout to avoid reuse races |
| `JOB_INTERVAL_MS` | `10000` | heartbeat job period |
| `SECRETS_DIR` | `/run/secrets` | for local runs |

## Build and run

Builds happen in the test VM or CI (never on the production host):

```sh
# once: create package-lock.json with the build image (musl SWC binaries resolve correctly);
# commit it so the image build uses npm ci
docker run --rm -v "$PWD":/w -w /w node:22.23.5-alpine3.24 npm install --package-lock-only
docker build --build-arg APP_VERSION=v1 -t nextjs-realistic:v1 .
docker build --build-arg APP_VERSION=v2 -t nextjs-realistic:v2 .
```

The image build runs `prebuild` (writes `public/big.bin`), `next build` (type-checks, strict),
copies the standalone tree plus `server.mjs`, `scripts/`, `migrations/` and `ws`, and fails if
`next`, `pg` or `ws` cannot be loaded from the runtime tree.

Locally without Docker: `npm run build && DATABASE_URL=postgres://... npm start`, or
`npm run dev:server` for dev mode with the custom server (WebSockets included).

`patuvra/compose.yaml` and `patuvra/paas.toml` are templates for the integrator.

## Integration notes

* **Stop grace period**: pctl's override sets `stop_grace_period: 10s` and tears releases down
  with `compose down --timeout 10`, so today Docker kills the old release after 10 s, before
  this app's 25 s drain ends (exit 137, and streams cut without their last line). Either let
  the app's `stop_grace_period` through (30 s) or set `SHUTDOWN_TIMEOUT_MS` below 10 000.
  In-flight work started before the switch has `drain_seconds` + that grace period to finish.
* **Postgres inside the release**: see the WARNING in `patuvra/compose.yaml`; with blue-green
  each release would start its own `db` on the shared volume.
* **Image policy**: both images must be digest-pinned and come from an allowed registry
  (ghcr.io by default).
* **RELEASE_ID** is not injected by pctl; the release is still visible in Caddy's
  `X-Paas-Release` response header.
