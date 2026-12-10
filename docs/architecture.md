# Architecture

A single-host, GitOps-driven private PaaS for independent web apps, APIs, workers, scheduled
jobs and MCP servers. Optimised for a 8 vCPU / 12 GiB / 150 GiB KVM VPS (a European provider) whose
binding constraints are **RAM** and (until the provider switches to virtio) **random disk I/O**.

## Principles

1. **Git is the source of truth.** The host converges to a signed commit; nothing is clicked.
2. **Fewer, better components.** Every process on the host must justify its RAM.
3. **Builds never run on the host.** CI builds images; the host only pulls digests.
4. **Fail closed, keep serving.** A bad release never replaces a good one.
5. **Enforced, not documented.** Isolation and secrets rules are code (policy, permissions,
   firewall), not conventions in a README or an AI prompt.

## Components

| Layer | Component | Why it exists | Idle RAM (measured, PoC) |
|---|---|---|---|
| Edge (prod) | Cloudflare Tunnel (`cloudflared`) | No inbound web ports; TLS, WAF, cache, Access at the edge; DR without DNS changes | not run in PoC |
| Router | Caddy 2.11.9 (container) | Host-based routing, atomic config via admin API on a **unix socket**, no Docker socket | see docs/baseline.md |
| Runtime | Docker Engine 29.10 + Compose v5 (download.docker.com) | Mature, Ubuntu-current security fixes, Compose Spec = portable app manifest | see baseline |
| Control plane | `pctl` (Python 3.12 stdlib, ~2.8k lines + intel 0.4k + console API 0.3k) | Reconcile, policy, release, health-gated switch, rollback, watchdog, audit, drift, backup, metrics, MCP | 0 (runs from timers) |
| Scheduling | systemd timers | reconcile (60 s), watchdog (30 s), metrics (1 min), audit (1 h), backup (daily) | 0 |
| Secrets | age (encrypted in Git) -> tmpfs files | No plaintext on disk or in env/inspect; host key never in backups | 0 |
| Backup | restic 0.20 (upstream, hash-pinned) -> R2 (prod) / append-only rest-server (PoC) | Encrypted, deduplicated, restore-tested | 0 (runs daily) |
| Logs | journald (Docker `journald` driver) | One structured, bounded log store with container/app/env/release fields | 0 extra |
| Metrics | cgroup v2 + SQLite (`pctl metrics`) + sysstat | Enough for capacity forecasting without a TSDB stack | 0 extra |

Deliberately **not** used (see ADRs): Coolify, Dokploy, CapRover (panel holds root-equivalent
access, state outside Git, 0.5-1.5 GiB RAM), Traefik's Docker provider (needs the Docker socket),
doco-cd (no health-gated switching/rollback, would duplicate pctl), Podman 4.9 on Ubuntu 24.04
(netavark 1.4 is too old), Kubernetes/k3s/Nomad (RAM, complexity, BSL licence for Nomad).

## Request path

```
client -> Cloudflare edge (DNS, TLS, WAF, cache, Access)
       -> cloudflared (outbound-only; systemd service, native binary from the pinned image)
       -> 127.0.0.1:8080 (paas-edge.socket: held by systemd) -> systemd-socket-proxyd (no network)
       -> /run/paas-edge/http.sock (Caddy's only public listener; routes by Host header)
       -> <container address on paas.<app>.<env>>:<port>   (no Docker DNS on the request path)
```
Since 0.6 no part of this path depends on dockerd: a daemon restart or upgrade loses no request
(measured with the fault matrix, tests/reliability/faults.py). Container addresses are kept current by
paas-routes.service (Docker events), the watchdog and every deploy. Caddy is on the app networks only
to dial upstreams; it listens on none of them, so app containers cannot reach it.

Each app/environment gets its own bridge network `paas-<app>-<env>`; only Caddy joins all of
them. Bridges are isolated from each other by Docker; containers are blocked from reaching host
services (ufw `deny from 172.30.0.0/16`), but keep internet egress.

## Deployment model

```
app repo --CI--> GHCR image@sha256 --PR/bump--> state repo (signed commits)
                                                     | pctl reconcile (timer, 60 s)
                                                     v
  build_spec: compose.yaml + paas.toml + secrets.age  -> policy check -> release id (sha256)
  risk score + memory admission -> materialise secrets on tmpfs -> pull (only if missing)
  -> compose up --wait (Docker healthcheck gate) -> Caddy route switch (atomic /load)
  -> verify through proxy (X-Paas-Release) -> drain -> stop previous -> record history
```

* **Release id** = sha256 of the normalised Compose model, environment config, metadata and
  the secrets ciphertext hash. Same inputs, same id: content-addressed and idempotent.
* **Blue/green** by default (two releases briefly coexist, the proxy switches atomically);
  `strategy = "recreate"` for singletons/stateful services (brief downtime, auto-restore of the
  previous release if the new one fails).
* **Rollback** uses the stored release spec, not Git; works while GitHub/GHCR are down.
* **Previews**: `apps/<app>/previews/pr-<n>.toml` (image override + expiry). Removed or expired
  previews are destroyed with their volumes, databases and role. Previews never receive production secrets.
  Autodeploy writes these files for open pull requests (`[autodeploy] previews = true`), and the edge serves a
  preview only to a browser holding its pass cookie (Bridge's Open button).

## App contract (portable manifest)

`apps/<app>/compose.yaml` is a plain Compose file (runs locally). `apps/<app>/paas.toml` holds
deployment intent (hosts, memory/cpu, strategy, secrets file, backup volumes, preview template).
`private = true` in `[env.<env>]` serves that environment the way a preview is served: only to a browser that was
opened from Bridge (the app's "Open private app" button sets a pass cookie for that host alone); everyone else gets
a short 401 page, and the outside watch skips it. Use it for an app whose first admin account is not claimed yet,
or a staging copy; removing the line (a signed commit) makes it public.
Policy (pctl `check_policy`) requires digest-pinned images from allowed registries, a healthcheck
on the routed service, numeric non-root users for services receiving secrets, and forbids build,
published ports, privileged, host namespaces, devices, extra capabilities, bind mounts, the
Docker socket, env_file, explicit/external networks or volumes. One exception is rendered by the platform itself,
never written in compose: a **host directory** (`[env.<env>].host_dirs = { NAME = "/srv/..." }` in paas.toml) is
mounted into the route service only when the host's own `/etc/paas/platform.toml` grants it
(`[host_dirs.NAME] path = "/srv/..."`, `grants = ["app/env:rw", "other/env:ro"]`). The signed state alone can
never reach a host path; two apps can share one directory (a site writes its media, a file server reads them).
Targets sit under /srv, /data or /mnt; system paths, symlinks and previews are refused; granted directories are in
the platform's backups (`backup_paths`). The owner creates the directory; with Docker's `userns-remap` the app's
user maps to a host uid shifted by the remap base (container 10001 is host 110001 with the default 100000), so
the directory a read-write grant writes into is owned by that shifted uid (`chown -R 110001:110001 DIR`), not by
10001. pctl adds: `cap_drop: ALL`,
`no-new-privileges`, read-only rootfs, memory = swap limit, cpu and pid limits, journald logging
with app/env/release tags, `unless-stopped` restart, and the app network.

## Self-healing (bounded)

| Failure | Mechanism |
|---|---|
| Process exits / OOM | Docker restart policy (`unless-stopped`) |
| Container unhealthy | `pctl watchdog` restarts it (max 3/h, then alert) |
| Crash loop of a fresh release | watchdog auto-rolls back within 30 min and marks the release failed (no flapping) |
| Proxy down | watchdog restarts the edge project |
| Host reboot | docker.service `ExecStartPre=pctl secrets-restore` re-creates tmpfs secrets before dockerd restores containers; `paas-boot` re-applies routes |
| Drift (manual changes) | `pctl drift` + reconcile/watchdog converge back; `pctl audit` flags unmanaged containers |

## Observability

journald is the single log store (`pctl logs <app> <env>` redacts known secrets and token
patterns). `pctl status`, `pctl capacity` (7-day linear forecast of RAM/disk), `pctl dashboard`
(static HTML at `ops.<domain>`, edge-only), events in `/var/lib/paas/events.jsonl`, and an
optional push alert URL (ntfy/Telegram bridge). Uptime must be checked from **outside** the host
(free external monitor) because an internal monitor cannot report its own outage.

## AI-native operations

* an AI coding agent works on the **state repo** (PRs); CI validates policy; signed merges deploy.
* `pctl mcp` exposes 8 tools over stdio (status, releases, redacted logs, audit, drift, plan,
  capacity, rollback). Mutations require an operator-enabled session
  (`PAAS_MCP_ALLOW_MUTATIONS=1`) **and** an explicit `confirm="<app>/<env>"`.
* Enforcement for AI agents relies on OS permissions and hooks, not prompts: see
  `docs/threat-model.md` (operator user, sudo allow-list, deny rules for key paths).

## Dependencies and fallbacks

| Dependency | If unavailable |
|---|---|
| GitHub (state repo) | reconcile keeps last good commit; `pctl rollback` and restarts work |
| GHCR | images already on the host keep working (pull only when missing); new deploys fail cleanly |
| Cloudflare Tunnel | break-glass "direct mode": DNS-only record + open 443 + Caddy ACME (requires approval, runbook) |
| Cloudflare DNS | hard dependency (documented; secondary DNS is an optional later hardening) |
| Neon / Supabase | app-level; nightly logical dumps allow a degraded local Postgres restore |
| R2 | backups queue locally; restic retries next run; alert on failure |

## 0.2.0 additions (Patuvra)

### Crash-consistent deploy state machine
```
starting  --compose up healthy-->  switching  --proxy verified-->  committed  --old stopped-->  (done)
   | SIGKILL: recover = tear down new     | SIGKILL: recover = commit if new healthy,   | SIGKILL: recover = stop old
   v                                       v          else tear down + re-route         v
```
* `apps/<app>/<env>/deploy.json` (fsync'd) records the phase; `active.json` is written *before*
  the previous release is stopped and is the single source of truth.
* Proxy routes are always **derived** from the set of `active.json` files (`routes_from_state`), so a
  half-applied change can never persist; drift compares the loaded proxy config with that derivation.
* `recover()` + `gc()` run under the lock at the start of reconcile, watchdog, boot, deploy and
  rollback: unfinished deploys are finished or undone, orphan containers and tmpfs secrets removed.
* Verified with fault injection (`PAAS_FAULT=after-start|after-switch|after-commit`, test T27).

### Failure semantics
| Failure | Classification | Behaviour |
|---|---|---|
| health check / proxy verification | app-caused | release marked failed, never retried automatically |
| registry, Docker, proxy admin errors | infrastructure | retried with exponential backoff (1 min .. 1 h) |
| policy / capacity | blocked | reported once per hour per release (no alert storms) |

### Least privilege
Roles via Unix groups (`paas-ops`, `paas-deploy`, `paas-admin`) and a sudo rule for `pctl` only;
pctl maps `SUDO_UID` to a role. AI agents use `patuvra-agent` (read role) and can only *request*
mutations; humans confirm (`pctl confirm`). See docs/operating-model.md.

### Bridge console
`paas-console.socket` (loopback 127.0.0.1:7070, socket-activated, exits after 10 min idle) starts
`pctl serve`, which serves a dependency-free UI (~45 KB) and a JSON API with role tokens minted by
`pctl console`. Access today: SSH tunnel. Later: Cloudflare Access in front of `ops.<domain>`.

### Deterministic intelligence (pctl/intel.py)
* `doctor`: platform facts -> findings with observations, likely causes (with confidence) and next
  steps (with risk labels).
* `explain`: failure classifier (secrets scope, signature, history, capacity, policy, registry auth,
  missing image, registry outage, OOM, read-only FS, permissions, not listening, health timeout, crash).
* `signals`: per-release traffic, 5xx rate and latency percentiles from Caddy access logs (journald),
  plus a conservative regression verdict against the previous release.
* `init`: framework detection (Next.js, Node, MCP Node/Python, FastAPI/Flask/Django, Go, static,
  Dockerfile) -> Dockerfile, compose.yaml, paas.toml, CI workflow.
No language model is involved; MCP exposes the same tools to any agent.

## 0.2.1 additions
### Incremental golden signals
```
journald (CONTAINER_TAG=paas/edge/caddy) --cursor--> fold: minute -> host|release -> [n, 5xx, sum_ms, 26 latency buckets]
                                                     /run/paas/cache/signals.json (tmpfs, 24 h, flock-serialised)
query(app, env, minutes) = merge buckets of that env's hosts -> requests, 5xx rate, p50/p95/p99 (interpolated)
```
A query reads only log lines newer than the stored cursor, so cost no longer grows with traffic
(78k requests: 4.2 s -> 0.1 s); percentiles stay within a few percent of exact values (unit-tested).
The console warms the store every 120 s while it runs.

### Proxy reloads
A release switch loads a new Caddy config through the admin socket. Caddy binds a new
`SO_REUSEPORT` listener per load; the edge container sets `net.ipv4.tcp_migrate_req=1` (its own
network namespace) so queued connections move to the new listener instead of being reset. Caddy
ignores a load whose config is unchanged, so no-op reconciles never reload. Remaining cost of a
real reload under load: 0-1 reset new connection, a few idle keep-alive connections (retried by
Go clients) and, rarely, a 502 for a request whose upstream DNS lookup is in flight when the old
config is unloaded. Upstreams stay static container names: Caddy's cached `dynamic_upstreams` were
tried and rejected because lookups fail without a stale fallback while dockerd (and its DNS)
restarts. Zero-reload switching is a Phase 3 item.

## 0.3.0 additions
### Zero-reload release switches (live routes)
```
/var/lib/paas/caddy/live/            (host; owned by the proxy uid, 0700; bind-mounted read-only at /srv/live)
  hello.production.up   -> "172.30.1.4:8080"   (0.6: the container's address; its name until it has one)
  hello.production.rel  -> "3b7147c5991f27d4..."      (64-hex release id)
Caddy route for hello.poc.test:
  vars       paas_up={file./srv/live/hello.production.up}  paas_rel={file./srv/live/hello.production.rel}
  reverse_proxy  dial={http.vars.paas_up}   response header X-Paas-Release={http.vars.paas_rel}
```
* A switch (deploy, rollback, recovery) writes `.rel`, then `.up`, each atomically (temp file +
  fsync + rename). The rendered Caddy config does not change, so Caddy's `/load` is a no-op. Live
  connections, WebSockets and in-flight dials are never disturbed by a switch.
* The `vars` handler reads both files once, when the request starts. A request that is still
  running finishes on the release it started on and carries that release's header. Signals stay
  correct.
* Reloads remain only for route-set changes (an app, environment, preview or hostname added or
  removed). New files are written before such a config is loaded; stale files are deleted after.
* Live mode turns on when the running proxy has the `/srv/live` mount (`live_routing()`).
  Otherwise pctl renders the previous static config, so an old proxy never sees placeholders it
  cannot resolve. Bootstrap recreates the proxy once to add the mount.
* `drift` checks that every live file names exactly the active release and upstream. `pctl
  status` and Bridge (Platform -> Guarantees -> Switching) show the mode.
* Per request, Caddy reads two small files from the page cache (a few microseconds). Measured
  overhead: see baseline.md.
* Upstreams are still container names, resolved by Docker's DNS when a new upstream connection is
  dialled. Dialling the container's address on its per-environment network is the next step (roadmap).

auditd (login-session commands, watched configuration), etckeeper (/etc history, key material
excluded), `host/checkpoint.sh` and `host/audit-trail.py`. See runbooks/operations-trail.md.
