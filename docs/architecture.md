# Architecture

A single-host, GitOps-driven platform for independent web apps, APIs, workers and MCP servers on one Linux
server (Ubuntu 24.04 or Debian 12, x86_64; the installer asks for 2 GB of free memory and 20 GB of disk). This page
describes the platform as it is; [CHANGELOG.md](../CHANGELOG.md) says when each part arrived.

## Principles

1. **Git is the source of truth.** The host converges to a signed commit of the state repository; Bridge and
   `pctl` change state by committing to it, and a person can always read what is deployed from Git.
2. **Fewer, better components.** Every process on the host must justify its memory
   ([footprint.md](footprint.md) measures it).
3. **Builds never run next to the apps.** An image comes from CI or from a build on this server inside a
   throwaway VM (the default) or, only when switched on, a hardened rootless container; the deploy itself only
   pulls a digest.
4. **Fail closed, keep serving.** A bad release never replaces a good one; a failed upgrade goes back by itself.
5. **Enforced, not documented.** Isolation and secrets rules are code (policy, permissions, firewall, systemd
   sandboxing), not conventions in a README or an AI prompt.

## Components

| Layer | Component | Why it exists |
|---|---|---|
| Edge | Cloudflare Tunnel (`cloudflared`, native binary, `paas-tunnel`), or direct HTTPS (`pctl ingress`) | No inbound web ports with the tunnel; TLS, WAF and Access at the edge |
| Front door | `paas-edge.socket` (127.0.0.1:8080, held by systemd) -> `systemd-socket-proxyd` -> Caddy's unix socket | The port outlives every restart of the proxy and of Docker |
| Router | Caddy 2.11.9 (container `paas-edge-caddy-1`) | Host-based routing; release switches by file, never by reload |
| Runtime | Docker Engine with Compose, from Docker's apt repository | Compose Spec as the portable app manifest; `live-restore` keeps containers through daemon restarts |
| Control plane | `pctl` (Python 3.12 standard library only): `pctl.py` the platform, `cli.py` the command line, `roles.py` who may run what, and one module per subject (`services.py`, `builder.py`, `autodeploy.py`, `console.py`, ...) | Reconcile, policy, releases, health-gated switch, rollback, watchdog, audit, drift, backup, metrics, MCP |
| Scheduling | systemd timers | reconcile and autodeploy every 60 s, watchdog every 30 s, metrics and apps' scheduled jobs every minute ([jobs.md](jobs.md)), audit hourly, backup daily at 03:15, Docker maintenance Sundays 04:30 UTC |
| Docker access | Docker guard (policy proxy) | every container request of the platform is checked against a fixed floor before dockerd sees it; the Bridge broker reaches systemd only through `paas-hostctl` ([docker-guard.md](docker-guard.md)) |
| Secrets | age (encrypted in Git) -> tmpfs files | No plaintext on disk, in the environment or in `docker inspect`; the host key is never in a backup |
| Databases | `pctl service`: PostgreSQL, Valkey, Supabase, on this server | Per-app roles and databases, isolated networks, consistent backups, restore drills ([services.md](services.md)) |
| Backup | restic 0.20.0 (upstream binary, hash-pinned) -> any restic target (R2, B2, S3, SFTP, REST) | Encrypted, deduplicated, restore-tested |
| Logs | journald (Docker `journald` driver) | One bounded log store with app, env and release fields |
| Metrics | cgroup v2 + SQLite (`pctl metrics`) | Enough for capacity forecasts without a time-series stack |
| Console | Bridge: `paas-console.service` (unprivileged front) + `paas-console-broker` (root broker) | The web console, its API and the remote MCP endpoint ([console runbook](runbooks/console.md)) |

Deliberately not used (see [adr/](adr/)): panels that hold root-equivalent access with state outside Git
(Coolify, Dokploy, CapRover), Traefik's Docker provider (needs the Docker socket), Podman 4.9 on Ubuntu 24.04
(netavark too old), Kubernetes, k3s and Nomad (memory, complexity, licence).

## Request path

```
client -> Cloudflare edge (DNS, TLS, WAF, cache, Access)      or   client -> :443 (pctl ingress, Caddy's own ACME)
       -> cloudflared (outbound-only)
       -> 127.0.0.1:8080 (paas-edge.socket, held by systemd) -> systemd-socket-proxyd (no network)
       -> /run/paas-edge/http.sock (Caddy's only listener; routes by Host)
       -> <container address on paas-<app>-<env>>:<port>     (no Docker DNS on the request path)
```

No part of this path depends on dockerd: a daemon restart or upgrade loses no request (the fault matrix,
`tests/reliability/matrix.py`, holds each release to this). Container addresses are kept current by
`paas-routes.service` (Docker events), the watchdog and every deploy; a container without an address is dialled by
name until it has one. Caddy joins the app networks only to dial upstreams and listens on none of them.

Each app environment has its own bridge network `paas-<app>-<env>`; only Caddy joins all of them. Containers are
blocked from host services (`deny from 172.30.0.0/16`) and keep internet egress.

## Deployment model

```
app repo --CI or a build on this server--> image@sha256 --signed commit--> state repo
                                                              | pctl reconcile (timer, 60 s)
                                                              v
  build_spec: compose.yaml + paas.toml + secrets.age -> policy check -> release id (sha256)
  risk score + memory admission -> secrets on tmpfs -> pull (only if missing) -> database schema recorded
  -> compose up --wait (health gate) -> live route switch -> verify through the proxy (X-Paas-Release)
  -> drain -> stop previous -> record history
```

* **Release id** = sha256 of the normalised Compose model, environment config, metadata and the secrets
  ciphertext hash: content-addressed and idempotent.
* **Blue/green** by default (two releases briefly coexist); `strategy = "recreate"` for singletons, with the
  previous release restored if the new one fails.
* **Rollback** uses the stored release spec, not Git, so it works while the Git host or registry is down. It
  compares the schema and migration ledgers of every bound PostgreSQL database with what the target release ran
  on and waits for a person when they differ ([rollback.md](rollback.md)).
* **Previews**: `apps/<app>/previews/pr-<n>.toml` (image override, expiry), written by autodeploy for open pull
  requests; served only to a browser holding its pass cookie; destroyed with their volumes and databases. Previews
  never receive production secrets.

### A deploy survives being killed

```
starting  --compose up healthy-->  switching  --proxy verified-->  committed  --old stopped-->  (done)
   | killed: tear down new           | killed: commit if new healthy,        | killed: stop old
                                     |         else tear down and re-route
```

`apps/<app>/<env>/deploy.json` (fsync'd) records the phase; `active.json` is written before the previous release
stops and is the single source of truth. Routes are always derived from the `active.json` files, so a half-applied
change cannot persist. `recover()` and `gc()` run under the lock at the start of reconcile, watchdog, boot, deploy
and rollback (acceptance test T27 kills a deploy at each phase).

| Failure | Class | Behaviour |
|---|---|---|
| health check, proxy verification | the app's | release marked failed, never retried automatically |
| registry, Docker, proxy | infrastructure | retried with backoff (1 min .. 1 h) |
| policy, capacity | blocked | reported once per hour per release |

### Release switches without reloads

```
/var/lib/paas/caddy/live/       (owned by the proxy's uid, 0700; mounted read-only at /srv/live)
  hello.production.up    -> "172.30.1.4:8080"        the container's address
  hello.production.rel   -> "3b7147c5991f27d4..."     the release id
Caddy route:  vars paas_up={file./srv/live/hello.production.up}  paas_rel={file./srv/live/...rel}
              reverse_proxy dial={http.vars.paas_up}; response header X-Paas-Release={http.vars.paas_rel}
```

A switch writes `.rel`, then `.up`, each atomically. The loaded Caddy configuration does not change, so live
connections, WebSockets and in-flight requests are never disturbed; a request finishes on the release it started on
and carries its header. Caddy reloads only when the set of routes changes (an app, environment, preview or host
added or removed). `pctl drift` checks every live file against the active release (acceptance test T34: two switches
under load, zero reloads, zero failed requests).

## App contract (portable manifest)

`apps/<app>/compose.yaml` is a plain Compose file that runs locally. `apps/<app>/paas.toml` holds deployment
intent: hosts, memory and CPU, strategy, secrets file, bindings to services, backup volumes, previews.
`private = true` in `[env.<env>]` serves an environment only to a browser opened from Bridge.

Policy (`check_policy`) requires digest-pinned images from allowed registries, a healthcheck on the routed service
and numeric non-root users for services that receive secrets. It forbids `build`, published ports, privileged mode,
host namespaces, devices, extra capabilities, bind mounts, the Docker socket, `env_file` and explicit or external
networks and volumes. The one exception is rendered by the platform, never written in Compose: a host directory
granted to an app environment in the host's own `/etc/paas/platform.toml` (`[host_dirs.NAME]`), under /srv, /data
or /mnt. pctl adds `cap_drop: ALL`, `no-new-privileges`, a read-only root filesystem, memory = swap limit, CPU and
PID limits, journald logging with app, env and release tags, `unless-stopped` and the app network.

## Self-healing (bounded)

| Failure | Mechanism |
|---|---|
| Process exits, OOM | Docker restart policy (`unless-stopped`) |
| Container unhealthy | the watchdog restarts it (at most 3 an hour, then an alert) |
| Crash loop of a fresh release | the watchdog rolls back within 30 min and marks the release failed; it holds instead when the database changed since the previous release ran (`rollback.held`) |
| Proxy down | the watchdog restarts the edge project |
| Container renumbered | `paas-routes` re-addresses the live route within a second |
| Docker daemon restarted or stopped | containers keep running (`live-restore`) and `paas-routes` reconnects by itself. While the daemon is stopped, an app that writes to stdout blocks once its 64 KB log pipe is full and resumes when the daemon is back ([Docker's live-restore limits](https://docs.docker.com/engine/daemon/live-restore/)) |
| Host reboot | `docker.service` runs `pctl secrets-restore` before containers come back; `paas-boot` re-applies routes and tells the story of the boot |
| Drift (manual changes) | `pctl drift`; reconcile and the watchdog converge back; `pctl audit` flags unmanaged containers |

## Who may do what

pctl runs as root. People and agents reach it through sudo; pctl maps the caller's groups to a role
(`paas-ops` read, `paas-deploy` deploy, `paas-admin` admin) and decides from one table in `roles.py`, before anything
runs, which role a command, action or flag needs; anything not listed needs admin. AI agents use their own account
with the read role and can only request changes that a person confirms (`pctl confirm`, or in Bridge).

Bridge's front runs as `paas-console` without capabilities and cannot open network sockets
(`RestrictAddressFamilies=AF_UNIX`); it parses HTTP and relays to the root broker, which checks the caller with
`SO_PEERCRED` and learns where a visitor's connection came from from the connection itself (SCM_RIGHTS), never from
the front's word. Sign-in: team accounts with passkeys, single sign-on or password with a one-time code
([team.md](team.md)); over the tunnel with Cloudflare Access, on loopback through SSH, or over WireGuard
([access.md](access.md)). [threat-model.md](threat-model.md) has the boundaries and the open risks.

## Observability and intelligence

journald is the only log store (`pctl logs` redacts known secrets and token patterns). `pctl status`, `capacity`
(7-day forecast of memory and disk), `signals` (per-release requests, 5xx rate and latency percentiles folded
incrementally from the proxy's access log), `doctor` (findings with causes and next steps), `explain` (classifies a
failed deploy), `situation` and the events in `/var/lib/paas/events.jsonl`, with notifications to ntfy, Slack, Mattermost, Discord or any webhook
([notifications.md](notifications.md)). None of this uses a language model. Uptime must also be watched from outside
the host: a host cannot report its own outage.

## AI-native operations

* `pctl mcp` (stdio) and the remote MCP endpoint (HTTPS, OAuth through Bridge) expose 17 tools: context, status,
  readiness, releases, redacted logs, exposure audit, drift, deploy plan, capacity, doctor, situation, failure
  explanation, release signals, recent events, crypto and recovery posture, and `rollback`, which only creates a
  request for a person ([mcp.md](mcp.md)).
* Ask Bridge answers questions in the console with a provider the owner connects; actions it proposes are
  confirmed by a person ([ask-bridge.md](ask-bridge.md)).
* Enforcement for agents relies on OS permissions, not prompts.

## Dependencies and fallbacks

| Dependency | If unavailable |
|---|---|
| Git host of the state repository | reconcile keeps the last good commit; rollback and restarts work (a local state repository needs no host) |
| Image registry | images on the host keep working (pulled only when missing); new deploys fail cleanly |
| Cloudflare Tunnel | direct HTTPS (`pctl ingress`) serves the same routes on 80/443 |
| Backup target | backups fail loudly (alert); the next run retries |

## Upgrades

`install.sh --upgrade` installs a release tag signed by a key this server already trusts, keeps a copy of
`/etc/paas`, replaces only the control plane while apps keep serving, and goes back by itself (code and
configuration) when the front door or any app that served before does not serve again ([upgrade.md](upgrade.md)).
Every release passes the VM release gate first ([release-gate.md](release-gate.md)).
