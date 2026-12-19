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
| Console | Bridge: `paas-console.service` (unprivileged front) + `paas-console-broker` (the broker, as its own user `paas-broker` with no capability) | The web console, its API and the remote MCP endpoint ([console runbook](runbooks/console.md)) |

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
* **Rollback** uses the stored release spec, not Git, so it works while the Git host or registry is down; root
  takes a stored release only if it matches its own id (the digest of what it is: R11-18). It
  compares the schema and migration ledgers of every bound PostgreSQL database with what the target release ran
  on and waits for a person when they differ ([rollback.md](rollback.md)).
* **Previews**: `apps/<app>/previews/pr-<n>.toml` (image override, expiry), written by autodeploy for open pull
  requests; served only to a browser holding its pass cookie; destroyed with their volumes and databases. Previews
  never receive production secrets.

### A deploy survives being killed

```
starting  --compose up healthy-->  switching  --proxy verified-->  committed  --old stopped-->  (done)
   | killed: tear down new           | killed: commit only if new is healthy  | killed: stop old
                                     |   AND the edge answers 200 from it,
                                     |   checked again; else re-route, then
                                     |   tear down new
```

`apps/<app>/<env>/deploy.json` (fsync'd) records the phase; `active.json` is written before the previous release
stops and is the single source of truth. Routes are always derived from the `active.json` files: `recover()` writes
them after it finished or undid anything, whether the proxy is running or not (the live files are what it serves when
it starts), and the watchdog checks every minute that each live route names the release `active.json` names and
applies them again when one does not (`converge_routes`). An interrupted switch is committed only on the deploy's own
evidence, a 200 through the edge from the new release; healthy containers are not enough, since a release without a
health check of its own is healthy to Docker whatever it answers, and no proxy means no evidence: the switch is undone
and the next reconcile deploys the release again through every check. `recover()` and `gc()` run under the lock at
the start of reconcile, watchdog, boot, deploy and rollback (acceptance test T27 kills a deploy at each phase, and
once before its routes with the proxy stopped while it recovers).
`tools/model/deploy_model.py` cuts a deploy off before each of its effects, with either strategy, a good, unhealthy or
failing release, a kill or a power loss, the proxy running, stopped or crashed, then the watchdog, a reconcile or boot
(itself cut off before each of its effects), and checks three invariants on the real code: the edge ends up serving
`active.json`'s release with a 200, `active.json` never names a release that did not pass the deploy's gate, and no
journal or other release is left (Review #10 R10-6: on 0.22.0 the first two fail).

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
| Host reboot | `docker.service` runs `pctl secrets-restore` before containers come back; `paas-boot` starts the data services and every active release, re-applies routes and tells the story of the boot. A boot whose edge proxy does not start still starts the apps, then fails, and systemd runs it again (every minute, five times in two hours); a container whose secret files are missing (a restore that failed) is started again by the watchdog with its files written anew, never by `docker restart`, which cannot start it |
| Drift (manual changes) | `pctl drift`; reconcile and the watchdog converge back; `pctl audit` flags unmanaged containers |

## Who may do what

pctl runs as root. People and agents reach it through sudo; pctl maps the caller's groups to a role
(`paas-ops` read, `paas-deploy` deploy, `paas-admin` admin) and decides from one table in `roles.py`, before anything
runs, which role a command, action or flag needs; anything not listed needs admin. AI agents use their own account
with the read role and can only request changes that a person confirms (`pctl confirm`, or in Bridge).

Bridge's front runs as `paas-console` without capabilities and cannot open network sockets
(`RestrictAddressFamilies=AF_UNIX`); it parses HTTP and relays to the broker, which checks the caller with
`SO_PEERCRED` and learns where a visitor's connection came from from the connection itself (SCM_RIGHTS), never from
the front's word. Sign-in: team accounts with passkeys, single sign-on or password with a one-time code
([team.md](team.md)); over the tunnel with Cloudflare Access, on loopback through SSH, or over WireGuard
([access.md](access.md)). [threat-model.md](threat-model.md) has the boundaries and the open risks.

### What the broker does not run

The broker decides who may do what; it does not itself change what runs. A rollback, a canary's promote or abort,
and a request an agent prepared and a person confirmed run as their own transient root unit,
`paas-bridge-<action>-<id>.service`, started through host control as `pctl --json bridge ...` and answered with one
line of JSON (`pctl/rootcall.py`; the run's log lines appear in the broker's journal, and
`journalctl -u 'paas-bridge-*'` shows when each ran). So the deploy engine (images,
the release command and its ledger, containers, the route switch, the teardown) runs only outside the broker's
sandbox, where root's own checks apply to what it reads (R7-1) and the ledger's witnesses are root's (R10-2, R10-4).
Measured by a static call graph over `pctl/` (`tools/arch/reach.py`; every branch counted, calls it cannot name
missed, so a measure to compare trees with): the three routes reached 237 functions, 3,351 lines, the deploy and the
teardown included, on 0.22.0, and reach 23 functions, 204 lines now; every POST route together went from 697
functions, 11,642 lines to 594 and 9,910 (`release/evidence/review10/reach-0.22.0.txt`). `tests/unit/test_arch_reach.py`
fails if any function of the modules that run in the broker reaches the deploy engine again.

The same holds for the data: a backup run or check, a stateful service's creation, backup and restore drill, and the
vault's off-site push run as `paas-bridge-backup-run-<id>`, `paas-bridge-service-drill-<id>` and so on, under the lock
each took in the broker (`backup`, `services`, `service-<name>`, `vault`) and for as long as host control waits for a
command (59 minutes). restic, `pg_dump`, the scratch containers of a drill and the service's own containers are
started by root; the broker keeps the reads (status, health, the snapshot list). The five routes reached 298
functions, 4,050 lines on the previous commit and reach 96 and 1,099 (what is left is the health refresh after a
service backup and the vault's other actions: its check, proofs and the deletion of one superseded generation, the
owner's decision); every POST route together is now 419 functions, 7,175 lines
(`release/evidence/review10/reach-data-9ecf3c4.txt`). With no backup left to run there, the broker's unit hides the
backups' password and the repository's credentials (R10-5): what Bridge shows of the backups is root's record of them
(`pctl backup facts`, `/var/lib/paas/backup/facts.json`).

And for the desired state (A-CONSOLIDATE step 3): an app's settings, an environment's clone, a Compose import and a
launch from a repository, each with its review, run as `paas-bridge-settings-apply-<id>`,
`paas-bridge-import-propose-<id>` and so on. Their request (the changes, a Compose file, the analysis of a repository
and the secrets typed for it) is more than a few names, so the broker sends it as one JSON object on the unit's
standard input (`systemd-run --pipe`, through host control; at most 1 MB, exactly the keys its action takes, each of
its type). Root proposes again from that request and the state repository as it is now, refuses what the review would
refuse (validator, memory, the base the person reviewed), writes the files itself and commits them signed with
`/etc/paas/keys/state-signing`, which the broker's unit now hides: the broker can ask for the changes Bridge offers a
person, and can no longer sign a commit of its own. The commits take one lock (`state-commit`); the reviews take none.
The eight routes reached 3,821 lines on 0.22.0 and reach 206; every POST route together 4,214 (11,642 on 0.22.0),
2,354 without the analysis of a repository (`release/evidence/apex3/reach-step3.json`). Those figures are about 230
lines low: the graph did not follow a module a method hands back, which is how the console reaches the integration
store (R11-8). Counted with it: 4,443 at that commit, 11,871 on 0.22.0, 2,583 without the analysis
(`release/evidence/apex3/reach-accessors.txt`). That analysis stays in the
broker on purpose: it reads an untrusted repository (in the parser's sandbox, as nobody), and root must not.

And for keys (A-BROKER-UID step 1): the broker no longer holds the host's age identity, which decrypts every app's
secrets and every service's admin password. The integration store, which Bridge does need, has its own identity
beside it (`integrations.agekey`; bootstrap moves an older store to it once and records the move, after which the
host's identity never opens anything there); Bridge redacts an app's logs with the values root wrote for the running
release on tmpfs; a Valkey service's health in Bridge is root's reading from the last minute (`pctl metrics collect`
writes it). The broker's unit hides `host.agekey`, and since 0.23 it no longer writes the build tree either (it reads
its records and logs; root queues builds). What it sees of `/etc/paas/keys` is a list since step 2 (an empty
directory with the nine entries Bridge uses bound into it), and the host's own secrets (password hashes, SSH host keys,
TLS and ACME keys, the registry login, the build VM's key and monitor) are hidden from it (R11-7). What a broker taken
over still reaches is the values apps run with (through the Docker guard; the files on tmpfs only until step 3b), not
the keys that open them all.

Step 3a gives the broker a user of its own without switching the unit yet: `paas-broker`, made by bootstrap, reaches
what Bridge uses of root's state, run and build trees, of `/etc/paas` and of the state repository root applies (read
only, below root's git home, which it only traverses) through POSIX ACLs root sets and checks (`pctl broker-access
apply` and `check`, `pctl/brokeraccess.py`). Default ACLs carry them to files root writes later
with its umask 0077; safefs gives a new file's group bits, which an ACL turns into its mask, only where an ACL is
there; the proxy's keys and admin socket, the apps' secret values and the services' runtime files are kept out.
Step 3b runs the unit as that user with an empty capability bounding set (0.22.0: root with five capabilities). Host
control and the Docker guard listen for its group (`root:paas-broker 0660`), and host control accepts root and that
user only. An app's logs come through host control, which runs one journalctl shape and has root redact the running
release's secret values before they leave (the broker cannot read those values any more). The repository parser
always runs in a transient unit as nobody; drift, the offsite copy's status, the count of encrypted files and
WireGuard's peers are records root writes; the proxy's access log is 0640 so the broker's ACL entry reads it; the
doctor shows what root's hourly `pctl broker-access check` finds.

## Observability and intelligence

journald is the only log store (`pctl logs` redacts known secrets and token patterns; Bridge gets an app's logs from host control, redacted by root). `pctl status`, `capacity`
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

## Module layout and its checks (A-MODULES, 0.25)

The control plane is a modular monolith: 76 modules under `pctl/` (2.8 MB of source), with `pctl.py` as the root
that the other modules receive as `p` instead of importing it. Assessed for 0.25 (§13 of the review after 0.24.0):

| What | Found | Where it stands |
|---|---|---|
| Size of the root | pctl.py 7,735 lines and 311 functions at 0.24; the largest: `deploy` 285 lines, `doctor_findings` 189, `render_caddy` 152, `check_policy` 138, `watchdog` 107, `audit` 104 | the samples and the doctor's "what waits for a person" moved out (below); 7,404 lines; a ceiling in tests/unit/test_architecture.py keeps it from growing |
| Dependency direction | no module imports pctl, console or cli when it loads; pctl.py imports 39 local modules lazily, inside functions | checked (test_architecture.py), with load-time import cycles |
| Dynamic imports | `importlib`/`__import__` in 8 modules (12 calls), each for an optional or late-loaded module | reviewed by reading only; not checked yet |
| Implicit global state | `global` in cli.py, netintel.py, users.py | not changed in 0.25 |
| Duplicated policy | the retreat rule existed in deploy, rollback and canary until datastate.retreat_decision (0.24) and the admission rule (R11-67, 0.25) | one function each now |

**First extraction: the host's samples** (`pctl/samples.py`). Root's minutely collection, where the samples are
kept (R11-23), the legacy import, and what is read from them (forecasts, CPU throttling) left pctl.py as one
responsibility: 306 lines. The steps: the behaviour was already pinned (test_metrics_home.py, test_resource_hygiene.py,
the forecast and throttle tests in test_pctl.py); the interface is explicit (`collect(p, ctx)`, `root_db(p, ctx)`,
`import_legacy(p, ctx, path)`, `db_path(ctx)`, `open_ro(ctx)`, the pure forecasts); every caller and test now uses
it, and pctl.py keeps no alias. It imports only the standard library and safefs, runs only as root where it did
before (the broker reads through `open_ro`, as before), and starting pctl costs the same (import of pctl, median of
five: 55.3 to 52.0 ms of CPU, 21.4 to 21.4 MB resident, one sandbox).

**Second: what waits for a person** (`pctl/attention.py`). The doctor's finding on containers kept as evidence moved
out of pctl.py with the findings §18 of the review asked for (held canaries, release commands cut off, migrations
that contradicted their declaration or were undone by recovery): `findings(p, ctx)` runs each and logs one that
fails. pctl.py 7,404 lines; the broker's reach unchanged (350 functions, 4,907 lines).

Next candidates, by the same steps: the backup ledger and status (about 600 lines), the rest of the doctor's
findings, and the deploy engine's phases.
