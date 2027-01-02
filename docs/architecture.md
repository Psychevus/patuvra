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
| Control plane | `pctl` (Python 3.11 or newer, standard library only): `pctl.py` the platform, `cli.py` the command line, `roles.py` who may run what, and one module per subject (`services.py`, `builder.py`, `autodeploy.py`, `console.py`, ...) | Reconcile, policy, releases, health-gated switch, rollback, watchdog, audit, drift, backup, metrics, MCP |
| Scheduling | systemd timers | reconcile and autodeploy every 60 s, watchdog every 30 s, metrics and apps' scheduled jobs every minute ([jobs.md](jobs.md)), audit hourly, backup daily at 03:15, Docker maintenance Sundays 04:30 UTC |
| Docker access | Docker guard (policy proxy) | every container request of the platform is checked against a fixed floor before dockerd sees it; the Bridge broker reaches systemd only through `paas-hostctl` ([docker-guard.md](docker-guard.md)) |
| Secrets | age (encrypted in Git) -> tmpfs files | No plaintext on disk, in the environment or in `docker inspect`; the host key is never in a backup |
| Databases | `pctl service`: PostgreSQL, MariaDB, Valkey, S3 buckets, Supabase, on this server | Per-app roles, databases and buckets, isolated networks, consistent backups, restore drills ([services.md](services.md)) |
| Backup | restic 0.20.0 (upstream binary, hash-pinned) -> any restic target (R2, B2, S3, SFTP, REST) | Encrypted, deduplicated, restore-tested |
| Logs | journald, filled by `paas-logs.service` from each container's own file ([ADR-0010](adr/0010-each-container-its-own-log-share.md)) | One bounded log store with app, env and release fields, and a share of it for each container |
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

No part of this path asks dockerd: a daemon restart or upgrade loses no request (the fault matrix,
`tests/reliability/matrix.py`, holds each release to this). What does need it is what an app prints: that goes to the
daemon through a pipe, and when it is full the app waits in the middle of its next line. Docker makes that pipe 64 KiB
long, which an app that prints a line for each request filled after 1,162 of them. The watchdog gives every container 8 MiB
(70,000 such lines, or an hour at 20 requests a second; 1 MiB where root may not have more, as in a system container),
and starts a daemon that hangs again after five minutes (`docker_restart_after`, `pctl/dockerdown.py`). Container addresses are kept current by
`paas-routes.service` (Docker events), the watchdog and every deploy; a container without an address is dialled by
name until it has one. Caddy joins the app networks only to dial upstreams and listens on none of them.

Each app environment has its own bridge network `paas-<app>-<env>`; only Caddy joins all of them. Containers are
blocked from host services (`deny from 172.30.0.0/16`) and keep internet egress, unless `egress` in the app's paas.toml says
"none" or gives a list ([egress.md](egress.md)): the list is an nftables table (`inet paas_egress`) by the interfaces of the environment's
networks, and `paas-names.service` answers for its names.

What does not speak HTTP comes in through `paas-ports.service` ([ports.md](ports.md)): a port of the server that `[env.<env>.ports.<name>]` names, for the
addresses in its `from`. Root writes down where each port leads whenever a release goes live or a container's address changes, and the relay reads that before each connection.

## Deployment model

```
app repo --CI or a build on this server--> image@sha256 --signed commit--> state repo
                                                              | pctl reconcile (timer, 60 s)
                                                              v
  build_spec: compose.yaml + paas.toml + secrets.age -> policy check -> release id (sha256)
  risk score + memory admission -> secrets on tmpfs -> pull (only if missing) -> database schema recorded
  -> compose up --wait (health gate) -> asked for health_path from where the proxy stands (routing.ready)
  -> live route switch -> verify through the proxy (X-Paas-Release)
  -> drain -> stop previous -> record history
```

* **Release id** = sha256 of the normalised Compose model, environment config, metadata and the secrets
  ciphertext hash: content-addressed and idempotent.
* **Blue/green** by default (two releases briefly coexist); `strategy = "recreate"` for singletons, with the
  previous release restored if the new one fails.
* **Rollback** uses the stored release spec, not Git, so it works while the Git host or registry is down; root
  takes a stored release only if it matches its own id (the digest of what it is: R11-18). It
  compares the schema and migration ledgers of every bound PostgreSQL or MariaDB database with what the target release ran
  on and waits for a person when they differ ([rollback.md](rollback.md)).
* **Previews**: `apps/<app>/previews/pr-<n>.toml` (image override, expiry), written by autodeploy for open pull
  requests; served only to a browser holding its pass cookie; destroyed with their volumes and databases. Previews
  never receive production secrets.

### A deploy survives being killed

```
starting  --healthy, answers-->  switching  --proxy verified-->  committed  --old stopped-->  (done)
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

That lock is one for the whole server, so a rollback, the watchdog and a deploy never judge by halves of each other's work.
A reconcile hands it over between two environments to whoever waits for it, and begins anew with what is true then
(`pctl/turns.py`): a rollback of one app waits at most for the one release that is starting at that moment (its
`wait_timeout`, 90 seconds unless the app says otherwise, and up to two minutes more where a release that failed has a
database in the middle of its first setup), not for every other release that is due. The one who waits is told for which
command, and since when.
`tools/model/deploy_model.py` cuts a deploy off before each of its effects, with either strategy, a good, unhealthy or
failing release, a kill or a power loss, the proxy running, stopped or crashed, then the watchdog, a reconcile or boot
(itself cut off before each of its effects), and checks three invariants on the real code: the edge ends up serving
`active.json`'s release with a 200, `active.json` never names a release that did not pass the deploy's gate, and no
journal or other release is left (Review #10 R10-6: on 0.22.0 the first two fail).

| Failure | Class | Behaviour |
|---|---|---|
| health check, proxy verification | the app's | release marked failed; tried again after 5 minutes and after 30 more, where a try costs nothing ([deploy-and-rollback](runbooks/deploy-and-rollback.md)) |
| registry, Docker, its firewall rules, a bound database, proxy | infrastructure | retried with backoff (1 min .. 1 h) |
| policy, capacity | blocked | reported once per hour per release |

### Release switches without reloads

```
/var/lib/paas/caddy/live/       (owned by the proxy's uid, 0700; mounted read-only at /srv/live)
  hello.production.up1   -> "172.30.1.4:8080"        the container's address (.up2 and so on with more copies; .up has all of them, for pctl)
  hello.production.rel   -> "3b7147c5991f27d4..."     the release id
Caddy route:  vars paas_rel={file./srv/live/hello.production.rel}
              reverse_proxy dial={file./srv/live/hello.production.up1}; response header X-Paas-Release={http.vars.paas_rel}
              nobody there: the same again for up to 5 seconds, with the address and the release id read anew
```

A switch writes `.rel`, then `.up1`, each atomically. The loaded Caddy configuration does not change, so live
connections, WebSockets and in-flight requests are never disturbed; a request finishes on the release that took it, and
the answer carries that release's id. Caddy reloads only when its configuration changes: an app, environment, preview or host added
or removed, another number of copies, and the start, a step and the end of a canary. A request that waits for its app at that moment is handed to the
new configuration and waits there (Caddy itself ends its patience, and it would get 502). `pctl drift` checks every live file against the active
release (acceptance test T34: two switches under load, zero reloads, zero failed requests).

A reload is not quite free. Caddy starts the new configuration beside the old one and hands it the socket, but Go's
HTTP server closes, without an answer, a connection it had accepted and whose first request it reads after its own stop
began. Measured with 200 reloads in a row: 10 of 4,963 requests at about 200 a second, each on a new connection, so one
request in twenty reloads at that load, and less with less. A client that keeps its connections, as cloudflared does,
sends most of these again by itself (acceptance test T25). An upgrade has one or two such reloads; its test counts these
connections and takes none that is not at a reload's own moment (`poc/upgrade-load.py`). Nothing in Caddy's settings avoids it, so what can be done
with a file is not done with a reload. A visitor who waits for an app that is starting is handed to the new configuration at
that very instant: a page that meets the closing server is asked for once more, a form gets a 502 with the release's name.

## App contract (portable manifest)

`apps/<app>/compose.yaml` is a plain Compose file that runs locally. `apps/<app>/paas.toml` holds deployment
intent: hosts, memory and CPU, strategy, secrets file, bindings to services, backup volumes, previews.
`private = true` in `[env.<env>]` serves an environment only to a browser opened from Bridge, whichever of its releases
serves: a rollback changes nothing in that ([rollback.md](rollback.md)).

Policy (`check_policy`) requires digest-pinned images from allowed registries, a healthcheck on the routed service
and numeric non-root users for services that receive secrets. It forbids `build`, published ports, privileged mode,
host namespaces, devices, extra capabilities, bind mounts, the Docker socket, `env_file` and explicit or external
networks and volumes. The one exception is rendered by the platform, never written in Compose: a host directory
granted to an app environment in the host's own `/etc/paas/platform.toml` (`[host_dirs.NAME]`, [host-directories.md](host-directories.md)), under /srv, /data
or /mnt. pctl adds `cap_drop: ALL`, `no-new-privileges`, a read-only root filesystem, memory = swap limit, CPU and
PID limits, a log file of its own that is read into the journal with app, env and release tags, `unless-stopped` and the app network. A named volume that is
new gets the files the image has in its folder, as with Docker, and then belongs to the service's own numeric user
(`pctl/newvolumes.py`).

A deploy is done when the containers are healthy and the new release answers `health_path` through the proxy with a status
from 200 to 399, or 401 (it asks for a sign-in of its own). A redirect to the app's own host is followed there; any other is
the answer. Before the switch, and before a canary gets its share, the same is asked of each of its containers directly, from
the proxy's network and with the headers that the proxy sends: a release that is healthy to its own check and has only
errors for visitors, or does not answer them, never gets one. As long as it says 502, 503 or 504, "not yet", it has the
time that it may take to come up (`wait_timeout`). The proxy is asked afterwards all the same: that is the proof that it
sends the requests to this release.

## Self-healing (bounded)

| Failure | Mechanism |
|---|---|
| Process exits, OOM | Docker restart policy (`unless-stopped`) |
| Container unhealthy | the watchdog asks its health check once more, and restarts it when it does not pass (at most 3 an hour, then an alert) |
| The server itself is short of time: its provider's machine is overbooked, one program takes every processor, or the disk answers after seconds, and no health check ends | nothing is started again for it, no release taken back and no canary: for half an hour for each container at most, and not for the one that takes the processors. `host.overloaded` says what is short and who takes it (`overload`) |
| A container Docker cannot start: its network was pruned while it was stopped, or Docker lost its own list of networks | one pass of the watchdog (of a service: its start) removes it and makes it anew on its own volumes; no release is taken back for it (`bringback`, `making`) |
| A container runs outside of one of its networks (`docker network disconnect`): healthy from the inside, 502 for visitors, or without its database | the watchdog puts it back, nothing is restarted; where a network that only the app's own parts use is gone as well, Compose makes both anew (`cutoff`; `network.rejoined`) |
| A data service cannot start: a container of an app got its address while it was stopped | its start, by the watchdog or by hand, gives that container another address (`making.way`). Only in networks that were made up to 0.26: in others Docker gives none of a service's addresses away |
| Docker lost its own list of networks while containers ran: no app can be reached, nothing can be started | seen twice in a row, the watchdog stops the platform's containers, starts the daemon again, removes the bridges and firewall rules it no longer knows, and makes everything anew; with somebody else's containers on the server the owner is told instead (`dockerdown`; `host.docker_networks_lost`) |
| The disk of Docker's data is not mounted | Docker does not start (`RequiresMountsFor=`, written by the installer for the directory that `daemon.json` names). Where it runs in an empty directory all the same, no start, deploy, build, job or cleanup runs until the volumes are back, a backup is partial, and one message says so (`lostdata`; `host.docker_data_away`) |
| One volume of an app is gone | its app stays down and is not deployed again on empty data; the doctor names the command that brings it back from the last backup, or makes a new one (`filesback`). One that no backup takes is made new, and told (`volume.lost`) |
| An image of the server's own registry is gone | the doctor names what brings it back: the backups (`imagesback`), or what made it |
| Crash loop of a fresh release | the watchdog rolls back within 30 min and marks the release failed; it holds instead, and calls a person, when the data changed since the previous release ran or cannot be compared (`rollback.held`), and never chooses a release a person rolled back from |
| Proxy down | the watchdog restarts the edge project |
| The server's own image registry stopped, removed or silent | the watchdog starts it again, or makes it again on its volume; `registry.down` when it does not come back (`registrykeep`) |
| A command loses its terminal (SSH breaks) | what has begun to change the server, which is whoever holds one of the platform's locks, goes on to its end without it (`terminal`); what reads or still waits for its turn ends |
| A restore of a data service is killed or loses its power | the watchdog does the rest when the data was whole, else puts back what the service held before (`service.restore_undone`) |
| Container renumbered | `paas-routes` re-addresses the live route within a second |
| Log relay stopped | containers write on into their own files (30 MB each); started again it goes on where the journal ends; the doctor says that it is down |
| Docker daemon restarted or stopped | containers keep running (`live-restore`) and `paas-routes` reconnects by itself. While the daemon is stopped, an app that writes to stdout blocks once its 64 KB log pipe is full and resumes when the daemon is back ([Docker's live-restore limits](https://docs.docker.com/engine/daemon/live-restore/)) |
| Host reboot | `docker.service` runs `pctl secrets-restore` before containers come back; `paas-boot` starts the data services and every active release, re-applies routes and tells the story of the boot. An upgrade leaves the running proxy alone: where its file changed, the first boot after it makes the proxy anew, in the networks of every app before it starts. A boot whose edge proxy does not start still starts the apps, then fails, and systemd runs it again (every minute, five times in two hours); a container whose secret files are missing (a restore that failed) is started again by the watchdog with its files written anew, never by `docker restart`, which cannot start it |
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
user only. An app's logs come through host control, which knows two questions, the last lines with what follows them and a search,
writes the journalctl call itself, and has root take the running release's secret values and every line of a private key
out before they leave (the broker cannot read those values any more). The repository parser
always runs in a transient unit as nobody; drift, the offsite copy's status, the count of encrypted files and
WireGuard's peers are records root writes; the proxy's access log is 0640 so the broker's ACL entry reads it; the
doctor shows what root's hourly `pctl broker-access check` finds.

Until 0.25 those entries let the broker write the whole state tree, the records root decides by among them: what serves,
what a person left or approved, which releases failed. Every one of them had to be read as something an attacker may have
written, and much of the machinery above exists for that. Since 0.26 (R14-39) the broker reads the state tree and writes only
what is Bridge's own there: the requests a person confirms (`actions/`), a retry it asks for (`autodeploy/retry`), what
the catalog, an import, an integration and the vault last said, the remote MCP's clients, and lines in the event log,
which root alone makes and turns over. An approval, the last decision it wrote itself, is a root action like the others
(`pctl bridge approve`). Root's checks on what it reads stay as they are: a server that ran 0.25 has files the broker
could have written, `pctl broker-access apply` gives those it owned back to root, and `check` names what it can write and
should not.

## Observability and intelligence

journald is the only log store (`pctl logs` redacts known secrets and token patterns; Bridge gets an app's logs from host control, redacted by root). A search
([logs.md](logs.md), `logsearch`) reads it backwards and compares only what is redacted already. Each
container has its own share of it (`logshare`, `logrelay`): what one writes past it is missing for that one alone, with the number in its log
(`loglost`). `pctl status`, `capacity`
(7-day forecast of memory and disk), `signals` (per-release requests, 5xx rate and latency percentiles folded
incrementally from the proxy's access log), `doctor` (findings with causes and next steps), `explain` (classifies a
failed deploy), `situation` and the events in `/var/lib/paas/events.jsonl`, with notifications to ntfy, Slack, Mattermost, Discord or any webhook
([notifications.md](notifications.md)). Requests, deploys and events can go to a collector of the owner's as well
([telemetry.md](telemetry.md), `telemetry`; the form is made in `otlp`). None of this uses a language model. A host cannot report its own
outage: `pctl notify --alive` calls a service elsewhere every five minutes, which raises the alarm when the calls stop.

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
| Image registry | images on the host keep working (pulled only when missing); one that hangs holds up only the app that needs it (its images are fetched before its deploy begins, while the platform's lock is free); new deploys fail cleanly and are tried again |
| Cloudflare Tunnel | direct HTTPS (`pctl ingress`) serves the same routes on 80/443 |
| An app whose release command or start takes long | the others keep serving; they are not deployed, rolled back or healed until it is done (one environment is changed at a time), at most the command's `timeout` and the release's `wait_timeout` |
| Backup target | backups fail loudly (alert); the next run retries |

## Upgrades

`install.sh --upgrade` installs a release tag signed by a key this server already trusts, keeps a copy of
`/etc/paas`, replaces only the control plane while apps keep serving, and goes back by itself (code and
configuration) when the front door or any app that served before does not serve again ([upgrade.md](upgrade.md)).
Every release passes the VM release gate first ([release-gate.md](release-gate.md)).

## Module layout and its checks (A-MODULES, 0.25; LEAD-8, 0.26)

The control plane is a modular monolith: about 170 modules under `pctl/`, with `pctl.py` as the root that the other
modules receive as `p` instead of importing it. The rules are [ADR-0009](adr/0009-size-budget-and-module-boundaries.md),
and `tests/unit/test_architecture.py` checks them:

| Where to look | Modules | What they may do |
|---|---|---|
| rules and formats | `decide`, `issues`, `words`, `roles`, `diagnose`, `backuplevels`, `buildcache`, `redaction`, `resticcmd`, `yamlsub`, … (`LEAVES`) | nothing of the platform is imported: facts in, an answer out |
| one subject each | `holds`, `failures`, `epochs`, `envstate`, `desired`, `backuprun`, `recovery`, `hostrestore`, `svcrestore`, `svcupdate`, `retention`, `standalone`, … | read and write their own records, ask the rules, act through `p` |
| from files to a release | `manifest` (an app's own files and the policy), `releasespec` (what a release is made of), `appsecrets`, `storedrelease` (how it is kept, and what root takes from it) | read, judge, render; nothing is started |
| a deploy | `rollout` (the transaction and its named steps), `transitions` (the journal, recovery, the way back, what goes), `routing` (what the proxy is told), `turns` (whose turn it is), `serving`, `making` | act through `p`; every effect is a crash point of `tools/model/deploy_model.py` |
| what Docker is asked | `engineapi` (the socket), `dockerask` (how long to wait), `fleet` (one look for all environments), `composecache`, `netroom` | questions only; what they do not know is asked with the command |
| the server over time | `hostboot` (its start), `healing` (the watchdog's pass), `edgekeep`, `registrykeep`, `svcrevive` | act through `p`, a few times an hour and never for ever |
| what is told | `overview` (`pctl status`), `readmodels` (what Bridge, the API and the doctor share), `exposure` (audit and drift), `backupstate`, `hostfacts`, `signers` | read only |
| the circle that is left | `services` with `pitr`, `recovery`, `supabase`, … (6, `KNOT`; 0.25.0 had 24, 0.26.0 12) | cut where a change touches it |
| entry points | `pctl` (the platform as `p`: settings, files, commands, Docker, and a name for each thing it does), `cli`, `console`, `intake`, `routewatch`, `logrelay`, `hostctl`, `dockerguard` | nothing imports them back when it loads |

The rest of this section is the history of the cuts. Assessed for 0.25 (§13 of the review after 0.24.0):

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

**Third and fourth, in 0.26: one decision, one backup run.** Both left pctl.py because the same question had several
answers there (the reassessment of 0.25.0, [threat-model.md](threat-model.md#review-14)):

- `pctl/holds.py`: what should run in an environment, and why it does not yet. `decision(p, ctx, app, env, spec)` is
  the one answer for reconcile, plan, drift, status, the doctor and Bridge: deploy, wait (a person's rollback, the
  environment before it, an approval, a backoff), skip (failed before) or nothing. `target()` is the one answer to
  "back to which release", for a person and for the watchdog. A person's rollback is a record of its own beside the
  history (`left`), with the release they left and the inputs it was rendered from.
- `pctl/backuprun.py`: one run over every part, one result, and what the doctor says about it (`run`, `volumes`,
  `findings`).

**Fifth, in 0.26: the rules without the platform.** `pctl/decide.py` is what `holds.decision` decides by: twelve rules in
their order, pure, tried with every combination of facts (tests/unit/test_decide.py). `pctl/issues.py` is the form of a
finding, which 12 modules took from the module that judges everything; `pctl/resticcmd.py` is how restic is called. With
these three and two calls turned round (who connects an AI provider tells Ask Bridge; the integrations do not), the
largest circle went from 24 modules in 0.25.0, and 49 in the middle of this release, to 12.

**Sixth, in 0.27: a function is a step.** A deploy was one function of 292 lines, the command line one of 1,424, the Compose
import 342, a takeover 255, the doctor's judgement 189. Each is steps with names now, the deploy in a module of its own
(`pctl/rollout.py`), and what an AI client sees too (`pctl/mcptools.py`). The new code was run beside the old on random
input until no difference was left; `LONGEST` in tests/unit/test_architecture.py is the length nothing may exceed, and is
only ever lowered.

**Seventh, in 0.27: `pctl.py` is no longer where the work is.** What was still in it was 17 subjects, each in a module of its own
now (`SPLIT` in tests/unit/test_architecture.py). They were moved by a tool, not by hand: a function was accepted at its new
place only when its parsed code was the old one, with nothing changed but the platform handed over (`_SELF` there, `p` or
`pctl` here). What stayed is what every module uses (settings and trees, files, commands, Docker) and, for each name that others
ask the platform for, a function of two lines that says where the work is. These names are not left-overs of the move: they are
the interface `p`. A module asks `p.apply_routes(...)` and need not know `routing.py`, so the modules import each other
less, and a test replaces a step of any of them in one place. A test refuses a second copy of the work in `pctl.py`.

pctl.py was 7,735 lines at 0.24.0 and 6,783 at 0.26.0; it is about 2,100 now (`CEILING`), and no module is over 2,500. The largest
are `services`, `supabase`, `builder` and `console`; a cut there follows a subject, not the number.
