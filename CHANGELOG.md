# Changelog

## 0.22.0

A fourth review of the trusted core with the console broker assumed taken over (docs/threat-model.md, Review #9):
seven findings, each reproduced on 0.21.0 and covered by a test that fails there, two of them high (root's scripts
and root's locks below the broker's trees). Alongside: canary objectives, `pctl export`, a journald copy of the audit
events, TLS measured from the server's side, and the first benchmarks (docs/benchmarks.md).
Upgrading: nothing to run first. After the upgrade, only root and the intake reach the image registry on
127.0.0.1:5000 (anything else that pulled from it directly now gets a refused connection); the first restore test
reports "not verified" until the next backup; copies of `/etc/paas` and network-change records made by earlier
upgrades stay in `/var/lib/paas/upgrades/` and `/var/lib/paas/net-changes/`, are no longer read, and hold old secrets:
delete them once you no longer need them; the journal copy of events starts with the first event after the upgrade.
The upgrade's second half is the new version's own, so this upgrade already holds the platform's timers while it
replaces the control plane (a scheduled job due in those seconds is recorded as missed) and goes back if Bridge
answered before and does not after.

* **Security (R9-1, closes R3-3 for every account but the intake): the image registry answers root and the intake
  only.** The registry on 127.0.0.1:5000 has no accounts, and on 0.21.0 every account on the host reached it: the
  read-only agent account, cloudflared and the ingress proxy could list every app's repositories, pull every image
  and start blob uploads (reproduced with real Docker; with Docker's defaults, containers on the default bridge
  too). An nftables table now refuses new connections to that port on loopback and into the default bridge for
  every uid but root and `paas-intake`. It loads before Docker starts (`paas-registry-fence.service`), again at boot
  and before `pctl setup` starts the registry; `pctl registry-fence status` shows it and `pctl audit` reports a
  registry running unfenced. The intake keeps access to every app's repositories (docs/threat-model.md, Review #9).
* **Backups (R9-2): the restore test checks the manifest made with the snapshot, not the live one.** 0.21.0 compared
  the restored files with the manifest in the state tree, which the console broker can write: emptied, it made the
  test report a proven restore that checked nothing; pointed at a path with `..`, it read a file outside the
  restore. Each snapshot now carries root's SHA-256 of its manifest as a tag; the test restores that snapshot, uses
  its manifest only when the digest matches and only for files inside its volumes. Upgrading: the first restore
  test after the upgrade reports "not verified" until the next `pctl backup run` (the nightly one at the latest).
* **Jobs (R9-3): a run stopped because its release was retired is `interrupted`, not `failed`.** A deploy, teardown
  or GC that retires a release stops the scheduled jobs still running on it; 0.21.0 recorded those runs as failures
  and raised `job.failed`. They are now recorded as interrupted with the reason, raise `job.interrupted`, and are
  not run again. GC now also settles a release command's outcome before it removes the container (R8-4 did this for
  teardown only).
* **Security (R9-4): the upgrade, the installer and the maintenance window no longer trust the state tree.** The
  console broker can write `/var/lib/paas`, and 0.21.0's scripts used it as root's own: a failed upgrade put back
  whatever copy of `/etc/paas` it found there (a replaced one chose the trusted release keys), the pruning of old
  copies split names on spaces (a planted name deleted a directory in the folder the upgrade was started from), and
  `install.json`, `maintenance.json` and bootstrap's `chmod` followed planted links, `net-safe-apply.sh` kept the
  netplan file its rollback installs there, and a FIFO in place of `automation.json` made every upgrade's bootstrap
  wait for ever. Copies of `/etc/paas` now live in `/var/lib/paas-upgrades` (root's only) and are put back only with
  the digest they had when made; network-change records live in `/var/lib/paas-net-changes`; every record is written
  to a fresh name and renamed, and state JSON is read without following links or waiting on FIFOs. Upgrading: copies
  made by earlier upgrades stay in `/var/lib/paas/upgrades/` (and `/var/lib/paas/net-changes/`) and are no longer
  read or pruned; they hold old secrets, so delete them once you no longer need them
  (`sudo rm -r /var/lib/paas/upgrades /var/lib/paas/net-changes`).

* **Security (R9-5): root's locks, appends and scratch files below the broker's trees.** The minutely autodeploy
  opened its lock in the run tree with `"w"` by name: a link there made it truncate any file root may write,
  database files in Docker's volumes included. The hourly host self-test wrote 16 and 64 MiB through fixed names in
  the state tree, opened with `O_TRUNC`. The job runner, the route switch and the signals cache followed links to
  create their locks, and a FIFO where root appends events or takes a lock made the watchdog, reconcile and every
  deploy wait for ever. Locks and appends now go through safefs (no links, regular files only, never blocking on
  a FIFO), the self-test makes fresh files, and the remaining small state reads are bounded. A unit test now parses
  every module and fails on a new open for writing that is not listed with a reason. Nothing to run on upgrade.
* **Safety (R9-6): an unreadable release-command ledger is no longer read as empty.** A ledger past the reader's
  bound, or a FIFO or directory in its place, read as "never ran", so a finished release command (a migration) could
  run again on a re-deploy or rollback; an unreadable release history did the same. Both now hold the step for a
  person. The ledger is compacted (newest entry per release, decisions unchanged) instead of growing for ever;
  record rotation reads only the end of a file and never through a link; the backup manifest and job histories are
  read the same way; backup, drill and import records are cut at 4 MiB. Nothing to run on upgrade.
* **Recovery (R9-7): point-in-time base backups finish on a database that keeps writing.** 0.21.0 took them with
  `pg_basebackup -X fetch`, which collects the WAL of the backup at its end; a checkpoint meanwhile could remove it,
  and the backup failed (measured from 192 MiB with steady writes, and at 1.3 GiB in the restore benchmark). Nothing
  was lost, but the nightly base stopped renewing. Base backups now stream their WAL through a temporary slot
  (`-X stream`); restore and the standby unpack it with the base, which stays usable without the archive. Nothing to
  run on upgrade; bases made by 0.21.0 and older still restore.
* **Canary: an objective of the release's own.** `canary_slo_error_rate` and `canary_slo_p95_ms` set an absolute
  5xx rate and p95 latency that a canary must keep, even when the previous release was just as bad. A breach needs
  evidence (an exact binomial test, held to p < 0.001 per look so that a canary exactly at its objective is stopped in
  under 1 % of runs, measured by `tools/bench/canary_sim.py --objective`) and retreats as a regression does. Without
  these settings nothing changes (docs/canary.md).
* **Export: `pctl export --to DIR`.** One directory with every app's configuration (the state repository as a git
  bundle, each environment's applied release), every PostgreSQL database as plain SQL with its roles, Valkey as RDB
  and every backed-up volume as tar, a manifest with SHA-256 for every file, and a statement of where this server's
  data lives and where copies go. Secrets stay encrypted; the keys are only in the recovery kit (docs/export.md).
* **Audit: every event also goes to the systemd journal, and `pctl events export` reads it back with its sender.**
  events.jsonl is in the tree the console broker can write; journald adds the sending process, user and unit, which
  a sender cannot set. The export (admin) lists each event with its source and reports events only the file has
  (added afterwards) and events only the journal has (removed from the file) (docs/audit.md). Nothing to run on
  upgrade; the journal copy starts with the first event after it.
* **Benchmarks: the Docker guard's cost and point-in-time restore times.** `tools/bench/guard_overhead.py` and
  `tools/bench/pitr_restore.py`, with their method and first numbers in docs/benchmarks.md (taken in a sandbox, not
  on a production server).
* **Crypto posture: TLS is measured from the server's side.** `pctl crypto` used the host's own `openssl s_client`,
  which describes that client (Ubuntu 24.04's OpenSSL 3.0 never offers a post-quantum group). It now sends the
  ClientHello a current browser sends and reads the group Bridge picks (`pctl/tlsprobe.py`, no cryptography of its
  own). Measured: Bridge's unchanged TLS code agrees on X25519 on Ubuntu 24.04 and on X25519MLKEM768 on Ubuntu
  26.04; the pinned Caddy agrees on X25519MLKEM768. docs/crypto.md has a post-quantum migration plan per channel.
* **Found by the release gate (round 1), fixed before release (R9-8, R9-9).** The freeze imported `safefs` at the
  top of `console.py`, and Bridge's front, which its unit runs as `python3 -I` from a link, could not start on any
  installation; a test now runs every such entry point the way its unit does, the install test asks Bridge for its
  page, and an upgrade goes back if Bridge stops answering. The upgrade replaced pctl's modules one by one while the
  minutely timers kept firing, so a run in between mixed two versions (a `paas-jobs` run failed); the upgrade now
  holds the timers until it ends. A unit test of the TLS probe used a server setting that Debian 12's Python 3.11
  does not have; it now uses that Python's defaults, which are the same classical server.

## 0.21.0

A third adversarial review of the trusted core with the broker assumed taken over (docs/threat-model.md, Review #8),
and the recovery paths (release command, rollback, point-in-time restore, standby promotion) made to act only on
what they can prove. Fifteen findings, each reproduced on 0.20.0 and covered by a test that fails there.
Upgrading: nothing to run first. The first reconcile after the upgrade clones the state repository again into
`/var/lib/paas-git/repo`; the old checkout `/var/lib/paas/repo` is no longer used (an info finding says it can be
removed).

* **Security, critical (R8-11): root no longer runs git in repositories the broker can write.** Reconcile, the
  build worker and autodeploy ran git in `/var/lib/paas/repo`, `/var/lib/paas/autodeploy/src` and temporary clones
  under `/run/paas`. git runs programs a repository's own config names (`core.fsmonitor`,
  `core.alternateRefsCommand`, `gpg.ssh.program`, `core.askPass`): one line written by a taken-over broker ran a
  program as root outside every sandbox (reproduced: `tests/realistic/git_trust_e2e.py`, 0/4 on 0.20). Root's
  repositories now live in `/var/lib/paas-git`, root's git refuses any repository or local remote below a tree the
  broker can write, and temporary clones use root's own `/tmp`. (pctl/gittrust.py)
* **Security, critical (R8-1): job and release-command overrides.** Their per-run Compose override was written to
  `/run/paas/jobs` and read back by name; a broker that swapped it in between (it won 10 of 10 real races) chose the
  job's mounts and entrypoint. Overrides are rendered into root's private staging folder, and Compose run as root
  refuses any file outside one. (`tests/realistic/apex_boundary_e2e.py`)
* **Security: teardown without Compose (R8-2).** `docker compose down` ran lifecycle hooks from a broker-writable
  `compose.json`, and a hook may be privileged. Releases are now retired by label: stop, remove, then networks.
* **Security: the Docker guard pins what it checked (R8-3).** A request is forwarded to the container id the guard
  inspected, so a container renamed in between is never reached; a missing container is refused (404).
* **Security: writes in broker trees without following links, race-free (R8-12).** Each directory is opened from the
  last with `O_NOFOLLOW`; the build tree `/var/lib/paas-build`, which had no check, is covered: records, logs,
  archives, known_hosts, the worker lock. (pctl/safefs.py)
* **Security: signature checks count only an SSH signature in the commit header (R8-13).** A PGP-signed commit with
  the SSH marker in its message was "allowed signer" once its key sat in the broker-writable keyring. Only
  ssh-keygen's verdict naming an allowed principal counts now.
* **Security: root's own record of the applied commit (R8-14).** It was read from the state tree, so a broker could
  mark an unsigned head "already applied" and reconcile skipped its signature check. Root keeps it below
  `/var/lib/paas-git`; the first run after the upgrade checks the head's signature once.
* **Root's readers neither hang nor crash on planted state (R8-15).** A FIFO or a device link where root reads its
  state blocked the watchdog forever, and deeply nested JSON crashed it; files are now opened without blocking,
  must be regular and at most 64 MiB, and too deep counts as unreadable. Every Python entry point runs isolated and
  every unit with its home in the state tree points Docker's client at `/etc/paas/docker`.
* **Release command outcome before removal (R8-4).** Exit code, out of memory and time-out reach the ledger before
  the container is removed; time-out, OOM, 137 and 143 are "interrupted" and hold for a person instead of counting
  as a failure a redeploy would repeat. (docs/jobs.md)
* **Rollback: unknown is not none (R8-5).** A database binding the target release had that cannot be measured now
  is "unknown" (held, or confirmed by a person), no longer "no database". (docs/rollback.md)
* **Point-in-time restore (R8-6).** No copy-back while an earlier replace is pending or unsettled; journals are
  created exclusively and fsynced. On 0.20 a second restore replaced the live database and lost the first journal.
  (docs/pitr.md)
* **Standby (R8-7 .. R8-10).** Promote restarts a recovering engine that vanished (instead of pointing at `warm`,
  which refuses), reports four readiness levels and says "promoted" only when applications are up, never starts a
  second engine on a data volume another container mounts, and supports fencing: a fence command (STONITH, run
  first, failure stops promote) and a lease that makes a primary cut off from its standby fence itself. Neither is
  proof of exclusive writes against a frozen primary; docs/standby.md says what each covers.
* **Engineering register.** `release/register.json` lists every item of the 1.0 programme with its status and
  evidence; `tools/register.py check` refuses a register that drops an item or marks one verified without evidence,
  and the release gate runs it.

## 0.20.0

A second adversarial review of the trusted core, assuming the Bridge broker is taken over (docs/threat-model.md,
Review #7), and every recovery path made to prove its postconditions. Upgrading servers: run
`pctl docker-guard check` and `pctl service check` first; both list what the stricter rules would refuse.

* **Security, critical (R7-1): root no longer runs release files the broker can write.** The watchdog's revive,
  boot and the job runner ran `docker compose` with `compose.json` and `override.json` from the release folder,
  which the broker can write, and trusted the stored list of host folders. A taken-over broker could make the next
  revive start an app privileged, in the host's PID namespace, with `/` mounted (reproduced on Docker 29.9). Root
  now renders both files itself from the checked release into a root-only folder (`/run/paas-exec`) and re-derives
  host mounts from policy; a release that asks for more than policy grants is not revived and says why.
  (`tests/realistic/broker_tamper_e2e.py`)
* **Root writes no file through a link (R7-2)** in `/var/lib/paas` or `/run/paas`.
* **Service records are checked, not trusted (R7-3).** A record whose image, address, names or limits differ from
  what pctl would have written is refused. New: `pctl service check`. (docs/services.md)
* **Point-in-time resume reports what the catalog shows (R7-4).** It reads the catalog back after acting and keeps
  an "unsettled" journal (critical finding) instead of reporting success; a journal naming another service's
  database is refused; `resume --discard-journal`; settled journals are kept. (docs/pitr.md)
* **Release command (R7-5).** `rerun`/`done` are decided under the lock and refused while the command runs; each run
  records its container, pid and boot, and the container's exit code settles a run whose pctl was killed (the
  container is no longer started with `--rm`, which lost it). (docs/jobs.md)
* **Environment clone reseals secrets (R7-6).** `--secrets copy` produced a file the new environment refused to
  open; secrets are now resealed to the new environment and checked by decryption, live-looking credentials are
  named in the review, and `--drop-secret KEY` leaves keys out. (docs/environments.md)
* **Standby promotion is journaled and resumable (R7-7).** After a promotion the warm timer could start a second
  PostgreSQL on the promoted data; promote now turns it off, holds its lock, and warm refuses. A promotion that
  stops half way resumes from the first step not done; a database counts as promoted only when it says so.
  (docs/standby.md)
* **Canary statistics measured.** `tools/bench/canary_sim.py` simulates canaries through the real test: false
  alarms stay under 1 % despite the repeated looks, so the test is unchanged; results in docs/canary.md.
* **Release gate.** The differential signature tests are required (a missing reference implementation fails).

## 0.19.0

An adversarial review of the trusted core (docs/threat-model.md, Review #6). Upgrading servers: run
`pctl docker-guard check` first; it lists any existing container the stricter guard would refuse.

* **Security, critical (R6-1): the Docker guard reads a body the way Docker does.** Docker matches JSON keys without
  regard to case; the guard did not, so `"hostconfig": {"privileged": true}` slipped past it. Reaching this needed
  a process allowed to use the guard (the Bridge broker) to be taken over first. Bodies of create, update, exec,
  volume and network requests are now rebuilt into one canonical form, checked, and only that form reaches dockerd;
  two spellings of one field, non-ASCII keys and unknown fields with a value are refused. (docs/docker-guard.md)
* **Docker guard: links, existing containers, strict heads.** A bind source with a symbolic link anywhere in its path
  is refused (R6-2). Start, exec, attach, copying files and export are checked against the container they name, so
  a container made outside the policy cannot be started or entered through the guard (R6-3). Request heads must be
  strict HTTP/1.x (no bare LF), inspect errors refuse, remote build contexts and URL imports are refused, and at most
  192 connections are relayed at once. New: `pctl docker-guard check`.
* **A release's command runs once (R6-5).** A ledger records each release command: a rollback, a redeploy or
  reconcile never runs a finished migration again, and one cut off while running holds the deploy until a person
  says `pctl release-step APP ENV rerun` or `done`. (docs/jobs.md)
* **Automatic rollbacks are integrity first (R6-7).** When the database state cannot be compared, the watchdog now
  holds instead of rolling back, and says why. `recovery = "availability"` in an environment keeps the old rule.
  A person's rollback is unchanged. (docs/rollback.md)
* **Canary releases and the database (R6-6).** A promoted canary records the database state, so later rollbacks
  can compare; a retreat reports when the canary's migrations changed the schema the previous release now uses.
* **Canary errors judged by an exact test (R6-8).** The 5xx rule is a one-sided binomial test against the previous
  release (p < 0.01) and works at any traffic size: 10 failures in 10 requests is a regression, no longer "too few
  requests". (docs/canary.md)
* **Point-in-time replace survives a crash (R6-9).** `pitr restore --replace` keeps a durable journal; a replace cut
  off midway is finished or undone by the next watchdog run, and Doctor reports one it cannot settle.
  `pctl service pitr NAME resume`. (docs/pitr.md)
* **Warm standby: no split brain the standby can see (R6-10).** The heartbeat's age no longer trusts the primary's
  clock alone; promote refuses while the primary's public names still answer with a Patuvra release; promote
  revokes the primary's shipping key, and the old primary reports that as a critical Doctor finding.
  (docs/standby.md)
* **Crypto verified against outside vectors (R6-11).** The passkey and sign-in verifiers pass 1,732 Project Wycheproof
  vectors (ECDSA P-256, Ed25519, RSA 2048-4096) with no mismatch, agree with pyca/cryptography on random and mutated
  inputs, and the CBOR decoder survives a fuzzer; all three now run in the unit suite. (docs/crypto.md)
* **Release gate.** The VM gate now also runs the guard's adversarial checks against the test server's real dockerd
  under systemd, and `pctl docker-guard check` on a fresh install.
* Docker guard: the files a Supabase-compatible stack mounts from `/run/paas/svc/<name>` are allowed. 0.18.0
  refused to re-create such a stack (its gateway, auth, REST, storage and TLS parts); servers on 0.18.0 can add
  `bind_roots = ["/run/paas/svc"]` under `[docker_guard]` in platform.toml until they upgrade.
* Release files made on Windows are now byte for byte the ones made on Linux (`tools/release/attest.py`: LF line
  ends in SHA256SUMS, "/" paths in the SBOM).

## 0.18.0 (2026-12-11)

* **Warm standby.** `pctl standby pair` on this server and `pctl standby accept` on a second one: every minute the
  databases' WAL, every 15 minutes the app volumes, images, configuration and state go over SSH to a write-only
  endpoint (pinned host key, pinned source address). The standby keeps each PostgreSQL service replaying, read-only,
  and `pctl standby promote --confirm PROMOTE` takes over in minutes with at most about a minute of writes lost. It
  refuses while the primary is still heard from. Doctor reports a standby that falls behind. (docs/standby.md)
* **Point-in-time recovery for PostgreSQL.** `pctl service pitr main on` archives every WAL segment (at most about a
  minute behind) and takes nightly base backups into a volume of its own that also rides the nightly host backup.
  `pctl service pitr main restore --to 2026-12-11T20:15:00Z` rebuilds the service as it was at that second in a
  throw-away engine with no network, proves it, and only when asked copies one database back, beside the live one
  or in its place with the current one kept. Bridge shows the window. (docs/pitr.md)
* **Clone an environment.** `pctl env clone shop production staging [--data] [--secrets copy]`, or Settings > Clone
  environment in Bridge: a new environment with the same settings, private by default under its own host name, its own
  databases and roles. Secrets only when asked (the same ciphertext, nothing decrypted). With `--data` its databases
  and volumes start as copies of the source's, once, when its first release creates them; a seed never writes into
  existing data and switches the copy's database schedules off. A signed commit on a standalone server, otherwise the
  files and diff to commit. (docs/environments.md)
* **Bring an app over from Fly.io, Render, Heroku, Dokku, Kamal, Railway or Netlify.** Launch reads the deploy file
  the repository already has (fly.toml, render.yaml, app.json + Procfile, config/deploy.yml, railway.json/toml,
  netlify.toml) and carries over the port, health check, start, build and release commands, workers, cron jobs,
  instance counts, memory, volumes, domains, plain variables, secret names and databases (as bound services). It
  shows what carries over, what changes and what is left out before anything is written. `pctl convert PATH`.
  (docs/migrate.md)
* **Replicas.** `replicas = 3` in an environment runs three copies of the routed service behind the edge (least
  connections, a copy that refuses connections is skipped for 10 s, requests retried on another copy). Deploys,
  canaries, capacity admission, the watchdog and Doctor count every copy; the live route files keep switches and
  re-addressing reload-free. (docs/replicas.md)
* **Release command.** `[release] command = ["npx", "prisma", "migrate", "deploy"]` runs once for every new release,
  on its own image with its secrets and limits, after the images are on the host and before anything starts or
  traffic moves. A failure starts nothing, keeps the previous release serving and marks the release failed, with the
  output in its history. (docs/jobs.md, "Release command")
* **Workers on the same image.** `[autodeploy] also = ["worker"]` puts each new image into the other services that run
  it (a Procfile's worker, a queue consumer), in the same signed state commit and in previews.
* **Per-app access.** An account can be limited to some apps, each with its own role (`pctl users apps
  kim@example.com shop=deploy blog=read`, or Access > People > Limit to some apps). A limited account sees its apps
  and nothing else of the server; the broker checks the limit on every request and refuses anything not on a short
  list of app pages and actions. (docs/team.md)
* **Prometheus / OpenMetrics export.** A snapshot every minute: host, every live release and container, the edge's
  golden signals per release, deploys, jobs, canaries, the Docker guard, backups and Doctor. It is served on
  127.0.0.1:9464 by an unprivileged socket-activated server (opt-in), copied to node_exporter's textfile directory
  if asked, or printed by `pctl metrics export`. Starter alert rules in docs/metrics-export.md.
* **Canary releases judged on evidence.** `strategy = "canary"` sends a sticky share of real traffic to a new
  release (`canary_steps = [10, 50]`), compares it every 30 seconds with the release it would replace (5xx rate and
  p95 from the edge's own access log) and steps up, promotes, or retreats on its own. A regression or unhealthy
  containers retreat at once; thin evidence is marked as such; every step's evidence stays in the history.
  `pctl canary status|promote|abort`, a canary card in Bridge, `paas_canary=always` to opt in. (docs/canary.md)
* **Docker guard.** Every Docker request of the platform now passes a policy proxy with a fixed floor that no
  configuration, signed state or Bridge action can lower: no privileged containers, host namespaces, devices,
  unconfined security profiles, host paths outside the directories the platform renders or platform.toml grants,
  bind-backed volumes, ports published beyond loopback, swarm, plugins or BuildKit sessions. Refusals answer 403
  with the reason and Doctor reports them as high. `pctl docker-guard status`. (docs/docker-guard.md)
* **The Bridge broker can no longer reach host root.** Its unit mounts the guard over `/run/docker.sock`, hides
  containerd and systemd's bus, and runs with `ProtectSystem=strict`; its systemctl and systemd-run calls go
  through `paas-hostctl`, which runs only a short list (threat model R4-1).
* **Scheduled jobs.** `[jobs.NAME]` in an app's `paas.toml` runs a command on a cron schedule (five fields or
  `@daily` and friends, any IANA time zone), in the environments it names, never in previews. Jobs are part of the
  release: signed and reviewed with it, run on the live release's image digest with its secrets, network and limits,
  and brought back by a rollback. The command is a list of arguments and no shell interprets it. A run that is
  still going is never started twice (`skipped`), a run past its `timeout` is stopped, and every slot is recorded:
  ok, failed, timeout, skipped, or missed while the server was down (`catch_up = true` runs the newest missed slot
  once). `job.failed` and `job.missed` reach notifications. `pctl jobs list|history|run`, Bridge > an environment >
  Jobs (with Run now for deploy sessions, the job's name typed), `GET /api/jobs`, `POST /api/jobs/run`.
  `paas-jobs.timer` ticks every minute and starts each run as its own systemd unit. docs/jobs.md.
* A job's container carries its release's labels but is not one of its services: health, container counts,
  revival and drift ignore it (`containers(..., jobs=False)`); tearing a release down stops its jobs.
* Single sign-on: `--allow-unverified-email` now only lets an address open the invitation sent to it. Linking an
  existing account or joining by domain needs the provider's own `email_verified` (or Entra's `xms_edov`), so a
  self-service directory cannot take over the owner's account by registering its address.
* Rollbacks: a migration ledger with the same number of entries but different contents is reported as "rewritten",
  no longer as "applied since: 0", and a ledger table that disappeared is reported as a change.
* The README and docs/product.md quote the measured memory (267 MB with the Docker engine, 115 MB without, Ubuntu
  24.04, one app, release evidence 0.17.0) instead of an estimate.
* Timer memory: each platform timer records the memory peak of its own run from its cgroup before systemd drops
  the unit's accounting, so `tools/bench/footprint.py` and the release evidence report them (they were empty in
  0.17.0). docs/footprint.md.
* Fixed: `tools/release/attest.py` on Windows computed another tree digest for an exported tree (paths with
  `\`), so it refused the release evidence; paths are now always written with "/".

## 0.17.0 (2026-12-11)
* **Builds without a Dockerfile.** A server build of a commit with no Dockerfile is built from a recipe: Next.js,
  Nuxt, SvelteKit, Astro, React Router and Remix, NestJS, Angular, Vite and other Node.js apps (npm, pnpm, Yarn,
  Bun), Django, FastAPI, Flask and other Python apps (uv, Poetry, pip), Go, Rust and static sites. The recipe reads
  files and never runs them, and writes an ordinary Dockerfile: every base image pinned by digest, dependencies
  installed from the lockfile in frozen mode, development dependencies left behind, the app run as uid 10001 with
  a health probe that works in its image. The Dockerfile is in the build log, in Bridge > Launch and in
  `pctl build recipe APP`; `--eject DIR` writes it for the repository to take over. `builder = "auto"` (the
  default) keeps building a repository's own Dockerfile; `[autodeploy.recipe]` sets the start or build command.
  docs/recipes.md.
* Bridge > Launch proposes a build on this server for a public repository without a Dockerfile, and shows the
  recipe, its evidence and the Dockerfile it writes. `pctl init` writes that Dockerfile into the repository
  instead of the old, unpinned templates, which are gone.
* `tools/recipes/pins.py` shows which pinned base images and tools are behind (`--write` updates them).
* **Repositories on any Git host.** `[autodeploy] repo` takes a repository on GitLab, Gitea, Forgejo, Codeberg,
  Bitbucket or any Git server: public over https, private over SSH with a read-only ed25519 deploy key that belongs
  to that one app. `pctl repo connect APP URL` (and Bridge > Launch) makes the key, says where to add it on that
  host, and pins the host's SSH key in a list of its own: the published keys of GitHub, GitLab and Bitbucket ship
  with Patuvra, Codeberg's are checked against its published fingerprints, and any other host is trusted only
  after an admin compares its fingerprint. Every fetch uses only that key and those host keys, without an agent or
  user SSH config. `pctl repo key|check|trust|forget-key` manage them. Links in Bridge go to the right host.
  docs/repositories.md.
* Bridge > Launch reads public repositories from any host (still only public addresses, now also without
  following redirects) and private ones over SSH, and builds them on this server.

* **Team accounts.** Bridge has accounts with their own role (read, deploy, admin), invitations by link, and three
  ways to sign in: passkeys (WebAuthn, phishing-resistant, up to 10 per person), single sign-on with any OpenID
  Connect provider (Google Workspace, Microsoft Entra ID, Okta, Keycloak, Authentik, Zitadel and others), and a
  password with a one-time code. Access > People invites, changes roles, resets a lost sign-in, turns accounts
  off and removes them; Access > Your account adds passkeys and changes the password; sessions show who holds them
  and every change is an event. `pctl users` does the same on the server. docs/team.md.
* Single sign-on uses the authorization code flow with PKCE, a nonce and state bound to one sign-in, and ID tokens
  checked against the provider's keys (RS256, ES256, EdDSA). An identity opens an account only when it is already
  linked, follows an invitation, or has a verified address at one of the organisation's domains (for Google, a
  Workspace account of that domain); `--join-role` lets the organisation's people join without an invitation. An
  address alone never takes over an account that signs in another way.
* Passkeys, signatures, CBOR and the QR code for authenticator apps are implemented with the Python standard library
  and checked against OpenSSL and a software authenticator in the tests. Every kind of sign-in shares the existing
  limits per address and overall.
* The owner's password and code from earlier versions keep working: that sign-in becomes the account `owner`, with
  the email address set by `pctl users set owner --email ...`.
* Bitbucket's SSH host moved to `ssh.bitbucket.org` on 2026-12-10 (same host keys); `git@bitbucket.org:` addresses
  are rewritten to it.

* **Rollbacks know your database.** Each deploy records the schema of every PostgreSQL database it is bound to and
  the migration ledgers it finds (Prisma, Django, Alembic, Rails, golang-migrate, Knex, Drizzle, Flyway, Sequelize,
  TypeORM, `pctl service migrate`). A rollback to a release that ran on another schema names what changed and
  waits for a person (`--schema-changed-ok`, or the box in Bridge); the watchdog holds instead of rolling back on
  its own and alerts (`rollback.held`). A release that fails after migrating is reported (`deploy.schema_changed`).
  docs/rollback.md.
* **Security: the console's broker no longer takes the front's word for where a request came from.** The
  unprivileged front passes the visitor's connection itself; the broker reads the listener and the WireGuard peer
  address from the kernel. Before, a front that had been taken over could have claimed an admin device's address.
  docs/threat-model.md, review #3.
* Who may run which `pctl` command, action and flag is decided in one table before anything runs; anything not
  listed needs admin (`pctl mcp` treated unknown subcommands as read).
* Fixed: an upgrade that failed and went back left `/etc/paas` as the newer version had changed it. Going back now
  restores it exactly as it was before the upgrade; what the failed version left is kept beside the copy.
* **A release gate on real machines.** `poc/release-gate.sh` runs, on fresh VMs against one exact tree: the
  installation on Ubuntu 24.04 and Debian 12, the acceptance suite (now T01-T38), the fault matrix judged against
  what each failure is promised, a reboot, and an upgrade from the previous release of a server in use, under load,
  including a failed upgrade that has to go back. The outcome is `release/evidence/<version>.json`, bound to the tree
  by a digest; the publication check refuses a release without it. docs/release-gate.md.
* `tools/bench/footprint.py` measures the platform's own memory (PSS per component: Docker, the proxy, the
  platform's services; apps reported apart), the same way every time; the release gate records it on a fresh
  install. docs/footprint.md.
* `pctl report` prints what a bug or beta report needs to know about a server (system, kernel, virtualisation,
  memory, Docker, build and edge setup, counts of apps, services and findings) and nothing that identifies it.
  The beta programme and its "Beta report" issue form: docs/beta.md.
* The command line moved from pctl.py into cli.py and the table of who may run what into roles.py; every name
  stays available from pctl.py and the commands, options and help texts are unchanged.
* **Signed, reproducible release files.** `tools/release/attest.py` makes, from a signed tag and without the network,
  the source archive, a CycloneDX SBOM of everything an installation runs or fetches (each pinned image with its
  digest, restic and age with their SHA-256, the unpinned system packages marked as such), the release gate's
  evidence and an in-toto/SLSA provenance statement, byte for byte the same on any machine; the maintainer signs
  their checksums with the release key and `tools/release/verify.sh` checks them. Release keys may carry
  `valid-after`/`valid-before`; the rotation policy, a standby key and the steps after a compromise are in
  docs/release-keys.md.
* The documentation was checked against the code: docs/architecture.md describes the platform as it is now, and a
  test keeps every link working and every `pctl` command a page names real.
* **What 1.0 will promise.** docs/interfaces.md now says what "stable", "additive", "experimental" and "internal"
  each guarantee, which upgrade paths are tested, that everything Patuvra writes stays readable across 1.x, and what
  is not covered. The 0.17 interfaces are listed, and a test keeps every row's stability one the promise defines.
* Fixed (found by the release gate): stopping Docker also stopped `paas-routes`, and starting Docker did not bring
  it back, so a container that restarted on a new address kept a stale route until the next watchdog pass. The
  watcher now stays up and reconnects to Docker by itself.
* Fixed: `tools/release/attest.py` needed Python 3.11.4 or later; it now unpacks with the same refusals on Debian 12's
  Python 3.11.2 (found by the release gate).
* Fixed: when no terminal reads stderr (scripts, CI, agents), a refused command's JSON error line now carries its
  hint, such as `--schema-changed-ok` for a held rollback.
* Fixed (found by the release gate): a restic process that died while holding a lock blocked every later backup,
  restore and drill until someone ran `restic unlock` by hand. The nightly backup now clears such stale locks first
  (never a live one), and every restic command Patuvra runs waits up to 5 minutes for another one's lock instead of
  failing at once.
* While Docker is stopped (not restarted), an app that writes to stdout pauses once its 64 KB log pipe is full and
  resumes when Docker is back, a documented limit of Docker's live-restore. The fault matrix now promises exactly
  that for a stopped daemon (the proxy loses nothing), and docs/architecture.md says so.
* `pctl guide` and the installer's last message give the exact command that switches automation on, with the
  directory the server was installed from; `install.sh --finish` says which command fixes what it refuses.

## 0.16.5 (2026-12-11)
* Fixed: after a reboot, an app whose `/` answers with a 4xx status through the front door (a media server, an
  API) was reported as "not serving" in the boot story, although it was up. The check read the release header
  from successful answers only; it now reads it from every answer the app itself gives.

## 0.16.4 (2026-12-11)
* Fixed: `pctl plan` listed an environment switched off in Git (`enabled = false`) as a deploy, although reconcile
  skips it. It now shows `none` with `skipped: switched off`.
* The unit tests pass without root again, as the README says (11 failed as an ordinary user): a parser sandbox
  outside `/run` for non-root callers, the signing-key scan looks blind only when it would search `/root`, and the
  two tests that need root to mean anything skip without it.

## 0.16.3 (2026-12-11)
* **`pctl setup --move-signer`.** A server that signs its desired state with another key on the host (a test key,
  an earlier setup) moves to the standalone key `/etc/paas/keys/state-signing` (`platform-host`): one commit signed
  by the new key records the change, then the old key leaves `allowed_signers` (the previous file is kept as
  `allowed_signers.before-move`). Nothing else in the setup runs.
* Doctor: the standalone setup's own key is no longer a medium finding. When the repository and its key are this
  server's by choice, Doctor says so once, as information, with the trade-off; any other key on the host stays a
  medium finding and now names the command that fixes it. Readiness still lists signing off the host as missing.

## 0.16.2 (2026-12-11)
* **Turn remote MCP on and off from Bridge.** Access > AI clients has **Turn on** (host name, at most read or
  read and propose) and **Turn off** for admins, doing what `pctl mcp remote on/off` does, including the tunnel
  route when Cloudflare is connected. The sign-in address is the Bridge address you use, and must be one this
  console answers on. The console picks up the new host at once, without a restart.
* Fixed: the connection key form's fields were unstyled.

## 0.16.1 (2026-12-10), the first public release
* **`pctl mcp remote on` routes the MCP host itself** when the Cloudflare integration is connected and the
  tunnel runs from its token: the name goes into the tunnel just before the rule that would otherwise answer for
  it, every other rule and setting is kept, and a proxied DNS record is created only when neither a record nor a
  wildcard already points at the tunnel. Everything is checked before the first write; a name routed elsewhere
  is refused. `remote off` removes the route; `--no-route` leaves it to you.
* **One-command install:** `curl -fsSL https://psychevus.com/patuvra/get.sh | sudo bash -s -- --domain example.com`.
  `get.sh` clones the repository, picks the newest release, verifies its signature against the release keys it
  carries and runs `install.sh` from that tag; an unverified release is refused. docs/install.md.
* README with screenshots of Bridge, rendered from demo fixtures (`tests/browser/fixtures/demo`, apps shop, status
  and blog on example.com; `tests/browser/demo_fixtures.py` fills in live traffic, resource history and the clock).
  `mock_console.js --now` fixes the page's clock.
* Repository checks for the public repository: unit tests, hygiene, shell scripts and every Bridge page
  (`.github/workflows/tests.yml`), CodeQL, issue forms, CODEOWNERS, SUPPORT.md, Dependabot for the actions.
  Social preview and a dark-background mark in `docs/brand/`.
* **New identity: the deployable p.** A bold p with a diagonal seam and a live lime module replaces the keystone
  arch: mark, lockups, app icon and favicon in `docs/brand/assets/`, the brand guide in docs/brand/patuvra.md.
  Bridge follows it: night and off-white with live lime for what is live, primary or selected (dark olive in the
  light theme), Inter as `bridge-sans.woff2` in place of Geist, the new mark in the rail and on the sign-in
  screen. README screenshots and the social preview re-rendered.

## 0.16.0 (2026-12-10)
* **Remote MCP, with sign-in through Bridge.** AI clients on any machine (claude.ai, Claude Code, ChatGPT, Cursor,
  VS Code) connect to `https://<mcp-name>/mcp` and get the same tools as `pctl mcp`. The client opens Bridge, a person
  approves it with **Read only** or **Read and propose**, and it appears under Access > AI clients, where it can be
  disconnected at once. OAuth 2.1 as the MCP authorization specification (2026-07-28) asks: protected resource and
  authorization server metadata, client ID metadata documents and dynamic registration, PKCE S256, resource
  indicators, `iss` in the response; tokens are stored hashed, refresh tokens rotate and reuse ends the grant. Both
  the current protocol and the `initialize` handshake are served; checked with the official MCP Python SDK
  (`tests/interop/mcp_sdk.py`). Off until `sudo pctl mcp remote on --host ... --bridge ...`; connection keys for
  header-only clients (`pctl mcp key`). docs/mcp.md.
* **Waiting for you.** A rollback that an AI client or Ask Bridge prepared now shows on every Bridge page until a
  person rolls back or dismisses it.
* **Bridge pages in the new design.** Applications shows each environment's requests over the last 30 minutes
  (sparkline, rate, server errors). An app's overview opens on a 30-minute request chart with requests now, server
  errors, the slowest 5% and memory against its limit. Activity opens on a 24-hour strip of what happened per hour.
  Doctor opens on one sentence, every finding as a mark on a tape (click one to open it) and the first step of the
  most pressing finding. Platform, Situation and Recovery keep a row of their sections under the top bar that marks
  the section being read. Fixed: the requests column showed "null" next to an environment without errors.

## 0.15.0 (2026-12-10)
* **Ask Bridge answers with the provider you connect; the model on the server is gone.** Integrations > Assistant
  offers Claude, Gemini and ChatGPT as presets (fixed endpoint, so a key only goes to its provider) plus Other for any
  OpenAI-compatible endpoint, a model server you run included. The model is picked from the provider's own list when
  none is named. Connecting a provider switches Ask on; without one the Ask panel shows how to connect it. The
  on-server engine of 0.14.0 (llama.cpp with Gemma 4 E4B, `pctl ask setup`/`remove`, `paas-ask.service`) is removed:
  it was slow on a CPU and needed about 5 GB of disk and 3 to 4 GB of memory. Upgrading stops it and deletes its
  units, `/var/lib/paas-ask` and `/etc/paas/ask.key`; an engine setting of `local` reads as off until a provider is
  connected. OpenAI gets `max_completion_tokens` and its default temperature.

## 0.14.0 (2026-12-10)
* **Ask Bridge.** Ask about your server in Bridge (press `a`) or with `pctl ask`, in English or Persian. Answers
  come from a model on your own server by default (Gemma 4 E4B in llama.cpp, CPU only, set up with
  `sudo pctl ask setup`, pinned by SHA-256), started on the first question and stopped when idle or when a build
  needs the memory. A cloud model (Gemini or any OpenAI-compatible endpoint) is an opt-in integration with a
  privacy note, and falls back to the local one. It reads only, marks every tool result as untrusted, and can at
  most prepare a rollback that a person confirms in Bridge or with `sudo pctl confirm`. Questions are not logged
  (docs/ask-bridge.md). From the first live install: setup leaves the runtime readable by the service's own user
  and installs libgomp1 when it is missing, and the doctor's memory-budget check does not count the model as a
  workload outside the platform.
* **Bridge, redesigned.** A quiet dark panel by default (light on request): one face, Geist, subset to 16 KB as
  `bridge-sans.woff2` (replaces Bridge Display); hairline edges; colour kept for state. A slim rail with every page
  in reach, and pages that use the whole width. The Overview leads with **live traffic**: requests flow from
  visitors through the tunnel, the front door and the proxy into one stream per app environment, each as wide as
  its last minute of traffic, with errors and p95; then the server in one strip, a card per app with its requests
  over the last 30 minutes, and a right column for what needs a look and what just happened. The request-path
  explainer moved to Platform. Overview transfer: about 101 KB of the 120 KB budget.
* **`GET /api/traffic`.** Requests and 5xx errors per minute for every routed app environment, read from the
  proxy's own access log through the same per-minute store as release signals (`intel.traffic`).
* **A paused autodeploy stays paused.** An upgrade's bootstrap enabled `paas-autodeploy.timer` and `.path` again
  although the owner had paused autodeploy (found in the first live upgrade to 0.13.0; doctor reported it as high).
  Bootstrap now reads the pauses before it enables them, and `pctl automation pause autodeploy` also holds the
  upload trigger (`paas-autodeploy.path`), not only the timer.

## 0.13.0 (2026-12-10)
* **Moving an existing installation onto this repository.** `host/migrate-id.sh OLD [--apply] [--back]` renames
  what carries the install-path identifier (control-plane folders and links, unit paths, the AI operations account
  with its home, keys and SSH limits, the key-only login drop-in, the sudoers rule, the audit watches). It shows the
  changes first, keeps a copy of every file it touches, checks sudo and sshd before they are used and puts the SSH
  files back when sshd refuses them. `install.sh --upgrade --from COMMIT` names the commit an installation from
  another tree runs, so a failed upgrade goes back to it. `poc/migrate-rehearsal.sh` rehearses the whole move in
  the install-test VM: old code installed as on the live server, three apps, the move, the upgrade, a deploy, and
  the way back (docs/upgrade.md).
* **Bridge and the stories say who and what in words.** Event titles, release details and the server's stories no
  longer show raw ids: "mcp:admin" is "admin over MCP", a console session is "a Bridge session", "rollback:manual"
  is "from the command line", a failed stage is "the health check", "128m" is "128 MB", seconds are rounded, "->"
  is "→" and repeats are "×3". The same tables live in `pctl/words.py` and `console/app.js`. Dates in titles and
  release details are 24-hour; the releases timeline names who did something once; image digests show as
  name@digest without the registry path and no longer break inside the digest; the session clock sits on its own
  line in the sidebar; the disk chart is called "Disk used"; findings about the server itself no longer repeat
  "this server" on the Overview.
* **Publishing from a fresh history** (docs/publishing.md): `tools/publish/fresh-history.sh` builds the public
  repository as one commit of a reviewed ref and checks it (hygiene scan, release gate, unit tests) without pushing.
  `tools/publish/hygiene.py` finds key material, tokens, public addresses, personal e-mail addresses and home
  folders, plus the words of a deny file kept outside the repository; a unit test keeps the working tree clean.
* **Debian 12 is supported** next to Ubuntu 24.04 (x86_64). The installer, bootstrap and preflight share one list of
  supported systems (`host/os.sh`); Docker comes from Docker's Debian repository (same pinned key). On Debian the
  installer also turns on daily security updates and reads SSH failures for fail2ban from the journal. Container
  builds run unconfined there instead of with the Ubuntu AppArmor profile (Debian 12 does not restrict user
  namespaces). The OS-updates dependency follows the system (deb.debian.org). Python 3.11 is the floor now, checked
  by a unit test. `PAAS_POC_OS=debian12 poc/install-test.sh` runs the whole install test on Debian 12.
* **Build VM on a fresh Ubuntu:** the build VM could not resolve names when the host's `/etc/resolv.conf` points at
  systemd-resolved's stub (127.0.0.53, the Ubuntu 24.04 default), so its base was never prepared. QEMU forwards the
  guest's lookups to exactly those servers; the build VM's firewall now lets port 53 through to them, and to nothing
  else on the host or private ranges. IPv6 site-local (fec0::/10) is dropped too. Found by the install test on a
  fresh VM; servers whose resolv.conf names public resolvers were not affected.
* Bridge: opening Launch again after a finished launch starts a new one instead of showing the old result.
* **Automatic deploys and reconcile no longer collide** on the local state repository: autodeploy now syncs it under
  pctl's own lock. Both run every minute; when they met, git's index.lock failed the reconcile run and the hourly
  audit reported a "Background job 'reconcile' failed" finding that was not real (install test round 13).
* Bridge on a fresh server: charts with a single reading say when it was taken instead of drawing a dot in a corner;
  the status band says the line starts with the second reading; the axis label sits at the top again; Needs
  attention takes the full width when no repository is connected (Delivery then lives only on Deployments); the
  traffic map keeps the page's type size; server settings show their values in units (1.5 GB, 30 min) with bold for
  what platform.toml sets; Recovery says "this server only" instead of "covered" while an off-server copy is
  missing; the app tabs share the width on phones; no internal approval codes in readiness or Doctor texts.
* Bridge loads `machine.js` (Platform's machine and network, Data's proof levels) on first use instead of with every
  page: the Overview transfers about 112 KB instead of 119 KB.
* Bridge, Applications: one card per app with a status edge, and its environments in rows that line up across apps:
  release (and a waiting one), how long it has been live, containers up and restarts, memory, address. On phones each
  environment folds into two short lines. Doctor groups its findings by what they are about (this server first,
  then each app environment, worst first) and drops the repeated "app/env:" prefix from titles.
* **Build VM on its own network:** QEMU's user network now gives the build VM 192.0.2.0/24 (a documentation range)
  instead of its default 10.0.2.0/24. On a host that is itself a QEMU guest (a cloud VM, the install test) the
  default made the build VM's own address equal to the host's, so a build that tried the host's address reached
  itself and the firewall check could not tell. Now that address leaves the VM and is dropped like every other
  address of the host (install test round 14, step 37).
* `host/uninstall.sh` stops and disables the timers by name before removing their units (`systemctl disable` takes no
  pattern, so before every timer outlived its service file and systemd logged "Unit to trigger vanished").
* Debian: the installer writes fail2ban's journal setting before installing the package, so its first start no
  longer fails once.
* Bridge copy: sizes as people write them (384 MB, 1.5 GB; also in server texts, no more "MiB" or "384m"), seconds
  with one decimal under ten and a space before the unit, numbers that never wrap away from their unit, counted
  nouns without "(s)" in server texts too, deploy stages in words ("failed at the health check"), rollbacks
  "from Bridge" or "confirmed by admin over MCP" instead of `rollback:console` ids, no words in capitals for
  failures, network errors in words instead of the browser's "Failed to fetch", the palette key of this machine
  (⌘ or Ctrl). Activity titles open their environment (no separate "Environment" link). Situation on a server
  without apps says it is ready for a first app instead of "serving normally".
* Bridge layout: resource history with fewer than two readings shows the readings and when the lines start instead of
  empty frames; the request path opens one step at a time with its reasons in a band under the row; release notches
  spread along the rail; ready-made app cards keep the name on one line with the version under it; selects and
  checkboxes in the app's style; the palette's selected row stands out from its key hints; signal deltas carry
  their unit and no colour of their own; the launch page no longer covers its buttons with a "live" toast.
* Bridge loads the pages most visits never open (Integrations, Launch, Situation, Recovery, Data: `pages.js`) on
  first use, like `machine.js`: the Overview transfers about 90 KB instead of 116 KB, room for the redesign.
* The install test now also builds in the build VM itself (nested KVM): setup from the verified Ubuntu base, a push
  built in the VM and deployed, and the same reachability probe as the container builds.
* **Bridge has a new look.** A night-ink navigation rail and status band, chart-paper pages, one signal yellow for
  "act here" and "you are here", and a condensed display face for headings and readings (Instrument Sans, OFL,
  served from the server itself, 10 KB). The Overview opens with the state of the server in one line, the last
  hour of CPU, memory, app memory budget, disk and load, then the apps, what needs attention and what happened.
  Getting started folds into one line once most steps are done. Labels are in sentence case.
* The sign-in screens say which server you are connecting to and what each session role may do, with a copy button
  per command; the page title and screen carry the product name before any API call.
* Phones and narrow windows: the navigation slides in below 960 px; tables with a few columns become one card per
  row; findings put their severity under the title; app tabs fit; long commands wrap instead of being cut off.
  Text no longer overlaps or overflows at any of 1440, 1280, 1100, 900, 768 and 390 px (checked on every page).
* The app page puts its tabs right under the name: the environment switch, what is live and the address sit in
  one line above them. Overview shows what is live with the way back, resources and containers; the release rail,
  release details, comparisons and every deploy and rollback (by day, with who and how) move to a Releases tab,
  which `[`, `]` and `c` open. Charts with no readings in the range say so instead of drawing an empty grid.
* Platform > The machine draws its storage latency ruler in HTML, so its labels keep their size at any width
  (they shrank to about 8 px before); CPU issues the kernel reports fold into one line you can open. The network
  posture follows the real setup (direct HTTPS or the tunnel), and "open to the internet" is judged by the audit's
  allowed ports instead of "only port 22", so SSH on another port no longer shows red.
* Situation and Recovery read as sentences: commands in "What to do" show as commands, counts are proper plurals
  everywhere ("1 change", not "1 change(s)"), a pending reboot lists each package once, and internal codes are gone.
* Error texts in Bridge, deploy records and alerts keep their end (where the cause is) and are cut at a word, so
  they never start in the middle of an address. Activity has plain titles for every event the platform records
  (ready-made apps, Compose imports, previews, notifications, settings changes, audit findings and more).
* Integrations lists each feature as a ledger line, ready ones first; a missing permission is a link that jumps to
  the provider that grants it. Deployments without a connected repository say what connecting one does and offer
  "Launch from a repository". "Reboot pending" says since when instead of "for 0 days".
* **Import an app from a Docker Compose file** (Bridge > Launch > Docker Compose file, `pctl import compose`). Paste or
  upload a `compose.yaml`: it is read in the sandbox, never run, and the review shows every service, the user each one
  will run as, what changes to fit the platform (renamed services, host folders that become volumes, settings the
  platform handles itself) and what cannot run here (the Docker socket, `privileged`, host networking, file mounts),
  with the reason. Variables become settings to fill in; passwords and tokens become secrets, generated when left
  empty. Importing copies every image into this server's registry with each layer checked against its digest,
  pins it, picks a non-root user from the image itself, seals the secrets for the state repository, commits the app
  signed and deploys it, private until you publish it. Images without a shell get a health check that runs with
  their own curl or wget, or a clear request to add one. Bridge shows each image's copy and then the deploy, step by
  step. Without this server's own signer, `--out DIR` writes the files to commit. Guide: `docs/compose-import.md`.
* `paas.toml` **`secrets_env`**: deliver chosen secrets as environment variables (for images that read nothing else),
  only to the `secrets_for` services, through a root-only file on tmpfs; never in Git or the rendered override.
* Fixed: the validator refused any `$$` in `compose.yaml` (Compose's own escape for a literal `$`).
* Bridge > Launch starts with a choice of what to launch: a Git repository, a Docker Compose file or a ready-made app.
* **Resource history in Bridge**: the Overview shows the server's CPU, memory, disk and load over the last hour,
  6 hours, day, week or month, and each app page shows the environment's CPU and memory against its limits. One
  chart per measure, a shared crosshair with the exact values, arrow keys to step through them, and the same numbers
  as a table. Gaps where nothing was recorded stay gaps. The samples were already taken every minute; host CPU time
  and app CPU time are now recorded too, so CPU is shown as a share of the server and as cores used by an app.
  API: `GET /api/metrics?scope=host|APP/ENV&range=1h|6h|24h|7d|30d`.
* **Server settings from Bridge** (Platform > Server settings, `pctl config`): the memory budget, the largest app,
  CPUs per app, releases kept, the automatic rollback window, the risk gate, where builds run and the build limits,
  the server's name. Each value is typed and bounded, the review shows old and new values and when each takes
  effect, and only those lines of `platform.toml` change (comments stay). Trust settings (signed commits, signers,
  domain, public ports, certificates) are not reachable from a web page. The console cannot write `/etc`: it runs
  `pctl config set` as its own unit, which checks everything again. Switching where builds run prepares the new
  mode in the background.
* **Change an app's settings from Bridge** (app page > Settings > Edit settings): memory, CPUs, host names, private
  and plain variables of one environment. Bridge shows the new `paas.toml` as a diff with the validator's findings,
  the risks (a host name that stops working, an app that becomes public) and the memory it needs, and changes
  nothing until it is applied. On a standalone server it is a signed commit to the state repository and reconcile
  deploys it (blue-green); elsewhere Bridge hands over the file to commit and sign. API: `GET /api/app/settings`,
  `POST /api/app/settings/propose`, `POST /api/app/settings/apply` (admin).
* Bridge UI work without a server: `tests/browser/capture_api.py` records the API of a test VM,
  `tests/browser/mock_console.js` replays it, screenshots every page and reports overflowing or overlapping text.
* Container builds (round 9 of the VM test, on Ubuntu 24.04): a build from a Docker Hub image failed at once,
  because BuildKit's client needs a writable Docker config folder for its registry token and the container's root is
  read-only. It now has one on BuildKit's own tmpfs. BuildKit also gets about a minute to start instead of about two
  seconds, which a busy host can exceed. `sudo pctl build setup` now runs a small test build (pull a pinned busybox,
  run one step) and is only done when that works; before, it only started BuildKit, so it reported ready on a server
  where every build would fail.
* Bridge > Launch > Ready-made apps: after Fetch, the card no longer falls back to "not fetched" while the copy runs.
  Bridge looked before the background unit had saved its first record; the record is now saved before the unit starts,
  and a unit that cannot start shows as failed with its reason.
* Ready-made apps on an installed server: the catalog is read from `/usr/local/share/<id>/templates` there (it was
  looked for next to the modules, which only exists in a checkout; round 8 of the VM test). Bridge answers a catalog
  that cannot be read with its reason instead of a bare 500.
* VM test harness: a step now fails at its first failing command (bash ignored `set -e` inside the `if` that ran
  it, so only the last command counted), and `tee` into a step's log appends instead of truncating it.
* **Builds on servers without KVM** (opt-in, docs/autodeploy.md): `build_isolation = "container"` in platform.toml,
  then `sudo pctl build setup`. Each build then runs in a throwaway container instead of the build VM. It uses rootless
  BuildKit, pinned by digest, inside Docker's remapped user namespace: read-only, no capability but SETUID and
  SETGID, a memory, CPU and process ceiling, and the source in and the image out as streams. Its own network sits
  behind the `paas_buildnet` firewall table: no connection to the host or private ranges, DNS only to the configured
  resolvers. On Ubuntu 24.04 the `paas-build` AppArmor profile gives back the user namespaces that rootless BuildKit
  needs, and it is installed only while the setting is on. The VM stays the default. The docs list exactly what is
  weaker (shared kernel, more kernel surface). Bridge > Launch offers builds on this server when the setting is on,
  and otherwise names it as the way forward on a host without KVM.
* The hourly audit now also flags `systempaths=unconfined`. It accepts the build container's settings only while the
  container is exactly what Patuvra starts.
* **Bridge API reference** (docs/api.md): every route with its role, query or body keys and what it does; a test
  fails when a route is added without it.
* **Launch your own repository, built on this server**: Bridge > Launch proposes, for a public GitHub repository with
  a Dockerfile, `[autodeploy] build = "server"` with `repo = "https://github.com/Owner/app.git"` (public
  repositories need no deploy key now). The first image is built by the next autodeploy run in the throwaway build
  VM and every later push deploys by itself; no CI, no keys. The launch screen shows the build as its own stage
  and a failed build with its log command. When the host cannot run the build VM (no KVM, too little memory) the
  wizard says why and keeps the GitHub Actions path.
* Reconcile waits for an app whose image digest is still the "not built yet" placeholder (64 zeros) instead of
  failing a deploy every few minutes, and drift does not report it.
* **Ready-made apps** (`pctl catalog`, Bridge > Launch > Ready-made apps, docs/catalog.md): Uptime Kuma and Gitea,
  pinned by the digest of their linux/amd64 image. Fetch copies exactly those bytes into this server's registry
  (manifest, config and every layer checked against their digest and size; the registry token is never passed to
  the storage host), and the app runs from there as user 1000 with a read-only root filesystem, named volumes,
  `strategy = "recreate"` and `private = true` until its admin account is claimed. Launching goes through the
  wizard and the same policy as any app.
* Launch: the live probe of a private app carries its pass (it waited for an answer the edge never gives
  without one); a recreate app is sized as one copy, not old + new.
* `pctl gitops` no longer fails for a user that may not look into `/root`.
* **Private environments** (`private = true` in `[env.<env>]` of paas.toml): served only to browsers opened from
  Bridge ("Open private app", a pass cookie for that host), like previews; a 401 page for everyone else, and no
  outside-watch alerts for them.
* **Notifications from Bridge**: Integrations > Notifications takes the address (ntfy, Slack, Mattermost, Discord
  or JSON), sends a test before saving, stores it encrypted and unlocks the "Alerts when something needs you"
  feature. `pctl notify --set` still takes precedence; `pctl notify` shows the source.
* **SSH on any port**: the installer, bootstrap, preflight and net-safe-apply read the ports SSH really uses
  (`ssh.socket`, else `sshd -T`; host/ssh-ports.sh), allow exactly those in ufw and write them to
  `allowed_public_ports`, so the audit does not report them. An `OpenSSH` ufw rule counts for port 22.
* **CI delivery over direct HTTPS** (`pctl ingress --apply --intake --intake-host NAME`): GitHub Actions can
  hand images to a server that has no Cloudflare Tunnel. Only `/_paas/` of that one name reaches the intake (its
  certificate is ordered at start), Bridge stays private, `--no-intake` removes it. Tested against the real proxy.
* **Alerts for serious problems**: the hourly audit now sends every critical or high `pctl doctor` finding to the
  notification address (`doctor.finding`, once a day while it lasts, at once when it turns critical) and says when
  it is gone (`doctor.resolved`). New absolute checks: "Disk is almost full" (under 8 % or 3 GiB free, critical
  under 3 % or 1 GiB) and "Host memory is nearly exhausted" (under 5 %, told only when two runs in a row see it,
  so a build does not page anyone). State in `<state_dir>/alerts.json`.
* **Notifications** (`pctl notify`, pctl/notify.py, docs/notifications.md): `--set URL` points failures, crash
  loops, failed backups, releases waiting for approval and failed upgrades at an address the owner reads; ntfy,
  Slack/Mattermost and Discord get a readable message with title and priority (the format follows the address),
  anything else the event as JSON as before. `--test` sends one and reports what the address answered. The
  address is never printed whole. Getting started lists it as an optional step.
* Bridge names the automatic-deploy job on the Platform page (it showed its raw id). Browser journeys that had
  fallen behind the console (error banner, request-path lanes, integration features, background jobs) are current.
* **Upgrades** (`install.sh --upgrade`, host/upgrade.sh, docs/upgrade.md): to the newest release tag, verified
  against the release keys the server trusted at install (`release-signers` -> `/etc/paas/release_signers`), never
  against keys a release brings itself. Apps keep running; a copy of `/etc/paas` is kept; when the front door or
  an app that served before does not serve again within two minutes it goes back to the previous commit by
  itself. `pctl version` says which release and checkout an installation came from. The preflight lets an
  existing installation through with little free memory or disk (a warning there, not a refusal).
* **Getting started in Bridge**: the overview shows the same steps as `pctl guide` until a new installation has what
  it needs. Only the next step is open; it offers the page that does it (Launch, Access, Recovery, the Cloudflare
  Tunnel as the alternative to direct HTTPS) or the root command to copy. Read role, `GET /api/guide`.
* The firewall facts of `pctl ingress` are never guessed: where `ufw status` cannot be read (the sandboxed console
  broker) the facts a root run recorded in the last two hours stand in (the hourly audit refreshes them), otherwise
  the step says unknown.
* **First run on a clean machine** (`poc/install-test.sh`: the installer, setup, a first app, direct HTTPS and
  removal in a throwaway VM). What it found is fixed: `install.sh --check` passes on a fresh server and lists what
  the installer sets up itself as "todo"; the preflight waits for a just-booted clock; a second run of the
  installer recognises its own front door and container networks; `memory_budget` is sized from the machine's
  memory instead of a fixed 7g; `.gitattributes` keeps scripts on LF when the tree is checked out on Windows.
* **Getting started** (`pctl guide`, pctl/guide.py): what is set up on this server and the one next step, in the
  order a new installation needs (state repository, how visitors arrive, automation, a first app, browser sign-in,
  backups). It changes nothing and reads the same facts the individual commands use.
* Removed `host/offsite-telegram/`: an add-on of one installation that needs a private relay service. The
  platform still honours any add-on's status file (`platform.offsite_status`), which may now name its destination.
* **Direct HTTPS without Cloudflare** (`pctl ingress [--apply | --off | --check]`, pctl/ingress.py, docs/network.md):
  `paas-ingress.service` runs the pinned proxy binary as a host service on ports 80 and 443, in front of the same
  front door the tunnel uses, so routing and release switches are unchanged and both paths can run side by side.
  Certificates are ordered on demand and only for exactly routed names; headers a visitor could forge are removed
  and the visitor's address comes from the connection. `pctl audit` and Readiness know the two ports are open on
  purpose. `--apply --console` also publishes Bridge at the web sign-in host (password and one-time code), through
  the console's own internet-facing listener. Image delivery from CI and wildcard routes are not served this way.
  Tested against the real proxy (visitor, ingress, front door, app, console socket) with its internal CA; not yet
  run on a server with a public certificate authority.
* **Licence** (owner decision 2026-12-09, docs/licensing.md): the Community edition is AGPL-3.0-only with a
  commercial licence available; `templates/` and `examples/` are Apache-2.0. Added LICENSE, NOTICE, CONTRIBUTING.md,
  CLA.md (draft, needs legal review), CODE_OF_CONDUCT.md, issue and pull-request templates and a reporting process
  in SECURITY.md. Bridge shows the licence and, once a public repository is set, a link to the source.
  `tests/unit/test_publication.py` lists what is still open before publication; with `PAAS_RELEASE=1` it fails
  until every item is closed.
* **One-command install** (`install.sh`, docs/install.md): checks the host, offers to enable ufw (SSH allowed first)
  and fail2ban when they are missing, writes `platform.toml` from the production template with the domain and the
  instance name, installs with the console on and the timers off; `--finish` switches automation on, `--check`
  changes nothing. Not yet run on a clean VM.
* **Standalone setup** (`pctl setup [--apply]`, pctl/standalone.py): a state repository, its signing key and a
  loopback registry on the server itself, so a single server works with no other account. Plan first, idempotent,
  refused when the host follows a remote repository; the trust trade-off is printed with the plan.
* The unit tests pass on the exported tree and in a plain container (tools that are missing skip their tests;
  signature checks no longer depend on the developer's git configuration).

## 0.12.0 - 2026-12-03 (post-quantum recovery, honest crypto posture)
* **Post-quantum vault recipients** (docs/vault.md, docs/crypto.md):
  - native age `age1pq1` keys (ML-KEM-768 + X25519 hybrid, age 1.3.0+) beside classical `age1` keys;
    mixing the two is refused, as age itself refuses it;
  - keys are validated, not pattern-matched: bech32 checksum, exact payload size, the FIPS 203 modulus
    check on every ML-KEM coefficient, no all-zero X25519 part; stored exactly as given; private keys and
    plugin recipients refused; a 1959-character key is passed as a file or on stdin;
  - every file is checked for exactly the configured age stanzas before it leaves the server;
  - age 1.3.2 is pinned by SHA-256 and verified against its Sigsum transparency-log proof
    (`tools/age/verify-release.sh`); bootstrap test-decrypts every existing secret with the new binary
    before switching; interoperability with age 1.4.0 is tested on every run.
* **Least-privilege Telegram bot:** only "Post messages". The bot edits its own index message, which the
  owner pins once; several candidate channels need explicit confirmation (`--chat`); unneeded rights are
  named. **Nothing is deleted automatically:** older generations and manifests stay as recovery points
  until the owner deletes them (`pctl vault cleanup --delete gN`); a growth forecast shows what the channel
  holds.
* **Consistency gate:** `restic check` must pass before anything is listed, packaged or uploaded.
* **Key check** (`pctl vault challenge`): an encrypted file with a random code that proves, on the owner's
  computer, that the private key opens this vault, without the key or any backup leaving it.
* **Offline recovery package** (`pctl vault package`): the repository freshly encrypted to the owner's keys,
  the signed manifest, the restore tool, `Restore-Vault.ps1` for Windows PowerShell 5.1 and 7, a README and
  SHA256SUMS; the zip's SHA-256 is shown for checking after download. It needs no Telegram, bot or server.
* **`pctl crypto`** (agent tool `crypto_posture`): every channel classified from measurements on the host
  (post-quantum hybrid, symmetric, classical key exchange, classical signature, key beside the data), with
  the verdict that the host is not quantum-resistant as a whole while any channel relies on classical key
  exchange.
* **WireGuard:** optional per-device preshared key (`pctl access psk DEVICE`), delivered through a root-only
  file read over SSH; the device template no longer repeats `[Interface]`; an MTU hint for nested VPNs;
  enrollment and VPN-coexistence guidance checked against primary sources (docs/access.md).
* **Explainable failures:** a desired state that cannot be parsed is now an event (once per commit), a
  story and a precise doctor finding, instead of a silent timer failure.
* **Portability analysis** finds direct HTTP use of Supabase Auth and the Data API (`/auth/v1/`,
  `/rest/v1/`) and database-side schedulers (`pg_cron`), not only client-library calls.
* Third-party notices for the RFC 8032 Ed25519 and BIP-173 bech32 code adapted in `vault_restore.py`.

## 0.11.0 - 2026-12-03 (independent access, an owner-held vault)
* **Private access over WireGuard** (`pctl access`, docs/access.md) replaces the mandatory Cloudflare
  Zero Trust plan, whose onboarding asks for payment details:
  - one key per device, ideally generated on the device;
  - a split tunnel that routes only the host's /32;
  - no forwarding (nftables, ahead of Docker);
  - Bridge on a listener bound to the interface, with a Let's Encrypt certificate through DNS-01
    (the challenge is written through a token limited to one zone);
  - the device is the login: a session is bound to the device, its role is capped live, and removal
    revokes at once;
  - SSH forwarding stays as the independent emergency path; Cloudflare Access remains an optional
    provider.

  Tests: unit tests, and a VM end-to-end run with simulated devices in network namespaces (9/9).
* **Vault** (`pctl vault`, docs/vault.md, experimental): an encrypted, secondary off-site copy of the
  backups in the owner's private Telegram channel.
  - It reuses the restic repository: no second backup engine.
  - Volumes of at most 16 MiB are age-encrypted to the owner's public keys. The private keys never
    reach the server.
  - The manifest is signed (`ssh-keygen -Y sign`, Ed25519, verified in pure Python by the restore
    tool) and pinned.
  - Pushes are incremental and resumable, follow 429 `retry_after`, and read back after upload.
  - Generations keep retention bounded and respect the 48-hour delete limit.
  - Recovery proofs: an HMAC under a key only the decrypted manifest reveals.
  - A standalone restore tool works from Telegram, from a Telegram Desktop export or from a local
    mirror; with `--rebind`, a replacement bot can restore too.
  - Bridge shows its freshness, read-back, proof and cleanup on the Recovery page.

  Tests: 17 unit tests against a fake Bot API with fault injection; 9 VM scenarios, including a restore
  in a clean container and a secret scan of disk, logs and journal; browser suite 66/66.
* The recovery kit is built by `kit_bytes()`, shared by `pctl recovery-kit` and the vault.
* Fixed: since private access was enabled, `paas-audit` failed hourly and doctor raised two high
  findings for the WireGuard port. The endpoint is platform-managed. It is exempt only while access
  is enabled, and only for UDP on that port.
* `tools/export/push.sh` can push to a branch other than `main`.


## 0.10.0 - 2026-12-02 (from evidence to understanding)
* **Situation** (`pctl situation`, MCP `situation`, `GET /api/situation`, Bridge > Situation, `g w`;
  docs/situation.md) answers six questions from facts the platform already records, with no language
  model and no external call:
  - *what changed*: a ledger of the platform's own events and package upgrades (folded per apt run,
    mapped to the component they touch), with repeated changes folded;
  - *why*: suspects upstream of a failure in a dependency graph whose edges say *when* they matter
    (serving, next restart, next deploy, a restore), graded high/medium/low, and the unrelated changes
    counted as cleared so nobody re-checks them;
  - *what is affected*: blast radius through the graph, with alternatives (IPv4 or IPv6) lost only
    when all are lost; watched sites hosted elsewhere appear separately and are never blamed on
    local changes;
  - *what could fail next*: tripwires, each naming its trigger (the next reboot, a restore, loss of
    the server, time) and how to disarm it;
  - *what to do*: the actions, the owner's first;
  - *can I recover*: proof debt, the last proof of a reboot, a restore and a rebuild drawn as a line
    with one tick per change since;
  - plus what-if scenarios (IPv4, IPv6, Cloudflare, GitHub, container engine, disk full).
  Collected only by privileged runs (metrics timer every 5 minutes, or the CLI); the broker reads the
  cache, as in 0.9.1. An adversarial review before release found 13 defects, all fixed with a
  regression test each. Among them: failures did not combine (IPv4 and IPv6 both down); a degraded disk
  was reported as taking services down; a down app could be left out of the headline; folded deploys
  hid proof debt; a recovery-only dependency could be named as the cause of an outage; unreadable facts
  were guessed; the tunnel unit was looked up under the wrong name; and a paused reconciliation was
  shown as running.
* Situation page, after a review of production screenshots: a temporary service (a benchmark or a
  test) created and deleted within six hours is one ledger line, "temporary service X (lived 7 min)",
  in the display only; down sites hosted elsewhere get one action per kind of problem ("restore X and Y
  where they are hosted", "give Z a DNS record") with the reason shown once, instead of only the first site; a known, harmless boot-path fact is a tripwire but not a to-do; trigger
  labels no longer wrap into tall pills; on a phone the what-if table becomes labelled cards and
  affected items wrap instead of being cut off. A watched site can carry the owner's plan
  (`[platform.watch_plans]` in platform.toml); a down site with a plan gets that plan as its action, in
  Situation and in doctor, instead of generic advice the owner has decided against.
* **Fixed: Bridge's launch wizard could not check a proposal since 0.9.1.** The hardened broker (root
  without CAP_SETUID) correctly refused to render compose itself, so the policy check failed and nothing
  could be launched from Bridge. The 0.9.1 regression ran the browser suite without an image, so it
  skipped the launch journey; 0.10.0's regression runs it through the realistic suite. Now, a process
  that cannot switch users hands the render to PID 1: a transient unit runs it as `nobody`, without
  network or new privileges, under the same memory, task and CPU caps. It is still never rendered as
  root. On this host, under the broker's own restrictions, a normal compose file renders and one that
  reads `/etc/shadow` is refused.
* **Boot path facts** (pctl/bootpath.py, `state/boot.json`, written by the host watch): where GRUB's
  core image lives, whether package updates reinstall it, and whether partitioning tools would call
  that space free. Findings feed doctor and the situation's tripwires.
* **host/grub-refresh.sh**: `check`, `backup`, `apply` (approval-gated, booted system only) and
  `rollback` (also from a rescue system, `GRUB_TARGET_ROOT`). Backups are bound to the disk's GPT id,
  so a rollback refuses a backup taken from another disk. Rehearsed on a byte-level replica of the
  boot disk: 23/23 checks (tests/vm/grub-rehearsal.sh; docs/runbooks/grub-boot.md).
* **Key-only SSH waits for password clients**: `host/ssh-access.sh password-clients` lists who logged
  in with a password recently; `disable-passwords` refuses while that list is not empty, unless
  `--despite-password-clients`. Rehearsed 54/54 (docs/runbooks/ssh-access.md).
* **Power-loss durability test** (tests/vm/crash-durability.sh): commits through a platform
  PostgreSQL service, kills the VM's QEMU process mid-stream, boots, and compares every acknowledged
  commit with what was recovered; a control round with `synchronous_commit=off` proves the test can
  see loss.
* **Storage measurements**: host/flush-series.py (flush latency over time with disk, iowait and steal
  per sample) and host/bench-mixed.py (fixed-rate app, database and backup load together, using a
  temporary service that is purged afterwards).
* **CPU throttling is reported** (measured, not assumed): a container that uses its CPU quota stalls
  every request until the next 100 ms period. On production, 6–9 % throttled time moved an app's p99
  from 2.5 ms to 57–66 ms on a 95 % idle host. Each minute's metrics now keep the cgroup counters, and
  doctor reports an app stalled at least 5 % (low) or 10 % (medium) of the last hour. A healthcheck
  alone costs 1.5 % at 0.5 CPU but 4.7 % at 0.25 CPU (each run starts an interpreter inside the app's
  quota), so `pctl status` shows what each healthcheck starts, and the finding names that cause first.
* **Storage findings** (measured with the tools above on a production host): 0 of 25,239 acknowledged commits lost
  across 4 power cuts; flush p50 1.45 ms, steady across 45 minutes, with a provider-side tail (p99.9
  about 5 ms, rare flushes up to 18 ms); a first write into fresh or preallocated blocks costs 2–6
  times more on ext4, which PostgreSQL's defaults avoid (kept); a database and an app do not slow each
  other here; a backup dump saturates the database's own CPU quota (about 1.5 s per night at today's
  size; the backup format was kept after measuring that compression is not the cost).
* **Off-server backups with bounded locks**: `RESTIC_EPOCH=monthly` keeps one repository per month,
  and `pctl backup lock-rules` prints age-based R2 lock rules plus a lifecycle expiry, so deletion
  protection never becomes unbounded storage.
* Readiness and integration texts describe time-limited locks, not permanent immutability.


## 0.9.1 - 2026-12-02 (no false drift or firewall alarms from the Bridge)
* **Drift is computed only where compose can be rendered as 'nobody'.** The hardened Bridge broker is
  root without CAP_SETUID/CAP_SETGID, so its renders failed; its warm-up loop cached that failure every
  two minutes and every view (CLI doctor included) reported "Drift between Git and running state" for all
  environments while a Bridge session was open. Now:
  - `can_drop_privileges()` reads the effective capabilities; a process without them never renders and
    never falls back to root (the render raises instead);
  - `drift_cached()` lets such a process read only the last privileged result, and never cache its own;
  - the metrics timer (privileged, minutely) refreshes drift every 5 minutes, so the Bridge stays current
    without a CLI run.
* **The security audit is computed only where the firewall can be read.** Without CAP_NET_ADMIN
  `ufw status` prints nothing; the broker read that as "firewall inactive" (high) and every bound socket
  as reachable, and cached it for a minute. `can_read_firewall()` gates it: the Bridge reads the last
  privileged result (metrics timer every 10 minutes, hourly `pctl audit`, CLI); a direct audit without
  access reports `firewall_unreadable` instead of guessing.
* **A gateway is reported unreachable only after it fails a re-check.** The network snapshot read the
  kernel's cached neighbour state; one leftover FAILED entry raised "IPv6 gateway does not answer
  neighbour discovery" (high) while IPv6 worked (gateway ping 0.8 ms, HTTPS 200). A FAILED or
  INCOMPLETE entry now triggers one ping and a second read; the snapshot keeps `cached_state`.
* Export hygiene allows deprecated site-local IPv6 (fec0::/10); the address-scope test uses a neutral
  public address.
* The local image registry logs at info level (was debug: about 1.5 MB of journal per hour).


## 0.9.0 - 2026-12-02 (the platform knows its machine; recovery proven by content)
* **Recovery proofs beyond row counts** (docs/services.md):
  - backups record, inside the dump's own snapshot, a content fingerprint of every table, every
    sequence, the schema in 12 sections and the cluster's roles;
  - drills prove eight levels: restored, bytes, roles, content, schema, sequences (never behind their
    data), the app's own login over SCRAM with read access to every granted table, and the app's
    declared restore `checks` (new binding key), run as the app, read-only;
  - a credential rotated after the backup is re-applied and the login proven again, and the result
    says so; roles are proven before that step can influence them;
  - a failed drill exits 3 and names the table, schema section, role, sequence or check;
  - measured on production under 1,298 write TPS: all levels proven in 4.1 s; a tampered fingerprint
    with an unchanged row count was caught and named.
* **Host profile** (`pctl host`, pctl/hostprofile.py): measures the machine after every boot
  (flush latency, queued and serial random reads with O_DIRECT, CPU throughput and scaling, steal)
  and explains it. Uses: planner hints for new PostgreSQL services (planner only, never durability), a
  safe memory budget doctor checks admission against, and drift detection (a 4-second sample every
  6 h, alarm after two slow samples in a row). Events `host.profiled`, `host.changed`, `host.degraded`.
* **Network intelligence** (`pctl net`, pctl/netintel.py; docs/network.md): per-family addresses,
  gateways and host routes, firewall parity, exposure (listeners x global addresses x firewall),
  Docker IPv6, DNS per resolver, outbound HTTPS, full-size packets, and which external dependencies
  have IPv6 at all. Snapshot every 10 minutes, probes hourly or at once when addressing changes.
  `pctl watch` checks dual-stack names over each family.
* **Bridge > Platform**: "The machine" (latency ruler with p50/p99 and drift samples, memory
  allocation against the safe budget, what the platform does with the profile, guest-reported CPU
  vulnerabilities) and "Network" (one lane per address family, dependency table, what the platform
  noticed). **Bridge > Data** shows the proof levels and names a failed drill's cause.
* **Doctor**: memory budget above the measured safe budget (high); host drift; network findings;
  sealed credentials left behind by deleted services.
* **host/net-safe-apply.sh**: network changes with validation in a scratch root, a checkpoint, an
  independent PID-1-owned rollback timer and 11 checks across both families.
* **host/bench-extended.py**: bounded disk (queue-depth scaling, latency percentiles, fsync and
  fdatasync), CPU, network, Docker and PostgreSQL benchmarks; results in docs/baseline.md.
* **Security**: database and cache secrets no longer appear on `docker exec` command lines
  (inherited from the environment instead); `service delete --purge` removes the sealed credentials.

## 0.8.0 - first import
Initial import of the private source snapshot. Earlier development history is kept separately.
Highlights of this snapshot:
* outside-in watch of public hostnames (DNS, HTTPS, certificates, provider failure signatures);
* deterministic stories: what happened, told from events with their evidence; boot contract measured
  after every host start;
* console request-path lens: every hop, why it survives Docker restarts, the address each route dials;
* console tunnel-only listener (Access always required) and a capability-limited root broker with
  typed request bodies;
* stateful services: PostgreSQL and Valkey as first-class infrastructure (own lifecycle, private networks,
  least-privilege bindings, consistent backups, isolated restore drills, explained health and index advice);
* request path independent of the Docker daemon: systemd-held front door, address-based upstreams kept
  current from Docker events, proxy access log written directly, native tunnel connector;
* Bridge console split into an unprivileged HTTP front and a root broker on a peer-checked socket;
* signed GitOps desired state, verified merges, blue/green releases, auto-rollback, watchdog;
* encrypted backups (restic + age), restore tests, recovery kit, rolling object-lock epochs;
* integrations (GitHub, GHCR, Cloudflare, R2, Neon, Supabase) tested against local mocks;
* fault-injection suite (tests/reliability/faults.py) and 35 acceptance tests.
