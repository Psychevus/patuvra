# Threat model and security boundaries

Scope: one Ubuntu 24.04 or Debian 12 host running the platform, its desired-state repo, CI, registry,
Cloudflare edge, backups, and the humans/AI agents operating it.

## Assets
| Asset | Why it matters |
|---|---|
| Host root | controls everything (Docker daemon and pctl run as root) |
| App secrets (`*.env.age` plaintext) | database/API credentials of every app |
| Host age identity `/etc/paas/keys/host.agekey` | decrypts all app secrets |
| State repo integrity | whatever is merged is deployed |
| App data volumes, backups | user data |
| Cloudflare / GitHub / R2 credentials | takeover of traffic, code, backups |
| Availability | 10-15 production apps share one host |

## Trust boundaries and controls
```
Internet | Cloudflare edge | tunnel | Caddy | app network | container | kernel/host
   CI    |  GHCR           | host pull (digest, allowed registry)
   devs/AI | GitHub PR -> signed merge | pctl reconcile (signature + policy + risk)
   operator/AI | SSH | sudo/pctl | MCP (stdio, mutations gated)
   host | restic (encrypted) | R2 (bucket lock, scoped token)
```

| # | Threat | Control (enforced by) | Verified |
|---|---|---|---|
| 1 | Direct attack on origin services | no inbound web ports (tunnel); ufw allows 22 only; Docker default bind 127.0.0.1; `pctl audit` | T14 |
| 2 | App container escapes to host | userns-remap (root -> uid 100000+), cap_drop ALL, no-new-privileges, seccomp/AppArmor defaults, read-only rootfs, policy forbids privileged/host ns/devices/caps/binds/docker.sock | T08, T10, config |
| 3 | App A attacks app B | per app/env bridge networks (Docker isolation); only Caddy joins all; policy forbids external/named networks and volumes | T09 |
| 4 | Container attacks host services (sshd) | ufw `deny from 172.30.0.0/16` | T09 |
| 5 | App bypasses Cloudflare Access to reach ops UI via shared Caddy | `ops.*` route restricted to edge-network source IPs; 403 otherwise | T09, T21 |
| 6 | Noisy neighbour / DoS | memory = swap limit, CPU quota, pids limit per container; memory admission control; OOM contained | T10 |
| 7 | Malicious commit via stolen CI token | signed-commit verification (allowed_signers); policy gate; risk gate for hostnames/resources/secrets | T07, T08 |
| 8 | Malicious/vulnerable image | digest pinning, registry allow-list, CI scanning (roadmap: signature verification) | partial |
| 9 | Secret leakage via env/inspect/logs/Git/AI output | files on tmpfs only, 0400, mapped uid; never env; redaction in pctl/MCP output | T03, T15, T20 |
| 10 | Secrets lost on reboot -> outage | `ExecStartPre=pctl secrets-restore` before dockerd | reboot test |
| 11 | Bad release takes site down | health gate + proxy verification + no retry of failed releases + auto-rollback on crash loop | T04-T06, T13 |
| 12 | AI agent performs destructive action | agents run as their own account with the read role (sudo rule for `pctl` only); MCP mutations only create a request a person confirms; one role table decides before anything runs (roles.py) | T26, T32, test_roles |
| 13 | Backup theft | restic encryption; host keys excluded; offline recovery identity | T16 |
| 14 | Ransomware deletes backups | append-only server (PoC) / R2 bucket lock + token without config rights (prod) | T16 |
| 15 | Supply chain of the platform itself | releases are signed tags checked against keys the server already trusts; every image pinned by digest, restic and age by SHA-256, Docker's repository key by fingerprint; the SBOM lists every pin (a test fails on a pin it does not know); release files are reproducible from the tag and signed (docs/release-keys.md); key rotation through two releases, a standby key for compromise | test_release_signing, test_upgrade, release gate |
| 16 | Drift / manual tampering | reconcile converges; `pctl drift` + `pctl audit` (unmanaged containers, public ports) | T18 |

## Remote MCP (0.16)
- **Boundary:** off by default. When on, one host name answers the MCP endpoint and its OAuth endpoints over the
  tunnel-only listener, with no Cloudflare Access in front (AI clients cannot pass it). Nothing else answers on that
  name; Bridge's names never answer MCP.
- **Authorization:** OAuth 2.1 with PKCE S256, exact redirect checks, single-use 60 s codes, resource-bound tokens.
  Approval happens in Bridge with a deploy or admin session and never exceeds it; admin is never granted.
- **Token theft:** tokens are stored as SHA-256 hashes; access tokens live one hour; refresh tokens rotate and a
  reused one ends the grant; a reused code ends what it produced. Disconnecting in Bridge takes effect at the next call.
- **Client metadata fetch (SSRF):** https only, public addresses only, connected to the checked address, no redirects,
  8 KB cap, 4 s timeout.
- **Prompt injection:** every tool result is redacted and logs are marked untrusted; the only mutation is a rollback
  proposal that a person confirms. Residual: an agent can read everything a read session can read.

## Residual risks (accepted or open)
1. **Root on the host is total.** pctl and dockerd run as root; anyone with root (including an
   AI agent running as root, as today) can read every secret. Mitigation implemented: `patuvra-agent`
   read role + sudo-scoped pctl + human-confirmed actions (docs/operating-model.md); switching the agent
   Code to that account needs the owner's SSH key.
2. **Shared router.** Caddy is attached to every app network; a Caddy RCE would reach all apps.
   It runs as container uid 10100 (host uid 110100, reserved: apps may not use it), read-only, no caps, patched >= 2.11.9, and is not reachable from
   the internet except through the tunnel.
   With direct HTTPS (`pctl ingress`, docs/network.md) the first proxy the internet reaches is a second copy of the
   same binary, running as a host service with no access to Docker, app networks or secrets; it can only speak to
   the front door (and, only while the owner publishes Bridge through it, to the console's internet-facing
   socket, where password and one-time code are still required). Its compromise exposes TLS keys and plaintext
   traffic, not the hosts' containers. The origin
   address is public in that mode and no third party filters floods: accepted by the owner when switching it on.
3. **Only the tip commit signature is verified.** An unsigned commit in the history becomes
   deployable if a trusted signer later signs a descendant. Acceptable because signers endorse
   the full tree they sign; enforce "require signed commits" in GitHub branch protection too.
4. **Unrestricted egress.** A compromised app can exfiltrate data to the internet (roadmap:
   per-app egress allow-list).
5. **Disk I/O not isolated.** cgroup io limits not set while on the emulated IDE disk.
6. **Docker daemon/containerd vulnerabilities.** Mitigated by upstream packages and
   unattended upgrades; live-restore keeps apps up during upgrades.
7. **Single node.** Host loss = outage until DR (target RTO 60 min).
8. **Cloudflare is a hard dependency** for DNS and ingress (documented break-glass direct mode).
9. **Provider has guest access.** qemu-guest-agent runs without RPC restrictions; the provider
   (and anyone who compromises the provider panel) can execute commands in the VM.

<a id="review-9"></a>

## Review #9 (2026-12-14, after 0.21.0): the image registry as other accounts see it, backup evidence the broker can write, GC, base backups under load

| ID | Severity | Finding | Status |
|---|---|---|---|
| R9-1 | medium | The local image registry (R3-3) answered every account on the host, not only "any local account" in the abstract: the read-only agent account (`<product>-agent`, a login shell for AI clients), the tunnel's cloudflared and the ingress proxy (both parse what the internet sends) could list every app's repositories, pull every image and start blob uploads, on 127.0.0.1:5000 and on the container's own address. Reproduced on 0.21.0 with real Docker: 3 of the 3 account checks open (`tests/realistic/registry_fence_e2e.py`, `release/evidence/review9/`); with Docker's defaults (no `"icc": false`) a container on the default bridge read it too. | Fixed: `pctl/regfence.py`, an nftables table loaded before Docker starts (`paas-registry-fence.service`) and again by boot and setup: new connections to port 5000 on loopback (matched on the connection's original destination, because Docker's DNAT rewrites it first) or into the default bridge are refused for every uid but root and the intake's; nothing is forwarded into the bridge on that port. `pctl registry-fence status`; `pctl audit` reports `registry_open` when the registry runs unfenced. 9 of 9 checks on real Docker, with this host's daemon settings and with Docker's defaults. |
| R9-2 | medium | `pctl backup restore-test` compared the restored files with the manifest in the live state tree, which the broker can write and which every backup replaces. Reproduced on 0.21.0 with the real restic (`tests/realistic/backup_manifest_e2e.py`): an emptied manifest made it report `ok` after checking 0 files; a manifest pointing at `/etc/hostname` through `..` made it read a file outside the restore and report `ok`; a volume file and a matching manifest swapped while the backup ran made the snapshot "proven". 1 of 5 cases held. | Fixed: `pctl backup run` tags each snapshot with the SHA-256 of the manifest root wrote (`manifest-sha256-…`); the restore test restores that exact snapshot, reads the manifest from it and uses it only when it matches the tag, and checks only entries inside the snapshot's volume paths. A snapshot without the tag is "not verified". 5 of 5. |
| R9-3 | low | A scheduled job still running when its release was retired (a deploy, teardown, GC) was stopped and recorded as `failed` (exit 137/143) with `job.failed`, blaming the job and mixing retirements into the failure counts; GC removed it without the release-command settling R8-4 gave teardown. Reproduced on 0.21.0 with real Docker (`tests/realistic/jobs_e2e.py`, case `retire`: 11 of 12). | Fixed: teardown and GC leave a note for a running job before stopping it, and the runner records a run stopped by a signal on a retired release (or with that note) as `interrupted` with `job.interrupted`, never re-run automatically; GC settles a release command's outcome before removing it, as teardown does. 12 of 12. |
| R9-4 | high | Root's shell scripts wrote into `/var/lib/paas`, which the console broker writes, by name. The upgrade kept its copies of `/etc/paas` there and, when the new version did not serve, extracted that copy over `/etc/paas`: a broker that replaced it (and stopped one app to fail the health wait) chose the trusted release keys, the Docker guard's roots and every secret root reads next. The pruning of old copies ran `ls \| xargs rm -f`, which splits names on spaces: a planted name with the words `-rf <dir>` deleted a directory, recursively, in the folder the upgrade was started from (`/root/.ssh` when started from `/root`). The upgrade and the installer wrote `install.json` through a planted link (any file overwritten); the weekly maintenance window wrote through `maintenance.json.tmp`, copied whatever `maintenance.json` linked to into a file anyone can read, and hung for ever on a FIFO there; bootstrap ran `chmod 0711` through a link at `caddy/`; `migrate-id.sh` kept its copy under a predictable name there; `net-safe-apply.sh` kept the old netplan file its rollback timer installs into `/etc/netplan` 300 s later in `/var/lib/paas/net-changes/` (a replaced copy chose the server's network, DNS included); and bootstrap (during every upgrade), the upgrade's plan and the maintenance window read `automation.json`, `install.json` and `routes.json` with `json.load(open(...))`, which waits for ever on a FIFO. Reproduced on 0.21.0: all 10 attack cases succeed (`tests/unit/test_upgrade.py`, `tests/unit/test_host_writes.py`, `release/evidence/review9/install_upgrade-0.21.0.txt`). | Fixed: the copies live in `/var/lib/paas-upgrades` (root's, mode 0700, outside the broker's `ReadWritePaths`; a link there is refused); going back extracts a copy only when its SHA-256 is the one taken when it was made; pruning passes names NUL-separated; every record is written to a fresh name and renamed over the old one, and the old maintenance record is read with `O_NOFOLLOW` and `O_NONBLOCK`, regular files under 1 MiB only; bootstrap removes a link in place of `caddy/` and sets modes on the directory opened with `O_NOFOLLOW`; net-safe-apply keeps its records in `/var/lib/paas-net-changes` (root's, a fresh directory per change); the scripts read state JSON with `O_NOFOLLOW` and `O_NONBLOCK`, regular files under 1 MiB only. 20 of 20 tests. |
| R9-5 | high | Opens of root's that R7-2 and R8-12 did not move to safefs, below the trees the broker writes. The minutely autodeploy opened its lock with `open(/run/paas/autodeploy.lock, "w")`: a link there made it truncate any file root may write under its `ProtectSystem=full` sandbox, Docker's volumes (database files) and root's git repositories included. The hourly audit's host self-test wrote 16 MiB, then 64 MiB, through `/var/lib/paas/.paas-flush-<pid>` and `.paas-read-<pid>` opened with `O_TRUNC`: links planted for the coming pids overwrote their targets. The job runner, the live-route switch, the MCP store and the signals cache opened their locks with `"a"` (a link made root create any file), autodeploy appended its history by name, and the catch-up baseline went through `<name>.tmp` with `O_TRUNC`. A FIFO where root appends events, takes a lock or reads a live-route, cache or history file made it wait for ever: the watchdog, reconcile, deploys and switches stop (oneshot units have no start time-out). Reproduced on 0.21.0: 8 of 8 attack tests succeed (`tests/unit/test_root_opens.py`, `release/evidence/review9/root_opens-0.21.0.txt`): the autodeploy lock emptied the target, the self-test filled it with 64 MiB. | Fixed: locks are opened by `pctl.open_lock` / `flocked` (safefs: no link at any step, regular file, one hard link); `safefs.open_file` opens below a tree with `O_NONBLOCK` and refuses a FIFO or a device before any read or write; autodeploy's history goes through `append_jsonl`, the baseline through `write_atomic`; the self-test makes its files with `mkstemp` and reads them back through `/proc/self/fd`; live-route, cache, history, offsite and release-override reads use the bounded readers. 9 of 9. |
| R9-6 | medium | Missing evidence read as "never ran". The release-command ledger (`release-steps.jsonl`, R7-5) was never cut and was read whole through the bounded reader, which answers `[]` for a file it refuses: a ledger past 64 MiB, a FIFO or a directory in its place read as empty, so a command that had finished for a release (a migration) was run again on that release's re-deploy or rollback; the release history, read to tell whether a release was active before, had the same gap, and a person's `release-step done` was answered "not recorded". `rotate_history` read the whole file by name and followed a link (root read a large file anywhere into memory and wrote its end over the link); the newest backup manifest and a job's history were read whole by name (a FIFO hung the reader, a torn last line stopped the restore drill); `backups.jsonl`, `drills.jsonl` and `imports.jsonl` grew for ever. A broker can delete the ledger outright (it is in its tree), so the attack adds nothing to a broker compromise; the gap is a fail-open on missing evidence, also reached by growth or a damaged file. Reproduced on 0.21.0: 11 of 12 tests fail (`tests/unit/test_record_growth.py`, `release/evidence/review9/record_growth-0.21.0.txt`; the twelfth checks that rotation keeps the newest lines). | Fixed: a ledger or history that is there but cannot be read holds the step (`jobs.LedgerUnreadable`), and a person's decision is refused with the reason; the ledger is compacted past 4 MiB to the newest entry of every release (the decisions read from it are unchanged, checked by the test) and never cut; rotation reads only the file's end through `safefs.read_tail` and leaves a link or a FIFO alone; the backup manifest and job histories are read the same way; the three service records are cut at 4 MiB. 12 of 12. |
| R9-7 | medium | Point-in-time recovery's base backups failed on a database that keeps writing. `pitr.base_backup` ran `pg_basebackup -X fetch`, which collects the WAL written during the backup at its end; the engine keeps none for it (no `wal_keep_size`, no slot), so a checkpoint during the backup could remove the first segment it needs, and the larger the database (the longer the backup), the surer that is. The backup then fails: no data is lost (the newest good base and the WAL after it stay), but the nightly base stops renewing, every restore replays more WAL, and PITR turned on for a busy database never gets its first base. Found by the restore benchmark at 1.3 GiB (`tools/bench/pitr_restore.py`), reproduced on 0.21.0 at 192 MiB with a writer that checkpoints every second: every check fails, in two runs (`tests/realistic/pitr_base_busy_e2e.py`, `release/evidence/review9/pitr_base_busy_e2e-0.21.0.jsonl`: "requested WAL segment … has already been removed"). | Fixed: `-X stream`, which streams the WAL alongside through a temporary replication slot that holds it; restore and the standby unpack the streamed WAL (`pg_wal.tar.gz`) into `pg_wal`, so a base is consistent without the archive, as before (`pitr.unpack_base_sh`). 3 of 3: the busy base finishes, a restore through it brings back exactly the committed rows, and the base alone, with an archive that returns nothing, opens with every row loaded before it; the control that skips the streamed WAL fails that check (`pitr_base_busy_e2e-control.jsonl`). The standby test, which builds its engine from a shipped base, is 9 of 9 (`standby_e2e-fixed.jsonl`). |
| R9-8 | high (availability; found by the release gate) | Bridge's front could not start on the 0.22.0 freeze, on every installation. `paas-console.service` runs `python3 -I /usr/local/sbin/paas-console-front`, a link to `console.py`; `-I` leaves the script's directory off `sys.path` (Python 3.11 and later), and the front is meant to import the standard library only. R9-5 put `import safefs` at the module's top for root's token locks, so every start ended in `ModuleNotFoundError` and Bridge stopped answering on 127.0.0.1:7070. No install or acceptance step asked the front anything, and the upgrade's health check looked only at the front door, so the upgrade called it a success; the release gate's upgrade test (round 1) was the first to ask. Reproduced from a link in an empty directory (`release/evidence/review9/entry_points-0.22.0.txt`, `gate-0.22.0-r1.txt`). | Fixed: `safefs` is imported inside the three token functions, which only root's side calls. `tests/unit/test_entry_points.py` runs every module bootstrap links into `/usr/local/sbin` the way its unit does (`python3 -I`, from a link) and fails on any import at their top that is not the standard library (fails on the freeze). The install test now asks Bridge for its page as `paas-console` after setup, the upgrade test prints what it answered, and an upgrade goes back when Bridge answered before and does not after (`tests/unit/test_upgrade.py`). |
| R9-9 | low | An upgrade replaced pctl's modules one file at a time, in name order, while the platform's timers kept firing: a run that started in between used half of one version and half of the other. In round 1 of the release gate the minutely `paas-jobs` run at 09:45:00 fell inside the upgrade and failed (`pctl jobs tick`: 0.22.0's `jobs.py` calls `pctl.flocked`, which 0.21.0's `pctl.py` does not have; the run's own error was not kept, so the cause is inferred from the code and the timing). Such a run fails rather than does harm in every case seen, but nothing guaranteed that. | Fixed: `host/upgrade.sh` holds the platform's active timers (stops them and waits up to two minutes for the runs they started) from before the installer steps until it ends, either way, then starts the same timers again; a scheduled job whose minute fell inside is recorded as missed (`tests/unit/test_upgrade.py`, 2 of the new tests fail on the freeze; `upgrade_hold-0.22.0.txt`). The upgrade test checks that the timers run again and that no platform unit failed during the upgrade, and keeps the platform's journal from the upgrade on (`journal-paas.txt` in its logs). |

What stays: the intake can still read and push every app's repositories (the registry has no per-repository
accounts; per-app credentials need a token server, a component this platform does not have yet). The unit's order
before docker.service is checked by a unit test, not yet on a real boot (the VM gate's reboot test runs it). R9-4 is
checked by unit tests that run the scripts' own code on scratch trees; the VM gate's upgrade suite runs the real
upgrade and its way back. The broker can still read the copies in `/var/lib/paas-upgrades` (it reads every file:
`CAP_DAC_READ_SEARCH`), as it can read `/etc/paas` itself; copies left in `/var/lib/paas/upgrades/` by 0.21.0 and
older stay readable and deletable by it until the operator removes them. For R9-5 the opens were found by a search
of the code, then `tests/unit/test_no_raw_opens.py` was added: it parses every module in `pctl/` and fails on any
open for writing (`open`, `Path.open`, `write_text`, `write_bytes`, `os.open` with create, truncate or write flags
but neither `O_EXCL` nor `O_NOFOLLOW`) that is not listed with a reason. It sees only those call forms, not opens
made through a name it cannot resolve, and the reasons in its list were judged by reading the code, not proven. R9-6 leaves the ledger in
the broker's tree: a broker can still delete it, and a deleted ledger with a deleted history reads as a first run
(moving the ledger out of its reach needs the deploy itself out of the broker, the architecture split).
R9-7's slot keeps the WAL of one backup only up to `max_slot_wal_keep_size` (1 GiB): a backup during which more is
written still fails, as loudly as before, and the WAL it holds needs room on the service's volume meanwhile.
R9-9 holds timers only: a `pctl` command a person starts during the seconds of an upgrade, a Bridge action, an
upload that starts autodeploy through its path unit, or a scheduled job's run that began before the upgrade can still
load modules of both versions; the modules are still replaced one by one, not as one set.

<a id="review-8"></a>

## Review #8 (2026-12-14, before 0.21.0): more paths from the broker to root closed; recovery that proves itself

Scope: the APEX brief's P0 sections (privilege boundary, release/recovery correctness, database integrity, standby
and fencing). The broker (root, sandboxed, Docker only through the guard) is assumed taken over; every place where
root reads, runs or writes something below a tree the broker may write (`/var/lib/paas`, `/run/paas`,
`/var/lib/paas-build`) was listed again, beyond Review #7's list, and each recovery path was asked whether it can
report success, or act, when its postconditions do not hold. Every "confirmed" row was reproduced on the 0.20.0
tree before the fix (real Docker 29.9.3, Compose 5.7.1, PostgreSQL 17, git 2.43, gpg 2.4, two Docker daemons and
SSH where named); every fix has a test that fails on 0.20.0. Evidence: `release/evidence/review8/` (JSON lines of
each harness, on 0.20.0 and on the fix).

| ID | Sev | Finding | Status |
|---|---|---|---|
| R8-1 | critical | Scheduled jobs and the release command wrote their per-run Compose override into `/run/paas/jobs` (broker-writable) and root's Compose read it back by name. A broker that swaps the file between write and read runs the job with any mount and entrypoint: a polling thread won 10 of 10 real races (`apex_boundary_e2e.py --race 10`); the host marker leaked in job-override and release-override. | **Fixed.** Overrides are rendered by root into the private staging folder of R7-1; `compose_cmd` run as root refuses any `-f` file whose folder is not a private (0700, own uid, no link) staging folder of root. (0/5 on 0.20 -> 5/5.) |
| R8-2 | high | Retiring a release ran `docker compose down` with `compose.json` from the release folder. Compose 5.7 runs `pre_stop` lifecycle hooks on `down`, and a hook may be `privileged: true`: root ran the broker's hook through the real socket (measured: 2 privileged execs, CapEff 000001fffeffffff, in a cap-drop-ALL non-root container). | **Fixed.** Teardown never runs Compose: containers are found by pctl's labels (app, env, release) and Compose's project label, stopped with the release's grace, removed, then the project's networks. (`teardown-hooks`: 0 execs.) |
| R8-3 | high | The Docker guard checked a container by name and forwarded the request by name: renaming a privileged container to the checked name in between made an exec land in it. A missing target was forwarded. | **Fixed.** The request is pinned to the inspected 64-hex id (path segment, or `container=` of commit); a missing container is refused with 404. (`guard-pin`.) |
| R8-4 | medium (data) | The release command's container was removed before its outcome reached the ledger, and a run killed by timeout, OOM, 137 or 143 was recorded as failed, which a redeploy runs again. | **Fixed.** The outcome (exit, oom, timed out) is written before removal; those cases are `interrupted` and hold; teardown settles a still-present container from its state first. |
| R8-5 | high (data) | DB-aware rollback: a binding the target release had, missing from today's measurement (service gone, not measurable), was classified "none" and an automatic rollback went ahead. | **Fixed.** Only "no binding then and now" is none; a missing or unmeasurable binding is unknown, which holds (watchdog) or needs confirmation (person). |
| R8-6 | high (data) | PITR: a restore with copy-back ran over a journal still pending or unsettled. On PostgreSQL 17 the second replace swapped the live database and the first journal was lost (FileNotFoundError on resume). | **Fixed.** Copy-back first settles; pending or unsettled stops it; journals are created with `O_EXCL`, fsynced with the folder. (`pitr_e2e.py` 11/11, check `unsettled-holds`.) |
| R8-7 | medium | Standby promote told the operator to run `warm` when a recovering engine had vanished; warm refuses once a promotion exists (R7-7), so the promotion could not finish. | **Fixed.** Promote restarts the recovering engine itself and waits for it to leave recovery; otherwise it stops with what to do. |
| R8-8 | medium | Promote reported "done" though `boot` had failed apps. | **Fixed.** Four readiness levels (data, infrastructure, applications, external = never verified, said so); "promoted" only when applications are ready, else "data promoted", and a rerun finishes it. |
| R8-9 | high (data) | Nothing stopped a standby engine from starting on a data volume another container already mounted (two postmasters on one PGDATA both accept writes, measured in Review #7). | **Fixed.** Before any standby engine starts, the volume's users are listed; any other container refuses. |
| R8-10 | high | The standby was a witness, not fencing (Review #7 residual). | **Partly fixed.** A STONITH fence command runs first in promote (failure stops it); a lease on the primary, on CLOCK_BOOTTIME and boot id, fences it when shipments stop (restart policies off, apps and stateful containers stopped; boot, watchdog and deploy refuse). Residual: a frozen primary that resumes, and Docker's own restart at daemon start, are not covered by the lease; only the fence command gives exclusive write authority. |
| R8-11 | critical | Root ran git in repositories the broker can write: reconcile in the desired-state checkout `/var/lib/paas/repo`, the build worker and autodeploy in the source caches `/var/lib/paas/autodeploy/src`, and commits in temporary clones under `/run/paas`. git runs programs a repository's config names (`core.fsmonitor`, `core.alternateRefsCommand`, `gpg.ssh.program`, `core.askPass`); no option switches repository config off. A broker that wrote one config line ran a program as uid 0 outside every sandbox (`git_trust_e2e.py`: 0/4 on 0.20). Review #6 had listed the checkout's `.git/config` as a residual; it was an escalation. | **Fixed.** Root's repositories live in `/var/lib/paas-git` (beside the state tree; the broker's `ProtectSystem=strict` makes it read-only there); a `repo_dir` below a broker tree is ignored (audit says so); root's git refuses any repository, clone target or local remote below a broker tree; temporary clones go to root's own `/tmp`; Bridge's recipe view keeps its own cache in its own tree. (4/4.) |
| R8-12 | high | The build tree `/var/lib/paas-build` is broker-writable and had no link check at all: the build worker (root) wrote records, queue files, known_hosts, logs, the source and image archives and its lock by name (measured: a record and the lock written through planted links). R7-2's check in the state and run trees checked, then opened by name (a race the broker wins). | **Fixed.** `safefs`: every directory below a tree is opened relative to the last with `O_NOFOLLOW`, files with `O_NOFOLLOW`, atomic replaces rename inside the opened directory. `write_atomic`, `append_jsonl` and every write of the build worker use it; `git archive` writes to a file root opened. |
| R8-13 | high | Signature check: the commit was considered SSH-signed when the text `-----BEGIN SSH SIGNATURE-----` appeared anywhere (the message included), git picked the verifier from the signature itself (gpg for a PGP signature), the "empty" keyring was `/run/paas/gnupg-empty` (broker-writable), and an exit code 0 without ssh-keygen's verdict returned "allowed signer". Measured: a commit signed by a fresh PGP key, with nobody in allowed_signers, was trusted once the broker put that key in the keyring. Needs push access to the state repository as well. | **Fixed.** Only the commit header's signature counts and it must be SSH; git may use only ssh-keygen (`gpg.program` and friends are `/bin/false`); only ssh-keygen's "Good signature for PRINCIPAL" counts; the keyring and HOME are root's own. (`signature` check.) |

| R8-14 | high | The commit root last applied (`last_commit`) was read from the state tree. A broker that wrote an unsigned head there made reconcile take it as "already applied" and skip the signature check, with `require_signed_commits = true` (measured: the unsigned head was applied); it could also lower the fast-forward floor. Needs push access to the state repository as well. | **Fixed.** Root's record lives below `git_home`; the state tree keeps a copy for readers. The first run after an upgrade adopts the old copy as a floor only, and checks the head's signature once. (`applied_floor_probe.py`.) |
| R8-15 | medium | Root's shared readers of state (`read_json`, `read_text`, release history, events, the release-command ledger) opened files by name and read to the end: a FIFO planted as `active.json` blocked the watchdog forever (measured: still blocked after 3 s, every run), a link to `/dev/zero` never ended, and JSON nested 200,000 deep raised RecursionError out of `read_json`. The watchdog and the fencing check are what recovery depends on. | **Fixed:** opened non-blocking, `fstat` must show a regular file of at most 64 MiB before a byte is read; too deep is unreadable, like a torn file. (`test_bounded_reads`, fails on 0.20.0.) Direct reads in other modules are not all converted (register B-EXHAUST). |

Environment (B-ENV), reviewed by reading: every Python entry point runs with `-I` (the root units set
`HOME=/var/lib/paas`, and without `-I` Python would load user site-packages from there), git ignores global and
system config, Docker's client reads `/etc/paas/docker` (`paas-vault.service` did not set it; now it does, and a test
checks every unit), restic's cache is content-addressed, ssh reads root's own home, not `$HOME`.

Also reviewed, no change needed: hostctl's settings keys are a closed list (serversettings FIELDS); release specs read
from the state tree are re-checked against current policy before root acts on them (R7-1); Supabase planes run
from checked service records (R7-3); the edge's Compose file lives in `/etc/paas`, which the broker cannot write.

Not reviewed in this round, and therefore open (see the engineering register): registry credential isolation
(R3-3, closed by R9-1 after 0.21.0), backup and GC paths with the broker assumed taken over, and the install and
upgrade scripts as an adversary sees them.

## Review #7 (2026-12-12, before 0.20.0): what root consumes from the broker, recovery postconditions

Scope: assume the Bridge broker (root, sandboxed, Docker only through the guard) is taken over, and list everything
root later reads from the trees the broker can write: release folders, service records, journals, ledgers, links.
Then every recovery path (point-in-time replace resume, release command, standby promote, environment clone) was
asked one question: can it report success when its postconditions do not hold? Every "confirmed" row was reproduced
on 0.19.0 code before the fix (real Docker 29.9.3, PostgreSQL 17, two Docker daemons and SSH where named); every
fix has a test that fails on 0.19.0.

| ID | Sev | Finding | Status |
|---|---|---|---|
| R7-1 | critical | Root's watchdog (revive), boot and the job runner ran `docker compose` with `compose.json` and `override.json` from the release folder under `/var/lib/paas`, which the broker can write, and trusted the stored `meta.host_dirs`. A taken-over broker rewrote them; the next watchdog run revived the app privileged, in the host PID namespace, with `/` mounted (reproduced: `tests/realistic/broker_tamper_e2e.py` 0/3 on 0.19.0). The guard never saw it: root talks to the real socket. | **Fixed.** Root renders both files from the checked spec, in memory, into a root-only folder (`/run/paas-exec/<project>`, `O_NOFOLLOW`), validates the Compose project name and re-derives host mounts from policy; a stored release that asks for more than policy grants is a violation and is not revived. (3/3 on 0.20; `test_review7.WhatRootRuns`.) |
| R7-2 | high | Root followed symbolic links planted in `/var/lib/paas` and `/run/paas`: a link `run/secrets -> /etc` made root write secret files into `/etc`. | **Fixed:** `write_atomic`, `append_jsonl` and `under()` refuse a link in any component below those trees (the broker itself, sandboxed, is exempt). (`test_review7.NoWritesThroughLinks`, e2e "link".) |
| R7-3 | high | Root trusted `services/<name>/service.json` (image, address, network, limits, components); the broker can write it. | **Fixed:** root re-derives every name pctl would have written and refuses a record that differs (image not the official repository pinned by digest, address outside its /24, limits out of range); `pctl service check` lists them, to run before upgrading. (`test_review7.ServiceRecords`.) |
| R7-4 | high (data) | Point-in-time replace resume: with neither the database nor the renamed old one present, resume reported "undone"; a forged journal naming another database made resume `DROP` it and rename the old copy in its place. | **Fixed:** a journal must name a database and role of that service and an old name pctl would have made; resume acts from what the catalog shows, then reads it back (exists, connections allowed, owner) and reports "unsettled" (journal kept, critical finding) when it does not hold; `resume --discard-journal` for a person; settled journals are kept. (`test_pitr`, 5 new.) |
| R7-5 | medium (data) | Release-command `rerun`/`done` decided on state read outside the lock; `compose run --rm` lost the command's exit code when pctl was killed, and the container went on running (measured). | **Fixed:** decisions under the lock; each run records run id, container, pid and boot id; no `--rm`, so the exit code survives and settles the step (0 done, other failed, 137/143/OOM held for a person). Exactly-once is not promised: a command with outside side effects can have run. (`test_release_step`, 6 new.) |
| R7-6 | medium | `env clone --secrets copy` copied ciphertext sealed to the source environment (`PAAS_SCOPE`): the clone could never deploy, or an operator removed the scope check to make it work. | **Fixed:** secrets are decrypted with the source scope, resealed to the new environment and checked by decrypting; values that look like live credentials are named (names only) as a high risk; `--drop-secret KEY`. Isolation kept: one environment's file never opens in another. (`test_envclone`.) |
| R7-7 | high (data) | Standby: the warm timer kept running after `promote` (its condition, the heartbeat file, stays) and started a recovering engine again on the promoted data volume, beside the service: two postmasters on one data directory both accept connections (measured on PostgreSQL 17). A promotion cut off half way could not be finished: run again, it asked for the engines it had removed, bumped the generation twice and kept the shipped `/etc/paas` as "this server's own". | **Fixed:** a promotion journal (`promote.journal.json`) records each step once done and checked; promote resumes from the first step not done; a database counts only once the engine says it left recovery, and an engine that vanished before that is reported, not assumed; promote turns the warm timer off and holds the warm lock; warm refuses once a promotion exists. (`test_standby.ResumablePromote`; `standby_e2e.py` 9/9 with a cut injected mid-promotion.) |

Hypotheses from the brief rejected after measuring:

* **Repeated canary looks inflate false alarms.** Simulated through the real `intel.regression_verdict` as the
  canary uses it (`tools/bench/canary_sim.py`, 600 canaries a case): false alarms 0.33-0.83 % with equal rates
  (2x-and-half-a-point margin plus p < 0.01 keeps them under 1 %). A sequential replacement (conditional two-sample
  test with alpha spending) kept false alarms at 0 % but caught 0.7 % of 1 %->5 % regressions against 66 % now, so
  it was not shipped. The test stays; its limit (a canary with no baseline traffic can only fail on a high rate)
  is stated in docs/canary.md.
* **Signature verifiers need a dependency.** Unchanged verdict (R6-11); the differential run is now required in
  the release gate (`PAAS_CRYPTO_DIFFERENTIAL=1`: a missing reference implementation fails instead of skipping).

Still open after 0.20 (0.21 closed the first: R8-10): the standby is a witness, not fencing (a primary that stays up keeps serving until a person stops it);
root still reads release *specs* from the broker-writable tree (checked against current policy, not trusted for what
they grant); registry credentials (R3-3).

## Review #6 (2026-12-12, before 0.19.0): the Docker guard as an adversary sees it, data safety, recovery, crypto

Scope: an adversarial pass over the trusted core shipped in 0.18.0: the Docker guard's parsing and what it lets
through, the release command and canary paths against the database, the watchdog's rollback rule, the in-place
point-in-time replace, the warm standby's promote, and the passkey/OIDC verifiers against outside vectors. Every
"confirmed" row was reproduced before the fix, on a real Docker 29.9.3 daemon or a real PostgreSQL 17 where named;
every fix has a regression test.

| ID | Sev | Finding | Status |
|---|---|---|---|
| R6-1 | critical | Parser differential in the Docker guard. Docker decodes request bodies with Go's `encoding/json`, which matches object keys case-insensitively; the guard read them as an exact-case Python dict. `{"hostconfig":{"privileged":true,"binds":["/:/h"]}}` passed every check and dockerd created a privileged container with the host's `/` mounted (reproduced: it read the host's `/etc/shadow`). Needs a process allowed to use the guard (the broker) to be taken over first. | **Fixed.** Bodies of create, update, exec, volume and network requests are rebuilt into one canonical form against a schema of the fields Docker reads: keys folded to their canonical names, two spellings of one field refused, non-ASCII keys refused, unknown fields with a value refused (empty ones dropped), non-object bodies refused. dockerd receives the body the guard checked, never the client's bytes. (`test_dockerguard.Audit019`, relay test; `tests/realistic/docker_guard_e2e.py` "spelling" checks.) |
| R6-2 | high | A bind source under an allowed root could be a symbolic link. The broker can write under `/run/paas` and `/var/lib/paas`, so a link there to `/` passed the path check and the kernel mounted the host's root. | **Fixed:** every component of a bind source is checked with `lstat`; any link is refused (a missing tail is fine). Residual: a root process racing between the check and dockerd's mount; the guard re-checks the container's mounts when it is started, and the window is documented in docs/docker-guard.md. (e2e "links".) |
| R6-3 | high | Requests that name an existing container (start, restart, unpause, attach, exec, archive, export, commit) were not checked against the container, so a container made outside the guard (by root, or before the guard existed) could be started or entered through it. | **Fixed:** the guard inspects the target and refuses one that is privileged, shares a host namespace, has extra capabilities, devices, relaxed security options, another runtime, or mounts outside the allowed roots. `pctl docker-guard check` lists the existing containers it would refuse, to run before upgrading a server to a stricter guard. (e2e "existing".) |
| R6-4 | medium | HTTP framing: a header line ending in a bare LF was forwarded as part of the previous header to Go, which splits on LF; `Connection: close` kept it from smuggling a second request. An inspect that failed with an error was treated as "not found" (allow). | **Fixed:** control characters, bare CR and bare LF in the head are refused, only GET/HEAD/POST/PUT/DELETE, HTTP/1.0 and 1.1 and printable request targets pass; inspect errors refuse; at most 192 connections at once. (e2e "framing".) |
| R6-5 | high (data) | A rollback or a retried deploy of a release ran its release command (migrations) again; a deploy cut off during the command ran it again on the next attempt. | **Fixed:** a release-step ledger (`state/release-steps.jsonl`, fsynced) records started, done and failed per release. Done is never re-run; a step cut off while running holds the deploy until a person says `pctl release-step APP ENV rerun` or `done`. (`test_release_step`.) |
| R6-6 | high (data) | A canary promotion recorded no database state, so every later rollback past it reported "unknown"; a canary abort sent traffic back to the old release without comparing the database. | **Fixed:** promotion records the database state like a plain deploy; an abort compares the previous release's recorded state with now and reports `deploy.schema_changed` when it moved. (`test_canary`.) |
| R6-7 | medium (data) | The watchdog rolled back automatically when the database state could not be compared ("unknown"), availability first. | **Fixed:** integrity first by default: an automatic rollback holds when the state is unknown or changed and says why; `recovery = "availability"` in the environment restores the old rule; a person's rollback still decides for itself. (`test_datastate`.) |
| R6-8 | medium | A canary below `min_requests` was "insufficient data" even when every request failed (10 of 10), and a thin canary was promoted after three step times. | **Fixed:** the error rule is an exact one-sided binomial test against the previous release's rate (p < 0.01), valid at any traffic size; "insufficient" now means no finding could be made. (`test_canary.Statistics`.) |
| R6-9 | high (data) | `pitr restore --replace` renames the live database, creates the new one, restores and grants; a crash between the steps left the app with no database or a half-filled one, and connections switched off. | **Fixed:** a durable journal is written before the first change; on the next run, the watchdog or a new restore finishes a replace whose copy is complete and undoes one that is not (old name back, connections allowed); Doctor reports one it cannot settle. (`test_pitr.Resume`; `tests/realistic/pitr_e2e.py` 10/10 kills a replace midway.) |
| R6-10 | high | Warm standby: the heartbeat's age came from the primary's own clock (a skewed or frozen clock looked alive or dead); a promoted standby carried the tunnel token, so a primary that was cut off only from the standby kept serving the same names (split brain); the old primary's shipping key stayed valid after promote. | **Fixed:** age is the younger of the primary's clock and this server's own record of when it last saw a new heartbeat; promote first probes the public names for a release header and refuses while they are served elsewhere; promote removes the primary's key from `authorized_keys`, and the old primary turns its next refused shipment into a critical Doctor finding. Residual: this is a witness, not fencing; a primary that stays up keeps its own tunnel connection until a person stops it. (`test_standby`; `tests/realistic/standby_e2e.py` 8/8 incl. "fence".) |
| R6-11 | info | Passkey and OIDC signature verifiers (P-256 ECDSA DER and raw, Ed25519, RSA PKCS#1 v1.5 2048/3072/4096) and the CBOR decoder were checked against Project Wycheproof (1,732 vectors), differentially against pyca/cryptography, and with a CBOR fuzzer. | **Clean:** 0 mismatches, no crash. The verifiers stay in the standard library: they only verify public inputs, and the vectors now run in the suite (`test_crypto_vectors`, test-only use of `cryptography` when installed). |
| R6-12 | low | `/build?remote=` and `/images/create?fromSrc=` let the guard's client make dockerd fetch a URL. | **Closed** (cheap): both refused; build network modes limited to default, bridge and none. |

Rejected after checking: restricting image push (the broker can export images anyway; nothing gained); replacing
the stdlib verifiers with a dependency (R6-11 shows they agree with the reference on every vector); a cluster for
the standby (the witness and key revocation close the reachable split-brain paths without a consensus store).

## Review #5 (2026-12-11): environment clones, point-in-time recovery, the warm standby

Scope: the new paths that copy data or credentials from one place to another, written in this cycle: environment
cloning and `seed`, the WAL archive and recovery engine, the standby's shipping key and promote. Each row was checked
in the code and by the named test.

| ID | Sev | Finding | Status |
|---|---|---|---|
| R5-1 | medium | A seed or a clone could overwrite data: copying "production into staging" by name is one typo away from the reverse. | **By design, closed:** a seed fills only a database or volume created in the same deploy, refuses one that holds tables or files, copies only within the same app (same service, `<db>_<env>` names; volume labels checked for app and environment), and a clone is a new environment only (an existing name is refused). (`test_envclone`, `tests/realistic/clone_e2e.py` 6/6: not-empty, tables, owner refusals.) |
| R5-2 | medium | Clone with secrets: a staging copy holding live payment or mail keys acts on the same accounts. | **Mitigated:** secrets are copied only when asked (`--secrets copy`), as the same ciphertext (nothing decrypted), and the review names the risk; clones are private by default and copied database schedules are switched off. |
| R5-3 | medium | The recovery engine reads the live archive; a recovered engine that archived into it, or reached the network, could corrupt the archive or leak data. | **Closed:** the recovery and warm engines run with no network, a read-only root, the archive mounted read-only and `archive_mode=off`; copies back into the live service are owned by the superuser until complete; `--replace` keeps the old database and needs the typed name. (`tests/realistic/pitr_e2e.py` 9/9 inspects the engine's mounts and network.) |
| R5-4 | low | Replication rights for `pg_basebackup`. | **Closed:** `local replication postgres trust` only (the engine's own socket, superuser only); no app role, no network address. (`test_pitr`.) |
| R5-5 | high (by nature) | The standby holds every key and all data of the primary, and the shipping key is a way in. | **Mitigated:** the key is the primary's own (`keys/standby`), the standby's host key is pinned, and on the standby the key is `restrict,from="<primary>",command="rrsync -wo <incoming>"`: write-only into one folder, no command, no forwarding, symlinks munged until promote. The standby must be secured like the primary (docs/standby.md). (`test_standby`; `tests/realistic/standby_e2e.py` 7/7: the key cannot read back or run `id`.) |
| R5-6 | high | Split brain: a standby promoted while the primary still serves. | **Mitigated:** promote refuses while the primary's heartbeat is younger than 3 minutes, needs the typed PROMOTE, and says to fence the old primary; `--force` is explicit. Fencing itself is the operator's (no shared witness on one-server setups). |
| R5-7 | low | Archive growth fills the disk (a busy database writes many segments). | **Mitigated:** pruning by `keep_days` with the newest base kept, size shown in status; archive failures are a high Doctor finding (the engine then keeps WAL on its own disk). Residual: no hard cap. |

## Review #4 (2026-12-11, after 0.17.0): identity, data safety, blast radius, evidence

Scope: passkeys and their CBOR/COSE parsing, the P-256/RSA/Ed25519 verifiers, OpenID Connect sign-in and account
linking, accounts and sessions, the DB-aware rollback, the broker's privileges, release evidence and the claims in
the documentation. Everything below was read in the code; "fixed" means a regression test reproduces the case.

| ID | Sev | Finding | Status |
|---|---|---|---|
| R4-1 | high (architectural) | The broker's capability bounding set (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`, ...) reads like a limited root, but the broker drove Docker and systemd, and both are root-equivalent (a container with the host's `/` mounted needs no capability of the caller; a root peer on systemd's bus can start any command). A compromised broker was host root. | **Fixed** (docs/docker-guard.md). Every Docker request of the platform passes the Docker guard, a policy proxy with a fixed floor (no privileged, no host namespaces, devices, unconfined profiles, host paths outside the rendered roots, public ports, swarm, plugins or BuildKit sessions); the broker's unit mounts the guard over `/run/docker.sock`, hides containerd and systemd's bus, and runs with `ProtectSystem=strict`; its systemctl/systemd-run calls go through `paas-hostctl`, which allows a short list. Residual: a broker taken over can still do what a Bridge admin can, and a crafted `.git/config` in the state checkout is the next item. (`test_dockerguard`, `test_hostctl`, `tests/realistic/docker_guard_e2e.py` 19/19 on Docker 29.9.3; jobs_e2e 10/10 through the guard. The systemd sandbox itself needs the VM gate.) |
| R4-2 | medium | `--allow-unverified-email` also counted for linking an existing account and for joining by domain: with a self-service directory, someone could register the owner's address there and take the owner's account over. | **Fixed.** Unverified addresses only open the invitation sent to them (`test_team.Identities.test_an_unverified_address_opens_its_invitation_but_takes_over_nothing`). |
| R4-3 | low | DB-aware rollback: a ledger with the same count but other entries was reported as "applied since: 0"; a ledger table that disappeared was not reported; the module's docstring said the watchdog treats "not recorded" like "changed", the code and docs/rollback.md say it goes ahead. | **Fixed** (`test_datastate.LedgerEdges`); docstring aligned with the documented behaviour. |
| R4-4 | low | README and product.md quoted "about 0.16 GB of memory", which footprint.md forbids (no figure without its conditions) and the 0.17.0 evidence contradicts (Ubuntu 267 MB with the engine, 115 MB without; Debian 294 / 127). | **Fixed.** |
| R4-5 | low | The 0.17.0 evidence has `timers_peak_mb: null` for every timer on both systems, although footprint.md says the peak of each timer's last run is measured. | **Fixed (cause found):** systemd drops a oneshot unit's accounting when the unit stops, so `systemctl show -p MemoryPeak` after the run is empty on both versions. pctl now reads its own unit's cgroup v2 `memory.peak` at the end of every timer run (whole unit, children included) into `footprint/unit-peaks.json`, and footprint.py reports that (unit test with a fake cgroup tree; on the VMs at the next gate round). |
| R4-6 | info | Passkeys: RP ID hash, user presence and verification required, exact origin, cross-origin and `topOrigin` refused, single-use 5-minute challenges, signature counter regression refused, ES256 / EdDSA / RS256 (>= 2048 bits) only, strict DER, CBOR depth and size bounded. OIDC: PKCE S256, single-use state and nonce, `iss`/`aud`/`azp`/`exp`/`iat`/`nonce` checked, `none` and HMAC refused, key rotation with a rate-limited refetch, no redirects, https-only discovery, Entra's `xms_edov` and Google's `hd` handled. No defect found. Ed25519 verification is RFC 8032 cofactorless and accepts small-order public keys, which only affects the holder's own credential. | No change. |

## Review #3 (2026-12-11): the root broker and who may run what

Scope: the console's front/broker split, every authorization path of the broker (loopback, tunnel, WireGuard,
web sign-in, remote MCP), and the role checks of every `pctl` command and action.

| ID | Sev | Finding | Fix (verified by) |
|---|---|---|---|
| R3-1 | high | The broker took the listener (`via`) and the WireGuard peer address from the front's request. The front parses HTTP from the internet and is the process the split exists to contain: had it been taken over, it could have said that a request came from an admin's WireGuard device and received an admin session, or presented a tunnel request as one from SSH. | The front now passes the visitor's connection itself (SCM_RIGHTS). The broker reads the listener and the peer address from the kernel (`console.origin_of`) and refuses a request from the front without one. The front cannot open INET sockets (`RestrictAddressFamilies=AF_UNIX`), and the WireGuard listener is bound to the interface, so these values cannot be made up. (`tests/unit/test_broker_origin.py`: real sockets, a forged device claim gets 403, a real device connection gets its session, end to end through the front) |
| R3-2 | medium | Role checks for actions and flags lived inside each command. `pctl mcp` treated an unknown subcommand as read. A new action could ship without a check. | One table decides before any command runs: `pctl.required_role` with `ACTION_ROLE` and `MCP_ROLE`. Anything not listed needs admin. The commands keep their own checks as a second line. (`tests/unit/test_roles.py` resolves every command and action of the real parser against the full list of what read and deploy may do) |
| R3-3 | low | The local registry (127.0.0.1:5000) has no authentication, so any local account can read app images and push blobs. Deploys are pinned by digest, so a push cannot change what runs. | Fixed after 0.21.0 (R9-1): an nftables owner match limits the port to root and the intake's user (`pctl/regfence.py`). The intake keeps read access to every app's repositories. |

## Independent review (2026-12-01) and fixes
A read-only reviewer audited commit 3461c3e. All findings were confirmed against the code and
fixed; each has an automated regression test (unit `test_review_findings_are_blocked`,
acceptance T24).

| ID | Sev | Finding | Fix |
|---|---|---|---|
| C1 | critical | `volumes_from: container:paas-edge-caddy-1` gave an app the proxy admin socket (and other apps' secrets) | policy is now an **allow-list** of service keys; raw `volumes_from` rejected; Caddy runs as dedicated uid 10100 (reserved, apps cannot use it); audit flags VolumesFrom |
| H1 | high | Compose merged `env_file` into `environment` before the check (could read /etc/paas/backup.env) | `config --no-env-resolution --no-interpolate`; raw `env_file/include/extends/label_file` and any `$` interpolation rejected; symlinks in app dirs rejected |
| H2 | high | `secrets` path could point at another app's ciphertext; previews could inherit secrets | file must be `secrets.<env>.env.age` inside the app dir (resolved, no symlinks); ciphertext bound by `PAAS_SCOPE=<app>/<env>` checked after decryption; previews never get secrets; preview TOML key allow-list |
| H3 | high | Another app could claim an existing hostname | one owner per host enforced at deploy; hosts must be under `allowed_domains`; `--` and `ops.` reserved |
| H4 | high | Ambiguous `paas-<app>-<env>-<vol>` names let apps adopt others' networks/volumes; env names unvalidated (path traversal) | names `paas.<app>.<env>[.<vol>]` (dots impossible in names); env/volume name regexes; label ownership check before reusing networks/volumes; `under()` path containment |
| H5 | high | MCP rollback accepted a path as release id and skipped policy | release ids must match `^[0-9a-f]{16}$` and be previously active; stored releases are re-checked against current policy |
| H6 | high | `security_opt` (apparmor=runc, seccomp file), hooks, sysctls, runtime, etc. unchecked | covered by the allow-list (all rejected) |
| M1 | medium | memory/cpus/pids 0 meant unlimited; unbounded timeouts held the lock | min/max bounds for memory, cpus, pids, drain, wait_timeout; `ulimits` rejected |
| M2 | medium | force-push to an older signed commit was accepted | last applied commit persisted; new target must descend from it |
| M3 | medium | MCP logs did not redact the app's secrets | MCP logs load the app's secret values into the redactor first |
| L1 | low | `trusted_proxies` trusted all Docker ranges | only the edge network is trusted |
| L2 | low | only the first key in the Docker apt key file was checked | the full set of primary fingerprints must equal the pinned one |
| L3 | low | state files world-readable | `umask 077`, `UMask=0077` in units, traverse-only dirs for the proxy |
| L4 | low | network aliases could shadow upstream names | network attachment options (aliases, static IPs) rejected |

Still open from the review: an out-of-band human confirmation for MCP mutations (today:
operator-enabled session + typed confirmation); production container->host firewall rule
(needs approval).

## Independent review #2 (2026-12-01): privileged paths, concurrency, interruption
All findings fixed; regression coverage in unit tests and acceptance T24-T33.

| ID | Sev | Finding | Fix (verified by) |
|---|---|---|---|
| N1 | high | route switch and active record not atomic; interrupted deploys leaked state | intent journal + active.json-first commit + derived routes + recover/gc (T27 fault injection) |
| N2 | high | one torn/corrupt state file or bad manifest halted everything | fsync'd atomic writes, tolerant readers, per-app isolation, date-safe preview expiry (T28, unit) |
| N3 | high | hostile tenant files (sparse, symlink races, FIFOs) could kill backups silently | fwalk + O_NOFOLLOW + regular-file check + chunked hashing + size cap + failure events (T30) |
| N4 | high | compose service names are DNS aliases and could shadow another app's upstream | service names `^[a-z][a-z0-9_]{0,30}$` (no '-') (T24, unit) |
| N5 | med | `plan` mutated the repo unlocked; GPG keyring trust | plan is read-only; SSH signatures only; scrubbed git env (empty GNUPGHOME, no hooks/global config) |
| N6 | med | symlinks in the state repo | `core.symlinks=false`, commits with symlinks/submodules refused, app dir symlink check |
| N7 | med | flow-style/quoted `extends`/`include` bypass; compose as root | unanchored key check, `.env` files rejected, compose config sandboxed (nobody, 256 MB, 60 s, tmpfs copy) |
| N8 | med | watchdog used lifetime restart counts; flapping; missing containers | restart deltas, failed releases skipped by rollback, revive missing containers, periodic re-alerts |
| N9 | med | infra failures marked releases failed forever | app-caused vs infrastructure classification + backoff |
| N10 | med | tenant exhaustion (networks, healthcheck abuse, previews, event spam) | healthcheck bounds, preview count + memory budget, once-per-hour reporting, history rotation |
| N11 | med | redaction gaps (JSON escaping, truncation, backup creds) | escaped forms redacted, redact-then-truncate, backup.env values registered |
| N12 | med | 64-bit release ids allowed approval collisions | full 256-bit sha256 ids; approve only what is pending |
| N13 | med | MCP prompt injection could trigger rollbacks | OS role check + out-of-band human confirmation + untrusted-content labelling (T26, T32) |
| low | low | destroy prefix matching, path-following chmod/chown, admin socket swap | exact matching, fchmod/fchown on fds, root-owned secrets dirs, lstat socket check |

## Changes in 0.2.1 and their security relevance
| Change | Relevance | Control |
|---|---|---|
| Incremental signals store `/run/paas/cache/signals.json` | aggregates of proxy logs (host, release, counts, latency buckets) - no URLs, IPs or headers | tmpfs, root 0600, bounded to 24 h of minute buckets; journal read streamed (no memory growth with traffic) |
| Console warm-up folds signals every 120 s while a session is open | CPU only while the console runs (socket-activated, idle exit) | read-only; same process and privileges as before |
| Preflight accepts port 8080 when held by Patuvra's own edge container | could mask a foreign listener only if it were named `paas-edge-caddy-1` *and* published 127.0.0.1:8080 | exact container-name + port-mapping match; anything else still fails |
| `pull_failed` stage classification | explanation text only | no new actions; suggested commands are labelled and need the deploy role |
| Edge container sets `net.ipv4.tcp_migrate_req=1` | availability: queued connections survive Caddy reloads | per network namespace (edge container only; host value unchanged); no new privileges or capabilities |
| Production upgrade 0.1.0 -> 0.2.1 | new sudoers rule + `patuvra-agent` account on the real host | visudo-validated, pctl-only grant; account locked, no key, read role; SSH/UFW verified unchanged (sha256/diff) |
