# Scheduled jobs

A scheduled job is a command your app runs on a timetable: clean up expired sessions every 15 minutes, send a
digest at 7:00 on weekdays, rebuild a search index at night. You declare it next to the rest of the app's
deployment intent, in `paas.toml`, and it ships with the app's releases.

```toml
[jobs.cleanup]
schedule = "*/15 * * * *"
command = ["node", "jobs/cleanup.js", "--older-than", "30d"]

[jobs.digest]
schedule = "0 7 * * mon-fri"
timezone = "Europe/Berlin"
command = ["python", "-m", "shop.mail.digest"]
envs = ["production"]
timeout = "30m"
catch_up = true
```

| Key | Meaning | Default |
|---|---|---|
| `schedule` | five-field cron (minute, hour, day of month, month, day of week), or `@hourly`, `@daily`, `@weekly`, `@monthly`, `@yearly` | required |
| `command` | the arguments the container runs, as a list. A single string is refused | required |
| `timezone` | an IANA time zone the schedule is read in | `UTC` |
| `service` | the Compose service whose image and settings the job uses | the app's `route_service` |
| `envs` | the environments it runs in | every environment; never previews |
| `timeout` | how long a run may take, `10s` to `24h` | `10m` |
| `catch_up` | after the server was down, run once for the newest slot it missed | `false` |

At most 20 jobs per app. A mistake in the table (an unknown key, a schedule that never fires, a service that is
not in `compose.yaml`) is a policy violation: the release is refused with the reason, nothing half-applies
(`pctl validate APP` shows it before you merge).

## How a job runs

A job runs on the release that is **live when its slot comes**: the same image digest, configuration, secrets,
service bindings, network and limits as the service it names, with three differences. Its container has no health
check (a job is not a server), is never restarted, and carries the label `paas.job`, so the watchdog, drift and the
container counts leave it alone. It starts with `docker compose run --rm --no-deps` and is removed when it ends.

- **No shell.** `command` is handed to the container as its argument list. Nothing on the host or in the platform
  interprets it, so `;`, `&&`, `$(...)` and `>` in an argument are just characters. When you need a shell, say so
  explicitly in the image's own terms: `command = ["sh", "-c", "..."]` runs a shell *inside the container*, as the
  app's user, without any of the host's privileges.
- **One at a time.** If a run is still going when the next slot comes, that slot is skipped and recorded as
  `skipped`, never started twice.
- **Timeouts.** A run longer than `timeout` is stopped (SIGTERM, then removed) and recorded as `timeout`.
- **Releases.** A changed schedule or command is a new release, deployed like any other (blue/green, no downtime).
  A rollback brings back the jobs of the older release with its code. When a deploy retires the release a job is
  running on, the job is stopped with the release (after the switch with the rolling strategy, before it with
  `recreate`; also by teardown and GC). That run is recorded as `interrupted` with a `why`, raises
  `job.interrupted` (not `job.failed`) and is not run again: what it had done before the stop is not known, so a
  job that must not run twice is the job's to make idempotent. 0.21.0 recorded such a run as `failed` (R9-3).
- **Previews never run jobs**, just as they never receive production secrets.

`paas-jobs.timer` runs `pctl jobs tick` every minute. The tick is idempotent per minute and starts each due run as
its own transient systemd unit, `paas-job-<app>-<env>-<job>-<YYYYmmddHHMM>`: its own cgroup, journal and maximum
run time, so a slow job never delays the next tick or another job.

## Release command

A command that runs once for every new release, before it starts: where database migrations go (Heroku's release
phase, Fly's `release_command`, Render's pre-deploy command).

```toml
[release]
command = ["npx", "prisma", "migrate", "deploy"]
service = "web"            # optional, default route_service: whose image, secrets, network and limits it uses
envs = ["production"]      # optional, default every environment
previews = false           # optional: previews skip it unless true (they have their own databases, if any)
timeout = "10m"            # optional, 10s .. 1h
```

- **When.** After the new release's images are on the host and its secrets are in place, before any of its
  containers start and before traffic moves. With `strategy = "recreate"` it runs while the old release still
  serves, so a slow migration is not downtime.
- **How.** Like a job: `docker compose run --no-deps` of the release's own rendering, made by root from the checked
  release (never from files in the release folder), with read-only root, no capabilities, its memory limit, its
  secrets on tmpfs, its network, as a list of arguments with no shell, no health check and no restart. The per-run
  override (command, name, limits) is written by root into the same private staging folder, never into
  `/run/paas`, and Compose run as root refuses any file outside such a folder (0.21: the broker could swap the
  0.20 override between its write and Compose's read). The container is named; its outcome (exit code, out of
  memory, timed out) is written to the ledger **before** the container is removed, so a pctl killed at any moment
  leaves either a container or an outcome, never neither.
- **When it fails** (non-zero exit or timeout), nothing of the new release starts, the previous release keeps
  serving, and the release is marked failed: it is not retried by itself. Its output is in the release history and
  `deploy.failed` (stage `release`) reaches notifications. If the command changed a bound database before failing,
  the deploy says so (`deploy.schema_changed`), and a rollback across it needs `--schema-changed-ok`
  (docs/rollback.md).
- **Once per release, recorded.** Every run is written to a ledger (`state/release-steps.jsonl`, fsynced):
  started, done, failed or interrupted (timed out, out of memory, 137/143: held for a person, never recorded as a
  plain failure that a redeploy would run again). Retiring a release whose command container is still there settles
  the ledger from that container first. A release whose command finished is never run again, not by a rollback to it, a
  redeploy or reconcile. A release that was already active before the ledger existed counts as done. A failed one
  runs again only when you deploy it again.
- **Witnessed where the console cannot write** (0.23, R10-2). The ledger file is in the state tree, which the console
  broker writes, so every transition is also kept in root's mirror (`/var/lib/paas-ledger/<app>/<env>.jsonl`, written
  by everything that runs outside the console's sandbox) and in the systemd journal (`SYSLOG_IDENTIFIER=paas-ledger`,
  with the unit that sent it; only root's records from a unit other than the console's count, since any local
  process can write to the journal). Nothing inside the console writes the ledger: Bridge's rollbacks and canary
  switches run as their own root units. A decision reads the file against both: if either says the command finished, it is not
  run again, whatever the file says now; if their newest record differs from the file's (the file was changed, or a
  write was lost), the deploy holds and names the release:
  `pctl release-step APP ENV rerun|done --release ID` after you checked the database. A witness that cannot be read
  holds too, and a start the mirror cannot record is refused (nothing runs). The witnesses never make a command
  run. `journalctl -t paas-ledger -o json` shows the journal's copy. The decisions are model-checked:
  `tools/model/ledger_model.py` drives this code through every sequence of outcomes, crashes, container exits,
  garbage collection, decisions, tampering and forged journal records up to a bound and checks that a finished
  command never runs again, a cut-off one never runs again before a person decided, and one that never finished is
  never skipped as finished.
- **Cut off while running**: the ledger records the run, its container, pid and boot. If pctl was killed but the
  container finished, its exit code settles the step (0 done, anything else failed). If it is still running, the
  deploy waits for it. Killed itself (137, 143, out of memory) or lost with a reboot: nobody knows whether the
  migration finished, so the next deploy of that release **holds** instead of guessing, and
  `deploy.release_step_interrupted` says so. `rerun` and `done` are decided under the platform lock and refused
  while the command still runs. Exactly once is not promised: a command with side effects outside the database can
  have done them before it was cut off. Look at the database, then:

  ```bash
  pctl release-step shop production status     # what the ledger says
  pctl release-step shop production rerun       # it did not finish: run it again on the next deploy
  pctl release-step shop production done        # it finished: go ahead without running it
  ```

  (`--release ID` for another release than the newest; deploy role; recorded as `deploy.release_step_resolved`.)
- **Write migrations that the running release survives** (add columns before using them, remove them a release
  later): with blue/green the old release keeps serving for a few seconds on the migrated schema.
- Declaring, changing or removing it is a new release. Apps without `[release]` keep their release ids.

## Daylight saving time

The schedule is read in wall-clock time of `timezone`. On the night clocks go forward, a time that does not exist
(02:30 in most of Europe) does not run that night; on the night they go back, a time that occurs twice runs twice.
UTC (the default) has neither. Schedule critical jobs in UTC, or away from 01:00-03:00 local time.

## Evidence

Every slot is accounted for in the job's history (`/var/lib/paas/apps/<app>/<env>/jobs/<job>.jsonl`):

| Result | Meaning |
|---|---|
| `ok`, `failed`, `timeout` | it ran: exit code, seconds, the release, what started it (`schedule`, `catch-up`, `manual:<who>`) and the last 4 KB of its output, with secrets redacted |
| `skipped` | the previous run was still going |
| `missed` | the server was down (or the timer stopped) when its slots came: how many, the first and the last |

The full output is in the journal with the app's other logs (`journalctl -t paas/<app>/<env>/<service>`).
`job.failed` and `job.missed` are events and reach your notifications ([notifications.md](notifications.md)).

## Commands

```bash
pctl jobs                                  # every job of every live release: schedule, next run, last result
pctl jobs list shop
pctl jobs history shop production cleanup  # -n 50 for more
sudo pctl jobs run shop production cleanup # now, in the foreground, recorded like a scheduled run (deploy role)
```

In Bridge, an environment's **Jobs** tab shows the same, with each job's recent runs and their output. **Run now**
needs a deploy session and the job's name typed, because a job can change data. The API is `GET /api/jobs` and
`POST /api/jobs/run` ([api.md](api.md)).

## Compared with a crontab

| | crontab on the host | Patuvra jobs |
|---|---|---|
| where it is defined | on the server, outside Git | in the app's `paas.toml`, reviewed and signed with the release |
| what it runs | whatever the host has, as a host user, through `sh -c` | the live release's image, as the app's user, no shell |
| after a rollback | still the new command | the older release's jobs |
| overlapping runs | start again | skipped and recorded |
| a missed night | silent | recorded, alerted, optionally caught up once |
| secrets | copied onto the host | the release's own, from tmpfs |
