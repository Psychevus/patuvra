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
container counts leave it alone. It starts with `docker compose run --no-deps` and is removed once its outcome is recorded (not with `--rm`: the
container and its exit code must outlive a pctl that is killed).

- **No shell.** `command` is handed to the container as its argument list. Nothing on the host or in the platform
  interprets it, so `;`, `&&`, `$(...)` and `>` in an argument are just characters. When you need a shell, say so
  explicitly in the image's own terms: `command = ["sh", "-c", "..."]` runs a shell *inside the container*, as the
  app's user, without any of the host's privileges.
- **One at a time, each slot once.** If a run is still going when the next slot comes, that slot is skipped and
  recorded as `skipped`, never started twice. A run whose pctl is gone counts as going for as long as its container works
  (0.27, R14-335: the next slot's run started beside it). Every run is recorded as `started` (run id, slot, container name)
  before its container exists; if that record cannot be written, nothing runs. A slot with a `started` or
  finished run is never started again by the platform, whoever asks (`job.duplicate_refused`); a run you start by
  hand (`pctl jobs run`) has no slot and always runs, unless one is going.
- **What decides that is kept apart from the history** (0.28). `<job>.state.json`, beside the history, holds the runs whose end is not
  proven and the slots a run was started for. It is written whole before a container exists, and does not depend on how many records
  follow. Up to 0.27 the newest 200 lines of the history were asked: a run that still worked after 200 skipped slots was
  forgotten and another started beside it, and a slot ran again when the clock was put back after about a hundred runs, or after
  27 with much output. A state that is damaged or lost is made again from the history (`job.state_rebuilt`); what neither can tell counts
  as run. Going back to 0.27 and forward again is safe: what it wrote in the history is read in.
- **While Docker does not answer, nothing starts beside a run that is open** (0.28). The slot is `not_started` with that reason and is tried
  again like any other that never started; the doctor names the run after five minutes (high). When you know that it is over and
  Docker still does not say so (it hangs on that one container), say it yourself: `pctl jobs resolve APP ENV JOB RUN`. Before every
  start Docker is also asked for containers of the job that no record here knows: one that works is waited for.
- **What a nonzero exit means.** A run that exited non-zero ran: its side effects may have happened, so it is
  `failed` and never retried by the platform. Only a run whose command is known never to have started is
  `not_started` (`retry_safe: true`) and tried again 1, 5, 15 and 30 minutes later (five tries in all), within an
  hour. Known means affirmative evidence (0.25, R11-59): its unit could not be started, its files or secrets could
  not be prepared or the job's image is not on the host, so Compose is not run at all; or Docker shows the container made and never started (its state `created`). A container that is simply
  gone is not that evidence: with no note of its retirement (below) the run is `uncertain`, never retried. When Docker does not answer after a run that did not exit 0, the run stays `started` (`job.unsettled`) and
  the next tick settles it from its container: "Docker did not answer" is never taken for "no container".
- **A pctl that died, a connection that was cut off.** If pctl is killed, or the host stops, while a job runs, the next tick
  settles the run from its container's exit code; a container that still runs is left until it ends. When only the connection
  to Docker is cut off (Docker or the platform's Docker guard was started anew, as an update of the system does), the job goes
  on and its run waits for it (0.27, R14-332: it was called failed, and its container removed in the middle of its work). One that
  went down with the server is `interrupted`. With no container left the run is `uncertain` (`job.uncertain`, a high
  finding): whether it ran, and how far, cannot be told, and the platform never runs it again.
- **Timeouts.** A run longer than `timeout` is stopped (SIGTERM, then removed) and recorded as `timeout`, also when the pctl
  that started it is gone.
- **Releases.** A changed schedule or command is a new release, deployed like any other (blue/green, no downtime).
  A rollback brings back the jobs of the older release with its code. When a deploy retires the release a job is
  running on, the job is stopped with the release (after the switch with the rolling strategy, before it with
  `recreate`; also by teardown and GC). That run is recorded as `interrupted` with a `why`, raises
  `job.interrupted` (not `job.failed`) and is not run again: what it had done before the stop is not known, so a
  job that must not run twice is the job's to make idempotent. 0.21.0 recorded such a run as `failed` (R9-3).
  Teardown and GC leave a note for every job container they remove whose run is still open, running or not: the
  runner then finds no container, and without the note took that for "never made" and recorded `not_started`, the
  one outcome that is tried again (the first 0.24.0 release gate, `jobs_e2e` "retire" on Debian). The note is
  written (and synced) before the removal, or there is no removal (0.25, R11-59): when it cannot be written (a full
  disk, a quota, an I/O error, a read-only file system), teardown and GC stop the container but keep it, raise
  `job.evidence_kept` (high) and try again next time; the runner reads its exit code. 0.24 removed it whatever
  happened to the note, and an independent review showed the slot then ran twice. A container removed by hand
  (root, `docker rm -f`) while it runs leaves no note: the run is `uncertain`.
- **A server made from a copy** (0.28): after `pctl recovery restore`, a takeover by a standby, or when the disk runs in another machine, nobody here
  knows which slots the other server ran after the copy was made. They are recorded as `missed` with `unknown`, `job.missed` tells you, and none
  is started by itself, `catch_up` or not, the slot of that very minute included; the next one runs as usual. Up to 0.27 the newest of them was caught
  up, and ran twice when the lost server had run it. A server that its provider put back from a snapshot cannot notice that:
  run `sudo pctl jobs copied` there before anything else.
- **Previews never run jobs**, just as they never receive production secrets.

`paas-jobs.timer` runs `pctl jobs tick` every minute. The tick is idempotent per minute and starts each due run as
its own transient systemd unit, `paas-job-<app>-<env>-<job>-<YYYYmmddHHMM>`: its own cgroup, journal and maximum
run time, so a slow job never delays the next tick or another job.

## Release command

A command that runs once for every new release, before it starts: where database migrations go (Heroku's release
phase, Fly's `release_command`, Render's pre-deploy command). A `migrate` service in the app's own `compose.yaml` works as well, and
runs at every start of the app ([onboarding.md](onboarding.md#a-part-that-does-one-thing-and-ends)).

```toml
[release]
command = ["npx", "prisma", "migrate", "deploy"]
service = "web"            # optional, default route_service: whose image, secrets, network and limits it uses
envs = ["production"]      # optional, default every environment
previews = false           # optional: previews skip it unless true (they have their own databases, if any)
timeout = "10m"            # optional, 10s .. 1h
```

Bridge > Launch and `pctl init` propose it for a project whose migrations they know ([onboarding.md](onboarding.md#an-app-with-a-database)).
In an image from a [recipe](recipes.md#the-database-and-its-migrations) the tool is a program of its own: `["prisma", "migrate", "deploy"]`,
without `npx`.

- **When.** After the new release's images are on the host and its secrets are in place, before any of its
  containers start and before traffic moves. With `strategy = "recreate"` it runs while the old release still
  serves, so a slow migration is not downtime.
- **The other apps wait meanwhile.** The platform changes one environment at a time: until the command is done and the
  release serves, no other app is deployed, rolled back or healed. Keep it to minutes, and do a long backfill in a
  [scheduled job](#how-a-job-runs) or in the app itself, after the deploy. It does have all of its `timeout` (0.27, R14-338: the unit that
  deploys what Git says ended after half an hour, and stopped the migration in the middle).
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
- **Once per release, recorded.** Every run is written to the environment's ledger (`release-steps.jsonl` in its state directory, fsynced):
  started, done, failed or interrupted (timed out, out of memory, stopped from outside: held for a person, never recorded as
  a plain failure that a redeploy would run again). Retiring a release whose command container is still there settles
  the ledger from that container first; when that outcome cannot be written (a full disk, an unreadable ledger), the
  container is kept, never removed with the only evidence of what the command did (`teardown.evidence_kept`,
  `release_step.evidence_kept`), and the next teardown or GC tries again (0.24). A release whose command finished is never run again, not by a rollback to it, a
  redeploy or reconcile. A release that was already active before the ledger existed counts as done. A failed one
  runs again only when you deploy it again.
- **And again when its data is gone** (0.26). What the command did is in the data, so the ledger follows the data: a
  restore to an earlier moment ([rollback.md](rollback.md#restores)) and `pctl destroy --purge-volumes` mark the
  finished commands, and the next deploy of such a release asks you (`pctl release-step rerun`, or `done`). A preview
  that ended takes its databases with it, so its commands simply run again when the pull request is opened again. So they do
  where the app's databases were made after the command had finished: the service was removed and created again under its
  name (0.27). Where only some of them are that new, the deploy asks you.
- **Witnessed where the console cannot write** (0.23, R10-2). The ledger file is in the state tree, which the console
  broker wrote until 0.25, so every transition is also kept in root's mirror (`/var/lib/paas-ledger/<app>/<env>.jsonl`, written
  by everything that runs outside the console's sandbox) and in the systemd journal (`SYSLOG_IDENTIFIER=paas-ledger`,
  with the unit that sent it; only root's records from a unit other than the console's count, since any local
  process can write to the journal). Nothing inside the console writes the ledger: Bridge's rollbacks and canary
  switches run as their own root units. A decision reads the file against both: if either says the command finished, it is not
  run again, whatever the file says now; if their newest record differs from the file's (the file was changed, or a
  write was lost), the deploy holds and names the release:
  `pctl release-step rerun|done APP ENV --release ID` after you checked the database. A witness that cannot be read
  holds too, and a start the mirror cannot record is refused (nothing runs). The witnesses never make a command
  run. `journalctl -t paas-ledger -o json` shows the journal's copy. The decisions are model-checked:
  `tools/model/ledger_model.py` drives this code through every sequence of outcomes, crashes, container exits,
  garbage collection, recovery, decisions, tampering and forged journal records up to a bound and checks that a finished
  command never runs again, a cut-off one never runs again before a person decided, one that never finished is
  never skipped as finished, and none that is at work is ended by the platform.
- **Cut off while running.** The command is a container of Docker's, so it goes on when pctl is killed or its connection to
  Docker is cut off (Docker or the platform's Docker guard was started anew, as an update of the system does). It has the
  rest of its `timeout` then: a pctl that lives waits for its end, and after one that was killed the next deploy of the
  environment does, whichever release it brings (0.27, R14-332 and R14-333: the platform itself stopped the migration in the
  middle, and ran it again). How it ended is read from its container:

  | Its container | What follows |
  |---|---|
  | exited with 0 | it finished, and is never run again |
  | exited with an error of its own | it failed: it runs again when the release is deployed again |
  | was made and never started | it never ran: the next deploy runs it (0.27, R14-334: it counted as finished) |
  | was stopped part way: Ctrl-C, `systemctl stop`, out of memory, its time over, the server went down or lost its power | **held** for you (0.27, R14-336: after Ctrl-C and a power cut it was run again by itself) |
  | is gone, and nobody wrote down how it ended | **held** for you |

  Held means that nobody knows whether the migration finished, so the next deploy of that release waits for you instead
  of guessing, and `deploy.release_step_interrupted` says so. `rerun` and `done` are decided under the platform lock and refused
  while the command still runs. Exactly once is not promised: a command with side effects outside the database can
  have done them before it was cut off. Look at the database, then:

  ```bash
  pctl release-step status shop production     # what the ledger says
  pctl release-step rerun shop production      # it did not finish: run it again on the next deploy
  pctl release-step done shop production       # it finished: go ahead without running it
  ```

  (`--release ID` for another release than the newest; deploy role; recorded as `deploy.release_step_resolved`.)
- **Write migrations that the running release survives** (add columns before using them, remove them a release
  later): with blue/green the old release keeps serving for a few seconds on the migrated schema. Say what a
  migration does with `[migration] kind` ([rollback.md](rollback.md), "Migration declarations"): a `destructive`
  or `irreversible` one waits for approval and is refused under a canary.
- Declaring, changing or removing it is a new release. Apps without `[release]` keep their release ids.

## Daylight saving time

The schedule is read in wall-clock time of `timezone`. On the night clocks go forward, a time that does not exist
(02:30 in most of Europe) does not run that night; on the night they go back, a time that occurs twice runs twice.
UTC (the default) has neither. Schedule critical jobs in UTC, or away from 01:00-03:00 local time.

`tools/model/jobs_model.py` checks these rules on the real code: one slot launched again and again, and the next one, with every
Docker outcome (ran ok, exited 3, never made, made and never started, pctl killed before, during and after, the connection to
Docker cut off, Docker gone after the run, its container removed by teardown while it ran or after it exited) and settles with
Docker answering or not. Its invariants: the slot's command starts at most once; `ok` only for a command that started and
exited 0, `not_started` only for one that never started; a settle leaves no run without an outcome; nothing ends a command that is
at work, and no run starts beside one. 0.23 (68261d5) ran a slot launched twice twice; the first version of the run identity
recorded a run whose Docker stopped answering as `not_started` and one made but never started as `ok`, and the
frozen 0.24.0 candidate (536b9bd) one whose container teardown removed as `not_started`
(release/evidence/apex3/jobs_model-*.txt). Up to 0.27 the model had no clock, no past and no answer that gets lost between two questions, so it found
nothing in code that could run a slot twice. A second search has them (0.28): hundreds of skipped slots, a history that is cut back, each
answer of Docker's lost in turn, a restore. It finds the three faults of 0.27 in at most three steps
(`--tree` with that release), and a test plants each of them again and wants it found.

## Evidence

Every slot is accounted for in the job's history (`/var/lib/paas/apps/<app>/<env>/jobs/<job>.jsonl`):

| Result | Meaning |
|---|---|
| `started` | the run's identity, written before its container exists: run id, slot, trigger, release, container |
| `ok`, `failed`, `timeout`, `interrupted` | it ran: exit code, seconds, the release, what started it (`schedule`, `catch-up`, `retry`, `manual:<who>`) and the last 4 KB of its output, with secrets redacted; `settled` when the next tick read the exit code because pctl was gone |
| `not_started` | no container was made, or it was made and never started; nothing ran (`retry_safe`) |
| `uncertain` | it started, then pctl and its container were both gone: the outcome cannot be known |
| `skipped` | the previous run was still going |
| `skipped`, with "a slot runs once" | the slot had been used: a clock that was put back, a unit started twice |
| `missed` | the server was down (or the timer stopped) when its slots came: how many, the first and the last; however long it was down, up to 400 days (for a job that runs every minute the count before the last day stops at 2,000) |
| `retrying` | a slot whose run never started was launched again |

The full output is in the journal with the app's other logs (`journalctl -t paas/<app>/<env>/<service>`).
`job.failed`, `job.interrupted`, `job.missed`, `job.uncertain` and `job.duplicate_refused` are events and reach your notifications ([notifications.md](notifications.md)).

When the server's clock was ahead and is put back, jobs go on from the right time (`jobs.clock_back`, and a finding of the
doctor for a week). A slot that ran while the clock was wrong does not run a second time. A clock that went forward by more
than a day without a time server's word stops every deletion by age meanwhile
([troubleshooting](runbooks/troubleshooting.md#the-servers-clock-was-wrong)).

## Commands

```bash
pctl jobs                                  # every job of every live release: schedule, next run, last result
pctl jobs list shop
pctl jobs history shop production cleanup  # -n 50 for more
sudo pctl jobs run shop production cleanup # now, in the foreground, recorded like a scheduled run (deploy role)
sudo pctl jobs resolve shop production cleanup 1f2e3d4c  # that run is over, though Docker does not say so (deploy role)
sudo pctl jobs copied                      # this server was put back from a snapshot of its provider (admin)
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
