# Benchmarks: what the platform's own machinery costs

Each benchmark is a script in `tools/bench/` that anyone can run on their own server. Its raw output is kept in
`release/evidence/bench/`, with a line saying which machine produced it. The figures on this page come from those files
and nothing else. They were measured in a disposable sandbox (4 vCPU Xeon at 2.10 GHz, kernel 6.18, Docker 29.9.3),
not on a production server, and they are not part of the VM release gate. Take them as orders of magnitude and the
method as the point: run the script on your own hardware before relying on a number.

| What | Script | Evidence | Status |
|---|---|---|---|
| Memory of the platform itself | `tools/bench/footprint.py` | `release/evidence/<version>.json` (`measurements`), measured in every VM release gate | measured per release (docs/footprint.md) |
| Docker guard overhead | `tools/bench/guard_overhead.py` | `bench/guard_overhead-sandbox-run1.jsonl`, `-run2.jsonl` | sandbox |
| Point-in-time restore time | `tools/bench/pitr_restore.py` | `bench/pitr_restore-sandbox.jsonl` | sandbox |
| Deploy latency (push to serving) | `tools/bench/deploy_latency.py` | `release/evidence/<version>.json` (`measurements`), measured in every VM release gate since 0.24 | measured per release (below); no budget judges it yet (P-BENCH) |

## Measured in the VM release gate

<!-- generated:gate-measurements -->
Generated from `release/evidence/0.24.0.json` (the newest sealed VM release gate before 0.25.0) by `tools/register.py render`.

| Measured | Where | Runs | Median | Slowest |
|---|---|---|---|---|
| push of a signed commit to the new release answering, pctl reconcile started at once | fresh install, one app, debian 12 | 5 of 5 | 5.32 s | 5.52 s |
| push of a signed commit to the new release answering, pctl reconcile started at once | fresh install, one app, ubuntu 24.04 | 5 of 5 | 4.9 s | 4.94 s |
<!-- /generated:gate-measurements -->

The reference app is `poc/testapp` (its image built before the clock starts), on the gate's fresh install, with
`pctl reconcile` started at once: a server's reconcile timer adds up to 60 s when nothing starts it.

## Docker guard overhead

Every Docker API call that the console broker and the builds make goes through the guard (docs/docker-guard.md).
The script runs the guard as its own process, the way `paas-dockerguard.service` runs it. It sends the same requests
directly to dockerd and through the guard, alternating between the two so that drift on the machine affects both
equally.

| Measure | n | Direct, median | Through the guard, median | Overhead |
|---|---|---|---|---|
| `GET /_ping` (fixed cost per request) | 400 | 0.289 ms | 0.519 ms | +0.23 ms |
| `GET /containers/{id}/json` (checked read) | 400 | 0.346 ms | 0.592 ms | +0.25 ms |
| `GET /containers/json?all=1` (larger answer) | 400 | 8.25 ms | 8.46 ms | +0.21 ms |
| `docker run --rm IMAGE true` (what a person sees) | 25 | 247 ms | 252 ms | +4.9 ms (2 %) |

Run 2 is shown. Run 1 gave +0.22, +0.24 and +0.23 ms for the API calls, and −0.7 ms for `docker run`. The guard
costs about a quarter of a millisecond per request. A whole container start, which is several requests, does not
change by more than the difference between two runs.

## Point-in-time restore time

This uses a real PostgreSQL 17 engine and real WAL. The service is laid out the way `pctl service create postgres`
lays it out, and the restore engine gets 512 MiB of memory. The data grows in steps; each row is about 1 KiB of hex
text, which compresses about 2:1. Two cases are measured at each size:

* **replay:** S MiB are written after the newest base backup. Then comes a restore to just after the write. The time
  is mostly WAL replay.
* **base:** a new base backup holding everything written so far. Then comes a restore to just after it. The time is
  mostly unpacking the base.

The time measured is `pitr.restore`'s own `seconds_to_recover`: unpack, replay, promote. It does not include copying
a database back over the live one. Every restore counts the rows it brought back against the rows written, so a fast
but wrong restore cannot pass.

| Case | Written (MiB) | Table (MiB) | WAL replayed (MiB) | Base (MiB, compressed) | Restore |
|---|---|---|---|---|---|
| replay | 64 | 64 | 80 | 4 | 2.1 s |
| base | 64 | 64 | | 42 | 3.0 s |
| replay | 256 | 320 | 368 | 42 | 4.2 s |
| base | 256 | 320 | | 194 | 5.7 s |
| replay | 1024 | 1344 | 1456 | 194 | 13.5 s |
| base | 1024 | 1344 | | 1418 | 26.3 s |

At the largest size, replay ran at about 100 MiB of WAL per second on this machine (1456 MiB in 13.5 s). At that
rate, a nightly base keeps the replay part of a restore to minutes while a day's WAL stays in the low gigabytes. That
is an extrapolation from these points, not a measurement.

The base at 1344 MiB is 1418 MiB because it includes the WAL streamed during the backup (`pg_wal.tar.gz`). That
benchmark is what exposed R9-7: on 0.21.0 this base backup failed outright (docs/threat-model.md, Review #9).

## What is not measured yet

* **Deploy latency with a real build.** The gate times a fixed reference app whose image exists before the clock
  starts; an app's own build, which dominates a real deploy, is not timed, and no budget judges the figure (P-BENCH).
* **Anything on the production server or across two servers.** The standby's recovery point and recovery time
  between two real servers are open (X-STANDBY-2HOST, which needs a second server).
