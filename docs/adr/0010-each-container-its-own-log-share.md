# ADR-0010: each container has its own share of the logs

Status: accepted - 2026-12-30. Changes how [ADR-0008](0008-observability-minimal.md) fills the journal; the journal stays the one log store.

## Context
Docker's `journald` driver writes the lines of every container itself. journald sees one sender, `docker.service`, and takes a
fixed number of lines of a sender in half a minute, whoever they are from. On a lab server a container that wrote 200,000 lines at
once cost its neighbour 268 of its 400. 0.27 counted what was dropped and said so between the lines (R14-343). It could not give
the lines back.

What does not solve it:

* **A larger limit** moves the point where it happens, and lets one app fill the journal's 1 GB in minutes.
* **A slice or a unit for each app** changes nothing: the writer is dockerd, not the container.
* **journald namespaces** are for units as well, and each needs a daemon.
* **A log driver plugin** runs inside dockerd's path: when it stops, `docker start` fails. It would be a new dependency too.
* **Docker's own files only** (`local`, `json-file`) lose an app's lines with each release, because the containers are removed.
  `pctl logs`, the history after a deploy and everything that ships the journal elsewhere would have to change.

## Decision
1. A container that stays (an app's service, a data service) writes with Docker's `local` driver into a file of its own: 3 x 10 MB,
   compressed when full. Its tag is the label `paas.log-tag`.
2. `paas-logs.service` (`pctl/logrelay.py`) follows these files over the engine's socket and writes each line into the journal with the
   fields Docker's driver gave it, `CONTAINER_TAG` first. Each container has 20,000 lines in 30 seconds for each of its two streams, as much as all
   had together. What is past that is counted for this container and said in its log, and is still in its own file for a while.
3. A run of a scheduled job and a release command write into the journal directly, as before. Their containers are removed the
   moment they end.
4. The relay has no state of its own. Where it goes on is the time of the newest line of the container in the journal, and how many lines of that
   very time are there: Docker gives a line no number, and two may have the same nanosecond. A record that is not the first of its moment says which it
   is (`PAAS_SEQ`); without the field it is the first.

## Consequences
* An app in debug mode costs its neighbours nothing: 400 of 400 lines in the same test (`tests/realistic/log_share_e2e.py`).
* No container waits for the relay. While it is down the files go on. Started again it reads what is missing, also after a
  restart of Docker or of journald: each line once, as long as the server's clock does not go back. Where the journal cannot say for certain what
  it has (after a clock that was set back, or of a line of more than 48 KB that was cut off between two of its records), lines come twice
  rather than not at all. What can be lost is the beginning of a line of more than 16 KB that the app is still writing while its other stream goes on and the
  relay ends. The doctor says when it does not run.
* The price: one more process (12 MB of its own, no wake-ups while nobody writes); lines come into the journal some
  milliseconds later, or with the time they were read when the relay was down (`SYSLOG_TIMESTAMP` is always the app's); and what a container
  wrote is lost when it is removed while the relay is down, or before the relay has opened its log. That takes
  some milliseconds after the start. One that was made while the relay listens is read from its beginning without asking the journal first (R15-113): of
  containers that print one line and are removed the moment they end, 60 of 60 last lines arrive, and 40 of 40 on a server that is short of
  time, where it was 38 of 60 before. It is not a promise for those; the platform makes none of them except those of 3.
* Up to 30 MB of disk for each container, beside the journal.
* `journalctl -u docker` no longer shows apps' lines; `CONTAINER_TAG=paas/APP/ENV/SERVICE` does, as before.
* Runs of jobs still share one limit among themselves and with containers made by an older release, which get their own file at their
  next deploy (a data service when it is updated or resized). The doctor speaks of the two kinds of loss separately.
