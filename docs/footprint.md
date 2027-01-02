# Footprint: how much the platform itself costs

The platform's own memory is measured by `tools/bench/footprint.py`, the same way on every run, judged against
`release/footprint-budget.json`, and published with every release in `release/evidence/<version>.json`
(`measurements`). This page explains the method and the budget. It quotes figures only with the conditions they
were measured in; the evidence file has both.

## What is counted

PSS (proportional set size) of each process, from `/proc/<pid>/smaps_rollup`. A page shared by several processes
counts as a share to each, so the parts add up without counting shared libraries twice. RSS would count them once
per process and overstate the total.

| Part | Processes |
|---|---|
| engine | `dockerd`, `containerd`: Docker itself, present on any Docker host |
| proxy | the edge proxy (Caddy) container and its shim |
| platform | every resident `paas-*` unit: the route watcher, the Docker guard, the edge relay, the ingress, the tunnel (`cloudflared`), the intake, the metrics export, hostctl, the console front and broker while they run; the local registry container and its shim |
| apps | every app and database container with its shim: reported, never part of the platform total |

The platform part is found, not listed: every `paas-*.service` cgroup with a live process counts, except the
timers' runs and transient units (`paas-bridge-*`, `paas-job-*`). Each unit and platform container is also
reported on its own (`units`, `containers`), so a change in the total names its cause. Up to 0.22.0 the part was a
fixed list that left out the Docker guard, hostctl and the metrics export; `legacy_platform` still adds up that
list, for comparison with those releases' evidence.

The timers (reconcile, watchdog, metrics, audit, backup, autodeploy, jobs, maintenance, vault, the standby's ship
and warm) run for seconds and hold nothing between runs. At the end of each run pctl reads its unit's cgroup
`memory.peak` (every process of the run, children such as restic or rsync included) and keeps the last and the
largest per unit in `/var/lib/paas/footprint/unit-peaks.json`; systemd forgets a oneshot unit's accounting when it
stops, so reading `MemoryPeak` afterwards gives nothing.

The result is the median and the maximum of six samples ten seconds apart, the platform total with and without the
Docker engine (a server that already runs Docker pays only the rest), and the host's kernel, memory, Python and
number of app containers.

## Two states

A server is in one of two conditions, and the gate measures both (`--state`):

| State | What it is | How the gate gets there |
|---|---|---|
| `at-rest` | nobody uses Bridge: the on-demand units have exited after their idle time (console front and broker 10 minutes, hostctl 10, intake 15, metrics export 5) | stops those services; their sockets stay, so the next request starts them again |
| `bridge-open` | a page of Bridge was just served | `GET /` and `GET /api/overview` with a read token, then 8 s for the broker's warm-up |

`bridge_mb` is what Bridge costs on top of the rest: the front, the broker and hostctl (which serves the broker
alone). The Docker guard is not part of it: every timer's `docker` call goes through it, so it stays at rest.

Why two: up to 0.22.0 one measurement was taken in whatever state the steps before it left. 0.22.0's gate r2
added a request to Bridge just before it (the R9-8 check), and its platform part grew from 63.7 to 123.8 MB
(Ubuntu 24.04; Debian 12 71.4 to 129.8): the console front and broker, 59.7 MB, which no earlier gate's
steps had started before measuring. The code of both was the same size in 0.21.0 and 0.22.0 (within 0.7 MB, measured from both trees
with the same Python).

## Starting from bytecode

Python caches the bytecode of the modules a program imports, never of the file it is asked to run. Up to 0.22.0
`/usr/local/sbin/pctl` was a link to `pctl.py` (6,000+ lines) and the console front's to `console.py`, so every
start compiled them from source: each command and each timer run, and each start of the broker, the Docker guard,
hostctl and the front. Compiling costs CPU and leaves its working memory in the process.

From 0.23 every installed command is a link to `pctl/entry.py`, a few lines that load the module from its cached
bytecode. The installer writes that bytecode for every module (`compileall --invalidation-mode checked-hash`:
Python compares each cached file with its source's hash before using it, so a changed module never runs from
stale bytecode, whatever the files' times say), and `pctl doctor` says when it is missing or stale. The launcher
does not add the library to `sys.path`, so the unprivileged front, intake and metrics export still import the
standard library alone, and `import pctl` in a run is the running module, never a second copy.

Measured with `tools/bench/startup.py` on the same machine, each tree installed as its own bootstrap installs it
(release/evidence/apex3/startup-sandbox.json; Python 3.13, an empty state):

| | 0.21.0 (compiled) | 0.22.0 (compiled) | from bytecode |
|---|---|---|---|
| `pctl version`, peak RSS | 42.2 MB | 42.7 MB | 22.7 MB |
| `pctl version`, CPU | 0.19 s | 0.18 s | 0.11 s |
| Docker guard + hostctl, PSS | 67.6 MB | 68.4 MB | 28.2 MB |
| console front + broker, PSS | 56.3 MB | 56.6 MB | 30.6 MB |

The first two columns also show that 0.22.0's code costs what 0.21.0's did.

The gate runs the same tool on each OS's own Python (`startup-<os>.json` in the evidence).

## The budget

`release/footprint-budget.json` sets a limit for each figure the gate judges: the platform and the total without
the engine at rest, the Docker guard, the route watcher and the log relay at rest, `bridge_mb` with Bridge open, and the last peak
of the reconcile, watchdog, metrics, jobs and autodeploy timers. Each limit is written beside the measurement it was
derived from (`basis`). A figure over its limit fails the gate step; a figure that could not be measured (a timer
that has not run yet) is listed under `unmeasured`, never counted as within budget. Raising a limit is a change to
that file, reviewed like any other.

## While nothing happens

A server at rest is not idle: reconcile, the watchdog, metrics, jobs and autodeploy run every 30 or 60 seconds whether
or not anything changed. `tools/bench/routine.py` measures what each run costs in CPU seconds, with the timers stopped
meanwhile, and adds them up to a share of one core. It reads the commands and their intervals from the units, so a new
timer is in the figure by itself; one without a limit fails. `release/routine-budget.json` holds the limits, and the gate judges
them on a fresh install with one app.

A run makes only the command that was typed (`build_parser(only)` in `pctl/cli.py`), not the ninety others with their options, and loads
a module where it is used when most passes do not use it: an opener for https alone reads every certificate authority of the system, 28 ms.

Two things keep the figure small whatever the number of apps: what Compose made of a file is kept until the file changes
(`pctl/composecache.py`), and the platform asks Docker its routine questions over the socket, through the Docker guard
like everything else, instead of with a `docker` process each (`pctl/engineapi.py`; a start of that program costs 25 ms,
and a pass of the watchdog asked 19 times). What the socket does not answer as expected is asked with the command.

## Reproducing it

On any installation, as root, read-only:

```bash
sudo tools/bench/footprint.py --label "my server"            # about a minute; --out FILE keeps the JSON
sudo tools/bench/footprint.py --state at-rest --budget release/footprint-budget.json
sudo tools/bench/routine.py --budget release/routine-budget.json    # stops the timers for about a minute
tools/bench/startup.py --tree /path/to/older/checkout --tree .   # what starting a command costs, both trees
tools/bench/unit_memory.py                                   # each paas-* unit's memory peak this boot (systemd 255+)
```

`unit_memory.py` reads the peaks systemd logs when a unit stops (a timer's service at the end of every run). The
release gate's install test runs it last, over everything the run did; the root timers' memory limit is to be set
from those figures.

`startup.py` installs each checkout into a temporary directory; its resident part runs as root in a private mount
namespace with a tmpfs over each socket directory, so an installed platform's sockets are never touched.

The release gate ([release-gate.md](release-gate.md)) runs them on a fresh Ubuntu 24.04 and Debian 12 install with
one app, right after the first deploy, and copies the results into the evidence. Compare your own server's figures
with those, not with a figure quoted elsewhere.
