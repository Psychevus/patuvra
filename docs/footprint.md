# Footprint: how much the platform itself costs

The platform's own memory is measured by `tools/bench/footprint.py`, the same way on every run, and published with
every release in `release/evidence/<version>.json` (`measurements`). This page explains the method. It quotes no
figure: a number without the conditions it was measured in says little, and the evidence file has both.

## What is counted

PSS (proportional set size) of each process, from `/proc/<pid>/smaps_rollup`. A page shared by several processes
counts as a share to each, so the parts add up without counting shared libraries twice. RSS would count them once
per process and overstate the total.

| Part | Processes |
|---|---|
| engine | `dockerd`, `containerd`: Docker itself, present on any Docker host |
| proxy | the edge proxy (Caddy) container and its shim |
| platform | `paas-routes`, `paas-intake`, `paas-edge-relay`, the console front and broker while they run, `cloudflared`, the local registry container and its shim |
| apps | every app and database container with its shim: reported, never part of the platform total |

The timers (reconcile, watchdog, metrics, audit, backup, autodeploy, jobs, maintenance, vault, the standby's ship
and warm) run for seconds and hold nothing between runs. At the end of each run pctl reads its unit's cgroup
`memory.peak` (every process of the run, children such as restic or rsync included) and keeps the last and the
largest per unit in `/var/lib/paas/footprint/unit-peaks.json`; systemd forgets a oneshot unit's accounting when it
stops, so reading `MemoryPeak` afterwards gives nothing. The console starts on the first request and
exits after 10 idle minutes, so it is counted only while it runs.

The result is the median and the maximum of six samples ten seconds apart, the platform total with and without the
Docker engine (a server that already runs Docker pays only the rest), and the host's kernel, memory and number of
app containers.

## Reproducing it

On any installation, as root, read-only:

```bash
sudo tools/bench/footprint.py --label "my server"            # about a minute; --out FILE keeps the JSON
```

The release gate ([release-gate.md](release-gate.md)) runs it on a fresh Ubuntu 24.04 and Debian 12 install with one
app, right after the first deploy, and copies the result into the evidence. Compare your own server's figures with
those, not with a figure quoted elsewhere.
