# Measuring a takeover: RPO and RTO between two servers

`tools/dr/dr.py` measures what a warm standby (docs/standby.md) promises: how much acknowledged data a takeover
loses (RPO) and how long until the standby takes writes and answers (RTO), under writes, with the failure made on
purpose. It runs from a third machine (or the host of two VMs), never on the two servers it measures.

**Only between disposable servers.** A trial breaks the primary (its `fail` hook) and promotes the standby; a
promotion cannot be undone.

## What counts as what

| Run | What it shows | What it is not |
|---|---|---|
| `tests/unit/test_dr.py` (a fake pair in one process, losses known) | the harness counts lost writes exactly, sees a primary that keeps taking writes, refuses a trial that measured nothing | anything about Patuvra |
| `poc/dr.sh` (two VMs on one host, a private link) | the harness against two real installations, end to end | the platform's numbers: the two VMs share one host's disks, CPUs and clock |
| two real servers (below) | X-STANDBY-2HOST: RPO and RTO of a takeover | — |

Only the last counts as X-STANDBY-2HOST's evidence (docs/register.md), and R8-10's criterion (a paused primary
resumed after the promotion never takes a write) needs it with a fence command that powers the old primary off.

## The measures

Each write carries a token of its own (`p-1`, `p-2`, … through the primary, `s-1`, … through the standby) and counts
as **acknowledged** only when its answer arrived: `dr-write.sh` exits 0 only after PostgreSQL committed it.

- **rpo_writes**: acknowledged writes to the primary missing on the promoted standby (read back with `dr-read.sh`).
- **rpo_seconds**: from the acknowledgement of the newest write before the oldest lost one that survived, to the
  newest lost one: the window of acknowledged data that is gone. 0 when nothing was lost.
- **holes**: lost writes older than a surviving one. A takeover replays WAL in order, so a hole is a failure.
- **rto_write**, **rto_serve**, **rto_public**: seconds from the start of the failure to the standby's first
  acknowledged write, its first good answer (`serve`), and the first good answer through the public name after the
  `switch` hook; **rto** is the later of write and serve. **decision_seconds** (failure to promote: the time a
  person takes, `promote_after`) and **promote_seconds** split it.
- **split_brain**: writes the old primary acknowledged after the standby had taken one; **old_after_promote**:
  those it acknowledged after the promotion started. With a fence (`fence` "provider" or "lease") either is a
  failure; with `fence` "none" it is reported as **not exclusive**: without a fence that stops the old primary,
  nothing can prevent it (docs/standby.md, Fencing).
- **standby_lost**: writes the promoted standby acknowledged and then did not hold. Must be 0.

A trial in which no write was acknowledged before the failure, the promotion failed, the standby never took a write
or its data could not be read is an **error**, never a pass. `dr.py judge DIR...` takes the worst over trials.

What the stated design predicts: a write is in a WAL segment that PostgreSQL closes within 60 s (archive_timeout),
and the ship timer sends closed segments every minute, so up to about two minutes of writes can be missing on the
standby; volumes are copied every 15 minutes (not measured here: the harness writes to the database).

## Two real servers (X-STANDBY-2HOST)

1. Two servers at a provider, each a fresh install of the same version; on the standby `pctl standby accept`, on
   the primary `pctl standby pair`, `pctl service create postgres main`, `pctl service pitr main on`, `pctl standby
   ship --force` (docs/standby.md), and an app answering on a public name.
2. On both, as root: `install -m 0755 tools/dr/server/dr-write.sh /usr/local/sbin/dr-write` and the same for
   `dr-read.sh`; on the primary `sh tools/dr/server/dr-setup.sh main` (a database `drtest` with one table).
3. On the standby, a fence command that powers the primary off through the provider's API
   (`pctl standby fence-command --run … --check …`), unless the trial is meant to show "not exclusive".
4. On the machine that measures: `tools/dr/dr.py example > crash.json`, then fill in the SSH commands, the
   standby's address for `serve` (the public name in the URL, the standby's address in `address`), the `fail` hook
   (the provider's power-off for the primary), `promote` (`pctl standby promote --confirm PROMOTE`, with `--force`
   only when the fence command is set or the trial waits `promote_after` past the 3 minutes promote requires), and
   `switch` (DNS or the tunnel) with a `public` probe.
5. `tools/dr/dr.py run crash.json --out trials/crash-1`, then `tools/dr/dr.py judge trials/*`. A new pair of servers
   (or a fresh standby) for each trial: a promotion is one way.

Scenarios: **crash** (powered off), **partition** (the provider's firewall cuts the primary off from the standby
while it keeps serving: a split brain unless fenced), **pause** (the provider suspends the primary; the `resume`
hook resumes it after the promotion: R8-10, 20 trials).

## Two VMs on one host (poc/dr.sh)

```
sudo poc/dr.sh start [--lease 120]                       # two fresh VMs, paired, warm (about 15 minutes)
sudo poc/dr.sh trial crash /root/dr/crash-1               # or partition, pause; --fence lease with --lease
sudo poc/dr.sh start && sudo poc/dr.sh trial pause /root/dr/pause-1
sudo poc/dr.sh judge /root/dr/*
sudo poc/dr.sh destroy
```

Its own directory (`/var/lib/paas-dr`), units, ports and firewall tables; the VMs reach each other only over a
private link between their two QEMU processes (a Unix socket on the host), so pairing, shipping and the fence of a
partition are the platform's own. The failure is made from the host: `crash` kills the primary's QEMU process,
`partition` takes its link down (`set_link n1 off` on its monitor), `pause` stops its CPUs and `cont` resumes them.
In this mode the seed's registry is not the platform's own (`poc-registry`), so `start` copies its volume to the
standby once; a standalone server's `paas-registry` is shipped every 15 minutes.
