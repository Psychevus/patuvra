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
| two installed servers in systemd containers of one machine (below, "What was measured") | the platform's own commands, timers and units end to end: the order of the steps, what is lost and who may write | a server's speed: both share one kernel, one disk and four CPUs |
| `poc/dr.sh` (two VMs on one host, a private link) | the harness against two real installations, end to end | the platform's numbers: the two VMs share one host's disks, CPUs and clock |
| two real servers (below) | X-STANDBY-2HOST: RPO and RTO of a takeover | — |

Only the last counts as X-STANDBY-2HOST's evidence (docs/register.md), and R8-10's criterion (a paused primary
resumed after the promotion never takes a write) needs it with a fence command that powers the old primary off.

## The measures

Each write carries a token of its own (`p-1`, `p-2`, … through the primary, `s-1`, … through the standby) and counts
as **acknowledged** only when its answer arrived: `dr-write.sh` exits 0 only after PostgreSQL committed it.

- **rpo_writes**: acknowledged writes to the primary missing on the promoted standby (read back with `dr-read.sh`): every one it was
  sent before the standby took its first, also while the promotion ran. Who had the answer has lost the write all the same.
- **lost_writes**: those, and what the old primary took beside the new one and that one does not hold. The target `rpo_writes` is held to this.
- **rpo_seconds**: from the acknowledgement of the newest write before the oldest lost one that survived, to the
  newest lost one: the window of acknowledged data that is gone. 0 when nothing was lost.
- **holes**: lost writes older than a surviving one. A takeover replays WAL in order, so a hole is a failure.
- **rto_write**, **rto_serve**, **rto_public**: seconds from the start of the failure to the standby's first
  acknowledged write, its first good answer (`serve`), and the first good answer through the public name after the
  `switch` hook; **rto** is the later of write and serve. **decision_seconds** (failure to promote: the time a
  person takes, `promote_after`) and **promote_seconds** split it.
- **timeline**: every moment on the harness's one clock, in seconds from the start of the failure: `refused` (the first
  request from outside that failed), `detected` (the `detect` probe's first yes: the message that the primary is silent
  arrived), `promote_started`, `promoted`, `switched`, `first_read` and `first_write` of the standby itself, `public_read` and
  `public_write` through the public name. What was not measured is `null`.
- **readiness**: whether the standby and the public name answered and took writes, and whether somebody was told: `ok`, `failed` (asked, and never a
  good answer), `not asked`; something that the trial was to ask and that left no answer is an error. A standby or a public name that
  failed fails the trial, and `rto` is `null` then: a takeover after which nobody is served has no time.
- **outage_reads**, **outage_writes**: from `refused` to the public name's first good answer and first acknowledged write after it.
  **This is the time to publish as RTO**: `promote_seconds` is one command's, and a trial without `public` probes and `detect`
  measures no outage. **public_lost**, **public_lost_seconds**: writes acknowledged through the public name that the standby does not hold, whenever it
  was. They are held to the targets `rpo_writes` and `rpo_seconds` too, unless the target `public_lost` names a number of its own.
- **split_brain**: writes the old primary acknowledged after the standby had taken one (**split_brain_lost**: how many of them the standby does
  not hold); **old_after_promote**: those it was sent after the promotion started, **old_after_promoted**: after it had ended. With a fence (`fence` "provider",
  "lease" or "handover") the first and the last are a failure. What comes while the promotion runs is not: the fence is a step of it, and may still be closing;
  what is lost by then is in `rpo_writes`. With `fence` "none" they are reported as **not exclusive**: without a fence that stops the old
  primary, nothing can prevent it (docs/standby.md, Fencing).
- **standby_lost**: writes the promoted standby acknowledged and then did not hold. Must be 0.

- **gap_seconds**: from the last write the old server acknowledged to the first one the new server did: in a planned move, the time in
  which nobody could write.

A **planned** trial (docs/standby.md, "A planned move") has no failure: its `fail` hook starts `pctl standby hand-over` and its `promote`
hook is `pctl standby promote --when-handed-over`, with `fence` "handover". It must lose no acknowledged write at all, also none that was
acknowledged after the hook began, and the old server may take none after the new one took the first.

A trial in which no write was acknowledged before the failure, the promotion failed, the standby never took a write
or its data could not be read is an **error**, never a pass; so is a target whose figure was not measured a failure. `dr.py judge DIR...` takes the
worst over trials.

What the stated design predicts: a write is in a WAL segment that PostgreSQL closes within 60 s (archive_timeout),
and the ship timer sends closed segments every minute, so up to about two minutes of writes can be missing on the
standby; volumes are copied every 15 minutes (not measured here: the harness writes to the database).

## What was measured

30 and 31 December 2026, 0.28 in work: two installed servers in systemd containers of one machine, one PostgreSQL with point-in-time recovery, two
apps, a write every half second from outside (`release/evidence/review17/takeover_trials.json`). One trial each, two of the move: they
show the order of things and what is lost, not a server's speed. On 1 January 2027 the same events were judged again, as what the old server took
while the promotion ran was in no number before (`takeover_trials-judged-again.json` beside it; R15-135): the partition without a fence lost 121, not 104.

| Trial | Acknowledged writes lost | Nobody can write | The public name does not answer | Both take writes |
|---|---|---|---|---|
| crash | the last 75 s (150) | 7.5 s after the promotion began | - | no |
| partition, no fence | the last 61 s before the new server's first write (121), and all 381 after it | 8.3 s | 22 s | **yes**, until the old one is stopped (381 writes in 3 minutes) |
| pause, resumed after the promotion, no fence | the last 18 s (31), and the 55 after it | 7.3 s | 18 s | **yes**, 30 s: then it heard of the takeover and stopped itself (55 writes) |
| partition, a lease of 300 s | the last 351 s (701): **more than the 150 s asked for** | 507 s, 500 of them waiting for the lease | 519 s | no |
| planned, twice | none | 16 s, 14 s | 26 s (the second; the first stopped asking before an answer came, R15-82) | no |

"Nobody can write" counts from the start of the failure, which here is also the decision to promote, to the first write the new server took; in the
planned move from the old server's last to the new one's first. The time until somebody notices and decides comes on top in every row but the last.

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
   (the provider's power-off for the primary), `promote` (`pctl standby promote --confirm PROMOTE`, with `--force --reason …`
   only when the trial does not wait `promote_after` past the 3 minutes promote requires), and
   `switch` (DNS or the tunnel), with both `public` probes and `detect` (exits 0 once the standby's message has arrived
   where you read it) for the outage as a visitor and an operator live it, and `promote_after` no shorter than a person needs.
5. `tools/dr/dr.py run crash.json --out trials/crash-1`, then `tools/dr/dr.py judge trials/*`. A new pair of servers
   (or a fresh standby) for each trial: a promotion is one way.

Scenarios: **crash** (powered off), **partition** (the provider's firewall cuts the primary off from the standby
while it keeps serving: a split brain unless fenced), **pause** (the provider suspends the primary; the `resume`
hook resumes it after the promotion: R8-10, 20 trials), **planned** (nothing fails: a move without loss).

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
