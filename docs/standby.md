# Warm standby: a second server that takes over

Replicas and point-in-time recovery protect against a process or a mistake. A **warm standby** protects against
losing the machine: a second server, installed with the same version, that keeps up with this one and takes over in
minutes with at most about two minutes of database writes lost.

```
# on the standby (a fresh install of the same version)
sudo pctl standby accept --primary-key 'ssh-ed25519 AAAA… paas-standby' --from 203.0.113.10
# on the primary
sudo pctl standby pair standby.example.org [--port 22]      # prints the line above and the standby's host key
sudo pctl service pitr main on                               # for every PostgreSQL service you want kept warm
sudo pctl standby ship --force                               # then paas-standby-ship.timer every minute
# on the standby
sudo pctl standby status                                     # what arrived, how far each database has replayed
sudo pctl standby promote --plan                             # the steps and anything that blocks them
sudo pctl standby promote --confirm PROMOTE [--force]        # take over
```

## What travels, and how often

| What | How often | Why |
|---|---|---|
| Each PostgreSQL service's WAL archive and base backups (docs/pitr.md) | every minute | the standby's engine replays it as it arrives |
| Volumes labelled for backup (app data), Valkey data, the local image registry | every 15 minutes | apps start on the standby with their files and the images built here |
| `/etc/paas` (configuration, keys), the platform state (releases, active pointers, service records), the state repository of a standalone server | every 15 minutes | the standby starts exactly what runs here |
| A heartbeat (the primary's time, version and what it shipped) | every run | the standby knows how fresh it is; promote refuses while it is fresh |

Shipping is `rsync` over SSH with a key of its own (`/etc/paas/keys/standby/`), the standby's host key pinned at
pairing (compare the fingerprint `pair` prints with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the
standby). On the standby that key may only **write into** `/var/lib/paas-standby/incoming`, only **from the
primary's address**: `restrict,from="…",command="rrsync -wo …"`. It cannot read anything back, run a command, open a
tunnel or write anywhere else; symlinks arrive defused (rrsync's munging) and are put back only at promote. A failed
or late copy is a Doctor finding on the primary (high for WAL and the heartbeat).

**The standby holds everything the primary holds**, keys included (it must, to take over): secure it like the primary.

## Warm, not cold

`paas-standby-warm.timer` (every minute, on the standby) keeps one recovering engine per PostgreSQL service with PITR
on: built once from the newest base backup, then fed every new WAL segment. It has no network, a read-only root and
the archive read-only; it answers read-only queries (`hot_standby`), so `pctl standby status` can say how far it has
replayed. A takeover does not restore anything: it ends recovery.

## Promote

`pctl standby promote --confirm PROMOTE`:

1. refuses while the primary's heartbeat is younger than 3 minutes (two servers serving the same names split the
   data), unless `--force`; refuses when nothing has arrived or a database has no recovering engine. The age is
   the younger of two readings: the primary's own time stamp, and this server's record of when it last saw a new
   heartbeat, so a primary with a wrong clock does not look dead (or alive) by mistake;
2. asks the public names the primary serves (shipped in the heartbeat) over HTTPS; if any still answers with a
   Patuvra release header, the primary is serving through a path the standby cannot see, and promote refuses.
   `--force` skips this too;
3. removes the primary's shipping key from this server's `authorized_keys`, so the old primary cannot write into
   the promoted server. The old primary's next shipment is refused, and it shows that as a **critical** Doctor
   finding: "the standby has been promoted, stop serving";
4. ends recovery on each engine (`pg_promote`): the engine's data becomes the service's data volume;
5. keeps this server's own `/etc/paas` aside, then puts the shipped configuration, state, state repository and
   volumes in place (symlinks as the primary had them); starts the image registry when one was shipped. Docker
   runs with userns-remap, so a container's uid N is host uid base+N, and the two servers' bases can differ (useradd
   gives the first ordinary user 100000, and dockremap the next range): the primary says its base with every
   heartbeat, and promote gives each restored volume's files this server's ids (0.24, R11-35). A primary before
   0.24 does not say; the plan then tells you to compare `/etc/subuid` on both servers;
6. turns archiving on again with a fresh archive, starts the services and the apps (`boot`), and takes a first
   base backup, so this server has a recovery window of its own from then on.

Then: `pctl reconcile`, point DNS or the tunnel at this server, and **keep the old primary off**: if it comes back
with its old data it must not serve again. Without fencing (below) the witness and the revoked key close only the
split-brain paths Patuvra can see: a primary cut off from the standby but not from the internet keeps its own
tunnel connection until a person stops it.

Promote reports what it can prove, in four levels: **data** (every database left recovery, volumes in place),
**infrastructure** (registry, networks, services started), **applications** (every app's boot answered) and
**external** (DNS, tunnel and outside reachability: never verified by promote, always said so). It says "promoted"
only when applications are ready; otherwise it ends as "data promoted" with what failed, and running it again
finishes the rest. An engine that vanished before it left recovery is started again by promote itself (0.20 told
the operator to run `warm`, which refuses once a promotion exists), and no standby engine is ever started on a data
volume another container already mounts (two PostgreSQL servers on one data folder both accept writes).

## Fencing

Two mechanisms, both optional, both off until configured; `pctl standby status` shows the configured level
(`stonith`, `lease`, `none`); a promotion reports what its fence step actually saw (below).

* **A fence command on the standby** (`pctl standby fence-command --run /usr/local/bin/fence-primary ARGS
  --check /usr/local/bin/primary-is-off ARGS`): promote runs it first, and a promotion whose fence command or check
  fails stops there (`--force` goes on and records that fencing was skipped). Use the provider's API to power the
  old primary off or detach its network: that is the only fencing that holds when the primary is alive but cut
  off. Executables must be absolute paths; they run with a minimal environment and a 3 minute limit.
* **A lease on the primary** (`pctl standby lease 600`): every shipment that reaches the standby renews it, on
  `CLOCK_BOOTTIME` (immune to wall-clock jumps) and the boot id. When the lease runs out (the standby has not been
  reachable for that long), the primary fences itself: restart policies off, every app and stateful container
  stopped, a critical finding; boot, watchdog and deploy refuse while fenced. The standby waits the lease plus a
  3 minute margin before it may promote without `--force`. `pctl standby unfence --confirm UNFENCE` lifts it, and
  only after a shipment has reached the standby again.

What fencing does not prove: a lease cannot stop a primary that is frozen (a paused VM) and resumes after the
standby promoted; Docker restarts containers with a restart policy when the daemon starts, before pctl's boot
runs. Exclusive write authority needs the fence command (power or network off, by the provider).

### What a fence record says (0.24)

A fence is never recorded as more than was seen. On the primary, `/etc/paas/keys/standby/fenced.json` has a
`state`:

| state | meaning |
|---|---|
| `requested` | the decision is on disk; it is written before Docker is asked, so a crash after it still stops watchdog, boot and deploy |
| `attempted` | restart policies off and the kill sent, but Docker did not answer the listing afterwards: unknown whether anything runs |
| `failed` | after the kill, app or service containers still run (`running` lists their ids) |
| `confirmed` | Docker, asked after the kill, lists no running app or service container (`confirmed_at`), **and** every one of them has its restart policy read back as `no` (0.25) |

`docker update --restart no` is checked by reading the policy back (0.25, R11-62): a container whose policy is still
`always` or `unless-stopped` (the update failed, in part or in full) leaves the fence `attempted` with
`restart_policy_left`, even when the kill worked: nothing runs now, but dockerd would start them again at its next
start. 0.24 recorded such a fence `confirmed`. Whether a standby is paired at all is read under the same rule: a
`standby.json` that cannot even be looked at is an unknown fence state, not "not paired".

A promotion's steps say what its fence step recorded (0.25, R11-63): "confirmed" with a check command, "NOT
confirmed" without one, "FAILED and the promotion was forced past it" for a forced promotion. 0.24 said "the old
primary was fenced" in all three cases while the journal said `stonith-failed`.

Every check on a fenced server (each ship, each watchdog and boot run, every minute) enforces again: a container
that a person or dockerd started since is killed, and the state is read again. `standby.fenced` is sent when the
state becomes `confirmed`, `standby.fence_unconfirmed` when it is anything else. A server whose fence state cannot
be read (an unreadable `standby.json` or `fenced.json`, a check that raises) is treated as fenced: watchdog, boot and
deploy refuse with "the fence state cannot be determined". 0.23 answered "may write" in that case.

The lease is renewed with the boot-clock reading taken **before** the heartbeat is sent, never after rsync returns:
the standby starts counting no earlier than the heartbeat landed, so the primary's lease must start no later than
it left.

The standby counts the silence on its own `CLOCK_BOOTTIME` too (0.25, R11-57): its warm timer notes, every minute,
when the heartbeat last changed (`observed.json` beside the incoming folder: the standby's boot id and boot-clock
reading). The age promote uses is the shorter of the age by the primary's clock and the age by that note. A
heartbeat seen for the first time is seen now, whatever its own time says; after the standby itself restarted, only
the time since it started counts. Both make promote wait longer, never less. Before 0.25 the note was on the
standby's wall clock (a step forward shortened the wait by as much) and the first heartbeat was taken at its word (a
primary whose clock ran behind could be promoted over right after it renewed its lease): both found by
`tools/model/fencing_model.py`, which drives this code and the primary's lease through every order of ships, lost and
late heartbeats, reboots of either server, clock steps and promote attempts, and checks that the standby never
promotes while the primary's apps still run (`release/evidence/apex3/fencing_model-*.txt`). With `--freeze` it pauses
the primary's host as well, the limit stated above: that trace is expected.

On the standby, the promotion journal and `promote`'s answer say what the fence step saw, never only what is
configured:

| `fencing` | meaning |
|---|---|
| `stonith` | the fence command exited 0 and then the separate check command exited 0 |
| `stonith-unconfirmed` | the fence command exited 0 and no check command is set: the provider took the request, nothing read the result |
| `stonith-failed` | the fence command or its check failed and the promotion was forced past it |
| `lease` | no fence command; the old primary's own lease (see the limits above) |
| `none` | witness only |

A promotion forced past anything that would have stopped it (the silence the lease needs, the primary's names still
answered by this platform's edge, a failed fence) records each risk under `override` in the journal and sends
`standby.unsafe_override` once. The fence and check commands must be idempotent: an interrupted promotion runs them
again.

Not covered by these mechanisms, by design: writes a frozen primary makes in the seconds between resuming and its
next timer run; writes that reach the old primary through paths outside this platform (a client with a direct
connection to its database). Only the provider's fence (power or network) closes those.

## A promotion that stops half way

Each step of promote (revoke the key, the generation, each database, this server's own configuration kept aside,
configuration, state, each volume, the state repository, registry, archives, networks) is written to
`/var/lib/paas-standby/promote.journal.json` once it is done and checked. If promote stops (a lost SSH session, a
full disk, a failed copy), run it again: it resumes from the first step not done, never bumps the generation twice
and never takes the shipped configuration for this server's own. A database counts as promoted only once its
engine answers that it has left recovery; an engine that is gone before that is reported, not assumed.
`pctl standby status` shows the journal.

Promote first turns `paas-standby-warm.timer` off and holds its lock, and warm refuses once a promotion exists:
before 0.20 the timer started a recovering engine again on the promoted data, beside the service (two PostgreSQL
servers on one data folder).

## Limits

* Database writes since the last shipped segment are lost: PostgreSQL closes a segment within 60 s of a write
  (archive_timeout) and the next minutely shipment sends it, so up to about two minutes while anything is written;
  files in volumes since the last 15-minute copy. Promote replays every segment that arrived, also those that came
  after warm's last run (0.24, R11-28). `tools/dr/dr.py` measures it (docs/dr-test.md).
* A PostgreSQL service without point-in-time recovery, and a Supabase plane, are not kept warm: promote names them,
  and they come back from their nightly backups.
* One standby per primary; the standby does not serve while it is a standby.
* RPO and RTO are not measured on real separate servers yet: the two-daemon test proves correctness, not timings;
  the harness that measures them is ready (docs/dr-test.md).
* Proven between two Docker daemons and a real SSH hop in `tests/realistic/standby_e2e.py` (pairing, shipping,
  write-only key, warm replay, follow, refusals, promote with every row and the volume's files, links and owners;
  with `--standby-remap-base`, also between two daemons whose remapped ranges differ).
