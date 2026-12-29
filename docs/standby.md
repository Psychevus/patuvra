# Warm standby: a second server that takes over

Replicas and point-in-time recovery protect against a process or a mistake. A **warm standby** protects against
losing the machine: a second server, installed with the same version, that keeps up with this one and takes over in
minutes with at most about two minutes of database writes lost.

```
# on the primary
sudo pctl standby pair standby.example.org [--port 22]      # prints the line below and the standby's host key
sudo pctl service pitr main on                               # for every PostgreSQL service you want kept warm
# on the standby (a fresh install of the same version, with nothing deployed on it)
sudo pctl standby accept --primary-key 'ssh-ed25519 AAAA… paas-standby' --from 203.0.113.10
# on the primary
sudo pctl standby ship --force                               # then paas-standby-ship.timer every minute
# on the standby
sudo pctl standby status                                     # what arrived, how far each database follows
sudo pctl standby promote --plan                             # the steps and anything that blocks them
sudo pctl standby promote --confirm PROMOTE [--force]        # take over
```

## What travels, and how often

| What | How often | Why |
|---|---|---|
| Each PostgreSQL service's WAL archive and base backups (docs/pitr.md) | every minute, also while a large volume is on its way (up to 0.26 they waited for it) | the standby's engine replays it as it arrives |
| Volumes labelled for backup (app data), Valkey data, the local image registry | every 15 minutes | apps start on the standby with their files and the images built here |
| Directories of the server that apps were given (`[host_dirs]`) | every 15 minutes | the same apps need them; up to 0.26 they stayed behind without a word |
| The SQLite files of both that were written while they were copied | right after the copy | SQLite's own copy of each, whole, which takes the plain file's place in a takeover (below) |
| A list of facts: which volume has which labels, which images run here, which automation is on, the numbers of the platform's users | every 15 minutes | the takeover gives files to the standby's own users, fetches the images beforehand and switches the same automation on |
| `/etc/paas` (configuration, keys), the platform state (releases, active pointers, service records), the state repository of a standalone server | every 15 minutes, and within a minute of a new release, its image first | the standby starts exactly what runs here, and its databases never get far ahead of the code that wrote them |
| A heartbeat (the primary's time, version and what it shipped) | first, then every minute while the copies run, and at the end | the standby knows how fresh it is; promote refuses while it is fresh. Up to 0.25 it came last, after every copy: a primary busy shipping a large base backup looked dead |

Shipping is `rsync` over SSH (a small Debian comes without it: `apt install rsync` on both servers, `pair` and `accept` say when it is
missing) with a key of its own (`/etc/paas/keys/standby/`), the standby's host key pinned at
pairing (compare the fingerprint `pair` prints with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the
standby). On the standby that key may only **write into** `/var/lib/paas-standby/incoming`, only **from the
primary's address**: `restrict,from="…",command="rrsync -wo …"`. It cannot read anything back, run a command, open a
tunnel or write anywhere else; symlinks arrive defused (rrsync's munging) and are put back only at promote. A failed
or late copy is a Doctor finding on the primary (high for WAL and the heartbeat).

**The standby holds everything the primary holds**, keys included (it must, to take over): secure it like the primary.

**Files that are being written.** The apps and the stores go on while they are copied. A SQLite file that an app writes fifty times a
second was damaged in 14 of 15 such copies with a rollback journal, in 1 of 15 with a write-ahead log. So one that was written
meanwhile travels a second time, as SQLite itself copies it; one that lies still costs nothing more. When SQLite cannot copy it, the
last whole copy stays on the standby, the stream counts as failed and the doctor names the file. Valkey rewrites its log into new
files and does not start when one that its list names is missing: its files are taken as they are at one moment. Up to 0.26 all of these
were copied like photos, and nothing said so (R14-209). The files of any other database are not whole in such a copy: that belongs
in a [service](services.md).

What stays behind is named, never guessed at: `pctl standby status` lists a Supabase plane, a PostgreSQL service without
point-in-time recovery and every app volume that `[backup] volumes` leaves out, as "not covered".

## Warm, not cold

`paas-standby-warm.timer` (every minute, on the standby) keeps one recovering engine per
PostgreSQL service with PITR on: built once from the newest base backup, then fed every new WAL segment. It has no
network, a read-only root and the archive read-only; it answers read-only queries (`hot_standby`), so `pctl standby
status` can say how far it follows. A takeover does not restore anything: it ends recovery. One engine that cannot be
built or stopped following does not hold up the others, and is a finding (high) with the reason from its own log; one
that stands still although newer segments arrived is built again from the newest base backup by itself, and
`pctl standby warm --rebuild NAME` does it at once. The images that run on the primary are fetched here as well: a
registry that cannot be reached during the takeover then stops nothing.

Up to 0.26 this never worked on an installed server (only in the test that runs two Docker daemons as one user): the
copied base backup belonged to root and PostgreSQL could not read it, a folder left half made was taken for a warm one,
one database that failed stopped the ones after it, and nothing said so.

**When the primary's database is restored or made anew.** A logical `service restore` makes a brand-new cluster (a different
system identifier); an archive restore (`--to`) keeps the identifier but begins a new timeline. The warm engine following the
old one is then on data that no longer exists on the primary, and a takeover would lose everything written since. The standby
reads the base backup's system identifier and the running engine's timeline each minute: when either no longer matches what the
primary archives, it says so at once (`does NOT follow …restored or made anew there` / `…put back from its archive, and goes on
from there on a line of its own`), raises a **high** finding, **holds the takeover back**, and builds a fresh copy from the new
base by itself (never twice from the same one). Until this release it silently stayed on the old database. Seen between two
installed servers for a database made anew from a backup and for one put back from its archive.

`accept` switches on that timer, and two of the ordinary ones that a server without apps leaves off: the watchdog, which
sends a message again that did not get through, and the hourly audit, which sends the doctor's serious findings.

**Who tells you.** The standby sends its own notifications: `standby.primary_silent` when it has heard nothing for five
minutes, `standby.primary_back` when it hears it again. They go where the primary's go: its address arrives with the rest of
its configuration, from `platform.toml` or from Bridge. An address set on the standby itself (`sudo pctl notify --set URL`
there, docs/notifications.md) comes first. The takeover itself is never automatic: a person decides it.

What either server knows of the pair stands in its `pctl standby status`, in its doctor and in its Bridge: a copy that fails, a
database that does not follow, a primary that is silent, a standby that took over.

**Nothing of its own is made on the standby while it waits.** A takeover puts the primary's configuration, state and databases in the
place of what is there, so a deploy, `pctl service create` and `pctl setup --apply` are refused with that reason: make it on the primary,
it comes here by itself. Its Bridge, `pctl guide`, `pctl status` and `pctl situation` say what it waits for and when it last heard from
it, instead of inviting you to set it up (up to 0.26 they called it an empty new server).

## Promote

`pctl standby promote --confirm PROMOTE`:

1. refuses while the primary's heartbeat is younger than 3 minutes (two servers serving the same names split the
   data), unless `--force`; refuses when nothing has arrived or a database has no recovering engine. The age is
   the younger of two readings: the primary's own time stamp, and this server's record of when it last saw a new
   heartbeat, so a primary with a wrong clock does not look dead (or alive) by mistake;
2. asks the public names the primary serves (shipped in the heartbeat) over HTTPS; if any still answers with a
   Patuvra release header, the primary is serving through a path the standby cannot see, and promote refuses. When nothing
   answers, not even the internet itself, it is this server that may be cut off, and without a lease or a fence command
   (below) promote refuses too. `promote --plan` says on its first line how many names were asked and what came back.
   `--force` goes past both, and the promotion's record says so;
3. takes writing away from the primary's shipping key: all it still gets here is the answer that this server took over.
   The old primary asks every minute and before it starts anything at boot, and when it hears that answer it **stops
   itself** ("The standby took over: this server is fenced");
4. ends recovery on each engine (`pg_promote`): the engine's data becomes the service's data volume;
5. keeps this server's own `/etc/paas`, and the state repository its own first setup made, aside in
   `/var/lib/paas-standby-own-TIME`, then puts the shipped configuration, state, state repository, volumes and
   granted directories in place (symlinks as the primary had them, a SQLite file from its whole copy, every file given to
   the platform's users as they are numbered here); starts the image registry when one was shipped. Docker
   runs with userns-remap, so a container's uid N is host uid base+N, and the two servers' bases can differ (useradd
   gives the first ordinary user 100000, and dockremap the next range): the primary says its base with every
   heartbeat, and promote gives each restored volume's files this server's ids (0.24, R11-35). A primary before
   0.24 does not say; the plan then tells you to compare `/etc/subuid` on both servers. From here on Git is the primary's, from
   the commit it had applied last: up to 0.26 a standby that had been set up before it was paired refused every deploy from
   Git after the takeover, as if somebody had rewritten the history (R14-213);
6. turns archiving on again with a fresh archive, fetches images that are not here yet, makes the volumes no backup takes
   new and **empty** (it names each: the app starts, its data in there is only on the old primary), starts the services
   and the apps (`boot`), and takes a first base backup, so this server has a recovery window of its own from then on;
7. switches the automation on that the primary had (backups, watchdog, deploys). Direct HTTPS and a Cloudflare Tunnel are
   left to you: `next` prints the command for the one the primary used.

Then: `pctl reconcile`, let the visitors in, `pctl service restore NAME` for what comes from its nightly backup (it needs
a backup target outside the lost server), and **keep the old primary off**. One that comes back and
can reach this server stops by itself (step 3). One that is cut off from this server but not from the internet hears
nothing and keeps its own tunnel connection until a person stops it, or a fence command does (below).

Promote reports what it can prove, in four levels: **data** (every database left recovery, volumes in place),
**infrastructure** (registry, networks, services started), **applications** (every app's boot answered) and
**external** (DNS, tunnel and outside reachability: never verified by promote, always said so). It says "promoted"
only when applications are ready; otherwise it ends as "data promoted" with what failed, and running it again
finishes the rest. An engine that vanished before it left recovery is started again by promote itself (0.20 told
the operator to run `warm`, which refuses once a promotion exists), and no standby engine is ever started on a data
volume another container already mounts (two PostgreSQL servers on one data folder both accept writes).

## Fencing

One mechanism is always on, two are optional; `pctl standby status` shows the configured level (`stonith`, `lease`,
`none`); a promotion reports what its fence step actually saw (below).

* **The answer "I took over"** (0.26, always on): the promoted standby says so to the old primary's key, and the old
  primary, which asks every minute and before it starts anything at boot, stops its apps and services. A standby that is
  off, cannot be reached or refuses the key says nothing, and the primary goes on serving: up to 0.25 a standby that had
  been switched off could stop a healthy primary (DR-07). It guarantees nothing while the two cannot reach each other.

* **A fence command on the standby** (`pctl standby fence-command --run /usr/local/bin/fence-primary ARGS
  --check /usr/local/bin/primary-is-off ARGS`): promote runs it first, and a promotion whose fence command or check
  fails stops there (`--force` goes on and records that fencing was skipped). Use the provider's API to power the
  old primary off or detach its network: that is the only fencing that holds when the primary is alive but cut
  off. Executables must be absolute paths; they run with a minimal environment and a 3 minute limit.
* **A lease on the primary** (`pctl standby lease 600`), only for a server that must rather stop than write beside a
  standby it cannot see. **A standby that is off for longer than the lease stops this server too**: that is why it is off
  by default and not recommended. Every shipment that reaches the standby renews it, on
  `CLOCK_BOOTTIME` (immune to wall-clock jumps) and the boot id. When the lease runs out (the standby has not been
  reachable for that long), the primary fences itself: restart policies off, every app and stateful container
  stopped, a critical finding; boot, watchdog, deploys, scheduled jobs and backups refuse while fenced. The standby waits the lease plus a
  3 minute margin before it may promote without `--force`. `pctl standby unfence --confirm UNFENCE` lifts it, and only
  after a shipment has reached the standby again. When the standby is gone for good: `pctl standby unfence
  --standby-is-gone --confirm STANDBY-IS-GONE`, which turns the lease off as well. A primary whose standby answers that
  it took over is never lifted: this server's data is the older copy.

What fencing does not prove: a lease cannot stop a primary that is frozen (a paused VM) and resumes after the
standby promoted; Docker restarts containers with a restart policy when the daemon starts, before pctl's boot
runs. Exclusive write authority needs the fence command (power or network off, by the provider).

### What a fence record says (0.24)

A fence is never recorded as more than was seen. On the primary, `/var/lib/paas-standby/fenced.json` (up to
0.26 `/etc/paas/keys/standby/fenced.json`, which no timer could write: a primary whose standby had taken over went on
serving) has a `state`:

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

## After a takeover

The server that took over is a normal server from now on: `pctl standby status` says `PROMOTION done`, its own backups
run, and nothing of the old roles comes back by itself. It has **no standby** until you give it one. The way back is not
"the old primary again": it is a second pair with the roles exchanged.

1. **The old primary, when it can be started again.** Leave its network to the new one open: it asks before it starts
   anything, hears that it was replaced, and stops its apps, databases and Cloudflare Tunnel. It deploys nothing, runs
   no jobs and takes no backups (its older data would be the newest point in a shared repository). `pctl standby status`
   and the doctor there say "The standby took over: this server is fenced".
2. **Take out what never arrived.** The last writes before the loss, up to about two minutes, and the volumes that are
   "not covered" exist only there. A container of your own, without the platform's labels, is not stopped by the fence:

   ```
   IMG=$(docker inspect paas-svc-main --format '{{.Config.Image}}')
   docker run -d --rm --name look --network none -v paas-svc-main-data:/var/lib/postgresql/data "$IMG"
   docker exec -it look psql -U postgres            # compare, copy out what is missing on the new server
   docker stop look
   ```
3. **Make it the new standby.** It has to be installed anew: a server with a state of its own accepts no primary.

   ```
   # on the old primary, in the directory `pctl version` names (this deletes everything on that server, keys included)
   sudo host/uninstall.sh --purge-data
   sudo rm -rf /srv/git/state.git
   sudo ./install.sh                                # the same version as the server that serves now
   # on the server that serves now
   sudo pctl standby pair OLD-SERVER                # prints the line for the next command
   # on the old primary
   sudo pctl standby accept --primary-key '…' --from NEW-SERVER
   # on the server that serves now
   sudo pctl standby ship --force
   ```
   To have the first server serve again later, stop the other one and promote, like any takeover.
4. **What the takeover left on the new server.** `/var/lib/paas-standby/incoming` still holds the copy it was made from:
   the old primary's keys and data, and as much disk. Once you are content with what serves:
   `sudo rm -rf /var/lib/paas-standby/incoming`. The line `paas-standby-told` in root's `authorized_keys` is what
   tells the old primary that it was replaced: keep it until that server is installed anew or gone.

## When a server's address changes

The standby takes the primary's key from the one address it was accepted with. After a move the primary's doctor says "The standby
refuses this server: its address has changed", with both addresses and the `pctl standby accept` line to run on the standby; nothing
is lost, the copies go on from there. When it is the standby's address that changed: `sudo pctl standby pair NEW-ADDRESS` on the
primary. That turns a lease off, and says so: set it again once the standby answers.

## Ending a pair

When you want no standby any more, or another one:

```
# on the primary
sudo pctl standby unpair --confirm UNPAIR
# on the standby
sudo pctl standby unpair --confirm UNPAIR
```

On the primary it ends the copies, the lease and the key that could write on the standby; what its apps serve is not touched. It tells
the standby so with a last heartbeat: that server then says "The other server has ended this pair" and does not call the silence a loss.
On the standby it deletes the copy it holds, the primary's keys and data among it, the databases that followed, and the line in root's
`authorized_keys`. What is left is a server with nothing on it, for `pctl guide` or for another `pctl standby accept`.

It refuses where it would do harm: on a primary whose standby answers that it took over, or that is fenced (`pctl standby unfence`
first); on a standby that has heard nothing for more than five minutes, because its copy may be the newest one there is (`--force` when
you know that it is not needed). When the standby is gone, `unpair` on the primary is enough, and it says that nobody answered: be sure
that that server is really off, because one that took over meanwhile serves the same names.

## Upgrades

Upgrade the standby first, then the primary: a release reads what every one before it wrote; the other way round is promised for one
step only, and not always (the upgrade says so).
In between, or when it was forgotten, the standby's status, its doctor and `promote --plan` say which release runs where. The
copies go on during both upgrades; the standby's waits up to two minutes for a pass that is running.

## Limits

* Database writes since the last shipped segment are lost: PostgreSQL closes a segment within 60 s of a write
  (archive_timeout) and the next minutely shipment sends it, so up to about two minutes while anything is written, longer
  while one of them, with a new base backup of its own, is itself on its way;
  files in volumes since the last 15-minute copy. Promote replays every segment that arrived, also those that came
  after warm's last run (0.24, R11-28). `tools/dr/dr.py` measures it (docs/dr-test.md).
* A PostgreSQL service without point-in-time recovery, and a Supabase plane, are not kept warm: promote names them,
  and they come back from their nightly backups.
* One standby per primary; the standby serves nothing while it is a standby, and nothing of its own is made on it.
* Tried between two installed servers that were systemd containers of one machine (0.27): the primary was cut off while its
  apps were written to, the standby took over, the old primary was started again, stopped itself, was purged, installed
  anew and became the standby, and that one took over in its turn. The second takeover, with six apps, two databases, Valkey, a
  Supabase plane's files and a granted directory, took 65 seconds from the command to the last app, and the writes of the
  last 59 seconds before the loss were not there (`release/evidence/review16/standby.txt`).
* RPO and RTO are **not** measured on two separate machines yet; the harness that measures them is ready (docs/dr-test.md).
* The parts are proven between two Docker daemons and a real SSH hop in `tests/realistic/standby_e2e.py` (pairing, shipping,
  write-only key, warm replay, follow, refusals, promote with every row and the volume's files, links and owners;
  with `--standby-remap-base`, also between two daemons whose remapped ranges differ).
