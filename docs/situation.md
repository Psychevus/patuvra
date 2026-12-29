# Situation: the six questions

`pctl situation` (CLI and MCP tool `situation`), `GET /api/situation`, and Bridge > **Situation**
(`g w`; the overview's first line links to it) all answer the same six questions:

1. What changed?
2. Why did it happen?
3. What is affected?
4. What could fail next?
5. What should I do?
6. Can I recover?

Source: `pctl/situation.py`, stdlib only, deterministic. It needs no language model and contacts no
external service. Every statement comes from a fact the platform already records:
* its own events;
* the package manager's log;
* boot facts (`state/boot.json`) and the network probe (`state/network.json`);
* the external watch;
* backup, drill and restore-test records;
* app and service state;
* `sshd -T`.

## Four ideas
**Dependency graph with time.** Each component lists what it needs and *when* it needs it:
* `serving`: right now;
* `on_restart`: the next time it starts;
* `on_deploy`: the next deploy;
* `on_recovery`: a restore.

Edges that are alternatives form a group, for example IPv4 *or* IPv6 for the tunnel's egress. A group
is lost only when all of its members are lost. A failure's blast radius is a walk downstream: what stops
now, and what waits for the next restart or deploy.
* Only failures (`down`) propagate. A degraded component (a disk at 92 %) still works; it shows what
  it *would* take with it as "at risk".
* Failures propagate together: with IPv4 and IPv6 both down, the tunnel is lost although neither alone
  takes it. Each failure is credited with what it adds given the others.
* The way out and the way in are two things. The network probe tests outbound HTTPS, and what hangs on its answer is what
  this server fetches (Git, images, updates, off-site backups). SSH and direct visitors hang on the address itself. A tunnel
  that is seen connected has its way out, whatever the probe says.
* What-if scenarios and tripwires are evaluated on top of what is already down, so "keeps serving"
  never lists an app that is already down.
* Facts that could not be read (app state when the container engine is down, backup state, network
  state) are reported as such. They are never guessed: missing backup facts give "backup state could not
  be read", not "backups exist only on this server". Components hosted elsewhere that the platform watches
(`watch_hosts`) appear as *sites*. They are never blamed on changes here. A down site gets one action per
kind of problem (restore it where it is hosted; give it a DNS record), unless the owner recorded a plan
for it in platform.toml:

```toml
[platform.watch_plans]
"www.example.org" = "host it on this server (the old provider is not coming back)"
```

Then the plan is the action, for every host that shares it, and doctor repeats it on the site's finding.
The generic advice would tell the owner to do what they have decided against.

**Change ledger.** These sources each become one change mapped to the components it touched:
* deploys, rollbacks and removals;
* service lifecycle;
* network changes (naming the fields that differed);
* operator confirmations;
* boots;
* package upgrades, folded per apt run (kernel, GRUB, systemd → boot path; Docker → container engine;
  OpenSSH → SSH; firewall tools → host network; restic/age → backups; everything else → operating
  system).

For display, repeated changes of one kind on one component within an hour of the first fold into one
entry with a count, and a service created and deleted again within six hours (a test or a benchmark)
is one entry, "temporary service X (lived 7 min)". Proof debt and suspects always use the unfolded ledger. Signals such as "network
degraded" are not changes.

**Why: suspects, graded, and the rest cleared.** For each affected component, the suspects are the
changes upstream of it in the graph in the two days before the onset. They are ranked by graph
distance, then time.
* The onset is the first failure event since the component's last success (`watchdog.giveup`,
  `deploy.failed`, `boot.app_failed`, `external.down`, `backup.failed`, `service.failed`, `network.degraded`). Without one,
  the onset is "now" and Bridge says so.
* Only edges that matter to a running system count: `serving` edges, and `on_restart` edges for changes
  made before the last boot (a kernel upgrade matters once it has booted). Recovery-time and deploy-time
  edges never explain an outage.
* With nothing in the window, the last upstream change is named, with low confidence. Each gets a confidence grade:
* **high**: adjacent, within an hour;
* **medium**: within two hops and 12 hours;
* **low**: everything else.

The grade says how near a change is, in the graph and in time. It is not a proof that the change did it, and the
headline does not say so: it names the change to look at first.

Changes in the same window that are not upstream are counted as *cleared*, with examples, so nobody
re-checks them. With no suspect, the answer says so: look outside (provider, network, dependency).

**Proof debt.** Every recovery claim rests on a proof, and a proof is only as good as what changed
since:
| Question | Proof | Debt |
|---|---|---|
| Will the next reboot come back? | the last successful boot | boot-relevant changes since (packages, network, SSH, tunnel) |
| Can `<service>` be restored? | the last successful drill | deploys of the apps bound to it since (schemas move) |
| Can everything be rebuilt if this server is lost? | the clean-machine drill | the backup target and key escrow |

Bridge draws each as a line from the proof to now, with a tick per change since.

## Tripwires (what could fail next)
A tripwire is a condition that is harmless now but turns an ordinary event into an incident. Each one
names its trigger, its consequence (from the graph), and how to disarm it:
| Tripwire | Trigger |
|---|---|
| a reboot is pending for packages this machine has never booted | reboot |
| boot software changed since the last boot | reboot |
| the bootloader is not refreshed by updates (`bootpath`) | a partitioning change or GRUB update |
| a restore is unproven, older than 30 days, or 3+ deploys behind | a restore |
| backups exist only on this server | loss of this server |
| backup keys exist only on this server | loss of this server |
| backup state could not be read | any loss of data |
| dependencies reachable over one address family only (information, no action) | loss of that family |
| the disk fills within 60 days at the 7-day trend | time |
| root's only way in is the password | the password stops working |

## What-if
Each scenario walks the graph and reports three things: what stops now, what waits (it will fail on
the next deploy, restart or restore), and which apps keep serving. The scenarios are: IPv4 lost, IPv6
lost, Cloudflare unreachable, GitHub unreachable, the container engine stops, the disk fills.

## Privileges and freshness
Collecting needs root (the disk, `sshd -T`). The broker never computes this; it reads the cache (CHANGELOG.md, 0.9.1).
Privileged runs write `run/cache/situation.json`:
* the metrics timer refreshes it at most every 5 minutes;
* `pctl situation` as root refreshes it immediately.

The broker serves the cache up to 15 minutes old, else "pending". Collecting takes about 0.7 s on a server with six apps.

## Limits (known, deliberate)
* Suspects are correlation in the graph and in time, not proof. The grade says how much to trust a
  suspect.
* The graph knows what the platform manages. A dependency an app calls that is not bound or probed is
  invisible. The network probe's dependency list is the place to add it.
* Package changes come from `/var/log/dpkg.log` and its rotations (about 40 days).
