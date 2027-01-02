# The release gate

A release is published only when it has been proved on real machines. Unit tests run everywhere and say little
about installing on a new server, living through a Docker restart or upgrading a server that is in use; those need
virtual machines with KVM. `poc/release-gate.sh` runs all of them on fresh VMs against one exact tree and writes
the outcome to `release/evidence/<version>.json`. `PAAS_RELEASE=1 python3 -m unittest tests/unit/test_publication.py`
fails unless that file proves this very tree (`tools/release/evidence.py check`).

## What it proves

| Suite | On | What |
|---|---|---|
| `install-ubuntu`, `install-debian` | a fresh Ubuntu 24.04 / Debian 12 VM | the installer, standalone setup, a first app from a signed commit, direct HTTPS, ready-made apps, builds in a container and in the build VM (nested KVM), upgrades between signed releases (a stranger's tag refused, health failure goes back), alerts, every realistic test placed on the host (below), unit tests on the host, uninstall beside somebody else's Compose project, the installer again on the data that stayed, uninstall with the data (`poc/install-test-guest.sh`) |
| `acceptance-ubuntu`, `acceptance-debian` | a second fresh VM | T01-T47 (`tests/acceptance/run.sh`): isolation between apps, secrets never on disk, volume loss restored from backup, crash consistency, stateful services with restore drills, the console's privilege split, a front that lies about a request's origin, a rollback held on a changed schema |
| `faults-ubuntu`, `faults-debian` | the acceptance VM | the fault matrix (`tests/reliability/matrix.py`): a Docker restart, a containerd restart, release switches and network reconnects lose no request through the proxy; while Docker is stopped for 20 s the proxy loses nothing and apps serve again once it is back (an app that logs to stdout pauses when its 64 KB log pipe is full: a documented limit of Docker's live-restore); a crashed, stopped, renumbered or restarted app and a restarted proxy serve again within 90 s |
| `reboot-ubuntu`, `reboot-debian` | the acceptance VM | after a reboot every app serves again with its secrets (`poc/reboot-test.sh`) |
| `realistic-ubuntu` | the acceptance VM | after the reboot: an app launched through Bridge's wizard in a real browser, its release switched under live traffic (streams, SSE, WebSockets, slow requests), the timers against live workloads (`poc/realistic.sh`), the vault end to end (`vault.sh`) and private access over WireGuard (`private_access.sh`) |
| `upgrade` | a third fresh VM | the previous release installed and in use (a web app, an app with a 20,000-row PostgreSQL database), upgraded to this tree while both apps are requested continuously: no failed request (a connection that the proxy closes without an answer, as it can in the instant of a reload, is asked once more like cloudflared does; it has to be within a second of a reload in the proxy's own log, and the step says how many there were, [architecture.md](architecture.md)), data and apps unchanged, the doctor with nothing high but that this server's database has no backup, by the new release's own rules from its first answer on (R14-227), and nothing of medium or more the previous release did not report (R11-46), the console broker reaching host control as its own user (R11-47), a deploy afterwards records the database, and five deploys and the timers at rest take no more than 15 % more time than the previous release took on that server just before. Before it, the same upgrade is made to fail and goes back by itself to the previous release, every module and unit and `/etc/paas` byte for byte as before; after it, the days after (`poc/day2-guest.py`: a person's rollback holds, an image staging rejected never reaches production, a crash loop over data that cannot be compared waits, a manifest that cannot be read keeps its previews, a backup with a part missing says so and a full Valkey survives it, the backup after a point-in-time replace is whole); then an upgrade to a changed later release is cut off half way and run again, once failing (it goes back to the release before the first try) and once to its end (`poc/upgrade-test-guest.sh`) |
| `upgrade-debian` | a fresh Debian 12 VM | the same steps as `upgrade` (since 0.27): another Python, systemd and packaging of Docker under the same upgrade, the same kills and the same power cuts |
| `lost-server`, `lost-server-debian` | a fresh Ubuntu 24.04 / Debian 12 VM | a server in use (SQLite and PostgreSQL written to while they are backed up, a stopped database, images built there) is lost with everything on it, and a new one with other user numbers gets all of it back with one command from its recovery kit and its backups, also when that command is cut off half way; then it deploys, goes back a release and is backed up as before (`poc/lost-server-guest.sh`) |

`tools/release/evidence.py check` judges every suite from its fields (0.25, R11-64): the steps each suite must pass
are listed in `release/gate-suites.json` (a step's identity is its name without parenthesised values, its first
word, or its name up to " - "; a list there is a reviewed change); counts are integers that agree with the names
recorded (a skip count with no skip named fails, so does a failure count); a step that passed twice counts once; a
suite the gate does not run is named. 0.24 accepted an installation suite cut to one passing step.

Since 0.26 (evidence format 3) the evidence also holds:

- **what the suites ran on**: each guest's image, kernel, Docker, containerd, runc, Compose, Python and systemd. Docker
  comes unpinned from its repository, so the same tree may be proved on other software a month later, and the evidence
  says which it was;
- **the logs**: every suite's log is kept in `release/evidence/<version>/` and `check` counts its digest again;
- **how much each realistic test checked**: the manifest says how many checks a test makes, and a test that made fewer
  did not pass;
- **modes**: the digest of the tree covers each file's executable bit.

Since 0.28 (evidence format 4, after an outside review of 0.27.0) nothing in it is taken at its word:

- **what has to be measured is a list**: `release/gate-suites.json` names each measurement (`footprint-debian`,
  `pitr-ubuntu`, sixteen in all) with its machine. One that is missing is named and refuses the evidence, when it is sealed
  and at every check; the gate also says at once which file a machine did not bring back;
- **budgets are judged again**: `tools/release/measured.py` works every figure out from the lines it was made of (the median
  of the deploys, the share of a core of the timers) and holds it against the budget files of the tree. A figure over its
  limit fails, whatever its verdict says, and a verdict that does not follow from the figures fails as well;
- **each machine has to be the one its name says**: system, version and processor are in the same list, and a measurement
  has to come from the kernel, the Python and the Docker its machine ran;
- **one test on one machine has one result**. A second try is numbered by `tests/realistic/run_gate.py`, the first one is
  kept beside it (`attempts`), and a test that passed only the second time did not pass;
- **every field has its shape**: a count that is a text, a record that does not say which suite it is of, a name that is twice in
  one table: each is a problem with its address, and never a traceback.

Which format a tree needs is written in the tree itself. The evidence of 0.26 and 0.27 is still judged by the rules it was
sealed by, and no sealed file was changed.

It cannot prove that nobody wrote it by hand. Behind it stand the release key's signature and that anybody with KVM and
the previous release can run the gate again.

### The unit suite

The unit suite runs on both guests, and in CI on every push, through `tools/unittest_clean.py --env guest|ci`: as root,
like `pctl` itself. CI runs it a second time as an ordinary user (`--env user`), so that a developer who runs it without
sudo sees a fault only where there is one. What cannot be tried without root says so in its own skip ("needs root: ..."),
and the list below names each of those tests; the runs as root do not skip them. A pass needs more than exit code 0:

- `release/expected-skips.json` lists, for each environment, which tests may be skipped, how many of them (or by name),
  and what covers them instead. A skip that is not in the list fails the run (before 0.26, 2,050 skipped tests would have been a
  pass);
- a test finds only those environment variables that are the same on every machine, so that one which needs a
  developer's token fails there and not hours into a gate;
- `release/text-tests.json` lists the tests that run nothing of the platform and only read its text (reviewed lists,
  unit files, documents). A new one has to be added there by hand, so that no text comparison passes for a proof of
  behaviour, and one that runs something now has to go. Those that stand for something the platform does (`run_elsewhere`:
  what a unit may, what sudo passes on) name the gate's steps in which it is done;
- a test leaves the server it runs on alone: one that writes or removes a file of the system or of the installed platform,
  or has systemd or Docker change something, fails the run by name. What a script does that a test starts is not seen;
- no `ResourceWarning` that `release/resource-warnings.json` does not name.

Whether the tests would notice an error at all is measured with `tools/mutation/run.py`: it puts one deliberate error
after another into the code that decides about releases, data and recovery (`tools/mutation/mutants.py`) and says which
test noticed. Run it when that code or its tests change.

Before any VM starts, the gate runs `tools/register.py check`: the engineering register
([register.md](register.md)) must list every item the previous commit's register listed, and every "verified" item
must point at evidence in the tree.

### The realistic tests

Every file in `tests/realistic/` has a place in `tests/realistic/manifest.json`, or the reason it has none
(`python3 -I tests/realistic/run_gate.py --check`, also a unit test):

- **host**: a step of its own in the install test (`realistic: <name>`), on Ubuntu 24.04 and on Debian 12, against
  the installed host's real systemd, journald, cgroup v2 and its own dockerd (userns-remap, no inter-container
  traffic on the default bridge). The adversarial harnesses (a taken-over broker against root's Compose paths, git,
  the build tree, backups, the vault), the Docker guard, PITR, cloning, export, jobs, canaries, replicas, the
  registry fence, the journal witnesses and the TLS key exchange. The gate holds the server's own timers meanwhile; a
  test of what a timer does by itself names it in the manifest (`timers`), and that one runs while the test does.
- **poc**: on the acceptance VM after the reboot (the seeded apps, backups and timers are there).
- **none**: `standby_e2e.py` (it stands the standby up as a second dockerd on the same machine, which would rewrite
  the installed platform's networks; the two-host test X-STANDBY-2HOST replaces it) and `recipe_builds.py` (it
  needs every recipe's lockfile tool on the machine; the install test's two build paths build and deploy a real app).

`tests/realistic/run_gate.py` runs each one with its timeout (its whole process group is stopped when it runs
over) and judges it: a test passes only when it exits 0, printed at least one line of JSON, no line says
`"ok": false` and none says it skipped. A test that could not look is not a test that found nothing:
`switch_test.py` always exits 0 and only says `"ok": false`, and until 0.23 nothing read that. Each result goes to
a `realistic.jsonl` of its machine (`host-ubuntu`, `host-debian`, `poc-ubuntu`); the gate seals the three files into
the evidence under `realistic`, and `evidence.py check` refuses evidence in which a test the tree's manifest places
on a machine did not run there or failed there even once. Results of earlier rounds, run by hand on a sandbox with
real Docker, stay under `release/evidence/review<N>/` and `release/evidence/apex3/`.

What it does not prove, and where that is covered instead:

- A restore on a machine that has never seen the server (`poc/backup-drill.sh`): it needs a real backup target
  and runs on a live installation as part of operating it; Bridge's readiness check shows when it last passed.
- The Docker upgrade of the maintenance window (`faults.py docker-upgrade`): it needs a pending Docker update,
  which a fresh VM does not have. Run it with `matrix.py --only docker-upgrade` when one is pending.
- Behaviour on hardware and providers other than the gate host. That is what the beta programme is for
  ([beta.md](beta.md)).

## Running it

On a host with KVM (nested KVM in a VPS works), as root, from an exported copy of the commit to release:

```bash
git archive vX.Y.Z | gzip > /root/previous.tgz               # the previous public release: the upgrade starts from it
git archive <commit> | tar -x -C /root/gate-tree && cd /root/gate-tree
sudo poc/release-gate.sh --previous /root/previous.tgz        # about six hours
```

Each group boots its own VM (4 GB, 2 vCPU, IPv4 only whatever the host has, SSH on 127.0.0.1:47222, its own firewall table), destroys it afterwards
and keeps the logs in `/var/log/paas-release-gate/<version>-<digest>/`. On a server that also runs its own apps it
waits while one of them is being built (the build VM needs the memory) and never touches the build VM, its ports
or the apps. It needs about 5.6 GB of free memory and 25 GB of disk.

`--only GROUP` runs one group (`ubuntu`, `debian`, `upgrade`, `upgrade-debian`, `lost-server`, `lost-server-debian`). What each
group found is kept by the digest of the tree, so the groups of one tree can run one by one, in any order: the run after
which none is missing seals the evidence, if all of them passed.

Commit `release/evidence/<version>.json` and the logs in `release/evidence/<version>/` with the release. The file is bound to the tree by a digest of every
file except itself: change anything afterwards, even a comment, and the gate has to run again. It records the kind
of host (kernel, CPUs, memory) and never its name or address.

The ways from older releases (`release/upgrades.json`, docs/upgrade.md) are gone with the same tree, in a VM each. Go them first: the seal asks for
them, so the gate looks for them before it starts its first machine, names each one that is missing or of another tree, and stops. `--ways-later` begins
all the same, for whoever goes them beside it (`--only` says it and goes on):

```bash
sudo PAAS_UPGRADE_PART=path poc/install-test.sh --upgrade-from /root/patuvra-0.25.0.tgz       # there and back, about 15 minutes
tools/release/upgrades.py add result.json           # upgrade/result.json of its logs: becomes the evidence of that way and a line of the page
```

A way that names another system under `also` is gone there too (`PAAS_POC_OS=debian12`); `add` puts each result where its own system belongs. Go all of them with one tree and
add them then: docs/upgrade.md is part of the tree, and `add` says so when a way changed it (another system; not another day).

`evidence.py check` refuses a release whose page names a way without evidence, or with evidence of another tree, and one that says the gate came
from another release than it did.

After the evidence is there, and before it is committed, write down what it settles. The register is part of the tree that was sealed, so it
still says of its own gate that it is open:

```bash
python3 tools/register.py status --out release/evidence/<version>/status.md       # exit 1, and it says why, when the evidence is not of this commit
```
