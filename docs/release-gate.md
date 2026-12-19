# The release gate

A release is published only when it has been proved on real machines. Unit tests run everywhere and say little
about installing on a new server, living through a Docker restart or upgrading a server that is in use; those need
virtual machines with KVM. `poc/release-gate.sh` runs all of them on fresh VMs against one exact tree and writes
the outcome to `release/evidence/<version>.json`. `PAAS_RELEASE=1 python3 -m unittest tests/unit/test_publication.py`
fails unless that file proves this very tree (`tools/release/evidence.py check`).

## What it proves

| Suite | On | What |
|---|---|---|
| `install-ubuntu`, `install-debian` | a fresh Ubuntu 24.04 / Debian 12 VM | the installer, standalone setup, a first app from a signed commit, direct HTTPS, ready-made apps, builds in a container and in the build VM (nested KVM), upgrades between signed releases (a stranger's tag refused, health failure goes back), alerts, every realistic test placed on the host (below), unit tests on the host, uninstall (`poc/install-test-guest.sh`) |
| `acceptance-ubuntu`, `acceptance-debian` | a second fresh VM | T01-T43 (`tests/acceptance/run.sh`): isolation between apps, secrets never on disk, volume loss restored from backup, crash consistency, stateful services with restore drills, the console's privilege split, a front that lies about a request's origin, a rollback held on a changed schema |
| `faults-ubuntu` | the acceptance VM | the fault matrix (`tests/reliability/matrix.py`): a Docker restart, a containerd restart, release switches and network reconnects lose no request through the proxy; while Docker is stopped for 20 s the proxy loses nothing and apps serve again once it is back (an app that logs to stdout pauses when its 64 KB log pipe is full: a documented limit of Docker's live-restore); a crashed, stopped, renumbered or restarted app and a restarted proxy serve again within 90 s |
| `reboot-ubuntu` | the acceptance VM | after a reboot every app serves again with its secrets (`poc/reboot-test.sh`) |
| `realistic-ubuntu` | the acceptance VM | after the reboot: an app launched through Bridge's wizard in a real browser, its release switched under live traffic (streams, SSE, WebSockets, slow requests), the timers against live workloads (`poc/realistic.sh`), the vault end to end (`vault.sh`) and private access over WireGuard (`private_access.sh`) |
| `upgrade` | a third fresh VM | the previous release installed and in use (a web app, an app with a 20,000-row PostgreSQL database), upgraded to this tree while both apps are requested continuously: no failed request, data and apps unchanged, the doctor with nothing high and nothing of medium or more the previous release did not report (R11-46), the console broker reaching host control as its own user (R11-47), a deploy afterwards records the database; then a failed upgrade goes back by itself with `/etc/paas` byte for byte as before (`poc/upgrade-test-guest.sh`) |

`tools/release/evidence.py check` judges every suite from its fields (0.25, R11-64): the steps each suite must pass
are listed in `release/gate-suites.json` (a step's identity is its name without parenthesised values, its first
word, or its name up to " - "; a list there is a reviewed change); counts are integers that agree with the names
recorded (a skip count with no skip named fails, so does a failure count); a step that passed twice counts once; a
suite the gate does not run is named. 0.24 accepted an installation suite cut to one passing step.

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
  registry fence, the journal witnesses and the TLS key exchange.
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
git archive v0.16.4 | gzip > /root/previous.tgz              # the previous public release
git archive <commit> | tar -x -C /root/gate-tree && cd /root/gate-tree
sudo poc/release-gate.sh --previous /root/previous.tgz        # 60-90 min before 0.23; the realistic tests add more
```

Each group boots its own VM (4 GB, 2 vCPU, SSH on 127.0.0.1:47222, its own firewall table), destroys it afterwards
and keeps the logs in `/var/log/paas-release-gate/<version>-<digest>/`. On a server that also runs its own apps it
waits while one of them is being built (the build VM needs the memory) and never touches the build VM, its ports
or the apps. It needs about 5.6 GB of free memory and 14 GB of disk.

Commit `release/evidence/<version>.json` with the release. The file is bound to the tree by a digest of every
file except itself: change anything afterwards, even a comment, and the gate has to run again. It records the kind
of host (kernel, CPUs, memory) and never its name or address.
