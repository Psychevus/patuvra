# Brief for an independent security review

This page is for the people who review Patuvra's trusted core from outside the project (X-AUDIT in the
[register](register.md)). It says what to look at, which adversaries to assume, what is already known, how to rebuild
the disposable machines the project tests on and rerun every adversarial test, and what we ask back. Nothing here is
a result: every review so far (Reviews #1 to #14 in the [threat model](threat-model.md)) was done by the people
building the platform. No independent review has been done yet.

## What we ask

1. Look for a path from any untrusted component below to unrestricted root on the host, to another app's secrets
   or data, to the backups (read, write or delete), or to code the release keys did not sign being installed.
2. For each finding: what the adversary must hold first, what they gain, a reproduction on a disposable machine
   (never a production server), and a severity on the scale below. We reproduce it on the release it names, fix it
   with a test that fails there and credit you, unless you prefer not to be named.
3. Tell us where the known residuals ([register.md](register.md), the "Residual" column) are worse than they say.
   A residual we already list is not a new finding; showing that it reaches further than stated is.
4. With your consent, we publish your report or its summary with the release that fixes what it found.

Severity, as the threat model uses it: **critical**, reached from outside the host or from an app container with no
other foothold; **high**, from one of the footholds below to root, to another app's secrets, or to a forged backup
or release; **medium**, the same with a second condition the adversary does not control (an operator's action, a
failure that has to happen), or a foothold's reach widened without reaching root; **low**, cost or confusion without
gaining anything (exhaustion, a misleading status).

## The adversaries

Assume each of these, one at a time, in this order of interest:

| Foothold | What it holds | Where it is enforced |
|---|---|---|
| The console broker taken over (Bridge's backend, `paas-console-broker`) | code execution as `paas-broker`, no capability, the files `pctl broker-access` gives it by ACL, the host control and Docker guard sockets | `pctl/brokeraccess.py` (the ACL plan), `pctl/hostctl.py`, `pctl/dockerguard.py`, `host/systemd/paas-console-broker.service` |
| An app container | code execution inside one app's container (userns-remapped, no capability, read-only root, its own network) | the policy in `pctl/manifest.py` (`check_policy`), the Docker guard's floor, the proxy's routes |
| The build VM's guest | root inside the build VM that turns an app's repository into an image | `pctl/builder.py` (what root reads back: the image archive, QEMU's monitor) |
| The image intake | code execution as `paas-intake`, the service CI uploads to over the internet: its own directory with the images root has not taken yet, the tokens of past uploads | `pctl/uploads.py` and `pctl/outbox.py` (what root takes from it), `pctl/regfence.py` (no way into the image registry), `host/systemd/paas-intake.service` |
| The parser of a repository | code execution as the transient user that reads an app's repository when it is added | `pctl/onboarding.py`, its transient unit |
| Whoever controls a repository the server fetches | the platform's own repository or a mirror (tags can be moved or removed, not signed), or an app's state repository without the signing key | `host/upgrade.sh`, `get.sh`, signed-commit checks in reconcile |
| An AI client | a read or deploy session through MCP or the CLI | `pctl/roles.py`, the remote MCP endpoint (OAuth in Bridge) |

Out of scope: root itself and the owner's own keys; the kernel, Docker Engine, Caddy and Cloudflare as software (their
configuration by the platform is in scope); the apps' own code.

## The trusted core

Everything that runs as root, and what it reads that others write:

- `pctl` (Python 3.11 or newer, standard library only; `pctl/`, about 65,000 lines in 170 modules, none over 2,500): the CLI
  and every root timer (reconcile, autodeploy, watchdog, boot, jobs, metrics, audit, backup, vault, standby,
  registry fence), and Bridge's changes, which run as root units (`pctl/rootcall.py`).
- `paas-hostctl` (`pctl/hostctl.py`): the one way the broker reaches systemd, with a fixed list of shapes.
- The Docker guard (`pctl/dockerguard.py`): every container request of the platform passes it before dockerd.
- The log relay (`pctl/logrelay.py`, since 0.28): every byte a container writes to stdout or stderr passes it on the way into the journal.
- The installer and upgrade (`install.sh`, `host/*.sh`, `get.sh`) and the systemd units (`host/systemd/`).
- `pctl/safefs.py`: root's reads and writes below the trees others write (no links followed, bounded parse cost);
  `tests/unit/test_no_raw_reads.py`, `test_no_raw_opens.py` and `test_record_parse_cost.py` list every exception.

Where the project itself thinks the weak points are (each is in the register, with what was measured):

- The Docker guard allows a non-privileged `exec`, so the broker reaches an app's secret values through the exec's
  environment (R4-1's residual); the window between a container's create and its start (R8-3).
- Root hands paths below the broker's trees to subprocesses (`age -d`, `git`, `tar`), which follow links; only
  Python's own reads and writes are checked by a test (R11-12's residual).
- Root's units have a home of their own; four of the tools they run were run against a planted home, the other 37
  are covered by the home only (B-ENV).
- The backups' own key, in a file only root reads, can delete what no lock covers; what Bridge shows of the backups is a copy
  the broker can write (B-BACKUP).
- A mirror can hold back newer releases (freeze); `get.sh` is trusted as fetched over HTTPS (B-INSTALL).
- A standby takes over on a lease: a primary that was frozen (not stopped) and resumes can write for a moment, unless the
  provider's own switch is used to turn it off. This has not been tried on two real servers yet (R8-10).

## Rebuilding the disposable machines

Everything runs on machines made for the test and thrown away after it. Never on a server that runs anything else.

**The whole gate, one command.** On a host with KVM (nested KVM in a rented server works; about 5.6 GB of free
memory and 25 GB of disk), as root, from an exported copy of the release:

```bash
git clone https://github.com/Psychevus/patuvra && cd patuvra && git checkout vX.Y.Z
git -c gpg.ssh.allowedSignersFile=release-signers verify-tag vX.Y.Z
git archive vPREVIOUS | gzip > /root/previous.tgz
git archive vX.Y.Z | tar -x -C /root/gate-tree && cd /root/gate-tree
sudo poc/release-gate.sh --previous /root/previous.tgz
```

It boots fresh Ubuntu 24.04 and Debian 12 VMs, installs the platform on each, runs every adversarial test that needs
a real host on the installed machine (among them the broker taken over against root's Compose paths, git, the build tree,
backups, the vault, the Docker guard, the registry fence, the broker's own user: `tests/realistic/manifest.json`
places each), the acceptance suite (T01-T47), the fault matrix, a reboot and an upgrade, and destroys the VMs. Logs
stay in `/var/log/paas-release-gate/<version>-<digest>/`; the outcome is `release/evidence/<version>.json`, which
`python3 -I tools/release/evidence.py check` verifies against the tree ([release-gate.md](release-gate.md)).

**One installed VM, to work by hand.** Install on a fresh Ubuntu 24.04 VM ([install.md](install.md)), then:

```bash
sudo python3 -I tests/realistic/run_gate.py --needs host     # installs what the tests need (strace, pwsh, ...)
sudo python3 -I tests/realistic/run_gate.py --list host      # the adversarial and end-to-end tests of the host
sudo python3 -I tests/realistic/run_gate.py --one broker_user_e2e.py --out /root/runs
sudo python3 -I tests/realistic/run_gate.py --all host --out /root/runs
```

The acceptance suite (T01-T47, `tests/acceptance/run.sh`) needs the seeded proof-of-concept VM the gate builds
(`poc/seed.sh` and its images); run it through the gate.

A test passes only when it exits 0 and every JSON line it prints says it looked and found nothing wrong; one that
could not look counts as failed.

**The unit suite**, which includes every regression test of Reviews #8 to #14 (each fails on the release before its
fix): `sudo python3 -m unittest discover -s tests/unit` on a machine with git, ssh-keygen, curl, ufw, rsync and strace
(about ten minutes). Some tests need root; they say so when skipped.

**Old releases**, to see a finding on the code it was found in: every signed tag stays in the repository, and each
finding names the commit it was reproduced on (`release/evidence/review*/`, `release/evidence/apex3/`).

## Rules of engagement

- Disposable machines only. Nothing against psychevus.com, the project's servers or any server you do not own.
- Report privately (SECURITY.md): GitHub private vulnerability reporting, or security@psychevus.com.
- Give us 90 days, or until a fix is released, before publishing details.
- Leave out real domains, addresses and secrets from reports; the test machines have none worth keeping.

## Where to start reading

[architecture.md](architecture.md) (components, who may do what), [threat-model.md](threat-model.md) (every review
and finding), [register.md](register.md) (every open item and residual), [docker-guard.md](docker-guard.md),
[release-keys.md](release-keys.md), [release-gate.md](release-gate.md).
