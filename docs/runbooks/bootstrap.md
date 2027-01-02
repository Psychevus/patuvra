# Runbook: install by hand

`install.sh` is the way in ([install.md](../install.md)). This page is for a server whose changes are made in steps of
your own, for example under change control, and for a test machine.

## By hand on a server

`host/bootstrap.sh` does the installation itself and can be run again at any time; it says what it changed (`changed=0` the
second time). `host/preflight.sh` before it is read-only.

What it adds to the server: Docker's apt repository and Docker, restic and age (pinned by SHA-256), the `paas-*` users,
units and timers, a drop-in for `docker.service`, a limit for the journal, and one firewall rule that keeps containers from
the host's own services (with `PAAS_MANAGE_UFW=0` you add it: `ufw insert 1 deny from 172.30.0.0/16`, and above it, for apps with an [egress list](../egress.md),
`ufw insert 1 allow in from 172.30.0.0/16 to 169.254.53.53 port 15353`).

```bash
sudo host/preflight.sh
sudo PAAS_MODE=production PAAS_MANAGE_UFW=0 host/bootstrap.sh
sudoedit /etc/paas/platform.toml           # written by the first run; later runs keep what is in it
```
Then the state repository: `sudo pctl setup`, or one on a host of your own
([repositories.md](../repositories.md#the-state-repository-on-a-host-of-your-own)). Timers and Bridge last:
```bash
sudo PAAS_ENABLE_TIMERS=1 PAAS_ENABLE_CONSOLE=1 PAAS_MODE=production host/bootstrap.sh
```
`pctl status` then says `automation: on` with every timer, and a job that fails is a finding of `pctl doctor`.

Pause everything for maintenance: `sudo systemctl stop 'paas-*.timer'`; `sudo systemctl start 'paas-*.timer'` afterwards.

## A test machine
A virtual machine on a computer with nested KVM, reachable on `127.0.0.1:2222` only:
```bash
sudo poc/vm/create.sh
poc/sync.sh                                # the working tree to /opt/platform in it
ssh -F /var/lib/paas-poc/ssh/config poc 'cd /opt/platform && sudo PAAS_MODE=poc PAAS_MANAGE_UFW=1 host/bootstrap.sh'
ssh -F /var/lib/paas-poc/ssh/config poc 'sudo bash /opt/platform/poc/seed.sh'
ssh -F /var/lib/paas-poc/ssh/config poc 'sudo bash /opt/platform/tests/acceptance/run.sh'
```
