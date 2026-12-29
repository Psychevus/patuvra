# Runbook: security updates and the Docker window

| What | When | How | Where you see it |
|---|---|---|---|
| Security updates of Ubuntu or Debian | daily, by themselves | the distribution's `unattended-upgrades` | `pctl doctor` when they are off or do not arrive (below) |
| Docker and containerd | Sundays 04:30 UTC, or now for an urgent fix | `paas-maintenance.timer` | `/var/lib/paas/maintenance.json`; `pctl doctor` (high) when it failed |
| A restart for a new kernel or libc | when you choose; by itself only if you set `Unattended-Upgrade::Automatic-Reboot` | `sudo systemctl reboot` | `pctl doctor`: low, medium after seven days |
| The next release of Ubuntu or Debian | not on this server until [install.md](../install.md#supported-systems) names it | | `pctl doctor`: medium when somebody took it |
| Patuvra itself | when you choose | `sudo ./install.sh --upgrade` ([upgrade.md](../upgrade.md)) | `pctl doctor` once a release is out |
| What your images are built on | in your app's repository | a new base image or digest, then a build | the app's releases |

The scripts named here are on every server in `/usr/local/lib/patuvra/current/host/`:
```bash
sudo /usr/local/lib/patuvra/current/host/maintenance.sh status      # what is pending, and how the last window went
```

## Why Docker has a window of its own

An update of Docker restarts its daemon. Containers go on running, but new connections to them wait for one to five
seconds. So Docker is left out of the daily updates, and the window

1. holds the platform's timers and waits, ten minutes at most, until what they had started and any deploy has ended; if
   something still runs then, Docker stays as it is until the next window;
2. updates Docker while no `pctl` command can change anything, and asks every site five times a second meanwhile;
3. waits until every container of the platform is back and healthy and `pctl drift` is clean;
4. starts the timers again and writes down the result, with the number of requests that failed.

A window that is killed half way starts the timers all the same. `journalctl -u paas-maintenance` has the details.

When apt cannot say whether there is a newer Docker, the window has failed too, and its result says `not looked for` with
apt's own words. Up to 0.26 it wrote down "up to date" then. An upgrade of the system to its next version is one cause: it switches off
every repository that is not the distribution's (`Enabled: no` in `/etc/apt/sources.list.d/docker.sources`).

## What an update of libc or OpenSSL does here

Everything that runs keeps the old library until it starts anew. needrestart, which Ubuntu Server brings, does that to every
service at once, right after the update. Up to 0.26 that cut off the requests that were on their way to your apps, and backups, jobs and
deploys in the middle of their work. The platform's services are left out now (`/etc/needrestart/conf.d/paas.conf`), as Docker always was,
and take the new library so:

| What | When |
|---|---|
| timers, jobs, `pctl` | at their next run |
| the Docker guard | by itself, in a quiet second of the next ten minutes |
| Bridge | when nobody has used it for some minutes |
| the front door's relay (`paas-edge-relay`), Docker | with the server's next restart |
| containerd | at once, by needrestart: containers, dumps and jobs go on meanwhile |
| your apps and their databases | not at all: their images bring libraries of their own (last row above) |

`sudo needrestart -r l` lists what still has an old one. For a fix that cannot wait, `sudo systemctl restart paas-edge-relay`: the
requests that are on their way at that moment end with an error.

## When the system's own updates stop

Two timers of the distribution look for them and install them, and tell nobody when they end early. So the platform looks once an hour,
and the doctor has one finding:

| It says | What it may be | What helps |
|---|---|---|
| apt refuses to work (high) | two files name one repository with two keys ("Conflicting values set for option Signed-By"), a source written wrong, an installation that was cut off | `sudo apt-get check` says it. Of two files for one repository keep one: `grep -rn download.docker.com /etc/apt/sources.list.d` |
| not looked up for ten days or more (high) | the archive does not answer | `sudo apt-get update` |
| not installed for ten days or more (high) | a package that asks a question, a full disk | `sudo unattended-upgrade --dry-run --debug`, `/var/log/unattended-upgrades/` |
| switched off (medium while some wait, else low) | somebody's choice, or a provider's image | below, unless you install them another way |

What is set, and where: `apt-config dump | grep Periodic` and `grep -rn Periodic /etc/apt/apt.conf.d` (the last file by name counts). To have
them daily:

```bash
sudo apt-get install -y unattended-upgrades
printf 'APT::Periodic::%s "1";\n' Enable Update-Package-Lists Unattended-Upgrade | sudo tee /etc/apt/apt.conf.d/zz-daily-updates
sudo systemctl unmask apt-daily.timer apt-daily-upgrade.timer
sudo systemctl enable --now apt-daily.timer apt-daily-upgrade.timer
sudo systemctl start paas-audit.service      # looks again now, not only within the hour
sudo pctl doctor
```

**Up to 0.26** an installation could be the cause: beside a Docker from Docker's older instructions, whose repository has its key in
another place, it wrote a second entry, and from that day apt read none of its lists. The next upgrade takes the second entry away.

## A fix for Docker that cannot wait for Sunday

```bash
sudo /usr/local/lib/patuvra/current/host/checkpoint.sh pre-docker-fix     # what is installed and configured now
sudo /usr/local/lib/patuvra/current/host/maintenance.sh docker
```

**Back to the Docker before it:** `docker ps` works but an app does not, or the window's result says `ok: false`. The
version that ran is in that result and in the checkpoint's `packages.txt`
(`sudo /usr/local/lib/patuvra/current/host/checkpoint.sh list` names it):
```bash
sudo apt-get install --allow-downgrades docker-ce=VERSION docker-ce-cli=VERSION
sudo pctl doctor
```
