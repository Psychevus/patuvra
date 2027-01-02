# Runbook: troubleshooting

| Symptom | Check | Fix |
|---|---|---|
| Site returns 404 "no route" | `pctl status`, `cat /var/lib/paas/routes.json` | `pctl edge up` (re-applies routes) |
| 502 from Caddy | container health: `docker ps --filter label=paas.app=<app>` | `pctl watchdog`; `pctl logs <app> <env>` |
| Deploy stuck "awaiting-approval" | `pctl status` -> pending | `pctl approve <app> <env> <rid>` |
| Deploy "blocked" | `pctl validate <app>` | fix compose/paas.toml (policy message) |
| Reconcile does nothing | `journalctl -u paas-reconcile -n 50` | signature failure? check allowed_signers; repo access? deploy key |
| Every app is "unhealthy" and answers all the same; "This server is short of processor time" (or "of its disk") | `pctl doctor` | below, "Every app is unhealthy and answers" |
| Secrets missing after a reboot | `ls /run/paas/secrets` | `sudo pctl secrets-restore`, then `sudo pctl boot` |
| Proxy admin socket missing | `ls -l /run/paas/caddy-admin` | `pctl edge up` |
| Memory admission denied | `pctl capacity` | lower limits, retire previews, raise budget deliberately |
| "No space left on device" while `df -h` shows free space | `df -i`: no room for more files | `sudo pctl image-gc --apply`, `sudo pctl build cache --apply`; then an app with fewer small files in its image (a build in two stages) |
| "... ran out of memory" (doctor, notification) | `pctl capacity`, the memory chart in Bridge | an app: a higher `memory` in its paas.toml; a database: `sudo pctl service resize NAME --memory SIZE`. More than once a day with a limit that was enough before: something keeps memory it no longer needs |
| "Keeps being started again" (notification) | the `journalctl` line it names; `pctl service show NAME` repeats what the engine itself says | what its last lines say; a database whose files are damaged while apps use it: `pctl service restore NAME --replace --confirm NAME` (or `--to latest` for every write the archive has), see [services.md](../services.md#putting-a-service-back-pctl-service-restore-name); other data: [backup-restore.md](backup-restore.md) |
| Unexpected exposure | `pctl audit` | remove the container/port; investigate who created it |
| Drift: Git asks for something that does not run | `pctl drift` gives the reason for each environment | what the reason names: it may be held by your own rollback (`pctl resume`), waiting for an approval, for staging, for a build or for memory. `pctl reconcile` alone changes only what nothing holds; containers changed by hand are put back by it |
| Log lines are missing, or the logs begin a few hours ago | `pctl doctor` names who writes most | below, "Log lines are missing" |
| Nothing deploys after a rollback | `pctl status`, `pctl explain <app> <env>` | your rollback holds on purpose: `pctl resume <app> <env>`, or a new change in Git |
| A command says a restore or an upgrade is unfinished | `pctl doctor` | [disaster-recovery.md](disaster-recovery.md), [upgrade.md](../upgrade.md) |
| The disk is full | `pctl doctor`, `pctl build cache` | `sudo pctl build cache --apply`; `sudo pctl reconcile` removes what no release needs. A release the full disk stopped is tried again by itself once there is room. When all of it is needed: "Docker's data on a larger disk" below |
| The disk is read-only | `findmnt -o TARGET,OPTIONS /var/lib/paas`, `journalctl -k` | below, "The disk is read-only" |
| Backups failing | `journalctl -u paas-backup`, `pctl backup verify` | credentials/quota; restic `unlock` only if no backup is running |
| "... cannot be read: Expecting value" | the file it names | below, "A record cannot be read" |
| A push to the state repository is refused: "Unable to create '/srv/git/state.git/... .lock': File exists" | `sudo find /srv/git/state.git -name '*.lock' -ls` | a git that was killed or lost its power left it there. It goes by itself when the server starts, else with the first reconcile after a quarter of an hour; then push again |
| "the state repository ... is damaged" | `git -C /srv/git/state.git fsck` | below, "The state repository is damaged" |
| "may not read or change a file it needs" (Bridge) | `sudo pctl broker-access check` | the file lost the entry that lets Bridge's own user read it: `sudo pctl broker-access apply` |

## The state repository is damaged

On a server that keeps its own state repository (`/srv/git/state.git`), a disk error or, before 0.26, a power cut within
half a minute of a push can leave empty objects in it. What runs goes on; nothing new is deployed. The server's working
clone is a second copy, up to the last commit it applied:

```bash
sudo mv /srv/git/state.git /srv/git/state.git.damaged
sudo git init -q --bare -b main /srv/git/state.git
sudo git -C /var/lib/paas-git/repo push /srv/git/state.git refs/remotes/origin/main:refs/heads/main
sudo pctl broker-access apply
sudo pctl reconcile
```

Then push again from your own clone: a commit you had pushed and the server had not applied yet comes from there. A
damaged working clone needs nothing from you: the next reconcile sets it aside (`repo.damaged`) and makes it again.

## A record cannot be read

"FILE cannot be read: Expecting value ..." names a record of the platform that was cut off or changed by hand. What runs
goes on. The nightly backup has each of these files as it was then:

```bash
sudo -i
set -a; . /etc/paas/backup.env; set +a
restic restore latest --tag paas --include FILE --target /root/then
diff FILE /root/then/FILE         # then copy it back: cp -a /root/then/FILE FILE
```

(With an SFTP target: `restic -o sftp.args='-i /etc/paas/keys/backup_key -o UserKnownHostsFile=/etc/paas/keys/backup_known_hosts'` in the place of `restic`.)

Some mend themselves, and the event log says so:

- What an environment serves (`apps/APP/ENV/active.json`): the next pass writes it again from the history, the route the
  edge was given last and the containers that run (`active.rebuilt`). When these name no release and two have containers,
  nothing of the environment is removed and nothing is deployed to it, and the doctor says what settles it.
- What the serving release is made of (`.../releases/ID/spec.json`): written again from Git, as long as Git asks for that
  release (`release.rewritten`). Otherwise (after a rollback) the app serves on over the route it had until you deploy
  again; do that before the next restart of the server.
- A data service (`services/NAME/service.json`): root keeps a second copy (`/var/lib/paas-ledger/services/NAME.json`) and
  the watchdog writes the record again within a minute (`service.record_rebuilt`). With both damaged the backup fails and
  names the service; put the file back as above.
- Root's record of the backups: put aside as `/var/lib/paas-ledger/backup-status.json.damaged`; the next run starts a new
  one, and the doctor names it until you remove it.
- The canary of an environment (`apps/APP/ENV/canary.json`): root keeps a second copy
  (`/var/lib/paas-ledger/APP/ENV.canary.json`) and the watchdog writes it again. When neither can be read, or the one that is
  left may be from before the last decision, the canary keeps the share it had and is held for you (`deploy.canary_record_lost`; `pctl canary
  status`, then `pctl canary promote` or `abort`). Only when the front door knows of no canary either does the release before it
  serve alone; the doctor names the damaged file then.
- The minutely samples: put aside as `/var/lib/paas-metrics/metrics.db.damaged`; charts and forecasts start again.

Four are what a person set up, and nothing can make them again: the accounts of the web sign-in
(`/etc/paas/keys/users/users.json`; damaged, nobody can sign in there, SSH works as before), its settings
(`/etc/paas/keys/weblogin.json`), the devices of the private access (`/etc/paas/access/wireguard.json`) and the vault's
(`/etc/paas/vault.json`, `/var/lib/paas/vault/state.json`). They stay as they are until you put a copy back; no change is
written over them. `/etc/paas` as it was before each upgrade is in `/var/lib/paas-upgrades/*.etc-paas.tgz`:

```bash
sudo tar -tzf /var/lib/paas-upgrades/20261222T091500Z-0123456789ab.etc-paas.tgz | grep users.json
sudo tar -xzf /var/lib/paas-upgrades/20261222T091500Z-0123456789ab.etc-paas.tgz -C /root/then      # then cp -a it back
```

Three stop what depends on them, because they decide about data: the images releases ran
(`/var/lib/paas-ledger/images.json`: no image is collected), the epoch of an environment's data, and the ledger of release
commands. Put those back from the nightly backup as above. The verdicts of rehearsals (`/var/lib/paas-ledger/APP/ENV.rehearsed.json`) hold
every way back until you put the file back or remove it.

## The disk is read-only

Linux makes a file system read-only when its disk reports errors. Apps go on until they have to write; nothing can be
deployed, healed or backed up. The watchdog tells you ("The platform cannot write to its disk", at once and every six hours,
by the address of `pctl notify`), and the doctor has it as critical.

```bash
journalctl -k | grep -iE 'error|remount'      # what the kernel saw: a disk, a controller, the storage behind it
sudo pctl recovery list                       # how old the newest backup is, before anything is repaired
```

An error of the disk does not go away by mounting it again. With a backup that is recent enough, restore onto a new server
([disaster-recovery.md](disaster-recovery.md)). To repair in place, start the provider's rescue system and run `fsck` on the
unmounted file system.

## Docker's data on a larger disk

Volumes, databases and images are all in `/var/lib/docker`. They can move to a disk of their own (`/dev/sdX` below, new and empty). The apps are
away from the second copy to the end of the restart; the first copy makes the second a short one.

```bash
sudo pctl backup run
sudo mkfs.ext4 /dev/sdX; sudo mount /dev/sdX /mnt
sudo rsync -aHAXSx --numeric-ids /var/lib/docker/ /mnt/                                    # while everything serves
sudo systemctl stop 'paas-*'; sudo docker stop $(sudo docker ps -q)                       # from here on nothing does
sudo systemctl stop docker.socket docker containerd
sudo rsync -aHAXSx --numeric-ids --delete --exclude=/lost+found /var/lib/docker/ /mnt/     # what has changed since
sudo umount /mnt
sudo mv /var/lib/docker /var/lib/docker.old; sudo mkdir -m 711 /var/lib/docker
echo "UUID=$(lsblk -dno UUID /dev/sdX) /var/lib/docker ext4 defaults,nofail 0 2" | sudo tee -a /etc/fstab
sudo systemctl daemon-reload; sudo mount /var/lib/docker && sudo reboot
```

After the restart everything serves again: `sudo pctl doctor`, `findmnt /var/lib/docker`. Then `/var/lib/docker.old` can go. Until then the way back is
to take the line out of `/etc/fstab`, to unmount the disk with everything stopped as above, and to give the old directory its name again.

The disk can also stay where you mount it, with `"data-root": "/mnt/big"` in `/etc/docker/daemon.json`; an upgrade keeps that line since 0.27
([upgrade.md](../upgrade.md#your-own-docker-settings)). Either way Docker does not start while the disk is not there (`pctl doctor` names it).

## The server's clock was wrong

The doctor says "The server's clock went forward by N days and nothing confirms it" when more time went by on the clock than
passed, and no time server has confirmed it. Look first: `timedatectl status`. If the time is right (the server was off for
that long) and NTP is active, it is confirmed within minutes. If it is wrong, `sudo timedatectl set-ntp true` lets a time
server set it.

Until then nothing is deleted for its age: no backup, no base backup, no image, no preview. On a network without NTP the new
time is believed after three days, so set it by hand (`sudo timedatectl set-time`) before that.

After the clock is put back, what was written meanwhile keeps its wrong time and counts as neither fresh nor the newest.
A database with point-in-time recovery reaches a moment after the correction from a base backup made after it. The nightly
backup takes one; `sudo pctl service pitr NAME base` takes one now.

## Docker does not answer

`pctl status` and `pctl doctor` say so, and the watchdog tells you after three minutes. If the daemon is gone, its unit says
why; if it hangs, the unit is "active" and `docker ps` never comes back. Apps that ran go on serving for a while: what they
print waits for the daemon, 8 MiB for each of them, and an app that has filled that stands still. Nothing is deployed,
restarted or healed until it answers.

A daemon that hangs, or that systemd has given up on, is started again by the watchdog after five minutes, once an hour at
most, and you are told. `docker_restart_after` in `/etc/paas/platform.toml` is that number of minutes; 0 leaves it to you.
One that somebody stopped stays stopped, and without `live-restore` in `/etc/docker/daemon.json` nothing is restarted,
because the containers would stop with it. On a server that is itself short of time (above) it has half an hour: it is slow, not
hung, and a start needs more of what is short.

```bash
systemctl status docker; journalctl -u docker -n 100; df -h /var/lib/docker
sudo systemctl restart docker          # the containers keep running (live-restore); the next reconcile goes on by itself
```

Each command waits up to a minute for the first answer and five seconds for the others, so the doctor takes about a minute.

A daemon that did not start with the server may wait for a disk: since 0.27 Docker does not start while a disk that its data is on is not mounted
(`systemctl status docker` says "dependency failed", the doctor names the disk). `sudo mount DIRECTORY` says why it is not; then `sudo reboot`.
[Docker's data is gone](disaster-recovery.md#dockers-data-is-gone) has the rest.

## Every app is unhealthy and answers

The server has no time: health checks take longer than they may, and the apps are not the reason. `pctl doctor` names what is short
(`This server is short of processor time`, or `of its disk`) and who takes it, where a container of the platform does. The watchdog starts
nothing again for it ([rollback.md](../rollback.md#when-the-server-itself-is-short-of-time)); nor should you: a start needs more of what is short.

- `top -b -n 1 | head -4`: `st` (steal) above 10 means that the provider gives this machine's processors to others. Ask them, or move.
- `docker stats --no-stream`: which container takes the processors or writes most. Give it a limit (`cpus` in its compose.yaml).
- `ps -eo stat,pid,comm | grep ^D`: what waits for the disk. A backup, an image that is being unpacked or a server without free memory
  that swaps is over by itself; a disk that is slow for hours is the provider's.

## An app is healthy and answers 502

Its health check asks from the inside of the container. Once a minute the watchdog opens a connection to every app from
where the proxy stands, and tells you when nobody gets through for three looks in a row (`app.unreached`, since 0.27; `pctl status`
calls such an app `unreached`). `pctl doctor` says which of these it is:

- **"nothing takes a connection at the port that the proxy asks for".** The program listens at another port than `port` in
  `paas.toml`, or only for itself (`127.0.0.1` instead of `0.0.0.0`): `pctl logs APP ENV -n 100`.
- **"its program takes no more connections, not from the inside either".** It listens at the right port and does nothing with what arrives there: it
  hangs, or all of it is busy. Let the health check ask what visitors ask for, over HTTP: Docker calls the app unhealthy then, and it is started again.
- **"what the proxy sends to them does not arrive".** From the inside it does: the network or the firewall, below.
- **"the proxy has no address of them".** `pctl restart APP ENV` makes the containers anew.

A new release is asked the same way before it takes over. One that nobody gets through to is given up after some twenty seconds ("failed at
proxy-verify"; what served goes on), and `pctl explain APP ENV` says which it was and where the program does listen: `127.0.0.1:8080`
is for itself only, `*:3000` is another port than the one in `paas.toml`, and `[::]:8080` that takes no connection at all is IPv6 alone (nginx:
`listen 8080;` beside `listen [::]:8080;`). Where a firewall is in the way the release goes on being tried, once every half hour, until somebody
has put that right.

An answer that comes from the proxy and not from the app carries the header `X-Paas-Unreached` with the release it was meant for. Is the
container in the network the proxy finds it in?

```bash
docker inspect -f '{{json .NetworkSettings.Networks}}' CONTAINER      # paas.APP.ENV, with an address
docker network ls                                                     # none at all: Docker has lost them, see below
```

The watchdog puts a container back that somebody took out of its network (`docker network disconnect`), within a minute.

Docker keeps its own list of networks in `/var/lib/docker/*/network/files/local-kv.db`. "Remove that file" is the usual advice for a
daemon that does not start after a power cut or a full disk. It is right only while no container runs: a daemon started without
the file makes no network as long as one does, so no name is found, no port is published and nothing can be started. The watchdog
sees that in two passes and stops all containers, starts Docker again, removes the bridges and the firewall rules of the old networks and
makes everything anew. Where containers run that are not the platform's, it leaves them alone and tells you. `sudo reboot` does the
same; to start only Docker again does not, because the old firewall rules drop what the proxy sends to the new containers.

**The firewall.** Docker writes its own rules when it starts, and never looks again. `iptables -F`, a firewall that loads its own set of
rules, and `nft flush ruleset` (the first line of Debian's `/etc/nftables.conf`, so `systemctl restart nftables` does it) take them out: all apps answer 502, or
are not kept apart any more. The watchdog finds that in two passes, starts Docker again, which writes them (the containers go on), and tells
you (`host.docker_rules_lost`). When they are taken out a fourth time within the hour it leaves them, and the doctor says so: find the
program. Without `live-restore` it does nothing but tell you. A release that is due meanwhile waits for the rules and is not counted as failed.

**The way out.** A guide for hardened servers usually ends with `net.ipv4.ip_forward = 0`, and the newer ones with
`net.ipv4.conf.default.forwarding = 0` too. Both are for servers without containers: Docker needs the first and switches it on when it
starts, and the next `sysctl --system` takes it away again. No app reaches anything outside then (a payment, a mail, another API), while the front
door and all health checks look well. The watchdog switches both on again within a minute and tells you (`host.forwarding_off`); `pctl doctor`
names the file with the line. Take the line out, or set it to 1. With `"ip-forward": false` in `/etc/docker/daemon.json` it is left to you.
A third line of such guides, `user.max_user_namespaces = 0`, lets no container start, because each has a range of users of its own here. Docker
says "failed to unshare user namespace: No space left on device" then, and the disk has nothing to do with it. That one stays as you set it: the
installer refuses such a server, and `pctl doctor` says what to do.

Your own rules belong into a table of their own, and a chain for forwarded packets that ends in a drop has to let the apps' networks through,
because a packet has to pass every table:

```
table inet mine {
  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    iifname { "br-*", "docker0" } accept        # what the containers send
    oifname { "br-*", "docker0" } accept        # what is sent to them; Docker's own table decides what may
  }
}
```

`nft list chains | grep -E '^table|hook forward'` shows every such chain. Docker leaves one of its own to you as well, `DOCKER-USER`: a `DROP` or
`REJECT` there that names no interface meets what the proxy sends too (`iptables -S DOCKER-USER`). Load the file with `nft -f` and without `flush ruleset`; to replace only your
own table, begin it with `table inet mine` and `delete table inet mine`.

## Log lines are missing

Each container may write 20,000 lines in half a minute to stdout, and as many to stderr. What comes after that is not in the journal, for this one
only. Its log says how many (`[180,000 lines of this container are not in the journal: ...]`), and `pctl doctor` names it (`... writes more log
lines than are kept`). The newest of them are in the container's own file for a while: `docker logs NAME --tail 500`. Let the app say less: its log
level, an access log that nobody reads, an error in a loop.

**All lines stop at one moment**, and `pctl doctor` says `The apps' log lines do not reach this server's journal`: `paas-logs.service` does not run.
`sudo systemctl start paas-logs`; it goes on where the journal ends. `journalctl -t paas-logrelay` has its own words.

**`lines may be missing here`**, and `Log lines of the apps were dropped` in the doctor: runs of scheduled jobs, and containers that were started
before 0.28, write into the journal through Docker and have one limit together.

- A container gets its own share with its next deploy: `pctl deploy APP` (a data service when it is next updated or resized).
- Where every line of a job is worth its room, let the journal take more: `RateLimitBurst=200000` below `[Journal]` in
  `/etc/systemd/journald.conf.d/zz-own.conf`, then `sudo systemctl restart systemd-journald`. An upgrade leaves it as it is.

The journal holds 1 GB and at most 30 days. Beside an app that writes much this is hours, and the oldest lines go first, those of every other app
too (`The logs of this server reach back a few hours only`). The remedy is the same, or `SystemMaxUse=4G` in that file where the disk has the room.

## The Git server does not answer

`pctl reconcile` exits 1 with "sync: git ls-remote: HOST did not answer within 45 seconds", and the doctor says that the
job failed. What runs goes on, and so does everything that needs no new commit: restarts, rollbacks, previews that end,
releases already asked for. Nothing pushed since is deployed until it answers; then the next pass does it by itself.

Is it the server or the way to it? `curl -sv --max-time 20 https://HOST/ -o /dev/null` for HTTPS, or `ssh -T -o ConnectTimeout=20 git@HOST`.
To deploy meanwhile, name another repository that holds the same history in `repo_url` (`/etc/paas/platform.toml`).

## What waits for a person

Some states are held on purpose: the platform refuses to guess and waits. `pctl doctor` (and the Bridge's Doctor
page) names each one with the command that resolves it (pctl/attention.py, 0.25):

| Finding | What it means | Resolve |
|---|---|---|
| "canary ... is held: the database does not allow a retreat" (high) | the canary's migration changed the schema the previous release ran on; its share of traffic stays, nothing steps it | `pctl canary status <app> <env>`, then `sudo pctl canary promote <app> <env>`, or `sudo pctl canary abort <app> <env> --schema-changed-ok` after checking the old release runs on the new schema |
| "release ...'s release command was cut off" (high) | the ledger says "started" more than two hours ago and nothing since; the deploy of that release waits | `pctl release-step status <app> <env>`; `sudo pctl release-step done <app> <env> --release <rid>` if it completed, `... rerun ...` if it is safe to repeat |
| "the release-command ledger cannot be read" (high) | an unreadable ledger is never taken for an empty one: every deploy of the environment waits | `/var/lib/paas/apps/<app>/<env>/release-steps.jsonl`; root's own copy is `/var/lib/paas-ledger/<app>/<env>.jsonl` |
| "the serving release's migration did not do what it declared" (high) | `[migration]` in paas.toml said `none` or `expand`, the measured schema says otherwise | `pctl releases <app> <env>`; correct the declaration (docs/rollback.md) |
| "a deploy was undone by recovery after its migration ran" (urgent) | the host stopped mid deploy; the release serving now may not run on the database as the migration left it | `pctl explain <app> <env>` |
| "container(s) kept: what ran in them is not recorded yet" (high) | an outcome could not be written (a full disk); the container is the only record | free the disk, then `sudo pctl reconcile` (its GC; the timer runs it too) |

A check that cannot read its record is logged (`doctor: a check of what waits for a person failed`) and the others
still speak.
