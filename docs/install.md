# Install

One server, one command. The installer checks the host first, asks before every change, and can be run again
at any time.

## What you need
| | |
|---|---|
| Server | Ubuntu 24.04 or Debian 12 on x86_64, 2 GB of free memory, 20 GB of free disk |
| Access | root over SSH with a key (any port: the installer opens the ports `sshd` really uses) |
| Domain | a domain whose DNS you control (none yet: see "Try it first") |
| Edge | either a Cloudflare account (web traffic arrives through a Cloudflare Tunnel, ports 80 and 443 stay closed), or ports 80 and 443 reachable from the internet (direct HTTPS with automatic certificates) |

## Install
In one command, with the newest signed release:
```bash
curl -fsSL https://psychevus.com/patuvra/get.sh | sudo bash -s -- --domain example.com
```
`get.sh` installs git if it is missing, clones the repository into `/opt/patuvra` (`--dir` for another place),
picks the newest release tag, verifies its SSH signature against the release keys written in the script (the same
keys as `release-signers`) and runs `./install.sh` from that tag with every other option you gave. It refuses a
release whose signature does not verify, a tag name moved onto another release's signed tag, and a release older
than the one the script comes from (`--allow-older` to install one on purpose); `--version vX.Y.Z` picks a given
release. Read it before you run it:
`curl -fsSLO https://psychevus.com/patuvra/get.sh && less get.sh && sudo bash get.sh --domain example.com`.

A Debian that was installed with a password for root has no `sudo`: become root with `su -` and leave `sudo` out of these commands.
The installer adds the package.

An account that may use `sudo` without being in the group `sudo`, as on Google Cloud, needs its role once, after the installation:
`sudo usermod -aG paas-admin NAME`. `sudo pctl` refuses it until then, and the installer says so ([roles](operating-model.md)).

Or from a checkout of your own (Debian's cloud image has no git yet: `sudo apt-get update && sudo apt-get install -y git`):
```bash
git clone https://github.com/Psychevus/patuvra platform && cd platform
sudo ./install.sh --check                      # optional: read-only, changes nothing
sudo ./install.sh --domain example.com
```
`--name "North Harbour"` sets how this installation names itself in the console. `--yes` answers every question
with yes, for unattended installs.

### What it does, in order
1. **Checks the host** (`host/preflight.sh`, read-only): system version, memory, disk, clock, package manager,
   firewall, SSH, free ports and address ranges, and that Docker's repository, GitHub and the registry answer.
   A new server often fetches its first updates by itself at this moment: the installer says so and waits for them.
   The ports are 8080 (the front door), 7070 (Bridge) and 5000 (the image registry), all three on `127.0.0.1` only.
2. **Offers to close firewall gaps.** The platform expects a host that is already closed: `ufw` active with only
   SSH allowed in, and `fail2ban` running. If either is missing the installer asks, then sets it up. The SSH rule
   is added before the firewall goes up. `--no-harden` leaves both alone. What else answers from outside until then, a web
   server of yours for example, is named in the question; with `--yes` nobody is asked, so the installer stops there. A rule keeps
   it open: `sudo ufw allow 80/tcp`, which counts once `ufw` is on. Then name the port in `allowed_public_ports`
   (`/etc/paas/platform.toml`), or the hourly audit reports it. The same goes for a `ufw` that is on already: it is left as it is,
   also where SSH comes in from a few addresses or over one network only (Tailscale, WireGuard).
3. **Writes `/etc/paas/platform.toml`** from the reviewed production template with your domain and name filled in.
   An existing file is never rewritten.
4. **Installs** (`host/bootstrap.sh`): Docker from Docker's own repository (key fingerprint pinned), restic and age
   (pinned by SHA-256), the control plane (`pctl`), the console, the edge proxy and the systemd units; and one
   firewall rule that stops containers from reaching the host's own services.

What you have set on the server yourself stays, now and at each upgrade: your lines in Docker's settings ([upgrade.md](upgrade.md#your-own-docker-settings)),
where its packages come from, how much of the journal and of the audit trail is kept, and how often the system updates itself. Where
you have set nothing, the journal keeps 30 days and at most 1 GB, and the audit trail 1 GB.

Automation (reconcile, watchdog, metrics, backups) stays off until you finish the setup below.

## Try it first
A server without a domain, to see what this is before you touch a DNS zone:
```bash
curl -fsSL https://psychevus.com/patuvra/get.sh | sudo bash -s -- --trial
```
It says what it will do and asks once. Then it installs, keeps desired state on this server, switches automation and
direct HTTPS on (ports 80 and 443 open), deploys a first app, and prints its address and how long all of it took. In our lab
that was 43 seconds on a server that had Docker already and 55 on one that had not, and an app of one's own from a Compose file came 9 seconds later
(`release/evidence/review17/first_deploy*.json`). `tools/bench/first_deploy.py` measures it on a server of yours; downloads are most of the difference.

The names are made of the server's address: `203.0.113.7` is `203-0-113-7.sslip.io`, and the public DNS service
[sslip.io](https://sslip.io) answers every name below that with the address in it. That is what makes it a trial:

- the service belongs to other people, costs nothing and promises nothing; it can stop, and some networks block it. It
  sees who asks for your names;
- all its names count as one site for a browser: a cookie an app sets for its parent domain can reach other people's servers;
- each name is in the public certificate log, as with any domain. All users of the service share one limit at Let's
  Encrypt: when it is used up, an app has no certificate until later (`sudo pctl ingress --check` says so);
- a server without a public address (`10.x`, `192.168.x`) gets certificates of its own authority, and a browser warns.

`--address IPV4` names the address visitors reach when it is not the one the server sends from. The doctor and
`pctl guide` say that the server is on trial until you give it a domain:

```bash
sudo pctl setup --domain example.com           # what changes, and whether its DNS leads here; changes nothing
sudo pctl setup --domain example.com --apply   # the platform and every app's name, in one signed commit
```
It refuses while a name does not lead to this server (`--yes` goes ahead, for a tunnel or a proxy in front). Everything
else you set up during the trial stays. The next steps are below.

## After the install
1. **Open the console.** It listens on the server's loopback address only:
   ```bash
   ssh -L 7070:127.0.0.1:7070 root@your-server
   pctl console          # in that session: prints a one-time link
   ```
   From here on, `pctl guide` (and the Getting started card on Bridge's overview) tells you at any time what is set up and what the one next step is; the
   steps below are the same ones in the same order.
2. **Choose where desired state lives.**
   - *Everything on this server* (the quick start): `sudo pctl setup` shows the plan, `sudo pctl setup --apply`
     carries it out. It creates a state repository at `/srv/git/state.git`, a signing key on the server, and a
     registry on the loopback address for images built here, then points `platform.toml` at them. The trade-off is
     stated in the plan: root on this server can sign desired state, so signatures protect against a tampered
     repository but not against a compromised host.
     A server that already signs with another key on the host (a test key, an earlier setup) moves to the standard
     key with `sudo pctl setup --move-signer`: one signed commit records the change and the old key is no longer
     trusted (`allowed_signers.before-move` keeps the previous file); delete the old private key afterwards.
   - *Off this server* (recommended for production): a private repository on a forge and your own signing key on
     your computer; see [repositories.md](repositories.md#the-state-repository-on-a-host-of-your-own). You can move from the first to the second later without
     reinstalling.
3. **Choose how visitors reach your apps.**
   - *Through a Cloudflare Tunnel* (the default): no open web ports, Cloudflare in front. Set it up from
     Integrations > Platform domain in the console.
   - *Direct HTTPS*: `sudo pctl ingress` shows the plan and the trade-off, `sudo pctl ingress --apply` opens
     ports 80 and 443 and starts the TLS ingress, which orders a certificate for every name you route. Point
     each name's DNS at the server, then `sudo pctl ingress --check`. To open the console in a browser without the
     SSH forward, set a password and a one-time code (`sudo pctl access web host --host bridge.example.com`,
     `sudo pctl access web setup`) and run `sudo pctl ingress --apply --console`. Details: `docs/network.md`,
     "Direct HTTPS".
4. **Follow the Readiness list** on the overview. Each item says what is true now and the one next action:
   the platform domain, how you sign in from outside, the state repository and its signing key, backups.
   `pctl readiness` prints the same list and `pctl doctor` explains anything that needs attention.
5. **Switch automation on** when the state repository is set:
   ```bash
   sudo ./install.sh --finish
   ```

## Upgrade
```bash
cd /opt/patuvra && sudo ./install.sh --upgrade     # or the directory you cloned into: `pctl version` names it
```
It verifies the newest release tag against the release keys trusted at install, keeps a copy of `/etc/paas`, puts the
new release beside the one that runs and changes to it with one rename (apps keep running), and goes back by itself if
the platform does not serve afterwards. `sudo ./install.sh --rollback` goes back later, without the network. An upgrade
that is cut off is finished or undone by itself. Details, release keys and recovery: [upgrade.md](upgrade.md).

## Supported systems
| System | Notes |
|---|---|
| Ubuntu 24.04 LTS | The reference system. Security updates are on out of the box. |
| Debian 12 | The installer also switches on daily security updates (`unattended-upgrades`, Debian's default origins) and, because Debian 12 logs to the journal only, points fail2ban's SSH jail at the journal. Builds in a container (the opt-in for servers without KVM) run without an AppArmor profile there: Debian 12 does not restrict user namespaces, so the container runs unconfined, which is what the Ubuntu profile amounts to. |

Both need x86_64 (for ARM64 see below), systemd 252 or later, cgroup v2 and Python 3.11 or later (all part of the system). Docker comes from
Docker's own repository for the system; every release is tested with the one that is current. The build VM is an Ubuntu cloud image on either system; on Debian 12 the
key Ubuntu signs it with comes from the `ubuntu-keyring` package. Other systems are refused by `--check` with what
was found. Each supported system is tested by `PAAS_POC_OS=ubuntu2404|debian12 poc/install-test.sh` on a fresh VM.

### ARM64
Everything this platform fetches has a pinned form for ARM64 beside the one for x86_64: images, restic, age, uv, the build VM and its
firmware, the catalog's apps. `tools/release/machines.py` asks the registries for each of them. **No release has passed its gate on an ARM64
server yet, so ARM64 is not supported.** The installer refuses it and names the option:
```bash
sudo ./install.sh --domain example.com --try-arm64
```
Take a server for it that you can lose. The doctor there keeps an information, "No release has been tried on this server's processor".
What to know before:
- **An image is for one processor.** Everything that comes in (a build here, CI, a Compose import, the catalog, a migration) is looked at, and one
  for the other processor is refused with both names. CI builds for this server when the workflow says so: `PLATFORM: linux/arm64` in the
  `env:` of `deploy.yml` ([autodeploy.md](autodeploy.md)).
- **A standby needs the same processor as its primary.** The images it copied would not start there. Its doctor says so (high), and
  `pctl standby promote` refuses without `--force`.
- **Builds in the VM need KVM.** Many ARM64 servers one can rent have none; builds in a container are the way there
  ([autodeploy.md](autodeploy.md), "Servers without KVM").
- An old `requirements.txt` gets the newest Python for which its packages are published ready made. That table was made for x86_64; on ARM64 a
  package without a ready-made file for it is compiled, or the build says what is missing.

The gate runs on an ARM64 host as it is (`poc/vm/image.sh` takes the guest's processor from the host). Once it has passed there, this section and the
installer change.

**Leave the server on its system.** Ubuntu offers its next release at every login (`do-release-upgrade`). Do not take it here before this
table names it: the platform is not tried there, its own next upgrade stops at the check with nothing changed, and Docker gets no
updates any more, because such an upgrade switches off every repository that is not Ubuntu's. The system you have gets its security
updates without it: Ubuntu 24.04 until May 2029, Debian 12 until June 2028. `pctl doctor` says so when somebody took it all the same.
Then set up a new server with a system of this table, and bring everything there
([disaster-recovery.md](runbooks/disaster-recovery.md)).

## A server that has Docker already
A Docker with nothing in it is used as it is, from version 25 on and with Docker Compose 2.35 or newer, and its packages go on coming from where they came from.
`sudo ./install.sh --check` says when something is in the way:

- **Containers or volumes of your own.** The platform gives containers user ids that nobody on the server has
  (`userns-remap`), and Docker then works in another directory: what it held before would stop and be out of sight. The installer
  names what it found and changes nothing. Take a server without them, or empty this one first. With its containers stopped, a volume
  is saved with `sudo tar -C /var/lib/docker/volumes/NAME/_data -cpf NAME.tar .`.
- **`PAAS_DOCKER_SOURCE` that says something else than what is there.** Leave it out: Ubuntu's own packages (`docker.io`,
  `docker-compose-v2`) and Docker's own are both fine. It chooses only where no Docker is.
- **The Docker of Ubuntu's snap store.** It is another program under the same name. When nothing in it is needed any more:
  `sudo snap remove docker`.

**Up to 0.26** an installation went ahead where Docker had address ranges of its own, and the containers were gone from
`docker ps` afterwards (R14-314). They were not deleted: `/var/lib/docker/containers` and `/var/lib/docker/volumes` still hold them.

**Up to 0.27** Ubuntu's own Docker was taken away for Docker's packages, and the installation ended half way with "dpkg returned an
error code" (R15-37). This release installs over that; with an older one, `sudo apt-get purge docker-compose-v2` first.

## Remove
```bash
sudo host/uninstall.sh --dry-run       # what would go and what would stay; changes nothing
sudo host/uninstall.sh                 # shows that, asks, then removes the platform; keeps Docker and your data
sudo host/uninstall.sh --purge-data    # also deletes all data and keys, /var/lib/paas-* included (cannot be undone)
```

It removes what carries the platform's labels and names: its containers and networks, every `paas-*` unit, timer and
socket, the commands, the sudo rules. **Other containers, volumes and Compose projects on the server stay** and keep
running; while there are any, Docker and `/var/lib/docker` stay as well, also with `--purge-docker` and `--purge-data`.
(Up to 0.25 it took every Compose project on the server down.)

`--purge-data` asks for the server's name; a script passes it as `--confirm NAME` (`--yes` is not enough). Make sure you
have a recovery kit and a backup elsewhere if you may want the data again: the keys go too.

What stays in any case: SSH, firewall, audit and update settings, the `paas-*` users and groups, and `age` and `restic`
in `/usr/local/bin`, which your backups need. `--purge-data` also leaves the state repository in `/srv/git` and a backup
repository on this server (`/var/backups/paas`, or where `/etc/paas/backup.env` says), and names them: delete them by hand
if they should go too. A `/var/lib/docker` that is a disk of its own is emptied, not removed.

To use data that was kept, install again and then:

```bash
sudo pctl setup --apply                # a server that keeps its own desired state: its image registry again
sudo systemctl start paas-boot         # the data services and the apps, from what is in /var/lib/paas
sudo pctl ingress --apply              # with direct HTTPS: the removal closed both ports, and only you open them
sudo systemctl enable --now paas-tunnel.service    # with a Cloudflare Tunnel
sudo pctl access enable                # with private access over WireGuard
sudo ./install.sh --finish             # automation, as after a first install
```

The installer prints the lines this server needs. A way in that has its settings here and is off is also a finding of
`pctl doctor`, a high one while no other is open.

Exit codes of `host/uninstall.sh`: 0 done, 1 something is left (it says what), 2 refused, nothing changed.

## Limits today
- Ubuntu 24.04 or Debian 12, on x86_64 only (see "Supported systems").
- Direct HTTPS does not serve wildcard routes; those need the tunnel today (docs/network.md, "Direct HTTPS").
  Image delivery from CI over direct HTTPS is opt-in: `sudo pctl ingress --apply --intake --intake-host NAME`.
- SSH may use any port. The installer reads the ports from `ssh.socket` (or `sshd -T`), allows only those in ufw
  and records them as `allowed_public_ports`. If you move SSH later, allow the new port in ufw first, then add it
  to `allowed_public_ports`, or the hourly audit reports it as an exposed socket.
