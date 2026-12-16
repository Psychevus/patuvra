# Install

One server, one command. The installer checks the host first, asks before every change, and can be run again
at any time.

## What you need
| | |
|---|---|
| Server | Ubuntu 24.04 or Debian 12 on x86_64, 2 GB of free memory, 20 GB of free disk |
| Access | root over SSH with a key (any port: the installer opens the ports `sshd` really uses) |
| Domain | a domain whose DNS you control |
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

Or from a checkout of your own:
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
2. **Offers to close firewall gaps.** The platform expects a host that is already closed: `ufw` active with only
   SSH allowed in, and `fail2ban` running. If either is missing the installer asks, then sets it up. The SSH rule
   is added before the firewall goes up. `--no-harden` leaves both alone.
3. **Writes `/etc/paas/platform.toml`** from the reviewed production template with your domain and name filled in.
   An existing file is never rewritten.
4. **Installs** (`host/bootstrap.sh`): Docker from Docker's own repository (key fingerprint pinned), restic and age
   (pinned by SHA-256), the control plane (`pctl`), the console, the edge proxy and the systemd units; and one
   firewall rule that stops containers from reaching the host's own services.

Automation (reconcile, watchdog, metrics, backups) stays off until you finish the setup below.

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
     your computer; see `docs/runbooks/bootstrap.md`. You can move from the first to the second later without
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
cd platform && sudo ./install.sh --upgrade
```
It verifies the newest release tag against the release keys trusted at install, keeps a copy of `/etc/paas`,
replaces only the control plane (apps keep running) and goes back by itself if the platform does not serve
afterwards. Details, release keys and recovery: [upgrade.md](upgrade.md).

## Supported systems
| System | Notes |
|---|---|
| Ubuntu 24.04 LTS | The reference system. Security updates are on out of the box. |
| Debian 12 | The installer also switches on daily security updates (`unattended-upgrades`, Debian's default origins) and, because Debian 12 logs to the journal only, points fail2ban's SSH jail at the journal. Builds in a container (the opt-in for servers without KVM) run without an AppArmor profile there: Debian 12 does not restrict user namespaces, so the container runs unconfined, which is what the Ubuntu profile amounts to. |

Both need x86_64, systemd 252 or later, cgroup v2 and Python 3.11 or later (all part of the system). Docker comes from
Docker's own repository for the system. The build VM is an Ubuntu cloud image on either system; on Debian 12 the
key Ubuntu signs it with comes from the `ubuntu-keyring` package. Other systems are refused by `--check` with what
was found. Each supported system is tested by `PAAS_POC_OS=ubuntu2404|debian12 poc/install-test.sh` on a fresh VM.

## Remove
```bash
sudo host/uninstall.sh                 # stops the platform and removes its units; keeps Docker and your data
sudo host/uninstall.sh --purge-data    # also deletes all data and keys, /var/lib/paas-* included (cannot be undone)
```

## Limits today
- Ubuntu 24.04 or Debian 12, on x86_64 only (see "Supported systems").
- Direct HTTPS does not serve wildcard routes; those need the tunnel today (docs/network.md, "Direct HTTPS").
  Image delivery from CI over direct HTTPS is opt-in: `sudo pctl ingress --apply --intake --intake-host NAME`.
- SSH may use any port. The installer reads the ports from `ssh.socket` (or `sshd -T`), allows only those in ufw
  and records them as `allowed_public_ports`. If you move SSH later, allow the new port in ufw first, then add it
  to `allowed_public_ports`, or the hourly audit reports it as an exposed socket.
