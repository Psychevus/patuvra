# Upgrading

An installation upgrades from the git checkout it was installed from:

```bash
cd /opt/patuvra                  # where the one-line install put it, else the directory you ran ./install.sh in
sudo ./install.sh --upgrade      # the newest release, after showing what changes
sudo ./install.sh --upgrade --to v0.14.0
```

`pctl version` names the directory. The doctor tells you once a day whether there is a newer release your server's keys
verify, and Bridge shows it.
Nothing is installed by itself; `release_check = false` under `[platform]` in `/etc/paas/platform.toml` turns the
question off, `release_repository = "https://…"` asks a mirror.

| Command | What it does |
|---|---|
| `sudo ./install.sh --upgrade [--to vX.Y.Z]` | to the newest signed release, or the one you name |
| `sudo ./install.sh --rollback` | back to the release the last upgrade came from; needs no network |
| `sudo ./install.sh --repair` | installs the checked-out tree over whatever is there: no test, no way back. For a server whose control plane is broken |
| `--offline` | with `--upgrade`: only what this checkout already has |
| `--force` | go on beside a run that does not end (a build, a backup) instead of stopping after two minutes |
| `--allow-older` | a release older than the one that runs, on purpose |
| `--unsigned` | a commit no release key signed: you vouch for it yourself |
| `--from COMMIT` | what runs now, when this checkout cannot tell |

Exit codes: **0** upgraded (or nothing to do); **1** refused or went back, so what ran before runs; **2** neither the new
release nor the one before passed the test: a person has to look (below).

## What an upgrade does

**Before anything changes**

1. Checks that this is a clean checkout and that the platform is installed, fetches the tags and picks the newest
   release (`vX.Y.Z`), or the one you name.
2. **Verifies the tag's signature** against `/etc/paas/release_signers`: the release keys this server trusted when it was
   installed. A release is never verified against keys it brings along itself. The signed tag must also name itself, and
   the release must state the version its tag names, so a name moved onto another release's tag is refused.
3. **Never goes back by accident**: an older release needs `--allow-older`. A release that cannot read the state the
   running one has written is refused whatever you pass (`pctl/stateformat.py`; no release has needed that so far).
4. Shows both versions, says when every app will be deployed again (a release that writes containers another way) or
   when there would be no way back, and asks.
5. Puts the new release on disk as a directory of its own beside the one that runs, runs its own checks on this server,
   starts it once, and downloads everything it needs. A release that does not install here, a missing image, an `apt`
   that is busy or a file of your own in the checkout where the new release has one ends the upgrade at this point, with
   nothing changed.
6. Copies `/etc/paas` to `/var/lib/paas-upgrades/` (the last five, root's only, with a digest), keeps the release that
   runs as a directory too, and writes its journal, `unfinished.json`: what ran, what served, which timers were on, how
   far the upgrade is.

**The change**

7. Holds the timers and Bridge's API and waits up to two minutes for runs that are going; one that does not end stops the
   upgrade with nothing changed (or see `--force`). A scheduled job whose minute falls inside those seconds is recorded as
   missed, and runs late if it has `catch_up`. A job that is running counts as well when the release that runs is one up to 0.26,
   which would end it.
8. Moves to the new release with one rename: `/usr/local/lib/<id>/current` names the directory every command starts from
   (`releases/<version>-<digest>/`). There is no moment at which half of each release is installed. Then the units, the
   proxy's configuration and Docker's settings are brought to it. Your apps keep running, and `platform.toml` is never
   rewritten. What you wrote into `/etc/docker/daemon.json` yourself stays too ("Your own Docker settings" below).

**The test**

9. Waits until what is installed is that release, byte for byte, the front door answers, Bridge's page **and** its API
   answer if they did before, and every environment that served before serves again. If that does not happen within two
   minutes it **goes back by itself**: the release from before, `/etc/paas` exactly as it was (what the failed version left
   is kept as `<time>-<commit>.failed.tgz`), the programs as they were (restic, age), no unit of the newer release, and
   the same test again. Event `upgrade.rolled_back`, with the reason. Data your apps wrote meanwhile is not touched; a
   release that changes your apps' databases is a separate matter ([rollback.md](rollback.md)).
10. Records it (`pctl version` says "installed from …", event `upgrade.succeeded`), takes over the release's list of
    release keys and starts the timers again. The two releases that ran before it stay on disk.

From step 6 on it runs as a unit of its own (`paas-upgrade.service`): closing the terminal or losing the connection does
not stop it. What it prints is also in `/var/lib/paas-upgrades/<time>.log` (the last six). Only one runs at a time.

## Going back

```bash
sudo ./install.sh --rollback
```

goes back to the release the last upgrade came from, with the same journal and the same test, and needs no network: that
release and its programs are still on the server. Data and apps stay. The configuration stays as it is now; the copy from
before the upgrade is in `/var/lib/paas-upgrades/`. An upgrade whose release writes the platform's state in a form the
older one cannot read says so before you agree to it, and `--rollback` is then refused.

From 0.27 back to 0.25.0 works the same way. 0.25.0 does not know the layout above; its own installer steps put its files
back where it expects them, and the directories of 0.27 stay unused until the next upgrade.

## An upgrade that was cut off

A power failure, a full disk or a kill at any point is taken up by itself: `paas-upgrade-resume.service` exists exactly as
long as an upgrade is unfinished, and runs when the upgrade dies and at the next boot. If the new release was already in
place it is tested as in step 9 and kept when it passes; before that point the server goes back. In between, `pctl` works:
it starts from one whole release or the other. `sudo pctl doctor` says how far it is, and
`/var/lib/paas-upgrades/resume.log` what happened. Running `sudo ./install.sh --upgrade` again does the same by hand. The
checkout is part of it: if git was cut off while it wrote there, all of its files are written again.

Up to 0.25 an interrupted upgrade left modules of both releases, on which no `pctl` command worked, and after a power cut
no app came up (UPG-01 of the reassessment of 0.25.0).

## Recovering from a failed upgrade

Exit code 2: neither release passed the test. Nothing has been deleted, your apps go on as Docker runs them, and the journal still says what ran before. The upgrade
names what is missing. Remove the cause (a full disk, Docker not running), then:

```bash
sudo ./install.sh --upgrade                       # tests again what is there, or goes back
sudo ./install.sh --repair                        # installs the checked-out tree over whatever is there
sudo pctl doctor
```

To put the configuration from before back by hand: `sudo tar -C /etc -xzf
/var/lib/paas-upgrades/<time>-<commit>.etc-paas.tgz`. If the front door does not answer although the apps run
(`docker ps`): `sudo pctl edge up`, then `sudo systemctl restart paas-boot`.

## What is specific to one version

- **From 0.25 or older to 0.27** (0.26 was not released by itself): the upgrade is still started by the old release's script,
  which hands over to the new one after its copy of `/etc/paas`. The first start puts the new layout beside the old one; the
  old modules are removed once the new release has passed the test. Read the top of the [changelog](../CHANGELOG.md): several defaults are safer now.
- **To 0.24:** releases stored by older versions are recorded once (`pctl release-integrity seal-legacy`,
  [rollback.md](rollback.md)), and the loopback registry is created again on its volume so that it refuses deletes: for a
  few seconds nothing pushes to it or pulls from it ([image-gc.md](image-gc.md)).
- **To 0.23.0:** run `sudo pctl broker-access apply` once afterwards (R11-46), and from 0.22 also `sudo chmod 0711
  /run/paas-hostctl /run/paas-guard`, or reboot (R11-47). Later releases do both themselves.

## Your own Docker settings

The platform needs eight settings in `/etc/docker/daemon.json`: `userns-remap`, `live-restore`, `no-new-privileges`, `log-driver`,
`userland-proxy`, `ip`, `icc` and its networks in `default-address-pools`. Since 0.27 an installation and an upgrade add those and leave
everything else there as you wrote it: `data-root`, `dns`, `proxies`, `registry-mirrors`, pools of your own beside the platform's. The same
is true on the way back to an older release.

Two kinds of settings are not kept: another value for one of the eight (another user for `userns-remap` stays, if it has a range in
`/etc/subuid`), and what leaves containers without a network (`iptables`, `ip-forward` or `ip-masq` set to `false`, `"bridge": "none"`).
The upgrade names each, and the file as it was is `/etc/docker/daemon.json.before`. If Docker would not start with the result, nothing is
changed and the upgrade ends there. Docker starts again only when the text of the file has changed, and the apps keep running meanwhile.

**Up to 0.26** each upgrade put the platform's own file in the place of yours. With `data-root` in it that took all data away from the apps,
and going back did not help (R14-309). Nothing was deleted: put the line back, then `sudo systemctl restart docker` and `sudo pctl boot`.

## An installation from another tree or under another name

`--from COMMIT` names the commit that an installation runs now when it is not the checked-out one (a copy of the code). An
installation from before 0.13 that still has another install-path identifier (`/usr/local/lib/<name>`, `<name>-agent`) is
renamed first, with the script that releases up to 0.25 had: `host/migrate-id.sh` of `v0.25.0`, which says how at its top.

## Release keys

`release-signers` in the repository lists the SSH keys whose tag signatures the project vouches for, in git's
allowed-signers format. A first install copies it to `/etc/paas/release_signers`. A release may change the list
(a new maintainer, a rotated key); the change is taken over only after that release was verified with the keys
already trusted, so trust moves forward through signed releases only.

Check a release by hand:

```bash
git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile=/etc/paas/release_signers verify-tag v0.14.0
```

Until the project publishes signed releases, or for a commit you have reviewed yourself (a fork, a branch you
follow), pass `--unsigned`. The installer then says plainly that the code was not verified.

## For maintainers: publishing a release

`tools/release/publish.sh` makes a release and refuses without the VM release gate's evidence for its exact tree
([release-gate.md](release-gate.md)) and the repository's protection ([governance.md](governance.md));
[release-keys.md](release-keys.md) has the steps, how keys rotate, and what to do
when one is compromised. Keep the release keys off the servers that run the platform, ideally on a hardware key.
