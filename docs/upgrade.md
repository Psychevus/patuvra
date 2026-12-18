# Upgrading

An installation upgrades from the git checkout it was installed from:

```bash
cd platform                      # the directory you ran ./install.sh in
sudo ./install.sh --upgrade      # the newest release, after showing what changes
sudo ./install.sh --upgrade --to v0.14.0
```

What it does, in order:

1. Checks that this is a clean checkout of the repository and that the platform is installed.
2. Fetches tags from `origin` and picks the newest release tag (`vX.Y.Z`), or the one you name with `--to`.
3. **Verifies the tag's signature** against `/etc/paas/release_signers`: the release keys this server trusted
   when it was installed. A release is never verified against keys it brings along itself, so a tampered
   repository or a hijacked mirror cannot vouch for its own code. The signed tag must also name itself (a tag name
   moved onto another release's signed tag is refused: git checks the signature, not that the name matches) and
   the release must state the version its tag names.
4. **Never goes back by accident.** A release older than the one that runs is refused unless you pass
   `--allow-older`: a repository that dropped its newest tags, or moved a newer name onto an older signed tag,
   cannot take a server back to the bugs a newer release fixed. Going back on purpose:
   `sudo ./install.sh --upgrade --to v0.22.0 --allow-older`.
5. Shows the installed and the new version and asks. It keeps a copy of `/etc/paas` in
   `/var/lib/paas-upgrades/` (the last five; root's only, beside the state tree the console can write) and remembers
   the commit it came from. Going back extracts that copy only if it still has the digest it had when it was made.
   The commit it came from is the checkout's, unless the checkout is no longer the version that runs (it was moved
   to the new tag before the upgrade): then it is the signed tag of the version that runs (`v<version>`, verified
   against `/etc/paas/release_signers` as in step 3), and without one the upgrade stops before changing anything and
   asks for `--from <the commit that runs now>`. Up to 0.24 it was the checkout's alone, so a failed upgrade from a
   moved checkout went "back" to the release that had failed (R11-48).
6. Checks the release out and runs that release's own installer steps (preflight, bootstrap). Your apps keep
   running: only the control plane (`pctl`, the systemd units, the proxy configuration) is replaced. Timers and
   the console stay as they were; `/etc/paas/platform.toml` is never rewritten. While the modules are replaced the
   platform's timers are held (stopped, and the runs they had started allowed to finish first) and started again
   when the upgrade ends, whichever way: a timer that fired in between would run half of one version and half of
   the other. A scheduled job whose minute falls inside those seconds is recorded as missed (and runs late if it
   has `catch_up`). A `pctl` command you start yourself during the upgrade is not held: wait for it to end.
   From 0.24 bootstrap also records, once, the stored releases an older version wrote under ids it computed from other fields (`pctl release-integrity seal-legacy`), so root keeps using them: after that a stored release is used only if it matches its own id ([rollback.md](rollback.md)).
   The upgrade to 0.24 also creates the loopback registry again, once, on its volume (its images stay), so that it refuses deletes (`pctl image-gc --settle`, R11-27): for a few seconds, under the deploy lock, nothing pushes to it or pulls from it. The daily image collection starts the next night and removes nothing for its first week ([image-gc.md](image-gc.md)).
7. Waits until the front door answers, Bridge answers on `127.0.0.1:7070` if it answered before, and every app
   environment that served before serves again. If that does
   not happen within two minutes, it **goes back by itself**: the previous commit, `/etc/paas` exactly as it
   was before step 6 (what the failed version left there is kept beside the copy as `<time>-<commit>.failed.tgz`),
   its bootstrap, and a note of why (exit code 1, event `upgrade.rolled_back`). Data your apps wrote in the
   meantime is not touched; a release that changes your apps' databases is a separate matter
   ([rollback.md](rollback.md)). A success is recorded as `upgrade.succeeded` and in
   `pctl version` ("installed from v0.14.0 ...").
8. Gives the console broker its entries on what the upgrade itself wrote last (the record of step 7, whichever way
   it ended: `pctl broker-access apply`, as bootstrap does at its end). The proxy's configuration is rendered by the
   new version by the watchdog within 30 s of the timers starting again (with the timers off, by the next
   deploy).

**Upgrading to 0.23.0.** Up to 0.23.0 the record was written after bootstrap had set the broker's entries, and the
proxy's configuration was rendered again only by the next deploy (R11-46). After an upgrade to 0.23.0, run once:
`sudo pctl broker-access apply` (then `sudo pctl broker-access check` says "the broker reaches everything it is
given"); the doctor's "proxy: on-disk config differs from rendered routes" goes with the next deploy of any app.
And from 0.22, the directory of host control's socket stays as 0.22 made it (0700) until the next boot, so Bridge
cannot reach host control: its doctor, readiness and drift, the apps' logs and what root's units do for it (a
rollback, a backup run) fail, and the remote MCP's doctor, readiness, platform_context and drift_report answer
"internal error" (R11-47). After an upgrade from 0.22 to 0.23.0, run once: `sudo chmod 0711 /run/paas-hostctl
/run/paas-guard` (both socket units' own mode; a reboot does the same). From 0.24, `pctl broker-access apply` does it,
and the upgrade runs that.

## An installation from another tree or under another name

An installation made before it followed this repository (a copy of the code, a working name) moves in two steps.
`host/migrate-id.sh` renames what carries the install-path identifier (`PRODUCT["id"]`): the control plane's
folders, the AI operations account and its SSH files, the sudoers rule and the audit watches. It shows the changes
first and changes nothing; `--apply` makes them after keeping a copy of every file it touches; `--back` makes the
same move in the other direction. sshd and sudo are checked before they are used.

```bash
git clone https://github.com/Psychevus/patuvra && cd patuvra
git checkout v0.13.0
sudo host/migrate-id.sh oldname                  # what would change
sudo host/migrate-id.sh oldname --apply
sudo ./install.sh --upgrade --to v0.13.0 --from <commit that runs now> [--unsigned]
```

`--from` names the commit the installation runs now when it is not the checked-out one. If the upgrade does not
serve within two minutes, it goes back to that commit, as above, without that commit's own preflight (it may not
know what the newer version left behind). The name change stays. Keep a copy of `host/migrate-id.sh` outside the
checkout before you start: an older commit may not have it, nor `install.sh`. The whole way back by hand:

```bash
git checkout <commit that ran before>
sudo PAAS_MODE=production PAAS_ENABLE_TIMERS=1 PAAS_ENABLE_CONSOLE=1 host/bootstrap.sh
sudo /root/migrate-id.sh oldname patuvra --back --apply      # the kept copy; then that tree's bootstrap again
```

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

## Recovering from a failed upgrade

When going back fails as well (exit code 2), nothing has been deleted:

```bash
cd platform && git checkout <previous commit>     # printed by the upgrade, also in /var/lib/paas/install.json
sudo ./install.sh --yes                           # re-runs that version's steps; idempotent
pctl doctor
```

The configuration from just before the upgrade is in `/var/lib/paas-upgrades/<time>-<commit>.etc-paas.tgz`, and
the one the failed version left in `<time>-<commit>.failed.tgz` next to it. Up to 0.21.0 these were kept in
`/var/lib/paas/upgrades/`; copies made there stay where they are and nothing reads them any more.

## For maintainers: publishing a release

A release needs the VM release gate's evidence for its exact tree ([release-gate.md](release-gate.md)), a signed
tag, and the signed release files; [release-keys.md](release-keys.md) has the steps, how keys rotate, and what to do
when one is compromised. Keep the release keys off the servers that run the platform, ideally on a hardware key.
