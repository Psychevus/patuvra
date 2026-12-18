# Beta checklist

The eight scenarios of [beta.md](beta.md), each with what to do, what "done" means, and what to paste when it
fails. Do them in any order on your own server; tick the ones you did in the **Beta report** form. The console's
Getting started card and `pctl guide` say at any time what the next step is; this page does not replace them.

When something fails, in every scenario:

1. `sudo pctl doctor` and, for an app, `pctl explain APP ENV`: they say what was observed and the next step.
2. If that does not help, open a report and paste `sudo pctl report`, the doctor's output and the end of the log
   it names, after removing domains, addresses and names you do not want public (beta.md, "What you agree to").

## 1. Install on a fresh server

A server with Ubuntu 24.04 or Debian 12 that has never had Patuvra, 2 GB of free memory and 20 GB of free disk
([install.md](install.md)).

```bash
curl -fsSLO https://psychevus.com/patuvra/get.sh && less get.sh
sudo bash get.sh --domain example.com
```

**Done when** the installer ends without an error, `sudo pctl doctor` shows no critical or high finding, and
`pctl console` (in an SSH session with `-L 7070:127.0.0.1:7070`) prints a link that opens Bridge.
Note how long it took and whether any question was unclear.

## 2. Deploy three kinds of app

* a ready-made app: Bridge's catalog, or `pctl catalog list`, then `sudo pctl catalog launch ID --name NAME`;
* a repository with a Dockerfile;
* a repository without one (a recipe picks the build: `pctl build recipe APP` shows which).

Desired state first (install.md, "After the install", step 2: `sudo pctl setup --apply` for everything on this
server), then each app from Bridge's "New app" or its repository.

**Done when** each answers on its address and `pctl status` lists it healthy.

## 3. A private repository

Connect a private repository on GitLab, Gitea or GitHub: `sudo pctl repo connect APP URL` prints a deploy key to
add on the forge (read-only). Push a change to the branch the app follows.

**Done when** the change is deployed without you running anything (`pctl status` shows the new release), and
`pctl repo check APP` passes.

## 4. A database, a schema change and a rollback

`sudo pctl service create postgres NAME`, bind it to an app in its `paas.toml`, deploy. Then deploy a release that
changes the schema (a migration that adds a column), and roll back: `sudo pctl rollback APP ENV`.

**Done when** the rollback either switches back, or stops and says the schema changed since that release ran and
what you can do ([rollback.md](rollback.md)). Both are correct; say which you saw and whether the message was clear.

## 5. A second person and a passkey

`sudo pctl users invite EMAIL --role deploy` prints an invitation link. The second person opens it, signs up and
adds a passkey; then signs in with it.

**Done when** they are listed in `pctl users list` with a passkey, and see only what their role allows.

## 6. Reboot

`sudo reboot`. Wait two minutes after the server answers SSH again.

**Done when** `pctl status` lists every app healthy again without you starting anything, and the doctor shows no
new critical or high finding.

## 7. Back up and restore

`sudo pctl service backup NAME`, then `sudo pctl service drill NAME`: it restores the backup into a throw-away copy
and checks it. For a volume, `sudo pctl backup run` and `sudo pctl backup restore-test`.

**Done when** the drill reports the restored copy matches ([runbooks/backup-restore.md](runbooks/backup-restore.md)).

## 8. Upgrade

When a newer release comes out: `cd /opt/patuvra && sudo ./install.sh --upgrade` ([upgrade.md](upgrade.md)).

**Done when** it ends without an error, `pctl status` shows every app on the release it had, and the doctor shows
no new critical or high finding. If it went back by itself, paste its last lines.
