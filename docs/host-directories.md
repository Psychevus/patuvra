# A directory of this server inside an app

For files that exist outside the app: a photo archive, a folder another program fills, a disk of its own for uploads. For
everything else a named volume is simpler: it is made, owned, backed up and moved by the platform.

It takes two yeses. The app's `paas.toml` asks for a directory by name and says where the app sees it:

```toml
[env.production]
host_dirs = { media = "/srv/media" }       # under /srv, /data or /mnt in the container
```

This server's own `/etc/paas/platform.toml`, which no commit can change, says which directory that is and who gets it:

```toml
[host_dirs.media]
path = "/srv/media"                        # must exist; no symbolic link on the way
grants = ["shop/production:rw", "gallery/production:ro"]
```

`pctl validate APP` says what is missing on either side. Two apps may share a directory. Previews never get one, only the
service that answers requests has it, and it is not possible under `/etc`, `/usr`, `/var/lib/docker` and the like.

## Whose the directory has to be

Containers run in a range of user numbers of their own: user 10001 in the container is user 110001 on this server. A
directory made with `sudo mkdir` belongs to root, so the app starts, answers, and fails at its first upload. The deploy and
`pctl doctor` name the user:

```bash
sudo chown 110001 /srv/media               # and -R, when it is to change files that are there already
```

The platform does not do that by itself: the directory is yours, and other programs may use it.

## What else to know

* Its files are in the nightly backup, as the volumes that `[backup] volumes` names are, and travel to a [warm standby](standby.md).
  A SQLite file in it is copied by SQLite itself while its program goes on writing, and the restore test compares the directory's
  files too (both since 0.27; until then only volumes had that).
* What it held on another day: `sudo pctl recovery files /srv/media --to /root/media` puts it into a new directory, never over
  what is there now ([runbooks/backup-restore.md](runbooks/backup-restore.md#one-volume)).
* A clone of the environment asks for the same directory, and is refused until `platform.toml` grants it to the new name too
  (`:ro` is the careful answer: it is production's). Without it, take the line out of the clone's table in Git.
* `pctl rehearse` is refused for an app that has one: it works on copies, and the directory is not copied.
* A release that is rolled back gives the files back no more than a volume: [rollback.md](rollback.md).
* **Taking a grant away stops nothing that runs.** The container keeps the directory until it is started anew, the next deploy
  of that app is refused, and should its containers go away they are not started again; the doctor and a message say so.
  Take the line out of the app's `paas.toml` first, then the grant out of `platform.toml`.
