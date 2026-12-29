# Export: everything this server keeps for you, in open formats

```bash
sudo pctl export --to /root/export-2026-12-15     # a new directory; --no-volumes leaves the volumes out
```

`pctl export` writes one directory that holds every app's configuration, every database and every backed-up
volume, in formats that need nothing from this platform to read. It also writes a statement of where this server's
data lives and where copies of it go. It is for leaving, for an audit, or for a second opinion. For recovery, use the
backups (docs/runbooks/backup-restore.md), which are encrypted and drilled.

## What is inside

| File | Format | How to read it without this platform |
|---|---|---|
| `state.bundle` | git bundle | `git clone state.bundle state`: every paas.toml and the app secrets, still age-encrypted |
| `apps/APP/ENV/active.json`, `spec.json` | JSON | the release each environment runs, as it was applied |
| `services/NAME/roles.sql` | SQL (`pg_dumpall --roles-only`) | `psql -f roles.sql`; it holds the roles' password hashes |
| `services/NAME/DB.sql` | plain SQL (`pg_dump -Fp`) | `createdb DB && psql -d DB -f DB.sql`, on the same or a newer PostgreSQL major version |
| `services/NAME/dump.rdb` | RDB | Valkey or Redis loads it as its `dump.rdb` |
| `volumes/VOLUME.tar` | POSIX tar (pax) | `tar -xpf VOLUME.tar` as root keeps owners and modes; links are stored as links; a SQLite file is the copy SQLite made of it, without its journals (0.27) |
| `manifest.json` | JSON | every file with its size and SHA-256 |
| `README.md` | Markdown | the same list, the counts, what was left out, and where the data lives and goes |

The directory and every file in it are root's only (0700 and 0600). Each file is created fresh, never over an
existing file and never through a link. The target directory must not exist. Before it starts, the export checks
that the disk has room for the databases as they are on disk plus the volumes.

## What is not inside, on purpose

* **The keys.** The secrets stay encrypted in the state repository. The keys that open them, and the backups, are in
  the recovery kit (`pctl recovery-kit`), which is made and stored apart. An export alone cannot decrypt anything.
* **Supabase stacks.** They are listed as left out. Their parts (database, storage, auth) need their own tools; the
  stack's database can be dumped with `pg_dump` from its container.
* **Stopped services.** They are listed as left out; start one to export it.
* **Preview databases.** They are disposable copies and are never exported, as they are never backed up.
* **Volumes that no backup takes** (`[backup] volumes` in the app's paas.toml does not name them) and the **directories of this
  server** apps were given ([host-directories.md](host-directories.md)). They are listed as left out, by name (0.27).

## Residency statement

The README's section "Where this server's data lives and goes" is written from this server's own configuration at
the time of the export:

* live data: this server, its state tree, `/etc/paas` and its Docker volumes;
* backups: the restic target (provider, endpoint, and the location the provider states), or "none configured";
* the warm standby, if one is paired, and what is shipped to it (docs/standby.md);
* that visitors pass through this server's edge, and that a tunnel or an AI provider, when connected, sees traffic or
  questions (`pctl integrations list` names them).

It describes configuration, not network captures. It says nothing about the hosting provider's own copies of the
disk.

## Limits

* The export is a copy taken while the apps run. Each database dump is consistent on its own (pg_dump's snapshot), and so is
  each SQLite file. The other files of a volume are read one after another: files that belong together may be of two moments. A
  database SQLite could not copy, and a file that became shorter while it was read, are named with what was left out.
* The volume walk runs as root over the volume's directory. Links are stored, never followed, also when an app puts one in
  the place of a directory or a file meanwhile (0.27).
* An export is not a backup: it is not encrypted, nothing drills it, and it holds everything an attacker would want.
  Delete it when you are done. Deleting it is only as final as the disk under it: no deletion proof is offered.

Proof: `tests/realistic/export_e2e.py`, run against PostgreSQL 17, a Docker volume and git. The SQL loads into a new
PostgreSQL with `psql` alone and gives back every row. The tar gives back the file and stores the link to
`/etc/passwd` as a link with no contents. The bundle clones. An existing or relative target is refused before
anything is written. Result: 6 of 6 (`release/evidence/sovereignty/export_e2e.jsonl`). Unit tests:
`tests/unit/test_export.py`.
