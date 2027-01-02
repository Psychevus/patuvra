# Export: everything this server keeps for you, in open formats

```bash
sudo pctl export --to /mnt/disk/export-2026-12-31      # a new directory
sudo pctl export --check /mnt/disk/export-2026-12-31   # later: is every file as it was written, and did this server write it
```

`pctl export` writes one directory with every app's configuration, every database, every backed-up volume, the directories your
apps were given and the images that were built here. Each of them is in a format that needs nothing from this platform. It also
says where this server's data lives and where copies of it go. It is for leaving, for an audit, for a second opinion, and it is
enough to make a new server from, together with the recovery kit.

It exits 1 when something that should be in it is not; `README.md`, `manifest.json` and the answer name it.

| Option | |
|---|---|
| `--no-volumes` | leaves out the files of the apps. A server made from it has the databases and no files |
| `--pause S` | how long an app's containers may stand still so that its files are of one moment (10 seconds unless you say otherwise) |
| `--no-pause` | nothing stands still; what was written meanwhile is of two moments, and is named |

## What is inside

| File | Format | How to read it without this platform |
|---|---|---|
| `state.bundle` | git bundle | `git clone state.bundle state`: every paas.toml and the app secrets, still encrypted with age |
| `apps/APP/ENV/active.json`, `spec.json` | JSON | the release each environment runs, as it was applied |
| `services/NAME/roles.sql` | SQL (`pg_dumpall --roles-only`) | `psql -f roles.sql`; it holds the roles' password hashes |
| `services/NAME/databases.sql` | SQL | `psql -f databases.sql` makes each database with its owner, encoding, settings and privileges |
| `services/NAME/DB.sql` | plain SQL (`pg_dump -Fp`) | `psql -d DB -f DB.sql`, on the same or a newer PostgreSQL major version. What cannot be in a file's name is written as `%2F`; a database called `roles` or `databases` is `roles (database).sql` |
| `services/NAME/users.sql`, `DB.sql` of a MariaDB service | SQL (`mariadb-dump --databases`) | `mariadb < DB.sql` makes the database and fills it, `mariadb < users.sql` the logins with their rights and password hashes |
| `services/NAME/dump.rdb` | RDB | Valkey or Redis loads it as its `dump.rdb` |
| `volumes/VOLUME.tar` of an S3 service | POSIX tar (pax) | its files are `buckets/BUCKET/KEY`; `user.content-type`, `user.metadata` and the others beside them are extended attributes (`tar --xattrs`) |
| `services/NAME/roles.sql`, `schema.sql`, `data.sql`, … of a Supabase stack | SQL as the Supabase command line writes it | in that order into a new Supabase database; its Storage files and functions are in `volumes/` |
| `services/NAME/vault.sql.age` | SQL, encrypted | the secrets of the stack's Vault: `age -d -i KEY vault.sql.age`, with the key `host.agekey` of the recovery kit |
| `volumes/VOLUME.tar`, `directories/NAME.tar` | POSIX tar (pax) | `tar --xattrs --warning=no-unknown-keyword -xpf VOLUME.tar` as root keeps owners and modes. Links are stored as links. A SQLite file is the copy SQLite made of it, without its journals |
| `images/` | OCI image layout | `tar -C images -c . \| docker load`, or `skopeo copy oci:images:NAME …` |
| `server/NAME.tar.age` | tar, encrypted | the platform's own state and settings. Among them are the keys of the backups' storage: `age -d -i KEY NAME.tar.age \| tar -x` |
| `restore/` | JSON lines | which of these files belong together, for `pctl recovery restore` |
| `manifest.json`, `manifest.mac` | JSON | every file with its size and SHA-256, and proof that this server wrote the list |
| `README.md` | Markdown | the same list, the counts, what was left out, and where the data lives and goes |

The directory and every file in it are root's only (0700 and 0600). Each file is created fresh, never over an existing file and
never through a link. The target directory must not exist. Before it starts, the export checks that the disk has room.

## One moment

Files that belong together have to be of one moment: a photo and the list that names it. The export reads an app's volumes and
looks whether anything in them was written meanwhile. When nothing was, the copy is what was there, and nobody noticed. When
something was, it takes a second copy, and brings that up to date while the app's containers stand still (`docker pause`): only
what changed is read then, usually for less than a second. Visitors wait for that long; no connection is cut.

* All volumes and directories that the same containers write are of the same moment.
* It never takes longer than `--pause`. When what changed is too much to be read in that time, the containers are not stopped at
  all, or they go on at once. The files are then read while the app writes, and the export says so and names the figure to try.
* They go on whatever happens to the export: a second process lets them go on when the first was killed or hangs.
* The second copy needs room for the largest app's files once more, next to the export.
* A database is dumped from one moment of its own (`pg_dump`'s snapshot), and that is some seconds or minutes before the files.
  `manifest.json` has the time of each.

## A new server from an export

On a machine that has the platform and nothing else ([install.md](install.md)):

```bash
sudo pctl recovery restore --kit kit.tgz --repository export:/mnt/disk/export-2026-12-31         # says what it would do
sudo pctl recovery restore --kit kit.tgz --repository export:/mnt/disk/export-2026-12-31 --yes
```

It is the restore of a lost server ([disaster-recovery.md](runbooks/disaster-recovery.md)) with the export in the place of the
backups: the same steps, the same comparison of each database with what it held when it was dumped, and the same way on after it
was cut off. The kit is needed, because an export holds no key. It also shows who wrote the export: nothing of one is used
before every file in it is what the server of that kit wrote. The new server begins with no backups of its own.

## What is not inside, on purpose

* **The keys.** They are in the recovery kit (`pctl recovery-kit`), which is made and stored apart. An export alone opens neither
  the apps' secrets, nor the backups, nor the Vault of a Supabase stack.
* **Preview databases.** They are disposable copies and are never exported, as they are never backed up.
* **Volumes that no backup takes** (`[backup] volumes` in the app's paas.toml does not name them). They are listed by name.
* **A dump of a stopped database.** Its volume is here as the engine left it, and a restore puts that back.

## Where the data lives and goes

The README's section of that name is written from this server's own configuration at the time of the export:

* live data: this server, its state tree, `/etc/paas` and its Docker volumes;
* backups: the restic target (provider, endpoint, and the location the provider states), or "none configured";
* the warm standby, if one is paired, and what is shipped to it ([standby.md](standby.md));
* that visitors pass through this server's edge, and that a tunnel or an AI provider, when connected, sees traffic or
  questions (`pctl integrations list` names them).

It describes configuration, not network captures. It says nothing about the hosting provider's own copies of the disk.

## Limits

* An export is not a backup: your apps' data in it is not encrypted, nothing drills it, and it holds everything an attacker would
  want. Delete it when you are done.
* **Deletion cannot be proved.** Deleting an export, or data on the server, is only as final as the disk under it: a file system,
  an SSD and a provider's snapshots may all keep what was deleted. This platform claims nothing else.
* An app that a program of the server itself writes to, outside of any container, cannot be made to stand still. It is named.
* A volume with more than 200 directories one in the other is read while its app writes.

Proof: `tests/realistic/export_e2e.py` with PostgreSQL, a Docker volume and git, read back with ordinary tools only;
`poc/lost-server-guest.sh`, where a server in use is exported, lost, and made again from the export and the kit, with the same
releases, rows, files and keys. Unit tests: `tests/unit/test_export.py`, `test_openrepo.py` (compared with restic itself),
`test_standstill.py`. Results: `release/evidence/review17/`.
