# Stateful services (databases, caches, buckets for files)

Patuvra runs databases, caches and stores for files itself, as first-class infrastructure with a lifecycle of their own.
Apps deploy blue/green; a database does not. It outlives every release, keeps its data on its own
volume and is never replaced by a switch. External providers (Neon, Supabase) stay fully supported
and optional (Integrations).

Engines today:
- **PostgreSQL 17.12**, with `pg_stat_statements`;
- **MariaDB 12.3.4** (0.28), for apps that speak MySQL: WordPress, most PHP programs, Laravel, Ghost ([below](#mariadb-kind--mariadb));
- **Valkey 8.1.12** (Redis protocol);
- **S3 buckets** (0.28), for files an app keeps outside its own volume: the Versity Gateway 1.12.0 ([below](#s3-buckets-kind--s3));
- **Supabase-compatible data plane** (`kind = "supabase"`, 0.13): supabase/postgres 17.6.1.136 with Auth,
  the Data API and the API gateway, for apps written against Supabase (section below).

All are pinned by image digest in `pctl/services.py` (`CATALOG`). A minor update changes only that
table.

## Records root trusts only after checking (`pctl service check`)

`/var/lib/paas/services/<name>/service.json` can be written by the Bridge broker, so root reads it as a claim: the
container, volume and network names must be the ones pctl derives from the name, the image the official repository
pinned by digest, the address inside the service's own /24 of 172.30.0.0/16, CPU and memory in range. A record that
differs is refused ("changed outside pctl") and the service is left alone. `pctl service check` lists such records.

## Model
| Decision | Choice | Why |
|---|---|---|
| Tenancy | **One engine instance per service**, many databases inside it; apps share a service by choice | Isolation (crash, configuration, upgrade blast radius, memory limit) at about 30–45 MB idle per Postgres instance on a 12 GiB host. One shared cluster would save little and couple every app's upgrade and restore. |
| Network | Its own **internal** Docker network (no egress, no published port, no host route); a **fixed address** chosen by the platform | Only bound apps can reach it. Apps connect by address, so Docker's DNS is not needed on the data path (lesson of 0.6). Docker gives the apps their addresses out of the upper half (127 containers at the same time), so none ever has the service's. |
| Between the apps | In that network an app reaches the service and its own containers, no other app's: a **fence** in the kernel (nftables, table `bridge paas_services`), loaded before Docker starts | Sharing a database is no reason to share anything else. An app that is to call another one uses its public name. `pctl audit` says when the fence is not there; `pctl registry-fence apply` loads it. |
| Data | Its own named volume, used by exactly **one** container | The single-writer guard refuses to start the service while any other container (running or stopped) mounts the volume. Drills restore into a separate, throw-away volume. |
| Privileges | Engine runs as its own uid (postgres 70, valkey 10079, mariadb 10080, s3 10081, reserved by policy), `--read-only`, `cap-drop ALL`, no-new-privileges, memory, CPU and pids limits | The superuser cannot log in over the network (`pg_hba`: reject, ahead of every allow rule). Valkey's default user is disabled. |
| Credentials | Generated, never chosen; **age-encrypted on disk** (`/etc/paas/services/<name>/`); delivered like any secret | Bindings default to a file in `/run/secrets/<NAME>` (tmpfs, 0400). `inject = "env"` is opt-in for frameworks that only read environment variables. The boot path restores them without Docker. |
| App access | Per app environment: **own database and own role** (`<app>_<env>`), CONNECT only to it, no superuser, CREATEDB or CREATEROLE rights, a connection limit | Staging can never share a database with production: the environment is always part of the name. A database that exists is bound only by the role that owns it (PostgreSQL's catalogue decides, not the service record), and a seed copies only a database one of the same app's environments owns: `database` in paas.toml names a database of the app's own, never another app's (R11-19). `postgres`/`template1` CONNECT is revoked from PUBLIC. Valkey: an ACL user per binding without `@dangerous` (no FLUSHALL, CONFIG, …). |
| The platform's own look | In an app's database the platform reads, copies and restores as a **role made for that one session**, which may do nothing elsewhere; the superuser asks the catalogue only, by PostgreSQL's own names | A view, a function, a cast or an index is the app's to write, and runs with the rights of whoever meets it. See [below](#with-whose-rights-the-platform-works). |
| Admission | Service memory counts against `platform.memory_budget` together with apps | A database cannot be created if it would not fit; nothing is overcommitted silently. |
| Sizing | Derived from the memory budget (`pg_settings`) | `shared_buffers` 25 %; `max_connections` budget/6, between 20 and 100; `work_mem` sized so that buffers plus all connections fit the container limit; checkpoints, slow statements over 500 ms and I/O timing are logged. |

## Binding an app (Git is the source of truth)
```toml
# apps/shop/paas.toml
[bindings.DATABASE_URL]
service = "main"        # pctl service create postgres main
kind = "postgres"       # optional check
database = "shop"       # optional; the database is always "<name>_<env>"

checks = ["SELECT count(*) > 0 FROM orders"]   # optional: restore checks, run as the app after each drill

[bindings.CACHE_URL]
service = "cache"
inject = "env"          # optional: environment variable instead of /run/secrets/CACHE_URL
```
`scheme = "postgresql"` (0.27) lets the address begin with `postgresql://`, which SQLAlchemy asks for; without it
it begins with `postgres://`, as it always did. PostgreSQL's own programs and drivers take both. For MariaDB the address begins with
`mysql://`, or with `mariadb://`, `mysql2://` or `mysql+pymysql://` when `scheme` says so (without the `://`).

An app that wants host, name and password each for itself gets them with `outputs`, under the names it knows (0.28; Supabase and S3 have
outputs of their own):

```toml
[bindings.DATABASE_URL]
service = "press"
kind = "mariadb"
inject = "env"
outputs = { url = false, host = "WORDPRESS_DB_HOST", user = "WORDPRESS_DB_USER", password = "WORDPRESS_DB_PASSWORD", database = "WORDPRESS_DB_NAME" }
```
The parts are `url`, `host`, `port`, `user`, `password` and `database`; `true` delivers one as `DATABASE_URL_HOST` and so on, `url = false` leaves the
address itself out.

`checks`: up to 10 single `SELECT`/`WITH` expressions (no `;`, at most 500 characters), each must
return true. They run in the drill's throw-away copy, as the app's own role, in a read-only
transaction.
Bridge > Launch writes such lines for an app whose code asks for a database: the services this server runs stand under the variable, and
you choose one ([onboarding.md](onboarding.md#an-app-with-a-database)).

On deploy, the platform creates the database and role (idempotent), seals the credentials, attaches the
release's containers to the service network and delivers the URL. Bindings are part of the release
identity, so changing one is a new, health-gated release. Previews never get the app's bindings: only what
`[env.preview.bindings.NAME]` declares, PostgreSQL, MariaDB and S3 only, always in a database (or bucket) and role of their own
(`<db>_pr_<n>`). `seed = "production"` starts that database as a copy of production's (owned by the preview's
role, copied `cron.job` rows switched off); it is left out of backups and `paas-db-jobs` and dropped with the
preview. A regular environment can start the same way: `seed = "<env>"` in `[env.<env>]`
(docs/environments.md).

**An app rollback is not a schema rollback.** Rolling an app back never touches its database. Each deploy
records the schema and the migration ledgers of its databases, and a rollback to a release that ran on another
schema waits for a person to confirm it (the watchdog holds instead of rolling back): [rollback.md](rollback.md).
A release that ran an irreversible migration needs a forward fix or a restore.

## With whose rights the platform works
An engine is shared by apps that need not trust each other, and what an app puts in its database runs when somebody looks at it. So the platform never
looks with the engine's own rights:

- **What a deploy asks, a backup's proof, a drill's comparison**: a role (`paas-read-…`; in MariaDB a login at the socket) that may read this one database, in a
  transaction that changes nothing. It is gone when the work is done; one that a killed run left goes a day later, and none is ever in a backup.
- **A restore, a preview's copy, a database brought back to a moment**: the superuser makes the database, its schemas and extensions and what a superuser owned. Tables,
  functions and views, every row, key and index are made by a role for that one load, or by the preview's own. In MariaDB the views of a restore come last, when the tables
  of every database are there, made by a login that may read all of them and write in none.
- **Scheduled SQL** (`cron.job` in a PostgreSQL database, run by `paas-db-jobs`): a job signs in as the role it names, which has to be the one that owns the job tables or one
  that role is a member of; never as a superuser. If a superuser owns the tables, as after an import by hand, it is the database's owner. If the schema and the two tables
  belong to several roles, nothing of them runs until all three belong to one; `paas-db-jobs list` and the unit's log say so. The program is not
  installed by itself: copy `host/db-jobs/paas-db-jobs` to `/usr/local/sbin/` and its `.service` to `/etc/systemd/system/`, and do the first again after an upgrade that names it (`pctl upgrade-list`).
- **MariaDB's binary log**, replayed for a [moment](pitr.md#mariadb): rows are written as they were; a statement that could call a function runs as the login it belongs to. What cannot be
  brought back that way is named at the end of the restore and stops nothing.

An extension, an event trigger or a publication of all tables needs a superuser: `docker exec` as root is the way to them, as before, and a restore brings them back. A
[Supabase plane](#supabase-compatible-data-plane-kind--supabase) belongs to one app; within it, what that app writes may act with the plane's administrator's rights. Tried with an app that has put a trap in every one of
these ways: `tests/realistic/pg_rights_e2e.py`, `tests/realistic/mariadb_rights_e2e.py`.

## Backups, drills, recovery
- **Backup** (`pctl service backup NAME`; nightly with the platform backup):
  - Postgres, per database (the engine's own `postgres` included, once something is in it: some apps are pointed at it,
    and until 0.25 it was left out without a word): a session of a role that may only read opens `REPEATABLE READ, READ ONLY` and exports its
    snapshot; `pg_dump -Fc --snapshot=<id>` streams the dump **from that snapshot** while the same
    transaction records the evidence the drill will check:
    - a content fingerprint of every table (row count plus an order-independent sum of 64-bit row
      hashes, so a changed row is caught even when the count is the same);
    - every sequence's state;
    - the schema in 12 sections (columns, constraints, indexes, views, functions, triggers, types,
      extensions, row-level-security policies, RLS flags, privileges, database settings);
  - plus the cluster's roles (`pg_dumpall --roles-only`) and their fingerprint (attributes,
    memberships, settings, SHA-256 of each password verifier, never the verifier itself);
  - Valkey: an RDB snapshot and its key count;
  - streamed in constant memory into the encrypted restic repository, with the SHA-256 of each dump.
    If the snapshot session fails, the backup falls back to a plain dump and records that it has no
    content proof (`fingerprint_error`), never a fake one.
- **Drill** (`pctl service drill NAME`; Bridge > Data > "Prove restore"): restores the latest backup
  into an isolated instance (no network, its own volume, the service's exact engine digest,
  `--data-checksums`, password authentication for every role but the superuser), then proves, in order:

  | Level | Proven when |
  |---|---|
  | restored | the instance starts and `pg_restore --exit-on-error` succeeds |
  | bytes | the restored stream's SHA-256 equals the backup's |
  | roles | the roles fingerprint is identical (checked **before** any recovery step can change a role) |
  | content | every table's fingerprint is identical; mismatches are named (table) |
  | schema | all 12 sections identical; mismatches are named (section) |
  | sequences | identical, or ahead of their data (sequences are not transactional: a backup under load can see them move). A sequence **behind** the largest value in its column fails the drill |
  | app-login | the bound app's role logs in with its own sealed password over SCRAM and reads every table it is granted |
  | app-checks | the binding's declared `checks` all return true, run as the app, read-only |

  If the app's password was rotated after the backup, the drill re-applies the current sealed password
  (what a real restore plus deploy does), proves the login again, and says so in the result.
  The live service is never touched; the instance and its volume are removed. A failed drill exits
  with status 3 and names what failed (table, schema section, role, sequence, check); Bridge shows the
  levels as a chain and the failure in words. Backups taken before 0.9 carry no fingerprints: their
  drills compare row counts only (exact on quiet data, else within max(10, 2 %)) and say so. Valkey
  drills compare the key count: Valkey has no schema or roles to prove.

  **Measured with what.** Every backup records a short hash of each fingerprint query
  (`fingerprint_def`: per schema section, plus content and sequences). When a later release measures
  a section differently, its drill names that section under `not_comparable_sections` and fails with
  "measured differently since this backup: take a new backup". It does not report a schema difference
  the data never had, and it proves nothing it could not compare. This came from a real false alarm:
  a backup taken before the CHECK-constraint fix "differed" in five sections after the upgrade.
  Backups from before this record keep failing such a comparison, with a note saying why it may be a
  measurement change. Since 0.26 a release measures a section with the query the backup was made with when it still
  knows it (all of 0.9 to 0.25), and `pctl service restore` keeps data whose only flaw is a section that could not be
  compared: it names the section in `to_know`.

  **The same schema, written in two ways.** PostgreSQL keeps an expression parsed, and what it writes after a dump and a
  restore can differ from what it wrote before: `CHECK (status IN ('new', 'paid'))` on a `varchar` column moves a cast,
  `a BETWEEN 1 AND 5 AND b = 1` loses a pair of parentheses. So default values, constraints, indexes, views, triggers and
  policies are compared without casts, parentheses and spaces: every name, operator and literal, in its order. Up to 0.25
  a database with such a constraint had a drill that failed each time, although its backup was sound.
- **Recovery levels this gives** (single server; no claims beyond them):
  - logical restore of any database to its last backup (RPO: the backup interval, nightly by default);
  - any second inside a window you choose, for a PostgreSQL, MariaDB or Valkey service with point-in-time recovery on: [pitr.md](pitr.md);
  - whole-host loss is covered once the restic repository is off the server (R2) and the recovery kit is confirmed:
    [runbooks/disaster-recovery.md](runbooks/disaster-recovery.md);
  - a warm standby with minutes of loss: [standby.md](standby.md). There are no replicas and there is no high availability
    inside one server.
  - A setting made with `ALTER DATABASE postgres SET …` is not in a dump of that database; make it again after a restore.
- **Deletion protection:** `pctl service delete NAME --confirm NAME` refuses while any app is
  bound. It keeps the service's volumes (a Supabase plane has up to five), names them all and says how the service comes back
  (`pctl service restore NAME --kept`) and how its data goes for good. `--purge` also needs a backup of every database from the last 24 h, and asks the
  repository whether it really holds them (0.26: before, the service's own record was enough). A service nothing was ever
  put in can be purged without one. The backups stay, and so do the service's record and its sealed passwords
  (`/var/lib/paas/services/.retired-NAME-*` and `/etc/paas/services/.retired-NAME-*`), because a restore needs them. When nobody
  will ever want that data back, remove these directories and the service's snapshots.

## Putting a service back (`pctl service restore NAME`)
For a service whose record is here and whose data is not: its volume was removed, its disk is damaged, or the whole
server was restored ([disaster-recovery.md](runbooks/disaster-recovery.md) calls this for every service).

```bash
pctl service restore main                      # the last complete backup
pctl service restore main --from 2026-12-21    # an earlier one: a day, a time (2026-12-21T03:15) or a snapshot's id
pctl service restore main --to latest          # no backup: its own point-in-time archive, to the last write it can read
pctl service restore main --to 2026-12-21T03:15:00Z   # the engine as it was at a moment (point-in-time recovery must be on)
pctl service restore main --replace --confirm main    # into the place of what it holds now, damaged or not (kept beside it)
pctl service restore main --kept --confirm main       # go back to what it held before such a restore
```

The first two also bring back a service that was deleted with `--purge`. `--from` and `--to` exclude each other;
`--to` needs point-in-time recovery ([pitr.md](pitr.md)). When the archive holds more than the last backup, a plain
`restore` names both ways and does nothing until you pick one.

It never writes over data: it stops while the service's volume exists. It fills an engine that has no network, compares
what is in it with what the backup recorded about itself (the drill's own levels, above), and only then starts the service
under its own address. The other parts of a Supabase plane are stopped until then. A difference stops it and removes what it made; `--accept-differences` keeps the result and
names them. Release commands that ran after that backup are marked, and the next deploy asks ([rollback.md](rollback.md#restores)).

**A restore that is cut off.** An SSH connection that breaks ends nothing: like every command that has begun to change the
server, a restore goes on without its terminal. When it is killed or the server loses its power, the service never starts on
half a volume, and within a minute or two the watchdog does what is still possible, three times an hour at most:
- the backup's data was whole already: it does what was missing (`service.restored`); a new base backup for point-in-time
  recovery is taken by itself (`systemctl status paas-base-NAME`);
- it was not, and the service held something before (`--replace`): that is put back and started, and you are told
  (`service.restore_undone`). Give the command again for the backup;
- it was not, and there was nothing before: the service stays down until you give the same command again, which starts over.
  `pctl doctor` names it.

**A Supabase plane whose database is there and something beside it is not:** the root key of its Vault, the files of its Storage,
the code of its functions or its certificate, each in a volume of its own. Such a plane does not start (Docker would make an
empty volume, and the engine a new key, with which no secret of the Vault can be read), and `pctl service restore NAME`
brings back only what is gone: the key from its sealed copy on this server, files and code from the newest backup that has
them. The database stays as it is. After a new certificate, the watchdog starts the environments that use the plane again,
one after another and within a minute or two: an app reads it when it starts (`app.restarted`; by hand: `pctl restart APP ENV`).

**Files of Storage that its database lists and the disk does not have** are looked for in each backup, which keeps what is there
and says the rest; the doctor names them. The same command brings each one back from the newest backup that has it. What
no backup has is named; delete those objects through the Storage API, and the next backup is quiet about them.

**A database whose files are damaged, while apps still use it.** The engine does not come up; `pctl service show NAME`
shows what the engine itself says (`FATAL: database files are incompatible with server`, and the like). The service cannot
be stopped the ordinary way (its apps are bound to it, and the backup a clean stop takes cannot be made of a broken engine),
and so its volume cannot be removed either. Instead, put another state in its place and keep what is there:

```bash
pctl service restore main --replace --confirm main              # the last backup, in place of the damaged data
pctl service restore main --to latest --replace --confirm main  # every write up to the last the archive can read (point-in-time recovery on)
```

What was there moves into a volume of its own (`paas-svc-main-data-before-<time>`), by name and at once, whatever it weighs;
it is in no backup, so the doctor names it and it stays until you remove it (`docker volume rm …`). `pctl service restore main
--kept --confirm main` puts it back, so a restore that was the wrong answer costs nothing. The bound apps keep
their address and password: they go on without a new deploy as soon as their code connects again. (Should the address be another one, on a
server whose networks were made anew, the answer says so, and the watchdog starts them again.) A restore that is cut off is settled as
above, and `--kept` still leads back to the original. The same command given before the watchdog came by does it too. When only the last steps
are missing and a newer backup has been made since, `--replace` does neither by itself: it names the command that ends the first restore, and
the one for the newer backup. `pctl service stop NAME --confirm NAME` stops a
service under its apps, or when no backup can be taken, for the rare case where that is what you want.

## Engine updates (`pctl service update NAME`)
A service runs the engine image it was created with. When a platform release pins a newer build of the same major version
(security fixes come this way), the doctor names the services that are behind:

```bash
pctl service update main                  # what it runs, what this release has, whose apps wait: changes nothing
pctl service update main --confirm main   # does it
```

A fresh backup is taken, restored in a throw-away engine of the **new** version and compared. Only then the service is
stopped and started on the same volume with the new image: seconds, and the only time its apps wait. It has to be healthy,
say the new version, and hold the databases it held; otherwise the old image is started again. Nothing updates an engine
by itself.

**A new major version** (17 to 18) has another data directory, so it is a new service and a copy, never an update:
1. create the new service beside the old one and bind a staging environment to it;
2. stop the app and copy: `docker exec paas-svc-old pg_dump -Fc -U postgres DB`, restored into the new one with
   `pg_restore`;
3. test staging, then change `[env.production]`'s binding in paas.toml and deploy; keep the old service until you are
   sure, then delete it.

## Resizing (`pctl service resize NAME --memory SIZE`)
The engine's memory limit changes in place, with no restart and no interruption. The engine settings sized from it
(`shared_buffers`, `work_mem`, connections) follow at its next start. For a Supabase plane, `--memory` is the whole
plane: the engine gets what Auth, Data API, gateway, TLS, Storage and the others leave. Guards:
- **Lower:** refused below twice the engine's peak since it started (cgroup `memory.peak`), or when the peak is
  unknown. Nothing the engine does today is squeezed.
- **Higher:** admitted against `platform.memory_budget`, like a create.
- **Not yet for Valkey:** it fixes `maxmemory` when it starts.
- **S3** is started again with its new memory, which takes a second or two; the SDKs ask again meanwhile.

What it can give back, on a server with five small planes (databases of 23-28 MB, engines that peaked at 95-135 MiB): from
4.6 to 3.6 GiB for the planes. A sixth one had to stay at 1300m, because its engine had peaked at 354 MiB during an import.

## Stopping and starting (`pctl service stop|start NAME`)
`stop` takes a service out of use on purpose and keeps it out: a fresh backup first (no backup, no stop), then a
clean shutdown. Its data volume, keys and backups stay. It is refused while an active release binds it (switch that
environment off first, below). While it is stopped:
- its memory is not reserved: `platform.memory_budget` and the risk gate count only what can run;
- boot leaves it stopped, and the nightly backup skips it (nothing changes while it is down; the backup taken at
  the stop is the latest);
- the doctor and Bridge report it as stopped on purpose (info), not as down.
- no other service gets its address, also when Docker's own clean-up (`docker network prune`, `docker system prune`) took
  its network or its container away; `start` makes both again. `docker volume prune -a` is another matter: it removes every volume no
  container uses, this one's data too, and then only the backup is left (`pctl service restore NAME`).

`start` admits it against the memory budget again, waits for it to be healthy and clears the mark.

A service that was **not** stopped this way and has no running container (a command that was making its container anew was
cut off) is started by the watchdog within a minute or two, three times an hour at most; each time is a `service.revived` event.
One whose creation did not end is left alone: `pctl doctor` names the command that ends it. A restore that did not end is above.

To park a whole environment, such as a staging copy, switch it off in Git and stop its planes:
```toml
[env.staging]
enabled = false     # nothing deploys here: reconcile skips it; push-to-deploy refuses to list it in envs
```
then `pctl destroy APP staging` (its containers; releases and images stay) and `pctl service stop` for each plane it
bound. Reverse it in the opposite order: start the planes, `enabled = true` (and the env back in `[autodeploy]
envs`), `pctl deploy APP staging`.

## MariaDB (`kind = "mariadb"`)

`pctl service create mariadb press --memory 512m`, then a binding as above. Everything on this page holds for it as well: its own network and volume,
a database and a login per app and environment, nightly backups that a drill proves, `service restore`, `update`, `resize`, copies for previews and
new environments, the rehearsal of a release, the export. What is its own:

* **Who may do what.** The engine's administrator has no login over the network, not even with a password: the platform speaks to it over the socket inside
  its container. An app's login may do anything in its own database (tables, views, triggers, routines, events) and knows of no other. Nothing that leaves the
  engine names a password, only what the server itself keeps of it; an app may open half of the connections there are, and a transaction left open ends after ten minutes.
* **Backups** are `mariadb-dump`, one per database, with the logins and their rights beside them. While a dump goes into the repository its digest is
  taken part by part (each table's definition and its rows, views, triggers, routines, events). A drill loads it, dumps it again with the same program and compares
  part by part, so it proves the content and not a number of rows. The dump takes a moment of InnoDB tables; tables of another engine are named by the
  service's health, because one of them is read while it is written.
* **`FLOAT` columns are rounded in a dump** to six digits: `mariadb-dump` writes no more. The backup's record, each drill and each restore name the columns.
  `DOUBLE` and `DECIMAL` are exact, and a base backup for [point-in-time recovery](pitr.md#mariadb) holds the files as they are.
* **What runs by the clock** (`CREATE EVENT`) runs in the service, and in no copy: not in a drill, a recovered database beside the live one, a rehearsal or a preview.
* **An import of a dump you have:** `docker exec` is not needed; let the app's own login load it from a [scheduled job](jobs.md) or a release command.
  A program that needs MySQL 8's own additions (`utf8mb4_0900_ai_ci`, `caching_sha2_password`) has to be told otherwise: MariaDB is not MySQL.
* **A standby** is not fed its log: after a takeover it comes back from the nightly backup, and `pctl standby status` says so.

Measured on 12.3.4 with 128 MB: 400,000 rows written, joins and a dump of 312 MB stay under 134 MB. A fresh engine uses about 55 MB.
Proof: `tests/realistic/mariadb_e2e.py`, on an installed server with a real app.

## S3 buckets (`kind = "s3"`)

For uploads, exports, pictures: files that several copies of an app share, or that a browser fetches without going through the app.

```bash
pctl service create s3 files                                       # 128 MB of memory are enough
pctl service configure files --public-host files.example.com       # only for links that a browser opens
```
```toml
[bindings.FILES]
service = "files"
kind = "s3"
inject = "env"
bucket = "shop"         # optional, the app's name otherwise; the bucket is always "<name>-<env>"
outputs = { endpoint = "AWS_ENDPOINT_URL_S3", access_key = "AWS_ACCESS_KEY_ID", secret_key = "AWS_SECRET_ACCESS_KEY", region = "AWS_REGION", bucket = "S3_BUCKET" }
```
With these names AWS's own SDKs need nothing else. Without `outputs` the parts are `FILES_ENDPOINT`, `FILES_BUCKET`, `FILES_ACCESS_KEY`, `FILES_SECRET_KEY`,
`FILES_REGION`, and `FILES_PUBLIC_ENDPOINT` once there is a public name. The region is `us-east-1`.

* **Whose a file is.** Each app environment has a bucket and a key pair of its own. The key opens that bucket and nothing else: no other bucket is listed, read
  or written with it, and it makes none (the platform does, at the deploy). The gateway's administration listens inside its container only. An app may let
  others read its bucket with a bucket policy.
* **What works:** uploads in parts, ranges, copies, tags, metadata, conditional writes, versions, bucket policies, CORS, links and forms signed in advance. Tried with
  boto3 and rclone.
* **The public name** goes through this server's front door like an app's. It serves signed requests and signed links, and without a signature only what a
  bucket's own policy opens. An app signs its links for `public_endpoint`, not for `endpoint`: the host is part of the signature. It gets
  the name with its next deploy. Two SDKs need a word there: JavaScript `forcePathStyle: true`, because a bucket has no name of its own in the DNS, and boto3
  `Config(signature_version="s3v4")`, because it still signs links the old way for this region. A bucket that a page writes into needs a CORS rule.
* **Backups** are the files themselves, each with its type, tags, metadata, checksum and versions, in the same encrypted repository; only what is new is
  sent. The app goes on meanwhile. What was there before and after the backup is compared: what both have is in it, and the record says how many came or
  went. A drill compares every file with that by name, size, checksum and attributes. Then an engine without a network serves the copy: each app's
  own key has to open its bucket, and up to 16 files of each are fetched and their MD5 compared. For the contents of all the others restic vouches: it compares
  each piece it gives back with its SHA-256.
* **A preview** gets an empty bucket, which is in no backup and goes with the preview. A new environment starts empty as well: `seed` copies databases.
* **A standby** gets the files every 15 minutes, like the volumes. There is no point-in-time recovery: turn versions on for a bucket that needs it.
* **In an export** (`pctl export`) the files lie in `volumes/VOLUME.tar` as `buckets/BUCKET/KEY`. No program is needed to read them.

What it does not do, because a file is a file here:

* `photos` and `photos/a.jpg` cannot both be objects: the second is refused with 409. No part of a key between two `/` is longer than 255 bytes.
* Lifecycle rules, object lock by an app, events and storage classes are not there. Uploads in parts that nobody went on with for 7 days are taken away.
* A bucket policy of more than about 4 KB is refused on ext4.
* An app that insists on making its bucket itself is told 403. Most look first whether it is there.

Measured on 1.12.0 with 128 MB: 32 uploads of 30 MB at the same time in 1.5 s with 76 MB in use; 6,000 small files written in 4 s and read for a backup in a quarter of a
second. Proof: `tests/realistic/s3_e2e.py`, on an installed server with rclone as the app.

## Supabase-compatible data plane (`kind = "supabase"`)
For an app written against Supabase: Auth (password, refresh rotation, TOTP MFA, admin API), the Data API
with row-level security on `auth.uid()`, pg_cron, and Supabase's API keys (`sb_publishable_…`,
`sb_secret_…`). PostgreSQL alone cannot stand in for these. One plane belongs to **one app environment**:
staging and production never share users, keys or data.

| Component | Image (pinned by digest) | uid | Address |
|---|---|---|---|
| db | supabase/postgres 17.6.1.136 | 100 | `.10` |
| auth | Supabase Auth (GoTrue) 2.199.0 | 10201 | `.11` |
| rest | PostgREST 14.18 | 10202 | `.12` |
| gw | Envoy 1.39.6, Supabase's gateway configuration unchanged (key checks, routes) | 10203 | `.13` |
| tls | Caddy 2.11.9, `tls internal`, an IP certificate | 10204 | `.14` |
| storage (`--storage`) | Supabase Storage 1.98.7, files on a backed-up volume | 10205 | `.15` |
| egress (`--egress-allow`) | Envoy 1.39.6 as a forward proxy: only the listed `host:port` | 10206 | `.16` |
| functions (`--functions`) | Supabase edge-runtime 1.79.2, prebuilt eszip bundles | 10207 | `.17` |

- Every part runs `--read-only`, `cap-drop ALL`, no-new-privileges, with its own memory share
  (`--memory` covers the plane: auth, rest and gw take 96 MiB each, tls and egress 48, storage and functions 256; the engine gets what they
  leave, at least 256 MiB. A plane made before 0.27 that is too small for storage's share goes on with 192 there). The network is
  internal; the app reaches `https://<tls address>` and trusts the plane's own root through
  `/run/secrets/PAAS_SUPABASE_CA` (`NODE_EXTRA_CA_CERTS`).
- Keys come from OpenSSL and the standard library: an ES256 signing key for Auth (the Data API
  gets the public JWKS only), the legacy HS256 secret, role tokens, the opaque API keys, a password per
  internal role and pgsodium's root key. All are sealed with age. Each part's files are written to tmpfs
  (0400, its own uid) at start and by `secrets-restore` at boot, before dockerd.
- Not included: Realtime, Studio. Vault secrets are carried decrypted inside the encrypted dump and
  encrypted again with the plane's own key (`vault.create_secret`); the proof compares a digest per secret.
- **Egress.** The engine (pg_net) and functions reach the internet only through the egress part, and only
  the `--egress-allow` destinations; everything else is refused.
- **Public name** (`--public-host api.example.com`, a name under an allowed domain). The front door serves
  only the `--public-paths` sets of it (default `auth,storage-public,storage-signed`; also `storage`, `rest`,
  `functions`); everything else, `/auth/v1/admin` included, is a 404 at the edge. Bound apps and the engine
  resolve the name to the plane's internal TLS address and trust its root, so a pg_net callback to
  `https://api.example.com/functions/v1/…` never leaves the host.
- **Edge Functions** (`pctl service functions NAME --manifest functions.json --dir BUNDLES`): bundles are built
  elsewhere (`edge-runtime bundle`) with every import inside, so the runtime downloads no code. A router serves
  only the manifest's functions, checks each bundle's SHA-256 before it runs it, checks `verify_jwt` against the
  plane's keys, and gives each function the connection values plus only the Vault secrets the manifest names
  for it (`{"env": {"VAR": {"vault": "secret_name"}}}`).

```sh
pctl service create supabase shop-staging --memory 900m        # db + auth + rest + gw + tls
pctl service create supabase shop-leads --no-auth --memory 896m # Data API only
pctl service migrate shop-staging --dir infra/sql --dry-run    # the app's *.sql, in name order
pctl service migrate shop-staging --dir infra/sql              # restore point first, then each file
```

**Bindings are per environment** (`[env.<env>.bindings.NAME]` adds to or replaces app-wide ones; in the
release identity only when declared). Outputs are named by the app's own variables:

```toml
[env.staging.bindings.CUSTOMER_SUPABASE]
service = "shop-staging"
kind = "supabase"
outputs = { secret_key = "CUSTOMER_SUPABASE_CONTROL_SECRET_KEY" }   # default names: NAME_URL, NAME_PUBLISHABLE_KEY, NAME_SECRET_KEY
```

The hosted names are available too: `anon_key` and `service_role_key` are the legacy HS256 JWTs, which the
gateway accepts as an apikey (the asymmetric JWTs are its internal tokens and are refused as one). Every binding
also delivers the plane's CA as `/run/secrets/PAAS_SUPABASE_CA`, for `NODE_EXTRA_CA_CERTS`.

**One owner, any number of readers.** A plane belongs to the one app environment whose binding takes a key to
all of it (`secret_key`, `service_role_key`, `db_url`, or the defaults). A second such binding is refused while
the owner's active release holds its keys. A binding that takes only public outputs (`url`, `publishable_key`,
`anon_key`, set the others to `false`) reads the plane and never owns it: a media host serving the owner's public
buckets, a second front end. An owner record that no active release backs any more is released.

**Where Auth's e-mail links land** (`pctl service configure NAME --site-url https://www.example.com
[--redirect-urls https://www.example.com/**,...]`): Auth sends invitations and password resets to the site URL
(default `https://localhost`) or to a `redirect_to` the allow-list names. Only the auth part is recreated.
Sign-up is off by default (an app creates users through the admin API).

**Auth's e-mails** (`pctl service configure NAME --smtp HOST:PORT --smtp-user USER --smtp-from ADDRESS
[--smtp-sender-name NAME] --smtp-password-file -`). Without a relay, Auth runs its no-op mailer. Invitations and
password resets then report success, but no e-mail is sent. Configure a relay as soon as an app invites people or
offers password resets.
- **The route.** The relay needs the egress part (it is chosen at create). Auth speaks SMTP directly and does not
  use the HTTP proxy, so the egress part carries one fixed TCP route to exactly `HOST:PORT`, and nothing else.
  Auth resolves `HOST` to the egress part (`--add-host`), so TLS runs end to end and Auth checks the relay's real
  certificate. Use port 465 (TLS from the first byte) or 587 (STARTTLS).
- **The password.** `-` asks for it without echo, or reads one line from a pipe. It is sealed with age like every
  service credential and reaches Auth as a tmpfs file (`GOTRUE_SMTP_PASS`). It never appears in the service record,
  the events or the output.
- **What restarts.** The egress and auth parts are recreated: a few seconds without sign-in; the engine is untouched.
- **Changing settings.** A flag you leave out keeps its current value, so `--smtp HOST:PORT --smtp-password-file -`
  alone rotates the password.
- **Removing.** `--smtp-off` removes the relay and the sealed password, and Auth returns to the no-op mailer.
- **Checking without sending.** From a container on the plane's network with the same `--add-host`, open a TLS
  session to `HOST:PORT`, log in, then give `MAIL FROM`/`RCPT TO` and `RSET` with no `DATA`. Auth's start log no
  longer says `Noop mail client`.

**Migrations** (`pctl service migrate`): files run as `postgres`, the role Supabase's SQL editor uses. A
file with its own `BEGIN`/`COMMIT` runs as written; any other file runs in one transaction. Each is
recorded in `paas.migrations` with its SHA-256; a recorded file that changed is refused. A backup is taken
first, every time. `--baseline` records files without running them, for a database imported with them.

**Backups** are seven parts from one exported snapshot. The first three are in Supabase's CLI dump format:
- `roles`;
- `schema`;
- `data`;
- `cron`: pg_cron's jobs and run history with their ids and sequence positions. A schema-filtered
  pg_dump leaves extension tables out, so without this part a restore would lose every scheduled job;
- `vault`: Vault's secrets as statements that encrypt them again under the restoring engine's key;
- `own` and `own_functions` (0.26): what your project added to the schemas that Supabase maintains. The CLI's dump leaves
  the definitions of `auth` and `storage` out, and [Supabase's guide](https://supabase.com/docs/guides/self-hosting/restore-from-platform)
  says that a restore does not report what is missing. These parts carry:
  - the policies on `storage.objects` and on Auth's tables, and the triggers on them that call a function of yours
    (the one on `auth.users` that makes a new user's profile);
  - what you granted on them, and functions of yours in `auth` (old projects have such);
  - event triggers, the settings of the roles every request runs as (`statement_timeout`, `pgrst.*`), and those of the database.

Storage's files and the bundles of the deployed functions are in the same backup, each as a snapshot of its volume.

**A backup from before 0.26** has no `own` part. `pctl service restore` says so in `to_know`: run the statements on
`storage` and `auth` from your project's migrations again. The next backup has them.

**Restore** (drills, import, recovery) runs in one transaction into a fresh engine whose Auth schema is
migrated. Objects are created by a temporary superuser that has no default privileges, and the carried
default privileges first return to the built-in state. pg_dump writes privileges as changes to the
built-in defaults. Restoring under Supabase's own defaults would make a function the source had revoked
from `anon` executable by `anon` again: the first drill caught exactly that. The `own` part runs last, each statement
by itself: one that this engine cannot run (a trigger that calls a function of a part the plane does not have) is named
in `not_made` and fails the proof, and the data stays.

**A drill proves** (`proved`):
- content of every carried table, Auth's included;
- the schema in 12 sections, comparing effective privileges and default privileges, and `additions`: what the project
  added to `auth` and `storage`, as the statements that make it;
- sequences;
- `roles`: every role the dump carries (all but `pg_*` and the engine's reserved roles) with its
  attributes, memberships and settings. These are read from `pg_roles`, which a hosted project's
  `postgres` user can read. Passwords are not part of it: the dump, like the Supabase CLI's, carries
  none. A custom LOGIN role therefore arrives without a password, and the result lists it under
  `login_roles_without_password` instead of hiding it. Roles that only the restored engine has are
  listed (`extra_roles`), not failed;
- `auth-users-and-jobs`: the counts of Auth users, MFA factors and identities, and every pg_cron job
  (name, schedule, command hash, database, user).

An import is `ok` only if the roles are identical too. A drill of a backup that recorded no roles
proves nothing about them either way (`roles_equal: null`). Bridge shows a plane's proofs without
"App login": an app reaches a plane through its API with JWT keys, not with a database role.

Restored jobs do not run in the copy (`cron.launch_active_jobs=off`). The fingerprint pins `search_path`:
`supabase_admin` and `postgres` see different paths, so names would render differently.

**Import from a hosted project** (`pctl service import NAME --source-url-file FILE|-`):
- **Source.** The Session pooler string; the direct host is IPv6-only. The source is only read, in one
  `REPEATABLE READ` snapshot, as `postgres` or as a temporary read-only login (below).
- **A read-only login instead of the postgres password** (`pctl service import-login NAME --source-host
  aws-N-<region>.pooler.supabase.com --source-ref REF [--hours 6]`). The password is generated here and
  written only to `/run/paas-import/NAME.url` (tmpfs, root, 0600; outside the run tree the console broker writes), the import's `--source-url-file`. The SQL
  to run once in the source's SQL editor carries its SCRAM-SHA-256 verifier, never the password. It creates
  `paas_export_<random>` with `pg_read_all_data`, `BYPASSRLS` and Vault's decrypted view, no write privilege
  and no membership in `postgres`; `VALID UNTIL` ends it even if nobody drops it; `drop_sql` takes it back.
  The dump then runs as that role instead of `SET ROLE postgres`; `paas_export_*` roles are reserved, so the
  login is never carried or compared. Rehearsed on a local plane: identical roles, schema and data parts to
  a `postgres` dump; a write was refused.
- **Refusals.** A non-empty target, an older Auth schema on the target, and Storage objects without the
  source's secret key (`--source-key-file`: the bytes come through its Storage API). A plane without a
  Storage component refuses buckets and objects unless `--accept storage` (the report lists them under
  `not_carried`); with one, bucket and object rows travel in the data part and the files beside them.
- **Roles.** Every `GRANT … TO` an engine-reserved role is left to the engine. That covers role memberships
  and, since PostgreSQL 15, privileges on configuration parameters: a hosted project grants
  `SET ON PARAMETER` to `supabase_realtime_admin`, which an engine without Realtime does not have.
- **Order.** The parts go into a scratch volume and an encrypted restic copy. Then the restore runs
  with the plane's API parts stopped and jobs paused, and the same proofs as a drill compare the copy
  with the source snapshot.
- **Local sources.** `--source-network NAME` reads a source on this machine (a self-hosted stack, a
  rehearsal); the default bridge refuses traffic between containers.
- **Jobs stay held.** pg_cron keeps every imported job but launches none (`cron.launch_active_jobs = off`, survives
  restarts) until `pctl service jobs NAME --resume` at the cutover. The source still runs the same jobs until then; a
  copy that ran them too would duplicate their side effects. `pctl service show` reports `jobs.held`.
- **After the switch.** Users keep their passwords and TOTP factors. Their sessions end, because the new
  plane signs with its own key, so everyone signs in once.
- **Rehearse, reset, import again** (`pctl service reset NAME --confirm NAME`). Empties a plane for the final import
  and keeps what apps are built against: API and JWT keys, role passwords, the TLS root, deployed functions. An app
  that bakes the publishable key into its build needs no rebuild. Refused while an app is bound; a backup first.

**Catch-up: the writes between the final import and the switch** (`pctl service catch-up NAME --source-url-file
FILE [--apply [--apply-deletes]] [--exclude SCHEMA.TABLE]`). The app keeps writing to the source until its
traffic moves; this carries those writes over without stopping it.
- **Baseline.** A proven import ends by recording a hash of every carried row (`catchup-baseline.json`, hashes
  only, 0600), taken before anything else writes to the plane. It also advances the plane's sequences by
  `--sequence-gap` (default 1 000 000; 0 to skip). An id the plane hands out after the switch can then never meet
  one the source handed out before it. A reset removes the baseline.
- **Three-way, per row** (primary key and row text hashed under the import proof's session settings): the
  baseline, the source now, the plane now. The source's inserts and updates are applied only onto rows the plane
  has not changed since. A row both sides changed is reported, never merged. The source's deletes are applied
  only with `--apply-deletes`, and only to rows the plane has not changed.
- **Not carried.** Storage objects are reported, not carried (their bytes live beside the rows). Tables without
  a primary key are reported when they differ. Tables whose columns differ between the two sides are skipped
  and named. `cron.job_run_details` is each plane's own run history.
- **Writes.** Each table goes in one plane transaction as `supabase_admin` with
  `session_replication_role = replica`, as logical replication does: no trigger fires twice. That transaction
  first checks that the rows to replace still hold the baseline's content and that the rows to insert are
  still absent; otherwise nothing of that table is written. Without `--apply` it only reports; values are never
  printed.
- **Cutover order:** reset, import, `migrate`, the app's Vault changes, deploy the app bound to the plane,
  `catch-up` (report, then `--apply`), `jobs --resume`.
- **Measured with a real app** (160 tables, 21 000 rows): 9 s to baseline and 23 s to diff against its hosted source. The
  ten-minute gap of its switch held 2 inserts and 2 deletes, applied in one pass, with nothing left after.

Measured (a test VM and a rented server, 2026-12-03):
- create: 29–60 s;
- a 35-migration app schema: 10 s;
- backup: 6–7 s;
- drill: 19–23 s;
- import rehearsal from a 60-table source: 33 s.

## Sealed environments and platform compatibility (per `[env.<env>]`)
**`egress = "none"`: nothing leaves.**
- **What changes.** The environment runs on its own Docker *internal* network, and every network the app's compose file
  creates (`default` at least) becomes internal too. The edge proxy joins it as usual and the app reaches its bound
  services; there is no route out and no DNS for outside names. Docker cannot flip that flag in place, so changing the
  setting gives the new release the other network: blue/green and rollback stay zero-downtime.
- **Use it** for staging, and for a production copy being verified before a cutover: real configuration and secrets
  inside, and still no mail, payment, webhook or API call can leave, whatever the configuration says.
- **Measured** on a Next.js app (2026-12-03): a sealed switch under load lost 0 of 6,804 requests. Inside the
  container, DNS for outside names fails (`EAI_AGAIN`) and every outside address, the host's public one included, is
  `ENETUNREACH`; both bound data planes stay reachable.
- **Names stay at home.** `web` in such an environment is its own `web`, also when another app on the same data service has one:
  Docker asks its own networks first, which are called `0.<project>_default` for that where it is needed.
- **A first version was decorative.** It sealed only the app network, and compose's own `default` network still routed
  out. The test that connected to 1.1.1.1 found it; the unit test now checks both networks.

**`compat = "vercel"`: the runtime contract, supplied on purpose.**
- **Why.** Apps written for Vercel often gate production behaviour on `VERCEL_ENV === "production"`. Off Vercel,
  those branches silently take the non-production path, and that path is frequently the *less* restrictive one:
  - in the first real app, a console became reachable on every tenant host;
  - tenant-host restrictions and canonical redirects switched off.
- **What it sets.** `VERCEL_ENV` (`production` for the production environment, `preview` otherwise), `VERCEL_URL` (the
  first host), `VERCEL_GIT_COMMIT_SHA` (the release id: what is running) and `VERCEL_REGION=self-hosted`.
- **What it never sets.** `VERCEL` itself: libraries read it and then call Vercel-only endpoints.
- **Finding the gates.** The launch analysis (`platform_contract`, Bridge > Launch) lists every `VERCEL_*` variable
  read, every call to Vercel's API, and every line that compares the environment to `"production"`, with file:line.
  Tests are excluded.

**`variables`: plain settings for one environment.**
```toml
[env.preview.variables]
APP_ENV = "preview"
MEDIA_STORAGE_BACKEND = "database"
```
- **Why.** Some settings are not secret but differ per environment, like Vercel's per-environment variables. A
  preview never receives the app's secrets, so before this it had no way to learn that it is a preview.
- **Where they go.** To the services that receive the environment's secrets (the route service unless `secrets_for`
  names others). The values are part of the release, so changing one deploys a new release.
- **What is refused.** Names other than letters, digits and `_`; names the platform sets itself (`PAAS_*`,
  the release aliases, the `compat` names); values that are not single-line strings of at most 4096 bytes; more than
  64 variables. A name that is also a secret or a binding stops the deploy, so one name never has two sources.
- **Never for secrets.** They stay readable in the state repository and in the rendered override. Secrets go in
  `secrets.<env>.env.age`.

**`secrets_env`: secrets for images that only read environment variables.**
```toml
secrets_env = { DATABASE_PASSWORD = "DB_PASSWORD" }
```
- Each entry names a variable and the secret (a key of `secrets.<env>.env.age`) that fills it, for the services in
  `secrets_for`. `"worker.DATABASE_PASSWORD" = "DB_PASSWORD"` gives it to the service `worker` alone: for two services that
  need different values under one name, and for one that has no use for the others' (0.27). The values go into a root-only file on tmpfs that Docker reads when it creates the containers;
  they never appear in `compose.yaml`, the rendered override or the release record. The files in `/run/secrets`
  stay as they are. Previews receive no secrets, so none of these either.
- With `secrets_env`, the services that receive secrets may run as different users (the one-uid rule exists for the
  secret files).
- Launch, the Compose import ([compose-import.md](compose-import.md)) and the import of another platform's file
  ([migrate.md](migrate.md)) write it for you, `pctl secrets set` keeps it up to date
  ([onboarding.md](onboarding.md#change-a-secret)). A value may hold quotes, `#`, `$` and a backslash; it arrives as it was
  typed. It is one line: a key file goes in as base64.

## Explained health (no AI, no external service)
`pctl service show NAME` and Bridge > Data read the engine's own statistics and explain them:
- connections used and max, sessions idle in a transaction, cache hit ratio;
- database sizes, the longest-running query, dead-row build-up, unused indexes;
- top queries by total time (normalised by `pg_stat_statements`);
- for tables read by sequential scans, **the column to index**, taken from the queries that filter
  it and weighted by their time, e.g.
  `Missing index? public.invoices (customer) … → CREATE INDEX CONCURRENTLY ON public.invoices (customer);`

Each finding says what was observed, why it matters and the next action.

## Measured (test VM, 2026-12-02)
| What | Result |
|---|---|
| Create a Postgres service (first pull included) | 18.8 s; healthy |
| Bind an app through Git and deploy | databases, roles, network and secrets in one health-gated release |
| Backup, 2 databases / 55,000 rows | 2.8 s |
| Drill (restore, verify, throw away) | 55,000 / 55,000 rows exact in 4.8 s |
| T36 adversarial checks | the superuser over the network, another database, another app's container, a published port, Valkey FLUSHALL with the app user, a second writer on the volume, and deleting while bound are all refused; the index hint is produced; no leftovers |

## Measured on a rented server (2026-12-02)
| What | Result |
|---|---|
| Backup + drill of a 152,952-row database **while 1,298 write TPS ran against it** | all 8 levels proven; drill 4.1 s; sequences moved during the backup and were reported as "ahead of their data" |
| Tampered manifest: one table's fingerprint changed, row count unchanged | drill failed (exit 3) and named `public.audit`; a count-only check would have passed |
| App password rotated after the backup | roles proven identical to the backup, then the login re-synced and proven; noted in the result |
| pgbench scale 50 (755 MB) backup / drill | 5.7 s / 11.3 s |

## Not planned here
Replicas and automatic failover inside one server: they would share its disk and power. Migration risk (locking DDL,
irreversible changes) is declared by the app and checked after the release command:
[rollback.md](rollback.md#migration-declarations). A connection pooler only when connection pressure is measured.
