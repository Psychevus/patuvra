# Rollbacks and your data

A rollback in Patuvra switches **code**: the previous release starts next to the live one, passes its health
check, and traffic moves to it atomically. Databases and volumes are not rolled back. They hold what your users
wrote since, and silently replacing them would lose it.

So the question before every rollback is whether the older code can work with the data as it is now. Patuvra
answers it with facts.

## What a deploy records

For every PostgreSQL or MariaDB database an environment is bound to (`[bindings]`, [services.md](services.md)), each
deploy that goes live records, with the release:

- **the schema fingerprint**: tables and columns, constraints, indexes, views, functions, triggers, types,
  extensions, row security, privileges and database settings. Each section is stored as a count and a digest,
  measured with the same queries the backup drills use.
- **the migration ledgers it finds**: Prisma (`_prisma_migrations`), Django (`django_migrations`), Alembic
  (`alembic_version`), Rails and golang-migrate (`schema_migrations`), Knex (`knex_migrations`), Drizzle
  (`drizzle.__drizzle_migrations`), Flyway (`flyway_schema_history`), Sequelize (`SequelizeMeta`), TypeORM
  (`migrations`) and `pctl service migrate` (`paas.migrations`). For each one it records how many entries there
  are and the newest twenty. In MariaDB: Prisma, Django, Alembic, Rails, Knex, Drizzle, Flyway, Sequelize, TypeORM and Laravel (`migrations`).

It reads only the catalog and those small tables, never your rows. On a database with 80 tables, 300 Prisma
migrations and 200,000 rows it took 0.11 to 0.14 s (PostgreSQL 16, three `psql` calls; on a server each call
also starts a `docker exec`). A database that cannot be measured is recorded as not measured, and never stops
a deploy.

## Before a rollback

A rollback goes only to a release as root wrote it. A release's id is the digest of what the release is, and the release directories live in the state tree, which the console wrote too until 0.25, so root checks a stored release against its id before it uses any of it; one that no longer matches (or whose secrets file is not the one it names, or whose binding names another environment's role) is refused, for a rollback as for a revive or a boot, and `pctl doctor` shows it (`release-integrity`; `pctl release-integrity check` lists every stored one). Deploying the same commit again from Git writes it anew. Releases written before 0.24 are recorded once, at the upgrade.

The database as it is now is compared with what the target release saw the last time it ran:

| Result | Rollback by a person | Automatic rollback (watchdog) |
|---|---|---|
| **unchanged** | goes ahead | goes ahead |
| **changed** | refused until you confirm that the older code works with the schema as it is now | **held**: the crash loop stays visible and an alert (`rollback.held`) says what changed. An outage you can see beats wrong data you cannot. |
| **not recorded** (a release from before 0.17, or not measured when it ran) | goes ahead, and says it could not compare | **held** (since 0.19): it could not be compared, so it is treated like a change. With `recovery = "availability"` it goes ahead. |
| **cannot be read now** (the older release had a binding that is gone, its service is not on this server or does not answer) | refused until you confirm, like a change | **held**; with `recovery = "availability"` it goes ahead |
| **not seen** (0.26): the app keeps data where Patuvra cannot look: a volume or host directory it writes to (SQLite, uploads), or a release command without a database binding | goes ahead, and says what was not compared | **held**, unless every release being left declared `kind = "none"`, or `recovery = "availability"` |
| no data: no binding, no writable volume, no release command, then or now | goes ahead | goes ahead |

Whatever ran since the release you go back to was replaced counts, also a release that failed (0.27): its release command and its
containers had the data in their hands before it turned out that they do not work. Until 0.26 only what had served counted. A
release that rewrote the data and then failed its health check was forgotten, and the watchdog went back across it.

"No data" is said only when there is none. Until 0.21 a binding missing from the current measurement counted as "no
database" (R8-5), and until 0.26 so did an app that keeps its data in an SQLite file ("Data the platform cannot see",
below).

```bash
pctl rollback shop production --dry-run            # where it goes, what changes, what stays, what would refuse it now, and whether it needs the word below
pctl rollback shop production                      # refused if the database changed, with what changed
pctl rollback shop production --schema-changed-ok  # you checked: the older code works with it
pctl rollback shop production --to 3f2a9c1e        # a release you name (pctl releases shop production)
```

Without `--to` it goes to the newest release that was live, is not live now, did not fail and was not itself rolled
back from by a person. A second `pctl rollback` therefore goes one release further back, never forward to the release
you just left (until 0.25 it did). When nothing like that is left it says so and names what `--to` could take. Of an environment that
was destroyed and is in Git again it takes only what served since ([environments.md](environments.md#when-an-environment-ends)).

The public names belong to the environment, not to the release ([domains.md](domains.md)). The older release goes on answering
on the names that came since and that Git still gives the environment (until 0.26 they answered 404 after a rollback), and a
name that it had before and another app has by now stays where it is. One that would have no name left is refused, and the
answer says whose its names are now. A release from when the environment had no public name at all stays without one.

Who may open it belongs to the environment too (`private = true`, [architecture.md](architecture.md)). An environment that is
private now stays private when it goes back to a release from before, and one that is open by now stays open; the next deploy of what
Git asks for decides again. Until 0.26 the older release decided, also when the watchdog went back by itself: an app that its
owner had closed was open to everybody.

In Bridge, the rollback dialog shows the changes and a box to confirm the same thing. Every check is an event
(`rollback.schema`, with what changed and whether it was accepted). A rollback started in Bridge runs as its own root
unit (`paas-bridge-rollback-<id>.service`), outside the console's sandbox, with the same checks as `pctl rollback`.

What a change looks like:

```
shop/production: the database changed since 3f2a9c1e04d1 ran:
  db (pg/shop_production): schema changed (tables and columns)
  db (pg/shop_production): Prisma migrations applied since: 20261210_rename_email
```

### Your rollback holds until you end it

A rollback by a person is a decision, and Patuvra keeps it (0.26): the release you left is never deployed again by
itself, not by reconcile, not by a delivery that was still under way, not by the watchdog when the older release fails
too. The record is `hold.json` in the environment's directory, written before anything moves, so a rollback that was
cut off and finished by recovery holds as well. `pctl status`, `pctl plan`, `pctl doctor`, `pctl drift` and Bridge say
who rolled back, when, and from what.

It ends when one of these happens:

- **a new change in Git**: another commit that changes the environment deploys as usual. Nothing to switch back on. A
  commit that brings back exactly what you left (a revert of the change after it) asks for that same release: it waits.
- `pctl resume shop production`: the next reconcile deploys what Git asks for. It takes back every rollback by a person in this
  environment: a later `pctl rollback` may go to a release that was left before.
- `pctl deploy shop production`, an approval, a retried delivery, or that release picked again (`pctl rollback --to`, or
  under Releases in Bridge): you asked for it.

Until 0.25 the next reconcile, at most a minute later, put the release back that you had just left. If your runbook
says to pause reconcile before a rollback, it no longer has to.

### When the watchdog cannot go back

A release that keeps crashing within `auto_rollback_window` is taken back by the watchdog. You are told how it ended,
once, not that it was tried: `rollback.auto` (it runs on the older release), `rollback.held` (it waits for you, with
the reason) or `rollback.failed` (the older release could not be started). In the last two cases the crashing release
is still the one serving, and `pctl doctor` and Bridge keep a high finding for it with the command to run. The attempt
itself is only an event (`rollback.started`).

### When the server itself is short of time

A health check has a few seconds. When the provider's machine is overbooked, one program takes every processor, or the disk
answers after seconds, no check of any app ends in its time, and Docker calls all of them unhealthy, while visitors may still
be answered within a second. To start them again then takes every one of them down, on a server that has no time to start
them. So before the watchdog starts something again that runs, or takes its release back, it measures the server once:

- A program here takes ten times as long as it works, or a small write needs a second to reach the disk: the server is short of
  time. What runs is left as it is, no release is taken back and no canary, for half an hour for each container at most.
- The container that takes more than half of all processors is started again all the same: it is the reason.
- Otherwise the app's own health check is asked once more, for as long as it has always had. It passes: Docker's word was from
  the minute before, and nothing happens. It does not: the app is started again, as ever.

The server's own start is judged the same way: after a restart of the provider's machine all of its servers start at once. An
app, a database or the proxy that runs then, and whose check does not end in time, has come up. One that does not run is told
(`boot.app_failed`, `service.failed`), and the watchdog tries to bring it back.

A container that does not run is always started. You are told once in an hour, with what is short and who takes it
(`host.overloaded`, and `host.overload_over`), and `pctl doctor` keeps a high finding with the command to run for as long as it
lasts. With `st` in the output of `top` the provider gives your processors to other machines: only they can change that.

### Integrity first, or availability first

An automatic rollback has to choose when it cannot prove the database is unchanged. Since 0.19 the default is
**integrity first**: it holds, shows why, and a person decides. An environment that prefers to be back up even
then says so:

```toml
[env.production]
recovery = "availability"   # default "integrity"
```

| | integrity (default) | availability |
|---|---|---|
| unchanged | rolls back | rolls back |
| not recorded, cannot be read now, not seen | holds | rolls back |
| changed | holds | holds |

A changed schema always holds: running older code on a newer schema is how data goes wrong quietly. A rollback by
a person is never held by this setting; it asks for `--schema-changed-ok` when the database changed.

### Canary releases record the database too

A promoted canary records the database as a plain deploy does, so a later rollback past it can compare. A canary's
retreat is a rollback of code and follows the same rule (0.24): the database is compared **before** any route
changes or any container is removed; when it changed, the watchdog holds the canary and a person needs
`--schema-changed-ok` ([canary.md](canary.md), "A retreat the database does not allow"). A rollback while a canary
runs retreats the canary under that rule first.

## Data the platform cannot see

Patuvra measures PostgreSQL and MariaDB databases that are bound with `[bindings]`. It does not read files in a volume, and it does
not know a database that only appears as a URL in a secret. An app that keeps an SQLite file in a volume, or runs
`prisma migrate deploy` against a database elsewhere, has data that a migration can change without Patuvra noticing.

Until 0.25 such an app counted as one without data, and the watchdog put the older release back after a crash loop. In
the test that found this, version 2 had rewritten an SQLite file from euros to cents and then crashed; version 1 came
back by itself and showed 2500 for 25. Since 0.26 the watchdog holds there and calls you. A rollback by hand works as
before and says what was not compared.

**If you upgrade from 0.25 this changes what happens to your app** when it has a writable volume or a release command
and no database binding: a crash loop after a deploy waits for a person instead of going back by itself. `pctl doctor`
names these environments once, as an `info` note. Choose for each, in `paas.toml`:

| You know that | Write | Then the watchdog |
|---|---|---|
| this release changes no data (most releases) | `[migration]` with `kind = "none"` | goes back past it by itself |
| the older code always works with the files, or being up matters more | `recovery = "availability"` in `[env.production]` | always goes back |
| a wrong value is worse than an outage | `recovery = "integrity"` in `[env.production]` (the default, and it ends the note) | holds and calls you |

A database bound with `[bindings]` decides for the whole app as before: with one, the comparison of its schema is what
counts, and volumes beside it (uploads) do not hold a rollback. A canary's retreat does not hold on volumes either: the
previous release has been serving on them beside the canary all along.

What it cannot do: with a declaration or a binding, a file whose format changed is still not noticed. Treat a change of
layout on a volume like a schema change ("Volumes", below).

## Data epochs

An author who knows that a release changes what stored data *means* can write it down (0.26). File systems do the same: the
disk says which features were used on it, and a kernel refuses a disk it does not know.

```toml
[data]
writes = 2          # this release writes data of epoch 2
reads = "1..2"      # and reads epochs 1 and 2
```

Raise `writes` only when an older release would misread the new data: a price that changes from euros to cents, a renamed
state, a new file layout. Most releases never touch it. Both keys are needed, and a release reads what it writes.

Patuvra keeps one mark for each environment: the highest epoch any release may have written. It raises the mark and writes it
to disk **before** the first container or the release command of a release starts, so a release that never became healthy
counts too. `pctl data APP ENV` shows it, with the releases that ran and what each said of its data.

| Situation | The watchdog | A person |
|---|---|---|
| the older release reads the mark, and every release since then declared | goes back, also when the data is in a volume nobody can compare | goes back |
| it does not read the mark | holds, whatever `recovery` says: "the data is at epoch 2 (written by 837f625b…); release fdef05d8… reads 1" | is asked for `--schema-changed-ok` |
| the mark is above what it reads, and a release in between declared nothing | holds as well: whoever said nothing cannot have brought the data back (up to 0.26 this counted as not known) | is asked for `--schema-changed-ok` |
| it reads the mark, and a release in between declared nothing | as without this table ("Data the platform cannot see") | as without this table |
| the bound database changed too | holds: both checks have to agree | as for a changed schema |

And going forward:

- A release that does not read the epoch the data is at waits for approval. That is what happens when the old code comes
  back as a new release, for example after `git revert`, or in an environment that was destroyed and is made again on the data
  that stayed.
- A release that writes an epoch the running release does not read waits for approval, and is refused as a canary: the
  older release would serve most requests beside it.
- When such a release fails to start, the running one may be on data it misreads. The failure says so, the event
  `data.serving_release_may_not_read_it` calls you, and `pctl doctor` keeps a high finding until another release serves.
  A failed release that had a writable volume and declared nothing leaves a medium finding: what it changed is not known. So
  does one that declared a destructive or irreversible migration and no epoch.

A release with `[migration] kind = "none"` changes no data and needs no epoch; one that declares both counts by its epoch. After you restored the data by other means, say
where it is now: `sudo pctl data APP ENV --set 1`.

The limit: this is a promise by the author. A release that says it reads epoch 2 and does not is put back all the same.

## Rehearsal

A fingerprint sees a schema and a declaration is a promise. Neither shows that the older release still works on data the
newer one has touched. So it can be tried, before it matters, on a copy (0.26):

```console
$ sudo pctl rehearse shop production
shop/production: GOING BACK DOES NOT WORK
  copy of the data    4 MB, 11.9 s in all
  the new release     ran on the copy
  /account/demo  line 1
      today              EUR 25.00
      after going back   EUR 2500.00
Production was not touched. The copies were removed.
```

The release that serves answers some requests on the copy. The next release (what Git asks for, or the release you name)
runs on it, its release command included. Then the release that serves starts again on what that left, and answers the
same requests. The exit code is 0 when they agree, 3 when they do not, and 4 when it could not be told.

```toml
[rehearsal]                         # optional
paths = ["/account/demo", "/api/totals"]    # requests with stable answers, without a sign-in
ignore = ["$.generated_at", "$.items[*].age"]       # values of a JSON answer that say nothing about the data
before_deploy = true                # each deploy tries it first
```

Without `paths` it asks for the health path and for `/`. That finds an older release that no longer starts, which is the
usual case, and little more. A path that shows stored data finds the rest. What changes by itself is left out: the older
release is asked before and after a restart, and only what was the same both times is compared.

What a verdict does:

| Verdict | Going back later | The deploy |
|---|---|---|
| does not work | counts as a changed database: the watchdog holds, a person is asked for `--schema-changed-ok` | waits for approval, once the verdict is there; with `before_deploy = true` it is always there |
| works, for N of M requests | nothing is loosened: the other checks decide as before | goes on |
| not known, with the reason | as without a rehearsal | goes on |

What is copied: the environment's volumes (a SQLite file the app writes meanwhile with SQLite's own backup) and its
databases in PostgreSQL, MariaDB and Valkey services and its buckets, into engines of the rehearsal's own. An app bound to a Supabase stack or with
`[host_dirs]` is refused. It needs free disk for one copy and free memory for one instance of the app and those engines,
and says so when there is not enough.

Everything runs in a network without a way out, so no mail is sent and no card is charged. An app that does not start
without an outside service gives "not known". The containers get `PAAS_REHEARSAL=1`, and scheduled jobs do not run. The
answers stay in root's record (`pctl rehearse APP ENV --list`): events, approvals and notifications name the paths only,
because an answer is your app's data.

With `before_deploy = true` the rehearsal comes before the deploy begins: the other apps are deployed, rolled back and healed
meanwhile, and `pctl status` says "it is tried on a copy of the data first". A deploy waits fifteen minutes for it. If that is not
enough, or there is no room for the copy, it goes on by the other rules and says so (`rehearsal.not_held`); `pctl rehearse` by hand,
before the push, has no such limit, and its verdict counts.

The limit: it tries the requests you chose, on the data of that moment.

## A release that fails after migrating

A release whose containers start, run their migrations and then fail the health check never takes traffic:
the previous release keeps serving. But it now serves on the schema the failed release left behind. Patuvra
measures the database before and after such a start. When it changed, the failure says so, the release's
history keeps the changes, and the event `deploy.schema_changed` raises an alert.

Rewritten data does not show in that comparison. So when the failed release had declared a destructive or an irreversible
migration, `pctl doctor` keeps a medium finding until another release serves, and names the time to look for a copy from before.

## Making rollbacks safe in the first place

Rollbacks of code stay safe when every migration keeps the previous release working. The usual way is
**expand, then contract**:

1. **Expand** in one release: add the new column, table or index. Old code ignores it, new code uses it.
2. **Migrate** the data, in the background or in that release.
3. **Contract** in a later release, once you will not roll back past the expand: drop what the old code needed.

A rename is an add, a copy and a later drop. A type change is a new column. With migrations like these, the
check above reports a change, you confirm it, and the older code keeps working.

When a migration cannot be undone and the older code cannot live with it, fix forward: deploy a corrected
release. If the data itself is damaged, restore a backup: `pctl service backup NAME` before a risky deploy,
`pctl service drill NAME` proves the backup restores, and [the restore runbook](runbooks/backup-restore.md)
covers bringing one back.

## Migration declarations

A release can say what its migration does, in `paas.toml` (0.25):

```toml
[migration]
kind = "expand"                    # none | expand | forward | destructive | irreversible | unknown
note = "adds orders.ref"           # optional, one line
```

| kind | means | what the platform does |
|---|---|---|
| `none` | no schema or data change | a deploy whose release command changes the schema anyway, and a rollback across a change, name the contradiction (`deploy.migration_contradicted`); the change is held like any other |
| `expand` | the previous release still works on the new schema | checked after the release command: every schema item the older release ran with (a column with its type, default and NOT NULL, a constraint, an index, a view, a function, a grant) must still be there unchanged, and no migration ledger may go back or be rewritten (`deploy.migration_contradicted` otherwise). A rollback by a person across a consistent expansion goes ahead without `--schema-changed-ok` and says what was and was not checked. The watchdog goes back on it only with `recovery = "availability"` |
| `forward` | this release works on the old schema; its migration may run later | as undeclared |
| `destructive` | removes or rewrites what the previous release reads | the deploy waits for approval whatever `auto_apply_max_risk` says, and is refused under a canary (a canary exists to retreat). Going back across it needs a person and `--schema-changed-ok`, **even when the fingerprint is unchanged** (rewritten data does not show in a schema), and also when that release failed and never served |
| `irreversible` | cannot be put back without a restore | as destructive; the approval reason and a rollback's refusal say to take, or find, a backup |
| `unknown`, or no `[migration]` | not known | the rules of the sections above, unchanged |

What a declaration cannot do: prove itself. The platform checks only what it measures: each schema item by a short
digest (kept for up to 2,000 items per database; a database with more, or a release measured before 0.25, is "not
known", never "consistent") and the migration ledgers. Data rewritten in place (an `UPDATE`) changes no item, so
"consistent with expand" never proves an expansion. A declaration never makes an automatic step less careful than an undeclared release, except `expand`
where the environment chose availability first. Exactly-once and reversibility of arbitrary migrations are not
promised.

A release command's exit code proves neither way: after exit 0 a declared `none` or `expand` is checked against the
database; after a failed exit the database is compared again, and a comparison that cannot be made is recorded as
such (`schema_unknown` in the release's history), never as "unchanged". A deploy cut off after its release command
started or finished, and undone by recovery, leaves the previous release serving on what the command may have
changed: recovery compares and says so (`deploy.recovered_on_migration`).

The rule is enumerated over its whole domain by `tools/model/admission_model.py`: every database comparison, who
decides, acceptance, recovery, up to three releases being left with any declarations, every combination of declared epochs,
and every deploy admission. In all of them the watchdog never goes onto a changed database on a declaration alone, a
destructive or irreversible release is never left without a person, a declaration never loosens an automatic step, and a
person is never locked out (`release/evidence/apex3/models-0.25.txt`).

## Restores

A point-in-time restore that **replaces** a live database (`pctl service pitr NAME restore --to T --database DB
--replace --confirm DB`) puts older data under the running code, the reverse of a rollback. Before the copy, the
recovered database is measured and compared with what each live release bound to it ran on; when they differ (a
migration made after the recovery point is not in it), the replace is refused unless you checked that the code reads
the recovered schema and add `--schema-changed-ok`, or first deploy or roll back to a release that ran on it. A
restore beside the live database (without `--replace`) changes nothing the code reads, and is not checked.

**Migrations that ran after the restored moment (0.26).** The platform keeps a ledger of release commands so that none
runs twice. A database put back to an earlier state no longer has what the later ones did, while the ledger still said
"done": up to 0.25 the next deploy skipped them. `pctl service restore`, `pctl service pitr … --replace` and `pctl
recovery restore` mark every command that ran after the restored moment, and the next deploy of such a release stops
and asks. Then: `pctl release-step rerun APP ENV --release R`, or `done` when you have checked that its result is there.
A database you put back by other means is not known here: say so with `pctl release-step rerun APP ENV --release R
--after-restore`.

**Whose schema is older now (0.27).** A release command has a ledger; an app that migrates when it starts has none, and a
database put back to a state from before its migration left it failing with nothing said. After a restore the platform
compares each database with the one every bound release went live on. What differs is in the answer of the restore, for
each app, with the step that helps: `pctl release-step rerun APP ENV` where the release's own command made the
migration, `pctl restart APP ENV` where the app makes it at its start, or `pctl rollback APP ENV --dry-run` for a release that
ran on the schema that is back. `pctl doctor` goes on saying it for as long as the two differ.

**A database put back is not a changed one (0.27).** PostgreSQL writes some expressions in another way after a dump and a
restore, for one the rule `CHECK (state IN ('new', 'paid'))` on a `varchar` column. The platform knows a copy by the
identity of its cluster, and compares its schema there as the drills of the backups do, without the casts and parentheses
that a restore changes. Before, every restore of such a database closed the way back to each release before it ("schema
changed"). What cannot be told from a removal in a copy is still refused, and says so.

## How far back

A rollback needs the release's directory and its images. `keep_releases` (default 5) rollback targets keep their
directory; root also keeps the images of the last `keep_releases` + 1 releases that ran in each environment. The
daily image collection removes the rest once they are older than `image_gc_grace_days` ([image-gc.md](image-gc.md)).
To go further back, deploy that commit again from Git: it builds and pushes the image anew.

## Volumes

Named volumes (`volumes:` in compose.yaml) belong to the environment, not to a release. A rollback never changes
them, and Patuvra does not version their files. Apps that change the layout of files on a volume should treat it
like a schema: expand, then contract. An app whose only data is in a volume is not rolled back automatically unless you
say it may be ("Data the platform cannot see", above).
