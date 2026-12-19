# Rollbacks and your data

A rollback in Patuvra switches **code**: the previous release starts next to the live one, passes its health
check, and traffic moves to it atomically. Databases and volumes are not rolled back. They hold what your users
wrote since, and silently replacing them would lose it.

So the question before every rollback is whether the older code can work with the data as it is now. Patuvra
answers it with facts.

## What a deploy records

For every PostgreSQL database an environment is bound to (`[bindings]`, [services.md](services.md)), each
deploy that goes live records, with the release:

- **the schema fingerprint**: tables and columns, constraints, indexes, views, functions, triggers, types,
  extensions, row security, privileges and database settings. Each section is stored as a count and a digest,
  measured with the same queries the backup drills use.
- **the migration ledgers it finds**: Prisma (`_prisma_migrations`), Django (`django_migrations`), Alembic
  (`alembic_version`), Rails and golang-migrate (`schema_migrations`), Knex (`knex_migrations`), Drizzle
  (`drizzle.__drizzle_migrations`), Flyway (`flyway_schema_history`), Sequelize (`SequelizeMeta`), TypeORM
  (`migrations`) and `pctl service migrate` (`paas.migrations`). For each one it records how many entries there
  are and the newest twenty.

It reads only the catalog and those small tables, never your rows. On a database with 80 tables, 300 Prisma
migrations and 200,000 rows it took 0.11 to 0.14 s (PostgreSQL 16, three `psql` calls; on a server each call
also starts a `docker exec`). A database that cannot be measured is recorded as not measured, and never stops
a deploy.

## Before a rollback

A rollback goes only to a release as root wrote it. A release's id is the digest of what the release is, and the release directories live in the state tree the console writes, so root checks a stored release against its id before it uses any of it; one that no longer matches (or whose secrets file is not the one it names, or whose binding names another environment's role) is refused, for a rollback as for a revive or a boot, and `pctl doctor` shows it (`release-integrity`; `pctl release-integrity check` lists every stored one). Deploying the same commit again from Git writes it anew. Releases written before 0.24 are recorded once, at the upgrade.

The database as it is now is compared with what the target release saw the last time it ran:

| Result | Rollback by a person | Automatic rollback (watchdog) |
|---|---|---|
| **unchanged** | goes ahead | goes ahead |
| **changed** | refused until you confirm that the older code works with the schema as it is now | **held**: the crash loop stays visible and an alert (`rollback.held`) says what changed. An outage you can see beats wrong data you cannot. |
| **not recorded** (a release from before 0.17, or not measurable) | goes ahead, and says it could not compare | **held** (since 0.19): it could not be compared, so it is treated like a change. With `recovery = "availability"` it goes ahead. |
| no PostgreSQL binding, then or now | goes ahead | goes ahead |
| **unknown** (a binding the target release had is gone now, its service is not on this server, or it cannot be measured now) | refused until you confirm, like a change | **held** |

Since 0.21 a database that cannot be measured is never "no database" (R8-5): before, a binding missing from the
current measurement made the comparison say "none" and an automatic rollback went ahead.

```bash
pctl rollback shop production --dry-run            # the configuration diff and the database check
pctl rollback shop production                      # refused if the database changed, with what changed
pctl rollback shop production --schema-changed-ok  # you checked: the older code works with it
```

In Bridge, the rollback dialog shows the changes and a box to confirm the same thing. Every check is an event
(`rollback.schema`, with what changed and whether it was accepted). A rollback started in Bridge runs as its own root
unit (`paas-bridge-rollback-<id>.service`), outside the console's sandbox, with the same checks as `pctl rollback`.

What a change looks like:

```
shop/production: the database changed since 3f2a9c1e04d1 ran:
  db (pg/shop_production): schema changed (tables and columns)
  db (pg/shop_production): Prisma migrations applied since: 20261210_rename_email
```

### Integrity first, or availability first

An automatic rollback has to choose when it cannot prove the database is unchanged. Since 0.19 the default is
**integrity first**: it holds, shows why, and a person decides. An environment that prefers to be back up even
then says so:

```toml
[environments.production]
recovery = "availability"   # default "integrity"
```

| | integrity (default) | availability |
|---|---|---|
| unchanged | rolls back | rolls back |
| not recorded | holds | rolls back |
| changed | holds | holds |

A changed schema always holds: running older code on a newer schema is how data goes wrong quietly. A rollback by
a person is never held by this setting; it asks for `--schema-changed-ok` when the database changed.

### Canary releases record the database too

A promoted canary records the database as a plain deploy does, so a later rollback past it can compare. A canary's
retreat is a rollback of code and follows the same rule (0.24): the database is compared **before** any route
changes or any container is removed; when it changed, the watchdog holds the canary and a person needs
`--schema-changed-ok` ([canary.md](canary.md), "A retreat the database does not allow"). A rollback while a canary
runs retreats the canary under that rule first.

## A release that fails after migrating

A release whose containers start, run their migrations and then fail the health check never takes traffic:
the previous release keeps serving. But it now serves on the schema the failed release left behind. Patuvra
measures the database before and after such a start. When it changed, the failure says so, the release's
history keeps the changes, and the event `deploy.schema_changed` raises an alert.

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
| `destructive` | removes or rewrites what the previous release reads | the deploy waits for approval whatever `auto_apply_max_risk` says, and is refused under a canary (a canary exists to retreat). Going back across it needs a person and `--schema-changed-ok`, **even when the fingerprint is unchanged** (rewritten data does not show in a schema) |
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

The rule is enumerated over its whole domain by `tools/model/admission_model.py` (every database comparison, who
decides, acceptance, recovery and up to three releases being left with any declarations, and every deploy admission):
the watchdog never goes onto a changed database on a declaration alone, a destructive or irreversible release is never
left without a person, a declaration never loosens an automatic step, and a person is never locked out
(`release/evidence/apex3/models-0.25.txt`).

## Restores

A point-in-time restore that **replaces** a live database (`pctl service pitr NAME restore --to T --database DB
--replace --confirm DB`) puts older data under the running code, the reverse of a rollback. Before the copy, the
recovered database is measured and compared with what each live release bound to it ran on; when they differ (a
migration made after the recovery point is not in it), the replace is refused unless you checked that the code reads
the recovered schema and add `--schema-changed-ok`, or first deploy or roll back to a release that ran on it. A
restore beside the live database (without `--replace`) changes nothing the code reads, and is not checked.

## How far back

A rollback needs the release's directory and its images. `keep_releases` (default 5) rollback targets keep their
directory; root also keeps the images of the last `keep_releases` + 1 releases that ran in each environment. The
daily image collection removes the rest once they are older than `image_gc_grace_days` ([image-gc.md](image-gc.md)).
To go further back, deploy that commit again from Git: it builds and pushes the image anew.

## Volumes

Named volumes (`volumes:` in compose.yaml) belong to the environment, not to a release. A rollback never changes
them, and Patuvra does not version their files. Apps that change the layout of files on a volume should treat it
like a schema: expand, then contract.
