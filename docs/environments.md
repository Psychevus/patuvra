# Environments and cloning them

An app has as many environments as its `paas.toml` declares (`[env.production]`, `[env.staging]`, …), plus a private
preview for each pull request. Every environment has its own containers, network, volumes, database and role in each
bound service, sealed secrets (`secrets.<env>.env.age`) and host names. Nothing is shared between two environments
unless the state repository says so.

## Clone an environment

```
pctl env clone shop production staging                      # settings only, private, shop-staging.<domain>
pctl env clone shop production staging --data               # + databases and volumes start as copies of production's
pctl env clone shop production qa --secrets copy --host qa.shop.example.org --public
pctl env clone shop production staging --data --apply       # standalone server: commit, sign, deploy
pctl env clone shop production staging --out ./new          # state repository elsewhere: write the files to commit
```

In Bridge: an environment's **Settings** tab > **Clone environment** (admin). The review shows the new `paas.toml`
section, the files that will be committed, what the validator says, the memory the clone needs, how much data a copy
moves, and the risks, before anything is written.

What a clone is:

* **A change to the state repository**, like a settings change: a new `[env.<to>]` copied from `[env.<from>]`, its
  tables (`variables`, per-environment `bindings`, …) included, comments and the rest of the file untouched. On a
  standalone server Bridge (or `--apply`) commits it signed with the host's key and reconcile deploys it; everywhere
  else `--out DIR` writes the files, the encrypted secrets too, for you to commit and sign. The written file is read back and
  must equal the old file plus the new environment, or nothing is written.
* **Private by default.** Host names are replaced (default `<app>-<to>.<platform domain>`); `private = true` unless
  `--public`. A clone of production is never public by accident.
* **Secrets only when asked.** `--secrets copy` decrypts the source's secrets, **reseals them to the new
  environment** (each environment's file carries its own scope and opens nowhere else) and checks the new file by
  decrypting it, before anything is committed. Without it the clone has no secrets until you add them. A copy means
  payment, mail and API keys act on the same accounts as the source: the review names the keys that look like live
  credentials (names only, never values) as a high risk. `--drop-secret KEY` (repeatable) leaves keys out.
  A secret that the clone does not have is taken out of its `secrets_env` too, and the review names it: until 0.27 the
  line stayed, and every deploy of the clone was refused. Give it one of its own with
  `sudo pctl secrets set shop staging KEY` ([onboarding.md](onboarding.md#change-a-secret)).
  Before 0.20 the copy was the source's ciphertext, which the new environment refused to open.
* **Data only when asked.** `--data` writes `seed = "<from>"` into the new environment (below).
* **Its own databases.** Bindings stay environment-scoped: the clone gets `<db>_<to>` and the role `<app>_<to>`,
  never the source's.
* **Scheduled jobs** run in the clone only if a job lists it in `envs`; the review names the ones that will.

## `seed`: start an environment's data as a copy of another's

```toml
[env.staging]
seed = "production"
```

When a release of `staging` creates a PostgreSQL or MariaDB database for one of its bindings, or one of its volumes, for the
first time, it starts as a copy of the same database or volume of `production`, before the release command runs and
before anything starts. That happens once: a database or volume that already exists is never touched, and a seed never
writes into one that holds tables or files (the copy is refused instead). The source is always the same app's: a database another app's role owns is refused as a seed, whatever `database` the binding names. Leaving `seed` in place afterwards does
nothing; removing it is a new release id (a redeploy).

* **Databases** (PostgreSQL and MariaDB bindings): copied with the same path previews use (a dump of the source,
  loaded into the new database by its own login), owned entirely by the new environment's role, without the source's owners or
  grants. Copied `cron.job` rows are switched off and MariaDB's events are left out, so the copy never sends what the source schedules. A view in
  MariaDB that shows what the new environment's login may not read (one an administrator made over another app's tables) is left out, and the deploy's log names it. A failed copy
  drops the half-filled database; the next deploy starts again. Valkey, S3 and Supabase bindings are not copied.
* **Volumes**: copied on the host (`cp -a`, one file system, symlinks kept as links and never followed), only into a
  volume created in this deploy, only from a volume labelled for the same app and the source environment. The copy
  needs the space: it is refused when the source takes more than 80 % of the free space. The source goes on running: a
  SQLite file it writes meanwhile is copied once more by SQLite itself, and is whole (0.27). The files of any other database are
  not: that belongs in a managed service (docs/services.md).
* **A copy is whole or it is not there.** A database is filled under another name and gets its own when all of it is there;
  a volume's copy is written down until it is whole and on the disk. A deploy that is cut off in between makes it again from
  the start, and never takes half of it for the environment's own data.
* Each copy is a `env.seeded` event and a deploy step with its size and duration.

Previews keep their own, binding-level `seed` (`[env.preview.bindings.NAME] seed = "production"`, docs/services.md).

## Start an environment again

```bash
pctl restart APP ENV
```

The release that serves is started once more, in new containers: the same image, the same settings and secrets, the address and password of
its data services as they are now, and the health check it always has to pass. For a program that hangs, one that reads something only when it starts, or one that migrates its database then. Git and
the history of releases stay as they are; a deploy of the release that serves already does nothing (0.27).

An app with one copy answers nothing until it is up: the proxy keeps each request for up to five seconds. An app with `replicas` is started
[copy by copy](replicas.md#starting-it-again), and no request is lost. A new commit has no such gap either way.

The watchdog does it by itself, once, for the apps of a data service whose address or certificate changed under them (a service put back on
a server whose networks are new, a Supabase plane whose certificate was lost): each of them would fail until somebody noticed.

## When an environment ends

A preview ends when its pull request is closed or its time is over. A regular environment ends only when somebody types it:

```bash
sudo pctl destroy APP ENV                    # its containers, routes, networks and secrets on tmpfs
sudo pctl destroy APP ENV --purge-volumes    # its volumes too: there is no way back but a backup
```
It asks for the environment's name; without a terminal to ask on it wants `--yes` (0.26).

Take it out of the state repository first: the table `[env.ENV]` of `apps/APP/paas.toml`, or the whole directory `apps/APP`
([edit the files yourself](onboarding.md#edit-the-files-yourself)). While Git asks for an environment, the next reconcile
starts it again, on empty volumes when they were deleted; `destroy` says so when that is the case.

| | a preview | `destroy` | `destroy --purge-volumes` |
|---|---|---|---|
| its volumes | deleted | stay | deleted |
| its databases in a service, and their role | deleted | stay | stay with the service |
| its stored releases and their images | deleted | stay | stay |
| its history, its events, the ledger of its release commands | stay | stay | stay |
| what was said, held, approved, tried or failed for it | forgotten | forgotten | forgotten |

The same app in Git later is a new start, with the data that stayed. "The release before" is one that served since: neither the
watchdog nor a rollback that names no release goes back into what was removed (0.27). A person can, with `pctl rollback APP ENV
--to RELEASE`; `pctl releases` shows where the old one ended. If its data was deleted, a release command that had
finished has to run again: for a preview it does, for a regular environment you are asked
([jobs.md](jobs.md)). What could not be deleted (a volume in use, a stopped database service) is named, the command
ends with an error, and the same command again finishes it; for a preview the reconcile timer does that by itself. The
same holds for a removal that was cut off (the server went down, `pctl` was killed): a preview's is finished before
anything is deployed for it again, a regular environment's is named by `pctl doctor` and waits for you.
