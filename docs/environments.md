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
```

In Bridge: an environment's **Settings** tab > **Clone environment** (admin). The review shows the new `paas.toml`
section, the files that will be committed, what the validator says, the memory the clone needs, how much data a copy
moves, and the risks, before anything is written.

What a clone is:

* **A change to the state repository**, like a settings change: a new `[env.<to>]` copied from `[env.<from>]`, its
  tables (`variables`, per-environment `bindings`, …) included, comments and the rest of the file untouched. On a
  standalone server Bridge (or `--apply`) commits it signed with the host's key and reconcile deploys it; everywhere
  else you get the files and the diff to commit and sign yourself. The written file is read back and must equal the
  old file plus the new environment, or nothing is written.
* **Private by default.** Host names are replaced (default `<app>-<to>.<platform domain>`); `private = true` unless
  `--public`. A clone of production is never public by accident.
* **Secrets only when asked.** `--secrets copy` decrypts the source's secrets, **reseals them to the new
  environment** (each environment's file carries its own scope and opens nowhere else) and checks the new file by
  decrypting it, before anything is committed. Without it the clone has no secrets until you add them. A copy means
  payment, mail and API keys act on the same accounts as the source: the review names the keys that look like live
  credentials (names only, never values) as a high risk. `--drop-secret KEY` (repeatable) leaves keys out.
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

When a release of `staging` creates a PostgreSQL database for one of its bindings, or one of its volumes, for the
first time, it starts as a copy of the same database or volume of `production`, before the release command runs and
before anything starts. That happens once: a database or volume that already exists is never touched, and a seed never
writes into one that holds tables or files (the copy is refused instead). The source is always the same app's: a database another app's role owns is refused as a seed, whatever `database` the binding names. Leaving `seed` in place afterwards does
nothing; removing it is a new release id (a redeploy).

* **Databases** (PostgreSQL bindings): copied with the same path previews use (`pg_dump` from the source, one
  transaction into the new database), owned entirely by the new environment's role, without the source's owners or
  grants. Copied `cron.job` rows are switched off, so the copy never sends what the source schedules. A failed copy
  drops the half-filled database; the next deploy starts again. Valkey and Supabase bindings are not copied.
* **Volumes**: copied on the host (`cp -a`, one file system, symlinks kept as links and never followed), only into a
  volume created in this deploy, only from a volume labelled for the same app and the source environment. The copy
  needs the space: it is refused when the source takes more than 80 % of the free space. Files are copied while the
  source runs: a database kept in a plain volume should be a managed service (docs/services.md) for a consistent copy.
* Each copy is a `env.seeded` event and a deploy step with its size and duration.

Previews keep their own, binding-level `seed` (`[env.preview.bindings.NAME] seed = "production"`, docs/services.md).
