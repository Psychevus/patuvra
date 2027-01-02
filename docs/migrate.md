# Coming from another platform

(From one Patuvra server to another: docs/standby.md, "A planned move", which loses nothing, or docs/export.md.)

Bridge > Launch (and `pctl convert PATH`) reads the deploy file your app already has and carries its settings
over, so a move is "connect the repository, set the secrets, launch".

| Platform | File | Carried over |
|---|---|---|
| Fly.io | `fly.toml` | port, health check, process groups (web + workers), `release_command`, deploy strategy, `[env]`, VM memory and CPUs, mounts, machine count |
| Render | `render.yaml` | build, start and pre-deploy commands, health check, workers, cron jobs, instance count, plan memory, domains, disk, databases and Key Value bound as services, `envVars` (values, or names for generated and `sync: false` ones) |
| Heroku, Dokku | `app.json` + `Procfile` | `web`, `release` and every other process type, `env` (generators and required values become secrets), add-ons Heroku Postgres and Heroku Redis, formation size and quantity, Dokku's `cron` and `healthchecks` |
| Kamal | `config/deploy.yml` | roles with `cmd` (workers), proxy host, `app_port`, health check path, `env.clear` and `env.secret` names, volumes, PostgreSQL and Redis accessories, server count |
| Railway | `railway.json`, `railway.toml` | build and start commands, `preDeployCommand`, health check path, replicas, `cronSchedule` |
| Netlify | `netlify.toml` | build command, publish directory (a static site), base directory, build environment |

What each setting becomes here:

- **Start and build commands** go into `[autodeploy.recipe]`, so the server builds the app without a Dockerfile
  (docs/recipes.md). A Dockerfile in the repository still wins.
- **Release, pre-deploy and migration commands** become `[release] command`: once per new release, before it
  starts; a failure starts nothing (docs/jobs.md, "Release command"). A line that needs a shell (`&&`, `$NAME`, or `NAME=value` in front of
  the program) runs as `sh -c` in the app's own image.
- **Workers** (Procfile process types, Fly process groups, Render workers, Kamal roles) become services that run
  the same image with their own command, listed in `[autodeploy] also` so every build updates them too.
- **Cron** becomes `[jobs.NAME]`, read in UTC as on the source platform.
- **Instance counts** become `replicas` on the web service (docs/replicas.md), on this one server.
- **Databases** become a binding to a PostgreSQL, MariaDB or Valkey service on this server (`[bindings.DATABASE_URL]`,
  delivered as the same variable). Launch lists the services there are and takes the one you choose; if there is none yet, it says which
  one to create first.
- **Volumes and disks** become named volumes, backed up nightly; the app deploys one copy at a time. They start
  empty: copy the data over before switching DNS.
- **Secrets** never come from these files. Only their names are carried over, and Launch asks for each value. The app
  reads them from the same environment variables as before (`secrets_env`), and also finds each one as a file in
  `/run/secrets`. A value you do not have can be left out: Launch asks once more and names it.
  Fly and Railway keep variables outside the file: `fly secrets list` or the Railway dashboard names them.

Everything is shown before anything is written, in three lists: what is carried over as it is, what is carried
over differently (and how), and what has no equivalent here (regions, autoscaling, sleeping apps, edge
functions, build plugins, ...). Whatever else the file says and the import does not read is named by its place in the
file (`not read here: swap_size_mb, services[1]`). The port the file names is the one that is used, also where the
Dockerfile's `EXPOSE` says another: it is the one your app was reached on. The policy validator then checks the merged files as it checks any app.

## Safety

The files are untrusted input and are only read, never run: TOML with the standard library, JSON with a size
limit, YAML with a strict reader of its plain subset (`pctl/yamlsub.py`: no anchors, aliases, tags or merge keys;
bounded size, depth and number of values). Kamal's ERB (`<%= ... %>`) is not evaluated: those values are left
out and named. Commands become argument lists; a command that needs a shell (`&&`, pipes, `$VARS`) runs as
`sh -c` inside the app's own image, never on the host.

```
$ pctl convert ./shop
from Render (render.yaml)
  mapped:      startCommand: node dist/server.js
  mapped:      preDeployCommand: npx prisma migrate deploy
  mapped:      health check /healthz (healthCheckPath)
  changed:     numInstances: 2 copies; here 2 copies of the web service behind the proxy (replicas = 2), on this one server
  secrets:     STRIPE_KEY (names only: set the values here)
```
