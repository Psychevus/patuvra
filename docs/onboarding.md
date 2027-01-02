# Launch an app

You need a server that `pctl guide` calls ready, and one of these:

| You have | Take |
|---|---|
| a repository, on GitHub, GitLab, Gitea or any other Git host, public or private | [the steps below](#from-a-repository-in-bridge) |
| an app that runs with Docker Compose | Launch > Docker Compose file, or `sudo pctl import compose FILE` ([compose-import.md](compose-import.md)) |
| nothing yet, but a wish for an uptime monitor or a Git server | Launch > Ready-made app, or `sudo pctl catalog list` ([catalog.md](catalog.md)) |
| an app on another platform | the same steps; its deploy file is read too ([migrate.md](migrate.md)) |

## From a repository, in Bridge

Open Bridge (`sudo pctl console --role admin`, or your sign-in address) and choose **Launch**. Nothing changes on the server
before the last step.

1. **Source.** Paste the repository's address. A public one goes in as `https://…`; a private one as
   `git@host:owner/app.git`, with a name for the app. For a private one the server makes a key that can only read this
   repository, and shows it: add it there as a deploy key without write access and press **Check again**. A Git host the
   server has not met shows its fingerprint first; compare it with the one its admin publishes.
2. **Understand.** What was found, each point with the file and line it comes from: the framework, how it is built, its
   health check, the databases and migrations, and every environment variable the code reads. The code is read, never run
   (JavaScript and TypeScript, Python, Go, Ruby, PHP, Java and Kotlin, Rust, C# and Elixir).
   A repository with no Dockerfile is built with a [recipe](recipes.md), and the page shows the Dockerfile that makes. One
   with a Dockerfile is built with that ([below](#an-app-with-a-dockerfile-of-its-own)).
3. **Configure.** The name, where it is built, the environments (production, staging, a preview for each pull request), the
   memory, and the values that are no secrets. The port, the health check's path, the command that runs before each new
   release (a project's own database migrations, where they were found) and an image that is already built are under Advanced.
   **On this server, from every push** needs no CI and no keys. It is greyed out where the server cannot build, with the
   reason; then GitHub Actions builds the image ([autodeploy.md](autodeploy.md)).
4. **Review.** The two files that describe the app (`compose.yaml` and `paas.toml`), whether the platform's rules accept
   them, whether the memory suffices, the host names, and what could go wrong with this launch.
5. **Launch.** Type the secrets the code asks for and press **Launch**. Code often reads more than a server needs: leave such
   a one empty, and the button asks once more before it launches without it. Where the code asks for the address of a database
   ([below](#an-app-with-a-database)), the page offers the ones this server runs. The page follows what happens: the commit's
   signature, the build, the container, its health check, the switch, and the first answer of the new release through the
   front door. A release that is held because of its risk waits for **Approve and continue**.

The app answers at `NAME.your-domain`. Every later push to the branch is built and deployed by itself.

## An app with a database

Make the database first, under **Data**, then launch the app. The page **Launch** lists it under the variable that the code
reads (`DATABASE_URL`, `REDIS_URL` and the like): choose it there. Nobody has to know its address. The app gets a database and
an account of its own in it, one for production and another for staging, and `paas.toml` says so:

```toml
[bindings.DATABASE_URL]
service = "main"
inject = "env"

[release]
command = ["prisma", "migrate", "deploy"]
```

`[release]` is what brings the database up to date before each new release starts ([jobs.md](jobs.md#release-command)). It is proposed
where the project's own tool is known and the app does not do it itself when it starts. The tools that are known, and what an image from a
recipe keeps for them, are in [recipes.md](recipes.md#the-database-and-its-migrations). For a project with a Dockerfile of its own the
page names the command (`npx prisma migrate deploy`) and leaves it to you: only you know whether that image has the program.

A database elsewhere works as well: paste its address. Launched before it has any, the app gets these lines into `paas.toml` as
comments. Make the database with the command that stands there, take the `#` away and commit: the next release runs the migrations
and has the address. An app that needs its database for its first page does not come up until then.

An app that speaks MySQL is offered [MariaDB](services.md#mariadb-kind--mariadb), which this server runs by itself since 0.28. One that needs MySQL itself:
bring it with a [Compose file](compose-import.md), or paste the address of one elsewhere.

## When it does not come up

The page names the step that failed and why. The same on the command line:

```bash
sudo pctl explain APP production      # what failed, and what to do
sudo pctl build log APP               # the build's log, when it was built here
sudo pctl logs APP production         # what the app itself wrote
```

The usual reasons are an app that listens on `127.0.0.1` instead of `0.0.0.0`, another port than the one under Advanced, a
health check that needs a database that is not bound yet, a secret that was left empty, and too little memory. When the health
check failed, `pctl explain` says what it heard last: that nobody listens there, that the app answered 404 or 500, or that no
answer came in time. A failed launch leaves nothing half running: correct it in the repository and push, or change the
setting, and it is tried again.

## The health check

A release takes over once its health check passes and it answers `health_path` to the server as well, so the check decides whether a launch
succeeds. It asks one path of the app:
a health route the code has (`/healthz`, `/health`, `/livez` and the like, or the one its framework brings), and `/` when there
is none. Another path goes under Advanced, later into `health_path` in `paas.toml`. The best path answers as soon as the app
can serve, and does not fail because a database is away for a moment. A redirect counts as alive, and so does an app that asks for
a sign-in of its own: with a 401, or with a page that says 403 and sends every browser on to where one signs in, as Jenkins does.

A deploy waits for it up to `wait_timeout` seconds (90 unless `paas.toml` says more). As long as another part of the same app is still on its way, a database that
sets itself up for the first time, say, nothing is held against the app: a program that ends is started again, and an error page
is asked for once more. When all the rest is there, it has a few more tries, and `pctl explain` names what kept it from coming up.
An app that is still at work, one that makes its tables at the first start, say, is not given up when its health check does not succeed yet. Work means
that it and its database use a good part of a processor. For minutes of that raise `wait_timeout` (at most 600).

A check of your own in `compose.yaml` may ask for something else than `health_path`, or be content with any answer. So the server asks for
`health_path` itself, from where the proxy stands, before it sends anybody to the new release: one that answers with an error is refused while
every visitor is still with the release before it. An app that answers 503 until it is ready is waited for, as long as `wait_timeout` lasts.

## An app with a Dockerfile of its own

The check runs inside the app's container, with what the image has: `curl`, `wget` or `bash`. An image without a shell
(`scratch`, distroless) needs a program that can ask. Images for Node.js and Python have one. For the others add this line to
the last stage of the Dockerfile; **Review** and `pctl init` say so when it is missing:

```dockerfile
COPY --from=busybox:stable-musl /bin/wget /bin/wget
```

The root filesystem is read-only and the app is an ordinary user. `/tmp` can be written, and what nginx and Apache write at
every start is prepared. What must stay belongs into a volume; another directory that is written at run time goes under `tmpfs`
in `compose.yaml` ([edit the files yourself](#edit-the-files-yourself)): `tmpfs: ["/var/cache/app:size=64m"]`. It belongs to the
user the service runs as, unless the line says to whom (`uid=`, `gid=`). `/tmp` holds 64 MB, unless `compose.yaml` says more:
`tmpfs: ["/tmp:size=256m"]`. What is in it counts as the app's memory (`memory` in `paas.toml`).

The port is read from `EXPOSE`, else from the command (`--port 8000`, `0.0.0.0:8000`), from the nginx configuration that is
copied in, or it is the one the base image is known for (nginx, Apache and Caddy: 80, which works without root here). The app
also gets it as `PORT`. When nothing names a port, the page says which one is expected; change it under Advanced.

## Afterwards

| To | Do |
|---|---|
| change memory, CPUs, host names or a plain variable | the app's page > Settings > Change these settings |
| change a secret | [below](#change-a-secret) |
| give it a database | [services.md](services.md) |
| keep its uploads and files in the backups | [runbooks/backup-restore.md](runbooks/backup-restore.md) |
| go back to the release before | the app's page > Rollback, or `sudo pctl rollback APP production` ([rollback.md](rollback.md)) |
| add staging, or a copy to try things on | [environments.md](environments.md) |
| let the world in, for a ready-made app that started private | the app's page > Settings, once you have claimed its admin account |
| anything else its files can say: a job, replicas, a canary | [edit the files yourself](#edit-the-files-yourself) |
| remove it | take `apps/APP` out of the state repository ([the same way](#edit-the-files-yourself)), then `sudo pctl destroy APP production` |

## Change a secret

```bash
sudo pctl secrets list shop production                      # their names, never their values
sudo pctl secrets set shop production STRIPE_KEY            # asks for the new value and does not show it
sudo pctl secrets set shop production < more.env            # several at once: KEY=VALUE lines
sudo pctl secrets unset shop production OLD_KEY
```

The value is encrypted, committed to the state repository and deployed as a new release, like any other change. It is never
part of a command line, a log or a commit message. A value is one line of up to 32 KB; a file with several lines, such as a PEM
key, goes in as base64 (`base64 -w0 key.pem | sudo pctl secrets set shop production KEY_B64`) and the app decodes it.

The app finds each secret as a file, `/run/secrets/NAME`, and as the environment variable the code reads: Launch writes
`secrets_env = { STRIPE_KEY = "STRIPE_KEY" }` into `paas.toml` for that, and `pctl secrets set` adds a new secret there when
the environment has such a table. Without `secrets_env` there are only the files.

A key that leaked has to be revoked where it was issued: the releases before this one keep the old value, and a rollback
brings it back.

## Edit the files yourself

What an app is made of are two files in the state repository, `apps/APP/compose.yaml` and `apps/APP/paas.toml`. Bridge changes
the common settings; everything the other pages of this documentation put into `paas.toml` goes in by hand. On a server that keeps
the state repository itself (`pctl setup`), as root:

```bash
git clone /srv/git/state.git ~/state && cd ~/state
git config user.name "$HOSTNAME" && git config user.email platform-host
git config gpg.format ssh && git config user.signingkey /etc/paas/keys/state-signing && git config commit.gpgsign true

nano apps/shop/paas.toml
pctl validate shop --repo .             # what the platform would refuse, before anybody sees it
git commit -am "shop: a nightly job" && git push
```

`pctl plan` shows what the change does, and the next reconcile, within a minute, does it. The next time, start with `git pull`:
Bridge and the builds on this server commit there too. `git revert` takes a change back.

### A part that does one thing and ends

`compose.yaml` may have more services than the one that answers the visitors: a worker, a cache. Each of them goes on running, and is started
again when it ends. One that does one thing and ends, such as a `migrate` beside the web, is known by the service that waits for its end:

```yaml
services:
  web:
    image: 127.0.0.1:5000/shop@sha256:…
    depends_on:
      migrate: { condition: service_completed_successfully }
  migrate:
    image: 127.0.0.1:5000/shop@sha256:…
    command: ["npm", "run", "migrate"]
```

It runs before the web of a new release starts, and again at every other start of the app: after a restart of the server, with `pctl restart`,
when a container was lost. So it has to be something that may run twice. When it fails, the release fails and what served goes on; it and the web
together have `wait_timeout` seconds. What has to run once for each release, with a time limit and a record of its own, is the
[release command](jobs.md#release-command).

### What else a service may say

`compose.yaml` is Docker Compose's own format, and the platform checks what it asks for. Some keys that are needed now and then:

| Key | For |
|---|---|
| `init: false` | an image with an init of its own that has to be the first process (`/init` of s6-overlay: linuxserver.io, serversideup). Without the line a small one of the platform is the first, and s6 ends with "can only run as pid 1" |
| `hostname: mail.example.com` | the name the program is told it has. The other services of the app reach it by that name, other apps do not |
| `networks: {default: {aliases: [db]}}` | more names for a service, within its own app |
| `ulimits: {nofile: 65536}` | more open files than the usual 1,024 (at most 524,288): a proxy, a search engine |
| `tmpfs: ["/var/cache/app:size=64m"]` | a folder in memory |

## When the state repository is somewhere else

A server that does not sign its state repository itself ([repositories.md](repositories.md#the-state-repository-on-a-host-of-your-own))
does not commit for you. Launch then ends with the two files to copy into that repository and, where the app has secrets, the
command that makes their encrypted file on the server:

```bash
sudo pctl secrets encrypt STRIPE_KEY MAIL_TOKEN --scope shop/production --out secrets.production.env.age
```

It asks for each value without showing it, and encrypts them to the keys in the state repository's `keys/recipients.txt` and to
the server's own. Put the file beside the other two, `apps/shop/`, commit, sign and push: the server deploys the commit once it
has checked the signature. Later, `pctl secrets set … --out DIR` writes the changed file into a directory instead of committing it.

To keep the two files beside the code instead of writing them in Bridge, `pctl init PATH --name APP` proposes them from a
checkout on your own computer (`--write` saves them, with a workflow for GitHub Actions).

## What the analysis does not do

It clones without history into a private temporary directory, over https without redirects or over SSH with a pinned host key,
runs no hook and no code, follows no link and no submodule, and deletes the clone when it is done. What it could not see (a
port that is computed, a variable read from another package) it cannot tell you, so read the review before you launch.
