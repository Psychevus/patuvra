# Importing a Docker Compose file (`pctl import`, Bridge > Launch > Docker Compose file)

Many self-hosted apps arrive as a `compose.yaml`: a web service, a database, maybe a cache, and a handful of
variables. The import turns that file into an app of this platform with the same guarantees as an app you launch
from a repository, and shows every change before it makes one.

## What happens
1. **Read, never run.** The file (at most 64 KB) is resolved by `docker compose config` in the platform's sandbox:
   as `nobody`, without network, with every `${VARIABLE}` replaced by a marker so nothing from the server's own
   environment leaks in. Where Compose has to know a value itself (a port, a size, an image's tag), it gets the one you
   gave or the file's default. `include:` and `extends:` are refused (they read other files).
2. **The review.** Bridge, or `sudo pctl import compose FILE`, lists:
   - each service under its name here (letters and digits; `my-db` becomes `mydb`), its image, the user it will run as,
     its ports and its data. The others still reach it by every name it has in the file, `my-db`, its `container_name`,
     its `hostname` and its network aliases, and only the services of this app do;
   - **what changes**: settings the platform handles itself (restarts, limits, logs, published ports) are named in one
     note; a folder beside the file becomes a named volume that starts empty, one for all the services that mount it;
     `/etc/localtime` is dropped; what has no counterpart here and most apps do without (`extra_hosts`, `dns`, `sysctls`,
     `group_add`) is left out and named. A mount of a single file or of the server's own folders, the Docker socket,
     `privileged`, unusual capabilities, host networking or PID namespace, devices and other host access block the import
     with the reason and the service it is about;
   - **the app's own address**: where a setting says `http://localhost:8080`, and 8080 is the port the web service
     publishes, it says `https://<host>` here, or the app would send every browser to its own computer. A staging
     environment gets its own address in `[env.staging.variables]`;
   - which parts do one thing and end, such as a `migrate` that another service waits for
     ([onboarding.md](onboarding.md#a-part-that-does-one-thing-and-ends)), and which may end without anybody waiting for it: those are started again;
   - **settings from the file**: each variable, whether it is a secret (by its name and by where it is used,
     for example `MYSQL_ROOT_PASSWORD: ${DB_PASSWORD}`), its default, whether the file requires it. What an `env_file`
     holds is part of the app too: give that file along (`--env-file FILE`, in Bridge the box below the Compose file);
   - **what would not come up**: a database without the password it needs for its first start, a file that holds
     nothing but databases, a program that installs packages when it starts. What keeps data and answers over HTTP as well
     (MinIO, Meilisearch, RabbitMQ's management page, Elasticsearch, Neo4j) is what is reached from outside when it is
     alone in its file, and the review says at which port;
   - the two files it writes (`apps/<name>/compose.yaml`, `apps/<name>/paas.toml`), the platform validator's
     verdict on them (the same check reconcile runs) and the memory they need against the budget.
3. **The choices.** Name, environments (production, staging), host names, which service serves the web and on
   which port, the health path, memory for each service, private or public, and a value for each variable. Any
   variable can be switched between secret and plain. A secret left empty gets a strong random value, the same for all
   variables that have one default in the file (they are two names for one password); the file's own default is never
   used for a secret. What nobody can make up, a key of a provider or an address, stays empty and is named.
4. **Import** (Bridge, or `--yes` on the command line). In the background (`paas-import-<name>-*` unit):
   - every image is resolved for this server's processor, downloaded with each layer checked against its digest and size,
     and copied into this server's registry as `127.0.0.1:5000/import/<name>/<service>@sha256:…`. Only public
     registries over HTTPS are used; a registry token never follows a redirect to another host;
   - the user is decided from the image itself: its numeric user, its named user looked up in its own
     `/etc/passwd`, or, for an image that starts as root, the account that owns the folders of its data (`mysql` for
     MariaDB, `www-data` for WordPress), else one named after the image. Never root, never a uid the platform
     reserves; otherwise 10001;
   - PostgreSQL's images on Alpine know only user 70, which belongs to this server's own databases:
     `postgres:16-alpine` is taken as `postgres:16`, the same version on Debian, and the review says so;
   - a registry that does not answer or breaks a download off is asked again, four times in all. What was copied by
     then is kept: the same import, run once more, goes on from there;
   - the service that serves the web gets a health check: the file's, else the image's, else a probe of its
     port with whatever the image has (curl, wget, nc, bash). An image without a shell gets an exec-form probe
     with its own curl or wget; one with none of them stops the import ([below](#an-image-without-a-shell));
   - a health check in the file that gives up sooner than three minutes after the start gets a `start_period` up to
     there: a first start may take longer here than its author expected, and what a check says in that time does not end
     the deploy. One that succeeds counts at once, and an app that is still at work after that is waited for ([onboarding.md](onboarding.md));
   - before a release gets visitors the platform itself asks it for one path (`health_path`): the one that the file's or the image's own
     health check asks for, if that is a check which minds an error (`curl -f`, `wget`), and one that is known of the image (MinIO answers
     its first page with an error). Else it is `/`. `--health PATH`, or Health path in Bridge, says something else;
   - an image that brings an init of its own (`/init` of s6-overlay in linuxserver.io's and serversideup's images,
     `tini`, `dumb-init`) gets `init: false`: s6 only runs as the first process, which would be the platform's;
   - a secret in a `command` or a health check (`redis-server --requirepass ${REDIS_PASSWORD}`) is read there from the
     service's encrypted secrets when it runs, by the image's shell: the text of the command holds only its name;
   - secrets are sealed with `age` to the state repository's `keys/recipients.txt`
     (`secrets.<env>.env.age`); plain-text values never reach Git, the job file or the browser's storage;
   - a signed commit `import <name>: N service(s) from a Docker Compose file via Bridge by <who>` is pushed to
     the state repository, and reconcile deploys it like any other app;
   - every new volume gets what the image has in that folder, as with Docker, and then belongs to the user the
     service runs as. A volume two users write to stays as the image has it;
   - what the file keeps in memory (`tmpfs`) belongs to that user too. The official nginx and Apache images, and what is
     built on them, write in folders of root's before they listen (`/var/cache/nginx` and `/run`, `/usr/local/apache2/logs`):
     there they get memory, 64 MB each;
   - an image made for root often keeps its data below `/root` (`~/.flowise:/root/.flowise`, `ollama:/root/.ollama`), a folder
     that nobody else may enter. It is the service's own here, in memory, with the volumes in their places, and `HOME` leads there;
   - the end is what became of the app: `live`, or `not-live` with the reason. `--yes` ends with exit status 1 then.
   - when nothing is committed, because an image does not exist or a file is not what you wanted, the images that were
     copied until then go by themselves after 30 days ([image-gc.md](image-gc.md)).
5. **Private first.** An imported app starts with `private = true`: only a browser opened from Bridge reaches it,
   so nobody else can claim its first admin account. Delete the line and commit to publish it.

Without this server's own signer (a remote state repository, or no `onboarding_local_commit`), Bridge shows the
command instead: `sudo pctl import compose FILE --name NAME --out DIR` copies the images and writes the files
(the secrets encrypted) for you to commit.

## When it does not come up
`pctl explain NAME production` says why. These causes are the image's own:

- **It wants to start as root** ("Operation not permitted" from `chown`, `su-exec`, `gosu`, `setpriv` or an `/init`). Some
  images change owners and users in a start script before the app starts. Nothing runs as root here, and that work is
  done already. Take the image's rootless variant if it has one, or start the app itself instead of the script, with
  `entrypoint:` in the Compose file. What to write is the image's command, without its start script:

  ```yaml
  services:
    uptime-kuma:
      image: louislam/uptime-kuma:1
      entrypoint: ["node", "server/server.js"]
      volumes: ["data:/app/data"]
      ports: ["3001:3001"]
  ```
- **It writes into its own program folder**, which belongs to root in the image ("Permission denied", "EACCES"). A volume at
  that folder belongs to the app's user: `volumes: ["app_cache:/app/cache"]`.
- **What it wrote is gone after the next deploy.** The image declares a volume (`VOLUME` in its Dockerfile) at a path where your file has none. Docker then makes a
  nameless one for each container. The import gives such a path a volume with a name; in an app you write yourself, name one there too (or a `tmpfs`, if the
  files may go). The nameless volume of a release that ended stays on the disk (`docker volume ls -f dangling=true`), and `--purge-volumes` does not know it any more.
- **It installs packages when it starts** (`command: sh -c "apk add … && …"`): only root can. Build them into an image of
  your own. A service that does nothing else than run something by the clock is a [job](jobs.md) of the app here.
- **It listens on another port** than the one the review shows. `pctl explain` says on which. Some images do so when they do not
  run as root: pgAdmin takes 8080, and its file says 80. Import it again with `--port 8080`, or that port in Bridge.
- **Its `/tmp` is full** ("no space left on device"). It is in memory here, and has 64 MB. One that unpacks something large there needs
  more: `tmpfs: ["/tmp:size=512m"]`, which counts as its memory. If it starts programs from there as well, or loads libraries, write
  `tmpfs: ["/tmp:size=512m,exec"]`.
- **It ran out of the memory that it allows itself** ("OutOfMemoryError: Java heap space", "JavaScript heap out of memory"). Java uses a
  quarter of what its container may have: 192 MB of the 768 MB that an import gives. Give it more with `--memory 2g`, or a larger part with
  the variable `JAVA_TOOL_OPTIONS=-XX:MaxRAMPercentage=60`. The review says which services run on Java.
- **It wants to listen on IPv6** (`::`), and this server has none, or it takes IPv6 alone there: the proxy comes over IPv4. Let it
  listen on `0.0.0.0`, with `command:` or a variable of its own.
- **Its first start was cut off** while it made its tables (its memory was full, `wait_timeout` was over, the server was restarted), and every
  start since ends with something that "already exists". There is nothing in it yet: `sudo pctl destroy NAME production --purge-volumes`
  takes it away with its volumes, and `sudo pctl deploy NAME production` begins anew.
- **It is live, and something is missing**: an image that sets itself up as root at its first start (Dolibarr) goes on without what it may
  not do, and shows its installer. `pctl logs NAME production` says "Permission denied" then.

A database needs no health check for this to work: while one sets itself up for the first time, an app that ends or
answers with an error because of it is started and asked again, until `wait_timeout` ([onboarding.md](onboarding.md)).
Give it one all the same if the app should start only when it is ready, with `depends_on: {db: {condition: service_healthy}}`:

| Image | `healthcheck: test:` |
|---|---|
| `postgres` | `["CMD-SHELL", "pg_isready -h 127.0.0.1 -U $${POSTGRES_USER:-postgres} -d $${POSTGRES_DB:-postgres}"]` |
| `mysql` | `["CMD", "mysqladmin", "ping", "-h", "127.0.0.1", "--silent"]` |
| `mariadb` | `["CMD", "mariadb-admin", "ping", "-h", "127.0.0.1", "--silent"]` |
| `redis`, `valkey` | `["CMD", "redis-cli", "ping"]` |

`-h 127.0.0.1` matters: during their first setup these databases answer on their socket only, and are not ready yet.

### An image without a shell
A hardened or "distroless" image has no shell, no curl and no wget, so nothing inside the container can ask it whether it
answers, and what serves the web needs such a check here: it is how a deploy knows that the new release works, and how the
watchdog knows that it still does. Three ways:

1. The program has a command for that itself (many Go programs have `healthcheck`). Add it to the file:
   `healthcheck: {test: ["CMD", "/app", "healthcheck"]}`.
2. The same image has a variant with a shell (`-alpine`, `-debug` or `-dev` in its tag). Name that one.
3. Build your own from it, with a static `wget` added, and name yours:

   ```dockerfile
   FROM busybox:musl AS tools
   FROM example/hardened-web:1.4
   COPY --from=tools /bin/busybox /bin/wget
   ```

## What the files look like
- `paas.toml`: `strategy = "recreate"` when there is data in volumes (two copies must never write the same data),
  `read_only = false` (imported images often write outside their volumes; set it to `true` once you know they do
  not), `wait_timeout = 420`, `[backup] volumes`, `private = true`.
- Secrets reach the containers as files in `/run/secrets/<KEY>` as usual, and, for images that only read
  environment variables, under their own names through `secrets_env` (below), each service its own.
- `networks: {default: {aliases: [...]}}` at a service holds the other names it has in the file.

## `secrets_env`: secrets as environment variables
```toml
secrets_for = ["web", "db"]
secrets_env = { "web.database__connection__password" = "DB_PASSWORD", "db.MYSQL_ROOT_PASSWORD" = "DB_PASSWORD", TOKEN = "TOKEN" }
```
Each entry names an environment variable and the secret (a key of `secrets.<env>.env.age`) that fills it. `web.NAME` is
for the service `web` alone, a name without a service for all of `secrets_for`. The
values go into a root-only file on tmpfs that Docker reads when it creates the containers of the `secrets_for`
services, never into `compose.yaml`, the rendered override or the release record. A preview receives no secrets,
so it gets none of these either. A name that is not a valid variable name, or a key that is not a secret name,
is refused by the validator; a key missing from the secrets file stops the deploy.

## Commands and routes
| | |
|---|---|
| Review | `sudo pctl import compose FILE [--env-file FILE] [--name N] [--host H] [--route SERVICE] [--port P] [--health PATH] [--memory M] [--set VAR=VALUE] [--secret VAR] [--plain VAR] [--public]` |
| Import | the same with `--yes` (local state repository) or `--out DIR` (files to commit) |
| Status | `sudo pctl import status NAME`: `fetching`, `committing`, `deploying`, then `live`, `not-live` or `failed` |
| Bridge | `POST /api/import/propose {text, env, options}`, `POST /api/import/apply {text, env, options}` (admin), `GET /api/import/status?app=NAME` |

Without `--name` the app is called like the file's own `name:`, else like the service that publishes a port.

Events: `import.started`, `import.committed`, `import.failed`. The deploy itself is followed like a launch
(`GET /api/onboarding/progress`).
