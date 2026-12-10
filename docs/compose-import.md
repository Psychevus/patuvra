# Importing a Docker Compose file (`pctl import`, Bridge > Launch > Docker Compose file)

Many self-hosted apps arrive as a `compose.yaml`: a web service, a database, maybe a cache, and a handful of
variables. The import turns that file into an app of this platform with the same guarantees as an app you launch
from a repository, and shows every change before it makes one.

## What happens
1. **Read, never run.** The file (at most 64 KB) is resolved by `docker compose config` in the platform's sandbox:
   as `nobody`, without network, with every `${VARIABLE}` replaced by a marker so nothing from the server's own
   environment leaks in. `include:` and `extends:` are refused (they read other files).
2. **The review.** Bridge, or `sudo pctl import compose FILE`, lists:
   - each service under its name here (letters and digits; `my-db` becomes `mydb`, and other services that
     reached it as `my-db` are rewritten), its image, the user it will run as, its ports and its data;
   - **what changes**: settings the platform handles itself (restarts, limits, logs, networks, published ports)
     are dropped with one note; a host folder becomes a named volume that starts empty; `/etc/localtime` is
     dropped; a file mount, the Docker socket, `privileged`, `cap_add`, host networking or PID namespace,
     devices, `security_opt`, `sysctls` and other host access block the import with the reason;
   - **settings from the file**: each variable, whether it is a secret (by its name and by where it is used,
     for example `MYSQL_ROOT_PASSWORD: ${DB_PASSWORD}`), its default, whether the file requires it;
   - the two files it writes (`apps/<name>/compose.yaml`, `apps/<name>/paas.toml`), the platform validator's
     verdict on them (the same check reconcile runs) and the memory they need against the budget.
3. **The choices.** Name, environments (production, staging), host names, which service serves the web and on
   which port, the health path, memory for each service, private or public, and a value for each variable. Any
   variable can be switched between secret and plain. A secret left empty gets a strong random value; the file's
   own default is never used for a secret.
4. **Import** (Bridge, or `--yes` on the command line). In the background (`paas-import-<name>-*` unit):
   - every image is resolved for linux/amd64, downloaded with each layer checked against its digest and size,
     and copied into this server's registry as `127.0.0.1:5000/import/<name>/<service>@sha256:…`. Only public
     registries over HTTPS are used; a registry token never follows a redirect to another host;
   - the user is decided from the image itself: its numeric user, its named user looked up in its own
     `/etc/passwd`, or, for an image that starts as root, its own account (`mysql`, `redis`, `node`, …). Never
     root, never a uid the platform reserves; otherwise 10001;
   - the service that serves the web gets a health check: the file's, else the image's, else a probe of its
     port with whatever the image has (curl, wget, nc, bash). An image without a shell gets an exec-form probe
     with its own curl or wget; an image with none of them stops the import with a request to add a
     `healthcheck` to the file;
   - secrets are sealed with `age` to the state repository's `keys/recipients.txt`
     (`secrets.<env>.env.age`); plain-text values never reach Git, the job file or the browser's storage;
   - a signed commit `import <name>: N service(s) from a Docker Compose file via Bridge by <who>` is pushed to
     the state repository, and reconcile deploys it like any other app.
5. **Private first.** An imported app starts with `private = true`: only a browser opened from Bridge reaches it,
   so nobody else can claim its first admin account. Delete the line and commit to publish it.

Without this server's own signer (a remote state repository, or no `onboarding_local_commit`), Bridge shows the
command instead: `sudo pctl import compose FILE --name NAME --out DIR` copies the images and writes the files
(secrets encrypted when the recipients are known) for you to commit.

## What the files look like
- `paas.toml`: `strategy = "recreate"` when there is data in volumes (two copies must never write the same data),
  `read_only = false` (imported images often write outside their volumes; set it to `true` once you know they do
  not), `wait_timeout = 240`, `[backup] volumes`, `private = true`.
- Secrets reach the containers as files in `/run/secrets/<KEY>` as usual, and, for images that only read
  environment variables, under their own names through `secrets_env` (below).

## `secrets_env`: secrets as environment variables
```toml
secrets_for = ["web", "db"]
secrets_env = { database__connection__password = "DB_PASSWORD", MYSQL_ROOT_PASSWORD = "DB_PASSWORD" }
```
Each entry names an environment variable and the secret (a key of `secrets.<env>.env.age`) that fills it. The
values go into a root-only file on tmpfs that Docker reads when it creates the containers of the `secrets_for`
services, never into `compose.yaml`, the rendered override or the release record. A preview receives no secrets,
so it gets none of these either. A name that is not a valid variable name, or a key that is not a secret name,
is refused by the validator; a key missing from the secrets file stops the deploy.

## Commands and routes
| | |
|---|---|
| Review | `sudo pctl import compose FILE [--name N] [--host H] [--route SERVICE] [--port P] [--health PATH] [--memory M] [--set VAR=VALUE] [--secret VAR] [--plain VAR] [--public]` |
| Import | the same with `--yes` (local state repository) or `--out DIR` (files to commit) |
| Status | `sudo pctl import status NAME` |
| Bridge | `POST /api/import/propose {text, options}`, `POST /api/import/apply {text, options}` (admin), `GET /api/import/status?app=NAME` |

Events: `import.started`, `import.committed`, `import.failed`. The deploy itself is followed like a launch
(`GET /api/onboarding/progress`).
