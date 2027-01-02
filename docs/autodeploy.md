# Push-to-deploy (`pctl autodeploy`)

A push to an app's branch on GitHub reaches its environments with no further step. Each commit gets an image in one
of two ways:

- **Built on this server** (`build = "server"`, recommended). The host notices the push and builds that commit in
  a throwaway VM. No CI service is involved, so the deploy keeps working when GitHub Actions minutes run out.
  [Builds on this server](#builds-on-this-server) explains how.
- **Built by GitHub Actions**. The workflow builds the image and hands it to the host, as described below. No
  credential is stored anywhere: not in the repository, not in GitHub's secrets, not on the host.

Either way, the host deploys only the branch head, and only after it has checked the image itself.

```
push to main ─► GitHub Actions (deploy.yml): build (BuildKit cache) ─► ship.py push ─► https://<panel>/_paas/v1
                     │                     GitHub's OIDC token proves repository, branch, commit ─┘   (intake)
                     └─► ship.py wait-ci: CI passed on this commit ─► /ci
host, every minute and on each upload: branch head (read-only deploy key) ─► its upload (by commit, else by tree)
   ─► token signature, digest, labels and tree checked again as root ─► signed state commit
   ─► deploy env 1 (risk gate, capacity, blue-green health gate) ─► deploy env 2 ...
ship.py watch: each environment shown as a GitHub deployment, the run's summary written, a failure fails the run
```

## What it guarantees
- **No stored secret.** The job asks GitHub for an identity token (`permissions: id-token: write`) whose audience is
  this host. GitHub signs it, it lives minutes, and it names the repository, branch, commit, workflow and runner
  type. The intake (`pctl/intake.py`, an unprivileged socket-activated service) checks the signature against
  GitHub's published keys and accepts only the repository and branch an app's `[autodeploy]` names, from
  `push`, `workflow_dispatch` or `workflow_run`, on a GitHub-hosted runner. The repository's numeric id is pinned
  on first use, so a deleted and re-created repository of the same name is refused. `workflow = "deploy.yml"` narrows
  this to that one file of `.github/workflows` on the deploy branch, and `events = ["workflow_dispatch"]` to the
  events listed. Both apply to every intake call (upload, CI report, status, build variables), and root checks them
  again on the stored token before deploying, so an upload accepted before a pin was added is refused after it.
- **Only the branch head is deployed, by content.** The host reads the head itself (read-only deploy key) and looks
  for an upload of that commit, else of the same git tree. A newer push supersedes an older one even if the older
  build finishes later. A revert or release commit whose content was built before deploys with no build.
- **The image must say where it came from.** Its labels must name the commit the token names
  (`org.opencontainers.image.revision`), the repository (`org.opencontainers.image.source`) and the tree
  (`paas.tree`). It must be for this server's processor: linux/amd64, or
  linux/arm64 with `PLATFORM: linux/arm64` in the `env:` of `deploy.yml`. Every blob is checked against its digest. Before deploying, root checks the
  signature, the digest and the labels again.
- **GitHub signs which image it is.** For the image it delivers, and for the CI run that passed, the job asks GitHub for
  a token whose audience says so (`<this host>/says/sha256:…`, `<this host>/says/ci-success`). Root checks it with
  GitHub's keys, which it fetches itself (`pctl/uploads.py`). The intake is the one service strangers reach with files,
  so it is not trusted: taken over, it could hold an upload back, not change it or make one. This needs the `ship.py` of
  0.26 or later in the repository. An older one deploys as before and the doctor names the app; from an app's first
  statement on, root takes no upload of it without one (`intake.json` in root's ledger).
- **The image registry is root's alone.** The intake leaves a complete image in its own directory and cannot reach the
  registry, so whoever took it over reads no other app's image. Root brings in the one it is about to deploy, once it
  has judged it (`pctl/outbox.py`), and tells the intake which layers the app's last images have, so that a job sends
  only what is new. A layer another app has is not among them: an app's first image is sent whole.
- **Uploads do not fill the disk.** One begins only when 10 GB stay free, or an eighth of a disk smaller than 80 GB, after what is new
  of this image and what the uploads in progress have still to send. Otherwise the job says how much that is.
- **CI first, if asked.** With `require_ci = true` the deploy waits until the job reports that the app's CI workflow
  passed on that same commit (state `waiting-for-ci`). A failed run is reported too (state `ci-failed`, with its
  link, event `autodeploy.ci_failed`); nothing deploys. Re-run the failed jobs and re-run Deploy, or push a fix: the
  latest report for a commit wins.
- **The normal deploy runs, unchanged.** Policy check, risk gate (`auto_apply_max_risk`), capacity check, and the
  blue-green health check that keeps the previous release serving on failure. A release that breaks within
  `auto_rollback_window` is rolled back by the watchdog.
- **Environments go in order.** One image goes to each listed environment in turn. A failure or a pending approval
  stops the sequence, so production never gets an image that staging rejected. Reconcile keeps the same order (0.26):
  the image is already in Git for every environment by then, so for each one it deploys only an image that the
  environment before it serves. `pctl plan` and Bridge say what an environment waits for. A change that is not the
  image (a setting, a secret) does not wait, and `pctl deploy APP production` goes ahead on a person's decision.
- **A person's rollback holds.** A delivery does not bring back the release you rolled back from; its card says
  "Rolled back" (state `held`) until the next push, `pctl resume APP ENV` or a retry ([rollback.md](rollback.md)).
- **Approvals are picked up.** An approval given in Bridge (Deployments) or with `pctl approve` is acted on within a
  minute.
- **GitHub catches up after an approval.** The Deploy job ends when an environment waits for approval. Its GitHub
  deployment stays `pending`, because the host holds no GitHub key unless the GitHub App integration is connected.
  The next Deploy run settles it from the host's record: `success` with the URL, `failure`, or `inactive` if a newer
  commit replaced it. Re-running the same commit's Deploy job continues its deployment instead of opening another,
  so a re-run after the approval shows the result at once.
- **The risk gate counts reserved memory.** "Low memory headroom" means the memory limits of every service and
  release, plus this one, leave less than 15% of `memory_budget`; current use can be much lower. `pctl capacity`
  shows the budget and what is committed.
- **A failed build is reported once and is not tried again by itself.** Push a fix, run `pctl autodeploy run APP --retry`, or
  press Retry on the app's card in Bridge (deploy role): it leaves a request that the next run (the timer, within a
  minute) takes once as `--retry` for that app, recorded as `autodeploy.retry_requested`. A release that was built and did
  not become healthy is another matter: it is tried twice more
  ([deploy-and-rollback](runbooks/deploy-and-rollback.md)).
- **Desired state stays in Git.** Each new image is a signed commit in the state repository with
  `Autodeploy-Commit`, `Autodeploy-Tree`, `Autodeploy-Image` and `Autodeploy-Run` trailers.
- **Unchanged release ids.** The `[autodeploy]` table is not part of any release identity.

## Builds on this server
```
push ─► host reads the branch head (read-only deploy key, every minute) ─► no image for this commit or tree: queue it
   ─► paas-build.service: git archive of that commit ─► fresh VM (system disk thrown away after the build,
      the app's own cache disk) ─► BuildKit, for this server's processor, labels: tree, repository, commit
   ─► OCI archive back over SSH ─► each blob against its digest ─► loopback registry
   ─► autodeploy checks the manifest digest, platform and labels again ─► signed state commit ─► normal deploy
```
- **Nothing to set up on GitHub.** No workflow, no secret, no Actions minutes: GitHub only hosts the code.
- **A Dockerfile is optional.** A commit with a Dockerfile is built from it. A commit without one is built from a
  recipe: Next.js, Nuxt, SvelteKit, Astro, Remix, NestJS, Angular, Vite and other Node.js apps, Django, FastAPI,
  Flask and other Python apps, Go, Rust and static sites ([recipes.md](recipes.md)). The recipe writes an ordinary
  Dockerfile, shown in the build log and in `pctl build recipe APP`, with every base image pinned by digest. It keeps in
  the image what the app's other commands need as well (`[release]`, `[jobs.NAME]`, a `command` in `compose.yaml`); when one of them
  is added later, the image is built again by itself.
- **It gets the files of exactly that commit.** Also those that `.gitattributes` keeps out of a release's archive
  (`export-ignore`; since 0.27): a `.dockerignore` is what keeps files out of the image. Two kinds are not in a commit, and a
  build here does not have them: the contents of a Git submodule (its folder is empty) and those of a file in Git LFS (there is
  its pointer, three lines of text). The build's log begins with their names, a build that fails repeats them, and the plan
  names them before an app is added. A public submodule comes in through the Dockerfile, at the commit that yours names
  (`git submodule status`), after the `COPY` that brings the empty folder:
  `ADD https://github.com/OWNER/THEME.git#COMMIT themes/THEME`. With a private one, or with files in LFS, let GitHub Actions build
  the image ([setting up](#setting-up-an-app)), and add `submodules: recursive` or `lfs: true` to the workflow's checkout step.
- **The build cannot reach the host.** The VM runs as the unprivileged user `paas-build` (only the `kvm` group), in
  the systemd unit `paas-build-vm` with no capabilities. The unit has a memory ceiling, and its CPU and I/O weight
  sit below the apps', so serving traffic keeps priority.
  An nftables table scoped to that unit drops every new connection the guest opens to the host's own addresses,
  loopback services, Docker networks and private ranges. It is loaded while the guest is still paused. The guest
  keeps the internet, for package registries.
- **Nothing carries over between builds.** Each build boots a new copy-on-write layer over the prepared base, and
  the layer is deleted afterwards. Only BuildKit's layer cache stays, on a disk of that app's own
  (`/var/lib/paas-build/cache/<app>.qcow2`, pruned to `build_cache_keep_gb` after each build, one that failed too).
  One app's build never sees another app's cache.
- **The caches have a limit together.** They stay under `build_cache_total_gb` (default 0: a fifth of the disk, at most
  40 GB). After every build, and once a day with `pctl image-gc --apply`, whole caches go: of an app that is no longer
  on the server, of an app not built for `build_cache_max_days` (default 30, 0 turns it off), then the one built
  longest ago while they hold more than the limit, or while less than a tenth of the disk is free. The cost is one
  slower build of that app. `pctl build cache` shows what each app holds and what would go, and `--apply` (admin)
  removes it now. `build.cache_removed` is in `pctl events`.
- **A build does not fill the disk.** A build starts only with `build_disk_reserve_gb` (default 5) free. Without it the
  caches are cut first, and a build that still has no room waits in the queue and says so in `pctl build status`.
- **The VM holds no key.** The source goes in as a tar of exactly that commit; the deploy key stays on the host.
  The image comes back as a file. The only values the VM gets are the app's browser-visible build variables
  (`build_env`).
- **The base stays patched.** The base is Ubuntu's cloud image, checked against Ubuntu's signed checksums, with
  Docker and Buildx from Ubuntu's archive. It is prepared again when it is older than `build_base_max_days`
  (default 30).
- **Memory first.** A build starts only when `MemAvailable` covers the VM (`build_vm_memory_mb`, default 4096) plus
  `build_memory_reserve_mb` (default 1024). Otherwise it waits in the queue, and the next autodeploy run starts the
  worker again. The VM stops as soon as the build ends.
- **States.** `waiting-for-build` (queued), `building`, `build-failed`, then the usual deploy states. The error
  line from BuildKit is in the record and the full log is in `pctl build log APP`. A failed build is not retried by
  itself: push a fix, or run `pctl autodeploy run APP --retry`.
- **Trying a branch.** `pctl build run APP --ref BRANCH` builds a branch in the foreground, for example a pull
  request, without deploying it. If the merge has the same content (same tree), the image deploys at once with no
  new build.

`pctl build status` shows the base, the VM, free memory, each app's queue and its last build. The other commands
are `pctl build log APP [SHA]`, `pctl build recipe APP [--ref BRANCH] [--eject DIR]`, `pctl build setup [--refresh]`
(admin), `pctl build cache [--apply]`, `pctl build stop` and `pctl build reset-cache APP`. Host options (in `[platform]`) are `build_vm_memory_mb`, `build_vm_cpus`,
`build_vm_ssh_port`, `build_cache_gb` (how large one app's cache disk may grow during a build), `build_cache_keep_gb`,
`build_cache_total_gb`, `build_cache_max_days`, `build_disk_reserve_gb`, `build_memory_reserve_mb`, `build_base_max_days` and
`build_timeout_min`.

### Builds on another machine
A server that has too little memory for builds, or should not share its processors with them, gives them to a second one with
`pctl build remote HOST`: see [builds on another machine](remote-builds.md).

### Servers without KVM: builds in a container (opt-in)
Many cloud servers have no hardware virtualization for guests (no `/dev/kvm`), so the build VM cannot run there.
Such a server can build in a hardened container instead. This is weaker than the VM (see below), so it is never
switched on by itself:
```toml
[platform]
build_isolation = "container"        # default "vm"
```
Then run `sudo pctl build setup` once. It loads the AppArmor profile `paas-build` (`/etc/apparmor.d/paas-build`),
pulls the pinned rootless BuildKit image, and creates the network `paas-build` with its firewall table. Then it runs
a small test build: it pulls `busybox` (pinned by digest, from Docker Hub) through that network and runs one step
in it. Setup is only done when that build works, so a server that cannot reach the registry, or a kernel that refuses
BuildKit's namespaces, is reported here and not at the first real build. `build_container_probe_image` can name a
mirror for the test image, pinned by digest. To switch back, remove the line (or set `"vm"`) and run `sudo pctl build setup` again. It removes
the profile, the firewall table, the network and the build cache volumes, then prepares the VM where there is KVM. Bridge > Launch offers builds on this server as soon as the setting is on, and says that they
run in a container.

**What stays the same.** The source is a tar of exactly that commit, and the deploy key stays on the host. The
container holds no key and gets only the browser-visible build variables. The image comes back as a file, and each
blob is checked against its digest before it reaches the registry. Autodeploy checks the labels and platform again.
Each app keeps its own cache (the Docker volume `paas-build-cache-<app>`, pruned to `build_cache_keep_gb`), and a
build waits for `build_container_memory_mb` (default 3072) plus `build_memory_reserve_mb` of free memory. The states,
the records and the logs are the same as with the VM.

**How the container is held:**
- **Rootless BuildKit inside Docker's remapped user namespace.** BuildKit runs as an unprivileged user, and every
  build step runs as ids from Docker's remapped range. No part of a build has the host's root or any of the
  host's ids.
- **Every step in its own namespaces.** Each step gets its own user, mount, PID, IPC and UTS namespaces, and BuildKit's
  default seccomp profile still applies to it.
- **Minimal container.** The root filesystem is read-only. All capabilities are dropped except SETUID and SETGID,
  which BuildKit's id-mapping helpers need. There is a memory ceiling with no swap, a CPU limit, a lower CPU weight
  than the apps, and a process limit. The only host file mounted is the id map.
- **Image pinned by digest.** The BuildKit image is `moby/buildkit` pinned by digest; a newer one arrives with a
  Patuvra upgrade. `build_container_image` can name a mirror, but only pinned by digest.
- **Throwaway.** The container and the volume holding the source are removed after each step, and also when a build
  times out or is stopped.
- **Its own network.** The bridge `paasbuild0` sits behind the nftables table `paas_buildnet`. Nothing from the
  network reaches the host itself, on any of its addresses. Nothing reaches private ranges either: other apps'
  networks, the provider's private side, and metadata services such as 169.254.169.254. Nothing outside can open a
  connection into the network. The one exception is DNS (port 53) to the resolvers Docker forwards to. The
  internet stays reachable, for package registries.
- **Watched.** The hourly audit accepts this container's relaxed settings only while it is exactly what Patuvra
  starts: its name, labels, pinned image, network, capabilities and mounts. Anything else is still a finding.

**What is weaker than the VM.** Choose the VM wherever the server has KVM.
- **Shared kernel.** The build shares the host's kernel. In the VM, a kernel bug stays inside the guest's own
  kernel. In the container, a kernel bug that a build step can reach is a way onto the host.
- **More kernel surface.** Rootless BuildKit has to create user namespaces and mount file systems. For that, the
  outer container runs without Docker's seccomp and AppArmor profiles, and with `/proc` unmasked so each step can
  have its own `/proc`. The steps themselves keep BuildKit's seccomp profile. Unprivileged user namespaces are the
  part of the kernel where most local privilege escalations of recent years were found.
- **AppArmor exception.** Ubuntu 23.10 and later withhold user namespaces from unconfined programs. The profile
  `paas-build` gives that permission back to the build container. Like the profiles Ubuntu itself ships for
  browsers and container tools, any local user could ask for it. That is why it is only installed while container
  builds are on.
- **Ids shared with the apps.** The build's ids come from the same remapped range as the apps' containers. They are
  unprivileged on the host, but a build that escaped its namespaces would have the same host ids as app processes.

Container builds suit code you write or review yourself. Previews only ever build branches of the repository itself,
never forks. If a server builds code you cannot vouch for, use one with KVM.

## Setting up an app
1. **Read access to the repository.** A public repository needs nothing: `repo = "https://github.com/Owner/app.git"`.
   A private one, on GitHub, GitLab, Gitea, Forgejo, Bitbucket or any Git server, is read over SSH with a read-only
   deploy key that belongs to the app: `sudo pctl repo connect app git@gitlab.com:owner/app.git` makes the key,
   pins the host's SSH key and says where to add it ([repositories.md](repositories.md)).
2. **The workflow (GitHub Actions builds only).** Copy `templates/github/deploy.yml` to `.github/workflows/deploy.yml` and
   `templates/github/ship.py` to `.github/deploy/ship.py`. Set `DEPLOY_URL` (this host's panel address),
   `DOCKERFILE` and `CI_WORKFLOW` (empty: no CI gate). Nothing to add to GitHub's secrets.
   Without a Cloudflare Tunnel, publish the intake over direct HTTPS first:
   `sudo pctl ingress --apply --intake --intake-host deploy.example.com` (a name whose A/AAAA record points at this
   server). Only `/_paas/` of that name reaches the intake, Bridge stays private, and `DEPLOY_URL` is
   `https://deploy.example.com`. `--intake-host` sets `intake_audience`, so tokens must name that address.
3. **The app's `paas.toml`:**
   ```toml
   [autodeploy]
   repo = "git@github.com:Owner/app.git" # private, any Git host (public: "https://gitlab.com/owner/app.git")
   forge = "gitea"                      # optional, self-hosted servers: github, gitlab, gitea, bitbucket or git
   branch = "main"
   build = "server"                     # build here on push (step 2 is then not needed)
   context = "."                        # build = "server": the folder that is built
   builder = "auto"                     # build = "server", optional: the Dockerfile at the context, else a recipe;
                                        # "dockerfile" or "recipe" picks one
   dockerfile = "Dockerfile"            # build = "server", optional: another Dockerfile (means builder = "dockerfile")
   check_target = "test"                # build = "server", optional: a Dockerfile stage that must build first
   build_timeout = 30                   # build = "server": minutes, 5 to 180
   require_ci = true                    # GitHub Actions builds only: deploy after CI passed on the commit
   workflow = "deploy.yml"              # GitHub Actions builds, optional: the only workflow file whose token the
                                        # intake accepts (with require_ci, that file reports CI too)
   events = ["workflow_dispatch"]       # GitHub Actions builds, optional: the only events it accepts (push,
                                        # workflow_dispatch, workflow_run); runs started by others are refused
   build_env = true                     # optional: hand the build the browser-visible variables (below)
   envs = ["staging", "production"]     # optional; default: every environment that is not switched off
                                        # (enabled = false), in file order; a switched-off one is refused here
   service = "web"                      # optional; default: route_service
   also = ["worker"]                    # optional: other services that run the same image (workers)

   [autodeploy.recipe]                  # build = "server" without a Dockerfile, all optional (recipes.md)
   start = "node dist/server.js"        # the command that runs the app
   build_command = "npm run build:prod" # instead of the build script
   compiler = true                      # packages that are compiled in the build (0.27; the usual ones are known)
   ```
4. Push. The first run shows in Bridge > Deployments (and, for GitHub, on the commit).

Repositories outside GitHub are built on this server: GitHub Actions builds, `require_ci`, previews and GitHub
deployment statuses rely on GitHub's own tokens and stay GitHub-only.

Bridge > Launch writes all of this for a repository on any Git host (public over https, private over SSH), with or
without a Dockerfile, when this server can build:
the build VM (KVM, and `build_vm_memory_mb` + `build_memory_reserve_mb` of memory), or, opted in, a build container
(`build_isolation = "container"`). The app's image starts as
`127.0.0.1:5000/<app>@sha256:000…0` ("not built yet"; reconcile waits for it instead of failing), the next
autodeploy run builds the branch head and records the real digest, and the launch screen follows the build.

Repositories that push releases with `GITHUB_TOKEN` (which starts no workflow) dispatch `deploy.yml` from the
release job (`gh workflow run deploy.yml --ref main`) or start it with `workflow_run`.

### Build variables
Frameworks bake browser-visible variables (`NEXT_PUBLIC_*`, `VITE_*`, `PUBLIC_*`, ...) into the bundle at build
time. With `build_env = true` the job fetches them from the intake (`ship.py build-env`) and the build gets them as
the BuildKit secret `buildenv`, never as a layer. The values are those the last listed environment runs now, so they
are set once, on this host. Only names with a public prefix (`intake.PUBLIC_PREFIXES`) ever leave the host.

### GHCR instead of the intake
`image = "ghcr.io/owner/app"` keeps the older path: CI publishes `tree-<tree>` to GHCR and the host pulls it with
the connected GHCR credential (Bridge > Integrations, `read:packages`).

## Operating it
- **Bridge > Deployments:** each connected repository, the head commit with its GitHub run, the pipeline (build, CI,
  each environment), the approval waiting with its reasons and an Approve button, and the last deploys.
- `pctl autodeploy status`: the same in the terminal. `pctl autodeploy run [APP] [--dry-run] [--retry]`: one pass.
  The `paas-autodeploy.timer` runs it every minute; `paas-autodeploy.path` runs it as soon as an upload lands.
- `pctl automation pause autodeploy --reason ...`: stop it. Pushes then wait; nothing is lost.
- **A push that stays "queued":** `pctl autodeploy status` says why (the builder's setup failed, or there is too little memory or
  disk for a build), and after 15 minutes so does `pctl doctor`, which alerts you. A setup that failed is tried again every
  ten minutes; `sudo pctl build setup` tries it now and shows what is missing.
- **The copy of each app's repository** (`/var/lib/paas-git/src/<app>.git`: the newest commits, readable for root alone) needs
  no care. What a fetch that was cut off left in it goes before the next one, a damaged copy is fetched again
  (`autodeploy.cache_remade`), and the copy goes when the app is no longer deployed from a repository
  (`autodeploy.source_removed`). What was recorded of its last push and of its failed builds goes with it, so an app that is
  launched again under that name starts like a new one. A fetch has five minutes. A repository that does not come within them gets fifteen at the next
  try, half an hour later, and after that one try every six hours; `pctl autodeploy status` says so, and
  `sudo pctl autodeploy run APP --retry` tries at once.
- Records: `/var/lib/paas/autodeploy/<app>.json` and `history.jsonl`; uploads in `/var/lib/paas-intake`
  (of each app the last three that root has not taken, for a week); what root tells the intake in `/var/lib/paas-intake-feed`. Events: `autodeploy.*`; `autodeploy.failed` and
  `deploy.awaiting_approval` go to `notify_url`.
- Intake API (`/_paas/v1`, JSON, `Authorization: Bearer <GitHub OIDC token>`): `GET /health` (no token),
  `POST /begin`, `PUT /sessions/<id>/blobs/<digest>?offset=N` (parts up to 95 MB, resumable), `POST
  /sessions/<id>/commit`, `POST /ci`, `GET /status?sha=`, `GET /build-env`.

## Limits
- Database migrations are the app's own business. Rolling an application back does not make a schema change safe
  to undo.
- The trust root is the GitHub repository. Anyone who can push to the branch (or change its workflows) can deploy.
  Protect the branch and require 2FA.
- Previews (`previews = true`) are for server builds and for pull requests from branches of the same repository
  (never forks). A pull request with merge conflicts has no `refs/pull/<n>/merge` on GitHub and so no preview
  until they are resolved. The data a preview sees is the app's choice in `[env.preview.bindings]`: none, an
  empty database, or a full copy of an environment's (`seed`), which holds that environment's real records:
  the preview's pass is what keeps them private.
- A preview's address (`pr-<n>--<app>.<preview_domain>`) needs a wildcard name in DNS: `*.example.org`, pointed at this
  server or, behind a Cloudflare Tunnel, a proxied CNAME to the tunnel (`pctl domain apply` makes it). A name that belongs to
  nothing gets a plain 404. The addresses are one level below the domain, so Cloudflare's free certificate for the zone
  covers them.
- A build that prerenders from the app's database needs that data from the runner. A data plane can serve its
  Data API read-only to the internet (`pctl service configure NAME --public-paths ...,rest-read`: GET and HEAD
  only, under the anon key and RLS), which is a change of exposure the owner decides.
