# Docker guard and host control

The Docker API is root-equivalent: whoever may create a container may mount the host's `/` into it, run it
privileged, or join the host's namespaces. Most self-hosted platforms hand their web panel the Docker socket and
accept that a panel bug is a host compromise. Patuvra does not.

Two small services sit between the platform and the two root-equivalent interfaces of a host:

| Interface | Who may reach it directly | What everyone else gets |
|---|---|---|
| Docker API (`/run/docker.sock`) | dockerd's own tooling, the BuildKit build container (fixed code) | the **Docker guard**: every request checked against a fixed floor |
| systemd's bus (`/run/dbus/system_bus_socket`, `/run/systemd/private`) | root jobs of the platform | the Bridge broker gets **host control**: a short list of `systemctl` / `systemd-run` calls |

## The Docker guard

`paas-docker-guard.socket` listens on `/run/paas-guard/docker.sock` (`root:paas-broker 0660`: root and the console
broker's own user; the guard checks every request whoever asks). Once it exists, every `pctl`
process points `DOCKER_HOST` at it, so reconcile, deploys, rollbacks, scheduled jobs, backups, services and the
edge all go through it. The Bridge broker cannot reach dockerd at all: its unit mounts the guard's socket over
`/run/docker.sock`. Another Docker that the caller's shell names (`DOCKER_HOST`, a `docker context`) does not count for `pctl`
and the platform's scripts: they always mean this server's (0.27).

After an update of the system that replaced a library it uses, the guard starts anew by itself in a quiet second. When it ends in
the middle of something all the same (a crash, `systemctl restart`), a release command or a job goes on in its container and is
waited for ([jobs.md](jobs.md)). A command inside a running container (`docker exec`: the dumps of the backups) is not: Docker's client
took the cut for the command's end, with exit code 0, and half a dump was kept as a whole one. So the guard says how such a command
ended only when the command went through this same process of its own; the backup has failed otherwise, and says why (0.27).

Every request is parsed, checked, and relayed one per connection (`Connection: close`), so nothing can ride behind
a checked request. The head must be strict HTTP/1.x: GET, HEAD, POST, PUT or DELETE, a printable target, no
control characters, no bare CR or LF (Go splits headers on a bare LF, so such a line could hide a header the guard
never saw). At most 192 connections are relayed at once.

**One reading of every body.** Docker decodes JSON with Go's `encoding/json`, which matches keys without regard to
case: `hostconfig.privileged` is `HostConfig.Privileged` to dockerd. The guard therefore rebuilds the body of every
create, update, exec, volume and network request into one canonical form against a schema of the fields Docker
reads, checks that form, and sends dockerd that form and nothing else. Two spellings of one field, a non-ASCII key,
a body that is not a JSON object and an unknown field with a value are refused; an unknown field that is empty is
dropped.

**Who asks (0.25, R11-58).** The guard reads the uid of the process at the other end of each connection
(`SO_PEERCRED`). Root's pctl (deploys, release commands, jobs, backups, root's units that Bridge asks for) is held to
the floor below and nothing more. Any other client, which in practice is the console's broker, and a client whose uid
cannot be read, also may not reach an app's secret values: no exec, attach, copy in or out, export, logs or commit
of a container that carries `paas.app` or mounts what an app's secrets are rendered in (`run_dir/secrets`); no new
container that mounts `run_dir/secrets`; and the inspect of such a container answers with every environment value
replaced by `(hidden by the docker guard)` (names kept), for an app that takes its secrets as variables
(`secrets_env`, `inject = "env"`). Up to 0.24 a broker taken over read any app's secrets with an exec, a copy out or
an inspect (R4-1's residual). A service's container (`paas.stateful`) stays reachable: Bridge reads databases through
it, and its data is what a service holds for its apps.

**Existing containers.** A request that acts on a container that already exists (start, restart, unpause, attach,
exec, copying files in or out, export, commit) is checked against that container as dockerd reports it: one that is
privileged, shares a host namespace, has extra capabilities, devices, relaxed security options, another runtime or
mounts outside the allowed roots is refused, wherever it came from. An inspect that fails refuses, and so does a
container that does not exist (404, never forwarded). The request is then pinned to the container that was
checked: the guard rewrites the name in the path (or `container=` of a commit) to the 64-character id it inspected,
so renaming another container to that name between the check and the forward lands the request nowhere (0.20 let
an exec checked against a plain container run in a privileged one swapped in under its name). Attach and exec streams are relayed after the upgrade, and nothing more is parsed from them. The
floor below cannot be lowered by platform.toml, by signed state, or by any Bridge action:

* no privileged container, and no host network, PID, IPC, UTS, user or cgroup namespace;
* no device, device request or device cgroup rule, no custom runtime, no cgroup parent, and no unmasked `/proc` or
  `/sys` paths;
* no seccomp, AppArmor or SELinux relaxation. `no-new-privileges` is the only security option accepted;
* only namespaced `net.*` sysctls;
* capabilities may be added only from a list that stays inside the container: `CHOWN`, `DAC_OVERRIDE`, `FOWNER`,
  `FSETID`, `KILL`, `SETGID`, `SETUID`, `SETPCAP`, `NET_BIND_SERVICE`, `NET_RAW`, `SYS_CHROOT`, `MKNOD`,
  `AUDIT_WRITE` and `SETFCAP`;
* host paths may be mounted only from directories the platform renders itself and from directories that
  platform.toml grants (`[host_dirs]`, or `[docker_guard] bind_roots`). The rendered directories are materialised
  secrets, the files of managed services (`/run/paas/svc`: a Supabase-compatible stack's gateway, auth and TLS
  configuration) and the edge proxy's files and sockets. Root's own `pctl scan` may also mount what lies in
  `/var/lib/paas-scan`, read-only; no other client may. No component of the path may be a symbolic link: the
  broker can write under `/run/paas` and `/var/lib/paas`, and the kernel would follow a link there to `/`;
* a build may not fetch a remote context, and an image import may not fetch a URL; builds use the default, bridge
  or no network;
* volumes may not be backed by a host path outside those roots, by a network mount, or by another volume driver;
* published ports bind `127.0.0.1` or `::1` only. Docker's own iptables rules would otherwise bypass the host
  firewall;
* joining another container's network, PID or IPC namespace is checked against that container;
* changes to swarm or plugins and BuildKit sessions are refused, and so is every endpoint that is not on the list
  (reading a plugin is allowed: `docker inspect NAME` asks for one last when no container has that name); Docker
  Compose's probe of BuildKit's gRPC endpoint and HTTP/2 prior knowledge are refused too, but not counted as refusals,
  since every Compose command makes one). Platform builds run in the build VM or the build container; the build worker
  starts that container on dockerd itself, since rootless BuildKit needs unconfined seccomp and system paths inside
  Docker's remapped user namespace.

A refusal answers `403` with the reason. The guard logs it to `journalctl -u paas-docker-guard` and counts it in
`/var/lib/paas/docker-guard.json`. Doctor reports any refusal from the last day as **high**, because it means that
something asked Docker for more than the policy allows. `pctl docker-guard status` lists the latest refusals.

`pctl docker-guard check` lists the containers on this server that the guard would refuse to start or enter. Run
it when the CHANGELOG says that a release's guard is stricter: a container it refuses runs on, but cannot be made again.

Proof: `tests/unit/test_dockerguard.py` covers the floor, request framing and smuggling, chunked bodies, and
upgraded streams. `tests/realistic/docker_guard_e2e.py` runs against a real dockerd and checks two things for every
refusal: the CLI got the guard's 403, and no container was created. Compose projects with secrets, health checks,
internal networks and one-off runs work through it.

## Host control

A root process that can speak to systemd's bus can start any command as root. The broker's unit therefore hides the
bus and systemd's private socket. Its `systemctl` and `systemd-run` calls go to `paas-hostctl.socket`
(`root:paas-broker 0660`), which accepts root and the broker's own user (`paas-broker`, since 0.23; each peer's uid
checked again) and runs an argv only if it is on this list:

* `systemctl` with a known verb on the platform's own units (`paas-*`), plus dockerd's state (read only). The guard
  and host control themselves cannot be stopped or disabled through it.
* `journalctl` in one shape only, for Bridge's log view: `--no-pager -o short-iso|cat -n N` (1 to 2,000) and one app
  container's tag (`CONTAINER_TAG=paas/APP/ENV/SERVICE`). Root redacts the running release's secret values from the
  output before it leaves; without a redactor, or if it fails, nothing is shown.
* `systemd-run` either for an unprivileged command or for one of the pctl commands Bridge starts as root.
  - An unprivileged command needs `User=` nobody or the build user, `NoNewPrivileges=yes`, no group that opens
    Docker or the disks, no ambient or bounding capability, and narrowing properties only.
  - The pctl commands are: reconcile, a catalog fetch, finishing an import, `config set`, one scheduled-job run, and
    Bridge's changes to what runs, to the data and to the desired state, which it waits for: `pctl --json bridge
    rollback|canary-promote|canary-abort|confirm|backup-run|backup-verify|service-create|service-backup|service-drill|vault-push`
    and `settings-propose|settings-apply|clone-propose|clone-apply|import-propose|import-apply|onboard-propose|onboard-apply`,
    with its arguments in a fixed order, each checked against its pattern (`pctl/rootcall.py` holds the shapes, the
    command the broker builds and what root does with it, so the three cannot drift apart). The second group reads
    its request on standard input, which root checks for its shape and then treats as a request: it proposes again
    and writes the files itself. They get no environment, working directory or property chosen by the caller.

Proof: `tests/unit/test_hostctl.py` and `tests/unit/test_rootcall.py`. Every call shape the broker's code really
sends passes, and the escapes are refused: another unit, a shell as root, `PYTHONPATH` or `PAAS_CONF` injection, the
docker group, ambient capabilities, `--scope` as root, stopping the guard, and every near miss of Bridge's root
actions (another action, an extra flag, flags out of order, a path for a release id, a caller that is not a Bridge
session).

## The broker's sandbox

Besides the two sockets, `paas-console-broker.service` runs with `ProtectSystem=strict`. It can write only the
files that are Bridge's own below `/var/lib/paas` and `/run/paas` (the list is `WRITES` in `pctl/brokeraccess.py`) and the
few `/etc/paas` paths Bridge edits; everything else there it can only read, or not at all.
containerd, `/var/lib/containerd` and `/run/docker` are hidden. This removes the classic indirect paths to root that
a writable `/var` offers: cron spools, dockerd's container configs, and other services' state.

## What remains (honest residuals)

* A broker that has been taken over can still do what an admin can do in Bridge: deploy, roll back, change
  settings, and start the listed background jobs. It can no longer turn that into host root through Docker or
  systemd.
* Root pctl jobs read state that the broker can write. Whatever that state makes them ask of Docker passes the
  guard, and root's own Compose runs read only files root rendered into a private staging folder (0.20, 0.21).
* Git (closed in 0.21, R8-11): a crafted `.git/config` in the state checkout was not just a residual, it ran a
  program as root outside every sandbox (`core.fsmonitor` on checkout, `core.alternateRefsCommand` on fetch,
  measured). Root's repositories now live in `/var/lib/paas-git`, which the broker cannot write, and root's git
  refuses any repository or local remote below a tree the broker can write (pctl/gittrust.py).
* The edge proxy's admin socket is an allowed bind root. A forged container could mount it and change routes, but
  it could not reach the host.
* Root on the host, or membership of the `docker` group, bypasses the guard by design. Keep that group empty.
* Between the guard's check of a bind source and dockerd's mount there is a short window. A root process that swaps
  a directory for a link in that window could still mount what the link points to. The guard checks the
  container's mounts again when it is started, so the window is the create-to-start gap of one request; closing it
  fully would need dockerd to open the path itself with `O_NOFOLLOW`, which it does not offer.
* The schema follows the Docker Engine API as of 1.5x. A field a later Docker adds is refused until the schema
  knows it, which is the safe direction; an upgrade of Docker that brings one shows up as a refusal in Doctor.
