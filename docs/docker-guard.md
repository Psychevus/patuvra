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

`paas-docker-guard.socket` listens on `/run/paas-guard/docker.sock` (root only). Once it exists, every `pctl`
process points `DOCKER_HOST` at it, so reconcile, deploys, rollbacks, scheduled jobs, backups, services and the
edge all go through it. The Bridge broker cannot reach dockerd at all: its unit mounts the guard's socket over
`/run/docker.sock`.

Every request is parsed, checked, and relayed one per connection (`Connection: close`), so nothing can ride behind
a checked request. Attach and exec streams are relayed after the upgrade, and nothing more is parsed from them. The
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
  platform.toml grants (`[host_dirs]`). The rendered directories are materialised secrets and the edge proxy's
  files and sockets;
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

Proof: `tests/unit/test_dockerguard.py` covers the floor, request framing and smuggling, chunked bodies, and
upgraded streams. `tests/realistic/docker_guard_e2e.py` runs against a real dockerd and checks two things for every
refusal: the CLI got the guard's 403, and no container was created. Compose projects with secrets, health checks,
internal networks and one-off runs work through it.

## Host control

A root process that can speak to systemd's bus can start any command as root. The broker's unit therefore hides the
bus and systemd's private socket. Its `systemctl` and `systemd-run` calls go to `paas-hostctl.socket`, which accepts
root peers only and runs an argv only if it is on this list:

* `systemctl` with a known verb on the platform's own units (`paas-*`), plus dockerd's state (read only). The guard
  and host control themselves cannot be stopped or disabled through it.
* `systemd-run` either for an unprivileged command or for one of the pctl commands Bridge starts in the background.
  - An unprivileged command needs `User=` nobody or the build user, `NoNewPrivileges=yes`, no group that opens
    Docker or the disks, no ambient or bounding capability, and narrowing properties only.
  - The pctl commands are: reconcile, a catalog fetch, finishing an import, `config set`, and one scheduled-job run.
    They get no environment, working directory or property chosen by the caller.

Proof: `tests/unit/test_hostctl.py`. Every call shape the broker's code really sends passes, and the escapes are
refused: another unit, a shell as root, `PYTHONPATH` or `PAAS_CONF` injection, the docker group, ambient
capabilities, `--scope` as root, and stopping the guard.

## The broker's sandbox

Besides the two sockets, `paas-console-broker.service` runs with `ProtectSystem=strict`. It can write only the
platform's own state (`/var/lib/paas`, `/run/paas`, the build queue) and the few `/etc/paas` paths Bridge edits.
containerd, `/var/lib/containerd` and `/run/docker` are hidden. This removes the classic indirect paths to root that
a writable `/var` offers: cron spools, dockerd's container configs, and other services' state.

## What remains (honest residuals)

* A broker that has been taken over can still do what an admin can do in Bridge: deploy, roll back, change
  settings, and start the listed background jobs. It can no longer turn that into host root through Docker or
  systemd.
* Root pctl jobs read state that the broker can write. Whatever that state makes them ask of Docker passes the
  guard. Git runs with hooks disabled. A crafted `.git/config` in the state checkout is the next thing to close:
  the plan is to give the broker a separate worktree.
* The edge proxy's admin socket is an allowed bind root. A forged container could mount it and change routes, but
  it could not reach the host.
* Root on the host, or membership of the `docker` group, bypasses the guard by design. Keep that group empty.
