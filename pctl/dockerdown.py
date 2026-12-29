"""What the watchdog does about a Docker daemon that does not answer, beside telling the owner (doctor.docker_watch).

What a container prints goes to the daemon through a pipe, whatever the log driver. While nobody reads it the pipe fills,
and then the program waits in the middle of its next line: an app that prints a line for each request stood still after
1,162 of them with its daemon stopped by SIGSTOP, and so it does while the daemon is down (Docker's own documentation of
live-restore says so: 64 KiB). Three things are done:

    widen()       ROOM instead of 64 KiB for every pipe that is there, on every pass, whether Docker answers or not
    restart()     a daemon that is there and has not answered for `docker_restart_after` minutes is started again; the
                  containers stay (live-restore), and what they had printed is read. Not in the first half hour on a server
                  that is itself short of time (overload.py)
    renew()       one that has lost its own list of networks while containers ran is started again without them"""
from __future__ import annotations

import contextlib
import fcntl
import glob
import json
import os
import re
import shlex
import shutil
import stat
from pathlib import Path

import clock
import dockerconf
import engineapi
import overload
import safefs

ROOM = 8 << 20                        # bytes: 70,000 lines of 110; memory is used only for what waits in the pipe
PIPES = "run/docker*/containerd*/*/*-std"                       # and "out" or "err"; with and without userns-remap
AGAIN = 3600                          # seconds between two restarts of a daemon that stays silent
DAEMON = Path("/etc/docker/daemon.json")
ANYBODY = Path("/proc/sys/fs/pipe-max-size")                    # more takes CAP_SYS_RESOURCE, which root of a system container may lack
LINKS, BRIDGE = "/sys/class/net", re.compile(r"\bbr-[0-9a-f]{12}\b")               # of a network Docker made
NO_NETWORKS = "Docker has lost its networks: no app can be reached, and nothing can be started"
BY_HAND = "reboot"                   # to start the daemon again is not enough: _forget
BY_HAND_THEN = "`reboot` on the server puts it right"


def widen(root: str = "/") -> int:
    """How many pipes got more room. A pipe is made with its container, so new ones are found a pass later. The directory
    belongs to the containers' root under userns-remap: nothing but a pipe is touched, and no link followed.

    Opened as one more reader, never for writing: the daemon waits at a new pipe for its first writer, and one that comes
    and goes is the end of the output for it. The program's own side then found no reader, and Docker gave up on the
    start or the exec 30 seconds later, or handed over an empty answer without an error. For the same reason a program's
    input, where the daemon is the writer, is not opened at all."""
    n = 0
    try:
        most = min(ROOM, int(safefs.read_text(ANYBODY)))
    except (OSError, ValueError):
        most = ROOM
    for path in (x for end in ("out", "err") for x in glob.glob(os.path.join(root, PIPES + end))):
        with contextlib.suppress(OSError):
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                has = fcntl.fcntl(fd, fcntl.F_GETPIPE_SZ) if stat.S_ISFIFO(os.fstat(fd).st_mode) else ROOM
                for want in (ROOM, most):
                    if has >= want:
                        break
                    with contextlib.suppress(PermissionError):
                        fcntl.fcntl(fd, fcntl.F_SETPIPE_SZ, want)
                        n += 1
                        break
            finally:
                os.close(fd)
    return n


def settings() -> dict:
    """/etc/docker/daemon.json, as far as it can be read."""
    try:
        conf = safefs.load_json(DAEMON)
    except (OSError, ValueError):
        return {}
    return conf if isinstance(conf, dict) else {}


def home() -> str:
    """Docker's directory, with the volumes in it: its owner may have moved it to another disk (`data-root`)."""
    return dockerconf.home(settings())


def keeps_containers() -> bool:
    return settings().get("live-restore") is True


def again(p):
    """Stop the daemon and start it. systemd starts Docker three times within a minute and no more (StartLimitBurst in Docker's own unit):
    after a person's own starts the next one of ours stopped it, and it stayed down for the rest of that minute (R14-293). So the
    count is taken back first."""
    p.run(["systemctl", "reset-failed", "docker.service"], check=False, timeout=30)
    return p.run(["systemctl", "restart", "docker.service"], check=False, timeout=600)


def restart(p, ctx, rec: dict, now: float) -> bool:
    """Start the daemon again when it is there and silent, or when systemd has given up on it. One that somebody stopped
    stays stopped, and one whose containers would go down with it is left to the owner. True: it was tried."""
    after = ctx.p.get("docker_restart_after", 5)
    if not isinstance(after, int) or isinstance(after, bool) or after <= 0 or now - rec["first"] < after * 60:
        return False
    if clock.within(rec.get("restarted"), AGAIN, now):
        return False
    state = p.run(["systemctl", "show", "-p", "ActiveState", "--value", "docker.service"], check=False, timeout=30).stdout.strip()
    if state not in ("active", "failed") or not keeps_containers():
        return False
    if now - rec["first"] < overload.LEAVE and overload.times(lambda: p.write_atomic(ctx.state / "docker-down.json", json.dumps(rec)))["of"]:
        return False                        # it is slow like all else here, and a start needs more of what this server is short of
    rec["restarted"] = now
    done = again(p)
    ctx.event("host.docker_restarted", silent_since=rec["since"], was=state, ok=done.returncode == 0,
              **({} if done.returncode == 0 else {"error": p.redact(done.stderr)[-300:]}))
    return True


def no_networks(p) -> bool:
    """Not one, not even Docker's own `none` and `host`. Its list of them (network/files/local-kv.db) was not there when it
    started, and it makes none while a container runs. Each container is healthy from inside, no name is found, and every
    app answers 502."""
    r = p.run(engineapi.NETWORKS, check=False)
    return r.returncode == 0 and not r.stdout.strip()


def _forget(p) -> None:
    """The bridges Docker knows nothing of go, and the rules of the firewall that name one. New containers get the old addresses, and the
    raw table drops what comes to such an address from another bridge than its old one: everything ran, and answered 502."""
    known = {f"br-{i[:12]}" for i in p.run(["docker", "network", "ls", "-q", "--no-trunc"]).stdout.split()}
    for command in filter(shutil.which, ("iptables", "ip6tables")):
        for table in ("raw", "nat", "filter"):
            for rule in p.run([command, "-t", table, "-S"], check=False).stdout.splitlines():
                if rule.startswith("-A ") and set(BRIDGE.findall(rule)) - known:
                    p.run([command, "-t", table, "-D", *shlex.split(rule)[1:]], check=False)
    for link in sorted(n for n in os.listdir(LINKS) if BRIDGE.fullmatch(n) and n not in known):
        p.run(["ip", "link", "delete", link], check=False)


def renew(p, ctx, now: float) -> str | None:
    """Of a daemon without networks: every container is stopped, the daemon is started again and what it knows nothing of is
    removed. The pass that follows makes all of it anew: edgekeep, svcrevive, bringback. Seen twice in a row before that; what
    runs is stopped once an hour. With a container of somebody else's among them it is the owner's to do. What is wrong
    still, or None."""
    f = ctx.state / "docker-networks.json"
    was = p.read_json(f, {}) or {}
    tried = [t for t in was.get("tried") or [] if clock.within(t, AGAIN, now)]
    if no_networks(p):
        ps = p.run(["docker", "ps", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}\t{{.Labels}}"], check=False)
        rows = [w for x in ps.stdout.splitlines() if len(w := x.split("\t")) == 3]
        others = sorted(w[1] for w in rows if not any(x.startswith("paas.") for x in w[2].split(",")))
        rec = {"passes": int(was.get("passes") or 0) + 1, "tried": tried, "told": was.get("told")}
        due = ps.returncode == 0 and rec["passes"] > 1 and len(tried) < (1 if rows else 3)
        tell = due and others and not clock.within(rec["told"], AGAIN, now)
        rec.update({"told": now} if tell else {"tried": [*tried, now]} if due and not others else {})
        p.write_atomic(f, json.dumps(rec))                       # before the restart: this run may end in the middle of it
        if tell:
            ctx.event("host.docker_networks_lost", ok=False, others=others[:10], then=BY_HAND_THEN, next=BY_HAND,
                      error=f"{NO_NETWORKS}. Nothing was stopped, because not only the platform's containers run here")
        if not due or others:                                    # they may be gone in a minute: a step of a backup has no label either
            return NO_NETWORKS
        if rows:
            p.run(["docker", "stop", *(w[0] for w in rows)], check=False, timeout=600)
        done = again(p)
        ok = done.returncode == 0 and not no_networks(p)
        said = {"detail": f"Docker and all {len(rows)} containers are started again"} if ok else {
            "error": ": ".join(filter(None, (NO_NETWORKS, p.redact(done.stderr or "").strip()[-200:]))), "then": BY_HAND_THEN, "next": BY_HAND}
        ctx.event("host.docker_networks_lost", ok=ok, containers=len(rows), **said)
        if not ok:
            return NO_NETWORKS
    elif not was:
        return None
    _forget(p)                              # also when a person started it again, or the run that did was killed before it came here
    seen = p.read_json(ctx.state / "watchdog.json", {}) or {}
    if seen.pop("_svc", None):              # a data service that was stopped here is not one that does not stay up (svcrevive.TRIES)
        p.write_atomic(ctx.state / "watchdog.json", json.dumps(seen))
    f.unlink(missing_ok=True)
    return None
