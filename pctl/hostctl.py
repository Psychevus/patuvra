"""Host control for the Bridge broker: the only way it reaches systemd (docs/docker-guard.md).

A root process that can speak to systemd's D-Bus can start any command as root, so a broker with D-Bus access is
host root whatever its capability bounding set says. The broker's unit therefore hides the system bus and systemd's
private socket. What it legitimately needs, it asks for here, over a local socket, as an argv this helper checks
against a short list before running it:

* ``systemctl`` with a known verb on the platform's own units (``paas-*``); dockerd only to read its state. The guard and
  this helper cannot be stopped or disabled through it.
* ``systemd-run`` with known options only, and either
  - an unprivileged command: ``User=`` nobody or the build user, ``NoNewPrivileges=yes``, no group that opens
    Docker or the disks, no ambient capability; or
  - one of the pctl commands Bridge starts in the background (reconcile, a catalog fetch, finishing an import,
    ``config set``, one scheduled-job run), with no environment of the caller's choosing.

pctl itself is trusted code; what a broker taken over could still make it do is limited by pctl's own checks and, for
anything that reaches Docker, by the Docker guard.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

SOCKET = "/run/paas-hostctl/ctl.sock"
PCTL_PATHS = frozenset({"/usr/local/sbin/pctl", "pctl"})
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
MAX_FRAME = 4 * 1024 * 1024
UNIT_RE = re.compile(r"^paas-[A-Za-z0-9@_.\\-]{1,120}$")
PROTECTED_UNIT = re.compile(r"^paas-(docker-guard|hostctl)(\.(service|socket))?$")
READ_VERBS = frozenset({"is-active", "is-enabled", "is-failed", "show", "status", "list-timers", "list-units"})
WRITE_VERBS = frozenset({"start", "stop", "restart", "reload", "try-restart", "enable", "disable", "reset-failed"})
SYSTEMCTL_FLAGS = re.compile(r"^(-q|--quiet|--no-block|--now|--no-pager|--value|--all|--output=json|--plain|"
                             r"--no-legend|--property=[A-Za-z,]{1,200}|--lines=\d{1,3})$")
SHOW_PROPS = re.compile(r"^[A-Za-z,]{1,200}$")
UNPRIV_USERS = frozenset({"65534", "nobody", "paas-build"})
SAFE_GROUPS = frozenset({"65534", "nogroup", "nobody", "paas-build", "kvm"})
# systemd-run properties a caller may set (for an unprivileged command: anything that only narrows it)
NARROWING = frozenset({"NoNewPrivileges", "PrivateNetwork", "PrivateTmp", "PrivateDevices", "ProtectSystem",
                       "ProtectHome", "MemoryMax", "TasksMax", "CPUQuota", "CPUWeight", "IOWeight", "Nice",
                       "RuntimeMaxSec", "ReadWritePaths", "DevicePolicy", "DeviceAllow", "CapabilityBoundingSet",
                       "RestrictAddressFamilies", "ProtectKernelTunables", "ProtectKernelModules",
                       "ProtectControlGroups", "RestrictNamespaces", "LockPersonality", "KillMode",
                       "TimeoutStopSec", "UMask", "After", "Requires"})
ROOT_PROPS = {"After": {"docker.service"}, "Requires": {"docker.service"}, "NoNewPrivileges": {"yes"},
              "ProtectHome": {"yes"}, "PrivateTmp": {"yes"}, "UMask": {"0077"}}
ROOT_SETENV = {"DOCKER_CONFIG=/etc/paas/docker", "HOME=/var/lib/paas"}
NAME = r"[a-z0-9][a-z0-9-]{0,62}"


class Refused(Exception):
    pass


def _pctl_command(rest: list[str]) -> None:
    """The background pctl commands Bridge may start as root."""
    if rest == ["reconcile"]:
        return
    if len(rest) == 3 and rest[:2] == ["catalog", "fetch"] and re.fullmatch(NAME, rest[2]):
        return
    if len(rest) == 3 and rest[:2] == ["import", "finish"] and re.fullmatch(NAME, rest[2]):
        return
    if rest[:3] == ["--json", "config", "set"] and 1 <= len(rest) - 3 <= 32 and \
            all(re.fullmatch(r"[a-z_.]{1,64}=[^\x00-\x1f]{0,256}", x) for x in rest[3:]):
        return
    if len(rest) == 9 and rest[:2] == ["jobs", "exec"] and re.fullmatch(NAME, rest[2]) and \
            re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}", rest[3]) and re.fullmatch(NAME, rest[4]) and \
            rest[5] == "--slot" and rest[6].isdigit() and rest[7] == "--trigger" and \
            re.fullmatch(r"schedule|catch-up|manual:[^\x00-\x1f]{1,120}", rest[8]):
        return
    raise Refused(f"pctl {' '.join(rest[:3])[:80]} may not be started from Bridge")


def check_systemctl(argv: list[str]) -> None:
    args = argv[1:]
    verb, units, i = None, [], 0
    while i < len(args):
        a = args[i]
        if a in ("-p", "--property"):
            if i + 1 >= len(args) or not SHOW_PROPS.match(args[i + 1]):
                raise Refused("systemctl: bad property list")
            i += 2
            continue
        if a.startswith("-"):
            if not SYSTEMCTL_FLAGS.match(a):
                raise Refused(f"systemctl: option {a[:40]} is not allowed")
        elif verb is None:
            verb = a
        else:
            units.append(a)
        i += 1
    if verb == "daemon-reload" and not units:
        return
    if verb not in READ_VERBS | WRITE_VERBS:
        raise Refused(f"systemctl {str(verb)[:30]} is not allowed")
    if verb == "list-timers" and units in ([], ["paas-*.timer"]):
        return
    if not units:
        raise Refused(f"systemctl {verb} needs a unit")
    for u in units:
        if verb in READ_VERBS and u in ("docker", "docker.service", "containerd.service"):
            continue
        if not UNIT_RE.match(u) or ".." in u:
            raise Refused(f"systemctl: unit {u[:60]} is not one of the platform's units")
        if verb in WRITE_VERBS and PROTECTED_UNIT.match(u):
            raise Refused(f"systemctl: {u} cannot be changed from Bridge")


def check_systemd_run(argv: list[str]) -> None:
    args, i = argv[1:], 0
    props: dict[str, str] = {}
    setenv: list[str] = []
    scope = False
    while i < len(args):
        a = args[i]
        if a == "--":
            i += 1
            break
        if not a.startswith("-"):
            break
        if a in ("--collect", "--quiet", "--wait", "--pipe", "--no-block", "--service-type=exec"):
            pass
        elif a == "--scope":
            scope = True
        elif a.startswith("--unit="):
            if not UNIT_RE.match(a[7:]) or PROTECTED_UNIT.match(a[7:]):
                raise Refused("systemd-run: the unit must be one of the platform's")
        elif a == "--description" or a == "-p":
            if i + 1 >= len(args):
                raise Refused(f"systemd-run: {a} needs a value")
            if a == "-p":
                k, _, v = args[i + 1].partition("=")
                props[k] = v
            i += 1
        elif a.startswith("--description="):
            pass
        elif a.startswith("--property="):
            k, _, v = a[11:].partition("=")
            props[k] = v
        elif a.startswith("--setenv="):
            setenv.append(a[9:])
        elif a.startswith("--working-directory="):
            if not a[20:].startswith(("/run/paas-sandbox/", "/tmp/")):
                raise Refused("systemd-run: working directory outside the sandbox")
        else:
            raise Refused(f"systemd-run: option {a[:40]} is not allowed")
        i += 1
    cmd = args[i:]
    if not cmd:
        raise Refused("systemd-run: no command")
    if scope:
        # a scope runs in the caller's place: only the setpriv drop to nobody the parser sandbox uses
        if cmd[0] not in ("setpriv", "/usr/bin/setpriv") or "--reuid=65534" not in cmd or "--no-new-privs" not in cmd \
                or "--clear-groups" not in cmd or set(props) - {"MemoryMax", "TasksMax", "CPUQuota"}:
            raise Refused("systemd-run --scope: only the unprivileged parser sandbox")
        return
    user = props.get("User")
    if user is not None:
        if user not in UNPRIV_USERS or props.get("NoNewPrivileges") != "yes":
            raise Refused("systemd-run: an unprivileged command needs User=nobody (or the build user) and NoNewPrivileges")
        for g in (props.get("Group") or "65534").split() + (props.get("SupplementaryGroups") or "").split():
            if g not in SAFE_GROUPS:
                raise Refused(f"systemd-run: group {g[:30]} is not allowed")
        if set(props) - NARROWING - {"User", "Group", "SupplementaryGroups"}:
            raise Refused(f"systemd-run: properties {sorted(set(props) - NARROWING - {'User', 'Group', 'SupplementaryGroups'})} are not allowed")
        if props.get("CapabilityBoundingSet") not in (None, ""):
            raise Refused("systemd-run: an unprivileged command gets no capability")
        for e in setenv:
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}=[^\x00\n]{0,400}", e) or \
                    e.split("=", 1)[0] in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"):
                raise Refused("systemd-run: environment variable not allowed")
        return
    for k, v in props.items():
        if k == "RuntimeMaxSec" and v.isdigit():
            continue
        if v not in ROOT_PROPS.get(k, ()):
            raise Refused(f"systemd-run: property {k[:40]} is not allowed for a root command")
    if set(setenv) - ROOT_SETENV:
        raise Refused("systemd-run: a root command gets no environment from Bridge")
    if cmd[0] not in PCTL_PATHS:
        raise Refused(f"systemd-run: {cmd[0][:60]} may not run as root from Bridge")
    _pctl_command(cmd[1:])


def check(argv: list[str]) -> None:
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and "\x00" not in a for a in argv) \
            or len(argv) > 200:
        raise Refused("malformed command")
    name = os.path.basename(argv[0])
    if argv[0] not in ("systemctl", "systemd-run", "/usr/bin/systemctl", "/usr/bin/systemd-run", "/bin/systemctl"):
        raise Refused(f"{argv[0][:40]} is not handled here")
    (check_systemctl if name == "systemctl" else check_systemd_run)(argv)


# ---------------------------------------------------------------------------- the wire
def _send(sock, obj) -> None:
    data = json.dumps(obj).encode()
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv(sock):
    head = b""
    while len(head) < 4:
        chunk = sock.recv(4 - len(head))
        if not chunk:
            raise EOFError
        head += chunk
    n = struct.unpack(">I", head)[0]
    if n > MAX_FRAME:
        raise ValueError("frame too large")
    data = b""
    while len(data) < n:
        chunk = sock.recv(min(65536, n - len(data)))
        if not chunk:
            raise EOFError
        data += chunk
    return json.loads(data)


def call(argv: list[str], *, input=None, timeout: int = 900, env: dict | None = None,
         path: str | None = None) -> subprocess.CompletedProcess:
    """Client side (inside the broker): run argv through the helper; same shape as subprocess.run's answer."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout + 15)
    try:
        s.connect(path or os.environ.get("PAAS_HOSTCTL") or SOCKET)
        if isinstance(input, bytes):
            input = input.decode(errors="replace")
        _send(s, {"argv": list(argv), "input": input, "timeout": int(timeout),
                  "tz": (env or {}).get("TZ") if (env or {}).get("TZ") in ("UTC",) else None})
        r = _recv(s)
    finally:
        s.close()
    return subprocess.CompletedProcess(argv, int(r.get("rc", 1)), r.get("stdout", ""), r.get("stderr", ""))


def install_client() -> None:
    """In the broker: route every systemctl / systemd-run child through the helper."""
    if getattr(subprocess.run, "_paas_hostctl", False):
        return
    original = subprocess.run

    def run(args, *a, **kw):
        argv = list(args) if isinstance(args, (list, tuple)) else None
        if argv and os.path.basename(str(argv[0])) in ("systemctl", "systemd-run"):
            r = call([str(x) for x in argv], input=kw.get("input"), timeout=int(kw.get("timeout") or 900),
                     env=kw.get("env"))
            if not kw.get("text") and not kw.get("universal_newlines"):
                r = subprocess.CompletedProcess(r.args, r.returncode, (r.stdout or "").encode(), (r.stderr or "").encode())
            if kw.get("check") and r.returncode:
                raise subprocess.CalledProcessError(r.returncode, argv, r.stdout, r.stderr)
            return r
        return original(args, *a, **kw)
    run._paas_hostctl = True
    subprocess.run = run


def handle(conn: socket.socket, log=None) -> None:
    log = log or (lambda m: print(m, file=sys.stderr, flush=True))
    try:
        creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", creds)
        if uid != 0:
            _send(conn, {"rc": 126, "stdout": "", "stderr": "hostctl: only root may ask"})
            return
        req = _recv(conn)
        argv = req.get("argv")
        try:
            check(argv)
        except Refused as e:
            log(f"hostctl: refused {' '.join(map(str, argv or []))[:200]}: {e}")
            _send(conn, {"rc": 126, "stdout": "", "stderr": f"hostctl: {e}"})
            return
        env = {"PATH": SAFE_PATH, "LANG": "C.UTF-8"}
        if req.get("tz") == "UTC":
            env["TZ"] = "UTC"
        try:
            p = subprocess.run(argv, input=req.get("input"), capture_output=True, text=True, env=env,
                               timeout=max(1, min(int(req.get("timeout") or 900), 3600)))
            _send(conn, {"rc": p.returncode, "stdout": p.stdout[-MAX_FRAME // 2:], "stderr": p.stderr[-65536:]})
        except subprocess.TimeoutExpired:
            _send(conn, {"rc": 124, "stdout": "", "stderr": "hostctl: timed out"})
    except (OSError, EOFError, ValueError) as e:
        log(f"hostctl: {e}")
    finally:
        with contextlib.suppress(OSError):
            conn.close()


def serve(*, path: str = SOCKET, idle: int = 600) -> int:
    fds = int(os.environ.get("LISTEN_FDS", "0")) if os.environ.get("LISTEN_PID") == str(os.getpid()) else 0
    if fds:
        srv = socket.socket(fileno=3)
    else:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o177)
        try:
            srv.bind(path)
        finally:
            os.umask(old)
        srv.listen(32)
    srv.settimeout(1.0)
    last = [time.time()]
    while True:
        try:
            c, _ = srv.accept()
        except socket.timeout:
            if idle and threading.active_count() == 1 and time.time() - last[0] > idle:
                return 0
            continue
        last[0] = time.time()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
