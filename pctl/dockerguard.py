"""Docker guard: a policy proxy in front of the Docker socket (docs/docker-guard.md).

The Docker API is root-equivalent: whoever may create a container may mount the host's / into it, run it privileged
or join the host's namespaces. The platform's static policy (check_policy) refuses such compose files before a release is
built, but anything that can speak to the socket directly skips that check: a broker taken over through a bug, a
forged release spec under /var/lib/paas that a root job later replays, a service definition written through Bridge.

The guard closes that path at the one place every request crosses. pctl talks to it instead of dockerd (DOCKER_HOST
points at the guard's socket whenever it is installed), and the Bridge broker cannot reach dockerd at all: its unit
mounts the guard's socket over /run/docker.sock. Each request is parsed and checked against a fixed floor that no
configuration, signed state or Bridge action can lower:

* no privileged container, no host network, PID, IPC, UTS, user or cgroup namespace, no device, no custom runtime,
  no cgroup parent, no unmasked /proc paths, no seccomp/AppArmor/SELinux relaxation, only namespaced sysctls;
* capabilities may only be added from a short list that does not cross the container boundary;
* host paths may be mounted only from the directories the platform renders itself (materialised secrets, the edge's
  sockets) and from the host directories platform.toml grants; volumes may not be bind-backed elsewhere;
* published ports bind loopback only (Docker's own iptables rules would otherwise bypass the host firewall);
* joining another container's namespaces is checked against that container;
* swarm, plugins and BuildKit sessions are refused; every endpoint that is not listed is refused.

Requests are relayed one per connection (``Connection: close``), so a second request can never ride behind a checked
one; an upgraded stream (attach, exec) carries no further HTTP. Refusals answer 403 with the reason, are logged and
counted (Doctor reports them: they mean that something tried to leave the policy).
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import socket
import sys
import threading
import time
import tomllib
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

GUARD_SOCKET = "/run/paas-guard/docker.sock"
UPSTREAM = "/run/docker.sock"
STATS = "docker-guard.json"            # under the state dir
MIN_API = (1, 40)                      # older APIs took HostConfig on start and other shapes this checker ignores
MAX_HEADER = 64 * 1024
MAX_BODY = 4 * 1024 * 1024             # a container definition; image and build bodies are streamed unread

# capabilities that stay inside the container's own namespaces (no CAP_SYS_ADMIN, NET_ADMIN, SYS_PTRACE, ...)
SAFE_CAPS = frozenset({"CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "SETPCAP",
                       "NET_BIND_SERVICE", "NET_RAW", "SYS_CHROOT", "MKNOD", "AUDIT_WRITE", "SETFCAP"})
SAFE_SECURITY_OPT = re.compile(r"^no-new-privileges(?:[:=]true)?$")
SAFE_RUNTIMES = frozenset({"", "runc", "io.containerd.runc.v2"})
SAFE_LOG_DRIVERS = frozenset({"", "json-file", "local", "journald", "none"})
LOOPBACK = frozenset({"127.0.0.1", "::1"})
NS_MODES = ("NetworkMode", "PidMode", "IpcMode", "UTSMode", "UsernsMode", "CgroupnsMode")

# Endpoints, after the optional /vX.Y prefix. Anything not matched here is refused.
READ_ONLY = re.compile(r"^/(_ping|version|info|events|system/df|containers/json|containers/[^/]+/(json|top|logs|"
                       r"changes|stats|export|archive)|images/json|images/[^/]+(/[^/]+)*/(json|history|get)|"
                       r"images/get|images/search|networks(/[^/]+)?|volumes(/[^/]+)?|exec/[^/]+/json|"
                       r"distribution/[^/]+(/[^/]+)*/json|plugins(/[^/]+/json)?|swarm|nodes(/[^/]+)?|services(/[^/]+)?|"
                       r"tasks(/[^/]+)?|secrets(/[^/]+)?|configs(/[^/]+)?)$")
WRITE = {
    "POST": re.compile(r"^/(containers/create|containers/[^/]+/(start|stop|restart|kill|pause|unpause|wait|resize|"
                       r"rename|update|attach|exec)|containers/prune|exec/[^/]+/(start|resize)|images/create|"
                       r"images/load|images/prune|images/[^/]+(/[^/]+)*/(push|tag)|build|build/prune|commit|"
                       r"networks/create|networks/[^/]+/(connect|disconnect)|networks/prune|volumes/create|"
                       r"volumes/prune|auth)$"),
    "PUT": re.compile(r"^/containers/[^/]+/archive$"),
    "HEAD": re.compile(r"^/(_ping|containers/[^/]+/archive)$"),
    "DELETE": re.compile(r"^/(containers/[^/]+|images/[^/]+(/[^/]+)*|networks/[^/]+|volumes/[^/]+)$"),
}
REFUSED_ALWAYS = re.compile(r"^/(session|grpc|swarm|nodes|services|tasks|secrets|configs|plugins)\b")


class Denied(Exception):
    pass


class Quiet(Denied):
    """Refused like any other request, but not counted as an alarm: the routine probes of the platform's own tools.
    Docker Compose dials BuildKit's gRPC endpoint on every command (and some clients follow with HTTP/2 prior
    knowledge); counting those made Doctor raise a high finding on every server (release gate 0.18.0 r1)."""


class Policy:
    """The floor every request is held to. `bind_roots` are host directories a bind mount may come from."""

    def __init__(self, bind_roots=(), inspect=None):
        self.bind_roots = tuple(sorted({os.path.normpath(r) for r in bind_roots if str(r).startswith("/") and
                                        os.path.normpath(r) != "/"}))
        self.inspect = inspect or (lambda kind, name: None)     # (kind, name) -> dict from dockerd, or None

    @classmethod
    def for_host(cls, conf: dict | None = None, inspect=None) -> "Policy":
        conf = conf if conf is not None else _platform_conf()
        p = conf.get("platform", {}) if isinstance(conf.get("platform"), dict) else {}
        run_dir = p.get("run_dir") or "/run/paas"
        state = p.get("state_dir") or "/var/lib/paas"
        # what pctl renders itself: materialised secrets (compose file secrets) and the edge proxy's files and sockets
        roots = [f"{run_dir}/secrets", f"{run_dir}/caddy-admin", f"{state}/caddy", f"{state}/www", "/run/paas-edge",
                 "/var/log/paas-edge"]
        for g in (conf.get("host_dirs") or {}).values():
            if isinstance(g, dict) and isinstance(g.get("path"), str):
                roots.append(g["path"])
        roots += [r for r in (conf.get("docker_guard", {}) or {}).get("bind_roots", []) if isinstance(r, str)]
        return cls(roots, inspect)

    # ------------------------------------------------------------------ the checks
    def allowed_path(self, src: str) -> bool:
        if not isinstance(src, str) or not src.startswith("/"):
            return False
        n = os.path.normpath(src)
        if n != src.rstrip("/") and n != src:
            return False                                  # "..", "//": spelled differently from what it names
        return any(n == r or n.startswith(r + "/") for r in self.bind_roots)

    def check(self, method: str, path: str, query: dict, body) -> None:
        """Raise Denied with the reason, or return for a request that may pass."""
        if REFUSED_ALWAYS.match(path) and method != "GET":
            kind = path.split('/')[1]
            raise (Quiet if kind in ("grpc", "session") else Denied)(f"{kind} is not available through the guard")
        if method == "GET":
            if READ_ONLY.match(path) or path.startswith("/images/") or path.startswith("/distribution/"):
                return
            raise Denied(f"GET {path} is not on the guard's list")
        rx = WRITE.get(method)
        if not rx or not rx.match(path):
            raise Denied(f"{method} {path} is not on the guard's list")
        if path == "/containers/create":
            self.container(body if isinstance(body, dict) else {})
        elif re.fullmatch(r"/containers/[^/]+/start", path):
            if body not in (None, {}, b"", ""):
                raise Denied("start may not carry a host configuration")
        elif re.fullmatch(r"/containers/[^/]+/update", path):
            self.update(body if isinstance(body, dict) else {})
        elif re.fullmatch(r"/containers/[^/]+/exec", path):
            if isinstance(body, dict) and body.get("Privileged"):
                raise Denied("privileged exec is refused")
        elif path == "/volumes/create":
            self.volume(body if isinstance(body, dict) else {})
        elif path == "/networks/create":
            self.network(body if isinstance(body, dict) else {})
        elif path == "/build":
            nm = (query.get("networkmode") or [""])[0]
            if nm == "host" or nm.startswith("container:"):
                raise Denied(f"builds may not use the {nm} network")

    def container(self, b: dict) -> None:
        hc = b.get("HostConfig") or {}
        if not isinstance(hc, dict):
            raise Denied("HostConfig must be an object")
        if hc.get("Privileged"):
            raise Denied("privileged containers are refused")
        for key in NS_MODES:
            mode = str(hc.get(key) or "")
            if mode == "host":
                raise Denied(f"{key}=host is refused")
            if mode.startswith("container:"):
                self._peer(key, mode.split(":", 1)[1])
            elif key in ("UsernsMode", "CgroupnsMode") and mode not in ("", "private"):
                raise Denied(f"{key}={mode} is refused")
        caps = {str(c).upper().removeprefix("CAP_") for c in hc.get("CapAdd") or []}
        if caps - SAFE_CAPS:
            raise Denied(f"adding {', '.join(sorted(caps - SAFE_CAPS))} is refused")
        for key in ("Devices", "DeviceRequests", "DeviceCgroupRules", "VolumesFrom"):
            if hc.get(key):
                raise Denied(f"{key} is refused")
        if hc.get("CgroupParent"):
            raise Denied("CgroupParent is refused")
        for key in ("MaskedPaths", "ReadonlyPaths"):
            if hc.get(key) is not None:
                raise Denied(f"{key} may not be changed (it would unmask /proc and /sys paths)")
        if str(hc.get("Runtime") or "") not in SAFE_RUNTIMES:
            raise Denied(f"runtime {hc.get('Runtime')!r} is refused")
        for opt in hc.get("SecurityOpt") or []:
            if not SAFE_SECURITY_OPT.match(str(opt)):
                raise Denied(f"security option {str(opt)[:60]!r} is refused")
        for k in (hc.get("Sysctls") or {}):
            if not str(k).startswith("net."):
                raise Denied(f"sysctl {k} is refused (only namespaced net.* settings)")
        lc = hc.get("LogConfig") or {}
        if str(lc.get("Type") or "") not in SAFE_LOG_DRIVERS:
            raise Denied(f"log driver {lc.get('Type')!r} is refused")
        for spec in hc.get("Binds") or []:
            self._bind_string(str(spec))
        for m in hc.get("Mounts") or []:
            self._mount(m if isinstance(m, dict) else {})
        for port, binds in (hc.get("PortBindings") or {}).items():
            for pb in binds or [{}]:
                ip = str((pb or {}).get("HostIp") or "")
                if ip not in LOOPBACK:
                    raise Denied(f"port {port} would be published on {ip or 'every address'}: only 127.0.0.1 or ::1")
        if hc.get("PublishAllPorts"):
            raise Denied("PublishAllPorts is refused")
        cfg_vols = b.get("Volumes") or {}
        if not isinstance(cfg_vols, dict):
            raise Denied("Volumes must be an object")

    def update(self, b: dict) -> None:
        bad = {"Devices", "DeviceRequests", "DeviceCgroupRules", "CgroupParent"} & set(b)
        if bad:
            raise Denied(f"update of {', '.join(sorted(bad))} is refused")

    def volume(self, b: dict) -> None:
        driver = str(b.get("Driver") or "local")
        opts = b.get("DriverOpts") or {}
        if driver != "local":
            raise Denied(f"volume driver {driver!r} is refused")
        self._local_volume_opts(opts)

    def network(self, b: dict) -> None:
        driver = str(b.get("Driver") or "bridge")
        if driver not in ("bridge", "null", "none"):
            raise Denied(f"network driver {driver!r} is refused")
        if b.get("ConfigFrom") or b.get("ConfigOnly") or b.get("Ingress") or b.get("Scope") == "swarm":
            raise Denied("swarm networks are refused")

    # ------------------------------------------------------------------ helpers
    def _peer(self, key: str, name: str) -> None:
        c = self.inspect("container", name)
        if not isinstance(c, dict):
            raise Denied(f"{key}: container {name[:64]!r} is unknown")
        hc = c.get("HostConfig") or {}
        if hc.get("Privileged") or any(str(hc.get(k) or "") == "host" for k in NS_MODES):
            raise Denied(f"{key}: {name[:64]!r} runs with host namespaces or privileges")

    def _bind_string(self, spec: str) -> None:
        src = spec.split(":", 1)[0]
        if src.startswith("/"):
            if not self.allowed_path(src):
                raise Denied(f"host path {src[:120]} may not be mounted")
        else:
            self._named_volume(src)

    def _mount(self, m: dict) -> None:
        t = str(m.get("Type") or "volume")
        if t == "bind":
            if not self.allowed_path(str(m.get("Source") or "")):
                raise Denied(f"host path {str(m.get('Source'))[:120]} may not be mounted")
            bo = m.get("BindOptions") or {}
            if bo.get("Propagation") not in (None, "", "rprivate", "private"):
                raise Denied("mount propagation is refused")
        elif t == "volume":
            vo = m.get("VolumeOptions") or {}
            dc = vo.get("DriverConfig") or {}
            if dc:
                if str(dc.get("Name") or "local") != "local":
                    raise Denied(f"volume driver {dc.get('Name')!r} is refused")
                self._local_volume_opts(dc.get("Options") or {})
            if m.get("Source"):
                self._named_volume(str(m["Source"]))
        elif t == "tmpfs":
            return
        else:
            raise Denied(f"mount type {t!r} is refused")

    def _named_volume(self, name: str) -> None:
        if not name:
            return
        v = self.inspect("volume", name)
        if isinstance(v, dict):
            if str(v.get("Driver") or "local") != "local":
                raise Denied(f"volume {name[:64]} uses driver {v.get('Driver')!r}")
            self._local_volume_opts(v.get("Options") or {}, name)

    def _local_volume_opts(self, opts: dict, name: str = "") -> None:
        if not isinstance(opts, dict) or not opts:
            return
        kind = str(opts.get("type") or "")
        o = str(opts.get("o") or "")
        dev = str(opts.get("device") or "")
        label = f"volume {name[:64]}" if name else "the volume"
        if kind == "tmpfs" and not dev.startswith("/"):
            return
        if "bind" in o.split(",") or kind in ("none", "") and dev:
            if not self.allowed_path(dev):
                raise Denied(f"{label} would mount host path {dev[:120] or '?'}")
            return
        raise Denied(f"{label}: driver options {sorted(opts)} are refused (only tmpfs or a granted directory)")


def _platform_conf() -> dict:
    path = Path(os.environ.get("PAAS_CONF", "/etc/paas/platform.toml"))
    try:
        return tomllib.loads(path.read_text())
    except (OSError, tomllib.TOMLDecodeError):
        return {}


# ---------------------------------------------------------------------------- HTTP relay
API_PREFIX = re.compile(r"^/v(\d+)\.(\d+)(/.*)$")


def split_target(target: str) -> tuple[str, dict, tuple | None]:
    u = urlsplit(target)
    path = unquote(u.path) or "/"
    if "\x00" in path or "/../" in path + "/" or "//" in path:
        raise Denied("malformed path")
    ver = None
    m = API_PREFIX.match(path)
    if m:
        ver, path = (int(m.group(1)), int(m.group(2))), m.group(3)
        if ver < MIN_API:
            raise Denied(f"API v{ver[0]}.{ver[1]} is older than the guard accepts")
    return path.rstrip("/") or "/", parse_qs(u.query), ver


class _Reader:
    def __init__(self, sock):
        self.sock, self.buf = sock, b""

    def fill(self) -> bool:
        chunk = self.sock.recv(65536)
        if not chunk:
            return False
        self.buf += chunk
        return True

    def until(self, sep: bytes, limit: int) -> bytes:
        while sep not in self.buf:
            if len(self.buf) > limit or not self.fill():
                raise Denied("incomplete or oversized request")
        i = self.buf.index(sep) + len(sep)
        out, self.buf = self.buf[:i], self.buf[i:]
        return out

    def exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            if not self.fill():
                raise Denied("request body cut short")
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


def parse_head(raw: bytes) -> tuple[str, str, str, list[tuple[str, str]]]:
    lines = raw.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    if lines[0] == "PRI * HTTP/2.0":
        raise Quiet("HTTP/2 is not spoken here")
    if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
        raise Denied("malformed request line")
    headers = []
    for ln in lines[1:]:
        if not ln:
            continue
        if ":" not in ln or ln[0] in " \t":
            raise Denied("malformed header")
        k, v = ln.split(":", 1)
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", k):
            raise Denied("malformed header name")
        headers.append((k, v.strip()))
    return parts[0], parts[1], parts[2], headers


def _hget(headers, name):
    vals = [v for k, v in headers if k.lower() == name]
    if len(vals) > 1 and name in ("content-length", "transfer-encoding", "host"):
        raise Denied(f"duplicate {name} header")
    return vals[0] if vals else None


class Guard:
    def __init__(self, policy_factory, upstream: str = UPSTREAM, log=None, record=None):
        self.policy_factory, self.upstream = policy_factory, upstream
        self.log = log or (lambda msg: print(msg, file=sys.stderr, flush=True))
        self.record = record or (lambda method, path, reason: None)
        self.last = time.time()
        self.active = 0
        self._lock = threading.Lock()

    def inspect(self, kind: str, name: str):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}", name):
            return None
        path = {"container": f"/containers/{name}/json", "volume": f"/volumes/{name}"}[kind]
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.settimeout(10)
            s.connect(self.upstream)
            s.sendall(f"GET {path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
                if len(data) > 8 * 1024 * 1024:
                    return None
        except OSError:
            return None
        finally:
            s.close()
        head, _, body = data.partition(b"\r\n\r\n")
        if not head.startswith(b"HTTP/1.1 200") and not head.startswith(b"HTTP/1.0 200"):
            return None
        if b"transfer-encoding: chunked" in head.lower():
            body = _dechunk(body)
        try:
            return json.loads(body)
        except ValueError:
            return None

    # ------------------------------------------------------------------ one connection
    def handle(self, client: socket.socket) -> None:
        with self._lock:
            self.active += 1
        try:
            self._handle(client)
        except Exception as e:      # noqa: BLE001 - one connection must never take the guard down
            self.log(f"docker-guard: connection error: {e}")
        finally:
            with contextlib.suppress(OSError):
                client.close()
            with self._lock:
                self.active -= 1
                self.last = time.time()

    def _handle(self, client: socket.socket) -> None:
        client.settimeout(300)
        rd = _Reader(client)
        try:
            head = rd.until(b"\r\n\r\n", MAX_HEADER)
            method, target, version, headers = parse_head(head)
            path, query, _ = split_target(target)
        except Denied as e:
            self._refuse(client, "?", "?", str(e), status=400, record=not isinstance(e, Quiet))
            return
        try:
            te = (_hget(headers, "transfer-encoding") or "").lower()
            cl = _hget(headers, "content-length")
            if te and cl is not None:
                raise Denied("both Content-Length and Transfer-Encoding")
            if te and te != "chunked":
                raise Denied(f"transfer encoding {te!r} is refused")
            if cl is not None and not cl.isdigit():
                raise Denied("malformed Content-Length")
            inspect_body = method in ("POST", "PUT") and (path == "/containers/create" or
                                                          re.fullmatch(r"/containers/[^/]+/(start|update|exec)", path)
                                                          or path in ("/volumes/create", "/networks/create"))
            body_raw = None
            body = None
            if inspect_body:
                if te:
                    body_raw = _read_chunked(rd, MAX_BODY)
                elif cl is not None:
                    if int(cl) > MAX_BODY:
                        raise Denied("request body too large")
                    body_raw = rd.exact(int(cl))
                else:
                    body_raw = b""
                if body_raw.strip():
                    try:
                        body = json.loads(body_raw)
                    except ValueError:
                        raise Denied("the request body is not JSON") from None
            policy = self.policy_factory(self.inspect)
            policy.check(method, path, query, body)
        except Denied as e:
            self._refuse(client, method, path, str(e), record=not isinstance(e, Quiet))
            return
        upgrade = (_hget(headers, "upgrade") or "").lower() in ("tcp", "h2c") and \
            "upgrade" in (_hget(headers, "connection") or "").lower()
        up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            up.connect(self.upstream)
        except OSError as e:
            self._refuse(client, method, path, f"Docker is not reachable: {e}", status=502, record=False)
            return
        try:
            out = [f"{method} {target} {version}"]
            for k, v in headers:
                if k.lower() in ("connection", "keep-alive", "proxy-connection") and not upgrade:
                    continue
                if body_raw is not None and k.lower() in ("transfer-encoding", "content-length"):
                    continue
                out.append(f"{k}: {v}")
            if not upgrade:
                out.append("Connection: close")
            if body_raw is not None:
                out.append(f"Content-Length: {len(body_raw)}")
            up.sendall(("\r\n".join(out) + "\r\n\r\n").encode("latin-1") + (body_raw or b""))
            if body_raw is None:
                # stream exactly this request's body, then nothing more from the client
                if te:
                    _relay_chunked(rd, up)
                elif cl is not None:
                    _relay_exact(rd, up, int(cl))
            elif rd.buf and not upgrade:
                rd.buf = b""                   # bytes after a checked body are never forwarded
            if upgrade:
                if rd.buf:
                    up.sendall(rd.buf)
                    rd.buf = b""
                _pipe_both(client, up)
            else:
                _pipe_down(up, client)
        finally:
            with contextlib.suppress(OSError):
                up.close()

    def _refuse(self, client, method, path, reason, status=403, record=True):
        if record:
            self.log(f"docker-guard: refused {method} {path}: {reason}")
            with contextlib.suppress(Exception):
                self.record(method, path, reason)
        body = json.dumps({"message": f"docker guard: {reason}"}).encode()
        word = {400: "Bad Request", 403: "Forbidden", 502: "Bad Gateway"}[status]
        with contextlib.suppress(OSError):
            client.sendall(f"HTTP/1.1 {status} {word}\r\nContent-Type: application/json\r\nContent-Length: "
                           f"{len(body)}\r\nConnection: close\r\n\r\n".encode() + body)


def _dechunk(data: bytes) -> bytes:
    out, i = b"", 0
    while True:
        j = data.find(b"\r\n", i)
        if j < 0:
            return out
        n = int(data[i:j].split(b";")[0] or b"0", 16)
        if n == 0:
            return out
        out += data[j + 2:j + 2 + n]
        i = j + 2 + n + 2


def _chunk_size(line: bytes) -> int:
    s = line[:-2].split(b";")[0].strip()
    if not s or not re.fullmatch(rb"[0-9A-Fa-f]{1,8}", s):
        raise Denied("malformed chunk")
    return int(s, 16)


def _read_chunked(rd: _Reader, limit: int) -> bytes:
    out = b""
    while True:
        n = _chunk_size(rd.until(b"\r\n", 64))
        if n == 0:
            while rd.until(b"\r\n", 8192) != b"\r\n":
                pass
            return out
        out += rd.exact(n)
        if rd.exact(2) != b"\r\n":
            raise Denied("malformed chunk")
        if len(out) > limit:
            raise Denied("request body too large")


def _relay_chunked(rd: _Reader, up: socket.socket) -> None:
    while True:
        line = rd.until(b"\r\n", 64)
        n = _chunk_size(line)
        up.sendall(line)
        if n == 0:
            while True:
                t = rd.until(b"\r\n", 8192)
                up.sendall(t)
                if t == b"\r\n":
                    rd.buf = b""
                    return
        _relay_exact(rd, up, n)
        crlf = rd.exact(2)
        if crlf != b"\r\n":
            raise Denied("malformed chunk")
        up.sendall(crlf)


def _relay_exact(rd: _Reader, up: socket.socket, n: int) -> None:
    while n > 0:
        if not rd.buf and not rd.fill():
            raise Denied("request body cut short")
        take = rd.buf[:n]
        rd.buf = rd.buf[len(take):]
        up.sendall(take)
        n -= len(take)


def _pipe_down(up: socket.socket, client: socket.socket) -> None:
    """Relay the answer; the client may only close (anything it sends now is dropped, never forwarded)."""
    up.settimeout(None)
    stop = threading.Event()

    def drain():
        with contextlib.suppress(OSError):
            client.settimeout(None)
            while not stop.is_set():
                if not client.recv(65536):
                    break
        stop.set()
        with contextlib.suppress(OSError):
            up.shutdown(socket.SHUT_RDWR)

    t = threading.Thread(target=drain, daemon=True)
    t.start()
    with contextlib.suppress(OSError):
        while True:
            chunk = up.recv(65536)
            if not chunk:
                break
            client.sendall(chunk)
    stop.set()
    with contextlib.suppress(OSError):
        client.shutdown(socket.SHUT_RDWR)


def _pipe_both(a: socket.socket, b: socket.socket) -> None:
    a.settimeout(None)
    b.settimeout(None)

    def one(src, dst):
        with contextlib.suppress(OSError):
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    break
                dst.sendall(chunk)
        with contextlib.suppress(OSError):
            dst.shutdown(socket.SHUT_WR)

    t = threading.Thread(target=one, args=(b, a), daemon=True)
    t.start()
    one(a, b)
    t.join(timeout=3600)


# ---------------------------------------------------------------------------- refusals, Doctor, serving
def recorder(state_dir: Path):
    path = Path(state_dir) / STATS
    lock = threading.Lock()

    def record(method, path_, reason):
        with lock:
            try:
                data = json.loads(path.read_text())
            except (OSError, ValueError):
                data = {}
            recent = [r for r in data.get("recent", []) if time.time() - float(r.get("t", 0)) < 7 * 86400][-49:]
            recent.append({"t": time.time(), "method": method, "path": path_[:120], "reason": reason[:300]})
            data = {"refused_total": int(data.get("refused_total", 0)) + 1, "recent": recent}
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data))
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
    return record


def stats(state_dir: Path) -> dict:
    try:
        return json.loads((Path(state_dir) / STATS).read_text())
    except (OSError, ValueError):
        return {"refused_total": 0, "recent": []}


def findings(state_dir: Path, installed: bool, now: float | None = None) -> list[dict]:
    """Doctor: refusals in the last day mean that something tried to leave the policy."""
    now = now or time.time()
    out = []
    recent = [r for r in stats(state_dir).get("recent", []) if now - float(r.get("t", 0)) < 86400]
    if recent:
        out.append({"severity": "high", "kind": "docker_guard_refused",
                    "title": f"the Docker guard refused {len(recent)} request(s) in the last day",
                    "observations": [f"{r['method']} {r['path']}: {r['reason']}" for r in recent[-5:]] +
                                    ["something asked Docker for more than the platform's policy allows: find out what "
                                     "(journalctl -u paas-docker-guard) before anything else"],
                    "actions": ["pctl docker-guard status"]})
    if not installed:
        out.append({"severity": "medium", "kind": "docker_guard_missing",
                    "title": "the Docker guard is not installed",
                    "observations": ["pctl and Bridge speak to dockerd directly: a container could be created "
                                     "outside the policy if anything reaching the socket were taken over"],
                    "actions": ["sudo ./install.sh --upgrade (installs paas-docker-guard.socket)"]})
    return out


def installed() -> bool:
    return Path(GUARD_SOCKET).is_socket() if hasattr(Path, "is_socket") else os.path.exists(GUARD_SOCKET)


def use_guard_by_default() -> None:
    """Called once at pctl start: every docker/compose child speaks to the guard when it is installed."""
    if os.environ.get("DOCKER_HOST") or os.environ.get("PAAS_DOCKER_DIRECT") == "1":
        return
    with contextlib.suppress(OSError):
        if Path(GUARD_SOCKET).is_socket():
            os.environ["DOCKER_HOST"] = f"unix://{GUARD_SOCKET}"


def direct_env(env: dict | None = None) -> dict:
    """The environment for the few platform-owned containers that the floor does not fit (the BuildKit builder):
    code decides that, never data."""
    e = dict(os.environ if env is None else env)
    e["DOCKER_HOST"] = f"unix://{UPSTREAM}"
    return e


def serve(*, path: str = GUARD_SOCKET, upstream: str = UPSTREAM, idle: int = 0, state_dir: Path = Path("/var/lib/paas"),
          policy_factory=None, ready=None, log=None) -> int:
    policy_factory = policy_factory or (lambda inspect: Policy.for_host(inspect=inspect))
    guard = Guard(policy_factory, upstream, log=log, record=recorder(state_dir))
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
        srv.listen(128)
    srv.settimeout(1.0)
    if ready:
        ready(guard)
    while True:
        try:
            c, _ = srv.accept()
        except socket.timeout:
            if idle and guard.active == 0 and time.time() - guard.last > idle:
                return 0
            continue
        except OSError:
            return 1
        guard.last = time.time()
        threading.Thread(target=guard.handle, args=(c,), daemon=True).start()
