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

import collections
import contextlib
import json
import os
import re
import select
import socket
import stat
import struct
import sys
import threading
import time
import tomllib
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlencode, urlsplit, urlunsplit
import safefs

GUARD_SOCKET = "/run/paas-guard/docker.sock"
UPSTREAM = "/run/docker.sock"
STATS = "docker-guard.json"            # under the state dir
MIN_API = (1, 40)                      # older APIs took HostConfig on start and other shapes this checker ignores
MAX_HEADER = 64 * 1024
MAX_CONNECTIONS = 192                  # below the unit's TasksMax=256: logs and events streams hold a thread each
MAX_BODY = 4 * 1024 * 1024             # a container definition; image and build bodies are streamed unread
RENEW, LOOK = 600, 60                  # seconds: how long this process runs at least, and how often it looks whether its libraries were replaced
RECHECK = 30                           # seconds between two looks whether a command's output is still read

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
EXEC = re.compile(r"/exec/([^/]+)/(start|json)")
CUT = ("what this command said was cut off, because the Docker guard was started anew: how it ended is not known, and what came of it is "
       "not whole")
# operations that reach into an existing container: checked against what that container is (Policy.target)
TARGETED_WRITE = re.compile(r"/containers/[^/]+/(start|restart|unpause|attach|exec|archive)")
TARGETED_READ = re.compile(r"^/containers/[^/]+/(archive|export)$")
REFUSED_ALWAYS = re.compile(r"^/(session|grpc|swarm|nodes|services|tasks|secrets|configs|plugins)\b")


class Denied(Exception):
    def __init__(self, msg: str = "", status: int = 403):
        super().__init__(msg)
        self.status = status


# ---------------------------------------------------------------------------- one reading of every checked body
# dockerd decodes request bodies with Go's encoding/json, which matches an object's keys to struct fields without
# regard to case ("hostconfig", "privileged" and "Privileged" are one field) and lets the last of two spellings win.
# A checker that reads the same bytes with Python's case-sensitive dict can be walked around by spelling a key in lower
# case (found in the 0.19 audit: `{"hostconfig": {"privileged": true, "binds": ["/:/h"]}}` passed 0.18.0's guard and
# dockerd created a privileged container with the host's / mounted). So the guard never forwards what the client sent:
# it folds every struct key to its one canonical spelling (refusing two spellings of one field, non-ASCII keys and
# fields it does not know that carry a value), checks that, and sends dockerd its own serialisation of it.
# Field lists: moby's api/types (container.Config, HostConfig and Resources, mount.Mount, network, volume, exec).
_RESOURCES = ("CpuShares Memory NanoCpus CgroupParent BlkioWeight BlkioWeightDevice BlkioDeviceReadBps "
              "BlkioDeviceWriteBps BlkioDeviceReadIOps BlkioDeviceWriteIOps CpuPeriod CpuQuota CpuRealtimePeriod "
              "CpuRealtimeRuntime CpusetCpus CpusetMems Devices DeviceCgroupRules DeviceRequests KernelMemory "
              "KernelMemoryTCP MemoryReservation MemorySwap MemorySwappiness OomKillDisable PidsLimit Ulimits CpuCount "
              "CpuPercent IOMaximumIOps IOMaximumBandwidth").split()
_MOUNT = {"Type": None, "Source": None, "Target": None, "ReadOnly": None, "Consistency": None,
          "BindOptions": {f: None for f in ("Propagation", "NonRecursive", "CreateMountpoint", "ReadOnlyNonRecursive",
                                            "ReadOnlyForceRecursive")},
          "VolumeOptions": {"NoCopy": None, "Labels": None, "Subpath": None,
                            "DriverConfig": {"Name": None, "Options": None}},
          "TmpfsOptions": {"SizeBytes": None, "Mode": None, "Options": None}}
_HOSTCONFIG = {**{f: None for f in (
    "Binds ContainerIDFile NetworkMode PortBindings AutoRemove VolumeDriver VolumesFrom ConsoleSize Annotations CapAdd "
    "CapDrop CgroupnsMode Dns DnsOptions DnsSearch ExtraHosts GroupAdd IpcMode Cgroup Links OomScoreAdj PidMode "
    "Privileged PublishAllPorts ReadonlyRootfs SecurityOpt StorageOpt Tmpfs UTSMode UsernsMode ShmSize Sysctls Runtime "
    "Isolation MaskedPaths ReadonlyPaths Init").split()}, **{f: None for f in _RESOURCES},
    "LogConfig": {"Type": None, "Config": None}, "RestartPolicy": {"Name": None, "MaximumRetryCount": None},
    "Mounts": [_MOUNT]}
_ENDPOINT = {f: None for f in ("IPAMConfig Links Aliases DriverOpts GwPriority MacAddress NetworkID EndpointID Gateway "
                               "IPAddress IPPrefixLen IPv6Gateway GlobalIPv6Address GlobalIPv6PrefixLen DNSNames").split()}
_HEALTH = {f: None for f in ("Test Interval Timeout StartPeriod StartInterval Retries").split()}
SCHEMAS = {
    "create": {**{f: None for f in (
        "Hostname Domainname User AttachStdin AttachStdout AttachStderr ExposedPorts Tty OpenStdin StdinOnce Env Cmd "
        "ArgsEscaped Image Volumes WorkingDir Entrypoint NetworkDisabled MacAddress OnBuild Labels StopSignal "
        "StopTimeout Shell").split()}, "Healthcheck": _HEALTH, "HostConfig": _HOSTCONFIG,
        "NetworkingConfig": {"EndpointsConfig": ("map", _ENDPOINT)}},
    "update": {**{f: None for f in _RESOURCES}, "RestartPolicy": {"Name": None, "MaximumRetryCount": None}},
    "exec": {f: None for f in ("User Privileged Tty ConsoleSize AttachStdin AttachStderr AttachStdout DetachKeys Env "
                               "WorkingDir Cmd Detach").split()},
    "volume": {f: None for f in ("Name Driver DriverOpts Labels ClusterVolumeSpec").split()},
    "network": {**{f: None for f in ("Name CheckDuplicate Driver Scope EnableIPv4 EnableIPv6 Internal Attachable "
                                     "Ingress ConfigOnly ConfigFrom Options Labels").split()},
                "IPAM": {"Driver": None, "Options": None, "Config": None}},
}


def _empty(v) -> bool:
    return v is None or v is False or v == 0 or v == "" or v == [] or v == {}


def canonical(obj, schema, where: str = "body"):
    """The object with every key spelled as dockerd's field is, or Denied. Maps (labels, sysctls, ...) keep their keys."""
    if isinstance(schema, tuple) and schema and schema[0] == "map":
        if obj is None:
            return None
        if not isinstance(obj, dict):
            raise Denied(f"{where} must be an object")
        return {k: canonical(v, schema[1], f"{where}.{k}") for k, v in obj.items()}
    if isinstance(schema, list):
        if obj is None:
            return None
        if not isinstance(obj, list):
            raise Denied(f"{where} must be a list")
        return [canonical(v, schema[0], f"{where}[]") for v in obj]
    if not isinstance(schema, dict):
        return obj
    if obj is None:
        return None
    if not isinstance(obj, dict):
        raise Denied(f"{where} must be an object")
    fold = {k.lower(): k for k in schema}
    out: dict = {}
    for k, v in obj.items():
        if not isinstance(k, str) or not k.isascii():
            raise Denied(f"{where}: key {str(k)[:40]!r} is refused (dockerd folds such spellings onto its fields)")
        name = fold.get(k.lower())
        if name is None:
            if _empty(v):
                continue                                 # an empty field dockerd may not know: nothing to forward
            raise Denied(f"{where}.{k[:60]} is not a field the guard knows: refused rather than passed unchecked")
        if name in out:
            raise Denied(f"{where}: {name} is spelled twice")
        out[name] = canonical(v, schema[name], f"{where}.{name}")
    return out


UNCHECKED = "unchecked"           # Guard.inspect: dockerd could not be asked (callers refuse)


class Quiet(Denied):
    """Refused like any other request, but not counted as an alarm: the routine probes of the platform's own tools.
    Docker Compose dials BuildKit's gRPC endpoint on every command (and some clients follow with HTTP/2 prior
    knowledge); counting those made Doctor raise a high finding on every server (release gate 0.18.0 r1). So is a request
    that never came to its end: a `docker` command that was killed or timed out asked for nothing. And one for a container
    that has just gone, or that dockerd could not be asked about while it starts (_missing, _unasked)."""


def _missing(what: str, name: str) -> Quiet:
    return Quiet(f"{what}: no such container: {name[:64]}", status=404)          # dockerd's own words: tools look for them


def _unasked(what: str) -> Quiet:
    return Quiet(f"{what} could not be checked: Docker did not answer", status=503)


class Policy:
    """The floor every request is held to. `bind_roots` are host directories a bind mount may come from."""

    def __init__(self, bind_roots=(), inspect=None, secret_roots=("/run/paas/secrets",)):
        self.bind_roots = tuple(sorted({os.path.normpath(r) for r in bind_roots if str(r).startswith("/") and
                                        os.path.normpath(r) != "/"}))
        # where the apps' secrets are rendered: a client other than root may not mount them
        self.secret_roots = tuple(sorted({os.path.normpath(r) for r in secret_roots if str(r).startswith("/")}))
        # the connecting process's uid (SO_PEERCRED), set by the guard for each connection: 0 is root's pctl (deploys,
        # release commands, jobs, backups); anything else (the console's broker) does not reach into an app's
        # container. The guard sets None when it cannot read it, which is held to the same as a client other than
        # root. A Policy made directly (pctl's own checks, the tests of the floor) is root's.
        self.peer_uid: int | None = 0
        self.inspect = inspect or (lambda kind, name: None)     # (kind, name) -> dict from dockerd, or None
        # what root's own scan of the images reads (imagescan.py): mounted for root alone, and only to be read
        self.scan_root = "/var/lib/paas-scan"
        self.lstat = os.lstat
        self.pinned: str | None = None      # the container id target() checked: what the request is sent for

    @classmethod
    def for_host(cls, conf: dict | None = None, inspect=None) -> "Policy":
        conf = conf if conf is not None else _platform_conf()
        p = conf.get("platform", {}) if isinstance(conf.get("platform"), dict) else {}
        run_dir = p.get("run_dir") or "/run/paas"
        state = p.get("state_dir") or "/var/lib/paas"
        # what pctl renders itself: materialised secrets (compose file secrets), the files of managed services
        # (Supabase-compatible stacks render their gateway, auth and TLS configuration under run_dir/svc/<name>; found
        # on a live server before its upgrade to 0.18.0) and the edge proxy's files and sockets
        roots = [f"{run_dir}/secrets", f"{run_dir}/svc", f"{run_dir}/caddy-admin", f"{state}/caddy", f"{state}/www",
                 "/run/paas-edge", "/var/log/paas-edge"]
        for g in (conf.get("host_dirs") or {}).values():
            if isinstance(g, dict) and isinstance(g.get("path"), str):
                roots.append(g["path"])
        roots += [r for r in (conf.get("docker_guard", {}) or {}).get("bind_roots", []) if isinstance(r, str)]
        return cls(roots, inspect, secret_roots=(f"{run_dir}/secrets",))

    # ------------------------------------------------------------------ the checks
    def allowed_path(self, src: str) -> bool:
        if not isinstance(src, str) or not src.startswith("/"):
            return False
        n = os.path.normpath(src)
        if n != src.rstrip("/") and n != src:
            return False                                  # "..", "//": spelled differently from what it names
        if not any(n == r or n.startswith(r + "/") for r in self.bind_roots):
            return False
        return self._no_links(n)

    def _for_the_scan(self, src: str, read_only: bool) -> bool:
        return self.root_peer() and read_only and src.startswith(self.scan_root + "/") and os.path.normpath(src) == src and self._no_links(src)

    def _no_links(self, path: str) -> bool:
        """The kernel follows symbolic links in a bind source, so a link under an allowed root (written there by
        whoever can write the root: the broker can write /run/paas and /var/lib/paas) would mount whatever it points
        at, the host's / included (0.19 audit, reproduced on Docker 29.9.3). Every existing component must be a real
        directory or file; a missing tail is created by dockerd as root."""
        cur = ""
        for part in path.strip("/").split("/"):
            cur += "/" + part
            try:
                st = self.lstat(cur)
            except FileNotFoundError:
                return True
            except OSError:
                return False
            if stat.S_ISLNK(st.st_mode):
                return False
        return True

    def check(self, method: str, path: str, query: dict, body):
        """Raise Denied with the reason, or return what may be forwarded: for a checked JSON body, its canonical form
        (see canonical()), which is what the guard sends dockerd instead of the client's bytes; None otherwise."""
        if REFUSED_ALWAYS.match(path) and method != "GET":
            kind = path.split('/')[1]
            raise (Quiet if kind in ("grpc", "session") else Denied)(f"{kind} is not available through the guard")
        if not self.root_peer():
            self.not_into_an_app(method, path, query)
        if method in ("GET", "HEAD") and TARGETED_READ.match(path):
            self.target(path.split("/")[2], f"{method} {path}")
            return None
        if method == "GET":
            if READ_ONLY.match(path) or path.startswith("/images/") or path.startswith("/distribution/"):
                return None
            raise Denied(f"GET {path} is not on the guard's list")
        rx = WRITE.get(method)
        if not rx or not rx.match(path):
            raise Denied(f"{method} {path} is not on the guard's list")
        if body is not None and not isinstance(body, dict):
            raise Denied("the request body must be a JSON object")
        if path == "/containers/create":
            body = canonical(body or {}, SCHEMAS["create"])
            self.container(body)
            if not self.root_peer():
                hc = body.get("HostConfig") or {}
                srcs = [str(b).split(":", 1)[0] for b in hc.get("Binds") or []]
                srcs += [str(m.get("Source") or "") for m in hc.get("Mounts") or [] if isinstance(m, dict)
                         and m.get("Type") == "bind"]
                if any(self.under_secrets(x) for x in srcs):
                    raise Denied("an app's secrets are mounted by root's pctl only: this client may not mount them "
                                 "(R11-58)")
            return body
        # what the request itself asks is refused before dockerd is asked about its target
        if re.fullmatch(r"/containers/[^/]+/start", path) and body not in (None, {}):
            raise Denied("start may not carry a host configuration")
        if re.fullmatch(r"/containers/[^/]+/exec", path):
            body = canonical(body or {}, SCHEMAS["exec"])
            if body.get("Privileged"):
                raise Denied("privileged exec is refused")
        if TARGETED_WRITE.fullmatch(path):
            self.target(path.split("/")[2], f"{method} {path}")
        if re.fullmatch(r"/containers/[^/]+/start", path):
            pass
        elif re.fullmatch(r"/containers/[^/]+/update", path):
            body = canonical(body or {}, SCHEMAS["update"])
            self.update(body)
            return body
        elif re.fullmatch(r"/containers/[^/]+/exec", path):
            return body
        elif path == "/volumes/create":
            body = canonical(body or {}, SCHEMAS["volume"])
            self.volume(body)
            return body
        elif path == "/networks/create":
            body = canonical(body or {}, SCHEMAS["network"])
            self.network(body)
            return body
        elif path == "/commit":
            self.target((query.get("container") or [""])[0], "commit")
        elif path == "/build":
            for k, v in query.items():
                if len(v) > 1:
                    raise Denied(f"build: {k} is given twice")
            nm = (query.get("networkmode") or [""])[0]
            if nm not in ("", "default", "bridge", "none"):
                raise Denied(f"builds may not use the {nm} network")
            if (query.get("remote") or [""])[0]:
                raise Denied("builds from a remote context are refused (dockerd would fetch it on the host's network)")
        elif path == "/images/create":
            src = (query.get("fromSrc") or [""])[0]
            if src not in ("", "-"):
                raise Denied("images/create may not fetch a URL (fromSrc); pull by name or load a file")
        return None

    # ------------------------------------------------------------------ what only root reaches
    def root_peer(self) -> bool:
        return self.peer_uid == 0

    def under_secrets(self, src: str) -> bool:
        n = os.path.normpath(src) if src.startswith("/") else ""
        return bool(n) and any(n == r or n.startswith(r + "/") for r in self.secret_roots)

    def holds_secrets(self, c: dict) -> bool:
        """An app's container (label paas.app), or any container that mounts what an app's secrets are rendered in."""
        if "paas.app" in ((c.get("Config") or {}).get("Labels") or {}):
            return True
        return any(isinstance(m, dict) and self.under_secrets(str(m.get("Source") or "")) for m in c.get("Mounts") or [])

    def not_into_an_app(self, method: str, path: str, query: dict) -> None:
        """A client other than root does not read an app's secret values through Docker: no exec, attach, copy in or
        out, export, logs or commit of an app's container (R4-1's residual: the console's broker, taken over, read any
        app's secrets with an exec). Root's pctl needs none of these on an app's container from the broker
        (its jobs, release commands and logs run in root's units); a service's container stays reachable (Bridge's
        reads of a database), and inspect answers with the environment's values hidden (Guard.relay_redacted)."""
        m = re.fullmatch(r"/containers/([^/]+)/(exec|attach|archive|export|logs|attach/ws)", path)
        name = m.group(1) if m else ((query.get("container") or [""])[0] if path == "/commit" and method == "POST"
                                     else None)
        if name is None:
            return
        what = f"{method} {path}"
        c = self.inspect("container", name)
        if c is None:
            raise _missing(what, name)
        if not isinstance(c, dict) or c is UNCHECKED:
            raise _unasked(f"{what}: container {name[:64]!r}")
        if self.holds_secrets(c):
            raise Denied(f"{what}: {name[:64]!r} is an app's container; only root's pctl reaches into it (its "
                         "secrets are the app's own, R11-58)")

    def target(self, name: str, what: str) -> None:
        """An operation on an existing container (start, exec, attach, copying files in or out, commit) is held to the
        same floor as creating it: a container made outside the policy (by hand, by another tool, before the guard)
        with the host's / or the Docker socket mounted, or privileged, would otherwise be a way around it."""
        if not name:
            raise Denied(f"{what}: no container named")
        c = self.inspect("container", name)
        if c is None:
            # 0.20 forwarded the request by name, and dockerd answered 404 itself; but a container of that name can
            # appear between the check and the forward. Nothing checked, nothing forwarded.
            raise _missing(what, name)
        if not isinstance(c, dict):
            raise _unasked(f"{what}: container {name[:64]!r}")
        if not re.fullmatch(r"[0-9a-f]{64}", str(c.get("Id") or "")):
            raise Denied(f"{what}: container {name[:64]!r} could not be checked: Docker gave no id for it")
        self.pinned = c["Id"]       # names can be swapped by another connection meanwhile; an id cannot
        hc = c.get("HostConfig") or {}
        why = None
        if hc.get("Privileged"):
            why = "is privileged"
        elif any(str(hc.get(k) or "") == "host" for k in NS_MODES if k != "CgroupnsMode"):
            why = "runs in a host namespace"      # (a cgroup namespace "host" is dockerd's own default on cgroup v1)
        elif {str(x).upper().removeprefix("CAP_") for x in hc.get("CapAdd") or []} - SAFE_CAPS:
            why = "holds extra capabilities"
        elif hc.get("Devices") or hc.get("DeviceRequests"):
            why = "has host devices"
        elif any(not SAFE_SECURITY_OPT.match(str(o)) for o in hc.get("SecurityOpt") or []):
            why = "runs with a relaxed security profile"
        elif str(hc.get("Runtime") or "") not in SAFE_RUNTIMES:
            why = "uses another runtime"
        if why is None:
            for m in c.get("Mounts") or []:
                if not isinstance(m, dict):
                    continue
                if m.get("Type") == "bind" and not self.allowed_path(str(m.get("Source") or "")) and \
                        not self._for_the_scan(str(m.get("Source") or ""), m.get("RW") is False):
                    why = f"mounts the host path {str(m.get('Source'))[:120]}"
                    break
                if m.get("Type") == "volume" and m.get("Name"):
                    try:
                        self._named_volume(str(m["Name"]))
                    except Denied as e:
                        why = f"mounts a volume outside the policy ({e})"
                        break
        if why:
            raise Denied(f"{what}: container {name[:64]!r} {why}, outside the policy: the guard does not reach into it")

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
        if str(hc.get("VolumeDriver") or "local") != "local":
            raise Denied(f"volume driver {hc.get('VolumeDriver')!r} is refused")
        if str(hc.get("Isolation") or "default") != "default":
            raise Denied(f"isolation {hc.get('Isolation')!r} is refused")
        if hc.get("Annotations"):
            raise Denied("runtime annotations are refused")
        cg = str(hc.get("Cgroup") or "")
        if cg:
            if not cg.startswith("container:"):
                raise Denied(f"Cgroup={cg[:40]} is refused")
            self._peer("Cgroup", cg.split(":", 1)[1])
        if isinstance(hc.get("OomScoreAdj"), int) and hc["OomScoreAdj"] < 0:
            raise Denied("a negative OomScoreAdj is refused (the host's own processes would be killed first)")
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
        """The docker command names every resource in each update, with nothing in those it leaves as they are."""
        for k in ("Devices", "DeviceRequests", "DeviceCgroupRules", "CgroupParent"):
            if b.pop(k, None):
                raise Denied(f"update of {k} is refused")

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
        if hc.get("Privileged") or any(str(hc.get(k) or "") == "host" for k in NS_MODES if k != "CgroupnsMode"):      # as in target(): dockerd's default there
            raise Denied(f"{key}: {name[:64]!r} runs with host namespaces or privileges")

    def _bind_string(self, spec: str) -> None:
        src, *rest = spec.split(":")
        if src.startswith("/"):
            if not self.allowed_path(src) and not self._for_the_scan(src, len(rest) == 2 and rest[1] == "ro"):
                raise Denied(f"host path {src[:120]} may not be mounted")
        else:
            self._named_volume(src)

    def _mount(self, m: dict) -> None:
        t = str(m.get("Type") or "volume")
        if t == "bind":
            if not self.allowed_path(str(m.get("Source") or "")) and not self._for_the_scan(str(m.get("Source") or ""), m.get("ReadOnly") is True):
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
        if v is UNCHECKED:
            raise _unasked(f"volume {name[:64]}")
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
        if kind == "tmpfs" and not dev.startswith("/") and "bind" not in o.split(","):
            return
        if "bind" in o.split(",") or kind in ("none", "") and dev:
            if not self.allowed_path(dev):
                raise Denied(f"{label} would mount host path {dev[:120] or '?'}")
            return
        raise Denied(f"{label}: driver options {sorted(opts)} are refused (only tmpfs or a granted directory)")


def _platform_conf() -> dict:
    path = Path(os.environ.get("PAAS_CONF", "/etc/paas/platform.toml"))
    try:
        return tomllib.loads(safefs.read_text(path))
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


def pin_target(target: str, cid: str) -> str:
    """The request target with the container it names replaced by the id the guard checked: in the path
    (/containers/NAME/...) or, for a commit, in the query (container=NAME). Everything else is kept as sent."""
    if not re.fullmatch(r"[0-9a-f]{64}", cid):
        raise Denied("internal: not a container id")
    u = urlsplit(target)
    parts = u.path.split("/")
    for i, seg in enumerate(parts[:-1]):
        if seg == "containers" and i + 1 < len(parts):
            parts[i + 1] = cid
            return urlunsplit(("", "", "/".join(parts), u.query, ""))
    q = parse_qs(u.query, keep_blank_values=True)
    if "container" in q:
        q["container"] = [cid]
        return urlunsplit(("", "", u.path, urlencode(q, doseq=True), ""))
    raise Denied("internal: the checked container is not named in the request")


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
            if len(self.buf) > limit:
                raise Denied("oversized request")
            if not self.fill():
                raise Quiet("the connection ended before the request did")
        i = self.buf.index(sep) + len(sep)
        out, self.buf = self.buf[:i], self.buf[i:]
        return out

    def exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            if not self.fill():
                raise Quiet("the connection ended before the request did")
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "DELETE"})
_BAD_HEAD = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\r(?!\n)|(?<!\r)\n")
_TARGET = re.compile(r"^/[\x21-\x7e]*$")


def parse_head(raw: bytes) -> tuple[str, str, str, list[tuple[str, str]]]:
    """Strict HTTP/1.1 request head. dockerd's Go parser ends a line at a bare LF; this one would have kept it inside a
    header's value and forwarded it, so a hidden `Transfer-Encoding` reached dockerd unseen (0.19 audit). Bare CR or
    LF, control characters, absolute or asterisk targets and fragments are refused rather than interpreted."""
    if raw.startswith(b"PRI * HTTP/2.0\r\n"):
        raise Quiet("HTTP/2 is not spoken here")
    if _BAD_HEAD.search(raw):
        raise Denied("malformed request head (bare CR or LF, or a control character)")
    lines = raw.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or parts[2] not in ("HTTP/1.1", "HTTP/1.0"):
        raise Denied("malformed request line")
    if parts[0] not in METHODS:
        raise Denied(f"method {parts[0][:12]!r} is refused")
    if not _TARGET.match(parts[1]) or "#" in parts[1]:
        raise Denied("malformed request target")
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
        self.execs: collections.OrderedDict[str, None] = collections.OrderedDict()     # whose output went through this process

    def cut_off(self, path: str) -> bool:
        """`docker exec` asks how its command ended once the output has. When that went through another guard, which was started anew
        meanwhile, dockerd says that the command still runs, and `docker exec` took that for an exit code of 0: half a dump was stored
        and called the night's backup (R14-331)."""
        at = EXEC.fullmatch(path)
        if at is None:
            return False
        with self._lock:
            if at[2] == "json":
                return at[1] not in self.execs
            self.execs[at[1]] = None
            while len(self.execs) > 4096:
                self.execs.popitem(last=False)
        return False

    def inspect(self, kind: str, name: str):
        """dockerd's view of a container or volume: a dict, None when it does not exist, UNCHECKED when it could
        not be asked (0.18.0 treated that like "does not exist", so a slow dockerd let a bind-backed volume pass)."""
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}", name):
            return None                                   # not a name dockerd can hold
        v = self.get({"container": f"/containers/{name}/json", "volume": f"/volumes/{name}"}[kind])
        return v if isinstance(v, dict) or v is None else UNCHECKED

    def get(self, path: str):
        """GET a JSON answer from dockerd itself: the value, None for 404, UNCHECKED for anything else."""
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
                    return UNCHECKED
        except OSError:
            return UNCHECKED
        finally:
            s.close()
        head, _, body = data.partition(b"\r\n\r\n")
        if head.startswith((b"HTTP/1.1 404", b"HTTP/1.0 404")):
            return None
        if not head.startswith(b"HTTP/1.1 200") and not head.startswith(b"HTTP/1.0 200"):
            return UNCHECKED
        if b"transfer-encoding: chunked" in head.lower():
            body = _dechunk(body)
        try:
            return json.loads(body)
        except ValueError:
            return UNCHECKED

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
            policy.peer_uid = peer_uid(client)
            canon = policy.check(method, path, query, body)
            if canon is not None:
                body_raw = json.dumps(canon, separators=(",", ":")).encode()
            if getattr(policy, "pinned", None):
                target = pin_target(target, policy.pinned)
        except Denied as e:
            self._refuse(client, method, path, str(e), status=getattr(e, "status", 403), record=not isinstance(e, Quiet))
            return
        if self.cut_off(path):
            self._refuse(client, method, path, CUT, status=410, record=False)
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
            elif method == "GET" and not policy.root_peer() and re.fullmatch(r"/containers/[^/]+/json", path):
                relay_redacted(up, client, policy)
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
        word = {400: "Bad Request", 403: "Forbidden", 404: "Not Found", 410: "Gone", 502: "Bad Gateway",
                503: "Service Unavailable"}[status]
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


def peer_uid(sock) -> int | None:
    """The uid of the process at the other end of a unix socket (SO_PEERCRED), or None when it cannot be read."""
    try:
        _pid, uid, _gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                                              struct.calcsize("3i")))
        return uid
    except (OSError, AttributeError, struct.error):
        return None


INSPECT_MAX = 8 * 1024 * 1024
HIDDEN = "(hidden by the docker guard)"


def redact_inspect(policy, obj):
    """A container's inspect, as a client other than root sees it: when it holds an app's secrets, every environment
    variable's value is hidden (an app may take its secrets as variables: secrets_env, inject = "env"), names kept."""
    if isinstance(obj, dict) and policy.holds_secrets(obj):
        cfg = obj.get("Config")
        if isinstance(cfg, dict) and isinstance(cfg.get("Env"), list):
            cfg["Env"] = [f"{str(e).split('=', 1)[0]}={HIDDEN}" for e in cfg["Env"]]
    return obj


def relay_redacted(up: socket.socket, client: socket.socket, policy) -> None:
    """Relay dockerd's answer to an inspect, rewritten by redact_inspect. Read whole (the request was sent
    with Connection: close), at most INSPECT_MAX."""
    up.settimeout(60)
    data = b""
    while len(data) <= INSPECT_MAX:
        chunk = up.recv(65536)
        if not chunk:
            break
        data += chunk
    head, sep, body = data.partition(b"\r\n\r\n")
    if len(data) > INSPECT_MAX or not sep:
        client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 33\r\n"
                       b"Connection: close\r\n\r\ninspect answer could not be read\n")
        return
    lines = head.split(b"\r\n")
    chunked = any(l.lower().startswith(b"transfer-encoding:") and b"chunked" in l.lower() for l in lines[1:])
    if chunked:
        body = _dechunk(body)
    if lines[0].split(b" ")[1:2] == [b"200"]:
        try:
            body = json.dumps(redact_inspect(policy, json.loads(body)), separators=(",", ":")).encode()
        except ValueError:
            body = b'{"message":"inspect answer could not be read"}'
    keep = [l for l in lines[1:] if not l.lower().startswith((b"content-length:", b"transfer-encoding:",
                                                                b"connection:"))]
    client.sendall(b"\r\n".join([lines[0], *keep, b"Content-Length: " + str(len(body)).encode(),
                                   b"Connection: close"]) + b"\r\n\r\n" + body)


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
    # until 0.25 the caller closed both sockets with `drain` still on its way to up.shutdown(): the kernel gives the number of
    # a closed socket to the next connection at once, and that one was cut off without an answer ("EOF", once in thousands
    # of requests on a busy server; a rollback failed on it)
    t.join(timeout=60)


def _left(s: socket.socket) -> bool:
    """Whether whoever had the other end has closed it. One that only sends nothing more has not."""
    look = select.poll()
    look.register(s, 0)
    return bool(look.poll(0))


def _pipe_both(client: socket.socket, up: socket.socket) -> None:
    client.settimeout(None)
    up.settimeout(None)

    def one(src, dst):
        with contextlib.suppress(OSError):
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    break
                dst.sendall(chunk)
        with contextlib.suppress(OSError):
            dst.shutdown(socket.SHUT_WR)

    t = threading.Thread(target=one, args=(up, client), daemon=True)
    t.start()
    one(client, up)
    # to its end, however long that takes. `docker exec` sends nothing, so this wait began with the command, and up to 0.26 it was for an hour:
    # a dump that took longer was cut off there, with an exit code of 0 (R14-331)
    while t.is_alive() and not _left(client):
        t.join(timeout=RECHECK)
    if t.is_alive():                             # nobody reads any more: dockerd hears of it, and the thread ends
        with contextlib.suppress(OSError):
            up.shutdown(socket.SHUT_RDWR)
        t.join(timeout=60)


# ---------------------------------------------------------------------------- refusals, Doctor, serving
def recorder(state_dir: Path):
    path = Path(state_dir) / STATS
    lock = threading.Lock()

    def record(method, path_, reason):
        with lock:
            try:                                   # the state tree: bounded, no FIFO
                data = safefs.load_json(path, 1 << 20)
                data = data if isinstance(data, dict) else {}
            except (OSError, ValueError, RecursionError):
                data = {}
            recent = [r for r in data.get("recent", []) if time.time() - float(r.get("t", 0)) < 7 * 86400][-49:]
            recent.append({"t": time.time(), "method": method, "path": path_[:120], "reason": reason[:300]})
            data = {"refused_total": int(data.get("refused_total", 0)) + 1, "recent": recent}
            try:
                safefs.replace_in_dir(path, json.dumps(data))
            except OSError:
                pass                               # a record lost never stops the guard answering
    return record


def stats(state_dir: Path) -> dict:
    try:
        return safefs.load_json((Path(state_dir) / STATS))
    except (OSError, ValueError):
        return {"refused_total": 0, "recent": []}


# what guards before 0.28 wrote down too: a container that had just gone, Docker that did not answer
_NO_ALARM = re.compile(r"(?:: no container '|could not be checked$)")


def findings(state_dir: Path, installed: bool, now: float | None = None) -> list[dict]:
    """Doctor: refusals in the last day mean that something tried to leave the policy."""
    now = now or time.time()
    out = []
    recent = [r for r in stats(state_dir).get("recent", []) if now - float(r.get("t", 0)) < 86400
              and not _NO_ALARM.search(str(r.get("reason")))]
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


def precheck(guard: "Guard", policy: "Policy") -> dict:
    """Before switching the guard on, or upgrading to a stricter one: which existing containers and volumes would it
    refuse to reach (start, exec, copy) or to re-create? An upgrade that skips this can leave a stack that worked
    unable to come back (0.18.0 and the Supabase files under run_dir/svc)."""
    rows = guard.get("/containers/json?all=1")
    if not isinstance(rows, list):
        raise Denied("dockerd could not be asked for its containers")
    out = []
    for r in rows:
        name = ((r.get("Names") or ["?"])[0]).lstrip("/")
        labels = r.get("Labels") or {}
        try:
            policy.target(name, "reach")
            why = None
        except Denied as e:
            why = str(e)
        if why:
            out.append({"container": name, "state": r.get("State"), "managed": any(k.startswith("paas.") for k in labels),
                        "compose_project": labels.get("com.docker.compose.project"), "refused": why})
    return {"checked": len(rows), "refused": out}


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


def outdated(maps: str = "/proc/self/maps") -> bool:
    """Whether a library of this process was replaced since it began, by an update of the system. needrestart, which Ubuntu Server has, would
    start such a service anew at once, whatever goes through it; the platform's are left to themselves (host/files/needrestart-paas.conf)."""
    try:
        with open(maps, encoding="utf-8", errors="replace") as f:
            return any(ln.endswith(" (deleted)\n") and (".so" in ln or "/bin/" in ln) for ln in f)
    except OSError:
        return False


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
    look = time.monotonic() + RENEW
    while True:
        try:
            c, _ = srv.accept()
        except socket.timeout:
            if guard.active == 0:                # a quiet second: the socket is systemd's, and the next request starts a new one
                if idle and time.time() - guard.last > idle:
                    return 0
                if fds and time.monotonic() > look:
                    look = time.monotonic() + LOOK
                    if outdated():
                        return 0
            continue
        except OSError:
            return 1
        guard.last = time.time()
        if guard.active >= MAX_CONNECTIONS:      # bounded: a flood is answered 503, never a crash of the guard
            with contextlib.suppress(OSError):
                c.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                c.close()
            continue
        try:
            threading.Thread(target=guard.handle, args=(c,), daemon=True).start()
        except RuntimeError:                     # no thread to spare (TasksMax): refuse this one, keep serving
            with contextlib.suppress(OSError):
                c.close()
