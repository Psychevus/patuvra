#!/usr/bin/env python3
"""Model checking of the deploy intent journal: pctl.deploy, recover, the watchdog and boot, driving the real code
(docs/architecture.md, "Deploys survive a crash"; docs/threat-model.md R10-6).

    python3 tools/model/deploy_model.py [--tree DIR] [--json] [--no-nested]

One environment serves release O. A deploy of release N is cut off before each of its effects in turn (every file it
writes, every container it starts, stops or removes, every configuration it gives the proxy), in every combination of:

  strategy     rolling (N starts beside O) or recreate (O is stopped first)
  N            good (healthy, answers 200), unhealthy (its health check fails), or answers 500 with no health check of
               its own (Docker calls it healthy; only the deploy's check through the proxy can tell)
  cut off by   kill (pctl dies; containers and files stay) or power (the host loses power: tmpfs and every container go)
  proxy        after a kill: running, stopped cleanly (no admin socket), or killed (a stale socket); after a power loss:
               it starts at boot, or it fails to start at boot once; and docker.service's `pctl secrets-restore`
               (before dockerd starts the containers that were running) restored the secret files, or failed
  then         after a kill: the watchdog's next pass, or the next reconcile (recover, then the deploy of N again
               unless N was marked failed); after a power loss: boot, run again when it fails if the tree's
               paas-boot.service says Restart=on-failure (as systemd would)
  nested       that first step is itself cut off before each of its effects, then runs again (--no-nested: not)

after which the proxy can start and the watchdog runs twice. Docker and the proxy are tables (containers with labels,
health, addresses and a secret file bind-mounted from tmpfs, which a power loss empties: Docker cannot start such a
container again until pctl writes the file, measured on Docker 29.9.3; the proxy's loaded configuration and its admin
socket, a real socket file); everything else is
the tree's own code on real files in a scratch directory. A cut-off is a BaseException, so no `except Exception` of the
code under test can swallow it. The model keeps what the code cannot see (does a release answer 200?) and checks:

  I1  after the watchdog has run, the edge serves the release active.json names, from that release's running
      containers, with a 200 (the journal's purpose: an interrupted deploy is finished or undone, never left half way)
  I2  active.json never names a release that did not pass the deploy's own gate (healthy containers AND a 200 through
      the edge from that release): missing evidence is not proof
  I3  after the watchdog has run, no deploy journal is left and only the active release's containers exist

A violation is reported with the first scenario that reaches it. Exit 1 when any invariant is violated.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--tree", default=str(Path(__file__).resolve().parents[2]))
ap.add_argument("--json", action="store_true")
ap.add_argument("--no-nested", action="store_true", help="do not cut off the first recovery step")
ap.add_argument("--effects", action="store_true", help="list the effects of an uninterrupted deploy and stop")
ARGS = ap.parse_args()
sys.path.insert(0, str(Path(ARGS.tree) / "pctl"))
os.environ.pop("PAAS_SANDBOXED", None)
os.environ.pop("PAAS_FAULT", None)
import pctl  # noqa: E402
import canary  # noqa: E402
import services  # noqa: E402

APP, ENV, HOST = "shop", "production", "shop.x.test"
UNIT = Path(ARGS.tree) / "host" / "systemd" / "paas-boot.service"
BOOT_RETRIED = "Restart=on-failure" in (UNIT.read_text() if UNIT.exists() else "")     # what systemd does after it
KEY = f"{APP}/{ENV}"
O, N = "a" * 64, "b" * 64


class Crash(BaseException):
    """pctl is cut off here (SIGKILL or power loss): nothing after this point runs."""


class Proxy:
    def __init__(self):
        self.running, self.config, self.can_start = True, None, True
        self.dirs_ok = True        # its tmpfs directories (admin socket, front door) exist and belong to its uid


class World:
    def __init__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="paas-deploy-model-"))
        conf = self.tmp / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp}/state"\nrun_dir = "{self.tmp}/run"\n'
                        f'repo_dir = "{self.tmp}/repo"\ndomain = "x.test"\nexec_dir = "{self.tmp}/exec"\n')
        self.ctx = pctl.Ctx(conf)
        self.ctx.event = lambda *a, **k: None
        self.containers: dict[str, dict] = {}
        self.specs: dict[str, dict] = {}            # Compose project -> release spec
        self.quality: dict[str, str] = {}           # release -> good | unhealthy | http500 (the model's truth)
        self.proxy = Proxy()
        self.serial = 0
        self.effects = 0
        self.crash_at: int | None = None
        self.trail: list[str] = []
        self._sock = None
        self.patch()

    # ------------------------------------------------------------ the code under test, with Docker and the edge faked
    def patch(self):
        w = self
        real_write, real_append, real_clear = pctl.write_atomic, pctl.append_jsonl, pctl.journal_clear

        def write_atomic(path, data, *a, **k):
            w.effect(f"write {Path(path).relative_to(w.tmp) if str(path).startswith(str(w.tmp)) else path}")
            return real_write(path, data, *a, **k)

        def append_jsonl(path, rec, *a, **k):
            w.effect(f"append {Path(path).name}")
            return real_append(path, rec, *a, **k)

        def journal_clear(ctx, app, env):
            w.effect("journal clear")
            return real_clear(ctx, app, env)

        class Conn:
            def __init__(self, path, timeout=10):
                self.status = 200

            def request(self, method, path, body=None, headers=None):
                w.effect("proxy load")
                if not w.proxy.running:
                    raise ConnectionRefusedError(111, "Connection refused")
                w.proxy.config = body.decode() if isinstance(body, bytes) else str(body)

            def getresponse(self):
                return self

            def read(self):
                return b""

            def close(self):
                pass

        pctl.write_atomic, pctl.append_jsonl, pctl.journal_clear = write_atomic, append_jsonl, journal_clear
        pctl.UnixHTTPConnection = Conn
        pctl.run = self.docker
        pctl.log = lambda *a, **k: None
        pctl.fault = lambda point: None
        if hasattr(pctl, "stored_release_problems"):   # the model's releases have made-up ids (checked: R11-18)
            pctl.stored_release_problems = lambda *a, **k: []
            pctl.id_of = lambda spec: spec["release"]
        pctl.time.sleep = lambda s: None
        pctl.fenced_now = lambda ctx, renew=None: None
        pctl.fence_registry = lambda ctx: None
        pctl.assess_risk = lambda ctx, spec, active_spec: {"level": "low", "score": 0, "reasons": []}
        def materialize_secrets(ctx, spec):     # each release has one secret file on tmpfs, as pctl writes it
            path = ctx.run / "secrets" / spec["project"] / "API_KEY"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("s3cret\n")
            return ["API_KEY"]
        pctl.materialize_secrets = materialize_secrets
        pctl.render_override = lambda ctx, spec: {}
        pctl.ensure_network = lambda *a, **k: None
        pctl.ensure_volume = lambda *a, **k: False
        pctl.boot_convergence = lambda ctx, wait=90: {}
        pctl.probe = self.probe
        pctl.edge_up = self.edge_up
        services.all_services = lambda ctx: []
        canary.tick = lambda p, ctx: []

        def load_release(ctx, app, env, rid):
            spec = pctl.read_json(ctx.release_dir(app, env, rid) / "spec.json")
            if not spec:
                raise pctl.PctlError(f"{app}/{env}: release {rid} not found")
            return {**spec, "violations": [], "_secrets_ct": b"age-encryption.org/v1 (the model's stand-in)"}
        pctl.load_release = load_release

    def effect(self, what: str) -> None:
        self.effects += 1
        if self.crash_at is not None and self.effects == self.crash_at:
            self.crash_at = None
            raise Crash(what)
        if self.crash_at is None and self.counting:
            self.trail.append(what)

    counting = False

    def socket_up(self):
        path = self.ctx.run / "caddy-admin" / "admin.sock"
        path.parent.mkdir(parents=True, exist_ok=True)
        if self._sock is None or not path.exists():
            with contextlib.suppress(FileNotFoundError):
                path.unlink()
            if self._sock:
                self._sock.close()
            self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._sock.bind(str(path))

    def proxy_start(self) -> bool:
        """After a power loss dockerd makes the proxy's missing tmpfs directories again as root, and the proxy (uid
        10100) cannot bind its sockets there: it starts only once edge_up has made them its own (measured)."""
        if not self.proxy.can_start or not self.proxy.dirs_ok:
            return False
        self.proxy.running = True
        cfg = self.ctx.state / "caddy" / "caddy.json"
        self.proxy.config = cfg.read_text() if cfg.exists() else None      # the proxy loads its file when it starts
        self.socket_up()
        return True

    def edge_up(self, ctx):
        self.effect("edge up")
        self.proxy.dirs_ok = True                        # edge_up makes its directories first, then starts it
        if not self.proxy_start():
            raise pctl.PctlError("the edge proxy did not start")
        pctl.publish_planes(ctx)

    def new_id(self) -> str:
        self.serial += 1
        return f"{self.serial:064x}"

    def secret_file(self, project: str) -> Path:
        return self.ctx.run / "secrets" / project / "API_KEY"

    def startable(self, c: dict) -> bool:
        """Docker cannot start a container whose bind-mounted file is gone (measured: Docker 29.9.3)."""
        return all(os.path.lexists(m["Source"]) for m in c["HostConfig"]["Mounts"])

    def compose_up(self, project: str, wait: bool) -> int:
        spec = self.specs.get(project)
        if spec is None:
            return 1
        rid = spec["release"]
        q = self.quality[rid]
        if not self.secret_file(project).exists():           # compose reads the secret's file at up
            return 1
        names = [f"{project}-{s}-1" for s in spec["compose"]["services"]]
        for name in names:
            c = next((c for c in self.containers.values() if c["Name"] == "/" + name), None)
            if c is None:
                self.serial += 1
                cid = f"{self.serial:064x}"
                c = self.containers[cid] = {
                    "Id": cid, "Name": "/" + name, "RestartCount": 0,
                    "Config": {"Labels": {"paas.managed": "true", "paas.app": APP, "paas.env": ENV, "paas.release": rid,
                                          "com.docker.compose.project": project}},
                    "NetworkSettings": {"Networks": {pctl.net_name(APP, ENV): {"IPAddress": f"10.9.0.{self.serial % 250 + 2}"}}},
                    "HostConfig": {"Mounts": [{"Type": "bind", "Source": str(self.secret_file(project)),
                                               "Target": "/run/secrets/API_KEY", "ReadOnly": True}]},
                    "State": {"Running": True, "Status": "running"}}
            c["State"] = self.running_state(rid)
        return 1 if wait and q == "unhealthy" else 0

    def running_state(self, rid: str) -> dict:
        q = self.quality[rid]
        return {"Running": True, "Status": "running",
                **({"Health": {"Status": "unhealthy" if q == "unhealthy" else "healthy"}} if q != "http500" else {})}

    def by_name(self, name: str) -> dict | None:
        return next((c for c in self.containers.values() if c["Name"].lstrip("/") == name or c["Id"] == name), None)

    def docker(self, cmd, check=True, **kw):
        def done(code=0, out="", err=""):
            if check and code:
                raise pctl.PctlError(f"{' '.join(cmd[:4])} failed: {err}")
            return subprocess.CompletedProcess(cmd, code, out, err)
        proxy_name = self.ctx.p["proxy_container"]
        if cmd[:2] == ["docker", "compose"]:
            project = cmd[cmd.index("-p") + 1]
            args = cmd[max(i for i, a in enumerate(cmd) if a.startswith("-f") or (i and cmd[i - 1] == "-f")) + 1:]
            if project == self.ctx.p["edge_project"]:
                if "up" in args:
                    self.effect("edge compose up")
                    return done(0 if self.proxy_start() else 1, err="proxy failed to start")
                return done()
            if args[:1] == ["up"]:
                self.effect(f"compose up {project[-12:]}")
                return done(self.compose_up(project, "--wait" in args), err="unhealthy")
            return done()                                           # pull, logs
        if cmd[:3] == ["docker", "image", "inspect"]:
            return done()
        if cmd[:2] == ["docker", "ps"]:
            want = [a.split("=", 1)[1] for a in cmd if a.startswith("label=")]
            ids = [cid for cid, c in self.containers.items()
                   if all(c["Config"]["Labels"].get(k) == v for k, v in (x.split("=", 1) for x in want))
                   and ("-a" in cmd or c["State"]["Running"])]
            return done(out="\n".join(ids))
        if cmd[:2] == ["docker", "inspect"]:
            if cmd[2:3] == ["-f"]:
                fmt, names = cmd[3], cmd[4:]
                if fmt == "{{.State.Running}}":
                    if names == [proxy_name]:
                        return done(out="true\n" if self.proxy.running else "false\n")
                    c = self.by_name(names[0])
                    return done(out=f"{str(c['State']['Running']).lower()}\n") if c else done(1, err="No such object")
                if fmt.startswith("{{range .Mounts}}"):
                    return done(out=f"{pctl.LIVE_MOUNT} /etc/caddy \n")
                if fmt.startswith("{{.Name}}"):
                    lines, missing = [], False
                    for n in names:
                        c = self.by_name(n)
                        if c:
                            lines.append(f"{c['Name']} {json.dumps(c['NetworkSettings']['Networks'])}")
                        else:
                            missing = True
                    return subprocess.CompletedProcess(cmd, 1 if missing else 0, "\n".join(lines) + "\n",
                                                       "Error: No such object" if missing else "")
                return done(1, err="unknown format")
            out = []
            for n in cmd[2:]:
                if n == proxy_name:
                    out.append({"Id": "proxy", "Name": "/" + proxy_name, "State": {"Running": self.proxy.running},
                                "NetworkSettings": {"Networks": {self.ctx.p["edge_network"]: {}}}})
                elif self.by_name(n):
                    out.append(json.loads(json.dumps(self.by_name(n))))
            return done(0 if out else 1, json.dumps(out), "" if out else "No such object")
        if cmd[:2] == ["docker", "stop"]:
            self.effect(f"stop {cmd[-1][-4:]}")
            c = self.by_name(cmd[-1])
            if c:
                c["State"] = {"Running": False, "Status": "exited"}
            return done()
        if cmd[:3] == ["docker", "rm", "-f"]:
            self.effect(f"rm {cmd[-1][-4:]}")
            c = self.by_name(cmd[-1])
            if c:
                self.containers.pop(c["Id"])
            return done()
        if cmd[:2] in (["docker", "restart"], ["docker", "start"]):
            self.effect(f"{cmd[1]} {cmd[-1][-4:]}")
            c = self.by_name(cmd[-1])
            if c and not self.startable(c):
                c["State"] = {"Running": False, "Status": "exited"}
                return done(1, err="bind source path does not exist")
            if c:
                c["State"]["Running"] = True
            return done()
        if cmd[:3] == ["docker", "network", "ls"]:
            return done()
        if cmd[:2] == ["docker", "network"]:
            return done()
        return done()

    # ------------------------------------------------------------ what a browser gets (the model's truth)
    def served(self) -> tuple[int, str, str | None]:
        """(status, release label the edge sends, release whose container answered)."""
        if not self.proxy.running or not self.proxy.config or HOST not in self.proxy.config:
            return 0, "", None
        live = self.ctx.state / "caddy" / "live"
        name = pctl.live_name(KEY)
        rel, up = pctl.read_text(live / f"{name}.rel"), pctl.read_text(live / f"{name}.up")
        if pctl.LIVE_MOUNT in self.proxy.config:
            if rel is None or up is None:
                return 502, "", None
        else:
            r = json.loads((self.ctx.state / "routes.json").read_text()).get(KEY) or {}
            rel, up = r.get("release", ""), r.get("upstream", "")
        target = pctl.upstreams(up)[0] if pctl.upstreams(up) else ""
        addr = target.rsplit(":", 1)[0]
        c = next((c for c in self.containers.values() if c["State"]["Running"] and (
            c["Name"].lstrip("/") == addr or
            any(n.get("IPAddress") == addr for n in c["NetworkSettings"]["Networks"].values()))), None)
        if c is None:
            return 502, rel.strip(), None
        crel = c["Config"]["Labels"]["paas.release"]
        return (200 if self.quality[crel] == "good" else 500), rel.strip(), crel

    def probe(self, ctx, host, path, timeout=5, gate=None, cookie=None):
        status, rel, _ = self.served()
        return status, rel

    # ------------------------------------------------------------ scenario plumbing
    def spec(self, rid: str, strategy: str) -> dict:
        project = f"{APP}-{ENV}-{rid[:12]}"
        s = {"app": APP, "env": ENV, "release": rid, "project": project,
             "compose": {"services": {"web": {"image": "registry.x.test/shop@sha256:" + rid}}},
             "env_config": {"hosts": [HOST], "strategy": strategy, "wait_timeout": 60, "drain_seconds": 0,
                            "egress": "open", "memory": "256m"},
             "meta": {"route_service": "web", "port": 8080, "health_path": "/", "backup_volumes": []},
             "violations": [], "_secrets_ct": None}
        self.specs[project] = s
        return s

    def save(self) -> dict:
        snap = self.tmp / "baseline"
        shutil.rmtree(snap, ignore_errors=True)
        snap.mkdir()
        for d in ("state", "run", "exec"):
            if (self.tmp / d).exists():
                shutil.copytree(self.tmp / d, snap / d, symlinks=True,
                                ignore=lambda p, names: [n for n in names if n == "admin.sock"])
        return {"containers": json.loads(json.dumps(self.containers)), "serial": self.serial,
                "proxy": (self.proxy.running, self.proxy.config)}

    def restore(self, base: dict) -> None:
        for d in ("state", "run", "exec"):
            shutil.rmtree(self.tmp / d, ignore_errors=True)
            if (self.tmp / "baseline" / d).exists():
                shutil.copytree(self.tmp / "baseline" / d, self.tmp / d, symlinks=True)
        self.containers = json.loads(json.dumps(base["containers"]))
        self.serial = base["serial"]
        self.proxy.running, self.proxy.config = base["proxy"]
        self.proxy.can_start, self.proxy.dirs_ok = True, True
        self._sock = None
        self.socket_up()
        self.effects, self.crash_at = 0, None

    def power_loss(self, restored: bool) -> None:
        """Power goes and comes back: tmpfs is empty; docker.service runs `pctl secrets-restore` before dockerd
        (ExecStartPre, a failure ignored: `restored` False); dockerd starts what was running (unless-stopped) where it
        can, the proxy excepted (proxy_start); then paas-boot."""
        was = [cid for cid, c in self.containers.items() if c["State"]["Running"]]
        for c in self.containers.values():
            c["State"] = {"Running": False, "Status": "exited"}
        self.proxy.running, self.proxy.config, self.proxy.dirs_ok = False, None, False
        for d in (self.ctx.run, self.tmp / "exec"):
            shutil.rmtree(d, ignore_errors=True)
        self._sock = None
        if restored:
            pctl.secrets_restore(self.ctx)
        for cid in was:
            c = self.containers[cid]
            if self.startable(c):
                c["State"] = self.running_state(c["Config"]["Labels"]["paas.release"])

    def proxy_stops(self, how: str) -> None:
        self.proxy.running = False
        if how == "down-clean":
            with contextlib.suppress(FileNotFoundError):
                (self.ctx.run / "caddy-admin" / "admin.sock").unlink()

    def journals(self) -> list[str]:
        base = self.ctx.state / "apps"
        return sorted(str(p.relative_to(base)) for p in base.glob(f"*/*/{pctl.JOURNAL}")) if base.is_dir() else []


def gate_ok(w: World) -> str | None:
    act = w.ctx.active(APP, ENV)
    if act and w.quality.get(act["release"]) != "good":
        return f"I2: active.json names {act['release'][:4]}, which answers {w.quality[act['release']]}"
    return None


def end_ok(w: World) -> str | None:
    act = w.ctx.active(APP, ENV)
    if not act:
        return "I1: no active release"
    status, rel, crel = w.served()
    if status != 200 or rel != act["release"] or crel != act["release"]:
        return (f"I1: the edge answers {status} labelled {rel[:4] or '-'} from {crel[:4] if crel else 'no container'}"
                f", active.json names {act['release'][:4]}")
    others = sorted({c["Config"]["Labels"]["paas.release"][:4] for c in w.containers.values()
                     if c["Config"]["Labels"]["paas.release"] != act["release"]})
    if w.journals() or others:
        return f"I3: journal {w.journals()} and containers of {others} left"
    return None


def step(w: World, name: str) -> None:
    ctx = w.ctx
    if name == "watchdog":
        pctl.watchdog(ctx)
    elif name == "reconcile":
        pctl.recover(ctx)
        if not (ctx.env_dir(APP, ENV) / "failed" / N).exists():
            with contextlib.suppress(pctl.PctlError):
                pctl.deploy(ctx, json.loads(json.dumps(w.specs[f"{APP}-{ENV}-{N[:12]}"])), source="model")
    elif name == "boot":
        try:
            pctl.boot(ctx)
        except pctl.PctlError:
            if not BOOT_RETRIED:
                return
            w.proxy.can_start = True                # systemd starts paas-boot again a minute later (Restart=)
            with contextlib.suppress(pctl.PctlError):
                pctl.boot(ctx)


def scenario(w: World, base: dict, strategy: str, k: int, kind: str, proxy: str, first: str,
             j: int | None) -> tuple[str | None, list[str]]:
    w.restore(base)
    trace = [f"strategy={strategy}", f"N={w.quality[N]}", f"cut off before effect {k}", kind, f"proxy {proxy}"]
    w.crash_at = k
    try:
        pctl.deploy(w.ctx, json.loads(json.dumps(w.specs[f"{APP}-{ENV}-{N[:12]}"])), source="model")
        return "model: the deploy was not cut off", trace
    except Crash as c:
        trace[2] += f" ({c})"
    except pctl.PctlError:
        return "model: the deploy failed before its cut-off", trace
    if kind == "power":
        w.power_loss(restored="restore-failed" not in proxy)
        w.proxy.can_start = not proxy.startswith("fails-once")
    elif proxy != "up":
        w.proxy_stops(proxy)
    bad = gate_ok(w)
    if bad:
        return bad, trace
    if j is not None:
        w.effects, w.crash_at = 0, j
        try:
            step(w, first)
            w.crash_at = None
            return None, trace + [f"{first} (not cut off at {j})"]          # shorter than j: nothing new
        except Crash as c:
            trace.append(f"{first} cut off before effect {j} ({c})")
            if kind == "power":
                w.power_loss(restored="restore-failed" not in proxy)
        bad = gate_ok(w)
        if bad:
            return bad, trace
    step(w, first)
    trace.append(first)
    bad = gate_ok(w)
    if bad:
        return bad, trace
    w.proxy.can_start = True
    for _ in range(2):
        step(w, "watchdog")
        bad = gate_ok(w)
        if bad:
            return bad, trace + ["watchdog"]
    trace.append("watchdog x2")
    return end_ok(w), trace


def count_effects(w: World, base: dict, fn) -> int:
    w.restore(base)
    w.effects, w.crash_at = 0, None
    with contextlib.suppress(pctl.PctlError):
        fn()
    return w.effects


def main() -> int:
    w = World()
    violations: dict[str, list[str]] = {}
    counts: dict[str, int] = {}
    runs = 0
    try:
        for strategy in ("rolling", "recreate"):
            for quality in ("good", "unhealthy", "http500"):
                w.__init__.__func__  # noqa: B018 - keep one world: the tree's module state is patched once
                shutil.rmtree(w.tmp / "state", ignore_errors=True)
                shutil.rmtree(w.tmp / "run", ignore_errors=True)
                shutil.rmtree(w.tmp / "exec", ignore_errors=True)
                w.containers, w.specs, w.quality = {}, {}, {O: "good", N: quality}
                w.proxy.running, w.proxy.config, w.proxy.can_start, w.proxy.dirs_ok = True, None, True, True
                w._sock = None
                w.socket_up()
                pctl.edge_up(w.ctx)
                pctl.deploy(w.ctx, w.spec(O, strategy), source="model")      # O serves, through the real deploy
                w.spec(N, strategy)
                assert end_ok(w) is None, end_ok(w)
                base = w.save()
                w.counting, w.trail = True, []
                total = count_effects(w, base, lambda: pctl.deploy(
                    w.ctx, json.loads(json.dumps(w.specs[f"{APP}-{ENV}-{N[:12]}"])), source="model"))
                w.counting = False
                if ARGS.effects:
                    print(f"{strategy} {quality}: " + "; ".join(f"{i} {e}" for i, e in enumerate(w.trail, 1)))
                    continue
                for k in range(1, total + 1):
                    for kind, proxies, firsts in (("kill", ("up", "down-clean", "down-stale"), ("watchdog", "reconcile")),
                                                  ("power", ("starts", "fails-once", "starts, restore-failed",
                                                             "fails-once, restore-failed"), ("boot",))):
                        for proxy in proxies:
                            for first in firsts:
                                js = [None] + ([] if ARGS.no_nested else list(range(1, 40)))
                                for j in js:
                                    runs += 1
                                    bad, trace = scenario(w, base, strategy, k, kind, proxy, first, j)
                                    if bad:                         # one example (the first) of each distinct outcome
                                        violations.setdefault(bad, trace)
                                        counts[bad] = counts.get(bad, 0) + 1
                                    if j is not None and trace and trace[-1].endswith("(not cut off at %d)" % j):
                                        break
    finally:
        if w._sock:
            w._sock.close()
        shutil.rmtree(w.tmp, ignore_errors=True)
    res = {"tree": ARGS.tree, "runs": runs, "nested": not ARGS.no_nested, "violations": violations,
           "violating_runs": counts}
    if ARGS.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"{runs} runs, nested cut-offs: {not ARGS.no_nested}")
        for bad, tr in sorted(violations.items()):
            print(f"VIOLATION {bad} ({counts[bad]} runs), first: " + " -> ".join(tr))
        if not violations:
            print("I1, I2 and I3 hold in every explored run")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
