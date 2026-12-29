#!/usr/bin/env python3
"""The console broker as its own user with no capability, on a real Docker daemon (A-BROKER-UID step 3b).

    sudo python3 tests/realistic/broker_user_e2e.py [--image REF] [--keep] [--report DIR]

Everything happens in a mount namespace of its own: /etc/paas there is a scratch directory; the state, run and build
trees are scratch directories that dockerd sees too. Root sets up a platform the way pctl does (platform.toml, the
host's and the integration store's age identities, a deploy key directory, one app deployed and running with a
secret, events, a console session) and `pctl broker-access apply` gives the user paas-broker its entries. The Docker
guard and host control listen on scratch sockets that the group paas-broker may open. Then one driver asks the broker
every GET Bridge makes and a few POSTs that write, twice:

  root      as the unit up to 0.22 ran it: root with its five capabilities, PAAS_SANDBOXED=1
  broker    as paas-broker: setpriv to its uid and gid, no supplementary group, an empty bounding set, no new
            privileges, under strace, which lists every access the kernel refused it

checks
  answers   every request gets the status root's run got, and no answer of the broker's says an error root's did not
  refused   the kernel refused the broker nothing but what it must not reach (HIDDEN below)
  hidden    as paas-broker, the host's age identity, the app's secret, the proxy's admin socket and the registry login
            cannot be opened, and a link the broker leaves is not followed by root's next read
  writes    what the broker wrote as paas-broker (a session, an event) root reads, and root's files there stay root's

What this does not show: the broker's unit itself (its mount view, its system call filter, the socket units' groups
on a real systemd): that is acceptance T35 and T39 on the gate VM. A request that ends in a root unit (a rollback, a
backup) reaches host control here but no systemd runs in this sandbox, so both runs get the same refusal.
"""
from __future__ import annotations

import argparse
import contextlib
import grp
import importlib.util
import json
import os
import pwd
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
USER = "paas-broker"
RESULTS: list[dict] = []
APP, ENV = "shop", "production"
# what the broker must not reach: the kernel refusing these is the point
HIDDEN = ("/etc/paas/keys/host.agekey", "/etc/paas/keys/restic.pass", "/etc/paas/keys/vault_sign",
          "/etc/paas/keys/state-signing", "/etc/paas/docker", "/etc/paas/backup.env", "/secrets/", "/caddy-admin",
          "/svc/",
          # the proxy's door: who may not enter its directory asks nothing there (edgekeep.heard)
          "/run/paas-edge",
          # root's own records: what the broker shows of them root leaves in the state tree (attention.tell_bridge)
          "/var/lib/paas-upgrades/", ".epoch.json", ".rehearsed.json")
# refusals that say nothing about the broker's reach: Python's byte-code cache of a checkout root imported first, the
# Docker CLI asking epoll about a regular file, and /root, which the broker's unit hides anyway (ProtectHome)
# a Go program's probe for pid file descriptors, and strace's own trace of a signal's return
NOISE = ("/__pycache__/", "epoll_ctl ", " /root/", "open_by_handle_at ", "rt_sigreturn ")


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1], default=str), flush=True)


def load_pctl(lib: Path):
    sys.path.insert(0, str(lib))
    spec_ = importlib.util.spec_from_file_location("pctl", lib / "pctl.py")
    mod = importlib.util.module_from_spec(spec_)
    sys.modules["pctl"] = mod
    spec_.loader.exec_module(mod)
    return mod


# ------------------------------------------------------------------------------------------------ the driver
def requests_() -> list[tuple[str, str, dict]]:
    q = {"app": APP, "env": ENV, "service": "web"}
    gets = ["/api/session", "/api/sessions", "/api/overview", "/api/deployments", "/api/app", "/api/diff",
            "/api/logs", "/api/build-log", "/api/events", "/api/guide", "/api/doctor", "/api/signals", "/api/traffic",
            "/api/metrics", "/api/jobs", "/api/canary", "/api/integrations", "/api/readiness", "/api/recovery",
            "/api/situation", "/api/domain", "/api/onboarding/progress", "/api/services", "/api/machine",
            "/api/catalog", "/api/app/settings", "/api/platform/settings", "/api/import/status", "/api/actions",
            "/api/ask/status", "/api/mcp", "/api/people", "/api/account"]
    out = [("GET", p, q) for p in gets]
    out += [("POST", "/api/preview-link", {"app": APP, "env": ENV}),
            ("POST", "/api/actions/dismiss", {"id": "0" * 16}),
            ("POST", "/api/rollback", {"app": APP, "env": ENV}),
            ("POST", "/api/sessions/revoke", {"id": "deadbeef"}),
            ("POST", "/api/integrations/disconnect", {"provider": "telegram", "confirm": "telegram"}),
            ("CALL", "crypto_posture", {})]
    return out


def drive(out: Path, token: str, lib: Path) -> int:
    """Run as root or as paas-broker: one JSON line per request, then what this identity could open."""
    os.umask(0o077)
    pctl = load_pctl(lib)
    import console
    import hostctl
    import intel
    hostctl.install_client()
    logs: list[str] = []
    real_log = pctl.log

    def log(level, msg, **kv):
        logs.append(f"{level}: {msg} {json.dumps(kv, default=str)[:300]}")
        return real_log(level, msg, **kv)
    pctl.log = log
    lines = []
    try:
        b = console.Broker(pctl, intel, {"127.0.0.1:7070"})
        lines.append({"init": "ok"})
    except Exception as e:                                       # the broker could not even start
        lines.append({"init": f"{type(e).__name__}: {e}"})
        out.write_text("\n".join(json.dumps(x) for x in lines) + "\n")
        return 1
    traces: list[str] = []

    def traced(f):
        def call(*a, **kw):
            try:
                return f(*a, **kw)
            except Exception:
                traces.append(traceback.format_exc(limit=12)[-1500:])
                raise
        return call
    for table in (b.GET, b.POST):
        for k, f in list(table.items()):
            if f is not None:
                table[k] = traced(f)
    for method, path, arg in requests_():
        logs.clear()
        traces.clear()
        h = {"Host": "127.0.0.1:7070", "Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        req = {"method": method, "path": path, "headers": h, "via": "loopback",
               "query": arg if method == "GET" else {}, "body": json.dumps(arg) if method == "POST" else ""}
        t0 = time.monotonic()
        try:
            if method == "CALL":                               # a function Bridge's remote MCP tools serve
                code, body = 200, json.dumps(getattr(pctl, path)(pctl.Ctx()), default=str)
            else:
                code, body = b.handle(req)
                body = body.decode(errors="replace")
        except Exception as e:
            code, body = 599, json.dumps({"error": f"{type(e).__name__}: {e}"})
            traces.append(traceback.format_exc(limit=12)[-1500:])
        lines.append({"method": method, "path": path, "code": code, "ms": int((time.monotonic() - t0) * 1000),
                      "body": body, "logs": list(logs), "traces": list(traces)})
    out.write_text("\n".join(json.dumps(x) for x in lines) + "\n")
    return 0


def probes(ctx_paths: dict) -> dict:
    """As whoever runs this: can each of these be opened?"""
    res = {}
    for name, path in ctx_paths.items():
        try:
            if name == "proxy-admin":
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(2)
                s.connect(path)
                s.close()
            else:
                with open(path, "rb") as f:
                    f.read(1)
            res[name] = "opened"
        except OSError as e:
            res[name] = e.strerror or type(e).__name__
    return res


# ------------------------------------------------------------------------------------------------ comparison
ERROR_WORDS = re.compile(r"Permission denied|EACCES|EPERM|PermissionError|not permitted|internal error|"
                         r"Errno 13|Errno 1\b|cannot read|unreadable", re.I)


def shape(v):
    if isinstance(v, dict):
        return {k: shape(x) for k, x in sorted(v.items())}
    if isinstance(v, list):
        return [shape(v[0])] if v else []
    return type(v).__name__


def same(a, b) -> bool:
    """Shapes alike; an empty list matches any list, None any value (the runs see each other's events)."""
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return not a or not b or same(a[0], b[0])
    return a == b or "NoneType" in (a, b)


def compare(root_lines: list[dict], user_lines: list[dict]) -> list[dict]:
    diffs = []
    for r, u in zip(root_lines[1:], user_lines[1:]):
        rb, ub = r["body"], u["body"]
        errs = sorted(set(ERROR_WORDS.findall(ub)) - set(ERROR_WORDS.findall(rb)))
        logs = [x for x in u["logs"] if x not in r["logs"]]
        d = {"path": f"{u['method']} {u['path']}", "root": r["code"], "broker": u["code"]}
        with contextlib.suppress(ValueError):
            rs, us = shape(json.loads(rb)), shape(json.loads(ub))
            if not same(rs, us):
                d["shape"] = {"root": json.dumps(rs)[:600], "broker": json.dumps(us)[:600]}
        if r["code"] != u["code"] or errs or logs or "shape" in d:
            diffs.append({**d, "errors": errs, "logs": logs[:4], "broker_body": ub[:600], "root_body": rb[:300],
                          "traces": u.get("traces", [])[:2], "root_traces": r.get("traces", [])[:2]})
    return diffs


VARYING = re.compile(r'"(ts|since|at|age|age_h|expires|created|ms|until|id|token|link|url|checked|recorded_at|'
                     r'last|when|t|uptime|load|free|used|avail|available|pct|percent|mem|memory|cpu|rss|bytes|seconds|'
                     r'minutes|hours|days)": ("[^"]*"|[-0-9.e]+|null)')


def content(body: str) -> str:
    """An answer without what differs between two runs a few seconds apart: times, counters, the events each run
    added (the other run's own events), ids."""
    try:
        v = json.loads(body)
    except ValueError:
        return body

    def strip(x):
        if isinstance(x, dict):
            return {k: strip(y) for k, y in x.items() if k not in ("events", "sessions", "recent", "last_events")}
        if isinstance(x, list):
            return [strip(y) for y in x]
        return x
    text = VARYING.sub(lambda m: f'"{m.group(1)}": 0', json.dumps(strip(v), sort_keys=True))
    return re.sub(r"\d+(\.\d+)?", "0", text)


def content_diffs(root_lines: list[dict], user_lines: list[dict]) -> list[dict]:
    out = []
    for r, u in zip(root_lines[1:], user_lines[1:]):
        if u["path"] in ("/api/events", "/api/sessions", "/api/integrations/disconnect"):
            continue                                  # each run sees the other's events; disconnect: checked below
        a, b = content(r["body"]), content(u["body"])
        if a != b:
            i = next((k for k in range(min(len(a), len(b))) if a[k] != b[k]), min(len(a), len(b)))
            out.append({"path": f"{u['method']} {u['path']}", "root": a[max(0, i - 120):i + 240],
                        "broker": b[max(0, i - 120):i + 240]})
    return out


def refused(strace_file: Path) -> list[str]:
    """Each syscall the kernel refused the broker with EACCES or EPERM, deduplicated by call and path."""
    seen, out = set(), []
    pat = re.compile(r'^(?:\[pid\s+\d+\]\s+|\d+\s+)?(\w+)\((.*)\)\s+=\s+-1\s+(EACCES|EPERM)')
    for line in strace_file.read_text(errors="replace").splitlines():
        m = pat.match(line)
        if not m:
            continue
        call, args, err = m.groups()
        path = (re.findall(r'"([^"]*)"', args) or [args[:80]])[0]
        key = (call, path, err)
        if key not in seen:
            seen.add(key)
            out.append(f"{call} {path} {err}")
    return out


# ------------------------------------------------------------------------------------------------ the platform
def serve_socket(target, path: Path, gid: int, **kw) -> threading.Thread:
    t = threading.Thread(target=target, kwargs={"path": str(path), **kw}, daemon=True)
    t.start()
    for _ in range(100):
        if path.is_socket():
            break
        time.sleep(0.05)
    os.chown(path, 0, gid)
    os.chmod(path, 0o660)
    return t


def state_repo(repo: Path) -> None:
    """The state repository root clones (pctl sync_repo): one signed-off commit with the app, under a 0700 git home,
    files and directories as root's umask (0077) leaves them."""
    old = os.umask(0o077)
    try:
        (repo / "apps" / APP).mkdir(parents=True)
        os.chmod(repo.parent, 0o700)
        src = ROOT / "examples" / "state" / "apps" / "other"
        (repo / "apps" / APP / "paas.toml").write_text((src / "paas.toml").read_text()
                                                        .replace('name = "other"', f'name = "{APP}"'))
        (repo / "apps" / APP / "compose.yaml").write_text((src / "compose.yaml").read_text())
        genv = {"PATH": "/usr/bin:/bin", "HOME": str(repo.parent), "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null"}
        for argv in (["init", "-q", "-b", "main"], ["add", "-A"],
                     ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "state"]):
            subprocess.run(["git", "-C", str(repo), *argv], check=True, env=genv, capture_output=True)
    finally:
        os.umask(old)


def standalone_repo(home: Path, src: Path) -> None:
    """A standalone server's own state repository as `pctl setup --apply` leaves it: a bare repository below a 0700
    /srv/git, root's umask, the branch root's clone follows."""
    old = os.umask(0o077)
    try:
        os.chmod(home, 0o700)
        genv = {"PATH": "/usr/bin:/bin", "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(home / "state.git")], check=True, env=genv)
        subprocess.run(["git", "-C", str(src), "push", "-q", str(home / "state.git"), "HEAD:main"], check=True, env=genv,
                       capture_output=True)
    finally:
        os.umask(old)


def intake_feed(feed: Path) -> None:
    """What root publishes for the image intake (autodeploy.publish_apps): root's, for the group paas-intake only."""
    with contextlib.suppress(KeyError):
        os.chown(feed, 0, grp.getgrnam("paas-intake").gr_gid)
    os.chmod(feed, 0o2750)
    (feed / "apps.json").write_text("{}\n")
    os.chmod(feed / "apps.json", 0o640)


def setup(tmp: Path, image: str, gid: int) -> tuple:
    etc = Path("/etc/paas")
    for d in ("keys/deploy", "keys/tunnel", "keys/users", "integrations", "services", "docker", "access"):
        (etc / d).mkdir(parents=True, exist_ok=True)
    os.chmod(etc, 0o755)
    os.chmod(etc / "keys", 0o711)
    (etc / "platform.toml").write_text(
        f'[platform]\nstate_dir = "/var/lib/paas"\nrun_dir = "{tmp}/run"\nbuild_dir = "{tmp}/build"\n'
        f'git_dir = "{tmp}/git"\nledger_dir = "{tmp}/ledger"\ndomain = "example.test"\nmemory_budget = "2g"\n'
        f'offsite_status = "{tmp}/offsite/status.json"\n'
        '[policy]\nallowed_registries = ["ghcr.io/", "mirror.gcr.io/"]\n')
    (etc / "allowed_signers").write_text("")
    (etc / "docker" / "config.json").write_text('{"auths": {"ghcr.io": {"auth": "cmVnaXN0cnk6dG9rZW4="}}}\n')
    (etc / "backup.env").write_text("RESTIC_REPOSITORY=s3:example\nAWS_SECRET_ACCESS_KEY=never-shown\n")
    (etc / "keys" / "restic.pass").write_text("restic-password\n")
    for f in (etc / "docker" / "config.json", etc / "backup.env", etc / "keys" / "restic.pass"):
        os.chmod(f, 0o600)
    for name in ("host.agekey", "integrations.agekey"):
        subprocess.run(["age-keygen", "-o", str(etc / "keys" / name)], check=True, capture_output=True)
        os.chmod(etc / "keys" / name, 0o400)
    recipient = subprocess.run(["age-keygen", "-y", str(etc / "keys" / "host.agekey")], check=True,
                               capture_output=True, text=True).stdout.strip()
    (etc / "keys" / "host.recipient").write_text(recipient + "\n")
    for d in ("run", "build/records", "build/logs"):
        (tmp / d).mkdir(parents=True, exist_ok=True)
    # root's own trees as an installed server has them (release gate 0.23.0 r1: Bridge answered 500 there, not here):
    # the git home with the state repository (0700, root's: R8-11) and the ledger's mirror (R10-2)
    state_repo(tmp / "git" / "repo")
    # and, as release gate 0.23.0 r2 found them on its installed server: a standalone server's own state repository
    # (the setup guide reads it) and the intake's feed (the deployments page): scratch trees bound over both paths
    standalone_repo(Path("/srv/git"), tmp / "git" / "repo")
    intake_feed(Path("/var/lib/paas-intake-feed"))
    (tmp / "ledger").mkdir(mode=0o700)
    (tmp / "offsite").mkdir(mode=0o700)                    # an add-on's: root's alone
    (tmp / "offsite" / "status.json").write_text(json.dumps({
        "state": "delivered", "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3600)),
        "bytes": 12345, "name": "vault-1.tar.age", "where": "Telegram"}))
    os.chmod(tmp / "offsite" / "status.json", 0o600)
    # an integration whose credential the broker removes (POST disconnect): made again before each run
    (etc / "keys" / "integrations.recipient").write_text(subprocess.run(
        ["age-keygen", "-y", str(etc / "keys" / "integrations.agekey")], check=True, capture_output=True,
        text=True).stdout)
    os.environ.pop("PAAS_SANDBOXED", None)
    pctl = load_pctl(ROOT / "pctl")
    ctx = pctl.Ctx()
    compose = {"services": {"web": {
        "image": image, "user": "10001:10001",
        "command": ["sh", "-c", "mkdir -p /tmp/www && echo ok > /tmp/www/index.html && exec httpd -f -p 8080 -h /tmp/www"],
        "healthcheck": {"test": ["CMD", "wget", "-q", "-O-", "http://127.0.0.1:8080/"], "interval": "5s",
                        "start_period": "30s", "start_interval": "1s", "retries": 3}}}}
    envc = {**pctl.ENV_DEFAULTS, "memory": "96m", "secrets_for": ["web"], "preview": False, "_env": ENV}
    meta = {"route_service": "web", "port": 8080, "health_path": "/", "backup_volumes": []}
    ct = subprocess.run(["age", "-r", recipient], input=f"PAAS_SCOPE={APP}/{ENV}\nAPI_KEY=k-123\n".encode(),
                        check=True, capture_output=True).stdout
    identity = {"render": pctl.RENDER_VERSION, "app": APP, "env": ENV, "compose": compose, "env_config": envc,
                "meta": meta, "secrets_sha256": pctl.sha256_hex(ct)}
    rid = pctl.sha256_hex(pctl.canonical(identity))
    spec = {**identity, "release": rid, "project": f"{APP}-{ENV}-{rid[:12]}", "_secrets_ct": ct}
    render = pctl.render_override

    def json_logs(ctx_, spec_):
        o = render(ctx_, spec_)
        for s in o["services"].values():
            s["logging"] = {"driver": "json-file"}
        return o
    pctl.render_override = json_logs
    subprocess.run(["docker", "network", "create", pctl.net_name(APP, ENV)], capture_output=True)
    pctl.materialize_secrets(ctx, spec)
    override = pctl.render_override(ctx, spec)
    pctl.persist_release(ctx, spec, override)
    up = subprocess.run(pctl.compose_cmd(spec["project"], pctl.stage_release(ctx, spec, override), "up", "-d",
                                         "--wait", "--wait-timeout", "60"), capture_output=True, text=True)
    if up.returncode:
        raise SystemExit(f"release did not start: {up.stderr[-400:]}")
    pctl.write_atomic(ctx.env_dir(APP, ENV) / "active.json",
                      json.dumps({"release": rid, "project": spec["project"], "since": pctl.iso(pctl.now() - 3600)}))
    pctl.append_jsonl(ctx.env_dir(APP, ENV) / "history.jsonl", {"release": rid, "result": "active"})
    ctx.event("deploy.done", app=APP, env=ENV, release=rid)
    (ctx.run / "caddy-admin").mkdir(mode=0o700, exist_ok=True)
    admin = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    admin.bind(str(ctx.run / "caddy-admin" / "admin.sock"))
    admin.listen(4)
    prepare(ctx)
    pctl.record_backup_facts(ctx)                       # the hourly audit's record (R10-5)
    import autodeploy
    if hasattr(autodeploy, "intake_facts"):             # root's autodeploy run, every minute (R11-24)
        pctl.write_atomic(autodeploy._dir(ctx) / "last_run.json", json.dumps(
            {"ts": pctl.iso(), "targets": [], **autodeploy.intake_facts(ctx, autodeploy.configs(pctl, ctx))}))
    import catalog
    for eid, e in catalog.entries().items():            # an image root fetched (the gate's host has one): its record
        if catalog.present(e):
            catalog._save(ctx, eid, {"state": "ready", "t": time.time(), "digest": e["digest"], "size": 0})
    import cryptoposture
    import wgaccess
    if hasattr(cryptoposture, "record_host"):           # metrics collect's (A-BROKER-UID step 3b)
        cryptoposture.record_host(ctx.state, pctl.write_atomic, time.time(), wgaccess.IFACE)
    import brokeraccess
    applied = brokeraccess.apply(ctx, gid)
    import console
    token = console.mint_token(ctx.run, "admin", 3600)
    import dockerguard
    import hostctl
    (tmp / "guard").mkdir(mode=0o750)
    (tmp / "hostctl").mkdir(mode=0o750)
    for d in (tmp / "guard", tmp / "hostctl"):
        os.chown(d, 0, gid)
    serve_socket(dockerguard.serve, tmp / "guard" / "docker.sock", gid, upstream="/var/run/docker.sock",
                 state_dir=ctx.state)
    import inspect
    kw = {"redact": pctl.journal_redactor(ctx)} if "redact" in inspect.signature(hostctl.serve).parameters else {}
    serve_socket(hostctl.serve, tmp / "hostctl" / "ctl.sock", gid, idle=0, **kw)
    secret_files = [str(p) for p in (ctx.run / "secrets").rglob("*") if p.is_file()]
    return pctl, ctx, spec, token, applied, secret_files, admin


INTEGRATION = "telegram"
OLD_CAPS = ("chown", "dac_override", "dac_read_search", "fowner", "kill")     # paas-console-broker.service up to 0.22


def prepare(ctx) -> Path:
    """Root, before each run: an integration connected the way Bridge leaves it (its encrypted credential in
    /etc/paas/integrations and its record in the state tree), for the run's disconnect to remove."""
    import integrations
    secret = integrations.SECRET_DIR / f"{INTEGRATION}.age"
    subprocess.run(["age", "-r", Path("/etc/paas/keys/integrations.recipient").read_text().strip(), "-o", str(secret)],
                   input=b'{"bot_token": "123:abc", "chat_id": "1"}', check=True)
    os.chmod(secret, 0o600)
    st = integrations.state_dir(ctx)
    st.mkdir(parents=True, exist_ok=True)
    (st / f"{INTEGRATION}.json").write_text(json.dumps({"provider": INTEGRATION, "connected_at": "2026-12-15T00:00:00Z",
                                                         "by": "owner", "public": {}}))
    import brokeraccess
    with contextlib.suppress(Exception):
        brokeraccess.apply(ctx, brokeraccess.gid())     # the new files' entries, as bootstrap leaves them
    return secret


def as_broker(uid: int, gid: int, *cmd: str) -> list[str]:
    return ["setpriv", f"--reuid={uid}", f"--regid={gid}", "--clear-groups", "--inh-caps=-all", "--bounding-set=-all",
            "--no-new-privs", *cmd]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default="mirror.gcr.io/library/busybox:1.37")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--report", type=Path)
    ap.add_argument("--drive", type=Path)
    ap.add_argument("--token")
    ap.add_argument("--probe")
    a = ap.parse_args()
    if a.drive:
        return drive(a.drive, a.token, ROOT / "pctl")
    if a.probe:
        print(json.dumps(probes(json.loads(a.probe))))
        return 0
    if os.geteuid() != 0:
        print("needs root (it makes the user paas-broker's world and then becomes that user)", file=sys.stderr)
        return 2
    if os.environ.get("PAAS_BROKER_E2E_NS") != "1":
        # The test binds its own scratch trees over /etc/paas and /var/lib/paas, in a mount namespace of its own,
        # so an installed platform's trees (the release gate runs it on one) are neither read nor changed. A mount
        # point must exist: where there is no /etc/paas it makes one and removes it afterwards.
        made = not Path("/etc/paas").exists()
        if made:
            Path("/etc/paas").mkdir()
        try:
            return subprocess.run(["unshare", "-m", "--propagation", "private", sys.executable, "-I", __file__,
                                   *sys.argv[1:]], env={**os.environ, "PAAS_BROKER_E2E_NS": "1"}).returncode
        finally:
            if made:
                with contextlib.suppress(OSError):
                    Path("/etc/paas").rmdir()
    try:
        pw = pwd.getpwnam(USER)
        gid = grp.getgrnam(USER).gr_gid
    except KeyError:
        print(f"no user {USER}: useradd --system --no-create-home --shell /usr/sbin/nologin {USER}", file=sys.stderr)
        return 2
    uid = pw.pw_uid
    if subprocess.run(["docker", "image", "inspect", a.image], capture_output=True).returncode:
        subprocess.run(["docker", "pull", "-q", a.image], check=True)
    names = json.loads(subprocess.run(["docker", "image", "inspect", a.image, "--format", "{{json .RepoDigests}}"],
                                      capture_output=True, text=True, check=True).stdout)
    image = next(n for n in names if n.startswith(re.split("[:@]", a.image)[0] + "@"))       # not the name that an import gave it in the server's own registry
    tmp = Path(tempfile.mkdtemp(prefix="paas-broker-user-", dir="/var/tmp"))
    os.chmod(tmp, 0o711)
    etc_scratch = tmp / "etc"
    etc_scratch.mkdir()
    subprocess.run(["mount", "--bind", str(etc_scratch), "/etc/paas"], check=True)
    # the state tree where the platform keeps it (pctl names /var/lib/paas in a few places of its own); dockerd binds
    # nothing from it for this app, so only this namespace needs to see it there (the run tree, which it binds the
    # app's secret from, stays a scratch directory both see)
    (tmp / "state").mkdir()
    made_state = not Path("/var/lib/paas").exists()
    if made_state:
        Path("/var/lib/paas").mkdir()
    subprocess.run(["mount", "--bind", str(tmp / "state"), "/var/lib/paas"], check=True)
    # root's other trees the broker meets on an installed server (release gate 0.23.0 r2): scratch ones, bound over
    # the real paths; a missing mount point is made and removed afterwards
    made_more, bound = [], []
    for target, name in ((Path("/srv/git"), "srv-git"), (Path("/var/lib/paas-intake-feed"), "intake-feed")):
        (tmp / name).mkdir()
        for d in reversed([target, *target.parents]):
            if not d.exists():
                d.mkdir()
                made_more.append(d)
        subprocess.run(["mount", "--bind", str(tmp / name), str(target)], check=True)
        bound.append(str(target))
    report = a.report or tmp / "report"
    report.mkdir(parents=True, exist_ok=True)
    pctl = spec = None
    try:
        pctl, ctx, spec, token, applied, secret_files, _admin = setup(tmp, image, gid)
        check("setup", applied.get("applied") and not applied.get("unsupported"), applied=applied,
              secrets=len(secret_files))
        missing = __import__("brokeraccess").check(ctx, gid)
        check("access", not missing, missing=missing[:10])
        env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
               "PAAS_SANDBOXED": "1", "PAAS_HOSTCTL": str(tmp / "hostctl" / "ctl.sock"),
               "DOCKER_HOST": f"unix://{tmp / 'guard' / 'docker.sock'}", "PYTHONDONTWRITEBYTECODE": "1",
               "TZ": "UTC"}
        driver = [sys.executable, "-I", __file__, "--token", token]
        # root with the 0.22 unit's bounding set: what the broker could do up to this step
        subprocess.run(["setpriv", "--bounding-set=-all," + ",".join(f"+{c}" for c in OLD_CAPS), *driver, "--drive",
                        str(report / "root.jsonl")], env={**env, "HOME": "/root"}, check=True, timeout=600)
        os.chown(report, uid, gid)
        secret = prepare(ctx)
        st = subprocess.run(["strace", "-f", "-qq", "-o", str(report / "strace.txt"), "-e", "status=failed",
                             *as_broker(uid, gid, *driver, "--drive", str(report / "broker.jsonl"))],
                            env={**env, "HOME": "/nonexistent"}, timeout=900, capture_output=True, text=True)
        (report / "broker.stderr").write_text(st.stderr)
        root_lines = [json.loads(x) for x in (report / "root.jsonl").read_text().splitlines()]
        user_lines = [json.loads(x) for x in (report / "broker.jsonl").read_text().splitlines()] \
            if (report / "broker.jsonl").exists() else [{"init": "no output"}]
        check("starts", user_lines[0].get("init") == "ok", init=user_lines[0].get("init"))
        diffs = compare(root_lines, user_lines)
        (report / "diffs.json").write_text(json.dumps(diffs, indent=1))
        check("answers", not diffs, differ=[d["path"] for d in diffs])
        cdiffs = content_diffs(root_lines, user_lines)
        (report / "content.json").write_text(json.dumps(cdiffs, indent=1))
        check("content", not cdiffs, differ=cdiffs[:6])       # both sides: the report directory is gone when it ends
        denied = refused(report / "strace.txt")
        (report / "refused.txt").write_text("\n".join(denied) + "\n")
        unexpected = [x for x in denied if not any(h in x for h in HIDDEN + NOISE)]
        check("refused", not unexpected, unexpected=unexpected[:40], total=len(denied))
        targets = {"host-key": "/etc/paas/keys/host.agekey", "registry-login": "/etc/paas/docker/config.json",
                   "backup-env": "/etc/paas/backup.env", "app-secret": secret_files[0] if secret_files else "/none",
                   "proxy-admin": str(ctx.run / "caddy-admin" / "admin.sock"),
                   "store-key": "/etc/paas/keys/integrations.agekey", "events": str(ctx.state / "events.jsonl")}
        pr = subprocess.run(as_broker(uid, gid, sys.executable, "-I", __file__, "--probe", json.dumps(targets)),
                            env=env, capture_output=True, text=True, timeout=60)
        got = json.loads(pr.stdout or "{}")
        want_open = {"store-key", "events"}
        check("hidden", all((got.get(k) == "opened") == (k in want_open) for k in targets), probes=got)
        tokens = json.loads(Path(ctx.run / "console" / "tokens.json").read_text())
        st_tok = os.stat(ctx.run / "console" / "tokens.json")
        last = [json.loads(x) for x in (ctx.state / "events.jsonl").read_text().splitlines() if x.strip()][-3:]
        disc = next((x for x in user_lines[1:] if x.get("path") == "/api/integrations/disconnect"), {})
        check("writes", bool(tokens) and st_tok.st_uid in (0, uid) and disc.get("code") == 200 and not secret.exists(),
              tokens=len(tokens), owner=st_tok.st_uid, last_events=[e.get("event") for e in last],
              disconnect=disc.get("code"), credential_left=secret.exists())
    finally:
        if spec and not a.keep:
            ids = subprocess.run(["docker", "ps", "-aq", "--filter", f"label=paas.app={APP}"], capture_output=True,
                                 text=True).stdout.split()
            if ids:
                subprocess.run(["docker", "rm", "-f", *ids], capture_output=True)
            subprocess.run(["docker", "network", "rm", f"{spec['project']}_default", pctl.net_name(APP, ENV)],
                           capture_output=True)
        for m in (*reversed(bound), "/var/lib/paas", "/etc/paas"):
            subprocess.run(["umount", m], capture_output=True)
        for d in reversed(made_more):
            with contextlib.suppress(OSError):
                d.rmdir()
        if made_state:
            with contextlib.suppress(OSError):
                Path("/var/lib/paas").rmdir()
        if not a.keep and not a.report:
            shutil.rmtree(tmp, ignore_errors=True)
    failed = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"summary": f"{len(RESULTS) - len(failed)}/{len(RESULTS)} passed", "failed": failed,
                      "report": str(report)}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
