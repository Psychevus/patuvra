"""Backward rehearsal: does the release that serves still give the right answers on data the next one has touched? (design 3)

A fingerprint sees a schema and a declaration is a promise; neither shows that going back works. Here it is tried, on a copy:

    the serving release answers some requests     what is true today; asked again after a restart: what differs by itself is left out
    the new release starts on the same copy       its release command and its own start-up change the data as they will for real
    the serving release starts again on it        and answers the same requests

    [rehearsal]                       in paas.toml, optional
    paths = ["/", "/account/demo"]    requests with stable answers, without a sign-in; the health path and "/" when not said
    ignore = ["$.generated_at"]       values of a JSON answer that say nothing about the data
    before_deploy = true              a deploy rehearses first, and one that fails it waits for a person

The copies are the environment's volumes (SQLite files by SQLite's own backup) and its databases in PostgreSQL, MariaDB and Valkey
services, poured into engines of the rehearsal's own. Everything runs in a network without a way out, under the label
paas.rehearsal, with the memory limits of the release; nothing of production is written to. What a kill leaves goes with the
next `pctl gc` (sweep).

Verdicts: "unsafe" (an answer changed, or the serving release no longer starts), "safe" for the requests that could be
compared, never more, and "unknown" with the reason (it does not start without the outside, say). Root keeps them beside the
release-command ledger: APP/ENV.rehearsed.json. "Unsafe" counts as a changed database for every way back (judge); "safe"
loosens nothing.
"""
from __future__ import annotations

import collections
import contextlib
import copy
import fcntl
import http.client
import json
import os
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path

import comeup
import composefile
import livecopy
import making
import mariadb
import newvolumes
import objectstore

LABEL = "paas.rehearsal"
PREFIX = "paas_rehearsal_"            # "_" is in no app name, so no release's project is called this
KEYS = {"paths", "ignore", "before_deploy"}
PATH = re.compile(r"^/[!-~]{0,299}\Z")
POINTER = re.compile(r"^\$(?:\.[A-Za-z0-9_-]{1,64}|\[(?:\*|[0-9]{1,5})\]){1,12}\Z")
BODY = 256 * 1024                     # of an answer; what is longer is compared up to here
KEPT = 20                             # verdicts for each environment
ENGINE_MB = {"postgres": 512, "mariadb": 512, "valkey": 256, "s3": 128}
ROOM = 1.25                           # free memory needed, for each byte the rehearsal may use
WITHIN = 900                          # seconds for one that a deploy waits for


# ---------------------------------------------------------------------------------------------------- the declaration
def check_declaration(paas: dict) -> tuple[dict | None, list[str]]:
    """paas.toml [rehearsal] -> (settings, violations); None when there is no table (release ids unchanged)."""
    raw = paas.get("rehearsal")
    if raw is None:
        return None, []
    if not isinstance(raw, dict) or not set(raw) <= KEYS:
        return None, ["rehearsal: a [rehearsal] table with paths, ignore and before_deploy"]
    paths, ignore, first = raw.get("paths", []), raw.get("ignore", []), raw.get("before_deploy", False)
    if not isinstance(paths, list) or len(paths) > 20 or not all(isinstance(x, str) and PATH.match(x) for x in paths):
        return None, ['rehearsal: paths is a list of up to 20 paths such as "/api/totals"']
    if not isinstance(ignore, list) or len(ignore) > 50 or not all(isinstance(x, str) and POINTER.match(x) for x in ignore):
        return None, ['rehearsal: ignore is a list of places in a JSON answer such as "$.items[*].age"']
    if not isinstance(first, bool):
        return None, ["rehearsal: before_deploy is true or false"]
    return {"paths": list(dict.fromkeys(paths)), "ignore": ignore, "before_deploy": first}, []


def settings(spec: dict) -> dict:
    d = (spec.get("meta") or {}).get("rehearsal") or {}
    paths = d.get("paths") or list(dict.fromkeys([spec["meta"].get("health_path") or "/", "/"]))
    return {"paths": paths, "ignore": d.get("ignore") or [], "before_deploy": bool(d.get("before_deploy")), "declared": bool(d.get("paths"))}


# ------------------------------------------------------------------------------------------------------- the comparison
def flat(value, at: str = "$") -> dict[str, object]:
    """A JSON value as {place: leaf}, the places written as `ignore` writes them."""
    if isinstance(value, dict) and value:
        return {k: v for key, x in value.items() for k, v in flat(x, f"{at}.{key}").items()}
    if isinstance(value, list) and value:
        return {k: v for i, x in enumerate(value) for k, v in flat(x, f"{at}[{i}]").items()}
    return {at: value}


def _ignored(place: str, ignore: list[str]) -> bool:
    return any(re.match(re.escape(x).replace(r"\[\*\]", r"\[[0-9]+\]") + r"(?=[.\[]|\Z)", place) for x in ignore)


def _json(answer: dict):
    try:
        got = json.loads(answer.get("body") or "")
    except ValueError:
        return None
    return got if isinstance(got, (dict, list)) else None


def compare(today: dict, again: dict, after: dict, ignore: list[str]) -> dict:
    """One request's three answers -> {"compared": bool, "why"} or {"compared": True, "same": bool, "today", "after", "part": bool}.
    `today` and `again` are the serving release before and after a restart: what differs between those two says nothing."""
    if today.get("status") != again.get("status") or not 200 <= int(today.get("status") or 0) < 300:
        return {"compared": False, "why": today.get("error") or (f"answers {today['status']} today" if today.get("status") == again.get("status") else
                                                                 f"answers {today.get('status')} and {again.get('status')} today")}
    if after.get("status") != today["status"]:
        return {"compared": True, "same": False, "today": str(today["status"]), "after": str(after.get("status") or after.get("error"))}
    a, b, c = _json(today), _json(again), _json(after)
    if a is not None and b is not None:
        if c is None:
            return {"compared": True, "same": False, "today": "JSON", "after": short(after.get("body") or "")}
        fa, fb, fc = ({k: v for k, v in flat(x).items() if not _ignored(k, ignore)} for x in (a, b, c))
        moving = {k for k in {*fa, *fb} if k not in fa or k not in fb or fa[k] != fb[k]}
        stay = {k: v for k, v in fa.items() if k not in moving}
        if not stay:
            return {"compared": False, "why": "every value of the answer changes from one request to the next"}
        bad = next((k for k in [*stay, *(k for k in fc if k not in fa and k not in moving)] if k not in fc or k not in stay or stay[k] != fc[k]), None)
        if bad is None:
            return {"compared": True, "same": True, "part": bool(moving)}
        return {"compared": True, "same": False, "at": bad, "today": short(json.dumps(stay[bad]) if bad in stay else "nothing"),
                "after": short(json.dumps(fc[bad]) if bad in fc else "nothing")}
    la, lb, lc = ((x.get("body") or "").splitlines() for x in (today, again, after))
    if la == lb:
        n = next((i for i in range(max(len(la), len(lc))) if la[i:i + 1] != lc[i:i + 1]), None)
        if n is None:
            return {"compared": True, "same": True}
        return {"compared": True, "same": False, "at": f"line {n + 1}", "today": short("".join(la[n:n + 1])), "after": short("".join(lc[n:n + 1]))}
    both = collections.Counter(la) & collections.Counter(lb)      # lines that stay; others move by themselves
    if not any(x.strip() for x in both):
        return {"compared": False, "why": "every line of the answer changes from one request to the next"}
    gone = next(iter((both - collections.Counter(lc)).elements()), None)
    return {"compared": True, "same": gone is None, "part": True, **({} if gone is None else {"today": short(gone), "after": "that line is gone"})}


def short(text: str, n: int = 160) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[:n - 1] + "…"


def verdict(rows: list[dict]) -> str:
    done = [r for r in rows if r["compared"]]
    return "unsafe" if any(not r["same"] for r in done) else "safe" if done else "unknown"


# -------------------------------------------------------------------------------------------------- what is remembered
def path(ctx, app: str, env: str) -> Path:
    import jobs
    return jobs.mirror_dir(ctx) / app / f"{env}.rehearsed.json"


def load(ctx, app: str, env: str) -> list[dict]:
    """The verdicts, newest first. Those that cannot be read held something back, perhaps: see `lost`."""
    try:
        import safefs
        got = (safefs.record(path(ctx, app, env)) or {}).get("runs")
    except (OSError, ValueError):
        return []
    return [r for r in got if isinstance(r, dict)] if isinstance(got, list) else []


def lost(ctx, app: str, env: str) -> bool:
    """They are there and cannot be read: until 0.26 that was "never tried"."""
    import safefs
    try:
        return not isinstance((safefs.record(path(ctx, app, env)) or {"runs": []}).get("runs"), list)
    except (OSError, ValueError):
        return True


def _begun(ctx) -> Path:
    """Here while a rehearsal runs, and after one that was killed."""
    import jobs
    return jobs.mirror_dir(ctx) / "rehearsal-begun.json"


def _keep(p, ctx, res: dict) -> None:
    import jobs
    app, env = res["app"], res["env"]
    jobs._own_dir(jobs.mirror_dir(ctx))
    jobs._own_dir(jobs.mirror_dir(ctx) / app)
    if lost(ctx, app, env):
        import setaside
        setaside.away(p, ctx, path(ctx, app, env), "what was tried before cannot be read")
    p.write_atomic(path(ctx, app, env), json.dumps({"runs": [res, *load(ctx, app, env)][:KEPT]}, sort_keys=True), mode=0o600)


def last(ctx, app: str, env: str, release: str, against: str) -> dict | None:
    return next((r for r in load(ctx, app, env) if (r.get("release"), r.get("against")) == (release, against)), None)


def said(r: dict) -> str:
    """A verdict in one sentence, without what the app answered: it goes into events, approvals and notifications, and an
    answer is the app's data. `pctl rehearse` and its --list show that (human)."""
    old, new = str(r.get("against"))[:12], str(r.get("release"))[:12]
    if r["verdict"] == "unsafe":
        differ = [str(d.get("path")) for d in r.get("differences") or []]
        what = f"another answer to {', '.join(differ[:3])}{' and more' if len(differ) > 3 else ''}" if differ else r.get("why") or "it does not start any more"
        return f"rehearsed on a copy {r.get('ts')}: after {new}, release {old} no longer answers as before ({what})"
    if r["verdict"] == "safe":
        return f"rehearsed on a copy {r.get('ts')}: after {new}, release {old} answers {r.get('compared')} of {r.get('paths')} requests as before"
    return f"a rehearsal {r.get('ts')} could not tell whether {old} works after {new}: {r.get('why')}"


def judge(p, ctx, app: str, env: str, check: dict, target: dict | None, left: list) -> dict:
    """A way back that was tried and did not work is a changed database, whatever a fingerprint or a declaration says. One that
    worked adds nothing: it was tried for the requests somebody chose, on the data of that day."""
    if p.in_broker():
        return check                             # the verdicts are root's
    if left and lost(ctx, app, env):
        return {**{k: v for k, v in check.items() if k not in ("unseen", "unreadable")}, "state": "changed", "expand_ok": False,
                "changes": [f"what was tried on copies cannot be read ({path(ctx, app, env)}): it may have said that this does not work",
                            *(check.get("changes") or [])]}
    for s in left:
        r = last(ctx, app, env, (s or {}).get("release") or "-", (target or {}).get("release") or "-")
        if r and r.get("verdict") == "unsafe":
            return {**{k: v for k, v in check.items() if k not in ("unseen", "unreadable")}, "state": "changed", "expand_ok": False,
                    "changes": [said(r), *(check.get("changes") or [])], "rehearsed": {"release": r["release"], "ts": r["ts"]}}
    return check


def admission(p, ctx, spec: dict, active_spec: dict | None) -> str | None:
    """Why a person decides about this deploy: it was rehearsed, and there is no way back from it."""
    if active_spec is None or ctx is None or p.in_broker():
        return None
    r = last(ctx, spec["app"], spec["env"], spec["release"], active_spec["release"])
    return said(r) if r and r["verdict"] == "unsafe" else None


def due(p, ctx, spec: dict, active_spec: dict | None, approved: bool) -> bool:
    """A deploy of an app with before_deploy = true: rehearsed once for each pair of releases."""
    return bool(settings(spec)["before_deploy"] and active_spec and not approved and not spec["violations"] and not p.in_broker()
                and not last(ctx, spec["app"], spec["env"], spec["release"], active_spec["release"]))


def before(p, ctx, spec: dict, active_spec: dict, within: float | None = None) -> None:
    """The one that is due. A rehearsal that cannot be held (no memory, no disk, no time) is said and stops nothing: the rules of
    every other deploy still apply."""
    app, env = spec["app"], spec["env"]
    try:
        run(p, ctx, spec, active_spec, who="deploy", within=within)
    except Exception as e:  # noqa: BLE001 - said, and the deploy goes on under the other rules
        why = p.tail_text(p.redact(str(e)), 300)
        p.step(ctx, "rehearse", f"not held: {why}")
        if p.once_per(ctx, app, env, f"rehearsal:{spec['release']}", 86400):
            ctx.event("rehearsal.not_held", app=app, env=env, release=spec["release"], error=why)


# ------------------------------------------------------------------------------------------------------- the rehearsal
def pair(p, ctx, app: str, env: str, ref: str | None) -> tuple[dict, dict]:
    """(the release to try, the one that serves): what Git asks for, or a stored release by its id."""
    p.validate_target(app, env)
    act = ctx.active(app, env)
    if not act:
        raise p.PctlError(f"{app}/{env}: nothing serves, so there is nothing to go back to")
    old = p.load_release(ctx, app, env, act["release"])
    new = p.load_release(ctx, app, env, p.resolve_rid(ctx, app, env, ref)) if ref else p.build_spec(ctx, app, env)
    if new["release"] == old["release"]:
        raise p.PctlError(f"{app}/{env}: {old['release'][:12]} serves already" + ("" if ref else ", and Git asks for nothing newer"),
                          hint=f"name a release: pctl rehearse {app} {env} RELEASE (pctl releases {app} {env})")
    if new["violations"]:
        raise p.Blocked(f"{app}/{env}: blocked: " + "; ".join(new["violations"]), hint=f"pctl validate {app}")
    return new, old


def not_covered(S, ctx, specs: list[dict]) -> str | None:
    for spec in specs:
        if spec["meta"].get("host_dirs"):
            return "it uses a directory of this server ([host_dirs]), which is not copied"
        for b in (spec["meta"].get("bindings") or {}).values():
            svc = S.load(ctx, b["service"])
            if svc and svc["kind"] not in ENGINE_MB:
                return f"it is bound to {b['service']} ({svc['kind']}); PostgreSQL, MariaDB, Valkey and s3 services are copied, this kind is not"
    return None


class _Stage:
    """What one rehearsal makes, and how it is taken away: everything carries its tag as name and label."""

    def __init__(self, p, ctx, tag: str, end: float = 0.0):
        self.p, self.ctx, self.tag, self.end = p, ctx, tag, end
        self.label = ["--label", f"{LABEL}={tag}"]
        self.bytes = 0

    def left(self, most: int) -> float:
        """For what is no command of `p`: a stream from one engine into another."""
        return max(1.0, min(most, self.end - time.monotonic())) if self.end else most

    def room(self, size: int) -> None:
        """Before each copy: the disk keeps a fifth of what is free now."""
        root = self.p.run(["docker", "info", "-f", "{{.DockerRootDir}}"]).stdout.strip()
        free = shutil.disk_usage(root if os.path.isdir(root) else "/").free
        if size > free * 0.8:
            raise self.p.PctlError(f"a copy of the data needs {self.p.fmt_bytes(size)}, only {self.p.fmt_bytes(free)} is free")
        self.bytes += size

    def network(self) -> None:
        self.p.run(["docker", "network", "create", "--driver", "bridge", "--internal", *self.label, self.tag])

    def volume(self, name: str) -> tuple[str, str]:
        vol = f"{self.tag}_{name}"
        self.p.run(["docker", "volume", "create", *self.label, vol])
        return vol, self._mount(vol) or ""

    def _mount(self, vol: str) -> str | None:
        r = self.p.run(["docker", "volume", "inspect", vol], check=False)
        return json.loads(r.stdout)[0]["Mountpoint"] if r.returncode == 0 else None

    def copy_volume(self, app: str, env: str, name: str) -> str:
        p, (vol, dst) = self.p, self.volume(name)
        src = self._mount(p.vol_name(app, env, name))
        if src:                                              # else the new release makes it, empty
            self.room(p.tree_bytes(src))
            livecopy.tree(p, src, dst)
        return vol

    def engine(self, S, name: str, bindings: list[dict]) -> dict[str, tuple[str, str, str]]:
        """The databases of one service that these bindings name, in an engine of the rehearsal's own: {role: (kind, address, password)}. The
        roles have passwords of their own here."""
        p, ctx, live = self.p, self.ctx, S.load(self.ctx, name)
        if not live:
            raise p.PctlError(f"the service {name} is not there")
        kind, cat = live["kind"], S.CATALOG[live["kind"]]
        cname = f"{self.tag}_{name}"
        vol, _ = self.volume(f"svc_{name}")
        svc = {**live, "container": cname, "volume": vol}
        words = {b["role"]: secrets.token_urlsafe(24) for b in bindings}
        dbs = {b["database"]: b["role"] for b in bindings}
        S.init_data(p, svc, secrets.token_urlsafe(24), acl=S.valkey_acl(words) if kind == "valkey" else None)
        mb = max(ENGINE_MB[kind], S.mb(p, live["memory"]) if kind == "valkey" else 0)
        base = ["docker", "run", "-d", "--name", cname, *self.label, "--network", self.tag, "--user", f"{cat['uid']}:{cat['uid']}", "--read-only",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", f"{mb}m", "--memory-swap", f"{mb}m", "--pids-limit", "256",
                "--tmpfs", "/tmp", "--log-driver", "local", "-v", f"{vol}:{cat['data']}"]
        if kind == "postgres":
            have = {d: S.database_bytes(p, live, d) for d in dbs}
            self.room(sum(have.values()))
            conf = {**S.pg_settings(mb, live.get("planner")), "listen_addresses": "*", "archive_mode": "off", "fsync": "off"}
            making.named(p, [*base, "--tmpfs", f"/var/run/postgresql:uid={cat['uid']},gid={cat['uid']},mode=0700", "--shm-size", "64m", live["image"], "postgres",
                            *[x for k, v in conf.items() for x in ("-c", f"{k}={v}")]])
            self._ready(["docker", "exec", cname, "pg_isready", "-q", "-U", "postgres", "-h", "/var/run/postgresql"], cname)
            for role, word in words.items():
                S._exec(p, svc, f"CREATE ROLE {S._q(role)} LOGIN PASSWORD '{word}'")
            for db, role in dbs.items():
                S._exec(p, svc, f"CREATE DATABASE {S._q(db)} OWNER {S._q(role)}")
                if have[db]:
                    S.seed_copy(p, live, db, db, role, timeout=int(self.left(1800)), fresh=True, into=svc)
        elif kind == "mariadb":
            self.room(sum(S.database_bytes(p, live, d) for d in dbs))
            # reached by the copies on this network; what the data says is to run by the clock stays off
            making.named(p, mariadb.run_args(live, base, cat["uid"], mb, [], {"event_scheduler": "OFF", "innodb_flush_log_at_trx_commit": "0"}))
            mariadb.ready(p, cname)
            for db, role in dbs.items():
                mariadb.bind(S, p, svc, {"service": name, "database": db, "role": role, **({"seed": db} if mariadb.exists(p, live, db) else {})}, words[role], source=live)
        elif kind == "s3":
            objectstore.stand_in(p, ctx, live, {**svc, "name": cname}, cat["uid"], base, dbs, words, self.room, mb)
        else:
            admin = S._open(p, ctx, S.secret_dir(ctx) / name / "admin.age").strip()
            self.room(S.mb(p, live["memory"]) * 1024 * 1024)
            put = ["docker", "run", "--rm", "-i", "--network", "none", "--user", f"{cat['uid']}:{cat['uid']}", "--cap-drop", "ALL", *self.label,
                   "-v", f"{vol}:/data", "--entrypoint", "sh", live["image"], "-c", "cat > /data/dump.rdb"]
            S._pipe(S.rdb_stream(live["container"]), put, src_env=S._with(REDISCLI_AUTH=admin), timeout=int(self.left(1800)))
            making.named(p, [*base, live["image"], "valkey-server", "--dir", "/data", "--port", "6379", "--aclfile", "/data/users.acl", "--protected-mode", "no",
                            "--appendonly", "no", "--save", ""])
            self._ready(["docker", "exec", cname, "sh", "-c", "valkey-cli ping 2>&1 | grep -qE 'PONG|NOAUTH'"], cname)
        ip = self.address(cname)
        return {role: (kind, ip, word) for role, word in words.items()}

    def _ready(self, cmd: list[str], cname: str, wait: int = 120) -> None:
        end = time.monotonic() + wait
        while self.p.run(cmd, check=False).returncode != 0:
            if time.monotonic() > end:
                r = self.p.run(["docker", "logs", "--tail", "5", cname], check=False)
                raise self.p.PctlError(f"the copy's engine did not start: {self.p.tail_text((r.stdout or '') + (r.stderr or ''), 300)}")
            time.sleep(0.5)

    def address(self, cname: str) -> str:
        return self.p.inspect([cname])[0]["NetworkSettings"]["Networks"][self.tag]["IPAddress"]

    def files(self, spec: dict, vols: dict[str, str], engines: dict[str, dict[str, tuple[str, str, str]]]) -> Path:
        """The release's own Compose files with the copies, the closed network and this rehearsal's labels in place of its own."""
        p, ctx, meta = self.p, self.ctx, spec["meta"]
        mine = {**copy.deepcopy({k: v for k, v in spec.items() if k != "_secrets_ct"}), "_secrets_ct": spec.get("_secrets_ct"), "project": self.tag}
        import services
        files, envs = {}, {}
        for n, b in (meta.get("bindings") or {}).items():
            (envs if b.get("inject") == "env" else files).update(services.delivered(n, b, *engines[b["service"]][b["role"]]))
        p.materialize_secrets(ctx, mine, bound=(files, envs))
        over, comp = p.render_override(ctx, mine), mine["compose"]
        for name, s in comp["services"].items():
            nets = s.get("networks")
            also = {a for n in (nets if isinstance(nets, dict) else ("default",)) for a in composefile.names(s, n)}
            for key in ("ports", "networks", "container_name"):       # `hostname` stays: RabbitMQ has its data in a folder of that name
                s.pop(key, None)
            s["networks"] = {"default": {"aliases": sorted(also)}} if also else {"default": {}}
            o = over["services"][name]
            for key in ("networks", "extra_hosts", "scale"):
                o.pop(key, None)
            o.update(labels={LABEL: self.tag}, restart="no", logging={"driver": "local", "options": {"max-size": "5m"}},
                     environment={**o["environment"], "PAAS_REHEARSAL": "1"})
        comp["networks"] = {"default": {"name": self.tag, "external": True}}
        comp["volumes"] = {v: {"name": vols[v], "external": True} for v in comp.get("volumes") or {}}
        over.pop("networks", None)
        over.pop("volumes", None)
        return p.stage_files(ctx, self.tag, comp, over)


def _get(ip: str, port: int, path_: str, host: str) -> dict:
    """One request to the container itself; no redirect is followed, and no more than BODY is read."""
    c = http.client.HTTPConnection(ip, port, timeout=15)
    try:
        c.request("GET", path_, headers={"Host": host, "X-Forwarded-Proto": "https", "Accept": "*/*", "User-Agent": "pctl-rehearse"})
        r = c.getresponse()
        return {"status": r.status, "body": r.read(BODY).decode("utf-8", "replace")}
    except (OSError, http.client.HTTPException, ValueError) as e:
        return {"status": 0, "error": short(f"no answer: {type(e).__name__}: {e}")}
    finally:
        c.close()


class _Within:
    """The platform's module, for as long as there is time: no command goes on past the end."""
    def __init__(self, p, end: float, limit: float):
        self._p, self._end, self._limit = p, end, limit

    def __getattr__(self, name):
        return getattr(self._p, name)

    def run(self, argv, *a, **kw):
        left = self._end - time.monotonic()
        if left <= 0:
            raise self._p.PctlError(f"it took longer than the {round(self._limit / 60)} minutes a deploy waits for it (pctl rehearse has no such limit)")
        return self._p.run(argv, *a, **{**kw, "timeout": min(kw.get("timeout") or left, left)})


def run(p, ctx, new: dict, old: dict, who: str = "cli", within: float | None = None) -> dict:
    """`within`: seconds for all of it, the wait for another one included; without it nothing waits and nothing ends it."""
    import services as S
    end = time.monotonic() + within if within else 0.0
    app, env = new["app"], new["env"]
    why = not_covered(S, ctx, [new, old])
    if why:
        raise p.PctlError(f"{app}/{env} cannot be rehearsed: {why}")
    names = {b["service"] for s in (new, old) for b in (s["meta"].get("bindings") or {}).values()}
    need = max(p.services_memory(s["compose"], s["env_config"]) for s in (new, old)) + sum(
        max(ENGINE_MB[k["kind"]] * 2**20, p.parse_size(k["memory"]) if k["kind"] == "valkey" else 0) for k in (S.load(ctx, n) for n in names) if k)
    with _alone(p, ctx, end) as mine:
        if not mine:
            raise p.PctlError("another rehearsal is running", hint="try again when it has ended")
        free = _available()
        if free is not None and free < need * ROOM:
            raise p.PctlError(f"a rehearsal needs {p.fmt_bytes(int(need * ROOM))} of free memory, {p.fmt_bytes(free)} are free")
        try:
            sweep(p, ctx)                                        # what an earlier one left when it was killed
        except making.Stays as e:
            raise p.PctlError(f"what an earlier rehearsal left cannot be taken away: {e}") from e
        timed = _Within(p, end, within) if within else p
        st, t0 = _Stage(timed, ctx, PREFIX + secrets.token_hex(4), end), time.monotonic()
        import jobs
        jobs._own_dir(jobs.mirror_dir(ctx))
        p.write_atomic(_begun(ctx), json.dumps({"ts": p.iso(), "tag": st.tag}), mode=0o600)
        try:
            res = _acts(timed, ctx, S, st, new, old)
        finally:
            with contextlib.suppress(making.Stays):              # still written down: the next pass tries again
                sweep(p, ctx, st.tag)
                _begun(ctx).unlink(missing_ok=True)
        res = {"app": app, "env": env, "release": new["release"], "against": old["release"], "ts": p.iso(), "by": who,
               "seconds": round(time.monotonic() - t0, 1), "copied": st.bytes, **res}
        _keep(p, ctx, res)
        ctx.event("rehearsal." + res["verdict"], app=app, env=env, release=new["release"], serving=old["release"], seconds=res["seconds"],
                  paths=res["paths"], compared=res["compared"], **({"why": res["why"]} if res.get("why") else {}),
                  **({"differ": [d["path"] for d in res["differences"]][:10]} if res["differences"] else {}))      # never the answers: they are the app's data
        p.step(ctx, "rehearse", said(res))
        return res


def _acts(p, ctx, S, st: _Stage, new: dict, old: dict) -> dict:
    app, env, say = new["app"], new["env"], (lambda text: p.step(ctx, "rehearse", text))
    conf, host = settings(new), next(iter(new["env_config"].get("hosts") or []), "localhost")
    st.network()
    vols = {v: st.copy_volume(app, env, v) for v in sorted({*(new["compose"].get("volumes") or {}), *(old["compose"].get("volumes") or {})})}
    want: dict[str, dict[tuple, dict]] = {}
    for s in (old, new):
        for b in (s["meta"].get("bindings") or {}).values():
            want.setdefault(b["service"], {})[(b["role"], b["database"])] = b
    engines = {n: st.engine(S, n, list(bs.values())) for n, bs in want.items()}
    say(f"copy of the data: {p.fmt_bytes(st.bytes)}")
    out = {"paths": len(conf["paths"]), "compared": 0, "differences": [], "not_compared": [], "new": None}

    def staged(spec: dict) -> Path:
        d = st.files(spec, vols, engines)
        missing = [s["image"] for s in spec["compose"]["services"].values() if p.run(["docker", "image", "inspect", s["image"]], check=False).returncode != 0]
        for image in dict.fromkeys(missing):
            p.run(["docker", "pull", "--quiet", image], timeout=600)
        newvolumes.fill(p, ctx, spec, {v: name for v, name in vols.items() if v in (spec["compose"].get("volumes") or {})}, {LABEL: st.tag})
        return d

    def up(spec: dict) -> str | None:
        """Started and healthy: None; else the app's own words."""
        d = staged(spec)
        r = comeup.up(p, st.tag, d, int(spec["env_config"]["wait_timeout"]), "--remove-orphans")
        return None if r.returncode == 0 else words(r, d)

    def words(r, d: Path) -> str:
        import diagnose
        logs = p.redact(p.run(p.compose_cmd(st.tag, d, "logs", "--no-color", "--tail", "200"), check=False).stdout or "")
        return short(diagnose.own_words(logs, r.stderr or "") or p.tail_text(p.redact(r.stderr or ""), 300), 300)

    def ask(spec: dict) -> list[dict]:
        ip = st.address(f"{st.tag}-{spec['meta']['route_service']}-1")
        return [_get(ip, int(spec["meta"]["port"]), x, host) for x in conf["paths"]]

    def down(spec: dict) -> None:
        p.run(p.compose_cmd(st.tag, p.exec_root(ctx) / st.tag, "down", "--timeout", "30"), check=False, timeout=180)

    why = up(old)
    if why:
        return {**out, "verdict": "unknown", "why": f"the release that serves does not start on a copy, without the outside: {why}"}
    today = ask(old)
    down(old)
    why = up(old)
    if why:
        return {**out, "verdict": "unknown", "why": f"the release that serves did not start a second time on the copy: {why}"}
    again = ask(old)
    down(old)
    say(f"{old['release'][:12]} answered {sum(200 <= a['status'] < 300 for a in today)} of {len(today)} requests")
    failed = None
    if new["meta"].get("release_step"):
        failed = _command(p, st, new, staged(new))
    failed = failed or up(new)
    if not failed:
        ask(new)                                                  # a first request may be what changes the data
    down(new)
    out["new"] = {"ok": not failed, **({"why": failed} if failed else {})}
    say(f"{new['release'][:12]} " + (f"did not start on the copy: {failed}" if failed else "ran on the copy"))
    why = up(old)
    if why:
        return {**out, "verdict": "unsafe", "why": f"release {old['release'][:12]} does not start any more on what {new['release'][:12]} left: {why}"}
    rows = [{"path": x, **compare(a, b, c, conf["ignore"])} for x, a, b, c in zip(conf["paths"], today, again, ask(old))]
    down(old)
    out.update(compared=sum(r["compared"] for r in rows), differences=[{k: r[k] for k in ("path", "at", "today", "after") if k in r} for r in rows if r["compared"] and not r["same"]],
               not_compared=[{"path": r["path"], "why": r["why"]} for r in rows if not r["compared"]])
    v = verdict(rows)
    if v == "safe" and failed:
        return {**out, "verdict": "unknown", "why": f"the new release did not start on the copy, so what it would change is not known: {failed}"}
    return {**out, "verdict": v, **({"why": "no answer could be compared: " + "; ".join(f"{r['path']}: {r['why']}" for r in rows)[:300]} if v == "unknown" else {})}


def _command(p, st: _Stage, spec: dict, d: Path) -> str | None:
    """The new release's release command on the copy: None when it ended well, else why not."""
    rs = spec["meta"]["release_step"]
    cmd = p.compose_cmd(st.tag, d)
    try:
        r = p.run([*cmd[:2], "--progress", "quiet", *cmd[2:], "run", "--rm", "--no-deps", "-T", "--pull", "missing", rs["service"], *rs["command"]],
                  check=False, timeout=int(rs["timeout"]))
    except subprocess.TimeoutExpired:
        return f"its release command took longer than {rs['timeout']} s"
    if r.returncode == 0:
        return None
    return f"its release command exited {r.returncode}: " + short(p.tail_text(p.redact((r.stdout or "") + "\n" + (r.stderr or "")), 300), 300)


def _available() -> int | None:
    with contextlib.suppress(OSError, ValueError, StopIteration):
        import safefs
        return next(int(ln.split()[1]) * 1024 for ln in safefs.read_text(Path("/proc/meminfo")).splitlines() if ln.startswith("MemAvailable"))
    return None


# ------------------------------------------------------------------------------------------------------- one at a time
@contextlib.contextmanager
def _alone(p, ctx, end: float = 0.0):
    """Whether no other rehearsal runs, or does by `end`. The lock is in root's private directory and goes with the process that holds it."""
    root = p.exec_root(ctx)
    root.parent.mkdir(parents=True, exist_ok=True)
    p._private_dir(root)
    fd = os.open(root / ".rehearsal.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        mine = False
        while not mine:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                mine = True
            except OSError:
                if time.monotonic() >= end:
                    break
                time.sleep(1)
        yield mine
    finally:
        os.close(fd)


def sweep(p, ctx, tag: str | None = None) -> list[str]:
    """Everything of one rehearsal, or of every one: containers, networks, copies, secrets and Compose files."""
    out, flt = [], f"label={LABEL}" + (f"={tag}" if tag else "")
    for ls, rm in ((["ps", "-aq"], ["rm", "-f", "-v"]), (["network", "ls", "-q"], ["network", "rm"]), (["volume", "ls", "-q"], ["volume", "rm", "-f"])):
        ids = p.run(["docker", *ls, "--filter", flt], check=False).stdout.split()
        if ids and ls[0] == "volume":
            out += making.remove(p, [], ids)           # with a step that still fills one (services.init_data)
        elif ids:
            p.run(["docker", *rm, *ids], check=False, timeout=300)
            out += ids
    for base in (ctx.run / "secrets", ctx.run / "svc", p.exec_root(ctx)):          # the second: a store's keys
        for d in sorted(base.glob((tag or PREFIX) + "*")) if base.is_dir() else []:
            if not d.is_symlink():
                shutil.rmtree(d, ignore_errors=True)
                out.append(d.name)
    return out


def leftovers(p, ctx, keep: set) -> list[str]:
    """pctl gc: what a rehearsal that was killed left. One that runs keeps its own; its name goes into `keep`."""
    if not _begun(ctx).exists():
        return []
    with _alone(p, ctx) as mine:
        if mine:
            with contextlib.suppress(making.Stays):    # tried again at the next pass
                out = sweep(p, ctx)
                _begun(ctx).unlink(missing_ok=True)
                return [f"rehearsal:{x}" for x in out]
            return []
    keep.update(d.name for d in (ctx.run / "secrets").glob(PREFIX + "*"))
    return []


def human(r: dict) -> str:
    head = {"safe": "GOING BACK WORKS", "unsafe": "GOING BACK DOES NOT WORK", "unknown": "NOT KNOWN"}[r["verdict"]]
    lines = [f"{r['app']}/{r['env']}: {head}" + (f" for {r['compared']} of {r['paths']} requests" if r["verdict"] == "safe" else ""),
             f"  copy of the data    {r['copied'] / 2**20:.0f} MB, {r['seconds']} s in all",
             "  the new release     " + ("not started" if r["new"] is None else "ran on the copy" if r["new"]["ok"] else f"did not start: {r['new']['why']}")]
    lines += [f"  {d['path']}{'  ' + d['at'] if d.get('at') else ''}\n      today              {d['today']}\n      after going back   {d['after']}" for d in r["differences"]]
    lines += [f"  {d['path']}  not compared: {d['why']}" for d in r["not_compared"]]
    if r.get("why"):
        lines.append(f"  {r['why']}")
    return "\n".join(lines)
