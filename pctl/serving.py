"""What an environment serves, when the platform's own record of it cannot be read.

"Cannot be read" was taken for "nothing": with a damaged `active.json` the next reconcile removed the containers that served
the app, as left over from no release (measured: an app a person had rolled back was gone until the person came back); with a
damaged `spec.json` the watchdog took the route away within a minute, and no deploy from Git worked any more, because each one
first read what it replaces. The files are written whole and flushed; a disk that fails, an edit by hand or a copy of the
directory that was cut off still leaves such a file. Everything they say is known a second time:

* which release serves: the last "active" line of the history (every switch writes it), the route the edge was given last,
  and the labels of the containers that run;
* what the edge sends where: `routes.json`, root's copy of what it applied last;
* what the release is made of: Git, as long as Git asks for it. Its id is the digest of its content.

    active(p, ctx, app, env)       the record, or what the history and the last route say; None: nothing serves, or not known
    unknown(p, ctx, app, env)      there is a record, and nobody can say what is in it
    kept(p, ctx, app, env)         [(release, project)] the collection of leftovers must not touch
    let_go(p, ctx, found, ...)     the containers it may take, after the proxy was told
    heal(p, ctx)                   root, under the lock: the record is written again when what runs bears it out
    history_follows(p, ctx)        root: the release that serves is the last "active" line of its history
    route(p, ctx, app, env, rid)   the last route applied, for a release whose files cannot be used
    replaced(p, ctx, spec, rid)    a stand-in for the release a deploy replaces: everything counts as changed
    mend(p, ctx, spec)             Git asks for the very release that serves: its files are written again
"""
from __future__ import annotations

import json

FILE = "active.json"


def _whole(rec) -> bool:
    return isinstance(rec, dict) and isinstance(rec.get("release"), str) and bool(rec["release"])


def _project(app: str, env: str, rid: str) -> str:
    return f"{app}-{env}-{rid[:12]}"


def last_route(p, ctx, app: str, env: str) -> dict:
    """What the front door was told last about it: its names, its release, and its pass if it has one."""
    routes = p.read_json(ctx.state / "routes.json", {})
    r = routes.get(f"{app}/{env}") if isinstance(routes, dict) else None
    return r if isinstance(r, dict) else {}


def _door(p, ctx, app: str, env: str, rid: str) -> dict:
    """What a rollback had left as it was, names and who may open it: the last route says it where the release does not. Without
    it a private app would be open to everybody because one of its files is damaged."""
    r, spec = last_route(p, ctx, app, env), p.stored_spec(ctx, app, env, rid)
    if r.get("release") != rid or not spec or not isinstance(r.get("hosts"), list):
        return {}
    own, shut = spec["env_config"].get("hosts") or [], bool(r.get("gate"))
    out = {"without": [h for h in own if h not in r["hosts"]], "keeps": [str(h) for h in r["hosts"] if h not in own]}
    return {**{k: v for k, v in out.items() if v}, **({"private": shut} if shut != p.is_private(spec["env_config"]) else {})}


def _record(p, ctx, app: str, env: str, rid: str, hist: list[dict]) -> dict:
    """The record of `rid`, with what the history and the last route know about it."""
    live = [h for h in hist if h.get("result") == "active" and p.RID_RE.match(str(h.get("release") or ""))]
    last = next((h for h in reversed(live) if h["release"] == rid), {})
    return {"release": rid, "project": _project(app, env, rid), "since": str(last.get("ts") or p.iso()),
            "source": str(last.get("source") or "recovered"),
            "previous": next((h["release"] for h in reversed(live) if h["release"] != rid), None), **_door(p, ctx, app, env, rid)}


def _said(p, ctx, app: str, env: str, hist: list[dict]) -> list[str]:
    """The releases the platform's other records name as the one that serves, the surest first."""
    last = next((str(h.get("release") or "") for h in reversed(hist) if h.get("result") == "active"), "")
    return [r for r in (last, str(last_route(p, ctx, app, env).get("release") or "")) if p.RID_RE.match(r)]


def active(p, ctx, app: str, env: str) -> dict | None:
    path = ctx.env_dir(app, env) / FILE
    rec = p.read_json(path)
    if not _whole(rec) and path.exists():
        rec = p.read_json(path)                      # written since: a switch replaces the file whole
        if not _whole(rec):
            hist = ctx.history(app, env)
            said = _said(p, ctx, app, env, hist)
            return _record(p, ctx, app, env, said[0], hist) if said else None
    return rec if _whole(rec) else None


def unknown(p, ctx, app: str, env: str) -> bool:
    return (ctx.env_dir(app, env) / FILE).exists() and active(p, ctx, app, env) is None


def kept(p, ctx, app: str, env: str) -> list[tuple[str, str]]:
    path = ctx.env_dir(app, env) / FILE
    rec = p.read_json(path)
    if _whole(rec):
        return [(rec["release"], str(rec.get("project") or _project(app, env, rec["release"])))]
    if not path.exists():                            # removed since it was listed (destroy)
        return []
    stored = ctx.env_dir(app, env) / "releases"      # heal() could not tell which: all that is stored, and all that has containers
    rids = {d.name for d in stored.iterdir()} if stored.is_dir() else set()
    return [(rid, _project(app, env, rid)) for rid in sorted(rids | _here(p, app, env, jobs=True))]


def let_go(p, ctx, found: list[dict], keep: set, projects: set) -> list[dict]:
    """Of the containers `found`, those no release in `keep` needs, once the proxy sends nobody to them any more. A canary's
    retreat that was cut off had taken its record away and not yet its route: the next reconcile removed its containers, and
    its share of the visitors got a 502 until the watchdog's next minute."""
    def label(c: dict, name: str):
        return ((c.get("Config") or {}).get("Labels") or {}).get(name)
    gone = [c for c in found if (label(c, "paas.app"), label(c, "paas.env"), label(c, "paas.release")) not in keep]
    asked = [c for c in gone if label(c, "paas.job") is None]
    if asked:
        try:
            p.converge_routes(ctx)
        except Exception as e:  # noqa: BLE001 - the proxy may still send visitors there: they stay, the next pass tries again
            p.log("warn", "left-over containers stay: the proxy could not be told first", error=str(e)[:200])
            projects |= {label(c, "com.docker.compose.project") for c in asked}
            return [c for c in gone if c not in asked]
    return gone


def _here(p, app: str, env: str, jobs: bool = False) -> set[str]:
    """The releases that have containers."""
    return {str(((c.get("Config") or {}).get("Labels") or {}).get("paas.release") or "")
            for c in p.containers([f"paas.app={app}", f"paas.env={env}"], jobs=jobs)}


def heal(p, ctx) -> list[str]:
    done = []
    for app, env in p.all_active(ctx):
        path = ctx.env_dir(app, env) / FILE
        if _whole(p.read_json(path)):
            continue
        try:
            p.validate_target(app, env)
            hist = ctx.history(app, env)
            said = _said(p, ctx, app, env, hist)
            here = _here(p, app, env)
            # what runs decides between them; with nothing running the record is enough, the watchdog starts it again
            rid = next((r for r in said if r in here), None) or (next(iter(here)) if len(here) == 1 else None if here else
                                                                 next(iter(said), None))
            if rid and p.RID_RE.match(rid):
                p.write_atomic(path, json.dumps({**_record(p, ctx, app, env, rid, hist), "rebuilt": p.iso()}))
                ctx.event("active.rebuilt", app=app, env=env, release=rid)
                done.append(f"{app}/{env}: its record of what serves was damaged and is written again: {rid[:12]}")
            elif not here:                           # no record names a release and nothing runs: nothing serves
                path.replace(path.with_name(FILE + ".damaged"))
                ctx.event("active.lost", app=app, env=env)
                done.append(f"{app}/{env}: its record of what serves was damaged; nothing runs, so nothing serves")
            elif p.once_per(ctx, app, env, "active-unknown", 3600):
                ctx.event("active.unknown", app=app, env=env, running=sorted(here)[:5])
        except Exception as e:  # noqa: BLE001 - Docker does not answer: nothing is decided without it, the next pass tries again
            p.log("warn", "what this environment serves cannot be told", app=app, env=env, error=str(e)[:200])
    return done


def history_follows(p, ctx) -> None:
    """The release active.json names is the last "active" line of its history: rollback, retention, the images kept and
    the migration rules read that line. A cut-off between the two writes lost it for ever."""
    import datastate
    for app, env in p.all_active(ctx):
        try:
            act = ctx.active(app, env)
            last = next((r for r in reversed(ctx.history(app, env, strict=True)) if r.get("result") == "active"), {})
            if act and last.get("release") != act["release"]:
                spec = p.stored_spec(ctx, app, env, act["release"])
                meta = (spec or {}).get("meta") or {}
                data = datastate.measure(p, ctx, spec) if meta.get("bindings") else None      # what it serves on now
                p.record(ctx, spec or {"app": app, "env": env, "release": act["release"], "project": act.get("project")},
                         "active", source=act.get("source"), reason="recorded after an interruption",
                         **({"data": data} if data else {}), **({"migration": meta["migration"]} if meta.get("migration") else {}))
        except Exception as e:  # noqa: BLE001 - one environment never stops the others; the next pass tries again
            p.log("warn", "the live release is not in its history", app=app, env=env, error=str(e)[:200])


def route(p, ctx, app: str, env: str, rid: str | None) -> dict | None:
    r = last_route(p, ctx, app, env)
    up = r.get("name") or r.get("upstream")
    hosts = r.get("hosts")
    if not isinstance(up, str) or not up or not isinstance(hosts, list) or not hosts or not isinstance(r.get("release"), str) or \
            rid and r["release"] != rid:
        return None
    return {"hosts": [str(h) for h in hosts], "upstream": up, "release": r["release"],
            **({"gate": p.preview_pass(ctx, app, env)} if r.get("gate") else {})}


def replaced(p, ctx, spec: dict, rid: str) -> dict:
    """The release `rid`, as a deploy compares with it. When its files cannot be used the deploy goes on, or the environment
    could never be deployed again; what needs a person when something runs (a migration the older code may not
    understand) still does. That nobody can say what changes counts once, as a new environment does."""
    try:
        return p.load_release(ctx, spec["app"], spec["env"], rid)
    except (p.PctlError, OSError) as e:
        p.log("warn", "the running release's files cannot be used", app=spec["app"], env=spec["env"], error=str(e)[:200])
        return {"app": spec["app"], "env": spec["env"], "release": rid, "project": _project(spec["app"], spec["env"], rid),
                "compose": {"services": {}}, "env_config": spec["env_config"], "meta": {}, "violations": [],
                "secrets_sha256": spec.get("secrets_sha256"),
                "_unreadable": "the running release's stored files cannot be used, so what changes is not known"}


def mend(p, ctx, spec: dict) -> None:
    app, env, rid = spec["app"], spec["env"], spec["release"]
    if p.in_broker() or p.id_of(spec) != rid or p.stored_spec(ctx, app, env, rid) is not None:
        return
    p.persist_release(ctx, spec, p.read_json(ctx.release_dir(app, env, rid) / "override.json") or {})
    ctx.event("release.rewritten", app=app, env=env, release=rid)


def findings(p, ctx) -> list[dict]:
    import issues
    out = []
    for app, env in p.all_active(ctx):
        if unknown(p, ctx, app, env):
            out.append(issues.finding(
                "high", f"What {app}/{env} serves cannot be told",
                [f"{ctx.env_dir(app, env) / FILE} is damaged, its history and the last routes name no release, and more than one release "
                 "has containers", "nothing of it is removed, and nothing is deployed to it, until this is settled"], [],
                [issues.act(f"docker ps -a --filter label=paas.app={app} --filter label=paas.env={env}", "safe"),
                 issues.act("docker rm -f the containers of the release that must not serve; then pctl reconcile", "changes-state",
                            "with one release left the record is written again")], subject=f"{app}/{env}"))
    return out
