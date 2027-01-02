"""Whose a public name is: one environment's, one Supabase plane's, or Bridge's own. A deploy refuses the second environment
that asks for one (rollout.hosts_of_others). Until 0.26 only the deploy did: the review of a clone, a setting, a launch or an
import found nothing wrong, `pctl validate`, which the failed deploy sent the person to, said "valid", and a plane, the web
sign-in or the remote MCP address could be given an app's name.

A name moves in one commit that changes both files (R14-224). Up to 0.26 whoever came first by its own name decided how that
went. The one that got the name first: "deploy failed, already owned by" to every channel, 404 as soon as the other one had
let go, and its own deploy a minute later. The other one first: 404 until the new owner was up. Two that swapped their names
were refused for good. Now what Git says counts (`given`): the new owner answers on the name from its first moment, though the
release of the old one asks for it as well (`one_each`), and the old one keeps it until then (`heir`). Of two that swap their
names one has to go first: it answers on the name it gives away until the other one is live, which may wait for a person's yes,
take a canary's hours or not come up (`settled`, R14-229).

An environment that Git no longer asks for runs until somebody destroys it, and keeps its names as it keeps its data: visitors
of an app whose directory was renamed would else get the new one, with empty volumes. A release that goes back to before the
commit that gave a name away leaves the name where it is now and answers on its others (`settled`, R14-226). And one that goes
back to before the commit that brought a name goes on answering on it (R14-230): the names belong to the environment, as Git
says, and a rollback takes the release back.

So does the answer to who may open it (`private = true`). Up to 0.26 it came back with the release: an app that its owner had
closed was open to everybody after a rollback, the watchdog's own as well (R14-232). Now a rollback leaves it as it is
(`as_it_was`), and what Git asks for decides again as soon as that is what serves (`as_git_says`)."""
from __future__ import annotations

import collections
import contextlib
import json

import portrule
import safefs


def _names(conf: dict) -> set:
    return {str(h).lower() for h in conf.get("hosts") or []}


def asked(p, ctx, repos: dict, what=_names) -> dict[str, set]:
    """The names Git gives to each environment (or its ports: ports.py). One that is switched off, or whose file cannot be read, is not in it."""
    out = {}
    for app, repo in repos.items():
        with contextlib.suppress(p.PctlError, OSError, ValueError, KeyError, TypeError):
            paas = p.load_paas(repo, app)
            for env in paas["env"]:
                if env == "preview":
                    continue
                conf = p.env_config(ctx, paas, env)
                if conf.get("enabled", True) is not False:
                    out[f"{app}/{env}"] = what(conf)
    return out


def _said(key: str, git: dict) -> str:
    return key if key in git else f"{key}, which runs and which Git does not ask for now"


def _taken(p, ctx, repos: dict, but: str, runs: bool = True) -> dict:
    """Whose each name is among the environments, but for one (`APP/ENV`): what Git gives them, and what others run with."""
    asks = asked(p, ctx, repos)
    out = {h: _said(k, asks) for k, (hosts, _) in _live(p, ctx).items() if k not in asks and k != but for h in hosts} if runs else {}
    return {**out, **{h: k for k, hosts in asks.items() if k != but for h in hosts}}


def _own(p, ctx) -> dict:
    """The names Bridge and the planes answer on. What cannot be read is not claimed: a review goes on without it."""
    out = {}
    import weblogin
    for what, ask in (("Bridge's web sign-in", weblogin.load),
                      ("the remote MCP address", lambda: safefs.load_json(ctx.state / "mcp" / "remote.json"))):      # mcpremote.conf's
        with contextlib.suppress(OSError, ValueError, AttributeError):
            st = ask()
            if st.get("enabled") and st.get("host"):
                out[str(st["host"]).lower()] = what
    with contextlib.suppress(OSError, ValueError, p.PctlError):
        out.update({str(r["host"]).lower(): f"the service {r['service']}" for r in p.plane_routes(ctx)})
    return out


def owner(p, ctx, host: str, but: str = "") -> str | None:
    """Who has it already; `but`: whoever is asking."""
    h = str(host).lower()
    got = {**_own(p, ctx), **_taken(p, ctx, {a: ctx.repo for a in p.list_apps(ctx.repo)}, but)}.get(h)
    return None if got == but else got


def refusals(p, ctx, app: str, env: str, hosts, repo=None, alone: bool = False) -> list[str]:
    """Why these names cannot be APP/ENV's. `repo`: where the app's files under review are; `alone`: every other app's too."""
    repos = {} if alone else {a: ctx.repo for a in p.list_apps(ctx.repo)}
    if repo:
        repos.update({a: repo for a in p.list_apps(repo)})
    held = {**_own(p, ctx), **_taken(p, ctx, repos, f"{app}/{env}", runs=not alone)}
    return [f"host {h!r} already belongs to {held[str(h).lower()]}: a name has one owner" for h in hosts or [] if str(h).lower() in held]


# --------------------------------------------------------------- a name that one commit gives to another environment
def _git(p, ctx) -> dict[str, set]:
    """What Git gives to each environment now; nothing, if the checkout cannot be read."""
    with contextlib.suppress(p.PctlError, OSError):
        return asked(p, ctx, {a: ctx.repo for a in p.list_apps(ctx.repo)})
    return {}


def _live(p, ctx) -> dict[str, tuple[list, dict]]:
    """The names each live release asks for, and the record that says it is live."""
    out = {}
    for app, env in p.all_active(ctx):
        act = ctx.active(app, env)
        spec = p.stored_spec(ctx, app, env, act["release"]) if act else None
        if spec:
            out[f"{app}/{env}"] = (list(spec["env_config"].get("hosts") or []), act)
    return out


def _given(git: dict, key: str, other: str, host: str) -> bool:
    """Whether Git moved the name from OTHER to KEY: it gives it to KEY and to nobody else, and still asks for OTHER. One it
    does not ask for any more, or whose file cannot be read, keeps what it has."""
    return other in git and [k for k, asked in git.items() if host in asked] == [key]


def _keeps(act: dict | None) -> list:
    return (act or {}).get("keeps") or []


def _wanted(git: dict, host: str, *keys: str) -> bool:
    """Whether Git still gives the name to somebody, as far as it can be read."""
    return any(host in asked for asked in git.values()) or any(k not in git for k in keys)


def one_each(p, ctx, routes: dict, live: dict) -> dict:
    """No name twice. What two live releases ask for is with the one Git moved it to; the other one is from before that commit,
    and answers on what it has left. Where Git does not say, it is with the one that went live last (`live`: their records),
    and with one that left it to another when it came back (`without`) only if nobody else asks for it. One that does not ask
    for it and `keeps` it has it as long as nobody asks and Git still gives it to somebody."""
    askers: dict[str, list] = {}
    for key, r in routes.items():
        for h in r["hosts"]:
            askers.setdefault(h, []).append(key)
    kept = {(h, k) for k in routes for h in _keeps(live.get(k))}
    if not kept and all(len(keys) == 1 for keys in askers.values()):
        return routes
    git = _git(p, ctx)

    def when(h: str, key: str) -> tuple:
        act = live.get(key) or {}
        return h not in (act.get("without") or ()), str(act.get("since") or ""), key

    def whose(h: str, keys: list) -> str | None:
        ask = [k for k in keys if (h, k) not in kept]
        if not ask and not _wanted(git, h, *keys):               # kept, and nobody is to have it any more
            return None
        ask = ask or keys
        return next((k for k in ask if all(_given(git, k, o, h) for o in ask if o != k)), None) or max(ask, key=lambda k: when(h, k))
    has = {h: whose(h, keys) for h, keys in askers.items()}
    out = {key: {**r, "hosts": [h for h in r["hosts"] if has[h] == key]} for key, r in routes.items()}
    return {key: r for key, r in out.items() if r["hosts"]}


def settled(p, ctx, key: str, hosts) -> tuple[list[str], list[str], list[str]]:
    """Before a release of KEY that asks for HOSTS goes live. The names it leaves with whoever has them now, since Git does not
    give them to KEY (any more). The names it does not ask for and answers on all the same, because KEY answers on them now and
    Git gives them to KEY itself, or to another one that is not there yet. And why it is refused: Git gives it a name that it
    did not take from its owner, or it would have none left to answer on."""
    mine, left, held = set(hosts or []), {}, {}
    if not mine:                                                 # one without a public name has no door to keep
        return [], [], []
    now = p.routes_from_state(ctx)
    there = {h: k for k, r in now.items() if k != key for h in r["hosts"] if h in mine and h not in _keeps(ctx.active(*k.split("/")))}
    more = set((now.get(key) or {}).get("hosts") or []) - mine if not p.PREVIEW_RE.match(key.split("/")[1]) else set()     # a preview has the one name made for it
    git = _git(p, ctx) if there or more else {}
    for h, k in there.items():
        if not _given(git, key, k, h):
            (held if h in git.get(key, ()) else left)[h] = k
    keeps = sorted(h for h in more if _wanted(git, h, key))
    if len(left) == len(mine) and not keeps:
        left, held = {}, {**held, **left}

    def why(k: str) -> str:
        names = sorted(h for h, x in held.items() if x == k)
        also = sorted({x for x, asked in git.items() if asked & set(names)} - {key, k})
        return f"host(s) {names} already owned by {_said(k, git)}" + (f"; Git gives it to {' and '.join(also)} as well" if also else "")
    return sorted(left), keeps, [why(k) for k in sorted(set(held.values()))]


def went_live(p, ctx, key: str, hosts) -> str:
    """The time for active.json of a release that goes live now: after that of every other that asks for one of its names,
    also when the clock was put back, since `one_each` goes by it."""
    now = p.iso()
    with contextlib.suppress(p.PctlError, OSError, ValueError, KeyError, TypeError, AttributeError):
        last = max((str(act.get("since") or "") for k, (theirs, act) in _live(p, ctx).items() if k != key and set(theirs) & set(hosts or [])), default="")
        if last >= now:
            return p.iso(p.parse_iso(last) + 1)
    return now


def _write(p, ctx, key: str, act: dict) -> None:
    p.write_atomic(ctx.env_dir(*key.split("/")) / "active.json",
                   json.dumps({k: v for k, v in act.items() if v or k not in ("without", "keeps") and (v, k) != (None, "private")}))


def goes_live(p, ctx, spec: dict, source: str, previous, without, keeps, private: bool | None = None) -> None:
    """Its active.json: from here on this release is the one that serves. A name that Git gives it and another one kept for it is
    kept no more: should this release go one day, the name does not go back to who had it long ago."""
    key, hosts = f"{spec['app']}/{spec['env']}", spec["env_config"].get("hosts") or []
    _write(p, ctx, key, {"release": spec["release"], "project": spec["project"], "since": went_live(p, ctx, key, hosts), "source": source,
                         "previous": previous, "without": list(without), "keeps": list(keeps), "private": private})
    with contextlib.suppress(p.PctlError, OSError, TypeError):             # one that stays is weaker than who asks for the name
        others = {f"{app}/{env}": ctx.active(app, env) for app, env in p.all_active(ctx)}
        came = {k: act for k, act in others.items() if k != key and set(_keeps(act)) & set(hosts)}
        gets = _git(p, ctx).get(key, set()) & set(hosts) if came else set()
        for k, act in came.items():
            _write(p, ctx, k, {**act, "keeps": [h for h in act["keeps"] if h not in gets]})


def heir(p, ctx, app: str, env: str, spec: dict) -> dict | None:
    """Who has to answer on a name before this environment may let go of it, or nobody does: {"host", "to"}, or None. Where
    some wait for each other (they swap their names), the first of them goes ahead, and answers on the name until then (`settled`).
    What it only keeps it goes on keeping, unless its next release has no public name at all."""
    me, act = f"{app}/{env}", ctx.active(app, env)
    old = p.stored_spec(ctx, app, env, act["release"]) if act else None
    wants = set(spec["env_config"].get("hosts") or [])
    if not old or not set(old["env_config"].get("hosts") or []) - wants:
        return None
    asks = {**_git(p, ctx), me: wants}
    to = {h: k for k, asked in asks.items() for h in asked}
    live = _live(p, ctx)
    has = one_each(p, ctx, {k: {"hosts": [*hosts, *(h for h in _keeps(a) if h not in hosts)]} for k, (hosts, a) in live.items()},
                   {k: a for k, (_, a) in live.items()})
    waits = {k: {h: to[h] for h in r["hosts"] if h in to and h not in asks.get(k, ()) and (h in live[k][0] or not asks.get(k))}
             for k, r in has.items()}

    def beyond(k: str) -> set:
        seen, todo = set(), [k]
        while todo:
            new = set(waits.get(todo.pop(), {}).values()) - seen
            seen |= new
            todo += new
        return seen
    ring = {k for k in beyond(me) if me in beyond(k)}
    return next(({"host": h, "to": k} for h, k in waits.get(me, {}).items() if k not in ring or me != min(ring)), None)


# --------------------------------------------------------------- who may open it: everybody, or who holds its pass
def closed(p, ctx, key: str) -> bool | None:
    """Whether the environment is private now, for who asks at its door; None: nothing serves."""
    r = p.routes_from_state(ctx).get(key)
    if r:
        return bool(r.get("gate"))
    act = ctx.active(*key.split("/"))                            # no public name: what was decided for it is still known
    spec = p.stored_spec(ctx, *key.split("/"), act["release"]) if act else None
    return None if not spec else act["private"] if isinstance(act.get("private"), bool) else p.is_private(spec["env_config"])


def as_it_was(p, ctx, spec: dict) -> bool | None:
    """Before a rollback: whether the environment is private now, where the release it goes back to says otherwise."""
    now = closed(p, ctx, f"{spec['app']}/{spec['env']}")
    return None if now is None or now == p.is_private(spec["env_config"]) else now


def as_git_says(p, ctx, spec: dict, act: dict) -> None:
    """Git asks for the very release that serves (the commit after it was reverted): the environment is private or not as
    that release says, whatever the rollback before had left."""
    if "private" in act:
        _write(p, ctx, f"{spec['app']}/{spec['env']}", {**act, "private": None})
        p.converge_routes(ctx)
        ctx.event("env.private" if p.is_private(spec["env_config"]) else "env.public", app=spec["app"], env=spec["env"], release=spec["release"])


def risks(p, ctx, spec: dict, active_spec: dict) -> list[tuple[int, str]]:
    """What a release changes at the environment's door, and how much that counts (assess_risk)."""
    old, new, out = active_spec["env_config"], spec["env_config"], []
    if set(old.get("hosts") or []) != set(new.get("hosts") or []):
        out.append((2, "hostnames changed"))
    was, will = closed(p, ctx, f"{spec['app']}/{spec['env']}") if ctx is not None else None, p.is_private(new)
    if was is not None and was != will and new.get("hosts"):
        out.append((1, "it becomes private: only who holds its link opens it") if will else (2, "it becomes public: everybody can open it"))
    if opens := portrule.changed(old.get("ports"), new.get("ports")):
        out.append(opens)
    return out


def going_back(p, ctx, spec: dict, d: dict) -> dict:
    """A comparison of the live release with an older one (intel.release_diff), as a rollback makes it true. `stays`: what the older
    one says otherwise and the environment keeps; `refused`: why the rollback would not happen now."""
    key, own = f"{spec['app']}/{spec['env']}", spec["env_config"].get("hosts") or []
    have = sorted((p.routes_from_state(ctx).get(key) or {}).get("hosts") or [])
    left, keeps, refused = settled(p, ctx, key, own)
    then = sorted([*(h for h in own if h not in left), *keeps])
    door, stays = as_it_was(p, ctx, spec), []
    changes = [c for c in d["changes"] if c["area"] != "routing"]
    if have != then and not refused:
        changes.append({"area": "routing", "field": "hosts", "before": have, "after": then, "note": ""})
    elif have == then and have != sorted(own):
        stays.append(f"it goes on answering on {', '.join(have)}")
    if door is not None:
        stays.append("it stays private" if door else "it stays open to everybody")
    return {**d, "changes": changes, "summary": dict(collections.Counter(c["area"] for c in changes)), "stays": stays, "refused": [*(spec.get("violations") or []), *refused]}
