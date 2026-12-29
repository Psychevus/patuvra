"""Data epochs: a release says which version of its data it writes and which versions it reads (design 2 of the reassessment).

A schema fingerprint does not see a change of meaning (euros become cents), and nothing at all in SQLite, in files or in a
database outside this server. File systems have the same problem and solved it: what was used is written on the disk, and a
kernel refuses a disk it does not know. Here:

    [data]                in paas.toml, only once a release writes what an older one would misread
    writes = 2            this release writes data of epoch 2
    reads = "1..2"        and reads epochs 1 and 2

The mark of an environment is the highest epoch any release *may* have written: it is raised before the first container or the
release command of that release starts, so a release that never became healthy counts too. Only a person lowers it
(`pctl data APP ENV --set N`, after a restore). It is root's file, beside the release-command ledger, outside the trees the
broker writes:

    {"epoch": 2, "by": "<release>", "runs": [{"release", "ts", "writes": 2 | null, "volumes": true, "kind", "step"}, ...]}   newest first

What it decides (judge): when the release to go back to and every release that ran since declare, the mark is inside what the
target reads (go, also for the watchdog) or it is not (held for a person). Whoever does not declare is "not known",
as without this table; a mark above what the target reads is known, whoever ran since and said nothing. A release with `[migration] kind = "none"` changes no data and needs no epoch. A declaration is its
author's promise: a false one is not found here.
"""
from __future__ import annotations

import json
import re

import issues

KEYS = {"writes", "reads"}
RANGE = re.compile(r"^([0-9]{1,6})(?:\.\.([0-9]{1,6}))?\Z")
TOP = 999_999
RUNS = 40


def check_declaration(paas: dict) -> tuple[dict | None, list[str]]:
    """paas.toml [data] -> ({"writes": n, "reads": [a, b]}, violations). None when not declared (release ids unchanged)."""
    raw = paas.get("data")
    if raw is None:
        return None, []
    if not isinstance(raw, dict) or set(raw) != KEYS:
        return None, ['data: a [data] table with writes = 2 and reads = "1..2"']
    writes, reads = raw["writes"], raw["reads"]
    m = RANGE.match(reads) if isinstance(reads, str) else None
    if isinstance(writes, bool) or not isinstance(writes, int) or not 1 <= writes <= TOP:
        return None, [f"data: writes is a whole number from 1 to {TOP}"]
    if not m or not 1 <= int(m[1]) <= int(m[2] or m[1]):
        return None, ['data: reads is a range such as "1..2", or one epoch such as "2"']
    lo, hi = int(m[1]), int(m[2] or m[1])
    if not lo <= writes <= hi:
        return None, [f"data: this release writes epoch {writes} and says it reads {lo}..{hi}: it must read what it writes"]
    return {"writes": writes, "reads": [lo, hi]}, []


def of(spec: dict | None) -> dict | None:
    d = ((spec or {}).get("meta") or {}).get("data")
    return d if isinstance(d, dict) and isinstance(d.get("writes"), int) and len(d.get("reads") or []) == 2 else None


def written(spec: dict | None) -> int | None:
    """The epoch a release writes; 0 when it declared that it changes no data; None when it does not say."""
    import datastate
    d = of(spec)
    return d["writes"] if d else 0 if spec and datastate.declared(spec) == "none" else None


def words(d: dict) -> str:
    lo, hi = d["reads"]
    return f"{lo}" if lo == hi else f"{lo}..{hi}"


def path(ctx, app: str, env: str):
    import jobs
    return jobs.mirror_dir(ctx) / app / f"{env}.epoch.json"


def load(p, ctx, app: str, env: str) -> dict:
    """The mark; {} when there is none, {"unreadable": why} when it cannot be read (never "none")."""
    f = path(ctx, app, env)
    try:
        import safefs
        got = safefs.load_json(f)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        return {"unreadable": f"{type(e).__name__}: {e}"[:160]}
    return got if isinstance(got, dict) else {"unreadable": "not a record"}


def _save(p, ctx, app: str, env: str, rec: dict) -> None:
    import jobs
    jobs._own_dir(jobs.mirror_dir(ctx))
    jobs._own_dir(jobs.mirror_dir(ctx) / app)
    p.write_atomic(path(ctx, app, env), json.dumps(rec, sort_keys=True), mode=0o600)


def starts(p, ctx, spec: dict) -> dict:
    """A release is about to run (deploy, before its release command and its containers): raise the mark, and note a release
    that has data to write to. A mark that cannot be written stops a release that declares one: going on
    would leave data of an epoch nobody recorded."""
    import datastate
    app, env, mine = spec["app"], spec["env"], of(spec)
    if not mine and not datastate.unseen_data(spec, [spec]) and not (spec.get("meta") or {}).get("bindings"):
        return {}
    if p.in_broker():                        # it deploys nothing, and the mark is root's
        return {}
    rec = load(p, ctx, app, env)
    runs = [r for r in rec.get("runs") or [] if isinstance(r, dict)]
    rec = {k: v for k, v in rec.items() if k in ("epoch", "by")}
    if mine and mine["writes"] > int(rec.get("epoch") or 0):
        rec.update(epoch=mine["writes"], by=spec["release"])
    import failures
    rec["runs"] = [{"release": spec["release"], "ts": p.iso(), "writes": written(spec), "volumes": failures.writes_volume(spec),
                    "kind": datastate.declared(spec), "step": bool((spec.get("meta") or {}).get("release_step"))}, *runs][:RUNS]
    try:
        _save(p, ctx, app, env, rec)
    except OSError as e:
        if mine:
            raise p.PctlError(f"{app}/{env}: the epoch of its data could not be recorded ({e.strerror or e}); nothing was started",
                              hint="pctl doctor") from e
        p.log("warn", "a release that writes data the platform cannot see was not noted", app=app, env=env, error=str(e)[:160])
    return rec


def ends_with_its_volumes(p, ctx, app: str, env: str) -> bool:
    """Whether everything the epoch speaks of is in the environment's volumes: a database of a service on this server, or
    one the platform does not run, stays when the environment is destroyed, and so does its epoch."""
    rid = (ctx.active(app, env) or {}).get("release") or next(       # destroyed before, and part of its data stayed
        (r.get("release") for r in reversed(ctx.history(app, env)) if r.get("result") == "active"), None)
    spec = p.stored_spec(ctx, app, env, rid or "-")
    meta = (spec or {}).get("meta") or {}
    return bool(spec) and not any(meta.get(k) for k in ("bindings", "host_dirs", "release_step"))


def since(rec: dict, target: str) -> list[dict]:
    """The runs after `target` last started: what may have written since."""
    runs = [r for r in rec.get("runs") or [] if isinstance(r, dict)]
    at = next((i for i, r in enumerate(runs) if r.get("release") == target), len(runs))
    return runs[:at]


def failed_since(rec: dict, then: dict, live) -> list[dict]:
    """What ran on the data after the release of `then` (an entry of the history) had gone live, and never went live itself: it did
    not pass its health check, was cut off, or was a canary that was taken back. As far as going back is concerned:
    {"release", "meta"}, from the record made before it started; an hour later its files are not here any more."""
    runs = [r for r in rec.get("runs") or [] if isinstance(r, dict)]
    ts = str(then.get("ts") or "")
    at = next((i for i, r in enumerate(runs) if r.get("release") == then.get("release") and str(r.get("ts") or "") <= ts), None)
    out = {}
    for r in runs[:at] if at is not None else [r for r in runs if str(r.get("ts") or "") >= ts]:
        if r.get("release") not in live and r.get("release") not in out:
            w = r.get("writes")
            out[r["release"]] = {"release": r["release"], "meta": {
                "migration": {"kind": r.get("kind") or ("none" if w == 0 else "unknown")},
                **({"data": {"writes": w, "reads": [w, w]}} if w else {}), **({"release_step": True} if r.get("step") else {})}}
    return list(out.values())


def compare(rec: dict, target: dict | None, left: list) -> dict | None:
    """The mark against what `target` reads: {"epoch", "by", "reads", "ok", "said"}; None when somebody did not declare, unless
    the mark is above what it reads already: whoever said nothing since can only have raised it (R14-235)."""
    mine, theirs = of(target), [written(s) for s in left]
    if not mine or not left or rec.get("unreadable"):
        return None
    lo, hi = mine["reads"]
    epoch, by = int(rec.get("epoch") or 0), str(rec.get("by") or "")
    if epoch <= hi and (None in theirs or any(r.get("writes") is None for r in since(rec, target.get("release")))):
        return None
    if not epoch:                            # no mark (its file was lost): what the releases being left say
        epoch, by = max((w, str((s or {}).get("release") or "")) for w, s in zip(theirs, left))
        epoch = epoch or mine["writes"]
    ok = lo <= epoch <= hi
    return {"epoch": epoch, "by": by, "reads": words(mine), "ok": ok,
            "said": f"the data is at epoch {epoch}" + (f" (written by {by[:12]})" if by else "")
                    + f"; {'which ' if ok else ''}release {str(target.get('release') or '')[:12]} reads {words(mine)}"}


def judge(p, ctx, app: str, env: str, check: dict, target: dict | None, left: list) -> dict:
    """The database's comparison (datastate.with_unseen), completed by what the releases declare. Both must agree: a schema that
    changed stays changed; data nobody can see is decided by the declarations alone."""
    return completed(check, compare(load(p, ctx, app, env), target, left))


def completed(check: dict, got: dict | None) -> dict:
    if got is None:
        return check
    if not got["ok"]:
        return {**{k: v for k, v in check.items() if k not in ("unseen", "unreadable")}, "state": "changed", "changes": [got["said"], *(check.get("changes") or [])], "epoch": got, "expand_ok": False}
    if check.get("unseen"):
        return {"state": "none", "changes": [], "epoch": got}
    return {**check, "epoch": got}


def admission(p, ctx, spec: dict, active_spec: dict | None, canary: bool) -> dict | None:
    """What a new release's declaration means for a deploy: {"blocked": why} or {"reason": why} (a person decides), or None. Also when
    nothing serves: the data of an environment that was destroyed stays unless it was purged, and so does its mark (R14-239)."""
    mine = of(spec)
    if not mine:
        return None
    rec = load(p, ctx, spec["app"], spec["env"]) if ctx is not None and not p.in_broker() else {}     # the mark is root's
    now = rec.get("epoch") or (of(active_spec) or {}).get("writes")
    if rec.get("unreadable"):
        return {"reason": f"the record of this environment's data epoch cannot be read ({rec['unreadable']})"}
    (lo, hi), old, whys = mine["reads"], of(active_spec), []
    if now and not lo <= now <= hi:
        whys.append(f"the data is at epoch {now}, and this release reads {words(mine)}: it may misread what is there")
    if old and not old["reads"][0] <= mine["writes"] <= old["reads"][1]:
        if canary:                       # before anybody is asked: a yes to the reason above let it run beside the other one (R14-259)
            return {"blocked": f"writes data of epoch {mine['writes']} under a canary, and the previous release, which serves most requests "
                               f"beside it, reads {words(old)}: deploy it without canary (docs/rollback.md, \"Data epochs\")"}
        whys.append(f"writes data of epoch {mine['writes']}, which the running release does not read ({words(old)}): going back "
                    "needs a person, and a start that fails leaves the running release on data it may misread")
    return {"reason": "; ".join(whys)} if whys else None


def beside(p, ctx, app: str, env: str, serving: str | None) -> dict | None:
    """After a release that failed: may the one that serves still be on data that release wrote? None: nothing says so."""
    if not serving:
        return None
    rec = load(p, ctx, app, env)
    if rec.get("unreadable"):
        return None
    failed = [r for r in since(rec, serving) if r.get("release") != serving]
    if not any(isinstance(r, dict) and r.get("release") == serving for r in rec.get("runs") or []):
        # started by a version of the platform that keeps no such record (before 0.26, or gone back to): its history says when
        at = max((str(h.get("ts") or "") for h in ctx.history(app, env) if h.get("release") == serving and h.get("result") == "active"), default="")
        failed = [r for r in failed if str(r.get("ts") or "") >= at]
    spec = p.stored_spec(ctx, app, env, serving)
    mine = of(spec)
    top = max((r for r in failed if r.get("writes")), key=lambda r: r["writes"], default=None)
    if mine and top and not mine["reads"][0] <= top["writes"] <= mine["reads"][1]:
        return {"release": top["release"], "ts": top["ts"], "epoch": top["writes"], "reads": words(mine), "certain": True,
                "said": f"release {top['release'][:12]} may have written data of epoch {top['writes']} before it failed; {serving[:12]}, "
                        f"which serves, reads {words(mine)}"}
    import datastate
    blind = next((r for r in failed if (r.get("volumes") or r.get("kind") in datastate.HARD) and (not mine or r.get("writes") is None)), None)
    if blind:
        did = f"declared {datastate.a(blind['kind'])} migration and ran" if blind.get("kind") in datastate.HARD else "could write to this app's volumes"
        return {"release": blind["release"], "ts": blind["ts"], "certain": False,
                "said": f"release {blind['release'][:12]} {did} before it failed, beside {serving[:12]}, which serves; what it changed is "
                        "not known"}
    return None


def failed(p, ctx, spec: dict, active: dict | None) -> str | None:
    """Said once, right after the failure (deploy and recovery); the doctor repeats it until another release serves."""
    got = beside(p, ctx, spec["app"], spec["env"], (active or {}).get("release"))
    if not got or got["release"] != spec["release"]:
        return None
    if got["certain"]:
        ctx.event("data.serving_release_may_not_read_it", app=spec["app"], env=spec["env"], release=spec["release"],
                  serving=active["release"], epoch=got["epoch"], reads=got["reads"], error=got["said"])
    return got["said"]


def findings(p, ctx) -> list[dict]:
    out = []
    for app, env in p.all_active(ctx):
        rid = (ctx.active(app, env) or {}).get("release")
        got = beside(p, ctx, app, env, rid) if rid else None
        if got:
            out.append(issues.finding(
                "high" if got["certain"] else "medium", f"{app}/{env} serves on data a failed release may have changed", [got["said"]],
                [{"text": "a release writes to the data before it is known to be healthy", "confidence": "high" if got["certain"] else "medium"}],
                [issues.act(f"look at the app's data as {app}/{env} shows it", "safe", "the platform does not read it"),
                 issues.act("pctl recovery list", "safe", "a copy from before " + str(got["ts"])),
                 issues.act("deploy a release that reads it", "changes-state", "this ends when another release serves")],
                subject=f"{app}/{env}"))
    return out


def show(p, ctx, app: str, env: str) -> dict:
    p.validate_target(app, env)
    rec, act = load(p, ctx, app, env), ctx.active(app, env) or {}
    mine = of(p.stored_spec(ctx, app, env, act["release"])) if act.get("release") else None
    return {"app": app, "env": env, "epoch": rec.get("epoch"), "by": rec.get("by"), "serving": act.get("release"),
            "writes": (mine or {}).get("writes"), "reads": words(mine) if mine else None, "runs": rec.get("runs") or [],
            **({"unreadable": rec["unreadable"]} if rec.get("unreadable") else {})}


def put(p, ctx, app: str, env: str, epoch: int) -> dict:
    """A person says at which epoch the data is, after a restore or a repair by hand."""
    p.validate_target(app, env)
    if not 1 <= epoch <= TOP:
        raise p.PctlError(f"an epoch is a whole number from 1 to {TOP}")
    was = load(p, ctx, app, env)
    _save(p, ctx, app, env, {"epoch": epoch, "by": None, "runs": []})
    ctx.event("data.epoch_set", app=app, env=env, epoch=epoch, was=was.get("epoch"))
    return show(p, ctx, app, env)


def human(d: dict) -> str:
    name = f"{d['app']}/{d['env']}"
    if d.get("unreadable"):
        return f"{name}: the record of its data epoch cannot be read ({d['unreadable']})"
    head = f"{name}: " + (f"the data is at epoch {d['epoch']}" + (f", written by {d['by'][:12]}" if d.get("by") else ", set by a person")
                          if d.get("epoch") else "no epoch is recorded: no release declared [data]")
    serves = f"; {d['serving'][:12]} serves" + (f" and reads {d['reads']}" if d.get("reads") else " and does not say what it reads") if d.get("serving") else ""
    def one(r: dict) -> str:
        w, kind = r.get("writes"), r.get("kind") or "unknown"
        said = f"writes {w}" if w else "changes no data" if w == 0 else "did not say what it writes"
        return f"  {r.get('ts')}  {str(r.get('release'))[:12]}  {said}" + (f" ({kind} migration)" if kind not in ("none", "unknown") else "")
    return "\n".join([head + serves] + [one(r) for r in d["runs"][:10]])
