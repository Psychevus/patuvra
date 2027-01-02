"""`pctl service update NAME`: a data service moves to the engine image this release's catalog pins.

A service runs the image recorded when it was created. Up to 0.25 nothing changed that record: PostgreSQL 17.12 stayed
17.12 through every platform upgrade, and the fixes of its minor releases never arrived. An update stays within the major
version, whose data directory is the same, so going back is starting the old image on the same volume.

1. a backup now, then that backup restored in a throw-away engine of the **new** image and compared (the drill): what
   the new version does to this data is seen on a copy first;
2. the service is stopped (it checkpoints), its record names the new image, its container is made anew: this is the only
   time the apps wait;
3. it must be healthy, say the new version, and hold the databases it held. If not, the old image is started again.

Cut off anywhere, the record says what the container should be, and the same command goes on from there. A major version
is another data directory: that is a new service and a copy (docs/services.md, "Engine updates")."""
from __future__ import annotations

import time

import fetching

STOP_S, START_S = 300, 180


def behind(S, svc: dict) -> dict | None:
    """{"from", "to"} when the catalog has another build of this service's major version, else None. One of another major
    version is not behind: it is what its owner chose."""
    cat = S.CATALOG.get(svc.get("kind") or "")
    if not cat or not svc.get("image") or svc["image"] == cat["image"] or svc.get("major") != cat["major"]:
        return None
    return {"from": str(svc.get("version")), "to": cat["version"]}


def running_image(p, svc: dict) -> str | None:
    r = p.run(["docker", "inspect", "-f", "{{.Config.Image}}", svc["container"]], check=False)
    return r.stdout.strip() or None if r.returncode == 0 else None


def plan(S, p, ctx, name: str) -> dict:
    svc = S.load(ctx, name)
    if not svc:
        raise S.ServiceError(f"no service {name!r}")
    cat = S.CATALOG[svc["kind"]]
    if svc.get("major") != cat["major"]:
        raise S.ServiceError(f"{name} is {svc['kind']} {svc.get('version')}; this release has {cat['version']}, another major version "
                             "with another data directory: create a new service and copy the data (docs/services.md)")
    due = behind(S, svc)
    # a record that names the new image while the old container still runs, or none: an update cut off in between
    has, last = running_image(p, svc), svc.get("updated") or {}
    half = None if due or svc.get("stopped") or has == svc["image"] or not has and last.get("ended") else last or None
    return {"service": name, "kind": svc["kind"], "runs": svc.get("version"), "catalog": cat["version"], "due": bool(due or half),
            "unfinished": bool(half), "apps": S.bound_apps(ctx, name, p)}


def _databases(S, p, ctx, svc: dict) -> list[str]:
    if svc["kind"] == "valkey":
        return []
    if svc["kind"] == "s3":
        return sorted(S.objectstore.owners(p, svc))
    return sorted(S.databases_of(p, svc)[0])


def _version(S, p, ctx, svc: dict) -> str:
    if svc["kind"] == "valkey":
        return str(S.valkey_numbers(p, ctx, svc).get("version") or "")
    if svc["kind"] == "mariadb":
        return S.mariadb.version(p, svc)
    if svc["kind"] == "s3":
        return S.objectstore.version(p, svc)
    return S._exec(p, svc, "SHOW server_version;").strip().split(" ")[0]


def swap(S, p, ctx, svc: dict) -> float:
    """The container of `svc`'s record in place of the one there is; seconds nobody was served."""
    t0 = time.time()
    p.run(["docker", "stop", "-t", str(STOP_S), svc["container"]], check=False, timeout=STOP_S + 60)
    p.run(["docker", "rm", "-f", svc["container"]], check=False)
    S.save(p, ctx, svc)
    S.start(p, ctx, svc["name"], wait=START_S)
    return round(time.time() - t0, 1)


def update(S, p, ctx, name: str, who: str = "cli") -> dict:
    todo = plan(S, p, ctx, name)
    if not todo["due"]:
        return {**todo, "updated": False, "note": f"{name} runs the engine this release has ({todo['runs']})"}
    svc = S.load(ctx, name)
    cat, was = S.CATALOG[svc["kind"]], {"image": svc["image"], "version": svc.get("version")}
    if todo["unfinished"]:                               # proved by the run that was cut off
        was = {**was, **{k: v for k, v in (svc.get("updated") or {}).get("before", {}).items() if k in was}}
        proof = (svc.get("updated") or {}).get("proof")
    else:
        if svc.get("stopped"):
            raise S.ServiceError(f"{name} is stopped: pctl service start {name}, then update it (the backup and the proof need it)")
        if running_image(p, svc) is None:                # cut off before the record named the new one
            S.start(p, ctx, name, wait=START_S)
        if no := S.drill_room(p, ctx, svc):
            raise S.ServiceError(f"{name}: {no}; nothing was changed")
        fetching.need(p, cat["image"])
        S.backup(p, ctx, name)
        res = S.drill(p, ctx, name, who=who, image=cat["image"])
        if not res["ok"]:
            bad = next((c for c in res["checks"] if not c.get("ok")), {})
            raise S.ServiceError(f"{name}: its backup did not restore whole in {cat['version']} ({bad.get('database') or svc['kind']}: "
                                 f"{str(bad.get('error') or 'the content differs')[:200]}); the service still runs {was['version']}")
        proof = {"backup": res["backup"], "proved": res["proved"]}
    svc = S.load(ctx, name)                               # the backup and the drill wrote into it
    held = _databases(S, p, ctx, svc) if not todo["unfinished"] else (svc.get("updated") or {}).get("databases")
    svc.update(image=cat["image"], version=cat["version"],
               updated={"ts": p.iso(), "before": was, "proof": proof, "databases": held, "by": who})
    ctx.event("service.updating", service=name, version=cat["version"], was=was["version"], by=who)
    try:
        away = swap(S, p, ctx, svc)
        got, has = _version(S, p, ctx, svc), _databases(S, p, ctx, svc)
        said = got.split(".")
        if not got or str(cat["version"]).split(".")[:len(said)] != said:
            raise S.ServiceError(f"it says it is {got or 'nothing'}")
        if held is not None and (gone := sorted(set(held) - set(has))):
            raise S.ServiceError(f"{', '.join(gone)} is not in it")
    except Exception as e:
        why = p.redact(str(e))[:300]
        back = {**(S.load(ctx, name) or svc), **was}
        back.pop("updated", None)
        back["update_failed"] = {"ts": p.iso(), "version": cat["version"], "error": why}
        try:
            swap(S, p, ctx, back)
        except Exception as e2:
            ctx.event("service.update_failed", service=name, version=cat["version"], error=why, back=False, by=who)
            raise S.ServiceError(f"{name}: {cat['version']} did not come up ({why}), and neither did {was['version']} "
                                 f"({p.redact(str(e2))[:200]}). Its data and the backup of a moment ago are there: "
                                 f"pctl service start {name}; pctl service restore {name}") from e
        ctx.event("service.update_failed", service=name, version=cat["version"], error=why, back=True, by=who)
        raise S.ServiceError(f"{name}: {cat['version']} did not come up ({why}); it runs {was['version']} again") from e
    cur = S.load(ctx, name)
    cur.pop("update_failed", None)
    cur["updated"] = {**(cur.get("updated") or {}), "ended": p.iso()}
    S.save(p, ctx, cur)
    ctx.event("service.updated", service=name, version=cat["version"], was=was["version"], seconds=away, by=who)
    return {**todo, "updated": True, "runs": cat["version"], "was": was["version"], "seconds_away": away, "proof": proof,
            "databases": has}
