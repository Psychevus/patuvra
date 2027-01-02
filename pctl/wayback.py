"""What an older release does not know of what this server uses: `pctl upgrade-list --back-to X.Y.Z`, which the installer shows before it goes back (R15-86).

Going back is there for a release that turned out bad, and whoever does it is in a hurry. Apps go on running then, which hides that the older
release leaves a database without backups or an app without the limits it had. upgradepoints.BACK says what it makes of each thing; here is
which of them are in use on this server. It reads, and changes nothing."""
from __future__ import annotations

import knownkeys
import upgradepoints as points


def _envs(p, ctx) -> list[tuple[str, dict]]:
    from upgradelist import running
    return [(key, spec.get("env_config") or {}) for key, spec in running(p, ctx)]


def _stores(p, ctx) -> list:
    import services
    return [(s["name"], s["kind"]) for s in services.all_services(ctx) if s["kind"] in ("mariadb", "s3")]


def _history(p, ctx) -> list:
    import services
    return [(s["name"], s["kind"]) for s in services.all_services(ctx) if s["kind"] in ("mariadb", "valkey") and (s.get("pitr") or {}).get("on")]


def _places(p, ctx) -> list:
    return [(key, ", ".join(c["egress"][:3]) + (", …" if len(c["egress"]) > 3 else "") or "nowhere") for key, c in _envs(p, ctx) if isinstance(c.get("egress"), list)]


def _organizations(p, ctx) -> list:
    import orgs
    import users
    db = users.load()
    return [(o["name"], f"people: {len(o['people'])}, apps: {len(o['apps'])}") for _, o in sorted(orgs.of(db).items())]


def _builds(p, ctx) -> list:
    import buildaway
    c = buildaway.conf(ctx)
    return [("this server", f"they run on {c['host']}")] if c else []


def _programs(p, ctx) -> list:
    import apikeys
    import laptop
    import safefs
    keys = [("key " + str(k["name"]), str(k["role"])) for k in apikeys.listed(ctx) if not k["ended"]]
    f = laptop._file(ctx)
    n = len(safefs.load_json(f).get("in") or {}) if f.exists() else 0
    return keys + ([("laptops", f"{n} let in")] if n else [])


def _set(keys: tuple, conf: dict) -> list[str]:
    return [k for k in keys if conf.get(k) not in (None, "", False, [], {})]


def _by_setting(p, ctx, keys: tuple) -> list:
    """Whoever has one of these settings: an app's environment, or this server in platform.toml."""
    out = [(key, ", ".join(has)) for key, c in _envs(p, ctx) if (has := _set(tuple(k for k in keys if k in knownkeys.ENV), c))]
    has = _set(tuple(k for k in keys if k in knownkeys.PLATFORM), ctx.p) + _set(tuple(k for k in keys if k in knownkeys.POLICY), ctx.policy)
    return out + ([("this server", ", ".join(has))] if has else [])


LOOKS = {"stores": _stores, "history": _history, "places": _places, "organizations": _organizations, "builds": _builds, "programs": _programs}


def look(p, ctx, older: str) -> dict:
    rows = []
    for point, since, keys, *_ in points.unknown_to(older):
        try:
            found = LOOKS[point](p, ctx) if point in LOOKS else _by_setting(p, ctx, keys)
        except Exception as e:      # noqa: BLE001 - one that cannot be looked at is said, and the others are looked at
            found = [("this server", f"could not be looked at: {type(e).__name__}: {str(e)[:160]}")]
        rows += [{"point": point, "since": since, "subject": s, "detail": d} for s, d in found]
    return {"from": p.VERSION, "to": older, "rows": rows}


def words(d: dict) -> str:
    if not d["rows"]:
        return f"{d['to']} knows everything that this server uses."
    out = [f"What {d['to']} does not know, and this server uses"]
    for point, since, _keys, there, before in points.BACK:
        if rows := [r for r in d["rows"] if r["point"] == point]:
            out += ["", f"{point}  ({since})  " + "; ".join(f"{r['subject']}: {r['detail']}" for r in rows[:8]) + (f"; and {len(rows) - 8} more" if len(rows) > 8 else ""),
                    f"    there:  {there}", f"    before: {before}"]
    return "\n".join([*out, "", "Apps that run go on. All of it is as it was once this release is back."])
