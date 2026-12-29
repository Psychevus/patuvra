"""What a Supabase plane keeps beside its database, when that is gone and the database is not: the root key of its Vault, the
files of its Storage, the code of its functions, its certificate.

Docker makes a volume that is missing, empty, at the next start. An engine without its root key makes itself a new one, and
every secret of the Vault is unreadable from then on; Storage answers 404 for every file its database lists; nothing said so,
and the nightly backup called itself consistent while the copies that had the files aged out. A start refuses now and names
`pctl service restore`, which brings back what is gone and leaves the database as it is. A backup looks for each file the
database lists, and the doctor says how many are not there.

`S` (services), `_sb` (supabase) and `put_tree` (recovery) are handed over: they come back here themselves."""
from __future__ import annotations

import json
import re
import subprocess
import tempfile
import time
from pathlib import Path

import making

WHAT = {"config": "the root key of its Vault", "storage": "the files of its Storage", "functions": "the code of its functions",
        "tls": "its certificate"}
NAMED = 20


def gone(_sb, p, ctx, svc: dict) -> dict[str, str]:
    """{part: volume} of the volumes that are not there, or that a restore which was killed had only begun to fill. The data's
    own volume is svcrestore.lost()'s question."""
    if svc["kind"] != "supabase":
        return {}
    v, comps = _sb.volumes(svc), svc.get("components") or []
    want = {part: v[part] for part in ("config", *(c for c in ("storage", "functions", "tls") if c in comps))}
    half = (making.unfinished(ctx, "parts", svc["name"]) or {}).get("volumes") or []
    r = p.run(["docker", "volume", "inspect", "-f", "{{.Name}}", *want.values()], check=False)       # says each one that it does not have
    err = (r.stderr or "").lower() if r.returncode != 0 else ""
    return {part: vol for part, vol in want.items() if vol in half or f" {vol.lower()}: no such volume" in err}


def _gone(svc: dict, missing: dict) -> str:
    what = [WHAT[x] for x in missing]
    return f"{svc['name']}: {', '.join(what[:-1])}{' and ' if what[1:] else ''}{what[-1]} {'are' if what[1:] or list(missing) == ['storage'] else 'is'} gone"


def say(svc: dict, missing: dict) -> str:
    return (f"{_gone(svc, missing)} (no volume {', '.join(missing.values())}). To bring back what is gone, with the database as it "
            f"is: pctl service restore {svc['name']}")


def _listed(_sb, container: str) -> list[dict]:
    """Every object of Storage as its database lists it, read in portions: a project can have millions."""
    cmd = ["docker", "exec", container, "psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-v", "FETCH_COUNT=5000", "-h", "/var/run/postgresql",
           "-U", "supabase_admin", "-d", "postgres", "-c",
           "SELECT jsonb_build_object('bucket', bucket_id, 'name', name, 'version', version) FROM storage.objects"]
    with tempfile.TemporaryFile() as err, subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err, text=True) as d:
        yield from (json.loads(line) for line in d.stdout)
        if d.wait() != 0:
            err.seek(0)
            raise _sb.SupabaseError(f"Storage's list of files could not be read: {err.read()[-200:].decode(errors='replace')}")


def _absent(_sb, root: Path, objects) -> list[dict]:
    out = []
    for o in objects:
        try:
            _sb._safe_join(root, _sb.object_relpath(o)).stat()
        except (FileNotFoundError, NotADirectoryError):
            out.append(o)
        except (OSError, _sb.SupabaseError):          # there, or nothing this command could name: a drill reads them all
            continue
    return out


def files_gone(_sb, p, svc: dict, wait: float = 2) -> list[dict]:
    """The objects the database lists and the disk does not have. Asked twice: one that is being deleted or replaced right now
    is in the list of one moment and not in the next one's."""
    if "storage" not in (svc.get("components") or []):
        return []
    root = _sb.storage_root(p, svc)
    first = _absent(_sb, root, _listed(_sb, svc["container"]))
    if not first:
        return []
    time.sleep(wait)
    again = {json.dumps(o, sort_keys=True) for o in _absent(_sb, root, _listed(_sb, svc["container"]))}
    return [o for o in first if json.dumps(o, sort_keys=True) in again]


def names(objects: list[dict]) -> list[str]:
    return [f"{o['bucket']}/{o['name']}" for o in objects[:NAMED]]


def missing_finding(_sb, p, ctx, svc: dict) -> dict | None:
    missing = gone(_sb, p, ctx, svc)
    if not missing:
        return None
    return {"severity": "high", "title": _gone(svc, missing), "observations": [f"no volume {', '.join(missing.values())}; the database is there"],
            "why": "The plane is not started on empty ones: its Vault could not be read again, and its files would be gone for good with the backups that still have them.",
            "action": f"pctl service restore {svc['name']}"}


def finding(svc: dict) -> dict | None:
    """For the doctor: what the last backup did not find."""
    g = (svc.get("last_backup") or {}).get("files_gone")
    if not g:
        return None
    return {"severity": "high", "title": f"{g['count']} file(s) of {svc['name']}'s Storage are not on this server",
            "observations": [", ".join(g["names"][:5]) + (" ..." if g["count"] > 5 else ""), f"seen by the backup of {svc['last_backup'].get('ts')}"],
            "why": "Its database lists them, and whoever asks for one gets an error. The backups that still have them are thinned out with time.",
            "action": f"pctl service restore {svc['name']}"}


# --------------------------------------------------------------------------------------------------------- bring back
def restore(S, _sb, put_tree, p, ctx, svc: dict, missing: dict, accept: bool, who: str) -> dict:
    """The volumes that are gone, each filled from the newest backup that has it. The database is not touched."""
    name, t0, back, without = svc["name"], time.time(), [], []
    key = _root_key(S, p, ctx, name) if "config" in missing else None
    have = {part: _newest(S, ctx, name, item) for part, item in (("storage", "files"), ("functions", "functions")) if part in missing}
    if "config" in missing and not key:
        without.append(WHAT["config"])
    if "functions" in missing and not have["functions"] and _sb.bundles_of(svc):
        without.append(WHAT["functions"])
    if "storage" in missing and not have["storage"]:
        without.append(WHAT["storage"])
    if without and not accept:
        raise S.ServiceError(f"{name}: no backup has {' and '.join(without)}"
                             f"{', so no secret in the Vault can be read again' if WHAT['config'] in without else ''}. To go on without: pctl service restore {name} --accept-differences")
    making.begin(p, ctx, "parts", name, f"service-{name}", volumes=list(missing.values()))
    for part, vol in missing.items():
        volume(S, _sb, p, svc, part, vol)
        if part == "config" and key:
            _put_key(_sb, p, vol, key)
        elif have.get(part):
            man, item = have[part]
            root = _sb.storage_root(p, svc) if part == "storage" else _sb.functions_root(p, svc)
            put_tree(p, S.stored_in(p, ctx, man), item["snapshot"], item["path"], str(root))
        if key if part == "config" else have.get(part):
            back.append(WHAT[part])
    making.settle(p)
    making.done(ctx, "parts", name)                   # whole, and no sweep's any more
    S.start(p, ctx, name, wait=180)
    if "config" in missing and not key:               # the engine made itself a new one: this one is not to be lost as well
        _sb.seal_root_key(S, p, ctx, svc)
    res = {"service": name, "ok": True, "brought_back": back, "database": "as it was", "seconds": round(time.time() - t0, 1)}
    if bad := _sb.bundles_missing(_sb.functions_root(p, svc), _sb.bundles_of(svc)) if "functions" in missing else []:
        res["to_know"] = [f"the code of these functions is not in the backup: {', '.join(bad)}. Deploy them again (pctl service functions)"]
    if "tls" in missing:
        res.setdefault("to_know", []).append("its certificate is a new one, and its apps read that when they start: the watchdog starts those that run again within "
                                             "a minute (or now: pctl restart APP ENV)")
    if "storage" in missing and (still := files_gone(_sb, p, svc)):
        res.update({k: v for k, v in files_back(S, _sb, p, ctx, svc, still, who).items() if k in ("files", "ok", "still_gone", "settle")})
    ctx.event("service.parts_restored", service=name, parts=sorted(missing), by=who)
    return res


def _root_key(S, p, ctx, name: str) -> str | None:
    f = S.secret_dir(ctx) / name / "pgsodium_root.key.age"
    if not f.exists():
        return None
    got = S._open(p, ctx, f).strip()
    return got if re.fullmatch(r"[0-9a-f]{64}", got) else None


def _newest(S, ctx, name: str, item: str) -> tuple[dict, dict] | None:
    for man in S.backup_manifests(ctx, name):
        got = (man["items"][0] if man.get("items") else {}).get(item) or {}
        if got.get("snapshot"):
            return man, got
    return None


def volume(S, _sb, p, svc: dict, part: str, vol: str) -> None:
    p.run(["docker", "volume", "create", *S.volume_labels(svc), *(["--label", "paas.backup=true"] if part in ("storage", "functions") else []), vol])
    e = _sb.ENGINE if part == "config" else _sb.COMPONENTS[part]
    if part != "functions":
        p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "-v", f"{vol}:/d",
               "--entrypoint", "chown", _sb.ENGINE["image"] if part == "config" else _sb.COMPONENTS["tls"]["image"], f"{e['uid']}:{e.get('gid', e['uid'])}", "/d"])


def _put_key(_sb, p, vol: str, key: str) -> None:
    """The first mount of an empty volume fills it with the image's own settings; the key goes beside them, as the engine
    would have written it."""
    e = _sb.ENGINE
    p.run(["docker", "run", "--rm", "--label", "paas.step=true", "-i", "--network", "none", "--user", f"{e['uid']}:{e['gid']}", "--cap-drop", "ALL", "-v", f"{vol}:{e['config']}",
           "--entrypoint", "sh", e["image"], "-c", f"umask 027; cat > {e['config']}/pgsodium_root.key"], input=key)


def _pattern(rel: str) -> str:
    """One path for restic's --include-file: a name can hold what is a wildcard or a variable there."""
    return "/" + re.sub(r"([\\*?\[\]])", r"\\\1", rel).replace("$", "$$")


def files_back(S, _sb, p, ctx, svc: dict, todo: list[dict], who: str) -> dict:
    """Single files, each from the newest backup that has it."""
    name, root, left, t0 = svc["name"], _sb.storage_root(p, svc), todo, time.time()
    for man in S.backup_manifests(ctx, name):
        files = (man["items"][0] if man.get("items") else {}).get("files") or {}
        if not left:
            break
        if not files.get("snapshot"):
            continue
        with tempfile.NamedTemporaryFile("w", prefix="paas-files-") as f:
            f.write("".join(_pattern(_sb.object_relpath(o)) + "\n" for o in left if "\n" not in o["name"]))
            f.flush()
            p.run(["restic", "restore", f"{files['snapshot']}:{files['path']}", "--target", str(root), "--include-file", f.name],
                  env=S.stored_in(p, ctx, man), timeout=6 * 3600, check=False)       # a snapshot that is gone, or has none of them: the next one
        left = _absent(_sb, root, left)
    making.settle(p)
    cur = S.load(ctx, name)
    last = cur.get("last_backup") or {}
    last.pop("files_gone", None)
    if left:
        last["files_gone"] = {"count": len(left), "names": names(left)}
    cur["last_backup"] = last
    S.save(p, ctx, cur)
    ctx.event("service.files_restored", service=name, files=len(todo) - len(left), still_gone=len(left), by=who)
    return {"service": name, "ok": not left, "files": len(todo) - len(left), "database": "as it was", "seconds": round(time.time() - t0, 1),
            **({"still_gone": names(left), "settle": "no backup has them: delete them where the app does, or through the Storage API, and the "
                                                     "next backup is quiet about them"} if left else {})}
