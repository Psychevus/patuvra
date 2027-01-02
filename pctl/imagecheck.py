"""`pctl image-signatures`, and what the doctor says of it: what the rules for signed images (imagetrust.py) mean for the images that run now."""
from __future__ import annotations

import hashlib
from pathlib import Path

import imagegc
import images
import imagesign
import issues
from imagetrust import DIGEST_RE, KEYS, LOCAL, NONE, REFUSE, SignError, _json, keep, origin, records, rules, why_not

LARGEST = 4 << 20                                      # of a manifest


def table(p, ctx, keys: Path | None = None) -> dict:
    """What the rules say about each image that runs now: what its next deploy, a restart by hand or a rollback would meet."""
    of, rows = rules(ctx.policy), []
    for app, env in p.all_active(ctx) if of else ():
        spec = p.stored_spec(ctx, app, env, (ctx.active(app, env) or {}).get("release", "-"))
        for image in imagegc.images_of(spec or {}):
            got = records(ctx, image.partition("@")[2])
            rows.append({"app": app, "env": env, "image": image, "origin": [r["origin"] for r in got] or None, "why_not": why_not(ctx, app, image, keys)})
    return {"schema": "paas.image-signatures/v1", "rules": of, "keys": str(keys or KEYS), "images": rows, "ok": not any(r["why_not"] for r in rows)}


def again(p, ctx, app: str, said: str | None = None, keys: Path | None = None, upstream=None) -> dict:
    """Ask the registries once more about the images of an app: one that was signed later, or that came in before there was a rule. `said` is where the image
    is from when this server does not know: believed only when that registry has the very digest that is here."""
    make, out, seen = upstream or images.Upstream, [], set()
    for _, env in [x for x in p.all_active(ctx) if x[0] == app]:
        spec = p.stored_spec(ctx, app, env, (ctx.active(app, env) or {}).get("release", "-"))
        for image in imagegc.images_of(spec or {}):
            name, _, digest = image.partition("@")
            if image in seen or not DIGEST_RE.match(digest):
                continue
            seen.add(image)
            known = records(ctx, digest)
            if name.startswith(LOCAL):
                asked = [{"host": r["origin"].partition("/")[0], "repo": r["origin"].partition("/")[2], **{k: r.get(k) for k in ("ref", "digest", "index", "index_text")}}
                         for r in known]
                if not known and said and name.startswith(LOCAL + "import/"):
                    r = images.parse_ref(said)
                    asked = [{"host": r["host"], "repo": r["repo"], "ref": said, "digest": digest}]
            else:
                r = images.parse_ref(image)
                asked = [{"host": r["host"], "repo": r["repo"], "ref": image, "digest": digest}]
            for info in asked:
                row = {"image": image, "origin": origin(info["host"], info["repo"]), "why_not": None}
                try:
                    up = make(info["host"], info["repo"])
                    if not known:
                        raw = up.get(f"manifests/{digest}", ", ".join(images.MANIFEST_TYPES + images.INDEX_TYPES), lambda r: r.read(LARGEST))
                        if "sha256:" + hashlib.sha256(raw).hexdigest() != digest:
                            raise images.ImageError(f"{row['origin']} answered with another image")
                        if said:                                       # signed is the list of images it stands in, most times: the tag names it
                            info = {**info, **{k: v for k, v in _list_of(up, images.parse_ref(said), digest).items()}}
                    keep(ctx, imagesign.look(ctx, info, up, keys), digest)
                except (SignError, images.ImageError) as e:
                    row["why_not"] = str(e)
                out.append(row)
    return {"schema": "paas.image-signatures/v1", "app": app, "asked": out, "ok": bool(out) and not any(r["why_not"] for r in out)}


def _list_of(up, ref: dict, digest: str) -> dict:
    if not ref["tag"] and not ref["digest"]:
        return {}
    raw = up.get(f"manifests/{ref['digest'] or ref['tag']}", ", ".join(images.INDEX_TYPES + images.MANIFEST_TYPES), lambda r: r.read(LARGEST))
    text = raw.decode(errors="replace")
    has = digest in {m.get("digest") for m in _json(raw).get("manifests") or [] if isinstance(m, dict)}
    return {"index": "sha256:" + hashlib.sha256(raw).hexdigest(), "index_text": text} if has else {}


def words(d: dict) -> str:
    if "asked" in d:
        if not d["asked"]:
            return f"{d['app']}: no image of it came from outside, or this server does not know from where (--from REFERENCE says it)"
        return "\n".join(f"{r['origin']}: {r['why_not'] or 'may run here'}" for r in d["asked"])
    if not d["rules"]:
        return "No rules: images from outside run without a signature ([policy.image_signatures] in /etc/paas/platform.toml, docs/image-signatures.md)"
    out = [f"{name:<40} {what if what in (NONE, REFUSE) else 'signed with ' + what}" for name, what in d["rules"].items()] + [""]
    return "\n".join(out + [f"{'ok ' if not r['why_not'] else 'NO '} {r['app']}/{r['env']}  {', '.join(r['origin'] or [r['image'].partition('@')[0]])}"
                            + (f"\n     {r['why_not']}" if r["why_not"] else "") for r in d["images"]])


def findings(p, ctx, keys: Path | None = None) -> list[dict]:
    try:
        bad = [r for r in table(p, ctx, keys)["images"] if r["why_not"]]
    except SignError as e:
        return [issues.finding("high", "The rules for signed images cannot be read", [str(e), "no app with an image from outside can be deployed until they can"], [],
                               [issues.act("correct [policy.image_signatures] in /etc/paas/platform.toml", "changes-state", "")])]
    if not bad:
        return []
    return [issues.finding("medium", "Running images that the rules for signed images refuse", [f"{r['app']}/{r['env']}: {r['why_not']}" for r in bad[:8]] +
                           ["they go on running; the next deploy of each is refused"], [],
                           [issues.act("pctl image-signatures", "safe", "the rules, and each image that runs"),
                            issues.act("pctl image-signatures --fetch APP", "safe", "asks the registry again: it may have been signed since")])]
