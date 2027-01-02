"""Ready-made apps (templates/catalog/apps.toml): fetch a reviewed image into this server's registry, then launch it
through the same wizard as a repository (Bridge > Launch, or `pctl catalog launch`).

Supply chain: an entry pins the digest of one image manifest for each processor (`digest` for linux/amd64, `digest_arm64`). `fetch` downloads exactly that manifest
(its sha256 must equal the pin), the config and every layer (each checked against its digest while it streams to
disk), and puts the same bytes into the loopback registry as catalog/<id>. The app then runs from
127.0.0.1:5000/catalog/<id>@<digest>, so nothing upstream (a moved tag, a replaced image, an outage) can change
or stop what runs here. Only GHCR is an upstream for now (anonymous pulls, no rate limit for public images).

The app itself gets nothing the platform's policy would not give any app: numeric non-root user, read-only root
filesystem, no capabilities, its own named volumes, a healthcheck, and `private = true` until the owner says so.
"""
from __future__ import annotations

import contextlib
import functools
import hashlib
import json
import os
import re
import tempfile
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from words import SIZE_RE, size_text
import clock
import machine
import safefs

def catalog_file() -> Path:
    """The catalog: templates/catalog/apps.toml beside pctl/, in a checkout as in an installed release
    (host/releases.sh)."""
    if os.environ.get("PAAS_CATALOG"):
        return Path(os.environ["PAAS_CATALOG"])
    return Path(__file__).resolve().parent.parent / "templates" / "catalog" / "apps.toml"


CATALOG = catalog_file()
REGISTRY = "127.0.0.1:5000"
UPSTREAMS = {"ghcr.io": "https://ghcr.io"}
NOT_HERE = "{} has no reviewed image for this server's processor ({})"
ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}\Z")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
IMAGE_RE = re.compile(r"^(ghcr\.io)/([a-z0-9][a-z0-9._/-]{1,120})\Z")
TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}\Z")
MOUNT_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,120}\Z")
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}\Z")      # GITEA__server__ROOT_URL is mixed case
TMPFS_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,80}:size=[0-9]{1,4}m(,uid=[0-9]{1,6},gid=[0-9]{1,6})?\Z")
ACCEPT = ("application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")
CHUNK = 1024 * 1024


class CatalogError(Exception):
    pass


# ------------------------------------------------------------------------------------------ the entries
def check_entry(eid: str, e: dict) -> dict:
    """An entry as it may be used, or CatalogError. The file is reviewed, but a typo must never become a
    deployment that policy would only half catch."""
    bad = []
    if not ID_RE.match(eid):
        bad.append("id")
    if not IMAGE_RE.match(str(e.get("image", ""))):
        bad.append("image (ghcr.io/owner/name)")
    if not TAG_RE.match(str(e.get("tag", ""))):
        bad.append("tag")
    digests = {"amd64": e.get("digest"), "arm64": e.get("digest_arm64")}
    for arch, d in digests.items():
        if not DIGEST_RE.match(str(d or "")) and not (d is None and arch != "amd64"):
            bad.append(f"digest (sha256 of the linux/{arch} manifest)")
    uid, _, gid = str(e.get("user", "")).partition(":")
    if not (uid.isdigit() and gid.isdigit() and int(uid) >= 1000 and int(gid) >= 1000):
        bad.append("user (numeric uid:gid, 1000 or higher)")
    if not isinstance(e.get("port"), int) or not 1024 <= e["port"] <= 65535:
        bad.append("port (1024..65535)")
    if not re.fullmatch(r"/[A-Za-z0-9/_.~-]{0,120}", str(e.get("health_path", ""))):
        bad.append("health_path")
    hc = e.get("health")
    if not (isinstance(hc, list) and len(hc) >= 2 and hc[0] == "CMD" and all(isinstance(x, str) and "$" not in x for x in hc)):
        bad.append("health ([\"CMD\", ...] without $)")
    vols = e.get("volumes") or {}
    if not isinstance(vols, dict) or not all(re.fullmatch(r"[a-z][a-z0-9_]{0,30}", k) and MOUNT_RE.match(str(v))
                                             for k, v in vols.items()):
        bad.append("volumes (name = \"/path\")")
    if not all(isinstance(t, str) and TMPFS_RE.match(t) for t in e.get("tmpfs") or []):
        bad.append("tmpfs")
    env = e.get("env") or {}
    if not isinstance(env, dict) or not all(ENV_NAME_RE.match(k) and isinstance(v, str) and len(v) <= 512 and "$" not in v
                                            and "\n" not in v for k, v in env.items()):
        bad.append("env (NAME = \"value\", no $)")
    if not SIZE_RE.match(str(e.get("memory", ""))):
        bad.append("memory")
    if not isinstance(e.get("cpus"), (int, float)) or not 0.1 <= float(e["cpus"]) <= 4:
        bad.append("cpus")
    for k in ("title", "about", "license", "homepage", "first_step"):
        if not isinstance(e.get(k), str) or not e[k] or len(e[k]) > 300:
            bad.append(k)
    if bad:
        raise CatalogError(f"catalog entry {eid!r}: invalid {', '.join(bad)}")
    return {**e, "id": eid, "digest": digests.get(machine.ARCH) or "", "env": env, "volumes": vols, "tmpfs": list(e.get("tmpfs") or []),
            "long_lived": bool(e.get("long_lived")), "start_period": str(e.get("start_period") or "60s")}


def entries(path: Path | None = None) -> dict[str, dict]:
    try:
        raw = tomllib.loads(safefs.read_text(path or CATALOG))
    except (OSError, tomllib.TOMLDecodeError) as ex:
        raise CatalogError(f"the catalog cannot be read: {ex}") from ex
    return {eid: check_entry(eid, e) for eid, e in raw.items()}


def entry(eid: str, path: Path | None = None) -> dict:
    all_ = entries(path)
    if eid not in all_:
        raise CatalogError(f"no ready-made app {eid!r} (there are: {', '.join(sorted(all_))})")
    return all_[eid]


def local_image(e: dict, registry: str = REGISTRY) -> str:
    return f"{registry}/catalog/{e['id']}@{e['digest']}"


def present(e: dict, registry=None) -> bool:
    """The pinned manifest is in this server's registry (what the deploy will pull)."""
    with contextlib.suppress(Exception):
        (registry or _registry()).get_manifest(f"catalog/{e['id']}", e["digest"])
        return True
    return False


def here(ctx, e: dict, registry=None) -> bool:
    """Whether the entry's image is on this server, for Bridge. Root asks the registry itself (present). The broker's own
    user cannot: the registry answers root only (pctl/regfence.py), so up to 0.23's release gate
    Bridge listed every fetched app as "not fetched" on an installed server (release gate 0.23.0 r2). There it
    reads root's record of its verified fetch: "ready" with the entry's pinned digest. The record is only what Bridge
    shows: a launch is checked by root (onboarding, rootcall), against the registry."""
    if registry is None and os.environ.get("PAAS_SANDBOXED") == "1":
        rec = record(ctx, e["id"])
        return rec.get("state") == "ready" and rec.get("digest") == e["digest"]
    return present(e, registry)


# ------------------------------------------------------------------------------------------ status
def state_dir(ctx) -> Path:
    d = ctx.state / "catalog"
    d.mkdir(parents=True, exist_ok=True)
    return d


def record(ctx, eid: str) -> dict:
    with contextlib.suppress(OSError, ValueError):
        return safefs.load_json((state_dir(ctx) / f"{eid}.json"))
    return {}


def _save(ctx, eid: str, rec: dict) -> None:
    safefs.replace_in_dir(state_dir(ctx) / f"{eid}.json", json.dumps(rec), 0o644)   # the state tree


def status(ctx, registry=None, path: Path | None = None) -> dict:
    """Every entry with whether its image is in this server's registry (the manifest itself, not a record)."""
    out = []
    for eid, e in entries(path).items():
        rec = record(ctx, eid)
        is_here = here(ctx, e, registry)
        state = "ready" if is_here else rec.get("state") if rec.get("state") in ("fetching", "failed") else "not fetched"
        if not e["digest"]:
            state, rec = "failed", {"error": NOT_HERE.format(e["title"], machine.platform())}
        if state == "fetching" and not clock.within(rec.get("t", 0), 3600):
            state = "failed"                                  # a fetch that died without saying so
        out.append({"id": eid, "title": e["title"], "about": e["about"], "license": e["license"], "homepage": e["homepage"],
                    "version": e["tag"], "upstream": f"{e['image']}:{e['tag']}", "digest": e["digest"],
                    "memory": e["memory"], "first_step": e["first_step"], "state": state,
                    "progress": rec.get("progress") if state == "fetching" else None,
                    "error": rec.get("error") if state == "failed" else None,
                    "size": rec.get("size"), "image": local_image(e) if is_here else None})
    return {"schema": "paas.catalog/v1", "apps": out}


# ------------------------------------------------------------------------------------------ fetch
def _registry():
    import intake
    return intake.Registry(REGISTRY)


class _Redirect(urllib.request.HTTPRedirectHandler):
    """Blob downloads redirect to a storage host: follow over HTTPS only, and never hand the registry token on (urllib
    copies every header to the next host; a signed storage URL may also refuse a second credential)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is None:
            return None
        if urllib.parse.urlsplit(new.full_url).scheme != "https":
            raise urllib.error.URLError(f"refusing a redirect to {urllib.parse.urlsplit(new.full_url).scheme}")
        if urllib.parse.urlsplit(new.full_url).netloc != urllib.parse.urlsplit(req.full_url).netloc:
            new.remove_header("Authorization")
        return new


@functools.cache
def _opener():
    """Made when it is first asked for something: it reads every certificate authority of the system, 28 ms of CPU each time, and most of
    what loads this module fetches nothing."""
    return urllib.request.build_opener(_Redirect())


def _urlopen(*a, **k):
    return _opener().open(*a, **k)


def _token(e: dict, opener=_urlopen) -> str:
    host, repo = IMAGE_RE.match(e["image"]).groups()
    with opener(f"{UPSTREAMS[host]}/token?scope=repository:{repo}:pull", timeout=30) as r:
        return json.loads(r.read(1 << 20)).get("token") or ""


def _get(url: str, token: str, accept: str | None = None, opener=_urlopen):
    h = {"Authorization": f"Bearer {token}", "User-Agent": "paas-catalog"}
    if accept:
        h["Accept"] = accept
    return opener(urllib.request.Request(url, headers=h), timeout=120)


def fetch(ctx, eid: str, registry=None, opener=None, path: Path | None = None) -> dict:
    """Copy the pinned image into this server's registry, byte for byte, checking every digest. Idempotent: blobs the
    registry already has are not downloaded again."""
    import intake
    opener = opener or _urlopen
    e = entry(eid, path)
    reg = registry or _registry()
    host, repo = IMAGE_RE.match(e["image"]).groups()
    base = f"{UPSTREAMS[host]}/v2/{repo}"
    target = f"catalog/{eid}"
    if not e["digest"]:
        raise CatalogError(NOT_HERE.format(e["title"], machine.platform()))
    rec = {"state": "fetching", "t": time.time(), "digest": e["digest"], "progress": "manifest"}
    _save(ctx, eid, rec)
    try:
        token = _token(e, opener)
        with _get(f"{base}/manifests/{e['digest']}", token, ", ".join(ACCEPT), opener) as r:
            raw, media = r.read(4 << 20), (r.headers.get("Content-Type") or "").split(";")[0]
        if "sha256:" + hashlib.sha256(raw).hexdigest() != e["digest"]:
            raise CatalogError("the manifest does not match the pinned digest: refusing")
        try:
            m, blobs = intake.parse_manifest(raw.decode())
        except intake.Refused as ex:
            raise CatalogError(f"not a single {machine.platform()} image: {ex}") from ex
        total = sum(b["size"] for b in blobs)
        done = 0
        with intake.registry_lock(root=True):           # what has() found stays until the manifest (image-gc)
            with tempfile.TemporaryDirectory(prefix="paas-catalog-", dir=os.environ.get("PAAS_CATALOG_TMP", "/var/tmp")) as tmp:
                for i, b in enumerate(blobs):
                    rec.update(progress=f"{done * 100 // max(total, 1)}% ({i}/{len(blobs)} parts)", size=total)
                    _save(ctx, eid, rec)
                    if not reg.has(target, b["digest"]):
                        f = Path(tmp) / b["digest"].split(":")[1]
                        h, n = hashlib.sha256(), 0
                        with _get(f"{base}/blobs/{b['digest']}", token, None, opener) as r, f.open("wb") as out:
                            while chunk := r.read(CHUNK):
                                n += len(chunk)
                                if n > b["size"]:
                                    raise CatalogError(f"blob {b['digest'][:19]} is larger than its manifest says")
                                h.update(chunk)
                                out.write(chunk)
                        if n != b["size"] or "sha256:" + h.hexdigest() != b["digest"]:
                            raise CatalogError(f"blob {b['digest'][:19]} does not match its digest: refusing")
                        if i == 0:                                # the config: this host runs images for its own processor only
                            c = safefs.load_json(f)
                            if not machine.is_ours(c):
                                raise CatalogError(f"image is {machine.named(c)}, not {machine.platform()}")
                        reg.push_blob(target, b["digest"], f)
                        f.unlink()
                    done += b["size"]
            got = reg.put_manifest(target, e["tag"], raw, media or m["mediaType"])     # tagged: readable, and never "untagged"
            if got and got != e["digest"]:
                raise CatalogError(f"the registry stored {got[:19]}, not the pinned digest")
    except (CatalogError, intake.Refused, urllib.error.URLError, OSError, ValueError) as ex:
        msg = str(getattr(ex, "reason", None) or ex)[:300]
        if isinstance(ex, urllib.error.URLError):               # "Name or service not known" of whom?
            msg = f"{host} answered HTTP {ex.code} ({msg})" if isinstance(ex, urllib.error.HTTPError) else f"{host} does not answer: {msg}"
        _save(ctx, eid, {"state": "failed", "t": time.time(), "digest": e["digest"], "error": msg})
        ctx.event("catalog.fetch_failed", app=eid, error=msg)
        raise CatalogError(f"{eid}: {msg}") from ex
    _save(ctx, eid, {"state": "ready", "t": time.time(), "digest": e["digest"], "size": total})
    ctx.event("catalog.fetched", app=eid, digest=e["digest"], bytes=total)
    return {"id": eid, "image": local_image(e), "size": total}


# ------------------------------------------------------------------------------------------ launch
def analysis(e: dict) -> dict:
    """What the launch wizard (onboarding.propose) needs, in the shape a repository analysis has."""
    pin = f"templates/catalog/apps.toml [{e['id']}]"
    claims = [
        {"kind": "app", "text": f"{e['title']} {e['tag']}: {e['about']}", "evidence": [pin, e["homepage"]], "detail": f"licence {e['license']}"},
        {"kind": "image", "text": "A reviewed image, pinned by digest", "evidence": [f"{e['image']}:{e['tag']}", e["digest"]],
         "detail": "fetched once into this server's registry, every part checked against its digest; it runs from there"},
        {"kind": "security", "text": f"Runs as user {e['user']} with a read-only root filesystem and no capabilities",
         "evidence": [f"data in volumes: {', '.join(f'{k} at {v}' for k, v in e['volumes'].items()) or 'none'}"],
         "detail": "it starts private: only a browser opened from Bridge reaches it until you publish it"},
        {"kind": "next", "text": e["first_step"], "evidence": [], "detail": None},
    ]
    return {"framework": "catalog", "label": f"{e['title']} {e['tag']} (ready-made)", "port": e["port"],
            "health_path": e["health_path"], "long_lived": e["long_lived"], "migrations": False,
            "sizing": {"memory": e["memory"], "memory_mib": None, "cpus": e["cpus"], "why": [f"{e['title']} needs about {size_text(e['memory'])}"]},
            "env": [], "claims": claims, "dockerfile": {"issues": []}, "db_portability": None, "platform_contract": None,
            "candidates": [], "catalog": e}


def compose(e: dict, name: str, image: str, host: str) -> str:
    q = json.dumps
    origin = e.get("origin") or f"upstream {e['image']}:{e['tag']} = {e['digest']}, copied into this server's registry"
    lines = [f"# {name}: {e['title']} {e['tag']} from the {e['id']} catalog entry (edit freely; Git is the source of truth)",
             f"# {origin}", "services:", "  web:",
             f"    image: {image}", f"    user: {q(e['user'])}", "    read_only: true"]
    if e["tmpfs"]:
        lines.append(f"    tmpfs: [{', '.join(q(t) for t in e['tmpfs'])}]")
    if e["env"]:
        lines.append("    environment:")
        lines += [f"      {k}: {q(v.replace('{host}', host))}" for k, v in sorted(e["env"].items())]
    if e["volumes"]:
        lines.append("    volumes:")
        lines += [f"      - {k}:{v}" for k, v in e["volumes"].items()]
    lines += ["    healthcheck:", f"      test: {q(e['health'])}", "      interval: 30s", "      start_interval: 2s",
              f"      start_period: {e['start_period']}", "      timeout: 5s", "      retries: 3",
              f"    stop_grace_period: {'30s' if e['long_lived'] else '15s'}"]
    if e["volumes"]:
        lines += ["", "volumes:"] + [f"  {k}: {{}}" for k in e["volumes"]]
    return "\n".join(lines) + "\n"


def paas_toml(e: dict, name: str, envs: list[str], hosts: dict, mem: str, private: bool) -> str:
    out = [f'name = "{name}"', 'route_service = "web"', f"port = {e['port']}", f'health_path = "{e["health_path"]}"', "",
           "[defaults]", f'memory = "{mem}"', f"cpus = {e['cpus']}",
           'strategy = "recreate"   # one copy at a time: two would write the same data', "wait_timeout = 180",
           f"drain_seconds = {10 if e['long_lived'] else 3}", ""]
    for env in envs:
        out += [f"[env.{env}]", f"hosts = {json.dumps(hosts[env])}"]
        if private:
            out.append(f"private = true   # {e['first_step']}; then delete this line")
        out.append("")
    if e["volumes"]:
        out += ["[backup]", f"volumes = {json.dumps(list(e['volumes']))}", ""]
    return "\n".join(out)
