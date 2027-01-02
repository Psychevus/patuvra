"""Images no release needs leave this server's registry and Docker's image store (`pctl image-gc`).

Up to 0.23 nothing removed an image: every upload, build, import and ready-made app stayed in the loopback registry,
and every image a deploy pulled stayed in Docker's store, so a server that deploys often fills its disk. Measured
on the registry `pctl setup` starts: 100 pushes of an app keep all 26 MB, and nothing in pctl deletes a manifest or
runs the registry's collector (release/evidence/apex3/image_gc-measured.txt).

What is kept, whatever its age:

* every image a stored release names (state/apps/*/*/releases): the active release, the previous one, the rollback
  targets prune_releases keeps, a canary, an interrupted deploy. The files are read as text and every reference to
  this server's registry is taken, so no field of a spec is missed;
* every image root's own record says ran (the last keep_releases + 1 releases of each environment, kept in the
  ledger directory, which the broker cannot write): a broker that deletes release directories cannot make root
  delete the images a rollback needs;
* every image the desired state names now (a release still to come, one waiting for approval);
* the ready-made apps' pinned images, and every image a container uses, running or stopped;
* the children of a kept index, and every manifest whose layers an upload in progress reuses (the intake's
  sessions: its begin() found them in the registry and the client will not send them);
* everything this collector first saw less than `image_gc_grace_days` ago (default 7): an upload whose commit is
  on its way, a build not deployed yet. The first run after an upgrade has seen nothing before, so it removes
  nothing.

How: under the deploy lock and the registry's push locks (intake.registry_lock: every push holds it shared, from
its first blob to its manifest), the registry's manifests are listed from its storage and the unwanted ones removed
there (their revision link and the tags that point to them: what the API's DELETE does; the API itself refuses
deletes from every client), then `registry garbage-collect` removes the layers no manifest names any more
and the registry is restarted. The restart is needed: a running registry keeps answering for the layers it just
removed (its in-memory descriptor cache), so the next push that reuses one skips sending it and stores a manifest
whose layer is gone, which no pull can complete (measured, the same evidence). Only the registry `pctl setup`
started is collected (the container paas-registry, this release's pinned image); one the owner runs is left alone.
In Docker's store an image goes when every name it has is a manifest of this server's registry that is not kept and
no container uses it. Images from other registries stay (named in the register as what is left).

Nothing is removed by `pctl image-gc` alone; `--apply` removes, and paas-image-gc.timer runs that once a day.
"""
from __future__ import annotations

import contextlib
import http.client
import json
import os
import re
import time
from pathlib import Path

import clock as clockmod
import imagetrust
from words import plural

LOCAL = "127.0.0.1:5000"
REPO = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*"
REF_RE = re.compile(r"127\.0\.0\.1:5000/(" + REPO + r")(?::([A-Za-z0-9_][A-Za-z0-9_.-]{0,127}))?(?:@(sha256:[0-9a-f]{64}))?")
REPO_RE = re.compile(REPO + r"\Z")
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
BASE = "/var/lib/registry/docker/registry/v2"
ROOT = BASE + "/repositories"
REVISION_RE = re.compile(re.escape(ROOT) + r"/(" + REPO + r")/_manifests/revisions/sha256/([0-9a-f]{64})/link\Z")
EMPTY_RE = re.compile(r"(?:" + re.escape(ROOT) + r"/" + REPO + r"/(?:_manifests/revisions|_layers)/sha256/[0-9a-f]{64}"
                      + r"|" + re.escape(BASE) + r"/blobs/sha256/[0-9a-f]{2}(?:/[0-9a-f]{64})?)\Z")
LAYER_RE = re.compile(re.escape(ROOT) + r"/" + REPO + r"/_layers/sha256/([0-9a-f]{64})/link\Z")
TAG = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}"
TAG_LINK_RE = re.compile(re.escape(ROOT) + r"/(" + REPO + r")/_manifests/tags/(" + TAG + r")/current/link:(sha256:[0-9a-f]{64})\Z")
DATA_RE = re.compile(re.escape(BASE) + r"/blobs/sha256/[0-9a-f]{2}/([0-9a-f]{64})/data\Z")
CONTAINER = "paas-registry"
CONFIG = "/etc/distribution/config.yml"
RECORD = "images.json"                     # in the ledger directory (jobs.mirror_dir): root's alone
RECORD_MAX = 8 << 20
FILE_MAX = 1 << 20                         # a release's file read for references: larger ones are not a release's
RELEASES_MAX = 20000
GRACE_DAYS = 7
LEFT_DAYS = 30                             # what a Compose import copied and nothing names (`left_over`)
INDEX_TYPES = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
ACCEPT = INDEX_TYPES + ("application/vnd.oci.image.manifest.v1+json",
                        "application/vnd.docker.distribution.manifest.v2+json")
LOCK_WAIT = 120


class GcError(Exception):
    pass


def refs_in(text: str) -> set[tuple[str, str | None, str | None]]:
    """(repository, tag or None, digest or None) of every reference to this server's registry in a text."""
    return {(m.group(1), m.group(2), m.group(3)) for m in REF_RE.finditer(text or "")}


# ------------------------------------------------------------------------------------------- root's record
def record_path(p, ctx) -> Path:
    import jobs
    return jobs.mirror_dir(ctx) / RECORD


def load_record(p, ctx) -> dict:
    import safefs
    try:
        r = safefs.load_json(record_path(p, ctx), limit=RECORD_MAX)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        raise GcError(f"root's image record cannot be read: {e}") from e
    ran = r.get("ran", {}) if isinstance(r, dict) else None
    if not isinstance(ran, dict) or not all(isinstance(v, list) and all(isinstance(x, dict) for x in v) for v in ran.values()) or \
            not isinstance(r.get("seen", {}), dict):
        raise GcError(f"root's image record cannot be read: {record_path(p, ctx)} does not hold what it should")     # not "nothing ran"
    return r


def save_record(p, ctx, rec: dict) -> None:
    import jobs
    jobs.make_ledger(ctx)
    p.write_atomic(record_path(p, ctx), json.dumps(rec, indent=1, sort_keys=True))


def _lock(ctx) -> Path:
    import jobs
    return jobs.make_ledger(ctx) / ".images.lock"


def ran_kept(ctx) -> int:
    return max(int(ctx.p.get("keep_releases") or 5), 2) + 1


def images_of(spec: dict) -> list[str]:
    out = set()
    for s in ((spec.get("compose") or {}).get("services") or {}).values():
        img = s.get("image") if isinstance(s, dict) else None
        if isinstance(img, str) and img:
            out.add(img)
    return sorted(out)


def note_active(p, ctx, spec: dict) -> None:
    """A release became active (pctl.record): root keeps which images it ran, outside the broker's trees. Never fails
    the deploy that calls it; outside root (the broker) there is nothing to note."""
    if os.geteuid() != 0 or p.in_broker():
        return
    import aside
    with aside.part(p, ctx, "the record of which images ran"):
        with p.flocked(_lock(ctx)):
            rec = load_record(p, ctx)
            key = f"{spec['app']}/{spec['env']}"
            ran = rec.setdefault("ran", {})
            old = [r for r in (ran.get(key) or []) if isinstance(r, dict) and r.get("release") != spec["release"]]
            ran[key] = [{"release": spec["release"], "images": images_of(spec), "ts": p.iso()}, *old][:ran_kept(ctx)]
            save_record(p, ctx, rec)


def forget(p, ctx, app: str, env: str) -> None:
    """An environment was destroyed: what it ran is no longer kept for it."""
    if os.geteuid() != 0 or p.in_broker():
        return
    with contextlib.suppress(Exception):
        with p.flocked(_lock(ctx)):
            rec = load_record(p, ctx)
            if (rec.get("ran") or {}).pop(f"{app}/{env}", None) is not None:
                save_record(p, ctx, rec)


# --------------------------------------------------------------------------------------------- what is kept
def _add(want: dict, tags: dict, why: str, text: str) -> None:
    for repo, tag, digest in refs_in(text):
        if digest:
            want.setdefault((repo, digest), why)
        elif tag:
            tags.setdefault((repo, tag), why)


def release_texts(p, ctx):
    """(where, text) of every stored release's files, read without following a link, each at most FILE_MAX.
    Read as text, not through pctl.stored_spec's id check: what is found here is only ever kept, so an edited file
    makes root keep more, never remove; what a rollback needs is kept by root's own record of what ran."""
    import safefs
    base = ctx.state / "apps"
    n = 0
    for rdir in sorted(base.glob("*/*/releases/*")) if base.is_dir() else []:
        if rdir.is_symlink() or not rdir.is_dir():
            continue
        n += 1
        if n > RELEASES_MAX:
            raise GcError(f"more than {RELEASES_MAX} stored releases: not collecting (what is needed is unclear)")
        for name in ("compose.json", "spec.json", "override.json"):
            try:
                yield f"{rdir.parent.parent.parent.name}/{rdir.parent.parent.name}/{rdir.name[:12]}", \
                    safefs.read_text(rdir / name, errors="replace", limit=FILE_MAX)
            except FileNotFoundError:
                continue
            except OSError as e:
                raise GcError(f"release {rdir} cannot be read ({e}): not collecting") from e


def desired_text(p, ctx) -> str:
    """Every reference to this server's registry in the desired state's applied commit (its apps/ tree)."""
    repo = ctx.repo
    if not (repo / ".git").exists():
        return ""
    r = p.git(ctx, "-C", str(repo), "grep", "-I", "-h", "-o", "-E", r"127\.0\.0\.1:5000/[A-Za-z0-9._/:@-]+",
              "HEAD", "--", "apps", check=False, timeout=120)
    if r.returncode not in (0, 1):                  # 1: no match
        raise GcError(f"the desired state cannot be searched (git grep {r.returncode}): not collecting")
    return r.stdout


def catalog_text() -> str:
    with contextlib.suppress(Exception):
        import catalog
        return "\n".join(catalog.local_image(e) for e in catalog.entries().values())
    return ""


def container_images(p) -> tuple[set[str], set[str]]:
    """(image ids, repo digests) of every container, running or stopped."""
    ids = p.run(["docker", "ps", "-aq", "--no-trunc"], check=False).stdout.split()
    used, names = set(), set()
    for i in range(0, len(ids), 200):
        r = p.run(["docker", "inspect", "--format", "{{.Image}}", *ids[i:i + 200]], check=False)
        used |= {x.strip() for x in r.stdout.split() if x.strip().startswith("sha256:")}
    if used:
        r = p.run(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", *sorted(used)], check=False)
        for line in r.stdout.splitlines():
            with contextlib.suppress(ValueError):
                names |= {x for x in json.loads(line) or [] if isinstance(x, str)}
    return used, names


def session_blobs(p, ctx, state: Path | None = None) -> set[str]:
    """The layers that uploads count on and did not send: those in progress, and those root has not taken yet."""
    import intake
    import outbox
    import safefs
    out: set[str] = set()
    for meta in outbox.held(Path(state or intake.STATE)):
        with contextlib.suppress(ValueError, KeyError, TypeError, AttributeError):
            if not meta["delivered"] and time.time() - float(meta.get("t", 0)) > intake.SESSION_TTL:
                continue
            m = safefs.loads(meta["manifest"])
            blobs = [m["config"]["digest"], *[b["digest"] for b in m.get("layers") or []]]
            missing = set(meta.get("missing") or {})
            out |= {b for b in blobs if isinstance(b, str) and DIGEST_RE.match(b) and b not in missing}
    return out


def wanted(p, ctx, rec: dict, names: set[str] = frozenset()) -> tuple[dict, dict]:
    """({(repo, digest): why}, {(repo, tag): why}) of what nothing may remove."""
    want: dict = {}
    tags: dict = {}
    for where, text in release_texts(p, ctx):
        _add(want, tags, f"release {where}", text)
    for key, runs in (rec.get("ran") or {}).items():
        for r in runs if isinstance(runs, list) else []:
            if isinstance(r, dict):
                _add(want, tags, f"ran {key} {str(r.get('release'))[:12]}", "\n".join(map(str, r.get("images") or [])))
    _add(want, tags, "desired state", desired_text(p, ctx))
    _add(want, tags, "ready-made app", catalog_text())
    _add(want, tags, "a container uses it", "\n".join(names))
    return want, tags


# ------------------------------------------------------------------------------------------ the registry
def container(ctx, p=None) -> str:
    """The registry's container: registry_container in platform.toml, else the one found on this server
    (standalone.registry_name: paas-registry, or poc/seed.sh's poc-registry), else paas-registry. 0.24 read only the
    setting, which a server installed by the PoC path before 0.24 does not have and an upgrade never adds: the
    collection and the settle skipped its registry, which kept accepting deletes."""
    name = ctx.p.get("registry_container")
    if name:
        name = str(name)
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", name):
            raise GcError(f"registry_container {name!r} is not a container name")
        return name
    if p is None:
        return CONTAINER
    import standalone
    return standalone.registry_name(p)


def ours(p, c: str = CONTAINER) -> tuple[bool, str]:
    """Is the loopback registry this server's own: the container `pctl setup` started (paas.platform, the pinned
    image)? Only that one is collected."""
    import standalone
    r = p.run(["docker", "inspect", "--type", "container", c], check=False)     # not its volume
    if r.returncode != 0:
        return False, f"no registry container of this server's own ({c})"
    try:
        info = json.loads(r.stdout)[0]
    except (ValueError, IndexError) as e:
        return False, f"docker inspect {c}: {e}"
    if not (info.get("State") or {}).get("Running"):
        return False, f"{c} is not running"
    if ((info.get("Config") or {}).get("Labels") or {}).get("paas.platform") != "true":
        return False, f"{c} is not the platform's (no paas.platform label)"
    pin = standalone.REGISTRY_IMAGE.split("@", 1)[1]
    img = p.run(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", str(info.get("Image"))], check=False)
    if pin not in img.stdout:
        return False, f"{c} runs another image than {standalone.REGISTRY_IMAGE.split('@')[0]}@{pin[:19]}"
    return True, ""


def _find(p, where: str, *expr: str, c: str = CONTAINER) -> list[str]:
    r = p.run(["docker", "exec", c, "find", where, *expr], check=False, timeout=600)
    if r.returncode != 0 and "No such file" not in r.stderr:
        raise GcError(f"the registry's storage cannot be listed: {r.stderr.strip()[:200]}")
    return [x.strip() for x in r.stdout.splitlines()]


def stored(p, c: str = CONTAINER) -> list[tuple[str, str]]:
    """Every manifest the registry holds, tagged or not: its storage's revision links."""
    out = []
    for line in _find(p, ROOT, "-path", "*/_manifests/revisions/sha256/*/link", "-type", "f", c=c):
        m = REVISION_RE.match(line)
        if m:
            out.append((m.group(1), "sha256:" + m.group(2)))
    return sorted(set(out))


def tag_links(p, c: str = CONTAINER) -> dict[tuple[str, str], list[str]]:
    """(repository, digest) -> the tags that point to it now: each tag's current link in the storage."""
    r = p.run(["docker", "exec", c, "find", ROOT, "-path", "*/_manifests/tags/*/current/link", "-type", "f",
               "-exec", "grep", "-H", "", "{}", "+"], check=False, timeout=600)
    if r.returncode not in (0, 1) and "No such file" not in r.stderr:
        raise GcError(f"the registry's tags cannot be read: {r.stderr.strip()[:200]}")
    out: dict[tuple[str, str], list[str]] = {}
    for line in r.stdout.splitlines():
        m = TAG_LINK_RE.match(line.strip())
        if m:
            out.setdefault((m.group(1), m.group(3)), []).append(m.group(2))
    return out


def unlink_manifest(p, c: str, repo: str, digest: str, tags: list[str]) -> None:
    """What the registry's DELETE does, done in its storage: the manifest's revision link and every tag that points
    to it go, so its collector no longer marks it. The registry runs with deletes off (standalone.REGISTRY_ENV,
    R11-27): its API refuses a DELETE from any client, the intake's included, and only root, through the
    container, removes. Paths are built from names checked against the storage's layout; a tag's directory is the
    only thing removed recursively (its current link and its index of earlier digests)."""
    if not (REPO_RE.match(repo) and DIGEST_RE.match(digest)):
        raise GcError(f"not a manifest of this registry: {repo}@{digest[:19]}")
    link = f"{ROOT}/{repo}/_manifests/revisions/sha256/{digest[7:]}/link"
    dirs = [f"{ROOT}/{repo}/_manifests/tags/{t}" for t in tags if re.fullmatch(TAG, t)]
    r = p.run(["docker", "exec", c, "rm", "-f", "--", link], check=False, timeout=120)
    if r.returncode != 0:
        raise GcError(f"{repo}@{digest[:19]} could not be removed: {(r.stderr or r.stdout).strip()[:200]}")
    if dirs:
        r = p.run(["docker", "exec", c, "rm", "-rf", "--", *dirs], check=False, timeout=120)
        if r.returncode != 0:
            raise GcError(f"the tags of {repo}@{digest[:19]} could not be removed: {(r.stderr or r.stdout).strip()[:200]}")


def tidy(p, c: str = CONTAINER) -> dict:
    """What `registry garbage-collect` leaves behind, a few KiB each and for ever (18 KiB a deploy, measured): the
    directory of each deleted manifest and of each removed layer, and a repository's link to a layer that is gone.
    Under the same locks, before the restart. rm -f and rmdir on paths checked against the storage's layout, never
    rm -r: a directory that is not empty stays."""
    data = {m.group(1) for x in _find(p, BASE + "/blobs", "-path", "*/data", "-type", "f", c=c) if (m := DATA_RE.match(x))}
    links = [x for x in _find(p, ROOT, "-path", "*/_layers/sha256/*/link", "-type", "f", c=c)
             if (m := LAYER_RE.match(x)) and m.group(1) not in data]
    for i in range(0, len(links), 200):
        p.run(["docker", "exec", c, "rm", "-f", "--", *links[i:i + 200]], check=False, timeout=600)
    n = 0
    for _ in range(2):                         # a layer's directory, then the two-letter one it was the last of
        empty = [x for x in _find(p, BASE, "-type", "d", "-empty", c=c) if EMPTY_RE.match(x)]
        for i in range(0, len(empty), 200):
            p.run(["docker", "exec", c, "rmdir", "--", *empty[i:i + 200]], check=False, timeout=600)
        n += len(empty)
    return {"layer_links": len(links), "empty_dirs": n}


def registry_bytes(p, c: str = CONTAINER) -> int | None:
    r = p.run(["docker", "exec", c, "du", "-sk", "/var/lib/registry"], check=False, timeout=600)
    with contextlib.suppress(ValueError, IndexError):
        return int(r.stdout.split()[0]) * 1024
    return None


def manifest(reg, repo: str, ref: str) -> tuple[dict, str] | None:
    code, h, body = reg._req("GET", f"/v2/{repo}/manifests/{ref}", headers={"Accept": ", ".join(ACCEPT)}, timeout=60)
    if code != 200:
        return None
    import safefs
    with contextlib.suppress(ValueError):
        m = safefs.loads(body)
        return (m if isinstance(m, dict) else {}), h.get("docker-content-digest", "")
    return None


def blobs_of(m: dict) -> set[str]:
    out = {str((m.get("config") or {}).get("digest") or "")}
    out |= {str(b.get("digest") or "") for b in m.get("layers") or [] if isinstance(b, dict)}
    return {b for b in out if DIGEST_RE.match(b)}


def wait_ready(reg, seconds: int = 60) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        with contextlib.suppress(OSError, Exception):
            if reg._req("GET", "/v2/", timeout=5)[0] == 200:
                return True
        time.sleep(0.5)
    return False


# ------------------------------------------------------------------------------------------- the plan, the run
def left_over(repo: str, age: float, asked: bool) -> bool:
    """The newest image of a repository stays though nothing names it, for somebody may be about to deploy it. Where only a Compose import writes
    (import/APP/SERVICE) the commit follows the copy at once, or by hand within days (`--out`): one that failed or was only tried left its images here
    for ever, and so did a service that its app no longer has (R14-283). `asked`: a person named this repository."""
    return repo.startswith("import/") and (asked or age >= LEFT_DAYS * 86400)


def plan(p, ctx, reg=None, clock=None, rec: dict | None = None, only: set[str] | None = None,
         grace_days: float | None = None) -> dict:
    """What a collection would remove now, and why the rest stays. Changes nothing but root's first-seen times in
    `rec` (collect() saves them). only: these repositories alone are candidates (the rest is kept as it is);
    grace_days: instead of image_gc_grace_days."""
    import intake
    clock = clock or time.time
    t = clock()
    reg = reg or intake.Registry(LOCAL)
    rec = load_record(p, ctx) if rec is None else rec
    grace = float(ctx.p.get("image_gc_grace_days", GRACE_DAYS) if grace_days is None else grace_days) * 86400
    c = container(ctx, p)
    used, names = container_images(p)
    want, tags = wanted(p, ctx, rec, names)
    out = {"registry": None, "local": None, "kept": {}, "remove": [], "local_remove": [], "grace_days": grace / 86400}
    seen = rec["seen"] = {k: v for k, v in (rec.get("seen") or {}).items() if not clockmod.ahead(v, t)}
    ok, why = ours(p, c)
    keys_now = set()
    if ok:
        manifests = stored(p, c)
        for repo, tag in sorted(tags):                       # a tag a release names: what it points to now
            got = manifest(reg, repo, tag)
            if got and got[1]:
                want.setdefault((repo, got[1]), tags[(repo, tag)] + f" (tag {tag})")
        here = set(manifests)
        for (repo, digest), why_ in list(want.items()):      # an index keeps its children
            if (repo, digest) in here:
                got = manifest(reg, repo, digest)
                if got and (got[0].get("mediaType") in INDEX_TYPES or "manifests" in got[0]):
                    for ch in got[0].get("manifests") or []:
                        if isinstance(ch, dict) and DIGEST_RE.match(str(ch.get("digest") or "")):
                            want.setdefault((repo, ch["digest"]), f"{why_} (index)")
        busy = session_blobs(p, ctx)
        newest: dict[str, float] = {}
        for repo, digest in manifests:
            k = f"{repo}@{digest}"
            keys_now.add(k)
            seen.setdefault(k, t)
            newest[repo] = max(newest.get(repo, 0), float(seen[k]))
        for repo, digest in manifests:
            k = f"{repo}@{digest}"
            if (repo, digest) in want:
                out["kept"][k] = want[(repo, digest)]
            elif only is not None and repo not in only:
                out["kept"][k] = "not one of the repositories asked for"
            elif t - float(seen[k]) < grace:
                out["kept"][k] = "first seen less than the grace period ago"
            elif float(seen[k]) >= newest[repo] and not left_over(repo, t - float(seen[k]), only is not None):
                out["kept"][k] = "the newest of its repository"
            else:
                out["remove"].append({"repo": repo, "digest": digest, "first_seen": p.iso(float(seen[k]))})
        if busy and out["remove"]:
            still = []
            for v in out["remove"]:
                got = manifest(reg, v["repo"], v["digest"])
                if got is None or blobs_of(got[0]) & busy:
                    out["kept"][f"{v['repo']}@{v['digest']}"] = "an upload in progress reuses its layers" if got else \
                        "its manifest cannot be read now"
                else:
                    still.append(v)
            out["remove"] = still
        out["registry"] = {"manifests": len(manifests), "kept": len(manifests) - len(out["remove"])}
    else:
        out["registry"] = {"skipped": why}
    r = p.run(["docker", "image", "ls", "-a", "-q", "--no-trunc"], check=False)   # -a: Docker 29 hides untagged ones
    ids = sorted(set(r.stdout.split()))
    wanted_names = {f"{LOCAL}/{repo}@{d}" for repo, d in want}
    images = []
    for i in range(0, len(ids), 200):
        q = p.run(["docker", "image", "inspect", "--format",
                   "{{json .Id}} {{json .RepoTags}} {{json .RepoDigests}} {{json .Size}}", *ids[i:i + 200]], check=False)
        for line in q.stdout.splitlines():
            with contextlib.suppress(ValueError):
                iid, rtags, rdig, size = (json.loads(x) for x in line.split(" ", 3))
                images.append((iid, rtags or [], rdig or [], int(size or 0)))
    for iid, rtags, rdig, size in images:
        k = f"local {iid}"
        keys_now.add(k)
        seen.setdefault(k, t)
        if iid in used or rtags or not rdig or not all(d.startswith(LOCAL + "/") for d in rdig):
            continue
        if only is not None and not all(d[len(LOCAL) + 1:].split("@", 1)[0] in only for d in rdig):
            continue
        if set(rdig) & wanted_names:
            continue
        if t - float(seen[k]) < grace:
            continue
        out["local_remove"].append({"id": iid, "names": sorted(rdig), "bytes": size})
    out["local"] = {"images": len(images), "remove": len(out["local_remove"])}
    for k in list(seen):
        if k not in keys_now:
            del seen[k]
    return out


@contextlib.contextmanager
def _registry_quiet(p, ctx):
    """The deploy lock (no deploy pulls while the registry restarts), root's push lock and the intake's, exclusive."""
    import intake
    with p.locked(ctx), intake.registry_lock(exclusive=True, root=True, wait=LOCK_WAIT), \
            intake.registry_lock(exclusive=True, root=False, wait=LOCK_WAIT):
        yield


def _settle(p, ctx, reg) -> dict:
    """The registry `pctl setup` started refuses deletes (standalone.REGISTRY_ENV); one started before 0.24
    is created again on its volume. The caller holds _registry_quiet."""
    import standalone
    c = container(ctx, p)
    r = p.run(["docker", "inspect", "--type", "container", c], check=False)
    if r.returncode != 0:
        return {"absent": f"no registry container ({c})"}       # a server whose images come from elsewhere
    try:
        info = json.loads(r.stdout)[0]
    except (ValueError, IndexError) as e:
        raise GcError(f"docker inspect {c}: {e}") from e
    if standalone.registry_current(info):
        return {"current": True}
    if not standalone.registry_recreatable(info):
        return {"skipped": f"{c} was not started by pctl setup: start it with "
                           + " ".join(f"-e {e}" for e in standalone.REGISTRY_ENV) + " so that it refuses deletes"}
    ok, why = ours(p, c)
    if not ok:
        return {"skipped": why}
    standalone.recreate_registry(p, c)
    if not wait_ready(reg):
        raise GcError(f"{c} did not answer after it was created again")
    ctx.event("registry.settled", container=c, settings=[*standalone.REGISTRY_ENV, standalone.REGISTRY_LOG])
    return {"recreated": True}


def settle(p, ctx, reg=None) -> dict:
    """`pctl image-gc --settle` (bootstrap, at every upgrade): see _settle."""
    import intake
    if p.in_broker():
        raise GcError("pctl image-gc runs as root, outside the broker")
    with _registry_quiet(p, ctx):
        r = _settle(p, ctx, reg or intake.Registry(LOCAL))
    note_settled(p, ctx, r)
    return r


def note_settled(p, ctx, r: dict) -> None:
    """Root's record of the last settle, published for the doctor: a registry left with its old settings (it may
    still accept deletes) is a finding, not a line in the upgrade's log that nobody reads."""
    try:
        with p.flocked(_lock(ctx)):
            rec = load_record(p, ctx)
            rec["settled"] = {**{k: str(v)[:300] if isinstance(v, str) else v for k, v in r.items()}, "ts": p.iso()}
            save_record(p, ctx, rec)
            publish_status(p, ctx, rec.get("last") or {}, rec["settled"])
    except Exception as e:  # noqa: BLE001 - the settle itself is done; the doctor's record of it is not (said)
        with contextlib.suppress(Exception):
            p.log("error", "images: the record of the registry's settle was not written; the doctor cannot judge it",
                  error=f"{type(e).__name__}: {str(e)[:200]}")


def collect(p, ctx, apply: bool = False, reg=None, clock=None, only: set[str] | None = None,
            grace_days: float | None = None) -> dict:
    """`pctl image-gc [--apply] [--repository NAME] [--grace-days N]`. Without apply: the plan. With it: remove,
    record the outcome."""
    import intake
    import outbox
    if p.in_broker():
        raise GcError("pctl image-gc runs as root, outside the broker")
    if only is not None and not all(REPO_RE.match(r) for r in only):
        raise GcError("--repository takes a repository name of this server's registry")
    if not apply:
        return plan(p, ctx, reg=reg, clock=clock, rec=load_record(p, ctx), only=only, grace_days=grace_days)
    if not ctx.p.get("image_gc", True):
        return {"skipped": "image_gc = false in platform.toml"}
    if why := clockmod.doubt(p, ctx):                # every image would have been without a user for long enough
        return {"skipped": why}
    reg = reg or intake.Registry(LOCAL)
    t0 = time.time()
    res: dict = {"ts": p.iso(), "ok": False}
    try:
        with _registry_quiet(p, ctx), p.flocked(_lock(ctx)):
            res["settled"] = _settle(p, ctx, reg)
            rec = load_record(p, ctx)
            rec["settled"] = {**res["settled"], "ts": p.iso()}
            pl = plan(p, ctx, reg=reg, clock=clock, rec=rec, only=only, grace_days=grace_days)
            c = container(ctx, p)
            res.update({"registry": pl["registry"], "local": pl["local"], "removed": [], "local_removed": [],
                        "kept": pl["kept"]})
            if pl["remove"]:
                before = registry_bytes(p, c)
                tl = tag_links(p, c)
                for v in pl["remove"]:
                    unlink_manifest(p, c, v["repo"], v["digest"], tl.get((v["repo"], v["digest"]), []))
                    res["removed"].append(f"{v['repo']}@{v['digest']}")
                g = p.run(["docker", "exec", c, "registry", "garbage-collect", CONFIG], check=False, timeout=3600)
                if g.returncode != 0:
                    raise GcError(f"registry garbage-collect failed: {(g.stderr or g.stdout).strip()[-300:]}")
                res["blobs_eligible"] = sum("blob eligible for deletion" in x for x in (g.stdout + g.stderr).splitlines())
                res["tidied"] = tidy(p, c)
                p.run(["docker", "restart", "-t", "10", c], check=False, timeout=120)
                if not wait_ready(reg):
                    raise GcError(f"{c} did not answer after its restart")
                outbox.refresh(Path(ctx.p.get("intake_feed_dir") or intake.FEED), reg)
                after = registry_bytes(p, c)
                if before is not None and after is not None:
                    res["registry"]["freed_bytes"] = max(before - after, 0)
                    res["registry"]["bytes"] = after
            freed = 0
            for v in pl["local_remove"]:
                r = p.run(["docker", "image", "rm", *v["names"]], check=False, timeout=300)
                if r.returncode == 0:
                    res["local_removed"].append(v["id"])
                    freed += v["bytes"]
            res["local"]["freed_bytes"] = freed
            imagetrust.forget(ctx, res["removed"], list(pl["kept"]))
            res["ok"] = True
            rec["last"] = {**{k: v for k, v in res.items() if k != "kept"}, "removed": res["removed"][:50],
                           "local_removed": res["local_removed"][:50], "seconds": round(time.time() - t0, 1)}
            save_record(p, ctx, rec)
            publish_status(p, ctx, rec["last"], rec.get("settled"))
    except (GcError, p.PctlError, OSError, TimeoutError, http.client.HTTPException) as e:
        res["error"] = str(e)[:400]
        with contextlib.suppress(Exception), p.flocked(_lock(ctx)):
            rec = load_record(p, ctx)
            rec["last"] = {**{k: v for k, v in res.items() if k != "kept"}, "removed": res.get("removed", [])[:50],
                           "seconds": round(time.time() - t0, 1)}
            save_record(p, ctx, rec)
            publish_status(p, ctx, rec["last"], rec.get("settled"))
        ctx.event("images.collect_failed", error=res["error"])
        raise GcError(res["error"]) from e
    ctx.event("images.collected", removed=len(res["removed"]), local_removed=len(res["local_removed"]),
              freed_bytes=(res["registry"] or {}).get("freed_bytes", 0) + res["local"].get("freed_bytes", 0))
    return res


STATUS = "cache/image-gc.json"      # in the state tree: when the last collection ran and how it ended, for Bridge


def publish_status(p, ctx, last: dict, settled: dict | None = None) -> None:
    """Root: what the broker's doctor may know of the last collection (its time, whether it failed and why) and of
    the last settle of the registry, beside root's record, which the broker cannot read. Never fails the collection."""
    with contextlib.suppress(Exception):
        f = ctx.state / STATUS
        f.parent.mkdir(parents=True, exist_ok=True)
        out = {k: last.get(k) for k in ("ts", "ok", "error")}
        if isinstance(settled, dict):
            out["settled"] = {k: settled[k] for k in ("skipped", "current", "recreated", "absent", "ts") if k in settled}
        p.write_atomic(f, json.dumps(out))


def status(p, ctx) -> dict:
    """The last collection (doctor, Bridge): root reads its own record; the broker, which cannot (0.24.0 gate round
    1: its doctor opened root's ledger and was refused), reads what root published for it."""
    with contextlib.suppress(Exception):
        if p.in_broker():
            import safefs
            r = safefs.load_json(ctx.state / STATUS, limit=4096)
            return r if isinstance(r, dict) else {}
        try:
            rec = load_record(p, ctx)
        except GcError as e:                     # every collection stops on it, and none can write that down
            return {"error": str(e), "ts": p.iso()}
        return {**(rec.get("last") or {}), **({"settled": rec["settled"]} if isinstance(rec.get("settled"), dict) else {})}
    return {}


def said(r: dict, what: str, caches: dict | None = None) -> str:
    """`pctl image-gc` at a terminal: what was done, or what would go and why each image that stays does."""
    reg, mib = r.get("registry") or {}, lambda n: f"{n / 1048576:.1f} MiB"
    if what == "settle":
        return "image-gc: the registry " + ("was created again with this release's settings: it refuses deletes, and logs requests only" if r.get("recreated") else "refuses deletes" if r.get("current") else
                                            f"is left as it is ({r.get('skipped')})")
    if what == "apply":
        if r.get("skipped"):
            return r["skipped"]
        return (f"image-gc: {plural(len(r['removed']), 'image')} removed from the registry"
                + (f", {mib(reg['freed_bytes'])} freed" if reg.get("freed_bytes") is not None else "") + (f" ({reg['skipped']})" if reg.get("skipped") else "")
                + f"; {plural(len(r['local_removed']), 'image')} removed from Docker's store, {mib(r['local']['freed_bytes'])}"
                + (f"; {plural(len(caches['removed']), 'build cache')}, {mib(caches['freed_bytes'])}" if caches and caches.get("removed") else ""))
    kept = sorted(r["kept"].items())
    short = lambda name: name[:name.find("@") + 20] if "@" in name else name[:80]                  # noqa: E731 - repository@sha256:abcdefabcdef
    return "\n".join([
        "image-gc (plan; --apply removes): registry: " + (reg.get("skipped") or f"{plural(reg['manifests'], 'image')}, {len(r['remove'])} would go"),
        f"Docker's store: {plural(r['local']['images'], 'image')}, {r['local']['remove']} would go",
        *(f"  remove {v['repo']}@{v['digest'][:19]} (first seen {v['first_seen']})" for v in r["remove"][:50]),
        *(f"  remove local {', '.join(v['names'])[:120]}" for v in r["local_remove"][:50]),
        *(f"  keep {short(name)}: {why}" for name, why in kept[:50]),
        *([f"  and {len(kept) - 50} more that stay (--json shows all)"] if len(kept) > 50 else [])])
