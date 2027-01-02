"""Any public image into this server's registry, pinned: the image half of Compose import.

`resolve` turns a reference as people write it (postgres:16, ghcr.io/owner/app:1.2) into the one image for this server's processor it
names today: the manifest's sha256, its config (user, ports, volumes, healthcheck) and its size. `copy` then moves
exactly those bytes into the loopback registry (every blob checked against its digest while it streams to disk) and
answers 127.0.0.1:5000/<target>@<digest>, which is what a release runs. A tag that moves upstream later changes
nothing here; updating is a new import.

Only public registries over HTTPS, anonymous pulls (the bearer-token challenge every registry speaks). A registry
host that resolves to a loopback, private or link-local address is refused: a Compose file is untrusted input and
must not make this server fetch from its own network. While copying, two things are read from the layers: /etc/passwd, so
an image that names its user (USER postgres) can be run as that numeric uid, and who owns the folders its data lives in,
which is how an image that starts as root says which user it means to be.

A registry that does not answer, or cuts a download off, is asked again (TRIES); after that the reason is an ImageError
that names it. What was copied until then stays in this server's registry, and the next try goes on from there.
"""
from __future__ import annotations

import functools
import gzip
import hashlib
import http.client
import json
import os
import re
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
import machine

REGISTRY = "127.0.0.1:5000"
DOCKER_HUB = "registry-1.docker.io"
INDEX_TYPES = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
MANIFEST_TYPES = ("application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(:[0-9]{1,5})?\Z")
PATH_RE = re.compile(r"^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*){0,6}\Z")
TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}\Z")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
TARGET_RE = re.compile(r"^[a-z0-9][a-z0-9/_-]{0,120}\Z")
CHUNK = 1024 * 1024
PASSWD_MAX = 1 << 20
TRIES, PAUSE = 4, 3.0          # how often a registry is asked, and the seconds before the second time (then twice as long)


class ImageError(Exception):
    pass


# ------------------------------------------------------------------------------------------ references
def parse_ref(ref: str) -> dict:
    """{host, repo, tag, digest, display} for a reference; Docker Hub's short names get their real path."""
    ref = str(ref or "").strip()
    if not ref or len(ref) > 300 or any(c.isspace() for c in ref):
        raise ImageError(f"not an image reference: {ref[:60]!r}")
    name, _, digest = ref.partition("@")
    if digest and not DIGEST_RE.match(digest):
        raise ImageError(f"{ref}: the digest must be sha256:<64 hex>")
    tag = ""
    slash = name.rfind("/")
    if ":" in name[slash + 1:]:
        name, tag = name.rsplit(":", 1)
        if not TAG_RE.match(tag):
            raise ImageError(f"{ref}: {tag!r} is not a valid tag")
    first, _, rest = name.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        host, path = first.lower(), rest
    else:
        host, path = "docker.io", name
    if host in ("docker.io", "index.docker.io", "registry-1.docker.io"):
        host = "docker.io"
        if "/" not in path:
            path = "library/" + path
    if not PATH_RE.match(path):
        raise ImageError(f"{ref}: {path!r} is not a valid repository path")
    if host != "docker.io" and not HOST_RE.match(host):
        raise ImageError(f"{ref}: {host!r} is not a registry this server can reach (a public host name)")
    tag = tag or ("" if digest else "latest")
    short = path[8:] if host == "docker.io" and path.startswith("library/") else path
    display = ("" if host == "docker.io" else host + "/") + short + (f":{tag}" if tag else "") + (f"@{digest}" if digest else "")
    return {"host": host, "repo": path, "tag": tag, "digest": digest, "display": display}


def _public(host: str) -> bool:
    import onboarding
    return onboarding._public_host(host.split(":")[0])


# ------------------------------------------------------------------------------------------ upstream
class _Redirect(urllib.request.HTTPRedirectHandler):
    """Blob downloads redirect to a storage host: HTTPS only, and the registry token never travels to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is None:
            return None
        u = urllib.parse.urlsplit(new.full_url)
        if u.scheme != "https":
            raise urllib.error.URLError(f"refusing a redirect to {u.scheme}")
        if u.netloc != urllib.parse.urlsplit(req.full_url).netloc:
            new.remove_header("Authorization")
        return new


@functools.cache
def _opener():
    """Made when it is first asked for something: it reads every certificate authority of the system, 28 ms of CPU each time, and a timer loads
    this module every minute."""
    return urllib.request.build_opener(_Redirect())


def _urlopen(*a, **k):
    return _opener().open(*a, **k)


def _challenge(header: str) -> dict:
    if not header.lower().startswith("bearer "):
        return {}
    return {k.lower(): v for k, v in re.findall(r'(\w{1,40})="([^"]*)"', header[7:])}


def _tried(host: str, once):
    """once(), again when the registry gave no whole answer: a cut connection, a timeout, a 5xx. Not on a clear no."""
    for n in range(1, TRIES + 1):
        try:
            return once()
        except (OSError, http.client.HTTPException) as e:              # URLError, HTTPError and timeouts are OSErrors
            if isinstance(e, urllib.error.HTTPError) and (e.code < 500 or n == TRIES):
                raise
            if n == TRIES:
                raise ImageError(f"{host} does not answer this server ({str(getattr(e, 'reason', None) or e)[:160] or type(e).__name__}), "
                                 f"asked {TRIES} times. Run the import again later: what was copied is kept") from e
        time.sleep(PAUSE * 2 ** (n - 1))


class Upstream:
    """One repository on one public registry, with the anonymous token its challenge asks for."""

    def __init__(self, host: str, repo: str, opener=None, public=_public):
        self.host, self.repo, self.opener, self.token = host, repo, opener or _urlopen, ""
        self.base = f"https://{DOCKER_HUB if host == 'docker.io' else host}/v2/{repo}"
        self.public = public
        if not self.public(DOCKER_HUB if host == "docker.io" else host):
            raise ImageError(f"{host} has no public address as this server sees it: the name does not resolve here, or it leads "
                             f"to a private one (only public registries are read)")

    def _request(self, url: str, accept: str | None):
        h = {"User-Agent": "paas-images"}
        if accept:
            h["Accept"] = accept
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        return self.opener(urllib.request.Request(url, headers=h), timeout=60)

    def get(self, path: str, accept: str | None, take):
        """take(answer) of one address below the repository. Asked again as a whole when the answer breaks off."""
        def once():
            with self._request(f"{self.base}/{path}", accept) as r:
                return take(r)
        try:
            return _tried(self.host, once)
        except urllib.error.HTTPError as e:
            if e.code != 401:
                raise ImageError(self._why(e, path)) from e
            self.token = self._new_token(e)                    # none yet, or it ran out (Docker Hub's lasts five minutes)
        try:
            return _tried(self.host, once)
        except urllib.error.HTTPError as e:
            raise ImageError(self._why(e, path)) from e

    def _new_token(self, e: urllib.error.HTTPError) -> str:
        c = _challenge(e.headers.get("WWW-Authenticate", ""))
        realm = urllib.parse.urlsplit(c.get("realm", ""))
        if realm.scheme != "https" or not realm.hostname or not self.public(realm.hostname):
            raise ImageError(f"{self.host} asks for a sign-in this server cannot give (only public images)") from e
        q = urllib.parse.urlencode({k: v for k, v in (("service", c.get("service")),
                                                      ("scope", c.get("scope") or f"repository:{self.repo}:pull")) if v})

        def ask():
            with self.opener(urllib.request.Request(f"{c['realm']}?{q}", headers={"User-Agent": "paas-images"}), timeout=30) as r:
                return json.loads(r.read(1 << 20))
        try:
            body = _tried(realm.hostname, ask)
        except (urllib.error.HTTPError, ValueError) as ex:
            raise ImageError(f"{self.host}: no pull token ({getattr(ex, 'reason', ex)})") from ex
        token = str(body.get("token") or body.get("access_token") or "")
        if not token:
            raise ImageError(f"{self.host}: no pull token in the answer") from e
        return token

    def _why(self, e: urllib.error.HTTPError, path: str) -> str:
        if e.code in (401, 403):
            return (f"{self.host}/{self.repo}: no public image of that name (HTTP {e.code}). It is private, and those are not imported, or there is none, or "
                    "none any more")
        if e.code == 404:
            return f"{self.host}/{self.repo}: no such image or tag, {path.rpartition('/')[2][:80]!r} (HTTP 404)"
        if e.code == 429:
            return f"{self.host}: too many pulls from this server right now (HTTP 429): try again later"
        return f"{self.host}/{self.repo}: HTTP {e.code}"


def _read_manifest(up: Upstream, ref: str) -> tuple[bytes, str]:
    raw, media = up.get(f"manifests/{ref}", ", ".join(INDEX_TYPES + MANIFEST_TYPES),
                        lambda r: (r.read(4 << 20), (r.headers.get("Content-Type") or "").split(";")[0].strip()))
    if not media:
        media = json.loads(raw).get("mediaType", "")
    return raw, media


def resolve(ref: str, opener=None, public=_public) -> dict:
    """The image for this server's processor that a reference names now: digest, manifest, config and size. Downloads only small files."""
    import intake
    r = parse_ref(ref)
    up = Upstream(r["host"], r["repo"], opener, public)
    raw, media = _read_manifest(up, r["digest"] or r["tag"])
    if r["digest"] and "sha256:" + hashlib.sha256(raw).hexdigest() != r["digest"]:
        raise ImageError(f"{r['display']}: the registry answered another manifest than the pinned digest")
    index_digest = index_text = None
    if media in INDEX_TYPES:
        index_digest, index_text = "sha256:" + hashlib.sha256(raw).hexdigest(), raw.decode(errors="replace")
        try:
            idx = json.loads(raw)
        except ValueError as e:
            raise ImageError(f"{r['display']}: the image index is not JSON") from e
        pick = [m for m in idx.get("manifests") or [] if isinstance(m, dict) and machine.is_ours(m.get("platform"))
                and DIGEST_RE.match(str(m.get("digest", "")))]
        if not pick:
            archs = sorted({f"{(m.get('platform') or {}).get('os')}/{(m.get('platform') or {}).get('architecture')}"
                            for m in idx.get("manifests") or [] if isinstance(m, dict)})
            raise ImageError(f"{r['display']}: no {machine.platform()} image (it has {', '.join(archs[:6]) or 'none'})")
        digest = pick[0]["digest"]
        raw, media = _read_manifest(up, digest)
        if "sha256:" + hashlib.sha256(raw).hexdigest() != digest:
            raise ImageError(f"{r['display']}: the {machine.platform()} manifest does not match its digest")
    else:
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    try:
        m, blobs = intake.parse_manifest(raw.decode())
    except intake.Refused as e:
        raise ImageError(f"{r['display']}: {e}") from e
    cfg_desc = blobs[0]
    if cfg_desc["size"] > 4 << 20:
        raise ImageError(f"{r['display']}: the image config is too large")
    cfg_raw = up.get(f"blobs/{cfg_desc['digest']}", None, lambda r: r.read(cfg_desc["size"] + 1))
    if "sha256:" + hashlib.sha256(cfg_raw).hexdigest() != cfg_desc["digest"]:
        raise ImageError(f"{r['display']}: the image config does not match its digest")
    cfg = json.loads(cfg_raw)
    if not machine.is_ours(cfg):
        raise ImageError(f"{r['display']}: the image is {machine.named(cfg)}, not {machine.platform()}")
    c = cfg.get("config") or {}
    return {"ref": r["display"], "host": r["host"], "repo": r["repo"], "tag": r["tag"], "index": index_digest, "index_text": index_text,
            "digest": digest, "media": media or m["mediaType"], "manifest": raw.decode(), "blobs": blobs,
            "size": sum(b["size"] for b in blobs),
            "config": {"user": str(c.get("User") or ""), "ports": sorted((c.get("ExposedPorts") or {}).keys()),
                       "volumes": sorted((c.get("Volumes") or {}).keys()), "healthcheck": c.get("Healthcheck"),
                       "workdir": c.get("WorkingDir") or "", "entrypoint": c.get("Entrypoint"), "cmd": c.get("Cmd"),
                       "env": sorted(e.split("=", 1)[0] for e in (c.get("Env") or []) if isinstance(e, str))}}


# ------------------------------------------------------------------------------------------ copy
def passwd_from_layer(path: Path, current: dict | None = None) -> dict | None:
    """The /etc/passwd of a layer (name -> (uid, gid)), or None when this layer does not change it."""
    return scan_layer(path, current, None)


PROBE_DIRS = ("bin", "usr/bin", "usr/local/bin", "sbin", "usr/sbin", "busybox")
PROBE_TOOLS = {"sh", "bash", "curl", "wget", "nc", "busybox"}


def scan_layer(path: Path, current: dict | None, tools: dict | None, owners: dict | None = None) -> dict | None:
    """One pass over a layer: its /etc/passwd (as passwd_from_layer), and in `tools` (path -> name) the programs a
    health probe can use, whiteouts applied, so a shell-less image is known before it is deployed. `owners` has a key for
    each folder that is asked about, and gets its (uid, gid) where this layer has it."""
    found = None
    try:
        with path.open("rb") as raw:
            head = raw.read(2)
        opener = gzip.open if head == b"\x1f\x8b" else open
        with opener(path, "rb") as f, tarfile.open(fileobj=f, mode="r|") as tar:
            for member in tar:
                name = member.name.lstrip("./")
                d, _, base = name.rpartition("/")
                if tools is not None:
                    if base == ".wh..wh..opq":
                        for k in [k for k in tools if k.startswith(d + "/")]:
                            del tools[k]
                    elif base.startswith(".wh."):
                        tools.pop(f"{d}/{base[4:]}" if d else base[4:], None)
                    elif d in PROBE_DIRS and base in PROBE_TOOLS and not member.isdir():
                        tools[name] = base
                if owners is not None and name in owners and member.isdir():
                    owners[name] = (member.uid, member.gid)
                if name == "etc/.wh.passwd":
                    found = {}
                elif name == "etc/passwd" and member.isfile() and member.size <= PASSWD_MAX:
                    data = tar.extractfile(member).read(PASSWD_MAX).decode("utf-8", "replace")
                    found = {}
                    for line in data.splitlines():
                        p = line.split(":")
                        if len(p) >= 4 and p[2].isdigit() and p[3].isdigit():
                            found[p[0]] = (int(p[2]), int(p[3]))
                if found is not None and tools is None:
                    return found
    except (OSError, tarfile.TarError, EOFError, ValueError):
        return current
    return found


def probe_tools(tools: dict | None) -> dict | None:
    """What a health probe can run inside the image: {"shell": bool, "curl": path, "wget": path} (None: unknown)."""
    if tools is None:
        return None
    by = {}
    for p, n in sorted(tools.items()):
        by.setdefault(n, "/" + p)
    bb = by.get("busybox")
    return {"shell": "sh" in by or "bash" in by, "curl": by.get("curl"), "wget": by.get("wget") or (f"{bb} wget" if bb else None)}


def _folders(targets) -> dict[str, None]:
    """The places data is mounted at, and the folders above them, as a layer names them."""
    return {str(p).strip("/"): None for t in targets for p in (Path(t), *Path(t).parents) if str(p).strip("/")}


def _owner(target: str, owners: dict) -> tuple[int, int] | None:
    """Who has this folder in the image; the nearest one above it when the image does not make it."""
    return next((got for p in (Path(target), *Path(target).parents) if (got := owners.get(str(p).strip("/")))), None)


def _download(up: Upstream, blob: dict, f: Path) -> None:
    def save(r) -> tuple[int, str]:
        h, n = hashlib.sha256(), 0
        with f.open("wb") as out:
            while chunk := r.read(CHUNK):
                n += len(chunk)
                if n > blob["size"]:
                    raise ImageError(f"blob {blob['digest'][:19]} is larger than its manifest says")
                h.update(chunk)
                out.write(chunk)
        if n < blob["size"]:
            raise ConnectionError(f"a download ended after {n} of {blob['size']} bytes")
        return n, "sha256:" + h.hexdigest()
    if up.get(f"blobs/{blob['digest']}", None, save) != (blob["size"], blob["digest"]):
        raise ImageError(f"blob {blob['digest'][:19]} does not match its digest: refusing")


def copy(info: dict, target: str, registry=None, opener=None, public=_public, progress=None, tmpdir: str | None = None,
         mounts=()) -> dict:
    """Copy a resolved image into this server's registry as <target>; answer its local reference, its /etc/passwd and who
    owns the folders its data lives in (`mounts`, and the volumes it declares)."""
    import intake
    if not TARGET_RE.match(target):
        raise ImageError(f"{target!r} is not a valid local repository name")
    reg = registry or intake.Registry(REGISTRY)
    up = Upstream(info["host"], info["repo"], opener, public)
    passwd: dict = {}
    tools: dict | None = {}                                 # None once a layer could not be read (unknown)
    data = list(dict.fromkeys([*mounts, *info["config"].get("volumes", ())]))
    owners = _folders(data)
    done, total = 0, info["size"]
    # under the registry lock (shared): what has() found stays until the manifest is stored (image-gc)
    with intake.registry_lock(root=True), \
            tempfile.TemporaryDirectory(prefix="paas-image-", dir=tmpdir or os.environ.get("PAAS_CATALOG_TMP", "/var/tmp")) as tmp:
        for i, b in enumerate(info["blobs"]):
            if progress:
                progress(done, total, i, len(info["blobs"]))
            f = Path(tmp) / b["digest"].split(":")[1]
            have = reg.has(target, b["digest"])
            if not have:
                _download(up, b, f)
            elif i > 0:                                    # copied before: what is in it counts as it did then
                try:
                    reg.save_blob(target, b["digest"], f)
                except (intake.Refused, OSError):
                    f.unlink(missing_ok=True)
            if i > 0 and f.exists():                       # layers in order: the last /etc/passwd wins
                found = scan_layer(f, passwd, tools, owners)
                if found is not None:
                    passwd = found
            elif i > 0:
                tools = None
            if not have:
                reg.push_blob(target, b["digest"], f)
            f.unlink(missing_ok=True)
            done += b["size"]
        got = reg.put_manifest(target, info["tag"] or "imported", info["manifest"].encode(), info["media"])
        if got and got != info["digest"]:
            raise ImageError(f"the registry stored {got[:19]}, not {info['digest'][:19]}")
    return {"image": f"{REGISTRY}/{target}@{info['digest']}", "passwd": passwd, "size": total, "probe": probe_tools(tools),
            "owners": [got for t in data if (got := _owner(t, owners))]}


def run_as(info: dict, passwd: dict, reserved: set[int], fallback: int, owners=()) -> tuple[str, str]:
    """The numeric user:group an imported image runs as here, and why. The image's own non-root user when it names
    one (numeric, or a name found in its /etc/passwd); for one that starts as root, who owns the folders of its data
    (`owners`); otherwise `fallback`. Never root, never a reserved uid."""
    u = (info.get("config") or {}).get("user") or ""
    name, _, group = u.partition(":")
    uid = gid = None
    if name.isdigit():
        uid = int(name)
    elif name and name in passwd:
        uid, gid = passwd[name]
    if group.isdigit():
        gid = int(group)
    root = (uid is None or uid == 0) and (not name or name in ("root", "0"))
    whose = next((o for o in owners if o[0] != 0), None) if root else None
    if (whose[0] if whose else uid) in reserved and "PGDATA" in ((info.get("config") or {}).get("env") or ()):
        # PostgreSQL refuses a user that is not in the image's own list, and that list has only this one
        raise ImageError(f"{info.get('ref') or info.get('repo')}: PostgreSQL in it runs only as user {whose[0] if whose else uid}, which "
                         f"this server keeps for its own databases. Name the image's Debian variant (mostly the same tag without "
                         f"-alpine), or take a database of this server: pctl service create postgres")
    if whose and whose[0] not in reserved:
        who = next((n for n, got in passwd.items() if got[0] == whose[0]), None)
        uid, gid = passwd[who] if who else whose
        return f"{uid}:{gid}", f"the image starts as root; runs here as {who or 'the user'} ({uid}), who has its data"
    if root:
        # many official images start as root and switch to their own account (mysql, postgres, redis, node): run as it
        base = str(info.get("repo") or "").rsplit("/", 1)[-1]
        for cand in dict.fromkeys([base, re.sub(r"[-_.]?(server|db|alpine)$", "", base), base.rstrip("0123456789"), "node", "app"]):
            got = passwd.get(cand)
            if cand and got and got[0] not in (0, *reserved):
                return f"{got[0]}:{got[1]}", f"the image starts as root; runs here as its own account {cand} ({got[0]})"
    if uid is None or uid == 0:
        why = "the image runs as root" if not name or name in ("root", "0") else f"its user {name!r} is not in its /etc/passwd"
        return f"{fallback}:{fallback}", f"{why}: runs here as {fallback}, a user of its own"
    if uid in reserved:
        return f"{fallback}:{fallback}", f"its user {uid} is reserved on this server: runs here as {fallback}"
    gid = uid if gid is None else gid
    return f"{uid}:{gid}", f"its own user {name}" + (f" ({uid})" if not name.isdigit() else "")
