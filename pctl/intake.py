"""Image intake: CI hands over the image it built, and proves who it is with GitHub's own identity token.

Why: the server never builds, and nothing that can deploy is stored anywhere. There is no registry password, no
deploy key with write access and no long-lived token. A GitHub Actions job asks GitHub for an OpenID Connect
token (`permissions: id-token: write`). GitHub signs it, it lives a few minutes, and it says which repository,
branch, commit, workflow and event the job runs for. This service checks the signature against GitHub's
published keys. It accepts the image only for a repository connected to an app (`[autodeploy]` in its
paas.toml), and only from that app's branch. The image waits in this service's own directory; `pctl autodeploy` (root)
brings it into the local registry (outbox.py) and deploys it when it is the image of the branch head.

Security model:
* runs as its own user (paas-intake) with no capabilities, no Docker socket, no state repository, no keys and no way
  into the image registry (regfence.py; up to 0.26 it could read every app's images there): of what the server has it
  knows the digests of the layers root lists for an app; a bug here cannot touch the host
* reachable only through the tunnel or, when the owner asks for it, the direct HTTPS ingress (`pctl ingress --intake`):
  socket group paas-tunnel, on one path prefix (/_paas/) of one public name
* every request carries a GitHub OIDC token: RS256 only, issuer, audience (this installation), expiry, then
  repository, ref (refs/heads/<branch>), ref type, event (push, workflow_dispatch, workflow_run), the workflow file
  (from that branch of that repository) and a GitHub-hosted runner. The repository id is pinned on first use
  (trust on first use), so a deleted and re-created repository of the same name is refused
* the image must be for this server's processor and labelled with the commit of the token (org.opencontainers.image.revision),
  the repository (org.opencontainers.image.source) and its git tree (paas.tree); autodeploy checks the tree
  again with its own read-only clone, and checks the stored token again, before it deploys anything
* the token is checked before the body is read; parts are at most 95 MB (Cloudflare's free plan accepts 100 MB),
  images at most 8 GiB, four sessions at a time, 10 GiB of disk must stay free; sessions expire after 3 hours
* only blobs the app does not already have are sent (layers shared with its earlier deploys are skipped)

Files: /var/lib/paas-intake (this service: sessions, delivered images that root has not taken yet, records, the JWKS
cache, the repository ids, the wake-up file) and /var/lib/paas-intake-feed (written by root: which repositories
deploy which app, the layers the registry has for each app, and each app's deploy status, shown back to CI).

HTTP (prefix /_paas/v1, JSON):
  GET  /health                                  no token
  POST /begin     {"manifest": "<exact JSON text>", "digest": "sha256:..."}  -> {"session", "missing": [...]}
  PUT  /sessions/<id>/blobs/<digest>?offset=N   raw bytes                 -> {"offset": N}  (409 gives the offset)
  POST /sessions/<id>/commit                                              -> {"image", "digest", "tree"}
  POST /ci        {"sha", "conclusion": "success", "run_url"}             (the CI gate, when the app requires it)
  GET  /status?sha=<commit>                                               (deploy progress, for the CI job)
"""
from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import socketserver
import stat
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import arrivals
import machine
import signatures

ISSUER = "https://token.actions.githubusercontent.com"
JWKS_URL = f"{ISSUER}/.well-known/jwks"
PREFIX = "/_paas/v1"
STATE = Path(os.environ.get("PAAS_INTAKE_STATE", "/var/lib/paas-intake"))
FEED = Path(os.environ.get("PAAS_INTAKE_FEED", "/var/lib/paas-intake-feed"))
REGISTRY = os.environ.get("PAAS_INTAKE_REGISTRY", "127.0.0.1:5000")
PART_MAX = 95 * 1024 * 1024
DRAIN_MAX = 64 * 1024        # a refused request's body up to this size is read before the answer
JSON_MAX = 4 * 1024 * 1024
IMAGE_MAX = 8 * 1024 ** 3
BLOBS_MAX = 256
SESSION_TTL = 3 * 3600
DELIVERED_TTL = 7 * 86400     # an image root never took: overtaken by a newer push, or its CI run never passed
SESSIONS_MAX = 4
DISK_RESERVE = 10 * 1024 ** 3  # stays free, and an eighth of a disk that is smaller than 80 GB: a server may have 20 GB to begin with
UPLOAD_QUIET = 900             # seconds without a byte: that job was stopped, and what it would have sent takes no room from the others
INFLIGHT_MAX = 16
RECORDS_KEPT = 40
EVENTS = ("push", "workflow_dispatch", "workflow_run")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SID_RE = re.compile(r"^[0-9a-f]{32}$")
APP_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
MANIFEST_TYPES = ("application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")
CONFIG_TYPES = ("application/vnd.oci.image.config.v1+json", "application/vnd.docker.container.image.v1+json")
TREE_LABEL = "paas.tree"
SOURCE_LABEL = "org.opencontainers.image.source"
REVISION_LABEL = "org.opencontainers.image.revision"


class Refused(Exception):
    def __init__(self, code: int, message: str, **extra):
        super().__init__(message)
        self.code, self.extra = code, extra


# ------------------------------------------------------------------------------------------- the token
def _b64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _fetch_jwks(timeout: int = 15) -> dict:
    req = urllib.request.Request(JWKS_URL, headers={"User-Agent": "paas-intake", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read(1024 * 1024))


class Jwks:
    """GitHub's signing keys, cached on disk for an hour. An unknown key id triggers one refetch per 5 minutes."""

    def __init__(self, path: Path | None, fetch=None, ttl: int = 3600):
        self.path, self.fetch, self.ttl = path, fetch or _fetch_jwks, ttl
        self.keys: dict = {}
        self.at = 0.0
        self.tried = 0.0
        self.lock = threading.Lock()
        if path:
            with contextlib.suppress(OSError, ValueError):
                d = json.loads(path.read_text())
                self.keys, self.at = {k["kid"]: k for k in d["keys"] if "kid" in k}, float(d.get("at", 0))

    def _refresh(self) -> None:
        self.tried = time.time()
        d = self.fetch()
        keys = {k["kid"]: k for k in d.get("keys", []) if isinstance(k, dict) and "kid" in k}
        if keys:
            self.keys, self.at = keys, time.time()
            if self.path:
                tmp = self.path.with_name(f".jwks.{secrets.token_hex(4)}")
                tmp.write_text(json.dumps({"at": self.at, "keys": list(keys.values())}))
                os.replace(tmp, self.path)

    def get(self, kid: str) -> dict | None:
        with self.lock:
            stale = time.time() - self.at > self.ttl
            if (stale or kid not in self.keys) and time.time() - self.tried > (60 if stale else 300):
                with contextlib.suppress(OSError, ValueError, urllib.error.URLError):
                    self._refresh()
            return self.keys.get(kid)


def verify_token(token: str, keys, audience: str, *, now: float | None = None, check_time: bool = True,
                 leeway: int = 60) -> dict:
    """The claims of a GitHub Actions OIDC token, after checking its RS256 signature and the standard claims.
    `keys` has .get(kid) -> JWK. check_time=False re-checks a stored token whose short life is over."""
    if not isinstance(token, str) or len(token) > 16384 or token.count(".") != 2:
        raise Refused(401, "a GitHub Actions identity token is required (permissions: id-token: write)")
    h64, c64, s64 = token.split(".")
    try:
        header, claims, sig = json.loads(_b64url(h64)), json.loads(_b64url(c64)), _b64url(s64)
    except (ValueError, TypeError, RecursionError) as e:      # nested as deep as its length allows
        raise Refused(401, "malformed token") from e
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise Refused(401, "malformed token")
    if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
        raise Refused(401, "token must be RS256 with a key id")
    jwk = keys.get(header["kid"])
    if not jwk:
        raise Refused(401, "token signed by a key GitHub does not publish")
    if not signatures.jwk_verify(jwk, "RS256", f"{h64}.{c64}".encode(), sig):
        raise Refused(401, "token signature does not verify")
    if claims.get("iss") != ISSUER:
        raise Refused(401, "token is not from GitHub Actions")
    aud = claims.get("aud")
    if audience not in (aud if isinstance(aud, list) else [aud]):
        raise Refused(401, f"token audience must be {audience}")
    if check_time:
        t = time.time() if now is None else now
        try:
            exp, nbf, iat = float(claims["exp"]), float(claims.get("nbf", claims["iat"])), float(claims["iat"])
        except (KeyError, TypeError, ValueError) as ex:
            raise Refused(401, "token without validity times") from ex
        if exp < t - leeway:
            raise Refused(401, "token expired: request a fresh one")
        if nbf > t + leeway or iat > t + leeway:
            raise Refused(401, "token not valid yet")
    return claims


def statement(audience: str, what: str) -> str:
    """The audience of a token that says something: a job asks GitHub for one, and GitHub signs it with the repository, the
    branch and the commit. `what`: the digest of the image it delivers, or "ci-" and how the CI run ended."""
    return f"{audience}/says/{what}"


def authorize(claims: dict, cfg: dict, pins: dict | None = None) -> tuple[str, dict]:
    """(app, its entry) the token may upload for. cfg is the feed's apps.json; pins maps repository -> ids."""
    repo = str(claims.get("repository") or "")
    entry = (cfg.get("repos") or {}).get(repo.lower())
    if not entry or not APP_RE.match(str(entry.get("app", ""))):
        raise Refused(403, f"repository {repo or '?'} is not connected to an app here ([autodeploy] in its paas.toml)")
    ref = f"refs/heads/{entry['branch']}"
    if claims.get("ref") != ref or claims.get("ref_type") != "branch":
        raise Refused(403, f"only {ref} deploys {entry['app']}; this job runs for {claims.get('ref')}")
    if claims.get("event_name") not in EVENTS:
        raise Refused(403, f"event {claims.get('event_name')!r} cannot deploy (push, workflow_dispatch, workflow_run)")
    if entry.get("events") and claims.get("event_name") not in entry["events"]:
        raise Refused(403, f"{entry['app']} accepts only {', '.join(entry['events'])}, not {claims.get('event_name')!r}")
    wf = str(claims.get("workflow_ref") or "")
    if not (wf.lower().startswith(f"{repo.lower()}/.github/workflows/") and wf.endswith(f"@{ref}")):
        raise Refused(403, "the workflow must be a file of this repository's deploy branch")
    if entry.get("workflow") and wf[len(repo):] != f"/.github/workflows/{entry['workflow']}@{ref}":
        raise Refused(403, f"only .github/workflows/{entry['workflow']} on {ref} deploys {entry['app']}")
    if claims.get("runner_environment") != "github-hosted":
        raise Refused(403, "only GitHub-hosted runners can deploy")
    if not HEX40.match(str(claims.get("sha") or "")):
        raise Refused(403, "token without a commit")
    pin = (pins or {}).get(repo.lower())
    if pin and (str(claims.get("repository_id")) != pin.get("repository_id")
                or str(claims.get("repository_owner_id")) != pin.get("repository_owner_id")):
        raise Refused(403, f"{repo} is not the repository first connected under this name: refusing")
    return entry["app"], entry


# ------------------------------------------------------------------------------------- the registry
# Only root talks to it. A push holds root's lock shared, from its first blob to its manifest; `pctl image-gc` takes it
# exclusive while it deletes manifests and removes the layers none names (imagegc.py). Between those two steps a push
# that found a layer in the registry (has()) would store a manifest whose layer is gone. This service's lock, in its own
# directory, is taken the same way: shared while it tells a client which layers it need not send, and while a session
# becomes a delivery, so that image-gc sees every upload that counts on a layer.
ROOT_LOCK = Path(os.environ.get("PAAS_REGISTRY_ROOT_LOCK", "/run/paas-registry.lock"))
LOCK_NAME = "registry.lock"


def _lock_fd(root: bool, state: Path) -> int | None:
    if root:
        if os.geteuid() != 0:
            return None                 # not root: not one of root's pushers (a test run)
        return os.open(ROOT_LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    if not state.is_dir():
        return None                     # no intake on this server: nothing of its can push
    path = state / LOCK_NAME
    if os.geteuid() == 0:               # root takes this service's lock: its directory is this service's to change
        with contextlib.suppress(ImportError):
            import safefs
            return safefs.open_file(path, os.O_RDWR | os.O_CREAT, 0o640, {state})
    return os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o640)


@contextlib.contextmanager
def registry_lock(exclusive: bool = False, root: bool | None = None, wait: float | None = None,
                  state: Path | None = None):
    """flock on a registry lock for the duration: shared for a push, exclusive for the collector. root: root's lock
    (default when running as root) or this service's, in its directory `state`. wait: seconds before TimeoutError
    (None: as long as it takes)."""
    root = (os.geteuid() == 0) if root is None else root
    fd = _lock_fd(root, Path(state or STATE))
    if fd is None:
        yield
        return
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("the registry lock is not a regular file")
        how = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        end = None if wait is None else time.monotonic() + wait
        while True:
            try:
                fcntl.flock(fd, how | (fcntl.LOCK_NB if end is not None else 0))
                break
            except BlockingIOError:
                if time.monotonic() >= end:
                    raise TimeoutError(f"the registry is busy ({'root' if root else 'intake'} lock held)") from None
                time.sleep(0.5)
        yield
    finally:
        os.close(fd)


class Registry:
    """The few calls of the OCI distribution API this needs, against the loopback registry."""

    def __init__(self, addr: str = REGISTRY):
        self.host, _, port = addr.partition(":")
        self.port = int(port or 80)

    def _req(self, method: str, path: str, body=None, headers: dict | None = None, length: int | None = None,
             timeout: int = 900) -> tuple[int, dict, bytes]:
        c = http.client.HTTPConnection(self.host, self.port, timeout=timeout, blocksize=1024 * 1024)
        try:
            h = dict(headers or {})
            if length is not None:
                h["Content-Length"] = str(length)
            c.request(method, path, body=body, headers=h)
            r = c.getresponse()
            data = r.read(32 * 1024 * 1024) if method != "HEAD" else b""
            return r.status, {k.lower(): v for k, v in r.getheaders()}, data
        finally:
            c.close()

    @staticmethod
    def _path(location: str) -> str:
        u = urlsplit(location)
        return u.path + (f"?{u.query}" if u.query else "")

    def has(self, repo: str, digest: str) -> bool:
        return self._req("HEAD", f"/v2/{repo}/blobs/{digest}")[0] == 200

    def push_blob(self, repo: str, digest: str, path: Path) -> None:
        with path.open("rb") as f:
            self.push_file(repo, digest, f, path.stat().st_size)

    def push_file(self, repo: str, digest: str, f, size: int) -> None:
        code, h, body = self._req("POST", f"/v2/{repo}/blobs/uploads/", b"", length=0)
        if code != 202 or not h.get("location"):
            raise Refused(502, f"registry refused an upload (HTTP {code})")
        loc = self._path(h["location"])
        code, _, body = self._req("PUT", f"{loc}{'&' if '?' in loc else '?'}digest={digest}", f,
                                  {"Content-Type": "application/octet-stream"}, length=size)
        if code != 201:
            raise Refused(502, f"registry refused blob {digest[:19]} (HTTP {code}): {body[:200]!r}")

    def get_blob(self, repo: str, digest: str) -> bytes:
        code, _, body = self._req("GET", f"/v2/{repo}/blobs/{digest}")
        if code != 200:
            raise Refused(502, f"registry has no blob {digest[:19]} (HTTP {code})")
        return body

    def save_blob(self, repo: str, digest: str, path: Path) -> None:
        """A blob of any size into a file, a piece at a time."""
        c = http.client.HTTPConnection(self.host, self.port, timeout=900, blocksize=1024 * 1024)
        try:
            c.request("GET", f"/v2/{repo}/blobs/{digest}")
            r = c.getresponse()
            if r.status != 200:
                raise Refused(502, f"registry has no blob {digest[:19]} (HTTP {r.status})")
            with path.open("wb") as f:
                shutil.copyfileobj(r, f, 1 << 20)
        finally:
            c.close()

    def put_manifest(self, repo: str, tag: str, body: bytes, media_type: str) -> str:
        code, h, resp = self._req("PUT", f"/v2/{repo}/manifests/{tag}", body, {"Content-Type": media_type}, length=len(body))
        if code != 201:
            raise Refused(502, f"registry refused the manifest (HTTP {code}): {resp[:300]!r}")
        return h.get("docker-content-digest", "")

    def get_manifest(self, repo: str, ref: str) -> tuple[bytes, str]:
        code, h, body = self._req("GET", f"/v2/{repo}/manifests/{ref}", headers={"Accept": ", ".join(MANIFEST_TYPES)})
        if code != 200:
            raise Refused(404 if code == 404 else 502, f"registry has no manifest {repo}@{ref[:19]} (HTTP {code})")
        return body, h.get("content-type", "")


# ------------------------------------------------------------------------------------- the image
def parse_manifest(text: str) -> tuple[dict, list[dict]]:
    """The manifest and its blobs (config first), checked for shape and size."""
    try:
        m = json.loads(text)
    except ValueError as e:
        raise Refused(400, "manifest is not JSON") from e
    if not isinstance(m, dict) or m.get("schemaVersion") != 2:
        raise Refused(400, "manifest must be schema version 2")
    mt = m.get("mediaType") or MANIFEST_TYPES[0]
    if mt not in MANIFEST_TYPES:
        raise Refused(400, f"expected one image manifest for {machine.platform()}, got {mt}")
    cfg, layers = m.get("config"), m.get("layers")
    if not isinstance(cfg, dict) or not isinstance(layers, list) or not layers or len(layers) > BLOBS_MAX:
        raise Refused(400, "manifest needs a config and 1 to 256 layers")
    if cfg.get("mediaType", CONFIG_TYPES[0]) not in CONFIG_TYPES:
        raise Refused(400, "manifest config is not an image config")
    blobs, seen, total = [], set(), 0
    for d in [cfg, *layers]:
        if not isinstance(d, dict) or not DIGEST_RE.match(str(d.get("digest", ""))) \
                or not isinstance(d.get("size"), int) or d["size"] < 0:
            raise Refused(400, "manifest has a malformed descriptor")
        if "urls" in d:
            raise Refused(400, "foreign layers are not accepted")
        if d["digest"] not in seen:
            seen.add(d["digest"])
            blobs.append({"digest": d["digest"], "size": d["size"]})
            total += d["size"]
    if total > IMAGE_MAX:
        raise Refused(413, f"image is {total / 1024 ** 3:.1f} GiB; the limit is {IMAGE_MAX // 1024 ** 3} GiB")
    return {**m, "mediaType": mt}, blobs


def check_config(raw: bytes, claims: dict) -> str:
    """The image config must be for this server's processor and name the token's commit and repository. Returns its tree label."""
    try:
        c = json.loads(raw)
    except ValueError as e:
        raise Refused(400, "image config is not JSON") from e
    if not machine.is_ours(c):
        raise Refused(400, f"image is {machine.named(c)}; this host runs {machine.platform()}")
    labels = (c.get("config") or {}).get("Labels") or {}
    if labels.get(REVISION_LABEL) != claims["sha"]:
        raise Refused(400, f"image label {REVISION_LABEL} must be {claims['sha']} (the commit this job runs for)")
    src = str(labels.get(SOURCE_LABEL, "")).rstrip("/").removesuffix(".git").lower()
    if src != f"https://github.com/{claims['repository']}".lower():
        raise Refused(400, f"image label {SOURCE_LABEL} must be https://github.com/{claims['repository']}")
    tree = str(labels.get(TREE_LABEL, ""))
    if not HEX40.match(tree):
        raise Refused(400, f"image label {TREE_LABEL} must be the commit's git tree id (git rev-parse HEAD^{{tree}})")
    return tree


# ------------------------------------------------------------------------------------- the service
# Variables a browser bundle sees anyway (frameworks inline them into the JavaScript they ship). Only these may leave the
# server for a build; anything else is a secret and stays here.
# What a job may report about its commit's CI run (GitHub's conclusions). Only "success" lets a deploy go on; the others
# are shown, with the run, until a re-run passes or a newer commit replaces the head.
CI_CONCLUSIONS = frozenset({"success", "failure", "cancelled", "timed_out", "action_required", "startup_failure", "neutral",
                            "skipped", "stale"})
PUBLIC_PREFIXES = ("NEXT_PUBLIC_", "NUXT_PUBLIC_", "EXPO_PUBLIC_", "PUBLIC_", "VITE_", "REACT_APP_", "GATSBY_",
                   "VUE_APP_")


def public_env(values: dict) -> dict[str, str]:
    """The browser-visible variables in `values`, safe to write as dotenv lines (no newline or NUL)."""
    return {k: str(v) for k, v in sorted(values.items())
            if isinstance(k, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", k) and k.startswith(PUBLIC_PREFIXES)
            and isinstance(v, str) and len(v) <= 4096 and not any(c in v for c in "\n\r\0")}


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _write(path: Path, data, group: int | None = None) -> None:
    """group: a file of root's that this group may read, from the moment it is there."""
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}")
    tmp.write_text(json.dumps(data, indent=1))
    if group is not None:
        _share(tmp, group)
    os.replace(tmp, path)


def _share(p: Path, group: int) -> None:
    """The feed's group may read it. Said outright, not left to a setgid directory: paas-autodeploy.service runs with
    umask 077 and may not set that bit (RestrictSUIDSGID), so the directories it was the first to make were closed to the
    intake, which told every CI job "queued" and gave the build no variables."""
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)      # no link: what is looked at is what is changed
    try:
        st = os.fstat(fd)
        if st.st_gid != group:
            os.fchown(fd, -1, group)
        want = 0o750 if stat.S_ISDIR(st.st_mode) else 0o640
        if stat.S_IMODE(st.st_mode) & 0o777 != want:
            os.fchmod(fd, want)
    finally:
        os.close(fd)


def _read(path: Path, default):
    with contextlib.suppress(OSError, ValueError):
        return json.loads(path.read_text())
    return default


def _published(path: Path) -> dict:
    """A file of the feed: {} when root wrote none, and an error, not {}, when this service cannot read the one there is."""
    try:
        got = json.loads(path.read_text())
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        raise Refused(503, f"the server cannot read what it keeps of this app ({path.parent.name}: {type(e).__name__})") from e
    return got if isinstance(got, dict) else {}


DELIVERED = "delivered"           # in this service's directory: <app>/<digest>/ with the session's files
DELIVERED_KEPT = 3                # of each app
KNOWN = "known"                   # in the feed: the layers the registry has for each app


class Intake:
    def __init__(self, state: Path = STATE, feed: Path = FEED, jwks: Jwks | None = None, clock=time.time):
        self.state, self.feed = state, feed
        for d in ("sessions", "records", DELIVERED):
            (state / d).mkdir(parents=True, exist_ok=True)
        self.jwks = jwks or Jwks(state / "jwks.json")
        self.clock = clock
        self.lock = threading.Lock()

    # -- configuration and identity
    def config(self) -> dict:
        return _read(self.feed / "apps.json", {})

    def identify(self, auth: str | None) -> tuple[dict, str, dict]:
        cfg = self.config()
        if not cfg.get("audience") or not cfg.get("repos"):
            raise Refused(503, "no app is set up for push-to-deploy on this server yet")
        tok = (auth or "")[7:].strip() if (auth or "").lower().startswith("bearer ") else ""
        claims = verify_token(tok, self.jwks, cfg["audience"], now=self.clock())
        pins_f = self.state / "repository-ids.json"
        with self.lock:
            pins = _read(pins_f, {})
            app, entry = authorize(claims, cfg, pins)
            key = str(claims["repository"]).lower()
            if key not in pins:                                   # trust on first use
                pins[key] = {"repository_id": str(claims.get("repository_id")),
                             "repository_owner_id": str(claims.get("repository_owner_id")), "since": _now()}
                _write(pins_f, pins)
        return claims, app, {**entry, "token": tok}

    # -- sessions
    def _session_dir(self, sid: str) -> Path:
        if not SID_RE.match(sid):
            raise Refused(404, "no such upload session")
        return self.state / "sessions" / sid

    def _load_session(self, sid: str, claims: dict, app: str) -> tuple[Path, dict]:
        d = self._session_dir(sid)
        meta = _read(d / "session.json", None)
        if not meta:
            raise Refused(404, "no such upload session (expired after 3 hours, or committed)")
        if meta["app"] != app or meta["sha"] != claims["sha"]:
            raise Refused(403, "this session belongs to another app or commit")
        return d, meta

    def _sweep(self) -> tuple[int, int]:
        """What nobody ended goes. The uploads that have begun: how many, and the bytes they have still to send."""
        live = coming = 0
        for d in (self.state / "sessions").iterdir():
            meta = _read(d / "session.json", {})
            if self.clock() - float(meta.get("t", 0)) > SESSION_TTL:
                shutil.rmtree(d, ignore_errors=True)
            else:
                live, coming = live + 1, coming + self._coming(d, meta)
        for d in (self.state / DELIVERED).glob("*/*"):
            with contextlib.suppress(OSError):
                if self.clock() - d.stat().st_mtime > DELIVERED_TTL:
                    shutil.rmtree(d, ignore_errors=True)
        return live, coming

    def _coming(self, d: Path, meta: dict) -> int:
        left, last = 0, float(meta.get("t", 0))
        for digest, size in (meta.get("missing") or {}).items():
            left += int(size)
            with contextlib.suppress(OSError):
                got = (d / "blobs" / digest.split(":", 1)[1]).stat()
                left, last = left - got.st_size, max(last, got.st_mtime)
        return left if self.clock() - last < UPLOAD_QUIET else 0

    def _room(self, new: int, coming: int) -> None:
        """Before an upload begins. One by one, four that begin together would each find the room that they fill together."""
        disk = shutil.disk_usage(self.state)
        keep = min(DISK_RESERVE, disk.total // 8)
        if disk.free - coming - new < keep:
            raise Refused(507, f"not enough free disk on the server for this image: {new >> 20} MB of it are new, and {keep >> 30} GB have to stay "
                               "free (on the server: pctl capacity)")

    def _held(self, app: str) -> dict[str, Path]:
        """The layers in the app's deliveries that root has not taken yet, each checked when it was delivered."""
        return {f"sha256:{f.name}": f for f in (self.state / DELIVERED / app).glob("*/blobs/*")}

    @staticmethod
    def _linked(d: Path, blob: dict, held: dict[str, Path]) -> bool:
        """A layer an earlier delivery of the app holds is this one's too, as a second name of the same file."""
        f = held.get(blob["digest"])
        with contextlib.suppress(OSError):
            if f is not None and f.stat().st_size == blob["size"]:
                os.link(f, d / "blobs" / f.name)
                return True
        return False

    def begin(self, claims: dict, app: str, body: dict) -> dict:
        text = body.get("manifest")
        if not isinstance(text, str):
            raise Refused(400, "begin needs the manifest's exact JSON text")
        digest = "sha256:" + hashlib.sha256(text.encode()).hexdigest()
        if body.get("digest") not in (None, digest):
            raise Refused(400, f"manifest digest is {digest}, not {body.get('digest')}")
        manifest, blobs = parse_manifest(text)
        with registry_lock(root=False, state=self.state), self.lock:   # what the registry has stays (image-gc)
            live, coming = self._sweep()
            if live >= SESSIONS_MAX:
                raise Refused(429, "too many uploads in progress; try again in a few minutes")
            # the config is always sent: it names the commit, and this service cannot read it back from the registry
            config = manifest["config"]["digest"]
            have = known(app, self.feed) - {config}
            missing, held = [b for b in blobs if b["digest"] not in have], self._held(app)
            self._room(sum(b["size"] for b in missing if b["digest"] not in held), coming)
            sid = secrets.token_hex(16)
            d = self.state / "sessions" / sid
            (d / "blobs").mkdir(parents=True)
            missing = [b for b in missing if b["digest"] == config or not self._linked(d, b, held)]
            _write(d / "session.json", {"sid": sid, "app": app, "sha": claims["sha"], "repository": claims["repository"],
                                        "t": self.clock(), "manifest": text, "digest": digest,
                                        "media_type": manifest["mediaType"], "config": config,
                                        "missing": {b["digest"]: b["size"] for b in missing},
                                        "total": sum(b["size"] for b in blobs)})
        return {"session": sid, "digest": digest, "missing": [b["digest"] for b in missing], "part_max": PART_MAX,
                "reused": sum(b["size"] for b in blobs) - sum(b["size"] for b in missing),
                "upload": sum(b["size"] for b in missing)}

    def upload(self, claims: dict, app: str, sid: str, digest: str, offset: int, stream, length: int) -> dict:
        d, meta = self._load_session(sid, claims, app)
        if digest not in meta["missing"]:
            raise Refused(404, f"blob {digest[:19]} is not part of this upload")
        size = int(meta["missing"][digest])
        if length > PART_MAX:
            raise Refused(413, f"parts are at most {PART_MAX} bytes")
        path = d / "blobs" / digest.split(":", 1)[1]
        with path.open("ab") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            cur = f.seek(0, os.SEEK_END)
            if offset != cur:
                raise Refused(409, f"expected offset {cur}", offset=cur)
            if cur + length > size:
                raise Refused(400, f"blob {digest[:19]} is {size} bytes; this part goes past its end")
            left = length
            while left:
                chunk = stream.read(min(1024 * 1024, left))
                if not chunk:
                    raise Refused(400, "body shorter than Content-Length")
                f.write(chunk)
                left -= len(chunk)
            return {"offset": cur + length, "size": size}

    def _deliver(self, d: Path, meta: dict, app: str) -> None:
        """The upload, complete and checked, where root finds it (outbox.py). The newest few of an app are kept: a push
        that was overtaken is never deployed, and what root took it removes itself."""
        box = self.state / DELIVERED / app
        with registry_lock(root=False, state=self.state), self.lock:
            if not d.is_dir():
                raise Refused(404, "no such upload session (committed already)")
            box.mkdir(exist_ok=True)
            to, before = box / meta["digest"].split(":", 1)[1], d.with_name(f"{d.name}.before")
            with contextlib.suppress(FileNotFoundError):    # the same image, delivered again: root may be reading it now
                os.rename(to, before)
            os.utime(d)
            os.rename(d, to)
            shutil.rmtree(before, ignore_errors=True)
            for old in sorted(box.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True)[DELIVERED_KEPT:]:
                shutil.rmtree(old, ignore_errors=True)

    def _said(self, claims: dict, proof, what: str) -> dict:
        """What the record keeps of the job's own statement (uploads.py: root judges by it): nothing from an older ship.py."""
        if proof is None:
            return {}
        said = verify_token(proof, self.jwks, statement(self.config()["audience"], what), check_time=False)
        if (said.get("repository"), said.get("sha")) != (claims.get("repository"), claims.get("sha")):
            raise Refused(403, "the statement is another repository's or another commit's")
        return {"proof": proof}

    def commit(self, claims: dict, app: str, sid: str, token: str, proof: str | None = None) -> dict:
        d, meta = self._load_session(sid, claims, app)
        said = self._said(claims, proof, meta["digest"])
        if meta["config"] not in meta["missing"]:
            raise Refused(404, "no such upload session (begun before this server was upgraded): run the job again")
        for digest, size in meta["missing"].items():
            p = d / "blobs" / digest.split(":", 1)[1]
            got = p.stat().st_size if p.exists() else 0
            if got != size:
                raise Refused(409, f"blob {digest[:19]} has {got} of {size} bytes", blob=digest, offset=got)
            h = hashlib.sha256()
            with p.open("rb") as f:
                while chunk := f.read(4 * 1024 * 1024):
                    h.update(chunk)
            if f"sha256:{h.hexdigest()}" != digest:
                p.unlink()
                raise Refused(422, f"blob {digest[:19]} does not match its digest: send it again", blob=digest, offset=0)
        tree = check_config((d / "blobs" / meta["config"].split(":", 1)[1]).read_bytes(), claims)
        self._deliver(d, meta, app)
        rec = {"sha": claims["sha"], "tree": tree, "digest": meta["digest"], "image": f"{REGISTRY}/{app}@{meta['digest']}",
               "at": _now(), "t": self.clock(), "size": meta["total"], "uploaded": sum(meta["missing"].values()),
               "repository": claims["repository"], "event": claims.get("event_name"), "actor": claims.get("actor"),
               "workflow_ref": claims.get("workflow_ref"), "run_id": str(claims.get("run_id") or ""),
               "run_attempt": str(claims.get("run_attempt") or ""), "token": token, **said,
               "run_url": f"https://github.com/{claims['repository']}/actions/runs/{claims.get('run_id')}"}
        with self.lock:
            f = self.state / "records" / f"{app}.json"
            recs = [r for r in _read(f, []) if r.get("sha") != rec["sha"]]
            _write(f, [rec, *recs][:RECORDS_KEPT])
        self.wake()
        return {"image": rec["image"], "digest": rec["digest"], "tree": tree, "uploaded": rec["uploaded"], "size": rec["size"]}

    def ci(self, claims: dict, app: str, body: dict, token: str) -> dict:
        if body.get("sha") not in (None, claims["sha"]):
            raise Refused(403, "a job can only report CI for its own commit")
        conclusion = body.get("conclusion")
        if conclusion not in CI_CONCLUSIONS:
            raise Refused(400, f"conclusion must be one of {', '.join(sorted(CI_CONCLUSIONS))}")
        said = self._said(claims, body.get("proof"), f"ci-{conclusion}")
        with self.lock:
            f = self.state / "records" / f"{app}.ci.json"
            marks = {k: v for k, v in _read(f, {}).items() if self.clock() - float(v.get("t", 0)) < 30 * 86400}
            marks.pop(claims["sha"], None)                  # the latest report for a commit wins (a re-run that passed)
            marks[claims["sha"]] = {"t": self.clock(), "at": _now(), "run_url": str(body.get("run_url") or "")[:300],
                                    "token": token, **said, **({} if conclusion == "success" else {"conclusion": conclusion})}
            _write(f, dict(list(marks.items())[-200:]))
        self.wake()
        return {"ok": True}

    def status(self, claims: dict, app: str, sha: str | None) -> dict:
        st = _published(self.feed / "status" / f"{app}.json")
        sha = sha or claims["sha"]
        uploaded = next((r for r in _read(self.state / "records" / f"{app}.json", []) if r.get("sha") == sha), None)
        mark = _read(self.state / "records" / f"{app}.ci.json", {}).get(sha)
        out = {"app": app, "sha": sha, "uploaded": bool(uploaded), "ci": bool(mark) and ci_passed(mark),
               "head": st.get("commit")}
        if st.get("commit") == sha:
            return {**out, **{k: st.get(k) for k in ("state", "detail", "envs", "order", "panel", "require_ci")}}
        moved_on = bool(uploaded) and float(st.get("t") or 0) > float(uploaded.get("t") or 0) + 5
        return {**out, "state": "superseded" if moved_on else "queued",
                "detail": "a newer commit is the branch head; it deploys instead" if moved_on else
                          "waiting for the server to pick it up"}

    def build_env(self, claims: dict, app: str) -> dict:
        """The app's browser-visible variables for the build, as the server runs them today (see autodeploy)."""
        got = _published(self.feed / "build-env" / f"{app}.json")
        return {"env": public_env(got.get("env") or {}), "from": got.get("from")}

    def wake(self) -> None:
        with contextlib.suppress(OSError):
            (self.state / "trigger").write_text(_now())


# --------------------------------------------------------------------------------------------- HTTP
class _Body:
    """The request body as upload reads it; marks it read on the first read."""

    def __init__(self, h):
        self.h = h

    def read(self, n: int) -> bytes:
        self.h.body_read = True
        return self.h.rfile.read(n)


def _handler(intake: Intake, touch, log):
    gate = threading.BoundedSemaphore(INFLIGHT_MAX)
    strangers = arrivals.Arrivals(INFLIGHT_MAX // 2)          # a refused body that never ends keeps no place in the gate

    class H(BaseHTTPRequestHandler):
        server_version = "paas-intake"
        sys_version = ""
        protocol_version = "HTTP/1.1"
        timeout = 300

        def log_message(self, *a):        # one structured line per request instead (no tokens, no bodies)
            pass

        def address_string(self):
            return self.headers.get("CF-Connecting-IP", "tunnel") if self.headers else "tunnel"

        def _send(self, code: int, obj: dict) -> None:
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, length: int) -> dict:
            if length > JSON_MAX:
                raise Refused(413, "request too large")
            self.body_read = True
            try:
                obj = json.loads(self.rfile.read(length) or b"{}")
            except (ValueError, RecursionError) as e:
                raise Refused(400, "body must be JSON") from e
            if not isinstance(obj, dict):
                raise Refused(400, "body must be a JSON object")
            return obj

        def _do(self, method: str) -> None:
            t0, code, who, sent, length = time.time(), 500, {}, 0, 0
            self.body_read, drain = False, DRAIN_MAX
            if not gate.acquire(blocking=False):
                self.close_connection = True
                return self._send(503, {"error": "busy; try again shortly"})
            touch(1)
            try:
                u = urlsplit(self.path)
                if not u.path.startswith(PREFIX + "/"):
                    code = 404
                    return self._send(404, {"error": "not found"})
                path = u.path[len(PREFIX):]
                q = parse_qs(u.query)
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    length = -1
                if length < 0 or self.headers.get("Transfer-Encoding"):
                    raise Refused(411, "a Content-Length is required")
                if method == "GET" and path == "/health":
                    code = 200
                    return self._send(200, {"ok": True, "service": "intake", "part_max": PART_MAX})
                claims, app, entry = intake.identify(self.headers.get("Authorization"))
                drain = PART_MAX    # a signed-in uploader's refused part (a wrong offset after a dropped connection)
                #                     is read too: its answer tells the client where to carry on
                who = {"repo": claims.get("repository"), "sha": str(claims.get("sha"))[:12], "app": app,
                       "run": claims.get("run_id")}
                m = re.fullmatch(r"/sessions/([0-9a-f]{32})/blobs/(sha256:[0-9a-f]{64})", path)
                if method == "POST" and path == "/begin":
                    out = intake.begin(claims, app, self._json(length))
                elif method == "PUT" and m:
                    try:
                        offset = int((q.get("offset") or ["0"])[0])
                    except ValueError as e:
                        raise Refused(400, "offset must be a number") from e
                    if length > PART_MAX:
                        raise Refused(413, f"parts are at most {PART_MAX} bytes")
                    # the body counts as read once upload starts reading it: a refusal before that (wrong offset,
                    # unknown blob) still has it to read
                    out = intake.upload(claims, app, m.group(1), m.group(2), offset, _Body(self), length)
                    sent = length
                elif method == "POST" and (m2 := re.fullmatch(r"/sessions/([0-9a-f]{32})/commit", path)):
                    out = intake.commit(claims, app, m2.group(1), entry["token"], self._json(length).get("proof"))
                elif method == "POST" and path == "/ci":
                    out = intake.ci(claims, app, self._json(length), entry["token"])
                elif method == "GET" and path == "/build-env":
                    out = intake.build_env(claims, app)
                elif method == "GET" and path == "/status":
                    sha = (q.get("sha") or [None])[0]
                    if sha is not None and not HEX40.match(sha):
                        raise Refused(400, "sha must be a full commit id")
                    out = intake.status(claims, app, sha)
                else:
                    raise Refused(404, "not found")
                code = 200
                if length and not self.body_read:
                    self.close_connection = True          # never parse a leftover body as the next request
                self._send(200, out)
            except Refused as e:
                code = e.code
                self.close_connection = True              # an unread body must never be parsed as a request
                if not self.body_read and 0 < length <= drain:
                    # read an unread body before answering: closing with it unread makes the client's send fail
                    # (EPIPE/RST) before it sees why it was refused
                    with contextlib.suppress(OSError, ValueError), \
                            (strangers.one(self.connection) if drain == DRAIN_MAX else contextlib.nullcontext()):
                        self.connection.settimeout(5 if drain == DRAIN_MAX else 60)   # unauthenticated: seconds
                        left = length
                        while left and (chunk := self.rfile.read(min(1024 * 1024, left))):
                            left -= len(chunk)
                with contextlib.suppress(OSError):        # a client that went away (a dropped upload) gets no answer
                    self._send(code, {"error": str(e), **e.extra})
            except Exception as e:  # noqa: BLE001 - logged; the client sees a generic error
                code = 500
                log({"msg": "intake error", "error": f"{type(e).__name__}: {str(e)[:300]}"})
                self.close_connection = True
                with contextlib.suppress(OSError):
                    self._send(500, {"error": "internal error"})
            finally:
                gate.release()
                touch(-1)
                log({"msg": "intake", "method": method, "path": urlsplit(self.path).path[:80], "status": code,
                     "ms": int((time.time() - t0) * 1000), "bytes": sent, **who})

        def do_GET(self):
            self._do("GET")

        def do_POST(self):
            self._do("POST")

        def do_PUT(self):
            self._do("PUT")

    return H


class _InheritedUnixServer(arrivals.Server):
    """An HTTP server on a listening unix socket passed in by systemd (or made by `serve --unix`)."""

    def __init__(self, sock: socket.socket, handler):
        socketserver.BaseServer.__init__(self, ("intake", 0), handler)
        self.socket = sock

    def server_bind(self):
        pass

    def server_activate(self):
        pass

    def get_request(self):
        conn, _ = self.socket.accept()
        return conn, ("tunnel", 0)


def serve(*, idle: int = 900, unix: str | None = None) -> int:
    log = lambda obj: (sys.stderr.write(json.dumps(obj) + "\n"), sys.stderr.flush())
    if os.environ.get("LISTEN_PID") == str(os.getpid()) and int(os.environ.get("LISTEN_FDS", "0")) >= 1:
        sock = socket.socket(fileno=3)
    elif unix:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(unix)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(unix)
        sock.listen(64)
    else:
        log({"msg": "no listener: run under paas-intake.socket, or pass --unix PATH"})
        return 2
    last, busy = [time.time()], [0]

    def touch(n: int) -> None:
        busy[0] += n
        last[0] = time.time()
    srv = _InheritedUnixServer(sock, _handler(Intake(), touch, log))

    def watch():
        while True:
            time.sleep(15)
            if idle and not busy[0] and time.time() - last[0] > idle:
                srv.shutdown()
                return
    threading.Thread(target=watch, daemon=True).start()
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
    return 0


# ------------------------------------------------------------------------- used by pctl autodeploy (root)
def known(app: str, feed: Path = FEED) -> set[str]:
    """The layers the registry has for this app, as root lists them (outbox.py)."""
    got = _read(feed / KNOWN / f"{app}.json", {})
    return {d for d in got.get("blobs") or [] if isinstance(d, str) and DIGEST_RE.match(d)} if isinstance(got, dict) else set()


def ci_passed(mark: dict) -> bool:
    """A mark without "conclusion" is a pass; a failed one keeps the conclusion and its run."""
    return mark.get("conclusion", "success") == "success"


def recheck(rec: dict, audience: str, repo: str, branch: str, keys, says: str | None = None,
            workflow: str | None = None, events: list | None = None) -> dict:
    """Root checks the stored token of an upload itself (uploads.py): GitHub's signature, with keys the intake has no hand
    in, and the same claims, the workflow and events pins included. says: what the job must have stated (statement())."""
    claims = verify_token(rec.get("proof" if says else "token") or "", keys, statement(audience, says) if says else audience,
                          check_time=False)
    pin = {k: v for k, v in (("workflow", workflow), ("events", events)) if v}
    authorize(claims, {"repos": {repo.lower(): {"app": "x", "branch": branch, **pin}}})
    if claims["sha"] != rec.get("sha") or str(claims["repository"]).lower() != repo.lower():
        raise Refused(403, "the upload record does not match its token")
    return claims


def write_feed(feed: Path, apps: dict, audience: str, statuses: dict[str, dict] | None = None,
               build_envs: dict[str, dict] | None = None) -> None:
    """Root writes what the intake may read: which repository deploys which app, each app's deploy status and, for
    apps that ask for it, the browser-visible variables their build needs (`build_envs`: the complete set; files of
    apps not in it are removed)."""
    group = feed_dirs(feed)
    cfg = {"audience": audience, "repos": apps}
    if _read(feed / "apps.json", None) != cfg:
        _write(feed / "apps.json", cfg, group)
    for app, st in (statuses or {}).items():
        _write(feed / "status" / f"{app}.json", st, group)
    if build_envs is not None:
        for app, be in build_envs.items():
            doc = {"env": public_env(be.get("env") or {}), "from": be.get("from")}
            if _read(feed / "build-env" / f"{app}.json", None) != doc:
                _write(feed / "build-env" / f"{app}.json", doc, group)
        for f in (feed / "build-env").glob("*.json"):
            if f.stem not in build_envs:
                f.unlink(missing_ok=True)


def feed_dirs(feed: Path) -> int:
    """The feed and its directories, open to the feed's group, with what an earlier version left closed in them.
    Returns that group (bootstrap.sh makes the feed root:paas-intake)."""
    feed.mkdir(parents=True, exist_ok=True)
    group = feed.stat().st_gid
    _share(feed, group)
    for name in ("status", "build-env", KNOWN):
        d = feed / name
        d.mkdir(exist_ok=True)
        _share(d, group)
        for f in d.glob("*.json"):
            _share(f, group)
    if (feed / "apps.json").exists():
        _share(feed / "apps.json", group)
    return group


def main(argv: list[str] | None = None) -> int:
    """paas-intake serve [--idle S] [--unix PATH] (pctl/entry.py)."""
    import argparse
    ap = argparse.ArgumentParser(prog="paas-intake")
    ap.add_argument("cmd", choices=["serve"])
    ap.add_argument("--idle", type=int, default=900)
    ap.add_argument("--unix")
    a = ap.parse_args(argv)
    return serve(idle=a.idle, unix=a.unix)


if __name__ == "__main__":            # a checkout: python3 pctl/intake.py serve ... (installed: pctl/entry.py)
    sys.exit(main())
