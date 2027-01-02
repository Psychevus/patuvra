"""Push-to-deploy. Each commit on an app's branch on GitHub gets an image: built on this server (`build = "server"`,
builder.py, in a throwaway VM) or by CI (GitHub Actions). This module finds the image built for exactly that branch
head and brings it in. It records the image in a signed state commit, then runs the normal deploy for each
environment in order: risk gate, capacity check, blue-green health check, automatic rollback. It never trusts a tag
on its own.

Config (paas.toml). It sits outside [env.*], so it is not part of any release identity:

    [autodeploy]
    repo = "github-app:Owner/app.git"     # an SSH alias in root's SSH config, with a read-only deploy key
                                          # (a public repository: "https://github.com/Owner/app.git", no key)
    branch = "main"
    build = "server"                       # optional: build here on push, no CI service needed (builder.py)
    dockerfile = "Dockerfile"              # build = "server": the Dockerfile and context in the repository
    context = "."
    check_target = "test"                  # build = "server", optional: a Dockerfile stage that must build first
    build_timeout = 30                     # build = "server": minutes (5-180)
    require_ci = true                      # optional (CI builds): deploy only after CI passed on the commit
    build_env = true                       # optional: hand the build the app's browser-visible variables (below)
    service = "web"                        # optional: the compose service to update (default: route_service)
    envs = ["staging", "production"]       # optional (default: every environment, in file order)
    image = "ghcr.io/owner/app"            # optional: pull from GHCR instead (needs a read:packages token)
    previews = true                        # build = "server", optional: a private preview per open pull request

Previews (`previews = true`, needs `[env.preview]`). Each open pull request whose branch is in the same repository
gets its own build of the branch head and its own environment, pr-<n>, at pr-<n>--<app>.<preview_domain>. The edge
serves it only to a browser that opened it from Bridge (its link sets a pass cookie for that host alone).
A preview never receives the app's secrets; its bindings ([env.preview.bindings]) can give it its own copy of a
database (seed = "<env>"). It follows each push to the pull request and goes away, data and all, when the pull
request is merged or closed, or when the branch has had no commit for policy.preview_ttl_hours (72). GitHub keeps
refs/pull/<n>/merge only for an open pull request that can be merged: one with conflicts has no preview until they
are resolved. The newest pull requests come first when more are open than policy.max_previews_per_app (5).

How the image arrives. `build = "server"`: built here from the commit this host fetched itself; GitHub only hosts
the code. Otherwise CI uploads it to the intake (intake.py), proven by GitHub's own OIDC token, with no stored secret;
templates/github/deploy.yml and ship.py are the CI half. With `image`, CI pushes to GHCR and this host pulls it with
the connected GHCR credential.

compose.yaml is shared by the app's environments. One image therefore goes to every listed environment, in order.
It stops at the first environment that fails or waits for approval, so production never gets an image that staging
rejected. An approval given later in Bridge or with `pctl approve` is picked up on the next run.

CI contract, for each commit on the branch:
  * deliver the image (intake), or push `<image>:tree-<git tree id>` (GHCR);
  * label it `paas.tree=<git tree id>`, `org.opencontainers.image.source=https://github.com/<owner>/<repo>` and
    `org.opencontainers.image.revision=<commit>`.

Build variables (`build_env = true`): frameworks bake browser-visible variables (NEXT_PUBLIC_*, VITE_*, ...) into the
bundle at build time. The build fetches them from the intake, so they are set once, here, and never copied into the
repository or GitHub. Only names with a public prefix (intake.PUBLIC_PREFIXES) leave the server: the values the last
listed environment runs now (the environment that gets the image last, normally production). Secrets never do.

The key is the tree id, not the commit. A release or restore commit whose content matches an older commit reuses
that image, and going back to earlier content needs no rebuild.
"""
from __future__ import annotations

import base64
import contextlib
import desired
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
import fetching
import lostdata
import machine
import safefs  # noqa: E402 - pctl's own modules: safefs reads below the broker's trees
import unittime

BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")
IMAGE_RE = re.compile(r"^ghcr\.io/([a-z0-9][a-z0-9-]*)/([a-z0-9][a-z0-9._/-]*)$")
SERVICE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
TREE_LABEL = "paas.tree"
SOURCE_LABEL = "org.opencontainers.image.source"
REVISION_LABEL = "org.opencontainers.image.revision"
KEYS = {"repo", "forge", "branch", "image", "service", "envs", "require_ci", "build_env", "build", "builder", "dockerfile",
        "context", "check_target", "recipe", "build_timeout", "workflow", "events", "previews", "also"}
PULL_REF = re.compile(r"^refs/pull/([0-9]{1,6})/(head|merge)\Z")
PREVIEW_TTL_HOURS = 72
PREVIEW_ACTIVE = ("waiting-for-build", "building", "build-failed", "deploying", "live", "failed", "error")
WORKFLOW_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.ya?ml\Z")
INTAKE_EVENTS = ("push", "workflow_dispatch", "workflow_run")
SERVER_KEYS = {"builder", "dockerfile", "context", "check_target", "recipe", "build_timeout"}
LOCAL_REGISTRY = "127.0.0.1:5000"
WAIT_WARN = 3600          # a branch head with no image after an hour: the CI build most likely failed
MANIFEST_TYPES = ", ".join(("application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json",
                            "application/vnd.docker.distribution.manifest.list.v2+json",
                            "application/vnd.docker.distribution.manifest.v2+json"))
DONE = ("live", "failed")
POSTED = "github-deployments.json"           # beside the records of the apps
SETTLED = (*DONE, "build-failed")          # nothing changes for this commit until a push or --retry


class AutodeployError(Exception):
    pass


# ----------------------------------------------------------------------------------------------- config
def validate(app: str, raw: dict, paas: dict) -> dict:
    if not isinstance(raw, dict):
        raise AutodeployError(f"{app}: [autodeploy] must be a table")
    extra = set(raw) - KEYS
    if extra:
        raise AutodeployError(f"{app}: [autodeploy] unknown keys {sorted(extra)}")
    import gitrepo
    branch, image = str(raw.get("branch", "main")), str(raw.get("image", ""))
    try:
        rp = gitrepo.parse(str(raw.get("repo", "")), raw.get("forge"))
    except gitrepo.RepoError as e:
        raise AutodeployError(f"{app}: autodeploy repo: {e}") from e
    if not BRANCH_RE.match(branch) or ".." in branch or branch.endswith((".lock", "/")):
        raise AutodeployError(f"{app}: invalid autodeploy branch {branch!r}")
    if image and not IMAGE_RE.match(image):
        raise AutodeployError(f"{app}: autodeploy image must be ghcr.io/<owner>/<name> (lower case, no tag)")
    for k in ("require_ci", "build_env", "previews"):
        if not isinstance(raw.get(k, False), bool):
            raise AutodeployError(f"{app}: autodeploy {k} must be true or false")
    if raw.get("build_env") and image:
        raise AutodeployError(f"{app}: autodeploy build_env needs the intake or a server build (no image key)")
    build = str(raw.get("build", "github"))
    if build not in ("github", "server"):
        raise AutodeployError(f"{app}: autodeploy build must be \"server\" (build here) or \"github\" (CI builds)")
    if not rp["github"] and build != "server":
        raise AutodeployError(f"{app}: {rp['name']} is not on GitHub, so it is built on this server: set build = "
                              "\"server\" (images from CI are accepted with GitHub's identity tokens only)")
    server = {}
    if build == "server":
        if image:
            raise AutodeployError(f"{app}: autodeploy build = \"server\" builds here: drop the image key")
        if raw.get("require_ci"):
            raise AutodeployError(f"{app}: autodeploy require_ci waits for GitHub Actions; a server build runs its "
                                  "checks itself (check_target)")
        try:
            server = _builder().validate(app, raw, paas)
        except _builder().BuildError as e:
            raise AutodeployError(str(e)) from e
    elif set(raw) & SERVER_KEYS:
        raise AutodeployError(f"{app}: autodeploy {', '.join(sorted(set(raw) & SERVER_KEYS))} need build = \"server\"")
    if raw.get("previews"):
        if not rp["github"]:
            raise AutodeployError(f"{app}: autodeploy previews follow GitHub pull requests; {rp['name']} is on "
                                  f"{gitrepo.FORGE_NAMES[rp['forge']]}")
        if build != "server":
            raise AutodeployError(f"{app}: autodeploy previews are built on this server: they need build = \"server\"")
        if not isinstance((paas.get("env") or {}).get("preview"), dict):
            raise AutodeployError(f"{app}: autodeploy previews need an [env.preview] table (its memory, its bindings)")
    service = str(raw.get("service") or paas["route_service"])
    if not SERVICE_RE.match(service):
        raise AutodeployError(f"{app}: invalid autodeploy service {service!r}")
    also = raw.get("also", [])        # other services that run the same image (workers, a release step)
    if (not isinstance(also, list) or len(also) > 8 or len(set(also)) != len(also)
            or any(not isinstance(x, str) or not SERVICE_RE.match(x) or x == service for x in also)):
        raise AutodeployError(f"{app}: autodeploy also must list other compose services (at most 8) that run the "
                              f"same image as {service!r}")
    pins = {}           # intake only: the one workflow file, and the events, whose GitHub token may deliver images
    if "workflow" in raw or "events" in raw:
        if build == "server" or image:
            raise AutodeployError(f"{app}: autodeploy workflow/events pin the intake's GitHub token: they need CI "
                                  "builds delivered to this server (no build = \"server\", no image key)")
        if "workflow" in raw:
            if not isinstance(raw["workflow"], str) or not WORKFLOW_RE.match(raw["workflow"]):
                raise AutodeployError(f"{app}: autodeploy workflow must be a file name in .github/workflows, "
                                      "such as \"deploy.yml\"")
            pins["workflow"] = raw["workflow"]
        if "events" in raw:
            ev = raw["events"]
            if not isinstance(ev, list) or not ev or len(set(ev)) != len(ev) or any(e not in INTAKE_EVENTS for e in ev):
                raise AutodeployError(f"{app}: autodeploy events must be a list of {', '.join(INTAKE_EVENTS)}")
            pins["events"] = [str(e) for e in ev]
    known = [e for e in paas.get("env", {}) if e != "preview"]
    off = [e for e in known if (paas["env"][e] or {}).get("enabled", True) is False]   # `enabled = false`: switched off
    envs = raw.get("envs", [e for e in known if e not in off])
    if not isinstance(envs, list) or not envs or len(set(envs)) != len(envs) or any(e not in known for e in envs):
        raise AutodeployError(f"{app}: autodeploy envs must be a list of this app's environments ({', '.join(known)})")
    if any(e in off for e in envs):
        raise AutodeployError(f"{app}: autodeploy envs include {', '.join(e for e in envs if e in off)}, switched off "
                              f"with enabled = false; drop it from envs, or switch it back on")
    return {"repo": rp["url"], "branch": branch, "image": image, "service": service, "envs": [str(e) for e in envs],
            **({"also": [str(x) for x in also]} if also else {}),
            "source": "server" if build == "server" else "ghcr" if image else "intake", **server,
            "require_ci": bool(raw.get("require_ci", False)),
            "build_env": bool(raw.get("build_env", False)), "previews": bool(raw.get("previews", False)), **pins,
            "github": rp["github"], "source_url": rp["web"], "repo_name": rp["name"], "forge": rp["forge"],
            "git": {k: rp[k] for k in ("transport", "host", "port", "host_key", "forge", "web", "name")} | {"app": app}}


def _sync(pctl, ctx) -> str:
    """Bring the local state repository to origin under pctl's own lock. reconcile checks the same working tree out
    (from its timer, every minute): two checkouts at once fail on git's index.lock and leave the reconcile unit
    failed, which the hourly audit then reports as a serious finding (install test round 13)."""
    __import__("desired").look(pctl, ctx)
    with pctl.locked(ctx):
        return pctl.sync_repo(ctx)


def configs(pctl, ctx) -> list[tuple[str, dict]]:
    out = []
    for app in pctl.list_apps(ctx.repo):
        try:
            paas = pctl.load_paas(ctx.repo, app)
            if "autodeploy" in paas:
                out.append((app, validate(app, paas["autodeploy"], paas)))
        except AutodeployError as e:
            out.append((app, {"error": str(e)}))
        except pctl.PctlError as e:                    # its file is of no use: one that was connected does not just leave the page
            if load_record(ctx, app):
                out.append((app, {"error": str(e)}))
    return out


# ---------------------------------------------------------------------------------------------- records
def _dir(ctx) -> Path:
    import safefs
    d = ctx.state / "autodeploy"
    # on a descriptor (0770 where the broker shares the tree): root's timer runs this every minute, and
    # up to 0.23 its chmod by name followed a link the broker left here, to /usr or /etc as well
    try:
        safefs.ensure_dir(d, 0o700)
    except safefs.LinkRefused as e:
        raise AutodeployError(e.strerror) from e
    return d


def src_cache(ctx, app: str) -> Path:
    """An app's bare source cache: root's below its own git home, never in a tree the broker writes."""
    import gittrust
    if not gittrust.sandboxed():
        try:
            gittrust.ensure_home(ctx)
        except gittrust.GitTrustError as e:
            raise AutodeployError(str(e)) from e
    return gittrust.src_cache(ctx, app)


def cache_of(ctx, app: str):
    import srccache
    return srccache.Cache(src_cache(ctx, app), lambda *a, **kw: _git(ctx, *a, **kw), AutodeployError)


def whole(ctx, app: str, read):
    """What `read()` fetched into the app's source cache and read there; once more, from a new cache, when git says that
    something in the old one is damaged (a power cut, a bad disk). Up to 0.26 an app whose cache had lost one file was never
    built from Git again."""
    import gittrust
    try:
        return read()
    except Exception as e:                                       # raised again, unless it is the cache
        if not gittrust.DAMAGE.search(str(e)):
            raise
        cache_of(ctx, app).drop()
        ctx.event("autodeploy.cache_remade", app=app, why=" ".join(str(e).split())[-200:])
    return read()


def forget(ctx, apps: set[str]) -> None:
    """What was kept of an app that is not deployed from a repository any more goes: its source, in root's cache and in the one that Bridge's view of a
    recipe made in the broker's tree, reached without following a link, and what became of its last push. Up to 0.26 all of it stayed for good, and an
    app that was removed and launched again never started: "this image is already in" (R14-363)."""
    import gittrust
    for src in (gittrust.git_home(ctx) / "src", Path(ctx.state) / "autodeploy" / "src"):
        try:
            fd = safefs.open_dir(src, safefs.UNTRUSTED, create=False)
        except OSError:                                          # there is none, or it is a link
            continue
        try:
            for name in sorted(os.listdir(fd)):
                app, _, what = name.partition(".")
                if app in apps:
                    continue
                if what in ("slow", "turn"):
                    os.unlink(name, dir_fd=fd)
                elif what == "git":
                    shutil.rmtree(name, ignore_errors=True, dir_fd=fd)
                    if name not in os.listdir(fd):
                        ctx.event("autodeploy.source_removed", app=app)
        finally:
            os.close(fd)
    with contextlib.suppress(OSError):
        fd = safefs.open_dir(_dir(ctx), safefs.UNTRUSTED, create=False)
        try:
            for name in sorted(os.listdir(fd)):                  # not APP.previews.json, by which its previews are removed, nor last_run.json
                app, _, what = name.partition(".")
                if what == "json" and app not in apps and re.fullmatch(r"[a-z][a-z0-9-]{0,30}", app) and name != POSTED:
                    os.unlink(name, dir_fd=fd)
        finally:
            os.close(fd)
    _builder().forget_failures(ctx, apps)


def load_record(ctx, app: str) -> dict:
    """The app's record, {} when it is missing or unreadable. Never through a link: root writes what it read back
    here (save_record merges it), so up to 0.23 a link the broker left at <app>.json had the timer copy a file the
    broker cannot read (/etc/paas/docker/config.json, the registry token) into the state tree."""
    import safefs
    with contextlib.suppress(OSError, ValueError):
        rec = safefs.load_json(_dir(ctx) / f"{app}.json")
        return rec if isinstance(rec, dict) else {}
    return {}


def save_record(pctl, ctx, app: str, rec: dict) -> dict:
    rec = {**rec, "app": app, "updated": pctl.iso()}
    pctl.write_atomic(_dir(ctx) / f"{app}.json", json.dumps(rec, indent=1))
    # appended as root's other records are: no link, no FIFO
    pctl.append_jsonl(_dir(ctx) / "history.jsonl",
                      {k: rec.get(k) for k in ("updated", "app", "state", "commit", "tree", "digest", "detail")}
                      | {"envs": {e: v.get("state") for e, v in (rec.get("envs") or {}).items()}})
    return rec


def decide(rec: dict, commit: str, digest: str | None, retry: bool = False) -> str:
    """What to do with a branch head, given the record of what was done before. Pure, and tested on its own.
    wait:    CI has not pushed an image for this tree yet
    resume:  this image is already in (live, waiting for approval or half-way): carry on where it stopped
    same:    a new commit with the content of the image that is already in (a release or restore commit)
    deploy:  a new image to bring in"""
    if digest is None:
        return "wait"
    if rec.get("digest") != digest or not rec.get("image"):
        return "deploy"
    if retry and rec.get("state") == "failed":
        return "deploy"
    if rec.get("state") in DONE and rec.get("commit") != commit:
        return "same"
    return "resume"


# ------------------------------------------------------------------------------------------------- git
def _git_env(ctx, remote: dict | None = None) -> dict:
    """git's environment: nothing from root's git config, no prompt. A repository read over SSH with the app's own
    deploy key (gitrepo.py) gets an ssh with that key and this server's known_hosts only; an SSH alias of earlier
    releases keeps root's SSH config."""
    import gitrepo
    if remote and remote.get("transport") == "ssh":
        ssh = gitrepo.git_ssh(ctx, gitrepo.key_path(ctx, remote["app"]))
    else:
        cfg = str(ctx.p.get("autodeploy_ssh_config") or "/root/.ssh/config")
        ssh = f"ssh -F {cfg} -o BatchMode=yes -o ConnectTimeout=20"
    return {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C", "GIT_SSH_COMMAND": ssh}


SILENT: dict[str, float] = {}                  # host -> when it last left a question without an answer, in this process
AGAIN = 60                                     # seconds until it is asked again


def _git(ctx, *args: str, timeout: int = 120, remote: dict | None = None, out=None, keep: int | None = None) -> str:
    """git, hardened. `remote` (cfg["git"]) when the command talks to the app's repository: its deploy key and host
    key are checked first, and a failure is said as what to do. A server that did not answer for one app is not asked for
    the next ones of the same run: their turn, and that of every app that lives elsewhere, comes at once. `keep`: a
    descriptor it inherits (srccache.py)."""
    import gitrepo
    host = str((remote or {}).get("host") or "")
    if host and time.monotonic() - SILENT.get(host, -AGAIN) < AGAIN:
        raise AutodeployError(f"{host} does not answer; the next run asks again")
    base = ["git", "-c", "core.symlinks=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never",
            "-c", "protocol.ssh.allow=always", "-c", "protocol.file.allow=always", "-c", "protocol.https.allow=always",
            "-c", "credential.helper=", "-c", "http.followRedirects=false", *__import__("gittrust").DURABLE,
            *__import__("gittrust").PATIENT]
    if remote and remote.get("transport") == "ssh":
        try:
            gitrepo.ready(ctx, remote)
        except gitrepo.RepoError as e:
            raise AutodeployError(str(e)) from e
        if not gitrepo.key_path(ctx, remote["app"]).exists():
            raise AutodeployError(f"{remote['app']} has no deploy key yet: pctl repo key {remote['app']} makes it, "
                                  f"then add it to {remote.get('name') or 'the repository'} as a read-only deploy key")
    import gittrust
    try:
        gittrust.check(ctx, args)
    except gittrust.GitTrustError as e:
        raise AutodeployError(str(e)) from e
    unittime.allow(timeout)
    try:                                                # `out`: straight into a file root opened (git archive)
        p = subprocess.run(base + list(args), env=_git_env(ctx, remote), stdout=out or subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, timeout=timeout, pass_fds=() if keep is None else (keep,))
    except subprocess.TimeoutExpired as e:
        if not host or args[0] != "ls-remote":                  # a big fetch that took too long is no silence: the others go on
            raise AutodeployError(f"git {args[2] if args[0] == '-C' else args[0]} did not end within {timeout} seconds") from e
        SILENT[host] = time.monotonic()
        raise AutodeployError(f"{host} does not answer; the next run asks again") from e
    if p.returncode != 0:
        verb = args[2] if args[0] == "-C" else args[0]
        err = (p.stderr or p.stdout).strip()
        raise AutodeployError(f"git {verb} failed: {gitrepo.explain(err, remote) if remote else err[-300:]}")
    return p.stdout or ""


def branch_head(ctx, cfg: dict) -> str:
    out = _git(ctx, "ls-remote", "--", cfg["repo"], f"refs/heads/{cfg['branch']}", timeout=45, remote=cfg.get("git"))
    sha = out.split()[0] if out.strip() else ""
    if not HEX40.match(sha):
        raise AutodeployError(f"branch {cfg['branch']} not found in {cfg.get('repo_name') or cfg['github']}")
    return sha


def head_of(ctx, app: str, cfg: dict, theirs: str, ours: str, commit: str, what: str) -> tuple[str, str, int]:
    """(tree id, subject, commit time) of `commit`, which is what the repository's `theirs` points at: a shallow fetch into the
    app's source cache, as `ours`."""
    def read():
        cache = str(cache_of(ctx, app).fetch(cfg["repo"], f"+{theirs}:{ours}", cfg.get("git")))
        got = _git(ctx, "-C", cache, "rev-parse", ours).strip()
        if got != commit:                                        # moved between ls-remote and fetch: next run
            raise AutodeployError(f"{what} moved while fetching ({commit[:12]} -> {got[:12]}); next run takes it")
        tree = _git(ctx, "-C", cache, "rev-parse", f"{commit}^{{tree}}").strip()
        ct, _, subject = _git(ctx, "-C", cache, "log", "-1", "--format=%ct%x09%s", commit).strip().partition("\t")
        if not HEX40.match(tree) or not ct.isdigit():
            raise AutodeployError(f"could not read the head of {what}")
        return tree, subject[:120], int(ct)
    return whole(ctx, app, read)


def tree_of(ctx, app: str, cfg: dict, commit: str) -> tuple[str, str]:
    """(tree id, subject) of the branch head."""
    b = cfg["branch"]
    return head_of(ctx, app, cfg, f"refs/heads/{b}", f"refs/autodeploy/{b}", commit, b)[:2]


# ------------------------------------------------------------------------------------------------ GHCR
def _http(method: str, url: str, headers: dict, timeout: int = 20) -> tuple[int, dict, bytes]:
    req = urllib.request.Request(url, method=method, headers={"User-Agent": "paas-autodeploy", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, b""


def ghcr_token(creds: dict | None, path: str, http=_http) -> str:
    """A pull token for one repository: with the connected GHCR credential, else anonymous (public packages)."""
    h = {}
    if creds and creds.get("username") and creds.get("token"):
        h["Authorization"] = "Basic " + base64.b64encode(f"{creds['username']}:{creds['token']}".encode()).decode()
    code, _, body = http("GET", f"https://ghcr.io/token?service=ghcr.io&scope=repository:{path}:pull", h)
    if code != 200 and "Authorization" not in h:
        raise AutodeployError(f"GHCR refused a pull token for {path} (HTTP {code}): connect the GHCR integration "
                              "with a read:packages token (private packages)")
    if code != 200:
        raise AutodeployError(f"GHCR refused a pull token for {path} (HTTP {code}): the package does not exist yet "
                              "(the first CI build creates it) or the connected token cannot read it")
    tok = json.loads(body or b"{}").get("token")
    if not tok:
        raise AutodeployError("GHCR returned no token")
    return tok


def ghcr_digest(image: str, tag: str, token: str, http=_http) -> str | None:
    """The manifest digest of image:tag, or None when that tag does not exist (yet)."""
    path = image.split("/", 1)[1]
    code, hdrs, _ = http("HEAD", f"https://ghcr.io/v2/{path}/manifests/{tag}",
                         {"Authorization": f"Bearer {token}", "Accept": MANIFEST_TYPES})
    if code == 404:
        return None
    if code in (401, 403):
        raise AutodeployError(f"GHCR denied {image} (HTTP {code}): the GHCR token cannot read this package")
    if code != 200:
        raise AutodeployError(f"GHCR answered HTTP {code} for {image}:{tag}")
    d = hdrs.get("docker-content-digest", "")
    if not DIGEST_RE.match(d):
        raise AutodeployError("GHCR gave no usable digest")
    return d


# ----------------------------------------------------------------------------------- image: pull, verify, copy
def check_labels(labels: dict, tree: str, cfg: dict) -> str:
    """The image must say it was built from this tree of this repository. Returns the commit it names."""
    labels = labels or {}
    if labels.get(TREE_LABEL) != tree:
        raise AutodeployError(f"image label {TREE_LABEL}={labels.get(TREE_LABEL)!r} does not match tree {tree[:12]}")
    src = str(labels.get(SOURCE_LABEL, "")).rstrip("/").removesuffix(".git").lower()
    if src != cfg["source_url"].lower():
        raise AutodeployError(f"image label {SOURCE_LABEL}={labels.get(SOURCE_LABEL)!r} is not {cfg['source_url']}")
    rev = str(labels.get(REVISION_LABEL, ""))
    return rev if HEX40.match(rev) else ""


def _docker(args: list[str], env: dict | None = None, timeout: int = 1800) -> str:
    unittime.allow(timeout)                             # two large images in one pass were more than its unit's 45 minutes
    p = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout,
                       env={**os.environ, **(env or {})})
    if p.returncode != 0:
        raise AutodeployError(f"docker {args[0]} failed: {(p.stderr or p.stdout).strip()[-300:]}")
    return p.stdout


def signed_by(ctx, cfg: dict, digest: str, creds: dict | None) -> dict | None:
    """Where the image comes from, with its signatures, when this server has rules for them (imagetrust.py)."""
    if not ctx.policy.get("image_signatures"):
        return None
    import images          # not above: the timer that looks for something new every minute has no image to ask about on most servers
    import imagesign
    import imagetrust
    host, _, path = cfg["image"].partition("/")
    try:
        up = images.Upstream(host, path)
        up.token = ghcr_token(creds, path)                 # a private one is asked with the same right it is pulled with
        return imagesign.look(ctx, {"host": host, "repo": path, "ref": f"{cfg['image']}@{digest}", "digest": digest}, up)
    except (imagetrust.SignError, images.ImageError) as e:
        raise AutodeployError(str(e)) from e


def bring_in(ctx, app: str, cfg: dict, digest: str, tree: str, creds: dict | None, docker=_docker) -> tuple[str, str]:
    """Pull image@digest from GHCR, check platform and labels, copy it into the local registry.
    Returns (local reference pinned by digest, commit the image names)."""
    remote = f"{cfg['image']}@{digest}"
    base = __import__("gittrust").tmp_base(ctx)   # never the run tree for root
    tmp = Path(tempfile.mkdtemp(prefix="paas-autodeploy-", dir=str(base) if base else None))
    try:
        os.chmod(tmp, 0o700)
        if creds and creds.get("username") and creds.get("token"):
            auth = base64.b64encode(f"{creds['username']}:{creds['token']}".encode()).decode()
            fd = os.open(tmp / "config.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump({"auths": {"ghcr.io": {"auth": auth}}}, f)
        env = {"DOCKER_CONFIG": str(tmp)}
        origin = signed_by(ctx, cfg, digest, creds)
        docker(["pull", "--quiet", "--platform", machine.platform(), remote], env=env)
        info = json.loads(docker(["image", "inspect", remote], env=env))[0]
        got = {"os": info.get("Os"), "architecture": info.get("Architecture")}
        if not machine.is_ours(got):
            raise AutodeployError(f"image is {machine.named(got)}, this host runs {machine.platform()}")
        commit = check_labels((info.get("Config") or {}).get("Labels") or {}, tree, cfg)
        local_tag = f"{LOCAL_REGISTRY}/{app}:tree-{tree[:12]}"
        docker(["tag", remote, local_tag], env=env)
        out = docker(["push", local_tag], env=env)
        m = re.search(r"digest: (sha256:[0-9a-f]{64})", out)
        if not m:
            raise AutodeployError("the local registry returned no digest")
        if origin:
            import imagetrust
            imagetrust.keep(ctx, origin, m.group(1))
        return f"{LOCAL_REGISTRY}/{app}@{m.group(1)}", commit
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ----------------------------------------------------------------------------------- built on this server
def _builder():
    import builder
    return builder


def bring_in_server(ctx, app: str, cfg: dict, entry: dict, tree: str, registry=None) -> tuple[str, str]:
    """Check a build of this server before it is deployed: the registry's manifest is the recorded digest, the image
    is for this server's processor, and its labels name this tree, this repository and the commit that was built."""
    it = _intake()
    digest = str(entry.get("digest", ""))
    if not DIGEST_RE.match(digest):
        raise AutodeployError("the build record has no usable digest")
    try:
        reg = registry or it.Registry(LOCAL_REGISTRY)
        body, _ = reg.get_manifest(app, digest)
        if "sha256:" + hashlib.sha256(body).hexdigest() != digest:
            raise AutodeployError("the registry's manifest does not match the built digest")
        manifest, _ = it.parse_manifest(body.decode())
        raw = reg.get_blob(app, manifest["config"]["digest"])
        if "sha256:" + hashlib.sha256(raw).hexdigest() != manifest["config"]["digest"]:
            raise AutodeployError("the registry's image config does not match its digest")
        conf = json.loads(raw)
    except it.Refused as e:
        raise AutodeployError(f"build of {str(entry.get('sha'))[:12]} not usable: {e}") from e
    if not machine.is_ours(conf):
        raise AutodeployError(f"image is {machine.named(conf)}, this host runs {machine.platform()}")
    named = check_labels((conf.get("config") or {}).get("Labels") or {}, tree, cfg)
    if named != entry.get("sha"):
        raise AutodeployError(f"image names commit {named[:12] or '?'}, its build {str(entry.get('sha'))[:12]}")
    return f"{LOCAL_REGISTRY}/{app}@{digest}", named


# ------------------------------------------------------------------------------- the intake (no stored secret)
def _intake():
    import intake
    return intake


def intake_paths(ctx) -> tuple[Path, Path]:
    it = _intake()
    return Path(ctx.p.get("intake_state_dir") or it.STATE), Path(ctx.p.get("intake_feed_dir") or it.FEED)


def audience(ctx) -> str:
    """What CI asks GitHub to put in its identity token: this installation's public console address."""
    a = str(ctx.p.get("intake_audience") or "")
    if a:
        return a
    with contextlib.suppress(Exception):
        import weblogin
        h = weblogin.host(weblogin.load())
        if h:
            return f"https://{h}"
    return ""


def intake_lookup(ctx, app: str, cfg: dict, commit: str, tree: str,
                  registry=None) -> tuple[dict | None, dict | None, str, str]:
    """(upload, CI mark, wait state, why) for the branch head: its upload by commit, else one with the same tree."""
    import outbox
    import uploads
    it = _intake()
    state, feed = intake_paths(ctx)
    recs = uploads.records(state, app)
    entry = next((r for r in recs if r.get("sha") == commit), None) or next((r for r in recs if r.get("tree") == tree), None)
    if not entry:
        return None, None, "waiting-for-build", f"waiting for GitHub Actions to deliver the image of {commit[:12]}"
    mark = None
    if cfg.get("require_ci"):
        marks = uploads.ci_marks(state, app)
        key = commit if commit in marks else str(entry.get("sha"))
        mark = {**marks[key], "sha": key} if key in marks else None
        if mark and not it.ci_passed(mark):
            return None, None, "ci-failed", (f"CI {mark.get('conclusion')} on {key[:12]}: not deploying. Re-run it or push "
                                             f"a fix. {mark.get('run_url') or ''}").strip()
        if not mark:
            return None, None, "waiting-for-ci", f"image delivered; waiting for CI to pass on {commit[:12]}"
    gone = outbox.lost(state, feed, registry or it.Registry(LOCAL_REGISTRY), app, str(entry.get("digest") or ""))
    if gone:                                                       # waiting, not failed: the job's next run is taken up
        return None, None, "waiting-for-build", gone
    return entry, mark, "", ""


def bring_in_intake(ctx, app: str, cfg: dict, entry: dict, mark: dict | None, tree: str, registry=None,
                    keys=None) -> tuple[str, str]:
    """Check an upload again as root before it is deployed: what GitHub signed (uploads.py: the repository, the branch, the
    commit and the image itself), the manifest digest, this server's processor, and labels that name this tree, this repository and
    that commit. Then it goes into the registry, which only root reaches (outbox.py)."""
    import outbox
    import uploads
    it = _intake()
    state, feed = intake_paths(ctx)
    try:
        uploads.judge(ctx, app, cfg, entry, mark, audience(ctx), keys)
        digest = str(entry["digest"])
        reg = registry or it.Registry(LOCAL_REGISTRY)
        here = in_registry(reg, app, digest)                       # an earlier run took it, or deployed it
        came = None if here else outbox.Delivery(state, app, digest)
        manifest, raw = here or (came.manifest, came.config())
        named = check_image(raw, tree, cfg)
        if named != entry.get("sha"):
            raise AutodeployError(f"image names commit {named[:12] or '?'}, its upload token {str(entry.get('sha'))[:12]}")
        if came:                                                   # nothing enters the registry before all of that held
            came.store(reg, f"ci-{named[:12]}")
        outbox.drop(state, app, digest)
        outbox.stored(feed, app, digest, manifest)
    except (it.Refused, safefs.Damaged) as e:
        outbox.refresh(feed, registry or it.Registry(LOCAL_REGISTRY), app)     # so that the next run sends what is missing
        raise AutodeployError(f"upload of {str(entry.get('sha'))[:12]} not accepted: {e}") from e
    return f"{LOCAL_REGISTRY}/{app}@{digest}", named


def in_registry(reg, app: str, digest: str) -> tuple[dict, bytes] | None:
    """The image's manifest and config as the registry has them, or None when it does not have it."""
    it = _intake()
    try:
        body, _ = reg.get_manifest(app, digest)
    except it.Refused as e:
        if e.code == 404:
            return None
        raise
    if "sha256:" + hashlib.sha256(body).hexdigest() != digest:
        raise AutodeployError("the registry's manifest does not match the uploaded digest")
    manifest, _ = it.parse_manifest(body.decode())
    return manifest, reg.get_blob(app, manifest["config"]["digest"])


def _gone(app: str, image: str) -> bool:
    """This server's registry says that it does not have this image of the app. One that does not answer has not said so."""
    try:
        return in_registry(_intake().Registry(LOCAL_REGISTRY), app, str(image).rpartition("@")[2]) is None
    except Exception:  # noqa: BLE001 - nothing is known: as before
        return False


def check_image(raw: bytes, tree: str, cfg: dict) -> str:
    """For this server's processor, and labels that name this tree and this repository; the commit they name."""
    try:
        conf = safefs.loads(raw, "the image's config")
        has = {k: conf.get(k) for k in ("os", "architecture")}
        labels = (conf.get("config") or {}).get("Labels") or {}
    except (ValueError, AttributeError) as e:
        raise AutodeployError(f"the image's config is not one: {str(e)[:200]}") from e
    if not machine.is_ours(has):
        raise AutodeployError(f"image is {machine.named(has)}, this host runs {machine.platform()}")
    return check_labels(labels, tree, cfg)


def build_env_of(ctx, app: str, cfg: dict) -> dict:
    """The browser-visible variables the last listed environment runs now: the files the platform delivers to its active
    release (secrets and binding outputs alike), filtered to public names. Nothing when it has never been deployed."""
    env = cfg["envs"][-1]
    act = ctx.active(app, env) or {}
    d = ctx.run / "secrets" / str(act.get("project") or "-")
    vals = {}
    if act.get("project") and d.is_dir():
        for f in d.iterdir():
            if f.is_file() and f.name.startswith(_intake().PUBLIC_PREFIXES):
                with contextlib.suppress(OSError, UnicodeDecodeError):
                    vals[f.name] = safefs.read_text(f).strip()
    return {"env": _intake().public_env(vals), "from": f"{app}/{env}" + (f"@{str(act.get('release'))[:12]}" if act else "")}


def publish_apps(ctx, cfgs: list[tuple[str, dict]]) -> None:
    """Tell the intake which repository and branch may deliver images for which app (root writes, intake reads),
    and the build variables of the apps that ask for them."""
    ok = [(a, c) for a, c in cfgs if "error" not in c and c.get("source") == "intake"]
    apps = {c["github"].lower(): {"app": a, "branch": c["branch"], "require_ci": c["require_ci"],
                                  **{k: c[k] for k in ("workflow", "events") if c.get(k)}} for a, c in ok}
    _, feed = intake_paths(ctx)
    if apps or (feed / "apps.json").exists():
        _intake().write_feed(feed, apps, audience(ctx),
                             build_envs={a: build_env_of(ctx, a, c) for a, c in ok if c.get("build_env")})


def env_urls(pctl, ctx, app: str, cfg: dict) -> dict:
    if "_urls" not in cfg:
        urls = {}
        for env in cfg["envs"]:
            with contextlib.suppress(Exception):
                hosts = pctl.build_spec(ctx, app, env)["env_config"].get("hosts") or []
                h = next((x for x in hosts if not x.startswith("*.")
                          and not x.endswith((".test", ".local", ".internal", ".localhost", ".invalid"))), None)
                if h:                                    # only addresses the public can open
                    urls[env] = f"https://{h}"
        cfg["_urls"] = urls
    return cfg["_urls"]


def publish_status(pctl, ctx, cfg: dict, rec: dict) -> None:
    """The deploy status CI shows while it follows its commit (ship.py watch). No secrets, details redacted."""
    app = rec.get("app")
    if cfg.get("source") != "intake" or not app:
        return
    urls = env_urls(pctl, ctx, app, cfg)
    envs = {e: {"state": v.get("state"), "detail": _redact(pctl, str(v.get("detail") or ""))[:200], "url": urls.get(e),
                "release": str(v.get("release") or "")[:12]} for e, v in (rec.get("envs") or {}).items()}
    st = {"app": app, "commit": rec.get("commit"), "tree": rec.get("tree"), "state": rec.get("state"),
          "detail": _redact(pctl, str(rec.get("detail") or ""))[:300], "envs": envs, "order": cfg["envs"],
          "updated": rec.get("updated"), "t": time.time(), "panel": audience(ctx), "require_ci": cfg.get("require_ci")}
    _, feed = intake_paths(ctx)
    if (feed / "apps.json").exists():
        _intake().write_feed(feed, safefs.load_json(feed / "apps.json").get("repos") or {}, audience(ctx), {app: st})


# --------------------------------------------------------------------------------------- the state commit
SERVICE_LINE = re.compile(r"^(\s+)([A-Za-z0-9_][A-Za-z0-9_.-]*):\s*(#.*)?$")
IMAGE_LINE = re.compile(r"^(\s+)image:\s*\S+?(\s+#.*)?$")


def set_image(text: str, service: str, ref: str, also=()) -> str:
    """Replace the image of one compose service (and of the services in `also`, which run the same image). Every
    other line, comment and the layout stay as written."""
    want = {service, *also}
    lines, in_services, svc_indent, target, changed = text.split("\n"), False, None, False, 0
    for i, line in enumerate(lines):
        if re.match(r"^services:\s*(#.*)?$", line):
            in_services = True
            continue
        if line and not line[0].isspace() and not line.startswith("#"):
            in_services = False                        # another top-level key
        if not in_services or not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        m = SERVICE_LINE.match(line)
        if m and (svc_indent is None or indent <= svc_indent):
            svc_indent = indent
            target = m.group(2) in want
            continue
        im = IMAGE_LINE.match(line)
        if target and im and svc_indent is not None and len(im.group(1)) > svc_indent:
            lines[i] = f"{im.group(1)}image: {ref}{im.group(2) or ''}"
            changed += 1
    if changed != len(want):
        raise AutodeployError(f"compose.yaml: expected one image line for each of {', '.join(sorted(want))}, found {changed}")
    return "\n".join(lines)


def _signer(pctl, ctx) -> tuple[str, str]:
    for s in pctl.gitops_status(ctx)["signers"]:
        if s.get("signing_key"):
            return s["signing_key"], s["principal"]
    raise AutodeployError("no state-repository signing key on this host: the new image cannot be recorded")


def commit_state(pctl, ctx, app: str, service: str, ref: str, message: str, also=()) -> str | None:
    """Record the new image in the state repository: a signed commit, pushed (never forced).
    Returns None when the state already names this image."""
    branch = ctx.p["repo_branch"]
    base = __import__("gittrust").tmp_base(ctx)   # never the run tree for root
    with tempfile.TemporaryDirectory(prefix="paas-autodeploy-state-", dir=str(base) if base else None) as tmp:
        wd = Path(tmp) / "state"
        pctl.git(ctx, "clone", "--quiet", "--branch", branch, ctx.p["repo_url"], str(wd))
        f = wd / "apps" / app / "compose.yaml"
        if not f.is_file() or f.is_symlink():
            raise AutodeployError(f"{app}: no compose.yaml in the state repository")
        old = safefs.read_text(f)
        new = set_image(old, service, ref, also)
        if new == old:
            return None
        f.write_text(new)
        key, principal = _signer(pctl, ctx)
        pctl.git(ctx, "-C", str(wd), "add", f"apps/{app}/compose.yaml")
        pctl.git(ctx, "-C", str(wd), "-c", "user.name=paas-autodeploy", "-c", f"user.email={principal}",
                 "-c", "gpg.format=ssh", "-c", f"user.signingkey={key}", "commit", "-q", "-S", "-m", message)
        sha = pctl.git(ctx, "-C", str(wd), "rev-parse", "HEAD").stdout.strip()
        pctl.git(ctx, "-C", str(wd), "push", "--quiet", "origin", f"HEAD:{branch}")
        return sha


# ---------------------------------------------------------------------------------------------- one app
def _creds(ctx) -> dict | None:
    with contextlib.suppress(Exception):
        import integrations
        return integrations.load_secret(ctx, "ghcr")
    return None


def _redact(pctl, s: str) -> str:
    with contextlib.suppress(Exception):
        return pctl.redact(s)
    return s


def _begins_again(pctl, ctx, app: str, cfg: dict) -> bool:
    """Do the app's files wait for their first image, though its record says that one was brought in? It is the record of an app of that name that was
    removed a moment ago (`forget`)."""
    try:
        with desired.reading(pctl, ctx.repo):
            if pctl.UNBUILT not in safefs.read_text(ctx.repo / "apps" / app / "compose.yaml"):
                return False
            services = pctl.normalize_compose(ctx.repo / "apps" / app).get("services") or {}
    except (pctl.PctlError, OSError):
        return False
    return str((services.get(cfg.get("service")) or {}).get("image")).endswith("@" + pctl.UNBUILT)


def check_app(pctl, ctx, app: str, cfg: dict, *, dry_run: bool = False, retry: bool = False) -> dict:
    rec = load_record(ctx, app)
    if rec.get("image") and _begins_again(pctl, ctx, app, cfg):
        rec = {}
    commit = branch_head(ctx, cfg)
    if cfg.get("source") == "server":
        cfg = _builder().with_runs(pctl, ctx, app, cfg)
    if rec.get("commit") == commit and not retry and not (cfg.get("runs") and _builder().outgrown(ctx, app, cfg, commit)):
        if rec.get("state") in SETTLED:
            return rec                                     # nothing new on the branch: no fetch, no registry call
        if rec.get("state") in ("awaiting-approval", "deploying") and rec.get("image"):
            return rec if dry_run else advance(pctl, ctx, app, cfg, rec)
    if retry:
        cache_of(ctx, app).at_once()
    tree, subject = tree_of(ctx, app, cfg, commit)
    entry = mark = creds = None
    if cfg.get("source") == "server":
        entry, wait_state, why = _builder().lookup(ctx, app, cfg, commit, tree, subject=subject, retry=retry,
                                                   dry_run=dry_run)
        digest = entry["digest"] if entry else None
    elif cfg.get("source") == "intake":
        entry, mark, wait_state, why = intake_lookup(ctx, app, cfg, commit, tree)
        digest = entry["digest"] if entry else None
    else:
        creds = _creds(ctx)
        digest = ghcr_digest(cfg["image"], f"tree-{tree}", ghcr_token(creds, cfg["image"].split("/", 1)[1]))
        wait_state, why = "waiting-for-build", f"waiting for CI to push {cfg['image']}:tree-{tree[:12]}"
    head = {"commit": commit, "tree": tree, "subject": subject, "branch": cfg["branch"], "repo": cfg["github"]}
    action = decide(rec, commit, digest, retry)
    if retry and action in ("resume", "same") and _gone(app, rec["image"]):
        action = "deploy"                                      # copied in once more: this server was put back from backups without images
    if action == "wait":
        if rec.get("commit") == commit and rec.get("state") == wait_state:       # what it waits for can have become clear since
            return rec if dry_run or rec.get("detail") == why else save_record(pctl, ctx, app, {**rec, "detail": why})
        if dry_run:
            return {**head, "state": "would-wait", "detail": why}
        rec = save_record(pctl, ctx, app, {**head, "state": wait_state,
                                           "since": rec.get("since") if rec.get("commit") == commit else pctl.iso(),
                                           "envs": {e: {"state": "queued"} for e in cfg["envs"]}, "detail": why})
        if wait_state == "ci-failed":
            ctx.event("autodeploy.ci_failed", app=app, commit=commit[:12], reason=why[:200])
        if wait_state == "build-failed":
            ctx.event("autodeploy.build_failed", app=app, commit=commit[:12], reason=why[:200])
        report(pctl, ctx, cfg, rec)
        return rec
    if dry_run:
        return {**head, "state": f"would-{action}", "digest": digest}
    if action == "same":
        rec = save_record(pctl, ctx, app, {**rec, **head, "detail": f"same content as {str(rec.get('commit'))[:12]}: "
                                           "this image is already in"})
        report(pctl, ctx, cfg, rec)
        return rec
    if action == "resume":
        return advance(pctl, ctx, app, cfg, {**rec, **head}, by_hand=retry)
    rec = save_record(pctl, ctx, app, {**head, "state": "deploying", "digest": digest, "since": pctl.iso(),
                                       "envs": {e: {"state": "queued"} for e in cfg["envs"]},
                                       "detail": "checking the image" if entry else "copying the image in",
                                       **({"run_url": entry.get("run_url"), "actor": entry.get("actor")} if entry else {}),
                                       **({"image_said": bool(entry.get("proof"))} if cfg.get("source") == "intake" else {}),
                                       **({"build": {k: entry.get(k) for k in ("id", "seconds", "at", "log")}}
                                          if cfg.get("source") == "server" and entry else {})})
    report(pctl, ctx, cfg, rec)
    try:
        if cfg.get("source") == "server":
            local, named = bring_in_server(ctx, app, cfg, entry, tree)
            origin = f"{local}\nAutodeploy-Build: this server, {entry.get('id')}, {entry.get('seconds')}s"
        elif cfg.get("source") == "intake":
            local, named = bring_in_intake(ctx, app, cfg, entry, mark, tree)
            origin = f"{local}\nAutodeploy-Run: {entry.get('run_url', '')}"
        else:
            local, named = bring_in(ctx, app, cfg, digest, tree, creds)
            origin = f"{cfg['image']}@{digest}"
        msg = (f"{app}: {commit[:12]} from {cfg.get('repo_name') or cfg['github']} {cfg['branch']}: {subject}\n\n"
               f"Autodeploy-Commit: {commit}\nAutodeploy-Tree: {tree}\nAutodeploy-Image: {origin}\n")
        state_commit = commit_state(pctl, ctx, app, cfg["service"], local, msg, cfg.get("also") or ())
        _sync(pctl, ctx)
    except Exception as e:  # noqa: BLE001 - recorded and reported; one app never stops the others
        return _fail(pctl, ctx, app, cfg, rec, None, str(e))
    rec = save_record(pctl, ctx, app, {**rec, "image": local, "state_commit": state_commit,
                                       "built_from": named or commit, "detail": "deploying"})
    return advance(pctl, ctx, app, cfg, rec, by_hand=retry)


def _fail(pctl, ctx, app: str, cfg: dict, rec: dict, env: str | None, why: str, release: str | None = None) -> dict:
    why = _redact(pctl, why)[:400]
    envs = rec.get("envs") or {}
    if env:
        envs[env] = {**envs.get(env, {}), "state": "failed", "detail": why, **({"release": release} if release else {})}
    rec = save_record(pctl, ctx, app, {**rec, "envs": envs, "state": "failed",
                                       "detail": f"{env}: {why}" if env else why})
    ctx.event("autodeploy.failed", app=app, env=env or "-", commit=str(rec.get("commit"))[:12], reason=why[:200])
    report(pctl, ctx, cfg, rec)
    return rec


def advance(pctl, ctx, app: str, cfg: dict, rec: dict, by_hand: bool = False) -> dict:
    """Deploy the recorded image to each listed environment in turn. Stops at the first one that fails or waits, or
    that a person rolled back from this very release (holds.py); `by_hand`: a person asked for it again."""
    import holds
    envs = rec.setdefault("envs", {})
    commit = str(rec.get("commit", ""))
    for env in cfg["envs"]:
        e = envs.setdefault(env, {"state": "queued"})
        if e.get("state") == "live":
            continue
        if e.get("state") == "failed":
            if not e.get("release") or (ctx.active(app, env) or {}).get("release") != e["release"]:
                return rec
            # reconcile tried it again, or a person did, and it went live (failures.py): the delivery goes on from here
            envs[env] = {**e, "state": "live", "detail": "went live on a later try"}
            continue
        if e.get("state") == "awaiting-approval":
            rid = e.get("release") or ""
            if rid and (ctx.active(app, env) or {}).get("release") == rid:
                envs[env] = {**e, "state": "live", "detail": "approved and deployed"}
                continue
            if not rid or not (ctx.env_dir(app, env) / "approvals" / rid).exists():
                return rec                                 # still waiting: nothing to write
        if e.get("state") == "held" and not by_hand and e.get("release") in holds.left(pctl, ctx, app, env):
            return rec                                     # still rolled back by a person: nothing to write
        envs[env] = {**e, "state": "deploying"}
        spec = left = None
        rec = save_record(pctl, ctx, app, {**rec, "state": "deploying", "detail": f"deploying to {env}"})
        report(pctl, ctx, cfg, rec)
        try:
            # the same lock as `pctl deploy`: the watchdog and reconcile run recover() under it, and without it they
            # took this deploy's journal for an interrupted one and tore the new release down mid-health-check
            # (seen 2026-12-04: the app was ready in 105 ms and stopped 0.7 s later)
            def deploy(ahead) -> str:
                nonlocal spec, left
                pctl.recover(ctx)                          # under the lock, a journal left here is a real interruption
                spec = pctl.build_spec(ctx, app, env)
                if by_hand:
                    holds.resume(pctl, ctx, app, env, spec["release"], asked=True)
                left = holds.hold_of(pctl, ctx, app, env, spec["release"])
                return "left" if left else pctl.deploy(ctx, spec, source=f"autodeploy:{commit[:12]}", ahead=ahead,
                                                       reason=f"autodeploy {cfg['branch']} {commit[:12]}")
            with pctl.locked(ctx) as turn:
                res = fetching.deployed(pctl, turn, deploy, fetching.SHORT)
        except Exception as ex:  # noqa: BLE001 - health or policy failure: the previous release keeps serving
            return _fail(pctl, ctx, app, cfg, rec, env, str(ex), (spec or {}).get("release"))
        if res == "left":
            why = f"{env} stays back: {holds.hold_text(pctl, left)}; pctl resume {app} {env}, or push a change"
            rec = save_record(pctl, ctx, app, {**rec, "state": "held", "detail": why, "envs": {
                **envs, env: {"state": "held", "release": spec["release"], "detail": why}}})
            report(pctl, ctx, cfg, rec)
            return rec
        if res == "canary-held":
            why = (f"{env} waits: the canary it would replace is held for a person (pctl canary status {app}); "
                   "promote it or abort it, then this release deploys on the next run")
            envs[env] = {"state": "held", "release": spec["release"], "detail": why}
            rec = save_record(pctl, ctx, app, {**rec, "state": "held", "detail": why})
            report(pctl, ctx, cfg, rec)
            return rec
        if res == "awaiting-approval":
            why = "; ".join((holds.pending(pctl, ctx, app, env) or {}).get("reasons") or []) or "risk above the automatic limit"
            envs[env] = {"state": "awaiting-approval", "release": spec["release"], "detail": why}
            rec = save_record(pctl, ctx, app, {**rec, "state": "awaiting-approval",
                                               "detail": f"{env} waits for approval (Bridge, or pctl approve {app} {env} "
                                                         f"{spec['release'][:12]}): {why}"})
            ctx.event("autodeploy.awaiting_approval", app=app, env=env, commit=commit[:12], release=spec["release"][:12],
                      subject=str(rec.get("subject") or "")[:120], reason=why[:200])
            report(pctl, ctx, cfg, rec)
            return rec
        envs[env] = {"state": "live", "release": spec["release"], "detail": res}
        ctx.event("autodeploy.deployed", app=app, env=env, commit=commit[:12], release=spec["release"][:12],
                  subject=str(rec.get("subject") or "")[:120])
    rec = save_record(pctl, ctx, app, {**rec, "state": "live", "detail": f"live on {', '.join(cfg['envs'])}"})
    report(pctl, ctx, cfg, rec)
    return rec


# ------------------------------------------------------------------------------------------- previews
def _previews_file(ctx, app: str) -> Path:
    return _dir(ctx) / f"{app}.previews.json"


def load_previews(ctx, app: str) -> dict:
    with contextlib.suppress(OSError, ValueError):
        d = safefs.load_json(_previews_file(ctx, app))
        return d if isinstance(d, dict) else {}
    return {}


def save_previews(pctl, ctx, app: str, recs: dict) -> dict:
    pctl.write_atomic(_previews_file(ctx, app), json.dumps(recs, indent=1))
    return recs


def remote_refs(ctx, cfg: dict) -> dict[str, str]:
    """Every ref of the repository with its commit, in one ls-remote."""
    out = {}
    for line in _git(ctx, "ls-remote", "--", cfg["repo"], timeout=60, remote=cfg.get("git")).splitlines():
        sha, _, ref = line.partition("\t")
        if HEX40.match(sha) and ref:
            out[ref.strip()] = sha
    return out


def open_pulls(refs: dict[str, str]) -> dict[int, str]:
    """{number: head commit} of the open pull requests from a branch of the same repository. GitHub keeps
    refs/pull/<n>/merge only while a pull request is open (and can be merged), and a head that is also the head of
    one of the repository's branches comes from the repository itself, not from a fork. Pure, and tested on its own."""
    heads = {sha for ref, sha in refs.items() if ref.startswith("refs/heads/")}
    out = {}
    for ref, sha in refs.items():
        m = PULL_REF.match(ref)
        if m and m.group(2) == "head" and f"refs/pull/{m.group(1)}/merge" in refs and sha in heads:
            out[int(m.group(1))] = sha
    return out


def pull_head(ctx, app: str, cfg: dict, n: int, commit: str) -> tuple[str, str, int]:
    """(tree id, subject, commit time) of a pull request's head."""
    n = int(n)
    return head_of(ctx, app, cfg, f"refs/pull/{n}/head", f"refs/autodeploy/pr-{n}", commit, f"pull request #{n}")


def preview_toml(app: str, cfg: dict, r: dict, image: str) -> str:
    """The preview file autodeploy writes to the state repository (pctl.list_previews reads it)."""
    def q(v: str) -> str:
        return json.dumps(str(v), ensure_ascii=True)     # a TOML basic string: JSON's escapes are TOML's
    return (f"# Written by paas-autodeploy for {cfg['github']} pull request #{r['pr']}, {r['commit'][:12]}:\n"
            f"# {json.dumps(r.get('subject') or '', ensure_ascii=True)[1:-1]}\n"
            f"# Removed when the pull request is merged or closed. Do not edit: the next push replaces it.\n"
            f"expires = {q(r['expires'])}\n"
            "images = { " + ", ".join(q(x) + " = " + q(image) for x in [cfg["service"], *(cfg.get("also") or [])]) + " }\n")


def commit_files(pctl, ctx, files: dict[str, str | None], message: str) -> str | None:
    """Write (text) or remove (None) files of the state repository in one signed commit, pushed (never forced).
    None when the repository already has exactly these files."""
    branch = ctx.p["repo_branch"]
    base = __import__("gittrust").tmp_base(ctx)   # never the run tree for root
    with tempfile.TemporaryDirectory(prefix="paas-autodeploy-state-", dir=str(base) if base else None) as tmp:
        wd = Path(tmp) / "state"
        pctl.git(ctx, "clone", "--quiet", "--branch", branch, ctx.p["repo_url"], str(wd))
        changed = []
        for rel, text in files.items():
            if not re.match(r"^apps/[a-z][a-z0-9-]{0,30}/previews/pr-[0-9]{1,6}\.toml\Z", rel):
                raise AutodeployError(f"autodeploy writes preview files only, not {rel}")
            f = wd / rel
            if any(p.is_symlink() for p in (f, f.parent, f.parent.parent)):
                raise AutodeployError(f"{rel}: a symbolic link in the state repository")
            if text is None:
                if f.exists():
                    pctl.git(ctx, "-C", str(wd), "rm", "-q", "--", rel)
                    changed.append(rel)
                continue
            if f.is_file() and safefs.read_text(f) == text:
                continue
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text)
            pctl.git(ctx, "-C", str(wd), "add", "--", rel)
            changed.append(rel)
        if not changed:
            return None
        key, principal = _signer(pctl, ctx)
        pctl.git(ctx, "-C", str(wd), "-c", "user.name=paas-autodeploy", "-c", f"user.email={principal}",
                 "-c", "gpg.format=ssh", "-c", f"user.signingkey={key}", "commit", "-q", "-S", "-m", message)
        sha = pctl.git(ctx, "-C", str(wd), "rev-parse", "HEAD").stdout.strip()
        pctl.git(ctx, "-C", str(wd), "push", "--quiet", "origin", f"HEAD:{branch}")
        return sha


def preview_ttl(ctx) -> int:
    with contextlib.suppress(TypeError, ValueError):
        return max(1, min(24 * 30, int(ctx.policy.get("preview_ttl_hours", PREVIEW_TTL_HOURS))))
    return PREVIEW_TTL_HOURS


def remove_preview(pctl, ctx, app: str, env: str, why: str) -> bool:
    """Take a preview away: its file from the state repository, then its containers, route, pass, databases and role
    (pctl.destroy). True when there was something to remove."""
    if not pctl.PREVIEW_RE.match(env):
        raise AutodeployError(f"{app}/{env} is not a preview")
    did = False
    rel = f"apps/{app}/previews/{env}.toml"
    if (ctx.repo / rel).exists():
        commit_files(pctl, ctx, {rel: None}, f"{app}: remove preview {env} ({why})\n")
        _sync(pctl, ctx)
        did = True
    if ctx.active(app, env) or (ctx.env_dir(app, env) / "preview-pass").exists():
        with pctl.locked(ctx):
            pctl.recover(ctx)
            pctl.destroy(ctx, app, env, purge_volumes=True)
        did = True
    if did:
        ctx.event("preview.removed", app=app, env=env, reason=why[:200])
    return did


def preview_one(pctl, ctx, app: str, cfg: dict, env: str, r: dict, *, dry_run: bool = False,
                retry: bool = False) -> dict:
    """Bring one preview up to its pull request's head: the build, the preview file, the deploy."""
    if r.get("state") in ("live", "failed", "build-failed") and not retry:
        return r                                           # settled for this commit: the next push moves it on
    cfg = _builder().with_runs(pctl, ctx, app, cfg)
    entry, wait_state, why = _builder().lookup(ctx, app, cfg, r["commit"], r["tree"], subject=r.get("subject", ""),
                                               retry=retry, dry_run=dry_run, queue=f"{app}--{env}",
                                               fetch_ref=f"refs/pull/{r['pr']}/head")
    if entry is None:
        if wait_state == "build-failed" and r.get("state") != "build-failed" and not dry_run:
            ctx.event("preview.build_failed", app=app, env=env, pr=r["pr"], commit=r["commit"][:12],
                      subject=str(r.get("subject") or "")[:120], reason=why[:200])
        return {**r, "state": wait_state, "detail": why}
    if dry_run:
        return {**r, "state": "would-deploy", "detail": f"would deploy {entry.get('digest', '')[:19]}"}
    r = {**r, "state": "deploying", "detail": "deploying the preview"}
    try:
        local, _named = bring_in_server(ctx, app, cfg, entry, r["tree"])
        commit_files(pctl, ctx, {f"apps/{app}/previews/{env}.toml": preview_toml(app, cfg, r, local)},
                     f"{app}: preview {env} at {r['commit'][:12]} from {cfg['github']} pull request #{r['pr']}: "
                     f"{r.get('subject', '')}\n\nAutodeploy-Commit: {r['commit']}\nAutodeploy-Tree: {r['tree']}\n"
                     f"Autodeploy-Image: {local}\n")
        _sync(pctl, ctx)
        spec: dict = {}

        def deploy(ahead) -> str:
            nonlocal spec
            pctl.recover(ctx)
            spec = pctl.build_spec(ctx, app, env)
            # a preview has no secrets and its own budget: the risk gate guards production, not these
            return pctl.deploy(ctx, spec, source=f"preview:{r['commit'][:12]}", approve=True, ahead=ahead,
                               reason=f"preview of pull request #{r['pr']} at {r['commit'][:12]}")
        with pctl.locked(ctx) as turn:                     # the same lock as pctl deploy (see advance)
            res = fetching.deployed(pctl, turn, deploy, fetching.SHORT)
    except Exception as e:  # noqa: BLE001 - recorded; the app and its other previews go on
        return {**r, "state": "failed", "detail": _redact(pctl, str(e))[:300]}
    host = (spec["env_config"].get("hosts") or [""])[0]
    r = {**r, "state": "live", "release": spec["release"], "image": local, "host": host,
         "deployed": pctl.iso(), "detail": f"{res}: {host}"}
    ctx.event("preview.deployed", app=app, env=env, pr=r["pr"], commit=r["commit"][:12], host=host,
              subject=str(r.get("subject") or "")[:120], expires=r.get("expires"))
    return r


def check_previews(pctl, ctx, app: str, cfg: dict, *, dry_run: bool = False, retry: bool = False) -> dict:
    """Every preview of one app, brought in line with the open pull requests: new ones built and deployed, closed,
    merged or expired ones removed. Returns the preview records (also saved for status and Bridge)."""
    old = load_previews(ctx, app)
    pulls = open_pulls(remote_refs(ctx, cfg)) if cfg.get("previews") else {}
    ttl, now = preview_ttl(ctx), time.time()
    limit = int(ctx.policy.get("max_previews_per_app", 5))
    url = cfg.get("source_url") or ""
    recs, active = {}, 0
    for n in sorted(pulls, reverse=True):                   # the newest pull requests first
        env, commit = f"pr-{n}", pulls[n]
        r = old.get(env) or {}
        if r.get("commit") != commit:
            try:
                tree, subject, ct = pull_head(ctx, app, cfg, n, commit)
            except AutodeployError as e:
                recs[env] = {**r, "pr": n, "state": "error", "detail": _redact(pctl, str(e))[:300]}
                continue
            r = {"pr": n, "commit": commit, "tree": tree, "subject": subject, "url": f"{url}/pull/{n}",
                 "committed": pctl.iso(ct), "expires": pctl.iso(ct + ttl * 3600), "since": pctl.iso(),
                 "state": "new"}
        if pctl.parse_iso(r["expires"]) <= now:
            recs[env] = {**r, "state": "expired", "detail": f"no commit for {ttl} hours: push to the pull request "
                                                            "to bring the preview back"}
            continue
        if active >= limit:
            recs[env] = {**r, "state": "waiting", "detail": f"{limit} newer pull requests have previews "
                                                            "(policy max_previews_per_app)"}
            continue
        active += 1
        recs[env] = preview_one(pctl, ctx, app, cfg, env, r, dry_run=dry_run, retry=retry)
        if not dry_run:
            save_previews(pctl, ctx, app, {**old, **recs})
    gone = {env: r for env, r in old.items() if env not in recs}
    for env, r in [*gone.items(), *((e, x) for e, x in recs.items() if x["state"] in ("expired", "waiting"))]:
        if dry_run:
            continue
        why = ("the pull request was merged or closed" if env in gone and cfg.get("previews") else
               "previews are switched off for the app" if env in gone else r.get("detail", ""))
        try:
            remove_preview(pctl, ctx, app, env, why)
        except Exception as e:  # noqa: BLE001 - kept, and tried again by the next run
            recs[env] = {**r, "state": r.get("state") if env in recs else "removing",
                         "detail": f"not removed yet: {_redact(pctl, str(e))[:200]}"}
    if not dry_run:
        save_previews(pctl, ctx, app, recs)
    return recs


# ---------------------------------------------------------------------------------- GitHub deployments
STATE_MAP = {"queued": "queued", "deploying": "in_progress", "awaiting-approval": "pending", "held": "pending",
             "live": "success", "failed": "failure"}


def report(pctl, ctx, cfg: dict, rec: dict, http=None) -> None:
    """Mirror each environment's state on GitHub as a deployment of that commit, when the GitHub App integration is
    connected and has 'Deployments: write'. Best effort: GitHub being down never blocks or fails a deploy.
    Also publishes the status that CI follows (intake apps)."""
    import aside
    with aside.part(pctl, ctx, f"the deploy status of {rec.get('app')} that CI follows"):
        publish_status(pctl, ctx, cfg, rec)
    with contextlib.suppress(Exception):
        import integrations
        gh = integrations.load_secret(ctx, "github")
        if not gh or not rec.get("commit"):
            return
        http = http or integrations.jget
        posted_f = _dir(ctx) / POSTED
        posted = pctl.read_json(posted_f, {}) or {}
        todo = [(env, e) for env, e in (rec.get("envs") or {}).items()
                if e.get("state") in STATE_MAP and posted.get(f"{rec['app']}/{env}/{rec['commit']}", {}).get("state") != e["state"]]
        if not todo:
            return
        if not cfg.get("github"):                  # GitHub deployments exist on GitHub only
            return
        o, r = cfg["github"].split("/")
        jwt = integrations.github_jwt(gh)
        code, inst = http("GET", f"https://api.github.com/repos/{o}/{r}/installation",
                          {"Authorization": f"Bearer {jwt}", "Accept": "application/vnd.github+json"})
        if code != 200:
            return
        code, tok = http("POST", f"https://api.github.com/app/installations/{inst['id']}/access_tokens",
                         {"Authorization": f"Bearer {jwt}", "Accept": "application/vnd.github+json"},
                         {"repositories": [r], "permissions": {"deployments": "write"}})
        if code != 201:
            return
        h = {"Authorization": f"Bearer {tok['token']}", "Accept": "application/vnd.github+json"}
        for env, e in todo:
            key = f"{rec['app']}/{env}/{rec['commit']}"
            dep = posted.get(key, {}).get("id")
            if not dep:
                code, d = http("POST", f"https://api.github.com/repos/{o}/{r}/deployments", h,
                               {"ref": rec["commit"], "environment": env, "auto_merge": False, "required_contexts": [],
                                "transient_environment": False, "production_environment": env == "production",
                                "description": f"{rec['app']} {env}"})
                if code != 201:
                    continue
                dep = d["id"]
            body = {"state": STATE_MAP[e["state"]], "description": str(e.get("detail") or rec.get("detail") or "")[:140],
                    "auto_inactive": True}
            hosts = []
            with contextlib.suppress(Exception):
                hosts = pctl.build_spec(ctx, rec["app"], env)["env_config"].get("hosts") or []
            host = next((x for x in hosts if not x.startswith("*.")), None)
            if e["state"] == "live" and host:
                body["environment_url"] = f"https://{host}"
            code, _ = http("POST", f"https://api.github.com/repos/{o}/{r}/deployments/{dep}/statuses", h, body)
            if code == 201:
                posted[key] = {"id": dep, "state": e["state"]}
        pctl.write_atomic(posted_f, json.dumps(dict(list(posted.items())[-300:])))


# ----------------------------------------------------------------------------------------------- run
RETRY_DIR = "retry"          # <autodeploy>/retry/<app>: a retry asked for in the console, taken by the next run


def request_retry(pctl, ctx, app: str, who: str) -> dict:
    """Ask the next autodeploy run (the timer, within a minute) to retry this app's failed build or deploy.
    A file, not a process: the console never runs a build itself, and the request survives its idle exit."""
    if not pctl.NAME_RE.match(app):
        raise pctl.PctlError(f"invalid app name {app!r}")
    if not any(name == app for name, _ in configs(pctl, ctx)):
        raise pctl.PctlError(f"{app} is not connected to a repository")
    d = _dir(ctx) / RETRY_DIR
    d.mkdir(parents=True, exist_ok=True)
    pctl.write_atomic(d / app, json.dumps({"ts": pctl.iso(), "by": who}))
    ctx.event("autodeploy.retry_requested", app=app, actor=who)
    return {"app": app, "requested": True, "detail": "the next run (within a minute) retries this app"}


def take_retries(ctx) -> set[str]:
    """The apps whose retry was asked for since the last run; each request is used once."""
    d = _dir(ctx) / RETRY_DIR
    out = set()
    for f in sorted(d.glob("*")) if d.is_dir() else []:
        with contextlib.suppress(OSError):
            f.unlink()
            out.add(f.name)
    return out


def run(pctl, ctx, *, only: str | None = None, dry_run: bool = False, retry: bool = False) -> dict:
    # the run tree is the broker's to write: "w" through a link it left here truncated any file root can write,
    # Docker's volumes included, every minute
    lk = pctl.open_lock(ctx.run / "autodeploy.lock")
    with os.fdopen(lk, "r+b"):
        try:
            fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"skipped": "another autodeploy run is in progress"}
        if away := lostdata.known(pctl, ctx):               # a build would have no registry to go to, and stay failed when all is back
            return {"skipped": f"{lostdata.said(away)}: nothing is built until it is there again (pctl doctor)"}
        sync_error = None
        try:
            _sync(pctl, ctx)                    # the current config and state; nothing is deployed by this
        except pctl.PctlError as e:
            sync_error = _redact(pctl, str(e))[:300]
        out = {"ts": pctl.iso(), "targets": []}
        if sync_error:
            out["sync_error"] = sync_error
        cfgs = configs(pctl, ctx)
        if not dry_run and not sync_error:
            forget(ctx, {app for app, _ in cfgs})
        asked = set() if dry_run else take_retries(ctx)
        if not dry_run:
            try:
                publish_apps(ctx, cfgs)
            except Exception as e:  # noqa: BLE001 - the GHCR path and running deploys go on without the intake
                out["intake_error"] = _redact(pctl, str(e))[:300]
        for app, cfg in cfgs:
            if only and app != only:
                continue
            if "error" in cfg:
                out["targets"].append({"app": app, "state": "config-error", "detail": cfg["error"]})
                continue
            try:
                rec = check_app(pctl, ctx, app, cfg, dry_run=dry_run, retry=retry or app in asked)
            except (AutodeployError, pctl.PctlError, OSError, ValueError, subprocess.SubprocessError) as e:
                why = _redact(pctl, str(e))[:300]
                prev = load_record(ctx, app)
                if prev.get("error") != why and not dry_run:
                    ctx.event("autodeploy.error", app=app, reason=why[:200])
                    if prev:
                        save_record(pctl, ctx, app, {**prev, "error": why})
                rec = {"state": "error", "detail": why}
            else:
                if rec.get("error") and not dry_run:
                    rec = save_record(pctl, ctx, app, {k: v for k, v in rec.items() if k != "error"})
            out["targets"].append({"app": app, **{k: rec.get(k) for k in
                                   ("state", "commit", "subject", "detail", "since", "updated", "envs")}})
            if cfg.get("previews") or load_previews(ctx, app):
                try:
                    pv = check_previews(pctl, ctx, app, cfg, dry_run=dry_run, retry=retry)
                    out["targets"][-1]["previews"] = {e: {k: r.get(k) for k in ("commit", "state", "detail")}
                                                      for e, r in pv.items()}
                except (AutodeployError, pctl.PctlError, OSError, ValueError, subprocess.SubprocessError) as e:
                    out["targets"][-1]["previews_error"] = _redact(pctl, str(e))[:300]
        if not dry_run:
            out.update(intake_facts(ctx, cfgs))
            pctl.write_atomic(_dir(ctx) / "last_run.json", json.dumps(out, indent=1))
        return out


UPLOAD_SHOWN = ("sha", "tree", "at", "size", "uploaded", "run_url", "actor", "event")


def last_upload(ctx, app: str) -> dict | None:
    """An app's newest upload from the intake's own records (root; the broker's user may not read them)."""
    import uploads
    up = (uploads.records(intake_paths(ctx)[0], app) or [None])[0]
    return {k: up.get(k) for k in UPLOAD_SHOWN} if up else None


def intake_facts(ctx, cfgs) -> dict:
    """Root, at each run: what Bridge shows of the image intake. The intake's records are its own user's and root
    publishes its feed for the intake's group only (/var/lib/paas-intake-feed, root:paas-intake 2750): the broker's own
    user may read neither, and Bridge's deployments page answered 500 on every installed
    server (release gate 0.23.0 r2). Only what the page shows: no token."""
    uploads = {}
    for app, cfg in cfgs:
        if cfg.get("source") == "intake":
            with contextlib.suppress(Exception):
                uploads[app] = last_upload(ctx, app)
    ready = False
    with contextlib.suppress(OSError):
        ready = (intake_paths(ctx)[1] / "apps.json").is_file()
    return {"intake_ready": ready, "uploads": uploads}


def build_behind(rec: dict, recs: list[dict]) -> dict | None:
    """The server build to show for an app (records newest first): the one behind the current deploy when there is
    one, since an older failed build of a commit that is no longer the head says nothing about what ships now;
    otherwise (a failed head, or no deploy yet) the newest."""
    recs = [x for x in recs if not x.get("preview")]          # a preview's build says nothing about the branch
    cur = (rec.get("build") or {}).get("id") if rec.get("state") != "build-failed" else None
    return next((x for x in recs if cur and x.get("id") == cur), None) or (recs[0] if recs else None)


def status(pctl, ctx) -> dict:
    """Bridge's deployments page (the broker) and `pctl autodeploy status` (root). The broker's own user reads root's
    record of the intake (intake_facts, at each run), never the intake's own files."""
    import integrations
    rows = []
    last = pctl.read_json(_dir(ctx) / "last_run.json", {}) or {}
    broker = os.environ.get("PAAS_SANDBOXED") == "1"
    last_by_app = {t.get("app"): t for t in last.get("targets") or []}
    for app, cfg in configs(pctl, ctx):
        rec = load_record(ctx, app)
        lt = last_by_app.get(app) or {}
        if lt.get("state") == "error":                 # the latest run could not check this app
            rec = {**rec, "error": lt.get("detail")} if rec else {"state": "error", "detail": lt.get("detail")}
        row = {"app": app, "repo": cfg.get("repo_name") or cfg.get("github"), "forge": cfg.get("forge"), "web": cfg.get("source_url"), "branch": cfg.get("branch"), "image": cfg.get("image"),
               "source": cfg.get("source"), "require_ci": cfg.get("require_ci"), "build_env": cfg.get("build_env"), "envs_order": cfg.get("envs"),
               "run_url": rec.get("run_url"), "actor": rec.get("actor"), "tree": rec.get("tree"), "digest": rec.get("digest"),
               **{k: rec.get(k) for k in ("state", "commit", "subject", "detail", "since", "updated", "envs", "error")}}
        if "error" in cfg:
            row.update(state="config-error", detail=cfg["error"])
        if cfg.get("source") == "server":
            with contextlib.suppress(Exception):
                b = build_behind(rec, _builder().records(ctx, app) or [])
                if b:
                    row["last_build"] = {k: b.get(k) for k in ("id", "sha", "state", "at", "seconds", "detail", "size", "isolation", "on")}
                row["build_queued"] = _builder().queued(ctx, app)
                row["build_isolation"] = _builder().isolation(ctx)
                with contextlib.suppress(_builder().BuildError):                 # `pctl build status` and the doctor say what is wrong with it
                    row["build_on"] = (_builder().elsewhere(ctx) or {}).get("host")
        if cfg.get("previews") or _previews_file(ctx, app).exists():
            row["previews_on"] = bool(cfg.get("previews"))
            row["previews"] = sorted(({"env": e, **{k: r.get(k) for k in
                                       ("pr", "url", "subject", "commit", "state", "detail", "expires", "committed",
                                        "deployed", "host")}} for e, r in load_previews(ctx, app).items()),
                                     key=lambda x: -int(x.get("pr") or 0))
        if cfg.get("source") == "intake":
            with contextlib.suppress(Exception):
                up = (last.get("uploads") or {}).get(app) if broker else last_upload(ctx, app)
                if up:
                    row["last_upload"] = {k: up.get(k) for k in UPLOAD_SHOWN}
        if row.get("state") in ("waiting-for-build", "waiting-for-ci", "building") and rec.get("since"):
            with contextlib.suppress(Exception):
                if time.time() - pctl.parse_iso(rec["since"]) > WAIT_WARN:
                    row["warning"] = ("no image after an hour: pctl build status shows the build on this server"
                                      if cfg.get("source") == "server" else
                                      "no image after an hour: check the build in the repository's Actions tab"
                                      if row["state"] == "waiting-for-build" else
                                      "no CI result after an hour: check the CI run in the repository's Actions tab")
        rows.append(row)
    sd = integrations.state_dir(ctx)
    return {"apps": rows, "ghcr_connected": (sd / "ghcr.json").exists(), "github_connected": (sd / "github.json").exists(),
            "paused": "autodeploy" in pctl.automation_paused(ctx), "audience": audience(ctx),
            "intake_ready": bool(last.get("intake_ready")) if broker else intake_facts(ctx, [])["intake_ready"],
            "last_run": last.get("ts"), "held": lostdata.said(away) if (away := lostdata.known(pctl, ctx)) else None}


def human(st: dict) -> str:
    ghcr = any(r.get("source") == "ghcr" for r in st["apps"])
    lines = [f"autodeploy: {'paused' if st.get('paused') else 'waits (' + st['held'] + ')' if st.get('held') else 'on'}"
             + (f"; GHCR {'connected' if st['ghcr_connected'] else 'not connected'}" if ghcr else "")
             + (f"; intake {st.get('audience') or 'no public address'}" if any(r.get("source") == "intake" for r in st["apps"]) else "")
             + ("; builds on this server" if any(r.get("source") == "server" for r in st["apps"]) else "")
             + f"; last run {st.get('last_run') or 'never'}"]
    for r in st["apps"]:
        envs = ", ".join(f"{e}={v.get('state')}" for e, v in (r.get("envs") or {}).items())
        lines.append(f"  {r['app']:<12} {r.get('state') or 'not run yet':<18} {str(r.get('commit') or '')[:12]:<13}"
                     f"{r.get('repo') or ''} {r.get('branch') or ''}" + (f"  [{envs}]" if envs else ""))
        if r.get("detail"):
            lines.append(f"  {'':<12} {r['detail']}")
        if r.get("last_build"):
            b = r["last_build"]
            lines.append(f"  {'':<12} built on {b.get('on') or 'this server'} from {str(b.get('sha'))[:12]}: {b.get('state')} at {b.get('at')} "
                         f"({b.get('seconds')}s); log: pctl build log {r['app']} {str(b.get('sha'))[:12]}")
        if r.get("last_upload"):
            u = r["last_upload"]
            lines.append(f"  {'':<12} last upload {str(u.get('sha'))[:12]} at {u.get('at')} "
                         f"({(u.get('uploaded') or 0) / 1e6:.0f} of {(u.get('size') or 0) / 1e6:.0f} MB sent) {u.get('run_url') or ''}")
        for k in ("warning", "error"):
            if r.get(k):
                lines.append(f"  {'':<12} {k}: {r[k]}")
        for p in r.get("previews") or []:
            lines.append(f"  {'':<12} preview {p['env']:<9} {p.get('state') or '':<18} {str(p.get('commit') or '')[:12]:<13}"
                         f"{p.get('subject') or ''}" + (f" (until {p['expires']})" if p.get("expires") else ""))
    return "\n".join(lines)
