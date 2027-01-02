#!/usr/bin/env python3
"""Hand the image this job built to the deploy server, and follow the deploy. Python 3 standard library only.

The job proves who it is with GitHub's own identity token (`permissions: id-token: write`). That token is
short-lived and says which repository, branch and commit the job runs for. No secret is stored in the repository
or on the server.

  ship.py push IMAGE.tar     upload an OCI image archive (buildx `--output type=oci`); only blobs the server
                             does not already have are sent, in resumable parts
  ship.py wait-ci WORKFLOW   wait for that workflow (e.g. ci.yml) to pass on this commit, then tell the server
  ship.py watch              follow the deploy, show each environment as a GitHub deployment, write the summary
  ship.py build-env FILE     write the app's browser-visible build variables (NEXT_PUBLIC_*, VITE_*, ...), as the
                             server runs them, to FILE as dotenv lines (for a BuildKit secret mount); names only
                             are printed

Environment: DEPLOY_URL (https://panel.example.com), DEPLOY_AUDIENCE (default: DEPLOY_URL).
"""
from __future__ import annotations

import base64
import json
import os
import sys
import tarfile
import time
import urllib.error
import urllib.request
from urllib.parse import quote

URL = os.environ.get("DEPLOY_URL", "").rstrip("/")
AUDIENCE = os.environ.get("DEPLOY_AUDIENCE") or URL
API = f"{URL}/_paas/v1"
PART = 64 * 1024 * 1024
UA = "paas-ship/1"
GH = os.environ.get("GITHUB_API_URL", "https://api.github.com")
REPO = os.environ.get("GITHUB_REPOSITORY", "")
SHA = os.environ.get("GITHUB_SHA", "")
PLATFORM = os.environ.get("PLATFORM") or "linux/amd64"      # the server's processor, as deploy.yml built for it
RUN_URL = f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/{REPO}/actions/runs/{os.environ.get('GITHUB_RUN_ID', '')}"


def say(msg: str) -> None:
    print(msg, flush=True)


def fail(msg: str) -> None:
    print(f"::error::{msg}", flush=True)
    sys.exit(1)


def summary(md: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a") as f:
            f.write(md + "\n")


def mb(n: int) -> str:
    return f"{n / 1e6:,.1f} MB"


# --------------------------------------------------------------------------------------------- identity
_tok: dict[str, tuple[str, float]] = {}       # audience -> token, when it expires


def token(says: str = "") -> str:
    """A fresh GitHub OIDC token for the server, renewed a minute before it expires. says: a statement of this job's (the
    digest of the image it delivers, "ci-success"), put into the audience, which GitHub signs: the server's root believes
    that, not the service the upload went through."""
    audience = f"{AUDIENCE}/says/{says}" if says else AUDIENCE
    value, exp = _tok.get(audience, ("", 0.0))
    if value and time.time() < exp - 60:
        return value
    req_url, req_tok = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL"), os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not req_url or not req_tok:
        fail("no GitHub identity token: add `permissions: id-token: write` to the workflow")
    url = f"{req_url}{'&' if '?' in req_url else '?'}audience={quote(audience, safe='')}"
    for attempt in range(5):
        try:
            r = urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": f"bearer {req_tok}",
                                                                            "User-Agent": UA}), timeout=30)
            value = json.loads(r.read())["value"]
            claims = json.loads(base64.urlsafe_b64decode(value.split(".")[1] + "=="))
            _tok[audience] = value, float(claims.get("exp", time.time() + 300))
            return value
        except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
            if attempt == 4:
                fail(f"could not get a GitHub identity token: {e}")
            time.sleep(2 * (attempt + 1))
    return ""


def call(method: str, path: str, body=None, *, raw: bytes | None = None, ok=(200,), tries: int = 6,
         soft: bool = False) -> tuple[int, dict]:
    """One API call with a fresh token; retries network errors and 5xx/429 with backoff. soft: give up quietly
    (code 0) instead of failing the job."""
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    last = ""
    for attempt in range(tries):
        h = {"Authorization": f"Bearer {token()}", "User-Agent": UA, "Accept": "application/json"}
        if raw is not None:
            h["Content-Type"] = "application/octet-stream"
        elif data is not None:
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(f"{API}{path}", data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=600) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                obj = json.loads(e.read() or b"{}")
            except ValueError:
                obj = {"error": f"HTTP {e.code} (not from the deploy server: check the URL and the firewall)"}
            if e.code in ok:
                return e.code, obj
            if e.code < 500 and e.code not in (408, 429):
                return e.code, obj
            last = obj.get("error") or f"HTTP {e.code}"
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            last = str(e)
        if attempt < tries - 1:
            time.sleep(min(60, 3 * 2 ** attempt))
    if soft:
        return 0, {"error": last}
    fail(f"{method} {path}: {last}")
    return 0, {}


# ----------------------------------------------------------------------------------------------- push
def _image(tf: tarfile.TarFile) -> tuple[bytes, str]:
    """The exact bytes and digest of the image manifest for PLATFORM in an OCI archive."""
    def blob(digest: str) -> bytes:
        return tf.extractfile(f"blobs/{digest.replace(':', '/')}").read()

    index = json.loads(tf.extractfile("index.json").read())
    todo = list(index.get("manifests") or [])
    while todo:
        d = todo.pop(0)
        mt = d.get("mediaType", "")
        if mt in ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json"):
            todo.extend(json.loads(blob(d["digest"])).get("manifests") or [])
            continue
        p = d.get("platform") or {}
        if (d.get("annotations") or {}).get("vnd.docker.reference.type") == "attestation-manifest":
            continue
        if p and f"{p.get('os')}/{p.get('architecture')}" != PLATFORM:
            continue
        return blob(d["digest"]), d["digest"]
    fail(f"no {PLATFORM} image in the archive (build with --platform {PLATFORM})")
    return b"", ""


def push(path: str) -> None:
    if not URL.startswith("https://"):
        fail("set DEPLOY_URL to the server's https:// address")
    t0 = time.time()
    with tarfile.open(path) as tf:
        manifest, digest = _image(tf)
        code, s = call("POST", "/begin", {"manifest": manifest.decode(), "digest": digest})
        if code != 200:
            fail(f"the server refused the image: {s.get('error')}")
        sid, missing = s["session"], s["missing"]
        sizes = {d["digest"]: d["size"] for d in [json.loads(manifest)["config"], *json.loads(manifest)["layers"]]}
        say(f"image {digest[:19]}: {mb(s['reused'])} already on the server, sending {len(missing)} blob(s), {mb(s['upload'])}")
        sent = 0
        for i, d in enumerate(missing, 1):
            size, off, t1 = sizes[d], 0, time.time()
            f = tf.extractfile(f"blobs/{d.replace(':', '/')}")
            while off < size:
                f.seek(off)
                part = f.read(min(PART, size - off))
                code, r = call("PUT", f"/sessions/{sid}/blobs/{d}?offset={off}", raw=part, ok=(200, 409))
                if code == 409 and "offset" in r:          # the server has a different amount: carry on from there
                    off = int(r["offset"])
                    continue
                if code != 200:
                    fail(f"upload of {d[:19]} refused: {r.get('error')}")
                off = int(r["offset"])
            sent += size
            dt = max(time.time() - t1, 0.001)
            say(f"  [{i}/{len(missing)}] {d[7:19]} {mb(size)} in {dt:.1f}s ({size / dt / 1e6:.1f} MB/s)")
        for attempt in range(3):
            code, r = call("POST", f"/sessions/{sid}/commit", {"proof": token(digest)})
            if code == 200:
                break
            if code in (409, 422) and r.get("blob"):         # one blob arrived damaged: send it again from its offset
                d, off = r["blob"], int(r.get("offset") or 0)
                f = tf.extractfile(f"blobs/{d.replace(':', '/')}")
                while off < sizes[d]:
                    f.seek(off)
                    c2, r2 = call("PUT", f"/sessions/{sid}/blobs/{d}?offset={off}", raw=f.read(min(PART, sizes[d] - off)),
                                  ok=(200, 409))
                    off = int(r2.get("offset", off))
                    if c2 not in (200, 409):
                        fail(f"upload of {d[:19]} refused: {r2.get('error')}")
                continue
            fail(f"the server refused the image: {r.get('error')}")
        else:
            fail("the image could not be completed after three tries")
    say(f"delivered {r['image']} (tree {r['tree'][:12]}) in {time.time() - t0:.0f}s")
    summary(f"### Image delivered\n\n| | |\n|---|---|\n| Image | `{r['digest'][:19]}…` |\n| Size | {mb(r['size'])} |\n"
            f"| Sent | {mb(sent)} (the rest was already on the server) |\n| Commit | `{SHA[:12]}` |\n")


# ---------------------------------------------------------------------------------------------- the CI gate
def gh(method: str, path: str, body=None) -> tuple[int, dict]:
    tok = os.environ.get("GITHUB_TOKEN")
    if not tok:
        return 0, {}
    req = urllib.request.Request(f"{GH}{path}", data=json.dumps(body).encode() if body is not None else None,
                                 method=method, headers={"Authorization": f"Bearer {tok}", "User-Agent": UA,
                                                         "Accept": "application/vnd.github+json",
                                                         "X-GitHub-Api-Version": "2022-11-28"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, {}
    except (urllib.error.URLError, OSError, ValueError):
        return 0, {}


def wait_ci(workflow: str, limit: int = 3600) -> None:
    if not os.environ.get("GITHUB_TOKEN"):
        fail("wait-ci needs GITHUB_TOKEN in the step's env (permissions: actions: read)")
    t0, shown = time.time(), ""
    while time.time() - t0 < limit:
        code, runs = gh("GET", f"/repos/{REPO}/actions/workflows/{quote(workflow)}/runs?head_sha={SHA}&per_page=10")
        rs = [r for r in (runs.get("workflow_runs") or []) if r.get("event") in ("push", "workflow_dispatch")]
        if code == 200 and rs:
            # the newest run for this commit (run ids only grow); a re-run keeps its id and the API shows its latest attempt
            r = max(rs, key=lambda x: x.get("id", 0))
            if r.get("status") == "completed":
                if r.get("conclusion") != "success":
                    # tell the server too, so its dashboard shows the failed run instead of waiting (best effort)
                    call("POST", "/ci", {"sha": SHA, "conclusion": r.get("conclusion") or "failure",
                                         "run_url": r.get("html_url")})
                    summary(f"### Not deployed\n\n{workflow} {r.get('conclusion')} on this commit: {r.get('html_url')}")
                    fail(f"{workflow} {r.get('conclusion')} on this commit: not deploying ({r.get('html_url')})")
                code, out = call("POST", "/ci", {"sha": SHA, "conclusion": "success", "run_url": r.get("html_url"),
                                                 "proof": token("ci-success")})
                if code != 200:
                    fail(f"the server did not take the CI result: {out.get('error')}")
                say(f"{workflow} passed: {r.get('html_url')}")
                return
            if shown != r.get("status"):
                shown = r.get("status")
                say(f"{workflow}: {shown} ({r.get('html_url')})")
        elif code == 200 and time.time() - t0 > 600:
            fail(f"{workflow} did not start for this commit within 10 minutes")
        time.sleep(15)
    fail(f"{workflow} did not finish within {limit // 60} minutes")


# ----------------------------------------------------------------------------------------------- watch
ICON = {"queued": "⏳", "deploying": "🚀", "awaiting-approval": "✋", "live": "✅", "failed": "❌"}
GH_STATE = {"queued": "queued", "deploying": "in_progress", "awaiting-approval": "pending", "live": "success",
            "failed": "failure"}
OPEN = ("pending", "queued", "in_progress")
MINE = "push-to-deploy"           # the description that marks the deployments this script opened


def _deployment(env: str) -> int | None:
    """This commit's GitHub deployment of env: the one an earlier run of the same commit opened (so a re-run after an
    approval finishes it), else a new one."""
    c, found = gh("GET", f"/repos/{REPO}/deployments?sha={SHA}&environment={quote(env)}&per_page=10")
    if c == 200 and isinstance(found, list):
        mine = next((d for d in found if d.get("description") == MINE), None)
        if mine:
            return mine.get("id")
    c, d = gh("POST", f"/repos/{REPO}/deployments",
              {"ref": SHA, "environment": env, "auto_merge": False, "required_contexts": [],
               "production_environment": env == "production", "description": MINE})
    return d.get("id") if c == 201 else None


def heal(limit: int = 10) -> None:
    """A run that ends at 'waiting for approval' leaves its GitHub deployment pending: the server holds no GitHub key
    to finish it after the approval. So each run settles the open deployments of earlier commits from the server's
    record: live, failed, or replaced by a newer commit. Best effort: it never fails the job."""
    c, deps = gh("GET", f"/repos/{REPO}/deployments?per_page={limit}")
    if c != 200 or not isinstance(deps, list):
        return
    for d in deps:
        if d.get("description") != MINE or d.get("sha") == SHA or not d.get("id"):
            continue
        c, sts = gh("GET", f"/repos/{REPO}/deployments/{d['id']}/statuses?per_page=1")
        if c != 200 or not isinstance(sts, list) or not sts or sts[0].get("state") not in OPEN:
            continue
        code, st = call("GET", f"/status?sha={d['sha']}", tries=2, soft=True)
        if code != 200:
            continue
        e = (st.get("envs") or {}).get(d.get("environment")) or {}
        if st.get("state") == "superseded":
            body = {"state": "inactive", "description": "a newer commit replaced this one"}
        elif e.get("state") in ("live", "failed"):
            body = {"state": GH_STATE[e["state"]], "description": str(e.get("detail") or e["state"])[:140]}
            if e["state"] == "live" and e.get("url"):
                body["environment_url"] = e["url"]
        else:
            continue                                   # still waiting or deploying: leave it to a later run
        body["log_url"] = sts[0].get("log_url") or RUN_URL
        c, _ = gh("POST", f"/repos/{REPO}/deployments/{d['id']}/statuses", body)
        if c == 201:
            say(f"updated the earlier GitHub deployment of {d['sha'][:12]} ({d.get('environment')}): {body['state']}")


def watch(limit: int = 1800) -> None:
    t0, seen, deps, last = time.time(), {}, {}, {}
    gh_on = bool(os.environ.get("GITHUB_TOKEN"))
    if gh_on:
        try:
            heal()
        except Exception as ex:  # noqa: BLE001 - tidying GitHub's view never stops a deploy
            say(f"could not update earlier GitHub deployments: {ex}")
    while time.time() - t0 < limit:
        code, st = call("GET", f"/status?sha={SHA}")
        if code != 200:
            fail(f"status: {st.get('error')}")
        last = st
        if st.get("state") == "superseded":
            say("a newer commit is the branch head now; it deploys instead of this one")
            summary("### Superseded\n\nA newer commit on the branch deploys instead of this one.")
            return
        envs = st.get("envs") or {}
        for env in st.get("order") or list(envs):
            e = envs.get(env) or {}
            s = e.get("state") or "queued"
            if seen.get(env) != s:
                seen[env] = s
                say(f"{ICON.get(s, '•')} {env}: {s}" + (f" ({e.get('detail')})" if e.get("detail") and s != "live" else "")
                    + (f" {e.get('url')}" if s == "live" and e.get("url") else ""))
                if gh_on and s in GH_STATE:
                    if env not in deps:
                        deps[env] = _deployment(env)
                    if deps.get(env):
                        body = {"state": GH_STATE[s], "log_url": RUN_URL, "auto_inactive": True,
                                "description": (("waiting for approval: " if s == "awaiting-approval" else "")
                                                + str(e.get("detail") or s))[:140]}
                        if s == "live" and e.get("url"):
                            body["environment_url"] = e["url"]
                        gh("POST", f"/repos/{REPO}/deployments/{deps[env]}/statuses", body)
        states = [(envs.get(x) or {}).get("state") for x in (st.get("order") or list(envs))]
        if states and all(s == "live" for s in states):
            break
        if "failed" in states or st.get("state") == "failed":
            break
        if "awaiting-approval" in states:
            break
        time.sleep(5)
    envs, order = last.get("envs") or {}, last.get("order") or list((last.get("envs") or {}))
    rows = "\n".join(f"| {x} | {ICON.get((envs.get(x) or {}).get('state'), '')} {(envs.get(x) or {}).get('state') or 'queued'} | "
                     f"{(envs.get(x) or {}).get('url') or ''} | {str((envs.get(x) or {}).get('detail') or '')[:120]} |"
                     for x in order)
    panel = last.get("panel") or URL
    summary(f"### Deploy of `{SHA[:12]}`\n\n| Environment | State | URL | Detail |\n|---|---|---|---|\n{rows}\n")
    states = [(envs.get(x) or {}).get("state") for x in order]
    if "failed" in states or last.get("state") == "failed":
        fail(f"deploy failed: {last.get('detail')}. The previous release keeps serving.")
    if "awaiting-approval" in states:
        env = order[states.index("awaiting-approval")]
        say(f"::notice::{env} waits for approval: {panel}")
        summary(f"✋ **{env} waits for your approval** in the deploy panel: {panel}\n\n"
                f"The server deploys it as soon as you approve. GitHub shows the result on the next run of this "
                f"workflow: re-run this one to see it now, or it updates with the next push.")
        return
    if not states or any(s != "live" for s in states):
        say(f"::warning::still deploying after {limit // 60} minutes; the server carries on. Current state: {last.get('detail')}")
        return
    say("deployed")


# ------------------------------------------------------------------------------------------- build-env
def build_env(path: str) -> None:
    code, out = call("GET", "/build-env")
    if code != 200:
        fail(f"build variables: {out.get('error')}")
    env = out.get("env") or {}
    lines = []
    for k, v in sorted(env.items()):
        if not (isinstance(k, str) and k.replace("_", "").isalnum() and k[:1].isalpha() and k.isupper()) \
                or not isinstance(v, str) or any(c in v for c in "\n\r\0'"):
            fail(f"the server sent a build variable this step cannot write safely: {k!r}")
        lines.append(f"{k}='{v}'")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("".join(x + "\n" for x in lines))
    say(f"build variables from {out.get('from') or 'the server'}: {', '.join(sorted(env)) or 'none'}")


def main() -> None:
    if len(sys.argv) < 2 or sys.argv[1] not in ("push", "wait-ci", "watch", "build-env"):
        print(__doc__)
        sys.exit(2)
    if sys.argv[1] == "push":
        if len(sys.argv) != 3:
            fail("usage: ship.py push IMAGE.tar")
        push(sys.argv[2])
    elif sys.argv[1] == "build-env":
        if len(sys.argv) != 3:
            fail("usage: ship.py build-env FILE")
        build_env(sys.argv[2])
    elif sys.argv[1] == "wait-ci":
        if len(sys.argv) != 3:
            fail("usage: ship.py wait-ci WORKFLOW_FILE")
        wait_ci(sys.argv[2])
    else:
        watch(int(os.environ.get("DEPLOY_WATCH_SECONDS", "1800")))


if __name__ == "__main__":
    main()
