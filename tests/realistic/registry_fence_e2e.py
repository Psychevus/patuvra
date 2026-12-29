#!/usr/bin/env python3
"""Who can read and write this server's image registry (R3-3, B-REGISTRY), with real Docker and real nftables.

    sudo python3 tests/realistic/registry_fence_e2e.py [--no-fence] [--keep]

Starts the registry exactly as `pctl setup --apply` does (Distribution, published on 127.0.0.1:5000 from the
default bridge), pushes two apps' images into it as root, then tries it from every side:

  other_loopback      another account (uid 65534, standing in for the agent account, cloudflared, the ingress
                      proxy) lists the repositories on 127.0.0.1:5000
  other_bridge        the same account, on the registry container's own address
  other_push          the same account starts a blob upload (disk filling)
  container_default   a container on the default bridge asks the registry's address
  container_app       a container on an app's own network asks the registry's address
  root_pull           dockerd pulls an app image by name (what a deploy does)
  root_catalog        root lists the repositories (the builder's and importers' client)
  intake              the intake's uid lists the repositories, reads another app's image, starts an upload and asks for a
                      delete: refused, all four (up to 0.26 the first three were let through)
  delete              the registry refuses a delete also from root (405, R11-27)
  fence_status        `regfence.status` reports the fence as loaded and current

"ok" means the boundary holds: only root's two work. With --no-fence (or on a tree without pctl/regfence.py, i.e. 0.21.0
and earlier) nothing is loaded, which shows what those releases allow.
One line of JSON per check; exit 1 on any failure.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
try:
    import regfence  # noqa: E402
except ImportError:          # 0.21.0 and earlier: no fence at all
    regfence = None
import standalone  # noqa: E402

REG = "paas-registry-e2e"
NET = "paas-e2e-app"
IMAGE = "mirror.gcr.io/library/registry@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c"
BUSYBOX = "mirror.gcr.io/library/busybox:1.37"
OTHER_UID = 65534
INTAKE_UID = 64999
RESULTS: list[dict] = []

PROBE = r"""
import json, sys, urllib.request, urllib.error
url, method = sys.argv[1], sys.argv[2]
req = urllib.request.Request(url, method=method, data=b"" if method == "POST" else None)
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        print(json.dumps({"status": r.status, "body": r.read(300).decode(errors="replace")}))
except urllib.error.HTTPError as e:
    print(json.dumps({"status": e.code, "body": e.read(300).decode(errors="replace")}))
except Exception as e:
    print(json.dumps({"error": type(e).__name__ + ": " + str(e)[:120]}))
"""


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1]), flush=True)


def sh(*args, check_=True, timeout=180) -> subprocess.CompletedProcess:
    p = subprocess.run(list(args), capture_output=True, text=True, timeout=timeout)
    if check_ and p.returncode != 0:
        raise RuntimeError(f"{' '.join(args[:3])}: {(p.stderr or p.stdout).strip()[-300:]}")
    return p


def as_uid(uid: int, url: str, method: str = "GET") -> dict:
    p = sh("setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups", "python3", "-I", "-c", PROBE, url, method,
           check_=False, timeout=30)
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"error": (p.stderr or p.stdout).strip()[-200:]}


def refused(r: dict) -> bool:
    return "error" in r and "status" not in r


def cleanup() -> None:
    sh("docker", "rm", "-f", "-v", REG, check_=False)
    for app in ("appa", "appb"):          # the pushed tags would make busybox's first RepoDigest the local registry's
        sh("docker", "rmi", f"127.0.0.1:5000/{app}/web:1", check_=False)
    sh("docker", "network", "rm", NET, check_=False)
    if regfence:
        regfence.remove()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-fence", action="store_true")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    fence = regfence is not None and not a.no_fence
    cleanup()
    try:
        cfg = json.loads(sh("docker", "info", "--format", "{{json .}}").stdout)
        print(json.dumps({"docker": cfg.get("ServerVersion"), "fence": fence,
                          "tree": "with pctl/regfence.py" if regfence else "without pctl/regfence.py"}), flush=True)
        env = [x for e in getattr(standalone, "REGISTRY_ENV", ()) for x in ("-e", e)]   # 0.23: none (deletes on)
        sh("docker", "run", "-d", "--name", REG, "--restart", "unless-stopped", "-p", "127.0.0.1:5000:5000",
           "--label", "paas.platform=true", *env, IMAGE)
        regip = sh("docker", "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", REG).stdout.strip()
        bridge = sh("docker", "network", "inspect", "--format", '{{index .Options "com.docker.network.bridge.name"}}',
                    "bridge").stdout.strip() or "docker0"
        for _ in range(50):
            if as_uid(0, "http://127.0.0.1:5000/v2/").get("status") == 200:
                break
            subprocess.run(["sleep", "0.2"])
        digests = {}
        for app in ("appa", "appb"):
            sh("docker", "tag", BUSYBOX, f"127.0.0.1:5000/{app}/web:1")
            out = sh("docker", "push", f"127.0.0.1:5000/{app}/web:1").stdout
            digests[app] = (re.findall(r"digest: (sha256:[0-9a-f]{64})", out) or [""])[-1]
        if fence:
            print(json.dumps({"fence": regfence.apply(bridge=bridge)}), flush=True)

        r = as_uid(OTHER_UID, "http://127.0.0.1:5000/v2/_catalog")
        check("other_loopback", refused(r), answer=r)
        r = as_uid(OTHER_UID, f"http://{regip}:5000/v2/_catalog")
        check("other_bridge", refused(r), answer=r)
        r = as_uid(OTHER_UID, "http://127.0.0.1:5000/v2/appb/web/blobs/uploads/", "POST")
        check("other_push", refused(r), answer=r)

        p = sh("docker", "run", "--rm", BUSYBOX, "wget", "-T", "5", "-qO-", f"http://{regip}:5000/v2/_catalog",
               check_=False, timeout=60)
        check("container_default", p.returncode != 0, rc=p.returncode, out=(p.stdout or p.stderr).strip()[-160:])
        sh("docker", "network", "create", NET)
        p = sh("docker", "run", "--rm", "--network", NET, BUSYBOX, "wget", "-T", "5", "-qO-",
               f"http://{regip}:5000/v2/_catalog", check_=False, timeout=60)
        check("container_app", p.returncode != 0, rc=p.returncode, out=(p.stdout or p.stderr).strip()[-160:])

        sh("docker", "rmi", "127.0.0.1:5000/appa/web:1")
        p = sh("docker", "pull", "127.0.0.1:5000/appa/web:1", check_=False)
        check("root_pull", p.returncode == 0, out=(p.stdout or p.stderr).strip().splitlines()[-1:])
        r = as_uid(0, "http://127.0.0.1:5000/v2/_catalog")
        check("root_catalog", r.get("status") == 200 and "appa/web" in r.get("body", ""), answer=r)
        # CI's uploads wait in the intake's own directory and root brings them in (pctl/outbox.py): the service that
        # strangers reach has no way to any app's images, neither in nor out
        manifest = f"http://127.0.0.1:5000/v2/appb/web/manifests/{digests['appb']}"
        asked = {"list": ("http://127.0.0.1:5000/v2/_catalog", "GET"), "read": (manifest, "GET"), "delete": (manifest, "DELETE"),
                 "push": ("http://127.0.0.1:5000/v2/appb/web/blobs/uploads/", "POST")}
        got = {k: as_uid(INTAKE_UID, *v) for k, v in asked.items()}
        check("intake", all(refused(r) for r in got.values()), answers={k: r.get("status", r.get("error")) for k, r in got.items()})
        r, left = as_uid(0, manifest, "DELETE"), as_uid(0, manifest, "HEAD")
        check("delete", r.get("status") == 405 and left.get("status") == 200, answer=r.get("status"), after=left.get("status"))
        if regfence:
            st = regfence.status(bridge=bridge)
            check("fence_status", bool(st["current"]) == fence, status=st)
    finally:
        if not a.keep:
            cleanup()
    failed = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"passed": len(RESULTS) - len(failed), "of": len(RESULTS), "failed": failed}), flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
