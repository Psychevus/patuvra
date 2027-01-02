#!/usr/bin/env python3
"""Is everything that this release pins there for each processor it names?

    tools/release/machines.py            asks the registries, PyPI and the projects; exit 1 when something is missing or differs
    tools/release/machines.py --write    puts the digests for ARM64 of the ready-made apps into templates/catalog/apps.toml

An image pinned by the digest of an index serves both processors, one pinned by the digest of a manifest serves one. A ready-made app has a digest for
each, and both must be what its tag names. restic and age are compared with the lists their projects publish. That something is there says nothing about
whether it works: docs/install.md, "ARM64", says what has been tried.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import json
import re
import sys
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tools" / "release"), str(ROOT / "pctl")]
import machine  # noqa: E402
import sbom  # noqa: E402

ARCHS = tuple(machine.QEMU)
CATALOG = ROOT / "templates" / "catalog" / "apps.toml"
ACCEPT = ", ".join(f"application/vnd.{t}+json" for t in ("oci.image.index.v1", "docker.distribution.manifest.list.v2", "oci.image.manifest.v1",
                                                         "docker.distribution.manifest.v2"))
HOSTS = {"docker.io": "registry-1.docker.io"}


def fetch(url: str, headers: dict | None = None):
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}), timeout=60) as r:
        return r.read()


def manifest(name: str, what: str, get=fetch) -> tuple[dict, str]:
    """A manifest by tag or digest, and the digest of what came. A registry that wants a token names where it gives one."""
    host, _, repo = name.partition("/")
    url, token = f"https://{HOSTS.get(host, host)}/v2/{repo}/manifests/{what}", {}
    for _ in range(2):
        try:
            raw = get(url, {"Accept": ACCEPT, **token})
            return json.loads(raw), "sha256:" + hashlib.sha256(raw).hexdigest()
        except urllib.error.HTTPError as e:
            if e.code != 401 or token:
                raise
            asks = dict(re.findall(r'(\w+)="([^"]*)"', e.headers.get("www-authenticate") or ""))
        given = json.loads(get(f"{asks['realm']}?service={asks.get('service', '')}&scope=repository:{repo}:pull"))
        token = {"Authorization": f"Bearer {given.get('token') or given.get('access_token')}"}
    raise RuntimeError(f"{name}: the registry gives no answer")


def of_each(doc: dict) -> dict[str, str]:
    """Processor -> digest, of an index; nothing for one manifest alone."""
    out: dict[str, str] = {}
    for m in doc.get("manifests") or []:
        p = m.get("platform") or {}
        if p.get("os") == "linux" and p.get("architecture") not in out:
            out[p.get("architecture")] = m["digest"]
    return out


def images(root: Path, get=fetch) -> list[tuple[str, str]]:
    """(what is pinned, what is wrong with it or "") for every image that the code names by digest."""
    pins = sorted({(c["name"], c["version"], "sha256:" + c["hashes"][0]["content"]) for c in sbom.components(root)
                   if c["type"] == "container" and c["properties"][0]["value"] != "ready-made app"})

    def one(pin):
        name, tag, digest = pin
        try:
            doc, got = manifest(name, digest, get)
        except (OSError, ValueError, KeyError, RuntimeError) as e:
            return f"{name}:{tag}", f"not read: {e}"
        missing = [a for a in ARCHS if a not in of_each(doc)]
        return f"{name}:{tag}", ("" if got == digest else f"the registry answers {got}") or (f"not for {', '.join(missing)}" if missing else "")
    with cf.ThreadPoolExecutor(8) as ex:
        return list(ex.map(one, pins))


def apps(path: Path, get=fetch) -> dict[str, dict[str, str]]:
    """Each ready-made app: what its tag names for each processor."""
    return {eid: {"pinned " + a: e.get(k) or "" for a, k in zip(ARCHS, ("digest", "digest_arm64"))} | of_each(manifest(e["image"], e["tag"], get)[0])
            for eid, e in tomllib.loads(path.read_text()).items()}


def programs(root: Path, get=fetch) -> list[tuple[str, str]]:
    """restic by its signed list, age by the file itself (its project publishes no list)."""
    text = (root / "host" / "tools.sh").read_text()
    pin = dict(re.findall(r'^([A-Z0-9_]+)="([^"]+)"', text, re.M))
    out = []
    v = pin["RESTIC_VERSION"]
    listed = get(f"https://github.com/restic/restic/releases/download/v{v}/SHA256SUMS").decode()
    for arch, key in (("amd64", "RESTIC_SHA256"), ("arm64", "RESTIC_SHA256_ARM64")):
        out.append((f"restic {v} {arch}", "" if f"{pin.get(key)}  restic_{v}_linux_{arch}.bz2" in listed else "not what the project's list says"))
    v = pin["AGE_VERSION"]
    for arch, key in (("amd64", "AGE_SHA256"), ("arm64", "AGE_SHA256_ARM64")):
        got = hashlib.sha256(get(f"https://github.com/FiloSottile/age/releases/download/v{v}/age-v{v}-linux-{arch}.tar.gz")).hexdigest()
        out.append((f"age {v} {arch}", "" if got == pin.get(key) else f"the project's file is {got}"))
    return out


def write(path: Path, found: dict[str, dict[str, str]]) -> int:
    text, n = path.read_text(), 0
    for of in found.values():
        line = f'digest = "{of["pinned amd64"]}"\n'
        if of.get("arm64") and of["arm64"] != of["pinned arm64"] and of.get("amd64") == of["pinned amd64"]:
            text = re.sub(re.escape(line) + r'(digest_arm64 = "[^"]*"\n)?', line + f'digest_arm64 = "{of["arm64"]}"\n', text)
            n += 1
    path.write_text(text)
    return n


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", action="store_true", help="put the digests for ARM64 into the catalog")
    a = ap.parse_args()
    found = apps(CATALOG)
    if a.write:
        print(f"{write(CATALOG, found)} entries written")
        found = apps(CATALOG)
    rows = images(ROOT) + programs(ROOT)
    for eid, of in found.items():
        for arch in ARCHS:
            pinned, now = of["pinned " + arch], of.get(arch)
            rows.append((f"ready-made app {eid} {arch}", "" if pinned and pinned == now else f"no image for {arch} upstream" if not now and not pinned
                         else "no digest here" if not pinned else f"the tag names {now or 'nothing'} now"))
    for what, wrong in rows:
        print(f"{'!!' if wrong else 'ok'}  {what}{': ' + wrong if wrong else ''}")
    bad = sum(bool(w) for _, w in rows)
    print(f"{len(rows)} pins for {' and '.join(ARCHS)}: {len(rows) - bad} there, {bad} not")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
