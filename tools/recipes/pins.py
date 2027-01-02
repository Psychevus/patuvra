#!/usr/bin/env python3
"""Check, or refresh, the base images and tools the build recipes pin (pctl/recipes.py).

    tools/recipes/pins.py            show each pinned image beside the digest its tag has now, and each tool beside its newest version
    tools/recipes/pins.py --write    put what is current into pctl/recipes.py (review the diff, then run
                                     tests/realistic/recipe_builds.py before it ships)

A digest is that of the multi-platform index the tag names, read with an anonymous pull token from the registry
itself (Docker Hub, gcr.io). The tools are asked for at PyPI and npm; of pnpm, whose major version decides which lockfiles it
reads, the newest of the same major. Nothing is pulled. Standard library only. Exit 0 when every pin is current, 1 when one
is behind, 2 when a registry could not be asked.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RECIPES = ROOT / "pctl" / "recipes.py"
ACCEPT = ", ".join(("application/vnd.oci.image.index.v1+json",
                    "application/vnd.docker.distribution.manifest.list.v2+json",
                    "application/vnd.oci.image.manifest.v1+json",
                    "application/vnd.docker.distribution.manifest.v2+json"))
REF = re.compile(r'"(?P<key>[^"]+)": "(?P<ref>(?P<host>[a-z0-9.-]+)/(?P<repo>[a-z0-9._/-]+):(?P<tag>[A-Za-z0-9._-]+))'
                 r'@(?P<digest>sha256:[0-9a-f]{64})"')


def _get(url: str, headers: dict | None = None, method: str = "GET") -> tuple[dict, bytes]:
    req = urllib.request.Request(url, headers={"User-Agent": "recipe-pins", **(headers or {})}, method=method)
    with urllib.request.urlopen(req, timeout=30) as r:
        return dict(r.headers), r.read()


def _token(host: str, repo: str) -> str | None:
    """An anonymous pull token, from the realm the registry names in its 401 answer."""
    try:
        _get(f"https://{'registry-1.docker.io' if host == 'docker.io' else host}/v2/", method="GET")
        return None
    except urllib.error.HTTPError as e:
        hdr = e.headers.get("WWW-Authenticate", "")
    params = dict(re.findall(r'(\w+)="([^"]*)"', hdr))
    if not params.get("realm"):
        return None
    q = {"scope": f"repository:{repo}:pull"}
    if params.get("service"):
        q["service"] = params["service"]
    _, body = _get(params["realm"] + "?" + urllib.parse.urlencode(q))
    data = json.loads(body)
    return data.get("token") or data.get("access_token")


def current(host: str, repo: str, tag: str) -> str:
    api = "registry-1.docker.io" if host == "docker.io" else host
    tok = _token(host, repo)
    headers = {"Accept": ACCEPT, **({"Authorization": f"Bearer {tok}"} if tok else {})}
    h, _ = _get(f"https://{api}/v2/{repo}/manifests/{tag}", headers, method="HEAD")
    digest = h.get("Docker-Content-Digest") or h.get("docker-content-digest") or ""
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise RuntimeError(f"{host}/{repo}:{tag}: the registry named no digest")
    return digest


def newest_uv() -> tuple[str, str, str]:
    """The newest uv on PyPI and the sha256 of its manylinux wheels for x86_64 and for ARM64."""
    _, body = _get("https://pypi.org/pypi/uv/json")
    data = json.loads(body)
    version = data["info"]["version"]
    found = []
    for cpu in ("x86_64", "aarch64"):
        ours = [f["digests"]["sha256"] for f in data["urls"] if f["packagetype"] == "bdist_wheel" and "manylinux" in f["filename"]
                and cpu in f["filename"] and "musl" not in f["filename"]]
        if not ours:
            raise RuntimeError(f"uv {version}: no manylinux {cpu} wheel")
        found.append(ours[0])
    return version, found[0], found[1]


def tools(text: str) -> list[re.Match]:
    """The lines of recipes.PINS: name and version."""
    return list(re.finditer(r'"([a-z][a-z0-9, -]*)": "([0-9.]+)"', text[text.index("\nPINS = "):text.index("\nUV = ")]))


def newest(tool: str, pinned: str) -> str:
    """The version that `tool` of recipes.PINS could have now."""
    if tool.startswith("pnpm"):
        _, body = _get("https://registry.npmjs.org/pnpm", {"Accept": "application/vnd.npm.install-v1+json"})
        same = [v for v in json.loads(body)["versions"] if re.fullmatch(re.escape(pinned.split(".")[0]) + r"\.\d+\.\d+", v)]
        return max(same, key=lambda v: [int(x) for x in v.split(".")])
    if tool == "corepack":
        return json.loads(_get("https://registry.npmjs.org/corepack/latest")[1])["version"]
    return json.loads(_get(f"https://pypi.org/pypi/{tool}/json")[1])["info"]["version"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", action="store_true", help="put the current digests and versions into pctl/recipes.py")
    args = ap.parse_args()
    text = RECIPES.read_text()
    behind, failed, new = 0, 0, text
    for m in REF.finditer(text):
        repo = m["repo"] if m["host"] != "docker.io" or "/" in m["repo"] else f"library/{m['repo']}"
        try:
            now = current(m["host"], repo, m["tag"])
        except (urllib.error.URLError, RuntimeError, ValueError, OSError) as e:
            print(f"?  {m['key']:<12} {m['ref']}: {e}")
            failed += 1
            continue
        if now == m["digest"]:
            print(f"ok {m['key']:<12} {m['ref']}")
            continue
        behind += 1
        print(f"!  {m['key']:<12} {m['ref']}: pinned {m['digest'][:19]}, the tag is now {now[:19]}")
        new = new.replace(f"{m['ref']}@{m['digest']}", f"{m['ref']}@{now}")
    try:
        version, sha, arm = newest_uv()
        pinned = re.search(r'UV = \("([^"]+)", "([0-9a-f]{64})",.*?"([0-9a-f]{64})"\)', text, re.S)
        if pinned and pinned.group(1) != version:
            behind += 1
            print(f"!  uv           pinned {pinned.group(1)}, newest {version} (sha256 {sha}, for ARM64 {arm})")
            new = new.replace(pinned.group(0), pinned.group(0).replace(pinned.group(1), version).replace(pinned.group(2), sha).replace(pinned.group(3), arm))
        else:
            print(f"ok uv           {version}")
    except (urllib.error.URLError, RuntimeError, ValueError, KeyError, OSError) as e:
        print(f"?  uv: {e}")
        failed += 1
    for m in tools(text):
        try:
            now = newest(m[1], m[2])
        except (urllib.error.URLError, ValueError, KeyError, OSError) as e:
            print(f"?  {m[1]}: {e}")
            failed += 1
            continue
        if now == m[2]:
            print(f"ok {m[1]:<12} {m[2]}")
            continue
        behind += 1
        print(f"!  {m[1]:<12} pinned {m[2]}, newest {now}")
        new = new.replace(m[0], f'"{m[1]}": "{now}"')
    if args.write and new != text:
        RECIPES.write_text(new)
        print(f"wrote {RECIPES.relative_to(ROOT)}: review the diff, then run tests/realistic/recipe_builds.py")
    return 2 if failed else 1 if behind else 0


if __name__ == "__main__":
    sys.exit(main())
