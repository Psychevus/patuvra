#!/usr/bin/env python3
"""Review a ready-made app's pinned image before its entry goes into templates/catalog/apps.toml (maintainers).

    python3 -I poc/catalog-inspect.py ID [--catalog FILE]

Downloads the pinned image with exactly the checks of `pctl catalog fetch` (manifest digest, every blob's digest and
size, linux/amd64) into a scratch directory, then reads the layers as archives, without unpacking or running
anything, and reports what the entry relies on: the image's own user, who owns each volume path, whether the
health command exists in the image, and the paths owned by the entry's user outside its volumes (where the app may
try to write on a read-only root). The scratch directory is removed at the end. Needs only Python and the network.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import posixpath
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pctl"))
import catalog  # noqa: E402


class DirRegistry:
    """Just enough of the registry interface for catalog.fetch: blobs into a directory."""

    def __init__(self, d: Path):
        self.d, self.blobs, self.manifest = d, {}, None

    def has(self, repo, digest):
        return digest in self.blobs

    def push_blob(self, repo, digest, path):
        dst = self.d / digest.split(":")[1]
        shutil.copyfile(path, dst)
        self.blobs[digest] = dst

    def put_manifest(self, repo, tag, body, media):
        self.manifest = body
        return "sha256:" + hashlib.sha256(body).hexdigest()

    def get_manifest(self, repo, ref):
        raise LookupError(ref)


class Ctx:
    def __init__(self, d: Path):
        self.state = d

    def event(self, kind, **kw):
        print(f"  event {kind} {json.dumps(kw)[:160]}")


def tree(reg: DirRegistry) -> dict[str, tarfile.TarInfo]:
    """The image's final filesystem as archive entries: layers in order, whiteouts applied."""
    m = json.loads(reg.manifest)
    files: dict[str, tarfile.TarInfo] = {}
    for layer in m["layers"]:
        with tarfile.open(reg.blobs[layer["digest"]], "r:*") as t:
            for ti in t:
                name = "/" + posixpath.normpath(ti.name.lstrip("./")).lstrip("/")
                base, leaf = posixpath.split(name)
                if leaf == ".wh..wh..opq":
                    for k in [k for k in files if k.startswith(base.rstrip("/") + "/")]:
                        del files[k]
                elif leaf.startswith(".wh."):
                    gone = posixpath.join(base, leaf[4:])
                    for k in [k for k in files if k == gone or k.startswith(gone + "/")]:
                        del files[k]
                else:
                    files[name] = ti
    return files


def resolve(files: dict, path: str, depth: int = 0) -> tarfile.TarInfo | None:
    ti = files.get(path)
    if ti is not None and ti.issym() and depth < 8:
        target = ti.linkname if ti.linkname.startswith("/") else posixpath.join(posixpath.dirname(path), ti.linkname)
        return resolve(files, posixpath.normpath(target), depth + 1)
    return ti


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("id")
    ap.add_argument("--catalog", type=Path, default=None)
    a = ap.parse_args()
    e = catalog.entry(a.id, a.catalog)
    scratch = Path(tempfile.mkdtemp(prefix="catalog-inspect-"))
    try:
        import os
        os.environ["PAAS_CATALOG_TMP"] = str(scratch)
        (scratch / "blobs").mkdir()
        reg = DirRegistry(scratch / "blobs")
        print(f"{e['id']}: {e['image']}:{e['tag']} = {e['digest']}")
        r = catalog.fetch(Ctx(scratch), e["id"], reg, None, a.catalog)
        print(f"  fetched and verified: {r['size'] / 1e6:.1f} MB in {len(reg.blobs)} blobs")
        m = json.loads(reg.manifest)
        cfg = json.loads(reg.blobs[m["config"]["digest"]].read_bytes())
        c = cfg.get("config") or {}
        print("image config:")
        for k in ("User", "WorkingDir", "Entrypoint", "Cmd", "ExposedPorts", "Volumes", "Healthcheck"):
            print(f"  {k}: {json.dumps(c.get(k))}")
        print(f"  Env: {json.dumps(c.get('Env'))}")
        files = tree(reg)
        uid, gid = (int(x) for x in e["user"].split(":"))
        print(f"entry: user {e['user']}, port {e['port']}, health {e['health'][1:3]}")
        print("volume paths (must exist, owned by the entry's user):")
        bad = 0
        for name, path in e["volumes"].items():
            ti = resolve(files, path)
            ok = ti is not None and ti.isdir() and (ti.uid, ti.gid) == (uid, gid)
            bad += not ok
            print(f"  {'ok ' if ok else 'BAD'} {name} {path}: " +
                  (f"{'dir' if ti.isdir() else 'file'} {ti.uid}:{ti.gid} {oct(ti.mode)}" if ti else "missing (docker creates it as root)"))
        exe = e["health"][1]
        paths = next((v.split("=", 1)[1] for v in c.get("Env") or [] if v.startswith("PATH=")), "/usr/local/bin:/usr/bin:/bin")
        found = [p for p in ([exe] if exe.startswith("/") else [posixpath.join(d, exe) for d in paths.split(":")])
                 if (t := resolve(files, p)) is not None and t.isfile()]
        bad += not found
        print(f"health command {exe!r}: {'ok ' + found[0] if found else 'BAD: not in the image'}")
        mounted = [*e["volumes"].values(), *(t.split(":")[0] for t in e["tmpfs"])]
        own = sorted(p for p, ti in files.items() if ti.isdir() and ti.uid == uid
                     and not any(p == m_ or p.startswith(m_.rstrip("/") + "/") for m_ in mounted))
        print(f"directories owned by uid {uid} outside volumes and tmpfs (read-only at runtime): {len(own)}")
        for p in own[:25]:
            print(f"  {p}")
        print("RESULT: " + ("ok" if not bad else f"{bad} problem(s)"))
        return 1 if bad else 0
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
