#!/usr/bin/env python3
"""The files that go with a release, made reproducibly from its signed tag: the source archive, its SBOM, the
release gate's evidence, a provenance statement tying them to the commit, and one checksum list to sign.

  tools/release/attest.py --tag v1.2.3 --out DIR

writes into DIR:
  patuvra-1.2.3.tar.gz             git archive of the tag (gzip without a timestamp: anyone gets the same bytes)
  patuvra-1.2.3.sbom.cdx.json      tools/release/sbom.py over that archive
  patuvra-1.2.3.evidence.json      release/evidence/1.2.3.json from the tag, checked against the archive's digest
  patuvra-1.2.3.provenance.json    an in-toto statement (SLSA provenance v1) naming the three files above
  SHA256SUMS                       their checksums

and prints the two commands the maintainer runs to sign them with the release key (ssh-keygen -Y sign, namespace
"patuvra-release"): SHA256SUMS, and the provenance in an envelope of its own (patuvra-1.2.3.intoto.jsonl, dsse.py). Anyone checks a release with tools/release/verify.sh (docs/release-keys.md).
Nothing here needs the network, and nothing is signed here: the key never leaves the maintainer's machine.
"""
from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import importlib.util
import inspect
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NAMESPACE = "patuvra-release"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def git(repo: Path, *args: str, binary: bool = False):
    p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=True,
                       env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"})
    return p.stdout if binary else p.stdout.decode().strip()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def archive(repo: Path, tag: str, version: str) -> bytes:
    tar = git(repo, "archive", "--format=tar", f"--prefix=patuvra-{version}/", tag, binary=True)
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9, mtime=0, filename="") as g:
        g.write(tar)
    return buf.getvalue()


def extract(tf: tarfile.TarFile, dest: Path, native: bool = hasattr(tarfile, "data_filter")) -> None:
    """Unpack an archive refusing anything outside dest. Python 3.12 and 3.11.4+ do this themselves
    (filter="data"); Debian 12 ships 3.11.2, so there the same refusals are made here first."""
    if native:
        tf.extractall(dest, filter="data")
        return
    root = dest.resolve()
    inside = lambda p: p == root or root in p.parents                                  # noqa: E731
    for m in tf.getmembers():
        target = (dest / m.name).resolve()
        ok = not m.name.startswith("/") and inside(target) and (m.isfile() or m.isdir() or m.issym())
        if ok and m.issym():
            ok = not m.linkname.startswith("/") and inside((target.parent / m.linkname).resolve())
        if not ok:
            raise SystemExit(f"refusing archive member {m.name!r}: outside the tree, or not a file, directory or link")
    tf.extractall(dest)


def attest(repo: Path, tag: str, out: Path, require_evidence: bool = True) -> dict:
    commit = git(repo, "rev-parse", f"{tag}^{{commit}}")
    if git(repo, "cat-file", "-t", tag) != "tag":
        raise SystemExit(f"{tag} is not an annotated (signed) tag")
    when = int(git(repo, "log", "-1", "--format=%ct", commit))
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as t:
        tree = Path(t)
        tar = git(repo, "archive", "--format=tar", tag, binary=True)
        with tarfile.open(fileobj=io.BytesIO(tar)) as tf:
            modes = {m.name: "100755" if m.mode & 0o100 else "100644" for m in tf.getmembers() if m.isfile()}
            extract(tf, tree)
        ev_mod = load("evidence", tree / "tools" / "release" / "evidence.py")
        version = ev_mod.tree_version(tree)
        if tag != f"v{version}":
            raise SystemExit(f"{tag} holds version {version}: the tag must be v{version}")
        digest = ev_mod.digest(tree, modes)      # as the tag has them: files unpacked on Windows have none
        files: dict[str, bytes] = {f"patuvra-{version}.tar.gz": archive(repo, tag, version)}
        os.environ["SOURCE_DATE_EPOCH"] = str(when)
        make = load("sbom", tree / "tools" / "release" / "sbom.py").sbom
        # one digest for everything that names the tree (R-01). A tag of before 0.28 has a sbom() that takes none: its
        # files come out as they were published, bytes and mistake included (docs/release-keys.md, "Known errors")
        bill = make(tree, digest) if "digest" in inspect.signature(make).parameters else make(tree)
        files[f"patuvra-{version}.sbom.cdx.json"] = (json.dumps(bill, indent=1) + "\n").encode()
        try:
            evidence = ev_mod.load(version, tree)
        except ValueError as e:
            raise SystemExit(f"the evidence of {tag} cannot be read: {e}") from None
        bad = ev_mod.problems(evidence, version, tree, digest)
        if bad and require_evidence:
            raise SystemExit("the release gate has not proved this tag:\n  " + "\n  ".join(bad))
        if evidence is not None:
            files[f"patuvra-{version}.evidence.json"] = (json.dumps(evidence, indent=1) + "\n").encode()
        repo_url = load("product", tree / "pctl" / "product.py").PRODUCT.get("repository") or "unpublished"
        # the provenance names the envelope that is made of it, so that one who takes it away is noticed; a tag of before 0.28 has none
        envelope = {"byproducts": [{"name": f"patuvra-{version}.intoto.jsonl", "mediaType": "application/vnd.dsse.envelope.v1+json"}]} \
            if (tree / "tools" / "release" / "dsse.py").is_file() else {}
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": n, "digest": {"sha256": sha256(b)}} for n, b in sorted(files.items())],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": f"{repo_url}/blob/{tag}/tools/release/attest.py",
                "externalParameters": {"repository": repo_url, "tag": tag},
                "internalParameters": {"source_tree_digest": digest, "digest_method": "tools/release/evidence.py digest"},
                "resolvedDependencies": [{"uri": f"git+{repo_url}@refs/tags/{tag}", "digest": {"gitCommit": commit}}],
            },
            "runDetails": {"builder": {"id": f"{repo_url}/blob/{tag}/docs/release-keys.md"},
                           "metadata": {"invocationId": f"{tag}@{commit}",
                                        "startedOn": dt.datetime.fromtimestamp(when, dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}, **envelope},
        },
    }
    files[f"patuvra-{version}.provenance.json"] = (json.dumps(statement, indent=1) + "\n").encode()
    for name, data in files.items():
        (out / name).write_bytes(data)
    sums = "".join(f"{sha256(b)}  {n}\n" for n, b in sorted(files.items()))
    (out / "SHA256SUMS").write_bytes(sums.encode())      # LF on every system: the same bytes on Windows
    return {"version": version, "commit": commit, "files": sorted(files), "evidence": evidence is not None}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tag", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--repo", default=str(ROOT))
    ap.add_argument("--without-evidence", action="store_true", help="for a dry run only: a release always has evidence")
    a = ap.parse_args()
    r = attest(Path(a.repo), a.tag, Path(a.out), require_evidence=not a.without_evidence)
    print(f"{r['version']} ({r['commit'][:12]}): {', '.join(r['files'])} and SHA256SUMS in {a.out}")
    print(f"sign:   ssh-keygen -Y sign -f ~/.ssh/patuvra_release -n {NAMESPACE} {Path(a.out) / 'SHA256SUMS'}")
    said = Path(a.out) / f"patuvra-{r['version']}.provenance.json"
    print(f"        tools/release/dsse.py sign {said} --key ~/.ssh/patuvra_release --out {said.with_name(said.name.replace('.provenance.json', '.intoto.jsonl'))}")
    print(f"check:  tools/release/verify.sh {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
