#!/usr/bin/env python3
"""The software bill of materials of a release, as CycloneDX 1.6 JSON: everything an installation runs or
fetches, with the exact version and digest the release pins.

  tools/release/sbom.py [--out FILE] [--digest HEX] [ROOT]

What is in it:
  - Patuvra itself: the tree's digest (tools/release/evidence.py), licence AGPL-3.0-only. It has no third-party
    Python packages: the control plane is the Python standard library only.
  - every container image the code pins by digest (the proxy, the tunnel, the registry, the build container, the
    service images, the recipe base images, the ready-made apps), with the file that pins it;
  - the binaries the installer downloads and checks by SHA-256 (restic, age);
  - what comes from the system's package manager without a pinned version (Docker Engine and its plugins from
    Docker's apt repository, whose key fingerprint is pinned; Python 3, Git, Caddy is not among them), marked so.

The output depends only on the tree: no clock, no host, so anyone can regenerate it from the release tag and
compare (SOURCE_DATE_EPOCH, when set, adds a timestamp). The tree's digest covers which files are executable, so it is
worked out once, where that is known, and given to this (R-01 of the review of 0.27.0: attest.py knew the modes of the
tag's archive, this looked at the files it had unpacked on Windows, and the published bill named a tree that is none).
A tree that lost its modes is refused here: --digest takes the provenance's source_tree_digest. tests/unit/test_release_evidence.py checks that every
digest pinned anywhere in the shipped code is in it.
"""
from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import os
import re
import sys
import tomllib
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SHIPPED = ("pctl", "host", "edge", "templates", "tools/recipes", "install.sh", "get.sh")
REF_RE = re.compile(r"((?:[a-z0-9.-]+\.[a-z]{2,}/)?[a-z0-9][a-z0-9._-]*(?:/[a-z0-9._-]+)+(?::[A-Za-z0-9._-]+)?)"
                    r"@sha256:([0-9a-f]{64})")
DIGEST_RE = re.compile(r"sha256:([0-9a-f]{64})")
NAMESPACE = uuid.UUID("6f1c2b4e-5d0a-4c3e-9a51-706174757672")      # fixed: a serial number from the tree digest


def evidence_module(root: Path):
    spec = importlib.util.spec_from_file_location("evidence", root / "tools" / "release" / "evidence.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def shipped_files(root: Path) -> list[Path]:
    out = []
    for part in SHIPPED:
        p = root / part
        if p.is_file():
            out.append(p)
        elif p.is_dir():
            out += [f for f in sorted(p.rglob("*"), key=lambda f: f.relative_to(p).parts) if f.is_file() and "__pycache__" not in f.parts
                    and f.suffix in ("", ".py", ".sh", ".toml", ".yaml", ".yml", ".json", ".service", ".conf")]
    return out


def split_ref(ref: str) -> tuple[str, str | None]:
    name, _, tag = ref.rpartition(":") if ":" in ref.rsplit("/", 1)[-1] else (ref, "", None)
    name = name or ref
    if name.count("/") == 1 and "." not in name.split("/")[0]:
        name = "docker.io/" + name                       # Docker Hub's short form
    return name, tag


def image(name: str, tag: str | None, digest: str, where: str, role: str) -> dict:
    repo = name.rsplit("/", 1)[-1]
    purl = f"pkg:oci/{repo}@sha256%3A{digest}?repository_url={name}" + (f"&tag={tag}" if tag else "")
    return {"type": "container", "name": name, "version": tag or f"sha256:{digest[:12]}", "purl": purl,
            "hashes": [{"alg": "SHA-256", "content": digest}],
            "properties": [{"name": "patuvra:role", "value": role}, {"name": "patuvra:pinned-in", "value": where}]}


def role_of(where: str, name: str) -> str:
    if where.startswith("edge/"):
        return "proxy"
    if "recipes" in where:
        return "recipe base image (builds)"
    if "catalog" in where:
        return "ready-made app"
    if "supabase" in where or name.endswith(("/postgres", "/valkey", "/postgrest", "/gotrue", "/storage-api",
                                              "/edge-runtime", "/envoy")):
        return "database service"
    if "buildkit" in name:
        return "build container"
    if name.endswith("/caddy"):
        return "proxy"
    if name.endswith("/cloudflared"):
        return "tunnel"
    if name.endswith("/trivy"):
        return "image scanner"
    if name.endswith("/registry"):
        return "local registry"
    return "platform"


def components(root: Path) -> list[dict]:
    found: dict[tuple[str, str], dict] = {}

    def add(name, tag, digest, where):
        key = (name, tag, digest, role_of(where, name))       # one image in two roles is listed for each
        if key not in found:
            found[key] = image(name, tag, digest, where, key[3])

    for f in shipped_files(root):
        rel = f.relative_to(root).as_posix()                # "/" on every system (Windows wrote "\\")
        text = f.read_text(encoding="utf-8", errors="replace")
        joined = re.sub(r'"\s*\n\s*"', "", text)              # "a" "b" split across lines, as Python joins them
        joined = re.sub(r'"\s*\+\s*([A-Z_]+)', lambda m: _constant(text, m.group(1)) + '"', joined)
        for m in REF_RE.finditer(joined):
            name, tag = split_ref(m.group(1))
            add(name, tag, m.group(2), rel)
    cat = root / "templates" / "catalog" / "apps.toml"
    if cat.exists():
        for _id, e in tomllib.loads(cat.read_text()).items():
            for digest in (e.get("digest"), e.get("digest_arm64")) if isinstance(e, dict) and e.get("image") else ():
                if str(digest or "").startswith("sha256:"):
                    add(e["image"], e.get("tag"), digest.split(":", 1)[1], "templates/catalog/apps.toml")
    out = sorted(found.values(), key=lambda c: (c["properties"][0]["value"], c["name"], c["version"]))
    pins = root / "host" / "tools.sh"                         # up to 0.25: in host/bootstrap.sh
    boot = (pins if pins.exists() else root / "host" / "bootstrap.sh").read_text()
    for tool, url in (("RESTIC", "https://github.com/restic/restic/releases"), ("AGE", "https://github.com/FiloSottile/age/releases")):
        v = re.search(rf'^{tool}_VERSION="([^"]+)"', boot, re.M)
        arm = re.search(rf'^{tool}_SHA256_ARM64="([0-9a-f]{{64}})"', boot, re.M)       # since 0.28
        h = re.search(rf'^{tool}_SHA256="([0-9a-f]{{64}})"', boot, re.M)
        if v and h:
            out.append({"type": "application", "name": tool.lower(), "version": v.group(1),
                        "hashes": [{"alg": "SHA-256", "content": h.group(1)}],
                        "externalReferences": [{"type": "distribution", "url": url}],
                        "properties": [{"name": "patuvra:role", "value": "downloaded and checked by the installer"},
                                       {"name": "patuvra:pinned-in", "value": pins.relative_to(root).as_posix() if pins.exists() else "host/bootstrap.sh"},
                                       *([{"name": "patuvra:sha256-arm64", "value": arm.group(1)}] if arm else [])]})
    for name, how in (("docker-ce, docker-ce-cli, containerd.io, docker-compose-plugin, docker-buildx-plugin",
                       "Docker's apt repository (download.docker.com), its signing key fingerprint pinned in host/bootstrap.sh; "
                       "the version follows the repository and the weekly maintenance window"),
                      ("python3, git, curl, qemu-system-x86, wireguard-tools, qrencode, ufw, auditd",
                       "the system's own packages (Ubuntu 24.04 or Debian 12), as its security updates keep them")):
        out.append({"type": "application", "name": name, "version": "not pinned",
                    "properties": [{"name": "patuvra:role", "value": "system package"},
                                   {"name": "patuvra:source", "value": how}]})
    return out


def _constant(text: str, const: str) -> str:
    m = re.search(rf'^{const} = "([^"]*)"', text, re.M)
    return m.group(1) if m else ""


def modes_are_lost(root: Path) -> bool:
    """Unpacked where files have no executable bit (a Windows drive, a tool that drops it), without a git checkout that
    remembers them. install.sh is executable in every release."""
    f = root / "install.sh"
    return f.is_file() and not f.stat().st_mode & 0o100 and not (root / ".git").exists()


def sbom(root: Path = ROOT, digest: str | None = None) -> dict:
    """digest: the tree's, from who knows its files' modes (attest.py); worked out here only when the tree still has them."""
    ev = evidence_module(root)
    if digest is None and modes_are_lost(root):
        raise SystemExit(f"{root} was unpacked without its files' modes, so its digest cannot be known from here: use a git checkout of the "
                         "tag, or --digest with the source_tree_digest of the release's provenance")
    version, digest = ev.tree_version(root), digest or ev.digest(root)
    meta = {"component": {"type": "application", "bom-ref": "patuvra", "name": "patuvra", "version": version,
                          "hashes": [{"alg": "SHA-256", "content": digest}],
                          "licenses": [{"license": {"id": "AGPL-3.0-only"}}],
                          "properties": [{"name": "patuvra:digest", "value": "tools/release/evidence.py digest"},
                                         {"name": "patuvra:python-packages", "value": "none (standard library only)"}]},
            "tools": {"components": [{"type": "application", "name": "tools/release/sbom.py"}]}}
    if os.environ.get("SOURCE_DATE_EPOCH", "").isdigit():
        meta["timestamp"] = dt.datetime.fromtimestamp(int(os.environ["SOURCE_DATE_EPOCH"]), dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid5(NAMESPACE, digest)}",
            "version": 1, "metadata": meta, "components": components(root)}


def pinned_digests(root: Path = ROOT) -> set[str]:
    """Every sha256 digest written in the shipped code (what the SBOM must account for)."""
    return {m.group(1) for f in shipped_files(root) for m in DIGEST_RE.finditer(f.read_text(errors="replace"))
            if m.group(1) != "0" * 64}                         # pctl.UNBUILT: "not built yet", not an image


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root", nargs="?", default=str(ROOT))
    ap.add_argument("--out")
    ap.add_argument("--digest", help="the tree's digest, for a tree that was unpacked without its files' modes")
    a = ap.parse_args()
    if a.digest is not None and not re.fullmatch(r"[0-9a-f]{64}", a.digest):
        ap.error("--digest takes 64 hexadecimal digits")
    text = json.dumps(sbom(Path(a.root), a.digest), indent=1) + "\n"
    if a.out:
        Path(a.out).write_bytes(text.encode())
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
