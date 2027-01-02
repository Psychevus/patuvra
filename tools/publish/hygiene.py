#!/usr/bin/env python3
"""Publication hygiene: look for what must never reach a public repository (docs/publishing.md).

    tools/publish/hygiene.py [--history] [--deny-file FILE] [REPO]

Scans the files of HEAD, or with --history every file of every commit, branch and tag plus every author, committer
and tagger address. Reports, per finding, the kind, the value (secrets shortened) and where it is:

* key material and tokens: private keys, age identities, GitHub, AWS, Slack, Telegram bot and API-key shapes
* public IPv4 addresses, except documentation ranges and the public resolvers and Cloudflare ranges the code names
* e-mail addresses outside reserved example domains (example.*, *.test, *.invalid, *.internal, *.local),
  GitHub's noreply addresses and the project's own public contact address (PROJECT_MAIL)
* paths of a personal machine (a Windows user folder, a home folder named after a person)
* every word of --deny-file, one per line (an installation's own IPs, domains, names): keep that file outside the
  repository, so the words it protects are never written into it

Exit 0 when nothing was found, 1 otherwise. Standard library only.
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

SECRETS = {
    "private key": rb"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "age identity": rb"AGE-SECRET-KEY-1[0-9A-Z]{20,}",
    "GitHub token": rb"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{40,}",
    "AWS key id": rb"\bAKIA[0-9A-Z]{16}\b",
    "Slack token": rb"\bxox[abpr]-[0-9A-Za-z-]{10,}",
    "Telegram bot token": rb"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b",
    "API key": rb"\bsk-(?:live|proj|ant)-[A-Za-z0-9_-]{16,}",
}
# published, documented placeholders that look like secrets
PLACEHOLDERS = {b"AKIAIOSFODNN7EXAMPLE"}
# the project's own public contact addresses (SECURITY.md, CODE_OF_CONDUCT.md, CLA.md): meant to be published
PROJECT_MAIL = {"security@psychevus.com"}
EMAIL = rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"
RESERVED_MAIL = re.compile(r"@(?:[\w-]+\.)*(?:example\.(?:com|net|org)|example|test|invalid|internal|local|localhost)$"
                           r"|@users\.noreply\.github\.com$|^noreply@github\.com$"
                           # SSH addresses of the public Git hosts (git@host:owner/repo.git), not mailboxes
                           r"|^git@(?:ssh\.)?(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|gitea\.com)$"
                           r"|@openssh\.com$", re.I)
IPV4 = rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"
PUBLIC_OK = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",          # documentation (RFC 5737)
    "1.1.1.1/32", "1.0.0.1/32", "8.8.8.8/32", "8.8.4.4/32", "9.9.9.9/32", "149.112.112.112/32",   # public resolvers
    # Cloudflare (www.cloudflare.com/ips-v4): pctl/domains.py names them to recognise proxied DNS answers
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "11.99.88.0/23")]                                               # a bridge that the realistic tests make: "the internet" for them, announced by nobody
PERSONAL_PATH = rb"[A-Za-z]:\\\\?Users\\\\?[A-Za-z0-9._-]+|/home/(?!user\b|runner\b|ubuntu\b|debian\b|poc\b|paas-)[a-z][a-z0-9_-]+/|/Users/[A-Za-z][A-Za-z0-9._-]+/"
NOT_ADDRESSES = {"17.6.1.136"}   # the supabase/postgres version, written as "supabase/postgres 17.6.1.136" in docs
VERSIONISH = re.compile(rb"(?:[vV]|version[ =:\"']*|\d\.|[A-Za-z]:)$")   # v1.2.3.4, "version": "17.6.1.136", postgres:17.6.1.136


def shorten(kind: str, value: str) -> str:
    return value if kind in ("e-mail", "public IPv4", "personal path", "denied word") else value[:12] + "..."


def scan_blob(data: bytes, deny: list[bytes]) -> list[tuple[str, str]]:
    if b"\0" in data[:8000]:
        return []
    out = []
    for kind, rx in SECRETS.items():
        for m in re.finditer(rx, data):
            if m.group(0) not in PLACEHOLDERS:
                out.append((kind, m.group(0).decode(errors="replace")))
    for m in re.finditer(EMAIL, data):
        v = m.group(0).decode(errors="replace")
        if data[max(0, m.start() - 3):m.start()] == b"://":
            continue                                                  # https://user@host/: a URL, not an address
        if not RESERVED_MAIL.search(v) and "%" not in v and v.lower() not in PROJECT_MAIL:
            out.append(("e-mail", v))
    for m in re.finditer(IPV4, data):
        if VERSIONISH.search(data[max(0, m.start() - 16):m.start()]):
            continue                                                  # 17.6.1.136, v1.2.3.4: a version, not an address
        try:
            ip = ipaddress.ip_address(m.group(0).decode())
        except ValueError:
            continue
        if ip.is_global and not ip.is_multicast and str(ip) not in NOT_ADDRESSES and not any(ip in n for n in PUBLIC_OK):
            out.append(("public IPv4", str(ip)))
    for m in re.finditer(PERSONAL_PATH, data):
        out.append(("personal path", m.group(0).decode(errors="replace")))
    low = data.lower()
    for w in deny:
        if w in low:
            out.append(("denied word", w.decode(errors="replace")))
    return out


def git(repo: Path, *args: str, data: bytes | None = None) -> bytes:
    return subprocess.run(["git", "-C", str(repo), *args], input=data, capture_output=True, check=True).stdout


def blobs(repo: Path, history: bool) -> dict[str, set[str]]:
    """blob id -> the paths it had"""
    out: dict[str, set[str]] = defaultdict(set)
    if history:
        for ln in git(repo, "rev-list", "--objects", "--all").decode().splitlines():
            if " " in ln:
                sha, path = ln.split(" ", 1)
                out[sha].add(path)
    else:
        for ln in git(repo, "ls-tree", "-r", "HEAD").decode().splitlines():
            meta, path = ln.split("\t", 1)
            if meta.split()[1] == "blob":
                out[meta.split()[2]].add(path)
    return out


def read_blobs(repo: Path, ids: list[str]):
    raw = git(repo, "cat-file", "--batch", data=("\n".join(ids) + "\n").encode())
    i = 0
    while i < len(raw):
        nl = raw.index(b"\n", i)
        head = raw[i:nl].decode().split()
        i = nl + 1
        if len(head) < 3:
            continue
        size = int(head[2])
        if head[1] == "blob":
            yield head[0], raw[i:i + size]
        i += size + 1


def identities(repo: Path) -> set[str]:
    fmt = "%(authoremail)%0a%(committeremail)%0a%(taggeremail)"
    found = set(git(repo, "log", "--all", "--format=%ae%n%ce").decode().split())
    found |= set(git(repo, "for-each-ref", "refs/tags", f"--format={fmt}").decode().split())
    return {e.strip("<>") for e in found if e.strip("<>")}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("repo", nargs="?", default=".")
    ap.add_argument("--history", action="store_true", help="every commit, branch and tag, and every identity")
    ap.add_argument("--deny-file", help="words that must not appear, one per line (keep it outside the repository)")
    a = ap.parse_args(argv)
    repo = Path(a.repo)
    deny = []
    if a.deny_file:
        deny = [w.strip().lower().encode() for w in Path(a.deny_file).read_text().splitlines()
                if w.strip() and not w.lstrip().startswith("#")]
    where = blobs(repo, a.history)
    findings: dict[tuple[str, str], set[str]] = defaultdict(set)
    for sha, data in read_blobs(repo, list(where)):
        for kind, value in scan_blob(data, deny):
            findings[(kind, value)].update(where[sha])
    if a.history:
        for e in identities(repo):
            if not RESERVED_MAIL.search("@" + e.split("@")[-1]) and not RESERVED_MAIL.search(e):
                findings[("commit identity", e)].add("commit metadata")
            for w in deny:
                if w in e.lower().encode():
                    findings[("denied word", w.decode())].add("commit metadata")
    scope = "every commit, branch and tag" if a.history else "HEAD"
    if not findings:
        print(f"hygiene: nothing found in {scope}" + (f" ({len(deny)} denied words checked)" if deny else ""))
        return 0
    print(f"hygiene: {len(findings)} finding(s) in {scope}")
    for (kind, value), paths in sorted(findings.items()):
        print(f"  {kind:18} {shorten(kind, value):40} {', '.join(sorted(paths)[:3])}{' ...' if len(paths) > 3 else ''}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
