"""Where an app's code comes from: any Git host, public over HTTPS or private over SSH with a deploy key of its own.

    parse(url)                    -> the repository: transport, host, port, path, forge, web address
    ensure_key(ctx, app)          -> the app's read-only deploy key (ed25519, made on first use, never leaves the host)
    trust(ctx, host, port, fp)    -> the host's SSH keys in this server's known_hosts
    git_ssh(ctx, key)             -> the ssh command git uses for that key: nothing from root's own SSH setup

Accepted addresses:
  https://host/owner/repo(.git)            a public repository on any host (GitHub, GitLab, Codeberg, Gitea, ...)
  git@host:owner/repo.git                  a private repository over SSH, with the app's deploy key
  ssh://git@host:2222/group/sub/repo.git   the same, on another port or with nested groups (GitLab)
  alias:Owner/repo.git                     an SSH alias in root's ~/.ssh/config (earlier releases; kept as is)

Host keys are never taken on trust silently. GitHub, GitLab.com and Bitbucket keys are built in, copied from each
provider's published known_hosts and checked against its published fingerprints; Codeberg's are fetched and kept
only when they match its published fingerprints. Any other host is added by an admin who compares the fingerprint
(`pctl repo trust HOST --fingerprint SHA256:...`, or Bridge > Launch). Standard library and OpenSSH only.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import os
import re
import shlex
import subprocess
from pathlib import Path

from product import PRODUCT
import safefs  # noqa: E402 - pctl's own module

HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
                     r"[A-Za-z0-9])?$")
SEG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$")
USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,31}$")
ALIAS_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*):([A-Za-z0-9][A-Za-z0-9-]*)/([A-Za-z0-9._-]+?)(\.git)?$")
SCP_RE = re.compile(r"^([A-Za-z0-9_][A-Za-z0-9._-]{0,31})@([^:/\s]+):(.+)$")
URL_RE = re.compile(r"^(https|ssh)://(?:([A-Za-z0-9_][A-Za-z0-9._-]{0,31})@)?([^/:\s@]+)(?::([0-9]{1,5}))?/(.+)$")
FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa")
FORGES = ("github", "gitlab", "gitea", "bitbucket", "git")
FORGE_NAMES = {"github": "GitHub", "gitlab": "GitLab", "gitea": "Gitea or Forgejo", "bitbucket": "Bitbucket",
               "git": "Git server"}

# Published host keys. github.com: docs.github.com "GitHub's SSH key fingerprints"; gitlab.com: docs.gitlab.com
# "GitLab.com settings, SSH host keys fingerprints"; Bitbucket: the keys from https://bitbucket.org/site/ssh, checked
# against the fingerprints Atlassian publishes for Bitbucket Cloud. tests/unit/test_gitrepo.py checks every key
# against its fingerprint again.
KNOWN = {
    "github.com": {"forge": "github", "keys": [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNu"
        "G5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg="],
        "fingerprints": ["SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
                         "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM"]},
    "gitlab.com": {"forge": "gitlab", "keys": [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf",
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFSMqzJeV9rUzU4kWitGjeR4PWSa29SPqJ1fVkht"
        "j3Hw9xjLVXVYrU9QlYWrOLXBpQ6KWjbjTDTdDkoohFzgbEY="],
        "fingerprints": ["SHA256:eUXGGm1YGsMAS7vkcx6JOJdOGHPem5gQp4taiCfCLB8",
                         "SHA256:HbW3g8zUjNSksFbqTiUWPWg2Bq1x8xdGUrliXFzSnUw"]},
    "bitbucket.org": {"forge": "bitbucket", "keys": [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIazEu89wgQZ4bqs3d63QSMzYVa0MuJ2e2gKTKqu+UUO",
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPIQmuzMBuKdWeF4+a2sjSSpBK0iqitSQ+5BM9Kh"
        "pexuGt20JpTVM7u5BDZngncgrqDMbWdxMWWOGtZ9UgbqgZE="],
        "fingerprints": ["SHA256:ybgmFkzwOSotHTHLJgHO0QN8L0xErw6vd0VhFA9m3SM",
                         "SHA256:FC73VB6C4OQLSCrjEayhMp9UMxS97caD/Yyi2bhW/J0"]},
    # docs.codeberg.org/security/ssh-fingerprint: fingerprints only, so its keys are fetched and must match one
    "codeberg.org": {"forge": "gitea", "keys": [],
                     "fingerprints": ["SHA256:mIlxA9k46MmM6qdJOdMnAQpzGxF4WIVVL+fj+wZbw0g",
                                      "SHA256:T9FYDEHELhVkulEKKwge5aVhVTbqCW0MIRwAfpARs/E"]},
}
KNOWN["ssh.bitbucket.org"] = KNOWN["bitbucket.org"]    # Bitbucket serves SSH only on this name since 2026-12-10
KNOWN_FORGE = {"gitea.com": "gitea", "next.forgejo.org": "gitea"}
# hosts whose SSH lives on another name than their web pages
SSH_HOST = {"bitbucket.org": "ssh.bitbucket.org"}
WEB_HOST = {v: k for k, v in SSH_HOST.items()}


class RepoError(Exception):
    pass


# ----------------------------------------------------------------------------------------------- addresses
def forge_of(host: str, hint: str | None = None) -> str:
    if hint:
        if hint not in FORGES:
            raise RepoError(f"forge must be one of {', '.join(FORGES)}")
        return hint
    h = host.lower()
    if h in KNOWN:
        return KNOWN[h]["forge"]
    if h in KNOWN_FORGE:
        return KNOWN_FORGE[h]
    first = h.split(".")[0]
    return ("gitlab" if "gitlab" in first else "gitea" if first in ("gitea", "forgejo", "git", "code") or
            "gitea" in first or "forgejo" in first else "git")


def _plain(host: str, hint: str | None) -> bool:
    """It may be a server with git and SSH alone: nobody said that it is a forge, and it is not one of those that everybody knows."""
    return hint in (None, "git") and host.lower() not in KNOWN and host.lower() not in KNOWN_FORGE


def _path(raw: str, plain: bool = False) -> str:
    """The repository's path without .git. On a `plain` Git server it is a directory: one name is enough, and ~user is somebody's home."""
    p = raw.strip("/")
    if p.endswith(".git"):
        p = p[:-4]
    segs = p.split("/")
    names = segs if not plain else segs[1:] or ["~"] if segs[0] == "~" else [segs[0].removeprefix("~"), *segs[1:]]
    if not (1 if plain else 2) <= len(segs) <= 6 or any(not SEG_RE.match(s) or s in (".", "..") or s.endswith(".git") for s in names):
        raise RepoError(f"{raw!r} is not a repository path like owner/repo (GitLab: group/subgroup/repo)")
    return p


def _ssh_url(out: dict, given: str, plain: bool) -> str:
    """What git asks an SSH host for. A forge looks the path up among its repositories, however it is written. A `plain` server has a
    directory there: with a slash before it from the root, without one from the user's home, and with .git only if it is called so. Until 0.27
    every address lost its slash and got a .git, and such a server said that there was no such repository."""
    user, host, path = out["user"], out["host"], out["path"]
    if not plain or given.rstrip("/").endswith(".git"):
        path += ".git"
    if out["port"] or plain and given.startswith("/"):
        return f"ssh://{user}@{host}{':' + str(out['port']) if out['port'] else ''}/{path}"
    return f"{user}@{host}:{path}"


def parse(url: str, forge: str | None = None) -> dict:
    """The repository an [autodeploy] repo names. Raises RepoError with the accepted forms."""
    url = str(url or "").strip()
    out: dict
    if (m := ALIAS_RE.match(url)) and "@" not in url and "://" not in url:
        out = {"transport": "ssh-alias", "alias": m.group(1), "host": "github.com", "port": None,
               "path": f"{m.group(2)}/{m.group(3)}", "url": url}
    elif m := SCP_RE.match(url):
        user, host, path = m.groups()
        out = {"transport": "ssh", "user": user, "host": host, "port": None, "path": _path(path, _plain(host, forge))}
    elif m := URL_RE.match(url):
        scheme, user, host, port, path = m.groups()
        if scheme == "https" and user:
            raise RepoError("an https address must not carry a user or password: a private repository is read "
                            "over SSH with the app's deploy key (git@host:owner/repo.git)")
        out = {"transport": scheme, "user": user or "git", "host": host, "port": int(port) if port else None,
               "path": _path(path, scheme == "ssh" and _plain(host, forge))}
        path = f"/{path}"
    else:
        raise RepoError(f"{url!r} is not a repository address: use https://host/owner/repo.git (public) or "
                        "git@host:owner/repo.git (private, with a deploy key)")
    host = out["host"]
    if not HOST_RE.match(host) or host.lower() in ("localhost",) or host.endswith(".localhost"):
        raise RepoError(f"{host!r} is not a host name")
    out["host"] = host = host.lower()
    if out["transport"] == "ssh" and not out["port"] and host in SSH_HOST:
        out["host"] = host = SSH_HOST[host]
    if out["port"] is not None and not 1 <= out["port"] <= 65535:
        raise RepoError("the port must be 1 to 65535")
    if out["transport"] == "ssh" and not USER_RE.match(out["user"]):
        raise RepoError(f"invalid SSH user {out['user']!r}")
    if out["transport"] == "https":
        out["url"] = f"https://{host}{':' + str(out['port']) if out['port'] else ''}/{out['path']}.git"
    elif out["transport"] == "ssh":
        out["url"] = _ssh_url(out, path, _plain(host, forge))
    out["forge"] = forge_of(host, forge if out["transport"] != "ssh-alias" else "github")
    if _plain(host, forge) and (out["path"].count("/") != 1 if out["forge"] == "gitea" else "/" not in out["path"]) or out["path"].startswith("~"):
        out["forge"] = "git"                    # what the host is called was a guess, and theirs are owner/repo
    if out["forge"] == "github" and host == "github.com" and out["path"].count("/") != 1:
        raise RepoError("a GitHub repository is owner/repo")
    web_host = WEB_HOST.get(host, host) if out["transport"] != "https" or not out["port"] else f"{host}:{out['port']}"
    out["web"] = f"https://{web_host}/{out['path']}"
    out["name"] = out["path"] if host == "github.com" else f"{WEB_HOST.get(host, host)}/{out['path']}"
    out["github"] = out["path"] if host == "github.com" else None     # the GitHub-only features key on this
    out["host_key"] = f"[{host}]:{out['port']}" if out["transport"] == "ssh" and out["port"] else host
    return out


def add_key_url(repo: dict) -> str | None:
    """Where the repository's owner adds a read-only deploy key."""
    w, f = repo["web"], repo["forge"]
    return {"github": f"{w}/settings/keys/new", "gitlab": f"{w}/-/settings/repository#js-deploy-keys-settings",
            "gitea": f"{w}/settings/keys", "bitbucket": f"{w}/admin/access-keys/"}.get(f)


def how_to_add(repo: dict) -> str:
    f = repo["forge"]
    where = {"github": "Settings > Deploy keys > Add deploy key, leave \"Allow write access\" off",
             "gitlab": "Settings > Repository > Deploy keys > Add new key, leave \"Grant write permissions\" off",
             "gitea": "Settings > Deploy Keys > Add Deploy Key, leave \"Enable Write Access\" off",
             "bitbucket": "Repository settings > Access keys > Add key (access keys are read-only)"}.get(f)
    return (f"In {FORGE_NAMES[f]}: {where}." if where else
            "Add it to the repository as a read-only deploy key (or to a user that can only read it). On a server with nothing but git and SSH: "
            f"a line in ~{repo.get('user') or 'git'}/.ssh/authorized_keys.")


# ------------------------------------------------------------------------------------------------ deploy keys
def key_dir(ctx) -> Path:
    return Path(str(ctx.p.get("deploy_key_dir") or "/etc/paas/keys/deploy"))


def key_path(ctx, app: str) -> Path:
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", app):
        raise RepoError(f"invalid app name {app!r}")
    return key_dir(ctx) / app


def _read_small(ctx, path: Path, limit: int = 1 << 20) -> str | None:
    """A file of the key directory, which the console broker writes: opened without following a link, at most
    `limit` bytes; None when it is not there or not a regular file."""
    with contextlib.suppress(OSError):
        fd = safefs.open_file(path, os.O_RDONLY, 0, {key_dir(ctx)})
        try:
            return os.read(fd, limit).decode(errors="replace")
        finally:
            os.close(fd)
    return None


def public_key(ctx, app: str) -> str | None:
    pub = _read_small(ctx, key_path(ctx, app).with_suffix(".pub"), 16384)
    return pub.strip() if pub is not None else None


def ensure_key(ctx, app: str, *, rotate: bool = False) -> dict:
    """The app's deploy key: made on first use (ed25519, no passphrase, 0400 root), or a new one with rotate. The
    private half never leaves this server; the public half is what the repository owner adds."""
    k = key_path(ctx, app)
    d = k.parent
    safefs.ensure_dir(d, 0o700)            # the broker's user manages the deploy keys too: 0770 with its ACL
    made = False
    if rotate or not (k.is_file() and not k.is_symlink()):
        import tempfile
        host = str(ctx.p.get("domain") or "server")
        # made in a directory of its own, then written into the key directory by safefs: the broker writes that
        # directory, and up to 0.23 a link it left at the key's name (between root's unlink and ssh-keygen) made
        # root write the key through it
        with tempfile.TemporaryDirectory(prefix="paas-deploy-key-") as tmp:
            t = Path(tmp) / "key"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"{PRODUCT['id']} deploy {app}@{host}",
                            "-f", str(t)], check=True, capture_output=True, timeout=30)
            safefs.write_atomic(k.with_suffix(".pub"), safefs.read_bytes(t.with_suffix(".pub")), {d}, mode=0o644)
            safefs.write_atomic(k, safefs.read_bytes(t), {d}, mode=0o400)
        ssh_may_read(ctx, k)
        made = True
    pub = public_key(ctx, app) or ""
    return {"app": app, "public_key": pub, "fingerprint": fingerprint(pub), "made": made}


def remove_key(ctx, app: str) -> bool:
    k = key_path(ctx, app)
    gone = k.exists()
    for f in (k, k.with_suffix(".pub")):
        f.unlink(missing_ok=True)
    return gone


def ssh_may_read(ctx, key: str | Path) -> None:
    """ssh ignores a private key that its user owns when anybody else has a permission on the file, and in the key directory
    Bridge's user has one: an ACL, whose mask stands where the group's permission is. Root's ssh left every app's key
    aside ("bad permissions"), Bridge's the ones it had made itself, and both were told that the repository did not accept
    the key. So a key is its user's alone, and that is Bridge's user: root may read it anyway, and ssh asks nothing
    about a file of somebody else's. What sets the ACLs again widens the mask again, so this is looked at before each use."""
    import stat
    if not str(key).startswith(str(key_dir(ctx)) + "/"):
        return
    try:
        fd = safefs.open_file(key, os.O_RDONLY, 0, {key_dir(ctx)})
    except OSError:
        return                                       # not there, or a link: ssh's own answer is the right one
    try:
        st, me = os.fstat(fd), os.geteuid()
        if st.st_uid != me or not stat.S_IMODE(st.st_mode) & 0o077 or st.st_nlink != 1:
            return
        import brokeraccess
        g, whose = brokeraccess.gid(), brokeraccess.uid()
        if me == 0 and None not in (g, whose) and brokeraccess.group_perm(fd, g):       # it can read the key already
            os.fchown(fd, whose, -1)
        os.fchmod(fd, 0o400)
    finally:
        os.close(fd)


def fingerprint(line: str) -> str:
    """`type base64 [comment]` -> SHA256:... as ssh-keygen -l prints it."""
    parts = (line or "").split()
    for i, p in enumerate(parts):
        if p in KEY_TYPES and i + 1 < len(parts):
            with contextlib.suppress(ValueError):
                raw = base64.b64decode(parts[i + 1], validate=True)
                return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
    return ""


# ------------------------------------------------------------------------------------------------ host keys
def known_hosts(ctx) -> Path:
    return key_dir(ctx) / "known_hosts"


KH_LINE = re.compile(r"[A-Za-z0-9.,:\[\]-]{1,300} (ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|"
                     r"sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]{4,4000}={0,2}")


def _entries(ctx) -> list[tuple[str, str]]:
    """known_hosts' entries: a host (or [host]:port), a key type and a key. The broker writes this file, so only lines
    of that shape count, and only they are written back."""
    out = []
    for line in (_read_small(ctx, known_hosts(ctx)) or "").splitlines():
        parts = line.split()
        if len(parts) >= 3 and KH_LINE.fullmatch(" ".join(parts[:3])):
            out.append((parts[0], f"{parts[1]} {parts[2]}"))
    return out


def trusted(ctx, host_key: str) -> list[str]:
    """The fingerprints this server accepts for a host ([host]:port for another port)."""
    return [fingerprint(k) for h, k in _entries(ctx) if host_key in h.split(",")]


def scan(host: str, port: int | None = None, timeout: int = 10) -> list[dict]:
    """The host's keys as it presents them now (ssh-keyscan): what an admin compares before trusting it."""
    p = subprocess.run(["ssh-keyscan", "-T", str(timeout), "-p", str(port or 22), "-t", "ed25519,ecdsa,rsa", "--",
                        host], capture_output=True, text=True, timeout=timeout + 15)
    keys = []
    for line in p.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and not line.startswith("#") and parts[1] in KEY_TYPES:
            keys.append({"type": parts[1], "key": f"{parts[1]} {parts[2]}", "fingerprint": fingerprint(line)})
    if not keys:
        raise RepoError(f"{host}:{port or 22} answered with no SSH host key"
                        + (f" ({'; '.join(dict.fromkeys(p.stderr.strip().splitlines()))[-200:]})" if p.stderr.strip() else ""))
    return keys


def _write(ctx, host_key: str, keys: list[str]) -> None:
    kh = known_hosts(ctx)
    safefs.ensure_dir(kh.parent, 0o700)
    keep = [f"{h} {k}" for h, k in _entries(ctx) if host_key not in h.split(",")]
    # safefs: the broker writes this directory, and up to 0.23 root wrote known_hosts.tmp by name, so a link the
    # broker left there got the lines it had put in known_hosts, wherever it pointed
    safefs.write_atomic(kh, "".join(f"{line}\n" for line in keep + [f"{host_key} {k}" for k in keys]),
                        {kh.parent}, mode=0o644)


def trust(ctx, host: str, port: int | None = None, fp: str | None = None, *, scanner=scan) -> dict:
    """Put a host's keys into this server's known_hosts. Built-in hosts need nothing; Codeberg's keys are kept when
    they match its published fingerprints; any other host needs the fingerprint an admin compared (fp)."""
    host = host.lower()
    if not HOST_RE.match(host):
        raise RepoError(f"{host!r} is not a host name")
    host_key = f"[{host}]:{port}" if port and port != 22 else host
    pinned = KNOWN.get(host) if host_key == host else None
    if pinned and pinned["keys"]:
        _write(ctx, host_key, pinned["keys"])
        return {"host": host_key, "fingerprints": pinned["fingerprints"], "how": "built in (published by the host)"}
    if fp is not None and not FP_RE.match(fp):
        raise RepoError("the fingerprint looks like SHA256: followed by 43 characters, as ssh-keygen -l prints it")
    keys = scanner(host, port)
    allowed = set(pinned["fingerprints"]) if pinned else {fp} if fp else set()
    if not allowed:
        raise RepoError(f"{host_key} is not a host this server knows. Compare its key with what the host's admin "
                        f"publishes, then trust it with that fingerprint: "
                        + "; ".join(f"{k['type']} {k['fingerprint']}" for k in keys), )
    match = [k for k in keys if k["fingerprint"] in allowed]
    if not match:
        raise RepoError(f"{host_key} presented " + ", ".join(k["fingerprint"] for k in keys)
                        + f", none of which is {' or '.join(sorted(allowed))}: not trusted. If the host's keys "
                          "changed, confirm the new fingerprint with its admin first")
    _write(ctx, host_key, [k["key"] for k in match])
    return {"host": host_key, "fingerprints": [k["fingerprint"] for k in match],
            "how": "published fingerprint" if pinned else "fingerprint confirmed by an admin"}


def ready(ctx, repo: dict) -> None:
    """Before git talks to an SSH host: its keys must be trusted. Built-in hosts are written on first use."""
    if repo["transport"] != "ssh" or trusted(ctx, repo["host_key"]):
        return
    if repo["host"] in KNOWN and not repo["port"]:
        trust(ctx, repo["host"])
        return
    raise RepoError(f"this server does not know {repo['host_key']}'s SSH key yet: an admin compares and trusts it "
                    f"first (pctl repo trust {repo['host']}{' --port ' + str(repo['port']) if repo['port'] else ''} "
                    f"--fingerprint SHA256:..., or Bridge > Launch)")


def git_ssh(ctx, key: str | Path) -> str:
    """The ssh command git runs for one app: its own key, this server's known_hosts, nothing from root's SSH config,
    no agent, no host key learnt on the way."""
    ssh_may_read(ctx, key)
    return shlex.join(["ssh", "-F", "/dev/null", "-i", str(key), "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                       "-o", f"UserKnownHostsFile={known_hosts(ctx)}", "-o", "GlobalKnownHostsFile=/dev/null",
                       "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "BatchMode=yes",
                       "-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=15"])


def explain(err: str, repo: dict | None = None) -> str:
    """git's own words, said as what to do."""
    e = err or ""
    if "UNPROTECTED PRIVATE KEY FILE" in e or "bad permissions" in e:
        return ("ssh on this server ignores the app's deploy key because of the file's permissions: "
                "pctl repo key APP --rotate makes a new one")
    if "Permission denied (publickey" in e or "Access denied" in e or "denied to deploy key" in e.lower():
        return ("the repository does not accept this server's deploy key yet: add it as a read-only deploy key"
                + (f" ({add_key_url(repo)})" if repo and add_key_url(repo) else ""))
    if "Host key verification failed" in e or "REMOTE HOST IDENTIFICATION HAS CHANGED" in e:
        return ("the host's SSH key is not the one this server trusts: if its admin confirms a new key, trust it "
                "again (pctl repo trust)")
    if "could not read Username" in e or "Authentication failed" in e or "terminal prompts disabled" in e:
        return ("the repository asks for a sign-in over https, so it is private (or does not exist): use its SSH "
                "address (git@host:owner/repo.git) with a deploy key")
    if "not found" in e.lower() or "does not appear to be a git repository" in e:
        return "the repository was not found: check the address, and that the deploy key was added to this repository"
    if "Could not resolve host" in e or "Name or service not known" in e:
        return "the host name does not resolve from this server"
    if "Connection timed out" in e or "Connection refused" in e or "timed out" in e:
        return "the host did not answer: check the address and port, and that this server may reach it"
    return e.strip()[-300:]


def _git_env(ctx, key: Path | None) -> dict:
    env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C",
           "GIT_ALLOW_PROTOCOL": "ssh" if key else "https"}
    if key:
        env["GIT_SSH_COMMAND"] = git_ssh(ctx, key)
    return env


def heads(ctx, repo: dict, app: str | None = None, timeout: int = 60) -> dict:
    """The default branch and the branches of a repository, read with ls-remote (the app's key over SSH)."""
    key = key_path(ctx, app) if repo["transport"] == "ssh" and app else None
    try:
        p = subprocess.run(["git", "-c", "protocol.allow=never", "-c", f"protocol.{'ssh' if key else 'https'}.allow=always",
                            "-c", "credential.helper=", "-c", "http.followRedirects=false", "ls-remote", "--symref", "--",
                            repo["url"], "HEAD", "refs/heads/*"], capture_output=True, text=True, timeout=timeout,
                           env=_git_env(ctx, key))
    except subprocess.TimeoutExpired as e:
        raise RepoError(f"{repo['host']} takes the question and does not answer: try again in a while") from e
    if p.returncode != 0:
        raise RepoError(explain(p.stderr, repo))
    default, branches = None, []
    for line in p.stdout.splitlines():
        if line.startswith("ref: refs/heads/") and line.endswith("\tHEAD"):
            default = line[len("ref: refs/heads/"):].split("\t")[0]
        elif "\trefs/heads/" in line:
            branches.append(line.split("\trefs/heads/", 1)[1])
    return {"default_branch": default, "branches": sorted(branches)[:200]}


def inspect(ctx, app: str, url: str, fingerprint_ok: str | None = None, *, scanner=scan) -> dict:
    """One step of connecting a repository, for Bridge > Launch and `pctl repo connect`: what is missing next.
    state "ok": readable (branches listed); "host": an unknown SSH host, its keys to compare (fingerprint_ok
    trusts the one an admin compared); "key": the deploy key to add, and where."""
    repo = parse(url)
    out = {"repo": {k: repo[k] for k in ("transport", "host", "port", "path", "forge", "web", "name", "url")},
           "forge_name": FORGE_NAMES[repo["forge"]]}
    if repo["transport"] == "ssh-alias":
        raise RepoError("an SSH alias names root's own SSH setup: give the repository's address instead")
    if repo["transport"] == "ssh":
        k = ensure_key(ctx, app)
        out["key"] = {"public_key": k["public_key"], "fingerprint": k["fingerprint"], "made": k["made"],
                      "add_url": add_key_url(repo), "how": how_to_add(repo)}
        if not trusted(ctx, repo["host_key"]):
            if repo["host"] in KNOWN and not repo["port"]:
                out["trusted"] = trust(ctx, repo["host"], scanner=scanner)
            elif fingerprint_ok:
                out["trusted"] = trust(ctx, repo["host"], repo["port"], fingerprint_ok, scanner=scanner)
            else:
                return {**out, "state": "host", "host_key": repo["host_key"],
                        "keys": scanner(repo["host"], repo["port"])}
    try:
        return {**out, "state": "ok", **heads(ctx, repo, app)}
    except RepoError as e:
        if repo["transport"] == "ssh":
            return {**out, "state": "key", "error": str(e)}
        raise
