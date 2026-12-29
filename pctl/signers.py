"""Who signed a commit of the state repository, and whether this server holds a signer's key where it should not."""
from __future__ import annotations

import base64
import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

import gittrust
import safefs

KEY_SEARCH = ("/etc/paas/keys", "/root/.poc", "/root/.ssh", "/home")
USER_HOMES = ("/home",)         # other users' homes: a signer's key found there is reported, never signed with
KEY_SCAN_MAX = 200_000          # directory entries one search base may cost a scan; a deeper tree is cut
SIGNER_FACTS = "cache/signer-facts.json"


def git(pctl, ctx, *args: str, check: bool = True, timeout: int = 300) -> subprocess.CompletedProcess:
    """git with a scrubbed environment: no symlinks materialised, no user/global config, no GPG keyring. For root,
    HOME and the empty keyring are below root's own git home: in the run tree the broker could fill the keyring."""
    if gittrust.sandboxed():
        home = ctx.run
    else:
        try:
            home = gittrust.ensure_home(ctx)
        except gittrust.GitTrustError as e:
            raise pctl.PctlError(str(e)) from e
    empty = home / "gnupg-empty"
    empty.mkdir(parents=True, exist_ok=True)
    os.chmod(empty, 0o700)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "GNUPGHOME": str(empty), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"}
    if ssh := gittrust.ssh_command(ctx):          # the state repository's own key and pinned host keys
        env["GIT_SSH_COMMAND"] = ssh
    base = ["git", "-c", "core.symlinks=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=always",
            "-c", "submodule.recurse=false", *gittrust.DURABLE, *gittrust.PATIENT]
    if gittrust.sandboxed():
        # the broker's user reads root's state repository (brokeraccess.repo_plan), which git calls another user's:
        # that one only, which the broker cannot write
        base += ["-c", f"safe.directory={ctx.repo}"]
    try:
        gittrust.check(ctx, args)
    except gittrust.GitTrustError as e:
        raise pctl.PctlError(str(e)) from e
    # from /: a git called without -C must not find the caller's directory's repository (under sudo the working
    # directory is the caller's; git's own ownership check refuses another user's, this does not rely on it)
    with gittrust.answered(str(ctx.p.get("repo_url") or ""), pctl.PctlError):
        return pctl.run(base + list(args), check=check, timeout=timeout, env=env, cwd="/")


def commit_signature(body: str) -> str | None:
    """The signature in a commit object's header (gpgsig, or gpgsig-sha256), not text anywhere in the commit."""
    head = body.split("\n\n", 1)[0].split("\n")
    sig: list[str] = []
    on = False
    for line in head:
        if line.startswith(("gpgsig ", "gpgsig-sha256 ")):
            on = True
            sig.append(line.split(" ", 1)[1])
        elif on and line.startswith(" "):
            sig.append(line[1:])
        else:
            on = False
    return "\n".join(sig) if sig else None


def ssh_signed_by_allowed(pctl, ctx, repo: Path, rev: str) -> str | None:
    """The allowed signer's principal if `rev` carries a valid SSH signature, else None. The signature header must be
    an SSH signature, git may only use ssh-keygen for it, and only ssh-keygen's own verdict naming a principal of
    allowed_signers counts: an exit code alone never does (a PGP-signed commit with the SSH marker in its
    message, checked against a keyring the broker filled, was "allowed signer" on 0.20)."""
    body = pctl.git(ctx, "-C", str(repo), "cat-file", "commit", rev, check=False).stdout
    sig = commit_signature(body)
    if not sig or not sig.startswith("-----BEGIN SSH SIGNATURE-----"):
        return None
    p = pctl.git(ctx, "-C", str(repo), "-c", "gpg.format=ssh", "-c", f"gpg.ssh.allowedSignersFile={ctx.p['allowed_signers']}",
            "-c", "gpg.ssh.program=ssh-keygen", "-c", "gpg.program=/bin/false", "-c", "gpg.openpgp.program=/bin/false",
            "-c", "gpg.x509.program=/bin/false", "verify-commit", "--raw", rev, check=False)
    if p.returncode != 0:
        return None
    m = re.search(r'Good "git" signature for (\S+) with ', p.stderr + p.stdout)
    return m.group(1) if m else None


def commit_trust(pctl, ctx, repo: Path, rev: str, last: str = "", depth: int = 0) -> dict:
    """Why `rev` may be applied, or why not. Two ways to be trusted:
    * signed: SSH-signed by a key in allowed_signers;
    * verified merge (opt-in, `accept_verified_merges`): a merge commit made by a forge such as GitHub,
      whose first parent is trusted (or is the last applied commit), whose second parent (the PR head)
      is signed, and whose tree is exactly `git merge-tree` of the two. The merger's own signature
      (GitHub web-flow GPG) is never needed: the content is proven, not the person who clicked merge."""
    who = ssh_signed_by_allowed(pctl, ctx, repo, rev)
    if who:
        return {"ok": True, "how": "signed", "signer": who, "commit": rev[:12]}
    if not ctx.p.get("accept_verified_merges"):
        return {"ok": False, "reason": "not SSH-signed by an allowed signer", "commit": rev[:12]}
    parents = pctl.git(ctx, "-C", str(repo), "rev-list", "--parents", "-n", "1", rev).stdout.split()[1:]
    if len(parents) != 2:
        return {"ok": False, "reason": "unsigned and not a two-parent merge (squash and rebase merges cannot be verified)",
                "commit": rev[:12]}
    p1, p2 = parents
    head = ssh_signed_by_allowed(pctl, ctx, repo, p2)
    if not head:
        return {"ok": False, "reason": f"merged branch head {p2[:12]} is not signed by an allowed signer", "commit": rev[:12]}
    if p1 != last:
        if depth >= 50:
            return {"ok": False, "reason": "merge chain too deep to verify", "commit": rev[:12]}
        base = commit_trust(pctl, ctx, repo, p1, last, depth + 1)
        if not base["ok"]:
            return {"ok": False, "reason": f"first parent {p1[:12]} is not trusted: {base['reason']}", "commit": rev[:12]}
    want = pctl.git(ctx, "-C", str(repo), "merge-tree", "--write-tree", p1, p2, check=False)
    got = pctl.git(ctx, "-C", str(repo), "rev-parse", f"{rev}^{{tree}}").stdout.strip()
    if want.returncode != 0 or want.stdout.split()[0] != got:
        return {"ok": False, "reason": "merge result differs from merge-tree of its parents (content was changed while merging)",
                "commit": rev[:12]}
    return {"ok": True, "how": "verified merge", "signer": head, "commit": rev[:12], "merged": p2[:12]}


KEY_TYPES = ("ssh-", "ecdsa-", "sk-")


def key_blob(data: bytes) -> str | None:
    """The key of an SSH public key file (`<type> <base64> [comment]`), or None when the file is not one: the base64
    must decode to a key of the type it names. Up to 0.24 the second word of any file named *.pub was taken for a key
    (and kept in the cache the console reads), whatever the file was."""
    parts = data.decode("ascii", "replace").split()
    if len(parts) < 2 or not parts[0].startswith(KEY_TYPES):
        return None
    try:
        raw = base64.b64decode(parts[1], validate=True)
    except ValueError:
        return None
    n = int.from_bytes(raw[:4], "big")
    return parts[1] if 0 < n <= 64 and raw[4:4 + n] == parts[0].encode() else None


def key_pairs(pctl, base: str) -> tuple[list[tuple[str, str]], bool]:
    """[(key, private key path)] below `base`, and whether the walk saw all of it. Each *.pub is a regular file
    reached from `base` without a link (its directories opened one by one, safefs) and holding a public key, beside
    a regular file of its own name, reached the same way. os.walk never descends into a linked directory, and a tree
    of more than KEY_SCAN_MAX entries is cut, not walked to its end (up to 0.24 every home under /home was
    globbed and each *.pub read by name, so a user's link there had root read a file of root's)."""
    root = Path(os.path.realpath(base))
    if not root.is_dir():
        return [], True
    found, seen = [], 0
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        seen += len(dirs) + len(files)
        if seen > KEY_SCAN_MAX:
            return found, False
        for f in files:
            if not f.endswith(".pub") or len(f) <= 4:
                continue
            pub = Path(dirpath) / f
            try:
                fd = safefs.open_read(pub, trees=(root,))
                try:
                    data = os.read(fd, 16385) if os.fstat(fd).st_size <= 16384 else b""
                finally:
                    os.close(fd)
                blob = key_blob(data)
                if blob is None:
                    continue
                os.close(safefs.open_read(pub.with_suffix(""), trees=(root,)))
            except OSError:
                continue
            found.append((blob, str(pub.with_suffix(""))))
    return found, True


def in_user_home(pctl, path: str | None) -> bool:
    """Whether a key path is in another user's home (USER_HOMES), where root reports a key but never signs with it."""
    p = Path(path) if path else None
    return bool(p) and any(Path(h) in p.parents or Path(os.path.realpath(h)) in p.parents for h in USER_HOMES)


def signer_key_facts(pctl, ctx) -> dict:
    """{public key blob: path of its private key} for keys whose PRIVATE half is on this host.
    Root-run, unsandboxed callers (CLI, audit timer) scan KEY_SEARCH and refresh a small cache;
    the sandboxed console (ProtectHome=yes, PAAS_SANDBOXED=1) only reads that cache, so it needs no
    access to /root at all. Only public facts are cached: key blob and file path, never key material."""
    cache = ctx.state / SIGNER_FACTS
    home_visible = any(os.path.exists(p) for p in ("/root/.bashrc", "/root/.profile"))   # False, not an error, where /root is closed
    blind = not home_visible and any(str(b).startswith("/root") for b in KEY_SEARCH)          # it would search /root, and cannot
    if os.environ.get("PAAS_SANDBOXED") == "1" or blind:
        # never conclude "no key" from a view that cannot see the key directories (review BR-04)
        data = pctl.read_json(cache, {}) or {}
        fresh = bool(data.get("complete")) and data.get("ts") and \
            (pctl.now() - dt.datetime.fromisoformat(data["ts"].replace("Z", "+00:00")).timestamp()) < 7200
        return {"keys": data.get("keys", {}) if fresh else {}, "checked": data.get("ts"),
                "source": "cache" if fresh else "unknown", "authorized_keys": data.get("authorized_keys") if fresh else None}
    on_host: dict[str, str] = {}
    complete = True
    for base in KEY_SEARCH:                    # root's own directories first: a key found there is the one kept
        pairs, whole = key_pairs(pctl, base)
        complete &= whole
        for blob, priv in pairs:
            on_host.setdefault(blob, priv)
    ak = sum(1 for l in (pctl.read_text(Path("/root/.ssh/authorized_keys")) or "").splitlines() if l.strip() and not l.startswith("#"))
    with contextlib.suppress(OSError):
        cache.parent.mkdir(parents=True, exist_ok=True)
        # an unfinished walk is not "no key": the console then shows the check as unknown (review BR-04)
        pctl.write_atomic(cache, json.dumps({"ts": pctl.iso(), "keys": on_host, "complete": complete, "authorized_keys": ak}))
    return {"keys": on_host, "checked": pctl.iso(), "source": "scan" if complete else "partial scan", "authorized_keys": ak}


def gitops_status(pctl, ctx) -> dict:
    """Where desired state comes from and who may sign it. Flags a signer whose PRIVATE key is on this
    host: then root here can sign desired state, and the signature check proves nothing."""
    url = str(ctx.p.get("repo_url") or "")
    kind = "not configured" if not url else "local path" if url.startswith("/") else "remote"
    host = re.sub(r"^[a-z+]+://", "", url).split("@")[-1].split("/")[0].split(":")[0] if kind == "remote" else ""
    facts = signer_key_facts(pctl, ctx)
    on_host = facts["keys"]
    signers = []
    with contextlib.suppress(OSError):
        for line in safefs.read_text(Path(ctx.p["allowed_signers"])).splitlines():
            parts = line.split()
            if not parts or line.startswith("#"):
                continue
            ki = next((i for i, x in enumerate(parts) if x.startswith(("ssh-", "ecdsa-", "sk-"))), None)
            if ki is None or ki + 1 >= len(parts):
                continue
            blob = parts[ki + 1]
            fp = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(blob + "==")).digest()).decode().rstrip("=")
            where = on_host.get(blob)
            # private_key_on_host: wherever on this host (the doctor and readiness report it); signing_key: only one
            # in root's own directories, the one root signs with (a user's home holds what that user put there)
            signers.append({"principal": parts[0], "type": parts[ki], "fingerprint": fp,
                            "private_key_on_host": where, "signing_key": None if in_user_home(pctl, where) else where})
    signer_check = {"checked": facts["checked"], "source": facts["source"], "authorized_keys": facts.get("authorized_keys")}
    last = pctl.read_json(ctx.state / "last_reconcile.json", {}) or {}
    return {"repo": {"kind": kind, "host": host, "branch": ctx.p.get("repo_branch"), "synthetic": kind == "local path"},
            "require_signed": bool(ctx.p["require_signed_commits"]), "accept_verified_merges": bool(ctx.p.get("accept_verified_merges")),
            "signers": signers, "signer_check": signer_check, "last_applied": (pctl.read_text(ctx.state / "last_commit") or "").strip()[:12] or None,
            "last_trust": pctl.read_json(ctx.state / "last_trust.json"), "reconcile_paused": "reconcile" in pctl.automation_paused(ctx),
            "last_reconcile": {k: last.get(k) for k in ("ts", "commit", "skipped")} | {"failed": len(f) if isinstance(f := last.get("failed"), list) else 0}}
