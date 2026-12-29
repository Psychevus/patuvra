"""Where root may run git.

git reads the config of the repository it works in, and that config names programs git runs: `core.fsmonitor`
(checkout, add, status), `core.alternateRefsCommand` (fetch and push, with an alternate object store),
`gpg.ssh.program` (verify-commit), `core.askPass` (a fetch asked for a password), and more. No command-line setting
switches the repository's config off. So a repository is only as trusted as whoever can write its `.git`.

The console broker (root, sandboxed) may write the state tree (/var/lib/paas), the run tree (/run/paas) and the build
tree (/var/lib/paas-build). Before 0.21 the desired-state repository (/var/lib/paas/repo), the build worker's source
caches (/var/lib/paas/autodeploy/src) and the temporary clones that commit desired state (/run/paas) all lay there,
and root's reconcile, build worker and autodeploy ran git in them: a broker that wrote one line into a config ran a
program as root outside every sandbox (reproduced: tests/realistic/git_trust_e2e.py).

Rules, enforced by `check()` before every git that root runs:
* root's repositories live below `git_home` (default /var/lib/paas-git, a sibling of the state tree the broker
  cannot write; `platform.git_dir` moves it);
* a repository path (-C, --git-dir, --work-tree, the target of clone/init) below a broker tree is refused;
* a local source or destination (clone, fetch, push, ls-remote) below a broker tree is refused: git runs
  upload-pack and receive-pack in that repository, with its config;
* temporary clones go to root's own temporary directory (`tmp_base()`), never the run tree.
Inside the broker's sandbox (PAAS_SANDBOXED=1) nothing is refused: there git can only reach what the broker could.
"""
from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
from pathlib import Path

VERBS_WITH_TARGET = ("clone", "init")
VERBS_WITH_SOURCE = ("clone", "fetch", "push", "ls-remote", "pull")
DURABLE = ("-c", "core.fsync=all")
"""git writes the objects of a small push or fetch without waiting for the disk (its default), so for half a minute after it
a power cut leaves files of length zero under names that a branch already points to: the repository is damaged for good, and
on a standalone server it is the only copy of what should run. Measured on ext4: seven seconds after three pushes, 12 of the
objects were empty (docs/threat-model.md, NEW-7)."""

PATIENT = ("-c", "http.lowSpeedLimit=1", "-c", "http.lowSpeedTime=60")
SSH_PATIENT = "-o ConnectTimeout=20 -o ServerAliveInterval=15 -o ServerAliveCountMax=3"
"""A server that answers and then falls silent: git waits for it without an end, and so does the helper it leaves behind when
it is stopped. With these both end by themselves (R14-70); for one that never answered at all curl's own limit holds, 300
seconds, which nothing here waits for."""

DAMAGE = re.compile(r"is empty|corrupt|bad object|bad tree object|unable to (?:read|mmap|unpack)|loose object|missing (?:blob|tree|commit)"
                    r"|not a git repository|bad signature|index file|cannot lock ref|local refs could not be updated|reference broken|unknown index entry format", re.I)
"""What git says when a repository on this server is not whole."""

REFUSED = "refused-commit.json"                # root's own record below its git home; a copy in the state tree for Bridge


def lock_files(top: Path) -> list[Path]:
    """Git's lock files in the git directory `top` (no ref and no object can have such a name). Git takes each for a git that is
    at work: one that was killed, or that lost its power, has everything after it refused until somebody deletes the file."""
    return [*top.glob("*.lock"), *(top / "objects").glob("*.lock"),
            *(f for d in ("refs", "logs", "objects/info", "objects/pack") for f in (top / d).rglob("*.lock"))]


class GitTrustError(Exception):
    pass


@contextlib.contextmanager
def answered(url: str, error: type[Exception]):
    """What git was asked of the repository at `url` ended in its time, or `error` says whose answer did not come. Up to 0.25
    this was a traceback, five minutes into a pass that did nothing else."""
    try:
        yield
    except subprocess.TimeoutExpired as e:
        m = re.match(r"(?:[a-z+]+://)?(?:[^/@]*@)?([^/:]+)", url)              # never the address as it is: it may hold a password
        host = m[1] if m else "the disk"
        verb = next((w for w in e.cmd if w in (*VERBS_WITH_SOURCE, "init")), "git")
        raise error(f"git {verb}: {host} did not answer within {e.timeout:.0f} seconds") from e


def sandboxed() -> bool:
    return os.environ.get("PAAS_SANDBOXED") == "1"


def ssh_command(ctx) -> str | None:
    """How git reaches the state repository over SSH: with the server's own deploy key and pinned host keys. The units say so in
    their environment; a command typed by a person has none, because sudo clears it, and up to 0.25 `sudo pctl reconcile` could
    not read a private state repository that the timer read a minute later. The same key now, when there is one."""
    said = os.environ.get("GIT_SSH_COMMAND")
    if said and said.startswith("ssh ") and "ConnectTimeout" not in said:
        said = f"{said} {SSH_PATIENT}"
    if said or sandboxed():
        return said
    etc = Path(getattr(ctx, "etc_dir", None) or "/etc/paas")
    key = etc / "keys" / "deploy_key"
    if not key.is_file():
        return None
    return f"ssh -i {key} -o IdentitiesOnly=yes -o UserKnownHostsFile={etc}/ssh_known_hosts -o StrictHostKeyChecking=yes {SSH_PATIENT}"


def broker_trees(ctx) -> list[Path]:
    """The trees the console broker may write, as this context names them."""
    out = []
    for name in ("state", "run", "build_root"):
        v = getattr(ctx, name, None)
        if v:
            out.append(Path(os.path.abspath(v)))
    return out


def git_home(ctx) -> Path:
    """Root's own repositories: platform.git_dir, else beside the state tree (/var/lib/paas -> /var/lib/paas-git)."""
    v = getattr(ctx, "git_home", None)
    if v:
        return Path(v)
    return Path(str(getattr(ctx, "state")).rstrip("/") + "-git")


def inside(path, trees: list[Path]) -> Path | None:
    """The broker tree that holds `path`, or None."""
    p = Path(os.path.abspath(path))
    for t in trees:
        if p == t or t in p.parents:
            return t
    return None


def _local(arg: str) -> str | None:
    if arg.startswith("file://"):
        return arg[len("file://"):]
    return arg if arg.startswith("/") else None


def verb_of(args: list[str]) -> tuple[str | None, int]:
    """git's subcommand and its index, skipping global options and their values."""
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a, i
    return None, -1


def check(ctx, args) -> None:
    """Raise GitTrustError when root would run git in, or against, a repository the broker can write."""
    if sandboxed():
        return
    trees = broker_trees(ctx)
    if not trees:
        return
    a = [str(x) for x in args]
    verb, at = verb_of(a)
    where: list[tuple[str, str]] = []
    head = a[:at] if at >= 0 else a
    for i, x in enumerate(head):
        if x in ("-C", "--git-dir", "--work-tree") and i + 1 < len(head):
            where.append(("repository", head[i + 1]))
        elif x.startswith(("--git-dir=", "--work-tree=")):
            where.append(("repository", x.split("=", 1)[1]))
    rest = a[at + 1:] if at >= 0 else []
    if verb in VERBS_WITH_TARGET and rest and not rest[-1].startswith("-"):
        where.append(("repository", rest[-1]))
    if verb in VERBS_WITH_SOURCE:
        for x in rest:
            loc = _local(x)
            if loc and not x.startswith("-"):
                where.append(("source", loc))
    for kind, w in where:
        tree = inside(w, trees)
        if tree is not None:
            raise GitTrustError(
                f"refusing to run git as root with {'a repository' if kind == 'repository' else 'a local remote'} "
                f"in {w}: the console broker can write {tree}, and git runs programs that a repository's own config "
                f"names (R8-11). Root's repositories live in {git_home(ctx)}")


def tmp_base(ctx) -> str | None:
    """Where a temporary clone goes: inside the broker's sandbox its own run tree; for root, root's own /tmp
    (mkdtemp makes it 0700; the broker has a private /tmp and cannot see it)."""
    run = getattr(ctx, "run", None)
    if sandboxed() and run is not None and Path(run).is_dir():
        return str(run)
    return None


def src_cache(ctx, app: str) -> Path:
    """An app's source cache (a bare repository): root's below git_home, the broker's own below its state tree
    (Bridge's recipe view fetches there; root never uses it)."""
    if sandboxed():
        return Path(getattr(ctx, "state")) / "autodeploy" / "src" / f"{app}.git"
    return git_home(ctx) / "src" / f"{app}.git"


def ensure_home(ctx) -> Path:
    """git_home exists, belongs to root, is no link and nobody else may write it."""
    home = git_home(ctx)
    if sandboxed():
        return home
    if inside(home, broker_trees(ctx)) is not None:
        raise GitTrustError(f"platform.git_dir {home} lies in a tree the console broker can write")
    home.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = os.lstat(home)
    import stat as _stat
    if _stat.S_ISLNK(st.st_mode) or not _stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
        raise GitTrustError(f"{home} is not a directory of this user")
    if st.st_mode & 0o022:
        os.chmod(home, 0o700)
    return home


def take_history(p, ctx, said: Path) -> None:
    """From here on the desired state is the one of the server whose place this one takes (hostrestore.py, standby.py), and `said`
    is where it wrote down the commit it had applied. This machine may have had a state repository of its own, its first setup makes one, and no
    commit of the other's descends from what was applied of that. Up to 0.26 each was refused as a rewritten history: no change
    reached the apps any more, and the doctor offered to destroy them, as Git did not seem to ask for them."""
    was, home = p.read_text(said), ensure_home(ctx)
    shutil.rmtree(ctx.repo, ignore_errors=True)                  # a clone: the next pass makes it anew
    for x in ("last_commit", REFUSED):
        (home / x).unlink(missing_ok=True)
    if re.fullmatch(r"[0-9a-f]{40}\s*", was or ""):
        p.write_atomic(home / "last_commit", was.strip() + " adopted\n")          # a floor, no proof: its signature is checked once
