"""Where root may run git (Review #8, R8-11).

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

import os
from pathlib import Path

VERBS_WITH_TARGET = ("clone", "init")
VERBS_WITH_SOURCE = ("clone", "fetch", "push", "ls-remote", "pull")


class GitTrustError(Exception):
    pass


def sandboxed() -> bool:
    return os.environ.get("PAAS_SANDBOXED") == "1"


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
