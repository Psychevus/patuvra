"""Desired state: from the state repository to what one reconcile pass does.

    sync_repo(p, ctx)        fetch, check (signature, history, no links), check out; the commit that is applied
    reconcile(p, ctx)        one pass over every environment Git names
    findings(p, ctx)         what is wrong between the repository and this server, by its cause

What the reassessment of 0.25.0 changed here:
* `platform.repo_url` is what is fetched, on every pass. Until 0.25 the clone kept the address it was made with, so after
  the documented move of the repository Bridge wrote to the new one and reconcile followed the old one.
* A checkout that stops half way (a full disk) leaves a mark; nothing is read from the work tree until it is whole again. It
  was read before: an app could be deployed from a mixture of two commits.
* A commit that is refused is told once, not on every pass, and the doctor names it. A failure is told by whoever saw
  it: a health check that failed is not also "the desired state cannot be read".
* The pass fails (exit 1) for what is new, not for what an earlier pass already told: one rejected release kept the whole
  job "failed" for as long as it stayed in Git, and a real failure looked the same.
* A request for approval ends with the wish for its release.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import time
import tomllib
from pathlib import Path

import clock
import fetching
import gittrust
import issues  # noqa: E402
import knownkeys
import safefs

UNFINISHED = "paas-checkout-unfinished"        # below .git: a checkout began and nobody saw it end
REFUSED = gittrust.REFUSED


# ------------------------------------------------------------------------------------------- the work tree is whole
READERS_WAIT, WRITER_WAITS = 30, 10            # seconds: for a checkout to end; for those who read at this moment


@contextlib.contextmanager
def hold(repo: Path, how: int, wait: float):
    """The lock on the work tree: who writes it holds it alone from before the mark until the mark is gone, who reads it shares it.
    The kernel ends it with its process, so a mark that nobody holds was left by a checkout that is over. Yields whether it was got."""
    try:
        fd = os.open(repo / ".git", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:                                # no clone, or not for this reader to open: the mark alone says it
        yield True
        return
    try:
        end, got = time.monotonic() + wait, False
        while not got:
            try:
                fcntl.flock(fd, how | fcntl.LOCK_NB)
                got = True
            except BlockingIOError:
                if time.monotonic() >= end:
                    break
                time.sleep(0.005)
        yield got
    finally:
        os.close(fd)


def _mark(repo: Path) -> str | None:
    try:
        return (safefs.read_text(repo / ".git" / UNFINISHED).split() or ["?"])[0]
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError):
        return "?"


def unfinished(repo: Path) -> str | None:
    """The commit a checkout was cut off at, or None when the work tree is whole or being written at this moment."""
    if _mark(repo) is None:
        return None
    with hold(repo, fcntl.LOCK_SH, 0) as still:
        return _mark(repo) if still else None


@contextlib.contextmanager
def reading(p, repo: Path):
    """Everything that reads an app's files from the repository does it in here (pctl.load_paas, list_apps): they stay as they are
    until its end. A checkout that is at work is waited for. Until R14-365 it counted as one that was cut off: whoever asked in
    the half second after a push was told of a full disk."""
    with hold(repo, fcntl.LOCK_SH, READERS_WAIT) as still:
        cut = _mark(repo)
        if cut and still:
            raise p.PctlError(f"the files of the state repository are half written (a checkout of {cut[:12]} was cut off): "
                              "nothing is read from them", hint="free disk space, then: pctl reconcile")
        if cut:
            raise p.PctlError(f"the files of the state repository are still being written after {READERS_WAIT} seconds (commit {cut[:12]}): "
                              "nothing is read from them until that is done", hint="wait a moment, then ask again")
        yield


def _stamps(p, repo: Path, app: str) -> list:
    """What says that an app's files are still those that were read: Git writes a file anew and never into the old one."""
    d = repo / "apps" / app
    with reading(p, repo), contextlib.suppress(OSError):
        return [(f.name, s.st_ino, s.st_size, s.st_mtime_ns) for at in (d, d / "previews") if at.is_dir() for f in sorted(at.iterdir()) for s in (f.lstat(),)]
    return []


def of_one_commit(p, repo: Path, app: str, made):
    """What `made()` says of an app's files, all of them from one commit. The Compose file takes its parser a second, too long to keep
    a checkout waiting for: a commit that arrived in that second gave the settings of one and the services of the other (`pctl explain`)."""
    for last in (False, False, True):
        was = _stamps(p, repo, app)
        try:
            out = made()
        except p.PctlError:
            if last or _stamps(p, repo, app) == was:
                raise
            continue
        if last or _stamps(p, repo, app) == was:
            return out


def there(p, ctx, app: str, name: str = "paas.toml") -> bool:
    """Has the state repository this file of the app? Git takes a file away before it writes the new one: whoever looks in between saw no app."""
    f = ctx.repo / "apps" / app / name
    try:
        with reading(p, ctx.repo):
            return f.is_file()
    except p.PctlError:                            # half written, and it stays so: what is there is what can be said
        return f.is_file()


def copied(p, ctx, app: str, repo: Path) -> None:
    """The app's files as they are in Git now, into a scratch repository, where a change is tried out."""
    src, dst = ctx.repo / "apps" / app, repo / "apps" / app
    dst.mkdir(parents=True)
    with reading(p, ctx.repo):
        for f in src.iterdir():
            if f.is_symlink():
                continue
            if f.is_file():
                shutil.copyfile(f, dst / f.name)
            elif f.is_dir() and f.name == "previews":
                shutil.copytree(f, dst / f.name, symlinks=True)


def table(p, path: Path, who: str) -> dict:
    """A TOML file of the state repository, or platform.toml. Those who read an app's files expect a PctlError for one that is of no use, and go
    on with the other apps: a table written twice in one app's paas.toml was a TOMLDecodeError instead, `pctl explain` ended in
    a traceback and Bridge's Deployments page answered 500 for every app."""
    try:
        return tomllib.loads(safefs.read_text(path))
    except UnicodeDecodeError as e:
        why = f"is not UTF-8 text (byte {e.start})"
    except ValueError as e:                        # tomllib says the line and the column
        why = f"is not valid TOML: {e}"
    except RecursionError:
        why = "is nested too deeply"
    except OSError as e:
        why = f"cannot be read: {e.strerror or e}"
    raise p.PctlError(f"{who}: {path.name} {why}")


def settings(p, path: Path) -> dict:
    """platform.toml. The address the shipped file has as an example is no state repository: every pass asked GitHub for it."""
    conf = table(p, path, str(path.parent))
    plat = conf.get("platform")
    if isinstance(plat, dict) and knownkeys.EXAMPLE.search(str(plat.get("repo_url") or "")):
        plat["repo_url"] = ""
    return conf


LOCKS_AT_ONCE = ("index.lock", "HEAD.lock")    # only a checkout takes them, and only this module makes one
STALE_LOCK = 900                               # the others: git's own housekeeping may still run beside a pass


def clear_locks(p, repo: Path) -> list[str]:
    """Lock files a git left that was killed or lost its power: it is refused on every pass and for ever, until a person deletes
    the file it names. In the clone the caller holds the deploy lock, under which every git that writes it runs. Into the state
    repository itself, where that one is on this server, anybody may push at any moment: what is older than this start of the
    server has no owner (up to 0.26 a power cut during a push had every later push refused), the rest gets its time."""
    clone = (repo / ".git").is_dir()
    top, gone = repo / ".git" if clone else repo, []
    alive = min(STALE_LOCK, clock.boot().get("up", STALE_LOCK))
    if top.lstat().st_uid != os.geteuid():         # somebody else's repository: git itself does not work in it as root
        return gone
    for f in gittrust.lock_files(top):
        with contextlib.suppress(FileNotFoundError):
            if clone and f.name in LOCKS_AT_ONCE and f.parent == top or not clock.within(f.lstat().st_mtime, alive, p.now()):
                f.unlink()
                gone.append(str(f.relative_to(top)))
    if gone:
        p.log("warn", "lock files of a git that was cut off were removed", repo=str(repo), files=gone[:5])
    return gone


def state_locks(p, ctx) -> None:
    """Of the state repository itself, where that one is on this server: before each pass, and once the server is up, so that
    the first push after a power cut is taken."""
    repo = Path(str(ctx.p.get("repo_url") or ""))
    if repo.is_absolute() and (repo / "HEAD").exists():
        clear_locks(p, repo)


def _checkout(p, ctx, repo: Path, target: str, last: str) -> None:
    """The work tree at `target`, or as it was at `last`, or marked as neither."""
    with hold(repo, fcntl.LOCK_EX, WRITER_WAITS) as alone:
        if not alone:                              # a reader that was stopped half way must not keep every later commit out
            p.log("warn", "somebody has been reading the work tree for long; it is written all the same", repo=str(repo))
        _write(p, ctx, repo, target, last)


def _write(p, ctx, repo: Path, target: str, last: str) -> None:
    mark = repo / ".git" / UNFINISHED
    if mark.exists():                              # what a cut-off git left in the index is not worth reading
        (repo / ".git" / "index").unlink(missing_ok=True)
    p.write_atomic(mark, target + "\n")            # it cannot be written: nothing was touched

    def put(rev: str) -> None:
        p.git(ctx, "-C", str(repo), "checkout", "--quiet", "--force", "--detach", rev)
        p.git(ctx, "-C", str(repo), "clean", "-fdxq")
        left = p.git(ctx, "-C", str(repo), "status", "--porcelain", "--untracked-files=all").stdout.strip()
        if left:
            raise p.PctlError(f"the work tree differs from {rev[:12]} after its checkout: {left.splitlines()[0][:120]}")
    try:
        put(target)
    except Exception as e:
        # git may have moved HEAD already, and a truncated file can carry a time that makes git take it for good
        if last:
            with contextlib.suppress(OSError, p.PctlError):
                clear_locks(p, repo)
                (repo / ".git" / "index").unlink(missing_ok=True)
                put(last)
                mark.unlink()
        raise p.PctlError(f"commit {target[:12]} could not be written to {repo}: {str(e)[-300:]}",
                          hint="df -h: is the disk full?") from e
    mark.unlink()


def _at(p, ctx, repo: Path, target: str) -> bool:
    """Whether the work tree is exactly `target` already; an index that cannot be read says no."""
    if unfinished(repo):
        return False
    st = p.git(ctx, "-C", str(repo), "status", "--porcelain", "--untracked-files=all", check=False)
    head = p.git(ctx, "-C", str(repo), "rev-parse", "HEAD", check=False).stdout.strip()
    if st.returncode:
        (repo / ".git" / "index").unlink(missing_ok=True)          # cut short by a power loss: git makes a new one
    return st.returncode == 0 and not st.stdout.strip() and head == target


# ------------------------------------------------------------------------------------------------- fetch and check
def _own(ctx) -> Path:
    return ctx.state / REFUSED if gittrust.sandboxed() else ctx.git_home / REFUSED


def refused(p, ctx) -> dict | None:
    d = p.read_json(_own(ctx), None)
    return d if isinstance(d, dict) and d.get("commit") else None


def _refuse(p, ctx, commit: str, stage: str, why: str, **kv):
    """Tell it once for this commit and reason; the record stays until another commit is applied."""
    was = refused(p, ctx)
    if not was or (was.get("commit"), was.get("why")) != (commit, why):
        rec = {"commit": commit, "stage": stage, "why": why[:600], "ts": p.iso()}
        for f in {_own(ctx), ctx.state / REFUSED}:
            p.write_atomic(f, json.dumps(rec))
        ctx.event("deploy.failed", stage=stage, commit=commit[:12], reason=why[:400], **kv)
    raise p.PctlError(why)


def _follow(p, ctx, repo: Path, url: str, branch: str) -> bool:
    """Make the clone fetch from platform.repo_url; True when that is another address than before. Whether the new
    repository continues this server's history is judged by the caller, before anything of it is applied."""
    have = p.git(ctx, "-C", str(repo), "remote", "get-url", "origin", check=False).stdout.strip()
    if have == url:
        return False
    p.git(ctx, "-C", str(repo), "remote", "set-url", "origin", url) if have else \
        p.git(ctx, "-C", str(repo), "remote", "add", "origin", url)
    ctx.event("repo.moved", was=re.sub(r"//[^/@]*@", "//", have) or None, now=re.sub(r"//[^/@]*@", "//", url), branch=branch)
    return True


def own_files(repo: Path) -> int:
    """Until 0.26 the clone of a repository on this server shared its object files (git clone makes hard links): what emptied
    one emptied both, and the runbook's second copy was none. Each shared file becomes the clone's own."""
    n = 0
    for f in (repo / ".git" / "objects").rglob("*"):
        st = f.lstat()
        if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
            tmp = f.with_name(f.name + ".own")
            shutil.copy(f, tmp)
            os.replace(tmp, f)
            n += 1
    return n


def damaged(p, ctx, repo: Path) -> str | None:
    """What git says about a repository on this server that is not whole; None when it is, or when git could not look."""
    r = p.git(ctx, "-C", str(repo), "fsck", "--connectivity-only", "--no-dangling", "--no-progress", check=False, timeout=900)
    return ((r.stderr or r.stdout).strip().splitlines() or [f"git fsck: exit {r.returncode}"])[0][:200] if r.returncode else None


ASK = 45                                       # seconds for the state repository's server to say what its branch is


def look(p, ctx) -> None:
    """Ask a state repository that is not on this server for its head, before the platform's lock is taken; sync_repo takes the
    answer from here. Up to 0.25 the pass asked while it held the lock: with a Git server that took the connection and never
    answered it kept it for five minutes of every five, and `pctl rollback` waited behind it."""
    url = str(ctx.p.get("repo_url") or "")
    if not url or os.path.isabs(url):
        return
    try:
        out = p.git(ctx, "ls-remote", "--", url, f"refs/heads/{ctx.p['repo_branch']}", timeout=ASK).stdout.split()
        ctx.looked = out[0] if out else ""
    except p.PctlError as e:
        ctx.looked = e


def newest(p, ctx) -> str:
    """For a person's own deploy: Git's newest commit is taken first, as a pass of reconcile would. The words for them when that
    could not be ("" otherwise): then it goes by the commit that was read last. look() goes before the platform's lock."""
    try:
        p.sync_repo(ctx)
        return ""
    except p.PctlError as e:
        why = " ".join(p.redact(str(e)).split())[:240]
        return f"Git's newest commit was not taken ({why}); this goes by {_read_last(p, ctx) or 'what was read before'}"


def plan(p, ctx, app: str | None, env: str | None, by_hand: bool = False) -> dict:
    """What the commit that was read last asks for, with a note when Git has one that this server has not read yet."""
    out = p.cmd_plan_data(ctx, app, env, by_hand)
    why = unread(p, ctx)
    return {**out, "note": why} if why else out


def unread(p, ctx) -> str:
    """Why what was read last is not what Git has; "" when it is."""
    url, last, no = str(ctx.p.get("repo_url") or ""), _read_last(p, ctx), refused(p, ctx)
    if not url and not (ctx.repo / "apps").is_dir():
        return "there is no state repository yet (pctl guide)"
    if not url or not (last or no):
        return ""
    at = f"this is commit {last}" if last else "no commit was taken yet"
    head = ""
    with contextlib.suppress(p.PctlError):
        head = (p.git(ctx, "ls-remote", "--", url, f"refs/heads/{ctx.p['repo_branch']}", timeout=ASK).stdout.split() or [""])[0]
    if no and head in ("", no["commit"]):
        return f"{at}; {no.get('why') or 'the next one is refused'}. Nothing newer is taken until that is put right (pctl doctor)"
    if not head:
        return f"{at}; the state repository did not say whether it has a newer one"
    return "" if last and head.startswith(last) else (f"{at}; Git has {head[:12]}, which this server has not read yet: "
                                                      "the next reconcile reads it, and so does `pctl deploy`")


def absent(p, ctx, what: str, hint: str = "") -> Exception:
    """The answer about something that is not in Git: whoever has just pushed it, or pushed a commit that is refused, is told so."""
    why = unread(p, ctx)
    return p.PctlError(f"{what} in what this server has read of Git: {why}" if why else f"{what} in Git", hint=hint)


def _read_last(p, ctx) -> str:
    return (p.read_text(ctx.state / "last_commit") or "").strip()[:12]


def sync_repo(p, ctx) -> str:
    """The commit that is applied. The clone is a copy: one that a power cut or a bad disk damaged is set aside and made again
    (until 0.25 every pass failed with git's own words until a person deleted it). The repository it is a copy of is not:
    where that one is on this server and damaged, say so and what to do."""
    try:
        return _sync(p, ctx)
    except p.PctlError as e:
        repo, url = ctx.repo, str(ctx.p["repo_url"] or "")
        if not gittrust.DAMAGE.search(str(e)):
            raise
        if os.path.isabs(url) and (Path(url) / "HEAD").exists() and (why := damaged(p, ctx, Path(url))):
            raise p.PctlError(f"the state repository {url} is damaged ({why}): what runs goes on, nothing new is deployed",
                              hint="docs/runbooks/troubleshooting.md, \"The state repository is damaged\"") from e
        why = damaged(p, ctx, repo) if (repo / ".git").exists() else None
        if not why:
            raise
        aside = repo.with_name(repo.name + ".damaged")
        shutil.rmtree(aside, ignore_errors=True)
        os.rename(repo, aside)
        ctx.event("repo.recloned", why=why, kept=str(aside))
        return _sync(p, ctx)


def _sync(p, ctx) -> str:
    url, branch, repo = ctx.p["repo_url"], ctx.p["repo_branch"], ctx.repo
    if not url:
        raise p.PctlError("no state repository yet (platform.repo_url is not set)", hint="pctl guide")
    if not os.path.isabs(url) and not hasattr(ctx, "looked"):
        look(p, ctx)
    looked = ctx.__dict__.pop("looked", None)                  # an answer is good for one pass
    if isinstance(looked, p.PctlError):
        raise looked
    if not (repo / ".git").exists():
        if repo.parent == ctx.git_home or ctx.git_home in repo.parents:
            try:
                gittrust.ensure_home(ctx)
            except gittrust.GitTrustError as e:
                raise p.PctlError(str(e)) from e
        repo.parent.mkdir(parents=True, exist_ok=True)
        # cloned into a directory that already carries the broker's read entry, which everything git writes below
        # inherits (Bridge reads the repository: brokeraccess.repo_plan; git clone takes an existing empty directory)
        import brokeraccess
        with contextlib.suppress(FileExistsError):
            os.mkdir(repo, 0o700)
        brokeraccess.ensure_root(repo, how="r")
        # no hard links: from a repository on this server the clone is a second copy, not other names of the same files
        p.git(ctx, "clone", "--quiet", "--no-hardlinks", "--no-checkout", "--branch", branch, url, str(repo))
    clear_locks(p, repo)
    _follow(p, ctx, repo, url, branch)
    if os.path.isabs(url):                         # the state repository is on this server: its pushes reach the disk
        import standalone
        state_locks(p, ctx)
        import brokeraccess
        standalone.durable(p, ctx, Path(url), first=lambda: own_files(repo) and brokeraccess.repositories(ctx))
    if not looked or looked != p.git(ctx, "-C", str(repo), "rev-parse", "-q", "--verify", f"origin/{branch}", check=False).stdout.strip():
        p.git(ctx, "-C", str(repo), "fetch", "--quiet", "origin", branch)
    target = p.git(ctx, "-C", str(repo), "rev-parse", f"origin/{branch}").stdout.strip()
    # the commit root last applied is root's own record (the state tree's copy is only for readers): a broker
    # that wrote the state copy could mark an unsigned head "already applied" or lower the fast-forward floor
    last_file = p.applied_floor(ctx)
    rec0 = (safefs.read_text(last_file) if last_file.exists() else "").split()
    last, adopted = (rec0[0] if rec0 else ""), "adopted" in rec0[1:]
    if ctx.p["require_signed_commits"]:
        # SSH signatures only: GPG would consult a keyring we do not control
        tr = (p.commit_trust(ctx, repo, target, "" if adopted else last) if target != last or adopted
              else {"ok": True, "how": "already applied"})
        if not tr["ok"]:
            _refuse(p, ctx, target, "signature", f"commit {target[:12]} refused: {tr['reason']}")
        if tr["how"] != "already applied":
            p.write_atomic(ctx.state / "last_trust.json", json.dumps({**tr, "ts": p.iso()}))   # for readers only
    # symlinks and submodules are never part of desired state
    tree = p.git(ctx, "-C", str(repo), "ls-tree", "-r", "--full-tree", target).stdout
    bad = [line.split("\t", 1)[-1] for line in tree.splitlines() if line.startswith(("120000", "160000"))]
    if bad:
        _refuse(p, ctx, target, "repo", f"commit {target[:12]} contains symlinks or submodules ({', '.join(bad[:3])}); refusing")
    # monotonic history: a force-push back to an older (signed) commit - e.g. a
    # vulnerable digest or a reverted secret rotation - is refused unless explicitly allowed
    if last and last != target and not ctx.p.get("allow_non_fast_forward"):
        anc = p.git(ctx, "-C", str(repo), "merge-base", "--is-ancestor", last, target, check=False)
        if anc.returncode != 0:
            _refuse(p, ctx, target, "history", f"commit {target[:12]} does not descend from last applied {last[:12]} "
                    f"(force-push, or repo_url names a repository without this server's history?); refusing", last=last[:12])
    if not _at(p, ctx, repo, target):
        _checkout(p, ctx, repo, target, last)
    p.write_atomic(last_file, target + "\n")
    if last_file != ctx.state / "last_commit":
        p.write_atomic(ctx.state / "last_commit", target + "\n")       # the copy Bridge and Doctor read
    for f in {_own(ctx), ctx.state / REFUSED}:
        f.unlink(missing_ok=True)
    return target


# ------------------------------------------------------------------------------------------------------- one pass
def withdraw(p, ctx, app: str, env: str, wants: str) -> None:
    """A request for approval is for the release Git asks for. When that is another one, the question is over: it
    stayed until 0.25, `pctl approve` answered "approved" and nothing was deployed."""
    f = ctx.env_dir(app, env) / "pending.json"
    asked = (p.read_json(f, {}) or {}).get("release") if f.exists() else None
    if asked and asked != wants:
        f.unlink(missing_ok=True)
        if p.RID_RE.match(str(asked)):
            (ctx.env_dir(app, env) / "approvals" / asked).unlink(missing_ok=True)
        ctx.event("deploy.approval_withdrawn", app=app, env=env, release=asked, wants=wants)


def cannot_build(p, ctx, app: str, env: str, commit: str | None, e: Exception) -> None:
    """A target whose desired state cannot even be built (invalid compose, bad paas.toml) never reaches
    deploy(), so nothing recorded it: the timer failed silently. Record it once per commit and error."""
    err = re.sub(r"/run/paas-(?:sandbox|parse)/tmp\w+/", "", p.redact(str(e)))[-400:]     # same error, same text: no repeat event
    mark = ctx.env_dir(app, env) / "desired-state-failed"
    key = hashlib.sha256(f"{commit}|{err}".encode()).hexdigest()
    with contextlib.suppress(OSError, UnicodeDecodeError):
        if mark.exists() and safefs.read_text(mark).split("\n", 1)[0] == key:
            return
        mark.parent.mkdir(parents=True, exist_ok=True)
        p.write_atomic(mark, f"{key}\n{json.dumps({'ts': p.iso(), 'commit': commit, 'error': err})}\n")
    ctx.event("deploy.failed", app=app, env=env, stage="desired-state", commit=(commit or "")[:12], error=err,
              hint="the running release is unchanged; fix the files in Git and push")


class _Run:
    """What one reconcile keeps from pass to pass."""
    def __init__(self, p, ctx, retry_failed: bool, turn):
        self.turn = turn
        self.ahead = fetching.Ahead(p, turn) if turn is not None else None
        self.told = _told(p, ctx)                 # what the run before this one said
        self.retry = lambda key: retry_failed     # also what failed
        self.anew()

    def anew(self) -> None:
        self.done: dict[str, tuple] = {}          # per environment what became of it, and where that is said
        self.earlier: dict[str, list] = {}        # what the passes put back, cleaned and removed before others had their turn


def _told(p, ctx) -> set[str]:
    before = p.read_json(ctx.state / "last_reconcile.json", {}) or {}
    return {str(x) for k in ("failed", "standing") if isinstance(before.get(k), list) for x in before[k]}


def reconcile(p, ctx, *, retry_failed: bool = False, turn=None) -> dict:
    """One pass. `failed`: what went wrong and was not said by the run before (the job fails); `standing`: the same,
    said before (it stays in the doctor's list and does not fail the job again); `waiting`: held on purpose.
    `turn`: the lock (turns.py). After a deploy that took long whoever waits for it has it, and the pass begins anew: what
    it had read may be over. What it has deployed, or tried to, is not touched a second time. While images are on their way
    (fetching.py) nobody waits for the lock, and every minute there is a whole pass more, for all the others."""
    run = _Run(p, ctx, retry_failed, turn)
    got = _whole(p, ctx, run)
    run.retry = lambda key: retry_failed and key in run.ahead.keys          # once for each
    while run.ahead and run.ahead.awaited:
        run.ahead.wait(fetching.EVERY)
        run.anew()
        new = _whole(p, ctx, run)
        for k in ("deployed", "removed", "recovered", "gc", "failed"):
            new[k] = [*got[k], *(x for x in new[k] if x not in got[k])]
        got = {**new, "standing": [x for x in new["standing"] if x not in new["failed"]]}
    return got


def _whole(p, ctx, run: _Run) -> dict:
    while (got := _pass(p, ctx, run)) is None:
        pass
    return got


def _docker_away(p, ctx) -> dict | None:
    """Docker's directory has nothing of this server's data: no preview is removed, nothing is deployed and no image let go meanwhile."""
    import lostdata
    import services
    if not (away := services.docker_away(p, ctx)):
        return None
    f = ctx.state / "last_reconcile.json"
    before = p.read_json(f, {})
    res = {**dict.fromkeys(("deployed", "unchanged", "failed", "standing", "pending", "removed", "waiting", "orphans", "recovered", "gc"), []),
           "commit": None, "skipped": f"{lostdata.said(away)}: nothing is deployed or removed until it is there again (pctl doctor)"}
    p.write_atomic(f, json.dumps({"ts": p.iso(), **res, "decisions": (before.get("decisions") if isinstance(before, dict) else None) or {}}))
    return res


def _pass(p, ctx, run: _Run) -> dict | None:
    """None: others had their turn, and it has to begin anew."""
    if away := _docker_away(p, ctx):
        return away
    import canary
    recovered = p.recover(ctx)
    canary.settle(p, ctx)                    # one whose retreat or promotion was cut off ends here too, not with the watchdog's next minute
    summary = {"commit": None, "deployed": [], "unchanged": [], "failed": [], "standing": [], "pending": [], "removed": [],
               "waiting": [], "orphans": [], "recovered": recovered, "gc": p.gc(ctx)}
    for k, v in run.earlier.items():
        summary[k] = v + summary[k]
    last_file = ctx.state / "last_reconcile.json"
    before = p.read_json(last_file, {}) or {}
    said = run.told | _told(p, ctx)

    def failed(text: str) -> str:
        where = "standing" if text in said else "failed"
        summary[where].append(text)
        return where

    def gave_way() -> bool:
        if run.turn is None or not run.turn.give_way():
            return False
        run.earlier.update({k: summary[k] for k in ("recovered", "gc", "removed")})
        return True
    url = str(ctx.p.get("repo_url") or "")
    if (not url or (url.startswith("/") and not Path(url).exists())) and not (ctx.repo / ".git").exists():
        # first install: the state repository is not set up yet. Not a failure (timers may start
        # before it exists); doctor says what is missing. An unreachable remote still fails loudly.
        summary["skipped"] = "no state repository yet" + (f" ({url} does not exist)" if url else " (platform.repo_url is not set)")
        p.write_atomic(last_file, json.dumps({"ts": p.iso(), **summary}))
        return summary
    try:
        summary["commit"] = p.sync_repo(ctx)
    except p.PctlError as e:
        if not (ctx.repo / ".git").exists():
            raise
        summary["failed"].append(f"sync: {e}")                     # on every pass: nothing new in Git is applied
        if unfinished(ctx.repo):
            p.log("error", "the state repository's work tree is half written; nothing is deployed from it", error=str(e)[:200])
            p.write_atomic(last_file, json.dumps({"ts": p.iso(), **summary, "decisions": before.get("decisions") or {}}))
            return summary
        p.log("warn", "repo sync failed; reconciling last known commit", error=str(e)[:200])
    errors: list = []
    desired = p.desired_targets(ctx, ctx.repo, errors)
    for x in errors:
        failed(x)
    import holds
    import removal
    wanted, expired, decided = set(), set(), {}

    def end(app: str, env: str) -> bool:
        try:
            p.destroy(ctx, app, env, purge_volumes=True)
            summary["removed"].append(f"{app}/{env}")
        except Exception as e:  # noqa: BLE001 - per-target isolation, as below; the next pass tries again
            failed(f"{app}/{env}: the preview is over and could not be removed: {str(e)[-200:]}")
            return False
        return True
    def unreadable(app: str, env: str, why: str, e: Exception) -> None:
        decided[f"{app}/{env}"] = {"action": "wait", "kind": "unreadable", "why": f"the app's files in Git cannot be applied: {why[-300:]}",
                                   "next": f"pctl validate {app}", "release": None, "serving": (ctx.active(app, env) or {}).get("release")}
        p.desired_state_failed(ctx, app, env, summary["commit"], e)
    # an app whose own file is of no use names no environment: those it serves are said, or a second pass had nothing to say
    asked = {(app, env) for app, env, _ in desired}
    for app, env in p.all_active(ctx):
        if (app, env) in asked:
            continue
        if why := next((x for x in errors if x.startswith(f"{app}: ")), None):
            unreadable(app, env, why, p.PctlError(why))
        else:                                                        # read, and Git does not ask for it any more: an orphan, below
            with contextlib.suppress(OSError):
                (ctx.env_dir(app, env) / "desired-state-failed").unlink()
    # a preview whose removal was cut off, or left something: first, or one that is open again starts on the old data
    over = {t for t in removal.unfinished(p, ctx) if not end(*t)}
    wrong = any(pv is not None for _, _, pv in desired) and clock.doubt(p, ctx)       # a preview's data goes with it
    after: dict[str, int] = {}
    for app, env, pv in desired:                                  # it grows: see "handover"
        key = f"{app}/{env}"
        try:
            if pv is not None and not wrong and p.preview_expired(pv):
                expired.add((app, env))
                continue
            wanted.add((app, env))
            if (app, env) in over:
                summary["waiting"].append(f"{key} (what is left of the preview that ended goes first)")
                continue
            if key in run.done:
                where, text, decision = run.done[key]
                summary[where].append(text)
                decided.update({key: decision} if decision else {})
                continue
            spec = p.build_spec(ctx, app, env)
        except Exception as e:  # noqa: BLE001 - per-target isolation: one failure never stops the loop
            failed(f"{key}: {e}")
            unreadable(app, env, str(e), e)
            continue
        try:
            with contextlib.suppress(FileNotFoundError):         # readable again: the finding clears
                (ctx.env_dir(app, env) / "desired-state-failed").unlink()
            withdraw(p, ctx, app, env, spec["release"])
            dec = holds.decision(p, ctx, app, env, spec, retry_failed=run.retry(key))
            if dec["kind"] not in ("deploy", "unchanged"):
                decided[key] = {"release": spec["release"], **dec}
            if dec["kind"] == "handover" and after.get(key, -1) < len(summary["deployed"]):       # once more behind the others, which
                after[key] = len(summary["deployed"])                                             # may have its name by then
                desired.append((app, env, pv))
                continue
            if dec["kind"] == "off":
                if dec["serving"]:
                    summary["orphans"].append(f"{key}: switched off in Git and still running (pctl destroy {app} {env})")
                continue
            if dec["action"] in ("wait", "skip"):
                summary["waiting"].append(
                    key + (f"@{spec['release'][:12]}" if dec["kind"] != "first-image" else "") + f" ({dec['why']})")
                continue
            res = p.deploy(ctx, spec, source=f"git:{(summary['commit'] or 'local')[:12]}", ahead=run.ahead)
            where = {"deployed": "deployed", "unchanged": "unchanged", "awaiting-approval": "pending"}.get(res, "waiting")
            # else "canary" (judged by the watchdog), "canary-held" (a person decides), or one of fetching.WAITS
            text = key if where != "waiting" else f"{key}@{spec['release'][:12]} ({fetching.WAITS.get(res, res)})"
            summary[where].append(text)
            if res == "deployed":
                decided.pop(key, None)
            elif res in fetching.WAITS:                          # status and Bridge say it meanwhile
                decided[key] = {"action": "wait", "kind": res, "why": fetching.WAITS[res], "next": None, "release": spec["release"],
                                "serving": (ctx.active(app, env) or {}).get("release")}
        except Exception as e:  # noqa: BLE001 - per-target isolation, as above
            where = failed(text := f"{key}: {e}")
            if not isinstance(e, (p.DeployFailed, p.Fenced)):    # they were told by whoever raised them
                if p.once_per(ctx, app, env, f"deploy-error:{spec['release']}:{hashlib.sha256(str(e).encode()).hexdigest()[:16]}", 86400):
                    ctx.event("deploy.failed", app=app, env=env, release=spec["release"], stage="deploy",
                              error=p.redact(f"{type(e).__name__}: {e}" if not isinstance(e, p.PctlError) else str(e))[-400:])
            now_ = holds.decision(p, ctx, app, env, spec)        # what the next pass will do: status and doctor say it
            decided[key] = {"release": spec["release"], **now_}
            if now_["kind"] == "deploy":
                decided[key].update(action="wait", kind=getattr(e, "kind", "error"), why=str(e)[-300:],
                                    next=getattr(e, "hint", None) or f"pctl explain {app} {env}")
        run.done[key] = (where, text, decided.get(key))
        if gave_way():
            return None
    # previews removed from git or expired are torn down; regular envs are never auto-deleted
    for app, env in p.all_active(ctx):
        if (app, env) in wanted:
            continue
        if p.PREVIEW_RE.match(env) and ((app, env) in expired or
                                        not there(p, ctx, app, f"previews/{env}.toml")):
            if end(app, env) and gave_way():
                return None
        elif not any(x.startswith(f"{app}: ") for x in errors):          # an app whose manifest is unreadable is not gone
            summary["orphans"].append(f"{app}/{env}: still running, but Git does not ask for it any more (pctl destroy {app} {env})")
    p.write_atomic(last_file, json.dumps({"ts": p.iso(), **summary, "decisions": decided}, indent=2))
    return summary


def findings(p, ctx) -> list[dict]:
    out = []
    cut = unfinished(ctx.repo) if (ctx.repo / ".git").exists() else None
    if cut:
        out.append(issues.finding("high", "The files of the state repository are half written",
                                 [f"a checkout of commit {cut[:12]} into {ctx.repo} was cut off: nothing is deployed until it is whole"],
                                 [{"text": "A full disk, as a rule", "confidence": "high"}],
                                 [issues.act("df -h"), issues.act("pctl reconcile", "changes-state", "writes the files again")],
                                 subject="state-repository"))
    bad = refused(p, ctx)
    if bad:
        how = {"signature": "sign it with an allowed key and push again, or merge it so that the merge commit is signed",
               "history": "put the branch back on top of the commit this server applied last; after a change of repo_url, push "
                          "this server's history to the new repository first (docs/repositories.md)",
               "repo": "remove the links from the repository and push"}.get(str(bad.get("stage")), "fix it in Git and push")
        out.append(issues.finding("high", f"Commit {str(bad['commit'])[:12]} in the state repository is refused",
                                 [str(bad.get("why"))[:400], f"since {bad.get('ts')}: nothing that is newer in Git is applied; what runs is unchanged"],
                                 [], [issues.act(how, "changes-state"), issues.act("pctl reconcile", "changes-state", "once it is fixed")],
                                 subject="state-repository"))
    return out
