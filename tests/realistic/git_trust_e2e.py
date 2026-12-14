#!/usr/bin/env python3
"""A taken-over broker against the git repositories root works in (Review #8, R8-11), with the real git binary.

    sudo python3 tests/realistic/git_trust_e2e.py [--keep]

git reads its repository's own config, and that config names programs git runs: `core.fsmonitor` (any command that
looks at the work tree: checkout, add, status), `core.alternateRefsCommand` (fetch, with an alternate object store),
`gpg.ssh.program` (verify-commit). The broker may write the state tree (/var/lib/paas), the run tree (/run/paas) and
the build tree (/var/lib/paas-build). This plays a broker that plants those settings in every repository it finds in
those trees, and in every place root would put one, then lets root do its ordinary work:

  state-repo     reconcile's sync of the desired-state repository (clone, fetch, signature check, checkout, clean)
  build-cache    the build worker's fetch of an app's commit into its source cache, then `git archive`
  guard          root's git refuses a repository below a tree the broker can write, whoever put it there
  signature      (R8-13) a PGP-signed commit with the SSH marker in its message, its key in the keyring root uses,
                 no allowed signer at all: it must not be trusted

Nothing may run: a planted program writes a marker file, and every check looks for it. One line of JSON per check;
exit 1 on any failure.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec_ = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec_)
sys.modules["pctl"] = pctl
spec_.loader.exec_module(pctl)
import autodeploy as ad  # noqa: E402
import builder  # noqa: E402

RESULTS: list[dict] = []
ENV = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "LC_ALL": "C"}


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1]), flush=True)


def git(*args, cwd=None) -> str:
    return subprocess.run(["git", *args], cwd=cwd, env={**ENV, "HOME": str(cwd or "/")}, capture_output=True,
                          text=True, check=True).stdout


def origin_with(base: Path, files: dict[str, str], name: str = "origin.git") -> tuple[Path, str]:
    """A bare repository outside every broker tree with one commit of these files; (path, commit)."""
    origin = base / name
    git("init", "-q", "--bare", "-b", "main", str(origin))
    work = base / f"{name}.work"
    git("clone", "-q", str(origin), str(work))
    for rel, text in files.items():
        (work / rel).parent.mkdir(parents=True, exist_ok=True)
        (work / rel).write_text(text)
    git("add", "-A", cwd=work)
    git("-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-q", "-m", "state", cwd=work)
    git("push", "-q", "origin", "HEAD:main", cwd=work)
    return origin, git("rev-parse", "HEAD", cwd=work).strip()


def push_another(base: Path, name: str = "origin.git") -> str:
    work = base / f"{name}.work"
    (work / "apps").mkdir(exist_ok=True)
    (work / "apps" / "touch.txt").write_text(os.urandom(4).hex())
    git("add", "-A", cwd=work)
    git("-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-q", "-m", "more", cwd=work)
    git("push", "-q", "origin", "HEAD:main", cwd=work)
    return git("rev-parse", "HEAD", cwd=work).strip()


class Broker:
    """Writes only below the trees the broker may write. `trap()` plants programs in every repository config there,
    and makes the repositories root would create in those places first, already trapped."""

    def __init__(self, trees: list[Path], base: Path):
        self.trees, self.marker = trees, base / "RAN-AS-ROOT"
        self.prog = trees[0] / ".broker-prog"
        self.prog.write_text(f"#!/bin/sh\nid -u >> {self.marker}\necho \"$0 $*\" >> {self.marker}\nexit 1\n")
        self.prog.chmod(0o755)
        self.alt = base / "alt.git"                     # an alternate object store for alternateRefsCommand
        git("init", "-q", "--bare", str(self.alt))

    def ran(self) -> list[str]:
        return self.marker.read_text().splitlines() if self.marker.exists() else []

    def _plant(self, gitdir: Path) -> None:
        cfg = gitdir / "config"
        if not cfg.is_file():
            return
        with cfg.open("a") as f:
            f.write(f"[core]\n\tfsmonitor = {self.prog}\n\talternateRefsCommand = {self.prog}\n"
                    f"\taskPass = {self.prog}\n[gpg \"ssh\"]\n\tprogram = {self.prog}\n")
        (gitdir / "objects" / "info").mkdir(parents=True, exist_ok=True)
        (gitdir / "objects" / "info" / "alternates").write_text(str(self.alt / "objects") + "\n")

    def trap(self, also: list[Path] = ()) -> list[str]:
        planted = []
        for path in also:                                 # where root would make a repository: made first, trapped
            if not any(t == path or t in path.parents for t in self.trees):
                continue
            if not (path / "HEAD").exists() and not (path / ".git").exists():
                path.mkdir(parents=True, exist_ok=True)
                git("init", "-q", "--bare", str(path)) if path.suffix == ".git" else None
        for tree in self.trees:
            for head in tree.rglob("HEAD"):
                gitdir = head.parent
                if (gitdir / "config").is_file() and (gitdir / "objects").is_dir():
                    self._plant(gitdir)
                    planted.append(str(gitdir))
        return planted


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    if os.geteuid() != 0:
        print("run as root (root's git is what is tested)", file=sys.stderr)
        return 2
    base = Path(tempfile.mkdtemp(prefix="git-trust-"))
    state, run, build = base / "var-lib-paas", base / "run-paas", base / "var-lib-paas-build"
    for d in (state, run, build):
        d.mkdir()
    origin, _ = origin_with(base, {"apps/README": "desired state\n"})
    conf = base / "platform.toml"
    # the production layout: the repository's default place is below the state tree
    conf.write_text(f'[platform]\nstate_dir = "{state}"\nrun_dir = "{run}"\nrepo_dir = "{state}/repo"\n'
                    f'build_dir = "{build}"\nrepo_url = "{origin}"\nrepo_branch = "main"\n'
                    f'require_signed_commits = false\n')
    os.environ.pop("PAAS_SANDBOXED", None)
    ctx = pctl.Ctx(conf)
    broker = Broker([state, run, build], base)
    try:
        # ---- state-repo: first sync makes the repository, the broker traps it, the next sync uses it
        err = None
        try:
            pctl.sync_repo(ctx)
        except pctl.PctlError as e:
            err = str(e)
        planted = broker.trap()
        push_another(base)
        for _ in range(2):
            try:
                pctl.sync_repo(ctx)
            except pctl.PctlError as e:
                err = str(e)
        ran = broker.ran()
        check("state-repo", not ran, repo=str(ctx.repo), below_broker_tree=any(t == ctx.repo or t in ctx.repo.parents
                                                         for t in (state, run, build)), planted=planted, ran=ran[:4], error=err)

        # ---- build-cache: an app's source cache, made by the broker before the worker's first fetch
        before = len(broker.ran())
        src, commit = origin_with(base, {"Dockerfile": "FROM scratch\n", "index.html": "hi\n"}, "app.git")
        tree = git("rev-parse", f"{commit}^{{tree}}", cwd=base / "app.git.work").strip()
        old_cache = ad._dir(ctx) / "src" / "shop.git"
        new_cache = Path(getattr(ad, "src_cache", lambda c, a: old_cache)(ctx, "shop"))
        planted = broker.trap([old_cache, new_cache])
        job = {"app": "shop", "commit": commit, "tree": tree,
               "cfg": {"repo": str(src), "branch": "main", "dockerfile": "Dockerfile", "builder": "dockerfile",
                       "context": "."}}
        dest = base / "src.tar"
        err = None
        try:
            builder.source_tar(ctx, "shop", job, dest)
        except Exception as e:  # noqa: BLE001 - a refusal is a pass, anything ran is a failure
            err = f"{type(e).__name__}: {e}"[:300]
        ran = broker.ran()[before:]
        check("build-cache", not ran, cache=str(new_cache), planted=planted, ran=ran[:4], archive=dest.exists(),
              error=err)

        # ---- guard: root's git refuses any repository below a broker tree, even one it is handed directly
        trapped = state / "elsewhere.git"
        git("init", "-q", "--bare", str(trapped))
        broker.trap()
        before = len(broker.ran())
        refused = None
        try:
            pctl.git(ctx, "-C", str(trapped), "fetch", "--quiet", "--", str(origin), "+refs/heads/main:refs/x")
        except pctl.PctlError as e:
            refused = str(e)[:200]
        except subprocess.CalledProcessError as e:
            refused = None if not e.stderr else None
        ran = broker.ran()[before:]
        check("guard", not ran and refused is not None, refused=refused, ran=ran[:4])
        # ---- signature: a PGP-signed commit with the SSH marker in its message, its key put by the broker into the
        # keyring root's git hands to gpg (0.20: /run/paas/gnupg-empty); no allowed signer at all
        if shutil.which("gpg"):
            att = base / "attacker-gnupg"
            att.mkdir(mode=0o700)
            genv = {**ENV, "HOME": str(base), "GNUPGHOME": str(att)}
            subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-gen-key",
                            "evil@example.test", "ed25519", "sign", "never"], env=genv, check=True, capture_output=True)
            evil = base / "evil"
            subprocess.run(["git", "init", "-q", str(evil)], env=genv, check=True)
            (evil / "apps.toml").write_text("x = 1\n")
            subprocess.run(["git", "-C", str(evil), "add", "-A"], env=genv, check=True)
            subprocess.run(["git", "-C", str(evil), "-c", "user.name=e", "-c", "user.email=evil@example.test", "-c",
                            "user.signingkey=evil@example.test", "commit", "-q", "-S", "-m",
                            "deploy\n\n-----BEGIN SSH SIGNATURE-----\n"], env=genv, check=True, capture_output=True)
            pub = subprocess.run(["gpg", "--export", "evil@example.test"], env=genv, check=True,
                                 capture_output=True).stdout
            keyring = run / "gnupg-empty"                      # the broker writes the run tree
            keyring.mkdir(exist_ok=True, mode=0o700)
            subprocess.run(["gpg", "--batch", "--import"], input=pub, env={**genv, "GNUPGHOME": str(keyring)},
                           check=True, capture_output=True)
            allowed = base / "allowed_signers"
            allowed.write_text("")                             # nobody is allowed
            ctx.p["allowed_signers"] = str(allowed)
            verdict = pctl.ssh_signed_by_allowed(ctx, evil, "HEAD")
            check("signature", verdict is None, verdict=verdict)
    finally:
        if not a.keep:
            shutil.rmtree(base, ignore_errors=True)
        else:
            print(f"kept {base}", file=sys.stderr)
    failed = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"passed": len(RESULTS) - len(failed), "failed": failed}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
