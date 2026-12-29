"""What a checkout on a developer's machine has and the commit by itself has not (R14-344).

A build on this server gets the files of exactly one commit. The folder of a Git submodule is empty in it, because the commit only names a commit of
another repository; and of a file in Git LFS it has a pointer of three lines, because the contents lie with the Git host. A site was built without its
theme, or with pictures that no browser shows, and nothing said why. The build's log says it now, a build that failed repeats it, and so does the plan
before an app is added (docs/autodeploy.md).
"""
from __future__ import annotations

import subprocess
from collections.abc import Iterator

POINTER, LARGEST = b"version https://git-lfs.github.com/spec/v1\n", 1024       # how a pointer begins, and the most that one may have
NAMED = 3


def _names(paths: list[bytes]) -> str:
    out = ["".join(c if c.isprintable() else "?" for c in x.decode("utf-8", "replace"))[:60] for x in sorted(paths)[:NAMED]]
    return ", ".join(out) + (f" and {len(paths) - NAMED} more" if len(paths) > NAMED else "")


def of(git: list[str], env: dict, commit: str) -> list[str]:
    """A sentence for each kind; [] when the commit has all of its files. `git`: the command up to its repository. In a clone without its large files
    only what is here is looked at: git fetches a file that it is asked about, one after the other."""
    def ask(*args: str, given: list[bytes] | None = None) -> bytes:
        return subprocess.run([*git, *args], input=b"".join(x + b"\n" for x in given or []), capture_output=True, timeout=60, env=env, check=True).stdout

    def contents(files: list[bytes]) -> Iterator[bytes]:
        out = ask("cat-file", "--batch", given=files) if files else b""
        while out:
            head, _, rest = out.partition(b"\n")
            size = int(head.split()[2])
            yield rest[:size]
            out = rest[size + 1:]

    try:
        modules, files = [], {}
        for entry in ask("ls-tree", "-r", "-z", "--full-tree", commit).split(b"\0"):
            what, _, path = entry.partition(b"\t")
            if what:
                _, kind, sha = what.split()
                files.setdefault(sha, []).append(path) if kind == b"blob" else modules.append(path)
        rules = [sha for sha, paths in files.items() if any(x.rpartition(b"/")[2] == b".gitattributes" for x in paths)]
        pointers = []
        if any(b"filter=lfs" in text for text in contents(rules)):
            sizes = (ln.split() for ln in ask("cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objectsize)").splitlines())
            small = [sha for sha, size in sizes if sha in files and int(size) <= LARGEST]
            pointers = [path for sha, text in zip(small, contents(small)) if text.startswith(POINTER) for path in files[sha]]
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return []                                        # a note is no reason to fail
    out = []
    if modules:
        out.append(f"{_names(modules)}: " + ("Git submodules, whose folders are" if len(modules) > 1 else "a Git submodule, whose folder is") + " empty in a build on this server")
    if pointers:
        out.append(f"{_names(pointers)}: in Git LFS, of which a build on this server has the pointer" + ("s" if len(pointers) > 1 else "") + " only, not the contents")
    return out
