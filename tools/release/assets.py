#!/usr/bin/env python3
"""Are these the files of the release, all of them and nothing else? (R-02 and R-03 of the review of 0.27.0)

  tools/release/assets.py list MADE                 the files a release has, by its SHA256SUMS
  tools/release/assets.py compare MADE HAVE         MADE: made again from the tag (attest.py); HAVE: what is there, or
                                                    what was downloaded from the release

Each file that is missing, different or too much is named. Exit 0: the same files; 3: some are missing and every one
that is there is right (publish.sh may put the rest there); 1: one is different or does not belong there. The signature
and the signed envelope of the provenance cannot be made again without the key: they have to be there, and
tools/release/verify.sh says whether they are good.

Up to 0.27 a release that was already on GitHub was believed ("exists already"): one that was cut off while its files
were sent, or that held another file, stayed like that and nothing said so."""
from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

SUMS, SIG = "SHA256SUMS", "SHA256SUMS.sig"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import dsse  # noqa: E402
MISSING, WRONG = 3, 1


def sums(folder: Path) -> dict[str, str]:
    """SHA256SUMS as {name: digest}. ValueError for a line that is none, a name twice, or one that leaves the folder."""
    out: dict[str, str] = {}
    for line in (folder / SUMS).read_text(encoding="utf-8").splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]*)", line)
        if not m or m[2] in out or m[2] in (SUMS, SIG):
            raise ValueError(f"{folder / SUMS}: a line that names no file of a release ({line[:80]})")
        out[m[2]] = m[1]
    if not out:
        raise ValueError(f"{folder / SUMS} names no file")
    return out


def signed(folder: Path) -> list[str]:
    """What only the key can make: the list's signature, and the envelope that the provenance says it has (since 0.28)."""
    said = [dsse.announced((folder / n).read_bytes()) for n in sums(folder) if n.endswith(".provenance.json") and (folder / n).is_file()]
    return [*(n for n in said if n and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", n)), SIG]


def names(folder: Path) -> list[str]:
    return [*sorted(sums(folder)), SUMS, *signed(folder)]


def digest(f: Path) -> str:
    h = hashlib.sha256()
    with open(f, "rb") as s:
        while part := s.read(1 << 20):
            h.update(part)
    return h.hexdigest()


def compare(made: Path, have: Path) -> tuple[list[str], list[str]]:
    """(what is missing in have, what is wrong there), each as a line that names the file."""
    want = {**sums(made), SUMS: digest(made / SUMS)}
    for name, d in want.items():
        if not (made / name).is_file() or digest(made / name) != d:
            raise ValueError(f"{made / name} is not what {SUMS} says: make the release files again")
    there = {f.name for f in have.iterdir()} if have.is_dir() else set()
    keys = signed(made)
    missing = [f"missing:   {n}" for n in [*want, *keys] if n not in there]
    wrong = []
    for name in sorted(there):
        f = have / name
        if name not in want and name not in keys:
            wrong.append(f"extra:     {name} is no file of this release")
        elif not f.is_file() or f.is_symlink():
            wrong.append(f"different: {name} is not a file")
        elif name not in keys and (got := digest(f)) != want[name]:
            wrong.append(f"different: {name} is {got[:12]}, and the tag makes {want[name][:12]}")
        elif name in keys and not f.stat().st_size:
            wrong.append(f"different: {name} is empty")
    return missing, wrong


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list").add_argument("made", type=Path)
    c = sub.add_parser("compare")
    c.add_argument("made", type=Path)
    c.add_argument("have", type=Path)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "list":
            print("\n".join(names(a.made)))
            return 0
        missing, wrong = compare(a.made, a.have)
    except (OSError, ValueError) as e:
        print(f"assets: {e}", file=sys.stderr)
        return WRONG
    for line in [*wrong, *missing]:
        print(line)
    if not missing and not wrong:
        print(f"the same {len(names(a.made))} files the tag makes")
    return WRONG if wrong else MISSING if missing else 0


if __name__ == "__main__":
    sys.exit(main())
