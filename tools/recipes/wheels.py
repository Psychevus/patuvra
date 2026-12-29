#!/usr/bin/env python3
"""Check, or refresh, from which version on packages come ready made for each Python (the table in pctl/pywheels.py).

    tools/recipes/wheels.py                 compare the table with PyPI
    tools/recipes/wheels.py --write         put what PyPI says into the table (review the diff)
    tools/recipes/wheels.py --add NAME...   with those packages too

A package belongs in the table when it cannot be installed without a compiler where nothing is ready. "Ready" is a wheel for Linux on x86_64 (glibc)
or one that fits every machine. Standard library only. Exit 0 when the table is current, 1 when it is not, 2 when PyPI could not be asked.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "pctl" / "pywheels.py"
sys.path.insert(0, str(ROOT / "pctl"))
import pywheels  # noqa: E402 - from the tree this file belongs to

WHEEL = re.compile(r"(?P<name>[^-]+)-(?P<version>[^-]+)(?:-\d[^-]*)?-(?P<python>[^-]+)-(?P<abi>[^-]+)-(?P<machine>[^-]+)\.whl")
SOURCE = re.compile(r".+-(?P<version>[^-]+)\.(?:tar\.gz|zip|tar\.bz2)")
FINAL = re.compile(r"\d+(?:\.\d+)*(?:\.?post\d+)?")


def _ask(path: str) -> dict:
    req = urllib.request.Request(f"https://pypi.org/{path}", headers={"Accept": "application/vnd.pypi.simple.v1+json, application/json", "User-Agent": "recipe-wheels"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def row(name: str) -> list[str]:
    if name in pywheels.THROUGH:
        return through(name, *pywheels.THROUGH[name])
    return since(_ask(f"simple/{name}/")["files"])


def through(name: str, core: str, first: str) -> list[str]:
    """The same for a package without compiled parts that takes exactly one version of one that has them."""
    ready = since(_ask(f"simple/{core}/")["files"])
    takes: list[tuple[str, str]] = []
    for version in sorted((v for v in _ask(f"pypi/{name}/json")["releases"] if FINAL.fullmatch(v)), key=pywheels.order):
        if pywheels.order(version) >= pywheels.order(first):
            wants = _ask(f"pypi/{name}/{version}/json")["info"]["requires_dist"] or []
            takes += [(version, m[1]) for w in wants if (m := re.match(rf"{core}\s*\(?==([\d.]+)", w.replace("_", "-")))]
    return [next((v for v, c in takes if r != "-" and pywheels.order(c) >= pywheels.order(r)), "-") for r in ready]


def lines_of(wheel: re.Match) -> set[int]:
    """The Pythons 3.x that this wheel is for."""
    machine = wheel["machine"]
    if machine != "any" and not ("linux" in machine and "x86_64" in machine and "musl" not in machine):
        return set()
    out: set[int] = set()
    for tag in wheel["python"].split("."):
        exact = re.fullmatch(r"cp3(\d+)", tag)
        if exact and "abi3" in wheel["abi"]:
            out |= {x for x in pywheels.LINES if x >= int(exact[1])}
        elif exact:
            out.add(int(exact[1]))
        elif tag.startswith("py3"):
            out |= set(pywheels.LINES)
    return out


def since(listed: list[dict]) -> list[str]:
    """For each Python the version that divides best: before it nothing is ready, from it on everything is. "-" where nothing is yet."""
    ready: dict[tuple, set[int]] = {}
    written: dict[tuple, str] = {}
    for f in listed:
        found = WHEEL.fullmatch(f["filename"]) or SOURCE.fullmatch(f["filename"])
        if not found or f.get("yanked") or not FINAL.fullmatch(found["version"]):
            continue
        at = pywheels.order(found["version"])
        written.setdefault(at, ".".join(found["version"].split(".")[:3]))      # a fourth part (opencv) counts the builds of one version
        ready.setdefault(at, set()).update(lines_of(found) if found.re is WHEEL else ())
    versions = sorted(ready)
    out = []
    for line in pywheels.LINES:
        has = [line in ready[v] for v in versions]
        wrong = [sum(has[:i]) + has[i:].count(False) for i in range(len(versions) + 1)]
        first = wrong.index(min(wrong))
        out.append(written[versions[first]] if first < len(versions) else "-")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", action="store_true", help="put what PyPI says into pctl/pywheels.py")
    ap.add_argument("--add", nargs="+", default=[], metavar="NAME", help="packages that the table does not have yet")
    args = ap.parse_args()
    names = sorted({*pywheels.SINCE, *map(pywheels.name_of, args.add)})
    now, failed = {}, 0
    with concurrent.futures.ThreadPoolExecutor(12) as pool:
        asked = {pool.submit(row, name): name for name in names}
        for done in concurrent.futures.as_completed(asked):
            try:
                now[asked[done]] = done.result()
            except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
                print(f"?  {asked[done]}: {e}")
                now[asked[done]] = pywheels.SINCE.get(asked[done])
                failed += 1
    changed = [n for n in names if now[n] and now[n] != pywheels.SINCE.get(n)]
    for n in changed:
        print(f"!  {n}: {' '.join(pywheels.SINCE.get(n, ['new']))} is now {' '.join(now[n])}")
    print(f"{len(names)} packages, {len(changed)} changed" + (f", {failed} not answered" if failed else ""))
    if args.write and changed:
        table = "".join(f"{n} {' '.join(now[n])}\n" for n in names if now[n])
        text = MODULE.read_text()
        MODULE.write_text(re.sub(r'TABLE = """\n.*?"""', lambda _: f'TABLE = """\n{table}"""', text, count=1, flags=re.S))
        print(f"wrote {MODULE.relative_to(ROOT)}: review the diff")
    return 2 if failed else 1 if changed else 0


if __name__ == "__main__":
    sys.exit(main())
