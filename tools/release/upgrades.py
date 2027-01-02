#!/usr/bin/env python3
"""From which releases an upgrade to this one was tried, in one go (R15-40; U-02 of the review of 0.27.0).

  tools/release/upgrades.py check [ROOT]            each way named has its evidence, made with this very tree
  tools/release/upgrades.py render [ROOT]           writes the table of docs/upgrade.md
  tools/release/upgrades.py add RESULT.json [ROOT]  the result of poc/upgrade-test-guest.sh as evidence of a way

release/upgrades.json names the ways and the systems they are gone on (`systems`: the first one, and the others by the first word of their names, each
with its version and its processor). The one from the release before is the release gate's (`gate`: two systems, with the
days after it), and it says so in its evidence: the first step of its upgrade suites names both releases. The others are
gone there and back (`way`: PAAS_UPGRADE_PART=path, in a VM or a container), and each has a file of evidence. The installer of
the release that runs reads the same file in the release it is about to install, and says before it asks when nobody has gone
the way it is about to go.

Exit 1 when a way that is named has no evidence, evidence of a failure, or evidence of another tree."""
from __future__ import annotations

import argparse
import functools
import importlib.util
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FILE, PAGE = "release/upgrades.json", "docs/upgrade.md"
BEGIN, END = "<!-- tools/release/upgrades.py: begin -->", "<!-- tools/release/upgrades.py: end -->"
RELEASE = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}")
PAIR = re.compile(r"previous release \((\d+\.\d+\.\d+)\) and this one \((\d+\.\d+\.\d+)\)")
SUITES = ("upgrade", "upgrade-debian")
HOW = ("gate", "way")
# what a way has to have passed, each in a step of its own: {the step's id, which is the function of poc/upgrade-test-guest.sh that it ran: how its name
# begins}. A result from before the steps had ids (0.28.0 in work) is read by the names. A run that stopped half way is a shorter list, and no shorter
# list is a pass; nor is one step that has all of it in its name (A7 of the review of 0.28.0)
STEPS = {"release_repo": "repository with the previous release", "install_previous": "the previous release, installed", "apps_in_use": "apps in use",
         "failed_upgrade_goes_back": "a failed upgrade goes back", "upgrade_under_load": "upgrade to this tree", "nothing_lost": "nothing lost",
         "timers_back": "timers run again", "doctor_after": "doctor after the upgrade", "deploy_after": "a deploy after the upgrade",
         "asks_and_done": "what the upgrade asks", "rollback_offline": "back to the release before"}


def order(v: str) -> tuple[int, ...]:
    return tuple(int(n) for n in v.split("."))


def ways(root: Path = ROOT) -> dict:
    """{"to": X.Y.Z, "systems": {"": {"os", "machine"}, SYSTEM: ...}, "from": {X.Y.Z: {"how": gate | way, "evidence": FILE, "also": {SYSTEM: FILE}}}};
    ValueError when it is not that. `also`: the same way on another system, by the first word of its name (Debian)."""
    d = json.loads((root / FILE).read_text())
    if not isinstance(d, dict) or not RELEASE.fullmatch(str(d.get("to"))) or not isinstance(d.get("from"), dict) or not d["from"]:
        raise ValueError(f"{FILE} does not say to which release, and from which ones")
    on = d.get("systems")
    if not isinstance(on, dict) or "" not in on or not all(isinstance(s, dict) and all(isinstance(s.get(k), str) and s[k] for k in ("os", "machine")) for s in on.values()):
        raise ValueError(f"{FILE} does not say on which systems: each with its version and its processor")
    for v, w in d["from"].items():
        if not RELEASE.fullmatch(v) or order(v) >= order(d["to"]):
            raise ValueError(f"{FILE}: {v[:20]!r} is no release before {d['to']}")
        if not isinstance(w, dict) or w.get("how") not in HOW or (w["how"] == "way") != isinstance(w.get("evidence"), str):
            raise ValueError(f"{FILE}: {v} says neither that the gate goes that way nor where the evidence of it is")
        also = w.get("also", {})
        if not isinstance(also, dict) or also and w["how"] != "way" or not all(re.fullmatch(r"[A-Z][A-Za-z]{1,30}", k) and isinstance(f, str) for k, f in also.items()):
            raise ValueError(f"{FILE}: {v}: `also` names the other systems it was gone on, each with its evidence")
        if unknown := sorted(set(also) - set(on)):
            raise ValueError(f"{FILE}: {v}: `systems` does not say what {unknown[0]} is")
    gate = [v for v, w in d["from"].items() if w["how"] == "gate"]
    if gate != [max(d["from"], key=order)]:
        raise ValueError(f"{FILE}: the gate goes the way from the release before and no other ({', '.join(gate) or 'none is named'})")
    return d


def runs(w: dict) -> list[tuple[str, str]]:
    """[(the system, "" for the first one; the file)] of a way."""
    return [("", w["evidence"]), *sorted(w.get("also", {}).items())]


def system(w: dict, r: dict) -> str:
    """Which of them this result is: the other system that it names, or the first."""
    return next((k for k in w.get("also", {}) if str(r.get("os")).split(" ")[0] == k), "")


def named(r: dict) -> str:
    """Ubuntu 24.04.5 LTS is Ubuntu 24.04, and Debian GNU/Linux 12 (bookworm) is Debian 12."""
    m = re.match(r"(\w+)[^\d]{0,40}(\d+(?:\.\d+)?)", str(r["os"]))
    return f"{m[1]} {m[2]}" if m else str(r["os"])


def _steps(r: dict, frm: str, to: str) -> list[str]:
    """What is wrong with the steps of a result and with its count of them."""
    steps = r["steps"] if isinstance(r.get("steps"), list) and all(isinstance(s, dict) for s in r["steps"]) else []
    names = [str(s.get("name")) for s in steps]
    out = [f"{n[:80]}" for s, n in zip(steps, names, strict=True) if s.get("ok") is not True]
    twice = sorted({x for of in (names, [s["id"] for s in steps if isinstance(s.get("id"), str)]) for x in of if of.count(x) > 1})
    out += [f"{x[:80]}: is there more than once" for x in twice]
    for i, begins in STEPS.items():
        if not any(s.get("id") == i if "id" in s else n.startswith(begins) for s, n in zip(steps, names, strict=True)):
            out.append(f"{begins}: did not run")
    pair = next((PAIR.search(n) for n in names if n.startswith(STEPS["release_repo"])), None)
    if pair and pair.groups() != (frm, to):
        out.append(f"its repository had {pair[1]} and {pair[2]}")
    for k in ("total", "passed"):
        if isinstance(r.get(k), bool) or not isinstance(r.get(k), int) or r[k] != len(steps):
            out.append(f"{k} is {str(r.get(k))[:20]}, and it has {len(steps)} steps")
    return out


def failure(r, frm: str, to: str, tree: str | None, on: dict) -> str | None:
    """Why this result does not show the way from FRM to TO; None: it does. TREE: the digest it has to be of (None: not asked). ON: the system it has
    to have been gone on ({"os", "machine"})."""
    if not isinstance(r, dict) or r.get("suite") != "upgrade":
        return "is no result of poc/upgrade-test-guest.sh"
    if (r.get("from"), r.get("to")) != (frm, to):
        return f"is of the way from {str(r.get('from'))[:20]} to {str(r.get('to'))[:20]}"
    if not isinstance(r.get("os"), str) or not evidence().is_system(on["os"], r["os"]) or r.get("machine") != on["machine"]:
        return f"is of {str(r.get('os') or 'a system nobody noted')[:40]} on {str(r.get('machine') or 'a processor nobody noted')[:30]}, not of {on['os']} on {on['machine']}"
    bad = _steps(r, frm, to)
    if bad or r.get("ok") is not True:
        return f"did not pass: {'; '.join(bad) or 'it says so itself'}"
    if tree is not None and r.get("digest") != tree:
        return f"is of another tree ({str(r.get('digest'))[:12]}): go the way again with this one"
    return None


def problems(root: Path = ROOT, tree: str | None = None, sealed: dict | None = None) -> list[str]:
    """What does not hold of the ways this tree names. SEALED: the gate's own evidence, where it is there already."""
    try:
        d = ways(root)
    except (OSError, ValueError) as e:
        return [f"{FILE} cannot be read: {e}"]
    out = []
    for v, w in d["from"].items():
        if w["how"] == "way":
            for on, f in runs(w):
                try:
                    r = json.loads((root / f).read_text())
                    why = failure(r, v, d["to"], tree, d["systems"][on])
                except (OSError, ValueError) as e:
                    why = f"cannot be read ({type(e).__name__})"
                out += [f"from {v} to {d['to']}: {f} {why}"] if why else []
        elif sealed is not None:
            suites = sealed.get("suites") if isinstance(sealed.get("suites"), dict) else {}
            for name in SUITES:
                steps = (suites.get(name) or {}).get("steps") if isinstance(suites.get(name), dict) else None
                pair = PAIR.search(" ".join(str(s) for s in steps[:1])) if isinstance(steps, list) else None
                if not pair or pair.groups() != (v, d["to"]):
                    out.append(f"{name}: the gate went from {' to '.join(pair.groups()) if pair else 'a release it does not name'}, "
                               f"and {FILE} says from {v} to {d['to']}")
    return out


def table(root: Path = ROOT) -> str:
    d = ways(root)
    lines = [f"| From | To {d['to']}, in one go |", "|---|---|"]
    for v in sorted(d["from"], key=order, reverse=True):
        w = d["from"][v]
        said = "by the release gate, on Ubuntu 24.04 and Debian 12, with the days after it"
        if w["how"] == "way":
            said = "there and back on " + " and on ".join(          # no day and no machine: the page is part of the tree whose digest the evidence names
                f"{named(json.loads((root / f).read_text()))} ([evidence](../{f}))" for _, f in runs(w))
        lines.append(f"| {v} | {said} |")
    first = min(d["from"], key=order)
    return "\n".join([*lines, "", f"An older one: `sudo ./install.sh --upgrade --to v{first}` first, then the rest of the way."])


def put(page: str, text: str) -> str:
    if page.count(BEGIN) != 1 or page.count(END) != 1 or page.index(BEGIN) > page.index(END):
        raise ValueError(f"{PAGE} has no one place for the table ({BEGIN})")
    return page[:page.index(BEGIN) + len(BEGIN)] + "\n" + text + "\n" + page[page.index(END):]


@functools.cache
def evidence():
    spec = importlib.util.spec_from_file_location("evidence", Path(__file__).with_name("evidence.py"))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("check", "render"):
        sub.add_parser(name).add_argument("root", nargs="?", default=str(ROOT))
    c = sub.add_parser("add"); c.add_argument("result", type=Path); c.add_argument("root", nargs="?", default=str(ROOT))
    a = ap.parse_args(argv)
    root = Path(a.root)
    try:
        if a.cmd == "check":
            bad = problems(root, evidence().digest(root))
            d = {} if bad else ways(root)
            print("\n".join(bad) if bad else f"to {d['to']}: {len(d['from'])} ways, each with its evidence of this very tree; the gate's own is judged with its seal")
            return 1 if bad else 0
        if a.cmd == "add":
            r, d = json.loads(a.result.read_text()), ways(root)
            w = d["from"].get(str(r.get("from")) if isinstance(r, dict) else "")
            why = failure(r, str(r.get("from")), d["to"], None, d["systems"][system(w, r)]) if w and w["how"] == "way" else f"is of a way {FILE} does not name"
            if why:
                print(f"{a.result}: {why}: not taken", file=sys.stderr)
                return 1
            f = dict(runs(w))[system(w, r)]
            (root / f).parent.mkdir(parents=True, exist_ok=True)
            (root / f).write_text(json.dumps(r, indent=1) + "\n")
            print(f"{f}: from {r['from']} to {r['to']}, {len(r['steps'])} steps")
            waits = [x for w in d["from"].values() if w["how"] == "way" for _, x in runs(w) if not (root / x).is_file()]
            if waits:
                print(f"{PAGE} waits for {len(waits)} more: {', '.join(waits)}")
                return 0
        page = (root / PAGE).read_text()
        new = put(page, table(root))
        if new != page:
            (root / PAGE).write_text(new)
            print(f"{PAGE} is another one now, and part of the tree: what was gone before is of another tree")
    except (OSError, ValueError, KeyError) as e:
        print(f"upgrades: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
