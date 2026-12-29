"""What is installed on this server, looked at from outside the running code: is the release whole, do its commands start
from current bytecode, and has any of the platform's own units failed.

A release is a directory of its own (host/releases.sh): pctl/, console/, templates/, host/ ... and MANIFEST, the SHA-256
of every file. An upgrade writes it whole before anything points at it; this module finds one that was changed or lost a
file afterwards (a full disk, an edit in place, a bad sector). A checkout has no MANIFEST and is not looked at.
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

import issues  # noqa: E402
import safefs

LINE = re.compile(r"^([0-9a-f]{64}) [ *]\./(.+)$")
CORE = re.compile(r"^paas-(console|console-broker|console-public|edge|routes|hostctl|docker-guard|boot|registry-fence|ingress|tunnel)\.")
TRANSIENT = re.compile(r"^paas-(release-gate|install-test)")          # a release gate run on this host: not the platform


def damage(root: Path) -> list[str]:
    """The files of the release in `root` that are not what its MANIFEST says: changed, gone, or not in it."""
    try:
        text = safefs.read_bytes(root / "MANIFEST").decode()
    except OSError:
        return [] if not str(root).startswith("/usr/local/lib/") else ["MANIFEST: gone or unreadable"]
    want = {m[2]: m[1] for m in map(LINE.match, text.splitlines()) if m}
    out, seen = [], set()
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x != "__pycache__"]
        for f in files:
            rel = os.path.relpath(os.path.join(d, f), root)
            if rel == "MANIFEST":
                continue
            seen.add(rel)
            if rel not in want:
                out.append(f"{rel}: not part of the release")
                continue
            try:
                same = hashlib.sha256(safefs.read_bytes(root / rel)).hexdigest() == want[rel]
            except OSError:
                same = False
            if not same:
                out.append(f"{rel}: changed or unreadable")
    return sorted(out + [f"{rel}: gone" for rel in want.keys() - seen])


def bytecode_stale(lib: Path, installed: bool = True) -> list[str]:
    """The installed modules whose cached bytecode is missing or no longer matches their source (docs/footprint.md):
    checked-hash files (the installer's) by the source's hash, timestamp files (written by a root run) by the
    source's time and size, as Python itself decides. A checkout is not checked: it is not what units run."""
    import importlib.util
    if not installed:
        return []
    out = []
    for py in sorted(lib.glob("*.py")):
        try:
            head = safefs.read_bytes(Path(importlib.util.cache_from_source(str(py))))[:16]
            src = safefs.read_bytes(py)
        except OSError:
            out.append(py.name)
            continue
        flags = int.from_bytes(head[4:8], "little") if len(head) == 16 else -1
        if flags < 0 or head[:4] != importlib.util.MAGIC_NUMBER:
            ok = False
        elif flags & 1:                                        # hash-based
            ok = head[8:16] == importlib.util.source_hash(src)
        else:                                                  # timestamp-based
            st = py.stat()
            ok = (int.from_bytes(head[8:12], "little") == int(st.st_mtime) & 0xFFFFFFFF
                  and int.from_bytes(head[12:16], "little") == st.st_size & 0xFFFFFFFF)
        if not ok:
            out.append(py.name)
    return out


def failed_units(p) -> list[str]:
    r = p.run(["systemctl", "list-units", "--state=failed", "--plain", "--no-legend", "paas-*"], check=False)
    names = [w[0] for w in (line.split() for line in (r.stdout or "").splitlines()) if w and w[0].startswith("paas-")]
    return sorted(n for n in names if not TRANSIENT.match(n))


def findings(p, ctx, jobs: list[str] = ()) -> list[dict]:
    """For the doctor. `jobs`: the timers' jobs, whose failures it reports with their own words."""
    import stateformat
    out = []
    lib = p.LIB_DIR
    here = str(lib).startswith("/usr/local/lib/")
    if why := stateformat.refusal():
        out.append(issues.finding("critical", "This release must not touch the platform's state",
                                 [why, "every command of root but version and doctor refuses to run, the timers' too"],
                                 [{"text": "an older release was installed by hand over a newer one", "confidence": "high"}],
                                 [issues.act("install the newer release again (docs/upgrade.md)", "changes-state", "")],
                                 subject="state-format"))
    # a good answer keeps for ten minutes; a bad one is looked at again, or it stood there after the repair it asks for
    if here and p.cached(ctx, "installed_damage", 600, lambda: damage(lib.parent)) and (bad := damage(lib.parent)):
        out.append(issues.finding("high", "The installed release is not whole",
                                 [f"{lib.parent}: {len(bad)} file(s) are not what the release's MANIFEST says: "
                                  f"{'; '.join(bad[:5])}",
                                  "pctl and the timers run these files: what they do now is not what was released"],
                                 [{"text": "a full or failing disk, or an edit in place", "confidence": "medium"}],
                                 [issues.act("sudo ./install.sh --repair  (in the checkout)", "changes-state",
                                            "writes the release again as a whole and changes to it in one step")],
                                 subject="installed-release"))
    if stale := bytecode_stale(lib, here):
        out.append(issues.finding("low", "Commands start by compiling their modules",
                                 [f"{len(stale)} module(s) in {lib} have no current bytecode: {', '.join(stale[:6])}",
                                  "every start of pctl, a timer or a console process compiles them again: about 20 MB "
                                  "more at its peak and twice the CPU (docs/footprint.md)"],
                                 [], [issues.act(f"python3 -I -m compileall -q -l --invalidation-mode checked-hash {lib}",
                                                "changes-state", "the installer and every upgrade do this")]))
    units = [u for u in p.cached(ctx, "failed_units", 60, lambda: failed_units(p)) or []
             if u not in {f"paas-{j}.service" for j in jobs}]
    if units:
        core = [u for u in units if CORE.match(u)]
        out.append(issues.finding("high" if core else "medium",
                                 f"{'A unit' if len(units) == 1 else f'{len(units)} units'} of the platform failed and stayed so",
                                 [", ".join(units[:8]),
                                  "systemd does not start a unit again that failed too often: until 0.25 Bridge could stay "
                                  "without its API after an upgrade that said it had worked" if core else
                                  "what it does is not done until it runs again"],
                                 [], [issues.act(f"systemctl status {units[0]}", "safe", "why"),
                                      issues.act(f"systemctl reset-failed {' '.join(units[:8])}, then start what is a socket or "
                                                "a service again", "changes-state", "when the reason is gone")],
                                 subject="failed-units"))
    return out
