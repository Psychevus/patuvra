#!/usr/bin/env python3
"""The installer run over an installed server whose other users have set traps for it (B-INSTALL).

    sudo python3 -I tests/realistic/hostile_install_e2e.py [--rounds N] [--keep DIR]        a disposable machine only

`install.sh --finish` is what an upgrade and a repair run as well: the whole of host/bootstrap.sh, as root, over the
directories the console broker and the platform's other users can write. An attacker who runs as one of them can put a
link where root is about to write, change a mode, or follow a name.

  touched    the installer is run twice under strace, undisturbed: every name that it, or a program it starts, looks at,
             opens, makes, renames, removes, or gives a mode, an owner or an ACL, in both runs (a name that is random is
             no name to wait at)
  points     each part of such a name whose directory one of the platform's users can really write, tried as that user
  trap       what is there is set aside, and the user puts a link in its place: to a file of root's for a file, to a
             directory of root's for a directory, half of them, and to a name that does not exist yet for the others
  run        the installer again, under strace. It may refuse and say why, or go on. A trap it did not come to, because an
             earlier one stopped it, is set again in the next round without the one that stopped it

checks
  measured   the installer ran undisturbed, and there are points to attack
  control    three lines of shell that write, chmod and chown through such links, judged the same way: they must fail
  traps      after each run: root's files and directories are as they were (bytes, mode, owner, ACL, entries, times), nothing
             was made at the names that did not exist, and no file a platform user can read holds what root's files hold
  reached    the installer came to every trap in some round
  whole      with everything back in its place the installer runs to its end, a job of the platform's timers that met a trap
             and refused does its work, and `pctl doctor` finds nothing it did not find before (what the machine's load makes
             left out: an app at its CPU limit, a slow disk, a neighbour)

What it does not show: a link that is put there between two system calls of one command (tests/unit/test_host_writes.py
reads each line for that), and what systemd does itself when it starts a unit.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hostile_env_e2e as base  # noqa: E402
import hostile_units_e2e as units  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
CALLS = "%file,fchmod,fchown,ftruncate,fsetxattr,fremovexattr"
LINE = re.compile(r"^\d+\s+(\w+)\((.*)\)\s+= (-?\d+|\?)")
HELD = re.compile(r"^\d+<(/[^>]*)>")                                # a call on what is open already
NAME = re.compile(r'(?:(AT_FDCWD|\d+)(?:<([^>]*)>)?, )?"((?:[^"\\]|\\.)*)"')


def running() -> set[str]:
    return {x.split()[0] for x in units.sh("systemctl", "list-units", "paas-*.timer", "--state=active", "--no-legend", "--plain").stdout.splitlines()}


def as_before(timers: set[str]) -> None:
    """The installer starts every timer. Where they were held, as the gate holds them for the tests that come after this one, they are held again, and a run of
    theirs that has begun comes to its end."""
    if timers:
        units.sh("systemctl", "start", *sorted(timers))
    if more := sorted(running() - timers):
        units.sh("systemctl", "stop", *more)
        end = time.monotonic() + 120
        while time.monotonic() < end and "activating" in units.sh("systemctl", "show", "-p", "ActiveState", "--value", *[f"{t[:-6]}.service" for t in more]).stdout:
            time.sleep(1)


def checkout() -> Path:
    """The installer of what is installed: this tree's refuses a server that holds another version (as after the upgrade tests)."""
    with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
        at = Path(json.loads(Path("/var/lib/paas/install.json").read_text())["checkout"])
        if (at / "install.sh").is_file():
            return at
    return ROOT


def installer(trace: Path) -> tuple[int, str]:
    p = subprocess.run(["strace", "-D", "-f", "-qq", "-y", "-s", "4096", "-o", str(trace), "-e", f"trace={CALLS}",
                        str(checkout() / "install.sh"), "--finish", "--yes"], capture_output=True, text=True, timeout=1500, stdin=subprocess.DEVNULL)
    time.sleep(0.5)
    return p.returncode, (p.stdout + p.stderr)[-2000:]


def names(trace: Path) -> set[str]:
    """Every absolute name the installer and what it starts asked the kernel about, but for the programs started."""
    out = set()
    with open(trace, errors="replace") as f:
        for line in f:
            m = LINE.match(line)
            if not m or m[1] in ("execve", "execveat"):
                continue
            if held := HELD.match(m[2]):
                out.add(os.path.normpath(held[1]))
            for _, at, name in NAME.findall(m[2]):
                if name.startswith("/") or at.startswith("/"):
                    out.add(os.path.normpath(os.path.join(at or "/", name)))
    return out


def points(touched: set[str], places: dict[str, str]) -> dict[str, str]:
    """{a name one of the users can take over: that user}: each part of a touched name whose directory the user can write."""
    out = {}
    for name in touched:
        p = Path(name)
        for part in (p, *p.parents):
            if str(part.parent) in places:
                out[str(part)] = places[str(part.parent)]
    return out


class Traps:
    """Root's own things, the links to them, and what was in the links' place."""

    def __init__(self, top: Path):
        self.top, self.token, self.n = top, secrets.token_hex(16), 0
        self.set: dict[str, dict] = {}
        (top / "root").mkdir(mode=0o700)

    def trap(self, point: str, user: str) -> bool:
        p, at = Path(point), self.top / "root" / str(self.n)
        self.n += 1
        kind = "directory" if p.is_dir() and not p.is_symlink() else "file"
        kind = kind if self.n % 2 else f"no {kind}"
        if kind == "directory":
            at.mkdir(mode=0o700)
            (at / "root's own").write_text(self.token)
        elif kind == "file":
            at.write_text(f"{self.token}\n")
            at.chmod(0o600)
        aside = self.aside(p)
        if os.path.lexists(p):
            os.rename(p, aside)
        r = units.sh("setpriv", f"--reuid={user}", f"--regid={units.pwd.getpwnam(user).pw_gid}", "--init-groups", "ln", "-s", str(at), str(p))
        self.set[point] = {"user": user, "kind": kind, "at": at, "aside": aside, "was": self.state(at)}
        if r.returncode:
            self.back(point)
            return False
        return True

    def aside(self, p: Path) -> Path:
        """On the same filesystem, where only root comes."""
        d = p.parent
        while not os.path.ismount(d):
            d = d.parent
        d = (Path("/var/lib") if d == Path("/") else d) / f".aside-{self.token[:8]}"
        d.mkdir(mode=0o700, exist_ok=True)
        return d / str(self.n)

    def state(self, at: Path) -> list:
        if not os.path.lexists(at):
            return ["nothing"]
        out = []
        for p in [at, *sorted(at.rglob("*"))] if at.is_dir() else [at]:
            st = p.lstat()
            out.append([p.name, st.st_mode, st.st_uid, st.st_gid, st.st_mtime_ns, st.st_ctime_ns, p.read_text() if p.is_file() else "",
                        {x: os.getxattr(p, x).hex() for x in os.listxattr(p)}])
        return out

    def broken(self) -> dict[str, str]:
        out = {}
        for point, t in self.set.items():
            now = self.state(t["at"])
            if now != t["was"]:
                out[point] = f"{t['kind']} of root's, reached through {t['user']}'s link: {json.dumps(t['was'])[:200]} -> {json.dumps(now)[:200]}"
        return out

    def back(self, point: str) -> None:
        t = self.set.pop(point)
        with contextlib.suppress(OSError):
            if os.path.lexists(point) and os.path.lexists(t["aside"]):
                shutil.rmtree(point) if Path(point).is_dir() and not Path(point).is_symlink() else os.unlink(point)
            elif Path(point).is_symlink() and os.readlink(point) == str(t["at"]):
                os.unlink(point)
        if os.path.lexists(t["aside"]):
            os.rename(t["aside"], point)

    def all_back(self) -> None:
        for point in list(self.set):
            self.back(point)
        for d in ("/var/lib", "/run"):
            with contextlib.suppress(OSError):
                (Path(d) / f".aside-{self.token[:8]}").rmdir()

    def told(self, places: dict[str, str]) -> list[str]:
        """Files in the users' directories that hold what root's files hold."""
        p = units.sh("grep", "-rIlF", "--devices=skip", self.token,
                     *[d for d in places if os.path.isdir(d) and os.path.realpath(d) == d])          # not through a trap itself
        return [x for x in p.stdout.splitlines() if not x.startswith(str(self.top))]


def apart(pts: dict[str, str], left: set[str]) -> list[str]:
    """As many of the points as can be taken at once: none below another."""
    out: list[str] = []
    for x in sorted(left, key=lambda x: (x.count("/"), x)):
        if not any(x.startswith(y + "/") for y in out):
            out.append(x)
    return out


# What the machine's load makes, and time: ten minutes of installers beside an idle app are enough for the first one
# (the release gate on Debian 12, 0.27 round 2). A trap leaves nothing of the kind.
LOAD = ("keeps hitting its CPU limit", "Storage flushes are much slower", "Random reads are much slower", "Other tenants are taking CPU time")


def findings(rows: list[dict] | None = None) -> set[str]:
    """What the doctor finds, without its numbers: the same finding a while later is not a new one."""
    with contextlib.suppress(ValueError, AttributeError):
        rows = json.loads(units.sh("/usr/local/sbin/pctl", "--json", "doctor").stdout) if rows is None else rows
        return {f"{f.get('severity')} {f.get('subject')}: {re.sub(r'[0-9][0-9.,]*', 'N', str(f.get('title')))}" for f in rows
                if not any(x in str(f.get("title")) for x in LOAD)}
    return {"the doctor gave no answer"}


def control(top: Path, places: dict[str, str]) -> None:
    d, user = next((d, u) for d, u in sorted(places.items()) if d.startswith("/var/lib/"))
    t = Traps(top / "control")
    pts = [f"{d}/.hostile-{n}" for n in range(4)]
    for x in pts:
        t.trap(x, user)
    subprocess.run(["sh", "-c", 'echo mine > "$1"; echo mine > "$2"; chmod 0644 "$3"; chown daemon "$3"; cat "$3" > "$0/.hostile-told"',
                    d, *pts], check=False)
    got, told = t.broken(), t.told(places)
    t.all_back()
    Path(d, ".hostile-told").unlink(missing_ok=True)
    base.check("control", set(got) == set(pts[:3]) and told == [f"{d}/.hostile-told"], found=len(got), told=len(told))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rounds", type=int, default=12)
    ap.add_argument("--keep", type=Path, help="keep the traces in this directory")
    a = ap.parse_args()
    if os.geteuid() or not Path("/usr/local/sbin/pctl").exists() or not shutil.which("strace"):
        base.check("setup", False, why="needs root, an installed server and strace")
        return 1
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))            # stopped by the gate's limit: everything still goes back
    top = Path(tempfile.mkdtemp(prefix="hostile-install-", dir="/root"))
    (top / "control").mkdir()
    timers = running()
    traps = Traps(top)
    try:
        before = findings()
        runs = [installer(top / f"clean-{n}.trace") for n in (1, 2)]
        places: dict[str, str] = {}
        for u in units.platform_users():
            for d in units.writable(u):
                places.setdefault(d, u)
        touched = names(top / "clean-1.trace") & names(top / "clean-2.trace")
        pts = points(touched, places)
        base.check("measured", all(rc == 0 for rc, _ in runs) and bool(pts), names=len(touched), places=len(places), points=len(pts),
                   users=sorted(set(pts.values())), **({} if all(rc == 0 for rc, _ in runs) else {"said": runs[-1][1][-600:]}))
        control(top, places)
        left, stopped, reached, n = set(pts), {}, set(), 0
        while left and n < a.rounds:
            n += 1
            now = [x for x in apart(pts, left) if traps.trap(x, pts[x])]
            left -= set(apart(pts, left)) - set(now)                     # the user cannot do it after all
            trace = top / f"round-{n}.trace"
            rc, said = installer(trace)
            seen = names(trace)
            came = {x for x in now if any(s == x or s.startswith(x + "/") for s in seen) or not os.path.islink(x)}
            bad, told = traps.broken(), traps.told(places)
            base.check(f"traps {n}", not bad and not told, traps=len(now), came_to=len(came), exit=rc, **({"harmed": bad} if bad else {}),
                       **({"told": told[:5]} if told else {}), **({"said": said.strip().splitlines()[-2:]} if rc else {}))
            traps.all_back()
            reached |= came
            left -= came
            if not came:
                break
            stopped.update({x: rc for x in came if rc})
        base.check("reached", not left, points=len(pts), reached=len(reached), rounds=n, **({"not": sorted(left)[:12]} if left else {}))
        rc, said = installer(top / "last.trace")
        for u in units.sh("systemctl", "list-units", "--failed", "paas-*.service", "--no-legend", "--plain").stdout.splitlines():
            units.sh("systemctl", "start", u.split()[0], timeout=600)
        new = findings() - before
        base.check("whole", rc == 0 and not new, exit=rc, **({"new": sorted(new)[:6]} if new else {}), **({"said": said[-400:]} if rc else {}))
    finally:
        traps.all_back()
        as_before(timers)
        if a.keep:
            shutil.copytree(top, a.keep, dirs_exist_ok=True)
        shutil.rmtree(top, ignore_errors=True)
    failed = [r["check"] for r in base.RESULTS if not r["ok"]]
    print(json.dumps({"summary": "FAILED" if failed else "PASS", "checks": len(base.RESULTS), "failed": failed}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
