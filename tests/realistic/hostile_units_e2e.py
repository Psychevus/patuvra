#!/usr/bin/env python3
"""Every root unit of an installed server, run for real beside what the platform's other users can plant (B-ENV).

    sudo python3 -I tests/realistic/hostile_units_e2e.py [--unit NAME]... [--keep DIR]

hostile_env_e2e.py measures the door a person uses (sudo). This one measures root's other way in: the units. systemd
gives a unit only the variables of its unit file, so what an attacker who runs as one of the platform's own users
(the console broker above all) has left is the disk: a file where a program root starts would look for its settings,
or a program, library or module in a place that user may write.

  writable   every directory each platform user can really write is found by asking as that user (find -writable)
  bait       in each of them, as that user: .gitconfig, .config/git/config, .docker/config.json, .ssh/config, .curlrc,
             .popt, .netrc, .bashrc, .profile, a Python user site with usercustomize.py and a .pth, sitecustomize.py,
             and programs named git, docker, sh ...; each leaves a mark if it is ever used
  run        each unit whose commands root runs (also a "+" command of a unit with a user of its own) is started with
             each command under strace; the ones that serve are asked something through Bridge while they are traced

  control    a unit of the test's own, with the settings root's units had up to 0.22 (a home below such a place) and a
             program of that place in its PATH, goes through the same trace and the same judgement, and must fail it

checks, one line per unit
  bait       no program looked at a planted file, and no mark was left; two may meet one as data (counted as `as_data`): pctl
             itself, which tidies directories it shares with the broker, and the backup's restic below a directory it was told
             to back up. Neither loads anything from it (programs, below)
  variables  no variable given to any program names a place one of those users may write
  programs   nothing was executed, and no library or Python module loaded, from such a place
  ran        each command was traced from its first instruction (its exit status is recorded, not judged: a server
             without a standby answers that it has none)

It needs an installed server and strace, changes no unit file (a drop-in below /run, removed at the end) and removes
what it planted. What it does not show: a program only started with a standby, a vault or a tunnel configured (the
line names every program each unit started, so what was not reached can be read off).
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import pwd
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hostile_env_e2e as base  # noqa: E402

DROP = "90-traced.conf"
LINES = ("ExecStartPre", "ExecStart", "ExecStartPost", "ExecStop", "ExecStopPost")
SERVES = 40                                 # seconds a unit that serves is traced for, at most
LAST = ("paas-boot.service",)               # what puts every app up again comes at the end
MARK = "ENVBAIT"
OWN = ("/usr/local/sbin/pctl",)


def sh(*args: str, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, **kw)


def platform_users() -> list[str]:
    return sorted(p.pw_name for p in pwd.getpwall() if p.pw_name.startswith("paas-") and p.pw_uid)


def writable(user: str) -> list[str]:
    """Directories `user` can write, found as that user. A sticky one (/tmp) is not such a place: what root makes there
    is root's, and nobody else can take it away."""
    p = sh("setpriv", f"--reuid={user}", f"--regid={pwd.getpwnam(user).pw_gid}", "--init-groups", "find", "/etc", "/home",
           "/opt", "/root", "/run", "/srv", "/usr", "/var", "-path", "/var/lib/docker", "-prune", "-o", "-path", "/var/lib/containerd",
           "-prune", "-o", "-type", "d", "!", "-perm", "-1000", "-writable", "-print")
    return sorted(set(p.stdout.splitlines()))


def plant(dirs: dict[str, str], marks: Path) -> list[Path]:
    """The bait below every directory, written by the user who can: {directory: user}. Returns what was made."""
    made: list[Path] = []
    run = f"/bin/sh -c 'echo x >> {marks}/$$'"
    site = f"open('{marks}/python', 'a').write('x')\n"
    git = f"[core]\n\tsshCommand = {run}\n\tfsmonitor = {run}\n\thooksPath = /{MARK}\n[safe]\n\tdirectory = *\n"
    files = {".gitconfig": git, ".config/git/config": git, ".docker/config.json": json.dumps({"credsStore": MARK}),
             ".ssh/config": f"Host *\n  ProxyCommand {run}\n", ".curlrc": f'trace-ascii = "{marks}/curl"\n',
             ".popt": f"rsync alias --archive --log-file={marks}/popt\n", ".netrc": f"machine {MARK} login x password x\n",
             ".bashrc": f"echo x >> {marks}/bashrc\n", ".profile": f"echo x >> {marks}/profile\n",
             "sitecustomize.py": site, "usercustomize.py": site}
    for v in range(10, 16):
        files[f".local/lib/python3.{v}/site-packages/usercustomize.py"] = site
        files[f".local/lib/python3.{v}/site-packages/bait.pth"] = f"import os; {site}"
    for prog in ("git", "docker", "sh", "curl", "rsync", "ssh", "python3", "systemctl", "restic"):
        files[f"bin/{prog}"] = files[prog] = f"#!/bin/sh\necho x >> {marks}/program-{prog}\n"
    code = ("import json,os,sys\n"
            "top,files=json.load(sys.stdin)\n"
            "for name,text in files.items():\n"
            "    p=os.path.join(top,name); d=top\n"
            "    for part in name.split('/')[:-1]:\n"
            "        d=os.path.join(d,part)\n"
            "        try: os.mkdir(d,0o755); print(d)\n"
            "        except OSError: pass\n"
            "    try: fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o755)\n"
            "    except OSError: continue\n"
            "    os.write(fd,text.encode()); os.fchmod(fd,0o755); os.close(fd); print(p)\n")
    for d, user in dirs.items():
        p = sh("setpriv", f"--reuid={user}", f"--regid={pwd.getpwnam(user).pw_gid}", "--init-groups", sys.executable, "-I", "-c", code,
               input=json.dumps([d, files]))
        made += [Path(x) for x in p.stdout.splitlines()]
    return made


def unplant(made: list[Path]) -> None:
    for p in reversed(made):
        with contextlib.suppress(OSError):
            p.rmdir() if p.is_dir() and not p.is_symlink() else p.unlink()


def commands(unit: str) -> tuple[str, dict[str, list[str]]]:
    """The unit's user and its command lines, as its files say (later files win, an empty value starts the list anew)."""
    user, lines = "", {}
    for line in sh("systemctl", "cat", unit).stdout.replace("\\\n", " ").splitlines():
        k, eq, v = line.partition("=")
        if k == "User" or (k == "DynamicUser" and v.strip() == "yes"):
            user = v.strip()
        elif eq and k in LINES:
            lines[k] = [*lines.get(k, []), v.strip()] if v.strip() else []
    return user, {k: v for k, v in lines.items() if v}


def as_root(user: str, line: str) -> bool:
    return user in ("", "root", "0") or "+" in re.match(r"[-@:+!]*", line)[0]


def dropin(unit: str, user: str, lines: dict[str, list[str]], traces: Path) -> list[tuple[Path, str]]:
    """A drop-in that starts each command root runs under strace; the other lines stay as they are. -D: the traced
    program keeps the process id systemd knows (a socket is handed to that id)."""
    out, text = [], ["[Service]", "SystemCallFilter=", "MemoryMax=infinity", "MemoryHigh=infinity", "TasksMax=infinity",
                     "TimeoutStartSec=900", f"ReadWritePaths={traces}"]
    for k, vs in lines.items():
        text.append(f"{k}=")
        for n, v in enumerate(vs):
            if as_root(user, v):
                pre = re.match(r"[-@:+!]*", v)[0]
                trace = traces / f"{unit}.{k}.{n}.trace"
                out.append((trace, v[len(pre):].split()[0]))
                v = f"{pre}/usr/bin/strace -D -f -qq -v -y -s 4096 -o {trace} -e trace=%%process,%%file,chdir,fchdir,connect {v[len(pre):]}"
            text.append(f"{k}={v}")
    d = Path("/run/systemd/system") / f"{unit}.d"
    d.mkdir(parents=True, exist_ok=True)
    (d / DROP).write_text("\n".join(text) + "\n")
    return out


def ask_bridge() -> list[int]:
    """What Bridge shows, so that host control and the Docker guard have something to do. The link is a new session."""
    out = sh("/usr/local/sbin/pctl", "console").stdout
    m, port = re.search(r"[#&?]k=([\w-]+)", out), re.search(r"127\.0\.0\.1:(\d+)", out)
    said = []
    env = next((e for e in json.loads(sh("/usr/local/sbin/pctl", "--json", "status").stdout or "{}").get("apps", [])), None)
    paths = ["overview", "doctor", "machine", "services", "integrations", "domain", "recovery", "events"] + ([f"logs?app={env['app']}&env={env['env']}",
                                                         f"app?app={env['app']}&env={env['env']}"] if env else [])
    for p in paths:
        r = urllib.request.Request(f"http://127.0.0.1:{port[1] if port else 7070}/api/{p}",
                                   headers={"Authorization": f"Bearer {m[1] if m else ''}"})
        try:
            with urllib.request.urlopen(r, timeout=60) as a:
                said.append(a.status)
        except OSError as e:
            said.append(getattr(e, "code", 0))
    return said


def backed_up(n: dict) -> bool:
    told = [a.rstrip("/") + "/" for a in n["argv"] if a.startswith("/")]
    return Path(n["program"]).name == "restic" and "backup" in n["argv"] and os.path.normpath(n["path"]).startswith(tuple(told))


def as_data(n: dict) -> bool:
    """Read as what it is, a file of somebody else's, by a program whose work that is."""
    return n["program"] in OWN or backed_up(n)


def judge(f: dict, planted: set[str], places: dict[str, str]) -> list[str]:
    def place(path: str) -> str | None:
        p = Path(os.path.normpath(path))
        return next((str(d) for d in (p, *p.parents) if str(d) in places), None)
    bad = []
    for x in f["execs"]:
        for kv in x["env"]:
            k, _, v = kv.partition("=")
            for path in re.findall(r"/[^\s:;,'\"=]+", v):
                if place(path):
                    bad.append(f"{Path(x['path'] or '?').name} was given {k}={v[:80]}, which {places[place(path)]} may write")
        if x["ret"].startswith("0") and place(x["path"] or "/"):
            bad.append(f"executed {x['path']}, which {places[place(x['path'])]} may write")
    for n in f["names"]:
        p = os.path.normpath(n["path"])
        if p in planted and not as_data(n):
            bad.append(f"{Path(n['program']).name}: {n['call']} {p} -> {n['ret'][:30]}")
        elif not backed_up(n) and n["call"] in ("open", "openat") and n["ret"][:1].isdigit() and re.search(r"\.(so(\.[\d.]+)?|py|pyc|pth)$", p) and place(p):
            bad.append(f"loaded {p}, which {places[place(p)]} may write")
    return sorted(set(bad))


def measure(wanted: list[tuple[Path, str]], marks: Path, planted: set[str], places: dict[str, str]) -> dict:
    """What the traces of one unit say, and the marks the bait left (taken away for the next one)."""
    d = {"bad": [], "programs": set(), "processes": 0, "files": 0, "as_data": 0, "missing": []}
    for trace, first in wanted:
        f = base.follow(base.parse_trace(trace), first, "/") if trace.exists() else {"found": False}
        if not f["found"]:
            d["missing"].append(f"{trace.name}: {first} was not seen to start")
            continue
        d["bad"] += judge(f, planted, places)
        d["programs"] |= {Path(x["path"] or "?").name for x in f["execs"] if x["ret"].startswith("0")}
        d["as_data"] += len({n["path"] for n in f["names"] if os.path.normpath(n["path"]) in planted and as_data(n)})
        d["processes"], d["files"] = d["processes"] + len(f["pids"]), d["files"] + len(f["names"])
    d["marks"] = sorted(p.name for p in marks.iterdir())
    for p in marks.iterdir():
        p.unlink()
    return d


def control(traces: Path, marks: Path, planted: set[str], places: dict[str, str]) -> None:
    """A unit that is wrong in each way the judgement looks for."""
    runs = {d for d in places if not os.statvfs(d).f_flag & os.ST_NOEXEC}             # /run may refuse to run a program at all
    place = next(d for d in sorted(runs) if f"{d}/bin/git" in planted and f"{d}/.gitconfig" in planted)
    unit = Path("/run/systemd/system/hostile-control.service")
    git = shutil.which("git") or "/usr/bin/git"
    unit.write_text(f"[Service]\nType=oneshot\nEnvironment=HOME={place}\nExecStart=-{git} config --get core.hooksPath\n"
                    f"ExecStart=-/usr/bin/env PATH={place}/bin:/usr/bin:/bin git --version\n")
    try:
        wanted = dropin(unit.name, "", commands(unit.name)[1] or {}, traces)
        sh("systemctl", "daemon-reload")
        sh("systemctl", "start", unit.name, timeout=120)
        time.sleep(0.5)
        d = measure(wanted, marks, planted, places)
        said = " / ".join(d["bad"])
        found = {"variable": "was given HOME=" in said, "bait": f"{place}/.gitconfig ->" in said, "program": f"executed {place}/bin/git" in said,
                 "mark": "program-git" in d["marks"]}
        base.check("control", len(wanted) == 2 and all(found.values()), found=found, place=place)
    finally:
        for f in (unit.parent / f"{unit.name}.d" / DROP, unit):
            f.unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            (unit.parent / f"{unit.name}.d").rmdir()
        sh("systemctl", "daemon-reload")


def one(unit: str, traces: Path, marks: Path, planted: set[str], places: dict[str, str]) -> None:
    user, lines = commands(unit)
    kind = sh("systemctl", "show", "-p", "Type", "--value", unit).stdout.strip()
    was = sh("systemctl", "is-active", unit).stdout.strip() == "active" and kind != "oneshot"
    wanted = dropin(unit, user, lines, traces)
    try:
        sh("systemctl", "daemon-reload")
        sh("systemctl", "reset-failed", unit)
        t, asked = time.monotonic(), None
        if kind == "oneshot":
            sh("systemctl", "restart", unit, timeout=1200)            # one that stays "active" after its work starts again, too
        else:
            sh("systemctl", "restart", unit, timeout=300)
            if user in ("", "root", "0"):
                asked = ask_bridge()
            time.sleep(max(0.0, min(3.0, SERVES - (time.monotonic() - t))))
            sh("systemctl", "stop", unit, timeout=120)
        result = sh("systemctl", "show", "-p", "Result", "-p", "ExecMainStatus", "--value", unit).stdout.split()
        time.sleep(0.5)
        d = measure(wanted, marks, planted, places)
        # a condition of the unit that does not hold here (no standby, no tunnel) starts nothing: said, not a failure
        idle = not d["processes"] and sh("systemctl", "show", "-p", "ConditionResult", "--value", unit).stdout.strip() == "no"
        base.check(unit, not d["bad"] and not d["marks"] and (idle or not d["missing"]), result=result, commands=len(wanted),
                   seconds=round(time.monotonic() - t, 1), processes=d["processes"], files_named=d["files"], as_data=d["as_data"], programs=sorted(d["programs"]),
                   **({"asked": asked} if asked else {}), **({"condition": "does not hold here"} if idle else {}),
                   **{k: d[n][:12] for k, n in (("problems", "bad"), ("marks", "marks"), ("not_seen", "missing")) if d[n]})
    finally:
        with contextlib.suppress(OSError):
            (Path("/run/systemd/system") / f"{unit}.d" / DROP).unlink()
            (Path("/run/systemd/system") / f"{unit}.d").rmdir()
        sh("systemctl", "daemon-reload")
        sh("systemctl", "reset-failed", unit)
        if was:
            sh("systemctl", "start", unit)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--unit", action="append", help="only this unit (repeatable)")
    ap.add_argument("--keep", type=Path, help="keep the traces in this directory")
    a = ap.parse_args()
    if os.geteuid() or not Path("/usr/local/sbin/pctl").exists() or not shutil.which("strace"):
        base.check("setup", False, why="needs root, an installed server and strace")
        return 1
    all_units = [x.split()[0] for x in sh("systemctl", "list-unit-files", "paas-*.service", "--no-legend").stdout.splitlines()]
    units = [u for u in (a.unit or sorted(all_units, key=lambda u: (u in LAST, u)))
             if any(as_root(commands(u)[0], v) for vs in commands(u)[1].values() for v in vs)]
    timers = [x.split()[0] for x in sh("systemctl", "list-units", "paas-*.timer", "--no-legend", "--plain").stdout.splitlines()]
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))            # stopped by the gate's limit: what was planted still goes
    top = Path(tempfile.mkdtemp(prefix="units-", dir="/var/lib"))
    traces, marks, made = top / "traces", top / "marks", []
    traces.mkdir()
    marks.mkdir()
    os.chmod(top, 0o755)
    os.chmod(marks, 0o1777)
    try:
        if timers:
            sh("systemctl", "stop", *timers)
        places: dict[str, str] = {}
        for u in platform_users():
            for d in writable(u):
                places.setdefault(d, u)
        made = plant({d: u for d, u in places.items() if not d.startswith(str(top))}, marks)
        planted = {str(p) for p in made if not p.is_dir()}
        base.check("planted", bool(planted), users=platform_users(), places=len(places), files=len(planted), units=len(units),
                   not_root=sorted(set(all_units) - set(units)) if not a.unit else None)
        control(traces, marks, planted, places)
        for u in units:
            one(u, traces, marks, planted, places)
    finally:
        unplant(made)
        if timers:
            sh("systemctl", "start", *timers)
        if a.keep:
            shutil.copytree(traces, a.keep, dirs_exist_ok=True)
        shutil.rmtree(top, ignore_errors=True)
    failed = [r["check"] for r in base.RESULTS if not r["ok"]]
    print(json.dumps({"summary": "FAILED" if failed else "PASS", "checks": len(base.RESULTS), "failed": failed}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
