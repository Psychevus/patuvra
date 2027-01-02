#!/usr/bin/env python3
"""Runs the realistic tests the way the release gate runs them (V-REALISTIC-GATE, tests/realistic/manifest.json).
    python3 -I tests/realistic/run_gate.py --check                  the manifest and this directory agree
    python3 -I tests/realistic/run_gate.py --list host|poc          the tests of a place that run on their own
    sudo python3 -I tests/realistic/run_gate.py --needs host|poc    install what those tests need (a disposable guest)
    sudo python3 -I tests/realistic/run_gate.py --one NAME [--out DIR] [-- ARGS...]
    sudo python3 -I tests/realistic/run_gate.py --all poc [--out DIR]
    python3 -I tests/realistic/run_gate.py --summary DIR/realistic.jsonl
--one runs one test (its before and after commands around it, its timeout) and appends what it found to
DIR/realistic.jsonl. A test passes only when it exits 0, printed at least one line of JSON, no line says "ok": false
and no line says it was skipped: a test that could not look is not a test that found nothing. --all prints one
`ok`/`FAIL` line per test (--one too, after the test's own lines), the lines tools/release/evidence.py counts.
Exit 1 when anything failed.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
MANIFEST = HERE / "manifest.json"
PLACES = ("host", "poc", "none")
NOT_TESTS = {"run_gate.py", "manifest.json", "__init__.py"}
FIELDS = {"name", "where", "args", "timeout", "needs", "before", "after", "note", "via", "why_not", "instead", "kind",       # kind: "measurement" (numbers, no verdict)
          "checks",                          # how many verdicts it must give at least (TST-07)
          "timers"}                          # the server's own timers whose work it waits for: the gate holds them all
CHECK_KEYS = ("check", "case", "scenario", "sample", "name", "test")
DEFAULT_OUT = "/var/lib/paas-test/realistic"


def _pwsh() -> list[list[str]]:
    """PowerShell from Microsoft's own repository (Ubuntu and Debian ship none), for Restore-Vault.ps1."""
    osr = dict(l.rstrip("\n").split("=", 1) for l in open("/etc/os-release") if "=" in l)
    dist, ver = osr.get("ID", "").strip('"'), osr.get("VERSION_ID", "").strip('"')
    deb = f"https://packages.microsoft.com/config/{dist}/{ver}/packages-microsoft-prod.deb"
    return [["curl", "-fsSL", "-o", "/tmp/packages-microsoft-prod.deb", deb],
            ["dpkg", "-i", "/tmp/packages-microsoft-prod.deb"],
            ["apt-get", "update", "-qq"],
            ["apt-get", "install", "-y", "-qq", "powershell"]]


def _have(tool: str):
    return lambda: subprocess.run(["sh", "-c", f"command -v {tool}"], capture_output=True).returncode == 0


NEEDS = {"pwsh": (_have("pwsh"), _pwsh),
         # broker_user_e2e.py lists what the kernel refused the broker's user from strace's failed calls
         "strace": (_have("strace"), lambda: [["apt-get", "install", "-y", "-qq", "strace"]])}


def manifest(path: Path = MANIFEST) -> list[dict]:
    return json.loads(path.read_text())["tests"]


def problems(entries: list[dict], here: Path = HERE, repo: Path = REPO) -> list[str]:
    """Why the manifest does not describe this directory (empty: it does)."""
    out, seen = [], set()
    files = sorted(p.name for p in here.iterdir() if p.is_file() and p.name not in NOT_TESTS
                   and p.suffix in (".py", ".sh"))
    for e in entries:
        n = e.get("name", "?")
        if n in seen:
            out.append(f"{n}: listed twice")
        seen.add(n)
        if extra := set(e) - FIELDS:
            out.append(f"{n}: unknown fields {sorted(extra)}")
        if not (here / n).is_file():
            out.append(f"{n}: no such test in {here.name}/")
        w = e.get("where")
        if w not in PLACES:
            out.append(f"{n}: where must be one of {', '.join(PLACES)}, not {w!r}")
        if w == "none":
            if len(e.get("why_not", "")) < 40 or len(e.get("instead", "")) < 20:
                out.append(f"{n}: a test left out of the gate needs why_not and instead")
            if set(e) & {"args", "before", "after", "needs", "via"}:
                out.append(f"{n}: a test left out of the gate has nothing to run")
        elif "why_not" in e:
            out.append(f"{n}: runs in the gate, so why_not says nothing")
        if w in ("host", "poc") and e.get("kind") != "measurement" and not (type(e.get("checks")) is int and e["checks"] > 0):
            out.append(f"{n}: checks must say how many verdicts it gives at least")
        if not isinstance(e.get("timeout", 900), int) or not 30 <= e.get("timeout", 900) <= 7200:
            out.append(f"{n}: timeout must be whole seconds, 30 to 7200")
        if not all(isinstance(a, str) for a in e.get("args", [])):
            out.append(f"{n}: args must be strings")
        for t in e.get("timers", []):
            if not re.fullmatch(r"paas-[a-z-]+\.timer", str(t)) or not (repo / "host" / "systemd" / t).is_file():
                out.append(f"{n}: {t!r} is no timer of the platform")
        for need in e.get("needs", []):
            if need not in NEEDS:
                out.append(f"{n}: unknown need {need!r} (known: {', '.join(NEEDS)})")
        if "via" in e:
            via = repo / e["via"]
            if not via.is_file():
                out.append(f"{n}: via {e['via']} does not exist")
            elif n not in via.read_text():
                out.append(f"{n}: {e['via']} never runs it")
    for f in files:
        if f not in seen:
            out.append(f"{f}: in {here.name}/ but not in the manifest (give it a place, or why it cannot run in the gate)")
    return out


def entry(name: str, entries: list[dict] | None = None) -> dict:
    for e in entries or manifest():
        if e["name"] == name:
            return e
    raise SystemExit(f"{name}: not in {MANIFEST.name}")


def listed(where: str, entries: list[dict] | None = None, *, with_via: bool = False) -> list[str]:
    return [e["name"] for e in entries or manifest() if e["where"] == where and (with_via or "via" not in e)]


def judge(rc: int | str, out: str, least: int = 0) -> dict:
    """What a test's output says. Lines that are not JSON objects are ignored. least: the checks the manifest asks for;
    a test that ended early with one good line passed until 0.26."""
    lines = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if isinstance(d, dict) and not {"level", "msg"} <= set(d):   # the platform's own log lines are no verdicts
                lines.append(d)
    failed, skipped, checks = [], [], 0
    for d in lines:
        label = next((str(d[k]) for k in CHECK_KEYS if k in d), None)
        if "ok" in d:
            checks += 1
            if d["ok"] is False:
                failed.append(label or json.dumps(d)[:120])
            elif d["ok"] is None:              # a sample or check that could not run (recipe_builds' convention)
                skipped.append(label or "?")
        if "skipped" in d:
            skipped.append(str(d["skipped"])[:200])
        if "summary" in d and "FAILED" in str(d["summary"]):
            failed.append(f"summary: {d['summary']}")
    ok = rc == 0 and bool(lines) and not failed and not skipped and checks >= least
    why = []
    if rc == "timeout":
        why.append("timed out")
    elif rc != 0:
        why.append(f"exit {rc}")
    if not lines:
        why.append("printed no JSON")
    if failed:
        why.append("failed: " + ", ".join(failed[:10]))
    if skipped:
        why.append("skipped: " + "; ".join(skipped[:5]))
    if checks < least:
        why.append(f"{checks} of at least {least} checks")
    return {"ok": ok, "rc": rc, "lines": len(lines), "checks": checks, "failed": failed[:20], "skipped": skipped[:10],
            "why": "; ".join(why) or None}


def _shell(cmd: str, timeout: int = 300) -> tuple[int, str]:
    try:
        p = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=timeout, cwd=REPO)
        return p.returncode, (p.stdout + p.stderr)[-2000:]
    except subprocess.TimeoutExpired:
        return 124, f"{cmd}: timed out after {timeout}s"


def _systemctl(*args: str) -> str:
    return subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=300, check=True).stdout


@contextlib.contextmanager
def timers_on(names: list[str]):
    """The gate holds the server's timers while these tests run, as their work disturbs most of them. What a timer does by itself is what a few of them wait
    for: it runs as long as such a test does, and is held again after the last run of it. One that runs anyway is left alone."""
    on = {line.split()[0] for line in _systemctl("list-units", "paas-*.timer", "--state=active", "--plain", "--no-legend").splitlines() if line.strip()} if names else set()
    held = [t for t in names if t not in on]
    if held:
        _systemctl("start", *held)
    try:
        yield
    finally:
        if held:
            _systemctl("stop", *held)
            for _ in range(120):
                if "activating" not in _systemctl("show", "-p", "ActiveState", "--value", *(t.removesuffix("timer") + "service" for t in held)):
                    break
                time.sleep(1)


def run(e: dict, extra: list[str] | None = None) -> tuple[dict, str]:
    """Runs one test as the gate does. Returns its record and its whole output."""
    with timers_on(e.get("timers", [])):
        return _run(e, extra)


def _run(e: dict, extra: list[str] | None) -> tuple[dict, str]:
    name = e["name"]
    path = HERE / name
    argv = ([sys.executable, "-I", str(path)] if name.endswith(".py") else ["bash", str(path)])
    argv += [a.replace("{repo}", str(REPO)) for a in e.get("args", [])] + list(extra or [])
    t0 = time.monotonic()
    out, rc = "", 0
    if "before" in e:
        brc, bout = _shell(e["before"])
        out += f"[before] {e['before']}: exit {brc}\n{bout}\n"
    try:
        p = subprocess.Popen(argv, cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                             start_new_session=True)            # its own group: a timeout stops what it started too
        try:
            o, _ = p.communicate(timeout=e.get("timeout", 900))
            out += o
            rc = p.returncode
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGTERM)
            try:
                o, _ = p.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                o, _ = p.communicate()
            out += o
            rc = "timeout"
    finally:
        after = None
        if "after" in e:
            arc, aout = _shell(e["after"])
            out += f"\n[after] {e['after']}: exit {arc}\n{aout}\n"
            after = arc
    rec = {"test": name, "where": e["where"], **judge(rc, out, e.get("checks", 0)), "seconds": round(time.monotonic() - t0, 1),
           "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if after not in (None, 0):              # the host was not put back as it was: what follows would not be judged fairly
        rec.update(ok=False, why=f"its after command failed (exit {after})")
    if not rec["ok"]:
        rec["tail"] = out[-1500:]
    return rec, out


def append(out_dir: Path, rec: dict) -> None:
    """Numbered: 1 for a test's first result in this file. The evidence takes one result for a test on a machine, and a
    second one only as the next try of it (tools/release/evidence.py last_tries)."""
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path, before = out_dir / "realistic.jsonl", 0
    if path.is_file():
        for line in path.read_text(errors="replace").splitlines():
            try:
                before += json.loads(line).get("test") == rec["test"]
            except (ValueError, AttributeError):        # a line cut off: evidence.py refuses the file, not this
                continue
    rec["attempt"] = before + 1
    with open(path, "a") as f:
        f.write(json.dumps(rec) + "\n")


def show(rec: dict, out: str) -> None:
    """For the step's log: every line that is not a pass, then the end, then the verdict."""
    for line in out.splitlines():
        if '"ok": true' not in line:
            print(line)
    print(json.dumps({k: rec[k] for k in ("test", "ok", "rc", "checks", "seconds", "why")}))


def step_line(rec: dict, n: int | None = None) -> str:
    """The line tools/release/evidence.py counts (poc/install-test-guest.sh's step format)."""
    num = f"{n:2}  " if n is not None else ""
    return f"{'ok' if rec['ok'] else 'FAIL':5} {num}realistic: {rec['test']} ({int(rec['seconds'])}s)"


def install_needs(where: str) -> int:
    rc = 0
    for need in sorted({n for e in manifest() if e["where"] == where for n in e.get("needs", [])}):
        have, steps = NEEDS[need]
        if have():
            print(f"{need}: already there")
            continue
        for cmd in steps():
            p = subprocess.run(cmd, capture_output=True, text=True, env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"})
            if p.returncode:
                print(f"{need}: {' '.join(cmd)} failed: {(p.stdout + p.stderr)[-500:]}")
                rc = 1
                break
        else:
            print(f"{need}: installed" if have() else f"{need}: still missing after installing")
            rc |= 0 if have() else 1
    return rc


def summary(path: Path) -> list[str]:
    recs = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
    rows = [f"{'ok' if r['ok'] else 'FAILED':6} {r['test']:28} {r['checks']:3} checks {r['seconds']:7.1f}s"
            + ("" if r["ok"] else f"  {r.get('why')}") for r in recs]
    return rows + [f"{sum(r['ok'] for r in recs)} of {len(recs)} realistic tests passed"]


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    extra = argv[argv.index("--") + 1:] if "--" in argv else []
    argv = argv[:argv.index("--")] if "--" in argv else argv
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--list", choices=("host", "poc"))
    g.add_argument("--needs", choices=("host", "poc"))
    g.add_argument("--one", metavar="NAME")
    g.add_argument("--all", choices=("host", "poc"))
    g.add_argument("--summary", metavar="JSONL")
    ap.add_argument("--out", default=os.environ.get("PAAS_REALISTIC_OUT", DEFAULT_OUT))
    a = ap.parse_args(argv)
    if a.check:
        found = problems(manifest())
        for p in found:
            print(p)
        if not found:
            ms = manifest()
            print(f"manifest ok: {len(listed('host', ms))} on the installed host, "
                  f"{len(listed('poc', ms, with_via=True))} on the acceptance VM, {len(listed('none', ms))} left out")
        return 1 if found else 0
    if a.list:
        print("\n".join(listed(a.list)))
        return 0
    if a.needs:
        return install_needs(a.needs)
    if a.summary:
        print("\n".join(summary(Path(a.summary))))
        return 0
    if a.one:
        e = entry(a.one)
        if e["where"] == "none":
            print(f"{a.one}: not run in the gate: {e['why_not']}")
            return 1
        rec, out = run(e, extra)
        append(Path(a.out), rec)
        show(rec, out)
        print(step_line(rec))
        return 0 if rec["ok"] else 1
    fails = 0
    for n, name in enumerate(listed(a.all), 1):              # --all: the lines evidence.py counts
        rec, out = run(entry(name))
        append(Path(a.out), rec)
        print(step_line(rec, n))
        if not rec["ok"]:
            fails += 1
            for line in (rec.get("tail") or "").splitlines()[-30:]:
                print(f"        | {line}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
