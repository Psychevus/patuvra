#!/usr/bin/env python3
"""Release evidence: what the VM release gate (poc/release-gate.sh) proved, bound to the exact tree it ran on.

  evidence.py digest [ROOT]                      the tree's digest (every file but release/evidence/)
  evidence.py record --suite S --rc N --log F    one suite's outcome from its log -> JSON on stdout
  evidence.py seal --version V --out F [--measure M.json] S.json...   the evidence file, from the suites' records
  evidence.py check [--version V] [ROOT]          does release/evidence/<V>.json prove this tree? (exit 0/1)

A release is published only when `check` passes (PAAS_RELEASE=1 tests/unit/test_publication.py runs it): every
required suite ran on this very tree, on a real VM, and nothing failed. Any change to any file afterwards, even
a comment, makes the evidence stale and the gate has to run again. The evidence names the kind of host (kernel,
CPUs, memory) and never its address or name.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE_DIR = "release/evidence"
# suite -> what it proves (docs/release-gate.md)
REQUIRED = {
    "install-ubuntu": "fresh Ubuntu 24.04: installer, setup, first app, HTTPS, builds, upgrades, alerts, uninstall",
    "acceptance-ubuntu": "acceptance suite T01-T38 on Ubuntu 24.04 (isolation, secrets, backups and restores, crashes)",
    "faults-ubuntu": "fault matrix: Docker, containerd, proxy and app failures against their promises",
    "reboot-ubuntu": "a reboot: every app serves again with its secrets",
    "install-debian": "fresh Debian 12: the same installation path",
    "acceptance-debian": "acceptance suite on Debian 12",
    "upgrade": "upgrade from the previous release under load, and a failed upgrade going back",
}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv"}
STEP_OK = re.compile(r"^(?:ok\s+(?:\d+\s+)?|PASS\s+)(?P<name>\S.*?)(?:\s+\(\d+s\))?$")
STEP_FAIL = re.compile(r"^(?:FAIL\s+(?:\d+\s+)?)(?P<name>\S.*?)(?:\s+\(\d+s\))?$")


def files(root: Path) -> list[str]:
    """The tree's files, relative: the tracked ones in a git checkout, else every file (an exported tree)."""
    if (root / ".git").exists():
        p = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True)
        names = [n for n in p.stdout.decode().split("\0") if n]
    else:
        names = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for f in filenames:
                if not f.endswith(".pyc"):
                    names.append(Path(dirpath, f).relative_to(root).as_posix())    # "/" on Windows too: same digest
    return sorted(n for n in names
                  if not n.startswith(EVIDENCE_DIR + "/") and ((root / n).is_symlink() or (root / n).is_file()))


def digest(root: Path = ROOT) -> str:
    h = hashlib.sha256()
    for name in files(root):
        p = root / name
        data = os.readlink(p).encode() if p.is_symlink() else p.read_bytes()
        h.update(name.encode() + b"\0" + hashlib.sha256(data).hexdigest().encode() + b"\n")
    return h.hexdigest()


def record(suite: str, rc: int, log: str) -> dict:
    """One suite's outcome. Counted from the lines every runner prints (ok/PASS, FAIL); the exit code decides."""
    passed, failed = [], []
    for line in log.splitlines():
        line = line.rstrip()
        if m := STEP_FAIL.match(line):
            failed.append(m["name"][:160])
        elif m := STEP_OK.match(line):
            passed.append(m["name"][:160])
    return {"suite": suite, "exit": rc, "passed": len(passed), "failed": len(failed), "failures": failed[:50],
            "ok": rc == 0 and not failed and bool(passed), "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def host() -> dict:
    mem = 0
    try:
        with open("/proc/meminfo") as f:
            mem = int(next(l for l in f if l.startswith("MemTotal:")).split()[1]) // 1024
    except (OSError, StopIteration, ValueError):
        pass
    return {"kernel": platform.release(), "machine": platform.machine(), "cpus": os.cpu_count(), "memory_mb": mem,
            "kvm": os.path.exists("/dev/kvm")}


def seal(version: str, records: list[dict], root: Path = ROOT, measurements: list[dict] | None = None) -> dict:
    """Measurements (tools/bench/footprint.py) are recorded as measured, never judged."""
    return {"version": version, "digest": digest(root), "host": host(),
            "sealed": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "suites": {r["suite"]: r for r in records}, "measurements": measurements or []}


def problems(ev: dict | None, version: str, root: Path = ROOT) -> list[str]:
    """Why this evidence does not prove this tree (empty: it does)."""
    if ev is None:
        return [f"no evidence: run poc/release-gate.sh on a host with KVM and commit {EVIDENCE_DIR}/{version}.json"]
    out = []
    if ev.get("version") != version:
        out.append(f"evidence is for {ev.get('version')}, this tree is {version}")
    if ev.get("digest") != digest(root):
        out.append("evidence was made on another tree (a file changed since the gate ran): run the gate again")
    suites = ev.get("suites") or {}
    for name in REQUIRED:
        s = suites.get(name)
        if s is None:
            out.append(f"{name}: did not run")
        elif not s.get("ok"):
            out.append(f"{name}: failed ({s.get('failed')} failure(s): {', '.join(s.get('failures') or [])[:200]})")
    return out


def tree_version(root: Path = ROOT) -> str:
    m = re.search(r'^VERSION = "([^"]+)"', (root / "pctl" / "pctl.py").read_text(), re.M)
    return m.group(1) if m else "?"


def load(version: str, root: Path = ROOT) -> dict | None:
    p = root / EVIDENCE_DIR / f"{version}.json"
    return json.loads(p.read_text()) if p.exists() else None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("digest"); d.add_argument("root", nargs="?", default=str(ROOT))
    r = sub.add_parser("record"); r.add_argument("--suite", required=True); r.add_argument("--rc", type=int, required=True)
    r.add_argument("--log", required=True)
    s = sub.add_parser("seal"); s.add_argument("--version"); s.add_argument("--out", required=True)
    s.add_argument("--root", default=str(ROOT)); s.add_argument("--measure", action="append", default=[])
    s.add_argument("records", nargs="+")
    c = sub.add_parser("check"); c.add_argument("--version"); c.add_argument("root", nargs="?", default=str(ROOT))
    a = ap.parse_args(argv)
    if a.cmd == "digest":
        print(digest(Path(a.root)))
    elif a.cmd == "record":
        print(json.dumps(record(a.suite, a.rc, Path(a.log).read_text(errors="replace"))))
    elif a.cmd == "seal":
        root = Path(a.root)
        ev = seal(a.version or tree_version(root), [json.loads(Path(f).read_text()) for f in a.records], root,
                  [json.loads(Path(f).read_text()) for f in a.measure])
        Path(a.out).write_text(json.dumps(ev, indent=1) + "\n")
        bad = problems(ev, ev["version"], root)
        print("\n".join(bad) if bad else f"sealed: {ev['version']}, every required suite passed on this tree")
        return 1 if bad else 0
    else:
        root = Path(a.root)
        version = a.version or tree_version(root)
        bad = problems(load(version, root), version, root)
        print("\n".join(bad) if bad else f"{version}: the release gate passed on this very tree")
        return 1 if bad else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
