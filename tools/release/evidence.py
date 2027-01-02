#!/usr/bin/env python3
"""Release evidence: what the VM release gate (poc/release-gate.sh) proved, bound to the exact tree it ran on.

  evidence.py digest [ROOT]                      the tree's digest (every file but release/evidence/, with its executable bit)
  evidence.py record --suite S --rc N --log F    one suite's outcome from its log -> JSON on stdout
  evidence.py seal --version V --out F [--measure NAME.json] [--realistic RUN.jsonl] [--guest MACHINE.json]
                   [--logs DIR] S.json...        the evidence file, from the suites' records; with DIR the suites' logs are
                                                 kept beside it (release/evidence/<V>/SUITE.log)
  evidence.py check [--version V] [ROOT]          does release/evidence/<V>.json prove this tree? (exit 0/1)

A release is published only when `check` passes (PAAS_RELEASE=1 tests/unit/test_publication.py runs it): every
required suite ran on this very tree, on a real VM, and nothing failed; every realistic test that
tests/realistic/manifest.json places in the gate ran where it says and passed (tests/realistic/run_gate.py judged
it: a test that skipped did not pass). Any change to any file afterwards, even
a comment, makes the evidence stale and the gate has to run again. The evidence names the kind of host (kernel,
CPUs, memory) and never its address or name.

Since format 3 (0.26, TST-07 of the reassessment of 0.25.0) it also says what the suites ran on (each guest's image,
kernel, Docker, containerd, runc, Compose, Python and systemd: Docker comes unpinned from its repository, so the same
tree may be proved on other software a month later), the logs whose digests it holds are published with it and are
counted again by `check`, and a realistic test must have made the checks tests/realistic/manifest.json asks of it.
Since format 4 (0.28, review of 0.27.0) nothing in it is taken at its word any more: what each machine has to be and to
measure is named in release/gate-suites.json, a measurement that is missing refuses the evidence with its name, every
budget is judged again from the figures (tools/release/measured.py), one realistic test on one machine has one result
(an earlier try is kept apart from it), and a field of another shape than it must have is a problem with its address.
Which format a tree needs is written in the tree: evidence of 0.26 and 0.27 is still judged by the rules it was made by.

What it cannot do is prove that nobody wrote it by hand: behind it stands the release key's signature, and that anybody
with KVM and the previous tree can run the gate again.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import platform
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import measured  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE_DIR = "release/evidence"
# suite -> what it proves (docs/release-gate.md)
REQUIRED = {
    "install-ubuntu": "fresh Ubuntu 24.04: installer, setup, first app, HTTPS, builds, upgrades, alerts, uninstall",
    "acceptance-ubuntu": "acceptance suite T01-T46 on Ubuntu 24.04 (isolation, secrets, backups and restores, crashes)",
    "faults-ubuntu": "fault matrix: Docker, containerd, proxy and app failures against their promises",
    "reboot-ubuntu": "a reboot: every app serves again with its secrets",
    "install-debian": "fresh Debian 12: the same installation path",
    "acceptance-debian": "acceptance suite on Debian 12",
    "faults-debian": "the same fault matrix on Debian 12",
    "reboot-debian": "the same reboot on Debian 12",
    "upgrade": "upgrade from the previous release under load, and a failed upgrade going back",
    "upgrade-debian": "the same upgrade on Debian 12",
    "lost-server": "a server in use is lost with everything on it, and comes back from its recovery kit and its backups",
    "lost-server-debian": "the same loss and return on Debian 12",
    "realistic-ubuntu": "realistic tests on the acceptance VM: launch in a browser, release switch under live traffic, "
                        "timers on live workloads, the vault, private access",
}
# where each place of tests/realistic/manifest.json runs: one run (a realistic.jsonl) per machine
REALISTIC_RUNS = {"host": ("host-ubuntu", "host-debian"), "poc": ("poc-ubuntu",)}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv"}
STEP_OK = re.compile(r"^(?:ok\s+(?:\d+\s+)?|PASS\s+)(?P<name>\S.*?)(?:\s+\(\d+s\))?$")
STEP_FAIL = re.compile(r"^(?:FAIL\s+(?:\d+\s+)?)(?P<name>\S.*?)(?:\s+\(\d+s\))?$")
STEP_SKIP = re.compile(r"^(?:SKIP\s+(?:\d+\s+)?)(?P<name>\S.*?)(?:\s+\(\d+s\))?$")
# 0.24 (release-assurance review): a PASS line that says it skipped is a skip. The acceptance suite printed
# "PASS T35 - console not enabled on this host (skipped)", and the gate's acceptance VM never enables the console:
# 0.19.0 to 0.23.0 sealed T35, T37 and T40 (the console broker's boundary) as passed without running them.
SKIP_WORDS = re.compile(r"\((?:skipped|not run)\b[^)]*\)\s*$", re.I)
EVIDENCE_FORMAT = 2                # a suite's record
LOGS_FORMAT = 3                    # the evidence file: modes in the digest, guests, logs (0.26, 0.27)
SEAL_FORMAT = 4                    # ... named measurements judged again, what each machine must be, one result per test
# each machine the suites ran on (poc/guest-versions.py writes one file per machine), and what has to be known of it
GUESTS = ("install-ubuntu", "acceptance-ubuntu", "install-debian", "acceptance-debian", "upgrade", "upgrade-debian", "lost-server",
          "lost-server-debian")
GUEST_KEYS = ("os", "kernel", "docker", "containerd", "runc", "compose", "python", "systemd", "image", "image_sha256")
# Skips a required suite may have, each with why it is acceptable and what covers it instead. Empty: the gate runs
# everything. Adding one is a reviewed change to this file, never a flag.
ALLOWED_SKIPS: dict[str, dict[str, str]] = {}
ACCEPTANCE_SUITES = ("acceptance-ubuntu", "acceptance-debian")
ACCEPTANCE_RUNNER = "tests/acceptance/run.sh"
# measurement tests (realistic manifest "kind": "measurement") report numbers and no verdict; every other realistic
# test must have made at least one check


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


def modes(root: Path) -> dict[str, str] | None:
    """The index's modes, where the files cannot say theirs: a checkout with core.fileMode off (Git for Windows, a
    Windows drive in WSL). None: the files on disk say it."""
    if not (root / ".git").exists():
        return None
    git = lambda *a: subprocess.run(["git", "-C", str(root), *a], capture_output=True)
    if git("config", "--type=bool", "core.fileMode").stdout.strip() != b"false":
        return None
    out = {}
    for one in git("ls-files", "-s", "-z").stdout.decode().split("\0"):
        if one:
            meta, name = one.split("\t", 1)
            out[name] = meta.split(" ", 1)[0]
    return out


def digest(root: Path = ROOT, index: dict[str, str] | None = None) -> str:
    """Name, kind (a file, an executable one, a link) and content of every file. Up to 0.25 the kind was not in it:
    `chmod -x host/bootstrap.sh` left the evidence valid (TST-07). index: the modes, from who knows them better than
    the files here (attest.py, which unpacks the tag's archive, on Windows too)."""
    h, index = hashlib.sha256(), index if index is not None else modes(root)
    for name in files(root):
        p = root / name
        link = p.is_symlink()
        data = os.readlink(p).encode() if link else p.read_bytes()
        x = index.get(name) == "100755" if index is not None else bool(p.lstat().st_mode & 0o100)
        kind = b"link" if link else b"exec" if x else b"file"
        h.update(name.encode() + b"\0" + kind + b"\0" + hashlib.sha256(data).hexdigest().encode() + b"\n")
    return h.hexdigest()


def record(suite: str, rc: int, log: str) -> dict:
    """One suite's outcome. Counted from the lines every runner prints (ok/PASS, FAIL, SKIP); the exit code decides.
    Every step's name is kept (not only a count), skips apart from passes, and the log's digest, so that check can
    judge the record again instead of trusting its "ok"."""
    passed, failed, skipped = [], [], []
    for line in log.splitlines():
        line = line.rstrip()
        if m := STEP_FAIL.match(line):
            failed.append(m["name"][:160])
        elif m := STEP_SKIP.match(line):
            skipped.append(m["name"][:160])
        elif m := STEP_OK.match(line):
            (skipped if SKIP_WORDS.search(m["name"]) else passed).append(m["name"][:160])
    return {"suite": suite, "format": EVIDENCE_FORMAT, "exit": rc, "passed": len(passed), "failed": len(failed),
            "skipped": len(skipped), "failures": failed[:50], "skips": skipped[:50], "steps": passed[:500],
            "log_sha256": hashlib.sha256(log.encode(errors="replace")).hexdigest(),
            "ok": rc == 0 and not failed and not skipped and bool(passed),
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


SUITES_FILE = "release/gate-suites.json"
UPGRADES_FILE = "release/upgrades.json"                       # tools/release/upgrades.py


def suites_manifest(root: Path = ROOT) -> dict | None:
    """release/gate-suites.json: the steps each suite must pass, by key (R11-64). None for a tree without it (before
    0.25); a file that is there and cannot be read is an error, never "no requirement"."""
    f = root / SUITES_FILE
    if not f.is_file():
        return None
    m = json.loads(f.read_text())
    if not isinstance(m, dict) or not isinstance(m.get("suites"), dict):
        raise ValueError(f"{SUITES_FILE}: no suites")
    if _count(m.get("format")) and m["format"] >= 2:            # 0.28: a list that is not there is not "nothing to ask"
        for part in ("guests", "measurements"):
            if not isinstance(m.get(part), dict) or not m[part] or not all(isinstance(x, dict) for x in m[part].values()):
                raise ValueError(f"{SUITES_FILE}: no {part}")
        if lost := [g for g in GUESTS if g not in m["guests"]]:
            raise ValueError(f"{SUITES_FILE}: guests does not say what {', '.join(lost)} has to be")
        if lost := [n for n, w in m["measurements"].items() if w.get("guest") not in m["guests"]]:
            raise ValueError(f"{SUITES_FILE}: {', '.join(lost)} is measured on no machine of guests")
    return m


def needed_format(root: Path = ROOT) -> int:
    """The evidence format this tree asks for: what its own gate-suites.json was made for."""
    m = suites_manifest(root)
    return SEAL_FORMAT if m is not None and _count(m.get("format")) and m["format"] >= 2 else LOGS_FORMAT


def step_key(rule: str, name: str) -> str:
    if rule == "first-word":
        return name.split(" ", 1)[0]
    n = re.sub(r"\s+", " ", re.sub(r"\([^()]*\)", "", name)).strip()
    if rule == "before-dash":
        n = n.split(" - ", 1)[0].strip()
    elif rule != "name":
        raise ValueError(f"{SUITES_FILE}: unknown key rule {rule!r}")
    return n


def expected_steps(suite: str, root: Path = ROOT) -> list[str] | None:
    """The steps a suite must report as passed. From release/gate-suites.json (0.25); older trees: the acceptance
    runner's own list (None: the suite has no fixed list)."""
    m = suites_manifest(root)
    if m is not None:
        want = m["suites"].get(suite)
        return list(want["steps"]) if want else None
    if suite in ACCEPTANCE_SUITES:
        f = root / ACCEPTANCE_RUNNER
        if not f.is_file():
            return None
        m = re.search(r"^for t in ((?:T\d+\s*)+); do run", f.read_text(), re.M)
        return m.group(1).split() if m else None
    return None


def _count(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def suite_problems(name: str, s: dict, root: Path = ROOT, seal_format: int = 0) -> list[str]:
    """Judge one suite's record again from its fields (never from its "ok" alone). Since 0.25 (R11-64, independent
    review of 0.24.0) the fields must also agree with each other: 0.24 accepted a record saying skipped=1 with no
    skip named, and an installation suite cut to a single passing step. seal_format: of the evidence it is in; from 4 a
    record has to say whose it is (E-05: without the field it was taken for whatever it was filed under)."""
    out = []
    if not isinstance(s, dict):
        return [f"{name}: the record is not an object"]
    allowed = ALLOWED_SKIPS.get(name, {})
    fmt = s.get("format", 1)
    if not _count(fmt) or fmt < EVIDENCE_FORMAT:
        return [f"{name}: recorded by an evidence.py older than format {EVIDENCE_FORMAT} (no step names, no skips, "
                "no log digest): run the gate again"]
    if seal_format >= SEAL_FORMAT and "suite" not in s:
        out.append(f"{name}: the record does not say of which suite it is (suite)")
    elif s.get("suite", name) != name:
        out.append(f"{name}: the record names another suite ({str(s.get('suite'))[:40]})")
    for k in ("exit", "passed", "failed", "skipped"):
        if not _count(s.get(k)):
            out.append(f"{name}: {k} is not a count ({type(s.get(k)).__name__} {str(s.get(k))[:20]})")
    lists = {k: s.get(k) if isinstance(s.get(k), list) else None for k in ("steps", "failures", "skips")}
    for k, v in lists.items():
        if v is None or not all(isinstance(x, str) for x in v):
            out.append(f"{name}: {k} is not a list of step names")
    if out:
        return out
    if s["exit"] != 0:
        out.append(f"{name}: exited {s['exit']}")
    if s["failed"] or lists["failures"]:
        out.append(f"{name}: failed ({s['failed']} failure(s): {', '.join(lists['failures'])[:200]})")
    if s["failed"] != len(lists["failures"]) and not (s["failed"] > 50 and len(lists["failures"]) == 50):
        out.append(f"{name}: failed={s['failed']} but {len(lists['failures'])} failure(s) named")
    if s["skipped"] != len(lists["skips"]) and not (s["skipped"] > 50 and len(lists["skips"]) == 50):
        out.append(f"{name}: skipped={s['skipped']} but {len(lists['skips'])} skip(s) named")
    if s["passed"] < 1 or len(lists["steps"]) != s["passed"]:
        out.append(f"{name}: no passed step recorded, or the count does not match the steps named")
    for sk in lists["skips"]:
        key = sk.split(" ", 1)[0]
        if key not in allowed:
            out.append(f"{name}: {sk[:120]} skipped (a skip is not a pass; ALLOWED_SKIPS has no reason for {key})")
    if not re.fullmatch(r"[0-9a-f]{64}", str(s.get("log_sha256") or "")):
        out.append(f"{name}: no log digest")
    try:
        m = suites_manifest(root)
        want = expected_steps(name, root)
    except (OSError, ValueError, KeyError, TypeError) as e:
        return out + [f"{name}: {SUITES_FILE} cannot be read ({e}): what the suite must cover is not known"]
    if m is not None and name in REQUIRED and want is None:
        out.append(f"{name}: {SUITES_FILE} lists no steps for this required suite")
    if want is not None:
        rule = (m["suites"][name].get("key") if m is not None else "first-word")
        try:
            keys = [step_key(rule, x) for x in lists["steps"]]
        except ValueError as e:
            return out + [f"{name}: {e}"]
        dup = sorted({k for k in keys if keys.count(k) > 1})
        if dup:
            out.append(f"{name}: a step passed more than once ({', '.join(dup[:5])[:200]}): duplicates count once")
        got = set(keys)
        missing = [t for t in want if t not in got and t not in allowed]
        if missing:
            out.append(f"{name}: {len(missing)} of {len(want)} tests did not pass: {', '.join(missing[:12])}")
    if s.get("ok") is not True and not out:
        out.append(f"{name}: recorded as not ok")
    return out


def host() -> dict:
    mem = 0
    try:
        with open("/proc/meminfo") as f:
            mem = int(next(l for l in f if l.startswith("MemTotal:")).split()[1]) // 1024
    except (OSError, StopIteration, ValueError):
        pass
    return {"kernel": platform.release(), "machine": platform.machine(), "cpus": os.cpu_count(), "memory_mb": mem,
            "kvm": os.path.exists("/dev/kvm")}


def seal(version: str, records: list[dict], root: Path = ROOT, measurements: list[dict] | None = None,
         realistic: dict[str, list[dict]] | None = None, guests: dict[str, dict] | None = None) -> dict:
    """Everything as it was recorded; problems() judges it. A measurement carries its name (footprint-debian). Of a test
    that was tried again on the same machine (tests/realistic/run_gate.py numbers its tries) the last result counts and
    the ones before it are kept apart, under attempts."""
    final, earlier = {}, {}
    for run, results in (realistic or {}).items():
        final[run], before = last_tries(results)
        if before:
            earlier[run] = before
    return {"version": version, "format": SEAL_FORMAT, "digest": digest(root), "host": host(),
            "sealed": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "suites": {r["suite"]: r for r in records}, "measurements": measurements or [],
            "realistic": final, "attempts": earlier, "guests": guests or {}}


def last_tries(results: list[dict]) -> tuple[list[dict], list[dict]]:
    """(the results that count, the tries before them). Only results that say 1, 2, 3 ... are tries of one test; two that
    say the same, or nothing, are a copy, and stay where problems() finds them."""
    by: dict[str, list[dict]] = {}
    for r in results:
        by.setdefault(str(r.get("test")), []).append(r)
    counted = {t: rs for t, rs in by.items() if [r.get("attempt") for r in rs] == list(range(1, len(rs) + 1))}
    before = [r for rs in counted.values() for r in rs[:-1]]
    return [r for r in results if not any(r is b for b in before)], before


def keep_logs(version: str, records: list[dict], logs: Path, root: Path = ROOT) -> None:
    """Each suite's log beside the evidence, as the bytes its digest was made of."""
    to = root / EVIDENCE_DIR / version
    to.mkdir(parents=True, exist_ok=True)
    for r in records:
        f = logs / f"{r['suite']}.log"
        if f.is_file():
            (to / f.name).write_bytes(f.read_text(errors="replace").encode(errors="replace"))


def log_problems(name: str, s: dict, version: str, root: Path = ROOT) -> list[str]:
    """Is the suite's log published, is it the one the record was made from, and does it say what the record says?"""
    f = root / EVIDENCE_DIR / version / f"{name}.log"
    if not f.is_file():
        return [f"{name}: its log is not beside the evidence ({EVIDENCE_DIR}/{version}/{name}.log)"]
    raw = f.read_bytes()
    if hashlib.sha256(raw).hexdigest() != s.get("log_sha256"):
        return [f"{name}: {f.name} is not the log the record was made from"]
    again = record(name, s.get("exit", 1), raw.decode(errors="replace"))
    diff = [k for k in ("passed", "failed", "skipped", "steps", "failures", "skips") if again[k] != s.get(k)]
    return [f"{name}: the record does not say what its log says ({', '.join(diff)})"] if diff else []


def is_system(want: str, have: str) -> bool:
    """"Ubuntu 24.04" is what "Ubuntu 24.04.5 LTS" is, and not what "Ubuntu 24.045" would be."""
    return have.startswith(want) and not have[len(want):len(want) + 1].isdigit()


def guest_problems(ev: dict, wants: dict | None = None) -> list[str]:
    """wants: what each machine has to be (gate-suites.json, "guests"; E-03: a Debian that was an Ubuntu was accepted)."""
    got = ev.get("guests")
    if not isinstance(got, dict):
        return ["the evidence does not say what the suites ran on (guests)"]
    out = []
    for g in GUESTS:
        one = got.get(g)
        if not isinstance(one, dict):
            out.append(f"{g}: what it ran on was not recorded")
        elif missing := [k for k in GUEST_KEYS if not str(one.get(k) or "").strip()]:
            out.append(f"{g}: not known of its machine: {', '.join(missing)}")
        elif wants is not None:
            if not all(isinstance(one[k], str) for k in GUEST_KEYS):
                out.append(f"{g}: {next(k for k in GUEST_KEYS if not isinstance(one[k], str))} is not a text")
                continue
            want = wants[g]
            if not is_system(want["os"], one["os"]):
                out.append(f"{g}: ran on {one['os'][:60]}, and has to run on {want['os']}")
            if one.get("machine") != want["machine"]:
                out.append(f"{g}: ran on a {str(one.get('machine') or 'processor nobody noted')[:40]}, and has to run on {want['machine']}")
            if not re.fullmatch(r"[0-9a-f]{64}|[0-9a-f]{128}", one["image_sha256"]):
                out.append(f"{g}: image_sha256 is no digest of a system image ({one['image_sha256'][:20]})")
    for g in sorted(set(got) - set(GUESTS)) if wants is not None else ():
        out.append(f"{str(g)[:40]}: a machine the gate does not have")
    return out


def measurement_problems(ev: dict, manifest: dict, root: Path = ROOT) -> list[str]:
    """Every measurement the tree asks for, there once, of its machine, and within the tree's budgets (E-01, E-02)."""
    wants, got = manifest["measurements"], ev.get("measurements")
    if not isinstance(got, list):
        return ["measurements is not a list"]
    out, by = [], {}
    for n, m in enumerate(got):
        name = m.get("name") if isinstance(m, dict) else None
        if not isinstance(name, str) or name not in wants:
            out.append(f"measurements[{n}]: " + (f"{str(name)[:40]} is no measurement of the gate" if name else "does not say what it is (name)"))
        elif name in by:
            out.append(f"{name}: measured twice in one evidence")
        else:
            by[name] = m
    try:
        limits = measured.budgets(root)
    except (OSError, ValueError) as e:
        return out + [f"the budgets cannot be read ({e}): what was measured cannot be judged"]
    guests = ev.get("guests") if isinstance(ev.get("guests"), dict) else {}
    for name, want in wants.items():
        if name not in by:
            out.append(f"{name}: was not measured")
            continue
        guest = guests.get(want["guest"])
        out += [f"{name}: {x}" for x in measured.problems(want, by[name], limits, guest if isinstance(guest, dict) else {},
                                                          manifest["guests"][want["guest"]].get("called", ""))]
    return out


def result_problem(r: dict) -> str | None:
    """The first field of a realistic result that is not what run_gate.py writes, by its name (E-06: "4" for 4 ended in a
    traceback)."""
    if not isinstance(r.get("ok"), bool):
        return f"ok is not a verdict ({type(r.get('ok')).__name__} {str(r.get('ok'))[:20]})"
    if r["ok"] is False:
        return None                                             # refused as failed, with its reason: that says more
    if r.get("rc") != "timeout" and (not isinstance(r.get("rc"), int) or isinstance(r.get("rc"), bool)):
        return f"rc is not an exit code ({type(r.get('rc')).__name__} {str(r.get('rc'))[:20]})"
    for k in ("lines", "checks", *(["attempt"] if "attempt" in r else [])):
        if not _count(r.get(k)):
            return f"{k} is not a count ({type(r.get(k)).__name__} {str(r.get(k))[:20]})"
    for k in ("failed", "skipped"):
        if not isinstance(r.get(k), list) or not all(isinstance(x, str) for x in r[k]):
            return f"{k} is not a list of names"
    return None


def realistic_problems(ev: dict, root: Path = ROOT) -> list[str]:
    """Each test the tree's manifest places in the gate: did it run on every machine of its place, and pass every
    time it ran? A tree without the manifest (before 0.23) asks for nothing here. From format 4 one test on one machine
    has one result (E-04: a copy of a good one was accepted): an earlier try is under attempts, and has to have passed
    too, because a test that passes the second time has not passed."""
    mf = root / "tests" / "realistic" / "manifest.json"
    if not mf.is_file():
        return []
    strict = _count(ev.get("format")) and ev["format"] >= SEAL_FORMAT
    tests = json.loads(mf.read_text())["tests"]
    kinds = {t["name"]: t.get("kind") for t in tests}
    least = {t["name"]: t.get("checks", 1) for t in tests}
    places = {t["name"]: t.get("where") for t in tests}
    got, before = ev.get("realistic") or {}, ev.get("attempts") or {}
    out = []
    for part, one in (("realistic", got), ("attempts", before)):
        if not isinstance(one, dict) or not all(isinstance(rs, list) and all(isinstance(r, dict) for r in rs) for rs in one.values()):
            return [f"{part} is not a table of results by machine"]
        known = {run for runs in REALISTIC_RUNS.values() for run in runs}
        out += [f"{part} {str(run)[:40]}: a run the gate does not have" for run in sorted(set(one) - known) if strict]
    for place, runs in REALISTIC_RUNS.items():
        for run in runs:
            recs: dict[str, list[dict]] = {}
            for r in got.get(run) or []:
                recs.setdefault(r.get("test") if isinstance(r.get("test"), str) else str(r.get("test")), []).append(r)
            earlier: dict[str, list[dict]] = {}
            for r in before.get(run) or []:
                earlier.setdefault(str(r.get("test")), []).append(r)
            if strict:
                out += [f"realistic {run}: {str(t)[:60]} is no test of this place" for t in sorted({*recs, *earlier}) if places.get(t) != place]
            for t in (t["name"] for t in tests if t.get("where") == place):
                rs = recs.get(t)
                if not rs:
                    out.append(f"realistic {run}: {t} did not run")
                    continue
                if bad := next((x for x in map(result_problem, [*earlier.get(t, []), *rs]) if x), None):
                    out.append(f"realistic {run}: {t}: {bad}")
                    continue
                if strict:
                    tries, last = [r.get("attempt") for r in earlier.get(t, [])], rs[-1].get("attempt", 1)
                    if len(rs) > 1:
                        out.append(f"realistic {run}: {t} has {len(rs)} results, and one counts (a try before it belongs under attempts)")
                        continue
                    if tries != list(range(1, len(tries) + 1)) or last != len(tries) + 1:
                        out.append(f"realistic {run}: {t} is try {str(last)[:20]}, and the tries before it are {str(tries)[:60]}")
                    rs = earlier.get(t, []) + rs
                if not all(r.get("ok") is True for r in rs):
                    why = next((r.get("why") for r in rs if r.get("ok") is not True), None)
                    out.append(f"realistic {run}: {t} failed ({str(why)[:160]})")
                else:   # judged again from the fields (0.24): an "ok" is not taken at its word
                    for r in rs:
                        if r.get("rc") != 0 or r.get("failed") or r.get("skipped") or not r.get("lines"):
                            out.append(f"realistic {run}: {t} says ok but rc={r.get('rc')}, failed={r.get('failed')}, "
                                       f"skipped={r.get('skipped')}, lines={r.get('lines')}")
                        elif not r.get("checks") and kinds.get(t) != "measurement":
                            out.append(f"realistic {run}: {t} made no check (0 verdicts); only a test the manifest "
                                       "calls a measurement may pass without one")
                        elif kinds.get(t) != "measurement" and r["checks"] < least[t]:
                            out.append(f"realistic {run}: {t} made {r['checks']} of the {least[t]} checks the manifest "
                                       "asks of it (it ended early, or lost some)")
                        elif strict and r["checks"] > r["lines"]:
                            out.append(f"realistic {run}: {t} has more verdicts ({r['checks']}) than lines ({r['lines']})")
    return out


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


def read_gathered(path: Path, how=lambda p: json.loads(p.read_text())):
    """What the gate brought back from a machine. A file that was cut off is recorded as that and refuses the evidence;
    it does not end the seal of a run of six hours in a traceback."""
    try:
        got = how(path)
    except (OSError, ValueError) as e:
        got = None
        print(f"{path.name}: cannot be read ({str(e)[:120]})", file=sys.stderr)
    return got if got is not None else {"unreadable": path.name}


def way_problems(ev: dict, root: Path = ROOT, tree: str | None = None) -> list[str]:
    spec = importlib.util.spec_from_file_location("upgrades", Path(__file__).with_name("upgrades.py"))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m.problems(root, tree or digest(root), ev)


def problems(ev: dict | None, version: str, root: Path = ROOT, tree: str | None = None) -> list[str]:
    """Why this evidence does not prove this tree (empty: it does). tree: its digest, when the caller has it."""
    if ev is None:
        return [f"no evidence: run poc/release-gate.sh on a host with KVM and commit {EVIDENCE_DIR}/{version}.json"]
    if not isinstance(ev, dict):
        return [f"the evidence is not an object ({type(ev).__name__})"]
    out = []
    if ev.get("version") != version:
        out.append(f"evidence is for {str(ev.get('version'))[:40]}, this tree is {version}")
    try:
        manifest, needs = suites_manifest(root), needed_format(root)
    except (OSError, ValueError) as e:                  # each suite says it too, with what it means for that suite
        manifest, needs = None, SEAL_FORMAT
        out.append(f"{SUITES_FILE} cannot be read ({e}): what the machines are and measure is not known")
    fmt = ev["format"] if _count(ev.get("format")) else 0
    old, strict = fmt < LOGS_FORMAT, fmt >= SEAL_FORMAT
    if fmt < needs:
        lacks = "no file modes, no guests, no logs" if old else "no names of the measurements, budgets nobody judged again"
        out.append(f"evidence sealed by an evidence.py older than format {needs} ({lacks}): run the gate again")
    elif fmt > SEAL_FORMAT:
        out.append(f"evidence of format {fmt}, and this evidence.py knows them up to {SEAL_FORMAT}")
    if ev.get("digest") != (tree or digest(root)):
        out.append("evidence was made on another tree (a file changed since the gate ran): run the gate again")
    suites = ev.get("suites") or {}
    if not isinstance(suites, dict):
        return out + ["the suites are not a table"]
    for name in REQUIRED:
        s = suites.get(name)
        if s is None:
            out.append(f"{name}: did not run")
        else:
            own = suite_problems(name, s, root, fmt)
            out += own or ([] if old else log_problems(name, s, version, root))
    for name in sorted(set(suites) - set(REQUIRED)):
        out.append(f"{name}: a suite the gate does not run (REQUIRED has no {name[:40]})")
    asked = manifest if strict and manifest is not None and needs == SEAL_FORMAT else None
    out += [] if old else guest_problems(ev, asked["guests"] if asked else None)
    out += measurement_problems(ev, asked, root) if asked else []
    if asked and (root / UPGRADES_FILE).is_file():             # each way the release's own page calls tried
        out += way_problems(ev, root, tree)
    return out + realistic_problems(ev, root)


def as_table(v) -> dict:
    return v if isinstance(v, dict) else {"unreadable": str(v)[:80]}


def listed(v) -> list:
    return v if isinstance(v, list) else [v]


def tree_version(root: Path = ROOT) -> str:
    m = re.search(r'^VERSION = "([^"]+)"', (root / "pctl" / "pctl.py").read_text(), re.M)
    return m.group(1) if m else "?"


def load(version: str, root: Path = ROOT) -> dict | None:
    """The evidence file. ValueError when it is not one: a name that is in a table twice (json keeps the last and says
    nothing) or a number that is none (NaN is over no limit)."""
    p = root / EVIDENCE_DIR / f"{version}.json"
    return parse(p.read_text(), p.name) if p.exists() else None


def parse(text: str, what: str):
    def once(pairs):
        out = dict(pairs)
        if len(out) != len(pairs):
            names = [k for k, _ in pairs]
            raise ValueError(f"{what}: {next(k for k in names if names.count(k) > 1)[:60]} is in one table twice")
        return out

    def none(word):
        raise ValueError(f"{what}: {word} is not a number")
    return json.loads(text, object_pairs_hook=once, parse_constant=none)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("digest"); d.add_argument("root", nargs="?", default=str(ROOT))
    r = sub.add_parser("record"); r.add_argument("--suite", required=True); r.add_argument("--rc", type=int, required=True)
    r.add_argument("--log", required=True)
    s = sub.add_parser("seal"); s.add_argument("--version"); s.add_argument("--out", required=True)
    s.add_argument("--root", default=str(ROOT))
    s.add_argument("--measure", action="append", default=[], help="what a machine measured, named NAME.json (gate-suites.json)")
    s.add_argument("--realistic", action="append", default=[], help="a run's realistic.jsonl, named RUN.jsonl")
    s.add_argument("--guest", action="append", default=[], help="what a machine ran, named MACHINE.json")
    s.add_argument("--logs", type=Path, help="the directory with the suites' logs (SUITE.log)")
    s.add_argument("records", nargs="+")
    c = sub.add_parser("check"); c.add_argument("--version"); c.add_argument("root", nargs="?", default=str(ROOT))
    a = ap.parse_args(argv)
    if a.cmd == "digest":
        print(digest(Path(a.root)))
    elif a.cmd == "record":
        print(json.dumps(record(a.suite, a.rc, Path(a.log).read_text(errors="replace"))))
    elif a.cmd == "seal":
        root = Path(a.root)
        records = [json.loads(Path(f).read_text()) for f in a.records]
        ev = seal(a.version or tree_version(root), records, root,
                  [{"name": Path(f).name.removesuffix(".json"), **as_table(read_gathered(Path(f)))} for f in a.measure],
                  {Path(f).name.removesuffix(".jsonl"): [as_table(r) for r in listed(read_gathered(Path(f), read_jsonl))]
                   for f in a.realistic},
                  {Path(f).name.removesuffix(".json"): read_gathered(Path(f)) for f in a.guest})
        if a.logs:
            keep_logs(ev["version"], records, a.logs, root)
        Path(a.out).write_text(json.dumps(ev, indent=1) + "\n")
        bad = problems(ev, ev["version"], root)
        print("\n".join(bad) if bad else f"sealed: {ev['version']}, every required suite and realistic test passed "
                                          "on this tree")
        return 1 if bad else 0
    else:
        root = Path(a.root)
        version = a.version or tree_version(root)
        try:
            bad = problems(load(version, root), version, root)
        except ValueError as e:
            bad = [f"the evidence cannot be read: {e}"]
        print("\n".join(bad) if bad else f"{version}: the release gate passed on this very tree")
        return 1 if bad else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
