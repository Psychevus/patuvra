#!/usr/bin/env python3
"""The unit suite under three policies: nothing leaks, nothing is skipped without anybody knowing, and a test that runs
nothing does not count as one that does.

Runs `python3 -m unittest discover -s tests/unit` and fails when the suite fails, and also when:

* any ResourceWarning is printed (§14 of the 0.24 review's directive). An unclosed file, socket, database or temporary
  directory is a defect to fix where it was opened. PYTHONTRACEMALLOC=5 also says where, at several times the run time.
  One that is legitimate on some platform goes into release/resource-warnings.json with the reason.
* with --env NAME, a test was skipped that this environment is not expected to skip (TST-08 of the reassessment of 0.25.0:
  the public CI was green with the restic, post-quantum and direct-HTTPS tests never run, and nothing said so; the release
  gate accepted "OK (skipped=2050)"). release/expected-skips.json lists, for each environment, the reasons that may appear,
  how many tests at most, and what covers them instead.

* with --env, a test ran nothing of the platform (it only reads the repository's text) and release/text-tests.json does
  not name it (TST-10: one test in nine did, and they made up the number that suggests coverage), or one that it names runs
  something. That list has its own number at the end of the run; --lint runs only those, in seconds.

* with --env, a test changed the server it runs on: a file of the installed platform written or removed, a unit started
  (tools/testrun.py says what is seen). The suite runs as root on installed servers too (R14-200).

Without --env all three are counted and said; the run does not fail for them.

    tools/unittest_clean.py [--env ci|user|guest] [--jobs N] [extra unittest arguments]
    tools/unittest_clean.py --fast            after each change, in about two minutes on four cores: all but LONG
    tools/unittest_clean.py --lint

--jobs N runs N test modules at a time, each in a process of its own, the slow ones first and the slowest in parts; what a
process printed comes as one piece when it ends. The policies count the whole suite either way.
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Collection
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWED = ROOT / "release" / "resource-warnings.json"
SKIPS = ROOT / "release" / "expected-skips.json"
TEXT = ROOT / "release" / "text-tests.json"
RUN = ROOT / "tools" / "testrun.py"
UNIT = ROOT / "tests" / "unit"
SLOW = {"test_upgrade": 6, "test_deploy_recovery": 3, "test_ledger_model": 1, "test_release_rollback": 1}   # they start first, in so many parts

# --fast leaves these out and says so: each starts hundreds of processes (an upgrade cut off in every phase, a model tried to
# its whole depth). Two thirds of the suite's time are theirs. Who changes what they test runs them; CI runs them always.
LONG = {"test_upgrade": "install.sh, host/upgrade.sh", "test_deploy_recovery": "a deploy cut off at every step: rollout.py, transitions.py",
        "test_ledger_model": "the release-command ledger: jobs.py", "test_canary_model": "canary.py, datastate.py",
        "test_fencing_model": "fencing.py, standby.py", "test_release_rollback": "tools/release, get.sh",
        "test_release_signing": "tools/release", "test_publish": "tools/publish", "test_key_rotation": "docs/release-keys.md, host/upgrade.sh",
        "test_uninstall": "host/uninstall.sh", "test_root_programs": "host/, install.sh", "test_dr": "tools/dr", "test_schema_proof": "schemaproof.py"}


def allowed() -> list[re.Pattern]:
    try:
        entries = json.loads(ALLOWED.read_text())["allowed"]
    except (OSError, ValueError, KeyError):
        return []
    return [re.compile(e["pattern"]) for e in entries if e.get("pattern") and e.get("reason")]


def offending(output: str, allow: list[re.Pattern]) -> list[str]:
    return [ln for ln in output.splitlines() if "ResourceWarning" in ln and "_warnings.warn(" not in ln
            and "Enable tracemalloc" not in ln and not any(a.search(ln) for a in allow)]


def environment(name: str) -> list[dict]:
    """The skips an environment may have. A name the file does not have, or an entry that does not say what covers the
    tests instead, is an error: never "no limit". An entry may name its `tests` in place of
    their number: then it is those, or the tests of those classes, and no other."""
    envs = json.loads(SKIPS.read_text())["environments"]
    if name not in envs:
        raise SystemExit(f"release/expected-skips.json has no environment {name!r} (it has {', '.join(sorted(envs))})")
    for e in envs[name]:
        if not e.get("reason") or isinstance(e.get("most"), int) == bool(e.get("tests")) or not e.get("covered"):
            raise SystemExit(f"release/expected-skips.json, {name}: each entry has a reason, most (or the tests by name) and covered: {e}")
    return envs[name]


def by_reason(skipped: list) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for test, why in skipped:
        out.setdefault(why, []).append(test)
    return dict(sorted(out.items(), key=lambda kv: -len(kv[1])))


def unexpected(skipped: list, expected: list[dict]) -> list[str]:
    """What was skipped beyond the list. An entry's `reason` is the text of the skip, whole; `most` counts tests, and
    classes that were skipped whole count as one."""
    out = []
    known = {e["reason"]: e.get("most") for e in expected}
    named = {e["reason"]: tuple(f"{t}." for t in e["tests"]) for e in expected if e.get("tests")}
    for why, tests in by_reason(skipped).items():
        if why not in known:
            out.append(f"not expected here: {why} ({len(tests)}: {', '.join(tests[:3])}{' ...' if len(tests) > 3 else ''})")
        elif why in named:
            if others := [t for t in tests if not f"{t}.".startswith(named[why])]:
                out.append(f"not the tests that are named: {why} ({', '.join(others[:3])})")
        elif len(tests) > known[why]:
            out.append(f"{len(tests)} tests skipped where {known[why]} are expected: {why} ({', '.join(tests[:3])} ...)")
    return out


def text_tests() -> list[str]:
    """The lints, and those that stand for something that another suite does (`run_elsewhere`)."""
    d = json.loads(TEXT.read_text())
    return [*d["tests"], *d.get("run_elsewhere", {})]


# What a test may find in its environment is what is the same everywhere. One that needed a GITHUB_TOKEN passed on every
# machine of a developer and failed on the release gate's, three and a half hours in (0.26.0, round 9). Nor who ran sudo: `pctl` answers with the role of
# that account, and GitHub's has none. 57 tests of 0.27.0 would have failed there and nowhere else, found the day before its release (R14-366).
KEPT = re.compile(r"PATH|HOME|USER|LOGNAME|SHELL|LANG|LANGUAGE|LC_\w+|TZ|TERM|TMPDIR|VIRTUAL_ENV|PAAS_\w+|PYTHON\w+|GIT_CONFIG_GLOBAL|SOURCE_DATE_EPOCH")


# What the modules keep under a fixed name for the whole server, in the room of the run instead: on an installed one the
# registry's lock was held by tests, and the list of apps the image intake works from was theirs until the next pass.
MOVED = {"PAAS_REGISTRY_ROOT_LOCK": "registry.lock", "PAAS_INTAKE_FEED": "intake-feed", "PAAS_INTAKE_STATE": "intake"}


def environ(room: Path | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if KEPT.fullmatch(k)}
    if not room:
        return env
    if os.geteuid() == 0 != ROOT.stat().st_uid:        # somebody else's checkout: git reads none for root, unless it is told, or sees who ran sudo
        (room / "gitconfig").write_text(f"[safe]\n\tdirectory = {ROOT}\n\tdirectory = {ROOT}/.git\n")
        env["GIT_CONFIG_GLOBAL"] = str(room / "gitconfig")
    return {**env, "TMPDIR": str(room), **{k: str(room / v) for k, v in MOVED.items()}}


def one(cmd: list[str], quiet: bool = False, room: Path | None = None) -> tuple[int, str]:
    """(exit code, what it printed): passed on as it comes, so that a run stopped by a timeout keeps its output. `room` is
    where its tests make their temporary files: it goes with the run, whatever a test forgot (200 folders a run)."""
    seen: list[str] = []
    with subprocess.Popen(cmd, cwd=ROOT, env=environ(room), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1, errors="replace") as r:
        assert r.stdout is not None
        for line in r.stdout:
            if not quiet:
                sys.stdout.write(line)
                sys.stdout.flush()
            seen.append(line)
    return r.returncode, "".join(seen)


def record(rec: Path) -> dict | None:
    """What a run wrote of itself. None when it did not end by itself, and when it had no room to write it: on a disk that was
    full for some seconds one module left an empty file, and the whole run of 261 ended there with a traceback."""
    try:
        return json.loads(rec.read_text())
    except (OSError, ValueError):
        return None


def suite(tmp: Path, jobs: int, only: list[str] | None, args: list[str], without: Collection[str] = ()) -> tuple[int, str, dict | None]:
    """(exit code, output, {"ran", "skipped", "nothing", "touched"} or None when a run did not end by itself)"""
    def run(i: int, names: list[str] | None, quiet: bool, part: str = "") -> tuple[int, str, dict | None]:
        rec, what = tmp / f"{i}.json", []
        rec.unlink(missing_ok=True)
        if names is not None:
            (tmp / f"{i}.only").write_text(json.dumps(names))
            what = ["--only", str(tmp / f"{i}.only"), *(["--part", part] if part else [])]
        room = tmp.with_name(f"{tmp.name}-{i}")     # beside it, not in it: a test's paths may not be long or deep (a socket's has 107 characters)
        room.mkdir(mode=0o755, exist_ok=True)
        try:
            rc, out = one([sys.executable, "-W", "always::ResourceWarning", str(RUN), str(rec), *what, *args], quiet, room)
        finally:
            shutil.rmtree(room, ignore_errors=True)
        return rc, out, record(rec)
    if only is not None or (jobs < 2 and not without):
        return run(0, only, False)
    modules = sorted((f.stem for f in UNIT.glob("test_*.py") if f.stem not in without), key=lambda m: (list(SLOW).index(m) if m in SLOW else len(SLOW), m))
    parts = [(m, f"{k}/{SLOW[m]}" if SLOW.get(m, 1) > 1 else "") for m in modules for k in range(1, SLOW.get(m, 1) + 1)]
    worst, text, total = 0, [], {"ran": 0, "skipped": [], "nothing": [], "touched": [], "did": []}
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        runs = {pool.submit(run, i, [m], True, part): f"{m} {part}".strip() for i, (m, part) in enumerate(parts)}
        for f in concurrent.futures.as_completed(runs):
            m, (rc, out, got) = runs[f], f.result()
            sys.stdout.write(f"---- {m}" + (f": exit {rc}" if rc else "") + "\n" + out)
            sys.stdout.flush()
            text.append(out)
            worst = worst or rc
            if got is None:
                total = None
            elif total is not None:
                total["ran"] += got["ran"]
                total["skipped"] += got["skipped"]
                total["touched"] += got["touched"]
                total["did"] += got.get("did", [])
                total["nothing"] = None if got["nothing"] is None or total["nothing"] is None else total["nothing"] + got["nothing"]
    return worst, "".join(text), total


def failures(output: str) -> list[str]:
    """The tests that failed, each once: said last, where a reader (and a gate log that keeps only the end) finds them."""
    return list(dict.fromkeys(ln for ln in output.splitlines() if re.match(r"(FAIL|ERROR): \S+ \(\S+\)", ln)))


def main(argv: list[str]) -> int:
    args, env = argv[1:], None
    lint = args[:1] == ["--lint"]
    if lint:
        args = args[1:]
    fast = args[:1] == ["--fast"]
    if fast:
        args = args[1:]
    if args[:1] == ["--env"]:
        if len(args) < 2:
            raise SystemExit("--env needs a name")
        env, args = args[1], args[2:]
    jobs = (os.cpu_count() or 1) if fast else 1
    if args[:1] == ["--jobs"]:
        jobs, args = int(args[1]) or (os.cpu_count() or 1), args[2:]
    expected = environment(env) if env else []
    with tempfile.TemporaryDirectory(prefix="ut-") as tmp:
        rc, output, got = suite(Path(tmp), jobs, text_tests() if lint else None, args, LONG if fast else ())
    if fast:
        print("\nnot run (--fast), needed after a change of:", file=sys.stderr)
        for m, what in LONG.items():
            print(f"  {m:22} {what}", file=sys.stderr)
    bad = offending(output, allowed())
    if bad:
        print(f"\nwarnings policy: {len(bad)} ResourceWarning line(s) (PYTHONTRACEMALLOC=5 shows where each resource "
              "was opened; release/resource-warnings.json lists the allowed ones, with reasons):", file=sys.stderr)
        for ln in bad[:40]:
            print("  " + ln[:300], file=sys.stderr)
    over = []
    if got is None:
        over = ["the suite did not say what it skipped (it did not end by itself)"]
    else:
        for why, tests in by_reason(got["skipped"]).items():
            print(f"skipped {len(tests):4}: {why}", file=sys.stderr)
        if env:
            over = unexpected(got["skipped"], expected)
        if got["touched"]:
            print(f"{len({t for t, _ in got['touched']})} tests changed the server they ran on, or tried to", file=sys.stderr)
            if not env:
                print("\n".join(f"  {t}: {what}"[:300] for t, what in got["touched"]), file=sys.stderr)
            else:
                over += [f"{t} changed the server it ran on: {what}" for t, what in got["touched"]]
        did = got["ran"] - len(got["skipped"])
        if got["nothing"] is None:                # said on 3.11 too: the release gate looks for this line at the end of the suite
            print(f"{did} tests ran, {len(got['skipped'])} were skipped; which of them only read the platform's text is not known "
                  "(that takes Python 3.12)", file=sys.stderr)
        else:
            nothing = set(got["nothing"])
            print(f"{did} tests ran, {len(got['skipped'])} were skipped; {did - len(nothing)} ran the platform's code, "
                  f"{len(nothing)} only read its text", file=sys.stderr)
            if env and (new := sorted(nothing - set(text_tests()))):
                over += [f"{t} runs nothing of the platform: test what it does, or add it to release/text-tests.json" for t in new]
            if env and (old := sorted(set(got.get("did", ())) & set(text_tests()))):          # up to 0.27, 15 of 140: a test that runs something now, or is gone
                over += [f"{t} runs something of the platform and is on the list of those that do not: take it off release/text-tests.json" for t in old]
    if over:
        print(f"\nskips, text tests and what a test did to its server ({env or 'no environment named'}, release/expected-skips.json, release/text-tests.json):",
              file=sys.stderr)
        for x in over[:40]:
            print("  " + x[:400], file=sys.stderr)
    if rc:
        failed = failures(output)
        print(f"\n{len(failed)} failed:" if failed else "\na run ended badly without naming a test", file=sys.stderr)
        for ln in failed[:60]:
            print("  " + ln[:300], file=sys.stderr)
    return rc or (1 if bad or over else 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
