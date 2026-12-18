#!/usr/bin/env python3
"""Bounded model checking of scheduled job runs, driving the real code (docs/jobs.md, "A run's identity").

    python3 tools/model/jobs_model.py [--tree DIR] [--depth N] [--json]

One job, one scheduled slot. Every sequence of the events below, up to N events long, is explored breadth-first;
states that differ only in run ids are merged. Decisions are made by the tree's own jobs.execute and
jobs.settle_runs on real files in a scratch directory; Docker is a table of containers. The model keeps what the code
cannot see (did the job's command start in a run? how did it end?) and checks, after every event:

  J1  the slot's command starts at most once, however often the slot is launched (a tick that crashed and launched
      it again, a unit started twice, a retry): a job that charges a card or sends a mail does it once
  J2  a run's final record tells the truth: "ok" only for a run whose command started and exited 0; "not_started"
      (the only outcome the platform retries) only for a run whose command never started
  J3  after a settle with Docker answering and no container still running, no run is left "started" without an
      outcome

Events:
  exec:OUTCOME   the slot is launched (jobs.execute with slot=S) and Docker does OUTCOME:
                 ok, fail (exit 3), nomake (Compose fails before any container exists), created (the container is
                 made but never started, Compose exits 1), kill_before (pctl is killed after recording the start,
                 before Compose), kill_running (pctl is killed while the container runs), kill_after (pctl is killed
                 after the container exited 0), inspect_down (the command ran and exited 3, then Docker stops
                 answering: inspect and rm fail), retired (teardown or GC stops and removes the container while
                 the command runs: Compose exits 1), retired_after (the command exited 3, then teardown removed
                 the container before the runner looked at it)
  finish         every running container exits 0
  settle         jobs.settle_runs with Docker answering
  settle_down    jobs.settle_runs while Docker does not answer

A violation is reported with the shortest trace that reaches it. Exit 1 when any invariant is violated.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--tree", default=str(Path(__file__).resolve().parents[2]))
ap.add_argument("--depth", type=int, default=5)
ap.add_argument("--json", action="store_true")
ARGS = ap.parse_args()
sys.path.insert(0, str(Path(ARGS.tree) / "pctl"))
import pctl  # noqa: E402
import jobs  # noqa: E402

APP, ENV, JOB, RID = "shop", "production", "charge", "d" * 64
SLOT = 29_000_000                      # a minute, any
FINAL = getattr(jobs, "FINAL", ("ok", "failed", "timeout", "interrupted"))     # older trees: no run identity
OUTCOMES = ("ok", "fail", "nomake", "created", "kill_before", "kill_running", "kill_after", "inspect_down", "retired",
            "retired_after")
NEVER = "0001-01-01T00:00:00Z"


class Cut(BaseException):
    """pctl killed: no `except Exception` of the code under test can catch it."""


class Ctx:
    def __init__(self, root: Path):
        self.state, self.run, self.events, self.p, self.actor = root / "state", root / "run", [], {}, None

    def env_dir(self, app, env):
        return self.state / "apps" / app / env

    def release_dir(self, app, env, rid):
        return self.env_dir(app, env) / "releases" / rid

    def active(self, app, env):
        return pctl.read_json(self.env_dir(app, env) / "active.json")

    def event(self, kind, /, **kv):
        self.events.append(kind)


class World:
    def __init__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="paas-jobs-model-"))
        self.ctx = Ctx(self.tmp)
        rd = self.ctx.release_dir(APP, ENV, RID)
        rd.mkdir(parents=True)
        self.spec = {"app": APP, "env": ENV, "release": RID, "project": f"{APP}-{ENV}-{RID[:12]}",
                     "secrets_sha256": None, "env_config": {"enabled": True},
                     "meta": {"route_service": "web", "jobs": {JOB: {
                         "schedule": "* * * * *", "command": ["node", "charge.js"], "timezone": "UTC",
                         "service": "web", "timeout": 60, "catch_up": False}}}}
        (rd / "spec.json").write_text(json.dumps(self.spec))
        (self.ctx.env_dir(APP, ENV) / "active.json").write_text(json.dumps({"release": RID,
                                                                             "project": self.spec["project"]}))
        self.staged = self.tmp / "exec"
        self.staged.mkdir(mode=0o700)
        pctl.load_release = lambda ctx, a, e, r: {**json.loads(json.dumps(self.spec)), "violations": []}
        pctl.materialize_secrets = lambda ctx, spec: []
        pctl.stage_release = lambda ctx, spec, override=None: self.staged
        pctl.log = lambda *a, **k: None
        for name, fake in (("stored_release_problems", lambda *a, **k: []), ("id_of", lambda spec: spec["release"])):
            if hasattr(pctl, name):
                setattr(pctl, name, fake)
        self.containers: dict[str, dict] = {}
        self.truth: dict[str, dict] = {}            # run id -> {"began": bool, "exit": int | None}
        self.down = False

    # ---- Docker
    def docker(self, outcome=None):
        def run(cmd, check=False, timeout=None, **kw):
            if cmd[:2] == ["docker", "compose"]:
                name = cmd[cmd.index("--name") + 1]
                rid = name.rsplit("-", 1)[1]
                self.truth[rid] = {"began": False, "exit": None}
                if outcome == "kill_before":
                    raise Cut()
                if outcome in ("nomake",):
                    return subprocess.CompletedProcess(cmd, 1, "", "pull access denied")
                if outcome == "created":
                    self.containers[name] = {"Status": "created", "Running": False, "ExitCode": 0,
                                             "OOMKilled": False, "StartedAt": NEVER}
                    return subprocess.CompletedProcess(cmd, 1, "", "cannot start: no such network")
                self.truth[rid]["began"] = True
                if outcome in ("retired", "retired_after"):
                    # teardown/GC (pctl.teardown, pctl.gc): note_retiring, docker stop, docker rm -f
                    running = outcome == "retired"
                    if not running:
                        self.truth[rid]["exit"] = 3
                    if hasattr(jobs, "note_retiring"):
                        jobs.note_retiring(pctl, self.ctx, APP, ENV, {"Config": {"Labels": {
                            "paas.job": JOB, "paas.job.run": rid}}, "State": {"Running": running}})
                    return subprocess.CompletedProcess(cmd, 1 if running else 3, "", "")
                if outcome == "kill_running":
                    self.containers[name] = {"Status": "running", "Running": True, "ExitCode": 0,
                                             "OOMKilled": False, "StartedAt": "2026-12-18T10:00:00Z"}
                    raise Cut()
                code = 0 if outcome in ("ok", "kill_after") else 3
                self.truth[rid]["exit"] = code
                self.containers[name] = {"Status": "exited", "Running": False, "ExitCode": code, "OOMKilled": False,
                                         "StartedAt": "2026-12-18T10:00:00Z"}
                if outcome == "kill_after":
                    raise Cut()
                if outcome == "inspect_down":
                    self.down = True
                return subprocess.CompletedProcess(cmd, code, "out", "")
            if self.down:
                return subprocess.CompletedProcess(cmd, 1, "", "Cannot connect to the Docker daemon at "
                                                               "unix:///var/run/docker.sock. Is the docker daemon running?")
            if cmd[:2] == ["docker", "inspect"]:
                st = self.containers.get(cmd[-1])
                if st is None:
                    return subprocess.CompletedProcess(cmd, 1, "[]", f"Error: No such object: {cmd[-1]}")
                return subprocess.CompletedProcess(cmd, 0, json.dumps(st), "")
            if cmd[:2] == ["docker", "stop"]:
                if cmd[-1] in self.containers:
                    self.containers[cmd[-1]].update(Status="exited", Running=False, ExitCode=137)
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:3] == ["docker", "rm", "-f"]:
                self.containers.pop(cmd[-1], None)
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return run

    # ---- states
    def files(self) -> dict:
        root = self.ctx.state
        return {str(f.relative_to(root)): f.read_bytes() for f in sorted(root.rglob("*")) if f.is_file()}

    def snapshot(self):
        return (self.files(), json.dumps(self.containers), json.dumps(self.truth))

    def restore(self, snap):
        files, cont, truth = snap
        shutil.rmtree(self.ctx.state, ignore_errors=True)
        for rel, data in files.items():
            f = self.ctx.state / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(data)
        self.containers, self.truth, self.down = json.loads(cont), json.loads(truth), False
        for x in list(self.staged.iterdir()):
            x.unlink()

    def records(self) -> list[dict]:
        return jobs.history(pctl, self.ctx, APP, ENV, JOB, 500)

    def key(self) -> str:
        ids: dict[str, str] = {}

        def norm(s: str) -> str:
            return re.sub(r"\b[0-9a-f]{8}\b", lambda m: ids.setdefault(m.group(0), f"R{len(ids)}"), s)
        recs = [{k: r.get(k) for k in ("result", "run", "retry_safe", "slot")} for r in self.records()]
        return norm(json.dumps([recs, sorted(self.containers.items()), sorted(self.truth.items())], sort_keys=True))


def check(w: World, ev: str) -> str | None:
    began = [r for r, t in w.truth.items() if t["began"]]
    if len(began) > 1:
        return f"J1: the slot's command started {len(began)} times"
    finals: dict[str, dict] = {}
    for r in w.records():
        if r.get("result") in FINAL and r.get("run"):
            finals[r["run"]] = r
    for run, r in finals.items():
        t = w.truth.get(run, {"began": False, "exit": None})
        if r["result"] == "ok" and not (t["began"] and t["exit"] == 0):
            return f"J2: run recorded ok, but its command {'exited ' + str(t['exit']) if t['began'] else 'never started'}"
        if (r["result"] == "not_started" or r.get("retry_safe")) and t["began"]:
            return "J2: run recorded as never started (retry_safe), but its command ran"
    if ev == "settle" and not any(c["Running"] for c in w.containers.values()):
        started = {r.get("run") for r in w.records() if r.get("result") == "started"}
        if started - set(finals):
            return "J3: a run is left started with no outcome after a settle"
    return None


def apply(w: World, ev: str) -> str | None:
    try:
        if ev.startswith("exec:"):
            try:
                jobs.execute(pctl, w.ctx, APP, ENV, JOB, slot=SLOT, trigger="schedule", runner=w.docker(ev[5:]))
            except jobs.JobError:
                pass
        elif ev == "finish":
            for name, c in w.containers.items():
                if c["Running"]:
                    c.update(Status="exited", Running=False, ExitCode=0)
                    w.truth[name.rsplit("-", 1)[1]]["exit"] = 0
        elif ev in ("settle", "settle_down"):
            w.down = ev == "settle_down"
            if hasattr(jobs, "settle_runs"):
                jobs.settle_runs(pctl, w.ctx, APP, ENV, JOB, runner=w.docker())
            w.down = False
    except Cut:
        pass
    w.down = False
    return check(w, ev)


def main() -> int:
    w = World()
    events = [f"exec:{o}" for o in OUTCOMES] + ["finish", "settle", "settle_down"]
    start = w.snapshot()
    frontier = collections.deque([(start, [])])
    seen = {hashlib.sha1(w.key().encode()).digest()}
    violations: dict[str, list[str]] = {}
    explored = 0
    try:
        while frontier:
            snap, trace = frontier.popleft()
            if len(trace) >= ARGS.depth:
                continue
            for ev in events:
                w.restore(snap)
                bad = apply(w, ev)
                explored += 1
                tr = trace + [ev]
                if bad:
                    kind = bad
                    if kind not in violations or len(tr) < len(violations[kind]) - 1:
                        violations[kind] = tr + [bad]
                    continue
                k = hashlib.sha1(w.key().encode()).digest()
                if k not in seen:
                    seen.add(k)
                    frontier.append((w.snapshot(), tr))
    finally:
        shutil.rmtree(w.tmp, ignore_errors=True)
    res = {"tree": ARGS.tree, "depth": ARGS.depth, "states": len(seen), "transitions": explored,
           "violations": violations}
    if ARGS.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"{len(seen)} states, {explored} transitions, depth {ARGS.depth}")
        for kind, tr in sorted(violations.items()):
            print(f"VIOLATION {kind}: " + " -> ".join(tr))
        if not violations:
            print("no violation of J1, J2, J3")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
