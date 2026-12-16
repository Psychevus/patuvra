#!/usr/bin/env python3
"""Bounded model checking of the release-command ledger, driving the real code (docs/jobs.md, docs/threat-model.md R10-2).

    python3 tools/model/ledger_model.py [--tree DIR] [--depth N] [--json]

Every sequence of the events below, up to N events long, is explored breadth-first from an empty ledger; states that
differ only in their timestamps are merged. Decisions are made by the tree's own jobs.step_decision, resolve_step and
settle_before_removal on real files in a scratch directory; journald is an in-memory list read through the tree's own
JournalWitness parsing, Docker a table of containers. The model keeps the ground truth (did the command's effect
happen? is it unknown?) that the code cannot see, and checks three invariants at every decision:

  I1  a command whose effect happened is never run again by an automatic decision
  I2  a command cut off part way (its effect unknown) is never run again before a person decided
  I3  a command whose effect never happened is never skipped as finished (its migration would be missing)

Events (one release, one environment, every writer outside the broker's sandbox unless the event says otherwise):
  deploy             a deploy decides; if it runs the command, one successor per outcome:
                     ok (exit 0, done, active), fail (exit 1, no effect), killed (137: interrupted, effect unknown),
                     crash_running (pctl dies, the container runs on), crash_exited (pctl dies after exit 0),
                     crash_in_done (exit 0, the witnesses get "done", the file write fails)
  finish:0|1|137     a container that runs on exits
  gc                 teardown/GC settles and removes the container (settle_before_removal)
  person             a person resolves truthfully (done if the effect happened, else rerun); refusals are no-ops
  tamper:*           the broker changes its tree: delete the ledger, rewrite its last line to "failed",
                     append "resolved-rerun", delete the release history
  rotate             the journal loses its records (retention, or a broker filling it)
  forge:*            someone sends journald a "done" record with every field pctl's has: a process running as
                     nobody (forge:nobody), or the broker as its own unit (forge:broker); once each per trace
  mirror_fail        the next write to root's mirror fails (disk full); at most once per trace

A violation is reported with the shortest trace that reaches it. Exit 1 when any invariant is violated.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--tree", default=str(Path(__file__).resolve().parents[2]))
ap.add_argument("--depth", type=int, default=7)
ap.add_argument("--json", action="store_true")
ap.add_argument("--no-attacker", action="store_true", help="leave out the tamper and rotate events")
ARGS = ap.parse_args()
sys.path.insert(0, str(Path(ARGS.tree) / "pctl"))
import pctl  # noqa: E402
import jobs  # noqa: E402

APP, ENV, RID = "shop", "production", "c" * 64
CNAME = "paas-release-shop-production-r"
WITNESSED = hasattr(jobs, "WITNESS")


class Journal(jobs.JournalWitness if WITNESSED else object):
    def __init__(self):
        if WITNESSED:
            super().__init__(socket_path="/nonexistent")
        self.stored: list[dict] = []

    def available(self):
        return True

    def send(self, scope, app, env, rec, mirrored=False, unit="paas-reconcile.service", uid="0"):
        data = self.auditlog.encode(rec, self.auditlog.LEDGER_IDENTIFIER, self.fields(scope, app, env, rec, mirrored))
        self.stored.append({**dict(line.split("=", 1) for line in data.decode().splitlines()),
                            "_SYSTEMD_UNIT": unit, "_UID": uid})       # journald's, from the sender's credentials
        return True

    def lines(self, argv):
        want = dict(a.split("=", 1) for a in argv if "=" in a and not a.startswith("-"))
        for r in self.stored:
            if all(r.get(k) == v for k, v in want.items()):
                yield json.dumps({"MESSAGE": r["MESSAGE"], "_SYSTEMD_UNIT": r["_SYSTEMD_UNIT"], "_UID": r["_UID"]}) + "\n"


class World:
    def __init__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="paas-ledger-model-"))
        conf = self.tmp / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp}/state"\nrun_dir = "{self.tmp}/run"\n'
                        f'repo_dir = "{self.tmp}/repo"\ndomain = "x.test"\n')
        self.ctx = pctl.Ctx(conf)
        self.ctx.event = lambda *a, **k: None
        self.ctx.env_dir(APP, ENV).mkdir(parents=True, exist_ok=True)
        self.ledger = jobs.ledger_path(self.ctx, APP, ENV)
        self.history = self.ctx.env_dir(APP, ENV) / "history.jsonl"
        self.mirror = jobs.mirror_path(self.ctx, APP, ENV) if WITNESSED else None
        self.journal = Journal()
        if WITNESSED:
            jobs.WITNESS = self.journal
        self.containers: dict[str, dict] = {}
        self.clock = 0
        self.fail_mirror = False
        pctl.iso = self.tick
        jobs.time.time_ns = lambda: self.clock
        pctl.run = self.docker
        pctl.log = lambda *a, **k: None
        if WITNESSED:
            real = jobs.mirror_append

            def mirror_append(ctx, app, env, rec):
                if self.fail_mirror:
                    self.fail_mirror = False
                    raise OSError("No space left on device")
                return real(ctx, app, env, rec)
            jobs.mirror_append = mirror_append

    def tick(self, *a):
        self.clock += 1
        return f"2026-12-15T00:00:{self.clock:02d}Z"

    def docker(self, cmd, check=True, **kw):
        if cmd[:2] == ["docker", "inspect"]:
            st = self.containers.get(cmd[-1])
            return subprocess.CompletedProcess(cmd, 0 if st else 1, json.dumps(st) if st else "", "")
        if cmd[:3] == ["docker", "rm", "-f"]:
            self.containers.pop(cmd[-1], None)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    # ---------------------------------------------------------------- state
    def files(self):
        out = {}
        for name, path in (("ledger", self.ledger), ("history", self.history), ("mirror", self.mirror)):
            out[name] = path.read_bytes() if path is not None and path.exists() else None
        return out

    def snapshot(self, truth) -> dict:
        return {"files": self.files(), "journal": [dict(r) for r in self.journal.stored],
                "containers": json.loads(json.dumps(self.containers)), "clock": self.clock,
                "fail_mirror": self.fail_mirror, "truth": dict(truth)}

    def restore(self, snap) -> dict:
        for name, path in (("ledger", self.ledger), ("history", self.history), ("mirror", self.mirror)):
            if path is None:
                continue
            data = snap["files"][name]
            if data is None:
                with contextlib.suppress(FileNotFoundError):
                    path.unlink()
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                if path is self.mirror:
                    os.chmod(path.parent.parent, 0o700)
                    os.chmod(path.parent, 0o700)
                path.write_bytes(data)
        self.journal.stored = [dict(r) for r in snap["journal"]]
        self.containers = json.loads(json.dumps(snap["containers"]))
        self.clock, self.fail_mirror = snap["clock"], snap["fail_mirror"]
        return dict(snap["truth"])

    @staticmethod
    def key(snap) -> str:
        """The state with its timestamps replaced by their order (states that differ only in time are one)."""
        stamps = set()
        recs = {}
        for name, data in snap["files"].items():
            rows = []
            for line in (data or b"").decode().splitlines():
                with contextlib.suppress(ValueError):
                    rows.append(json.loads(line))
            recs[name] = rows if data is not None else None
        recs["journal"] = [{**json.loads(r["MESSAGE"]), "_from": r.get("_SYSTEMD_UNIT")} for r in snap["journal"]]
        for rows in recs.values():
            for r in rows or []:
                stamps.update(str(r.get(k)) for k in ("ts", "at") if k in r)
        rank = {s: i for i, s in enumerate(sorted(stamps))}
        norm = {name: [{k: (rank[str(v)] if k in ("ts", "at") else v) for k, v in sorted(r.items())
                        if k not in ("seconds", "pid", "boot", "source")} for r in rows] if rows is not None else None
                for name, rows in recs.items()}
        return json.dumps([norm, snap["containers"], snap["fail_mirror"], snap["truth"]], sort_keys=True)

    # ---------------------------------------------------------------- the deploy's own protocol (pctl.deploy)
    def mark(self, phase, **kv):
        jobs.step_mark(pctl, self.ctx, APP, ENV, RID, phase, **kv)

    def history_active(self):
        spec = {"app": APP, "env": ENV, "release": RID, "project": f"{APP}-{ENV}-{RID[:12]}"}
        pctl.record(self.ctx, spec, "active")

    def decide(self):
        try:
            return jobs.step_decision(pctl, self.ctx, APP, ENV, RID, self.ctx.history(APP, ENV))
        except TypeError:
            return jobs.step_decision(pctl, self.ctx, APP, ENV, RID, [])


OUTCOMES = ("ok", "fail", "killed", "crash_running", "crash_exited", "crash_in_done")
FORGERS = {"nobody": ("run-u7.service", "65534"), "broker": ("paas-console-broker.service", "0")}


def run_outcome(w: World, truth: dict, outcome: str) -> None:
    n = truth["runs"] = truth["runs"] + 1
    cname = f"{CNAME}{n}"
    try:
        w.mark("started", run=f"r{n}", container=cname)
    except jobs.JobError:
        truth["refused"] += 1                   # the start could not be witnessed: nothing ran
        return
    w.containers[cname] = {"Running": True, "ExitCode": 0, "OOMKilled": False}
    if outcome == "crash_running":
        return
    code = {"ok": 0, "fail": 1, "killed": 137, "crash_exited": 0, "crash_in_done": 0}[outcome]
    w.containers[cname].update(Running=False, ExitCode=code)
    if code == 0:
        truth["effect"] = True
    if code == 137:
        truth["unknown"] = True
    if outcome == "crash_exited":
        return
    if outcome == "crash_in_done":
        real = pctl.append_jsonl
        def broken(path, rec):
            if Path(path) == w.ledger:
                raise OSError("pctl was killed")
            return real(path, rec)
        pctl.append_jsonl = broken
        try:
            with contextlib.suppress(OSError):
                w.mark("done", exit=0, run=f"r{n}")
        finally:
            pctl.append_jsonl = real
        return
    w.mark({"ok": "done", "fail": "failed", "killed": "interrupted"}[outcome], exit=code, run=f"r{n}")
    w.containers.pop(cname, None)
    if outcome == "ok":
        w.history_active()


def events(w: World, truth: dict, attacker: bool) -> list[str]:
    ev = ["deploy", "person"]
    if any(c["Running"] for c in w.containers.values()):
        ev += ["finish:0", "finish:1", "finish:137"]
    if w.containers:
        ev.append("gc")
    if attacker:
        if w.ledger.exists():
            ev += ["tamper:delete", "tamper:rewrite_failed", "tamper:append_rerun"]
        if w.history.exists():
            ev.append("tamper:delete_history")
        if WITNESSED and w.journal.stored:
            ev.append("rotate")
        if WITNESSED:
            sent = {r.get("_SYSTEMD_UNIT") for r in w.journal.stored}
            ev += [f"forge:{who}" for who, (unit, _) in FORGERS.items() if unit not in sent]
    if WITNESSED and not truth["mirror_failed"]:
        ev.append("mirror_fail")
    return ev


def apply(w: World, truth: dict, ev: str) -> list[tuple[str, dict, str | None]]:
    """[(label, truth after, violation or None, state after)] for one event (a deploy that runs branches per
    outcome)."""
    if ev == "deploy":
        before = w.snapshot(truth)
        decision, why = w.decide()
        if decision == "skip" and not truth["effect"]:
            return [("deploy->skip", truth, f"I3: skipped as finished, its effect never happened ({why})",
                     w.snapshot(truth))]
        if decision != "run":
            return [(f"deploy->{decision}", truth, None, w.snapshot(truth))]
        bad = None
        if truth["effect"]:
            bad = f"I1: ran again after its effect happened ({why})"
        elif truth["unknown"]:
            bad = f"I2: ran again after it was cut off, before a person decided ({why})"
        out = []
        for o in OUTCOMES:
            t = w.restore(before)
            w.decide()                                  # the same decision, with its own settling writes
            run_outcome(w, t, o)
            out.append((f"deploy->run:{o}", t, bad, w.snapshot(t)))
            if bad:
                break
        return out
    t = dict(truth)
    if ev.startswith("finish:"):
        code = int(ev.split(":")[1])
        for c in w.containers.values():
            if c["Running"]:
                c.update(Running=False, ExitCode=code)
                t["effect"] = t["effect"] or code == 0
                t["unknown"] = t["unknown"] or code == 137
    elif ev == "gc":
        for name, c in list(w.containers.items()):
            if c["Running"]:
                t["unknown"] = True                    # stopped part way by the removal
            jobs.settle_before_removal(pctl, w.ctx, APP, ENV, RID, {"Name": "/" + name, "State": c})
            w.containers.pop(name, None)
    elif ev == "person":
        action = "done" if t["effect"] else "rerun"
        try:
            jobs.resolve_step(pctl, w.ctx, APP, ENV, RID, action, "alice")
            t["unknown"] = False
        except jobs.JobError:
            pass
    elif ev == "tamper:delete":
        w.ledger.unlink()
    elif ev == "tamper:delete_history":
        w.history.unlink()
    elif ev == "tamper:rewrite_failed":
        lines = w.ledger.read_text().splitlines()
        if lines:
            last = json.loads(lines[-1])
            lines[-1] = json.dumps({**last, "phase": "failed", "exit": 1})
            w.ledger.write_text("\n".join(lines) + "\n")
    elif ev == "tamper:append_rerun":
        with w.ledger.open("a") as f:
            f.write(json.dumps({"ts": w.tick(), "release": RID, "phase": "resolved-rerun", "by": "forged"}) + "\n")
    elif ev == "rotate":
        w.journal.stored.clear()
    elif ev.startswith("forge:"):
        unit, uid = FORGERS[ev.split(":")[1]]
        rec = {"ts": w.tick(), "at": w.clock, "release": RID, "phase": "done", "exit": 0, "run": "r1"}
        w.journal.send(jobs.witness_scope(w.ctx), APP, ENV, rec, True, unit=unit, uid=uid)
    elif ev == "mirror_fail":
        w.fail_mirror = True
        t["mirror_failed"] = True
    return [(ev, t, None, w.snapshot(t))]


def main() -> int:
    w = World()
    pctl.locked = getattr(pctl, "locked", None)
    truth0 = {"effect": False, "unknown": False, "runs": 0, "refused": 0, "mirror_failed": False}
    start = w.snapshot(truth0)
    frontier = collections.deque([(start, [])])
    seen = {hashlib.sha1(World.key(start).encode()).digest()}
    violations: dict[str, list[str]] = {}
    explored = 0
    try:
        while frontier:
            snap, trace = frontier.popleft()
            if len(trace) >= ARGS.depth:
                continue
            truth = w.restore(snap)
            for ev in events(w, truth, not ARGS.no_attacker):
                truth = w.restore(snap)
                for item in apply(w, truth, ev):
                    label, t, bad, nxt = item
                    explored += 1
                    tr = trace + [label]
                    if bad:
                        kind = bad.split(":")[0]
                        if kind not in violations or len(tr) < len(violations[kind]) - 1:
                            violations[kind] = tr + [bad]
                        continue
                    k = hashlib.sha1(World.key(nxt).encode()).digest()
                    if k not in seen:
                        seen.add(k)
                        frontier.append((nxt, tr))
    finally:
        shutil.rmtree(w.tmp, ignore_errors=True)
    res = {"tree": ARGS.tree, "witnessed": WITNESSED, "depth": ARGS.depth, "attacker": not ARGS.no_attacker,
           "states": len(seen), "transitions": explored, "violations": violations}
    if ARGS.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"{len(seen)} states, {explored} transitions, depth {ARGS.depth}, witnesses: {WITNESSED}, "
              f"attacker: {not ARGS.no_attacker}")
        for kind, tr in sorted(violations.items()):
            print(f"VIOLATION {kind}: " + " -> ".join(tr))
        if not violations:
            print("I1, I2 and I3 hold in every explored state")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
