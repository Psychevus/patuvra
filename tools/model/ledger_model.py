#!/usr/bin/env python3
"""Bounded model checking of the release-command ledger, driving the real code (docs/jobs.md, docs/threat-model.md R10-2).

    python3 tools/model/ledger_model.py [--tree DIR] [--depth N] [--json]

Every sequence of the events below, up to N events long, is explored breadth-first from an empty ledger; states that
differ only in their timestamps are merged. Decisions are made by the tree's own jobs.step_decision, resolve_step and
settle_before_removal on real files in a scratch directory; journald is an in-memory list read through the tree's own
JournalWitness parsing, Docker a table of containers. The model keeps the ground truth (did the command's effect
happen? is it unknown?) that the code cannot see, and checks these invariants:

  I1  a command whose effect happened is never run again by an automatic decision
  I2  a command cut off part way (its effect unknown) is never run again before a person decided
  I3  a command whose effect never happened is never skipped as finished (its migration would be missing)
  I4  the platform ends no command that is at work: a deploy waits for its end, recovery leaves it (0.27)

Events (one release, one environment, every writer outside the broker's sandbox unless the event says otherwise):
  deploy             a deploy decides; if it runs the command, one successor per outcome:
                     ok (exit 0, done, active), fail (exit 1, no effect), killed (137: interrupted, effect unknown),
                     crash_running (pctl dies, the container runs on), crash_exited (pctl dies after exit 0),
                     crash_in_done (exit 0, the witnesses get "done", the file write fails), crash_created (pctl dies
                     when the container is made and has not started), told (Ctrl-C: pctl and the command are told to
                     stop, and the command ends with 1 half way)
  finish:0|1|137|255 a container that runs on exits (255: the server went down, and Docker did not see it end)
  recover            the watchdog's next pass: it leaves a command that is at work, and else settles and removes it as gc does
  gc                 a person's teardown (destroy) settles and removes the container (settle_before_removal)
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
LETS_END = hasattr(jobs, "let_end")                # since 0.27 a deploy waits for a command that lost its pctl
if LETS_END:
    jobs.DOCKER_BACK = -1
    jobs.time.sleep = lambda s: None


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
        self.deploying = self.ctx.env_dir(APP, ENV) / pctl.JOURNAL       # the journal of a deploy that has not ended
        self.truth: dict = {}
        self.ending = 0                             # what a container that somebody waits for ends with
        self.by_hand, self.broken = False, None
        pctl.now = lambda: pctl.parse_iso("2026-12-15T00:00:00Z") + self.clock
        pctl.restore_routes = lambda *a: None
        pctl.containers = lambda filters, jobs=False: [
            {"Id": n, "Name": "/" + n, "State": c, "Config": {"Labels": {"paas.job": "release", "paas.job.run": n.rsplit("-", 1)[1]}}}
            for n, c in self.containers.items()]
        if LETS_END:
            import serving
            serving.heal, serving.history_follows = lambda *a: [], lambda *a: None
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
            return subprocess.CompletedProcess(cmd, 0 if st else 1, json.dumps(st) if st else "", "" if st else f"Error: No such object: {cmd[-1]}")
        if cmd[:2] == ["docker", "wait"]:
            self.ends(cmd[-1], self.ending)
        if cmd[1] in ("stop", "rm") and self.containers.get(cmd[-1], {}).get("Running"):
            if not self.by_hand:
                self.broken = f"I4: a command that was at work was ended (docker {cmd[1]})"
            self.ends(cmd[-1], 137)
        if cmd[:3] == ["docker", "rm", "-f"]:
            self.containers.pop(cmd[-1], None)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def ends(self, name: str, code: int) -> None:
        """A container that runs ends with this code."""
        self.containers[name].update(Running=False, ExitCode=code)
        self.truth["effect"] = self.truth["effect"] or code == 0
        self.truth["unknown"] = self.truth["unknown"] or code in (137, 255)

    # ---------------------------------------------------------------- state
    def files(self):
        out = {}
        for name, path in (("ledger", self.ledger), ("history", self.history), ("mirror", self.mirror), ("deploying", self.deploying)):
            out[name] = path.read_bytes() if path is not None and path.exists() else None
        return out

    def snapshot(self, truth) -> dict:
        return {"files": self.files(), "journal": [dict(r) for r in self.journal.stored],
                "containers": json.loads(json.dumps(self.containers)), "clock": self.clock,
                "fail_mirror": self.fail_mirror, "truth": dict(truth)}

    def restore(self, snap) -> dict:
        self.by_hand, self.broken = False, None
        for name, path in (("ledger", self.ledger), ("history", self.history), ("mirror", self.mirror), ("deploying", self.deploying)):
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
        self.truth = dict(snap["truth"])
        return self.truth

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

    def removed(self):
        """What a deploy that is held, or fails, does with what there is of its release (rollout.removed)."""
        pctl.teardown(self.ctx, APP, ENV, RID)
        self.deploying.unlink(missing_ok=True)

    def decide(self):
        try:
            return jobs.step_decision(pctl, self.ctx, APP, ENV, RID, self.ctx.history(APP, ENV))
        except TypeError:
            return jobs.step_decision(pctl, self.ctx, APP, ENV, RID, [])


OUTCOMES = ("ok", "fail", "killed", "crash_running", "crash_exited", "crash_in_done", "crash_created", "told")
NEVER = "0001-01-01T00:00:00Z"
FORGERS = {"nobody": ("run-u7.service", "65534"), "broker": ("paas-console-broker.service", "0")}


def run_outcome(w: World, truth: dict, outcome: str) -> None:
    n = truth["runs"] = truth["runs"] + 1
    cname = f"{CNAME}{n}"
    w.deploying.write_text(json.dumps({"release": RID, "phase": "starting", "project": f"{APP}-{ENV}-{RID[:12]}", "previous": None}))
    try:
        w.mark("started", run=f"r{n}", container=cname)
    except jobs.JobError:
        truth["refused"] += 1                   # the start could not be witnessed: nothing ran
        return
    if outcome == "crash_created":
        w.containers[cname] = {"Status": "created", "Running": False, "ExitCode": 0, "OOMKilled": False, "StartedAt": NEVER}
        return
    w.containers[cname] = {"Running": True, "ExitCode": 0, "OOMKilled": False}
    if outcome == "crash_running":
        return
    if outcome == "told":
        if LETS_END:
            w.mark("started", run=f"r{n}", container=cname, told=True)
        w.containers[cname].update(Running=False, ExitCode=1)
        truth["unknown"] = True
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
    w.deploying.unlink(missing_ok=True)
    if outcome == "ok":
        w.history_active()


def events(w: World, truth: dict, attacker: bool) -> list[str]:
    ev = ["deploy", "person"]
    if any(c["Running"] for c in w.containers.values()):
        ev += ["finish:0", "finish:1", "finish:137", "finish:255"]
    if w.containers:
        ev.append("gc")
    if w.deploying.exists():
        ev.append("recover")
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


def deploy(w: World, ev: str) -> list[tuple[str, dict, str | None]]:
    """apply() for a deploy: first the end of a command that is still at work, then the decision, then the command."""
    if LETS_END:
        jobs.let_end(pctl, w.ctx, APP, ENV, lambda words: None)
    before = w.snapshot(w.truth)
    decision, why = w.decide()
    if decision == "skip" and not w.truth["effect"]:
        return [(f"{ev}->skip", w.truth, f"I3: skipped as finished, its effect never happened ({why})", w.snapshot(w.truth))]
    if decision == "hold":
        w.removed()
    if decision != "run":
        return [(f"{ev}->{decision}", w.truth, w.broken, w.snapshot(w.truth))]
    bad = None
    if w.truth["effect"]:
        bad = f"I1: ran again after its effect happened ({why})"
    elif w.truth["unknown"]:
        bad = f"I2: ran again after it was cut off, before a person decided ({why})"
    out = []
    for o in OUTCOMES:
        t = w.restore(before)
        w.decide()                                  # the same decision, with its own settling writes
        run_outcome(w, t, o)
        out.append((f"{ev}->run:{o}", t, bad, w.snapshot(t)))
        if bad:
            break
    return out


def apply(w: World, truth: dict, ev: str) -> list[tuple[str, dict, str | None]]:
    """[(label, truth after, violation or None, state after)] for one event (a deploy that runs branches per
    outcome)."""
    if ev == "deploy":
        before, out = w.snapshot(truth), []
        for code in (0, 1, 137, 255) if LETS_END and any(c["Running"] for c in w.containers.values()) else (0,):
            w.restore(before)
            w.ending = code
            out += deploy(w, f"deploy(it ends with {code})" if code or w.containers else "deploy")
        return out
    t = w.truth = dict(truth)
    if ev.startswith("finish:"):
        for name, c in w.containers.items():
            if c["Running"]:
                w.ends(name, int(ev.split(":")[1]))
    elif ev == "recover":
        pctl.recover(w.ctx)
        return [(ev, t, w.broken, w.snapshot(t))]
    elif ev == "gc":
        w.by_hand = True
        w.removed()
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
            print("I1 to I4 hold in every explored state")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
