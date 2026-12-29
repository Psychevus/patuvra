#!/usr/bin/env python3
"""Bounded model checking of the lease fence between a primary and its warm standby, driving the real code
(docs/standby.md, "Fencing"; Review #8 R8-10).

    python3 tools/model/fencing_model.py [--tree DIR] [--depth N] [--freeze] [--json]

One primary with a lease (LEASE_MIN seconds), one standby, one clock of true time. Every sequence of the events below,
up to N events long, is explored breadth-first. The decisions are the tree's own: the primary's fencing.renewed,
fencing.check (and enforce) on real files, with Docker a table of containers; the standby's observe, heartbeat_age
and fencing.required_silence on real files. What ship() does around them is mirrored here in its order: the
heartbeat's epoch is the primary's wall clock when the ship starts (0.26 reads it when each heartbeat leaves, which is
never earlier: the older clock is the harder case), the lease's stamp is taken just before the
heartbeat leaves, the lease is renewed only when the heartbeat's rsync returned 0. The probe of the primary's names
and the other promote blockers are left out: the model checks what the lease rule itself guarantees.

The invariants, after every event:

  F1  no split brain: never is the standby promoted (it decided the primary had been silent long enough) while the
      primary's app containers still run and its host is not frozen
  L1  a healthy primary keeps serving (DR-07): never is it fenced while the standby, never promoted, answered at some
      moment of every lease period. Explored on its own, with these events up to 6 long (--no-liveness leaves it out):
      copy:900 and copy:7200 (one copy of that many seconds; a heartbeat a minute leaves beside it, on a tree that
      sends them so), off:180 (the standby does not answer for that long), p_reboot (boot asks the standby first),
      s_reboot, s_step. Up to 0.25 copy:900 alone violates it.

Events of F1:
  wait:S       S seconds of true time pass in steps of 60: at each step the primary's timer runs fencing.check
               (unless its host is frozen) and the standby's warm timer runs observe
  ship_start   the primary starts a ship: the heartbeat's epoch is its wall clock now; the streams run
  hb_send      the streams are done; the lease stamp is taken and the heartbeat's rsync starts
  hb_land      the heartbeat lands in the standby's incoming folder
  hb_ok        the heartbeat's rsync returns 0: the lease is renewed from the stamp, then checked
  hb_fail      the heartbeat's rsync fails (before or after it landed): the lease is only checked
  p_reboot     the primary reboots: a new boot, dockerd starts what has a restart policy; pctl boot checks at once
  s_reboot     the standby reboots: a new boot of its own clock
  s_step       the standby's wall clock is stepped forward by 600 s (NTP after drift, a person)
  promote      the standby is asked to promote: it does when heartbeat_age >= required_silence
  freeze       (--freeze) the primary's host is paused for 600 s: no timer, no write; then it resumes. A documented
               limit (docs/standby.md): it is reported, not fixed

Initial states: the primary's wall clock is right, or 600 s behind; the lease was just set (renewed now); nothing
has been received on the standby yet (a fresh pairing). A violation is reported with the shortest trace.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import inspect
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--tree", default=str(Path(__file__).resolve().parents[2]))
ap.add_argument("--depth", type=int, default=8)
ap.add_argument("--freeze", action="store_true", help="also pause the primary's host (a documented limit)")
ap.add_argument("--no-liveness", action="store_true", help="F1 only")
ap.add_argument("--json", action="store_true")
ARGS = ap.parse_args()
sys.path.insert(0, str(Path(ARGS.tree) / "pctl"))
import fencing  # noqa: E402
import standby  # noqa: E402

LEASE = fencing.LEASE_MIN
STEP = 60
SKEW = 600


class P:
    """The parts of pctl that fencing uses."""
    PctlError = Exception

    def __init__(self, w):
        self.w = w

    def iso(self):
        return f"t+{self.w.t}"

    def write_atomic(self, path, text, mode=0o644):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def run(self, cmd, check=False, timeout=None, **kw):
        w = self.w
        ok = lambda out="": subprocess.CompletedProcess(cmd, 0, out, "")  # noqa: E731
        if cmd[:2] == ["docker", "ps"]:
            status = [cmd[i + 1].split("=", 1)[1] for i, x in enumerate(cmd) if x == "--filter" and
                      cmd[i + 1].startswith("status=")]
            if "label=paas.app" not in cmd:
                return ok("")
            if status and not (w.running and status[0] == "running"):
                return ok("")
            return ok("c1\n")
        if cmd[:3] == ["docker", "update", "--restart"]:
            w.policy = cmd[3] != "no"
            return ok()
        if cmd[:2] == ["docker", "kill"]:
            w.running = False
            return ok()
        return ok()


class Ctx:
    def __init__(self, root: Path):
        self.state = root / "state"
        self.p = {"age_identity": str(root / "etc" / "keys" / "host.agekey")}

    def event(self, kind, /, **kv):
        pass


class World:
    FILES = ("lease", "fenced", "hb", "observed")

    def __init__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="paas-fencing-model-"))
        self.ctx = Ctx(self.tmp)
        self.p = P(self)
        etc = self.tmp / "etc"
        (etc / "keys" / "standby").mkdir(parents=True)
        (etc / "standby.json").write_text(json.dumps({"host": "standby.example.org", "lease_seconds": LEASE}))
        self.incoming = self.tmp / "standby" / "incoming"
        (self.incoming / "heartbeat").mkdir(parents=True)
        self.paths = {"lease": fencing.lease_path(self.ctx), "fenced": fencing.fenced_path(self.ctx),
                      "hb": self.incoming / "heartbeat" / "heartbeat.json",
                      "observed": self.incoming.parent / "observed.json"}
        # the clocks: true time t; each host's boot and when it began; wall clock offsets
        self.t, self.pboot, self.pboot_at, self.poff = 0, 0, 0, 0
        self.sboot, self.sboot_at, self.soff = 0, -86400, 0
        self.running, self.policy, self.frozen, self.promoted = True, True, False, False
        self.ship, self.once = None, frozenset()
        fencing._boot_id = lambda: f"p{self.pboot}"
        fencing._boottime = lambda: float(self.t - self.pboot_at)
        self.s_clock_kw = "clock" in inspect.signature(standby.observe).parameters

    # ---- the standby's clocks (what the standby's own code may use)
    def s_now(self) -> float:
        return float(self.t + self.soff)

    def s_clock(self):
        return f"s{self.sboot}", float(self.t - self.sboot_at)

    def observe(self):
        kw = {"clock": self.s_clock} if self.s_clock_kw else {}
        standby.observe(self.incoming, now=self.s_now(), **kw)

    def age(self):
        kw = {"clock": self.s_clock} if self.s_clock_kw else {}
        return standby.heartbeat_age(self.incoming, now=self.s_now(), **kw)

    # ---- state
    def vars(self):
        return (self.t, self.pboot, self.pboot_at, self.poff, self.sboot, self.sboot_at, self.soff, self.running,
                self.policy, self.frozen, self.promoted, self.ship, self.once)

    def snapshot(self):
        files = {k: (p.read_text() if p.exists() else None) for k, p in self.paths.items()}
        return self.vars(), files

    def restore(self, snap):
        v, files = snap
        (self.t, self.pboot, self.pboot_at, self.poff, self.sboot, self.sboot_at, self.soff, self.running,
         self.policy, self.frozen, self.promoted, self.ship, self.once) = v
        for k, p in self.paths.items():
            if files[k] is None:
                p.unlink(missing_ok=True)
            else:
                p.write_text(files[k])

    def key(self):
        return json.dumps(self.snapshot(), sort_keys=True, default=str)


def check(w: World) -> str | None:
    if w.promoted and w.running and not w.frozen:
        return "F1: the standby promoted while the primary's apps still ran"
    return None


def primary_timer(w: World):
    if not w.frozen:
        fencing.check(w.p, w.ctx)


def wait(w: World, seconds: int):
    for _ in range(seconds // STEP):
        w.t += STEP
        primary_timer(w)
        if not w.promoted:
            w.observe()
        if check(w):
            return


def enabled(w: World) -> list[str]:
    ev = ["wait:60", "wait:300"]
    if w.ship is None and not w.frozen:
        ev.append("ship_start")
    if w.ship and w.ship[0] == "streams" and not w.frozen:
        ev.append("hb_send")
    if w.ship and w.ship[0] == "sending":
        ev.append("hb_land")
    if w.ship and w.ship[0] == "landed" and not w.frozen:
        ev.append("hb_ok")
    if w.ship and w.ship[0] in ("sending", "landed") and not w.frozen:
        ev.append("hb_fail")
    for once in ("p_reboot", "s_reboot", "s_step"):
        if once not in w.once:
            ev.append(once)
    if not w.promoted:
        ev.append("promote")
    if ARGS.freeze and "freeze" not in w.once:
        ev.append("freeze")
    return ev


def apply(w: World, ev: str) -> str | None:
    if ev.startswith("wait:"):
        wait(w, int(ev[5:]))
    elif ev == "ship_start":
        w.ship = ("streams", w.t + w.poff)
    elif ev == "hb_send":
        w.ship = ("sending", w.ship[1], fencing.stamp())
    elif ev == "hb_land":
        w.paths["hb"].write_text(json.dumps({"epoch": w.ship[1], "lease_seconds": LEASE, "primary_time": "x"}))
        w.ship = ("landed",) + w.ship[1:]
    elif ev == "hb_ok":
        if not fencing.fenced(w.ctx):
            fencing.renewed(w.p, w.ctx, now=w.t, sent=w.ship[2])
        fencing.check(w.p, w.ctx)
        w.ship = None
    elif ev == "hb_fail":
        fencing.check(w.p, w.ctx)
        w.ship = None
    elif ev == "p_reboot":
        w.once |= {"p_reboot"}
        w.pboot, w.pboot_at, w.ship, w.frozen = w.pboot + 1, w.t, None, False
        w.running = w.policy                     # dockerd starts what has a restart policy
        primary_timer(w)                         # pctl boot
    elif ev == "s_reboot":
        w.once |= {"s_reboot"}
        w.sboot, w.sboot_at = w.sboot + 1, w.t
    elif ev == "s_step":
        w.once |= {"s_step"}
        w.soff += SKEW
    elif ev == "promote":
        hb = standby.heartbeat(w.incoming)
        if hb:
            age = w.age()
            if age is not None and age >= fencing.required_silence(hb, standby.STALE_HEARTBEAT):
                w.promoted = True
    elif ev == "freeze":
        w.once |= {"freeze"}
        w.frozen = True
        w.t += SKEW                              # paused: no timer ran; the standby's ran
        w.observe()
        bad = check(w)
        w.frozen = False
        return bad or check(w)
    return check(w)


def liveness(w: World, depth: int = 6) -> tuple[int, dict[str, list[str]]]:
    """L1, breadth first. `silent` is how long the standby has not answered; a primary that was silent for a whole lease
    may be fenced, and that branch ends."""
    beats = hasattr(standby, "beat")                # this tree sends heartbeats while a copy runs, and one before it

    def heard():
        if not fencing.fenced(w.ctx):
            fencing.renewed(w.p, w.ctx, now=w.t, sent=fencing.stamp())

    def step(answers: bool, silent: int) -> int:
        w.t += STEP
        if answers:
            heard()
        fencing.check(w.p, w.ctx)
        return 0 if answers else silent + STEP

    start = initial(w, 0)
    todo, seen, bad = collections.deque([(start, 0, [])]), set(), {}
    while todo:
        snap, silent0, trace = todo.popleft()
        if len(trace) >= depth:
            continue
        for ev in ("copy:900", "copy:7200", "off:180", "p_reboot", "s_reboot", "s_step"):
            w.restore(snap)
            silent, longest = silent0, silent0
            if ev.startswith("copy:"):
                for _ in range(int(ev[5:]) // STEP):
                    silent = step(beats, 0)                  # a tree without them is busy, and the standby is there
                heard()                                       # the one that comes last
                fencing.check(w.p, w.ctx)
            elif ev.startswith("off:"):
                for _ in range(int(ev[4:]) // STEP):
                    silent = step(False, silent)
                longest = silent
            elif ev == "p_reboot":
                w.pboot, w.pboot_at, w.running = w.pboot + 1, w.t, w.policy
                heard()                                       # boot asks before it checks
                silent = 0
                fencing.check(w.p, w.ctx)
            else:
                apply(w, ev)
            tr = trace + [ev]
            if longest > LEASE - STEP:
                continue
            if fencing.fenced(w.ctx):
                bad.setdefault(f"L1 [{ev}]", tr + ["L1: a primary whose standby answers fenced itself: "
                                                   + str(fencing.fenced(w.ctx).get("why"))])
                continue
            # what the primary decides from: how old its lease is, in which boot, and how long the standby was silent
            k = (silent, tuple(sorted((x, y) for x, y in fencing.lease_state(w.ctx).items() if x != "why")), w.running,
                 w.paths["fenced"].exists())
            if k not in seen:
                seen.add(k)
                todo.append((w.snapshot(), silent, tr))
    return len(seen), bad


def initial(w: World, poff: int):
    for p in w.paths.values():
        p.unlink(missing_ok=True)
    w.t, w.pboot, w.pboot_at, w.poff = 0, 0, -3600, poff
    w.sboot, w.sboot_at, w.soff = 0, -86400, 0
    w.running, w.policy, w.frozen, w.promoted, w.ship, w.once = True, True, False, False, None, frozenset()
    fencing.renewed(w.p, w.ctx, now=w.t)         # `pctl standby lease 300`: from now
    return w.snapshot()


def main() -> int:
    w = World()
    starts = [initial(w, off) for off in (0, -SKEW)]
    frontier = collections.deque((s, [f"primary clock {s[0][3]:+d} s"]) for s in starts)
    seen = set()
    for s in starts:
        w.restore(s)
        seen.add(hashlib.sha1(w.key().encode()).digest())
    violations: dict[str, list[str]] = {}
    explored = 0
    try:
        while frontier:
            snap, trace = frontier.popleft()
            if len(trace) - 1 >= ARGS.depth:
                continue
            w.restore(snap)
            for ev in enabled(w):
                w.restore(snap)
                bad = apply(w, ev)
                explored += 1
                tr = trace + [ev]
                if bad:
                    # one shortest trace per cause: the initial clock and the once-only events on the way
                    kind = bad.split(":")[0] + " [" + ", ".join([tr[0]] + sorted(
                        {e for e in tr if e in ("p_reboot", "s_reboot", "s_step", "freeze")})) + "]"
                    if kind not in violations or len(tr) < len(violations[kind]) - 1:
                        violations[kind] = tr + [bad]
                    continue
                k = hashlib.sha1(w.key().encode()).digest()
                if k not in seen:
                    seen.add(k)
                    frontier.append((w.snapshot(), tr))
        alive = 0
        if not ARGS.no_liveness:
            alive, bad = liveness(w)
            violations.update(bad)
    finally:
        shutil.rmtree(w.tmp, ignore_errors=True)
    res = {"liveness_states": alive, "tree": ARGS.tree, "depth": ARGS.depth, "freeze": ARGS.freeze, "states": len(seen),
           "transitions": explored, "violations": violations}
    if ARGS.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"{len(seen)} states, {explored} transitions, depth {ARGS.depth}" + (", with freeze" if ARGS.freeze else ""))
        for kind, tr in sorted(violations.items()):
            print(f"VIOLATION {kind}: " + " -> ".join(tr))
        if not violations:
            print("no violation of F1" + ("" if ARGS.no_liveness else f", none of L1 ({alive} states)"))
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
