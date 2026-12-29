"""Root's locks, appends, scratch files and small reads below the trees the console broker writes (R9-5).

R7-2 and R8-12 made root's writes there go through safefs; a set of other opens did not: autodeploy's lock was
opened with "w" by name in the run tree (a link there made the minutely autodeploy truncate any file root can write,
Docker's volumes included), the job runner, the live-route switch, the MCP store and the signals cache opened
their locks with "a" (a link made root create any file), the host self-test wrote 16 MiB through
"<state>/.paas-flush-<pid>" opened with O_TRUNC, and a FIFO where root appends its events, takes a lock or reads a
small state file made it wait for ever (the watchdog, reconcile and every deploy with it). Each test fails on 0.21.0.
Run: python3 -m unittest discover -s tests/unit -v"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402
import autodeploy  # noqa: E402
import hostprofile  # noqa: E402
import jobs  # noqa: E402
import readmodels  # noqa: E402


def within(seconds: float, fn, *a, **kw):
    out: dict = {}

    def go():
        try:
            out["value"] = fn(*a, **kw)
        except BaseException as e:  # noqa: BLE001 - reported to the test
            out["error"] = e
    t = threading.Thread(target=go, daemon=True)
    t.start()
    t.join(seconds)
    if t.is_alive():
        raise AssertionError(f"{getattr(fn, '__name__', fn)} still blocked after {seconds} s")
    return out


class Base(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        self.tree = self.t / "paas"                       # stands for /var/lib/paas or /run/paas
        self.tree.mkdir()
        pctl._UNTRUSTED_TREES.add(self.tree)
        self.addCleanup(pctl._UNTRUSTED_TREES.discard, self.tree)
        self.victim = self.t / "precious"                 # stands for a file root can write: a database file, a key
        self.victim.write_bytes(b"precious data")
        self.absent = self.t / "created-by-root"          # stands for e.g. /etc/nologin

    def link(self, path: Path, to: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(to)
        return path

    def intact(self):
        self.assertEqual(self.victim.read_bytes(), b"precious data")
        self.assertFalse(self.absent.exists())


class Appends(Base):
    def test_a_fifo_in_place_of_the_events_is_refused_not_waited_on(self):
        f = self.tree / "events.jsonl"
        os.mkfifo(f)
        out = within(3, pctl.append_jsonl, f, {"event": "x"})       # 0.21.0: open(O_WRONLY) waits for a reader
        self.assertIsInstance(out.get("error"), pctl.PctlError)
        rfd = os.open(f, os.O_RDONLY | os.O_NONBLOCK)                 # someone holds it open for reading
        try:
            self.assertIsInstance(within(3, pctl.append_jsonl, f, {"event": "x"}).get("error"), pctl.PctlError)
        finally:
            os.close(rfd)


class Locks(Base):
    def test_autodeploys_lock_never_truncates_what_a_link_names(self):
        ctx = SimpleNamespace(run=self.tree / "run")
        self.link(ctx.run / "autodeploy.lock", self.victim)
        within(10, autodeploy.run, pctl, ctx)                         # the rest fails on this bare context
        self.intact()                                                 # 0.21.0: open(..., "w") emptied it

    def test_the_job_runners_lock_neither_follows_a_link_nor_waits_on_a_fifo(self):
        ctx = SimpleNamespace(env_dir=lambda a, e: self.tree / "apps" / a / e)
        lock = self.link(self.tree / "apps" / "shop" / "production" / "jobs" / ".nightly.lock", self.absent)
        live = ({"release": "r1"}, {"nightly": {"service": "web", "command": ["true"]}})
        with mock.patch.object(jobs, "live_jobs", return_value=live):
            within(10, jobs.execute, pctl, ctx, "shop", "production", "nightly")
            self.intact()                                             # 0.21.0: open(..., "a") created it
            lock.unlink()
            os.mkfifo(lock)
            within(3, jobs.execute, pctl, ctx, "shop", "production", "nightly")   # 0.21.0: waits for a reader

    def test_the_live_route_lock_does_not_follow_a_link(self):
        ctx = SimpleNamespace(state=self.tree / "state")
        self.link(ctx.state / "caddy" / "live" / ".lock", self.absent)

        def take():
            with pctl.live_lock(ctx):
                pass
        self.assertIsInstance(within(3, take).get("error"), pctl.PctlError)
        self.intact()

    def test_the_signals_cache_lock_does_not_follow_a_link(self):
        ctx = SimpleNamespace(run=self.tree / "run")
        self.link(ctx.run / "cache" / "signals.lock", self.absent)
        self.assertIsInstance(within(5, pctl.signals_store, ctx, 5).get("error"), pctl.PctlError)
        self.intact()

    def test_a_lock_is_still_a_lock(self):
        f = self.tree / "run" / "x.lock"
        with pctl.flocked(f):
            with self.assertRaises(BlockingIOError):
                with pctl.flocked(f, blocking=False):
                    pass
        with pctl.flocked(f, blocking=False):
            pass


class SelfTest(Base):
    def test_the_host_self_test_writes_only_files_it_made(self):
        state = self.tree / "state"
        state.mkdir()
        for name in (f".paas-flush-{os.getpid()}", f".paas-read-{os.getpid()}"):   # the names 0.21.0 used
            self.link(state / name, self.victim)
        hostprofile.flush_latency(str(state), seconds=0.05, max_ops=3)
        self.intact()                                                 # 0.21.0: 16 MiB of zeros and noise
        hostprofile.quick(str(state))
        self.intact()
        self.assertEqual(sorted(p.name for p in state.iterdir()),
                         sorted([f".paas-flush-{os.getpid()}", f".paas-read-{os.getpid()}"]))   # nothing left over


class SmallReads(Base):
    def test_a_fifo_among_the_live_route_files_does_not_stop_a_switch(self):
        ctx = SimpleNamespace(state=self.tree / "state")
        d = ctx.state / "caddy" / "live"
        d.mkdir(parents=True)
        os.mkfifo(d / "shop.production.rel")
        out = within(3, pctl._write_live, ctx, {"shop/production": {"release": "r2", "upstream": "10.0.0.2:80"}})
        self.assertNotIn("error", out)
        self.assertEqual((d / "shop.production.rel").read_text(), "r2")      # replaced by a regular file

    def test_a_fifo_in_the_cache_is_recomputed_not_waited_on(self):
        ctx = SimpleNamespace(run=self.tree / "run")
        (ctx.run / "cache").mkdir(parents=True)
        os.mkfifo(readmodels.cache_file(ctx, "k"))
        out = within(3, pctl.cached, ctx, "k", 60, lambda: {"fresh": True})
        self.assertEqual(out.get("value"), {"fresh": True})
        self.assertEqual(within(3, pctl.cached_only, ctx, "k", 60).get("value"), {"fresh": True})


if __name__ == "__main__":
    unittest.main()
