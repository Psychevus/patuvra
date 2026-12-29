"""Root's record files (jsonl) as they grow, and when one cannot be read (B-EXHAUST, Review #9).

Up to 0.21.0:
  * the release-command ledger (release-steps.jsonl) was never cut and read whole; a ledger that could not be read
    (larger than the reader's bound, a FIFO, a directory) read as empty, so a command that had finished for a
    release was run again on its re-deploy or rollback. The release history (history.jsonl), read to tell whether
    a release was active before, had the same gap;
  * rotate_history read the whole file by name, following a link: root read a large file anywhere into memory and
    wrote its end over the link;
  * the newest backup's manifest and a job's history were read whole by name (a FIFO hung the reader, a torn last
    line stopped the restore drill);
  * backups.jsonl, drills.jsonl and imports.jsonl were never cut.
Each test fails on 0.21.0. Run: python3 -m unittest discover -s tests/unit -v"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402
import jobs  # noqa: E402
import services  # noqa: E402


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
        conf = self.t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.t}/state"\nrun_dir = "{self.t}/run"\n'
                        f'repo_dir = "{self.t}/repo"\ndomain = "x.test"\n')
        self.ctx = pctl.Ctx(conf)
        self.ctx.event = lambda kind, **kv: None
        self.ctx.state.mkdir(parents=True, exist_ok=True)
        pctl._UNTRUSTED_TREES.add(self.ctx.state)
        self.addCleanup(pctl._UNTRUSTED_TREES.discard, self.ctx.state)
        self.edir = self.ctx.env_dir("shop", "production")
        self.edir.mkdir(parents=True, exist_ok=True)
        self.rid = "a" * 64

    def ledger(self) -> Path:
        return jobs.ledger_path(self.ctx, "shop", "production")

    def decide(self):
        return jobs.step_decision(pctl, self.ctx, "shop", "production", self.rid, self.ctx.history("shop", "production"))


class Ledger(Base):
    def test_a_ledger_too_large_to_read_holds_a_finished_command_instead_of_running_it(self):
        jobs.step_mark(pctl, self.ctx, "shop", "production", self.rid, "done", exit=0)
        self.assertEqual(self.decide()[0], "skip")
        with open(self.ledger(), "r+b") as f:                       # past the reader's bound (sparse: no disk used)
            f.truncate(pctl.safefs.READ_MAX + 1)
        decision, why = self.decide()                                 # 0.21.0: read as empty -> "run" (first run)
        self.assertEqual(decision, "hold", why)
        self.assertIn("cannot be read", why)

    def test_a_ledger_that_is_not_a_file_holds_the_command(self):
        os.mkfifo(self.ledger())
        out = within(3, self.decide)
        self.assertNotIn("error", out, out.get("error"))
        self.assertEqual(out["value"][0], "hold")                    # 0.21.0: "run"

    def test_a_person_cannot_resolve_against_an_unreadable_ledger(self):
        os.mkfifo(self.ledger())
        out = within(3, jobs.resolve_step, pctl, self.ctx, "shop", "production", self.rid, "done", "test")
        self.assertIsInstance(out.get("error"), jobs.JobError)           # 0.21.0: "not recorded, not cut off"
        self.assertIn("cannot be read", str(out["error"]))

    def test_an_unreadable_history_holds_a_command_it_would_have_skipped(self):
        pctl.append_jsonl(self.edir / "history.jsonl", {"release": self.rid, "result": "active"})
        self.assertEqual(self.decide()[0], "skip")                   # active before: its command ran then
        (self.edir / "history.jsonl").unlink()
        os.mkfifo(self.edir / "history.jsonl")
        out = within(3, self.decide)
        self.assertNotIn("error", out, out.get("error"))
        self.assertEqual(out["value"][0], "hold")                    # 0.21.0: history read as empty -> "run"

    def test_the_ledger_is_compacted_without_changing_any_decision(self):
        rids = [f"{i:064x}" for i in range(400)]
        pad = "x" * 6000
        with open(self.ledger(), "a") as f:                           # ~5 MB: started, then done, for 400 releases
            for r in rids:
                f.write(json.dumps({"ts": "t", "release": r, "phase": "started", "pad": pad}) + "\n")
                f.write(json.dumps({"ts": "t", "release": r, "phase": "done" if int(r, 16) % 3 else "failed",
                                    "pad": pad}) + "\n")
        newest = lambda: {json.loads(line)["release"]: json.loads(line)               # noqa: E731
                          for line in self.ledger().read_text().splitlines()}          # what step_state reads per release
        before = newest()
        self.assertEqual(before[rids[7]], jobs.step_state(pctl, self.ctx, "shop", "production", rids[7]))
        size = self.ledger().stat().st_size
        self.assertGreater(size, jobs.LEDGER_COMPACT_BYTES)
        jobs.step_mark(pctl, self.ctx, "shop", "production", self.rid, "started")
        self.assertLess(self.ledger().stat().st_size, size * 0.6)    # 0.21.0: never cut, only grows
        after = newest()
        self.assertEqual({r: after[r] for r in rids}, before)
        for r in rids[::37]:
            self.assertEqual(jobs.step_state(pctl, self.ctx, "shop", "production", r), before[r])
        self.assertEqual(jobs.step_state(pctl, self.ctx, "shop", "production", self.rid)["phase"], "started")


class Rotation(Base):
    def test_rotation_does_not_read_through_a_link(self):
        big = self.t / "elsewhere.db"                                 # a large file root can read: a database file
        big.write_bytes(b'{"secret": 1}\n' * 200_000)
        hist = self.edir / "history.jsonl"
        hist.symlink_to(big)
        pctl.rotate_history(hist)                                     # 0.21.0: read it all, wrote its end over the link
        self.assertTrue(hist.is_symlink())
        self.assertEqual(big.stat().st_size, 14 * 200_000)

    def test_rotation_keeps_the_newest_whole_lines_and_reads_only_the_end(self):
        hist = self.edir / "history.jsonl"
        with open(hist, "w") as f:
            for i in range(30_000):
                f.write(json.dumps({"n": i, "pad": "y" * 60}) + "\n")
        pctl.rotate_history(hist, max_bytes=100_000, keep_lines=500)
        rows = [json.loads(line) for line in hist.read_text().splitlines()]
        self.assertEqual(len(rows), 500)
        self.assertEqual(rows[-1]["n"], 29_999)

    def test_backup_drill_and_import_records_are_cut(self):
        d = services.state_dir(self.ctx) / "db"
        d.mkdir(parents=True)
        f = d / "drills.jsonl"
        with open(f, "w") as out:
            out.write((json.dumps({"ts": "t", "pad": "z" * 4000}) + "\n") * 1500)   # ~6 MB
        src = (ROOT / "pctl" / "services.py").read_text()
        self.assertIn('rotate_history(state_dir(ctx) / name / "drills.jsonl"', src)  # 0.21.0: appended for ever
        self.assertIn('rotate_history(state_dir(ctx) / name / "backups.jsonl"', src)
        self.assertIn('/ "imports.jsonl", max_bytes', (ROOT / "pctl" / "cmd_service.py").read_text())
        pctl.rotate_history(f, max_bytes=4 * 1024 * 1024, keep_lines=500)
        self.assertEqual(len(f.read_text().splitlines()), 500)


class Readers(Base):
    def setUp(self):
        super().setUp()
        self.sdir = services.state_dir(self.ctx) / "db"
        self.sdir.mkdir(parents=True)

    def test_the_newest_backup_manifest_survives_a_torn_last_line(self):
        f = self.sdir / "backups.jsonl"
        f.write_text(json.dumps({"ts": "1", "ok": True}) + "\n" + json.dumps({"ts": "2", "ok": True}) + "\n"
                     + '{"ts": "3", "ok": tr')                       # power lost while appending
        self.assertEqual(services.last_backup_manifest(self.ctx, "db")["ts"], "2")   # 0.21.0: ValueError

    def test_a_fifo_in_place_of_the_backup_records_is_refused_not_waited_on(self):
        os.mkfifo(self.sdir / "backups.jsonl")
        out = within(3, services.last_backup_manifest, self.ctx, "db")   # 0.21.0: read_text waits for a writer
        self.assertIsInstance(out.get("error"), services.ServiceError)

    def test_the_backup_manifest_is_not_read_through_a_link(self):
        other = self.t / "forged.jsonl"
        other.write_text(json.dumps({"ts": "forged", "ok": True, "items": []}) + "\n")
        (self.sdir / "backups.jsonl").symlink_to(other)
        out = within(3, services.last_backup_manifest, self.ctx, "db")   # 0.21.0: followed it
        self.assertIsInstance(out.get("error"), services.ServiceError)

    def test_a_fifo_in_place_of_a_jobs_history_is_not_waited_on(self):
        jd = self.edir / "jobs"
        jd.mkdir()
        os.mkfifo(jd / "nightly.jsonl")
        out = within(3, jobs.history, pctl, self.ctx, "shop", "production", "nightly")   # 0.21.0: blocked
        self.assertEqual(out.get("value"), [])


if __name__ == "__main__":
    unittest.main()
