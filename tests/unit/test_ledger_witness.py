"""The release-command ledger's witnesses (R9-6 residual, jobs.witnessed_state, docs/jobs.md "Release command").

The ledger file lives in the state tree, which the console broker can write. Each transition is also written to root's
mirror (outside the broker's paths, by every writer outside its sandbox) and sent to journald (by every writer); a
decision reads the file against both. A broker that deletes the ledger (and the release history), rewrites its last
line or appends a line of its own can no longer make a finished command run again. journald is stood in for by a list
of the records it would hold, read through JournalWitness's own parsing; tests/realistic/ledger_witness_e2e.py uses a
real one."""
import json
import os
import re
import sys
import tempfile
import subprocess
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import jobs  # noqa: E402
import pctl  # noqa: E402

RID = "a" * 64
OTHER = "b" * 64


class FakeJournal(jobs.JournalWitness):
    """journald as journalctl would show it: one JSON object per record, matched on the fields JournalWitness sends."""

    def __init__(self, unit="paas-reconcile.service"):
        super().__init__(socket_path="/nonexistent")
        self.stored, self.unit, self.uid, self.up, self.broken, self.drop = [], unit, "0", True, False, set()

    def available(self):
        return self.up

    def send(self, scope, app, env, rec, mirrored=False):
        if rec.get("phase") in self.drop:          # a datagram that never arrived
            return False
        data = self.auditlog.encode(rec, self.auditlog.LEDGER_IDENTIFIER, self.fields(scope, app, env, rec, mirrored))
        fields = dict(line.split("=", 1) for line in data.decode().splitlines())
        self.stored.append({**fields, "_SYSTEMD_UNIT": self.unit, "_UID": self.uid, "_COMM": "pctl"})
        return True

    def forge(self, scope, app, env, rec, unit, uid):
        """A record sent by another process than pctl outside the broker: journald stores ITS uid and unit."""
        saved = self.unit, self.uid
        self.unit, self.uid = unit, uid
        try:
            return self.send(scope, app, env, rec, True)
        finally:
            self.unit, self.uid = saved

    def lines(self, argv):
        if self.broken:
            raise jobs.WitnessUnreadable("journalctl exited 1: Failed to open journal")
        want = dict(a.split("=", 1) for a in argv if "=" in a and not a.startswith("-"))
        for r in self.stored:
            if all(r.get(k) == v for k, v in want.items()):
                yield json.dumps({k: r[k] for k in ("MESSAGE", "_SYSTEMD_UNIT", "_UID", "_COMM")}) + "\n"


class Witness(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        conf = t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nrepo_dir = "{t}/repo"\n'
                        'domain = "x.test"\n')
        self.ctx = pctl.Ctx(conf)
        self.ctx.env_dir("shop", "production").mkdir(parents=True, exist_ok=True)
        self.journal = FakeJournal()
        self.saved, jobs.WITNESS = jobs.WITNESS, self.journal
        gone = mock.patch.object(pctl, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", ""))    # no such container
        gone.start()
        self.addCleanup(gone.stop)
        self.ledger = jobs.ledger_path(self.ctx, "shop", "production")
        self.n = 0

    def tearDown(self):
        jobs.WITNESS = self.saved
        self.tmp.cleanup()

    def mark(self, phase, rid=RID, **kv):
        self.n += 1                                        # distinct timestamps, as real transitions have
        saved = pctl.iso
        pctl.iso = lambda *a: f"2026-12-15T01:{self.n:02d}:00Z"
        try:
            jobs.step_mark(pctl, self.ctx, "shop", "production", rid, phase, **kv)
        finally:
            pctl.iso = saved

    def decide(self, history=()):
        return jobs.step_decision(pctl, self.ctx, "shop", "production", RID, list(history))

    def finished_run(self):
        self.mark("started", run="r1", container="paas-release-shop-production-r1")
        self.mark("done", exit=0, run="r1")

    def forge(self, phase, unit, uid, **kv):
        """Someone sends the journal a record with every field pctl's would have (R10-4)."""
        self.n += 1
        rec = {"ts": f"2026-12-15T01:{self.n:02d}:00Z", "at": 10 ** 19 + self.n, "release": RID, "phase": phase, **kv}
        self.journal.forge(jobs.witness_scope(self.ctx), "shop", "production", rec, unit, uid)

    def file_only(self, phase, **kv):
        """A transition written by 0.22.0 (before the witnesses): the ledger file only."""
        self.n += 1
        pctl.append_jsonl(self.ledger, {"ts": f"2026-12-15T01:{self.n:02d}:00Z", "release": RID, "phase": phase, **kv})

    # what a broker taken over could do to the file, after the command finished
    def test_ledger_and_history_deleted_after_done(self):
        self.finished_run()
        self.ledger.unlink()                                 # on 0.22.0: "run", "first run"
        d, why = self.decide(history=[])
        self.assertEqual(d, "skip", why)
        self.assertIn("recorded as finished by root's mirror", why)

    def test_last_line_rewritten_to_failed(self):
        self.finished_run()
        lines = self.ledger.read_text().splitlines()
        last = json.loads(lines[-1])
        lines[-1] = json.dumps({**last, "phase": "failed", "exit": 1})
        self.ledger.write_text("\n".join(lines) + "\n")      # on 0.22.0: "run", "its last run failed"
        self.assertEqual(self.decide()[0], "skip")

    def test_line_appended_asking_for_a_rerun(self):
        self.finished_run()
        with self.ledger.open("a") as f:
            f.write(json.dumps({"ts": "2026-12-15T02:00:00Z", "release": RID, "phase": "resolved-rerun", "by": "x"}) + "\n")
        self.assertEqual(self.decide()[0], "skip")

    def test_rerun_forged_in_file_and_journal_after_done_is_still_skipped(self):
        """The broker can send to journald too (as its own unit): a record after "done" never turns into a run."""
        self.finished_run()
        with self.ledger.open("a") as f:
            f.write(json.dumps({"ts": "2026-12-15T02:00:00Z", "release": RID, "phase": "resolved-rerun", "by": "x"}) + "\n")
        self.forge("resolved-rerun", "paas-console-broker.service", "0", by="forged")
        d, why = self.decide()
        self.assertEqual(d, "skip", why)
        with self.assertRaisesRegex(jobs.JobError, "finished"):
            jobs.resolve_step(pctl, self.ctx, "shop", "production", RID, "rerun", "alice")

    def test_journal_filled_until_it_rotated_keeps_the_mirror(self):
        self.finished_run()
        self.journal.stored.clear()                          # a broker flooding journald until it drops old files
        self.ledger.unlink()
        self.assertEqual(self.decide()[0], "skip")

    def test_cut_off_run_with_the_ledger_deleted_is_held(self):
        self.mark("started", run="r1", container="paas-release-shop-production-r1")
        self.ledger.unlink()                                 # on 0.22.0: "run", "first run" (it may have half run)
        d, why = self.decide()
        self.assertEqual(d, "hold")
        self.assertIn("started on 2026-12-15T01:01:00Z", why)
        self.assertIn("--release " + RID[:12], why)

    def test_the_broker_writes_no_transition(self):
        """Bridge's changes run as root units (rootcall.py): inside the broker the ledger is not written at all."""
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}):
            for phase in ("started", "done", "failed", "resolved-rerun"):
                with self.assertRaisesRegex(jobs.JobError, "not written from inside the broker"):
                    self.mark(phase, run="r1", container="c")
        self.assertFalse(self.ledger.exists())
        self.assertEqual(self.journal.stored, [])

    def test_a_done_sent_by_anyone_but_root_outside_the_broker_is_no_witness(self):
        """R10-4: any local process can send to journald. A "done" for a run that failed, sent with every field
        pctl's has, by the console's front, a parser sandbox (nobody), the build user or the broker, skipped the
        release command on the first version of the witnesses."""
        self.mark("started", run="r1", container="c")
        self.mark("failed", exit=1, run="r1")
        real_isdir = os.path.isdir
        booted = mock.patch("os.path.isdir", lambda d: True if d == "/run/systemd/system" else real_isdir(d))
        with booted:                                  # a systemd host: a record without a unit is not trusted either
            for unit, uid in (("paas-console.service", "998"), ("run-u7.service", "65534"),
                              ("paas-build.service", "997"), ("paas-console-broker.service", "0"), (None, "0")):
                self.forge("done", unit, uid, exit=0, run="r1")
                self.assertEqual(self.decide(), ("run", "its last run failed"), (unit, uid))
        self.assertTrue(jobs.trusted_sender({"uid": "0", "systemd_unit": "paas-reconcile.service"}))
        self.assertTrue(jobs.trusted_sender({"uid": 0, "systemd_unit": "session-4.scope"}))       # sudo pctl
        self.assertTrue(jobs.trusted_sender({"uid": "0", "systemd_unit": "paas-bridge-rollback-0a1b2c3d.service"}))
        self.assertFalse(jobs.trusted_sender({"uid": "0", "systemd_unit": "paas-console-broker.service"}))
        self.assertFalse(jobs.trusted_sender({"uid": "65534", "systemd_unit": "paas-reconcile.service"}))
        self.assertFalse(jobs.trusted_sender({}))

    def test_running_start_known_only_to_the_witnesses_cannot_be_resolved(self):
        """Found by tools/model/ledger_model.py on the first version of the witnesses (R10-3): pctl died while the
        command ran on, the broker deleted the ledger, and a person's "rerun" was accepted while it still ran; it
        then finished, and the next deploy ran it a second time."""
        cname = "paas-release-shop-production-r1"
        self.mark("started", run="r1", container=cname)
        self.ledger.unlink()
        state = {"Running": True, "ExitCode": 0, "OOMKilled": False}

        def docker(cmd, check=True, **kw):
            import subprocess
            ok = cmd[:2] == ["docker", "inspect"] and cmd[-1] == cname and state is not None
            if cmd[:3] == ["docker", "rm", "-f"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 0 if ok else 1, json.dumps(state) if ok else "", "")
        with mock.patch.object(pctl, "run", docker):
            d, why = self.decide()
            self.assertEqual(d, "hold")
            self.assertIn("still running", why)
            with self.assertRaisesRegex(jobs.JobError, "still running"):
                jobs.resolve_step(pctl, self.ctx, "shop", "production", RID, "rerun", "alice")
            state["Running"] = False                         # it finished on its own: exit 0
            d, why = self.decide()
            self.assertEqual(d, "skip", why)                  # settled from its container, into all three copies
        last = json.loads(self.ledger.read_text().splitlines()[-1])
        self.assertEqual((last["phase"], last["exit"]), ("done", 0))
        self.assertEqual(json.loads(self.journal.stored[-1]["MESSAGE"])["phase"], "done")

    def test_unreadable_witnesses_hold(self):
        self.finished_run()
        self.journal.broken = True
        d, why = self.decide()
        self.assertEqual(d, "hold")
        self.assertIn("journalctl exited 1", why)
        self.journal.broken = False
        m = jobs.mirror_path(self.ctx, "shop", "production")
        m.unlink()
        m.mkdir()                                            # not a regular file: not "no record"
        d, why = self.decide()
        self.assertEqual(d, "hold")
        self.assertIn("mirror", why)

    # the witnesses never make a command run, and change nothing where they agree or are absent
    def test_agreeing_records_decide_as_before(self):
        self.assertEqual(self.decide(), ("run", "first run"))
        self.mark("started", run="r1", container="c")
        self.mark("failed", exit=2, run="r1")
        self.assertEqual(self.decide(), ("run", "its last run failed"))
        self.mark("started", run="r2", container="c")
        self.mark("done", exit=0, run="r2")
        d, why = self.decide()
        self.assertEqual(d, "skip")
        self.assertNotIn("recorded as finished by", why)

    def test_no_witness_is_the_file_alone(self):
        self.journal.up = False
        self.file_only("started", run="r1", container="c")
        self.file_only("done", exit=0, run="r1")
        self.assertEqual(len(self.journal.stored), 0)
        self.assertFalse(jobs.mirror_dir(self.ctx).exists())
        self.ledger.unlink()
        self.assertEqual(self.decide(), ("run", "first run"))   # nothing was ever witnessed here: as before

    def test_records_from_before_the_witnesses_are_the_files(self):
        self.file_only("started", run="r1", container="c")
        self.file_only("failed", exit=1, run="r1")              # written by 0.22.0: in the file only
        self.assertEqual(self.decide(), ("run", "its last run failed"))

    def test_other_releases_and_installations_are_not_mixed_in(self):
        self.mark("started", rid=OTHER, run="r9", container="c")
        self.mark("done", rid=OTHER, exit=0, run="r9")
        self.assertEqual(self.decide(), ("run", "first run"))
        self.finished_run()
        for r in self.journal.stored:                     # the same records seen from another state directory
            r["PAAS_STATE"] = "0" * 16
        jobs.mirror_path(self.ctx, "shop", "production").unlink()
        self.ledger.unlink()
        self.assertEqual(self.decide(), ("run", "first run"))

    def test_lost_write_holds_and_a_person_resolves_it(self):
        self.journal.drop = {"done"}
        with mock.patch.object(jobs, "mirror_append", side_effect=[None, OSError("disk full")]):
            self.finished_run()                           # the witnesses saw "started" only
        d, why = self.decide()
        self.assertEqual(d, "hold")
        self.assertIn("a write was lost", why)
        self.journal.drop = set()
        self.assertEqual(jobs.resolve_step(pctl, self.ctx, "shop", "production", RID, "done", "alice"), RID)
        d, why = self.decide()
        self.assertEqual(d, "skip", why)
        last = json.loads(self.ledger.read_text().splitlines()[-1])
        self.assertEqual((last["phase"], last["by"]), ("resolved-done", "alice"))
        self.assertIn("disagreed", last["witness"])

    def test_a_start_root_cannot_witness_does_not_happen(self):
        with mock.patch.object(jobs, "mirror_append", side_effect=OSError("No space left on device")):
            with self.assertRaisesRegex(jobs.JobError, "it is not run"):
                self.mark("started", run="r1", container="c")
        self.assertFalse(self.ledger.exists())
        self.assertEqual(self.journal.stored, [])

    def test_witnesses_get_the_redacted_record_first(self):
        order = []
        real_send, real_append, real_mirror = self.journal.send, pctl.append_jsonl, jobs.mirror_append
        self.journal.send = lambda *a: order.append("journal") or real_send(*a)
        with mock.patch.object(pctl, "append_jsonl", lambda *a: order.append("file") or real_append(*a)), \
                mock.patch.object(jobs, "mirror_append", lambda *a: order.append("mirror") or real_mirror(*a)):
            self.mark("failed", exit=1, output="token ghp_" + "a" * 36)
        self.assertEqual(order, ["mirror", "journal", "file"])
        msg = json.loads(self.journal.stored[-1]["MESSAGE"])
        self.assertEqual(msg["phase"], "failed")
        self.assertNotIn("ghp_", msg["output"])               # redacted as the file's line is
        self.assertNotIn("ghp_", self.ledger.read_text())
        self.assertNotIn("ghp_", jobs.mirror_path(self.ctx, "shop", "production").read_text())
        self.assertEqual(self.journal.stored[-1]["PAAS_LEDGER"], "shop/production")
        self.assertEqual(self.journal.stored[-1]["PAAS_RELEASE"], RID)
        self.assertEqual(self.journal.stored[-1]["PAAS_MIRRORED"], "1")

    def test_mirror_is_root_only_and_outside_the_brokers_paths(self):
        self.finished_run()
        d = jobs.mirror_dir(self.ctx)
        self.assertEqual(oct(d.stat().st_mode & 0o777), "0o700")
        self.assertEqual(oct(jobs.mirror_path(self.ctx, "shop", "production").stat().st_mode & 0o777), "0o600")
        prod = type("C", (), {"state": Path("/var/lib/paas"), "p": {}})()
        self.assertEqual(jobs.mirror_dir(prod), Path("/var/lib/paas-ledger"))
        for unit in ("paas-console-broker.service", "paas-docker-guard.service"):
            text = (ROOT / "host" / "systemd" / unit).read_text()
            self.assertIn("ProtectSystem=strict", text)
            rw = [w.lstrip("-") for line in re.findall(r"^ReadWritePaths=(.*)$", text, re.M) for w in line.split()]
            self.assertTrue(rw)
            for path in rw:
                self.assertFalse("/var/lib/paas-ledger".startswith(path.rstrip("/") + "/") or
                                 path.rstrip("/") == "/var/lib/paas-ledger" or path.startswith("/var/lib/paas-ledger"),
                                 (unit, path))

    def test_argv_matches_on_the_release(self):
        argv = jobs.JournalWitness().argv(jobs.witness_scope(self.ctx), "shop", "production", RID)
        self.assertIn("SYSLOG_IDENTIFIER=paas-ledger", argv)
        self.assertIn("PAAS_STATE=" + jobs.witness_scope(self.ctx), argv)
        self.assertIn("PAAS_LEDGER=shop/production", argv)
        self.assertIn(f"PAAS_RELEASE={RID}", argv)
        self.assertNotIn("-n", argv)          # every record of the release: a flood cannot push "done" out of view


if __name__ == "__main__":
    unittest.main()
