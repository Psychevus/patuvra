"""A request an agent prepared is checked again by root before root does it (0.24, P0 trust boundary).

MCP and Ask Bridge write the request in the broker's state tree; a person confirms it in Bridge and root's unit
(`pctl --json bridge confirm ID`) runs it. On 68261d5 root ran whatever the record said: app and environment names
that were never validated (rollback builds paths from them), any `to`, a KeyError traceback for a missing key, and a
record dated in the future that never expired.
"""
import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)

AID = "0123456789"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        conf = Path(t) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nrepo_dir = "{t}/repo"\n'
                        f'memory_budget = "1g"\ndomain = "poc.test"\n')
        (Path(t) / "state" / "actions").mkdir(parents=True)
        self.env = mock.patch.dict(os.environ, {"PAAS_CONFIG": str(conf)})
        self.env.start()
        self.ctx = pctl.Ctx(conf)
        self.ran = []
        self.rb = mock.patch.object(pctl, "rollback", lambda ctx, app, env, to=None, reason="", **k:
                                    self.ran.append((app, env, to, reason)) or "f" * 64)
        self.rb.start()

    def tearDown(self):
        self.rb.stop()
        self.env.stop()
        self.tmp.cleanup()

    def plant(self, **over):
        rec = {"id": AID, "kind": "rollback", "app": "shop", "env": "production", "to": None,
               "by": "mcp:deploy", "ts": time.time()}
        rec.update(over)
        rec = {k: v for k, v in rec.items() if v is not ...}
        (self.ctx.state / "actions" / f"{AID}.json").write_text(json.dumps(rec))

    def refused(self, **over):
        self.plant(**over)
        with self.assertRaises(pctl.PctlError):
            pctl.confirm_action(self.ctx, AID)
        self.assertEqual(self.ran, [], over)
        self.assertFalse((self.ctx.state / "actions" / f"{AID}.json").exists(), "a refused request is used up")


class Confirm(Base):
    def test_a_well_formed_request_runs(self):
        self.plant(to="ab" * 32)
        out = pctl.confirm_action(self.ctx, AID)
        self.assertEqual(out, {"result": "f" * 64})
        self.assertEqual(self.ran, [("shop", "production", "ab" * 32, "confirmed:mcp:deploy")])

    def test_FIX_names_are_checked_again(self):
        for over in ({"app": "../../etc"}, {"env": "production/../../x"}, {"app": ["shop"]}, {"env": None}):
            with self.subTest(over=over):
                self.refused(**over)

    def test_FIX_the_release_must_be_an_id(self):
        self.refused(to="../../../../root/x")
        self.refused(to=7)

    def test_FIX_a_record_dated_in_the_future_is_refused(self):
        self.refused(ts=time.time() + 10 * 365 * 86400)

    def test_FIX_a_missing_or_odd_field_is_refused_not_a_traceback(self):
        for over in ({"ts": ...}, {"kind": ...}, {"by": ...}, {"ts": "now"}, {"ts": True}, {"kind": "deploy"},
                     {"id": "9999999999"}, {"by": "x" * 400}):
            with self.subTest(over=over):
                self.refused(**over)

    def test_an_old_request_has_expired(self):
        self.refused(ts=time.time() - pctl.ACTION_TTL - 5)


class RootActionAudit(Base):
    """Every root action leaves one record naming who the broker says asked and the unit that ran it."""

    def events(self):
        f = self.ctx.state / "events.jsonl"
        return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []

    def test_FIX_each_root_action_is_recorded_with_what_the_broker_asserted(self):
        import rootcall
        self.plant()
        with mock.patch.dict(os.environ, {"INVOCATION_ID": "c0ffee" * 5}):
            out = rootcall.execute(pctl, self.ctx, "confirm", [AID], "console:0a1b2c3d", {})
        self.assertTrue(out["ok"])
        recs = [e for e in self.events() if e["event"] == "bridge.root_action"]
        self.assertEqual(len(recs), 1)
        r = recs[0]
        self.assertEqual((r["action"], r["words"], r["asserted_by"], r["unit"], r["ok"]),
                         ("confirm", [AID], "console:0a1b2c3d", "c0ffee" * 5, True))

    def test_FIX_a_refused_root_action_is_recorded_too(self):
        import rootcall
        self.plant(app="../x")
        out = rootcall.execute(pctl, self.ctx, "confirm", [AID], "console:0a1b2c3d", {})
        self.assertFalse(out["ok"])
        r = [e for e in self.events() if e["event"] == "bridge.root_action"][-1]
        self.assertFalse(r["ok"])
        self.assertIn("invalid app name", r["error"])


if __name__ == "__main__":
    unittest.main()
