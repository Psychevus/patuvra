"""Root reads the broker's trees without following a link (R11-12).

Up to 0.23 root read its state files by name. A link the console broker left at one made root read the link's
target, a file the broker itself cannot read, and where root writes what it read back, put it in the state tree for
the broker: the autodeploy timer merges an app's record into the record it writes after an error, so
state/autodeploy/<app>.json -> /etc/paas/docker/config.json (the registry token, hidden from the broker's unit) had
the token copied into state/autodeploy/<app>.json within a minute. Once the broker is not root (A-BROKER-UID step
3b) the same link would reach every file root can read. Reads below the registered trees now refuse a link
(safefs.open_read: pctl.read_json, read_text and everything built on safefs.read_bounded).

These run against older trees too (release/evidence/apex3/root_reads-*.txt): only names those trees have are used.
"""
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402

TOKEN = "Z2hjci1yZWFkOmdocF9zZWNyZXQ="           # what the hidden file holds


class Planted(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="paas-r1112-"))
        self.state, self.run_dir = self.tmp / "state", self.tmp / "run"
        for d in (self.state / "autodeploy", self.run_dir):
            d.mkdir(parents=True)
        self.hidden = self.tmp / "etc-paas-docker" / "config.json"      # stands for /etc/paas/docker/config.json
        self.hidden.parent.mkdir()
        self.hidden.write_text(json.dumps({"auths": {"ghcr.io": {"auth": TOKEN}}}))
        os.chmod(self.hidden, 0o600)
        trees = {self.state, self.run_dir}
        pctl._UNTRUSTED_TREES.update(trees)                 # as Ctx registers them outside the broker
        self.addCleanup(pctl._UNTRUSTED_TREES.difference_update, trees)
        self.ctx = SimpleNamespace(state=self.state, run=self.run_dir, actor="test", event=lambda *a, **k: None,
                                   p={"build_dir": str(self.tmp / "builds")})

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def leaked(self) -> list[str]:
        return [str(f.relative_to(self.tmp)) for f in self.state.rglob("*")
                if f.is_file() and not f.is_symlink() and TOKEN in f.read_text(errors="replace")]

    def test_the_autodeploy_timer_does_not_copy_a_linked_file_into_the_state_tree(self):
        import autodeploy
        os.symlink(self.hidden, self.state / "autodeploy" / "web.json")
        cfg = {"branch": "main", "envs": ["production"], "github": "owner/web", "image": "ghcr.io/owner/web"}
        failing = mock.Mock(side_effect=autodeploy.AutodeployError("the registry answered 401"))
        with mock.patch.object(autodeploy, "_sync", return_value=""), \
                mock.patch.object(autodeploy, "configs", return_value=[("web", cfg)]), \
                mock.patch.object(autodeploy, "publish_apps", return_value=None), \
                mock.patch.object(autodeploy, "check_app", failing):
            try:
                autodeploy.run(pctl, self.ctx)
            except Exception:                         # noqa: BLE001 - refusing is fine; copying the file is not
                pass
        self.assertTrue(failing.called, "the run never reached the app")
        self.assertEqual(self.leaked(), [], "root copied the link's target into the state tree")

    def test_read_json_refuses_a_link_at_the_file(self):
        os.symlink(self.hidden, self.state / "active.json")
        self.assertNotIn(TOKEN, json.dumps(pctl.read_json(self.state / "active.json", {})))

    def test_read_json_refuses_a_link_above_the_file(self):
        os.symlink(self.hidden.parent, self.state / "apps")
        self.assertNotIn(TOKEN, json.dumps(pctl.read_json(self.state / "apps" / "config.json", {})))

    def test_read_text_refuses_a_link(self):
        os.symlink(self.hidden, self.state / "last_commit")
        self.assertNotIn(TOKEN, str(pctl.read_text(self.state / "last_commit")))

    def test_outside_the_trees_a_link_is_read_as_before(self):
        os.symlink(self.hidden, self.tmp / "elsewhere.json")
        self.assertIn(TOKEN, json.dumps(pctl.read_json(self.tmp / "elsewhere.json", {})))


if __name__ == "__main__":
    unittest.main()
