"""What release gate 0.23.0 r2 found on its installed server, where the broker's own user meets root's other trees.

* R11-24 (high, availability): Bridge's deployments page answered 500 on every installed server. autodeploy.status
  asked whether root's feed for the image intake exists (/var/lib/paas-intake-feed/apps.json, root:paas-intake 2750):
  pathlib raises PermissionError there for any other user. The broker now reads root's record of the intake (written
  by every autodeploy run: whether the feed is published, each intake app's last upload without its token), never
  the intake's own files.
* R11-25 (low): Bridge listed every ready-made app it had fetched as "not fetched": the registry answers root and the
  intake only (the registry fence, R3-3). The broker now reads root's record of its verified fetch.
* R11-26 (low): the setup guide said parts of a standalone server's desired state were missing that were there: the
  broker could not open root's own state repository (/srv/git/state.git, 0700). It now has a read entry there and a
  traverse one on /srv/git, as on the state repository root clones from it (R11-20); git names it safe.
* The crypto posture's tunnel line ran `pgrep -a`, which resolves every process's terminal through /proc/PID/fd: the
  broker's own user is refused that for root's (harmless; the kernel's refusals are what the e2e test lists).

The parts that need a real other user (setpriv) run as root with the group paas-broker and POSIX ACLs; otherwise they
are skipped. tests/realistic/broker_user_e2e.py drives every Bridge page on scratch copies of these trees.
"""
import contextlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from test_installed_layout import ROOT, Installed, as_broker, ba, pctl  # noqa: F401
import autodeploy as ad  # noqa: E402
import catalog  # noqa: E402
import cryptoposture  # noqa: E402
import standalone  # noqa: E402

BROKER = {"PAAS_SANDBOXED": "1"}


class Ctx:
    def __init__(self, state: Path, feed: Path, intake: Path):
        self.state = state
        self.p = {"intake_feed_dir": str(feed), "intake_state_dir": str(intake), "build_dir": str(state.parent / "builds")}


class Deployments(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, self.t, True)
        self.feed, self.intake = self.t / "feed", self.t / "intake"
        self.ctx = Ctx(self.t / "state", self.feed, self.intake)
        (self.t / "state" / "autodeploy").mkdir(parents=True)
        for p in (self.feed, self.intake / "records"):
            p.mkdir(parents=True)
        self.pc = mock.MagicMock()
        self.pc.read_json.side_effect = lambda f, d=None: json.loads(f.read_text()) if f.exists() else d
        self.pc.automation_paused.return_value = []

    def status(self, apps=()):
        with mock.patch.object(ad, "configs", return_value=list(apps)), \
                mock.patch.object(ad, "load_record", return_value={}), \
                mock.patch.object(ad, "audience", return_value=""):
            return ad.status(self.pc, self.ctx)

    def record(self, **kw):
        (self.t / "state" / "autodeploy" / "last_run.json").write_text(json.dumps({"ts": "2026-12-16T00:00:00Z", **kw}))

    def test_the_broker_reads_root_s_record_never_the_feed(self):
        self.record(intake_ready=True, uploads={"shop": {"sha": "c" * 40, "at": "now"}})
        os.chmod(self.feed, 0)                         # as the broker's user meets it: not even a stat
        self.addCleanup(os.chmod, self.feed, 0o755)
        app = ("shop", {"source": "intake", "github": "acme/shop", "branch": "main"})
        real = {n: getattr(Path, n) for n in ("exists", "is_file", "stat")}

        def refused(name):
            def f(path, *a, **k):
                if self.feed == path or self.feed in path.parents:
                    raise PermissionError(13, "Permission denied", str(path))
                return real[name](path, *a, **k)
            return f
        with mock.patch.dict(os.environ, BROKER), \
                mock.patch.object(Path, "exists", refused("exists")), mock.patch.object(Path, "is_file", refused("is_file")), \
                mock.patch.object(Path, "stat", refused("stat")), \
                mock.patch.object(ad, "_intake", side_effect=AssertionError("the intake's own records")):
            st = self.status([app])
        self.assertTrue(st["intake_ready"])
        self.assertEqual(st["apps"][0]["last_upload"]["sha"], "c" * 40)

    def test_root_reads_the_feed_itself(self):
        (self.feed / "apps.json").write_text("{}")
        self.assertTrue(self.status()["intake_ready"])
        (self.feed / "apps.json").unlink()
        self.record(intake_ready=True)
        self.assertFalse(self.status()["intake_ready"], "root believes the files, not a record")

    def test_root_s_run_records_what_the_page_shows_without_the_token(self):
        (self.feed / "apps.json").write_text("{}")
        (self.intake / "records" / "shop.json").write_text(json.dumps(
            [{"sha": "c" * 40, "tree": "t", "at": "now", "token": "eyJ.secret.sig", "digest": "sha256:" + "d" * 64}]))
        facts = ad.intake_facts(self.ctx, [("shop", {"source": "intake"}), ("web", {"source": "ghcr"})])
        self.assertTrue(facts["intake_ready"])
        self.assertEqual(sorted(facts["uploads"]), ["shop"])
        self.assertNotIn("token", json.dumps(facts))
        self.assertEqual(facts["uploads"]["shop"]["sha"], "c" * 40)

    def test_every_run_writes_it(self):
        (self.feed / "apps.json").write_text("{}")
        self.pc.PctlError = ad.AutodeployError
        self.pc.iso.return_value = "2026-12-16T00:00:00Z"
        self.pc.open_lock.side_effect = lambda f: os.open(self.t / "lock", os.O_RDWR | os.O_CREAT)
        self.pc.write_atomic.side_effect = lambda f, text, *a, **k: Path(f).write_text(text)
        self.ctx.run = self.t
        with mock.patch.object(ad, "_sync"), mock.patch.object(ad, "configs", return_value=[]), \
                mock.patch.object(ad, "publish_apps"), mock.patch.object(ad, "take_retries", return_value=set()):
            ad.run(self.pc, self.ctx, dry_run=True)
            self.assertFalse((self.t / "state" / "autodeploy" / "last_run.json").exists())
            ad.run(self.pc, self.ctx)
        last = json.loads((self.t / "state" / "autodeploy" / "last_run.json").read_text())
        self.assertEqual((last["intake_ready"], last["uploads"]), (True, {}))


class Catalog(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, self.t, True)
        self.ctx = type("C", (), {"state": self.t})()
        self.e = next(iter(catalog.entries().values()))

    def save(self, **rec):
        catalog._save(self.ctx, self.e["id"], rec)

    def test_the_broker_reads_root_s_record_of_its_fetch(self):
        with mock.patch.dict(os.environ, BROKER), \
                mock.patch.object(catalog, "present", side_effect=AssertionError("the registry is fenced off")):
            self.assertFalse(catalog.here(self.ctx, self.e))
            self.save(state="ready", t=time.time(), digest=self.e["digest"], size=1)
            self.assertTrue(catalog.here(self.ctx, self.e))
            st = {a["id"]: a for a in catalog.status(self.ctx)["apps"]}[self.e["id"]]
            self.assertEqual((st["state"], st["image"]), ("ready", catalog.local_image(self.e)))
            self.save(state="ready", t=time.time(), digest="sha256:" + "0" * 64)
            self.assertFalse(catalog.here(self.ctx, self.e), "another digest than the pinned one")
            self.save(state="fetching", t=time.time(), digest=self.e["digest"])
            self.assertFalse(catalog.here(self.ctx, self.e))

    def test_root_asks_the_registry(self):
        self.save(state="ready", t=time.time(), digest=self.e["digest"])
        with mock.patch.object(catalog, "present", return_value=False) as p:
            self.assertFalse(catalog.here(self.ctx, self.e), "root believes the registry, not a record")
        p.assert_called_once()

    def test_bridge_s_fetch_button_too(self):
        src = (ROOT / "pctl" / "console.py").read_text()
        fetch = src[src.index("    def catalog_fetch(self"):src.index("    def settings(self")]
        self.assertIn("catalog.here(ctx, e)", fetch)
        self.assertNotIn("catalog.present(", fetch)


class Tunnel(unittest.TestCase):
    def test_no_pgrep(self):
        seen = []
        with mock.patch.object(cryptoposture, "_run", side_effect=lambda cmd, *a, **k: seen.append(cmd) or ""), \
                mock.patch.object(cryptoposture, "_process_named", return_value=False, create=True):
            item = cryptoposture.tunnel_item()
        self.assertEqual(item["class"], "inactive")
        self.assertFalse([c for c in seen if c and c[0] == "pgrep"], seen)

    def test_a_process_by_its_name(self):
        with tempfile.TemporaryDirectory() as t:
            for pid, comm in (("1", "systemd"), ("42", "cloudflared"), ("self", "x")):
                (Path(t) / pid).mkdir()
                (Path(t) / pid / "comm").write_text(comm + "\n")
            (Path(t) / "7").mkdir()                       # gone between the listing and the read
            self.assertTrue(cryptoposture._process_named("cloudflared", t))
            self.assertFalse(cryptoposture._process_named("cloudflare", t))


class StandaloneRepository(Installed):
    def setUp(self):
        super().setUp()
        self.srv = self.t / "srv-git"
        self.srv.mkdir(mode=0o700)
        self.repo = self.srv / "state.git"
        p = mock.patch.object(ba, "STANDALONE_REPO", self.repo, create=True)
        p.start()
        self.addCleanup(p.stop)
        os.umask(0o077)
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.repo)], check=True,
                       env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null"})
        subprocess.run(["git", "-C", str(self.work), "push", "-q", str(self.repo), "HEAD:main"], check=True,
                       env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null"}, capture_output=True)

    def test_the_plan_gives_read_on_it_and_traverse_above(self):
        plan = {p: (how, below) for p, how, below in ba.plan(self.ctx)}
        self.assertEqual(plan.get(self.srv), ("x", False))
        self.assertEqual(plan.get(self.repo), ("r", True))

    def test_the_broker_s_user_reads_its_branch(self):
        ba.apply(self.ctx, self.g)
        self.assertEqual([m for m in ba.check(self.ctx, self.g) if str(self.srv) in m["path"]], [])
        code = ("import subprocess, sys; r = subprocess.run(['git', '-c', 'safe.directory=' + sys.argv[1], '--git-dir', "
                "sys.argv[1], 'rev-parse', '--verify', '-q', 'refs/heads/main'], capture_output=True, text=True); "
                "sys.exit(0 if len(r.stdout.strip()) == 40 else 3)")
        self.assertTrue(as_broker(self.g, sys.executable, "-I", "-c", code, str(self.repo)))
        self.assertFalse(as_broker(self.g, "touch", str(self.repo / "x")), "read only")

    def test_facts_name_it_safe_in_the_broker(self):
        seen = []
        p = mock.MagicMock()
        p.run.side_effect = lambda argv, **k: seen.append(argv) or subprocess.CompletedProcess(argv, 1, "", "")
        p.gitops_status.return_value = {"signers": []}
        with mock.patch.dict(os.environ, BROKER), contextlib.suppress(Exception):
            standalone.facts(p, self.ctx, self.t / "platform.toml", self.repo, self.t / "nokey")
        git = [a for a in seen if a[0] == "git"]
        self.assertTrue(git and f"safe.directory={self.repo}" in git[0], seen)

    def test_root_gives_the_entries_when_it_makes_it(self):
        src = (ROOT / "pctl" / "standalone.py").read_text()
        ap = src[src.index("def apply(pctl, ctx"):src.index("def broker_entries")]
        self.assertIn('if "repo" in done:\n        broker_entries(ctx)', ap)
        self.assertIn("standalone.broker_entries(ctx)", (ROOT / "pctl" / "standby.py").read_text())


if __name__ == "__main__":
    unittest.main()
