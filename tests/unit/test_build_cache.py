"""The build caches of all apps together (LEAD-7, O-BUILDCACHE): what goes, in which order, and that nothing else does.
`choose` is pure; the rest runs on a build tree in a temporary folder, with cache files that really take disk space and
a stand-in for the docker client."""
import json
import os
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import buildcache as bc  # noqa: E402
import builder as bd  # noqa: E402
import pctl  # noqa: E402

DAY, GB, NOW = 86400, 10 ** 9, 1_800_000_000


class PctlError(Exception):
    pass


def cache(app, gb, days):
    return {"app": app, "kind": "disk", "name": f"/c/{app}.qcow2", "bytes": int(gb * GB), "used": NOW - days * DAY}


def picked(rows, **kw):
    kw = {"apps": {r["app"] for r in rows}, "cap": 40 * GB, "now": NOW, "free": 500 * GB, "want_free": 50 * GB, **kw}
    return [(c["app"], c["rule"]) for c in bc.choose(rows, **kw)]


class Choose(unittest.TestCase):
    def test_ten_apps_with_full_caches_stay_under_the_total(self):
        rows = [cache(f"app{i}", 12, i) for i in range(10)]
        gone = {a for a, _ in picked(rows)}
        self.assertLessEqual(sum(r["bytes"] for r in rows if r["app"] not in gone), 40 * GB)
        self.assertEqual({r["app"] for r in rows} - gone, {"app0", "app1", "app2"})      # the ones built last stay

    def test_nothing_goes_while_every_limit_is_kept(self):
        self.assertEqual(picked([cache("a", 12, 0), cache("b", 12, 29), cache("c", 12, 3)]), [])

    def test_an_app_that_is_gone_or_not_built_for_a_month(self):
        rows = [cache("a", 1, 0), cache("b", 1, 31), cache("c", 1, 0)]
        self.assertEqual(picked(rows, apps={"a", "b"}), [("b", "unused"), ("c", "gone")])
        self.assertEqual(picked(rows, apps={"a", "b"}, max_days=0), [("c", "gone")])     # 0 turns the age rule off

    def test_apps_that_could_not_be_read_are_not_gone(self):
        self.assertEqual(picked([cache("a", 1, 0)], apps=None), [])

    def test_a_disk_that_fills_takes_the_oldest_first_and_only_as_many_as_it_needs(self):
        rows = [cache("a", 5, 0), cache("b", 5, 2), cache("c", 5, 1)]
        self.assertEqual(picked(rows, free=46 * GB), [("b", "disk")])
        self.assertEqual(picked(rows, free=44 * GB), [("b", "disk"), ("c", "disk")])
        self.assertEqual(len(picked(rows, free=0)), 3)

    def test_what_the_first_rules_free_counts_for_the_disk(self):
        self.assertEqual(picked([cache("old", 10, 60), cache("a", 5, 0)], free=45 * GB), [("old", "unused")])

    def test_the_total_and_what_one_app_keeps(self):
        self.assertEqual(bc.cap({}, 40 * GB), 8 * GB)
        self.assertEqual(bc.cap({}, 1000 * GB), 40 * GB)
        self.assertEqual(bc.cap({"build_cache_total_gb": 100}, 40 * GB), 100 * GB)
        self.assertEqual(bc.cap({"build_cache_total_gb": "lots"}, 1000 * GB), 40 * GB)
        self.assertEqual(bc.keep_bytes({}, 1000 * GB, 12), 12 * GB)
        self.assertEqual(bc.keep_bytes({}, 40 * GB, 12), 6 * GB)            # the newest cache has room under the total
        self.assertEqual(bc.keep_bytes({"build_cache_total_gb": 1}, 40 * GB, 12), 1 * GB)


class OnDisk(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name) / "build"
        for d in ("cache", "records", "queue", "logs"):
            (self.root / d).mkdir(parents=True)
        self.events = []
        self.ctx = types.SimpleNamespace(p={"build_dir": str(self.root)}, repo=Path(t.name) / "repo",
                                         state=Path(t.name) / "state",
                                         event=lambda kind, **k: self.events.append((kind, k)))
        self.apps = ["shop", "blog"]
        self.ctx.state.mkdir()
        self.pctl = types.SimpleNamespace(PctlError=PctlError, list_apps=lambda repo: self.apps, read_json=pctl.read_json, write_atomic=pctl.write_atomic)
        self.du = types.SimpleNamespace(total=100 * GB, free=60 * GB, used=40 * GB)
        p = mock.patch.object(bd.shutil, "disk_usage", lambda path: self.du)
        p.start()
        self.addCleanup(p.stop)

    def disk(self, app, mb=1, days=0.0, built=None):
        f = self.root / "cache" / f"{app}.qcow2"
        f.write_bytes(os.urandom(mb << 20))
        t = time.time() - days * DAY
        os.utime(f, (t, t))
        if built is not None:
            (self.root / "records" / f"{app}.json").write_text(json.dumps([{"id": "x", "t": time.time() - built * DAY}]))
        return f

    def test_the_cache_of_an_app_that_was_deleted_goes_and_the_event_says_so(self):
        keep, gone = self.disk("shop"), self.disk("old")
        (self.root / "cache" / "notes.txt").write_text("not a cache")
        r = bd.cache_enforce(self.pctl, self.ctx)
        self.assertEqual([c["app"] for c in r["removed"]], ["old"])
        self.assertGreaterEqual(r["freed_bytes"], 1 << 20)
        self.assertTrue(keep.exists() and not gone.exists() and (self.root / "cache" / "notes.txt").exists())
        self.assertEqual(self.events[0][0], "build.cache_removed")
        self.assertIn("no longer", self.events[0][1]["reason"])
        self.assertEqual(bd.cache_enforce(self.pctl, self.ctx)["removed"], [])               # and nothing is left to do

    def test_the_last_build_counts_not_only_the_file(self):
        self.disk("shop", days=50, built=2)
        self.disk("blog", days=50, built=45)
        self.assertEqual([(c["app"], c["rule"]) for c in bd.cache_plan(self.pctl, self.ctx)["remove"]],
                         [("blog", "unused")])

    def test_a_state_repository_that_cannot_be_read_takes_nothing_and_is_said(self):
        f = self.disk("shop")

        def broken(repo):
            raise PctlError("the state repository is not whole")
        self.pctl.list_apps = broken
        r = bd.cache_enforce(self.pctl, self.ctx)
        self.assertEqual(r["removed"], [])
        self.assertIn("none counts as gone", r["unread"][0])
        self.assertTrue(f.exists())

    def test_a_cache_in_use_stays(self):
        f = self.disk("old")
        with bd.worker_lock(bd.Paths(self.ctx), wait=False) as got:
            self.assertTrue(got)
            self.assertEqual(bd.cache_enforce(self.pctl, self.ctx)["skipped"], "a build is running")
        self.assertTrue(f.exists())

    def test_a_link_in_the_cache_folder_loses_only_itself(self):
        out = self.root / "elsewhere.qcow2"
        out.write_bytes(b"x")
        (self.root / "cache" / "old.qcow2").symlink_to(out)
        bd.cache_enforce(self.pctl, self.ctx)
        self.assertTrue(out.exists())
        self.assertFalse((self.root / "cache" / "old.qcow2").is_symlink())

    def test_volumes_of_container_builds_and_one_docker_refuses_to_remove(self):
        self.ctx.p["build_isolation"] = "container"
        mp = self.root / "vol"
        mp.mkdir()
        (mp / "layer").write_bytes(os.urandom(1 << 20))
        asked = []

        def run(argv, **kw):
            asked.append(argv)
            if argv[:3] == ["docker", "volume", "ls"]:
                return subprocess.CompletedProcess(argv, 0, "paas-build-cache-shop\npaas-build-cache-old\nother\n", "")
            if argv[:3] == ["docker", "volume", "inspect"]:
                return subprocess.CompletedProcess(argv, 0, json.dumps(
                    [{"Name": n, "Mountpoint": str(mp), "CreatedAt": "2026-12-20T10:00:00Z"} for n in argv[3:]]), "")
            if argv[:3] == ["docker", "volume", "rm"]:
                return subprocess.CompletedProcess(argv, 1, "", "volume is in use")
            return subprocess.run(argv, capture_output=True, text=True)
        with mock.patch.object(bd, "_run", run):
            r = bd.cache_enforce(self.pctl, self.ctx, now=1_798_000_000)
        self.assertEqual([(c["app"], c["error"]) for c in r["failed"]], [("old", "volume is in use")])
        self.assertEqual([a for a in asked if a[:3] == ["docker", "volume", "rm"]],
                         [["docker", "volume", "rm", "paas-build-cache-old"]])
        self.assertEqual(self.events[-1][0], "build.cache_not_removed")

    def test_docker_that_does_not_answer_is_said(self):
        self.ctx.p["build_isolation"] = "container"
        with mock.patch.object(bd, "_run", side_effect=bd.BuildError("no daemon")):
            self.assertIn("could not be read", bd.cache_plan(self.pctl, self.ctx)["unread"][0])

    def test_the_words_for_a_person(self):
        self.disk("shop")
        self.disk("old")
        text = bc.human(bd.cache_plan(self.pctl, self.ctx))
        self.assertIn("of at most 20 GB", text)
        self.assertRegex(text, r"old .*goes: the app is no longer")
        self.assertNotRegex(text, r"shop .*goes")
        self.assertIn("pctl build cache --apply", text)


class AroundABuild(OnDisk):
    def work(self, build):
        P = bd.Paths(self.ctx)
        (self.root / "base.qcow2").write_bytes(b"base")
        (self.root / "base.json").write_text(json.dumps({"t": time.time()}))
        (self.root / "queue" / "shop.json").write_text(json.dumps({"app": "shop", "commit": "c" * 40, "t": 1}))
        with mock.patch.object(bd, "build", build), mock.patch.object(bd, "stop"), \
                mock.patch.object(bd, "mem_available_mb", return_value=64000), \
                mock.patch.object(bd.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")):
            return bd.work(self.pctl, self.ctx), P

    def test_the_limits_are_applied_after_a_build(self):
        self.ctx.p["build_cache_total_gb"] = 0.0015

        def build(pctl, ctx, job, log_print=None, away=None):
            self.disk("shop")
            return {"state": "ok", "sha": job["commit"]}
        old = self.disk("blog", days=2)
        out, P = self.work(build)
        self.assertEqual(len(out["built"]), 1)
        self.assertFalse(old.exists())
        self.assertTrue((self.root / "cache" / "shop.qcow2").exists())             # the app just built keeps its own

    def test_a_build_waits_when_the_disk_has_no_room_and_the_caches_go_first(self):
        old, self.du.free = self.disk("blog", days=2), 2 * GB
        out, P = self.work(lambda *a, **k: self.fail("started a build on a full disk"))
        self.assertFalse(old.exists())
        self.assertIn("disk: 2.0 GB of the disk free, 5 GB needed", out["waiting"])
        self.assertIn("waiting for free disk space", json.loads((self.root / "queue" / "shop.json").read_text())["note"])

    def test_the_reserve_can_be_turned_off(self):
        self.du.free, self.ctx.p["build_disk_reserve_gb"] = 2 * GB, 0
        out, P = self.work(lambda pctl, ctx, job, log_print=None, away=None: {"state": "ok", "sha": job["commit"]})
        self.assertEqual(len(out["built"]), 1)

    def test_a_failed_container_build_prunes_too_and_still_fails(self):
        job = {"commit": "c" * 40, "tree": "a" * 40, "cfg": {"dockerfile": "Dockerfile", "context": ".", "source_url": "u"}}
        script = bd.ctr_command(job, keep_mb=1000)
        d = Path(tempfile.mkdtemp(dir=self.root))
        (d / "buildctl-daemonless.sh").write_text(
            '#!/bin/sh\necho "$1" >> "$CALLS"\n[ "$1" = build ] && [ -n "$BAD" ] && exit 7\nexit 0\n')
        (d / "buildctl-daemonless.sh").chmod(0o755)
        script = script.replace(bd.CTR_WORK, str(d)).replace("tar -xf -", "true")
        for bad, rc in (("1", 7), ("", 0)):
            calls = d / f"calls{bad}"
            env = {"PATH": f"{d}:/usr/bin:/bin", "CALLS": str(calls), "BAD": bad}
            self.assertEqual(subprocess.run(["sh", "-c", script], env=env, capture_output=True).returncode, rc)
            self.assertEqual(calls.read_text().split(), ["build", "prune"])


if __name__ == "__main__":
    unittest.main()
