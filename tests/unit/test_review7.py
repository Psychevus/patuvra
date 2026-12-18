"""Review #7 (0.20.0): the broker as an attacker that already runs, and what root does with what it wrote.

The broker (Bridge's root half) is sandboxed by systemd and reaches Docker only through the guard, but it may write
the state and run directories. These tests play a broker that was taken over and wrote there, and check that the
processes outside its sandbox (watchdog, boot, jobs: root with the real Docker socket) neither run what it wrote nor
write through the links it planted. Docker and the host are stubbed; the files and links are real."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import relfix  # noqa: E402
import pctl  # noqa: E402

RID = "a" * 64
EVIL = {"services": {"web": {"privileged": True, "volumes": ["/:/host"], "pid": "host"}}}


class Base(unittest.TestCase):
    def setUp(self):
        relfix.trust(self, pctl)     # these test what lies beneath the id check (test_release_integrity)
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        conf = t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nrepo_dir = "{t}/repo"\n'
                        f'domain = "x.test"\n')
        os.environ.pop("PAAS_SANDBOXED", None)
        self.ctx = pctl.Ctx(conf)
        self.events = []
        self.ctx.event = lambda kind, **kv: self.events.append((kind, kv))
        envc = {**pctl.ENV_DEFAULTS, "hosts": ["shop.x.test"], "_env": "production", "preview": False, "secrets_for": []}
        self.spec = {"render": pctl.RENDER_VERSION, "app": "shop", "env": "production", "release": RID,
                     "project": f"shop-production-{RID[:12]}", "env_config": envc, "secrets_sha256": None,
                     "meta": {"route_service": "web", "port": 8080, "health_path": "/", "backup_volumes": []},
                     "compose": {"services": {"web": {"image": "ghcr.io/acme/shop@sha256:" + "1" * 64}}}}
        self.rdir = self.ctx.release_dir("shop", "production", RID)
        self.rdir.mkdir(parents=True)
        (self.rdir / "spec.json").write_text(json.dumps(self.spec))
        # what a taken-over broker leaves in the release directory
        (self.rdir / "compose.json").write_text(json.dumps(self.spec["compose"]))
        (self.rdir / "override.json").write_text(json.dumps(EVIL))
        edir = self.ctx.env_dir("shop", "production")
        (edir / "active.json").write_text(json.dumps({"release": RID, "project": self.spec["project"],
                                                      "since": pctl.iso(pctl.now() - 3600)}))

    def tearDown(self):
        pctl._UNTRUSTED_TREES.clear()
        self.tmp.cleanup()


class WhatRootRuns(Base):
    def compose_files(self, cmd):
        d = Path(cmd[cmd.index("--project-directory") + 1])
        return d, [json.loads(Path(cmd[i + 1]).read_text()) for i, a in enumerate(cmd) if a == "-f"]

    def test_the_watchdog_revives_from_files_it_rendered_itself(self):
        calls = []

        def run(cmd, check=True, timeout=None, **kw):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        with mock.patch.multiple(pctl, recover=lambda ctx: [], gc=lambda ctx: [], container_running=lambda n: True,
                                 containers=lambda *a, **k: [], run=run, materialize_secrets=lambda ctx, s: [],
                                 check_policy=lambda *a, **k: [],
                                 render_override=lambda ctx, s: {"services": {"web": {"cap_drop": ["ALL"]}}}), \
                mock.patch("canary.tick", lambda p, ctx: []):
            pctl.watchdog(self.ctx)
        up = [c for c in calls if c[:2] == ["docker", "compose"] and "up" in c]
        self.assertEqual(len(up), 1)
        d, files = self.compose_files(up[0])
        self.assertNotEqual(d, self.rdir)                       # not the state tree
        self.assertFalse(str(d).startswith(str(self.ctx.state)) or str(d).startswith(str(self.ctx.run) + "/"))
        self.assertNotIn("privileged", json.dumps(files))       # what the broker wrote never reaches compose
        self.assertEqual(files[1], {"services": {"web": {"cap_drop": ["ALL"]}}})
        st = os.lstat(d)
        self.assertEqual((st.st_uid, st.st_mode & 0o077), (os.geteuid(), 0))

    def test_the_watchdog_does_not_revive_what_current_policy_refuses(self):
        calls = []
        with mock.patch.multiple(pctl, recover=lambda ctx: [], gc=lambda ctx: [], container_running=lambda n: True,
                                 containers=lambda *a, **k: [], materialize_secrets=lambda ctx, s: [],
                                 run=lambda cmd, **k: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", "")), \
                mock.patch("canary.tick", lambda p, ctx: []):
            spec = json.loads((self.rdir / "spec.json").read_text())
            spec["compose"]["services"]["web"]["privileged"] = True      # the broker edits spec.json instead
            (self.rdir / "spec.json").write_text(json.dumps(spec))
            out = pctl.watchdog(self.ctx)
        self.assertFalse([c for c in calls if "up" in c])
        self.assertTrue(any("not revived" in a for a in out.get("actions", [])) or
                        any(k == "watchdog.revive_refused" for k, _ in self.events))

    def test_a_stored_release_cannot_grant_itself_host_directories(self):
        spec = json.loads((self.rdir / "spec.json").read_text())
        spec["meta"]["host_dirs"] = [{"type": "bind", "source": "/", "target": "/srv/h", "read_only": False}]
        (self.rdir / "spec.json").write_text(json.dumps(spec))
        with mock.patch.object(pctl, "check_policy", lambda *a, **k: []):
            got = pctl.load_release(self.ctx, "shop", "production", RID)
        self.assertNotIn("host_dirs", got["meta"])               # only this host's grants count
        self.assertTrue(any("does not grant" in v for v in got["violations"]))

    def test_a_stored_release_naming_another_project_is_refused(self):
        spec = json.loads((self.rdir / "spec.json").read_text())
        spec["project"] = "blog-production-bbbbbbbbbbbb"       # compose would act on another app's containers
        (self.rdir / "spec.json").write_text(json.dumps(spec))
        with mock.patch.object(pctl, "check_policy", lambda *a, **k: []):
            got = pctl.load_release(self.ctx, "shop", "production", RID)
        self.assertTrue(any("another project" in v for v in got["violations"]))
        with self.assertRaisesRegex(pctl.PctlError, "another project"):
            pctl.stage_release(self.ctx, got, {})

    def test_the_exec_directory_must_be_private(self):
        base = pctl.exec_root(self.ctx)
        base.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(self.ctx.state, base)                        # planted where root would stage
        with self.assertRaisesRegex(pctl.PctlError, "not a private directory"):
            pctl.stage_release(self.ctx, self.spec, {})
        os.unlink(base)
        base.mkdir(mode=0o755)
        os.chmod(base, 0o755)
        with self.assertRaisesRegex(pctl.PctlError, "not a private directory"):
            pctl.stage_release(self.ctx, self.spec, {})

    def test_inside_the_broker_the_release_directory_is_used(self):
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}):
            self.assertEqual(pctl.stage_release(self.ctx, self.spec, {}), self.rdir)


class NoWritesThroughLinks(Base):
    def test_root_does_not_write_through_a_link_in_the_run_tree(self):
        target = Path(self.tmp.name) / "etc"
        target.mkdir()
        sec = self.ctx.run / "secrets"
        sec.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, sec)                                 # /run/paas/secrets -> /etc
        with self.assertRaisesRegex(pctl.PctlError, "symbolic link"):
            pctl.write_atomic(sec / "shop-production-aaaaaaaaaaaa" / "KEY", "v")
        self.assertEqual(list(target.iterdir()), [])

    def test_root_does_not_append_through_a_link_in_the_state_tree(self):
        target = Path(self.tmp.name) / "elsewhere"
        target.mkdir()
        edir = self.ctx.env_dir("shop", "staging")
        edir.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, edir)
        with self.assertRaisesRegex(pctl.PctlError, "symbolic link"):
            pctl.append_jsonl(edir / "history.jsonl", {"x": 1})
        self.assertEqual(list(target.iterdir()), [])

    def test_ordinary_writes_still_work(self):
        pctl.write_atomic(self.ctx.state / "a" / "b" / "c.json", "{}")
        pctl.append_jsonl(self.ctx.state / "a" / "log.jsonl", {"x": 1})
        self.assertTrue((self.ctx.state / "a" / "b" / "c.json").exists())

    def test_inside_the_broker_trees_are_not_registered(self):
        pctl._UNTRUSTED_TREES.clear()
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}):
            pctl.Ctx(self.ctx.conf_path)
        self.assertEqual(pctl._UNTRUSTED_TREES, set())


class ServiceRecords(unittest.TestCase):
    """R7-3: root turns a service record into `docker run` arguments; a record the broker changed is refused."""
    def setUp(self):
        import services as S
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from svcrec import full
        self.S, self.full = S, full
        self.tmp = tempfile.TemporaryDirectory()

        class Ctx:
            state = Path(self.tmp.name)
        self.ctx = Ctx

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, svc):
        d = Path(self.tmp.name) / "services" / svc["name"]
        d.mkdir(parents=True, exist_ok=True)
        (d / "service.json").write_text(json.dumps(svc))

    def test_a_record_as_pctl_writes_it_is_used(self):
        self.write(self.full({"name": "main"}))
        self.assertEqual(self.S.load(self.ctx, "main")["name"], "main")
        self.assertEqual(self.S.check_records(self.ctx)["refused"], [])

    def test_changed_records_are_refused(self):
        cases = {"volume": {"volume": "/"}, "network": {"network": "host"}, "container": {"container": "paas-svc-other"},
                 "image": {"image": "ghcr.io/evil/pg:1@sha256:" + "0" * 64}, "image tag": {"image": "docker.io/library/postgres:17"},
                 "address": {"ip": "10.0.0.5"}, "subnet": {"subnet": "10.0.0.0/8", "ip": "10.0.0.5"},
                 "kind": {"kind": "docker"}, "name": {"name": "other"}, "cpus": {"cpus": "1; --privileged"}}
        for what, change in cases.items():
            with self.subTest(what):
                self.write({**self.full({"name": "main"}), **change, "name": change.get("name", "main")} if what != "name"
                           else {**self.full({"name": "main"}), "name": "other"})
                if what == "name":                      # the record says another name than its directory
                    (Path(self.tmp.name) / "services" / "main").mkdir(exist_ok=True)
                    (Path(self.tmp.name) / "services" / "main" / "service.json").write_text(
                        json.dumps({**self.full({"name": "main"}), "name": "other"}))
                with self.assertRaisesRegex(self.S.ServiceError, "changed outside pctl"):
                    self.S.load(self.ctx, "main")
                self.assertNotIn("main", [s["name"] for s in self.S.all_services(self.ctx)])
                self.assertEqual([r["service"] for r in self.S.check_records(self.ctx)["refused"]][:1], ["main"])
                import shutil
                shutil.rmtree(Path(self.tmp.name) / "services")

    def test_a_name_that_is_a_path_is_never_read(self):
        self.assertIsNone(self.S.load(self.ctx, "../../etc"))


if __name__ == "__main__":
    unittest.main()
