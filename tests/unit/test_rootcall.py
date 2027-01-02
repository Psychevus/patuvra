"""Bridge's changes to what runs are done by root in their own unit, not in the broker (pctl/rootcall.py, A-CONSOLIDATE).

The first two classes only need console, pctl and hostctl: on 0.22.0 they fail, because the broker ran the rollback,
the canary switch and a confirmed request in its own process (release/evidence/review10/rootcall-0.22.0.txt), and the
backups, a service's creation, backup and drill and the vault's push too (TheDataGoesThroughRoot also fails on
9ecf3c4, which had moved only the first group: release/evidence/review10/rootcall-data-9ecf3c4.txt).
"""
import importlib.util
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
import asroot  # noqa: E402
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import appsettings  # noqa: E402
import canary  # noqa: E402
import composeimport  # noqa: E402
import console  # noqa: E402
import envclone  # noqa: E402
import hostctl  # noqa: E402
import onboarding  # noqa: E402
import readmodels  # noqa: E402
import services  # noqa: E402
import vault  # noqa: E402

STATE_FUNCS = ((appsettings, "propose"), (appsettings, "apply"), (appsettings, "commit_and_reconcile"),
               (envclone, "propose"), (envclone, "apply"), (composeimport, "propose"), (composeimport, "apply"),
               (onboarding, "propose"), (onboarding, "apply"))


def ran_in_broker(*a, **k):
    raise AssertionError("the broker ran a change to what runs in its own process")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.conf = conf = Path(t) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nrepo_dir = "{t}/repo"\n'
                        f'memory_budget = "1g"\ndomain = "poc.test"\nbackup_env = "{t}/backup.env"\n')
        (Path(t) / "state").mkdir()
        self.env = mock.patch.dict(os.environ, {"PAAS_CONF": str(conf), "PAAS_SANDBOXED": "1",
                                                "PAAS_DOCKER_DAEMON_JSON": str(Path(t) / "nodaemon.json")})
        self.env.start()
        self.real_ctx = pctl.Ctx
        pctl.Ctx = lambda path=None: self.real_ctx(conf)
        self.api = console.Api(pctl, None)
        self.calls = []
        self.inputs = []
        self.answer = {"ok": True, "result": "deployed"}

    def tearDown(self):
        pctl.Ctx = self.real_ctx
        self.env.stop()
        self.tmp.cleanup()

    def fake_run(self, cmd, **kw):
        self.calls.append(list(cmd))
        self.inputs.append(kw.get("input"))
        out = json.dumps(self.answer) if isinstance(self.answer, dict) else str(self.answer)
        return subprocess.CompletedProcess(cmd, 0 if isinstance(self.answer, dict) and self.answer.get("ok") else 1,
                                           '{"ts": "x", "level": "info"}\n' + out + "\n", "")

    def patched(self):
        """Inside the broker: systemd is there, every in-process change is a failure."""
        return [mock.patch("shutil.which", lambda n: f"/usr/bin/{n}" if n == "systemd-run" else
                           ("/usr/local/sbin/pctl" if n == "pctl" else None)),
                mock.patch.object(Path, "is_dir", lambda self: True if str(self) == "/run/systemd/system"
                                  else os.path.isdir(self)),
                mock.patch.object(pctl, "run", self.fake_run),
                mock.patch.object(pctl, "rollback", ran_in_broker), mock.patch.object(pctl, "deploy", ran_in_broker),
                mock.patch.object(pctl, "confirm_action", ran_in_broker), mock.patch.object(pctl, "teardown", ran_in_broker),
                mock.patch.object(canary, "advance", ran_in_broker), mock.patch.object(canary, "abort", ran_in_broker),
                mock.patch.object(canary, "evidence", ran_in_broker),
                mock.patch.object(canary, "load", lambda p, ctx, a, e: {"release": "f" * 64, "project": "x"}),
                mock.patch.object(pctl, "backup_run", ran_in_broker), mock.patch.object(pctl, "backup_env", ran_in_broker),
                mock.patch.object(services, "create", ran_in_broker), mock.patch.object(services, "backup", ran_in_broker),
                mock.patch.object(services, "drill", ran_in_broker), mock.patch.object(services, "health", lambda *a: {}),
                mock.patch.object(vault, "push", ran_in_broker)] + \
            [mock.patch.object(m, f, ran_in_broker) for m, f in STATE_FUNCS]

    def run_patched(self, fn, *a):
        ps = self.patched()
        for p in ps:
            p.start()
        try:
            return fn(*a)
        finally:
            for p in reversed(ps):
                p.stop()


    def assert_one_root_unit(self, words):
        self.assertEqual(len(self.calls), 1, self.calls)
        argv = self.calls[0]
        hostctl.check(argv)                                      # what paas-hostctl lets through, unchanged
        self.assertEqual(argv[0], "systemd-run")
        self.assertIn("--wait", argv)
        self.assertFalse([a for a in argv if a.startswith("--property=User") or a.startswith("User=")])
        i = argv.index("/usr/local/sbin/pctl")
        self.assertEqual(argv[i + 1:i + 3], ["--json", "bridge"])
        self.assertEqual(argv[i + 3:i + 3 + len(words)], words)
        return argv[i + 1:]


class TheBrokerAsksRoot(Base):
    def test_rollback(self):
        out = self.run_patched(self.api.rollback, {"app": "shop", "env": "production", "confirm": "shop/production",
                                                   "to": "a" * 64, "schema_changed_ok": True}, "console:0a1b2c3d")
        self.assertEqual(out, {"result": "deployed"})
        rest = self.assert_one_root_unit(["rollback", "shop", "production"])
        self.assertEqual(rest[5:], ["--by", "console:0a1b2c3d", "--to", "a" * 64, "--schema-changed-ok"])

    def test_canary_promote_and_abort(self):
        self.answer = {"ok": True, "result": {"promoted": "f" * 64, "result": "promoted"}}
        out = self.run_patched(self.api.canary_act, {"app": "shop", "env": "production", "action": "promote",
                                                     "confirm": "production"}, "console:0a1b2c3d")
        self.assertEqual(out["promoted"], "f" * 64)
        self.assert_one_root_unit(["canary-promote", "shop", "production"])
        self.calls.clear()
        self.answer = {"ok": True, "result": {"aborted": True}}
        self.run_patched(self.api.canary_act, {"app": "shop", "env": "production", "action": "abort",
                                               "confirm": "production"}, "console:0a1b2c3d")
        self.assert_one_root_unit(["canary-abort", "shop", "production"])

    def test_an_approval(self):
        """OPX-20: the broker wrote it into root's records itself until 0.25."""
        self.answer = {"ok": True, "result": {"approved": "f" * 64}}
        body = {"app": "shop", "env": "production", "release": "f" * 64}
        self.assertEqual(self.run_patched(self.api.approve, body, "console:0a1b2c3d"), {"approved": "f" * 64})
        self.assert_one_root_unit(["approve", "shop", "production", "f" * 64])
        self.assertEqual(self.env_files(), [])
        for bad in ({"release": "../x"}, {"env": "../production"}):
            with self.assertRaises((pctl.PctlError, ValueError)):
                self.run_patched(self.api.approve, {**body, **bad}, "console:0a1b2c3d")
        self.assertEqual(len(self.calls), 1)

    def env_files(self):
        return [str(f) for f in (Path(self.tmp.name) / "state" / "apps").rglob("*") if f.is_file()]

    def test_a_confirmed_request(self):
        aid = "0123456789"
        with mock.patch.object(pctl, "list_actions", lambda ctx: [{"id": aid}]):
            self.answer = {"ok": True, "result": {"result": "deployed"}}
            out = self.run_patched(self.api.action_confirm, {"id": aid}, "console:0a1b2c3d")
        self.assertEqual(out, {"result": "deployed"})
        self.assert_one_root_unit(["confirm", aid])


class TheDataGoesThroughRoot(Base):
    """Backups, a service's creation, backup and restore drill, the vault's push: restic, pg_dump and the containers
    they start run in root's unit, for as long as paas-hostctl waits (not the rollback's 20 minutes)."""

    def unit_property(self, name):
        argv = self.calls[0]
        return next(argv[i + 1] for i, a in enumerate(argv) if a == "-p" and argv[i + 1].startswith(name + "="))

    def test_backup_run_and_verify(self):
        for action in ("run", "verify"):
            self.calls.clear()
            self.answer = {"ok": True, "result": {"ok": True}}
            out = self.run_patched(self.api.backup, {"action": action}, "user:kim")
            self.assertEqual(out, {"ok": True})
            self.assertEqual(self.assert_one_root_unit([f"backup-{action}"]), ["--json", "bridge", f"backup-{action}",
                                                                              "--by", "user:kim"])
            self.assertEqual(self.unit_property("RuntimeMaxSec"), "RuntimeMaxSec=3540")
        self.calls.clear()
        with self.assertRaises(pctl.PctlError):
            self.run_patched(self.api.backup, {"action": "forget"}, "user:kim")
        self.assertEqual(self.calls, [])

    def test_a_service_created_backed_up_and_drilled(self):
        self.answer = {"ok": True, "result": {"created": "db1", "kind": "postgres", "ip": "172.30.255.10"}}
        out = self.run_patched(self.api.svc_create, {"kind": "postgres", "name": "db1", "memory": "256m"}, "user:kim")
        self.assertEqual(out["created"], "db1")
        rest = self.assert_one_root_unit(["service-create", "postgres", "db1"])
        self.assertEqual(rest[5:], ["--by", "user:kim", "--memory", "256m"])
        for route, action in ((self.api.svc_backup, "service-backup"), (self.api.svc_drill, "service-drill")):
            self.calls.clear()
            self.answer = {"ok": True, "result": {"ok": True}}
            shown = readmodels.cache_file(self.api.ctx(), "svc_health_db1")
            shown.parent.mkdir(parents=True, exist_ok=True)
            shown.write_text('{"last_backup": null}')
            self.run_patched(route, {"name": "db1"}, "console:0a1b2c3d")
            self.assert_one_root_unit([action, "db1"])
            self.assertEqual(shown.exists(), route == self.api.svc_drill)       # after a backup the page asks again, not from before it

    def test_the_vault_push(self):
        self.answer = {"ok": True, "result": {"uploaded_volumes": 1}}
        self.assertEqual(self.run_patched(self.api.vault, {"action": "push"}, "user:kim"), {"uploaded_volumes": 1})
        self.assert_one_root_unit(["vault-push"])
        self.calls.clear()
        self.answer = {"ok": False, "busy": True, "error": "busy"}
        with self.assertRaisesRegex(pctl.PctlError, "already running"):
            self.run_patched(self.api.vault, {"action": "push"}, "user:kim")

    def test_checks_before_asking(self):
        for route, body in ((self.api.svc_create, {"kind": "mysql", "name": "db1"}),
                            (self.api.svc_create, {"kind": "postgres", "name": "../db"}),
                            (self.api.svc_create, {"kind": "postgres", "name": "db1", "memory": "1g --x"}),
                            (self.api.svc_backup, {"name": "Db1"}),
                            (self.api.svc_drill, {"name": ""})):
            with self.assertRaises(pctl.PctlError, msg=body):
                self.run_patched(route, body, "user:kim")
        self.assertEqual(self.calls, [])


class TheStateGoesThroughRoot(Base):
    """An app's settings, an environment's clone, a Compose import and a launch, and their reviews: the broker
    checks the names and sends the request on the unit's standard input; proposing and committing (signed with the
    host's key) run in root's unit. On 0.22.0 each ran in the broker (release/evidence/apex3/rootcall-state-0.22.0.txt)."""

    def sent(self):
        self.assertEqual(len(self.inputs), 1)
        return json.loads(self.inputs[0])

    def test_settings_review_and_apply(self):
        self.answer = {"ok": True, "result": {"base": "b" * 64, "nothing": False}}
        out = self.run_patched(self.api.settings_propose, {"app": "shop", "env": "production",
                                                          "changes": {"memory": "512m"}}, "user:kim")
        self.assertEqual(out["base"], "b" * 64)
        self.assertEqual(self.assert_one_root_unit(["settings-propose", "shop", "production"])[5:], ["--by", "user:kim"])
        self.assertEqual(self.sent(), {"changes": {"memory": "512m"}})
        self.calls.clear(), self.inputs.clear()
        self.answer = {"ok": True, "result": {"commit": "c" * 40, "unit": "paas-settings-shop-abcdef"}}
        out = self.run_patched(self.api.settings_apply, {"app": "shop", "env": "production", "changes": {"memory": "512m"},
                                                        "base": "b" * 64}, "user:kim")
        self.assertEqual(out["unit"], "paas-settings-shop-abcdef")
        self.assert_one_root_unit(["settings-apply", "shop", "production"])
        self.assertEqual(self.sent(), {"changes": {"memory": "512m"}, "base": "b" * 64})

    def test_clone_review_and_apply(self):
        body = {"app": "shop", "from": "production", "env": "qa", "hosts": ["qa.shop.test"], "private": True,
                "secrets": "copy", "data": False, "base": "b" * 64}
        self.answer = {"ok": True, "result": {"hosts": ["qa.shop.test"]}}
        self.run_patched(self.api.clone_propose, body, "user:kim")
        self.assert_one_root_unit(["clone-propose", "shop", "qa"])
        self.assertEqual(self.sent(), {"from": "production", "hosts": ["qa.shop.test"], "private": True,
                                       "secrets": "copy", "data": False, "drop": None})
        self.calls.clear(), self.inputs.clear()
        self.run_patched(self.api.clone_apply, body, "user:kim")
        self.assert_one_root_unit(["clone-apply", "shop", "qa"])
        self.assertEqual(self.sent()["base"], "b" * 64)

    def test_import_review_and_apply(self):
        text = "services:\n  web:\n    image: nginx:1.27\n"
        for route, action in ((self.api.import_propose, "import-propose"), (self.api.import_apply, "import-apply")):
            self.calls.clear(), self.inputs.clear()
            self.answer = {"ok": True, "result": {"name": "web"}}
            self.assertEqual(self.run_patched(route, {"text": text, "options": {"name": "web"}}, "user:kim"), {"name": "web"})
            self.assert_one_root_unit([action])
            self.assertEqual(self.sent(), {"text": text, "options": {"name": "web"}})

    def test_launch_review_and_apply_carry_the_analysis(self):
        ctx = pctl.Ctx()
        d = ctx.run / "onboarding"
        d.mkdir(parents=True)
        analysis = {"id": "0123456789abcdef", "framework": "node", "port": 3000, "env": []}
        (d / "0123456789abcdef.json").write_text(json.dumps(analysis))
        self.answer = {"ok": True, "result": {"name": "web"}}
        self.run_patched(self.api.ob_propose, {"id": "0123456789abcdef", "options": {"name": "web"}}, "user:kim")
        self.assert_one_root_unit(["onboard-propose"])
        self.assertEqual(self.sent(), {"analysis": analysis, "options": {"name": "web"}})
        self.calls.clear(), self.inputs.clear()
        self.run_patched(self.api.ob_apply, {"id": "0123456789abcdef", "options": {"name": "web"},
                                             "secrets": {"API_KEY": "s3cret-value"}}, "user:kim")
        self.assert_one_root_unit(["onboard-apply"])
        self.assertEqual(self.sent(), {"analysis": analysis, "options": {"name": "web"},
                                       "secrets": {"API_KEY": "s3cret-value"}})
        self.assertNotIn("s3cret-value", json.dumps(self.calls))           # on standard input, never in the argv

    def test_checks_before_asking(self):
        for route, body in ((self.api.settings_apply, {"app": "../x", "env": "production", "changes": {}, "base": ""}),
                            (self.api.settings_propose, {"app": "shop", "env": "prod uction", "changes": {}}),
                            (self.api.clone_apply, {"app": "shop", "from": "production", "env": "Q A", "base": ""}),
                            (self.api.clone_propose, {"app": "shop", "from": "../production", "env": "qa"}),
                            (self.api.ob_apply, {"id": "nothere", "options": {}, "secrets": {}}),
                            (self.api.ob_propose, {"id": "0123456789abcdef", "options": {}})):   # expired analysis
            with self.assertRaises((pctl.PctlError, ValueError), msg=body):
                self.run_patched(route, body, "user:kim")
        self.assertEqual(self.calls, [])

    def test_a_root_refusal_comes_back_as_bridges_error(self):
        self.answer = {"ok": False, "error": "the app's settings changed since this page loaded: review the change again"}
        with self.assertRaisesRegex(pctl.PctlError, "changed since this page loaded"):
            self.run_patched(self.api.settings_apply, {"app": "shop", "env": "production", "changes": {"memory": "1g"},
                                                      "base": "0" * 64}, "user:kim")


class Requests(unittest.TestCase):
    """The request on standard input: exactly its keys, each of its type (root checks the same, then the module
    checks each value where it uses it)."""

    def setUp(self):
        import rootcall
        self.rc = rootcall

    def good(self):
        return {"settings-propose": {"changes": {}}, "settings-apply": {"changes": {"memory": "1g"}, "base": "b" * 64},
                "clone-propose": {"from": "production", "hosts": None, "private": True, "secrets": "none",
                                  "data": False, "drop": None},
                "clone-apply": {"from": "production", "hosts": ["a.test"], "private": False, "secrets": "copy",
                                "data": True, "drop": ["X"], "base": "b" * 64},
                "import-propose": {"text": "services: {}", "options": {}},
                "import-apply": {"text": "services: {}", "options": {"name": "x"}},
                "onboard-propose": {"analysis": {}, "options": {}},
                "onboard-apply": {"analysis": {}, "options": {}, "secrets": {"K": "v"}},
                "app-review": {"files": {}}, "app-apply": {"files": {"paas.toml": ""}, "base": "b", "end": ["qa"], "key": "k"}, "app-remove": {"confirm": "shop", "key": "k"}}

    def test_every_request_action_has_a_shape_and_passes(self):
        self.assertEqual(set(self.good()), set(self.rc.PAYLOADS))
        self.assertTrue(set(self.rc.PAYLOADS) <= set(self.rc.SHAPES))
        for action, body in self.good().items():
            self.assertEqual(self.rc.check_payload(action, body), body)

    def test_near_misses_are_refused(self):
        g = self.good()
        for action, body in (("settings-apply", {"changes": {}}),                          # a key missing
                             ("settings-apply", {**g["settings-apply"], "commit": "x"}),   # one more
                             ("settings-apply", {"changes": [], "base": "b"}),              # wrong type
                             ("clone-apply", {**g["clone-apply"], "private": 1}),
                             ("clone-apply", {**g["clone-apply"], "data": "yes"}),
                             ("clone-apply", {**g["clone-apply"], "hosts": ["a"] * 201}),
                             ("clone-apply", {**g["clone-apply"], "drop": [1]}),
                             ("clone-propose", {**g["clone-propose"], "base": "b" * 64}),
                             ("import-apply", {"text": None, "options": {}}),
                             ("onboard-apply", {**g["onboard-apply"], "secrets": {"K": 1}}),
                             ("onboard-propose", {**g["onboard-propose"], "secrets": {}}),
                             ("rollback", {}),                                              # takes no request
                             ("settings-apply", ["changes", "base"])):
            with self.assertRaises(self.rc.Refused, msg=(action, body)):
                self.rc.check_payload(action, body)

    def test_reading_the_request(self):
        import io
        self.assertEqual(self.rc.read_payload(io.BytesIO(b'{"changes": {}}')), {"changes": {}})
        for raw in (b"", b"[1]", b"not json", b'"x"', b"{" + b" " * self.rc.PAYLOAD_MAX + b"}"):
            with self.assertRaises(self.rc.Refused, msg=raw[:20]):
                self.rc.read_payload(io.BytesIO(raw))

    def test_the_broker_does_not_ask_with_a_wrong_request(self):
        p = mock.Mock(PctlError=pctl.PctlError)
        with self.assertRaises(self.rc.Refused):
            self.rc.run(p, "settings-apply", ["shop", "production"], "user:kim", payload={"changes": {}})
        with self.assertRaises(self.rc.Refused):
            self.rc.run(p, "rollback", ["shop", "production"], "user:kim", payload={"changes": {}})
        with self.assertRaises(self.rc.Refused):
            self.rc.run(p, "import-apply", [], "user:kim")                  # no request at all
        big = {"text": "x" * (self.rc.PAYLOAD_MAX + 1), "options": {}}
        with mock.patch.object(self.rc, "has_systemd", lambda: True), self.assertRaisesRegex(pctl.PctlError, "larger"):
            self.rc.run(p, "import-apply", [], "user:kim", payload=big)
        p.run.assert_not_called()


class Answers(Base):
    def test_a_held_rollback_keeps_its_comparison(self):
        self.answer = {"ok": False, "error": "the database changed", "hint": "h", "schema": {"state": "changed",
                                                                                          "changes": ["x"]}}
        with self.assertRaises(pctl.RollbackHeld) as e:
            self.run_patched(self.api.rollback, {"app": "shop", "env": "production", "confirm": "shop/production"},
                             "console:0a1b2c3d")
        self.assertEqual(e.exception.check["changes"], ["x"])        # Bridge shows it (409 with the schema)

    def test_busy_and_failures(self):
        self.answer = {"ok": False, "busy": True, "error": "busy"}
        with self.assertRaises(BlockingIOError):
            self.run_patched(self.api.rollback, {"app": "shop", "env": "production", "confirm": "shop/production"},
                             "console:0a1b2c3d")
        self.answer = {"ok": False, "error": "no previous healthy release", "hint": "pctl releases"}
        with self.assertRaisesRegex(pctl.PctlError, "no previous healthy"):
            self.run_patched(self.api.rollback, {"app": "shop", "env": "production", "confirm": "shop/production"},
                             "console:0a1b2c3d")
        self.answer = "Traceback (most recent call last)"            # no envelope: an error, never a success
        with self.assertRaises(pctl.PctlError):
            self.run_patched(self.api.rollback, {"app": "shop", "env": "production", "confirm": "shop/production"},
                             "console:0a1b2c3d")

    def test_without_systemd_it_never_falls_back_to_the_broker_itself(self):
        import rootcall
        for sandboxed in ("1", "0"):                    # the broker, and `pctl serve` on a development host
            os.environ["PAAS_SANDBOXED"] = sandboxed
            with mock.patch.object(rootcall, "has_systemd", lambda: False), \
                    mock.patch.object(pctl, "rollback", ran_in_broker):
                with self.assertRaisesRegex(pctl.PctlError, "root units"):
                    self.api.rollback({"app": "shop", "env": "production", "confirm": "shop/production"},
                                      "console:0a1b2c3d")

    def test_checks_before_asking(self):
        for body in ({"app": "shop", "env": "production", "confirm": "shop"},
                     {"app": "shop", "env": "production", "confirm": "shop/production", "to": "../../etc"},
                     {"app": "../x", "env": "production", "confirm": "../x/production"}):
            with self.assertRaises((pctl.PctlError, ValueError)):
                self.run_patched(self.api.rollback, body, "console:0a1b2c3d")
        self.assertEqual(self.calls, [])


class HostctlShapes(unittest.TestCase):
    """paas-hostctl starts exactly these shapes as root, nothing near them."""

    def setUp(self):
        import rootcall
        self.rc = rootcall

    def unit(self, rest):
        return self.rc.unit_argv(rest, pctl_bin="/usr/local/sbin/pctl")

    def test_every_shape_passes(self):
        for rest in (self.rc.argv("rollback", ["shop", "production"], "console:0a1b2c3d"),
                     self.rc.argv("rollback", ["shop", "production"], "user:kim", to="abcd", schema_changed_ok=True),
                     self.rc.argv("canary-promote", ["shop", "production"], "user:kim"),
                     self.rc.argv("canary-abort", ["shop", "staging"], "console:0a1b2c3d"),
                     self.rc.argv("confirm", ["0123456789"], "console:0a1b2c3d"),
                     self.rc.argv("approve", ["shop", "production", "0123456789ab"], "user:kim"),
                     self.rc.argv("backup-run", [], "user:kim"), self.rc.argv("backup-verify", [], "user:kim"),
                     self.rc.argv("backup-verify-lock", [], "user:kim"),
                     self.rc.argv("service-create", ["postgres", "db1"], "user:kim"),
                     self.rc.argv("service-create", ["valkey", "cache-2"], "user:kim", memory="96m"),
                     self.rc.argv("service-backup", ["db1"], "user:kim"),
                     self.rc.argv("service-drill", ["db1"], "user:kim"), self.rc.argv("vault-push", [], "user:kim"),
                     self.rc.argv("settings-propose", ["shop", "production"], "user:kim"),
                     self.rc.argv("settings-apply", ["shop", "production"], "user:kim"),
                     self.rc.argv("clone-propose", ["shop", "qa"], "user:kim"),
                     self.rc.argv("clone-apply", ["shop", "qa"], "user:kim"),
                     self.rc.argv("import-propose", [], "user:kim"), self.rc.argv("import-apply", [], "user:kim"),
                     self.rc.argv("onboard-propose", [], "console:0a1b2c3d"),
                     self.rc.argv("onboard-apply", [], "console:0a1b2c3d")):
            hostctl.check(self.unit(rest))

    def test_near_misses_are_refused(self):
        good = ["--json", "bridge", "rollback", "shop", "production", "--by", "console:0a1b2c3d"]
        for rest in (["--json", "bridge", "deploy", "shop", "production", "--by", "console:0a1b2c3d"],
                     ["bridge", "rollback", "shop", "production", "--by", "console:0a1b2c3d"],
                     good + ["--approve"],
                     good + ["--schema-changed-ok", "--to", "abcd"],                 # flags out of order
                     good + ["--to", "abcd", "--to", "abcd"],
                     good + ["--to", "../etc"],
                     good[:-2],                                                       # nobody named
                     good[:-1] + ["root"],
                     good[:-1] + ["console:x\nEvil"],
                     ["--json", "bridge", "rollback", "../shop", "production", "--by", "console:0a1b2c3d"],
                     ["--json", "bridge", "rollback", "shop", "--by", "console:0a1b2c3d"],
                     ["--json", "bridge", "confirm", "0123", "--by", "console:0a1b2c3d"],
                     ["--json", "bridge", "canary-promote", "shop", "production", "--by", "console:0a1b2c3d",
                      "--to", "abcd"],
                     ["--json", "bridge", "backup-run", "now", "--by", "user:kim"],
                     ["--json", "bridge", "backup-forget", "--by", "user:kim"],
                     ["--json", "bridge", "service-create", "postgres", "--by", "user:kim"],
                     ["--json", "bridge", "service-create", "postgres", "../db", "--by", "user:kim"],
                     ["--json", "bridge", "service-create", "postgres", "db1", "--by", "user:kim", "--memory", "1g x"],
                     ["--json", "bridge", "service-create", "postgres", "db1", "--by", "user:kim", "--to", "abcd"],
                     ["--json", "bridge", "service-backup", "Db1", "--by", "user:kim"],
                     ["--json", "bridge", "service-drill", "db1", "db2", "--by", "user:kim"],
                     ["--json", "bridge", "vault-push", "--by", "user:kim", "--memory", "1g"],
                     ["--json", "bridge", "settings-apply", "shop", "--by", "user:kim"],
                     ["--json", "bridge", "approve", "shop", "production", "--by", "user:kim"],
                     ["--json", "bridge", "settings-apply", "shop", "production", "memory=1g", "--by", "user:kim"],
                     ["--json", "bridge", "clone-apply", "shop", "Q", "--by", "user:kim"],
                     ["--json", "bridge", "import-apply", "web", "--by", "user:kim"],
                     ["--json", "bridge", "onboard-apply", "--by", "user:kim", "--to", "abcd"],
                     ["--json", "bridge", "settings-commit", "shop", "production", "--by", "user:kim"]):
            with self.assertRaises(hostctl.Refused, msg=rest):
                hostctl.check(self.unit(rest))
        argv = self.unit(good)
        with self.assertRaises(hostctl.Refused):                   # no environment, no other property, no other user
            hostctl.check(argv[:1] + ["--setenv=PYTHONPATH=/tmp"] + argv[1:])
        with self.assertRaises(hostctl.Refused):
            hostctl.check(argv[:1] + ["-p", "ProtectSystem=no"] + argv[1:])
        with self.assertRaises(hostctl.Refused):
            hostctl.check(argv[:1] + ["-p", "User=root"] + argv[1:])
        with self.assertRaises(self.rc.Refused):
            self.rc.argv("rollback", ["shop", "production"], "root")


# the role comes from SUDO_UID when root runs through sudo (GitHub's runner does: sudo python3 -m unittest); these
# tests run pctl as root itself, the way the installed host and the release gate run them
ROOT_ENV = {k: v for k, v in os.environ.items() if not k.startswith("SUDO_")}


@asroot.needed("runs pctl itself, which answers 77 to a caller without a role")
class RootSide(Base):
    """``pctl --json bridge``: one envelope; never inside the broker."""

    def setUp(self):
        super().setUp()
        import rootcall
        self.rc = rootcall
        os.environ["PAAS_SANDBOXED"] = "0"

    def test_envelopes(self):
        ctx = pctl.Ctx()
        seen = {}

        def rb(c, app, env, to=None, reason="", schema_changed_ok=False):
            seen.update(actor=c.actor, to=to, reason=reason, ok=schema_changed_ok)
            return "deployed"
        with mock.patch.object(pctl, "rollback", rb):
            env = self.rc.execute(pctl, ctx, "rollback", ["shop", "production"], "user:kim",
                                  {"to": "abcd", "schema_changed_ok": True})
        self.assertEqual(env, {"ok": True, "result": "deployed"})
        self.assertEqual(seen, {"actor": "user:kim", "to": "abcd", "reason": "console", "ok": True})

        def held(*a, **k):
            raise pctl.RollbackHeld("changed", {"state": "changed", "changes": ["y"]}, hint="decide")
        with mock.patch.object(pctl, "rollback", held):
            env = self.rc.execute(pctl, ctx, "rollback", ["shop", "production"], "user:kim", {})
        self.assertEqual((env["ok"], env["schema"]["changes"], env["hint"]), (False, ["y"], "decide"))

        with pctl.locked(ctx):                                      # someone else holds the platform's lock
            with mock.patch.object(pctl, "rollback", ran_in_broker):
                env = self.rc.execute(pctl, ctx, "rollback", ["shop", "production"], "user:kim", {})
            edir = ctx.env_dir("shop", "production")                # a person's answer waits for no deploy
            pctl.write_atomic(edir / "pending.json", json.dumps({"release": "a" * 64}))
            said = self.rc.execute(pctl, ctx, "approve", ["shop", "production", "a" * 12], "user:kim", {})
            self.assertEqual(said, {"ok": True, "result": {"approved": "a" * 64}})
            self.assertTrue((edir / "approvals" / ("a" * 64)).exists())
            said = self.rc.execute(pctl, ctx, "approve", ["shop", "production", "b" * 64], "user:kim", {})
            self.assertIn("not awaiting approval", said["error"])
        self.assertTrue(env["busy"])

        env = self.rc.execute(pctl, ctx, "canary-abort", ["shop", "production"], "user:kim", {})
        self.assertEqual((env["ok"], env["error"]), (False, "shop/production: no canary is running"))

    def test_FIX_every_request_is_recorded_durably_before_root_acts(self):
        """Section 8 of the directive that came with the independent review of 0.24.0: the audit of a root action was
        the event file (the broker writes it) and the journal (best effort). Root's own record comes first now."""
        import jobs
        ctx = pctl.Ctx()
        order = []
        real = self.rc.record

        def rec(c, r):
            order.append(r["phase"])
            return real(c, r)

        def rb(*a, **k):
            order.append("rollback")
            return "deployed"
        with mock.patch.object(self.rc, "record", rec), mock.patch.object(pctl, "rollback", rb), \
                mock.patch.dict(os.environ, {"INVOCATION_ID": "f" * 32}):
            env = self.rc.execute(pctl, ctx, "rollback", ["shop", "production"], "user:kim", {"schema_changed_ok": True})
        self.assertTrue(env["ok"])
        self.assertEqual(order, ["asked", "rollback", "answered"])
        path = jobs.mirror_dir(ctx) / self.rc.RECORD
        lines = [json.loads(x) for x in path.read_text().splitlines()]
        self.assertEqual([(x["phase"], x["action"], x["unit"]) for x in lines[-2:]],
                         [("asked", "rollback", "f" * 32), ("answered", "rollback", "f" * 32)])
        self.assertEqual((lines[-2]["asserted_by"], lines[-2]["flags"], lines[-1]["ok"]),
                         ("user:kim", ["schema_changed_ok"], True))
        self.assertEqual(oct(path.stat().st_mode & 0o777), "0o600")

    def test_FIX_no_record_no_change(self):
        ctx = pctl.Ctx()

        def full(c, r):
            raise OSError(28, "No space left on device")
        with mock.patch.object(self.rc, "record", full), mock.patch.object(pctl, "rollback", ran_in_broker):
            env = self.rc.execute(pctl, ctx, "rollback", ["shop", "production"], "user:kim", {})
        self.assertFalse(env["ok"])
        self.assertIn("could not record this request durably", env["error"])

    def test_each_action_takes_the_lock_it_took_in_the_broker(self):
        ctx = pctl.Ctx()
        for action, words, lock in (("backup-verify", [], "backup"), ("service-create", ["postgres", "db1"], "services"),
                                    ("service-drill", ["db1"], "service-db1"), ("vault-push", [], "vault"),
                                    ("rollback", ["shop", "production"], "pctl")):
            self.assertEqual(self.rc.lock_name(action, words), lock)
            with pctl.locked(ctx, lock), mock.patch.object(pctl, "rollback", ran_in_broker), \
                    mock.patch.object(pctl, "run", ran_in_broker), mock.patch.object(services, "create", ran_in_broker), \
                    mock.patch.object(services, "drill", ran_in_broker), mock.patch.object(vault, "push", ran_in_broker):
                env = self.rc.execute(pctl, ctx, action, words, "user:kim", {})
            self.assertTrue(env.get("busy"), action)

    def test_data_errors_come_back_as_errors(self):
        ctx = pctl.Ctx()

        def refused(*a, **k):
            raise services.ServiceError("memory budget exceeded")
        with mock.patch.object(services, "create", refused):
            env = self.rc.execute(pctl, ctx, "service-create", ["postgres", "db1"], "user:kim", {"memory": "256m"})
        self.assertEqual((env["ok"], env["error"]), (False, "memory budget exceeded"))
        seen = {}

        def create(p, c, kind, name, memory=None, who=""):
            seen.update(kind=kind, name=name, memory=memory, who=who, actor=c.actor)
            return {"name": name, "kind": kind, "ip": "172.30.255.10"}
        with mock.patch.object(services, "create", create):
            env = self.rc.execute(pctl, ctx, "service-create", ["postgres", "db1"], "user:kim", {"memory": "256m"})
        self.assertEqual(env["result"], {"created": "db1", "kind": "postgres", "ip": "172.30.255.10"})
        self.assertEqual(seen, {"kind": "postgres", "name": "db1", "memory": "256m", "who": "user:kim",
                                "actor": "user:kim"})
        env = self.rc.execute(pctl, ctx, "backup-verify", [], "user:kim", {})     # not configured here
        self.assertEqual(env["ok"], False)
        self.assertIn("backups are not configured", env["error"])
        with mock.patch.object(pctl, "backup_lock_check", lambda c: {"state": "granted", "epoch": "epoch-2026-12"}):
            env = self.rc.execute(pctl, ctx, "backup-verify-lock", [], "user:kim", {})   # root's probe, backup.env's key
        self.assertEqual(env["result"], {"lock": {"state": "granted", "epoch": "epoch-2026-12"}})
        self.assertEqual(self.rc.lock_name("backup-verify-lock", []), "backup")

    def test_the_state_changes_run_here_with_the_request(self):
        ctx = pctl.Ctx()
        seen = []

        def rec(name, answer):
            def f(*a, **k):
                seen.append((name, a[2:], k, a[1].actor))
                return answer
            return f
        with mock.patch.object(appsettings, "propose", rec("settings.propose", {"base": "b"})), \
                mock.patch.object(appsettings, "apply", rec("settings.apply", {"commit": "c"})), \
                mock.patch.object(envclone, "propose", rec("clone.propose", {"hosts": [], "_files": {"x": "y"}})), \
                mock.patch.object(envclone, "apply", rec("clone.apply", {"commit": "c"})), \
                mock.patch.object(composeimport, "propose", rec("import.propose", {"name": "web", "_x": 1})), \
                mock.patch.object(composeimport, "apply", rec("import.apply", {"state": "fetching"})), \
                mock.patch.object(onboarding, "propose", rec("onboard.propose", {"name": "web"})), \
                mock.patch.object(onboarding, "apply", rec("onboard.apply", {"commit": "c"})):
            g = Requests.good(None)
            out = {a: self.rc.execute(pctl, ctx, a, w, "user:kim", {}, g[a]) for a, w in (
                ("settings-propose", ["shop", "production"]), ("settings-apply", ["shop", "production"]),
                ("clone-propose", ["shop", "qa"]), ("clone-apply", ["shop", "qa"]), ("import-propose", []),
                ("import-apply", []), ("onboard-propose", []), ("onboard-apply", []))}
        self.assertTrue(all(e["ok"] for e in out.values()), out)
        self.assertEqual(out["clone-propose"]["result"], {"hosts": []})        # what a review shows: never _files
        self.assertEqual(out["import-propose"]["result"], {"name": "web"})
        by = {name: (args, kw, actor) for name, args, kw, actor in seen}
        self.assertEqual(by["settings.apply"][0], ("shop", "production", {"memory": "1g"}, "b" * 64, "user:kim"))
        self.assertEqual(by["clone.apply"][0], ("shop", "production", "qa", "b" * 64, "user:kim"))
        self.assertEqual(by["clone.apply"][1], {"hosts": ["a.test"], "private": False, "secrets": "copy", "data": True,
                                                "drop": ["X"]})
        self.assertEqual(by["clone.propose"][0], ("shop", "production", "qa"))
        self.assertEqual(by["import.apply"][0], ("services: {}", {"name": "x"}, "user:kim"))
        self.assertEqual(by["onboard.apply"][0], ({}, {}, {"K": "v"}, "user:kim"))
        self.assertEqual({actor for _, _, actor in by.values()}, {"user:kim"})

    def test_module_refusals_come_back_as_errors(self):
        ctx = pctl.Ctx()
        for mod, fn, err in ((appsettings, "apply", appsettings.SettingsError("nothing to change")),
                             (envclone, "apply", envclone.CloneError("not enough memory")),
                             (composeimport, "apply", composeimport.ImportError_("an app named 'web' already exists")),
                             (onboarding, "apply", pctl.PctlError("set these secrets first: K"))):
            def boom(*a, err=err, **k):
                raise err
            action = {appsettings: "settings-apply", envclone: "clone-apply", composeimport: "import-apply",
                      onboarding: "onboard-apply"}[mod]
            words = {"settings-apply": ["shop", "production"], "clone-apply": ["shop", "qa"]}.get(action, [])
            with mock.patch.object(mod, fn, boom):
                env = self.rc.execute(pctl, ctx, action, words, "user:kim", {}, Requests.good(None)[action])
            self.assertEqual((env["ok"], env["error"]), (False, str(err)))

    def test_commits_take_one_lock_and_reviews_none(self):
        ctx = pctl.Ctx()
        self.assertEqual(self.rc.lock_name("settings-apply", ["shop", "production"]), "state-commit")
        g = Requests.good(None)
        with pctl.locked(ctx, "state-commit"), \
                mock.patch.object(appsettings, "apply", ran_in_broker), \
                mock.patch.object(appsettings, "propose", lambda *a, **k: {"base": "b"}):
            env = self.rc.execute(pctl, ctx, "settings-apply", ["shop", "production"], "user:kim", {}, g["settings-apply"])
            self.assertTrue(env.get("busy"))
            env = self.rc.execute(pctl, ctx, "settings-propose", ["shop", "production"], "user:kim", {},
                                  g["settings-propose"])
            self.assertEqual(env, {"ok": True, "result": {"base": "b"}})       # a review is never "busy"
        self.assertEqual(self.rc.timeout("settings-propose"), self.rc.REVIEW_TIMEOUT)

    def test_the_command_reads_the_request_on_standard_input(self):
        env = {**ROOT_ENV, "PAAS_SANDBOXED": "0", "PAAS_CONF": str(self.conf)}
        cmd = [sys.executable, str(ROOT / "pctl" / "pctl.py"), "--json", "bridge", "settings-propose", "shop",
               "production", "--by", "user:kim"]
        for stdin, want in ((b'{"changes": {"memory": "1g"}}', "shop"), (b"not json", "not JSON"),
                            (b'{"changes": {}, "x": 1}', "nothing else"),
                            (b"{" + b" " * (1 << 20) + b"}", "larger than")):
            r = subprocess.run(cmd, env=env, input=stdin, capture_output=True, timeout=60)
            last = json.loads(r.stdout.decode().strip().splitlines()[-1])
            self.assertEqual(last["ok"], False, stdin[:30])
            self.assertIn(want, last["error"], stdin[:30])

    def test_the_command_refuses_to_run_in_the_broker(self):
        env = {**ROOT_ENV, "PAAS_SANDBOXED": "1", "PAAS_CONF": str(self.conf)}
        r = subprocess.run([sys.executable, str(ROOT / "pctl" / "pctl.py"), "--json", "bridge", "rollback", "shop",
                            "production", "--by", "user:kim"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 1)
        self.assertIn("outside the broker", r.stderr)

    def test_the_command_answers_in_one_line(self):
        env = {**ROOT_ENV, "PAAS_SANDBOXED": "0", "PAAS_CONF": str(self.conf)}
        r = subprocess.run([sys.executable, str(ROOT / "pctl" / "pctl.py"), "--json", "bridge", "rollback", "shop",
                            "production", "--by", "user:kim"], env=env, capture_output=True, text=True, timeout=60)
        last = r.stdout.strip().splitlines()[-1]
        self.assertEqual(json.loads(last)["ok"], False)             # nothing deployed there
        self.assertIn("nothing deployed", json.loads(last)["error"])
        self.assertEqual(r.returncode, 1)


class TheSigningKey(unittest.TestCase):
    """The broker's unit hides the state repository's signing key, and no function the broker runs signs a commit
    (A-CONSOLIDATE step 3; on 0.22.0 both fail: release/evidence/apex3/rootcall-state-0.22.0.txt)."""

    def test_the_broker_unit_hides_the_key_and_not_its_public_half(self):
        unit = (ROOT / "host" / "systemd" / "paas-console-broker.service").read_text()
        hidden = " ".join(l.split("=", 1)[1] for l in unit.splitlines() if l.startswith("InaccessiblePaths="))
        self.assertIn("-/etc/paas/keys/state-signing", hidden.split())
        self.assertNotIn("state-signing.pub", hidden)
        self.assertIn('SIGN_KEY = Path("/etc/paas/keys/state-signing")', (ROOT / "pctl" / "standalone.py").read_text())

    def test_no_function_the_broker_runs_signs_a_commit(self):
        spec_ = importlib.util.spec_from_file_location("reach", ROOT / "tools" / "arch" / "reach.py")
        reach = importlib.util.module_from_spec(spec_)
        spec_.loader.exec_module(reach)
        ix = reach.Index(ROOT)
        signers = {k for k, n in ix.funcs.items() if "user.signingkey" in ast_source(k, n)}
        self.assertTrue({"appsettings.commit_and_reconcile", "onboarding.apply", "composeimport._finish",
                         "autodeploy.commit_state"} <= signers, signers)    # what is looked for is there
        table = reach.routes(ROOT)
        got = ix.reach(list(table.values()))
        self.assertEqual(sorted(got & signers), [])


def ast_source(key, node):
    mod = key.split(".")[0]
    lines = (ROOT / "pctl" / f"{mod}.py").read_text().splitlines()
    return "\n".join(lines[node.lineno - 1:node.end_lineno])


if __name__ == "__main__":
    unittest.main()
