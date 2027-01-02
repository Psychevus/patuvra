"""The versioned API: its table, its document, its keys, and what it may change."""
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
sys.path.insert(0, str(ROOT / "tests" / "unit"))
import test_appsettings as ts  # noqa: E402
import test_console_broker as tb  # noqa: E402

import apikeys  # noqa: E402
import apiv1  # noqa: E402
import appfiles  # noqa: E402
import redaction  # noqa: E402
import rootcall  # noqa: E402

KINDS = {"compose.yaml": ts.COMPOSE, "paas.toml": ts.PAAS}


class Document(unittest.TestCase):
    def test_the_document_in_docs_is_the_one_the_server_gives(self):
        kept = json.loads((ROOT / "docs" / "openapi.json").read_text())
        self.assertEqual(kept, json.loads(json.dumps(apiv1.document())), "pctl api-doc > docs/openapi.json")

    def test_every_route_has_its_method_and_every_method_its_route(self):
        calls = {n for n in vars(apiv1.Calls) if not n.startswith("_")}
        self.assertEqual(calls, {r.strip("/").replace("/", "_") for r in apiv1.ROUTES})
        for path, (method, role, shape, what, gives) in apiv1.ROUTES.items():
            self.assertIn(method, ("GET", "POST"), path)
            self.assertIn(role, apiv1.RANK, path)
            self.assertEqual(gives["type"], "object", path)              # a list alone could never get a field

    def test_nothing_that_v1_had_is_gone(self):
        """What a program was told in 1.0, by route: what is asked for may only grow by what is optional, what is answered only grow."""
        first = json.loads((ROOT / "tests" / "fixtures" / "api-v1.0.json").read_text())
        for path, was in first.items():
            method, role, shape, _, gives = apiv1.ROUTES[path]
            self.assertEqual((method, role), (was["method"], was["role"]), path)
            asked = {n: needed for n, _, needed, _ in shape} if method == "GET" else {k: k in shape["required"] for k in shape["properties"]}
            self.assertEqual({k: v for k, v in asked.items() if v}, {k: v for k, v in was["asked"].items() if v}, f"{path}: something more is needed now")
            self.assertLessEqual(set(was["asked"]), set(asked), path)
            self.assertLessEqual(set(was["always"]), set(gives["required"]), path)

    def test_the_schema_check(self):
        o = {"type": "object", "properties": {"a": {"type": "string"}, "n": {"type": ["integer", "null"], "minimum": 1, "maximum": 3}, "l": {"type": "array", "items": {"type": "string"}},
                                              "e": {"type": "string", "enum": ["x"]}}, "required": ["a"], "additionalProperties": False}
        for good in ({"a": ""}, {"a": "x", "n": None, "l": ["q"], "e": "x"}, {"a": "x", "n": 3}):
            self.assertIsNone(apiv1.wrong(o, good), good)
        for bad, word in (([], "object"), ({}, "'a'"), ({"a": 1}, "string"), ({"a": "", "n": True}, "integer or null"), ({"a": "", "n": 4}, "1 to 3"), ({"a": "", "n": 0}, "1 to 3"),
                          ({"a": "", "l": ["x", 2]}, r"\[1\]"), ({"a": "", "e": "y"}, "one of"), ({"a": "", "z": 1}, "'z'")):
            self.assertRegex(apiv1.wrong(o, bad) or "", word, bad)

    def test_how_an_environment_is(self):
        c = lambda state, health=None: {"state": state, "health": health}  # noqa: E731
        for cs, word in (([], "down"), ([c("exited")], "down"), ([c("running")], "healthy"), ([c("running", "healthy"), c("running", "starting")], "starting"),
                         ([c("running", "healthy"), c("exited")], "unhealthy"), ([c("running", "unhealthy"), c("running", "starting")], "unhealthy"), ([c("running", "odd")], "unknown")):
            self.assertEqual(apiv1.health({"containers": cs}), word, cs)


class Keys(unittest.TestCase):
    """A real broker, asked over its own door."""

    def setUp(self):
        tb.Broker.setUp(self)
        self.addCleanup(tb.Broker.tearDown, self)
        self.ctx = tb.pctl.Ctx()
        (self.ctx.state / apikeys.USED).mkdir()
        quiet = mock.patch.object(tb.pctl, "log")
        quiet.start()
        self.addCleanup(quiet.stop)

    def key(self, role="read", apps=(), days=1):
        return apikeys.add(tb.pctl, self.ctx, "ci", role, list(apps), days, "root")

    def ask(self, path, key=None, method="GET", query=None, body=None, via="loopback", host="127.0.0.1:7070", **hdr):
        h = {"Host": host, "Content-Type": "application/json", **({"Authorization": f"Bearer {key}"} if key else {}), **hdr}
        code, out = self.b.handle({"method": method, "path": path, "query": query or {}, "headers": h, "body": json.dumps(body) if body is not None else "", "via": via})
        return code, json.loads(out)

    def test_what_a_key_opens_and_what_not(self):
        k = self.key("admin")
        code, out = self.ask("/api/v1/server", k["key"])
        self.assertEqual((code, out["api"], out["domain"], out["mode"]), (200, "1.0", "poc.test", "manual"), out)
        self.assertIsNone(apiv1.wrong(apiv1.ROUTES["/server"][4], out))
        self.assertEqual(self.ask("/api/v1/environments", k["key"]), (200, {"environments": []}))
        self.assertEqual(self.ask("/api/v1/openapi.json", k["key"])[1]["openapi"], "3.1.0")
        for path in self.b.GET:
            self.assertEqual(self.ask(path, k["key"])[0], 401, path)                     # nothing else of Bridge
        with mock.patch.object(tb.console, "check_body", return_value=None):
            for path in self.b.POST:
                self.assertEqual(self.ask(path, k["key"], "POST", body={})[0], 401, path)
        for bad in (None, k["key"][:-1], k["key"] + "x", "pva_", self.tok[:-1]):
            self.assertEqual(self.ask("/api/v1/server", bad)[0], 401, bad)
        self.assertEqual(self.ask("/api/v1/server", self.tok)[0], 200)                    # a session of Bridge reads it too
        self.assertEqual(self.ask("/api/v1/nothing", k["key"])[0], 404)
        self.assertEqual(self.ask("/api/v1/app/apply", k["key"])[0], 405)
        self.assertEqual(self.ask("/api/v1/server", k["key"], "POST", body={})[0], 405)

    def test_the_list_keeps_a_hash_and_says_when_a_key_was_used(self):
        k = self.key()
        kept = (self.ctx.state / "api" / "keys.json").read_text()
        self.assertNotIn(k["key"], kept)
        self.assertNotIn(k["key"][4:], kept)
        self.assertIsNone(apikeys.listed(self.ctx)[0]["last_used"])
        self.ask("/api/v1/server", k["key"])
        used = apikeys.listed(self.ctx)[0]["last_used"]
        self.assertLess(abs(used - time.time()), 60)
        os.utime(self.ctx.state / apikeys.USED / k["id"], (1, 1))
        self.ask("/api/v1/server", k["key"])
        self.assertGreater(apikeys.listed(self.ctx)[0]["last_used"], 1)
        self.assertNotIn("hash", json.dumps(apikeys.listed(self.ctx)))
        self.assertNotIn(k["key"], redaction.redact(f"curl -H 'Authorization: Bearer {k['key']}'"))

    def test_a_key_ends_by_its_day_by_hand_and_with_a_list_nobody_can_read(self):
        a, b = self.key(), self.key(days=2)
        with mock.patch.object(apikeys.time, "time", return_value=time.time() + 86400 + 5):
            self.assertEqual([self.ask("/api/v1/server", x["key"])[0] for x in (a, b)], [401, 200])
            self.assertEqual([x["ended"] for x in apikeys.listed(self.ctx)], [True, False])
        self.assertEqual(apikeys.revoke(tb.pctl, self.ctx, b["id"], "root"), 1)
        self.assertEqual([self.ask("/api/v1/server", x["key"])[0] for x in (a, b)], [200, 401])
        self.assertEqual([f.name for f in (self.ctx.state / apikeys.USED).iterdir()], [a["id"]])
        (self.ctx.state / "api" / "keys.json").write_text("{torn")
        self.assertEqual(self.ask("/api/v1/server", a["key"])[0], 401)
        self.assertRaises(ValueError, apikeys.add, tb.pctl, self.ctx, "ci", "read", [], 1, "root")      # and nobody writes over it

    def test_what_cannot_be_a_key(self):
        for name, role, apps, days in (("", "read", [], 1), ("\n", "read", [], 1), ("x", "owner", [], 1), ("x", "read", [], 0), ("x", "read", [], 367), ("x", "admin", ["shop"], 1), ("x", "read", ["../x"], 1)):
            self.assertRaises(apikeys.BadKey, apikeys.add, tb.pctl, self.ctx, name, role, apps, days, "root")
        with mock.patch.object(apikeys, "MOST", 2):
            old, _ = self.key(), self.key()
            self.assertRaises(apikeys.BadKey, self.key)
            with mock.patch.object(apikeys.time, "time", return_value=time.time() + 32 * 86400):         # ended more than a month ago: makes room
                self.key()
            self.assertNotIn(old["id"], [x["id"] for x in apikeys.listed(self.ctx)])

    def test_roles_and_apps(self):
        read, one = self.key("read"), self.key("deploy", ["shop"])
        roll = {"app": "shop", "env": "production", "confirm": "shop/production"}
        with mock.patch.object(rootcall, "run", return_value={"release": "a"}) as run:
            self.assertEqual(self.ask("/api/v1/rollback", read["key"], "POST", body=roll)[0], 403)
            self.assertEqual(self.ask("/api/v1/rollback", one["key"], "POST", body={**roll, "app": "other", "confirm": "other/production"})[0], 403)
            run.assert_not_called()
            self.assertEqual(self.ask("/api/v1/rollback", one["key"], "POST", body=roll), (200, {"result": {"release": "a"}}))
            self.assertEqual(run.call_args[0][3], f"console:key-{one['id']}")                # who, in every record
        for path in ("/api/v1/events", "/api/v1/doctor"):
            self.assertEqual(self.ask(path, one["key"])[0], 403, path)
            self.assertEqual(self.ask(path, read["key"])[0], 200, path)
        self.assertEqual(self.ask("/api/v1/releases", one["key"], query={"app": "shop", "env": "production"}), (200, {"active": None, "history": []}))
        self.assertEqual(self.ask("/api/v1/releases", one["key"], query={"app": "other", "env": "production"})[0], 403)
        rows = {"apps": [{"app": a, "env": "production", "release": "r", "hosts": [], "containers": []} for a in ("shop", "other")]}
        with mock.patch.object(tb.pctl, "status", return_value=rows):
            self.assertEqual([e["app"] for e in self.ask("/api/v1/environments", one["key"])[1]["environments"]], ["shop"])
            self.assertEqual(len(self.ask("/api/v1/environments", read["key"])[1]["environments"]), 2)

    def test_only_an_admins_key_changes_files_and_root_sees_the_key(self):
        read, admin = self.key("read"), self.key("admin")
        session = tb.console.mint_token(self.b.run_dir, "admin", 600)
        body = {"app": "shop", "files": KINDS, "base": "new"}
        with mock.patch.object(rootcall, "run", return_value={"commit": None}) as run:
            self.assertEqual(self.ask("/api/v1/app/apply", read["key"], "POST", body=body)[0], 403)
            code, out = self.ask("/api/v1/app/apply", session, "POST", body=body)            # a session holds no key that root could check
            self.assertEqual((code, "api-key add" in out["hint"]), (403, True))
            self.assertEqual(self.ask("/api/v1/app/remove", session, "POST", body={"app": "shop", "confirm": "shop"})[0], 403)
            run.assert_not_called()
            self.assertEqual(self.ask("/api/v1/app/apply", admin["key"], "POST", body=body)[0], 200)
            self.assertEqual(run.call_args[0][4], {"files": KINDS, "base": "new", "end": [], "key": admin["key"]})
        self.assertEqual(apikeys.admin(self.ctx, admin["key"]), "ci")
        for bad in (read["key"], admin["key"] + "x", ""):
            self.assertRaises(apikeys.BadKey, apikeys.admin, self.ctx, bad)
        with mock.patch.object(appfiles, "apply") as commit, mock.patch.object(appfiles, "remove") as gone, mock.patch.object(rootcall, "record"), mock.patch.object(rootcall, "audit"):
            for action, payload in (("app-apply", {"files": KINDS, "base": "new", "end": []}), ("app-remove", {"confirm": "shop"})):      # root's side: the broker's word is not enough
                out = rootcall.execute(tb.pctl, self.ctx, action, ["shop"], "console:key-1", {}, {**payload, "key": read["key"]})
                self.assertEqual((out["ok"], "admin role" in out["error"]), (False, True), out)
            commit.assert_not_called(), gone.assert_not_called()

    def test_what_is_asked_wrongly_reaches_nothing(self):
        k = self.key("admin")["key"]
        with mock.patch.object(apiv1, "Calls", side_effect=AssertionError("called")):
            for path, method, query, body in (("releases", "GET", {"app": "shop"}, None), ("releases", "GET", {"app": "shop", "env": "production", "x": "1"}, None), ("events", "GET", {"limit": "0"}, None),
                                              ("events", "GET", {"limit": "1001"}, None), ("events", "GET", {"limit": "1e3"}, None), ("events", "GET", {"limit": "٣"}, None),
                                              ("app/apply", "POST", {}, {"app": "shop", "files": {"compose.yaml": "x"}, "base": "b"}), ("app/apply", "POST", {}, {"app": "shop", "files": {**KINDS, "x": "y"}, "base": "b"}),
                                              ("app/apply", "POST", {}, {"app": "shop", "files": KINDS, "base": "b", "end": [1]}), ("app/remove", "POST", {}, []), ("rollback", "POST", {}, {"app": "shop"})):
                self.assertEqual(self.ask(f"/api/v1/{path}", k, method, query, body)[0], 400, (path, query, body))
        code, _ = self.ask("/api/v1/app/review", k, "POST", body={"app": "shop", "files": {"compose.yaml": "x" * 300_000, "paas.toml": "y"}})
        self.assertEqual(code, 413)
        self.assertEqual(self.ask("/api/v1/rollback", k, "POST", body={"app": "shop", "confirm": "x" * 5000})[0], 413)
        self.assertEqual(self.ask("/api/v1/rollback", k, "POST", body={}, **{"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.ask("/api/v1/rollback", k, "POST", body={}, Origin="https://elsewhere.example")[0], 403)
        for app in ("../x", "Shop", "a b"):
            self.assertEqual(self.ask("/api/v1/releases", k, query={"app": app, "env": "production"})[0], 400, app)

    def test_how_far_a_deploy_is(self):
        k, at = self.key()["key"], {"app": "shop", "env": "production", "commit": "a" * 40, "unit": "paas-settings-shop-1", "since": "2026"}
        said = {"done": False, "result": "active", "release": "r", "stages": [{"id": "start", "label": "started", "state": "done", "detail": None}], "probe": None, "pending": None, "unit": {}, "events": []}
        for now, done, more in ((said, True, {}),                                                # nothing asks for it by a name: there is nothing more to wait for
                                ({**said, "probe": {"status": 502}}, False, {}), ({**said, "result": None}, False, {}),
                                ({**said, "result": None, "pending": {"release": "p", "risk": {}}}, False, {"approval": "p"}),
                                ({**said, "result": "failed", "done": True, "diagnosis": {"title": "t", "explanation": "e", "actions": [], "inner": 1}}, True, {"why": {"title": "t", "explanation": "e", "actions": []}})):
            with mock.patch.object(tb.console.Api, "ob_progress", return_value=dict(now)):
                code, out = self.ask("/api/v1/progress", k, query=at)
            self.assertEqual((code, out), (200, {"done": done, "result": now["result"], "release": "r", "stages": said["stages"], "approval": None, "why": None, **more}))
            self.assertIsNone(apiv1.wrong(apiv1.ROUTES["/progress"][4], out))

    def test_a_listener_with_a_lower_role_lowers_the_key(self):
        k = self.key("admin")
        self.b.wg_hosts = {"bridge.wg"}
        for role, code in (("read", 403), ("deploy", 200)):
            with mock.patch.object(self.b, "_claims", return_value=(None, {"device": "laptop", "role": role})), mock.patch.object(rootcall, "run", return_value={}):
                self.assertEqual(self.ask("/api/v1/rollback", k["key"], "POST", body={"app": "shop", "env": "production", "confirm": "shop/production"})[0], code)
        with mock.patch.object(self.b, "_claims", return_value=(None, {"email": "ada@example.com", "role": "admin"})):      # a person behind Cloudflare Access signs in as one
            self.assertEqual(self.ask("/api/v1/server", k["key"])[0], 401)


class Files(unittest.TestCase):
    """An app as two files, against a real bare repository and a real signature."""

    def setUp(self):
        ts.ProposeAndApply.setUp(self)

    def git_has(self, app="shop"):
        with tempfile.TemporaryDirectory() as d:
            ts.git("clone", "-q", str(self.origin), d)
            f = Path(d) / "apps" / app
            return {x.name: x.read_text() for x in f.iterdir()} if f.is_dir() else None

    def pull(self):
        ts.git("pull", "-q", cwd=self.ctx.repo)

    def test_an_app_comes_changes_and_goes(self):
        p, ctx = ts.pctl, self.ctx
        files = {"compose.yaml": ts.COMPOSE, "paas.toml": ts.PAAS.replace('"shop"', '"till"').replace("shop.example", "till.example")}
        self.assertEqual(appfiles.current(p, ctx, "till"), {"app": "till", "exists": False, "files": {}, "base": "new", "mode": "local-commit", "environments": []})
        pr = appfiles.propose(p, ctx, "till", files)
        self.assertEqual((pr["new"], pr["base"], pr["changed"], pr["validation"], sorted(pr["environments"])), (True, "new", ["compose.yaml", "paas.toml"], {"ok": True, "errors": []}, ["production", "staging"]))
        self.assertIsNone(apiv1.wrong(apiv1.ROUTES["/app/review"][4], pr))
        self.assertIn("+++ b/apps/till/paas.toml", pr["diff"])
        out = appfiles.apply(p, ctx, "till", files, "new", [], "ci")
        self.assertIsNone(apiv1.wrong(apiv1.ROUTES["/app/apply"][4], out))
        self.assertEqual(self.git_has("till"), files)
        self.assertEqual(self.runs[-1][0], "systemd-run")
        with self.assertRaisesRegex(ts.s.SettingsError, "already has"):              # not applied here yet, and there: not written over
            appfiles.apply(p, ctx, "till", {**files, "compose.yaml": files["compose.yaml"] + "# two\n"}, "new", [], "ci")
        self.pull()
        now = appfiles.current(p, ctx, "till")
        self.assertEqual((now["exists"], now["files"], now["environments"], now["base"]), (True, files, ["production", "staging"], out["base"]))
        before = len(self.runs)
        again = appfiles.apply(p, ctx, "till", files, now["base"], [], "ci")                 # the same once more: no commit
        self.assertEqual((again["commit"], len(self.runs)), (None, before))
        with self.assertRaisesRegex(ts.s.SettingsError, "not what was reviewed"):
            appfiles.apply(p, ctx, "till", {**files, "compose.yaml": files["compose.yaml"] + "# two\n"}, "new", [], "ci")
        self.assertRaisesRegex(ts.s.SettingsError, "confirm", appfiles.remove, p, ctx, "till", "yes", "ci")
        with mock.patch.object(appfiles, "_end", return_value=[]) as end, mock.patch.object(p, "all_active", return_value=[("till", "production"), ("shop", "production")]):
            gone = appfiles.remove(p, ctx, "till", "till", "ci")
            self.assertEqual(end.call_args[0][3], ["production"])                            # its own, and no other app's
        self.assertIsNone(apiv1.wrong(apiv1.ROUTES["/app/remove"][4], gone))
        self.assertIsNone(self.git_has("till"))
        self.assertEqual(self.git_has("shop"), KINDS)
        self.pull()
        self.assertEqual(appfiles.remove(p, ctx, "till", "till", "ci"), {"app": "till", "commit": None, "ended": [], "nothing": True})

    def test_an_environment_that_leaves(self):
        p, ctx = ts.pctl, self.ctx
        less = {**KINDS, "paas.toml": ts.PAAS.split("[env.staging]")[0]}
        with mock.patch.object(ctx, "active", return_value={"release": "r"}):
            pr = appfiles.propose(p, ctx, "shop", less)
        self.assertEqual((pr["leaves"], pr["changed"]), (["staging"], ["paas.toml"]))
        self.assertRegex(pr["risks"][0]["text"], "shop/staging .*goes on running")
        with self.assertRaisesRegex(ts.s.SettingsError, "production"):                       # `end` ends only what the change takes out
            appfiles.apply(p, ctx, "shop", less, pr["base"], ["production"], "ci")
        self.assertEqual(self.runs, [])
        order = []
        with mock.patch.object(appfiles.desired, "newest", side_effect=lambda *a: order.append("newest")), mock.patch.object(p, "destroy", side_effect=lambda c, *a: order.append(a)), \
                mock.patch.object(ctx, "active", return_value={"release": "r"}), mock.patch("removal.volumes", return_value=["v1"]):
            out = appfiles.apply(p, ctx, "shop", less, pr["base"], ["staging"], "ci")
        self.assertEqual(order, ["newest", ("shop", "staging", False)])                      # Git first, so that nothing starts it again; its data stays
        self.assertEqual(out["ended"], [{"env": "staging", "volumes_kept": ["v1"]}])

    def test_what_is_refused_commits_nothing(self):
        p, ctx = ts.pctl, self.ctx
        for paas, word in ((ts.PAAS.replace("shop.example.net", "shop.elsewhere.org", 1), "outside the allowed"), ("name = \"shop\"\n[env", "TOML|toml"), (ts.PAAS.split("[env.production]")[0], "nothing would run"),
                           (ts.PAAS.replace('"shop"', '"other"'), "name")):
            pr = appfiles.propose(p, ctx, "shop", {**KINDS, "paas.toml": paas})
            self.assertFalse(pr["validation"]["ok"], paas)
            self.assertRegex(" ".join(pr["validation"]["errors"]), word)
            self.assertRaisesRegex(ts.s.SettingsError, "fix these first", appfiles.apply, p, ctx, "shop", {**KINDS, "paas.toml": paas}, pr["base"], [], "ci")
        for files in ({}, {"compose.yaml": "x"}, {**KINDS, "more": "x"}, {**KINDS, "paas.toml": " "}):
            self.assertRaises(ts.s.SettingsError, appfiles.propose, p, ctx, "shop", files)
        self.assertEqual(self.runs, [])
        p.gitops_status = lambda c: {"repo": {"kind": "remote"}, "signers": [], "reconcile_paused": False}
        pr = appfiles.propose(p, ctx, "shop", {**KINDS, "compose.yaml": ts.COMPOSE + "# x\n"})
        self.assertEqual((pr["mode"], pr["validation"]["ok"]), ("pull-request", True))
        self.assertRaisesRegex(ts.s.SettingsError, "does not sign", appfiles.apply, p, ctx, "shop", {**KINDS, "compose.yaml": ts.COMPOSE + "# x\n"}, pr["base"], [], "ci")
        self.assertRaisesRegex(ts.s.SettingsError, "does not sign", appfiles.remove, p, ctx, "shop", "shop", "ci")
        self.assertEqual(self.git_has(), KINDS)

    def test_the_base_goes_by_both_files(self):
        one = appfiles.base_of(KINDS)
        self.assertNotEqual(one, appfiles.base_of({**KINDS, "compose.yaml": "x"}))
        self.assertNotEqual(one, appfiles.base_of({**KINDS, "paas.toml": "x"}))
        self.assertEqual(appfiles.environments(ts.PAAS), ["production", "staging"])
        self.assertEqual(appfiles.environments("[env.preview]\n[env.a]\n"), ["a"])
        self.assertEqual(appfiles.environments("[broken"), [])


if __name__ == "__main__":
    unittest.main()
