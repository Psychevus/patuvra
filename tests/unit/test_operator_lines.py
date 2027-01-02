"""What a person reads in a terminal: one event, one line that tells it from the next (a deploy, a rollback and an undone
deploy were the same line), a full disk without a traceback, and a clean-up that leaves another installation alone (OPX-23)."""
import contextlib
import errno
import io
import json
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import cli  # noqa: E402
import cmd_apps  # noqa: E402
import desired  # noqa: E402
import dockerask  # noqa: E402
import asroot  # noqa: E402
import pctl  # noqa: E402

RID = "0123456789abcdef" * 4


def own_server(case):
    """A context in a directory of the test's own: the default one makes /run/paas on the machine
    that runs the test, where the broker's account is."""
    tmp = tempfile.TemporaryDirectory()
    case.addCleanup(tmp.cleanup)
    conf = Path(tmp.name, "platform.toml")
    conf.write_text(f'[platform]\nstate_dir = "{tmp.name}/state"\nrun_dir = "{tmp.name}/run"\n')
    return mock.patch.object(pctl, "Ctx", return_value=pctl.Ctx(conf))


@asroot.asks
class Events(unittest.TestCase):
    def test_events_that_differ_read_differently(self):
        base = {"ts": "2026-12-22T10:00:00Z", "app": "shop", "env": "production", "release": RID, "run": "a" * 32}
        lines = [cmd_apps.event_line({**base, **e}) for e in (
            {"event": "deploy.succeeded", "reason": "deploy"}, {"event": "deploy.succeeded", "reason": "rollback:manual", "actor": "ada"},
            {"event": "deploy.failed", "stage": "health", "error": "web did not become healthy in time:\n  boot  failed"},
            {"event": "deploy.recovered", "action": "shop/production: rolled back interrupted deploy of 0123456789ab (phase starting)"})]
        self.assertEqual(len(set(lines)), 4)
        self.assertTrue(all("shop/production  0123456789ab" in x and "\n" not in x for x in lines), lines)
        self.assertIn("by ada", lines[1])
        self.assertTrue(lines[1].endswith("  rollback:manual"), lines[1])
        self.assertTrue(lines[2].endswith("  at health: web did not become healthy in time: boot failed"), lines[2])
        self.assertIn("rolled back interrupted deploy", lines[3])

    def test_a_long_reason_is_cut_and_an_event_without_an_app_names_its_host(self):
        line = cmd_apps.event_line({"ts": "t", "event": "external.down", "host": "shop.example.com", "error": "x" * 900})
        self.assertIn("shop.example.com", line)
        self.assertLess(len(line), 280)
        self.assertTrue(line.endswith("…"))


    def test_who_and_what_is_in_the_line(self):
        for e, want in (({"event": "access.device.removed", "device": "laptop", "by": "root"}, ("laptop", "by root")),
                        ({"event": "automation.paused", "job": "reconcile", "reason": "holidays"}, ("reconcile", "holidays")),
                        ({"event": "console.session", "email": "kim@example.com", "user": "u1", "role": "admin"}, ("kim@example.com", "role admin")),
                        ({"event": "platform.settings_changed", "by": "root", "settings": ["max_memory: 1g -> 2g"]}, ("max_memory: 1g -> 2g",)),
                        ({"event": "service.drill", "service": "ops", "ok": False, "by": "timer"}, ("ops", "failed")),
                        ({"event": "deploy.failed", "app": "shop", "actor": "ada", "by": "bridge"}, ("shop", "by ada"))):
            with self.subTest(e["event"]):
                line = cmd_apps.event_line({"ts": "t", **e})
                for w in want:
                    self.assertIn(w, line)

    def test_a_time_range_is_not_silently_the_last_ones(self):
        for words in (["--since", "1 hour ago"], ["--until", "now"], ["--out", "f"]):
            with mock.patch.object(cli, "pctl", pctl), mock.patch.object(pctl, "read_events", return_value=[]), own_server(self), \
                 contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["events", *words]), 1)
            self.assertIn("pctl events export", err.getvalue())

    def test_json_is_taken_behind_the_command_too(self):
        self.assertEqual(cli.either_order(["events", "-n", "5", "--json"]), ["--json", "events", "-n", "5"])
        self.assertEqual(cli.either_order(["--json", "events"]), ["--json", "events"])
        self.assertEqual(cli.either_order(["ask", "--", "--json"]), ["ask", "--", "--json"])
        self.assertEqual(cli.either_order([]), [])

    def test_an_option_may_stand_before_the_words(self):
        """`pctl secrets set --out DIR shop production KEY` ended with "unrecognized arguments: shop production KEY"."""
        with mock.patch.object(cli, "pctl", pctl):
            ap = cli.build_parser()
        for typed, words, options in ((["secrets", "set", "--out", "D", "shop", "production", "KEY"], ["shop", "production", "KEY"], {"out": "D"}),
                                      (["--json", "secrets", "encrypt", "--scope=a/b", "--out", "F", "K"], ["K"], {"scope": "a/b", "json": True}),
                                      (["mcp", "--no-route", "remote", "on", "--days", "3"], ["remote", "on"], {"no_route": True, "days": 3})):
            args = ap.parse_args(cli.words_first(ap, typed))
            self.assertEqual((args.words, {k: getattr(args, k) for k in options}), (words, options), typed)
        args = ap.parse_args(cli.words_first(ap, ["build", "run", "--ref", "main", "shop"]))
        self.assertEqual((args.action, args.app, args.ref), ("run", "shop", "main"))
        for as_typed in (["standby", "fence-command", "--run", "a", "b", "--check", "c"], ["ask", "--", "--json"], ["events", "-n5", "list"],
                         ["secrets", "set", "a", "b", "--out"], ["secrets", "--no-such-option", "x"], ["nothing", "--of", "this"], []):
            self.assertEqual(cli.words_first(ap, as_typed), as_typed)


@asroot.asks
class Slips(unittest.TestCase):
    """A slip of the hand is answered as one, not as if the thing were there."""
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name)
        (self.d / "platform.toml").write_text(f'[platform]\nstate_dir = "{self.d}/state"\nrun_dir = "{self.d}/run"\nrepo_dir = "{self.d}/repo"\n')
        (self.d / "state/apps/shop/old").mkdir(parents=True)
        (self.d / "repo/apps/shop").mkdir(parents=True)
        (self.d / "repo/apps/shop/paas.toml").write_text('name = "shop"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n[env.production]\nhosts = ["shop.example.com"]\n')
        self.left = ""                                         # what Docker has with the environment's label

    def run_cli(self, *words, answer=None):
        out, err = io.StringIO(), io.StringIO()
        ctx = pctl.Ctx(self.d / "platform.toml")
        run = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, self.left if cmd[1] == "volume" else "", "")  # noqa: E731
        ask = {"side_effect": answer} if answer else {"return_value": ""}
        with mock.patch.object(cli, "pctl", pctl), mock.patch.object(pctl, "Ctx", return_value=ctx), mock.patch.object(pctl, "run", side_effect=run), \
             mock.patch.object(pctl, "destroy") as self.destroyed, mock.patch("builtins.input", **ask), mock.patch.object(sys, "stdin", mock.Mock(isatty=lambda: True)), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(list(words))
        return rc, out.getvalue() + err.getvalue()

    def test_an_environment_that_is_not_there(self):
        for words in (["resume", "shop", "prodution"], ["releases", "shop", "prodution"], ["data", "shop", "prodution"], ["plan", "shop", "prodution"],
                      ["destroy", "shop", "prodution", "--yes"], ["deploy", "shop", "prodution", "--dry-run"], ["signals", "shop", "prodution"]):
            with self.subTest(words[0]):
                rc, said = self.run_cli(*words)
                self.assertEqual(rc, 1, said)
                self.assertIn("shop has no environment 'prodution': it has old, production", said)
                self.destroyed.assert_not_called()
        self.assertIn("no app 'shopp', neither on this server nor in Git", self.run_cli("plan", "shopp")[1])

    def test_what_is_there_or_left_something_is_not_a_slip(self):
        self.assertEqual(self.run_cli("releases", "shop", "old")[0], 0)              # ended, its record is here
        self.assertEqual(self.run_cli("releases", "shop", "production")[0], 0)       # only in Git yet
        self.left = "gone_data\n"
        self.assertEqual(self.run_cli("destroy", "shop", "gone", "--purge-volumes", "--yes")[0], 0)
        self.destroyed.assert_called_once()
        (self.d / "repo/apps/shop/paas.toml").write_text("name = [")
        self.left = ""
        self.assertEqual(self.run_cli("releases", "shop", "staging")[0], 0)          # nobody knows: the command itself speaks

    def test_the_data_that_stays_is_named(self):
        self.left = "old_data\nold_files\n"
        rc, said = self.run_cli("destroy", "shop", "old", "--yes")
        self.assertEqual((rc, "old_data" in said and "old_files" in said), (0, True), said)
        rc, said = self.run_cli("destroy", "shop", "old", "--purge-volumes", "--yes")
        self.assertEqual((rc, "old_data" in said), (0, False), said)

    def test_what_git_still_asks_for_comes_back_and_that_is_said(self):
        """Up to 0.26 the answer was "destroyed", and a minute later the environment ran again, on empty volumes after --purge-volumes."""
        asked = []
        rc, said = self.run_cli("destroy", "shop", "production", "--yes")
        self.assertIn("Git still asks for shop/production: the next reconcile starts it again. To end it for good, take it out of apps/shop", said)
        rc, said = self.run_cli("destroy", "shop", "production", answer=lambda q: asked.append(q) or "shop/production")
        self.assertEqual((rc, "Git still asks for" in asked[0]), (0, True), said)       # before the question is answered
        rc, said = self.run_cli("destroy", "shop", "old", "--yes")
        self.assertEqual((rc, "Git still" in said), (0, False), said)
        toml = self.d / "repo/apps/shop/paas.toml"

        def fetched(p, ctx):                                                      # pushed after the last pass of reconcile
            toml.write_text(toml.read_text() + "enabled = false\n")
            return ""
        with mock.patch.object(desired, "newest", side_effect=fetched) as read:
            self.assertNotIn("Git still", self.run_cli("destroy", "shop", "production", "--yes")[1])
        read.assert_called_once()
        previews = self.d / "repo/apps/shop/previews"
        previews.mkdir()
        (previews / "pr-7.toml").write_text('image = "127.0.0.1:5000/shop@sha256:' + "a" * 64 + '"\n')
        with mock.patch.object(pctl, "list_previews", return_value={"pr-7": {}}):
            self.left = "gone_data\n"
            self.assertIn("apps/shop/previews in the state repository", self.run_cli("destroy", "shop", "pr-7", "--yes")[1])

    def test_a_question_nobody_answers_ends_without_a_traceback(self):
        rc, said = self.run_cli("destroy", "shop", "old", answer=EOFError)
        self.assertEqual((rc, "no answer: the command ended at its question" in said), (1, True), said)
        rc, said = self.run_cli("destroy", "shop", "old", answer=KeyboardInterrupt)
        self.assertEqual((rc, "stopped (Ctrl-C)" in said), (130, True), said)
        self.destroyed.assert_not_called()

    def test_an_error_is_said_once_and_its_secret_not_at_all(self):
        """At a terminal the same sentence stood there twice, once inside a line of JSON; a script gets the JSON and its hint."""
        def said(tty):
            err = io.StringIO()
            err.isatty = lambda: tty
            ctx = pctl.Ctx(self.d / "platform.toml")
            with mock.patch.object(cli, "pctl", pctl), mock.patch.object(pctl, "Ctx", return_value=ctx), contextlib.redirect_stderr(err), \
                    mock.patch.object(cmd_apps, "cmd_drift", side_effect=pctl.PctlError("it failed with hunter2hunter2", hint="look there")):
                self.assertEqual(cli.main(["drift"]), 1)
            self.assertNotIn("hunter2", err.getvalue())
            return err.getvalue()
        pctl._KNOWN_SECRETS.add("hunter2hunter2")
        self.addCleanup(pctl._KNOWN_SECRETS.discard, "hunter2hunter2")
        person, script = said(True), said(False)
        self.assertEqual((person.count("it failed with"), person.startswith("pctl: it failed with"), person.endswith("\nhint: look there\n")), (1, True, True), person)
        self.assertEqual({k: json.loads(script)[k] for k in ("level", "hint")}, {"level": "error", "hint": "look there"})

    def test_a_missing_word_is_answered_with_the_form(self):
        for a, want in (("create", "postgres|mariadb|valkey|s3|supabase NAME"), ("pitr", "NAME [status|on|off|base|restore"), ("start", "service start NAME"),
                        ("migrate", "NAME --dir DIR"), ("catch-up", "--source-url-file FILE")):
            self.assertIn(want, self.run_cli("service", a)[1])

    def test_an_app_that_deploys_nothing_by_itself(self):
        rc, said = self.run_cli("autodeploy", "run", "shop")
        self.assertEqual((rc, "shop has no [autodeploy] table in Git" in said), (1, True), said)

    def test_a_session_that_is_not_there(self):
        rc, said = self.run_cli("console", "--revoke", "nothing")
        self.assertEqual((rc, "no session 'nothing': nothing was ended" in said), (1, True), said)


@asroot.asks
class DiskFull(unittest.TestCase):
    def run_with(self, error):
        err = io.StringIO()
        with mock.patch.object(cli, "pctl", pctl), mock.patch.object(pctl, "read_events", side_effect=error), own_server(self), \
             contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["events"])
        return code, err.getvalue()

    def test_no_traceback_and_a_way_on(self):
        for no, hint in ((errno.ENOSPC, "what fills the disk"), (errno.EDQUOT, "what fills the disk"), (errno.EROFS, "journalctl -k")):
            with self.subTest(errno.errorcode[no]):
                code, said = self.run_with(OSError(no, "No space left on device", "/var/lib/x"))
                rec = json.loads(said.splitlines()[0])
                self.assertEqual((code, rec["level"]), (1, "error"))
                self.assertIn("/var/lib/x", rec["msg"])
                self.assertIn(hint, rec["hint"])

    def test_the_owner_hears_of_it_when_the_watchdog_ends_that_way(self):
        """R14-73: the disk went read-only, every pass ended at its first write, and that was a line in the journal."""
        with tempfile.TemporaryDirectory() as t:
            told, now = [], [1_800_000_000]
            ctx = types.SimpleNamespace(run=Path(t), state=Path(t), conf_path=Path(t, "none"), conf_was=None,
                                        event=lambda kind, **kv: told.append((kind, kv["error"])))
            with mock.patch.object(cli, "pctl", pctl), mock.patch.object(pctl, "watchdog", side_effect=OSError(errno.EROFS, "Read-only file system")), \
                    mock.patch("doctor.docker_watch", return_value=None), \
                    mock.patch.object(pctl, "Ctx", return_value=ctx), mock.patch.object(pctl, "now", lambda: now[0]), \
                    contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual([cli.main(["watchdog"]) for _ in range(3)], [1, 1, 1])
                now[0] += 6 * 3600 + 1
                cli.main(["watchdog"])
        self.assertEqual(told, [("host.disk_unwritable", "Read-only file system. Nothing that runs was touched")] * 2, "once in six hours")

    def test_a_program_that_never_answered_is_named_without_a_traceback(self):
        """R14-80: only Docker's silence was said in words; restic's, git's and age's ended the command in a traceback."""
        code, said = self.run_with(subprocess.TimeoutExpired(["restic", "snapshots", "--json", "--tag", "x"], 300))
        rec = json.loads(said.splitlines()[0])
        self.assertEqual((code, rec["msg"]), (1, "restic snapshots --json: no answer within 300 seconds, and the command ended there"))
        self.assertIn("the network", rec["hint"])
        code, said = self.run_with(dockerask.Silent(["docker", "ps"], 60))
        self.assertIn("systemctl status docker", json.loads(said.splitlines()[0])["hint"])

    def test_another_error_of_the_system_is_still_a_defect_with_its_traceback(self):
        with self.assertRaises(OSError):
            self.run_with(OSError(errno.EIO, "Input/output error"))


class TwoInstallations(unittest.TestCase):
    def test_gc_leaves_the_containers_of_an_app_this_server_never_had(self):
        def container(name, app):
            return {"Id": name, "Name": f"/{name}", "State": {"Running": True}, "Config": {"Labels": {
                "paas.managed": "true", "paas.app": app, "paas.env": "production", "paas.release": RID}}}
        gone, nothing = [], types.SimpleNamespace(returncode=0, stdout="", stderr="")

        def run(cmd, **kw):
            if cmd[:2] == ["docker", "rm"]:
                gone.append(cmd[-1])
            return nothing
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "apps/shop/production").mkdir(parents=True)          # stays when an environment is destroyed
            ctx = types.SimpleNamespace(state=Path(td), run=Path(td) / "run", event=lambda *a, **k: None, active=lambda a, e: None)
            with mock.patch.object(pctl, "containers", return_value=[container("ours", "shop"), container("theirs", "blog")]), \
                 mock.patch.object(pctl, "all_active", return_value=[]), \
                 mock.patch.object(pctl, "run", side_effect=run), \
                 mock.patch.object(pctl, "converge_routes", return_value=[]), \
                 mock.patch.dict(sys.modules, {"canary": types.SimpleNamespace(all_running=lambda p, c: [])}):
                self.assertEqual(pctl.gc(ctx), ["ours"])
        self.assertEqual(gone, ["ours"])


if __name__ == "__main__":
    unittest.main()
