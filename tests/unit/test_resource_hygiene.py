"""§14 of the 0.24 review's directive: resources are closed on every path, the failing ones included.

The suite printed `ResourceWarning: unclosed database in <sqlite3.Connection>`: the readers of root's samples database
(the capacity forecast, the doctor's CPU-throttle check, the situation's disk trend) and root's minutely collection
closed their connection only after the last statement had succeeded. A samples table that is missing (a fresh host,
an import that has not run), a locked database or a failing status() left the connection to the garbage collector:
the minutely timer is short-lived, but Bridge's broker and the doctor are not, and an open read connection keeps a
lock that a later write must wait for. Now each is closed by `contextlib.closing` or a `finally`.
"""
import contextlib
import gc
import io
import json
import os
import re
import sqlite3
import sys
import tempfile
import unittest
import warnings
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import pctl  # noqa: E402
import samples  # noqa: E402


def leaks(fn) -> list[str]:
    """ResourceWarnings that calling fn (and failing) leaves once the garbage collector ran."""
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always", ResourceWarning)
        with contextlib.suppress(Exception):
            fn()
        gc.collect()
    return [str(w.message) for w in seen if issubclass(w.category, ResourceWarning)]


def down(*a, **k):
    raise RuntimeError("docker is down")    # a fresh exception each call: one the mock kept would keep its frames alive


class Samples(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = Path(self.tmp.name)
        conf = t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nbuild_dir = "{t}/build"\n')
        self.ctx = pctl.Ctx(conf)
        samples.db_path(self.ctx).parent.mkdir(parents=True)
        sqlite3.connect(samples.db_path(self.ctx)).close()         # a database without its samples table

    def test_FIX_the_forecast_closes_its_connection_when_the_table_is_missing(self):
        st = {"host": {"memory_budget": 0, "committed_app_memory": 0, "mem_available": 1, "mem_total": 1}}
        self.assertEqual(leaks(lambda: pctl.capacity(self.ctx, st)), [])

    def test_FIX_the_collection_closes_its_connection_when_status_fails(self):
        db = Path(self.tmp.name) / "collect.db"
        with mock.patch.object(samples, "root_db", return_value=db), \
                mock.patch.object(pctl, "status", side_effect=down):
            self.assertEqual(leaks(lambda: samples.collect(pctl, self.ctx)), [])

    def test_FIX_every_reader_of_the_samples_closes_on_every_path(self):
        for name in ("overview.py", "situation.py"):
            src = (ROOT / "pctl" / name).read_text()
            opened = [l for l in re.findall(r"^.*open_ro\(ctx\).*$", src, re.M) if not l.startswith("def ")]
            self.assertTrue(opened, name)
            for line in opened:
                self.assertIn("contextlib.closing(", line, f"{name}: {line.strip()}")


class IdleExit(unittest.TestCase):
    """A console front, a console and the intake leave on an idle exit: up to 0.24.0 their listening socket stayed
    open until the garbage collector found it (a ResourceWarning in the suite, a minute after the test that started
    the front had ended)."""

    def test_the_front_closes_its_listener_when_it_goes_idle(self):
        import socket
        import console
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]

        watchers = []

        def at_once(srv, last, idle):       # the idle watch, at once: its thread holds the server until it ends
            import threading
            watchers.append(threading.Thread(target=srv.shutdown, daemon=True))
            watchers[-1].start()

        done = []

        def run():
            with mock.patch.object(console, "_idle_exit", at_once), \
                    mock.patch.object(console, "_systemd_listeners", return_value=[]):
                done.append(console.serve_front(port=port, idle=1, console_dir=ROOT / "console",
                                                broker_path="/nonexistent"))
            for t in watchers:
                t.join(10)                  # where the suite saw it: the thread's end drops the last reference
        self.assertEqual(leaks(run), [])
        self.assertEqual(done, [0], "the front ran and left on its idle exit")


class Policy(unittest.TestCase):
    """The warnings policy: CI runs the suite through tools/unittest_clean.py, which fails on any ResourceWarning."""

    def test_ci_runs_the_suite_under_the_policy(self):
        wf = (ROOT / ".github" / "workflows" / "tests.yml").read_text()
        self.assertIn("python3 tools/unittest_clean.py", wf)
        self.assertNotIn("python3 -m unittest discover", wf.split("run:", 1)[1].split("\n")[0] + "".join(
            ln for ln in wf.splitlines() if ln.strip().startswith("run:")))

    def test_a_test_finds_no_machines_own_variables(self):
        """One needed a GITHUB_TOKEN: it passed wherever a developer had one and failed the release gate."""
        sys.path.insert(0, str(ROOT / "tools"))
        import unittest_clean
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "x", "AWS_SECRET_ACCESS_KEY": "x", "GIT_CONFIG_COUNT": "1", "PAAS_TEST_SEED": "7", "LC_ALL": "C"}):
            code, out = unittest_clean.one([sys.executable, "-c", "import json, os; print(json.dumps(dict(os.environ)))"], quiet=True)
        got = json.loads(out)
        self.assertEqual((code, got["PAAS_TEST_SEED"], got["PATH"]), (0, "7", os.environ["PATH"]))
        self.assertEqual({k for k in got if k not in ("LC_CTYPE",) and not unittest_clean.KEPT.fullmatch(k)}, set())

    def test_a_resource_warning_fails_unless_allowed_with_a_reason(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import unittest_clean as uc
        out = ("ok\n/x/pctl/a.py:3: ResourceWarning: unclosed file <_io.TextIOWrapper name='/proc/meminfo'>\n"
               "  _warnings.warn(warn_message, ResourceWarning)\n")
        self.assertEqual(len(uc.offending(out, [])), 1)
        self.assertEqual(uc.offending(out, [re.compile("/proc/meminfo")]), [])
        self.assertEqual(json.loads((ROOT / "release" / "resource-warnings.json").read_text())["allowed"], [])

    def test_a_run_whose_record_is_not_whole_did_not_end_by_itself_and_the_others_go_on(self):
        """The disk was full for some seconds: one module of 261 left an empty record, and the run ended there."""
        sys.path.insert(0, str(ROOT / "tools"))
        import unittest_clean as uc
        whole, ran = {"ran": 1, "skipped": [], "nothing": [], "touched": []}, []

        def one(cmd, quiet=False, room=None):
            ran.append(json.loads(Path(cmd[cmd.index("--only") + 1]).read_text())[0])
            Path(cmd[4]).write_text("" if ran[-1] == "test_b" else json.dumps(whole))
            return 0, "OK\n"
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t)
            for m in ("test_a", "test_b", "test_c"):
                (tmp / "unit").mkdir(exist_ok=True)
                (tmp / "unit" / f"{m}.py").write_text("")
            (tmp / "run").mkdir()
            with mock.patch.object(uc, "UNIT", tmp / "unit"), mock.patch.object(uc, "one", one), contextlib.redirect_stdout(io.StringIO()):
                rc, _out, got = uc.suite(tmp / "run", 2, None, [])
        self.assertEqual((sorted(ran), got), (["test_a", "test_b", "test_c"], None))      # None: main() says so and ends with 1


if __name__ == "__main__":
    unittest.main()
