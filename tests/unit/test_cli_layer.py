"""The boundaries between pctl.py (the platform), cli.py (the command line) and roles.py (who may run what).
Run: python3 -m unittest discover -s tests/unit -v"""
import ast
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))


def load_copy(case, name):
    """pctl.py once more, for a server of its own: the default settings make /run/paas on the machine that runs the test,
    where the broker's account is."""
    tmp = tempfile.TemporaryDirectory()
    case.addCleanup(tmp.cleanup)
    conf = Path(tmp.name, "platform.toml")
    conf.write_text(f'[platform]\nstate_dir = "{tmp.name}/state"\nrun_dir = "{tmp.name}/run"\n')
    spec = importlib.util.spec_from_file_location(name, ROOT / "pctl" / "pctl.py")
    mod = importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ, {"PAAS_CONF": str(conf)}):      # read when the module is loaded
        spec.loader.exec_module(mod)
    return mod


def imports(rel):
    t = ast.parse((ROOT / rel).read_text())
    out = set()
    for n in ast.walk(t):
        if isinstance(n, ast.Import):
            out |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module:
            out.add(n.module.split(".")[0])
    return out


class Boundaries(unittest.TestCase):
    def test_roles_is_a_leaf(self):
        self.assertLessEqual(imports("pctl/roles.py"), {"__future__", "contextlib", "grp", "os", "pwd"})

    def test_the_command_line_reaches_the_platform_only_through_the_bound_module(self):
        for f in ("cli", "cmd_apps", "cmd_service", "cmd_platform", "cmd_people"):
            mods = imports(f"pctl/{f}.py")
            self.assertNotIn("pctl", mods, f)               # never a second copy of pctl.py by import
            self.assertNotIn("subprocess", mods, f)         # commands are run by pctl.py (pctl.run), not here

    def test_every_command_has_its_own_function_and_no_function_is_for_none(self):
        import cli
        import pctl  # noqa: F401 - binds
        names = {c for a in cli.build_parser()._subparsers._group_actions for c in a.choices}
        here = {"version", "init", "convert"}                # answered before there is a platform
        for c in sorted(names - here):
            self.assertTrue(callable(getattr(cli._commands(c), "cmd_" + c.replace("-", "_"), None)), c)
        mods = {cli._commands(c) for c in names - here}
        made = {n[4:].replace("_", "-") for m in mods for n in vars(m) if n.startswith("cmd_")}
        self.assertEqual(made, names - here)

    def test_a_command_is_not_longer_than_a_screen_or_two(self):
        """main() had 1,424 lines, one branch for each command; the longest function here is held from now on."""
        for f in ("cli", "cmd_apps", "cmd_service", "cmd_platform", "cmd_people"):
            t = ast.parse((ROOT / "pctl" / f"{f}.py").read_text())
            for n in ast.walk(t):
                if isinstance(n, ast.FunctionDef) and n.name != "build_parser":
                    self.assertLessEqual(n.end_lineno - n.lineno + 1, 140, f"{f}.{n.name}")

    def test_names_that_lived_in_pctl_still_answer_there(self):
        import pctl
        for name in ("main", "build_parser", "HELP", "EXAMPLES", "ROLES", "GROUP_ROLE", "CMD_ROLE",
                     "ACTION_ROLE", "MCP_ROLE", "required_role", "caller"):
            self.assertTrue(hasattr(pctl, name), name)
        self.assertIn("rollback", pctl.HELP)
        with self.assertRaises(AttributeError):
            pctl.NO_SUCH_NAME  # noqa: B018

    def test_main_runs_on_the_copy_it_was_called_on(self):
        # tests load pctl.py more than once under one name; a patch on one copy must reach that copy's main()
        a, b = load_copy(self, "pctl_copy_a"), load_copy(self, "pctl_copy_b")
        a.VERSION, b.VERSION = "9.9.9-a", "9.9.9-b"
        for mod, want in ((a, "9.9.9-a"), (b, "9.9.9-b"), (a, "9.9.9-a")):
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(mod.main(["--json", "version"]), 0)
            self.assertEqual(json.loads(out.getvalue())["version"], want)

    def test_a_refusal_carries_its_way_out_when_no_one_watches_a_terminal(self):
        # a held rollback names --schema-changed-ok only in its hint: scripts, CI and agents read stderr as JSON
        import contextlib
        mod = load_copy(self, "pctl_copy_hint")
        def held(*a, **k):
            raise mod.RollbackHeld("shop/production: the database changed since r1 ran", {"state": "changed"},
                                   hint="pctl rollback shop production --schema-changed-ok")
        mod.caller = lambda: ("admin", "test")
        mod.locked = lambda ctx: contextlib.nullcontext()
        mod.recover = lambda ctx: []
        mod.rollback = held
        err = io.StringIO()
        with contextlib.redirect_stderr(err), redirect_stdout(io.StringIO()), mock.patch("starter.known"):
            self.assertEqual(mod.main(["rollback", "shop", "production"]), 1)
        rec = json.loads(err.getvalue().strip().splitlines()[-1])
        self.assertEqual((rec["level"], rec["hint"]), ("error", "pctl rollback shop production --schema-changed-ok"))


class Report(unittest.TestCase):
    """pctl report: pasted into public issues, so it must say what kind of server this is and never which one."""
    KEYS = {"schema", "version", "installed", "os", "kernel", "arch", "virtualization", "cpus", "memory_mb", "disk_gb",
            "kvm", "nested_kvm", "docker", "build_isolation", "edge", "apps", "services", "timers", "doctor", "readiness"}

    def test_only_these_fields_and_no_names(self):
        import socket
        import pctl
        with tempfile.TemporaryDirectory() as t:                # a server of its own: on an installed one the real one's answers were made anew
            conf = Path(t) / "platform.toml"
            conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nrepo_dir = "{t}/repo"\nmemory_budget = "1g"\n'
                            f'domain = "ownername.example"\ninstance_name = "Ownername"\nage_identity = "{t}/etc/keys/host.agekey"\n')
            r = pctl.environment_report(pctl.Ctx(conf))
        self.assertEqual(set(r), self.KEYS, "a new field must be checked for what it reveals (docs/beta.md)")
        text = json.dumps(r)
        self.assertNotIn("ownername", text.lower())
        host = socket.gethostname()
        if len(host) > 4:
            self.assertNotIn(host, text)
        self.assertNotIn("/etc/paas", text)
        self.assertTrue(all(isinstance(v, int) for v in r["doctor"].values()))

    def test_the_consent_text_lists_every_field(self):
        """docs/beta.md says, field by field, what a tester agrees to publish (X-BETA-PREP): no field it leaves out."""
        import re
        from pathlib import Path
        doc = (Path(__file__).resolve().parents[2] / "docs" / "beta.md").read_text()
        table = doc[doc.index("### What the report holds"):doc.index("### What you agree to by posting")]
        named = set(re.findall(r"`([a-z_]+)`", "\n".join(l.split("|")[1] for l in table.splitlines() if l.startswith("| `"))))
        self.assertEqual(named, self.KEYS)


if __name__ == "__main__":
    unittest.main()
